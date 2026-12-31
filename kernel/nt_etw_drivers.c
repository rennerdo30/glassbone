// SPDX-License-Identifier: GPL-2.0-only
/*
 * Drivers as providers of events (EtwRegister, EtwWrite and what belongs to them). A session switches a provider on as it does one
 * in a program, and the driver hears about it in its callback. An event can be written at any IRQL and with any lock held, but
 * whoever reads it has its memory in a process. So the event is put together on the spot, and a worker hands it over.
 */
#include <linux/atomic.h>
#include <linux/kernel.h>
#include <linux/kref.h>
#include <linux/llist.h>
#include <linux/mutex.h>
#include <linux/rcupdate.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/uuid.h>
#include <linux/workqueue.h>
#include <linux/xarray.h>

#include "driver_host.h"
#include "nt_etw.h"
#include "nt_etw_drivers.h"
#include "nt_ke.h"
#include "nt_ps.h"
#include "nt_worker.h"

#define GUID_BYTES        16U
#define MAX_DATA_ITEMS    128U    /* as documented for EtwWrite */
#define MAX_EVENT_BYTES   0x3e00U
#define MAX_WAITING_BYTES (4U << 20)
#define MAX_SESSIONS      8U

enum { CONTROL_DISABLE, CONTROL_ENABLE }; /* EVENT_CONTROL_CODE_* */

struct provider {
	struct kref     refs;
	struct rcu_head rcu;
	struct mutex    calling;  /* while the driver's callback runs */
	const struct task_struct *caller;
	u32   id;
	u8    guid[GUID_BYTES];
	PVOID routine, context;
	PVOID image;              /* of the driver that registered it */
	bool  gone;
	struct gb_etw_wish wish;  /* read without a lock: an event more or less at the moment of a change does no harm */
	bool  enabled;
};

static DEFINE_XARRAY_ALLOC1(providers); /* the ids are the handles of the drivers */
static struct workqueue_struct *queue;

static void free_provider(struct kref *refs)
{
	kfree_rcu(container_of(refs, struct provider, refs), rcu);
}

static void put(struct provider *p)
{
	kref_put(&p->refs, free_provider);
}

static struct provider *get(u64 handle)
{
	struct provider *p;

	rcu_read_lock();
	p = handle <= U32_MAX ? xa_load(&providers, (unsigned long)handle) : NULL;
	if (p && !kref_get_unless_zero(&p->refs))
		p = NULL;
	rcu_read_unlock();
	return p;
}

/* ---- Switching on and off ---- */

static bool same_wish(const struct gb_etw_wish *a, const struct gb_etw_wish *b)
{
	return a->level == b->level && a->property == b->property && a->match_any == b->match_any && a->match_all == b->match_all;
}

/* Looks what all sessions want from the provider now, and tells the driver when that is something new */
static void tell(struct provider *p)
{
	static const u8 nobody[GUID_BYTES]; /* which session it is does not get known */
	struct gb_etw_wish now = { };
	struct gb_driver_scope scope;
	bool enabled;

	mutex_lock(&p->calling);
	enabled = !p->gone && gb_etw_total_wish(p->guid, &now);
	if (!p->gone && (enabled != p->enabled || !same_wish(&now, &p->wish))) {
		p->wish = now;
		smp_store_release(&p->enabled, enabled);
		if (p->routine && gb_driver_callback_enter(&scope, p->routine)) {
			const u64 args[] = {
				(u64)(uintptr_t)nobody, enabled ? CONTROL_ENABLE : CONTROL_DISABLE, now.level, now.match_any,
				now.match_all, 0, (u64)(uintptr_t)p->context,
			};

			WRITE_ONCE(p->caller, current);
			gb_win64_call_varargs(p->routine, args, ARRAY_SIZE(args));
			WRITE_ONCE(p->caller, NULL);
			gb_driver_scope_leave(&scope);
		}
	}
	mutex_unlock(&p->calling);
}

static void tell_all(void *unused)
{
	struct provider *p;
	unsigned long id;

	xa_for_each(&providers, id, p) {
		p = get(id);
		if (!p)
			continue;
		tell(p);
		put(p);
	}
}

static void tell_all_work(struct work_struct *work)
{
	gb_on_system_worker(tell_all, NULL);
}
static DECLARE_WORK(tell_work, tell_all_work);

void gb_etw_sessions_changed(void)
{
	if (queue)
		queue_work(queue, &tell_work);
}

static void remove(struct provider *p)
{
	if (xa_erase(&providers, p->id) != p)
		return;
	/* The driver's callback may still run, and the driver frees its memory next. */
	if (READ_ONCE(p->caller) != current) {
		mutex_lock(&p->calling);
		p->gone = true;
		mutex_unlock(&p->calling);
	} else {
		p->gone = true;
	}
	put(p);
}

void gb_etw_forget_driver(PVOID image)
{
	struct provider *p;
	unsigned long id;

	if (!image)
		return;
	xa_for_each(&providers, id, p)
		if (p->image == image)
			remove(p);
}

static NTSTATUS NTAPI nt_EtwRegister(const void *guid, PVOID routine, PVOID context, u64 *handle)
{
	struct provider *p;
	NTSTATUS st = STATUS_NO_MEMORY;

	if (!guid || !handle)
		return STATUS_INVALID_PARAMETER;
	p = kzalloc(sizeof(*p), GFP_KERNEL);
	if (!p)
		return st;
	kref_init(&p->refs);
	mutex_init(&p->calling);
	memcpy(p->guid, guid, sizeof(p->guid));
	p->routine = routine;
	p->context = context;
	p->image = gb_host_find_image_base_for_ptr(__builtin_return_address(0));
	if (xa_alloc(&providers, &p->id, p, xa_limit_31b, GFP_KERNEL)) {
		kfree(p);
		return st;
	}
	/* The callback may already write events. */
	*handle = p->id;
	tell(p);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_EtwUnregister(u64 handle)
{
	struct provider *p = get(handle);

	if (!p)
		return STATUS_INVALID_HANDLE;
	remove(p);
	put(p);
	return STATUS_SUCCESS;
}

/* EVENT_INFO_CLASS: traits and the like, which only tools that show the providers want to know */
#define LAST_INFO_CLASS 3U

static NTSTATUS NTAPI nt_EtwSetInformation(u64 handle, ULONG info_class, PVOID info, ULONG len)
{
	struct provider *p = get(handle);

	(void)info;
	(void)len;
	if (!p)
		return STATUS_INVALID_HANDLE;
	put(p);
	return info_class <= LAST_INFO_CLASS ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}

/* ---- Events ---- */

struct descriptor { /* EVENT_DESCRIPTOR */
	u16 id;
	u8  version, channel, level, opcode;
	u16 task;
	u64 keyword;
};

struct data_item { /* EVENT_DATA_DESCRIPTOR */
	u64 address;
	u32 bytes;
	u8  type; /* 0: data of the event; others describe it */
	u8  reserved[3];
};

struct header { /* EVENT_HEADER */
	u16 bytes, type, flags, property;
	u32 thread, process;
	s64 time;
	u8  provider[GUID_BYTES];
	struct descriptor what;
	u64 processor_time;
	u8  activity[GUID_BYTES];
};
static_assert(sizeof(struct descriptor) == 16);
static_assert(sizeof(struct data_item) == 16);
static_assert(sizeof(struct header) == 80);
#define HEADER_TYPE  0xc013U /* an event with this header, in the buffer of a session */
#define HEADER_FLAGS 0x0050U /* 64 bits, without the processor time */

struct waiting_event {
	struct llist_node node;
	ktime_t when;
	u32 bytes;
	u32 sessions;
	u16 session[MAX_SESSIONS];
	struct header header; /* and behind it the data */
};

static LLIST_HEAD(waiting);
static atomic_t waiting_bytes, lost;

static void hand_over(struct work_struct *work)
{
	struct llist_node *list = llist_reverse_order(llist_del_all(&waiting));
	struct waiting_event *e, *next;

	llist_for_each_entry_safe(e, next, list, node) {
		gb_etw_deliver(e->session, e->sessions, (u8 *)&e->header, e->bytes, div_s64(ktime_to_ns(ktime_sub(ktime_get(), e->when)), 100));
		atomic_sub(e->bytes, &waiting_bytes);
		kfree(e);
	}
}
static DECLARE_WORK(hand_over_work, hand_over);

/* Whether a session wants such an event. At any IRQL */
static bool wanted(u64 handle, u8 level, u64 keyword, u8 *guid)
{
	const struct provider *p;
	bool yes;

	rcu_read_lock();
	p = handle <= U32_MAX ? xa_load(&providers, (unsigned long)handle) : NULL;
	yes = p && smp_load_acquire(&p->enabled) &&
	      gb_etw_wanted(READ_ONCE(p->wish.level), READ_ONCE(p->wish.property), READ_ONCE(p->wish.match_any),
			    READ_ONCE(p->wish.match_all), level, keyword);
	if (yes && guid)
		memcpy(guid, p->guid, GUID_BYTES);
	rcu_read_unlock();
	return yes;
}

static BOOLEAN NTAPI nt_EtwEventEnabled(u64 handle, const struct descriptor *what)
{
	return wanted(handle, what->level, what->keyword, NULL);
}

static BOOLEAN NTAPI nt_EtwProviderEnabled(u64 handle, UCHAR level, u64 keyword)
{
	return wanted(handle, level, keyword, NULL);
}

static NTSTATUS write_event(u64 handle, const struct descriptor *what, const void *activity, u32 count, const struct data_item *items)
{
	const PETHREAD thread = gb_ps_current_thread();
	const PEPROCESS process = gb_ps_current_process();
	u32 bytes = sizeof(struct header), room, at, i, sessions;
	u16 session[MAX_SESSIONS];
	struct waiting_event *e;
	u8 guid[GUID_BYTES];

	if (count > MAX_DATA_ITEMS)
		return STATUS_INVALID_PARAMETER;
	if (!wanted(handle, what->level, what->keyword, guid))
		return handle && handle <= U32_MAX ? STATUS_SUCCESS : STATUS_INVALID_HANDLE;
	sessions = gb_etw_sessions_that_want(guid, what->level, what->keyword, session, ARRAY_SIZE(session));
	if (!sessions)
		return STATUS_SUCCESS;
	for (i = 0; items && i < count; i++) {
		if (items[i].type)
			continue;
		if (items[i].bytes > MAX_EVENT_BYTES - bytes)
			return STATUS_BUFFER_OVERFLOW;
		bytes += items[i].bytes;
	}
	room = ALIGN(bytes, sizeof(u64));
	if (atomic_add_return(room, &waiting_bytes) > MAX_WAITING_BYTES) {
		atomic_sub(room, &waiting_bytes);
		if (atomic_inc_return(&lost) == 1)
			pr_warn("glassbone: drivers write events faster than they can be handed over\n");
		return STATUS_SUCCESS;
	}
	e = kzalloc(offsetof(struct waiting_event, header) + room, GFP_ATOMIC | __GFP_NOWARN);
	if (!e) {
		atomic_sub(room, &waiting_bytes);
		return STATUS_NO_MEMORY;
	}
	e->when = ktime_get();
	e->bytes = room;
	e->sessions = sessions;
	memcpy(e->session, session, sizeof(session));
	e->header = (struct header){
		.bytes = (u16)bytes, .type = HEADER_TYPE, .flags = HEADER_FLAGS, .what = *what,
		.thread = thread ? (u32)(uintptr_t)gb_ps_thread_id(thread) : 0,
		.process = process ? (u32)(uintptr_t)gb_ps_process_id(process) : GB_PS_SYSTEM_PROCESS_ID,
	};
	memcpy(e->header.provider, guid, sizeof(guid));
	if (activity)
		memcpy(e->header.activity, activity, GUID_BYTES);
	else if (thread)
		memcpy(e->header.activity, gb_ps_thread_ke(thread)->activity, GUID_BYTES);
	for (i = 0, at = sizeof(struct header); items && i < count; i++) {
		if (items[i].type || !items[i].bytes)
			continue;
		/* A driver's mistake must not cost the system. The event has zeros there. */
		(void)copy_from_kernel_nofault((u8 *)&e->header + at, (const void *)(uintptr_t)items[i].address, items[i].bytes);
		at += items[i].bytes;
	}
	llist_add(&e->node, &waiting);
	queue_work(queue, &hand_over_work);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_EtwWrite(u64 handle, const struct descriptor *what, const void *activity, ULONG count, const struct data_item *items)
{
	return write_event(handle, what, activity, count, items);
}

/* The related activity would be an item of its own behind the event, which no session of ours carries yet. */
static NTSTATUS NTAPI nt_EtwWriteTransfer(u64 handle, const struct descriptor *what, const void *activity, const void *related, ULONG count,
					  const struct data_item *items)
{
	(void)related;
	return write_event(handle, what, activity, count, items);
}

static NTSTATUS NTAPI nt_EtwWriteEx(u64 handle, const struct descriptor *what, u64 filter, ULONG flags, const void *activity,
				    const void *related, ULONG count, const struct data_item *items)
{
	(void)filter;
	(void)flags;
	(void)related;
	return write_event(handle, what, activity, count, items);
}

/* ---- The activity that a thread works for ---- */

enum { ACTIVITY_GET = 1, ACTIVITY_SET, ACTIVITY_CREATE, ACTIVITY_SWAP, ACTIVITY_CREATE_AND_SET };

static NTSTATUS NTAPI nt_EtwActivityIdControl(ULONG what, u8 *id)
{
	const PETHREAD thread = gb_ps_current_thread();
	struct gb_ke_thread *kt = thread ? gb_ps_thread_ke(thread) : NULL;
	u8 before[GUID_BYTES] = { };

	if (!id || what < ACTIVITY_GET || what > ACTIVITY_CREATE_AND_SET)
		return STATUS_INVALID_PARAMETER;
	if (kt)
		memcpy(before, kt->activity, sizeof(before));
	switch (what) {
	case ACTIVITY_CREATE:
		generate_random_guid(id);
		return STATUS_SUCCESS;
	case ACTIVITY_CREATE_AND_SET: /* gives the old one back */
		if (kt)
			generate_random_guid(kt->activity);
		break;
	case ACTIVITY_SET:
		if (kt)
			memcpy(kt->activity, id, sizeof(kt->activity));
		return STATUS_SUCCESS;
	case ACTIVITY_SWAP:
		if (kt)
			memcpy(kt->activity, id, sizeof(kt->activity));
		break;
	default:
		break;
	}
	memcpy(id, before, sizeof(before));
	return STATUS_SUCCESS;
}

/* ---- ---- */

int gb_etw_drivers_init(void)
{
	queue = alloc_ordered_workqueue("gb_etw", WQ_MEM_RECLAIM);
	return queue ? 0 : -ENOMEM;
}

/* The drivers are gone. */
void gb_etw_drivers_exit(void)
{
	struct workqueue_struct *q = queue;
	struct provider *p;
	unsigned long id;

	if (!q)
		return;
	xa_for_each(&providers, id, p)
		remove(p);
	queue = NULL;
	destroy_workqueue(q);
	xa_destroy(&providers);
	rcu_barrier();
}

static const struct nt_export_entry exports[] = {
	{ "EtwRegister", (void *)nt_EtwRegister },
	{ "EtwUnregister", (void *)nt_EtwUnregister },
	{ "EtwSetInformation", (void *)nt_EtwSetInformation },
	{ "EtwEventEnabled", (void *)nt_EtwEventEnabled },
	{ "EtwProviderEnabled", (void *)nt_EtwProviderEnabled },
	{ "EtwWrite", (void *)nt_EtwWrite },
	{ "EtwWriteTransfer", (void *)nt_EtwWriteTransfer },
	{ "EtwWriteEx", (void *)nt_EtwWriteEx },
	{ "EtwActivityIdControl", (void *)nt_EtwActivityIdControl },
};

const struct gb_export_table gb_etw_drivers_export_table = GB_EXPORT_TABLE(exports);
