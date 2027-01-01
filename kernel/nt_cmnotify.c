// SPDX-License-Identifier: GPL-2.0-only
/*
 * What programs hear of devices that come and go: CM_Register_Notification and RegisterDeviceNotification.
 *
 * For each registration cfgmgr32.dll opens \Device\DeviceApi\CMNotify and sends its filter: the interfaces of a class, a device that
 * the program has open, or the devices themselves. It gets a name of the Windows Notification Facility (nt_wnf.c) back and waits
 * there. When something has happened, it fetches the notices. A program that has a device open is asked before the device stops, so
 * it can close it, or refuse.
 *
 * https://learn.microsoft.com/windows/win32/api/cfgmgr32/nf-cfgmgr32-cm_register_notification
 * https://learn.microsoft.com/windows/win32/api/cfgmgr32/ne-cfgmgr32-cm_notify_action
 */
#include <linux/completion.h>
#include <linux/jiffies.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/version.h>
#include <linux/workqueue.h>

#include "linux_compat.h"
#include "nt_cmnotify.h"
#include "nt_devnode.h"
#include "driver_host.h"
#include "nt_exports.h"
#include "nt_file.h"
#include "nt_ob.h"
#include "nt_wnf.h"

#define REGISTER        0x00470800U
#define FETCH           0x00470804U
#define ANSWER          0x00470808U
#define UNREGISTER      0x0047080cU

#define MAX_WAITING     512U     /* notices that a program did not fetch */
#define BYTES_PER_NOTICE 0x1040U /* so much room Windows offers in the signal */
#define ANSWER_SECONDS  30U

/* PLUGPLAY_EVENT_CATEGORY */
enum category {
	TARGET_DEVICE = 1,
	INTERFACE = 2,
	DEVICE_FOUND = 4,
	DEVICE_REMOVED = 10,
	DEVICE_STARTED = 11,
};

/* CM_NOTIFY_FILTER_TYPE */
enum filter_type { BY_INTERFACE, BY_HANDLE, BY_DEVICE };
#define ALL_CLASSES     1U /* CM_NOTIFY_FILTER_FLAG_ALL_INTERFACE_CLASSES */
#define ALL_DEVICES     2U /* CM_NOTIFY_FILTER_FLAG_ALL_DEVICE_INSTANCES */

#define PNP_EVENT(number) { 0xcb3a4000U + (number), 0x46f0U, 0x11d0U, { 0xb0, 0x8f, 0x00, 0x60, 0x97, 0x13, 0x05, 0x3f } }
static const GUID interface_came = PNP_EVENT(4), interface_went = PNP_EVENT(5);
static const GUID device_found = PNP_EVENT(0xa), device_started = PNP_EVENT(9);
static const GUID device_removed = { 0x724edd6dU, 0xc531U, 0x4682U, { 0x9a, 0x79, 0xa8, 0xf5, 0x8d, 0x10, 0xf6, 0xc2 } };
static const GUID target_events[] = {
	[GB_PNP_QUERY_REMOVE]     = PNP_EVENT(6),
	[GB_PNP_REMOVE_CANCELLED] = PNP_EVENT(7),
	[GB_PNP_REMOVE_COMPLETE]  = PNP_EVENT(8),
	[GB_PNP_REMOVE_PENDING]   = PNP_EVENT(0xd),
};

/* As Windows 11 sends it. One follows the other without a gap. */
struct notice {
	u32 bytes;
	u8 wants_answer, may_refuse;
	u16 reserved;
	u32 category;
	GUID event;
	u32 type; /* enum filter_type: how @about looks */
	u32 reserved2;
	u8 about[]; /* the class and the link of an interface, a struct about_target, or the name of a device */
} __packed;
static_assert(sizeof(struct notice) == 0x24);

/* The rest of a CM_NOTIFY_EVENT_DATA about a device that the program has open. Only the events of a driver itself fill it. */
struct about_target {
	GUID event;
	s32 name_offset;
	u32 bytes;
} __packed;

/* What the program sends when it has dealt with a notice that wants an answer */
struct answer {
	u32 refuses;
	u32 who; /* PNP_VETO_TYPE */
};

/* What cfgmgr32.dll sends, also the one for 32-bit programs: the path of the program and the CM_NOTIFY_FILTER */
struct registration {
	WCHAR program[260];
	u32 bytes, flags, type, reserved;
	union {
		GUID class;
		u64 handle;
		WCHAR device[200];
	};
};
static_assert(sizeof(struct registration) == 936);

struct question {
	unsigned int open; /* programs that did not answer yet */
	struct completion answered;
	struct gb_pnp_veto *veto;
	bool refused;
};

struct entry {
	struct list_head list;
	struct question *question; /* NULL: nobody waits for an answer, or not any more */
	struct notice notice;
};

struct filter {
	enum filter_type type;
	bool all;
	GUID class;
	PDEVICE_OBJECT target; /* the device at the bottom: it stays when the drivers above it stop and start again */
	char device[GB_DEVNODE_NAME];
	char program[GB_DEVNODE_NAME];
};

struct gb_cmnotify {
	struct list_head node;
	struct mutex turn; /* one request after the other */
	struct gb_wnf_source source;
	struct filter *filter;
	struct list_head waiting, asked; /* not fetched yet; fetched and not answered */
	u32 count;
	u32 signals, signal; /* the last signal, and the one that the program did not take yet */
	bool news, publish, lost, closed;
};

static DEFINE_SPINLOCK(lock);
static LIST_HEAD(listeners);
static bool stopping;

/* ---- The signal: something can be fetched ---- */

/* WNF takes a mutex, so nobody goes there with the lock held. When a registration has ended meanwhile, WNF does not find it. */
static void publish_runs(struct work_struct *work)
{
	struct gb_cmnotify *l, *found;
	struct gb_wnf_source source;
	unsigned long flags;

	(void)work;
	do {
		found = NULL;
		spin_lock_irqsave(&lock, flags);
		list_for_each_entry(l, &listeners, node)
			if (l->publish) {
				found = l;
				found->publish = false;
				source = found->source;
				break;
			}
		spin_unlock_irqrestore(&lock, flags);
		if (found)
			gb_wnf_source_publish(&source);
		cond_resched();
	} while (found);
}

static DECLARE_WORK(publish_work, publish_runs);

static void has_news_locked(struct gb_cmnotify *l)
{
	l->news = true;
	if (l->signal)
		return;
	l->publish = true;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(7, 0, 0)
	queue_work(system_dfl_wq, &publish_work);
#else
	queue_work(system_unbound_wq, &publish_work);
#endif
}

static struct gb_cmnotify *find_locked(u64 name)
{
	struct gb_cmnotify *l;

	list_for_each_entry(l, &listeners, node)
		if (l->source.name == name)
			return l;
	return NULL;
}

/* The signal says how much room the program should have for the notices. */
static bool peek_signal(u64 name, void *out, u32 capacity, u32 *out_len, u32 *stamp)
{
	struct gb_cmnotify *l;
	struct entry *e;
	unsigned long flags;
	bool ready = false;
	u32 bytes = sizeof(u32);

	if (capacity < sizeof(u32))
		return false;
	spin_lock_irqsave(&lock, flags);
	l = find_locked(name);
	if (l && l->news && !l->signal) {
		list_for_each_entry(e, &l->waiting, list)
			bytes += e->notice.bytes;
		bytes = max(bytes, l->count * BYTES_PER_NOTICE);
		memcpy(out, &bytes, sizeof(bytes));
		*out_len = sizeof(bytes);
		if (!++l->signals)
			l->signals = 1;
		*stamp = l->signal = l->signals;
		l->news = l->publish = false;
		ready = true;
	}
	spin_unlock_irqrestore(&lock, flags);
	return ready;
}

/* From now on the next notice gives a signal again. */
static bool take_signal(u64 name, u32 stamp)
{
	struct gb_cmnotify *l;
	unsigned long flags;
	bool taken;

	spin_lock_irqsave(&lock, flags);
	l = find_locked(name);
	taken = l && l->signal && l->signal == stamp;
	if (taken)
		l->signal = 0;
	spin_unlock_irqrestore(&lock, flags);
	return taken;
}

static const struct gb_wnf_source_ops signal_ops = { .peek = peek_signal, .consume = take_signal };

/* ---- Notices ---- */

/* @who: PNP_VETO_TYPE, when the program refuses */
static void answer_locked(struct entry *e, u32 who, const char *program)
{
	struct question *q = e->question;

	e->question = NULL;
	if (!q)
		return;
	if (who && !q->refused) {
		q->refused = true;
		q->veto->by = who;
		strscpy(q->veto->name, program, sizeof(q->veto->name));
	}
	if (!--q->open)
		complete(&q->answered);
}

static void tell_locked(struct gb_cmnotify *l, const struct notice *notice, struct question *question)
{
	struct entry *e = l->count < MAX_WAITING ? kmalloc(offsetof(struct entry, notice) + notice->bytes, GFP_ATOMIC) : NULL;

	if (!e) {
		l->lost = true; /* the program hears that something is missing */
		has_news_locked(l);
		return;
	}
	memcpy(&e->notice, notice, notice->bytes);
	e->question = question;
	if (question)
		question->open++;
	list_add_tail(&e->list, &l->waiting);
	l->count++;
	has_news_locked(l);
}

static struct notice *new_notice(enum category category, enum filter_type type, const GUID *event, size_t room, gfp_t gfp)
{
	struct notice *notice = kzalloc(sizeof(*notice) + room, gfp);

	if (!notice)
		return NULL;
	notice->bytes = (u32)(sizeof(*notice) + room);
	notice->category = category;
	notice->type = type;
	notice->event = *event;
	return notice;
}

static size_t bytes_of_name(const char *name)
{
	return (strlen(name) + 1) * sizeof(WCHAR);
}

static void write_name(u8 *to, const char *name)
{
	do {
		put_unaligned_le16((u8)*name, to);
		to += sizeof(WCHAR);
	} while (*name++);
}

/* Called with the lock of the interfaces held */
void gb_cmnotify_interface(const GUID *class, const char *link, bool is_there)
{
	struct notice *notice;
	struct gb_cmnotify *l;
	unsigned long flags;

	if (!class || !link || !*link)
		return;
	notice = new_notice(INTERFACE, BY_INTERFACE, is_there ? &interface_came : &interface_went, sizeof(*class) + bytes_of_name(link),
			    GFP_ATOMIC);
	if (!notice)
		return;
	memcpy(notice->about, class, sizeof(*class));
	write_name(notice->about + sizeof(*class), link);
	if (!strncmp(link, "\\??\\", 4))
		put_unaligned_le16('\\', notice->about + sizeof(GUID) + sizeof(WCHAR)); /* \\?\ for programs */
	spin_lock_irqsave(&lock, flags);
	list_for_each_entry(l, &listeners, node)
		if (l->filter->type == BY_INTERFACE && (l->filter->all || !memcmp(&l->filter->class, class, sizeof(*class))))
			tell_locked(l, notice, NULL);
	spin_unlock_irqrestore(&lock, flags);
	kfree(notice);
}

/* win32kfull.sys waits for this state and sends WM_DEVICECHANGE with DBT_DEVNODES_CHANGED to all windows. */
void gb_cmnotify_devices_changed(void)
{
	static const u64 devnodes_changed = 0x0096003da3bc0875ULL; /* WNF_PNPA_DEVNODES_CHANGED */

	gb_wnf_update_kernel(&devnodes_changed, NULL, 0, NULL, 0, 0, false);
}

void gb_cmnotify_device(const char *device, enum gb_cm_device_event event)
{
	static const struct {
		enum category category;
		const GUID *event;
	} kinds[] = {
		[GB_CM_DEVICE_FOUND] = { DEVICE_FOUND, &device_found },
		[GB_CM_DEVICE_STARTED] = { DEVICE_STARTED, &device_started },
		[GB_CM_DEVICE_REMOVED] = { DEVICE_REMOVED, &device_removed },
	};
	struct notice *notice;
	struct gb_cmnotify *l;
	unsigned long flags;

	if (!device || !*device)
		return;
	notice = new_notice(kinds[event].category, BY_DEVICE, kinds[event].event, bytes_of_name(device), GFP_KERNEL);
	if (!notice)
		return;
	write_name(notice->about, device);
	spin_lock_irqsave(&lock, flags);
	list_for_each_entry(l, &listeners, node)
		if (l->filter->type == BY_DEVICE && (l->filter->all || !strcasecmp(l->filter->device, device)))
			tell_locked(l, notice, NULL);
	spin_unlock_irqrestore(&lock, flags);
	kfree(notice);
	gb_cmnotify_devices_changed();
}

/* Nobody waits any more: who did not answer in time has nothing against it. */
static void give_up_locked(struct question *q)
{
	struct gb_cmnotify *l;
	struct entry *e;

	list_for_each_entry(l, &listeners, node) {
		list_for_each_entry(e, &l->waiting, list)
			if (e->question == q)
				e->question = NULL;
		list_for_each_entry(e, &l->asked, list)
			if (e->question == q)
				e->question = NULL;
	}
}

NTSTATUS gb_cmnotify_target(PDEVICE_OBJECT pdo, enum gb_pnp_target_event event, struct gb_pnp_veto *veto)
{
	static const struct about_target nothing = { .name_offset = -1 };
	const bool asks = event == GB_PNP_QUERY_REMOVE;
	struct question q = { .veto = veto };
	struct notice *notice = new_notice(TARGET_DEVICE, BY_HANDLE, &target_events[event], sizeof(nothing), GFP_KERNEL);
	struct gb_cmnotify *l;
	unsigned long flags;
	bool wait;

	if (!notice)
		return STATUS_INSUFFICIENT_RESOURCES;
	memcpy(notice->about, &nothing, sizeof(nothing));
	notice->may_refuse = asks;
	notice->wants_answer = asks || event == GB_PNP_REMOVE_PENDING; /* nobody waits for the second: it changes nothing any more */
	init_completion(&q.answered);
	spin_lock_irqsave(&lock, flags);
	list_for_each_entry(l, &listeners, node)
		if (l->filter->type == BY_HANDLE && l->filter->target == pdo)
			tell_locked(l, notice, asks ? &q : NULL);
	wait = q.open;
	spin_unlock_irqrestore(&lock, flags);
	kfree(notice);
	if (!wait)
		return STATUS_SUCCESS;
	wait_for_completion_timeout(&q.answered, secs_to_jiffies(ANSWER_SECONDS));
	spin_lock_irqsave(&lock, flags);
	give_up_locked(&q);
	spin_unlock_irqrestore(&lock, flags);
	return q.refused ? STATUS_UNSUCCESSFUL : STATUS_SUCCESS;
}

/* ---- Registrations ---- */

size_t gb_cmnotify_size(void)
{
	return sizeof(struct gb_cmnotify);
}

/* It is a part of the File object, and goes with that. */
struct gb_cmnotify *gb_cmnotify_create(void *storage)
{
	struct gb_cmnotify *l = storage;

	INIT_LIST_HEAD(&l->node);
	INIT_LIST_HEAD(&l->waiting);
	INIT_LIST_HEAD(&l->asked);
	mutex_init(&l->turn);
	return l;
}

static void free_filter(struct filter *f)
{
	if (f && f->target)
		gb_ob_dereference(f->target);
	kfree(f);
}

static void free_entries(struct list_head *entries)
{
	struct entry *e, *next;

	list_for_each_entry_safe(e, next, entries, list)
		kfree(e);
}

/* False when there is no registration */
static bool end_registration(struct gb_cmnotify *l, bool closes)
{
	LIST_HEAD(old);
	struct filter *filter;
	struct entry *e;
	unsigned long flags;
	bool was;

	spin_lock_irqsave(&lock, flags);
	l->closed |= closes;
	was = !list_empty(&l->node);
	list_del_init(&l->node);
	list_splice_tail_init(&l->waiting, &old);
	list_splice_tail_init(&l->asked, &old);
	list_for_each_entry(e, &old, list)
		answer_locked(e, 0, NULL);
	filter = l->filter;
	l->filter = NULL;
	l->count = l->signal = 0;
	l->news = l->publish = l->lost = false;
	spin_unlock_irqrestore(&lock, flags);
	free_entries(&old);
	free_filter(filter);
	return was;
}

void gb_cmnotify_close(struct gb_cmnotify *l)
{
	if (l)
		end_registration(l, true);
}

void gb_cmnotify_free(struct gb_cmnotify *l)
{
	if (!l)
		return;
	end_registration(l, true);
	if (l->source.name)
		gb_wnf_source_delete(&l->source);
}

void gb_cmnotify_exit(void)
{
	struct gb_cmnotify *l;
	unsigned long flags;

	do {
		spin_lock_irqsave(&lock, flags);
		stopping = true;
		l = list_first_entry_or_null(&listeners, struct gb_cmnotify, node);
		spin_unlock_irqrestore(&lock, flags);
		if (l)
			end_registration(l, true);
	} while (l);
	cancel_work_sync(&publish_work);
}

static NTSTATUS wants_target(struct filter *f, const struct registration *r)
{
	HANDLE handle = (HANDLE)(uintptr_t)r->handle;
	PDEVICE_OBJECT device;
	PVOID file;
	NTSTATUS st;

	if (r->flags || !handle)
		return STATUS_INVALID_PARAMETER;
	if (gb_ob_is_kernel_handle(handle))
		return STATUS_INVALID_HANDLE;
	st = gb_ob_reference_by_handle(handle, gb_io_file_object_type, &file, NULL);
	if (!NT_SUCCESS(st))
		return st;
	/* The file itself is not held, or the program could not close it when it is asked to. */
	device = gb_file_reference_device(file);
	gb_ob_dereference(file);
	if (device) {
		f->target = gb_host_reference_stack(device, true);
		gb_ob_dereference(device);
	}
	return STATUS_SUCCESS;
}

/* False when the text does not end within @room */
static bool read_text(const WCHAR *text, size_t room, char *to, size_t size)
{
	UNICODE_STRING string = { .Buffer = (WCHAR *)text };
	size_t chars = 0;

	while (chars < room && text[chars])
		chars++;
	string.Length = string.MaximumLength = (USHORT)(chars * sizeof(WCHAR));
	to[0] = '\0';
	return chars < room && (!chars || gb_utf16_to_ascii(&string, to, size) > 0);
}

static NTSTATUS wants_device(struct filter *f, const struct registration *r)
{
	if (r->flags == ALL_DEVICES) {
		f->all = true;
		return memchr_inv(r->device, 0, sizeof(r->device)) ? STATUS_INVALID_PARAMETER : STATUS_SUCCESS;
	}
	if (r->flags || !read_text(r->device, ARRAY_SIZE(r->device), f->device, sizeof(f->device)))
		return STATUS_INVALID_PARAMETER;
	return f->device[0] && gb_devnode_exists(f->device) ? STATUS_SUCCESS : STATUS_OBJECT_NAME_NOT_FOUND;
}

static NTSTATUS wants_interfaces(struct filter *f, const struct registration *r)
{
	f->all = r->flags == ALL_CLASSES;
	f->class = r->class;
	return r->flags > ALL_CLASSES || (f->all && memchr_inv(&r->class, 0, sizeof(r->class))) ? STATUS_INVALID_PARAMETER : STATUS_SUCCESS;
}

static NTSTATUS read_filter(const void __user *in, u32 len, struct filter *f)
{
	struct registration *r;
	NTSTATUS st;

	if (len != sizeof(*r))
		return STATUS_INVALID_PARAMETER;
	r = memdup_user(in, len);
	if (IS_ERR(r))
		return PTR_ERR(r) == -ENOMEM ? STATUS_NO_MEMORY : STATUS_ACCESS_VIOLATION;
	f->type = r->type;
	read_text(r->program, ARRAY_SIZE(r->program), f->program, sizeof(f->program));
	if (r->bytes != sizeof(*r) - offsetof(struct registration, bytes) || r->reserved)
		st = STATUS_INVALID_PARAMETER;
	else if (r->type == BY_INTERFACE)
		st = wants_interfaces(f, r);
	else if (r->type == BY_HANDLE)
		st = wants_target(f, r);
	else if (r->type == BY_DEVICE)
		st = wants_device(f, r);
	else
		st = STATUS_INVALID_PARAMETER;
	kfree(r);
	return st;
}

/* ---- Requests ---- */

/* Where an answer and its IO_STATUS_BLOCK go. They are written together, when nothing can fail any more. */
struct reply {
	struct gb_wnf_output data, status;
};

static NTSTATUS pin_reply(struct reply *r, const u64 *a, u32 bytes)
{
	if (!gb_wnf_pin_output(&r->data, a[8], bytes))
		return STATUS_ACCESS_VIOLATION;
	if (!gb_wnf_pin_output(&r->status, a[4], sizeof(IO_STATUS_BLOCK))) {
		gb_wnf_release_output(&r->data, NULL);
		return STATUS_ACCESS_VIOLATION;
	}
	if (a[8] < a[4] + sizeof(IO_STATUS_BLOCK) && a[4] < a[8] + bytes) {
		gb_wnf_release_output(&r->data, NULL);
		gb_wnf_release_output(&r->status, NULL);
		return STATUS_INVALID_PARAMETER;
	}
	return STATUS_SUCCESS;
}

static void write_reply(struct reply *r, const void *data, u32 bytes)
{
	const IO_STATUS_BLOCK status = { .Information = bytes };

	gb_wnf_release_output(&r->data, data);
	gb_wnf_release_output(&r->status, data ? &status : NULL);
}

static NTSTATUS register_listener(struct gb_cmnotify *l, const u64 *a, struct filter *filter)
{
	struct reply reply = {};
	struct gb_wnf_source source;
	unsigned long flags;
	NTSTATUS st;

	if ((u32)a[9] < sizeof(source.name))
		return STATUS_BUFFER_TOO_SMALL;
	st = pin_reply(&reply, a, sizeof(source.name));
	if (!NT_SUCCESS(st))
		return st;
	st = gb_wnf_source_create(&source, sizeof(u32), &signal_ops);
	if (NT_SUCCESS(st)) {
		spin_lock_irqsave(&lock, flags);
		if (stopping || l->closed) {
			st = STATUS_INVALID_HANDLE;
		} else if (!list_empty(&l->node)) {
			st = STATUS_ALREADY_REGISTERED;
		} else {
			l->source = source;
			l->filter = filter;
			list_add_tail(&l->node, &listeners);
		}
		spin_unlock_irqrestore(&lock, flags);
		if (!NT_SUCCESS(st))
			gb_wnf_source_delete(&source);
	}
	write_reply(&reply, NT_SUCCESS(st) ? &source.name : NULL, sizeof(source.name));
	return st;
}

/* How many of the notices fit into @room, and the bytes that they need with the number before them */
static u32 how_many_locked(const struct gb_cmnotify *l, u32 room, u32 *bytes)
{
	const struct entry *e;
	u32 count = 0;

	*bytes = sizeof(u32);
	list_for_each_entry(e, &l->waiting, list) {
		if (*bytes + e->notice.bytes > room)
			break;
		*bytes += e->notice.bytes;
		count++;
	}
	return count;
}

/* Takes @count notices from the list and writes them one behind the other. Some stay until they are answered. */
static void take_locked(struct gb_cmnotify *l, u32 count, u8 *to, struct list_head *old)
{
	memcpy(to, &count, sizeof(count));
	to += sizeof(count);
	l->count -= count;
	while (count--) {
		struct entry *e = list_first_entry(&l->waiting, struct entry, list);

		memcpy(to, &e->notice, e->notice.bytes);
		to += e->notice.bytes;
		list_move_tail(&e->list, e->notice.wants_answer ? &l->asked : old);
	}
}

static NTSTATUS fetch(struct gb_cmnotify *l, const u64 *a, u64 *info)
{
	const u32 room = min_t(u32, (u32)a[9], PAGE_SIZE);
	struct reply reply = {};
	LIST_HEAD(old);
	unsigned long flags;
	u32 count, bytes = 0, signal = 0;
	NTSTATUS st = STATUS_SUCCESS;
	u8 *data;

	spin_lock_irqsave(&lock, flags);
	count = how_many_locked(l, room, &bytes);
	if (l->closed || list_empty(&l->node)) {
		st = STATUS_INVALID_HANDLE;
	} else if (l->lost) {
		l->lost = false;
		if (l->count)
			has_news_locked(l);
		st = STATUS_BUFFER_OVERFLOW;
	} else if (!count) {
		st = l->count ? STATUS_BUFFER_TOO_SMALL : room <= sizeof(u32) ? STATUS_INVALID_PARAMETER : STATUS_SUCCESS;
	}
	spin_unlock_irqrestore(&lock, flags);
	if (!NT_SUCCESS(st))
		return st;
	data = kmalloc(bytes, GFP_KERNEL);
	if (!data)
		return STATUS_INSUFFICIENT_RESOURCES;
	st = pin_reply(&reply, a, bytes);
	if (!NT_SUCCESS(st))
		goto out;
	spin_lock_irqsave(&lock, flags);
	if (l->closed || list_empty(&l->node)) { /* closed meanwhile; otherwise only new ones come behind the others */
		st = STATUS_INVALID_HANDLE;
	} else {
		take_locked(l, count, data, &old);
		if (l->count) {
			has_news_locked(l);
		} else {
			l->news = false;
			signal = l->signal;
		}
	}
	spin_unlock_irqrestore(&lock, flags);
	write_reply(&reply, NT_SUCCESS(st) ? data : NULL, bytes);
	if (NT_SUCCESS(st)) {
		*info = bytes;
		if (signal)
			gb_wnf_source_clear(&l->source, signal);
	}
out:
	free_entries(&old);
	kfree(data);
	return st;
}

/* The program answers in the order in which it fetched the notices. */
static NTSTATUS take_answer(struct gb_cmnotify *l, const void __user *in, u32 len)
{
	struct answer answer;
	struct entry *e;
	unsigned long flags;

	if (len != sizeof(answer))
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(&answer, in, sizeof(answer)))
		return STATUS_ACCESS_VIOLATION;
	spin_lock_irqsave(&lock, flags);
	e = list_empty(&l->node) ? NULL : list_first_entry_or_null(&l->asked, struct entry, list);
	if (e) {
		list_del(&e->list);
		answer_locked(e, answer.refuses ? answer.who ?: GB_PNP_OBJECTION_PROGRAM : 0, l->filter->program);
	}
	spin_unlock_irqrestore(&lock, flags);
	kfree(e);
	return e ? STATUS_SUCCESS : STATUS_INVALID_DEVICE_REQUEST;
}

NTSTATUS gb_cmnotify_ioctl(struct gb_cmnotify *l, const u64 *a, u64 *info, bool *published)
{
	const void __user *in = u64_to_user_ptr(a[6]);
	const u32 code = a[5], len = a[7], size = a[9];
	struct filter *filter;
	NTSTATUS st;

	if (a[2])
		return STATUS_NOT_SUPPORTED;
	if ((len && !access_ok(in, len)) || (size && !access_ok(u64_to_user_ptr(a[8]), size)))
		return STATUS_ACCESS_VIOLATION;
	mutex_lock(&l->turn);
	switch (code) {
	case REGISTER:
		filter = kzalloc(sizeof(*filter), GFP_KERNEL);
		st = filter ? read_filter(in, len, filter) : STATUS_INSUFFICIENT_RESOURCES;
		if (NT_SUCCESS(st))
			st = register_listener(l, a, filter);
		if (!NT_SUCCESS(st))
			free_filter(filter);
		else
			*info = sizeof(u64);
		*published = NT_SUCCESS(st);
		break;
	case UNREGISTER:
		if (len || size)
			st = STATUS_INVALID_PARAMETER;
		else
			st = end_registration(l, false) ? STATUS_SUCCESS : STATUS_INVALID_HANDLE;
		if (NT_SUCCESS(st) && l->source.name)
			gb_wnf_source_delete(&l->source);
		break;
	case FETCH:
		st = fetch(l, a, info);
		*published = NT_SUCCESS(st);
		break;
	case ANSWER:
		st = take_answer(l, in, len);
		break;
	default:
		st = STATUS_INVALID_DEVICE_REQUEST;
	}
	mutex_unlock(&l->turn);
	return st;
}
