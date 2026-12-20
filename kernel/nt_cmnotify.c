// SPDX-License-Identifier: GPL-2.0-only
/*
 * DeviceApi CMNotify. A registration belongs to the File object, so handle
 * duplication and last close have the same semantics as other NT I/O.
 * Interface notifications cover transitions after registration. Enumerating
 * already active interfaces remains the separate CMApi operation.
 *
 * https://learn.microsoft.com/windows/win32/api/cfgmgr32/nf-cfgmgr32-cm_register_notification
 * https://learn.microsoft.com/windows/win32/api/cfgmgr32/ne-cfgmgr32-cm_notify_action
 */
#include <linux/ktime.h>
#include <linux/list.h>
#include <linux/math64.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/refcount.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/version.h>
#include <linux/workqueue.h>

#include "nt_cm.h"
#include "nt_cmnotify.h"
#include "nt_exports.h"
#include "nt_file.h"
#include "nt_ke.h"
#include "nt_ob.h"
#include "nt_wnf.h"

#define CM_REGISTER     0x00470800U
#define CM_GET          0x00470804U
#define CM_REPLY        0x00470808U
#define CM_UNREGISTER   0x0047080cU
#define CM_MAX_WATCHES  256U
#define CM_SLOTS        16U
#define CM_WNF_EVENT_HINT_STRIDE 0x1040U

/*
 * Standard WDK PnP device interface event GUIDs (wdmguid.h) and
 * PLUGPLAY_EVENT_CATEGORY::DeviceInterfaceChangeEvent (= 2).
 */
static const GUID cm_guid_iface_arrival = {
	0xcb3a4004U, 0x46f0U, 0x11d0U,
	{ 0xb0, 0x8f, 0x00, 0x60, 0x97, 0x13, 0x05, 0x3f }
};

static const GUID cm_guid_iface_removal = {
	0xcb3a4005U, 0x46f0U, 0x11d0U,
	{ 0xb0, 0x8f, 0x00, 0x60, 0x97, 0x13, 0x05, 0x3f }
};

/*
 * Packed CMNotify 0x00470804 event record (following the leading u32 EventCount).
 * Records in a multi-event batch are tightly packed with no inter-record padding.
 */
struct cm_pnp_record {
	u32  record_size;               /* +0x00: 52 + sym_utf16_bytes_with_nul */
	u32  sync_flags;                /* +0x04: 0 (async) */
	u32  category;                  /* +0x08: 2 (DeviceInterfaceChangeEvent) */
	GUID event_guid;                /* +0x0c: ARRIVAL or REMOVAL GUID */
	u64  reserved;                  /* +0x1c: 0 */
	GUID class_guid;                /* +0x24: InterfaceClassGuid */
	WCHAR link[GLASSBONE_MAX_NAME]; /* +0x34: NUL-terminated UTF-16LE link */
} __packed;

static_assert(offsetof(struct cm_pnp_record, event_guid) == 0x0c);
static_assert(offsetof(struct cm_pnp_record, reserved) == 0x1c);
static_assert(offsetof(struct cm_pnp_record, class_guid) == 0x24);
static_assert(offsetof(struct cm_pnp_record, link) == 0x34);

struct cm_record {
	u32 stamp, bytes;
	struct cm_pnp_record body;
};

struct cm_selector {
	u32 filter_type;
	GUID class_id;
	bool all_classes;
	bool all_instances;
};

struct gb_cmnotify {
	struct list_head node;
	struct mutex operations;
	struct gb_wnf_source source;
	u32 head, queued, sequence;
	u32 wnf_seq, wnf_stamp;
	struct cm_selector selector;
	bool closed, kick, overflow, notify_pending;
	struct cm_record records[CM_SLOTS];
};

static DEFINE_SPINLOCK(cm_lock);
static LIST_HEAD(cm_watches);
static unsigned int cm_count;
static bool cm_stopping;

/* WNF takes a mutex. Carry only the unique name and scope past the spinlock.
 * If close or unregister wins, WNF no longer finds this source. */
static void cm_publish(struct work_struct *work)
{
	struct gb_cmnotify *watch;
	struct gb_wnf_source source;
	unsigned long flags;

	for (;;) {
		bool found = false;

		spin_lock_irqsave(&cm_lock, flags);
		list_for_each_entry(watch, &cm_watches, node) {
			if (!watch->kick)
				continue;
			watch->kick = false;
			found = true;
			source = watch->source;
			list_move_tail(&watch->node, &cm_watches);
			break;
		}
		spin_unlock_irqrestore(&cm_lock, flags);
		if (!found)
			return;
		gb_wnf_source_publish(&source);
		cond_resched();
	}
}
static DECLARE_WORK(cm_work, cm_publish);

static void cm_kick_work(void)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(7, 0, 0)
	queue_work(system_dfl_wq, &cm_work);
#else
	queue_work(system_unbound_wq, &cm_work);
#endif
}

/* WNF holds its mutex when accessing this queue. No producer, detach or
 * worker path enters WNF with cm_lock held. Lookup uses a fresh name on
 * every registration, including re-registration of an existing File.
 * WNF carries the 4-byte buffer-size hint (queued * 0x1040); CM_GET owns
 * draining packed event records from watch->records[]. */
static bool cm_source_peek(u64 name, void *out, u32 capacity, u32 *out_len, u32 *stamp)
{
	struct gb_cmnotify *watch;
	unsigned long flags;
	bool ready = false;

	if (capacity < sizeof(u32))
		return false;

	spin_lock_irqsave(&cm_lock, flags);
	list_for_each_entry(watch, &cm_watches, node) {
		u32 total_bytes = sizeof(u32), hint, i;

		if (watch->source.name != name)
			continue;
		if (!watch->notify_pending || !watch->queued || watch->wnf_stamp)
			break;
		for (i = 0; i < watch->queued; i++)
			total_bytes += watch->records[(watch->head + i) % CM_SLOTS].bytes;
		hint = max_t(u32, watch->queued * CM_WNF_EVENT_HINT_STRIDE, total_bytes);
		memcpy(out, &hint, sizeof(hint));
		if (!++watch->wnf_seq)
			++watch->wnf_seq;
		watch->wnf_stamp = watch->wnf_seq;
		watch->notify_pending = false;
		watch->kick = false;
		*out_len = sizeof(hint);
		*stamp = watch->wnf_stamp;
		ready = true;
		break;
	}
	spin_unlock_irqrestore(&cm_lock, flags);
	return ready;
}

/* Acknowledging a WNF delivery clears only the in-flight WNF publication so
 * subsequent changes can publish. Live queued records stay until CM_GET reads
 * them or the registration detaches. */
static bool cm_source_consume(u64 name, u32 stamp)
{
	struct gb_cmnotify *watch;
	unsigned long flags;
	bool taken = false;

	spin_lock_irqsave(&cm_lock, flags);
	list_for_each_entry(watch, &cm_watches, node) {
		if (watch->source.name != name)
			continue;
		if (!watch->wnf_stamp || watch->wnf_stamp != stamp)
			break;
		watch->wnf_stamp = 0;
		taken = true;
		break;
	}
	spin_unlock_irqrestore(&cm_lock, flags);
	return taken;
}

static const struct gb_wnf_source_ops cm_source_ops = {
	.peek = cm_source_peek,
	.consume = cm_source_consume,
};

size_t gb_cmnotify_size(void)
{
	return sizeof(struct gb_cmnotify);
}

/* Tail of the zero-initialized File object. It is reclaimed with the File
 * even on forced module teardown, where Ob skips individual destructors. */
struct gb_cmnotify *gb_cmnotify_create(void *storage)
{
	struct gb_cmnotify *watch = storage;

	INIT_LIST_HEAD(&watch->node);
	mutex_init(&watch->operations);
	return watch;
}

static void cm_detach_locked(struct gb_cmnotify *watch)
{
	if (!list_empty(&watch->node)) {
		if (unlikely(gb_trace_session))
			pr_info_ratelimited("glassbone[cmnotify]: detach all=%d queued=%u overflow=%d\n",
					    watch->selector.all_classes, watch->queued, watch->overflow);
		list_del_init(&watch->node);
		cm_count--;
	}
	watch->head = watch->queued = watch->sequence = 0;
	watch->wnf_seq = watch->wnf_stamp = 0;
	watch->kick = watch->overflow = watch->notify_pending = false;
}

void gb_cmnotify_close(struct gb_cmnotify *watch)
{
	unsigned long flags;

	if (!watch)
		return;
	spin_lock_irqsave(&cm_lock, flags);
	watch->closed = true;
	cm_detach_locked(watch);
	spin_unlock_irqrestore(&cm_lock, flags);
}

static void gb_devquery_exit(void);
static void gb_swdevice_exit(void);
static void gb_devquery_on_interface(const GUID *guid, const char *link, bool arrival);

void gb_cmnotify_exit(void)
{
	struct gb_cmnotify *watch, *tmp;
	unsigned long flags;

	spin_lock_irqsave(&cm_lock, flags);
	cm_stopping = true;
	list_for_each_entry_safe(watch, tmp, &cm_watches, node)
		cm_detach_locked(watch);
	spin_unlock_irqrestore(&cm_lock, flags);
	cancel_work_sync(&cm_work);
	gb_devquery_exit();
	gb_swdevice_exit();
}

static void cm_release_source(struct gb_cmnotify *watch)
{
	if (watch->source.name)
		gb_wnf_source_delete(&watch->source);
}

void gb_cmnotify_free(struct gb_cmnotify *watch)
{
	if (!watch)
		return;
	gb_cmnotify_close(watch);
	cm_release_source(watch);
}

/* Internal CMNotify-only fanout (no DevQuery workqueue kick). Used directly by
 * SwDevice paths that synchronously call dq_notify_object_change() so live
 * DevQuery subscribers never receive duplicate ADD/REMOVE notifications. */
static void cm_notify_interface_only(const GUID *guid, const char *link, bool arrival)
{
	struct gb_cmnotify *watch;
	struct cm_pnp_record rec = {};
	unsigned long flags;
	unsigned int matched = 0, dropped = 0;
	bool kick = false;
	u32 chars, i, bytes;

	if (!guid || !link || !*link)
		return;
	chars = strnlen(link, ARRAY_SIZE(rec.link));
	if (chars >= ARRAY_SIZE(rec.link))
		return;
	bytes = (u32)(offsetof(struct cm_pnp_record, link) + (chars + 1U) * sizeof(WCHAR));
	rec.record_size = bytes;
	rec.sync_flags = 0U;
	rec.category = 2U; /* DeviceInterfaceChangeEvent */
	rec.event_guid = arrival ? cm_guid_iface_arrival : cm_guid_iface_removal;
	rec.reserved = 0ULL;
	rec.class_guid = *guid;
	for (i = 0; i < chars; ++i)
		rec.link[i] = (u8)link[i];
	/* Present Win32 \\?\ device-namespace prefix matching native Windows CMNotify. */
	if (chars >= 4U && rec.link[0] == '\\' && rec.link[1] == '?' &&
	    rec.link[2] == '?' && rec.link[3] == '\\')
		rec.link[1] = '\\';
	rec.link[chars] = 0;

	spin_lock_irqsave(&cm_lock, flags);
	list_for_each_entry(watch, &cm_watches, node) {
		struct cm_record *record;

		if (watch->selector.filter_type != 0 ||
		    (!watch->selector.all_classes &&
		     memcmp(&watch->selector.class_id, guid, sizeof(*guid))))
			continue;
		if (!++watch->sequence)
			++watch->sequence;
		if (watch->queued == CM_SLOTS) {
			/* Preserve the oldest queued records. Report the gap on
			 * CM_GET and wake subscribers if no WNF signal is ready. */
			watch->overflow = true;
			watch->notify_pending = true;
			if (!watch->wnf_stamp) {
				watch->kick = true;
				kick = true;
			}
			dropped++;
			continue;
		}
		record = &watch->records[(watch->head + watch->queued) % CM_SLOTS];
		record->stamp = watch->sequence;
		record->bytes = bytes;
		memcpy(&record->body, &rec, bytes);
		watch->queued++;
		watch->notify_pending = true;
		if (!watch->wnf_stamp) {
			watch->kick = true;
			kick = true;
		}
		matched++;
	}
	if (kick)
		cm_kick_work();
	spin_unlock_irqrestore(&cm_lock, flags);
	if (unlikely(gb_trace_session) && (matched || dropped))
		pr_info_ratelimited("glassbone[cmnotify]: interface arrival=%d watchers=%u dropped=%u\n",
				    arrival, matched, dropped);
}

/* Called under the interface registry lock. No user access, driver callback,
 * allocations or sleeping here. Detach before draining work on release.
 */
void gb_cmnotify_interface(const GUID *guid, const char *link, bool arrival)
{
	if (!guid || !link || !*link)
		return;
	cm_notify_interface_only(guid, link, arrival);
	gb_devquery_on_interface(guid, link, arrival);
}

/* CM_GET owns draining queued records from watch->records[], including while a
 * WNF delivery is in flight. Output format: [u32 EventCount] followed by
 * EventCount tightly packed struct cm_pnp_record entries. Empty queue returns
 * STATUS_SUCCESS with info=4 and EventCount=0 when out_len >= 5. */
static NTSTATUS cm_get(struct gb_cmnotify *watch, const u64 *a, u64 *info, bool *published)
{
	struct gb_wnf_output output = {}, status = {};
	IO_STATUS_BLOCK iosb = { .Pointer = NULL };
	u32 out_cap = (u32)a[9];
	u32 max_batch = min_t(u32, out_cap, (u32)PAGE_SIZE);
	u8 *wire = NULL;
	unsigned long flags;
	u32 bytes = 0, count = 0, first_stamp = 0, clear_wnf_stamp = 0;
	bool kick = false, empty_zero = false;
	NTSTATUS st = STATUS_SUCCESS;

	wire = kmalloc(PAGE_SIZE, GFP_KERNEL);
	if (!wire)
		return STATUS_INSUFFICIENT_RESOURCES;

	spin_lock_irqsave(&cm_lock, flags);
	if (watch->closed || list_empty(&watch->node)) {
		st = STATUS_INVALID_HANDLE;
	} else if (watch->overflow) {
		watch->overflow = false;
		if (watch->queued) {
			watch->notify_pending = true;
			if (!watch->wnf_stamp) {
				watch->kick = true;
				kick = true;
			}
		}
		st = STATUS_BUFFER_OVERFLOW;
	} else if (!watch->queued) {
		if (out_cap <= sizeof(u32)) {
			st = STATUS_INVALID_PARAMETER;
		} else {
			u32 zero = 0U;

			memcpy(wire, &zero, sizeof(zero));
			bytes = sizeof(zero);
			empty_zero = true;
		}
	} else {
		const struct cm_record *first = &watch->records[watch->head];
		u32 pos = sizeof(u32);

		first_stamp = first->stamp;
		if (out_cap < sizeof(u32) + first->bytes) {
			st = STATUS_BUFFER_TOO_SMALL;
		} else {
			while (count < watch->queued) {
				const struct cm_record *rec =
					&watch->records[(watch->head + count) % CM_SLOTS];

				if (pos + rec->bytes > max_batch)
					break;
				memcpy(wire + pos, &rec->body, rec->bytes);
				pos += rec->bytes;
				count++;
			}
			memcpy(wire, &count, sizeof(count));
			bytes = pos;
		}
	}
	spin_unlock_irqrestore(&cm_lock, flags);

	if (kick)
		cm_kick_work();
	if (!NT_SUCCESS(st)) {
		kfree(wire);
		return st;
	}
	if (!gb_wnf_pin_output(&output, a[8], bytes)) {
		kfree(wire);
		return STATUS_ACCESS_VIOLATION;
	}
	if (!gb_wnf_pin_output(&status, a[4], sizeof(iosb))) {
		st = STATUS_ACCESS_VIOLATION;
	} else if (a[8] < a[4] + sizeof(iosb) && a[4] < a[8] + bytes) {
		st = STATUS_INVALID_PARAMETER;
	} else if (empty_zero) {
		*info = bytes;
		iosb.Information = bytes;
		*published = true;
	} else {
		spin_lock_irqsave(&cm_lock, flags);
		if (watch->closed || list_empty(&watch->node)) {
			st = STATUS_INVALID_HANDLE;
		} else if (watch->queued < count ||
			   watch->records[watch->head].stamp != first_stamp) {
			st = STATUS_NO_MORE_ENTRIES;
		} else {
			watch->head = (watch->head + count) % CM_SLOTS;
			watch->queued -= count;
			if (watch->queued || watch->overflow) {
				watch->notify_pending = true;
				if (!watch->wnf_stamp) {
					watch->kick = true;
					kick = true;
				}
			} else {
				watch->notify_pending = false;
				clear_wnf_stamp = watch->wnf_stamp;
			}
			*info = bytes;
			iosb.Information = bytes;
			*published = true;
		}
		spin_unlock_irqrestore(&cm_lock, flags);
	}
	gb_wnf_release_output(&output, *published ? wire : NULL);
	gb_wnf_release_output(&status, *published ? &iosb : NULL);
	kfree(wire);
	if (clear_wnf_stamp)
		gb_wnf_source_clear(&watch->source, clear_wnf_stamp);
	if (kick)
		cm_kick_work();
	return st;
}

static NTSTATUS cm_register(struct gb_cmnotify *watch, const struct cm_selector *selector,
			    const u64 *a, u64 *info, bool *published)
{
	struct gb_wnf_output output = {}, status = {};
	IO_STATUS_BLOCK iosb = { .Pointer = NULL };
	struct gb_wnf_source source;
	unsigned long flags;
	NTSTATUS st;

	if ((u32)a[9] < sizeof(source.name))
		return STATUS_BUFFER_TOO_SMALL;
	if (!gb_wnf_pin_output(&output, a[8], sizeof(source.name)))
		return STATUS_ACCESS_VIOLATION;
	if (!gb_wnf_pin_output(&status, a[4], sizeof(iosb))) {
		st = STATUS_ACCESS_VIOLATION;
		goto unpin;
	}
	if (a[8] < a[4] + sizeof(iosb) && a[4] < a[8] + sizeof(source.name)) {
		st = STATUS_INVALID_PARAMETER;
		goto unpin;
	}
	st = gb_wnf_source_create(&source, sizeof(u32), &cm_source_ops);
	if (!NT_SUCCESS(st))
		goto unpin;

	spin_lock_irqsave(&cm_lock, flags);
	if (cm_stopping || watch->closed)
		st = STATUS_INVALID_HANDLE;
	else if (!list_empty(&watch->node))
		st = STATUS_ALREADY_REGISTERED;
	else if (cm_count >= CM_MAX_WATCHES)
		st = STATUS_INSUFFICIENT_RESOURCES;
	else {
		watch->source = source;
		watch->selector = *selector;
		list_add_tail(&watch->node, &cm_watches);
		cm_count++;
	}
	spin_unlock_irqrestore(&cm_lock, flags);
	if (!NT_SUCCESS(st)) {
		gb_wnf_source_delete(&source);
		goto unpin;
	}
	*info = sizeof(source.name);
	iosb.Information = *info;
	gb_wnf_release_output(&output, &source.name);
	gb_wnf_release_output(&status, &iosb);
	*published = true;
	return STATUS_SUCCESS;

unpin:
	gb_wnf_release_output(&output, NULL);
	gb_wnf_release_output(&status, NULL);
	return st;
}

/* x64 cfgmgr32 registration places the 416-byte public CM_NOTIFY_FILTER after
 * a 520-byte (MAX_PATH WCHAR) process image path prefix. Only the validated
 * filter selector survives the call.
 * https://learn.microsoft.com/windows/win32/api/cfgmgr32/ns-cfgmgr32-cm_notify_filter
 */
struct cm_registration {
	WCHAR image_path[260];
	struct {
		u32 bytes, flags, type, reserved;
		union {
			GUID class_id;
			u64 handle;
			WCHAR instance[200];
		} target;
	} filter;
};

static_assert(sizeof(struct cm_registration) == 936);
static_assert(offsetof(struct cm_registration, filter.target) == 536);

static NTSTATUS cm_parse_filter(const void __user *in, u32 len, struct cm_selector *selector)
{
	struct cm_registration *request;
	NTSTATUS st = STATUS_SUCCESS;

	if (len != sizeof(*request))
		return STATUS_INVALID_PARAMETER;
	request = memdup_user(in, len);
	if (IS_ERR(request))
		return PTR_ERR(request) == -ENOMEM ? STATUS_NO_MEMORY : STATUS_ACCESS_VIOLATION;
	if (request->filter.bytes != sizeof(request->filter) || request->filter.reserved ||
	    request->filter.type > 2) {
		st = STATUS_INVALID_PARAMETER;
	} else if (request->filter.type == 1) {
		/* CM_NOTIFY_FILTER_TYPE_DEVICEHANDLE */
		if (request->filter.flags || !request->filter.target.handle) {
			st = STATUS_INVALID_PARAMETER;
		} else {
			HANDLE dev_h = (HANDLE)(uintptr_t)request->filter.target.handle;
			PVOID fobj = NULL;

			if (gb_ob_is_kernel_handle(dev_h)) {
				st = STATUS_INVALID_HANDLE;
			} else {
				st = gb_ob_reference_by_handle(dev_h, gb_io_file_object_type,
							       &fobj, NULL);
				if (NT_SUCCESS(st)) {
					gb_ob_dereference(fobj);
					selector->filter_type = 1;
				}
			}
		}
	} else if (request->filter.type == 2) {
		/* CM_NOTIFY_FILTER_TYPE_DEVICEINSTANCE */
		if (request->filter.flags == 2) {
			/* CM_NOTIFY_FILTER_FLAG_ALL_DEVICE_INSTANCES */
			if (memchr_inv(request->filter.target.instance, 0,
				       sizeof(request->filter.target.instance))) {
				st = STATUS_INVALID_PARAMETER;
			} else {
				selector->filter_type = 2;
				selector->all_instances = true;
			}
		} else if (request->filter.flags == 0) {
			char inst_a[204];
			size_t i;

			for (i = 0; i < ARRAY_SIZE(request->filter.target.instance) &&
				    request->filter.target.instance[i]; i++)
				inst_a[i] = request->filter.target.instance[i] < 0x80U
					    ? (char)request->filter.target.instance[i]
					    : '?';
			if (i == ARRAY_SIZE(request->filter.target.instance)) {
				st = STATUS_INVALID_PARAMETER;
			} else {
				inst_a[i] = '\0';
				if (!inst_a[0] ||
				    (!gb_pnp_validate_dev_instance(inst_a) &&
				     !gb_swdevice_exists(inst_a)))
					st = STATUS_OBJECT_NAME_NOT_FOUND;
				else
					selector->filter_type = 2;
			}
		} else {
			st = STATUS_INVALID_PARAMETER;
		}
	} else if (request->filter.flags > 1 ||
		   (request->filter.flags && memchr_inv(&request->filter.target.class_id,
							0, sizeof(GUID)))) {
		st = STATUS_INVALID_PARAMETER;
	} else {
		selector->filter_type = 0;
		selector->all_classes = request->filter.flags == 1;
		selector->class_id = request->filter.target.class_id;
	}
	kfree_sensitive(request);
	return st;
}

static atomic_t gb_cmnotify_trace_budget = ATOMIC_INIT(0);

NTSTATUS gb_cmnotify_ioctl(struct gb_cmnotify *watch, ACCESS_MASK grant, const u64 *a,
			   u64 *info, bool *published)
{
	const void __user *in = u64_to_user_ptr(a[6]);
	void __user *out = u64_to_user_ptr(a[8]);
	u32 code = a[5], len = a[7], size = a[9];
	struct cm_selector selector = {};
	unsigned long flags;
	NTSTATUS st;

	if (a[2]) {
		st = STATUS_NOT_SUPPORTED;
		goto done;
	}
	if ((len && !access_ok(in, len)) || (size && !access_ok(out, size))) {
		st = STATUS_ACCESS_VIOLATION;
		goto done;
	}
	/* These IOCTLs encode FILE_ANY_ACCESS. The File reference and
	 * any completion event grant have already been checked by nt_file.c. */
	mutex_lock(&watch->operations);
	switch (code) {
	case CM_REGISTER:
		st = cm_parse_filter(in, len, &selector);
		if (NT_SUCCESS(st))
			st = cm_register(watch, &selector, a, info, published);
		break;
	case CM_UNREGISTER:
		if (len || size) {
			st = STATUS_INVALID_PARAMETER;
			break;
		}
		spin_lock_irqsave(&cm_lock, flags);
		if (watch->closed || list_empty(&watch->node))
			st = STATUS_INVALID_HANDLE;
		else {
			cm_detach_locked(watch);
			st = STATUS_SUCCESS;
		}
		spin_unlock_irqrestore(&cm_lock, flags);
		if (NT_SUCCESS(st))
			cm_release_source(watch);
		break;
	case CM_GET:
		st = cm_get(watch, a, info, published);
		break;
	case CM_REPLY:
		/* No synchronous query-remove events are pending yet. */
		st = STATUS_INVALID_PARAMETER;
		break;
	default:
		st = STATUS_INVALID_DEVICE_REQUEST;
	}
	mutex_unlock(&watch->operations);
done:
	if (unlikely(gb_trace_session)) {
		if (atomic_inc_return(&gb_cmnotify_trace_budget) <= 80 || !NT_SUCCESS(st))
			pr_info("glassbone[cmnotify]: pid=%d comm=%s ioctl=%x grant=%x ftype=%u all=%d/%d guid={%pUl} in=%u out=%u -> %08x bytes=%llu\n",
				task_pid_nr(current), current->comm, code, grant,
				selector.filter_type, selector.all_classes ? 1 : 0,
				selector.all_instances ? 1 : 0, &selector.class_id,
				len, size, (u32)st, *info);
	}
	return st;
}

/* ============================================================================
 * DeviceApi DevQuery (\Device\DeviceApi\Dev\Query)
 *
 * Clean-room Ring-0 implementation of the Windows DevQuery kernel device
 * protocol (public devquery.h / devquerydef.h / devpropdef.h + [MS-RPCE] 2.2.6
 * NDR64 Type Serialization v2):
 *   - 0x00470000 (METHOD_BUFFERED): create query from NDR64 serialized params;
 *     returns 16B { next_ioctl=0x00470007, next_buffer_size, reserved=0 }.
 *   - 0x00470007 (METHOD_NEITHER): drain packed NDR64 DEV_QUERY_RESULT_ACTION_DATA
 *     records (Add/Update/Remove + final DevQueryStateEnumCompleted) prefixed by
 *     16B reply header + 64B NDR64 Common Header.
 *   - 0x00470008 (METHOD_BUFFERED): wait for live UpdateResults notifications
 *     (pends with STATUS_PENDING until a PnP transition or close/cancel).
 *   - 0x0047000c (METHOD_BUFFERED): close/cancel query.
 * ============================================================================ */

#define DQ_PATH                     "\\Device\\DeviceApi\\Dev\\Query"
#define DQ_IOCTL_CREATE             0x00470000U
#define DQ_IOCTL_GET_RESULT         0x00470007U
#define DQ_IOCTL_WAIT               0x00470008U
#define DQ_IOCTL_CLOSE              0x0047000cU

#define DQ_OBJ_DEVICE_INTERFACE     1U
#define DQ_OBJ_DEVICE_CONTAINER     2U
#define DQ_OBJ_DEVICE               3U
#define DQ_OBJ_DEVICE_IFACE_CLASS   4U
#define DQ_OBJ_DEVICE_INSTALL_CLASS 7U

#define DQ_FLAG_UPDATE_RESULTS      0x00000001U
#define DQ_FLAG_ALL_PROPERTIES      0x00000002U

#define DQ_ACTION_STATE_CHANGE      0ULL
#define DQ_ACTION_ADD               1ULL
#define DQ_ACTION_UPDATE            2ULL
#define DQ_ACTION_REMOVE            3ULL

#define DQ_STATE_ENUM_COMPLETED     1ULL
#define DQ_STATE_CLOSED             3ULL

#define DQ_OP_MODIFIER_NOT               0x00010000U
#define DQ_OP_MODIFIER_IGNORE_CASE       0x00020000U
#define DQ_OP_NONE                       0x00000000U
#define DQ_OP_EXISTS                     0x00000001U
#define DQ_OP_EQUALS                     0x00000002U
#define DQ_OP_GREATER_THAN               0x00000003U
#define DQ_OP_LESS_THAN                  0x00000004U
#define DQ_OP_GREATER_THAN_EQUALS        0x00000005U
#define DQ_OP_LESS_THAN_EQUALS           0x00000006U
#define DQ_OP_BITWISE_AND                0x00000007U
#define DQ_OP_BITWISE_OR                 0x00000008U
#define DQ_OP_BEGINS_WITH                0x00000009U
#define DQ_OP_ENDS_WITH                  0x0000000AU
#define DQ_OP_CONTAINS                   0x0000000BU
#define DQ_OP_LIST_CONTAINS              0x00001000U
#define DQ_OP_LIST_ELEMENT_BEGINS_WITH   0x00002000U
#define DQ_OP_LIST_ELEMENT_ENDS_WITH     0x00003000U
#define DQ_OP_LIST_ELEMENT_CONTAINS      0x00004000U
#define DQ_OP_AND_OPEN                   0x00100000U
#define DQ_OP_AND_CLOSE                  0x00200000U
#define DQ_OP_OR_OPEN                    0x00300000U
#define DQ_OP_OR_CLOSE                   0x00400000U
#define DQ_OP_NOT_OPEN                   0x00500000U
#define DQ_OP_NOT_CLOSE                  0x00600000U
#define DQ_OP_ARRAY_CONTAINS             0x10000000U
#define DQ_OP_MASK_EVAL                  0x00000FFFU
#define DQ_OP_MASK_LIST                  0x0000F000U
#define DQ_OP_MASK_ARRAY                 0xF0000000U

#define DQ_DEVPROP_TYPE_EMPTY            0x00000000U
#define DQ_DEVPROP_TYPE_NULL             0x00000001U
#define DQ_DEVPROP_TYPE_SBYTE            0x00000002U
#define DQ_DEVPROP_TYPE_BYTE             0x00000003U
#define DQ_DEVPROP_TYPE_INT16            0x00000004U
#define DQ_DEVPROP_TYPE_UINT16           0x00000005U
#define DQ_DEVPROP_TYPE_INT32            0x00000006U
#define DQ_DEVPROP_TYPE_UINT32           0x00000007U
#define DQ_DEVPROP_TYPE_INT64            0x00000008U
#define DQ_DEVPROP_TYPE_UINT64           0x00000009U
#define DQ_DEVPROP_TYPE_GUID             0x0000000DU
#define DQ_DEVPROP_TYPE_FILETIME         0x00000010U
#define DQ_DEVPROP_TYPE_BOOLEAN          0x00000011U
#define DQ_DEVPROP_TYPE_STRING           0x00000012U
#define DQ_DEVPROP_TYPE_DEVPROPTYPE      0x00000016U
#define DQ_DEVPROP_TYPE_ERROR            0x00000017U
#define DQ_DEVPROP_TYPE_NTSTATUS         0x00000018U
#define DQ_DEVPROP_TYPE_STRING_INDIRECT  0x00000019U
#define DQ_DEVPROP_TYPE_STRING_LIST      0x00002012U

#define DQ_MAX_REQ_PROPS            64U
#define DQ_MAX_FILTERS              64U
#define DQ_MAX_SEEN_GUIDS           64U
#define DQ_MAX_PENDING_EVENTS       32U
#define SWD_MAX_ID                  256U
#define DQ_SUGGESTED_BUF_SZ         0x00010000U
#define DQ_NDR_REF_ID               0x00020000ULL

#ifndef STATUS_CANCELLED
#define STATUS_CANCELLED            ((NTSTATUS)0xC0000120L)
#endif

static const u8 dq_ndr20_xfer_guid[16] = {
	0x04, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11,
	0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60
};

static const u8 dq_ndr64_xfer_guid[16] = {
	0x33, 0x05, 0x71, 0x71, 0xba, 0xbe, 0x37, 0x49,
	0x83, 0x19, 0xb5, 0xdb, 0xef, 0x9c, 0xcc, 0x36
};

/* Optional IOCP completion hook (provided by nt_file.c when wired) */
void __weak gb_file_post_iocp(struct gb_file *f, u64 apc_ctx, NTSTATUS st, u64 info)
{
	(void)f;
	(void)apc_ctx;
	(void)st;
	(void)info;
}

/* [MS-RPCE] 2.2.6.2 NDR64 Type Serialization v2 Common Header (64 bytes) */
static const u8 dq_ndr64_common_hdr[64] = {
	0x02, 0x10, 0x40, 0x00, 0xcc, 0xcc, 0xcc, 0xcc,
	0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
	0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
	/* TransferSyntax: NDR64 {71710533-BEBA-4937-8319-B5DBEF9CCC36} v1.0 */
	0x33, 0x05, 0x71, 0x71, 0xba, 0xbe, 0x37, 0x49,
	0x83, 0x19, 0xb5, 0xdb, 0xef, 0x9c, 0xcc, 0x36,
	0x01, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00
};

/* Standard public devpkey.h format GUIDs */
/* DEVPKEY_DeviceInterface_* {026e516e-b814-414b-83cd-856d6fef4822} */
static const GUID dq_fmtid_deviface = {
	0x026e516eU, 0xb814U, 0x414bU,
	{ 0x83, 0xcd, 0x85, 0x6d, 0x6f, 0xef, 0x48, 0x22 }
};
/* DEVPKEY_Device_IsPresent(5) / HasProblem(6) / IsRebootRequired(16) */
static const GUID dq_fmtid_dev_presence = {
	0x540b947eU, 0x8b40U, 0x45bcU,
	{ 0xa8, 0xa2, 0x6a, 0x0b, 0x89, 0x4c, 0xbd, 0xa2 }
};
/* DEVPKEY_Device_DevNodeStatus(2) / ProblemCode(3) / Parent(8) */
static const GUID dq_fmtid_dev_status = {
	0x4340a6c5U, 0x93faU, 0x4706U,
	{ 0x97, 0x2c, 0x7b, 0x64, 0x80, 0x08, 0xa5, 0xa7 }
};
/* DEVPKEY_Device_InstanceId(256) / DeviceContainer_IsConnected(55) / IsLocalMachine(70) */
static const GUID dq_fmtid_dev_inst = {
	0x78c34fc8U, 0x104aU, 0x4acaU,
	{ 0x9e, 0xa4, 0x52, 0x4d, 0x52, 0x99, 0x6e, 0x57 }
};
/* DEVPKEY_Device_ContainerId(2) / InLocalMachineContainer(4) */
static const GUID dq_fmtid_dev_container = {
	0x8c7ed206U, 0x3f8aU, 0x4827U,
	{ 0xb3, 0xab, 0xae, 0x9e, 0x1f, 0xae, 0xfc, 0x6c }
};
/* DEVPKEY_Device_EnumeratorName(24) / InstallState(36) */
static const GUID dq_fmtid_dev_prop = {
	0xa45c254eU, 0xdf1cU, 0x4efdU,
	{ 0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0 }
};
/* DEVPKEY_Device_SessionId(6) / DeviceContainer_InstallInProgress(9) /
 * DEVPKEY_Device_InstallDate(100) / FirstInstallDate(101) / LastArrivalDate(102) */
static const GUID dq_fmtid_dev_install = {
	0x83da6326U, 0x97a6U, 0x4088U,
	{ 0x94, 0x53, 0xa1, 0x92, 0x3f, 0x57, 0x3b, 0x29 }
};
/* GUID_CONTAINER_ID_BASE {00000000-0000-0000-ffff-ffffffffffff} */
static const GUID dq_guid_container_base = {
	0x00000000U, 0x0000U, 0x0000U,
	{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff }
};

static u64 dq_boot_filetime;

static u64 dq_get_install_filetime(void)
{
	u64 ft = READ_ONCE(dq_boot_filetime);

	if (unlikely(!ft)) {
		ft = div_u64(ktime_get_real_ns(), 100U) + 116444736000000000ULL;
		WRITE_ONCE(dq_boot_filetime, ft);
	}
	return ft;
}

/* Standard Ring-0 PnP device interface class GUIDs */
static const GUID dq_known_iface_guids[] = {
	/* KSCATEGORY_AUDIO {6994AD04-93EF-11D0-A3CC-00A0C9223196} */
	{ 0x6994ad04U, 0x93efU, 0x11d0U, { 0xa3, 0xcc, 0x00, 0xa0, 0xc9, 0x22, 0x31, 0x96 } },
	/* KSCATEGORY_RENDER {65E8773E-8F56-11D0-A3B9-00A0C9223196} */
	{ 0x65e8773eU, 0x8f56U, 0x11d0U, { 0xa3, 0xb9, 0x00, 0xa0, 0xc9, 0x22, 0x31, 0x96 } },
	/* KSCATEGORY_CAPTURE {65E8773D-8F56-11D0-A3B9-00A0C9223196} */
	{ 0x65e8773dU, 0x8f56U, 0x11d0U, { 0xa3, 0xb9, 0x00, 0xa0, 0xc9, 0x22, 0x31, 0x96 } },
	/* KSCATEGORY_REALTIME {EB115FFC-10C8-4964-831D-6DCB02E6F23F} */
	{ 0xeb115ffcU, 0x10c8U, 0x4964U, { 0x83, 0x1d, 0x6d, 0xcb, 0x02, 0xe6, 0xf2, 0x3f } },
	/* KSCATEGORY_TOPOLOGY {DDA54A40-1E4C-11D1-A050-405705C10000} (ksmedia.h) */
	{ 0xdda54a40U, 0x1e4cU, 0x11d1U, { 0xa0, 0x50, 0x40, 0x57, 0x05, 0xc1, 0x00, 0x00 } },
	/* KSCATEGORY_AUDIO_DEVICE {FBF6F530-07B9-11D2-A71E-0000F8004788} */
	{ 0xfbf6f530U, 0x07b9U, 0x11d2U, { 0xa7, 0x1e, 0x00, 0x00, 0xf8, 0x00, 0x47, 0x88 } },
	/* DEVINTERFACE_AUDIO_RENDER {E6327CAD-DCEC-4949-AE8A-991E976A79D2} */
	{ 0xe6327cadU, 0xdcecU, 0x4949U, { 0xae, 0x8a, 0x99, 0x1e, 0x97, 0x6a, 0x79, 0xd2 } },
	/* DEVINTERFACE_AUDIO_CAPTURE {2EEF81BE-33FA-4800-9670-1CD474972C3F} */
	{ 0x2eef81beU, 0x33faU, 0x4800U, { 0x96, 0x70, 0x1c, 0xd4, 0x74, 0x97, 0x2c, 0x3f } },
	/* DEVINTERFACE_MIDI_OUT {6DC23320-AB33-4CE4-80D4-BBB3EBBF2814} */
	{ 0x6dc23320U, 0xab33U, 0x4ce4U, { 0x80, 0xd4, 0xbb, 0xb3, 0xeb, 0xbf, 0x28, 0x14 } },
	/* GUID_DISPLAY_DEVICE_ARRIVAL {1CA05180-A699-450A-9A0C-DE4FBE3DDD89} */
	{ 0x1ca05180U, 0xa699U, 0x450aU, { 0x9a, 0x0c, 0xde, 0x4f, 0xbe, 0x3d, 0xdd, 0x89 } },
	/* GUID_DEVINTERFACE_DISPLAY_ADAPTER {5B45201D-F2F2-4F3B-85BB-30FF1F953599} */
	{ 0x5b45201dU, 0xf2f2U, 0x4f3bU, { 0x85, 0xbb, 0x30, 0xff, 0x1f, 0x95, 0x35, 0x99 } },
	/* GUID_DEVINTERFACE_MONITOR {E6F07B5F-EE97-4A90-B076-33F57BF4EAA7} */
	{ 0xe6f07b5fU, 0xee97U, 0x4a90U, { 0xb0, 0x76, 0x33, 0xf5, 0x7b, 0xf4, 0xea, 0xa7 } },
	/* GUID_DEVINTERFACE_DISK {53F56307-B6BF-11D0-94F2-00A0C91EFB8B} */
	{ 0x53f56307U, 0xb6bfU, 0x11d0U, { 0x94, 0xf2, 0x00, 0xa0, 0xc9, 0x1e, 0xfb, 0x8b } },
	/* GUID_DEVINTERFACE_VOLUME {53F5630D-B6BF-11D0-94F2-00A0C91EFB8B} */
	{ 0x53f5630dU, 0xb6bfU, 0x11d0U, { 0x94, 0xf2, 0x00, 0xa0, 0xc9, 0x1e, 0xfb, 0x8b } },
	/* GUID_DEVINTERFACE_HID {4D1E55B2-F16F-11CF-88CB-001111000030} */
	{ 0x4d1e55b2U, 0xf16fU, 0x11cfU, { 0x88, 0xcb, 0x00, 0x11, 0x11, 0x00, 0x00, 0x30 } },
	/* GUID_DEVINTERFACE_KEYBOARD {884B96C3-56EF-11D1-BC8C-00A0C91405DD} */
	{ 0x884b96c3U, 0x56efU, 0x11d1U, { 0xbc, 0x8c, 0x00, 0xa0, 0xc9, 0x14, 0x05, 0xdd } },
	/* GUID_DEVINTERFACE_MOUSE {378DE44C-56EF-11D1-BC8C-00A0C91405DD} */
	{ 0x378de44cU, 0x56efU, 0x11d1U, { 0xbc, 0x8c, 0x00, 0xa0, 0xc9, 0x14, 0x05, 0xdd } },
};

struct dq_reply_hdr {
	u32 next_ioctl;
	u32 next_buffer_size;
	u64 reserved;
} __packed;

static_assert(sizeof(struct dq_reply_hdr) == 16);

struct dq_prop_key {
	GUID fmtid;
	u32 pid;
	u32 store;
};

struct dq_filter {
	u32 op;
	GUID fmtid;
	u32 pid;
	u32 type;
	u32 val_len;
	u8 val[256];
};

struct dq_prop_val {
	GUID fmtid;
	u32 pid;
	u32 store;
	u32 type;
	u32 len;
	u8 *data;
};

struct dq_record {
	struct list_head node;
	u32 len; /* 8-byte aligned payload size (excluding 16B NDR64 private header) */
	u8 data[];
};

struct dq_live_event {
	GUID guid;
	char link[SWD_MAX_ID];
	bool arrival;
};

struct gb_devquery {
	struct list_head node;
	refcount_t refs;
	struct gb_file *owner;
	struct mutex lock;
	bool created;
	bool closed;
	bool update_results;
	bool all_props;
	u32 wire_fmt;
	u32 param_count;
	u32 object_type;
	u32 last_scanned;
	u32 last_matched;
	char target_id[SWD_MAX_ID];
	u32 req_prop_count;
	struct dq_prop_key req_props[DQ_MAX_REQ_PROPS];
	u32 filter_count;
	struct dq_filter filters[DQ_MAX_FILTERS];
	struct list_head records;
	u32 queued_records;
	u32 queued_bytes;
	bool wait_pending;
	bool wait_skip_iocp;
	PVOID wait_event;
	u64 wait_apc_ctx;
	u64 wait_iosb_ptr;
	u64 wait_out_ptr;
	u32 wait_out_len;
	struct mm_struct *wait_mm;
	struct task_struct *wait_task;
};

static DEFINE_SPINLOCK(dq_lock);
static LIST_HEAD(dq_queries);
static GUID dq_seen_guids[DQ_MAX_SEEN_GUIDS];
static u32 dq_seen_guid_count;
static struct dq_live_event dq_live_ring[DQ_MAX_PENDING_EVENTS];
static u32 dq_live_head, dq_live_count;
static bool dq_stopping;

static void dq_free_records_locked(struct gb_devquery *dq);

static void dq_put(struct gb_devquery *dq)
{
	if (!dq || !refcount_dec_and_test(&dq->refs))
		return;
	dq_free_records_locked(dq);
	if (dq->wait_event) {
		gb_ob_dereference(dq->wait_event);
		dq->wait_event = NULL;
	}
	if (dq->wait_task) {
		put_task_struct(dq->wait_task);
		dq->wait_task = NULL;
	}
	mutex_destroy(&dq->lock);
	kfree(dq);
}

static struct gb_devquery *dq_get_by_file(struct gb_file *f)
{
	struct gb_devquery *dq, *found = NULL;
	unsigned long flags;

	spin_lock_irqsave(&dq_lock, flags);
	list_for_each_entry(dq, &dq_queries, node) {
		if (dq->owner == f && refcount_inc_not_zero(&dq->refs)) {
			found = dq;
			break;
		}
	}
	spin_unlock_irqrestore(&dq_lock, flags);
	return found;
}

static void dq_write_iosb_user(u64 iosb_ptr, NTSTATUS st, u64 info)
{
	struct {
		u64 status;
		u64 information;
	} iosb;

	if (!iosb_ptr)
		return;
	iosb.status = (u64)(u32)st;
	iosb.information = info;
	if (copy_to_user(u64_to_user_ptr(iosb_ptr), &iosb, sizeof(iosb)))
		return;
}

static void dq_signal_event_handle(HANDLE ev_h)
{
	HANDLE clean_h = (HANDLE)((uintptr_t)ev_h & ~(uintptr_t)1U);
	PVOID ev_obj = NULL;

	if (!clean_h)
		return;
	if (NT_SUCCESS(gb_ob_reference_by_handle(clean_h, gb_ke_event_type, &ev_obj, NULL))) {
		gb_ke_signal_object((DISPATCHER_HEADER *)ev_obj);
		gb_ob_dereference(ev_obj);
	}
}

static void dq_complete_pended_wait_locked(struct gb_devquery *dq, NTSTATUS st,
					   u32 next_ioctl, u32 next_sz)
{
	struct dq_reply_hdr hdr = {
		.next_ioctl = next_ioctl,
		.next_buffer_size = next_sz,
		.reserved = 0,
	};
	struct {
		u64 status;
		u64 information;
	} iosb;
	u64 info = 0;
	u64 apc_ctx;
	bool skip_iocp;

	if (!dq->wait_pending)
		return;
	dq->wait_pending = false;
	apc_ctx = dq->wait_apc_ctx;
	skip_iocp = dq->wait_skip_iocp;
	if (dq->wait_mm && current->mm == dq->wait_mm) {
		if (NT_SUCCESS(st) && dq->wait_out_ptr &&
		    dq->wait_out_len >= sizeof(hdr)) {
			if (!copy_to_user(u64_to_user_ptr(dq->wait_out_ptr), &hdr, sizeof(hdr)))
				info = sizeof(hdr);
		}
		dq_write_iosb_user(dq->wait_iosb_ptr, st, info);
	} else if (dq->wait_task) {
		if (NT_SUCCESS(st) && dq->wait_out_ptr &&
		    dq->wait_out_len >= sizeof(hdr)) {
			if (access_process_vm(dq->wait_task, (unsigned long)dq->wait_out_ptr,
					      &hdr, sizeof(hdr), FOLL_WRITE) == sizeof(hdr))
				info = sizeof(hdr);
		}
		if (dq->wait_iosb_ptr) {
			iosb.status = (u64)(u32)st;
			iosb.information = info;
			access_process_vm(dq->wait_task, (unsigned long)dq->wait_iosb_ptr,
					  &iosb, sizeof(iosb), FOLL_WRITE);
		}
	}
	if (dq->wait_task) {
		put_task_struct(dq->wait_task);
		dq->wait_task = NULL;
	}
	if (!dq_stopping && dq->owner && apc_ctx != 0 && !skip_iocp)
		gb_file_post_iocp(dq->owner, apc_ctx, st, info);
	if (dq->wait_event) {
		gb_ke_signal_object((DISPATCHER_HEADER *)dq->wait_event);
		gb_ob_dereference(dq->wait_event);
		dq->wait_event = NULL;
	}
	dq->wait_skip_iocp = false;
	dq->wait_apc_ctx = 0;
	dq->wait_iosb_ptr = 0;
	dq->wait_out_ptr = 0;
	dq->wait_out_len = 0;
	dq->wait_mm = NULL;
}

static void dq_free_records_locked(struct gb_devquery *dq)
{
	struct dq_record *rec, *tmp;

	list_for_each_entry_safe(rec, tmp, &dq->records, node) {
		list_del(&rec->node);
		kvfree(rec);
	}
	dq->queued_records = 0;
	dq->queued_bytes = 0;
}

static bool dq_enqueue_record_locked(struct gb_devquery *dq, struct dq_record *rec)
{
	if (!rec)
		return false;
	list_add_tail(&rec->node, &dq->records);
	dq->queued_records++;
	dq->queued_bytes += 16U + rec->len;
	return true;
}

static struct dq_record *dq_build_state_record(u64 state)
{
	struct dq_record *rec;
	u64 *q;

	rec = kvzalloc(sizeof(*rec) + 32U, GFP_KERNEL);
	if (!rec)
		return NULL;
	INIT_LIST_HEAD(&rec->node);
	rec->len = 32U;
	q = (u64 *)rec->data;
	q[0] = DQ_NDR_REF_ID;
	q[1] = DQ_ACTION_STATE_CHANGE;
	q[2] = DQ_ACTION_STATE_CHANGE;
	q[3] = state;
	return rec;
}

static const char *swd_strip_link_prefix(const char *s)
{
	if (!s)
		return "";
	if (s[0] == '\\' && (s[1] == '\\' || s[1] == '?') &&
	    (s[2] == '?' || s[2] == '.') && s[3] == '\\')
		return s + 4;
	if (strncasecmp(s, "\\GLOBAL??\\", 10) == 0)
		return s + 10;
	if (strncasecmp(s, "\\DosDevices\\", 12) == 0)
		return s + 12;
	return s;
}

static void dq_normalize_win32_link(const char *src, char *dst, size_t cap)
{
	const char *body = swd_strip_link_prefix(src);

	if (body != src)
		snprintf(dst, cap, "\\\\?\\%s", body);
	else
		strscpy(dst, src, cap);
}

static void dq_normalize_nt_link(const char *src, char *dst, size_t cap)
{
	const char *body = swd_strip_link_prefix(src);

	if (body != src)
		snprintf(dst, cap, "\\??\\%s", body);
	else
		strscpy(dst, src, cap);
}

static bool dq_write_utf16_str(const char *src, size_t nchars, u8 *out_buf, u32 out_cap,
			       u32 *out_type, u32 *out_len)
{
	WCHAR *dst = (WCHAR *)out_buf;
	size_t i;
	u32 need;

	if (!src || nchars > 255U)
		return false;
	need = (u32)((nchars + 1U) * sizeof(WCHAR));
	if (out_cap < need)
		return false;
	for (i = 0; i < nchars; i++)
		dst[i] = (u8)src[i];
	dst[nchars] = 0;
	*out_type = DQ_DEVPROP_TYPE_STRING;
	*out_len = need;
	return true;
}

static bool dq_iface_parent_instance_id(const char *obj_id, char *out_inst, size_t cap)
{
	u8 pkey[20];
	u32 pid = 256U;
	WCHAR *wbuf;
	u32 req = 0, ptype = 0;
	NTSTATUS st;
	const char *s, *lbrace, *hash_brace = NULL;
	size_t i, n;

	if (!obj_id || !obj_id[0] || cap < 2U)
		return false;

	wbuf = kmalloc_array(SWD_MAX_ID, sizeof(WCHAR), GFP_KERNEL);
	if (wbuf) {
		memcpy(pkey, &dq_fmtid_dev_inst, 16);
		memcpy(pkey + 16, &pid, 4);
		st = gb_pnp_get_object_prop(true, obj_id, pkey, wbuf,
					    SWD_MAX_ID * sizeof(WCHAR), &req, &ptype);
		if (!NT_SUCCESS(st)) {
			char *alt = kmalloc(SWD_MAX_ID, GFP_KERNEL);

			if (alt) {
				if (obj_id[0] == '\\' && obj_id[1] == '\\' && obj_id[2] == '?' &&
				    obj_id[3] == '\\')
					dq_normalize_nt_link(obj_id, alt, SWD_MAX_ID);
				else
					dq_normalize_win32_link(obj_id, alt, SWD_MAX_ID);
				st = gb_pnp_get_object_prop(true, alt, pkey, wbuf,
							    SWD_MAX_ID * sizeof(WCHAR),
							    &req, &ptype);
				kfree(alt);
			}
		}
		if (!NT_SUCCESS(st))
			st = gb_swdevice_query_prop(true, obj_id, pkey, wbuf,
						    SWD_MAX_ID * sizeof(WCHAR), &req, &ptype);
		if (NT_SUCCESS(st) && ptype == DQ_DEVPROP_TYPE_STRING && req >= sizeof(WCHAR)) {
			size_t wlen = min_t(size_t, req / sizeof(WCHAR), SWD_MAX_ID);

			n = 0;
			for (i = 0; i < wlen && wbuf[i] && n + 1U < cap; i++)
				out_inst[n++] = wbuf[i] < 0x80U ? (char)wbuf[i] : '?';
			out_inst[n] = '\0';
			kfree(wbuf);
			if (n > 0)
				return true;
		} else {
			kfree(wbuf);
		}
	}

	/* Derive parent instance ID from \\?\BUS#DEV#INST#{guid}[\ref] -> BUS\DEV\INST.
	 * Use the LAST "#{" so SWD#MMDEVAPI#{0.0.0.00000000}.{guid1}#{iface_guid} keeps its full ID. */
	s = swd_strip_link_prefix(obj_id);
	lbrace = strrchr(s, '{');
	if (lbrace && lbrace > s && lbrace[-1] == '#')
		hash_brace = lbrace - 1;
	if (!hash_brace || hash_brace <= s)
		return false;
	n = min_t(size_t, (size_t)(hash_brace - s), cap - 1U);
	for (i = 0; i < n; i++)
		out_inst[i] = (s[i] == '#') ? '\\' : s[i];
	out_inst[n] = '\0';
	return n > 0;
}

static bool dq_fetch_object_prop(bool is_iface, const char *obj_id, const GUID *iface_guid,
				 const GUID *fmtid, u32 pid, u32 *out_type,
				 u8 *out_buf, u32 out_cap, u32 *out_len)
{
	u8 pkey[20];
	u32 req = 0, ptype = 0;
	NTSTATUS st;

	memcpy(pkey, fmtid, 16);
	memcpy(pkey + 16, &pid, 4);

	st = gb_pnp_get_object_prop(is_iface, obj_id, pkey, out_buf, out_cap, &req, &ptype);
	if (!NT_SUCCESS(st) && is_iface) {
		char alt[GLASSBONE_MAX_NAME];

		if (obj_id[0] == '\\' && obj_id[1] == '\\' && obj_id[2] == '?' &&
		    obj_id[3] == '\\')
			dq_normalize_nt_link(obj_id, alt, sizeof(alt));
		else
			dq_normalize_win32_link(obj_id, alt, sizeof(alt));
		st = gb_pnp_get_object_prop(true, alt, pkey, out_buf, out_cap, &req, &ptype);
	}
	if (NT_SUCCESS(st)) {
		*out_type = ptype;
		*out_len = min(req, out_cap);
		return true;
	}
	if (NT_SUCCESS(gb_swdevice_query_prop(is_iface, obj_id, pkey, out_buf,
					      out_cap, &req, &ptype))) {
		*out_type = ptype;
		*out_len = min(req, out_cap);
		return true;
	}

	if (is_iface) {
		/* Synthesize canonical DEVPKEY_DeviceInterface_* properties */
		if (memcmp(fmtid, &dq_fmtid_deviface, sizeof(GUID)) == 0) {
			if (pid == 3U && out_cap >= 1U) {
				/* DEVPKEY_DeviceInterface_Enabled = DEVPROP_TRUE */
				out_buf[0] = 0xFF;
				*out_type = DQ_DEVPROP_TYPE_BOOLEAN;
				*out_len = 1U;
				return true;
			}
			if (pid == 4U && iface_guid && out_cap >= sizeof(GUID)) {
				/* DEVPKEY_DeviceInterface_ClassGuid */
				memcpy(out_buf, iface_guid, sizeof(GUID));
				*out_type = DQ_DEVPROP_TYPE_GUID;
				*out_len = sizeof(GUID);
				return true;
			}
			if (pid == 5U) {
				/* DEVPKEY_DeviceInterface_ReferenceString: substring after }\ */
				const char *rb = strrchr(obj_id, '}');

				if (rb && rb[1] == '\\' && rb[2] != '\0')
					return dq_write_utf16_str(rb + 2, strlen(rb + 2),
								  out_buf, out_cap,
								  out_type, out_len);
				goto not_found;
			}
			if (pid == 6U && out_cap >= 1U) {
				/* DEVPKEY_DeviceInterface_Restricted = DEVPROP_FALSE */
				out_buf[0] = 0x00;
				*out_type = DQ_DEVPROP_TYPE_BOOLEAN;
				*out_len = 1U;
				return true;
			}
			goto not_found;
		}

		/* Windows DevQuery resolves DEVPKEY_Device_* on an interface via its parent device */
		{
			char *parent_inst = kmalloc(SWD_MAX_ID, GFP_KERNEL);

			if (parent_inst) {
				bool ok = dq_iface_parent_instance_id(obj_id, parent_inst,
								      SWD_MAX_ID) &&
					  dq_fetch_object_prop(false, parent_inst, NULL, fmtid,
							       pid, out_type, out_buf,
							       out_cap, out_len);
				kfree(parent_inst);
				if (ok)
					return true;
			}
		}
		goto not_found;
	}

	/* Synthesize DeviceInterfaceClass DefaultInterface ({14c83a99-...}, 2) */
	if (iface_guid && pid == 2U) {
		static const GUID fmt_iface_cls = {
			0x14c83a99U, 0x0b3fU, 0x44b7U,
			{ 0xbe, 0x4c, 0xa1, 0x78, 0xd3, 0x99, 0x05, 0x64 }
		};

		if (memcmp(fmtid, &fmt_iface_cls, sizeof(GUID)) == 0) {
			WCHAR *list_w = NULL;
			size_t list_bytes = 0, len_chars = 0;
			u32 need;

			if (NT_SUCCESS(gb_pnp_query_device_interfaces_utf16(iface_guid, true,
									    &list_w,
									    &list_bytes)))
				(void)gb_swdevice_append_interfaces_utf16(iface_guid, NULL, true,
									  &list_w, &list_bytes);
			if (list_w && list_bytes > sizeof(WCHAR) && list_w[0] != 0) {
				while (len_chars < list_bytes / sizeof(WCHAR) &&
				       list_w[len_chars] != 0)
					len_chars++;
				need = (u32)((len_chars + 1U) * sizeof(WCHAR));
				if (out_cap >= need) {
					memcpy(out_buf, list_w, len_chars * sizeof(WCHAR));
					((WCHAR *)out_buf)[len_chars] = 0;
					*out_type = DQ_DEVPROP_TYPE_STRING;
					*out_len = need;
					kvfree(list_w);
					return true;
				}
			}
			kvfree(list_w);
			goto not_found;
		}
	}

	/* Synthesize standard Windows PnP device / container properties if not stored explicitly */
	if (memcmp(fmtid, &dq_fmtid_dev_presence, sizeof(GUID)) == 0) {
		if (pid == 5U && out_cap >= 1U) {
			/* DEVPKEY_Device_IsPresent = DEVPROP_TRUE */
			out_buf[0] = 0xFF;
			*out_type = DQ_DEVPROP_TYPE_BOOLEAN;
			*out_len = 1U;
			return true;
		}
		if ((pid == 6U || pid == 13U || pid == 16U) && out_cap >= 1U) {
			/* DEVPKEY_Device_HasProblem / PostInstallInProgress / IsRebootRequired = FALSE */
			out_buf[0] = 0x00;
			*out_type = DQ_DEVPROP_TYPE_BOOLEAN;
			*out_len = 1U;
			return true;
		}
	} else if (memcmp(fmtid, &dq_fmtid_dev_install, sizeof(GUID)) == 0) {
		if (pid == 6U && out_cap >= sizeof(u32)) {
			/* DEVPKEY_Device_SessionId = 0 */
			u32 val = 0U;

			memcpy(out_buf, &val, sizeof(val));
			*out_type = DQ_DEVPROP_TYPE_UINT32;
			*out_len = sizeof(val);
			return true;
		}
		if (pid == 9U && out_cap >= 1U) {
			/* DEVPKEY_DeviceContainer_InstallInProgress = DEVPROP_FALSE */
			out_buf[0] = 0x00;
			*out_type = DQ_DEVPROP_TYPE_BOOLEAN;
			*out_len = 1U;
			return true;
		}
		if ((pid == 100U || pid == 101U || pid == 102U) && out_cap >= sizeof(u64)) {
			/* DEVPKEY_Device_InstallDate / FirstInstallDate / LastArrivalDate */
			u64 ft = dq_get_install_filetime();

			memcpy(out_buf, &ft, sizeof(ft));
			*out_type = DQ_DEVPROP_TYPE_FILETIME;
			*out_len = sizeof(ft);
			return true;
		}
	} else if (memcmp(fmtid, &dq_fmtid_dev_status, sizeof(GUID)) == 0) {
		if (pid == 2U && out_cap >= sizeof(u32)) {
			/* DEVPKEY_Device_DevNodeStatus */
			u32 val = 0x0180200AU;

			memcpy(out_buf, &val, sizeof(val));
			*out_type = DQ_DEVPROP_TYPE_UINT32;
			*out_len = sizeof(val);
			return true;
		}
		if (pid == 3U && out_cap >= sizeof(u32)) {
			/* DEVPKEY_Device_ProblemCode = 0 */
			u32 val = 0U;

			memcpy(out_buf, &val, sizeof(val));
			*out_type = DQ_DEVPROP_TYPE_UINT32;
			*out_len = sizeof(val);
			return true;
		}
		if (pid == 8U && strcasecmp(obj_id, "HTREE\\ROOT\\0") != 0) {
			/* DEVPKEY_Device_Parent */
			return dq_write_utf16_str("HTREE\\ROOT\\0", 12U, out_buf, out_cap,
						  out_type, out_len);
		}
		if (pid == 9U && obj_id[0]) {
			/* DEVPKEY_Device_Children (SwDevice children attached to this parent) */
			u32 creq = 0, ctype = 0;

			if (NT_SUCCESS(gb_swdevice_query_children_prop(obj_id, out_buf, out_cap,
								       &creq, &ctype))) {
				*out_type = ctype;
				*out_len = min(creq, out_cap);
				return true;
			}
		}
	} else if (memcmp(fmtid, &dq_fmtid_dev_inst, sizeof(GUID)) == 0) {
		if (pid == 256U && obj_id[0]) {
			/* DEVPKEY_Device_InstanceId */
			return dq_write_utf16_str(obj_id, strlen(obj_id), out_buf, out_cap,
						  out_type, out_len);
		}
		if ((pid == 55U || pid == 70U) && out_cap >= 1U) {
			/* DEVPKEY_DeviceContainer_IsConnected / IsLocalMachine = DEVPROP_TRUE */
			out_buf[0] = 0xFF;
			*out_type = DQ_DEVPROP_TYPE_BOOLEAN;
			*out_len = 1U;
			return true;
		}
	} else if (memcmp(fmtid, &dq_fmtid_dev_container, sizeof(GUID)) == 0) {
		if (pid == 2U && out_cap >= sizeof(GUID)) {
			/* DEVPKEY_Device_ContainerId = GUID_CONTAINER_ID_BASE */
			memcpy(out_buf, &dq_guid_container_base, sizeof(GUID));
			*out_type = DQ_DEVPROP_TYPE_GUID;
			*out_len = sizeof(GUID);
			return true;
		}
		if (pid == 4U && out_cap >= 1U) {
			/* DEVPKEY_Device_InLocalMachineContainer = DEVPROP_TRUE */
			out_buf[0] = 0xFF;
			*out_type = DQ_DEVPROP_TYPE_BOOLEAN;
			*out_len = 1U;
			return true;
		}
	} else if (memcmp(fmtid, &dq_fmtid_dev_prop, sizeof(GUID)) == 0) {
		if (pid == 24U) {
			/* DEVPKEY_Device_EnumeratorName: prefix before first '\' */
			const char *slash = strchr(obj_id, '\\');

			if (slash && slash > obj_id)
				return dq_write_utf16_str(obj_id, (size_t)(slash - obj_id),
							  out_buf, out_cap, out_type, out_len);
		} else if (pid == 36U && out_cap >= sizeof(u32)) {
			/* DEVPKEY_Device_InstallState = InstallStateInstalled (0) */
			u32 val = 0U;

			memcpy(out_buf, &val, sizeof(val));
			*out_type = DQ_DEVPROP_TYPE_UINT32;
			*out_len = sizeof(val);
			return true;
		}
	}

not_found:
	*out_type = DQ_DEVPROP_TYPE_EMPTY;
	*out_len = 0;
	return false;
}

static int dq_wstr_cmp(const WCHAR *a, size_t alen, const WCHAR *b, size_t blen, bool ci)
{
	size_t i, n = min(alen, blen);

	for (i = 0; i < n; i++) {
		WCHAR ca = a[i], cb = b[i];

		if (ci) {
			if (ca >= 'A' && ca <= 'Z')
				ca += 32;
			if (cb >= 'A' && cb <= 'Z')
				cb += 32;
		}
		if (ca != cb)
			return (ca < cb) ? -1 : 1;
	}
	if (alen != blen)
		return (alen < blen) ? -1 : 1;
	return 0;
}

static bool dq_wstr_match(u32 op, const WCHAR *hay, size_t hlen,
			  const WCHAR *ndl, size_t nlen, bool ci)
{
	size_t pos;

	switch (op) {
	case DQ_OP_EQUALS:
		return dq_wstr_cmp(hay, hlen, ndl, nlen, ci) == 0;
	case DQ_OP_GREATER_THAN:
		return dq_wstr_cmp(hay, hlen, ndl, nlen, ci) > 0;
	case DQ_OP_LESS_THAN:
		return dq_wstr_cmp(hay, hlen, ndl, nlen, ci) < 0;
	case DQ_OP_GREATER_THAN_EQUALS:
		return dq_wstr_cmp(hay, hlen, ndl, nlen, ci) >= 0;
	case DQ_OP_LESS_THAN_EQUALS:
		return dq_wstr_cmp(hay, hlen, ndl, nlen, ci) <= 0;
	case DQ_OP_BEGINS_WITH:
		return nlen <= hlen && dq_wstr_cmp(hay, nlen, ndl, nlen, ci) == 0;
	case DQ_OP_ENDS_WITH:
		return nlen <= hlen && dq_wstr_cmp(hay + (hlen - nlen), nlen, ndl, nlen, ci) == 0;
	case DQ_OP_CONTAINS:
		if (nlen == 0)
			return true;
		for (pos = 0; pos + nlen <= hlen; pos++) {
			if (dq_wstr_cmp(hay + pos, nlen, ndl, nlen, ci) == 0)
				return true;
		}
		return false;
	default:
		return false;
	}
}

static bool dq_is_signed_int_type(u32 t)
{
	u32 base = t & 0x0FFFU;

	return base == DQ_DEVPROP_TYPE_SBYTE || base == DQ_DEVPROP_TYPE_INT16 ||
	       base == DQ_DEVPROP_TYPE_INT32 || base == DQ_DEVPROP_TYPE_INT64;
}

static bool dq_read_s64(u32 t, const u8 *buf, u32 len, s64 *out)
{
	switch (t & 0x0FFFU) {
	case DQ_DEVPROP_TYPE_SBYTE:
		if (len < 1U)
			return false;
		*out = (s8)buf[0];
		return true;
	case DQ_DEVPROP_TYPE_INT16:
		if (len < 2U)
			return false;
		{
			s16 v;
			memcpy(&v, buf, sizeof(v));
			*out = v;
			return true;
		}
	case DQ_DEVPROP_TYPE_INT32:
		if (len < 4U)
			return false;
		{
			s32 v;
			memcpy(&v, buf, sizeof(v));
			*out = v;
			return true;
		}
	case DQ_DEVPROP_TYPE_INT64:
		if (len < 8U)
			return false;
		{
			s64 v;
			memcpy(&v, buf, sizeof(v));
			*out = v;
			return true;
		}
	default:
		return false;
	}
}

static bool dq_read_u64(u32 t, const u8 *buf, u32 len, u64 *out)
{
	switch (t & 0x0FFFU) {
	case DQ_DEVPROP_TYPE_BYTE:
	case DQ_DEVPROP_TYPE_SBYTE:
	case DQ_DEVPROP_TYPE_BOOLEAN:
		if (len < 1U)
			return false;
		*out = buf[0];
		return true;
	case DQ_DEVPROP_TYPE_UINT16:
	case DQ_DEVPROP_TYPE_INT16:
		if (len < 2U)
			return false;
		{
			u16 v;
			memcpy(&v, buf, sizeof(v));
			*out = v;
			return true;
		}
	case DQ_DEVPROP_TYPE_UINT32:
	case DQ_DEVPROP_TYPE_INT32:
	case DQ_DEVPROP_TYPE_DEVPROPTYPE:
	case DQ_DEVPROP_TYPE_ERROR:
	case DQ_DEVPROP_TYPE_NTSTATUS:
		if (len < 4U)
			return false;
		{
			u32 v;
			memcpy(&v, buf, sizeof(v));
			*out = v;
			return true;
		}
	case DQ_DEVPROP_TYPE_UINT64:
	case DQ_DEVPROP_TYPE_INT64:
	case DQ_DEVPROP_TYPE_FILETIME:
		if (len < 8U)
			return false;
		{
			u64 v;
			memcpy(&v, buf, sizeof(v));
			*out = v;
			return true;
		}
	default:
		return false;
	}
}

static bool dq_eval_scalar(u32 eval_op, bool ci, u32 ptype, const u8 *pbuf, u32 plen,
			   u32 ftype, const u8 *fbuf, u32 flen)
{
	u32 pbase = ptype & 0x0FFFU;
	u32 fbase = ftype ? (ftype & 0x0FFFU) : pbase;

	if ((ptype & 0xF000U) != 0)
		return eval_op == DQ_OP_EQUALS && plen == flen && memcmp(pbuf, fbuf, plen) == 0;

	if (pbase == DQ_DEVPROP_TYPE_BOOLEAN) {
		if (plen < 1U || flen < 1U)
			return false;
		if (eval_op == DQ_OP_EQUALS)
			return (pbuf[0] != 0) == (fbuf[0] != 0);
		return false;
	}

	if (pbase == DQ_DEVPROP_TYPE_STRING || pbase == DQ_DEVPROP_TYPE_STRING_INDIRECT) {
		size_t ac, bc;

		if ((plen & 1U) != 0 || (flen & 1U) != 0)
			return false;
		ac = plen / 2U;
		bc = flen / 2U;
		while (ac > 0 && ((const WCHAR *)pbuf)[ac - 1] == 0)
			ac--;
		while (bc > 0 && ((const WCHAR *)fbuf)[bc - 1] == 0)
			bc--;
		return dq_wstr_match(eval_op, (const WCHAR *)pbuf, ac,
				     (const WCHAR *)fbuf, bc, ci);
	}

	if (eval_op == DQ_OP_BITWISE_AND || eval_op == DQ_OP_BITWISE_OR) {
		u64 pv = 0, fv = 0;

		if (!dq_read_u64(ptype, pbuf, plen, &pv) ||
		    !dq_read_u64(fbase, fbuf, flen, &fv))
			return false;
		return (eval_op == DQ_OP_BITWISE_AND) ? ((pv & fv) != 0ULL) : ((pv | fv) != 0ULL);
	}

	if (eval_op >= DQ_OP_EQUALS && eval_op <= DQ_OP_LESS_THAN_EQUALS) {
		if (dq_is_signed_int_type(ptype)) {
			s64 pv = 0, fv = 0;

			if (dq_read_s64(ptype, pbuf, plen, &pv) &&
			    dq_read_s64(fbase, fbuf, flen, &fv)) {
				switch (eval_op) {
				case DQ_OP_EQUALS:              return pv == fv;
				case DQ_OP_GREATER_THAN:        return pv > fv;
				case DQ_OP_LESS_THAN:           return pv < fv;
				case DQ_OP_GREATER_THAN_EQUALS: return pv >= fv;
				case DQ_OP_LESS_THAN_EQUALS:    return pv <= fv;
				default:                        return false;
				}
			}
		} else {
			u64 pv = 0, fv = 0;

			if (dq_read_u64(ptype, pbuf, plen, &pv) &&
			    dq_read_u64(fbase, fbuf, flen, &fv)) {
				switch (eval_op) {
				case DQ_OP_EQUALS:              return pv == fv;
				case DQ_OP_GREATER_THAN:        return pv > fv;
				case DQ_OP_LESS_THAN:           return pv < fv;
				case DQ_OP_GREATER_THAN_EQUALS: return pv >= fv;
				case DQ_OP_LESS_THAN_EQUALS:    return pv <= fv;
				default:                        return false;
				}
			}
		}
	}

	if (eval_op == DQ_OP_EQUALS)
		return plen == flen && memcmp(pbuf, fbuf, plen) == 0;
	return false;
}

static bool dq_eval_string_list(u32 str_op, bool ci, const u8 *pbuf, u32 plen,
				const u8 *fbuf, u32 flen)
{
	const WCHAR *hay = (const WCHAR *)pbuf;
	const WCHAR *ndl = (const WCHAR *)fbuf;
	size_t hlen, nlen, pos = 0;

	if ((plen & 1U) != 0 || (flen & 1U) != 0)
		return false;
	hlen = plen / 2U;
	nlen = flen / 2U;
	while (nlen > 0 && ndl[nlen - 1] == 0)
		nlen--;
	while (pos < hlen) {
		size_t end = pos;

		while (end < hlen && hay[end] != 0)
			end++;
		if (end > pos && dq_wstr_match(str_op, hay + pos, end - pos, ndl, nlen, ci))
			return true;
		pos = end + 1;
	}
	return false;
}

static bool dq_eval_single_filter(const struct dq_filter *fl, bool is_iface,
				  const char *obj_id, const GUID *iface_guid)
{
	u32 eval_op = fl->op & DQ_OP_MASK_EVAL;
	u32 list_op = fl->op & DQ_OP_MASK_LIST;
	bool is_array = ((fl->op & DQ_OP_MASK_ARRAY) == DQ_OP_ARRAY_CONTAINS);
	bool neg = !!(fl->op & DQ_OP_MODIFIER_NOT);
	bool ci = !!(fl->op & DQ_OP_MODIFIER_IGNORE_CASE);
	u8 pbuf[256];
	u32 ptype = 0, plen = 0;
	bool exists, res = false;

	exists = dq_fetch_object_prop(is_iface, obj_id, iface_guid, &fl->fmtid, fl->pid,
				      &ptype, pbuf, sizeof(pbuf), &plen);

	if (eval_op == DQ_OP_EXISTS && list_op == 0 && !is_array) {
		res = exists && ptype != DQ_DEVPROP_TYPE_EMPTY && ptype != DQ_DEVPROP_TYPE_NULL;
		return neg ? !res : res;
	}

	if (!exists || ptype == DQ_DEVPROP_TYPE_EMPTY || ptype == DQ_DEVPROP_TYPE_NULL)
		return neg ? true : false;

	if (list_op != 0) {
		u32 str_op = DQ_OP_EQUALS;

		if (list_op == DQ_OP_LIST_ELEMENT_BEGINS_WITH)
			str_op = DQ_OP_BEGINS_WITH;
		else if (list_op == DQ_OP_LIST_ELEMENT_ENDS_WITH)
			str_op = DQ_OP_ENDS_WITH;
		else if (list_op == DQ_OP_LIST_ELEMENT_CONTAINS)
			str_op = DQ_OP_CONTAINS;
		else if (list_op != DQ_OP_LIST_CONTAINS)
			return neg ? true : false;

		if (ptype == DQ_DEVPROP_TYPE_STRING_LIST || ptype == DQ_DEVPROP_TYPE_STRING)
			res = dq_eval_string_list(str_op, ci, pbuf, plen, fl->val, fl->val_len);
	} else if (is_array) {
		u32 elem_op = eval_op ? eval_op : DQ_OP_EQUALS;

		if (ptype == DQ_DEVPROP_TYPE_STRING_LIST || ptype == DQ_DEVPROP_TYPE_STRING) {
			res = dq_eval_string_list(elem_op, ci, pbuf, plen, fl->val, fl->val_len);
		} else if (fl->val_len > 0 && plen >= fl->val_len && (plen % fl->val_len) == 0) {
			u32 off;

			for (off = 0; off + fl->val_len <= plen; off += fl->val_len) {
				if (dq_eval_scalar(elem_op, ci, ptype & 0x0FFFU,
						   pbuf + off, fl->val_len,
						   fl->type & 0x0FFFU, fl->val, fl->val_len)) {
					res = true;
					break;
				}
			}
		}
	} else {
		res = dq_eval_scalar(eval_op, ci, ptype, pbuf, plen,
				     fl->type, fl->val, fl->val_len);
	}

	return neg ? !res : res;
}

static bool dq_target_id_matches(const char *target_id, bool is_iface, const char *obj_id)
{
	const char *a = target_id, *b = obj_id;

	if (!a[0])
		return true;
	if (is_iface) {
		a = swd_strip_link_prefix(a);
		b = swd_strip_link_prefix(b);
	}
	return strcasecmp(a, b) == 0;
}

static bool dq_eval_filters(const struct gb_devquery *dq, bool is_iface,
			    const char *obj_id, const GUID *iface_guid)
{
	struct {
		u32 kind; /* 0=AND, 1=OR, 2=NOT */
		bool acc;
		bool has_term;
	} stk[16];
	int sp = 0;
	u32 i;

	if (!dq_target_id_matches(dq->target_id, is_iface, obj_id))
		return false;
	if (dq->filter_count == 0)
		return true;

	stk[0].kind = 0; /* implicit top-level AND */
	stk[0].acc = true;
	stk[0].has_term = false;

	for (i = 0; i < dq->filter_count; i++) {
		u32 op = dq->filters[i].op;

		if (op == DQ_OP_AND_OPEN || op == DQ_OP_OR_OPEN || op == DQ_OP_NOT_OPEN) {
			if (sp + 1 >= (int)ARRAY_SIZE(stk))
				return false;
			sp++;
			stk[sp].kind = (op == DQ_OP_AND_OPEN) ? 0U :
				       (op == DQ_OP_OR_OPEN) ? 1U : 2U;
			stk[sp].acc = (stk[sp].kind == 1U) ? false : true;
			stk[sp].has_term = false;
		} else if (op == DQ_OP_AND_CLOSE || op == DQ_OP_OR_CLOSE || op == DQ_OP_NOT_CLOSE) {
			bool val;

			if (sp <= 0)
				return false;
			val = stk[sp].has_term ? stk[sp].acc : true;
			if (stk[sp].kind == 2U)
				val = !val;
			sp--;
			if (stk[sp].kind == 1U)
				stk[sp].acc = stk[sp].has_term ? (stk[sp].acc || val) : val;
			else
				stk[sp].acc = stk[sp].has_term ? (stk[sp].acc && val) : val;
			stk[sp].has_term = true;
		} else {
			bool val = dq_eval_single_filter(&dq->filters[i], is_iface,
							 obj_id, iface_guid);

			if (stk[sp].kind == 1U)
				stk[sp].acc = stk[sp].has_term ? (stk[sp].acc || val) : val;
			else
				stk[sp].acc = stk[sp].has_term ? (stk[sp].acc && val) : val;
			stk[sp].has_term = true;
		}
	}
	return stk[0].has_term ? stk[0].acc : true;
}

static struct dq_record *dq_build_object_record(const struct gb_devquery *dq, u64 action,
						u32 obj_type, const char *obj_id,
						const GUID *iface_guid)
{
	bool is_iface = (obj_type == DQ_OBJ_DEVICE_INTERFACE);
	struct dq_prop_val *props = NULL;
	u32 prop_count = 0, i;
	size_t id_chars = strlen(obj_id);
	size_t id_wchars_nul = id_chars + 1U;
	size_t id_bytes_aligned = ALIGN(id_wchars_nul * sizeof(WCHAR), 8U);
	size_t total_len, pos;
	struct dq_record *rec = NULL;
	u8 *p;

	if (action != DQ_ACTION_REMOVE &&
	    (obj_type == DQ_OBJ_DEVICE_INTERFACE || obj_type == DQ_OBJ_DEVICE ||
	     obj_type == DQ_OBJ_DEVICE_CONTAINER || obj_type == DQ_OBJ_DEVICE_IFACE_CLASS)) {
		if (dq->all_props) {
			u8 *kbuf = kmalloc(128U * 20U, GFP_KERNEL);
			u32 req_keys = 0;

			if (kbuf) {
				NTSTATUS kst = gb_pnp_get_object_prop_keys(is_iface, obj_id,
									   kbuf, 128U * 20U,
									   &req_keys);
				if (!NT_SUCCESS(kst) && is_iface) {
					char *alt = kmalloc(SWD_MAX_ID, GFP_KERNEL);

					if (alt) {
						dq_normalize_nt_link(obj_id, alt, SWD_MAX_ID);
						kst = gb_pnp_get_object_prop_keys(true, alt, kbuf,
										  128U * 20U,
										  &req_keys);
						kfree(alt);
					}
				}
				if (!NT_SUCCESS(kst))
					kst = gb_swdevice_query_prop_keys(is_iface, obj_id,
									  kbuf, 128U * 20U,
									  &req_keys);
				if (NT_SUCCESS(kst) && req_keys >= 20U) {
					u32 nkeys = min_t(u32, req_keys / 20U, 96U);

					props = kcalloc(nkeys + 2U, sizeof(*props), GFP_KERNEL);
					if (props) {
						bool has_en = false, has_cg = false;
						u8 *scratch = kmalloc(4096, GFP_KERNEL);

						for (i = 0; scratch && i < nkeys; i++) {
							GUID f;
							u32 pid, ptype = 0, plen = 0;

							memcpy(&f, kbuf + i * 20U, 16);
							memcpy(&pid, kbuf + i * 20U + 16, 4);
							if (dq_fetch_object_prop(is_iface, obj_id,
										 iface_guid, &f,
										 pid, &ptype,
										 scratch, 4096,
										 &plen)) {
								u8 *copy = plen ?
									kmemdup(scratch, plen,
										GFP_KERNEL) : NULL;

								if (plen && !copy)
									continue;
								props[prop_count].fmtid = f;
								props[prop_count].pid = pid;
								props[prop_count].store = 0;
								props[prop_count].type = ptype;
								props[prop_count].len = plen;
								props[prop_count].data = copy;
								prop_count++;
								if (memcmp(&f, &dq_fmtid_deviface,
									   sizeof(GUID)) == 0) {
									if (pid == 3U)
										has_en = true;
									else if (pid == 4U)
										has_cg = true;
								}
							}
						}
						kfree(scratch);
						if (is_iface && !has_en) {
							u8 *vb = kmalloc(1, GFP_KERNEL);

							if (vb) {
								vb[0] = 0xFF;
								props[prop_count].fmtid = dq_fmtid_deviface;
								props[prop_count].pid = 3U;
								props[prop_count].type = DQ_DEVPROP_TYPE_BOOLEAN;
								props[prop_count].len = 1U;
								props[prop_count].data = vb;
								prop_count++;
							}
						}
						if (is_iface && !has_cg && iface_guid) {
							u8 *vb = kmalloc(16, GFP_KERNEL);

							if (vb) {
								memcpy(vb, iface_guid, 16);
								props[prop_count].fmtid = dq_fmtid_deviface;
								props[prop_count].pid = 4U;
								props[prop_count].type = DQ_DEVPROP_TYPE_GUID;
								props[prop_count].len = 16U;
								props[prop_count].data = vb;
								prop_count++;
							}
						}
					}
				} else if (is_iface) {
					props = kcalloc(2U, sizeof(*props), GFP_KERNEL);
					if (props) {
						u8 *vb1 = kmalloc(1, GFP_KERNEL);
						u8 *vb2 = iface_guid ? kmalloc(16, GFP_KERNEL) : NULL;

						if (vb1) {
							vb1[0] = 0xFF;
							props[prop_count].fmtid = dq_fmtid_deviface;
							props[prop_count].pid = 3U;
							props[prop_count].type = DQ_DEVPROP_TYPE_BOOLEAN;
							props[prop_count].len = 1U;
							props[prop_count].data = vb1;
							prop_count++;
						}
						if (vb2) {
							memcpy(vb2, iface_guid, 16);
							props[prop_count].fmtid = dq_fmtid_deviface;
							props[prop_count].pid = 4U;
							props[prop_count].type = DQ_DEVPROP_TYPE_GUID;
							props[prop_count].len = 16U;
							props[prop_count].data = vb2;
							prop_count++;
						}
					}
				}
				kfree(kbuf);
			}
		} else if (dq->req_prop_count > 0) {
			u8 *scratch = kmalloc(4096, GFP_KERNEL);

			props = kcalloc(dq->req_prop_count, sizeof(*props), GFP_KERNEL);
			if (props) {
				for (i = 0; i < dq->req_prop_count; i++) {
					u32 ptype = 0, plen = 0;

					props[prop_count].fmtid = dq->req_props[i].fmtid;
					props[prop_count].pid = dq->req_props[i].pid;
					props[prop_count].store = dq->req_props[i].store;
					if (scratch &&
					    dq_fetch_object_prop(is_iface, obj_id, iface_guid,
								 &dq->req_props[i].fmtid,
								 dq->req_props[i].pid,
								 &ptype, scratch, 4096, &plen)) {
						u8 *copy = plen ?
							kmemdup(scratch, plen, GFP_KERNEL) : NULL;

						if (!plen || copy) {
							props[prop_count].type = ptype;
							props[prop_count].len = plen;
							props[prop_count].data = copy;
						} else {
							props[prop_count].type = DQ_DEVPROP_TYPE_EMPTY;
							props[prop_count].len = 0;
							props[prop_count].data = NULL;
						}
					} else {
						props[prop_count].type = DQ_DEVPROP_TYPE_EMPTY;
						props[prop_count].len = 0;
						props[prop_count].data = NULL;
					}
					prop_count++;
				}
			}
			kfree(scratch);
		}
	}

	total_len = 0x50U + id_bytes_aligned;
	if (prop_count > 0) {
		total_len += 8U + (size_t)prop_count * 48U;
		for (i = 0; i < prop_count; i++) {
			if (props[i].len > 0 && props[i].data)
				total_len += 8U + ALIGN(props[i].len, 8U);
		}
	}

	if (total_len > (2U * 1024U * 1024U))
		goto out_free_props;

	rec = kvzalloc(sizeof(*rec) + total_len, GFP_KERNEL);
	if (!rec)
		goto out_free_props;
	INIT_LIST_HEAD(&rec->node);
	rec->len = (u32)total_len;
	p = rec->data;

	*(u64 *)(p + 0x00) = DQ_NDR_REF_ID;
	*(u64 *)(p + 0x08) = action;
	*(u64 *)(p + 0x10) = action;
	*(u64 *)(p + 0x18) = (u64)obj_type;
	*(u64 *)(p + 0x20) = DQ_NDR_REF_ID;
	*(u64 *)(p + 0x28) = (u64)prop_count;
	*(u64 *)(p + 0x30) = prop_count ? DQ_NDR_REF_ID : 0ULL;
	*(u64 *)(p + 0x38) = (u64)id_wchars_nul;
	*(u64 *)(p + 0x40) = 0ULL;
	*(u64 *)(p + 0x48) = (u64)id_wchars_nul;
	for (i = 0; i < id_chars; i++)
		((WCHAR *)(p + 0x50))[i] = (u8)obj_id[i];
	((WCHAR *)(p + 0x50))[id_chars] = 0;
	pos = 0x50U + id_bytes_aligned;

	if (prop_count > 0) {
		*(u64 *)(p + pos) = (u64)prop_count;
		pos += 8U;
		for (i = 0; i < prop_count; i++) {
			memcpy(p + pos + 0x00, &props[i].fmtid, 16);
			*(u32 *)(p + pos + 0x10) = props[i].pid;
			*(u32 *)(p + pos + 0x14) = props[i].store;
			*(u64 *)(p + pos + 0x18) = 0ULL;
			*(u32 *)(p + pos + 0x20) = props[i].type;
			*(u32 *)(p + pos + 0x24) = props[i].len;
			*(u64 *)(p + pos + 0x28) = (props[i].len && props[i].data) ?
						   DQ_NDR_REF_ID : 0ULL;
			pos += 48U;
		}
		for (i = 0; i < prop_count; i++) {
			if (props[i].len > 0 && props[i].data) {
				*(u64 *)(p + pos) = (u64)props[i].len;
				pos += 8U;
				memcpy(p + pos, props[i].data, props[i].len);
				pos += ALIGN(props[i].len, 8U);
			}
		}
	}

out_free_props:
	if (props) {
		for (i = 0; i < prop_count; i++)
			kfree(props[i].data);
		kfree(props);
	}
	return rec;
}

static bool dq_skip_ndr64_string(const u8 *buf, size_t len, size_t *pos,
				 char *out_ascii, size_t out_cap)
{
	u64 max_c, off, act;
	size_t bytes, aligned, i;

	if (*pos + 24U > len)
		return false;
	max_c = *(const u64 *)(buf + *pos);
	off = *(const u64 *)(buf + *pos + 8U);
	act = *(const u64 *)(buf + *pos + 16U);
	*pos += 24U;
	if (off != 0 || act > max_c || act > 4096ULL)
		return false;
	bytes = (size_t)act * sizeof(WCHAR);
	aligned = ALIGN(bytes, 8U);
	if (*pos + aligned > len)
		return false;
	if (out_ascii && out_cap > 1U) {
		const WCHAR *w = (const WCHAR *)(buf + *pos);
		size_t n = min_t(size_t, (size_t)act, out_cap - 1U);

		for (i = 0; i < n && w[i]; i++)
			out_ascii[i] = w[i] < 0x80U ? (char)w[i] : '?';
		out_ascii[i] = '\0';
	}
	*pos += aligned;
	return true;
}

static bool dq_skip_ndr20_string(const u8 *buf, size_t len, size_t *pos,
				 char *out_ascii, size_t out_cap)
{
	u32 max_c, off, act;
	size_t bytes, aligned, i;

	if (*pos + 12U > len)
		return false;
	max_c = *(const u32 *)(buf + *pos);
	off = *(const u32 *)(buf + *pos + 4U);
	act = *(const u32 *)(buf + *pos + 8U);
	*pos += 12U;
	if (off != 0 || act > max_c || act > 4096U)
		return false;
	bytes = (size_t)act * sizeof(WCHAR);
	aligned = ALIGN(bytes, 4U);
	if (*pos + aligned > len)
		return false;
	if (out_ascii && out_cap > 1U) {
		const WCHAR *w = (const WCHAR *)(buf + *pos);
		size_t n = min_t(size_t, (size_t)act, out_cap - 1U);

		for (i = 0; i < n && w[i]; i++)
			out_ascii[i] = w[i] < 0x80U ? (char)w[i] : '?';
		out_ascii[i] = '\0';
	}
	*pos += aligned;
	return true;
}

static NTSTATUS dq_parse_create_ndr20(struct gb_devquery *dq, const u8 *body, size_t body_len)
{
	u32 top_ref, obj_type, id_cnt, id_ptr, qflags;
	u32 param_cnt, param_ptr, req_cnt, req_ptr, flt_cnt, flt_ptr;
	size_t cur;
	u32 i;

	if (body_len < 72U)
		return STATUS_INVALID_PARAMETER;

	top_ref = *(const u32 *)(body + 0U);
	if (!top_ref)
		return STATUS_INVALID_PARAMETER;

	obj_type = *(const u32 *)(body + 20U);
	id_cnt = *(const u32 *)(body + 24U);
	id_ptr = *(const u32 *)(body + 28U);
	qflags = *(const u32 *)(body + 36U);
	param_cnt = *(const u32 *)(body + 40U);
	param_ptr = *(const u32 *)(body + 44U);
	req_cnt = *(const u32 *)(body + 48U);
	req_ptr = *(const u32 *)(body + 52U);
	flt_cnt = *(const u32 *)(body + 56U);
	flt_ptr = *(const u32 *)(body + 60U);

	if (obj_type == 0U || obj_type > 16U)
		return STATUS_INVALID_PARAMETER;

	dq->object_type = obj_type;
	dq->update_results = !!(qflags & DQ_FLAG_UPDATE_RESULTS);
	dq->all_props = !!(qflags & DQ_FLAG_ALL_PROPERTIES);
	dq->param_count = param_cnt;
	dq->target_id[0] = '\0';
	dq->req_prop_count = 0;
	dq->filter_count = 0;

	cur = 72U;

	/* 1. Optional ObjectId string / array at body+24/28 */
	if (id_ptr) {
		if (id_cnt > 0 && cur + 4U <= body_len) {
			u32 arr_cnt = *(const u32 *)(body + cur);

			cur += 4U;
			if (arr_cnt <= 256U && cur + (size_t)arr_cnt * 4U <= body_len) {
				const u32 *ptrs = (const u32 *)(body + cur);

				cur += (size_t)arr_cnt * 4U;
				for (i = 0; i < arr_cnt; i++) {
					if (!ptrs[i])
						continue;
					if (!dq_skip_ndr20_string(body, body_len, &cur,
								  i == 0 ? dq->target_id : NULL,
								  sizeof(dq->target_id)))
						break;
				}
			}
		} else {
			(void)dq_skip_ndr20_string(body, body_len, &cur,
						   dq->target_id, sizeof(dq->target_id));
		}
	}

	/* 2. Optional DEV_QUERY_PARAMETER[] at body+40/44:
	 *    DEVPROPKEY(20B) + Type(4B) + BufferSize(4B) + Buffer(4B ptr) = 32B in NDR20 */
	cur = min_t(size_t, body_len, ALIGN(cur, (size_t)4U));
	if (param_ptr && cur + 4U <= body_len) {
		u32 arr_cnt = *(const u32 *)(body + cur);
		size_t hdr_start;

		cur += 4U;
		if (arr_cnt <= 64U && cur + (size_t)arr_cnt * 32U <= body_len) {
			hdr_start = cur;
			cur += (size_t)arr_cnt * 32U;
			for (i = 0; i < arr_cnt; i++) {
				u32 bptr = *(const u32 *)(body + hdr_start + (size_t)i * 32U + 28U);

				if (bptr && cur + 4U <= body_len) {
					u32 blen = *(const u32 *)(body + cur);
					size_t actual = (size_t)min_t(u32, blen, 65536U);

					cur += 4U;
					if (cur + actual <= body_len)
						cur = min_t(size_t, body_len,
							    ALIGN(cur + actual, (size_t)4U));
				}
			}
		}
	}

	/* 3. Optional DEVPROPCOMPKEY[] at body+48/52 (28B per entry in NDR20) */
	cur = min_t(size_t, body_len, ALIGN(cur, (size_t)4U));
	if (req_ptr && cur + 4U <= body_len) {
		u32 arr_cnt = *(const u32 *)(body + cur);
		size_t hdr_start;

		cur += 4U;
		if (arr_cnt <= 256U && cur + (size_t)arr_cnt * 28U <= body_len) {
			hdr_start = cur;
			cur += (size_t)arr_cnt * 28U;
			for (i = 0; i < arr_cnt; i++) {
				const u8 *ent = body + hdr_start + (size_t)i * 28U;
				u32 loc_ptr = *(const u32 *)(ent + 24U);

				if (dq->req_prop_count < DQ_MAX_REQ_PROPS) {
					memcpy(&dq->req_props[dq->req_prop_count].fmtid, ent, 16);
					dq->req_props[dq->req_prop_count].pid =
						*(const u32 *)(ent + 16U);
					dq->req_props[dq->req_prop_count].store =
						*(const u32 *)(ent + 20U);
					dq->req_prop_count++;
				}
				if (loc_ptr && !dq_skip_ndr20_string(body, body_len, &cur, NULL, 0))
					break;
			}
		}
	}
	(void)req_cnt;

	/* 4. Optional DEVPROP_FILTER_EXPRESSION[] at body+56/60 (44B per entry in NDR20) */
	cur = min_t(size_t, body_len, ALIGN(cur, (size_t)4U));
	if (flt_ptr && cur + 4U <= body_len) {
		u32 arr_cnt = *(const u32 *)(body + cur);
		size_t hdr_start;

		cur += 4U;
		if (arr_cnt <= 256U && cur + (size_t)arr_cnt * 44U <= body_len) {
			hdr_start = cur;
			cur += (size_t)arr_cnt * 44U;
			for (i = 0; i < arr_cnt; i++) {
				const u8 *ent = body + hdr_start + (size_t)i * 44U;
				u32 fop = *(const u32 *)(ent + 0U);
				u32 loc_ptr = *(const u32 *)(ent + 28U);
				u32 ftype = *(const u32 *)(ent + 32U);
				u32 fsz = *(const u32 *)(ent + 36U);
				u32 fptr = *(const u32 *)(ent + 40U);
				struct dq_filter *fl = NULL;

				if (dq->filter_count < DQ_MAX_FILTERS) {
					fl = &dq->filters[dq->filter_count++];
					memset(fl, 0, sizeof(*fl));
					fl->op = fop;
					memcpy(&fl->fmtid, ent + 4U, 16);
					fl->pid = *(const u32 *)(ent + 20U);
					fl->type = ftype;
				}
				if (loc_ptr && !dq_skip_ndr20_string(body, body_len, &cur, NULL, 0))
					break;
				if (fptr && cur + 4U <= body_len) {
					u32 blen = *(const u32 *)(body + cur);
					size_t actual = (size_t)min_t(u32, blen, 65536U);

					cur += 4U;
					if (cur + actual <= body_len) {
						if (fl) {
							u32 cp = min_t(u32, min_t(u32, (u32)actual, fsz),
								       (u32)sizeof(fl->val));
							memcpy(fl->val, body + cur, cp);
							fl->val_len = cp;
						}
						cur = min_t(size_t, body_len,
							    ALIGN(cur + actual, (size_t)4U));
					}
				}
			}
		}
	}
	(void)flt_cnt;

	return STATUS_SUCCESS;
}

static NTSTATUS dq_parse_create_request(struct gb_devquery *dq, const u8 *buf, u32 in_len)
{
	u16 hdr_len;
	size_t body_off, body_len, cur;
	const u8 *body;
	u64 top_ref, id_ptr, param_ptr, req_ptr, flt_ptr;
	u32 id_cnt, param_cnt, req_cnt, flt_cnt, obj_type, qflags;
	u64 i;

	if (in_len < 16U || buf[1] != 0x10U)
		return STATUS_INVALID_PARAMETER;

	hdr_len = *(const u16 *)(buf + 2U);

	/* [MS-RPCE] 2.2.6.1 Type Serialization v1 (NDR20): 8B common + 8B private */
	if (buf[0] == 1U) {
		if (hdr_len < 8U || (u32)hdr_len + 8U + 72U > in_len)
			return STATUS_INVALID_PARAMETER;
		dq->wire_fmt = 1U;
		body_off = (size_t)hdr_len + 8U;
		return dq_parse_create_ndr20(dq, buf + body_off, (size_t)in_len - body_off);
	}

	/* [MS-RPCE] 2.2.6.2 Type Serialization v2 (NDR20 or NDR64 TransferSyntax @ +0x18) */
	if (buf[0] != 2U || hdr_len < 0x38U || (u32)hdr_len + 8U > in_len)
		return STATUS_INVALID_PARAMETER;

	if (memcmp(buf + 0x18U, dq_ndr20_xfer_guid, sizeof(dq_ndr20_xfer_guid)) == 0) {
		if ((u32)hdr_len + 8U + 72U > in_len)
			return STATUS_INVALID_PARAMETER;
		dq->wire_fmt = 2U;
		body_off = (size_t)hdr_len + 8U;
		return dq_parse_create_ndr20(dq, buf + body_off, (size_t)in_len - body_off);
	}

	if (memcmp(buf + 0x18U, dq_ndr64_xfer_guid, sizeof(dq_ndr64_xfer_guid)) != 0 ||
	    (u32)hdr_len + 16U + 112U > in_len)
		return STATUS_INVALID_PARAMETER;

	dq->wire_fmt = 3U;
	body_off = (size_t)hdr_len + 16U;
	body = buf + body_off;
	body_len = (size_t)in_len - body_off;

	top_ref = *(const u64 *)(body + 0U);
	if (!top_ref)
		return STATUS_INVALID_PARAMETER;

	obj_type = *(const u32 *)(body + 24U);
	id_cnt = *(const u32 *)(body + 28U);
	id_ptr = *(const u64 *)(body + 32U);
	qflags = *(const u32 *)(body + 44U);
	param_cnt = *(const u32 *)(body + 48U);
	param_ptr = *(const u64 *)(body + 56U);
	req_cnt = *(const u32 *)(body + 64U);
	req_ptr = *(const u64 *)(body + 72U);
	flt_cnt = *(const u32 *)(body + 80U);
	flt_ptr = *(const u64 *)(body + 88U);

	if (obj_type == 0U || obj_type > 16U)
		return STATUS_INVALID_PARAMETER;

	dq->object_type = obj_type;
	dq->update_results = !!(qflags & DQ_FLAG_UPDATE_RESULTS);
	dq->all_props = !!(qflags & DQ_FLAG_ALL_PROPERTIES);
	dq->param_count = param_cnt;
	dq->target_id[0] = '\0';
	dq->req_prop_count = 0;
	dq->filter_count = 0;

	cur = 112U;

	/* 1. Optional ObjectId string or string array at body+28/32 */
	if (id_ptr) {
		if (id_cnt > 0 && cur + 8U <= body_len) {
			u64 arr_cnt = *(const u64 *)(body + cur);

			cur += 8U;
			if (arr_cnt <= 256ULL && cur + (size_t)arr_cnt * 8U <= body_len) {
				const u64 *ptrs = (const u64 *)(body + cur);

				cur += (size_t)arr_cnt * 8U;
				for (i = 0; i < arr_cnt; i++) {
					if (!ptrs[i])
						continue;
					if (!dq_skip_ndr64_string(body, body_len, &cur,
								  i == 0 ? dq->target_id : NULL,
								  sizeof(dq->target_id)))
						break;
				}
			}
		} else {
			(void)dq_skip_ndr64_string(body, body_len, &cur,
						   dq->target_id, sizeof(dq->target_id));
		}
	}

	/* 2. Optional DEV_QUERY_PARAMETER[] at body+48/56:
	 *    DEVPROPKEY(20B) + Type(4B) + BufferSize(4B) + pad(4B) + Buffer(8B ptr) = 40B in NDR64 */
	cur = min_t(size_t, body_len, ALIGN(cur, (size_t)8U));
	if (param_ptr && cur + 8U <= body_len) {
		u64 arr_cnt = *(const u64 *)(body + cur);
		size_t hdr_start;

		cur += 8U;
		if (arr_cnt <= 64ULL && cur + (size_t)arr_cnt * 40U <= body_len) {
			hdr_start = cur;
			cur += (size_t)arr_cnt * 40U;
			for (i = 0; i < arr_cnt; i++) {
				u64 bptr = *(const u64 *)(body + hdr_start + (size_t)i * 40U + 32U);

				if (bptr && cur + 8U <= body_len) {
					u64 blen = *(const u64 *)(body + cur);
					size_t actual = (size_t)min_t(u64, blen, 65536ULL);

					cur += 8U;
					if (cur + actual <= body_len)
						cur = min_t(size_t, body_len,
							    ALIGN(cur + actual, (size_t)8U));
				}
			}
		}
	}

	/* 3. Optional DEVPROPCOMPKEY[] (RequestedProperties) at body+64/72 */
	cur = min_t(size_t, body_len, ALIGN(cur, (size_t)8U));
	if (req_ptr && cur + 8U <= body_len) {
		u64 arr_cnt = *(const u64 *)(body + cur);
		size_t hdr_start;

		cur += 8U;
		if (arr_cnt <= 256ULL && cur + (size_t)arr_cnt * 32U <= body_len) {
			hdr_start = cur;
			cur += (size_t)arr_cnt * 32U;
			for (i = 0; i < arr_cnt; i++) {
				const u8 *ent = body + hdr_start + (size_t)i * 32U;
				u64 loc_ptr = *(const u64 *)(ent + 24U);

				if (dq->req_prop_count < DQ_MAX_REQ_PROPS) {
					memcpy(&dq->req_props[dq->req_prop_count].fmtid, ent, 16);
					dq->req_props[dq->req_prop_count].pid =
						*(const u32 *)(ent + 16U);
					dq->req_props[dq->req_prop_count].store =
						*(const u32 *)(ent + 20U);
					dq->req_prop_count++;
				}
				if (loc_ptr && !dq_skip_ndr64_string(body, body_len, &cur, NULL, 0))
					break;
			}
		}
	}
	(void)req_cnt;

	/* 4. Optional DEVPROP_FILTER_EXPRESSION[] at body+80/88 */
	cur = min_t(size_t, body_len, ALIGN(cur, (size_t)8U));
	if (flt_ptr && cur + 8U <= body_len) {
		u64 arr_cnt = *(const u64 *)(body + cur);
		size_t hdr_start;

		cur += 8U;
		if (arr_cnt <= 256ULL && cur + (size_t)arr_cnt * 56U <= body_len) {
			hdr_start = cur;
			cur += (size_t)arr_cnt * 56U;
			for (i = 0; i < arr_cnt; i++) {
				const u8 *ent = body + hdr_start + (size_t)i * 56U;
				u32 fop = *(const u32 *)(ent + 0U);
				u64 loc_ptr = *(const u64 *)(ent + 32U);
				u32 ftype = *(const u32 *)(ent + 40U);
				u32 fsz = *(const u32 *)(ent + 44U);
				u64 fptr = *(const u64 *)(ent + 48U);
				struct dq_filter *fl = NULL;

				if (dq->filter_count < DQ_MAX_FILTERS) {
					fl = &dq->filters[dq->filter_count++];
					memset(fl, 0, sizeof(*fl));
					fl->op = fop;
					memcpy(&fl->fmtid, ent + 8U, 16);
					fl->pid = *(const u32 *)(ent + 24U);
					fl->type = ftype;
				}
				if (loc_ptr && !dq_skip_ndr64_string(body, body_len, &cur, NULL, 0))
					break;
				if (fptr && cur + 8U <= body_len) {
					u64 blen = *(const u64 *)(body + cur);
					size_t actual = (size_t)min_t(u64, blen, 65536ULL);

					cur += 8U;
					if (cur + actual <= body_len) {
						if (fl) {
							u32 cp = min_t(u32, min_t(u32, (u32)actual, fsz),
								       (u32)sizeof(fl->val));
							memcpy(fl->val, body + cur, cp);
							fl->val_len = cp;
						}
						cur = min_t(size_t, body_len,
							    ALIGN(cur + actual, (size_t)8U));
					}
				}
			}
		}
	}
	(void)flt_cnt;

	return STATUS_SUCCESS;
}

static void dq_append_unique_guid(GUID *out, u32 cap, u32 *count, const GUID *g)
{
	u32 j;

	if (*count >= cap)
		return;
	for (j = 0; j < *count; j++) {
		if (memcmp(&out[j], g, sizeof(GUID)) == 0)
			return;
	}
	out[(*count)++] = *g;
}

static void dq_collect_query_guids(const struct gb_devquery *dq, GUID *out, u32 cap, u32 *count)
{
	u32 i, n = 0;
	unsigned long flags;

	/* Include any ClassGuid mentioned in filters first, then all known + seen Ring-0 GUIDs.
	 * dq_eval_filters() applies exact boolean filter logic so OR/NOT/compound filters never
	 * drop matching interfaces. */
	for (i = 0; i < dq->filter_count && n < cap; i++) {
		if (memcmp(&dq->filters[i].fmtid, &dq_fmtid_deviface, sizeof(GUID)) == 0 &&
		    dq->filters[i].pid == 4U &&
		    dq->filters[i].val_len == sizeof(GUID)) {
			GUID g;

			memcpy(&g, dq->filters[i].val, sizeof(GUID));
			dq_append_unique_guid(out, cap, &n, &g);
		}
	}

	for (i = 0; i < ARRAY_SIZE(dq_known_iface_guids) && n < cap; i++)
		dq_append_unique_guid(out, cap, &n, &dq_known_iface_guids[i]);

	spin_lock_irqsave(&dq_lock, flags);
	for (i = 0; i < dq_seen_guid_count && n < cap; i++)
		dq_append_unique_guid(out, cap, &n, &dq_seen_guids[i]);
	spin_unlock_irqrestore(&dq_lock, flags);

	*count = n;
}

static void dq_populate_initial_results(struct gb_devquery *dq)
{
	WCHAR *wbuf = NULL;
	size_t wbytes = 0;
	u32 scanned = 0, matched = 0;

	if (dq->object_type == DQ_OBJ_DEVICE_INTERFACE) {
		GUID *guids = kmalloc_array(64, sizeof(GUID), GFP_KERNEL);
		u32 nguids = 0, gi;

		if (!guids)
			goto finish;
		dq_collect_query_guids(dq, guids, 64U, &nguids);
		for (gi = 0; gi < nguids; gi++) {
			const WCHAR *p, *end;

			wbuf = NULL;
			wbytes = 0;
			if (!NT_SUCCESS(gb_pnp_query_device_interfaces_utf16(&guids[gi], true,
									     &wbuf, &wbytes)) ||
			    !wbuf)
				continue;
			(void)gb_swdevice_append_interfaces_utf16(&guids[gi], NULL, false,
								  &wbuf, &wbytes);
			p = wbuf;
			end = wbuf + (wbytes / sizeof(WCHAR));
			while (p < end && *p) {
				char raw_a[SWD_MAX_ID];
				char win_a[SWD_MAX_ID];
				size_t k = 0;

				while (p < end && *p && k + 1 < sizeof(raw_a)) {
					raw_a[k++] = *p < 0x80U ? (char)*p : '?';
					p++;
				}
				while (p < end && *p)
					p++;
				if (p < end)
					p++;
				raw_a[k] = '\0';
				if (!raw_a[0])
					continue;
				dq_normalize_win32_link(raw_a, win_a, sizeof(win_a));
				scanned++;
				if (dq_eval_filters(dq, true, win_a, &guids[gi])) {
					struct dq_record *rec =
						dq_build_object_record(dq, DQ_ACTION_ADD,
								       DQ_OBJ_DEVICE_INTERFACE,
								       win_a, &guids[gi]);
					if (dq_enqueue_record_locked(dq, rec))
						matched++;
				}
			}
			kvfree(wbuf);
		}
		kfree(guids);
	} else if (dq->object_type == DQ_OBJ_DEVICE) {
		if (NT_SUCCESS(gb_pnp_query_device_ids_utf16(NULL, 0, &wbuf, &wbytes)) && wbuf) {
			const WCHAR *p, *end;

			(void)gb_swdevice_append_device_ids_utf16(NULL, 0, &wbuf, &wbytes);
			p = wbuf;
			end = wbuf + (wbytes / sizeof(WCHAR));

			while (p < end && *p) {
				char inst_a[SWD_MAX_ID];
				size_t k = 0;

				while (p < end && *p && k + 1 < sizeof(inst_a)) {
					inst_a[k++] = *p < 0x80U ? (char)*p : '?';
					p++;
				}
				while (p < end && *p)
					p++;
				if (p < end)
					p++;
				inst_a[k] = '\0';
				if (!inst_a[0])
					continue;
				scanned++;
				if (dq_eval_filters(dq, false, inst_a, NULL)) {
					struct dq_record *rec =
						dq_build_object_record(dq, DQ_ACTION_ADD,
								       DQ_OBJ_DEVICE,
								       inst_a, NULL);
					if (dq_enqueue_record_locked(dq, rec))
						matched++;
				}
			}
			kvfree(wbuf);
		}
	} else if (dq->object_type == DQ_OBJ_DEVICE_CONTAINER) {
		static const char base_cid[] = "{00000000-0000-0000-ffff-ffffffffffff}";

		scanned++;
		if (dq_eval_filters(dq, false, base_cid, &dq_guid_container_base)) {
			struct dq_record *rec =
				dq_build_object_record(dq, DQ_ACTION_ADD,
						       DQ_OBJ_DEVICE_CONTAINER,
						       base_cid, &dq_guid_container_base);
			if (dq_enqueue_record_locked(dq, rec))
				matched++;
		}
	} else if (dq->object_type == DQ_OBJ_DEVICE_IFACE_CLASS) {
		GUID *guids = kmalloc_array(64, sizeof(GUID), GFP_KERNEL);
		u32 nguids = 0, gi;

		if (!guids)
			goto finish;
		dq_collect_query_guids(dq, guids, 64U, &nguids);
		for (gi = 0; gi < nguids; gi++) {
			char gstr[64];
			const GUID *g = &guids[gi];

			snprintf(gstr, sizeof(gstr),
				 "{%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x}",
				 g->Data1, g->Data2, g->Data3,
				 g->Data4[0], g->Data4[1], g->Data4[2], g->Data4[3],
				 g->Data4[4], g->Data4[5], g->Data4[6], g->Data4[7]);
			scanned++;
			if (dq_eval_filters(dq, false, gstr, g)) {
				struct dq_record *rec =
					dq_build_object_record(dq, DQ_ACTION_ADD,
							       DQ_OBJ_DEVICE_IFACE_CLASS,
							       gstr, g);
				if (dq_enqueue_record_locked(dq, rec))
					matched++;
			}
		}
		kfree(guids);
	}

finish:
	dq->last_scanned = scanned;
	dq->last_matched = matched;
	/* Always terminate initial enumeration with DevQueryStateEnumCompleted (1) */
	dq_enqueue_record_locked(dq, dq_build_state_record(DQ_STATE_ENUM_COMPLETED));
}

static void dq_trace_log_create(const struct gb_devquery *dq)
{
	u32 i, lim = min_t(u32, dq->filter_count, 12U);

	pr_info("glassbone[devquery]: CREATE fmt=%u type=%u update=%d all=%d params=%u req_props=%u filters=%u scanned=%u matched=%u queued=%u bytes=%u target='%s'\n",
		dq->wire_fmt, dq->object_type, dq->update_results, dq->all_props,
		dq->param_count, dq->req_prop_count, dq->filter_count,
		dq->last_scanned, dq->last_matched,
		dq->queued_records, dq->queued_bytes, dq->target_id);

	for (i = 0; i < lim; i++) {
		const struct dq_filter *fl = &dq->filters[i];

		if ((fl->type == DQ_DEVPROP_TYPE_STRING ||
		     fl->type == DQ_DEVPROP_TYPE_STRING_LIST) && fl->val_len >= 2U) {
			char preview[48];
			const WCHAR *w = (const WCHAR *)fl->val;
			size_t wc = min_t(size_t, fl->val_len / 2U, sizeof(preview) - 1U);
			size_t k = 0;

			for (; k < wc && w[k]; k++)
				preview[k] = w[k] < 0x80U ? (char)w[k] : '?';
			preview[k] = '\0';
			pr_info("glassbone[devquery]:   flt[%u] op=0x%08x key={%pUl},%u type=0x%x len=%u str='%s'\n",
				i, fl->op, &fl->fmtid, fl->pid, fl->type, fl->val_len, preview);
		} else if (fl->type == DQ_DEVPROP_TYPE_GUID && fl->val_len == sizeof(GUID)) {
			GUID g;

			memcpy(&g, fl->val, sizeof(g));
			pr_info("glassbone[devquery]:   flt[%u] op=0x%08x key={%pUl},%u type=0x%x len=%u guid={%pUl}\n",
				i, fl->op, &fl->fmtid, fl->pid, fl->type, fl->val_len, &g);
		} else {
			pr_info("glassbone[devquery]:   flt[%u] op=0x%08x key={%pUl},%u type=0x%x len=%u val=%*ph\n",
				i, fl->op, &fl->fmtid, fl->pid, fl->type, fl->val_len,
				(int)min_t(u32, fl->val_len, 16U), fl->val);
		}
	}
}

static void dq_live_dispatch(struct work_struct *work)
{
	for (;;) {
		struct dq_live_event ev;
		struct gb_devquery *batch[32];
		struct gb_devquery *dq;
		unsigned long flags;
		bool have = false;
		char win_a[SWD_MAX_ID];
		u32 n = 0, i;

		spin_lock_irqsave(&dq_lock, flags);
		if (!dq_stopping && dq_live_count > 0) {
			ev = dq_live_ring[dq_live_head];
			dq_live_head = (dq_live_head + 1U) % DQ_MAX_PENDING_EVENTS;
			dq_live_count--;
			have = true;
			list_for_each_entry(dq, &dq_queries, node) {
				if (n < ARRAY_SIZE(batch) && refcount_inc_not_zero(&dq->refs))
					batch[n++] = dq;
			}
		}
		spin_unlock_irqrestore(&dq_lock, flags);
		if (!have)
			return;

		dq_normalize_win32_link(ev.link, win_a, sizeof(win_a));
		for (i = 0; i < n; i++) {
			dq = batch[i];
			mutex_lock(&dq->lock);
			if (dq->created && !dq->closed && dq->update_results &&
			    dq->object_type == DQ_OBJ_DEVICE_INTERFACE &&
			    dq_eval_filters(dq, true, win_a, &ev.guid)) {
				struct dq_record *rec =
					dq_build_object_record(dq,
							       ev.arrival ? DQ_ACTION_ADD :
									    DQ_ACTION_REMOVE,
							       DQ_OBJ_DEVICE_INTERFACE,
							       win_a, &ev.guid);
				if (dq_enqueue_record_locked(dq, rec) && dq->wait_pending)
					dq_complete_pended_wait_locked(
						dq, STATUS_SUCCESS, DQ_IOCTL_GET_RESULT,
						max_t(u32, DQ_SUGGESTED_BUF_SZ,
						      80U + dq->queued_bytes));
			}
			mutex_unlock(&dq->lock);
			dq_put(dq);
		}
		cond_resched();
	}
}
static DECLARE_WORK(dq_work, dq_live_dispatch);

static void gb_devquery_on_interface(const GUID *guid, const char *link, bool arrival)
{
	unsigned long flags;
	u32 i;
	bool seen = false, kick = false;

	if (!guid || !link || !*link)
		return;

	spin_lock_irqsave(&dq_lock, flags);
	if (!dq_stopping) {
		for (i = 0; i < dq_seen_guid_count; i++) {
			if (memcmp(&dq_seen_guids[i], guid, sizeof(GUID)) == 0) {
				seen = true;
				break;
			}
		}
		if (!seen && dq_seen_guid_count < DQ_MAX_SEEN_GUIDS)
			dq_seen_guids[dq_seen_guid_count++] = *guid;

		if (!list_empty(&dq_queries) && dq_live_count < DQ_MAX_PENDING_EVENTS) {
			u32 slot = (dq_live_head + dq_live_count) % DQ_MAX_PENDING_EVENTS;

			dq_live_ring[slot].guid = *guid;
			strscpy(dq_live_ring[slot].link, link, sizeof(dq_live_ring[slot].link));
			dq_live_ring[slot].arrival = arrival;
			dq_live_count++;
			kick = true;
		}
	}
	spin_unlock_irqrestore(&dq_lock, flags);

	if (kick) {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(7, 0, 0)
		queue_work(system_dfl_wq, &dq_work);
#else
		queue_work(system_unbound_wq, &dq_work);
#endif
	}
}

bool gb_devquery_is_path(const char *nt_path)
{
	return nt_path && !strcasecmp(nt_path, DQ_PATH);
}

NTSTATUS gb_devquery_open(struct gb_file *f)
{
	struct gb_devquery *dq;
	unsigned long flags;

	if (!f)
		return STATUS_INVALID_PARAMETER;
	dq = kzalloc(sizeof(*dq), GFP_KERNEL);
	if (!dq)
		return STATUS_NO_MEMORY;
	INIT_LIST_HEAD(&dq->node);
	INIT_LIST_HEAD(&dq->records);
	refcount_set(&dq->refs, 1);
	mutex_init(&dq->lock);
	dq->owner = f;

	spin_lock_irqsave(&dq_lock, flags);
	if (dq_stopping) {
		spin_unlock_irqrestore(&dq_lock, flags);
		mutex_destroy(&dq->lock);
		kfree(dq);
		return STATUS_CANCELLED;
	}
	list_add_tail(&dq->node, &dq_queries);
	spin_unlock_irqrestore(&dq_lock, flags);

	if (unlikely(gb_trace_session))
		pr_info_ratelimited("glassbone[devquery]: open file=%p\n", f);
	return STATUS_SUCCESS;
}

void gb_devquery_close(struct gb_file *f)
{
	struct gb_devquery *dq, *found = NULL;
	unsigned long flags;

	if (!f)
		return;
	spin_lock_irqsave(&dq_lock, flags);
	list_for_each_entry(dq, &dq_queries, node) {
		if (dq->owner == f) {
			list_del_init(&dq->node);
			found = dq;
			break;
		}
	}
	spin_unlock_irqrestore(&dq_lock, flags);

	if (!found)
		return;

	mutex_lock(&found->lock);
	found->closed = true;
	dq_complete_pended_wait_locked(found, STATUS_CANCELLED, 0, 0);
	dq_free_records_locked(found);
	mutex_unlock(&found->lock);
	dq_put(found);
}

static void gb_devquery_exit(void)
{
	struct gb_devquery *dq, *tmp;
	LIST_HEAD(dead);
	unsigned long flags;

	spin_lock_irqsave(&dq_lock, flags);
	dq_stopping = true;
	dq_live_head = dq_live_count = 0;
	dq_seen_guid_count = 0;
	list_splice_init(&dq_queries, &dead);
	spin_unlock_irqrestore(&dq_lock, flags);

	cancel_work_sync(&dq_work);

	list_for_each_entry_safe(dq, tmp, &dead, node) {
		list_del_init(&dq->node);
		mutex_lock(&dq->lock);
		dq->closed = true;
		dq_complete_pended_wait_locked(dq, STATUS_CANCELLED, 0, 0);
		dq_free_records_locked(dq);
		mutex_unlock(&dq->lock);
		dq_put(dq);
	}
}

NTSTATUS gb_devquery_ioctl(struct gb_file *f, u32 ioctl, u64 in_ptr, u32 in_len,
			   u64 out_ptr, u32 out_len, HANDLE ev_h, u64 apc_ctx,
			   u64 iosb_ptr)
{
	struct gb_devquery *dq;
	NTSTATUS st = STATUS_NOT_SUPPORTED;
	u64 info = 0;
	u8 err_head[24] = {};
	u32 err_head_len = 0;

	if (!f)
		return STATUS_INVALID_HANDLE;

	dq = dq_get_by_file(f);
	if (!dq)
		return STATUS_INVALID_HANDLE;

	mutex_lock(&dq->lock);
	if (dq->closed) {
		st = STATUS_CANCELLED;
		goto complete;
	}

	switch (ioctl) {
	case DQ_IOCTL_CREATE: {
		struct dq_reply_hdr reply = {};
		u8 *kin;

		if (out_len < sizeof(reply)) {
			st = STATUS_BUFFER_TOO_SMALL;
			break;
		}
		if (!out_ptr || !in_ptr || in_len < 16U || in_len > 65536U) {
			st = STATUS_INVALID_PARAMETER;
			break;
		}
		kin = kvmalloc(in_len, GFP_KERNEL);
		if (!kin) {
			st = STATUS_NO_MEMORY;
			break;
		}
		if (copy_from_user(kin, u64_to_user_ptr(in_ptr), in_len)) {
			kvfree(kin);
			st = STATUS_ACCESS_VIOLATION;
			break;
		}
		err_head_len = min_t(u32, in_len, (u32)sizeof(err_head));
		memcpy(err_head, kin, err_head_len);
		st = dq_parse_create_request(dq, kin, in_len);
		kvfree(kin);
		if (!NT_SUCCESS(st))
			break;

		dq_free_records_locked(dq);
		dq_populate_initial_results(dq);
		dq->created = true;

		reply.next_ioctl = DQ_IOCTL_GET_RESULT;
		reply.next_buffer_size = max_t(u32, DQ_SUGGESTED_BUF_SZ,
					       80U + dq->queued_bytes);
		reply.reserved = 0;
		if (copy_to_user(u64_to_user_ptr(out_ptr), &reply, sizeof(reply))) {
			st = STATUS_ACCESS_VIOLATION;
			break;
		}
		info = sizeof(reply);
		st = STATUS_SUCCESS;
		if (unlikely(gb_trace_session))
			dq_trace_log_create(dq);
		break;
	}
	case DQ_IOCTL_GET_RESULT: {
		struct dq_reply_hdr reply = {};
		struct dq_record *rec, *tmp;
		u32 pos = 0, sent = 0;
		u8 *kout;

		if (!dq->created) {
			st = STATUS_INVALID_PARAMETER;
			break;
		}
		if (out_len < sizeof(reply)) {
			st = STATUS_BUFFER_TOO_SMALL;
			break;
		}
		if (!out_ptr) {
			st = STATUS_ACCESS_VIOLATION;
			break;
		}

		if (dq->queued_records == 0) {
			reply.next_ioctl = dq->update_results ? DQ_IOCTL_WAIT : 0U;
			reply.next_buffer_size = dq->update_results ? 16U : 0U;
			if (copy_to_user(u64_to_user_ptr(out_ptr), &reply, sizeof(reply))) {
				st = STATUS_ACCESS_VIOLATION;
				break;
			}
			info = sizeof(reply);
			st = STATUS_SUCCESS;
			break;
		}

		rec = list_first_entry(&dq->records, struct dq_record, node);
		if (out_len < 16U + 64U + 16U + rec->len) {
			st = STATUS_BUFFER_TOO_SMALL;
			break;
		}

		kout = kvmalloc(min_t(u32, out_len, 262144U), GFP_KERNEL);
		if (!kout) {
			st = STATUS_NO_MEMORY;
			break;
		}
		{
			u32 cap = min_t(u32, out_len, 262144U);

			memset(kout, 0, 16U);
			memcpy(kout + 16U, dq_ndr64_common_hdr, sizeof(dq_ndr64_common_hdr));
			pos = 80U;

			list_for_each_entry_safe(rec, tmp, &dq->records, node) {
				if (pos + 16U + rec->len > cap)
					break;
				*(u64 *)(kout + pos) = (u64)rec->len;
				*(u64 *)(kout + pos + 8U) = 0ULL;
				memcpy(kout + pos + 16U, rec->data, rec->len);
				pos += 16U + rec->len;
				list_del(&rec->node);
				dq->queued_records--;
				dq->queued_bytes -= (16U + rec->len);
				kvfree(rec);
				sent++;
			}

			if (dq->queued_records > 0) {
				reply.next_ioctl = DQ_IOCTL_GET_RESULT;
				reply.next_buffer_size = max_t(u32, DQ_SUGGESTED_BUF_SZ,
							       80U + dq->queued_bytes);
			} else if (dq->update_results) {
				reply.next_ioctl = DQ_IOCTL_WAIT;
				reply.next_buffer_size = 16U;
			} else {
				reply.next_ioctl = 0U;
				reply.next_buffer_size = 0U;
			}
			memcpy(kout, &reply, sizeof(reply));

			if (copy_to_user(u64_to_user_ptr(out_ptr), kout, pos)) {
				kvfree(kout);
				st = STATUS_ACCESS_VIOLATION;
				break;
			}
			kvfree(kout);
		}
		info = pos;
		st = STATUS_SUCCESS;
		if (unlikely(gb_trace_session))
			pr_info_ratelimited("glassbone[devquery]: GET_RESULT sent=%u bytes=%u rem=%u next=0x%x\n",
					    sent, pos, dq->queued_records, reply.next_ioctl);
		break;
	}
	case DQ_IOCTL_WAIT: {
		struct dq_reply_hdr reply = {};

		if (!dq->created) {
			st = STATUS_INVALID_PARAMETER;
			break;
		}
		if (out_len < sizeof(reply)) {
			st = STATUS_BUFFER_TOO_SMALL;
			break;
		}
		if (!out_ptr) {
			st = STATUS_ACCESS_VIOLATION;
			break;
		}
		if (dq->queued_records > 0) {
			reply.next_ioctl = DQ_IOCTL_GET_RESULT;
			reply.next_buffer_size = max_t(u32, DQ_SUGGESTED_BUF_SZ,
						       80U + dq->queued_bytes);
			if (copy_to_user(u64_to_user_ptr(out_ptr), &reply, sizeof(reply))) {
				st = STATUS_ACCESS_VIOLATION;
				break;
			}
			info = sizeof(reply);
			st = STATUS_SUCCESS;
			break;
		}
		if (!dq->update_results) {
			if (copy_to_user(u64_to_user_ptr(out_ptr), &reply, sizeof(reply))) {
				st = STATUS_ACCESS_VIOLATION;
				break;
			}
			info = sizeof(reply);
			st = STATUS_SUCCESS;
			break;
		}
		if (dq->wait_pending) {
			st = STATUS_INVALID_PARAMETER;
			break;
		}
		{
			HANDLE clean_ev = (HANDLE)((uintptr_t)ev_h & ~(uintptr_t)1U);
			bool skip_iocp = !!((uintptr_t)ev_h & 1U);

			if (clean_ev) {
				PVOID ev_obj = NULL;

				st = gb_ob_reference_by_handle(clean_ev, gb_ke_event_type,
							       &ev_obj, NULL);
				if (!NT_SUCCESS(st))
					break;
				gb_ke_reset_event((PKEVENT)ev_obj);
				dq->wait_event = ev_obj;
			}
			dq->wait_pending = true;
			dq->wait_skip_iocp = skip_iocp;
			dq->wait_apc_ctx = apc_ctx;
			dq->wait_iosb_ptr = iosb_ptr;
			dq->wait_out_ptr = out_ptr;
			dq->wait_out_len = out_len;
			dq->wait_mm = current->mm;
			get_task_struct(current);
			dq->wait_task = current;
		}
		mutex_unlock(&dq->lock);
		dq_put(dq);
		if (unlikely(gb_trace_session))
			pr_info_ratelimited("glassbone[devquery]: WAIT pended file=%p ev=%d\n",
					    f, !!ev_h);
		return STATUS_PENDING;
	}
	case DQ_IOCTL_CLOSE:
		dq->closed = true;
		dq_complete_pended_wait_locked(dq, STATUS_CANCELLED, 0, 0);
		dq_free_records_locked(dq);
		st = STATUS_SUCCESS;
		info = 0;
		break;
	default:
		if (unlikely(gb_trace_session))
			pr_info_ratelimited("glassbone[devquery]: unhandled ioctl=0x%08x in=%u out=%u\n",
					    ioctl, in_len, out_len);
		st = STATUS_NOT_SUPPORTED;
		break;
	}

complete:
	mutex_unlock(&dq->lock);
	dq_put(dq);
	if (unlikely(gb_trace_session) && !NT_SUCCESS(st))
		pr_info_ratelimited("glassbone[devquery]: FAIL ioctl=0x%08x in=%u out=%u st=0x%08x head=%*ph\n",
				    ioctl, in_len, out_len, (u32)st, (int)err_head_len, err_head);
	dq_write_iosb_user(iosb_ptr, st, info);
	dq_signal_event_handle(ev_h);
	return st;
}

/* ============================================================================
 * DeviceApi Software Device (\Device\DeviceApi\SwDevice)
 *
 * Clean-room Ring-0 software device store backing SwDeviceCreate /
 * SwDevicePropertySet / SwDeviceInterfaceRegister / SwDeviceInterfaceSetState /
 * SwDeviceInterfacePropertySet / SwDeviceSetLifetime / SwDeviceClose
 * (public um/swdevice.h + um/swdevicedef.h).
 *
 * Lock ordering: dq->lock (DevQuery) ALWAYS precedes swd_lock (SwDevice).
 * Never call dq_notify_* while holding swd_lock.
 * ============================================================================ */

static void dq_record_seen_guid(const GUID *guid)
{
	unsigned long flags;
	u32 i;

	if (!guid)
		return;
	spin_lock_irqsave(&dq_lock, flags);
	if (!dq_stopping) {
		for (i = 0; i < dq_seen_guid_count; i++) {
			if (memcmp(&dq_seen_guids[i], guid, sizeof(GUID)) == 0) {
				spin_unlock_irqrestore(&dq_lock, flags);
				return;
			}
		}
		if (dq_seen_guid_count < DQ_MAX_SEEN_GUIDS)
			dq_seen_guids[dq_seen_guid_count++] = *guid;
	}
	spin_unlock_irqrestore(&dq_lock, flags);
}

#define SWD_PATH                        "\\Device\\DeviceApi\\SwDevice"
#define SWD_IOCTL_CREATE                0x00470400U
#define SWD_IOCTL_PROPERTY_SET          0x00470404U
#define SWD_IOCTL_INTERFACE_REGISTER    0x00470408U
#define SWD_IOCTL_INTERFACE_SET_STATE   0x0047040CU
#define SWD_IOCTL_INTERFACE_PROP_SET    0x00470410U
#define SWD_IOCTL_SET_LIFETIME          0x00470414U
#define SWD_IOCTL_GET_LIFETIME          0x00470418U
#define SWD_LIFETIME_HANDLE             0U
#define SWD_LIFETIME_PARENT_PRESENT     1U

struct swd_prop {
	struct list_head node;
	GUID fmtid;
	u32 pid;
	u32 type;
	u32 len;
	u8 *data;
};

struct swd_iface {
	struct list_head node;
	GUID class_guid;
	char link[SWD_MAX_ID];
	char ref_str[64];
	bool enabled;
	struct list_head props;
};

struct swd_device {
	struct list_head node;
	refcount_t refs;
	struct gb_file *owner;
	bool created;
	bool closed;
	u32 lifetime;
	u32 caps;
	char enumerator[64];
	char parent_id[SWD_MAX_ID];
	char inst_suffix[SWD_MAX_ID];
	char full_inst_id[SWD_MAX_ID];
	GUID container_id;
	bool has_container_id;
	struct list_head props;
	struct list_head ifaces;
};

static DEFINE_MUTEX(swd_lock);
static LIST_HEAD(swd_devices);
static bool swd_stopping;

static bool swd_link_eq(const char *a, const char *b)
{
	if (!a || !b || !a[0] || !b[0])
		return false;
	return strcasecmp(swd_strip_link_prefix(a), swd_strip_link_prefix(b)) == 0;
}

static void swd_free_prop_list(struct list_head *head)
{
	struct swd_prop *p, *tmp;

	list_for_each_entry_safe(p, tmp, head, node) {
		list_del(&p->node);
		kfree(p->data);
		kfree(p);
	}
}

static void swd_free_device_obj(struct swd_device *swd)
{
	struct swd_iface *ifc, *tmp;

	list_for_each_entry_safe(ifc, tmp, &swd->ifaces, node) {
		list_del(&ifc->node);
		swd_free_prop_list(&ifc->props);
		kfree(ifc);
	}
	swd_free_prop_list(&swd->props);
	kfree(swd);
}

static void swd_put(struct swd_device *swd)
{
	if (swd && refcount_dec_and_test(&swd->refs))
		swd_free_device_obj(swd);
}

static struct swd_device *swd_get_by_file(struct gb_file *f)
{
	struct swd_device *swd, *found = NULL;

	mutex_lock(&swd_lock);
	list_for_each_entry(swd, &swd_devices, node) {
		if (swd->owner == f && refcount_inc_not_zero(&swd->refs)) {
			found = swd;
			break;
		}
	}
	mutex_unlock(&swd_lock);
	return found;
}

static NTSTATUS swd_set_prop_in_list_tracked(struct list_head *head, const void *prop_key,
					     u32 prop_type, const void *data, u32 data_size,
					     bool keep_empty, bool *out_changed)
{
	GUID fmtid;
	u32 pid;
	struct swd_prop *p, *tmp;
	u8 *copy = NULL;
	bool is_del;
	u32 eff_type;
	u32 eff_len;

	if (out_changed)
		*out_changed = false;
	if (!prop_key || data_size > 65536U)
		return STATUS_INVALID_PARAMETER;
	memcpy(&fmtid, prop_key, 16);
	memcpy(&pid, (const u8 *)prop_key + 16, 4);

	is_del = (prop_type == DQ_DEVPROP_TYPE_EMPTY ||
		  prop_type == DQ_DEVPROP_TYPE_NULL || data_size == 0);
	eff_type = is_del ? DQ_DEVPROP_TYPE_EMPTY : prop_type;
	eff_len = is_del ? 0U : data_size;
	if (!is_del && !data)
		return STATUS_INVALID_PARAMETER;

	list_for_each_entry_safe(p, tmp, head, node) {
		if (p->pid == pid && memcmp(&p->fmtid, &fmtid, sizeof(GUID)) == 0) {
			if (is_del && !keep_empty) {
				list_del(&p->node);
				kfree(p->data);
				kfree(p);
				if (out_changed)
					*out_changed = true;
				return STATUS_SUCCESS;
			}
			if (p->type == eff_type && p->len == eff_len &&
			    (eff_len == 0U || (p->data && memcmp(p->data, data, eff_len) == 0)))
				return STATUS_SUCCESS;
			if (!is_del) {
				copy = kmemdup(data, data_size, GFP_KERNEL);
				if (!copy)
					return STATUS_INSUFFICIENT_RESOURCES;
			}
			kfree(p->data);
			p->type = eff_type;
			p->len = eff_len;
			p->data = copy;
			if (out_changed)
				*out_changed = true;
			return STATUS_SUCCESS;
		}
	}

	if (is_del && !keep_empty)
		return STATUS_SUCCESS;

	if (!is_del) {
		copy = kmemdup(data, data_size, GFP_KERNEL);
		if (!copy)
			return STATUS_INSUFFICIENT_RESOURCES;
	}
	p = kzalloc(sizeof(*p), GFP_KERNEL);
	if (!p) {
		kfree(copy);
		return STATUS_INSUFFICIENT_RESOURCES;
	}
	INIT_LIST_HEAD(&p->node);
	p->fmtid = fmtid;
	p->pid = pid;
	p->type = eff_type;
	p->len = eff_len;
	p->data = copy;
	list_add_tail(&p->node, head);
	if (out_changed)
		*out_changed = true;
	return STATUS_SUCCESS;
}

static NTSTATUS swd_set_prop_in_list_ex(struct list_head *head, const void *prop_key,
					u32 prop_type, const void *data, u32 data_size,
					bool keep_empty)
{
	return swd_set_prop_in_list_tracked(head, prop_key, prop_type, data, data_size,
					    keep_empty, NULL);
}

static NTSTATUS swd_set_prop_in_list(struct list_head *head, const void *prop_key,
				     u32 prop_type, const void *data, u32 data_size)
{
	return swd_set_prop_in_list_ex(head, prop_key, prop_type, data, data_size, false);
}

static NTSTATUS swd_get_prop_from_list(const struct list_head *head, const void *prop_key,
				       void *out_data, u32 cap_bytes,
				       u32 *req_bytes, u32 *prop_type)
{
	GUID fmtid;
	u32 pid;
	const struct swd_prop *p;

	memcpy(&fmtid, prop_key, 16);
	memcpy(&pid, (const u8 *)prop_key + 16, 4);

	list_for_each_entry(p, head, node) {
		if (p->pid == pid && memcmp(&p->fmtid, &fmtid, sizeof(GUID)) == 0) {
			*req_bytes = p->len;
			*prop_type = p->type;
			if (!out_data || cap_bytes < p->len)
				return STATUS_BUFFER_TOO_SMALL;
			if (p->len > 0 && p->data)
				memcpy(out_data, p->data, p->len);
			return STATUS_SUCCESS;
		}
	}
	return STATUS_NOT_FOUND;
}

/* Notify all live Dev\Query object queries about a software device/interface transition.
 * Caller MUST NOT hold swd_lock or dq_lock. */
static void dq_notify_object_change(u64 action, u32 obj_type, const char *obj_id,
				    const GUID *iface_guid)
{
	struct gb_devquery *batch[32];
	struct gb_devquery *dq;
	unsigned long flags;
	bool is_iface = (obj_type == DQ_OBJ_DEVICE_INTERFACE);
	char norm_id[SWD_MAX_ID];
	u32 n = 0, i;

	if (!obj_id || !obj_id[0])
		return;
	if (is_iface)
		dq_normalize_win32_link(obj_id, norm_id, sizeof(norm_id));
	else
		strscpy(norm_id, obj_id, sizeof(norm_id));

	spin_lock_irqsave(&dq_lock, flags);
	if (!dq_stopping) {
		list_for_each_entry(dq, &dq_queries, node) {
			if (n < ARRAY_SIZE(batch) && refcount_inc_not_zero(&dq->refs))
				batch[n++] = dq;
		}
	}
	spin_unlock_irqrestore(&dq_lock, flags);

	for (i = 0; i < n; i++) {
		dq = batch[i];
		mutex_lock(&dq->lock);
		if (dq->created && !dq->closed && dq->update_results &&
		    dq->object_type == obj_type &&
		    dq_eval_filters(dq, is_iface, norm_id, iface_guid)) {
			struct dq_record *rec =
				dq_build_object_record(dq, action, obj_type,
						       norm_id, iface_guid);
			if (dq_enqueue_record_locked(dq, rec) && dq->wait_pending) {
				dq_complete_pended_wait_locked(
					dq, STATUS_SUCCESS, DQ_IOCTL_GET_RESULT,
					max_t(u32, DQ_SUGGESTED_BUF_SZ, 80U + dq->queued_bytes));
				if (unlikely(gb_trace_session))
					pr_info("glassbone[devquery]: LIVE action=%llu type=%u id='%s' woke_wait=1\n",
						(unsigned long long)action, obj_type, norm_id);
			}
		}
		mutex_unlock(&dq->lock);
		dq_put(dq);
	}
}

static bool swd_is_audio_endpoint_dev(const struct swd_device *swd)
{
	static const GUID g_render = {
		0xe6327cadU, 0xdcecU, 0x4949U,
		{ 0xae, 0x8a, 0x99, 0x1e, 0x97, 0x6a, 0x79, 0xd2 }
	};
	static const GUID g_capture = {
		0x2eef81beU, 0x33faU, 0x4800U,
		{ 0x96, 0x70, 0x1c, 0xd4, 0x74, 0x97, 0x2c, 0x3f }
	};
	const struct swd_iface *ifc;

	list_for_each_entry(ifc, &swd->ifaces, node) {
		if (memcmp(&ifc->class_guid, &g_render, sizeof(GUID)) == 0 ||
		    memcmp(&ifc->class_guid, &g_capture, sizeof(GUID)) == 0)
			return true;
	}
	return false;
}

static NTSTATUS swd_reply_raw_prop(const void *src, u32 len, u32 ptype,
				   void *out_data, u32 cap_bytes,
				   u32 *req_bytes, u32 *prop_type)
{
	*req_bytes = len;
	*prop_type = ptype;
	if (!out_data || cap_bytes < len)
		return STATUS_BUFFER_TOO_SMALL;
	if (len > 0 && src)
		memcpy(out_data, src, len);
	return STATUS_SUCCESS;
}

static NTSTATUS swd_reply_str_prop(const char *s, void *out_data, u32 cap_bytes,
				   u32 *req_bytes, u32 *prop_type)
{
	size_t n, i;
	u32 need;

	if (!s || !s[0])
		return STATUS_NOT_FOUND;
	n = strlen(s);
	need = (u32)((n + 1U) * sizeof(WCHAR));
	*req_bytes = need;
	*prop_type = DQ_DEVPROP_TYPE_STRING;
	if (!out_data || cap_bytes < need)
		return STATUS_BUFFER_TOO_SMALL;
	for (i = 0; i < n; i++)
		((WCHAR *)out_data)[i] = (u8)s[i];
	((WCHAR *)out_data)[n] = 0;
	return STATUS_SUCCESS;
}

static NTSTATUS swd_synth_dev_prop(const struct swd_device *swd, const void *prop_key,
				   void *out_data, u32 cap_bytes,
				   u32 *req_bytes, u32 *prop_type)
{
	/* GUID_DEVCLASS_SOFTWAREDEVICE {62f9c741-b25a-46ce-b54c-9bccce08b6f2} */
	static const GUID cls_swd = {
		0x62f9c741U, 0xb25aU, 0x46ceU,
		{ 0xb5, 0x4c, 0x9b, 0xcc, 0xce, 0x08, 0xb6, 0xf2 }
	};
	/* GUID_DEVCLASS_AUDIOENDPOINT {c166523c-fe0c-4a94-a586-f1a80cfbbf3e} */
	static const GUID cls_aep = {
		0xc166523cU, 0xfe0cU, 0x4a94U,
		{ 0xa5, 0x86, 0xf1, 0xa8, 0x0c, 0xfb, 0xbf, 0x3e }
	};
	/* DEVPKEY_NAME {b725f130-47ef-101a-a5f1-02608c9eebac}, 10 */
	static const GUID fmt_name = {
		0xb725f130U, 0x47efU, 0x101aU,
		{ 0xa5, 0xf1, 0x02, 0x60, 0x8c, 0x9e, 0xeb, 0xac }
	};
	u32 pid;

	memcpy(&pid, (const u8 *)prop_key + 16, 4);

	if (memcmp(prop_key, &dq_fmtid_dev_prop, sizeof(GUID)) == 0) {
		if (pid == 9U) /* DEVPKEY_Device_Class */
			return swd_reply_str_prop(swd_is_audio_endpoint_dev(swd) ?
						  "AudioEndpoint" : "SoftwareDevice",
						  out_data, cap_bytes, req_bytes, prop_type);
		if (pid == 10U) { /* DEVPKEY_Device_ClassGuid */
			const GUID *g = swd_is_audio_endpoint_dev(swd) ? &cls_aep : &cls_swd;

			return swd_reply_raw_prop(g, sizeof(GUID), DQ_DEVPROP_TYPE_GUID,
						  out_data, cap_bytes, req_bytes, prop_type);
		}
		if (pid == 24U) /* DEVPKEY_Device_EnumeratorName */
			return swd_reply_str_prop("SWD", out_data, cap_bytes,
						  req_bytes, prop_type);
		if (pid == 36U) { /* DEVPKEY_Device_InstallState */
			u32 v = 0U;

			return swd_reply_raw_prop(&v, sizeof(v), DQ_DEVPROP_TYPE_UINT32,
						  out_data, cap_bytes, req_bytes, prop_type);
		}
		if (pid == 38U) { /* DEVPKEY_Device_BaseContainerId */
			const GUID *g = swd->has_container_id ?
					&swd->container_id : &dq_guid_container_base;

			return swd_reply_raw_prop(g, sizeof(GUID), DQ_DEVPROP_TYPE_GUID,
						  out_data, cap_bytes, req_bytes, prop_type);
		}
	} else if (memcmp(prop_key, &dq_fmtid_dev_inst, sizeof(GUID)) == 0 && pid == 256U) {
		return swd_reply_str_prop(swd->full_inst_id, out_data, cap_bytes,
					  req_bytes, prop_type);
	} else if (memcmp(prop_key, &dq_fmtid_dev_status, sizeof(GUID)) == 0) {
		if (pid == 2U) {
			u32 v = 0x0180200AU;

			return swd_reply_raw_prop(&v, sizeof(v), DQ_DEVPROP_TYPE_UINT32,
						  out_data, cap_bytes, req_bytes, prop_type);
		}
		if (pid == 3U) {
			u32 v = 0U;

			return swd_reply_raw_prop(&v, sizeof(v), DQ_DEVPROP_TYPE_UINT32,
						  out_data, cap_bytes, req_bytes, prop_type);
		}
		if (pid == 8U)
			return swd_reply_str_prop(swd->parent_id[0] ? swd->parent_id :
						  "HTREE\\ROOT\\0",
						  out_data, cap_bytes, req_bytes, prop_type);
	} else if (memcmp(prop_key, &dq_fmtid_dev_presence, sizeof(GUID)) == 0) {
		if (pid == 5U || pid == 6U || pid == 13U || pid == 16U) {
			s8 v = (pid == 5U) ? -1 : 0;

			return swd_reply_raw_prop(&v, sizeof(v), DQ_DEVPROP_TYPE_BOOLEAN,
						  out_data, cap_bytes, req_bytes, prop_type);
		}
	} else if (memcmp(prop_key, &dq_fmtid_dev_container, sizeof(GUID)) == 0) {
		if (pid == 2U) {
			const GUID *g = swd->has_container_id ?
					&swd->container_id : &dq_guid_container_base;

			return swd_reply_raw_prop(g, sizeof(GUID), DQ_DEVPROP_TYPE_GUID,
						  out_data, cap_bytes, req_bytes, prop_type);
		}
		if (pid == 4U) {
			s8 v = -1;

			return swd_reply_raw_prop(&v, sizeof(v), DQ_DEVPROP_TYPE_BOOLEAN,
						  out_data, cap_bytes, req_bytes, prop_type);
		}
	} else if (memcmp(prop_key, &dq_fmtid_dev_install, sizeof(GUID)) == 0) {
		if (pid == 6U) {
			u32 v = 0U;

			return swd_reply_raw_prop(&v, sizeof(v), DQ_DEVPROP_TYPE_UINT32,
						  out_data, cap_bytes, req_bytes, prop_type);
		}
		if (pid == 9U) {
			s8 v = 0;

			return swd_reply_raw_prop(&v, sizeof(v), DQ_DEVPROP_TYPE_BOOLEAN,
						  out_data, cap_bytes, req_bytes, prop_type);
		}
		if (pid == 100U || pid == 101U || pid == 102U) {
			u64 ft = dq_get_install_filetime();

			return swd_reply_raw_prop(&ft, sizeof(ft), DQ_DEVPROP_TYPE_FILETIME,
						  out_data, cap_bytes, req_bytes, prop_type);
		}
	} else if (memcmp(prop_key, &fmt_name, sizeof(GUID)) == 0 && pid == 10U) {
		u8 fk[20];
		u32 fpid = 14U; /* FriendlyName */
		NTSTATUS st;

		memcpy(fk, &dq_fmtid_dev_prop, 16);
		memcpy(fk + 16, &fpid, 4);
		st = swd_get_prop_from_list(&swd->props, fk, out_data, cap_bytes,
					    req_bytes, prop_type);
		if (st != STATUS_NOT_FOUND)
			return st;
		fpid = 2U; /* DeviceDesc */
		memcpy(fk + 16, &fpid, 4);
		return swd_get_prop_from_list(&swd->props, fk, out_data, cap_bytes,
					      req_bytes, prop_type);
	}
	return STATUS_NOT_FOUND;
}

NTSTATUS gb_swdevice_query_prop(bool is_iface, const char *obj_name, const void *prop_key,
				void *out_data, u32 cap_bytes, u32 *req_bytes, u32 *prop_type)
{
	struct swd_device *swd;
	struct swd_iface *ifc;
	NTSTATUS st = STATUS_OBJECT_NAME_NOT_FOUND;

	if (!obj_name || !obj_name[0] || !prop_key || !req_bytes || !prop_type)
		return STATUS_INVALID_PARAMETER;
	*req_bytes = 0;
	*prop_type = 0;

	mutex_lock(&swd_lock);
	list_for_each_entry(swd, &swd_devices, node) {
		if (!swd->created || swd->closed)
			continue;
		if (!is_iface) {
			if (strcasecmp(swd->full_inst_id, obj_name) != 0)
				continue;
			st = swd_get_prop_from_list(&swd->props, prop_key, out_data,
						    cap_bytes, req_bytes, prop_type);
			if (st == STATUS_NOT_FOUND)
				st = swd_synth_dev_prop(swd, prop_key, out_data,
							cap_bytes, req_bytes, prop_type);
			break;
		}
		list_for_each_entry(ifc, &swd->ifaces, node) {
			if (!swd_link_eq(ifc->link, obj_name))
				continue;
			st = swd_get_prop_from_list(&ifc->props, prop_key, out_data,
						    cap_bytes, req_bytes, prop_type);
			if (st == STATUS_NOT_FOUND) {
				if (memcmp(prop_key, &dq_fmtid_deviface, sizeof(GUID)) == 0) {
					u32 pid;

					memcpy(&pid, (const u8 *)prop_key + 16, 4);
					if (pid == 3U) {
						s8 v = ifc->enabled ? -1 : 0;

						st = swd_reply_raw_prop(&v, 1U,
									DQ_DEVPROP_TYPE_BOOLEAN,
									out_data, cap_bytes,
									req_bytes, prop_type);
					} else if (pid == 4U) {
						st = swd_reply_raw_prop(&ifc->class_guid,
									sizeof(GUID),
									DQ_DEVPROP_TYPE_GUID,
									out_data, cap_bytes,
									req_bytes, prop_type);
					} else if (pid == 5U && ifc->ref_str[0]) {
						st = swd_reply_str_prop(ifc->ref_str,
									out_data, cap_bytes,
									req_bytes, prop_type);
					} else if (pid == 6U) {
						s8 v = 0;

						st = swd_reply_raw_prop(&v, 1U,
									DQ_DEVPROP_TYPE_BOOLEAN,
									out_data, cap_bytes,
									req_bytes, prop_type);
					}
				} else {
					/* Fall back to owning software device properties */
					st = swd_get_prop_from_list(&swd->props, prop_key,
								    out_data, cap_bytes,
								    req_bytes, prop_type);
					if (st == STATUS_NOT_FOUND)
						st = swd_synth_dev_prop(swd, prop_key, out_data,
									cap_bytes, req_bytes,
									prop_type);
				}
			}
			goto done;
		}
	}
done:
	mutex_unlock(&swd_lock);
	return st;
}

NTSTATUS gb_swdevice_query_prop_keys(bool is_iface, const char *obj_name,
				     void *out_keys, u32 cap_bytes, u32 *req_bytes)
{
	struct swd_device *swd;
	struct swd_iface *ifc;
	struct list_head *plist = NULL;
	struct swd_prop *p;
	u32 count = 0, need;
	u8 *dst = out_keys;
	NTSTATUS st = STATUS_OBJECT_NAME_NOT_FOUND;

	if (!obj_name || !obj_name[0] || !req_bytes)
		return STATUS_INVALID_PARAMETER;
	*req_bytes = 0;

	mutex_lock(&swd_lock);
	list_for_each_entry(swd, &swd_devices, node) {
		if (!swd->created || swd->closed)
			continue;
		if (!is_iface) {
			if (strcasecmp(swd->full_inst_id, obj_name) == 0) {
				plist = &swd->props;
				break;
			}
		} else {
			list_for_each_entry(ifc, &swd->ifaces, node) {
				if (swd_link_eq(ifc->link, obj_name)) {
					plist = &ifc->props;
					goto found;
				}
			}
		}
	}
found:
	if (plist) {
		list_for_each_entry(p, plist, node)
			count++;
		need = count * 20U;
		*req_bytes = need;
		if (need > 0 && (!out_keys || cap_bytes < need)) {
			st = STATUS_BUFFER_TOO_SMALL;
		} else {
			list_for_each_entry(p, plist, node) {
				if (dst) {
					memcpy(dst, &p->fmtid, 16);
					memcpy(dst + 16, &p->pid, 4);
					dst += 20U;
				}
			}
			st = STATUS_SUCCESS;
		}
	}
	mutex_unlock(&swd_lock);
	return st;
}

NTSTATUS gb_swdevice_set_prop_by_name(bool is_iface, const char *obj_name,
				      const void *prop_key, u32 prop_type,
				      const void *data, u32 data_size)
{
	struct swd_device *swd;
	struct swd_iface *ifc;
	NTSTATUS st = STATUS_OBJECT_NAME_NOT_FOUND;
	bool notify = false;
	GUID notify_guid = {};
	char notify_id[SWD_MAX_ID];

	if (!obj_name || !obj_name[0] || !prop_key)
		return STATUS_INVALID_PARAMETER;
	notify_id[0] = '\0';

	mutex_lock(&swd_lock);
	list_for_each_entry(swd, &swd_devices, node) {
		if (!swd->created || swd->closed)
			continue;
		if (!is_iface) {
			bool chg = false;

			if (strcasecmp(swd->full_inst_id, obj_name) != 0)
				continue;
			st = swd_set_prop_in_list_tracked(&swd->props, prop_key, prop_type,
							  data, data_size, false, &chg);
			if (NT_SUCCESS(st) && chg) {
				strscpy(notify_id, swd->full_inst_id, sizeof(notify_id));
				notify = true;
			}
			break;
		}
		list_for_each_entry(ifc, &swd->ifaces, node) {
			bool chg = false;

			if (!swd_link_eq(ifc->link, obj_name))
				continue;
			st = swd_set_prop_in_list_tracked(&ifc->props, prop_key, prop_type,
							  data, data_size, false, &chg);
			if (NT_SUCCESS(st) && chg) {
				notify_guid = ifc->class_guid;
				strscpy(notify_id, ifc->link, sizeof(notify_id));
				notify = true;
			}
			goto done;
		}
	}
done:
	mutex_unlock(&swd_lock);
	if (notify)
		dq_notify_object_change(DQ_ACTION_UPDATE,
					is_iface ? DQ_OBJ_DEVICE_INTERFACE : DQ_OBJ_DEVICE,
					notify_id, is_iface ? &notify_guid : NULL);
	return st;
}

void gb_devquery_notify_prop_change(bool is_iface, const char *obj_name)
{
	GUID g = {};
	u8 pkey[20];
	u32 pid = 4U, req = 0, ptype = 0;
	bool has_g = false;

	if (!obj_name || !obj_name[0])
		return;
	if (is_iface) {
		memcpy(pkey, &dq_fmtid_deviface, 16);
		memcpy(pkey + 16, &pid, 4);
		if (NT_SUCCESS(gb_pnp_get_object_prop(true, obj_name, pkey, &g,
						      sizeof(g), &req, &ptype)) &&
		    req == sizeof(g))
			has_g = true;
	}
	dq_notify_object_change(DQ_ACTION_UPDATE,
				is_iface ? DQ_OBJ_DEVICE_INTERFACE : DQ_OBJ_DEVICE,
				obj_name, has_g ? &g : NULL);
}

static bool swd_multi_sz_contains_ascii(const WCHAR *buf, size_t wchars, const char *needle)
{
	const WCHAR *p = buf, *end = buf + wchars;
	size_t nlen = strlen(needle);

	while (p < end && *p) {
		const WCHAR *q = p;
		size_t i = 0;

		while (q < end && *q)
			q++;
		if ((size_t)(q - p) == nlen) {
			bool eq = true;

			for (i = 0; i < nlen; i++) {
				WCHAR c1 = p[i];
				WCHAR c2 = (u8)needle[i];

				if (c1 >= 'A' && c1 <= 'Z')
					c1 += 32;
				if (c2 >= 'A' && c2 <= 'Z')
					c2 += 32;
				if (c1 != c2) {
					eq = false;
					break;
				}
			}
			if (eq)
				return true;
		}
		p = (q < end) ? (q + 1) : end;
	}
	return false;
}

static NTSTATUS swd_append_ascii_to_multisz(WCHAR **io_buf, size_t *io_bytes, const char *str)
{
	size_t cur_wchars, used_wchars, slen, new_wchars, i;
	WCHAR *nbuf;

	if (!io_buf || !io_bytes || !str || !str[0])
		return STATUS_SUCCESS;
	slen = strlen(str);
	cur_wchars = *io_bytes / sizeof(WCHAR);
	if (*io_buf && swd_multi_sz_contains_ascii(*io_buf, cur_wchars, str))
		return STATUS_SUCCESS;

	/* Trim trailing empty NUL terminator from existing MULTI_SZ */
	used_wchars = cur_wchars;
	if (used_wchars > 0 && (*io_buf)[used_wchars - 1] == 0)
		used_wchars--;
	if (used_wchars == 1 && (*io_buf)[0] == 0)
		used_wchars = 0;

	new_wchars = used_wchars + slen + 2U;
	if (new_wchars > 262144U)
		return STATUS_INSUFFICIENT_RESOURCES;
	nbuf = kvcalloc(new_wchars, sizeof(WCHAR), GFP_KERNEL);
	if (!nbuf)
		return STATUS_INSUFFICIENT_RESOURCES;
	if (*io_buf && used_wchars > 0)
		memcpy(nbuf, *io_buf, used_wchars * sizeof(WCHAR));
	for (i = 0; i < slen; i++)
		nbuf[used_wchars + i] = (u8)str[i];
	nbuf[used_wchars + slen] = 0;
	nbuf[used_wchars + slen + 1U] = 0;
	kvfree(*io_buf);
	*io_buf = nbuf;
	*io_bytes = new_wchars * sizeof(WCHAR);
	return STATUS_SUCCESS;
}

NTSTATUS gb_swdevice_append_device_ids_utf16(const char *filter, u32 flags_in,
					     WCHAR **io_buf, size_t *io_bytes)
{
	struct swd_device *swd;
	size_t flen = filter ? strlen(filter) : 0;
	NTSTATUS st = STATUS_SUCCESS;

	if (!io_buf || !io_bytes)
		return STATUS_INVALID_PARAMETER;

	mutex_lock(&swd_lock);
	list_for_each_entry(swd, &swd_devices, node) {
		if (!swd->created || swd->closed || !swd->full_inst_id[0])
			continue;
		if ((flags_in & 0x00000001U) && flen > 0) {
			if (strncasecmp(swd->full_inst_id, filter, flen) != 0 ||
			    (swd->full_inst_id[flen] != '\\' && swd->full_inst_id[flen] != '\0'))
				continue;
		}
		if ((flags_in & (0x00000200U | 0x00000080U)) && flen > 0) {
			/* CM_GETIDLIST_FILTER_CLASS (Win32 0x200 / CMApi wire 0x80) */
			u8 pk[20];
			u32 cpid = 10U, req = 0, ptype = 0;
			GUID cls = {};
			char gstr[48];
			NTSTATUS cst;

			memcpy(pk, &dq_fmtid_dev_prop, 16);
			memcpy(pk + 16, &cpid, 4);
			cst = swd_get_prop_from_list(&swd->props, pk, &cls, sizeof(cls),
						     &req, &ptype);
			if (cst == STATUS_NOT_FOUND)
				cst = swd_synth_dev_prop(swd, pk, &cls, sizeof(cls),
							 &req, &ptype);
			if (!NT_SUCCESS(cst) || req != sizeof(GUID))
				continue;
			snprintf(gstr, sizeof(gstr),
				 "{%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x}",
				 cls.Data1, cls.Data2, cls.Data3,
				 cls.Data4[0], cls.Data4[1], cls.Data4[2], cls.Data4[3],
				 cls.Data4[4], cls.Data4[5], cls.Data4[6], cls.Data4[7]);
			if (strcasecmp(gstr, filter) != 0)
				continue;
		}
		if ((flags_in & 0x00000002U) && flen > 0) {
			/* CM_GETIDLIST_FILTER_SERVICE */
			u8 pk[20];
			u32 spid = 6U, req = 0, ptype = 0;
			WCHAR sw[64];
			char sa[64];
			size_t n = 0, i;

			memcpy(pk, &dq_fmtid_dev_prop, 16);
			memcpy(pk + 16, &spid, 4);
			if (!NT_SUCCESS(swd_get_prop_from_list(&swd->props, pk, sw, sizeof(sw),
							       &req, &ptype)) ||
			    req < sizeof(WCHAR))
				continue;
			for (i = 0; i < min_t(size_t, req / sizeof(WCHAR), 63U) && sw[i]; i++)
				sa[n++] = sw[i] < 0x80U ? (char)sw[i] : '?';
			sa[n] = '\0';
			if (strcasecmp(sa, filter) != 0)
				continue;
		}
		st = swd_append_ascii_to_multisz(io_buf, io_bytes, swd->full_inst_id);
		if (!NT_SUCCESS(st))
			break;
	}
	mutex_unlock(&swd_lock);
	return st;
}

NTSTATUS gb_swdevice_append_interfaces_utf16(const GUID *guid, const char *dev_inst_id,
					     bool present_only,
					     WCHAR **io_buf, size_t *io_bytes)
{
	struct swd_device *swd;
	struct swd_iface *ifc;
	NTSTATUS st = STATUS_SUCCESS;

	if (!guid || !io_buf || !io_bytes)
		return STATUS_INVALID_PARAMETER;

	mutex_lock(&swd_lock);
	list_for_each_entry(swd, &swd_devices, node) {
		if (!swd->created || swd->closed)
			continue;
		if (dev_inst_id && dev_inst_id[0] &&
		    strcasecmp(swd->full_inst_id, dev_inst_id) != 0)
			continue;
		list_for_each_entry(ifc, &swd->ifaces, node) {
			char win_link[SWD_MAX_ID];

			if (memcmp(&ifc->class_guid, guid, sizeof(GUID)) != 0)
				continue;
			if (present_only && !ifc->enabled)
				continue;
			dq_normalize_win32_link(ifc->link, win_link, sizeof(win_link));
			st = swd_append_ascii_to_multisz(io_buf, io_bytes, win_link);
			if (!NT_SUCCESS(st))
				goto out;
		}
	}
out:
	mutex_unlock(&swd_lock);
	return st;
}

bool gb_swdevice_is_path(const char *nt_path)
{
	return nt_path && !strcasecmp(nt_path, SWD_PATH);
}

bool gb_swdevice_exists(const char *inst_id)
{
	struct swd_device *swd;
	bool found = false;

	if (!inst_id || !inst_id[0])
		return false;

	mutex_lock(&swd_lock);
	list_for_each_entry(swd, &swd_devices, node) {
		if (swd->created && !swd->closed &&
		    strcasecmp(swd->full_inst_id, inst_id) == 0) {
			found = true;
			break;
		}
	}
	mutex_unlock(&swd_lock);
	return found;
}

NTSTATUS gb_swdevice_open(struct gb_file *f)
{
	struct swd_device *swd;

	if (!f)
		return STATUS_INVALID_PARAMETER;
	swd = kzalloc(sizeof(*swd), GFP_KERNEL);
	if (!swd)
		return STATUS_NO_MEMORY;
	INIT_LIST_HEAD(&swd->node);
	INIT_LIST_HEAD(&swd->props);
	INIT_LIST_HEAD(&swd->ifaces);
	refcount_set(&swd->refs, 1);
	swd->owner = f;
	swd->lifetime = SWD_LIFETIME_HANDLE;

	mutex_lock(&swd_lock);
	if (swd_stopping) {
		mutex_unlock(&swd_lock);
		kfree(swd);
		return STATUS_CANCELLED;
	}
	list_add_tail(&swd->node, &swd_devices);
	mutex_unlock(&swd_lock);

	if (unlikely(gb_trace_session))
		pr_info("glassbone[swdevice]: open file=%p\n", f);
	return STATUS_SUCCESS;
}

void gb_swdevice_close(struct gb_file *f)
{
	struct swd_device *swd, *found = NULL;
	struct swd_iface *ifc;
	bool teardown = false;

	if (!f)
		return;

	mutex_lock(&swd_lock);
	list_for_each_entry(swd, &swd_devices, node) {
		if (swd->owner == f) {
			swd->owner = NULL;
			if (swd->lifetime == SWD_LIFETIME_PARENT_PRESENT &&
			    swd->created && !swd_stopping) {
				/* Keep software device alive after handle close */
				break;
			}
			list_del_init(&swd->node);
			swd->closed = true;
			found = swd;
			teardown = true;
			break;
		}
	}
	mutex_unlock(&swd_lock);

	if (!teardown || !found)
		return;

	if (found->created) {
		list_for_each_entry(ifc, &found->ifaces, node) {
			if (ifc->enabled) {
				cm_notify_interface_only(&ifc->class_guid, ifc->link, false);
				dq_notify_object_change(DQ_ACTION_REMOVE,
							DQ_OBJ_DEVICE_INTERFACE,
							ifc->link, &ifc->class_guid);
			}
		}
		if (found->full_inst_id[0])
			dq_notify_object_change(DQ_ACTION_REMOVE, DQ_OBJ_DEVICE,
						found->full_inst_id, NULL);
	}
	swd_put(found);
}

static void gb_swdevice_exit(void)
{
	struct swd_device *swd, *tmp;
	LIST_HEAD(dead);

	mutex_lock(&swd_lock);
	swd_stopping = true;
	list_splice_init(&swd_devices, &dead);
	mutex_unlock(&swd_lock);

	list_for_each_entry_safe(swd, tmp, &dead, node) {
		list_del_init(&swd->node);
		swd->owner = NULL;
		swd->closed = true;
		swd_put(swd);
	}
}

static void swd_trace_dump_ioctl(u32 ioctl, u32 in_len, u32 out_len,
				 bool has_ev, u64 apc_ctx, const u8 *kin, u32 klen)
{
	u32 off, dump_len = min_t(u32, klen, 512U);

	pr_info("glassbone[swdevice]: IOCTL code=0x%08x in=%u out=%u ev=%d apc=0x%llx\n",
		ioctl, in_len, out_len, has_ev, (unsigned long long)apc_ctx);
	for (off = 0; off < dump_len; off += 32U) {
		u32 chunk = min_t(u32, 32U, dump_len - off);

		pr_info("glassbone[swdevice]:   in[0x%03x]: %*ph\n",
			off, (int)chunk, kin + off);
	}
}

struct swd_create_parsed {
	u32 wire_fmt;
	u32 caps;
	u32 prop_count;
	bool has_container_id;
	bool has_extra_fields;
	GUID container_id;
	char enumerator[64];
	char parent_id[SWD_MAX_ID];
	char inst_suffix[SWD_MAX_ID];
	char desc[GLASSBONE_MAX_NAME];
	char loc[GLASSBONE_MAX_NAME];
	u8 *hw_ids;
	u32 hw_ids_len;
	u8 *compat_ids;
	u32 compat_ids_len;
	struct list_head props;
};

static void swd_create_parsed_free(struct swd_create_parsed *p)
{
	if (!p)
		return;
	kfree(p->hw_ids);
	kfree(p->compat_ids);
	swd_free_prop_list(&p->props);
	kfree(p);
}

static bool swd_read_ndr_multisz(const u8 *body, size_t body_len, size_t *pos,
				 bool is_ndr64, u32 hdr_len, u8 **out_buf, u32 *out_len)
{
	size_t align_sz = is_ndr64 ? 8U : 4U;
	size_t cnt_sz = is_ndr64 ? 8U : 4U;
	u64 max_c;
	size_t byte_len;

	*pos = min_t(size_t, body_len, ALIGN(*pos, align_sz));
	if (*pos + cnt_sz > body_len)
		return false;
	max_c = is_ndr64 ? *(const u64 *)(body + *pos) : (u64)(*(const u32 *)(body + *pos));
	*pos += cnt_sz;
	if (max_c == 0 || max_c > 32768ULL)
		return true;

	/* Determine whether count is in WCHARs (2B/elem) or BYTEs (1B/elem).
	 * MULTI_SZ ends with double-NUL (4 zero bytes). */
	if (*pos + (size_t)max_c * sizeof(WCHAR) <= body_len && max_c >= 2ULL &&
	    *(const u32 *)(body + *pos + (size_t)max_c * sizeof(WCHAR) - 4U) == 0U &&
	    ((max_c & 1ULL) != 0ULL || max_c < 4ULL ||
	     *(const u32 *)(body + *pos + (size_t)max_c - 4U) != 0U)) {
		byte_len = (size_t)max_c * sizeof(WCHAR);
	} else if (*pos + (size_t)max_c <= body_len) {
		byte_len = (size_t)max_c;
	} else {
		return false;
	}
	(void)hdr_len;
	if (out_buf && out_len && byte_len > 0) {
		*out_buf = kmemdup(body + *pos, byte_len, GFP_KERNEL);
		if (*out_buf)
			*out_len = (u32)byte_len;
	}
	*pos = min_t(size_t, body_len, ALIGN(*pos + byte_len, align_sz));
	return true;
}

static NTSTATUS swd_parse_create_ndr20(struct swd_create_parsed *p,
				       const u8 *body, size_t body_len)
{
	u32 top_ref, enum_ptr, parent_ptr, inst_ptr;
	u32 hw_len, hw_ptr, compat_len, compat_ptr;
	u32 container_ptr, cap_flags, desc_ptr, loc_ptr;
	u32 sd_len, sd_ptr, prop_cnt, prop_ptr;
	size_t cur;
	u32 i;

	if (body_len < 0x40U)
		return STATUS_INVALID_PARAMETER;

	top_ref       = *(const u32 *)(body + 0x00U);
	enum_ptr      = *(const u32 *)(body + 0x04U);
	parent_ptr    = *(const u32 *)(body + 0x08U);
	inst_ptr      = *(const u32 *)(body + 0x0CU);
	hw_len        = *(const u32 *)(body + 0x10U);
	hw_ptr        = *(const u32 *)(body + 0x14U);
	compat_len    = *(const u32 *)(body + 0x18U);
	compat_ptr    = *(const u32 *)(body + 0x1CU);
	container_ptr = *(const u32 *)(body + 0x20U);
	cap_flags     = *(const u32 *)(body + 0x24U);
	desc_ptr      = *(const u32 *)(body + 0x28U);
	loc_ptr       = *(const u32 *)(body + 0x2CU);
	sd_len        = *(const u32 *)(body + 0x30U);
	sd_ptr        = *(const u32 *)(body + 0x34U);
	prop_cnt      = *(const u32 *)(body + 0x38U);
	prop_ptr      = *(const u32 *)(body + 0x3CU);

	if (!top_ref || !enum_ptr || !inst_ptr)
		return STATUS_INVALID_PARAMETER;

	p->caps = cap_flags;
	p->has_extra_fields = !!(hw_ptr || compat_ptr || sd_ptr || prop_ptr);
	cur = 0x40U;

	if (!dq_skip_ndr20_string(body, body_len, &cur, p->enumerator, sizeof(p->enumerator)))
		return STATUS_INVALID_PARAMETER;
	if (parent_ptr &&
	    !dq_skip_ndr20_string(body, body_len, &cur, p->parent_id, sizeof(p->parent_id)))
		return STATUS_INVALID_PARAMETER;
	if (!dq_skip_ndr20_string(body, body_len, &cur, p->inst_suffix, sizeof(p->inst_suffix)))
		return STATUS_INVALID_PARAMETER;
	if (hw_ptr &&
	    !swd_read_ndr_multisz(body, body_len, &cur, false, hw_len,
				  &p->hw_ids, &p->hw_ids_len))
		return STATUS_INVALID_PARAMETER;
	if (compat_ptr &&
	    !swd_read_ndr_multisz(body, body_len, &cur, false, compat_len,
				  &p->compat_ids, &p->compat_ids_len))
		return STATUS_INVALID_PARAMETER;
	if (container_ptr) {
		cur = min_t(size_t, body_len, ALIGN(cur, (size_t)4U));
		if (cur + sizeof(GUID) > body_len)
			return STATUS_INVALID_PARAMETER;
		memcpy(&p->container_id, body + cur, sizeof(GUID));
		p->has_container_id = true;
		cur += sizeof(GUID);
	}
	if (desc_ptr && !dq_skip_ndr20_string(body, body_len, &cur, p->desc, sizeof(p->desc)))
		return STATUS_INVALID_PARAMETER;
	if (loc_ptr && !dq_skip_ndr20_string(body, body_len, &cur, p->loc, sizeof(p->loc)))
		return STATUS_INVALID_PARAMETER;
	if (sd_ptr) {
		cur = min_t(size_t, body_len, ALIGN(cur, (size_t)4U));
		if (cur + 4U <= body_len) {
			u32 blen = *(const u32 *)(body + cur);
			size_t actual = (size_t)min_t(u32, blen, 65536U);

			cur += 4U;
			if (cur + actual <= body_len)
				cur = min_t(size_t, body_len, ALIGN(cur + actual, (size_t)4U));
		}
	}
	(void)sd_len;

	/* Optional DEVPROPERTY[] array (40B per header in NDR20) */
	if (prop_ptr) {
		cur = min_t(size_t, body_len, ALIGN(cur, (size_t)4U));
		if (cur + 4U <= body_len) {
			u32 arr_cnt = *(const u32 *)(body + cur);
			size_t hdr_start;

			cur += 4U;
			if (arr_cnt <= 256U && cur + (size_t)arr_cnt * 40U <= body_len) {
				hdr_start = cur;
				cur += (size_t)arr_cnt * 40U;
				for (i = 0; i < arr_cnt; i++) {
					const u8 *ent = body + hdr_start + (size_t)i * 40U;
					u8 pkey[20];
					u32 loc_p = *(const u32 *)(ent + 24U);
					u32 ptype = *(const u32 *)(ent + 28U);
					u32 psz   = *(const u32 *)(ent + 32U);
					u32 pptr  = *(const u32 *)(ent + 36U);

					memcpy(pkey, ent, 20U);
					if (loc_p &&
					    !dq_skip_ndr20_string(body, body_len, &cur, NULL, 0))
						break;
					if (pptr && cur + 4U <= body_len) {
						u32 blen = *(const u32 *)(body + cur);
						size_t actual = (size_t)min_t(u32, blen, 65536U);

						cur += 4U;
						if (cur + actual <= body_len) {
							u32 cp = min_t(u32, (u32)actual, psz);

							if (NT_SUCCESS(swd_set_prop_in_list_ex(
								&p->props, pkey, ptype,
								body + cur, cp, true)))
								p->prop_count++;
							cur = min_t(size_t, body_len,
								    ALIGN(cur + actual, (size_t)4U));
						}
					} else if (ptype == DQ_DEVPROP_TYPE_EMPTY ||
						   ptype == DQ_DEVPROP_TYPE_NULL || psz == 0) {
						(void)swd_set_prop_in_list_ex(&p->props, pkey,
									      DQ_DEVPROP_TYPE_EMPTY,
									      NULL, 0U, true);
					}
				}
			}
		}
	}
	(void)prop_cnt;

	if (!p->enumerator[0] || !p->inst_suffix[0])
		return STATUS_INVALID_PARAMETER;
	return STATUS_SUCCESS;
}

static NTSTATUS swd_parse_create_ndr64(struct swd_create_parsed *p,
				       const u8 *body, size_t body_len)
{
	u64 top_ref, enum_ptr, parent_ptr, inst_ptr;
	u64 hw_ptr, compat_ptr, container_ptr, desc_ptr, loc_ptr, sd_ptr, prop_ptr;
	u32 hw_len, compat_len, cap_flags, sd_len, prop_cnt;
	size_t cur;
	u64 i;

	if (body_len < 0x80U)
		return STATUS_INVALID_PARAMETER;

	top_ref       = *(const u64 *)(body + 0x00U);
	enum_ptr      = *(const u64 *)(body + 0x08U);
	parent_ptr    = *(const u64 *)(body + 0x10U);
	inst_ptr      = *(const u64 *)(body + 0x18U);
	hw_len        = *(const u32 *)(body + 0x20U);
	hw_ptr        = *(const u64 *)(body + 0x28U);
	compat_len    = *(const u32 *)(body + 0x30U);
	compat_ptr    = *(const u64 *)(body + 0x38U);
	container_ptr = *(const u64 *)(body + 0x40U);
	cap_flags     = *(const u32 *)(body + 0x48U);
	desc_ptr      = *(const u64 *)(body + 0x50U);
	loc_ptr       = *(const u64 *)(body + 0x58U);
	sd_len        = *(const u32 *)(body + 0x60U);
	sd_ptr        = *(const u64 *)(body + 0x68U);
	prop_cnt      = *(const u32 *)(body + 0x70U);
	prop_ptr      = *(const u64 *)(body + 0x78U);

	if (!top_ref || !enum_ptr || !inst_ptr)
		return STATUS_INVALID_PARAMETER;

	p->caps = cap_flags;
	p->has_extra_fields = !!(hw_ptr || compat_ptr || sd_ptr || prop_ptr);
	cur = 0x80U;

	if (!dq_skip_ndr64_string(body, body_len, &cur, p->enumerator, sizeof(p->enumerator)))
		return STATUS_INVALID_PARAMETER;
	if (parent_ptr &&
	    !dq_skip_ndr64_string(body, body_len, &cur, p->parent_id, sizeof(p->parent_id)))
		return STATUS_INVALID_PARAMETER;
	if (!dq_skip_ndr64_string(body, body_len, &cur, p->inst_suffix, sizeof(p->inst_suffix)))
		return STATUS_INVALID_PARAMETER;
	if (hw_ptr &&
	    !swd_read_ndr_multisz(body, body_len, &cur, true, hw_len,
				  &p->hw_ids, &p->hw_ids_len))
		return STATUS_INVALID_PARAMETER;
	if (compat_ptr &&
	    !swd_read_ndr_multisz(body, body_len, &cur, true, compat_len,
				  &p->compat_ids, &p->compat_ids_len))
		return STATUS_INVALID_PARAMETER;
	if (container_ptr) {
		cur = min_t(size_t, body_len, ALIGN(cur, (size_t)8U));
		if (cur + sizeof(GUID) > body_len)
			return STATUS_INVALID_PARAMETER;
		memcpy(&p->container_id, body + cur, sizeof(GUID));
		p->has_container_id = true;
		cur += sizeof(GUID);
	}
	if (desc_ptr && !dq_skip_ndr64_string(body, body_len, &cur, p->desc, sizeof(p->desc)))
		return STATUS_INVALID_PARAMETER;
	if (loc_ptr && !dq_skip_ndr64_string(body, body_len, &cur, p->loc, sizeof(p->loc)))
		return STATUS_INVALID_PARAMETER;
	if (sd_ptr) {
		cur = min_t(size_t, body_len, ALIGN(cur, (size_t)8U));
		if (cur + 8U <= body_len) {
			u64 blen = *(const u64 *)(body + cur);
			size_t actual = (size_t)min_t(u64, blen, 65536ULL);

			cur += 8U;
			if (cur + actual <= body_len)
				cur = min_t(size_t, body_len, ALIGN(cur + actual, (size_t)8U));
		}
	}
	(void)sd_len;

	/* Optional DEVPROPERTY[] array (48B per header in NDR64) */
	if (prop_ptr) {
		cur = min_t(size_t, body_len, ALIGN(cur, (size_t)8U));
		if (cur + 8U <= body_len) {
			u64 arr_cnt = *(const u64 *)(body + cur);
			size_t hdr_start;

			cur += 8U;
			if (arr_cnt <= 256ULL && cur + (size_t)arr_cnt * 48U <= body_len) {
				hdr_start = cur;
				cur += (size_t)arr_cnt * 48U;
				for (i = 0; i < arr_cnt; i++) {
					const u8 *ent = body + hdr_start + (size_t)i * 48U;
					u8 pkey[20];
					u64 loc_p = *(const u64 *)(ent + 24U);
					u32 ptype = *(const u32 *)(ent + 32U);
					u32 psz   = *(const u32 *)(ent + 36U);
					u64 pptr  = *(const u64 *)(ent + 40U);

					memcpy(pkey, ent, 20U);
					if (loc_p &&
					    !dq_skip_ndr64_string(body, body_len, &cur, NULL, 0))
						break;
					if (pptr && cur + 8U <= body_len) {
						u64 blen = *(const u64 *)(body + cur);
						size_t actual = (size_t)min_t(u64, blen, 65536ULL);

						cur += 8U;
						if (cur + actual <= body_len) {
							u32 cp = min_t(u32, (u32)actual, psz);

							if (NT_SUCCESS(swd_set_prop_in_list_ex(
								&p->props, pkey, ptype,
								body + cur, cp, true)))
								p->prop_count++;
							cur = min_t(size_t, body_len,
								    ALIGN(cur + actual, (size_t)8U));
						}
					} else if (ptype == DQ_DEVPROP_TYPE_EMPTY ||
						   ptype == DQ_DEVPROP_TYPE_NULL || psz == 0) {
						(void)swd_set_prop_in_list_ex(&p->props, pkey,
									      DQ_DEVPROP_TYPE_EMPTY,
									      NULL, 0U, true);
					}
				}
			}
		}
	}
	(void)prop_cnt;

	if (!p->enumerator[0] || !p->inst_suffix[0])
		return STATUS_INVALID_PARAMETER;
	return STATUS_SUCCESS;
}

static NTSTATUS swd_parse_create_request(struct swd_create_parsed *p,
					 const u8 *buf, u32 in_len)
{
	u16 hdr_len;
	size_t body_off;

	if (in_len < 16U || buf[1] != 0x10U)
		return STATUS_INVALID_PARAMETER;
	hdr_len = *(const u16 *)(buf + 2U);

	if (buf[0] == 1U) {
		if (hdr_len < 8U || (u32)hdr_len + 8U + 0x40U > in_len)
			return STATUS_INVALID_PARAMETER;
		p->wire_fmt = 1U;
		body_off = (size_t)hdr_len + 8U;
		return swd_parse_create_ndr20(p, buf + body_off, (size_t)in_len - body_off);
	}

	if (buf[0] != 2U || hdr_len < 0x38U || (u32)hdr_len + 8U > in_len)
		return STATUS_INVALID_PARAMETER;

	if (memcmp(buf + 0x18U, dq_ndr20_xfer_guid, sizeof(dq_ndr20_xfer_guid)) == 0) {
		if ((u32)hdr_len + 8U + 0x40U > in_len)
			return STATUS_INVALID_PARAMETER;
		p->wire_fmt = 2U;
		body_off = (size_t)hdr_len + 8U;
		return swd_parse_create_ndr20(p, buf + body_off, (size_t)in_len - body_off);
	}

	if (memcmp(buf + 0x18U, dq_ndr64_xfer_guid, sizeof(dq_ndr64_xfer_guid)) == 0) {
		if ((u32)hdr_len + 16U + 0x80U > in_len)
			return STATUS_INVALID_PARAMETER;
		p->wire_fmt = 3U;
		body_off = (size_t)hdr_len + 16U;
		return swd_parse_create_ndr64(p, buf + body_off, (size_t)in_len - body_off);
	}

	return STATUS_INVALID_PARAMETER;
}

static void swd_set_ascii_prop(struct list_head *head, const GUID *fmtid, u32 pid, const char *s)
{
	u8 pkey[20];
	WCHAR *wbuf;
	size_t n, i;

	if (!s || !s[0])
		return;
	n = min_t(size_t, strlen(s), SWD_MAX_ID - 1U);
	wbuf = kmalloc_array(n + 1U, sizeof(WCHAR), GFP_KERNEL);
	if (!wbuf)
		return;
	for (i = 0; i < n; i++)
		wbuf[i] = (u8)s[i];
	wbuf[n] = 0;
	memcpy(pkey, fmtid, 16);
	memcpy(pkey + 16, &pid, 4);
	(void)swd_set_prop_in_list(head, pkey, DQ_DEVPROP_TYPE_STRING,
				   wbuf, (u32)((n + 1U) * sizeof(WCHAR)));
	kfree(wbuf);
}

static void swd_set_raw_prop(struct list_head *head, const GUID *fmtid, u32 pid,
			     u32 ptype, const void *data, u32 len)
{
	u8 pkey[20];

	memcpy(pkey, fmtid, 16);
	memcpy(pkey + 16, &pid, 4);
	(void)swd_set_prop_in_list(head, pkey, ptype, data, len);
}

static bool swd_unwrap_ndr(const u8 *buf, u32 in_len, const u8 **out_body,
			   size_t *out_body_len, bool *out_ndr64, u32 *out_fmt)
{
	u16 hdr_len;
	size_t body_off;

	if (in_len < 16U || buf[1] != 0x10U)
		return false;
	hdr_len = *(const u16 *)(buf + 2U);

	if (buf[0] == 1U) {
		if (hdr_len < 8U || (u32)hdr_len + 8U > in_len)
			return false;
		body_off = (size_t)hdr_len + 8U;
		*out_body = buf + body_off;
		*out_body_len = (size_t)in_len - body_off;
		*out_ndr64 = false;
		if (out_fmt)
			*out_fmt = 1U;
		return true;
	}
	if (buf[0] != 2U || hdr_len < 0x38U || (u32)hdr_len + 8U > in_len)
		return false;

	if (memcmp(buf + 0x18U, dq_ndr20_xfer_guid, sizeof(dq_ndr20_xfer_guid)) == 0) {
		body_off = (size_t)hdr_len + 8U;
		*out_body = buf + body_off;
		*out_body_len = (size_t)in_len - body_off;
		*out_ndr64 = false;
		if (out_fmt)
			*out_fmt = 2U;
		return true;
	}
	if (memcmp(buf + 0x18U, dq_ndr64_xfer_guid, sizeof(dq_ndr64_xfer_guid)) == 0 &&
	    (u32)hdr_len + 16U <= in_len) {
		body_off = (size_t)hdr_len + 16U;
		*out_body = buf + body_off;
		*out_body_len = (size_t)in_len - body_off;
		*out_ndr64 = true;
		if (out_fmt)
			*out_fmt = 3U;
		return true;
	}
	return false;
}

static u32 swd_parse_ndr_props(const u8 *body, size_t body_len, size_t *pos,
			       bool is_ndr64, struct list_head *out_list)
{
	size_t align_sz = is_ndr64 ? 8U : 4U;
	size_t cnt_sz = is_ndr64 ? 8U : 4U;
	size_t hdr_sz = is_ndr64 ? 48U : 40U;
	u64 arr_cnt, i;
	size_t hdr_start;
	u32 parsed = 0;

	*pos = min_t(size_t, body_len, ALIGN(*pos, align_sz));
	if (*pos + cnt_sz > body_len)
		return 0;
	arr_cnt = is_ndr64 ? *(const u64 *)(body + *pos) : (u64)(*(const u32 *)(body + *pos));
	*pos += cnt_sz;
	if (arr_cnt > 256ULL || *pos + (size_t)arr_cnt * hdr_sz > body_len)
		return 0;

	hdr_start = *pos;
	*pos += (size_t)arr_cnt * hdr_sz;
	for (i = 0; i < arr_cnt; i++) {
		const u8 *ent = body + hdr_start + (size_t)i * hdr_sz;
		u8 pkey[20];
		u64 loc_p, pptr;
		u32 ptype, psz;

		memcpy(pkey, ent, 20U);
		if (is_ndr64) {
			loc_p = *(const u64 *)(ent + 24U);
			ptype = *(const u32 *)(ent + 32U);
			psz   = *(const u32 *)(ent + 36U);
			pptr  = *(const u64 *)(ent + 40U);
		} else {
			loc_p = *(const u32 *)(ent + 24U);
			ptype = *(const u32 *)(ent + 28U);
			psz   = *(const u32 *)(ent + 32U);
			pptr  = *(const u32 *)(ent + 36U);
		}
		if (loc_p) {
			bool ok = is_ndr64 ? dq_skip_ndr64_string(body, body_len, pos, NULL, 0) :
					     dq_skip_ndr20_string(body, body_len, pos, NULL, 0);
			if (!ok)
				break;
		}
		if (pptr) {
			*pos = min_t(size_t, body_len, ALIGN(*pos, align_sz));
			if (*pos + cnt_sz <= body_len) {
				u64 blen = is_ndr64 ? *(const u64 *)(body + *pos) :
						      (u64)(*(const u32 *)(body + *pos));
				size_t actual = (size_t)min_t(u64, blen, 65536ULL);

				*pos += cnt_sz;
				if (*pos + actual <= body_len) {
					u32 cp = min_t(u32, (u32)actual, psz);

					if (NT_SUCCESS(swd_set_prop_in_list_ex(out_list, pkey,
									       ptype,
									       body + *pos, cp,
									       true)))
						parsed++;
					*pos = min_t(size_t, body_len,
						     ALIGN(*pos + actual, align_sz));
				}
			}
		} else if (ptype == DQ_DEVPROP_TYPE_EMPTY || ptype == DQ_DEVPROP_TYPE_NULL ||
			   psz == 0) {
			(void)swd_set_prop_in_list_ex(out_list, pkey, DQ_DEVPROP_TYPE_EMPTY,
						      NULL, 0U, true);
			parsed++;
		}
	}
	return parsed;
}

static NTSTATUS swd_write_utf16_user(const char *ascii, u64 out_ptr, u32 out_len, u64 *out_info)
{
	size_t n = strlen(ascii), i;
	u32 need = (u32)((n + 1U) * sizeof(WCHAR));
	WCHAR *w;

	if (!out_ptr)
		return STATUS_ACCESS_VIOLATION;
	if (out_len < need) {
		*out_info = need;
		return STATUS_BUFFER_TOO_SMALL;
	}
	w = kmalloc_array(n + 1U, sizeof(WCHAR), GFP_KERNEL);
	if (!w)
		return STATUS_NO_MEMORY;
	for (i = 0; i < n; i++)
		w[i] = (u8)ascii[i];
	w[n] = 0;
	if (copy_to_user(u64_to_user_ptr(out_ptr), w, need)) {
		kfree(w);
		return STATUS_ACCESS_VIOLATION;
	}
	kfree(w);
	*out_info = need;
	return STATUS_SUCCESS;
}

static void swd_cm_seed_device_key(const char *full_inst_id);
static void swd_cm_seed_iface_key(const char *full_inst_id, const char *link);

static NTSTATUS swd_handle_create(struct swd_device *swd, const u8 *kin, u32 in_len,
				  u64 out_ptr, u32 out_len, u64 *out_info)
{
	/* GUID_DEVCLASS_SOFTWAREDEVICE {62f9c741-b25a-46ce-b54c-9bccce08b6f2} */
	static const GUID cls_swd = {
		0x62f9c741U, 0xb25aU, 0x46ceU,
		{ 0xb5, 0x4c, 0x9b, 0xcc, 0xce, 0x08, 0xb6, 0xf2 }
	};
	struct swd_create_parsed *p;
	struct swd_prop *pr, *tmp;
	struct swd_device *other, *otmp, *old_orphan = NULL;
	char *full_id;
	u32 need_bytes;
	u8 b_true = 0xFF, b_false = 0x00;
	u32 status_val = 0x0180200AU, zero_u32 = 0U;
	u64 inst_ft;
	NTSTATUS st;

	p = kzalloc(sizeof(*p), GFP_KERNEL);
	full_id = kmalloc(SWD_MAX_ID, GFP_KERNEL);
	if (!p || !full_id) {
		kfree(p);
		kfree(full_id);
		return STATUS_NO_MEMORY;
	}
	INIT_LIST_HEAD(&p->props);

	st = swd_parse_create_request(p, kin, in_len);
	if (!NT_SUCCESS(st)) {
		if (unlikely(gb_trace_session))
			swd_trace_dump_ioctl(SWD_IOCTL_CREATE, in_len, out_len, false, 0,
					     kin, in_len);
		kfree(full_id);
		swd_create_parsed_free(p);
		return st;
	}

	snprintf(full_id, SWD_MAX_ID, "SWD\\%s\\%s", p->enumerator, p->inst_suffix);
	need_bytes = (u32)((strlen(full_id) + 1U) * sizeof(WCHAR));
	if (!out_ptr || out_len < need_bytes) {
		if (out_ptr)
			*out_info = need_bytes;
		kfree(full_id);
		swd_create_parsed_free(p);
		return !out_ptr ? STATUS_ACCESS_VIOLATION : STATUS_BUFFER_TOO_SMALL;
	}

	mutex_lock(&swd_lock);
	if (swd->closed || swd->created) {
		mutex_unlock(&swd_lock);
		kfree(full_id);
		swd_create_parsed_free(p);
		return STATUS_INVALID_PARAMETER;
	}
	/* Replace any orphaned ParentPresent entry with the same instance ID */
	list_for_each_entry_safe(other, otmp, &swd_devices, node) {
		if (other != swd && other->owner == NULL && other->created && !other->closed &&
		    strcasecmp(other->full_inst_id, full_id) == 0) {
			list_del_init(&other->node);
			other->closed = true;
			old_orphan = other;
			break;
		}
	}
	strscpy(swd->enumerator, p->enumerator, sizeof(swd->enumerator));
	strscpy(swd->parent_id, p->parent_id[0] ? p->parent_id : "HTREE\\ROOT\\0",
		sizeof(swd->parent_id));
	strscpy(swd->inst_suffix, p->inst_suffix, sizeof(swd->inst_suffix));
	strscpy(swd->full_inst_id, full_id, sizeof(swd->full_inst_id));
	swd->caps = p->caps;
	swd->has_container_id = p->has_container_id;
	if (p->has_container_id)
		swd->container_id = p->container_id;

	/* Populate standard software device properties before applying caller overrides */
	swd_set_ascii_prop(&swd->props, &dq_fmtid_dev_inst, 256U, swd->full_inst_id);
	swd_set_ascii_prop(&swd->props, &dq_fmtid_dev_prop, 9U, "SoftwareDevice");
	swd_set_raw_prop(&swd->props, &dq_fmtid_dev_prop, 10U,
			 DQ_DEVPROP_TYPE_GUID, &cls_swd, sizeof(GUID));
	swd_set_ascii_prop(&swd->props, &dq_fmtid_dev_prop, 24U, "SWD");
	swd_set_raw_prop(&swd->props, &dq_fmtid_dev_prop, 36U,
			 DQ_DEVPROP_TYPE_UINT32, &zero_u32, sizeof(zero_u32));
	swd_set_ascii_prop(&swd->props, &dq_fmtid_dev_status, 8U, swd->parent_id);
	if (p->desc[0])
		swd_set_ascii_prop(&swd->props, &dq_fmtid_dev_prop, 2U, p->desc);
	if (p->loc[0])
		swd_set_ascii_prop(&swd->props, &dq_fmtid_dev_prop, 15U, p->loc);
	if (p->hw_ids && p->hw_ids_len > 0)
		swd_set_raw_prop(&swd->props, &dq_fmtid_dev_prop, 3U,
				 DQ_DEVPROP_TYPE_STRING_LIST, p->hw_ids, p->hw_ids_len);
	if (p->compat_ids && p->compat_ids_len > 0)
		swd_set_raw_prop(&swd->props, &dq_fmtid_dev_prop, 4U,
				 DQ_DEVPROP_TYPE_STRING_LIST, p->compat_ids, p->compat_ids_len);
	swd_set_raw_prop(&swd->props, &dq_fmtid_dev_prop, 17U,
			 DQ_DEVPROP_TYPE_UINT32, &swd->caps, sizeof(swd->caps));
	swd_set_raw_prop(&swd->props, &dq_fmtid_dev_container, 2U,
			 DQ_DEVPROP_TYPE_GUID,
			 swd->has_container_id ? &swd->container_id : &dq_guid_container_base,
			 sizeof(GUID));
	swd_set_raw_prop(&swd->props, &dq_fmtid_dev_container, 4U,
			 DQ_DEVPROP_TYPE_BOOLEAN, &b_true, 1U);
	swd_set_raw_prop(&swd->props, &dq_fmtid_dev_presence, 5U,
			 DQ_DEVPROP_TYPE_BOOLEAN, &b_true, 1U);
	swd_set_raw_prop(&swd->props, &dq_fmtid_dev_presence, 6U,
			 DQ_DEVPROP_TYPE_BOOLEAN, &b_false, 1U);
	swd_set_raw_prop(&swd->props, &dq_fmtid_dev_presence, 16U,
			 DQ_DEVPROP_TYPE_BOOLEAN, &b_false, 1U);
	swd_set_raw_prop(&swd->props, &dq_fmtid_dev_status, 2U,
			 DQ_DEVPROP_TYPE_UINT32, &status_val, sizeof(status_val));
	swd_set_raw_prop(&swd->props, &dq_fmtid_dev_status, 3U,
			 DQ_DEVPROP_TYPE_UINT32, &zero_u32, sizeof(zero_u32));
	swd_set_raw_prop(&swd->props, &dq_fmtid_dev_install, 9U,
			 DQ_DEVPROP_TYPE_BOOLEAN, &b_false, 1U);
	inst_ft = dq_get_install_filetime();
	swd_set_raw_prop(&swd->props, &dq_fmtid_dev_install, 100U,
			 DQ_DEVPROP_TYPE_FILETIME, &inst_ft, sizeof(inst_ft));

	/* Apply caller-supplied DEVPROPERTY overrides */
	list_for_each_entry_safe(pr, tmp, &p->props, node) {
		u8 pkey[20];

		memcpy(pkey, &pr->fmtid, 16);
		memcpy(pkey + 16, &pr->pid, 4);
		(void)swd_set_prop_in_list(&swd->props, pkey, pr->type, pr->data, pr->len);
	}
	swd->created = true;
	mutex_unlock(&swd_lock);

	if (old_orphan)
		swd_put(old_orphan);
	swd_cm_seed_device_key(full_id);

	st = swd_write_utf16_user(full_id, out_ptr, out_len, out_info);
	if (NT_SUCCESS(st)) {
		static const u64 wnf_pnp_device_install = 0x0296003da3bc1075ULL;
		u32 dev_install_flag = 1U;

		dq_notify_object_change(DQ_ACTION_ADD, DQ_OBJ_DEVICE, full_id, NULL);
		(void)gb_wnf_update_kernel(&wnf_pnp_device_install,
					   &dev_install_flag,
					   sizeof(dev_install_flag),
					   NULL, 0, 0, false);
	}

	if (unlikely(gb_trace_session)) {
		pr_info("glassbone[swdevice]: CREATE fmt=%u id='%s' parent='%s' caps=0x%x props=%u hw=%u compat=%u -> st=0x%08x bytes=%llu\n",
			p->wire_fmt, full_id, p->parent_id[0] ? p->parent_id : "HTREE\\ROOT\\0",
			p->caps, p->prop_count, p->hw_ids_len, p->compat_ids_len,
			(u32)st, (unsigned long long)*out_info);
		if (p->has_extra_fields)
			swd_trace_dump_ioctl(SWD_IOCTL_CREATE, in_len, out_len, false, 0,
					     kin, in_len);
	}
	kfree(full_id);
	swd_create_parsed_free(p);
	return st;
}

static NTSTATUS swd_handle_iface_register(struct swd_device *swd, const u8 *kin, u32 in_len,
					  u64 out_ptr, u32 out_len, u64 *out_info)
{
	const u8 *body;
	size_t body_len, cur, i;
	bool is_ndr64 = false;
	u32 fmt = 0, prop_cnt = 0, parsed_props = 0, enabled = 0;
	u64 top_ref, guid_ptr, ref_ptr, prop_ptr;
	GUID class_guid;
	char ref_str[64] = {};
	char *hash_id = NULL, *link = NULL;
	LIST_HEAD(tmp_props);
	struct swd_iface *ifc, *target = NULL;
	struct swd_prop *pr, *ptmp;
	u8 b_en, b_false = 0x00;
	bool was_enabled = false, is_new = false;
	GUID cid;
	NTSTATUS st;

	if (!swd_unwrap_ndr(kin, in_len, &body, &body_len, &is_ndr64, &fmt))
		return STATUS_INVALID_PARAMETER;

	if (is_ndr64) {
		if (body_len < 0x30U)
			return STATUS_INVALID_PARAMETER;
		top_ref  = *(const u64 *)(body + 0x00U);
		guid_ptr = *(const u64 *)(body + 0x08U);
		ref_ptr  = *(const u64 *)(body + 0x10U);
		prop_cnt = *(const u32 *)(body + 0x18U);
		prop_ptr = *(const u64 *)(body + 0x20U);
		enabled  = *(const u32 *)(body + 0x28U);
		cur = 0x30U;
	} else {
		if (body_len < 0x18U)
			return STATUS_INVALID_PARAMETER;
		top_ref  = *(const u32 *)(body + 0x00U);
		guid_ptr = *(const u32 *)(body + 0x04U);
		ref_ptr  = *(const u32 *)(body + 0x08U);
		prop_cnt = *(const u32 *)(body + 0x0CU);
		prop_ptr = *(const u32 *)(body + 0x10U);
		enabled  = *(const u32 *)(body + 0x14U);
		cur = 0x18U;
	}
	(void)prop_cnt;
	if (!top_ref || !guid_ptr || cur + sizeof(GUID) > body_len)
		return STATUS_INVALID_PARAMETER;

	memcpy(&class_guid, body + cur, sizeof(GUID));
	cur += sizeof(GUID);
	if (ref_ptr) {
		bool ok = is_ndr64 ? dq_skip_ndr64_string(body, body_len, &cur,
							  ref_str, sizeof(ref_str)) :
				     dq_skip_ndr20_string(body, body_len, &cur,
							  ref_str, sizeof(ref_str));
		if (!ok)
			return STATUS_INVALID_PARAMETER;
	}
	if (prop_ptr)
		parsed_props = swd_parse_ndr_props(body, body_len, &cur, is_ndr64, &tmp_props);

	hash_id = kmalloc(SWD_MAX_ID, GFP_KERNEL);
	link = kmalloc(SWD_MAX_ID, GFP_KERNEL);
	if (!hash_id || !link) {
		kfree(hash_id);
		kfree(link);
		swd_free_prop_list(&tmp_props);
		return STATUS_NO_MEMORY;
	}

	mutex_lock(&swd_lock);
	if (!swd->created || swd->closed || !swd->full_inst_id[0]) {
		mutex_unlock(&swd_lock);
		kfree(hash_id);
		kfree(link);
		swd_free_prop_list(&tmp_props);
		return STATUS_INVALID_PARAMETER;
	}
	strscpy(hash_id, swd->full_inst_id, SWD_MAX_ID);
	for (i = 0; hash_id[i]; i++) {
		if (hash_id[i] == '\\')
			hash_id[i] = '#';
	}
	if (ref_str[0]) {
		snprintf(link, SWD_MAX_ID,
			 "\\\\?\\%s#{%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x}\\%s",
			 hash_id, class_guid.Data1, class_guid.Data2, class_guid.Data3,
			 class_guid.Data4[0], class_guid.Data4[1], class_guid.Data4[2],
			 class_guid.Data4[3], class_guid.Data4[4], class_guid.Data4[5],
			 class_guid.Data4[6], class_guid.Data4[7], ref_str);
	} else {
		snprintf(link, SWD_MAX_ID,
			 "\\\\?\\%s#{%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x}",
			 hash_id, class_guid.Data1, class_guid.Data2, class_guid.Data3,
			 class_guid.Data4[0], class_guid.Data4[1], class_guid.Data4[2],
			 class_guid.Data4[3], class_guid.Data4[4], class_guid.Data4[5],
			 class_guid.Data4[6], class_guid.Data4[7]);
	}

	/* Check output buffer before mutating table */
	if (!out_ptr || out_len < (u32)((strlen(link) + 1U) * sizeof(WCHAR))) {
		u32 need = (u32)((strlen(link) + 1U) * sizeof(WCHAR));

		mutex_unlock(&swd_lock);
		if (out_ptr)
			*out_info = need;
		kfree(hash_id);
		kfree(link);
		swd_free_prop_list(&tmp_props);
		return !out_ptr ? STATUS_ACCESS_VIOLATION : STATUS_BUFFER_TOO_SMALL;
	}

	list_for_each_entry(ifc, &swd->ifaces, node) {
		if (swd_link_eq(ifc->link, link)) {
			target = ifc;
			break;
		}
	}
	if (target)
		was_enabled = target->enabled;
	if (!target) {
		is_new = true;
		target = kzalloc(sizeof(*target), GFP_KERNEL);
		if (!target) {
			mutex_unlock(&swd_lock);
			kfree(hash_id);
			kfree(link);
			swd_free_prop_list(&tmp_props);
			return STATUS_NO_MEMORY;
		}
		INIT_LIST_HEAD(&target->node);
		INIT_LIST_HEAD(&target->props);
		list_add_tail(&target->node, &swd->ifaces);
	}
	target->class_guid = class_guid;
	target->enabled = (enabled != 0U);
	strscpy(target->link, link, sizeof(target->link));
	strscpy(target->ref_str, ref_str, sizeof(target->ref_str));

	/* Upgrade default SoftwareDevice class to AudioEndpoint when audio interface attaches */
	if (swd_is_audio_endpoint_dev(swd)) {
		static const GUID cls_swd = {
			0x62f9c741U, 0xb25aU, 0x46ceU,
			{ 0xb5, 0x4c, 0x9b, 0xcc, 0xce, 0x08, 0xb6, 0xf2 }
		};
		static const GUID cls_aep = {
			0xc166523cU, 0xfe0cU, 0x4a94U,
			{ 0xa5, 0x86, 0xf1, 0xa8, 0x0c, 0xfb, 0xbf, 0x3e }
		};
		u8 pk[20];
		u32 cpid = 10U, rsz = 0, pt = 0;
		GUID cur_cls = {};
		NTSTATUS cst;

		memcpy(pk, &dq_fmtid_dev_prop, 16);
		memcpy(pk + 16, &cpid, 4);
		cst = swd_get_prop_from_list(&swd->props, pk, &cur_cls, sizeof(cur_cls),
					     &rsz, &pt);
		if (cst == STATUS_NOT_FOUND ||
		    (NT_SUCCESS(cst) && rsz == sizeof(GUID) &&
		     memcmp(&cur_cls, &cls_swd, sizeof(GUID)) == 0)) {
			swd_set_raw_prop(&swd->props, &dq_fmtid_dev_prop, 10U,
					 DQ_DEVPROP_TYPE_GUID, &cls_aep, sizeof(GUID));
			swd_set_ascii_prop(&swd->props, &dq_fmtid_dev_prop, 9U, "AudioEndpoint");
		}
	}

	b_en = target->enabled ? 0xFF : 0x00;
	swd_set_raw_prop(&target->props, &dq_fmtid_deviface, 3U,
			 DQ_DEVPROP_TYPE_BOOLEAN, &b_en, 1U);
	swd_set_raw_prop(&target->props, &dq_fmtid_deviface, 4U,
			 DQ_DEVPROP_TYPE_GUID, &class_guid, sizeof(GUID));
	if (ref_str[0])
		swd_set_ascii_prop(&target->props, &dq_fmtid_deviface, 5U, ref_str);
	swd_set_raw_prop(&target->props, &dq_fmtid_deviface, 6U,
			 DQ_DEVPROP_TYPE_BOOLEAN, &b_false, 1U);
	swd_set_ascii_prop(&target->props, &dq_fmtid_dev_inst, 256U, swd->full_inst_id);
	cid = swd->has_container_id ? swd->container_id : dq_guid_container_base;
	swd_set_raw_prop(&target->props, &dq_fmtid_dev_container, 2U,
			 DQ_DEVPROP_TYPE_GUID, &cid, sizeof(GUID));

	list_for_each_entry_safe(pr, ptmp, &tmp_props, node) {
		u8 pkey[20];

		memcpy(pkey, &pr->fmtid, 16);
		memcpy(pkey + 16, &pr->pid, 4);
		(void)swd_set_prop_in_list(&target->props, pkey, pr->type, pr->data, pr->len);
	}
	/* Reuse hash_id buffer to carry full_inst_id outside swd_lock for registry seeding */
	strscpy(hash_id, swd->full_inst_id, SWD_MAX_ID);
	mutex_unlock(&swd_lock);

	swd_cm_seed_iface_key(hash_id, link);
	dq_record_seen_guid(&class_guid);
	st = swd_write_utf16_user(link, out_ptr, out_len, out_info);
	if (NT_SUCCESS(st)) {
		if (!was_enabled && enabled != 0U) {
			cm_notify_interface_only(&class_guid, link, true);
			dq_notify_object_change(DQ_ACTION_ADD, DQ_OBJ_DEVICE_INTERFACE,
						link, &class_guid);
		} else if (was_enabled && enabled != 0U) {
			dq_notify_object_change(DQ_ACTION_UPDATE, DQ_OBJ_DEVICE_INTERFACE,
						link, &class_guid);
		} else if (was_enabled && enabled == 0U) {
			cm_notify_interface_only(&class_guid, link, false);
			dq_notify_object_change(DQ_ACTION_REMOVE, DQ_OBJ_DEVICE_INTERFACE,
						link, &class_guid);
		} else if (is_new && enabled == 0U) {
			/* Notify DevQuery watchers that do not filter Enabled==TRUE */
			dq_notify_object_change(DQ_ACTION_ADD, DQ_OBJ_DEVICE_INTERFACE,
						link, &class_guid);
		}
	}

	if (unlikely(gb_trace_session))
		pr_info("glassbone[swdevice]: IFACE_REG fmt=%u guid={%pUl} en=%u props=%u link='%s' -> st=0x%08x bytes=%llu\n",
			fmt, &class_guid, enabled ? 1U : 0U, parsed_props, link,
			(u32)st, (unsigned long long)*out_info);

	kfree(hash_id);
	kfree(link);
	swd_free_prop_list(&tmp_props);
	return st;
}

static NTSTATUS swd_handle_prop_set(struct swd_device *swd, const u8 *kin, u32 in_len)
{
	const u8 *body;
	size_t body_len, cur;
	bool is_ndr64 = false;
	u32 fmt = 0, parsed_props = 0;
	u64 top_ref, prop_ptr;
	LIST_HEAD(tmp_props);
	struct swd_prop *pr, *ptmp;
	char *full_id;

	/* Support 4-byte raw lifetime if 0x00470404 is used for SwDeviceSetLifetime */
	if (in_len == sizeof(u32)) {
		u32 lt;

		memcpy(&lt, kin, sizeof(lt));
		if (lt > SWD_LIFETIME_PARENT_PRESENT)
			return STATUS_INVALID_PARAMETER;
		mutex_lock(&swd_lock);
		swd->lifetime = lt;
		mutex_unlock(&swd_lock);
		if (unlikely(gb_trace_session))
			pr_info("glassbone[swdevice]: SET_LIFETIME(0404) lifetime=%u\n", lt);
		return STATUS_SUCCESS;
	}

	if (!swd_unwrap_ndr(kin, in_len, &body, &body_len, &is_ndr64, &fmt)) {
		if (unlikely(gb_trace_session))
			swd_trace_dump_ioctl(SWD_IOCTL_PROPERTY_SET, in_len, 0, false, 0,
					     kin, in_len);
		return STATUS_INVALID_PARAMETER;
	}

	if (is_ndr64) {
		if (body_len < 0x18U)
			return STATUS_INVALID_PARAMETER;
		top_ref  = *(const u64 *)(body + 0x00U);
		prop_ptr = *(const u64 *)(body + 0x10U);
		cur = 0x18U;
	} else {
		if (body_len < 0x0CU)
			return STATUS_INVALID_PARAMETER;
		top_ref  = *(const u32 *)(body + 0x00U);
		prop_ptr = *(const u32 *)(body + 0x08U);
		cur = 0x0CU;
	}
	if (!top_ref)
		return STATUS_INVALID_PARAMETER;
	if (prop_ptr)
		parsed_props = swd_parse_ndr_props(body, body_len, &cur, is_ndr64, &tmp_props);

	full_id = kmalloc(SWD_MAX_ID, GFP_KERNEL);
	if (!full_id) {
		swd_free_prop_list(&tmp_props);
		return STATUS_NO_MEMORY;
	}
	mutex_lock(&swd_lock);
	if (!swd->created || swd->closed) {
		mutex_unlock(&swd_lock);
		kfree(full_id);
		swd_free_prop_list(&tmp_props);
		return STATUS_INVALID_PARAMETER;
	}
	{
		bool any_changed = false;

		list_for_each_entry_safe(pr, ptmp, &tmp_props, node) {
			u8 pkey[20];
			bool chg = false;

			memcpy(pkey, &pr->fmtid, 16);
			memcpy(pkey + 16, &pr->pid, 4);
			(void)swd_set_prop_in_list_tracked(&swd->props, pkey, pr->type,
							   pr->data, pr->len, false, &chg);
			if (chg)
				any_changed = true;
		}
		strscpy(full_id, swd->full_inst_id, SWD_MAX_ID);
		mutex_unlock(&swd_lock);

		if (any_changed)
			dq_notify_object_change(DQ_ACTION_UPDATE, DQ_OBJ_DEVICE, full_id, NULL);
	}
	if (unlikely(gb_trace_session))
		pr_info("glassbone[swdevice]: PROP_SET fmt=%u id='%s' props=%u head=%*ph\n",
			fmt, full_id, parsed_props, (int)min_t(u32, in_len, 48U), kin);

	kfree(full_id);
	swd_free_prop_list(&tmp_props);
	return STATUS_SUCCESS;
}

static NTSTATUS swd_handle_iface_set_state(struct swd_device *swd, const u8 *kin, u32 in_len)
{
	const u8 *body;
	size_t body_len, cur;
	bool is_ndr64 = false, ok;
	u32 fmt = 0, enabled = 0;
	u64 top_ref, link_ptr;
	char *link;
	struct swd_iface *ifc;
	GUID class_guid = {};
	bool found = false, changed = false;

	if (!swd_unwrap_ndr(kin, in_len, &body, &body_len, &is_ndr64, &fmt)) {
		if (unlikely(gb_trace_session))
			swd_trace_dump_ioctl(SWD_IOCTL_INTERFACE_SET_STATE, in_len, 0, false, 0,
					     kin, in_len);
		return STATUS_INVALID_PARAMETER;
	}
	if (is_ndr64) {
		if (body_len < 0x18U)
			return STATUS_INVALID_PARAMETER;
		top_ref  = *(const u64 *)(body + 0x00U);
		link_ptr = *(const u64 *)(body + 0x08U);
		enabled  = *(const u32 *)(body + 0x10U);
		cur = 0x18U;
	} else {
		if (body_len < 0x0CU)
			return STATUS_INVALID_PARAMETER;
		top_ref  = *(const u32 *)(body + 0x00U);
		link_ptr = *(const u32 *)(body + 0x04U);
		enabled  = *(const u32 *)(body + 0x08U);
		cur = 0x0CU;
	}
	if (!top_ref || !link_ptr)
		return STATUS_INVALID_PARAMETER;

	link = kmalloc(SWD_MAX_ID, GFP_KERNEL);
	if (!link)
		return STATUS_NO_MEMORY;
	ok = is_ndr64 ? dq_skip_ndr64_string(body, body_len, &cur, link, SWD_MAX_ID) :
			dq_skip_ndr20_string(body, body_len, &cur, link, SWD_MAX_ID);
	if (!ok || !link[0]) {
		kfree(link);
		return STATUS_INVALID_PARAMETER;
	}

	mutex_lock(&swd_lock);
	list_for_each_entry(ifc, &swd->ifaces, node) {
		if (swd_link_eq(ifc->link, link)) {
			u8 b_en = enabled ? 0xFF : 0x00;
			bool new_en = (enabled != 0U);

			changed = (ifc->enabled != new_en);
			ifc->enabled = new_en;
			swd_set_raw_prop(&ifc->props, &dq_fmtid_deviface, 3U,
					 DQ_DEVPROP_TYPE_BOOLEAN, &b_en, 1U);
			class_guid = ifc->class_guid;
			strscpy(link, ifc->link, SWD_MAX_ID);
			found = true;
			break;
		}
	}
	mutex_unlock(&swd_lock);

	if (found && changed) {
		cm_notify_interface_only(&class_guid, link, enabled != 0U);
		dq_notify_object_change(enabled ? DQ_ACTION_ADD : DQ_ACTION_REMOVE,
					DQ_OBJ_DEVICE_INTERFACE, link, &class_guid);
	}
	if (unlikely(gb_trace_session))
		pr_info("glassbone[swdevice]: IFACE_STATE fmt=%u en=%u found=%d link='%s' head=%*ph\n",
			fmt, enabled ? 1U : 0U, found, link, (int)min_t(u32, in_len, 48U), kin);
	kfree(link);
	return found ? STATUS_SUCCESS : STATUS_OBJECT_NAME_NOT_FOUND;
}

static NTSTATUS swd_handle_iface_prop_set(struct swd_device *swd, const u8 *kin, u32 in_len)
{
	const u8 *body;
	size_t body_len, cur;
	bool is_ndr64 = false, ok;
	u32 fmt = 0, parsed_props = 0;
	u64 top_ref, link_ptr, prop_ptr;
	char *link;
	LIST_HEAD(tmp_props);
	struct swd_iface *ifc;
	struct swd_prop *pr, *ptmp;
	GUID class_guid = {};
	bool found = false;

	if (!swd_unwrap_ndr(kin, in_len, &body, &body_len, &is_ndr64, &fmt)) {
		if (unlikely(gb_trace_session))
			swd_trace_dump_ioctl(SWD_IOCTL_INTERFACE_PROP_SET, in_len, 0, false, 0,
					     kin, in_len);
		return STATUS_INVALID_PARAMETER;
	}
	if (is_ndr64) {
		if (body_len < 0x20U)
			return STATUS_INVALID_PARAMETER;
		top_ref  = *(const u64 *)(body + 0x00U);
		link_ptr = *(const u64 *)(body + 0x08U);
		prop_ptr = *(const u64 *)(body + 0x18U);
		cur = 0x20U;
	} else {
		if (body_len < 0x10U)
			return STATUS_INVALID_PARAMETER;
		top_ref  = *(const u32 *)(body + 0x00U);
		link_ptr = *(const u32 *)(body + 0x04U);
		prop_ptr = *(const u32 *)(body + 0x0CU);
		cur = 0x10U;
	}
	if (!top_ref || !link_ptr)
		return STATUS_INVALID_PARAMETER;

	link = kmalloc(SWD_MAX_ID, GFP_KERNEL);
	if (!link)
		return STATUS_NO_MEMORY;
	ok = is_ndr64 ? dq_skip_ndr64_string(body, body_len, &cur, link, SWD_MAX_ID) :
			dq_skip_ndr20_string(body, body_len, &cur, link, SWD_MAX_ID);
	if (!ok || !link[0]) {
		kfree(link);
		return STATUS_INVALID_PARAMETER;
	}
	if (prop_ptr)
		parsed_props = swd_parse_ndr_props(body, body_len, &cur, is_ndr64, &tmp_props);

	{
		bool any_changed = false;

		mutex_lock(&swd_lock);
		list_for_each_entry(ifc, &swd->ifaces, node) {
			if (swd_link_eq(ifc->link, link)) {
				list_for_each_entry_safe(pr, ptmp, &tmp_props, node) {
					u8 pkey[20];
					bool chg = false;

					memcpy(pkey, &pr->fmtid, 16);
					memcpy(pkey + 16, &pr->pid, 4);
					(void)swd_set_prop_in_list_tracked(&ifc->props, pkey,
									   pr->type, pr->data,
									   pr->len, false, &chg);
					if (chg)
						any_changed = true;
				}
				class_guid = ifc->class_guid;
				strscpy(link, ifc->link, SWD_MAX_ID);
				found = true;
				break;
			}
		}
		mutex_unlock(&swd_lock);

		if (found && any_changed)
			dq_notify_object_change(DQ_ACTION_UPDATE, DQ_OBJ_DEVICE_INTERFACE,
						link, &class_guid);
	}
	if (unlikely(gb_trace_session))
		pr_info("glassbone[swdevice]: IFACE_PROP_SET fmt=%u props=%u found=%d link='%s' head=%*ph\n",
			fmt, parsed_props, found, link, (int)min_t(u32, in_len, 48U), kin);
	kfree(link);
	swd_free_prop_list(&tmp_props);
	return found ? STATUS_SUCCESS : STATUS_OBJECT_NAME_NOT_FOUND;
}

static NTSTATUS swd_handle_set_lifetime(struct swd_device *swd, const u8 *kin, u32 in_len)
{
	u32 lt = 0;

	if (in_len == sizeof(u32)) {
		memcpy(&lt, kin, sizeof(lt));
	} else {
		const u8 *body;
		size_t body_len;
		bool is_ndr64 = false;

		if (!swd_unwrap_ndr(kin, in_len, &body, &body_len, &is_ndr64, NULL)) {
			if (unlikely(gb_trace_session))
				swd_trace_dump_ioctl(SWD_IOCTL_SET_LIFETIME, in_len, 0, false, 0,
						     kin, in_len);
			return STATUS_INVALID_PARAMETER;
		}
		if (is_ndr64) {
			if (body_len < 12U)
				return STATUS_INVALID_PARAMETER;
			lt = *(const u32 *)(body + 8U);
		} else {
			if (body_len < 8U)
				return STATUS_INVALID_PARAMETER;
			lt = *(const u32 *)(body + 4U);
		}
	}
	if (lt > SWD_LIFETIME_PARENT_PRESENT)
		return STATUS_INVALID_PARAMETER;
	mutex_lock(&swd_lock);
	swd->lifetime = lt;
	mutex_unlock(&swd_lock);
	if (unlikely(gb_trace_session))
		pr_info("glassbone[swdevice]: SET_LIFETIME lifetime=%u head=%*ph\n",
			lt, (int)min_t(u32, in_len, 32U), kin);
	return STATUS_SUCCESS;
}

static NTSTATUS swd_cm_open_or_create_path_ex(const char *path, ULONG handle_attrs, PHANDLE reg_h)
{
	WCHAR *wide;
	char *prefix;
	const char *p;
	ULONG disp = 0;
	NTSTATUS st;
	size_t n, i;

	wide = kmalloc_array(512, sizeof(WCHAR), GFP_KERNEL);
	prefix = kmalloc(512, GFP_KERNEL);
	if (!wide || !prefix) {
		kfree(wide);
		kfree(prefix);
		return STATUS_INSUFFICIENT_RESOURCES;
	}

	n = min_t(size_t, strlen(path), 511U);
	for (i = 0; i < n; i++)
		wide[i] = (u8)path[i];
	wide[n] = 0;
	st = gb_cm_open_key(NULL, wide, n, handle_attrs, reg_h);
	if (NT_SUCCESS(st))
		goto out;

	for (p = path + 1; *p; p++) {
		size_t plen;
		HANDLE tmp = NULL;

		if (*p != '\\')
			continue;
		plen = (size_t)(p - path);
		if (plen >= 512U || plen <= 17U)
			continue;
		memcpy(prefix, path, plen);
		prefix[plen] = '\0';
		for (i = 0; i < plen; i++)
			wide[i] = (u8)prefix[i];
		wide[plen] = 0;
		if (NT_SUCCESS(gb_cm_create_key(NULL, wide, plen, 0x00000240U,
						NULL, 0, 0 /* REG_OPTION_NON_VOLATILE */,
						&tmp, &disp)))
			gb_ob_close_handle(tmp);
	}

	n = min_t(size_t, strlen(path), 511U);
	for (i = 0; i < n; i++)
		wide[i] = (u8)path[i];
	wide[n] = 0;
	st = gb_cm_create_key(NULL, wide, n, handle_attrs,
			      NULL, 0, 0 /* REG_OPTION_NON_VOLATILE */, reg_h, &disp);
out:
	kfree(wide);
	kfree(prefix);
	return st;
}

static void swd_cm_set_sz_val(HANDLE key_h, const char *vname, const char *val)
{
	WCHAR wname[64];
	WCHAR *wval;
	size_t nlen, vlen, i;

	if (!key_h || !vname || !val)
		return;
	nlen = min_t(size_t, strlen(vname), ARRAY_SIZE(wname) - 1U);
	for (i = 0; i < nlen; i++)
		wname[i] = (u8)vname[i];
	wname[nlen] = 0;

	vlen = min_t(size_t, strlen(val), 511U);
	wval = kmalloc_array(vlen + 1U, sizeof(WCHAR), GFP_KERNEL);
	if (!wval)
		return;
	for (i = 0; i < vlen; i++)
		wval[i] = (u8)val[i];
	wval[vlen] = 0;
	(void)gb_cm_set_value(key_h, wname, nlen, 1U /* REG_SZ */,
			      (const u8 *)wval, (u32)((vlen + 1U) * sizeof(WCHAR)));
	kfree(wval);
}

static void swd_cm_seed_device_key(const char *full_inst_id)
{
	char *path;
	HANDLE kh = NULL;

	if (!full_inst_id || !full_inst_id[0])
		return;
	path = kmalloc(512, GFP_KERNEL);
	if (!path)
		return;
	snprintf(path, 512,
		 "\\Registry\\Machine\\System\\CurrentControlSet\\Enum\\%s\\Device Parameters",
		 full_inst_id);
	if (NT_SUCCESS(swd_cm_open_or_create_path_ex(path, 0x00000240U, &kh)))
		gb_ob_close_handle(kh);
	kfree(path);
}

static void swd_cm_seed_iface_key(const char *full_inst_id, const char *link)
{
	const char *body, *lbrace, *rbrace, *ref;
	size_t guid_len, base_len;
	char *path;
	HANDLE kh = NULL;

	if (!link || !link[0])
		return;
	body = swd_strip_link_prefix(link);
	lbrace = strrchr(body, '{');
	rbrace = lbrace ? strchr(lbrace, '}') : NULL;
	if (!lbrace || !rbrace || rbrace <= lbrace)
		return;
	guid_len = (size_t)(rbrace - lbrace + 1);
	base_len = (size_t)(rbrace - body + 1);
	ref = (rbrace[1] == '\\' && rbrace[2]) ? (rbrace + 2) : "";

	path = kmalloc(512, GFP_KERNEL);
	if (!path)
		return;
	snprintf(path, 512,
		 "\\Registry\\Machine\\System\\CurrentControlSet\\Control\\DeviceClasses\\%.*s\\##?#%.*s",
		 (int)guid_len, lbrace, (int)base_len, body);
	if (NT_SUCCESS(swd_cm_open_or_create_path_ex(path, 0x00000240U, &kh))) {
		if (full_inst_id && full_inst_id[0])
			swd_cm_set_sz_val(kh, "DeviceInstance", full_inst_id);
		gb_ob_close_handle(kh);
		kh = NULL;
	}
	snprintf(path, 512,
		 "\\Registry\\Machine\\System\\CurrentControlSet\\Control\\DeviceClasses\\%.*s\\##?#%.*s\\#%s",
		 (int)guid_len, lbrace, (int)base_len, body, ref);
	if (NT_SUCCESS(swd_cm_open_or_create_path_ex(path, 0x00000240U, &kh))) {
		swd_cm_set_sz_val(kh, "SymbolicLink", link);
		gb_ob_close_handle(kh);
		kh = NULL;
	}
	snprintf(path, 512,
		 "\\Registry\\Machine\\System\\CurrentControlSet\\Control\\DeviceClasses\\%.*s\\##?#%.*s\\#%s\\Device Parameters",
		 (int)guid_len, lbrace, (int)base_len, body, ref);
	if (NT_SUCCESS(swd_cm_open_or_create_path_ex(path, 0x00000240U, &kh)))
		gb_ob_close_handle(kh);
	kfree(path);
}

NTSTATUS gb_swdevice_open_reg_key(bool is_iface, const char *obj_name, u32 cm_flags,
				  bool create, PHANDLE out_h)
{
	struct swd_device *swd;
	struct swd_iface *ifc;
	bool found = false, is_aep = false;
	char *path;
	NTSTATUS st;

	(void)create;
	if (!obj_name || !obj_name[0] || !out_h)
		return STATUS_INVALID_PARAMETER;
	*out_h = NULL;

	mutex_lock(&swd_lock);
	list_for_each_entry(swd, &swd_devices, node) {
		if (!swd->created || swd->closed)
			continue;
		if (!is_iface) {
			if (strcasecmp(swd->full_inst_id, obj_name) == 0) {
				found = true;
				is_aep = swd_is_audio_endpoint_dev(swd);
				break;
			}
		} else {
			list_for_each_entry(ifc, &swd->ifaces, node) {
				if (swd_link_eq(ifc->link, obj_name)) {
					found = true;
					goto done_scan;
				}
			}
		}
	}
done_scan:
	mutex_unlock(&swd_lock);
	if (!found)
		return STATUS_OBJECT_NAME_NOT_FOUND;

	path = kmalloc(512, GFP_KERNEL);
	if (!path)
		return STATUS_INSUFFICIENT_RESOURCES;

	if (!is_iface) {
		if ((cm_flags & 0x0FU) == 2U)
			strscpy(path,
				is_aep ?
				"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Class\\{c166523c-fe0c-4a94-a586-f1a80cfbbf3e}\\0000" :
				"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Class\\{62f9c741-b25a-46ce-b54c-9bccce08b6f2}\\0000",
				512);
		else
			snprintf(path, 512,
				 "\\Registry\\Machine\\System\\CurrentControlSet\\Enum\\%s\\Device Parameters",
				 obj_name);
	} else {
		const char *body = obj_name;
		const char *lbrace, *rbrace, *ref;
		size_t guid_len, base_len;

		body = swd_strip_link_prefix(obj_name);
		lbrace = strrchr(body, '{');
		rbrace = lbrace ? strchr(lbrace, '}') : NULL;
		if (!lbrace || !rbrace || rbrace <= lbrace) {
			kfree(path);
			return STATUS_OBJECT_NAME_INVALID;
		}
		guid_len = (size_t)(rbrace - lbrace + 1);
		base_len = (size_t)(rbrace - body + 1);
		ref = (rbrace[1] == '\\' && rbrace[2]) ? (rbrace + 2) : "";
		snprintf(path, 512,
			 "\\Registry\\Machine\\System\\CurrentControlSet\\Control\\DeviceClasses\\%.*s\\##?#%.*s\\#%s\\Device Parameters",
			 (int)guid_len, lbrace, (int)base_len, body, ref);
	}

	st = swd_cm_open_or_create_path_ex(path, 0x00000040U, out_h);
	kfree(path);
	return st;
}

NTSTATUS gb_swdevice_get_dev_reg_prop(const char *inst_id, u32 cm_drp,
				      void *out_data, u32 cap_bytes,
				      u32 *req_bytes, u32 *reg_type)
{
	u8 pk[20];
	u32 pid = 0, ptype = 0, rsz = 0;
	NTSTATUS st;

	if (!inst_id || !inst_id[0] || !req_bytes || !reg_type)
		return STATUS_INVALID_PARAMETER;
	*req_bytes = 0;
	*reg_type = 0;

	if (!gb_swdevice_exists(inst_id))
		return STATUS_OBJECT_NAME_NOT_FOUND;

	switch (cm_drp) {
	case 1U:  pid = 2U;  *reg_type = 1U; break; /* CM_DRP_DEVICEDESC -> REG_SZ */
	case 2U:  pid = 3U;  *reg_type = 7U; break; /* CM_DRP_HARDWAREID -> REG_MULTI_SZ */
	case 3U:  pid = 4U;  *reg_type = 7U; break; /* CM_DRP_COMPATIBLEIDS -> REG_MULTI_SZ */
	case 5U:  pid = 6U;  *reg_type = 1U; break; /* CM_DRP_SERVICE -> REG_SZ */
	case 8U:  pid = 9U;  *reg_type = 1U; break; /* CM_DRP_CLASS -> REG_SZ */
	case 9U: { /* CM_DRP_CLASSGUID -> REG_SZ "{xxxxxxxx-...}" */
		GUID g = {};
		char g_a[48];
		size_t n, i;
		u32 need;

		memcpy(pk, &dq_fmtid_dev_prop, 16);
		pid = 10U;
		memcpy(pk + 16, &pid, 4);
		st = gb_swdevice_query_prop(false, inst_id, pk, &g, sizeof(g), &rsz, &ptype);
		if (!NT_SUCCESS(st) || rsz != sizeof(GUID))
			return STATUS_NOT_FOUND;
		snprintf(g_a, sizeof(g_a),
			 "{%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x}",
			 g.Data1, g.Data2, g.Data3,
			 g.Data4[0], g.Data4[1], g.Data4[2], g.Data4[3],
			 g.Data4[4], g.Data4[5], g.Data4[6], g.Data4[7]);
		n = strlen(g_a);
		need = (u32)((n + 1U) * sizeof(WCHAR));
		*req_bytes = need;
		*reg_type = 1U;
		if (!out_data || cap_bytes < need)
			return STATUS_BUFFER_TOO_SMALL;
		for (i = 0; i < n; i++)
			((WCHAR *)out_data)[i] = (u8)g_a[i];
		((WCHAR *)out_data)[n] = 0;
		return STATUS_SUCCESS;
	}
	case 10U: pid = 11U; *reg_type = 1U; break; /* CM_DRP_DRIVER -> REG_SZ */
	case 12U: pid = 13U; *reg_type = 1U; break; /* CM_DRP_MFG -> REG_SZ */
	case 13U: pid = 14U; *reg_type = 1U; break; /* CM_DRP_FRIENDLYNAME -> REG_SZ */
	case 14U: pid = 15U; *reg_type = 1U; break; /* CM_DRP_LOCATION_INFORMATION -> REG_SZ */
	case 16U: pid = 17U; *reg_type = 4U; break; /* CM_DRP_CAPABILITIES -> REG_DWORD */
	case 23U: pid = 24U; *reg_type = 1U; break; /* CM_DRP_ENUMERATOR_NAME -> REG_SZ */
	case 35U: pid = 36U; *reg_type = 4U; break; /* CM_DRP_INSTALL_STATE -> REG_DWORD */
	default:
		return STATUS_NOT_FOUND;
	}

	memcpy(pk, &dq_fmtid_dev_prop, 16);
	memcpy(pk + 16, &pid, 4);
	st = gb_swdevice_query_prop(false, inst_id, pk, out_data, cap_bytes, req_bytes, &ptype);
	if (!NT_SUCCESS(st) && st != STATUS_BUFFER_TOO_SMALL)
		*reg_type = 0;
	return st;
}

NTSTATUS gb_swdevice_get_iface_alias(const char *sym_link, const GUID *alias_guid,
				     WCHAR *out_buf, u32 cap_bytes, u32 *req_bytes)
{
	struct swd_device *swd;
	struct swd_iface *ifc, *cand;
	char match[SWD_MAX_ID];
	bool src_found = false, alias_found = false;
	size_t n, i;
	u32 need;

	if (!sym_link || !sym_link[0] || !alias_guid || !req_bytes)
		return STATUS_INVALID_PARAMETER;
	*req_bytes = 0;

	mutex_lock(&swd_lock);
	list_for_each_entry(swd, &swd_devices, node) {
		if (!swd->created || swd->closed)
			continue;
		list_for_each_entry(ifc, &swd->ifaces, node) {
			if (!swd_link_eq(ifc->link, sym_link))
				continue;
			src_found = true;
			list_for_each_entry(cand, &swd->ifaces, node) {
				if (memcmp(&cand->class_guid, alias_guid, sizeof(GUID)) != 0)
					continue;
				if (strcasecmp(cand->ref_str, ifc->ref_str) != 0)
					continue;
				dq_normalize_win32_link(cand->link, match, sizeof(match));
				alias_found = true;
				break;
			}
			goto done;
		}
	}
done:
	mutex_unlock(&swd_lock);

	if (!src_found)
		return STATUS_OBJECT_NAME_NOT_FOUND;
	if (!alias_found)
		return (NTSTATUS)0xC00002B9L; /* STATUS_NO_INTERFACE */
	n = strlen(match);
	need = (u32)((n + 1U) * sizeof(WCHAR));
	*req_bytes = need;
	if (!out_buf || cap_bytes < need)
		return STATUS_BUFFER_TOO_SMALL;
	for (i = 0; i < n; i++)
		out_buf[i] = (u8)match[i];
	out_buf[n] = 0;
	return STATUS_SUCCESS;
}

NTSTATUS gb_swdevice_get_related_dev_instance(const char *inst_id, u32 relation,
					      WCHAR *out_buf, u32 cap_bytes, u32 *req_bytes)
{
	struct swd_device *swd;
	char match[SWD_MAX_ID];
	char self_parent[SWD_MAX_ID];
	bool found = false, self_seen = false;
	size_t n, i;
	u32 need;

	if (!req_bytes)
		return STATUS_INVALID_PARAMETER;
	*req_bytes = 0;
	if (!inst_id || !inst_id[0])
		inst_id = "HTREE\\ROOT\\0";

	match[0] = '\0';
	self_parent[0] = '\0';

	mutex_lock(&swd_lock);
	if (relation == 1U) { /* Parent of a SwDevice */
		list_for_each_entry(swd, &swd_devices, node) {
			if (swd->created && !swd->closed &&
			    strcasecmp(swd->full_inst_id, inst_id) == 0) {
				strscpy(match, swd->parent_id[0] ? swd->parent_id : "HTREE\\ROOT\\0",
					sizeof(match));
				found = true;
				break;
			}
		}
	} else if (relation == 2U) { /* First SwDevice child of inst_id */
		list_for_each_entry(swd, &swd_devices, node) {
			const char *par = swd->parent_id[0] ? swd->parent_id : "HTREE\\ROOT\\0";

			if (swd->created && !swd->closed &&
			    strcasecmp(par, inst_id) == 0) {
				strscpy(match, swd->full_inst_id, sizeof(match));
				found = true;
				break;
			}
		}
	} else if (relation == 3U) { /* Next SwDevice sibling sharing the same parent */
		list_for_each_entry(swd, &swd_devices, node) {
			if (!swd->created || swd->closed)
				continue;
			if (!self_seen) {
				if (strcasecmp(swd->full_inst_id, inst_id) == 0) {
					strscpy(self_parent,
						swd->parent_id[0] ? swd->parent_id : "HTREE\\ROOT\\0",
						sizeof(self_parent));
					self_seen = true;
				}
				continue;
			}
			if (strcasecmp(swd->parent_id[0] ? swd->parent_id : "HTREE\\ROOT\\0",
				       self_parent) == 0) {
				strscpy(match, swd->full_inst_id, sizeof(match));
				found = true;
				break;
			}
		}
	}
	mutex_unlock(&swd_lock);

	if (!found)
		return (relation == 2U || self_seen) ? STATUS_NO_SUCH_DEVICE :
						       STATUS_OBJECT_NAME_NOT_FOUND;
	n = strlen(match);
	need = (u32)((n + 1U) * sizeof(WCHAR));
	*req_bytes = need;
	if (!out_buf || cap_bytes < need)
		return STATUS_BUFFER_TOO_SMALL;
	for (i = 0; i < n; i++)
		out_buf[i] = (u8)match[i];
	out_buf[n] = 0;
	return STATUS_SUCCESS;
}

NTSTATUS gb_swdevice_get_parent_instance(const char *inst_id, WCHAR *out_buf,
					 u32 cap_bytes, u32 *req_bytes)
{
	return gb_swdevice_get_related_dev_instance(inst_id, 1U, out_buf, cap_bytes, req_bytes);
}

NTSTATUS gb_swdevice_query_children_prop(const char *parent_inst_id, void *out_data,
					 u32 cap_bytes, u32 *req_bytes, u32 *prop_type)
{
	struct swd_device *swd;
	size_t total_wchars = 1U;
	WCHAR *dst = out_data;
	u32 need, count = 0;

	if (!parent_inst_id || !parent_inst_id[0] || !req_bytes || !prop_type)
		return STATUS_INVALID_PARAMETER;
	*req_bytes = 0;
	*prop_type = 0;

	mutex_lock(&swd_lock);
	list_for_each_entry(swd, &swd_devices, node) {
		const char *par = swd->parent_id[0] ? swd->parent_id : "HTREE\\ROOT\\0";

		if (!swd->created || swd->closed || !swd->full_inst_id[0])
			continue;
		if (strcasecmp(par, parent_inst_id) != 0)
			continue;
		total_wchars += strlen(swd->full_inst_id) + 1U;
		count++;
	}
	if (count == 0) {
		mutex_unlock(&swd_lock);
		return STATUS_NOT_FOUND;
	}
	need = (u32)(total_wchars * sizeof(WCHAR));
	*req_bytes = need;
	*prop_type = DQ_DEVPROP_TYPE_STRING_LIST;
	if (!out_data || cap_bytes < need) {
		mutex_unlock(&swd_lock);
		return STATUS_BUFFER_TOO_SMALL;
	}
	list_for_each_entry(swd, &swd_devices, node) {
		const char *par = swd->parent_id[0] ? swd->parent_id : "HTREE\\ROOT\\0";
		size_t n, i;

		if (!swd->created || swd->closed || !swd->full_inst_id[0])
			continue;
		if (strcasecmp(par, parent_inst_id) != 0)
			continue;
		n = strlen(swd->full_inst_id);
		for (i = 0; i < n; i++)
			*dst++ = (u8)swd->full_inst_id[i];
		*dst++ = 0;
	}
	*dst = 0;
	mutex_unlock(&swd_lock);
	return STATUS_SUCCESS;
}

NTSTATUS gb_swdevice_ioctl(struct gb_file *f, u32 ioctl, u64 in_ptr, u32 in_len,
			   u64 out_ptr, u32 out_len, HANDLE ev_h, u64 apc_ctx,
			   u64 iosb_ptr)
{
	struct swd_device *swd;
	NTSTATUS st = STATUS_NOT_SUPPORTED;
	u64 info = 0;
	u8 *kin = NULL;
	u32 klen = 0;

	if (!f)
		return STATUS_INVALID_HANDLE;
	swd = swd_get_by_file(f);
	if (!swd)
		return STATUS_INVALID_HANDLE;

	if (in_len > 65536U) {
		st = STATUS_INVALID_PARAMETER;
		goto out;
	}
	if (in_ptr && in_len > 0) {
		klen = in_len;
		kin = kvmalloc(klen, GFP_KERNEL);
		if (!kin) {
			st = STATUS_NO_MEMORY;
			klen = 0;
			goto out;
		}
		if (copy_from_user(kin, u64_to_user_ptr(in_ptr), klen)) {
			kvfree(kin);
			kin = NULL;
			klen = 0;
			st = STATUS_ACCESS_VIOLATION;
			goto out;
		}
	}

	switch (ioctl) {
	case SWD_IOCTL_CREATE:
		if (!kin || klen < 16U)
			st = STATUS_INVALID_PARAMETER;
		else
			st = swd_handle_create(swd, kin, klen, out_ptr, out_len, &info);
		break;
	case SWD_IOCTL_PROPERTY_SET:
		if (!kin || klen < 4U)
			st = STATUS_INVALID_PARAMETER;
		else
			st = swd_handle_prop_set(swd, kin, klen);
		break;
	case SWD_IOCTL_INTERFACE_REGISTER:
		if (!kin || klen < 16U)
			st = STATUS_INVALID_PARAMETER;
		else
			st = swd_handle_iface_register(swd, kin, klen, out_ptr, out_len, &info);
		break;
	case SWD_IOCTL_INTERFACE_SET_STATE:
		if (!kin || klen < 16U)
			st = STATUS_INVALID_PARAMETER;
		else
			st = swd_handle_iface_set_state(swd, kin, klen);
		break;
	case SWD_IOCTL_INTERFACE_PROP_SET:
		if (!kin || klen < 16U)
			st = STATUS_INVALID_PARAMETER;
		else
			st = swd_handle_iface_prop_set(swd, kin, klen);
		break;
	case SWD_IOCTL_SET_LIFETIME:
		if (!kin || klen < 4U)
			st = STATUS_INVALID_PARAMETER;
		else
			st = swd_handle_set_lifetime(swd, kin, klen);
		break;
	case SWD_IOCTL_GET_LIFETIME: {
		u32 lt;

		if (!out_ptr) {
			st = STATUS_ACCESS_VIOLATION;
			break;
		}
		if (out_len < sizeof(lt)) {
			st = STATUS_BUFFER_TOO_SMALL;
			break;
		}
		mutex_lock(&swd_lock);
		lt = swd->lifetime;
		mutex_unlock(&swd_lock);
		if (copy_to_user(u64_to_user_ptr(out_ptr), &lt, sizeof(lt))) {
			st = STATUS_ACCESS_VIOLATION;
			break;
		}
		info = sizeof(lt);
		st = STATUS_SUCCESS;
		if (unlikely(gb_trace_session))
			pr_info("glassbone[swdevice]: GET_LIFETIME -> %u\n", lt);
		break;
	}
	default:
		if (unlikely(gb_trace_session))
			swd_trace_dump_ioctl(ioctl, in_len, out_len, !!ev_h, apc_ctx, kin, klen);
		st = STATUS_NOT_SUPPORTED;
		break;
	}

out:
	kvfree(kin);
	swd_put(swd);
	dq_write_iosb_user(iosb_ptr, st, info);
	dq_signal_event_handle(ev_h);
	return st;
}
