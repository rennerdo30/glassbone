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
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/uaccess.h>
#include <linux/version.h>
#include <linux/workqueue.h>

#include "nt_cmnotify.h"
#include "nt_exports.h"
#include "nt_file.h"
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

/* Called under the interface registry lock. No user access, driver callback,
 * allocations or sleeping here. Detach before draining work on release.
 */
void gb_cmnotify_interface(const GUID *guid, const char *link, bool arrival)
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
				if (!inst_a[0] || !gb_pnp_validate_dev_instance(inst_a))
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
	if (unlikely(gb_trace_session))
		pr_info_ratelimited("glassbone[cmnotify]: ioctl=%x grant=%x in=%u out=%u event=%d apc=%d ctx=%d -> %08x bytes=%llu\n",
				    code, grant, len, size, !!a[1], !!a[2], !!a[3], (u32)st, *info);
	return st;
}
