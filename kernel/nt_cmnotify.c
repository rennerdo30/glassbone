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
#include <linux/workqueue.h>

#include "nt_cmnotify.h"
#include "nt_exports.h"
#include "nt_wnf.h"

#define CM_REGISTER     0x00470800U
#define CM_GET          0x00470804U
#define CM_UNREGISTER   0x0047080cU
#define CM_MAX_WATCHES  256U

struct cm_selector {
	GUID class_id;
	bool all_classes;
};

struct gb_cmnotify {
	struct list_head node;
	struct mutex operations;
	struct gb_wnf_source source;
	u32 queued;
	struct cm_selector selector;
	bool closed;
	bool pending;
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
		u32 changes = 0;

		spin_lock_irqsave(&cm_lock, flags);
		list_for_each_entry(watch, &cm_watches, node) {
			if (!watch->queued)
				continue;
			changes = watch->queued;
			watch->queued = 0;
			source = watch->source;
			list_move_tail(&watch->node, &cm_watches);
			break;
		}
		spin_unlock_irqrestore(&cm_lock, flags);
		if (!changes)
			return;
		gb_wnf_source_publish(&source, changes);
		cond_resched();
	}
}
static DECLARE_WORK(cm_work, cm_publish);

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
			pr_info_ratelimited("glassbone[cmnotify]: detach all=%d pending=%d\n",
					    watch->selector.all_classes, watch->pending);
		list_del_init(&watch->node);
		cm_count--;
	}
	watch->queued = 0;
	watch->pending = false;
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
	unsigned long flags;
	unsigned int matched = 0;

	if (!guid || !link || !*link)
		return;
	spin_lock_irqsave(&cm_lock, flags);
	list_for_each_entry(watch, &cm_watches, node) {
		if (!watch->selector.all_classes &&
		    memcmp(&watch->selector.class_id, guid, sizeof(*guid)))
			continue;
		watch->pending = true;
		if (watch->queued != U32_MAX)
			watch->queued++;
		matched++;
	}
	if (matched)
		schedule_work(&cm_work);
	spin_unlock_irqrestore(&cm_lock, flags);
	if (unlikely(gb_trace_session) && matched)
		pr_info_ratelimited("glassbone[cmnotify]: interface arrival=%d watchers=%u\n",
				    arrival, matched);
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
	st = gb_wnf_source_create(&source);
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

/* Three independent x64 cfgmgr32 registrations place the public filter
 * after an opaque prefix. Never store that prefix or interpret it as a
 * pointer. Only a validated device-interface selector survives the call.
 * https://learn.microsoft.com/windows/win32/api/cfgmgr32/ns-cfgmgr32-cm_notify_filter
 */
struct cm_registration {
	u8 prefix[520];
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
	} else if (request->filter.type) {
		st = STATUS_NOT_SUPPORTED; /* Device handle and instance notifications. */
	} else if (request->filter.flags > 1 ||
		   (request->filter.flags && memchr_inv(&request->filter.target.class_id,
							0, sizeof(GUID)))) {
		st = STATUS_INVALID_PARAMETER;
	} else {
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
		spin_lock_irqsave(&cm_lock, flags);
		if (watch->closed || list_empty(&watch->node))
			st = STATUS_INVALID_HANDLE;
		else if (!watch->pending)
			st = STATUS_NO_MORE_ENTRIES;
		else {
			/* The public CM_NOTIFY_EVENT_DATA is a callback argument.
			 * Do not invent a private wire record. */
			st = STATUS_NOT_SUPPORTED;
		}
		spin_unlock_irqrestore(&cm_lock, flags);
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
