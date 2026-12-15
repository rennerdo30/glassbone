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
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/uaccess.h>

#include "nt_cmnotify.h"
#include "nt_exports.h"
#include "nt_ke.h"
#include "nt_ob.h"

#define CM_REGISTER     0x00470800U
#define CM_GET          0x00470804U
#define CM_MAX_WATCHES  256U

struct gb_cmnotify {
	struct list_head node;
	PKEVENT event;
	bool closed;
	bool pending;
};

static DEFINE_SPINLOCK(cm_lock);
static LIST_HEAD(cm_watches);
static unsigned int cm_count;

struct gb_cmnotify *gb_cmnotify_create(void)
{
	struct gb_cmnotify *watch = kzalloc(sizeof(*watch), GFP_KERNEL_ACCOUNT);

	if (watch)
		INIT_LIST_HEAD(&watch->node);
	return watch;
}

static void cm_detach_locked(struct gb_cmnotify *watch)
{
	if (!list_empty(&watch->node)) {
		list_del_init(&watch->node);
		cm_count--;
		gb_ke_reset_event(watch->event);
	}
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

void gb_cmnotify_free(struct gb_cmnotify *watch)
{
	if (!watch)
		return;
	gb_cmnotify_close(watch);
	if (watch->event)
		gb_ob_dereference(watch->event);
	kfree(watch);
}

/* Called under the interface registry lock. No user access, driver callback,
 * allocations or sleeping here. The event object stays referenced until
 * after the registration is removed, even if its user handle was recycled.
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
		watch->pending = true;
		gb_ke_set_event(watch->event);
		matched++;
	}
	spin_unlock_irqrestore(&cm_lock, flags);
	if (unlikely(gb_trace_session) && matched)
		pr_info_ratelimited("glassbone[cmnotify]: interface arrival=%d watchers=%u\n",
				    arrival, matched);
}

static NTSTATUS cm_register(struct gb_cmnotify *watch, void __user *out, u32 size, u64 *info)
{
	PVOID event;
	HANDLE h;
	unsigned long flags;
	NTSTATUS st;
	u64 handle;

	if (size < sizeof(handle))
		return STATUS_BUFFER_TOO_SMALL;
	st = gb_ob_create_object(gb_ke_event_type, NULL, 0, NULL, sizeof(KEVENT), &event);
	if (!NT_SUCCESS(st))
		return st;
	gb_ke_initialize_event(event, NotificationEvent, false);
	st = gb_ob_create_handle(event, 0x00100003U, 0, &h);
	if (!NT_SUCCESS(st))
		goto drop;

	spin_lock_irqsave(&cm_lock, flags);
	if (watch->closed)
		st = STATUS_INVALID_HANDLE;
	else if (watch->event)
		st = STATUS_ALREADY_REGISTERED;
	else if (cm_count >= CM_MAX_WATCHES)
		st = STATUS_INSUFFICIENT_RESOURCES;
	else {
		watch->event = event;
		list_add_tail(&watch->node, &cm_watches);
		cm_count++;
	}
	spin_unlock_irqrestore(&cm_lock, flags);
	if (!NT_SUCCESS(st))
		goto undo;
	handle = (u64)(uintptr_t)h;
	if (copy_to_user(out, &handle, sizeof(handle))) {
		spin_lock_irqsave(&cm_lock, flags);
		cm_detach_locked(watch);
		watch->event = NULL;
		spin_unlock_irqrestore(&cm_lock, flags);
		st = STATUS_ACCESS_VIOLATION;
		goto undo;
	}
	*info = sizeof(handle);
	return STATUS_SUCCESS;

undo:
	gb_ob_close_handle(h);
drop:
	gb_ob_dereference(event);
	return st;
}

NTSTATUS gb_cmnotify_ioctl(struct gb_cmnotify *watch, ACCESS_MASK grant, const u64 *a, u64 *info)
{
	const void __user *in = u64_to_user_ptr(a[6]);
	void __user *out = u64_to_user_ptr(a[8]);
	u32 code = a[5], len = a[7], size = a[9];
	unsigned long flags;
	NTSTATUS st;

	if (unlikely(gb_trace_session)) {
		u32 hdr[4];
		bool public_layout = len == 416 && !copy_from_user(hdr, in, sizeof(hdr)) &&
			hdr[0] == len && hdr[1] < 4 && hdr[2] < 3 && !hdr[3];

		pr_info_ratelimited("glassbone[cmnotify]: ioctl=%x grant=%x in=%u out=%u event=%d apc=%d ctx=%d filter=%d\n",
				    code, grant, len, size, !!a[1], !!a[2], !!a[3], public_layout);
	}
	if (a[2])
		return STATUS_NOT_SUPPORTED;
	if ((len && !access_ok(in, len)) || (size && !access_ok(out, size)))
		return STATUS_ACCESS_VIOLATION;
	switch (code) {
	case CM_REGISTER:
		/* The existing device contract uses an unfiltered, empty input
		 * and one returned event handle. Never widen an unknown filter. */
		if (len)
			return STATUS_NOT_SUPPORTED;
		return cm_register(watch, out, size, info);
	case CM_GET:
		spin_lock_irqsave(&cm_lock, flags);
		if (watch->closed || !watch->event)
			st = STATUS_INVALID_HANDLE;
		else if (!watch->pending)
			st = STATUS_NO_MORE_ENTRIES;
		else
			/* The public CM_NOTIFY_EVENT_DATA is a callback argument.
			 * No validated private DeviceApi encoding for it yet. */
			st = STATUS_NOT_SUPPORTED;
		spin_unlock_irqrestore(&cm_lock, flags);
		return st;
	default:
		return STATUS_INVALID_DEVICE_REQUEST;
	}
}
