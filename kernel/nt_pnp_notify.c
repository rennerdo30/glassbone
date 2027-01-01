// SPDX-License-Identifier: GPL-2.0-only
/*
 * What drivers hear of devices that come and go: IoRegisterPlugPlayNotification.
 *
 * A driver can wait for interfaces of a class, as win32k does for keyboards and gamepads. And when it has opened a device it can ask
 * to hear before that is removed, so it can close it, and when it has been pulled out.
 */
#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/wait.h>

#include "driver_host.h"
#include "nt_exports.h"
#include "nt_exports_internal.h"
#include "nt_pnp_notify.h"

/* IO_NOTIFICATION_EVENT_CATEGORY */
#define HARDWARE_PROFILE 1U
#define INTERFACE        2U
#define TARGET_DEVICE    3U
#define INCLUDE_EXISTING 1U /* PNPNOTIFY_DEVICE_INTERFACE_INCLUDE_EXISTING_INTERFACES */

/* DEVICE_INTERFACE_CHANGE_NOTIFICATION */
struct interface_notice {
	u16 version, size;
	GUID event, class;
	u32 pad;
	PUNICODE_STRING link;
};
static_assert(sizeof(struct interface_notice) == 0x30);

/* TARGET_DEVICE_REMOVAL_NOTIFICATION */
struct target_notice {
	u16 version, size;
	GUID event;
	u32 pad;
	PVOID file;
};
static_assert(sizeof(struct target_notice) == 0x20);

static const GUID arrival = { 0xcb3a4004U, 0x46f0U, 0x11d0U, { 0xb0, 0x8f, 0x00, 0x60, 0x97, 0x13, 0x05, 0x3f } };
static const GUID removal = { 0xcb3a4005U, 0x46f0U, 0x11d0U, { 0xb0, 0x8f, 0x00, 0x60, 0x97, 0x13, 0x05, 0x3f } };
static const GUID target_events[] = {
	[GB_PNP_QUERY_REMOVE]     = { 0xcb3a4006U, 0x46f0U, 0x11d0U, { 0xb0, 0x8f, 0x00, 0x60, 0x97, 0x13, 0x05, 0x3f } },
	[GB_PNP_REMOVE_CANCELLED] = { 0xcb3a4007U, 0x46f0U, 0x11d0U, { 0xb0, 0x8f, 0x00, 0x60, 0x97, 0x13, 0x05, 0x3f } },
	[GB_PNP_REMOVE_COMPLETE]  = { 0xcb3a4008U, 0x46f0U, 0x11d0U, { 0xb0, 0x8f, 0x00, 0x60, 0x97, 0x13, 0x05, 0x3f } },
};

struct listener {
	struct list_head list;
	struct gb_loaded_driver *driver;
	u32 category;
	GUID class;
	const FILE_OBJECT *file;
	void *routine;
	PVOID context;
	struct mutex turn;          /* it hears one thing after the other */
	struct task_struct *telling;
	unsigned int users;         /* who looks at it right now; the last one frees it when it is over */
	bool over;
};

static DEFINE_SPINLOCK(lock);
static LIST_HEAD(listeners);
static DECLARE_WAIT_QUEUE_HEAD(freed);

static void let_go_locked(struct listener *l)
{
	if (--l->users || !l->over)
		return;
	list_del(&l->list);
	kfree(l);
	wake_up_all(&freed);
}

/* The one after @l, or the first. It stays until the next call; the loop has to run to its end. */
static struct listener *next_listener(struct listener *l, u32 category)
{
	struct list_head *at;
	struct listener *found = NULL;
	unsigned long flags;

	spin_lock_irqsave(&lock, flags);
	for (at = l ? l->list.next : listeners.next; at != &listeners; at = at->next) {
		struct listener *other = list_entry(at, struct listener, list);

		if (!other->over && other->category == category) {
			found = other;
			found->users++;
			break;
		}
	}
	if (l)
		let_go_locked(l);
	spin_unlock_irqrestore(&lock, flags);
	return found;
}

static NTSTATUS tell(struct listener *l, const void *notice)
{
	const bool nested = READ_ONCE(l->telling) == current;
	NTSTATUS st = STATUS_SUCCESS;

	if (!nested) {
		mutex_lock(&l->turn);
		WRITE_ONCE(l->telling, current);
	}
	if (!READ_ONCE(l->over))
		st = (NTSTATUS)gb_win64_call2_catch(l->routine, (u64)(uintptr_t)notice, (u64)(uintptr_t)l->context);
	if (!nested) {
		WRITE_ONCE(l->telling, NULL);
		mutex_unlock(&l->turn);
	}
	return st;
}

static void tell_of_interface(struct listener *l, const GUID *class, const char *link, bool is_there)
{
	struct interface_notice notice = { .version = 1, .size = sizeof(notice), .event = is_there ? arrival : removal, .class = *class };
	WCHAR *wide = kzalloc(GLASSBONE_MAX_NAME * sizeof(WCHAR), GFP_KERNEL);
	UNICODE_STRING name = { .Buffer = wide };

	if (!wide)
		return;
	name.Length = (USHORT)(max(gb_ascii_to_utf16(link, wide, GLASSBONE_MAX_NAME - 1), 0) * sizeof(WCHAR));
	name.MaximumLength = name.Length + sizeof(WCHAR);
	notice.link = &name;
	tell(l, &notice);
	kfree(wide);
}

void gb_pnp_tell_interface(const GUID *class, const char *link, bool is_there)
{
	struct listener *l = NULL;

	while ((l = next_listener(l, INTERFACE)))
		if (!memcmp(&l->class, class, sizeof(*class)))
			tell_of_interface(l, class, link, is_there);
}

static bool is_in_stack(PDEVICE_OBJECT pdo, PVOID device)
{
	for (; pdo; pdo = pdo->AttachedDevice)
		if (pdo == device)
			return true;
	return false;
}

NTSTATUS gb_pnp_tell_target(PDEVICE_OBJECT pdo, enum gb_pnp_target_event event)
{
	struct target_notice notice = { .version = 1, .size = sizeof(notice), .event = target_events[event] };
	struct listener *l = NULL;
	NTSTATUS st = STATUS_SUCCESS;

	while ((l = next_listener(l, TARGET_DEVICE))) {
		NTSTATUS said;

		if (!is_in_stack(pdo, l->file->device_object))
			continue;
		notice.file = (PVOID)l->file;
		said = tell(l, &notice);
		if (NT_SUCCESS(st) && event == GB_PNP_QUERY_REMOVE)
			st = said;
	}
	return st;
}

static NTSTATUS NTAPI pnp_IoRegisterPlugPlayNotification(ULONG category, ULONG flags, PVOID what, PDRIVER_OBJECT driver, PVOID routine,
							 PVOID context, PVOID *entry)
{
	char (*links)[GLASSBONE_MAX_NAME];
	struct listener *l;
	unsigned long irq;
	size_t count, i;

	(void)driver;
	if (!routine || !entry || (category != HARDWARE_PROFILE && !what))
		return STATUS_INVALID_PARAMETER;
	l = kzalloc(sizeof(*l), GFP_KERNEL);
	if (!l)
		return STATUS_INSUFFICIENT_RESOURCES;
	mutex_init(&l->turn);
	l->driver = gb_driver_of_routine(routine);
	l->category = category;
	l->routine = routine;
	l->context = context;
	if (category == INTERFACE)
		l->class = *(const GUID *)what;
	else if (category == TARGET_DEVICE)
		l->file = what;
	l->users = 1;
	*entry = l;
	spin_lock_irqsave(&lock, irq);
	list_add_tail(&l->list, &listeners);
	spin_unlock_irqrestore(&lock, irq);

	if (category == INTERFACE && flags & INCLUDE_EXISTING) {
		links = gb_dev_iface_links(&l->class, &count);
		for (i = 0; links && i < count; i++)
			tell_of_interface(l, &l->class, links[i], true);
		kvfree(links);
	}
	spin_lock_irqsave(&lock, irq);
	let_go_locked(l);
	spin_unlock_irqrestore(&lock, irq);
	return STATUS_SUCCESS;
}

static bool is_freed(const struct listener *l)
{
	const struct listener *other;
	unsigned long flags;
	bool found = false;

	spin_lock_irqsave(&lock, flags);
	list_for_each_entry(other, &listeners, list)
		found |= other == l;
	spin_unlock_irqrestore(&lock, flags);
	return !found;
}

/* When it returns, the routine does not run any more and is not called again. A routine can also do this to itself. */
NTSTATUS gb_pnp_unregister_notification(PVOID listener)
{
	struct listener *l, *known = NULL;
	bool by_itself = false;
	unsigned long flags;

	spin_lock_irqsave(&lock, flags);
	list_for_each_entry(l, &listeners, list)
		if (l == listener && !l->over)
			known = l;
	if (known) {
		by_itself = known->telling == current;
		known->over = true;
		known->users++;
		let_go_locked(known);
	}
	spin_unlock_irqrestore(&lock, flags);
	if (!known)
		return STATUS_INVALID_PARAMETER;
	if (!by_itself)
		wait_event(freed, is_freed(listener));
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI pnp_IoUnregisterPlugPlayNotification(PVOID entry)
{
	return gb_pnp_unregister_notification(entry);
}

void gb_pnp_forget_listeners(const struct gb_loaded_driver *driver)
{
	struct listener *l, *next;
	unsigned long flags;

	spin_lock_irqsave(&lock, flags);
	list_for_each_entry_safe(l, next, &listeners, list) {
		if (l->over || (driver && l->driver != driver))
			continue;
		l->over = true;
		l->users++;
		let_go_locked(l);
	}
	spin_unlock_irqrestore(&lock, flags);
}

static const struct nt_export_entry exports[] = {
	{ "IoRegisterPlugPlayNotification",     (void *)pnp_IoRegisterPlugPlayNotification },
	{ "IoUnregisterPlugPlayNotification",   (void *)pnp_IoUnregisterPlugPlayNotification },
	{ "IoUnregisterPlugPlayNotificationEx", (void *)pnp_IoUnregisterPlugPlayNotification },
};

const struct gb_export_table gb_pnp_notify_export_table = GB_EXPORT_TABLE(exports);
