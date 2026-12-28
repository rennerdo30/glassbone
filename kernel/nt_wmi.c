// SPDX-License-Identifier: GPL-2.0-only
/*
 * \Device\WMIDataDevice: events that drivers announce with IoWMIWriteEvent, such as the arrival of a network card. The
 * name of an event is a GUID. wmiclnt.dll opens the event, which gives a handle to an object of the type WmiGuid, and
 * leaves one request with all its handles until something happens. The registry says who may open which event.
 *
 * Not done: the data of drivers (asking for it, changing it, methods), telling a driver that somebody listens to its
 * events, drivers that listen themselves, and the requests of 32-bit programs.
 */
#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/overflow.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/uaccess.h>
#include <linux/uuid.h>

#include "driver_host.h"
#include "nt_abi.h"
#include "nt_cm.h"
#include "nt_exports.h"
#include "nt_ke.h"
#include "nt_ob.h"
#include "nt_se.h"
#include "nt_wmi.h"
#include "nt_wow64.h"

#define DEVICE_NAME           "\\Device\\WMIDataDevice"
#define LINK_NAME             "\\??\\WMIDataDevice"
#define FILE_DEVICE_UNKNOWN   0x22U
#define DEVICE_SECURE_OPEN    0x100U
#define SECURITY_KEY          L"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\WMI\\Security"
#define DEFAULT_SECURITY      "0811c1af-7a07-4a06-82ed-869455cdf713"
#define PARTIAL_INFORMATION   2U
#define PARTIAL_HEADER        12U /* title, type, size */
#define MOST_SECURITY         4096U

#define IOCTL_OPEN_FOR_DATA   0x22413CU
#define IOCTL_OPEN_FOR_EVENTS 0x224140U
#define IOCTL_RECEIVE         0x228144U

#define WMIGUID_QUERY         0x0001U
#define WMIGUID_SET           0x0002U
#define WMIGUID_NOTIFICATION  0x0004U
#define WMIGUID_EXECUTE       0x0010U
#define WMIGUID_ALL_ACCESS    0x00120FFFU

#define STATUS_NOBODY_HAS_IT  ((NTSTATUS)0xC0000295L) /* STATUS_WMI_GUID_NOT_FOUND */

#define OBJECT_FOLDER         "\\WmiGuid\\"
#define MOST_HANDLES          1024U
#define MOST_WAITING_EVENTS   256U  /* for a program that does not fetch them */
#define MOST_EVENT_BYTES      65536U

/* WNODE_HEADER: what an event begins with */
struct wnode {
	u32 bytes;
	u32 provider;
	u32 version;
	u32 next; /* where the next one is, 0 for the last */
	u64 time;
	GUID guid;
	u32 client;
	u32 flags;
};
#define WNODE_TOO_SMALL       0x00000020U
#define WNODE_TRACED          0x00020000U
struct too_small {
	struct wnode head;
	u32 needed, rest;
};

struct open_request {
	u64 attributes;
	u32 access, rest;
	u64 handle;
};
struct receive_request {
	u32 count, rest;
	u64 handles[];
};

struct event {
	struct list_head node;
	u32 bytes;
	u8 data[];
};
/* The body of a WmiGuid object */
struct listener {
	KEVENT happened; /* first: programs wait for the object. Set as long as there are events to fetch */
	struct list_head node;
	GUID guid;
	bool closed;
	u32 count;
	struct list_head events;
};
/* A program's request that waits for an event */
struct receiver {
	struct list_head node;
	PIRP irp;
	u32 count;
	struct listener *listeners[];
};

static DEFINE_MUTEX(start_lock);
static DEFINE_SPINLOCK(wmi_lock); /* drivers announce events in any state */
static LIST_HEAD(all_listeners);
static LIST_HEAD(all_receivers);
static POBJECT_TYPE wmi_type;
static PDRIVER_OBJECT wmi_driver;
static PDEVICE_OBJECT wmi_device;

static const struct gb_generic_mapping wmi_mapping = {
	WMIGUID_QUERY, WMIGUID_SET, WMIGUID_EXECUTE, WMIGUID_ALL_ACCESS
};

static NTSTATUS answer(PIRP irp, NTSTATUS st, u64 bytes)
{
	irp->IoStatus.Information = NT_SUCCESS(st) ? bytes : 0;
	irp->IoStatus.Status = st;
	gb_nt_complete_request(irp, 0);
	return st;
}

/* ---- Events ---- */

static void free_events(struct list_head *events)
{
	struct event *e, *next;

	list_for_each_entry_safe(e, next, events, node)
		kfree(e);
}

static u32 put_too_small(void *out, u32 needed)
{
	struct too_small *small = out;

	memset(small, 0, sizeof(*small));
	small->head.bytes = sizeof(*small);
	small->head.flags = WNODE_TOO_SMALL;
	small->needed = needed;
	return sizeof(*small);
}

/* wmi_lock held. Moves as many events as there is room for to @over; says how many bytes that are, 0: there are none. */
static u32 take_events(struct receiver *r, u8 *out, u32 room, struct list_head *over)
{
	struct wnode *last = NULL;
	struct event *e, *next;
	u32 end = 0, i;

	for (i = 0; i < r->count; i++)
		list_for_each_entry_safe(e, next, &r->listeners[i]->events, node) {
			const u32 begin = ALIGN(end, 8);

			if (begin + e->bytes > room)
				return last ? end : put_too_small(out, e->bytes);
			memset(out + end, 0, begin - end);
			memcpy(out + begin, e->data, e->bytes);
			if (last)
				last->next = (u32)(out + begin - (u8 *)last);
			last = (struct wnode *)(out + begin);
			last->next = 0;
			end = begin + e->bytes;
			list_move_tail(&e->node, over);
			if (!--r->listeners[i]->count)
				gb_ke_reset_event(&r->listeners[i]->happened);
		}
	return end;
}

static void free_receiver(struct receiver *r)
{
	u32 i;

	for (i = 0; i < r->count; i++)
		gb_ob_dereference(r->listeners[i]);
	kfree(r);
}

/* wmi_lock held. Is there something to tell? That one of the handles was closed is such a thing, too. */
static bool is_ready(const struct receiver *r, bool *closed)
{
	bool events = false;
	u32 i;

	*closed = false;
	for (i = 0; i < r->count; i++) {
		*closed |= r->listeners[i]->closed;
		events |= !list_empty(&r->listeners[i]->events);
	}
	return events || *closed;
}

/* wmi_lock held. Ends a request, except for the last step. Whoever takes the cancel routine out may do that. */
static bool finish(struct receiver *r, struct list_head *over)
{
	const IO_STACK_LOCATION *sl = r->irp->Tail.CurrentStackLocation;
	bool closed;

	if (!is_ready(r, &closed) || !xchg(&r->irp->CancelRoutine, NULL))
		return false;
	r->irp->IoStatus.Status = closed ? STATUS_INVALID_HANDLE : STATUS_SUCCESS;
	r->irp->IoStatus.Information = closed ? 0 :
		take_events(r, r->irp->AssociatedIrp.SystemBuffer, sl->Parameters.DeviceIoControl.OutputBufferLength, over);
	return true;
}

/* Ends the requests that have something to tell now. */
static void look_again(void)
{
	struct receiver *r, *next;
	unsigned long flags;
	LIST_HEAD(ready);
	LIST_HEAD(over);

	spin_lock_irqsave(&wmi_lock, flags);
	list_for_each_entry_safe(r, next, &all_receivers, node)
		if (finish(r, &over))
			list_move_tail(&r->node, &ready);
	spin_unlock_irqrestore(&wmi_lock, flags);
	free_events(&over);
	list_for_each_entry_safe(r, next, &ready, node) {
		answer(r->irp, r->irp->IoStatus.Status, r->irp->IoStatus.Information);
		free_receiver(r);
	}
}

/* Everybody who listens gets a copy. After a success the memory of the event belongs to WMI, except for a trace. */
NTSTATUS gb_wmi_write_event(PVOID memory)
{
	const struct wnode *head = memory;
	struct listener *l;
	struct event *e;
	unsigned long flags;

	if (!head || head->bytes < sizeof(*head) || head->bytes > MOST_EVENT_BYTES)
		return STATUS_INVALID_PARAMETER;
	if (head->flags & WNODE_TRACED)
		return STATUS_SUCCESS;
	spin_lock_irqsave(&wmi_lock, flags);
	list_for_each_entry(l, &all_listeners, node) {
		if (l->closed || l->count == MOST_WAITING_EVENTS || memcmp(&l->guid, &head->guid, sizeof(GUID)))
			continue;
		e = kmalloc(struct_size(e, data, head->bytes), GFP_ATOMIC);
		if (!e)
			break;
		e->bytes = head->bytes;
		memcpy(e->data, head, head->bytes);
		list_add_tail(&e->node, &l->events);
		l->count++;
		gb_ke_set_event(&l->happened);
	}
	spin_unlock_irqrestore(&wmi_lock, flags);
	look_again();
	gb_nt_pool_free(memory);
	return STATUS_SUCCESS;
}

/* The routine that IoCancelIrp calls, with its lock held. The request is still in the list. */
static void NTAPI cancel_receiver(PDEVICE_OBJECT device, PIRP irp)
{
	struct receiver *r, *found = NULL;
	unsigned long flags;

	(void)device;
	gb_nt_release_cancel_lock(irp->CancelIrql);
	spin_lock_irqsave(&wmi_lock, flags);
	list_for_each_entry(r, &all_receivers, node)
		if (r->irp == irp) {
			found = r;
			list_del(&r->node);
			break;
		}
	spin_unlock_irqrestore(&wmi_lock, flags);
	answer(irp, STATUS_CANCELLED, 0);
	if (found)
		free_receiver(found);
}

static NTSTATUS receive(PIRP irp, u32 in, u32 out)
{
	const struct receive_request *ask = irp->AssociatedIrp.SystemBuffer;
	struct receiver *r;
	unsigned long flags;
	LIST_HEAD(over);
	bool done;
	u32 i;
	NTSTATUS st;

	if (in < sizeof(*ask) || out < sizeof(struct too_small) || !ask->count || ask->count > MOST_HANDLES ||
	    in < struct_size(ask, handles, ask->count))
		return answer(irp, STATUS_INVALID_PARAMETER, 0);
	r = kzalloc(struct_size(r, listeners, ask->count), GFP_KERNEL);
	if (!r)
		return answer(irp, STATUS_INSUFFICIENT_RESOURCES, 0);
	r->irp = irp;
	for (i = 0; i < ask->count; i++) {
		st = gb_ob_reference_granted((HANDLE)(uintptr_t)ask->handles[i], wmi_type, WMIGUID_NOTIFICATION, (PVOID *)&r->listeners[i]);
		if (!NT_SUCCESS(st)) {
			free_receiver(r);
			return answer(irp, st, 0);
		}
		r->count++;
	}

	irp->Tail.CurrentStackLocation->Control |= SL_PENDING_RETURNED;
	spin_lock_irqsave(&wmi_lock, flags);
	WRITE_ONCE(irp->CancelRoutine, (PVOID)cancel_receiver);
	done = finish(r, &over);
	if (!done)
		list_add_tail(&r->node, &all_receivers);
	/* Cancelled before there was a routine? Then nobody else ends it. */
	if (!done && READ_ONCE(irp->Cancel) && xchg(&irp->CancelRoutine, NULL)) {
		list_del(&r->node);
		irp->IoStatus.Status = STATUS_CANCELLED;
		irp->IoStatus.Information = 0;
		done = true;
	}
	spin_unlock_irqrestore(&wmi_lock, flags);
	free_events(&over);
	if (done) {
		answer(irp, irp->IoStatus.Status, irp->IoStatus.Information);
		free_receiver(r);
	}
	return STATUS_PENDING;
}

/* ---- Opening an event ---- */

static u8 *read_security(HANDLE key, const char *guid, u32 *bytes)
{
	WCHAR name[UUID_STRING_LEN + 1];
	const int chars = gb_ascii_to_utf16(guid, name, ARRAY_SIZE(name));
	u8 *value = kmalloc(PARTIAL_HEADER + MOST_SECURITY, GFP_KERNEL);
	u32 needed;

	if (value && NT_SUCCESS(gb_cm_query_value(key, name, chars, PARTIAL_INFORMATION, value, PARTIAL_HEADER + MOST_SECURITY, &needed))) {
		memcpy(bytes, value + 8, sizeof(*bytes));
		return value;
	}
	kfree(value);
	return NULL;
}

static NTSTATUS check_access(const char *guid, u32 access)
{
	static const WCHAR path[] = SECURITY_KEY;
	struct gb_se_captured_sd *sd;
	HANDLE key;
	u8 *value;
	u32 bytes;
	NTSTATUS st = gb_cm_open_key(NULL, path, ARRAY_SIZE(path) - 1, GB_OBJ_KERNEL_HANDLE | GB_OBJ_CASE_INSENSITIVE, &key);

	if (!NT_SUCCESS(st))
		return STATUS_ACCESS_DENIED;
	value = read_security(key, guid, &bytes);
	if (!value)
		value = read_security(key, DEFAULT_SECURITY, &bytes);
	gb_ob_close_handle(key);
	if (!value)
		return STATUS_ACCESS_DENIED;
	st = gb_se_capture_state_sd_blob(value + PARTIAL_HEADER, bytes, &sd);
	kfree(value);
	if (!NT_SUCCESS(st))
		return STATUS_ACCESS_DENIED;
	st = gb_se_check_state_sd(sd, access, &wmi_mapping);
	gb_se_release_state_sd(sd);
	return st;
}

/* The GUID in the name of an object, \WmiGuid\xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx */
static NTSTATUS read_name(u64 from, char *guid, u32 *flags)
{
	const size_t folder = strlen(OBJECT_FOLDER);
	WCHAR wide[sizeof(OBJECT_FOLDER) + UUID_STRING_LEN];
	char text[sizeof(OBJECT_FOLDER) + UUID_STRING_LEN];
	OBJECT_ATTRIBUTES oa;
	UNICODE_STRING us;

	if (copy_from_user(&oa, u64_to_user_ptr(from), sizeof(oa)) || copy_from_user(&us, (const void __user *)oa.ObjectName, sizeof(us)))
		return STATUS_ACCESS_VIOLATION;
	if (us.Length != (folder + UUID_STRING_LEN) * sizeof(WCHAR))
		return STATUS_OBJECT_NAME_INVALID;
	if (copy_from_user(wide, (const void __user *)us.Buffer, us.Length))
		return STATUS_ACCESS_VIOLATION;
	us.Buffer = wide;
	if (gb_utf16_to_ascii(&us, text, sizeof(text)) <= 0 || strncasecmp(text, OBJECT_FOLDER, folder))
		return STATUS_OBJECT_NAME_INVALID;
	memcpy(guid, text + folder, UUID_STRING_LEN + 1);
	*flags = oa.Attributes;
	return STATUS_SUCCESS;
}

/* @data: not for its events but for the data that a driver has under this name */
static NTSTATUS open_event(PIRP irp, u32 in, u32 out, bool data)
{
	struct open_request *ask = irp->AssociatedIrp.SystemBuffer;
	char text[UUID_STRING_LEN + 1];
	struct listener *l;
	unsigned long flags;
	u32 attributes;
	HANDLE handle;
	guid_t guid;
	NTSTATUS st;

	if (in != sizeof(*ask) || out != sizeof(*ask))
		return STATUS_INVALID_PARAMETER;
	st = read_name(ask->attributes, text, &attributes);
	if (!NT_SUCCESS(st))
		return st;
	if (guid_parse(text, &guid))
		return STATUS_OBJECT_NAME_INVALID;
	st = check_access(text, ask->access);
	if (NT_SUCCESS(st) && data)
		st = STATUS_NOBODY_HAS_IT;
	if (!NT_SUCCESS(st))
		return st;
	st = gb_ob_create_object(wmi_type, NULL, attributes, NULL, sizeof(*l), (PVOID *)&l);
	if (!NT_SUCCESS(st))
		return st;
	memset(l, 0, sizeof(*l));
	INIT_LIST_HEAD(&l->events);
	gb_ke_initialize_event(&l->happened, NotificationEvent, false);
	BUILD_BUG_ON(sizeof(guid) != sizeof(l->guid));
	memcpy(&l->guid, &guid, sizeof(l->guid));
	spin_lock_irqsave(&wmi_lock, flags);
	list_add_tail(&l->node, &all_listeners);
	spin_unlock_irqrestore(&wmi_lock, flags);
	st = gb_ob_insert(l, ask->access, 0, NULL, &handle); /* takes the object */
	if (!NT_SUCCESS(st))
		return st;
	ask->handle = (u64)(uintptr_t)handle;
	irp->IoStatus.Information = sizeof(*ask);
	return STATUS_SUCCESS;
}

static void listener_closed(PEPROCESS process, PVOID object, ULONG handles)
{
	struct listener *l = object;

	(void)process;
	if (handles > 1) /* the one that is being closed counts */
		return;
	WRITE_ONCE(l->closed, true);
	look_again();
}

static void listener_deleted(PVOID object)
{
	struct listener *l = object;
	unsigned long flags;

	if (!l->node.next) /* never finished */
		return;
	spin_lock_irqsave(&wmi_lock, flags);
	list_del(&l->node);
	spin_unlock_irqrestore(&wmi_lock, flags);
	free_events(&l->events);
}

bool gb_wmi_is_event(PVOID object)
{
	return wmi_type && gb_ob_type_of(object) == wmi_type;
}

/* ---- The device ---- */

static NTSTATUS NTAPI wmi_control(PDEVICE_OBJECT device, PIRP irp)
{
	const IO_STACK_LOCATION *sl = irp->Tail.CurrentStackLocation;
	const u32 code = sl->Parameters.DeviceIoControl.IoControlCode;
	const u32 in = sl->Parameters.DeviceIoControl.InputBufferLength, out = sl->Parameters.DeviceIoControl.OutputBufferLength;
	NTSTATUS st = STATUS_NOT_SUPPORTED;

	(void)device;
	irp->IoStatus.Information = 0;
	if (gb_wow64_caller())
		return answer(irp, st, 0);
	if (code == IOCTL_RECEIVE)
		return receive(irp, in, out);
	if (code == IOCTL_OPEN_FOR_EVENTS || code == IOCTL_OPEN_FOR_DATA)
		st = open_event(irp, in, out, code == IOCTL_OPEN_FOR_DATA);
	else
		pr_info_ratelimited("glassbone[wmi]: request %06x of %s is not known\n", code, current->comm);
	return answer(irp, st, irp->IoStatus.Information);
}

static NTSTATUS NTAPI wmi_open_close(PDEVICE_OBJECT device, PIRP irp)
{
	(void)device;
	return answer(irp, STATUS_SUCCESS, 0);
}

static NTSTATUS NTAPI wmi_refuse(PDEVICE_OBJECT device, PIRP irp)
{
	(void)device;
	return answer(irp, STATUS_INVALID_DEVICE_REQUEST, 0);
}

static NTSTATUS make_type(void)
{
	static const struct gb_object_type_initializer init = {
		.Length = sizeof(struct gb_object_type_initializer),
		.GenericMapping = { WMIGUID_QUERY, WMIGUID_SET, WMIGUID_EXECUTE, WMIGUID_ALL_ACCESS },
		.ValidAccessMask = WMIGUID_ALL_ACCESS,
	};
	static const struct gb_ob_native_procs procs = { .delete_proc = listener_deleted, .close_proc = listener_closed };

	return wmi_type ? STATUS_SUCCESS : gb_ob_create_type(L"WmiGuid", &init, &procs, &wmi_type);
}

static NTSTATUS make_device(void)
{
	WCHAR wide[GLASSBONE_MAX_NAME];
	UNICODE_STRING us = { .Buffer = wide };
	const int n = gb_ascii_to_utf16(DEVICE_NAME, wide, ARRAY_SIZE(wide));
	size_t i;
	NTSTATUS st;

	wmi_driver = kzalloc(sizeof(*wmi_driver), GFP_KERNEL);
	if (!wmi_driver)
		return STATUS_INSUFFICIENT_RESOURCES;
	wmi_driver->Type = 4;
	wmi_driver->Size = sizeof(*wmi_driver);
	for (i = 0; i < ARRAY_SIZE(wmi_driver->MajorFunction); i++)
		wmi_driver->MajorFunction[i] = (PVOID)wmi_refuse;
	wmi_driver->MajorFunction[IRP_MJ_CREATE] = (PVOID)wmi_open_close;
	wmi_driver->MajorFunction[IRP_MJ_CLEANUP] = (PVOID)wmi_open_close;
	wmi_driver->MajorFunction[IRP_MJ_CLOSE] = (PVOID)wmi_open_close;
	wmi_driver->MajorFunction[IRP_MJ_DEVICE_CONTROL] = (PVOID)wmi_control;

	us.Length = (USHORT)(n * sizeof(WCHAR));
	us.MaximumLength = us.Length + sizeof(WCHAR);
	st = gb_host_register_device(wmi_driver, 0, &us, FILE_DEVICE_UNKNOWN, DEVICE_SECURE_OPEN, 0, &wmi_device);
	if (!NT_SUCCESS(st))
		return st;
	wmi_device->Flags &= ~DO_DEVICE_INITIALIZING;
	return gb_host_register_symlink(LINK_NAME, DEVICE_NAME);
}

static void remove_device(void)
{
	if (wmi_device) {
		gb_host_unregister_symlink(LINK_NAME);
		gb_host_unregister_device(wmi_device);
	}
	wmi_device = NULL;
	kfree(wmi_driver);
	wmi_driver = NULL;
}

void gb_wmi_start(void)
{
	NTSTATUS st;

	mutex_lock(&start_lock);
	if (!wmi_driver) {
		st = make_type();
		if (NT_SUCCESS(st))
			st = make_device();
		if (!NT_SUCCESS(st)) {
			pr_warn("glassbone: no device for the events of drivers: %08x\n", (u32)st);
			remove_device();
		}
	}
	mutex_unlock(&start_lock);
}

void gb_wmi_stop(void)
{
	mutex_lock(&start_lock);
	remove_device();
	mutex_unlock(&start_lock);
}
