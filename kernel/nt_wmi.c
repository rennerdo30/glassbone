// SPDX-License-Identifier: GPL-2.0-only
/*
 * \Device\WMIDataDevice. First, events that drivers announce with IoWMIWriteEvent, such as the arrival of a network card. The
 * name of an event is a GUID. wmiclnt.dll opens the event, which gives a handle to an object of the type WmiGuid, and
 * leaves one request with all its handles until something happens. The registry says who may open which event.
 *
 * The same device is for the data of drivers (nt_wmi_data.c): a program opens a block of data like an event, asks for all of
 * it or for one instance, changes it, or calls a method.
 *
 * Not done: drivers that listen themselves, and the requests of 32-bit programs.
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
#include "nt_wmi_data.h"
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

#define IOCTL_QUERY_ALL       0x224000U
#define IOCTL_QUERY_ONE       0x224004U
#define IOCTL_LIST_BLOCKS     0x224134U
#define IOCTL_BLOCK_INFO      0x224138U
#define IOCTL_LIST_CLASSES    0x224158U
#define IOCTL_CHANGE_INSTANCE 0x228008U
#define IOCTL_CHANGE_ITEM     0x22800CU
#define IOCTL_EXECUTE_METHOD  0x228024U
#define IOCTL_QUERY_MANY_ALL  0x22812CU
#define IOCTL_QUERY_MANY_ONE  0x228130U
#define IOCTL_OPEN_FOR_DATA   0x22413CU
#define IOCTL_OPEN_FOR_EVENTS 0x224140U
#define IOCTL_RECEIVE         0x228144U

#define WMIGUID_QUERY         0x0001U
#define WMIGUID_SET           0x0002U
#define WMIGUID_NOTIFICATION  0x0004U
#define WMIGUID_EXECUTE       0x0010U
#define WMIGUID_ALL_ACCESS    0x00120FFFU


#define OBJECT_FOLDER         "\\WmiGuid\\"
#define MOST_HANDLES          1024U
#define MOST_WAITING_EVENTS   256U  /* for a program that does not fetch them */
#define MOST_EVENT_BYTES      65536U

struct open_request {
	u64 attributes;
	u32 access, rest;
	u64 handle;
};
struct receive_request { /* also for all data of several blocks */
	u32 count, rest;
	u64 handles[];
};
struct many_request {
	u32 count, rest;
	struct {
		u64 handle;
		UNICODE_STRING instance; /* in the program's memory */
	} asks[];
};
struct info_request {
	u64 handle, expensive;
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
	bool data; /* for a block of data and not for events */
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
static NTSTATUS make_listener(const GUID *guid, u32 attributes, bool data, struct listener **out)
{
	struct listener *l;
	unsigned long flags;
	NTSTATUS st = gb_ob_create_object(wmi_type, NULL, attributes, NULL, sizeof(*l), (PVOID *)&l);

	if (!NT_SUCCESS(st))
		return st;
	memset(l, 0, sizeof(*l));
	INIT_LIST_HEAD(&l->events);
	INIT_LIST_HEAD(&l->node);
	gb_ke_initialize_event(&l->happened, NotificationEvent, false);
	l->guid = *guid;
	l->data = data;
	if (!data) {
		spin_lock_irqsave(&wmi_lock, flags);
		list_add_tail(&l->node, &all_listeners);
		spin_unlock_irqrestore(&wmi_lock, flags);
	}
	gb_wmi_want(guid, data);
	*out = l;
	return STATUS_SUCCESS;
}

static NTSTATUS open_event(PIRP irp, u32 in, u32 out, bool data)
{
	struct open_request *ask = irp->AssociatedIrp.SystemBuffer;
	char text[UUID_STRING_LEN + 1];
	struct listener *l;
	u32 attributes;
	HANDLE handle;
	guid_t parsed;
	GUID guid;
	NTSTATUS st;

	if (in != sizeof(*ask) || out != sizeof(*ask))
		return STATUS_INVALID_PARAMETER;
	st = read_name(ask->attributes, text, &attributes);
	if (!NT_SUCCESS(st))
		return st;
	if (guid_parse(text, &parsed))
		return STATUS_OBJECT_NAME_INVALID;
	BUILD_BUG_ON(sizeof(parsed) != sizeof(guid));
	memcpy(&guid, &parsed, sizeof(guid));
	st = check_access(text, ask->access);
	if (NT_SUCCESS(st) && data && !gb_wmi_has_block(&guid))
		st = STATUS_WMI_GUID_NOT_FOUND;
	if (NT_SUCCESS(st))
		st = make_listener(&guid, attributes, data, &l);
	if (!NT_SUCCESS(st))
		return st;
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
	gb_wmi_unwant(&l->guid, l->data);
}

bool gb_wmi_is_event(PVOID object)
{
	return wmi_type && gb_ob_type_of(object) == wmi_type;
}

/* ---- Data ---- */

/* The block that a handle stands for */
static NTSTATUS block_of(u64 handle, u32 access, GUID *guid)
{
	struct listener *l;
	NTSTATUS st = gb_ob_reference_granted((HANDLE)(uintptr_t)handle, wmi_type, access, (PVOID *)&l);

	if (!NT_SUCCESS(st))
		return st;
	*guid = l->guid;
	gb_ob_dereference(l);
	return STATUS_SUCCESS;
}

/* The program's request is a WNODE of its own size, with the handle in it. */
static bool is_node(const struct wnode *node, u32 in, u32 least, u32 kind)
{
	return in >= least && node->bytes == in && (node->flags & kind);
}

static NTSTATUS query_all(struct wnode *node, u32 in, u32 out, u32 *bytes)
{
	const u64 handle = in == sizeof(*node) ? node->time : 0;
	struct gb_wmi_answer a = { .out = (u8 *)node, .room = out };
	GUID guid;
	NTSTATUS st;

	if (in != sizeof(*node) || !is_node(node, in, sizeof(*node), WNODE_ALL_DATA))
		return STATUS_UNSUCCESSFUL;
	if (out < sizeof(struct wnode_all))
		return STATUS_BUFFER_TOO_SMALL;
	st = block_of(handle, WMIGUID_QUERY, &guid);
	if (NT_SUCCESS(st))
		st = gb_wmi_ask_all(&guid, &a);
	return NT_SUCCESS(st) ? gb_wmi_answer_end(&a, &guid, handle, bytes) : st;
}

/* Copies the name of an instance, whose length is in front of it. */
static NTSTATUS take_instance(const struct wnode_single *node, u32 in, UNICODE_STRING *name)
{
	const u32 room = in - sizeof(u16);

	name->Buffer = NULL;
	if (node->name > room)
		return STATUS_UNSUCCESSFUL;
	memcpy(&name->Length, (const u8 *)node + node->name, sizeof(u16));
	if (name->Length > room - node->name)
		return STATUS_UNSUCCESSFUL;
	name->MaximumLength = name->Length;
	name->Buffer = kmemdup((const u8 *)node + node->name + sizeof(u16), max_t(u32, name->Length, 1), GFP_KERNEL);
	return name->Buffer ? STATUS_SUCCESS : STATUS_INSUFFICIENT_RESOURCES;
}

static NTSTATUS query_one(struct wnode_single *node, u32 in, u32 out, u32 *bytes)
{
	const u64 handle = in >= sizeof(node->head) ? node->head.time : 0;
	struct gb_wmi_answer a = { .out = (u8 *)node, .room = out };
	UNICODE_STRING name;
	GUID guid;
	NTSTATUS st;

	if (!is_node(&node->head, in, offsetofend(struct wnode_single, whole), WNODE_SINGLE_INSTANCE))
		return STATUS_UNSUCCESSFUL;
	if (out < sizeof(struct wnode_all))
		return STATUS_BUFFER_TOO_SMALL;
	st = block_of(handle, WMIGUID_QUERY, &guid);
	if (NT_SUCCESS(st))
		st = take_instance(node, in, &name);
	if (!NT_SUCCESS(st))
		return st;
	st = gb_wmi_ask_one(&guid, &name, &a);
	kfree(name.Buffer);
	return NT_SUCCESS(st) ? gb_wmi_answer_end(&a, &guid, handle, bytes) : st;
}

/* Several blocks at once, or an instance of each. What is not there is left out. */
static NTSTATUS query_many(void *buffer, u32 in, u32 out, bool one, u32 *bytes)
{
	const struct receive_request *all = buffer;
	const struct many_request *ones = buffer;
	const u32 count = in >= sizeof(*all) ? all->count : 0;
	const size_t size = one ? struct_size(ones, asks, count) : struct_size(all, handles, count);
	struct gb_wmi_answer a = { .out = buffer, .room = out, .problem = STATUS_WMI_GUID_NOT_FOUND };
	UNICODE_STRING name;
	u64 handle, first = 0;
	GUID guid, first_guid;
	NTSTATUS st = STATUS_SUCCESS;
	void *ask;
	u32 i;

	if (!count || count > MOST_HANDLES || in < size)
		return STATUS_INVALID_PARAMETER;
	if (out < sizeof(struct wnode_all))
		return STATUS_BUFFER_TOO_SMALL;
	ask = kvmemdup(buffer, size, GFP_KERNEL); /* the answer goes to the same place */
	if (!ask)
		return STATUS_INSUFFICIENT_RESOURCES;
	all = ask;
	ones = ask;
	for (i = 0; i < count && NT_SUCCESS(st); i++) {
		handle = one ? ones->asks[i].handle : all->handles[i];
		st = block_of(handle, WMIGUID_QUERY, &guid);
		if (!NT_SUCCESS(st))
			break;
		if (!i) {
			first = handle;
			first_guid = guid;
		}
		if (!one) {
			gb_wmi_ask_all(&guid, &a);
			continue;
		}
		name = ones->asks[i].instance;
		name.Buffer = vmemdup_user((const void __user *)name.Buffer, max_t(u32, name.Length, 1));
		if (IS_ERR(name.Buffer)) {
			st = STATUS_ACCESS_VIOLATION;
			break;
		}
		gb_wmi_ask_one(&guid, &name, &a);
		a.needed = ALIGN(a.needed, 8);
		kvfree(name.Buffer);
	}
	kvfree(ask);
	return NT_SUCCESS(st) ? gb_wmi_answer_end(&a, &first_guid, first, bytes) : st;
}

/* An instance, an item of it, or a call of a method, which has an answer in the same place */
static NTSTATUS change(struct wnode_single *node, u32 in, u32 out, u32 kind, u32 *bytes)
{
	const u64 handle = in >= sizeof(node->head) ? node->head.time : 0;
	const bool method = kind == WNODE_METHOD;
	GUID guid;
	NTSTATUS st;

	if (!is_node(&node->head, in, kind == WNODE_SINGLE_INSTANCE ? offsetofend(struct wnode_single, whole) :
								       offsetofend(struct wnode_single, part), kind))
		return STATUS_UNSUCCESSFUL;
	if (method && out < sizeof(struct too_small))
		return STATUS_BUFFER_TOO_SMALL;
	st = block_of(handle, method ? WMIGUID_EXECUTE : WMIGUID_SET, &guid);
	if (NT_SUCCESS(st))
		st = gb_wmi_change(&guid, node, in, max(in, out), bytes);
	if (!method)
		*bytes = 0;
	return st;
}

static NTSTATUS block_info(struct info_request *ask, u32 in, u32 out, u32 *bytes)
{
	GUID guid;
	NTSTATUS st;

	if (in < sizeof(ask->handle))
		return STATUS_INVALID_PARAMETER;
	if (out < sizeof(*ask))
		return STATUS_BUFFER_TOO_SMALL;
	st = block_of(ask->handle, 0, &guid);
	ask->expensive = 0;
	*bytes = sizeof(*ask);
	return st;
}

static NTSTATUS data_request(PIRP irp, u32 code, u32 in, u32 out)
{
	void *buffer = irp->AssociatedIrp.SystemBuffer;
	u32 bytes = 0;
	NTSTATUS st;

	switch (code) {
	case IOCTL_QUERY_ALL:
		st = query_all(buffer, in, out, &bytes);
		break;
	case IOCTL_QUERY_ONE:
		st = query_one(buffer, in, out, &bytes);
		break;
	case IOCTL_QUERY_MANY_ALL:
	case IOCTL_QUERY_MANY_ONE:
		st = query_many(buffer, in, out, code == IOCTL_QUERY_MANY_ONE, &bytes);
		break;
	case IOCTL_CHANGE_INSTANCE:
		st = change(buffer, in, out, WNODE_SINGLE_INSTANCE, &bytes);
		break;
	case IOCTL_CHANGE_ITEM:
		st = change(buffer, in, out, WNODE_SINGLE_ITEM, &bytes);
		break;
	case IOCTL_EXECUTE_METHOD:
		st = change(buffer, in, out, WNODE_METHOD, &bytes);
		break;
	case IOCTL_BLOCK_INFO:
		st = block_info(buffer, in, out, &bytes);
		break;
	case IOCTL_LIST_BLOCKS:
		st = gb_wmi_list_blocks(buffer, out, &bytes);
		break;
	case IOCTL_LIST_CLASSES:
		st = gb_wmi_list_descriptions(buffer, out, &bytes);
		break;
	default:
		pr_info_ratelimited("glassbone[wmi]: request %06x of %s is not known\n", code, current->comm);
		st = STATUS_INVALID_DEVICE_REQUEST;
	}
	irp->IoStatus.Information = bytes;
	return st;
}

/* ---- For drivers ---- */

/* IoWMIOpenBlock: an object without a handle. The driver gives it back with ObDereferenceObject. */
NTSTATUS gb_wmi_open_block(const GUID *guid, u32 access, PVOID *block)
{
	const bool data = access & (WMIGUID_QUERY | WMIGUID_SET | WMIGUID_EXECUTE);

	if (data && !gb_wmi_has_block(guid))
		return STATUS_WMI_GUID_NOT_FOUND;
	return make_listener(guid, 0, data, (struct listener **)block);
}

/* IoWMIQueryAllData, and with @name IoWMIQuerySingleInstance */
NTSTATUS gb_wmi_query_block(PVOID block, const UNICODE_STRING *name, void *out, u32 *bytes)
{
	const struct listener *l = block;
	struct wnode_all small;
	struct gb_wmi_answer a = { .out = out, .room = out ? *bytes : 0 };
	const bool nothing = a.room < sizeof(small);
	NTSTATUS st;
	u32 used;

	if (nothing) {
		a.out = (u8 *)&small;
		a.room = sizeof(small);
	}
	st = name ? gb_wmi_ask_one(&l->guid, name, &a) : gb_wmi_ask_all(&l->guid, &a);
	if (!NT_SUCCESS(st))
		return st;
	st = gb_wmi_answer_end(&a, &l->guid, 0, &used);
	*bytes = a.needed;
	return NT_SUCCESS(st) && (nothing || a.full) ? STATUS_BUFFER_TOO_SMALL : st;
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
		st = data_request(irp, code, in, out);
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
	wmi_driver->MajorFunction[IRP_MJ_SYSTEM_CONTROL] = (PVOID)gb_wmi_own_control;

	us.Length = (USHORT)(n * sizeof(WCHAR));
	us.MaximumLength = us.Length + sizeof(WCHAR);
	st = gb_host_register_device(wmi_driver, 0, &us, FILE_DEVICE_UNKNOWN, DEVICE_SECURE_OPEN, 0, &wmi_device);
	if (!NT_SUCCESS(st))
		return st;
	wmi_device->Flags &= ~DO_DEVICE_INITIALIZING;
	st = gb_wmi_register(wmi_device, WMI_ACTION_REGISTER);
	return NT_SUCCESS(st) ? gb_host_register_symlink(LINK_NAME, DEVICE_NAME) : st;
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
	gb_wmi_data_stop();
	remove_device();
	mutex_unlock(&start_lock);
}
