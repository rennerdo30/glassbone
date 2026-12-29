// SPDX-License-Identifier: GPL-2.0-only
/*
 * keeper.sys: a driver that keeps requests in a cancel-safe queue until it is told to answer. device_requests.c
 * talks to it.
 */
#include <stddef.h>
#include <stdint.h>

#include "../../kernel/nt_abi.h"
#include "keeper.h"

#define IMPORT __declspec(dllimport)

/* IO_CSQ, whose layout is public */
struct queue {
	ULONG type;
	PVOID routines[6], reserved;
};

IMPORT void NTAPI RtlInitUnicodeString(PUNICODE_STRING to, const WCHAR *from);
IMPORT void NTAPI KeInitializeSpinLock(KSPIN_LOCK *lock);
IMPORT KIRQL NTAPI KeAcquireSpinLockRaiseToDpc(KSPIN_LOCK *lock);
IMPORT void NTAPI KeReleaseSpinLock(KSPIN_LOCK *lock, KIRQL irql);
IMPORT NTSTATUS NTAPI IoCreateDevice(PDRIVER_OBJECT driver, ULONG extension, PUNICODE_STRING name, ULONG type, ULONG flags,
				     BOOLEAN exclusive, PDEVICE_OBJECT *device);
IMPORT void NTAPI IoDeleteDevice(PDEVICE_OBJECT device);
IMPORT void NTAPI IoCompleteRequest(PIRP irp, CCHAR boost);
IMPORT ULONG NTAPI IoGetRequestorProcessId(PIRP irp);
IMPORT PVOID NTAPI MmMapLockedPagesSpecifyCache(PMDL mdl, KPROCESSOR_MODE mode, ULONG cache, PVOID base, ULONG bugcheck,
						ULONG priority);
IMPORT NTSTATUS NTAPI IoCsqInitialize(struct queue *queue, PVOID insert, PVOID remove, PVOID next, PVOID lock, PVOID unlock,
				      PVOID canceled);
IMPORT void NTAPI IoCsqInsertIrp(struct queue *queue, PIRP irp, PVOID ticket);
IMPORT PIRP NTAPI IoCsqRemoveNextIrp(struct queue *queue, PVOID context);
IMPORT PVOID NTAPI ExAllocatePoolWithTag(ULONG type, SIZE_T bytes, ULONG tag);
IMPORT NTSTATUS NTAPI IoWMIWriteEvent(PVOID event);
IMPORT NTSTATUS NTAPI IoWMIRegistrationControl(PDEVICE_OBJECT device, ULONG action);

#define FILE_DEVICE_UNKNOWN 0x22U
#define NO_MORE_ENTRIES     ((NTSTATUS)0x8000001AL)
#define NON_PAGED_NX        512U
#define TAG                 0x7065654BU
#define FLAGS_EVENT         0x0000000AU /* WNODE_FLAG_SINGLE_INSTANCE | WNODE_FLAG_EVENT_ITEM */

static const WCHAR device_name[] = L"\\Device\\GlassboneKeeper";
static struct queue queue;
static struct keeper_extras last;
static KSPIN_LOCK lock;
static LIST_ENTRY kept;
static volatile LONG count;

static PIO_STACK_LOCATION place(PIRP irp)
{
	return irp->Tail.CurrentStackLocation;
}

static NTSTATUS over(PIRP irp, NTSTATUS st, ULONG_PTR info)
{
	irp->IoStatus.Status = st;
	irp->IoStatus.Information = info;
	IoCompleteRequest(irp, 0);
	return st;
}

static void NTAPI queue_insert(struct queue *q, PIRP irp)
{
	LIST_ENTRY *entry = &irp->Tail.ListEntry;

	(void)q;
	entry->Flink = &kept;
	entry->Blink = kept.Blink;
	kept.Blink->Flink = entry;
	kept.Blink = entry;
	count++;
}

static void NTAPI queue_remove(struct queue *q, PIRP irp)
{
	LIST_ENTRY *entry = &irp->Tail.ListEntry;

	(void)q;
	entry->Blink->Flink = entry->Flink;
	entry->Flink->Blink = entry->Blink;
	count--;
}

/* The next one of a file, or of all files */
static PIRP NTAPI queue_next(struct queue *q, PIRP after, PVOID file)
{
	LIST_ENTRY *entry = after ? after->Tail.ListEntry.Flink : kept.Flink;

	(void)q;
	for (; entry != &kept; entry = entry->Flink) {
		PIRP irp = (PIRP)((char *)entry - offsetof(IRP, Tail.ListEntry));

		if (!file || place(irp)->FileObject == file)
			return irp;
	}
	return NULL;
}

static void NTAPI queue_lock(struct queue *q, KIRQL *irql)
{
	(void)q;
	*irql = KeAcquireSpinLockRaiseToDpc(&lock);
}

static void NTAPI queue_unlock(struct queue *q, KIRQL irql)
{
	(void)q;
	KeReleaseSpinLock(&lock, irql);
}

static void NTAPI queue_canceled(struct queue *q, PIRP irp)
{
	(void)q;
	over(irp, STATUS_CANCELLED, 0);
}

static NTSTATUS answer(PIRP irp)
{
	const struct keeper_answer *in = irp->AssociatedIrp.SystemBuffer;
	ULONG *out = irp->AssociatedIrp.SystemBuffer, who;
	PIRP waiting;

	if (place(irp)->Parameters.DeviceIoControl.InputBufferLength < sizeof(*in) ||
	    place(irp)->Parameters.DeviceIoControl.OutputBufferLength < sizeof(who))
		return over(irp, STATUS_INVALID_PARAMETER, 0);
	waiting = IoCsqRemoveNextIrp(&queue, NULL);
	if (!waiting)
		return over(irp, NO_MORE_ENTRIES, 0);
	who = IoGetRequestorProcessId(waiting);
	if (waiting->AssociatedIrp.SystemBuffer)
		*(ULONG *)waiting->AssociatedIrp.SystemBuffer = in->value;
	over(waiting, (NTSTATUS)in->status, sizeof(in->value));
	*out = who;
	return over(irp, STATUS_SUCCESS, sizeof(who));
}

/* The buffer in the request's list is the program's own: what is in it counts. */
static NTSTATUS invert(PIRP irp)
{
	const ULONG bytes = place(irp)->Parameters.DeviceIoControl.OutputBufferLength;
	unsigned char *p;
	ULONG i;

	if (!irp->MdlAddress)
		return over(irp, STATUS_INVALID_PARAMETER, 0);
	p = MmMapLockedPagesSpecifyCache(irp->MdlAddress, KernelMode, 1, NULL, 0, 16);
	if (!p)
		return over(irp, STATUS_INSUFFICIENT_RESOURCES, 0);
	for (i = 0; i < bytes; i++)
		p[i] = (unsigned char)~p[i];
	return over(irp, STATUS_SUCCESS, 0); /* no length: the program sees the change all the same */
}

/* WNODE_SINGLE_INSTANCE with a number as data */
struct event {
	ULONG bytes, provider, version, linkage;
	ULONGLONG time;
	unsigned char guid[16];
	ULONG client, flags;
	ULONG value;
};

static NTSTATUS announce(PIRP irp)
{
	const struct keeper_event *in = irp->AssociatedIrp.SystemBuffer;
	struct event *e;
	size_t i;

	if (place(irp)->Parameters.DeviceIoControl.InputBufferLength < sizeof(*in))
		return over(irp, STATUS_INVALID_PARAMETER, 0);
	e = ExAllocatePoolWithTag(NON_PAGED_NX, sizeof(*e), TAG);
	if (!e)
		return over(irp, STATUS_INSUFFICIENT_RESOURCES, 0);
	*e = (struct event){ .bytes = offsetof(struct event, value) + sizeof(e->value), .flags = FLAGS_EVENT, .value = in->value };
	for (i = 0; i < sizeof(e->guid); i++)
		e->guid[i] = in->guid[i];
	return over(irp, IoWMIWriteEvent(e), 0); /* the memory is not ours any more */
}

/* ---- WMI: a block with two instances, "First" and "Second", each a number, and a method that adds to it ---- */

#define IRP_MJ_SYSTEM_CONTROL 0x17
#define TOO_SMALL             0x20U
#define NAME_LIST             4U
#define EVENT_ONLY            0x40U
#define NO_BLOCK              ((NTSTATUS)0xC0000295L)
#define NO_ITEM               ((NTSTATUS)0xC0000297L)

struct reg_block {
	unsigned char guid[16];
	ULONG flags, instances;
	ULONGLONG names;
};
struct reg_info {
	ULONG bytes, next, key, resource, count, rest;
	struct reg_block blocks[2];
	struct {
		USHORT first_bytes;
		WCHAR first[5];
		USHORT second_bytes;
		WCHAR second[6];
	} names;
};
struct node {
	ULONG bytes, provider, version, linkage;
	ULONGLONG time;
	unsigned char guid[16];
	ULONG client, flags;
	union {
		struct { ULONG data, instances, names, place[4], values[2]; } all;
		struct { ULONG name, instance, data, bytes; } one;
		struct { ULONG name, instance, item, data, bytes; } part; /* also for a method */
	} u;
};

static const unsigned char numbers_guid[16] = { 0x21, 0x22, 0x33, 0x44, 1, 0, 2, 0, 3, 4, 5, 6, 7, 8, 9, 10 };
static const unsigned char event_guid[16] = { 0x11, 0x22, 0x33, 0x44, 1, 0, 2, 0, 3, 4, 5, 6, 7, 8, 9, 10 };
static ULONG numbers[2] = { 11, 22 };
static ULONG listeners;

static int is_guid(const unsigned char *a, const unsigned char *b)
{
	int i;

	for (i = 0; i < 16; i++)
		if (a[i] != b[i])
			return 0;
	return 1;
}

static NTSTATUS say_blocks(struct reg_info *info, ULONG room, ULONG *bytes)
{
	static const WCHAR first[] = L"First", second[] = L"Second";
	int i;

	if (room < sizeof(*info)) {
		*(ULONG *)info = sizeof(*info);
		*bytes = sizeof(ULONG);
		return STATUS_BUFFER_TOO_SMALL;
	}
	*info = (struct reg_info){ .bytes = sizeof(*info), .count = 2 };
	for (i = 0; i < 16; i++) {
		info->blocks[0].guid[i] = numbers_guid[i];
		info->blocks[1].guid[i] = event_guid[i];
	}
	info->blocks[0].flags = NAME_LIST;
	info->blocks[0].instances = 2;
	info->blocks[0].names = offsetof(struct reg_info, names);
	info->blocks[1].flags = EVENT_ONLY;
	info->names.first_bytes = sizeof(info->names.first);
	info->names.second_bytes = sizeof(info->names.second);
	for (i = 0; i < 5; i++)
		info->names.first[i] = first[i];
	for (i = 0; i < 6; i++)
		info->names.second[i] = second[i];
	*bytes = sizeof(*info);
	return STATUS_SUCCESS;
}

static NTSTATUS too_small(struct node *n, ULONG needed, ULONG *bytes)
{
	n->bytes = 56;
	n->flags |= TOO_SMALL;
	n->u.all.data = needed;
	*bytes = 56;
	return STATUS_SUCCESS;
}

static NTSTATUS all_numbers(struct node *n, ULONG room, ULONG *bytes)
{
	const ULONG at = offsetof(struct node, u.all.values), needed = at + sizeof(numbers);

	if (room < needed)
		return too_small(n, needed, bytes);
	n->bytes = *bytes = needed;
	n->u.all.data = at;
	n->u.all.instances = 2;
	n->u.all.place[0] = at;
	n->u.all.place[1] = n->u.all.place[3] = sizeof(numbers[0]);
	n->u.all.place[2] = at + sizeof(numbers[0]);
	n->u.all.values[0] = numbers[0];
	n->u.all.values[1] = numbers[1];
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI system_control(PDEVICE_OBJECT device, PIRP irp)
{
	const PIO_STACK_LOCATION at = place(irp);
	const unsigned char *guid = at->Parameters.Others.Arg2;
	struct node *n = at->Parameters.Others.Arg4;
	const ULONG room = (ULONG)(ULONG_PTR)at->Parameters.Others.Arg3;
	ULONG bytes = 0, i = 0;
	NTSTATUS st = STATUS_SUCCESS;

	if (at->Parameters.Others.Arg1 != device)
		return over(irp, STATUS_INVALID_PARAMETER, 0);
	if (at->MinorFunction == 11) {
		st = say_blocks((struct reg_info *)n, room, &bytes);
		return over(irp, st, bytes);
	}
	if (at->MinorFunction == 4 || at->MinorFunction == 5) { /* the first listener has come, the last has gone */
		if (is_guid(guid, event_guid))
			listeners += at->MinorFunction == 4 ? 1 : 0x10000;
		return over(irp, STATUS_SUCCESS, 0);
	}
	if (!guid || !is_guid(guid, numbers_guid))
		return over(irp, NO_BLOCK, 0);
	if (at->MinorFunction)
		i = n->u.one.instance & 1;
	switch (at->MinorFunction) {
	case 0:
		st = all_numbers(n, room, &bytes);
		break;
	case 1:
		if (room < n->u.one.data + sizeof(numbers[0])) {
			st = too_small(n, n->u.one.data + sizeof(numbers[0]), &bytes);
			break;
		}
		*(ULONG *)((unsigned char *)n + n->u.one.data) = numbers[i];
		n->u.one.bytes = sizeof(numbers[0]);
		n->bytes = bytes = n->u.one.data + sizeof(numbers[0]);
		break;
	case 2:
		numbers[i] = *(ULONG *)((unsigned char *)n + n->u.one.data);
		break;
	case 3:
		if (n->u.part.item == 1)
			numbers[i] = *(ULONG *)((unsigned char *)n + n->u.part.data);
		else
			st = NO_ITEM;
		break;
	case 9:
		if (n->u.part.item != 7) {
			st = NO_ITEM;
			break;
		}
		numbers[i] += *(ULONG *)((unsigned char *)n + n->u.part.data);
		*(ULONG *)((unsigned char *)n + n->u.part.data) = numbers[i];
		n->bytes = bytes = n->u.part.data + sizeof(numbers[0]);
		break;
	default:
		st = STATUS_INVALID_DEVICE_REQUEST;
	}
	return over(irp, st, bytes);
}

static NTSTATUS NTAPI control(PDEVICE_OBJECT device, PIRP irp)
{
	ULONG *buffer = irp->AssociatedIrp.SystemBuffer;

	(void)device;
	switch (place(irp)->Parameters.DeviceIoControl.IoControlCode) {
	case KEEPER_KEEP:
		IoCsqInsertIrp(&queue, irp, NULL);
		return STATUS_PENDING;
	case KEEPER_ANSWER:
		return answer(irp);
	case KEEPER_INVERT:
		return invert(irp);
	case KEEPER_ANNOUNCE:
		return announce(irp);
	case KEEPER_EXTRAS:
		if (place(irp)->Parameters.DeviceIoControl.OutputBufferLength < sizeof(last))
			break;
		*(struct keeper_extras *)buffer = last;
		return over(irp, STATUS_SUCCESS, sizeof(last));
	case KEEPER_LISTENERS:
		if (place(irp)->Parameters.DeviceIoControl.OutputBufferLength < sizeof(*buffer))
			break;
		*buffer = listeners;
		return over(irp, STATUS_SUCCESS, sizeof(*buffer));
	case KEEPER_COUNT:
		if (place(irp)->Parameters.DeviceIoControl.OutputBufferLength < sizeof(*buffer))
			break;
		*buffer = (ULONG)count;
		return over(irp, STATUS_SUCCESS, sizeof(*buffer));
	case KEEPER_PENDING_NOW: /* "pending", and already over */
		if (place(irp)->Parameters.DeviceIoControl.OutputBufferLength < sizeof(*buffer))
			break;
		place(irp)->Control |= SL_PENDING_RETURNED;
		*buffer = KEEPER_NOW_VALUE;
		over(irp, STATUS_SUCCESS, sizeof(*buffer));
		return STATUS_PENDING;
	}
	return over(irp, STATUS_INVALID_PARAMETER, 0);
}

static NTSTATUS NTAPI keep_read(PDEVICE_OBJECT device, PIRP irp)
{
	(void)device;
	IoCsqInsertIrp(&queue, irp, NULL);
	return STATUS_PENDING;
}

static NTSTATUS NTAPI open_or_close(PDEVICE_OBJECT device, PIRP irp)
{
	const unsigned char *extras = irp->AssociatedIrp.SystemBuffer;
	ULONG i;

	(void)device;
	if (place(irp)->MajorFunction == IRP_MJ_CREATE) {
		last.length = place(irp)->Parameters.Create.EaLength;
		for (i = 0; i < sizeof(last.bytes); i++)
			last.bytes[i] = i < last.length && extras ? extras[i] : 0;
	}
	return over(irp, STATUS_SUCCESS, 0);
}

/* The last handle is closed: nobody waits for the answers any more. */
static NTSTATUS NTAPI cleanup(PDEVICE_OBJECT device, PIRP irp)
{
	PIRP waiting;

	(void)device;
	while ((waiting = IoCsqRemoveNextIrp(&queue, place(irp)->FileObject)))
		over(waiting, STATUS_CANCELLED, 0);
	return over(irp, STATUS_SUCCESS, 0);
}

static void NTAPI unload(PDRIVER_OBJECT driver)
{
	IoWMIRegistrationControl(driver->DeviceObject, 2);
	IoDeleteDevice(driver->DeviceObject);
}

NTSTATUS NTAPI DriverEntry(PDRIVER_OBJECT driver, PUNICODE_STRING path)
{
	PDEVICE_OBJECT device;
	UNICODE_STRING name;
	NTSTATUS st;

	(void)path;
	KeInitializeSpinLock(&lock);
	kept.Flink = kept.Blink = &kept;
	IoCsqInitialize(&queue, (PVOID)queue_insert, (PVOID)queue_remove, (PVOID)queue_next, (PVOID)queue_lock,
			(PVOID)queue_unlock, (PVOID)queue_canceled);
	RtlInitUnicodeString(&name, device_name);
	st = IoCreateDevice(driver, 0, &name, FILE_DEVICE_UNKNOWN, 0, 0, &device);
	if (!NT_SUCCESS(st))
		return st;
	device->Flags |= DO_BUFFERED_IO;
	driver->MajorFunction[IRP_MJ_CREATE] = open_or_close;
	driver->MajorFunction[IRP_MJ_CLOSE] = open_or_close;
	driver->MajorFunction[IRP_MJ_CLEANUP] = cleanup;
	driver->MajorFunction[IRP_MJ_READ] = keep_read;
	driver->MajorFunction[IRP_MJ_DEVICE_CONTROL] = control;
	driver->MajorFunction[IRP_MJ_SYSTEM_CONTROL] = system_control;
	driver->DriverUnload = unload;
	return IoWMIRegistrationControl(device, 1);
}
