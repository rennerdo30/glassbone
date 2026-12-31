/* SPDX-License-Identifier: GPL-2.0-only */
/* Opt-in companion for driver_io. Never publish or inspect a buffer address.
 * The host checks this driver's allocation count and the lifetime of the
 * private handle after the dispatching driver has unloaded.
 */
#include <stdint.h>
#include <stddef.h>
#include "../../kernel/nt_abi.h"

#define IMPORT __declspec(dllimport)
IMPORT void NTAPI RtlInitUnicodeString(PUNICODE_STRING, const WCHAR *);
IMPORT NTSTATUS NTAPI IoCreateDevice(PDRIVER_OBJECT, ULONG, PUNICODE_STRING, ULONG,
				     ULONG, BOOLEAN, PDEVICE_OBJECT *);
IMPORT void NTAPI IoDeleteDevice(PDEVICE_OBJECT);
IMPORT void NTAPI IoCompleteRequest(PIRP, CCHAR);
IMPORT POBJECT_TYPE IoFileObjectType;
IMPORT void NTAPI KeInitializeEvent(PKEVENT, ULONG, BOOLEAN);
IMPORT LONG NTAPI KeSetEvent(PKEVENT, LONG, BOOLEAN);
IMPORT NTSTATUS NTAPI KeWaitForSingleObject(PVOID, ULONG, KPROCESSOR_MODE, BOOLEAN, PLARGE_INTEGER);
IMPORT NTSTATUS NTAPI ObReferenceObjectByHandle(HANDLE, ACCESS_MASK, POBJECT_TYPE,
						KPROCESSOR_MODE, PVOID *, PVOID);
IMPORT LONG_PTR NTAPI ObfDereferenceObject(PVOID);
IMPORT NTSTATUS NTAPI ZwCreateFile(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK,
				   PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
IMPORT NTSTATUS NTAPI ZwClose(HANDLE);
IMPORT PVOID NTAPI ExAllocatePool2(POOL_FLAGS, SIZE_T, ULONG);
IMPORT void NTAPI ExFreePool(PVOID);
IMPORT void NTAPI ExQueueWorkItem(PWORK_QUEUE_ITEM, ULONG);
IMPORT PVOID NTAPI IoAllocateWorkItem(PDEVICE_OBJECT);
IMPORT void NTAPI IoFreeWorkItem(PVOID);
IMPORT void NTAPI IoQueueWorkItem(PVOID, PIO_WORKITEM_ROUTINE, ULONG, PVOID);
IMPORT void NTAPI IoQueueWorkItemEx(PVOID, PIO_WORKITEM_ROUTINE_EX, ULONG, PVOID);
IMPORT ULONG NTAPI IoSizeofWorkItem(void);
IMPORT void NTAPI IoInitializeWorkItem(PVOID, PVOID);
IMPORT void NTAPI IoUninitializeWorkItem(PVOID);
IMPORT KIRQL NTAPI KeRaiseIrqlToDpcLevel(void);
IMPORT void NTAPI KeLowerIrql(KIRQL);
IMPORT void NTAPI RtlCopyMemory(PVOID, const void *, SIZE_T);

#define RUN_OWNER   0x00222044U
#define CHECK_OWNER 0x00222048U

static PDEVICE_OBJECT endpoint;
static HANDLE file_handle;
static PVOID allocations[3];
static KEVENT io_done, ex_done, second_ran, own_done;
static UCHAR own_item[256];
static int second_was_first;
static WORK_QUEUE_ITEM ex_item;
static int busy, started;

static void NTAPI io_worker(PDEVICE_OBJECT device, PVOID context)
{
	if (device == endpoint && context == &io_done)
		allocations[1] = ExAllocatePool2(0x40, 32, 0x324f4247);
	KeSetEvent(&io_done, 0, 0);
}

static void NTAPI ex_worker(PVOID context)
{
	if (context == &ex_done)
		allocations[2] = ExAllocatePool2(0x40, 32, 0x334f4247);
	KeSetEvent(&ex_done, 0, 0);
}

static void NTAPI second_worker(PVOID object, PVOID context, PVOID item)
{
	(void)object, (void)context, (void)item;
	KeSetEvent(&second_ran, 0, 0);
}

/* The item is off the queue while its routine runs: it can be thrown away there, also at DISPATCH_LEVEL, and used again at once. */
static void NTAPI own_worker(PVOID object, PVOID context, PVOID item)
{
	LARGE_INTEGER wait = { .QuadPart = -20000000LL };
	KIRQL old = KeRaiseIrqlToDpcLevel();
	unsigned int i;

	IoUninitializeWorkItem(item);
	for (i = 0; i < sizeof(own_item); i++)
		((volatile UCHAR *)own_item)[i] = 0xcc;
	KeLowerIrql(old);
	IoInitializeWorkItem(endpoint, own_item);
	IoQueueWorkItemEx(own_item, second_worker, 1, NULL);
	second_was_first = object == endpoint && context == &own_done && item == own_item &&
			   KeWaitForSingleObject(&second_ran, 0, KernelMode, 0, &wait) == STATUS_SUCCESS;
	KeSetEvent(&own_done, 0, 0);
}

static int own_item_works(void)
{
	LARGE_INTEGER wait = { .QuadPart = -40000000LL };

	if (IoSizeofWorkItem() > sizeof(own_item))
		return 0;
	KeInitializeEvent(&second_ran, NotificationEvent, 0);
	KeInitializeEvent(&own_done, NotificationEvent, 0);
	IoInitializeWorkItem(endpoint, own_item);
	IoQueueWorkItemEx(own_item, own_worker, 1, &own_done);
	return KeWaitForSingleObject(&own_done, 0, KernelMode, 0, &wait) == STATUS_SUCCESS && second_was_first;
}

static NTSTATUS run_peer(void)
{
	UNICODE_STRING path;
	OBJECT_ATTRIBUTES oa = { .Length = sizeof(oa), .ObjectName = &path, .Attributes = 0x240 };
	IO_STATUS_BLOCK iosb = { 0 };
	LARGE_INTEGER wait = { .QuadPart = -20000000LL };
	PVOID wi;
	NTSTATUS st;

	if (started)
		return STATUS_ACCESS_DENIED;
	started = 1;
	RtlInitUnicodeString(&path, L"\\Device\\PointerClass0");
	st = ZwCreateFile(&file_handle, 1, &oa, &iosb, NULL, 0, 3, 1, 0, NULL, 0);
	if (st != STATUS_SUCCESS || !file_handle)
		return STATUS_UNSUCCESSFUL;
	allocations[0] = ExAllocatePool2(0x40, 32, 0x314f4247);
	wi = IoAllocateWorkItem(endpoint);
	if (!wi)
		return STATUS_INSUFFICIENT_RESOURCES;
	KeInitializeEvent(&io_done, NotificationEvent, 0);
	KeInitializeEvent(&ex_done, NotificationEvent, 0);
	ex_item.WorkerRoutine = ex_worker;
	ex_item.Parameter = &ex_done;
	IoQueueWorkItem(wi, io_worker, 1, &io_done);
	ExQueueWorkItem(&ex_item, 1);
	st = KeWaitForSingleObject(&io_done, 0, KernelMode, 0, &wait);
	IoFreeWorkItem(wi);
	if (st != STATUS_SUCCESS ||
	    KeWaitForSingleObject(&ex_done, 0, KernelMode, 0, &wait) != STATUS_SUCCESS)
		return STATUS_UNSUCCESSFUL;
	if (!own_item_works())
		return STATUS_UNSUCCESSFUL;
	return allocations[0] && allocations[1] && allocations[2] ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
}

static NTSTATUS check_peer(void)
{
	PVOID file = NULL;
	NTSTATUS st;

	if (!file_handle)
		return STATUS_INVALID_HANDLE;
	st = ObReferenceObjectByHandle(file_handle, 1, IoFileObjectType, KernelMode, &file, NULL);
	if (st != STATUS_SUCCESS || !file)
		return STATUS_UNSUCCESSFUL;
	ObfDereferenceObject(file);
	st = ZwClose(file_handle);
	file_handle = NULL;
	for (unsigned i = 0; i < 3; ++i) {
		if (allocations[i])
			ExFreePool(allocations[i]);
		allocations[i] = NULL;
	}
	return st;
}

static NTSTATUS NTAPI dispatch(PDEVICE_OBJECT device, PIRP irp)
{
	static const char pass[] = "PASS peer handle";
	PIO_STACK_LOCATION sl = gb_io_get_current_irp_stack_location(irp);
	NTSTATUS st = STATUS_INVALID_DEVICE_REQUEST;
	ULONG_PTR bytes = 0;
	ULONG code;

	if (!sl || device != endpoint || sl->DeviceObject != endpoint)
		goto done;
	if (sl->MajorFunction != IRP_MJ_DEVICE_CONTROL) {
		st = STATUS_SUCCESS;
		bytes = sl->MajorFunction == IRP_MJ_CREATE ? 1 : 0;
		goto done;
	}
	code = sl->Parameters.DeviceIoControl.IoControlCode;
	if (sl->Parameters.DeviceIoControl.InputBufferLength ||
	    __atomic_exchange_n(&busy, 1, __ATOMIC_ACQUIRE))
		goto done;
	if (code == RUN_OWNER && irp->RequestorMode == KernelMode)
		st = run_peer();
	else if (code == CHECK_OWNER && irp->RequestorMode == UserMode &&
		 sl->Parameters.DeviceIoControl.OutputBufferLength >= sizeof(pass) &&
		 irp->AssociatedIrp.SystemBuffer) {
		st = check_peer();
		if (st == STATUS_SUCCESS) {
			RtlCopyMemory(irp->AssociatedIrp.SystemBuffer, pass, sizeof(pass));
			bytes = sizeof(pass);
		}
	}
	__atomic_store_n(&busy, 0, __ATOMIC_RELEASE);
done:
	irp->IoStatus.Status = st;
	irp->IoStatus.Information = bytes;
	IoCompleteRequest(irp, IO_NO_INCREMENT);
	return st;
}

static void NTAPI unload(PDRIVER_OBJECT driver)
{
	(void)driver;
	if (file_handle)
		(void)check_peer();
	IoDeleteDevice(endpoint);
}

NTSTATUS NTAPI DriverEntry(PDRIVER_OBJECT driver, PUNICODE_STRING registry)
{
	UNICODE_STRING path;
	NTSTATUS st;

	(void)registry;
	driver->MajorFunction[IRP_MJ_CREATE] = dispatch;
	driver->MajorFunction[IRP_MJ_CLEANUP] = dispatch;
	driver->MajorFunction[IRP_MJ_CLOSE] = dispatch;
	driver->MajorFunction[IRP_MJ_DEVICE_CONTROL] = dispatch;
	RtlInitUnicodeString(&path, L"\\Device\\GlassboneOwnerPeer");
	st = IoCreateDevice(driver, 0, &path, 0x22, 0, 0, &endpoint);
	if (st == STATUS_SUCCESS) {
		endpoint->Flags &= ~DO_DEVICE_INITIALIZING;
		driver->DriverUnload = unload;
	}
	return st;
}
