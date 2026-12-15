/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Explicitly loaded test driver. Only the two outer controls can be invoked
 * from the host. Nested requests run on a private, independently opened file.
 * The slow control holds one real IRP across the owner's bounded Zw wait, then
 * completes it on this same thread after ZwClose. No worker survives a test.
 */
#include <stdint.h>
#include <stddef.h>
#include "../../kernel/nt_abi.h"

#define IMPORT __declspec(dllimport)
IMPORT ULONG NTAPI DbgPrint(const char *, ...);
IMPORT void NTAPI RtlInitUnicodeString(PUNICODE_STRING, const WCHAR *);
IMPORT void NTAPI RtlCopyMemory(PVOID, const void *, SIZE_T);
IMPORT NTSTATUS NTAPI IoCreateDevice(PDRIVER_OBJECT, ULONG, PUNICODE_STRING, ULONG,
				     ULONG, BOOLEAN, PDEVICE_OBJECT *);
IMPORT void NTAPI IoDeleteDevice(PDEVICE_OBJECT);
IMPORT void NTAPI IoCompleteRequest(PIRP, CCHAR);
IMPORT POBJECT_TYPE IoFileObjectType;
IMPORT POBJECT_TYPE IoDeviceObjectType;
IMPORT NTSTATUS NTAPI ObReferenceObjectByHandle(HANDLE, ACCESS_MASK, POBJECT_TYPE,
						KPROCESSOR_MODE, PVOID *, PVOID);
IMPORT LONG_PTR NTAPI ObfDereferenceObject(PVOID);
IMPORT NTSTATUS NTAPI ZwCreateFile(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK,
				   PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
IMPORT NTSTATUS NTAPI ZwDeviceIoControlFile(HANDLE, HANDLE, PVOID, PVOID, PIO_STATUS_BLOCK,
					    ULONG, PVOID, ULONG, PVOID, ULONG);
IMPORT NTSTATUS NTAPI ZwClose(HANDLE);

#define RUN_IO          0x00222000U
#define RUN_LATE        0x00222004U
#define TRANSFER        0x00222008U /* low two bits select the transfer method */
#define FAIL_IO         0x0022200cU
#define INLINE_PENDING  0x00222010U
#define HOLD_IRP        0x00222014U
#define STATUS_IO_TIMEOUT ((NTSTATUS)0xc00000b5L)
#define INPUT           0x92b67201U
#define OUTPUT          0x687ab036U
#define GUARD           0x93ca42efU

static const WCHAR name[] = L"\\Device\\GlassboneDriverIo";
static const WCHAR deny_name[] = L"\\Device\\GlassboneDriverIoDenied";
static PDEVICE_OBJECT main_dev, denied_dev;
static int running;
static PVOID armed_file;
static PIRP held;

static NTSTATUS finish(PIRP irp, NTSTATUS status, ULONG_PTR bytes)
{
	irp->IoStatus.Status = status;
	irp->IoStatus.Information = bytes;
	IoCompleteRequest(irp, IO_NO_INCREMENT);
	return status;
}

static NTSTATUS NTAPI file_dispatch(PDEVICE_OBJECT device, PIRP irp)
{
	PIO_STACK_LOCATION sl = gb_io_get_current_irp_stack_location(irp);

	if (!sl || sl->DeviceObject != device || !sl->FileObject)
		return finish(irp, STATUS_INVALID_PARAMETER, 0);
	if (sl->MajorFunction == IRP_MJ_CREATE && device == denied_dev)
		return finish(irp, STATUS_ACCESS_DENIED, 0);
	return finish(irp, STATUS_SUCCESS, sl->MajorFunction == IRP_MJ_CREATE ? 1 : 0);
}

static NTSTATUS nested_control(PIRP irp, PIO_STACK_LOCATION sl, ULONG code)
{
	ULONG *input = irp->AssociatedIrp.SystemBuffer;
	ULONG *output = input;
	PMDL mdl = irp->MdlAddress;
	ULONG method = code & 3;

	if (!sl->FileObject || sl->FileObject != __atomic_load_n(&armed_file, __ATOMIC_ACQUIRE) ||
	    sl->FileObject != irp->Tail.OriginalFileObject ||
	    sl->Parameters.DeviceIoControl.InputBufferLength != sizeof(ULONG) ||
	    sl->Parameters.DeviceIoControl.OutputBufferLength != sizeof(ULONG))
		return finish(irp, STATUS_ACCESS_DENIED, 0);
	if (method == 3) {
		input = sl->Parameters.DeviceIoControl.Type3InputBuffer;
		output = irp->UserBuffer;
	} else if (method) {
		if (!mdl || mdl->ByteCount != sizeof(ULONG))
			return finish(irp, STATUS_INVALID_PARAMETER, 0);
		output = mdl->MappedSystemVa;
	}
	if (!input || !output || *input != INPUT)
		return finish(irp, STATUS_INVALID_PARAMETER, 0);
	if (code == FAIL_IO)
		return finish(irp, STATUS_ACCESS_DENIED, 0);
	if (code == HOLD_IRP) {
		sl->Control |= SL_PENDING_RETURNED;
		held = irp;
		return STATUS_PENDING;
	}
	if (code == INLINE_PENDING) {
		sl->Control |= SL_PENDING_RETURNED;
		*output = OUTPUT;
		finish(irp, STATUS_SUCCESS, sizeof(*output));
		return STATUS_PENDING;
	}
	if ((code & ~3U) != TRANSFER)
		return finish(irp, STATUS_INVALID_DEVICE_REQUEST, 0);
	if (method == 1) {
		if (*output != GUARD)
			return finish(irp, STATUS_INVALID_PARAMETER, 0);
	} else {
		*output = OUTPUT;
	}
	return finish(irp, STATUS_SUCCESS, sizeof(*output));
}

static NTSTATUS open_test(const WCHAR *path, PHANDLE handle, PIO_STATUS_BLOCK iosb)
{
	UNICODE_STRING object_name;
	OBJECT_ATTRIBUTES oa = { .Length = sizeof(oa), .ObjectName = &object_name,
				 .Attributes = 0x240 }; /* OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE */

	RtlInitUnicodeString(&object_name, path);
	return ZwCreateFile(handle, 0x00100003, &oa, iosb, NULL, 0, 3, 1, 0x20, NULL, 0);
}

#define CHECK(expr) do { if (!(expr)) { failed = __LINE__; goto cleanup; } } while (0)

static NTSTATUS run_test(int late)
{
	HANDLE handle = NULL;
	PVOID file = NULL, wrong = NULL;
	ULONG input = INPUT;
	struct { ULONG before, value, after; } reply = { GUARD, GUARD, GUARD };
	IO_STATUS_BLOCK iosb = { 0 };
	NTSTATUS st = STATUS_UNSUCCESSFUL;
	int failed = 0;

	st = open_test(deny_name, &handle, &iosb);
	CHECK(st == STATUS_ACCESS_DENIED && !handle);
	CHECK(iosb.Status == st && !iosb.Information);
	st = open_test(name, &handle, &iosb);
	CHECK(st == STATUS_SUCCESS && handle && iosb.Status == st && iosb.Information == 1);
	CHECK(IoFileObjectType && IoDeviceObjectType && IoDeviceObjectType != IoFileObjectType);
	st = ObReferenceObjectByHandle(handle, 0, IoDeviceObjectType, KernelMode, &wrong, NULL);
	CHECK(st == STATUS_OBJECT_TYPE_MISMATCH && !wrong);
	st = ObReferenceObjectByHandle(handle, 0, IoFileObjectType, KernelMode, &file, NULL);
	CHECK(st == STATUS_SUCCESS && file);
	__atomic_store_n(&armed_file, file, __ATOMIC_RELEASE);
	if (late) {
		st = ZwDeviceIoControlFile(handle, NULL, NULL, NULL, &iosb, HOLD_IRP,
					   &input, sizeof(input), &reply.value, sizeof(reply.value));
		CHECK(st == STATUS_IO_TIMEOUT && iosb.Status == st && !iosb.Information);
		CHECK(held && reply.value == GUARD);
	} else {
		for (ULONG i = 0; i <= 4; ++i) {
			ULONG code = i == 4 ? INLINE_PENDING : TRANSFER + i;

			reply.value = GUARD;
			st = ZwDeviceIoControlFile(handle, NULL, NULL, NULL, &iosb, code,
						   &input, sizeof(input), &reply.value, sizeof(reply.value));
			CHECK(st == STATUS_SUCCESS && iosb.Status == st && iosb.Information == sizeof(ULONG));
			CHECK(reply.value == (i == 1 ? GUARD : OUTPUT));
			CHECK(input == INPUT && reply.before == GUARD && reply.after == GUARD);
		}
		reply.value = GUARD;
		st = ZwDeviceIoControlFile(handle, NULL, NULL, NULL, &iosb, FAIL_IO,
					   &input, sizeof(input), &reply.value, sizeof(reply.value));
		CHECK(st == STATUS_ACCESS_DENIED && iosb.Status == st && !iosb.Information);
		CHECK(reply.value == GUARD);
	}
cleanup:
	__atomic_store_n(&armed_file, NULL, __ATOMIC_RELEASE);
	if (wrong)
		ObfDereferenceObject(wrong);
	if (file)
		ObfDereferenceObject(file);
	if (handle && ZwClose(handle) != STATUS_SUCCESS && !failed)
		failed = __LINE__;
	if (held) {
		PIRP pending = held;
		ULONG *buffer = pending->AssociatedIrp.SystemBuffer;

		held = NULL;
		*buffer = OUTPUT;
		finish(pending, STATUS_SUCCESS, sizeof(*buffer));
		if (!failed && (iosb.Status != STATUS_IO_TIMEOUT || iosb.Information ||
		    reply.value != GUARD || reply.before != GUARD || reply.after != GUARD ||
		    input != INPUT))
			failed = __LINE__;
	}
	if (failed) {
		DbgPrint("driver_io test failed at line %u, status 0x%x\n", (ULONG)failed, (ULONG)st);
		return STATUS_UNSUCCESSFUL;
	}
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI control_dispatch(PDEVICE_OBJECT device, PIRP irp)
{
	PIO_STACK_LOCATION sl = gb_io_get_current_irp_stack_location(irp);
	const char *message;
	ULONG code, bytes;
	NTSTATUS st;

	if (device != main_dev || !sl || sl->DeviceObject != device)
		return finish(irp, STATUS_INVALID_DEVICE_REQUEST, 0);
	code = sl->Parameters.DeviceIoControl.IoControlCode;
	if (irp->RequestorMode == KernelMode)
		return nested_control(irp, sl, code);
	if ((code != RUN_IO && code != RUN_LATE) || sl->Parameters.DeviceIoControl.InputBufferLength)
		return finish(irp, STATUS_INVALID_DEVICE_REQUEST, 0);
	message = code == RUN_IO ? "PASS driver IO" : "PASS late IO";
	bytes = code == RUN_IO ? sizeof("PASS driver IO") : sizeof("PASS late IO");
	if (!irp->AssociatedIrp.SystemBuffer || sl->Parameters.DeviceIoControl.OutputBufferLength < bytes)
		return finish(irp, STATUS_BUFFER_TOO_SMALL, 0);
	if (__atomic_exchange_n(&running, 1, __ATOMIC_ACQUIRE))
		return finish(irp, STATUS_ACCESS_DENIED, 0);
	st = run_test(code == RUN_LATE);
	__atomic_store_n(&running, 0, __ATOMIC_RELEASE);
	if (!NT_SUCCESS(st))
		return finish(irp, st, 0);
	RtlCopyMemory(irp->AssociatedIrp.SystemBuffer, message, bytes);
	return finish(irp, st, bytes);
}

static void NTAPI unload(PDRIVER_OBJECT driver)
{
	(void)driver;
	if (denied_dev)
		IoDeleteDevice(denied_dev);
	if (main_dev)
		IoDeleteDevice(main_dev);
}

NTSTATUS NTAPI DriverEntry(PDRIVER_OBJECT driver, PUNICODE_STRING registry)
{
	UNICODE_STRING path;
	NTSTATUS st;

	(void)registry;
	driver->MajorFunction[IRP_MJ_CREATE] = file_dispatch;
	driver->MajorFunction[IRP_MJ_CLEANUP] = file_dispatch;
	driver->MajorFunction[IRP_MJ_CLOSE] = file_dispatch;
	driver->MajorFunction[IRP_MJ_DEVICE_CONTROL] = control_dispatch;
	RtlInitUnicodeString(&path, name);
	st = IoCreateDevice(driver, 0, &path, 0x22, 0, 0, &main_dev);
	if (!NT_SUCCESS(st))
		return st;
	RtlInitUnicodeString(&path, deny_name);
	st = IoCreateDevice(driver, 0, &path, 0x22, 0, 0, &denied_dev);
	if (!NT_SUCCESS(st)) {
		IoDeleteDevice(main_dev);
		return st;
	}
	main_dev->Flags &= ~DO_DEVICE_INITIALIZING;
	denied_dev->Flags &= ~DO_DEVICE_INITIALIZING;
	driver->DriverUnload = unload;
	return STATUS_SUCCESS;
}
