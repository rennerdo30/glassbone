/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Explicitly loaded test driver. Only the outer controls can be invoked from
 * the host. Nested requests run on a private, independently opened file.
 * The slow control holds one real IRP across the owner's bounded Zw wait, then
 * completes it on this same thread after ZwClose. Two separate host controls
 * hold and release a host IRP across its own timeout. No workers are started.
 */
#include <stdint.h>
#include <stddef.h>
#include "../../kernel/nt_abi.h"

#define IMPORT __declspec(dllimport)
IMPORT ULONG NTAPI DbgPrint(const char *, ...);
IMPORT PVOID NTAPI ExAllocatePool2(POOL_FLAGS, SIZE_T, ULONG);
IMPORT void NTAPI ExFreePool(PVOID);
IMPORT void NTAPI RtlInitUnicodeString(PUNICODE_STRING, const WCHAR *);
IMPORT void NTAPI RtlCopyMemory(PVOID, const void *, SIZE_T);
IMPORT NTSTATUS NTAPI IoCreateDevice(PDRIVER_OBJECT, ULONG, PUNICODE_STRING, ULONG,
				     ULONG, BOOLEAN, PDEVICE_OBJECT *);
IMPORT void NTAPI IoDeleteDevice(PDEVICE_OBJECT);
IMPORT NTSTATUS NTAPI IoGetDeviceObjectPointer(PUNICODE_STRING, ACCESS_MASK,
					      PVOID *, PDEVICE_OBJECT *);
IMPORT void NTAPI IoCompleteRequest(PIRP, CCHAR);
IMPORT POBJECT_TYPE IoFileObjectType;
IMPORT POBJECT_TYPE IoDeviceObjectType;
IMPORT void NTAPI KeInitializeEvent(PKEVENT, ULONG, BOOLEAN);
IMPORT LONG NTAPI KeSetEvent(PKEVENT, LONG, BOOLEAN);
IMPORT NTSTATUS NTAPI KeWaitForSingleObject(PVOID, ULONG, KPROCESSOR_MODE, BOOLEAN, PLARGE_INTEGER);
IMPORT PETHREAD NTAPI PsGetCurrentThread(void);
IMPORT NTSTATUS NTAPI ObReferenceObjectByHandle(HANDLE, ACCESS_MASK, POBJECT_TYPE,
						KPROCESSOR_MODE, PVOID *, PVOID);
IMPORT POBJECT_TYPE NTAPI ObGetObjectType(PVOID);
IMPORT LONG_PTR NTAPI ObfReferenceObject(PVOID);
IMPORT LONG_PTR NTAPI ObfDereferenceObject(PVOID);
IMPORT NTSTATUS NTAPI ZwCreateFile(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK,
				   PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
IMPORT NTSTATUS NTAPI ZwCreateEvent(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, ULONG, BOOLEAN);
IMPORT NTSTATUS NTAPI ZwWaitForSingleObject(HANDLE, BOOLEAN, PLARGE_INTEGER);
IMPORT NTSTATUS NTAPI ZwReadFile(HANDLE, HANDLE, PVOID, PVOID, PIO_STATUS_BLOCK,
				 PVOID, ULONG, PLARGE_INTEGER, PULONG);
IMPORT NTSTATUS NTAPI ZwDeviceIoControlFile(HANDLE, HANDLE, PVOID, PVOID, PIO_STATUS_BLOCK,
					    ULONG, PVOID, ULONG, PVOID, ULONG);
IMPORT NTSTATUS NTAPI ZwClose(HANDLE);
IMPORT PVOID NTAPI MmMapLockedPagesSpecifyCache(PMDL, KPROCESSOR_MODE, ULONG, PVOID, ULONG, ULONG);

#define RUN_IO          0x00222000U
#define RUN_LATE        0x00222004U
#define TRANSFER        0x00222008U /* low two bits select the transfer method */
#define FAIL_IO         0x0022200cU
#define INLINE_PENDING  0x00222010U
#define HOLD_IRP        0x00222014U
#define HOLD_HOST       0x00222018U
#define RELEASE_HOST    0x0022201cU
#define RUN_LATE_OPEN   0x00222020U
#define HOLD_FILE       0x00222024U
#define RELEASE_FILE    0x00222028U
#define RUN_POINTER     0x0022202cU
#define OPEN_IDLE       0x00222030U
#define PEND_CLOSE      0x00222034U
#define RELEASE_CLOSE   0x00222038U
#define HOLD_CLEANUP    0x0022203cU
#define RUN_INPUT       0x00222040U
#define RUN_OWNER       0x00222044U
#define HOLD_INPUT      0x0022204cU
#define CANCEL_INPUT    0x00222050U
#define DRAIN_INPUT     0x00222054U
#define FAST_ECHO       0x0022205bU /* only on the fast path, with the caller's own buffers */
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
static PIRP held_host;
static PVOID after_nested;
static HANDLE input_handle;
static IO_STATUS_BLOCK input_status;
static ULONG input_storage[6];
static KEVENT input_done;
static ULONG input_callbacks;
static int input_started;
static PIRP held_file;
static PIRP held_cleanup;
static int pend_cleanup;
static PVOID held_object;
static ULONG file_cleanups;
static ULONG file_closes;
static HANDLE idle_handle;
static PVOID idle_file;
static PIRP held_close;
static ULONG idle_cleanups, idle_closes;
static uint64_t file_cookie;
static int file_busy;
static ULONG close_order;
static PETHREAD opening_thread;
static PIRP held_open;
static KEVENT late_closed;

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
	if (sl->FileObject == __atomic_load_n(&held_object, __ATOMIC_ACQUIRE)) {
		if (sl->MajorFunction == IRP_MJ_CLEANUP) {
			__atomic_add_fetch(&file_cleanups, 1, __ATOMIC_RELAXED);
			if (__atomic_exchange_n(&file_busy, 1, __ATOMIC_ACQUIRE))
				return finish(irp, STATUS_ACCESS_DENIED, 0);
			if (pend_cleanup && !held_cleanup &&
			    sl->FileObject == __atomic_load_n(&held_object, __ATOMIC_ACQUIRE)) {
				held_cleanup = irp;
				sl->Control |= SL_PENDING_RETURNED;
				__atomic_store_n(&file_busy, 0, __ATOMIC_RELEASE);
				return STATUS_PENDING;
			}
			__atomic_store_n(&file_busy, 0, __ATOMIC_RELEASE);
		}
		if (sl->MajorFunction == IRP_MJ_CLOSE)
			__atomic_add_fetch(&file_closes, 1, __ATOMIC_RELAXED);
	}
	if (sl->FileObject == __atomic_load_n(&idle_file, __ATOMIC_ACQUIRE)) {
		if (sl->MajorFunction == IRP_MJ_CLEANUP)
			__atomic_add_fetch(&idle_cleanups, 1, __ATOMIC_RELAXED);
		if (sl->MajorFunction == IRP_MJ_CLOSE) {
			if (__atomic_add_fetch(&idle_closes, 1, __ATOMIC_RELAXED) != 1)
				return finish(irp, STATUS_UNSUCCESSFUL, 0);
			sl->Control |= SL_PENDING_RETURNED;
			__atomic_store_n(&held_close, irp, __ATOMIC_RELEASE);
			return STATUS_PENDING;
		}
	}
	if (sl->MajorFunction == IRP_MJ_CREATE && device == denied_dev)
		return finish(irp, STATUS_ACCESS_DENIED, 0);
	if (sl->MajorFunction == IRP_MJ_CREATE && irp->RequestorMode == KernelMode) {
		PETHREAD owner = __atomic_load_n(&opening_thread, __ATOMIC_ACQUIRE);
		PIO_SECURITY_CONTEXT security = sl->Parameters.Create.SecurityContext;

		if (security && (security->DesiredAccess == 1 || security->DesiredAccess == 2) &&
		    (sl->Parameters.Create.ShareAccess != 3 ||
		     sl->Parameters.Create.Options != 0x01000000U || security->FullCreateOptions))
			return finish(irp, STATUS_INVALID_PARAMETER, 0);
		if (security && security->DesiredAccess == 2)
			return finish(irp, STATUS_ACCESS_DENIED, 0); /* write-only */
		if (owner && owner == PsGetCurrentThread()) {
			held_open = irp;
			sl->Control |= SL_PENDING_RETURNED;
			return STATUS_PENDING;
		}
	}
	if (sl->FileObject == __atomic_load_n(&armed_file, __ATOMIC_ACQUIRE)) {
		if (sl->MajorFunction == IRP_MJ_CLEANUP)
			close_order = close_order == 0 ? 1 : 99;
		if (sl->MajorFunction == IRP_MJ_CLOSE) {
			close_order = close_order == 1 ? 2 : 99;
			finish(irp, STATUS_SUCCESS, 0);
			KeSetEvent(&late_closed, 0, 0);
			return STATUS_SUCCESS;
		}
	}
	return finish(irp, STATUS_SUCCESS, sl->MajorFunction == IRP_MJ_CREATE ? 1 : 0);
}

/* MmGetSystemAddressForMdlSafe */
static PVOID address_of(PMDL mdl)
{
	return mdl->MdlFlags & (MDL_MAPPED_TO_SYSTEM_VA | MDL_SOURCE_IS_NONPAGED_POOL) ? mdl->MappedSystemVa :
	       MmMapLockedPagesSpecifyCache(mdl, KernelMode, 1, NULL, 0, 16);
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
		output = address_of(mdl);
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

static NTSTATUS open_as(const WCHAR *path, ULONG attributes, PHANDLE handle, PIO_STATUS_BLOCK iosb)
{
	UNICODE_STRING object_name;
	OBJECT_ATTRIBUTES oa = { .Length = sizeof(oa), .ObjectName = &object_name,
				 .Attributes = attributes };

	RtlInitUnicodeString(&object_name, path);
	return ZwCreateFile(handle, 0x00100003, &oa, iosb, NULL, 0, 3, 1, 0x20, NULL, 0);
}

static NTSTATUS open_test(const WCHAR *path, PHANDLE handle, PIO_STATUS_BLOCK iosb)
{
	return open_as(path, 0x240, handle, iosb); /* OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE */
}

#define CHECK(expr) do { if (!(expr)) { failed = __LINE__; goto cleanup; } } while (0)

static NTSTATUS run_pointer(void)
{
	UNICODE_STRING path;
	PDEVICE_OBJECT device = NULL;
	PVOID file = NULL;
	NTSTATUS st;
	int failed = 0;

	RtlInitUnicodeString(&path, deny_name);
	st = IoGetDeviceObjectPointer(&path, 1, &file, &device);
	CHECK(st == STATUS_ACCESS_DENIED && !file && !device);
	RtlInitUnicodeString(&path, name);
	st = IoGetDeviceObjectPointer(&path, 2, &file, &device);
	CHECK(st == STATUS_ACCESS_DENIED && !file && !device);
	st = IoGetDeviceObjectPointer(&path, 1, &file, &device);
	CHECK(st == STATUS_SUCCESS && file && device == main_dev);
	CHECK(ObGetObjectType(file) == IoFileObjectType &&
	      ObGetObjectType(device) == IoDeviceObjectType);
	close_order = 0;
	__atomic_store_n(&armed_file, file, __ATOMIC_RELEASE);
	ObfReferenceObject(file);
	ObfDereferenceObject(file);
	CHECK(!close_order);
cleanup:
	if (file)
		ObfDereferenceObject(file);
	__atomic_store_n(&armed_file, NULL, __ATOMIC_RELEASE);
	if (!failed && close_order != 2)
		failed = __LINE__;
	if (!failed)
		return STATUS_SUCCESS;
	DbgPrint("driver_io pointer failed at line %u, status 0x%x\n", (ULONG)failed, (ULONG)st);
	return STATUS_UNSUCCESSFUL;
}

/* Explicit unload must be busy both between OPEN_IDLE and PEND_CLOSE and
 * between PEND_CLOSE and RELEASE_CLOSE. The idle handle owns the File until
 * ZwClose. After that, only the pending CLOSE owns it.
 */
static NTSTATUS idle_control(ULONG code)
{
	IO_STATUS_BLOCK iosb = { 0 };
	PIRP pending;
	PVOID file = NULL;
	NTSTATUS st;

	if (code == OPEN_IDLE) {
		if (idle_handle || __atomic_load_n(&idle_file, __ATOMIC_ACQUIRE))
			return STATUS_ACCESS_DENIED;
		st = open_test(name, &idle_handle, &iosb);
		if (!NT_SUCCESS(st))
			return st;
		st = ObReferenceObjectByHandle(idle_handle, 1, IoFileObjectType, KernelMode,
					       &file, NULL);
		if (!NT_SUCCESS(st) || !file) {
			ZwClose(idle_handle);
			idle_handle = NULL;
			return STATUS_UNSUCCESSFUL;
		}
		__atomic_store_n(&idle_cleanups, 0, __ATOMIC_RELAXED);
		__atomic_store_n(&idle_closes, 0, __ATOMIC_RELAXED);
		__atomic_store_n(&idle_file, file, __ATOMIC_RELEASE);
		ObfDereferenceObject(file);
		return STATUS_SUCCESS;
	}
	if (code == PEND_CLOSE) {
		if (!idle_handle)
			return STATUS_INVALID_HANDLE;
		st = ZwClose(idle_handle);
		idle_handle = NULL;
		return st == STATUS_SUCCESS && __atomic_load_n(&held_close, __ATOMIC_ACQUIRE) &&
		       __atomic_load_n(&idle_cleanups, __ATOMIC_RELAXED) == 1 &&
		       __atomic_load_n(&idle_closes, __ATOMIC_RELAXED) == 1
		       ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
	}
	if (idle_handle) {
		/* Abort a partial run without creating another pending request. */
		__atomic_store_n(&idle_file, NULL, __ATOMIC_RELEASE);
		ZwClose(idle_handle);
		idle_handle = NULL;
		return STATUS_CANCELLED;
	}
	pending = __atomic_exchange_n(&held_close, NULL, __ATOMIC_ACQ_REL);
	file = __atomic_load_n(&idle_file, __ATOMIC_ACQUIRE);
	if (!pending || !file)
		return STATUS_INVALID_HANDLE;
	st = pending->Tail.OriginalFileObject == file && ObGetObjectType(file) == IoFileObjectType
	     ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
	finish(pending, st, 0);
	__atomic_store_n(&idle_file, NULL, __ATOMIC_RELEASE);
	return st;
}

/* Opt-in on an isolated guest with an empty input queue. Never inspect or
 * return input data. The first File has an extra reference across ZwClose,
 * the second only the handle and pending read. Both must cancel on close.
 */
static NTSTATUS run_input_cancel(void)
{
	static ULONG buffers[2][6];
	static IO_STATUS_BLOCK reads[2];
	UNICODE_STRING path;
	OBJECT_ATTRIBUTES oa = { .Length = sizeof(oa), .ObjectName = &path, .Attributes = 0x240 };
	OBJECT_ATTRIBUTES event_oa = { .Length = sizeof(event_oa), .Attributes = 0x200 };
	IO_STATUS_BLOCK iosb = { 0 };
	LARGE_INTEGER poll = { .QuadPart = 0 };
	HANDLE handles[2] = { NULL, NULL }, events[2] = { NULL, NULL };
	PVOID reference = NULL;
	NTSTATUS st = STATUS_UNSUCCESSFUL;
	int failed = 0;

	RtlInitUnicodeString(&path, L"\\Device\\PointerClass0");
	for (unsigned i = 0; i < 2; ++i) {
		st = ZwCreateFile(&handles[i], 1, &oa, &iosb, NULL, 0, 3, 1, 0, NULL, 0);
		CHECK(st == STATUS_SUCCESS && handles[i]);
		st = ZwCreateEvent(&events[i], 0x00100002, &event_oa, NotificationEvent, 1);
		CHECK(st == STATUS_SUCCESS && events[i]);
		reads[i].Status = STATUS_PENDING;
		reads[i].Information = GUARD;
		st = ZwReadFile(handles[i], events[i], NULL, NULL, &reads[i],
				buffers[i], sizeof(buffers[i]), NULL, NULL);
		CHECK(st == STATUS_PENDING && reads[i].Status == STATUS_PENDING);
		CHECK(ZwWaitForSingleObject(events[i], 0, &poll) == STATUS_TIMEOUT);
	}
	st = ObReferenceObjectByHandle(handles[0], 1, IoFileObjectType, KernelMode, &reference, NULL);
	CHECK(st == STATUS_SUCCESS && reference);
	for (unsigned i = 0; i < 2; ++i) {
		st = ZwClose(handles[i]);
		handles[i] = NULL;
		CHECK(st == STATUS_SUCCESS);
		CHECK(ZwWaitForSingleObject(events[i], 0, &poll) == STATUS_SUCCESS);
		CHECK(reads[i].Status == STATUS_CANCELLED && !reads[i].Information);
		if (!i) {
			CHECK(reads[1].Status == STATUS_PENDING);
			CHECK(ZwWaitForSingleObject(events[1], 0, &poll) == STATUS_TIMEOUT);
		}
	}
cleanup:
	for (unsigned i = 0; i < 2; ++i) {
		if (handles[i])
			ZwClose(handles[i]);
		if (events[i] && ZwClose(events[i]) != STATUS_SUCCESS && !failed)
			failed = __LINE__;
	}
	if (reference)
		ObfDereferenceObject(reference);
	if (!failed)
		return STATUS_SUCCESS;
	DbgPrint("driver_io input cancellation failed at line %u, status 0x%x\n",
		 (ULONG)failed, (ULONG)st);
	return STATUS_UNSUCCESSFUL;
}

/* Allocation after the nested call belongs to the caller again. */
static NTSTATUS run_owner(void)
{
	IO_STATUS_BLOCK iosb = { 0 };
	HANDLE peer = NULL;
	NTSTATUS st;

	if (after_nested)
		return STATUS_ACCESS_DENIED;
	st = open_test(L"\\Device\\GlassboneOwnerPeer", &peer, &iosb);
	if (st != STATUS_SUCCESS || !peer)
		return STATUS_UNSUCCESSFUL;
	st = ZwDeviceIoControlFile(peer, NULL, NULL, NULL, &iosb, RUN_OWNER, NULL, 0, NULL, 0);
	if (ZwClose(peer) != STATUS_SUCCESS || st != STATUS_SUCCESS ||
	    iosb.Status != st || iosb.Information)
		return STATUS_UNSUCCESSFUL;
	after_nested = ExAllocatePool2(0x40, 32, 0x314f4147);
	return after_nested ? STATUS_SUCCESS : STATUS_INSUFFICIENT_RESOURCES;
}

static void NTAPI input_callback(PVOID context, PIO_STATUS_BLOCK status, ULONG reserved)
{
	if (context == &input_done && !reserved && status == &input_status &&
	    status->Status == STATUS_CANCELLED && !status->Information)
		__atomic_add_fetch(&input_callbacks, 1, __ATOMIC_RELAXED);
	else
		__atomic_store_n(&input_callbacks, 99, __ATOMIC_RELAXED);
	KeSetEvent(&input_done, 0, 0);
}

/* The host invokes all three controls on one Linux task in an empty guest.
 * Only completion status and order are inspected, never packet contents.
 */
static NTSTATUS input_lifetime(ULONG code)
{
	UNICODE_STRING path;
	OBJECT_ATTRIBUTES oa = { .Length = sizeof(oa), .ObjectName = &path, .Attributes = 0x240 };
	IO_STATUS_BLOCK iosb = { 0 };
	LARGE_INTEGER poll = { .QuadPart = 0 };
	NTSTATUS st;

	if (code == HOLD_INPUT) {
		if (input_started)
			return STATUS_ACCESS_DENIED;
		input_started = 1;
		KeInitializeEvent(&input_done, NotificationEvent, 0);
		RtlInitUnicodeString(&path, L"\\Device\\PointerClass0");
		st = ZwCreateFile(&input_handle, 1, &oa, &iosb, NULL, 0, 3, 1, 0, NULL, 0);
		if (st != STATUS_SUCCESS || !input_handle) {
			DbgPrint("driver_io: the pointer does not open: 0x%x\n", (ULONG)st);
			return STATUS_UNSUCCESSFUL;
		}
		input_status.Status = STATUS_PENDING;
		st = ZwReadFile(input_handle, NULL, input_callback, &input_done, &input_status,
				input_storage, sizeof(input_storage), NULL, NULL);
		if (st == STATUS_PENDING && input_status.Status == STATUS_PENDING)
			return STATUS_SUCCESS;
		DbgPrint("driver_io: a read of the pointer: 0x%x, its status block 0x%x\n", (ULONG)st, (ULONG)input_status.Status);
		ZwClose(input_handle);
		input_handle = NULL;
		return STATUS_UNSUCCESSFUL;
	}
	if (code == CANCEL_INPUT) {
		if (!input_handle)
			return STATUS_INVALID_HANDLE;
		st = ZwClose(input_handle);
		input_handle = NULL;
		/* The callback is a kernel APC of this thread: it may have run already, and has at the next wait. */
		return st == STATUS_SUCCESS && input_status.Status == STATUS_CANCELLED &&
		       !input_status.Information && __atomic_load_n(&input_callbacks, __ATOMIC_RELAXED) <= 1
		       ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
	}
	if (!input_started || input_handle)
		return STATUS_INVALID_HANDLE;
	st = KeWaitForSingleObject(&input_done, 0, KernelMode, 0, &poll);
	return st == STATUS_SUCCESS && __atomic_load_n(&input_callbacks, __ATOMIC_RELAXED) == 1
	       ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
}

/* What a program passes on is looked at: the handle must be one of its own, and good for what the driver wants to do. */
static NTSTATUS run_handles_of_programs(void)
{
	struct { ULONG attributes; ACCESS_MASK granted; } info = { 0 };
	HANDLE ours = NULL, theirs = NULL;
	IO_STATUS_BLOCK iosb = { 0 };
	PVOID file = NULL;
	NTSTATUS st;
	int failed = 0;

	st = open_test(name, &ours, &iosb);
	CHECK(st == STATUS_SUCCESS && ours);
	st = ObReferenceObjectByHandle(ours, 1, IoFileObjectType, UserMode, &file, NULL);
	CHECK(st == STATUS_INVALID_HANDLE && !file);
	st = open_as(name, 0x40, &theirs, &iosb);
	CHECK(st == STATUS_SUCCESS && theirs);
	st = ObReferenceObjectByHandle(theirs, 4, IoFileObjectType, UserMode, &file, NULL);
	CHECK(st == STATUS_ACCESS_DENIED && !file); /* FILE_APPEND_DATA was not granted. */
	st = ObReferenceObjectByHandle(theirs, 1, IoFileObjectType, UserMode, &file, &info);
	CHECK(st == STATUS_SUCCESS && file && info.granted == 0x00100003);
cleanup:
	if (file)
		ObfDereferenceObject(file);
	if (theirs && ZwClose(theirs) != STATUS_SUCCESS && !failed)
		failed = __LINE__;
	if (ours && ZwClose(ours) != STATUS_SUCCESS && !failed)
		failed = __LINE__;
	if (failed) {
		DbgPrint("driver_io handles failed at line %u, status 0x%x\n", (ULONG)failed, (ULONG)st);
		return STATUS_UNSUCCESSFUL;
	}
	return STATUS_SUCCESS;
}

static NTSTATUS run_test(int late)
{
	HANDLE handle = NULL;
	PVOID file = NULL, wrong = NULL;
	ULONG input = INPUT;
	struct { ULONG before, value, after; } reply = { GUARD, GUARD, GUARD };
	IO_STATUS_BLOCK iosb = { 0 };
	struct { ULONG attributes; ACCESS_MASK granted; } info = { 0 };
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
	st = run_handles_of_programs();
	CHECK(st == STATUS_SUCCESS);
	st = ObReferenceObjectByHandle(handle, 1, IoFileObjectType, KernelMode, &file, &info);
	CHECK(st == STATUS_SUCCESS && file && info.granted == 0x00100003);
	close_order = 0;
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
		/* What a driver refuses at once leaves the status block alone. */
		CHECK(st == STATUS_ACCESS_DENIED && iosb.Status == STATUS_SUCCESS && iosb.Information == sizeof(ULONG));
		CHECK(reply.value == GUARD);
	}
cleanup:
	if (wrong)
		ObfDereferenceObject(wrong);
	if (handle && ZwClose(handle) != STATUS_SUCCESS && !failed)
		failed = __LINE__;
	/* The independent File reference keeps CLOSE behind CLEANUP. The
	 * outstanding IRP is the last reference during the delayed probe.
	 */
	if (!failed && close_order != 1)
		failed = __LINE__;
	if (file)
		ObfDereferenceObject(file);
	if (held) {
		PIRP pending = held;
		ULONG *buffer = pending->AssociatedIrp.SystemBuffer;

		if (!failed && close_order != 1)
			failed = __LINE__;
		held = NULL;
		*buffer = OUTPUT;
		finish(pending, STATUS_SUCCESS, sizeof(*buffer));
		if (!failed && (iosb.Status != STATUS_IO_TIMEOUT || iosb.Information ||
		    reply.value != GUARD || reply.before != GUARD || reply.after != GUARD ||
		    input != INPUT))
			failed = __LINE__;
	}
	if (!failed && close_order != 2)
		failed = __LINE__;
	__atomic_store_n(&armed_file, NULL, __ATOMIC_RELEASE);
	if (failed) {
		DbgPrint("driver_io test failed at line %u, status 0x%x\n", (ULONG)failed, (ULONG)st);
		return STATUS_UNSUCCESSFUL;
	}
	return STATUS_SUCCESS;
}

static NTSTATUS run_late_open(void)
{
	IO_STATUS_BLOCK iosb = { 0 };
	LARGE_INTEGER timeout = { .QuadPart = -20000000LL };
	HANDLE handle = NULL;
	PETHREAD owner = PsGetCurrentThread();
	PIRP pending;
	NTSTATUS st;

	if (!owner)
		return STATUS_UNSUCCESSFUL;
	KeInitializeEvent(&late_closed, NotificationEvent, 0);
	close_order = 0;
	__atomic_store_n(&opening_thread, owner, __ATOMIC_RELEASE);
	st = open_test(name, &handle, &iosb);
	__atomic_store_n(&opening_thread, NULL, __ATOMIC_RELEASE);
	pending = held_open;
	held_open = NULL;
	if (handle)
		ZwClose(handle);
	if (!pending)
		return STATUS_UNSUCCESSFUL;
	__atomic_store_n(&armed_file, pending->Tail.OriginalFileObject, __ATOMIC_RELEASE);
	finish(pending, STATUS_SUCCESS, 1);
	if (KeWaitForSingleObject(&late_closed, 0, KernelMode, 0, &timeout) != STATUS_SUCCESS ||
	    handle || st != STATUS_IO_TIMEOUT || iosb.Status != st || iosb.Information ||
	    close_order != 2)
		st = STATUS_UNSUCCESSFUL;
	else
		st = STATUS_SUCCESS;
	__atomic_store_n(&armed_file, NULL, __ATOMIC_RELEASE);
	return st;
}

static NTSTATUS host_control(PIRP irp, PIO_STACK_LOCATION sl, ULONG code)
{
	static const char pass[] = "PASS host IO";
	PIRP pending = NULL;
	PIO_STACK_LOCATION saved;
	ULONG *buffer;
	NTSTATUS st;

	if (sl->Parameters.DeviceIoControl.InputBufferLength ||
	    sl->Parameters.DeviceIoControl.OutputBufferLength < sizeof(pass) ||
	    !irp->AssociatedIrp.SystemBuffer)
		return finish(irp, STATUS_INVALID_PARAMETER, 0);
	if (code == HOLD_HOST) {
		*(ULONG *)irp->AssociatedIrp.SystemBuffer = GUARD;
		sl->Control |= SL_PENDING_RETURNED;
		if (!__atomic_compare_exchange_n(&held_host, &pending, irp, 0,
						 __ATOMIC_RELEASE, __ATOMIC_RELAXED))
			return finish(irp, STATUS_ACCESS_DENIED, 0);
		return STATUS_PENDING;
	}
	pending = __atomic_exchange_n(&held_host, NULL, __ATOMIC_ACQ_REL);
	if (!pending)
		return finish(irp, STATUS_INVALID_DEVICE_REQUEST, 0);
	saved = gb_io_get_current_irp_stack_location(pending);
	buffer = pending->AssociatedIrp.SystemBuffer;
	st = saved && saved->DeviceObject == main_dev && saved->FileObject &&
	     pending->Tail.OriginalFileObject == saved->FileObject &&
	     saved->Parameters.DeviceIoControl.IoControlCode == HOLD_HOST &&
	     buffer && pending->UserBuffer == buffer && *buffer == GUARD
	     ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
	if (NT_SUCCESS(st))
		*buffer = OUTPUT;
	finish(pending, st, NT_SUCCESS(st) ? sizeof(*buffer) : 0);
	if (!NT_SUCCESS(st))
		return finish(irp, st, 0);
	RtlCopyMemory(irp->AssociatedIrp.SystemBuffer, pass, sizeof(pass));
	return finish(irp, STATUS_SUCCESS, sizeof(pass));
}

/* A separate slot for the interrupted, file-backed host probe. A mismatched
 * release cannot consume a request owned by another invocation.
 */
static NTSTATUS file_control(PIRP irp, PIO_STACK_LOCATION sl, ULONG code)
{
	static const char pass[] = "PASS file IO";
	ULONG length = sl->Parameters.DeviceIoControl.InputBufferLength;
	uint64_t cookie;
	PIRP pending, cleanup;
	PVOID file;
	ULONG cleanups, expected;
	PIO_STACK_LOCATION saved;
	NTSTATUS st;

	if (!sl->FileObject || !irp->AssociatedIrp.SystemBuffer || length != sizeof(cookie) ||
	    sl->Parameters.DeviceIoControl.OutputBufferLength < sizeof(pass))
		return finish(irp, STATUS_INVALID_PARAMETER, 0);
	RtlCopyMemory(&cookie, irp->AssociatedIrp.SystemBuffer, sizeof(cookie));
	if (!cookie || __atomic_exchange_n(&file_busy, 1, __ATOMIC_ACQUIRE))
		return finish(irp, STATUS_ACCESS_DENIED, 0);
	if ((code == HOLD_FILE || code == HOLD_CLEANUP) && !held_file) {
		if (ObGetObjectType(sl->FileObject) != IoFileObjectType ||
		    ObGetObjectType(sl->DeviceObject) != IoDeviceObjectType) {
			__atomic_store_n(&file_busy, 0, __ATOMIC_RELEASE);
			return finish(irp, STATUS_OBJECT_TYPE_MISMATCH, 0);
		}
		ObfReferenceObject(sl->FileObject);
		pend_cleanup = code == HOLD_CLEANUP;
		__atomic_store_n(&file_cleanups, 0, __ATOMIC_RELAXED);
		__atomic_store_n(&file_closes, 0, __ATOMIC_RELAXED);
		__atomic_store_n(&held_object, sl->FileObject, __ATOMIC_RELEASE);
		sl->Control |= SL_PENDING_RETURNED;
		held_file = irp;
		file_cookie = cookie;
		__atomic_store_n(&file_busy, 0, __ATOMIC_RELEASE);
		return STATUS_PENDING;
	}
	if (code != RELEASE_FILE || !held_file || file_cookie != cookie) {
		__atomic_store_n(&file_busy, 0, __ATOMIC_RELEASE);
		return finish(irp, STATUS_ACCESS_DENIED, 0);
	}
	pending = held_file;
	cleanup = held_cleanup;
	expected = pend_cleanup ? HOLD_CLEANUP : HOLD_FILE;
	held_cleanup = NULL;
	pend_cleanup = 0;
	file = __atomic_load_n(&held_object, __ATOMIC_ACQUIRE);
	cleanups = __atomic_load_n(&file_cleanups, __ATOMIC_RELAXED);
	held_file = NULL;
	file_cookie = 0;
	saved = gb_io_get_current_irp_stack_location(pending);
	st = cleanups == 1 && !__atomic_load_n(&file_closes, __ATOMIC_RELAXED) &&
	     saved && saved->DeviceObject == main_dev && saved->FileObject == file &&
	     saved->FileObject == pending->Tail.OriginalFileObject &&
	     saved->Parameters.DeviceIoControl.IoControlCode == expected &&
	     (!!cleanup == (expected == HOLD_CLEANUP)) &&
	     pending->AssociatedIrp.SystemBuffer &&
	     *(uint64_t *)pending->AssociatedIrp.SystemBuffer == cookie
	     ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
	if (NT_SUCCESS(st))
		RtlCopyMemory(pending->AssociatedIrp.SystemBuffer, pass, sizeof(pass));
	finish(pending, st, NT_SUCCESS(st) ? sizeof(pass) : 0);
	/* In the delayed CLEANUP case it must outlive the independent reference. */
	if (ObGetObjectType(file) != IoFileObjectType)
		st = STATUS_OBJECT_TYPE_MISMATCH;
	if (__atomic_load_n(&file_closes, __ATOMIC_RELAXED))
		st = STATUS_UNSUCCESSFUL;
	ObfDereferenceObject(file);
	if (cleanup) {
		if (__atomic_load_n(&file_closes, __ATOMIC_RELAXED) ||
		    cleanup->Tail.OriginalFileObject != file)
			st = STATUS_UNSUCCESSFUL;
		finish(cleanup, STATUS_SUCCESS, 0);
	}
	if (__atomic_load_n(&file_closes, __ATOMIC_RELAXED) != 1 ||
	    __atomic_load_n(&file_cleanups, __ATOMIC_RELAXED) != 1)
		st = STATUS_UNSUCCESSFUL;
	__atomic_store_n(&held_object, NULL, __ATOMIC_RELEASE);
	__atomic_store_n(&file_busy, 0, __ATOMIC_RELEASE);
	if (!NT_SUCCESS(st))
		return finish(irp, st, 0);
	RtlCopyMemory(irp->AssociatedIrp.SystemBuffer, pass, sizeof(pass));
	return finish(irp, STATUS_SUCCESS, sizeof(pass));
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
	if (code == HOLD_HOST || code == RELEASE_HOST)
		return host_control(irp, sl, code);
	if (code == HOLD_FILE || code == HOLD_CLEANUP || code == RELEASE_FILE)
		return file_control(irp, sl, code);
	if (sl->Parameters.DeviceIoControl.InputBufferLength)
		return finish(irp, STATUS_INVALID_DEVICE_REQUEST, 0);
	switch (code) {
	case RUN_IO:
		message = "PASS driver IO";
		bytes = sizeof("PASS driver IO");
		break;
	case RUN_LATE:
		message = "PASS late IO";
		bytes = sizeof("PASS late IO");
		break;
	case RUN_LATE_OPEN:
		message = "PASS late open";
		bytes = sizeof("PASS late open");
		break;
	case RUN_POINTER:
		message = "PASS pointer";
		bytes = sizeof("PASS pointer");
		break;
	case OPEN_IDLE:
		message = "PASS idle";
		bytes = sizeof("PASS idle");
		break;
	case PEND_CLOSE:
		message = "PASS pending close";
		bytes = sizeof("PASS pending close");
		break;
	case RELEASE_CLOSE:
		message = "PASS closed";
		bytes = sizeof("PASS closed");
		break;
	case RUN_INPUT:
		message = "PASS input cancel";
		bytes = sizeof("PASS input cancel");
		break;
	case RUN_OWNER:
		message = "PASS nested";
		bytes = sizeof("PASS nested");
		break;
	case HOLD_INPUT:
		message = "PASS read queued";
		bytes = sizeof("PASS read queued");
		break;
	case CANCEL_INPUT:
		message = "PASS APC queued";
		bytes = sizeof("PASS APC queued");
		break;
	case DRAIN_INPUT:
		message = "PASS APC";
		bytes = sizeof("PASS APC");
		break;
	default:
		return finish(irp, STATUS_INVALID_DEVICE_REQUEST, 0);
	}
	if (!irp->AssociatedIrp.SystemBuffer || sl->Parameters.DeviceIoControl.OutputBufferLength < bytes)
		return finish(irp, STATUS_BUFFER_TOO_SMALL, 0);
	if (__atomic_exchange_n(&running, 1, __ATOMIC_ACQUIRE))
		return finish(irp, STATUS_ACCESS_DENIED, 0);
	if (code == RUN_POINTER)
		st = run_pointer();
	else if (code == RUN_INPUT)
		st = run_input_cancel();
	else if (code == RUN_OWNER)
		st = run_owner();
	else if (code == HOLD_INPUT || code == CANCEL_INPUT || code == DRAIN_INPUT)
		st = input_lifetime(code);
	else if (code == OPEN_IDLE || code == PEND_CLOSE || code == RELEASE_CLOSE)
		st = idle_control(code);
	else
		st = code == RUN_LATE_OPEN ? run_late_open() : run_test(code == RUN_LATE);
	__atomic_store_n(&running, 0, __ATOMIC_RELEASE);
	if (!NT_SUCCESS(st))
		return finish(irp, st, 0);
	RtlCopyMemory(irp->AssociatedIrp.SystemBuffer, message, bytes);
	return finish(irp, st, bytes);
}

static void NTAPI unload(PDRIVER_OBJECT driver)
{
	PIRP pending = __atomic_exchange_n(&held_host, NULL, __ATOMIC_ACQ_REL);

	(void)driver;
	if (input_handle)
		ZwClose(input_handle);
	if (after_nested)
		ExFreePool(after_nested);
	if (pending)
		finish(pending, STATUS_CANCELLED, 0);
	__atomic_store_n(&idle_file, NULL, __ATOMIC_RELEASE);
	if (idle_handle) {
		ZwClose(idle_handle);
		idle_handle = NULL;
	}
	pending = __atomic_exchange_n(&held_close, NULL, __ATOMIC_ACQ_REL);
	if (pending)
		finish(pending, STATUS_CANCELLED, 0);
	if (held_file) {
		pending = held_file;
		held_file = NULL;
		finish(pending, STATUS_CANCELLED, 0);
		if (held_cleanup) {
			pending = held_cleanup;
			held_cleanup = NULL;
			finish(pending, STATUS_CANCELLED, 0);
		}
		ObfDereferenceObject(__atomic_exchange_n(&held_object, NULL, __ATOMIC_ACQ_REL));
	}
	if (denied_dev)
		IoDeleteDevice(denied_dev);
	if (main_dev)
		IoDeleteDevice(main_dev);
}

/* Answers one request and declines the others, which then come as IRPs. */
static BOOLEAN NTAPI fast_control(PVOID file, BOOLEAN wait, PVOID in, ULONG in_len, PVOID out,
				  ULONG out_len, ULONG code, PIO_STATUS_BLOCK iosb,
				  PDEVICE_OBJECT device)
{
	if (code != FAST_ECHO)
		return 0;
	if (!file || !wait || device != main_dev || in_len != sizeof(uint64_t) ||
	    out_len < sizeof(uint64_t)) {
		iosb->Status = STATUS_INVALID_PARAMETER;
		iosb->Information = 0;
		return 1;
	}
	*(volatile uint64_t *)out = ~*(volatile uint64_t *)in;
	iosb->Status = STATUS_SUCCESS;
	iosb->Information = 1; /* not the length: nothing else may be written to the caller */
	return 1;
}

static GB_FAST_IO_DISPATCH fast_table = {
	.SizeOfFastIoDispatch = sizeof(GB_FAST_IO_DISPATCH),
	.FastIoDeviceControl = fast_control,
};

NTSTATUS NTAPI DriverEntry(PDRIVER_OBJECT driver, PUNICODE_STRING registry)
{
	UNICODE_STRING path;
	NTSTATUS st;

	(void)registry;
	KeInitializeEvent(&late_closed, NotificationEvent, 0);
	driver->MajorFunction[IRP_MJ_CREATE] = file_dispatch;
	driver->MajorFunction[IRP_MJ_CLEANUP] = file_dispatch;
	driver->MajorFunction[IRP_MJ_CLOSE] = file_dispatch;
	driver->MajorFunction[IRP_MJ_DEVICE_CONTROL] = control_dispatch;
	driver->FastIoDispatch = &fast_table;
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
