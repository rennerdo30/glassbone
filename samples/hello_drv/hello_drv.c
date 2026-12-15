/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Genuine x86_64 Windows PE64 (.sys) kernel driver compiled with MinGW-w64.
 *
 * Exercises Glassbone Milestone 1 inside Linux Ring 0 with zero virtualization:
 *   - Real PE32+ image + base relocations + ntoskrnl.exe IAT imports
 *   - MS_ABI DriverEntry / MajorFunction[IRP_MJ_DEVICE_CONTROL] / DriverUnload
 *   - DbgPrint with %wZ and integers
 *   - ExAllocatePool2 / ExFreePoolWithTag + KSPIN_LOCK
 *   - IoCreateDevice / IoDeleteDevice / IoCompleteRequest
 *   - Opt-in, caller-only private memory checks via the driver's Zw imports
 */
#include <stdint.h>
#include <stddef.h>

#include "../../kernel/nt_abi.h"

#define DECLSPEC_IMPORT __declspec(dllimport)

DECLSPEC_IMPORT ULONG NTAPI DbgPrint(const char *fmt, ...);
DECLSPEC_IMPORT PVOID NTAPI ExAllocatePool2(POOL_FLAGS flags, SIZE_T num_bytes, ULONG tag);
DECLSPEC_IMPORT void  NTAPI ExFreePoolWithTag(PVOID ptr, ULONG tag);
DECLSPEC_IMPORT void  NTAPI RtlInitUnicodeString(PUNICODE_STRING dst, const WCHAR *src);
DECLSPEC_IMPORT void  NTAPI RtlCopyMemory(PVOID dst, const void *src, SIZE_T len);
DECLSPEC_IMPORT void  NTAPI RtlZeroMemory(PVOID dst, SIZE_T len);
DECLSPEC_IMPORT void  NTAPI KeInitializeSpinLock(KSPIN_LOCK *lock);
DECLSPEC_IMPORT KIRQL NTAPI KeAcquireSpinLockRaiseToDpc(KSPIN_LOCK *lock);
DECLSPEC_IMPORT void  NTAPI KeReleaseSpinLock(KSPIN_LOCK *lock, KIRQL old_irql);
DECLSPEC_IMPORT NTSTATUS NTAPI IoCreateDevice(PDRIVER_OBJECT drv_obj,
					      ULONG dev_ext_size,
					      PUNICODE_STRING dev_name,
					      ULONG dev_type,
					      ULONG dev_chars,
					      BOOLEAN exclusive,
					      PDEVICE_OBJECT *out_dev);
DECLSPEC_IMPORT void  NTAPI IoDeleteDevice(PDEVICE_OBJECT dev_obj);
DECLSPEC_IMPORT void  NTAPI IoCompleteRequest(PIRP irp, CCHAR priority_boost);
DECLSPEC_IMPORT NTSTATUS NTAPI ZwAllocateVirtualMemory(HANDLE process, PVOID *base,
	ULONG_PTR zero_bits, PSIZE_T size, ULONG type, ULONG protect);
DECLSPEC_IMPORT NTSTATUS NTAPI ZwQueryVirtualMemory(HANDLE process, PVOID base,
	ULONG info_class, PVOID info, SIZE_T size, PSIZE_T returned);
DECLSPEC_IMPORT NTSTATUS NTAPI ZwWriteVirtualMemory(HANDLE process, PVOID base,
	PVOID buffer, SIZE_T size, PSIZE_T written);
DECLSPEC_IMPORT NTSTATUS NTAPI ZwReadVirtualMemory(HANDLE process, PVOID base,
	PVOID buffer, SIZE_T size, PSIZE_T read);
DECLSPEC_IMPORT NTSTATUS NTAPI ZwFreeVirtualMemory(HANDLE process, PVOID *base,
	PSIZE_T size, ULONG type);

#define FILE_DEVICE_UNKNOWN     0x00000022U
#define IOCTL_GLASSBONE_ECHO    0x00222000U
#define IOCTL_GLASSBONE_STATS   0x00222004U
#define IOCTL_GLASSBONE_VM_SELFTEST 0x00222008U
#define MEM_RELEASE             0x00008000U
#define STATUS_MEMORY_NOT_ALLOCATED ((NTSTATUS)0xC00000A0L)
#define HELLO_POOL_TAG          0x4F4C4C48U /* 'HLLO' */

struct hello_dev_ext {
	KSPIN_LOCK lock;
	uint64_t   ioctl_count;
	char      *scratch_buf;
	size_t     scratch_size;
};

static const WCHAR g_device_name[] = L"\\Device\\GlassboneHello";

static size_t append_str(char *dst, size_t cap, size_t pos, const char *s)
{
	while (*s && pos + 1 < cap)
		dst[pos++] = *s++;
	return pos;
}

static size_t append_u64(char *dst, size_t cap, size_t pos, uint64_t v)
{
	char tmp[24];
	int n = 0;

	if (v == 0) {
		tmp[n++] = '0';
	} else {
		while (v > 0 && n < 24) {
			tmp[n++] = (char)('0' + (v % 10));
			v /= 10;
		}
	}
	while (n > 0 && pos + 1 < cap)
		dst[pos++] = tmp[--n];
	return pos;
}

/* No caller-supplied handles, sizes, addresses or data. Keep the original
 * allocation for cleanup even when a later in/out argument is changed.
 */
static NTSTATUS hello_vm_selftest(void)
{
	HANDLE self = (HANDLE)(LONG_PTR)-1;
	MEMORY_BASIC_INFORMATION info;
	PVOID base = NULL, boundary, addr;
	SIZE_T size = 4097, count = 0, zero = 0;
	USHORT marker = 0xa55a, value = 0;
	NTSTATUS st, cleanup;
	const char *stage = "allocate";

	st = ZwAllocateVirtualMemory(self, &base, 0, &size,
				     MEM_RESERVE | MEM_COMMIT, NT_PAGE_READWRITE);
	if (!NT_SUCCESS(st))
		goto failed;
	if (!base || ((uintptr_t)base & 0xffff) ||
	    (uintptr_t)base >= (1ULL << 47) || size != 8192)
		goto release_failed;

	stage = "query";
	st = ZwQueryVirtualMemory(self, base, 0, &info, sizeof(info), &count);
	if (!NT_SUCCESS(st) || count != sizeof(info) || info.BaseAddress != base ||
	    info.RegionSize < size || info.Type != MEM_PRIVATE ||
	    info.State != MEM_COMMIT || info.Protect != NT_PAGE_READWRITE)
		goto release_failed;

	/* Recommit across a page boundary. Neither byte may be zeroed by
	 * faulting in the pages, including the first byte of the second page.
	 */
	boundary = (char *)base + 4095;
	stage = "write";
	count = 0;
	st = ZwWriteVirtualMemory(self, boundary, &marker, sizeof(marker), &count);
	if (!NT_SUCCESS(st) || count != sizeof(marker))
		goto release_failed;
	stage = "recommit";
	addr = boundary;
	size = sizeof(marker);
	st = ZwAllocateVirtualMemory(self, &addr, 0, &size, MEM_COMMIT, NT_PAGE_READWRITE);
	if (!NT_SUCCESS(st) || addr != base || size != 8192)
		goto release_failed;
	stage = "read";
	count = 0;
	st = ZwReadVirtualMemory(self, boundary, &value, sizeof(value), &count);
	if (!NT_SUCCESS(st) || count != sizeof(value) || value != marker)
		goto release_failed;

	stage = "release";
	addr = base;
	st = ZwFreeVirtualMemory(self, &addr, &zero, MEM_RELEASE);
	if (!NT_SUCCESS(st))
		goto failed;
	stage = "query after release";
	count = 0;
	st = ZwQueryVirtualMemory(self, base, 0, &info, sizeof(info), &count);
	if (!NT_SUCCESS(st) || count != sizeof(info) || info.State != MEM_FREE)
		goto failed;
	stage = "stale commit";
	addr = base;
	size = 1;
	st = ZwAllocateVirtualMemory(self, &addr, 0, &size, MEM_COMMIT, NT_PAGE_READWRITE);
	if (st == STATUS_MEMORY_NOT_ALLOCATED)
		return STATUS_SUCCESS;
	goto failed;

release_failed:
	if (base) {
		cleanup = ZwFreeVirtualMemory(self, &base, &zero, MEM_RELEASE);
		if (!NT_SUCCESS(cleanup))
			DbgPrint("hello_drv.sys: VM cleanup failed 0x%x\n", (ULONG)cleanup);
	}
failed:
	DbgPrint("hello_drv.sys: VM check failed at %s (status=0x%x)\n", stage, (ULONG)st);
	return NT_SUCCESS(st) ? STATUS_UNSUCCESSFUL : st;
}

static NTSTATUS NTAPI HelloDeviceControl(PDEVICE_OBJECT dev_obj, PIRP irp)
{
	PIO_STACK_LOCATION stack = gb_io_get_current_irp_stack_location(irp);
	struct hello_dev_ext *ext = (struct hello_dev_ext *)dev_obj->DeviceExtension;
	ULONG code = stack->Parameters.DeviceIoControl.IoControlCode;
	ULONG in_len = stack->Parameters.DeviceIoControl.InputBufferLength;
	ULONG out_len = stack->Parameters.DeviceIoControl.OutputBufferLength;
	char *sys_buf = (char *)irp->AssociatedIrp.SystemBuffer;
	KIRQL irql;
	uint64_t seq;

	if (code == IOCTL_GLASSBONE_VM_SELFTEST) {
		static const char pass[] = "PASS private VM";
		NTSTATUS st;

		if (in_len)
			st = STATUS_INVALID_PARAMETER;
		else if (!sys_buf || out_len < sizeof(pass))
			st = STATUS_BUFFER_TOO_SMALL;
		else
			st = hello_vm_selftest();
		if (NT_SUCCESS(st))
			RtlCopyMemory(sys_buf, pass, sizeof(pass));
		irp->IoStatus.Status = st;
		irp->IoStatus.Information = NT_SUCCESS(st) ? sizeof(pass) : 0;
		IoCompleteRequest(irp, IO_NO_INCREMENT);
		return st;
	}

	irql = KeAcquireSpinLockRaiseToDpc(&ext->lock);
	ext->ioctl_count++;
	seq = ext->ioctl_count;
	KeReleaseSpinLock(&ext->lock, irql);

	DbgPrint("hello_drv.sys: IRP_MJ_DEVICE_CONTROL code=0x%x in=%u out=%u seq=%llu\n",
		 code, in_len, out_len, seq);

	if (code == IOCTL_GLASSBONE_ECHO) {
		size_t pos = 0;
		size_t copy_in = in_len;

		if (!sys_buf || out_len < 32) {
			irp->IoStatus.Status = STATUS_BUFFER_TOO_SMALL;
			irp->IoStatus.Information = 0;
			IoCompleteRequest(irp, IO_NO_INCREMENT);
			return STATUS_BUFFER_TOO_SMALL;
		}

		/* Save input into our ExAllocatePool2 scratch buffer first */
		RtlZeroMemory(ext->scratch_buf, ext->scratch_size);
		if (copy_in >= ext->scratch_size)
			copy_in = ext->scratch_size - 1;
		if (copy_in > 0)
			RtlCopyMemory(ext->scratch_buf, sys_buf, copy_in);
		ext->scratch_buf[copy_in] = '\0';

		pos = append_str(sys_buf, out_len, pos, "hello_drv.sys [Ring0 NT10 #");
		pos = append_u64(sys_buf, out_len, pos, seq);
		pos = append_str(sys_buf, out_len, pos, "]: ");
		pos = append_str(sys_buf, out_len, pos, ext->scratch_buf);
		sys_buf[pos] = '\0';

		irp->IoStatus.Status = STATUS_SUCCESS;
		irp->IoStatus.Information = pos + 1;
		IoCompleteRequest(irp, IO_NO_INCREMENT);
		return STATUS_SUCCESS;
	}

	if (code == IOCTL_GLASSBONE_STATS) {
		size_t pos = 0;

		if (!sys_buf || out_len < 32) {
			irp->IoStatus.Status = STATUS_BUFFER_TOO_SMALL;
			irp->IoStatus.Information = 0;
			IoCompleteRequest(irp, IO_NO_INCREMENT);
			return STATUS_BUFFER_TOO_SMALL;
		}
		pos = append_str(sys_buf, out_len, pos, "ioctls=");
		pos = append_u64(sys_buf, out_len, pos, seq);
		sys_buf[pos] = '\0';

		irp->IoStatus.Status = STATUS_SUCCESS;
		irp->IoStatus.Information = pos + 1;
		IoCompleteRequest(irp, IO_NO_INCREMENT);
		return STATUS_SUCCESS;
	}

	irp->IoStatus.Status = STATUS_INVALID_DEVICE_REQUEST;
	irp->IoStatus.Information = 0;
	IoCompleteRequest(irp, IO_NO_INCREMENT);
	return STATUS_INVALID_DEVICE_REQUEST;
}

static void NTAPI HelloUnload(PDRIVER_OBJECT drv_obj)
{
	PDEVICE_OBJECT dev_obj = drv_obj->DeviceObject;

	DbgPrint("hello_drv.sys: DriverUnload called!\n");
	if (dev_obj) {
		struct hello_dev_ext *ext = (struct hello_dev_ext *)dev_obj->DeviceExtension;

		if (ext && ext->scratch_buf) {
			DbgPrint("hello_drv.sys: freeing scratch pool (handled %llu ioctls)\n",
				 ext->ioctl_count);
			ExFreePoolWithTag(ext->scratch_buf, HELLO_POOL_TAG);
			ext->scratch_buf = NULL;
		}
		IoDeleteDevice(dev_obj);
	}
}

NTSTATUS NTAPI DriverEntry(PDRIVER_OBJECT drv_obj, PUNICODE_STRING reg_path)
{
	UNICODE_STRING dev_name;
	PDEVICE_OBJECT dev_obj = NULL;
	struct hello_dev_ext *ext;
	NTSTATUS st;

	DbgPrint("hello_drv.sys: DriverEntry alive in Linux Ring 0! Reg=%wZ\n", reg_path);

	RtlInitUnicodeString(&dev_name, g_device_name);
	st = IoCreateDevice(drv_obj, sizeof(struct hello_dev_ext), &dev_name,
			    FILE_DEVICE_UNKNOWN, 0, 0, &dev_obj);
	if (!NT_SUCCESS(st)) {
		DbgPrint("hello_drv.sys: IoCreateDevice failed 0x%x\n", (ULONG)st);
		return st;
	}

	ext = (struct hello_dev_ext *)dev_obj->DeviceExtension;
	KeInitializeSpinLock(&ext->lock);
	ext->ioctl_count = 0;
	ext->scratch_size = 512;
	ext->scratch_buf = (char *)ExAllocatePool2(POOL_FLAG_NON_PAGED,
						   ext->scratch_size,
						   HELLO_POOL_TAG);
	if (!ext->scratch_buf) {
		IoDeleteDevice(dev_obj);
		return STATUS_INSUFFICIENT_RESOURCES;
	}

	dev_obj->Flags |= DO_BUFFERED_IO;
	drv_obj->MajorFunction[IRP_MJ_DEVICE_CONTROL] = HelloDeviceControl;
	drv_obj->DriverUnload = HelloUnload;

	DbgPrint("hello_drv.sys: initialized device %wZ (scratch=%p)\n",
		 &dev_name, ext->scratch_buf);
	return STATUS_SUCCESS;
}
