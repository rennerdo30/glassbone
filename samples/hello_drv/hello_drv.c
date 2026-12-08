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

#define FILE_DEVICE_UNKNOWN     0x00000022U
#define IOCTL_GLASSBONE_ECHO    0x00222000U
#define IOCTL_GLASSBONE_STATS   0x00222004U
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
