/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * hello_ntdll.exe: Genuine x86_64 Windows PE64 executable importing DIRECTLY
 * from REAL Microsoft ntdll.dll (loaded via --sysroot / GLASSBONE_SYSROOT).
 *
 * Contains ZERO syscall stubs of its own — every call below executes real
 * Microsoft Windows 10/11 ntdll.dll machine code natively on Linux:
 *   - ntdll!RtlGetNtVersionNumbers
 *   - ntdll!RtlInitUnicodeString
 *   - ntdll!NtQuerySystemInformation
 *   - ntdll!NtQueryPerformanceCounter
 *   - ntdll!NtAllocateVirtualMemory / ntdll!NtFreeVirtualMemory
 *   - ntdll!NtWriteFile
 *   - ntdll!NtCreateFile("\Device\GlassboneHello") -> glassbone.ko -> hello_drv.sys!
 *   - ntdll!NtDeviceIoControlFile -> hello_drv.sys in Linux Ring 0!
 *   - ntdll!NtClose / ntdll!NtTerminateProcess
 */
#include <stdint.h>
#include <stddef.h>

#include "../../kernel/nt_abi.h"

#define DECLSPEC_IMPORT __declspec(dllimport)

struct nt_object_attributes {
	ULONG           Length;
	ULONG           _pad0;
	HANDLE          RootDirectory;
	PUNICODE_STRING ObjectName;
	ULONG           Attributes;
	ULONG           _pad1;
	PVOID           SecurityDescriptor;
	PVOID           SecurityQualityOfService;
};

struct nt_system_basic_info {
	ULONG     Reserved;
	ULONG     TimerResolution;
	ULONG     PageSize;
	ULONG     NumberOfPhysicalPages;
	ULONG     LowestPhysicalPageNumber;
	ULONG     HighestPhysicalPageNumber;
	ULONG     AllocationGranularity;
	ULONG_PTR MinimumUserModeAddress;
	ULONG_PTR MaximumUserModeAddress;
	ULONG_PTR ActiveProcessorsAffinityMask;
	CCHAR     NumberOfProcessors;
	uint8_t   _pad[7];
};

DECLSPEC_IMPORT void     RtlGetNtVersionNumbers(ULONG *major, ULONG *minor, ULONG *build);
DECLSPEC_IMPORT void     RtlInitUnicodeString(PUNICODE_STRING dst, const WCHAR *src);
DECLSPEC_IMPORT NTSTATUS NtWriteFile(HANDLE h, HANDLE ev, PVOID apc, PVOID ctx,
				     PIO_STATUS_BLOCK iosb, const void *buf, ULONG len,
				     int64_t *off, ULONG *key);
DECLSPEC_IMPORT NTSTATUS NtCreateFile(HANDLE *h, ULONG access, struct nt_object_attributes *oa,
				      PIO_STATUS_BLOCK iosb, int64_t *alloc_sz, ULONG attr,
				      ULONG share, ULONG disp, ULONG opts, PVOID ea, ULONG ea_len);
DECLSPEC_IMPORT NTSTATUS NtDeviceIoControlFile(HANDLE h, HANDLE ev, PVOID apc, PVOID ctx,
					       PIO_STATUS_BLOCK iosb, ULONG code,
					       PVOID in_buf, ULONG in_len,
					       PVOID out_buf, ULONG out_len);
DECLSPEC_IMPORT NTSTATUS NtClose(HANDLE h);
DECLSPEC_IMPORT NTSTATUS NtAllocateVirtualMemory(HANDLE proc, PVOID *base, ULONG_PTR zero_bits,
						 SIZE_T *size, ULONG alloc_type, ULONG protect);
DECLSPEC_IMPORT NTSTATUS NtFreeVirtualMemory(HANDLE proc, PVOID *base, SIZE_T *size, ULONG free_type);
DECLSPEC_IMPORT NTSTATUS NtQueryPerformanceCounter(int64_t *counter, int64_t *freq);
DECLSPEC_IMPORT NTSTATUS NtQuerySystemInformation(ULONG cls, PVOID buf, ULONG len, ULONG *ret_len);
DECLSPEC_IMPORT NTSTATUS NtTerminateProcess(HANDLE proc, NTSTATUS code);

static size_t cstrlen(const char *s)
{
	size_t n = 0;

	while (s[n])
		n++;
	return n;
}

static void print_str(const char *s)
{
	IO_STATUS_BLOCK iosb = {0};

	NtWriteFile((HANDLE)0xFFFFFFF5ULL, NULL, NULL, NULL,
		    &iosb, s, (ULONG)cstrlen(s), NULL, NULL);
}

static void print_u64(uint64_t v)
{
	char buf[24];
	int i = 23;

	buf[i] = '\0';
	if (v == 0) {
		buf[--i] = '0';
	} else {
		while (v > 0 && i > 0) {
			buf[--i] = (char)('0' + (v % 10));
			v /= 10;
		}
	}
	print_str(&buf[i]);
}

static void print_hex(uint64_t v)
{
	static const char hex[] = "0123456789abcdef";
	char buf[19];

	buf[0] = '0';
	buf[1] = 'x';
	for (int i = 0; i < 16; i++)
		buf[2 + i] = hex[(v >> ((15 - i) * 4)) & 0xF];
	buf[18] = '\0';
	print_str(buf);
}

uint32_t mainCRTStartup(void)
{
	ULONG major = 0, minor = 0, build = 0;
	struct nt_system_basic_info sbi;
	ULONG ret_len = 0;
	int64_t qpc = 0, qpf = 0;
	PVOID vm_base = NULL;
	SIZE_T vm_size = 16384;
	NTSTATUS st;

	/* Calls REAL Microsoft ntdll!RtlGetNtVersionNumbers natively on Linux! */
	RtlGetNtVersionNumbers(&major, &minor, &build);

	print_str("=== hello_ntdll.exe (Executing REAL Microsoft ntdll.dll on Linux, Zero VM, Zero Wine!) ===\n");
	print_str("  ntdll!RtlGetNtVersionNumbers -> ");
	print_u64(major); print_str("."); print_u64(minor);
	print_str(" build "); print_u64(build & 0xFFFFU); print_str("\n");

	st = NtQuerySystemInformation(0, &sbi, sizeof(sbi), &ret_len);
	print_str("  ntdll!NtQuerySystemInformation -> status="); print_hex((uint32_t)st);
	print_str(" cpus="); print_u64((uint64_t)(uint8_t)sbi.NumberOfProcessors);
	print_str(" page_size="); print_u64(sbi.PageSize); print_str("\n");

	st = NtQueryPerformanceCounter(&qpc, &qpf);
	print_str("  ntdll!NtQueryPerformanceCounter -> ticks="); print_u64((uint64_t)qpc);
	print_str(" freq="); print_u64((uint64_t)qpf); print_str(" Hz\n");

	st = NtAllocateVirtualMemory((HANDLE)-1, &vm_base, 0, &vm_size, 0x3000, 0x04);
	print_str("  ntdll!NtAllocateVirtualMemory -> status="); print_hex((uint32_t)st);
	print_str(" base="); print_hex((uint64_t)(uintptr_t)vm_base);
	print_str(" size="); print_u64(vm_size); print_str("\n");
	if (NT_SUCCESS(st) && vm_base)
		NtFreeVirtualMemory((HANDLE)-1, &vm_base, &vm_size, 0x8000);

	/* Real Microsoft ntdll!RtlInitUnicodeString + ntdll!NtCreateFile + ntdll!NtDeviceIoControlFile -> hello_drv.sys! */
	{
		static const WCHAR dev_w[] = L"\\Device\\GlassboneHello";
		UNICODE_STRING udev;
		struct nt_object_attributes oa = {0};
		IO_STATUS_BLOCK iosb = {0};
		HANDLE hdev = NULL;
		const char msg[] = "REAL Windows 11 ntdll.dll -> glassbone.ko -> hello_drv.sys!";
		char reply[256] = {0};

		RtlInitUnicodeString(&udev, dev_w);
		oa.Length = sizeof(oa);
		oa.ObjectName = &udev;

		st = NtCreateFile(&hdev, 0xC0000000U, &oa, &iosb, NULL, 0, 0, 1, 0, NULL, 0);
		print_str("  ntdll!NtCreateFile(\\Device\\GlassboneHello) -> status=");
		print_hex((uint32_t)st);
		print_str(" handle="); print_hex((uint64_t)(uintptr_t)hdev); print_str("\n");

		if (NT_SUCCESS(st)) {
			st = NtDeviceIoControlFile(hdev, NULL, NULL, NULL, &iosb,
						   0x00222000U,
						   (PVOID)msg, sizeof(msg),
						   reply, sizeof(reply) - 1);
			print_str("  ntdll!NtDeviceIoControlFile -> status="); print_hex((uint32_t)st);
			print_str(" reply=\""); print_str(reply); print_str("\"\n");
			NtClose(hdev);
		}
	}

	NtTerminateProcess((HANDLE)-1, 0);
	return 0;
}
