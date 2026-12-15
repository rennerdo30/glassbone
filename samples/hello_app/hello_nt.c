/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * hello_nt.exe: Genuine x86_64 Windows PE64 executable (zero DLL imports!)
 * that exercises Glassbone's zero-VM, zero-Wine NT 10.0 syscall engine directly:
 *   1. Reads TEB from gs:[0x30] and PEB from gs:[0x60] (real Windows x64 ABI)
 *   2. Executes raw Windows 10/11 x64 `syscall` instructions (exact ntdll stubs):
 *      - NtQuerySystemInformation (SSN 0x0036)
 *      - NtQueryPerformanceCounter (SSN 0x0031)
 *      - NtAllocateVirtualMemory / NtFreeVirtualMemory (SSN 0x0018 / 0x001E)
 *      - NtWriteFile to stdout (SSN 0x0008)
 *      - NtCreateFile("\Device\GlassboneHello") (SSN 0x0055)
 *      - NtDeviceIoControlFile -> talks directly to hello_drv.sys in Ring 0! (SSN 0x0007)
 *      - NtClose (SSN 0x000F)
 *      - NtTerminateProcess (SSN 0x002C)
 */
#include <stdint.h>
#include <stddef.h>

#include "../../kernel/nt_abi.h"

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

/* Exact x86_64 Windows 10/11 ntdll syscall stubs */
#define DEFINE_NT_SYSCALL(name, ssn_hex) \
	__asm__( \
		".text\n" \
		".globl " #name "\n" \
		#name ":\n" \
		"  movq %rcx, %r10\n" \
		"  movl $" #ssn_hex ", %eax\n" \
		"  syscall\n" \
		"  ret\n" \
	)

DEFINE_NT_SYSCALL(NtDeviceIoControlFile,    0x0007);
DEFINE_NT_SYSCALL(NtWriteFile,              0x0008);
DEFINE_NT_SYSCALL(NtClose,                  0x000F);
DEFINE_NT_SYSCALL(NtAllocateVirtualMemory,  0x0018);
DEFINE_NT_SYSCALL(NtFreeVirtualMemory,      0x001E);
DEFINE_NT_SYSCALL(NtTerminateProcess,       0x002C);
DEFINE_NT_SYSCALL(NtQueryPerformanceCounter,0x0031);
DEFINE_NT_SYSCALL(NtQuerySystemInformation, 0x0036);
DEFINE_NT_SYSCALL(NtCreateFile,             0x0055);

extern NTSTATUS NtWriteFile(HANDLE h, HANDLE ev, PVOID apc, PVOID ctx,
			    PIO_STATUS_BLOCK iosb, const void *buf, ULONG len,
			    int64_t *off, ULONG *key);
extern NTSTATUS NtCreateFile(HANDLE *h, ULONG access, struct nt_object_attributes *oa,
			     PIO_STATUS_BLOCK iosb, int64_t *alloc_sz, ULONG attr,
			     ULONG share, ULONG disp, ULONG opts, PVOID ea, ULONG ea_len);
extern NTSTATUS NtDeviceIoControlFile(HANDLE h, HANDLE ev, PVOID apc, PVOID ctx,
				      PIO_STATUS_BLOCK iosb, ULONG code,
				      PVOID in_buf, ULONG in_len,
				      PVOID out_buf, ULONG out_len);
extern NTSTATUS NtClose(HANDLE h);
extern NTSTATUS NtAllocateVirtualMemory(HANDLE proc, PVOID *base, ULONG_PTR zero_bits,
					SIZE_T *size, ULONG alloc_type, ULONG protect);
extern NTSTATUS NtFreeVirtualMemory(HANDLE proc, PVOID *base, SIZE_T *size, ULONG free_type);
extern NTSTATUS NtQueryPerformanceCounter(int64_t *counter, int64_t *freq);
extern NTSTATUS NtQuerySystemInformation(ULONG cls, PVOID buf, ULONG len, ULONG *ret_len);
extern NTSTATUS NtTerminateProcess(HANDLE proc, NTSTATUS code);

static inline uint64_t read_gs_u64(uint32_t offset)
{
	uint64_t val;

	__asm__ volatile ("movq %%gs:(%1), %0" : "=r"(val) : "r"((uint64_t)offset));
	return val;
}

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
	uint64_t teb = read_gs_u64(0x30);
	uint64_t peb = read_gs_u64(0x60);
	uint32_t os_major = *(volatile uint32_t *)(peb + 0x118);
	uint16_t os_build = *(volatile uint16_t *)(peb + 0x120);
	struct nt_system_basic_info sbi;
	ULONG ret_len = 0;
	int64_t qpc = 0, qpf = 0;
	PVOID vm_base = NULL;
	SIZE_T vm_size = 8192;
	NTSTATUS st;

	print_str("=== hello_nt.exe (Native x86_64 Windows PE64, Zero VM, Zero Wine) ===\n");
	print_str("  TEB gs:[0x30] = "); print_hex(teb);
	print_str("  PEB gs:[0x60] = "); print_hex(peb);
	print_str("  NT "); print_u64(os_major); print_str(".0 build "); print_u64(os_build); print_str("\n");

	st = NtQuerySystemInformation(0, &sbi, sizeof(sbi), &ret_len);
	print_str("  NtQuerySystemInformation -> status="); print_hex((uint32_t)st);
	print_str(" cpus="); print_u64((uint64_t)(uint8_t)sbi.NumberOfProcessors);
	print_str(" page_size="); print_u64(sbi.PageSize);
	print_str(" phys_pages="); print_u64(sbi.NumberOfPhysicalPages);
	print_str("\n");

	{
		uint64_t numa[3] = { 0 };
		uint64_t boot[4] = { 0 }, again[4] = { 0 };
		uint64_t profile[3] = { 0 };
		if (st || ret_len != sizeof(sbi) || !sbi.NumberOfProcessors ||
			NtQuerySystemInformation(0x37, numa, 3, &ret_len) != STATUS_INFO_LENGTH_MISMATCH ||
			ret_len != 4 || NtQuerySystemInformation(0x37, numa, 4, &ret_len) ||
			ret_len != 4 || NtQuerySystemInformation(0x37, numa, sizeof(numa), &ret_len) ||
			ret_len != sizeof(numa) || numa[1] != sbi.ActiveProcessorsAffinityMask ||
			NtQuerySystemInformation(0x3c, numa, sizeof(numa), &ret_len) || ret_len != 16 ||
			NtQuerySystemInformation(0x5a, boot, sizeof(boot), &ret_len) || ret_len != sizeof(boot) ||
			NtQuerySystemInformation(0x5a, again, sizeof(again), NULL) ||
			!(boot[0] | boot[1]) || boot[0] != again[0] || boot[1] != again[1] ||
			NtQuerySystemInformation(0x9d, NULL, 0, &ret_len) != STATUS_INFO_LENGTH_MISMATCH ||
			ret_len != sizeof(profile) || NtQuerySystemInformation(0x9d, profile, ret_len, NULL) ||
			NtQuerySystemInformation(0xffffffffU, numa, sizeof(numa), NULL) != STATUS_INVALID_INFO_CLASS) {
			print_str("  FAIL: system information contract\n");
			NtTerminateProcess((HANDLE)-1, 1);
			return 1;
		}
		print_str("  PASS: system information sizes, topology, boot identity, unknown class\n");
	}

	st = NtQueryPerformanceCounter(&qpc, &qpf);
	print_str("  NtQueryPerformanceCounter -> ticks="); print_u64((uint64_t)qpc);
	print_str(" freq="); print_u64((uint64_t)qpf); print_str(" Hz\n");

	st = NtAllocateVirtualMemory((HANDLE)-1, &vm_base, 0, &vm_size, 0x3000, 0x04);
	print_str("  NtAllocateVirtualMemory -> status="); print_hex((uint32_t)st);
	print_str(" base="); print_hex((uint64_t)(uintptr_t)vm_base);
	print_str(" size="); print_u64(vm_size); print_str("\n");
	if (NT_SUCCESS(st) && vm_base) {
		*(volatile uint64_t *)vm_base = 0x1122334455667788ULL;
		NtFreeVirtualMemory((HANDLE)-1, &vm_base, &vm_size, 0x8000);
	}

	/* Now open our Ring-0 Windows .sys driver (\Device\GlassboneHello) via raw NT syscalls! */
	{
		static const WCHAR dev_w[] = L"\\Device\\GlassboneHello";
		UNICODE_STRING udev = { sizeof(dev_w) - 2, sizeof(dev_w), (WCHAR *)dev_w };
		struct nt_object_attributes oa = {0};
		IO_STATUS_BLOCK iosb = {0};
		HANDLE hdev = NULL;
		const char msg[] = "direct NT syscall from hello_nt.exe!";
		char reply[256] = {0};

		oa.Length = sizeof(oa);
		oa.ObjectName = &udev;

		st = NtCreateFile(&hdev, 0xC0000000U, &oa, &iosb, NULL, 0, 0, 1, 0, NULL, 0);
		print_str("  NtCreateFile(\\Device\\GlassboneHello) -> status=");
		print_hex((uint32_t)st);
		print_str(" handle="); print_hex((uint64_t)(uintptr_t)hdev); print_str("\n");

		if (NT_SUCCESS(st)) {
			st = NtDeviceIoControlFile(hdev, NULL, NULL, NULL, &iosb,
						   0x00222000U,
						   (PVOID)msg, sizeof(msg),
						   reply, sizeof(reply) - 1);
			print_str("  NtDeviceIoControlFile -> status="); print_hex((uint32_t)st);
			print_str(" reply=\""); print_str(reply); print_str("\"\n");
			NtClose(hdev);
		}
	}

	NtTerminateProcess((HANDLE)-1, 0);
	return 0;
}
