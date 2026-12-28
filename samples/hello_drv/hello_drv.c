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
 *   - Opt-in System process mappings of a driver-owned pagefile section
 *   - Opt-in checks of the registered caller's image through driver queries
 */
#include <stdint.h>
#include <stddef.h>

#include "../../kernel/nt_abi.h"

#define DECLSPEC_IMPORT __declspec(dllimport)

DECLSPEC_IMPORT ULONG NTAPI DbgPrint(const char *fmt, ...);
DECLSPEC_IMPORT PVOID NTAPI ExAllocatePool2(POOL_FLAGS flags, SIZE_T num_bytes, ULONG tag);
DECLSPEC_IMPORT void  NTAPI ExFreePoolWithTag(PVOID ptr, ULONG tag);
DECLSPEC_IMPORT void  NTAPI RtlInitUnicodeString(PUNICODE_STRING dst, const WCHAR *src);
DECLSPEC_IMPORT void  NTAPI RtlFreeUnicodeString(PUNICODE_STRING str);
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
DECLSPEC_IMPORT NTSTATUS NTAPI IoRegisterDeviceInterface(PDEVICE_OBJECT device,
	const GUID *class_guid, PUNICODE_STRING reference, PUNICODE_STRING link);
DECLSPEC_IMPORT NTSTATUS NTAPI IoSetDeviceInterfaceState(PUNICODE_STRING link, BOOLEAN enable);
DECLSPEC_IMPORT void  NTAPI IoCompleteRequest(PIRP irp, CCHAR priority_boost);
DECLSPEC_IMPORT NTSTATUS NTAPI ZwAllocateVirtualMemory(HANDLE process, PVOID *base,
	ULONG_PTR zero_bits, PSIZE_T size, ULONG type, ULONG protect);
DECLSPEC_IMPORT NTSTATUS NTAPI ZwQuerySystemInformation(ULONG info_class, PVOID info,
	ULONG size, PULONG returned);
DECLSPEC_IMPORT NTSTATUS NTAPI ZwQueryVirtualMemory(HANDLE process, PVOID base,
	ULONG info_class, PVOID info, SIZE_T size, PSIZE_T returned);
DECLSPEC_IMPORT NTSTATUS NTAPI ZwQueryInformationProcess(HANDLE process, ULONG info_class,
	PVOID info, ULONG size, PULONG returned);
DECLSPEC_IMPORT NTSTATUS NTAPI ZwWriteVirtualMemory(HANDLE process, PVOID base,
	PVOID buffer, SIZE_T size, PSIZE_T written);
DECLSPEC_IMPORT NTSTATUS NTAPI ZwReadVirtualMemory(HANDLE process, PVOID base,
	PVOID buffer, SIZE_T size, PSIZE_T read);
DECLSPEC_IMPORT NTSTATUS NTAPI ZwFreeVirtualMemory(HANDLE process, PVOID *base,
	PSIZE_T size, ULONG type);
DECLSPEC_IMPORT PEPROCESS PsInitialSystemProcess;
DECLSPEC_IMPORT POBJECT_TYPE PsProcessType;
DECLSPEC_IMPORT PEPROCESS NTAPI PsGetCurrentProcess(void);
DECLSPEC_IMPORT PVOID NTAPI PsGetProcessSectionBaseAddress(PEPROCESS process);
DECLSPEC_IMPORT NTSTATUS NTAPI ObOpenObjectByPointer(PVOID object, ULONG attributes,
	PVOID access_state, ACCESS_MASK access, POBJECT_TYPE type, KPROCESSOR_MODE mode,
	PHANDLE out_handle);
DECLSPEC_IMPORT LONG_PTR NTAPI ObfDereferenceObject(PVOID object);
DECLSPEC_IMPORT NTSTATUS NTAPI ZwClose(HANDLE handle);
DECLSPEC_IMPORT NTSTATUS NTAPI MmCreateSection(PVOID *section, ACCESS_MASK access,
	POBJECT_ATTRIBUTES attributes, PLARGE_INTEGER max_size, ULONG protect,
	ULONG allocation, HANDLE file_handle, PVOID file_object);
DECLSPEC_IMPORT NTSTATUS NTAPI MmMapViewOfSection(PVOID section, PEPROCESS process,
	PVOID *base, ULONG_PTR zero_bits, SIZE_T commit_size, PLARGE_INTEGER offset,
	PSIZE_T size, ULONG inherit, ULONG allocation, ULONG protect);
DECLSPEC_IMPORT NTSTATUS NTAPI MmUnmapViewOfSection(PEPROCESS process, PVOID base);
DECLSPEC_IMPORT NTSTATUS NTAPI MmMapViewInSystemSpace(PVOID section, PVOID *base,
	PSIZE_T size);
DECLSPEC_IMPORT NTSTATUS NTAPI MmUnmapViewInSystemSpace(PVOID base);

#define FILE_DEVICE_UNKNOWN     0x00000022U
#define IOCTL_GLASSBONE_ECHO    0x00222000U
#define IOCTL_GLASSBONE_STATS   0x00222004U
#define IOCTL_GLASSBONE_VM_SELFTEST 0x00222008U
#define IOCTL_GLASSBONE_SYSTEM_VM_SELFTEST 0x0022200CU
#define IOCTL_GLASSBONE_IMAGE_VM_SELFTEST 0x00222010U
#define IOCTL_GLASSBONE_INTERFACE_STATE 0x00222014U
#define IOCTL_GLASSBONE_SYSINFO 0x00222018U
#define IOCTL_GLASSBONE_EVENTS  0x0022201CU
#define MEM_RELEASE             0x00008000U
#define SEC_RESERVE             0x04000000U
#define SECTION_MAP_WRITE       0x0002U
#define SECTION_MAP_READ        0x0004U
#define VIEW_UNMAP              2U
#define OBJ_KERNEL_HANDLE       0x0200U
#define PROCESS_VM_OPERATION    0x0008U
#define PROCESS_QUERY_INFORMATION 0x0400U
#define STATUS_NOT_MAPPED_VIEW  ((NTSTATUS)0xC0000019L)
#define STATUS_SECTION_PROTECTION ((NTSTATUS)0xC000004EL)
#define STATUS_MEMORY_NOT_ALLOCATED ((NTSTATUS)0xC00000A0L)
#define HELLO_INVALID_ADDRESS   ((NTSTATUS)0xC0000141L)
#define HELLO_POOL_TAG          0x4F4C4C48U /* 'HLLO' */

struct hello_dev_ext {
	KSPIN_LOCK lock;
	uint64_t   ioctl_count;
	char      *scratch_buf;
	size_t     scratch_size;
	UNICODE_STRING test_interface;
	BOOLEAN changing_interface;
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

struct hello_vm_region {
	PVOID base;
	ULONG protect, type;
	SIZE_T size, commit, partition, node;
};

struct hello_vm_image {
	PVOID base;
	SIZE_T size;
	ULONG flags, padding;
};

struct hello_vm_extension {
	ULONG type, flags;
	SIZE_T relative_base, size;
};

_Static_assert(sizeof(struct hello_vm_region) == 48, "x64 region");
_Static_assert(sizeof(struct hello_vm_image) == 24, "x64 image");
_Static_assert(sizeof(struct hello_vm_extension) == 24, "x64 extension");

static int hello_vm_regions(HANDLE process, PVOID base, SIZE_T size, ULONG initial,
			    ULONG legacy, ULONG extended)
{
	struct hello_vm_region r;
	SIZE_T bytes, minimum, expected_charge = 0;
	NTSTATUS st;
	ULONG cls;

	for (cls = 3; cls <= 7; cls += 4) {
		minimum = cls == 3 ? 24 : 32;
		bytes = 0xabcd;
		r.base = NULL;
		st = ZwQueryVirtualMemory(process, (char *)base + 17, cls, &r, minimum - 1, &bytes);
		if (st != STATUS_INFO_LENGTH_MISMATCH || bytes != 0xabcd || r.base)
			return 0;
		r.commit = r.partition = r.node = ~(SIZE_T)0;
		st = ZwQueryVirtualMemory(process, (char *)base + 17, cls, &r, minimum, &bytes);
		if (!NT_SUCCESS(st) || bytes != minimum || r.base != base || r.size != size ||
		    r.protect != initial || r.type != (cls == 3 ? legacy : extended) ||
		    (cls == 3 && r.commit != ~(SIZE_T)0) || r.partition != ~(SIZE_T)0 ||
		    r.node != ~(SIZE_T)0)
			return 0;
		st = ZwQueryVirtualMemory(process, base, cls, &r, sizeof(r), &bytes);
		if (!NT_SUCCESS(st) || bytes != sizeof(r) || r.commit > size || (r.commit & 4095) ||
		    r.partition || r.node || (legacy == MEM_PRIVATE && r.commit != size) ||
		    (cls == 7 && r.commit != expected_charge))
			return 0;
		expected_charge = r.commit;
	}
	return 1;
}

/* The released address was allocated and freed by this request. An
 * existing non-image produces an empty class 6 result. A free page has
 * no allocation for any of the other information classes.
 */
static int hello_vm_free_queries(HANDLE self, PVOID base)
{
	static const ULONG classes[] = { 2, 3, 6, 7, 14 };
	SIZE_T bytes = 0xabcd;
	ULONG i;

	for (i = 0; i < sizeof(classes) / sizeof(classes[0]); i++) {
		uint64_t result[6] = { 0, 0, 0x1234 };
		NTSTATUS st = ZwQueryVirtualMemory(self, base, classes[i], result, sizeof(result), &bytes);

		if (st != HELLO_INVALID_ADDRESS || bytes != 0xabcd || result[2] != 0x1234)
			return 0;
	}
	return 1;
}

/* No caller-supplied handles, sizes, addresses or data. Keep the original
 * allocation for cleanup even when a later in/out argument is changed.
 */
static NTSTATUS hello_vm_selftest(void)
{
	HANDLE self = (HANDLE)(LONG_PTR)-1;
	MEMORY_BASIC_INFORMATION info;
	struct hello_vm_image image = { NULL, 1, 2, 3 };
	struct hello_vm_extension ext = { 0 };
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
	    info.RegionSize != size || info.AllocationBase != base || info.Type != MEM_PRIVATE ||
	    info.State != MEM_COMMIT || info.Protect != NT_PAGE_READWRITE)
		goto release_failed;
	stage = "private regions";
	if (!hello_vm_regions(self, base, size, NT_PAGE_READWRITE, MEM_PRIVATE, 1))
		goto release_failed;
	stage = "private image";
	st = ZwQueryVirtualMemory(self, base, 6, &image, sizeof(image), &count);
	if (!NT_SUCCESS(st) || count != sizeof(image) || image.base || image.size || image.flags || image.padding)
		goto release_failed;
	stage = "private extension";
	st = ZwQueryVirtualMemory(self, base, 14, &ext, sizeof(ext), NULL);
	if (st != HELLO_INVALID_ADDRESS)
		goto release_failed;
	stage = "private filename";
	st = ZwQueryVirtualMemory(self, base, 2, &info, sizeof(info), NULL);
	if (st != HELLO_INVALID_ADDRESS)
		goto release_failed;
	stage = "invalid output";
	st = ZwQueryVirtualMemory(self, base, 0, (PVOID)(uintptr_t)1, sizeof(info), NULL);
	if (st != STATUS_ACCESS_VIOLATION)
		goto release_failed;
	stage = "invalid extension input";
	st = ZwQueryVirtualMemory(self, base, 14, (PVOID)(uintptr_t)1, sizeof(ext), NULL);
	if (st != STATUS_ACCESS_VIOLATION)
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
	stage = "free region query";
	if (!hello_vm_free_queries(self, base))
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

/* Each successful request straddles the boundary of the two owned pages.
 * An overrun starts inside the last page and is never dereferenced.
 */
static NTSTATUS hello_system_commit(HANDLE process, PVOID view, SIZE_T offset,
				    ULONG protect, NTSTATUS expected)
{
	PVOID address = (UCHAR *)view + offset;
	SIZE_T size = 2;
	NTSTATUS st = ZwAllocateVirtualMemory(process, &address, 0, &size,
					      MEM_COMMIT, protect);

	if (st != expected) {
		DbgPrint("hello_drv.sys: System commit expected=0x%x actual=0x%x\n",
			 (ULONG)expected, (ULONG)st);
		return NT_SUCCESS(st) ? STATUS_UNSUCCESSFUL : st;
	}
	if (st == STATUS_SUCCESS && (address != view || size != 8192))
		return STATUS_UNSUCCESSFUL;
	return STATUS_SUCCESS;
}

static int hello_two_kernel_pages(PVOID base, SIZE_T size)
{
	return ((uintptr_t)base >> 63) && !((uintptr_t)base & 4095) && size == 8192;
}

static void hello_check_release(NTSTATUS *result, const char *what, NTSTATUS st)
{
	if (!NT_SUCCESS(st)) {
		DbgPrint("hello_drv.sys: System VM cleanup %s failed 0x%x\n", what, (ULONG)st);
		if (NT_SUCCESS(*result))
			*result = st;
	}
}

static NTSTATUS hello_system_vm_selftest(void)
{
	PEPROCESS system = PsInitialSystemProcess, caller = PsGetCurrentProcess();
	HANDLE operation = NULL, query = NULL;
	PVOID section = NULL, rw = NULL, ro = NULL, space = NULL, stale, page = NULL;
	volatile UCHAR *writer;
	const volatile UCHAR *reader, *alias;
	LARGE_INTEGER limit;
	SIZE_T size;
	const char *stage = "process identity";
	NTSTATUS st = STATUS_UNSUCCESSFUL;

	if (!system || !PsProcessType || !caller || caller == system)
		goto failed;
	stage = "open System";
	st = ObOpenObjectByPointer(system, OBJ_KERNEL_HANDLE, NULL, PROCESS_VM_OPERATION,
				   PsProcessType, KernelMode, &operation);
	if (!NT_SUCCESS(st) || !operation)
		goto failed;
	stage = "open query only";
	st = ObOpenObjectByPointer(system, OBJ_KERNEL_HANDLE, NULL, PROCESS_QUERY_INFORMATION,
				   PsProcessType, KernelMode, &query);
	if (!NT_SUCCESS(st) || !query)
		goto failed;
	stage = "create pagefile section";
	limit.QuadPart = 8192;
	st = MmCreateSection(&section, SECTION_MAP_READ | SECTION_MAP_WRITE, NULL, &limit,
			     NT_PAGE_READWRITE, SEC_RESERVE, NULL, NULL);
	if (!NT_SUCCESS(st) || !section)
		goto failed;

	stage = "map beyond section";
	size = 8193;
	st = MmMapViewOfSection(section, system, &rw, 0, 0, NULL, &size,
				VIEW_UNMAP, 0, NT_PAGE_READWRITE);
	if (st != STATUS_INVALID_VIEW_SIZE || rw)
		goto failed;
	stage = "map writable";
	size = 8192;
	st = MmMapViewOfSection(section, system, &rw, 0, 0, NULL, &size,
				VIEW_UNMAP, 0, NT_PAGE_READWRITE);
	if (!NT_SUCCESS(st) || !hello_two_kernel_pages(rw, size))
		goto failed;
	stage = "map read only";
	size = 8192;
	st = MmMapViewOfSection(section, system, &ro, 0, 0, NULL, &size,
				VIEW_UNMAP, 0, NT_PAGE_READONLY);
	if (!NT_SUCCESS(st) || !hello_two_kernel_pages(ro, size) || ro == rw)
		goto failed;
	stage = "map system space";
	size = 8192;
	st = MmMapViewInSystemSpace(section, &space, &size);
	if (!NT_SUCCESS(st) || !hello_two_kernel_pages(space, size) || space == rw || space == ro)
		goto failed;

	stage = "query only commit";
	st = hello_system_commit(query, rw, 4095, NT_PAGE_READWRITE, STATUS_ACCESS_DENIED);
	if (!NT_SUCCESS(st))
		goto failed;
	stage = "commit beyond view";
	st = hello_system_commit(operation, rw, 8191, NT_PAGE_READWRITE, STATUS_MEMORY_NOT_ALLOCATED);
	if (!NT_SUCCESS(st))
		goto failed;
	stage = "commit system space as process";
	st = hello_system_commit(operation, space, 4095, NT_PAGE_READWRITE, STATUS_MEMORY_NOT_ALLOCATED);
	if (!NT_SUCCESS(st))
		goto failed;
	stage = "upgrade read only";
	st = hello_system_commit(operation, ro, 4095, NT_PAGE_READWRITE, STATUS_SECTION_PROTECTION);
	if (!NT_SUCCESS(st))
		goto failed;
	stage = "commit writable";
	st = hello_system_commit(operation, rw, 4095, NT_PAGE_READWRITE, STATUS_SUCCESS);
	if (!NT_SUCCESS(st))
		goto failed;
	stage = "commit read only";
	st = hello_system_commit(operation, ro, 4095, NT_PAGE_READONLY, STATUS_SUCCESS);
	if (!NT_SUCCESS(st))
		goto failed;

	/* Only access successfully mapped and committed driver-owned pages. */
	writer = rw;
	reader = ro;
	alias = space;
	writer[4095] = 0x5a;
	writer[4096] = 0xa5;
	stage = "recommit preserves shared bytes";
	st = hello_system_commit(operation, rw, 4095, NT_PAGE_READWRITE, STATUS_SUCCESS);
	if (!NT_SUCCESS(st) || reader[4095] != 0x5a || reader[4096] != 0xa5 ||
	    alias[4095] != 0x5a || alias[4096] != 0xa5)
		goto failed;

	/* Kernel and session mappings must agree about the allocation base.
	 * Check both a nonempty slice and an implicit tail. In both cases
	 * the caller adds the displacement to the containing view once. */
	for (ULONG i = 0; i < 2; ++i) {
		UCHAR value = 0;
		SIZE_T copied = 0;

		stage = "map second page into calling process";
		size = i ? 0 : 4096;
		limit.QuadPart = 4096;
		st = MmMapViewOfSection(section, caller, &page, 0, 0, &limit, &size,
					VIEW_UNMAP, 0, NT_PAGE_READONLY);
		if (!NT_SUCCESS(st) || !page || ((uintptr_t)page >> 63) ||
		    ((uintptr_t)page & 65535) || size != 8192 || limit.QuadPart)
			goto failed;
		stage = "confirm second-page identity";
		st = ZwReadVirtualMemory((HANDLE)(LONG_PTR)-1, (UCHAR *)page + 4096, &value, 1, &copied);
		if (!NT_SUCCESS(st) || copied != 1 || value != 0xa5)
			goto failed;
		stage = "unmap second page";
		st = MmUnmapViewOfSection(caller, page);
		if (!NT_SUCCESS(st))
			goto failed;
		page = NULL;
	}
	stage = "reject overflowing offset without changing outputs";
	size = (SIZE_T)-1;
	limit.QuadPart = 4096;
	st = MmMapViewOfSection(section, caller, &page, 0, 0, &limit, &size,
				VIEW_UNMAP, 0, NT_PAGE_READONLY);
	if (st != STATUS_INVALID_VIEW_SIZE || page || limit.QuadPart != 4096 || size != (SIZE_T)-1)
		goto failed;

	/* No more loads or stores after any unmap, even on unexpected success. */
	stage = "unmap in caller";
	st = MmUnmapViewOfSection(caller, rw);
	if (NT_SUCCESS(st))
		rw = NULL;
	if (st != STATUS_NOT_MAPPED_VIEW)
		goto failed;
	stage = "unmap process view as system space";
	st = MmUnmapViewInSystemSpace(rw);
	if (NT_SUCCESS(st))
		rw = NULL;
	if (st != STATUS_NOT_MAPPED_VIEW)
		goto failed;
	stage = "unmap system space as process view";
	st = MmUnmapViewOfSection(system, space);
	if (NT_SUCCESS(st))
		space = NULL;
	if (st != STATUS_NOT_MAPPED_VIEW)
		goto failed;
	stage = "unmap interior";
	stale = ro;
	st = MmUnmapViewOfSection(system, (UCHAR *)ro + 1);
	if (!NT_SUCCESS(st))
		goto failed;
	ro = NULL;
	stage = "stale unmap";
	st = MmUnmapViewOfSection(system, stale);
	if (st != STATUS_NOT_MAPPED_VIEW)
		goto failed;
	st = STATUS_SUCCESS;
	goto cleanup;

failed:
	DbgPrint("hello_drv.sys: System VM check failed at %s (status=0x%x)\n", stage, (ULONG)st);
	if (NT_SUCCESS(st))
		st = STATUS_UNSUCCESSFUL;
cleanup:
	if (page)
		hello_check_release(&st, "second page", MmUnmapViewOfSection(caller, page));
	if (space)
		hello_check_release(&st, "system space", MmUnmapViewInSystemSpace(space));
	if (ro)
		hello_check_release(&st, "read only", MmUnmapViewOfSection(system, ro));
	if (rw)
		hello_check_release(&st, "writable", MmUnmapViewOfSection(system, rw));
	if (section)
		ObfDereferenceObject(section);
	if (query)
		hello_check_release(&st, "query handle", ZwClose(query));
	if (operation)
		hello_check_release(&st, "operation handle", ZwClose(operation));
	return st;
}

/* Verify the same birth identity through an APC pseudo handle and an opened
 * object. System has no Linux user task and must still answer class 0.
 */
static NTSTATUS hello_process_identity(PEPROCESS proc, PVOID image_base)
{
	struct {
		uint64_t size;
		PROCESS_BASIC_INFORMATION basic;
		ULONG flags, padding;
	} ext = { 0 };
	PROCESS_BASIC_INFORMATION self = { 0 }, system = { 0 };
	MEMORY_BASIC_INFORMATION mbi = { 0 };
	SIZE_T vm_bytes = 0;
	HANDLE pseudo = (HANDLE)(LONG_PTR)-1;
	HANDLE opened = NULL, initial = NULL, operation = NULL;
	ULONG bytes = 0;
	const char *stage = "process type";
	NTSTATUS st = STATUS_INVALID_PARAMETER;

	if (!proc || !PsProcessType || !PsInitialSystemProcess || proc == PsInitialSystemProcess)
		goto fail;
	stage = "short basic";
	st = ZwQueryInformationProcess(pseudo, 0, &self, sizeof(self) - 1, &bytes);
	if (st != STATUS_INFO_LENGTH_MISMATCH || bytes != sizeof(self))
		goto fail;
	stage = "current basic";
	st = ZwQueryInformationProcess(pseudo, 0, &self, sizeof(self), &bytes);
	if (!NT_SUCCESS(st) || bytes != sizeof(self) || self.ExitStatus != STATUS_PENDING ||
	    self.UniqueProcessId <= 4 || (self.UniqueProcessId & 3) ||
	    self.UniqueProcessId == self.InheritedFromUniqueProcessId ||
	    (self.InheritedFromUniqueProcessId & 3) || !self.PebBaseAddress || !self.AffinityMask)
		goto fail;
	stage = "open current";
	st = ObOpenObjectByPointer(proc, OBJ_KERNEL_HANDLE, NULL, PROCESS_QUERY_INFORMATION,
				   PsProcessType, KernelMode, &opened);
	if (!NT_SUCCESS(st) || !opened)
		goto fail;
	stage = "opened memory query";
	st = ZwQueryVirtualMemory(opened, image_base, 0, &mbi, sizeof(mbi), &vm_bytes);
	if (!NT_SUCCESS(st) || vm_bytes != sizeof(mbi) ||
	    mbi.AllocationBase != image_base || mbi.Type != MEM_IMAGE)
		goto fail;
	stage = "opened extended basic";
	ext.size = sizeof(ext);
	st = ZwQueryInformationProcess(opened, 0, &ext, sizeof(ext), &bytes);
	if (!NT_SUCCESS(st) || bytes != sizeof(ext) || ext.size != sizeof(ext) ||
	    ext.basic.UniqueProcessId != self.UniqueProcessId ||
	    ext.basic.InheritedFromUniqueProcessId != self.InheritedFromUniqueProcessId ||
	    ext.basic.PebBaseAddress != self.PebBaseAddress ||
	    ext.basic.ExitStatus != self.ExitStatus || (ext.flags & 4))
		goto fail;
	stage = "open System for query";
	st = ObOpenObjectByPointer(PsInitialSystemProcess, OBJ_KERNEL_HANDLE, NULL,
				   PROCESS_QUERY_INFORMATION, PsProcessType, KernelMode, &initial);
	if (!NT_SUCCESS(st) || !initial)
		goto fail;
	stage = "System basic";
	st = ZwQueryInformationProcess(initial, 0, &system, sizeof(system), &bytes);
	if (!NT_SUCCESS(st) || bytes != sizeof(system) || system.UniqueProcessId != 4 ||
	    system.InheritedFromUniqueProcessId || system.PebBaseAddress ||
	    system.ExitStatus != STATUS_PENDING)
		goto fail;
	stage = "open current without query rights";
	st = ObOpenObjectByPointer(proc, OBJ_KERNEL_HANDLE, NULL, PROCESS_VM_OPERATION,
				   PsProcessType, KernelMode, &operation);
	if (!NT_SUCCESS(st) || !operation)
		goto fail;
	stage = "query rights";
	st = ZwQueryInformationProcess(operation, 0, &self, sizeof(self), &bytes);
	if (st != STATUS_ACCESS_DENIED)
		goto fail;
	stage = "memory query rights";
	vm_bytes = 0xabcd;
	st = ZwQueryVirtualMemory(operation, image_base, 0, &mbi, sizeof(mbi), &vm_bytes);
	if (st != STATUS_ACCESS_DENIED || vm_bytes != 0xabcd)
		goto fail;
	st = STATUS_SUCCESS;
	goto out;
fail:
	DbgPrint("hello_drv.sys: process identity failed at %s (status=0x%x)\n", stage, (ULONG)st);
	st = STATUS_UNSUCCESSFUL;
out:
	if (operation && !NT_SUCCESS(ZwClose(operation)))
		st = STATUS_UNSUCCESSFUL;
	if (initial && !NT_SUCCESS(ZwClose(initial)))
		st = STATUS_UNSUCCESSFUL;
	if (opened && !NT_SUCCESS(ZwClose(opened)))
		st = STATUS_UNSUCCESSFUL;
	return st;
}

/* Ask the driver imports about their own caller. No addresses from an IOCTL
 * and no direct access to the caller's memory, including its PE headers.
 */
static NTSTATUS hello_image_vm_selftest(void)
{
	HANDLE self = (HANDLE)(LONG_PTR)-1;
	PEPROCESS proc = PsGetCurrentProcess();
	uintptr_t base = proc ? (uintptr_t)PsGetProcessSectionBaseAddress(proc) : 0;
	struct hello_vm_image image = { 0 };
	struct hello_vm_extension ext = { 0, 0, 1, 2 };
	struct {
		UNICODE_STRING name;
		WCHAR text[512];
	} path = { 0 };
	MEMORY_BASIC_INFORMATION mbi = { 0 };
	uint64_t section[8] = { 0 };
	uintptr_t entry, page, end;
	SIZE_T bytes = 0, required = 0;
	ULONG returned = 0;
	const char *stage = "identity";
	NTSTATUS st = STATUS_INVALID_PARAMETER;

	if (base < 0x10000 || (base & 4095) || base >= (1ULL << 47))
		goto fail;
	st = hello_process_identity(proc, (PVOID)base);
	if (!NT_SUCCESS(st))
		return st;
	stage = "short image";
	bytes = 0xabcd;
	st = ZwQueryVirtualMemory(self, (PVOID)base, 6, &image, sizeof(image) - 1, &bytes);
	if (st != STATUS_INFO_LENGTH_MISMATCH || bytes != 0xabcd || image.base)
		goto fail;
	stage = "image";
	st = ZwQueryVirtualMemory(self, (PVOID)base, 6, &image, sizeof(image), &bytes);
	if (!NT_SUCCESS(st) || bytes != sizeof(image) || (uintptr_t)image.base != base ||
	    image.size < 4096 || image.size > (1ULL << 47) - base || (image.size & 4095))
		goto fail;
	end = base + image.size;
	stage = "entry";
	st = ZwQueryInformationProcess(self, 37, section, sizeof(section), &returned);
	entry = section[0];
	if (!NT_SUCCESS(st) || returned != sizeof(section) || entry < base || entry >= end)
		goto fail;
	page = entry & ~(uintptr_t)4095;
	stage = "entry mapping";
	st = ZwQueryVirtualMemory(self, (PVOID)entry, 0, &mbi, sizeof(mbi), &bytes);
	if (!NT_SUCCESS(st) || bytes != sizeof(mbi) || (uintptr_t)mbi.BaseAddress != page ||
	    (uintptr_t)mbi.AllocationBase != base || mbi.State != MEM_COMMIT || mbi.Type != MEM_IMAGE ||
	    !mbi.RegionSize || mbi.RegionSize > end - page)
		goto fail;
	stage = "image regions";
	if (!hello_vm_regions(self, image.base, image.size, mbi.AllocationProtect, MEM_IMAGE, 4))
		goto fail;
	stage = "short extension";
	bytes = 0xabcd;
	st = ZwQueryVirtualMemory(self, (PVOID)entry, 14, &ext, sizeof(ext) - 1, &bytes);
	if (st != STATUS_INFO_LENGTH_MISMATCH || bytes != 0xabcd || ext.relative_base != 1 || ext.size != 2)
		goto fail;
	stage = "empty image extension";
	st = ZwQueryVirtualMemory(self, (PVOID)entry, 14, &ext, sizeof(ext), &bytes);
	if (!NT_SUCCESS(st) || bytes != sizeof(ext) || ext.type || ext.flags || ext.relative_base || ext.size)
		goto fail;
	stage = "unknown image extension";
	ext.type = 1;
	st = ZwQueryVirtualMemory(self, (PVOID)entry, 14, &ext, sizeof(ext), NULL);
	if (st != STATUS_NOT_SUPPORTED)
		goto fail;
	ext.type = 0;
	ext.flags = 1;
	st = ZwQueryVirtualMemory(self, (PVOID)entry, 14, &ext, sizeof(ext), NULL);
	if (st != STATUS_INVALID_PARAMETER)
		goto fail;
	stage = "short filename header";
	st = ZwQueryVirtualMemory(self, (PVOID)entry, 2, &path, sizeof(path.name) - 1, &bytes);
	if (st != STATUS_INFO_LENGTH_MISMATCH || bytes <= sizeof(path.name) || path.name.Buffer)
		goto fail;
	stage = "short filename";
	st = ZwQueryVirtualMemory(self, (PVOID)entry, 2, &path, sizeof(path.name), &required);
	if (st != STATUS_BUFFER_OVERFLOW || bytes != required || path.name.Buffer ||
	    required <= sizeof(path.name) + 2 || required > sizeof(path))
		goto fail;
	stage = "filename";
	st = ZwQueryVirtualMemory(self, (PVOID)entry, 2, &path, required, &bytes);
	if (!NT_SUCCESS(st) || bytes != required || path.name.Buffer != path.text ||
	    !path.name.Length || (path.name.Length & 1) ||
	    path.name.MaximumLength != path.name.Length + sizeof(WCHAR) ||
	    bytes != sizeof(path.name) + path.name.MaximumLength ||
	    path.text[0] != '\\' || path.text[path.name.Length / sizeof(WCHAR)] != 0)
		goto fail;
	stage = "outside image";
	st = ZwQueryVirtualMemory(self, (PVOID)end, 0, &mbi, sizeof(mbi), &bytes);
	if (!NT_SUCCESS(st) || bytes != sizeof(mbi))
		goto fail;
	bytes = 0xabcd;
	st = ZwQueryVirtualMemory(self, (PVOID)end, 6, &image, sizeof(image), &bytes);
	if (mbi.State == MEM_FREE) {
		if (st != HELLO_INVALID_ADDRESS || bytes != 0xabcd)
			goto fail;
	} else if (!NT_SUCCESS(st) || bytes != sizeof(image) ||
		   (mbi.Type == MEM_IMAGE ? image.base != mbi.AllocationBase || (uintptr_t)image.base == base :
		    image.base || image.size || image.flags || image.padding)) {
		goto fail;
	}
	return STATUS_SUCCESS;
fail:
	DbgPrint("hello_drv.sys: image VM check failed at %s (status=0x%x)\n", stage, (ULONG)st);
	return STATUS_UNSUCCESSFUL;
}

/* Opt-in test interface. Only this device and fixed class are selectable. */
static NTSTATUS hello_interface_state(PDEVICE_OBJECT device, ULONG enable)
{
	static const GUID test_class = {
		0x21d74987, 0x2d16, 0x49bb, {0x94, 0xec, 0x62, 0xe5, 0x03, 0x9c, 0x5b, 0x47}
	};
	struct hello_dev_ext *ext = device->DeviceExtension;
	KIRQL irql;
	NTSTATUS st = STATUS_SUCCESS;

	if (enable > 1)
		return STATUS_INVALID_PARAMETER;
	irql = KeAcquireSpinLockRaiseToDpc(&ext->lock);
	if (ext->changing_interface) {
		KeReleaseSpinLock(&ext->lock, irql);
		return (NTSTATUS)0x80000011; /* STATUS_DEVICE_BUSY */
	}
	ext->changing_interface = 1;
	KeReleaseSpinLock(&ext->lock, irql);
	if (!ext->test_interface.Buffer)
		st = IoRegisterDeviceInterface(device, &test_class, NULL, &ext->test_interface);
	if (NT_SUCCESS(st))
		st = IoSetDeviceInterfaceState(&ext->test_interface, (BOOLEAN)enable);
	irql = KeAcquireSpinLockRaiseToDpc(&ext->lock);
	ext->changing_interface = 0;
	KeReleaseSpinLock(&ext->lock, irql);
	return st;
}

/* The sample keeps no per-open resources. Check that the host delivered
 * the current stack location for this device and a consistent file object.
 */
static NTSTATUS NTAPI HelloFile(PDEVICE_OBJECT dev_obj, PIRP irp)
{
	PIO_STACK_LOCATION stack = gb_io_get_current_irp_stack_location(irp);
	NTSTATUS st = STATUS_INVALID_PARAMETER;

	irp->IoStatus.Information = 0;
	if (dev_obj && stack && stack->DeviceObject == dev_obj && stack->FileObject &&
	    (!irp->Tail.OriginalFileObject || irp->Tail.OriginalFileObject == stack->FileObject)) {
		switch (stack->MajorFunction) {
		case IRP_MJ_CREATE:
			irp->IoStatus.Information = 1; /* FILE_OPENED */
			st = STATUS_SUCCESS;
			break;
		case IRP_MJ_CLEANUP:
		case IRP_MJ_CLOSE:
			st = STATUS_SUCCESS;
			break;
		}
	}
	irp->IoStatus.Status = st;
	IoCompleteRequest(irp, IO_NO_INCREMENT);
	return st;
}

static NTSTATUS hello_system_information(void)
{
	static const struct {
		ULONG cls, length;
	} cases[] = { {0, 64}, {1, 12}, {2, 344}, {3, 48}, {8, 48}, {0xb6, 56} };
	union {
		uint64_t quad[44];
		uint32_t word[88];
		uint8_t bytes[352];
	} data;
	ULONG i, length;
	NTSTATUS st;

	for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		ULONG cls = cases[i].cls, len = cases[i].length;

		data.bytes[len] = 0x5a;
		length = 0;
		if (cls != 3 && cls != 2) {
			st = ZwQuerySystemInformation(cls, &data, len - 1, &length);
			if (st != STATUS_INFO_LENGTH_MISMATCH || length < len) {
				DbgPrint("hello_drv.sys: short system query class=%u status=%x length=%u\n", cls, st, length);
				return STATUS_UNSUCCESSFUL;
			}
		}
		st = ZwQuerySystemInformation(cls, &data, len, &length);
		if (!NT_SUCCESS(st) || length != len || data.bytes[len] != 0x5a) {
			DbgPrint("hello_drv.sys: system query class=%u status=%x length=%u intact=%u\n",
					 cls, st, length, data.bytes[len] == 0x5a);
			return STATUS_UNSUCCESSFUL;
		}
		if ((cls == 0 && (data.word[2] != 4096 || !data.word[3] || !data.bytes[56])) ||
			(cls == 1 && data.bytes[0] != 9) ||
			(cls == 2 && (data.word[13] < data.word[12] || data.word[14] < data.word[12])) ||
			(cls == 3 && (!data.quad[0] || data.quad[0] > data.quad[1])) ||
			(cls == 8 && data.quad[1] < data.quad[0]) ||
			(cls == 0xb6 && (!data.quad[0] || data.quad[0] < data.quad[1] ||
							 data.quad[3] > data.quad[5]))) {
			DbgPrint("hello_drv.sys: incoherent system query class=%u\n", cls);
			return STATUS_UNSUCCESSFUL;
		}
	}
	return STATUS_SUCCESS;
}

/* ---- Events: samples/etw_services switches this provider on and off and asks what the driver knows of it ---- */

struct hello_event { /* EVENT_DESCRIPTOR */
	USHORT id;
	UCHAR version, channel, level, opcode;
	USHORT task;
	uint64_t keyword;
};

NTSTATUS NTAPI EtwRegister(const void *guid, PVOID routine, PVOID context, uint64_t *handle);
NTSTATUS NTAPI EtwUnregister(uint64_t handle);
BOOLEAN NTAPI EtwEventEnabled(uint64_t handle, const struct hello_event *event);
BOOLEAN NTAPI EtwProviderEnabled(uint64_t handle, UCHAR level, uint64_t keyword);
NTSTATUS NTAPI EtwWrite(uint64_t handle, const struct hello_event *event, const void *activity, ULONG count, const void *data);

static const uint8_t hello_provider[16] = { 0x91, 0x92, 0x93, 0x94, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 };
static uint64_t hello_provider_handle;
static struct {
	uint32_t calls, control, level, context_is_right;
	uint64_t any, all;
	uint32_t wants_level_3, wants_level_5, wants_other_keyword, written, without_handle, too_many;
} hello_events;

static void NTAPI hello_events_switched(const void *session, ULONG control, UCHAR level, uint64_t any, uint64_t all, PVOID filter, PVOID context)
{
	(void)session;
	(void)filter;
	hello_events.calls++;
	hello_events.control = control;
	hello_events.level = level;
	hello_events.any = any;
	hello_events.all = all;
	hello_events.context_is_right = context == &hello_events;
}

static void hello_ask_about_events(void)
{
	static const struct hello_event event = { .id = 7, .level = 3, .keyword = 1 }, detail = { .id = 8, .level = 5, .keyword = 1 };
	uint32_t value = 0x12345678;
	struct { const void *address; ULONG bytes, reserved; } data = { &value, sizeof(value), 0 };

	hello_events.wants_level_3 = EtwEventEnabled(hello_provider_handle, &event);
	hello_events.wants_level_5 = EtwEventEnabled(hello_provider_handle, &detail);
	hello_events.wants_other_keyword = EtwProviderEnabled(hello_provider_handle, 3, 0x100);
	hello_events.written = (uint32_t)EtwWrite(hello_provider_handle, &event, NULL, 1, &data);
	hello_events.without_handle = (uint32_t)EtwWrite(0, &event, NULL, 1, &data);
	hello_events.too_many = (uint32_t)EtwWrite(hello_provider_handle, &event, NULL, 129, &data);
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

	if (code == IOCTL_GLASSBONE_INTERFACE_STATE) {
		NTSTATUS st = STATUS_INVALID_PARAMETER;
		ULONG enable;

		if (sys_buf && in_len == sizeof(enable) && !out_len) {
			RtlCopyMemory(&enable, sys_buf, sizeof(enable));
			st = hello_interface_state(dev_obj, enable);
		}
		irp->IoStatus.Status = st;
		irp->IoStatus.Information = 0;
		IoCompleteRequest(irp, IO_NO_INCREMENT);
		return st;
	}
	if (code == IOCTL_GLASSBONE_EVENTS) {
		NTSTATUS st = !sys_buf || out_len < sizeof(hello_events) ? STATUS_BUFFER_TOO_SMALL : STATUS_SUCCESS;

		if (NT_SUCCESS(st)) {
			hello_ask_about_events();
			RtlCopyMemory(sys_buf, &hello_events, sizeof(hello_events));
		}
		irp->IoStatus.Status = st;
		irp->IoStatus.Information = NT_SUCCESS(st) ? sizeof(hello_events) : 0;
		IoCompleteRequest(irp, IO_NO_INCREMENT);
		return st;
	}
	if (code == IOCTL_GLASSBONE_SYSINFO) {
		static const char pass[] = "PASS system information";
		NTSTATUS st = in_len ? STATUS_INVALID_PARAMETER :
				  (!sys_buf || out_len < sizeof(pass)) ? STATUS_BUFFER_TOO_SMALL :
				  hello_system_information();

		if (NT_SUCCESS(st))
			RtlCopyMemory(sys_buf, pass, sizeof(pass));
		irp->IoStatus.Status = st;
		irp->IoStatus.Information = NT_SUCCESS(st) ? sizeof(pass) : 0;
		IoCompleteRequest(irp, IO_NO_INCREMENT);
		return st;
	}
	if (code == IOCTL_GLASSBONE_VM_SELFTEST || code == IOCTL_GLASSBONE_SYSTEM_VM_SELFTEST ||
	    code == IOCTL_GLASSBONE_IMAGE_VM_SELFTEST) {
		static const char private_pass[] = "PASS private VM";
		static const char system_pass[] = "PASS System VM";
		static const char image_pass[] = "PASS image VM";
		int is_system = code == IOCTL_GLASSBONE_SYSTEM_VM_SELFTEST;
		int is_image = code == IOCTL_GLASSBONE_IMAGE_VM_SELFTEST;
		const char *pass = is_image ? image_pass : is_system ? system_pass : private_pass;
		size_t bytes = is_image ? sizeof(image_pass) : is_system ? sizeof(system_pass) : sizeof(private_pass);
		NTSTATUS st;

		if (in_len)
			st = STATUS_INVALID_PARAMETER;
		else if (!sys_buf || out_len < bytes)
			st = STATUS_BUFFER_TOO_SMALL;
		else if (is_image)
			st = hello_image_vm_selftest();
		else
			st = is_system ? hello_system_vm_selftest() : hello_vm_selftest();
		if (NT_SUCCESS(st))
			RtlCopyMemory(sys_buf, pass, bytes);
		irp->IoStatus.Status = st;
		irp->IoStatus.Information = NT_SUCCESS(st) ? bytes : 0;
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
	EtwUnregister(hello_provider_handle);
	if (dev_obj) {
		struct hello_dev_ext *ext = (struct hello_dev_ext *)dev_obj->DeviceExtension;

		if (ext && ext->test_interface.Buffer) {
			IoSetDeviceInterfaceState(&ext->test_interface, 0);
			RtlFreeUnicodeString(&ext->test_interface);
		}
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
	drv_obj->MajorFunction[IRP_MJ_CREATE] = HelloFile;
	drv_obj->MajorFunction[IRP_MJ_CLEANUP] = HelloFile;
	drv_obj->MajorFunction[IRP_MJ_CLOSE] = HelloFile;
	drv_obj->MajorFunction[IRP_MJ_DEVICE_CONTROL] = HelloDeviceControl;
	EtwRegister(hello_provider, (PVOID)hello_events_switched, &hello_events, &hello_provider_handle);
	drv_obj->DriverUnload = HelloUnload;

	DbgPrint("hello_drv.sys: initialized device %wZ (scratch=%p)\n",
		 &dev_name, ext->scratch_buf);
	return STATUS_SUCCESS;
}
