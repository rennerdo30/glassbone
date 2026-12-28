// SPDX-License-Identifier: GPL-2.0-only
/*
 * Memory for drivers: I/O memory, physical pages, copies between processes. Descriptor lists are in nt_mdl.c.
 */
#include "nt_exports_internal.h"

static ULONG_PTR gb_mm_user_probe_address   = 0x00007FFFFFFF0000ULL;

static atomic_t gb_trace_vmalloc_cnt = ATOMIC_INIT(0);

void gb_trace_vmalloc_event(const char *api, void *va, u64 sz, u32 tag, void *caller)
{
	PEPROCESS proc;
	u32 sid;
	void *img;
	char tc[5];
	int i;

	if (likely(!gb_trace_session) || !va || !is_vmalloc_addr(va))
		return;
	if (atomic_inc_return(&gb_trace_vmalloc_cnt) > 512)
		return;
	proc = gb_ps_current_process();
	sid = proc ? gb_ps_process_session_id(proc) : 0;
	img = caller ? gb_host_find_image_base_for_ptr(caller) : NULL;
	for (i = 0; i < 4; i++) {
		u8 b = (u8)((tag >> (i * 8)) & 0xFFU);

		tc[i] = (b >= 0x20 && b <= 0x7E) ? (char)b : '.';
	}
	tc[4] = '\0';
	pr_info("glassbone[session]: vmalloc %s sid=%u pid=%d tid=%d va=%px sz=%llu tag=0x%08x('%s') caller=%px(img=%px+0x%llx)\n",
		api, sid, task_tgid_vnr(current), task_pid_vnr(current),
		va, (unsigned long long)sz, tag, tc, caller, img,
		img ? (unsigned long long)((uintptr_t)caller - (uintptr_t)img) : 0ULL);
}

bool gb_is_kernel_va(unsigned long addr)
{
	return addr >= (unsigned long)TASK_SIZE_MAX;
}

NTSTATUS NTAPI nt_MmCopyVirtualMemory(PEPROCESS src_proc,
					     PVOID src_addr,
					     PEPROCESS dst_proc,
					     PVOID dst_addr,
					     SIZE_T buf_size,
					     KPROCESSOR_MODE prev_mode,
					     PSIZE_T return_size)
{
	/* NULL for the System process, which has no user address space */
	struct task_struct *src_task = gb_process_task_get(src_proc);
	struct task_struct *dst_task = gb_process_task_get(dst_proc);
	u8 *bounce;
	SIZE_T done = 0;
	SIZE_T chunk_cap = PAGE_SIZE;

	(void)prev_mode;

	if (return_size)
		*return_size = 0;
	bounce = (buf_size && src_addr && dst_addr) ? kmalloc(chunk_cap, GFP_KERNEL) : NULL;
	if (!bounce) {
		if (src_task)
			put_task_struct(src_task);
		if (dst_task)
			put_task_struct(dst_task);
		if (buf_size == 0)
			return STATUS_SUCCESS;
		if (!src_addr || !dst_addr)
			return STATUS_ACCESS_VIOLATION;
		return STATUS_INSUFFICIENT_RESOURCES;
	}

	while (done < buf_size) {
		SIZE_T chunk = min_t(SIZE_T, buf_size - done, chunk_cap);
		unsigned long s_va = (unsigned long)src_addr + done;
		unsigned long d_va = (unsigned long)dst_addr + done;
		int nread;
		int nwritten;

		if (gb_is_kernel_va(s_va)) {
			if (copy_from_kernel_nofault(bounce, (const void *)s_va, chunk) != 0)
				break;
			nread = (int)chunk;
		} else {
			if (!src_task)
				break;
			nread = access_process_vm(src_task, s_va, bounce, (int)chunk, 0);
			if (nread <= 0)
				break;
		}

		if (gb_is_kernel_va(d_va)) {
			memcpy((void *)d_va, bounce, (size_t)nread);
			nwritten = nread;
		} else {
			if (!dst_task)
				break;
			nwritten = access_process_vm(dst_task, d_va, bounce, nread, FOLL_WRITE);
			if (nwritten <= 0)
				break;
		}

		done += (SIZE_T)nwritten;
		if ((SIZE_T)nwritten < chunk)
			break;
	}

	kfree(bounce);

	if (return_size)
		*return_size = done;

	if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: MmCopyVirtualMemory(src=%d:%px dst=%d:%px len=%zu) -> done=%zu\n",
			src_task ? task_tgid_vnr(src_task) : 0, src_addr,
			dst_task ? task_tgid_vnr(dst_task) : 0, dst_addr,
			(size_t)buf_size, (size_t)done);
	if (src_task)
		put_task_struct(src_task);
	if (dst_task)
		put_task_struct(dst_task);

	if (done == buf_size)
		return STATUS_SUCCESS;
	if (done > 0)
		return STATUS_PARTIAL_COPY;
	return STATUS_ACCESS_VIOLATION;
}

static NTSTATUS NTAPI nt_MmCopyMemory(PVOID target_addr,
				      MM_COPY_ADDRESS source_addr,
				      SIZE_T num_bytes,
				      ULONG flags,
				      PSIZE_T bytes_transferred)
{
	if (bytes_transferred)
		*bytes_transferred = 0;
	if (!target_addr || num_bytes == 0)
		return STATUS_INVALID_PARAMETER;

	if (flags & MM_COPY_MEMORY_VIRTUAL) {
		SIZE_T done = 0;

		if (copy_from_kernel_nofault(target_addr, source_addr.VirtualAddress, num_bytes) == 0) {
			done = num_bytes;
		} else {
			u8 *dst = (u8 *)target_addr;
			const u8 *src = (const u8 *)source_addr.VirtualAddress;

			while (done < num_bytes &&
			       copy_from_kernel_nofault(&dst[done], &src[done], 1) == 0)
				done++;
		}
		if (bytes_transferred)
			*bytes_transferred = done;
		return (done == num_bytes) ? STATUS_SUCCESS :
		       (done > 0 ? STATUS_PARTIAL_COPY : STATUS_ACCESS_VIOLATION);
	}

	if (flags & MM_COPY_MEMORY_PHYSICAL) {
		void __iomem *mapped;

		mapped = ioremap((resource_size_t)source_addr.PhysicalAddress.QuadPart, num_bytes);
		if (!mapped)
			return STATUS_ACCESS_VIOLATION;
		memcpy_fromio(target_addr, mapped, num_bytes);
		iounmap(mapped);
		if (bytes_transferred)
			*bytes_transferred = num_bytes;
		return STATUS_SUCCESS;
	}

	return STATUS_INVALID_PARAMETER;
}

static ULONG NTAPI nt_MmIsAddressValid(PVOID va)
{
	u8 probe = 0;
	unsigned long addr = (unsigned long)va;

	if (!va)
		return 0;

	if (gb_is_kernel_va(addr))
		return copy_from_kernel_nofault(&probe, va, 1) == 0 ? 1 : 0;

	/* Non-sleeping user probe safe at any IRQL */
	pagefault_disable();
	if (__get_user(probe, (const u8 __user *)va) == 0) {
		pagefault_enable();
		gb_uac_restore_if_active();
		return 1;
	}
	pagefault_enable();
	gb_uac_restore_if_active();
	return 0;
}

static PVOID NTAPI nt_MmGetSystemRoutineAddress(PUNICODE_STRING routine_name)
{
	char sym[128];
	void *fn;

	if (!routine_name)
		return NULL;
	if (gb_utf16_to_ascii(routine_name, sym, sizeof(sym)) <= 0)
		return NULL;
	fn = gb_ntoskrnl_lookup(sym);
	if (unlikely(gb_trace_nt || (gb_trace_session && !fn)))
		pr_info("glassbone[trace]: MmGetSystemRoutineAddress('%s') -> %px%s\n",
			sym, fn, fn ? "" : " [MISSING]");
	return fn;
}

static PHYSICAL_ADDRESS NTAPI nt_MmGetPhysicalAddress(PVOID base_addr)
{
	PHYSICAL_ADDRESS pa;

	pa.QuadPart = 0;
	if (!base_addr)
		return pa;

	if (is_vmalloc_addr(base_addr)) {
		struct page *pg = vmalloc_to_page(base_addr);

		if (pg)
			pa.QuadPart = (LONGLONG)((u64)page_to_pfn(pg) * PAGE_SIZE +
						 offset_in_page(base_addr));
	} else if (virt_addr_valid(base_addr)) {
		pa.QuadPart = (LONGLONG)virt_to_phys(base_addr);
	}
	return pa;
}

static PVOID NTAPI nt_MmMapIoSpace(PHYSICAL_ADDRESS phys_addr,
				   SIZE_T num_bytes,
				   ULONG cache_type)
{
	u64 pa = (u64)phys_addr.QuadPart;

	(void)cache_type;
	if (num_bytes == 0)
		return NULL;
	if (pa >= GB_BOOT_FB_PHYS && pa < GB_BOOT_FB_PHYS + GB_BOOT_FB_SIZE) {
		u64 off = pa - GB_BOOT_FB_PHYS;
		void *fb = gb_boot_fb_ensure();

		if (!fb || off + num_bytes > GB_BOOT_FB_SIZE)
			return NULL;
		if (unlikely(gb_trace_nt))
			pr_info("glassbone[trace]: MmMapIoSpace(pa=0x%llx, sz=0x%zx) -> %px\n",
				(unsigned long long)pa, (size_t)num_bytes, (u8 *)fb + off);
		return (u8 *)fb + off;
	}
	return (PVOID)ioremap((resource_size_t)phys_addr.QuadPart, num_bytes);
}

static void NTAPI nt_MmUnmapIoSpace(PVOID base_addr, SIZE_T num_bytes)
{
	(void)num_bytes;
	if (!base_addr)
		return;
	if (gb_boot_fb &&
	    (uintptr_t)base_addr >= (uintptr_t)gb_boot_fb &&
	    (uintptr_t)base_addr < (uintptr_t)gb_boot_fb + GB_BOOT_FB_SIZE)
		return;
	iounmap((void __iomem *)base_addr);
}

ULONG gb_vm_flags_to_nt_protect(vm_flags_t vm_flags)
{
	bool r = !!(vm_flags & VM_READ);
	bool w = !!(vm_flags & VM_WRITE);
	bool x = !!(vm_flags & VM_EXEC);

	if (x && w)
		return NT_PAGE_EXECUTE_READWRITE;
	if (x && r)
		return NT_PAGE_EXECUTE_READ;
	if (x)
		return NT_PAGE_EXECUTE;
	if (w)
		return NT_PAGE_READWRITE;
	if (r)
		return NT_PAGE_READONLY;
	return NT_PAGE_NOACCESS;
}

static bool gb_probe_user_pages(unsigned long start, SIZE_T len, bool write)
{
	struct page *pages[16];
	unsigned long cur = start & PAGE_MASK;
	unsigned long end = PAGE_ALIGN(start + len);

	if (!current->mm || in_atomic() || irqs_disabled())
		return true;
	if (end < cur)
		return false;

	while (cur < end) {
		unsigned long nr = min_t(unsigned long, (end - cur) >> PAGE_SHIFT,
					 ARRAY_SIZE(pages));
		int got = pin_user_pages_fast(cur, (int)nr, write ? FOLL_WRITE : 0, pages);

		if (got > 0)
			unpin_user_pages(pages, (unsigned long)got);
		if (got != (int)nr)
			return false;
		cur += nr * PAGE_SIZE;
	}
	return true;
}

static NTSTATUS gb_probe_range(const void *addr, SIZE_T len, ULONG alignment)
{
	const unsigned long start = (unsigned long)addr;

	if (alignment > 1 && (start & (alignment - 1)))
		return STATUS_DATATYPE_MISALIGNMENT;
	if (start + len < start || start + len > gb_mm_user_probe_address)
		return STATUS_ACCESS_VIOLATION;
	return STATUS_SUCCESS;
}

/* Nothing is read here. A bad address shows when the driver reads. */
NTSTATUS NTAPI gb_probe_for_read(const void *addr, SIZE_T len, ULONG alignment)
{
	return len ? gb_probe_range(addr, len, alignment) : STATUS_SUCCESS;
}

NTSTATUS NTAPI gb_probe_for_write(PVOID addr, SIZE_T len, ULONG alignment)
{
	NTSTATUS st = len ? gb_probe_range(addr, len, alignment) : STATUS_SUCCESS;

	if (len && NT_SUCCESS(st) && !gb_probe_user_pages((unsigned long)addr, len, true))
		st = STATUS_ACCESS_VIOLATION;
	gb_uac_restore_if_active();
	return st;
}

static PVOID NTAPI nt_MmMapIoSpaceEx(PHYSICAL_ADDRESS phys_addr,
				     SIZE_T num_bytes,
				     ULONG protect)
{
	(void)protect;
	return nt_MmMapIoSpace(phys_addr, num_bytes, 0);
}

static PVOID NTAPI nt_MmLockPagableDataSection(PVOID addr_within_section)
{
	return addr_within_section;
}

static void NTAPI nt_MmUnlockPagableImageSection(PVOID image_section_handle)
{
	(void)image_section_handle;
}

static void NTAPI nt_MmPageEntireDriver(PVOID addr_within_section)
{
	(void)addr_within_section;
}

static void NTAPI nt_MmResetDriverPaging(PVOID addr_within_section)
{
	(void)addr_within_section;
}

/* Extended Mm* Memory Manager APIs */
static PVOID gb_mm_highest_user_address = (PVOID)0x00007FFFFFFEFFFFULL;

static PVOID gb_mm_system_range_start   = (PVOID)0xFFFF800000000000ULL;

static PVOID gb_mm_bad_pointer          = (PVOID)0xFFFFFFFFFFF00000ULL;

static ULONG NTAPI nt_MmIsNonPagedSystemAddressValid(PVOID va)
{
	return nt_MmIsAddressValid(va);
}

static PVOID NTAPI nt_MmGetVirtualForPhysical(PHYSICAL_ADDRESS pa)
{
	if (pa.QuadPart <= 0)
		return NULL;
	return phys_to_virt((phys_addr_t)pa.QuadPart);
}

static PVOID NTAPI nt_MmAllocateContiguousMemory(SIZE_T num_bytes, PHYSICAL_ADDRESS highest)
{
	(void)highest;
	return gb_pool_alloc_common(num_bytes, 0x676E7443U, true);
}

static PVOID NTAPI nt_MmAllocateContiguousMemorySpecifyCache(SIZE_T num_bytes,
							     PHYSICAL_ADDRESS lowest,
							     PHYSICAL_ADDRESS highest,
							     PHYSICAL_ADDRESS boundary,
							     ULONG cache_type)
{
	(void)lowest;
	(void)highest;
	(void)boundary;
	(void)cache_type;
	return gb_pool_alloc_common(num_bytes, 0x676E7443U, true);
}

static PVOID NTAPI nt_MmAllocateContiguousNodeMemory(SIZE_T num_bytes,
						     PHYSICAL_ADDRESS lowest,
						     PHYSICAL_ADDRESS highest,
						     PHYSICAL_ADDRESS boundary,
						     ULONG protect,
						     ULONG preferred_node)
{
	(void)lowest;
	(void)highest;
	(void)boundary;
	(void)protect;
	(void)preferred_node;
	return gb_pool_alloc_common(num_bytes, 0x676E7443U, true);
}

static void NTAPI nt_MmFreeContiguousMemory(PVOID base)
{
	nt_ExFreePool(base);
}

static void NTAPI nt_MmFreeContiguousMemorySpecifyCache(PVOID base, SIZE_T num_bytes,
						       ULONG cache_type)
{
	(void)num_bytes;
	(void)cache_type;
	nt_ExFreePool(base);
}

static ULONG NTAPI nt_MmIsIoSpaceActive(PHYSICAL_ADDRESS start, SIZE_T num_bytes)
{
	u64 s = (u64)start.QuadPart;
	u64 e = s + (u64)num_bytes;

	if (s < (GB_BOOT_FB_PHYS + GB_BOOT_FB_SIZE) && e > GB_BOOT_FB_PHYS)
		return 1;
	return 0;
}

static PVOID NTAPI nt_MmAllocateNonCachedMemory(SIZE_T num_bytes)
{
	return gb_pool_alloc_common(num_bytes, 0x68436E4EU, true);
}

static void NTAPI nt_MmFreeNonCachedMemory(PVOID base, SIZE_T num_bytes)
{
	(void)num_bytes;
	nt_ExFreePool(base);
}

static NTSTATUS NTAPI nt_MmProtectMdlSystemAddress(PMDL mdl, ULONG new_protect)
{
	(void)mdl;
	(void)new_protect;
	return STATUS_SUCCESS;
}

struct gb_physical_memory_range {
	PHYSICAL_ADDRESS BaseAddress;
	LARGE_INTEGER    NumberOfBytes;
};

static PVOID NTAPI nt_MmGetPhysicalMemoryRanges(void)
{
	struct gb_physical_memory_range *ranges;

	ranges = gb_pool_alloc_common(sizeof(*ranges) * 2, 0x67526D4DU, true);
	if (!ranges)
		return NULL;
	ranges[0].BaseAddress.QuadPart = 0x100000LL;
	ranges[0].NumberOfBytes.QuadPart = (LONGLONG)totalram_pages() * (LONGLONG)PAGE_SIZE;
	ranges[1].BaseAddress.QuadPart = 0;
	ranges[1].NumberOfBytes.QuadPart = 0;
	return ranges;
}

static PVOID NTAPI nt_MmGetPhysicalMemoryRangesEx2(PVOID part_obj, ULONG flags)
{
	(void)part_obj;
	(void)flags;
	return nt_MmGetPhysicalMemoryRanges();
}

static ULONG NTAPI nt_MmQuerySystemSize(void)
{
	return 2; /* MmLargeSystem */
}

/* WDK: PVOID MmGetSystemRoutineAddressEx(PUNICODE_STRING ModuleName, PSTRING FunctionName) */
static PVOID NTAPI nt_MmGetSystemRoutineAddressEx(PUNICODE_STRING mod_name,
						  PVOID routine_arg)
{
	char mod_a[128] = "ntoskrnl.exe";
	char fn_a[128] = { };
	u8 hdr[16] = { };
	void *fn;

	if (!routine_arg)
		return NULL;
	if (!copy_from_kernel_nofault(hdr, routine_arg, sizeof(hdr))) {
		u16 len = *(const u16 *)(hdr + 0);
		u16 max_len = *(const u16 *)(hdr + 2);
		u64 buf = *(const u64 *)(hdr + 8);

		if (len > 0 && len <= max_len && max_len <= 512U && buf >= (u64)PAGE_OFFSET) {
			size_t cp = min_t(size_t, len, sizeof(fn_a) - 1);

			if (!copy_from_kernel_nofault(fn_a, (const void *)(uintptr_t)buf, cp))
				fn_a[cp] = '\0';
		}
	}
	if (!fn_a[0]) {
		size_t i;

		for (i = 0; i < sizeof(fn_a) - 1; i++) {
			char c = 0;

			if (copy_from_kernel_nofault(&c, (const char *)routine_arg + i, 1) || !c)
				break;
			fn_a[i] = c;
		}
		fn_a[i] = '\0';
	}
	if (!fn_a[0])
		return NULL;
	if (mod_name && gb_utf16_to_ascii(mod_name, mod_a, sizeof(mod_a)) > 0)
		fn = gb_resolve_nt_export(mod_a, fn_a, NULL);
	else
		fn = gb_ntoskrnl_lookup(fn_a);
	if (unlikely(gb_trace_nt || (gb_trace_session && !fn)))
		pr_info("glassbone[trace]: MmGetSystemRoutineAddressEx('%s'!%s) -> %px%s\n",
			mod_a, fn_a, fn, fn ? "" : " [MISSING]");
	return fn;
}

static NTSTATUS NTAPI nt_MmMapViewInSystemSpace(PVOID sec, PVOID *mapped_base, PSIZE_T view_sz)
{
	NTSTATUS st = gb_section_map_system(sec, mapped_base, view_sz);

	if (NT_SUCCESS(st) && mapped_base && view_sz)
		gb_trace_vmalloc_event("MmMapViewInSystemSpace", *mapped_base, (u64)*view_sz,
				       0, __builtin_return_address(0));
	if (unlikely(gb_trace_session && !NT_SUCCESS(st)))
		pr_info_ratelimited("glassbone[session]: MmMapViewInSystemSpace(size=%llu) -> %08x\n",
				    view_sz ? (unsigned long long)*view_sz : 0ULL, (u32)st);
	return st;
}

static NTSTATUS NTAPI nt_MmUnmapViewInSystemSpace(PVOID mapped_base)
{
	gb_trace_vmalloc_event("MmUnmapViewInSystemSpace", mapped_base, 0,
			       0, __builtin_return_address(0));
	return gb_section_unmap_system(mapped_base);
}

static void NTAPI nt_MmLockPagableSectionByHandle(PVOID handle)
{
	(void)handle;
}

static ULONG NTAPI nt_MmFlushImageSection(PVOID sec_ptrs, ULONG flush_type)
{
	(void)sec_ptrs;
	(void)flush_type;
	return 1;
}

static ULONG NTAPI nt_MmCanFileBeTruncated(PVOID sec_ptrs, PLARGE_INTEGER new_sz)
{
	(void)sec_ptrs;
	(void)new_sz;
	return 1;
}

static ULONG NTAPI nt_MmForceSectionClosed(PVOID sec_ptrs, BOOLEAN delay_close)
{
	(void)sec_ptrs;
	(void)delay_close;
	return 1;
}

static ULONG NTAPI nt_KeInvalidateAllCaches(void)
{
	return 1;
}

static NTSTATUS NTAPI nt_MmMapViewOfSection(PVOID sec_obj, PEPROCESS proc, PVOID *base_addr,
					    ULONG_PTR zero_bits, SIZE_T commit_sz,
					    PLARGE_INTEGER sec_off, PSIZE_T view_sz,
					    ULONG inherit_disp, ULONG alloc_type, ULONG prot)
{
	NTSTATUS st;

	(void)commit_sz;
	(void)inherit_disp;
	(void)alloc_type;
	st = gb_section_map_process(sec_obj, proc, base_addr, zero_bits,
				    sec_off, view_sz, prot);
	if (NT_SUCCESS(st) && base_addr && view_sz)
		gb_trace_vmalloc_event("MmMapViewOfSection", *base_addr, (u64)*view_sz,
				       0, __builtin_return_address(0));
	if (unlikely(gb_trace_nt || (gb_trace_session && !NT_SUCCESS(st))))
		pr_info("glassbone[trace]: MmMapViewOfSection(target=%u session=%u size=%zu) -> 0x%08x\n",
			proc ? (u32)(uintptr_t)gb_ps_process_id(proc) : 0,
			proc ? gb_ps_process_session_id(proc) : 0,
			NT_SUCCESS(st) && view_sz ? (size_t)*view_sz : 0, (u32)st);
	gb_uac_restore_if_active();
	return st;
}

static NTSTATUS NTAPI nt_MmUnmapViewOfSection(PEPROCESS proc, PVOID base_addr)
{
	return gb_section_unmap_process(proc, base_addr);
}

/* SEC_PARTITION_OWNER_HANDLE: instead of a file it is a memory partition that is to pay. There is only one. */
#define GB_SEC_PARTITION_OWNER 0x00040000U

static atomic_t gb_trace_mm_csec_cnt = ATOMIC_INIT(0);

static NTSTATUS NTAPI nt_MmCreateSection(PVOID *sec_obj, ACCESS_MASK access, POBJECT_ATTRIBUTES oa,
					 PLARGE_INTEGER max_sz, ULONG page_prot, ULONG alloc_attrs,
					 HANDLE file_h, PVOID file_obj)
{
	struct file *filp = NULL;
	bool is_dir = false;
	NTSTATUS st;

	(void)access;
	(void)oa;
	if (!sec_obj)
		return STATUS_INVALID_PARAMETER;
	if (alloc_attrs & GB_SEC_PARTITION_OWNER) {
		alloc_attrs &= ~GB_SEC_PARTITION_OWNER;
		file_h = NULL;
		file_obj = NULL;
	}
	if (file_h) {
		filp = gb_file_ref_filp(file_h, &is_dir);
		if (is_dir || !filp) {
			if (filp)
				fput(filp);
			return (NTSTATUS)0xC0000020L; /* STATUS_INVALID_FILE_FOR_SECTION */
		}
	} else if (file_obj) {
		filp = gb_file_ref_object_filp(file_obj, &is_dir);
		if (is_dir || !filp) {
			if (filp)
				fput(filp);
			return (NTSTATUS)0xC0000020L; /* STATUS_INVALID_FILE_FOR_SECTION */
		}
	}
	st = gb_section_create_kernel(sec_obj, max_sz ? (u64)max_sz->QuadPart : 0,
				      page_prot, alloc_attrs, filp);
	if (unlikely(gb_trace_nt) ||
	    (unlikely(gb_trace_session) && (file_h || file_obj) &&
	     atomic_inc_return(&gb_trace_mm_csec_cnt) <= 128)) {
		PEPROCESS proc = gb_ps_current_process();

		pr_info("glassbone[session]: MmCreateSection sid=%u pid=%d file_h=%px file_obj=%px filp=%px sz=%llu prot=0x%x attrs=0x%x -> 0x%08x sec=%px\n",
			proc ? gb_ps_process_session_id(proc) : 0, task_tgid_vnr(current),
			file_h, file_obj, filp,
			max_sz ? (unsigned long long)max_sz->QuadPart : 0ULL,
			page_prot, alloc_attrs, (u32)st,
			sec_obj ? *sec_obj : NULL);
	}
	if (filp)
		fput(filp);
	return st;
}

static NTSTATUS NTAPI nt_MmMapViewInSessionSpace(PVOID sec, PVOID *mapped_base, PSIZE_T view_sz)
{
	NTSTATUS st = gb_section_map_system(sec, mapped_base, view_sz);

	if (NT_SUCCESS(st) && mapped_base && view_sz)
		gb_trace_vmalloc_event("MmMapViewInSessionSpace", *mapped_base, (u64)*view_sz,
				       0, __builtin_return_address(0));
	if (unlikely(gb_trace_session && !NT_SUCCESS(st)))
		pr_info_ratelimited("glassbone[session]: MmMapViewInSessionSpace(size=%llu) -> %08x\n",
				    view_sz ? (unsigned long long)*view_sz : 0ULL, (u32)st);
	return st;
}

static NTSTATUS NTAPI nt_MmUnmapViewInSessionSpace(PVOID mapped_base)
{
	gb_trace_vmalloc_event("MmUnmapViewInSessionSpace", mapped_base, 0,
			       0, __builtin_return_address(0));
	return gb_section_unmap_system(mapped_base);
}

static ULONG NTAPI nt_MmIsThisAnNtAsSystem(void)
{
	return 0;
}

static ULONG NTAPI nt_MmIsVerifierEnabled(PULONG flags)
{
	if (flags)
		*flags = 0;
	return 0;
}

static ULONG NTAPI nt_MmIsDriverVerifying(PDRIVER_OBJECT drv)
{
	(void)drv;
	return 0;
}

static ULONG NTAPI nt_MmIsDriverVerifyingByAddress(PVOID addr)
{
	(void)addr;
	return 0;
}

static PVOID NTAPI nt_MmAllocateMappingAddress(SIZE_T num_bytes, ULONG tag)
{
	return gb_pool_alloc_impl(num_bytes ? num_bytes : PAGE_SIZE, tag, true,
				  __builtin_return_address(0));
}

static void NTAPI nt_MmFreeMappingAddress(PVOID base, ULONG tag)
{
	(void)tag;
	nt_ExFreePool(base);
}

static NTSTATUS NTAPI nt_MmProtectDriverSection(PVOID addr, SIZE_T size, ULONG flags)
{
	(void)addr;
	(void)size;
	(void)flags;
	return STATUS_SUCCESS;
}

static void NTAPI nt_KeFlushEntireTb(BOOLEAN invalid, BOOLEAN all_procs)
{
	(void)invalid;
	(void)all_procs;
}

static void NTAPI nt_KeInvalidateRangeAllCaches(PVOID base, ULONG len)
{
	(void)base;
	(void)len;
}

static PVOID NTAPI nt_MmAllocateIndependentPages(SIZE_T num_bytes, ULONG node)
{
	(void)node;
	return gb_pool_alloc_impl(num_bytes ? num_bytes : PAGE_SIZE, 0x64496D4DU, true,
				  __builtin_return_address(0));
}

static void NTAPI nt_MmFreeIndependentPages(PVOID base, SIZE_T num_bytes)
{
	(void)num_bytes;
	nt_ExFreePool(base);
}

static ULONG NTAPI nt_MmSetPageProtection(PVOID addr, SIZE_T num_bytes, ULONG new_prot)
{
	(void)addr;
	(void)num_bytes;
	(void)new_prot;
	return 1;
}

static NTSTATUS NTAPI nt_MmQueryWorkingSetInformation(PSIZE_T peak_ws, PSIZE_T cur_ws,
						     PSIZE_T min_ws, PSIZE_T max_ws,
						     PULONG flags)
{
	if (peak_ws)
		*peak_ws = 0;
	if (cur_ws)
		*cur_ws = 0;
	if (min_ws)
		*min_ws = 0;
	if (max_ws)
		*max_ws = 0;
	if (flags)
		*flags = 0;
	return STATUS_SUCCESS;
}

static const struct nt_export_entry exports[] = {
	{ "MmCopyVirtualMemory", (void *)nt_MmCopyVirtualMemory },
	{ "MmCopyMemory", (void *)nt_MmCopyMemory },
	{ "MmIsAddressValid", (void *)nt_MmIsAddressValid },
	{ "MmGetSystemRoutineAddress", (void *)nt_MmGetSystemRoutineAddress },
	{ "MmGetPhysicalAddress", (void *)nt_MmGetPhysicalAddress },
	{ "MmMapIoSpace", (void *)nt_MmMapIoSpace },
	{ "MmUnmapIoSpace", (void *)nt_MmUnmapIoSpace },
	{ "MmUserProbeAddress", (void *)&gb_mm_user_probe_address },
	{ "ProbeForRead", (void *)gb_win64_probe_for_read },
	{ "ProbeForWrite", (void *)gb_win64_probe_for_write },
	{ "MmMapIoSpaceEx", (void *)nt_MmMapIoSpaceEx },
	{ "MmLockPagableDataSection", (void *)nt_MmLockPagableDataSection },
	{ "MmUnlockPagableImageSection", (void *)nt_MmUnlockPagableImageSection },
	{ "MmPageEntireDriver", (void *)nt_MmPageEntireDriver },
	{ "MmResetDriverPaging", (void *)nt_MmResetDriverPaging },
	{ "MmIsNonPagedSystemAddressValid", (void *)nt_MmIsNonPagedSystemAddressValid },
	{ "MmGetVirtualForPhysical", (void *)nt_MmGetVirtualForPhysical },
	{ "MmAllocateContiguousMemory", (void *)nt_MmAllocateContiguousMemory },
	{ "MmAllocateContiguousMemorySpecifyCache", (void *)nt_MmAllocateContiguousMemorySpecifyCache },
	{ "MmAllocateContiguousNodeMemory", (void *)nt_MmAllocateContiguousNodeMemory },
	{ "MmFreeContiguousMemory", (void *)nt_MmFreeContiguousMemory },
	{ "MmFreeContiguousMemorySpecifyCache", (void *)nt_MmFreeContiguousMemorySpecifyCache },
	{ "MmIsIoSpaceActive", (void *)nt_MmIsIoSpaceActive },
	{ "MmAllocateNonCachedMemory", (void *)nt_MmAllocateNonCachedMemory },
	{ "MmFreeNonCachedMemory", (void *)nt_MmFreeNonCachedMemory },
	{ "MmProtectMdlSystemAddress", (void *)nt_MmProtectMdlSystemAddress },
	{ "MmGetPhysicalMemoryRanges", (void *)nt_MmGetPhysicalMemoryRanges },
	{ "MmGetPhysicalMemoryRangesEx2", (void *)nt_MmGetPhysicalMemoryRangesEx2 },
	{ "MmQuerySystemSize", (void *)nt_MmQuerySystemSize },
	{ "MmHighestUserAddress", (void *)&gb_mm_highest_user_address },
	{ "MmSystemRangeStart", (void *)&gb_mm_system_range_start },
	{ "MmBadPointer", (void *)&gb_mm_bad_pointer },
	{ "MmGetSystemRoutineAddressEx", (void *)nt_MmGetSystemRoutineAddressEx },
	{ "MmMapViewInSystemSpace", (void *)nt_MmMapViewInSystemSpace },
	{ "MmUnmapViewInSystemSpace", (void *)nt_MmUnmapViewInSystemSpace },
	{ "MmLockPagableCodeSection", (void *)nt_MmLockPagableDataSection },
	{ "MmLockPagableSectionByHandle", (void *)nt_MmLockPagableSectionByHandle },
	{ "MmFlushImageSection", (void *)nt_MmFlushImageSection },
	{ "MmCanFileBeTruncated", (void *)nt_MmCanFileBeTruncated },
	{ "MmForceSectionClosed", (void *)nt_MmForceSectionClosed },
	{ "MmGetPhysicalMemoryRangesEx", (void *)nt_MmGetPhysicalMemoryRangesEx2 },
	{ "KeInvalidateAllCaches", (void *)nt_KeInvalidateAllCaches },
	{ "MmSectionObjectType", (void *)&gb_mm_section_object_type },
	{ "MmMapViewOfSection", (void *)nt_MmMapViewOfSection },
	{ "MmUnmapViewOfSection", (void *)nt_MmUnmapViewOfSection },
	{ "MmCreateSection", (void *)nt_MmCreateSection },
	{ "MmMapViewInSessionSpace", (void *)nt_MmMapViewInSessionSpace },
	{ "MmUnmapViewInSessionSpace", (void *)nt_MmUnmapViewInSessionSpace },
	{ "MmIsThisAnNtAsSystem", (void *)nt_MmIsThisAnNtAsSystem },
	{ "MmIsVerifierEnabled", (void *)nt_MmIsVerifierEnabled },
	{ "MmIsDriverVerifying", (void *)nt_MmIsDriverVerifying },
	{ "MmIsDriverVerifyingByAddress", (void *)nt_MmIsDriverVerifyingByAddress },
	{ "MmAllocateMappingAddress", (void *)nt_MmAllocateMappingAddress },
	{ "MmFreeMappingAddress", (void *)nt_MmFreeMappingAddress },
	{ "MmProtectDriverSection", (void *)nt_MmProtectDriverSection },
	{ "KeFlushEntireTb", (void *)nt_KeFlushEntireTb },
	{ "KeInvalidateRangeAllCaches", (void *)nt_KeInvalidateRangeAllCaches },
	{ "MmAllocateIndependentPages", (void *)nt_MmAllocateIndependentPages },
	{ "MmFreeIndependentPages", (void *)nt_MmFreeIndependentPages },
	{ "MmSetPageProtection", (void *)nt_MmSetPageProtection },
	{ "MmQueryWorkingSetInformation", (void *)nt_MmQueryWorkingSetInformation },
};

const struct gb_export_table gb_mm_driver_export_table = GB_EXPORT_TABLE(exports);
