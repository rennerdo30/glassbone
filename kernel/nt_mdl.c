// SPDX-License-Identifier: GPL-2.0-only
/*
 * Memory descriptor lists (MDL): which physical pages a piece of memory has. Drivers hand memory to each other this way, keep the
 * memory of a program in place, and map it into the kernel or into a program.
 *
 * All there is to know is in the descriptor and in the page numbers behind it, as on Windows: its memory can come from
 * IoAllocateMdl, or be the driver's own. A driver may read the page numbers. The functions for drivers in wdm.h that are macros
 * look at the flags, so they have the meaning they have there.
 */
#include <linux/anon_inodes.h>
#include <linux/mman.h>
#include "nt_exports_internal.h"
#include "seh.h"

#define MDL_TAG              0x206C644DU /* 'Mdl ' */
#define MOST_BYTES           SZ_1G
#define BATCH                32U
#define IO_READ_ACCESS       0U
#define IO_WRITE_ACCESS      1U

/* MmAllocatePagesForMdlEx */
#define DONT_ZERO            0x01U
#define FULLY_REQUIRED       0x04U
#define NO_WAIT              0x08U
#define CONTIGUOUS_CHUNKS    0x20U
#define LOWEST_4_GB          0xFFFFFFFFULL
#define LARGEST_ORDER        10U /* 4 MB in one piece */

/* In two fields that belong to the system: MappedSystemVa is a mapping that was made here and has to be undone. */
#define OWN_MAPPING_1        0x4247U
#define OWN_MAPPING_2        0x4D56U

static ULONG_PTR *page_numbers(PMDL mdl)
{
	return (ULONG_PTR *)(mdl + 1);
}

static unsigned long pages_for(u32 offset, u64 bytes)
{
	return DIV_ROUND_UP((u64)offset + bytes, PAGE_SIZE);
}

static unsigned long page_count_of(const MDL *mdl)
{
	return pages_for(mdl->ByteOffset, mdl->ByteCount);
}

static bool describes_kernel_memory(const MDL *mdl)
{
	return gb_is_kernel_va((unsigned long)mdl->StartVa);
}

/* Pages of a program that were pinned here. A partial descriptor only borrows them. */
static bool has_pinned_pages(const MDL *mdl)
{
	return (mdl->MdlFlags & MDL_PAGES_LOCKED) && !(mdl->MdlFlags & MDL_PARTIAL) && mdl->StartVa && !describes_kernel_memory(mdl);
}

static void prepare(PMDL mdl, PVOID va, ULONG bytes)
{
	const u64 size = sizeof(*mdl) + max(1UL, pages_for(offset_in_page(va), bytes)) * sizeof(ULONG_PTR);

	*mdl = (MDL){
		.Size = (SHORT)min_t(u64, size, S16_MAX & ~7),
		.StartVa = (PVOID)((unsigned long)va & PAGE_MASK),
		.ByteOffset = (ULONG)offset_in_page(va),
		.ByteCount = bytes,
	};
}

/* ---- The descriptor ---- */

static SIZE_T NTAPI nt_MmSizeOfMdl(PVOID base, SIZE_T bytes)
{
	return sizeof(MDL) + pages_for(offset_in_page(base), bytes) * sizeof(ULONG_PTR);
}

static void NTAPI nt_MmInitializeMdl(PMDL mdl, PVOID base, SIZE_T bytes)
{
	if (mdl)
		prepare(mdl, base, (ULONG)bytes);
}

PMDL NTAPI nt_IoAllocateMdl(PVOID va, ULONG bytes, BOOLEAN secondary, BOOLEAN charge_quota, PIRP irp)
{
	const size_t size = sizeof(MDL) + max(1UL, pages_for(offset_in_page(va), bytes)) * sizeof(ULONG_PTR);
	PMDL mdl = gb_pool_alloc_mdl(size, MDL_TAG), at;

	(void)charge_quota;
	if (!mdl)
		return NULL;
	prepare(mdl, va, bytes);
	if (irp && !secondary) {
		irp->MdlAddress = mdl;
	} else if (irp) {
		at = irp->MdlAddress;
		while (at && at->Next)
			at = at->Next;
		if (at)
			at->Next = mdl;
		else
			irp->MdlAddress = mdl;
	}
	return mdl;
}

static PMDL NTAPI nt_MmCreateMdl(PMDL mdl, PVOID base, SIZE_T bytes)
{
	if (!mdl)
		return nt_IoAllocateMdl(base, (ULONG)bytes, 0, 0, NULL);
	prepare(mdl, base, (ULONG)bytes);
	return mdl;
}

/* ---- Mapping into the kernel ---- */

struct late_unmap {
	struct work_struct work;
	void *base;
};

static void unmap_late(struct work_struct *work)
{
	struct late_unmap *late = container_of(work, struct late_unmap, work);

	vunmap(late->base);
	kfree(late);
}

static void undo_mapping(void *base)
{
	struct late_unmap *late;

	if (!in_atomic() && !irqs_disabled()) {
		vunmap(base);
		return;
	}
	late = kmalloc(sizeof(*late), GFP_ATOMIC);
	if (!late) {
		pr_warn_ratelimited("glassbone: a driver's mapping stays: no memory\n");
		return;
	}
	late->base = base;
	INIT_WORK(&late->work, unmap_late);
	schedule_work(&late->work);
}

static struct page **pages_of(PMDL mdl, unsigned long count)
{
	const ULONG_PTR *numbers = page_numbers(mdl);
	struct page **pages = kvmalloc_array(count, sizeof(*pages), in_atomic() ? GFP_ATOMIC : GFP_KERNEL);
	unsigned long i;

	for (i = 0; pages && i < count; i++) {
		if (!numbers[i] || !pfn_valid(numbers[i])) {
			kvfree(pages);
			return NULL;
		}
		pages[i] = pfn_to_page(numbers[i]);
	}
	return pages;
}

/* The kernel sees all memory already. Pages that follow each other there need no mapping of their own. */
static void *existing_mapping(PMDL mdl, unsigned long count)
{
	const ULONG_PTR *numbers = page_numbers(mdl);
	unsigned long i;

	if (!numbers[0] || !pfn_valid(numbers[0]))
		return NULL;
	for (i = 1; i < count; i++)
		if (numbers[i] != numbers[0] + i)
			return NULL;
	return page_address(pfn_to_page(numbers[0]));
}

/* Of the caller alone: gb_nt_mdl_vunmap() undoes it. */
void *gb_nt_mdl_vmap(PMDL mdl)
{
	const unsigned long count = page_count_of(mdl);
	struct page **pages = count && !in_atomic() ? pages_of(mdl, count) : NULL;
	void *base = pages ? vmap(pages, (unsigned int)count, VM_MAP, PAGE_KERNEL) : NULL;

	kvfree(pages);
	return base ? (u8 *)base + mdl->ByteOffset : NULL;
}

void gb_nt_mdl_vunmap(void *mapping)
{
	if (mapping)
		undo_mapping((void *)((unsigned long)mapping & PAGE_MASK));
}

PVOID gb_nt_mdl_map_kernel(PMDL mdl)
{
	const unsigned long count = page_count_of(mdl);
	void *at;

	if (mdl->MdlFlags & (MDL_MAPPED_TO_SYSTEM_VA | MDL_SOURCE_IS_NONPAGED_POOL))
		return mdl->MappedSystemVa;
	mdl->AllocationProcessorNumber = 0;
	mdl->Reserved = 0;
	if (describes_kernel_memory(mdl)) {
		mdl->MappedSystemVa = (u8 *)mdl->StartVa + mdl->ByteOffset;
	} else {
		at = count ? existing_mapping(mdl, count) : NULL;
		if (at) {
			mdl->MappedSystemVa = (u8 *)at + mdl->ByteOffset;
		} else {
			at = gb_nt_mdl_vmap(mdl);
			if (!at)
				return NULL;
			mdl->MappedSystemVa = at;
			mdl->AllocationProcessorNumber = OWN_MAPPING_1;
			mdl->Reserved = OWN_MAPPING_2;
		}
	}
	mdl->MdlFlags |= MDL_MAPPED_TO_SYSTEM_VA | (mdl->MdlFlags & MDL_PARTIAL ? MDL_PARTIAL_HAS_BEEN_MAPPED : 0);
	return mdl->MappedSystemVa;
}

static void unmap_from_kernel(PMDL mdl)
{
	if (!(mdl->MdlFlags & MDL_MAPPED_TO_SYSTEM_VA))
		return;
	if (mdl->AllocationProcessorNumber == OWN_MAPPING_1 && mdl->Reserved == OWN_MAPPING_2)
		gb_nt_mdl_vunmap(mdl->MappedSystemVa);
	mdl->AllocationProcessorNumber = 0;
	mdl->Reserved = 0;
	mdl->MappedSystemVa = NULL;
	mdl->MdlFlags &= ~(MDL_MAPPED_TO_SYSTEM_VA | MDL_PARTIAL_HAS_BEEN_MAPPED);
}

/* ---- Keeping memory in place ---- */

static struct page *page_of_kernel_memory(void *at)
{
	if (is_vmalloc_addr(at))
		return vmalloc_to_page(at);
	return virt_addr_valid(at) ? virt_to_page(at) : NULL;
}

static bool number_kernel_pages(PMDL mdl)
{
	const unsigned long count = page_count_of(mdl);
	ULONG_PTR *numbers = page_numbers(mdl);
	bool all = true;
	unsigned long i;

	for (i = 0; i < count; i++) {
		struct page *page = page_of_kernel_memory((u8 *)mdl->StartVa + i * PAGE_SIZE);

		numbers[i] = page ? page_to_pfn(page) : 0;
		all &= page != NULL;
	}
	return all;
}

static void unpin(PMDL mdl, unsigned long count)
{
	const bool written = mdl->MdlFlags & MDL_WRITE_OPERATION;
	const ULONG_PTR *numbers = page_numbers(mdl);
	struct page *pages[BATCH];
	unsigned long done, i, n;

	for (done = 0; done < count; done += n) {
		n = min_t(unsigned long, count - done, BATCH);
		for (i = 0; i < n; i++)
			pages[i] = pfn_to_page(numbers[done + i]);
		if (written && !in_atomic() && !irqs_disabled())
			unpin_user_pages_dirty_lock(pages, n, true);
		else
			unpin_user_pages(pages, n);
	}
}

/* The page numbers have as much room as pointers to the pages, so those can be there first. */
static bool pin(PMDL mdl, struct mm_struct *mm, unsigned long count, bool write)
{
	struct page **pages = (struct page **)page_numbers(mdl);
	const unsigned long start = (unsigned long)mdl->StartVa;
	const unsigned int flags = write ? FOLL_WRITE : 0;
	unsigned long done = 0, i;
	long got;

	while (done < count) {
		const unsigned long at = start + done * PAGE_SIZE;
		const unsigned long n = min_t(unsigned long, count - done, INT_MAX);

		if (mm == current->mm) {
			got = pin_user_pages_fast(at, (int)n, flags, pages + done);
		} else {
			mmap_read_lock(mm);
			got = pin_user_pages_remote(mm, at, n, flags, pages + done, NULL);
			mmap_read_unlock(mm);
		}
		if (got <= 0)
			break;
		done += (unsigned long)got;
	}
	for (i = 0; i < done; i++)
		page_numbers(mdl)[i] = page_to_pfn(pages[i]);
	if (done < count)
		unpin(mdl, done);
	return done == count;
}

NTSTATUS gb_mdl_lock(PMDL mdl, PEPROCESS process, KPROCESSOR_MODE mode, ULONG operation)
{
	const u64 start = (u64)(uintptr_t)mdl->StartVa + mdl->ByteOffset, end = start + mdl->ByteCount;
	struct mm_struct *mm = current->mm;
	struct task_struct *task = NULL;
	bool good;

	if (mdl->MdlFlags & MDL_PAGES_LOCKED)
		return STATUS_SUCCESS;
	mdl->MdlFlags &= ~MDL_WRITE_OPERATION;
	if (operation != IO_READ_ACCESS)
		mdl->MdlFlags |= MDL_WRITE_OPERATION;
	if (mode == UserMode && (end < start || end > TASK_SIZE_MAX))
		return STATUS_ACCESS_VIOLATION;
	if (gb_is_kernel_va(start)) {
		if (!number_kernel_pages(mdl))
			return STATUS_ACCESS_VIOLATION;
		mdl->MdlFlags |= MDL_PAGES_LOCKED;
		return STATUS_SUCCESS;
	}
	if (process && process != gb_ps_current_process()) {
		task = gb_ps_get_task(process);
		mm = task ? get_task_mm(task) : NULL;
	}
	good = mm && !in_atomic() && pin(mdl, mm, page_count_of(mdl), operation != IO_READ_ACCESS);
	if (task) {
		if (mm)
			mmput(mm);
		put_task_struct(task);
	}
	gb_uac_restore_if_active();
	if (!good)
		return STATUS_ACCESS_VIOLATION;
	mdl->Process = process ? process : gb_ps_current_process();
	mdl->MdlFlags |= MDL_PAGES_LOCKED;
	return STATUS_SUCCESS;
}

/* The first two return a status that seh_entry.S raises as an exception in the driver. */
NTSTATUS NTAPI gb_mdl_probe_and_lock(PMDL mdl, KPROCESSOR_MODE mode, ULONG operation)
{
	return gb_mdl_lock(mdl, NULL, mode, operation);
}

NTSTATUS NTAPI gb_mdl_probe_and_lock_process(PMDL mdl, PEPROCESS process, KPROCESSOR_MODE mode, ULONG operation)
{
	return gb_mdl_lock(mdl, process, mode, operation);
}

static void NTAPI nt_MmUnlockPages(PMDL mdl)
{
	if (!mdl)
		return;
	unmap_from_kernel(mdl);
	if (has_pinned_pages(mdl))
		unpin(mdl, page_count_of(mdl));
	mdl->MdlFlags &= ~(MDL_PAGES_LOCKED | MDL_WRITE_OPERATION);
}

/*
 * The memory of the descriptor goes away. Only MmUnlockPages lets go of the pages: drivers make copies of descriptors, with all
 * flags, and more than one of them would do it.
 */
void gb_mdl_let_go(PMDL mdl)
{
	unmap_from_kernel(mdl);
}

void NTAPI nt_IoFreeMdl(PMDL mdl)
{
	if (!mdl)
		return;
	gb_mdl_let_go(mdl);
	nt_ExFreePool(mdl);
}

/* Pool memory is always there and mapped. */
static void NTAPI nt_MmBuildMdlForNonPagedPool(PMDL mdl)
{
	if (!mdl)
		return;
	number_kernel_pages(mdl);
	mdl->Process = NULL;
	mdl->MappedSystemVa = (u8 *)mdl->StartVa + mdl->ByteOffset;
	mdl->MdlFlags |= MDL_SOURCE_IS_NONPAGED_POOL;
}

static void NTAPI nt_IoBuildPartialMdl(PMDL source, PMDL part, PVOID va, ULONG bytes)
{
	const unsigned long begin = (unsigned long)source->StartVa + source->ByteOffset;
	const unsigned long offset = (unsigned long)va - begin;
	const unsigned long first = (((unsigned long)va & PAGE_MASK) - (unsigned long)source->StartVa) / PAGE_SIZE;
	const SHORT size = part->Size;
	const ULONG length = bytes ? bytes : source->ByteCount - (ULONG)offset;

	if (offset + length > source->ByteCount) {
		pr_warn_ratelimited("glassbone: a partial MDL is larger than its source (%pS)\n", __builtin_return_address(0));
		return;
	}
	prepare(part, va, length);
	part->Size = size;
	part->Process = source->Process;
	part->MdlFlags = MDL_PARTIAL | (source->MdlFlags & (MDL_PAGES_LOCKED | MDL_SOURCE_IS_NONPAGED_POOL | MDL_MAPPED_TO_SYSTEM_VA));
	if (part->MdlFlags & (MDL_SOURCE_IS_NONPAGED_POOL | MDL_MAPPED_TO_SYSTEM_VA))
		part->MappedSystemVa = (u8 *)source->MappedSystemVa + offset;
	memcpy(page_numbers(part), page_numbers(source) + first, page_count_of(part) * sizeof(ULONG_PTR));
}

/* ---- Mapping into a program ---- */

struct user_mapping {
	unsigned long count;
	struct page *pages[];
};

/* Linux only counts references for some pages. Others can be shown as bare numbers, and then no device can use them from there. */
static bool can_be_counted(const struct user_mapping *m)
{
	unsigned long i;

	for (i = 0; i < m->count; i++) {
		struct folio *folio = page_folio(m->pages[i]);

		if (folio_test_anon(folio) || folio_test_slab(folio) || PageReserved(m->pages[i]) || !page_count(m->pages[i]))
			return false;
	}
	return true;
}

static int user_mapping_mmap(struct file *file, struct vm_area_struct *vma)
{
	const struct user_mapping *m = file->private_data;
	const unsigned long count = vma_pages(vma);
	const bool counted = can_be_counted(m);
	unsigned long i;
	int rc = 0;

	if (vma->vm_pgoff || count > m->count)
		return -EINVAL;
	vm_flags_set(vma, VM_DONTEXPAND | VM_DONTDUMP);
	for (i = 0; !rc && i < count; i++) {
		const unsigned long at = vma->vm_start + i * PAGE_SIZE;

		rc = counted ? vm_insert_page(vma, at, m->pages[i]) :
			       remap_pfn_range(vma, at, page_to_pfn(m->pages[i]), PAGE_SIZE, vma->vm_page_prot);
	}
	return rc;
}

static int user_mapping_release(struct inode *inode, struct file *file)
{
	struct user_mapping *m = file->private_data;
	unsigned long i;

	for (i = 0; i < m->count; i++)
		put_page(m->pages[i]);
	kvfree(m);
	return 0;
}

static const struct file_operations user_mapping_fops = {
	.owner = THIS_MODULE,
	.mmap = user_mapping_mmap,
	.release = user_mapping_release,
};

static PVOID map_into_program(PMDL mdl, PVOID wanted)
{
	const unsigned long count = page_count_of(mdl);
	const ULONG_PTR *numbers = page_numbers(mdl);
	struct user_mapping *m;
	struct file *file;
	unsigned long at, i;

	if (!count || !current->mm)
		return NULL;
	m = kvmalloc(struct_size(m, pages, count), GFP_KERNEL);
	if (!m)
		return NULL;
	for (m->count = 0; m->count < count && numbers[m->count] && pfn_valid(numbers[m->count]); m->count++) {
		m->pages[m->count] = pfn_to_page(numbers[m->count]);
		get_page(m->pages[m->count]);
	}
	file = m->count == count ? anon_inode_getfile("glassbone_mdl", &user_mapping_fops, m, O_RDWR) : ERR_PTR(-EFAULT);
	if (IS_ERR(file)) {
		for (i = 0; i < m->count; i++)
			put_page(m->pages[i]);
		kvfree(m);
		return NULL;
	}
	at = vm_mmap(file, (unsigned long)wanted & PAGE_MASK, count * PAGE_SIZE, PROT_READ | PROT_WRITE,
		     MAP_SHARED | gb_wow64_map_flag(), 0);
	fput(file); /* the mapping has it now */
	gb_uac_restore_if_active();
	return IS_ERR_VALUE(at) ? NULL : (PVOID)(at + mdl->ByteOffset);
}

static PVOID NTAPI nt_MmMapLockedPagesSpecifyCache(PMDL mdl, KPROCESSOR_MODE mode, ULONG cache_type, PVOID wanted,
						   ULONG bugcheck_on_failure, ULONG priority)
{
	PVOID at;

	(void)cache_type;
	(void)bugcheck_on_failure;
	(void)priority;
	if (!mdl)
		return NULL;
	at = mode == UserMode ? map_into_program(mdl, wanted) : gb_nt_mdl_map_kernel(mdl);
	if (!at)
		pr_warn_ratelimited("glassbone: an MDL cannot be mapped: mode %u, %u bytes at %px, flags %#x\n", mode,
				    mdl->ByteCount, mdl->StartVa, (u16)mdl->MdlFlags);
	return at;
}

static PVOID NTAPI nt_MmMapLockedPages(PMDL mdl, KPROCESSOR_MODE mode)
{
	return nt_MmMapLockedPagesSpecifyCache(mdl, mode, 1, NULL, 0, 16);
}

static PVOID NTAPI nt_MmGetSystemAddressForMdlSafe(PMDL mdl, ULONG priority)
{
	return nt_MmMapLockedPagesSpecifyCache(mdl, KernelMode, 1, NULL, 0, priority);
}

static void NTAPI nt_MmUnmapLockedPages(PVOID base, PMDL mdl)
{
	if (!mdl)
		return;
	if (base && !gb_is_kernel_va((unsigned long)base)) {
		if (current->mm)
			vm_munmap((unsigned long)base & PAGE_MASK, page_count_of(mdl) * PAGE_SIZE);
		gb_uac_restore_if_active();
		return;
	}
	unmap_from_kernel(mdl);
}

/* The address that a driver has reserved is only a promise that there will be room. There always is. */
static PVOID NTAPI nt_MmMapLockedPagesWithReservedMapping(PVOID reserved, ULONG tag, PMDL mdl, ULONG cache_type)
{
	(void)reserved;
	(void)tag;
	return nt_MmMapLockedPagesSpecifyCache(mdl, KernelMode, cache_type, NULL, 0, 0);
}

static void NTAPI nt_MmUnmapReservedMapping(PVOID base, ULONG tag, PMDL mdl)
{
	(void)tag;
	nt_MmUnmapLockedPages(base, mdl);
}

/* ---- Pages without an address ---- */

static void give_pages_back(PMDL mdl, unsigned long count)
{
	const ULONG_PTR *numbers = page_numbers(mdl);
	unsigned long i;

	for (i = 0; i < count; i++)
		put_page(pfn_to_page(numbers[i])); /* a program that still has them mapped keeps them */
}

/* Fewer pages than wanted are an answer as well, unless the driver says otherwise. */
static PMDL NTAPI nt_MmAllocatePagesForMdlEx(PHYSICAL_ADDRESS low, PHYSICAL_ADDRESS high, PHYSICAL_ADDRESS skip, SIZE_T bytes,
					     ULONG cache_type, ULONG flags)
{
	const unsigned int order = flags & CONTIGUOUS_CHUNKS ? get_order((unsigned long)skip.QuadPart) : 0;
	const unsigned long count = round_up(DIV_ROUND_UP(bytes, PAGE_SIZE), 1UL << order);
	gfp_t gfp = (flags & NO_WAIT || in_atomic() ? GFP_ATOMIC : GFP_KERNEL) | __GFP_NOWARN;
	unsigned long done, i;
	ULONG_PTR *numbers;
	PMDL mdl;

	(void)low;
	(void)cache_type;
	if (!bytes || bytes > MOST_BYTES || order > LARGEST_ORDER) {
		pr_warn_ratelimited("glassbone: a driver wants %zu bytes of pages in pieces of %u\n", (size_t)bytes, 1U << order);
		return NULL;
	}
	if (!(flags & DONT_ZERO))
		gfp |= __GFP_ZERO;
	if ((u64)high.QuadPart <= LOWEST_4_GB)
		gfp |= __GFP_DMA32;
	mdl = nt_IoAllocateMdl(NULL, (ULONG)(count * PAGE_SIZE), 0, 0, NULL);
	if (!mdl)
		return NULL;
	numbers = page_numbers(mdl);
	for (done = 0; done < count; done += 1UL << order) {
		struct page *page = alloc_pages(gfp, order);

		if (!page)
			break;
		if (order)
			split_page(page, order);
		for (i = 0; i < 1UL << order; i++)
			numbers[done + i] = page_to_pfn(page + i);
	}
	if (!done || (done < count && (flags & FULLY_REQUIRED))) {
		give_pages_back(mdl, done);
		nt_IoFreeMdl(mdl);
		return NULL;
	}
	mdl->ByteCount = (ULONG)(done * PAGE_SIZE);
	mdl->MdlFlags = MDL_PAGES_LOCKED;
	return mdl;
}

static PMDL NTAPI nt_MmAllocatePagesForMdl(PHYSICAL_ADDRESS low, PHYSICAL_ADDRESS high, PHYSICAL_ADDRESS skip, SIZE_T bytes)
{
	return nt_MmAllocatePagesForMdlEx(low, high, skip, bytes, 1, 0);
}

/* Only one memory node is shown to drivers. */
static PMDL NTAPI nt_MmAllocateNodePagesForMdlEx(PHYSICAL_ADDRESS low, PHYSICAL_ADDRESS high, PHYSICAL_ADDRESS skip, SIZE_T bytes,
						 ULONG cache_type, ULONG node, ULONG flags)
{
	(void)node;
	return nt_MmAllocatePagesForMdlEx(low, high, skip, bytes, cache_type, flags);
}

/* The descriptor itself stays, and the driver frees it with ExFreePool. */
static void NTAPI nt_MmFreePagesFromMdl(PMDL mdl)
{
	if (!mdl || !(mdl->MdlFlags & MDL_PAGES_LOCKED) || mdl->StartVa)
		return;
	unmap_from_kernel(mdl);
	give_pages_back(mdl, page_count_of(mdl));
	mdl->MdlFlags = 0;
	mdl->ByteCount = 0;
}

/* ---- For the kernel's own requests ---- */

/* NULL when the caller itself may not use the memory that way */
PMDL gb_nt_lock_buffer(u64 buffer, u32 bytes, bool driver_writes, KPROCESSOR_MODE mode)
{
	PMDL mdl = nt_IoAllocateMdl((PVOID)(uintptr_t)buffer, bytes, 0, 0, NULL);

	if (mdl && !NT_SUCCESS(gb_mdl_lock(mdl, NULL, mode, driver_writes ? IO_WRITE_ACCESS : IO_READ_ACCESS))) {
		nt_IoFreeMdl(mdl);
		return NULL;
	}
	return mdl;
}

/* Memory of the kernel, which is mapped already */
PMDL gb_nt_describe_memory(void *memory, u32 bytes)
{
	PMDL mdl = nt_IoAllocateMdl(memory, bytes, 0, 0, NULL);

	if (mdl)
		nt_MmBuildMdlForNonPagedPool(mdl);
	return mdl;
}

/* Whole pages that belong to somebody else, who keeps them until the descriptor is freed. They have no address. */
PMDL gb_nt_describe_pages(struct page *const *pages, u32 count)
{
	PMDL mdl = nt_IoAllocateMdl(NULL, count * PAGE_SIZE, 0, 0, NULL);
	u32 i;

	if (mdl) {
		for (i = 0; i < count; i++)
			page_numbers(mdl)[i] = page_to_pfn(pages[i]);
		mdl->MdlFlags |= MDL_PAGES_LOCKED;
	}
	return mdl;
}

void gb_nt_free_mdl(PMDL mdl)
{
	nt_MmUnlockPages(mdl);
	nt_IoFreeMdl(mdl);
}

static const struct nt_export_entry exports[] = {
	{ "IoAllocateMdl", (void *)nt_IoAllocateMdl },
	{ "IoFreeMdl", (void *)nt_IoFreeMdl },
	{ "IoBuildPartialMdl", (void *)nt_IoBuildPartialMdl },
	{ "MmSizeOfMdl", (void *)nt_MmSizeOfMdl },
	{ "MmInitializeMdl", (void *)nt_MmInitializeMdl },
	{ "MmCreateMdl", (void *)nt_MmCreateMdl },
	{ "MmProbeAndLockPages", (void *)gb_win64_probe_and_lock },
	{ "MmProbeAndLockProcessPages", (void *)gb_win64_probe_and_lock_process },
	{ "MmUnlockPages", (void *)nt_MmUnlockPages },
	{ "MmBuildMdlForNonPagedPool", (void *)nt_MmBuildMdlForNonPagedPool },
	{ "MmMapLockedPagesSpecifyCache", (void *)nt_MmMapLockedPagesSpecifyCache },
	{ "MmMapLockedPages", (void *)nt_MmMapLockedPages },
	{ "MmGetSystemAddressForMdlSafe", (void *)nt_MmGetSystemAddressForMdlSafe },
	{ "MmUnmapLockedPages", (void *)nt_MmUnmapLockedPages },
	{ "MmMapLockedPagesWithReservedMapping", (void *)nt_MmMapLockedPagesWithReservedMapping },
	{ "MmUnmapReservedMapping", (void *)nt_MmUnmapReservedMapping },
	{ "MmAllocatePagesForMdl", (void *)nt_MmAllocatePagesForMdl },
	{ "MmAllocatePagesForMdlEx", (void *)nt_MmAllocatePagesForMdlEx },
	{ "MmAllocateNodePagesForMdlEx", (void *)nt_MmAllocateNodePagesForMdlEx },
	{ "MmFreePagesFromMdl", (void *)nt_MmFreePagesFromMdl },
};

const struct gb_export_table gb_mdl_export_table = GB_EXPORT_TABLE(exports);
