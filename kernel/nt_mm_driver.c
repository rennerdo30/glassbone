// SPDX-License-Identifier: GPL-2.0-only
/*
 * Memory for drivers: descriptor lists, I/O memory, physical pages, copies between processes.
 */
#include "nt_exports_internal.h"

static ULONG_PTR gb_mm_user_probe_address   = 0x00007FFFFFFF0000ULL;

/* Tracked MDL extension for user-pinned pages */
struct gb_mdl_ext {
	struct list_head list;
	PMDL             mdl;
	struct page    **pages;
	unsigned long    nr_pages;
	void            *vmap_base;
	struct file     *shmem_file;
	size_t           shmem_size;
	bool             user_pinned;
	bool             shmem_backed;
	bool             vmapped;
};

struct gb_alloc_mdl {
	struct list_head list;
	PMDL             mdl;
};

static DEFINE_SPINLOCK(gb_mdl_lock);

static LIST_HEAD(gb_mdl_exts);

static LIST_HEAD(gb_alloc_mdls);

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

PMDL NTAPI nt_IoAllocateMdl(PVOID va,
				   ULONG length,
				   BOOLEAN secondary_buf,
				   BOOLEAN charge_quota,
				   PIRP irp)
{
	PMDL mdl;
	u64 span_bytes = (u64)offset_in_page(va) + (u64)length;
	size_t npages = (size_t)((span_bytes + PAGE_SIZE - 1) / PAGE_SIZE);
	size_t alloc_sz;

	(void)charge_quota;
	if (npages == 0)
		npages = 1;
	if (npages > (256U * 1024U))
		return NULL;
	alloc_sz = sizeof(*mdl) + npages * sizeof(ULONG_PTR);
	mdl = kvzalloc(alloc_sz, in_atomic() ? GFP_ATOMIC : GFP_KERNEL);
	if (!mdl)
		return NULL;

	mdl->Size = (int16_t)min_t(size_t, alloc_sz, 0x7FF8U);
	mdl->StartVa = (PVOID)((unsigned long)va & PAGE_MASK);
	mdl->ByteOffset = (ULONG)offset_in_page(va);
	mdl->ByteCount = length;
	mdl->Process = gb_ps_current_process();
	if (va && gb_is_kernel_va((unsigned long)va)) {
		ULONG_PTR *pfns = (ULONG_PTR *)(mdl + 1);
		size_t i;
		unsigned long base = (unsigned long)va & PAGE_MASK;

		mdl->MappedSystemVa = va;
		mdl->MdlFlags = MDL_MAPPED_TO_SYSTEM_VA | MDL_SOURCE_IS_NONPAGED_POOL;
		for (i = 0; i < npages; i++) {
			void *pg_va = (void *)(base + i * PAGE_SIZE);

			if (is_vmalloc_addr(pg_va))
				pfns[i] = vmalloc_to_pfn(pg_va);
			else if (virt_addr_valid(pg_va))
				pfns[i] = page_to_pfn(virt_to_page(pg_va));
		}
	}
	if (irp && !secondary_buf)
		irp->MdlAddress = mdl;
	{
		struct gb_alloc_mdl *am = kzalloc(sizeof(*am), in_atomic() ? GFP_ATOMIC : GFP_KERNEL);
		unsigned long flags;

		if (am) {
			am->mdl = mdl;
			spin_lock_irqsave(&gb_mdl_lock, flags);
			list_add_tail(&am->list, &gb_alloc_mdls);
			spin_unlock_irqrestore(&gb_mdl_lock, flags);
		}
	}
	return mdl;
}

static struct gb_mdl_ext *gb_mdl_ext_find_locked(PMDL mdl)
{
	struct gb_mdl_ext *ext;

	list_for_each_entry(ext, &gb_mdl_exts, list) {
		if (ext->mdl == mdl)
			return ext;
	}
	return NULL;
}

static void NTAPI nt_MmUnmapLockedPages(PVOID base_addr, PMDL mdl)
{
	struct gb_mdl_ext *ext;
	void *vmap_base = NULL;
	unsigned long flags;

	if (!mdl)
		return;

	/* User-mode MDL unmap (from MmMapLockedPagesSpecifyCache(UserMode)) */
	if (base_addr && !gb_is_kernel_va((unsigned long)base_addr) && current->mm) {
		size_t map_len = PAGE_ALIGN((size_t)mdl->ByteOffset + (size_t)mdl->ByteCount);

		if (map_len > 0) {
			vm_munmap((unsigned long)base_addr & PAGE_MASK, map_len);
			gb_uac_restore_if_active();
		}
		return;
	}

	spin_lock_irqsave(&gb_mdl_lock, flags);
	ext = gb_mdl_ext_find_locked(mdl);
	if (ext && ext->vmapped && !ext->shmem_backed) {
		vmap_base = ext->vmap_base;
		ext->vmap_base = NULL;
		ext->vmapped = false;
	}
	spin_unlock_irqrestore(&gb_mdl_lock, flags);

	if (vmap_base) {
		vunmap(vmap_base);
		mdl->MdlFlags &= ~MDL_MAPPED_TO_SYSTEM_VA;
		mdl->MappedSystemVa = NULL;
	}
}

static void NTAPI nt_MmUnlockPages(PMDL mdl)
{
	struct gb_mdl_ext *ext;
	struct page **pages = NULL;
	unsigned long nr_pages = 0;
	unsigned long flags;

	if (!mdl)
		return;

	nt_MmUnmapLockedPages(mdl->MappedSystemVa, mdl);

	spin_lock_irqsave(&gb_mdl_lock, flags);
	ext = gb_mdl_ext_find_locked(mdl);
	if (ext && ext->user_pinned) {
		pages = ext->pages;
		nr_pages = ext->nr_pages;
		ext->pages = NULL;
		ext->nr_pages = 0;
		ext->user_pinned = false;
	}
	spin_unlock_irqrestore(&gb_mdl_lock, flags);

	if (pages) {
		unpin_user_pages(pages, nr_pages);
		kvfree(pages);
	}
	mdl->MdlFlags &= ~MDL_PAGES_LOCKED;
}

static void gb_mdl_release_shmem(struct gb_mdl_ext *ext)
{
	unsigned long i;

	if (ext->vmapped && ext->vmap_base) {
		vunmap(ext->vmap_base);
		ext->vmap_base = NULL;
		ext->vmapped = false;
	}
	if (ext->shmem_backed && ext->pages) {
		for (i = 0; i < ext->nr_pages; i++)
			if (ext->pages[i])
				put_page(ext->pages[i]);
		kvfree(ext->pages);
		ext->pages = NULL;
		ext->nr_pages = 0;
		ext->shmem_backed = false;
	}
	if (ext->shmem_file) {
		fput(ext->shmem_file);
		ext->shmem_file = NULL;
		ext->shmem_size = 0;
	}
}

void NTAPI nt_IoFreeMdl(PMDL mdl)
{
	struct gb_mdl_ext *ext, *tmp, *found_ext = NULL;
	struct gb_alloc_mdl *am, *am_tmp;
	bool owned = false;
	unsigned long flags;

	if (!mdl)
		return;

	nt_MmUnlockPages(mdl);

	spin_lock_irqsave(&gb_mdl_lock, flags);
	list_for_each_entry_safe(ext, tmp, &gb_mdl_exts, list) {
		if (ext->mdl == mdl) {
			list_del(&ext->list);
			found_ext = ext;
			break;
		}
	}
	list_for_each_entry_safe(am, am_tmp, &gb_alloc_mdls, list) {
		if (am->mdl == mdl) {
			list_del(&am->list);
			kfree(am);
			owned = true;
			break;
		}
	}
	spin_unlock_irqrestore(&gb_mdl_lock, flags);
	if (found_ext) {
		gb_mdl_release_shmem(found_ext);
		kfree(found_ext);
	}
	if (owned)
		kvfree(mdl);
}

static void gb_mdl_probe_and_lock_for_process(PMDL mdl,
					      PEPROCESS target_proc,
					      KPROCESSOR_MODE access_mode,
					      ULONG operation)
{
	unsigned long start_va;
	unsigned long nr_pages, i;
	struct page **pages;
	struct gb_mdl_ext *ext;
	unsigned int gup_flags;
	int pinned;
	unsigned long flags;

	(void)access_mode;
	if (!mdl || mdl->ByteCount == 0)
		return;

	start_va = (unsigned long)mdl->StartVa;
	if (gb_is_kernel_va(start_va)) {
		nr_pages = (mdl->ByteOffset + mdl->ByteCount + PAGE_SIZE - 1) / PAGE_SIZE;
		if (mdl->Size >= (int16_t)(sizeof(MDL) + nr_pages * sizeof(ULONG_PTR))) {
			ULONG_PTR *pfns = (ULONG_PTR *)(mdl + 1);

			for (i = 0; i < nr_pages; i++) {
				void *pg_va = (void *)(start_va + i * PAGE_SIZE);

				if (is_vmalloc_addr(pg_va))
					pfns[i] = vmalloc_to_pfn(pg_va);
				else if (virt_addr_valid(pg_va))
					pfns[i] = page_to_pfn(virt_to_page(pg_va));
			}
		}
		mdl->MdlFlags |= MDL_PAGES_LOCKED;
		return;
	}

	nr_pages = (mdl->ByteOffset + mdl->ByteCount + PAGE_SIZE - 1) / PAGE_SIZE;
	if (nr_pages == 0 || nr_pages > 65536)
		return;

	pages = kvcalloc(nr_pages, sizeof(*pages), GFP_KERNEL);
	if (!pages)
		return;

	gup_flags = (operation == 0) ? 0 : FOLL_WRITE;
	{
		struct task_struct *remote = NULL;
		struct mm_struct *target_mm = NULL;

		if (target_proc && target_proc != gb_ps_current_process())
			remote = gb_ps_get_task(target_proc);
		if (!remote)
			remote = gb_get_attached_task();
		if (remote) {
			target_mm = get_task_mm(remote);
			put_task_struct(remote);
		}
		if (target_mm && target_mm != current->mm) {
			mmap_read_lock(target_mm);
			pinned = (int)pin_user_pages_remote(target_mm, start_va, nr_pages,
							     gup_flags, pages, NULL);
			mmap_read_unlock(target_mm);
		} else {
			pinned = pin_user_pages_fast(start_va, (int)nr_pages, gup_flags, pages);
		}
		if (target_mm)
			mmput(target_mm);
	}
	if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: MmProbeAndLockPages(va=%#lx nr=%lu op=%u) -> pinned=%d\n",
			start_va, nr_pages, operation, pinned);
	if (pinned != (int)nr_pages) {
		if (pinned > 0)
			unpin_user_pages(pages, (unsigned long)pinned);
		kvfree(pages);
		return;
	}

	ext = kzalloc(sizeof(*ext), GFP_KERNEL);
	if (!ext) {
		unpin_user_pages(pages, nr_pages);
		kvfree(pages);
		return;
	}

	ext->mdl = mdl;
	ext->pages = pages;
	ext->nr_pages = nr_pages;
	ext->user_pinned = true;

	/* Populate PFN array after MDL header so drivers & partial MDLs see real PFNs */
	if (mdl->Size >= (int16_t)(sizeof(MDL) + nr_pages * sizeof(ULONG_PTR))) {
		ULONG_PTR *pfns = (ULONG_PTR *)(mdl + 1);

		for (i = 0; i < nr_pages; i++)
			pfns[i] = page_to_pfn(pages[i]);
	}
	if (target_proc)
		mdl->Process = target_proc;

	spin_lock_irqsave(&gb_mdl_lock, flags);
	list_add(&ext->list, &gb_mdl_exts);
	spin_unlock_irqrestore(&gb_mdl_lock, flags);

	mdl->MdlFlags |= MDL_PAGES_LOCKED;
}

static void NTAPI nt_MmProbeAndLockPages(PMDL mdl,
					 KPROCESSOR_MODE access_mode,
					 ULONG operation)
{
	gb_mdl_probe_and_lock_for_process(mdl, NULL, access_mode, operation);
}

struct gb_mdl_umap_ctx {
	struct page **pages;
	unsigned long nr_pages;
};

static int gb_mdl_umap_mmap(struct file *filp, struct vm_area_struct *vma)
{
	struct gb_mdl_umap_ctx *ctx = filp->private_data;
	unsigned long npages, i;
	unsigned long addr;

	if (!ctx || !ctx->pages || !ctx->nr_pages)
		return -EINVAL;
	npages = vma_pages(vma);
	if (vma->vm_pgoff + npages > ctx->nr_pages)
		return -EINVAL;
	vm_flags_set(vma, VM_DONTEXPAND | VM_DONTDUMP);
	addr = vma->vm_start;
	for (i = 0; i < npages; i++) {
		int rc = remap_pfn_range(vma, addr, page_to_pfn(ctx->pages[vma->vm_pgoff + i]),
					 PAGE_SIZE, vma->vm_page_prot);

		if (rc)
			return rc;
		addr += PAGE_SIZE;
	}
	return 0;
}

static int gb_mdl_umap_release(struct inode *inode, struct file *filp)
{
	struct gb_mdl_umap_ctx *ctx = filp->private_data;
	unsigned long i;

	(void)inode;
	if (ctx) {
		if (ctx->pages) {
			for (i = 0; i < ctx->nr_pages; i++)
				if (ctx->pages[i])
					put_page(ctx->pages[i]);
			kvfree(ctx->pages);
		}
		kfree(ctx);
	}
	return 0;
}

static const struct file_operations gb_mdl_umap_fops = {
	.owner   = THIS_MODULE,
	.mmap    = gb_mdl_umap_mmap,
	.release = gb_mdl_umap_release,
};

/* Maps an arbitrary array of physical pages zero-copy into current->mm. */
static PVOID gb_mdl_map_pages_to_user(struct page *const *src_pages,
				      unsigned long nr_pages,
				      unsigned long byte_offset,
				      unsigned long hint)
{
	struct gb_mdl_umap_ctx *ctx;
	struct file *filp;
	unsigned long i, uva;

	if (!src_pages || nr_pages == 0 || !current->mm)
		return NULL;
	ctx = kzalloc(sizeof(*ctx), GFP_KERNEL);
	if (!ctx)
		return NULL;
	ctx->pages = kvcalloc(nr_pages, sizeof(*ctx->pages), GFP_KERNEL);
	if (!ctx->pages) {
		kfree(ctx);
		return NULL;
	}
	ctx->nr_pages = nr_pages;
	for (i = 0; i < nr_pages; i++) {
		get_page(src_pages[i]);
		ctx->pages[i] = src_pages[i];
	}
	filp = anon_inode_getfile("gb_mdl_map", &gb_mdl_umap_fops, ctx, O_RDWR);
	if (IS_ERR(filp)) {
		for (i = 0; i < nr_pages; i++)
			put_page(ctx->pages[i]);
		kvfree(ctx->pages);
		kfree(ctx);
		return NULL;
	}
	uva = vm_mmap(filp, hint, nr_pages * PAGE_SIZE,
		      PROT_READ | PROT_WRITE, MAP_SHARED | gb_wow64_map_flag(), 0);
	fput(filp);
	gb_uac_restore_if_active();
	if (IS_ERR_VALUE(uva))
		return NULL;
	return (PVOID)(uva + byte_offset);
}

static PVOID NTAPI nt_MmMapLockedPagesSpecifyCache(PMDL mdl,
						   KPROCESSOR_MODE access_mode,
						   ULONG cache_type,
						   PVOID requested_addr,
						   ULONG bugcheck_on_fail,
						   ULONG priority)
{
	struct gb_mdl_ext *ext;
	struct page **pages = NULL;
	unsigned long nr_pages = 0;
	struct file *shmem_f = NULL;
	size_t shmem_sz = 0;
	void *mapped;
	unsigned long flags;

	(void)cache_type;
	(void)bugcheck_on_fail;
	(void)priority;

	if (!mdl)
		return NULL;

	/* UserMode mapping (e.g. dxgmms2 Lock / WARP / cross-process shared surfaces) */
	if (access_mode == UserMode && current->mm) {
		unsigned long hint = (unsigned long)requested_addr & PAGE_MASK;
		unsigned long uva;
		unsigned long mdl_nr = (mdl->ByteOffset + mdl->ByteCount + PAGE_SIZE - 1) / PAGE_SIZE;

		spin_lock_irqsave(&gb_mdl_lock, flags);
		ext = gb_mdl_ext_find_locked(mdl);
		if (ext && ext->shmem_file && ext->shmem_size > 0) {
			shmem_f = get_file(ext->shmem_file);
			shmem_sz = ext->shmem_size;
		} else if (ext && ext->pages && ext->nr_pages > 0) {
			pages = ext->pages;
			nr_pages = ext->nr_pages;
		}
		spin_unlock_irqrestore(&gb_mdl_lock, flags);

		if (shmem_f) {
			uva = vm_mmap(shmem_f, hint, shmem_sz,
				      PROT_READ | PROT_WRITE, MAP_SHARED | gb_wow64_map_flag(), 0);
			fput(shmem_f);
			gb_uac_restore_if_active();
			if (!IS_ERR_VALUE(uva))
				return (PVOID)(uva + mdl->ByteOffset);
			pr_warn_ratelimited("glassbone: MmMapLockedPagesSpecifyCache(UserMode) shmem vm_mmap failed rc=%ld sz=%zu\n",
					    (long)uva, shmem_sz);
			return NULL;
		}

		/* Cross-process or same-process user-pinned MDL: zero-copy physical page remap */
		if (pages && nr_pages > 0) {
			PVOID ret = gb_mdl_map_pages_to_user(pages, nr_pages, mdl->ByteOffset, hint);

			if (ret)
				return ret;
		}

		/* Recover physical pages from MDL PFN array (partial MDLs, sub-MDLs, nonpaged pool) */
		if (mdl_nr > 0 && mdl_nr <= 65536) {
			struct page **pfn_pages = kvcalloc(mdl_nr, sizeof(*pfn_pages), GFP_KERNEL);

			if (pfn_pages) {
				bool ok = true;
				unsigned long i;
				ULONG_PTR *pfns = (ULONG_PTR *)(mdl + 1);
				bool has_pfn_slots = (mdl->Size >= (int16_t)(sizeof(MDL) + mdl_nr * sizeof(ULONG_PTR)));

				for (i = 0; i < mdl_nr; i++) {
					struct page *pg = NULL;

					if (has_pfn_slots && pfns[i] && pfn_valid(pfns[i])) {
						pg = pfn_to_page(pfns[i]);
					} else if (mdl->StartVa && gb_is_kernel_va((unsigned long)mdl->StartVa)) {
						void *kva = (u8 *)mdl->StartVa + i * PAGE_SIZE;

						if (is_vmalloc_addr(kva))
							pg = vmalloc_to_page(kva);
						else if (virt_addr_valid(kva))
							pg = virt_to_page(kva);
					}
					if (!pg) {
						ok = false;
						break;
					}
					pfn_pages[i] = pg;
				}
				if (ok) {
					PVOID ret = gb_mdl_map_pages_to_user(pfn_pages, mdl_nr,
									     mdl->ByteOffset, hint);
					kvfree(pfn_pages);
					if (ret)
						return ret;
				} else {
					kvfree(pfn_pages);
				}
			}
		}

		/* Same-process user VA fallback */
		if (mdl->StartVa && !gb_is_kernel_va((unsigned long)mdl->StartVa) &&
		    (!mdl->Process || mdl->Process == gb_ps_current_process()))
			return (u8 *)mdl->StartVa + mdl->ByteOffset;

		pr_warn_ratelimited("glassbone: MmMapLockedPagesSpecifyCache(UserMode) -> NULL mdl=%px va=%px len=%u flags=0x%x size=%d\n",
				    mdl, mdl->StartVa, mdl->ByteCount, mdl->MdlFlags, (int)mdl->Size);
		return NULL;
	}

	if (mdl->MdlFlags & MDL_MAPPED_TO_SYSTEM_VA)
		return mdl->MappedSystemVa;

	if (gb_is_kernel_va((unsigned long)mdl->StartVa)) {
		mdl->MappedSystemVa = (u8 *)mdl->StartVa + mdl->ByteOffset;
		mdl->MdlFlags |= MDL_MAPPED_TO_SYSTEM_VA;
		return mdl->MappedSystemVa;
	}

	spin_lock_irqsave(&gb_mdl_lock, flags);
	ext = gb_mdl_ext_find_locked(mdl);
	if (ext && ext->pages && ext->nr_pages > 0) {
		pages = ext->pages;
		nr_pages = ext->nr_pages;
	}
	spin_unlock_irqrestore(&gb_mdl_lock, flags);

	if (!pages || nr_pages == 0) {
		unsigned long mdl_nr = (mdl->ByteOffset + mdl->ByteCount + PAGE_SIZE - 1) / PAGE_SIZE;

		if (mdl_nr > 0 && mdl_nr <= 65536 &&
		    mdl->Size >= (int16_t)(sizeof(MDL) + mdl_nr * sizeof(ULONG_PTR))) {
			struct page **pfn_pages = kvcalloc(mdl_nr, sizeof(*pfn_pages), GFP_KERNEL);

			if (pfn_pages) {
				const ULONG_PTR *pfns = (const ULONG_PTR *)(mdl + 1);
				unsigned long i;
				bool ok = true;

				for (i = 0; i < mdl_nr; i++) {
					if (!pfns[i] || !pfn_valid(pfns[i])) {
						ok = false;
						break;
					}
					pfn_pages[i] = pfn_to_page(pfns[i]);
				}
				if (ok) {
					mapped = vmap(pfn_pages, (unsigned int)mdl_nr, VM_MAP, PAGE_KERNEL);
					kvfree(pfn_pages);
					if (mapped) {
						struct gb_mdl_ext *new_ext = kzalloc(sizeof(*new_ext), GFP_KERNEL);

						if (new_ext) {
							new_ext->mdl = mdl;
							new_ext->vmap_base = mapped;
							new_ext->vmapped = true;
							spin_lock_irqsave(&gb_mdl_lock, flags);
							list_add(&new_ext->list, &gb_mdl_exts);
							spin_unlock_irqrestore(&gb_mdl_lock, flags);
						}
						mdl->MappedSystemVa = (u8 *)mapped + mdl->ByteOffset;
						mdl->MdlFlags |= MDL_MAPPED_TO_SYSTEM_VA;
						return mdl->MappedSystemVa;
					}
				} else {
					kvfree(pfn_pages);
				}
			}
		}
		return NULL;
	}

	mapped = vmap(pages, (unsigned int)nr_pages, VM_MAP, PAGE_KERNEL);
	if (!mapped)
		return NULL;

	spin_lock_irqsave(&gb_mdl_lock, flags);
	ext = gb_mdl_ext_find_locked(mdl);
	if (ext) {
		ext->vmap_base = mapped;
		ext->vmapped = true;
	}
	spin_unlock_irqrestore(&gb_mdl_lock, flags);

	mdl->MappedSystemVa = (u8 *)mapped + mdl->ByteOffset;
	mdl->MdlFlags |= MDL_MAPPED_TO_SYSTEM_VA;
	return mdl->MappedSystemVa;
}

PVOID gb_nt_mdl_map_kernel(PMDL mdl)
{
	return nt_MmMapLockedPagesSpecifyCache(mdl, KernelMode, 1, NULL, 0, 16);
}

/* NULL when the program itself may not use the memory that way */
PMDL gb_nt_lock_program_buffer(u64 buffer, u32 bytes, bool driver_writes)
{
	const ULONG io_read_access = 0, io_modify_access = 2;
	PMDL mdl;

	if (!access_ok(u64_to_user_ptr(buffer), bytes))
		return NULL;
	mdl = nt_IoAllocateMdl((PVOID)(uintptr_t)buffer, bytes, 0, 0, NULL);
	if (!mdl)
		return NULL;
	nt_MmProbeAndLockPages(mdl, UserMode, driver_writes ? io_modify_access : io_read_access);
	if (mdl->MdlFlags & MDL_PAGES_LOCKED)
		return mdl;
	nt_IoFreeMdl(mdl);
	return NULL;
}

PMDL gb_nt_describe_memory(void *memory, u32 bytes)
{
	return nt_IoAllocateMdl(memory, bytes, 0, 0, NULL); /* kernel memory is mapped already */
}

void gb_nt_free_mdl(PMDL mdl)
{
	nt_IoFreeMdl(mdl);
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

static void NTAPI nt_MmBuildMdlForNonPagedPool(PMDL mdl)
{
	unsigned long nr_pages, i;

	if (!mdl)
		return;
	mdl->MappedSystemVa = (u8 *)mdl->StartVa + mdl->ByteOffset;
	mdl->MdlFlags |= MDL_SOURCE_IS_NONPAGED_POOL | MDL_MAPPED_TO_SYSTEM_VA;
	if (mdl->StartVa && gb_is_kernel_va((unsigned long)mdl->StartVa) && mdl->ByteCount > 0) {
		nr_pages = (mdl->ByteOffset + mdl->ByteCount + PAGE_SIZE - 1) / PAGE_SIZE;
		if (mdl->Size >= (int16_t)(sizeof(MDL) + nr_pages * sizeof(ULONG_PTR))) {
			ULONG_PTR *pfns = (ULONG_PTR *)(mdl + 1);

			for (i = 0; i < nr_pages; i++) {
				void *kva = (u8 *)mdl->StartVa + i * PAGE_SIZE;

				if (is_vmalloc_addr(kva))
					pfns[i] = vmalloc_to_pfn(kva);
				else if (virt_addr_valid(kva))
					pfns[i] = page_to_pfn(virt_to_page(kva));
			}
		}
	}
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

static void NTAPI nt_IoBuildPartialMdl(PMDL src_mdl, PMDL dst_mdl,
				       PVOID va, ULONG length)
{
	int16_t orig_size;
	unsigned long dst_len, dst_pages, src_pages, page_delta;

	if (!src_mdl || !dst_mdl)
		return;
	orig_size = dst_mdl->Size;
	memset(dst_mdl, 0, sizeof(*dst_mdl));
	dst_len = length ? length : src_mdl->ByteCount;
	dst_mdl->Process = src_mdl->Process;
	dst_mdl->StartVa = (PVOID)((unsigned long)va & PAGE_MASK);
	dst_mdl->ByteOffset = (ULONG)offset_in_page(va);
	dst_mdl->ByteCount = (ULONG)dst_len;
	dst_pages = (dst_mdl->ByteOffset + dst_mdl->ByteCount + PAGE_SIZE - 1) / PAGE_SIZE;
	src_pages = (src_mdl->ByteOffset + src_mdl->ByteCount + PAGE_SIZE - 1) / PAGE_SIZE;
	dst_mdl->Size = (orig_size >= (int16_t)(sizeof(*dst_mdl) + dst_pages * sizeof(ULONG_PTR)))
			? orig_size : (int16_t)sizeof(*dst_mdl);
	dst_mdl->MdlFlags = MDL_PARTIAL | (src_mdl->MdlFlags & MDL_PAGES_LOCKED);
	if (src_mdl->MappedSystemVa) {
		unsigned long src_base = (unsigned long)src_mdl->StartVa + src_mdl->ByteOffset;
		unsigned long delta = ((unsigned long)va >= src_base) ? ((unsigned long)va - src_base) : 0;

		dst_mdl->MappedSystemVa = (u8 *)src_mdl->MappedSystemVa + delta;
		dst_mdl->MdlFlags |= MDL_PARTIAL_HAS_BEEN_MAPPED | MDL_MAPPED_TO_SYSTEM_VA;
	}
	/* Slice source PFN array into destination MDL when both have PFN slots */
	if (dst_pages > 0 &&
	    dst_mdl->Size >= (int16_t)(sizeof(MDL) + dst_pages * sizeof(ULONG_PTR)) &&
	    src_mdl->Size >= (int16_t)(sizeof(MDL) + src_pages * sizeof(ULONG_PTR))) {
		unsigned long src_va_pg = (unsigned long)src_mdl->StartVa & PAGE_MASK;
		unsigned long dst_va_pg = (unsigned long)va & PAGE_MASK;

		page_delta = (dst_va_pg >= src_va_pg) ? ((dst_va_pg - src_va_pg) / PAGE_SIZE) : 0;
		if (page_delta + dst_pages <= src_pages) {
			const ULONG_PTR *src_pfns = (const ULONG_PTR *)(src_mdl + 1);
			ULONG_PTR *dst_pfns = (ULONG_PTR *)(dst_mdl + 1);

			memcpy(dst_pfns, src_pfns + page_delta, dst_pages * sizeof(ULONG_PTR));
		}
	}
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

static PVOID NTAPI nt_MmGetSystemAddressForMdlSafe(PMDL mdl, ULONG priority)
{
	(void)priority;
	if (!mdl)
		return NULL;
	if (mdl->MappedSystemVa)
		return mdl->MappedSystemVa;
	if (mdl->StartVa)
		return (u8 *)mdl->StartVa + mdl->ByteOffset;
	return NULL;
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

#if LINUX_VERSION_CODE >= KERNEL_VERSION(7, 0, 0)
static inline struct file *gb_exp_shmem_setup(const char *name, loff_t size)
{
	vma_flags_t flags = { };

	return shmem_file_setup(name, size, flags);
}
#else
static inline struct file *gb_exp_shmem_setup(const char *name, loff_t size)
{
	return shmem_file_setup(name, size, 0);
}
#endif

static PMDL NTAPI nt_MmAllocatePagesForMdlEx(PHYSICAL_ADDRESS low,
					     PHYSICAL_ADDRESS high,
					     PHYSICAL_ADDRESS skip,
					     SIZE_T total_bytes,
					     ULONG cache_type,
					     ULONG flags);

static PMDL NTAPI nt_MmAllocatePagesForMdl(PHYSICAL_ADDRESS low,
					   PHYSICAL_ADDRESS high,
					   PHYSICAL_ADDRESS skip,
					   SIZE_T total_bytes)
{
	return nt_MmAllocatePagesForMdlEx(low, high, skip, total_bytes, 1, 0);
}

/* Only one memory node is shown to drivers. */
static PMDL NTAPI nt_MmAllocateNodePagesForMdlEx(LARGE_INTEGER low, LARGE_INTEGER high, LARGE_INTEGER skip, SIZE_T bytes,
						 ULONG cache_type, ULONG node, ULONG flags)
{
	(void)node;
	return nt_MmAllocatePagesForMdlEx(low, high, skip, bytes, cache_type, flags);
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

static PMDL NTAPI nt_MmAllocatePagesForMdlEx(PHYSICAL_ADDRESS low,
					     PHYSICAL_ADDRESS high,
					     PHYSICAL_ADDRESS skip,
					     SIZE_T total_bytes,
					     ULONG cache_type,
					     ULONG flags)
{
	size_t aligned_sz;
	unsigned long nr_pages, i;
	struct file *shmem_f;
	struct page **pages;
	void *vmap_va;
	PMDL mdl;
	struct gb_mdl_ext *ext;
	unsigned long irqf;

	(void)low;
	(void)high;
	(void)skip;
	(void)cache_type;
	(void)flags;
	if (total_bytes == 0 || total_bytes > (1024UL * 1024UL * 1024UL)) {
		pr_warn_ratelimited("glassbone: MmAllocatePagesForMdlEx rejected total_bytes=%zu\n",
				    (size_t)total_bytes);
		return NULL;
	}

	aligned_sz = PAGE_ALIGN(total_bytes);
	nr_pages = aligned_sz >> PAGE_SHIFT;
	shmem_f = gb_exp_shmem_setup("gb_mdl_pages", aligned_sz);
	if (IS_ERR(shmem_f))
		return NULL;

	pages = kvcalloc(nr_pages, sizeof(*pages), GFP_KERNEL);
	if (!pages) {
		fput(shmem_f);
		return NULL;
	}
	for (i = 0; i < nr_pages; i++) {
		struct page *pg = shmem_read_mapping_page(file_inode(shmem_f)->i_mapping, i);

		if (IS_ERR(pg)) {
			while (i-- > 0)
				put_page(pages[i]);
			kvfree(pages);
			fput(shmem_f);
			return NULL;
		}
		pages[i] = pg;
	}

	vmap_va = vmap(pages, (unsigned int)nr_pages, VM_MAP, PAGE_KERNEL);
	if (!vmap_va) {
		for (i = 0; i < nr_pages; i++)
			put_page(pages[i]);
		kvfree(pages);
		fput(shmem_f);
		return NULL;
	}

	mdl = nt_IoAllocateMdl(vmap_va, (ULONG)aligned_sz, 0, 0, NULL);
	if (!mdl) {
		vunmap(vmap_va);
		for (i = 0; i < nr_pages; i++)
			put_page(pages[i]);
		kvfree(pages);
		fput(shmem_f);
		return NULL;
	}
	/* Populate exact PFN array after MDL header */
	{
		ULONG_PTR *pfns = (ULONG_PTR *)(mdl + 1);

		for (i = 0; i < nr_pages; i++)
			pfns[i] = page_to_pfn(pages[i]);
	}
	mdl->Process = NULL;
	mdl->MappedSystemVa = vmap_va;
	mdl->MdlFlags = MDL_MAPPED_TO_SYSTEM_VA | MDL_PAGES_LOCKED;

	ext = kzalloc(sizeof(*ext), GFP_KERNEL);
	if (!ext) {
		nt_IoFreeMdl(mdl);
		vunmap(vmap_va);
		for (i = 0; i < nr_pages; i++)
			put_page(pages[i]);
		kvfree(pages);
		fput(shmem_f);
		return NULL;
	}
	ext->mdl = mdl;
	ext->pages = pages;
	ext->nr_pages = nr_pages;
	ext->vmap_base = vmap_va;
	ext->shmem_file = shmem_f;
	ext->shmem_size = aligned_sz;
	ext->shmem_backed = true;
	ext->vmapped = true;

	spin_lock_irqsave(&gb_mdl_lock, irqf);
	list_add(&ext->list, &gb_mdl_exts);
	spin_unlock_irqrestore(&gb_mdl_lock, irqf);
	gb_trace_vmalloc_event("MmAllocPagesMdl", vmap_va, (u64)aligned_sz, 0,
			       __builtin_return_address(0));
	return mdl;
}

static void NTAPI nt_MmFreePagesFromMdl(PMDL mdl)
{
	struct gb_mdl_ext *ext, *tmp, *found = NULL;
	unsigned long flags;

	if (!mdl)
		return;
	spin_lock_irqsave(&gb_mdl_lock, flags);
	list_for_each_entry_safe(ext, tmp, &gb_mdl_exts, list) {
		if (ext->mdl == mdl && ext->shmem_backed) {
			list_del(&ext->list);
			found = ext;
			break;
		}
	}
	spin_unlock_irqrestore(&gb_mdl_lock, flags);
	if (found) {
		gb_mdl_release_shmem(found);
		kfree(found);
		mdl->StartVa = NULL;
		mdl->MappedSystemVa = NULL;
		mdl->MdlFlags &= ~(MDL_MAPPED_TO_SYSTEM_VA | MDL_PAGES_LOCKED);
		return;
	}
	if (mdl->StartVa) {
		nt_ExFreePool((u8 *)mdl->StartVa + mdl->ByteOffset);
		mdl->StartVa = NULL;
		mdl->MappedSystemVa = NULL;
	}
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

static SIZE_T NTAPI nt_MmSizeOfMdl(PVOID base, SIZE_T len)
{
	uintptr_t start = (uintptr_t)base & ~(uintptr_t)(PAGE_SIZE - 1);
	uintptr_t end = ((uintptr_t)base + len + PAGE_SIZE - 1) & ~(uintptr_t)(PAGE_SIZE - 1);
	SIZE_T npages = (end > start) ? ((end - start) / PAGE_SIZE) : 1;

	return sizeof(MDL) + npages * sizeof(ULONG_PTR);
}

static void NTAPI nt_MmInitializeMdl(PMDL mdl, PVOID base, SIZE_T len)
{
	if (!mdl)
		return;
	memset(mdl, 0, sizeof(*mdl));
	mdl->Size = (int16_t)nt_MmSizeOfMdl(base, len);
	mdl->StartVa = (PVOID)((uintptr_t)base & ~(uintptr_t)(PAGE_SIZE - 1));
	mdl->ByteOffset = (ULONG)((uintptr_t)base & (PAGE_SIZE - 1));
	mdl->ByteCount = (ULONG)len;
	mdl->MappedSystemVa = base;
}

static PMDL NTAPI nt_MmCreateMdl(PMDL mem_desc, PVOID base, SIZE_T len)
{
	if (mem_desc) {
		nt_MmInitializeMdl(mem_desc, base, len);
		return mem_desc;
	}
	return nt_IoAllocateMdl(base, (ULONG)len, 0, 0, NULL);
}

static PVOID NTAPI nt_MmMapLockedPages(PMDL mdl, KPROCESSOR_MODE mode)
{
	return nt_MmMapLockedPagesSpecifyCache(mdl, mode, 1, NULL, 0, 16);
}

static void NTAPI nt_MmProbeAndLockProcessPages(PMDL mdl, PEPROCESS proc,
						KPROCESSOR_MODE mode, ULONG op)
{
	gb_mdl_probe_and_lock_for_process(mdl, proc, mode, op);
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

static PVOID NTAPI nt_MmMapLockedPagesWithReservedMapping(PVOID map_addr, ULONG tag,
							  PMDL mdl, ULONG cache_type)
{
	(void)tag;
	(void)cache_type;
	if (mdl && mdl->MappedSystemVa)
		return mdl->MappedSystemVa;
	return map_addr;
}

static void NTAPI nt_MmUnmapReservedMapping(PVOID base, ULONG tag, PMDL mdl)
{
	(void)base;
	(void)tag;
	(void)mdl;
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

void gb_mdl_exit(void)
{
	struct gb_alloc_mdl *am, *am_next;
	struct gb_mdl_ext *me, *next;
	LIST_HEAD(allocated);
	LIST_HEAD(exts);
	unsigned long flags;

	spin_lock_irqsave(&gb_mdl_lock, flags);
	list_splice_init(&gb_mdl_exts, &exts);
	list_splice_init(&gb_alloc_mdls, &allocated);
	spin_unlock_irqrestore(&gb_mdl_lock, flags);
	list_for_each_entry_safe(me, next, &exts, list) {
		list_del(&me->list);
		if (me->shmem_backed) {
			gb_mdl_release_shmem(me);
		} else {
			if (me->vmapped && me->vmap_base)
				vunmap(me->vmap_base);
			if (me->user_pinned && me->pages) {
				unpin_user_pages(me->pages, me->nr_pages);
				kvfree(me->pages);
			}
		}
		kfree(me);
	}
	list_for_each_entry_safe(am, am_next, &allocated, list) {
		list_del(&am->list);
		kvfree(am->mdl);
		kfree(am);
	}
}

static const struct nt_export_entry exports[] = {
	{ "MmCopyVirtualMemory", (void *)nt_MmCopyVirtualMemory },
	{ "MmCopyMemory", (void *)nt_MmCopyMemory },
	{ "MmIsAddressValid", (void *)nt_MmIsAddressValid },
	{ "MmGetSystemRoutineAddress", (void *)nt_MmGetSystemRoutineAddress },
	{ "MmGetPhysicalAddress", (void *)nt_MmGetPhysicalAddress },
	{ "MmMapIoSpace", (void *)nt_MmMapIoSpace },
	{ "MmUnmapIoSpace", (void *)nt_MmUnmapIoSpace },
	{ "IoAllocateMdl", (void *)nt_IoAllocateMdl },
	{ "IoFreeMdl", (void *)nt_IoFreeMdl },
	{ "MmProbeAndLockPages", (void *)nt_MmProbeAndLockPages },
	{ "MmUnlockPages", (void *)nt_MmUnlockPages },
	{ "MmMapLockedPagesSpecifyCache", (void *)nt_MmMapLockedPagesSpecifyCache },
	{ "MmUnmapLockedPages", (void *)nt_MmUnmapLockedPages },
	{ "MmUserProbeAddress", (void *)&gb_mm_user_probe_address },
	{ "ProbeForRead", (void *)gb_win64_probe_for_read },
	{ "ProbeForWrite", (void *)gb_win64_probe_for_write },
	{ "MmBuildMdlForNonPagedPool", (void *)nt_MmBuildMdlForNonPagedPool },
	{ "MmMapIoSpaceEx", (void *)nt_MmMapIoSpaceEx },
	{ "MmLockPagableDataSection", (void *)nt_MmLockPagableDataSection },
	{ "MmUnlockPagableImageSection", (void *)nt_MmUnlockPagableImageSection },
	{ "MmPageEntireDriver", (void *)nt_MmPageEntireDriver },
	{ "MmResetDriverPaging", (void *)nt_MmResetDriverPaging },
	{ "IoBuildPartialMdl", (void *)nt_IoBuildPartialMdl },
	{ "MmIsNonPagedSystemAddressValid", (void *)nt_MmIsNonPagedSystemAddressValid },
	{ "MmGetVirtualForPhysical", (void *)nt_MmGetVirtualForPhysical },
	{ "MmGetSystemAddressForMdlSafe", (void *)nt_MmGetSystemAddressForMdlSafe },
	{ "MmAllocateContiguousMemory", (void *)nt_MmAllocateContiguousMemory },
	{ "MmAllocateContiguousMemorySpecifyCache", (void *)nt_MmAllocateContiguousMemorySpecifyCache },
	{ "MmAllocateContiguousNodeMemory", (void *)nt_MmAllocateContiguousNodeMemory },
	{ "MmFreeContiguousMemory", (void *)nt_MmFreeContiguousMemory },
	{ "MmFreeContiguousMemorySpecifyCache", (void *)nt_MmFreeContiguousMemorySpecifyCache },
	{ "MmIsIoSpaceActive", (void *)nt_MmIsIoSpaceActive },
	{ "MmAllocateNonCachedMemory", (void *)nt_MmAllocateNonCachedMemory },
	{ "MmFreeNonCachedMemory", (void *)nt_MmFreeNonCachedMemory },
	{ "MmAllocatePagesForMdl", (void *)nt_MmAllocatePagesForMdl },
	{ "MmAllocatePagesForMdlEx", (void *)nt_MmAllocatePagesForMdlEx },
	{ "MmAllocateNodePagesForMdlEx", (void *)nt_MmAllocateNodePagesForMdlEx },
	{ "MmFreePagesFromMdl", (void *)nt_MmFreePagesFromMdl },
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
	{ "MmSizeOfMdl", (void *)nt_MmSizeOfMdl },
	{ "MmInitializeMdl", (void *)nt_MmInitializeMdl },
	{ "MmCreateMdl", (void *)nt_MmCreateMdl },
	{ "MmMapLockedPages", (void *)nt_MmMapLockedPages },
	{ "MmProbeAndLockProcessPages", (void *)nt_MmProbeAndLockProcessPages },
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
	{ "MmMapLockedPagesWithReservedMapping", (void *)nt_MmMapLockedPagesWithReservedMapping },
	{ "MmUnmapReservedMapping", (void *)nt_MmUnmapReservedMapping },
	{ "MmProtectDriverSection", (void *)nt_MmProtectDriverSection },
	{ "KeFlushEntireTb", (void *)nt_KeFlushEntireTb },
	{ "KeInvalidateRangeAllCaches", (void *)nt_KeInvalidateRangeAllCaches },
	{ "MmAllocateIndependentPages", (void *)nt_MmAllocateIndependentPages },
	{ "MmFreeIndependentPages", (void *)nt_MmFreeIndependentPages },
	{ "MmSetPageProtection", (void *)nt_MmSetPageProtection },
	{ "MmQueryWorkingSetInformation", (void *)nt_MmQueryWorkingSetInformation },
};

const struct gb_export_table gb_mm_driver_export_table = GB_EXPORT_TABLE(exports);
