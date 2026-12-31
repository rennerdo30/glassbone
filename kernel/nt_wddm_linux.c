// SPDX-License-Identifier: GPL-2.0-only
/*
 * Pictures in the memory of Linux' graphics driver.
 *
 * Direct3D programs draw with Linux' Vulkan driver, so their pictures are its memory. Windows still has to know each picture
 * that more than one program uses, or that goes to the screen: it decides who may open it and when it is shown. For that the
 * user-mode driver creates an allocation of Windows and names the memory as a file (a dma-buf) in its private data. The
 * allocation keeps the memory alive. Who opens the allocation gets a file for the same memory from here (DxgkDdiEscape).
 *
 * The private data is that of the Direct3D drivers of the Venera project (umd/common/viogpu_abi.h there), with a mark of our own.
 */
#include <linux/dma-buf.h>
#include <linux/io.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/module.h>
#include <linux/version.h>
#include "linux_compat.h"
#include "nt_abi.h"
#include "nt_wddm.h"
#include "nt_wddm_blit.h"
#include "nt_wddm_linux.h"
#include "nt_worker.h"

GB_IMPORT_NS(DMA_BUF);

#define PRIVATE_MAGIC		0x4D4C4247U /* "GBLM" */
#define BIND_DISPLAY_TARGET	0x80U

struct private_data {
	u32 target, format, bind, width, height, depth, layers, last_level, samples, flags;
	u64 size, blob;
	u32 blob_memory, blob_flags, pitch, offset;
	u32 magic;
	s32 file;
} __packed;

/* The formats that both sides know, as D3DDDIFORMAT */
static u32 windows_format(u32 format)
{
	switch (format) {
	case 1:   /* B8G8R8A8_UNORM */
	case 100: /* B8G8R8A8_SRGB */
		return 21U;
	case 2:   /* B8G8R8X8_UNORM */
		return 22U;
	case 8:   /* R10G10B10A2_UNORM */
		return 31U;
	case 10:  /* A8_UNORM */
		return 28U;
	case 56:  /* R16G16B16A16_FLOAT */
		return 113U;
	case 64:  /* R8_UNORM */
		return 50U;
	case 67:  /* R8G8B8A8_UNORM */
	case 104: /* R8G8B8A8_SRGB */
		return 32U;
	default:
		return 0U;
	}
}

bool gb_wddm_linux_is(const void *private, u32 size)
{
	const struct private_data *p = private;

	BUILD_BUG_ON(sizeof(*p) != 80);
	return p && size == sizeof(*p) && p->magic == PRIVATE_MAGIC;
}

/* Which page is behind this address of a program? */
static bool find_page(struct vm_area_struct *vma, unsigned long address, unsigned long *number)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
	struct follow_pfnmap_args page = { .vma = vma, .address = address };

	if (follow_pfnmap_start(&page))
		return false;
	*number = page.pfn;
	follow_pfnmap_end(&page);
	return true;
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(6, 10, 0)
	spinlock_t *lock;
	pte_t *entry;

	if (follow_pte(vma, address, &entry, &lock))
		return false;
	*number = pte_pfn(ptep_get(entry));
	pte_unmap_unlock(entry, lock);
	return true;
#else
	return !follow_pfn(vma, address, number);
#endif
}

/*
 * Memory on the card has no kernel address of its own with every graphics driver (virtio-gpu gives none). A program may map
 * it, though. So this maps it here for a moment to learn where it is.
 */
static void *map_as_a_program(struct dma_buf *buf, size_t size)
{
	struct vm_area_struct *vma;
	unsigned long at, offset, number = 0, first = 0;
	bool cached = false, whole = true;

	if (!current->mm)
		return NULL;
	at = vm_mmap(buf->file, 0, size, PROT_READ | PROT_WRITE, MAP_SHARED, 0);
	if (IS_ERR_VALUE(at))
		return NULL;
	mmap_read_lock(current->mm);
	vma = vma_lookup(current->mm, at);
	whole = vma && vma->vm_flags & VM_PFNMAP;
	if (whole)
		cached = !(pgprot_val(vma->vm_page_prot) & _PAGE_CACHE_MASK);
	for (offset = 0; whole && offset < size; offset += PAGE_SIZE) {
		whole = find_page(vma, at + offset, &number);
		if (!offset)
			first = number;
		whole = whole && number == first + (offset >> PAGE_SHIFT);
	}
	mmap_read_unlock(current->mm);
	vm_munmap(at, size);
	return whole ? memremap(PFN_PHYS(first), size, cached ? MEMREMAP_WB : MEMREMAP_WC) : NULL;
}

/* For pictures that this driver copies itself. The program's way comes first: Linux complains in its log about a driver without the other. */
static void map_for_processor(struct gb_wddm_linux *memory)
{
	memory->address = map_as_a_program(memory->buf, PAGE_ALIGN(memory->size));
	if (memory->address)
		return;
	if (dma_buf_vmap_unlocked(memory->buf, &memory->view))
		iosys_map_clear(&memory->view);
	else
		memory->address = memory->view.is_iomem ? (u8 __force *)memory->view.vaddr_iomem : memory->view.vaddr;
}

static NTSTATUS take(const struct private_data *p, struct gb_wddm_linux *memory, struct gb_wddm_surface *surface, u32 *format)
{
	u64 bytes = (u64)p->pitch * p->height;

	if (!p->width || !p->height || p->width > GB_WDDM_MAX_DIMENSION || p->height > GB_WDDM_MAX_DIMENSION ||
	    p->pitch < p->width || bytes > p->size || bytes > GB_WDDM_SEGMENT_BYTES)
		return STATUS_INVALID_PARAMETER;
	memory->buf = dma_buf_get(p->file);
	if (IS_ERR(memory->buf)) {
		memory->buf = NULL;
		return STATUS_INVALID_PARAMETER;
	}
	if (memory->buf->size < bytes) {
		gb_wddm_linux_put(memory);
		return STATUS_INVALID_PARAMETER;
	}
	memory->size = memory->buf->size;
	memory->shown = p->bind & BIND_DISPLAY_TARGET;
	*format = windows_format(p->format);
	*surface = (struct gb_wddm_surface) {
		.width = p->width, .height = p->height, .pitch = p->pitch, .size = bytes,
	};
	if (memory->shown) {
		map_for_processor(memory);
		surface->kva = memory->address;
		surface->kva_len = memory->address ? bytes : 0;
		if (!memory->address)
			pr_warn_ratelimited("glassbone: gbwddm: no processor address for a picture of %ux%u\n", p->width, p->height);
	}
	return STATUS_SUCCESS;
}

/* The number of a file means something only in the program that has it. So the program's thread does this. */
struct taking {
	const struct private_data *private;
	struct gb_wddm_linux *memory;
	struct gb_wddm_surface *surface;
	u32 *format;
	NTSTATUS status;
};

static void take_at_home(void *arg)
{
	struct taking *t = arg;

	t->status = take(t->private, t->memory, t->surface, t->format);
}

NTSTATUS gb_wddm_linux_take(const void *private, struct gb_wddm_linux *memory, struct gb_wddm_surface *surface, u32 *format)
{
	struct taking t = { .private = private, .memory = memory, .surface = surface, .format = format };

	if (!gb_call_at_home(take_at_home, &t))
		return STATUS_PROCESS_IS_TERMINATING;
	if (!NT_SUCCESS(t.status))
		pr_warn_ratelimited("glassbone: gbwddm: no memory of Linux behind file %d (%ux%u, pitch %u, %llu bytes)\n",
				    t.private->file, t.private->width, t.private->height, t.private->pitch, t.private->size);
	return t.status;
}

void gb_wddm_linux_put(struct gb_wddm_linux *memory)
{
	if (iosys_map_is_set(&memory->view))
		dma_buf_vunmap_unlocked(memory->buf, &memory->view);
	else if (memory->address)
		memunmap(memory->address);
	if (memory->buf)
		dma_buf_put(memory->buf);
	*memory = (struct gb_wddm_linux) { };
}

struct giving {
	struct dma_buf *buf;
	int file;
};

static void give_at_home(void *arg)
{
	struct giving *g = arg;

	get_dma_buf(g->buf);
	g->file = dma_buf_fd(g->buf, O_CLOEXEC);
	if (g->file < 0)
		dma_buf_put(g->buf);
}

/* A file of the calling program for the memory, or an error of Linux */
int gb_wddm_linux_file(struct dma_buf *buf)
{
	struct giving g = { .buf = buf, .file = -ESRCH };

	gb_call_at_home(give_at_home, &g);
	return g.file;
}
