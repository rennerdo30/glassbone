// SPDX-License-Identifier: GPL-2.0-only
/*
 * The picture of the boot screen, until the graphics driver takes over.
 */
#include "nt_exports_internal.h"
#include "nt_shutdown.h"

static DEFINE_MUTEX(gb_boot_fb_lock);

void *gb_boot_fb;

void *gb_boot_fb_ensure(void)
{
	void *fb = READ_ONCE(gb_boot_fb);

	if (likely(fb))
		return fb;
	mutex_lock(&gb_boot_fb_lock);
	fb = gb_boot_fb;
	if (!fb) {
		fb = vmalloc_user(PAGE_ALIGN(GB_BOOT_FB_SIZE));
		WRITE_ONCE(gb_boot_fb, fb);
	}
	mutex_unlock(&gb_boot_fb_lock);
	return fb;
}

void gb_nt_boot_fb_info(struct gb_fb_info *out)
{
	memset(out, 0, sizeof(*out));
	out->width = GB_BOOT_FB_WIDTH;
	out->height = GB_BOOT_FB_HEIGHT;
	out->stride = GB_BOOT_FB_WIDTH * 4U;
	out->format = 4U; /* SystemPixelFormatB8G8R8X8 == WL_SHM_FORMAT_XRGB8888 */
	out->size = GB_BOOT_FB_SIZE;
	out->phys_addr = GB_BOOT_FB_PHYS;
	out->active = READ_ONCE(gb_boot_fb) && !gb_windows_ended();
}

void gb_nt_boot_fb_init(void)
{
	(void)gb_boot_fb_ensure();
}

void gb_nt_boot_fb_present(const void *src, u32 width, u32 height, u32 pitch)
{
	void *fb = READ_ONCE(gb_boot_fb);
	u32 copy_w, copy_h, row_bytes, y;

	if (!fb || !src || !width || !height || !pitch)
		return;
	copy_w = min_t(u32, width, GB_BOOT_FB_WIDTH);
	copy_h = min_t(u32, height, GB_BOOT_FB_HEIGHT);
	row_bytes = copy_w * 4U;
	if (row_bytes > pitch)
		return;
	if (copy_w == GB_BOOT_FB_WIDTH && pitch == GB_BOOT_FB_WIDTH * 4U) {
		memcpy(fb, src, (size_t)copy_h * row_bytes);
		return;
	}
	for (y = 0; y < copy_h; y++)
		memcpy((u8 *)fb + (size_t)y * (GB_BOOT_FB_WIDTH * 4U),
		       (const u8 *)src + (size_t)y * pitch,
		       row_bytes);
}

int gb_nt_boot_fb_mmap(struct vm_area_struct *vma)
{
	unsigned long size = vma->vm_end - vma->vm_start;
	unsigned long max_pages = PAGE_ALIGN(GB_BOOT_FB_SIZE) >> PAGE_SHIFT;
	unsigned long req_pages;
	void *fb;
	int rc;

	if (size == 0 || (size & ~PAGE_MASK))
		return -EINVAL;
	req_pages = size >> PAGE_SHIFT;
	if (vma->vm_pgoff > max_pages || req_pages > max_pages - vma->vm_pgoff)
		return -EINVAL;
	fb = gb_boot_fb_ensure();
	if (!fb)
		return -ENOMEM;
	rc = remap_vmalloc_range(vma, fb, vma->vm_pgoff);
	if (rc)
		return rc;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
	vm_flags_set(vma, VM_DONTEXPAND | VM_DONTDUMP);
#else
	vma->vm_flags |= VM_DONTEXPAND | VM_DONTDUMP;
#endif
	return 0;
}

void gb_boot_fb_exit(void)
{
	vfree(gb_boot_fb);
	gb_boot_fb = NULL;
}
