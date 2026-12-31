// SPDX-License-Identifier: GPL-2.0-only
/*
 * The picture that Linux shows: first that of the boot screen, then what the graphics driver scans out (nt_wddm.c).
 *
 * The memory of the boot screen stays for good, because drivers have it mapped. When Windows changes the size of the screen, the
 * picture gets memory of its own. Whoever shows it asks for the size, maps it, and does both again when the size is another one.
 *
 * What Direct3D draws stays in the memory of Linux' graphics driver. Whoever shows it gets that memory and says when it can be seen.
 */
#include <linux/dma-buf.h>
#include <linux/file.h>
#include <linux/poll.h>
#include <linux/refcount.h>
#include <linux/workqueue.h>

#include "nt_exports_internal.h"
#include "nt_shutdown.h"

struct screen {
	refcount_t refs;
	u32 width, height;
	void *pixels;
	bool is_boot; /* the pixels belong to the boot screen */
	struct work_struct free_later;
};

static DEFINE_MUTEX(gb_boot_fb_lock);
static DEFINE_SPINLOCK(screen_lock);
static struct screen *screen; /* what is shown now */
static struct workqueue_struct *screen_queue;
static atomic_t pictures = ATOMIC_INIT(0);
static bool driver_shows; /* before that drivers write to the boot screen, and nobody knows when */
static DECLARE_WAIT_QUEUE_HEAD(new_picture);

/* The picture in the memory of Linux' graphics driver, under screen_lock */
static struct dma_buf *flipped;
static struct gb_screen_picture flip;
static u64 flips, seen_flip;
static atomic_t tellers = ATOMIC_INIT(0);

/* What an open file of the device knows about the screen */
struct viewer {
	u32 picture;
	bool tells; /* it says when a picture can be seen */
};

void *gb_boot_fb;

static void screen_free(struct work_struct *work)
{
	struct screen *s = container_of(work, struct screen, free_later);

	if (!s->is_boot)
		vfree(s->pixels);
	kfree(s);
}

/* From any context: the memory goes back later. */
static void screen_put(struct screen *s)
{
	if (s && refcount_dec_and_test(&s->refs))
		queue_work(screen_queue, &s->free_later);
}

static struct screen *screen_get(void)
{
	struct screen *s;
	unsigned long flags;

	spin_lock_irqsave(&screen_lock, flags);
	s = screen;
	if (s)
		refcount_inc(&s->refs);
	spin_unlock_irqrestore(&screen_lock, flags);
	return s;
}

static void screen_replace(struct screen *s)
{
	unsigned long flags;

	spin_lock_irqsave(&screen_lock, flags);
	swap(screen, s);
	spin_unlock_irqrestore(&screen_lock, flags);
	screen_put(s);
}

static struct screen *screen_new(u32 width, u32 height, void *pixels)
{
	struct screen *s = kzalloc(sizeof(*s), GFP_KERNEL);

	if (!s)
		return NULL;
	refcount_set(&s->refs, 1);
	INIT_WORK(&s->free_later, screen_free);
	s->width = width;
	s->height = height;
	s->is_boot = pixels != NULL;
	s->pixels = pixels ?: vmalloc_user(PAGE_ALIGN((size_t)width * height * 4U));
	if (s->pixels)
		return s;
	kfree(s);
	return NULL;
}

/* A new number comes after its picture. */
static void picture_is_new(void)
{
	smp_mb__before_atomic();
	atomic_inc(&pictures);
	WRITE_ONCE(driver_shows, true);
	wake_up_all(&new_picture);
}

/*
 * Shows what is in the memory of Linux' graphics driver. From any context. The number is for gb_screen_was_seen(). Showing the same
 * memory again is a new picture too, because Direct3D may have drawn in it.
 */
u64 gb_screen_flip(struct dma_buf *buf, const struct gb_screen_picture *what)
{
	struct dma_buf *before;
	unsigned long flags;
	u64 number;

	get_dma_buf(buf);
	spin_lock_irqsave(&screen_lock, flags);
	before = flipped;
	flipped = buf;
	flip = *what;
	number = flip.flip = ++flips;
	spin_unlock_irqrestore(&screen_lock, flags);
	if (before)
		dma_buf_put(before);
	picture_is_new();
	return number;
}

/* The picture is in the memory for the processor from now on. */
void gb_screen_flip_end(void)
{
	struct dma_buf *before;
	unsigned long flags;

	spin_lock_irqsave(&screen_lock, flags);
	before = flipped;
	flipped = NULL;
	spin_unlock_irqrestore(&screen_lock, flags);
	if (before)
		dma_buf_put(before);
}

/* Whether the picture of a flip, or a later one, can be seen. If nobody tells, nobody shows it. */
bool gb_screen_was_seen(u64 number)
{
	return !atomic_read(&tellers) || READ_ONCE(seen_flip) >= number;
}

int gb_screen_viewer_open(struct file *filp)
{
	filp->private_data = kzalloc(sizeof(struct viewer), GFP_KERNEL);
	return filp->private_data ? 0 : -ENOMEM;
}

void gb_screen_viewer_release(struct file *filp)
{
	struct viewer *viewer = filp->private_data;

	if (viewer->tells)
		atomic_dec(&tellers);
	kfree(viewer);
}

long gb_screen_get(struct file *filp, unsigned long arg)
{
	struct viewer *viewer = filp->private_data;
	struct gb_screen_picture out = { };
	struct dma_buf *buf;
	unsigned long flags;

	out.picture = (u32)atomic_read(&pictures);
	WRITE_ONCE(viewer->picture, out.picture);
	spin_lock_irqsave(&screen_lock, flags);
	buf = flipped;
	if (buf) {
		const u32 picture = out.picture;

		get_dma_buf(buf);
		out = flip;
		out.picture = picture;
	}
	spin_unlock_irqrestore(&screen_lock, flags);
	out.file = -1;
	if (buf) {
		out.file = dma_buf_fd(buf, O_CLOEXEC); /* takes the reference */
		if (out.file < 0) {
			dma_buf_put(buf);
			return out.file;
		}
	}
	/* A program with a bad address keeps the file until it ends. */
	return copy_to_user((void __user *)arg, &out, sizeof(out)) ? -EFAULT : 0;
}

long gb_screen_shown(struct file *filp, unsigned long arg)
{
	struct viewer *viewer = filp->private_data;
	unsigned long flags;
	u64 number;

	if (copy_from_user(&number, (void __user *)arg, sizeof(number)))
		return -EFAULT;
	spin_lock_irqsave(&screen_lock, flags);
	seen_flip = max(seen_flip, min(number, flips));
	if (!viewer->tells)
		atomic_inc(&tellers);
	viewer->tells = true;
	spin_unlock_irqrestore(&screen_lock, flags);
	return 0;
}

__poll_t gb_screen_poll(struct file *filp, struct poll_table_struct *wait)
{
	struct viewer *viewer = filp->private_data;

	poll_wait(filp, &new_picture, wait);
	return (u32)atomic_read(&pictures) != READ_ONCE(viewer->picture) ? EPOLLIN | EPOLLRDNORM : 0;
}

void *gb_boot_fb_ensure(void)
{
	void *fb = READ_ONCE(gb_boot_fb);
	struct screen *s;

	if (likely(fb))
		return fb;
	mutex_lock(&gb_boot_fb_lock);
	fb = gb_boot_fb;
	if (!screen_queue)
		screen_queue = alloc_workqueue("glassbone_screen", WQ_UNBOUND, 1);
	if (!fb && screen_queue) {
		fb = vmalloc_user(PAGE_ALIGN(GB_BOOT_FB_SIZE));
		s = fb ? screen_new(GB_BOOT_FB_WIDTH, GB_BOOT_FB_HEIGHT, fb) : NULL;
		if (s) {
			WRITE_ONCE(gb_boot_fb, fb);
			screen_replace(s);
		} else {
			vfree(fb);
			fb = NULL;
		}
	}
	mutex_unlock(&gb_boot_fb_lock);
	return fb;
}

/* May sleep. Without memory the picture keeps its size, and shows a part. */
void gb_screen_resize(u32 width, u32 height)
{
	struct screen *s = screen_get();
	const bool same = s && s->width == width && s->height == height;

	screen_put(s);
	if (same || !width || !height)
		return;
	s = screen_new(width, height, NULL);
	if (s)
		screen_replace(s);
}

void gb_nt_boot_fb_info(struct gb_fb_info *out)
{
	struct screen *s = screen_get();

	memset(out, 0, sizeof(*out));
	out->width = s ? s->width : GB_BOOT_FB_WIDTH;
	out->height = s ? s->height : GB_BOOT_FB_HEIGHT;
	out->stride = out->width * 4U;
	out->format = 4U; /* SystemPixelFormatB8G8R8X8 == WL_SHM_FORMAT_XRGB8888 */
	out->size = (u64)out->stride * out->height;
	out->phys_addr = GB_BOOT_FB_PHYS;
	out->active = s && !gb_windows_ended();
	out->picture = (u32)(READ_ONCE(driver_shows) ? atomic_read(&pictures) : atomic_inc_return(&pictures));
	screen_put(s);
}

void gb_nt_boot_fb_init(void)
{
	(void)gb_boot_fb_ensure();
}

void gb_nt_boot_fb_present(const void *src, u32 width, u32 height, u32 pitch)
{
	struct screen *s = screen_get();
	u32 copy_w, copy_h, stride, row_bytes, y;

	if (!s)
		return;
	if (!src || !width || !height || !pitch)
		goto out;
	stride = s->width * 4U;
	copy_w = min_t(u32, width, s->width);
	copy_h = min_t(u32, height, s->height);
	row_bytes = copy_w * 4U;
	if (row_bytes > pitch)
		goto out;
	if (row_bytes == stride && pitch == stride)
		memcpy(s->pixels, src, (size_t)copy_h * row_bytes);
	else
		for (y = 0; y < copy_h; y++)
			memcpy((u8 *)s->pixels + (size_t)y * stride, (const u8 *)src + (size_t)y * pitch, row_bytes);
	gb_screen_flip_end();
	picture_is_new();
out:
	screen_put(s);
}

/* The pages stay with who has mapped them, also when the screen has another size by then. */
int gb_nt_boot_fb_mmap(struct vm_area_struct *vma)
{
	unsigned long size = vma->vm_end - vma->vm_start;
	unsigned long max_pages, req_pages;
	struct screen *s;
	int rc = -EINVAL;

	if (size == 0 || (size & ~PAGE_MASK))
		return -EINVAL;
	if (!gb_boot_fb_ensure())
		return -ENOMEM;
	s = screen_get();
	if (!s)
		return -ENOMEM;
	max_pages = PAGE_ALIGN((size_t)s->width * s->height * 4U) >> PAGE_SHIFT;
	req_pages = size >> PAGE_SHIFT;
	if (vma->vm_pgoff <= max_pages && req_pages <= max_pages - vma->vm_pgoff)
		rc = remap_vmalloc_range(vma, s->pixels, vma->vm_pgoff);
	screen_put(s);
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
	gb_screen_flip_end();
	screen_replace(NULL);
	if (screen_queue)
		destroy_workqueue(screen_queue);
	screen_queue = NULL;
	vfree(gb_boot_fb);
	gb_boot_fb = NULL;
}
