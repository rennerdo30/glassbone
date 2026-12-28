// SPDX-License-Identifier: GPL-2.0-only
/*
 * The pages of program images (docs/KERNEL.md, stage K7a).
 *
 * An image is a file here, in a file system without a mount point. Its pages are made when somebody touches them: read
 * from the image file, put where the section table wants them, and relocated. All programs share them, and Linux drops
 * the ones that it has not seen used for a while, because it can get them again. Of a large DLL most is never read.
 */
#include <linux/fs.h>
#include <linux/fs_context.h>
#include <linux/backing-dev.h>
#include <linux/completion.h>
#include <linux/cred.h>
#include <linux/file.h>
#include <linux/highmem.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/mount.h>
#include <linux/pagemap.h>
#include <linux/pseudo_fs.h>
#include <linux/slab.h>
#include <linux/statfs.h>
#include <linux/version.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
#include <linux/unaligned.h>
#else
#include <asm/unaligned.h>
#endif

#include "nt_image_pages.h"
#include "pe_loader.h"

#define IMAGE_FS_MAGIC   0x47424947 /* "GBIG" */
#define CLUSTER_PAGES    8          /* read at once around a missing page, as Windows does it */
#define LONGEST_WORD     8U
#define ENTRIES_AT_ONCE  128U
#define ENTRY_OFFSET     0xfffU
#define ENTRY_KIND_SHIFT 12
#define EXIT_PATIENCE    (10 * HZ)

struct image_pages {
	struct gb_image_plan plan;
	atomic_t opens;
};

static struct vfsmount *image_mount;
static DECLARE_COMPLETION(image_fs_gone);

static int read_all(struct file *source, u32 at, void *out, u32 bytes)
{
	loff_t pos = at;

	while (bytes) {
		ssize_t n = kernel_read(source, out, bytes, &pos);

		if (n <= 0)
			return n ? (int)n : -EIO;
		out += n;
		bytes -= n;
	}
	return 0;
}

/* What the image has at @rva before it is relocated */
static int read_plain(const struct gb_image_plan *plan, u32 rva, u8 *out, u32 bytes)
{
	const u64 end = (u64)rva + bytes;
	u32 i;

	memset(out, 0, bytes);
	if (rva < plan->header_bytes)
		memcpy(out, plan->headers + rva, min(bytes, plan->header_bytes - rva));
	for (i = 0; i < plan->part_count && plan->parts[i].rva < end; i++) {
		const struct gb_image_part *part = &plan->parts[i];
		const u64 from = max(rva, part->rva), to = min(end, (u64)part->rva + part->bytes);
		int err;

		if (from >= to)
			continue;
		err = read_all(plan->source, part->raw + (from - part->rva), out + (from - rva), to - from);
		if (err)
			return err;
	}
	return 0;
}

/* Relocates one word for the page at @start. One that goes over the edge is made whole and cut. */
static int relocate_word(const struct gb_image_plan *plan, u32 start, u8 *page, u32 rva, u32 width)
{
	u8 word[LONGEST_WORD], *at = word;
	const bool whole = rva >= start && rva + width <= start + PAGE_SIZE;
	int err;

	if (whole) {
		at = page + (rva - start);
	} else {
		err = read_plain(plan, rva, word, width);
		if (err)
			return err;
	}
	if (width == sizeof(u64))
		put_unaligned_le64(get_unaligned_le64(at) + plan->delta, at);
	else
		put_unaligned_le32(get_unaligned_le32(at) + (u32)plan->delta, at);
	if (!whole) {
		const u32 from = max(rva, start), to = min(rva + width, (u32)(start + PAGE_SIZE));

		memcpy(page + (from - start), word + (from - rva), to - from);
	}
	return 0;
}

static int relocate_block(const struct gb_image_plan *plan, u32 start, u8 *page, const struct gb_image_block *block)
{
	__le16 entries[ENTRIES_AT_ONCE];
	u32 done, i;
	int err;

	for (done = 0; done < block->bytes; done += sizeof(entries)) {
		const u32 bytes = min_t(u32, block->bytes - done, sizeof(entries));

		err = read_all(plan->source, block->raw + done, entries, bytes);
		for (i = 0; !err && i < bytes / sizeof(entries[0]); i++) {
			const u16 entry = le16_to_cpu(entries[i]);
			const u32 rva = block->page + (entry & ENTRY_OFFSET), kind = entry >> ENTRY_KIND_SHIFT;
			const u32 width = kind == PE_REL_BASED_DIR64 ? sizeof(u64) : sizeof(u32);

			if (kind != PE_REL_BASED_ABSOLUTE && rva + width > start && rva < start + PAGE_SIZE)
				err = relocate_word(plan, start, page, rva, width);
		}
		if (err)
			return err;
	}
	return 0;
}

static int make_page(const struct gb_image_plan *plan, u32 start, u8 *page)
{
	u32 low = 0, high = plan->block_count;
	int err = read_plain(plan, start, page, PAGE_SIZE);

	/* The first block that can reach this page; a block has the offsets of a page, and the last word can go over it. */
	while (low < high) {
		const u32 middle = low + (high - low) / 2;

		if ((u64)plan->blocks[middle].page + ENTRY_OFFSET + LONGEST_WORD <= start)
			low = middle + 1;
		else
			high = middle;
	}
	for (; !err && low < plan->block_count && plan->blocks[low].page < start + PAGE_SIZE; low++)
		err = relocate_block(plan, start, page, &plan->blocks[low]);
	return err;
}

static int image_read_folio(struct file *file, struct folio *folio)
{
	const struct image_pages *image = folio->mapping->host->i_private;
	size_t at;
	int err = 0;

	(void)file; /* there is none when the kernel itself maps the image */
	for (at = 0; !err && at < folio_size(folio); at += PAGE_SIZE) {
		const loff_t start = folio_pos(folio) + at;
		u8 *page = kmap_local_folio(folio, at);

		if (start < image->plan.size)
			err = make_page(&image->plan, start, page);
		else
			memset(page, 0, PAGE_SIZE);
		kunmap_local(page);
	}
	if (!err) {
		flush_dcache_folio(folio);
		folio_mark_uptodate(folio);
	}
	folio_unlock(folio);
	return err;
}

static const struct address_space_operations image_pages_ops = {
	.read_folio = image_read_folio,
};

static int image_open(struct inode *inode, struct file *file)
{
	struct image_pages *image = inode->i_private;

	if (file->f_mode & FMODE_WRITE)
		return -EPERM; /* nobody may write to what everybody runs */
	atomic_inc(&image->opens);
	return 0;
}

static int image_release(struct inode *inode, struct file *file)
{
	struct image_pages *image = inode->i_private;

	(void)file;
	atomic_dec(&image->opens);
	return 0;
}

/*
 * These do not hold the module, because sections of the kernel have such files, too, and they stay until the module
 * goes. It waits for the last file then (gb_image_pages_exit).
 */
static const struct file_operations image_file_ops = {
	.open = image_open,
	.release = image_release,
	.llseek = generic_file_llseek,
	.read_iter = generic_file_read_iter,
	.mmap = generic_file_readonly_mmap,
};

/* The owner's file does not count as an open one. */
static const struct file_operations image_owner_ops = {
	.llseek = generic_file_llseek,
	.read_iter = generic_file_read_iter,
};

void gb_image_plan_free(struct gb_image_plan *plan)
{
	if (plan->source)
		fput(plan->source);
	kvfree(plan->headers);
	kvfree(plan->parts);
	kvfree(plan->blocks);
	memset(plan, 0, sizeof(*plan));
}

static void image_evict(struct inode *inode)
{
	struct image_pages *image = inode->i_private;

	truncate_inode_pages_final(&inode->i_data);
	clear_inode(inode);
	if (image) {
		gb_image_plan_free(&image->plan);
		kfree(image);
	}
}

static const struct super_operations image_super_ops = {
	.statfs = simple_statfs,
	.evict_inode = image_evict,
};

static int image_fs_context(struct fs_context *fc)
{
	struct pseudo_fs_context *ctx = init_pseudo(fc, IMAGE_FS_MAGIC);

	if (!ctx)
		return -ENOMEM;
	ctx->ops = &image_super_ops;
	fc->s_iflags &= ~SB_I_NOEXEC; /* these are programs */
	return 0;
}

static void image_kill_super(struct super_block *sb)
{
	kill_anon_super(sb);
	complete(&image_fs_gone);
}

static struct file_system_type image_fs = {
	.name = "glassbone-image",
	.init_fs_context = image_fs_context,
	.kill_sb = image_kill_super,
};

struct file *gb_image_pages_create(struct gb_image_plan *plan)
{
	struct image_pages *image = kzalloc(sizeof(*image), GFP_KERNEL_ACCOUNT);
	struct inode *inode = image ? new_inode(image_mount->mnt_sb) : NULL;
	struct file *file;

	if (!inode) {
		kfree(image);
		gb_image_plan_free(plan);
		return ERR_PTR(-ENOMEM);
	}
	image->plan = *plan;
	memset(plan, 0, sizeof(*plan));
	inode->i_private = image;
	inode->i_ino = get_next_ino();
	inode->i_mode = S_IFREG | 0555;
	inode->i_size = image->plan.size;
	inode->i_fop = &image_file_ops;
	inode->i_mapping->a_ops = &image_pages_ops;
	mapping_set_gfp_mask(inode->i_mapping, GFP_HIGHUSER_MOVABLE);
	file = alloc_file_pseudo(inode, image_mount, "gb_image", O_RDONLY | O_LARGEFILE, &image_owner_ops);
	if (IS_ERR(file))
		iput(inode);
	return file;
}

struct file *gb_image_pages_open(const struct file *image)
{
	return dentry_open(&image->f_path, O_RDONLY | O_LARGEFILE, current_cred());
}

bool gb_image_is_pages(const struct file *file)
{
	return file && image_mount && file_inode(file)->i_sb == image_mount->mnt_sb;
}

bool gb_image_pages_used(const struct file *image)
{
	const struct image_pages *pages = file_inode(image)->i_private;

	return atomic_read(&pages->opens) != 0;
}

int gb_image_pages_init(void)
{
	struct vfsmount *mount = kern_mount(&image_fs);
	int err;

	if (IS_ERR(mount))
		return PTR_ERR(mount);
	err = super_setup_bdi(mount->mnt_sb);
	if (err) {
		kern_unmount(mount);
		return err;
	}
	mount->mnt_sb->s_bdi->ra_pages = CLUSTER_PAGES;
	image_mount = mount;
	return 0;
}

void gb_image_pages_exit(void)
{
	if (!image_mount)
		return;
	kern_unmount(image_mount);
	flush_delayed_fput();
	while (!wait_for_completion_timeout(&image_fs_gone, EXIT_PATIENCE))
		pr_warn("glassbone: somebody still has a program image mapped; waiting for that\n");
	image_mount = NULL;
}
