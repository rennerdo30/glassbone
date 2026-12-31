// SPDX-License-Identifier: GPL-2.0-only
/*
 * Program images in memory (docs/KERNEL.md, stage K7a).
 *
 * Finds out how an image file has to be in memory; nt_image_pages.c makes the pages. A layout is
 * shared: every program that loads the same file maps the same pages copy on write, and DLLs
 * are relocated once, to an address that is the same in all programs.
 */
#include <linux/kernel.h>
#include <linux/bitmap.h>
#include <linux/slab.h>
#include <linux/mutex.h>
#include <linux/list.h>
#include <linux/string.h>
#include <linux/mm.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/fcntl.h>
#include <linux/stat.h>
#include <linux/jiffies.h>
#include <linux/random.h>
#include <linux/sort.h>
#include <linux/version.h>
#include <linux/uaccess.h>
#include <linux/sizes.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
#include <linux/unaligned.h>
#else
#include <asm/unaligned.h>
#endif

#include "nt_image.h"
#include "nt_image_pages.h"
#include "nt_section.h"
#include "nt_ob.h"
#include "nt_file.h"
#include "pe_loader.h"
#include "nt_stream.h"

#define GB_STATUS_INVALID_FILE_SEC   ((NTSTATUS)0xC0000020L)
#define GB_STATUS_INVALID_IMAGE      ((NTSTATUS)0xC000007BL)
#define GB_STATUS_NOT_A_PROGRAM      ((NTSTATUS)0xC000012FL) /* STATUS_INVALID_IMAGE_NOT_MZ */
#define GB_STATUS_NOT_FOR_WINDOWS    ((NTSTATUS)0xC0000130L) /* STATUS_INVALID_IMAGE_PROTECT */
#define GB_DISK_SECTOR               512U

#define GB_FILE_READ_DATA            0x01U
#define GB_FILE_EXECUTE              0x20U

#define GB_IMAGE_ALIGNMENT           0x10000ULL
#define GB_IMAGE_MAX_SIZE            (1024ULL * 1024ULL * 1024ULL)
/* Far below the stack and the area where Linux places mappings, which grows down to here. */
#define GB_IMAGE_AREA_START          0x7c0000000000ULL
#define GB_IMAGE_AREA_END            0x7d0000000000ULL
/* 32-bit DLLs are here on Windows, too. gbexec keeps other memory of a program out as long as it can. */
#define GB_IMAGE_LOW_START           0x50000000ULL
#define GB_IMAGE_LOW_END             0x78000000ULL
#define GB_IMAGE_LOW_UNITS           ((u32)((GB_IMAGE_LOW_END - GB_IMAGE_LOW_START) / GB_IMAGE_ALIGNMENT))
#define GB_IMAGE_KEEP                (60 * HZ)

#define GB_IMAGE_RELOCS_STRIPPED     0x0001U
#define GB_IMAGE_FILE_DLL            0x2000U
#define GB_IMAGE_DYNAMIC_BASE        0x0040U
#define GB_PE64_IMAGE_BASE           24U /* offsets in the optional header */
#define GB_PE64_DIRECTORIES          112U
#define GB_PE32_IMAGE_BASE           28U
#define GB_PE32_DIRECTORIES          96U
#define GB_RELOC_BLOCK_HEADER        8U

static DEFINE_MUTEX(gb_image_area_lock);
static u64 gb_image_area_next;
static DECLARE_BITMAP(gb_image_low_used, GB_IMAGE_LOW_UNITS); /* from the end down */

/* User images need a different mapping policy from driver loading. Reuse the
 * clean-room COFF fields, but accept PE32 and PE32+, and do not resolve
 * imports or give the snapshot executable pages.
 */
static NTSTATUS gb_image_read(struct file *source, loff_t off, u8 *dst, u32 bytes)
{
	while (bytes) {
		ssize_t n = kernel_read(source, dst, bytes, &off);

		if (n <= 0)
			return n ? STATUS_FILE_INVALID : GB_STATUS_INVALID_IMAGE;
		dst += n;
		bytes -= n;
	}
	return STATUS_SUCCESS;
}

static NTSTATUS gb_image_validate(struct gb_image *out, const u8 *headers, u32 hdr_size,
				  u32 nt_off, u32 file_size, const struct pe_section_header **table,
				  u16 *count)
{
	const struct pe_file_header *fh = (const void *)(headers + nt_off + 4);
	const struct pe_optional_header64 *opt = (const void *)(fh + 1);
	const struct pe_section_header *rows;
	struct gb_sec_image_info *info = &out->info;
	const u8 *p = (const u8 *)opt;
	u32 sa, fa, entry, first_dir;
	u64 preferred, img, next;
	unsigned int i;
	bool pe32;

	/* The caller captured the headers through the last section's row. */
	if (get_unaligned_le16(headers) != PE_DOS_SIGNATURE ||
	    get_unaligned_le32(headers + 0x3c) != nt_off)
		return GB_STATUS_INVALID_IMAGE;
	if (get_unaligned_le32(headers + nt_off) != PE_NT_SIGNATURE)
		return GB_STATUS_NOT_FOR_WINDOWS;
	if (!(fh->Characteristics & 2) || !fh->NumberOfSections || fh->NumberOfSections > 96 ||
	    nt_off + 24U + fh->SizeOfOptionalHeader +
		    fh->NumberOfSections * sizeof(*rows) > hdr_size)
		return GB_STATUS_INVALID_IMAGE;
	pe32 = opt->Magic == 0x10b;
	if ((pe32 && fh->Machine != 0x14c) ||
	    (!pe32 && (opt->Magic != PE_OPT_MAGIC_PE32PLUS || fh->Machine != PE_MACHINE_AMD64)))
		return GB_STATUS_INVALID_IMAGE;
	first_dir = pe32 ? 96 : 112;
	if (fh->SizeOfOptionalHeader < first_dir)
		return GB_STATUS_INVALID_IMAGE;
	sa = opt->SectionAlignment;
	fa = opt->FileAlignment;
	entry = opt->AddressOfEntryPoint;
	preferred = pe32 ? get_unaligned_le32(p + 28) : opt->ImageBase;
	if (!is_power_of_2(sa) || !is_power_of_2(fa) || fa > sa || !IS_ALIGNED(preferred, GB_IMAGE_ALIGNMENT))
		return GB_STATUS_INVALID_IMAGE;
	if (sa < PAGE_SIZE && sa == fa)
		return STATUS_NOT_SUPPORTED; /* one piece, as some drivers are */
	if (sa < PAGE_SIZE || fa < GB_DISK_SECTOR)
		return GB_STATUS_INVALID_IMAGE;
	img = ALIGN((u64)opt->SizeOfImage, sa);
	if (img > GB_IMAGE_MAX_SIZE)
		return STATUS_NOT_SUPPORTED;

	/*
	 * Windows is strict about the memory, where one section follows the other without a gap, and lenient about the file: a place is
	 * rounded down to a sector, and data may be shared and come in any order. It does not look at the entry point and the
	 * directories. samples/image_rules has it all.
	 */
	rows = (const void *)(p + fh->SizeOfOptionalHeader);
	next = ALIGN((u64)opt->SizeOfHeaders, sa);
	for (i = 0; i < fh->NumberOfSections; i++) {
		const struct pe_section_header *s = &rows[i];
		const u32 raw = s->SizeOfRawData, size = s->VirtualSize ?: raw;

		if (!size || s->VirtualAddress != next)
			return GB_STATUS_INVALID_IMAGE;
		next = ALIGN(next + size, sa);
		if (raw && (s->PointerToRawData > file_size || raw > file_size - s->PointerToRawData))
			return GB_STATUS_INVALID_IMAGE;
		if ((s->Characteristics & PE_SCN_MEM_EXECUTE) && raw)
			info->contains_code = 1;
	}
	if (next > img)
		return GB_STATUS_INVALID_IMAGE;

	out->size = img;
	out->base = preferred;
	out->preferred = preferred;
	info->transfer_address = entry ? preferred + entry : 0;
	info->stack_reserve = pe32 ? get_unaligned_le32(p + 72) : opt->SizeOfStackReserve;
	info->stack_commit = pe32 ? get_unaligned_le32(p + 76) : opt->SizeOfStackCommit;
	info->subsystem = opt->Subsystem;
	info->subsystem_major = opt->MajorSubsystemVersion;
	info->subsystem_minor = opt->MinorSubsystemVersion;
	info->os_major = opt->MajorOperatingSystemVersion;
	info->os_minor = opt->MinorOperatingSystemVersion;
	info->characteristics = fh->Characteristics;
	info->dll_characteristics = opt->DllCharacteristics;
	info->machine = fh->Machine;
	info->loader_flags = get_unaligned_le32(p + first_dir - 8);
	info->file_size = file_size;
	info->checksum = opt->CheckSum;
	*table = rows;
	*count = fh->NumberOfSections;
	return STATUS_SUCCESS;
}

static int gb_image_compare_blocks(const void *a, const void *b)
{
	const struct gb_image_block *x = a, *y = b;

	return x->page < y->page ? -1 : x->page > y->page;
}

/*
 * Where the relocations of each page are in the file. All of them are looked at now, because an image with a kind
 * that we do not know is refused, and pages are made when it is too late for that.
 */
static NTSTATUS gb_image_plan_relocations(struct gb_image_plan *plan, u32 dir_rva, u32 dir_size)
{
	const struct gb_image_part *part = NULL;
	NTSTATUS st = STATUS_SUCCESS;
	u32 pos, i, count = 0, last = 0;
	bool sorted = true;
	u8 *dir;

	for (i = 0; i < plan->part_count; i++)
		if (dir_rva >= plan->parts[i].rva && dir_rva - plan->parts[i].rva < plan->parts[i].bytes)
			part = &plan->parts[i];
	if (!dir_size || !part)
		return STATUS_SUCCESS;
	dir_size = min(dir_size, part->bytes - (dir_rva - part->rva)); /* zeros behind it end the list */
	dir = kvmalloc(dir_size, GFP_KERNEL_ACCOUNT);
	/* As many as there can be: a block has a head and at least one page of its own */
	plan->blocks = kvmalloc_array(dir_size / GB_RELOC_BLOCK_HEADER, sizeof(*plan->blocks), GFP_KERNEL_ACCOUNT);
	if (!dir || !plan->blocks) {
		st = STATUS_NO_MEMORY;
		goto out;
	}
	st = gb_image_read(plan->source, part->raw + (dir_rva - part->rva), dir, dir_size);
	for (pos = 0; NT_SUCCESS(st) && dir_size - pos >= GB_RELOC_BLOCK_HEADER;) {
		const u32 page = get_unaligned_le32(dir + pos), bytes = get_unaligned_le32(dir + pos + 4);

		if (!bytes)
			break;
		if (bytes < GB_RELOC_BLOCK_HEADER || bytes > dir_size - pos) {
			st = GB_STATUS_INVALID_IMAGE;
			break;
		}
		for (i = GB_RELOC_BLOCK_HEADER; i + sizeof(u16) <= bytes; i += sizeof(u16)) {
			const u16 entry = get_unaligned_le16(dir + pos + i);
			const u32 type = entry >> 12;

			if (type == PE_REL_BASED_ABSOLUTE)
				continue;
			if (type != PE_REL_BASED_DIR64 && type != PE_REL_BASED_HIGHLOW) {
				st = STATUS_NOT_SUPPORTED;
				break;
			}
			if ((u64)page + (entry & 0xfff) + (type == PE_REL_BASED_DIR64 ? sizeof(u64) : sizeof(u32)) >
			    plan->size) {
				st = GB_STATUS_INVALID_IMAGE;
				break;
			}
		}
		sorted = sorted && page >= last;
		last = page;
		plan->blocks[count++] = (struct gb_image_block){
			.page = page,
			.raw = part->raw + (dir_rva - part->rva) + pos + GB_RELOC_BLOCK_HEADER,
			.bytes = round_down(bytes - GB_RELOC_BLOCK_HEADER, sizeof(u16)),
		};
		pos += bytes;
		cond_resched();
	}
	plan->block_count = count;
	if (!sorted)
		sort(plan->blocks, count, sizeof(*plan->blocks), gb_image_compare_blocks, NULL);
out:
	kvfree(dir);
	return st;
}

/* The next free address of the area that shared DLLs are relocated to, 0 when it is used up.
 * Addresses are not given out twice: a program may still have the old image mapped.
 */
static u64 gb_image_next_base(u64 size)
{
	u64 base = 0;

	mutex_lock(&gb_image_area_lock);
	if (!gb_image_area_next) {
		u64 random = get_random_u64() % ((GB_IMAGE_AREA_END - GB_IMAGE_AREA_START) / 2);

		gb_image_area_next = ALIGN(GB_IMAGE_AREA_START + random, GB_IMAGE_ALIGNMENT);
	}
	if (size <= GB_IMAGE_AREA_END - gb_image_area_next) {
		base = gb_image_area_next;
		gb_image_area_next += ALIGN(size, GB_IMAGE_ALIGNMENT);
	}
	mutex_unlock(&gb_image_area_lock);
	return base;
}

/*
 * The same for 32-bit DLLs, in the area where Windows has them, from its end down. It is small, so an address is free
 * again when nobody has the image any more. When there is no room every program relocates its own view.
 */
static u32 gb_image_low_units(u64 size)
{
	return ALIGN(size, GB_IMAGE_ALIGNMENT) / GB_IMAGE_ALIGNMENT;
}

static u64 gb_image_next_low_base(u64 size)
{
	const u32 units = gb_image_low_units(size);
	unsigned long at;

	mutex_lock(&gb_image_area_lock);
	at = bitmap_find_next_zero_area(gb_image_low_used, GB_IMAGE_LOW_UNITS, 0, units, 0);
	if (at < GB_IMAGE_LOW_UNITS)
		bitmap_set(gb_image_low_used, at, units);
	mutex_unlock(&gb_image_area_lock);
	return at < GB_IMAGE_LOW_UNITS ? GB_IMAGE_LOW_END - (at + units) * GB_IMAGE_ALIGNMENT : 0;
}

static void gb_image_free_low_base(u64 base, u64 size)
{
	const u32 units = gb_image_low_units(size);

	if (base < GB_IMAGE_LOW_START || base >= GB_IMAGE_LOW_END)
		return;
	mutex_lock(&gb_image_area_lock);
	bitmap_clear(gb_image_low_used, (GB_IMAGE_LOW_END - base) / GB_IMAGE_ALIGNMENT - units, units);
	mutex_unlock(&gb_image_area_lock);
}

/* As Windows, relocate a DLL once for all programs instead of once in each of them. */
static NTSTATUS gb_image_move(struct gb_image *out, struct gb_image_plan *plan, u32 nt, bool low)
{
	const struct pe_file_header *fh = (const void *)(plan->headers + nt + 4);
	const bool pe32 = out->info.machine != PE_MACHINE_AMD64;
	const u32 directories = pe32 ? GB_PE32_DIRECTORIES : GB_PE64_DIRECTORIES;
	u8 *opt = (u8 *)(fh + 1);
	u32 dirs, rva = 0, bytes = 0;
	NTSTATUS st;
	u64 base;

	if (!(fh->Characteristics & GB_IMAGE_FILE_DLL) || (fh->Characteristics & GB_IMAGE_RELOCS_STRIPPED) ||
	    !(out->info.dll_characteristics & GB_IMAGE_DYNAMIC_BASE))
		return STATUS_SUCCESS;
	dirs = get_unaligned_le32(opt + directories - 4);
	if (dirs > PE_DIR_BASERELOC && fh->SizeOfOptionalHeader >= directories + 8 * (PE_DIR_BASERELOC + 1)) {
		rva = get_unaligned_le32(opt + directories + 8 * PE_DIR_BASERELOC);
		bytes = get_unaligned_le32(opt + directories + 8 * PE_DIR_BASERELOC + 4);
	}
	st = gb_image_plan_relocations(plan, rva, bytes);
	if (!NT_SUCCESS(st))
		return st;
	base = pe32 || low ? gb_image_next_low_base(out->size) : gb_image_next_base(out->size);
	if (!base) {
		plan->block_count = 0;
		return STATUS_SUCCESS;
	}
	plan->delta = base - out->base;
	if (pe32)
		put_unaligned_le32((u32)base, opt + GB_PE32_IMAGE_BASE);
	else
		put_unaligned_le64(base, opt + GB_PE64_IMAGE_BASE);
	if (out->info.transfer_address)
		out->info.transfer_address += plan->delta;
	out->base = base;
	return STATUS_SUCCESS;
}

static NTSTATUS gb_image_build(struct file *source, enum gb_image_place place, struct gb_image *out)
{
	const struct pe_section_header *table;
	struct gb_image_plan plan = { };
	const struct pe_file_header *fh;
	struct pe_dos_header dos;
	u8 head[24 + 64]; /* the mark, the COFF header, and the start of the optional one */
	loff_t size = i_size_read(file_inode(source));
	u32 nt, hdr_size, file_align;
	u16 count;
	unsigned int i;
	struct file *image;
	NTSTATUS st;

	memset(out, 0, sizeof(*out));
	if (!S_ISREG(file_inode(source)->i_mode) || !(source->f_mode & FMODE_READ))
		return GB_STATUS_INVALID_FILE_SEC;
	if (size > U32_MAX)
		return STATUS_NOT_SUPPORTED;
	memset(&dos, 0, sizeof(dos));
	st = gb_image_read(source, 0, (u8 *)&dos, min_t(u32, sizeof(dos), size));
	if (!NT_SUCCESS(st))
		return st;
	nt = dos.e_lfanew;
	if (dos.e_magic != PE_DOS_SIGNATURE)
		return GB_STATUS_NOT_A_PROGRAM;
	if (nt < sizeof(dos) || (u64)nt + 24 + 64 > size)
		return GB_STATUS_NOT_FOR_WINDOWS;
	st = gb_image_read(source, nt, head, sizeof(head));
	if (!NT_SUCCESS(st))
		return st;
	fh = (const void *)(head + 4);
	file_align = max(get_unaligned_le32(head + 24 + 36), 1U);
	hdr_size = max(get_unaligned_le32(head + 24 + 60),
		       (u32)(nt + 24 + fh->SizeOfOptionalHeader + fh->NumberOfSections * sizeof(*table)));
	if (hdr_size > SZ_1M)
		return GB_STATUS_INVALID_IMAGE;
	hdr_size = min_t(u32, hdr_size, size);
	/* Parse and expose the very same header bytes. Recheck the size and NT
	 * offset in that copy, since the two sizing reads above can race a writer.
	 */
	plan.headers = kvmalloc(hdr_size, GFP_KERNEL_ACCOUNT);
	if (!plan.headers)
		return STATUS_NO_MEMORY;
	plan.header_bytes = hdr_size;
	plan.source = get_file(source);
	st = gb_image_read(source, 0, plan.headers, hdr_size);
	if (!NT_SUCCESS(st))
		goto failed;
	st = gb_image_validate(out, plan.headers, hdr_size, nt, size, &table, &count);
	if (!NT_SUCCESS(st))
		goto failed;
	plan.size = out->size;
	plan.parts = kvmalloc_array(count, sizeof(*plan.parts), GFP_KERNEL_ACCOUNT);
	if (!plan.parts) {
		st = STATUS_NO_MEMORY;
		goto failed;
	}
	/* What no part covers is zero: virtual tails and BSS. A page that has data has all that is in the file there. */
	for (i = 0; i < count; i++) {
		const struct pe_section_header *s = &table[i];
		const u32 raw = round_down(s->PointerToRawData, GB_DISK_SECTOR), pages = PAGE_ALIGN(s->VirtualSize ?: s->SizeOfRawData);
		const u64 bytes = ALIGN((u64)s->SizeOfRawData, file_align);

		if (raw && bytes)
			plan.parts[plan.part_count++] = (struct gb_image_part){
				.rva = s->VirtualAddress,
				.raw = raw,
				.bytes = min3(bytes, (u64)pages, (u64)size - raw),
			};
	}
	if (place != GB_IMAGE_AS_ASKED)
		st = gb_image_move(out, &plan, nt, place == GB_IMAGE_LOW);
	if (!NT_SUCCESS(st))
		goto failed;
	image = gb_image_pages_create(&plan);
	if (IS_ERR(image)) {
		gb_image_free_low_base(out->base != out->preferred ? out->base : 0, out->size);
		return STATUS_NO_MEMORY;
	}
	out->file = image;
	return STATUS_SUCCESS;
failed:
	gb_image_plan_free(&plan);
	return st;
}

/* One layout for all programs that use the same file. It lives as long as a section or a
 * view of it, and a little longer, because the next program often wants the same DLLs.
 * The file is named by identity and time stamps: a changed one gets a layout of its own,
 * and what already runs keeps the old one.
 */
struct gb_image_entry {
	struct list_head node;
	struct gb_image image;
	struct kstat source;
	const struct inode *file; /* the image keeps it open */
	enum gb_image_place place;
	unsigned long used;
};

static DEFINE_MUTEX(gb_images_lock);
static LIST_HEAD(gb_images);

bool gb_image_is_shared(const struct file *file)
{
	return gb_image_is_pages(file);
}

static bool gb_image_same_file(const struct kstat *a, const struct kstat *b)
{
	return a->ino == b->ino && a->dev == b->dev && a->size == b->size &&
	       timespec64_equal(&a->mtime, &b->mtime) && timespec64_equal(&a->ctime, &b->ctime);
}

static void gb_image_forget(struct gb_image_entry *e)
{
	list_del(&e->node);
	gb_image_free_low_base(e->image.base != e->image.preferred ? e->image.base : 0, e->image.size);
	__fput_sync(e->image.file); /* at once: the module may be on its way out */
	kfree(e);
}

/* Caller holds gb_images_lock. Views and descriptors have files of their own. */
static void gb_image_trim(bool all)
{
	struct gb_image_entry *e, *tmp;

	list_for_each_entry_safe(e, tmp, &gb_images, node) {
		if (!all && (gb_image_pages_used(e->image.file) ||
			     time_before(jiffies, e->used + GB_IMAGE_KEEP)))
			continue;
		gb_image_forget(e);
	}
}

NTSTATUS gb_image_shared(struct file *source, enum gb_image_place place, struct gb_image *out)
{
	struct gb_image_entry *e;
	struct kstat now;
	NTSTATUS st;

	if (vfs_getattr(&source->f_path, &now, STATX_BASIC_STATS, AT_STATX_SYNC_AS_STAT))
		return STATUS_FILE_INVALID;
	if (mutex_lock_killable(&gb_images_lock))
		return STATUS_NO_MEMORY;
	list_for_each_entry(e, &gb_images, node) {
		if (e->place == place && gb_image_same_file(&e->source, &now)) {
			st = STATUS_SUCCESS;
			goto found;
		}
	}
	gb_image_trim(false);
	st = STATUS_NO_MEMORY;
	e = kzalloc(sizeof(*e), GFP_KERNEL_ACCOUNT);
	if (!e)
		goto out;
	st = gb_image_build(source, place, &e->image);
	if (!NT_SUCCESS(st)) {
		kfree(e);
		goto out;
	}
	e->source = now;
	e->file = file_inode(source);
	e->place = place;
	list_add(&e->node, &gb_images);
found:
	e->used = jiffies;
	*out = e->image;
	out->file = gb_image_pages_open(e->image.file);
	if (IS_ERR(out->file)) {
		out->file = NULL;
		st = STATUS_NO_MEMORY;
	}
	gb_stream_has_image(source);
out:
	mutex_unlock(&gb_images_lock);
	return st;
}

bool gb_image_runs(const struct inode *inode)
{
	struct gb_image_entry *e, *next;
	bool runs = false;

	mutex_lock(&gb_images_lock);
	list_for_each_entry_safe(e, next, &gb_images, node) {
		if (e->file != inode)
			continue;
		if (gb_image_pages_used(e->image.file))
			runs = true;
		else /* its pages would not be those of the file any more */
			gb_image_forget(e);
	}
	mutex_unlock(&gb_images_lock);
	return runs;
}

/* @name: room for the NT name of a file that is given by a handle, or NULL */
static NTSTATUS gb_image_open_source(const struct gb_image_layout *req, struct file **out, char *name)
{
	ACCESS_MASK granted;
	PVOID file_obj;
	NTSTATUS st;

	if (!req->file_handle) {
		*out = fget(req->file_fd);
		return *out ? STATUS_SUCCESS : STATUS_INVALID_HANDLE;
	}
	st = gb_ob_reference_by_handle((HANDLE)(uintptr_t)req->file_handle, gb_io_file_object_type,
				       &file_obj, &granted);
	if (!NT_SUCCESS(st))
		return st;
	if (!(granted & (GB_FILE_READ_DATA | GB_FILE_EXECUTE)))
		st = STATUS_ACCESS_DENIED;
	else
		*out = gb_file_ref_for_section(file_obj, NULL);
	if (NT_SUCCESS(st) && name)
		gb_file_query_object_name(file_obj, name, GLASSBONE_MAX_WIN_PATH);
	gb_ob_dereference(file_obj);
	if (NT_SUCCESS(st) && !*out)
		st = GB_STATUS_INVALID_FILE_SEC;
	return st;
}

/* The file itself. Who may only execute it cannot read it through its handle, but the loader has to. */
static NTSTATUS gb_image_reopen(const struct file *source, struct gb_image *image)
{
	struct file *file = dentry_open(&source->f_path, O_RDONLY | O_LARGEFILE, current_cred());

	if (IS_ERR(file))
		return STATUS_ACCESS_DENIED;
	image->file = file;
	image->info.file_size = (u32)min_t(loff_t, i_size_read(file_inode(file)), U32_MAX);
	return STATUS_SUCCESS;
}

long gb_image_layout_ioctl(unsigned long arg)
{
	struct gb_image_layout __user *user = (void __user *)arg;
	struct gb_image_layout req;
	struct gb_image image = { };
	struct file *source = NULL;
	char *name = NULL;
	int fd = -1;

	if (copy_from_user(&req, user, sizeof(req)))
		return -EFAULT;
	if (req.flags & ~(GB_IMAGE_LAYOUT_PREFERRED | GB_IMAGE_LAYOUT_SECTION | GB_IMAGE_LAYOUT_FILE))
		return -EINVAL;
	req.fd = -1;
	if (req.name && req.name_room) {
		name = kzalloc(GLASSBONE_MAX_WIN_PATH, GFP_KERNEL);
		if (!name)
			return -ENOMEM;
	}
	if (req.flags & GB_IMAGE_LAYOUT_SECTION)
		req.status = gb_section_loader_image((HANDLE)(uintptr_t)req.file_handle, req.protect, &image, name,
						     GLASSBONE_MAX_WIN_PATH);
	else
		req.status = gb_image_open_source(&req, &source, name);
	if (source) {
		req.status = req.flags & GB_IMAGE_LAYOUT_FILE ?
				     gb_image_reopen(source, &image) :
				     gb_image_shared(source, req.flags & GB_IMAGE_LAYOUT_PREFERRED ? GB_IMAGE_AS_ASKED :
										     GB_IMAGE_SHARED, &image);
		fput(source);
	}
	if (NT_SUCCESS(req.status) && name &&
	    copy_to_user(u64_to_user_ptr(req.name), name, min_t(size_t, strlen(name) + 1, req.name_room))) {
		fput(image.file);
		req.status = STATUS_ACCESS_VIOLATION;
	}
	kfree(name);
	if (NT_SUCCESS(req.status)) {
		fd = get_unused_fd_flags(O_CLOEXEC);
		if (fd < 0) {
			fput(image.file);
			return fd;
		}
		req.fd = fd;
		req.base = image.base;
		req.size = image.size;
		req.file_size = image.info.file_size;
	}
	if (copy_to_user(user, &req, sizeof(req))) {
		if (fd >= 0) {
			put_unused_fd(fd);
			fput(image.file);
		}
		return -EFAULT;
	}
	if (fd >= 0)
		fd_install(fd, image.file);
	return 0;
}

void gb_image_exit(void)
{
	mutex_lock(&gb_images_lock);
	gb_image_trim(true);
	mutex_unlock(&gb_images_lock);
	gb_image_pages_exit();
	gb_stream_exit();
}
