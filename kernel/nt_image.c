// SPDX-License-Identifier: GPL-2.0-only
/*
 * Program images in memory (docs/KERNEL.md, stage K7a).
 *
 * Lays an image file out the way its section table wants it, in a memory file. A layout is
 * shared: every program that loads the same file maps the same pages copy on write, and DLLs
 * are relocated once, to an address that is the same in all programs.
 */
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/mutex.h>
#include <linux/list.h>
#include <linux/string.h>
#include <linux/mm.h>
#include <linux/highmem.h>
#include <linux/pagemap.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/fcntl.h>
#include <linux/stat.h>
#include <linux/jiffies.h>
#include <linux/shmem_fs.h>
#include <linux/random.h>
#include <linux/version.h>
#include <linux/uaccess.h>
#include <linux/sizes.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
#include <linux/unaligned.h>
#else
#include <asm/unaligned.h>
#endif

#include "nt_image.h"
#include "nt_section.h"
#include "nt_ob.h"
#include "nt_file.h"
#include "pe_loader.h"

#define GB_STATUS_INVALID_FILE_SEC   ((NTSTATUS)0xC0000020L)
#define GB_STATUS_INVALID_IMAGE      ((NTSTATUS)0xC000007BL)

#define GB_FILE_READ_DATA            0x01U
#define GB_FILE_EXECUTE              0x20U

#define GB_IMAGE_ALIGNMENT           0x10000ULL
#define GB_IMAGE_MAX_SIZE            (1024ULL * 1024ULL * 1024ULL)
/* Far below the stack and the area where Linux places mappings, which grows down to here. */
#define GB_IMAGE_AREA_START          0x7c0000000000ULL
#define GB_IMAGE_AREA_END            0x7d0000000000ULL
#define GB_IMAGE_KEEP                (60 * HZ)

#define GB_IMAGE_RELOCS_STRIPPED     0x0001U
#define GB_IMAGE_FILE_DLL            0x2000U
#define GB_IMAGE_DYNAMIC_BASE        0x0040U
#define GB_PE64_IMAGE_BASE           24U /* offsets in the optional header */
#define GB_PE64_DIRECTORIES          112U
#define GB_RELOC_BLOCK_HEADER        8U

static DEFINE_MUTEX(gb_image_area_lock);
static u64 gb_image_area_next;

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

static NTSTATUS gb_image_write(struct file *dst, loff_t off, const u8 *src, u32 bytes)
{
	while (bytes) {
		ssize_t n = kernel_write(dst, src, bytes, &off);

		if (n <= 0)
			return STATUS_INSUFFICIENT_RESOURCES;
		src += n;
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
	u32 sa, fa, img, entry, dirs, first_dir, last_rva, last_file;
	u64 preferred;
	bool pe32, has_entry = false;
	unsigned int i;

	/* The caller captured through SizeOfHeaders, including the COFF header. */
	if (get_unaligned_le16(headers) != PE_DOS_SIGNATURE ||
	    get_unaligned_le32(headers + 0x3c) != nt_off ||
	    get_unaligned_le32(headers + nt_off) != PE_NT_SIGNATURE ||
	    !(fh->Characteristics & 2) || !fh->NumberOfSections || fh->NumberOfSections > 96 ||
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
	dirs = get_unaligned_le32(p + first_dir - 4);
	if (dirs > 16 || first_dir + dirs * sizeof(struct pe_data_directory) > fh->SizeOfOptionalHeader)
		return GB_STATUS_INVALID_IMAGE;

	img = opt->SizeOfImage;
	sa = opt->SectionAlignment;
	fa = opt->FileAlignment;
	entry = opt->AddressOfEntryPoint;
	preferred = pe32 ? get_unaligned_le32(p + 28) : opt->ImageBase;
	if (!is_power_of_2(sa) || !is_power_of_2(fa) || fa > SZ_64K || fa > sa ||
	    opt->SizeOfHeaders != hdr_size || !IS_ALIGNED(hdr_size, fa) ||
	    img < hdr_size || !IS_ALIGNED(img, sa) || entry >= img ||
	    !IS_ALIGNED(preferred, GB_IMAGE_ALIGNMENT) ||
	    preferred > (pe32 ? 1ULL << 32 : 1ULL << 47) - img)
		return GB_STATUS_INVALID_IMAGE;
	if (sa < PAGE_SIZE || fa < 512 || img > GB_IMAGE_MAX_SIZE)
		return STATUS_NOT_SUPPORTED;
	for (i = 0; i < dirs; i++) {
		const struct pe_data_directory *dir = (const void *)(p + first_dir + 8 * i);
		u32 limit = i == 4 ? file_size : img; /* Certificates use raw offsets. */

		if (dir->Size && (dir->VirtualAddress >= limit ||
				  dir->Size > limit - dir->VirtualAddress))
			return GB_STATUS_INVALID_IMAGE;
	}

	rows = (const void *)(p + fh->SizeOfOptionalHeader);
	last_rva = last_file = hdr_size;
	for (i = 0; i < fh->NumberOfSections; i++) {
		const struct pe_section_header *s = &rows[i];
		u32 va = s->VirtualAddress, off = s->PointerToRawData;
		u32 raw = s->SizeOfRawData, size = s->VirtualSize ?: raw;

		if (!IS_ALIGNED(va, sa) || va < last_rva || va >= img || size > img - va)
			return GB_STATUS_INVALID_IMAGE;
		last_rva = va + size;
		if (raw) {
			if (!IS_ALIGNED(off, fa) || !IS_ALIGNED(raw, fa) ||
			    off < last_file || off > file_size || raw > file_size - off)
				return GB_STATUS_INVALID_IMAGE;
			last_file = off + raw;
		}
		if ((s->Characteristics & PE_SCN_MEM_EXECUTE) && raw) {
			info->contains_code = 1;
			if (entry >= va && entry - va < min(raw, size))
				has_entry = true;
		}
	}
	if (entry && !has_entry)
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

/* Relocations change single words all over the image. Keep the page they are in at
 * hand: they come sorted by page. The page lock keeps reclaim away from it meanwhile.
 */
struct gb_image_page {
	struct file *file;
	struct page *page;
	pgoff_t index;
};

static void gb_image_page_put(struct gb_image_page *at)
{
	if (!at->page)
		return;
	set_page_dirty(at->page);
	unlock_page(at->page);
	put_page(at->page);
	at->page = NULL;
}

static NTSTATUS gb_image_page_get(struct gb_image_page *at, pgoff_t index)
{
	struct page *page;

	if (at->page && at->index == index)
		return STATUS_SUCCESS;
	gb_image_page_put(at);
	page = shmem_read_mapping_page(at->file->f_mapping, index);
	if (IS_ERR(page))
		return STATUS_NO_MEMORY;
	lock_page(page);
	at->page = page;
	at->index = index;
	return STATUS_SUCCESS;
}

static NTSTATUS gb_image_add(struct gb_image_page *at, u32 rva, u64 delta, u32 width)
{
	__le64 word = 0;
	NTSTATUS st;
	u8 *va;

	if (offset_in_page(rva) + width > PAGE_SIZE) {
		/* A word across two pages is rare. The page must not stay locked for it. */
		gb_image_page_put(at);
		st = gb_image_read(at->file, rva, (u8 *)&word, width);
		if (!NT_SUCCESS(st))
			return st;
		word = cpu_to_le64(le64_to_cpu(word) + delta);
		return gb_image_write(at->file, rva, (const u8 *)&word, width);
	}
	st = gb_image_page_get(at, rva >> PAGE_SHIFT);
	if (!NT_SUCCESS(st))
		return st;
	va = kmap_local_page(at->page);
	if (width == sizeof(u64))
		put_unaligned_le64(get_unaligned_le64(va + offset_in_page(rva)) + delta,
				   va + offset_in_page(rva));
	else
		put_unaligned_le32(get_unaligned_le32(va + offset_in_page(rva)) + (u32)delta,
				   va + offset_in_page(rva));
	kunmap_local(va);
	return STATUS_SUCCESS;
}

/* Applies the base relocations of a finished layout, read from the layout itself. */
static NTSTATUS gb_image_relocate(struct file *image, u32 size, u32 dir_rva, u32 dir_size, u64 delta)
{
	struct gb_image_page at = { .file = image };
	NTSTATUS st = STATUS_SUCCESS;
	u32 pos = 0;
	u8 *dir;

	if (!dir_size)
		return STATUS_SUCCESS;
	dir = kvmalloc(dir_size, GFP_KERNEL_ACCOUNT);
	if (!dir)
		return STATUS_NO_MEMORY;
	st = gb_image_read(image, dir_rva, dir, dir_size);
	while (NT_SUCCESS(st) && dir_size - pos >= GB_RELOC_BLOCK_HEADER) {
		u32 page = get_unaligned_le32(dir + pos);
		u32 bytes = get_unaligned_le32(dir + pos + 4), i;

		if (!bytes)
			break;
		if (bytes < GB_RELOC_BLOCK_HEADER || bytes > dir_size - pos) {
			st = GB_STATUS_INVALID_IMAGE;
			break;
		}
		for (i = GB_RELOC_BLOCK_HEADER; i + sizeof(u16) <= bytes; i += sizeof(u16)) {
			u16 entry = get_unaligned_le16(dir + pos + i);
			u32 type = entry >> 12, width;
			u64 rva = (u64)page + (entry & 0xfff);

			if (type == PE_REL_BASED_ABSOLUTE)
				continue;
			if (type != PE_REL_BASED_DIR64 && type != PE_REL_BASED_HIGHLOW) {
				st = STATUS_NOT_SUPPORTED;
				break;
			}
			width = type == PE_REL_BASED_DIR64 ? sizeof(u64) : sizeof(u32);
			if (rva + width > size) {
				st = GB_STATUS_INVALID_IMAGE;
				break;
			}
			st = gb_image_add(&at, (u32)rva, delta, width);
			if (!NT_SUCCESS(st))
				break;
		}
		pos += bytes;
		cond_resched();
	}
	gb_image_page_put(&at);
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

/* As Windows, relocate a DLL once for all programs instead of once in each of them. */
static NTSTATUS gb_image_move(struct gb_image *out, const u8 *headers, u32 nt)
{
	const struct pe_file_header *fh = (const void *)(headers + nt + 4);
	const u8 *opt = (const u8 *)(fh + 1);
	u32 dirs, rva = 0, bytes = 0;
	__le64 field;
	NTSTATUS st;
	u64 base;

	if (out->info.machine != PE_MACHINE_AMD64 || !(fh->Characteristics & GB_IMAGE_FILE_DLL) ||
	    (fh->Characteristics & GB_IMAGE_RELOCS_STRIPPED) ||
	    !(out->info.dll_characteristics & GB_IMAGE_DYNAMIC_BASE))
		return STATUS_SUCCESS;
	base = gb_image_next_base(out->size);
	if (!base)
		return STATUS_SUCCESS;
	dirs = get_unaligned_le32(opt + GB_PE64_DIRECTORIES - 4);
	if (dirs > PE_DIR_BASERELOC) {
		rva = get_unaligned_le32(opt + GB_PE64_DIRECTORIES + 8 * PE_DIR_BASERELOC);
		bytes = get_unaligned_le32(opt + GB_PE64_DIRECTORIES + 8 * PE_DIR_BASERELOC + 4);
	}
	st = gb_image_relocate(out->file, out->size, rva, bytes, base - out->base);
	if (!NT_SUCCESS(st))
		return st;
	field = cpu_to_le64(base);
	st = gb_image_write(out->file, opt + GB_PE64_IMAGE_BASE - headers, (const u8 *)&field,
			    sizeof(field));
	if (!NT_SUCCESS(st))
		return st;
	if (out->info.transfer_address)
		out->info.transfer_address += base - out->base;
	out->base = base;
	return STATUS_SUCCESS;
}

static NTSTATUS gb_image_build(struct file *source, bool movable, struct gb_image *out)
{
	const struct pe_section_header *table;
	struct pe_dos_header dos;
	loff_t size = i_size_read(file_inode(source));
	u32 nt, hdr_size;
	u16 count;
	unsigned int i;
	struct file *image;
	u8 *headers, *scratch;
	NTSTATUS st;

	memset(out, 0, sizeof(*out));
	if (!S_ISREG(file_inode(source)->i_mode) || !(source->f_mode & FMODE_READ))
		return GB_STATUS_INVALID_FILE_SEC;
	if (size > U32_MAX)
		return STATUS_NOT_SUPPORTED;
	if (size < sizeof(dos))
		return GB_STATUS_INVALID_IMAGE;
	st = gb_image_read(source, 0, (u8 *)&dos, sizeof(dos));
	if (!NT_SUCCESS(st))
		return st;
	nt = dos.e_lfanew;
	if (dos.e_magic != PE_DOS_SIGNATURE || nt < sizeof(dos) || (u64)nt + 24 + 64 > size)
		return GB_STATUS_INVALID_IMAGE;
	st = gb_image_read(source, (loff_t)nt + 24 + 60, (u8 *)&hdr_size, sizeof(hdr_size));
	if (!NT_SUCCESS(st))
		return st;
	if (hdr_size > size || (u64)nt + 24 + 64 > hdr_size)
		return GB_STATUS_INVALID_IMAGE;
	if (hdr_size > SZ_1M)
		return STATUS_NOT_SUPPORTED;
	/* Parse and expose the very same header bytes. Recheck the size and NT
	 * offset in that copy, since the two sizing reads above can race a writer.
	 */
	headers = kvmalloc(hdr_size + SZ_64K, GFP_KERNEL_ACCOUNT);
	if (!headers)
		return STATUS_NO_MEMORY;
	scratch = headers + hdr_size;
	st = gb_image_read(source, 0, headers, hdr_size);
	if (!NT_SUCCESS(st))
		goto out;
	st = gb_image_validate(out, headers, hdr_size, nt, size, &table, &count);
	if (!NT_SUCCESS(st))
		goto out;
	image = gb_sec_shmem_setup("gb_image", out->size);
	if (IS_ERR(image)) {
		st = STATUS_NO_MEMORY;
		goto out;
	}
	out->file = image;
	st = gb_image_write(image, 0, headers, hdr_size);
	/* shmem holes supply the zero-filled virtual tails, BSS and RVA gaps. */
	for (i = 0; NT_SUCCESS(st) && i < count; i++) {
		const struct pe_section_header *s = &table[i];
		u32 raw = s->SizeOfRawData, copy = min(raw, s->VirtualSize ?: raw);
		u32 done = 0;

		while (done < copy) {
			u32 n = min_t(u32, copy - done, SZ_64K);

			st = gb_image_read(source, s->PointerToRawData + done, scratch, n);
			if (!NT_SUCCESS(st))
				break;
			st = gb_image_write(image, s->VirtualAddress + done, scratch, n);
			if (!NT_SUCCESS(st))
				break;
			done += n;
			cond_resched();
		}
	}
	if (NT_SUCCESS(st) && movable)
		st = gb_image_move(out, headers, nt);
	if (!NT_SUCCESS(st)) {
		fput(image);
		out->file = NULL;
	}
out:
	kvfree(headers);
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
	bool movable;
	unsigned long used;
};

static DEFINE_MUTEX(gb_images_lock);
static LIST_HEAD(gb_images);
static const char gb_image_mark; /* its address marks the files of shared layouts */

bool gb_image_is_shared(const struct file *file)
{
	return file && file->private_data == &gb_image_mark;
}

static bool gb_image_same_file(const struct kstat *a, const struct kstat *b)
{
	return a->ino == b->ino && a->dev == b->dev && a->size == b->size &&
	       timespec64_equal(&a->mtime, &b->mtime) && timespec64_equal(&a->ctime, &b->ctime);
}

/* Caller holds gb_images_lock. Views and descriptors hold the file, so one reference is ours. */
static void gb_image_trim(bool all)
{
	struct gb_image_entry *e, *tmp;

	list_for_each_entry_safe(e, tmp, &gb_images, node) {
		if (!all && (file_count(e->image.file) > 1 ||
			     time_before(jiffies, e->used + GB_IMAGE_KEEP)))
			continue;
		list_del(&e->node);
		fput(e->image.file);
		kfree(e);
	}
}

NTSTATUS gb_image_shared(struct file *source, bool movable, struct gb_image *out)
{
	struct gb_image_entry *e;
	struct kstat now;
	NTSTATUS st;

	if (vfs_getattr(&source->f_path, &now, STATX_BASIC_STATS, AT_STATX_SYNC_AS_STAT))
		return STATUS_FILE_INVALID;
	if (mutex_lock_killable(&gb_images_lock))
		return STATUS_NO_MEMORY;
	list_for_each_entry(e, &gb_images, node) {
		if (e->movable == movable && gb_image_same_file(&e->source, &now)) {
			st = STATUS_SUCCESS;
			goto found;
		}
	}
	gb_image_trim(false);
	st = STATUS_NO_MEMORY;
	e = kzalloc(sizeof(*e), GFP_KERNEL_ACCOUNT);
	if (!e)
		goto out;
	st = gb_image_build(source, movable, &e->image);
	if (!NT_SUCCESS(st)) {
		kfree(e);
		goto out;
	}
	/* Nobody may write to what everybody runs. Private views still copy on write. */
	SHMEM_I(file_inode(e->image.file))->seals = F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW |
						    F_SEAL_WRITE;
	e->image.file->private_data = (void *)&gb_image_mark;
	e->source = now;
	e->movable = movable;
	list_add(&e->node, &gb_images);
found:
	e->used = jiffies;
	*out = e->image;
	get_file(out->file);
out:
	mutex_unlock(&gb_images_lock);
	return st;
}

static NTSTATUS gb_image_open_source(const struct gb_image_layout *req, struct file **out)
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
		*out = gb_file_ref_object_filp(file_obj, NULL);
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
	if (req.flags & GB_IMAGE_LAYOUT_SECTION) {
		name = kzalloc(GLASSBONE_MAX_WIN_PATH, GFP_KERNEL);
		req.status = name ? gb_section_loader_image((HANDLE)(uintptr_t)req.file_handle, req.protect, &image, name,
							   GLASSBONE_MAX_WIN_PATH) : STATUS_NO_MEMORY;
		if (NT_SUCCESS(req.status) && req.name && req.name_room &&
		    copy_to_user(u64_to_user_ptr(req.name), name, min_t(size_t, strlen(name) + 1, req.name_room))) {
			fput(image.file);
			req.status = STATUS_ACCESS_VIOLATION;
		}
		kfree(name);
	} else {
		req.status = gb_image_open_source(&req, &source);
	}
	if (source) {
		req.status = req.flags & GB_IMAGE_LAYOUT_FILE ?
				     gb_image_reopen(source, &image) :
				     gb_image_shared(source, !(req.flags & GB_IMAGE_LAYOUT_PREFERRED), &image);
		fput(source);
	}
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
}
