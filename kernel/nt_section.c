// SPDX-License-Identifier: GPL-2.0-only
/*
 * Kernel Section objects and mapped views (docs/KERNEL.md, stage K7a).
 *
 * Implements the real Object Manager `Section` type (`MmSectionObjectType`),
 * shmem-backed pagefile sections (anonymous and named, with automatic unlink on
 * last handle close so named sections never leak across runs), file-backed
 * sections, 64KB-aligned user views via vm_mmap/vm_munmap, NtExtendSection via
 * vfs_truncate, NtQuerySection, NtAreMappedFilesTheSame, and Ring-0 helpers
 * for MmCreateSection / MmMapViewInSystemSpace / NtAlpcCreatePortSection.
 */
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/mutex.h>
#include <linux/list.h>
#include <linux/ctype.h>
#include <linux/string.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/sched/task.h>
#include <linux/kthread.h>
#include <linux/workqueue.h>
#include <linux/completion.h>
#include <linux/pid.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/shmem_fs.h>
#include <linux/vmalloc.h>
#include <linux/version.h>
#include <linux/uaccess.h>

#if LINUX_VERSION_CODE >= KERNEL_VERSION(7, 0, 0)
static inline struct file *gb_sec_shmem_setup(const char *name, loff_t size)
{
	vma_flags_t flags = { };

	return shmem_file_setup(name, size, flags);
}
#else
static inline struct file *gb_sec_shmem_setup(const char *name, loff_t size)
{
	return shmem_file_setup(name, size, 0);
}
#endif

#include "nt_section.h"
#include "nt_exports.h"
#include "nt_file.h"
#include "nt_ob.h"
#include "nt_ps.h"
#include "nt_services.h"

/* ---- NT Section ABI constants ---- */

#define GB_SEC_ALL_ACCESS            0x000F001FU
#define GB_OBJ_INHERIT               0x00000002U
#define GB_OBJ_OPENIF                0x00000080U

#define GB_SEC_FILE                  0x00800000U
#define GB_SEC_IMAGE                 0x01000000U
#define GB_SEC_RESERVE               0x04000000U
#define GB_SEC_COMMIT                0x08000000U
#define GB_SEC_NOCACHE               0x10000000U

#define GB_PAGE_NOACCESS             0x01U
#define GB_PAGE_READONLY             0x02U
#define GB_PAGE_READWRITE            0x04U
#define GB_PAGE_WRITECOPY            0x08U
#define GB_PAGE_EXECUTE              0x10U
#define GB_PAGE_EXECUTE_READ         0x20U
#define GB_PAGE_EXECUTE_READWRITE    0x40U
#define GB_PAGE_EXECUTE_WRITECOPY    0x80U

#define GB_MEM_PRESERVE_PLACEHOLDER  0x00000002U

#define GB_SEC_ALLOC_GRANULARITY     0x10000ULL /* 64KB Windows view granularity */
#define GB_SEC_MAX_SHMEM_SIZE        (1024ULL * 1024ULL * 1024ULL) /* 1 GiB cap */

#define GB_SEC_INFO_BASIC            0U
#define GB_SEC_INFO_IMAGE            1U
#define GB_SEC_INFO_ORIG_BASE        3U

#define GB_STATUS_OBJECT_NAME_EXISTS ((NTSTATUS)0x40000000L)
#define GB_STATUS_NOT_MAPPED_VIEW    ((NTSTATUS)0xC0000019L)
#define GB_STATUS_INVALID_VIEW_SIZE  ((NTSTATUS)0xC000001FL)
#define GB_STATUS_INVALID_FILE_SEC   ((NTSTATUS)0xC0000020L)
#define GB_STATUS_INVALID_PAGE_PROT  ((NTSTATUS)0xC0000045L)
#define GB_STATUS_NOT_SAME_DEVICE    ((NTSTATUS)0xC00000D4L)

POBJECT_TYPE gb_mm_section_object_type;

/* Exact x64 SECTION_BASIC_INFORMATION (24 bytes) */
struct gb_sec_basic_info_u {
	u64 base_address;
	u32 allocation_attributes;
	u32 _pad;
	u64 maximum_size;
};

struct gb_section {
	struct list_head reg_node;
	char name_key[256];
	char file_nt_path[260];
	bool registered;
	struct file *file;
	u64 max_size;
	u32 page_prot;
	u32 alloc_attrs;
	bool readonly;
	bool is_file_backed;
};

struct gb_sec_view {
	struct list_head node;
	u32 tgid;
	u32 win_prot;
	u64 base;
	u64 size;
	struct gb_section *sec; /* referenced via gb_ob_reference */
};

struct gb_sec_sys_view {
	struct list_head node;
	void *va;
	size_t size;
	struct page **pages;
	unsigned int npages;
	struct gb_section *sec;
};

static void gb_sec_sys_view_free(struct gb_sec_sys_view *sv)
{
	unsigned int i;

	if (!sv)
		return;
	if (sv->pages) {
		vunmap(sv->va);
		for (i = 0; i < sv->npages; i++) {
			if (sv->pages[i])
				put_page(sv->pages[i]);
		}
		kvfree(sv->pages);
	} else {
		vfree(sv->va);
	}
	if (sv->sec)
		gb_ob_dereference(sv->sec);
	kfree(sv);
}

static DEFINE_MUTEX(gb_sec_lock);
static LIST_HEAD(gb_sec_named_list);
static LIST_HEAD(gb_sec_views);
static LIST_HEAD(gb_sec_sys_views);

/* ---- Name normalization ---- */

static size_t gb_sec_append_wstr_norm(char *out, size_t pos, size_t cap,
				      const WCHAR *wbuf, size_t nchars)
{
	size_t i = 0;

	while (i < nchars && (wbuf[i] == '\\' || wbuf[i] == '/'))
		i++;
	while (nchars > i && (wbuf[nchars - 1] == '\\' || wbuf[nchars - 1] == '/'))
		nchars--;
	if (i >= nchars)
		return pos;
	if (pos > 0 && out[pos - 1] != '\\' && pos + 1 < cap)
		out[pos++] = '\\';
	for (; i < nchars && pos + 1 < cap; i++) {
		WCHAR c = wbuf[i];

		if (c == '/')
			c = '\\';
		if (c < 128)
			out[pos++] = (char)tolower((unsigned char)c);
	}
	out[pos] = '\0';
	return pos;
}

static bool gb_sec_read_oa_key(u64 oa_ptr, char *out_key, size_t cap, ULONG *out_attrs)
{
	OBJECT_ATTRIBUTES oa;
	UNICODE_STRING us;
	WCHAR *wbuf;
	size_t nchars, pos = 0;

	out_key[0] = '\0';
	if (out_attrs)
		*out_attrs = 0;
	if (!oa_ptr)
		return false;
	if (copy_from_user(&oa, (const void __user *)(uintptr_t)oa_ptr, sizeof(oa)))
		return false;
	if (out_attrs)
		*out_attrs = oa.Attributes;
	if (!oa.ObjectName)
		return false;
	if (copy_from_user(&us, (const void __user *)oa.ObjectName, sizeof(us)))
		return false;
	if (us.Length == 0 || !us.Buffer)
		return false;
	nchars = us.Length / sizeof(WCHAR);
	if (nchars > 512)
		nchars = 512;
	wbuf = kmalloc_array(nchars, sizeof(WCHAR), GFP_KERNEL);
	if (!wbuf)
		return false;
	if (copy_from_user(wbuf, (const void __user *)us.Buffer, nchars * sizeof(WCHAR))) {
		kfree(wbuf);
		return false;
	}
	if (oa.RootDirectory && wbuf[0] != '\\' && wbuf[0] != '/') {
		PVOID root_obj = NULL;

		if (NT_SUCCESS(gb_ob_reference_by_handle(oa.RootDirectory, NULL, &root_obj, NULL))) {
			UNICODE_STRING rname;
			WCHAR *rbuf = kmalloc_array(256, sizeof(WCHAR), GFP_KERNEL);

			if (rbuf &&
			    NT_SUCCESS(gb_ob_query_name(root_obj, &rname, rbuf, 256)) &&
			    rname.Buffer && rname.Length > 0)
				pos = gb_sec_append_wstr_norm(out_key, pos, cap,
							      rname.Buffer,
							      rname.Length / sizeof(WCHAR));
			kfree(rbuf);
			gb_ob_dereference(root_obj);
		}
	}
	pos = gb_sec_append_wstr_norm(out_key, pos, cap, wbuf, nchars);
	kfree(wbuf);
	return pos > 0;
}

static struct gb_section *gb_sec_find_named_locked(const char *key)
{
	struct gb_section *s;

	list_for_each_entry(s, &gb_sec_named_list, reg_node) {
		if (!strcmp(s->name_key, key))
			return s;
	}
	return NULL;
}

static NTSTATUS gb_sec_write_handle_user(u64 out_ptr, HANDLE h)
{
	u64 v = (u64)(uintptr_t)h;

	if (!out_ptr)
		return STATUS_ACCESS_VIOLATION;
	return copy_to_user((void __user *)(uintptr_t)out_ptr, &v, sizeof(v)) ?
		STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
}

/* ---- Object Manager Close / Delete procedures ---- */

static void gb_sec_unlink_named(struct gb_section *sec)
{
	mutex_lock(&gb_sec_lock);
	if (sec->registered) {
		list_del_init(&sec->reg_node);
		sec->registered = false;
	}
	mutex_unlock(&gb_sec_lock);
}

static void gb_sec_close(PEPROCESS proc, PVOID obj, ULONG handle_count)
{
	(void)proc;
	if (handle_count <= 1)
		gb_sec_unlink_named((struct gb_section *)obj);
}

static void gb_sec_delete(PVOID obj)
{
	struct gb_section *sec = obj;

	gb_sec_unlink_named(sec);
	if (sec->file) {
		fput(sec->file);
		sec->file = NULL;
	}
}

static const struct gb_ob_native_procs gb_sec_procs = {
	.close_proc  = gb_sec_close,
	.delete_proc = gb_sec_delete,
};

/* ---- Protection helpers ---- */

static bool gb_sec_prot_valid(u32 win_prot)
{
	switch (win_prot & 0xFFU) {
	case 0:
	case GB_PAGE_NOACCESS:
	case GB_PAGE_READONLY:
	case GB_PAGE_READWRITE:
	case GB_PAGE_WRITECOPY:
	case GB_PAGE_EXECUTE:
	case GB_PAGE_EXECUTE_READ:
	case GB_PAGE_EXECUTE_READWRITE:
	case GB_PAGE_EXECUTE_WRITECOPY:
		return true;
	default:
		return false;
	}
}

static void gb_sec_prot_to_linux(u32 win_prot, bool sec_readonly,
				 unsigned long *out_prot, unsigned long *out_flags)
{
	u32 base = win_prot & 0xFFU;
	bool cow = (base == GB_PAGE_WRITECOPY || base == GB_PAGE_EXECUTE_WRITECOPY);
	unsigned long p = PROT_READ;

	switch (base) {
	case GB_PAGE_NOACCESS:
		p = PROT_NONE;
		break;
	case GB_PAGE_READONLY:
		p = PROT_READ;
		break;
	case GB_PAGE_READWRITE:
		p = sec_readonly ? PROT_READ : (PROT_READ | PROT_WRITE);
		break;
	case GB_PAGE_WRITECOPY:
		p = PROT_READ | PROT_WRITE;
		break;
	case GB_PAGE_EXECUTE:
	case GB_PAGE_EXECUTE_READ:
		p = PROT_READ | PROT_EXEC;
		break;
	case GB_PAGE_EXECUTE_READWRITE:
		p = sec_readonly ? (PROT_READ | PROT_EXEC) :
				   (PROT_READ | PROT_WRITE | PROT_EXEC);
		break;
	case GB_PAGE_EXECUTE_WRITECOPY:
		p = PROT_READ | PROT_WRITE | PROT_EXEC;
		break;
	default:
		p = sec_readonly ? PROT_READ : (PROT_READ | PROT_WRITE);
		break;
	}

	*out_prot = p;
	*out_flags = cow ? MAP_PRIVATE : MAP_SHARED;
}

/* ---- Cross-subsystem helpers ---- */

void gb_section_on_process_exit(u32 tgid)
{
	struct gb_sec_view *v, *tmp;
	LIST_HEAD(dead);

	mutex_lock(&gb_sec_lock);
	list_for_each_entry_safe(v, tmp, &gb_sec_views, node) {
		if (v->tgid == tgid)
			list_move(&v->node, &dead);
	}
	mutex_unlock(&gb_sec_lock);

	list_for_each_entry_safe(v, tmp, &dead, node) {
		list_del(&v->node);
		if (v->sec)
			gb_ob_dereference(v->sec);
		kfree(v);
	}
}

struct file *gb_section_ref_file(HANDLE sec_h, u64 *out_size)
{
	PVOID obj = NULL;
	struct gb_section *sec;
	struct file *f = NULL;

	if (!NT_SUCCESS(gb_ob_reference_by_handle(sec_h, gb_mm_section_object_type, &obj, NULL)))
		return NULL;
	sec = obj;
	mutex_lock(&gb_sec_lock);
	if (sec->file)
		f = get_file(sec->file);
	if (out_size)
		*out_size = sec->max_size;
	mutex_unlock(&gb_sec_lock);
	gb_ob_dereference(obj);
	return f;
}

NTSTATUS gb_section_create_kernel(PVOID *out_obj, u64 max_size, u32 page_prot,
				  u32 alloc_attrs, struct file *backing_file)
{
	PVOID obj = NULL;
	struct gb_section *sec;
	struct file *f = NULL;
	u64 sz;
	NTSTATUS st;

	if (!out_obj)
		return STATUS_INVALID_PARAMETER;
	*out_obj = NULL;

	if (backing_file) {
		loff_t fsz = i_size_read(file_inode(backing_file));

		sz = max_size ? PAGE_ALIGN(max_size) :
		     (fsz > 0 ? PAGE_ALIGN((u64)fsz) : PAGE_SIZE);
		f = get_file(backing_file);
	} else {
		sz = max_size ? PAGE_ALIGN(max_size) : PAGE_SIZE;
		if (sz == 0 || sz > GB_SEC_MAX_SHMEM_SIZE)
			return STATUS_NO_MEMORY;
		f = gb_sec_shmem_setup("gb_ksec", (loff_t)sz);
		if (IS_ERR(f))
			return STATUS_NO_MEMORY;
	}

	st = gb_ob_create_object(gb_mm_section_object_type, NULL, 0, NULL, sizeof(*sec), &obj);
	if (!NT_SUCCESS(st)) {
		fput(f);
		return st;
	}
	sec = obj;
	INIT_LIST_HEAD(&sec->reg_node);
	sec->file = f;
	sec->max_size = sz;
	sec->page_prot = page_prot ? page_prot : GB_PAGE_READWRITE;
	sec->alloc_attrs = alloc_attrs ? alloc_attrs : GB_SEC_COMMIT;
	sec->readonly = (page_prot & 0xFFU) == GB_PAGE_READONLY;
	sec->is_file_backed = backing_file != NULL;

	*out_obj = obj;
	return STATUS_SUCCESS;
}

static bool gb_sec_oa_key_kernel(POBJECT_ATTRIBUTES oa, char *out_key, size_t cap, ULONG *out_attrs)
{
	size_t i, n, pos = 0;

	if (out_attrs)
		*out_attrs = 0;
	if (!oa)
		return false;
	if (out_attrs)
		*out_attrs = oa->Attributes;
	if (!oa->ObjectName || !oa->ObjectName->Buffer || oa->ObjectName->Length == 0)
		return false;
	n = oa->ObjectName->Length / sizeof(WCHAR);
	for (i = 0; i < n && pos + 1 < cap; i++) {
		WCHAR c = oa->ObjectName->Buffer[i];
		if (c == '/')
			c = '\\';
		if (c >= 'A' && c <= 'Z')
			c += ('a' - 'A');
		out_key[pos++] = (c < 0x80) ? (char)c : '?';
	}
	out_key[pos] = '\0';
	return pos > 0;
}

NTSTATUS gb_section_create_handle_kernel(PHANDLE out_h, ACCESS_MASK access,
					 POBJECT_ATTRIBUTES oa, PLARGE_INTEGER max_sz,
					 ULONG page_prot, ULONG alloc_attrs, HANDLE file_h)
{
	char key[256];
	ULONG oa_attrs = 0;
	bool has_name;
	struct file *backing = NULL;
	PVOID obj = NULL;
	struct gb_section *sec;
	HANDLE h = NULL;
	NTSTATUS st;

	if (!out_h)
		return STATUS_INVALID_PARAMETER;
	*out_h = NULL;

	has_name = gb_sec_oa_key_kernel(oa, key, sizeof(key), &oa_attrs);
	if (has_name) {
		PVOID existing = NULL;

		mutex_lock(&gb_sec_lock);
		sec = gb_sec_find_named_locked(key);
		if (sec) {
			existing = sec;
			gb_ob_reference(existing);
		}
		mutex_unlock(&gb_sec_lock);
		if (existing) {
			if (!(oa_attrs & GB_OBJ_OPENIF)) {
				gb_ob_dereference(existing);
				return STATUS_OBJECT_NAME_COLLISION;
			}
			st = gb_ob_create_handle(existing, access ? access : GB_SEC_ALL_ACCESS,
						 (oa_attrs & GB_OBJ_INHERIT) | GB_OBJ_KERNEL_HANDLE,
						 &h);
			gb_ob_dereference(existing);
			if (NT_SUCCESS(st))
				*out_h = h;
			return NT_SUCCESS(st) ? GB_STATUS_OBJECT_NAME_EXISTS : st;
		}
	}

	if (file_h) {
		backing = gb_file_ref_filp(file_h, NULL);
		if (!backing)
			backing = gb_khandle_ref_file(file_h);
		if (!backing)
			return STATUS_INVALID_HANDLE;
	}

	st = gb_section_create_kernel(&obj, max_sz ? (u64)max_sz->QuadPart : 0,
				      page_prot, alloc_attrs, backing);
	if (backing)
		fput(backing);
	if (!NT_SUCCESS(st))
		return st;

	sec = obj;
	if (has_name) {
		strscpy(sec->name_key, key, sizeof(sec->name_key));
		mutex_lock(&gb_sec_lock);
		list_add_tail(&sec->reg_node, &gb_sec_named_list);
		sec->registered = true;
		mutex_unlock(&gb_sec_lock);
	}

	st = gb_ob_create_handle(obj, access ? access : GB_SEC_ALL_ACCESS,
				 (oa_attrs & GB_OBJ_INHERIT) | GB_OBJ_KERNEL_HANDLE, &h);
	gb_ob_dereference(obj);
	if (!NT_SUCCESS(st))
		return st;
	*out_h = h;
	return STATUS_SUCCESS;
}

NTSTATUS gb_section_open_handle_kernel(PHANDLE out_h, ACCESS_MASK access, POBJECT_ATTRIBUTES oa)
{
	char key[256];
	ULONG oa_attrs = 0;
	PVOID existing = NULL;
	struct gb_section *sec;
	HANDLE h = NULL;
	NTSTATUS st;

	if (!out_h)
		return STATUS_INVALID_PARAMETER;
	*out_h = NULL;
	if (!gb_sec_oa_key_kernel(oa, key, sizeof(key), &oa_attrs))
		return STATUS_OBJECT_NAME_NOT_FOUND;

	mutex_lock(&gb_sec_lock);
	sec = gb_sec_find_named_locked(key);
	if (sec) {
		existing = sec;
		gb_ob_reference(existing);
	}
	mutex_unlock(&gb_sec_lock);
	if (!existing)
		return STATUS_OBJECT_NAME_NOT_FOUND;

	st = gb_ob_create_handle(existing, access ? access : GB_SEC_ALL_ACCESS,
				 (oa_attrs & GB_OBJ_INHERIT) | GB_OBJ_KERNEL_HANDLE, &h);
	gb_ob_dereference(existing);
	if (!NT_SUCCESS(st))
		return st;
	*out_h = h;
	return STATUS_SUCCESS;
}

NTSTATUS gb_section_map_system_ex(PVOID sec_obj, PVOID *mapped_base, SIZE_T *view_sz,
				  PLARGE_INTEGER section_off)
{
	struct gb_section *sec;
	struct gb_sec_sys_view *sv;
	struct file *f = NULL;
	bool is_file_backed = false;
	u64 max_size, aligned_off = 0, avail;
	size_t req_sz, sz;
	void *va = NULL;
	struct page **pages = NULL;
	unsigned int npages = 0, i;
	pgoff_t start_pg;
	loff_t pos;

	if (!sec_obj || !mapped_base || !view_sz)
		return STATUS_INVALID_PARAMETER;
	if (gb_ob_type_of(sec_obj) != gb_mm_section_object_type)
		return STATUS_OBJECT_TYPE_MISMATCH;

	sec = sec_obj;
	mutex_lock(&gb_sec_lock);
	max_size = sec->max_size;
	is_file_backed = sec->is_file_backed;
	if (sec->file)
		f = get_file(sec->file);
	mutex_unlock(&gb_sec_lock);

	req_sz = *view_sz;
	if (section_off) {
		u64 raw_off = (u64)section_off->QuadPart;
		u64 rem = raw_off & 0xFFFFULL;

		aligned_off = raw_off & ~0xFFFFULL;
		if (aligned_off >= max_size) {
			if (f)
				fput(f);
			return STATUS_INVALID_VIEW_SIZE;
		}
		if (req_sz) {
			if (req_sz + rem < req_sz) {
				if (f)
					fput(f);
				return STATUS_INVALID_VIEW_SIZE;
			}
			req_sz += (size_t)rem;
		}
		section_off->QuadPart = (LONGLONG)aligned_off;
	}

	avail = max_size - aligned_off;
	if (req_sz) {
		if (req_sz > avail) {
			if (f)
				fput(f);
			return STATUS_INVALID_VIEW_SIZE;
		}
		sz = PAGE_ALIGN(req_sz);
		if (sz > avail)
			sz = (size_t)PAGE_ALIGN(avail);
	} else {
		sz = (size_t)avail;
	}

	if (sz == 0 || sz > (128U << 20)) {
		if (f)
			fput(f);
		return STATUS_INVALID_PARAMETER;
	}

	start_pg = (pgoff_t)(aligned_off >> PAGE_SHIFT);
	pos = (loff_t)aligned_off;

	/*
	 * For pagefile/shmem sections, map the exact backing shmem pages with
	 * vmap() so kernel/session views (MmMapViewInSessionSpace) and user
	 * views (MmMapViewOfSection / NtMapViewOfSection) share physical RAM.
	 */
	if (f && !is_file_backed) {
		npages = (unsigned int)(PAGE_ALIGN(sz) >> PAGE_SHIFT);
		pages = kvcalloc(npages, sizeof(*pages), GFP_KERNEL);
		if (!pages) {
			fput(f);
			return STATUS_NO_MEMORY;
		}
		for (i = 0; i < npages; i++) {
			struct page *pg = shmem_read_mapping_page(f->f_mapping, start_pg + (pgoff_t)i);

			if (IS_ERR(pg)) {
				while (i--)
					put_page(pages[i]);
				kvfree(pages);
				fput(f);
				return STATUS_NO_MEMORY;
			}
			pages[i] = pg;
		}
		va = vmap(pages, npages, VM_MAP, PAGE_KERNEL);
		fput(f);
		if (!va) {
			for (i = 0; i < npages; i++)
				put_page(pages[i]);
			kvfree(pages);
			return STATUS_NO_MEMORY;
		}
	} else {
		va = vzalloc(sz);
		if (!va) {
			if (f)
				fput(f);
			return STATUS_NO_MEMORY;
		}
		if (f) {
			size_t done = 0;

			while (done < sz) {
				ssize_t nr = kernel_read(f, (u8 *)va + done, sz - done, &pos);

				if (nr <= 0)
					break;
				done += (size_t)nr;
			}
			fput(f);
		}
	}

	sv = kzalloc(sizeof(*sv), GFP_KERNEL);
	if (!sv) {
		if (pages) {
			vunmap(va);
			for (i = 0; i < npages; i++)
				put_page(pages[i]);
			kvfree(pages);
		} else {
			vfree(va);
		}
		return STATUS_NO_MEMORY;
	}
	gb_ob_reference(sec_obj);
	sv->va = va;
	sv->size = sz;
	sv->pages = pages;
	sv->npages = npages;
	sv->sec = sec;

	mutex_lock(&gb_sec_lock);
	list_add_tail(&sv->node, &gb_sec_sys_views);
	mutex_unlock(&gb_sec_lock);

	*mapped_base = va;
	*view_sz = sz;
	return STATUS_SUCCESS;
}

NTSTATUS gb_section_map_system(PVOID sec_obj, PVOID *mapped_base, SIZE_T *view_sz)
{
	return gb_section_map_system_ex(sec_obj, mapped_base, view_sz, NULL);
}

NTSTATUS gb_section_unmap_system(PVOID mapped_base)
{
	struct gb_sec_sys_view *sv, *found = NULL;

	if (!mapped_base)
		return STATUS_SUCCESS;
	mutex_lock(&gb_sec_lock);
	list_for_each_entry(sv, &gb_sec_sys_views, node) {
		if (sv->va == mapped_base) {
			list_del(&sv->node);
			found = sv;
			break;
		}
	}
	mutex_unlock(&gb_sec_lock);
	gb_sec_sys_view_free(found);
	return STATUS_SUCCESS;
}

struct gb_sec_mm_work {
	struct work_struct work;
	struct completion done;
	struct mm_struct *mm;
	struct file *file;
	u64 req_base;
	u64 zero_bits;
	u64 aligned_off;
	u64 aligned_len;
	unsigned long prot;
	unsigned long map_flags;
	unsigned long mapped;
	bool is_unmap;
	unsigned long unmap_addr;
	unsigned long unmap_len;
};

static unsigned long gb_sec_vm_mmap_current(struct file *f, u64 req_base, u64 zero_bits,
					    u64 aligned_off, u64 aligned_len,
					    unsigned long prot, unsigned long map_flags)
{
	if (req_base != 0) {
		unsigned long fixed_addr = (unsigned long)(req_base & PAGE_MASK);

		return vm_mmap(f, fixed_addr, (unsigned long)aligned_len,
			       prot, map_flags | MAP_FIXED, (unsigned long)aligned_off);
	}
	if (zero_bits != 0) {
		return vm_mmap(f, 0, (unsigned long)aligned_len,
			       prot, map_flags | MAP_32BIT, (unsigned long)aligned_off);
	}
	{
		unsigned long rsv = vm_mmap(NULL, 0,
					    (unsigned long)(aligned_len + GB_SEC_ALLOC_GRANULARITY),
					    PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, 0);
		unsigned long aligned_addr, tail_start, tail_end, mapped;

		if (IS_ERR_VALUE(rsv))
			return rsv;
		aligned_addr = ALIGN(rsv, (unsigned long)GB_SEC_ALLOC_GRANULARITY);
		tail_start = aligned_addr + (unsigned long)aligned_len;
		tail_end = rsv + (unsigned long)(aligned_len + GB_SEC_ALLOC_GRANULARITY);

		if (aligned_addr > rsv)
			vm_munmap(rsv, aligned_addr - rsv);
		if (tail_end > tail_start)
			vm_munmap(tail_start, tail_end - tail_start);

		mapped = vm_mmap(f, aligned_addr, (unsigned long)aligned_len,
				 prot, map_flags | MAP_FIXED, (unsigned long)aligned_off);
		if (IS_ERR_VALUE(mapped))
			vm_munmap(aligned_addr, (unsigned long)aligned_len);
		return mapped;
	}
}

static void gb_sec_mm_worker(struct work_struct *w)
{
	struct gb_sec_mm_work *req = container_of(w, struct gb_sec_mm_work, work);

	kthread_use_mm(req->mm);
	if (req->is_unmap) {
		vm_munmap(req->unmap_addr, req->unmap_len);
		req->mapped = 0;
	} else {
		req->mapped = gb_sec_vm_mmap_current(req->file, req->req_base, req->zero_bits,
						     req->aligned_off, req->aligned_len,
						     req->prot, req->map_flags);
	}
	kthread_unuse_mm(req->mm);
	complete(&req->done);
}

static unsigned long gb_sec_vm_mmap_for(struct mm_struct *target_mm, struct file *f,
					u64 req_base, u64 zero_bits, u64 aligned_off,
					u64 aligned_len, unsigned long prot,
					unsigned long map_flags)
{
	struct gb_sec_mm_work req;

	if (!target_mm || target_mm == current->mm)
		return gb_sec_vm_mmap_current(f, req_base, zero_bits, aligned_off,
					      aligned_len, prot, map_flags);

	memset(&req, 0, sizeof(req));
	INIT_WORK(&req.work, gb_sec_mm_worker);
	init_completion(&req.done);
	req.mm = target_mm;
	req.file = f;
	req.req_base = req_base;
	req.zero_bits = zero_bits;
	req.aligned_off = aligned_off;
	req.aligned_len = aligned_len;
	req.prot = prot;
	req.map_flags = map_flags;
	req.mapped = (unsigned long)-ENOMEM;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(7, 0, 0)
	queue_work(system_dfl_wq, &req.work);
#else
	queue_work(system_unbound_wq, &req.work);
#endif
	wait_for_completion(&req.done);
	return req.mapped;
}

static void gb_sec_vm_munmap_for(struct mm_struct *target_mm, unsigned long addr,
				 unsigned long len)
{
	struct gb_sec_mm_work req;

	if (!target_mm)
		return;
	if (target_mm == current->mm) {
		vm_munmap(addr, len);
		return;
	}
	memset(&req, 0, sizeof(req));
	INIT_WORK(&req.work, gb_sec_mm_worker);
	init_completion(&req.done);
	req.mm = target_mm;
	req.is_unmap = true;
	req.unmap_addr = addr;
	req.unmap_len = len;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(7, 0, 0)
	queue_work(system_dfl_wq, &req.work);
#else
	queue_work(system_unbound_wq, &req.work);
#endif
	wait_for_completion(&req.done);
}

NTSTATUS gb_section_map_process(PVOID sec_obj, PEPROCESS proc, PVOID *base_addr,
				ULONG_PTR zero_bits, PLARGE_INTEGER sec_off,
				PSIZE_T view_sz, ULONG win_prot)
{
	struct gb_section *sec;
	struct file *f = NULL;
	struct task_struct *target_task = NULL;
	struct mm_struct *target_mm = NULL;
	u32 target_tgid;
	u64 sec_size = 0;
	bool readonly = false;
	u64 req_base, req_off, req_len;
	u64 aligned_off, aligned_len;
	unsigned long prot = PROT_READ, map_flags = MAP_SHARED;
	unsigned long mapped;
	struct gb_sec_view *v;

	if (!sec_obj || !base_addr || !view_sz)
		return STATUS_INVALID_PARAMETER;
	if (gb_ob_type_of(sec_obj) != gb_mm_section_object_type)
		return STATUS_OBJECT_TYPE_MISMATCH;
	if (!gb_sec_prot_valid(win_prot))
		return GB_STATUS_INVALID_PAGE_PROT;

	if (proc) {
		target_task = gb_ps_get_task(proc);
		if (target_task) {
			target_mm = get_task_mm(target_task);
			target_tgid = (u32)task_tgid_vnr(target_task);
		} else {
			target_tgid = (u32)task_tgid_vnr(current);
		}
	} else {
		target_tgid = (u32)task_tgid_vnr(current);
		if (current->mm) {
			mmget(current->mm);
			target_mm = current->mm;
		}
	}
	if (!target_mm) {
		if (target_task)
			put_task_struct(target_task);
		return gb_section_map_system(sec_obj, base_addr, view_sz);
	}

	sec = sec_obj;
	req_base = (u64)(uintptr_t)*base_addr;
	req_len = (u64)*view_sz;
	req_off = (sec_off && sec_off->QuadPart > 0) ? (u64)sec_off->QuadPart : 0;

	mutex_lock(&gb_sec_lock);
	sec_size = sec->max_size;
	readonly = sec->readonly;
	if (sec->file)
		f = get_file(sec->file);
	mutex_unlock(&gb_sec_lock);

	if (!f) {
		mmput(target_mm);
		if (target_task)
			put_task_struct(target_task);
		return STATUS_INVALID_HANDLE;
	}

	aligned_off = req_off & ~(u64)(GB_SEC_ALLOC_GRANULARITY - 1);
	if (aligned_off >= sec_size && sec_size > 0) {
		fput(f);
		mmput(target_mm);
		if (target_task)
			put_task_struct(target_task);
		return GB_STATUS_INVALID_VIEW_SIZE;
	}
	if (req_len == 0)
		aligned_len = PAGE_ALIGN(sec_size - aligned_off);
	else
		aligned_len = PAGE_ALIGN((req_off - aligned_off) + req_len);
	if (aligned_len == 0)
		aligned_len = PAGE_SIZE;

	if (aligned_off + aligned_len > sec_size) {
		if (readonly || aligned_off + aligned_len > GB_SEC_MAX_SHMEM_SIZE) {
			aligned_len = PAGE_ALIGN(sec_size - aligned_off);
		} else {
			u64 new_sz = PAGE_ALIGN(aligned_off + aligned_len);

			mutex_lock(&gb_sec_lock);
			if (new_sz > sec->max_size) {
				if (vfs_truncate(&f->f_path, (loff_t)new_sz) == 0)
					sec->max_size = new_sz;
			}
			mutex_unlock(&gb_sec_lock);
		}
	}

	gb_sec_prot_to_linux(win_prot ? win_prot : GB_PAGE_READWRITE, readonly,
			     &prot, &map_flags);
	if ((prot & PROT_READ) && aligned_len <= (64ULL << 20))
		map_flags |= MAP_POPULATE;

	mapped = gb_sec_vm_mmap_for(target_mm, f, req_base, zero_bits, aligned_off,
				    aligned_len, prot, map_flags);
	fput(f);

	if (IS_ERR_VALUE(mapped)) {
		mmput(target_mm);
		if (target_task)
			put_task_struct(target_task);
		return STATUS_NO_MEMORY;
	}

	v = kzalloc(sizeof(*v), GFP_KERNEL);
	if (!v) {
		gb_sec_vm_munmap_for(target_mm, mapped, (unsigned long)aligned_len);
		mmput(target_mm);
		if (target_task)
			put_task_struct(target_task);
		return STATUS_NO_MEMORY;
	}
	mmput(target_mm);
	if (target_task)
		put_task_struct(target_task);

	gb_ob_reference(sec_obj);
	v->tgid = target_tgid;
	v->win_prot = win_prot ? win_prot : GB_PAGE_READWRITE;
	v->base = (u64)mapped;
	v->size = aligned_len;
	v->sec = sec;

	mutex_lock(&gb_sec_lock);
	list_add_tail(&v->node, &gb_sec_views);
	mutex_unlock(&gb_sec_lock);

	*base_addr = (PVOID)(uintptr_t)mapped;
	*view_sz = (SIZE_T)aligned_len;
	if (sec_off)
		sec_off->QuadPart = (LONGLONG)aligned_off;
	return STATUS_SUCCESS;
}

NTSTATUS gb_section_unmap_process(PEPROCESS proc, PVOID base_addr)
{
	struct task_struct *target_task = NULL;
	struct mm_struct *target_mm = NULL;
	u32 tgid;
	u64 addr = (u64)(uintptr_t)base_addr;
	struct gb_sec_view *v, *found = NULL;

	if (!base_addr)
		return STATUS_SUCCESS;
	if ((unsigned long)base_addr >= (unsigned long)TASK_SIZE_MAX)
		return gb_section_unmap_system(base_addr);

	if (proc) {
		target_task = gb_ps_get_task(proc);
		if (target_task) {
			target_mm = get_task_mm(target_task);
			tgid = (u32)task_tgid_vnr(target_task);
		} else {
			tgid = (u32)task_tgid_vnr(current);
		}
	} else {
		tgid = (u32)task_tgid_vnr(current);
		if (current->mm) {
			mmget(current->mm);
			target_mm = current->mm;
		}
	}

	mutex_lock(&gb_sec_lock);
	list_for_each_entry(v, &gb_sec_views, node) {
		if (v->tgid == tgid && addr >= v->base && addr < v->base + v->size) {
			list_del(&v->node);
			found = v;
			break;
		}
	}
	mutex_unlock(&gb_sec_lock);

	if (found) {
		if (target_mm)
			gb_sec_vm_munmap_for(target_mm, (unsigned long)found->base,
					     (unsigned long)found->size);
		if (found->sec)
			gb_ob_dereference(found->sec);
		kfree(found);
	}
	if (target_mm)
		mmput(target_mm);
	if (target_task)
		put_task_struct(target_task);
	return STATUS_SUCCESS;
}

/* ---- NT Section System Services ---- */

/*
 * NtCreateSection(PHANDLE SectionHandle, ACCESS_MASK DesiredAccess,
 *                 POBJECT_ATTRIBUTES ObjectAttributes, PLARGE_INTEGER MaximumSize,
 *                 ULONG SectionPageProtection, ULONG AllocationAttributes, HANDLE FileHandle)
 */
NTSTATUS gb_svc_NtCreateSection(const u64 *a)
{
	u64 out_ptr = a[0];
	ACCESS_MASK desired = (ACCESS_MASK)a[1];
	u64 oa_ptr = a[2];
	u64 max_sz_ptr = a[3];
	u32 page_prot = (u32)a[4];
	u32 alloc_attrs = (u32)a[5];
	HANDLE file_h = (HANDLE)(uintptr_t)a[6];
	char key[256];
	ULONG oa_attrs = 0, handle_attrs;
	bool has_name;
	u64 req_sz = 0, final_sz;
	struct file *file = NULL;
	PVOID obj = NULL;
	struct gb_section *sec;
	HANDLE h = NULL;
	NTSTATUS st;

	if (!out_ptr)
		return STATUS_INVALID_PARAMETER;
	if (!gb_sec_prot_valid(page_prot))
		return GB_STATUS_INVALID_PAGE_PROT;
	if (alloc_attrs & GB_SEC_IMAGE)
		return STATUS_NOT_IMPLEMENTED;

	if (max_sz_ptr) {
		s64 raw_sz = 0;

		if (copy_from_user(&raw_sz, (const void __user *)(uintptr_t)max_sz_ptr,
				   sizeof(raw_sz)))
			return STATUS_ACCESS_VIOLATION;
		if (raw_sz < 0)
			return STATUS_INVALID_PARAMETER;
		req_sz = (u64)raw_sz;
	}

	has_name = gb_sec_read_oa_key(oa_ptr, key, sizeof(key), &oa_attrs);
	handle_attrs = oa_attrs & GB_OBJ_INHERIT;

	/* Check existing named section before allocating shmem. */
	if (has_name) {
		PVOID existing = NULL;

		mutex_lock(&gb_sec_lock);
		sec = gb_sec_find_named_locked(key);
		if (sec) {
			existing = sec;
			gb_ob_reference(existing);
		}
		mutex_unlock(&gb_sec_lock);

		if (existing) {
			if (!(oa_attrs & GB_OBJ_OPENIF)) {
				gb_ob_dereference(existing);
				return STATUS_OBJECT_NAME_COLLISION;
			}
			st = gb_ob_create_handle(existing, desired ? desired : GB_SEC_ALL_ACCESS,
						 handle_attrs, &h);
			gb_ob_dereference(existing);
			if (!NT_SUCCESS(st))
				return st;
			st = gb_sec_write_handle_user(out_ptr, h);
			if (!NT_SUCCESS(st)) {
				gb_ob_close_handle(h);
				return st;
			}
			return GB_STATUS_OBJECT_NAME_EXISTS;
		}
	}

	if (file_h != NULL) {
		bool is_dir = false;
		loff_t fsz;
		bool ro = (page_prot & 0xFFU) == GB_PAGE_READONLY;

		file = gb_file_ref_filp(file_h, &is_dir);
		if (!file)
			return STATUS_NOT_IMPLEMENTED;
		if (is_dir) {
			fput(file);
			return GB_STATUS_INVALID_FILE_SEC;
		}
		fsz = i_size_read(file_inode(file));
		final_sz = req_sz ? req_sz : (fsz > 0 ? (u64)fsz : PAGE_SIZE);
		if (!ro && final_sz > (u64)fsz) {
			if (vfs_truncate(&file->f_path, (loff_t)final_sz) != 0) {
				fput(file);
				return STATUS_ACCESS_DENIED;
			}
		}
	} else {
		final_sz = req_sz ? PAGE_ALIGN(req_sz) : PAGE_SIZE;
		if (final_sz == 0 || final_sz > GB_SEC_MAX_SHMEM_SIZE)
			return STATUS_NO_MEMORY;

		file = gb_sec_shmem_setup("gb_sec", (loff_t)final_sz);
		if (IS_ERR(file))
			return STATUS_NO_MEMORY;
	}

	st = gb_ob_create_object(gb_mm_section_object_type, NULL, handle_attrs, NULL,
				 sizeof(*sec), &obj);
	if (!NT_SUCCESS(st)) {
		fput(file);
		return st;
	}
	sec = obj;
	INIT_LIST_HEAD(&sec->reg_node);
	sec->file = file;
	sec->max_size = final_sz;
	sec->page_prot = page_prot ? page_prot : GB_PAGE_READWRITE;
	sec->alloc_attrs = alloc_attrs ? alloc_attrs :
			   (file_h ? GB_SEC_FILE : GB_SEC_COMMIT);
	sec->readonly = (page_prot & 0xFFU) == GB_PAGE_READONLY;
	sec->is_file_backed = (file_h != NULL);
	if (file_h != NULL) {
		PVOID fobj = NULL;

		if (NT_SUCCESS(gb_ob_reference_by_handle(file_h, gb_io_file_object_type,
							 &fobj, NULL))) {
			gb_file_query_object_name(fobj, sec->file_nt_path,
						  sizeof(sec->file_nt_path));
			gb_ob_dereference(fobj);
		}
	}

	if (has_name) {
		PVOID existing = NULL;

		strscpy(sec->name_key, key, sizeof(sec->name_key));
		mutex_lock(&gb_sec_lock);
		existing = gb_sec_find_named_locked(sec->name_key);
		if (existing) {
			gb_ob_reference(existing);
		} else {
			list_add_tail(&sec->reg_node, &gb_sec_named_list);
			sec->registered = true;
		}
		mutex_unlock(&gb_sec_lock);

		if (existing) {
			gb_ob_dereference(obj);
			if (!(oa_attrs & GB_OBJ_OPENIF)) {
				gb_ob_dereference(existing);
				return STATUS_OBJECT_NAME_COLLISION;
			}
			st = gb_ob_create_handle(existing, desired ? desired : GB_SEC_ALL_ACCESS,
						 handle_attrs, &h);
			gb_ob_dereference(existing);
			if (!NT_SUCCESS(st))
				return st;
			st = gb_sec_write_handle_user(out_ptr, h);
			if (!NT_SUCCESS(st)) {
				gb_ob_close_handle(h);
				return st;
			}
			return GB_STATUS_OBJECT_NAME_EXISTS;
		}
	}

	st = gb_ob_create_handle(obj, desired ? desired : GB_SEC_ALL_ACCESS, handle_attrs, &h);
	gb_ob_dereference(obj);
	if (!NT_SUCCESS(st))
		return st;
	st = gb_sec_write_handle_user(out_ptr, h);
	if (!NT_SUCCESS(st))
		gb_ob_close_handle(h);
	return st;
}

NTSTATUS gb_svc_NtCreateSectionEx(const u64 *a)
{
	return gb_svc_NtCreateSection(a);
}

/* NtOpenSection(PHANDLE SectionHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES OA) */
NTSTATUS gb_svc_NtOpenSection(const u64 *a)
{
	u64 out_ptr = a[0];
	ACCESS_MASK desired = (ACCESS_MASK)a[1];
	u64 oa_ptr = a[2];
	char key[256];
	ULONG oa_attrs = 0;
	PVOID existing = NULL;
	struct gb_section *sec;
	HANDLE h = NULL;
	NTSTATUS st;

	if (!out_ptr)
		return STATUS_INVALID_PARAMETER;
	if (!gb_sec_read_oa_key(oa_ptr, key, sizeof(key), &oa_attrs))
		return STATUS_OBJECT_NAME_NOT_FOUND;

	mutex_lock(&gb_sec_lock);
	sec = gb_sec_find_named_locked(key);
	if (sec) {
		existing = sec;
		gb_ob_reference(existing);
	}
	mutex_unlock(&gb_sec_lock);

	if (!existing)
		return STATUS_OBJECT_NAME_NOT_FOUND;

	st = gb_ob_create_handle(existing, desired ? desired : GB_SEC_ALL_ACCESS,
				 oa_attrs & GB_OBJ_INHERIT, &h);
	gb_ob_dereference(existing);
	if (!NT_SUCCESS(st))
		return st;
	st = gb_sec_write_handle_user(out_ptr, h);
	if (!NT_SUCCESS(st))
		gb_ob_close_handle(h);
	return st;
}

static NTSTATUS gb_sec_resolve_process_target(HANDLE proc_h, struct mm_struct **out_mm,
					      struct task_struct **out_task, u32 *out_tgid)
{
	PVOID proc_obj = NULL;
	struct task_struct *task;
	struct mm_struct *mm;
	NTSTATUS st;

	*out_mm = NULL;
	*out_task = NULL;
	*out_tgid = 0;

	if (proc_h == (HANDLE)(uintptr_t)~0ULL || proc_h == (HANDLE)(uintptr_t)0xFFFFFFFFULL ||
	    proc_h == NULL) {
		if (!current->mm)
			return STATUS_INVALID_HANDLE;
		mmget(current->mm);
		*out_mm = current->mm;
		*out_tgid = (u32)task_tgid_vnr(current);
		return STATUS_SUCCESS;
	}

	st = gb_ob_reference_by_handle(proc_h, gb_ps_process_type, &proc_obj, NULL);
	if (!NT_SUCCESS(st))
		return st;
	task = gb_ps_get_task((PEPROCESS)proc_obj);
	gb_ps_dereference(proc_obj);
	if (!task)
		return (NTSTATUS)0xC000010AL; /* STATUS_PROCESS_IS_TERMINATING */
	mm = get_task_mm(task);
	if (!mm) {
		put_task_struct(task);
		return (NTSTATUS)0xC000010AL; /* STATUS_PROCESS_IS_TERMINATING */
	}
	*out_mm = mm;
	*out_task = task;
	*out_tgid = (u32)task_tgid_vnr(task);
	return STATUS_SUCCESS;
}

static void gb_sec_release_process_target(struct mm_struct *mm, struct task_struct *task)
{
	if (mm)
		mmput(mm);
	if (task)
		put_task_struct(task);
}

static NTSTATUS gb_sec_map_view_common(HANDLE sec_h, HANDLE proc_h, u64 base_ptr,
				       u64 zero_bits, u64 off_ptr, u64 view_sz_ptr,
				       u32 win_prot)
{
	PVOID sec_obj = NULL;
	struct gb_section *sec;
	struct file *f = NULL;
	struct mm_struct *target_mm = NULL;
	struct task_struct *target_task = NULL;
	u32 target_tgid = 0;
	u64 sec_size = 0;
	bool readonly = false;
	u64 req_base = 0, req_off = 0, req_len = 0;
	u64 aligned_off, aligned_len;
	unsigned long prot = PROT_READ, map_flags = MAP_SHARED;
	unsigned long mapped;
	struct gb_sec_view *v;
	NTSTATUS st;

	if (!base_ptr || !view_sz_ptr)
		return STATUS_INVALID_PARAMETER;
	if (!gb_sec_prot_valid(win_prot))
		return GB_STATUS_INVALID_PAGE_PROT;

	if (copy_from_user(&req_base, (const void __user *)(uintptr_t)base_ptr, sizeof(req_base)) ||
	    copy_from_user(&req_len, (const void __user *)(uintptr_t)view_sz_ptr, sizeof(req_len)))
		return STATUS_ACCESS_VIOLATION;
	if (off_ptr) {
		s64 raw_off = 0;

		if (copy_from_user(&raw_off, (const void __user *)(uintptr_t)off_ptr,
				   sizeof(raw_off)))
			return STATUS_ACCESS_VIOLATION;
		if (raw_off < 0)
			return STATUS_INVALID_PARAMETER;
		req_off = (u64)raw_off;
	}

	st = gb_sec_resolve_process_target(proc_h, &target_mm, &target_task, &target_tgid);
	if (!NT_SUCCESS(st))
		return st;

	st = gb_ob_reference_by_handle(sec_h, gb_mm_section_object_type, &sec_obj, NULL);
	if (!NT_SUCCESS(st)) {
		gb_sec_release_process_target(target_mm, target_task);
		return st;
	}
	sec = sec_obj;

	mutex_lock(&gb_sec_lock);
	sec_size = sec->max_size;
	readonly = sec->readonly;
	if (sec->file)
		f = get_file(sec->file);
	mutex_unlock(&gb_sec_lock);

	if (!f) {
		gb_ob_dereference(sec_obj);
		gb_sec_release_process_target(target_mm, target_task);
		return STATUS_INVALID_HANDLE;
	}

	aligned_off = req_off & ~(u64)(GB_SEC_ALLOC_GRANULARITY - 1);
	if (aligned_off >= sec_size && sec_size > 0) {
		fput(f);
		gb_ob_dereference(sec_obj);
		gb_sec_release_process_target(target_mm, target_task);
		return GB_STATUS_INVALID_VIEW_SIZE;
	}
	if (req_len == 0)
		aligned_len = PAGE_ALIGN(sec_size - aligned_off);
	else
		aligned_len = PAGE_ALIGN((req_off - aligned_off) + req_len);
	if (aligned_len == 0)
		aligned_len = PAGE_SIZE;

	/* Extend shmem if requested view extends beyond current size for writable sections. */
	if (aligned_off + aligned_len > sec_size) {
		if (readonly || aligned_off + aligned_len > GB_SEC_MAX_SHMEM_SIZE) {
			aligned_len = PAGE_ALIGN(sec_size - aligned_off);
		} else {
			u64 new_sz = PAGE_ALIGN(aligned_off + aligned_len);

			mutex_lock(&gb_sec_lock);
			if (new_sz > sec->max_size) {
				if (vfs_truncate(&f->f_path, (loff_t)new_sz) == 0)
					sec->max_size = new_sz;
			}
			mutex_unlock(&gb_sec_lock);
		}
	}

	gb_sec_prot_to_linux(win_prot, readonly, &prot, &map_flags);

	mapped = gb_sec_vm_mmap_for(target_mm, f, req_base, zero_bits, aligned_off,
				    aligned_len, prot, map_flags);
	fput(f);

	if (IS_ERR_VALUE(mapped)) {
		gb_ob_dereference(sec_obj);
		gb_sec_release_process_target(target_mm, target_task);
		return STATUS_NO_MEMORY;
	}

	v = kzalloc(sizeof(*v), GFP_KERNEL);
	if (!v) {
		gb_sec_vm_munmap_for(target_mm, mapped, (unsigned long)aligned_len);
		gb_ob_dereference(sec_obj);
		gb_sec_release_process_target(target_mm, target_task);
		return STATUS_NO_MEMORY;
	}
	v->tgid = target_tgid;
	v->win_prot = win_prot ? win_prot : GB_PAGE_READWRITE;
	v->base = (u64)mapped;
	v->size = aligned_len;
	v->sec = sec; /* sec_obj ref transferred */

	mutex_lock(&gb_sec_lock);
	list_add_tail(&v->node, &gb_sec_views);
	mutex_unlock(&gb_sec_lock);

	{
		u64 out_base = (u64)mapped;
		u64 out_len = aligned_len;

		if (copy_to_user((void __user *)(uintptr_t)base_ptr, &out_base, sizeof(out_base)) ||
		    copy_to_user((void __user *)(uintptr_t)view_sz_ptr, &out_len, sizeof(out_len)) ||
		    (off_ptr && copy_to_user((void __user *)(uintptr_t)off_ptr, &aligned_off,
					     sizeof(aligned_off)))) {
			mutex_lock(&gb_sec_lock);
			list_del(&v->node);
			mutex_unlock(&gb_sec_lock);
			gb_sec_vm_munmap_for(target_mm, mapped, (unsigned long)aligned_len);
			gb_ob_dereference(sec_obj);
			kfree(v);
			gb_sec_release_process_target(target_mm, target_task);
			return STATUS_ACCESS_VIOLATION;
		}
	}
	gb_sec_release_process_target(target_mm, target_task);
	return STATUS_SUCCESS;
}

/*
 * NtMapViewOfSection(HANDLE SectionHandle, HANDLE ProcessHandle, PVOID *BaseAddress,
 *                    ULONG_PTR ZeroBits, SIZE_T CommitSize, PLARGE_INTEGER SectionOffset,
 *                    PSIZE_T ViewSize, ULONG InheritDisposition, ULONG AllocationType,
 *                    ULONG Win32Protect)
 */
NTSTATUS gb_svc_NtMapViewOfSection(const u64 *a)
{
	return gb_sec_map_view_common((HANDLE)(uintptr_t)a[0], (HANDLE)(uintptr_t)a[1],
				      a[2], a[3], a[5], a[6], (u32)a[9]);
}

/*
 * NtMapViewOfSectionEx(HANDLE SectionHandle, HANDLE ProcessHandle, PVOID *BaseAddress,
 *                      PLARGE_INTEGER SectionOffset, PSIZE_T ViewSize, ULONG AllocationType,
 *                      ULONG Win32Protect, PMEM_EXTENDED_PARAMETER ExtParams, ULONG ExtCount)
 */
NTSTATUS gb_svc_NtMapViewOfSectionEx(const u64 *a)
{
	return gb_sec_map_view_common((HANDLE)(uintptr_t)a[0], (HANDLE)(uintptr_t)a[1],
				      a[2], 0, a[3], a[4], (u32)a[6]);
}

static NTSTATUS gb_sec_unmap_common(HANDLE proc_h, u64 base, u32 flags)
{
	struct mm_struct *target_mm = NULL;
	struct task_struct *target_task = NULL;
	u32 target_tgid = 0;
	struct gb_sec_view *v, *found = NULL;
	NTSTATUS st;

	if (!base)
		return GB_STATUS_NOT_MAPPED_VIEW;

	st = gb_sec_resolve_process_target(proc_h, &target_mm, &target_task, &target_tgid);
	if (!NT_SUCCESS(st))
		return st;

	mutex_lock(&gb_sec_lock);
	list_for_each_entry(v, &gb_sec_views, node) {
		if (v->tgid == target_tgid && base >= v->base && base < v->base + v->size) {
			list_del(&v->node);
			found = v;
			break;
		}
	}
	mutex_unlock(&gb_sec_lock);

	if (!found) {
		gb_sec_release_process_target(target_mm, target_task);
		return GB_STATUS_NOT_MAPPED_VIEW;
	}

	if (flags & GB_MEM_PRESERVE_PLACEHOLDER) {
		unsigned long rsv = gb_sec_vm_mmap_for(target_mm, NULL, found->base, 0, 0,
						       found->size, PROT_NONE,
						       MAP_PRIVATE | MAP_ANONYMOUS);

		if (IS_ERR_VALUE(rsv))
			gb_sec_vm_munmap_for(target_mm, (unsigned long)found->base,
					     (unsigned long)found->size);
	} else {
		gb_sec_vm_munmap_for(target_mm, (unsigned long)found->base,
				     (unsigned long)found->size);
	}
	gb_sec_release_process_target(target_mm, target_task);
	if (found->sec)
		gb_ob_dereference(found->sec);
	kfree(found);
	return STATUS_SUCCESS;
}

NTSTATUS gb_svc_NtUnmapViewOfSection(const u64 *a)
{
	return gb_sec_unmap_common((HANDLE)(uintptr_t)a[0], a[1], 0);
}

NTSTATUS gb_svc_NtUnmapViewOfSectionEx(const u64 *a)
{
	return gb_sec_unmap_common((HANDLE)(uintptr_t)a[0], a[1], (u32)a[2]);
}

/* NtQuerySection(HANDLE SectionHandle, ULONG Class, PVOID Info, SIZE_T Length, PSIZE_T RetLen) */
NTSTATUS gb_svc_NtQuerySection(const u64 *a)
{
	HANDLE sec_h = (HANDLE)(uintptr_t)a[0];
	u32 info_class = (u32)a[1];
	u64 out_ptr = a[2];
	u64 out_len = a[3];
	u64 ret_ptr = a[4];
	PVOID sec_obj = NULL;
	struct gb_section *sec;
	NTSTATUS st;

	if (!out_ptr)
		return STATUS_INVALID_PARAMETER;
	st = gb_ob_reference_by_handle(sec_h, gb_mm_section_object_type, &sec_obj, NULL);
	if (!NT_SUCCESS(st))
		return st;
	sec = sec_obj;

	if (info_class == GB_SEC_INFO_BASIC) {
		struct gb_sec_basic_info_u basic;
		u64 need = sizeof(basic);

		if (ret_ptr &&
		    copy_to_user((void __user *)(uintptr_t)ret_ptr, &need, sizeof(need))) {
			gb_ob_dereference(sec_obj);
			return STATUS_ACCESS_VIOLATION;
		}
		if (out_len < sizeof(basic)) {
			gb_ob_dereference(sec_obj);
			return STATUS_INFO_LENGTH_MISMATCH;
		}
		memset(&basic, 0, sizeof(basic));
		mutex_lock(&gb_sec_lock);
		basic.allocation_attributes = sec->alloc_attrs;
		basic.maximum_size = sec->max_size;
		mutex_unlock(&gb_sec_lock);
		gb_ob_dereference(sec_obj);
		return copy_to_user((void __user *)(uintptr_t)out_ptr, &basic, sizeof(basic)) ?
			STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
	}
	if (info_class == GB_SEC_INFO_ORIG_BASE) {
		u64 orig_base = 0;
		u64 need = sizeof(orig_base);

		gb_ob_dereference(sec_obj);
		if (ret_ptr &&
		    copy_to_user((void __user *)(uintptr_t)ret_ptr, &need, sizeof(need)))
			return STATUS_ACCESS_VIOLATION;
		if (out_len < sizeof(orig_base))
			return STATUS_INFO_LENGTH_MISMATCH;
		return copy_to_user((void __user *)(uintptr_t)out_ptr, &orig_base,
				    sizeof(orig_base)) ?
			STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
	}

	gb_ob_dereference(sec_obj);
	return STATUS_INVALID_INFO_CLASS;
}

/* NtExtendSection(HANDLE SectionHandle, PLARGE_INTEGER NewSectionSize) */
NTSTATUS gb_svc_NtExtendSection(const u64 *a)
{
	HANDLE sec_h = (HANDLE)(uintptr_t)a[0];
	u64 sz_ptr = a[1];
	s64 raw_sz = 0;
	u64 new_sz, cur_sz;
	PVOID sec_obj = NULL;
	struct gb_section *sec;
	int rc = 0;
	NTSTATUS st;

	if (!sz_ptr)
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(&raw_sz, (const void __user *)(uintptr_t)sz_ptr, sizeof(raw_sz)))
		return STATUS_ACCESS_VIOLATION;
	if (raw_sz < 0)
		return STATUS_INVALID_PARAMETER;

	st = gb_ob_reference_by_handle(sec_h, gb_mm_section_object_type, &sec_obj, NULL);
	if (!NT_SUCCESS(st))
		return st;
	sec = sec_obj;

	new_sz = PAGE_ALIGN((u64)raw_sz);
	if (new_sz > GB_SEC_MAX_SHMEM_SIZE) {
		gb_ob_dereference(sec_obj);
		return STATUS_NO_MEMORY;
	}

	mutex_lock(&gb_sec_lock);
	if (new_sz > sec->max_size && sec->file) {
		rc = vfs_truncate(&sec->file->f_path, (loff_t)new_sz);
		if (rc == 0)
			sec->max_size = new_sz;
	}
	cur_sz = sec->max_size;
	mutex_unlock(&gb_sec_lock);
	gb_ob_dereference(sec_obj);

	if (rc != 0)
		return STATUS_NO_MEMORY;
	return copy_to_user((void __user *)(uintptr_t)sz_ptr, &cur_sz, sizeof(cur_sz)) ?
		STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
}

/* NtAreMappedFilesTheSame(PVOID File1MappedAsAnImage, PVOID File2MappedAsFile) */
NTSTATUS gb_svc_NtAreMappedFilesTheSame(const u64 *a)
{
	u64 addr1 = a[0];
	u64 addr2 = a[1];
	u32 tgid = (u32)task_tgid_vnr(current);
	struct gb_sec_view *v;
	struct inode *in1 = NULL, *in2 = NULL;

	if (!addr1 || !addr2)
		return GB_STATUS_NOT_SAME_DEVICE;

	mutex_lock(&gb_sec_lock);
	list_for_each_entry(v, &gb_sec_views, node) {
		if (v->tgid != tgid || !v->sec || !v->sec->file)
			continue;
		if (!in1 && addr1 >= v->base && addr1 < v->base + v->size)
			in1 = file_inode(v->sec->file);
		if (!in2 && addr2 >= v->base && addr2 < v->base + v->size)
			in2 = file_inode(v->sec->file);
	}
	mutex_unlock(&gb_sec_lock);

	return (in1 && in1 == in2) ? STATUS_SUCCESS : GB_STATUS_NOT_SAME_DEVICE;
}

/*
 * NtQueryVirtualMemory(HANDLE ProcessHandle, PVOID BaseAddress, ULONG Class,
 *                      PVOID Buffer, SIZE_T Length, PSIZE_T ReturnLength)
 * Serves MemoryBasicInformation (0), MemoryMappedFilenameInformation (2), and
 * MemoryRegionInformation (3) for views mapped by glassbone.ko; returns
 * STATUS_NOT_MAPPED_VIEW for all other regions so gbexec handles private VM
 * and SEC_IMAGE mappings.
 */
NTSTATUS gb_svc_NtQueryVirtualMemory(const u64 *a)
{
	HANDLE proc_h = (HANDLE)(uintptr_t)a[0];
	u64 query_addr = a[1];
	u32 info_class = (u32)a[2];
	u64 out_ptr = a[3];
	u64 out_len = a[4];
	u64 ret_ptr = a[5];
	struct mm_struct *target_mm = NULL;
	struct task_struct *target_task = NULL;
	u32 tgid = 0;
	struct gb_sec_view *v;
	u64 v_base = 0, v_size = 0;
	u32 v_prot = GB_PAGE_READWRITE;
	char nt_path[260];
	bool found = false;

	nt_path[0] = '\0';
	if (!out_ptr)
		return STATUS_INVALID_PARAMETER;
	if (info_class != 0 && info_class != 2 && info_class != 3)
		return GB_STATUS_NOT_MAPPED_VIEW;
	if (!NT_SUCCESS(gb_sec_resolve_process_target(proc_h, &target_mm, &target_task, &tgid)))
		return GB_STATUS_NOT_MAPPED_VIEW;
	gb_sec_release_process_target(target_mm, target_task);

	mutex_lock(&gb_sec_lock);
	list_for_each_entry(v, &gb_sec_views, node) {
		if (v->tgid == tgid && query_addr >= v->base && query_addr < v->base + v->size) {
			v_base = v->base;
			v_size = v->size;
			v_prot = v->win_prot;
			if (v->sec && v->sec->file_nt_path[0])
				strscpy(nt_path, v->sec->file_nt_path, sizeof(nt_path));
			found = true;
			break;
		}
	}
	mutex_unlock(&gb_sec_lock);

	if (!found)
		return GB_STATUS_NOT_MAPPED_VIEW;

	if (info_class == 2) {
		size_t chars, i;
		u64 need;
		u8 hdr[16];
		u16 wbuf[260];
		u16 blen, mlen;
		u64 sptr;

		if (!nt_path[0])
			return STATUS_FILE_INVALID;
		chars = strlen(nt_path);
		if (chars >= ARRAY_SIZE(wbuf))
			chars = ARRAY_SIZE(wbuf) - 1;
		need = 16ULL + (u64)(chars + 1) * 2ULL;
		if (ret_ptr &&
		    copy_to_user((void __user *)(uintptr_t)ret_ptr, &need, sizeof(need)))
			return STATUS_ACCESS_VIOLATION;
		if (out_len < need)
			return STATUS_BUFFER_OVERFLOW;

		blen = (u16)(chars * 2);
		mlen = (u16)((chars + 1) * 2);
		sptr = out_ptr + 16ULL;
		memset(hdr, 0, sizeof(hdr));
		memcpy(hdr + 0, &blen, 2);
		memcpy(hdr + 2, &mlen, 2);
		memcpy(hdr + 8, &sptr, 8);
		for (i = 0; i < chars; i++)
			wbuf[i] = (u8)nt_path[i];
		wbuf[chars] = 0;
		if (copy_to_user((void __user *)(uintptr_t)out_ptr, hdr, sizeof(hdr)) ||
		    copy_to_user((void __user *)(uintptr_t)sptr, wbuf, (chars + 1) * 2))
			return STATUS_ACCESS_VIOLATION;
		return STATUS_SUCCESS;
	}

	{
		u64 need = 48;
		u8 buf[48];

		if (ret_ptr &&
		    copy_to_user((void __user *)(uintptr_t)ret_ptr, &need, sizeof(need)))
			return STATUS_ACCESS_VIOLATION;
		if (out_len < sizeof(buf))
			return STATUS_INFO_LENGTH_MISMATCH;

		memset(buf, 0, sizeof(buf));
		if (info_class == 0) {
			/* MEMORY_BASIC_INFORMATION */
			u64 page_base = query_addr & PAGE_MASK;
			u64 rem = (v_base + v_size) - page_base;
			u32 state = 0x1000U;   /* MEM_COMMIT */
			u32 mtype = 0x40000U;  /* MEM_MAPPED */

			memcpy(buf + 0, &page_base, 8);
			memcpy(buf + 8, &v_base, 8);
			memcpy(buf + 16, &v_prot, 4);
			memcpy(buf + 24, &rem, 8);
			memcpy(buf + 32, &state, 4);
			memcpy(buf + 36, &v_prot, 4);
			memcpy(buf + 40, &mtype, 4);
		} else {
			/* MEMORY_REGION_INFORMATION (class 3) */
			u32 rtype = 0x02U; /* MappedDataFile */

			memcpy(buf + 0, &v_base, 8);
			memcpy(buf + 8, &v_prot, 4);
			memcpy(buf + 12, &rtype, 4);
			memcpy(buf + 16, &v_size, 8);
			memcpy(buf + 24, &v_size, 8);
		}
		return copy_to_user((void __user *)(uintptr_t)out_ptr, buf, sizeof(buf)) ?
			STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
	}
}

/* ---- Module init / exit ---- */

int gb_section_init(void)
{
	static const WCHAR sec_name[] = { 'S', 'e', 'c', 't', 'i', 'o', 'n', 0 };
	struct gb_object_type_initializer init;
	NTSTATUS st;

	memset(&init, 0, sizeof(init));
	init.Length = sizeof(init);
	init.ObjectTypeFlags = GB_OBTYPE_MAINTAIN_HANDLES;
	init.GenericMapping[0] = 0x00020004U; /* STANDARD_RIGHTS_READ | SECTION_MAP_READ */
	init.GenericMapping[1] = 0x00020002U; /* STANDARD_RIGHTS_WRITE | SECTION_MAP_WRITE */
	init.GenericMapping[2] = 0x00020008U; /* STANDARD_RIGHTS_EXECUTE | SECTION_MAP_EXECUTE */
	init.GenericMapping[3] = GB_SEC_ALL_ACCESS;
	init.ValidAccessMask = GB_SEC_ALL_ACCESS;

	st = gb_ob_create_type(sec_name, &init, &gb_sec_procs, &gb_mm_section_object_type);
	return NT_SUCCESS(st) ? 0 : -ENOMEM;
}

void gb_section_exit(void)
{
	struct gb_sec_view *v, *vtmp;
	struct gb_sec_sys_view *sv, *svtmp;
	LIST_HEAD(dead_views);
	LIST_HEAD(dead_sys_views);

	mutex_lock(&gb_sec_lock);
	list_splice_init(&gb_sec_views, &dead_views);
	list_splice_init(&gb_sec_sys_views, &dead_sys_views);
	mutex_unlock(&gb_sec_lock);

	list_for_each_entry_safe(v, vtmp, &dead_views, node) {
		list_del(&v->node);
		if (v->sec)
			gb_ob_dereference(v->sec);
		kfree(v);
	}
	list_for_each_entry_safe(sv, svtmp, &dead_sys_views, node) {
		list_del(&sv->node);
		gb_sec_sys_view_free(sv);
	}

	gb_mm_section_object_type = NULL;
}
