// SPDX-License-Identifier: GPL-2.0-only
/*
 * Kernel Section objects and mapped views (docs/KERNEL.md, stage K7a).
 *
 * Implements the real Object Manager `Section` type (`MmSectionObjectType`),
 * shmem-backed pagefile sections (anonymous and named, with automatic unlink on
 * last handle close so named sections never leak across runs), file-backed
 * sections, read-only SEC_IMAGE snapshots in PE virtual layout, 64KB-aligned
 * user views via vm_mmap/vm_munmap, NtExtendSection via
 * vfs_truncate, NtQuerySection, NtAreMappedFilesTheSame, and Ring-0 helpers
 * for MmCreateSection / MmMapViewInSystemSpace / NtAlpcCreatePortSection.
 */
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/mutex.h>
#include <linux/refcount.h>
#include <linux/list.h>
#include <linux/hashtable.h>
#include <linux/interval_tree_generic.h>
#include <linux/ctype.h>
#include <linux/cred.h>
#include <linux/sched/signal.h>
#include <linux/string.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/sched/task.h>
#include <linux/kthread.h>
#include <linux/workqueue.h>
#include <linux/completion.h>
#include <linux/pid.h>
#include <linux/mm.h>
#include <linux/mmu_notifier.h>
#include <linux/mman.h>
#include <linux/personality.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/anon_inodes.h>
#include <linux/module.h>
#include <linux/shmem_fs.h>
#include <linux/random.h>
#include <linux/vmalloc.h>
#include <linux/version.h>
#include <linux/uaccess.h>
#include <linux/sizes.h>
#include <linux/nls.h>
#include "linux_compat.h"

#include "nt_section.h"
#include "nt_secure.h"
#include "nt_image.h"
#include "nt_image_pages.h"
#include "driver_host.h"
#include "nt_stream.h"

#if LINUX_VERSION_CODE >= KERNEL_VERSION(7, 0, 0)
struct file *gb_sec_shmem_setup(const char *name, loff_t size)
{
	vma_flags_t flags = { };

	return shmem_file_setup(name, size, flags);
}
#else
struct file *gb_sec_shmem_setup(const char *name, loff_t size)
{
	return shmem_file_setup(name, size, 0);
}
#endif

#include "nt_exports.h"
#include "nt_file.h"
#include "nt_nls.h"
#include "nt_ob.h"
#include "nt_ps.h"
#include "nt_se.h"
#include "nt_services.h"
#include "nt_wow64.h"
#include "pe_loader.h"
#include "../include/glassbone_uapi.h"
#include "nt_caller.h"

/* ---- NT Section ABI constants ---- */

#define GB_SEC_ALL_ACCESS            0x000F001FU
#define GB_SECTION_QUERY             0x01U
#define GB_SEC_PROCESS_VM_OPERATION  0x0008U
#define GB_SEC_PROCESS_VM_OPERATION  0x0008U
#define GB_SEC_PROCESS_QUERY         0x0400U
#define GB_SEC_CONFLICTING_ADDRESSES ((NTSTATUS)0xC0000018L)
#define GB_SEC_MEMORY_NOT_ALLOCATED  ((NTSTATUS)0xC00000A0L)
#define GB_SEC_UNABLE_TO_DELETE_SECTION ((NTSTATUS)0xC000001BL)
#define GB_SEC_NOT_COMMITTED         ((NTSTATUS)0xC000002DL)
#define GB_SECTION_MAP_WRITE         0x02U
#define GB_SECTION_MAP_READ          0x04U
#define GB_SECTION_MAP_EXECUTE       0x08U
#define GB_FILE_READ_DATA            0x01U
#define GB_FILE_WRITE_DATA           0x02U
#define GB_FILE_EXECUTE              0x0020U
#define GB_OBJ_INHERIT               0x00000002U
#define GB_OBJ_OPENIF                0x00000080U

#define GB_SEC_BASED                 0x00200000U
#define GB_SEC_FILE                  0x00800000U
#define GB_SEC_IMAGE                 0x01000000U
#define GB_SEC_LOW                   0x00100000U /* an image below 4 GB; smss.exe wants that for wow64cpu.dll */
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
#define GB_PRIVATE_GUARD             0x100U
#define GB_VM_USER_END               0x00007fffffff0000ULL

#define GB_MEM_UNMAP_WITH_TRANSIENT_BOOST 0x00000001U
#define GB_MEM_PRESERVE_PLACEHOLDER       0x00000002U

#define GB_SEC_ALLOC_GRANULARITY     0x10000ULL /* 64KB Windows view granularity */
#define GB_SEC_MAX_SHMEM_SIZE        (1024ULL * 1024ULL * 1024ULL) /* 1 GiB cap */

#define GB_SEC_INFO_BASIC            0U
#define GB_SEC_INFO_IMAGE            1U
#define GB_SEC_INFO_ORIG_BASE        3U

#define GB_STATUS_OBJECT_NAME_EXISTS ((NTSTATUS)0x40000000L)
#define GB_STATUS_NOT_MAPPED_VIEW    ((NTSTATUS)0xC0000019L)
#define GB_STATUS_NOT_MAPPED_DATA    ((NTSTATUS)0xC0000088L)
#define GB_STATUS_MAPPED_ALIGNMENT   ((NTSTATUS)0xC0000220L)
#define GB_STATUS_INVALID_VIEW_SIZE  ((NTSTATUS)0xC000001FL)
#define GB_STATUS_SECTION_TOO_BIG    ((NTSTATUS)0xC0000040L)
#define GB_STATUS_MAPPED_FILE_SIZE_ZERO ((NTSTATUS)0xC000011EL)
#define GB_STATUS_INVALID_FILE_SEC   ((NTSTATUS)0xC0000020L)
#define GB_STATUS_INVALID_PAGE_PROT  ((NTSTATUS)0xC0000045L)
#define GB_STATUS_NOT_SAME_DEVICE    ((NTSTATUS)0xC00000D4L)
#define GB_STATUS_INVALID_IMAGE      ((NTSTATUS)0xC000007BL)
#define GB_STATUS_SECTION_NOT_IMAGE  ((NTSTATUS)0xC0000049L)
#define GB_STATUS_SECTION_PROTECTION ((NTSTATUS)0xC000004EL)
#define GB_STATUS_CONFLICTING_ADDR    ((NTSTATUS)0xC0000018L)

POBJECT_TYPE gb_mm_section_object_type;

/* Exact x64 SECTION_BASIC_INFORMATION (24 bytes) */
struct gb_sec_basic_info_u {
	u64 base_address;
	u32 allocation_attributes;
	u32 _pad;
	u64 maximum_size;
};

struct gb_section {
	char file_nt_path[GLASSBONE_MAX_WIN_PATH];
	struct file *file;
	/* For SEC_IMAGE, file is the RVA-layout snapshot. Retain the original
	 * separately for identity queries and keep it out of writable views.
	 */
	struct file *image_source;
	u64 preferred_base;
	u64 data_hint; /* randomized per data section, never derived from a caller pointer */
	struct gb_sec_image_info image;
	u64 told_size; /* of an image: what its maker has called its size, 0 for nothing */
	u64 max_size;
	u32 page_prot;
	u32 alloc_attrs;
	bool readonly;
	bool is_file_backed;
	u64 shared_base; /* where that is at home */
	struct gb_sec_space *payer; /* the program that made a section of the page file, and its size there */
	u64 paid;
	struct list_head image_link; /* in gb_sec_images, when it is one */
};

/* Windows reserve/commit and guard state need not coincide with VMA
 * boundaries. A run ends at an exclusive virtual address. Zero denotes
 * reserved, one ordinary committed memory, and GUARD retains the rights
 * to restore on first access. Ordinary protections always come from Linux.
 */
struct gb_private_run {
	u64 end;
	u32 state;
};

struct gb_private_state {
#ifdef CONFIG_MMU_NOTIFIER
	struct mmu_interval_notifier interval;
#endif
	struct gb_sec_view *view;
	struct gb_private_run *runs;
	u32 count;
	bool reported, placeholder, retired;
	atomic_t updating;
	u64 update_start, update_end;
};

struct gb_sec_view {
	struct list_head node; /* only on the way out */
	struct rb_node rb;     /* in space->views */
	u64 subtree_last;
	u64 order;             /* a later one is newer */
	struct gb_sec_space *space;
	atomic64_t charge;     /* what it adds to space->commit */
	u32 tgid;
	struct mm_struct *mm; /* retained identity, never kept live by the view */
	u32 win_prot;
	u64 base;
	u64 size;
	u64 offset;
	struct gb_section *sec; /* private allocations and placeholders have no section */
	struct file *placeholder; /* unique backing retained while reserved */
	struct gb_private_state *priv;
};

struct gb_sec_sys_view {
	refcount_t refs;
	struct mutex wb_lock;
	bool system_process;
	bool writable;
	bool file_writeback;
	struct list_head node;
	void *va;
	size_t size;
	struct page **pages;
	unsigned int npages;
	struct gb_section *sec;
	struct file *wb_file;
	u64 wb_off;
	size_t wb_bytes;
};

static DEFINE_MUTEX(gb_sec_lock);
static LIST_HEAD(gb_sec_sys_views);

/*
 * What one program has mapped, by address, and the memory that it comes to: private memory that is
 * committed and views that are copied on write, as Windows 11 counts it (measured). Programs have
 * thousands of allocations. gb_sec_lock protects all but the sums.
 */
struct gb_sec_space {
	refcount_t refs; /* the table, each view, and each section of the page file that the program made */
	struct hlist_node hash;
	struct mm_struct *mm;
	u32 tgid;
	struct rb_root_cached views;
	u32 count, runs; /* of private allocations */
	u32 sweep_at;    /* the count at which allocations that are gone are looked for */
	atomic64_t commit, shared;
	u64 peak;
};

#define GB_SEC_SPACE_BITS  8
#define GB_SEC_FIRST_SWEEP 1024U

static DEFINE_HASHTABLE(gb_sec_spaces, GB_SEC_SPACE_BITS); /* by tgid */
static u64 gb_sec_order;

#define GB_SEC_FIRST(v) ((v)->base)
#define GB_SEC_LAST(v)  ((v)->base + (v)->size - 1)
INTERVAL_TREE_DEFINE(struct gb_sec_view, rb, u64, subtree_last, GB_SEC_FIRST, GB_SEC_LAST,
		     static, gb_sec_tree)

static struct gb_sec_view *gb_sec_first_in(struct gb_sec_space *space, u64 first, u64 last)
{
	return space ? gb_sec_tree_iter_first(&space->views, first, last) : NULL;
}

/* Every view at an address. Memory that Linux has replaced can still have its old one. */
#define gb_sec_for_each_at(v, space, address)                    \
	for ((v) = gb_sec_first_in(space, address, address); (v); \
	     (v) = gb_sec_tree_iter_next(v, address, address))

static struct gb_sec_space *gb_sec_find_space(const struct mm_struct *mm, u32 tgid)
{
	struct gb_sec_space *space;

	lockdep_assert_held(&gb_sec_lock);
	hash_for_each_possible(gb_sec_spaces, space, hash, tgid)
		if (space->mm == mm && space->tgid == tgid)
			return space;
	return NULL;
}

static struct gb_sec_space *gb_sec_get_space(struct mm_struct *mm, u32 tgid)
{
	struct gb_sec_space *space = gb_sec_find_space(mm, tgid);

	if (!space) {
		space = kzalloc(sizeof(*space), GFP_KERNEL | __GFP_NOFAIL);
		refcount_set(&space->refs, 1);
		mmgrab(mm);
		space->mm = mm;
		space->tgid = tgid;
		space->views = RB_ROOT_CACHED;
		space->sweep_at = GB_SEC_FIRST_SWEEP;
		hash_add(gb_sec_spaces, &space->hash, tgid);
	}
	refcount_inc(&space->refs);
	return space;
}

static void gb_sec_put_space(struct gb_sec_space *space)
{
	if (space && refcount_dec_and_test(&space->refs)) {
		mmdrop(space->mm);
		kfree(space);
	}
}

static u64 gb_sec_view_commit(const struct gb_sec_view *v)
{
	u64 pos = v->base, sum = 0;
	u32 i, protect = v->win_prot & 0xffU;

	if (v->placeholder)
		return 0;
	if (v->sec)
		return !v->sec->image_source &&
		       (protect == GB_PAGE_WRITECOPY || protect == GB_PAGE_EXECUTE_WRITECOPY) ? v->size : 0;
	if (!v->priv)
		return v->size;
	for (i = 0; i < v->priv->count; i++) {
		if (v->priv->runs[i].state)
			sum += v->priv->runs[i].end - pos;
		pos = v->priv->runs[i].end;
	}
	return sum;
}

static void gb_sec_set_charge(struct gb_sec_view *v, u64 charge)
{
	atomic64_add(charge - atomic64_xchg(&v->charge, charge), &v->space->commit);
}

/* gb_sec_lock held, after each change to a view that is in its space */
static void gb_sec_charge(struct gb_sec_view *v)
{
	gb_sec_set_charge(v, gb_sec_view_commit(v));
	/* Linux may have taken the memory away meanwhile, without this lock */
	if (v->priv && READ_ONCE(v->priv->retired))
		gb_sec_set_charge(v, 0);
	v->space->peak = max_t(u64, v->space->peak, atomic64_read(&v->space->commit));
}

static void gb_sec_link_locked(struct gb_sec_view *v)
{
	lockdep_assert_held(&gb_sec_lock);
	if (!v->space)
		v->space = gb_sec_get_space(v->mm, v->tgid);
	v->order = ++gb_sec_order;
	gb_sec_tree_insert(v, &v->space->views);
	if (v->priv) {
		v->space->count++;
		v->space->runs += v->priv->count;
	}
	gb_sec_charge(v);
}

static void gb_sec_unlink_locked(struct gb_sec_view *v)
{
	lockdep_assert_held(&gb_sec_lock);
	gb_sec_tree_remove(v, &v->space->views);
	if (v->priv) {
		v->space->count--;
		v->space->runs -= v->priv->count;
	}
	gb_sec_set_charge(v, 0);
}

/* Takes all views out of a space */
static void gb_sec_empty_space(struct gb_sec_space *space, struct list_head *dead)
{
	struct rb_node *node;

	while ((node = rb_first_cached(&space->views))) {
		struct gb_sec_view *v = rb_entry(node, struct gb_sec_view, rb);

		gb_sec_unlink_locked(v);
		list_add_tail(&v->node, dead);
	}
}

void gb_section_usage(struct mm_struct *mm, u32 tgid, struct gb_section_usage *out)
{
	struct gb_sec_space *space;

	memset(out, 0, sizeof(*out));
	mutex_lock(&gb_sec_lock);
	space = gb_sec_find_space(mm, tgid);
	if (space) {
		out->commit = max_t(s64, atomic64_read(&space->commit), 0);
		out->peak_commit = max(space->peak, out->commit);
		out->shared_commit = max_t(s64, atomic64_read(&space->shared), 0);
	}
	mutex_unlock(&gb_sec_lock);
}

static size_t gb_sec_read_to_va(struct file *f, void *va, size_t len, loff_t *pos,
				ssize_t *out_err)
{
	size_t bounce_sz = min_t(size_t, len, SZ_64K);
	size_t done = 0;
	u8 *bounce;

	if (out_err)
		*out_err = 0;
	if (!f || !va || !len)
		return 0;
	bounce = kmalloc(bounce_sz, GFP_KERNEL);
	if (!bounce && bounce_sz > PAGE_SIZE) {
		bounce_sz = PAGE_SIZE;
		bounce = kmalloc(bounce_sz, GFP_KERNEL);
	}
	if (!bounce) {
		if (out_err)
			*out_err = -ENOMEM;
		return 0;
	}
	while (done < len) {
		size_t chunk = min(len - done, bounce_sz);
		ssize_t nr = kernel_read(f, bounce, chunk, pos);

		if (nr < 0) {
			if (out_err)
				*out_err = nr;
			break;
		}
		if (nr == 0)
			break;
		memcpy((u8 *)va + done, bounce, (size_t)nr);
		done += (size_t)nr;
	}
	kfree(bounce);
	return done;
}

static size_t gb_sec_write_from_va(struct file *f, const void *va, size_t len, loff_t *pos)
{
	size_t bounce_sz = min_t(size_t, len, SZ_64K);
	size_t done = 0;
	u8 *bounce;

	if (!f || !va || !len)
		return 0;
	bounce = kmalloc(bounce_sz, GFP_KERNEL);
	if (!bounce && bounce_sz > PAGE_SIZE) {
		bounce_sz = PAGE_SIZE;
		bounce = kmalloc(bounce_sz, GFP_KERNEL);
	}
	if (!bounce)
		return 0;
	while (done < len) {
		size_t chunk = min(len - done, bounce_sz);
		ssize_t nw;

		memcpy(bounce, (const u8 *)va + done, chunk);
		nw = kernel_write(f, bounce, chunk, pos);
		if (nw <= 0)
			break;
		done += (size_t)nw;
	}
	kfree(bounce);
	return done;
}

static void gb_sec_sys_view_flush(struct gb_sec_sys_view *sv)
{
	loff_t pos;

	if (!sv || !sv->file_writeback || !sv->wb_file || !sv->va || !sv->wb_bytes)
		return;
	if (!(sv->wb_file->f_mode & FMODE_WRITE))
		return;
	mutex_lock(&sv->wb_lock);
	pos = (loff_t)sv->wb_off;
	gb_sec_write_from_va(sv->wb_file, sv->va, sv->wb_bytes, &pos);
	mutex_unlock(&sv->wb_lock);
}

static void gb_sec_sys_view_put(struct gb_sec_sys_view *sv)
{
	unsigned int i;

	if (!sv || !refcount_dec_and_test(&sv->refs))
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
	if (sv->wb_file)
		fput(sv->wb_file);
	if (sv->sec)
		gb_ob_dereference(sv->sec);
	kfree(sv);
}

static void gb_sec_flush_inode_views(struct inode *ino)
{
	struct gb_sec_sys_view *batch[16];
	struct gb_sec_sys_view *sv;
	unsigned int n = 0, i;

	if (!ino)
		return;
	mutex_lock(&gb_sec_lock);
	list_for_each_entry(sv, &gb_sec_sys_views, node) {
		if (n >= ARRAY_SIZE(batch))
			break;
		if (sv->file_writeback && sv->wb_file && file_inode(sv->wb_file) == ino &&
		    refcount_inc_not_zero(&sv->refs))
			batch[n++] = sv;
	}
	mutex_unlock(&gb_sec_lock);
	for (i = 0; i < n; i++) {
		gb_sec_sys_view_flush(batch[i]);
		gb_sec_sys_view_put(batch[i]);
	}
}

/* ---- User OBJECT_ATTRIBUTES capture ---- */

static NTSTATUS gb_sec_capture_user_oa(u64 oa_ptr, WCHAR **out_buf, UNICODE_STRING *out_name,
				       HANDLE *out_root, ULONG *out_attrs, bool *out_has_name)
{
	OBJECT_ATTRIBUTES oa;
	UNICODE_STRING us;
	WCHAR *wbuf;
	size_t nchars;

	*out_buf = NULL;
	memset(out_name, 0, sizeof(*out_name));
	*out_root = NULL;
	*out_attrs = 0;
	*out_has_name = false;

	if (!oa_ptr)
		return STATUS_SUCCESS;
	if (copy_from_user(&oa, (const void __user *)(uintptr_t)oa_ptr, sizeof(oa)))
		return STATUS_ACCESS_VIOLATION;
	/* User mode cannot create kernel handles */
	*out_attrs = oa.Attributes & ~GB_OBJ_KERNEL_HANDLE;
	if (oa.RootDirectory) {
		if (gb_ob_is_out_of_reach(oa.RootDirectory))
			return STATUS_INVALID_HANDLE;
		*out_root = oa.RootDirectory;
	}
	if (!oa.ObjectName)
		return *out_root ? STATUS_OBJECT_NAME_INVALID : STATUS_SUCCESS;
	if (copy_from_user(&us, (const void __user *)oa.ObjectName, sizeof(us)))
		return STATUS_ACCESS_VIOLATION;
	if (us.Length & 1)
		return STATUS_OBJECT_NAME_INVALID;
	if (us.Length == 0)
		return *out_root ? STATUS_OBJECT_NAME_INVALID : STATUS_SUCCESS;
	if (!us.Buffer)
		return STATUS_ACCESS_VIOLATION;
	nchars = us.Length / sizeof(WCHAR);
	if (nchars >= 260)
		return STATUS_NAME_TOO_LONG;
	wbuf = kmalloc_array(nchars + 1, sizeof(WCHAR), GFP_KERNEL);
	if (!wbuf)
		return STATUS_INSUFFICIENT_RESOURCES;
	if (copy_from_user(wbuf, (const void __user *)us.Buffer, nchars * sizeof(WCHAR))) {
		kfree(wbuf);
		return STATUS_ACCESS_VIOLATION;
	}
	wbuf[nchars] = 0;
	out_name->Buffer = wbuf;
	out_name->Length = (USHORT)(nchars * sizeof(WCHAR));
	out_name->MaximumLength = (USHORT)((nchars + 1) * sizeof(WCHAR));
	*out_buf = wbuf;
	*out_has_name = true;
	return STATUS_SUCCESS;
}

static NTSTATUS gb_sec_write_handle_user(u64 out_ptr, HANDLE h)
{
	u64 v = (u64)(uintptr_t)h;

	if (!out_ptr)
		return STATUS_ACCESS_VIOLATION;
	return copy_to_user((void __user *)(uintptr_t)out_ptr, &v, sizeof(v)) ?
		STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
}

/* ---- Object Manager Delete procedure ---- */

/* Sections of images. When the module goes, their files have to be closed first: their code is in it. */
static LIST_HEAD(gb_sec_images);
static DEFINE_SPINLOCK(gb_sec_images_lock);

static void gb_sec_forget_image(struct gb_section *sec)
{
	unsigned long flags;

	spin_lock_irqsave(&gb_sec_images_lock, flags);
	list_del_init(&sec->image_link);
	spin_unlock_irqrestore(&gb_sec_images_lock, flags);
}

static void gb_sec_close_images(void)
{
	struct gb_section *sec;

	/* Nobody else is left. */
	while ((sec = list_first_entry_or_null(&gb_sec_images, struct gb_section, image_link))) {
		gb_sec_forget_image(sec);
		__fput_sync(sec->file);
		__fput_sync(sec->image_source);
		sec->file = sec->image_source = NULL;
	}
}

static void gb_sec_delete(PVOID obj)
{
	struct gb_section *sec = obj;

	if (sec->image_source)
		gb_sec_forget_image(sec);
	if (sec->image_source)
		fput(sec->image_source);
	if (sec->file) {
		fput(sec->file);
		sec->file = NULL;
	}
	if (sec->payer) {
		atomic64_sub(sec->paid, &sec->payer->shared);
		gb_sec_put_space(sec->payer);
	}
}

/* gb_sec_lock held. The memory of a section of the page file counts for the program that made it. */
static void gb_sec_pay(struct gb_section *sec)
{
	if (sec->is_file_backed || sec->image_source || !(sec->alloc_attrs & GB_SEC_COMMIT) || !current->mm)
		return;
	if (!sec->payer)
		sec->payer = gb_sec_get_space(current->mm, task_tgid_vnr(current));
	atomic64_add(sec->max_size - sec->paid, &sec->payer->shared);
	sec->paid = sec->max_size;
}

static const struct gb_ob_native_procs gb_sec_procs = {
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

static void gb_sec_prot_to_linux(u32 win_prot,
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
		p = PROT_READ | PROT_WRITE;
		break;
	case GB_PAGE_WRITECOPY:
		p = PROT_READ | PROT_WRITE;
		break;
	case GB_PAGE_EXECUTE:
	case GB_PAGE_EXECUTE_READ:
		p = PROT_READ | PROT_EXEC;
		break;
	case GB_PAGE_EXECUTE_READWRITE:
		p = PROT_READ | PROT_WRITE | PROT_EXEC;
		break;
	case GB_PAGE_EXECUTE_WRITECOPY:
		p = PROT_READ | PROT_WRITE | PROT_EXEC;
		break;
	default:
		p = PROT_READ | PROT_WRITE;
		break;
	}

	*out_prot = p;
	*out_flags = cow ? MAP_PRIVATE : MAP_SHARED;
}

/* Prefer a common allocation-granularity-aligned location across address
 * spaces for a named shared allocation. Ordinary views remain relocatable.
 * SEC_BASED instead owns an exact base, reported even before its first view.
 * Use a randomized 64-bit user VA below the normal top-down mmap region.
 * MAP_FIXED_NOREPLACE, never this hint, decides if the range is available. */
static u64 gb_sec_data_hint(void)
{
	return BIT_ULL(45) | (get_random_u64() & GENMASK_ULL(43, 16));
}

/* Nt application calls must supply an allocation-aligned offset. A
 * driver can ask for a subrange. Mm returns the containing view and its
 * adjusted offset, so the requester can apply the displacement exactly
 * once. A zero length always covers the rest of the section. */
static NTSTATUS gb_sec_view_range(u64 size, u64 offset, u64 length, bool driver,
				  u64 *view_offset, u64 *view_length)
{
	u64 prefix = offset & (GB_SEC_ALLOC_GRANULARITY - 1);

	if (!driver && prefix)
		return GB_STATUS_MAPPED_ALIGNMENT;
	if (offset >= size || length > size - offset)
		return GB_STATUS_INVALID_VIEW_SIZE;
	length = length ?: size - offset;
	/* length + prefix <= size - (offset - prefix) by the bounds above. */
	if (length + prefix >= GB_VM_USER_END)
		return GB_STATUS_INVALID_VIEW_SIZE;
	*view_offset = offset - prefix;
	*view_length = PAGE_ALIGN(length + prefix);
	return STATUS_SUCCESS;
}

static NTSTATUS gb_sec_data_range(const struct gb_section *sec, u64 size, u64 offset,
				   u64 length, u32 protect, ACCESS_MASK granted, bool driver,
				   u64 *view_offset, u64 *view_length)
{
	u32 prot = protect & 0xff, original = sec->page_prot & 0xff;
	bool write = prot == GB_PAGE_READWRITE || prot == GB_PAGE_EXECUTE_READWRITE;
	bool exec = prot >= GB_PAGE_EXECUTE;
	ACCESS_MASK need = write ? GB_SECTION_MAP_WRITE : GB_SECTION_MAP_READ;

	if (prot == GB_PAGE_EXECUTE)
		need = GB_SECTION_MAP_EXECUTE;
	else if (exec)
		need |= GB_SECTION_MAP_EXECUTE;
	if ((granted & need) != need)
		return STATUS_ACCESS_DENIED;
	if ((exec && original < GB_PAGE_EXECUTE) ||
	    (write && (sec->readonly ||
		       (original != GB_PAGE_READWRITE && original != GB_PAGE_EXECUTE_READWRITE))))
		return GB_STATUS_SECTION_PROTECTION;
	return gb_sec_view_range(size, offset, length, driver, view_offset, view_length);
}

/* ---- Cross-subsystem helpers ---- */

static void gb_sec_link_view(struct gb_sec_view *v)
{
	mutex_lock(&gb_sec_lock);
	gb_sec_link_locked(v);
	mutex_unlock(&gb_sec_lock);
}

static void gb_sec_publish_view(struct gb_sec_view *v, struct mm_struct *mm)
{
	mmgrab(mm);
	v->mm = mm;
	gb_sec_link_view(v);
}

static void gb_sec_drop_view(struct gb_sec_view *v)
{
	if (v->priv) {
#ifdef CONFIG_MMU_NOTIFIER
		mmu_interval_notifier_remove(&v->priv->interval);
#endif
		kvfree(v->priv->runs);
		kfree(v->priv);
	}
	if (v->sec)
		gb_ob_dereference(v->sec);
	if (v->placeholder)
		fput(v->placeholder);
	gb_sec_put_space(v->space);
	mmdrop(v->mm);
	kfree(v);
}

static void gb_sec_drop_views(struct list_head *dead)
{
	struct gb_sec_view *v, *tmp;

	list_for_each_entry_safe(v, tmp, dead, node) {
		list_del(&v->node);
		gb_sec_drop_view(v);
	}
}

u64 gb_section_on_process_exit(u32 tgid)
{
	struct gb_sec_space *space;
	struct hlist_node *next;
	HLIST_HEAD(gone);
	LIST_HEAD(dead);
	u64 peak = 0;

	gb_secured_forget(tgid);
	mutex_lock(&gb_sec_lock);
	hash_for_each_possible_safe(gb_sec_spaces, space, next, hash, tgid) {
		if (space->tgid != tgid)
			continue;
		peak = max(peak, space->peak);
		gb_sec_empty_space(space, &dead);
		hash_del(&space->hash);
		hlist_add_head(&space->hash, &gone);
	}
	mutex_unlock(&gb_sec_lock);

	gb_sec_drop_views(&dead);
	hlist_for_each_entry_safe(space, next, &gone, hash) {
		hlist_del(&space->hash);
		gb_sec_put_space(space);
	}
	return peak;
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
	/* ALPC port sections can be shared writable. Images never can. */
	if (sec->file && !sec->image_source)
		f = get_file(sec->file);
	if (out_size)
		*out_size = sec->max_size;
	mutex_unlock(&gb_sec_lock);
	gb_ob_dereference(obj);
	return f;
}

/* A port grants writable access to both endpoints. Reference exactly the
 * handle whose grant we check. Copy-on-write and image sections cannot
 * supply that contract. Kernel views additionally require shmem pages.
 */
NTSTATUS gb_section_ref_port_file(HANDLE h, bool kernel, struct file **out, u64 *size)
{
	struct gb_section *sec;
	PVOID obj = NULL;
	NTSTATUS st;

	*out = NULL;
	*size = 0;
	if (!h || (!kernel && gb_ob_is_out_of_reach(h)))
		return STATUS_INVALID_HANDLE;
	st = gb_ob_reference_granted(h, gb_mm_section_object_type,
					 kernel ? 0 : GB_SECTION_MAP_READ | GB_SECTION_MAP_WRITE, &obj);
	if (!NT_SUCCESS(st))
		return st;
	sec = obj;
	mutex_lock(&gb_sec_lock);
	if (!sec->file || sec->image_source || sec->readonly ||
		((sec->page_prot & 0xff) != GB_PAGE_READWRITE &&
		 (sec->page_prot & 0xff) != GB_PAGE_EXECUTE_READWRITE) ||
		!(sec->file->f_mode & FMODE_WRITE) || (kernel && sec->is_file_backed)) {
		st = GB_STATUS_SECTION_PROTECTION;
	} else {
		*out = get_file(sec->file);
		*size = sec->max_size;
	}
	mutex_unlock(&gb_sec_lock);
	gb_ob_dereference(obj);
	return st;
}

/*
 * The pages of an image get the protection that its section table says, whatever is asked for (measured on Windows 11
 * with samples/section_image). What is asked for only decides which rights the handle needs.
 */
struct gb_sec_rights {
	ACCESS_MASK read, write, execute;
};

static const struct gb_sec_rights gb_sec_section_rights = { GB_SECTION_MAP_READ, GB_SECTION_MAP_WRITE, GB_SECTION_MAP_EXECUTE };
static const struct gb_sec_rights gb_sec_file_rights = { GB_FILE_READ_DATA, GB_FILE_WRITE_DATA, GB_FILE_EXECUTE };

static NTSTATUS gb_sec_check_image_rights(u32 protect, ACCESS_MASK granted, const struct gb_sec_rights *r)
{
	ACCESS_MASK need;

	switch (protect & 0xFFU) {
	case GB_PAGE_NOACCESS:
	case GB_PAGE_READONLY:
	case GB_PAGE_WRITECOPY:
		need = r->read;
		break;
	case GB_PAGE_READWRITE:
		need = r->write;
		break;
	case GB_PAGE_EXECUTE:
		need = r->execute;
		break;
	case GB_PAGE_EXECUTE_READ:
	case GB_PAGE_EXECUTE_WRITECOPY:
		need = r->execute | r->read;
		break;
	case GB_PAGE_EXECUTE_READWRITE:
		need = r->execute | r->write;
		break;
	default:
		return GB_STATUS_INVALID_PAGE_PROT;
	}
	return (granted & need) == need ? STATUS_SUCCESS : STATUS_ACCESS_DENIED;
}

NTSTATUS gb_section_loader_image(HANDLE h, u32 protect, struct gb_image *out, char *path, size_t room)
{
	struct gb_section *sec;
	ACCESS_MASK granted;
	PVOID obj;
	NTSTATUS st = gb_ob_reference_by_handle(h, gb_mm_section_object_type, &obj, &granted);

	if (!NT_SUCCESS(st))
		return st;
	sec = obj;
	st = sec->image_source ? gb_sec_check_image_rights(protect, granted, &gb_sec_section_rights) :
				  GB_STATUS_SECTION_NOT_IMAGE;
	if (NT_SUCCESS(st)) {
		out->file = get_file(sec->file);
		out->base = sec->shared_base;
		out->preferred = sec->preferred_base;
		out->size = sec->max_size;
		out->info = sec->image;
		if (path)
			strscpy(path, sec->file_nt_path, room);
	}
	gb_ob_dereference(obj);
	return st;
}

static NTSTATUS gb_sec_build_image(struct gb_section *sec, struct file *source, bool low)
{
	struct gb_image image = { };
	NTSTATUS st = gb_image_shared(source, low ? GB_IMAGE_LOW : GB_IMAGE_SHARED, &image);
	unsigned long flags;

	if (!NT_SUCCESS(st))
		return st;
	sec->file = image.file;
	sec->image_source = get_file(source);
	sec->max_size = image.size;
	sec->preferred_base = image.preferred;
	sec->shared_base = image.base;
	sec->image = image.info;
	spin_lock_irqsave(&gb_sec_images_lock, flags);
	list_add(&sec->image_link, &gb_sec_images);
	spin_unlock_irqrestore(&gb_sec_images_lock, flags);
	return STATUS_SUCCESS;
}

/*
 * How large a section of a file is: what was asked for, or the file. A writable one makes the file
 * longer; any other one cannot be larger than it (measured on Windows 11).
 */
static NTSTATUS gb_sec_file_size(struct file *file, u64 max_size, u32 page_prot, u64 *size)
{
	const u64 file_size = max_t(loff_t, i_size_read(file_inode(file)), 0);
	const u32 base_prot = page_prot & 0xFFU;

	if (!max_size && !file_size)
		return GB_STATUS_MAPPED_FILE_SIZE_ZERO;
	if (max_size > file_size) {
		if (base_prot != GB_PAGE_READWRITE && base_prot != GB_PAGE_EXECUTE_READWRITE)
			return GB_STATUS_SECTION_TOO_BIG;
		if (gb_stream_of_file(file))
			return gb_stream_extend(gb_stream_of_file(file), max_size, size);
		if (gb_vfs_truncate(&file->f_path, (loff_t)max_size))
			return STATUS_ACCESS_DENIED;
	}
	*size = max_size ? max_size : file_size;
	return STATUS_SUCCESS;
}

static NTSTATUS gb_sec_alloc_object(const UNICODE_STRING *name, ULONG oa_attrs, HANDLE root,
				    u64 max_size, u32 page_prot, u32 alloc_attrs,
				    struct file *backing_file, PVOID *out_obj)
{
	PVOID obj = NULL;
	struct gb_section *sec;
	struct file *f = NULL;
	u64 sz;
	NTSTATUS st;

	if (!out_obj)
		return STATUS_INVALID_PARAMETER;
	*out_obj = NULL;

	if (alloc_attrs & GB_SEC_IMAGE) {
		if (!backing_file)
			return GB_STATUS_INVALID_FILE_SEC;
		if (!is_power_of_2(page_prot) || page_prot > GB_PAGE_EXECUTE_WRITECOPY)
			return GB_STATUS_INVALID_PAGE_PROT;
		if (alloc_attrs & ~(GB_SEC_IMAGE | GB_SEC_NOCACHE | GB_SEC_LOW))
			return STATUS_NOT_SUPPORTED;
		if (max_size > (u64)i_size_read(file_inode(backing_file)))
			return GB_STATUS_SECTION_TOO_BIG;
		f = NULL;
		sz = 0;
	} else if (backing_file) {
		u32 base_prot = page_prot & 0xFFU;
		bool need_write = (base_prot == GB_PAGE_READWRITE ||
				   base_prot == GB_PAGE_EXECUTE_READWRITE);

		if (need_write && !(backing_file->f_mode & FMODE_WRITE))
			return STATUS_ACCESS_DENIED;
		st = gb_sec_file_size(backing_file, max_size, page_prot, &sz);
		if (!NT_SUCCESS(st))
			return st;
		sz = PAGE_ALIGN(sz);
		f = get_file(backing_file);
	} else {
		sz = max_size ? PAGE_ALIGN(max_size) : PAGE_SIZE;
		if (sz == 0 || sz > GB_SEC_MAX_SHMEM_SIZE)
			return STATUS_NO_MEMORY;
		f = gb_sec_shmem_setup("gb_ksec", (loff_t)sz);
		if (IS_ERR(f))
			return STATUS_NO_MEMORY;
	}

	st = gb_ob_create_object(gb_mm_section_object_type, name, oa_attrs, root,
				 sizeof(*sec), &obj);
	if (!NT_SUCCESS(st)) {
		if (f)
			fput(f);
		return st;
	}
	sec = obj;
	sec->file = f;
	sec->max_size = sz;
	sec->page_prot = page_prot ? page_prot : GB_PAGE_READWRITE;
	sec->alloc_attrs = alloc_attrs ? alloc_attrs :
			   (backing_file ? GB_SEC_FILE : GB_SEC_COMMIT);
	sec->readonly = (page_prot & 0xFFU) == GB_PAGE_READONLY ||
			(page_prot & 0xFFU) == GB_PAGE_EXECUTE_READ;
	sec->is_file_backed = backing_file != NULL;
	if ((alloc_attrs & GB_SEC_BASED) || (name && !backing_file))
		sec->data_hint = gb_sec_data_hint();
	if (alloc_attrs & GB_SEC_IMAGE) {
		st = gb_sec_build_image(sec, backing_file, alloc_attrs & GB_SEC_LOW);
		if (max_size)
			sec->told_size = max_size;
		if (!NT_SUCCESS(st)) {
			gb_ob_dereference(obj);
			return st;
		}
		sec->alloc_attrs |= GB_SEC_FILE;
	}

	*out_obj = obj;
	return STATUS_SUCCESS;
}

NTSTATUS gb_section_create_kernel(PVOID *out_obj, u64 max_size, u32 page_prot,
				  u32 alloc_attrs, struct file *backing_file)
{
	return gb_sec_alloc_object(NULL, 0, NULL, max_size, page_prot, alloc_attrs,
				   backing_file, out_obj);
}

/* wow64cpu.dll holds the far jump that 32-bit code reaches through a 32-bit pointer. */
static bool gb_sec_needs_low_address(PVOID file)
{
	static const char name[] = "\\wow64cpu.dll";
	char *path = kmalloc(GLASSBONE_MAX_WIN_PATH, GFP_KERNEL);
	size_t n = path && gb_file_query_object_name(file, path, GLASSBONE_MAX_WIN_PATH) ? strlen(path) : 0;
	const bool low = n >= strlen(name) && !strcasecmp(path + n - strlen(name), name);

	kfree(path);
	return low;
}

/* Capture the File object exactly once so a handle close/reuse cannot separate its
 * granted access, path, and the source read for the image. smss.exe makes sections
 * with a name of all known DLLs.
 */
static NTSTATUS gb_sec_create_user_image(u64 out_ptr, ACCESS_MASK desired, u64 oa_ptr,
					 u64 req_sz, u32 prot, u32 attrs, HANDLE file_h)
{
	WCHAR *name_buf = NULL;
	UNICODE_STRING name;
	HANDLE root = NULL, h = NULL;
	ULONG oa_attrs = 0;
	bool has_name = false;
	ACCESS_MASK granted;
	PVOID obj, file_obj;
	struct gb_section *sec;
	struct file *source;
	NTSTATUS st, written;

	if (!file_h)
		return GB_STATUS_INVALID_FILE_SEC;
	if (gb_ob_is_out_of_reach(file_h))
		return STATUS_INVALID_HANDLE;
	if (oa_ptr) {
		st = gb_sec_capture_user_oa(oa_ptr, &name_buf, &name, &root, &oa_attrs, &has_name);
		if (!NT_SUCCESS(st))
			return st;
		if (oa_attrs & GB_OBJ_KERNEL_HANDLE) {
			kfree(name_buf);
			return STATUS_INVALID_PARAMETER;
		}
	}
	st = gb_ob_reference_by_handle(file_h, gb_io_file_object_type, &file_obj, &granted);
	if (!NT_SUCCESS(st)) {
		kfree(name_buf);
		return st;
	}
	st = gb_sec_check_image_rights(prot, granted, &gb_sec_file_rights);
	if (NT_SUCCESS(st)) {
		source = gb_file_ref_for_section(file_obj, NULL);
		if (gb_sec_needs_low_address(file_obj))
			attrs |= GB_SEC_LOW;
		st = gb_sec_alloc_object(has_name ? &name : NULL, oa_attrs, root, req_sz, prot, attrs, source, &obj);
		if (source)
			fput(source);
	}
	kfree(name_buf);
	if (NT_SUCCESS(st)) {
		sec = obj;
		gb_file_query_object_name(file_obj, sec->file_nt_path, sizeof(sec->file_nt_path));
		st = oa_ptr ? gb_se_set_creator_sd(obj, oa_ptr) : STATUS_SUCCESS;
		if (NT_SUCCESS(st))
			st = gb_ob_insert(obj, desired, 0, NULL, &h);
		else
			gb_ob_dereference(obj);
	}
	gb_ob_dereference(file_obj);
	if (!NT_SUCCESS(st))
		return st;
	written = gb_sec_write_handle_user(out_ptr, h);
	if (!NT_SUCCESS(written)) {
		gb_ob_close_handle(h);
		return written;
	}
	return st;
}

NTSTATUS gb_section_create_handle_kernel(PHANDLE out_h, ACCESS_MASK access,
					 POBJECT_ATTRIBUTES oa, PLARGE_INTEGER max_sz,
					 ULONG page_prot, ULONG alloc_attrs, HANDLE file_h)
{
	const UNICODE_STRING *name = (oa && oa->ObjectName && oa->ObjectName->Length > 0) ?
				     oa->ObjectName : NULL;
	ULONG oa_attrs = oa ? oa->Attributes : 0;
	HANDLE root = oa ? oa->RootDirectory : NULL;
	struct file *backing = NULL;
	PVOID obj = NULL;
	HANDLE h = NULL;
	NTSTATUS st;

	if (!out_h)
		return STATUS_INVALID_PARAMETER;
	*out_h = NULL;

	if (file_h) {
		backing = gb_file_ref_handle_for_section(file_h, NULL);
		if (!backing)
			return STATUS_INVALID_HANDLE;
	}

	st = gb_sec_alloc_object(name, oa_attrs, root, max_sz ? (u64)max_sz->QuadPart : 0,
				 page_prot, alloc_attrs, backing, &obj);
	if (backing)
		fput(backing);
	if (!NT_SUCCESS(st))
		return st;

	st = gb_ob_insert(obj, access ? access : GB_SEC_ALL_ACCESS, 0, NULL, &h);
	if (!NT_SUCCESS(st))
		return st;
	*out_h = h;
	return st;
}

NTSTATUS gb_section_open_handle_kernel(PHANDLE out_h, ACCESS_MASK access, POBJECT_ATTRIBUTES oa)
{
	ULONG attrs;
	PVOID existing = NULL;
	HANDLE h = NULL;
	NTSTATUS st;

	if (!out_h)
		return STATUS_INVALID_PARAMETER;
	*out_h = NULL;
	if (!oa || !oa->ObjectName || !oa->ObjectName->Buffer || oa->ObjectName->Length == 0)
		return STATUS_OBJECT_NAME_INVALID;

	attrs = oa->Attributes;
	if (oa->RootDirectory && oa->ObjectName->Buffer[0] != '\\') {
		PVOID root_obj = NULL;
		WCHAR *rbuf = NULL, *full = NULL;
		UNICODE_STRING root_us, full_us;
		size_t rchars, nchars, total;
		bool need_sep;

		st = gb_ob_reference_by_handle(oa->RootDirectory, NULL, &root_obj, NULL);
		if (!NT_SUCCESS(st))
			return st;
		rbuf = kmalloc_array(260, sizeof(WCHAR), GFP_KERNEL);
		if (!rbuf) {
			gb_ob_dereference(root_obj);
			return STATUS_INSUFFICIENT_RESOURCES;
		}
		memset(&root_us, 0, sizeof(root_us));
		st = gb_ob_query_name(root_obj, &root_us, rbuf, 260);
		gb_ob_dereference(root_obj);
		if (!NT_SUCCESS(st)) {
			kfree(rbuf);
			return st;
		}
		rchars = root_us.Length / sizeof(WCHAR);
		nchars = oa->ObjectName->Length / sizeof(WCHAR);
		need_sep = (rchars > 0 && rbuf[rchars - 1] != '\\');
		total = rchars + (need_sep ? 1 : 0) + nchars;
		if (total >= 260) {
			kfree(rbuf);
			return STATUS_NAME_TOO_LONG;
		}
		full = kmalloc_array(total + 1, sizeof(WCHAR), GFP_KERNEL);
		if (!full) {
			kfree(rbuf);
			return STATUS_INSUFFICIENT_RESOURCES;
		}
		memcpy(full, rbuf, rchars * sizeof(WCHAR));
		if (need_sep)
			full[rchars] = '\\';
		memcpy(full + rchars + (need_sep ? 1 : 0), oa->ObjectName->Buffer,
		       nchars * sizeof(WCHAR));
		full[total] = 0;
		kfree(rbuf);
		full_us.Length = (USHORT)(total * sizeof(WCHAR));
		full_us.MaximumLength = (USHORT)((total + 1) * sizeof(WCHAR));
		full_us.Buffer = full;
		st = gb_ob_reference_by_name(&full_us, attrs, gb_mm_section_object_type, &existing);
		kfree(full);
	} else {
		st = gb_ob_reference_by_name(oa->ObjectName, attrs, gb_mm_section_object_type,
					     &existing);
	}
	if (!NT_SUCCESS(st))
		return st;

	st = gb_ob_create_handle(existing, access ? access : GB_SEC_ALL_ACCESS, attrs, &h);
	gb_ob_dereference(existing);
	if (!NT_SUCCESS(st))
		return st;
	*out_h = h;
	return STATUS_SUCCESS;
}

static NTSTATUS gb_sec_map_kernel(PVOID sec_obj, PVOID *mapped_base, SIZE_T *view_sz,
				 PLARGE_INTEGER section_off, bool system_process, bool writable)
{
	struct gb_section *sec;
	struct gb_sec_sys_view *sv;
	struct file *f = NULL, *wb_file = NULL;
	bool is_file_backed = false;
	u64 max_size, aligned_off, sz;
	size_t wb_bytes = 0;
	NTSTATUS st;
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
	if (sec->image_source && ((section_off && section_off->QuadPart) ||
				  (*view_sz && *view_sz != sec->max_size)))
		return GB_STATUS_INVALID_VIEW_SIZE;
	mutex_lock(&gb_sec_lock);
	max_size = sec->max_size;
	is_file_backed = sec->is_file_backed;
	if (sec->file)
		f = get_file(sec->file);
	mutex_unlock(&gb_sec_lock);

	if (system_process && (!f || is_file_backed || sec->image_source || (writable && sec->readonly))) {
		if (f)
			fput(f);
		return GB_STATUS_SECTION_PROTECTION;
	}
	st = gb_sec_view_range(max_size, section_off ? (u64)section_off->QuadPart : 0,
			       *view_sz, true, &aligned_off, &sz);
	if (!NT_SUCCESS(st)) {
		if (f)
			fput(f);
		return st;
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
	if (f && (!is_file_backed || sec->image_source)) {
		npages = (unsigned int)(PAGE_ALIGN(sz) >> PAGE_SHIFT);
		pages = kvcalloc(npages, sizeof(*pages), GFP_KERNEL);
		if (!pages) {
			fput(f);
			return STATUS_NO_MEMORY;
		}
		for (i = 0; i < npages; i++) {
			struct page *pg = sec->image_source ?
				read_mapping_page(f->f_mapping, start_pg + (pgoff_t)i, NULL) :
				shmem_read_mapping_page(f->f_mapping, start_pg + (pgoff_t)i);

			if (IS_ERR(pg)) {
				while (i--)
					put_page(pages[i]);
				kvfree(pages);
				fput(f);
				return STATUS_NO_MEMORY;
			}
			pages[i] = pg;
		}
		va = vmap(pages, npages, VM_MAP, sec->image_source || !writable ? PAGE_KERNEL_RO : PAGE_KERNEL);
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
			size_t file_bytes = min_t(u64, sz, max_size - aligned_off);
			ssize_t read_err = 0;
			size_t done;

			gb_sec_flush_inode_views(file_inode(f));
			done = gb_sec_read_to_va(f, va, file_bytes, &pos, &read_err);
			if (unlikely(gb_trace_session) && is_file_backed &&
			    file_bytes > 0 && (done == 0 || read_err < 0))
				pr_info_ratelimited("glassbone[session]: sec_map_kernel file '%pd' read=%zu/0x%zx err=%zd fsz=%lld off=%llu flags=0x%x mode=0x%x va=%px\n",
						    f->f_path.dentry,
						    done, file_bytes, read_err,
						    (long long)i_size_read(file_inode(f)),
						    (unsigned long long)aligned_off,
						    f->f_flags, (u32)f->f_mode, va);
			if (writable && !sec->readonly && (f->f_mode & FMODE_WRITE)) {
				wb_file = f; /* transfer reference */
				wb_bytes = file_bytes;
			} else {
				fput(f);
			}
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
		if (wb_file)
			fput(wb_file);
		return STATUS_NO_MEMORY;
	}
	refcount_set(&sv->refs, 1);
	mutex_init(&sv->wb_lock);
	gb_ob_reference(sec_obj);
	sv->va = va;
	sv->size = sz;
	sv->system_process = system_process;
	sv->writable = writable && !sec->readonly && !sec->image_source;
	sv->file_writeback = wb_file != NULL;
	sv->wb_file = wb_file;
	sv->wb_off = aligned_off;
	sv->wb_bytes = wb_bytes;
	sv->pages = pages;
	sv->npages = npages;
	sv->sec = sec;

	mutex_lock(&gb_sec_lock);
	list_add_tail(&sv->node, &gb_sec_sys_views);
	mutex_unlock(&gb_sec_lock);

	*mapped_base = va;
	*view_sz = sz;
	if (section_off)
		section_off->QuadPart = (LONGLONG)aligned_off;
	return STATUS_SUCCESS;
}

NTSTATUS gb_section_map_system_ex(PVOID sec_obj, PVOID *mapped_base, SIZE_T *view_sz,
				  PLARGE_INTEGER section_off)
{
	return gb_sec_map_kernel(sec_obj, mapped_base, view_sz, section_off, false, true);
}

NTSTATUS gb_section_map_system(PVOID sec_obj, PVOID *mapped_base, SIZE_T *view_sz)
{
	return gb_section_map_system_ex(sec_obj, mapped_base, view_sz, NULL);
}

static NTSTATUS gb_sec_unmap_kernel(PVOID mapped_base, bool system_process)
{
	struct gb_sec_sys_view *sv, *found = NULL;

	if (!mapped_base)
		return GB_STATUS_NOT_MAPPED_VIEW;
	mutex_lock(&gb_sec_lock);
	list_for_each_entry(sv, &gb_sec_sys_views, node) {
		unsigned long delta = (unsigned long)mapped_base - (unsigned long)sv->va;

		if (sv->system_process == system_process &&
		    (system_process ? delta < sv->size : !delta)) {
			list_del(&sv->node);
			found = sv;
			break;
		}
	}
	mutex_unlock(&gb_sec_lock);
	if (!found)
		return GB_STATUS_NOT_MAPPED_VIEW;
	gb_sec_sys_view_flush(found);
	gb_sec_sys_view_put(found);
	return STATUS_SUCCESS;
}

NTSTATUS gb_section_unmap_system(PVOID mapped_base)
{
	return gb_sec_unmap_kernel(mapped_base, false);
}

/* Driver-only commitment. The shmem pages in a System process view are
 * already resident and held until unmap. Resolve the entire page-rounded
 * request under the view lock, including its protection. Never interpret a
 * user allocation or a pool address as one of these views.
 */
NTSTATUS gb_section_commit_system(PVOID *base_addr, PSIZE_T region_sz, ULONG protect)
{
	struct gb_sec_sys_view *sv;
	unsigned long addr, start, len;
	NTSTATUS st = GB_SEC_MEMORY_NOT_ALLOCATED;

	if (!base_addr || !region_sz || !*region_sz ||
	    (protect != GB_PAGE_READWRITE && protect != GB_PAGE_READONLY))
		return STATUS_INVALID_PARAMETER;
	addr = (unsigned long)*base_addr;
	if (addr < TASK_SIZE_MAX || addr > ULONG_MAX - (PAGE_SIZE - 1) ||
	    *region_sz > ULONG_MAX - (PAGE_SIZE - 1) - addr)
		return STATUS_INVALID_PARAMETER;
	start = addr & PAGE_MASK;
	len = PAGE_ALIGN(addr + *region_sz) - start;
	mutex_lock(&gb_sec_lock);
	list_for_each_entry(sv, &gb_sec_sys_views, node) {
		unsigned long delta = start - (unsigned long)sv->va;

		if (!sv->system_process || !sv->pages || len > sv->size || delta > sv->size - len)
			continue;
		if (!sv->writable && protect == GB_PAGE_READWRITE) {
			st = GB_STATUS_SECTION_PROTECTION;
			break;
		}
		*base_addr = (PVOID)start;
		*region_sz = len;
		st = STATUS_SUCCESS;
		break;
	}
	mutex_unlock(&gb_sec_lock);
	return st;
}

struct gb_sec_mm_work {
	struct work_struct work;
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
	bool is_remap;
	bool is_protect;
	bool is_copy;   /* with is_protect: pages shared with a file or section become copies on write */
	bool is_shared; /* with is_protect: copies on write that were not written are shared again */
	unsigned long unmap_addr;
	unsigned long unmap_len;
};

/* vm_mmap takes the mmap write lock internally. A check before vm_mmap
 * would race with a native mmap/munmap. Validate the outgoing mapping in
 * get_unmapped_area, under that same lock, before MAP_FIXED can remove it.
 * The transient file's mmap installs the actual shmem backing in the VMA.
 */
struct gb_sec_swap {
	const struct gb_sec_view *old;
	struct file *new_file;
	bool checked;
};

/* On overlayfs the memory belongs to a file underneath, which knows the one that was opened. */
static bool gb_sec_is_mapped(const struct vm_area_struct *vma, const struct file *file)
{
	if (vma->vm_file == file || !vma->vm_file || !file)
		return vma->vm_file == file;
	return path_equal(file_user_path(vma->vm_file), &file->f_path);
}

static bool gb_sec_matches_vma(const struct gb_sec_view *v)
{
	struct vm_area_struct *vma = find_vma(v->mm, v->base);
	struct file *expected = v->placeholder ?: v->sec->file;

	if (!vma || !expected || vma->vm_start != v->base ||
	    vma->vm_end - vma->vm_start != v->size ||
	    !gb_sec_is_mapped(vma, expected) || vma->vm_pgoff != (v->offset >> PAGE_SHIFT))
		return false;
	return !v->placeholder ||
		!(vma->vm_flags & (VM_READ | VM_WRITE | VM_EXEC | VM_SHARED));
}

static unsigned long gb_sec_swap_area(struct file *file, unsigned long addr,
				      unsigned long len, unsigned long pgoff,
				      unsigned long flags)
{
	struct gb_sec_swap *swap = file->private_data;
	const struct gb_sec_view *v = swap->old;

	if (!(flags & MAP_FIXED) || current->mm != v->mm ||
	    addr != v->base || len != v->size || !gb_sec_matches_vma(v))
		return -EEXIST;
	swap->checked = true;
	return addr;
}

static int gb_sec_swap_mmap(struct file *file, struct vm_area_struct *vma)
{
	struct gb_sec_swap *swap = file->private_data;
	struct file *backing = swap->new_file;

	if (!swap->checked || (vma->vm_flags & VM_EXEC))
		return -EACCES;
	vma_set_file(vma, backing);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 17, 0)
	return vfs_mmap(backing, vma);
#else
	return call_mmap(backing, vma);
#endif
}

static const struct file_operations gb_sec_swap_ops = {
	.owner = THIS_MODULE,
	.get_unmapped_area = gb_sec_swap_area,
	.mmap = gb_sec_swap_mmap,
};

static unsigned long gb_sec_vm_mmap_current(struct file *f, u64 req_base, u64 zero_bits,
					    u64 aligned_off, u64 aligned_len,
					    unsigned long prot, unsigned long map_flags)
{
	unsigned long len = (unsigned long)aligned_len;
	unsigned int attempt;

	if (req_base != 0) {
		unsigned long fixed_addr = (unsigned long)(req_base & PAGE_MASK);

		/* Only the locked identity check above can authorize replacement. */
		if (f && f->f_op == &gb_sec_swap_ops)
			map_flags |= MAP_FIXED;
		else
			map_flags |= MAP_FIXED_NOREPLACE;
		return vm_mmap(f, fixed_addr, (unsigned long)aligned_len,
			       prot, map_flags, (unsigned long)aligned_off);
	}
	/* Ask the mm for an aligned candidate, then acquire the range without
	 * replacing anything. A concurrent native mmap can win the gap between
	 * lookup and install. Only that collision warrants another lookup. */
	if (!len || len > GB_VM_USER_END - GB_SEC_ALLOC_GRANULARITY)
		return -ENOMEM;
	for (attempt = 0; attempt < 16; ++attempt) {
		unsigned long span = len + GB_SEC_ALLOC_GRANULARITY - PAGE_SIZE;
		unsigned long flags = MAP_PRIVATE | MAP_ANONYMOUS | (zero_bits ? MAP_32BIT : 0);
		unsigned long addr, mapped;

		mmap_read_lock(current->mm);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(7, 0, 0)
		addr = mm_get_unmapped_area(NULL, 0, span, 0, flags);
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(6, 10, 0)
		addr = mm_get_unmapped_area(current->mm, NULL, 0, span, 0, flags);
#else
		addr = current->mm->get_unmapped_area(NULL, 0, span, 0, flags);
#endif
		mmap_read_unlock(current->mm);
		if (IS_ERR_VALUE(addr))
			return addr;
		addr = ALIGN(addr, (unsigned long)GB_SEC_ALLOC_GRANULARITY);
		if (!addr || addr > GB_VM_USER_END - len)
			return -ENOMEM;
		mapped = vm_mmap(f, addr, len, prot, map_flags | MAP_FIXED_NOREPLACE,
				 (unsigned long)aligned_off);
		if (mapped != (unsigned long)-EEXIST)
			return mapped;
	}
	return -ENOMEM;
}

unsigned long gb_section_map_shared(struct file *file, u64 offset, u64 len, unsigned long prot)
{
	return gb_sec_vm_mmap_current(file, 0, gb_wow64_map_flag(), offset, len, prot, MAP_SHARED);
}

/* mprotect has no module export. The syscall entry only uses current->mm,
 * which the worker below borrows from the target.
 */
typedef long (*gb_mprotect_fn)(const struct pt_regs *regs);
static gb_mprotect_fn gb_mprotect_entry;

static bool gb_sec_page_is_copied(struct vm_area_struct *vma, u64 address);

/*
 * PAGE_WRITECOPY for pages of a shared view: map the same pages of the file again, private to this
 * view, so that a write makes a copy. Pages that are private already stay: they may have been copied.
 */
static int gb_sec_make_private(u64 start, u64 end, unsigned long prot)
{
	struct mm_struct *mm = current->mm;
	u64 pos = start;

	while (pos < end) {
		struct vm_area_struct *vma;
		struct file *file = NULL;
		unsigned long offset = 0, mapped;
		u64 next = end;

		mmap_read_lock(mm);
		vma = find_vma(mm, pos);
		if (vma && vma->vm_start <= pos) {
			next = min_t(u64, end, vma->vm_end);
			if (vma->vm_file && (vma->vm_flags & VM_MAYSHARE)) {
				file = get_file(vma->vm_file);
				offset = (vma->vm_pgoff << PAGE_SHIFT) + (pos - vma->vm_start);
			}
		}
		mmap_read_unlock(mm);
		if (!vma || vma->vm_start > pos)
			return -ENOMEM;
		if (file) {
			mapped = vm_mmap(file, pos, next - pos, prot, MAP_PRIVATE | MAP_FIXED, offset);
			fput(file);
			if (IS_ERR_VALUE(mapped))
				return (int)(long)mapped;
		}
		pos = next;
	}
	return 0;
}

/*
 * The other direction, PAGE_READWRITE in a view that shares its pages: those that were copy-on-write in between and
 * were not written are the pages of the section again. The written ones keep their copy.
 */
static int gb_sec_make_shared(u64 start, u64 end, unsigned long prot)
{
	struct mm_struct *mm = current->mm;
	u64 pos = start;

	while (pos < end) {
		struct vm_area_struct *vma;
		struct file *file = NULL;
		unsigned long offset = 0, mapped;
		u64 next = end;

		mmap_read_lock(mm);
		vma = find_vma(mm, pos);
		if (vma && vma->vm_start <= pos) {
			next = min_t(u64, end, vma->vm_end);
			if (vma->vm_file && !(vma->vm_flags & VM_MAYSHARE)) {
				if (vma->anon_vma)
					next = pos + PAGE_SIZE;
				if (!gb_sec_page_is_copied(vma, pos)) {
					file = get_file(vma->vm_file);
					offset = (vma->vm_pgoff << PAGE_SHIFT) + (pos - vma->vm_start);
				}
			}
		}
		mmap_read_unlock(mm);
		if (!vma || vma->vm_start > pos)
			return -ENOMEM;
		if (file) {
			mapped = vm_mmap(file, pos, next - pos, prot, MAP_SHARED | MAP_FIXED, offset);
			fput(file);
			if (IS_ERR_VALUE(mapped))
				return (int)(long)mapped;
		}
		pos = next;
	}
	return 0;
}

static long gb_sec_protect_current(const struct gb_sec_mm_work *req)
{
	struct pt_regs regs = {
		.di = (unsigned long)req->req_base,
		.si = (unsigned long)req->aligned_len,
		.dx = req->prot,
	};
	int err;

	if (req->is_copy) {
		err = gb_sec_make_private(req->req_base, req->req_base + req->aligned_len, req->prot);
		if (err)
			return err;
	} else if (req->is_shared) {
		err = gb_sec_make_shared(req->req_base, req->req_base + req->aligned_len, req->prot);
		if (err)
			return err;
	}
	return gb_mprotect_entry(&regs);
}

static void gb_sec_mm_worker(struct work_struct *w)
{
	struct gb_sec_mm_work *req = container_of(w, struct gb_sec_mm_work, work);

	kthread_use_mm(req->mm);
	if (req->is_unmap) {
		req->mapped = vm_munmap(req->unmap_addr, req->unmap_len);
	} else if (req->is_protect) {
		req->mapped = (unsigned long)gb_sec_protect_current(req);
	} else if (req->is_remap) {
		req->mapped = vm_mmap(NULL, (unsigned long)req->req_base,
				      (unsigned long)req->aligned_len,
				      req->prot, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, 0);
	} else {
		req->mapped = gb_sec_vm_mmap_current(req->file, req->req_base, req->zero_bits,
						     req->aligned_off, req->aligned_len,
						     req->prot, req->map_flags);
	}
	kthread_unuse_mm(req->mm);
}

static void gb_sec_run_mm_work(struct gb_sec_mm_work *req)
{
	INIT_WORK_ONSTACK(&req->work, gb_sec_mm_worker);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(7, 0, 0)
	queue_work(system_dfl_wq, &req->work);
#else
	queue_work(system_unbound_wq, &req->work);
#endif
	flush_work(&req->work);
	destroy_work_on_stack(&req->work);
}

static unsigned long gb_sec_vm_mmap_for(struct mm_struct *target_mm, struct file *f,
					u64 req_base, u64 zero_bits, u64 aligned_off,
					u64 aligned_len, unsigned long prot,
					unsigned long map_flags)
{
	struct gb_sec_mm_work req;

	if (!target_mm)
		return (unsigned long)-ESRCH;
	if (target_mm == current->mm)
		return gb_sec_vm_mmap_current(f, req_base, zero_bits, aligned_off,
					      aligned_len, prot, map_flags);

	memset(&req, 0, sizeof(req));
	req.mm = target_mm;
	req.file = f;
	req.req_base = req_base;
	req.zero_bits = zero_bits;
	req.aligned_off = aligned_off;
	req.aligned_len = aligned_len;
	req.prot = prot;
	req.map_flags = map_flags;
	req.mapped = (unsigned long)-ENOMEM;
	gb_sec_run_mm_work(&req);
	return req.mapped;
}

/* The caller detached v from its space and holds a live mm. Only
 * kernel-created shmem is installed through this helper, never a host file.
 */
static NTSTATUS gb_sec_swap_view(struct gb_sec_view *v, struct file *new_file,
				 u64 offset, unsigned long prot, unsigned long flags)
{
	struct gb_sec_swap swap = { .old = v, .new_file = new_file };
	struct file *guard;
	unsigned long addr;

	guard = anon_inode_getfile("[glassbone-section]", &gb_sec_swap_ops, &swap, O_RDWR);
	if (IS_ERR(guard))
		return STATUS_NO_MEMORY;
	addr = gb_sec_vm_mmap_for(v->mm, guard, v->base, 0, offset, v->size, prot, flags);
	guard->private_data = NULL;
	fput(guard);
	if (addr == v->base)
		return STATUS_SUCCESS;
	return addr == (unsigned long)-EEXIST ? GB_SEC_CONFLICTING_ADDRESSES : STATUS_NO_MEMORY;
}

/* A native mapping may already have displaced the failed operation's
 * original VMA. Never restore a stale record or unmap the new occupant.
 */
static void gb_sec_restore_view(struct gb_sec_view *v)
{
	bool live;

	mmap_read_lock(v->mm);
	live = gb_sec_matches_vma(v);
	mmap_read_unlock(v->mm);
	if (live)
		gb_sec_link_view(v);
	else
		gb_sec_drop_view(v);
}

/* gb_sec_lock held. The newest view of a section at an address */
static struct gb_sec_view *gb_sec_section_view_at(struct mm_struct *mm, u32 tgid, u64 addr)
{
	struct gb_sec_view *v, *found = NULL;

	gb_sec_for_each_at(v, gb_sec_find_space(mm, tgid), addr)
		if (v->sec && (!found || v->order > found->order))
			found = v;
	return found;
}

static struct gb_sec_view *gb_sec_take_placeholder(struct mm_struct *mm, u32 tgid,
						   u64 addr, u64 len)
{
	struct gb_sec_view *v, *found = NULL;

	mutex_lock(&gb_sec_lock);
	gb_sec_for_each_at(v, gb_sec_find_space(mm, tgid), addr) {
		if (v->placeholder && v->base == addr && v->size == len &&
		    (!found || v->order > found->order))
			found = v;
	}
	if (found)
		gb_sec_unlink_locked(found);
	mutex_unlock(&gb_sec_lock);
	return found;
}

static unsigned long gb_sec_vm_remap_private_for(struct mm_struct *target_mm,
						 unsigned long addr, unsigned long len,
						 unsigned long prot)
{
	struct gb_sec_mm_work req;

	if (!target_mm)
		return (unsigned long)-ESRCH;
	if (target_mm == current->mm)
		return vm_mmap(NULL, addr, len, prot,
			       MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, 0);

	memset(&req, 0, sizeof(req));
	req.mm = target_mm;
	req.req_base = addr;
	req.aligned_len = len;
	req.prot = prot;
	req.is_remap = true;
	req.mapped = (unsigned long)-ENOMEM;
	gb_sec_run_mm_work(&req);
	return req.mapped;
}

static int gb_sec_vm_munmap_for(struct mm_struct *target_mm, unsigned long addr,
				 unsigned long len)
{
	struct gb_sec_mm_work req;

	if (!target_mm)
		return -ESRCH;
	if (target_mm == current->mm)
		return vm_munmap(addr, len);
	memset(&req, 0, sizeof(req));
	req.mm = target_mm;
	req.is_unmap = true;
	req.unmap_addr = addr;
	req.unmap_len = len;
	gb_sec_run_mm_work(&req);
	return (int)req.mapped;
}

/* A connection can close from a different process, or while its owner
 * is exiting. The record holds mm_count, never an mm_users reference.
 * Leave a range alone when it was displaced, split around a hole or reused.
 */
void gb_section_unmap_shared_file(struct mm_struct *mm, struct file *file, u64 offset,
								  unsigned long base, unsigned long length)
{
	unsigned long pos = base, end = base + length;

	if (!mm || end <= base || !mmget_not_zero(mm))
		return;
	mmap_read_lock(mm);
	while (pos < end) {
		struct vm_area_struct *vma = find_vma(mm, pos);

		if (!vma || pos < vma->vm_start || !gb_sec_is_mapped(vma, file) ||
			!(vma->vm_flags & VM_SHARED) ||
			vma->vm_pgoff + ((pos - vma->vm_start) >> PAGE_SHIFT) !=
			((offset + pos - base) >> PAGE_SHIFT))
			break;
		pos = min(end, vma->vm_end);
	}
	mmap_read_unlock(mm);
	if (pos == end)
		gb_sec_vm_munmap_for(mm, base, length);
	mmput(mm);
}

/* Inspection only. An image is an immutable RVA snapshot, never an executable
 * mapping or a writable alias of the source. Unlike data views, a suggested
 * address must not displace an existing mapping, even in the fallback race.
 */
static NTSTATUS gb_sec_image_view(struct gb_section *sec, u64 base, u64 zero_bits,
				  u64 off, u64 len, u32 prot, struct gb_sec_view **out)
{
	struct gb_sec_view *v;
	struct vm_area_struct *vma;
	bool low = sec->image.machine == 0x14c || zero_bits; /* wow64.dll sets them for a 32-bit program */
	unsigned long size = sec->max_size, addr = base ?: sec->preferred_base;
	unsigned long limit = low ? (1ULL << 32) : (1ULL << 47);
	unsigned long flags = MAP_PRIVATE | MAP_FIXED_NOREPLACE;
	unsigned long mapped = -EEXIST;

	if (!current->mm)
		return STATUS_NOT_SUPPORTED;
	if (current->personality & READ_IMPLIES_EXEC)
		return GB_STATUS_SECTION_PROTECTION;
	if (off || (len && len != size))
		return GB_STATUS_INVALID_VIEW_SIZE;
	if (base && (!IS_ALIGNED(base, GB_SEC_ALLOC_GRANULARITY) || base > limit - size))
		return STATUS_INVALID_PARAMETER;
	v = kzalloc(sizeof(*v), GFP_KERNEL);
	if (!v)
		return STATUS_INSUFFICIENT_RESOURCES;

	if (addr && addr <= limit - size)
		mapped = vm_mmap(sec->file, addr, size, PROT_READ, flags, 0);
	if (!base && mapped == (unsigned long)-EEXIST) {
		unsigned long span = size + GB_SEC_ALLOC_GRANULARITY;
		unsigned long rsv = vm_mmap(NULL, 0, span, PROT_NONE,
					    MAP_PRIVATE | MAP_ANONYMOUS | (low ? MAP_32BIT : 0), 0);

		if (IS_ERR_VALUE(rsv)) {
			kfree(v);
			return STATUS_NO_MEMORY;
		}
		addr = ALIGN(rsv, (unsigned long)GB_SEC_ALLOC_GRANULARITY);
		if (vm_munmap(rsv, span) || addr > limit - size) {
			kfree(v);
			return STATUS_NO_MEMORY;
		}
		mapped = vm_mmap(sec->file, addr, size, PROT_READ, flags, 0);
	}
	if (IS_ERR_VALUE(mapped)) {
		kfree(v);
		return mapped == (unsigned long)-EEXIST ? GB_STATUS_CONFLICTING_ADDR :
			STATUS_NO_MEMORY;
	}
	/* Reject a changed/split mapping without tearing down another VMA.
	 * Disallow subsequent protection upgrades from this private view.
	 */
	mmap_write_lock(current->mm);
	vma = find_vma(current->mm, mapped);
	if (!vma || vma->vm_start != mapped || vma->vm_end != mapped + size ||
	    !gb_sec_is_mapped(vma, sec->file) || vma->vm_pgoff) {
		mmap_write_unlock(current->mm);
		kfree(v);
		return GB_STATUS_CONFLICTING_ADDR;
	}
	if (mapped != addr || (vma->vm_flags & (VM_WRITE | VM_EXEC))) {
		mmap_write_unlock(current->mm);
		vm_munmap(mapped, size);
		kfree(v);
		return GB_STATUS_SECTION_PROTECTION;
	}
	vm_flags_clear(vma, VM_MAYWRITE | VM_MAYEXEC);
	mmap_write_unlock(current->mm);
	v->tgid = (u32)task_tgid_vnr(current);
	v->win_prot = prot;
	v->base = mapped;
	v->size = size;
	v->sec = sec;
	*out = v;
	return mapped == sec->preferred_base ? STATUS_SUCCESS :
		(NTSTATUS)0x40000003L; /* STATUS_IMAGE_NOT_AT_BASE */
}

static void gb_sec_publish_image(struct gb_sec_view *v)
{
	gb_ob_reference(v->sec);
	gb_sec_publish_view(v, current->mm);
}

/* An arbitrary Linux task can have a Ps object. A process handle alone
 * does not confer access to an unrelated native host address space.
 */
static bool gb_sec_fork_child(struct task_struct *task)
{
	struct task_struct *parent;
	const struct cred *cred;
	bool valid;

	if (current->flags & PF_KTHREAD)
		return false;
	rcu_read_lock();
	parent = rcu_dereference(task->real_parent);
	cred = __task_cred(task);
	valid = parent && same_thread_group(parent, current) &&
		READ_ONCE(task->self_exec_id) == READ_ONCE(current->self_exec_id) &&
		uid_eq(cred->uid, current_uid()) && uid_eq(cred->euid, current_euid());
	rcu_read_unlock();
	return valid;
}

static NTSTATUS gb_sec_process_target(PEPROCESS proc, bool user_section,
				      struct mm_struct **out_mm,
				      struct task_struct **out_task, u32 *out_tgid)
{
	struct task_struct *task;
	struct mm_struct *mm;
	char image[GLASSBONE_MAX_WIN_PATH];
	bool local;

	if (!proc)
		return STATUS_INVALID_HANDLE;
	task = gb_ps_get_task(proc);
	if (!task)
		return STATUS_PROCESS_IS_TERMINATING;
	mm = get_task_mm(task);
	if (!mm) {
		put_task_struct(task);
		return STATUS_PROCESS_IS_TERMINATING;
	}
	local = current->mm == mm && proc == gb_ps_thread_process(gb_ps_current_thread());
	if ((!local && !gb_nt_registered_image(task, image, sizeof(image)) &&
	     !(user_section && gb_sec_fork_child(task))) || READ_ONCE(task->mm) != mm) {
		mmput(mm);
		put_task_struct(task);
		return STATUS_ACCESS_DENIED;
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

static unsigned long gb_sec_map_data(struct gb_section *sec, struct mm_struct *mm,
				     struct file *file, u64 base, u64 zero_bits, u64 offset,
				     u64 size, unsigned long prot, unsigned long flags)
{
	bool based = (sec->alloc_attrs & GB_SEC_BASED) != 0;
	u64 hint = sec->data_hint;
	unsigned long mapped;

	if (hint && (based || (!base && !zero_bits))) {
		if (offset >= GB_VM_USER_END - hint || size > GB_VM_USER_END - hint - offset)
			return -ENOMEM;
		hint += offset;
		if (based && ((base && base != hint) || zero_bits))
			return -EEXIST;
		mapped = gb_sec_vm_mmap_for(mm, file, hint, 0, offset, size, prot, flags);
		if (based || mapped != (unsigned long)-EEXIST)
			return mapped;
	}
	return gb_sec_vm_mmap_for(mm, file, base, zero_bits, offset, size, prot, flags);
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
	u64 req_base, req_off, req_len;
	u64 aligned_off, aligned_len;
	unsigned long prot = PROT_READ, map_flags = MAP_SHARED;
	unsigned long mapped;
	struct gb_sec_view *v;
	NTSTATUS st;

	if (!sec_obj || !base_addr || !view_sz)
		return STATUS_INVALID_PARAMETER;
	if (gb_ob_type_of(sec_obj) != gb_mm_section_object_type)
		return STATUS_OBJECT_TYPE_MISMATCH;
	if (!gb_sec_prot_valid(win_prot))
		return GB_STATUS_INVALID_PAGE_PROT;

	/* Only the kernel's System object has a valid process context with
	 * no user mm. A stale task must never select this path.
	 */
	if (proc && proc == gb_ps_system_process()) {
		if (*base_addr || zero_bits ||
		    (win_prot != GB_PAGE_READWRITE && win_prot != GB_PAGE_READONLY))
			return STATUS_NOT_SUPPORTED;
		return gb_sec_map_kernel(sec_obj, base_addr, view_sz, sec_off, true,
					 win_prot == GB_PAGE_READWRITE);
	}
	st = gb_sec_process_target(proc, false, &target_mm, &target_task, &target_tgid);
	if (!NT_SUCCESS(st))
		return st;
	sec = sec_obj;
	if (sec->image_source) {
		if (target_mm != current->mm || proc != gb_ps_current_process()) {
			gb_sec_release_process_target(target_mm, target_task);
			return STATUS_NOT_SUPPORTED;
		}
		st = gb_sec_image_view(sec, (uintptr_t)*base_addr, zero_bits,
				       sec_off ? sec_off->QuadPart : 0, *view_sz, win_prot, &v);
		if (NT_SUCCESS(st)) {
			*base_addr = (PVOID)(uintptr_t)v->base;
			*view_sz = v->size;
			v->tgid = target_tgid;
			gb_sec_publish_image(v);
		}
		gb_sec_release_process_target(target_mm, target_task);
		return st;
	}

	req_base = (u64)(uintptr_t)*base_addr;
	req_len = (u64)*view_sz;
	if (sec_off && sec_off->QuadPart < 0) {
		gb_sec_release_process_target(target_mm, target_task);
		return STATUS_INVALID_PARAMETER;
	}
	req_off = sec_off ? (u64)sec_off->QuadPart : 0;

	mutex_lock(&gb_sec_lock);
	sec_size = sec->max_size;
	if (sec->file)
		f = get_file(sec->file);
	mutex_unlock(&gb_sec_lock);

	if (!f) {
		mmput(target_mm);
		if (target_task)
			put_task_struct(target_task);
		return STATUS_INVALID_HANDLE;
	}

	win_prot = win_prot ?: GB_PAGE_READWRITE;
	st = gb_sec_data_range(sec, sec_size, req_off, req_len, win_prot, ~(ACCESS_MASK)0,
			       true, &aligned_off, &aligned_len);
	if (!NT_SUCCESS(st)) {
		fput(f);
		gb_sec_release_process_target(target_mm, target_task);
		return st;
	}
	gb_sec_prot_to_linux(win_prot, &prot, &map_flags);
	if ((prot & PROT_READ) && aligned_len <= (64ULL << 20))
		map_flags |= MAP_POPULATE;

	if (sec->is_file_backed && !sec->image_source)
		gb_sec_flush_inode_views(file_inode(f));

	if (!req_base && !zero_bits && !(sec->alloc_attrs & GB_SEC_BASED) &&
	    proc && *(const u64 *)gb_ps_field(proc, gb_ps_layout.eprocess_wow64_process) &&
	    aligned_len <= 0x20000000ULL)
		zero_bits = 0x7FFFFFFFUL;

	mapped = gb_sec_map_data(sec, target_mm, f, req_base, zero_bits, aligned_off,
				    aligned_len, prot, map_flags);
	if (unlikely(gb_trace_session) && (sec->data_hint ||
					   (target_mm != current->mm && !sec->is_file_backed)))
		pr_info_ratelimited("glassbone[session]: shared section pid=%d target=%u attrs=%x map=%u fixed=%u common=%u size=%llu offset=%llu prot=%x\n",
				    task_tgid_vnr(current), target_tgid, sec->alloc_attrs,
				    !IS_ERR_VALUE(mapped), !!req_base, sec->data_hint && mapped == sec->data_hint + aligned_off,
				    aligned_len, aligned_off, win_prot);
	fput(f);

	if (IS_ERR_VALUE(mapped)) {
		mmput(target_mm);
		if (target_task)
			put_task_struct(target_task);
		return mapped == (unsigned long)-EEXIST ? GB_SEC_CONFLICTING_ADDRESSES : STATUS_NO_MEMORY;
	}

	v = kzalloc(sizeof(*v), GFP_KERNEL);
	if (!v) {
		gb_sec_vm_munmap_for(target_mm, mapped, (unsigned long)aligned_len);
		mmput(target_mm);
		if (target_task)
			put_task_struct(target_task);
		return STATUS_NO_MEMORY;
	}
	gb_ob_reference(sec_obj);
	v->tgid = target_tgid;
	v->win_prot = win_prot ? win_prot : GB_PAGE_READWRITE;
	v->base = (u64)mapped;
	v->size = aligned_len;
	v->offset = aligned_off;
	v->sec = sec;

	gb_sec_publish_view(v, target_mm);
	gb_sec_release_process_target(target_mm, target_task);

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
	struct gb_sec_view *found;
	NTSTATUS st;

	if (proc && proc == gb_ps_system_process())
		return gb_sec_unmap_kernel(base_addr, true);
	if (!base_addr || addr >= TASK_SIZE_MAX)
		return GB_STATUS_NOT_MAPPED_VIEW;
	st = gb_sec_process_target(proc, false, &target_mm, &target_task, &tgid);
	if (!NT_SUCCESS(st))
		return st;

	mutex_lock(&gb_sec_lock);
	found = gb_sec_section_view_at(target_mm, tgid, addr);
	if (found)
		gb_sec_unlink_locked(found);
	mutex_unlock(&gb_sec_lock);

	st = GB_STATUS_NOT_MAPPED_VIEW;
	if (found) {
		if (gb_sec_vm_munmap_for(target_mm, found->base, found->size)) {
			gb_sec_link_view(found);
			st = STATUS_UNSUCCESSFUL;
		} else {
			gb_sec_drop_view(found);
			st = STATUS_SUCCESS;
		}
	}
	gb_sec_release_process_target(target_mm, target_task);
	return st;
}

/* Establish PTEs without changing their contents. fault_in_writeable() is
 * destructive on populated pages. In particular, a second commit must not
 * zero bytes in an existing GDI shared table. A short pin is a real failure.
 */
static NTSTATUS gb_sec_fault_view(struct mm_struct *mm, unsigned long addr,
				  unsigned long len, bool write)
{
	struct page *pages[32];

	while (len) {
		unsigned long nr = min_t(unsigned long, len >> PAGE_SHIFT, ARRAY_SIZE(pages));
		long got;

		mmap_read_lock(mm);
		got = pin_user_pages_remote(mm, addr, nr, write ? FOLL_WRITE : 0, pages,
					    NULL);
		mmap_read_unlock(mm);
		if (got > 0)
			unpin_user_pages(pages, got);
		if (got != (long)nr)
			return got == -ENOMEM ? STATUS_NO_MEMORY : STATUS_ACCESS_VIOLATION;
		len -= nr << PAGE_SHIFT;
		addr += nr << PAGE_SHIFT;
		cond_resched();
	}
	return STATUS_SUCCESS;
}

#define GB_PRIVATE_MAX_VIEWS 16384U
#define GB_PRIVATE_MAX_RUNS 65536U

#ifdef CONFIG_MMU_NOTIFIER
static bool gb_private_invalidated(struct mmu_interval_notifier *interval,
				   const struct mmu_notifier_range *range, unsigned long seq)
{
	struct gb_private_state *p = container_of(interval, struct gb_private_state, interval);

	/* A replacement must never inherit the old allocation's identity, even
	 * if it has the same permissions. No translations are cached here.
	 * Kernel-initiated commit/decommit on a kernel-owned private region
	 * brackets its own sub-range remap with p->updating.
	 */
	if (range->event == MMU_NOTIFY_RELEASE ||
	    (range->event == MMU_NOTIFY_UNMAP &&
	     !(atomic_read(&p->updating) &&
	       range->start >= READ_ONCE(p->update_start) &&
	       range->end <= READ_ONCE(p->update_end)))) {
		s64 charge;

		smp_store_mb(p->retired, true); /* gb_sec_charge sees it, or its charge is taken back here */
		charge = atomic64_xchg(&p->view->charge, 0);
		if (charge)
			atomic64_sub(charge, &p->view->space->commit);
	}
	return true;
}

static const struct mmu_interval_notifier_ops gb_private_ops = {
	.invalidate = gb_private_invalidated,
};
#endif

static void gb_private_append(struct gb_private_run *runs, u32 *count, u64 end, u32 state)
{
	if (*count && runs[*count - 1].state == state)
		runs[*count - 1].end = end;
	else
		runs[(*count)++] = (struct gb_private_run){ .end = end, .state = state };
}

/* A partial release retains independent watchers on the surviving ranges.
 * Clip runs to [lo,hi), keeping their absolute addresses and original rights.
 */
static void gb_private_copy(struct gb_private_run *runs, u32 *count,
			    const struct gb_private_state *p, u64 lo, u64 hi)
{
	u32 i;

	for (i = 0; i < p->count && lo < hi; i++) {
		const struct gb_private_run *r = &p->runs[i];

		if (r->end <= lo)
			continue;
		lo = min(hi, r->end);
		gb_private_append(runs, count, lo, r->state);
	}
}

static int gb_private_watch(struct gb_sec_view *v, struct mm_struct *mm, bool reported,
			    u32 state, const struct gb_private_state *source)
{
	struct gb_private_state *p;
	int err = -EOPNOTSUPP;

	p = kzalloc(sizeof(*p), GFP_KERNEL_ACCOUNT);
	if (!p)
		return -ENOMEM;
	p->view = v;
	p->reported = reported;
	p->runs = kvmalloc_array(source ? source->count : 1, sizeof(*p->runs), GFP_KERNEL_ACCOUNT);
	if (!p->runs) {
		kfree(p);
		return -ENOMEM;
	}
	if (source) {
		p->placeholder = source->placeholder;
		gb_private_copy(p->runs, &p->count, source, v->base, v->base + v->size);
	} else {
		gb_private_append(p->runs, &p->count, v->base + v->size, state);
	}
#ifdef CONFIG_MMU_NOTIFIER
	err = mmu_interval_notifier_insert(&p->interval, mm, v->base, v->size, &gb_private_ops);
#endif
	if (err) {
		kvfree(p->runs);
		kfree(p);
		return err;
	}
	v->priv = p;
	return 0;
}

static struct gb_sec_view *gb_private_fragment(struct mm_struct *mm, u32 tgid,
					       u64 base, u64 end, u32 protect, u32 state,
					       const struct gb_private_state *source)
{
	struct gb_sec_view *v;
	int err;

	v = kzalloc(sizeof(*v), GFP_KERNEL_ACCOUNT);
	if (!v)
		return ERR_PTR(-ENOMEM);
	v->base = base;
	v->size = end - base;
	v->win_prot = protect;
	v->tgid = tgid;
	v->mm = mm;
	err = gb_private_watch(v, mm, true, state, source);
	if (err) {
		kfree(v);
		return ERR_PTR(err);
	}
	mmgrab(mm);
	return v;
}

static bool gb_private_vma(struct vm_area_struct *vma, u64 addr)
{
	return vma && vma->vm_start <= addr && addr < vma->vm_end &&
		!vma->vm_file && vma_is_anonymous(vma) &&
		!(vma->vm_flags & (VM_IO | VM_PFNMAP | VM_MIXEDMAP | VM_SHARED));
}

/* Only the calling mm is eligible. A PROT_NONE VMA is required for
 * decommitted pages and for a one-shot guard, even when adjacent ordinary
 * PAGE_NOACCESS pages share that same Linux VMA.
 */
static bool gb_private_matches(struct mm_struct *mm, u64 pos, u64 end, u32 state, u32 protect)
{
	vm_flags_t want = 0;

	if (state == 1) {
		if (protect & (GB_PAGE_READONLY | GB_PAGE_READWRITE | GB_PAGE_WRITECOPY |
			       GB_PAGE_EXECUTE_READ | GB_PAGE_EXECUTE_READWRITE | GB_PAGE_EXECUTE_WRITECOPY))
			want |= VM_READ;
		if (protect & (GB_PAGE_READWRITE | GB_PAGE_WRITECOPY |
			       GB_PAGE_EXECUTE_READWRITE | GB_PAGE_EXECUTE_WRITECOPY))
			want |= VM_WRITE;
		if (protect & 0xf0)
			want |= VM_EXEC;
	}
	while (pos < end) {
		struct vm_area_struct *vma = find_vma(mm, pos);

		if (!gb_private_vma(vma, pos) ||
		    (vma->vm_flags & (VM_READ | VM_WRITE | VM_EXEC)) != want)
			return false;
		pos = vma->vm_end;
	}
	return true;
}

static void gb_private_set_runs(struct gb_sec_view *v, struct gb_private_run **runs, u32 count)
{
	v->space->runs += count - v->priv->count;
	swap(v->priv->runs, *runs);
	v->priv->count = count;
	gb_sec_charge(v);
}

static int gb_private_change(struct gb_sec_view *v, const struct gb_private_vm *req, u32 state)
{
	struct gb_private_state *p = v->priv;
	struct gb_private_run *next;
	u64 end = req->base + req->size;
	u32 count = 0;
	int err = 0;

	/* Replacing an interval introduces at most two new boundaries. */
	next = kvmalloc_array(p->count + 2, sizeof(*next), GFP_KERNEL_ACCOUNT);
	if (!next)
		return -ENOMEM;
	gb_private_copy(next, &count, p, v->base, req->base);
	gb_private_append(next, &count, end, state);
	gb_private_copy(next, &count, p, end, v->base + v->size);
	mmap_read_lock(v->mm);
	if (v->space->runs - p->count + count > GB_PRIVATE_MAX_RUNS)
		err = -ENOSPC;
	else if (READ_ONCE(p->retired) ||
		 !gb_private_matches(v->mm, req->base, end, state, req->protect))
		err = -ESTALE;
	else
		gb_private_set_runs(v, &next, count);
	mmap_read_unlock(v->mm);
	kvfree(next);
	return err;
}

static int gb_private_forget(struct gb_sec_view *v, u64 base, u64 end, struct list_head *dead)
{
	struct gb_sec_view *part, *tmp;
	u64 lo[] = { v->base, end }, hi[] = { base, v->base + v->size };
	LIST_HEAD(parts);
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(lo); i++) {
		if (lo[i] == hi[i])
			continue;
		part = gb_private_fragment(v->mm, v->tgid, lo[i], hi[i], v->win_prot, 0, v->priv);
		if (IS_ERR(part)) {
			list_splice_tail(&parts, dead);
			return PTR_ERR(part);
		}
		list_add_tail(&part->node, &parts);
	}
	/* If the original interval was replaced during installation, none
	 * of the new watches can certify continuity of the old allocation.
	 */
	mmap_read_lock(v->mm);
	if (READ_ONCE(v->priv->retired)) {
		list_splice_tail(&parts, dead);
		mmap_read_unlock(v->mm);
		return -ESTALE;
	}
	gb_sec_unlink_locked(v);
	list_add(&v->node, dead);
	list_for_each_entry_safe(part, tmp, &parts, node) {
		list_del(&part->node);
		gb_sec_link_locked(part);
	}
	mmap_read_unlock(v->mm);
	return 0;
}

/* gb_sec_lock held. Allocations that Linux has unmapped without a word to the kernel module */
static void gb_private_sweep(struct gb_sec_space *space, struct list_head *dead)
{
	struct rb_node *node, *next;

	for (node = rb_first_cached(&space->views); node; node = next) {
		struct gb_sec_view *v = rb_entry(node, struct gb_sec_view, rb);

		next = rb_next(node);
		if (v->priv && READ_ONCE(v->priv->retired)) {
			gb_sec_unlink_locked(v);
			list_add(&v->node, dead);
		}
	}
	space->sweep_at = max(GB_SEC_FIRST_SWEEP, 2 * space->count);
}

static int gb_private_update(struct mm_struct *mm, u32 tgid, struct gb_private_vm req)
{
	struct gb_sec_view *v, *next, *found = NULL;
	struct gb_sec_space *space;
	u32 state;
	u64 end;
	LIST_HEAD(dead);
	bool create, full;
	int err = 0;

	if (!req.size || !IS_ALIGNED(req.base | req.size, PAGE_SIZE) ||
	    req.base < SZ_64K || req.base >= GB_VM_USER_END || req.size > GB_VM_USER_END - req.base ||
	    req.op < GB_PRIVATE_RESERVE || req.op > GB_PRIVATE_MAY_FREE)
		return -EINVAL;
	if (req.op == GB_PRIVATE_MAY_FREE) {
		bool is_view;

		mutex_lock(&gb_sec_lock);
		is_view = gb_sec_section_view_at(mm, tgid, req.base) != NULL;
		mutex_unlock(&gb_sec_lock);
		return is_view ? -EBUSY : gb_memory_is_secured(mm, req.base, req.base + req.size, 0) ? -EPERM : 0;
	}
	if (req.op == GB_PRIVATE_DECOMMIT || req.op == GB_PRIVATE_RELEASE) {
		if (req.protect)
			return -EINVAL;
	} else if (req.protect & ~0x1ffU || !is_power_of_2(req.protect & 0xffU) ||
		   req.protect == (GB_PAGE_NOACCESS | GB_PRIVATE_GUARD)) {
		return -EINVAL;
	}

	end = req.base + req.size;
	create = req.op == GB_PRIVATE_ALLOCATE || req.op == GB_PRIVATE_RESERVE ||
		 req.op == GB_PRIVATE_PLACEHOLDER;
	state = req.protect & GB_PRIVATE_GUARD ? req.protect : 1;
	if (req.op == GB_PRIVATE_RESERVE || req.op == GB_PRIVATE_PLACEHOLDER ||
	    req.op == GB_PRIVATE_DECOMMIT)
		state = 0;

	mutex_lock(&gb_sec_lock);
	space = gb_sec_find_space(mm, tgid);
	if (space && (space->count >= min(space->sweep_at, GB_PRIVATE_MAX_VIEWS) ||
		      space->runs >= GB_PRIVATE_MAX_RUNS))
		gb_private_sweep(space, &dead);
	full = space && (space->count >= GB_PRIVATE_MAX_VIEWS || space->runs >= GB_PRIVATE_MAX_RUNS);
	for (v = gb_sec_first_in(space, req.base, end - 1); v; v = next) {
		next = gb_sec_tree_iter_next(v, req.base, end - 1);
		if (!v->priv)
			continue;
		if (READ_ONCE(v->priv->retired)) {
			gb_sec_unlink_locked(v);
			list_add(&v->node, &dead);
			continue;
		}
		/* The target may protect an allocation placed by a driver. Its
		 * owner and release path must remain kernel controlled.
		 */
		if ((!v->priv->reported && req.op != GB_PRIVATE_PROTECT) ||
		    create || req.base < v->base || end > v->base + v->size) {
			err = -EEXIST;
			goto out;
		}
		found = v;
	}
	if (create) {
		if (full) {
			err = -ENOSPC;
			goto out;
		}
		v = gb_private_fragment(mm, tgid, req.base, end, req.protect, state, NULL);
		if (IS_ERR(v)) {
			err = PTR_ERR(v);
			goto out;
		}
		v->priv->placeholder = req.op == GB_PRIVATE_PLACEHOLDER;
		mmap_read_lock(mm);
		if (READ_ONCE(v->priv->retired) ||
		    !gb_private_matches(mm, req.base, end, state, req.protect)) {
			list_add(&v->node, &dead);
			err = -ESTALE;
		} else {
			gb_sec_link_locked(v);
		}
		mmap_read_unlock(mm);
	} else if (!found) {
		err = -ENOENT;
	} else if (req.op == GB_PRIVATE_RELEASE) {
		if (full && req.base != found->base && end != found->base + found->size)
			err = -ENOSPC;
		else
			err = gb_private_forget(found, req.base, end, &dead);
	} else if (found->priv->placeholder) {
		err = -EINVAL;
	} else {
		err = gb_private_change(found, &req, state);
	}
out:
	mutex_unlock(&gb_sec_lock);
	gb_sec_drop_views(&dead);
	return err;
}

long gb_section_private_update(unsigned long arg)
{
	struct gb_private_vm req;

	if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
		return -EFAULT;
	if (!current->mm || !gb_ps_current_process())
		return -ESRCH;
	return gb_private_update(current->mm, task_tgid_vnr(current), req);
}

/* Serializes kernel-owned private VM commit/decommit/release operations.
 * Lock order: gb_sec_private_vm_lock -> gb_sec_lock -> mmap_read_lock,
 * and gb_sec_private_vm_lock -> vm_mmap/vm_munmap (never holding gb_sec_lock).
 */
static DEFINE_MUTEX(gb_sec_private_vm_lock);

static int gb_private_set_run_locked(struct gb_sec_view *v, u64 start, u64 end, u32 state)
{
	struct gb_private_state *p = v->priv;
	struct gb_private_run *next;
	u32 count = 0;

	if (!p)
		return 0;
	next = kvmalloc_array(p->count + 2, sizeof(*next), GFP_KERNEL_ACCOUNT);
	if (!next)
		return -ENOMEM;
	gb_private_copy(next, &count, p, v->base, start);
	gb_private_append(next, &count, end, state);
	gb_private_copy(next, &count, p, end, v->base + v->size);
	gb_private_set_runs(v, &next, count);
	kvfree(next);
	return 0;
}

static bool gb_private_range_is_anon(struct mm_struct *mm, u64 pos, u64 end, bool require_none)
{
	while (pos < end) {
		struct vm_area_struct *vma = find_vma(mm, pos);

		if (!gb_private_vma(vma, pos))
			return false;
		if (require_none && (vma->vm_flags & (VM_READ | VM_WRITE | VM_EXEC)))
			return false;
		pos = vma->vm_end;
	}
	return true;
}

static unsigned long gb_sec_remap_bracketed(struct mm_struct *mm, struct gb_private_state *p,
					    unsigned long addr, unsigned long len,
					    unsigned long prot)
{
	unsigned long mapped;

	if (p) {
		WRITE_ONCE(p->update_start, addr);
		WRITE_ONCE(p->update_end, addr + len);
		smp_mb__before_atomic();
		atomic_inc(&p->updating);
	}
	mapped = gb_sec_vm_remap_private_for(mm, addr, len, prot);
	if (p)
		atomic_dec(&p->updating);
	return mapped;
}

static NTSTATUS gb_sec_commit_private(struct mm_struct *mm, struct gb_sec_view *v,
				      unsigned long addr, unsigned long len,
				      unsigned long prot)
{
	struct gb_private_state *p = v->priv;
	struct gb_private_run *snap = NULL;
	u32 snap_count = 0, i;
	u64 pos = addr, end = addr + len, committed_end = addr;
	NTSTATUS st = STATUS_SUCCESS;

	if (p) {
		mutex_lock(&gb_sec_lock);
		if (READ_ONCE(p->retired)) {
			mutex_unlock(&gb_sec_lock);
			return GB_SEC_MEMORY_NOT_ALLOCATED;
		}
		snap_count = p->count;
		snap = kvmalloc_array(snap_count, sizeof(*snap), GFP_KERNEL);
		if (snap)
			memcpy(snap, p->runs, snap_count * sizeof(*snap));
		mutex_unlock(&gb_sec_lock);
		if (!snap)
			return STATUS_NO_MEMORY;
	}

	if (!snap) {
		if (prot != PROT_NONE)
			st = gb_sec_fault_view(mm, addr, len, prot & PROT_WRITE);
		return st;
	}

	for (i = 0; i < snap_count && pos < end; i++) {
		u64 seg_lo, seg_hi;

		if (snap[i].end <= pos)
			continue;
		seg_lo = pos;
		seg_hi = min_t(u64, end, snap[i].end);

		if (snap[i].state == 0) {
			bool valid;

			mmap_read_lock(mm);
			valid = !READ_ONCE(p->retired) &&
				gb_private_range_is_anon(mm, seg_lo, seg_hi, true);
			mmap_read_unlock(mm);
			if (!valid) {
				st = GB_SEC_MEMORY_NOT_ALLOCATED;
				break;
			}
			if (prot != PROT_NONE) {
				unsigned long mapped = gb_sec_remap_bracketed(
					mm, p, (unsigned long)seg_lo,
					(unsigned long)(seg_hi - seg_lo), prot);

				if (mapped != (unsigned long)seg_lo) {
					st = STATUS_NO_MEMORY;
					break;
				}
				st = gb_sec_fault_view(mm, (unsigned long)seg_lo,
						       (unsigned long)(seg_hi - seg_lo),
						       prot & PROT_WRITE);
				if (!NT_SUCCESS(st))
					break;
			}
		} else if (prot != PROT_NONE) {
			st = gb_sec_fault_view(mm, (unsigned long)seg_lo,
					       (unsigned long)(seg_hi - seg_lo),
					       prot & PROT_WRITE);
			if (!NT_SUCCESS(st))
				break;
		}
		committed_end = seg_hi;
		pos = seg_hi;
	}

	kvfree(snap);
	if (committed_end > addr) {
		mutex_lock(&gb_sec_lock);
		if (!READ_ONCE(p->retired)) {
			if (gb_private_set_run_locked(v, addr, committed_end, 1) &&
			    NT_SUCCESS(st))
				st = STATUS_NO_MEMORY;
		} else if (NT_SUCCESS(st)) {
			st = GB_SEC_MEMORY_NOT_ALLOCATED;
		}
		mutex_unlock(&gb_sec_lock);
	}
	return st;
}

static NTSTATUS gb_sec_decommit_private(struct mm_struct *mm, struct gb_sec_view *v,
					unsigned long addr, unsigned long len)
{
	struct gb_private_state *p = v->priv;
	unsigned long mapped;
	bool valid;
	NTSTATUS st = STATUS_SUCCESS;

	mmap_read_lock(mm);
	valid = (!p || !READ_ONCE(p->retired)) &&
		gb_private_range_is_anon(mm, addr, addr + len, false);
	mmap_read_unlock(mm);
	if (!valid)
		return GB_SEC_MEMORY_NOT_ALLOCATED;

	mapped = gb_sec_remap_bracketed(mm, p, addr, len, PROT_NONE);
	if (mapped != addr)
		return STATUS_NO_MEMORY;

	if (p) {
		mutex_lock(&gb_sec_lock);
		if (!READ_ONCE(p->retired)) {
			if (gb_private_set_run_locked(v, addr, addr + len, 0))
				st = STATUS_NO_MEMORY;
		} else {
			st = GB_SEC_MEMORY_NOT_ALLOCATED;
		}
		mutex_unlock(&gb_sec_lock);
	}
	return st;
}

/* Only touch known data views in this exact address space. Private
 * allocations are not sections and cannot be released by unmapping an
 * unrelated view at the same numeric address in another process.
 */
static NTSTATUS gb_sec_existing_vm(struct mm_struct *mm, u32 tgid,
				   unsigned long addr, unsigned long *io_len,
				   u32 op_type, unsigned long prot)
{
	struct gb_sec_view *v, *found = NULL;
	unsigned long len = io_len ? *io_len : 0;
	bool is_release = op_type == 0x8000U;
	bool is_decommit = op_type == 0x4000U;
	bool is_section = false;
	NTSTATUS st = GB_SEC_MEMORY_NOT_ALLOCATED;

	mutex_lock(&gb_sec_private_vm_lock);
	mutex_lock(&gb_sec_lock);
	gb_sec_for_each_at(v, gb_sec_find_space(mm, tgid), addr) {
		if (v->placeholder || (v->priv && (v->priv->reported || READ_ONCE(v->priv->retired))) ||
		    (found && v->order < found->order))
			continue;
		if (v->sec ? is_release || is_decommit : (is_release || (is_decommit && !len)) && addr != v->base)
			continue;
		if (len > v->size || addr - v->base > v->size - len)
			continue;
		found = v;
	}
	if (found && found->sec) {
		is_section = !found->sec->image_source;
		found = NULL;
	}
	if (found || is_section)
		st = STATUS_SUCCESS;
	else if ((is_release || is_decommit) && gb_sec_section_view_at(mm, tgid, addr))
		st = GB_SEC_UNABLE_TO_DELETE_SECTION;
	if (found && (is_release || is_decommit) &&
	    gb_memory_is_secured(mm, addr, addr + (is_release || !len ? found->size : len), 0)) {
		mutex_unlock(&gb_sec_lock);
		mutex_unlock(&gb_sec_private_vm_lock);
		return GB_STATUS_INVALID_PAGE_PROT;
	}
	if (found && is_release)
		gb_sec_unlink_locked(found);
	else if (found && is_decommit && !len)
		len = found->size;
	mutex_unlock(&gb_sec_lock);

	if (is_release) {
		if (found) {
			if (gb_sec_vm_munmap_for(mm, addr, found->size)) {
				gb_sec_link_view(found);
				st = STATUS_UNSUCCESSFUL;
			} else {
				gb_sec_drop_view(found);
				st = STATUS_SUCCESS;
			}
		}
	} else if (is_decommit) {
		if (found) {
			st = gb_sec_decommit_private(mm, found, addr, len);
			if (NT_SUCCESS(st) && io_len)
				*io_len = len;
		}
	} else if (found) {
		st = gb_sec_commit_private(mm, found, addr, len, prot);
	} else if (is_section && NT_SUCCESS(st) && prot != PROT_NONE) {
		st = gb_sec_fault_view(mm, addr, len, prot & PROT_WRITE);
	}
	mutex_unlock(&gb_sec_private_vm_lock);
	return st;
}

NTSTATUS gb_section_private_vm(PEPROCESS proc, PVOID *base_addr, ULONG_PTR zero_bits,
				PSIZE_T region_sz, ULONG type, ULONG protect, bool release)
{
	struct mm_struct *mm;
	struct task_struct *task;
	struct gb_sec_view *view;
	unsigned long addr, start, len, prot = PROT_NONE, map_prot, mapped;
	bool commit = false;
	u32 tgid;
	NTSTATUS st;

	if (!base_addr || !region_sz)
		return STATUS_INVALID_PARAMETER;
	addr = (unsigned long)*base_addr;
	if (addr >= TASK_SIZE_MAX || *region_sz > TASK_SIZE_MAX - addr)
		return STATUS_INVALID_PARAMETER;
	if (release) {
		if (type == 0x8000U) { /* MEM_RELEASE */
			if (!addr || *region_sz)
				return STATUS_INVALID_PARAMETER;
		} else if (type == 0x4000U) { /* MEM_DECOMMIT */
			if (!addr)
				return STATUS_INVALID_PARAMETER;
		} else {
			return STATUS_NOT_SUPPORTED;
		}
	} else {
		if (!*region_sz)
			return STATUS_INVALID_PARAMETER;
		if (!(type & (MEM_COMMIT | MEM_RESERVE)) ||
		    (type & ~(MEM_COMMIT | MEM_RESERVE | 0x100000U)))
			return STATUS_NOT_SUPPORTED;
		commit = (type & MEM_COMMIT) != 0;
		/* Accept standard WDK caching modifiers (PAGE_NOCACHE 0x200,
		 * PAGE_WRITECOMBINE 0x400 — mutually exclusive, never combined
		 * with PAGE_NOACCESS) used by dxgmms2.sys for CPU-visible
		 * aperture/primary surfaces. Copy-on-write rights are invalid
		 * for private memory; PAGE_GUARD is not supported here.
		 */
		{
			ULONG cache = protect & (0x200U | 0x400U);
			ULONG base_prot = protect & ~(0x200U | 0x400U);

			if (cache == (0x200U | 0x400U))
				return GB_STATUS_INVALID_PAGE_PROT;
			if (base_prot == NT_PAGE_NOACCESS && !cache)
				prot = PROT_NONE;
			else if (base_prot == NT_PAGE_READONLY)
				prot = PROT_READ;
			else if (base_prot == NT_PAGE_READWRITE)
				prot = PROT_READ | PROT_WRITE;
			else if (base_prot == NT_PAGE_EXECUTE || base_prot == NT_PAGE_EXECUTE_READ)
				prot = PROT_READ | PROT_EXEC;
			else if (base_prot == NT_PAGE_EXECUTE_READWRITE)
				prot = PROT_READ | PROT_WRITE | PROT_EXEC;
			else
				return GB_STATUS_INVALID_PAGE_PROT;
		}
	}
	st = gb_sec_process_target(proc, false, &mm, &task, &tgid);
	if (!NT_SUCCESS(st))
		return st;
	if (release) {
		if (type == 0x4000U) {
			start = addr & PAGE_MASK;
			len = *region_sz ? (PAGE_ALIGN(addr + *region_sz) - start) : 0;
			st = gb_sec_existing_vm(mm, tgid, start, &len, type, PROT_NONE);
			if (NT_SUCCESS(st)) {
				*base_addr = (PVOID)start;
				*region_sz = len;
			}
		} else {
			st = gb_sec_existing_vm(mm, tgid, addr, NULL, type, PROT_NONE);
			if (NT_SUCCESS(st))
				*base_addr = NULL;
		}
		goto out;
	}
	start = addr & ((type & MEM_RESERVE) ? ~(GB_SEC_ALLOC_GRANULARITY - 1) : PAGE_MASK);
	len = PAGE_ALIGN(addr + *region_sz) - start;
	if (len > (commit ? SZ_64M : SZ_256M)) {
		st = STATUS_INSUFFICIENT_RESOURCES;
		goto out;
	}
	if (addr && !(type & MEM_RESERVE)) {
		st = gb_sec_existing_vm(mm, tgid, start, &len, MEM_COMMIT, prot);
		if (NT_SUCCESS(st)) {
			*base_addr = (PVOID)start;
			*region_sz = len;
		}
		goto out;
	}
	if ((addr && !start) || zero_bits > 32) {
		st = STATUS_INVALID_PARAMETER;
		goto out;
	}
	/* Like views, private memory a kernel caller allocates in a WoW64
	 * process stays below the 32-bit limit: wow64 keeps 32-bit copies.
	 */
	if (!addr && !zero_bits && proc &&
	    *(const u64 *)gb_ps_field(proc, gb_ps_layout.eprocess_wow64_process))
		zero_bits = 1;
	view = kzalloc(sizeof(*view), GFP_KERNEL);
	if (!view) {
		st = STATUS_NO_MEMORY;
		goto out;
	}
	map_prot = commit ? prot : PROT_NONE;
	mapped = gb_sec_vm_mmap_for(mm, NULL, start, zero_bits, 0, len, map_prot,
				    MAP_PRIVATE | MAP_ANONYMOUS);
	if (IS_ERR_VALUE(mapped)) {
		st = mapped == (unsigned long)-EEXIST ? GB_SEC_CONFLICTING_ADDRESSES : STATUS_NO_MEMORY;
		kfree(view);
		goto out;
	}
	if (commit && map_prot != PROT_NONE) {
		st = gb_sec_fault_view(mm, mapped, len, map_prot & PROT_WRITE);
		if (!NT_SUCCESS(st)) {
			gb_sec_vm_munmap_for(mm, mapped, len);
			kfree(view);
			goto out;
		}
	}
	view->tgid = tgid;
	view->base = mapped;
	view->size = len;
	view->win_prot = protect;
	if (IS_ENABLED(CONFIG_MMU_NOTIFIER) &&
	    gb_private_watch(view, mm, false, commit ? 1 : 0, NULL)) {
		gb_sec_vm_munmap_for(mm, mapped, len);
		kfree(view);
		st = STATUS_INSUFFICIENT_RESOURCES;
		goto out;
	}
	gb_sec_publish_view(view, mm);
	*base_addr = (PVOID)mapped;
	*region_sz = len;
out:
	if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: Zw%sVirtualMemory(target=%u type=%#x len=%zu) -> 0x%08x\n",
			release ? "Free" : "Allocate", tgid, type, (size_t)*region_sz, (u32)st);
	gb_sec_release_process_target(mm, task);
	return st;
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
	WCHAR *name_buf = NULL;
	UNICODE_STRING name_us;
	HANDLE root_h = NULL;
	ULONG oa_attrs = 0;
	bool has_name = false;
	u64 req_sz = 0, final_sz;
	struct file *file = NULL;
	PVOID obj = NULL;
	struct gb_section *sec;
	HANDLE h = NULL;
	NTSTATUS st, put_st;

	if (!out_ptr)
		return STATUS_INVALID_PARAMETER;
	if (!gb_sec_prot_valid(page_prot))
		return GB_STATUS_INVALID_PAGE_PROT;

	if (max_sz_ptr) {
		s64 raw_sz = 0;

		if (copy_from_user(&raw_sz, (const void __user *)(uintptr_t)max_sz_ptr,
				   sizeof(raw_sz)))
			return STATUS_ACCESS_VIOLATION;
		if (raw_sz < 0)
			return STATUS_INVALID_PARAMETER;
		req_sz = (u64)raw_sz;
	}

	if (alloc_attrs & GB_SEC_IMAGE && (page_prot & 0xFFU) <= GB_PAGE_NOACCESS)
		return GB_STATUS_INVALID_PAGE_PROT;
	if (alloc_attrs & GB_SEC_IMAGE)
		return gb_sec_create_user_image(out_ptr, desired, oa_ptr, req_sz,
						page_prot, alloc_attrs, file_h);

	st = gb_sec_capture_user_oa(oa_ptr, &name_buf, &name_us, &root_h, &oa_attrs, &has_name);
	if (!NT_SUCCESS(st))
		return st;

	if (file_h != NULL) {
		bool is_dir = false;

		file = gb_file_ref_handle_for_section(file_h, &is_dir);
		if (!file) {
			st = STATUS_NOT_IMPLEMENTED;
			goto out_free_name;
		}
		if (is_dir) {
			fput(file);
			st = GB_STATUS_INVALID_FILE_SEC;
			goto out_free_name;
		}
		st = gb_sec_file_size(file, req_sz, page_prot, &final_sz);
		if (!NT_SUCCESS(st)) {
			fput(file);
			goto out_free_name;
		}
	} else {
		final_sz = req_sz ? PAGE_ALIGN(req_sz) : PAGE_SIZE;
		if (final_sz == 0 || final_sz > GB_SEC_MAX_SHMEM_SIZE) {
			st = STATUS_NO_MEMORY;
			goto out_free_name;
		}

		file = gb_sec_shmem_setup("gb_sec", (loff_t)final_sz);
		if (IS_ERR(file)) {
			st = STATUS_NO_MEMORY;
			goto out_free_name;
		}
	}

	st = gb_ob_create_object(gb_mm_section_object_type, has_name ? &name_us : NULL,
				 oa_attrs, root_h, sizeof(*sec), &obj);
	kfree(name_buf);
	name_buf = NULL;
	if (!NT_SUCCESS(st)) {
		fput(file);
		return st;
	}
	sec = obj;
	sec->file = file;
	sec->max_size = final_sz;
	sec->page_prot = page_prot ? page_prot : GB_PAGE_READWRITE;
	sec->alloc_attrs = alloc_attrs ? alloc_attrs :
			   (file_h ? GB_SEC_FILE : GB_SEC_COMMIT);
	sec->readonly = (page_prot & 0xFFU) == GB_PAGE_READONLY;
	sec->is_file_backed = (file_h != NULL);
	mutex_lock(&gb_sec_lock);
	gb_sec_pay(sec);
	mutex_unlock(&gb_sec_lock);
	if ((alloc_attrs & GB_SEC_BASED) || (has_name && !file_h))
		sec->data_hint = gb_sec_data_hint();
	if (file_h != NULL) {
		PVOID fobj = NULL;

		if (NT_SUCCESS(gb_ob_reference_by_handle(file_h, gb_io_file_object_type,
							 &fobj, NULL))) {
			gb_file_query_object_name(fobj, sec->file_nt_path,
						  sizeof(sec->file_nt_path));
			gb_ob_dereference(fobj);
		}
	}

	st = gb_se_set_creator_sd(obj, oa_ptr);
	if (!NT_SUCCESS(st)) {
		gb_ob_dereference(obj);
		return st;
	}
	st = gb_ob_insert(obj, desired ? desired : GB_SEC_ALL_ACCESS, 0, NULL, &h);
	if (!NT_SUCCESS(st))
		return st;
	put_st = gb_sec_write_handle_user(out_ptr, h);
	if (!NT_SUCCESS(put_st)) {
		gb_ob_close_handle(h);
		return put_st;
	}
	return st;

out_free_name:
	kfree(name_buf);
	return st;
}

NTSTATUS gb_svc_NtCreateSectionEx(const u64 *a)
{
	if ((a[5] & GB_SEC_IMAGE) && a[8])
		return STATUS_NOT_SUPPORTED;
	return gb_svc_NtCreateSection(a);
}

/* NtOpenSection(PHANDLE SectionHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES OA) */
NTSTATUS gb_svc_NtOpenSection(const u64 *a)
{
	ACCESS_MASK desired = (ACCESS_MASK)a[1];

	if (!a[0])
		return STATUS_INVALID_PARAMETER;
	return gb_ob_svc_open(a[0], desired ? desired : GB_SEC_ALL_ACCESS,
			      a[2], gb_mm_section_object_type, 0);
}

static NTSTATUS gb_sec_resolve_process_target(HANDLE h, ACCESS_MASK access,
					      struct mm_struct **mm,
					      struct task_struct **task, u32 *tgid)
{
	PVOID obj;
	ACCESS_MASK grant = 0;
	NTSTATUS st;

	if (h == (HANDLE)(LONG_PTR)-1 || h == (HANDLE)(uintptr_t)0xFFFFFFFFULL)
		return gb_sec_process_target(gb_ps_current_process(), true, mm, task, tgid);
	if (!h || gb_ob_is_out_of_reach(h))
		return STATUS_INVALID_HANDLE;
	st = gb_ob_reference_by_handle(h, gb_ps_process_type, &obj, &grant);
	if (!NT_SUCCESS(st))
		return st;
	st = (grant & access) == access ?
		gb_sec_process_target(obj, true, mm, task, tgid) : STATUS_ACCESS_DENIED;
	gb_ps_dereference(obj);
	return st;
}

/* NtFlushVirtualMemory(HANDLE Process, PVOID *Base, PSIZE_T Size, PIO_STATUS_BLOCK): FlushViewOfFile. Size 0: to the end */
NTSTATUS gb_svc_NtFlushVirtualMemory(const u64 *a)
{
	struct task_struct *task = NULL;
	struct mm_struct *mm = NULL;
	struct gb_sec_view *v;
	struct file *file = NULL;
	u64 base, size, at = 0;
	NTSTATUS st;
	u32 tgid;

	st = gb_sec_resolve_process_target((HANDLE)(uintptr_t)a[0], 0x0008U /* PROCESS_VM_OPERATION */, &mm, &task, &tgid);
	if (st)
		return st;
	st = STATUS_ACCESS_VIOLATION;
	if (get_user(base, (u64 __user *)a[1]) || get_user(size, (u64 __user *)a[2]))
		goto out;
	base = PAGE_ALIGN_DOWN(base);
	mutex_lock(&gb_sec_lock);
	v = gb_sec_section_view_at(mm, tgid, base);
	if (!v) {
		st = GB_STATUS_NOT_MAPPED_VIEW;
	} else if (!v->sec->is_file_backed) {
		st = GB_STATUS_NOT_MAPPED_DATA;
	} else {
		const u64 left = v->base + v->size - base;

		size = size && size < left ? PAGE_ALIGN(size) : left;
		at = v->offset + (base - v->base);
		file = get_file(v->sec->file);
		st = STATUS_SUCCESS;
	}
	mutex_unlock(&gb_sec_lock);
	if (st)
		goto out;
	if (vfs_fsync_range(file, at, at + size - 1, 1))
		st = STATUS_UNSUCCESSFUL;
	fput(file);
	if (put_user(base, (u64 __user *)a[1]) || put_user(size, (u64 __user *)a[2]) || !gb_file_write_iosb_user(a[3], st, 0))
		st = STATUS_ACCESS_VIOLATION;
out:
	if (task)
		put_task_struct(task);
	mmput(mm);
	return st;
}

static NTSTATUS gb_sec_write_map_outputs(u64 base_ptr, u64 size_ptr, u64 off_ptr,
					 u64 base, u64 size, u64 offset)
{
	if (put_user(base, (u64 __user *)(uintptr_t)base_ptr) ||
	    put_user(size, (u64 __user *)(uintptr_t)size_ptr) ||
	    (off_ptr && put_user(offset, (u64 __user *)(uintptr_t)off_ptr)))
		return STATUS_ACCESS_VIOLATION;
	return STATUS_SUCCESS;
}

static NTSTATUS gb_sec_map_view_common(HANDLE sec_h, HANDLE proc_h, u64 base_ptr,
				       u64 zero_bits, u64 off_ptr, u64 view_sz_ptr,
				       u32 win_prot, bool extra_options)
{
	PVOID sec_obj = NULL;
	ACCESS_MASK granted;
	struct gb_section *sec;
	struct file *f = NULL;
	struct mm_struct *target_mm = NULL;
	struct task_struct *target_task = NULL;
	u32 target_tgid = 0;
	u64 sec_size = 0;
	u64 req_base = 0, req_off = 0, req_len = 0;
	u64 aligned_off, aligned_len;
	unsigned long prot = PROT_READ, map_flags = MAP_SHARED;
	unsigned long mapped;
	struct gb_sec_view *v;
	NTSTATUS st;

	if (!base_ptr || !view_sz_ptr)
		return STATUS_INVALID_PARAMETER;
	if (gb_ob_is_out_of_reach(sec_h))
		return STATUS_INVALID_HANDLE;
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

	st = gb_sec_resolve_process_target(proc_h, GB_SEC_PROCESS_VM_OPERATION,
					    &target_mm, &target_task, &target_tgid);
	if (!NT_SUCCESS(st))
		return st;

	st = gb_ob_reference_by_handle(sec_h, gb_mm_section_object_type, &sec_obj, &granted);
	if (!NT_SUCCESS(st)) {
		gb_sec_release_process_target(target_mm, target_task);
		return st;
	}
	sec = sec_obj;
	if (sec->image_source) {
		st = gb_sec_check_image_rights(win_prot, granted, &gb_sec_section_rights);
		if (!NT_SUCCESS(st))
			;
		else if (target_mm != current->mm || target_tgid != (u32)task_tgid_vnr(current) || extra_options)
			st = STATUS_NOT_SUPPORTED;
		else
			st = gb_sec_image_view(sec, req_base, zero_bits, req_off, req_len,
					       win_prot, &v);
		if (NT_SUCCESS(st)) {
			if (put_user(v->base, (u64 __user *)(uintptr_t)base_ptr) ||
			    put_user(v->size, (u64 __user *)(uintptr_t)view_sz_ptr)) {
				vm_munmap(v->base, v->size);
				kfree(v);
				st = STATUS_ACCESS_VIOLATION;
			} else {
				gb_sec_publish_image(v);
			}
		}
		gb_ob_dereference(sec_obj);
		gb_sec_release_process_target(target_mm, target_task);
		return st;
	}

	mutex_lock(&gb_sec_lock);
	sec_size = sec->max_size;
	if (sec->file)
		f = get_file(sec->file);
	mutex_unlock(&gb_sec_lock);

	if (!f) {
		gb_ob_dereference(sec_obj);
		gb_sec_release_process_target(target_mm, target_task);
		return STATUS_INVALID_HANDLE;
	}

	win_prot = win_prot ?: GB_PAGE_READWRITE;
	st = gb_sec_data_range(sec, sec_size, req_off, req_len, win_prot, granted,
			       false, &aligned_off, &aligned_len);
	if (NT_SUCCESS(st) && !IS_ALIGNED(req_base, GB_SEC_ALLOC_GRANULARITY))
		st = GB_STATUS_MAPPED_ALIGNMENT;
	if (!NT_SUCCESS(st)) {
		fput(f);
		gb_ob_dereference(sec_obj);
		gb_sec_release_process_target(target_mm, target_task);
		return st;
	}
	gb_sec_prot_to_linux(win_prot, &prot, &map_flags);
	v = req_base ? gb_sec_take_placeholder(target_mm, target_tgid,
					       req_base, aligned_len) : NULL;
	if (v) {
		/* The fixed result is known before replacing the reservation.
		 * Complete fallible output copies first so a bad pointer leaves
		 * the placeholder usable. The existing record retains its mm.
		 */
		if ((req_len && req_len != aligned_len) || req_off != aligned_off ||
		    ((sec->alloc_attrs & GB_SEC_BASED) && req_base != sec->data_hint + aligned_off))
			st = GB_SEC_CONFLICTING_ADDRESSES;
		else if (sec->is_file_backed || (prot & PROT_EXEC))
			st = STATUS_NOT_SUPPORTED;
		else
			st = gb_sec_write_map_outputs(base_ptr, view_sz_ptr, off_ptr,
						      v->base, v->size, aligned_off);
		if (NT_SUCCESS(st))
			st = gb_sec_swap_view(v, f, aligned_off, prot, map_flags);
		if (NT_SUCCESS(st)) {
			fput(v->placeholder);
			v->placeholder = NULL;
			v->offset = aligned_off;
			v->win_prot = win_prot ? win_prot : GB_PAGE_READWRITE;
			v->sec = sec; /* transfer sec_obj */
			gb_sec_link_view(v);
		} else {
			gb_sec_restore_view(v);
			gb_ob_dereference(sec_obj);
		}
		fput(f);
		gb_sec_release_process_target(target_mm, target_task);
		return st;
	}

	if (sec->is_file_backed && !sec->image_source)
		gb_sec_flush_inode_views(file_inode(f));

	if (!req_base && !zero_bits && !(sec->alloc_attrs & GB_SEC_BASED) &&
	    aligned_len <= 0x20000000ULL) {
		PEPROCESS target_proc = NULL;
		PVOID tmp_proc = NULL;

		if (target_mm == current->mm) {
			target_proc = gb_ps_current_process();
		} else if (!gb_ob_is_out_of_reach(proc_h) &&
			   NT_SUCCESS(gb_ob_reference_by_handle(proc_h, gb_ps_process_type,
								&tmp_proc, NULL))) {
			target_proc = tmp_proc;
		}
		if (target_proc &&
		    *(const u64 *)gb_ps_field(target_proc, gb_ps_layout.eprocess_wow64_process))
			zero_bits = 0x7FFFFFFFUL;
		if (tmp_proc)
			gb_ob_dereference(tmp_proc);
	}

	mapped = gb_sec_map_data(sec, target_mm, f, req_base, zero_bits, aligned_off,
				    aligned_len, prot, map_flags);
	if (unlikely(gb_trace_session) && (sec->data_hint ||
					   (target_mm != current->mm && !sec->is_file_backed)))
		pr_info_ratelimited("glassbone[session]: shared section pid=%d target=%u attrs=%x map=%u fixed=%u common=%u size=%llu offset=%llu prot=%x\n",
				    task_tgid_vnr(current), target_tgid, sec->alloc_attrs,
				    !IS_ERR_VALUE(mapped), !!req_base, sec->data_hint && mapped == sec->data_hint + aligned_off,
				    aligned_len, aligned_off, win_prot);
	fput(f);

	if (IS_ERR_VALUE(mapped)) {
		gb_ob_dereference(sec_obj);
		gb_sec_release_process_target(target_mm, target_task);
		return mapped == (unsigned long)-EEXIST ? GB_SEC_CONFLICTING_ADDRESSES : STATUS_NO_MEMORY;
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
	v->offset = aligned_off;
	v->sec = sec; /* sec_obj ref transferred */

	st = gb_sec_write_map_outputs(base_ptr, view_sz_ptr, off_ptr, mapped,
				      aligned_len, aligned_off);
	if (!NT_SUCCESS(st)) {
		gb_sec_vm_munmap_for(target_mm, mapped, (unsigned long)aligned_len);
		gb_ob_dereference(sec_obj);
		kfree(v);
		gb_sec_release_process_target(target_mm, target_task);
		return st;
	}
	gb_sec_publish_view(v, target_mm);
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
				      a[2], a[3], a[5], a[6], (u32)a[9], (u32)a[8]); /* the rest of a[8] is rubbish */
}

/*
 * NtMapViewOfSectionEx(HANDLE SectionHandle, HANDLE ProcessHandle, PVOID *BaseAddress,
 *                      PLARGE_INTEGER SectionOffset, PSIZE_T ViewSize, ULONG AllocationType,
 *                      ULONG Win32Protect, PMEM_EXTENDED_PARAMETER ExtParams, ULONG ExtCount)
 */
NTSTATUS gb_svc_NtMapViewOfSectionEx(const u64 *a)
{
	return gb_sec_map_view_common((HANDLE)(uintptr_t)a[0], (HANDLE)(uintptr_t)a[1],
				      a[2], 0, a[3], a[4], (u32)a[6], (u32)a[5] || (u32)a[8]);
}

static NTSTATUS gb_sec_unmap_common(HANDLE proc_h, u64 base, u32 flags)
{
	struct mm_struct *target_mm = NULL;
	struct task_struct *target_task = NULL;
	u32 target_tgid = 0;
	struct gb_sec_view *found;
	NTSTATUS st;

	if (!base)
		return GB_STATUS_NOT_MAPPED_VIEW;
	if (flags & ~(GB_MEM_UNMAP_WITH_TRANSIENT_BOOST | GB_MEM_PRESERVE_PLACEHOLDER))
		return STATUS_NOT_SUPPORTED;

	st = gb_sec_resolve_process_target(proc_h, GB_SEC_PROCESS_VM_OPERATION,
					    &target_mm, &target_task, &target_tgid);
	if (!NT_SUCCESS(st))
		return st;

	mutex_lock(&gb_sec_lock);
	found = gb_sec_section_view_at(target_mm, target_tgid, base);
	if (!found)
		st = GB_STATUS_NOT_MAPPED_VIEW;
	else if (gb_memory_is_secured(target_mm, found->base, found->base + found->size, 0))
		st = GB_STATUS_INVALID_PAGE_PROT;
	else if ((flags & GB_MEM_PRESERVE_PLACEHOLDER) && base != found->base)
		st = GB_SEC_CONFLICTING_ADDRESSES;
	else if (found->sec->image_source &&
		 (flags || target_mm != current->mm || target_tgid != (u32)task_tgid_vnr(current)))
		st = STATUS_NOT_SUPPORTED;
	else
		gb_sec_unlink_locked(found);
	mutex_unlock(&gb_sec_lock);

	if (!NT_SUCCESS(st)) {
		gb_sec_release_process_target(target_mm, target_task);
		return st;
	}

	if (flags & GB_MEM_PRESERVE_PLACEHOLDER) {
		struct file *marker = gb_sec_shmem_setup("gb_placeholder", 0);

		if (IS_ERR(marker)) {
			gb_sec_link_view(found);
			st = STATUS_NO_MEMORY;
		} else {
			st = gb_sec_swap_view(found, marker, 0, PROT_NONE, MAP_PRIVATE);
			if (NT_SUCCESS(st)) {
				gb_ob_dereference(found->sec);
				found->sec = NULL;
				found->offset = 0;
				found->win_prot = GB_PAGE_NOACCESS;
				found->placeholder = marker;
				gb_sec_link_view(found);
			} else {
				fput(marker);
				gb_sec_restore_view(found);
			}
		}
	} else {
		st = gb_sec_vm_munmap_for(target_mm, found->base, found->size) ?
			STATUS_UNSUCCESSFUL : STATUS_SUCCESS;
		if (NT_SUCCESS(st))
			gb_sec_drop_view(found);
		else
			gb_sec_link_view(found);
	}
	gb_sec_release_process_target(target_mm, target_task);
	return st;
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
	void __user *out = (void __user *)(uintptr_t)a[2];
	u64 __user *ret = (u64 __user *)(uintptr_t)a[4];
	struct gb_sec_basic_info_u basic = { };
	struct gb_section *sec;
	ACCESS_MASK granted;
	const void *data;
	u64 need;
	PVOID obj;
	NTSTATUS st;

	if (gb_ob_is_out_of_reach(sec_h))
		return STATUS_INVALID_HANDLE;
	st = gb_ob_reference_by_handle(sec_h, gb_mm_section_object_type, &obj, &granted);
	if (!NT_SUCCESS(st))
		return st;
	sec = obj;
	if (!(granted & GB_SECTION_QUERY)) {
		st = STATUS_ACCESS_DENIED;
		goto done;
	}
	if (info_class == GB_SEC_INFO_BASIC) {
		mutex_lock(&gb_sec_lock);
		if (sec->alloc_attrs & GB_SEC_BASED)
			basic.base_address = sec->data_hint;
		basic.allocation_attributes = sec->alloc_attrs;
		basic.maximum_size = sec->told_size ?: sec->max_size;
		mutex_unlock(&gb_sec_lock);
		need = sizeof(basic);
		data = &basic;
	} else if (info_class == GB_SEC_INFO_IMAGE) {
		if (!sec->image_source) {
			st = GB_STATUS_SECTION_NOT_IMAGE;
			goto done;
		}
		need = sizeof(sec->image);
		data = &sec->image;
	} else if (info_class == GB_SEC_INFO_ORIG_BASE) {
		need = sizeof(sec->preferred_base);
		data = &sec->preferred_base;
	} else {
		st = STATUS_INVALID_INFO_CLASS;
		goto done;
	}
	if (ret && put_user(need, ret))
		st = STATUS_ACCESS_VIOLATION;
	else if (a[3] < need)
		st = STATUS_INFO_LENGTH_MISMATCH;
	else if (copy_to_user(out, data, need))
		st = STATUS_ACCESS_VIOLATION;
done:
	gb_ob_dereference(obj);
	return st;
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

	if (gb_ob_is_out_of_reach(sec_h))
		return STATUS_INVALID_HANDLE;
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

	if (sec->image_source) {
		gb_ob_dereference(sec_obj);
		return GB_STATUS_SECTION_PROTECTION;
	}
	new_sz = PAGE_ALIGN((u64)raw_sz);
	if (new_sz > GB_SEC_MAX_SHMEM_SIZE) {
		gb_ob_dereference(sec_obj);
		return STATUS_NO_MEMORY;
	}

	mutex_lock(&gb_sec_lock);
	if (new_sz > sec->max_size && sec->file) {
		rc = gb_vfs_truncate(&sec->file->f_path, (loff_t)new_sz);
		if (rc == 0) {
			sec->max_size = new_sz;
			if (sec->payer)
				gb_sec_pay(sec);
		}
	}
	cur_sz = sec->max_size;
	mutex_unlock(&gb_sec_lock);
	gb_ob_dereference(sec_obj);

	if (rc != 0)
		return STATUS_NO_MEMORY;
	return copy_to_user((void __user *)(uintptr_t)sz_ptr, &cur_sz, sizeof(cur_sz)) ?
		STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
}

static struct inode *gb_sec_inode_of(const struct gb_sec_view *v)
{
	struct file *backing = v ? v->sec->image_source ?: v->sec->file : NULL;

	return backing ? file_inode(backing) : NULL;
}

/* NtAreMappedFilesTheSame(PVOID File1MappedAsAnImage, PVOID File2MappedAsFile) */
NTSTATUS gb_svc_NtAreMappedFilesTheSame(const u64 *a)
{
	u64 addr1 = a[0];
	u64 addr2 = a[1];
	u32 tgid = (u32)task_tgid_vnr(current);
	struct inode *in1, *in2;

	if (!addr1 || !addr2)
		return GB_STATUS_NOT_SAME_DEVICE;

	mutex_lock(&gb_sec_lock);
	in1 = gb_sec_inode_of(gb_sec_section_view_at(current->mm, tgid, addr1));
	in2 = gb_sec_inode_of(gb_sec_section_view_at(current->mm, tgid, addr2));
	mutex_unlock(&gb_sec_lock);

	return (in1 && in1 == in2) ? STATUS_SUCCESS : GB_STATUS_NOT_SAME_DEVICE;
}

/* NtQueryVirtualMemory. The handle selects one live, pinned address space.
 * Capture only kernel-owned metadata while locked, then publish to the caller
 * after dropping all VM, object and process references.
 */
#define GB_VM_INVALID_ADDRESS ((NTSTATUS)0xc0000141L)
#define GB_VM_WORKING_SET_EX  4U
#define GB_REGION_PRIVATE    0x001U
#define GB_REGION_FILE       0x002U
#define GB_REGION_IMAGE      0x004U
#define GB_REGION_PAGEFILE   0x008U
#define GB_REGION_PLACEHOLDER 0x100U

struct gb_sec_vm_query {
	struct gb_registered_image_info info;
	u64 commit;
	u32 region_type;
	u32 image_flags;
	bool raw; /* memory without an NT allocation record, for example the loader's own */
};

static_assert(sizeof_field(struct gb_section_vm_reply, data.basic) == 48);
static_assert(sizeof_field(struct gb_section_vm_reply, data.region) == 48);
static_assert(sizeof_field(struct gb_section_vm_reply, data.image) == 24);
static_assert(sizeof_field(struct gb_section_vm_reply, data.extension) == 24);
static_assert(offsetof(struct gb_section_vm_reply, data.filename.chars) ==
	      offsetof(struct gb_section_vm_reply, data.filename.name) + sizeof(UNICODE_STRING));

static u32 gb_sec_current_protect(const struct vm_area_struct *vma)
{
	vm_flags_t flags = vma->vm_flags;
	bool exec = flags & VM_EXEC;

	if (flags & VM_WRITE) {
		if (vma->vm_file && !(flags & VM_MAYSHARE))
			return exec ? GB_PAGE_EXECUTE_WRITECOPY : GB_PAGE_WRITECOPY;
		return exec ? GB_PAGE_EXECUTE_READWRITE : GB_PAGE_READWRITE;
	}
	if (flags & VM_READ)
		return exec ? GB_PAGE_EXECUTE_READ : GB_PAGE_READONLY;
	return exec ? GB_PAGE_EXECUTE : GB_PAGE_NOACCESS;
}

/* mmap_read_lock held. A write has given this copy-on-write page a copy of its own. */
static bool gb_sec_page_is_copied(struct vm_area_struct *vma, u64 address)
{
	struct page *page;
	bool copied;

	if (!vma->anon_vma)
		return false; /* nothing was written in the whole area */
	/* Without a page there it was not written, or it is swapped out. Only then it has to be read. */
	if (get_user_pages_remote(vma->vm_mm, address, 1, FOLL_NOFAULT, &page, NULL) != 1 &&
	    (!get_mm_counter(vma->vm_mm, MM_SWAPENTS) ||
	     get_user_pages_remote(vma->vm_mm, address, 1, 0, &page, NULL) != 1))
		return false;
	copied = PageAnon(page);
	put_page(page);
	return copied;
}

/*
 * mmap_read_lock held. The rights of the page at @page as Windows names them, and where the pages with the same rights end, at most at
 * @limit. Linux keeps areas apart that are one region for Windows, for example after a change that was taken back. In a view that is
 * copied on write each page is copy-on-write until it is written; for @image also in the parts that are not in the file. Without @whole
 * the end is that of Linux' area: enough for callers that only go on from there.
 */
u64 gb_section_region_end(struct mm_struct *mm, u64 page, u64 limit, bool image, bool whole, u32 *protect)
{
	struct vm_area_struct *vma = NULL;
	u64 pos = page;

	*protect = GB_PAGE_NOACCESS;
	while (pos < limit) {
		u64 next;
		u32 rights;

		if (!vma || pos >= vma->vm_end)
			vma = find_vma(mm, pos);
		if (!vma || vma->vm_start > pos)
			break;
		next = vma->vm_end;
		rights = gb_sec_current_protect(vma);
		if ((vma->vm_flags & VM_WRITE) && !(vma->vm_flags & VM_MAYSHARE) && (vma->vm_file || image)) {
			bool exec = vma->vm_flags & VM_EXEC;

			if (vma->anon_vma)
				next = pos + PAGE_SIZE;
			if (gb_sec_page_is_copied(vma, pos))
				rights = exec ? GB_PAGE_EXECUTE_READWRITE : GB_PAGE_READWRITE;
			else
				rights = exec ? GB_PAGE_EXECUTE_WRITECOPY : GB_PAGE_WRITECOPY;
		}
		if (pos == page)
			*protect = rights;
		else if (rights != *protect)
			break;
		if (!whole)
			return min_t(u64, vma->vm_end, limit);
		pos = min(next, limit);
	}
	return pos;
}

/* Intersect the original allocation, NT state runs and the current VMA
 * permissions in a single snapshot. Report a contiguous run from page for
 * class 0 and the entire allocation plus exact commit charge for 3/7.
 */
static bool gb_private_snapshot(struct gb_sec_view *v, u64 page, struct gb_sec_vm_query *q)
{
	struct gb_private_state *p = v->priv;
	MEMORY_BASIC_INFORMATION *basic = &q->info.basic;
	u64 pos = v->base, commit = 0, limit = page;
	u32 i, protect = 0;

	if (READ_ONCE(p->retired))
		return false;
	for (i = 0; i < p->count; i++) {
		struct gb_private_run *r = &p->runs[i];

		while (pos < r->end) {
			struct vm_area_struct *vma = find_vma(v->mm, pos);
			u64 next;
			u32 rights;

			if (!gb_private_vma(vma, pos))
				return false;
			next = min_t(u64, r->end, vma->vm_end);
			rights = gb_sec_current_protect(vma);
			if (rights == GB_PAGE_NOACCESS)
				rights = r->state;
			if (rights)
				commit += next - pos;
			if (pos <= page && page < next)
				protect = rights;
			if (pos <= limit && limit < next && rights == protect)
				limit = next;
			pos = next;
		}
	}
	if (limit <= page || READ_ONCE(p->retired))
		return false;
	q->info.base = v->base;
	q->info.size = v->size;
	q->commit = commit;
	q->region_type = GB_REGION_PRIVATE | (p->placeholder ? GB_REGION_PLACEHOLDER : 0);
	basic->BaseAddress = (PVOID)page;
	basic->AllocationBase = (PVOID)v->base;
	basic->AllocationProtect = v->win_prot;
	basic->RegionSize = limit - page;
	basic->State = protect ? MEM_COMMIT : MEM_RESERVE;
	basic->Protect = protect;
	basic->Type = MEM_PRIVATE;
	return true;
}

static bool gb_private_alive(const struct gb_sec_view *v)
{
	return v->priv && !READ_ONCE(v->priv->retired);
}

static bool gb_private_query(struct mm_struct *mm, u32 tgid, u64 page, struct gb_sec_vm_query *q,
			     u64 *lower, u64 *upper)
{
	struct rb_node *node, *before = NULL;
	struct gb_sec_space *space;
	struct gb_sec_view *v;
	bool found = false;

	mutex_lock(&gb_sec_lock);
	space = gb_sec_find_space(mm, tgid);
	if (!space)
		goto out;
	gb_sec_for_each_at(v, space, page) {
		if (gb_private_alive(v)) {
			mmap_read_lock(mm);
			found = gb_private_snapshot(v, page, q);
			mmap_read_unlock(mm);
			goto out;
		}
	}
	/* A raw Linux neighbour can be merged into the same VMA. Its
	 * extent must stop at the Windows allocation boundary too.
	 */
	node = space->views.rb_root.rb_node;
	while (node) {
		if (rb_entry(node, struct gb_sec_view, rb)->base <= page) {
			before = node;
			node = node->rb_right;
		} else {
			node = node->rb_left;
		}
	}
	for (node = before ? rb_next(before) : rb_first_cached(&space->views); node; node = rb_next(node)) {
		v = rb_entry(node, struct gb_sec_view, rb);
		if (gb_private_alive(v)) {
			*upper = min(*upper, v->base);
			break;
		}
	}
	for (node = before; node; node = rb_prev(node)) {
		v = rb_entry(node, struct gb_sec_view, rb);
		if (gb_private_alive(v)) {
			*lower = max(*lower, v->base + v->size);
			break;
		}
	}
out:
	mutex_unlock(&gb_sec_lock);
	return found;
}

/* Save the backing file, not a pointer to a view that unmap can free.
 * An anonymous VMA has no such identity. It must be queried live even
 * if a driver allocation at the same address was recorded previously.
 */
static struct file *gb_sec_query_view(struct mm_struct *mm, u32 tgid, u64 page,
				      struct gb_sec_vm_query *q, u64 *offset)
{
	struct gb_registered_image_info *info = &q->info;
	struct gb_sec_view *v = NULL, *cur;
	struct file *file = NULL;

	mutex_lock(&gb_sec_lock);
	gb_sec_for_each_at(cur, gb_sec_find_space(mm, tgid), page)
		if ((cur->sec || cur->placeholder) && (!v || cur->order > v->order))
			v = cur;
	if (v)
		file = v->placeholder ?: v->sec->file;
	if (file) {
		get_file(file);
		*offset = v->offset;
		info->base = v->base;
		info->size = v->size;
		info->basic.AllocationProtect = v->win_prot;
		if (v->placeholder) {
			info->basic.Type = MEM_PRIVATE;
			q->region_type = GB_REGION_PRIVATE | GB_REGION_PLACEHOLDER;
		} else {
			strscpy(info->path, v->sec->file_nt_path, sizeof(info->path));
			if (v->sec->image_source) {
				info->basic.Type = MEM_IMAGE;
				q->region_type = GB_REGION_IMAGE;
				q->image_flags = 2; /* ImageNotExecutable for read-only SEC_IMAGE */
			} else {
				info->basic.Type = MEM_MAPPED;
				q->region_type = v->sec->is_file_backed ?
					GB_REGION_FILE : GB_REGION_PAGEFILE;
			}
		}
	}
	mutex_unlock(&gb_sec_lock);
	return file;
}

/* mmap_read_lock held. mprotect can split a live view. Check continuity,
 * exact file and page offset across all pieces before using a saved name,
 * type or allocation extent. Shared pages do not incur private commit.
 */
static bool gb_sec_query_span(struct mm_struct *mm, struct gb_sec_vm_query *q,
			      struct file *file, u64 offset)
{
	u64 pos = q->info.base, end = pos + q->info.size;
	bool placeholder = q->region_type & GB_REGION_PLACEHOLDER;
	u64 commit = 0;

	while (pos < end) {
		struct vm_area_struct *vma = find_vma(mm, pos);
		u64 next;

		if (!vma || vma->vm_start > pos || !gb_sec_is_mapped(vma, file))
			return false;
		if (file && vma->vm_pgoff + ((pos - vma->vm_start) >> PAGE_SHIFT) !=
		    ((offset + pos - q->info.base) >> PAGE_SHIFT))
			return false;
		if (placeholder && (vma->vm_flags & (VM_READ | VM_WRITE | VM_EXEC | VM_SHARED)))
			return false;
		next = min_t(u64, end, vma->vm_end);
		if (!placeholder && !(vma->vm_flags & VM_MAYSHARE) &&
		    (vma->vm_flags & (VM_WRITE | VM_ACCOUNT)))
			commit += next - pos;
		pos = next;
	}
	q->commit = commit;
	return true;
}

/* @whole: the region has to be complete, see gb_section_region_end */
static NTSTATUS gb_sec_query_mm(struct gb_ps_vm_target *target, u64 addr, u32 cls, bool whole,
				struct gb_sec_vm_query *q)
{
	struct gb_registered_image_info *info = &q->info;
	MEMORY_BASIC_INFORMATION *basic = &info->basic;
	struct mm_struct *mm = target->mm;
	u64 page = addr & PAGE_MASK, offset = 0;
	u64 lower = 0, upper = GB_VM_USER_END;
	struct vm_area_struct *vma;
	struct file *file;
	bool saved, foreign = false;

	/* The image watcher validates and counts under one mmap read lock. */
	if (gb_nt_query_registered_image(target->task, mm, addr, whole, info,
					 cls == 3 || cls == 7 ? &q->commit : NULL)) {
		q->region_type = GB_REGION_IMAGE;
		return STATUS_SUCCESS;
	}

	if (gb_private_query(mm, task_tgid_vnr(target->task), page, q, &lower, &upper))
		return STATUS_SUCCESS;
	file = gb_sec_query_view(mm, task_tgid_vnr(target->task), page, q, &offset);
	mmap_read_lock(mm);
	vma = find_vma(mm, page);
	saved = file && gb_sec_query_span(mm, q, file, offset);
	if (!saved)
		memset(q, 0, sizeof(*q));
	basic->BaseAddress = (PVOID)page;
	if (!vma || vma->vm_start > page) {
		u64 next = vma ? min_t(u64, vma->vm_start, GB_VM_USER_END) : GB_VM_USER_END;

		basic->RegionSize = next - page;
		basic->State = MEM_FREE;
		basic->Protect = GB_PAGE_NOACCESS;
	} else {
		if (!saved) {
			/* No NT allocation history is available for raw VMAs. The
			 * current VMA is the only verified extent and protection.
			 * Never turn a host pathname into an NT mapped filename.
			 */
			q->raw = true;
			info->base = max_t(u64, vma->vm_start, lower);
			info->size = min_t(u64, vma->vm_end, upper) - info->base;
			basic->AllocationProtect = gb_sec_current_protect(vma);
			/* Pages of the Linux kernel, [vvar] for example. Reading them can fail in ways that no program
			 * for Windows expects from memory that it is told it can read. For it they are only taken.
			 */
			foreign = !vma->vm_file && !vma_is_anonymous(vma);
			if (foreign) {
				basic->AllocationProtect = GB_PAGE_NOACCESS;
				basic->Type = MEM_PRIVATE;
				q->region_type = GB_REGION_PRIVATE;
			} else if (vma->vm_file) {
				basic->Type = MEM_MAPPED;
				q->region_type = GB_REGION_FILE;
				if (!(vma->vm_flags & VM_MAYSHARE) &&
				    (vma->vm_flags & (VM_WRITE | VM_ACCOUNT)))
					q->commit = info->size;
			} else {
				basic->Type = MEM_PRIVATE;
				q->region_type = GB_REGION_PRIVATE;
				q->commit = info->size;
			}
		}
		basic->AllocationBase = (PVOID)info->base;
		basic->RegionSize = min_t(u64, vma->vm_end, info->base + info->size) - page;
		if (q->region_type & GB_REGION_PLACEHOLDER || foreign) {
			basic->State = MEM_RESERVE;
		} else {
			u32 rights;
			u64 end = gb_section_region_end(mm, page, info->base + info->size, basic->Type == MEM_IMAGE,
							whole, &rights);

			basic->State = MEM_COMMIT;
			basic->Protect = rights;
			basic->RegionSize = end - page;
		}
	}
	mmap_read_unlock(mm);
	if (file)
		fput(file);
	return STATUS_SUCCESS;
}

/* References the process a user handle names and pins its address space.
 * Release both with gb_sec_put_target.
 */
static NTSTATUS gb_sec_get_target(HANDLE handle, ACCESS_MASK required, PVOID *process,
				  struct gb_ps_vm_target *target)
{
	ACCESS_MASK grant = 0;
	PVOID proc = NULL;
	NTSTATUS st;

	if (handle == (HANDLE)(LONG_PTR)-1 || handle == (HANDLE)(uintptr_t)0xffffffffULL) {
		proc = gb_ps_current_process();
		if (!proc || proc != gb_ps_thread_process(gb_ps_current_thread()) ||
		    !gb_ps_reference(proc))
			return STATUS_ACCESS_DENIED;
	} else {
		if (!handle || gb_ob_is_out_of_reach(handle))
			return STATUS_INVALID_HANDLE;
		st = gb_ob_reference_by_handle(handle, gb_ps_process_type, &proc, &grant);
		if (!NT_SUCCESS(st))
			return st;
		if (!(grant & required)) {
			gb_ps_dereference(proc);
			return STATUS_ACCESS_DENIED;
		}
	}
	st = gb_ps_get_vm_target(proc, target);
	if (!NT_SUCCESS(st)) {
		gb_ps_dereference(proc);
		return st;
	}
	*process = proc;
	return STATUS_SUCCESS;
}

static void gb_sec_put_target(PVOID process, struct gb_ps_vm_target *target)
{
	gb_ps_put_vm_target(target);
	gb_ps_dereference(process);
}

/* The current-process pseudo handle names an attached APC process in
 * driver context. Its caller has already checked the process handle and
 * holds both the process and task references. Nt has its own user handle
 * checks, including its prohibition on kernel handles and attached tasks.
 */
static NTSTATUS gb_sec_query_process(struct task_struct *driver_task, HANDLE handle, u64 addr,
				     u32 cls, struct gb_sec_vm_query *q)
{
	struct gb_ps_vm_target target = { };
	PVOID proc = NULL;
	NTSTATUS st;

	if (driver_task) {
		target.task = driver_task;
		target.mm = get_task_mm(driver_task);
		if (!target.mm)
			return STATUS_PROCESS_IS_TERMINATING;
	} else {
		st = gb_sec_get_target(handle, GB_SEC_PROCESS_QUERY, &proc, &target);
		if (!NT_SUCCESS(st))
			return st;
	}
	st = gb_sec_query_mm(&target, addr, cls, cls == 0 || cls == 8, q);
	if (READ_ONCE(target.task->mm) != target.mm || (READ_ONCE(target.task->flags) & PF_EXITING))
		st = STATUS_PROCESS_IS_TERMINATING;
	if (driver_task) {
		mmput(target.mm);
	} else {
		gb_sec_put_target(proc, &target);
	}
	return st;
}

static NTSTATUS gb_sec_query_name(const u64 *a, const char *path, struct gb_section_vm_reply *reply)
{
	UNICODE_STRING *name = &reply->data.filename.name;
	WCHAR *chars = reply->data.filename.chars;
	size_t n;

	if (!path[0])
		return STATUS_FILE_INVALID;
	memset(&reply->data.filename, 0, sizeof(reply->data.filename));
	n = min(gb_name_to_wide(path, strlen(path), chars, ARRAY_SIZE(reply->data.filename.chars) - 1),
		ARRAY_SIZE(reply->data.filename.chars) - 1);
	name->Length = n * sizeof(WCHAR);
	name->MaximumLength = name->Length + sizeof(WCHAR);
	/* This is a pointer in the final caller buffer, never into the staging area. */
	name->Buffer = (WCHAR *)(uintptr_t)(a[3] + sizeof(*name));
	reply->bytes = sizeof(*name) + name->MaximumLength;
	if (a[4] < sizeof(*name))
		return STATUS_INFO_LENGTH_MISMATCH;
	return a[4] < reply->bytes ? STATUS_BUFFER_OVERFLOW : STATUS_SUCCESS;
}

/* Class 14 has an eight-byte input prefix. Nt may never select kernel
 * access by supplying a high pointer. Neither path reads the target mm.
 */
static bool gb_sec_extension_input(bool driver, u64 address, void *prefix)
{
	if (!address || address > ULONG_MAX - 8)
		return false;
	if (driver && (long)address < 0)
		return !copy_from_kernel_nofault(prefix, (const void *)(uintptr_t)address, 8);
	return current->mm && !copy_from_user(prefix, u64_to_user_ptr(address), 8);
}

NTSTATUS gb_section_query_vm(struct task_struct *driver_task, const u64 *a,
			     struct gb_section_vm_reply *reply)
{
	struct gb_sec_vm_query q = { };
	u32 cls = (u32)a[2];
	NTSTATUS st;
	u64 minimum;

	/* Fixed-size short requests leave both the result and ReturnLength
	 * untouched. Only a short filename query publishes the required size.
	 */
	reply->bytes = 0;
	switch (cls) {
	case 0:
	case 8:
		minimum = sizeof(reply->data.basic);
		break;
	case 2:
		minimum = 0;
		break;
	case 3:
	case 6:
	case 14:
		minimum = 24;
		break;
	case 7:
		minimum = 32;
		break;
	default:
		return STATUS_INVALID_INFO_CLASS;
	}
	if (a[4] < minimum)
		return STATUS_INFO_LENGTH_MISMATCH;
	if (a[1] >= min_t(u64, TASK_SIZE_MAX, GB_VM_USER_END))
		return STATUS_INVALID_PARAMETER;
	st = gb_sec_query_process(driver_task, (HANDLE)(uintptr_t)a[0], a[1], cls, &q);
	if (!NT_SUCCESS(st))
		return st;
	switch (cls) {
	case 0: /* MemoryBasicInformation */
	case 8: /* MemoryPrivilegedBasicInformation */
		reply->data.basic = q.info.basic;
		break;
	case 2: /* MemoryMappedFilenameInformation */
		if (q.info.basic.State == MEM_FREE || q.info.basic.Type == MEM_PRIVATE)
			return GB_VM_INVALID_ADDRESS;
		return gb_sec_query_name(a, q.info.path, reply);
	case 3: /* MemoryRegionInformation */
	case 7: /* MemoryRegionInformationEx */
		if (q.info.basic.State == MEM_FREE)
			return GB_VM_INVALID_ADDRESS;
		reply->data.region = (typeof(reply->data.region)){
			.base = q.info.base, .protect = q.info.basic.AllocationProtect,
			.type = cls == 3 ? q.info.basic.Type : q.region_type,
			.size = q.info.size, .commit = q.commit,
		};
		if (cls == 3 && q.region_type == GB_REGION_PAGEFILE)
			reply->data.region.type = 0x08000000U;
		/* Both classes append only whole fields through NodePreference. */
		reply->bytes = min_t(u64, sizeof(reply->data.region), a[4] & ~7ULL);
		return STATUS_SUCCESS;
	case 6: /* MemoryImageInformation */
		if (q.info.basic.State == MEM_FREE)
			return GB_VM_INVALID_ADDRESS;
		memset(&reply->data.image, 0, sizeof(reply->data.image));
		if (q.info.basic.Type == MEM_IMAGE) {
			reply->data.image.base = q.info.base;
			reply->data.image.size = q.info.size;
			reply->data.image.flags = q.image_flags;
		}
		break;
	case 14: /* MemoryImageExtensionInformation, x64 since 24H2 */
		/* No CFG/SCP extension is installed. A validated image with
		 * type zero therefore reports an empty relative extent.
		 */
		memset(&reply->data.extension, 0, sizeof(reply->data.extension));
		if (!gb_sec_extension_input(!!driver_task, a[3], &reply->data.extension))
			return STATUS_ACCESS_VIOLATION;
		if (!a[1] || reply->data.extension.flags)
			return STATUS_INVALID_PARAMETER;
		if (q.info.basic.Type != MEM_IMAGE)
			return GB_VM_INVALID_ADDRESS;
		if (reply->data.extension.type)
			return reply->data.extension.type == 1 ? STATUS_NOT_SUPPORTED : STATUS_INVALID_PARAMETER;
		break;
	}
	reply->bytes = minimum;
	return STATUS_SUCCESS;
}

#define GB_PAGE_ANY_EXECUTE   (GB_PAGE_EXECUTE | GB_PAGE_EXECUTE_READ | \
			       GB_PAGE_EXECUTE_READWRITE | GB_PAGE_EXECUTE_WRITECOPY)
#define GB_PAGE_SHARED_WRITE  (GB_PAGE_READWRITE | GB_PAGE_EXECUTE_READWRITE)
#define GB_PAGE_COPY_ON_WRITE (GB_PAGE_WRITECOPY | GB_PAGE_EXECUTE_WRITECOPY)
#define GB_PAGE_MODIFIERS     0x600U /* PAGE_NOCACHE, PAGE_WRITECOMBINE: accepted without effect */
#define GB_STATUS_INVALID_PARAMETER_4 ((NTSTATUS)0xC00000F2L)

/* What the memory allows. As measured on Windows 11: a view can lose rights and any view can turn
 * to copy-on-write, but shared writing and executing need a view that was mapped with it.
 */
static NTSTATUS gb_sec_check_new_protect(const struct gb_sec_vm_query *q, u32 protect)
{
	const u32 mapped = q->info.basic.AllocationProtect;

	if (q->raw)
		return STATUS_SUCCESS;
	if (q->info.basic.Type == MEM_PRIVATE && (protect & GB_PAGE_COPY_ON_WRITE))
		return GB_STATUS_INVALID_PARAMETER_4;
	if (q->info.basic.Type == MEM_MAPPED &&
	    (((protect & GB_PAGE_ANY_EXECUTE) && !(mapped & GB_PAGE_ANY_EXECUTE)) ||
	     ((protect & GB_PAGE_SHARED_WRITE) && !(mapped & GB_PAGE_SHARED_WRITE))))
		return GB_STATUS_SECTION_PROTECTION;
	return STATUS_SUCCESS;
}

/* Every page must be committed, belong to one allocation and allow the new rights. Returns the
 * rights of the first page, as NtProtectVirtualMemory reports them.
 */
static NTSTATUS gb_sec_check_protect_range(struct gb_ps_vm_target *target, u64 start, u64 end,
					   u32 protect, u32 *old, bool *shared)
{
	PVOID allocation = NULL;
	bool raw = false;
	u64 pos = start;

	while (pos < end) {
		struct gb_sec_vm_query q = { };
		NTSTATUS st = gb_sec_query_mm(target, pos, 0, false, &q);

		if (!NT_SUCCESS(st))
			return st;
		if (q.info.basic.State == MEM_FREE)
			return GB_SEC_CONFLICTING_ADDRESSES;
		if (q.info.basic.State != MEM_COMMIT)
			return GB_SEC_NOT_COMMITTED;
		if (pos == start) {
			allocation = q.info.basic.AllocationBase;
			raw = q.raw;
			*shared = !raw && q.info.basic.Type == MEM_MAPPED && (protect & GB_PAGE_SHARED_WRITE) &&
				  (q.info.basic.AllocationProtect & GB_PAGE_SHARED_WRITE);
			*old = q.info.basic.Protect;
		} else if (q.info.basic.AllocationBase != allocation && !(raw && q.raw)) {
			return GB_SEC_CONFLICTING_ADDRESSES;
		}
		st = gb_sec_check_new_protect(&q, protect);
		if (!NT_SUCCESS(st))
			return st;
		if (!q.info.basic.RegionSize)
			return STATUS_UNSUCCESSFUL;
		pos += q.info.basic.RegionSize;
		if (fatal_signal_pending(current))
			return STATUS_PROCESS_IS_TERMINATING;
		cond_resched();
	}
	return STATUS_SUCCESS;
}

/* NtProtectVirtualMemory(HANDLE ProcessHandle, PVOID *BaseAddress, PSIZE_T RegionSize,
 *                        ULONG NewProtect, PULONG OldProtect)
 * Guard pages only in the calling process: its loader handles their faults.
 */
NTSTATUS gb_svc_NtProtectVirtualMemory(const u64 *a)
{
	u64 __user *base_ptr = u64_to_user_ptr(a[1]);
	u64 __user *size_ptr = u64_to_user_ptr(a[2]);
	u32 __user *old_ptr = u64_to_user_ptr(a[4]);
	const u64 limit = min_t(u64, TASK_SIZE_MAX, GB_VM_USER_END);
	struct gb_ps_vm_target target = { };
	struct gb_sec_mm_work req = { };
	struct gb_private_vm record = { .op = GB_PRIVATE_PROTECT };
	u64 base, size, start, end;
	unsigned long flags;
	u32 protect = (u32)a[3] & ~GB_PAGE_MODIFIERS, old;
	PVOID proc;
	NTSTATUS st;
	bool own;
	int err;

	if ((protect & ~(0xffU | GB_PRIVATE_GUARD)) || !is_power_of_2(protect & 0xffU) ||
	    protect == (GB_PAGE_NOACCESS | GB_PRIVATE_GUARD))
		return GB_STATUS_INVALID_PAGE_PROT;
	if (!gb_mprotect_entry)
		return STATUS_NOT_SUPPORTED;
	if (get_user(base, base_ptr) || get_user(size, size_ptr) || get_user(old, old_ptr) ||
	    put_user(old, old_ptr))
		return STATUS_ACCESS_VIOLATION;
	if (!size || base >= limit || size > limit - base)
		return STATUS_INVALID_PARAMETER;
	start = base & PAGE_MASK;
	end = PAGE_ALIGN(base + size);
	st = gb_sec_get_target((HANDLE)(uintptr_t)a[0], GB_SEC_PROCESS_VM_OPERATION, &proc, &target);
	if (!NT_SUCCESS(st))
		return st;
	own = target.mm == current->mm;
	if (!own && (protect & GB_PRIVATE_GUARD)) {
		gb_sec_put_target(proc, &target);
		return STATUS_NOT_SUPPORTED;
	}

	/* Kernel-side commit, decommit and release of this range must not interleave. */
	mutex_lock(&gb_sec_private_vm_lock);
	st = gb_memory_is_secured(target.mm, start, end, protect) ? GB_STATUS_INVALID_PAGE_PROT :
	     gb_sec_check_protect_range(&target, start, end, protect, &old, &req.is_shared);
	if (NT_SUCCESS(st)) {
		gb_sec_prot_to_linux(protect, &req.prot, &flags);
		req.mm = target.mm;
		req.is_protect = true;
		req.is_copy = flags == MAP_PRIVATE;
		req.req_base = start;
		req.aligned_len = end - start;
		record.protect = protect;
		if (protect & GB_PRIVATE_GUARD)
			req.prot = PROT_NONE;
		else if (own && protect == GB_PAGE_EXECUTE)
			req.prot = PROT_EXEC;
		else if (protect == GB_PAGE_EXECUTE)
			record.protect = GB_PAGE_EXECUTE_READ; /* what the pages get */
		if (own)
			req.mapped = (unsigned long)gb_sec_protect_current(&req);
		else
			gb_sec_run_mm_work(&req);
		if (req.mapped)
			st = req.mapped == (unsigned long)-ENOMEM ? STATUS_NO_MEMORY :
								    GB_STATUS_INVALID_PAGE_PROT;
	}
	if (NT_SUCCESS(st)) {
		record.base = start;
		record.size = end - start;
		err = gb_private_update(target.mm, task_tgid_vnr(target.task), record);
		/* Views, images and the loader's own memory have no private record. */
		if (err && err != -ENOENT)
			st = err == -ENOMEM || err == -ENOSPC ? STATUS_INSUFFICIENT_RESOURCES :
								STATUS_UNSUCCESSFUL;
	}
	mutex_unlock(&gb_sec_private_vm_lock);
	gb_sec_put_target(proc, &target);
	if (!NT_SUCCESS(st)) {
		put_user(GB_PAGE_NOACCESS, old_ptr);
		return st;
	}
	size = end - start;
	if (put_user(start, base_ptr) || put_user(size, size_ptr) || put_user(old, old_ptr))
		return STATUS_ACCESS_VIOLATION;
	return STATUS_SUCCESS;
}

/* MEMORY_WORKING_SET_EX_INFORMATION: the caller names pages, the reply fills their attributes. */
struct gb_ws_ex_entry {
	u64 address;
	u64 attributes;
};
static_assert(sizeof(struct gb_ws_ex_entry) == 16);

#define GB_WS_VALID             BIT_ULL(0)
#define GB_WS_SHARE_COUNT_SHIFT 1
#define GB_WS_SHARE_COUNT_MAX   7
#define GB_WS_PROTECTION_SHIFT  4
#define GB_WS_SHARED            BIT_ULL(15)
#define GB_WS_NODE_SHIFT        16
#define GB_WS_NODE_MASK         0x3fULL
#define GB_WS_LOCKED            BIT_ULL(22)
#define GB_WS_SHARED_ORIGINAL   BIT_ULL(30)
#define GB_WS_BATCH             32

/* mmap_read_lock held. Reports residency without faulting anything in. */
static u64 gb_sec_page_attributes(struct mm_struct *mm, u64 address)
{
	u64 page_address = address & PAGE_MASK, attributes;
	struct vm_area_struct *vma;
	struct folio *folio;
	struct page *page;
	u32 rights;

	if (address >= min_t(u64, TASK_SIZE_MAX, GB_VM_USER_END))
		return 0;
	vma = vma_lookup(mm, page_address);
	if (!vma || get_user_pages_remote(mm, page_address, 1, FOLL_NOFAULT, &page, NULL) != 1)
		return 0;
	folio = page_folio(page);
	gb_section_region_end(mm, page_address, page_address + PAGE_SIZE, false, false, &rights);
	attributes = GB_WS_VALID |
		     (u64)clamp(gb_page_mapcount(page), 1, GB_WS_SHARE_COUNT_MAX) << GB_WS_SHARE_COUNT_SHIFT |
		     (u64)rights << GB_WS_PROTECTION_SHIFT |
		     ((u64)folio_nid(folio) & GB_WS_NODE_MASK) << GB_WS_NODE_SHIFT;
	if (!folio_test_anon(folio))
		attributes |= GB_WS_SHARED | GB_WS_SHARED_ORIGINAL;
	if (vma->vm_flags & VM_LOCKED)
		attributes |= GB_WS_LOCKED;
	put_page(page);
	return attributes;
}

static NTSTATUS gb_sec_query_working_set(const u64 *a)
{
	struct gb_ws_ex_entry entries[GB_WS_BATCH];
	struct gb_ps_vm_target target = { };
	u64 done = 0, total = a[4];
	PVOID proc;
	NTSTATUS st;

	if (!total || total % sizeof(entries[0]))
		return STATUS_INFO_LENGTH_MISMATCH;
	st = gb_sec_get_target((HANDLE)(uintptr_t)a[0], GB_SEC_PROCESS_QUERY, &proc, &target);
	if (!NT_SUCCESS(st))
		return st;
	while (done < total) {
		size_t bytes = min_t(u64, sizeof(entries), total - done), i;
		void __user *user = u64_to_user_ptr(a[3] + done);

		if (copy_from_user(entries, user, bytes)) {
			st = STATUS_ACCESS_VIOLATION;
			break;
		}
		mmap_read_lock(target.mm);
		for (i = 0; i < bytes / sizeof(entries[0]); i++)
			entries[i].attributes = gb_sec_page_attributes(target.mm, entries[i].address);
		mmap_read_unlock(target.mm);
		if (copy_to_user(user, entries, bytes)) {
			st = STATUS_ACCESS_VIOLATION;
			break;
		}
		done += bytes;
		if (fatal_signal_pending(current)) {
			st = STATUS_PROCESS_IS_TERMINATING;
			break;
		}
		cond_resched();
	}
	gb_sec_put_target(proc, &target);
	if (NT_SUCCESS(st) && a[5] && copy_to_user(u64_to_user_ptr(a[5]), &total, sizeof(total)))
		st = STATUS_ACCESS_VIOLATION;
	return st;
}

NTSTATUS gb_svc_NtQueryVirtualMemory(const u64 *a)
{
	struct gb_section_vm_reply reply;
	NTSTATUS st;

	if ((u32)a[2] == GB_VM_WORKING_SET_EX)
		return gb_sec_query_working_set(a);
	st = gb_section_query_vm(NULL, a, &reply);

	if (reply.bytes && a[5] && copy_to_user(u64_to_user_ptr(a[5]), &reply.bytes, sizeof(reply.bytes)))
		return STATUS_ACCESS_VIOLATION;
	if (NT_SUCCESS(st) && copy_to_user(u64_to_user_ptr(a[3]), &reply.data, reply.bytes))
		return STATUS_ACCESS_VIOLATION;
	return st;
}

/* ---- Module init / exit ---- */

int gb_section_init(void)
{
	static const WCHAR sec_name[] = { 'S', 'e', 'c', 't', 'i', 'o', 'n', 0 };
	struct gb_object_type_initializer init;
	NTSTATUS st;

	gb_mprotect_entry = (gb_mprotect_fn)gb_lookup_symbol("__x64_sys_mprotect");
	if (!gb_mprotect_entry)
		pr_warn("glassbone: NtProtectVirtualMemory is unavailable\n");
	memset(&init, 0, sizeof(init));
	init.Length = sizeof(init);
	init.ObjectTypeFlags = GB_OBTYPE_CASE_INSENSITIVE | GB_OBTYPE_MAINTAIN_HANDLES;
	init.GenericMapping[0] = 0x00020004U; /* STANDARD_RIGHTS_READ | SECTION_MAP_READ */
	init.GenericMapping[1] = 0x00020002U; /* STANDARD_RIGHTS_WRITE | SECTION_MAP_WRITE */
	init.GenericMapping[2] = 0x00020008U; /* STANDARD_RIGHTS_EXECUTE | SECTION_MAP_EXECUTE */
	init.GenericMapping[3] = GB_SEC_ALL_ACCESS;
	init.ValidAccessMask = GB_SEC_ALL_ACCESS;

	st = gb_ob_create_type(sec_name, &init, &gb_sec_procs, &gb_mm_section_object_type);
	if (!NT_SUCCESS(st))
		return -ENOMEM;
	return gb_image_pages_init() ?: gb_stream_init();
}

void gb_section_exit(void)
{
	struct gb_sec_sys_view *sv, *svtmp;
	struct gb_sec_space *space;
	struct hlist_node *next;
	LIST_HEAD(dead_views);
	LIST_HEAD(dead_sys_views);
	HLIST_HEAD(gone);
	int bucket;

	mutex_lock(&gb_sec_lock);
	hash_for_each_safe(gb_sec_spaces, bucket, next, space, hash) {
		gb_sec_empty_space(space, &dead_views);
		hash_del(&space->hash);
		hlist_add_head(&space->hash, &gone);
	}
	list_splice_init(&gb_sec_sys_views, &dead_sys_views);
	mutex_unlock(&gb_sec_lock);

	gb_sec_drop_views(&dead_views);
	hlist_for_each_entry_safe(space, next, &gone, hash) {
		hlist_del(&space->hash);
		gb_sec_put_space(space);
	}
	list_for_each_entry_safe(sv, svtmp, &dead_sys_views, node) {
		list_del(&sv->node);
		gb_sec_sys_view_flush(sv);
		gb_sec_sys_view_put(sv);
	}
	gb_sec_close_images();
	gb_ob_delete_left(gb_mm_section_object_type);
	gb_image_exit();

	gb_mm_section_object_type = NULL;
}
