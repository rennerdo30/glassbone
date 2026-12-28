// SPDX-License-Identifier: GPL-2.0-only
/* ProcessSchedulerSharedData / ThreadSchedulerSharedDataSlot, x64.
 *
 * The process operation creates a new unnamed handle each time. A successful
 * thread assignment transfers an object reference to the thread until Free
 * or exit. The handle is not a Section and cannot map arbitrary objects.
 * The 64-byte slots are private to the target mm, in shared 4 KiB pages.
 */
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/hashtable.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/mutex.h>
#include <linux/sched/mm.h>
#include <linux/slab.h>
#include <linux/uaccess.h>

#include "nt_scheduler.h"
#include "nt_ps.h"
#include "nt_ob.h"
#include "nt_section.h"
#include "nt_caller.h"

#define GB_SCHED_ASSIGN 1U
#define GB_SLOT_SIZE 64U
#define GB_SLOTS (PAGE_SIZE / GB_SLOT_SIZE)

struct gb_sched_info {
	u32 action, padding;
	HANDLE handle;
	u64 slot;
};
static_assert(sizeof(struct gb_sched_info) == 24);

struct gb_scheduler {
	struct list_head all, pages;
	struct mm_struct *mm;
	struct pid *tgid;
};

struct gb_sched_page;
struct gb_sched_slot {
	struct hlist_node node;
	struct gb_sched_page *page;
	PETHREAD thread;
};

struct gb_sched_page {
	struct list_head link;
	struct gb_scheduler *owner;
	struct file *file;
	unsigned long base;
	unsigned long busy;
	struct gb_sched_slot slots[GB_SLOTS];
};
static_assert(GB_SLOTS <= BITS_PER_LONG);

static POBJECT_TYPE gb_sched_type;
static LIST_HEAD(gb_schedulers);
static DEFINE_MUTEX(gb_sched_pages);
static DEFINE_SPINLOCK(gb_sched_lock);
static DEFINE_HASHTABLE(gb_sched_threads, 7);

/* Active slots pin the parent object. The passive-level destructor also
 * runs on a last close in another process. Verify the exact backing before
 * unmapping so we leave a replacement mapping alone. */
static void gb_sched_destroy_locked(struct gb_scheduler *data)
{
	struct gb_sched_page *page, *tmp;

	if (!data->mm)
		return;
	list_del_init(&data->all);
	list_for_each_entry_safe(page, tmp, &data->pages, link) {
		list_del(&page->link);
		gb_section_unmap_shared_file(data->mm, page->file, 0, page->base, PAGE_SIZE);
		fput(page->file);
		kfree(page);
	}
	mmdrop(data->mm);
	data->mm = NULL;
	put_pid(data->tgid);
}

static void gb_sched_delete(PVOID object)
{
	mutex_lock(&gb_sched_pages);
	gb_sched_destroy_locked(object);
	mutex_unlock(&gb_sched_pages);
}

int gb_scheduler_init(void)
{
	static const WCHAR name[] = {
		'S','c','h','e','d','u','l','e','r','S','h','a','r','e','d','D','a','t','a',0
	};
	const struct gb_ob_native_procs procs = { .delete_proc = gb_sched_delete };
	const struct gb_object_type_initializer init = {
		.Length = sizeof(init),
		.ObjectTypeFlags = GB_OBTYPE_UNNAMED_ONLY | GB_OBTYPE_MAINTAIN_HANDLES,
		.ValidAccessMask = GB_SCHED_ASSIGN,
		.GenericMapping = { 0, GB_SCHED_ASSIGN, 0, GB_SCHED_ASSIGN },
		.DefaultNonPagedPoolCharge = sizeof(struct gb_scheduler),
	};

	hash_init(gb_sched_threads);
	return NT_SUCCESS(gb_ob_create_type(name, &init, &procs, &gb_sched_type)) ? 0 : -ENOMEM;
}

void gb_scheduler_exit(void)
{
	struct gb_scheduler *data, *tmp;

	/* The object manager sweeps still-open handles without type callbacks
	 * at module unload. Ps has already stopped its exit notifier here. */
	mutex_lock(&gb_sched_pages);
	hash_init(gb_sched_threads);
	list_for_each_entry_safe(data, tmp, &gb_schedulers, all)
		gb_sched_destroy_locked(data);
	mutex_unlock(&gb_sched_pages);
	gb_sched_type = NULL;
}

NTSTATUS gb_scheduler_create(PEPROCESS owner, u64 out)
{
	struct gb_ps_vm_target target = { };
	struct gb_scheduler *data;
	PVOID obj = NULL;
	HANDLE handle;
	NTSTATUS st;

	if (!out || !access_ok((void __user *)(uintptr_t)out, sizeof(handle)))
		return STATUS_ACCESS_VIOLATION;
	st = gb_ps_get_vm_target(owner, &target);
	if (!NT_SUCCESS(st))
		return st;
	st = gb_ob_create_object(gb_sched_type, NULL, 0, NULL, sizeof(*data), &obj);
	if (NT_SUCCESS(st)) {
		data = obj;
		INIT_LIST_HEAD(&data->pages);
		data->mm = target.mm;
		mmgrab(data->mm);
		data->tgid = get_pid(task_tgid(target.task));
		mutex_lock(&gb_sched_pages);
		list_add_tail(&data->all, &gb_schedulers);
		mutex_unlock(&gb_sched_pages);
	}
	gb_ps_put_vm_target(&target);
	if (!NT_SUCCESS(st))
		return st;
	st = gb_ob_create_handle(obj, GB_SCHED_ASSIGN, 0, &handle);
	gb_ob_dereference(obj);
	if (!NT_SUCCESS(st))
		return st;
	if (copy_to_user((void __user *)(uintptr_t)out, &handle, sizeof(handle))) {
		gb_ob_close_handle(handle);
		return STATUS_ACCESS_VIOLATION;
	}
	return STATUS_SUCCESS;
}

static struct gb_sched_slot *gb_sched_find_locked(PETHREAD thread)
{
	struct gb_sched_slot *slot;

	hash_for_each_possible(gb_sched_threads, slot, node, (unsigned long)thread)
		if (slot->thread == thread)
			return slot;
	return NULL;
}

static u64 gb_sched_address(struct gb_sched_slot *slot)
{
	return slot->page->base + (slot - slot->page->slots) * GB_SLOT_SIZE;
}

NTSTATUS gb_scheduler_query(PETHREAD thread, u64 *address)
{
	struct gb_sched_slot *slot;
	unsigned long flags;

	if (thread != gb_ps_current_thread())
		return STATUS_NOT_SUPPORTED;
	spin_lock_irqsave(&gb_sched_lock, flags);
	slot = gb_sched_find_locked(thread);
	*address = slot ? gb_sched_address(slot) : 0;
	spin_unlock_irqrestore(&gb_sched_lock, flags);
	return STATUS_SUCCESS;
}

/* May run under the Ps spinlock at task exit. Ob defers final deletion
 * from atomic context. No sleeping lock or user-memory access here. */
void gb_scheduler_thread_exit(PETHREAD thread)
{
	struct gb_sched_slot *slot;
	struct gb_scheduler *data = NULL;
	unsigned long flags;

	spin_lock_irqsave(&gb_sched_lock, flags);
	slot = gb_sched_find_locked(thread);
	if (slot) {
		struct gb_sched_page *page = slot->page;

		hash_del(&slot->node);
		slot->thread = NULL;
		data = page->owner;
		clear_bit(slot - page->slots, &page->busy);
	}
	spin_unlock_irqrestore(&gb_sched_lock, flags);
	if (data)
		gb_ob_dereference(data);
}

static bool gb_sched_page_live(struct gb_sched_page *page)
{
	struct vm_area_struct *vma;
	bool valid;

	mmap_read_lock(current->mm);
	vma = find_vma(current->mm, page->base);
	valid = vma && vma->vm_start == page->base && !vma->vm_pgoff &&
		vma->vm_file == page->file && (vma->vm_flags & VM_SHARED) &&
		(vma->vm_flags & VM_WRITE) && (vma->vm_flags & VM_READ);
	mmap_read_unlock(current->mm);
	return valid;
}

static struct gb_sched_page *gb_sched_get_page(struct gb_scheduler *data)
{
	struct gb_sched_page *page;
	unsigned long addr;
	unsigned long mmap_flags = MAP_SHARED;
	PEPROCESS proc = gb_ps_current_process();

	list_for_each_entry(page, &data->pages, link) {
		if (READ_ONCE(page->busy) == ULONG_MAX)
			continue;
		if (gb_sched_page_live(page))
			return page;
		/* A displaced view cannot safely be reused while a slot lives. */
		if (READ_ONCE(page->busy))
			return NULL;
		list_del(&page->link);
		fput(page->file);
		kfree(page);
		break;
	}
	page = kzalloc(sizeof(*page), GFP_KERNEL);
	if (!page)
		return NULL;
	page->file = gb_sec_shmem_setup("gb_scheduler", PAGE_SIZE);
	if (IS_ERR(page->file))
		goto fail;
#ifdef MAP_32BIT
	if (proc && *(const u64 *)gb_ps_field(proc, gb_ps_layout.eprocess_wow64_process))
		mmap_flags |= MAP_32BIT;
#endif
	addr = vm_mmap(page->file, 0, PAGE_SIZE, PROT_READ | PROT_WRITE, mmap_flags, 0);
	if (IS_ERR_VALUE(addr)) {
		fput(page->file);
		goto fail;
	}
	page->base = addr;
	page->owner = data;
	list_add_tail(&page->link, &data->pages);
	return page;
fail:
	kfree(page);
	return NULL;
}

NTSTATUS gb_scheduler_set(PETHREAD thread, u64 info, u32 size)
{
	static const u8 empty[GB_SLOT_SIZE];
	struct gb_sched_info __user *user = (void __user *)(uintptr_t)info;
	struct gb_sched_info request;
	struct gb_scheduler *data;
	struct gb_sched_page *page;
	struct gb_sched_slot *slot;
	PVOID obj = NULL;
	u64 previous;
	unsigned long bit, flags;
	loff_t pos;
	NTSTATUS st;

	if (size != sizeof(request))
		return STATUS_INFO_LENGTH_MISMATCH;
	if (copy_from_user(&request, user, sizeof(request)))
		return STATUS_ACCESS_VIOLATION;
	if (thread != gb_ps_current_thread() || request.action > 1)
		return STATUS_NOT_SUPPORTED;
	if (request.action == 1) {
		gb_scheduler_thread_exit(thread);
		return STATUS_SUCCESS;
	}
	if (!request.handle || gb_ob_is_out_of_reach(request.handle))
		return STATUS_INVALID_HANDLE;
	st = gb_ob_reference_granted(request.handle, gb_sched_type, GB_SCHED_ASSIGN, &obj);
	if (!NT_SUCCESS(st))
		return st;
	data = obj;
	if (!current->mm || data->mm != current->mm || data->tgid != task_tgid(current)) {
		st = STATUS_ACCESS_DENIED;
		goto drop;
	}
	st = gb_scheduler_query(thread, &previous);
	if (!NT_SUCCESS(st) || previous) {
		st = STATUS_NOT_SUPPORTED;
		goto drop;
	}

	/* Serialize reservations, not writes to the caller's buffer. The only
	 * assigner for this thread is the thread itself. Slot ownership and
	 * address publication become visible together after successful copyout. */
	mutex_lock(&gb_sched_pages);
	page = gb_sched_get_page(data);
	if (!page) {
		mutex_unlock(&gb_sched_pages);
		st = STATUS_NO_MEMORY;
		goto drop;
	}
	bit = ffz(READ_ONCE(page->busy));
	set_bit(bit, &page->busy);
	mutex_unlock(&gb_sched_pages);
	slot = &page->slots[bit];
	slot->page = page;
	/* Clear the backing directly. Never write through a slot address that
	 * user mode might have unmapped or replaced since the last use. */
	pos = bit * GB_SLOT_SIZE;
	if (kernel_write(page->file, empty, sizeof(empty), &pos) != sizeof(empty)) {
		st = STATUS_NO_MEMORY;
		goto rollback;
	}
	if (put_user(gb_sched_address(slot), &user->slot)) {
		st = STATUS_ACCESS_VIOLATION;
		goto rollback;
	}
	spin_lock_irqsave(&gb_sched_lock, flags);
	slot->thread = thread;
	hash_add(gb_sched_threads, &slot->node, (unsigned long)thread);
	spin_unlock_irqrestore(&gb_sched_lock, flags);
	return STATUS_SUCCESS;
rollback:
	clear_bit(bit, &page->busy);
drop:
	gb_ob_dereference(obj);
	return st;
}
