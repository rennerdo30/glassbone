// SPDX-License-Identifier: GPL-2.0-only
/*
 * Memory of a program that a driver works with (MmSecureVirtualMemory): until the driver lets go of it, the program cannot free it
 * or take rights away. win32k does this with the pixels of bitmaps, dxgkrnl with what the graphics card reads.
 */
#include <linux/hashtable.h>
#include <linux/mm.h>
#include <linux/overflow.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/spinlock.h>

#include "driver_host.h"
#include "nt_ps.h"
#include "nt_secure.h"

#define NT_PAGE_KIND      0xffU /* PAGE_* without its modifiers */
#define NT_PAGE_NOACCESS  0x01U
#define NT_PAGE_READONLY  0x02U
#define NT_PAGE_READWRITE 0x04U
#define NT_PAGES_TO_WRITE (NT_PAGE_READWRITE | 0x08U | 0x40U | 0x80U) /* and copy on write, both also with code */
#define NT_PAGE_GUARD     0x100U
#define TABLE_BITS       8

struct secured {
	struct hlist_node node;
	const struct mm_struct *mm; /* only compared */
	u32  tgid;
	u64  start, end;
	bool writable;
};

static DEFINE_HASHTABLE(table, TABLE_BITS);
static DEFINE_SPINLOCK(lock);

bool gb_memory_is_secured(const struct mm_struct *mm, u64 start, u64 end, u32 protect)
{
	const bool can_write = (protect & NT_PAGES_TO_WRITE) && !(protect & NT_PAGE_GUARD);
	const bool can_read = protect && (protect & NT_PAGE_KIND) != NT_PAGE_NOACCESS;
	const struct secured *s;
	unsigned long flags;
	bool secured = false;

	spin_lock_irqsave(&lock, flags);
	hash_for_each_possible(table, s, node, (unsigned long)mm)
		secured |= s->mm == mm && s->start < end && start < s->end && !(s->writable ? can_write : can_read);
	spin_unlock_irqrestore(&lock, flags);
	return secured;
}

void gb_secured_forget(u32 tgid)
{
	struct hlist_node *next;
	struct secured *s;
	unsigned long flags;
	int bucket;

	spin_lock_irqsave(&lock, flags);
	hash_for_each_safe(table, bucket, next, s, node) {
		if (tgid && s->tgid != tgid)
			continue;
		hash_del(&s->node);
		kfree(s);
	}
	spin_unlock_irqrestore(&lock, flags);
}

/* Whether the program can do to all of it what the driver is about to do */
static bool is_usable(struct mm_struct *mm, u64 start, u64 end, bool write)
{
	const unsigned long need = write ? VM_WRITE : VM_READ;
	struct vm_area_struct *vma;
	u64 at = start;
	VMA_ITERATOR(vmi, mm, start);

	mmap_read_lock(mm);
	for_each_vma_range(vmi, vma, end) {
		if (vma->vm_start > at || !(vma->vm_flags & need))
			break;
		at = vma->vm_end;
	}
	mmap_read_unlock(mm);
	return at >= end;
}

static PVOID NTAPI nt_MmSecureVirtualMemory(PVOID address, SIZE_T size, ULONG mode)
{
	const PEPROCESS process = gb_ps_current_process();
	const u64 start = (u64)(uintptr_t)address & PAGE_MASK;
	struct mm_struct *mm = current->mm;
	struct secured *s;
	unsigned long flags;
	u64 end;

	if (!mm || !process || !size || (mode != NT_PAGE_READONLY && mode != NT_PAGE_READWRITE) ||
	    check_add_overflow((u64)(uintptr_t)address, (u64)size, &end) || end > TASK_SIZE_MAX)
		return NULL;
	end = PAGE_ALIGN(end);
	if (!is_usable(mm, start, end, mode == NT_PAGE_READWRITE)) {
		if (unlikely(gb_trace_session))
			pr_info("glassbone[mm]: %s has no memory at %llx to %llx that could be secured (mode %x, %pS)\n", current->comm, start,
				end, mode, __builtin_return_address(0));
		return NULL;
	}
	s = kzalloc(sizeof(*s), GFP_KERNEL);
	if (!s)
		return NULL;
	s->mm = mm;
	s->tgid = (u32)((uintptr_t)gb_ps_process_id(process) >> 2);
	s->start = start;
	s->end = end;
	s->writable = mode == NT_PAGE_READWRITE;
	spin_lock_irqsave(&lock, flags);
	hash_add(table, &s->node, (unsigned long)mm);
	spin_unlock_irqrestore(&lock, flags);
	return s;
}

static void NTAPI nt_MmUnsecureVirtualMemory(PVOID handle)
{
	struct secured *s, *found = NULL;
	unsigned long flags;
	int bucket;

	/* The program may have ended meanwhile, and its records with it. */
	spin_lock_irqsave(&lock, flags);
	hash_for_each_possible(table, s, node, (unsigned long)current->mm)
		if (s == handle)
			found = s;
	if (!found)
		hash_for_each(table, bucket, s, node)
			if (s == handle)
				found = s;
	if (found)
		hash_del(&found->node);
	spin_unlock_irqrestore(&lock, flags);
	kfree(found);
}

static const struct nt_export_entry exports[] = {
	{ "MmSecureVirtualMemory", (void *)nt_MmSecureVirtualMemory },
	{ "MmUnsecureVirtualMemory", (void *)nt_MmUnsecureVirtualMemory },
};

const struct gb_export_table gb_secure_export_table = GB_EXPORT_TABLE(exports);
