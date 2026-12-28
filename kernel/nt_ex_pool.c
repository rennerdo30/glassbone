// SPDX-License-Identifier: GPL-2.0-only
/*
 * Pool memory, lookaside lists and interlocked lists.
 */
#include "nt_exports_internal.h"

static DEFINE_SPINLOCK(gb_pool_lock);

static DEFINE_HASHTABLE(gb_pool_hash, 12);

static LIST_HEAD(gb_pool_orphans);

static PVOID pool_alloc(SIZE_T num_bytes, ULONG tag, bool zero_init, bool mdl, void *caller)
{
	struct gb_loaded_driver *drv = gb_current_driver();
	struct gb_pool_alloc *rec;
	void *ptr;
	gfp_t base_gfp = in_atomic() ? GFP_ATOMIC : GFP_KERNEL;
	gfp_t gfp = base_gfp | (zero_init ? __GFP_ZERO : 0);
	unsigned long flags;

	if (num_bytes == 0 || num_bytes > (32UL * 1024UL * 1024UL))
		return NULL;

	if (in_atomic()) {
		if (num_bytes > (2UL * 1024UL * 1024UL))
			return NULL;
		ptr = kmalloc(num_bytes, gfp);
	} else {
		ptr = kvmalloc(num_bytes, gfp);
	}
	if (!ptr)
		return NULL;

	gb_trace_vmalloc_event(zero_init ? "ExAllocPoolZ" : "ExAllocPool",
			       ptr, (u64)num_bytes, tag, caller);

	rec = kmalloc(sizeof(*rec), base_gfp);
	if (!rec) {
		kvfree(ptr);
		return NULL;
	}
	rec->ptr = ptr;
	rec->size = num_bytes;
	rec->tag = tag;
	rec->mdl = mdl;
	spin_lock_irqsave(&gb_pool_lock, flags);
	hash_add(gb_pool_hash, &rec->hnode, (unsigned long)ptr);
	list_add(&rec->list, drv ? &drv->allocs : &gb_pool_orphans);
	spin_unlock_irqrestore(&gb_pool_lock, flags);
	return ptr;
}

PVOID gb_pool_alloc_impl(SIZE_T num_bytes, ULONG tag, bool zero_init, void *caller)
{
	return pool_alloc(num_bytes, tag, zero_init, false, caller);
}

/* A driver frees a descriptor with ExFreePool, or not at all. Then its pages are given back with the memory of the driver. */
PMDL gb_pool_alloc_mdl(size_t size, ULONG tag)
{
	return pool_alloc(size, tag, false, true, __builtin_return_address(0));
}

PVOID gb_pool_alloc_common(SIZE_T num_bytes, ULONG tag, bool zero_init)
{
	return gb_pool_alloc_impl(num_bytes, tag, zero_init, __builtin_return_address(0));
}

static PVOID NTAPI nt_ExAllocatePool2(POOL_FLAGS flags, SIZE_T num_bytes, ULONG tag)
{
	bool zero_init = !(flags & POOL_FLAG_UNINITIALIZED);

	return gb_pool_alloc_impl(num_bytes, tag, zero_init, __builtin_return_address(0));
}

static PVOID NTAPI nt_ExAllocatePoolWithTag(ULONG pool_type, SIZE_T num_bytes, ULONG tag)
{
	(void)pool_type;
	return gb_pool_alloc_impl(num_bytes, tag, false, __builtin_return_address(0));
}

static PVOID NTAPI nt_ExAllocatePool(ULONG pool_type, SIZE_T num_bytes)
{
	(void)pool_type;
	return gb_pool_alloc_impl(num_bytes, 0x656E6F4EU, false, __builtin_return_address(0));
}

static PVOID NTAPI nt_ExAllocatePoolWithQuotaTag(ULONG pool_type, SIZE_T num_bytes, ULONG tag)
{
	(void)pool_type;
	return gb_pool_alloc_impl(num_bytes, tag, false, __builtin_return_address(0));
}

static PVOID NTAPI nt_ExAllocatePoolZero(ULONG pool_type, SIZE_T num_bytes, ULONG tag)
{
	(void)pool_type;
	return gb_pool_alloc_impl(num_bytes, tag, true, __builtin_return_address(0));
}

static void NTAPI nt_ExFreePoolWithTag(PVOID ptr, ULONG tag)
{
	struct gb_pool_alloc *rec, *found = NULL;
	struct hlist_node *tmp;
	unsigned long flags;

	if (!ptr)
		return;

	spin_lock_irqsave(&gb_pool_lock, flags);
	hash_for_each_possible_safe(gb_pool_hash, rec, tmp, hnode, (unsigned long)ptr) {
		if (rec->ptr == ptr) {
			hash_del(&rec->hnode);
			list_del(&rec->list);
			found = rec;
			break;
		}
	}
	spin_unlock_irqrestore(&gb_pool_lock, flags);

	if (found) {
		gb_locks_forget_range(ptr, found->size);
		gb_trace_vmalloc_event("ExFreePool", ptr, (u64)found->size,
				       tag ? tag : found->tag, __builtin_return_address(0));
		kfree(found);
		kvfree(ptr);
	}
}

void NTAPI nt_ExFreePool(PVOID ptr)
{
	nt_ExFreePoolWithTag(ptr, 0);
}

static void NTAPI nt_ExInitializeNPagedLookasideList(PNPAGED_LOOKASIDE_LIST lookaside,
						     PALLOCATE_FUNCTION allocate,
						     PFREE_FUNCTION free_fn,
						     ULONG flags,
						     SIZE_T size,
						     ULONG tag,
						     USHORT depth)
{
	(void)flags;
	if (!lookaside)
		return;
	memset(lookaside, 0, sizeof(*lookaside));
	lookaside->Size = (ULONG)size;
	lookaside->Tag = tag;
	lookaside->Depth = depth ? depth : 4;
	lookaside->MaximumDepth = 256;
	lookaside->Type = NonPagedPoolNx;
	lookaside->Allocate = allocate ? allocate : nt_ExAllocatePoolWithTag;
	lookaside->Free = free_fn ? free_fn : nt_ExFreePool;
}

static void NTAPI nt_ExDeleteNPagedLookasideList(PNPAGED_LOOKASIDE_LIST lookaside)
{
	if (!lookaside)
		return;
	memset(lookaside, 0, sizeof(*lookaside));
}

static PVOID NTAPI nt_ExAllocateFromNPagedLookasideList(PNPAGED_LOOKASIDE_LIST lookaside)
{
	if (!lookaside || lookaside->Size == 0)
		return NULL;
	lookaside->TotalAllocates++;
	lookaside->AllocateMisses++;
	if (lookaside->Allocate) {
		if (lookaside->Allocate == nt_ExAllocatePoolWithTag)
			return gb_pool_alloc_common(lookaside->Size, lookaside->Tag, false);
		return (PVOID)(uintptr_t)gb_win64_call3(
			(void *)lookaside->Allocate,
			(u64)lookaside->Type,
			(u64)lookaside->Size,
			(u64)lookaside->Tag);
	}
	return gb_pool_alloc_common(lookaside->Size, lookaside->Tag, false);
}

static void NTAPI nt_ExFreeToNPagedLookasideList(PNPAGED_LOOKASIDE_LIST lookaside, PVOID entry)
{
	if (!entry)
		return;
	if (lookaside) {
		lookaside->TotalFrees++;
		if (lookaside->Free) {
			if (lookaside->Free == nt_ExFreePool) {
				nt_ExFreePool(entry);
				return;
			}
			gb_win64_call1((void *)lookaside->Free, (u64)(uintptr_t)entry);
			return;
		}
	}
	nt_ExFreePool(entry);
}

void *gb_nt_pool_alloc(size_t size, u32 tag, bool zero)
{
	return gb_pool_alloc_common(size, tag, zero);
}

void gb_nt_pool_free(void *ptr)
{
	nt_ExFreePool(ptr);
}

void gb_pool_free_all_for_driver(struct gb_loaded_driver *drv)
{
	LIST_HEAD(to_free);
	struct gb_pool_alloc *rec, *tmp;
	unsigned long flags;
	u32 leaked = 0;

	spin_lock_irqsave(&gb_pool_lock, flags);
	list_splice_init(&drv->allocs, &to_free);
	list_for_each_entry(rec, &to_free, list)
		hash_del(&rec->hnode);
	spin_unlock_irqrestore(&gb_pool_lock, flags);

	list_for_each_entry_safe(rec, tmp, &to_free, list) {
		list_del(&rec->list);
		if (rec->mdl)
			gb_mdl_let_go(rec->ptr);
		kvfree(rec->ptr);
		kfree(rec);
		leaked++;
	}

	if (leaked > 0)
		pr_warn("glassbone: driver '%s' leaked %u pool allocation(s); reclaimed\n",
			drv->name, leaked);
}

u32 gb_pool_count_for_driver(struct gb_loaded_driver *drv)
{
	struct gb_pool_alloc *rec;
	unsigned long flags;
	u32 count = 0;

	spin_lock_irqsave(&gb_pool_lock, flags);
	list_for_each_entry(rec, &drv->allocs, list)
		count++;
	spin_unlock_irqrestore(&gb_pool_lock, flags);
	return count;
}

/* Whether an address is in memory that the driver has allocated */
bool gb_pool_is_of_driver(struct gb_loaded_driver *drv, const void *at)
{
	const struct gb_pool_alloc *rec;
	unsigned long flags;
	bool found = false;

	spin_lock_irqsave(&gb_pool_lock, flags);
	list_for_each_entry(rec, &drv->allocs, list) {
		found = (uintptr_t)at - (uintptr_t)rec->ptr < rec->size;
		if (found)
			break;
	}
	spin_unlock_irqrestore(&gb_pool_lock, flags);
	return found;
}

/*
 * Lists that need no lock of the driver (SLIST_HEADER: Alignment has the depth, Region the first entry). A few locks for all of them,
 * so that lists that have nothing to do with each other rarely wait.
 */
#define SLIST_LOCK_BITS 6

static spinlock_t slist_locks[1 << SLIST_LOCK_BITS] = { [0 ... (1 << SLIST_LOCK_BITS) - 1] = __SPIN_LOCK_UNLOCKED(slist_locks) };

static spinlock_t *lock_of(const SLIST_HEADER *head)
{
	return &slist_locks[hash_ptr(head, SLIST_LOCK_BITS)];
}

static void NTAPI nt_InitializeSListHead(PSLIST_HEADER head)
{
	if (!head)
		return;
	head->Alignment = 0;
	head->Region = 0;
}

static PSLIST_ENTRY NTAPI nt_ExpInterlockedPushEntrySList(PSLIST_HEADER head,
							  PSLIST_ENTRY entry)
{
	PSLIST_ENTRY prev;
	unsigned long flags;

	if (!head || !entry)
		return NULL;
	spin_lock_irqsave(lock_of(head), flags);
	prev = (PSLIST_ENTRY)(uintptr_t)head->Region;
	entry->Next = prev;
	head->Region = (ULONGLONG)(uintptr_t)entry;
	head->Alignment = (head->Alignment & ~0xFFFFULL) |
			  ((head->Alignment + 1ULL) & 0xFFFFULL);
	spin_unlock_irqrestore(lock_of(head), flags);
	return prev;
}

static PSLIST_ENTRY NTAPI nt_ExpInterlockedPopEntrySList(PSLIST_HEADER head)
{
	PSLIST_ENTRY top;
	unsigned long flags;

	if (!head)
		return NULL;
	spin_lock_irqsave(lock_of(head), flags);
	top = (PSLIST_ENTRY)(uintptr_t)head->Region;
	if (top) {
		head->Region = (ULONGLONG)(uintptr_t)top->Next;
		if ((head->Alignment & 0xFFFFULL) > 0)
			head->Alignment = (head->Alignment & ~0xFFFFULL) |
					  ((head->Alignment - 1ULL) & 0xFFFFULL);
	}
	spin_unlock_irqrestore(lock_of(head), flags);
	return top;
}

static PSLIST_ENTRY NTAPI nt_ExpInterlockedFlushSList(PSLIST_HEADER head)
{
	PSLIST_ENTRY first;
	unsigned long flags;

	if (!head)
		return NULL;
	spin_lock_irqsave(lock_of(head), flags);
	first = (PSLIST_ENTRY)(uintptr_t)head->Region;
	head->Region = 0;
	head->Alignment &= ~0xFFFFULL;
	spin_unlock_irqrestore(lock_of(head), flags);
	return first;
}

static USHORT NTAPI nt_ExQueryDepthSList(PSLIST_HEADER head)
{
	if (!head)
		return 0;
	return (USHORT)(READ_ONCE(head->Alignment) & 0xFFFFULL);
}

/* LookasideListEx */
static NTSTATUS NTAPI nt_ExInitializeLookasideListEx(PLOOKASIDE_LIST_EX la,
						     PALLOCATE_FUNCTION_EX alloc_fn,
						     PFREE_FUNCTION_EX free_fn,
						     ULONG pool_type,
						     ULONG flags,
						     SIZE_T size,
						     ULONG tag,
						     USHORT depth)
{
	(void)flags;
	if (!la || size == 0)
		return STATUS_INVALID_PARAMETER;
	memset(la, 0, sizeof(*la));
	la->AllocateEx = alloc_fn;
	la->FreeEx = free_fn;
	la->Type = pool_type;
	la->Size = (ULONG)size;
	la->Tag = tag;
	la->MaximumDepth = depth ? depth : 4;
	return STATUS_SUCCESS;
}

static void NTAPI nt_ExDeleteLookasideListEx(PLOOKASIDE_LIST_EX la)
{
	if (la)
		memset(la, 0, sizeof(*la));
}

static PVOID NTAPI nt_ExAllocateFromLookasideListEx(PLOOKASIDE_LIST_EX la)
{
	if (!la || la->Size == 0)
		return NULL;
	la->TotalAllocates++;
	la->AllocateMisses++;
	if (la->AllocateEx)
		return (PVOID)(uintptr_t)gb_win64_call4(
			(void *)la->AllocateEx,
			(u64)la->Type, (u64)la->Size, (u64)la->Tag,
			(u64)(uintptr_t)la);
	return gb_pool_alloc_common(la->Size, la->Tag, false);
}

static void NTAPI nt_ExFreeToLookasideListEx(PLOOKASIDE_LIST_EX la, PVOID entry)
{
	if (!entry)
		return;
	if (la) {
		la->TotalFrees++;
		la->FreeMisses++;
		if (la->FreeEx) {
			gb_win64_call2((void *)la->FreeEx,
				       (u64)(uintptr_t)entry,
				       (u64)(uintptr_t)la);
			return;
		}
	}
	nt_ExFreePool(entry);
}

static PVOID NTAPI nt_ExAllocatePool3(POOL_FLAGS flags, SIZE_T num_bytes, ULONG tag,
				      PVOID ext_params, ULONG ext_count)
{
	(void)ext_params;
	(void)ext_count;
	return nt_ExAllocatePool2(flags, num_bytes, tag);
}

static PVOID NTAPI nt_ExAllocatePoolWithTagPriority(ULONG pool_type, SIZE_T num_bytes,
						    ULONG tag, ULONG priority)
{
	(void)priority;
	return nt_ExAllocatePoolWithTag(pool_type, num_bytes, tag);
}

static PVOID NTAPI nt_ExAllocatePoolWithQuota(ULONG pool_type, SIZE_T num_bytes)
{
	return nt_ExAllocatePoolWithTag(pool_type, num_bytes, 0x71707845U);
}

static void NTAPI nt_ExFreePool2(PVOID p, ULONG tag, PVOID ext, ULONG ext_cnt)
{
	(void)ext;
	(void)ext_cnt;
	nt_ExFreePoolWithTag(p, tag);
}

static SIZE_T NTAPI nt_ExQueryPoolBlockSize(PVOID p, PBOOLEAN quota)
{
	struct gb_pool_alloc *rec;
	unsigned long flags;
	SIZE_T sz = PAGE_SIZE;

	if (quota)
		*quota = 0;
	if (!p)
		return 0;
	spin_lock_irqsave(&gb_pool_lock, flags);
	hash_for_each_possible(gb_pool_hash, rec, hnode, (unsigned long)p) {
		if (rec->ptr == p) {
			sz = rec->size;
			break;
		}
	}
	spin_unlock_irqrestore(&gb_pool_lock, flags);
	return sz;
}

/* Memory of drivers that are gone and that nobody gave back */
void gb_pool_exit(void)
{
	struct gb_pool_alloc *rec, *next;
	LIST_HEAD(orphans);
	unsigned long flags;

	spin_lock_irqsave(&gb_pool_lock, flags);
	list_splice_init(&gb_pool_orphans, &orphans);
	list_for_each_entry(rec, &orphans, list)
		hash_del(&rec->hnode);
	spin_unlock_irqrestore(&gb_pool_lock, flags);
	list_for_each_entry_safe(rec, next, &orphans, list) {
		list_del(&rec->list);
		if (rec->mdl)
			gb_mdl_let_go(rec->ptr);
		kvfree(rec->ptr);
		kfree(rec);
	}
}

static const struct nt_export_entry exports[] = {
	{ "ExAllocatePool", (void *)nt_ExAllocatePool },
	{ "ExAllocatePool2", (void *)nt_ExAllocatePool2 },
	{ "ExAllocatePoolWithTag", (void *)nt_ExAllocatePoolWithTag },
	{ "ExAllocatePoolWithQuotaTag", (void *)nt_ExAllocatePoolWithQuotaTag },
	{ "ExAllocatePoolZero", (void *)nt_ExAllocatePoolZero },
	{ "ExFreePool", (void *)nt_ExFreePool },
	{ "ExFreePoolWithTag", (void *)nt_ExFreePoolWithTag },
	{ "ExInitializeNPagedLookasideList", (void *)nt_ExInitializeNPagedLookasideList },
	{ "ExDeleteNPagedLookasideList", (void *)nt_ExDeleteNPagedLookasideList },
	{ "ExAllocateFromNPagedLookasideList", (void *)nt_ExAllocateFromNPagedLookasideList },
	{ "ExFreeToNPagedLookasideList", (void *)nt_ExFreeToNPagedLookasideList },
	{ "InitializeSListHead", (void *)nt_InitializeSListHead },
	{ "ExpInterlockedPushEntrySList", (void *)nt_ExpInterlockedPushEntrySList },
	{ "ExpInterlockedPopEntrySList", (void *)nt_ExpInterlockedPopEntrySList },
	{ "ExpInterlockedFlushSList", (void *)nt_ExpInterlockedFlushSList },
	{ "ExQueryDepthSList", (void *)nt_ExQueryDepthSList },
	{ "ExInitializeLookasideListEx", (void *)nt_ExInitializeLookasideListEx },
	{ "ExDeleteLookasideListEx", (void *)nt_ExDeleteLookasideListEx },
	{ "ExAllocateFromLookasideListEx", (void *)nt_ExAllocateFromLookasideListEx },
	{ "ExFreeToLookasideListEx", (void *)nt_ExFreeToLookasideListEx },
	{ "ExInitializePagedLookasideList", (void *)nt_ExInitializeNPagedLookasideList },
	{ "ExDeletePagedLookasideList", (void *)nt_ExDeleteNPagedLookasideList },
	{ "ExAllocateFromPagedLookasideList", (void *)nt_ExAllocateFromNPagedLookasideList },
	{ "ExFreeToPagedLookasideList", (void *)nt_ExFreeToNPagedLookasideList },
	{ "ExInterlockedPopEntrySList", (void *)nt_ExpInterlockedPopEntrySList },
	{ "ExInterlockedPushEntrySList", (void *)nt_ExpInterlockedPushEntrySList },
	{ "ExInterlockedFlushSList", (void *)nt_ExpInterlockedFlushSList },
	{ "ExAllocatePool3", (void *)nt_ExAllocatePool3 },
	{ "ExAllocatePoolWithTagPriority", (void *)nt_ExAllocatePoolWithTagPriority },
	{ "ExAllocatePoolWithQuota", (void *)nt_ExAllocatePoolWithQuota },
	{ "ExFreePool2", (void *)nt_ExFreePool2 },
	{ "ExQueryPoolBlockSize", (void *)nt_ExQueryPoolBlockSize },
};

const struct gb_export_table gb_ex_pool_export_table = GB_EXPORT_TABLE(exports);
