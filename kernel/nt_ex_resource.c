// SPDX-License-Identifier: GPL-2.0-only
/*
 * Resources: locks that many can share or one can have alone, and that their owner can take again. A driver has the memory for
 * them (ERESOURCE, and the "fast resource" of newer drivers), and everything about them is in that memory. Only the second and
 * later readers need some more.
 */
#include <linux/processor.h> /* bit_spinlock.h uses it and does not say so */
#include <linux/bit_spinlock.h>
#include "nt_exports_internal.h"
#include "nt_ex_lock.h"

struct reader {
	struct list_head node;
	u64 owner;
	PVOID entry; /* a fast resource: what the driver releases it with */
	u32 count;   /* 0: not in use */
	u32 unused;
};

/* Both kinds have the size of an ERESOURCE. Drivers only look at ActiveCount. */
struct gb_resource {
	struct list_head readers;
	u64 owner; /* who has it alone */
	s16 active; /* how many owners it has */
	u16 flag;
	u32 depth; /* how often the owner has it alone */
	struct reader first;
	u32 waiting[2]; /* for sharing it, and for having it alone */
	unsigned long lock;
};
#define ERESOURCE_SIZE 0x68U
static_assert(sizeof(struct gb_resource) <= ERESOURCE_SIZE);
static_assert(offsetof(struct gb_resource, active) == offsetof(ERESOURCE, ActiveCount));

enum how {
	SHARED,               /* those that wait to have it alone go first, unless the caller has it already */
	SHARED_BEFORE_OTHERS, /* they do not count */
	SHARED_AFTER_OTHERS,  /* they always go first */
	ALONE,
};

enum answer { TAKEN, BUSY, NO_READER };

static unsigned long lock_resource(struct gb_resource *r)
{
	unsigned long flags;

	local_irq_save(flags);
	bit_spin_lock(0, &r->lock);
	if (unlikely(!r->readers.next))
		INIT_LIST_HEAD(&r->readers);
	return flags;
}

static void unlock_resource(struct gb_resource *r, unsigned long flags)
{
	bit_spin_unlock(0, &r->lock);
	local_irq_restore(flags);
}

static u64 current_owner(void)
{
	PETHREAD thread = gb_ps_current_thread();

	return thread ? (u64)(uintptr_t)thread : (u64)(uintptr_t)current;
}

static u32 *waiting_like(struct gb_resource *r, enum how how)
{
	return &r->waiting[how == ALONE];
}

/* ---- With the resource locked ---- */

static struct reader *find_reader(struct gb_resource *r, u64 owner, PVOID entry)
{
	struct reader *reader;

	list_for_each_entry(reader, &r->readers, node)
		if (entry ? reader->entry == entry : reader->owner == owner)
			return reader;
	return NULL;
}

/* Gives a sharer's place back. The caller frees what this returns. */
static struct reader *drop_reader(struct gb_resource *r, struct reader *reader)
{
	list_del(&reader->node);
	reader->count = 0;
	r->active--;
	return reader == &r->first ? NULL : reader;
}

static bool may_share(struct gb_resource *r, enum how how, bool shares_already)
{
	if (r->depth)
		return false;
	return how == SHARED_BEFORE_OTHERS || !r->waiting[1] || (how == SHARED && shares_already);
}

static enum answer take(struct gb_resource *r, u64 owner, PVOID entry, enum how how, struct reader **spare)
{
	struct reader *reader;

	if (r->depth && r->owner == owner) {
		r->depth++;
		return TAKEN;
	}
	if (how == ALONE) {
		if (r->depth || !list_empty(&r->readers))
			return BUSY;
		r->owner = owner;
		r->depth = 1;
		r->active = 1;
		return TAKEN;
	}
	reader = find_reader(r, owner, entry);
	if (!may_share(r, how, reader))
		return BUSY;
	if (reader) {
		reader->count++;
		return TAKEN;
	}
	if (!r->first.count) {
		reader = &r->first;
	} else {
		reader = *spare;
		*spare = NULL;
	}
	if (!reader)
		return NO_READER;
	*reader = (struct reader){ .owner = owner, .entry = entry, .count = 1 };
	list_add(&reader->node, &r->readers);
	r->active++;
	return TAKEN;
}

/* ---- Taking and giving back ---- */

static bool is_open(struct gb_resource *r, u64 owner, PVOID entry, enum how how)
{
	const unsigned long flags = lock_resource(r);
	bool open;

	if (how == ALONE)
		open = !r->depth && list_empty(&r->readers);
	else
		open = may_share(r, how, find_reader(r, owner, entry));
	unlock_resource(r, flags);
	return open;
}

static bool acquire(struct gb_resource *r, PVOID entry, bool wait, enum how how, enum gb_lock_kind kind)
{
	const u64 owner = current_owner();
	const bool can_sleep = !in_atomic() && !irqs_disabled();
	struct reader *spare = NULL;
	bool counted = false;
	unsigned long flags;
	enum answer answer;

	for (;;) {
		flags = lock_resource(r);
		if (counted)
			--*waiting_like(r, how);
		answer = take(r, owner, entry, how, &spare);
		counted = answer == BUSY && wait;
		if (counted)
			++*waiting_like(r, how);
		unlock_resource(r, flags);

		if (answer == TAKEN)
			break;
		if (answer == NO_READER) {
			spare = kmalloc(sizeof(*spare), can_sleep ? GFP_KERNEL | __GFP_NOFAIL : GFP_ATOMIC);
			if (!spare)
				return false;
			continue;
		}
		if (!wait)
			break;
		if (!gb_lock_opens_soon(!READ_ONCE(r->active)))
			gb_lock_wait(r, is_open(r, owner, entry, how));
		if (gb_lock_unwanted()) {
			flags = lock_resource(r);
			--*waiting_like(r, how);
			unlock_resource(r, flags);
			counted = false;
			kfree(spare);
			spare = NULL;
			wake_up_var(r); /* some may have waited for this one */
			gb_lock_leave();
			schedule_timeout_idle(1);
		}
	}
	kfree(spare);
	if (answer == TAKEN)
		gb_lock_taken(r, kind);
	return answer == TAKEN;
}

/* False when @owner does not have it. */
static bool release(struct gb_resource *r, u64 owner, PVOID entry)
{
	unsigned long flags = lock_resource(r);
	struct reader *reader, *gone = NULL;
	bool had = true, open = false;

	if (r->depth && r->owner == owner) {
		if (!--r->depth) {
			r->owner = 0;
			r->active = 0;
			open = true;
		}
	} else {
		reader = find_reader(r, owner, entry);
		had = reader;
		if (reader && !--reader->count) {
			gone = drop_reader(r, reader);
			open = list_empty(&r->readers);
		}
	}
	open &= r->waiting[0] || r->waiting[1];
	unlock_resource(r, flags);
	kfree(gone);
	if (open)
		wake_up_var(r);
	return had;
}

bool gb_resource_abandon(void *resource, bool fast)
{
	return release(resource, current_owner(), NULL);
}

/* The memory gets another use, or the resource a new life. */
static void forget(struct gb_resource *r)
{
	struct reader *reader, *next;
	LIST_HEAD(gone);
	unsigned long flags = lock_resource(r);

	list_for_each_entry_safe(reader, next, &r->readers, node) {
		if (reader == &r->first)
			list_del(&reader->node);
		else
			list_move(&reader->node, &gone);
	}
	r->first.count = 0;
	r->owner = 0;
	r->depth = 0;
	r->active = 0;
	unlock_resource(r, flags);
	list_for_each_entry_safe(reader, next, &gone, node)
		kfree(reader);
}

static void init(struct gb_resource *r)
{
	memset(r, 0, sizeof(*r));
	INIT_LIST_HEAD(&r->readers);
}

/* ---- ERESOURCE ---- */

static NTSTATUS NTAPI nt_ExInitializeResourceLite(struct gb_resource *r)
{
	if (!r)
		return STATUS_INVALID_PARAMETER;
	init(r);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ExReinitializeResourceLite(struct gb_resource *r)
{
	if (!r)
		return STATUS_INVALID_PARAMETER;
	forget(r);
	wake_up_var(r);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ExDeleteResourceLite(struct gb_resource *r)
{
	if (!r)
		return STATUS_INVALID_PARAMETER;
	forget(r);
	return STATUS_SUCCESS;
}

static ULONG NTAPI nt_ExAcquireResourceExclusiveLite(struct gb_resource *r, BOOLEAN wait)
{
	return r && acquire(r, NULL, wait, ALONE, GB_LOCK_RESOURCE);
}

static ULONG NTAPI nt_ExAcquireResourceSharedLite(struct gb_resource *r, BOOLEAN wait)
{
	return r && acquire(r, NULL, wait, SHARED, GB_LOCK_RESOURCE);
}

static ULONG NTAPI nt_ExAcquireSharedStarveExclusive(struct gb_resource *r, BOOLEAN wait)
{
	return r && acquire(r, NULL, wait, SHARED_BEFORE_OTHERS, GB_LOCK_RESOURCE);
}

static ULONG NTAPI nt_ExAcquireSharedWaitForExclusive(struct gb_resource *r, BOOLEAN wait)
{
	return r && acquire(r, NULL, wait, SHARED_AFTER_OTHERS, GB_LOCK_RESOURCE);
}

static void NTAPI nt_ExReleaseResourceForThreadLite(struct gb_resource *r, ULONG_PTR owner)
{
	if (!r)
		return;
	gb_lock_returned(r, GB_LOCK_RESOURCE);
	if (!release(r, owner, NULL))
		pr_warn_ratelimited("glassbone: a resource was released by somebody who does not have it (%pS)\n",
				    __builtin_return_address(0));
}

static void NTAPI nt_ExReleaseResourceLite(struct gb_resource *r)
{
	nt_ExReleaseResourceForThreadLite(r, current_owner());
}

/* For the kernel itself. Both do nothing with NULL. */
void gb_ex_resource_take(PERESOURCE resource, bool alone)
{
	struct gb_resource *r = (struct gb_resource *)resource;

	if (r)
		acquire(r, NULL, true, alone ? ALONE : SHARED, GB_LOCK_RESOURCE);
}

void gb_ex_resource_release(PERESOURCE resource)
{
	nt_ExReleaseResourceLite((struct gb_resource *)resource);
}

/* From now on it belongs to an address that the driver chose, and any thread may release it for that. */
static void NTAPI nt_ExSetResourceOwnerPointer(struct gb_resource *r, PVOID new_owner)
{
	const u64 me = current_owner(), other = (u64)(uintptr_t)new_owner;
	struct reader *reader, *same, *gone = NULL;
	unsigned long flags;

	if (!r || !new_owner)
		return;
	gb_lock_returned(r, GB_LOCK_RESOURCE);
	flags = lock_resource(r);
	if (r->depth && r->owner == me) {
		r->owner = other;
	} else {
		reader = find_reader(r, me, NULL);
		same = find_reader(r, other, NULL);
		if (reader && same) {
			same->count += reader->count;
			gone = drop_reader(r, reader);
		} else if (reader) {
			reader->owner = other;
		}
	}
	unlock_resource(r, flags);
	kfree(gone);
}

static void NTAPI nt_ExSetResourceOwnerPointerEx(struct gb_resource *r, PVOID new_owner, ULONG flags)
{
	(void)flags;
	nt_ExSetResourceOwnerPointer(r, new_owner);
}

static ULONG NTAPI nt_ExGetExclusiveWaiterCount(struct gb_resource *r)
{
	return r ? READ_ONCE(r->waiting[1]) : 0;
}

static ULONG NTAPI nt_ExGetSharedWaiterCount(struct gb_resource *r)
{
	return r ? READ_ONCE(r->waiting[0]) : 0;
}

static void NTAPI nt_ExConvertExclusiveToSharedLite(struct gb_resource *r)
{
	unsigned long flags;
	bool wake = false;
	u32 depth;

	if (!r)
		return;
	flags = lock_resource(r);
	if (r->depth && r->owner == current_owner()) {
		depth = r->depth;
		r->depth = 0;
		/* Nobody else has it, so the first place is free. */
		r->first = (struct reader){ .owner = r->owner, .count = depth };
		list_add(&r->first.node, &r->readers);
		r->owner = 0;
		wake = r->waiting[0];
	}
	unlock_resource(r, flags);
	if (wake)
		wake_up_var(r);
}

static ULONG NTAPI nt_ExIsResourceAcquiredExclusiveLite(struct gb_resource *r)
{
	unsigned long flags;
	bool has;

	if (!r)
		return 0;
	flags = lock_resource(r);
	has = r->depth && r->owner == current_owner();
	unlock_resource(r, flags);
	return has;
}

/* How often the thread has it, either way */
static ULONG NTAPI nt_ExIsResourceAcquiredSharedLite(struct gb_resource *r)
{
	const struct reader *reader;
	unsigned long flags;
	ULONG count;

	if (!r)
		return 0;
	flags = lock_resource(r);
	if (r->depth) {
		count = r->owner == current_owner() ? r->depth : 0;
	} else {
		reader = find_reader(r, current_owner(), NULL);
		count = reader ? reader->count : 0;
	}
	unlock_resource(r, flags);
	return count;
}

static PVOID NTAPI nt_ExEnterCriticalRegionAndAcquireResourceExclusive(struct gb_resource *r)
{
	nt_KeEnterCriticalRegion();
	nt_ExAcquireResourceExclusiveLite(r, 1);
	return (PVOID)(uintptr_t)current_owner();
}

static PVOID NTAPI nt_ExEnterCriticalRegionAndAcquireResourceShared(struct gb_resource *r)
{
	nt_KeEnterCriticalRegion();
	nt_ExAcquireResourceSharedLite(r, 1);
	return (PVOID)(uintptr_t)current_owner();
}

static void NTAPI nt_ExReleaseResourceAndLeaveCriticalRegion(struct gb_resource *r)
{
	nt_ExReleaseResourceLite(r);
	nt_KeLeaveCriticalRegion();
}

/* ---- Fast resources: each time somebody takes one, an entry of the driver stands for that ---- */

#define ENTRY_SIZE      40U
#define ENTRY_THREAD    0x10U
#define ENTRY_EXCLUSIVE 0x20U

static NTSTATUS NTAPI nt_ExDeleteFastResource(struct gb_resource *r)
{
	unsigned long flags;
	bool used;

	flags = lock_resource(r);
	used = r->depth || !list_empty(&r->readers) || r->waiting[0] || r->waiting[1];
	unlock_resource(r, flags);
	if (used)
		return STATUS_UNSUCCESSFUL;
	forget(r);
	return STATUS_SUCCESS;
}

static void NTAPI nt_ExInitializeFastOwnerEntry(u8 *entry)
{
	if (!entry)
		return;
	memset(entry, 0, ENTRY_SIZE);
	*(PVOID *)(entry + ENTRY_THREAD) = gb_ps_current_thread();
}

static ULONG NTAPI nt_ExAcquireFastResourceExclusive(struct gb_resource *r, u8 *entry, BOOLEAN wait)
{
	if (!acquire(r, entry, wait, ALONE, GB_LOCK_FAST_RESOURCE))
		return 0;
	if (entry)
		entry[ENTRY_EXCLUSIVE] = 1;
	return 1;
}

static ULONG NTAPI nt_ExAcquireFastResourceShared(struct gb_resource *r, u8 *entry, BOOLEAN wait)
{
	if (!acquire(r, entry, wait, SHARED_BEFORE_OTHERS, GB_LOCK_FAST_RESOURCE))
		return 0;
	if (entry)
		entry[ENTRY_EXCLUSIVE] = READ_ONCE(r->depth) != 0;
	return 1;
}

static void NTAPI nt_ExReleaseFastResource(struct gb_resource *r, u8 *entry)
{
	gb_lock_returned(r, GB_LOCK_FAST_RESOURCE);
	if (!release(r, current_owner(), entry))
		pr_warn_ratelimited("glassbone: a fast resource was released by somebody who does not have it (%pS)\n",
				    __builtin_return_address(0));
}

static ULONG NTAPI nt_ExIsFastResourceContended(struct gb_resource *r)
{
	return READ_ONCE(r->waiting[0]) || READ_ONCE(r->waiting[1]);
}

static struct gb_resource loaded_modules; /* PsLoadedModuleResource */

static const struct nt_export_entry exports[] = {
	{ "ExInitializeResourceLite", (void *)nt_ExInitializeResourceLite },
	{ "ExReinitializeResourceLite", (void *)nt_ExReinitializeResourceLite },
	{ "ExDeleteResourceLite", (void *)nt_ExDeleteResourceLite },
	{ "ExAcquireResourceExclusiveLite", (void *)nt_ExAcquireResourceExclusiveLite },
	{ "ExAcquireResourceSharedLite", (void *)nt_ExAcquireResourceSharedLite },
	{ "ExAcquireSharedStarveExclusive", (void *)nt_ExAcquireSharedStarveExclusive },
	{ "ExAcquireSharedWaitForExclusive", (void *)nt_ExAcquireSharedWaitForExclusive },
	{ "ExReleaseResourceLite", (void *)nt_ExReleaseResourceLite },
	{ "ExReleaseResourceForThreadLite", (void *)nt_ExReleaseResourceForThreadLite },
	{ "ExSetResourceOwnerPointer", (void *)nt_ExSetResourceOwnerPointer },
	{ "ExSetResourceOwnerPointerEx", (void *)nt_ExSetResourceOwnerPointerEx },
	{ "ExGetExclusiveWaiterCount", (void *)nt_ExGetExclusiveWaiterCount },
	{ "ExGetSharedWaiterCount", (void *)nt_ExGetSharedWaiterCount },
	{ "ExConvertExclusiveToSharedLite", (void *)nt_ExConvertExclusiveToSharedLite },
	{ "ExIsResourceAcquiredExclusiveLite", (void *)nt_ExIsResourceAcquiredExclusiveLite },
	{ "ExIsResourceAcquiredSharedLite", (void *)nt_ExIsResourceAcquiredSharedLite },
	{ "ExEnterCriticalRegionAndAcquireResourceExclusive", (void *)nt_ExEnterCriticalRegionAndAcquireResourceExclusive },
	{ "ExEnterCriticalRegionAndAcquireResourceShared", (void *)nt_ExEnterCriticalRegionAndAcquireResourceShared },
	{ "ExEnterPriorityRegionAndAcquireResourceShared", (void *)nt_ExEnterCriticalRegionAndAcquireResourceShared },
	{ "ExReleaseResourceAndLeaveCriticalRegion", (void *)nt_ExReleaseResourceAndLeaveCriticalRegion },
	{ "ExReleaseResourceAndLeavePriorityRegion", (void *)nt_ExReleaseResourceAndLeaveCriticalRegion },
	{ "PsLoadedModuleResource", (void *)&loaded_modules },

	{ "ExInitializeFastResource", (void *)nt_ExInitializeResourceLite },
	{ "ExDeleteFastResource", (void *)nt_ExDeleteFastResource },
	{ "ExInitializeFastOwnerEntry", (void *)nt_ExInitializeFastOwnerEntry },
	{ "ExAcquireFastResourceExclusive", (void *)nt_ExAcquireFastResourceExclusive },
	{ "ExAcquireFastResourceShared", (void *)nt_ExAcquireFastResourceShared },
	{ "ExReleaseFastResource", (void *)nt_ExReleaseFastResource },
	{ "ExIsFastResourceContended", (void *)nt_ExIsFastResourceContended },
};

const struct gb_export_table gb_ex_resource_export_table = GB_EXPORT_TABLE(exports);
