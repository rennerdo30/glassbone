// SPDX-License-Identifier: GPL-2.0-only
/*
 * Locks: spin locks, fast and guarded mutexes, resources, push locks, rundown protection.
 */
#include "nt_exports_internal.h"

/* Tracked ERESOURCE locks with NT-authentic owner, recursive, and cross-thread release semantics */
struct gb_eres_shared_slot {
	struct list_head node;
	u64 owner;
	u32 count;
};

struct gb_eresource_entry {
	struct list_head           list;
	struct gb_loaded_driver   *owner;
	PERESOURCE                 res;
	spinlock_t                 lock;
	wait_queue_head_t          wq;
	u64                        excl_owner;
	struct task_struct        *excl_task;
	u32                        excl_depth;
	u32                        total_shared;
	u32                        waiters_excl;
	u32                        waiters_shared;
	struct list_head           shared;
	struct gb_eres_shared_slot first_reader;
};

static DEFINE_SPINLOCK(gb_eres_lock);

static LIST_HEAD(gb_eresources);

static bool gb_nt_lock_should_abort(void)
{
	if (gb_ke_is_unloading() || gb_w32_current_aborted())
		return true;
	return (current->flags & PF_KTHREAD) ? kthread_should_stop() :
		fatal_signal_pending(current);
}

enum gb_held_lock_kind {
	GB_HLOCK_NONE = 0,
	GB_HLOCK_KSPIN = 1,
	GB_HLOCK_EXSPIN_EXCL = 2,
	GB_HLOCK_EXSPIN_SHARED = 3,
	GB_HLOCK_FASTMUTEX = 4,
	GB_HLOCK_PUSHLOCK_EXCL = 5,
	GB_HLOCK_PUSHLOCK_SHARED = 6,
};

#define GB_HELD_LOCKS_MAX 512U

struct gb_held_lock_slot {
	struct task_struct *task;
	void *lock;
	u8 kind;
};

static DEFINE_SPINLOCK(gb_held_locks_lock);

static struct gb_held_lock_slot gb_held_locks[GB_HELD_LOCKS_MAX];

static u32 gb_held_locks_count;

static u32 gb_held_locks_hi;

static void gb_held_lock_record(void *lock, u8 kind)
{
	unsigned long flags;
	u32 i;

	if (!lock || kind == GB_HLOCK_NONE)
		return;
	spin_lock_irqsave(&gb_held_locks_lock, flags);
	for (i = 0; i < gb_held_locks_hi; i++) {
		if (!gb_held_locks[i].lock) {
			gb_held_locks[i].task = current;
			gb_held_locks[i].lock = lock;
			gb_held_locks[i].kind = kind;
			gb_held_locks_count++;
			spin_unlock_irqrestore(&gb_held_locks_lock, flags);
			return;
		}
	}
	if (gb_held_locks_hi < GB_HELD_LOCKS_MAX) {
		i = gb_held_locks_hi++;
		gb_held_locks[i].task = current;
		gb_held_locks[i].lock = lock;
		gb_held_locks[i].kind = kind;
		gb_held_locks_count++;
	}
	spin_unlock_irqrestore(&gb_held_locks_lock, flags);
}

static void gb_held_lock_unrecord(void *lock, u8 kind)
{
	unsigned long flags;
	int picked = -1;
	int fallback = -1;
	int i;

	if (!lock || READ_ONCE(gb_held_locks_count) == 0)
		return;
	spin_lock_irqsave(&gb_held_locks_lock, flags);
	for (i = (int)gb_held_locks_hi - 1; i >= 0; i--) {
		if (gb_held_locks[i].lock != lock)
			continue;
		if (kind != GB_HLOCK_NONE && gb_held_locks[i].kind != kind)
			continue;
		if (gb_held_locks[i].task == current) {
			picked = i;
			break;
		}
		if (fallback < 0)
			fallback = i;
	}
	if (picked < 0)
		picked = fallback;
	if (picked >= 0) {
		gb_held_locks[picked].task = NULL;
		gb_held_locks[picked].lock = NULL;
		gb_held_locks[picked].kind = GB_HLOCK_NONE;
		if (gb_held_locks_count > 0)
			gb_held_locks_count--;
		while (gb_held_locks_hi > 0 &&
		       !gb_held_locks[gb_held_locks_hi - 1].lock)
			gb_held_locks_hi--;
	}
	spin_unlock_irqrestore(&gb_held_locks_lock, flags);
}

static void gb_held_lock_force_unlock(void *ptr, u8 kind)
{
	if (!ptr || (unsigned long)ptr < PAGE_OFFSET)
		return;
	switch (kind) {
	case GB_HLOCK_KSPIN:
		if (READ_ONCE(*(KSPIN_LOCK *)ptr) == 1ULL)
			__sync_lock_release((KSPIN_LOCK *)ptr);
		break;
	case GB_HLOCK_EXSPIN_EXCL:
		(void)__sync_bool_compare_and_swap((PEX_SPIN_LOCK)ptr, -1, 0);
		break;
	case GB_HLOCK_EXSPIN_SHARED:
		for (;;) {
			LONG cur = READ_ONCE(*(PEX_SPIN_LOCK)ptr);

			if (cur <= 0 || cur >= 0x10000)
				break;
			if (__sync_bool_compare_and_swap((PEX_SPIN_LOCK)ptr, cur, cur - 1))
				break;
		}
		break;
	case GB_HLOCK_FASTMUTEX: {
		PFAST_MUTEX fm = (PFAST_MUTEX)ptr;

		if (READ_ONCE(fm->Count) == 0 &&
		    READ_ONCE(fm->Owner) == gb_ps_current_thread()) {
			fm->Owner = NULL;
			__sync_lock_test_and_set(&fm->Count, 1);
		}
		break;
	}
	case GB_HLOCK_PUSHLOCK_EXCL:
		(void)__sync_bool_compare_and_swap((PEX_PUSH_LOCK)ptr, 1ULL, 0ULL);
		break;
	case GB_HLOCK_PUSHLOCK_SHARED:
		for (;;) {
			ULONG_PTR cur = READ_ONCE(*(PEX_PUSH_LOCK)ptr);
			ULONG_PTR share = cur & ~0xFULL;
			ULONG_PTR next;

			if ((cur & 0xFULL) != 1ULL || cur < 0x11ULL || cur > 0x100001ULL)
				break;
			next = (share > 0x10ULL) ? ((cur - 0x10ULL) | 1ULL) : 0ULL;
			if (__sync_bool_compare_and_swap((PEX_PUSH_LOCK)ptr, cur, next))
				break;
		}
		break;
	default:
		break;
	}
}

void gb_held_locks_scrub_range(const void *base, size_t size)
{
	unsigned long start = (unsigned long)base;
	unsigned long end = start + size;
	unsigned long flags;
	int i;

	if (!base || !size || end < start || READ_ONCE(gb_held_locks_count) == 0)
		return;
	spin_lock_irqsave(&gb_held_locks_lock, flags);
	for (i = (int)gb_held_locks_hi - 1; i >= 0; i--) {
		unsigned long p = (unsigned long)gb_held_locks[i].lock;

		if (p >= start && p < end) {
			gb_held_locks[i].task = NULL;
			gb_held_locks[i].lock = NULL;
			gb_held_locks[i].kind = GB_HLOCK_NONE;
			if (gb_held_locks_count > 0)
				gb_held_locks_count--;
		}
	}
	while (gb_held_locks_hi > 0 &&
	       !gb_held_locks[gb_held_locks_hi - 1].lock)
		gb_held_locks_hi--;
	spin_unlock_irqrestore(&gb_held_locks_lock, flags);
}

static void gb_held_locks_release_task(struct task_struct *task)
{
	struct gb_held_lock_slot batch[16];
	u32 total_released = 0;

	if (!task || READ_ONCE(gb_held_locks_count) == 0)
		return;
	for (;;) {
		unsigned long flags;
		u32 n = 0;
		int i;

		spin_lock_irqsave(&gb_held_locks_lock, flags);
		for (i = (int)gb_held_locks_hi - 1; i >= 0 && n < ARRAY_SIZE(batch); i--) {
			if (gb_held_locks[i].lock && gb_held_locks[i].task == task) {
				batch[n++] = gb_held_locks[i];
				gb_held_locks[i].task = NULL;
				gb_held_locks[i].lock = NULL;
				gb_held_locks[i].kind = GB_HLOCK_NONE;
				if (gb_held_locks_count > 0)
					gb_held_locks_count--;
			}
		}
		while (gb_held_locks_hi > 0 &&
		       !gb_held_locks[gb_held_locks_hi - 1].lock)
			gb_held_locks_hi--;
		spin_unlock_irqrestore(&gb_held_locks_lock, flags);

		if (n == 0)
			break;
		for (i = 0; i < (int)n; i++)
			gb_held_lock_force_unlock(batch[i].lock, batch[i].kind);
		total_released += n;
		if (n < ARRAY_SIZE(batch))
			break;
	}
	if (total_released > 0 && task == current)
		gb_ps_lower_current_irql(PASSIVE_LEVEL);
}

void gb_held_locks_reset(void)
{
	unsigned long flags;

	spin_lock_irqsave(&gb_held_locks_lock, flags);
	memset(gb_held_locks, 0, sizeof(gb_held_locks));
	gb_held_locks_count = 0;
	gb_held_locks_hi = 0;
	spin_unlock_irqrestore(&gb_held_locks_lock, flags);
}

void gb_maybe_terminate_stopping_kthread(NTSTATUS status)
{
	if (status != STATUS_ALERTED && !gb_ke_is_unloading() &&
	    !gb_w32_current_aborted())
		return;
	if ((current->flags & PF_KTHREAD) &&
	    (kthread_should_stop() || gb_ke_is_unloading() ||
	     gb_w32_current_aborted())) {
		gb_held_locks_release_task(current);
		if (gb_nt_thread_driver() || strncmp(current->comm, "gb_nt_sys", 9) == 0)
			nt_PsTerminateSystemThread(STATUS_SUCCESS);
		gb_win64_try_bugcheck_unwind((u64)(u32)STATUS_PROCESS_IS_TERMINATING);
	}
}

static void NTAPI nt_KeInitializeSpinLock(KSPIN_LOCK *lock)
{
	if (lock)
		*lock = 0;
}

static KIRQL NTAPI nt_KeAcquireSpinLockRaiseToDpc(KSPIN_LOCK *lock)
{
	KIRQL old = nt_KfRaiseIrql(DISPATCH_LEVEL);
	u32 spins = 0;

	if (!lock)
		return old;
	while (__sync_lock_test_and_set(lock, 1)) {
		if (gb_nt_lock_should_abort()) {
			nt_KeLowerIrql(old);
			gb_maybe_terminate_stopping_kthread(STATUS_ALERTED);
			return old;
		}
		if (!in_atomic() && (++spins & 0x3FFU) == 0)
			cond_resched();
		else
			cpu_relax();
	}
	gb_held_lock_record(lock, GB_HLOCK_KSPIN);
	return old;
}

static void NTAPI nt_KeReleaseSpinLock(KSPIN_LOCK *lock, KIRQL old_irql)
{
	if (lock) {
		gb_held_lock_unrecord(lock, GB_HLOCK_KSPIN);
		__sync_lock_release(lock);
	}
	nt_KeLowerIrql(old_irql);
}

KIRQL gb_nt_lock(KSPIN_LOCK *lock)
{
	return nt_KeAcquireSpinLockRaiseToDpc(lock);
}

void gb_nt_unlock(KSPIN_LOCK *lock, KIRQL old)
{
	nt_KeReleaseSpinLock(lock, old);
}

static void NTAPI nt_KeAcquireSpinLockAtDpcLevel(KSPIN_LOCK *lock)
{
	u32 spins = 0;

	if (!lock)
		return;
	while (__sync_lock_test_and_set(lock, 1)) {
		if (gb_nt_lock_should_abort()) {
			gb_maybe_terminate_stopping_kthread(STATUS_ALERTED);
			return;
		}
		if (!in_atomic() && (++spins & 0x3FFU) == 0)
			cond_resched();
		else
			cpu_relax();
	}
	gb_held_lock_record(lock, GB_HLOCK_KSPIN);
}

static void NTAPI nt_KeReleaseSpinLockFromDpcLevel(KSPIN_LOCK *lock)
{
	if (lock) {
		gb_held_lock_unrecord(lock, GB_HLOCK_KSPIN);
		__sync_lock_release(lock);
	}
}

static void NTAPI nt_KeAcquireInStackQueuedSpinLock(KSPIN_LOCK *lock,
						    PKLOCK_QUEUE_HANDLE handle)
{
	KIRQL old = nt_KeAcquireSpinLockRaiseToDpc(lock);

	if (handle) {
		handle->LockQueueNext = NULL;
		handle->LockQueueLock = lock;
		handle->OldIrql = old;
	}
}

static void NTAPI nt_KeReleaseInStackQueuedSpinLock(PKLOCK_QUEUE_HANDLE handle)
{
	if (!handle)
		return;
	nt_KeReleaseSpinLock(handle->LockQueueLock, handle->OldIrql);
}

static void NTAPI nt_KeEnterCriticalRegion(void)
{
	PETHREAD t = gb_ps_current_thread();

	if (t) {
		s16 *p = (s16 *)gb_ps_field(t, gb_ps_layout.kthread_kernel_apc_disable);

		WRITE_ONCE(*p, (s16)(READ_ONCE(*p) - 1));
	}
}

static void NTAPI nt_KeLeaveCriticalRegion(void)
{
	PETHREAD t = gb_ps_current_thread();

	if (t) {
		s16 *p = (s16 *)gb_ps_field(t, gb_ps_layout.kthread_kernel_apc_disable);

		WRITE_ONCE(*p, (s16)(READ_ONCE(*p) + 1));
	}
}

static void NTAPI nt_KeEnterGuardedRegion(void)
{
	PETHREAD t = gb_ps_current_thread();

	if (t) {
		s16 *p = (s16 *)gb_ps_field(t, gb_ps_layout.kthread_special_apc_disable);

		WRITE_ONCE(*p, (s16)(READ_ONCE(*p) - 1));
	}
}

static void NTAPI nt_KeLeaveGuardedRegion(void)
{
	PETHREAD t = gb_ps_current_thread();

	if (t) {
		s16 *p = (s16 *)gb_ps_field(t, gb_ps_layout.kthread_special_apc_disable);

		WRITE_ONCE(*p, (s16)(READ_ONCE(*p) + 1));
	}
}

static void NTAPI nt_ExInitializeFastMutex(PFAST_MUTEX fm)
{
	if (!fm)
		return;
	memset(fm, 0, sizeof(*fm));
	fm->Count = 1;
}

static void NTAPI nt_ExAcquireFastMutex(PFAST_MUTEX fm)
{
	if (!fm)
		return;
	while (!__sync_bool_compare_and_swap(&fm->Count, 1, 0)) {
		if (gb_nt_lock_should_abort()) {
			gb_maybe_terminate_stopping_kthread(STATUS_ALERTED);
			return;
		}
		if (in_atomic())
			cpu_relax();
		else
			usleep_range(50, 150);
	}
	fm->Owner = gb_ps_current_thread();
	fm->OldIrql = nt_KfRaiseIrql(APC_LEVEL);
}

static void NTAPI nt_ExReleaseFastMutex(PFAST_MUTEX fm)
{
	KIRQL old;

	if (!fm)
		return;
	old = (KIRQL)fm->OldIrql;
	fm->Owner = NULL;
	__sync_lock_test_and_set(&fm->Count, 1);
	nt_KeLowerIrql(old);
}

/* ERESOURCE backed by real Linux struct rw_semaphore */
static struct gb_eresource_entry *gb_eres_find_locked(PERESOURCE res)
{
	struct gb_eresource_entry *ent;

	list_for_each_entry(ent, &gb_eresources, list) {
		if (ent->res == res)
			return ent;
	}
	return NULL;
}

static u64 gb_eres_current_owner(void)
{
	PVOID thr = gb_ps_current_thread();

	return thr ? (u64)(uintptr_t)thr : (u64)(uintptr_t)current;
}

static struct gb_eresource_entry *gb_eres_get_or_init(PERESOURCE res)
{
	struct gb_eresource_entry *ent;
	unsigned long flags;

	spin_lock_irqsave(&gb_eres_lock, flags);
	ent = gb_eres_find_locked(res);
	spin_unlock_irqrestore(&gb_eres_lock, flags);
	if (ent)
		return ent;

	ent = kzalloc(sizeof(*ent), in_atomic() ? GFP_ATOMIC : GFP_KERNEL);
	if (!ent)
		return NULL;
	ent->owner = gb_current_driver();
	ent->res = res;
	spin_lock_init(&ent->lock);
	init_waitqueue_head(&ent->wq);
	INIT_LIST_HEAD(&ent->shared);

	spin_lock_irqsave(&gb_eres_lock, flags);
	{
		struct gb_eresource_entry *dup = gb_eres_find_locked(res);

		if (dup) {
			spin_unlock_irqrestore(&gb_eres_lock, flags);
			kfree(ent);
			return dup;
		}
		list_add_tail(&ent->list, &gb_eresources);
	}
	spin_unlock_irqrestore(&gb_eres_lock, flags);
	return ent;
}

static struct gb_eres_shared_slot *gb_eres_find_shared_locked(struct gb_eresource_entry *ent,
							      u64 owner)
{
	struct gb_eres_shared_slot *slot;

	list_for_each_entry(slot, &ent->shared, node)
		if (slot->owner == owner)
			return slot;
	return NULL;
}

static bool gb_eres_add_shared_locked(struct gb_eresource_entry *ent, u64 owner, u32 delta)
{
	struct gb_eres_shared_slot *slot = gb_eres_find_shared_locked(ent, owner);

	if (!slot) {
		slot = !ent->first_reader.count ? &ent->first_reader :
			kzalloc(sizeof(*slot), GFP_ATOMIC);
		if (!slot)
			return false;
		slot->owner = owner;
		list_add(&slot->node, &ent->shared);
	}
	slot->count += delta;
	ent->total_shared += delta;
	return true;
}

static void gb_eres_drop_reader(struct gb_eresource_entry *ent,
			       struct gb_eres_shared_slot *slot)
{
	list_del(&slot->node);
	ent->total_shared -= slot->count;
	slot->count = 0;
	if (slot != &ent->first_reader)
		kfree(slot);
}

static void gb_eres_clear_readers(struct gb_eresource_entry *ent)
{
	struct gb_eres_shared_slot *slot, *tmp;

	list_for_each_entry_safe(slot, tmp, &ent->shared, node)
		gb_eres_drop_reader(ent, slot);
}

static bool gb_eres_abort_wait(void)
{
	return (current->flags & PF_KTHREAD) &&
	       (gb_w32_current_frame_aborted() || kthread_should_stop() || gb_ke_is_unloading());
}

void gb_eres_wake_waiters(void)
{
	struct gb_eresource_entry *ent;
	unsigned long flags;

	spin_lock_irqsave(&gb_eres_lock, flags);
	list_for_each_entry(ent, &gb_eresources, list)
		wake_up_all(&ent->wq);
	spin_unlock_irqrestore(&gb_eres_lock, flags);
}

static bool gb_eres_can_excl(struct gb_eresource_entry *ent)
{
	unsigned long flags;
	bool ok;

	spin_lock_irqsave(&ent->lock, flags);
	ok = (ent->excl_depth == 0 && ent->total_shared == 0);
	spin_unlock_irqrestore(&ent->lock, flags);
	return ok;
}

static bool gb_eres_can_shared(struct gb_eresource_entry *ent, bool wait_for_excl)
{
	unsigned long flags;
	bool ok;

	spin_lock_irqsave(&ent->lock, flags);
	ok = (ent->excl_depth == 0 && (!wait_for_excl || ent->waiters_excl == 0));
	spin_unlock_irqrestore(&ent->lock, flags);
	return ok;
}

static NTSTATUS NTAPI nt_ExInitializeResourceLite(PERESOURCE res)
{
	if (!res)
		return STATUS_INVALID_PARAMETER;
	memset(res, 0, sizeof(*res));
	return gb_eres_get_or_init(res) ? STATUS_SUCCESS : STATUS_INSUFFICIENT_RESOURCES;
}

static NTSTATUS NTAPI nt_ExReinitializeResourceLite(PERESOURCE res)
{
	struct gb_eresource_entry *ent;
	unsigned long flags;

	if (!res)
		return STATUS_INVALID_PARAMETER;
	memset(res, 0, sizeof(*res));
	ent = gb_eres_get_or_init(res);
	if (!ent)
		return STATUS_INSUFFICIENT_RESOURCES;
	spin_lock_irqsave(&ent->lock, flags);
	ent->excl_owner = 0;
	ent->excl_task = NULL;
	ent->excl_depth = 0;
	gb_eres_clear_readers(ent);
	spin_unlock_irqrestore(&ent->lock, flags);
	wake_up_all(&ent->wq);
	return STATUS_SUCCESS;
}

static ULONG NTAPI nt_ExAcquireResourceExclusiveLite(PERESOURCE res, BOOLEAN wait)
{
	struct gb_eresource_entry *ent;
	unsigned long flags;
	u64 me;

	if (!res)
		return 0;
	ent = gb_eres_get_or_init(res);
	if (!ent)
		return 0;
	me = gb_eres_current_owner();

	spin_lock_irqsave(&ent->lock, flags);
	if (ent->excl_depth > 0 && ent->excl_owner == me) {
		ent->excl_depth++;
		res->ActiveCount = (SHORT)(ent->excl_depth + ent->total_shared);
		spin_unlock_irqrestore(&ent->lock, flags);
		return 1;
	}
	while (ent->excl_depth > 0 || ent->total_shared > 0) {
		long rc;

		if (!wait) {
			spin_unlock_irqrestore(&ent->lock, flags);
			return 0;
		}
		ent->waiters_excl++;
		spin_unlock_irqrestore(&ent->lock, flags);

		rc = wait_event_killable_timeout(ent->wq,
						 gb_eres_abort_wait() || gb_eres_can_excl(ent),
						 msecs_to_jiffies(5000));

		spin_lock_irqsave(&ent->lock, flags);
		if (ent->waiters_excl > 0)
			ent->waiters_excl--;
		if (rc < 0 || gb_eres_abort_wait()) {
			bool wake = !ent->waiters_excl && ent->waiters_shared;

			spin_unlock_irqrestore(&ent->lock, flags);
			if (wake)
				wake_up_all(&ent->wq);
			gb_maybe_terminate_stopping_kthread(STATUS_ALERTED);
			return 0;
		}
		if (rc == 0 && (ent->excl_depth > 0 || ent->total_shared > 0)) {
			pr_warn_ratelimited(
				"glassbone: ERESOURCE %p excl wait >5s pid=%d (excl=%#llx/pid=%d depth=%u shared=%u)\n",
				res, current->pid, ent->excl_owner,
				ent->excl_task ? ent->excl_task->pid : 0,
				ent->excl_depth, ent->total_shared);
		}
	}
	ent->excl_owner = me;
	ent->excl_task = current;
	ent->excl_depth = 1;
	res->ActiveCount = 1;
	spin_unlock_irqrestore(&ent->lock, flags);
	return 1;
}

static BOOLEAN gb_eres_acquire_shared(PERESOURCE res, BOOLEAN wait, bool wait_for_excl)
{
	struct gb_eresource_entry *ent;
	struct gb_eres_shared_slot *slot;
	unsigned long flags;
	u64 me;

	if (!res)
		return 0;
	ent = gb_eres_get_or_init(res);
	if (!ent)
		return 0;
	me = gb_eres_current_owner();

	spin_lock_irqsave(&ent->lock, flags);
	if (ent->excl_depth > 0 && ent->excl_owner == me) {
		ent->excl_depth++;
		res->ActiveCount = (SHORT)(ent->excl_depth + ent->total_shared);
		spin_unlock_irqrestore(&ent->lock, flags);
		return 1;
	}
	slot = gb_eres_find_shared_locked(ent, me);
	if (slot) {
		slot->count++;
		ent->total_shared++;
		res->ActiveCount = (SHORT)(ent->excl_depth + ent->total_shared);
		spin_unlock_irqrestore(&ent->lock, flags);
		return 1;
	}
	while (ent->excl_depth > 0 || (wait_for_excl && ent->waiters_excl > 0)) {
		long rc;

		if (!wait) {
			spin_unlock_irqrestore(&ent->lock, flags);
			return 0;
		}
		ent->waiters_shared++;
		spin_unlock_irqrestore(&ent->lock, flags);

		rc = wait_event_killable_timeout(ent->wq,
						 gb_eres_abort_wait() ||
						 gb_eres_can_shared(ent, wait_for_excl),
						 msecs_to_jiffies(5000));

		spin_lock_irqsave(&ent->lock, flags);
		if (ent->waiters_shared > 0)
			ent->waiters_shared--;
		if (rc < 0 || gb_eres_abort_wait()) {
			spin_unlock_irqrestore(&ent->lock, flags);
			gb_maybe_terminate_stopping_kthread(STATUS_ALERTED);
			return 0;
		}
		if (rc == 0 && ent->excl_depth > 0) {
			pr_warn_ratelimited(
				"glassbone: ERESOURCE %p shared wait >5s pid=%d (excl=%#llx/pid=%d depth=%u)\n",
				res, current->pid, ent->excl_owner,
				ent->excl_task ? ent->excl_task->pid : 0,
				ent->excl_depth);
		}
	}
	if (!gb_eres_add_shared_locked(ent, me, 1)) {
		spin_unlock_irqrestore(&ent->lock, flags);
		return 0;
	}
	res->ActiveCount = (SHORT)(ent->excl_depth + ent->total_shared);
	spin_unlock_irqrestore(&ent->lock, flags);
	return 1;
}

static ULONG NTAPI nt_ExAcquireResourceSharedLite(PERESOURCE res, BOOLEAN wait)
{
	return gb_eres_acquire_shared(res, wait, false);
}

static ULONG NTAPI nt_ExAcquireSharedWaitForExclusive(PERESOURCE res, BOOLEAN wait)
{
	return gb_eres_acquire_shared(res, wait, true);
}

static void NTAPI nt_ExReleaseResourceForThreadLite(PERESOURCE res, ULONG_PTR thread_id)
{
	struct gb_eresource_entry *ent;
	struct gb_eres_shared_slot *slot;
	unsigned long flags;
	u64 owner;
	bool wake = false;

	if (!res)
		return;
	spin_lock_irqsave(&gb_eres_lock, flags);
	ent = gb_eres_find_locked(res);
	spin_unlock_irqrestore(&gb_eres_lock, flags);
	if (!ent)
		return;

	owner = thread_id ? (u64)thread_id : gb_eres_current_owner();

	spin_lock_irqsave(&ent->lock, flags);
	if (ent->excl_depth > 0 && ent->excl_owner == owner) {
		ent->excl_depth--;
		if (ent->excl_depth == 0) {
			ent->excl_owner = 0;
			ent->excl_task = NULL;
			wake = true;
		}
	} else if ((slot = gb_eres_find_shared_locked(ent, owner)) != NULL) {
		if (slot->count == 1)
			gb_eres_drop_reader(ent, slot);
		else {
			slot->count--;
			ent->total_shared--;
		}
		if (ent->total_shared == 0)
			wake = true;
	} else {
		pr_debug("glassbone: ERESOURCE %p release while unlocked (owner=%#llx pid=%d)\n",
			 res, owner, current->pid);
	}
	res->ActiveCount = (SHORT)(ent->excl_depth + ent->total_shared);
	spin_unlock_irqrestore(&ent->lock, flags);
	if (wake)
		wake_up_all(&ent->wq);
}

static void NTAPI nt_ExReleaseResourceLite(PERESOURCE res)
{
	nt_ExReleaseResourceForThreadLite(res, 0);
}

static void NTAPI nt_ExSetResourceOwnerPointerEx(PERESOURCE res, PVOID owner_ptr, ULONG flags_in)
{
	struct gb_eresource_entry *ent;
	struct gb_eres_shared_slot *slot;
	unsigned long flags;
	u64 me, dst;

	(void)flags_in;
	if (!res || !owner_ptr)
		return;
	spin_lock_irqsave(&gb_eres_lock, flags);
	ent = gb_eres_find_locked(res);
	spin_unlock_irqrestore(&gb_eres_lock, flags);
	if (!ent)
		return;

	me = gb_eres_current_owner();
	dst = (u64)(uintptr_t)owner_ptr;
	spin_lock_irqsave(&ent->lock, flags);
	if (ent->excl_depth > 0 && ent->excl_owner == me) {
		ent->excl_owner = dst;
		ent->excl_task = NULL;
	} else if ((slot = gb_eres_find_shared_locked(ent, me)) != NULL) {
		struct gb_eres_shared_slot *other = gb_eres_find_shared_locked(ent, dst);

		if (other && other != slot) {
			other->count += slot->count;
			slot->count = 0;
			gb_eres_drop_reader(ent, slot);
		} else {
			slot->owner = dst;
		}
	}
	spin_unlock_irqrestore(&ent->lock, flags);
}

static void NTAPI nt_ExSetResourceOwnerPointer(PERESOURCE res, PVOID owner_ptr)
{
	nt_ExSetResourceOwnerPointerEx(res, owner_ptr, 0);
}

static ULONG NTAPI nt_ExGetExclusiveWaiterCount(PERESOURCE res)
{
	struct gb_eresource_entry *ent;
	unsigned long flags;
	ULONG cnt = 0;

	if (!res)
		return 0;
	spin_lock_irqsave(&gb_eres_lock, flags);
	ent = gb_eres_find_locked(res);
	if (ent)
		cnt = READ_ONCE(ent->waiters_excl);
	spin_unlock_irqrestore(&gb_eres_lock, flags);
	return cnt;
}

static ULONG NTAPI nt_ExGetSharedWaiterCount(PERESOURCE res)
{
	struct gb_eresource_entry *ent;
	unsigned long flags;
	ULONG cnt = 0;

	if (!res)
		return 0;
	spin_lock_irqsave(&gb_eres_lock, flags);
	ent = gb_eres_find_locked(res);
	if (ent)
		cnt = READ_ONCE(ent->waiters_shared);
	spin_unlock_irqrestore(&gb_eres_lock, flags);
	return cnt;
}

void gb_eres_release_for_task(struct task_struct *task)
{
	struct gb_eresource_entry *ent;
	unsigned long flags, eflags;
	u64 me;

	if (!task)
		return;
	me = gb_eres_current_owner();
	spin_lock_irqsave(&gb_eres_lock, flags);
	list_for_each_entry(ent, &gb_eresources, list) {
		bool changed = false;

		spin_lock_irqsave(&ent->lock, eflags);
		if (ent->excl_depth > 0 &&
		    (ent->excl_task == task || ent->excl_owner == me)) {
			ent->excl_depth = 0;
			ent->excl_owner = 0;
			ent->excl_task = NULL;
			changed = true;
		}
		{
			struct gb_eres_shared_slot *slot = gb_eres_find_shared_locked(ent, me);

			if (slot) {
				gb_eres_drop_reader(ent, slot);
				changed = true;
			}
		}
		if (changed && ent->res)
			ent->res->ActiveCount = (SHORT)(ent->excl_depth + ent->total_shared);
		spin_unlock_irqrestore(&ent->lock, eflags);
		if (changed)
			wake_up_all(&ent->wq);
	}
	spin_unlock_irqrestore(&gb_eres_lock, flags);
}

void gb_eres_abandon_current(void)
{
	gb_eres_release_for_task(current);
	gb_held_locks_release_task(current);
}

static NTSTATUS NTAPI nt_ExDeleteResourceLite(PERESOURCE res)
{
	struct gb_eresource_entry *ent, *tmp;
	unsigned long flags;

	if (!res)
		return STATUS_INVALID_PARAMETER;

	spin_lock_irqsave(&gb_eres_lock, flags);
	list_for_each_entry_safe(ent, tmp, &gb_eresources, list) {
		if (ent->res == res) {
			list_del(&ent->list);
			spin_unlock_irqrestore(&gb_eres_lock, flags);
			gb_eres_clear_readers(ent);
			kfree(ent);
			return STATUS_SUCCESS;
		}
	}
	spin_unlock_irqrestore(&gb_eres_lock, flags);
	return STATUS_SUCCESS;
}

static void NTAPI nt_ExInitializePushLock(PEX_PUSH_LOCK push_lock)
{
	if (push_lock)
		*push_lock = 0;
}

static ULONG NTAPI nt_ExTryAcquirePushLockExclusiveEx(PEX_PUSH_LOCK push_lock, ULONG flags)
{
	(void)flags;
	if (!push_lock)
		return 0;
	return __sync_bool_compare_and_swap(push_lock, 0ULL, 1ULL) ? 1 : 0;
}

static void NTAPI nt_ExAcquirePushLockExclusiveEx(PEX_PUSH_LOCK push_lock, ULONG flags)
{
	u32 spins = 0;

	(void)flags;
	if (!push_lock)
		return;
	while (!__sync_bool_compare_and_swap(push_lock, 0ULL, 1ULL)) {
		if (++spins == 50) {
			void *ra = __builtin_return_address(0);
			u64 base = (u64)(uintptr_t)gb_host_find_image_base_for_ptr(ra);

			pr_warn("glassbone: ExAcquirePushLockExclusiveEx stall tid=%d lock=%px val=0x%llx caller=%px(img=%llx+0x%llx)\n",
				current->pid, push_lock, (u64)READ_ONCE(*push_lock),
				ra, base, base ? ((u64)(uintptr_t)ra - base) : 0ULL);
		}
		if (gb_nt_lock_should_abort()) {
			gb_maybe_terminate_stopping_kthread(STATUS_ALERTED);
			return;
		}
		if (in_atomic())
			cpu_relax();
		else
			schedule_timeout_killable(1);
	}
}

static void NTAPI nt_ExReleasePushLockExclusiveEx(PEX_PUSH_LOCK push_lock, ULONG flags)
{
	(void)flags;
	if (push_lock)
		__sync_lock_test_and_set(push_lock, 0ULL);
}

#define GB_PUSH_LOCK_TAG 0x4C507845U /* ExPL */

static void NTAPI nt_ExAcquirePushLockSharedEx(PEX_PUSH_LOCK push_lock, ULONG flags)
{
	u32 spins = 0;

	(void)flags;
	if (!push_lock)
		return;
	/*
	 * Authentic NT EX_PUSH_LOCK layout:
	 *   0                 = unlocked
	 *   0x1               = exclusive (LOCK=1, ShareCount=0)
	 *   (N * 0x10) | 0x1  = shared by N >= 1 readers (LOCK=1, ShareCount=N)
	 */
	for (;;) {
		ULONG_PTR cur = READ_ONCE(*push_lock);

		if (cur == 0ULL) {
			if (__sync_bool_compare_and_swap(push_lock, 0ULL, 0x11ULL))
				return;
			continue;
		}
		if ((cur & ~0xFULL) != 0ULL && (cur & 0x2ULL) == 0ULL) {
			ULONG_PTR next = (cur + 0x10ULL) | 1ULL;

			if (__sync_bool_compare_and_swap(push_lock, cur, next))
				return;
			continue;
		}
		if (++spins == 50) {
			void *ra = __builtin_return_address(0);
			u64 base = (u64)(uintptr_t)gb_host_find_image_base_for_ptr(ra);

			pr_warn("glassbone: ExAcquirePushLockSharedEx stall tid=%d lock=%px val=0x%llx caller=%px(img=%llx+0x%llx)\n",
				current->pid, push_lock, (u64)cur,
				ra, base, base ? ((u64)(uintptr_t)ra - base) : 0ULL);
		}
		if (gb_nt_lock_should_abort()) {
			gb_maybe_terminate_stopping_kthread(STATUS_ALERTED);
			return;
		}
		if (in_atomic())
			cpu_relax();
		else
			schedule_timeout_killable(1);
	}
}

static void NTAPI nt_ExReleasePushLockSharedEx(PEX_PUSH_LOCK push_lock, ULONG flags)
{
	(void)flags;
	if (!push_lock)
		return;
	for (;;) {
		ULONG_PTR cur = READ_ONCE(*push_lock);
		ULONG_PTR share = cur & ~0xFULL;
		ULONG_PTR next;

		if (cur == 0ULL)
			return;
		if (share > 0x10ULL)
			next = (cur - 0x10ULL) | 1ULL;
		else
			next = 0ULL;
		if (__sync_bool_compare_and_swap(push_lock, cur, next))
			return;
	}
}

/* On Windows such a lock has a part for each processor. Here one part serves all of them. */
static PEX_PUSH_LOCK NTAPI nt_ExAllocateCacheAwarePushLock(void)
{
	return gb_nt_pool_alloc(sizeof(EX_PUSH_LOCK), GB_PUSH_LOCK_TAG, true);
}

static void NTAPI nt_ExFreeCacheAwarePushLock(PEX_PUSH_LOCK lock)
{
	gb_nt_pool_free(lock);
}

static void NTAPI nt_ExAcquireCacheAwarePushLockExclusive(PEX_PUSH_LOCK lock)
{
	nt_ExAcquirePushLockExclusiveEx(lock, 0);
}

static void NTAPI nt_ExReleaseCacheAwarePushLockExclusive(PEX_PUSH_LOCK lock)
{
	nt_ExReleasePushLockExclusiveEx(lock, 0);
}

/* Returns the part that is to be released. */
static PEX_PUSH_LOCK NTAPI nt_ExAcquireCacheAwarePushLockSharedEx(PEX_PUSH_LOCK lock, ULONG flags)
{
	nt_ExAcquirePushLockSharedEx(lock, flags);
	return lock;
}

/* Rundown protection: bit 0 = rundown active, bits [63:1] = ref count */
static void NTAPI nt_ExInitializeRundownProtection(PEX_RUNDOWN_REF ref)
{
	if (ref)
		ref->Count = 0;
}

static void NTAPI nt_ExReInitializeRundownProtection(PEX_RUNDOWN_REF ref)
{
	if (ref)
		__sync_lock_test_and_set(&ref->Count, 0);
}

static ULONG NTAPI nt_ExAcquireRundownProtection(PEX_RUNDOWN_REF ref)
{
	if (!ref)
		return 0;
	for (;;) {
		ULONG_PTR cur = READ_ONCE(ref->Count);

		if (cur & 1ULL)
			return 0;
		if (__sync_bool_compare_and_swap(&ref->Count, cur, cur + 2ULL))
			return 1;
	}
}

static void NTAPI nt_ExReleaseRundownProtection(PEX_RUNDOWN_REF ref)
{
	if (!ref)
		return;
	for (;;) {
		ULONG_PTR cur = READ_ONCE(ref->Count);

		if ((cur & ~1ULL) == 0)
			return;
		if (__sync_bool_compare_and_swap(&ref->Count, cur, cur - 2ULL))
			return;
	}
}

static void NTAPI nt_ExWaitForRundownProtectionRelease(PEX_RUNDOWN_REF ref)
{
	if (!ref)
		return;
	__sync_fetch_and_or(&ref->Count, 1ULL);
	while ((READ_ONCE(ref->Count) & ~1ULL) != 0) {
		if (gb_nt_lock_should_abort()) {
			gb_maybe_terminate_stopping_kthread(STATUS_ALERTED);
			return;
		}
		if (in_atomic())
			cpu_relax();
		else
			usleep_range(50, 200);
	}
}

static void NTAPI nt_ExRundownCompleted(PEX_RUNDOWN_REF ref)
{
	if (ref)
		__sync_lock_test_and_set(&ref->Count, 1ULL);
}

/* Reader-writer EX_SPIN_LOCK: -1 = exclusive writer, >0 = reader count, 0 = unlocked */
static bool gb_ex_acquire_spinlock_excl(PEX_SPIN_LOCK lock)
{
	u32 spins = 0;

	if (!lock)
		return true;
	while (!__sync_bool_compare_and_swap(lock, 0, -1)) {
		if (gb_nt_lock_should_abort())
			return false;
		if (!in_atomic() && (++spins & 0x3FFU) == 0)
			cond_resched();
		else
			cpu_relax();
	}
	gb_held_lock_record(lock, GB_HLOCK_EXSPIN_EXCL);
	return true;
}

static void NTAPI nt_ExAcquireSpinLockExclusiveAtDpcLevel(PEX_SPIN_LOCK lock)
{
	if (!gb_ex_acquire_spinlock_excl(lock))
		gb_maybe_terminate_stopping_kthread(STATUS_ALERTED);
}

static void NTAPI nt_ExReleaseSpinLockExclusiveFromDpcLevel(PEX_SPIN_LOCK lock)
{
	if (lock) {
		gb_held_lock_unrecord(lock, GB_HLOCK_EXSPIN_EXCL);
		__sync_lock_test_and_set(lock, 0);
	}
}

static KIRQL NTAPI nt_ExAcquireSpinLockExclusive(PEX_SPIN_LOCK lock)
{
	KIRQL old = nt_KfRaiseIrql(DISPATCH_LEVEL);

	if (!gb_ex_acquire_spinlock_excl(lock)) {
		nt_KeLowerIrql(old);
		gb_maybe_terminate_stopping_kthread(STATUS_ALERTED);
	}
	return old;
}

static void NTAPI nt_ExReleaseSpinLockExclusive(PEX_SPIN_LOCK lock, KIRQL old_irql)
{
	nt_ExReleaseSpinLockExclusiveFromDpcLevel(lock);
	nt_KeLowerIrql(old_irql);
}

static bool gb_ex_acquire_spinlock_shared(PEX_SPIN_LOCK lock)
{
	u32 spins = 0;

	if (!lock)
		return true;
	for (;;) {
		LONG cur = READ_ONCE(*lock);

		if (cur >= 0 && __sync_bool_compare_and_swap(lock, cur, cur + 1)) {
			gb_held_lock_record(lock, GB_HLOCK_EXSPIN_SHARED);
			return true;
		}
		if (gb_nt_lock_should_abort())
			return false;
		if (!in_atomic() && (++spins & 0x3FFU) == 0)
			cond_resched();
		else
			cpu_relax();
	}
}

static void NTAPI nt_ExAcquireSpinLockSharedAtDpcLevel(PEX_SPIN_LOCK lock)
{
	if (!gb_ex_acquire_spinlock_shared(lock))
		gb_maybe_terminate_stopping_kthread(STATUS_ALERTED);
}

static void NTAPI nt_ExReleaseSpinLockSharedFromDpcLevel(PEX_SPIN_LOCK lock)
{
	if (!lock)
		return;
	gb_held_lock_unrecord(lock, GB_HLOCK_EXSPIN_SHARED);
	for (;;) {
		LONG cur = READ_ONCE(*lock);

		if (cur <= 0)
			return;
		if (__sync_bool_compare_and_swap(lock, cur, cur - 1))
			return;
	}
}

static KIRQL NTAPI nt_ExAcquireSpinLockShared(PEX_SPIN_LOCK lock)
{
	KIRQL old = nt_KfRaiseIrql(DISPATCH_LEVEL);

	if (!gb_ex_acquire_spinlock_shared(lock)) {
		nt_KeLowerIrql(old);
		gb_maybe_terminate_stopping_kthread(STATUS_ALERTED);
	}
	return old;
}

static void NTAPI nt_ExReleaseSpinLockShared(PEX_SPIN_LOCK lock, KIRQL old_irql)
{
	nt_ExReleaseSpinLockSharedFromDpcLevel(lock);
	nt_KeLowerIrql(old_irql);
}

/* FastMutexUnsafe & GuardedMutex */
static void NTAPI nt_ExAcquireFastMutexUnsafe(PFAST_MUTEX fm)
{
	if (!fm)
		return;
	while (!__sync_bool_compare_and_swap(&fm->Count, 1, 0)) {
		if (gb_nt_lock_should_abort()) {
			gb_maybe_terminate_stopping_kthread(STATUS_ALERTED);
			return;
		}
		if (in_atomic())
			cpu_relax();
		else
			usleep_range(50, 150);
	}
	fm->Owner = gb_ps_current_thread();
}

static void NTAPI nt_ExReleaseFastMutexUnsafe(PFAST_MUTEX fm)
{
	if (!fm)
		return;
	fm->Owner = NULL;
	__sync_lock_test_and_set(&fm->Count, 1);
}

static void NTAPI nt_KeInitializeGuardedMutex(PKGUARDED_MUTEX gm)
{
	nt_ExInitializeFastMutex(gm);
}

static void NTAPI nt_KeAcquireGuardedMutex(PKGUARDED_MUTEX gm)
{
	nt_ExAcquireFastMutex(gm);
}

static void NTAPI nt_KeReleaseGuardedMutex(PKGUARDED_MUTEX gm)
{
	nt_ExReleaseFastMutex(gm);
}

void NTAPI nt_IoAcquireCancelSpinLock(KIRQL *old_irql)
{
	KIRQL prev = nt_KfRaiseIrql(DISPATCH_LEVEL);

	spin_lock(&gb_cancel_spinlock);
	if (old_irql)
		*old_irql = prev;
}

void NTAPI nt_IoReleaseCancelSpinLock(KIRQL old_irql)
{
	spin_unlock(&gb_cancel_spinlock);
	nt_KeLowerIrql(old_irql);
}

static ULONG NTAPI nt_KeTryToAcquireGuardedMutex(PVOID gm)
{
	PFAST_MUTEX fm = (PFAST_MUTEX)gm;

	if (!fm)
		return 0;
	if (!__sync_bool_compare_and_swap(&fm->Count, 1, 0))
		return 0;
	fm->Owner = gb_ps_current_thread();
	fm->OldIrql = nt_KfRaiseIrql(APC_LEVEL);
	return 1;
}

static void NTAPI nt_ExAcquirePushLockExclusive(PULONG_PTR push_lock)
{
	nt_ExAcquirePushLockExclusiveEx(push_lock, 0);
}

static void NTAPI nt_ExReleasePushLockExclusive(PULONG_PTR push_lock)
{
	nt_ExReleasePushLockExclusiveEx(push_lock, 0);
}

static void NTAPI nt_ExAcquirePushLockShared(PULONG_PTR push_lock)
{
	nt_ExAcquirePushLockSharedEx(push_lock, 0);
}

static void NTAPI nt_ExReleasePushLockShared(PULONG_PTR push_lock)
{
	nt_ExReleasePushLockSharedEx(push_lock, 0);
}

static void NTAPI nt_ExfReleasePushLock(PULONG_PTR push_lock)
{
	/* Handles both exclusive (0x1 -> 0) and shared ((N*0x10)|1 -> ((N-1)*0x10)|1). */
	if (!push_lock)
		return;
	if (READ_ONCE(*push_lock) == 1ULL)
		nt_ExReleasePushLockExclusiveEx(push_lock, 0);
	else
		nt_ExReleasePushLockSharedEx(push_lock, 0);
}

static void NTAPI nt_ExfUnblockPushLock(PULONG_PTR push_lock, PVOID wait_block)
{
	(void)push_lock;
	(void)wait_block;
}

static void NTAPI nt_ExfTryToWakePushLock(PULONG_PTR push_lock)
{
	(void)push_lock;
}

static void NTAPI nt_ExInitializeRundownProtectionCacheAware(PVOID run_ref, SIZE_T size)
{
	if (run_ref && size > 0)
		memset(run_ref, 0, size);
}

static void NTAPI nt_ExConvertExclusiveToSharedLite(PVOID res)
{
	struct gb_eresource_entry *ent;
	unsigned long flags;
	u64 me;
	bool wake = false;

	if (!res)
		return;
	spin_lock_irqsave(&gb_eres_lock, flags);
	ent = gb_eres_find_locked((PERESOURCE)res);
	spin_unlock_irqrestore(&gb_eres_lock, flags);
	if (!ent)
		return;

	me = gb_eres_current_owner();
	spin_lock_irqsave(&ent->lock, flags);
	if (ent->excl_depth > 0 && ent->excl_owner == me) {
		u32 depth = ent->excl_depth;

		/* Conversion from exclusive always has the inline slot available. */
		if (WARN_ON_ONCE(!gb_eres_add_shared_locked(ent, me, depth))) {
			spin_unlock_irqrestore(&ent->lock, flags);
			return;
		}
		ent->excl_depth = 0;
		ent->excl_owner = 0;
		ent->excl_task = NULL;
		((PERESOURCE)res)->ActiveCount = (SHORT)ent->total_shared;
		wake = true;
	}
	spin_unlock_irqrestore(&ent->lock, flags);
	if (wake)
		wake_up_all(&ent->wq);
}

static ULONG NTAPI nt_ExIsResourceAcquiredExclusiveLite(PVOID res)
{
	struct gb_eresource_entry *ent;
	unsigned long flags;
	BOOLEAN held = 0;
	u64 me;

	if (!res)
		return 0;
	spin_lock_irqsave(&gb_eres_lock, flags);
	ent = gb_eres_find_locked((PERESOURCE)res);
	spin_unlock_irqrestore(&gb_eres_lock, flags);
	if (!ent)
		return 0;

	me = gb_eres_current_owner();
	spin_lock_irqsave(&ent->lock, flags);
	held = (ent->excl_depth > 0 && ent->excl_owner == me) ? 1 : 0;
	spin_unlock_irqrestore(&ent->lock, flags);
	return held;
}

static ULONG NTAPI nt_ExIsResourceAcquiredSharedLite(PVOID res)
{
	struct gb_eresource_entry *ent;
	struct gb_eres_shared_slot *slot;
	unsigned long flags;
	ULONG cnt = 0;
	u64 me;

	if (!res)
		return 0;
	spin_lock_irqsave(&gb_eres_lock, flags);
	ent = gb_eres_find_locked((PERESOURCE)res);
	spin_unlock_irqrestore(&gb_eres_lock, flags);
	if (!ent)
		return 0;

	me = gb_eres_current_owner();
	spin_lock_irqsave(&ent->lock, flags);
	if (ent->excl_depth > 0 && ent->excl_owner == me) {
		cnt = ent->excl_depth;
	} else {
		slot = gb_eres_find_shared_locked(ent, me);
		cnt = slot ? slot->count : 0;
	}
	spin_unlock_irqrestore(&ent->lock, flags);
	return cnt;
}

static PVOID NTAPI nt_ExEnterCriticalRegionAndAcquireResourceExclusive(PVOID res)
{
	nt_KeEnterCriticalRegion();
	nt_ExAcquireResourceExclusiveLite(res, 1);
	return (PVOID)(uintptr_t)gb_eres_current_owner();
}

static PVOID NTAPI nt_ExEnterCriticalRegionAndAcquireResourceShared(PVOID res)
{
	nt_KeEnterCriticalRegion();
	nt_ExAcquireResourceSharedLite(res, 1);
	return (PVOID)(uintptr_t)gb_eres_current_owner();
}

static PVOID NTAPI nt_ExEnterPriorityRegionAndAcquireResourceShared(PVOID res)
{
	nt_KeEnterCriticalRegion();
	nt_ExAcquireResourceSharedLite(res, 1);
	return (PVOID)(uintptr_t)gb_eres_current_owner();
}

static void NTAPI nt_ExReleaseResourceAndLeaveCriticalRegion(PVOID res)
{
	nt_ExReleaseResourceLite(res);
	nt_KeLeaveCriticalRegion();
}

static ULONG NTAPI nt_KeTryToAcquireSpinLockAtDpcLevel(PVOID lock)
{
	if (!lock)
		return 0;
	if (!__sync_bool_compare_and_swap((volatile ULONG_PTR *)lock, 0, 1))
		return 0;
	gb_held_lock_record(lock, GB_HLOCK_KSPIN);
	return 1;
}

static KIRQL NTAPI nt_KeAcquireInterruptSpinLock(PVOID interrupt)
{
	(void)interrupt;
	return 0;
}

static void NTAPI nt_KeReleaseInterruptSpinLock(PVOID interrupt, KIRQL old_irql)
{
	(void)interrupt;
	(void)old_irql;
}

static u8 gb_ps_loaded_module_res[128];

static ULONG NTAPI nt_KeTestSpinLock(PVOID lock)
{
	return (lock && *(volatile ULONG_PTR *)lock != 0) ? 0 : 1;
}

static ULONG NTAPI nt_ExTryAcquireSpinLockExclusiveAtDpcLevel(PVOID lock)
{
	PEX_SPIN_LOCK sl = (PEX_SPIN_LOCK)lock;

	if (!sl)
		return 0;
	if (!__sync_bool_compare_and_swap(sl, 0, -1))
		return 0;
	gb_held_lock_record(sl, GB_HLOCK_EXSPIN_EXCL);
	return 1;
}

static ULONG NTAPI nt_ExTryAcquireSpinLockSharedAtDpcLevel(PVOID lock)
{
	PEX_SPIN_LOCK sl = (PEX_SPIN_LOCK)lock;
	LONG cur;

	if (!sl)
		return 0;
	cur = READ_ONCE(*sl);
	if (cur < 0 || !__sync_bool_compare_and_swap(sl, cur, cur + 1))
		return 0;
	gb_held_lock_record(sl, GB_HLOCK_EXSPIN_SHARED);
	return 1;
}

static void NTAPI nt_ExInitializeAutoExpandPushLock(PVOID lock, ULONG flags)
{
	(void)flags;
	/* Windows x64 sizeof(EX_PUSH_LOCK_AUTO_EXPAND) == 0x10 (16 bytes) */
	if (lock)
		memset(lock, 0, 16);
}

static void NTAPI nt_ExCleanupAutoExpandPushLock(PVOID lock)
{
	(void)lock;
}

static ULONG_PTR NTAPI nt_ExAcquireAutoExpandPushLockExclusive(PVOID lock, ULONG flags)
{
	(void)flags;
	nt_ExAcquirePushLockExclusive((PULONG_PTR)lock);
	return 0;
}

static void NTAPI nt_ExReleaseAutoExpandPushLockExclusive(PVOID lock, ULONG_PTR cookie)
{
	(void)cookie;
	nt_ExReleasePushLockExclusive((PULONG_PTR)lock);
}

static ULONG_PTR NTAPI nt_ExAcquireAutoExpandPushLockShared(PVOID lock, ULONG flags)
{
	(void)flags;
	nt_ExAcquirePushLockShared((PULONG_PTR)lock);
	return (ULONG_PTR)lock;
}

static void NTAPI nt_ExReleaseAutoExpandPushLockShared(PVOID lock, ULONG_PTR cookie)
{
	PULONG_PTR target = (PULONG_PTR)(lock ? lock : (PVOID)cookie);

	nt_ExReleasePushLockShared(target);
}

void gb_eres_forget(struct gb_loaded_driver *drv)
{
	struct gb_eresource_entry *e, *next;
	unsigned long flags;

	spin_lock_irqsave(&gb_eres_lock, flags);
	list_for_each_entry_safe(e, next, &gb_eresources, list) {
		if (e->owner != drv)
			continue;
		list_del(&e->list);
		gb_eres_clear_readers(e);
		kfree(e);
	}
	spin_unlock_irqrestore(&gb_eres_lock, flags);
}

static const struct nt_export_entry exports[] = {
	{ "KeInitializeSpinLock", (void *)nt_KeInitializeSpinLock },
	{ "KeAcquireSpinLockRaiseToDpc", (void *)nt_KeAcquireSpinLockRaiseToDpc },
	{ "KeReleaseSpinLock", (void *)nt_KeReleaseSpinLock },
	{ "KeAcquireSpinLockAtDpcLevel", (void *)nt_KeAcquireSpinLockAtDpcLevel },
	{ "KeReleaseSpinLockFromDpcLevel", (void *)nt_KeReleaseSpinLockFromDpcLevel },
	{ "KeAcquireInStackQueuedSpinLock", (void *)nt_KeAcquireInStackQueuedSpinLock },
	{ "KeReleaseInStackQueuedSpinLock", (void *)nt_KeReleaseInStackQueuedSpinLock },
	{ "KeEnterCriticalRegion", (void *)nt_KeEnterCriticalRegion },
	{ "KeLeaveCriticalRegion", (void *)nt_KeLeaveCriticalRegion },
	{ "ExInitializeFastMutex", (void *)nt_ExInitializeFastMutex },
	{ "ExAcquireFastMutex", (void *)nt_ExAcquireFastMutex },
	{ "ExReleaseFastMutex", (void *)nt_ExReleaseFastMutex },
	{ "ExInitializeResourceLite", (void *)nt_ExInitializeResourceLite },
	{ "ExAcquireResourceExclusiveLite", (void *)nt_ExAcquireResourceExclusiveLite },
	{ "ExAcquireResourceSharedLite", (void *)nt_ExAcquireResourceSharedLite },
	{ "ExReleaseResourceLite", (void *)nt_ExReleaseResourceLite },
	{ "ExReleaseResourceForThreadLite", (void *)nt_ExReleaseResourceForThreadLite },
	{ "ExDeleteResourceLite", (void *)nt_ExDeleteResourceLite },
	{ "ExInitializePushLock", (void *)nt_ExInitializePushLock },
	{ "ExTryAcquirePushLockExclusiveEx", (void *)nt_ExTryAcquirePushLockExclusiveEx },
	{ "ExAcquirePushLockExclusiveEx", (void *)nt_ExAcquirePushLockExclusiveEx },
	{ "ExReleasePushLockExclusiveEx", (void *)nt_ExReleasePushLockExclusiveEx },
	{ "ExAcquirePushLockSharedEx", (void *)nt_ExAcquirePushLockSharedEx },
	{ "ExAllocateCacheAwarePushLock", (void *)nt_ExAllocateCacheAwarePushLock },
	{ "ExFreeCacheAwarePushLock", (void *)nt_ExFreeCacheAwarePushLock },
	{ "ExAcquireCacheAwarePushLockExclusive", (void *)nt_ExAcquireCacheAwarePushLockExclusive },
	{ "ExReleaseCacheAwarePushLockExclusive", (void *)nt_ExReleaseCacheAwarePushLockExclusive },
	{ "ExAcquireCacheAwarePushLockSharedEx", (void *)nt_ExAcquireCacheAwarePushLockSharedEx },
	{ "ExReleaseCacheAwarePushLockSharedEx", (void *)nt_ExReleasePushLockSharedEx },
	{ "ExReleasePushLockSharedEx", (void *)nt_ExReleasePushLockSharedEx },
	{ "ExInitializeRundownProtection", (void *)nt_ExInitializeRundownProtection },
	{ "ExReInitializeRundownProtection", (void *)nt_ExReInitializeRundownProtection },
	{ "ExAcquireRundownProtection", (void *)nt_ExAcquireRundownProtection },
	{ "ExReleaseRundownProtection", (void *)nt_ExReleaseRundownProtection },
	{ "ExWaitForRundownProtectionRelease", (void *)nt_ExWaitForRundownProtectionRelease },
	{ "ExRundownCompleted", (void *)nt_ExRundownCompleted },
	{ "ExAcquireSpinLockExclusive", (void *)nt_ExAcquireSpinLockExclusive },
	{ "ExReleaseSpinLockExclusive", (void *)nt_ExReleaseSpinLockExclusive },
	{ "ExAcquireSpinLockShared", (void *)nt_ExAcquireSpinLockShared },
	{ "ExReleaseSpinLockShared", (void *)nt_ExReleaseSpinLockShared },
	{ "ExAcquireSpinLockExclusiveAtDpcLevel", (void *)nt_ExAcquireSpinLockExclusiveAtDpcLevel },
	{ "ExReleaseSpinLockExclusiveFromDpcLevel", (void *)nt_ExReleaseSpinLockExclusiveFromDpcLevel },
	{ "ExAcquireSpinLockSharedAtDpcLevel", (void *)nt_ExAcquireSpinLockSharedAtDpcLevel },
	{ "ExReleaseSpinLockSharedFromDpcLevel", (void *)nt_ExReleaseSpinLockSharedFromDpcLevel },
	{ "ExAcquireFastMutexUnsafe", (void *)nt_ExAcquireFastMutexUnsafe },
	{ "ExReleaseFastMutexUnsafe", (void *)nt_ExReleaseFastMutexUnsafe },
	{ "KeInitializeGuardedMutex", (void *)nt_KeInitializeGuardedMutex },
	{ "KeAcquireGuardedMutex", (void *)nt_KeAcquireGuardedMutex },
	{ "KeReleaseGuardedMutex", (void *)nt_KeReleaseGuardedMutex },
	{ "IoAcquireCancelSpinLock", (void *)nt_IoAcquireCancelSpinLock },
	{ "IoReleaseCancelSpinLock", (void *)nt_IoReleaseCancelSpinLock },
	{ "KeEnterGuardedRegion", (void *)nt_KeEnterGuardedRegion },
	{ "KeLeaveGuardedRegion", (void *)nt_KeLeaveGuardedRegion },
	{ "KeTryToAcquireGuardedMutex", (void *)nt_KeTryToAcquireGuardedMutex },
	{ "ExTryToAcquireFastMutex", (void *)nt_KeTryToAcquireGuardedMutex },
	{ "ExAcquirePushLockExclusive", (void *)nt_ExAcquirePushLockExclusive },
	{ "ExReleasePushLockExclusive", (void *)nt_ExReleasePushLockExclusive },
	{ "ExAcquirePushLockShared", (void *)nt_ExAcquirePushLockShared },
	{ "ExReleasePushLockShared", (void *)nt_ExReleasePushLockShared },
	{ "ExfUnblockPushLock", (void *)nt_ExfUnblockPushLock },
	{ "ExfAcquirePushLockExclusive", (void *)nt_ExAcquirePushLockExclusive },
	{ "ExfAcquirePushLockShared", (void *)nt_ExAcquirePushLockShared },
	{ "ExfReleasePushLock", (void *)nt_ExfReleasePushLock },
	{ "ExfReleasePushLockExclusive", (void *)nt_ExReleasePushLockExclusive },
	{ "ExfReleasePushLockShared", (void *)nt_ExReleasePushLockShared },
	{ "ExfTryToWakePushLock", (void *)nt_ExfTryToWakePushLock },
	{ "ExfWaitForRundownProtectionRelease", (void *)nt_ExWaitForRundownProtectionRelease },
	{ "ExfAcquireRundownProtection", (void *)nt_ExAcquireRundownProtection },
	{ "ExfReleaseRundownProtection", (void *)nt_ExReleaseRundownProtection },
	{ "ExfReInitializeRundownProtection", (void *)nt_ExReInitializeRundownProtection },
	{ "ExfRundownCompleted", (void *)nt_ExRundownCompleted },
	{ "ExInitializeRundownProtectionCacheAware", (void *)nt_ExInitializeRundownProtectionCacheAware },
	{ "ExAcquireRundownProtectionCacheAware", (void *)nt_ExAcquireRundownProtection },
	{ "ExReleaseRundownProtectionCacheAware", (void *)nt_ExReleaseRundownProtection },
	{ "ExWaitForRundownProtectionReleaseCacheAware", (void *)nt_ExWaitForRundownProtectionRelease },
	{ "ExAcquireSharedStarveExclusive", (void *)nt_ExAcquireResourceSharedLite },
	{ "ExAcquireSharedWaitForExclusive", (void *)nt_ExAcquireSharedWaitForExclusive },
	{ "ExReinitializeResourceLite", (void *)nt_ExReinitializeResourceLite },
	{ "ExSetResourceOwnerPointer", (void *)nt_ExSetResourceOwnerPointer },
	{ "ExSetResourceOwnerPointerEx", (void *)nt_ExSetResourceOwnerPointerEx },
	{ "ExGetExclusiveWaiterCount", (void *)nt_ExGetExclusiveWaiterCount },
	{ "ExGetSharedWaiterCount", (void *)nt_ExGetSharedWaiterCount },
	{ "ExConvertExclusiveToSharedLite", (void *)nt_ExConvertExclusiveToSharedLite },
	{ "ExIsResourceAcquiredExclusiveLite", (void *)nt_ExIsResourceAcquiredExclusiveLite },
	{ "ExIsResourceAcquiredSharedLite", (void *)nt_ExIsResourceAcquiredSharedLite },
	{ "ExEnterCriticalRegionAndAcquireResourceExclusive", (void *)nt_ExEnterCriticalRegionAndAcquireResourceExclusive },
	{ "ExEnterCriticalRegionAndAcquireResourceShared", (void *)nt_ExEnterCriticalRegionAndAcquireResourceShared },
	{ "ExEnterPriorityRegionAndAcquireResourceShared", (void *)nt_ExEnterPriorityRegionAndAcquireResourceShared },
	{ "ExReleaseResourceAndLeaveCriticalRegion", (void *)nt_ExReleaseResourceAndLeaveCriticalRegion },
	{ "ExReleaseResourceAndLeavePriorityRegion", (void *)nt_ExReleaseResourceAndLeaveCriticalRegion },
	{ "KeAcquireInStackQueuedSpinLockAtDpcLevel", (void *)nt_KeAcquireInStackQueuedSpinLock },
	{ "KeReleaseInStackQueuedSpinLockFromDpcLevel", (void *)nt_KeReleaseInStackQueuedSpinLock },
	{ "KeTryToAcquireSpinLockAtDpcLevel", (void *)nt_KeTryToAcquireSpinLockAtDpcLevel },
	{ "KeAcquireGuardedMutexUnsafe", (void *)nt_KeAcquireGuardedMutex },
	{ "KeReleaseGuardedMutexUnsafe", (void *)nt_KeReleaseGuardedMutex },
	{ "KeAcquireInterruptSpinLock", (void *)nt_KeAcquireInterruptSpinLock },
	{ "KeReleaseInterruptSpinLock", (void *)nt_KeReleaseInterruptSpinLock },
	{ "PsLoadedModuleResource", (void *)gb_ps_loaded_module_res },
	{ "KeTestSpinLock", (void *)nt_KeTestSpinLock },
	{ "ExTryAcquireSpinLockExclusiveAtDpcLevel", (void *)nt_ExTryAcquireSpinLockExclusiveAtDpcLevel },
	{ "ExTryAcquireSpinLockSharedAtDpcLevel", (void *)nt_ExTryAcquireSpinLockSharedAtDpcLevel },
	{ "ExInitializeAutoExpandPushLock", (void *)nt_ExInitializeAutoExpandPushLock },
	{ "ExCleanupAutoExpandPushLock", (void *)nt_ExCleanupAutoExpandPushLock },
	{ "ExAcquireAutoExpandPushLockExclusive", (void *)nt_ExAcquireAutoExpandPushLockExclusive },
	{ "ExReleaseAutoExpandPushLockExclusive", (void *)nt_ExReleaseAutoExpandPushLockExclusive },
	{ "ExAcquireAutoExpandPushLockShared", (void *)nt_ExAcquireAutoExpandPushLockShared },
	{ "ExReleaseAutoExpandPushLockShared", (void *)nt_ExReleaseAutoExpandPushLockShared },
};

const struct gb_export_table gb_ex_lock_export_table = GB_EXPORT_TABLE(exports);
