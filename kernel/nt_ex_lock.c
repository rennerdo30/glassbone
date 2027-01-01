// SPDX-License-Identifier: GPL-2.0-only
/*
 * Locks: spin locks, fast and guarded mutexes, push locks, rundown protection. Resources are in nt_ex_resource.c.
 */
#include "nt_exports_internal.h"
#include "nt_ex_lock.h"
#include "nt_ke.h"

#include <linux/hash.h>
#include <linux/wait_bit.h>

/* ---- What a thread holds, for the case that its stack is thrown away ---- */

/* NULL when there was no memory for that place */
static struct gb_held_lock *place(struct gb_wfpu_thread *t, u32 i)
{
	if (i < GB_LOCKS_INSIDE)
		return &t->lock[i];
	i -= GB_LOCKS_INSIDE;
	return i < t->more_room ? &t->more[i] : NULL;
}

/* A driver may lock every object of a list: when somebody signs in, that is more than 32 of them. */
static void make_room(struct gb_wfpu_thread *t)
{
	const u32 room = max(2 * t->more_room, 2 * GB_LOCKS_INSIDE);
	struct gb_held_lock *more = krealloc_array(t->more, room, sizeof(*more), GFP_ATOMIC);

	if (!more) {
		pr_warn_once("glassbone: no memory to remember the locks of a driver\n");
		return;
	}
	t->more = more;
	t->more_room = room;
}

void gb_lock_taken(void *lock, enum gb_lock_kind kind)
{
	struct gb_wfpu_thread *t = in_interrupt() ? NULL : gb_ps_known_wfpu();
	struct gb_held_lock *held;

	if (!t)
		return;
	held = place(t, t->locks);
	if (!held) {
		make_room(t);
		held = place(t, t->locks);
	}
	if (held)
		*held = (struct gb_held_lock){ .lock = lock, .kind = kind };
	t->locks++;
}

/* Lets go of the empty places at the end. The others keep their numbers, because a guard remembers how many there were. */
static void drop_empty_places(struct gb_wfpu_thread *t)
{
	const struct gb_held_lock *held;

	while (t->locks) {
		held = place(t, t->locks - 1);
		if (held && held->kind != GB_LOCK_NONE)
			return;
		t->locks--;
	}
	kfree(t->more);
	t->more = NULL;
	t->more_room = 0;
}

void gb_lock_returned(void *lock, enum gb_lock_kind kind)
{
	struct gb_wfpu_thread *t = in_interrupt() ? NULL : gb_ps_known_wfpu();
	struct gb_held_lock *held;
	u32 i;

	if (!t)
		return;
	for (i = t->locks; i--;) {
		held = place(t, i);
		if (!held || held->lock != lock || held->kind != kind)
			continue;
		held->kind = GB_LOCK_NONE;
		break;
	}
	drop_empty_places(t);
}

u32 gb_locks_mark(void)
{
	const struct gb_wfpu_thread *t = gb_ps_known_wfpu();

	return t ? t->locks : 0;
}

static bool give_back(void *lock, enum gb_lock_kind kind);

bool gb_locks_abandon(u32 mark)
{
	struct gb_wfpu_thread *t = gb_ps_known_wfpu();
	struct gb_held_lock *at, held;
	bool any = false;

	while (t && t->locks > mark) {
		at = place(t, --t->locks);
		if (!at || at->kind == GB_LOCK_NONE)
			continue;
		held = *at;
		any |= give_back(held.lock, held.kind);
	}
	if (t)
		drop_empty_places(t);
	return any;
}

/* The memory goes away with a lock in it that was not given back. */
void gb_locks_forget_range(const void *base, size_t size)
{
	struct gb_wfpu_thread *t = in_interrupt() ? NULL : gb_ps_known_wfpu();
	struct gb_held_lock *held;
	u32 i;

	for (i = t ? t->locks : 0; i--;) {
		held = place(t, i);
		if (held && (unsigned long)held->lock - (unsigned long)base < size)
			held->kind = GB_LOCK_NONE;
	}
}

bool gb_lock_unwanted(void)
{
	return gb_call_must_end() || ((current->flags & PF_KTHREAD) && gb_ke_is_unloading());
}

void gb_maybe_terminate_stopping_kthread(NTSTATUS status)
{
	if (!gb_lock_unwanted())
		return;
	if (gb_in_system_thread())
		nt_PsTerminateSystemThread(STATUS_SUCCESS);
	gb_win64_try_bugcheck_unwind((u64)(u32)STATUS_PROCESS_IS_TERMINATING);
}

void gb_lock_leave(void)
{
	gb_maybe_terminate_stopping_kthread(STATUS_ALERTED);
}

#define LONG_WAIT_S 10U

void gb_lock_sleep(const void *lock)
{
	if (!schedule_timeout(LONG_WAIT_S * HZ) && !gb_serves_ended_session())
		pr_warn_ratelimited("glassbone: %s (%d) waits since %u s for the lock %px\n", current->comm, task_pid_nr(current),
				    LONG_WAIT_S, lock);
}

void gb_wait_for_word(u64 *word, u64 seen)
{
	if (in_atomic() || irqs_disabled())
		cpu_relax();
	else
		gb_lock_wait(word, READ_ONCE(*word) != seen);
	if (gb_lock_unwanted()) {
		gb_lock_leave();
		schedule_timeout_idle(1);
	}
}

/* ---- Spin locks ---- */

/*
 * Linux can take the processor away from the one that has the lock, also at DISPATCH_LEVEL (see nt_ke_dpc.c). So the others let it
 * have the processor from time to time.
 */
#define SPINS_BEFORE_YIELD 1024U
#define YIELDS_BEFORE_NAP  32U
#define NAP_US             50U

static void spin(u32 *spins)
{
	if (++*spins % SPINS_BEFORE_YIELD || in_atomic() || irqs_disabled()) {
		cpu_relax();
		return;
	}
	if (gb_lock_unwanted())
		gb_lock_leave();
	if (*spins < SPINS_BEFORE_YIELD * YIELDS_BEFORE_NAP)
		cond_resched();
	else
		usleep_range(NAP_US, 2 * NAP_US);
}

static void acquire_spin(KSPIN_LOCK *lock)
{
	u32 spins = 0;

	while (xchg(lock, 1))
		do
			spin(&spins);
		while (READ_ONCE(*lock));
	gb_lock_taken(lock, GB_LOCK_SPIN);
}

static void release_spin(KSPIN_LOCK *lock)
{
	gb_lock_returned(lock, GB_LOCK_SPIN);
	smp_store_release(lock, 0);
}

static void NTAPI nt_KeInitializeSpinLock(KSPIN_LOCK *lock)
{
	if (lock)
		*lock = 0;
}

static KIRQL NTAPI nt_KeAcquireSpinLockRaiseToDpc(KSPIN_LOCK *lock)
{
	const KIRQL old = nt_KfRaiseIrql(DISPATCH_LEVEL);

	if (lock)
		acquire_spin(lock);
	return old;
}

static void NTAPI nt_KeReleaseSpinLock(KSPIN_LOCK *lock, KIRQL old_irql)
{
	if (lock)
		release_spin(lock);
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
	if (lock)
		acquire_spin(lock);
}

static void NTAPI nt_KeReleaseSpinLockFromDpcLevel(KSPIN_LOCK *lock)
{
	if (lock)
		release_spin(lock);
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

void NTAPI nt_KeEnterCriticalRegion(void)
{
	PETHREAD t = gb_ps_current_thread();

	if (t) {
		s16 *p = (s16 *)gb_ps_field(t, gb_ps_layout.kthread_kernel_apc_disable);

		WRITE_ONCE(*p, (s16)(READ_ONCE(*p) - 1));
	}
}

void NTAPI nt_KeLeaveCriticalRegion(void)
{
	PETHREAD t = gb_ps_current_thread();

	if (t) {
		s16 *p = (s16 *)gb_ps_field(t, gb_ps_layout.kthread_kernel_apc_disable);

		WRITE_ONCE(*p, (s16)(READ_ONCE(*p) + 1));
		gb_ke_apc_point();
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
		gb_ke_apc_point();
	}
}

/* ---- Fast mutexes, which are also the guarded ones ---- */

static void NTAPI nt_ExInitializeFastMutex(PFAST_MUTEX fm)
{
	if (!fm)
		return;
	memset(fm, 0, sizeof(*fm));
	fm->Count = 1;
}

static bool try_fast_mutex(PFAST_MUTEX fm)
{
	if (cmpxchg(&fm->Count, 1, 0) != 1)
		return false;
	WRITE_ONCE(fm->Owner, gb_ps_current_thread());
	gb_lock_taken(fm, GB_LOCK_FAST_MUTEX);
	return true;
}

static void acquire_fast_mutex(PFAST_MUTEX fm)
{
	while (!try_fast_mutex(fm)) {
		if (in_atomic() || irqs_disabled()) {
			cpu_relax();
			continue;
		}
		if (gb_lock_opens_soon(READ_ONCE(fm->Count) == 1))
			continue;
		(void)xadd(&fm->Contention, 1); /* before it looks again; see release_fast_mutex() */
		gb_lock_wait_turn(fm, READ_ONCE(fm->Count) == 1);
		(void)xadd(&fm->Contention, -1);
		if (gb_lock_unwanted()) {
			wake_up_var(fm);
			gb_lock_leave();
			schedule_timeout_idle(1);
		}
	}
}

static void release_fast_mutex(PFAST_MUTEX fm)
{
	gb_lock_returned(fm, GB_LOCK_FAST_MUTEX);
	WRITE_ONCE(fm->Owner, NULL);
	(void)xchg(&fm->Count, 1);
	if (READ_ONCE(fm->Contention))
		wake_up_var(fm);
}

static void NTAPI nt_ExAcquireFastMutex(PFAST_MUTEX fm)
{
	if (!fm)
		return;
	acquire_fast_mutex(fm);
	fm->OldIrql = nt_KfRaiseIrql(APC_LEVEL);
}

static void NTAPI nt_ExReleaseFastMutex(PFAST_MUTEX fm)
{
	KIRQL old;

	if (!fm)
		return;
	old = (KIRQL)fm->OldIrql;
	release_fast_mutex(fm);
	nt_KeLowerIrql(old);
}

/*
 * ---- Push locks: one word ----
 *
 * Drivers have parts of these functions in their own code. The bits are those of Windows, so that such a part finds the lock free,
 * or calls the function here: with somebody waiting, the word is never what the short way expects.
 */
#define PUSH_LOCKED  1ULL
#define PUSH_WAITING 2ULL
#define PUSH_ONE     0x10ULL /* one of those that share it; without any, one has it alone */
#define PUSH_COUNT   (~0xFULL)

static bool try_push_exclusive(PEX_PUSH_LOCK lock)
{
	u64 now = READ_ONCE(*lock);

	while (!(now & PUSH_LOCKED))
		if (try_cmpxchg(lock, &now, now | PUSH_LOCKED))
			return true;
	return false;
}

static bool try_push_shared(PEX_PUSH_LOCK lock)
{
	u64 now = READ_ONCE(*lock);

	/* Those that wait go first, or a stream of readers would keep a writer out. */
	while (!(now & PUSH_LOCKED) || ((now & PUSH_COUNT) && !(now & PUSH_WAITING)))
		if (try_cmpxchg(lock, &now, (now + PUSH_ONE) | PUSH_LOCKED))
			return true;
	return false;
}

/* Until the lock is free, or somebody else has taken it after it was free */
static void wait_for_push_lock(PEX_PUSH_LOCK lock)
{
	u64 now = READ_ONCE(*lock);

	if (in_atomic() || irqs_disabled()) {
		cpu_relax();
		return;
	}
	if (gb_lock_opens_soon(!(READ_ONCE(*lock) & PUSH_LOCKED)))
		return;
	now = READ_ONCE(*lock);
	while (now & PUSH_LOCKED) {
		if (!(now & PUSH_WAITING) && !try_cmpxchg(lock, &now, now | PUSH_WAITING))
			continue;
		gb_lock_wait(lock, (READ_ONCE(*lock) & (PUSH_LOCKED | PUSH_WAITING)) != (PUSH_LOCKED | PUSH_WAITING));
		break;
	}
	if (gb_lock_unwanted()) {
		gb_lock_leave();
		schedule_timeout_idle(1);
	}
}

static void release_push_exclusive(PEX_PUSH_LOCK lock)
{
	gb_lock_returned(lock, GB_LOCK_PUSH_EXCLUSIVE);
	if (xchg(lock, 0) & PUSH_WAITING)
		wake_up_var(lock);
}

static void release_push_shared(PEX_PUSH_LOCK lock)
{
	u64 now = READ_ONCE(*lock), next;

	gb_lock_returned(lock, GB_LOCK_PUSH_SHARED);
	do {
		if (!(now & PUSH_COUNT))
			return;
		next = (now & PUSH_COUNT) > PUSH_ONE ? now - PUSH_ONE : 0;
	} while (!try_cmpxchg(lock, &now, next));
	if (!next && (now & PUSH_WAITING))
		wake_up_var(lock);
}

static void NTAPI nt_ExInitializePushLock(PEX_PUSH_LOCK push_lock)
{
	if (push_lock)
		*push_lock = 0;
}

static ULONG NTAPI nt_ExTryAcquirePushLockExclusiveEx(PEX_PUSH_LOCK push_lock, ULONG flags)
{
	(void)flags;
	if (!push_lock || !try_push_exclusive(push_lock))
		return 0;
	gb_lock_taken(push_lock, GB_LOCK_PUSH_EXCLUSIVE);
	return 1;
}

static ULONG NTAPI nt_ExTryAcquirePushLockSharedEx(PEX_PUSH_LOCK push_lock, ULONG flags)
{
	(void)flags;
	if (!push_lock || !try_push_shared(push_lock))
		return 0;
	gb_lock_taken(push_lock, GB_LOCK_PUSH_SHARED);
	return 1;
}

static ULONG NTAPI nt_ExTryConvertPushLockSharedToExclusiveEx(PEX_PUSH_LOCK push_lock, ULONG flags)
{
	u64 now;

	(void)flags;
	if (!push_lock)
		return 0;
	now = READ_ONCE(*push_lock);
	do
		if ((now & ~PUSH_WAITING) != (PUSH_ONE | PUSH_LOCKED))
			return 0;
	while (!try_cmpxchg(push_lock, &now, now - PUSH_ONE));
	gb_lock_returned(push_lock, GB_LOCK_PUSH_SHARED);
	gb_lock_taken(push_lock, GB_LOCK_PUSH_EXCLUSIVE);
	return 1;
}

void NTAPI nt_ExAcquirePushLockExclusiveEx(PEX_PUSH_LOCK push_lock, ULONG flags)
{
	(void)flags;
	if (!push_lock)
		return;
	while (!try_push_exclusive(push_lock))
		wait_for_push_lock(push_lock);
	gb_lock_taken(push_lock, GB_LOCK_PUSH_EXCLUSIVE);
}

void NTAPI nt_ExReleasePushLockExclusiveEx(PEX_PUSH_LOCK push_lock, ULONG flags)
{
	(void)flags;
	if (push_lock)
		release_push_exclusive(push_lock);
}

#define GB_PUSH_LOCK_TAG 0x4C507845U /* ExPL */

static void NTAPI nt_ExAcquirePushLockSharedEx(PEX_PUSH_LOCK push_lock, ULONG flags)
{
	(void)flags;
	if (!push_lock)
		return;
	while (!try_push_shared(push_lock))
		wait_for_push_lock(push_lock);
	gb_lock_taken(push_lock, GB_LOCK_PUSH_SHARED);
}

static void NTAPI nt_ExReleasePushLockSharedEx(PEX_PUSH_LOCK push_lock, ULONG flags)
{
	(void)flags;
	if (push_lock)
		release_push_shared(push_lock);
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

void gb_rundown_release(PEX_RUNDOWN_REF ref, u64 count)
{
	if (xadd(&ref->Count, -(count * 2)) - count * 2 == 1) /* the last one, and somebody waits */
		wake_up_var(ref);
}

static void NTAPI nt_ExReleaseRundownProtection(PEX_RUNDOWN_REF ref)
{
	if (ref)
		gb_rundown_release(ref, 1);
}

static void NTAPI nt_ExWaitForRundownProtectionRelease(PEX_RUNDOWN_REF ref)
{
	u64 now;

	if (!ref)
		return;
	(void)__sync_fetch_and_or(&ref->Count, 1ULL);
	while ((now = READ_ONCE(ref->Count)) != 1)
		gb_wait_for_word((u64 *)&ref->Count, now);
}

static void NTAPI nt_ExRundownCompleted(PEX_RUNDOWN_REF ref)
{
	if (ref)
		__sync_lock_test_and_set(&ref->Count, 1ULL);
}

static void gb_ex_acquire_spinlock_excl(PEX_SPIN_LOCK lock)
{
	u32 spins = 0;

	while (cmpxchg(lock, 0, -1))
		spin(&spins);
	gb_lock_taken(lock, GB_LOCK_EX_SPIN_EXCLUSIVE);
}

static void NTAPI nt_ExAcquireSpinLockExclusiveAtDpcLevel(PEX_SPIN_LOCK lock)
{
	if (lock)
		gb_ex_acquire_spinlock_excl(lock);
}

static void NTAPI nt_ExReleaseSpinLockExclusiveFromDpcLevel(PEX_SPIN_LOCK lock)
{
	if (!lock)
		return;
	gb_lock_returned(lock, GB_LOCK_EX_SPIN_EXCLUSIVE);
	smp_store_release(lock, 0);
}

static KIRQL NTAPI nt_ExAcquireSpinLockExclusive(PEX_SPIN_LOCK lock)
{
	const KIRQL old = nt_KfRaiseIrql(DISPATCH_LEVEL);

	nt_ExAcquireSpinLockExclusiveAtDpcLevel(lock);
	return old;
}

static void NTAPI nt_ExReleaseSpinLockExclusive(PEX_SPIN_LOCK lock, KIRQL old_irql)
{
	nt_ExReleaseSpinLockExclusiveFromDpcLevel(lock);
	nt_KeLowerIrql(old_irql);
}

static void gb_ex_acquire_spinlock_shared(PEX_SPIN_LOCK lock)
{
	LONG now = READ_ONCE(*lock);
	u32 spins = 0;

	while (now < 0 || !try_cmpxchg(lock, &now, now + 1)) {
		spin(&spins);
		now = READ_ONCE(*lock);
	}
	gb_lock_taken(lock, GB_LOCK_EX_SPIN_SHARED);
}

static void NTAPI nt_ExAcquireSpinLockSharedAtDpcLevel(PEX_SPIN_LOCK lock)
{
	if (lock)
		gb_ex_acquire_spinlock_shared(lock);
}

static void NTAPI nt_ExReleaseSpinLockSharedFromDpcLevel(PEX_SPIN_LOCK lock)
{
	LONG now;

	if (!lock)
		return;
	gb_lock_returned(lock, GB_LOCK_EX_SPIN_SHARED);
	now = READ_ONCE(*lock);
	while (now > 0 && !try_cmpxchg(lock, &now, now - 1))
		;
}

static KIRQL NTAPI nt_ExAcquireSpinLockShared(PEX_SPIN_LOCK lock)
{
	const KIRQL old = nt_KfRaiseIrql(DISPATCH_LEVEL);

	nt_ExAcquireSpinLockSharedAtDpcLevel(lock);
	return old;
}

static void NTAPI nt_ExReleaseSpinLockShared(PEX_SPIN_LOCK lock, KIRQL old_irql)
{
	nt_ExReleaseSpinLockSharedFromDpcLevel(lock);
	nt_KeLowerIrql(old_irql);
}

static void NTAPI nt_ExAcquireFastMutexUnsafe(PFAST_MUTEX fm)
{
	if (fm)
		acquire_fast_mutex(fm);
}

static void NTAPI nt_ExReleaseFastMutexUnsafe(PFAST_MUTEX fm)
{
	if (fm)
		release_fast_mutex(fm);
}

static void NTAPI nt_ExEnterCriticalRegionAndAcquireFastMutexUnsafe(PFAST_MUTEX fm)
{
	nt_KeEnterCriticalRegion();
	nt_ExAcquireFastMutexUnsafe(fm);
}

static void NTAPI nt_ExReleaseFastMutexUnsafeAndLeaveCriticalRegion(PFAST_MUTEX fm)
{
	nt_ExReleaseFastMutexUnsafe(fm);
	nt_KeLeaveCriticalRegion();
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

static KSPIN_LOCK cancel_lock;

void NTAPI nt_IoAcquireCancelSpinLock(KIRQL *old_irql)
{
	*old_irql = gb_nt_lock(&cancel_lock);
}

void NTAPI nt_IoReleaseCancelSpinLock(KIRQL old_irql)
{
	gb_nt_unlock(&cancel_lock, old_irql);
}

static ULONG NTAPI nt_KeTryToAcquireGuardedMutex(PFAST_MUTEX fm)
{
	if (!fm || !try_fast_mutex(fm))
		return 0;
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
	if (!push_lock)
		return;
	if (READ_ONCE(*push_lock) & PUSH_COUNT)
		release_push_shared(push_lock);
	else
		release_push_exclusive(push_lock);
}

static void NTAPI nt_ExReleasePushLockEx(PULONG_PTR push_lock, ULONG flags)
{
	(void)flags;
	nt_ExfReleasePushLock(push_lock);
}

static void NTAPI nt_ExfUnblockPushLock(PULONG_PTR push_lock, PVOID wait_block)
{
	(void)push_lock;
	(void)wait_block;
}

/*
 * A thread sleeps until a value in memory is another one, as WaitOnAddress does for programs. The lock is only the place where
 * the sleepers are found: whoever has changed the value calls ExUnblockOnAddressPushLockEx with it.
 */
#define ADDRESS_SLOTS 64U
static atomic_t address_calls[ADDRESS_SLOTS];

static atomic_t *calls_for(const void *lock)
{
	return &address_calls[hash_ptr(lock, ilog2(ADDRESS_SLOTS))];
}

static bool still_the_same(const void *address, const void *compare, SIZE_T bytes)
{
	switch (bytes) {
	case 1:
		return READ_ONCE(*(const u8 *)address) == *(const u8 *)compare;
	case 2:
		return READ_ONCE(*(const u16 *)address) == *(const u16 *)compare;
	case 4:
		return READ_ONCE(*(const u32 *)address) == *(const u32 *)compare;
	default:
		return READ_ONCE(*(const u64 *)address) == *(const u64 *)compare;
	}
}

static NTSTATUS NTAPI nt_ExBlockOnAddressPushLock(PEX_PUSH_LOCK lock, const void *address, const void *compare, SIZE_T bytes,
						  const LARGE_INTEGER *timeout)
{
	atomic_t *calls = calls_for(lock);
	const int before = atomic_read(calls);
	ktime_t deadline = KTIME_MAX;

	if (!lock || !address || !compare || (bytes != 1 && bytes != 2 && bytes != 4 && bytes != 8))
		return STATUS_INVALID_PARAMETER;
	smp_mb(); /* the count first, then the value */
	if (timeout && !gb_ke_compute_deadline(timeout->QuadPart, &deadline))
		return still_the_same(address, compare, bytes) ? STATUS_TIMEOUT : STATUS_SUCCESS;
	while (still_the_same(address, compare, bytes) && atomic_read(calls) == before && !gb_ke_is_unloading()) {
		const s64 left = ktime_to_ms(ktime_sub(deadline, ktime_get()));

		if (left <= 0)
			return STATUS_TIMEOUT;
		/* A second at most: the module may have to go. */
		wait_var_event_timeout(calls, !still_the_same(address, compare, bytes) || atomic_read(calls) != before,
				       msecs_to_jiffies(min_t(s64, left, MSEC_PER_SEC)));
	}
	return STATUS_SUCCESS;
}

static void NTAPI nt_ExUnblockOnAddressPushLockEx(PEX_PUSH_LOCK lock, PVOID address, ULONG flags)
{
	atomic_t *calls = calls_for(lock);

	atomic_inc(calls);
	smp_mb__after_atomic();
	wake_up_var(calls);
}

/* The driver has taken the lock's bit away itself and found that somebody waits. */
static void NTAPI nt_ExfTryToWakePushLock(PULONG_PTR push_lock)
{
	u64 now;

	if (!push_lock)
		return;
	now = READ_ONCE(*push_lock);
	while (!(now & PUSH_LOCKED) && (now & PUSH_WAITING))
		if (try_cmpxchg(push_lock, &now, 0))
			break;
	wake_up_var(push_lock);
}

static void NTAPI nt_ExInitializeRundownProtectionCacheAware(PVOID run_ref, SIZE_T size)
{
	if (run_ref && size > 0)
		memset(run_ref, 0, size);
}

static ULONG NTAPI nt_KeTryToAcquireSpinLockAtDpcLevel(KSPIN_LOCK *lock)
{
	if (!lock || cmpxchg(lock, 0, 1))
		return 0;
	gb_lock_taken(lock, GB_LOCK_SPIN);
	return 1;
}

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
	gb_lock_taken(sl, GB_LOCK_EX_SPIN_EXCLUSIVE);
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
	gb_lock_taken(sl, GB_LOCK_EX_SPIN_SHARED);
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

/* ---- Lists under a lock of the driver ---- */

static PLIST_ENTRY NTAPI nt_ExInterlockedInsertHeadList(PLIST_ENTRY head, PLIST_ENTRY entry, KSPIN_LOCK *lock)
{
	const KIRQL old = gb_nt_lock(lock);
	PLIST_ENTRY first = head->Flink;

	entry->Flink = first;
	entry->Blink = head;
	first->Blink = entry;
	head->Flink = entry;
	gb_nt_unlock(lock, old);
	return first == head ? NULL : first;
}

static PLIST_ENTRY NTAPI nt_ExInterlockedInsertTailList(PLIST_ENTRY head, PLIST_ENTRY entry, KSPIN_LOCK *lock)
{
	const KIRQL old = gb_nt_lock(lock);
	PLIST_ENTRY last = head->Blink;

	entry->Flink = head;
	entry->Blink = last;
	last->Flink = entry;
	head->Blink = entry;
	gb_nt_unlock(lock, old);
	return last == head ? NULL : last;
}

static PLIST_ENTRY NTAPI nt_ExInterlockedRemoveHeadList(PLIST_ENTRY head, KSPIN_LOCK *lock)
{
	const KIRQL old = gb_nt_lock(lock);
	PLIST_ENTRY first = head->Flink;

	if (first != head) {
		head->Flink = first->Flink;
		first->Flink->Blink = head;
	}
	gb_nt_unlock(lock, old);
	return first == head ? NULL : first;
}

/* ---- The end of a stack that is thrown away ---- */

static bool give_back(void *lock, enum gb_lock_kind kind)
{
	switch (kind) {
	case GB_LOCK_SPIN:
		release_spin(lock);
		return true;
	case GB_LOCK_EX_SPIN_EXCLUSIVE:
		nt_ExReleaseSpinLockExclusiveFromDpcLevel(lock);
		return true;
	case GB_LOCK_EX_SPIN_SHARED:
		nt_ExReleaseSpinLockSharedFromDpcLevel(lock);
		return true;
	case GB_LOCK_FAST_MUTEX: {
		PFAST_MUTEX fm = lock;

		if (READ_ONCE(fm->Count) || READ_ONCE(fm->Owner) != gb_ps_current_thread())
			return false; /* another worker gave it back in the name of the same thread */
		release_fast_mutex(fm);
		return true;
	}
	case GB_LOCK_PUSH_EXCLUSIVE:
		release_push_exclusive(lock);
		return true;
	case GB_LOCK_PUSH_SHARED:
		release_push_shared(lock);
		return true;
	case GB_LOCK_RESOURCE:
	case GB_LOCK_FAST_RESOURCE:
		return gb_resource_abandon(lock, kind == GB_LOCK_FAST_RESOURCE);
	default:
		return false;
	}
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
	{ "ExBlockOnAddressPushLock", (void *)nt_ExBlockOnAddressPushLock },
	{ "ExUnblockOnAddressPushLockEx", (void *)nt_ExUnblockOnAddressPushLockEx },
	{ "ExfWaitForRundownProtectionRelease", (void *)nt_ExWaitForRundownProtectionRelease },
	{ "ExfAcquireRundownProtection", (void *)nt_ExAcquireRundownProtection },
	{ "ExfReleaseRundownProtection", (void *)nt_ExReleaseRundownProtection },
	{ "ExfReInitializeRundownProtection", (void *)nt_ExReInitializeRundownProtection },
	{ "ExfRundownCompleted", (void *)nt_ExRundownCompleted },
	{ "ExInitializeRundownProtectionCacheAware", (void *)nt_ExInitializeRundownProtectionCacheAware },
	{ "ExAcquireRundownProtectionCacheAware", (void *)nt_ExAcquireRundownProtection },
	{ "ExReleaseRundownProtectionCacheAware", (void *)nt_ExReleaseRundownProtection },
	{ "ExWaitForRundownProtectionReleaseCacheAware", (void *)nt_ExWaitForRundownProtectionRelease },
	{ "KeAcquireInStackQueuedSpinLockAtDpcLevel", (void *)nt_KeAcquireInStackQueuedSpinLock },
	{ "KeReleaseInStackQueuedSpinLockFromDpcLevel", (void *)nt_KeReleaseInStackQueuedSpinLock },
	{ "KeTryToAcquireSpinLockAtDpcLevel", (void *)nt_KeTryToAcquireSpinLockAtDpcLevel },
	{ "KeAcquireGuardedMutexUnsafe", (void *)nt_ExAcquireFastMutexUnsafe },
	{ "KeReleaseGuardedMutexUnsafe", (void *)nt_ExReleaseFastMutexUnsafe },
	{ "KeTestSpinLock", (void *)nt_KeTestSpinLock },
	{ "ExTryAcquireSpinLockExclusiveAtDpcLevel", (void *)nt_ExTryAcquireSpinLockExclusiveAtDpcLevel },
	{ "ExTryAcquireSpinLockSharedAtDpcLevel", (void *)nt_ExTryAcquireSpinLockSharedAtDpcLevel },
	{ "ExInitializeAutoExpandPushLock", (void *)nt_ExInitializeAutoExpandPushLock },
	{ "ExCleanupAutoExpandPushLock", (void *)nt_ExCleanupAutoExpandPushLock },
	{ "ExAcquireAutoExpandPushLockExclusive", (void *)nt_ExAcquireAutoExpandPushLockExclusive },
	{ "ExReleaseAutoExpandPushLockExclusive", (void *)nt_ExReleaseAutoExpandPushLockExclusive },
	{ "ExAcquireAutoExpandPushLockShared", (void *)nt_ExAcquireAutoExpandPushLockShared },
	{ "ExReleaseAutoExpandPushLockShared", (void *)nt_ExReleaseAutoExpandPushLockShared },
	{ "ExReleasePushLockEx", (void *)nt_ExReleasePushLockEx },
	{ "ExTryAcquirePushLockSharedEx", (void *)nt_ExTryAcquirePushLockSharedEx },
	{ "ExTryConvertPushLockSharedToExclusiveEx", (void *)nt_ExTryConvertPushLockSharedToExclusiveEx },
	{ "ExEnterCriticalRegionAndAcquireFastMutexUnsafe", (void *)nt_ExEnterCriticalRegionAndAcquireFastMutexUnsafe },
	{ "ExReleaseFastMutexUnsafeAndLeaveCriticalRegion", (void *)nt_ExReleaseFastMutexUnsafeAndLeaveCriticalRegion },
	{ "ExInterlockedInsertHeadList", (void *)nt_ExInterlockedInsertHeadList },
	{ "ExInterlockedInsertTailList", (void *)nt_ExInterlockedInsertTailList },
	{ "ExInterlockedRemoveHeadList", (void *)nt_ExInterlockedRemoveHeadList },
};

const struct gb_export_table gb_ex_lock_export_table = GB_EXPORT_TABLE(exports);
