// SPDX-License-Identifier: GPL-2.0-only
/*
 * The dispatcher of the glassbone NT kernel (docs/KERNEL.md, stage K2):
 * events, semaphores, mutants, timers, processes and threads, and the waits
 * on them.
 *
 * A single dispatcher spinlock serializes state changes and wait lists, so
 * WaitAll across multiple objects is atomic and lock-order-free. Waiting tasks
 * link their wait blocks onto each object's DISPATCHER_HEADER.WaitListHead and
 * sleep via schedule() / schedule_hrtimeout_range() until a signal satisfies
 * the wait and calls wake_up_process().
 */
#include <linux/kernel.h>
#include <linux/limits.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/ktime.h>
#include <linux/hrtimer.h>
#include <linux/kthread.h>
#include <linux/string.h>
#include <linux/atomic.h>
#include <linux/list.h>

#include "nt_ke.h"
#include "nt_iocp.h"
#include "nt_ps.h"
#include "nt_win32k_exports.h"
#include "driver_host.h"

struct gb_ke_io_apc {
	struct list_head node;
	PVOID            routine;
	PVOID            ctx;
	PIO_STATUS_BLOCK iosb;
	struct gb_driver_activity *activity;
};

/* 100 ns intervals between 1601-01-01 (NT epoch) and 1970-01-01 (Unix epoch) */
#define GB_KE_NT_EPOCH_BIAS_100NS 116444736000000000ULL
#define GB_KE_NS_PER_100NS        100ULL
/* Maximum relative sleep clamped safely inside ktime_t (~100 years) */
#define GB_KE_MAX_WAIT_NS         (100ULL * 365ULL * 86400ULL * NSEC_PER_SEC)
/* Inline wait blocks on stack before falling back to kmalloc */
#define GB_KE_INLINE_BLOCKS       4
/* Waits of drivers and of the kernel are idle time: no load, no "hung task" */
#define GB_KERNEL_WAIT_STATE      (TASK_KILLABLE | TASK_NOLOAD)

struct gb_ke_waiter;

struct gb_ke_wait_block {
	LIST_ENTRY           entry;
	struct gb_ke_waiter *waiter;
	DISPATCHER_HEADER   *object;
	u32                  index;
	bool                 linked;
};

struct gb_ke_waiter {
	struct list_head         active_node;
	struct task_struct      *task;
	PETHREAD                 thread;
	u32                      wait_type;
	u32                      count;
	KPROCESSOR_MODE          mode;
	bool                     alertable;
	bool                     satisfied;
	NTSTATUS                 status;
	struct gb_ke_wait_block *blocks;
};

static DEFINE_SPINLOCK(gb_ke_lock);
static LIST_HEAD(gb_ke_active_waiters);
static atomic_t gb_ke_unloading = ATOMIC_INIT(0);

/* ---- Windows LIST_ENTRY helpers ---- */

static inline void ke_list_init(LIST_ENTRY *head)
{
	head->Flink = head;
	head->Blink = head;
}

/*
 * Drivers may wait on zeroed memory they never initialized: both links are NULL then. One
 * NULL link means the address is no dispatcher object (any more); initializing it would
 * damage whoever owns the memory now.
 */
static inline bool ke_list_ensure(LIST_ENTRY *head)
{
	if (likely(head->Flink && head->Blink))
		return true;
	if (WARN_ONCE(head->Flink || head->Blink,
		      "glassbone: %s (%d) uses %px as a dispatcher object, which it is not\n",
		      current->comm, task_pid_nr(current),
		      container_of(head, DISPATCHER_HEADER, WaitListHead)))
		return false;
	ke_list_init(head);
	return true;
}

static inline bool ke_list_empty(const LIST_ENTRY *head)
{
	return !head->Flink || head->Flink == head;
}

static inline void ke_list_add_tail(LIST_ENTRY *head, LIST_ENTRY *entry)
{
	LIST_ENTRY *last;

	if (!ke_list_ensure(head)) {
		ke_list_init(entry);
		return;
	}
	last = head->Blink;
	entry->Flink = head;
	entry->Blink = last;
	last->Flink = entry;
	head->Blink = entry;
}

/*
 * RemoveEntryList. The lists hang on dispatcher objects in driver memory. When a driver
 * frees an object that still has a waiter, the neighbours belong to someone else by the
 * time the wait ends: Windows stops with KERNEL_SECURITY_CHECK_FAILURE, here the foreign
 * memory is left alone and the waiter is reported.
 */
static inline void ke_list_del(LIST_ENTRY *entry)
{
	if (entry->Flink && entry->Blink && entry->Flink != entry) {
		if (likely(READ_ONCE(entry->Flink->Blink) == entry &&
			   READ_ONCE(entry->Blink->Flink) == entry)) {
			entry->Blink->Flink = entry->Flink;
			entry->Flink->Blink = entry->Blink;
		} else {
			WARN_ONCE(1, "glassbone: %s (%d) was linked to a dispatcher object that is gone (%px)\n",
				  current->comm, task_pid_nr(current), entry->Flink);
		}
	}
	entry->Flink = entry;
	entry->Blink = entry;
}

/* ---- Dispatcher state predicates and consumption (gb_ke_lock held) ---- */

static bool ke_is_notification_type(u8 type)
{
	return type == NotificationEvent ||
	       type == TimerNotificationObject ||
	       type == ProcessObject ||
	       type == QueueObject ||
	       type == ThreadObject;
}

static bool ke_is_signaled_locked(DISPATCHER_HEADER *hdr, PETHREAD thread)
{
	if (hdr->Type == MutantObject) {
		PKMUTANT m = (PKMUTANT)hdr;

		if (hdr->SignalState > 0)
			return true;
		return thread && m->OwnerThread == thread && hdr->SignalState > INT_MIN;
	}
	return hdr->SignalState > 0;
}

static bool ke_mutant_limit_hit_locked(DISPATCHER_HEADER *hdr, PETHREAD thread)
{
	if (hdr->Type != MutantObject)
		return false;
	return hdr->SignalState == INT_MIN && thread && ((PKMUTANT)hdr)->OwnerThread == thread;
}

static void ke_consume_locked(DISPATCHER_HEADER *hdr, PETHREAD thread, bool *abandoned)
{
	switch (hdr->Type) {
	case SynchronizationEvent:
	case TimerSynchronizationObject:
		hdr->SignalState = 0;
		break;
	case SemaphoreObject:
		hdr->SignalState -= 1;
		break;
	case MutantObject: {
		PKMUTANT m = (PKMUTANT)hdr;

		if (hdr->SignalState > 0) {
			struct gb_ke_thread *kt = thread ? gb_ps_thread_ke(thread) : NULL;

			hdr->SignalState = 0;
			m->OwnerThread = thread;
			if (m->Abandoned) {
				*abandoned = true;
				m->Abandoned = 0;
			}
			ke_list_del(&m->MutantListEntry);
			if (kt)
				ke_list_add_tail(&kt->mutants, &m->MutantListEntry);
		} else {
			hdr->SignalState -= 1;
		}
		break;
	}
	default:
		/* NotificationEvent, TimerNotificationObject, ProcessObject, ThreadObject */
		break;
	}
}

/* A queued user APC ends an alertable user-mode wait and is due from then on. */
static bool ke_alerted_locked(struct gb_ke_thread *kt, KPROCESSOR_MODE mode, bool alertable)
{
	if (!kt || !alertable || mode != UserMode || list_empty(&kt->user_apcs))
		return false;
	kt->user_apc_pending = true;
	return true;
}

static void ke_unlink_waiter_locked(struct gb_ke_waiter *w)
{
	u32 i;

	for (i = 0; i < w->count; i++) {
		if (w->blocks[i].linked) {
			ke_list_del(&w->blocks[i].entry);
			w->blocks[i].linked = false;
		}
	}
}

/*
 * Walks `hdr->WaitListHead` in FIFO order and wakes every waiter whose wait is
 * now satisfied (KiWaitTest). Because WaitAny never links duplicate blocks on
 * the same object and WaitAll rejects duplicate objects, unlinking a satisfied
 * waiter cannot remove `next`.
 */
static void ke_satisfy_waiters_locked(DISPATCHER_HEADER *hdr)
{
	LIST_ENTRY *head = &hdr->WaitListHead;
	LIST_ENTRY *cur, *next;
	bool notify_all = ke_is_notification_type(hdr->Type);

	if (!ke_list_ensure(head))
		return;
	for (cur = head->Flink; cur != head; cur = next) {
		struct gb_ke_wait_block *wb = container_of(cur, struct gb_ke_wait_block, entry);
		struct gb_ke_waiter *w = wb->waiter;
		bool abandoned = false;

		next = cur->Flink;
		if (!notify_all && hdr->SignalState <= 0)
			break;
		if (w->satisfied)
			continue;

		if (w->wait_type == WaitAny) {
			if (!ke_is_signaled_locked(hdr, w->thread))
				continue;
			ke_consume_locked(hdr, w->thread, &abandoned);
			w->status = (NTSTATUS)((abandoned ? STATUS_ABANDONED_WAIT_0 : STATUS_WAIT_0) +
					       wb->index);
			w->satisfied = true;
			ke_unlink_waiter_locked(w);
			wake_up_process(w->task);
		} else {
			u32 j;
			bool all_ok = true;

			for (j = 0; j < w->count; j++) {
				if (!ke_is_signaled_locked(w->blocks[j].object, w->thread)) {
					all_ok = false;
					break;
				}
			}
			if (!all_ok)
				continue;
			for (j = 0; j < w->count; j++)
				ke_consume_locked(w->blocks[j].object, w->thread, &abandoned);
			w->status = abandoned ? STATUS_ABANDONED_WAIT_0 : STATUS_WAIT_0;
			w->satisfied = true;
			ke_unlink_waiter_locked(w);
			wake_up_process(w->task);
		}
	}
}

/* ---- Timeout conversion ---- */

/*
 * Converts an NT timeout (relative negative or absolute positive 100 ns) into a
 * monotonic ktime deadline. Returns false when the timeout is already elapsed.
 */
bool gb_ke_compute_deadline(s64 nt_timeout, ktime_t *out_deadline)
{
	u64 delta_100ns, delta_ns;

	if (nt_timeout == 0)
		return false;

	if (nt_timeout < 0) {
		/* Avoid signed overflow on S64_MIN */
		delta_100ns = (u64)(-(nt_timeout + 1)) + 1ULL;
	} else {
		u64 now_nt = ktime_get_real_ns() / GB_KE_NS_PER_100NS + GB_KE_NT_EPOCH_BIAS_100NS;

		if ((u64)nt_timeout <= now_nt)
			return false;
		delta_100ns = (u64)nt_timeout - now_nt;
	}

	if (delta_100ns > GB_KE_MAX_WAIT_NS / GB_KE_NS_PER_100NS)
		delta_ns = GB_KE_MAX_WAIT_NS;
	else
		delta_ns = delta_100ns * GB_KE_NS_PER_100NS;

	*out_deadline = ktime_add_ns(ktime_get(), delta_ns);
	return true;
}

/* ---- Public dispatcher API ---- */

int gb_ke_init(void)
{
	atomic_set(&gb_ke_unloading, 0);
	return 0;
}

void gb_ke_begin_unload(void)
{
	atomic_set(&gb_ke_unloading, 1);
	gb_ke_look_again();
}

/*
 * A driver's worker that is attached to a program of a session that is gone. dxgkrnl waits like this until a thread of
 * csrss.exe has switched the display. On a PC csrss.exe ends with the system. A thread that a driver made in the program
 * itself is something else: it waits for work, and would ask again at once.
 */
static bool ke_nobody_answers(PETHREAD thread)
{
	PEPROCESS process = thread && (current->flags & PF_KTHREAD) ? gb_ps_thread_apc_process(thread) : NULL;

	return process && process != gb_ps_system_process() && process != gb_ps_thread_process(thread) &&
	       gb_w32_session_is_silent(gb_ps_process_session_id(process));
}

void gb_ke_look_again(void)
{
	struct gb_ke_waiter *w;
	unsigned long flags;

	spin_lock_irqsave(&gb_ke_lock, flags);
	list_for_each_entry(w, &gb_ke_active_waiters, active_node) {
		if (w->mode == KernelMode && w->task)
			wake_up_process(w->task);
	}
	spin_unlock_irqrestore(&gb_ke_lock, flags);
}

bool gb_ke_is_unloading(void)
{
	return atomic_read(&gb_ke_unloading) != 0;
}

void gb_ke_exit(void)
{
}

void gb_ke_thread_init(struct gb_ke_thread *kt)
{
	if (!kt)
		return;
	ke_list_init(&kt->mutants);
	kt->waiter = NULL;
	kt->iocp_wait_task = NULL;
	INIT_LIST_HEAD(&kt->io_apcs);
	INIT_LIST_HEAD(&kt->user_apcs);
	kt->apcs_closed = false;
	kt->user_apc_pending = false;
	atomic_set(&kt->alerted_by_id, 0);
	rcuwait_init(&kt->alert_wait);
}

void gb_ke_initialize_event(PKEVENT event, u32 type, bool state)
{
	if (!event)
		return;
	memset(event, 0, sizeof(*event));
	event->Header.Type = (type == SynchronizationEvent) ? SynchronizationEvent : NotificationEvent;
	event->Header.Size = sizeof(*event) / sizeof(ULONG);
	event->Header.SignalState = state ? 1 : 0;
	ke_list_init(&event->Header.WaitListHead);
}

LONG gb_ke_set_event(PKEVENT event)
{
	unsigned long flags;
	LONG prev;

	if (!event)
		return 0;
	spin_lock_irqsave(&gb_ke_lock, flags);
	prev = event->Header.SignalState;
	event->Header.SignalState = 1;
	if (!prev || !ke_list_empty(&event->Header.WaitListHead))
		ke_satisfy_waiters_locked(&event->Header);
	spin_unlock_irqrestore(&gb_ke_lock, flags);
	gb_iocp_on_object_signaled(&event->Header);
	return prev;
}

LONG gb_ke_reset_event(PKEVENT event)
{
	unsigned long flags;
	LONG prev;

	if (!event)
		return 0;
	spin_lock_irqsave(&gb_ke_lock, flags);
	prev = event->Header.SignalState;
	event->Header.SignalState = 0;
	spin_unlock_irqrestore(&gb_ke_lock, flags);
	return prev;
}

LONG gb_ke_pulse_event(PKEVENT event)
{
	unsigned long flags;
	LONG prev;

	if (!event)
		return 0;
	spin_lock_irqsave(&gb_ke_lock, flags);
	prev = event->Header.SignalState;
	event->Header.SignalState = 1;
	ke_satisfy_waiters_locked(&event->Header);
	event->Header.SignalState = 0;
	spin_unlock_irqrestore(&gb_ke_lock, flags);
	return prev;
}

void gb_ke_initialize_semaphore(PKSEMAPHORE sem, LONG count, LONG limit)
{
	if (!sem)
		return;
	memset(sem, 0, sizeof(*sem));
	sem->Header.Type = SemaphoreObject;
	sem->Header.Size = sizeof(*sem) / sizeof(ULONG);
	sem->Header.SignalState = count;
	ke_list_init(&sem->Header.WaitListHead);
	sem->Limit = limit;
}

NTSTATUS gb_ke_release_semaphore(PKSEMAPHORE sem, LONG adjustment, LONG *previous)
{
	unsigned long flags;
	LONG prev;
	s64 next_count;

	if (!sem || adjustment <= 0)
		return STATUS_INVALID_PARAMETER;

	spin_lock_irqsave(&gb_ke_lock, flags);
	prev = sem->Header.SignalState;
	next_count = (s64)prev + (s64)adjustment;
	if (next_count > (s64)sem->Limit || next_count < (s64)prev) {
		spin_unlock_irqrestore(&gb_ke_lock, flags);
		return STATUS_SEMAPHORE_LIMIT_EXCEEDED;
	}
	sem->Header.SignalState = (LONG)next_count;
	if (previous)
		*previous = prev;
	if (prev == 0 || !ke_list_empty(&sem->Header.WaitListHead))
		ke_satisfy_waiters_locked(&sem->Header);
	spin_unlock_irqrestore(&gb_ke_lock, flags);
	gb_iocp_on_object_signaled(&sem->Header);
	return STATUS_SUCCESS;
}

void gb_ke_initialize_mutant(PKMUTANT mutant, bool owned)
{
	PETHREAD cur = owned ? gb_ps_current_thread() : NULL;
	unsigned long flags;

	if (!mutant)
		return;
	memset(mutant, 0, sizeof(*mutant));
	mutant->Header.Type = MutantObject;
	mutant->Header.Size = sizeof(*mutant) / sizeof(ULONG);
	ke_list_init(&mutant->Header.WaitListHead);
	ke_list_init(&mutant->MutantListEntry);

	if (owned && cur) {
		struct gb_ke_thread *kt = gb_ps_thread_ke(cur);

		spin_lock_irqsave(&gb_ke_lock, flags);
		mutant->Header.SignalState = 0;
		mutant->OwnerThread = cur;
		if (kt)
			ke_list_add_tail(&kt->mutants, &mutant->MutantListEntry);
		spin_unlock_irqrestore(&gb_ke_lock, flags);
	} else {
		mutant->Header.SignalState = 1;
	}
}

NTSTATUS gb_ke_release_mutant(PKMUTANT mutant, bool abandon, LONG *previous)
{
	PETHREAD cur = abandon ? NULL : gb_ps_current_thread();
	unsigned long flags;
	LONG prev;

	if (!mutant)
		return STATUS_INVALID_PARAMETER;

	spin_lock_irqsave(&gb_ke_lock, flags);
	prev = mutant->Header.SignalState;
	if (abandon) {
		if (previous)
			*previous = prev;
		if (mutant->OwnerThread) {
			ke_list_del(&mutant->MutantListEntry);
			mutant->OwnerThread = NULL;
			mutant->Abandoned = 1;
			mutant->Header.SignalState = 1;
			ke_satisfy_waiters_locked(&mutant->Header);
			spin_unlock_irqrestore(&gb_ke_lock, flags);
			gb_iocp_on_object_signaled(&mutant->Header);
			return STATUS_SUCCESS;
		}
		spin_unlock_irqrestore(&gb_ke_lock, flags);
		return STATUS_SUCCESS;
	}

	if (prev > 0 || !cur || mutant->OwnerThread != cur) {
		spin_unlock_irqrestore(&gb_ke_lock, flags);
		return STATUS_MUTANT_NOT_OWNED;
	}
	if (previous)
		*previous = prev;
	mutant->Header.SignalState = prev + 1;
	if (mutant->Header.SignalState == 1) {
		ke_list_del(&mutant->MutantListEntry);
		mutant->OwnerThread = NULL;
		ke_satisfy_waiters_locked(&mutant->Header);
		spin_unlock_irqrestore(&gb_ke_lock, flags);
		gb_iocp_on_object_signaled(&mutant->Header);
		return STATUS_SUCCESS;
	}
	spin_unlock_irqrestore(&gb_ke_lock, flags);
	return STATUS_SUCCESS;
}

PETHREAD gb_ke_mutant_owner(PKMUTANT mutant)
{
	unsigned long flags;
	PETHREAD owner;

	if (!mutant)
		return NULL;
	spin_lock_irqsave(&gb_ke_lock, flags);
	owner = mutant->OwnerThread;
	spin_unlock_irqrestore(&gb_ke_lock, flags);
	return owner;
}

void gb_ke_query_mutant(PKMUTANT mutant, LONG *count, bool *owned_by_caller, bool *abandoned)
{
	PETHREAD cur = gb_ps_current_thread();
	unsigned long flags;

	if (!mutant)
		return;
	spin_lock_irqsave(&gb_ke_lock, flags);
	if (count)
		*count = mutant->Header.SignalState;
	if (owned_by_caller)
		*owned_by_caller = cur && mutant->OwnerThread == cur;
	if (abandoned)
		*abandoned = mutant->Abandoned != 0;
	spin_unlock_irqrestore(&gb_ke_lock, flags);
}

void gb_ke_initialize_timer(PKTIMER timer, u32 type)
{
	if (!timer)
		return;
	memset(timer, 0, sizeof(*timer));
	timer->Header.Type = (type == 1 || type == TimerSynchronizationObject) ?
		TimerSynchronizationObject : TimerNotificationObject;
	timer->Header.Size = sizeof(*timer) / sizeof(ULONG);
	timer->Header.SignalState = 0;
	ke_list_init(&timer->Header.WaitListHead);
	ke_list_init(&timer->TimerListEntry);
}

void gb_ke_signal_object(DISPATCHER_HEADER *object)
{
	unsigned long flags;

	if (!object)
		return;
	spin_lock_irqsave(&gb_ke_lock, flags);
	object->SignalState = 1;
	ke_satisfy_waiters_locked(object);
	spin_unlock_irqrestore(&gb_ke_lock, flags);
	gb_iocp_on_object_signaled(object);
}

void gb_ke_unsignal_object(DISPATCHER_HEADER *object)
{
	unsigned long flags;

	if (!object)
		return;
	spin_lock_irqsave(&gb_ke_lock, flags);
	object->SignalState = 0;
	spin_unlock_irqrestore(&gb_ke_lock, flags);
}

void gb_ke_update_signal_state(DISPATCHER_HEADER *object, LONG state)
{
	unsigned long flags;

	if (!object)
		return;
	spin_lock_irqsave(&gb_ke_lock, flags);
	object->SignalState = state;
	if (state > 0)
		ke_satisfy_waiters_locked(object);
	spin_unlock_irqrestore(&gb_ke_lock, flags);
}

void gb_ke_add_signal(DISPATCHER_HEADER *object)
{
	unsigned long flags;

	spin_lock_irqsave(&gb_ke_lock, flags);
	if (object->SignalState < LONG_MAX)
		object->SignalState++;
	ke_satisfy_waiters_locked(object);
	spin_unlock_irqrestore(&gb_ke_lock, flags);
}

LONG gb_ke_read_state(DISPATCHER_HEADER *object)
{
	unsigned long flags;
	LONG state;

	if (!object)
		return 0;
	if ((object->Type == ProcessObject || object->Type == ThreadObject) &&
	    READ_ONCE(object->SignalState) <= 0)
		gb_ps_signaled(object);

	spin_lock_irqsave(&gb_ke_lock, flags);
	state = object->SignalState;
	spin_unlock_irqrestore(&gb_ke_lock, flags);
	return state;
}

bool gb_ke_try_consume(DISPATCHER_HEADER *object)
{
	unsigned long flags;
	bool ok = false;

	if (!object)
		return false;
	if ((object->Type == ProcessObject || object->Type == ThreadObject) &&
	    READ_ONCE(object->SignalState) <= 0)
		gb_ps_signaled(object);

	spin_lock_irqsave(&gb_ke_lock, flags);
	if (object->SignalState > 0) {
		bool abandoned = false;

		ke_consume_locked(object, NULL, &abandoned);
		ok = true;
	}
	spin_unlock_irqrestore(&gb_ke_lock, flags);
	return ok;
}

NTSTATUS gb_ke_wait(u32 count, void *const *objects, u32 wait_type, KPROCESSOR_MODE mode,
		    bool alertable, const s64 *timeout)
{
	struct gb_ke_wait_block inline_blocks[GB_KE_INLINE_BLOCKS];
	struct gb_ke_wait_block *blocks = inline_blocks;
	struct gb_ke_waiter w;
	PETHREAD cur_thread;
	struct gb_ke_thread *kt;
	ktime_t deadline = 0;
	bool has_timeout = false;
	NTSTATUS status = STATUS_TIMEOUT;
	unsigned long flags;
	u32 i, j;

	if (!count || count > GB_KE_MAXIMUM_WAIT_OBJECTS || !objects)
		return STATUS_INVALID_PARAMETER;
	if (wait_type != WaitAny && wait_type != WaitAll)
		return STATUS_INVALID_PARAMETER;

	for (i = 0; i < count; i++) {
		DISPATCHER_HEADER *hdr = objects[i];

		if (!hdr)
			return STATUS_INVALID_PARAMETER;
		if (wait_type == WaitAll) {
			for (j = 0; j < i; j++) {
				if (objects[j] == objects[i])
					return STATUS_INVALID_PARAMETER;
			}
		}
		if ((hdr->Type == ProcessObject || hdr->Type == ThreadObject) &&
		    READ_ONCE(hdr->SignalState) <= 0)
			gb_ps_signaled(hdr);
	}

	cur_thread = gb_ps_current_thread();
	kt = cur_thread ? gb_ps_thread_ke(cur_thread) : NULL;

	if (kt && gb_ke_has_io_apcs(cur_thread))
		gb_ke_drain_io_apcs();

	if (count > GB_KE_INLINE_BLOCKS) {
		blocks = kmalloc_array(count, sizeof(*blocks), GFP_KERNEL);
		if (!blocks)
			return STATUS_INSUFFICIENT_RESOURCES;
	}

	spin_lock_irqsave(&gb_ke_lock, flags);

	/* Fast path: alertable user APC or already-satisfied wait */
	if (ke_alerted_locked(kt, mode, alertable)) {
		status = STATUS_USER_APC;
		goto out_unlock;
	}

	if (wait_type == WaitAny) {
		for (i = 0; i < count; i++) {
			DISPATCHER_HEADER *hdr = objects[i];

			if (ke_mutant_limit_hit_locked(hdr, cur_thread)) {
				status = STATUS_MUTANT_LIMIT_EXCEEDED;
				goto out_unlock;
			}
			if (ke_is_signaled_locked(hdr, cur_thread)) {
				bool abandoned = false;

				ke_consume_locked(hdr, cur_thread, &abandoned);
				status = (NTSTATUS)((abandoned ? STATUS_ABANDONED_WAIT_0 : STATUS_WAIT_0) + i);
				goto out_unlock;
			}
		}
	} else {
		bool all_ok = true;

		for (i = 0; i < count; i++) {
			DISPATCHER_HEADER *hdr = objects[i];

			if (ke_mutant_limit_hit_locked(hdr, cur_thread)) {
				status = STATUS_MUTANT_LIMIT_EXCEEDED;
				goto out_unlock;
			}
			if (!ke_is_signaled_locked(hdr, cur_thread)) {
				all_ok = false;
				break;
			}
		}
		if (all_ok) {
			bool abandoned = false;

			for (i = 0; i < count; i++)
				ke_consume_locked(objects[i], cur_thread, &abandoned);
			status = abandoned ? STATUS_ABANDONED_WAIT_0 : STATUS_WAIT_0;
			goto out_unlock;
		}
	}

	if (timeout) {
		if (!gb_ke_compute_deadline(*timeout, &deadline)) {
			status = STATUS_TIMEOUT;
			goto out_unlock;
		}
		has_timeout = true;
	}

	/* Slow path: register wait blocks and sleep until satisfied or timed out */
	w.task = current;
	w.thread = cur_thread;
	w.wait_type = wait_type;
	w.count = count;
	w.mode = mode;
	w.alertable = alertable;
	w.satisfied = false;
	w.status = STATUS_TIMEOUT;
	w.blocks = blocks;

	for (i = 0; i < count; i++) {
		DISPATCHER_HEADER *hdr = objects[i];
		bool dup = false;

		blocks[i].waiter = &w;
		blocks[i].object = hdr;
		blocks[i].index = i;
		blocks[i].linked = false;
		ke_list_init(&blocks[i].entry);

		/* In WaitAny, only the lowest index for a given object needs a link */
		for (j = 0; j < i; j++) {
			if (objects[j] == objects[i]) {
				dup = true;
				break;
			}
		}
		if (!dup) {
			ke_list_add_tail(&hdr->WaitListHead, &blocks[i].entry);
			blocks[i].linked = true;
		}
	}

	if (kt)
		kt->waiter = &w;
	list_add_tail(&w.active_node, &gb_ke_active_waiters);

	for (;;) {
		if (w.satisfied) {
			status = w.status;
			break;
		}
		if (ke_alerted_locked(kt, mode, alertable)) {
			status = STATUS_USER_APC;
			break;
		}
		/* The end of a thread cuts user mode and alertable waits short, no others. */
		if ((mode == UserMode && fatal_signal_pending(current)) ||
		    ((mode == UserMode || alertable) && gb_w32_current_user_wait_over())) {
			status = STATUS_USER_APC;
			break;
		}
		if (fatal_signal_pending(current)) {
			status = STATUS_THREAD_IS_TERMINATING;
			break;
		}
		if (mode == UserMode && signal_pending(current)) {
			status = STATUS_KERNEL_APC;
			break;
		}
		if ((mode == KernelMode || (current->flags & PF_KTHREAD)) &&
		    (atomic_read(&gb_ke_unloading) ||
		     ((current->flags & PF_KTHREAD) && kthread_should_stop()) ||
		     gb_w32_current_frame_aborted() || (!has_timeout && ke_nobody_answers(cur_thread)))) {
			status = STATUS_ALERTED;
			break;
		}
		if (kt && !list_empty(&kt->io_apcs)) {
			__set_current_state(TASK_RUNNING);
			spin_unlock_irqrestore(&gb_ke_lock, flags);
			gb_ke_drain_io_apcs();
			spin_lock_irqsave(&gb_ke_lock, flags);
			continue;
		}
		if (has_timeout && ktime_compare(ktime_get(), deadline) >= 0) {
			status = STATUS_TIMEOUT;
			break;
		}

		set_current_state(mode == UserMode ? TASK_INTERRUPTIBLE : GB_KERNEL_WAIT_STATE);
		spin_unlock_irqrestore(&gb_ke_lock, flags);

		if (has_timeout) {
			ktime_t exp = deadline;

			schedule_hrtimeout_range(&exp, 0, HRTIMER_MODE_ABS);
		} else {
			schedule();
		}

		spin_lock_irqsave(&gb_ke_lock, flags);
	}

	__set_current_state(TASK_RUNNING);
	list_del(&w.active_node);
	if (kt && kt->waiter == &w)
		kt->waiter = NULL;
	ke_unlink_waiter_locked(&w);

out_unlock:
	spin_unlock_irqrestore(&gb_ke_lock, flags);
	if (blocks != inline_blocks)
		kfree(blocks);
	return status;
}

NTSTATUS gb_ke_delay(KPROCESSOR_MODE mode, bool alertable, s64 interval)
{
	PETHREAD cur_thread = gb_ps_current_thread();
	struct gb_ke_thread *kt = cur_thread ? gb_ps_thread_ke(cur_thread) : NULL;
	struct gb_ke_waiter w;
	ktime_t deadline = 0;
	NTSTATUS status = STATUS_SUCCESS;
	unsigned long flags;

	if (!gb_ke_compute_deadline(interval, &deadline)) {
		bool alerted;

		spin_lock_irqsave(&gb_ke_lock, flags);
		alerted = ke_alerted_locked(kt, mode, alertable);
		spin_unlock_irqrestore(&gb_ke_lock, flags);
		if (alerted)
			return STATUS_USER_APC;
		cond_resched();
		return STATUS_SUCCESS;
	}

	memset(&w, 0, sizeof(w));
	w.task = current;
	w.thread = cur_thread;
	w.mode = mode;
	w.alertable = alertable;

	spin_lock_irqsave(&gb_ke_lock, flags);
	if (kt)
		kt->waiter = &w;
	list_add_tail(&w.active_node, &gb_ke_active_waiters);

	for (;;) {
		if (ke_alerted_locked(kt, mode, alertable)) {
			status = STATUS_USER_APC;
			break;
		}
		/* The end of a thread cuts user mode and alertable waits short, no others. */
		if ((mode == UserMode && fatal_signal_pending(current)) ||
		    ((mode == UserMode || alertable) && gb_w32_current_user_wait_over())) {
			status = STATUS_USER_APC;
			break;
		}
		if (fatal_signal_pending(current)) {
			status = STATUS_THREAD_IS_TERMINATING;
			break;
		}
		if (mode == UserMode && signal_pending(current)) {
			status = STATUS_KERNEL_APC;
			break;
		}
		if ((mode == KernelMode || (current->flags & PF_KTHREAD)) &&
		    (atomic_read(&gb_ke_unloading) ||
		     ((current->flags & PF_KTHREAD) && kthread_should_stop()) ||
		     gb_w32_current_frame_aborted())) {
			status = STATUS_ALERTED;
			break;
		}
		if (kt && !list_empty(&kt->io_apcs)) {
			__set_current_state(TASK_RUNNING);
			spin_unlock_irqrestore(&gb_ke_lock, flags);
			gb_ke_drain_io_apcs();
			spin_lock_irqsave(&gb_ke_lock, flags);
			continue;
		}
		if (ktime_compare(ktime_get(), deadline) >= 0) {
			status = STATUS_SUCCESS;
			break;
		}

		set_current_state(mode == UserMode ? TASK_INTERRUPTIBLE : GB_KERNEL_WAIT_STATE);
		spin_unlock_irqrestore(&gb_ke_lock, flags);

		{
			ktime_t exp = deadline;

			schedule_hrtimeout_range(&exp, 0, HRTIMER_MODE_ABS);
		}

		spin_lock_irqsave(&gb_ke_lock, flags);
	}

	__set_current_state(TASK_RUNNING);
	list_del(&w.active_node);
	if (kt && kt->waiter == &w)
		kt->waiter = NULL;
	spin_unlock_irqrestore(&gb_ke_lock, flags);
	return status;
}

void gb_ke_alert_by_id(PETHREAD thread)
{
	struct gb_ke_thread *kt = gb_ps_thread_ke(thread);

	if (kt && !atomic_xchg(&kt->alerted_by_id, 1))
		rcuwait_wake_up(&kt->alert_wait);
}

/* STATUS_KERNEL_APC: a Linux signal came first, the caller waits again for the rest of the time. */
NTSTATUS gb_ke_wait_alert_by_id(const s64 *timeout)
{
	PETHREAD thread = gb_ps_current_thread();
	struct gb_ke_thread *kt = thread ? gb_ps_thread_ke(thread) : NULL;
	bool alerted = false;
	ktime_t deadline;
	long rc;

	if (!kt)
		return STATUS_INVALID_CID;
	if (timeout && !gb_ke_compute_deadline(*timeout, &deadline))
		return atomic_xchg(&kt->alerted_by_id, 0) ? STATUS_ALERTED : STATUS_TIMEOUT;
	rc = ___rcuwait_wait_event(&kt->alert_wait,
				   (alerted = atomic_xchg(&kt->alerted_by_id, 0) != 0) ||
				   (timeout && ktime_compare(ktime_get(), deadline) >= 0),
				   TASK_INTERRUPTIBLE, 0,
				   schedule_hrtimeout_range(timeout ? &deadline : NULL, 0,
							    HRTIMER_MODE_ABS));
	if (alerted)
		return STATUS_ALERTED;
	return rc ? STATUS_KERNEL_APC : STATUS_TIMEOUT;
}

bool gb_ke_insert_user_apc(PETHREAD thread, struct gb_ke_user_apc *apc, u64 arg1, u64 arg2)
{
	struct gb_ke_thread *kt = gb_ps_thread_ke(thread);
	unsigned long flags;
	bool queued = false;

	if (!kt)
		return false;
	spin_lock_irqsave(&gb_ke_lock, flags);
	if (!kt->apcs_closed && list_empty(&apc->node)) {
		struct list_head *before = &kt->user_apcs;

		if (apc->special) {
			struct gb_ke_user_apc *other;

			list_for_each_entry(other, &kt->user_apcs, node) {
				if (!other->special) {
					before = &other->node;
					break;
				}
			}
		}
		apc->args[0] = arg1;
		apc->args[1] = arg2;
		list_add_tail(&apc->node, before);
		if (kt->waiter && kt->waiter->alertable && kt->waiter->mode == UserMode)
			wake_up_process(kt->waiter->task);
		if (kt->iocp_wait_task)
			wake_up_process(kt->iocp_wait_task);
		queued = true;
	}
	spin_unlock_irqrestore(&gb_ke_lock, flags);
	return queued;
}

void gb_ke_remove_user_apc(struct gb_ke_user_apc *apc)
{
	unsigned long flags;

	spin_lock_irqsave(&gb_ke_lock, flags);
	list_del_init(&apc->node);
	spin_unlock_irqrestore(&gb_ke_lock, flags);
}

NTSTATUS gb_ke_queue_user_apc(PETHREAD thread, u64 routine, u64 context, u64 arg1, u64 arg2,
			      bool special)
{
	struct gb_ke_user_apc *apc = kmalloc(sizeof(*apc), GFP_ATOMIC);

	if (!apc)
		return STATUS_INSUFFICIENT_RESOURCES;
	INIT_LIST_HEAD(&apc->node);
	apc->routine = routine;
	apc->context = context;
	apc->special = special;
	apc->owned = true;
	if (!gb_ke_insert_user_apc(thread, apc, arg1, arg2)) {
		kfree(apc);
		return STATUS_UNSUCCESSFUL;
	}
	return STATUS_SUCCESS;
}

bool gb_ke_has_user_apcs(PETHREAD thread)
{
	struct gb_ke_thread *kt = gb_ps_thread_ke(thread);
	unsigned long flags;
	bool has;

	if (!kt)
		return false;
	spin_lock_irqsave(&gb_ke_lock, flags);
	has = !list_empty(&kt->user_apcs);
	spin_unlock_irqrestore(&gb_ke_lock, flags);
	return has;
}

bool gb_ke_test_alert(void)
{
	struct gb_ke_thread *kt = gb_ps_thread_ke(gb_ps_current_thread());
	unsigned long flags;
	bool alerted;

	spin_lock_irqsave(&gb_ke_lock, flags);
	alerted = ke_alerted_locked(kt, UserMode, true);
	spin_unlock_irqrestore(&gb_ke_lock, flags);
	return alerted;
}

static bool ke_user_apc_due_locked(const struct gb_ke_thread *kt)
{
	return !list_empty(&kt->user_apcs) &&
	       (kt->user_apc_pending ||
		list_first_entry(&kt->user_apcs, struct gb_ke_user_apc, node)->special);
}

bool gb_ke_user_apc_due(void)
{
	struct gb_ke_thread *kt = gb_ps_thread_ke(gb_ps_current_thread());
	unsigned long flags;
	bool due;

	/* Only this thread takes its APCs, so an empty list needs no lock. */
	if (!kt || list_empty_careful(&kt->user_apcs))
		return false;
	spin_lock_irqsave(&gb_ke_lock, flags);
	due = ke_user_apc_due_locked(kt);
	spin_unlock_irqrestore(&gb_ke_lock, flags);
	return due;
}

bool gb_ke_take_user_apc(struct gb_ke_user_apc *out)
{
	struct gb_ke_thread *kt = gb_ps_thread_ke(gb_ps_current_thread());
	struct gb_ke_user_apc *apc = NULL;
	unsigned long flags;

	if (!kt)
		return false;
	spin_lock_irqsave(&gb_ke_lock, flags);
	if (ke_user_apc_due_locked(kt)) {
		apc = list_first_entry(&kt->user_apcs, struct gb_ke_user_apc, node);
		list_del_init(&apc->node);
		*out = *apc;
		if (!apc->owned)
			apc = NULL;
	} else {
		out = NULL;
	}
	if (!out || !out->special)
		kt->user_apc_pending = false;
	spin_unlock_irqrestore(&gb_ke_lock, flags);
	kfree(apc);
	return out != NULL;
}

void gb_ke_queue_io_apc(PETHREAD thread, PVOID routine, PVOID ctx,
			PIO_STATUS_BLOCK iosb, struct gb_driver_activity *activity)
{
	struct gb_ke_thread *kt;
	struct gb_ke_io_apc *apc;
	unsigned long flags;

	if (!thread || !routine)
		return;
	kt = gb_ps_thread_ke(thread);
	if (!kt)
		return;
	apc = kmalloc(sizeof(*apc), GFP_ATOMIC);
	if (!apc)
		return;
	apc->routine = routine;
	apc->ctx = ctx;
	apc->iosb = iosb;
	apc->activity = activity;

	spin_lock_irqsave(&gb_ke_lock, flags);
	if (kt->apcs_closed) {
		spin_unlock_irqrestore(&gb_ke_lock, flags);
		kfree(apc);
		return;
	}
	gb_driver_activity_reference(activity);
	if (!kt->io_apcs.next)
		INIT_LIST_HEAD(&kt->io_apcs);
	list_add_tail(&apc->node, &kt->io_apcs);
	if (kt->waiter && kt->waiter->task)
		wake_up_process(kt->waiter->task);
	if (kt->iocp_wait_task)
		wake_up_process(kt->iocp_wait_task);
	spin_unlock_irqrestore(&gb_ke_lock, flags);
}

bool gb_ke_has_io_apcs(PETHREAD thread)
{
	struct gb_ke_thread *kt = thread ? gb_ps_thread_ke(thread) : NULL;
	unsigned long flags;
	bool has = false;

	if (!kt)
		return false;
	spin_lock_irqsave(&gb_ke_lock, flags);
	if (kt->io_apcs.next)
		has = !list_empty(&kt->io_apcs);
	spin_unlock_irqrestore(&gb_ke_lock, flags);
	return has;
}

bool gb_ke_drain_io_apcs(void)
{
	PETHREAD cur = gb_ps_current_thread();
	struct gb_ke_thread *kt = cur ? gb_ps_thread_ke(cur) : NULL;
	struct gb_ke_io_apc *apc;
	unsigned long flags;
	unsigned int remaining = 0;
	bool ran = false;

	if (!kt)
		return false;
	spin_lock_irqsave(&gb_ke_lock, flags);
	/* Never move a batch of pinned callbacks onto an unwindable stack.
	 * Retain the original batch limit so recursive submissions cannot
	 * keep a wait in this loop forever.
	 */
	if (kt->io_apcs.next)
		list_for_each_entry(apc, &kt->io_apcs, node)
			remaining++;
	while (remaining && !list_empty(&kt->io_apcs)) {
		struct gb_driver_scope scope;
		PVOID routine, ctx;
		PIO_STATUS_BLOCK iosb;
		bool entered;

		remaining--;
		apc = list_first_entry(&kt->io_apcs, struct gb_ke_io_apc, node);
		list_del(&apc->node);
		spin_unlock_irqrestore(&gb_ke_lock, flags);

		/* Completion already published the IOSB before signalling. The
		 * callback owns the image hold until return or guarded unwind.
		 */
		routine = apc->routine;
		ctx = apc->ctx;
		iosb = apc->iosb;
		entered = gb_driver_activity_enter(&scope, apc->activity);
		kfree(apc);
		if (entered) {
			gb_win64_call4(routine, (u64)(uintptr_t)ctx, (u64)(uintptr_t)iosb, 0, 0);
			gb_driver_scope_leave(&scope);
			ran = true;
		}
		spin_lock_irqsave(&gb_ke_lock, flags);
	}
	spin_unlock_irqrestore(&gb_ke_lock, flags);
	return ran;
}

void gb_ke_set_iocp_wait_task(PETHREAD thread, struct task_struct *task)
{
	struct gb_ke_thread *kt = thread ? gb_ps_thread_ke(thread) : NULL;
	unsigned long flags;

	if (!kt)
		return;
	spin_lock_irqsave(&gb_ke_lock, flags);
	kt->iocp_wait_task = task;
	spin_unlock_irqrestore(&gb_ke_lock, flags);
}

void gb_ke_thread_exited(PETHREAD thread)
{
	struct gb_ke_thread *kt;
	LIST_HEAD(drop_apcs);
	LIST_HEAD(drop_user_apcs);
	struct gb_ke_io_apc *apc, *tmp;
	struct gb_ke_user_apc *user_apc, *next;
	unsigned long flags;

	if (!thread)
		return;
	kt = gb_ps_thread_ke(thread);
	if (!kt)
		return;

	spin_lock_irqsave(&gb_ke_lock, flags);
	kt->iocp_wait_task = NULL;
	kt->apcs_closed = true;
	if (kt->io_apcs.next && !list_empty(&kt->io_apcs))
		list_splice_tail_init(&kt->io_apcs, &drop_apcs);
	kt->user_apc_pending = false;
	list_for_each_entry_safe(user_apc, next, &kt->user_apcs, node) {
		if (user_apc->owned)
			list_move_tail(&user_apc->node, &drop_user_apcs);
		else
			list_del_init(&user_apc->node);
	}
	while (!ke_list_empty(&kt->mutants)) {
		LIST_ENTRY *e = kt->mutants.Flink;
		PKMUTANT m = container_of(e, KMUTANT, MutantListEntry);

		ke_list_del(e);
		m->OwnerThread = NULL;
		m->Abandoned = 1;
		m->Header.SignalState = 1;
		ke_satisfy_waiters_locked(&m->Header);
	}
	spin_unlock_irqrestore(&gb_ke_lock, flags);

	list_for_each_entry_safe(apc, tmp, &drop_apcs, node) {
		list_del(&apc->node);
		gb_driver_activity_put(apc->activity);
		kfree(apc);
	}
	list_for_each_entry_safe(user_apc, next, &drop_user_apcs, node)
		kfree(user_apc);
}
