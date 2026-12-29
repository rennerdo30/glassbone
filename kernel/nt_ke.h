/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * The dispatcher of the glassbone NT kernel (docs/KERNEL.md, stage K2):
 * dispatcher objects (events, mutants, semaphores, timers, processes and
 * threads) and the waits on them. Every object keeps its waiters on the
 * DISPATCHER_HEADER's WaitListHead; a state change satisfies waits and wakes
 * the waiting tasks, the way ntoskrnl's KiWaitTest and KiUnwaitThread do.
 */
#ifndef _GLASSBONE_NT_KE_H
#define _GLASSBONE_NT_KE_H

#include <linux/types.h>
#include <linux/ktime.h>
#include <linux/rcuwait.h>
#include "nt_abi.h"

/* Wait statuses the dispatcher returns besides STATUS_WAIT_0 + n and STATUS_TIMEOUT */
#ifndef STATUS_ABANDONED_WAIT_0
#define STATUS_ABANDONED_WAIT_0       ((NTSTATUS)0x00000080)
#endif
#ifndef STATUS_USER_APC
#define STATUS_USER_APC               ((NTSTATUS)0x000000C0)
#endif
#ifndef STATUS_KERNEL_APC
#define STATUS_KERNEL_APC             ((NTSTATUS)0x00000100)
#endif
#ifndef STATUS_ALERTED
#define STATUS_ALERTED                ((NTSTATUS)0x00000101)
#endif
#ifndef STATUS_MUTANT_NOT_OWNED
#define STATUS_MUTANT_NOT_OWNED       ((NTSTATUS)0xC0000046)
#endif
#ifndef STATUS_SEMAPHORE_LIMIT_EXCEEDED
#define STATUS_SEMAPHORE_LIMIT_EXCEEDED ((NTSTATUS)0xC0000047)
#endif
#ifndef STATUS_MUTANT_LIMIT_EXCEEDED
#define STATUS_MUTANT_LIMIT_EXCEEDED  ((NTSTATUS)0xC0000191)
#endif

/* MAXIMUM_WAIT_OBJECTS */
#define GB_KE_MAXIMUM_WAIT_OBJECTS 64

struct gb_ke_waiter;
struct task_struct;
struct gb_driver_activity;

/* A user APC, in its thread's queue or (a timer's own) idle */
struct gb_ke_user_apc {
	struct list_head node;
	u64              routine;
	u64              context;  /* NormalContext, the routine's first argument */
	u64              args[2];  /* SystemArgument1 and SystemArgument2 */
	bool             special;  /* due at the next return to user mode, alertable or not */
	bool             owned;    /* freed once it is delivered or dropped */
	PKAPC            kapc;     /* of the driver that has queued it, or NULL */
};

/* Per-thread dispatcher state (part of the thread object, nt_ps.c) */
struct gb_ke_thread {
	LIST_ENTRY           mutants;          /* KTHREAD.MutantListHead: owned mutants */
	struct gb_ke_waiter *waiter;           /* the wait in progress, NULL when none */
	struct task_struct  *iocp_wait_task;   /* task blocked in ZwRemoveIoCompletionEx */
	LIST_ENTRY           kernel_apcs;      /* KAPCs, the special ones first */
	bool                 normal_apc;       /* one with a normal routine runs: no other one meanwhile */
	struct list_head     user_apcs;        /* struct gb_ke_user_apc, the special ones first */
	bool                 apcs_closed;      /* the thread ended: neither list takes more */
	bool                 user_apc_pending; /* KTHREAD.ApcState.UserApcPending */
	atomic_t             alerted_by_id;    /* an alert by thread id that no wait has taken yet */
	struct rcuwait       alert_wait;       /* the thread, while it waits for one */
	u8                   activity[16];     /* what it works for, which its events carry (EtwActivityIdControl) */
};

int  gb_ke_init(void);
void gb_ke_begin_unload(void);
/* Wakes the waits in kernel mode, so that they check whether they still make sense. */
void gb_ke_look_again(void);
bool gb_ke_is_unloading(void);
void gb_ke_exit(void);
int  gb_ke_obj_init(void);
void gb_ke_obj_exit(void);

/* Object manager dispatcher types (nt_ke_obj.c) */
extern POBJECT_TYPE gb_ke_event_type;
extern POBJECT_TYPE gb_ke_mutant_type;
extern POBJECT_TYPE gb_ke_semaphore_type;
extern POBJECT_TYPE gb_ke_timer_type;

/* Converts an NT timeout (100ns relative/absolute) to monotonic ktime. False if already elapsed. */
bool gb_ke_compute_deadline(s64 nt_timeout, ktime_t *out_deadline);

/* Initializes a thread's dispatcher state (when its object is created). */
void gb_ke_thread_init(struct gb_ke_thread *kt);

/* Events (NotificationEvent / SynchronizationEvent) */
void gb_ke_initialize_event(PKEVENT event, u32 type, bool state);
LONG gb_ke_set_event(PKEVENT event);
LONG gb_ke_reset_event(PKEVENT event);
LONG gb_ke_pulse_event(PKEVENT event);

/* Semaphores; STATUS_SEMAPHORE_LIMIT_EXCEEDED leaves the count unchanged */
void     gb_ke_initialize_semaphore(PKSEMAPHORE sem, LONG count, LONG limit);
NTSTATUS gb_ke_release_semaphore(PKSEMAPHORE sem, LONG adjustment, LONG *previous);

/*
 * Mutants: `owned` makes the calling thread the owner. Releasing needs the
 * owner unless `abandon` (the object is deleted or its owner ends).
 */
void     gb_ke_initialize_mutant(PKMUTANT mutant, bool owned);
NTSTATUS gb_ke_release_mutant(PKMUTANT mutant, bool abandon, LONG *previous);
/* The owner of a mutant, NULL when free (KeQueryOwnerMutant) */
PETHREAD gb_ke_mutant_owner(PKMUTANT mutant);
/* Atomic snapshot of mutant state for NtQueryMutant */
void     gb_ke_query_mutant(PKMUTANT mutant, LONG *count, bool *owned_by_caller, bool *abandoned);

/* Timers: KTIMER objects signal through gb_ke_signal_object when they expire. */
void gb_ke_initialize_timer(PKTIMER timer, u32 type);
NTSTATUS gb_ke_timer_create_kernel(PHANDLE out_handle, ACCESS_MASK access,
				   POBJECT_ATTRIBUTES oa, ULONG timer_type);
NTSTATUS gb_ke_timer_open_kernel(PHANDLE out_handle, ACCESS_MASK access,
				 POBJECT_ATTRIBUTES oa);
NTSTATUS gb_ke_timer_set_kernel(HANDLE handle, s64 due_nt, LONG period_ms,
				BOOLEAN *prev_state);
NTSTATUS gb_ke_timer_cancel_kernel(HANDLE handle, BOOLEAN *cur_state);

/* Sets a non-event object (timer, process, thread) signaled and satisfies its waits. */
void gb_ke_signal_object(DISPATCHER_HEADER *object);
/* Clears an object's signal state (a timer being set again). */
void gb_ke_unsignal_object(DISPATCHER_HEADER *object);
/* Atomically updates SignalState and satisfies waits if > 0 without IOCP recursion. */
void gb_ke_update_signal_state(DISPATCHER_HEADER *object, LONG state);
/* Adds one signal to an object that waits like a semaphore. */
void gb_ke_add_signal(DISPATCHER_HEADER *object);

/* Whether an object is signaled for the calling thread (KeReadState*). */
LONG gb_ke_read_state(DISPATCHER_HEADER *object);
/* Atomically tests and consumes a signal state (used by WaitCompletionPacket). */
bool gb_ke_try_consume(DISPATCHER_HEADER *object);

/*
 * Waits for `count` objects (WaitAny / WaitAll) of the calling thread.
 * `timeout`: NULL waits forever, otherwise an NT time (negative: relative in
 * 100 ns units, positive: absolute system time, 0: test only). A user-mode
 * wait that a Linux signal interrupts ends with STATUS_KERNEL_APC: the system
 * call wrapper waits again once the signal is handled.
 */
NTSTATUS gb_ke_wait(u32 count, void *const *objects, u32 wait_type, KPROCESSOR_MODE mode,
		    bool alertable, const s64 *timeout);

/* Waits for nothing but the timeout or an alert (KeDelayExecutionThread). */
#define GB_NS_PER_100NS 100 /* the unit of times in NT */
NTSTATUS gb_ke_delay(KPROCESSOR_MODE mode, bool alertable, s64 interval);

/*
 * User APCs. An alertable user-mode wait ends with STATUS_USER_APC while one is
 * queued, which makes it due: the thread takes it on its way back to user mode.
 */
/* Queues an APC that is not queued yet; false when it is, or when the thread ended. */
bool gb_ke_insert_user_apc(PETHREAD thread, struct gb_ke_user_apc *apc, u64 arg1, u64 arg2);
/* Takes a caller-owned APC (a timer's) out of the queue it may be in. */
void gb_ke_remove_user_apc(struct gb_ke_user_apc *apc);
NTSTATUS gb_ke_queue_user_apc(PETHREAD thread, u64 routine, u64 context, u64 arg1, u64 arg2,
			      bool special);
bool gb_ke_has_user_apcs(PETHREAD thread);
/* Makes a queued APC of the calling thread due (KeTestAlertThread). */
bool gb_ke_test_alert(void);
/* Whether the calling thread has an APC to take before it returns to user mode. */
bool gb_ke_user_apc_due(void);
/* Removes that APC from the queue and copies it. */
bool gb_ke_take_user_apc(struct gb_ke_user_apc *out);

/* Kernel APCs (nt_ke_apc.c) */
extern atomic_t gb_ke_kernel_apcs;
extern spinlock_t gb_ke_lock; /* for the queues and all dispatcher objects */
/* The end of a request that a driver has made with an APC routine */
void gb_ke_queue_io_apc(PETHREAD thread, PVOID routine, PVOID context, PIO_STATUS_BLOCK iosb, struct gb_driver_activity *activity);
/* Whether one can run on the thread now, apart from its IRQL */
bool gb_ke_has_kernel_apcs(PETHREAD thread);
bool gb_ke_kernel_apc_ready_locked(struct gb_ke_thread *kt, PETHREAD thread);
/* Runs those of the calling thread that can. False when there were none. */
bool gb_ke_run_kernel_apcs(void);
/* The same at a place where the thread may have become able to: cheap while no thread has any */
static inline void gb_ke_apc_point(void)
{
	if (unlikely(atomic_read(&gb_ke_kernel_apcs)))
		gb_ke_run_kernel_apcs();
}
/* For the queues: wakes the thread if it waits. False if it does not wait here. */
bool gb_ke_wake_for_apc_locked(struct gb_ke_thread *kt, bool user);
/* The thread has ended. */
void gb_ke_close_apcs(struct gb_ke_thread *kt);

/*
 * The alert by thread id, on which ntdll's locks, condition variables and address waits sleep. A thread
 * remembers one. It has nothing to do with KeAlertThread, and no APC ends the wait.
 */
void     gb_ke_alert_by_id(PETHREAD thread);
NTSTATUS gb_ke_wait_alert_by_id(const s64 *timeout);
void gb_ke_set_iocp_wait_task(PETHREAD thread, struct task_struct *task);

/* The task of @thread is gone: it takes no more APCs. */
void gb_ke_thread_exited(PETHREAD thread);
/* Nothing is done in the name of @thread any more: the mutants it still owns are abandoned (KiRundownThread). */
void gb_ke_abandon_mutants(PETHREAD thread);

#endif /* _GLASSBONE_NT_KE_H */
