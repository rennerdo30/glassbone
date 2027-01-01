/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * The threads that drivers run on.
 *
 * On Windows a driver runs on the thread of the program that called it. A thread of Linux cannot do that:
 *   - Its stack has 16 KB. Drivers may use 24 KB, and ask for more.
 *   - It cannot change to the memory of another program, which KeStackAttachProcess wants.
 *   - It dies at once when somebody kills it. A driver keeps its locks until it returns.
 * So a program's thread hands its call to a worker, which stands for it: PsGetCurrentThread is the thread of the program,
 * and its memory is there. The thread waits until the driver is done, also when it is killed meanwhile.
 *
 * There is no limit to the number of calls. Workers are made when they are missing, and end when many of them are idle.
 */
#ifndef _GLASSBONE_NT_WORKER_H
#define _GLASSBONE_NT_WORKER_H

#include <linux/atomic.h>
#include <linux/list.h>
#include <linux/spinlock.h>
#include <linux/types.h>
#include <linux/wait.h>
#include "nt_abi.h"

struct completion;
struct cpumask;
struct mm_struct;
struct task_struct;
struct gb_wfpu_thread;

/* A call that a worker runs */
struct gb_call {
	struct list_head node;               /* in gb_calls while it runs */
	void (*run)(struct gb_call *call);
	void (*over)(struct gb_call *call);  /* the last thing: the worker is free again and the call may be freed */
	PETHREAD thread;                     /* the one the worker stands for, or NULL */
	struct mm_struct *mm;                /* its memory, or NULL */
	struct task_struct *worker;
	struct completion *caller;           /* what the thread waits for, when it can do something for the worker meanwhile */
	void (*at_home)(void *arg);          /* that */
	void *at_home_arg;
	atomic_t at_home_state;
	u32 ended_waits;                     /* user mode waits that ended because the thread is gone */
	bool mm_used;                        /* the worker has the memory now */
	bool cleanup;                        /* cleans up after a thread that is gone */
	bool gone;                           /* the thread has ended meanwhile: its user mode waits are over */
	bool caller_stays;                   /* the thread waits for the end of the call even when it is killed */
	bool aborted;                        /* nobody wants the result any more: the driver's stack is thrown away */
};

/* All calls that run. A call that is on the list is not freed while the lock is held. */
extern struct list_head gb_calls;
extern spinlock_t gb_calls_lock;
extern wait_queue_head_t gb_call_ended; /* woken when one has left the list */

/*
 * Starts a call. The caller fills in run, over, thread, mm and cleanup. This can sleep but not fail. Who waits for the call does both with
 * migrate_disable(), so that the thread and its worker stay together.
 */
void gb_call_start(struct gb_call *call);
/* Before a call goes on that has waited for its program: the worker comes to the processor of the caller. */
void gb_call_follow(struct gb_call *call);
/* The thread has ended. Its driver goes on, but nobody waits for the user any more. */
void gb_call_thread_ended(struct gb_call *call);

/* Where the driver is that a call waits for */
void gb_call_print_stack(struct gb_call *call, const char *why, unsigned int limit);
/* The call that this thread of Linux runs, or NULL when it is no worker */
struct gb_call *gb_call_current(void);
bool gb_call_is_aborted(void);
/* The thread behind this call is gone, or this cleans up after it. */
bool gb_call_thread_is_gone(void);
/* User mode waits of this call are over. Locks and kernel mode waits go on. */
bool gb_call_user_wait_is_over(void);
/* Nobody wants this kernel thread to go on: its call is aborted, or it is to stop. */
bool gb_call_must_end(void);

/*
 * For a worker: runs @fn on the thread that it stands for, which waits meanwhile, and waits for it. Files of Linux are an example of
 * what only the program itself has. False when the thread is gone.
 */
bool gb_call_at_home(void (*fn)(void *arg), void *arg);
/* For that thread, each time its wait ends: true when it did something for the worker and has to wait again. */
bool gb_call_did_errand(struct gb_call *call);

/* Runs @fn on a worker and waits for it. A worker and a driver's own thread run it themselves. */
void gb_on_worker(void (*fn)(void *arg), void *arg);
/* The same for a function of a driver. The second one may use the program's memory, and an exception ends it. */
u64 gb_win64_call_on_worker(void *fn, const u64 *args, u32 nargs);
u64 gb_win64_call_uac_on_worker(void *fn, const u64 *args, u32 nargs);
/* Runs @fn on a thread of the system process, in kernel mode and without the caller's memory. Drivers start and end there. */
void gb_on_system_worker(void (*fn)(void *arg), void *arg);

struct gb_wfpu_thread *gb_worker_wfpu(void);
/* Where the calling thread may run while no driver wants anything else */
const struct cpumask *gb_worker_cpus(void);
void gb_workers_shutdown(void);

#endif /* _GLASSBONE_NT_WORKER_H */
