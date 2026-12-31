/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * What the locks for drivers share (nt_ex_lock.c, nt_ex_resource.c).
 *
 * Taking a lock cannot fail. Drivers do not check it, and what they do without the lock breaks a list much later and somewhere
 * else. So the end of a program does not end the wait for a lock: the driver gets it, returns, and then the thread ends.
 * There is one exception. When a driver's stack is thrown away (an exception that nobody handles, a call that hangs, the end of the
 * module), the call does not return to the driver, and the locks that it has taken are given back here.
 */
#ifndef _GLASSBONE_NT_EX_LOCK_H
#define _GLASSBONE_NT_EX_LOCK_H

#include <linux/sched.h>
#include <linux/types.h>
#include <linux/wait_bit.h>
#include "nt_abi.h"

enum gb_lock_kind {
	GB_LOCK_NONE,
	GB_LOCK_SPIN,
	GB_LOCK_EX_SPIN_EXCLUSIVE,
	GB_LOCK_EX_SPIN_SHARED,
	GB_LOCK_FAST_MUTEX,
	GB_LOCK_PUSH_EXCLUSIVE,
	GB_LOCK_PUSH_SHARED,
	GB_LOCK_RESOURCE,      /* either way */
	GB_LOCK_FAST_RESOURCE,
};

/* The thread has taken a lock, or given it back. */
void gb_lock_taken(void *lock, enum gb_lock_kind kind);
void gb_lock_returned(void *lock, enum gb_lock_kind kind);
/* Gives back what the thread has taken since it had @mark of them. False when that was nothing. */
u32  gb_locks_mark(void);
bool gb_locks_abandon(u32 mark);
/* ERESOURCE, for the kernel itself. Both do nothing with NULL. */
void gb_ex_resource_take(PERESOURCE resource, bool alone);
void gb_ex_resource_release(PERESOURCE resource);
/* The same for one resource, with nt_ex_resource.c */
bool gb_resource_abandon(void *resource, bool fast);

/* Nobody wants this thread to go on. */
bool gb_lock_unwanted(void);
/* Throws the driver's stack away and does not return. If there is no way to do that, it returns. */
void gb_lock_leave(void);
/* Sleeps until somebody wakes this thread, and complains when that takes very long. */
void gb_lock_sleep(const void *lock);

/* Waits for @condition. Who changes it calls wake_up_var(@at) after a full barrier. */
#define gb_lock_wait(at, condition) \
	___wait_var_event(at, (condition) || gb_lock_unwanted(), TASK_IDLE, 0, 0, gb_lock_sleep(at))
/* The same where only one can go on: only one of those that wait like this is woken. If it does not go on, it wakes the next. */
#define gb_lock_wait_turn(at, condition) \
	___wait_var_event(at, (condition) || gb_lock_unwanted(), TASK_IDLE, 1, 0, gb_lock_sleep(at))

/* Most drivers have a lock for a microsecond. Looking again for that long is much cheaper than going to sleep and being woken. */
#define GB_LOCK_LOOKS 200
#define gb_lock_opens_soon(condition) ({ \
	int _looks = GB_LOCK_LOOKS; \
	while (!(condition) && --_looks && !need_resched()) \
		cpu_relax(); \
	_looks > 0; \
})

/* Waits until the word is not @seen any more. The same rule for who changes it. */
void gb_wait_for_word(u64 *word, u64 seen);

void NTAPI nt_ExAcquirePushLockExclusiveEx(PEX_PUSH_LOCK push_lock, ULONG flags);
void NTAPI nt_ExReleasePushLockExclusiveEx(PEX_PUSH_LOCK push_lock, ULONG flags);
void NTAPI nt_KeEnterCriticalRegion(void);
void NTAPI nt_KeLeaveCriticalRegion(void);
/* The last of @count users has gone: tells the one that waits for it. */
void gb_rundown_release(PEX_RUNDOWN_REF ref, u64 count);

#endif /* _GLASSBONE_NT_EX_LOCK_H */
