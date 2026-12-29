/* SPDX-License-Identifier: GPL-2.0-only */
/* Pausing running threads, and the registers of other threads (nt_pause.c) */
#ifndef _GLASSBONE_NT_PAUSE_H
#define _GLASSBONE_NT_PAUSE_H

#include <linux/atomic.h>
#include <linux/spinlock.h>
#include <linux/uaccess.h>
#include <linux/wait.h>
#include "nt_abi.h"

/* Part of every thread object (gb_ps_pause_of) */
struct gb_ps_pause {
	atomic_t count;           /* NtSuspendThread since it runs */
	atomic_t holds;           /* who looks at its registers */
	bool parked;              /* stands still in its own code; @frame is where its registers are saved */
	bool in_service;          /* in a system service, which it may leave early */
	bool ending;              /* somebody ended it, with @end_status */
	NTSTATUS end_status;
	u64 first;                /* address of the CONTEXT with which it will begin */
	u64 frame;
	u64 slot;                 /* address of a word in the program: the same while the loader works for the thread */
	wait_queue_head_t change; /* of @parked, @count and @holds */
	spinlock_t lock;          /* @parked together with @later */
	struct win_context *later; /* registers for a thread in a system call: it gets them on its way back */
};

void gb_pause_init(struct gb_ps_pause *p);
void gb_pause_free(struct gb_ps_pause *p);

/* GB_HANDLE_OP_REGISTER_FRAME and GB_HANDLE_OP_PAUSE: the calls of the loader's threads */
NTSTATUS gb_pause_register(u64 slot);
NTSTATUS gb_pause_here(u64 frame, u32 *exit_status);
NTSTATUS gb_pause_first_context(u64 address);
void gb_pause_in_service(bool yes);
/* Whether somebody ends the calling thread */
bool gb_pause_is_ending(void);

/* NtSuspendThread and NtResumeThread for a thread that has started. Nothing changes if @previous cannot be written. */
NTSTATUS gb_pause_change(PETHREAD thread, bool pause, u32 __user *previous);
u32 gb_pause_count(PETHREAD thread);
void gb_pause_interrupt(PETHREAD thread);
NTSTATUS gb_pause_process(PEPROCESS process, bool pause);
/* NtTerminateThread for another thread: it ends as soon as it is out of the loader. */
NTSTATUS gb_pause_end(PETHREAD thread, NTSTATUS status);

/*
 * ThreadWow64Context: the 32-bit registers of a thread as WOW64_CONTEXT at @user. They come from where the thread was
 * stopped if that is 32-bit code, else from where wow64cpu.dll has saved them.
 */
NTSTATUS gb_pause_context32(PETHREAD thread, u64 user, bool write);

NTSTATUS gb_svc_NtSuspendProcess(const u64 *a);
NTSTATUS gb_svc_NtResumeProcess(const u64 *a);
/* STATUS_NOT_SUPPORTED for the calling thread: the loader has its registers at hand. */
NTSTATUS gb_svc_NtGetContextThread(const u64 *a);
NTSTATUS gb_svc_NtSetContextThread(const u64 *a);

#endif
