/* SPDX-License-Identifier: GPL-2.0-only */
/* Threads that one process starts in another. nt_thread.c tells how. */
#ifndef _GLASSBONE_NT_THREAD_H
#define _GLASSBONE_NT_THREAD_H

#include <linux/types.h>
#include "nt_abi.h"
#include "../include/glassbone_uapi.h"

struct gb_thread_entry {
	u64 routine, argument;
	u64 stack_commit, stack_reserve;
};

/*
 * Starts a thread in @process, which is not that of the caller. Returns it referenced and held in its start: the
 * caller lets it go with gb_ps_adjust_suspend_count() or gives it up with gb_ps_cancel_start().
 */
NTSTATUS gb_thread_start(PEPROCESS process, const struct gb_thread_entry *entry, PETHREAD *thread);

/* For gb_iocp_worker_start(): a start in the caller's process, and what became of it. -ENOENT: not one of these. */
bool gb_thread_start_take(struct gb_worker_start *req, u64 ticket);
int gb_thread_start_finish(u64 ticket, bool join);

/* Nobody is left to take a start. After the process counts as ended. */
void gb_thread_start_process_ended(PEPROCESS process);

#endif /* _GLASSBONE_NT_THREAD_H */
