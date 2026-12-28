// SPDX-License-Identifier: GPL-2.0-only
/*
 * Threads that one process starts in another: NtCreateThreadEx with the handle of the other. csrss does it to tell a
 * program about Ctrl+C or the closing of its console, debuggers to break in.
 *
 * Linux lets only a task of a process add a thread to it. Every program has one that waits in gb_iocp_worker_start()
 * to start the threads of its worker factories. It takes these starts as well. The new thread reports here before it
 * runs any Windows code and waits with a suspend count of one. Its creator now has a thread to make a handle for. It
 * lets the thread go, unless it asked for a suspended one.
 */
#include <linux/completion.h>
#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/sched.h>
#include <linux/spinlock.h>

#include "nt_iocp.h"
#include "nt_ps.h"
#include "nt_thread.h"

/* On the stack of the creator, on the list until it leaves */
struct gb_thread_start {
	struct list_head node;
	PEPROCESS process;
	const struct gb_thread_entry *entry;
	u64 ticket;      /* once the process has taken it */
	PETHREAD thread; /* referenced, once it has reported */
	NTSTATUS status;
	struct completion over;
};

static DEFINE_SPINLOCK(gb_thread_lock);
static LIST_HEAD(gb_thread_starts);

NTSTATUS gb_thread_start(PEPROCESS process, const struct gb_thread_entry *entry, PETHREAD *thread)
{
	struct gb_thread_start start = { .process = process, .entry = entry, .status = STATUS_PROCESS_IS_TERMINATING };
	unsigned long flags;
	bool ended = false;

	init_completion(&start.over);
	spin_lock_irqsave(&gb_thread_lock, flags);
	list_add_tail(&start.node, &gb_thread_starts);
	spin_unlock_irqrestore(&gb_thread_lock, flags);
	/* A process that ends after this look finds the start on the list. */
	if (!gb_ps_has_ended(process)) {
		gb_iocp_wake_starter(gb_ps_linux_pid(process));
		ended = wait_for_completion_killable(&start.over) != 0;
	}
	spin_lock_irqsave(&gb_thread_lock, flags);
	list_del(&start.node);
	spin_unlock_irqrestore(&gb_thread_lock, flags);
	if (ended && start.thread) {
		gb_ps_cancel_start(start.thread);
		gb_ps_dereference(start.thread);
		start.thread = NULL;
	}
	if (!start.thread)
		return ended ? STATUS_THREAD_IS_TERMINATING : start.status;
	*thread = start.thread;
	return STATUS_SUCCESS;
}

bool gb_thread_start_take(struct gb_worker_start *req, u64 ticket)
{
	struct gb_thread_start *start;
	PEPROCESS process;
	unsigned long flags;
	bool found = false;

	if (list_empty_careful(&gb_thread_starts))
		return false;
	process = gb_ps_current_process();
	spin_lock_irqsave(&gb_thread_lock, flags);
	list_for_each_entry(start, &gb_thread_starts, node) {
		if (start->process != process || start->ticket || completion_done(&start->over))
			continue;
		start->ticket = ticket;
		req->ticket = ticket;
		req->start_routine = start->entry->routine;
		req->start_parameter = start->entry->argument;
		req->stack_commit = start->entry->stack_commit;
		req->stack_reserve = start->entry->stack_reserve;
		found = true;
		break;
	}
	spin_unlock_irqrestore(&gb_thread_lock, flags);
	return found;
}

int gb_thread_start_finish(u64 ticket, bool join)
{
	PEPROCESS process = gb_ps_current_process();
	struct gb_thread_start *start;
	PETHREAD thread = NULL;
	unsigned long flags;
	int rc = -ENOENT;

	if (list_empty_careful(&gb_thread_starts))
		return rc;
	if (join) {
		thread = gb_ps_reference_thread_of_task(current);
		if (!thread)
			return -ENOMEM;
	}
	spin_lock_irqsave(&gb_thread_lock, flags);
	list_for_each_entry(start, &gb_thread_starts, node) {
		if (start->process != process || start->ticket != ticket || completion_done(&start->over))
			continue;
		rc = 0;
		if (!join) {
			start->status = STATUS_INSUFFICIENT_RESOURCES;
		} else if (NT_SUCCESS(gb_ps_hold_start(thread))) {
			WRITE_ONCE(*(u64 *)gb_ps_field(thread, gb_ps_layout.ethread_win32_start_address), start->entry->routine);
			start->thread = thread;
			thread = NULL;
		} else {
			start->status = STATUS_THREAD_IS_TERMINATING;
			rc = -ECANCELED;
		}
		complete(&start->over);
		break;
	}
	spin_unlock_irqrestore(&gb_thread_lock, flags);
	if (thread)
		gb_ps_dereference(thread);
	return rc;
}

void gb_thread_start_process_ended(PEPROCESS process)
{
	struct gb_thread_start *start;
	unsigned long flags;

	if (list_empty_careful(&gb_thread_starts))
		return;
	spin_lock_irqsave(&gb_thread_lock, flags);
	list_for_each_entry(start, &gb_thread_starts, node)
		if (start->process == process && !completion_done(&start->over))
			complete(&start->over);
	spin_unlock_irqrestore(&gb_thread_lock, flags);
}
