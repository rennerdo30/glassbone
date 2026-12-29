// SPDX-License-Identifier: GPL-2.0-only
/*
 * Pausing running threads (NtSuspendThread) and the registers of other threads (NtGetContextThread).
 *
 * A paused thread stands still in its own code, never in the loader, where it could hold a lock that others need. The
 * loader does all its work for a thread in signal handlers that block GB_PAUSE_SIGNAL, so Linux delivers the signal
 * only when the thread is back in Windows code, with all of its registers in the signal frame. The handler waits here
 * (GB_HANDLE_OP_PAUSE) until the thread may go on. What others change in the frame meanwhile, sigreturn loads.
 *
 * A thread that waits in a system call is as good as paused: it cannot get back to its own code before the signal. Its
 * registers are in the frame of the system call. Nobody writes there, because the wait may end at any moment. New
 * registers are kept here until the thread comes by.
 */
#include <linux/jiffies.h>
#include <linux/pid.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include "../include/glassbone_uapi.h"
#include "nt_context32.h"
#include "nt_ke.h"
#include "nt_ob.h"
#include "nt_pause.h"
#include "nt_ps.h"
#include "nt_win32k_exports.h"
#include "nt_caller.h"

#define MOST_PAUSES           127
#define STATUS_TOO_MANY       ((NTSTATUS)0xC000004AU) /* STATUS_SUSPEND_COUNT_EXCEEDED */
#define STATUS_MISALIGNED     ((NTSTATUS)0x80000002U) /* STATUS_DATATYPE_MISALIGNMENT */
#define THREAD_GET_CONTEXT    0x0008U
#define THREAD_SET_CONTEXT    0x0010U
#define PROCESS_SUSPEND       0x0800U
#define CURRENT_PROCESS       ((HANDLE)(uintptr_t)~0ULL)
#define CURRENT_THREAD        ((HANDLE)(uintptr_t)~1ULL)
#define PATIENCE              (2 * HZ) /* for a thread to get out of the loader or a display driver */

/* CONTEXT of Windows for x64 */
#define CONTEXT_AMD64         0x00100000U
#define CONTEXT_CONTROL       0x01U
#define CONTEXT_INTEGER       0x02U
#define CONTEXT_SEGMENTS      0x04U
#define CONTEXT_FLOATING      0x08U
#define CONTEXT_DEBUG         0x10U
#define CONTEXT_PARTS         0x1FU
#define CONTEXT_ALIGNMENT     16
#define SETTABLE_MXCSR        0xFFBFU
#define SELECTOR_CODE         0x33U
#define SELECTOR_DATA         0x2BU
#define SELECTOR_TEB          0x53U

struct win_context {
	u64 home[6];
	u32 flags, mxcsr;
	u16 cs, ds, es, fs, gs, ss;
	u32 eflags;
	u64 dr[6];
	struct_group(general, u64 ax, cx, dx, bx, sp, bp, si, di, r8, r9, r10, r11, r12, r13, r14, r15;);
	u64 ip;
	u8 fxsave[512];
	u8 vector[0x4D0 - 0x300];
};
static_assert(offsetof(struct win_context, ax) == 0x78);
static_assert(offsetof(struct win_context, fxsave) == 0x100);
static_assert(sizeof(struct win_context) == 0x4D0);

/* The end of the 512 bytes is Linux' own, and an XSAVE header may follow. */
#define FX_SHARED             464
#define FX_MXCSR              24
#define FX_CONTROL_WORD       0
#define XSTATE_BV_AT          512
#define XSTATE_X87_SSE        3ULL

/* ---- Pausing ---- */

void gb_pause_init(struct gb_ps_pause *p)
{
	init_waitqueue_head(&p->change);
	spin_lock_init(&p->lock);
}

void gb_pause_free(struct gb_ps_pause *p)
{
	kfree(p->later);
}

static bool must_stand(const struct gb_ps_pause *p)
{
	return atomic_read(&p->count) || atomic_read(&p->holds);
}

NTSTATUS gb_pause_register(u64 slot)
{
	PETHREAD thread = gb_ps_current_thread();
	struct gb_ps_pause *p = gb_ps_pause_of(thread);

	if (!p || !slot || !access_ok(u64_to_user_ptr(slot), sizeof(u64)))
		return STATUS_INVALID_PARAMETER;
	gb_ps_set_pausable(gb_ps_current_process());
	WRITE_ONCE(p->slot, slot);
	smp_mb(); /* pairs with those that count up: one of us sends the signal */
	if (must_stand(p) || READ_ONCE(p->ending))
		send_sig(GB_PAUSE_SIGNAL, current, 1);
	return STATUS_SUCCESS;
}

static NTSTATUS write_registers(struct gb_ps_vm_target *vm, u64 address, struct win_context *c);

/* The calling thread is where others can find its registers. It takes those along that were kept for it. */
static void stand_still(struct gb_ps_pause *p, u64 frame)
{
	struct win_context *later;

	do {
		spin_lock(&p->lock);
		later = p->later;
		p->later = NULL;
		if (!later) {
			p->frame = frame;
			smp_store_release(&p->parked, true);
		}
		spin_unlock(&p->lock);
		if (later)
			write_registers(NULL, frame, later);
		kfree(later);
	} while (later);
	wake_up_all(&p->change);
}

/* STATUS_KERNEL_APC when another signal wants the thread: it calls again after that. */
NTSTATUS gb_pause_here(u64 frame, u32 *exit_status)
{
	struct gb_ps_pause *p = gb_ps_pause_of(gb_ps_current_thread());
	int interrupted = 0;

	if (!p)
		return STATUS_INVALID_PARAMETER;
	gb_ke_apc_point();
	if (frame) {
		stand_still(p, frame);
		interrupted = wait_event_interruptible(p->change, !must_stand(p) || READ_ONCE(p->ending));
		WRITE_ONCE(p->parked, false);
	}
	if (smp_load_acquire(&p->ending)) {
		*exit_status = (u32)p->end_status;
		return STATUS_THREAD_IS_TERMINATING;
	}
	return interrupted ? STATUS_KERNEL_APC : STATUS_SUCCESS;
}

NTSTATUS gb_pause_first_context(u64 address)
{
	struct gb_ps_pause *p = gb_ps_pause_of(gb_ps_current_thread());

	if (!p || !access_ok(u64_to_user_ptr(address), sizeof(struct win_context)))
		return STATUS_INVALID_PARAMETER;
	WRITE_ONCE(p->first, address);
	return STATUS_SUCCESS;
}

void gb_pause_in_service(bool yes)
{
	struct gb_ps_pause *p = gb_ps_pause_of(gb_ps_current_thread());

	if (!p)
		return;
	WRITE_ONCE(p->in_service, yes);
	smp_mb(); /* pairs with gb_pause_end(): one of us sees the other */
	if (yes && READ_ONCE(p->ending))
		set_thread_flag(TIF_NOTIFY_SIGNAL);
}

bool gb_pause_is_ending(void)
{
	const struct gb_ps_pause *p = gb_ps_pause_of(gb_ps_current_thread());

	return p && READ_ONCE(p->ending);
}

static NTSTATUS call_for_attention(PETHREAD thread, struct gb_ps_pause *p)
{
	struct task_struct *task = gb_ps_get_task(thread);

	if (!task)
		return STATUS_THREAD_IS_TERMINATING;
	if (READ_ONCE(p->slot)) /* else gb_pause_register does it */
		send_sig(GB_PAUSE_SIGNAL, task, 1);
	put_task_struct(task);
	return STATUS_SUCCESS;
}

/* Its program is in the middle of something, or it waits: it looks for kernel APCs in gb_pause_here(). */
void gb_pause_interrupt(PETHREAD thread)
{
	struct gb_ps_pause *p = gb_ps_pause_of(thread);

	if (p)
		call_for_attention(thread, p);
}

/* The answers are those of Windows 11, also the count of 0 when there are too many. */
NTSTATUS gb_pause_change(PETHREAD thread, bool pause, u32 __user *previous)
{
	struct gb_ps_pause *p = gb_ps_pause_of(thread);
	int old;

	if (!p)
		return STATUS_INVALID_HANDLE;
	if (pause && !gb_ps_is_pausable(gb_ps_thread_process(thread)))
		return STATUS_NOT_SUPPORTED;
	do {
		old = atomic_read(&p->count);
		if (previous && put_user(pause && old >= MOST_PAUSES ? 0 : (u32)old, previous))
			return STATUS_ACCESS_VIOLATION;
		if (pause && old >= MOST_PAUSES)
			return STATUS_TOO_MANY;
		if (!pause && !old)
			return STATUS_SUCCESS;
	} while (atomic_cmpxchg(&p->count, old, pause ? old + 1 : old - 1) != old);
	if (!pause) {
		if (old == 1)
			wake_up_all(&p->change);
		return STATUS_SUCCESS;
	}
	return old ? STATUS_SUCCESS : call_for_attention(thread, p);
}

/* Ends the wait of a thread whose signals are blocked, as task_work does. It goes back to the loader, which asks why. */
static void end_its_wait(PETHREAD thread, const struct gb_ps_pause *p)
{
	struct task_struct *task = gb_ps_get_task(thread);

	if (!task)
		return;
	if (READ_ONCE(p->in_service)) {
		set_tsk_thread_flag(task, TIF_NOTIFY_SIGNAL);
		smp_mb__after_atomic();
		if (READ_ONCE(task->__state) & TASK_INTERRUPTIBLE)
			wake_up_process(task);
	}
	put_task_struct(task);
}

NTSTATUS gb_pause_end(PETHREAD thread, NTSTATUS status)
{
	struct gb_ps_pause *p = gb_ps_pause_of(thread);
	NTSTATUS st;

	if (!p)
		return STATUS_INVALID_HANDLE;
	if (gb_ps_end_before_start(thread, status))
		return STATUS_SUCCESS;
	if (!gb_ps_is_pausable(gb_ps_thread_process(thread)))
		return STATUS_NOT_SUPPORTED;
	spin_lock(&p->lock);
	if (!p->ending) { /* the first one decides */
		p->end_status = status;
		smp_store_release(&p->ending, true);
	}
	spin_unlock(&p->lock);
	st = call_for_attention(thread, p);
	wake_up_all(&p->change);
	end_its_wait(thread, p);
	gb_w32_end_waits(thread);
	return st;
}

u32 gb_pause_count(PETHREAD thread)
{
	struct gb_ps_pause *p = gb_ps_pause_of(thread);

	return p ? (u32)atomic_read(&p->count) : 0;
}

NTSTATUS gb_pause_process(PEPROCESS process, bool pause)
{
	PETHREAD thread;

	if (gb_ps_has_ended(process))
		return STATUS_PROCESS_IS_TERMINATING;
	gb_ps_for_each_thread(process, thread)
		gb_ps_adjust_suspend_count(thread, pause, NULL);
	return STATUS_SUCCESS;
}

static NTSTATUS change_process(const u64 *a, bool pause)
{
	const HANDLE h = (HANDLE)(uintptr_t)a[0];
	ACCESS_MASK granted;
	PVOID process;
	NTSTATUS st;

	if (h == CURRENT_PROCESS)
		return gb_pause_process(gb_ps_current_process(), pause);
	if (gb_ob_is_out_of_reach(h))
		return STATUS_INVALID_HANDLE;
	st = gb_ob_reference_by_handle(h, gb_ps_process_type, &process, &granted);
	if (!NT_SUCCESS(st))
		return st;
	st = granted & PROCESS_SUSPEND ? gb_pause_process(process, pause) : STATUS_ACCESS_DENIED;
	gb_ob_dereference(process);
	return st;
}

NTSTATUS gb_svc_NtSuspendProcess(const u64 *a)
{
	return change_process(a, true);
}

NTSTATUS gb_svc_NtResumeProcess(const u64 *a)
{
	return change_process(a, false);
}

/* ---- Registers of other threads ---- */

/* The parts of @from that @parts names */
static void take_over(struct win_context *to, const struct win_context *from, u32 parts)
{
	if (parts & CONTEXT_CONTROL) {
		to->ip = from->ip;
		to->sp = from->sp;
		to->eflags = from->eflags;
	}
	if (parts & CONTEXT_INTEGER) {
		const u64 sp = to->sp;

		to->general = from->general;
		to->sp = sp;
	}
	if (parts & CONTEXT_FLOATING) {
		memcpy(to->fxsave, from->fxsave, sizeof(to->fxsave));
		to->mxcsr = from->mxcsr;
	}
}

/* False when the thread has come by in between: then its frame is the place. */
static bool keep_for_later(struct gb_ps_pause *p, const struct win_context *c, NTSTATUS *st)
{
	struct win_context *new = kzalloc(sizeof(*new), GFP_KERNEL);
	bool kept = false;

	if (!new) {
		*st = STATUS_INSUFFICIENT_RESOURCES;
		return true;
	}
	spin_lock(&p->lock);
	if (!p->parked) {
		if (!p->later)
			swap(p->later, new);
		take_over(p->later, c, c->flags);
		p->later->flags |= c->flags;
		kept = true;
	}
	spin_unlock(&p->lock);
	kfree(new);
	*st = STATUS_SUCCESS;
	return kept;
}

static void add_what_is_kept(struct gb_ps_pause *p, struct win_context *c)
{
	spin_lock(&p->lock);
	if (p->later)
		take_over(c, p->later, p->later->flags & c->flags);
	spin_unlock(&p->lock);
}

/* Where the registers of a thread are saved that does not run now, and what tells that it has not run since */
struct place {
	u64 frame;
	unsigned long switches;
	bool parked;
};

static bool find_frame(struct task_struct *task, struct gb_ps_pause *p, struct gb_ps_vm_target *vm, struct place *at)
{
	if (smp_load_acquire(&p->parked)) {
		at->parked = true;
		at->frame = READ_ONCE(p->frame);
		return true;
	}
	at->parked = false;
	at->switches = READ_ONCE(task->nvcsw) + READ_ONCE(task->nivcsw);
	return READ_ONCE(task->__state) != TASK_RUNNING &&
	       gb_ps_access_vm_target(vm, READ_ONCE(p->slot), &at->frame, sizeof(at->frame), false) == sizeof(at->frame) &&
	       at->frame;
}

static bool still_there(struct task_struct *task, const struct place *at)
{
	return at->parked || (READ_ONCE(task->__state) != TASK_RUNNING &&
			      at->switches == READ_ONCE(task->nvcsw) + READ_ONCE(task->nivcsw));
}

/* @vm: NULL for the calling program */
static bool copy_frame(struct gb_ps_vm_target *vm, u64 address, void *data, int bytes, bool write)
{
	if (!vm)
		return !(write ? copy_to_user(u64_to_user_ptr(address), data, bytes) :
				 copy_from_user(data, u64_to_user_ptr(address), bytes));
	return gb_ps_access_vm_target(vm, address, data, bytes, write) == bytes;
}

static NTSTATUS read_registers(struct gb_ps_vm_target *vm, u64 address, struct win_context *c)
{
	const u32 wanted = c->flags;
	struct gb_signal_frame f;

	if (!copy_frame(vm, address, &f, sizeof(f), false))
		return STATUS_UNSUCCESSFUL;
	if (wanted & CONTEXT_CONTROL) {
		c->ip = f.ip;
		c->sp = f.sp;
		c->eflags = (u32)f.eflags;
		c->cs = SELECTOR_CODE;
		c->ss = SELECTOR_DATA;
	}
	if (wanted & CONTEXT_INTEGER) {
		c->ax = f.ax;
		c->cx = f.cx;
		c->dx = f.dx;
		c->bx = f.bx;
		c->bp = f.bp;
		c->si = f.si;
		c->di = f.di;
		c->r8 = f.r8;
		c->r9 = f.r9;
		c->r10 = f.r10;
		c->r11 = f.r11;
		c->r12 = f.r12;
		c->r13 = f.r13;
		c->r14 = f.r14;
		c->r15 = f.r15;
	}
	if (wanted & CONTEXT_SEGMENTS) {
		c->ds = c->es = c->gs = SELECTOR_DATA;
		c->fs = SELECTOR_TEB;
	}
	if (wanted & CONTEXT_FLOATING) {
		memset(c->fxsave + FX_SHARED, 0, sizeof(c->fxsave) - FX_SHARED);
		if (!f.fpstate || !copy_frame(vm, f.fpstate, c->fxsave, FX_SHARED, false))
			return STATUS_UNSUCCESSFUL;
		memcpy(&c->mxcsr, c->fxsave + FX_MXCSR, sizeof(c->mxcsr));
	}
	if (wanted & CONTEXT_DEBUG) /* hardware breakpoints are not done */
		memset(c->dr, 0, sizeof(c->dr));
	return STATUS_SUCCESS;
}

static bool set_floating(struct gb_ps_vm_target *vm, u64 fpstate, u8 *fx)
{
	u64 present;
	u32 mxcsr;

	memcpy(&mxcsr, fx + FX_MXCSR, sizeof(mxcsr));
	mxcsr &= SETTABLE_MXCSR; /* the processor does not load others */
	memcpy(fx + FX_MXCSR, &mxcsr, sizeof(mxcsr));
	if (!fpstate || !copy_frame(vm, fpstate, fx, FX_SHARED, true))
		return false;
	/* What the header does not name, gets its first value instead of the one in memory. */
	return copy_frame(vm, fpstate + XSTATE_BV_AT, &present, sizeof(present), false) &&
	       (present |= XSTATE_X87_SSE, copy_frame(vm, fpstate + XSTATE_BV_AT, &present, sizeof(present), true));
}

static void set_registers(struct gb_signal_frame *f, const struct win_context *c)
{
	if (c->flags & CONTEXT_CONTROL) {
		f->ip = c->ip;
		f->sp = c->sp;
		f->eflags = (f->eflags & ~(u64)GB_SETTABLE_EFLAGS) | (c->eflags & GB_SETTABLE_EFLAGS);
	}
	if (c->flags & CONTEXT_INTEGER) {
		f->ax = c->ax;
		f->cx = c->cx;
		f->dx = c->dx;
		f->bx = c->bx;
		f->bp = c->bp;
		f->si = c->si;
		f->di = c->di;
		f->r8 = c->r8;
		f->r9 = c->r9;
		f->r10 = c->r10;
		f->r11 = c->r11;
		f->r12 = c->r12;
		f->r13 = c->r13;
		f->r14 = c->r14;
		f->r15 = c->r15;
	}
}

static NTSTATUS write_registers(struct gb_ps_vm_target *vm, u64 address, struct win_context *c)
{
	struct gb_signal_frame f;

	if (!copy_frame(vm, address, &f, sizeof(f), false))
		return STATUS_UNSUCCESSFUL;
	set_registers(&f, c);
	if ((c->flags & CONTEXT_FLOATING) && !set_floating(vm, f.fpstate, c->fxsave))
		return STATUS_UNSUCCESSFUL;
	return copy_frame(vm, address, &f, sizeof(f), true) ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
}

/* STATUS_NOT_IMPLEMENTED for a thread in 64-bit code: wow64cpu.dll has saved the 32-bit registers then. */
static NTSTATUS registers32(struct gb_ps_vm_target *vm, u64 address, struct gb_context32 *c, bool write)
{
	struct gb_signal_frame f;
	NTSTATUS st = STATUS_UNSUCCESSFUL;
	u8 *fx = kzalloc(GB_FXSAVE_BYTES, GFP_KERNEL);

	if (!fx)
		return STATUS_INSUFFICIENT_RESOURCES;
	if (!copy_frame(vm, address, &f, sizeof(f), false) || !f.fpstate || !copy_frame(vm, f.fpstate, fx, FX_SHARED, false))
		goto out;
	st = STATUS_NOT_IMPLEMENTED;
	if (f.cs != GB_SELECTOR_CODE32)
		goto out;
	st = STATUS_SUCCESS;
	if (!write)
		gb_context32_read(c, &f, fx);
	else if ((gb_context32_write(c, &f, fx) && !set_floating(vm, f.fpstate, fx)) ||
		 !copy_frame(vm, address, &f, sizeof(f), true))
		st = STATUS_UNSUCCESSFUL;
out:
	kfree(fx);
	return st;
}

/*
 * Reads or writes the registers of a thread, paused or not. It stands still meanwhile. If it went on in between, it
 * comes to a stop soon, and then this starts again. Either @c or @c32 is given.
 */
static NTSTATUS with_registers(PETHREAD thread, struct win_context *c, struct gb_context32 *c32, bool write)
{
	const unsigned long deadline = jiffies + PATIENCE;
	struct gb_ps_pause *p = gb_ps_pause_of(thread);
	struct task_struct *task = gb_ps_get_task(thread);
	struct gb_ps_vm_target vm;
	struct place at;
	NTSTATUS st;

	if (!task)
		return STATUS_THREAD_IS_TERMINATING;
	st = gb_ps_get_vm_target(gb_ps_thread_process(thread), &vm);
	if (!NT_SUCCESS(st)) {
		put_task_struct(task);
		return st;
	}
	atomic_inc(&p->holds);
	st = call_for_attention(thread, p);
	while (NT_SUCCESS(st)) {
		if (find_frame(task, p, &vm, &at)) {
			if (c32) {
				st = at.parked ? registers32(&vm, at.frame, c32, write) : STATUS_NOT_IMPLEMENTED;
				break;
			}
			if (write && !at.parked) {
				if (keep_for_later(p, c, &st))
					break;
				continue;
			}
			st = write ? write_registers(&vm, at.frame, c) : read_registers(&vm, at.frame, c);
			if (!write && !at.parked)
				add_what_is_kept(p, c);
			if (still_there(task, &at))
				break;
			st = STATUS_SUCCESS;
		}
		if (gb_ps_has_ended(thread))
			st = STATUS_THREAD_IS_TERMINATING;
		else if (time_after(jiffies, deadline) || fatal_signal_pending(current))
			st = STATUS_UNSUCCESSFUL;
		else
			wait_event_timeout(p->change, READ_ONCE(p->parked), 1);
	}
	if (atomic_dec_and_test(&p->holds))
		wake_up_all(&p->change);
	gb_ps_put_vm_target(&vm);
	put_task_struct(task);
	return st;
}

/* A thread that is held at its start: its first registers are in its memory. */
static NTSTATUS first_registers(PETHREAD thread, struct win_context *c, bool write)
{
	const u64 address = READ_ONCE(gb_ps_pause_of(thread)->first);
	struct win_context *first = kmalloc(sizeof(*first), GFP_KERNEL);
	const u32 parts = c->flags;
	struct gb_ps_vm_target vm;
	NTSTATUS st;

	if (!first)
		return STATUS_INSUFFICIENT_RESOURCES;
	st = gb_ps_get_vm_target(gb_ps_thread_process(thread), &vm);
	if (!NT_SUCCESS(st))
		goto out;
	st = STATUS_UNSUCCESSFUL;
	if (address && copy_frame(&vm, address, first, sizeof(*first), false)) {
		take_over(write ? first : c, write ? c : first, parts);
		if (write)
			first->flags |= parts;
		if (!write || copy_frame(&vm, address, first, sizeof(*first), true))
			st = STATUS_SUCCESS;
	}
	gb_ps_put_vm_target(&vm);
out:
	kfree(first);
	return st;
}

static NTSTATUS context_service(const u64 *a, bool write)
{
	void __user *user = u64_to_user_ptr(a[1]);
	const HANDLE h = (HANDLE)(uintptr_t)a[0];
	const ACCESS_MASK right = write ? THREAD_SET_CONTEXT : THREAD_GET_CONTEXT;
	struct win_context *c;
	ACCESS_MASK granted;
	struct gb_ps_pause *p;
	PVOID thread;
	NTSTATUS st;

	if (h == CURRENT_THREAD) /* the loader has its registers at hand */
		return STATUS_NOT_SUPPORTED;
	if (gb_ob_is_out_of_reach(h))
		return STATUS_INVALID_HANDLE;
	st = gb_ob_reference_by_handle(h, gb_ps_thread_type, &thread, &granted);
	if (!NT_SUCCESS(st))
		return st;
	c = kmalloc(sizeof(*c), GFP_KERNEL);
	p = gb_ps_pause_of(thread);
	st = STATUS_ACCESS_DENIED;
	if (!(granted & right))
		goto out;
	st = STATUS_NOT_SUPPORTED;
	if (thread == gb_ps_current_thread() || !p || !READ_ONCE(p->slot))
		goto out;
	st = STATUS_INSUFFICIENT_RESOURCES;
	if (!c)
		goto out;
	st = STATUS_MISALIGNED;
	if (a[1] % CONTEXT_ALIGNMENT)
		goto out;
	st = STATUS_ACCESS_VIOLATION;
	if (copy_from_user(c, user, sizeof(*c)))
		goto out;
	c->flags = (c->flags & CONTEXT_PARTS) | CONTEXT_AMD64;
	st = gb_ps_waits_for_start(thread) ? first_registers(thread, c, write) : with_registers(thread, c, NULL, write);
	if (NT_SUCCESS(st) && !write && copy_to_user(user, c, sizeof(*c)))
		st = STATUS_ACCESS_VIOLATION;
out:
	kfree(c);
	gb_ob_dereference(thread);
	return st;
}

/* Where wow64cpu.dll has the 32-bit registers of a thread while it is in 64-bit code */
#define TEB_CPU_AREA         0x1488 /* TlsSlots[WOW64_TLS_CPURESERVED] */
#define CPU_AREA_CONTEXT     4
#define SELECTOR_LOCAL       BIT(2) /* of the LDT */
#define CPU_AREA_RELOAD      BIT(0) /* of the 16-bit flags at its start: take all registers from there */
#define CONTEXT32_PARTS      0x3FU
#define CONTEXT32_SEGMENTS   0x04U
#define CONTEXT32_XSTATE     0x40U
#define CONTEXT32_I386       0x10000U
#define CONTEXT32_REPORTED   0xC0000000U
#define CONTEXT32_ASKS       0x40000000U /* for the state of the thread: */
#define CONTEXT32_IN_SERVICE 0x10000000U
#define CONTEXT32_IN_START   0x08000000U

static const struct {
	u32 flag, from, to;
} context32_parts[] = {
	{ 0x01, offsetof(struct gb_context32, bp), offsetof(struct gb_context32, fxsave) },
	{ 0x02, offsetof(struct gb_context32, di), offsetof(struct gb_context32, bp) },
	{ CONTEXT32_SEGMENTS, offsetof(struct gb_context32, gs), offsetof(struct gb_context32, di) },
	{ 0x08, offsetof(struct gb_context32, x87), offsetof(struct gb_context32, gs) },
	{ 0x10, offsetof(struct gb_context32, dr), offsetof(struct gb_context32, x87) },
	{ 0x20, offsetof(struct gb_context32, fxsave), sizeof(struct gb_context32) },
};

/*
 * The parts are copied as they are, also selectors and flags no processor would take: wow64cpu.dll looks at them. Only
 * the selector of the TEB is another one here, and nobody is told.
 */
static NTSTATUS saved_registers32(PETHREAD thread, struct gb_context32 *c, bool write)
{
	const u64 teb = READ_ONCE(*(u64 *)gb_ps_field(thread, gb_ps_layout.kthread_teb));
	const bool own = thread == gb_ps_current_thread();
	struct gb_ps_vm_target vm;
	NTSTATUS st = STATUS_SUCCESS;
	u64 area = 0;
	u16 flags;
	u32 i, fs;

	if (!teb)
		return STATUS_UNSUCCESSFUL;
	if (!own)
		st = gb_ps_get_vm_target(gb_ps_thread_process(thread), &vm);
	if (!NT_SUCCESS(st))
		return st;
	st = STATUS_UNSUCCESSFUL;
	if (!copy_frame(own ? NULL : &vm, teb + TEB_CPU_AREA, &area, sizeof(area), false) || !area)
		goto out;
	if (write && (c->flags & CONTEXT32_SEGMENTS) && (u16)c->fs == GB_SELECTOR_TEB32) {
		if (!copy_frame(own ? NULL : &vm, area + CPU_AREA_CONTEXT + offsetof(struct gb_context32, fs), &fs, sizeof(fs), false))
			goto out;
		c->fs = fs;
	}
	for (i = 0; i < ARRAY_SIZE(context32_parts); i++) {
		const u32 from = context32_parts[i].from, bytes = context32_parts[i].to - from;

		if ((c->flags & context32_parts[i].flag) &&
		    !copy_frame(own ? NULL : &vm, area + CPU_AREA_CONTEXT + from, (u8 *)c + from, bytes, write))
			goto out;
	}
	if (!write && (c->flags & CONTEXT32_SEGMENTS) && ((u16)c->fs & SELECTOR_LOCAL))
		c->fs = GB_SELECTOR_TEB32;
	if (write) {
		if (!copy_frame(own ? NULL : &vm, area, &flags, sizeof(flags), false))
			goto out;
		flags |= CPU_AREA_RELOAD;
		if (!copy_frame(own ? NULL : &vm, area, &flags, sizeof(flags), true))
			goto out;
	}
	st = STATUS_SUCCESS;
out:
	if (!own)
		gb_ps_put_vm_target(&vm);
	return st;
}

NTSTATUS gb_pause_context32(PETHREAD thread, u64 user, bool write)
{
	const bool waits_for_start = gb_ps_waits_for_start(thread);
	struct gb_ps_pause *p = gb_ps_pause_of(thread);
	struct gb_context32 *c;
	u32 state = 0, wanted;
	NTSTATUS st;

	if (!READ_ONCE(*(u64 *)gb_ps_field(gb_ps_thread_process(thread), gb_ps_layout.eprocess_wow64_process)))
		return STATUS_INVALID_PARAMETER;
	if (gb_ps_has_ended(thread))
		return STATUS_UNSUCCESSFUL;
	c = kmalloc(sizeof(*c), GFP_KERNEL);
	if (!c)
		return STATUS_INSUFFICIENT_RESOURCES;
	st = STATUS_ACCESS_VIOLATION;
	if (copy_from_user(c, u64_to_user_ptr(user), sizeof(*c)))
		goto out;
	st = STATUS_INVALID_PARAMETER;
	wanted = c->flags;
	if (wanted & CONTEXT32_XSTATE)
		goto out;
	st = STATUS_NOT_IMPLEMENTED; /* that is: it is in 64-bit code */
	if (thread != gb_ps_current_thread() && p && READ_ONCE(p->slot) && !waits_for_start)
		st = with_registers(thread, NULL, c, write);
	if (st == STATUS_NOT_IMPLEMENTED) {
		state = waits_for_start ? CONTEXT32_IN_START : CONTEXT32_IN_SERVICE;
		st = saved_registers32(thread, c, write);
	}
	if (!NT_SUCCESS(st) || write)
		goto out;
	c->flags = CONTEXT32_I386 | (wanted & CONTEXT32_PARTS);
	if (wanted & CONTEXT32_ASKS)
		c->flags |= (wanted & CONTEXT32_REPORTED) | state;
	if (copy_to_user(u64_to_user_ptr(user), c, sizeof(*c)))
		st = STATUS_ACCESS_VIOLATION;
out:
	kfree(c);
	return st;
}

NTSTATUS gb_svc_NtGetContextThread(const u64 *a)
{
	return context_service(a, false);
}

NTSTATUS gb_svc_NtSetContextThread(const u64 *a)
{
	return context_service(a, true);
}
