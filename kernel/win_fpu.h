/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Floating-point/SIMD state of Windows kernel code running in Linux ring 0.
 *
 * Windows x64 kernel code uses SSE freely (xmm6-15 are callee-saved) and may
 * be preempted, sleep or take page faults while values live in xmm registers.
 * Linux does not preserve kernel-mode FPU registers across those events, so
 * every task running Windows code gets its own FPU context: entering Windows
 * code moves the task's user FPU state to memory, marks the CPU's kernel FPU
 * as in use (interrupt-context FPU users fall back to integer code), and a
 * preempt notifier saves and restores the Windows registers when the task is
 * switched out and back in.
 */
#ifndef _GLASSBONE_WIN_FPU_H
#define _GLASSBONE_WIN_FPU_H

#include <linux/types.h>
#include <linux/preempt.h>

/* XSAVE area for x87, SSE and AVX (legacy 512 + header 64 + AVX 256), rounded up */
#define GB_WFPU_AREA_SIZE 1024

/* Per-thread context, embedded in the thread object (nt_ps.c) */
struct gb_bc_trap;
struct gb_processor;

/* The locks that a driver has on this thread, see nt_ex_lock.h */
#define GB_LOCKS_INSIDE 16U /* more of them are rare and get memory of their own */

struct gb_held_lock {
	void *lock;
	u8 kind;
};

struct gb_wfpu_thread {
	struct preempt_notifier notifier;
	struct gb_bc_trap       *guard;  /* innermost guarded call on this Linux task */
	unsigned int            depth;   /* nesting of Windows calls in task context */
	void                    *stack;  /* own stack for driver calls, or NULL */
	bool                    thrown_away; /* what was on it, since somebody looked */
	u8                      irql;    /* these four: nt_ke_dpc.c */
	bool                    move_later; /* to its new processors, when it is below DISPATCH_LEVEL */
	u64                     affinity;   /* that a driver has set, or 0 */
	struct gb_processor     *processor; /* that it has for itself, at DISPATCH_LEVEL */
	u32                     locks;   /* places in use, some of them empty */
	u32                     more_room;
	struct gb_held_lock     *more;
	struct gb_held_lock     lock[GB_LOCKS_INSIDE];
	u8                      area[GB_WFPU_AREA_SIZE] __aligned(64);
};

/* What one entry did, so the matching exit can undo it */
struct gb_wfpu_frame {
	struct gb_wfpu_thread *thread;
	void *owned_alloc;
	unsigned int prior_depth;
	u8 mode;
	u8 irq_slot;
};

int  gb_wfpu_init(void);
void gb_wfpu_exit_module(void);

void gb_wfpu_enter(struct gb_wfpu_frame *frame);
void gb_wfpu_leave(struct gb_wfpu_frame *frame);
void gb_wfpu_unwind_current(void);

/* A stack of Windows' size for the guarded driver calls of a worker (win_fpu.c) */
bool gb_driver_stack_alloc(struct gb_wfpu_thread *t);
void gb_driver_stack_free(struct gb_wfpu_thread *t);
/* Stacks that something still points into, one after the other */
void gb_driver_stack_keep(struct gb_wfpu_thread *t, void **kept);
void gb_driver_stacks_free(void *kept);
/* Runs @fn on that stack */
void gb_on_stack(struct gb_wfpu_thread *t, void (*fn)(void *arg), void *arg);
void gb_driver_stack_limits(uintptr_t sp, uintptr_t *low, uintptr_t *high);

#endif /* _GLASSBONE_WIN_FPU_H */
