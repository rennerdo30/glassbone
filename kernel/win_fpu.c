// SPDX-License-Identifier: GPL-2.0-only
/*
 * Floating-point/SIMD state of Windows kernel code running in Linux ring 0.
 * See win_fpu.h for the model.
 *
 * Task context, outermost entry:
 *   kernel_fpu_begin()/kernel_fpu_end() move the user FPU state to memory
 *   (TIF_NEED_FPU_LOAD: it is restored on the return to user mode). Then the
 *   CPU's kernel FPU is marked busy, a preempt notifier is registered for the
 *   task and MXCSR gets its default value. sched_out saves the registers into
 *   the thread's area and releases the CPU's kernel FPU; sched_in claims the
 *   new CPU's and restores them. The outermost exit unregisters and releases.
 *
 * Interrupt context: when the CPU's kernel FPU is free, kernel_fpu_begin_mask()
 * brackets the call. When it is busy, the interrupted code is Windows code on
 * this CPU; its registers are saved into a per-CPU slot and restored after.
 */
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/percpu.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/sizes.h>
#include <linux/mm.h>
#include <linux/mmap_lock.h>
#include <linux/preempt.h>
#include <linux/sched.h>
#include <linux/hardirq.h>
#include <asm/fpu/api.h>
#include <asm/cpufeature.h>

#include "seh.h"
#include "win_fpu.h"
#include "driver_host.h"
#include "nt_exports.h"
#include "nt_ps.h"
#include "nt_ex_lock.h"
#include "nt_worker.h"
#include "nt_ke_dpc.h"

/* XSAVE components saved for Windows code: x87, SSE, AVX */
#define GB_WFPU_XFEATURES 0x7ULL
/* MXCSR at entry: all exceptions masked, round to nearest */
#define GB_WFPU_MXCSR_DEFAULT 0x1F80U
/* Windows gives a thread with windows 72 KB of kernel stack (KERNEL_LARGE_STACK_SIZE), Linux gives
 * every thread 16 KB. The rest is for the Linux code that runs below the drivers.
 */
#define GB_DRIVER_STACK_SIZE (72U * SZ_1K + 24U * SZ_1K)
/* Interrupt nesting levels that may interrupt Windows code on one CPU */
#define GB_WFPU_IRQ_SLOTS 4

enum gb_wfpu_mode {
	GB_WFPU_NONE,
	GB_WFPU_NESTED,   /* already inside Windows code in this task */
	GB_WFPU_TASK,     /* outermost entry in task context */
	GB_WFPU_IRQ_KFPU, /* interrupt context, bracketed by kernel_fpu_begin */
	GB_WFPU_IRQ_SAVE, /* interrupt context over Windows code, registers saved */
};

struct gb_wfpu_irq_slots {
	u8           area[GB_WFPU_IRQ_SLOTS][GB_WFPU_AREA_SIZE] __aligned(64);
	unsigned int used;
};

/* The guard lives in the calling C frame, above the assembly return target.
 * Each W32 worker has its own FPU context even when several workers borrow
 * the same ETHREAD during nested user callbacks.
 */
struct gb_bc_trap {
	struct gb_bc_trap *prev;
	struct gb_wfpu_frame frame;
	u64 save[8];
	u64 attach_mark;
	struct gb_driver_scope *driver_mark;
	u32 lock_mark;
	KPROCESSOR_MODE mode;
	struct gb_ps_irql_state irql;
	u8 *xstate;
	bool triggered;
	bool uac;
};

/* Dynamically allocated: too large for the module's static per-CPU reserve */
static struct gb_wfpu_irq_slots __percpu *gb_wfpu_irq;

/*
 * The CPU's kernel-FPU flag: `kernel_fpu_allowed` (true when free) on
 * current kernels, `in_kernel_fpu` (true when busy) on older ones.
 * `fpu_fpregs_owner_ctx` is Linux's per-CPU lazy FPU owner cache; any CPU
 * whose hardware FPU registers we load with Windows state must clear it so
 * returning Linux user tasks never skip xrstor and observe Windows XMM state.
 */
static bool __percpu *gb_wfpu_flag;
static void * __percpu *gb_wfpu_owner_ctx;
static bool gb_wfpu_flag_means_free;
static u64 gb_wfpu_xfeatures;
static bool gb_wfpu_ready;

static void gb_wfpu_save(u8 *area)
{
	u32 lo = (u32)gb_wfpu_xfeatures, hi = (u32)(gb_wfpu_xfeatures >> 32);

	if (gb_wfpu_xfeatures)
		asm volatile("xsave64 (%0)" : : "r"(area), "a"(lo), "d"(hi) : "memory");
	else
		asm volatile("fxsave64 (%0)" : : "r"(area) : "memory");
}

static void gb_wfpu_restore(const u8 *area)
{
	u32 lo = (u32)gb_wfpu_xfeatures, hi = (u32)(gb_wfpu_xfeatures >> 32);

	if (gb_wfpu_xfeatures)
		asm volatile("xrstor64 (%0)" : : "r"(area), "a"(lo), "d"(hi) : "memory");
	else
		asm volatile("fxrstor64 (%0)" : : "r"(area) : "memory");
}

static void gb_wfpu_load_defaults(void)
{
	u32 mxcsr = GB_WFPU_MXCSR_DEFAULT;

	asm volatile("ldmxcsr %0" : : "m"(mxcsr));
}

/* Marks this CPU's kernel FPU busy (true) or free (false). */
static void gb_wfpu_set_cpu_busy(bool busy)
{
	*this_cpu_ptr(gb_wfpu_flag) = gb_wfpu_flag_means_free ? !busy : busy;
}

static void gb_wfpu_invalidate_cpu_owner(void)
{
	if (gb_wfpu_owner_ctx)
		*this_cpu_ptr(gb_wfpu_owner_ctx) = NULL;
}

static bool gb_wfpu_cpu_busy(void)
{
	bool v = *this_cpu_ptr(gb_wfpu_flag);

	return gb_wfpu_flag_means_free ? !v : v;
}

static void gb_wfpu_sched_out(struct preempt_notifier *pn, struct task_struct *next)
{
	struct gb_wfpu_thread *t = container_of(pn, struct gb_wfpu_thread, notifier);
	unsigned long flags;

	local_irq_save(flags);
	gb_wfpu_save(t->area);
	gb_wfpu_invalidate_cpu_owner();
	gb_wfpu_set_cpu_busy(false);
	local_irq_restore(flags);
}

static void gb_wfpu_sched_in(struct preempt_notifier *pn, int cpu)
{
	struct gb_wfpu_thread *t = container_of(pn, struct gb_wfpu_thread, notifier);
	struct gb_bc_trap *guard = READ_ONCE(t->guard);
	unsigned long flags;

	local_irq_save(flags);
	gb_wfpu_set_cpu_busy(true);
	gb_wfpu_invalidate_cpu_owner();
	gb_wfpu_restore(t->area);
	local_irq_restore(flags);
	/* No ETHREAD lookup or allocation from the scheduler. */
	if ((guard && guard->uac) || gb_ke_attach_uac_active())
		gb_uac_rearm();
}

static struct preempt_ops gb_wfpu_ops = {
	.sched_in  = gb_wfpu_sched_in,
	.sched_out = gb_wfpu_sched_out,
};

static void gb_wfpu_enter_irq(struct gb_wfpu_frame *frame)
{
	struct gb_wfpu_irq_slots *slots;

	if (!gb_wfpu_cpu_busy() && irq_fpu_usable()) {
		kernel_fpu_begin_mask(KFPU_MXCSR);
		frame->mode = GB_WFPU_IRQ_KFPU;
		return;
	}
	slots = this_cpu_ptr(gb_wfpu_irq);
	if (WARN_ON_ONCE(slots->used >= GB_WFPU_IRQ_SLOTS)) {
		frame->mode = GB_WFPU_NONE;
		return;
	}
	frame->irq_slot = (u8)slots->used++;
	gb_wfpu_save(slots->area[frame->irq_slot]);
	gb_wfpu_load_defaults();
	frame->mode = GB_WFPU_IRQ_SAVE;
}

void gb_wfpu_enter(struct gb_wfpu_frame *frame)
{
	struct gb_wfpu_thread *t;
	unsigned long flags;

	frame->thread = NULL;
	frame->owned_alloc = NULL;
	frame->mode = GB_WFPU_NONE;
	if (!gb_wfpu_ready)
		return;
	if (in_interrupt() || irqs_disabled()) {
		gb_wfpu_enter_irq(frame);
		return;
	}
	WARN_ONCE(!(current->flags & PF_KTHREAD), "glassbone: a driver runs on a program's thread, see nt_worker.h\n");
	t = gb_ps_current_wfpu();
	if (!t) {
		/* Teardown paths (e.g. opener release after ETHREAD unregister)
		 * can still invoke Windows driver cleanup in task context.
		 * Allocate a temporary 64-byte-aligned FPU save context so we
		 * never execute Windows SSE instructions on live user FPU regs.
		 */
		void *raw = kzalloc(sizeof(*t) + 64, GFP_KERNEL);

		if (!raw) {
			pr_warn_once("glassbone: no FPU context for Windows code in %s\n",
				     current->comm);
			return;
		}
		frame->owned_alloc = raw;
		t = PTR_ALIGN(raw, 64);
	}
	frame->thread = t;
	frame->prior_depth = t->depth;
	if (t->depth++) {
		frame->mode = GB_WFPU_NESTED;
		return;
	}
	/* Move current's user FPU state to memory and keep preemption disabled
	 * across the handoff so no other task can claim this CPU's lazy FPU
	 * owner before we mark the CPU busy and invalidate the owner cache.
	 */
	preempt_notifier_init(&t->notifier, &gb_wfpu_ops);
	kernel_fpu_begin();
	preempt_disable();
	kernel_fpu_end();

	local_irq_save(flags);
	gb_wfpu_set_cpu_busy(true);
	gb_wfpu_invalidate_cpu_owner();
	gb_wfpu_load_defaults();
	preempt_notifier_register(&t->notifier);
	local_irq_restore(flags);
	preempt_enable();
	frame->mode = GB_WFPU_TASK;
}

void gb_wfpu_leave(struct gb_wfpu_frame *frame)
{
	struct gb_wfpu_thread *t = frame->thread;
	unsigned long flags;

	switch (frame->mode) {
	case GB_WFPU_NESTED:
		/* A nonlocal exit can also skip unguarded nested calls. */
		t->depth = frame->prior_depth;
		break;
	case GB_WFPU_TASK:
		preempt_disable();
		local_irq_save(flags);
		preempt_notifier_unregister(&t->notifier);
		t->depth = 0;
		gb_wfpu_invalidate_cpu_owner();
		gb_wfpu_set_cpu_busy(false);
		local_irq_restore(flags);
		preempt_enable();
		kfree(frame->owned_alloc);
		break;
	case GB_WFPU_IRQ_KFPU:
		kernel_fpu_end();
		break;
	case GB_WFPU_IRQ_SAVE:
		gb_wfpu_restore(this_cpu_ptr(gb_wfpu_irq)->area[frame->irq_slot]);
		this_cpu_ptr(gb_wfpu_irq)->used--;
		break;
	default:
		break;
	}
}

void gb_wfpu_unwind_current(void)
{
	struct gb_wfpu_thread *t;
	unsigned long flags;

	if (!gb_wfpu_ready || in_interrupt())
		return;
	t = gb_ps_current_wfpu();
	/* PsTerminateSystemThread exits the entire stack without returning. */
	gb_locks_abandon(0);
	gb_irql_reset();
	gb_driver_scope_unwind(NULL);
	gb_ke_unwind_attachments(0);
	if (!t || !t->depth)
		return;
	while (t->guard) {
		struct gb_bc_trap *guard = t->guard;

		WRITE_ONCE(t->guard, guard->prev);
		kfree(guard->xstate);
	}
	gb_uac_clear();
	preempt_disable();
	local_irq_save(flags);
	preempt_notifier_unregister(&t->notifier);
	t->depth = 0;
	gb_wfpu_invalidate_cpu_owner();
	gb_wfpu_set_cpu_busy(false);
	local_irq_restore(flags);
	preempt_enable();
}

u64 gb_win64_call4(void *fn, u64 a1, u64 a2, u64 a3, u64 a4)
{
	struct gb_wfpu_frame frame;
	u64 ret;

	gb_wfpu_enter(&frame);
	ret = gb_win64_call4_raw(fn, a1, a2, a3, a4);
	gb_wfpu_leave(&frame);
	return ret;
}

u64 gb_win64_call6(void *fn, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5, u64 a6)
{
	struct gb_wfpu_frame frame;
	u64 ret;

	gb_wfpu_enter(&frame);
	ret = gb_win64_call6_raw(fn, a1, a2, a3, a4, a5, a6);
	gb_wfpu_leave(&frame);
	return ret;
}

u64 gb_win64_call_varargs(void *fn, const u64 *args, u32 nargs)
{
	struct gb_wfpu_frame frame;
	u64 ret;

	gb_wfpu_enter(&frame);
	ret = gb_win64_call_varargs_raw(fn, args, nargs);
	gb_wfpu_leave(&frame);
	return ret;
}

static bool gb_guard_enter(struct gb_bc_trap *guard, bool uac)
{
	struct gb_wfpu_thread *t;

	/* Guarded entry points run in task context. An IRQ sharing current
	 * must never jump into the interrupted task's saved stack.
	 */
	if (in_interrupt() || irqs_disabled())
		return false;
	gb_wfpu_enter(&guard->frame);
	t = guard->frame.thread;
	if (!t)
		return false;
	guard->prev = READ_ONCE(t->guard);
	guard->uac = uac || (guard->prev && guard->prev->uac);
	guard->triggered = false;
	guard->attach_mark = gb_ke_attachment_mark();
	guard->driver_mark = gb_driver_scope_mark();
	guard->lock_mark = gb_locks_mark();
	guard->mode = gb_ps_get_previous_mode();
	gb_ps_save_irql(&guard->irql);
	guard->xstate = NULL;
	if (guard->frame.prior_depth) {
		/* A skipped Win64 epilogue cannot restore its caller's XMM6-15.
		 * Keep the XSAVE image off the small kernel stack. A power-of-two
		 * kmalloc provides the required 64-byte alignment.
		 */
		guard->xstate = kzalloc(GB_WFPU_AREA_SIZE, GFP_ATOMIC);
		if (!guard->xstate) {
			gb_wfpu_leave(&guard->frame);
			return false;
		}
		gb_wfpu_save(guard->xstate);
	}
	WRITE_ONCE(t->guard, guard);
	return true;
}

static void gb_guard_leave(struct gb_bc_trap *guard)
{
	struct gb_wfpu_thread *t = guard->frame.thread;

	WRITE_ONCE(t->guard, guard->prev);
	gb_uac_clear();
	if (guard->triggered) {
		t->thrown_away = true;
		gb_locks_abandon(guard->lock_mark);
		gb_ps_set_previous_mode(guard->mode);
		gb_ps_restore_irql(&guard->irql);
		gb_ke_unwind_attachments(guard->attach_mark);
		if (guard->xstate)
			gb_wfpu_restore(guard->xstate);
	}
	kfree(guard->xstate);
	gb_wfpu_leave(&guard->frame);
	if ((guard->prev && guard->prev->uac) || gb_ke_attach_uac_active())
		gb_uac_rearm();
}

u64 gb_win64_call2_catch(void *fn, u64 a1, u64 a2)
{
	struct gb_bc_trap guard;
	u64 ret;

	if (!gb_guard_enter(&guard, false))
		return (u32)STATUS_INSUFFICIENT_RESOURCES;
	ret = gb_win64_call2_catch_raw(fn, a1, a2, guard.save);
	gb_guard_leave(&guard);
	return ret;
}

/* vmalloc puts an unmapped page behind every area, so an overflow cannot reach a neighbour. */
bool gb_driver_stack_alloc(struct gb_wfpu_thread *t)
{
	t->stack = vzalloc(GB_DRIVER_STACK_SIZE);
	return t->stack != NULL;
}

void gb_driver_stack_free(struct gb_wfpu_thread *t)
{
	vfree(t->stack);
	t->stack = NULL;
}

/* The lowest bytes of a stack are only used right before it overflows. They have the pointer to the next one. */
void gb_driver_stack_keep(struct gb_wfpu_thread *t, void **kept)
{
	*(void **)t->stack = *kept;
	*kept = t->stack;
	t->stack = NULL;
}

void gb_driver_stacks_free(void *kept)
{
	void *next;

	for (; kept; kept = next) {
		next = *(void **)kept;
		vfree(kept);
	}
}

struct gb_stack_job {
	void (*fn)(void *arg);
	void *arg;
};

asmlinkage void gb_stack_job_run(struct gb_stack_job *job);
asmlinkage void gb_on_stack_raw(struct gb_stack_job *job, void *stack_top);

/* gb_on_stack_raw() calls it on the other stack. */
asmlinkage __visible void gb_stack_job_run(struct gb_stack_job *job)
{
	job->fn(job->arg);
}

void gb_on_stack(struct gb_wfpu_thread *t, void (*fn)(void *arg), void *arg)
{
	struct gb_stack_job job = { .fn = fn, .arg = arg };

	gb_on_stack_raw(&job, (u8 *)t->stack + GB_DRIVER_STACK_SIZE);
}

static bool gb_on_driver_stack(const struct gb_wfpu_thread *t, uintptr_t sp)
{
	uintptr_t low = t ? (uintptr_t)t->stack : 0;

	return low && sp >= low && sp < low + GB_DRIVER_STACK_SIZE;
}

/* The bounds of the stack that sp is on: a driver's stack, or a Linux stack. After an
 * overflow sp is on the unmapped page below the driver stack.
 */
void gb_driver_stack_limits(uintptr_t sp, uintptr_t *low, uintptr_t *high)
{
	const struct gb_wfpu_thread *t = gb_ps_known_wfpu();

	if (gb_on_driver_stack(t, sp) || gb_on_driver_stack(t, sp + PAGE_SIZE)) {
		*low = (uintptr_t)t->stack;
		*high = *low + GB_DRIVER_STACK_SIZE;
	} else {
		*low = sp & ~(uintptr_t)(THREAD_SIZE - 1);
		*high = *low + THREAD_SIZE;
	}
}

u64 gb_win64_call_varargs_uac(void *fn, const u64 *args, u32 nargs)
{
	const struct gb_wfpu_thread *t;
	struct gb_bc_trap guard;
	void *stack_top = NULL;
	u64 ret;

	if (!gb_guard_enter(&guard, true))
		return (u32)STATUS_INSUFFICIENT_RESOURCES;
	t = guard.frame.thread;
	if (t->stack && !gb_on_driver_stack(t, (uintptr_t)&guard))
		stack_top = (u8 *)t->stack + GB_DRIVER_STACK_SIZE;
	ret = gb_win64_call_varargs_uac_raw(fn, args, nargs, guard.save, stack_top);
	gb_guard_leave(&guard);
	return ret;
}

void gb_uac_restore_if_active(void)
{
	struct gb_wfpu_thread *t;
	struct gb_bc_trap *guard;

	if (!gb_wfpu_ready || in_interrupt())
		return;
	t = gb_ps_current_wfpu();
	guard = t ? READ_ONCE(t->guard) : NULL;
	if ((guard && guard->uac) || gb_ke_attach_uac_active())
		gb_uac_rearm();
}

void gb_win64_try_bugcheck_unwind(u64 retval)
{
	struct gb_wfpu_thread *t;
	struct gb_bc_trap *guard;

	if (!gb_wfpu_ready || in_interrupt() || irqs_disabled())
		return;
	t = gb_ps_current_wfpu();
	guard = t ? READ_ONCE(t->guard) : NULL;
	if (guard) {
		guard->triggered = true;
		/* Remove skipped stack-backed driver scopes before the raw
		 * transfer invalidates their C frames. Preserve the outer owner.
		 */
		gb_driver_scope_unwind(guard->driver_mark);
		gb_win64_bugcheck_unwind_raw(guard->save, retval);
	}
}

/*
 * A driver may touch user memory that is not present. When another thread is changing the memory
 * map at that moment, Linux waits for the map's lock only if the faulting code has an exception
 * table entry; for other kernel code it reports a kernel bug. Drivers have no such entries, so a
 * mapping call at the wrong time crashed the system. Without registers the lock is always waited
 * for: lock_mm_and_find_vma(mm, address, regs), Linux 6.5 and later.
 */
static atomic_t gb_driver_fault_waits = ATOMIC_INIT(0);

static int gb_driver_fault_lock(struct kprobe *kp, struct pt_regs *regs)
{
	struct mm_struct *mm = (struct mm_struct *)regs->di;
	struct pt_regs *fault = (struct pt_regs *)regs->dx;
	const struct gb_wfpu_thread *t;
	const struct gb_bc_trap *guard;

	if (!fault || user_mode(fault))
		return 0;
	t = gb_ps_known_wfpu();
	guard = t ? READ_ONCE(t->guard) : NULL;
	if (!(guard && guard->uac) && !((current->flags & PF_KTHREAD) && gb_ke_attach_uac_active()))
		return 0;
	/* What Linux tries next; its failure was the crash. */
	if (mmap_read_trylock(mm))
		mmap_read_unlock(mm);
	else
		atomic_inc(&gb_driver_fault_waits);
	regs->dx = 0;
	return 0;
}

static struct kprobe gb_driver_fault_probe = {
	.symbol_name = "lock_mm_and_find_vma",
	.pre_handler = gb_driver_fault_lock,
};
static bool gb_driver_fault_probe_on;

static unsigned long gb_wfpu_kallsyms(const char *name)
{
	typedef unsigned long (*kallsyms_fn)(const char *name);
	struct kprobe kp = { .symbol_name = "kallsyms_lookup_name" };
	kallsyms_fn lookup;

	if (register_kprobe(&kp))
		return 0;
	lookup = (kallsyms_fn)kp.addr;
	unregister_kprobe(&kp);
	return lookup ? lookup(name) : 0;
}

static u64 gb_wfpu_xcr0(void)
{
	u32 lo, hi;

	asm volatile("xgetbv" : "=a"(lo), "=d"(hi) : "c"(0));
	return ((u64)hi << 32) | lo;
}

int gb_wfpu_init(void)
{
	unsigned long addr = gb_wfpu_kallsyms("kernel_fpu_allowed");
	unsigned long owner_addr;

	BUILD_BUG_ON(offsetof(struct gb_wfpu_thread, area) % 64 != 0);
	gb_wfpu_flag_means_free = true;
	if (!addr) {
		addr = gb_wfpu_kallsyms("in_kernel_fpu");
		gb_wfpu_flag_means_free = false;
	}
	if (!addr) {
		pr_err("glassbone: cannot find the kernel FPU state flag\n");
		return -ENOENT;
	}
	owner_addr = gb_wfpu_kallsyms("fpu_fpregs_owner_ctx");
	if (!owner_addr) {
		pr_err("glassbone: cannot find fpu_fpregs_owner_ctx\n");
		return -ENOENT;
	}
	gb_wfpu_flag = (bool __percpu *)addr;
	gb_wfpu_owner_ctx = (void * __percpu *)owner_addr;
	gb_wfpu_irq = alloc_percpu(struct gb_wfpu_irq_slots);
	if (!gb_wfpu_irq)
		return -ENOMEM;
	gb_wfpu_xfeatures = boot_cpu_has(X86_FEATURE_XSAVE) ?
		(gb_wfpu_xcr0() & GB_WFPU_XFEATURES) : 0;
	preempt_notifier_inc();
	gb_wfpu_ready = true;
	gb_driver_fault_probe_on = register_kprobe(&gb_driver_fault_probe) == 0;
	if (!gb_driver_fault_probe_on)
		pr_warn("glassbone: driver faults cannot wait for the memory map's lock\n");
	gb_seh_init(); /* without it, faults of drivers stay kernel bugs */
	return 0;
}

void gb_wfpu_exit_module(void)
{
	if (!gb_wfpu_ready)
		return;
	gb_seh_exit();
	if (gb_driver_fault_probe_on) {
		unregister_kprobe(&gb_driver_fault_probe);
		gb_driver_fault_probe_on = false;
		pr_info("glassbone: %d driver faults met a contended memory map\n",
			atomic_read(&gb_driver_fault_waits));
	}
	gb_wfpu_ready = false;
	preempt_notifier_dec();
	free_percpu(gb_wfpu_irq);
	gb_wfpu_irq = NULL;
}
