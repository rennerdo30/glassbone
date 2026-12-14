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
#include <linux/preempt.h>
#include <linux/sched.h>
#include <linux/hardirq.h>
#include <asm/fpu/api.h>
#include <asm/cpufeature.h>

#include "win_fpu.h"
#include "driver_host.h"
#include "nt_ps.h"

/* XSAVE components saved for Windows code: x87, SSE, AVX */
#define GB_WFPU_XFEATURES 0x7ULL
/* MXCSR at entry: all exceptions masked, round to nearest */
#define GB_WFPU_MXCSR_DEFAULT 0x1F80U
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

/* Dynamically allocated: too large for the module's static per-CPU reserve */
static struct gb_wfpu_irq_slots __percpu *gb_wfpu_irq;

/*
 * The CPU's kernel-FPU flag: `kernel_fpu_allowed` (true when free) on
 * current kernels, `in_kernel_fpu` (true when busy) on older ones.
 */
static bool __percpu *gb_wfpu_flag;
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

static bool gb_wfpu_cpu_busy(void)
{
	bool v = *this_cpu_ptr(gb_wfpu_flag);

	return gb_wfpu_flag_means_free ? !v : v;
}

static void gb_wfpu_sched_out(struct preempt_notifier *pn, struct task_struct *next)
{
	struct gb_wfpu_thread *t = container_of(pn, struct gb_wfpu_thread, notifier);

	gb_wfpu_save(t->area);
	gb_wfpu_set_cpu_busy(false);
}

static void gb_wfpu_sched_in(struct preempt_notifier *pn, int cpu)
{
	struct gb_wfpu_thread *t = container_of(pn, struct gb_wfpu_thread, notifier);

	gb_wfpu_set_cpu_busy(true);
	gb_wfpu_restore(t->area);
	gb_uac_restore_if_active();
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

	frame->mode = GB_WFPU_NONE;
	if (!gb_wfpu_ready)
		return;
	if (in_interrupt() || irqs_disabled()) {
		gb_wfpu_enter_irq(frame);
		return;
	}
	t = gb_ps_current_wfpu();
	if (!t) {
		pr_warn_once("glassbone: no FPU context for Windows code in %s\n", current->comm);
		return;
	}
	if (t->depth++) {
		frame->mode = GB_WFPU_NESTED;
		return;
	}
	/* Move the user FPU state to memory; it is reloaded on return to user mode */
	kernel_fpu_begin();
	kernel_fpu_end();

	preempt_disable();
	preempt_notifier_init(&t->notifier, &gb_wfpu_ops);
	preempt_notifier_register(&t->notifier);
	gb_wfpu_set_cpu_busy(true);
	gb_wfpu_load_defaults();
	preempt_enable();
	frame->mode = GB_WFPU_TASK;
}

void gb_wfpu_leave(struct gb_wfpu_frame *frame)
{
	struct gb_wfpu_thread *t;

	switch (frame->mode) {
	case GB_WFPU_NESTED:
		t = gb_ps_current_wfpu();
		if (t)
			t->depth--;
		break;
	case GB_WFPU_TASK:
		t = gb_ps_current_wfpu();
		preempt_disable();
		if (t) {
			preempt_notifier_unregister(&t->notifier);
			t->depth = 0;
		}
		gb_wfpu_set_cpu_busy(false);
		preempt_enable();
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

	if (!gb_wfpu_ready || in_interrupt())
		return;
	t = gb_ps_current_wfpu();
	if (!t || !t->depth)
		return;
	preempt_disable();
	preempt_notifier_unregister(&t->notifier);
	t->depth = 0;
	gb_wfpu_set_cpu_busy(false);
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

struct gb_bc_trap {
	struct task_struct *task;
	u64 save[8];
	bool active;
	bool triggered;
	bool uac;
};

static struct gb_bc_trap gb_bc_traps[64];
static DEFINE_SPINLOCK(gb_bc_trap_lock);

u64 gb_win64_call2_catch(void *fn, u64 a1, u64 a2)
{
	struct gb_wfpu_frame frame;
	struct gb_bc_trap *slot = NULL;
	unsigned long flags;
	bool triggered = false;
	u64 ret;
	int i;

	spin_lock_irqsave(&gb_bc_trap_lock, flags);
	for (i = 0; i < (int)ARRAY_SIZE(gb_bc_traps); i++) {
		if (!gb_bc_traps[i].active) {
			slot = &gb_bc_traps[i];
			slot->task = current;
			slot->active = true;
			slot->triggered = false;
			slot->uac = false;
			break;
		}
	}
	spin_unlock_irqrestore(&gb_bc_trap_lock, flags);

	if (!slot)
		return gb_win64_call4(fn, a1, a2, 0, 0);

	gb_wfpu_enter(&frame);
	ret = gb_win64_call2_catch_raw(fn, a1, a2, slot->save);

	spin_lock_irqsave(&gb_bc_trap_lock, flags);
	triggered = slot->triggered;
	slot->active = false;
	slot->task = NULL;
	spin_unlock_irqrestore(&gb_bc_trap_lock, flags);

	if (!triggered)
		gb_wfpu_leave(&frame);
	return ret;
}

u64 gb_win64_call_varargs_uac(void *fn, const u64 *args, u32 nargs)
{
	struct gb_wfpu_frame frame;
	struct gb_bc_trap *slot = NULL;
	unsigned long flags;
	bool triggered = false;
	u64 ret;
	int i;

	spin_lock_irqsave(&gb_bc_trap_lock, flags);
	for (i = 0; i < (int)ARRAY_SIZE(gb_bc_traps); i++) {
		if (!gb_bc_traps[i].active) {
			slot = &gb_bc_traps[i];
			slot->task = current;
			slot->active = true;
			slot->triggered = false;
			slot->uac = true;
			break;
		}
	}
	spin_unlock_irqrestore(&gb_bc_trap_lock, flags);

	if (!slot)
		return gb_win64_call_varargs(fn, args, nargs);

	gb_wfpu_enter(&frame);
	ret = gb_win64_call_varargs_uac_raw(fn, args, nargs, slot->save);

	spin_lock_irqsave(&gb_bc_trap_lock, flags);
	triggered = slot->triggered;
	slot->active = false;
	slot->uac = false;
	slot->task = NULL;
	spin_unlock_irqrestore(&gb_bc_trap_lock, flags);

	if (!triggered)
		gb_wfpu_leave(&frame);
	gb_uac_restore_if_active();
	return ret;
}

void gb_uac_restore_if_active(void)
{
	unsigned long flags;
	bool active = false;
	int i;

	spin_lock_irqsave(&gb_bc_trap_lock, flags);
	for (i = 0; i < (int)ARRAY_SIZE(gb_bc_traps); i++) {
		if (gb_bc_traps[i].active && gb_bc_traps[i].uac &&
		    gb_bc_traps[i].task == current) {
			active = true;
			break;
		}
	}
	spin_unlock_irqrestore(&gb_bc_trap_lock, flags);
	if (active || gb_ke_attach_uac_active())
		gb_uac_rearm();
}

void gb_win64_try_bugcheck_unwind(u64 retval)
{
	u64 save[8];
	unsigned long flags;
	bool found = false;
	int i;

	spin_lock_irqsave(&gb_bc_trap_lock, flags);
	for (i = (int)ARRAY_SIZE(gb_bc_traps) - 1; i >= 0; i--) {
		if (gb_bc_traps[i].active && gb_bc_traps[i].task == current) {
			memcpy(save, gb_bc_traps[i].save, sizeof(save));
			gb_bc_traps[i].triggered = true;
			found = true;
			break;
		}
	}
	spin_unlock_irqrestore(&gb_bc_trap_lock, flags);

	if (found) {
		gb_wfpu_unwind_current();
		gb_win64_bugcheck_unwind_raw(save, retval);
	}
}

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

	gb_wfpu_flag_means_free = true;
	if (!addr) {
		addr = gb_wfpu_kallsyms("in_kernel_fpu");
		gb_wfpu_flag_means_free = false;
	}
	if (!addr) {
		pr_err("glassbone: cannot find the kernel FPU state flag\n");
		return -ENOENT;
	}
	gb_wfpu_flag = (bool __percpu *)addr;
	gb_wfpu_irq = alloc_percpu(struct gb_wfpu_irq_slots);
	if (!gb_wfpu_irq)
		return -ENOMEM;
	gb_wfpu_xfeatures = boot_cpu_has(X86_FEATURE_XSAVE) ?
		(gb_wfpu_xcr0() & GB_WFPU_XFEATURES) : 0;
	preempt_notifier_inc();
	gb_wfpu_ready = true;
	return 0;
}

void gb_wfpu_exit_module(void)
{
	if (!gb_wfpu_ready)
		return;
	gb_wfpu_ready = false;
	preempt_notifier_dec();
	free_percpu(gb_wfpu_irq);
	gb_wfpu_irq = NULL;
}
