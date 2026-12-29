// SPDX-License-Identifier: GPL-2.0-only
/*
 * Interrupt levels, the processors that a thread may use, and deferred procedure calls (DPCs).
 *
 * At DISPATCH_LEVEL a driver has its processor for itself: no DPC and no other driver at that level runs there. Drivers keep data for
 * each processor and use it without a lock. Linux can still take the processor away, because the functions here may sleep. So a thread
 * at that level stays on its processor and holds the processor's mutex.
 *
 * Each processor has a thread for its DPCs. The queue is made of the KDPCs themselves, as on Windows, so queueing one cannot fail.
 */
#include <linux/kthread.h>
#include "nt_exports_internal.h"
#include "nt_ex_lock.h"
#include "nt_ke_dpc.h"
#include "nt_worker.h"

#define IPI_LEVEL            14
#define DPC_OBJECT           19 /* KDPC.Type */
#define THREADED_DPC_OBJECT  26

enum { LOW_IMPORTANCE, MEDIUM_IMPORTANCE, HIGH_IMPORTANCE, MEDIUM_HIGH_IMPORTANCE };

struct gb_processor {
	spinlock_t lock;
	PKDPC first, last;
	struct task_struct *task;  /* NULL when the processor was off at the start */
	struct mutex level;        /* of the one that is at DISPATCH_LEVEL here */
	struct gb_wfpu_thread wfpu;
};

static struct gb_processor __percpu *processors;

/* ---- Numbers ---- */

static u32 processor_count(void)
{
	return min_t(u32, num_online_cpus(), GB_SYSINFO_MAX_GROUP_CPUS);
}

static u64 all_processors(void)
{
	const u32 count = processor_count();

	return count >= 64 ? ~0ULL : BIT_ULL(count) - 1;
}

/* Windows counts the processors without gaps. */
static unsigned int cpu_of(u32 number)
{
	unsigned int cpu;

	for_each_online_cpu(cpu)
		if (!number--)
			return cpu;
	return nr_cpu_ids;
}

/* ---- Affinity ---- */

/* A thread of a program never comes here itself. A worker stands for it, and has a processor of its own otherwise. */
static void move_to(u64 affinity)
{
	unsigned int cpu, first = nr_cpu_ids;
	cpumask_var_t set;
	u32 number = 0;

	if (!(current->flags & PF_KTHREAD) || (current->flags & PF_NO_SETAFFINITY))
		return;
	if (!affinity) {
		set_cpus_allowed_ptr(current, gb_worker_cpus());
		return;
	}
	if (!zalloc_cpumask_var(&set, GFP_KERNEL)) {
		set_cpus_allowed_ptr(current, cpumask_of(cpu_of(__ffs64(affinity))));
		return;
	}
	for_each_online_cpu(cpu) {
		if (number >= 64)
			break;
		if (!(affinity & BIT_ULL(number++)))
			continue;
		cpumask_set_cpu(cpu, set);
		first = min(first, cpu);
	}
	if (first < nr_cpu_ids)
		set_cpus_allowed_ptr(current, set);
	free_cpumask_var(set);
}

static struct gb_wfpu_thread *this_thread(void)
{
	if (!in_task())
		return NULL;
	return in_atomic() || irqs_disabled() ? gb_ps_known_wfpu() : gb_ps_current_wfpu();
}

/* 0 is what the thread had before. Returns the one until now, 0 if no driver had set any. */
static u64 change_affinity(u64 affinity)
{
	struct gb_wfpu_thread *t = this_thread();
	u64 old;

	if (!t)
		return 0;
	old = t->affinity;
	if (affinity == old || (affinity & ~all_processors()))
		return old;
	t->affinity = affinity;
	if (t->irql >= DISPATCH_LEVEL)
		t->move_later = true;
	else
		move_to(affinity);
	return old;
}

static ULONG_PTR NTAPI nt_KeQueryActiveProcessors(void)
{
	return all_processors();
}

static ULONG_PTR NTAPI nt_KeQueryGroupAffinity(USHORT group)
{
	return group ? 0 : all_processors();
}

static void NTAPI nt_KeQueryNodeActiveAffinity(USHORT node, PGROUP_AFFINITY affinity, PUSHORT count)
{
	(void)node;
	if (affinity)
		*affinity = (GROUP_AFFINITY){ .Mask = all_processors() };
	if (count)
		*count = (USHORT)processor_count();
}

static ULONG_PTR NTAPI nt_KeSetSystemAffinityThreadEx(ULONG_PTR affinity)
{
	return affinity ? change_affinity(affinity) : 0;
}

static void NTAPI nt_KeSetSystemAffinityThread(ULONG_PTR affinity)
{
	nt_KeSetSystemAffinityThreadEx(affinity);
}

static void NTAPI nt_KeRevertToUserAffinityThreadEx(ULONG_PTR affinity)
{
	change_affinity(affinity);
}

static void NTAPI nt_KeRevertToUserAffinityThread(void)
{
	change_affinity(0);
}

static void NTAPI nt_KeSetSystemGroupAffinityThread(PGROUP_AFFINITY affinity, PGROUP_AFFINITY previous)
{
	const u64 old = affinity->Group ? 0 : nt_KeSetSystemAffinityThreadEx(affinity->Mask);

	if (previous)
		*previous = (GROUP_AFFINITY){ .Mask = old };
}

static void NTAPI nt_KeRevertToUserGroupAffinityThread(PGROUP_AFFINITY previous)
{
	if (!previous->Group)
		change_affinity(previous->Mask);
}

/* ---- IRQL ---- */

static void take_processor(struct gb_wfpu_thread *t)
{
	struct gb_processor *p;

	if (!processors || in_atomic() || irqs_disabled())
		return;
	migrate_disable();
	p = raw_cpu_ptr(processors);
	mutex_lock(&p->level);
	t->processor = p;
}

static void give_processor(struct gb_wfpu_thread *t)
{
	struct gb_processor *p = t->processor;

	if (p) {
		t->processor = NULL;
		mutex_unlock(&p->level);
		migrate_enable();
	}
	if (t->move_later) {
		t->move_later = false;
		move_to(t->affinity);
	}
}

KIRQL gb_irql(void)
{
	const struct gb_wfpu_thread *t;

	if (!in_task())
		return in_serving_softirq() ? DISPATCH_LEVEL : IPI_LEVEL;
	t = gb_ps_known_wfpu();
	return t ? t->irql : PASSIVE_LEVEL;
}

KIRQL NTAPI nt_KfRaiseIrql(KIRQL irql)
{
	struct gb_wfpu_thread *t = this_thread();
	KIRQL old;

	if (!t)
		return gb_irql();
	old = t->irql;
	if (irql <= old)
		return old;
	if (irql >= DISPATCH_LEVEL && old < DISPATCH_LEVEL)
		take_processor(t);
	t->irql = irql;
	return old;
}

void NTAPI nt_KeLowerIrql(KIRQL irql)
{
	struct gb_wfpu_thread *t = this_thread();
	KIRQL old;

	if (!t)
		return;
	old = t->irql;
	if (irql >= DISPATCH_LEVEL && old < DISPATCH_LEVEL)
		take_processor(t);
	t->irql = irql;
	if (irql < DISPATCH_LEVEL && old >= DISPATCH_LEVEL)
		give_processor(t);
	if (irql < APC_LEVEL && old >= APC_LEVEL)
		gb_ke_apc_point();
}

/* What a driver's call leaves behind on a thread that others use next. False when that was nothing. */
bool gb_irql_reset(void)
{
	struct gb_wfpu_thread *t = gb_ps_known_wfpu();

	if (!t || (!t->irql && !t->affinity))
		return false;
	nt_KeLowerIrql(PASSIVE_LEVEL);
	change_affinity(0);
	return true;
}

static KIRQL NTAPI nt_KeGetCurrentIrql(void)
{
	return gb_irql();
}

static KIRQL NTAPI nt_KeRaiseIrqlToDpcLevel(void)
{
	return nt_KfRaiseIrql(DISPATCH_LEVEL);
}

/* ---- The queue of a processor ---- */

static struct gb_processor *processor_for(const KDPC *dpc, unsigned int home)
{
	const unsigned int cpu = dpc->Number ? cpu_of(dpc->Number - 1) : home;
	struct gb_processor *p = cpu < nr_cpu_ids ? per_cpu_ptr(processors, cpu) : NULL;

	return p && p->task ? p : per_cpu_ptr(processors, cpu_of(0));
}

static bool insert_on(struct gb_processor *p, PKDPC dpc, PVOID arg1, PVOID arg2)
{
	unsigned long flags;

	spin_lock_irqsave(&p->lock, flags);
	if (cmpxchg(&dpc->DpcData, NULL, p)) {
		spin_unlock_irqrestore(&p->lock, flags);
		return false;
	}
	dpc->SystemArgument1 = arg1;
	dpc->SystemArgument2 = arg2;
	if (!p->first || dpc->Importance == HIGH_IMPORTANCE) {
		dpc->DpcListEntry = p->first;
		if (!p->first)
			p->last = dpc;
		p->first = dpc;
	} else {
		dpc->DpcListEntry = NULL;
		p->last->DpcListEntry = dpc;
		p->last = dpc;
	}
	spin_unlock_irqrestore(&p->lock, flags);
	wake_up_process(p->task);
	return true;
}

bool gb_dpc_insert(PKDPC dpc, PVOID arg1, PVOID arg2, unsigned int cpu)
{
	if (!processors || !dpc->DeferredRoutine)
		return false;
	return insert_on(processor_for(dpc, cpu), dpc, arg1, arg2);
}

static bool remove_from(struct gb_processor *p, PKDPC dpc)
{
	PKDPC at, before = NULL;

	for (at = p->first; at && at != dpc; at = at->DpcListEntry)
		before = at;
	if (!at)
		return false;
	if (before)
		before->DpcListEntry = dpc->DpcListEntry;
	else
		p->first = dpc->DpcListEntry;
	if (p->last == dpc)
		p->last = before;
	WRITE_ONCE(dpc->DpcData, NULL);
	return true;
}

/* A copy, because the driver may free the KDPC as soon as its routine runs. */
struct job {
	PKDPC dpc;
	PKDEFERRED_ROUTINE routine;
	PVOID context, arg1, arg2;
};

static bool take_next(struct gb_processor *p, struct job *job)
{
	unsigned long flags;
	PKDPC dpc;

	spin_lock_irqsave(&p->lock, flags);
	dpc = p->first;
	if (dpc) {
		*job = (struct job){ dpc, dpc->DeferredRoutine, dpc->DeferredContext, dpc->SystemArgument1, dpc->SystemArgument2 };
		remove_from(p, dpc);
	}
	spin_unlock_irqrestore(&p->lock, flags);
	return dpc != NULL;
}

/* ---- The thread ---- */

static u64 NTAPI call_routine(const struct job *job)
{
	gb_win64_call4(job->routine, (uintptr_t)job->dpc, (uintptr_t)job->context, (uintptr_t)job->arg1, (uintptr_t)job->arg2);
	return 0;
}

static void run_job(void *arg)
{
	const struct job *job = arg;
	struct gb_driver_scope scope;

	if (within_module((unsigned long)job->routine, THIS_MODULE)) {
		job->routine(job->dpc, job->context, job->arg1, job->arg2);
		return;
	}
	if (gb_ke_is_unloading() || !gb_driver_callback_enter(&scope, job->routine))
		return;
	scope.dpc = true;
	/* An exception that nobody handles ends this routine, not the thread. */
	gb_win64_call2_catch(call_routine, (uintptr_t)job, 0);
	gb_driver_scope_leave(&scope);
}

static int processor_main(void *data)
{
	struct gb_processor *p = data;
	struct job job;

	while (!kthread_should_stop()) {
		set_current_state(TASK_IDLE);
		if (!READ_ONCE(p->first) && !kthread_should_stop())
			schedule();
		__set_current_state(TASK_RUNNING);
		while (READ_ONCE(p->first)) {
			/* First the processor: until then the DPC is in the queue, and the driver can take it out again. */
			nt_KfRaiseIrql(DISPATCH_LEVEL);
			if (take_next(p, &job))
				gb_on_stack(&p->wfpu, run_job, &job);
			if (gb_locks_abandon(0))
				pr_warn_ratelimited("glassbone: a DPC (%px) returned with a lock\n", job.routine);
			gb_irql_reset();
			cond_resched();
		}
	}
	return 0;
}

static bool is_dpc_thread(void)
{
	return (current->flags & PF_KTHREAD) && kthread_func(current) == processor_main;
}

struct gb_wfpu_thread *gb_dpc_wfpu(void)
{
	return is_dpc_thread() ? &((struct gb_processor *)kthread_data(current))->wfpu : NULL;
}

/* ---- For drivers ---- */

static void init_dpc(PKDPC dpc, u8 type, PKDEFERRED_ROUTINE routine, PVOID context)
{
	*dpc = (KDPC){ .Type = type, .Importance = MEDIUM_IMPORTANCE, .DeferredRoutine = routine, .DeferredContext = context };
}

void NTAPI gb_dpc_initialize(PKDPC dpc, PKDEFERRED_ROUTINE routine, PVOID context)
{
	init_dpc(dpc, DPC_OBJECT, routine, context);
}

/* Windows may run such a routine at DISPATCH_LEVEL as well, and drivers have to expect both. */
static void NTAPI nt_KeInitializeThreadedDpc(PKDPC dpc, PKDEFERRED_ROUTINE routine, PVOID context)
{
	init_dpc(dpc, THREADED_DPC_OBJECT, routine, context);
}

static BOOLEAN NTAPI nt_KeInsertQueueDpc(PKDPC dpc, PVOID arg1, PVOID arg2)
{
	return gb_dpc_insert(dpc, arg1, arg2, raw_smp_processor_id());
}

static BOOLEAN NTAPI nt_KeRemoveQueueDpc(PKDPC dpc)
{
	struct gb_processor *p;
	unsigned long flags;
	bool removed = false;

	while (!removed && (p = READ_ONCE(dpc->DpcData))) {
		spin_lock_irqsave(&p->lock, flags);
		removed = dpc->DpcData == p && remove_from(p, dpc);
		spin_unlock_irqrestore(&p->lock, flags);
	}
	return removed;
}

static void NTAPI nt_KeSetTargetProcessorDpc(PKDPC dpc, CCHAR number)
{
	if ((u8)number < processor_count())
		dpc->Number = (u8)number + 1;
}

static NTSTATUS NTAPI nt_KeSetTargetProcessorDpcEx(PKDPC dpc, PPROCESSOR_NUMBER number)
{
	if (number->Group || number->Reserved || number->Number >= processor_count())
		return STATUS_INVALID_PARAMETER;
	dpc->Number = number->Number + 1;
	return STATUS_SUCCESS;
}

static void NTAPI nt_KeSetImportanceDpc(PKDPC dpc, ULONG importance)
{
	dpc->Importance = (UCHAR)importance;
}

static BOOLEAN NTAPI nt_KeIsExecutingDpc(void)
{
	const struct gb_driver_scope *scope = gb_driver_scope_mark();

	return (scope && scope->dpc) || !in_task();
}

static void NTAPI passed(PKDPC dpc, PVOID done, PVOID arg1, PVOID arg2)
{
	complete(done);
}

/* A DPC of our own at the end of each queue: when it runs, those before it are done. */
void gb_dpc_flush(void)
{
	struct completion done;
	struct gb_processor *p;
	unsigned int cpu;
	KDPC marker;

	if (!processors || WARN_ONCE(gb_irql() >= DISPATCH_LEVEL, "glassbone: a DPC waits for all DPCs\n"))
		return;
	for_each_possible_cpu(cpu) {
		p = per_cpu_ptr(processors, cpu);
		if (!p->task)
			continue;
		init_completion(&done);
		gb_dpc_initialize(&marker, passed, &done);
		insert_on(p, &marker, NULL, NULL);
		wait_for_completion(&done);
	}
}

static void NTAPI nt_KeFlushQueuedDpcs(void)
{
	gb_dpc_flush();
}

/* ---- A routine on all processors at the same time ---- */

struct everywhere {
	PKDEFERRED_ROUTINE routine;
	PVOID context;
	atomic_t busy;             /* processors that are not done */
	struct completion done;
	atomic_t arrived, meeting; /* KeSignalCallDpcSynchronize */
	int total;
};

static void NTAPI nt_KeSignalCallDpcDone(PVOID arg1)
{
	struct everywhere *e = arg1;

	if (atomic_dec_and_test(&e->busy))
		complete(&e->done);
}

/* Goes on when all processors are here. One of them gets TRUE. */
static BOOLEAN NTAPI nt_KeSignalCallDpcSynchronize(PVOID arg2)
{
	struct everywhere *e = arg2;
	const int meeting = atomic_read(&e->meeting);

	if (atomic_inc_return(&e->arrived) == e->total) {
		atomic_set(&e->arrived, 0);
		atomic_inc(&e->meeting);
		smp_mb__after_atomic(); /* before it looks for sleepers */
		wake_up_var(&e->meeting);
		return 1;
	}
	wait_var_event(&e->meeting, atomic_read(&e->meeting) != meeting);
	return 0;
}

static void NTAPI call_here(PKDPC dpc, PVOID context, PVOID arg1, PVOID arg2)
{
	struct everywhere *e = context;
	struct job job = { dpc, e->routine, e->context, e, e };
	struct gb_driver_scope scope;

	if (gb_ke_is_unloading() || !gb_driver_callback_enter(&scope, e->routine)) {
		nt_KeSignalCallDpcDone(e);
		return;
	}
	scope.dpc = true;
	gb_win64_call2_catch(call_routine, (uintptr_t)&job, 0);
	gb_driver_scope_leave(&scope);
}

static void NTAPI nt_KeGenericCallDpc(PKDEFERRED_ROUTINE routine, PVOID context)
{
	struct everywhere e = { .routine = routine, .context = context };
	unsigned int cpu;
	KDPC *dpcs;

	if (!processors || WARN_ONCE(gb_irql() >= DISPATCH_LEVEL, "glassbone: a DPC waits for all processors\n"))
		return;
	dpcs = kcalloc(nr_cpu_ids, sizeof(*dpcs), GFP_KERNEL | __GFP_NOFAIL);
	init_completion(&e.done);
	for_each_possible_cpu(cpu)
		e.total += per_cpu_ptr(processors, cpu)->task != NULL;
	atomic_set(&e.busy, e.total);
	for_each_possible_cpu(cpu) {
		if (!per_cpu_ptr(processors, cpu)->task)
			continue;
		gb_dpc_initialize(&dpcs[cpu], call_here, &e);
		insert_on(per_cpu_ptr(processors, cpu), &dpcs[cpu], NULL, NULL);
	}
	wait_for_completion(&e.done);
	/* The last one has told, but its thread may still be in the routine. */
	gb_dpc_flush();
	kfree(dpcs);
}

/* ---- Interrupts ---- */

/* No driver has an interrupt of its own here (IoConnectInterruptEx refuses), so there is nothing to keep apart. */
static KSPIN_LOCK interrupt_lock;

static KIRQL NTAPI nt_KeAcquireInterruptSpinLock(PVOID interrupt)
{
	return gb_nt_lock(&interrupt_lock);
}

static void NTAPI nt_KeReleaseInterruptSpinLock(PVOID interrupt, KIRQL old)
{
	gb_nt_unlock(&interrupt_lock, old);
}

static BOOLEAN NTAPI nt_KeSynchronizeExecution(PVOID interrupt, PVOID routine, PVOID context)
{
	const KIRQL old = gb_nt_lock(&interrupt_lock);
	const BOOLEAN result = (BOOLEAN)gb_win64_call1(routine, (uintptr_t)context);

	gb_nt_unlock(&interrupt_lock, old);
	return result;
}

/* ---- Start and end ---- */

void gb_dpc_exit(void)
{
	struct gb_processor __percpu *all = processors;
	struct gb_processor *p;
	unsigned int cpu;

	if (!all)
		return;
	processors = NULL;
	for_each_possible_cpu(cpu) {
		p = per_cpu_ptr(all, cpu);
		if (p->task)
			kthread_stop(p->task);
		gb_driver_stack_free(&p->wfpu);
	}
	free_percpu(all);
}

int gb_dpc_init(void)
{
	struct gb_processor *p;
	struct task_struct *task;
	unsigned int cpu;

	BUILD_BUG_ON(offsetof(KDPC, DpcListEntry) != 8);
	processors = alloc_percpu(struct gb_processor);
	if (!processors)
		return -ENOMEM;
	for_each_possible_cpu(cpu) {
		p = per_cpu_ptr(processors, cpu);
		spin_lock_init(&p->lock);
		mutex_init(&p->level);
	}
	for_each_online_cpu(cpu) {
		p = per_cpu_ptr(processors, cpu);
		task = gb_driver_stack_alloc(&p->wfpu) ? kthread_create_on_node(processor_main, p, cpu_to_node(cpu), "gb_dpc/%u", cpu) :
							 ERR_PTR(-ENOMEM);
		if (IS_ERR(task)) {
			gb_dpc_exit();
			return PTR_ERR(task);
		}
		kthread_bind(task, cpu);
		set_user_nice(task, MIN_NICE);
		p->task = task;
		wake_up_process(task);
	}
	return 0;
}

static const struct nt_export_entry exports[] = {
	{ "KeQueryActiveProcessors", (void *)nt_KeQueryActiveProcessors },
	{ "KeQueryGroupAffinity", (void *)nt_KeQueryGroupAffinity },
	{ "KeQueryNodeActiveAffinity", (void *)nt_KeQueryNodeActiveAffinity },
	{ "KeSetSystemAffinityThread", (void *)nt_KeSetSystemAffinityThread },
	{ "KeSetSystemAffinityThreadEx", (void *)nt_KeSetSystemAffinityThreadEx },
	{ "KeRevertToUserAffinityThread", (void *)nt_KeRevertToUserAffinityThread },
	{ "KeRevertToUserAffinityThreadEx", (void *)nt_KeRevertToUserAffinityThreadEx },
	{ "KeSetSystemGroupAffinityThread", (void *)nt_KeSetSystemGroupAffinityThread },
	{ "KeRevertToUserGroupAffinityThread", (void *)nt_KeRevertToUserGroupAffinityThread },
	{ "KeGetCurrentIrql", (void *)nt_KeGetCurrentIrql },
	{ "KfRaiseIrql", (void *)nt_KfRaiseIrql },
	{ "KeRaiseIrqlToDpcLevel", (void *)nt_KeRaiseIrqlToDpcLevel },
	{ "KeLowerIrql", (void *)nt_KeLowerIrql },
	{ "KfLowerIrql", (void *)nt_KeLowerIrql },
	{ "KeInitializeDpc", (void *)gb_dpc_initialize },
	{ "KeInitializeThreadedDpc", (void *)nt_KeInitializeThreadedDpc },
	{ "KeInsertQueueDpc", (void *)nt_KeInsertQueueDpc },
	{ "KeRemoveQueueDpc", (void *)nt_KeRemoveQueueDpc },
	{ "KeSetTargetProcessorDpc", (void *)nt_KeSetTargetProcessorDpc },
	{ "KeSetTargetProcessorDpcEx", (void *)nt_KeSetTargetProcessorDpcEx },
	{ "KeSetImportanceDpc", (void *)nt_KeSetImportanceDpc },
	{ "KeIsExecutingDpc", (void *)nt_KeIsExecutingDpc },
	{ "KeFlushQueuedDpcs", (void *)nt_KeFlushQueuedDpcs },
	{ "KeGenericCallDpc", (void *)nt_KeGenericCallDpc },
	{ "KeSignalCallDpcDone", (void *)nt_KeSignalCallDpcDone },
	{ "KeSignalCallDpcSynchronize", (void *)nt_KeSignalCallDpcSynchronize },
	{ "KeAcquireInterruptSpinLock", (void *)nt_KeAcquireInterruptSpinLock },
	{ "KeReleaseInterruptSpinLock", (void *)nt_KeReleaseInterruptSpinLock },
	{ "KeSynchronizeExecution", (void *)nt_KeSynchronizeExecution },
};

const struct gb_export_table gb_ke_dpc_export_table = GB_EXPORT_TABLE(exports);
