// SPDX-License-Identifier: GPL-2.0-only
/*
 * The threads that drivers run on, see nt_worker.h.
 */
#include <linux/completion.h>
#include <linux/cpumask.h>
#include <linux/jiffies.h>
#include <linux/kthread.h>
#include <linux/mm.h>
#include <linux/mmu_context.h>
#include <linux/module.h>
#include <linux/preempt.h>
#include <linux/sched/mm.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/slab.h>
#include <linux/version.h>
#include <linux/workqueue.h>
#include "driver_host.h"
#include "nt_exports.h"
#include "nt_ex_lock.h"
#include "nt_ke.h"
#include "nt_ke_dpc.h"
#include "nt_ps.h"
#include "nt_win32k_exports.h"
#include "nt_worker.h"
#include "win_fpu.h"

#define SPARE_PER_CPU  4U  /* idle ones that stay */
#define IDLE_SECONDS   30U /* then the others end */
#define LONG_CALL_MS   15000U
#define RETRY_MS       20U /* when there is no memory for another worker */
#define WAITS_FOR_CALL (TASK_KILLABLE | TASK_NOLOAD)

/*
 * A worker stays on the processor of those it works for. Its caller sleeps meanwhile, so the call and the return are switches
 * between two threads there, and no other processor has to be woken up: an eighth of the time.
 */
struct worker {
	struct list_head node, idle_node;
	struct task_struct *task;
	unsigned int cpu;
	struct completion wake;
	struct gb_call *call;
	unsigned long idle_since;
	bool ending;
	struct gb_wfpu_thread wfpu;
};

LIST_HEAD(gb_calls);
DEFINE_SPINLOCK(gb_calls_lock);
DECLARE_WAIT_QUEUE_HEAD(gb_call_ended);

static DEFINE_MUTEX(pool_lock);
static LIST_HEAD(workers);
static LIST_HEAD(idle_workers); /* the one that worked last is the first */
static unsigned int idle_count;
static atomic_t worker_number = ATOMIC_INIT(0);

static void end_spare_workers(struct work_struct *work);
static DECLARE_DELAYED_WORK(spare_work, end_spare_workers);

static struct workqueue_struct *unbound_queue(void)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(7, 0, 0)
	return system_dfl_wq;
#else
	return system_unbound_wq;
#endif
}

/* ---- The worker ---- */

static void run_on_driver_stack(void *arg)
{
	struct gb_call *call = arg;

	call->run(call);
	if (call->thread)
		gb_ke_apc_point(); /* before the thread goes back to its program */
}

/*
 * A call was thrown away. win32k has lists on its stack, of the windows that the thread has locked, and goes through them when it
 * cleans the thread up. So the stack stays as long as the thread object, and the worker gets another one.
 */
static void leave_stack(struct worker *w, PETHREAD thread)
{
	w->wfpu.thrown_away = false;
	if (!thread)
		return;
	gb_driver_stack_keep(&w->wfpu, gb_ps_kept_stacks(thread));
	while (!gb_driver_stack_alloc(&w->wfpu)) {
		pr_warn_ratelimited("glassbone: no memory for the stack of a driver thread\n");
		schedule_timeout_uninterruptible(msecs_to_jiffies(RETRY_MS));
	}
}

static void run_call(struct worker *w, struct gb_call *call)
{
	unsigned long flags;

	if (call->mm) {
		kthread_use_mm(call->mm);
		call->mm_used = true;
	}
	gb_on_stack(&w->wfpu, run_on_driver_stack, call);
	if (gb_locks_abandon(0))
		pr_warn_ratelimited("glassbone: a driver returned from %ps with a lock\n", call->run);
	if (gb_irql_reset())
		pr_warn_ratelimited("glassbone: a driver returned from %ps with a raised IRQL or its own affinity\n", call->run);
	gb_ke_unwind_attachments(0);
	if (w->wfpu.thrown_away)
		leave_stack(w, call->thread);
	if (call->mm_used) {
		call->mm_used = false;
		kthread_unuse_mm(call->mm);
	}

	spin_lock_irqsave(&gb_calls_lock, flags);
	list_del_init(&call->node);
	WRITE_ONCE(w->call, NULL);
	spin_unlock_irqrestore(&gb_calls_lock, flags);
	if (wq_has_sleeper(&gb_call_ended))
		wake_up_all(&gb_call_ended);
}

static void become_idle(struct worker *w)
{
	mutex_lock(&pool_lock);
	w->idle_since = jiffies;
	if (!w->ending) {
		list_add(&w->idle_node, &idle_workers);
		if (++idle_count > SPARE_PER_CPU * num_online_cpus() && !gb_ke_is_unloading())
			queue_delayed_work(unbound_queue(), &spare_work, IDLE_SECONDS * HZ);
	}
	mutex_unlock(&pool_lock);
}

static int worker_main(void *data)
{
	struct worker *w = data;

	/* Only here: Linux gives a new thread its processors when it starts. Not possible: it works everywhere. */
	set_cpus_allowed_ptr(current, cpumask_of(w->cpu));
	for (;;) {
		struct gb_call *call;

		wait_for_completion_state(&w->wake, TASK_IDLE);
		call = READ_ONCE(w->call);
		if (!call)
			return 0; /* kthread_stop() finds that the thread has ended */
		run_call(w, call);
		/* First free for others: the next call of the same program finds it warm. */
		become_idle(w);
		call->over(call);
	}
}

static struct worker *current_worker(void)
{
	if (likely(!(current->flags & PF_KTHREAD)) || kthread_func(current) != worker_main)
		return NULL;
	return kthread_data(current);
}

struct gb_wfpu_thread *gb_worker_wfpu(void)
{
	struct worker *w = current_worker();

	return w ? &w->wfpu : NULL;
}

const struct cpumask *gb_worker_cpus(void)
{
	const struct worker *w = current_worker();

	return w && cpu_online(w->cpu) ? cpumask_of(w->cpu) : cpu_possible_mask;
}

/* ---- The pool ---- */

static struct worker *new_worker(unsigned int cpu)
{
	struct worker *w = kzalloc(sizeof(*w), GFP_KERNEL);

	if (!w)
		return NULL;
	INIT_LIST_HEAD(&w->idle_node);
	init_completion(&w->wake);
	if (gb_driver_stack_alloc(&w->wfpu)) {
		w->task = kthread_create(worker_main, w, "gb_driver/%d", atomic_inc_return(&worker_number));
		if (!IS_ERR(w->task)) {
			get_task_struct(w->task);
			w->cpu = cpu;
			mutex_lock(&pool_lock);
			list_add_tail(&w->node, &workers);
			mutex_unlock(&pool_lock);
			wake_up_process(w->task);
			return w;
		}
		gb_driver_stack_free(&w->wfpu);
	}
	kfree(w);
	return NULL;
}

struct making {
	struct work_struct work;
	unsigned int cpu;
	struct worker *w;
};

static void make_worker(struct work_struct *work)
{
	struct making *m = container_of(work, struct making, work);

	m->w = new_worker(m->cpu);
}

static struct worker *get_idle_worker(unsigned int cpu)
{
	struct worker *w, *found = NULL;

	mutex_lock(&pool_lock);
	list_for_each_entry(w, &idle_workers, idle_node) {
		if (w->cpu == cpu) {
			list_del_init(&w->idle_node);
			idle_count--;
			found = w;
			break;
		}
	}
	mutex_unlock(&pool_lock);
	return found;
}

static struct worker *get_worker(void)
{
	const unsigned int cpu = raw_smp_processor_id();

	for (;;) {
		struct making m = { .cpu = cpu };
		struct worker *w = get_idle_worker(cpu) ?: new_worker(cpu);

		if (w)
			return w;
		/* Linux makes no thread for a program that is being killed. */
		INIT_WORK_ONSTACK(&m.work, make_worker);
		queue_work(unbound_queue(), &m.work);
		flush_work(&m.work);
		destroy_work_on_stack(&m.work);
		if (m.w)
			return m.w;
		pr_warn_ratelimited("glassbone: no memory for another driver thread\n");
		schedule_timeout_uninterruptible(msecs_to_jiffies(RETRY_MS));
	}
}

static void end_worker(struct worker *w)
{
	complete(&w->wake);
	kthread_stop(w->task);
	put_task_struct(w->task);
	gb_driver_stack_free(&w->wfpu);
	kfree(w);
}

static void end_spare_workers(struct work_struct *work)
{
	struct worker *w, *next;
	LIST_HEAD(ending);

	mutex_lock(&pool_lock);
	while (idle_count > SPARE_PER_CPU * num_online_cpus()) {
		w = list_last_entry(&idle_workers, struct worker, idle_node);
		if (time_before(jiffies, w->idle_since + IDLE_SECONDS * HZ)) {
			queue_delayed_work(unbound_queue(), &spare_work, IDLE_SECONDS * HZ);
			break;
		}
		list_del_init(&w->idle_node);
		idle_count--;
		w->ending = true;
		list_move_tail(&w->node, &ending);
	}
	mutex_unlock(&pool_lock);
	list_for_each_entry_safe(w, next, &ending, node)
		end_worker(w);
}

/* Every program is gone. What still runs cleans up after them, and has been aborted. */
void gb_workers_shutdown(void)
{
	struct worker *w, *next;
	struct gb_call *call;
	unsigned long flags;
	LIST_HEAD(ending);

	cancel_delayed_work_sync(&spare_work);
	mutex_lock(&pool_lock);
	list_for_each_entry(w, &workers, node)
		w->ending = true;
	list_splice_init(&workers, &ending);
	INIT_LIST_HEAD(&idle_workers);
	idle_count = 0;
	mutex_unlock(&pool_lock);
	spin_lock_irqsave(&gb_calls_lock, flags);
	list_for_each_entry(call, &gb_calls, node) {
		WRITE_ONCE(call->aborted, true);
		smp_mb(); /* before the worker looks again */
		wake_up_process(call->worker);
	}
	spin_unlock_irqrestore(&gb_calls_lock, flags);
	list_for_each_entry_safe(w, next, &ending, node)
		end_worker(w);
	cancel_delayed_work_sync(&spare_work);
}

/* ---- Calls ---- */

/*
 * While its worker waited for the program the thread can have moved to another processor. Two threads that wake each other up on two
 * processors need 100 times as long if these sleep in between. A driver that has chosen its processor keeps it.
 */
void gb_call_follow(struct gb_call *call)
{
	struct worker *w = kthread_data(call->worker);
	const unsigned int cpu = raw_smp_processor_id();

	if (w->cpu == cpu || !cpumask_equal(call->worker->cpus_ptr, cpumask_of(w->cpu)))
		return;
	if (!set_cpus_allowed_ptr(call->worker, cpumask_of(cpu)))
		w->cpu = cpu;
}

void gb_call_start(struct gb_call *call)
{
	struct worker *w = get_worker();
	unsigned long flags;

	call->worker = w->task;
	spin_lock_irqsave(&gb_calls_lock, flags);
	list_add_tail(&call->node, &gb_calls);
	WRITE_ONCE(w->call, call);
	spin_unlock_irqrestore(&gb_calls_lock, flags);
	complete(&w->wake);
}

void gb_call_thread_ended(struct gb_call *call)
{
	unsigned long flags;

	WRITE_ONCE(call->gone, true);
	smp_mb(); /* before the worker looks again */
	spin_lock_irqsave(&gb_calls_lock, flags);
	if (!list_empty(&call->node))
		wake_up_process(call->worker);
	spin_unlock_irqrestore(&gb_calls_lock, flags);
}

static void forget_call(struct gb_call *call)
{
	unsigned long flags;

	spin_lock_irqsave(&gb_calls_lock, flags);
	list_del_init(&call->node);
	spin_unlock_irqrestore(&gb_calls_lock, flags);
}

struct gb_call *gb_call_current(void)
{
	const struct worker *w = current_worker();

	return w ? READ_ONCE(w->call) : NULL;
}

bool gb_call_is_aborted(void)
{
	const struct gb_call *call = gb_call_current();

	return call && READ_ONCE(call->aborted);
}

bool gb_call_thread_is_gone(void)
{
	const struct gb_call *call = gb_call_current();

	return call && (READ_ONCE(call->aborted) || READ_ONCE(call->gone) || call->cleanup);
}

bool gb_call_user_wait_is_over(void)
{
	struct gb_call *call = gb_call_current();

	if (!call || (!READ_ONCE(call->aborted) && !READ_ONCE(call->gone)))
		return false;
	WRITE_ONCE(call->ended_waits, call->ended_waits + 1);
	return true;
}

bool gb_call_must_end(void)
{
	return (current->flags & PF_KTHREAD) && (kthread_should_stop() || gb_call_is_aborted());
}

void gb_call_print_stack(struct gb_call *call, const char *why, unsigned int limit)
{
	struct task_struct *worker = NULL;
	const struct gb_call *c;
	unsigned long flags;

	spin_lock_irqsave(&gb_calls_lock, flags);
	list_for_each_entry(c, &gb_calls, node)
		if (c == call && c->worker)
			worker = get_task_struct(c->worker);
	spin_unlock_irqrestore(&gb_calls_lock, flags);
	if (!worker)
		return;
	gb_host_print_sleeper(why, worker, limit);
	put_task_struct(worker);
}

/* ---- What a worker wants from the thread behind its call ---- */

enum { AT_HOME_NOTHING, AT_HOME_ASKED, AT_HOME_RUNS, AT_HOME_DONE };

bool gb_call_at_home(void (*fn)(void *arg), void *arg)
{
	struct gb_call *call = gb_call_current();
	int state;

	if (!(current->flags & PF_KTHREAD)) {
		fn(arg);
		return true;
	}
	if (!call || !call->caller || (gb_call_thread_is_gone() && !call->caller_stays))
		return false;
	call->at_home = fn;
	call->at_home_arg = arg;
	atomic_set_release(&call->at_home_state, AT_HOME_ASKED);
	complete(call->caller);
	for (;;) {
		set_current_state(TASK_IDLE);
		state = atomic_read_acquire(&call->at_home_state);
		if (state == AT_HOME_DONE)
			break;
		/* A thread that has left does not come back. */
		if (state == AT_HOME_ASKED && gb_call_thread_is_gone() && !call->caller_stays) {
			state = atomic_cmpxchg(&call->at_home_state, AT_HOME_ASKED, AT_HOME_NOTHING);
			if (state == AT_HOME_ASKED)
				break;
			continue;
		}
		schedule();
	}
	__set_current_state(TASK_RUNNING);
	atomic_set(&call->at_home_state, AT_HOME_NOTHING);
	return state == AT_HOME_DONE;
}

bool gb_call_did_errand(struct gb_call *call)
{
	struct task_struct *worker;

	if (atomic_cmpxchg(&call->at_home_state, AT_HOME_ASKED, AT_HOME_RUNS) != AT_HOME_ASKED)
		return false;
	worker = get_task_struct(call->worker);
	call->at_home(call->at_home_arg);
	atomic_set_release(&call->at_home_state, AT_HOME_DONE);
	wake_up_process(worker);
	put_task_struct(worker);
	return true;
}

/* ---- A function that the caller waits for ---- */

struct errand {
	struct gb_call call;
	void (*fn)(void *arg);
	void *arg;
	struct completion done;
};

static void run_errand(struct gb_call *call)
{
	struct errand *e = container_of(call, struct errand, call);

	e->fn(e->arg);
}

static void errand_over(struct gb_call *call)
{
	complete(&container_of(call, struct errand, call)->done);
}

static void send_for(void (*fn)(void *arg), void *arg, PETHREAD thread, struct mm_struct *mm)
{
	struct errand e = {
		.call = { .run = run_errand, .over = errand_over, .thread = thread, .mm = mm, .caller_stays = true },
		.fn = fn,
		.arg = arg,
	};

	init_completion(&e.done);
	e.call.caller = &e.done;
	migrate_disable();
	gb_call_start(&e.call);
	do {
		if (wait_for_completion_state(&e.done, WAITS_FOR_CALL)) {
			migrate_enable();
			goto killed;
		}
	} while (gb_call_did_errand(&e.call));
	migrate_enable();
	return;

killed:
	/* The thread is being killed. As on Windows it ends when the driver has returned. */
	gb_call_thread_ended(&e.call);
	for (;;) {
		if (wait_for_completion_timeout(&e.done, msecs_to_jiffies(LONG_CALL_MS))) {
			if (gb_call_did_errand(&e.call))
				continue;
			return;
		}
		if (READ_ONCE(e.call.worker->exit_state)) { /* the driver crashed */
			forget_call(&e.call);
			return;
		}
		pr_warn_ratelimited("glassbone: a thread of %s (%d) cannot end: %ps runs since long (worker %d)\n",
				    current->comm, task_pid_nr(current), fn, task_pid_nr(e.call.worker));
	}
}

/* The workers here and the threads that drivers made have a stack of the right size. Work queues of Linux have not. */
static bool is_driver_thread(void)
{
	return (current->flags & PF_KTHREAD) && !(current->flags & PF_WQ_WORKER);
}

void gb_on_worker(void (*fn)(void *arg), void *arg)
{
	if (is_driver_thread() || in_atomic() || irqs_disabled())
		fn(arg);
	else
		send_for(fn, arg, gb_ps_current_thread(), current->mm);
}

void gb_on_system_worker(void (*fn)(void *arg), void *arg)
{
	const struct gb_call *call = gb_call_current();

	if (is_driver_thread() && !(call && call->thread))
		fn(arg);
	else
		send_for(fn, arg, NULL, NULL);
}

struct driver_function {
	void *fn;
	const u64 *args;
	u32 nargs;
	u64 result;
};

static void call_function(void *arg)
{
	struct driver_function *f = arg;

	f->result = gb_win64_call_varargs(f->fn, f->args, f->nargs);
}

static void call_function_uac(void *arg)
{
	struct driver_function *f = arg;

	f->result = gb_win64_call_varargs_uac(f->fn, f->args, f->nargs);
}

u64 gb_win64_call_uac_on_worker(void *fn, const u64 *args, u32 nargs)
{
	struct driver_function f = { .fn = fn, .args = args, .nargs = nargs };

	gb_on_worker(call_function_uac, &f);
	return f.result;
}

u64 gb_win64_call_on_worker(void *fn, const u64 *args, u32 nargs)
{
	struct driver_function f = { .fn = fn, .args = args, .nargs = nargs };

	gb_on_worker(call_function, &f);
	return f.result;
}
