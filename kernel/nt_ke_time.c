// SPDX-License-Identifier: GPL-2.0-only
/*
 * Time, timers, deferred calls and work items.
 */
#include "nt_exports_internal.h"

static struct workqueue_struct *gb_dpc_wq;

struct workqueue_struct *gb_work_wq;

/* Tracked KTIMER -> Linux timer_list + work_struct */
struct gb_timer_entry {
	struct list_head         list;
	struct gb_loaded_driver *owner;
	PKTIMER                  ktimer;
	PKDPC                    dpc;
	struct timer_list        ltimer;
	struct work_struct       dpc_work;
	u32                      period_ms;
	bool                     active;
};

static DEFINE_SPINLOCK(gb_timer_lock);

static LIST_HEAD(gb_timers);

/* Deferred DPC work item for KeInsertQueueDpc */
struct gb_dpc_work_item {
	struct work_struct work;
	struct list_head   node;
	struct gb_driver_activity *activity;
	PKDPC              dpc;
	PKDEFERRED_ROUTINE routine;
	PVOID              ctx;
	PVOID              arg1;
	PVOID              arg2;
	bool               cancelled;
};

static DEFINE_SPINLOCK(gb_dpc_lock);

static LIST_HEAD(gb_dpc_pending);

static u64 gb_nt_system_time_now(void)
{
	u64 ns = ktime_get_real_ns();

	return (ns / 100ULL) + NT_EPOCH_BIAS_100NS;
}

static void NTAPI nt_KeQuerySystemTime(PLARGE_INTEGER current_time)
{
	if (current_time)
		current_time->QuadPart = (LONGLONG)gb_nt_system_time_now();
}

void NTAPI nt_KeQuerySystemTimePrecise(PLARGE_INTEGER current_time)
{
	if (current_time)
		current_time->QuadPart = (LONGLONG)gb_nt_system_time_now();
}

static LARGE_INTEGER NTAPI nt_KeQueryPerformanceCounter(PLARGE_INTEGER perf_freq)
{
	LARGE_INTEGER li;

	if (perf_freq)
		perf_freq->QuadPart = 10000000LL; /* 10 MHz */
	li.QuadPart = (LONGLONG)(ktime_get_ns() / 100ULL);
	return li;
}

static ULONG NTAPI nt_KeQueryTimeIncrement(void)
{
	return 156250U; /* 15.625 ms in 100ns units */
}

static KIRQL NTAPI nt_KeRaiseIrqlToDpcLevel(void)
{
	return nt_KfRaiseIrql(DISPATCH_LEVEL);
}

/* DPCs and Timers */

static void gb_dpc_work_fn(struct work_struct *w)
{
	struct gb_dpc_work_item *item = container_of(w, struct gb_dpc_work_item, work);
	struct gb_driver_scope scope;
	unsigned long flags;
	bool cancelled;

	spin_lock_irqsave(&gb_dpc_lock, flags);
	cancelled = item->cancelled;
	if (!cancelled) {
		if (item->dpc && item->dpc->DpcData == item)
			item->dpc->DpcData = NULL;
		list_del_init(&item->node);
	}
	spin_unlock_irqrestore(&gb_dpc_lock, flags);

	if (cancelled || gb_ke_is_unloading())
		gb_driver_activity_put(item->activity);
	else if (gb_driver_activity_enter(&scope, item->activity)) {
		scope.dpc = true;
		gb_win64_call4(item->routine,
			       (u64)(uintptr_t)item->dpc,
			       (u64)(uintptr_t)item->ctx,
			       (u64)(uintptr_t)item->arg1,
			       (u64)(uintptr_t)item->arg2);
		gb_driver_scope_leave(&scope);
	}
	kfree(item);
}

static void NTAPI nt_KeInitializeDpc(PKDPC dpc,
				     PKDEFERRED_ROUTINE deferred_routine,
				     PVOID deferred_context)
{
	if (!dpc)
		return;
	memset(dpc, 0, sizeof(*dpc));
	dpc->DeferredRoutine = deferred_routine;
	dpc->DeferredContext = deferred_context;
}

static ULONG NTAPI nt_KeInsertQueueDpc(PKDPC dpc, PVOID sys_arg1, PVOID sys_arg2)
{
	struct gb_dpc_work_item *item;
	unsigned long flags;

	if (!dpc || !dpc->DeferredRoutine || !gb_dpc_wq)
		return 0;

	spin_lock_irqsave(&gb_dpc_lock, flags);
	if (dpc->DpcData) {
		spin_unlock_irqrestore(&gb_dpc_lock, flags);
		return 0;
	}
	spin_unlock_irqrestore(&gb_dpc_lock, flags);

	item = kmalloc(sizeof(*item), in_atomic() ? GFP_ATOMIC : GFP_KERNEL);
	if (!item)
		return 0;

	INIT_WORK(&item->work, gb_dpc_work_fn);
	INIT_LIST_HEAD(&item->node);
	item->dpc = dpc;
	item->routine = dpc->DeferredRoutine;
	item->ctx = dpc->DeferredContext;
	item->arg1 = sys_arg1;
	item->arg2 = sys_arg2;
	item->cancelled = false;
	item->activity = gb_driver_activity_get(__builtin_return_address(0), item->routine);
	if (!item->activity) {
		kfree(item);
		return 0;
	}

	spin_lock_irqsave(&gb_dpc_lock, flags);
	if (dpc->DpcData) {
		spin_unlock_irqrestore(&gb_dpc_lock, flags);
		gb_driver_activity_put(item->activity);
		kfree(item);
		return 0;
	}
	dpc->SystemArgument1 = sys_arg1;
	dpc->SystemArgument2 = sys_arg2;
	dpc->DpcData = item;
	list_add_tail(&item->node, &gb_dpc_pending);
	spin_unlock_irqrestore(&gb_dpc_lock, flags);

	if (!queue_work(gb_dpc_wq, &item->work)) {
		spin_lock_irqsave(&gb_dpc_lock, flags);
		if (dpc->DpcData == item)
			dpc->DpcData = NULL;
		list_del_init(&item->node);
		spin_unlock_irqrestore(&gb_dpc_lock, flags);
		gb_driver_activity_put(item->activity);
		kfree(item);
		return 0;
	}
	return 1;
}

static void gb_timer_dpc_work_fn(struct work_struct *w)
{
	struct gb_timer_entry *te = container_of(w, struct gb_timer_entry, dpc_work);
	PKDPC dpc = te->dpc;
	struct gb_driver_scope scope;

	if (dpc && dpc->DeferredRoutine && !gb_ke_is_unloading() &&
	    (te->owner ? gb_driver_owner_enter(&scope, te->owner) :
			 gb_driver_callback_enter(&scope, dpc->DeferredRoutine))) {
		scope.dpc = true;
		gb_win64_call4(dpc->DeferredRoutine,
			       (u64)(uintptr_t)dpc,
			       (u64)(uintptr_t)dpc->DeferredContext,
			       (u64)(uintptr_t)dpc->SystemArgument1,
			       (u64)(uintptr_t)dpc->SystemArgument2);
		gb_driver_scope_leave(&scope);
	}
}

static void gb_linux_timer_cb(struct timer_list *t)
{
	struct gb_timer_entry *te = gb_from_timer(te, t, ltimer);

	if (gb_ke_is_unloading()) {
		te->active = false;
		return;
	}

	if (te->ktimer)
		gb_ke_signal_object(&te->ktimer->Header);

	if (te->dpc && te->dpc->DeferredRoutine && gb_dpc_wq)
		queue_work(gb_dpc_wq, &te->dpc_work);

	if (te->active && te->period_ms > 0)
		mod_timer(&te->ltimer, jiffies + msecs_to_jiffies(te->period_ms));
	else
		te->active = false;
}

static struct gb_timer_entry *gb_timer_find_locked(PKTIMER kt)
{
	struct gb_timer_entry *te;

	list_for_each_entry(te, &gb_timers, list) {
		if (te->ktimer == kt)
			return te;
	}
	return NULL;
}

static struct gb_timer_entry *gb_timer_get_or_init(PKTIMER kt)
{
	struct gb_timer_entry *te;
	unsigned long flags;

	spin_lock_irqsave(&gb_timer_lock, flags);
	te = gb_timer_find_locked(kt);
	spin_unlock_irqrestore(&gb_timer_lock, flags);
	if (te)
		return te;

	te = kzalloc(sizeof(*te), in_atomic() ? GFP_ATOMIC : GFP_KERNEL);
	if (!te)
		return NULL;

	te->owner = gb_current_driver();
	te->ktimer = kt;
	timer_setup(&te->ltimer, gb_linux_timer_cb, 0);
	INIT_WORK(&te->dpc_work, gb_timer_dpc_work_fn);

	spin_lock_irqsave(&gb_timer_lock, flags);
	{
		struct gb_timer_entry *dup = gb_timer_find_locked(kt);

		if (dup) {
			spin_unlock_irqrestore(&gb_timer_lock, flags);
			kfree(te);
			return dup;
		}
		list_add_tail(&te->list, &gb_timers);
	}
	spin_unlock_irqrestore(&gb_timer_lock, flags);
	return te;
}

static void NTAPI nt_KeInitializeTimerEx(PKTIMER timer, ULONG type)
{
	gb_ke_initialize_timer(timer, type);
}

static void NTAPI nt_KeInitializeTimer(PKTIMER timer)
{
	nt_KeInitializeTimerEx(timer, 0);
}

static u64 gb_nt_timeout_to_usecs(LONGLONG due_time)
{
	if (due_time < 0)
		return (u64)(-due_time) / 10ULL;
	if (due_time > 0) {
		u64 now = gb_nt_system_time_now();

		if ((u64)due_time <= now)
			return 0;
		return ((u64)due_time - now) / 10ULL;
	}
	return 0;
}

static ULONG NTAPI nt_KeSetTimerEx(PKTIMER timer,
				     LARGE_INTEGER due_time,
				     LONG period_ms,
				     PKDPC dpc)
{
	struct gb_timer_entry *te;
	bool was_active;
	u64 usecs;
	unsigned long delay_jiffies;

	if (!timer)
		return 0;

	te = gb_timer_get_or_init(timer);
	if (!te)
		return 0;

	was_active = te->active;
	gb_ke_unsignal_object(&timer->Header);
	timer->Dpc = dpc;
	timer->Period = (ULONG)(period_ms > 0 ? period_ms : 0);

	te->dpc = dpc;
	te->period_ms = (period_ms > 0) ? (u32)period_ms : 0;
	te->active = true;

	usecs = gb_nt_timeout_to_usecs(due_time.QuadPart);
	delay_jiffies = usecs_to_jiffies(usecs);
	mod_timer(&te->ltimer, jiffies + delay_jiffies);
	return was_active ? 1 : 0;
}

static ULONG NTAPI nt_KeSetTimer(PKTIMER timer, LARGE_INTEGER due_time, PKDPC dpc)
{
	return nt_KeSetTimerEx(timer, due_time, 0, dpc);
}

static ULONG NTAPI nt_KeCancelTimer(PKTIMER timer)
{
	struct gb_timer_entry *te;
	unsigned long flags;
	bool was_active = false;

	if (!timer)
		return 0;

	spin_lock_irqsave(&gb_timer_lock, flags);
	te = gb_timer_find_locked(timer);
	if (te) {
		was_active = te->active;
		te->active = false;
	}
	spin_unlock_irqrestore(&gb_timer_lock, flags);

	if (te)
		gb_timer_delete_sync(&te->ltimer);
	return was_active ? 1 : 0;
}

/* Wait & Delay routines */
NTSTATUS NTAPI nt_KeDelayExecutionThread(KPROCESSOR_MODE wait_mode,
						BOOLEAN alertable,
						PLARGE_INTEGER interval)
{
	NTSTATUS st;

	if (!interval)
		return STATUS_INVALID_PARAMETER;
	gb_maybe_terminate_stopping_kthread(STATUS_SUCCESS);
	st = gb_ke_delay(wait_mode, alertable != 0, interval->QuadPart);
	gb_maybe_terminate_stopping_kthread(st);
	return st;
}

static ULONGLONG NTAPI nt_KeQueryInterruptTime(void)
{
	return (ULONGLONG)(ktime_get_ns() / 100ULL);
}

static ULONGLONG NTAPI nt_KeQueryInterruptTimePrecise(ULONG64 *qpc_ts)
{
	u64 t = ktime_get_ns() / 100ULL;

	if (qpc_ts)
		*qpc_ts = t;
	return (ULONGLONG)t;
}

static ULONGLONG NTAPI nt_KeQueryUnbiasedInterruptTime(void)
{
	return (ULONGLONG)(ktime_get_ns() / 100ULL);
}

static void NTAPI nt_KeQueryTickCount(PLARGE_INTEGER tick_count)
{
	if (tick_count)
		tick_count->QuadPart = (LONGLONG)(ktime_get_ns() / 15625000ULL);
}

static void NTAPI nt_KeStallExecutionProcessor(ULONG microsecs)
{
	ULONG rem = min(microsecs, 100000U);

	while (rem > 0) {
		ULONG chunk = min(rem, 1000U);

		udelay(chunk);
		rem -= chunk;
	}
}

static ULONG NTAPI nt_KeIsExecutingDpc(void)
{
	struct gb_driver_scope *scope = gb_driver_scope_mark();

	return ((scope && scope->dpc) || in_softirq() || in_interrupt()) ? 1 : 0;
}

static void NTAPI nt_KeFlushQueuedDpcs(void)
{
	if (gb_dpc_wq)
		flush_workqueue(gb_dpc_wq);
}

void gb_nt_flush_boot_work(void)
{
	if (gb_work_wq)
		flush_workqueue(gb_work_wq);
	if (gb_dpc_wq)
		flush_workqueue(gb_dpc_wq);
}

static ULONG NTAPI nt_KeReadStateTimer(PKTIMER timer)
{
	return (timer && gb_ke_read_state(&timer->Header) != 0) ? 1 : 0;
}

static ULONG NTAPI nt_KeSetCoalescableTimer(PKTIMER timer, LARGE_INTEGER due_time,
					      ULONG period, ULONG tolerable_delay,
					      PKDPC dpc)
{
	(void)tolerable_delay;
	return nt_KeSetTimerEx(timer, due_time, (LONG)period, dpc);
}

/*
 * ExAllocateTimer / ExSetTimer / ExCancelTimer / ExDeleteTimer. Drivers may wait on the timer
 * they get, so it starts with a dispatcher object.
 */
#define GB_EX_TIMER_NOTIFICATION (1U << 31)

struct gb_extimer_entry {
	KTIMER                   timer;
	struct list_head         list;
	struct gb_loaded_driver *owner;
	PEXT_CALLBACK            callback;
	PVOID                    context;
	struct timer_list        ltimer;
	struct work_struct       work;
	u32                      period_ms;
	bool                     active;
};

static DEFINE_SPINLOCK(gb_extimer_lock);

static LIST_HEAD(gb_extimers);

static void gb_extimer_work_fn(struct work_struct *w)
{
	struct gb_extimer_entry *et = container_of(w, struct gb_extimer_entry, work);
	struct gb_driver_scope scope;

	if (et->callback && !gb_ke_is_unloading() &&
	    (et->owner ? gb_driver_owner_enter(&scope, et->owner) :
			 gb_driver_callback_enter(&scope, et->callback))) {
		gb_win64_call2(et->callback,
			       (u64)(uintptr_t)et,
			       (u64)(uintptr_t)et->context);
		gb_driver_scope_leave(&scope);
	}
}

static void gb_extimer_cb(struct timer_list *t)
{
	struct gb_extimer_entry *et = gb_from_timer(et, t, ltimer);

	if (gb_ke_is_unloading()) {
		et->active = false;
		return;
	}
	gb_ke_signal_object(&et->timer.Header);
	if (et->callback && gb_dpc_wq)
		queue_work(gb_dpc_wq, &et->work);
	if (et->active && et->period_ms > 0)
		mod_timer(&et->ltimer, jiffies + msecs_to_jiffies(et->period_ms));
	else
		et->active = false;
}

static PVOID NTAPI nt_ExAllocateTimer(PEXT_CALLBACK callback,
				      PVOID callback_ctx,
				      ULONG attributes)
{
	struct gb_extimer_entry *et;
	unsigned long flags;

	et = kzalloc(sizeof(*et), in_atomic() ? GFP_ATOMIC : GFP_KERNEL);
	if (!et)
		return NULL;

	gb_ke_initialize_timer(&et->timer, (attributes & GB_EX_TIMER_NOTIFICATION) ?
				TimerNotificationObject : TimerSynchronizationObject);
	et->owner = gb_current_driver();
	et->callback = callback;
	et->context = callback_ctx;
	timer_setup(&et->ltimer, gb_extimer_cb, 0);
	INIT_WORK(&et->work, gb_extimer_work_fn);

	spin_lock_irqsave(&gb_extimer_lock, flags);
	list_add_tail(&et->list, &gb_extimers);
	spin_unlock_irqrestore(&gb_extimer_lock, flags);
	return (PVOID)et;
}

static ULONG NTAPI nt_ExSetTimer(PVOID timer, LONGLONG due_time,
				   LONGLONG period, PVOID parameters)
{
	struct gb_extimer_entry *et = (struct gb_extimer_entry *)timer;
	bool was_active;
	u64 usecs;

	(void)parameters;
	if (!et)
		return 0;

	was_active = et->active;
	gb_ke_unsignal_object(&et->timer.Header);
	et->period_ms = (period > 0) ? (u32)(period / 10000LL) : 0;
	et->active = true;
	usecs = gb_nt_timeout_to_usecs(due_time);
	mod_timer(&et->ltimer, jiffies + usecs_to_jiffies(usecs));
	return was_active ? 1 : 0;
}

static ULONG NTAPI nt_ExCancelTimer(PVOID timer, PVOID parameters)
{
	struct gb_extimer_entry *et = (struct gb_extimer_entry *)timer;
	bool was_active;

	(void)parameters;
	if (!et)
		return 0;
	was_active = et->active;
	et->active = false;
	gb_timer_delete_sync(&et->ltimer);
	return was_active ? 1 : 0;
}

static ULONG NTAPI nt_ExDeleteTimer(PVOID timer, BOOLEAN cancel,
				      BOOLEAN wait, PEXT_DELETE_PARAMETERS params)
{
	struct gb_extimer_entry *et = (struct gb_extimer_entry *)timer;
	struct gb_extimer_entry *iter, *tmp;
	bool found = false;
	bool was_active = false;
	unsigned long flags;

	(void)cancel;
	(void)wait;
	if (!et)
		return 0;

	spin_lock_irqsave(&gb_extimer_lock, flags);
	list_for_each_entry_safe(iter, tmp, &gb_extimers, list) {
		if (iter == et) {
			was_active = iter->active;
			iter->active = false;
			list_del(&iter->list);
			found = true;
			break;
		}
	}
	spin_unlock_irqrestore(&gb_extimer_lock, flags);

	if (found) {
		gb_timer_delete_sync(&et->ltimer);
		cancel_work_sync(&et->work);
		if (params && params->DeleteCallback)
			gb_win64_call1((void *)params->DeleteCallback,
				       (u64)(uintptr_t)params->DeleteContext);
		kfree(et);
	}
	return was_active ? 1 : 0;
}

/* ExUuidCreate (RFC 4122 version 4 UUID) */
static NTSTATUS NTAPI nt_ExUuidCreate(PGUID uuid)
{
	if (!uuid)
		return STATUS_INVALID_PARAMETER;
	get_random_bytes(uuid, sizeof(*uuid));
	uuid->Data3 = (USHORT)((uuid->Data3 & 0x0FFFU) | 0x4000U);
	uuid->Data4[0] = (UCHAR)((uuid->Data4[0] & 0x3FU) | 0x80U);
	return STATUS_SUCCESS;
}

struct gb_io_workitem {
	struct work_struct      work;
	struct gb_driver_activity *activity;
	PVOID                   io_obj;
	PIO_WORKITEM_ROUTINE    routine;
	PIO_WORKITEM_ROUTINE_EX routine_ex;
	PVOID                   context;
	struct task_struct     *running_task;
	bool                    free_deferred;
	bool                    is_ex;
	bool                    heap_alloc;
};

struct gb_ex_work_wrapper {
	struct work_struct     work;
	struct gb_driver_activity *activity;
	PWORKER_THREAD_ROUTINE fn;
	PVOID                  param;
};

static DEFINE_SPINLOCK(gb_io_work_lock);

static void gb_io_workitem_run(void *arg)
{
	struct gb_io_workitem *wi = arg;
	struct gb_driver_activity *activity;
	struct gb_driver_scope scope;
	unsigned long flags;
	bool heap_alloc;
	bool is_ex;
	PVOID io_obj;
	PVOID context;
	PIO_WORKITEM_ROUTINE routine;
	PIO_WORKITEM_ROUTINE_EX routine_ex;
	bool free_after;

	/*
	 * Snapshot fields before invoking the Windows callback: embedded workitems
	 * (!heap_alloc) may legally be uninitialized and freed inside the callback
	 * itself, so we must never touch `wi` after the callback returns unless
	 * `heap_alloc` is true (where IoFreeWorkItem defers kfree via running_task).
	 */
	spin_lock_irqsave(&gb_io_work_lock, flags);
	activity = wi->activity;
	wi->activity = NULL;
	heap_alloc = wi->heap_alloc;
	is_ex = wi->is_ex;
	io_obj = wi->io_obj;
	context = wi->context;
	routine = wi->routine;
	routine_ex = wi->routine_ex;
	if (heap_alloc)
		WRITE_ONCE(wi->running_task, current);
	spin_unlock_irqrestore(&gb_io_work_lock, flags);
	if (gb_ke_is_unloading()) {
		gb_driver_activity_put(activity);
		goto done;
	}
	if (!gb_driver_activity_enter(&scope, activity))
		goto done;
	if (is_ex) {
		if (routine_ex)
			gb_win64_call3(routine_ex,
				       (u64)(uintptr_t)io_obj,
				       (u64)(uintptr_t)context,
				       (u64)(uintptr_t)wi);
	} else {
		if (routine)
			gb_win64_call2(routine,
				       (u64)(uintptr_t)io_obj,
				       (u64)(uintptr_t)context);
	}
	gb_driver_scope_leave(&scope);
done:
	if (!heap_alloc)
		return;
	spin_lock_irqsave(&gb_io_work_lock, flags);
	WRITE_ONCE(wi->running_task, NULL);
	free_after = READ_ONCE(wi->free_deferred) && !wi->activity;
	spin_unlock_irqrestore(&gb_io_work_lock, flags);
	if (free_after)
		kfree(wi);
}

static void gb_io_workitem_fn(struct work_struct *w)
{
	gb_on_system_worker(gb_io_workitem_run, container_of(w, struct gb_io_workitem, work));
}

static void gb_ex_work_run(void *arg)
{
	struct gb_ex_work_wrapper *ww = arg;
	struct gb_driver_scope scope;

	if (gb_ke_is_unloading())
		gb_driver_activity_put(ww->activity);
	else if (gb_driver_activity_enter(&scope, ww->activity)) {
		gb_win64_call1(ww->fn, (u64)(uintptr_t)ww->param);
		gb_driver_scope_leave(&scope);
	}
	kfree(ww);
}

static void gb_ex_work_fn(struct work_struct *w)
{
	gb_on_system_worker(gb_ex_work_run, container_of(w, struct gb_ex_work_wrapper, work));
}

/* A work item that is queued later, when what it waits for has happened. NULL when there is no memory. */
struct gb_ex_work_wrapper *gb_ex_work_prepare(const WORK_QUEUE_ITEM *item, PVOID caller)
{
	struct gb_ex_work_wrapper *ww;

	if (!item->WorkerRoutine)
		return NULL;
	ww = kmalloc(sizeof(*ww), in_atomic() ? GFP_ATOMIC : GFP_KERNEL);
	if (!ww)
		return NULL;
	INIT_WORK(&ww->work, gb_ex_work_fn);
	ww->fn = item->WorkerRoutine;
	ww->param = item->Parameter;
	ww->activity = gb_driver_activity_get(caller, ww->fn);
	if (!ww->activity) {
		kfree(ww);
		return NULL;
	}
	return ww;
}

void gb_ex_work_drop(struct gb_ex_work_wrapper *ww)
{
	gb_driver_activity_put(ww->activity);
	kfree(ww);
}

void gb_ex_work_queue(struct gb_ex_work_wrapper *ww)
{
	if (!gb_work_wq || !queue_work(gb_work_wq, &ww->work))
		gb_ex_work_drop(ww);
}

static ULONG NTAPI nt_IoSizeofWorkItem(void)
{
	return (ULONG)sizeof(struct gb_io_workitem);
}

static void NTAPI nt_IoInitializeWorkItem(PVOID io_obj, PVOID wi_mem)
{
	struct gb_io_workitem *wi = (struct gb_io_workitem *)wi_mem;

	if (!wi)
		return;
	memset(wi, 0, sizeof(*wi));
	wi->io_obj = io_obj;
	wi->heap_alloc = false;
	INIT_WORK(&wi->work, gb_io_workitem_fn);
}

static void NTAPI nt_IoUninitializeWorkItem(PVOID wi_mem)
{
	struct gb_io_workitem *wi = (struct gb_io_workitem *)wi_mem;

	if (!wi)
		return;
	if (READ_ONCE(wi->running_task) == current)
		return;
	flush_work(&wi->work);
}

static PVOID NTAPI nt_IoAllocateWorkItem(PDEVICE_OBJECT dev_obj)
{
	struct gb_io_workitem *wi;

	wi = kzalloc(sizeof(*wi), in_atomic() ? GFP_ATOMIC : GFP_KERNEL);
	if (!wi)
		return NULL;
	wi->io_obj = (PVOID)dev_obj;
	wi->heap_alloc = true;
	INIT_WORK(&wi->work, gb_io_workitem_fn);
	return (PVOID)wi;
}

static void NTAPI nt_IoFreeWorkItem(PVOID wi_mem)
{
	struct gb_io_workitem *wi = (struct gb_io_workitem *)wi_mem;

	if (!wi)
		return;
	if (READ_ONCE(wi->running_task) == current) {
		WRITE_ONCE(wi->free_deferred, true);
		return;
	}
	flush_work(&wi->work);
	if (wi->heap_alloc)
		kfree(wi);
}

static void gb_queue_io_work(struct gb_io_workitem *wi, PVOID source,
			     PIO_WORKITEM_ROUTINE routine, PIO_WORKITEM_ROUTINE_EX routine_ex,
			     PVOID context)
{
	struct gb_driver_activity *activity;
	unsigned long flags;

	if (!wi || (!routine && !routine_ex) || !gb_work_wq)
		return;
	activity = gb_driver_activity_get(source, routine ? (PVOID)routine : (PVOID)routine_ex);
	if (!activity)
		return;
	/* Only a worker that has taken its snapshot can be requeued. Do not
	 * overwrite the owner or context of a still-pending invocation.
	 */
	spin_lock_irqsave(&gb_io_work_lock, flags);
	if (!wi->activity && !wi->free_deferred) {
		wi->routine = routine;
		wi->routine_ex = routine_ex;
		wi->context = context;
		wi->is_ex = routine_ex != NULL;
		wi->activity = activity;
		if (queue_work(gb_work_wq, &wi->work))
			activity = NULL;
		else
			wi->activity = NULL;
	}
	spin_unlock_irqrestore(&gb_io_work_lock, flags);
	gb_driver_activity_put(activity);
}

static void NTAPI nt_IoQueueWorkItem(PVOID wi_mem, PIO_WORKITEM_ROUTINE routine,
				     ULONG queue_type, PVOID context)
{
	(void)queue_type;
	gb_queue_io_work(wi_mem, __builtin_return_address(0), routine, NULL, context);
}

static void NTAPI nt_IoQueueWorkItemEx(PVOID wi_mem, PIO_WORKITEM_ROUTINE_EX routine,
				       ULONG queue_type, PVOID context)
{
	(void)queue_type;
	gb_queue_io_work(wi_mem, __builtin_return_address(0), NULL, routine, context);
}

static void NTAPI nt_ExQueueWorkItem(PWORK_QUEUE_ITEM item, ULONG queue_type)
{
	struct gb_ex_work_wrapper *ww = item ? gb_ex_work_prepare(item, __builtin_return_address(0)) : NULL;

	(void)queue_type;
	if (ww)
		gb_ex_work_queue(ww);
}

typedef ULONGLONG            *PULONGLONG;

static void NTAPI nt_KeGenericCallDpc(PKDEFERRED_ROUTINE routine, PVOID ctx)
{
	KDPC dpc;

	if (!routine)
		return;
	memset(&dpc, 0, sizeof(dpc));
	dpc.DeferredRoutine = routine;
	dpc.DeferredContext = ctx;
	gb_win64_call4(routine, (u64)(uintptr_t)&dpc, (u64)(uintptr_t)ctx, 0, 0);
}

static void NTAPI nt_KeSignalCallDpcDone(PVOID sys_arg1)
{
	(void)sys_arg1;
}

static ULONG NTAPI nt_KeSignalCallDpcSynchronize(PVOID sys_arg2)
{
	(void)sys_arg2;
	return 1;
}

void NTAPI nt_RtlTimeToTimeFields(PLARGE_INTEGER time_val, PTIME_FIELDS tf)
{
	struct tm tm_val;
	s64 ticks;
	time64_t secs;

	if (!time_val || !tf)
		return;
	ticks = time_val->QuadPart;
	secs = div_s64(ticks - 116444736000000000LL, 10000000LL);
	time64_to_tm(secs, 0, &tm_val);
	tf->Year = (int16_t)(tm_val.tm_year + 1900);
	tf->Month = (int16_t)(tm_val.tm_mon + 1);
	tf->Day = (int16_t)tm_val.tm_mday;
	tf->Hour = (int16_t)tm_val.tm_hour;
	tf->Minute = (int16_t)tm_val.tm_min;
	tf->Second = (int16_t)tm_val.tm_sec;
	tf->Milliseconds = (int16_t)((ticks / 10000LL) % 1000LL);
	tf->Weekday = (int16_t)tm_val.tm_wday;
}

static ULONG NTAPI nt_RtlTimeFieldsToTime(PTIME_FIELDS tf, PLARGE_INTEGER time_val)
{
	time64_t secs;

	if (!tf || !time_val)
		return 0;
	secs = mktime64(tf->Year, tf->Month, tf->Day, tf->Hour, tf->Minute, tf->Second);
	time_val->QuadPart = (LONGLONG)secs * 10000000LL + 116444736000000000LL +
			     (LONGLONG)tf->Milliseconds * 10000LL;
	return 1;
}

static void NTAPI nt_RtlSecondsSince1970ToTime(ULONG elapsed_secs, PLARGE_INTEGER time_val)
{
	if (time_val)
		time_val->QuadPart = (LONGLONG)elapsed_secs * 10000000LL + 116444736000000000LL;
}

static ULONG NTAPI nt_RtlTimeToSecondsSince1970(PLARGE_INTEGER time_val, PULONG elapsed_secs)
{
	s64 secs;

	if (!time_val || !elapsed_secs)
		return 0;
	secs = div_s64(time_val->QuadPart - 116444736000000000LL, 10000000LL);
	if (secs < 0 || secs > 0xFFFFFFFFLL)
		return 0;
	*elapsed_secs = (ULONG)secs;
	return 1;
}

static NTSTATUS NTAPI nt_ZwQueryPerformanceCounter(PLARGE_INTEGER counter, PLARGE_INTEGER freq)
{
	LARGE_INTEGER f = { 0 };
	LARGE_INTEGER c = nt_KeQueryPerformanceCounter(&f);

	if (counter)
		*counter = c;
	if (freq)
		*freq = f;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ZwQuerySystemTime(PLARGE_INTEGER sys_time)
{
	if (!sys_time)
		return STATUS_INVALID_PARAMETER;
	nt_KeQuerySystemTimePrecise(sys_time);
	return STATUS_SUCCESS;
}

static void NTAPI nt_KeSetTargetProcessorDpc(PKDPC dpc, CCHAR num)
{
	(void)dpc;
	(void)num;
}

static NTSTATUS NTAPI nt_KeSetTargetProcessorDpcEx(PKDPC dpc, PVOID proc_num)
{
	(void)dpc;
	(void)proc_num;
	return STATUS_SUCCESS;
}

static void NTAPI nt_KeSetImportanceDpc(PKDPC dpc, ULONG imp)
{
	(void)dpc;
	(void)imp;
}

static ULONG NTAPI nt_KeRemoveQueueDpc(PKDPC dpc)
{
	struct gb_dpc_work_item *item;
	unsigned long flags;
	ULONG removed = 0;

	if (!dpc)
		return 0;
	spin_lock_irqsave(&gb_dpc_lock, flags);
	if (dpc->DpcData) {
		list_for_each_entry(item, &gb_dpc_pending, node) {
			if (item == dpc->DpcData) {
				item->cancelled = true;
				list_del_init(&item->node);
				dpc->DpcData = NULL;
				removed = 1;
				break;
			}
		}
	}
	spin_unlock_irqrestore(&gb_dpc_lock, flags);
	return removed;
}

static NTSTATUS NTAPI nt_KeQueryDpcWatchdogInformation(PVOID info)
{
	if (info)
		memset(info, 0, 20);
	return STATUS_SUCCESS;
}

static ULONGLONG NTAPI nt_KeQueryTimerDueTime(PVOID timer)
{
	(void)timer;
	return 0;
}

static ULONG NTAPI nt_ExSetTimerResolution(ULONG desired, BOOLEAN set_res)
{
	(void)set_res;
	return desired ? desired : 156250U;
}

static void NTAPI nt_ExQueryTimerResolution(PULONG max_t, PULONG min_t_out, PULONG cur_t)
{
	if (max_t)
		*max_t = 156250U;
	if (min_t_out)
		*min_t_out = 5000U;
	if (cur_t)
		*cur_t = 156250U;
}

static NTSTATUS NTAPI nt_ZwCreateTimer(PHANDLE h, ACCESS_MASK access, POBJECT_ATTRIBUTES oa,
				       ULONG timer_type)
{
	return gb_ke_timer_create_kernel(h, access, oa, timer_type);
}

static NTSTATUS NTAPI nt_ZwOpenTimer(PHANDLE h, ACCESS_MASK access, POBJECT_ATTRIBUTES oa)
{
	return gb_ke_timer_open_kernel(h, access, oa);
}

static NTSTATUS NTAPI nt_ZwSetTimer(HANDLE h, PLARGE_INTEGER due, PVOID apc, PVOID ctx,
				    BOOLEAN resume, LONG period, PBOOLEAN prev_state)
{
	(void)apc;
	(void)ctx;
	(void)resume;
	if (!due)
		return STATUS_INVALID_PARAMETER;
	return gb_ke_timer_set_kernel(h, due->QuadPart, period, prev_state);
}

static NTSTATUS NTAPI nt_ZwCancelTimer(HANDLE h, PBOOLEAN cur_state)
{
	return gb_ke_timer_cancel_kernel(h, cur_state);
}

static NTSTATUS NTAPI nt_KeQueryAuxiliaryCounterFrequency(PULONGLONG freq)
{
	if (freq)
		*freq = 10000000ULL;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_KeConvertPerformanceCounterToAuxiliaryCounter(ULONGLONG perf_val,
								       PULONGLONG aux_val,
								       PULONGLONG err)
{
	if (aux_val)
		*aux_val = perf_val;
	if (err)
		*err = 0;
	return STATUS_SUCCESS;
}

void gb_timers_forget(struct gb_loaded_driver *drv)
{
	struct gb_extimer_entry *et, *et_next;
	struct gb_timer_entry *te, *te_next;
	LIST_HEAD(ex_timers);
	LIST_HEAD(timers);
	unsigned long flags;

	spin_lock_irqsave(&gb_timer_lock, flags);
	list_for_each_entry_safe(te, te_next, &gb_timers, list) {
		if (drv && te->owner != drv)
			continue;
		te->active = false;
		list_move(&te->list, &timers);
	}
	spin_unlock_irqrestore(&gb_timer_lock, flags);
	list_for_each_entry_safe(te, te_next, &timers, list) {
		gb_timer_delete_sync(&te->ltimer);
		cancel_work_sync(&te->dpc_work);
		list_del(&te->list);
		kfree(te);
	}

	spin_lock_irqsave(&gb_extimer_lock, flags);
	list_for_each_entry_safe(et, et_next, &gb_extimers, list) {
		if (drv && et->owner != drv)
			continue;
		et->active = false;
		list_move(&et->list, &ex_timers);
	}
	spin_unlock_irqrestore(&gb_extimer_lock, flags);
	list_for_each_entry_safe(et, et_next, &ex_timers, list) {
		gb_timer_delete_sync(&et->ltimer);
		cancel_work_sync(&et->work);
		list_del(&et->list);
		kfree(et);
	}
}

/* Waits for the deferred calls and work items that are under way */
void gb_dpc_flush(void)
{
	if (gb_dpc_wq)
		flush_workqueue(gb_dpc_wq);
	if (gb_work_wq)
		flush_workqueue(gb_work_wq);
}

void gb_dpc_exit(void)
{
	if (gb_work_wq)
		destroy_workqueue(gb_work_wq);
	gb_work_wq = NULL;
	if (gb_dpc_wq)
		destroy_workqueue(gb_dpc_wq);
	gb_dpc_wq = NULL;
}

int gb_dpc_init(void)
{
	gb_dpc_wq = alloc_workqueue("glassbone_dpc", WQ_UNBOUND | WQ_MEM_RECLAIM, 0);
	gb_work_wq = alloc_workqueue("glassbone_work", WQ_UNBOUND | WQ_MEM_RECLAIM, 0);
	if (gb_dpc_wq && gb_work_wq)
		return 0;
	gb_dpc_exit();
	return -ENOMEM;
}

static const struct nt_export_entry exports[] = {
	{ "KeDelayExecutionThread", (void *)nt_KeDelayExecutionThread },
	{ "KeQuerySystemTime", (void *)nt_KeQuerySystemTime },
	{ "KeQuerySystemTimePrecise", (void *)nt_KeQuerySystemTimePrecise },
	{ "KeQueryPerformanceCounter", (void *)nt_KeQueryPerformanceCounter },
	{ "KeQueryTimeIncrement", (void *)nt_KeQueryTimeIncrement },
	{ "KeRaiseIrqlToDpcLevel", (void *)nt_KeRaiseIrqlToDpcLevel },
	{ "KeInitializeTimer", (void *)nt_KeInitializeTimer },
	{ "KeInitializeTimerEx", (void *)nt_KeInitializeTimerEx },
	{ "KeSetTimer", (void *)nt_KeSetTimer },
	{ "KeSetTimerEx", (void *)nt_KeSetTimerEx },
	{ "KeCancelTimer", (void *)nt_KeCancelTimer },
	{ "KeInitializeDpc", (void *)nt_KeInitializeDpc },
	{ "KeInsertQueueDpc", (void *)nt_KeInsertQueueDpc },
	{ "KeQueryInterruptTime", (void *)nt_KeQueryInterruptTime },
	{ "KeQueryInterruptTimePrecise", (void *)nt_KeQueryInterruptTimePrecise },
	{ "KeQueryUnbiasedInterruptTime", (void *)nt_KeQueryUnbiasedInterruptTime },
	{ "KeQueryTickCount", (void *)nt_KeQueryTickCount },
	{ "KeStallExecutionProcessor", (void *)nt_KeStallExecutionProcessor },
	{ "KeIsExecutingDpc", (void *)nt_KeIsExecutingDpc },
	{ "KeFlushQueuedDpcs", (void *)nt_KeFlushQueuedDpcs },
	{ "KeReadStateTimer", (void *)nt_KeReadStateTimer },
	{ "KeSetCoalescableTimer", (void *)nt_KeSetCoalescableTimer },
	{ "ExAllocateTimer", (void *)nt_ExAllocateTimer },
	{ "ExSetTimer", (void *)nt_ExSetTimer },
	{ "ExCancelTimer", (void *)nt_ExCancelTimer },
	{ "ExDeleteTimer", (void *)nt_ExDeleteTimer },
	{ "ExUuidCreate", (void *)nt_ExUuidCreate },
	{ "IoSizeofWorkItem", (void *)nt_IoSizeofWorkItem },
	{ "IoInitializeWorkItem", (void *)nt_IoInitializeWorkItem },
	{ "IoUninitializeWorkItem", (void *)nt_IoUninitializeWorkItem },
	{ "IoAllocateWorkItem", (void *)nt_IoAllocateWorkItem },
	{ "IoFreeWorkItem", (void *)nt_IoFreeWorkItem },
	{ "IoQueueWorkItem", (void *)nt_IoQueueWorkItem },
	{ "IoQueueWorkItemEx", (void *)nt_IoQueueWorkItemEx },
	{ "ExQueueWorkItem", (void *)nt_ExQueueWorkItem },
	{ "KeGenericCallDpc", (void *)nt_KeGenericCallDpc },
	{ "KeSignalCallDpcDone", (void *)nt_KeSignalCallDpcDone },
	{ "KeSignalCallDpcSynchronize", (void *)nt_KeSignalCallDpcSynchronize },
	{ "RtlTimeToTimeFields", (void *)nt_RtlTimeToTimeFields },
	{ "RtlTimeFieldsToTime", (void *)nt_RtlTimeFieldsToTime },
	{ "RtlSecondsSince1970ToTime", (void *)nt_RtlSecondsSince1970ToTime },
	{ "RtlTimeToSecondsSince1970", (void *)nt_RtlTimeToSecondsSince1970 },
	{ "ZwQueryPerformanceCounter", (void *)nt_ZwQueryPerformanceCounter },
	{ "ZwQuerySystemTime", (void *)nt_ZwQuerySystemTime },
	{ "KeSetTargetProcessorDpc", (void *)nt_KeSetTargetProcessorDpc },
	{ "KeSetTargetProcessorDpcEx", (void *)nt_KeSetTargetProcessorDpcEx },
	{ "KeSetImportanceDpc", (void *)nt_KeSetImportanceDpc },
	{ "KeRemoveQueueDpc", (void *)nt_KeRemoveQueueDpc },
	{ "KeInitializeThreadedDpc", (void *)nt_KeInitializeDpc },
	{ "KeQueryDpcWatchdogInformation", (void *)nt_KeQueryDpcWatchdogInformation },
	{ "KeQueryTimerDueTime", (void *)nt_KeQueryTimerDueTime },
	{ "ExSetTimerResolution", (void *)nt_ExSetTimerResolution },
	{ "ExQueryTimerResolution", (void *)nt_ExQueryTimerResolution },
	{ "ZwCreateTimer", (void *)nt_ZwCreateTimer },
	{ "ZwOpenTimer", (void *)nt_ZwOpenTimer },
	{ "ZwSetTimer", (void *)nt_ZwSetTimer },
	{ "ZwCancelTimer", (void *)nt_ZwCancelTimer },
	{ "NtCreateTimer", (void *)nt_ZwCreateTimer },
	{ "NtOpenTimer", (void *)nt_ZwOpenTimer },
	{ "NtSetTimer", (void *)nt_ZwSetTimer },
	{ "NtCancelTimer", (void *)nt_ZwCancelTimer },
	{ "NtQueryPerformanceCounter", (void *)nt_ZwQueryPerformanceCounter },
	{ "NtQuerySystemTime", (void *)nt_ZwQuerySystemTime },
	{ "KeQueryAuxiliaryCounterFrequency", (void *)nt_KeQueryAuxiliaryCounterFrequency },
	{ "KeConvertPerformanceCounterToAuxiliaryCounter", (void *)nt_KeConvertPerformanceCounterToAuxiliaryCounter },
	{ "KeConvertAuxiliaryCounterToPerformanceCounter", (void *)nt_KeConvertPerformanceCounterToAuxiliaryCounter },
};

const struct gb_export_table gb_ke_time_export_table = GB_EXPORT_TABLE(exports);
