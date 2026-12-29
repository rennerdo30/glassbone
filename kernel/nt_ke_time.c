// SPDX-License-Identifier: GPL-2.0-only
/*
 * Time and work items. Timers are in nt_ke_timer.c.
 */
#include "nt_exports_internal.h"
#include "nt_small_svc.h"

struct workqueue_struct *gb_work_wq;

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

void gb_nt_flush_boot_work(void)
{
	gb_work_flush();
	gb_dpc_flush();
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

static NTSTATUS NTAPI nt_KeQueryDpcWatchdogInformation(PVOID info)
{
	if (info)
		memset(info, 0, 20);
	return STATUS_SUCCESS;
}

static ULONG NTAPI nt_ExSetTimerResolution(ULONG desired, BOOLEAN set_res)
{
	(void)desired; /* timers are exact, whatever drivers ask for */
	(void)set_res;
	return gb_timer_resolution();
}

static void NTAPI nt_ExQueryTimerResolution(PULONG max_t, PULONG min_t_out, PULONG cur_t)
{
	if (max_t)
		*max_t = 156250U;
	if (min_t_out)
		*min_t_out = 5000U;
	if (cur_t)
		*cur_t = gb_timer_resolution();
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

/* Waits for the work items that are under way */
void gb_work_flush(void)
{
	flush_workqueue(gb_work_wq);
}

void gb_work_exit(void)
{
	destroy_workqueue(gb_work_wq);
	gb_work_wq = NULL;
}

int gb_work_init(void)
{
	gb_work_wq = alloc_workqueue("glassbone_work", WQ_UNBOUND | WQ_MEM_RECLAIM, 0);
	return gb_work_wq ? 0 : -ENOMEM;
}

static const struct nt_export_entry exports[] = {
	{ "KeDelayExecutionThread", (void *)nt_KeDelayExecutionThread },
	{ "KeQuerySystemTime", (void *)nt_KeQuerySystemTime },
	{ "KeQuerySystemTimePrecise", (void *)nt_KeQuerySystemTimePrecise },
	{ "KeQueryPerformanceCounter", (void *)nt_KeQueryPerformanceCounter },
	{ "KeQueryTimeIncrement", (void *)nt_KeQueryTimeIncrement },
	{ "KeQueryInterruptTime", (void *)nt_KeQueryInterruptTime },
	{ "KeQueryInterruptTimePrecise", (void *)nt_KeQueryInterruptTimePrecise },
	{ "KeQueryUnbiasedInterruptTime", (void *)nt_KeQueryUnbiasedInterruptTime },
	{ "KeQueryTickCount", (void *)nt_KeQueryTickCount },
	{ "KeStallExecutionProcessor", (void *)nt_KeStallExecutionProcessor },
	{ "ExUuidCreate", (void *)nt_ExUuidCreate },
	{ "IoSizeofWorkItem", (void *)nt_IoSizeofWorkItem },
	{ "IoInitializeWorkItem", (void *)nt_IoInitializeWorkItem },
	{ "IoUninitializeWorkItem", (void *)nt_IoUninitializeWorkItem },
	{ "IoAllocateWorkItem", (void *)nt_IoAllocateWorkItem },
	{ "IoFreeWorkItem", (void *)nt_IoFreeWorkItem },
	{ "IoQueueWorkItem", (void *)nt_IoQueueWorkItem },
	{ "IoQueueWorkItemEx", (void *)nt_IoQueueWorkItemEx },
	{ "ExQueueWorkItem", (void *)nt_ExQueueWorkItem },
	{ "RtlTimeToTimeFields", (void *)nt_RtlTimeToTimeFields },
	{ "RtlTimeFieldsToTime", (void *)nt_RtlTimeFieldsToTime },
	{ "RtlSecondsSince1970ToTime", (void *)nt_RtlSecondsSince1970ToTime },
	{ "RtlTimeToSecondsSince1970", (void *)nt_RtlTimeToSecondsSince1970 },
	{ "ZwQueryPerformanceCounter", (void *)nt_ZwQueryPerformanceCounter },
	{ "ZwQuerySystemTime", (void *)nt_ZwQuerySystemTime },
	{ "KeQueryDpcWatchdogInformation", (void *)nt_KeQueryDpcWatchdogInformation },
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
