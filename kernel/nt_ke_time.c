// SPDX-License-Identifier: GPL-2.0-only
/*
 * Time and work items. Timers are in nt_ke_timer.c.
 */
#include <linux/mempool.h>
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

/*
 * Work items. What the driver has is only a name for the work: each time that it is queued makes a job of its own. Windows takes an
 * item off the queue before its routine runs. From then on the driver may queue it again, free it or its memory, on any thread and at
 * DISPATCH_LEVEL, while the routine is still running.
 */
struct gb_io_workitem {
	PVOID object;
	struct gb_work_job *queued;   /* gb_io_work_lock */
	bool allocated;
};

struct gb_work_job {
	struct work_struct work;
	struct gb_driver_activity *activity;
	PVOID routine;
	u64 args[3];
	struct gb_io_workitem *item;  /* gb_io_work_lock; NULL when it has none or is off the queue */
};

/* Queueing cannot fail, and drivers do it where nobody may sleep. */
#define JOBS_IN_RESERVE 256
static mempool_t *jobs;
static DEFINE_SPINLOCK(gb_io_work_lock);

static void run_job(void *arg)
{
	struct gb_work_job *job = arg;
	struct gb_driver_scope scope;
	unsigned long flags;

	spin_lock_irqsave(&gb_io_work_lock, flags);
	if (job->item)
		job->item->queued = NULL;
	job->item = NULL;
	spin_unlock_irqrestore(&gb_io_work_lock, flags);
	if (gb_ke_is_unloading()) {
		gb_driver_activity_put(job->activity);
	} else if (gb_driver_activity_enter(&scope, job->activity)) {
		gb_win64_call3(job->routine, job->args[0], job->args[1], job->args[2]);
		gb_driver_scope_leave(&scope);
	}
	mempool_free(job, jobs);
}

static void run_job_on_worker(struct work_struct *work)
{
	gb_on_system_worker(run_job, container_of(work, struct gb_work_job, work));
}

/* NULL when the driver goes away, or when nobody may sleep and the reserve is used up. */
static struct gb_work_job *new_job(PVOID caller, PVOID routine)
{
	struct gb_work_job *job = mempool_alloc(jobs, in_atomic() || irqs_disabled() ? GFP_ATOMIC : GFP_KERNEL);

	if (!job) {
		pr_warn_ratelimited("glassbone: no memory for a driver's work item\n");
		return NULL;
	}
	*job = (struct gb_work_job){ .routine = routine, .activity = gb_driver_activity_get(caller, routine) };
	INIT_WORK(&job->work, run_job_on_worker);
	if (!job->activity) {
		mempool_free(job, jobs);
		return NULL;
	}
	return job;
}

/* A work item that is queued later, when what it waits for has happened. NULL when there is no memory. */
struct gb_work_job *gb_ex_work_prepare(const WORK_QUEUE_ITEM *item, PVOID caller)
{
	struct gb_work_job *job = item->WorkerRoutine ? new_job(caller, item->WorkerRoutine) : NULL;

	if (job)
		job->args[0] = (u64)(uintptr_t)item->Parameter;
	return job;
}

void gb_ex_work_drop(struct gb_work_job *job)
{
	gb_driver_activity_put(job->activity);
	mempool_free(job, jobs);
}

void gb_ex_work_queue(struct gb_work_job *job)
{
	if (!gb_work_wq || !queue_work(gb_work_wq, &job->work))
		gb_ex_work_drop(job);
}

static void NTAPI nt_ExQueueWorkItem(PWORK_QUEUE_ITEM item, ULONG queue_type)
{
	struct gb_work_job *job = item ? gb_ex_work_prepare(item, __builtin_return_address(0)) : NULL;

	(void)queue_type;
	if (job)
		gb_ex_work_queue(job);
}

static ULONG NTAPI nt_IoSizeofWorkItem(void)
{
	return (ULONG)sizeof(struct gb_io_workitem);
}

static void NTAPI nt_IoInitializeWorkItem(PVOID object, struct gb_io_workitem *item)
{
	*item = (struct gb_io_workitem){ .object = object };
}

static struct gb_io_workitem *NTAPI nt_IoAllocateWorkItem(PDEVICE_OBJECT device)
{
	struct gb_io_workitem *item = kzalloc(sizeof(*item), in_atomic() || irqs_disabled() ? GFP_ATOMIC : GFP_KERNEL);

	if (item) {
		item->object = device;
		item->allocated = true;
	}
	return item;
}

/* A driver must not do this while the item is queued. If it does, the work is done all the same. */
static void NTAPI nt_IoUninitializeWorkItem(struct gb_io_workitem *item)
{
	unsigned long flags;

	spin_lock_irqsave(&gb_io_work_lock, flags);
	if (item->queued)
		item->queued->item = NULL;
	item->queued = NULL;
	spin_unlock_irqrestore(&gb_io_work_lock, flags);
}

static void NTAPI nt_IoFreeWorkItem(struct gb_io_workitem *item)
{
	if (!item)
		return;
	nt_IoUninitializeWorkItem(item);
	if (item->allocated)
		kfree(item);
}

/* An item that is still on the queue is not queued a second time. */
static void queue_item(struct gb_io_workitem *item, PVOID caller, PVOID routine, PVOID context)
{
	struct gb_work_job *job = item && routine ? new_job(caller, routine) : NULL;
	unsigned long flags;
	bool is_new;

	if (!job)
		return;
	job->args[0] = (u64)(uintptr_t)item->object;
	job->args[1] = (u64)(uintptr_t)context;
	job->args[2] = (u64)(uintptr_t)item;
	spin_lock_irqsave(&gb_io_work_lock, flags);
	is_new = !item->queued;
	if (is_new) {
		item->queued = job;
		job->item = item;
	}
	spin_unlock_irqrestore(&gb_io_work_lock, flags);
	if (is_new)
		gb_ex_work_queue(job);
	else
		gb_ex_work_drop(job);
}

static void NTAPI nt_IoQueueWorkItem(struct gb_io_workitem *item, PIO_WORKITEM_ROUTINE routine, ULONG queue_type, PVOID context)
{
	(void)queue_type;
	queue_item(item, __builtin_return_address(0), routine, context);
}

static void NTAPI nt_IoQueueWorkItemEx(struct gb_io_workitem *item, PIO_WORKITEM_ROUTINE_EX routine, ULONG queue_type, PVOID context)
{
	(void)queue_type;
	queue_item(item, __builtin_return_address(0), routine, context);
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
	mempool_destroy(jobs);
	jobs = NULL;
	gb_work_wq = NULL;
}

int gb_work_init(void)
{
	jobs = mempool_create_kmalloc_pool(JOBS_IN_RESERVE, sizeof(struct gb_work_job));
	if (!jobs)
		return -ENOMEM;
	gb_work_wq = alloc_workqueue("glassbone_work", WQ_UNBOUND | WQ_MEM_RECLAIM, 0);
	if (gb_work_wq)
		return 0;
	mempool_destroy(jobs);
	jobs = NULL;
	return -ENOMEM;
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
	{ "ExUuidCreate", (void *)gb_ExUuidCreate },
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
