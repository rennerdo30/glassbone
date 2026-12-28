// SPDX-License-Identifier: GPL-2.0-only
/*
 * Timers of drivers.
 *
 * All that is known about a KTIMER is in the KTIMER itself, as on Windows. So setting one cannot fail, and a driver may free it as soon as
 * it is not set any more. Timers that are set hang in lists, each for a slice of the time, sorted by when they are due. One clock of
 * Linux rings for the first of them all.
 *
 * There are two sets: times relative to now, and times of day, which move when somebody sets the clock.
 */
#include <linux/hrtimer.h>
#include "nt_exports_internal.h"
#include "nt_ke_dpc.h"

#define SLICES       256U
#define SLICE_SHIFT  18U /* a slice has 26 ms */
#define NEVER        U64_MAX
#define UNITS_PER_MS 10000U
#define NS_PER_UNIT  100U

/* In the header of a KTIMER */
#define TIME_OF_DAY 0x01U /* Reserved1 */
#define IS_SET      0x40U /* Reserved2 */

struct timer_set {
	struct hrtimer clock;
	u64 rings;           /* when the clock does, or NEVER */
	u64 first[SLICES];   /* the first one of each list is due, or NEVER */
	LIST_ENTRY list[SLICES];
};

static struct timer_set relative_timers, day_timers;
static DEFINE_SPINLOCK(timers_lock);

#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 13, 0)
static inline void hrtimer_setup(struct hrtimer *t, enum hrtimer_restart (*fn)(struct hrtimer *), clockid_t clock, enum hrtimer_mode mode)
{
	hrtimer_init(t, clock, mode);
	t->function = fn;
}
#endif

/* ---- Times, in units of 100 ns ---- */

static u64 interrupt_time(void)
{
	return div_u64(ktime_get_ns(), NS_PER_UNIT);
}

static u64 time_of(const struct timer_set *set)
{
	return set == &day_timers ? div_u64(ktime_get_real_ns(), NS_PER_UNIT) + NT_EPOCH_BIAS_100NS : interrupt_time();
}

static ktime_t linux_time(const struct timer_set *set, u64 due)
{
	if (set == &day_timers)
		due -= min_t(u64, due, NT_EPOCH_BIAS_100NS);
	return due < KTIME_MAX / NS_PER_UNIT ? ns_to_ktime(due * NS_PER_UNIT) : KTIME_MAX;
}

/* ---- The lists. All of this with timers_lock held ---- */

static u32 slice_of(u64 due)
{
	return (due >> SLICE_SHIFT) % SLICES;
}

static u32 first_slice(const struct timer_set *set)
{
	u32 i, best = 0;

	for (i = 1; i < SLICES; i++)
		if (set->first[i] < set->first[best])
			best = i;
	return best;
}

static KTIMER *timer_at(LIST_ENTRY *entry)
{
	return container_of(entry, KTIMER, TimerListEntry);
}

static void look_at_first(struct timer_set *set, u32 slice)
{
	LIST_ENTRY *list = &set->list[slice];

	set->first[slice] = list->Flink == list ? NEVER : timer_at(list->Flink)->DueTime;
}

static void set_clock(struct timer_set *set)
{
	const u64 due = set->first[first_slice(set)];

	if (due == set->rings)
		return;
	set->rings = due;
	if (due != NEVER)
		hrtimer_start(&set->clock, linux_time(set, due), HRTIMER_MODE_ABS);
}

static void add(struct timer_set *set, KTIMER *t, u64 due)
{
	const u32 slice = slice_of(due);
	LIST_ENTRY *list = &set->list[slice], *before = list->Blink;

	while (before != list && timer_at(before)->DueTime > due)
		before = before->Blink;
	t->DueTime = due;
	t->TimerListEntry.Blink = before;
	t->TimerListEntry.Flink = before->Flink;
	before->Flink->Blink = &t->TimerListEntry;
	before->Flink = &t->TimerListEntry;
	t->Header.Reserved1 = set == &day_timers ? TIME_OF_DAY : 0;
	t->Header.Reserved2 |= IS_SET;
	look_at_first(set, slice);
	if (due < set->rings)
		set_clock(set);
}

static bool is_set(const KTIMER *t)
{
	return t->Header.Reserved2 & IS_SET;
}

/* The clock may ring for nothing later. */
static bool take_out(KTIMER *t)
{
	LIST_ENTRY *entry = &t->TimerListEntry;

	if (!is_set(t))
		return false;
	entry->Blink->Flink = entry->Flink;
	entry->Flink->Blink = entry->Blink;
	t->Header.Reserved2 &= ~IS_SET;
	look_at_first(t->Header.Reserved1 & TIME_OF_DAY ? &day_timers : &relative_timers, slice_of(t->DueTime));
	return true;
}

/* ---- Timers that the system allocates (ExAllocateTimer). A driver can wait for one, so the KTIMER is first ---- */

#define PERIOD_IS_IN_EX_TIMER U32_MAX /* KTIMER.Period, which has milliseconds */
#define EX_TIMER_NOTIFICATION BIT(31)
#define EX_TIMER_TAG          0x6D547845U /* ExTm */

struct ex_timer {
	KTIMER timer;
	KDPC dpc;
	PEXT_CALLBACK callback;
	PVOID context;
	u64 period;
	u32 calls;      /* DPCs that are queued or run */
	bool deleted;   /* the last of them frees it */
	PEXT_DELETE_CALLBACK delete_callback;
	PVOID delete_context;
};

static void NTAPI ex_timer_expired(PKDPC dpc, PVOID context, PVOID arg1, PVOID arg2);

static struct ex_timer *ex_timer_of(KTIMER *t)
{
	return t->Dpc && t->Dpc->DeferredRoutine == ex_timer_expired ? container_of(t, struct ex_timer, timer) : NULL;
}

/* ---- The end of the time ---- */

static u64 period_of(KTIMER *t)
{
	return t->Period == PERIOD_IS_IN_EX_TIMER ? container_of(t, struct ex_timer, timer)->period : (u64)t->Period * UNITS_PER_MS;
}

/* A timer without a period belongs to the driver again as soon as it is signaled. */
static void expire(struct timer_set *set, KTIMER *t, u64 due, u64 now)
{
	struct ex_timer *ex = ex_timer_of(t);
	const u64 period = period_of(t);
	const u32 cpu = t->Processor;
	PKDPC dpc = t->Dpc;

	if (period && set == &day_timers)
		add(&relative_timers, t, interrupt_time() + period);
	else if (period)
		add(set, t, due + (div64_u64(now - due, period) + 1) * period);
	gb_ke_signal_object(&t->Header);
	if (dpc && gb_dpc_insert(dpc, NULL, NULL, cpu) && ex)
		ex->calls++;
}

static enum hrtimer_restart clock_rings(struct hrtimer *clock)
{
	struct timer_set *set = container_of(clock, struct timer_set, clock);
	unsigned long flags;
	u64 now;
	u32 slice;

	spin_lock_irqsave(&timers_lock, flags);
	now = time_of(set);
	for (slice = first_slice(set); set->first[slice] <= now; slice = first_slice(set)) {
		KTIMER *t = timer_at(set->list[slice].Flink);

		take_out(t);
		expire(set, t, t->DueTime, now);
	}
	set->rings = NEVER;
	set_clock(set);
	spin_unlock_irqrestore(&timers_lock, flags);
	return HRTIMER_NORESTART;
}

/* Returns whether it was set before. */
static bool set_timer(KTIMER *t, s64 due, u32 period, PKDPC dpc)
{
	struct timer_set *set = due > 0 ? &day_timers : &relative_timers;
	unsigned long flags;
	u64 now, when;
	bool was_set;

	spin_lock_irqsave(&timers_lock, flags);
	was_set = take_out(t);
	gb_ke_unsignal_object(&t->Header);
	t->Dpc = dpc;
	t->Period = period;
	t->Processor = raw_smp_processor_id();
	now = time_of(set);
	when = due > 0 ? (u64)due : now - (u64)due;
	if (gb_ke_is_unloading())
		t->DueTime = when; /* nothing waits for it any more */
	else if (when <= now)
		expire(set, t, when, now);
	else
		add(set, t, when);
	spin_unlock_irqrestore(&timers_lock, flags);
	return was_set;
}

static bool cancel_timer(KTIMER *t)
{
	unsigned long flags;
	bool was_set;

	spin_lock_irqsave(&timers_lock, flags);
	was_set = take_out(t);
	spin_unlock_irqrestore(&timers_lock, flags);
	return was_set;
}

/* ---- KTIMER ---- */

static void NTAPI nt_KeInitializeTimerEx(PKTIMER timer, ULONG type)
{
	gb_ke_initialize_timer(timer, type);
}

static void NTAPI nt_KeInitializeTimer(PKTIMER timer)
{
	gb_ke_initialize_timer(timer, 0);
}

static BOOLEAN NTAPI nt_KeSetTimerEx(PKTIMER timer, LARGE_INTEGER due, LONG period, PKDPC dpc)
{
	return set_timer(timer, due.QuadPart, max(period, 0), dpc);
}

static BOOLEAN NTAPI nt_KeSetTimer(PKTIMER timer, LARGE_INTEGER due, PKDPC dpc)
{
	return set_timer(timer, due.QuadPart, 0, dpc);
}

/* The delay that a driver tolerates is not used: the clock rings for each timer on its own. */
static BOOLEAN NTAPI nt_KeSetCoalescableTimer(PKTIMER timer, LARGE_INTEGER due, ULONG period, ULONG tolerable_delay, PKDPC dpc)
{
	return set_timer(timer, due.QuadPart, min_t(ULONG, period, S32_MAX), dpc);
}

static BOOLEAN NTAPI nt_KeCancelTimer(PKTIMER timer)
{
	return cancel_timer(timer);
}

static BOOLEAN NTAPI nt_KeReadStateTimer(PKTIMER timer)
{
	return gb_ke_read_state(&timer->Header) != 0;
}

/* In interrupt time, 0 when it is not set */
static ULONGLONG NTAPI nt_KeQueryTimerDueTime(PKTIMER timer)
{
	unsigned long flags;
	u64 due = 0;

	spin_lock_irqsave(&timers_lock, flags);
	if (is_set(timer))
		due = timer->DueTime;
	if (due && timer->Header.Reserved1 & TIME_OF_DAY)
		due = due - min(due, time_of(&day_timers)) + interrupt_time();
	spin_unlock_irqrestore(&timers_lock, flags);
	return due;
}

/* ---- EX_TIMER ---- */

static void free_ex_timer(struct ex_timer *ex)
{
	PEXT_DELETE_CALLBACK callback = ex->delete_callback;
	PVOID context = ex->delete_context;
	struct gb_driver_scope scope;

	nt_ExFreePool(ex);
	if (!callback || !gb_driver_callback_enter(&scope, callback))
		return;
	gb_win64_call1(callback, (uintptr_t)context);
	gb_driver_scope_leave(&scope);
}

static void NTAPI ex_timer_expired(PKDPC dpc, PVOID context, PVOID arg1, PVOID arg2)
{
	struct ex_timer *ex = context;
	struct gb_driver_scope scope;
	unsigned long flags;
	bool last;

	if (ex->callback && !gb_ke_is_unloading() && gb_driver_callback_enter(&scope, ex->callback)) {
		scope.dpc = true;
		gb_win64_call2_catch(ex->callback, (uintptr_t)ex, (uintptr_t)ex->context);
		gb_driver_scope_leave(&scope);
	}
	spin_lock_irqsave(&timers_lock, flags);
	last = !--ex->calls && ex->deleted && !is_set(&ex->timer);
	spin_unlock_irqrestore(&timers_lock, flags);
	if (last)
		free_ex_timer(ex);
	else
		wake_up_var(&ex->calls); /* only the address: ExDeleteTimer may have freed it by now */
}

static PVOID NTAPI nt_ExAllocateTimer(PEXT_CALLBACK callback, PVOID context, ULONG attributes)
{
	struct ex_timer *ex = gb_pool_alloc_impl(sizeof(*ex), EX_TIMER_TAG, true, __builtin_return_address(0));

	if (!ex)
		return NULL;
	gb_ke_initialize_timer(&ex->timer, attributes & EX_TIMER_NOTIFICATION ? TimerNotificationObject : TimerSynchronizationObject);
	gb_dpc_initialize(&ex->dpc, ex_timer_expired, ex);
	ex->callback = callback;
	ex->context = context;
	return ex;
}

static BOOLEAN NTAPI nt_ExSetTimer(PVOID timer, LONGLONG due, LONGLONG period, PVOID parameters)
{
	struct ex_timer *ex = timer;
	bool was_set;

	if (period <= 0)
		return set_timer(&ex->timer, due, 0, &ex->dpc);
	was_set = cancel_timer(&ex->timer); /* before the period of the old one changes */
	WRITE_ONCE(ex->period, period);
	return set_timer(&ex->timer, due, PERIOD_IS_IN_EX_TIMER, &ex->dpc) || was_set;
}

static BOOLEAN NTAPI nt_ExCancelTimer(PVOID timer, PVOID parameters)
{
	struct ex_timer *ex = timer;

	return cancel_timer(&ex->timer);
}

static bool has_no_calls(const struct ex_timer *ex)
{
	unsigned long flags;
	bool none;

	spin_lock_irqsave(&timers_lock, flags);
	none = !ex->calls;
	spin_unlock_irqrestore(&timers_lock, flags);
	return none;
}

static BOOLEAN NTAPI nt_ExDeleteTimer(PVOID timer, BOOLEAN cancel, BOOLEAN wait, PEXT_DELETE_PARAMETERS parameters)
{
	struct ex_timer *ex = timer;
	unsigned long flags;
	bool canceled, now;

	spin_lock_irqsave(&timers_lock, flags);
	canceled = cancel && take_out(&ex->timer);
	ex->timer.Period = 0;
	if (parameters) {
		ex->delete_callback = parameters->DeleteCallback;
		ex->delete_context = parameters->DeleteContext;
	}
	ex->deleted = !wait;
	now = !wait && !ex->calls && !is_set(&ex->timer);
	spin_unlock_irqrestore(&timers_lock, flags);
	if (wait)
		wait_var_event(&ex->calls, has_no_calls(ex));
	if (wait || now)
		free_ex_timer(ex);
	return canceled;
}

/* ---- Start and end ---- */

static bool is_inside(const void *at, const void *base, size_t size)
{
	return (uintptr_t)at - (uintptr_t)base < size;
}

static bool is_of_driver(struct gb_loaded_driver *drv, KTIMER *t)
{
	struct ex_timer *ex = ex_timer_of(t);
	PDEVICE_OBJECT device;

	if (is_inside(t, drv->image_base, drv->image_size) || gb_pool_is_of_driver(drv, t))
		return true;
	if (t->Dpc && is_inside(ex ? (void *)ex->callback : (void *)t->Dpc->DeferredRoutine, drv->image_base, drv->image_size))
		return true;
	/* The size of a device object includes its extension. */
	for (device = drv->drv_obj ? drv->drv_obj->DeviceObject : NULL; device; device = device->NextDevice)
		if (is_inside(t, device, device->Size))
			return true;
	return false;
}

static void forget_in(struct timer_set *set, struct gb_loaded_driver *drv)
{
	LIST_ENTRY *at, *next;
	u32 i;

	for (i = 0; i < SLICES; i++) {
		for (at = set->list[i].Flink; at != &set->list[i]; at = next) {
			next = at->Flink;
			if (!drv || is_of_driver(drv, timer_at(at)))
				take_out(timer_at(at));
		}
	}
}

void gb_timers_forget(struct gb_loaded_driver *drv)
{
	unsigned long flags;

	spin_lock_irqsave(&timers_lock, flags);
	forget_in(&relative_timers, drv);
	forget_in(&day_timers, drv);
	spin_unlock_irqrestore(&timers_lock, flags);
}

static void init_set(struct timer_set *set, clockid_t clock)
{
	u32 i;

	hrtimer_setup(&set->clock, clock_rings, clock, HRTIMER_MODE_ABS);
	set->rings = NEVER;
	for (i = 0; i < SLICES; i++) {
		set->first[i] = NEVER;
		set->list[i].Flink = set->list[i].Blink = &set->list[i];
	}
}

int gb_timers_init(void)
{
	init_set(&relative_timers, CLOCK_MONOTONIC);
	init_set(&day_timers, CLOCK_REALTIME);
	return 0;
}

void gb_timers_exit(void)
{
	hrtimer_cancel(&relative_timers.clock);
	hrtimer_cancel(&day_timers.clock);
}

static const struct nt_export_entry exports[] = {
	{ "KeInitializeTimer", (void *)nt_KeInitializeTimer },
	{ "KeInitializeTimerEx", (void *)nt_KeInitializeTimerEx },
	{ "KeSetTimer", (void *)nt_KeSetTimer },
	{ "KeSetTimerEx", (void *)nt_KeSetTimerEx },
	{ "KeSetCoalescableTimer", (void *)nt_KeSetCoalescableTimer },
	{ "KeCancelTimer", (void *)nt_KeCancelTimer },
	{ "KeReadStateTimer", (void *)nt_KeReadStateTimer },
	{ "KeQueryTimerDueTime", (void *)nt_KeQueryTimerDueTime },
	{ "ExAllocateTimer", (void *)nt_ExAllocateTimer },
	{ "ExSetTimer", (void *)nt_ExSetTimer },
	{ "ExCancelTimer", (void *)nt_ExCancelTimer },
	{ "ExDeleteTimer", (void *)nt_ExDeleteTimer },
};

const struct gb_export_table gb_ke_timer_export_table = GB_EXPORT_TABLE(exports);
