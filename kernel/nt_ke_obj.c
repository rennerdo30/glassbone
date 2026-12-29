// SPDX-License-Identifier: GPL-2.0-only
/*
 * Kernel dispatcher object types (Event, Mutant, Semaphore, Timer) and their
 * NT system services (docs/KERNEL.md, stage K2).
 *
 * Each object's Object Manager body begins with its DISPATCHER_HEADER
 * (KEVENT, KMUTANT, KSEMAPHORE, KTIMER), so pointers referenced via
 * ObReferenceObjectByHandle pass directly into gb_ke_wait() and drivers'
 * KeWaitFor* routines.
 */
#include <linux/kernel.h>
#include <linux/atomic.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/mutex.h>
#include <linux/hrtimer.h>
#include <linux/ktime.h>
#include <linux/math64.h>
#include <linux/uaccess.h>
#include <linux/version.h>
#include <linux/build_bug.h>
#include <linux/sched/signal.h>

#include "nt_file.h"
#include "nt_ke.h"
#include "nt_iocp.h"
#include "nt_alpc.h"
#include "nt_ob.h"
#include "nt_ps.h"
#include "nt_se.h"
#include "nt_exports.h"
#include "nt_services.h"
#include "nt_small_svc.h"
#include "nt_tm.h"
#include "nt_win32k_exports.h"
#include "nt_wmi.h"
#include "nt_caller.h"
#include "nt_worker.h"

#define GB_KE_ALERT_PARAMETER_BYTES 16 /* one parameter of NtAlertMultipleThreadByThreadId */

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 13, 0)
#define gb_hrtimer_setup(t, fn, clk, mode) hrtimer_setup(t, fn, clk, mode)
#else
static inline void gb_hrtimer_setup(struct hrtimer *t,
				    enum hrtimer_restart (*fn)(struct hrtimer *),
				    clockid_t clk, enum hrtimer_mode mode)
{
	hrtimer_init(t, clk, mode);
	t->function = fn;
}
#endif

/* Standard and specific access rights */
#define GB_SYNCHRONIZE              0x00100000U
#define GB_STANDARD_RIGHTS_READ     0x00020000U
#define GB_STANDARD_RIGHTS_WRITE    0x00020000U
#define GB_STANDARD_RIGHTS_EXECUTE  0x00020000U
#define GB_STANDARD_RIGHTS_REQUIRED 0x000F0000U

#define GB_EVENT_QUERY_STATE        0x0001U
#define GB_EVENT_MODIFY_STATE       0x0002U
#define GB_EVENT_ALL_ACCESS         (GB_STANDARD_RIGHTS_REQUIRED | GB_SYNCHRONIZE | 0x3U)

#define GB_MUTANT_QUERY_STATE       0x0001U
#define GB_MUTANT_ALL_ACCESS        (GB_STANDARD_RIGHTS_REQUIRED | GB_SYNCHRONIZE | 0x1U)

#define GB_SEMAPHORE_QUERY_STATE    0x0001U
#define GB_SEMAPHORE_MODIFY_STATE   0x0002U
#define GB_SEMAPHORE_ALL_ACCESS     (GB_STANDARD_RIGHTS_REQUIRED | GB_SYNCHRONIZE | 0x3U)

#define GB_TIMER_QUERY_STATE        0x0001U
#define GB_TIMER_MODIFY_STATE       0x0002U
#define GB_TIMER_ALL_ACCESS         (GB_STANDARD_RIGHTS_REQUIRED | GB_SYNCHRONIZE | 0x3U)


#ifndef STATUS_INVALID_PARAMETER_1
#define STATUS_INVALID_PARAMETER_1  ((NTSTATUS)0xC00000EF)
#endif
#ifndef STATUS_INVALID_PARAMETER_2
#define STATUS_INVALID_PARAMETER_2  ((NTSTATUS)0xC00000F0)
#endif
#ifndef STATUS_INVALID_PARAMETER_4
#define STATUS_INVALID_PARAMETER_4  ((NTSTATUS)0xC00000F2)
#endif
#ifndef STATUS_INVALID_PARAMETER_3
#define STATUS_INVALID_PARAMETER_3  ((NTSTATUS)0xC00000F1)
#endif

POBJECT_TYPE gb_ke_event_type;
POBJECT_TYPE gb_ke_mutant_type;
POBJECT_TYPE gb_ke_semaphore_type;
POBJECT_TYPE gb_ke_timer_type;

/* Kernel Timer object body: KTIMER at offset 0 so body IS a DISPATCHER_HEADER */
struct gb_ke_timer_obj {
	KTIMER         ktimer;
	struct hrtimer hrtimer;
	struct mutex   ctl_lock; /* serializes NtSetTimer / NtCancelTimer */
	spinlock_t     lock;     /* protects active, due_mono, period_ms vs hrtimer callback */
	ktime_t        due_mono;
	u32            period_ms;
	bool           active;
	PETHREAD       apc_thread; /* referenced: the thread that set the timer with an APC */
	struct gb_ke_user_apc apc;
};

/* NT query information structs (exact x64 Windows layouts) */
struct gb_event_basic_info {
	u32 event_type;
	s32 event_state;
};

struct gb_mutant_basic_info {
	s32 current_count;
	u8  owned_by_caller;
	u8  abandoned_state;
	u8  pad[2];
};

struct gb_semaphore_basic_info {
	s32 current_count;
	s32 maximum_count;
};

struct gb_timer_basic_info {
	s64 remaining_time;
	u8  timer_state;
	u8  pad[7];
};

/* ---- Timer hrtimer callback & object lifecycle ---- */

#define GB_KE_NT_EPOCH_TICKS 116444736000000000ULL /* 1601 to 1970 in 100 ns */

/* The timer signaled: PTIMER_APC_ROUTINE(TimerContext, TimerLowValue, TimerHighValue) */
static void ke_timer_queue_apc(struct gb_ke_timer_obj *t)
{
	u64 now = div_u64(ktime_get_real_ns(), 100U) + GB_KE_NT_EPOCH_TICKS;

	/* An APC still queued from the last period stays as it is. */
	if (t->apc_thread)
		gb_ke_insert_user_apc(t->apc_thread, &t->apc, lower_32_bits(now),
				      upper_32_bits(now));
}

/* Drops the APC of a timer that is no longer armed. */
static void ke_timer_drop_apc(struct gb_ke_timer_obj *t)
{
	PETHREAD thread = t->apc_thread;

	gb_ke_remove_user_apc(&t->apc);
	t->apc_thread = NULL;
	if (thread)
		gb_ps_dereference(thread);
}

static enum hrtimer_restart ke_timer_hr_cb(struct hrtimer *hr)
{
	struct gb_ke_timer_obj *t = container_of(hr, struct gb_ke_timer_obj, hrtimer);
	unsigned long flags;
	enum hrtimer_restart ret = HRTIMER_NORESTART;

	spin_lock_irqsave(&t->lock, flags);
	if (!t->active) {
		spin_unlock_irqrestore(&t->lock, flags);
		return HRTIMER_NORESTART;
	}
	gb_ke_signal_object(&t->ktimer.Header);
	ke_timer_queue_apc(t);
	if (t->period_ms > 0) {
		ktime_t period = ms_to_ktime(t->period_ms);

		hrtimer_forward_now(hr, period);
		t->due_mono = hrtimer_get_expires(hr);
		ret = HRTIMER_RESTART;
	} else {
		t->active = false;
		t->due_mono = 0;
	}
	spin_unlock_irqrestore(&t->lock, flags);
	return ret;
}

static void ke_mutant_delete(PVOID object)
{
	gb_ke_release_mutant((PKMUTANT)object, true, NULL);
}

static void ke_timer_delete(PVOID object)
{
	struct gb_ke_timer_obj *t = object;
	unsigned long flags;

	spin_lock_irqsave(&t->lock, flags);
	t->active = false;
	spin_unlock_irqrestore(&t->lock, flags);
	hrtimer_cancel(&t->hrtimer);
	ke_timer_drop_apc(t);
	mutex_destroy(&t->ctl_lock);
}

/* ---- Type registration ---- */

static const WCHAR ke_event_name[]     = { 'E', 'v', 'e', 'n', 't', 0 };
static const WCHAR ke_mutant_name[]    = { 'M', 'u', 't', 'a', 'n', 't', 0 };
static const WCHAR ke_semaphore_name[] = { 'S', 'e', 'm', 'a', 'p', 'h', 'o', 'r', 'e', 0 };
static const WCHAR ke_timer_name[]     = { 'T', 'i', 'm', 'e', 'r', 0 };

int gb_ke_obj_init(void)
{
	struct gb_object_type_initializer init;
	struct gb_ob_native_procs native;
	NTSTATUS st;

	BUILD_BUG_ON(offsetof(struct gb_ke_timer_obj, ktimer) != 0);
	BUILD_BUG_ON(sizeof(struct gb_event_basic_info) != 8);
	BUILD_BUG_ON(sizeof(struct gb_mutant_basic_info) != 8);
	BUILD_BUG_ON(sizeof(struct gb_semaphore_basic_info) != 8);
	BUILD_BUG_ON(sizeof(struct gb_timer_basic_info) != 16);

	memset(&init, 0, sizeof(init));
	init.Length = sizeof(init);
	init.ObjectTypeFlags = GB_OBTYPE_CASE_INSENSITIVE;
	init.GenericMapping[0] = GB_STANDARD_RIGHTS_READ | GB_EVENT_QUERY_STATE;
	init.GenericMapping[1] = GB_STANDARD_RIGHTS_WRITE | GB_EVENT_MODIFY_STATE;
	init.GenericMapping[2] = GB_STANDARD_RIGHTS_EXECUTE | GB_SYNCHRONIZE;
	init.GenericMapping[3] = GB_EVENT_ALL_ACCESS;
	init.ValidAccessMask = GB_EVENT_ALL_ACCESS;
	init.DefaultNonPagedPoolCharge = sizeof(KEVENT);
	st = gb_ob_create_type(ke_event_name, &init, NULL, &gb_ke_event_type);
	if (st)
		return -ENOMEM;

	memset(&init, 0, sizeof(init));
	memset(&native, 0, sizeof(native));
	init.Length = sizeof(init);
	init.ObjectTypeFlags = GB_OBTYPE_CASE_INSENSITIVE;
	init.GenericMapping[0] = GB_STANDARD_RIGHTS_READ | GB_MUTANT_QUERY_STATE;
	init.GenericMapping[1] = GB_STANDARD_RIGHTS_WRITE;
	init.GenericMapping[2] = GB_STANDARD_RIGHTS_EXECUTE | GB_SYNCHRONIZE;
	init.GenericMapping[3] = GB_MUTANT_ALL_ACCESS;
	init.ValidAccessMask = GB_MUTANT_ALL_ACCESS;
	init.DefaultNonPagedPoolCharge = sizeof(KMUTANT);
	native.delete_proc = ke_mutant_delete;
	st = gb_ob_create_type(ke_mutant_name, &init, &native, &gb_ke_mutant_type);
	if (st)
		return -ENOMEM;

	memset(&init, 0, sizeof(init));
	init.Length = sizeof(init);
	init.ObjectTypeFlags = GB_OBTYPE_CASE_INSENSITIVE;
	init.GenericMapping[0] = GB_STANDARD_RIGHTS_READ | GB_SEMAPHORE_QUERY_STATE;
	init.GenericMapping[1] = GB_STANDARD_RIGHTS_WRITE | GB_SEMAPHORE_MODIFY_STATE;
	init.GenericMapping[2] = GB_STANDARD_RIGHTS_EXECUTE | GB_SYNCHRONIZE;
	init.GenericMapping[3] = GB_SEMAPHORE_ALL_ACCESS;
	init.ValidAccessMask = GB_SEMAPHORE_ALL_ACCESS;
	init.DefaultNonPagedPoolCharge = sizeof(KSEMAPHORE);
	st = gb_ob_create_type(ke_semaphore_name, &init, NULL, &gb_ke_semaphore_type);
	if (st)
		return -ENOMEM;

	memset(&init, 0, sizeof(init));
	memset(&native, 0, sizeof(native));
	init.Length = sizeof(init);
	init.ObjectTypeFlags = GB_OBTYPE_CASE_INSENSITIVE;
	init.GenericMapping[0] = GB_STANDARD_RIGHTS_READ | GB_TIMER_QUERY_STATE;
	init.GenericMapping[1] = GB_STANDARD_RIGHTS_WRITE | GB_TIMER_MODIFY_STATE;
	init.GenericMapping[2] = GB_STANDARD_RIGHTS_EXECUTE | GB_SYNCHRONIZE;
	init.GenericMapping[3] = GB_TIMER_ALL_ACCESS;
	init.ValidAccessMask = GB_TIMER_ALL_ACCESS;
	init.DefaultNonPagedPoolCharge = sizeof(struct gb_ke_timer_obj);
	native.delete_proc = ke_timer_delete;
	st = gb_ob_create_type(ke_timer_name, &init, &native, &gb_ke_timer_type);
	if (st)
		return -ENOMEM;

	static const struct {
		const WCHAR *path;
		bool signaled;
	} boot_events[] = {
		{ L"\\KernelObjects\\SystemErrorPortReady",   false },
		{ L"\\KernelObjects\\LowMemoryCondition",     false },
		{ L"\\KernelObjects\\HighMemoryCondition",    true  },
		{ L"\\KernelObjects\\LowPagedPoolCondition",  false },
		{ L"\\KernelObjects\\HighPagedPoolCondition", true  },
		{ L"\\KernelObjects\\LowNonPagedPoolCondition", false },
		{ L"\\KernelObjects\\HighNonPagedPoolCondition", true },
		{ L"\\KernelObjects\\MaximumCommitCondition", false },
		{ L"\\KernelObjects\\LowCommitCondition",     false },
		{ L"\\KernelObjects\\HighCommitCondition",    true  },
		{ L"\\KernelObjects\\PhysicalMemoryChange",   false },
		{ L"\\Security\\LSA_AUTHENTICATION_INITIALIZED", false },
		{ L"\\Security\\TRKWKS_EVENT",                false },
	};
	size_t i;

	for (i = 0; i < ARRAY_SIZE(boot_events); i++) {
		UNICODE_STRING us;
		PVOID ev = NULL;
		HANDLE h = NULL;
		size_t n = 0;

		while (boot_events[i].path[n])
			n++;
		us.Length = (u16)(n * sizeof(WCHAR));
		us.MaximumLength = (u16)((n + 1) * sizeof(WCHAR));
		us.Buffer = (WCHAR *)boot_events[i].path;
		st = gb_ob_create_object(gb_ke_event_type, &us,
					 GB_OBJ_PERMANENT | GB_OBJ_CASE_INSENSITIVE |
					 GB_OBJ_KERNEL_HANDLE,
					 NULL, sizeof(KEVENT), &ev);
		if (st)
			return -ENOMEM;
		gb_ke_initialize_event((PKEVENT)ev, 0 /* NotificationEvent */,
				       boot_events[i].signaled);
		st = gb_ob_insert(ev, GB_EVENT_ALL_ACCESS, 0, NULL, &h);
		if (st)
			return -ENOMEM;
		gb_ob_close_handle(h);
	}

	return 0;
}

void gb_ke_obj_exit(void)
{
	gb_ke_event_type = NULL;
	gb_ke_mutant_type = NULL;
	gb_ke_semaphore_type = NULL;
	gb_ke_timer_type = NULL;
}

/* ---- Helpers ---- */

static bool ke_obj_is_waitable(PVOID object)
{
	POBJECT_TYPE t = gb_ob_type_of(object);

	return t == gb_ke_event_type ||
	       t == gb_ke_mutant_type ||
	       t == gb_ke_semaphore_type ||
	       t == gb_ke_timer_type ||
	       t == gb_io_completion_type ||
	       t == gb_alpc_port_type ||
	       t == gb_ob_session_type ||
	       gb_file_event(object) ||
	       gb_ps_is_process(object) ||
	       gb_ps_is_thread(object) ||
	       gb_tm_is_transaction(object) ||
	       gb_is_debug_object(object) ||
	       gb_wmi_is_event(object);
}

/* Where the signal of an object is: at its start, but a file has an event in it. */
static PVOID ke_signal_of(PVOID object)
{
	return gb_file_event(object) ?: object;
}

static NTSTATUS ke_ref_typed(u64 handle_val, POBJECT_TYPE type, ACCESS_MASK needed, PVOID *out)
{
	ACCESS_MASK granted = 0;
	PVOID obj;
	NTSTATUS st;

	st = gb_ob_reference_by_handle((HANDLE)(uintptr_t)handle_val, type, &obj, &granted);
	if (st)
		return st;
	if (needed && (granted & needed) != needed) {
		gb_ob_dereference(obj);
		return STATUS_ACCESS_DENIED;
	}
	*out = obj;
	return STATUS_SUCCESS;
}

static NTSTATUS ke_put_long_opt(u64 uptr, LONG val)
{
	if (uptr && copy_to_user((void __user *)(uintptr_t)uptr, &val, sizeof(val)))
		return STATUS_ACCESS_VIOLATION;
	return STATUS_SUCCESS;
}

static NTSTATUS ke_put_bool_opt(u64 uptr, bool val)
{
	u8 b = val ? 1 : 0;

	if (uptr && copy_to_user((void __user *)(uintptr_t)uptr, &b, sizeof(b)))
		return STATUS_ACCESS_VIOLATION;
	return STATUS_SUCCESS;
}

static NTSTATUS ke_put_query_out(u64 ubuf, u32 ulen, u64 uret, const void *kbuf, u32 klen)
{
	if (ulen != klen)
		return STATUS_INFO_LENGTH_MISMATCH;
	if (!ubuf || copy_to_user((void __user *)(uintptr_t)ubuf, kbuf, klen))
		return STATUS_ACCESS_VIOLATION;
	if (uret && copy_to_user((void __user *)(uintptr_t)uret, &klen, sizeof(klen)))
		return STATUS_ACCESS_VIOLATION;
	return STATUS_SUCCESS;
}

/* ---- Event system services ---- */

struct ke_event_init_ctx {
	u32  type;
	bool state;
};

static void ke_init_event_body(PVOID body, const void *ctx)
{
	const struct ke_event_init_ctx *c = ctx;

	gb_ke_initialize_event((PKEVENT)body, c->type, c->state);
}

static void ke_trace_named_event(const char *op, u64 handle_ptr, u32 type, bool init,
				 NTSTATUS st, bool require_name)
{
	HANDLE h = NULL;
	PVOID obj = NULL;
	WCHAR *wbuf;
	UNICODE_STRING u = { 0 };
	char abuf[128];
	size_t i, n = 0;

	if (!handle_ptr || !NT_SUCCESS(st))
		return;
	if (copy_from_user(&h, (const void __user *)(uintptr_t)handle_ptr, sizeof(h)))
		return;
	if (!NT_SUCCESS(gb_ob_reference_by_handle(h, gb_ke_event_type, &obj, NULL)))
		return;
	wbuf = kmalloc_array(128, sizeof(WCHAR), GFP_KERNEL);
	if (wbuf) {
		if (NT_SUCCESS(gb_ob_query_name(obj, &u, wbuf, 128))) {
			n = min_t(size_t, u.Length / sizeof(WCHAR), sizeof(abuf) - 1);
			for (i = 0; i < n; i++)
				abuf[i] = wbuf[i] < 0x80 ? (char)wbuf[i] : '?';
		}
		abuf[n] = '\0';
		if (!require_name || n > 0) {
			if (require_name)
				pr_info_ratelimited("glassbone[session]: %s(pid=%d h=0x%llx type=%u init=%u st=0x%08x name='%s')\n",
						    op, task_tgid_vnr(current), (u64)(uintptr_t)h,
						    type, init ? 1U : 0U, (u32)st, abuf);
			else
				pr_info_ratelimited("glassbone[session]: %s(pid=%d h=0x%llx name='%s')\n",
						    op, task_tgid_vnr(current), (u64)(uintptr_t)h,
						    abuf);
		}
		kfree(wbuf);
	}
	gb_ob_dereference(obj);
}

/* NtCreateEvent(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, EVENT_TYPE, BOOLEAN) */
NTSTATUS gb_svc_NtCreateEvent(const u64 *a)
{
	struct ke_event_init_ctx ctx;
	u32 type = (u32)a[3];
	NTSTATUS st;

	if (type != NotificationEvent && type != SynchronizationEvent)
		return STATUS_INVALID_PARAMETER;
	ctx.type = type;
	ctx.state = ((u8)a[4]) != 0;
	st = gb_ob_svc_create(a[0], (ACCESS_MASK)a[1], a[2], gb_ke_event_type,
			      sizeof(KEVENT), ke_init_event_body, &ctx);
	if (unlikely(gb_trace_session))
		ke_trace_named_event("NtCreateEvent", a[0], type, ctx.state, st, true);
	return st;
}

/* NtOpenEvent(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES) */
NTSTATUS gb_svc_NtOpenEvent(const u64 *a)
{
	NTSTATUS st = gb_ob_svc_open(a[0], (ACCESS_MASK)a[1], a[2], gb_ke_event_type, 0);

	if (unlikely(gb_trace_session))
		ke_trace_named_event("NtOpenEvent", a[0], 0, false, st, false);
	return st;
}

/* NtSetEvent(HANDLE, PLONG PreviousState) */
NTSTATUS gb_svc_NtSetEvent(const u64 *a)
{
	PVOID obj;
	LONG prev;
	NTSTATUS st;

	st = ke_ref_typed(a[0], gb_ke_event_type, GB_EVENT_MODIFY_STATE, &obj);
	if (st)
		return st;
	prev = gb_ke_set_event((PKEVENT)obj);
	gb_ob_dereference(obj);
	return ke_put_long_opt(a[1], prev);
}

/* NtResetEvent(HANDLE, PLONG PreviousState) */
NTSTATUS gb_svc_NtResetEvent(const u64 *a)
{
	PVOID obj;
	LONG prev;
	NTSTATUS st;

	st = ke_ref_typed(a[0], gb_ke_event_type, GB_EVENT_MODIFY_STATE, &obj);
	if (st)
		return st;
	prev = gb_ke_reset_event((PKEVENT)obj);
	gb_ob_dereference(obj);
	return ke_put_long_opt(a[1], prev);
}

/* NtClearEvent(HANDLE) */
NTSTATUS gb_svc_NtClearEvent(const u64 *a)
{
	PVOID obj;
	NTSTATUS st;

	st = ke_ref_typed(a[0], gb_ke_event_type, GB_EVENT_MODIFY_STATE, &obj);
	if (st)
		return st;
	(void)gb_ke_reset_event((PKEVENT)obj);
	gb_ob_dereference(obj);
	return STATUS_SUCCESS;
}

/* NtPulseEvent(HANDLE, PLONG PreviousState) */
NTSTATUS gb_svc_NtPulseEvent(const u64 *a)
{
	PVOID obj;
	LONG prev;
	NTSTATUS st;

	st = ke_ref_typed(a[0], gb_ke_event_type, GB_EVENT_MODIFY_STATE, &obj);
	if (st)
		return st;
	prev = gb_ke_pulse_event((PKEVENT)obj);
	gb_ob_dereference(obj);
	return ke_put_long_opt(a[1], prev);
}

/* NtQueryEvent(HANDLE, EVENT_INFORMATION_CLASS, PVOID, ULONG, PULONG) */
NTSTATUS gb_svc_NtQueryEvent(const u64 *a)
{
	struct gb_event_basic_info info;
	PKEVENT ev;
	PVOID obj;
	NTSTATUS st;

	if ((u32)a[1] != 0)
		return STATUS_INVALID_INFO_CLASS;
	st = ke_ref_typed(a[0], gb_ke_event_type, GB_EVENT_QUERY_STATE, &obj);
	if (st)
		return st;
	ev = obj;
	info.event_type = (ev->Header.Type == SynchronizationEvent) ?
		SynchronizationEvent : NotificationEvent;
	info.event_state = gb_ke_read_state(&ev->Header);
	gb_ob_dereference(obj);
	return ke_put_query_out(a[2], (u32)a[3], a[4], &info, sizeof(info));
}

/* ---- Mutant system services ---- */

static void ke_init_mutant_body(PVOID body, const void *ctx)
{
	bool owned = *(const bool *)ctx;

	gb_ke_initialize_mutant((PKMUTANT)body, owned);
}

/* NtCreateMutant(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, BOOLEAN InitialOwner) */
NTSTATUS gb_svc_NtCreateMutant(const u64 *a)
{
	bool owned = ((u8)a[3]) != 0;

	return gb_ob_svc_create(a[0], (ACCESS_MASK)a[1], a[2], gb_ke_mutant_type,
				sizeof(KMUTANT), ke_init_mutant_body, &owned);
}

/* NtOpenMutant(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES) */
NTSTATUS gb_svc_NtOpenMutant(const u64 *a)
{
	return gb_ob_svc_open(a[0], (ACCESS_MASK)a[1], a[2], gb_ke_mutant_type, 0);
}

/* NtReleaseMutant(HANDLE, PLONG PreviousCount) */
NTSTATUS gb_svc_NtReleaseMutant(const u64 *a)
{
	PVOID obj;
	LONG prev = 0;
	NTSTATUS st;

	/* In NT, NtReleaseMutant requires no access right; ownership is checked. */
	st = ke_ref_typed(a[0], gb_ke_mutant_type, 0, &obj);
	if (st)
		return st;
	st = gb_ke_release_mutant((PKMUTANT)obj, false, &prev);
	gb_ob_dereference(obj);
	if (st)
		return st;
	return ke_put_long_opt(a[1], prev);
}

/* NtQueryMutant(HANDLE, MUTANT_INFORMATION_CLASS, PVOID, ULONG, PULONG) */
NTSTATUS gb_svc_NtQueryMutant(const u64 *a)
{
	struct gb_mutant_basic_info info = { 0 };
	LONG count = 0;
	bool owned = false, abandoned = false;
	PVOID obj;
	NTSTATUS st;

	if ((u32)a[1] != 0)
		return STATUS_INVALID_INFO_CLASS;
	st = ke_ref_typed(a[0], gb_ke_mutant_type, GB_MUTANT_QUERY_STATE, &obj);
	if (st)
		return st;
	gb_ke_query_mutant((PKMUTANT)obj, &count, &owned, &abandoned);
	gb_ob_dereference(obj);
	info.current_count = count;
	info.owned_by_caller = owned ? 1 : 0;
	info.abandoned_state = abandoned ? 1 : 0;
	return ke_put_query_out(a[2], (u32)a[3], a[4], &info, sizeof(info));
}

/* ---- Semaphore system services ---- */

struct ke_sem_init_ctx {
	LONG count;
	LONG limit;
};

static void ke_init_sem_body(PVOID body, const void *ctx)
{
	const struct ke_sem_init_ctx *c = ctx;

	gb_ke_initialize_semaphore((PKSEMAPHORE)body, c->count, c->limit);
}

/* NtCreateSemaphore(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, LONG InitialCount, LONG MaxCount) */
NTSTATUS gb_svc_NtCreateSemaphore(const u64 *a)
{
	struct ke_sem_init_ctx ctx;

	ctx.count = (LONG)(u32)a[3];
	ctx.limit = (LONG)(u32)a[4];
	if (ctx.limit <= 0 || ctx.count < 0 || ctx.count > ctx.limit)
		return STATUS_INVALID_PARAMETER;
	return gb_ob_svc_create(a[0], (ACCESS_MASK)a[1], a[2], gb_ke_semaphore_type,
				sizeof(KSEMAPHORE), ke_init_sem_body, &ctx);
}

/* NtOpenSemaphore(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES) */
NTSTATUS gb_svc_NtOpenSemaphore(const u64 *a)
{
	return gb_ob_svc_open(a[0], (ACCESS_MASK)a[1], a[2], gb_ke_semaphore_type, 0);
}

/* NtReleaseSemaphore(HANDLE, LONG ReleaseCount, PLONG PreviousCount) */
NTSTATUS gb_svc_NtReleaseSemaphore(const u64 *a)
{
	LONG adj = (LONG)(u32)a[1];
	LONG prev = 0;
	PVOID obj;
	NTSTATUS st;

	if (adj <= 0)
		return STATUS_INVALID_PARAMETER;
	st = ke_ref_typed(a[0], gb_ke_semaphore_type, GB_SEMAPHORE_MODIFY_STATE, &obj);
	if (st)
		return st;
	st = gb_ke_release_semaphore((PKSEMAPHORE)obj, adj, &prev);
	gb_ob_dereference(obj);
	if (st)
		return st;
	return ke_put_long_opt(a[2], prev);
}

/* NtQuerySemaphore(HANDLE, SEMAPHORE_INFORMATION_CLASS, PVOID, ULONG, PULONG) */
NTSTATUS gb_svc_NtQuerySemaphore(const u64 *a)
{
	struct gb_semaphore_basic_info info;
	PKSEMAPHORE sem;
	PVOID obj;
	NTSTATUS st;

	if ((u32)a[1] != 0)
		return STATUS_INVALID_INFO_CLASS;
	st = ke_ref_typed(a[0], gb_ke_semaphore_type, GB_SEMAPHORE_QUERY_STATE, &obj);
	if (st)
		return st;
	sem = obj;
	info.current_count = gb_ke_read_state(&sem->Header);
	info.maximum_count = sem->Limit;
	gb_ob_dereference(obj);
	return ke_put_query_out(a[2], (u32)a[3], a[4], &info, sizeof(info));
}

/* ---- Timer system services ---- */

static void ke_init_timer_body(PVOID body, const void *ctx)
{
	struct gb_ke_timer_obj *t = body;
	u32 type = *(const u32 *)ctx;

	gb_ke_initialize_timer(&t->ktimer, type);
	gb_hrtimer_setup(&t->hrtimer, ke_timer_hr_cb, CLOCK_MONOTONIC, HRTIMER_MODE_ABS);
	mutex_init(&t->ctl_lock);
	spin_lock_init(&t->lock);
	t->due_mono = 0;
	t->period_ms = 0;
	t->active = false;
	t->apc_thread = NULL;
	memset(&t->apc, 0, sizeof(t->apc));
	INIT_LIST_HEAD(&t->apc.node);
}

/* NtCreateTimer(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, TIMER_TYPE) */
NTSTATUS gb_svc_NtCreateTimer(const u64 *a)
{
	u32 type = (u32)a[3];

	if (type != 0 && type != 1)
		return STATUS_INVALID_PARAMETER;
	return gb_ob_svc_create(a[0], (ACCESS_MASK)a[1], a[2], gb_ke_timer_type,
				sizeof(struct gb_ke_timer_obj), ke_init_timer_body, &type);
}

/* Unlike the legacy TIMER_TYPE enum, Timer2 defaults to a synchronization
 * timer. An IOCP waiter must consume the signal before it can re-associate.
 * Notification timers intentionally stay signaled until set again.
 */
#define GB_TIMER2_PROVIDER       0x00000002U
#define GB_TIMER2_NOTIFICATION   0x80000000U

/*
 * Authorize IR timer provider creation (ExpCheckIRTimerAccess).
 * Windows maps provider indices 1..19 to system/service providers (e.g.
 * BrokerInfrastructure, TimeBrokerSvc, AudioSrv) and permits callers holding
 * SeTcbPrivilege or executing under a built-in NT service account
 * (LocalSystem S-1-5-18, LocalService S-1-5-19, NetworkService S-1-5-20)
 * while denying anonymous/identification impersonation and unprivileged users.
 */
static bool ke_check_ir_timer_access(u32 id)
{
	struct gb_se_subject_context subj = { 0 };
	PVOID eff_tok;
	u8 sid[68];
	size_t sid_len = 0;
	u32 rid = 0;
	bool allowed = false;

	if (gb_se_single_privilege_check(7, gb_caller_mode())) /* SeTcbPrivilege */
		return true;

	gb_se_capture_subject_context(&subj);
	if (subj.client_token) {
		if (subj.impersonation_level < GB_SEC_IMPERSONATION)
			goto out;
		eff_tok = subj.client_token;
	} else {
		eff_tok = subj.primary_token;
	}
	if (eff_tok) {
		sid_len = gb_se_copy_token_user_sid(eff_tok, sid, sizeof(sid));
		if (sid_len == 12U && sid[0] == 1U && sid[1] == 1U &&
		    sid[2] == 0U && sid[3] == 0U && sid[4] == 0U &&
		    sid[5] == 0U && sid[6] == 0U && sid[7] == 5U) {
			rid = (u32)sid[8] | ((u32)sid[9] << 8) |
			      ((u32)sid[10] << 16) | ((u32)sid[11] << 24);
			if (rid == 18U || rid == 19U || rid == 20U)
				allowed = true;
		}
	}
out:
	gb_se_release_subject_context(&subj);
	if (unlikely(gb_trace_session)) {
		static atomic_t ir_logs = ATOMIC_INIT(0);

		if (!allowed || atomic_inc_return(&ir_logs) <= 20)
			pr_info("glassbone[ke]: NtCreateIRTimer pid=%d id=0x%x sid_len=%zu rid=%u -> %s\n",
				task_tgid_vnr(current), id, sid_len, rid,
				allowed ? "allow" : "DENY");
	}
	return allowed;
}

NTSTATUS gb_svc_NtCreateTimer2(const u64 *a)
{
	u32 attrs = (u32)a[3], id;
	u32 type = (attrs & GB_TIMER2_NOTIFICATION) ? 0U : 1U;

	if (a[2])
		return STATUS_INVALID_PARAMETER_3;
	switch (attrs & ~GB_TIMER2_NOTIFICATION) {
	case 0:
	case 4:
	case 8:
	case 12:
		if (a[1])
			return STATUS_INVALID_PARAMETER_2;
		break;
	case GB_TIMER2_PROVIDER:
	case GB_TIMER2_PROVIDER | 4:
		if (!a[1])
			return STATUS_INVALID_PARAMETER;
		if (get_user(id, (const u32 __user *)(uintptr_t)a[1]))
			return STATUS_ACCESS_VIOLATION;
		if (!(u16)id || (u16)id > 19)
			return STATUS_INVALID_PARAMETER;
		if (!ke_check_ir_timer_access(id))
			return STATUS_ACCESS_DENIED;
		break;
	default:
		return STATUS_INVALID_PARAMETER_4;
	}
	return gb_ob_svc_create(a[0], (ACCESS_MASK)a[4], 0, gb_ke_timer_type,
				sizeof(struct gb_ke_timer_obj), ke_init_timer_body, &type);
}

NTSTATUS gb_svc_NtCreateIRTimer(const u64 *a)
{
	u64 create[] = { a[0], a[1], 0, GB_TIMER2_PROVIDER, a[2] };

	return gb_svc_NtCreateTimer2(create);
}

/* NtOpenTimer(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES) */
NTSTATUS gb_svc_NtOpenTimer(const u64 *a)
{
	return gb_ob_svc_open(a[0], (ACCESS_MASK)a[1], a[2], gb_ke_timer_type, 0);
}

/* `apc_routine`: 0, or the routine the calling thread runs with `apc_context` on expiry. */
static bool ke_arm_timer(struct gb_ke_timer_obj *t, s64 due_nt, u32 period_ms, u64 apc_routine,
			 u64 apc_context)
{
	PETHREAD self = apc_routine ? gb_ps_current_thread() : NULL;
	ktime_t deadline = 0;
	unsigned long flags;
	bool prev_state, future;

	mutex_lock(&t->ctl_lock);
	/* Disarm any prior hrtimer before re-configuring */
	spin_lock_irqsave(&t->lock, flags);
	t->active = false;
	spin_unlock_irqrestore(&t->lock, flags);
	hrtimer_cancel(&t->hrtimer);
	ke_timer_drop_apc(t);
	if (self && gb_ps_reference(self)) {
		t->apc.routine = apc_routine;
		t->apc.context = apc_context;
		t->apc_thread = self;
	}

	future = gb_ke_compute_deadline(due_nt, &deadline);

	spin_lock_irqsave(&t->lock, flags);
	prev_state = gb_ke_read_state(&t->ktimer.Header) != 0;
	gb_ke_unsignal_object(&t->ktimer.Header);
	t->ktimer.Period = (ULONG)period_ms;
	t->period_ms = (u32)period_ms;

	if (!future) {
		/* Already due: signal immediately and arm periodic tick if requested */
		gb_ke_signal_object(&t->ktimer.Header);
		ke_timer_queue_apc(t);
		if (period_ms > 0) {
			ktime_t next = ktime_add_ms(ktime_get(), (u32)period_ms);

			t->due_mono = next;
			t->active = true;
			hrtimer_start(&t->hrtimer, next, HRTIMER_MODE_ABS);
		} else {
			t->due_mono = 0;
			t->active = false;
		}
	} else {
		t->due_mono = deadline;
		t->active = true;
		hrtimer_start(&t->hrtimer, deadline, HRTIMER_MODE_ABS);
	}
	spin_unlock_irqrestore(&t->lock, flags);
	mutex_unlock(&t->ctl_lock);

	return prev_state;
}

static NTSTATUS ke_timer_set_impl(u64 handle_val, s64 due_nt, LONG period_ms, u64 apc_routine,
				  u64 apc_context, bool *out_prev)
{
	PVOID obj;
	NTSTATUS st;
	bool prev_state;

	if (period_ms < 0)
		return STATUS_INVALID_PARAMETER;
	st = ke_ref_typed(handle_val, gb_ke_timer_type, GB_TIMER_MODIFY_STATE, &obj);
	if (st)
		return st;
	prev_state = ke_arm_timer(obj, due_nt, period_ms, apc_routine, apc_context);
	gb_ob_dereference(obj);
	if (out_prev)
		*out_prev = prev_state;
	return STATUS_SUCCESS;
}

/*
 * NtSetTimer(HANDLE TimerHandle, PLARGE_INTEGER DueTime, PTIMER_APC_ROUTINE TimerApcRoutine,
 *            PVOID TimerContext, BOOLEAN ResumeTimer, LONG Period, PBOOLEAN PreviousState)
 */
NTSTATUS gb_svc_NtSetTimer(const u64 *a)
{
	s64 due_nt = 0;
	LONG period = (LONG)(u32)a[5];
	bool prev_state = false;
	NTSTATUS st;

	if (!a[1] || copy_from_user(&due_nt, (const void __user *)(uintptr_t)a[1], sizeof(due_nt)))
		return STATUS_ACCESS_VIOLATION;
	st = ke_timer_set_impl(a[0], due_nt, period, a[2], a[3], &prev_state);
	if (st)
		return st;
	return ke_put_bool_opt(a[6], prev_state);
}

/* NtSetTimerEx(HANDLE, TIMER_SET_INFORMATION_CLASS, PVOID, ULONG): a timer that may come a little late */
NTSTATUS gb_svc_NtSetTimerEx(const u64 *a)
{
	struct {
		s64 due;
		u64 routine, context, wake_context;
		u32 period, tolerable_delay;
		u64 previous; /* PBOOLEAN */
	} info;
	bool was_signaled = false;
	NTSTATUS st;

	if ((u32)a[1]) /* TimerSetCoalescableTimer */
		return STATUS_INVALID_INFO_CLASS;
	if ((u32)a[3] != sizeof(info))
		return STATUS_INFO_LENGTH_MISMATCH;
	if (copy_from_user(&info, u64_to_user_ptr(a[2]), sizeof(info)))
		return STATUS_ACCESS_VIOLATION;
	st = ke_timer_set_impl(a[0], info.due, (LONG)info.period, info.routine, info.context, &was_signaled);
	return st ? st : ke_put_bool_opt(info.previous, was_signaled);
}

/*
 * Timer2 / IRTimer positive DueTime is absolute InterruptTime (100ns since boot,
 * matching KUSER_SHARED_DATA.InterruptTime) unless it is a 1601 FILETIME.
 */
static s64 ke_timer2_normalize_due(s64 due_nt)
{
	if (due_nt > 0 && (u64)due_nt < 116444736000000000ULL) {
		u64 now_intr = div_u64(ktime_get_boottime_ns(), 100ULL);
		u64 delta;

		if ((u64)due_nt <= now_intr)
			return 0;
		delta = (u64)due_nt - now_intr;
		return (delta > (u64)S64_MAX) ? S64_MIN : -(s64)delta;
	}
	return due_nt;
}

/*
 * NtSetTimer2(HANDLE TimerHandle, PLARGE_INTEGER DueTime, PLARGE_INTEGER Period,
 *             PT2_SET_PARAMETERS Parameters)
 * DueTime and Period are in 100ns NT ticks (negative DueTime = relative).
 */
NTSTATUS gb_svc_NtSetTimer2(const u64 *a)
{
	s64 due_nt = 0;
	s64 period_100ns = 0;
	LONG period_ms = 0;
	struct {
		u32 version, reserved;
		s64 no_wake_tolerance;
	} params;

	if (!a[1])
		return STATUS_INVALID_PARAMETER_2;
	if (copy_from_user(&due_nt, (const void __user *)(uintptr_t)a[1], sizeof(due_nt)))
		return STATUS_ACCESS_VIOLATION;
	if (a[2]) {
		u64 ticks;

		if (copy_from_user(&period_100ns, (const void __user *)(uintptr_t)a[2],
				   sizeof(period_100ns)))
			return STATUS_ACCESS_VIOLATION;
		/* Both signs specify an interval. Unsigned negation handles
		 * the most negative LARGE_INTEGER without signed overflow. */
		ticks = period_100ns < 0 ? 0ULL - (u64)period_100ns : (u64)period_100ns;
		period_ms = min_t(u64, div_u64(ticks + 9999ULL, 10000ULL), S32_MAX);
	}
	if (a[3]) {
		if (copy_from_user(&params, (const void __user *)(uintptr_t)a[3], sizeof(params)))
			return STATUS_ACCESS_VIOLATION;
		if (params.version || params.no_wake_tolerance < -1)
			return STATUS_INVALID_PARAMETER_3;
	}
	return ke_timer_set_impl(a[0], ke_timer2_normalize_due(due_nt), period_ms, 0, 0, NULL);
}

/* NtCancelTimer(HANDLE TimerHandle, PBOOLEAN CurrentState) */
NTSTATUS gb_svc_NtCancelTimer(const u64 *a)
{
	struct gb_ke_timer_obj *t;
	unsigned long flags;
	bool cur_state;
	PVOID obj;
	NTSTATUS st;

	st = ke_ref_typed(a[0], gb_ke_timer_type, GB_TIMER_MODIFY_STATE, &obj);
	if (st)
		return st;
	t = obj;

	mutex_lock(&t->ctl_lock);
	spin_lock_irqsave(&t->lock, flags);
	t->active = false;
	t->due_mono = 0;
	spin_unlock_irqrestore(&t->lock, flags);
	hrtimer_cancel(&t->hrtimer);
	ke_timer_drop_apc(t);
	cur_state = gb_ke_read_state(&t->ktimer.Header) != 0;
	mutex_unlock(&t->ctl_lock);

	gb_ob_dereference(obj);
	return ke_put_bool_opt(a[1], cur_state);
}

/* NtCancelTimer2(HANDLE TimerHandle, PT2_CANCEL_PARAMETERS Parameters) */
NTSTATUS gb_svc_NtCancelTimer2(const u64 *a)
{
	u64 cancel_args[2] = { a[0], 0 };

	return gb_svc_NtCancelTimer(cancel_args);
}

/* NtSetIRTimer(HANDLE TimerHandle, PLARGE_INTEGER DueTime) */
NTSTATUS gb_svc_NtSetIRTimer(const u64 *a)
{
	s64 due_nt = 0;

	if (!a[1]) {
		u64 cancel_args[2] = { a[0], 0 };

		return gb_svc_NtCancelTimer(cancel_args);
	}
	if (copy_from_user(&due_nt, (const void __user *)(uintptr_t)a[1], sizeof(due_nt)))
		return STATUS_ACCESS_VIOLATION;
	return ke_timer_set_impl(a[0], ke_timer2_normalize_due(due_nt), 0, 0, 0, NULL);
}

NTSTATUS gb_ke_timer_create_kernel(PHANDLE out_handle, ACCESS_MASK access,
				   POBJECT_ATTRIBUTES oa, ULONG timer_type)
{
	const UNICODE_STRING *name = (oa && oa->ObjectName && oa->ObjectName->Length > 0) ?
				     oa->ObjectName : NULL;
	ULONG attrs = oa ? oa->Attributes : 0;
	HANDLE root = oa ? oa->RootDirectory : NULL;
	u32 ttype = timer_type;
	PVOID obj = NULL;
	NTSTATUS st;

	if (!out_handle || (timer_type != 0 && timer_type != 1))
		return STATUS_INVALID_PARAMETER;
	*out_handle = NULL;
	if (!gb_ke_timer_type)
		return STATUS_INSUFFICIENT_RESOURCES;
	st = gb_ob_create_object(gb_ke_timer_type, name, attrs, root,
				 sizeof(struct gb_ke_timer_obj), &obj);
	if (!NT_SUCCESS(st))
		return st;
	ke_init_timer_body(obj, &ttype);
	return gb_ob_insert(obj, access ? access : GB_TIMER_ALL_ACCESS, 0, NULL, out_handle);
}

NTSTATUS gb_ke_timer_open_kernel(PHANDLE out_handle, ACCESS_MASK access,
				 POBJECT_ATTRIBUTES oa)
{
	PVOID obj = NULL;
	NTSTATUS st;

	if (!out_handle || !oa || !oa->ObjectName || oa->ObjectName->Length == 0)
		return STATUS_INVALID_PARAMETER;
	*out_handle = NULL;
	st = gb_ob_reference_by_name(oa->ObjectName, oa->Attributes | GB_OBJ_CASE_INSENSITIVE,
				     gb_ke_timer_type, &obj);
	if (!NT_SUCCESS(st))
		return st;
	st = gb_ob_create_handle(obj, access ? access : GB_TIMER_ALL_ACCESS,
				 oa->Attributes & (GB_OBJ_INHERIT | GB_OBJ_KERNEL_HANDLE),
				 out_handle);
	gb_ob_dereference(obj);
	return st;
}

NTSTATUS gb_ke_timer_set_kernel(HANDLE handle, s64 due_nt, LONG period_ms,
				BOOLEAN *prev_state)
{
	bool was_signaled;
	PVOID obj = NULL;
	NTSTATUS st;

	if (period_ms < 0)
		return STATUS_INVALID_PARAMETER;
	st = gb_ob_reference_by_handle(handle, gb_ke_timer_type, &obj, NULL);
	if (!NT_SUCCESS(st))
		return st;
	was_signaled = ke_arm_timer(obj, due_nt, period_ms, 0, 0);
	gb_ob_dereference(obj);
	if (prev_state)
		*prev_state = was_signaled ? 1 : 0;
	return STATUS_SUCCESS;
}

NTSTATUS gb_ke_timer_cancel_kernel(HANDLE handle, BOOLEAN *cur_state)
{
	struct gb_ke_timer_obj *t;
	unsigned long flags;
	bool was_signaled;
	PVOID obj = NULL;
	NTSTATUS st;

	st = gb_ob_reference_by_handle(handle, gb_ke_timer_type, &obj, NULL);
	if (!NT_SUCCESS(st))
		return st;
	t = obj;

	mutex_lock(&t->ctl_lock);
	spin_lock_irqsave(&t->lock, flags);
	t->active = false;
	t->due_mono = 0;
	spin_unlock_irqrestore(&t->lock, flags);
	hrtimer_cancel(&t->hrtimer);
	ke_timer_drop_apc(t);
	was_signaled = gb_ke_read_state(&t->ktimer.Header) != 0;
	mutex_unlock(&t->ctl_lock);

	gb_ob_dereference(obj);
	if (cur_state)
		*cur_state = was_signaled ? 1 : 0;
	return STATUS_SUCCESS;
}

/* NtQueryTimer(HANDLE, TIMER_INFORMATION_CLASS, PVOID, ULONG, PULONG) */
NTSTATUS gb_svc_NtQueryTimer(const u64 *a)
{
	struct gb_timer_basic_info info = { 0 };
	struct gb_ke_timer_obj *t;
	unsigned long flags;
	PVOID obj;
	NTSTATUS st;

	if ((u32)a[1] != 0)
		return STATUS_INVALID_INFO_CLASS;
	st = ke_ref_typed(a[0], gb_ke_timer_type, GB_TIMER_QUERY_STATE, &obj);
	if (st)
		return st;
	t = obj;

	spin_lock_irqsave(&t->lock, flags);
	info.timer_state = gb_ke_read_state(&t->ktimer.Header) ? 1 : 0;
	if (t->active) {
		ktime_t now = ktime_get();

		if (ktime_compare(t->due_mono, now) > 0)
			info.remaining_time = ktime_to_ns(ktime_sub(t->due_mono, now)) /
					      GB_NS_PER_100NS;
	}
	spin_unlock_irqrestore(&t->lock, flags);

	gb_ob_dereference(obj);
	return ke_put_query_out(a[2], (u32)a[3], a[4], &info, sizeof(info));
}

/* ---- Wait and Delay system services ---- */

static NTSTATUS ke_ref_waitable(u64 handle_val, PVOID *out)
{
	ACCESS_MASK granted = 0;
	PVOID obj;
	NTSTATUS st;

	st = gb_ob_reference_by_handle((HANDLE)(uintptr_t)handle_val, NULL, &obj, &granted);
	if (st)
		return st;
	if (!(granted & GB_SYNCHRONIZE) || !ke_obj_is_waitable(obj)) {
		gb_ob_dereference(obj);
		return granted & GB_SYNCHRONIZE ? STATUS_INVALID_HANDLE : STATUS_ACCESS_DENIED;
	}
	if (gb_ps_is_process(obj) || gb_ps_is_thread(obj))
		(void)gb_ps_has_ended(obj);
	*out = obj;
	return STATUS_SUCCESS;
}

/* NtWaitForSingleObject(HANDLE Handle, BOOLEAN Alertable, PLARGE_INTEGER Timeout) */
NTSTATUS gb_svc_NtWaitForSingleObject(const u64 *a)
{
	bool alertable = ((u8)a[1]) != 0;
	s64 timeout_val = 0;
	const s64 *timeout = NULL;
	PVOID obj, signal;
	NTSTATUS st;

	if (a[2]) {
		if (copy_from_user(&timeout_val, (const void __user *)(uintptr_t)a[2],
				   sizeof(timeout_val)))
			return STATUS_ACCESS_VIOLATION;
		gb_service_time_left(&timeout_val);
		timeout = &timeout_val;
	}
	st = ke_ref_waitable(a[0], &obj);
	if (st)
		return st;
	if (gb_call_must_end()) {
		gb_ob_dereference(obj);
		return STATUS_ALERTED;
	}
	signal = ke_signal_of(obj);
	st = gb_ke_wait(1, &signal, WaitAny, UserMode, alertable, timeout);
	gb_ob_dereference(obj);
	return st;
}

/*
 * NtWaitForMultipleObjects(ULONG Count, PHANDLE Handles, WAIT_TYPE WaitType,
 *                          BOOLEAN Alertable, PLARGE_INTEGER Timeout)
 * @narrow: the handles are ULONGs
 */
static NTSTATUS ke_wait_for_multiple(const u64 *a, bool narrow)
{
	u32 count = (u32)a[0];
	u32 wait_type = (u32)a[2];
	bool alertable = ((u8)a[3]) != 0;
	s64 timeout_val = 0;
	const s64 *timeout = NULL;
	u64 handles[GB_KE_MAXIMUM_WAIT_OBJECTS];
	PVOID objects[GB_KE_MAXIMUM_WAIT_OBJECTS], signals[GB_KE_MAXIMUM_WAIT_OBJECTS];
	u32 i, j, refd = 0;
	NTSTATUS st;

	if (count == 0 || count > GB_KE_MAXIMUM_WAIT_OBJECTS)
		return STATUS_INVALID_PARAMETER_1;
	if (wait_type != WaitAll && wait_type != WaitAny)
		return STATUS_INVALID_PARAMETER_3;
	for (i = 0; i < count; i++)
		if (narrow ? get_user(handles[i], (u32 __user *)a[1] + i) : get_user(handles[i], (u64 __user *)a[1] + i))
			return STATUS_ACCESS_VIOLATION;
	if (a[4]) {
		if (copy_from_user(&timeout_val, (const void __user *)(uintptr_t)a[4],
				   sizeof(timeout_val)))
			return STATUS_ACCESS_VIOLATION;
		gb_service_time_left(&timeout_val);
		timeout = &timeout_val;
	}

	for (i = 0; i < count; i++) {
		st = ke_ref_waitable(handles[i], &objects[i]);
		if (st)
			goto out_deref;
		signals[i] = ke_signal_of(objects[i]);
		refd++;
		for (j = 0; wait_type == WaitAll && j < i; j++) {
			if (objects[i] == objects[j]) {
				st = STATUS_INVALID_PARAMETER_MIX;
				goto out_deref;
			}
		}
	}

	if (gb_call_must_end()) {
		st = STATUS_ALERTED;
		goto out_deref;
	}
	st = gb_ke_wait(count, signals, wait_type, UserMode, alertable, timeout);

out_deref:
	for (i = 0; i < refd; i++)
		gb_ob_dereference(objects[i]);
	return st;
}

NTSTATUS gb_svc_NtWaitForMultipleObjects(const u64 *a)
{
	return ke_wait_for_multiple(a, false);
}

NTSTATUS gb_svc_NtWaitForMultipleObjects32(const u64 *a)
{
	return ke_wait_for_multiple(a, true);
}

/*
 * NtSignalAndWaitForSingleObject(HANDLE SignalHandle, HANDLE WaitHandle,
 *                                BOOLEAN Alertable, PLARGE_INTEGER Timeout)
 */
NTSTATUS gb_svc_NtSignalAndWaitForSingleObject(const u64 *a)
{
	bool alertable = ((u8)a[2]) != 0;
	s64 timeout_val = 0;
	const s64 *timeout = NULL;
	ACCESS_MASK sig_granted = 0;
	PVOID sig_obj = NULL, wait_obj = NULL, signal;
	POBJECT_TYPE sig_type;
	NTSTATUS st;

	if (a[3]) {
		if (copy_from_user(&timeout_val, (const void __user *)(uintptr_t)a[3],
				   sizeof(timeout_val)))
			return STATUS_ACCESS_VIOLATION;
		gb_service_time_left(&timeout_val);
		timeout = &timeout_val;
	}

	st = gb_ob_reference_by_handle((HANDLE)(uintptr_t)a[0], NULL, &sig_obj, &sig_granted);
	if (st)
		return st;

	sig_type = gb_ob_type_of(sig_obj);
	if (sig_type == gb_ke_event_type) {
		if (!(sig_granted & GB_EVENT_MODIFY_STATE)) {
			st = STATUS_ACCESS_DENIED;
			goto out_sig;
		}
	} else if (sig_type == gb_ke_semaphore_type) {
		if (!(sig_granted & GB_SEMAPHORE_MODIFY_STATE)) {
			st = STATUS_ACCESS_DENIED;
			goto out_sig;
		}
	} else if (sig_type != gb_ke_mutant_type) {
		st = STATUS_OBJECT_TYPE_MISMATCH;
		goto out_sig;
	}

	/* Validate WaitHandle before mutating SignalHandle */
	st = ke_ref_waitable(a[1], &wait_obj);
	if (st)
		goto out_sig;
	signal = ke_signal_of(wait_obj);

	if (gb_service_step_is_over())
		st = STATUS_SUCCESS;
	else if (sig_type == gb_ke_event_type)
		(void)gb_ke_set_event((PKEVENT)sig_obj);
	else if (sig_type == gb_ke_semaphore_type)
		st = gb_ke_release_semaphore((PKSEMAPHORE)sig_obj, 1, NULL);
	else
		st = gb_ke_release_mutant((PKMUTANT)sig_obj, false, NULL);
	gb_service_step_over();

	if (!st)
		st = gb_call_must_end() ? STATUS_ALERTED :
		     gb_ke_wait(1, &signal, WaitAny, UserMode, alertable, timeout);

	gb_ob_dereference(wait_obj);
out_sig:
	gb_ob_dereference(sig_obj);
	return st;
}

/* NtWaitForAlertByThreadId(PVOID Address, PLARGE_INTEGER Timeout); the address only names the lock */
NTSTATUS gb_svc_NtWaitForAlertByThreadId(const u64 *a)
{
	s64 timeout;

	if (a[1] && copy_from_user(&timeout, (const void __user *)(uintptr_t)a[1], sizeof(timeout)))
		return STATUS_ACCESS_VIOLATION;
	if (a[1])
		gb_service_time_left(&timeout);
	return gb_ke_wait_alert_by_id(a[1] ? &timeout : NULL);
}

/* A thread of the calling process by its id, referenced */
static NTSTATUS ke_own_thread(u64 id, PETHREAD *out)
{
	PETHREAD thread = gb_ps_lookup_thread((HANDLE)(uintptr_t)id);

	if (!thread)
		return STATUS_INVALID_CID;
	if (gb_ps_thread_process(thread) != gb_ps_thread_process(gb_ps_current_thread())) {
		gb_ps_dereference(thread);
		return STATUS_ACCESS_DENIED;
	}
	*out = thread;
	return STATUS_SUCCESS;
}

/* NtAlertThreadByThreadId(HANDLE ThreadId), and ...Ex(HANDLE ThreadId, PVOID Lock) */
NTSTATUS gb_svc_NtAlertThreadByThreadId(const u64 *a)
{
	PETHREAD thread;
	NTSTATUS st = ke_own_thread(a[0], &thread);

	if (st)
		return st;
	gb_ke_alert_by_id(thread);
	gb_ps_dereference(thread);
	return STATUS_SUCCESS;
}

/*
 * NtAlertMultipleThreadByThreadId(PHANDLE ThreadIds, ULONG Count, PVOID Parameters, ULONG ParameterCount):
 * all of them or, with one wrong id, none.
 */
NTSTATUS gb_svc_NtAlertMultipleThreadByThreadId(const u64 *a)
{
	const u64 __user *ids = (const u64 __user *)(uintptr_t)a[0];
	u32 count = (u32)a[1], n, i;
	NTSTATUS st = STATUS_SUCCESS;
	PETHREAD *threads;

	/* The one parameter Windows knows names the lock. */
	for (i = 0; i < (u32)a[3]; i++) {
		u8 type;

		if (get_user(type, (const u8 __user *)(uintptr_t)a[2] + (size_t)i * GB_KE_ALERT_PARAMETER_BYTES))
			return STATUS_ACCESS_VIOLATION;
		if (type)
			return STATUS_INVALID_PARAMETER;
	}
	if (!count)
		return STATUS_SUCCESS;
	threads = kvcalloc(count, sizeof(*threads), GFP_KERNEL_ACCOUNT);
	if (!threads)
		return STATUS_NO_MEMORY;
	for (n = 0; n < count && !st; n++) {
		u64 id;

		st = get_user(id, ids + n) ? STATUS_ACCESS_VIOLATION : ke_own_thread(id, &threads[n]);
	}
	for (i = 0; i < n && threads[i]; i++) {
		if (!st)
			gb_ke_alert_by_id(threads[i]);
		gb_ps_dereference(threads[i]);
	}
	kvfree(threads);
	return st;
}

/* NtDelayExecution(BOOLEAN Alertable, PLARGE_INTEGER DelayInterval) */
NTSTATUS gb_svc_NtDelayExecution(const u64 *a)
{
	bool alertable = ((u8)a[0]) != 0;
	s64 interval = 0;

	if (!a[1] || copy_from_user(&interval, (const void __user *)(uintptr_t)a[1],
				    sizeof(interval)))
		return STATUS_ACCESS_VIOLATION;
	if (gb_call_must_end())
		return STATUS_ALERTED;
	gb_service_time_left(&interval);
	return gb_ke_delay(UserMode, alertable, interval);
}
