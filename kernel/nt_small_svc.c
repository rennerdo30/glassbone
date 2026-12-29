// SPDX-License-Identifier: GPL-2.0-only
/*
 * System services with little behind them: the resolution of timers, what keeps the computer awake, debug output, locked
 * memory, audits, and two small kinds of objects, keyed events and debug objects. The answers were measured on Windows 11
 * (build 26300), also those to wrong arguments. samples/small_services has them all.
 */
#include <linux/kernel.h>
#include <linux/ktime.h>
#include <linux/list.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/sched.h>
#include <linux/spinlock.h>
#include <linux/uaccess.h>

#include "nt_caller.h"
#include "nt_ke.h"
#include "nt_locale.h"
#include "nt_ob.h"
#include "nt_ps.h"
#include "nt_se.h"
#include "nt_services.h"
#include "nt_small_svc.h"

#define CURRENT_PROCESS            ((HANDLE)(uintptr_t)~0ULL)
#define STATUS_NO_YIELD            ((NTSTATUS)0x40000024L) /* STATUS_NO_YIELD_PERFORMED */
#define STATUS_WAS_LOCKED          ((NTSTATUS)0x40000019L)
#define STATUS_NOT_LOCKED          ((NTSTATUS)0xC000002AL)
#define STATUS_RESOLUTION_NOT_SET  ((NTSTATUS)0xC0000245L) /* STATUS_TIMER_RESOLUTION_NOT_SET */
#define STATUS_PORT_NOT_SET        ((NTSTATUS)0xC0000353L)
#define STATUS_MISALIGNED          ((NTSTATUS)0x80000002L) /* STATUS_DATATYPE_MISALIGNMENT */
#define STATUS_HOT_PATCH_NONE      STATUS_NOT_SUPPORTED
#define STATUS_WRONG_PARAMETER(n)  ((NTSTATUS)(0xC00000EEU + (n))) /* STATUS_INVALID_PARAMETER_1 and so on */

#define SE_LOCK_MEMORY 4U
#define SE_DEBUG       20U
#define SE_AUDIT       21U

static bool has_privilege(u32 privilege)
{
	return gb_se_single_privilege_check(privilege, gb_caller_mode());
}

static NTSTATUS check_process(HANDLE h)
{
	PVOID process;
	NTSTATUS st = gb_ob_is_out_of_reach(h) ? STATUS_INVALID_HANDLE : gb_ob_reference_by_handle(h, gb_ps_process_type, &process, NULL);

	if (!st)
		gb_ob_dereference(process);
	return st;
}

static bool may_write(u64 address, size_t size)
{
	return address && !clear_user(u64_to_user_ptr(address), size);
}

/* ---- Time ---- */

/* 100 ns. Timers of Linux are exact here, whatever a program asks for. The number is for programs that look at it. */
#define SLOWEST_TICK 156250U
#define FASTEST_TICK 5000U

u32 gb_timer_resolution(void)
{
	u32 fastest = SLOWEST_TICK;
	PEPROCESS p, next;

	for (p = gb_ps_next_process(NULL); p; p = next) {
		const u32 wanted = READ_ONCE(gb_ps_process_attrs(p)->timer_resolution);

		if (wanted)
			fastest = min(fastest, wanted);
		next = gb_ps_next_process(p);
		gb_ps_dereference(p);
	}
	return fastest;
}

/* NtQueryTimerResolution(PULONG Slowest, PULONG Fastest, PULONG Current) */
NTSTATUS gb_svc_NtQueryTimerResolution(const u64 *a)
{
	if (put_user(SLOWEST_TICK, (u32 __user *)a[0]) || put_user(FASTEST_TICK, (u32 __user *)a[1]) ||
	    put_user(gb_timer_resolution(), (u32 __user *)a[2]))
		return STATUS_ACCESS_VIOLATION;
	return STATUS_SUCCESS;
}

/* NtSetTimerResolution(ULONG Desired, BOOLEAN Set, PULONG Current): one wish of each program counts */
NTSTATUS gb_svc_NtSetTimerResolution(const u64 *a)
{
	struct gb_ps_proc_attrs *own = gb_ps_process_attrs(gb_ps_current_process());

	if (!own || !may_write(a[2], sizeof(u32)))
		return STATUS_ACCESS_VIOLATION;
	if ((u8)a[1])
		WRITE_ONCE(own->timer_resolution, clamp((u32)a[0], FASTEST_TICK, SLOWEST_TICK));
	else if (!xchg(&own->timer_resolution, 0))
		return STATUS_RESOLUTION_NOT_SET;
	return put_user(gb_timer_resolution(), (u32 __user *)a[2]) ? STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
}

/* NtQueryPerformanceCounter(PLARGE_INTEGER Counter, PLARGE_INTEGER Frequency) */
NTSTATUS gb_svc_NtQueryPerformanceCounter(const u64 *a)
{
	const s64 per_second = NSEC_PER_SEC / GB_NS_PER_100NS;

	if (put_user(ktime_get_ns() / GB_NS_PER_100NS, (s64 __user *)a[0]) || (a[1] && put_user(per_second, (s64 __user *)a[1])))
		return STATUS_ACCESS_VIOLATION;
	return STATUS_SUCCESS;
}

NTSTATUS gb_svc_NtYieldExecution(const u64 *a)
{
	const unsigned long switches = current->nvcsw + current->nivcsw;

	yield();
	return switches == current->nvcsw + current->nivcsw ? STATUS_NO_YIELD : STATUS_SUCCESS;
}

/*
 * NtSetThreadExecutionState(EXECUTION_STATE New, EXECUTION_STATE *Previous). The state is only kept: whether the computer
 * goes to sleep is for the Linux desktop to decide.
 */
#define ES_SYSTEM_REQUIRED   0x00000001U
#define ES_DISPLAY_REQUIRED  0x00000002U
#define ES_AWAYMODE_REQUIRED 0x00000040U
#define ES_CONTINUOUS        0x80000000U

NTSTATUS gb_svc_NtSetThreadExecutionState(const u64 *a)
{
	struct gb_ps_thread_attrs *own = gb_ps_thread_attrs(gb_ps_current_thread());
	const u32 state = (u32)a[0];

	if (!own || put_user(own->execution_state | ES_CONTINUOUS, (u32 __user *)a[1]))
		return STATUS_ACCESS_VIOLATION;
	if ((state & ~(ES_SYSTEM_REQUIRED | ES_DISPLAY_REQUIRED | ES_AWAYMODE_REQUIRED | ES_CONTINUOUS)) ||
	    (state & (ES_AWAYMODE_REQUIRED | ES_CONTINUOUS)) == ES_AWAYMODE_REQUIRED)
		return STATUS_INVALID_PARAMETER;
	if (state & ES_CONTINUOUS)
		own->execution_state = state;
	return STATUS_SUCCESS;
}

/* ---- Languages ---- */

/* The installation is over, so its language is settled. */
NTSTATUS gb_svc_NtIsUILanguageComitted(const u64 *a)
{
	return STATUS_SUCCESS;
}

/* NtFlushInstallUILanguage(LANGID Language, ULONG SetComittedFlag). Another language needs its files, not only this call. */
NTSTATUS gb_svc_NtFlushInstallUILanguage(const u64 *a)
{
	return (u16)a[0] == gb_locale_install_language() ? STATUS_SUCCESS : STATUS_NOT_SUPPORTED;
}

/*
 * NtGetMUIRegistryInfo(ULONG Flags, PULONG Size, PVOID Data): what the registry says about languages, in one piece that the
 * kernel makes once for all programs. It is not made here. ntdll.dll reads the registry itself then.
 */
NTSTATUS gb_svc_NtGetMUIRegistryInfo(const u64 *a)
{
	return (u32)a[0] || !a[1] ? STATUS_INVALID_PARAMETER : STATUS_OBJECT_NAME_NOT_FOUND;
}

/* ---- Debug output ---- */

#define COMPONENTS         0x9BU
#define DEFAULT_COMPONENT  0x65U
#define ERROR_LEVEL        0U
#define LEVELS             32U /* a larger number is a mask */

/* Only errors are shown until somebody wants more. */
static u32 debug_filter[COMPONENTS] = { [0 ... COMPONENTS - 1] = BIT(ERROR_LEVEL) };

static u32 mask_of(u32 level)
{
	return level < LEVELS ? BIT(level) : level;
}

/* NtQueryDebugFilterState(ULONG Component, ULONG Level): TRUE or FALSE */
NTSTATUS gb_svc_NtQueryDebugFilterState(const u64 *a)
{
	const u32 component = (u32)a[0];

	return component < COMPONENTS && (READ_ONCE(debug_filter[component]) & mask_of((u32)a[1])) ? 1 : 0;
}

/* NtSetDebugFilterState(ULONG Component, ULONG Level, BOOLEAN State) */
NTSTATUS gb_svc_NtSetDebugFilterState(const u64 *a)
{
	const u32 component = (u32)a[0], mask = mask_of((u32)a[1]);

	if (!has_privilege(SE_DEBUG))
		return STATUS_ACCESS_DENIED;
	if (component >= COMPONENTS)
		return STATUS_INVALID_PARAMETER;
	if ((u8)a[2])
		WRITE_ONCE(debug_filter[component], debug_filter[component] | mask);
	else
		WRITE_ONCE(debug_filter[component], debug_filter[component] & ~mask);
	return STATUS_SUCCESS;
}

/* ---- Memory ---- */

#define MAP_PROCESS   1U
#define MAP_SYSTEM    2U
#define MOST_ENTRIES  0x10000U

/*
 * NtLockVirtualMemory and NtUnlockVirtualMemory(HANDLE Process, PVOID *Base, PSIZE_T Size, ULONG MapType). This checks the
 * request; after a success the loader has Linux keep the pages in memory, which only the program itself can ask for.
 */
static NTSTATUS check_locked(const u64 *a, bool unlock)
{
	const u32 type = (u32)a[3];
	struct vm_area_struct *vma;
	bool all_locked = true;
	u64 base, size, end, at;

	if ((HANDLE)(uintptr_t)a[0] != CURRENT_PROCESS) {
		const NTSTATUS st = check_process((HANDLE)(uintptr_t)a[0]);

		return st ? st : STATUS_NOT_SUPPORTED;
	}
	if (!type || (type & ~(MAP_PROCESS | MAP_SYSTEM)))
		return STATUS_INVALID_PARAMETER;
	if ((type & MAP_SYSTEM) && !has_privilege(SE_LOCK_MEMORY))
		return STATUS_PRIVILEGE_NOT_HELD;
	if (get_user(base, (u64 __user *)a[1]) || get_user(size, (u64 __user *)a[2]))
		return STATUS_ACCESS_VIOLATION;
	if (!size || base >= TASK_SIZE_MAX || size > TASK_SIZE_MAX - base)
		return STATUS_INVALID_PARAMETER;
	end = PAGE_ALIGN(base + size);
	base = PAGE_ALIGN_DOWN(base);
	if (mmap_read_lock_killable(current->mm))
		return STATUS_THREAD_IS_TERMINATING;
	for (at = base; at < end; at = vma->vm_end) {
		vma = vma_lookup(current->mm, at);
		if (!vma || !(vma->vm_flags & (VM_READ | VM_WRITE | VM_EXEC)))
			break;
		all_locked = all_locked && (vma->vm_flags & VM_LOCKED);
	}
	mmap_read_unlock(current->mm);
	if (unlock && (at < end || !all_locked))
		return STATUS_NOT_LOCKED;
	if (at < end)
		return STATUS_ACCESS_VIOLATION;
	if (put_user(base, (u64 __user *)a[1]) || put_user(end - base, (u64 __user *)a[2]))
		return STATUS_ACCESS_VIOLATION;
	return !unlock && all_locked ? STATUS_WAS_LOCKED : STATUS_SUCCESS;
}

NTSTATUS gb_svc_NtLockVirtualMemory(const u64 *a)
{
	return check_locked(a, false);
}

NTSTATUS gb_svc_NtUnlockVirtualMemory(const u64 *a)
{
	return check_locked(a, true);
}

/* Processors of this kind see changed instructions by themselves. Windows does not even look at the arguments. */
NTSTATUS gb_svc_NtFlushInstructionCache(const u64 *a)
{
	return STATUS_SUCCESS;
}

/* The places in the code of a program that may be called through a pointer. Nobody checks such calls here. */
struct call_targets {
	u32 count, reserved;
	u64 processed; /* PULONG */
	u64 targets;   /* { ULONG_PTR Offset; ULONG_PTR Flags; } */
	u64 section, file_offset;
};
#define TARGET_PROCESSED 2ULL /* CFG_CALL_TARGET_PROCESSED */

static NTSTATUS accept_call_targets(u64 address, u32 size)
{
	struct call_targets list;
	u32 i;

	if (size != sizeof(list))
		return STATUS_WRONG_PARAMETER(6);
	if (copy_from_user(&list, u64_to_user_ptr(address), sizeof(list)))
		return STATUS_ACCESS_VIOLATION;
	if (!list.count || !list.targets || !list.processed)
		return STATUS_WRONG_PARAMETER(5);
	for (i = 0; i < list.count; i++) {
		u64 __user *flags = u64_to_user_ptr(list.targets + i * 2 * sizeof(u64) + sizeof(u64));
		u64 value;

		if (get_user(value, flags) || put_user(value | TARGET_PROCESSED, flags))
			return STATUS_ACCESS_VIOLATION;
	}
	return put_user(list.count, (u32 __user *)list.processed) ? STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
}

/*
 * NtSetInformationVirtualMemory(HANDLE Process, VIRTUAL_MEMORY_INFORMATION_CLASS Class, ULONG_PTR Count,
 *                               PMEMORY_RANGE_ENTRY Ranges, PVOID Information, ULONG Length)
 * Advice for the memory manager is checked and not followed: Linux reads ahead and frees pages by its own rules.
 */
NTSTATUS gb_svc_NtSetInformationVirtualMemory(const u64 *a)
{
	enum { PREFETCH, PAGE_PRIORITY, CALL_TARGETS, PAGE_DIRTY_STATE, IMAGE_HOT_PATCH, PHYSICAL_CONTIGUITY, HOST_PAGE_PRIORITY, REMOVE_FROM_WORKING_SET };
	const u32 highest_priority = 5;
	u64 range[2], count = a[2], i;
	u32 value;

	if ((u32)a[1] > REMOVE_FROM_WORKING_SET)
		return STATUS_WRONG_PARAMETER(2);
	if (!count || count > MOST_ENTRIES)
		return STATUS_WRONG_PARAMETER(3);
	for (i = 0; i < count; i++)
		if (copy_from_user(range, u64_to_user_ptr(a[3] + i * sizeof(range)), sizeof(range)))
			return STATUS_ACCESS_VIOLATION;
	switch ((u32)a[1]) {
	case PREFETCH:
	case REMOVE_FROM_WORKING_SET:
		return STATUS_SUCCESS;
	case PAGE_PRIORITY:
		if ((u32)a[5] != sizeof(value))
			return STATUS_WRONG_PARAMETER(6);
		if (get_user(value, (u32 __user *)a[4]))
			return STATUS_ACCESS_VIOLATION;
		return value > highest_priority ? STATUS_WRONG_PARAMETER(5) : STATUS_SUCCESS;
	case CALL_TARGETS:
		return accept_call_targets(a[4], (u32)a[5]);
	case HOST_PAGE_PRIORITY:
		return (NTSTATUS)0xC000009DL; /* STATUS_DEVICE_NOT_CONNECTED: not in a virtual machine of Hyper-V */
	default:
		return STATUS_NOT_SUPPORTED;
	}
}

/* ---- Policies, patches and audits ---- */

/* There are no rules of WDAC or AppLocker. */
NTSTATUS gb_svc_NtQuerySecurityPolicy(const u64 *a)
{
	u32 value;

	if (!a[0])
		return STATUS_INVALID_PARAMETER;
	if (!IS_ALIGNED(a[3], sizeof(u32)))
		return STATUS_MISALIGNED;
	return get_user(value, (u32 __user *)a[3]) || get_user(value, (u32 __user *)a[5]) ? STATUS_ACCESS_VIOLATION : STATUS_NOT_FOUND;
}

/* Nothing is patched while it runs, neither the system nor programs. */
NTSTATUS gb_svc_NtManageHotPatch(const u64 *a)
{
	return STATUS_HOT_PATCH_NONE;
}

static NTSTATUS audit(bool wanted)
{
	/* Nobody reads audits: only the right to write them is checked. */
	return wanted && !has_privilege(SE_AUDIT) ? STATUS_PRIVILEGE_NOT_HELD : STATUS_SUCCESS;
}

/* NtCloseObjectAuditAlarm(PUNICODE_STRING Subsystem, PVOID HandleId, BOOLEAN GenerateOnClose), and the one for deleting */
NTSTATUS gb_svc_NtCloseObjectAuditAlarm(const u64 *a)
{
	return audit((u8)a[2]);
}

/* NtOpenObjectAuditAlarm(..., PBOOLEAN GenerateOnClose): the 12th argument */
NTSTATUS gb_svc_NtOpenObjectAuditAlarm(const u64 *a)
{
	const NTSTATUS st = audit(true);

	if (st)
		return st;
	return put_user(0, (u8 __user *)a[11]) ? STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
}

/* ---- Keyed events ---- */

/*
 * Locks of older programs sleep on them. A thread that waits for a key and one that releases it meet: whoever comes first
 * waits for the other. Any number of keys goes with one object, so the object itself is empty.
 */
#define KEYED_WAIT     1U
#define KEYED_WAKE     2U
#define KEYED_ALL      0x000F0003U

struct keyed_thread {
	struct list_head node;
	PVOID object;
	PEPROCESS process;
	u64 key;
	bool releases, met;
	KEVENT signal;
};

static LIST_HEAD(keyed_threads);
static DEFINE_SPINLOCK(keyed_lock);
static POBJECT_TYPE keyed_event_type, debug_object_type;
static PVOID system_keyed_event; /* for a call without a handle */

/* NtCreateKeyedEvent(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, ULONG Flags) */
NTSTATUS gb_svc_NtCreateKeyedEvent(const u64 *a)
{
	if ((u32)a[3])
		return STATUS_WRONG_PARAMETER(4);
	return gb_ob_svc_create(a[0], (ACCESS_MASK)a[1], a[2], keyed_event_type, sizeof(u64), NULL, NULL);
}

NTSTATUS gb_svc_NtOpenKeyedEvent(const u64 *a)
{
	return gb_ob_svc_open(a[0], (ACCESS_MASK)a[1], a[2], keyed_event_type, 0);
}

static NTSTATUS meet(struct keyed_thread *me, bool alertable, const s64 *timeout)
{
	struct keyed_thread *other;
	PVOID signal = &me->signal;
	unsigned long flags;
	NTSTATUS st;

	gb_ke_initialize_event(&me->signal, NotificationEvent, false);
	spin_lock_irqsave(&keyed_lock, flags);
	list_for_each_entry(other, &keyed_threads, node) {
		if (other->object != me->object || other->process != me->process || other->key != me->key || other->releases == me->releases)
			continue;
		list_del_init(&other->node);
		other->met = true;
		gb_ke_set_event(&other->signal); /* under the lock: after it @other is gone */
		spin_unlock_irqrestore(&keyed_lock, flags);
		return STATUS_SUCCESS;
	}
	list_add_tail(&me->node, &keyed_threads);
	spin_unlock_irqrestore(&keyed_lock, flags);

	st = gb_ke_wait(1, &signal, WaitAny, UserMode, alertable, timeout);
	spin_lock_irqsave(&keyed_lock, flags);
	if (me->met)
		st = STATUS_SUCCESS;
	else
		list_del(&me->node);
	spin_unlock_irqrestore(&keyed_lock, flags);
	return st;
}

/* (HANDLE Event, PVOID Key, BOOLEAN Alertable, PLARGE_INTEGER Timeout) */
static NTSTATUS keyed_service(const u64 *a, bool releases)
{
	struct keyed_thread me = { .key = a[1], .releases = releases, .process = gb_ps_current_process() };
	s64 timeout = 0;
	NTSTATUS st;

	if (a[1] & 1)
		return STATUS_WRONG_PARAMETER(1);
	if (a[3] && get_user(timeout, (s64 __user *)a[3]))
		return STATUS_ACCESS_VIOLATION;
	if (a[0]) {
		ACCESS_MASK granted;

		st = gb_ob_reference_by_handle((HANDLE)(uintptr_t)a[0], keyed_event_type, &me.object, &granted);
		if (st)
			return st;
		if (!(granted & (releases ? KEYED_WAKE : KEYED_WAIT))) {
			gb_ob_dereference(me.object);
			return STATUS_ACCESS_DENIED;
		}
	} else {
		me.object = system_keyed_event;
		gb_ob_reference(me.object);
	}
	if (a[3])
		gb_service_time_left(&timeout);
	st = meet(&me, (u8)a[2], a[3] ? &timeout : NULL);
	gb_ob_dereference(me.object);
	return st;
}

NTSTATUS gb_svc_NtWaitForKeyedEvent(const u64 *a)
{
	return keyed_service(a, false);
}

NTSTATUS gb_svc_NtReleaseKeyedEvent(const u64 *a)
{
	return keyed_service(a, true);
}

/* ---- Debug objects ---- */

/*
 * Programs make one before they look for a debugger, or to debug a program. Nobody can be debugged through one yet, so no
 * event ever comes; NtDebugActiveProcess is not there.
 */
#define DEBUG_READ_EVENT      1U
#define DEBUG_SET_INFORMATION 4U
#define DEBUG_ALL             0x001F000FU
#define DEBUG_KILL_ON_CLOSE   1U

struct debug_object {
	KEVENT event; /* first: threads can wait for the object */
	u32 flags;
};

bool gb_is_debug_object(PVOID object)
{
	return gb_ob_type_of(object) == debug_object_type;
}

static void init_debug_object(PVOID body, const void *context)
{
	struct debug_object *d = body;

	gb_ke_initialize_event(&d->event, NotificationEvent, false);
	d->flags = *(const u32 *)context;
}

/* NtCreateDebugObject(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, ULONG Flags) */
NTSTATUS gb_svc_NtCreateDebugObject(const u64 *a)
{
	const u32 flags = (u32)a[3];

	if (flags & ~DEBUG_KILL_ON_CLOSE)
		return STATUS_INVALID_PARAMETER;
	return gb_ob_svc_create(a[0], (ACCESS_MASK)a[1], a[2], debug_object_type, sizeof(struct debug_object), init_debug_object, &flags);
}

static NTSTATUS open_debug_object(u64 handle, ACCESS_MASK right, struct debug_object **out)
{
	ACCESS_MASK granted;
	PVOID object;
	NTSTATUS st = gb_ob_reference_by_handle((HANDLE)(uintptr_t)handle, debug_object_type, &object, &granted);

	if (st)
		return st;
	if ((granted & right) != right) {
		gb_ob_dereference(object);
		return STATUS_ACCESS_DENIED;
	}
	*out = object;
	return STATUS_SUCCESS;
}

/* NtSetInformationDebugObject(HANDLE, DEBUGOBJECTINFOCLASS, PVOID, ULONG, PULONG) */
NTSTATUS gb_svc_NtSetInformationDebugObject(const u64 *a)
{
	const u32 kill_on_close_class = 1;
	struct debug_object *d;
	u32 flags;
	NTSTATUS st;

	if (a[4] && put_user(sizeof(flags), (u32 __user *)a[4]))
		return STATUS_ACCESS_VIOLATION;
	if ((u32)a[1] != kill_on_close_class)
		return STATUS_INVALID_PARAMETER;
	if ((u32)a[3] != sizeof(flags))
		return STATUS_INFO_LENGTH_MISMATCH;
	if (get_user(flags, (u32 __user *)a[2]))
		return STATUS_ACCESS_VIOLATION;
	if (flags & ~DEBUG_KILL_ON_CLOSE)
		return STATUS_INVALID_PARAMETER;
	st = open_debug_object(a[0], DEBUG_SET_INFORMATION, &d);
	if (st)
		return st;
	WRITE_ONCE(d->flags, flags);
	gb_ob_dereference(d);
	return a[4] && put_user(0, (u32 __user *)a[4]) ? STATUS_ACCESS_VIOLATION : STATUS_SUCCESS; /* nothing was given back */
}

/* NtWaitForDebugEvent(HANDLE, BOOLEAN Alertable, PLARGE_INTEGER Timeout, PVOID Event) */
NTSTATUS gb_svc_NtWaitForDebugEvent(const u64 *a)
{
	struct debug_object *d;
	PVOID signal;
	s64 timeout;
	NTSTATUS st;

	if (a[2] && get_user(timeout, (s64 __user *)a[2]))
		return STATUS_ACCESS_VIOLATION;
	st = open_debug_object(a[0], DEBUG_READ_EVENT, &d);
	if (st)
		return st;
	if (a[2])
		gb_service_time_left(&timeout);
	signal = &d->event;
	st = gb_ke_wait(1, &signal, WaitAny, UserMode, (u8)a[1], a[2] ? &timeout : NULL);
	gb_ob_dereference(d);
	return st;
}

/* NtRemoveProcessDebug(HANDLE Process, HANDLE DebugObject): nobody is being debugged. */
NTSTATUS gb_svc_NtRemoveProcessDebug(const u64 *a)
{
	struct debug_object *d;
	NTSTATUS st = (HANDLE)(uintptr_t)a[0] == CURRENT_PROCESS ? STATUS_SUCCESS : check_process((HANDLE)(uintptr_t)a[0]);

	if (!st)
		st = open_debug_object(a[1], 0, &d);
	if (st)
		return st;
	gb_ob_dereference(d);
	return STATUS_PORT_NOT_SET;
}

/* ---- The types ---- */

int gb_small_services_init(void)
{
	static const WCHAR name[] = L"\\KernelObjects\\CritSecOutOfMemoryEvent";
	const UNICODE_STRING path = { sizeof(name) - sizeof(WCHAR), sizeof(name), (WCHAR *)name };
	struct gb_object_type_initializer init = {
		.Length = sizeof(init),
		.ObjectTypeFlags = GB_OBTYPE_CASE_INSENSITIVE,
		.GenericMapping = { 0x00020001U, 0x00020002U, 0x00020000U, KEYED_ALL },
		.ValidAccessMask = 0x001F0003U,
	};
	HANDLE h;

	if (gb_ob_create_type(L"KeyedEvent", &init, NULL, &keyed_event_type))
		return -ENOMEM;
	init.GenericMapping[0] = 0x00020001U;
	init.GenericMapping[1] = 0x00020002U;
	init.GenericMapping[2] = 0x00120000U;
	init.GenericMapping[3] = DEBUG_ALL;
	init.ValidAccessMask = DEBUG_ALL;
	if (gb_ob_create_type(L"DebugObject", &init, NULL, &debug_object_type))
		return -ENOMEM;
	if (gb_ob_create_object(keyed_event_type, &path, GB_OBJ_PERMANENT | GB_OBJ_CASE_INSENSITIVE | GB_OBJ_KERNEL_HANDLE, NULL, sizeof(u64),
				&system_keyed_event))
		return -ENOMEM;
	gb_ob_reference(system_keyed_event);
	if (gb_ob_insert(system_keyed_event, KEYED_ALL, 0, NULL, &h))
		return -ENOMEM;
	gb_ob_close_handle(h);
	return 0;
}
