// SPDX-License-Identifier: GPL-2.0-only
/*
 * NtQueryInformationProcess, NtSetInformationProcess and the same for threads: the kinds that nt_ps_svc.c does not know.
 *
 * Every kind has an answer here, as measured on Windows 11 (samples/info_classes): what it tells, or why it refuses.
 * "Success" without doing anything is not one of them. What a program sets is kept and can be asked for. Beyond that:
 *   - Affinities are those of the Linux thread. A Linux thread inherits them from its creator, a Windows thread from its
 *     process, so a new thread gets them when it is registered.
 *   - Freeing a TLS slot (ThreadZeroTlsCell) clears it in every thread of the program, also of a 32-bit one.
 * Priorities of input and output and of pages, and power throttling, are only kept.
 */
#include <linux/cpumask.h>
#include <linux/kernel.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/timekeeping.h>
#include <linux/timex.h>
#include <linux/uaccess.h>

#include "driver_host.h"
#include "nt_exports.h"
#include "nt_info_classes.h"
#include "nt_ke.h"
#include "nt_ob.h"
#include "nt_ps.h"
#include "nt_se.h"
#include "nt_caller.h"

#define STATUS_WRONG_REVISION     ((NTSTATUS)0xC0000059L) /* STATUS_REVISION_MISMATCH */
#define STATUS_PORT_SET           ((NTSTATUS)0xC0000048L) /* STATUS_PORT_ALREADY_SET */
#define STATUS_WRONG_CPU_SET      ((NTSTATUS)0xC00001AFL)
#define STATUS_NOTHING_THERE      ((NTSTATUS)0xC0000225L) /* STATUS_NOT_FOUND */
#define STATUS_NO_SESSION         ((NTSTATUS)0xC0000457L)

#define PROCESS_QUERY             0x0400U
#define PROCESS_QUERY_LITTLE      0x1000U
#define PROCESS_SET               0x0200U
#define PROCESS_SET_LITTLE        0x2000U
#define THREAD_QUERY              0x0040U
#define THREAD_QUERY_LITTLE       0x0800U
#define THREAD_SET                0x0020U
#define THREAD_SET_LITTLE         0x0400U

#define PRIVILEGE_TCB             7U
#define PRIVILEGE_PRIORITY        14U /* SeIncreaseBasePriorityPrivilege */
#define PRIVILEGE_DEBUG           20U

#define IO_PRIORITY_NORMAL        2U
#define IO_PRIORITY_CRITICAL      4U
#define PAGE_PRIORITY_NORMAL      5U
#define NO_LIMIT                  0xFFFFFFFFFFFFFFFFULL
#define THREAD_HIDDEN             BIT(2) /* ETHREAD.CrossThreadFlags.HideFromDebugger */

#define TEB_TLS_SLOTS             0x1480U
#define TEB_TLS_MORE              0x1780U
#define TEB32_AT                  0x2000U /* behind the 64-bit one */
#define TEB32_TLS_SLOTS           0x0E10U
#define TEB32_TLS_MORE            0x0F94U
#define TLS_SLOTS                 64U
#define TLS_MORE_SLOTS            1024U

#define PEB_PARAMETERS            0x20U
#define PARAMETERS_WINDOW_FLAGS   0xA4U
#define PARAMETERS_WINDOW_TITLE   0xB0U
#define PROCESS_LOGGING_FLAGS     0x3EU /* what an ordinary program has */
#define USUAL_PREFETCH            0x10U
#define ENERGY_VALUES_SIZE        432U
#define KUSD_BOOT_ID              0x2C4U
#define START_KEY_BOOT_SHIFT      48

#define FILETIME_OF_1970          116444736000000000ULL

#define FIELD(object, offset, type) (*(type *)gb_ps_field((object), (offset)))

/* ---- Passing data ---- */

static NTSTATUS tell_size(const struct gb_info_call *c, u32 size)
{
	return c->returned && put_user(size, (u32 __user *)u64_to_user_ptr(c->returned)) ? STATUS_ACCESS_VIOLATION :
											     STATUS_SUCCESS;
}

/* Data of one size: a buffer of any other size is refused without a word. */
static NTSTATUS give(const struct gb_info_call *c, const void *data, u32 size)
{
	if (c->size != size)
		return STATUS_INFO_LENGTH_MISMATCH;
	if (!c->buffer || copy_to_user(u64_to_user_ptr(c->buffer), data, size))
		return STATUS_ACCESS_VIOLATION;
	return tell_size(c, size);
}

static NTSTATUS give_u32(const struct gb_info_call *c, u32 value)
{
	return give(c, &value, sizeof(value));
}

/* Data whose size the caller learns when the buffer is too small */
static NTSTATUS give_all(const struct gb_info_call *c, const void *data, u32 size)
{
	NTSTATUS st = tell_size(c, size);

	if (!NT_SUCCESS(st))
		return st;
	if (c->size < size)
		return STATUS_INFO_LENGTH_MISMATCH;
	return c->buffer && !copy_to_user(u64_to_user_ptr(c->buffer), data, size) ? STATUS_SUCCESS : STATUS_ACCESS_VIOLATION;
}

static NTSTATUS take(const struct gb_info_call *c, void *data, u32 size)
{
	if (c->size != size)
		return STATUS_INFO_LENGTH_MISMATCH;
	return c->buffer && !copy_from_user(data, u64_to_user_ptr(c->buffer), size) ? STATUS_SUCCESS : STATUS_ACCESS_VIOLATION;
}

static NTSTATUS need_privilege(u32 privilege)
{
	return gb_se_single_privilege_check(privilege, gb_caller_mode()) ? STATUS_SUCCESS : STATUS_PRIVILEGE_NOT_HELD;
}

/* Sizes other than this are refused, then the call needs what an ordinary program does not have. */
static NTSTATUS refuse_unless(const struct gb_info_call *c, u32 size, NTSTATUS st)
{
	return c->size == size ? st : STATUS_INFO_LENGTH_MISMATCH;
}

/* ---- Affinity ---- */

static u64 all_processors(void)
{
	const unsigned int count = min_t(unsigned int, num_online_cpus(), 64);

	return count == 64 ? NO_LIMIT : BIT_ULL(count) - 1;
}

u64 gb_info_process_affinity(PEPROCESS process)
{
	const struct gb_ps_proc_attrs *attrs = gb_ps_process_attrs(process);
	const u64 mask = attrs ? READ_ONCE(attrs->affinity) : 0;

	return mask ?: all_processors();
}

u64 gb_info_thread_affinity(PETHREAD thread)
{
	const struct gb_ps_thread_attrs *attrs = gb_ps_thread_attrs(thread);
	const u64 mask = attrs ? READ_ONCE(attrs->affinity) : 0;

	return mask ?: gb_info_process_affinity(gb_ps_thread_process(thread));
}

static NTSTATUS pin_thread(PETHREAD thread, u64 mask)
{
	struct task_struct *task = gb_ps_get_task(thread);
	cpumask_var_t cpus;
	unsigned int cpu;
	int err;

	if (!task)
		return STATUS_THREAD_IS_TERMINATING;
	if (!zalloc_cpumask_var(&cpus, GFP_KERNEL)) {
		put_task_struct(task);
		return STATUS_INSUFFICIENT_RESOURCES;
	}
	for_each_online_cpu(cpu)
		if (cpu < 64 && (mask & BIT_ULL(cpu)))
			cpumask_set_cpu(cpu, cpus);
	err = set_cpus_allowed_ptr(task, cpus);
	free_cpumask_var(cpus);
	put_task_struct(task);
	return err ? STATUS_INVALID_PARAMETER : STATUS_SUCCESS;
}

static NTSTATUS set_thread_affinity(PETHREAD thread, u64 mask)
{
	const u64 allowed = gb_info_process_affinity(gb_ps_thread_process(thread));
	struct gb_ps_thread_attrs *attrs = gb_ps_thread_attrs(thread);
	NTSTATUS st;

	if (!mask || (mask & ~allowed))
		return STATUS_INVALID_PARAMETER;
	st = pin_thread(thread, mask);
	if (NT_SUCCESS(st)) {
		WRITE_ONCE(attrs->affinity, mask == allowed ? 0 : mask);
		WRITE_ONCE(gb_ps_process_attrs(gb_ps_thread_process(thread))->affinity_used, true);
	}
	return st;
}

void gb_info_new_thread(PETHREAD thread)
{
	PEPROCESS process = gb_ps_thread_process(thread);
	const struct gb_ps_proc_attrs *attrs = gb_ps_process_attrs(process);

	if (attrs && READ_ONCE(attrs->affinity_used))
		(void)pin_thread(thread, gb_info_process_affinity(process));
}

static NTSTATUS set_process_affinity(PEPROCESS process, u64 mask)
{
	struct gb_ps_proc_attrs *attrs = gb_ps_process_attrs(process);
	PETHREAD thread;

	if (!mask || (mask & ~all_processors()))
		return STATUS_INVALID_PARAMETER;
	if (!attrs)
		return STATUS_PROCESS_IS_TERMINATING;
	WRITE_ONCE(attrs->affinity, mask == all_processors() ? 0 : mask);
	WRITE_ONCE(attrs->affinity_used, true);
	gb_ps_for_each_thread(process, thread) {
		struct gb_ps_thread_attrs *own = gb_ps_thread_attrs(thread);

		WRITE_ONCE(own->affinity, 0);
		(void)pin_thread(thread, mask);
	}
	return STATUS_SUCCESS;
}

/* ---- Thread local storage ---- */

static NTSTATUS clear_tls_slot(u64 teb, u32 slot, bool narrow)
{
	const u64 slots = narrow ? teb + TEB32_AT + TEB32_TLS_SLOTS : teb + TEB_TLS_SLOTS;
	const u64 more = narrow ? teb + TEB32_AT + TEB32_TLS_MORE : teb + TEB_TLS_MORE;
	const u32 bytes = narrow ? sizeof(u32) : sizeof(u64);
	u64 at = slots + (u64)slot * bytes;
	u32 low = 0;

	if (slot >= TLS_SLOTS) {
		if (narrow ? get_user(low, (u32 __user *)u64_to_user_ptr(more)) : get_user(at, (u64 __user *)u64_to_user_ptr(more)))
			return STATUS_ACCESS_VIOLATION;
		if (narrow)
			at = low;
		if (!at) /* the thread never used one of them */
			return STATUS_SUCCESS;
		at += (u64)(slot - TLS_SLOTS) * bytes;
	}
	return clear_user(u64_to_user_ptr(at), bytes) ? STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
}

/* A freed slot has to be zero in every thread when it is given out again. */
static NTSTATUS zero_tls_cell(PETHREAD thread, u32 slot)
{
	PEPROCESS process = gb_ps_thread_process(thread);
	const bool wow = FIELD(process, gb_ps_layout.eprocess_wow64_process, u64) != 0;
	PETHREAD t;

	if (thread != gb_ps_current_thread())
		return STATUS_INVALID_PARAMETER;
	if (slot >= TLS_SLOTS + TLS_MORE_SLOTS)
		return STATUS_INVALID_PARAMETER;
	gb_ps_for_each_thread(process, t) {
		const u64 teb = READ_ONCE(FIELD(t, gb_ps_layout.kthread_teb, u64));

		if (teb)
			(void)clear_tls_slot(teb, slot, wow); /* a thread that ends takes its TEB along */
	}
	return STATUS_SUCCESS;
}

/* ---- Threads ---- */

struct group_affinity {
	u64 mask;
	u16 group, reserved[3];
};

struct processor_number {
	u16 group;
	u8 number, reserved;
};

static u32 thread_io_priority(const struct gb_ps_thread_attrs *a, const struct gb_ps_proc_attrs *p)
{
	return a->io_priority_set ? READ_ONCE(a->io_priority) : p ? READ_ONCE(p->io_priority) : IO_PRIORITY_NORMAL;
}

static u32 thread_page_priority(const struct gb_ps_thread_attrs *a, const struct gb_ps_proc_attrs *p)
{
	return a->page_priority_set ? READ_ONCE(a->page_priority) : p ? READ_ONCE(p->page_priority) : PAGE_PRIORITY_NORMAL;
}

static NTSTATUS query_cpu_sets(const struct gb_info_call *c, u64 mask)
{
	if (c->size % sizeof(mask))
		return STATUS_INFO_LENGTH_MISMATCH;
	if (c->size && (!c->buffer || copy_to_user(u64_to_user_ptr(c->buffer), &mask, sizeof(mask))))
		return STATUS_ACCESS_VIOLATION;
	return tell_size(c, sizeof(mask));
}

NTSTATUS gb_info_query_thread(PETHREAD thread, const struct gb_info_call *c)
{
	struct gb_ps_thread_attrs *a = gb_ps_thread_attrs(thread);
	const struct gb_ps_proc_attrs *p = gb_ps_process_attrs(gb_ps_thread_process(thread));
	const struct group_affinity group = { .mask = gb_info_thread_affinity(thread) };
	const u64 zeros[2] = { 0 };
	u8 row[0x50] = { 0 };

	switch (c->kind) {
	case 6: /* ThreadEventPair */
		return STATUS_NOT_IMPLEMENTED;
	case 21: /* ThreadLastSystemCall: only of a thread that a debugger holds */
		return c->size == 16 || c->size == 24 ? STATUS_INVALID_PARAMETER : STATUS_INFO_LENGTH_MISMATCH;
	case 26: /* ThreadTebInformation */
	case 58:
		return c->size == 16 ? STATUS_INVALID_PARAMETER : STATUS_INFO_LENGTH_MISMATCH;
	case 11: case 14: case 17: case 18: case 22: case 23: case 24: case 25: case 30: case 32: case 33: case 34: case 36: case 37:
	case 39: case 40: case 41: case 42: case 43: case 44: case 45: case 49: case 54: case 55: case 59:
		break;
	default:
		return STATUS_INVALID_INFO_CLASS;
	}
	if (!(c->granted & (THREAD_QUERY | THREAD_QUERY_LITTLE)))
		return STATUS_ACCESS_DENIED;

	switch (c->kind) {
	case 11: { /* ThreadPerformanceCount */
		const u64 count = ktime_get_ns() / 100; /* as KeQueryPerformanceCounter */

		return give(c, &count, sizeof(count));
	}
	case 14: /* ThreadPriorityBoost: whether it is switched off */
		return give_u32(c, READ_ONCE(a->no_boost));
	case 17: { /* ThreadHideFromDebugger */
		const u8 hidden = !!(READ_ONCE(FIELD(thread, gb_ps_layout.ethread_cross_thread_flags, u32)) & THREAD_HIDDEN);

		return give(c, &hidden, sizeof(hidden));
	}
	case 18: /* ThreadBreakOnTermination */
		return give_u32(c, READ_ONCE(a->critical));
	case 22: /* ThreadIoPriority */
	case 54: /* ThreadEffectiveIoPriority */
		return give_u32(c, thread_io_priority(a, p));
	case 23: { /* ThreadCycleTime */
		u64 cycles[2], user_ns, kernel_ns;

		gb_ps_thread_times(thread, &user_ns, &kernel_ns);
		cycles[0] = gb_ps_cycles(user_ns + kernel_ns);
		cycles[1] = get_cycles();
		return give(c, cycles, sizeof(cycles));
	}
	case 24: /* ThreadPagePriority */
	case 55: /* ThreadEffectivePagePriority */
		return give_u32(c, thread_page_priority(a, p));
	case 25: /* ThreadActualBasePriority */
		return give_u32(c, (u32)READ_ONCE(FIELD(thread, gb_ps_layout.kthread_base_priority, s8)));
	case 30: /* ThreadGroupInformation */
	case 41: /* ThreadActualGroupAffinity */
		return give(c, &group, sizeof(group));
	case 33: { /* ThreadIdealProcessorEx */
		const struct processor_number ideal = { .number = READ_ONCE(a->ideal_processor) };

		return give(c, &ideal, sizeof(ideal));
	}
	case 32: /* ThreadCounterProfiling: no */
		return give(c, zeros, 1);
	case 34: /* ThreadCpuAccountingInformation: one byte, whatever the size of the buffer */
		return c->size ? give_all(c, zeros, 1) : STATUS_INFO_LENGTH_MISMATCH;
	case 36: /* ThreadHeterogeneousCpuPolicy: Windows decides */
		return give_u32(c, 5);
	case 42: /* ThreadDynamicCodePolicyInfo */
	case 45: /* ThreadSubsystemInformation: Windows */
		return give_u32(c, 0);
	case 43: /* ThreadExplicitCaseSensitivity */
		return give_u32(c, READ_ONCE(a->case_sensitive));
	case 37: /* ThreadContainerId */
	case 44: /* ThreadWorkOnBehalfTicket */
		return give(c, zeros, sizeof(zeros));
	case 39: /* ThreadSelectedCpuSets */
		return query_cpu_sets(c, READ_ONCE(a->cpu_sets));
	case 40: /* ThreadSystemThreadInformation */
		if (c->size != sizeof(row))
			return STATUS_INFO_LENGTH_MISMATCH;
		return gb_ps_describe_thread(thread, row) ? give(c, row, sizeof(row)) : STATUS_THREAD_IS_TERMINATING;
	case 49: { /* ThreadPowerThrottlingState: the caller says which version it knows */
		u32 state[3];

		if (c->size >= sizeof(state[0])) {
			if (!c->buffer || get_user(state[0], (u32 __user *)u64_to_user_ptr(c->buffer)))
				return STATUS_ACCESS_VIOLATION;
			if (state[0] != 1)
				return STATUS_INVALID_PARAMETER;
		}
		if (c->size != sizeof(state)) {
			(void)tell_size(c, sizeof(state));
			return STATUS_INFO_LENGTH_MISMATCH;
		}
		state[1] = READ_ONCE(a->throttling_control);
		state[2] = READ_ONCE(a->throttling_state);
		return give(c, state, sizeof(state));
	}
	default: /* 59, ThreadIndexInformation */
		return give(c, zeros, sizeof(zeros[0]));
	}
}

static NTSTATUS set_cpu_sets(const struct gb_info_call *c, u64 *sets)
{
	u64 mask = 0;

	if (c->size % sizeof(mask))
		return STATUS_INFO_LENGTH_MISMATCH;
	if (c->size > sizeof(mask))
		return STATUS_WRONG_CPU_SET;
	if (c->size && (!c->buffer || copy_from_user(&mask, u64_to_user_ptr(c->buffer), sizeof(mask))))
		return STATUS_ACCESS_VIOLATION;
	if (mask & ~all_processors())
		return STATUS_WRONG_CPU_SET;
	WRITE_ONCE(*sets, mask);
	return STATUS_SUCCESS;
}

static NTSTATUS check_io_priority(u32 value)
{
	if (value > IO_PRIORITY_CRITICAL)
		return STATUS_INVALID_PARAMETER;
	return value > IO_PRIORITY_NORMAL ? need_privilege(PRIVILEGE_PRIORITY) : STATUS_SUCCESS;
}

NTSTATUS gb_info_set_thread(PETHREAD thread, const struct gb_info_call *c)
{
	struct gb_ps_thread_attrs *a = gb_ps_thread_attrs(thread);
	struct group_affinity group;
	struct processor_number number;
	u32 value = 0, state[3];
	u64 mask;
	u8 byte;
	NTSTATUS st;

	/* What Windows refuses whatever the buffer says */
	switch (c->kind) {
	case 15: /* ThreadSetTlsArrayAddress */
		return STATUS_NOT_IMPLEMENTED;
	case 19: /* ThreadSwitchLegacyState */
		return thread == gb_ps_current_thread() ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
	case 34: /* ThreadCpuAccountingInformation: of nobody's session */
		return c->size == 8 ? STATUS_NO_SESSION : STATUS_INFO_LENGTH_MISMATCH;
	case 47: /* ThreadAttachContainer */
		return c->size == 8 ? STATUS_INVALID_PARAMETER : STATUS_INFO_LENGTH_MISMATCH;
	case 36: /* ThreadHeterogeneousCpuPolicy: only for processors of different kinds */
	case 48: /* ThreadManageWritesToExecutableMemory */
		return STATUS_NOT_SUPPORTED;
	case 50: /* ThreadWorkloadClass */
		return STATUS_ACCESS_DENIED;
	case 4: case 7: case 10: case 14: case 18: case 22: case 24: case 25: case 30: case 32: case 33: case 39: case 42:
	case 43: case 44: case 46: case 49: case 53: case 56:
		break;
	default:
		return STATUS_INVALID_INFO_CLASS;
	}
	if (!(c->granted & (THREAD_SET | THREAD_SET_LITTLE)))
		return STATUS_ACCESS_DENIED;

	switch (c->kind) {
	case 4: /* ThreadAffinityMask */
		st = take(c, &mask, sizeof(mask));
		return NT_SUCCESS(st) ? set_thread_affinity(thread, mask) : st;
	case 30: /* ThreadGroupInformation; an empty mask leaves the choice to Windows */
		st = take(c, &group, sizeof(group));
		if (NT_SUCCESS(st) && (group.group || group.reserved[0] || group.reserved[1] || group.reserved[2]))
			st = STATUS_INVALID_PARAMETER;
		return NT_SUCCESS(st) ? set_thread_affinity(thread, group.mask ?:
						gb_info_process_affinity(gb_ps_thread_process(thread))) : st;
	case 7: /* ThreadEnableAlignmentFaultFixup: the processor does that */
		return take(c, &byte, sizeof(byte));
	case 10: /* ThreadZeroTlsCell */
		st = take(c, &value, sizeof(value));
		return NT_SUCCESS(st) ? zero_tls_cell(thread, value) : st;
	case 14:
		st = take(c, &value, sizeof(value));
		if (NT_SUCCESS(st))
			WRITE_ONCE(a->no_boost, value != 0);
		return st;
	case 18:
		st = take(c, &value, sizeof(value));
		if (NT_SUCCESS(st))
			st = need_privilege(PRIVILEGE_DEBUG);
		if (NT_SUCCESS(st))
			WRITE_ONCE(a->critical, value != 0);
		return st;
	case 22:
		if (c->size != sizeof(value) && c->size != 2 * sizeof(value))
			return STATUS_INFO_LENGTH_MISMATCH;
		if (!c->buffer || get_user(value, (u32 __user *)u64_to_user_ptr(c->buffer)))
			return STATUS_ACCESS_VIOLATION;
		st = check_io_priority(value);
		if (NT_SUCCESS(st)) {
			WRITE_ONCE(a->io_priority, value);
			a->io_priority_set = true;
		}
		return st;
	case 24:
		st = take(c, &value, sizeof(value));
		if (NT_SUCCESS(st) && (!value || value > PAGE_PRIORITY_NORMAL))
			st = STATUS_INVALID_PARAMETER;
		if (NT_SUCCESS(st)) {
			WRITE_ONCE(a->page_priority, value);
			a->page_priority_set = true;
		}
		return st;
	case 25: /* ThreadActualBasePriority */
		st = take(c, &value, sizeof(value));
		if (NT_SUCCESS(st) && (!value || value > 31))
			st = STATUS_INVALID_PARAMETER;
		if (NT_SUCCESS(st) && value > 15)
			st = need_privilege(PRIVILEGE_PRIORITY);
		if (NT_SUCCESS(st)) {
			WRITE_ONCE(FIELD(thread, gb_ps_layout.kthread_base_priority, s8), (s8)value);
			WRITE_ONCE(FIELD(thread, gb_ps_layout.kthread_priority, s8), (s8)value);
		}
		return st;
	case 33:
		st = take(c, &number, sizeof(number));
		if (NT_SUCCESS(st) && (number.group || number.reserved || number.number >= num_online_cpus()))
			st = STATUS_INVALID_PARAMETER;
		if (NT_SUCCESS(st))
			WRITE_ONCE(a->ideal_processor, number.number);
		return st;
	case 39:
		return set_cpu_sets(c, &a->cpu_sets);
	case 32: { /* ThreadCounterProfiling: a program may switch it off; the third number is where to count */
		u64 profile[3];

		st = take(c, profile, sizeof(profile));
		if (!NT_SUCCESS(st))
			return st;
		return profile[2] ? STATUS_NOT_SUPPORTED : STATUS_ACCESS_VIOLATION;
	}
	case 42: /* ThreadDynamicCodePolicyInfo: an exception from a rule that is not in force */
		st = take(c, &value, sizeof(value));
		return NT_SUCCESS(st) && value ? STATUS_ACCESS_DENIED : st;
	case 53: /* ThreadStrongerBadgeCheck: csrss asks for it, for access checks that are strict here anyway */
		st = take(c, &value, sizeof(value));
		if (NT_SUCCESS(st))
			WRITE_ONCE(a->stronger_badge, value != 0);
		return st;
	case 44: /* ThreadWorkOnBehalfTicket */
		st = take(c, &mask, sizeof(mask));
		return NT_SUCCESS(st) && mask ? STATUS_INVALID_PARAMETER : st;
	case 43:
		st = take(c, &value, sizeof(value));
		if (NT_SUCCESS(st))
			st = need_privilege(PRIVILEGE_DEBUG);
		if (NT_SUCCESS(st))
			WRITE_ONCE(a->case_sensitive, value != 0);
		return st;
	case 46: /* ThreadDbgkWerReportActive */
		st = take(c, &value, sizeof(value));
		if (NT_SUCCESS(st))
			WRITE_ONCE(a->reports_error, value != 0);
		return st;
	case 49:
		st = take(c, state, sizeof(state));
		if (NT_SUCCESS(st) && (state[0] != 1 || (state[1] & ~1U) || (state[2] & ~state[1])))
			st = STATUS_INVALID_PARAMETER;
		if (NT_SUCCESS(st)) {
			WRITE_ONCE(a->throttling_control, state[1]);
			WRITE_ONCE(a->throttling_state, state[2]);
		}
		return st;
	default: { /* 56, ThreadUpdateLockOwnership: who has a lock, a hint for the scheduler */
		u64 lock[2];

		return take(c, lock, sizeof(lock));
	}
	}
}

/* ---- Processes ---- */

struct window_information {
	u32 flags;
	u16 title_bytes;
	WCHAR title[];
} __packed;

/* ProcessWindowInformation: how the creator wants the first window to look, and its title */
static NTSTATUS query_window(PEPROCESS process, const struct gb_info_call *c)
{
	const u64 peb = READ_ONCE(FIELD(process, gb_ps_layout.eprocess_peb, u64));
	struct { u16 bytes, room; u32 pad; u64 text; } title;
	struct window_information *info;
	u64 parameters = 0;
	u32 flags;
	NTSTATUS st;

	if (!peb)
		return STATUS_ACCESS_DENIED;
	st = gb_ps_read_process(process, peb + PEB_PARAMETERS, &parameters, sizeof(parameters));
	if (NT_SUCCESS(st) && !parameters)
		st = STATUS_UNSUCCESSFUL;
	if (NT_SUCCESS(st))
		st = gb_ps_read_process(process, parameters + PARAMETERS_WINDOW_FLAGS, &flags, sizeof(flags));
	if (NT_SUCCESS(st))
		st = gb_ps_read_process(process, parameters + PARAMETERS_WINDOW_TITLE, &title, sizeof(title));
	if (!NT_SUCCESS(st))
		return st;
	info = kzalloc(sizeof(*info) + title.bytes, GFP_KERNEL);
	if (!info)
		return STATUS_NO_MEMORY;
	info->flags = flags;
	info->title_bytes = title.bytes;
	st = title.bytes ? gb_ps_read_process(process, title.text, info->title, title.bytes) : STATUS_SUCCESS;
	if (NT_SUCCESS(st))
		st = give_all(c, info, sizeof(*info) + title.bytes);
	kfree(info);
	return st;
}

/* ProcessHandleInformation: PROCESS_HANDLE_SNAPSHOT_INFORMATION */
static NTSTATUS query_handles(PEPROCESS process, const struct gb_info_call *c)
{
	const u32 spare = 16;
	struct gb_handle_row *rows;
	u32 room = gb_ob_process_handle_count(process) + spare, count;
	u64 *all;
	NTSTATUS st;

	if (c->size < 2 * sizeof(u64)) {
		(void)tell_size(c, 2 * sizeof(u64));
		return STATUS_INFO_LENGTH_MISMATCH;
	}
	all = kvzalloc(2 * sizeof(u64) + (size_t)room * sizeof(*rows), GFP_KERNEL);
	if (!all)
		return STATUS_NO_MEMORY;
	rows = (struct gb_handle_row *)(all + 2);
	count = min(gb_ob_process_handle_rows(process, rows, room), room);
	all[0] = count;
	st = give_all(c, all, 2 * sizeof(u64) + count * sizeof(*rows));
	kvfree(all);
	return st;
}

/* PROCESS_TELEMETRY_ID_INFORMATION; the texts follow, in this order */
struct telemetry_id {
	u32 header_bytes, process;
	u64 start_key, created, created_interrupt, created_unbiased, sequence, session_created;
	u32 session, boot;
	u32 checksum, stamp;
	u32 user, image, package, app, command;
	u32 pad;
};
static_assert(sizeof(struct telemetry_id) == 0x60);

static NTSTATUS query_telemetry(PEPROCESS process, const struct gb_info_call *c)
{
	const struct gb_ps_layout *l = &gb_ps_layout;
	PVOID token = gb_se_reference_primary_token(process);
	struct telemetry_id *id;
	u8 user[68];
	size_t user_bytes = token ? gb_se_copy_token_user_sid(token, user, sizeof(user)) : 0;
	u32 chars = 0, total;
	WCHAR *path = gb_ps_image_path(process, false, &chars);
	const u32 path_bytes = (path ? chars + 1 : 1) * sizeof(WCHAR);
	const u64 now = ktime_get_real_ns() / 100 + FILETIME_OF_1970, up = ktime_get_boottime_ns() / 100, awake = ktime_get_ns() / 100;
	u64 age;
	NTSTATUS st;

	if (token)
		gb_se_dereference_token(token);
	total = sizeof(*id) + user_bytes + path_bytes + 3 * sizeof(WCHAR); /* no package, no app name, no command line */
	id = kzalloc(total, GFP_KERNEL);
	if (!id) {
		kfree(path);
		return STATUS_NO_MEMORY;
	}
	id->header_bytes = sizeof(*id);
	id->process = (u32)(uintptr_t)gb_ps_process_id(process);
	id->sequence = READ_ONCE(FIELD(process, l->eprocess_sequence_number, u64));
	id->boot = gb_kuser_read_u32(KUSD_BOOT_ID);
	id->start_key = ((u64)id->boot << START_KEY_BOOT_SHIFT) | id->sequence;
	id->created = READ_ONCE(FIELD(process, l->eprocess_create_time, u64));
	/* How long ago that was, on the clocks that do not jump */
	age = now > id->created ? now - id->created : 0;
	id->created_interrupt = up > age ? up - age : 0;
	id->created_unbiased = awake > age ? awake - age : 0;
	id->session = gb_ps_process_session_id(process);
	id->user = sizeof(*id);
	id->image = id->user + (u32)user_bytes;
	id->package = id->image + path_bytes;
	id->app = id->package + sizeof(WCHAR);
	id->command = id->app + sizeof(WCHAR);
	memcpy((u8 *)id + id->user, user, user_bytes);
	if (path)
		memcpy((u8 *)id + id->image, path, chars * sizeof(WCHAR));
	st = give_all(c, id, total);
	/* The numbers alone are of use, too. */
	if (st == STATUS_INFO_LENGTH_MISMATCH && c->size >= sizeof(*id))
		st = c->buffer && !copy_to_user(u64_to_user_ptr(c->buffer), id, sizeof(*id)) ? STATUS_BUFFER_OVERFLOW :
												STATUS_ACCESS_VIOLATION;
	kfree(id);
	kfree(path);
	return st;
}

NTSTATUS gb_info_query_process(PEPROCESS process, const struct gb_info_call *c)
{
	struct gb_ps_proc_attrs *attrs = gb_ps_process_attrs(process);
	const u64 zeros[2] = { 0 };
	struct gb_ps_memory mem;

	switch (c->kind) {
	case 10: /* ProcessLdtInformation */
		return STATUS_NOT_IMPLEMENTED;
	case 15: /* ProcessWorkingSetWatch: was not switched on */
		return STATUS_UNSUCCESSFUL;
	case 42: /* ProcessWorkingSetWatchEx: neither; entries of 32 bytes */
		return c->size % 32 ? STATUS_INFO_LENGTH_MISMATCH : STATUS_UNSUCCESSFUL;
	case 84: /* ProcessCaptureTrustletLiveDump */
		return c->size == 4 ? STATUS_ACCESS_DENIED : STATUS_INFO_LENGTH_MISMATCH;
	case 65: /* ProcessCommitReleaseInformation: begins with a version */
		return c->size == 32 ? STATUS_WRONG_REVISION : STATUS_INFO_LENGTH_MISMATCH;
	case 89: /* ProcessImageSection */
		return c->size == 8 ? STATUS_NOT_SUPPORTED : STATUS_INFO_LENGTH_MISMATCH;
	case 72: /* ProcessIumChallengeResponse */
		return STATUS_OBJECT_TYPE_MISMATCH;
	case 81: case 85: /* ProcessWakeInformation, ProcessTelemetryCoverage */
		return STATUS_ACCESS_DENIED;
	case 14: case 32: case 45: case 46: case 50: case 51: case 55: case 59: case 64: case 69: case 70: case 73: case 74:
	case 76: case 79: case 87: case 88: case 94: case 96: case 97: case 106: case 114: case 115:
		break;
	default:
		return STATUS_INVALID_INFO_CLASS;
	}
	if (!(c->granted & (PROCESS_QUERY | PROCESS_QUERY_LITTLE)))
		return STATUS_ACCESS_DENIED;

	switch (c->kind) {
	case 14: { /* ProcessPooledUsageAndLimits: paged pool, other pool and page file, most, now and limit */
		u64 usage[9] = { 0 };

		gb_ps_memory(process, &mem);
		usage[2] = usage[5] = usage[8] = NO_LIMIT;
		usage[6] = mem.peak_commit;
		usage[7] = mem.commit;
		return give(c, usage, sizeof(usage));
	}
	case 32: /* ProcessHandleTracing: is not switched on */
		return c->size < 2 * sizeof(u64) ? STATUS_INFO_LENGTH_MISMATCH : STATUS_INVALID_PARAMETER;
	case 50:
		return query_window(process, c);
	case 51:
		return c->granted & PROCESS_QUERY ? query_handles(process, c) : STATUS_ACCESS_DENIED;
	case 114: /* ProcessNetworkIoCounters: sent and received; nobody counts */
		return give(c, zeros, sizeof(zeros));
	case 55: { /* ProcessKeepAliveCount; the size is not told */
		struct gb_info_call quiet = *c;

		quiet.returned = 0;
		return give(&quiet, zeros, sizeof(zeros[0]));
	}
	case 70: /* ProcessInPrivate */
	case 74: /* ProcessHighGraphicsPriority */
	case 87: { /* ProcessEnableReadWriteVmLogging */
		struct gb_info_call quiet = *c;

		quiet.returned = 0;
		return give(&quiet, zeros, 1);
	}
	case 73: /* ProcessChildProcessInformation: may start others */
		return give(c, zeros, 3);
	case 97: { /* ProcessLeapSecondInformation */
		const u32 leap[2] = { attrs ? READ_ONCE(attrs->sixty_seconds) : 0, 0 };
		NTSTATUS st = give(c, leap, sizeof(leap));

		if (st == STATUS_INFO_LENGTH_MISMATCH)
			(void)tell_size(c, sizeof(leap));
		return st;
	}
	case 115:
		return c->size == 16 ? give_all(c, zeros, sizeof(u32)) : STATUS_INFO_LENGTH_MISMATCH;
	case 59: /* ProcessCheckStackExtentsMode */
	case 96: { /* ProcessEnableLogging */
		struct gb_info_call quiet = *c;

		quiet.returned = 0;
		return give_u32(&quiet, c->kind == 96 ? PROCESS_LOGGING_FLAGS : 0);
	}
	case 64:
		return query_telemetry(process, c);
	case 69: { /* ProcessJobMemoryInformation: shared, private, most private, limits (none) */
		u64 memory[5] = { 0 };

		gb_ps_memory(process, &mem);
		memory[0] = mem.shared_commit;
		memory[1] = mem.commit;
		memory[2] = mem.peak_commit;
		return give(c, memory, sizeof(memory));
	}
	case 76: { /* ProcessEnergyValues: nobody measures it. A smaller buffer gets the beginning. */
		const u32 part = min(c->size, ENERGY_VALUES_SIZE);

		if (part && (!c->buffer || clear_user(u64_to_user_ptr(c->buffer), part)))
			return STATUS_ACCESS_VIOLATION;
		return tell_size(c, ENERGY_VALUES_SIZE);
	}
	case 79: /* ProcessWin32kSyscallFilterInformation: none */
		return give(c, zeros, sizeof(zeros[0]));
	case 88: { /* ProcessUptimeInformation: now on two clocks, the end, how old, how long it ran; as much as fits */
		const u64 up = ktime_get_boottime_ns() / 100, awake = ktime_get_ns() / 100;
		const u64 now = ktime_get_real_ns() / 100 + FILETIME_OF_1970;
		const u64 made = READ_ONCE(FIELD(process, gb_ps_layout.eprocess_create_time, u64));
		const u64 age = now > made ? now - made : 0;
		const u64 times[8] = { up, awake, 0, age, age };
		const u32 part = min_t(u32, c->size, sizeof(times));

		if (part && (!c->buffer || copy_to_user(u64_to_user_ptr(c->buffer), times, part)))
			return STATUS_ACCESS_VIOLATION;
		return tell_size(c, part);
	}
	case 94: { /* ProcessSecurityDomainInformation */
		const u64 domain = READ_ONCE(FIELD(process, gb_ps_layout.eprocess_sequence_number, u64));

		return give(c, &domain, sizeof(domain));
	}
	case 106: /* ProcessAltPrefetchParam */
		return give_u32(c, attrs && READ_ONCE(attrs->alt_prefetch) ? READ_ONCE(attrs->alt_prefetch) : USUAL_PREFETCH);
	default: /* 45, 46: ProcessAffinityUpdateMode, ProcessMemoryAllocationMode */
		return give_u32(c, 0);
	}
}

NTSTATUS gb_info_set_process(PEPROCESS process, const struct gb_info_call *c)
{
	struct gb_ps_proc_attrs *attrs = gb_ps_process_attrs(process);
	u64 wide[6];
	u32 value;
	NTSTATUS st;

	switch (c->kind) {
	case 10: case 11: case 13: /* ProcessLdtSize and older */
		return STATUS_NOT_IMPLEMENTED;
	case 15: case 42:
		return c->size ? STATUS_PORT_SET : STATUS_SUCCESS;
	case 16: /* ProcessUserModeIOPL */
	case 68:
		return need_privilege(PRIVILEGE_TCB);
	case 23: /* ProcessDeviceMap: a folder of drive letters for this program alone */
		return refuse_unless(c, sizeof(u64), STATUS_INVALID_HANDLE);
	case 24: /* ProcessSessionInformation: a program stays in the session it was made for */
		return c->size != sizeof(value) ? STATUS_INFO_LENGTH_MISMATCH :
		       NT_SUCCESS(need_privilege(PRIVILEGE_TCB)) ? STATUS_NOT_SUPPORTED : STATUS_PRIVILEGE_NOT_HELD;
	case 41: /* ProcessThreadStackAllocation: for the loader of the program itself */
		return c->size == 24 || (c->size >= 40 && !((c->size - 40) % 32)) ? STATUS_INVALID_PARAMETER :
										     STATUS_INFO_LENGTH_MISMATCH;
	case 56:
		return STATUS_INVALID_PARAMETER;
	case 98:
		return refuse_unless(c, 32, STATUS_NOT_SUPPORTED);
	case 99:
		return refuse_unless(c, 8, STATUS_NOT_SUPPORTED);
	case 57: /* they begin with a version */
		return c->size >= 12 ? STATUS_WRONG_REVISION : STATUS_INFO_LENGTH_MISMATCH;
	case 65:
		return refuse_unless(c, 32, STATUS_WRONG_REVISION);
	case 59: case 96:
		return c->size == sizeof(value) || (c->kind == 96 && c->size > sizeof(value)) ? STATUS_ACCESS_DENIED :
												STATUS_INFO_LENGTH_MISMATCH;
	case 70: /* ProcessInPrivate: says that no traces of the program shall be kept; nobody here keeps any */
		return STATUS_SUCCESS;
	case 72:
		return STATUS_OBJECT_TYPE_MISMATCH;
	case 74: /* ProcessHighGraphicsPriority */
		return c->size == 1 ? need_privilege(PRIVILEGE_TCB) : STATUS_INFO_LENGTH_MISMATCH;
	case 80: case 90:
		return STATUS_ACCESS_DENIED;
	case 83:
		return STATUS_NOT_SUPPORTED;
	case 87: /* ProcessEnableReadWriteVmLogging */
		return c->size ? STATUS_ACCESS_DENIED : STATUS_INFO_LENGTH_MISMATCH;
	case 95: /* ProcessCombineSecurityDomainsInformation */
		return refuse_unless(c, sizeof(u64), STATUS_INVALID_HANDLE);
	case 101: case 102: /* for shadow stacks, which there are none of */
		return refuse_unless(c, 16, STATUS_INVALID_PARAMETER);
	case 100: /* ProcessAltSystemCallInformation */
		return refuse_unless(c, 20, STATUS_NOTHING_THERE);
	case 107: /* ProcessAssignCpuPartitions */
		return c->size >= 16 && !(c->size % 8) ? STATUS_INVALID_PARAMETER : STATUS_INFO_LENGTH_MISMATCH;
	case 113:
		return c->size ? STATUS_INFO_LENGTH_MISMATCH : STATUS_SUCCESS;
	case 1: case 6: case 17: case 21: case 40: case 45: case 46: case 48: case 62: case 85: case 91: case 97: case 105:
	case 106:
		break;
	default:
		return STATUS_INVALID_INFO_CLASS;
	}
	if (!(c->granted & (PROCESS_SET | PROCESS_SET_LITTLE)) && !(c->kind == 1 && (c->granted & 0x100U /* PROCESS_SET_QUOTA */)))
		return STATUS_ACCESS_DENIED;
	if (!attrs)
		return STATUS_PROCESS_IS_TERMINATING;

	switch (c->kind) {
	case 1: /* ProcessQuotaLimits: how much memory the program wants to keep; Linux decides that by itself */
		return take(c, wide, 48);
	case 6: /* ProcessRaisePriority */
		st = take(c, &value, sizeof(value));
		return NT_SUCCESS(st) && value ? need_privilege(PRIVILEGE_PRIORITY) : st;
	case 17: { /* ProcessEnableAlignmentFaultFixup: the processor does that */
		u8 byte;

		return take(c, &byte, sizeof(byte));
	}
	case 21: /* ProcessAffinityMask: a mask, or a mask and a processor group */
		if (c->size != 8 && c->size != 16)
			return STATUS_INFO_LENGTH_MISMATCH;
		st = take(c, wide, c->size);
		if (NT_SUCCESS(st) && c->size == 16 && wide[1])
			st = STATUS_INVALID_PARAMETER;
		return NT_SUCCESS(st) ? set_process_affinity(process, wide[0]) : st;
	case 40: /* ProcessInstrumentationCallback: can be removed, but there are none */
		if (c->size != 8 && c->size != 16)
			return STATUS_INFO_LENGTH_MISMATCH;
		st = take(c, wide, c->size);
		return NT_SUCCESS(st) && wide[c->size / 8 - 1] ? STATUS_NOT_SUPPORTED : st;
	case 45: /* ProcessAffinityUpdateMode: whether it follows when processors come and go; they do not */
		return take(c, &value, sizeof(value));
	case 46: /* ProcessMemoryAllocationMode: from the top down */
		st = take(c, &value, sizeof(value));
		return NT_SUCCESS(st) && value ? STATUS_NOT_SUPPORTED : st;
	case 48: /* ProcessTokenVirtualizationEnabled: for each new 32-bit program without a manifest */
		st = take(c, &value, sizeof(value));
		return NT_SUCCESS(st) ? gb_se_set_virtualization(process, value) : st;
	case 62: /* ProcessMemoryExhaustion */
		st = take(c, wide, 16);
		if (NT_SUCCESS(st) && (u16)wide[0] != 1)
			st = STATUS_INVALID_PARAMETER;
		return st;
	case 85: /* ProcessTelemetryCoverage */
		st = take(c, wide, 24);
		if (!NT_SUCCESS(st))
			return st;
		return wide[2] ? STATUS_NOT_SUPPORTED : STATUS_ACCESS_VIOLATION;
	case 97: /* ProcessLeapSecondInformation: whether the program can do with a minute of 61 seconds */
		st = take(c, wide, 8);
		if (NT_SUCCESS(st) && (wide[0] & ~1ULL))
			st = STATUS_INVALID_PARAMETER;
		if (NT_SUCCESS(st))
			WRITE_ONCE(attrs->sixty_seconds, (u32)wide[0]);
		return st;
	case 91: /* ProcessSystemResourceManagement */
		st = take(c, &value, sizeof(value));
		if (NT_SUCCESS(st))
			st = need_privilege(PRIVILEGE_PRIORITY);
		if (NT_SUCCESS(st))
			WRITE_ONCE(attrs->resource_management, value);
		return st;
	case 105: /* ProcessEnableOptionalXStateFeatures: every program may use all that Linux lets it use */
		return take(c, wide, sizeof(wide[0]));
	default: /* 106 */
		st = take(c, &value, sizeof(value));
		if (NT_SUCCESS(st))
			WRITE_ONCE(attrs->alt_prefetch, value);
		return st;
	}
}
