// SPDX-License-Identifier: GPL-2.0-only
/*
 * Ps* process and thread manager exports that work on the layout-exact
 * _ETHREAD / _EPROCESS objects of nt_ps.c (the win32k driver set uses them).
 * Field semantics follow ntoskrnl of the same build: most are plain reads or
 * writes of the documented structure fields.
 */
#include <linux/kernel.h>
#include <linux/spinlock.h>
#include <linux/atomic.h>
#include <linux/sched.h>
#include <linux/pid.h>

#include "nt_abi.h"
#include "nt_exports.h"
#include "nt_ps.h"
#include "driver_host.h"
#include "nt_worker.h"

#define L gb_ps_layout
#define F(obj, off, type) (*(type *)gb_ps_field((obj), (off)))

/* KUSER_SHARED_DATA.BootId */
#define GB_KUSD_BOOT_ID 0x2c4
/* PsGetProcessStartKey: BootId in the top 16 bits, the sequence number below */
#define GB_PS_START_KEY_BOOT_SHIFT 48

/* KPROCESS flag DeepFreeze */
#define GB_KPROCESS_DEEP_FREEZE_BIT 3
/* ETHREAD.CrossThreadFlags.ActiveImpersonationInfo */
#define GB_ETHREAD_CROSS_IMPERSONATING_BIT 3
/* EPROCESS.Flags.ProcessDelete */
#define GB_EPROCESS_FLAG_DELETE BIT(3)
/* EPROCESS.MitigationFlags: DisallowWin32kSystemCalls (filter) and its audit bit */
#define GB_MITIGATION_WIN32K_FILTER_BIT       14
#define GB_MITIGATION_WIN32K_FILTER_AUDIT_BIT 15
/* EJOB session ids above this are invalid and read as -1 */
#define GB_EJOB_SESSION_ID_MAX 0xfffffffdU
#define GB_EJOB_SESSION_NONE   0xffffffffU
/* Highest Win32k priority floor */
#define GB_PS_WIN32K_PRIORITY_FLOOR_MAX 16
/* Machine of a native process */
#define GB_PS_MACHINE_AMD64 0x8664
/* PsSetProcessPriorityByClass modes */
#define GB_PS_PRIORITY_MODE_SPINNING 2

/* ---- Current thread ---- */

static KPROCESSOR_MODE NTAPI ps_PsGetCurrentThreadPreviousMode(void)
{
	PETHREAD t = gb_ps_current_thread();

	return t ? F(t, L.kthread_previous_mode, KPROCESSOR_MODE) : KernelMode;
}

static PVOID NTAPI ps_PsGetCurrentThreadWin32Thread(void)
{
	PETHREAD t = gb_ps_current_thread();

	return t ? READ_ONCE(F(t, L.kthread_win32_thread, PVOID)) : NULL;
}

/* KeEnterCriticalRegion plus the thread's Win32Thread and process id */
static PVOID NTAPI ps_PsGetCurrentThreadWin32ThreadAndEnterCriticalRegion(PHANDLE process_id)
{
	PETHREAD t = gb_ps_current_thread();

	if (!t)
		return NULL;
	if (process_id)
		*process_id = gb_ps_thread_process_id(t);
	F(t, L.kthread_kernel_apc_disable, s16)--;
	return READ_ONCE(F(t, L.kthread_win32_thread, PVOID));
}

/* Sets Win32Thread; clearing it only succeeds while it still holds `prev`. */
static void NTAPI ps_PsSetThreadWin32Thread(PETHREAD thread, PVOID win32_thread, PVOID prev)
{
	if (likely(thread))
		gb_ps_set_win32_thread(thread, win32_thread, prev);
}

static PVOID NTAPI ps_PsGetCurrentProcessWin32Process(void)
{
	PEPROCESS p = gb_ps_current_process();

	return p ? READ_ONCE(F(p, L.eprocess_win32_process, PVOID)) : NULL;
}

/* ---- Process Win32 state ---- */

static DEFINE_SPINLOCK(gb_ps_win32_lock);

static NTSTATUS NTAPI ps_PsSetProcessWin32Process(PEPROCESS process, PVOID win32_process,
						 PVOID prev)
{
	PVOID *slot = &F(process, L.eprocess_win32_process, PVOID);
	NTSTATUS st = STATUS_SUCCESS;
	unsigned long flags;

	spin_lock_irqsave(&gb_ps_win32_lock, flags);
	if (win32_process) {
		if ((F(process, L.eprocess_flags, u32) & GB_EPROCESS_FLAG_DELETE) || *slot)
			st = STATUS_PROCESS_IS_TERMINATING;
		else
			WRITE_ONCE(*slot, win32_process);
	} else if (*slot == prev) {
		WRITE_ONCE(*slot, NULL);
	} else {
		st = STATUS_UNSUCCESSFUL;
	}
	spin_unlock_irqrestore(&gb_ps_win32_lock, flags);
	if (unlikely(gb_trace_session))
		pr_info("glassbone[session]: set W32PROCESS caller=%d cid=%u sid=%u present=%u status=0x%08x\n",
			task_tgid_vnr(current), (u32)(uintptr_t)gb_ps_process_id(process),
			gb_ps_process_session_id(process), !!win32_process, (u32)st);
	return st;
}

static PVOID NTAPI ps_PsGetProcessWin32WindowStation(PEPROCESS process)
{
	return READ_ONCE(F(process, L.eprocess_win32_window_station, PVOID));
}

static void NTAPI ps_PsSetProcessWindowStation(PEPROCESS process, PVOID window_station)
{
	WRITE_ONCE(F(process, L.eprocess_win32_window_station, PVOID), window_station);
}

static PVOID NTAPI ps_PsGetProcessDxgProcess(PEPROCESS process)
{
	return gb_ps_is_process(process) ? READ_ONCE(F(process, L.eprocess_dxg_process, PVOID)) : NULL;
}

static void NTAPI ps_PsSetProcessDxgProcess(PEPROCESS process, PVOID dxg_process)
{
	if (gb_ps_is_process(process))
		WRITE_ONCE(F(process, L.eprocess_dxg_process, PVOID), dxg_process);
}

/* ---- Process identity ---- */

static ULONGLONG NTAPI ps_PsGetProcessSequenceNumber(PEPROCESS process)
{
	return F(process, L.eprocess_sequence_number, u64);
}

u64 gb_ps_start_key(PEPROCESS process)
{
	return ((u64)gb_kuser_read_u32(GB_KUSD_BOOT_ID) << GB_PS_START_KEY_BOOT_SHIFT) |
	       F(process, L.eprocess_sequence_number, u64);
}

static ULONGLONG NTAPI ps_PsGetProcessStartKey(PEPROCESS process)
{
	return gb_ps_start_key(process);
}

static USHORT NTAPI ps_PsGetProcessMachine(PEPROCESS process)
{
	return F(process, L.eprocess_machine, u16);
}

static USHORT NTAPI ps_PsWow64GetProcessMachine(PEPROCESS process)
{
	u16 machine;

	if (!F(process, L.eprocess_wow64_process, PVOID))
		return GB_PS_MACHINE_AMD64;
	machine = F(process, L.eprocess_machine, u16);
	return machine ? machine : GB_PS_MACHINE_AMD64;
}

static UCHAR NTAPI ps_PsGetProcessProtection(PEPROCESS process)
{
	return F(process, L.eprocess_protection, u8);
}

static ULONG NTAPI ps_PsIsSystemProcess(PEPROCESS process)
{
	return (F(process, L.eprocess_flags3, u32) & GB_EPROCESS_FLAGS3_SYSTEM_PROCESS) ? 1U : 0U;
}

static ULONG NTAPI ps_PsGetThreadSessionId(PETHREAD thread)
{
	return gb_ps_process_session_id(gb_ps_thread_process(thread));
}

static ULONG NTAPI ps_PsGetThreadFreezeCount(PETHREAD thread)
{
	PEPROCESS p = gb_ps_thread_process(thread);
	u32 deep = (F(p, L.kprocess_flags, u32) >> GB_KPROCESS_DEEP_FREEZE_BIT) & 1;

	return deep + F(p, L.kprocess_freeze_count, u32);
}

static ULONG NTAPI ps_PsIsThreadImpersonating(PETHREAD thread)
{
	return (F(thread, L.ethread_cross_thread_flags, u32) >>
		GB_ETHREAD_CROSS_IMPERSONATING_BIT) & 1U;
}

/* ---- Kernel stack and priority ---- */

/* Linux kernel stacks are never swapped out; the count is kept for the API. */
static void NTAPI ps_PsReferenceKernelStack(PETHREAD thread)
{
	atomic_inc((atomic_t *)gb_ps_field(thread, L.ethread_kernel_stack_reference));
}

static void NTAPI ps_PsDereferenceKernelStack(PETHREAD thread)
{
	atomic_dec((atomic_t *)gb_ps_field(thread, L.ethread_kernel_stack_reference));
}

/* I/O priority boosting regions; Linux's I/O scheduler decides the boost. */
static void NTAPI ps_PsEnterPriorityRegion(void)
{
	PETHREAD t = gb_ps_current_thread();

	if (t)
		atomic_inc((atomic_t *)gb_ps_field(t, L.ethread_io_boost_count));
}

static void NTAPI ps_PsLeavePriorityRegion(void)
{
	PETHREAD t = gb_ps_current_thread();
	atomic_t *count;

	if (!t)
		return;
	count = (atomic_t *)gb_ps_field(t, L.ethread_io_boost_count);
	atomic_dec_if_positive(count);
}

static NTSTATUS NTAPI ps_PsAdjustWin32kPriorityFloor(PETHREAD thread, ULONG floor)
{
	if (floor > GB_PS_WIN32K_PRIORITY_FLOOR_MAX)
		return STATUS_INVALID_PARAMETER;
	WRITE_ONCE(F(thread, L.ethread_win32k_priority_floor, s8), (s8)floor);
	return STATUS_SUCCESS;
}

/*
 * Foreground/background/spinning priority of a process. The priority class
 * scheduling of Windows has no Linux counterpart here; the CFS scheduler
 * keeps deciding, so there is nothing to change.
 */
static void NTAPI ps_PsSetProcessPriorityByClass(PEPROCESS process, ULONG mode)
{
	(void)process;
	(void)mode;
}

/* ---- Jobs (no job objects exist yet, so processes carry none) ---- */

static PVOID NTAPI ps_PsGetProcessCommonJob(PEPROCESS a, PEPROCESS b)
{
	PVOID ja = F(a, L.eprocess_job, PVOID), jb = F(b, L.eprocess_job, PVOID);
	PVOID ra, rb;

	if (!ja || !jb)
		return NULL;
	ra = F(ja, L.ejob_root_job, PVOID);
	rb = F(jb, L.ejob_root_job, PVOID);
	return ra == rb ? ra : NULL;
}

static ULONG NTAPI ps_PsGetJobSessionId(PVOID job)
{
	u32 id = F(job, L.ejob_session_id, u32);

	return id > GB_EJOB_SESSION_ID_MAX ? GB_EJOB_SESSION_NONE : id;
}

static ULONG NTAPI ps_PsGetJobUIRestrictionsClass(PVOID job)
{
	return F(job, L.ejob_ui_restrictions_class, u32);
}

/* ---- Win32k system call filter (a process mitigation) ---- */

static ULONG NTAPI ps_PsGetWin32KFilterSet(void)
{
	PEPROCESS p = gb_ps_current_process();

	return p ? F(p, L.eprocess_win32k_filter_set, u32) : 0;
}

static BOOLEAN gb_ps_mitigation_bit(PEPROCESS p, int bit)
{
	return p ? (F(p, L.eprocess_mitigation_flags, u32) >> bit) & 1 : 0;
}

static ULONG NTAPI ps_PsIsWin32KFilterEnabledForProcess(PEPROCESS process)
{
	return gb_ps_mitigation_bit(process, GB_MITIGATION_WIN32K_FILTER_BIT);
}

static ULONG NTAPI ps_PsIsWin32KFilterEnabled(void)
{
	return gb_ps_mitigation_bit(gb_ps_current_process(), GB_MITIGATION_WIN32K_FILTER_BIT);
}

static ULONG NTAPI ps_PsIsWin32KFilterAuditEnabledForProcess(PEPROCESS process)
{
	return gb_ps_mitigation_bit(process, GB_MITIGATION_WIN32K_FILTER_AUDIT_BIT);
}

static ULONG NTAPI ps_PsIsWin32KFilterAuditEnabled(void)
{
	return gb_ps_mitigation_bit(gb_ps_current_process(),
				    GB_MITIGATION_WIN32K_FILTER_AUDIT_BIT);
}

/* ---- Extension hosts that are not present ---- */

/* Background Activity Moderator extension: none is registered. */
static NTSTATUS NTAPI ps_PsSetProcessesWindowState(ULONG state, PVOID data)
{
	(void)state;
	(void)data;
	return STATUS_NOT_IMPLEMENTED;
}

/* Energy estimation: processes carry no energy context, so there is nothing to account. */
static void NTAPI ps_PsUpdateComponentPower(PEPROCESS process, ULONG component, ULONG64 value)
{
	(void)process;
	(void)component;
	(void)value;
}

/* ---- Win32 callouts (win32k's process/thread hooks) ---- */

static PVOID gb_ps_win32_callouts;

PVOID gb_ps_get_win32_callouts(void)
{
	return READ_ONCE(gb_ps_win32_callouts);
}

static void NTAPI ps_PsEstablishWin32Callouts(PVOID callouts)
{
	if (cmpxchg(&gb_ps_win32_callouts, NULL, callouts) == NULL && callouts)
		pr_info("glassbone: PsEstablishWin32Callouts(%px)\n", callouts);
}

/* Windows bugchecks here (win32k is never unloaded); glassbone can unload it. */
static ULONG NTAPI ps_PsUnEstablishWin32Callouts(void)
{
	WRITE_ONCE(gb_ps_win32_callouts, NULL);
	return 1;
}

/* ---- Kernel TLS ---- */

static NTSTATUS NTAPI ps_PsTlsAlloc(PVOID callback, ULONG flags, PULONG index)
{
	if (flags || !index)
		return STATUS_INVALID_PARAMETER;
	return gb_ps_tls_alloc(callback, index);
}

static void gb_ps_tls_run_callback(PVOID callback, PVOID value)
{
	gb_win64_call_on_worker(callback, (const u64[]){ (u64)(uintptr_t)value }, 1);
}

static void NTAPI ps_PsTlsFree(ULONG index)
{
	gb_ps_tls_free(index, gb_ps_tls_run_callback);
}

static NTSTATUS NTAPI ps_PsTlsGetValue(ULONG index, PVOID *value)
{
	return gb_ps_tls_get(index, value);
}

static NTSTATUS NTAPI ps_PsTlsSetValue(ULONG index, PVOID value)
{
	return gb_ps_tls_set(index, value);
}

/* ---- Exports (PsJobType points at the real OB Job type in nt_ps.c) ---- */

static PVOID NTAPI ps_PsGetProcessJob(PEPROCESS process)
{
	return process ? F(process, L.eprocess_job, PVOID) : NULL;
}

/* Of the current process, 0 while it runs */
static u64 NTAPI ps_PsGetProcessExitTime(void)
{
	PEPROCESS process = gb_ps_current_process();

	return process ? F(process, L.eprocess_exit_time, u64) : 0;
}

/* A process that has ended has no memory any more. One that runs keeps it while somebody is attached to it. */
static NTSTATUS NTAPI ps_PsAcquireProcessExitSynchronization(PEPROCESS process)
{
	return F(process, L.eprocess_exit_time, u64) ? STATUS_PROCESS_IS_TERMINATING : STATUS_SUCCESS;
}

static BOOLEAN NTAPI ps_IoGetThreadHardErrorMode(void)
{
	return gb_ps_thread_shows_hard_errors();
}

static BOOLEAN NTAPI ps_IoSetThreadHardErrorMode(BOOLEAN shown)
{
	return gb_ps_thread_set_hard_errors(shown);
}

/* 32-bit programs get their APCs through wow64.dll, which knows a 32-bit routine by its form: negative and times four. */
static NTSTATUS NTAPI ps_PsWrapApcWow64Thread(PVOID *context, PVOID *routine)
{
	(void)context;
	if (gb_win_proc_peb32(gb_ps_current_process()))
		*routine = (PVOID)(uintptr_t)(-(u64)(uintptr_t)*routine << 2);
	return STATUS_SUCCESS;
}

static const struct nt_export_entry gb_ps_exports[] = {
	{ "PsGetProcessJob",                    (void *)ps_PsGetProcessJob },
	{ "PsGetProcessExitTime",               (void *)ps_PsGetProcessExitTime },
	{ "PsAcquireProcessExitSynchronization", (void *)ps_PsAcquireProcessExitSynchronization },
	{ "IoGetThreadHardErrorMode",           (void *)ps_IoGetThreadHardErrorMode },
	{ "IoSetThreadHardErrorMode",           (void *)ps_IoSetThreadHardErrorMode },
	{ "PsWrapApcWow64Thread",               (void *)ps_PsWrapApcWow64Thread },
	{ "PsGetCurrentThreadPreviousMode",     (void *)ps_PsGetCurrentThreadPreviousMode },
	{ "PsGetCurrentThreadWin32Thread",      (void *)ps_PsGetCurrentThreadWin32Thread },
	{ "PsGetCurrentThreadWin32ThreadAndEnterCriticalRegion",
	  (void *)ps_PsGetCurrentThreadWin32ThreadAndEnterCriticalRegion },
	{ "PsSetThreadWin32Thread",             (void *)ps_PsSetThreadWin32Thread },
	{ "PsGetCurrentProcessWin32Process",    (void *)ps_PsGetCurrentProcessWin32Process },
	{ "PsSetProcessWin32Process",           (void *)ps_PsSetProcessWin32Process },
	{ "PsGetProcessWin32WindowStation",     (void *)ps_PsGetProcessWin32WindowStation },
	{ "PsSetProcessWindowStation",          (void *)ps_PsSetProcessWindowStation },
	{ "PsGetProcessDxgProcess",             (void *)ps_PsGetProcessDxgProcess },
	{ "PsSetProcessDxgProcess",             (void *)ps_PsSetProcessDxgProcess },
	{ "PsGetProcessSequenceNumber",         (void *)ps_PsGetProcessSequenceNumber },
	{ "PsGetProcessStartKey",               (void *)ps_PsGetProcessStartKey },
	{ "PsGetProcessMachine",                (void *)ps_PsGetProcessMachine },
	{ "PsWow64GetProcessMachine",           (void *)ps_PsWow64GetProcessMachine },
	{ "PsGetProcessProtection",             (void *)ps_PsGetProcessProtection },
	{ "PsIsSystemProcess",                  (void *)ps_PsIsSystemProcess },
	{ "PsGetThreadSessionId",               (void *)ps_PsGetThreadSessionId },
	{ "PsGetThreadFreezeCount",             (void *)ps_PsGetThreadFreezeCount },
	{ "PsIsThreadImpersonating",            (void *)ps_PsIsThreadImpersonating },
	{ "PsReferenceKernelStack",             (void *)ps_PsReferenceKernelStack },
	{ "PsDereferenceKernelStack",           (void *)ps_PsDereferenceKernelStack },
	{ "PsEnterPriorityRegion",              (void *)ps_PsEnterPriorityRegion },
	{ "PsLeavePriorityRegion",              (void *)ps_PsLeavePriorityRegion },
	{ "PsAdjustWin32kPriorityFloor",        (void *)ps_PsAdjustWin32kPriorityFloor },
	{ "PsSetProcessPriorityByClass",        (void *)ps_PsSetProcessPriorityByClass },
	{ "PsGetProcessCommonJob",              (void *)ps_PsGetProcessCommonJob },
	{ "PsGetJobSessionId",                  (void *)ps_PsGetJobSessionId },
	{ "PsGetJobUIRestrictionsClass",        (void *)ps_PsGetJobUIRestrictionsClass },
	{ "PsJobType",                          (void *)&gb_ps_job_type },
	{ "PsGetWin32KFilterSet",               (void *)ps_PsGetWin32KFilterSet },
	{ "PsIsWin32KFilterEnabled",            (void *)ps_PsIsWin32KFilterEnabled },
	{ "PsIsWin32KFilterEnabledForProcess",  (void *)ps_PsIsWin32KFilterEnabledForProcess },
	{ "PsIsWin32KFilterAuditEnabled",       (void *)ps_PsIsWin32KFilterAuditEnabled },
	{ "PsIsWin32KFilterAuditEnabledForProcess",
	  (void *)ps_PsIsWin32KFilterAuditEnabledForProcess },
	{ "PsSetProcessesWindowState",          (void *)ps_PsSetProcessesWindowState },
	{ "PsUpdateComponentPower",             (void *)ps_PsUpdateComponentPower },
	{ "PsEstablishWin32Callouts",           (void *)ps_PsEstablishWin32Callouts },
	{ "PsUnEstablishWin32Callouts",         (void *)ps_PsUnEstablishWin32Callouts },
	{ "PsTlsAlloc",                         (void *)ps_PsTlsAlloc },
	{ "PsTlsFree",                          (void *)ps_PsTlsFree },
	{ "PsTlsGetValue",                      (void *)ps_PsTlsGetValue },
	{ "PsTlsSetValue",                      (void *)ps_PsTlsSetValue },
};

const struct gb_export_table gb_ps_export_table = GB_EXPORT_TABLE(gb_ps_exports);
