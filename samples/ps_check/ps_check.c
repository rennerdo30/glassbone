/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Checks Glassbone's thread and process objects from a real PE64 driver.
 *
 * Windows kernel code (win32k, dxgkrnl) reads _KTHREAD / _ETHREAD / _EPROCESS
 * fields directly. DriverEntry reads them at the offsets of ntkrnlmp.pdb for
 * Windows 11 build 26300 and compares them with what the Ps* routines report.
 * It prints one line per check and fails the load when a check fails.
 */
#include <stdint.h>
#include <stddef.h>

#include "../../kernel/nt_abi.h"

#define DECLSPEC_IMPORT __declspec(dllimport)

DECLSPEC_IMPORT ULONG NTAPI DbgPrint(const char *fmt, ...);
DECLSPEC_IMPORT PETHREAD NTAPI PsGetCurrentThread(void);
DECLSPEC_IMPORT PEPROCESS NTAPI PsGetCurrentProcess(void);
DECLSPEC_IMPORT HANDLE NTAPI PsGetCurrentThreadId(void);
DECLSPEC_IMPORT HANDLE NTAPI PsGetCurrentProcessId(void);
DECLSPEC_IMPORT HANDLE NTAPI PsGetThreadId(PETHREAD thread);
DECLSPEC_IMPORT HANDLE NTAPI PsGetProcessId(PEPROCESS process);
DECLSPEC_IMPORT PEPROCESS NTAPI PsGetThreadProcess(PETHREAD thread);
DECLSPEC_IMPORT BOOLEAN NTAPI PsIsSystemThread(PETHREAD thread);
DECLSPEC_IMPORT PVOID NTAPI PsGetThreadTeb(PETHREAD thread);
DECLSPEC_IMPORT NTSTATUS NTAPI PsGetThreadExitStatus(PETHREAD thread);
DECLSPEC_IMPORT NTSTATUS NTAPI PsLookupProcessByProcessId(HANDLE id, PEPROCESS *process);
DECLSPEC_IMPORT NTSTATUS NTAPI PsLookupThreadByThreadId(HANDLE id, PETHREAD *thread);
DECLSPEC_IMPORT NTSTATUS NTAPI PsCreateSystemThread(PHANDLE handle, ULONG access,
						   POBJECT_ATTRIBUTES attrs, HANDLE process,
						   PCLIENT_ID client_id, PKSTART_ROUTINE routine,
						   PVOID context);
DECLSPEC_IMPORT NTSTATUS NTAPI PsTerminateSystemThread(NTSTATUS status);
DECLSPEC_IMPORT NTSTATUS NTAPI ObReferenceObjectByHandle(HANDLE handle, ULONG access,
							PVOID type, KPROCESSOR_MODE mode,
							PVOID *object, PVOID info);
DECLSPEC_IMPORT LONG_PTR NTAPI ObfDereferenceObject(PVOID object);
DECLSPEC_IMPORT NTSTATUS NTAPI KeWaitForSingleObject(PVOID object, ULONG reason,
						    KPROCESSOR_MODE mode, BOOLEAN alertable,
						    PLARGE_INTEGER timeout);
DECLSPEC_IMPORT void NTAPI KeStackAttachProcess(PEPROCESS process, PKAPC_STATE state);
DECLSPEC_IMPORT void NTAPI KeUnstackDetachProcess(PKAPC_STATE state);
DECLSPEC_IMPORT NTSTATUS NTAPI ZwClose(HANDLE handle);
DECLSPEC_IMPORT NTSTATUS NTAPI KeDelayExecutionThread(KPROCESSOR_MODE mode, BOOLEAN alertable,
						     PLARGE_INTEGER interval);
DECLSPEC_IMPORT PEPROCESS PsInitialSystemProcess;

/* ntkrnlmp.pdb, Windows 11 build 26300 */
#define KTHREAD_HEADER_TYPE        0x000
#define KTHREAD_APC_STATE_PROCESS  0x0b8
#define KTHREAD_PROCESS            0x220
#define KTHREAD_PREVIOUS_MODE      0x232
#define ETHREAD_CID                0x508
#define EPROCESS_UNIQUE_PROCESS_ID 0x1d0
#define EPROCESS_IMAGE_FILE_NAME   0x338

#define THREAD_OBJECT_TYPE   6
#define PROCESS_OBJECT_TYPE  3
#define SYSTEM_PROCESS_ID    4
#define TEST_EXIT_STATUS     ((NTSTATUS)0x1234)
#define CURRENT_PROCESS      ((HANDLE)(intptr_t)-1)
#define WAIT_EXECUTIVE       0

#define FIELD(obj, off, type) (*(type *)((uint8_t *)(obj) + (off)))

/* KeGetCurrentThread() as the WDK inlines it */
static inline PETHREAD gs_current_thread(void)
{
	PETHREAD thread;

	__asm__ volatile("movq %%gs:0x188, %0" : "=r"(thread));
	return thread;
}

struct worker_report {
	PETHREAD  thread;
	PETHREAD  gs_thread;
	PEPROCESS process;
	HANDLE    process_id;
	BOOLEAN   system_thread;
	KPROCESSOR_MODE previous_mode;
};

static struct worker_report g_worker;
static int g_failures;

static void check(int ok, const char *what)
{
	DbgPrint("ps_check.sys: %s %s\n", ok ? "PASS" : "FAIL", what);
	if (!ok)
		g_failures++;
}

static void NTAPI Worker(PVOID context)
{
	struct worker_report *report = context;

	report->thread = PsGetCurrentThread();
	report->gs_thread = gs_current_thread();
	report->process = PsGetCurrentProcess();
	report->process_id = PsGetCurrentProcessId();
	report->system_thread = PsIsSystemThread(report->thread);
	report->previous_mode = FIELD(report->thread, KTHREAD_PREVIOUS_MODE, KPROCESSOR_MODE);
	PsTerminateSystemThread(TEST_EXIT_STATUS);
}

#define CANARY_RCX 0x1111111111111111ULL
#define CANARY_RDX 0x2222222222222222ULL

/* The loader rewrites gs:[0x188] / gs:[0x30] reads; check every register path. */
static void check_gs(void)
{
	uint64_t thread = (uint64_t)(uintptr_t)PsGetCurrentThread();
	uint64_t rcx = CANARY_RCX, rdx = CANARY_RDX, value = 0;
	unsigned char zero_flag = 0;

	__asm__ volatile("movq %%gs:0x188, %%rax\n\tmovq %%rax, %0" : "=m"(value) : : "rax");
	check(value == thread, "gs:[0x188] into rax");
	__asm__ volatile("cmp %%rcx, %%rcx\n\t"
			 "movq %%gs:0x188, %%rbx\n\t"
			 "sete %%al\n\t"
			 "movb %%al, %1\n\t"
			 "movq %%rbx, %0"
			 : "=m"(value), "=m"(zero_flag), "+c"(rcx), "+d"(rdx)
			 : : "rax", "rbx", "cc");
	check(value == thread, "gs:[0x188] into rbx");
	check(zero_flag == 1, "a gs read keeps the flags");
	check(rcx == CANARY_RCX && rdx == CANARY_RDX, "a gs read keeps the other registers");
	__asm__ volatile("movq %%gs:0x188, %%r11\n\tmovq %%r11, %0" : "=m"(value) : : "r11");
	check(value == thread, "gs:[0x188] into r11");
	__asm__ volatile("movq %%gs:0x188, %%r14\n\tmovq %%r14, %0" : "=m"(value) : : "r14");
	check(value == thread, "gs:[0x188] into r14");
	__asm__ volatile("movq %%gs:0x30, %%rdi\n\tmovq %%rdi, %0" : "=m"(value) : : "rdi");
	check(value == (uint64_t)(uintptr_t)PsGetThreadTeb((PETHREAD)(uintptr_t)thread),
	      "gs:[0x30] is the TEB");
}

/* 10 ms, relative (negative) in 100 ns units */
#define SLEEP_INTERVAL (-100000LL)
#define SLEEP_ROUNDS   20

/*
 * xmm6 is callee-saved in the Windows x64 ABI: it must survive calls that
 * sleep, while other tasks run SIMD code on the same CPU.
 */
static void check_fpu(void)
{
	static const uint64_t pattern[2] = { 0x0123456789abcdefULL, 0xfedcba9876543210ULL };
	uint64_t seen[2] = { 0, 0 };
	LARGE_INTEGER interval;
	int round, intact = 1;

	interval.QuadPart = SLEEP_INTERVAL;
	for (round = 0; round < SLEEP_ROUNDS; round++) {
		__asm__ volatile("movdqu %0, %%xmm6" : : "m"(pattern) : "xmm6");
		KeDelayExecutionThread(KernelMode, 0, &interval);
		__asm__ volatile("movdqu %%xmm6, %0" : "=m"(seen));
		if (seen[0] != pattern[0] || seen[1] != pattern[1])
			intact = 0;
	}
	check(intact, "xmm6 survives sleeps while other tasks use SIMD");
}

static void check_current(void)
{
	PETHREAD thread = PsGetCurrentThread();
	PEPROCESS process = PsGetCurrentProcess();
	CLIENT_ID *cid = &FIELD(thread, ETHREAD_CID, CLIENT_ID);
	PEPROCESS looked_up = NULL;
	PETHREAD looked_up_thread = NULL;
	PVOID by_handle = NULL;

	check(FIELD(thread, KTHREAD_HEADER_TYPE, UCHAR) == THREAD_OBJECT_TYPE,
	      "KTHREAD.Header.Type is ThreadObject");
	check(FIELD(process, KTHREAD_HEADER_TYPE, UCHAR) == PROCESS_OBJECT_TYPE,
	      "KPROCESS.Header.Type is ProcessObject");
	check(FIELD(thread, KTHREAD_PROCESS, PEPROCESS) == process, "KTHREAD.Process");
	check(FIELD(thread, KTHREAD_APC_STATE_PROCESS, PEPROCESS) == process,
	      "KTHREAD.ApcState.Process");
	check(PsGetThreadProcess(thread) == process, "PsGetThreadProcess");
	check(cid->UniqueThread == PsGetCurrentThreadId(), "ETHREAD.Cid.UniqueThread");
	check(cid->UniqueProcess == PsGetCurrentProcessId(), "ETHREAD.Cid.UniqueProcess");
	check(PsGetThreadId(thread) == PsGetCurrentThreadId(), "PsGetThreadId");
	check(FIELD(process, EPROCESS_UNIQUE_PROCESS_ID, HANDLE) == PsGetCurrentProcessId(),
	      "EPROCESS.UniqueProcessId");
	check(PsGetProcessId(process) == PsGetCurrentProcessId(), "PsGetProcessId");
	check(FIELD(thread, KTHREAD_PREVIOUS_MODE, KPROCESSOR_MODE) == UserMode,
	      "KTHREAD.PreviousMode of a user thread");
	check(!PsIsSystemThread(thread), "PsIsSystemThread of a user thread");
	DbgPrint("ps_check.sys: process %s pid %llu tid %llu\n",
		 &FIELD(process, EPROCESS_IMAGE_FILE_NAME, char),
		 (unsigned long long)(uintptr_t)PsGetCurrentProcessId(),
		 (unsigned long long)(uintptr_t)PsGetCurrentThreadId());

	check(PsLookupProcessByProcessId(PsGetCurrentProcessId(), &looked_up) == STATUS_SUCCESS &&
	      looked_up == process, "PsLookupProcessByProcessId");
	if (looked_up)
		ObfDereferenceObject(looked_up);
	check(PsLookupThreadByThreadId(PsGetCurrentThreadId(), &looked_up_thread) == STATUS_SUCCESS &&
	      looked_up_thread == thread, "PsLookupThreadByThreadId");
	if (looked_up_thread)
		ObfDereferenceObject(looked_up_thread);
	check(ObReferenceObjectByHandle(CURRENT_PROCESS, 0, NULL, KernelMode, &by_handle, NULL) ==
	      STATUS_SUCCESS && by_handle == process, "ObReferenceObjectByHandle(NtCurrentProcess)");
	if (by_handle)
		ObfDereferenceObject(by_handle);
}

static void check_system(void)
{
	PEPROCESS system = PsInitialSystemProcess;
	PEPROCESS looked_up = NULL;
	KAPC_STATE apc;

	check(PsGetProcessId(system) == (HANDLE)SYSTEM_PROCESS_ID, "System process id");
	check(PsLookupProcessByProcessId((HANDLE)SYSTEM_PROCESS_ID, &looked_up) == STATUS_SUCCESS &&
	      looked_up == system, "PsLookupProcessByProcessId(4)");
	if (looked_up)
		ObfDereferenceObject(looked_up);

	KeStackAttachProcess(system, &apc);
	check(PsGetCurrentProcess() == system, "KeStackAttachProcess switches PsGetCurrentProcess");
	KeUnstackDetachProcess(&apc);
	check(PsGetCurrentProcess() != system, "KeUnstackDetachProcess restores it");
}

static void check_system_thread(void)
{
	HANDLE handle = NULL;
	CLIENT_ID cid = { 0 };
	PVOID thread = NULL;
	NTSTATUS status;

	status = PsCreateSystemThread(&handle, 0, NULL, NULL, &cid, Worker, &g_worker);
	check(status == STATUS_SUCCESS, "PsCreateSystemThread");
	if (status != STATUS_SUCCESS)
		return;
	status = ObReferenceObjectByHandle(handle, 0, NULL, KernelMode, &thread, NULL);
	check(status == STATUS_SUCCESS, "ObReferenceObjectByHandle(thread)");
	if (status == STATUS_SUCCESS) {
		check(KeWaitForSingleObject(thread, WAIT_EXECUTIVE, KernelMode, 0, NULL) ==
		      STATUS_SUCCESS, "KeWaitForSingleObject(thread)");
		check(g_worker.thread == thread, "the thread object is the thread's PsGetCurrentThread");
		check(g_worker.gs_thread == thread, "gs:[0x188] in a system thread");
		check(PsGetThreadExitStatus(thread) == TEST_EXIT_STATUS, "PsGetThreadExitStatus");
		check(cid.UniqueThread == PsGetThreadId(thread), "CLIENT_ID.UniqueThread");
		ObfDereferenceObject(thread);
	}
	check(g_worker.process == PsInitialSystemProcess, "system threads run in System");
	check(g_worker.process_id == (HANDLE)SYSTEM_PROCESS_ID, "system thread process id");
	check(cid.UniqueProcess == (HANDLE)SYSTEM_PROCESS_ID, "CLIENT_ID.UniqueProcess");
	check(g_worker.system_thread, "PsIsSystemThread of a system thread");
	check(g_worker.previous_mode == KernelMode, "KTHREAD.PreviousMode of a system thread");
	ZwClose(handle);
}

static void NTAPI PsCheckUnload(PDRIVER_OBJECT drv_obj)
{
	(void)drv_obj;
}

NTSTATUS NTAPI DriverEntry(PDRIVER_OBJECT drv_obj, PUNICODE_STRING reg_path)
{
	(void)reg_path;

	drv_obj->DriverUnload = PsCheckUnload;
	check_current();
	check_gs();
	check_fpu();
	check_system();
	check_system_thread();
	DbgPrint("ps_check.sys: %d failures\n", g_failures);
	return g_failures ? STATUS_UNSUCCESSFUL : STATUS_SUCCESS;
}
