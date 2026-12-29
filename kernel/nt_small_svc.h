/* SPDX-License-Identifier: GPL-2.0-only */
/* System services with little behind them (nt_small_svc.c) */
#ifndef _GLASSBONE_NT_SMALL_SVC_H
#define _GLASSBONE_NT_SMALL_SVC_H

#include "nt_abi.h"

int gb_small_services_init(void);
/* What programs have asked for, in units of 100 ns */
u32 gb_timer_resolution(void);
/* Threads can wait for it: there is a KEVENT at its start. */
bool gb_is_debug_object(PVOID object);

NTSTATUS gb_svc_NtQueryTimerResolution(const u64 *a);
NTSTATUS gb_svc_NtSetTimerResolution(const u64 *a);
NTSTATUS gb_svc_NtQueryPerformanceCounter(const u64 *a);
NTSTATUS gb_svc_NtYieldExecution(const u64 *a);
NTSTATUS gb_svc_NtSetThreadExecutionState(const u64 *a);
NTSTATUS gb_svc_NtIsUILanguageComitted(const u64 *a);
NTSTATUS gb_svc_NtFlushInstallUILanguage(const u64 *a);
NTSTATUS gb_svc_NtGetMUIRegistryInfo(const u64 *a);
NTSTATUS gb_svc_NtQueryDebugFilterState(const u64 *a);
NTSTATUS gb_svc_NtSetDebugFilterState(const u64 *a);
NTSTATUS gb_svc_NtLockVirtualMemory(const u64 *a);
NTSTATUS gb_svc_NtUnlockVirtualMemory(const u64 *a);
NTSTATUS gb_svc_NtFlushInstructionCache(const u64 *a);
NTSTATUS gb_svc_NtSetInformationVirtualMemory(const u64 *a);
NTSTATUS gb_svc_NtQuerySecurityPolicy(const u64 *a);
NTSTATUS gb_svc_NtManageHotPatch(const u64 *a);
NTSTATUS gb_svc_NtCloseObjectAuditAlarm(const u64 *a);
NTSTATUS gb_svc_NtOpenObjectAuditAlarm(const u64 *a);
NTSTATUS gb_svc_NtCreateKeyedEvent(const u64 *a);
NTSTATUS gb_svc_NtOpenKeyedEvent(const u64 *a);
NTSTATUS gb_svc_NtWaitForKeyedEvent(const u64 *a);
NTSTATUS gb_svc_NtReleaseKeyedEvent(const u64 *a);
NTSTATUS gb_svc_NtCreateDebugObject(const u64 *a);
NTSTATUS gb_svc_NtSetInformationDebugObject(const u64 *a);
NTSTATUS gb_svc_NtWaitForDebugEvent(const u64 *a);
NTSTATUS gb_svc_NtRemoveProcessDebug(const u64 *a);

#endif
