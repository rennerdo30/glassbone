/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * NT system services of the glassbone kernel, called by name from gbexec
 * (docs/KERNEL.md). Each service takes the caller's arguments as passed to
 * the system call; pointers are user-mode pointers of the calling process.
 */
#ifndef _GLASSBONE_NT_SERVICES_H
#define _GLASSBONE_NT_SERVICES_H

#include <linux/ktime.h>
#include <linux/types.h>
#include "nt_abi.h"

struct gb_service_lookup;

/*
 * Linux takes a thread out of a wait to handle a signal, or to stop it before the computer sleeps, and makes the call
 * again after that. The program must not notice, so the thread keeps what the service had done until then. Services
 * return STATUS_KERNEL_APC for such an end of a wait. All of this does nothing for callers in the kernel.
 */
struct gb_service_memory {
	u32 service;
	bool interrupted; /* the call will come again */
	bool again;       /* this is it */
	bool step_over;
	ktime_t until;    /* the end of a relative timeout */
	void *held;
	void (*drop)(void *held);
};
/* Makes a relative timeout from before the interruption what is left of it */
void gb_service_time_left(s64 *timeout);
/* For the part of a service that must not happen twice: whether it has happened, and that it has now */
bool gb_service_step_is_over(void);
void gb_service_step_over(void);
/* Keeps @held for the next call, false when none will come. @drop is for a thread that does not come back for it. */
bool gb_service_hold(void *held, void (*drop)(void *held));
void *gb_service_held(void);

struct gb_service_call;
struct gb_user_apc;

int gb_service_lookup_ioctl(struct gb_service_lookup *req);
int gb_service_call_ioctl(struct gb_service_call *req);
int gb_user_apc_ioctl(struct gb_user_apc *req);

#define GB_SERVICE_ARGS 11U
/* -1: there is none of this name */
int gb_service_index(const char *name);
/* For a caller in the kernel, see nt_zw.c. @args: GB_SERVICE_ARGS of them */
NTSTATUS gb_service_run(int index, const u64 *args);

/* Object manager (nt_ob.c) */
NTSTATUS gb_svc_NtClose(const u64 *a);
NTSTATUS gb_svc_NtWaitForMultipleObjects32(const u64 *a);
NTSTATUS gb_svc_NtSetTimerEx(const u64 *a);
NTSTATUS gb_svc_NtQueryMultipleValueKey(const u64 *a);
NTSTATUS gb_svc_NtSetInformationKey(const u64 *a);
NTSTATUS gb_svc_NtFlushVirtualMemory(const u64 *a);
NTSTATUS gb_svc_NtQueryInformationByName(const u64 *a);
NTSTATUS gb_svc_NtCreateDirectoryObject(const u64 *a);
NTSTATUS gb_svc_NtCreateDirectoryObjectEx(const u64 *a);
NTSTATUS gb_svc_NtOpenDirectoryObject(const u64 *a);
NTSTATUS gb_svc_NtQueryDirectoryObject(const u64 *a);
NTSTATUS gb_svc_NtCreateSymbolicLinkObject(const u64 *a);
NTSTATUS gb_svc_NtOpenSymbolicLinkObject(const u64 *a);
NTSTATUS gb_svc_NtMakeTemporaryObject(const u64 *a);
NTSTATUS gb_svc_NtMakePermanentObject(const u64 *a);
NTSTATUS gb_svc_NtQuerySymbolicLinkObject(const u64 *a);
NTSTATUS gb_svc_NtQueryObject(const u64 *a);
NTSTATUS gb_svc_NtCompareObjects(const u64 *a);
NTSTATUS gb_svc_NtFreeVirtualMemory(const u64 *a);
NTSTATUS gb_svc_NtProtectVirtualMemory(const u64 *a);
NTSTATUS gb_svc_NtAllocateVirtualMemory(const u64 *a);
NTSTATUS gb_svc_NtDuplicateObject(const u64 *a);
NTSTATUS gb_svc_NtSuspendThread(const u64 *a);
NTSTATUS gb_svc_NtResumeThread(const u64 *a);
NTSTATUS gb_svc_NtQueueApcThread(const u64 *a);
NTSTATUS gb_svc_NtQueueApcThreadEx(const u64 *a);
NTSTATUS gb_svc_NtQueueApcThreadEx2(const u64 *a);
NTSTATUS gb_svc_NtTestAlert(const u64 *a);
NTSTATUS gb_svc_NtRaiseHardError(const u64 *a);
NTSTATUS gb_svc_NtSetSystemInformation(const u64 *a);
NTSTATUS gb_svc_NtInitializeRegistry(const u64 *a);
NTSTATUS gb_svc_NtSetInformationObject(const u64 *a);
NTSTATUS gb_svc_NtAllocateReserveObject(const u64 *a);
NTSTATUS gb_svc_NtOpenSession(const u64 *a);
NTSTATUS gb_svc_NtNotifyChangeSession(const u64 *a);
NTSTATUS gb_svc_NtOpenPartition(const u64 *a);
NTSTATUS gb_svc_NtCreatePartition(const u64 *a);
NTSTATUS gb_svc_NtManagePartition(const u64 *a);
NTSTATUS gb_svc_NtCreatePrivateNamespace(const u64 *a);
NTSTATUS gb_svc_NtOpenPrivateNamespace(const u64 *a);
NTSTATUS gb_svc_NtDeletePrivateNamespace(const u64 *a);

/* Configuration manager (nt_cm.c) */
NTSTATUS gb_svc_NtOpenKey(const u64 *a);
NTSTATUS gb_svc_NtOpenKeyEx(const u64 *a);
NTSTATUS gb_svc_NtQueryKey(const u64 *a);
NTSTATUS gb_svc_NtEnumerateKey(const u64 *a);
NTSTATUS gb_svc_NtQueryValueKey(const u64 *a);
NTSTATUS gb_svc_NtEnumerateValueKey(const u64 *a);
NTSTATUS gb_svc_NtCreateKey(const u64 *a);
NTSTATUS gb_svc_NtSetValueKey(const u64 *a);
NTSTATUS gb_svc_NtDeleteValueKey(const u64 *a);
NTSTATUS gb_svc_NtDeleteKey(const u64 *a);
NTSTATUS gb_svc_NtFlushKey(const u64 *a);
NTSTATUS gb_svc_NtRenameKey(const u64 *a);
NTSTATUS gb_svc_NtLoadKey(const u64 *a);
NTSTATUS gb_svc_NtLoadKey2(const u64 *a);
NTSTATUS gb_svc_NtLoadKeyEx(const u64 *a);
NTSTATUS gb_svc_NtSaveKey(const u64 *a);
NTSTATUS gb_svc_NtSaveKeyEx(const u64 *a);
NTSTATUS gb_svc_NtLoadKey3(const u64 *a);
NTSTATUS gb_svc_NtUnloadKey(const u64 *a);
NTSTATUS gb_svc_NtUnloadKey2(const u64 *a);
NTSTATUS gb_svc_NtUnloadKeyEx(const u64 *a);
NTSTATUS gb_svc_NtCreateTransaction(const u64 *a);
NTSTATUS gb_svc_NtOpenTransaction(const u64 *a);
NTSTATUS gb_svc_NtCommitTransaction(const u64 *a);
NTSTATUS gb_svc_NtRollbackTransaction(const u64 *a);
NTSTATUS gb_svc_NtQueryInformationTransaction(const u64 *a);
NTSTATUS gb_svc_NtSetInformationTransaction(const u64 *a);
NTSTATUS gb_svc_NtCreateRegistryTransaction(const u64 *a);
NTSTATUS gb_svc_NtOpenRegistryTransaction(const u64 *a);
NTSTATUS gb_svc_NtCommitRegistryTransaction(const u64 *a);
NTSTATUS gb_svc_NtRollbackRegistryTransaction(const u64 *a);
NTSTATUS gb_svc_NtOpenKeyTransacted(const u64 *a);
NTSTATUS gb_svc_NtOpenKeyTransactedEx(const u64 *a);
NTSTATUS gb_svc_NtCreateKeyTransacted(const u64 *a);

/* Dispatcher objects and waits (nt_ke_obj.c) */
NTSTATUS gb_svc_NtCreateEvent(const u64 *a);
NTSTATUS gb_svc_NtOpenEvent(const u64 *a);
NTSTATUS gb_svc_NtSetEvent(const u64 *a);
NTSTATUS gb_svc_NtResetEvent(const u64 *a);
NTSTATUS gb_svc_NtClearEvent(const u64 *a);
NTSTATUS gb_svc_NtPulseEvent(const u64 *a);
NTSTATUS gb_svc_NtQueryEvent(const u64 *a);
NTSTATUS gb_svc_NtCreateMutant(const u64 *a);
NTSTATUS gb_svc_NtOpenMutant(const u64 *a);
NTSTATUS gb_svc_NtReleaseMutant(const u64 *a);
NTSTATUS gb_svc_NtQueryMutant(const u64 *a);
NTSTATUS gb_svc_NtCreateSemaphore(const u64 *a);
NTSTATUS gb_svc_NtOpenSemaphore(const u64 *a);
NTSTATUS gb_svc_NtReleaseSemaphore(const u64 *a);
NTSTATUS gb_svc_NtQuerySemaphore(const u64 *a);
NTSTATUS gb_svc_NtCreateTimer(const u64 *a);
NTSTATUS gb_svc_NtCreateTimer2(const u64 *a);
NTSTATUS gb_svc_NtCreateIRTimer(const u64 *a);
NTSTATUS gb_svc_NtOpenTimer(const u64 *a);
NTSTATUS gb_svc_NtSetTimer(const u64 *a);
NTSTATUS gb_svc_NtSetTimer2(const u64 *a);
NTSTATUS gb_svc_NtSetIRTimer(const u64 *a);
NTSTATUS gb_svc_NtCancelTimer(const u64 *a);
NTSTATUS gb_svc_NtCancelTimer2(const u64 *a);
NTSTATUS gb_svc_NtQueryTimer(const u64 *a);
NTSTATUS gb_svc_NtWaitForSingleObject(const u64 *a);
NTSTATUS gb_svc_NtWaitForMultipleObjects(const u64 *a);
NTSTATUS gb_svc_NtSignalAndWaitForSingleObject(const u64 *a);
NTSTATUS gb_svc_NtDelayExecution(const u64 *a);
NTSTATUS gb_svc_NtWaitForAlertByThreadId(const u64 *a);
NTSTATUS gb_svc_NtAlertThreadByThreadId(const u64 *a);
NTSTATUS gb_svc_NtAlertMultipleThreadByThreadId(const u64 *a);

/* Event tracing (nt_etw.c) */
NTSTATUS gb_svc_NtTraceControl(const u64 *a);
NTSTATUS gb_svc_NtTraceEvent(const u64 *a);

/* Power manager (nt_power.c) */
NTSTATUS gb_svc_NtPowerInformation(const u64 *a);

/* Plug and Play (driver_host.c) */
NTSTATUS gb_svc_NtSerializeBoot(const u64 *a);

/* Languages and regions (nt_locale.c) */
NTSTATUS gb_svc_NtQueryDefaultLocale(const u64 *a);
NTSTATUS gb_svc_NtQueryDefaultUILanguage(const u64 *a);
NTSTATUS gb_svc_NtQueryInstallUILanguage(const u64 *a);

/* License values (nt_license.c) */
NTSTATUS gb_svc_NtQueryLicenseValue(const u64 *a);
void gb_license_exit(void);

/* Security and tokens (nt_se.c) */
NTSTATUS gb_svc_NtAllocateLocallyUniqueId(const u64 *a);
NTSTATUS gb_svc_NtOpenProcessToken(const u64 *a);
NTSTATUS gb_svc_NtOpenProcessTokenEx(const u64 *a);
NTSTATUS gb_svc_NtOpenThreadToken(const u64 *a);
NTSTATUS gb_svc_NtOpenThreadTokenEx(const u64 *a);
NTSTATUS gb_svc_NtDuplicateToken(const u64 *a);
NTSTATUS gb_svc_NtCreateToken(const u64 *a);
NTSTATUS gb_svc_NtCreateTokenEx(const u64 *a);
NTSTATUS gb_svc_NtCreateLowBoxToken(const u64 *a);
NTSTATUS gb_svc_NtFilterToken(const u64 *a);
NTSTATUS gb_svc_NtQueryInformationToken(const u64 *a);
NTSTATUS gb_svc_NtSetInformationToken(const u64 *a);
NTSTATUS gb_svc_NtAdjustPrivilegesToken(const u64 *a);
NTSTATUS gb_svc_NtAdjustGroupsToken(const u64 *a);
NTSTATUS gb_svc_NtPrivilegeCheck(const u64 *a);
NTSTATUS gb_svc_NtCompareTokens(const u64 *a);
NTSTATUS gb_svc_NtAccessCheck(const u64 *a);
NTSTATUS gb_svc_NtAccessCheckByType(const u64 *a);
NTSTATUS gb_svc_NtAccessCheckAndAuditAlarm(const u64 *a);
NTSTATUS gb_svc_NtAccessCheckByTypeAndAuditAlarm(const u64 *a);
NTSTATUS gb_svc_NtAccessCheckByTypeResultList(const u64 *a);
NTSTATUS gb_svc_NtAccessCheckByTypeResultListAndAuditAlarm(const u64 *a);
NTSTATUS gb_svc_NtAccessCheckByTypeResultListAndAuditAlarmByHandle(const u64 *a);
NTSTATUS gb_svc_NtPrivilegedServiceAuditAlarm(const u64 *a);
NTSTATUS gb_svc_NtQuerySecurityAttributesToken(const u64 *a);
NTSTATUS gb_svc_NtImpersonateAnonymousToken(const u64 *a);
NTSTATUS gb_svc_NtQuerySecurityObject(const u64 *a);
NTSTATUS gb_svc_NtSetSecurityObject(const u64 *a);
NTSTATUS gb_svc_NtAllocateUuids(const u64 *a);
NTSTATUS gb_svc_NtSetUuidSeed(const u64 *a);

/* Processes and threads (nt_ps_svc.c) */
NTSTATUS gb_svc_NtOpenProcess(const u64 *a);
NTSTATUS gb_svc_NtOpenThread(const u64 *a);
NTSTATUS gb_svc_NtCreateThreadEx(const u64 *a);
NTSTATUS gb_svc_NtTerminateProcess(u64 *a);
NTSTATUS gb_svc_NtTerminateThread(u64 *a);
NTSTATUS gb_svc_NtQueryInformationProcess(const u64 *a);
NTSTATUS gb_svc_NtSetInformationProcess(const u64 *a);
NTSTATUS gb_svc_NtQueryInformationThread(const u64 *a);
NTSTATUS gb_svc_NtSetInformationThread(const u64 *a);
NTSTATUS gb_svc_NtGetNextProcess(const u64 *a);
NTSTATUS gb_svc_NtGetNextThread(const u64 *a);
NTSTATUS gb_svc_NtReadVirtualMemory(const u64 *a);
NTSTATUS gb_svc_NtWriteVirtualMemory(const u64 *a);
NTSTATUS gb_svc_NtRegisterThreadTerminatePort(const u64 *a);
NTSTATUS gb_svc_NtCreateThreadStateChange(const u64 *a);
NTSTATUS gb_svc_NtChangeThreadState(const u64 *a);
NTSTATUS gb_svc_NtCreateProcessStateChange(const u64 *a);
NTSTATUS gb_svc_NtChangeProcessState(const u64 *a);
NTSTATUS gb_svc_NtCreateJobObject(const u64 *a);
NTSTATUS gb_svc_NtOpenJobObject(const u64 *a);
NTSTATUS gb_svc_NtAssignProcessToJobObject(const u64 *a);
NTSTATUS gb_svc_NtTerminateJobObject(const u64 *a);
NTSTATUS gb_svc_NtIsProcessInJob(const u64 *a);
NTSTATUS gb_svc_NtApphelpCacheControl(const u64 *a);
NTSTATUS gb_svc_NtQueryInformationJobObject(const u64 *a);
NTSTATUS gb_svc_NtSetInformationJobObject(const u64 *a);

/* Windows Notification Facility (nt_wnf.c) */
NTSTATUS gb_svc_NtCreateWnfStateName(const u64 *a);
NTSTATUS gb_svc_NtDeleteWnfStateName(const u64 *a);
NTSTATUS gb_svc_NtQueryWnfStateData(const u64 *a);
NTSTATUS gb_svc_NtUpdateWnfStateData(const u64 *a);
NTSTATUS gb_svc_NtDeleteWnfStateData(const u64 *a);
NTSTATUS gb_svc_NtQueryWnfStateNameInformation(const u64 *a);
NTSTATUS gb_svc_NtSubscribeWnfStateChange(const u64 *a);
NTSTATUS gb_svc_NtUnsubscribeWnfStateChange(const u64 *a);
NTSTATUS gb_svc_NtSetWnfProcessNotificationEvent(const u64 *a);
NTSTATUS gb_svc_NtGetCompleteWnfStateSubscription(const u64 *a);

/* I/O completion ports, wait completion packets, and worker factories (nt_iocp.c) */
NTSTATUS gb_svc_NtCreateIoCompletion(const u64 *a);
NTSTATUS gb_svc_NtSetIoCompletion(const u64 *a);
NTSTATUS gb_svc_NtSetIoCompletionEx(const u64 *a);
NTSTATUS gb_svc_NtRemoveIoCompletion(const u64 *a);
NTSTATUS gb_svc_NtRemoveIoCompletionEx(const u64 *a);
NTSTATUS gb_svc_NtQueryIoCompletion(const u64 *a);
NTSTATUS gb_svc_NtCreateWaitCompletionPacket(const u64 *a);
NTSTATUS gb_svc_NtAssociateWaitCompletionPacket(const u64 *a);
NTSTATUS gb_svc_NtCancelWaitCompletionPacket(const u64 *a);
NTSTATUS gb_svc_NtCreateWorkerFactory(const u64 *a);
NTSTATUS gb_svc_NtReleaseWorkerFactoryWorker(const u64 *a);
NTSTATUS gb_svc_NtShutdownWorkerFactory(const u64 *a);
NTSTATUS gb_svc_NtQueryInformationWorkerFactory(const u64 *a);
NTSTATUS gb_svc_NtSetInformationWorkerFactory(const u64 *a);
NTSTATUS gb_svc_NtWorkerFactoryWorkerReady(const u64 *a);
NTSTATUS gb_svc_NtWaitForWorkViaWorkerFactory(const u64 *a);

/* ALPC ports and cross-process messaging (nt_alpc.c) */
NTSTATUS gb_svc_NtAlpcCreatePort(const u64 *a);
NTSTATUS gb_svc_NtCreatePort(const u64 *a);
NTSTATUS gb_svc_NtAlpcConnectPort(const u64 *a);
NTSTATUS gb_svc_NtAlpcConnectPortEx(const u64 *a);
NTSTATUS gb_svc_NtAlpcAcceptConnectPort(const u64 *a);
NTSTATUS gb_svc_NtAlpcSendWaitReceivePort(const u64 *a);
NTSTATUS gb_svc_NtAlpcSetInformation(const u64 *a);
NTSTATUS gb_svc_NtAlpcQueryInformation(const u64 *a);
NTSTATUS gb_svc_NtAlpcQueryInformationMessage(const u64 *a);
NTSTATUS gb_svc_NtAlpcDisconnectPort(const u64 *a);
NTSTATUS gb_svc_NtAlpcCreatePortSection(const u64 *a);
NTSTATUS gb_svc_NtAlpcDeletePortSection(const u64 *a);
NTSTATUS gb_svc_NtAlpcCreateSectionView(const u64 *a);
NTSTATUS gb_svc_NtAlpcDeleteSectionView(const u64 *a);
NTSTATUS gb_svc_NtAlpcCreateSecurityContext(const u64 *a);
NTSTATUS gb_svc_NtAlpcDeleteSecurityContext(const u64 *a);
NTSTATUS gb_svc_NtAlpcRevokeSecurityContext(const u64 *a);
NTSTATUS gb_svc_NtAlpcCreateResourceReserve(const u64 *a);
NTSTATUS gb_svc_NtAlpcDeleteResourceReserve(const u64 *a);
NTSTATUS gb_svc_NtAlpcCancelMessage(const u64 *a);
NTSTATUS gb_svc_NtAlpcOpenSenderProcess(const u64 *a);
NTSTATUS gb_svc_NtAlpcOpenSenderThread(const u64 *a);
NTSTATUS gb_svc_NtAlpcImpersonateClientOfPort(const u64 *a);
NTSTATUS gb_svc_NtImpersonateThread(const u64 *a);
NTSTATUS gb_svc_NtConnectPort(const u64 *a);
NTSTATUS gb_svc_NtSecureConnectPort(const u64 *a);
NTSTATUS gb_svc_NtListenPort(const u64 *a);
NTSTATUS gb_svc_NtAcceptConnectPort(const u64 *a);
NTSTATUS gb_svc_NtCompleteConnectPort(const u64 *a);
NTSTATUS gb_svc_NtRequestPort(const u64 *a);
NTSTATUS gb_svc_NtReplyPort(const u64 *a);
NTSTATUS gb_svc_NtImpersonateClientOfPort(const u64 *a);
NTSTATUS gb_svc_NtReadRequestData(const u64 *a);
NTSTATUS gb_svc_NtQueryInformationPort(const u64 *a);
NTSTATUS gb_svc_NtRequestWaitReplyPort(const u64 *a);
NTSTATUS gb_svc_NtReplyWaitReceivePort(const u64 *a);
NTSTATUS gb_svc_NtReplyWaitReceivePortEx(const u64 *a);
NTSTATUS gb_svc_NtSetDefaultHardErrorPort(const u64 *a);

/* Sections and mapped views (nt_section.c) */
NTSTATUS gb_svc_NtCreateSection(const u64 *a);
NTSTATUS gb_svc_NtCreateSectionEx(const u64 *a);
NTSTATUS gb_svc_NtOpenSection(const u64 *a);
NTSTATUS gb_svc_NtMapViewOfSection(const u64 *a);
NTSTATUS gb_svc_NtMapViewOfSectionEx(const u64 *a);
NTSTATUS gb_svc_NtUnmapViewOfSection(const u64 *a);
NTSTATUS gb_svc_NtUnmapViewOfSectionEx(const u64 *a);
NTSTATUS gb_svc_NtQuerySection(const u64 *a);
NTSTATUS gb_svc_NtExtendSection(const u64 *a);
NTSTATUS gb_svc_NtAreMappedFilesTheSame(const u64 *a);
NTSTATUS gb_svc_NtQueryVirtualMemory(const u64 *a);

/* Files and I/O (nt_file.c) */
NTSTATUS gb_svc_NtCreateFile(const u64 *a);
NTSTATUS gb_svc_NtOpenFile(const u64 *a);
NTSTATUS gb_svc_NtReadFile(const u64 *a);
NTSTATUS gb_svc_NtWriteFile(const u64 *a);
NTSTATUS gb_svc_NtAddAtom(const u64 *a);
NTSTATUS gb_svc_NtAddAtomEx(const u64 *a);
NTSTATUS gb_svc_NtFindAtom(const u64 *a);
NTSTATUS gb_svc_NtDeleteAtom(const u64 *a);
NTSTATUS gb_svc_NtQueryInformationAtom(const u64 *a);
NTSTATUS gb_svc_NtReadFileScatter(const u64 *a);
NTSTATUS gb_svc_NtWriteFileGather(const u64 *a);
NTSTATUS gb_svc_NtCreatePagingFile(const u64 *a);
NTSTATUS gb_svc_NtCopyFileChunk(const u64 *a);
NTSTATUS gb_svc_NtCreateNamedPipeFile(const u64 *a);
NTSTATUS gb_svc_NtQueryVolumeInformationFile(const u64 *a);
NTSTATUS gb_svc_NtQueryInformationFile(const u64 *a);
NTSTATUS gb_svc_NtSetInformationFile(const u64 *a);
NTSTATUS gb_svc_NtFlushBuffersFile(const u64 *a);
NTSTATUS gb_svc_NtFlushBuffersFileEx(const u64 *a);
NTSTATUS gb_svc_NtQueryDirectoryFile(const u64 *a);
NTSTATUS gb_svc_NtQueryDirectoryFileEx(const u64 *a);
NTSTATUS gb_svc_NtQueryAttributesFile(const u64 *a);
NTSTATUS gb_svc_NtQueryFullAttributesFile(const u64 *a);
NTSTATUS gb_svc_NtDeleteFile(const u64 *a);
NTSTATUS gb_svc_NtDeviceIoControlFile(const u64 *a);
NTSTATUS gb_svc_NtFsControlFile(const u64 *a);
NTSTATUS gb_svc_NtLockFile(const u64 *a);
NTSTATUS gb_svc_NtGetCachedSigningLevel(const u64 *a);
NTSTATUS gb_svc_NtSetCachedSigningLevel(const u64 *a);
NTSTATUS gb_svc_NtPrivilegeObjectAuditAlarm(const u64 *a);
NTSTATUS gb_svc_NtQuerySystemEnvironmentValueEx(const u64 *a);
NTSTATUS gb_svc_NtSetSystemEnvironmentValueEx(const u64 *a);
NTSTATUS gb_svc_NtEnumerateSystemEnvironmentValuesEx(const u64 *a);
NTSTATUS gb_svc_no_boot_entries(const u64 *a);
NTSTATUS gb_svc_NtQueryBootOptions(const u64 *a);
NTSTATUS gb_svc_change_of_boot_entries(const u64 *a);
NTSTATUS gb_svc_NtDisplayString(const u64 *a);
NTSTATUS gb_svc_NtNotifyChangeDirectoryFile(const u64 *a);
NTSTATUS gb_svc_NtNotifyChangeDirectoryFileEx(const u64 *a);
NTSTATUS gb_svc_NtUnlockFile(const u64 *a);
NTSTATUS gb_svc_NtCancelIoFile(const u64 *a);
NTSTATUS gb_svc_NtCancelIoFileEx(const u64 *a);
NTSTATUS gb_svc_NtCancelSynchronousIoFile(const u64 *a);

#endif /* _GLASSBONE_NT_SERVICES_H */
