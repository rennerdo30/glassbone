// SPDX-License-Identifier: GPL-2.0-only
/*
 * The kernel's system service table, by name (docs/KERNEL.md). gbexec maps
 * the system call numbers of the image's ntdll to these entries once and
 * forwards the calls; the service runs in the calling thread with the
 * caller's user-mode pointers.
 */
#include <linux/kernel.h>
#include <linux/string.h>

#include "nt_driver_load.h"
#include "nt_services.h"
#include "nt_cm.h"
#include "nt_file.h"
#include "nt_pause.h"
#include "nt_ps.h"
#include "nt_system_info.h"
#include "../include/glassbone_uapi.h"

struct gb_service {
	const char *name;
	NTSTATUS  (*fn)(const u64 *args);
	NTSTATUS  (*terminate)(u64 *args);
	bool file_io; /* on a file, with a status block that may be written after the call */
};

static const struct gb_service gb_services[] = {
	{ "NtCreateDirectoryObject",    gb_svc_NtCreateDirectoryObject },
	{ "NtCreateDirectoryObjectEx",  gb_svc_NtCreateDirectoryObjectEx },
	{ "NtOpenDirectoryObject",      gb_svc_NtOpenDirectoryObject },
	{ "NtQueryDirectoryObject",     gb_svc_NtQueryDirectoryObject },
	{ "NtCreateSymbolicLinkObject", gb_svc_NtCreateSymbolicLinkObject },
	{ "NtOpenSymbolicLinkObject",   gb_svc_NtOpenSymbolicLinkObject },
	{ "NtQuerySymbolicLinkObject",  gb_svc_NtQuerySymbolicLinkObject },
	{ "NtQueryObject",              gb_svc_NtQueryObject },
	{ "NtCompareObjects",           gb_svc_NtCompareObjects },
	{ "NtAllocateReserveObject",    gb_svc_NtAllocateReserveObject },
	{ "NtOpenSession",              gb_svc_NtOpenSession },
	{ "NtNotifyChangeSession",      gb_svc_NtNotifyChangeSession },
	{ "NtOpenPartition",            gb_svc_NtOpenPartition },
	{ "NtCreatePartition",          gb_svc_NtCreatePartition },
	{ "NtManagePartition",          gb_svc_NtManagePartition },
	{ "NtCreatePrivateNamespace",   gb_svc_NtCreatePrivateNamespace },
	{ "NtOpenPrivateNamespace",     gb_svc_NtOpenPrivateNamespace },
	{ "NtDeletePrivateNamespace",   gb_svc_NtDeletePrivateNamespace },
	{ "NtOpenKey",                  gb_svc_NtOpenKey },
	{ "NtOpenKeyEx",                gb_svc_NtOpenKeyEx },
	{ "NtQueryKey",                 gb_svc_NtQueryKey },
	{ "NtEnumerateKey",             gb_svc_NtEnumerateKey },
	{ "NtQueryValueKey",            gb_svc_NtQueryValueKey },
	{ "NtEnumerateValueKey",        gb_svc_NtEnumerateValueKey },
	{ "NtCreateKey",                gb_svc_NtCreateKey },
	{ "NtSetValueKey",              gb_svc_NtSetValueKey },
	{ "NtDeleteValueKey",           gb_svc_NtDeleteValueKey },
	{ "NtDeleteKey",                gb_svc_NtDeleteKey },
	{ "NtFlushKey",                 gb_svc_NtFlushKey },
	{ "NtRenameKey",                gb_svc_NtRenameKey },
	{ "NtNotifyChangeKey",          gb_svc_NtNotifyChangeKey },
	{ "NtNotifyChangeMultipleKeys", gb_svc_NtNotifyChangeMultipleKeys },
	{ "NtLoadKey",                  gb_svc_NtLoadKey },
	{ "NtLoadKey2",                 gb_svc_NtLoadKey2 },
	{ "NtLoadKeyEx",                gb_svc_NtLoadKeyEx },
	{ "NtSaveKey",                  gb_svc_NtSaveKey },
	{ "NtSaveKeyEx",                gb_svc_NtSaveKeyEx },
	{ "NtLoadKey3",                 gb_svc_NtLoadKey3 },
	{ "NtUnloadKey",                gb_svc_NtUnloadKey },
	{ "NtUnloadKey2",               gb_svc_NtUnloadKey2 },
	{ "NtUnloadKeyEx",              gb_svc_NtUnloadKeyEx },
	{ "NtCreateTransaction",        gb_svc_NtCreateTransaction },
	{ "NtOpenTransaction",          gb_svc_NtOpenTransaction },
	{ "NtCommitTransaction",        gb_svc_NtCommitTransaction },
	{ "NtRollbackTransaction",      gb_svc_NtRollbackTransaction },
	{ "NtQueryInformationTransaction", gb_svc_NtQueryInformationTransaction },
	{ "NtSetInformationTransaction", gb_svc_NtSetInformationTransaction },
	{ "NtCreateRegistryTransaction", gb_svc_NtCreateRegistryTransaction },
	{ "NtOpenRegistryTransaction",  gb_svc_NtOpenRegistryTransaction },
	{ "NtCommitRegistryTransaction", gb_svc_NtCommitRegistryTransaction },
	{ "NtRollbackRegistryTransaction", gb_svc_NtRollbackRegistryTransaction },
	{ "NtOpenKeyTransacted",        gb_svc_NtOpenKeyTransacted },
	{ "NtOpenKeyTransactedEx",      gb_svc_NtOpenKeyTransactedEx },
	{ "NtCreateKeyTransacted",      gb_svc_NtCreateKeyTransacted },
	{ "NtCreateEvent",              gb_svc_NtCreateEvent },
	{ "NtOpenEvent",                gb_svc_NtOpenEvent },
	{ "NtSetEvent",                 gb_svc_NtSetEvent },
	{ "NtResetEvent",               gb_svc_NtResetEvent },
	{ "NtClearEvent",               gb_svc_NtClearEvent },
	{ "NtPulseEvent",               gb_svc_NtPulseEvent },
	{ "NtQueryEvent",               gb_svc_NtQueryEvent },
	{ "NtCreateMutant",             gb_svc_NtCreateMutant },
	{ "NtOpenMutant",               gb_svc_NtOpenMutant },
	{ "NtReleaseMutant",            gb_svc_NtReleaseMutant },
	{ "NtQueryMutant",              gb_svc_NtQueryMutant },
	{ "NtCreateSemaphore",          gb_svc_NtCreateSemaphore },
	{ "NtOpenSemaphore",            gb_svc_NtOpenSemaphore },
	{ "NtReleaseSemaphore",         gb_svc_NtReleaseSemaphore },
	{ "NtQuerySemaphore",           gb_svc_NtQuerySemaphore },
	{ "NtCreateTimer",              gb_svc_NtCreateTimer },
	{ "NtCreateTimer2",             gb_svc_NtCreateTimer2 },
	{ "NtCreateIRTimer",            gb_svc_NtCreateIRTimer },
	{ "NtOpenTimer",                gb_svc_NtOpenTimer },
	{ "NtSetTimer",                 gb_svc_NtSetTimer },
	{ "NtSetTimer2",                gb_svc_NtSetTimer2 },
	{ "NtSetIRTimer",               gb_svc_NtSetIRTimer },
	{ "NtCancelTimer",              gb_svc_NtCancelTimer },
	{ "NtCancelTimer2",             gb_svc_NtCancelTimer2 },
	{ "NtQueryTimer",               gb_svc_NtQueryTimer },
	{ "NtWaitForSingleObject",      gb_svc_NtWaitForSingleObject },
	{ "NtWaitForMultipleObjects",   gb_svc_NtWaitForMultipleObjects },
	{ "NtSignalAndWaitForSingleObject", gb_svc_NtSignalAndWaitForSingleObject },
	{ "NtDelayExecution",           gb_svc_NtDelayExecution },
	{ "NtTraceControl",             gb_svc_NtTraceControl },
	{ "NtTraceEvent",               gb_svc_NtTraceEvent },
	{ "NtPowerInformation",         gb_svc_NtPowerInformation },
	{ "NtSerializeBoot",            gb_svc_NtSerializeBoot },
	{ "NtQueryLicenseValue",        gb_svc_NtQueryLicenseValue },
	{ "NtOpenProcessToken",         gb_svc_NtOpenProcessToken },
	{ "NtOpenProcessTokenEx",       gb_svc_NtOpenProcessTokenEx },
	{ "NtOpenThreadToken",          gb_svc_NtOpenThreadToken },
	{ "NtOpenThreadTokenEx",        gb_svc_NtOpenThreadTokenEx },
	{ "NtDuplicateToken",           gb_svc_NtDuplicateToken },
	{ "NtCreateToken",              gb_svc_NtCreateToken },
	{ "NtCreateTokenEx",            gb_svc_NtCreateTokenEx },
	{ "NtCreateLowBoxToken",        gb_svc_NtCreateLowBoxToken },
	{ "NtFilterToken",              gb_svc_NtFilterToken },
	{ "NtQueryInformationToken",    gb_svc_NtQueryInformationToken },
	{ "NtSetInformationToken",      gb_svc_NtSetInformationToken },
	{ "NtAdjustPrivilegesToken",    gb_svc_NtAdjustPrivilegesToken },
	{ "NtAdjustGroupsToken",        gb_svc_NtAdjustGroupsToken },
	{ "NtPrivilegeCheck",           gb_svc_NtPrivilegeCheck },
	{ "NtCompareTokens",            gb_svc_NtCompareTokens },
	{ "NtAccessCheck",              gb_svc_NtAccessCheck },
	{ "NtAccessCheckByType",        gb_svc_NtAccessCheckByType },
	{ "NtAccessCheckAndAuditAlarm", gb_svc_NtAccessCheckAndAuditAlarm },
	{ "NtAccessCheckByTypeAndAuditAlarm", gb_svc_NtAccessCheckByTypeAndAuditAlarm },
	{ "NtAccessCheckByTypeResultList", gb_svc_NtAccessCheckByTypeResultList },
	{ "NtAccessCheckByTypeResultListAndAuditAlarm",
	  gb_svc_NtAccessCheckByTypeResultListAndAuditAlarm },
	{ "NtAccessCheckByTypeResultListAndAuditAlarmByHandle",
	  gb_svc_NtAccessCheckByTypeResultListAndAuditAlarmByHandle },
	{ "NtPrivilegedServiceAuditAlarm", gb_svc_NtPrivilegedServiceAuditAlarm },
	{ "NtQuerySecurityAttributesToken", gb_svc_NtQuerySecurityAttributesToken },
	{ "NtImpersonateAnonymousToken", gb_svc_NtImpersonateAnonymousToken },
	{ "NtQuerySecurityObject",      gb_svc_NtQuerySecurityObject },
	{ "NtSetSecurityObject",        gb_svc_NtSetSecurityObject },
	{ "NtSetUuidSeed",              gb_svc_NtSetUuidSeed },
	{ "NtOpenProcess",              gb_svc_NtOpenProcess },
	{ "NtOpenThread",               gb_svc_NtOpenThread },
	{ "NtCreateThreadEx",           gb_svc_NtCreateThreadEx },
	{ "NtTerminateProcess",         .terminate = gb_svc_NtTerminateProcess },
	{ "NtGetCurrentProcessorNumber", gb_svc_NtGetCurrentProcessorNumber },
	{ "NtGetCurrentProcessorNumberEx", gb_svc_NtGetCurrentProcessorNumberEx },
	{ "NtQuerySystemTime",          gb_svc_NtQuerySystemTime },
	{ "NtQuerySystemInformation",   gb_svc_NtQuerySystemInformation },
	{ "NtQuerySystemInformationEx", gb_svc_NtQuerySystemInformationEx },
	{ "NtQueryInformationProcess",  gb_svc_NtQueryInformationProcess },
	{ "NtSetInformationProcess",    gb_svc_NtSetInformationProcess },
	{ "NtQueryInformationThread",   gb_svc_NtQueryInformationThread },
	{ "NtSetInformationThread",     gb_svc_NtSetInformationThread },
	{ "NtGetNextProcess",           gb_svc_NtGetNextProcess },
	{ "NtGetNextThread",            gb_svc_NtGetNextThread },
	{ "NtReadVirtualMemory",        gb_svc_NtReadVirtualMemory },
	{ "NtWriteVirtualMemory",       gb_svc_NtWriteVirtualMemory },
	{ "NtRegisterThreadTerminatePort", gb_svc_NtRegisterThreadTerminatePort },
	{ "NtCreateThreadStateChange",  gb_svc_NtCreateThreadStateChange },
	{ "NtChangeThreadState",        gb_svc_NtChangeThreadState },
	{ "NtCreateProcessStateChange", gb_svc_NtCreateProcessStateChange },
	{ "NtChangeProcessState",       gb_svc_NtChangeProcessState },
	{ "NtCreateJobObject",          gb_svc_NtCreateJobObject },
	{ "NtOpenJobObject",            gb_svc_NtOpenJobObject },
	{ "NtAssignProcessToJobObject", gb_svc_NtAssignProcessToJobObject },
	{ "NtTerminateJobObject",       gb_svc_NtTerminateJobObject },
	{ "NtIsProcessInJob",           gb_svc_NtIsProcessInJob },
	{ "NtApphelpCacheControl",      gb_svc_NtApphelpCacheControl },
	{ "NtQueryInformationJobObject", gb_svc_NtQueryInformationJobObject },
	{ "NtSetInformationJobObject",  gb_svc_NtSetInformationJobObject },
	{ "NtCreateWnfStateName",       gb_svc_NtCreateWnfStateName },
	{ "NtDeleteWnfStateName",       gb_svc_NtDeleteWnfStateName },
	{ "NtQueryWnfStateData",        gb_svc_NtQueryWnfStateData },
	{ "NtUpdateWnfStateData",       gb_svc_NtUpdateWnfStateData },
	{ "NtDeleteWnfStateData",       gb_svc_NtDeleteWnfStateData },
	{ "NtQueryWnfStateNameInformation", gb_svc_NtQueryWnfStateNameInformation },
	{ "NtSubscribeWnfStateChange",  gb_svc_NtSubscribeWnfStateChange },
	{ "NtUnsubscribeWnfStateChange", gb_svc_NtUnsubscribeWnfStateChange },
	{ "NtSetWnfProcessNotificationEvent", gb_svc_NtSetWnfProcessNotificationEvent },
	{ "NtGetCompleteWnfStateSubscription", gb_svc_NtGetCompleteWnfStateSubscription },
	{ "NtCreateIoCompletion",       gb_svc_NtCreateIoCompletion },
	{ "NtSetIoCompletion",          gb_svc_NtSetIoCompletion },
	{ "NtSetIoCompletionEx",        gb_svc_NtSetIoCompletionEx },
	{ "NtRemoveIoCompletion",       gb_svc_NtRemoveIoCompletion },
	{ "NtRemoveIoCompletionEx",     gb_svc_NtRemoveIoCompletionEx },
	{ "NtQueryIoCompletion",        gb_svc_NtQueryIoCompletion },
	{ "NtCreateWaitCompletionPacket", gb_svc_NtCreateWaitCompletionPacket },
	{ "NtAssociateWaitCompletionPacket", gb_svc_NtAssociateWaitCompletionPacket },
	{ "NtCancelWaitCompletionPacket", gb_svc_NtCancelWaitCompletionPacket },
	{ "NtCreateWorkerFactory",      gb_svc_NtCreateWorkerFactory },
	{ "NtReleaseWorkerFactoryWorker", gb_svc_NtReleaseWorkerFactoryWorker },
	{ "NtShutdownWorkerFactory",    gb_svc_NtShutdownWorkerFactory },
	{ "NtQueryInformationWorkerFactory", gb_svc_NtQueryInformationWorkerFactory },
	{ "NtSetInformationWorkerFactory", gb_svc_NtSetInformationWorkerFactory },
	{ "NtWorkerFactoryWorkerReady", gb_svc_NtWorkerFactoryWorkerReady },
	{ "NtWaitForWorkViaWorkerFactory", gb_svc_NtWaitForWorkViaWorkerFactory },
	{ "NtAlpcCreatePort",           gb_svc_NtAlpcCreatePort },
	{ "NtAlpcConnectPort",          gb_svc_NtAlpcConnectPort },
	{ "NtAlpcConnectPortEx",        gb_svc_NtAlpcConnectPortEx },
	{ "NtAlpcAcceptConnectPort",    gb_svc_NtAlpcAcceptConnectPort },
	{ "NtAlpcSendWaitReceivePort",  gb_svc_NtAlpcSendWaitReceivePort },
	{ "NtAlpcSetInformation",       gb_svc_NtAlpcSetInformation },
	{ "NtAlpcQueryInformation",     gb_svc_NtAlpcQueryInformation },
	{ "NtAlpcQueryInformationMessage", gb_svc_NtAlpcQueryInformationMessage },
	{ "NtAlpcDisconnectPort",       gb_svc_NtAlpcDisconnectPort },
	{ "NtAlpcCreatePortSection",    gb_svc_NtAlpcCreatePortSection },
	{ "NtAlpcDeletePortSection",    gb_svc_NtAlpcDeletePortSection },
	{ "NtAlpcCreateSectionView",    gb_svc_NtAlpcCreateSectionView },
	{ "NtAlpcDeleteSectionView",    gb_svc_NtAlpcDeleteSectionView },
	{ "NtAlpcCreateSecurityContext", gb_svc_NtAlpcCreateSecurityContext },
	{ "NtAlpcDeleteSecurityContext", gb_svc_NtAlpcDeleteSecurityContext },
	{ "NtAlpcRevokeSecurityContext", gb_svc_NtAlpcRevokeSecurityContext },
	{ "NtAlpcCreateResourceReserve", gb_svc_NtAlpcCreateResourceReserve },
	{ "NtAlpcDeleteResourceReserve", gb_svc_NtAlpcDeleteResourceReserve },
	{ "NtAlpcCancelMessage",        gb_svc_NtAlpcCancelMessage },
	{ "NtAlpcOpenSenderProcess",    gb_svc_NtAlpcOpenSenderProcess },
	{ "NtAlpcOpenSenderThread",     gb_svc_NtAlpcOpenSenderThread },
	{ "NtAlpcImpersonateClientOfPort", gb_svc_NtAlpcImpersonateClientOfPort },
	{ "NtAlpcImpersonateClientContainerOfPort", gb_svc_NtAlpcImpersonateClientOfPort },
	{ "NtImpersonateThread",        gb_svc_NtImpersonateThread },
	{ "NtConnectPort",              gb_svc_NtConnectPort },
	{ "NtCreatePort",               gb_svc_NtCreatePort },
	{ "NtCreateWaitablePort",       gb_svc_NtCreatePort },
	{ "NtSecureConnectPort",        gb_svc_NtSecureConnectPort },
	{ "NtRequestWaitReplyPort",     gb_svc_NtRequestWaitReplyPort },
	{ "NtReplyWaitReceivePort",     gb_svc_NtReplyWaitReceivePort },
	{ "NtReplyWaitReceivePortEx",   gb_svc_NtReplyWaitReceivePortEx },
	{ "NtSetDefaultHardErrorPort",  gb_svc_NtSetDefaultHardErrorPort },
	{ "NtCreateSection",            gb_svc_NtCreateSection },
	{ "NtCreateSectionEx",          gb_svc_NtCreateSectionEx },
	{ "NtOpenSection",              gb_svc_NtOpenSection },
	{ "NtMapViewOfSection",         gb_svc_NtMapViewOfSection },
	{ "NtMapViewOfSectionEx",       gb_svc_NtMapViewOfSectionEx },
	{ "NtUnmapViewOfSection",       gb_svc_NtUnmapViewOfSection },
	{ "NtUnmapViewOfSectionEx",     gb_svc_NtUnmapViewOfSectionEx },
	{ "NtQuerySection",             gb_svc_NtQuerySection },
	{ "NtExtendSection",            gb_svc_NtExtendSection },
	{ "NtAreMappedFilesTheSame",    gb_svc_NtAreMappedFilesTheSame },
	{ "NtQueryVirtualMemory",       gb_svc_NtQueryVirtualMemory },
	{ "NtProtectVirtualMemory",     gb_svc_NtProtectVirtualMemory },
	{ "NtCreateFile",               gb_svc_NtCreateFile },
	{ "NtOpenFile",                 gb_svc_NtOpenFile },
	{ "NtReadFile",                 gb_svc_NtReadFile, .file_io = true },
	{ "NtWriteFile",                gb_svc_NtWriteFile, .file_io = true },
	{ "NtCopyFileChunk",            gb_svc_NtCopyFileChunk },
	{ "NtAddAtom",                  gb_svc_NtAddAtom },
	{ "NtAddAtomEx",                gb_svc_NtAddAtomEx },
	{ "NtFindAtom",                 gb_svc_NtFindAtom },
	{ "NtDeleteAtom",               gb_svc_NtDeleteAtom },
	{ "NtQueryInformationAtom",     gb_svc_NtQueryInformationAtom },
	{ "NtReadFileScatter",          gb_svc_NtReadFileScatter, .file_io = true },
	{ "NtWriteFileGather",          gb_svc_NtWriteFileGather, .file_io = true },
	{ "NtCreatePagingFile",         gb_svc_NtCreatePagingFile },
	{ "NtCreateNamedPipeFile",      gb_svc_NtCreateNamedPipeFile },
	{ "NtQueryVolumeInformationFile", gb_svc_NtQueryVolumeInformationFile },
	{ "NtQueryInformationFile",     gb_svc_NtQueryInformationFile },
	{ "NtSetInformationFile",       gb_svc_NtSetInformationFile },
	{ "NtFlushBuffersFile",         gb_svc_NtFlushBuffersFile },
	{ "NtFlushBuffersFileEx",       gb_svc_NtFlushBuffersFileEx },
	{ "NtQueryDirectoryFile",       gb_svc_NtQueryDirectoryFile, .file_io = true },
	{ "NtQueryDirectoryFileEx",     gb_svc_NtQueryDirectoryFileEx, .file_io = true },
	{ "NtQueryAttributesFile",      gb_svc_NtQueryAttributesFile },
	{ "NtQueryFullAttributesFile",  gb_svc_NtQueryFullAttributesFile },
	{ "NtDeleteFile",               gb_svc_NtDeleteFile },
	{ "NtDeviceIoControlFile",      gb_svc_NtDeviceIoControlFile, .file_io = true },
	{ "NtFsControlFile",            gb_svc_NtFsControlFile, .file_io = true },
	{ "NtLockFile",                 gb_svc_NtLockFile, .file_io = true },
	{ "NtGetCachedSigningLevel", gb_svc_NtGetCachedSigningLevel },
	{ "NtSetCachedSigningLevel", gb_svc_NtSetCachedSigningLevel },
	{ "NtPrivilegeObjectAuditAlarm", gb_svc_NtPrivilegeObjectAuditAlarm },
	{ "NtQuerySystemEnvironmentValueEx", gb_svc_NtQuerySystemEnvironmentValueEx },
	{ "NtSetSystemEnvironmentValueEx", gb_svc_NtSetSystemEnvironmentValueEx },
	{ "NtEnumerateSystemEnvironmentValuesEx", gb_svc_NtEnumerateSystemEnvironmentValuesEx },
	{ "NtDisplayString", gb_svc_NtDisplayString },
	{ "NtLoadDriver",               gb_svc_NtLoadDriver },
	{ "NtUnloadDriver",             gb_svc_NtUnloadDriver },
	{ "NtDrawText", gb_svc_NtDisplayString },
	{ "NtNotifyChangeDirectoryFile", gb_svc_NtNotifyChangeDirectoryFile, .file_io = true },
	{ "NtNotifyChangeDirectoryFileEx", gb_svc_NtNotifyChangeDirectoryFileEx, .file_io = true },
	{ "NtUnlockFile",               gb_svc_NtUnlockFile },
	{ "NtCancelIoFile",             gb_svc_NtCancelIoFile },
	{ "NtCancelIoFileEx",           gb_svc_NtCancelIoFileEx },
	{ "NtSetInformationObject",      gb_svc_NtSetInformationObject },
	{ "NtInitializeRegistry",        gb_svc_NtInitializeRegistry },
	{ "NtSetSystemInformation",      gb_svc_NtSetSystemInformation },
	{ "NtQueryDefaultLocale",        gb_svc_NtQueryDefaultLocale },
	{ "NtQueryDefaultUILanguage",    gb_svc_NtQueryDefaultUILanguage },
	{ "NtQueryInstallUILanguage",    gb_svc_NtQueryInstallUILanguage },
	{ "NtRaiseHardError",            gb_svc_NtRaiseHardError },
	{ "NtResumeThread",              gb_svc_NtResumeThread },
	{ "NtSuspendThread",             gb_svc_NtSuspendThread },
	{ "NtResumeProcess",             gb_svc_NtResumeProcess },
	{ "NtSuspendProcess",            gb_svc_NtSuspendProcess },
	{ "NtGetContextThread",          gb_svc_NtGetContextThread },
	{ "NtSetContextThread",          gb_svc_NtSetContextThread },
	{ "NtQueueApcThread",            gb_svc_NtQueueApcThread },
	{ "NtQueueApcThreadEx",          gb_svc_NtQueueApcThreadEx },
	{ "NtQueueApcThreadEx2",         gb_svc_NtQueueApcThreadEx2 },
	{ "NtTestAlert",                 gb_svc_NtTestAlert },
	{ "NtWaitForAlertByThreadId",    gb_svc_NtWaitForAlertByThreadId },
	{ "NtAlertThreadByThreadId",     gb_svc_NtAlertThreadByThreadId },
	{ "NtAlertThreadByThreadIdEx",   gb_svc_NtAlertThreadByThreadId },
	{ "NtAlertMultipleThreadByThreadId", gb_svc_NtAlertMultipleThreadByThreadId },
	{ "NtDuplicateObject",           gb_svc_NtDuplicateObject },
	{ "NtAllocateVirtualMemory",     gb_svc_NtAllocateVirtualMemory },
	{ "NtFreeVirtualMemory",         gb_svc_NtFreeVirtualMemory },
	{ "NtAllocateLocallyUniqueId",   gb_svc_NtAllocateLocallyUniqueId },
	{ "NtTerminateThread",           .terminate = gb_svc_NtTerminateThread },
};

int gb_service_index(const char *name)
{
	size_t i;

	for (i = 0; i < ARRAY_SIZE(gb_services); i++)
		if (!strcmp(gb_services[i].name, name))
			return (int)i;
	return -1;
}

int gb_service_lookup_ioctl(struct gb_service_lookup *req)
{
	req->name[GB_SERVICE_NAME_MAX - 1] = '\0';
	req->service = gb_service_index(req->name);
	return 0;
}

NTSTATUS gb_service_run(int index, const u64 *args)
{
	const struct gb_service *svc = &gb_services[index];
	u64 own[GB_SERVICE_ARGS];
	NTSTATUS st;

	if (!svc->terminate)
		return svc->fn(args);
	/* A program leaves by itself when it is told to. Who a driver ends, is ended. */
	memcpy(own, args, sizeof(own));
	own[GB_TERMINATE_ACTION_INDEX] = GB_TERMINATE_RETURN;
	own[GB_TERMINATE_STATUS_INDEX] = 0;
	st = svc->terminate(own);
	return own[GB_TERMINATE_ACTION_INDEX] == GB_TERMINATE_RETURN ?
		       st : gb_ps_terminate_process(gb_ps_current_process(), (NTSTATUS)(u32)args[1]);
}

int gb_service_call_ioctl(struct gb_service_call *req)
{
	const struct gb_service *svc;

	if (req->service >= ARRAY_SIZE(gb_services))
		return -EINVAL;
	svc = &gb_services[req->service];
	if (svc->terminate) {
		req->args[GB_TERMINATE_ACTION_INDEX] = GB_TERMINATE_RETURN;
		req->args[GB_TERMINATE_STATUS_INDEX] = 0;
		req->nt_status = svc->terminate(req->args);
	} else if (svc->file_io) {
		u64 own[ARRAY_SIZE(req->args)];

		req->nt_status = svc->fn(gb_file_own_iosb(req, own));
	} else {
		req->nt_status = svc->fn(req->args);
	}
	return 0;
}
