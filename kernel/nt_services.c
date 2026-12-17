// SPDX-License-Identifier: GPL-2.0-only
/*
 * The kernel's system service table, by name (docs/KERNEL.md). gbexec maps
 * the system call numbers of the image's ntdll to these entries once and
 * forwards the calls; the service runs in the calling thread with the
 * caller's user-mode pointers.
 */
#include <linux/kernel.h>
#include <linux/string.h>

#include "nt_services.h"
#include "nt_cm.h"
#include "nt_system_info.h"
#include "../include/glassbone_uapi.h"

struct gb_service {
	const char *name;
	NTSTATUS  (*fn)(const u64 *args);
	NTSTATUS  (*terminate)(u64 *args);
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
	{ "NtNotifyChangeKey",          gb_svc_NtNotifyChangeKey },
	{ "NtNotifyChangeMultipleKeys", gb_svc_NtNotifyChangeMultipleKeys },
	{ "NtLoadKey",                  gb_svc_NtLoadKey },
	{ "NtLoadKey2",                 gb_svc_NtLoadKey2 },
	{ "NtLoadKeyEx",                gb_svc_NtLoadKeyEx },
	{ "NtLoadKey3",                 gb_svc_NtLoadKey3 },
	{ "NtUnloadKey",                gb_svc_NtUnloadKey },
	{ "NtUnloadKey2",               gb_svc_NtUnloadKey2 },
	{ "NtUnloadKeyEx",              gb_svc_NtUnloadKeyEx },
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
	{ "NtCreateFile",               gb_svc_NtCreateFile },
	{ "NtOpenFile",                 gb_svc_NtOpenFile },
	{ "NtReadFile",                 gb_svc_NtReadFile },
	{ "NtWriteFile",                gb_svc_NtWriteFile },
	{ "NtQueryInformationFile",     gb_svc_NtQueryInformationFile },
	{ "NtSetInformationFile",       gb_svc_NtSetInformationFile },
	{ "NtFlushBuffersFile",         gb_svc_NtFlushBuffersFile },
	{ "NtFlushBuffersFileEx",       gb_svc_NtFlushBuffersFileEx },
	{ "NtQueryDirectoryFile",       gb_svc_NtQueryDirectoryFile },
	{ "NtQueryDirectoryFileEx",     gb_svc_NtQueryDirectoryFileEx },
	{ "NtQueryAttributesFile",      gb_svc_NtQueryAttributesFile },
	{ "NtQueryFullAttributesFile",  gb_svc_NtQueryFullAttributesFile },
	{ "NtDeleteFile",               gb_svc_NtDeleteFile },
	{ "NtDeviceIoControlFile",      gb_svc_NtDeviceIoControlFile },
	{ "NtCancelIoFile",             gb_svc_NtCancelIoFile },
	{ "NtCancelIoFileEx",           gb_svc_NtCancelIoFileEx },
	{ "NtSetInformationObject",      gb_svc_NtSetInformationObject },
	{ "NtInitializeRegistry",        gb_svc_NtInitializeRegistry },
	{ "NtSetSystemInformation",      gb_svc_NtSetSystemInformation },
	{ "NtRaiseHardError",            gb_svc_NtRaiseHardError },
	{ "NtResumeThread",              gb_svc_NtResumeThread },
	{ "NtSuspendThread",             gb_svc_NtSuspendThread },
	{ "NtDuplicateObject",           gb_svc_NtDuplicateObject },
	{ "NtAllocateVirtualMemory",     gb_svc_NtAllocateVirtualMemory },
	{ "NtFreeVirtualMemory",         gb_svc_NtFreeVirtualMemory },
	{ "NtAllocateLocallyUniqueId",   gb_svc_NtAllocateLocallyUniqueId },
	{ "NtTerminateThread",           .terminate = gb_svc_NtTerminateThread },
};

int gb_service_lookup_ioctl(struct gb_service_lookup *req)
{
	size_t i;

	req->name[GB_SERVICE_NAME_MAX - 1] = '\0';
	req->service = -1;
	for (i = 0; i < ARRAY_SIZE(gb_services); i++) {
		if (!strcmp(gb_services[i].name, req->name)) {
			req->service = (s32)i;
			break;
		}
	}
	return 0;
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
	} else {
		req->nt_status = svc->fn(req->args);
	}
	return 0;
}
