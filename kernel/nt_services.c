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
#include "../include/glassbone_uapi.h"

struct gb_service {
	const char *name;
	NTSTATUS  (*fn)(const u64 *args);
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
	{ "NtOpenTimer",                gb_svc_NtOpenTimer },
	{ "NtSetTimer",                 gb_svc_NtSetTimer },
	{ "NtCancelTimer",              gb_svc_NtCancelTimer },
	{ "NtQueryTimer",               gb_svc_NtQueryTimer },
	{ "NtWaitForSingleObject",      gb_svc_NtWaitForSingleObject },
	{ "NtWaitForMultipleObjects",   gb_svc_NtWaitForMultipleObjects },
	{ "NtSignalAndWaitForSingleObject", gb_svc_NtSignalAndWaitForSingleObject },
	{ "NtDelayExecution",           gb_svc_NtDelayExecution },
	{ "NtTraceControl",             gb_svc_NtTraceControl },
	{ "NtSerializeBoot",            gb_svc_NtSerializeBoot },
	{ "NtQueryLicenseValue",        gb_svc_NtQueryLicenseValue },
	{ "NtOpenProcessToken",         gb_svc_NtOpenProcessToken },
	{ "NtOpenProcessTokenEx",       gb_svc_NtOpenProcessTokenEx },
	{ "NtOpenThreadToken",          gb_svc_NtOpenThreadToken },
	{ "NtOpenThreadTokenEx",        gb_svc_NtOpenThreadTokenEx },
	{ "NtDuplicateToken",           gb_svc_NtDuplicateToken },
	{ "NtCreateToken",              gb_svc_NtCreateToken },
	{ "NtCreateTokenEx",            gb_svc_NtCreateTokenEx },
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
	{ "NtPrivilegedServiceAuditAlarm", gb_svc_NtPrivilegedServiceAuditAlarm },
	{ "NtQuerySecurityAttributesToken", gb_svc_NtQuerySecurityAttributesToken },
	{ "NtOpenProcess",              gb_svc_NtOpenProcess },
	{ "NtOpenThread",               gb_svc_NtOpenThread },
	{ "NtTerminateProcess",         gb_svc_NtTerminateProcess },
	{ "NtQueryInformationProcess",  gb_svc_NtQueryInformationProcess },
	{ "NtSetInformationProcess",    gb_svc_NtSetInformationProcess },
	{ "NtQueryInformationThread",   gb_svc_NtQueryInformationThread },
	{ "NtSetInformationThread",     gb_svc_NtSetInformationThread },
	{ "NtGetNextProcess",           gb_svc_NtGetNextProcess },
	{ "NtGetNextThread",            gb_svc_NtGetNextThread },
	{ "NtReadVirtualMemory",        gb_svc_NtReadVirtualMemory },
	{ "NtWriteVirtualMemory",       gb_svc_NtWriteVirtualMemory },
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
	if (req->service >= ARRAY_SIZE(gb_services))
		return -EINVAL;
	req->nt_status = gb_services[req->service].fn(req->args);
	return 0;
}
