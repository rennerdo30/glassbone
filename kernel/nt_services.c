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
