// SPDX-License-Identifier: GPL-2.0-only
/*
 * System services for drivers. ZwXxx is the service NtXxx, called by the kernel: addresses of the kernel are good, handles may be
 * the kernel's, and nobody checks rights and privileges. NtXxx, called by a driver, is the service as it is: when a program's
 * system call led there, it is still the program that is checked.
 *
 * Nothing is written here for a single service. A driver gets the answers that programs get.
 */
#include <linux/kernel.h>
#include <linux/sched.h>
#include <linux/string.h>
#include <linux/uaccess.h>

#include "driver_host.h"
#include "nt_exports.h"
#include "nt_ob.h"
#include "nt_ps.h"
#include "nt_root.h"
#include "nt_services.h"
#include "nt_zw.h"
#include "nt_caller.h"

bool gb_caller_is_kernel(void)
{
	/* A task without an ETHREAD is some Linux program, which must not become the kernel by accident. */
	if (!(current->flags & PF_KTHREAD) && !gb_ps_current_thread())
		return false;
	return gb_ps_get_previous_mode() == KernelMode;
}

unsigned long gb_copy_from_kernel_caller(void *to, const void *from, unsigned long bytes)
{
	if (gb_caller_is_kernel() && !copy_from_kernel_nofault(to, from, bytes))
		return 0;
	memset(to, 0, bytes); /* as copy_from_user does */
	return bytes;
}

unsigned long gb_copy_to_kernel_caller(void *to, const void *from, unsigned long bytes)
{
	u8 byte;

	if (!bytes)
		return 0;
	/* Linux only has a careful way to read for modules. A driver's buffer that is there at both ends is there. */
	if (!gb_caller_is_kernel() || copy_from_kernel_nofault(&byte, to, 1) ||
	    copy_from_kernel_nofault(&byte, (u8 *)to + bytes - 1, 1))
		return bytes;
	memcpy(to, from, bytes);
	return 0;
}

unsigned long gb_clear_for_kernel_caller(void *to, unsigned long bytes)
{
	static const u8 zeros[64];
	unsigned long done, part;

	for (done = 0; done < bytes; done += part) {
		part = min(bytes - done, sizeof(zeros));
		if (gb_copy_to_kernel_caller((u8 *)to + done, zeros, part))
			break;
	}
	return bytes - done;
}

/* What drivers can call. A service that is missing here has a function of its own in one of the other tables. */
#define GB_ZW_SERVICES(X) \
	X(AdjustPrivilegesToken) \
	X(AllocateReserveObject) \
	X(AssignProcessToJobObject) \
	X(CancelIoFile) \
	X(CancelIoFileEx) \
	X(CommitTransaction) \
	X(CompareTokens) \
	X(CreateJobObject) \
	X(CreateSymbolicLinkObject) \
	X(CreateTransaction) \
	X(DeleteFile) \
	X(DeviceIoControlFile) \
	X(EnumerateSystemEnvironmentValuesEx) \
	X(FilterToken) \
	X(FlushBuffersFile) \
	X(FlushBuffersFileEx) \
	X(FsControlFile) \
	X(GetContextThread) \
	X(GetNextProcess) \
	X(GetNextThread) \
	X(IsProcessInJob) \
	X(LoadKey) \
	X(LoadKeyEx) \
	X(LockFile) \
	X(NotifyChangeKey) \
	X(NotifyChangeMultipleKeys) \
	X(OpenJobObject) \
	X(OpenPartition) \
	X(OpenThread) \
	X(OpenThreadToken) \
	X(OpenThreadTokenEx) \
	X(ProtectVirtualMemory) \
	X(PulseEvent) \
	X(QueryDefaultLocale) \
	X(QueryDefaultUILanguage) \
	X(QueryDirectoryFile) \
	X(QueryDirectoryFileEx) \
	X(QueryDirectoryObject) \
	X(QueryEvent) \
	X(QueryInformationJobObject) \
	X(QueryInformationThread) \
	X(QueryInstallUILanguage) \
	X(QueryIoCompletion) \
	X(QueryLicenseValue) \
	X(QueryMutant) \
	X(QueryObject) \
	X(QuerySecurityAttributesToken) \
	X(QuerySecurityObject) \
	X(QuerySemaphore) \
	X(QuerySystemEnvironmentValueEx) \
	X(QueryTimer) \
	X(QueueApcThread) \
	X(RaiseHardError) \
	X(RemoveIoCompletion) \
	X(RenameKey) \
	X(ResumeProcess) \
	X(ResumeThread) \
	X(RollbackTransaction) \
	X(SaveKey) \
	X(SaveKeyEx) \
	X(SetContextThread) \
	X(SetInformationFile) \
	X(SetInformationJobObject) \
	X(SetInformationObject) \
	X(SetInformationProcess) \
	X(SetInformationThread) \
	X(SetInformationToken) \
	X(SetIoCompletion) \
	X(SetSystemEnvironmentValueEx) \
	X(SuspendProcess) \
	X(SuspendThread) \
	X(TerminateJobObject) \
	X(TerminateProcess) \
	X(TerminateThread) \
	X(TraceControl) \
	X(TraceEvent) \
	X(UnloadKey) \
	X(UnlockFile)

#define X(name) ZW_##name,
enum { GB_ZW_SERVICES(X) ZW_COUNT };
#undef X
#define X(name) "Nt" #name,
static const char *const zw_names[ZW_COUNT] = { GB_ZW_SERVICES(X) };
#undef X
static int zw_services[ZW_COUNT];

int gb_zw_init(void)
{
	int i, missing = 0;

	for (i = 0; i < ZW_COUNT; i++) {
		zw_services[i] = gb_service_index(zw_names[i]);
		if (zw_services[i] < 0) {
			pr_err("glassbone: drivers are offered %s, which does not exist\n", zw_names[i]);
			missing++;
		}
	}
	return missing ? -ENOENT : 0;
}

static NTSTATUS call_service(int which, KPROCESSOR_MODE mode, const u64 *args)
{
	const KPROCESSOR_MODE before = gb_ps_set_previous_mode(mode);
	NTSTATUS st = STATUS_UNSUCCESSFUL;

	gb_with_real_root()
		st = gb_service_run(zw_services[which], args);
	gb_ps_set_previous_mode(before);
	gb_uac_restore_if_active();
	if (unlikely(gb_trace_session && !NT_SUCCESS(st)))
		pr_info("glassbone[zw]: %s(%llx, %llx, %llx, %llx, %llx) -> 0x%08x\n", zw_names[which], args[0], args[1], args[2], args[3],
			args[4], (u32)st);
	return st;
}

/* No service has more arguments. A driver that passed fewer has something else of its own in these places, and nobody looks. */
#define X(name) \
	static NTSTATUS NTAPI zw_##name(u64 a, u64 b, u64 c, u64 d, u64 e, u64 f, u64 g, u64 h, u64 i, u64 j, u64 k) \
	{ \
		return call_service(ZW_##name, KernelMode, (const u64[]){ a, b, c, d, e, f, g, h, i, j, k }); \
	} \
	static NTSTATUS NTAPI nt_##name(u64 a, u64 b, u64 c, u64 d, u64 e, u64 f, u64 g, u64 h, u64 i, u64 j, u64 k) \
	{ \
		return call_service(ZW_##name, gb_ps_get_previous_mode(), (const u64[]){ a, b, c, d, e, f, g, h, i, j, k }); \
	}
GB_ZW_SERVICES(X)
#undef X

#define X(name) { "Zw" #name, (void *)zw_##name }, { "Nt" #name, (void *)nt_##name },
static const struct nt_export_entry zw_exports[] = {
	GB_ZW_SERVICES(X)
	{ "ExRaiseHardError", (void *)zw_RaiseHardError },
};
#undef X

const struct gb_export_table gb_zw_export_table = GB_EXPORT_TABLE(zw_exports);

#define ARG(x) ((u64)(uintptr_t)(x))
#define HANDLE_FLAG_INFORMATION 4U /* of NtSetInformationObject: two bytes, inherit and protect from close */
#define HANDLE_FLAG_BYTES       2U

NTSTATUS gb_zw_set_handle_flags(HANDLE handle, PVOID flags)
{
	return call_service(ZW_SetInformationObject, KernelMode,
			    (const u64[11]){ ARG(handle), HANDLE_FLAG_INFORMATION, ARG(flags), HANDLE_FLAG_BYTES });
}

NTSTATUS gb_zw_set_information_file(HANDLE file, PIO_STATUS_BLOCK iosb, PVOID info, ULONG len, ULONG info_class)
{
	return call_service(ZW_SetInformationFile, KernelMode, (const u64[11]){ ARG(file), ARG(iosb), ARG(info), len, info_class });
}

NTSTATUS gb_zw_query_security_object(HANDLE handle, ULONG sec_info, PVOID sd, ULONG len, PULONG needed)
{
	return call_service(ZW_QuerySecurityObject, KernelMode, (const u64[11]){ ARG(handle), sec_info, ARG(sd), len, ARG(needed) });
}

NTSTATUS gb_zw_query_firmware_variable(PUNICODE_STRING name, GUID *vendor, PVOID value, PULONG len, PULONG attributes)
{
	return call_service(ZW_QuerySystemEnvironmentValueEx, KernelMode,
			    (const u64[11]){ ARG(name), ARG(vendor), ARG(value), ARG(len), ARG(attributes) });
}

NTSTATUS gb_zw_set_firmware_variable(PUNICODE_STRING name, GUID *vendor, PVOID value, ULONG len, ULONG attributes)
{
	return call_service(ZW_SetSystemEnvironmentValueEx, KernelMode,
			    (const u64[11]){ ARG(name), ARG(vendor), ARG(value), len, attributes });
}

NTSTATUS gb_zw_query_license_value(PUNICODE_STRING name, PULONG type, PVOID value, ULONG len, PULONG needed)
{
	return call_service(ZW_QueryLicenseValue, KernelMode, (const u64[11]){ ARG(name), ARG(type), ARG(value), len, ARG(needed) });
}
