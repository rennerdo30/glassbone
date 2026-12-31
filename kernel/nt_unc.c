// SPDX-License-Identifier: GPL-2.0-only
/*
 * Names like \\server\share. MUP (mup.sys) finds out which file system of the network knows a server. Such a file system tells
 * MUP about itself through the kernel, and the kernel offers two functions of MUP to other drivers. Both begin with FsRtl.
 *
 * Measured with the real mup.sys, by requests: how the kernel tells it about a file system. It is a control request to a file on
 * \Device\Mup, which stands for the file system from then on, so closing that ends it. MUP makes the name of the file system a
 * link to itself.
 */
#include "nt_exports_internal.h"
#include "nt_fsrtl.h"

#define MUP                  L"\\Device\\Mup"
#define FSCTL_MUP_REGISTER   0x00100004U
#define FILE_WRITE_DATA      0x0002U
#define SYNCHRONIZE          0x00100000U
#define FILE_OPEN            1U
#define SHARE_READ_WRITE     3U
#define FILE_SYNCHRONOUS_IO  0x20U
#define REGISTRATION_VERSION 0x0200U

/* FSRTL_UNC_PROVIDER_REGISTRATION */
struct registration {
	u16 size, version;
	u32 provider_flags;
	u32 hardening; /* what it can do against somebody in between */
};

struct register_request {
	UNICODE_STRING name;
	PDEVICE_OBJECT device;
	const struct registration *how;
};

/* What MUP gives the kernel */
struct mup_calls {
	PVOID get_provider_info;
	PVOID get_provider_id;
};

static const struct mup_calls *mup;

static NTSTATUS NTAPI nt_FsRtlRegisterMupCalls(const struct mup_calls *calls)
{
	WRITE_ONCE(mup, calls);
	return STATUS_SUCCESS;
}

static NTSTATUS tell_mup(PVOID file, struct register_request *request)
{
	const struct gb_fs_request ask = {
		.sl.MajorFunction = IRP_MJ_FILE_SYSTEM_CONTROL,
		.sl.MinorFunction = IRP_MN_KERNEL_CALL,
		.sl.Parameters.DeviceIoControl = { .IoControlCode = FSCTL_MUP_REGISTER, .InputBufferLength = sizeof(*request) },
		.buffer = request,
	};

	return gb_fs_ask(file, &ask, NULL);
}

static NTSTATUS register_provider(const UNICODE_STRING *name, PDEVICE_OBJECT device, const struct registration *how, PHANDLE out)
{
	static WCHAR mup_name[] = MUP;
	struct register_request request = { .device = device, .how = how };
	UNICODE_STRING us = { .Length = sizeof(mup_name) - sizeof(WCHAR), .MaximumLength = sizeof(mup_name), .Buffer = mup_name };
	OBJECT_ATTRIBUTES oa = {
		.Length = sizeof(oa), .ObjectName = &us, .Attributes = GB_OBJ_KERNEL_HANDLE | GB_OBJ_CASE_INSENSITIVE,
	};
	IO_STATUS_BLOCK iosb;
	HANDLE handle;
	PVOID file;
	NTSTATUS st;

	*out = NULL;
	if (!name || !name->Length)
		return STATUS_INVALID_PARAMETER;
	if (!device || gb_ob_type_of(device) != gb_ob_device_type)
		return STATUS_OBJECT_TYPE_MISMATCH;
	request.name = *name;
	st = nt_ZwCreateFile(&handle, FILE_WRITE_DATA | SYNCHRONIZE, &oa, &iosb, NULL, 0, SHARE_READ_WRITE, FILE_OPEN,
			     FILE_SYNCHRONOUS_IO, NULL, 0);
	if (!NT_SUCCESS(st))
		return st;
	st = gb_ob_reference_by_handle(handle, gb_io_file_object_type, &file, NULL);
	if (NT_SUCCESS(st)) {
		st = tell_mup(file, &request);
		gb_ob_dereference(file);
	}
	if (NT_SUCCESS(st))
		*out = handle;
	else
		gb_ob_close_handle(handle);
	return st;
}

static NTSTATUS NTAPI nt_FsRtlRegisterUncProviderEx2(const UNICODE_STRING *name, PDEVICE_OBJECT device,
						     const struct registration *how, PHANDLE out)
{
	return register_provider(name, device, how, out);
}

static NTSTATUS NTAPI nt_FsRtlRegisterUncProviderEx(PHANDLE out, const UNICODE_STRING *name, PDEVICE_OBJECT device, ULONG flags)
{
	const struct registration how = { .size = sizeof(how), .version = REGISTRATION_VERSION, .provider_flags = flags };

	return register_provider(name, device, &how, out);
}

static void NTAPI nt_FsRtlDeregisterUncProvider(HANDLE handle)
{
	if (handle)
		gb_ob_close_handle(handle);
}

static NTSTATUS NTAPI nt_FsRtlMupGetProviderInfoFromFileObject(PVOID file, ULONG level, PVOID buffer, PULONG size)
{
	const struct mup_calls *calls = READ_ONCE(mup);

	return calls ? (NTSTATUS)gb_win64_call4(calls->get_provider_info, (u64)file, level, (u64)buffer, (u64)size) :
		       STATUS_INVALID_DEVICE_REQUEST;
}

static NTSTATUS NTAPI nt_FsRtlMupGetProviderIdFromName(const UNICODE_STRING *name, PULONG id)
{
	const struct mup_calls *calls = READ_ONCE(mup);

	return calls ? (NTSTATUS)gb_win64_call2(calls->get_provider_id, (u64)name, (u64)id) : STATUS_INVALID_DEVICE_REQUEST;
}

static const struct nt_export_entry exports[] = {
	{ "FsRtlDeregisterUncProvider", (void *)nt_FsRtlDeregisterUncProvider },
	{ "FsRtlMupGetProviderIdFromName", (void *)nt_FsRtlMupGetProviderIdFromName },
	{ "FsRtlMupGetProviderInfoFromFileObject", (void *)nt_FsRtlMupGetProviderInfoFromFileObject },
	{ "FsRtlRegisterMupCalls", (void *)nt_FsRtlRegisterMupCalls },
	{ "FsRtlRegisterUncProviderEx", (void *)nt_FsRtlRegisterUncProviderEx },
	{ "FsRtlRegisterUncProviderEx2", (void *)nt_FsRtlRegisterUncProviderEx2 },
};

const struct gb_export_table gb_unc_export_table = GB_EXPORT_TABLE(exports);
