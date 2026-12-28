// SPDX-License-Identifier: GPL-2.0-only
/*
 * Kernel functions that only Windows' servers in the kernel need: http.sys, on which the print spooler and others depend.
 */
#include <linux/kernel.h>
#include <linux/string.h>

#include "nt_abi.h"
#include "nt_address_text.h"
#include "nt_exports.h"
#include "nt_file.h"
#include "nt_host_name.h"
#include "nt_net_exports.h"
#include "nt_ob.h"
#include "nt_ps.h"

#define BYTE_VALUES 256
#define NARROW_MOST 128 /* characters of an address that are looked at */

/* ---- Addresses and host names as text ---- */

static NTSTATUS NTAPI srv_RtlIpv4StringToAddressW(const WCHAR *text, BOOLEAN strict, const WCHAR **end, u8 *address)
{
	return gb_text_to_v4(text, strict, end, address);
}

static NTSTATUS NTAPI srv_RtlIpv4StringToAddressExW(const WCHAR *text, BOOLEAN strict, u8 *address, u16 *port)
{
	return text && address && port ? gb_text_to_v4_port(text, strict, address, port) : STATUS_INVALID_PARAMETER;
}

static NTSTATUS NTAPI srv_RtlIpv6StringToAddressW(const WCHAR *text, const WCHAR **end, u8 *address)
{
	return gb_text_to_v6(text, end, address);
}

static NTSTATUS NTAPI srv_RtlIpv6StringToAddressExW(const WCHAR *text, u8 *address, ULONG *scope, u16 *port)
{
	return text && address && scope && port ? gb_text_to_v6_port(text, address, scope, port) : STATUS_INVALID_PARAMETER;
}

static void widen(const char *text, WCHAR *wide)
{
	int i;

	for (i = 0; i < NARROW_MOST - 1 && text[i]; i++)
		wide[i] = (u8)text[i];
	wide[i] = 0;
}

static NTSTATUS NTAPI srv_RtlIpv4StringToAddressA(const char *text, BOOLEAN strict, const char **end, u8 *address)
{
	WCHAR wide[NARROW_MOST];
	const WCHAR *stop;
	NTSTATUS st;

	widen(text, wide);
	st = gb_text_to_v4(wide, strict, &stop, address);
	*end = text + (stop - wide);
	return st;
}

static NTSTATUS NTAPI srv_RtlIpv6StringToAddressA(const char *text, const char **end, u8 *address)
{
	WCHAR wide[NARROW_MOST];
	const WCHAR *stop = NULL;
	NTSTATUS st;

	widen(text, wide);
	st = gb_text_to_v6(wide, &stop, address);
	if (stop)
		*end = text + (stop - wide);
	return st;
}

static NTSTATUS NTAPI srv_RtlIdnToUnicode(ULONG flags, const WCHAR *text, LONG length, WCHAR *out, LONG *out_length)
{
	int n;
	NTSTATUS st;

	if (!text || !out_length || (*out_length && !out))
		return STATUS_INVALID_PARAMETER;
	n = *out_length;
	st = gb_name_to_unicode(flags, text, length, out, &n);
	*out_length = n;
	return st;
}

static NTSTATUS NTAPI srv_RtlIdnToNameprepUnicode(ULONG flags, const WCHAR *text, LONG length, WCHAR *out, LONG *out_length)
{
	int n;
	NTSTATUS st;

	if (!text || !out_length || (*out_length && !out))
		return STATUS_INVALID_PARAMETER;
	n = *out_length;
	st = gb_name_prepare(flags, text, length, out, &n);
	*out_length = n;
	if (st == GB_NAME_BAD)
		pr_info_ratelimited("glassbone: a host name is wrong or has characters beyond ASCII, which are not prepared here\n");
	return st;
}

/* ---- Files, threads, code pages ---- */

static NTSTATUS NTAPI srv_IoQueryVolumeInformation(PVOID file, ULONG kind, ULONG length, PVOID out, ULONG *returned)
{
	return gb_file_volume_information(file, kind, out, length, returned);
}

static NTSTATUS NTAPI srv_ZwQueryVolumeInformationFile(HANDLE handle, PIO_STATUS_BLOCK io, PVOID out, ULONG length, ULONG kind)
{
	u32 written;
	PVOID file;
	NTSTATUS st = gb_ob_reference_by_handle(handle, gb_io_file_object_type, &file, NULL);

	if (!NT_SUCCESS(st))
		return st;
	st = gb_file_volume_information(file, kind, out, length, &written);
	gb_ob_dereference(file);
	if (NT_SUCCESS(st) || st == STATUS_BUFFER_OVERFLOW) {
		io->Status = st;
		io->Information = written;
	}
	return st;
}

static ULONG NTAPI srv_PsGetProcessActiveThreadCount(PEPROCESS process)
{
	return gb_ps_active_threads(process);
}

/* The code pages for programs here have one byte for each character: no byte begins a longer one. */
static USHORT lead_bytes[BYTE_VALUES];
static USHORT *lead_byte_info = lead_bytes;

static ULONG NTAPI srv_RtlxUnicodeStringToAnsiSize(const UNICODE_STRING *text)
{
	return text->Length / sizeof(WCHAR) + 1;
}

/* Nothing is kept in these lists here (ExFreeToLookasideListEx). */
static void NTAPI srv_ExFlushLookasideListEx(PLOOKASIDE_LIST_EX list)
{
	(void)list;
}

/* ---- Security ---- */

/* Nobody asks for a log of accesses here. */
static void NTAPI srv_SeOpenObjectAuditAlarm(PUNICODE_STRING type, PVOID object, PUNICODE_STRING name, PVOID descriptor, PVOID state,
					     BOOLEAN created, BOOLEAN granted, KPROCESSOR_MODE mode, BOOLEAN *on_close)
{
	(void)type;
	(void)object;
	(void)name;
	(void)descriptor;
	(void)state;
	(void)created;
	(void)granted;
	(void)mode;
	*on_close = 0;
}

/*
 * Signing somebody in from inside the kernel, with a name and a password or a certificate that came with a web request.
 * Not done: this asks lsass over a port of its own.
 */
static NTSTATUS NTAPI srv_no_logon(void)
{
	pr_info_ratelimited("glassbone: a driver wants to sign somebody in, which is not done\n");
	return STATUS_NOT_SUPPORTED;
}

/* Events of drivers go nowhere yet, as with EtwWrite. */
static NTSTATUS NTAPI srv_EtwWriteEx(u64 provider, const void *event, u64 filter, ULONG flags, const GUID *activity, const GUID *related,
				     ULONG count, PVOID data)
{
	(void)provider;
	(void)event;
	(void)filter;
	(void)flags;
	(void)activity;
	(void)related;
	(void)count;
	(void)data;
	return STATUS_SUCCESS;
}

static const struct nt_export_entry server_exports[] = {
	{ "RtlIpv4StringToAddressA",         (void *)srv_RtlIpv4StringToAddressA },
	{ "RtlIpv4StringToAddressW",         (void *)srv_RtlIpv4StringToAddressW },
	{ "RtlIpv4StringToAddressExW",       (void *)srv_RtlIpv4StringToAddressExW },
	{ "RtlIpv6StringToAddressA",         (void *)srv_RtlIpv6StringToAddressA },
	{ "RtlIpv6StringToAddressW",         (void *)srv_RtlIpv6StringToAddressW },
	{ "RtlIpv6StringToAddressExW",       (void *)srv_RtlIpv6StringToAddressExW },
	{ "RtlIdnToUnicode",                 (void *)srv_RtlIdnToUnicode },
	{ "RtlIdnToNameprepUnicode",         (void *)srv_RtlIdnToNameprepUnicode },
	{ "IoQueryVolumeInformation",        (void *)srv_IoQueryVolumeInformation },
	{ "ZwQueryVolumeInformationFile",    (void *)srv_ZwQueryVolumeInformationFile },
	{ "NtQueryVolumeInformationFile",    (void *)srv_ZwQueryVolumeInformationFile },
	{ "PsGetProcessActiveThreadCount",   (void *)srv_PsGetProcessActiveThreadCount },
	{ "NlsLeadByteInfo",                 (void *)&lead_byte_info },
	{ "RtlxUnicodeStringToAnsiSize",     (void *)srv_RtlxUnicodeStringToAnsiSize },
	{ "ExFlushLookasideListEx",          (void *)srv_ExFlushLookasideListEx },
	{ "SeOpenObjectAuditAlarm",          (void *)srv_SeOpenObjectAuditAlarm },
	{ "LsaRegisterLogonProcess",         (void *)srv_no_logon },
	{ "LsaLookupAuthenticationPackage",  (void *)srv_no_logon },
	{ "LsaLogonUser",                    (void *)srv_no_logon },
	{ "LsaFreeReturnBuffer",             (void *)srv_no_logon },
	{ "LsaDeregisterLogonProcess",       (void *)srv_no_logon },
	{ "EtwWriteEx",                      (void *)srv_EtwWriteEx },
};

const struct gb_export_table gb_server_export_table = GB_EXPORT_TABLE(server_exports);
