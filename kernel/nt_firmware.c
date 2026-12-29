// SPDX-License-Identifier: GPL-2.0-only
/*
 * Firmware variables, and text on the boot screen.
 *
 * A program with SeSystemEnvironmentPrivilege reads the variables of the machine's own UEFI firmware, as Windows' setup
 * and its Secure Boot checks do. It cannot change them: the firmware belongs to the Linux system, and a wrong variable
 * can keep a machine from starting. That is refused like a variable that the firmware protects.
 *
 * What the machine can start (bcdedit shows it) belongs to the Linux system as well.
 */
#include <linux/efi.h>
#include <linux/err.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/version.h>

#include "nt_exports.h"
#include "nt_se.h"
#include "nt_services.h"
#include "nt_caller.h"

#define STATUS_NO_VARIABLE       ((NTSTATUS)0xC0000100L) /* STATUS_VARIABLE_NOT_FOUND */
#define PRIVILEGE_TCB            7U
#define PRIVILEGE_FIRMWARE       22U /* SeSystemEnvironmentPrivilege */
#define MOST_NAME_BYTES          1024U
#define MOST_VALUE_BYTES         (64U << 10)
#define MOST_SCREEN_TEXT_BYTES   1024U

#if IS_ENABLED(CONFIG_EFI)
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 13, 0)
MODULE_IMPORT_NS("EFIVAR");
#else
MODULE_IMPORT_NS(EFIVAR);
#endif

static NTSTATUS read_variable(efi_char16_t *name, efi_guid_t *vendor, void *value, unsigned long *size, u32 *attributes)
{
	efi_status_t got;

	if (!efivar_is_available())
		return STATUS_NOT_IMPLEMENTED; /* a machine with a BIOS */
	if (efivar_lock())
		return STATUS_UNSUCCESSFUL;
	got = efivar_get_variable(name, vendor, attributes, size, value);
	efivar_unlock();
	switch (got) {
	case EFI_SUCCESS:
		return STATUS_SUCCESS;
	case EFI_NOT_FOUND:
		return STATUS_NO_VARIABLE;
	case EFI_BUFFER_TOO_SMALL:
		return STATUS_BUFFER_TOO_SMALL;
	default:
		return STATUS_UNSUCCESSFUL;
	}
}
#else
static NTSTATUS read_variable(efi_char16_t *name, efi_guid_t *vendor, void *value, unsigned long *size, u32 *attributes)
{
	return STATUS_NOT_IMPLEMENTED;
}
#endif

/* The text of a UNICODE_STRING of the caller with a zero behind it, to be freed */
static NTSTATUS take_text(u64 address, u32 most, WCHAR **out)
{
	UNICODE_STRING us;
	WCHAR *text;

	if (!address || copy_from_user(&us, u64_to_user_ptr(address), sizeof(us)))
		return STATUS_ACCESS_VIOLATION;
	if (us.Length > most || (us.Length & 1))
		return STATUS_INVALID_PARAMETER;
	text = kzalloc(us.Length + sizeof(WCHAR), GFP_KERNEL);
	if (!text)
		return STATUS_NO_MEMORY;
	if (copy_from_user(text, (const void __user *)us.Buffer, us.Length)) {
		kfree(text);
		return STATUS_ACCESS_VIOLATION;
	}
	*out = text;
	return STATUS_SUCCESS;
}

/* NtQuerySystemEnvironmentValueEx(PUNICODE_STRING Name, PGUID Vendor, PVOID Value, PULONG Size, PULONG Attributes) */
NTSTATUS gb_svc_NtQuerySystemEnvironmentValueEx(const u64 *a)
{
	u32 room, attributes = 0;
	unsigned long size;
	efi_guid_t vendor;
	WCHAR *name = NULL;
	void *value;
	NTSTATUS st;

	if (!gb_se_single_privilege_check(PRIVILEGE_FIRMWARE, gb_caller_mode()))
		return STATUS_PRIVILEGE_NOT_HELD;
	if (!a[3] || get_user(room, (u32 __user *)u64_to_user_ptr(a[3])) || !a[1] ||
	    copy_from_user(&vendor, u64_to_user_ptr(a[1]), sizeof(vendor)))
		return STATUS_ACCESS_VIOLATION;
	st = take_text(a[0], MOST_NAME_BYTES, &name);
	if (!NT_SUCCESS(st))
		return st;
	size = min(room, MOST_VALUE_BYTES);
	value = kzalloc(size + 1, GFP_KERNEL);
	st = value ? read_variable((efi_char16_t *)name, &vendor, value, &size, &attributes) : STATUS_NO_MEMORY;
	if ((NT_SUCCESS(st) || st == STATUS_BUFFER_TOO_SMALL) && put_user((u32)size, (u32 __user *)u64_to_user_ptr(a[3])))
		st = STATUS_ACCESS_VIOLATION;
	if (NT_SUCCESS(st) && ((size && copy_to_user(u64_to_user_ptr(a[2]), value, size)) ||
			       (a[4] && put_user(attributes, (u32 __user *)u64_to_user_ptr(a[4])))))
		st = STATUS_ACCESS_VIOLATION;
	kfree(value);
	kfree(name);
	return st;
}

/* NtSetSystemEnvironmentValueEx(PUNICODE_STRING Name, PGUID Vendor, PVOID Value, ULONG Size, ULONG Attributes) */
NTSTATUS gb_svc_NtSetSystemEnvironmentValueEx(const u64 *a)
{
	if (!a[0] || !a[1])
		return STATUS_ACCESS_VIOLATION;
	return gb_se_single_privilege_check(PRIVILEGE_FIRMWARE, gb_caller_mode()) ? STATUS_ACCESS_DENIED : STATUS_PRIVILEGE_NOT_HELD;
}

/* NtEnumerateSystemEnvironmentValuesEx(ULONG Kind, PVOID Buffer, PULONG Size) */
NTSTATUS gb_svc_NtEnumerateSystemEnvironmentValuesEx(const u64 *a)
{
	return gb_se_single_privilege_check(PRIVILEGE_FIRMWARE, gb_caller_mode()) ? STATUS_NOT_IMPLEMENTED : STATUS_PRIVILEGE_NOT_HELD;
}

/* ---- What the machine can start ---- */

/* BOOT_OPTIONS */
struct boot_options {
	u32 version, length, timeout, current_id, next_id;
	u32 headless; /* no text */
};

/* The size that is needed goes to `size`, which has the room that is there. */
static NTSTATUS give(u64 to, u64 size, const void *from, u32 bytes)
{
	u32 room;

	if (!gb_se_single_privilege_check(PRIVILEGE_FIRMWARE, gb_caller_mode()))
		return STATUS_PRIVILEGE_NOT_HELD;
	if (!size || get_user(room, (u32 __user *)u64_to_user_ptr(size)) || put_user(bytes, (u32 __user *)u64_to_user_ptr(size)))
		return STATUS_ACCESS_VIOLATION;
	if (room < bytes)
		return STATUS_BUFFER_TOO_SMALL;
	return bytes && copy_to_user(u64_to_user_ptr(to), from, bytes) ? STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
}

/*
 * NtEnumerateBootEntries(PVOID Buffer, PULONG Length), NtQueryBootEntryOrder(PULONG Ids, PULONG Count): Windows has no entry in the
 * firmware, and those of others are not shown to it: bcd.dll would tidy them up.
 */
NTSTATUS gb_svc_no_boot_entries(const u64 *a)
{
	return give(a[0], a[1], NULL, 0);
}

/* NtQueryBootOptions(PBOOT_OPTIONS Options, PULONG Length) */
NTSTATUS gb_svc_NtQueryBootOptions(const u64 *a)
{
	const struct boot_options o = { .version = 1, .length = sizeof(o) };

	return give(a[0], a[1], &o, sizeof(o));
}

/* NtAddBootEntry, NtDeleteBootEntry, NtModifyBootEntry, NtSetBootEntryOrder, NtSetBootOptions: as with every other variable */
NTSTATUS gb_svc_change_of_boot_entries(const u64 *a)
{
	return gb_se_single_privilege_check(PRIVILEGE_FIRMWARE, gb_caller_mode()) ? STATUS_ACCESS_DENIED : STATUS_PRIVILEGE_NOT_HELD;
}

/* NtDrawText, NtDisplayString(PUNICODE_STRING Text): the boot screen is the log of Linux. */
NTSTATUS gb_svc_NtDisplayString(const u64 *a)
{
	WCHAR *text = NULL;
	NTSTATUS st;

	if (!gb_se_single_privilege_check(PRIVILEGE_TCB, gb_caller_mode()))
		return STATUS_PRIVILEGE_NOT_HELD;
	st = take_text(a[0], MOST_SCREEN_TEXT_BYTES, &text);
	if (NT_SUCCESS(st)) {
		char line[256];
		size_t i;

		for (i = 0; i + 1 < sizeof(line) && text[i]; i++)
			line[i] = text[i] >= ' ' && text[i] < 0x7f ? (char)text[i] : ' ';
		line[i] = 0;
		pr_info("glassbone: boot screen: %s\n", line);
	}
	kfree(text);
	return st;
}
