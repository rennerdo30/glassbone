// SPDX-License-Identifier: GPL-2.0-only
/*
 * \??, where the letters of drives and other names for programs are links to devices.
 *
 * It is no object of its own. Every sign-in has a folder, \Sessions\0\DosDevices\<number of the sign-in>, and \?? means the one
 * of the calling thread. What is not in it is looked up in \GLOBAL??, the names for everyone. So a letter that somebody gives to a
 * folder (subst) or to a network drive is theirs alone, and can hide one that everybody has. The system itself uses \GLOBAL??.
 * Measured on Windows 11, with the names, the security and the answers of NtQueryInformationProcess for drives.
 */
#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/string.h>

#include "nt_dos_names.h"
#include "nt_exports_internal.h"
#include "nt_se.h"

#define SYSTEM_LOGON 0x3e7U /* SYSTEM_LUID */
#define FOLDERS      "\\Sessions\\0\\DosDevices\\"
#define LETTERS      26U

/* DOSDEVICE_DRIVE_x: as DRIVE_x, except for the first two */
#define DRIVE_UNKNOWN_DEVICE 0U
#define DRIVE_NOT_A_DEVICE   1U /* whoever wants to know has to open it */
#define DRIVE_IS_REMOVABLE   2U
#define DRIVE_IS_FIXED       3U
#define DRIVE_IS_REMOTE      4U
#define DRIVE_IS_CDROM       5U

/* FILE_DEVICE_x */
#define DEVICE_CD_ROM         0x02U
#define DEVICE_CD_ROM_FILES   0x03U
#define DEVICE_DISK           0x07U
#define DEVICE_DISK_FILES     0x08U
#define DEVICE_NETWORK        0x12U
#define DEVICE_NETWORK_FILES  0x14U
#define DEVICE_VIRTUAL_DISK   0x24U
#define REMOVABLE_MEDIA       0x01U /* FILE_REMOVABLE_MEDIA */

struct users_names {
	struct list_head node;
	u64 logon;
	PVOID folder;
};

static LIST_HEAD(users);
static DEFINE_MUTEX(users_lock);
static PVOID shared_names;

static void to_wide(const char *text, WCHAR *out)
{
	do {
		*out++ = (u8)*text;
	} while (*text++);
}

static PVOID make_folder(PVOID token, u64 logon)
{
	char name[sizeof(FOLDERS) + 32];
	WCHAR wide[sizeof(name)];
	u32 sd_length = 0;
	PVOID folder;
	u8 *sd;

	snprintf(name, sizeof(name), FOLDERS "%08x-%08x", upper_32_bits(logon), lower_32_bits(logon));
	to_wide(name, wide);
	folder = gb_ob_make_folder(wide, shared_names, gb_se_token_session(token));
	if (!folder)
		return NULL;
	sd = gb_se_build_dos_names_sd(token, &sd_length);
	if (!sd || !NT_SUCCESS(gb_ob_set_security_desc(folder, sd, sd_length)))
		pr_warn_ratelimited("glassbone: the drive letters of a user have no security\n");
	kfree(sd);
	strlcat(name, "\\Global", sizeof(name));
	to_wide(name, wide);
	gb_ob_make_named_link(wide, L"\\Global??");
	return folder;
}

/* The folder of a sign-in, referenced */
static PVOID folder_of(PVOID token)
{
	struct users_names *u;
	PVOID folder = NULL;
	u64 logon;

	if (!shared_names)
		return NULL;
	if (token && NT_SUCCESS(gb_se_query_auth_id(token, &logon)) && logon != SYSTEM_LOGON) {
		mutex_lock(&users_lock);
		list_for_each_entry(u, &users, node)
			if (u->logon == logon)
				folder = u->folder;
		if (!folder) {
			u = kzalloc(sizeof(*u), GFP_KERNEL);
			folder = u ? make_folder(token, logon) : NULL;
			if (folder) {
				u->logon = logon;
				u->folder = folder;
				list_add(&u->node, &users);
			} else {
				kfree(u);
			}
		}
		if (folder)
			gb_ob_reference(folder);
		mutex_unlock(&users_lock);
	}
	if (!folder) {
		folder = shared_names;
		gb_ob_reference(folder);
	}
	return folder;
}

PVOID gb_dos_names_folder(void)
{
	PVOID token = shared_names ? gb_se_reference_effective_token() : NULL;
	PVOID folder = folder_of(token);

	if (token)
		gb_ob_dereference(token);
	return folder;
}

static void end_folder(struct users_names *u)
{
	gb_ob_empty_folder(u->folder);
	gb_ob_unpublish_object(u->folder);
	gb_ob_dereference(u->folder);
	kfree(u);
}

void gb_dos_names_forget(u64 logon)
{
	struct users_names *u, *found = NULL;

	mutex_lock(&users_lock);
	list_for_each_entry(u, &users, node) {
		if (u->logon == logon) {
			list_del(&u->node);
			found = u;
			break;
		}
	}
	mutex_unlock(&users_lock);
	if (found)
		end_folder(found);
}

void gb_dos_names_init(PVOID shared)
{
	gb_ob_reference(shared);
	shared_names = shared;
}

void gb_dos_names_exit(void)
{
	struct users_names *u, *next;
	LIST_HEAD(gone);

	mutex_lock(&users_lock);
	list_splice_init(&users, &gone);
	mutex_unlock(&users_lock);
	list_for_each_entry_safe(u, next, &gone, node)
		end_folder(u);
	if (shared_names)
		gb_ob_dereference(shared_names);
	shared_names = NULL;
}

/* ---- Drives ---- */

static u8 type_of_drive(const UNICODE_STRING *target)
{
	const DEVICE_OBJECT *device;
	PVOID object;
	u8 type = DRIVE_UNKNOWN_DEVICE;

	if (!NT_SUCCESS(gb_ob_reference_by_name(target, GB_OBJ_CASE_INSENSITIVE, gb_ob_device_type, &object)))
		return DRIVE_NOT_A_DEVICE;
	device = object;
	switch (device->DeviceType) {
	case DEVICE_CD_ROM:
	case DEVICE_CD_ROM_FILES:
		type = DRIVE_IS_CDROM;
		break;
	case DEVICE_DISK:
	case DEVICE_DISK_FILES:
	case DEVICE_VIRTUAL_DISK:
		type = device->Characteristics & REMOVABLE_MEDIA ? DRIVE_IS_REMOVABLE : DRIVE_IS_FIXED;
		break;
	case DEVICE_NETWORK:
	case DEVICE_NETWORK_FILES:
		type = DRIVE_IS_REMOTE;
		break;
	}
	gb_ob_dereference(object);
	return type;
}

void gb_dos_names_drives(PVOID token, bool own, struct gb_dos_drives *drives)
{
	PVOID folder = folder_of(token);
	WCHAR *text = kmalloc_array(GLASSBONE_MAX_WIN_PATH, sizeof(*text), GFP_KERNEL);
	u32 i;

	memset(drives, 0, sizeof(*drives));
	for (i = 0; folder && text && i < LETTERS; i++) {
		const WCHAR letter[] = { (WCHAR)('A' + i), ':' };
		UNICODE_STRING target = { .Buffer = text, .MaximumLength = GLASSBONE_MAX_WIN_PATH * sizeof(*text) };

		if ((own && folder == shared_names) || !gb_ob_link_in_folder(folder, letter, ARRAY_SIZE(letter), !own, &target))
			continue;
		drives->there |= BIT(i);
		drives->type[i] = type_of_drive(&target);
	}
	kfree(text);
	if (folder)
		gb_ob_dereference(folder);
}
