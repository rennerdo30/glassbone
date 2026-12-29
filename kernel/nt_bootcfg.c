// SPDX-License-Identifier: GPL-2.0-only
/*
 * What Windows was started with. Its boot manager reads that from the boot configuration (BCD), and the kernel tells programs which
 * entry it was: bcdedit calls it {current}, and Windows' setup writes to it. Linux starts the computer here, so it is the entry that
 * the boot manager would have taken. As on Windows the store is \Registry\Machine\BCD00000000 while the system runs.
 *
 * Without a store, before bcdboot.exe has made it, the identifier is a random one.
 */
#include <linux/efi.h>
#include <linux/kernel.h>
#include <linux/random.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uuid.h>

#include "nt_cm.h"
#include "nt_exports.h"
#include "nt_system_info.h"

#define STORE_NAME     "BCD00000000"
#define STORE_FILE     "\\Device\\HarddiskVolume1\\EFI\\Microsoft\\Boot\\BCD"
#define BOOT_MANAGER   "{9dea862c-5cdd-4e70-acc1-f32b344d4795}"
#define DEFAULT_OBJECT "23000003" /* BcdBootMgrObject_DefaultObject */
#define STORES         8          /* programs load others under the next numbers */
#define GUID_TEXT      38         /* with its braces */
#define FIRMWARE_BIOS  1U
#define FIRMWARE_UEFI  2U

static struct gb_boot_environment environment __ro_after_init;

void gb_sysinfo_init(void)
{
	generate_random_guid(environment.boot_id);
	environment.firmware = efi_enabled(EFI_BOOT) ? FIRMWARE_UEFI : FIRMWARE_BIOS;
}

/* The boot manager's default entry, from the store that says that it is the system's */
static bool read_default(u8 id[16])
{
	WCHAR wide[GUID_TEXT + 1];
	char path[160], text[GUID_TEXT + 1];
	u32 i, is_system;
	guid_t guid;

	for (i = 0; i < STORES; i++) {
		is_system = 0;
		snprintf(path, sizeof(path), "\\Registry\\Machine\\BCD%08u\\Description", i);
		gb_cm_read(path, "System", &is_system, sizeof(is_system));
		if (!is_system)
			continue;
		snprintf(path, sizeof(path), "\\Registry\\Machine\\BCD%08u\\Objects\\" BOOT_MANAGER "\\Elements\\" DEFAULT_OBJECT, i);
		if (gb_cm_read(path, "Element", wide, sizeof(wide)) < GUID_TEXT * sizeof(WCHAR))
			continue;
		gb_utf16_to_ascii(&(UNICODE_STRING){ GUID_TEXT * sizeof(WCHAR), sizeof(wide), wide }, text, sizeof(text));
		text[GUID_TEXT - 1] = '\0';
		if (text[0] != '{' || guid_parse(text + 1, &guid))
			continue;
		memcpy(id, &guid, sizeof(guid));
		return true;
	}
	return false;
}

/* Loads the system's store. bcd.dll takes the one that says that it is the system's and has the name of its own key. */
static bool load_store(void)
{
	static const char description[] = "\\Registry\\Machine\\" STORE_NAME "\\Description";
	const u32 yes = 1;
	WCHAR name[sizeof(STORE_NAME)];
	u32 chars;

	if (!NT_SUCCESS(gb_cm_load_own_hive(STORE_NAME, STORE_FILE)))
		return false;
	chars = gb_ascii_to_utf16(STORE_NAME, name, ARRAY_SIZE(name)) + 1;
	gb_cm_write(description, "KeyName", GB_REG_SZ, name, chars * sizeof(WCHAR));
	gb_cm_write(description, "TreatAsSystem", GB_REG_DWORD, &yes, sizeof(yes));
	return true;
}

void gb_boot_environment(struct gb_boot_environment *out)
{
	*out = environment;
	if (read_default(out->boot_id))
		return;
	if (load_store())
		(void)read_default(out->boot_id);
}
