// SPDX-License-Identifier: GPL-2.0-only
/*
 * What Windows knows about the computer.
 *
 * Programs read the tables of the firmware with GetSystemFirmwareTable or through WMI (nt_wmi_own.c), where the serial number
 * of the mainboard or the size of a memory module come from. Linux has the same tables: those of ACPI, and SMBIOS in
 * /sys/firmware/dmi. The kernel also describes the processors and the kind of the computer in HKLM\HARDWARE\DESCRIPTION when
 * it starts. The key "BIOS" there is the work of mssmbios.sys.
 *
 * Not done: the memory of a BIOS (the provider FIRM), which only machines without UEFI have, the tables that point to
 * the others (XSDT), and the resources of devices ("Configuration Data").
 */
#include <linux/acpi.h>
#include <linux/err.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/vmalloc.h>
#include <asm/processor.h>
#include <asm/tsc.h>

#include "nt_cm.h"
#include "nt_exports.h"
#include "nt_machine.h"

#define STATUS_WRONG_ACTION   ((NTSTATUS)0xC00000EFL) /* STATUS_INVALID_PARAMETER_1 */
#define PROVIDER_ACPI         0x41435049U /* 'ACPI' */
#define PROVIDER_SMBIOS       0x52534D42U /* 'RSMB' */

#define ENTRY_FILE            "/sys/firmware/dmi/tables/smbios_entry_point"
#define TABLE_FILE            "/sys/firmware/dmi/tables/DMI"
#define MOST_TABLE_BYTES      (1U << 20)
#define MOST_ACPI_TABLES      256U

#define SYSTEM_KEY            "\\REGISTRY\\MACHINE\\HARDWARE\\DESCRIPTION\\System"
#define MOST_CPUS             64U
#define MOST_TEXT             256U
#define FEATURES              0x201B3FFFU
#define COMPONENT_BYTES       16U
#define USUAL_MHZ             2400U

/* The structures of SMBIOS (DMTF DSP0134), and where their parts are */
#define KIND_BIOS             0U
#define KIND_SYSTEM           1U
#define KIND_BOARD            2U
#define KIND_ENCLOSURE        3U
#define KIND_END              127U
#define BIOS_VENDOR           0x04U
#define BIOS_VERSION          0x05U
#define RELEASE_MAJOR         0x14U
#define RELEASE_MINOR         0x15U
#define ENCLOSURE_TYPE        0x05U
#define ENCLOSURE_HAS_LOCK    0x80U /* in the same byte */

struct structure {
	u8 kind, bytes;
	u16 handle;
	u8 data[]; /* from here with offsets that count from the start of the structure */
} __packed;

/* What GetSystemFirmwareTable returns for 'RSMB' */
struct raw_smbios {
	u8 used_20_call, major, minor, revision;
	u32 bytes;
	u8 table[];
};

static struct raw_smbios *smbios; /* NULL: this machine has none */
static struct acpi_table_header *acpi_tables[MOST_ACPI_TABLES]; /* mapped while the module runs */
static u32 acpi_names[MOST_ACPI_TABLES], acpi_names_count, acpi_count;
static const u32 the_only_table;

static void *read_file(const char *path, u32 *bytes)
{
	struct file *f = filp_open(path, O_RDONLY, 0);
	loff_t at = 0;
	u8 *data = NULL;
	ssize_t got;

	*bytes = 0;
	if (IS_ERR(f))
		return NULL;
	if (i_size_read(file_inode(f)) <= MOST_TABLE_BYTES)
		data = vzalloc(MOST_TABLE_BYTES);
	while (data && *bytes < MOST_TABLE_BYTES) {
		got = kernel_read(f, data + *bytes, MOST_TABLE_BYTES - *bytes, &at);
		if (got <= 0)
			break;
		*bytes += got;
	}
	filp_close(f, NULL);
	return data;
}

static void read_smbios(void)
{
	static const char old_mark[] = "_SM_", new_mark[] = "_SM3_";
	u32 entry_bytes, bytes;
	u8 *entry = read_file(ENTRY_FILE, &entry_bytes), *table = read_file(TABLE_FILE, &bytes);

	if (entry && table && bytes && entry_bytes >= 0x18)
		smbios = vzalloc(sizeof(*smbios) + bytes);
	if (smbios) {
		if (!memcmp(entry, new_mark, sizeof(new_mark) - 1)) {
			smbios->major = entry[7];
			smbios->minor = entry[8];
		} else if (!memcmp(entry, old_mark, sizeof(old_mark) - 1)) {
			smbios->major = entry[6];
			smbios->minor = entry[7];
			smbios->revision = entry_bytes > 0x1E ? entry[0x1E] : 0;
		}
		smbios->bytes = bytes;
		memcpy(smbios->table, table, bytes);
	}
	vfree(entry);
	vfree(table);
}

/* The first structure of a kind */
static const struct structure *find(u8 kind)
{
	u32 at = 0;

	while (smbios && at + sizeof(struct structure) <= smbios->bytes) {
		const struct structure *s = (const void *)(smbios->table + at);

		if (s->bytes < sizeof(*s) || at + s->bytes > smbios->bytes)
			break;
		if (s->kind == kind)
			return s;
		if (s->kind == KIND_END)
			break;
		at += s->bytes; /* behind it are its texts, and an empty one */
		while (at + 1 < smbios->bytes && (smbios->table[at] || smbios->table[at + 1]))
			at++;
		at += 2;
	}
	return NULL;
}

static bool number(const struct structure *s, u32 offset, u32 *value)
{
	if (!s || offset >= s->bytes)
		return false;
	*value = ((const u8 *)s)[offset];
	return true;
}

/* The text that a structure has the number of. Blanks around it do not count. */
static bool text(const struct structure *s, u32 offset, char *out)
{
	const char *at, *end = (const char *)smbios->table + smbios->bytes;
	u32 which;

	if (!number(s, offset, &which) || !which)
		return false;
	for (at = (const char *)s + s->bytes; --which && at < end && *at; )
		at += strnlen(at, end - at) + 1;
	if (at >= end || !*at)
		return false;
	strscpy(out, at, min_t(size_t, MOST_TEXT, end - at + 1));
	strim(out);
	return true;
}

/* ---- ACPI ---- */

static bool is_table(const struct acpi_table_header *table, const char *name)
{
	return !memcmp(table->signature, name, ACPI_NAMESEG_SIZE);
}

static void read_acpi(void)
{
	while (acpi_count < MOST_ACPI_TABLES && ACPI_SUCCESS(acpi_get_table_by_index(acpi_count, &acpi_tables[acpi_count]))) {
		const struct acpi_table_header *table = acpi_tables[acpi_count++];

		/* Another table points to these two; they are not in the list. */
		if (!is_table(table, ACPI_SIG_DSDT) && !is_table(table, ACPI_SIG_FACS))
			memcpy(&acpi_names[acpi_names_count++], table->signature, ACPI_NAMESEG_SIZE);
	}
}

/* The first table with this name. NULL: there is none, or it is the one that Windows keeps for itself. */
static const struct acpi_table_header *find_acpi(const char *name)
{
	u32 i;

	for (i = 0; i < acpi_count; i++)
		if (is_table(acpi_tables[i], name))
			return is_table(acpi_tables[i], ACPI_SIG_FACS) ? NULL : acpi_tables[i];
	return NULL;
}

bool gb_machine_has_provider(u32 provider)
{
	return provider == PROVIDER_ACPI || provider == PROVIDER_SMBIOS;
}

NTSTATUS gb_machine_table(const struct gb_firmware_question *q, const void **data, u32 *bytes)
{
	const struct acpi_table_header *table;

	switch (q->provider) {
	case PROVIDER_ACPI:
		if (q->action == GB_FIRMWARE_GET) {
			table = find_acpi((const char *)&q->table);
			*data = table;
			*bytes = table ? table->length : 0;
			return table ? STATUS_SUCCESS : STATUS_NOT_FOUND;
		}
		if (q->action != GB_FIRMWARE_LIST)
			return STATUS_NOT_IMPLEMENTED;
		*data = acpi_names;
		*bytes = acpi_names_count * sizeof(u32);
		return STATUS_SUCCESS;
	case PROVIDER_SMBIOS:
		if (q->action == GB_FIRMWARE_LIST) {
			*data = &the_only_table;
			*bytes = sizeof(the_only_table);
			return STATUS_SUCCESS;
		}
		if (q->action != GB_FIRMWARE_GET)
			return STATUS_WRONG_ACTION;
		if (!smbios)
			return STATUS_NOT_FOUND;
		*data = smbios; /* whatever the number of the table is */
		*bytes = sizeof(*smbios) + smbios->bytes;
		return STATUS_SUCCESS;
	default:
		return STATUS_NOT_IMPLEMENTED;
	}
}

/* ---- HKLM\HARDWARE ---- */

static void put_text(const char *key, const char *name, const char *value)
{
	WCHAR wide[MOST_TEXT];
	const int chars = gb_ascii_to_utf16(value, wide, ARRAY_SIZE(wide) - 1);

	if (chars < 0)
		return;
	wide[chars] = 0;
	gb_cm_put_hardware(key, name, GB_REG_SZ, wide, (chars + 1) * sizeof(WCHAR));
}

static void put_number(const char *key, const char *name, u32 value)
{
	gb_cm_put_hardware(key, name, GB_REG_DWORD, &value, sizeof(value));
}

/* "SystemBiosVersion": the maker of the ACPI tables, the version of the firmware, its maker with the release number */
static void describe_versions(const struct acpi_table_fadt *fadt)
{
	char lines[3 * MOST_TEXT], one[MOST_TEXT];
	const struct structure *bios = find(KIND_BIOS);
	u32 major, minor, used, i;
	WCHAR *wide;

	used = scnprintf(lines, MOST_TEXT, "%.*s - %x", ACPI_OEM_ID_SIZE, fadt->header.oem_id, fadt->header.oem_revision) + 1;
	if (smbios && text(bios, BIOS_VERSION, one))
		used += scnprintf(lines + used, MOST_TEXT, "%s", one) + 1;
	if (smbios && text(bios, BIOS_VENDOR, one) && number(bios, RELEASE_MAJOR, &major) && number(bios, RELEASE_MINOR, &minor))
		used += scnprintf(lines + used, MOST_TEXT, "%.200s - %x", one, major << 16 | minor) + 1;
	wide = kcalloc(used + 1, sizeof(WCHAR), GFP_KERNEL);
	if (!wide)
		return;
	for (i = 0; i < used; i++)
		wide[i] = (u8)lines[i];
	gb_cm_put_hardware(SYSTEM_KEY, "SystemBiosVersion", GB_REG_MULTI_SZ, wide, (used + 1) * sizeof(WCHAR));
	kfree(wide);
}

static void describe_system(void)
{
	static const u8 component[COMPONENT_BYTES];
	const struct acpi_table_fadt *fadt = (const struct acpi_table_fadt *)find_acpi(ACPI_SIG_FADT);

	put_text(SYSTEM_KEY, "Identifier", "AT/AT COMPATIBLE");
	gb_cm_put_hardware(SYSTEM_KEY, "Component Information", GB_REG_BINARY, component, sizeof(component));
	if (!fadt)
		return;
	put_number(SYSTEM_KEY, "PreferredProfile", fadt->preferred_profile);
	put_number(SYSTEM_KEY, "BootArchitecture", fadt->boot_flags);
	put_number(SYSTEM_KEY, "Capabilities", fadt->flags);
	describe_versions(fadt);
}

/* "System\BIOS": where programs look for the maker and the model, without asking WMI */
static void describe_firmware(void)
{
	static const struct {
		const char *name;
		u8 kind, offset;
		bool is_number;
	} parts[] = {
		{ "BiosMajorRelease", KIND_BIOS, RELEASE_MAJOR, true },
		{ "BiosMinorRelease", KIND_BIOS, RELEASE_MINOR, true },
		{ "ECFirmwareMajorRelease", KIND_BIOS, 0x16, true },
		{ "ECFirmwareMinorRelease", KIND_BIOS, 0x17, true },
		{ "BIOSVendor", KIND_BIOS, BIOS_VENDOR },
		{ "BIOSVersion", KIND_BIOS, BIOS_VERSION },
		{ "BIOSReleaseDate", KIND_BIOS, 0x08 },
		{ "SystemManufacturer", KIND_SYSTEM, 0x04 },
		{ "SystemProductName", KIND_SYSTEM, 0x05 },
		{ "SystemVersion", KIND_SYSTEM, 0x06 },
		{ "SystemSKU", KIND_SYSTEM, 0x19 },
		{ "SystemFamily", KIND_SYSTEM, 0x1a },
		{ "BaseBoardManufacturer", KIND_BOARD, 0x04 },
		{ "BaseBoardProduct", KIND_BOARD, 0x05 },
		{ "BaseBoardVersion", KIND_BOARD, 0x06 },
	};
	static const char key[] = SYSTEM_KEY "\\BIOS";
	const struct structure *s;
	char one[MOST_TEXT];
	u32 value, i;

	if (!smbios)
		return;
	for (i = 0; i < ARRAY_SIZE(parts); i++) {
		s = find(parts[i].kind);
		if (!s)
			continue;
		if (parts[i].is_number && number(s, parts[i].offset, &value))
			put_number(key, parts[i].name, value);
		else if (!parts[i].is_number && text(s, parts[i].offset, one))
			put_text(key, parts[i].name, one);
	}
	s = find(KIND_ENCLOSURE);
	if (s && number(s, ENCLOSURE_TYPE, &value))
		put_number(key, "EnclosureType", value & ~ENCLOSURE_HAS_LOCK);
}

static void describe_processors(void)
{
	static const u8 component[COMPONENT_BYTES];
	const char *model = boot_cpu_data.x86_model_id[0] ? boot_cpu_data.x86_model_id : "x86-64 Processor";
	char key[sizeof(SYSTEM_KEY) + 32], identifier[96];
	const u32 count = clamp_t(u32, num_online_cpus(), 1, MOST_CPUS);
	u32 i;

	snprintf(identifier, sizeof(identifier), "%s Family %u Model %u Stepping %u",
		 boot_cpu_data.x86_vendor == X86_VENDOR_INTEL ? "Intel64" : "AMD64", (u32)boot_cpu_data.x86,
		 (u32)boot_cpu_data.x86_model, (u32)boot_cpu_data.x86_stepping);
	for (i = 0; i < count; i++) {
		snprintf(key, sizeof(key), SYSTEM_KEY "\\CentralProcessor\\%u", i);
		put_number(key, "~MHz", tsc_khz >= 1000U ? tsc_khz / 1000U : USUAL_MHZ);
		put_number(key, "FeatureSet", FEATURES);
		gb_cm_put_hardware(key, "Component Information", GB_REG_BINARY, component, sizeof(component));
		put_text(key, "ProcessorNameString", model);
		put_text(key, "VendorIdentifier", boot_cpu_data.x86_vendor_id[0] ? boot_cpu_data.x86_vendor_id : "GenuineIntel");
		put_text(key, "Identifier", identifier);
	}
}

int gb_machine_start(void)
{
	static const char *const empty[] = {
		"\\REGISTRY\\MACHINE\\HARDWARE\\DEVICEMAP", "\\REGISTRY\\MACHINE\\HARDWARE\\DEVICEMAP\\VIDEO",
		"\\REGISTRY\\MACHINE\\HARDWARE\\RESOURCEMAP",
	};
	u32 i;

	read_smbios();
	read_acpi();
	for (i = 0; i < ARRAY_SIZE(empty); i++)
		gb_cm_put_hardware(empty[i], NULL, 0, NULL, 0);
	describe_system();
	describe_firmware();
	describe_processors();
	return 0;
}

void gb_machine_stop(void)
{
	vfree(smbios);
	smbios = NULL;
	while (acpi_count)
		acpi_put_table(acpi_tables[--acpi_count]);
	acpi_names_count = 0;
}
