// SPDX-License-Identifier: GPL-2.0-only
/*
 * What Windows is, for drivers: version, product, settings in the page that everybody reads (KUSER_SHARED_DATA), the processors,
 * the loaded modules and the registry keys of a driver.
 */
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/string.h>

#include "driver_host.h"
#include "nt_fact_rules.h"
#include "nt_topology.h"
#include "nt_version.h"
#include "nt_zw.h"

/* Places in KUSER_SHARED_DATA */
#define KUSD_PRODUCT_TYPE  0x264U
#define KUSD_SUITE_MASK    0x2d0U
#define KUSD_SHARED_FLAGS  0x2f0U

#define PLATFORM_WIN32_NT  2U
#define WINDOWS_MAJOR      10U

/* ---- Single fields of the page, RTL_SYSTEM_GLOBAL_DATA_ID ---- */

static const struct {
	u16  place;
	u8   bytes;
	bool drivers_set; /* the others are the kernel's own */
} global_data[] = {
	[1] = { 0x250, 8, true },   /* RngSeedVersion */
	[2] = { 0x008, 8, false },  /* InterruptTime */
	[3] = { 0x020, 8, false },  /* TimeZoneBias */
	[4] = { 0x02c, 2, true },   /* ImageNumberLow */
	[5] = { 0x02e, 2, true },   /* ImageNumberHigh */
	[6] = { 0x240, 4, false },  /* TimeZoneId */
	[7] = { 0x26c, 4, false },  /* NtMajorVersion */
	[8] = { 0x270, 4, false },  /* NtMinorVersion */
	[9] = { 0x2c8, 8, false },  /* SystemExpirationDate */
	[10] = { 0x2d4, 1, false }, /* KdDebuggerEnabled */
	[11] = { 0x2d6, 2, false }, /* CyclesPerYield */
	[12] = { 0x2ec, 1, false }, /* SafeBootMode */
	[13] = { 0x2e4, 4, true },  /* LastSystemRITEventTickCount: the last input of the user, from win32k */
	[14] = { 0x2f0, 4, true },  /* SharedDataFlags */
	[16] = { 0x3c6, 1, false }, /* QpcBypassEnabled */
	[17] = { 0x3c6, 2, false }, /* QpcData */
	[18] = { 0x3b8, 8, false }, /* QpcBias */
};

static NTSTATUS find_global_data(ULONG id, ULONG size)
{
	if (id >= ARRAY_SIZE(global_data) || !global_data[id].bytes)
		return STATUS_INVALID_PARAMETER;
	return size == global_data[id].bytes ? STATUS_SUCCESS : STATUS_INVALID_BUFFER_SIZE;
}

static NTSTATUS NTAPI nt_RtlGetSystemGlobalData(ULONG id, PVOID data, ULONG size)
{
	NTSTATUS st = find_global_data(id, size);

	if (st)
		return st;
	gb_kuser_read(global_data[id].place, data, size);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_RtlSetSystemGlobalData(ULONG id, PVOID data, ULONG size)
{
	NTSTATUS st = find_global_data(id, size);

	if (!st && !global_data[id].drivers_set) {
		pr_warn_once("glassbone: a driver wants to change field %u of the shared data (%pS)\n", id, __builtin_return_address(0));
		st = STATUS_INVALID_PARAMETER;
	}
	if (st)
		return st;
	gb_kuser_write(global_data[id].place, data, size);
	return STATUS_SUCCESS;
}

/* ---- Version and product ---- */

static struct gb_version windows_version(void)
{
	return (struct gb_version){
		.major = WINDOWS_MAJOR,
		.build = READ_ONCE(gb_nt_build_number) & 0xffffU,
		.platform = PLATFORM_WIN32_NT,
		.suite = (u16)gb_kuser_read_u32(KUSD_SUITE_MASK),
		.product = (u8)gb_kuser_read_u32(KUSD_PRODUCT_TYPE),
	};
}

static NTSTATUS NTAPI nt_RtlVerifyVersionInfo(const RTL_OSVERSIONINFOEXW *wanted, ULONG kinds, ULONGLONG conditions)
{
	const struct gb_version now = windows_version(), other = {
		.major = wanted->dwMajorVersion, .minor = wanted->dwMinorVersion, .build = wanted->dwBuildNumber,
		.platform = wanted->dwPlatformId, .sp_major = wanted->wServicePackMajor, .sp_minor = wanted->wServicePackMinor,
		.suite = wanted->wSuiteMask, .product = wanted->wProductType,
	};

	return gb_ver_check(&now, &other, kinds, conditions);
}

static ULONGLONG NTAPI nt_VerSetConditionMask(ULONGLONG conditions, ULONG kinds, UCHAR condition)
{
	return gb_ver_set_condition(conditions, kinds, condition);
}

static BOOLEAN NTAPI nt_RtlGetNtProductType(PULONG type)
{
	*type = gb_kuser_read_u32(KUSD_PRODUCT_TYPE);
	return true;
}

static ULONG NTAPI nt_RtlGetSuiteMask(void)
{
	return gb_kuser_read_u32(KUSD_SUITE_MASK);
}

#define PRODUCT_UNDEFINED    0U
#define PRODUCT_BUSINESS     0x06U
#define PRODUCT_PROFESSIONAL 0x30U
#define VISTA_MAJOR          6U

/* The edition, from the licence. Vista did not know Professional: a caller that knows no more gets Business. */
static BOOLEAN NTAPI nt_RtlGetProductInfo(ULONG major, ULONG minor, ULONG sp_major, ULONG sp_minor, PULONG product)
{
	static const WCHAR text[] = L"Kernel-ProductInfo";
	UNICODE_STRING name = { sizeof(text) - sizeof(WCHAR), sizeof(text), (WCHAR *)text };
	ULONG type = 0, edition = PRODUCT_UNDEFINED, needed = 0;

	(void)sp_major;
	(void)sp_minor;
	*product = PRODUCT_UNDEFINED;
	if (major < VISTA_MAJOR || gb_zw_query_license_value(&name, &type, &edition, sizeof(edition), &needed) ||
	    needed != sizeof(edition))
		return false;
	*product = edition == PRODUCT_PROFESSIONAL && major == VISTA_MAJOR && !minor ? PRODUCT_BUSINESS : edition;
	return true;
}

/* User Account Control: which of its parts are on, and how administrators work */
#define SHARED_ELEVATION_SHIFT   1 /* elevation, virtualization, installer detection */
#define ELEVATION_PARTS          7U
#define ELEVATION_TWO_TOKENS     8U /* a limited one and a full one, the usual way */

static NTSTATUS NTAPI nt_RtlQueryElevationFlags(PULONG flags)
{
	const u32 shared = gb_kuser_read_u32(KUSD_SHARED_FLAGS);

	*flags = (shared >> SHARED_ELEVATION_SHIFT & ELEVATION_PARTS) | ELEVATION_TWO_TOKENS;
	return STATUS_SUCCESS;
}

/* ---- Processors ---- */

static NTSTATUS NTAPI nt_KeQueryLogicalProcessorRelationship(PPROCESSOR_NUMBER number, ULONG relation, PVOID info, PULONG length)
{
	const u32 room = info ? *length : 0;

	if (number && (number->Group || number->Reserved || number->Number >= GB_TOPO_MAX_GROUP_CPUS))
		return STATUS_INVALID_PARAMETER;
	return gb_topology_of_processor(number ? number->Number : GB_TOPO_ALL_CPUS, relation, info, room, length);
}

/* ---- Modules ---- */

struct module_base {
	PVOID base;
};

struct module_info {
	PVOID  base;
	ULONG  size;
	USHORT name_at; /* of the file in the path */
	UCHAR  path[256];
};
static_assert(sizeof(struct module_info) == 0x110);

static NTSTATUS NTAPI nt_RtlQueryModuleInformation(PULONG length, ULONG each, PVOID buffer)
{
	PRTL_PROCESS_MODULES all = NULL;
	ULONG bytes = 0, needed, i;
	NTSTATUS st;

	if (each != sizeof(struct module_base) && each != sizeof(struct module_info))
		return STATUS_INVALID_PARAMETER_2;
	/* Others may load a driver meanwhile. */
	while ((st = gb_host_query_modules(all, bytes, &bytes)) == STATUS_INFO_LENGTH_MISMATCH) {
		kvfree(all);
		all = kvmalloc(bytes, GFP_KERNEL);
		if (!all)
			return STATUS_NO_MEMORY;
	}
	if (st)
		goto out;
	needed = all->NumberOfModules * each;
	st = buffer && *length < needed ? STATUS_BUFFER_TOO_SMALL : STATUS_SUCCESS;
	*length = needed;
	for (i = 0; buffer && !st && i < all->NumberOfModules; i++) {
		const RTL_PROCESS_MODULE_INFORMATION *from = &all->Modules[i];

		if (each == sizeof(struct module_base)) {
			((struct module_base *)buffer)[i].base = from->ImageBase;
		} else {
			struct module_info *to = (struct module_info *)buffer + i;

			memset(to, 0, sizeof(*to));
			to->base = from->ImageBase;
			to->size = from->ImageSize;
			to->name_at = from->OffsetToFileName;
			memcpy(to->path, from->FullPathName, sizeof(to->path));
		}
	}
out:
	kvfree(all);
	return st;
}

/* ---- Registry keys of a driver ---- */

enum { KEY_OF_PARAMETERS, KEY_OF_STATE, KEY_OF_SHARED_STATE }; /* DRIVER_REGKEY_TYPE */

static NTSTATUS NTAPI nt_IoOpenDriverRegistryKey(PVOID driver, ULONG type, ACCESS_MASK access, ULONG flags, PHANDLE key)
{
	(void)access;
	*key = NULL;
	if (type > KEY_OF_SHARED_STATE || flags)
		return STATUS_INVALID_PARAMETER;
	if (type != KEY_OF_PARAMETERS) {
		/* Where Windows keeps the state is not documented. A driver without one uses its defaults: WppRecorder.sys asks. */
		return STATUS_OBJECT_NAME_NOT_FOUND;
	}
	return gb_host_open_driver_key(driver, L"\\Parameters", key);
}

static const struct nt_export_entry exports[] = {
	{ "RtlGetSystemGlobalData", (void *)nt_RtlGetSystemGlobalData },
	{ "RtlSetSystemGlobalData", (void *)nt_RtlSetSystemGlobalData },
	{ "RtlVerifyVersionInfo", (void *)nt_RtlVerifyVersionInfo },
	{ "VerSetConditionMask", (void *)nt_VerSetConditionMask },
	{ "RtlGetNtProductType", (void *)nt_RtlGetNtProductType },
	{ "RtlGetSuiteMask", (void *)nt_RtlGetSuiteMask },
	{ "RtlGetProductInfo", (void *)nt_RtlGetProductInfo },
	{ "RtlQueryElevationFlags", (void *)nt_RtlQueryElevationFlags },
	{ "KeQueryLogicalProcessorRelationship", (void *)nt_KeQueryLogicalProcessorRelationship },
	{ "RtlQueryModuleInformation", (void *)nt_RtlQueryModuleInformation },
	{ "IoOpenDriverRegistryKey", (void *)nt_IoOpenDriverRegistryKey },
};

const struct gb_export_table gb_version_export_table = GB_EXPORT_TABLE(exports);
