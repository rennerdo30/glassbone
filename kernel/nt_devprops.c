// SPDX-License-Identifier: GPL-2.0-only
/*
 * The properties of devices on buses.
 *
 * Programs and drivers ask for them under several names: by their DEVPROPKEY, by the older numbers of the configuration manager
 * (CM_DRP_*) and by those of IoGetDeviceProperty. What is noted about a device lies in the registry: the well-known things as values of
 * its key below "Enum", those of its driver in the key that "Driver" names, all others below "Properties". While the device is there,
 * the properties are in memory as well (nt_io_pnp.c).
 */
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/slab.h>
#include <linux/string.h>

#include "nt_cm.h"
#include "nt_devnode.h"
#include "nt_devprops.h"
#include "nt_devquery.h"
#include "nt_exports.h"
#include "nt_exports_internal.h"
#include "nt_ob.h"

#define CONTROL_SET   "\\Registry\\Machine\\System\\CurrentControlSet\\"
#define PATH_CHARS    256U
#define MOST_BYTES    4096U
#define GUID_CHARS    39U
#define KEY_BASIC     0U
/* The type of a value below "Properties" says which type the property has. */
#define PROPERTY_TYPE(type) (0xFFFF0000U | (type))

/* DEVPROP_TYPE_* */
#define TYPE_NUMBER   0x07U
#define TYPE_GUID     0x0DU
#define TYPE_TIME     0x10U
#define TYPE_STRING   0x12U
#define TYPE_BYTES    0x1003U
#define TYPE_TEXTS    0x2012U

struct property_key {
	GUID  format;
	ULONG id;
};

static const GUID of_device = { 0xa45c254eU, 0xdf1cU, 0x4efdU, { 0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0 } };
static const GUID of_driver = { 0xa8b865ddU, 0x2e3dU, 0x4094U, { 0xad, 0x97, 0xe5, 0x93, 0xa7, 0x0c, 0x75, 0xd6 } };
static const GUID of_container = { 0x8c7ed206U, 0x3f8aU, 0x4827U, { 0xb3, 0xab, 0xae, 0x9e, 0x1f, 0xae, 0xfc, 0x6c } };

/* @type is the one of the property; the registry has GUIDs as texts. */
static const struct noted {
	const GUID *format;
	u32 id;
	const char *value;
	u32 type;
} noted[] = {
	{ &of_device, 2, "DeviceDesc", TYPE_STRING },     { &of_device, 3, "HardwareID", TYPE_TEXTS },
	{ &of_device, 4, "CompatibleIDs", TYPE_TEXTS },   { &of_device, 6, "Service", TYPE_STRING },
	{ &of_device, 10, "ClassGUID", TYPE_GUID },       { &of_device, 11, "Driver", TYPE_STRING },
	{ &of_device, 12, "ConfigFlags", TYPE_NUMBER },   { &of_device, 13, "Mfg", TYPE_STRING },
	{ &of_device, 14, "FriendlyName", TYPE_STRING },  { &of_device, 15, "LocationInformation", TYPE_STRING },
	{ &of_device, 17, "Capabilities", TYPE_NUMBER },  { &of_device, 18, "UINumber", TYPE_NUMBER },
	{ &of_device, 19, "UpperFilters", TYPE_TEXTS },   { &of_device, 20, "LowerFilters", TYPE_TEXTS },
	{ &of_device, 25, "Security", TYPE_BYTES },       { &of_device, 27, "DeviceType", TYPE_NUMBER },
	{ &of_device, 28, "Exclusive", TYPE_NUMBER },     { &of_device, 29, "DeviceCharacteristics", TYPE_NUMBER },
	{ &of_device, 30, "Address", TYPE_NUMBER },       { &of_device, 31, "UINumberDescFormat", TYPE_STRING },
	{ &of_device, 37, "LocationPaths", TYPE_TEXTS },  { &of_device, 38, "ContainerID", TYPE_GUID },
	{ &of_container, 2, "ContainerID", TYPE_GUID },
}, noted_of_driver[] = {
	{ &of_driver, 2, "DriverDateData", TYPE_TIME },   { &of_driver, 3, "DriverVersion", TYPE_STRING },
	{ &of_driver, 4, "DriverDesc", TYPE_STRING },     { &of_driver, 5, "InfPath", TYPE_STRING },
	{ &of_driver, 6, "InfSection", TYPE_STRING },     { &of_driver, 7, "InfSectionExt", TYPE_STRING },
	{ &of_driver, 8, "MatchingDeviceId", TYPE_STRING }, { &of_driver, 9, "ProviderName", TYPE_STRING },
};

static u32 registry_type(u32 type)
{
	switch (type) {
	case TYPE_NUMBER:
		return GB_REG_DWORD;
	case TYPE_STRING:
	case TYPE_GUID:
		return GB_REG_SZ;
	case TYPE_TEXTS:
		return GB_REG_MULTI_SZ;
	default:
		return GB_REG_BINARY;
	}
}

static bool guid_of(const WCHAR *text, u32 bytes, GUID *guid)
{
	UNICODE_STRING name = { .Length = (USHORT)min(bytes & ~1U, 2U * (GUID_CHARS - 1)), .Buffer = (WCHAR *)text };
	char ascii[GUID_CHARS];
	guid_t linux_guid;

	if (gb_utf16_to_ascii(&name, ascii, sizeof(ascii)) != GUID_CHARS - 1 || ascii[0] != '{')
		return false;
	ascii[GUID_CHARS - 2] = '\0';
	if (guid_parse(ascii + 1, &linux_guid))
		return false;
	BUILD_BUG_ON(sizeof(*guid) != sizeof(linux_guid));
	memcpy(guid, &linux_guid, sizeof(*guid));
	return true;
}

static u32 text_of(const GUID *guid, WCHAR *out, u32 chars)
{
	char ascii[GUID_CHARS];

	snprintf(ascii, sizeof(ascii), "{%pUl}", guid);
	memset(out, 0, chars * sizeof(WCHAR));
	return (gb_ascii_to_utf16(ascii, out, chars - 1) + 1) * sizeof(WCHAR);
}

static void set(PDEVICE_OBJECT device, const GUID *format, u32 id, u32 type, const void *data, u32 bytes)
{
	const struct property_key key = { *format, id };

	gb_pnp_set_dev_prop(device, (PVOID)&key, type, bytes, (PVOID)data);
}

static void load_values(PDEVICE_OBJECT device, const char *key, const struct noted *all, size_t count, u8 *room)
{
	GUID guid;
	size_t i;
	u32 bytes;

	for (i = 0; i < count; i++) {
		bytes = gb_cm_read(key, all[i].value, room, MOST_BYTES);
		if (bytes && all[i].type == TYPE_GUID)
			set(device, all[i].format, all[i].id, TYPE_GUID, &guid, guid_of((WCHAR *)room, bytes, &guid) ? sizeof(guid) : 0);
		else
			set(device, all[i].format, all[i].id, all[i].type, room, bytes);
	}
}

struct value_info { /* KEY_VALUE_FULL_INFORMATION */
	u32 title, type, data_at, bytes, name_bytes;
	WCHAR name[];
};

/* "Properties\\{format}\\0012": the number of the property is hexadecimal, and the value without a name has it. */
static void load_others(PDEVICE_OBJECT device, const char *instance, u8 *room)
{
	struct { u64 written; u32 title, name_bytes; WCHAR name[]; } *k = (void *)room; /* KEY_BASIC_INFORMATION */
	const struct value_info *v = (const struct value_info *)room;
	const ULONG flags = GB_OBJ_KERNEL_HANDLE | GB_OBJ_CASE_INSENSITIVE;
	char *path = kasprintf(GFP_KERNEL, CONTROL_SET "Enum\\%s\\Properties", instance), number[16];
	WCHAR *wide = kcalloc(PATH_CHARS, sizeof(WCHAR), GFP_KERNEL);
	HANDLE all, format, one;
	u32 i, j, used, id;
	GUID guid;

	if (!path || !wide || !NT_SUCCESS(gb_cm_open_key(NULL, wide, gb_ascii_to_utf16(path, wide, PATH_CHARS), flags, &all)))
		goto out;
	for (i = 0; NT_SUCCESS(gb_cm_enumerate_key(all, i, KEY_BASIC, room, MOST_BYTES, &used)); i++) {
		if (!guid_of(k->name, k->name_bytes, &guid) ||
		    !NT_SUCCESS(gb_cm_open_key(all, k->name, k->name_bytes / sizeof(WCHAR), flags, &format)))
			continue;
		for (j = 0; NT_SUCCESS(gb_cm_enumerate_key(format, j, KEY_BASIC, room, MOST_BYTES, &used)); j++) {
			UNICODE_STRING name = { (USHORT)k->name_bytes, (USHORT)k->name_bytes, k->name };

			if (gb_utf16_to_ascii(&name, number, sizeof(number)) <= 0 || kstrtou32(number, 16, &id) ||
			    !NT_SUCCESS(gb_cm_open_key(format, k->name, k->name_bytes / sizeof(WCHAR), flags, &one)))
				continue;
			if (NT_SUCCESS(gb_cm_enumerate_value(one, 0, 1 /* KeyValueFullInformation */, room, MOST_BYTES, &used)) &&
			    !v->name_bytes && PROPERTY_TYPE(v->type) == v->type)
				set(device, &guid, id, v->type & 0xFFFFU, room + v->data_at, v->bytes);
			gb_ob_close_handle(one);
		}
		gb_ob_close_handle(format);
	}
	gb_ob_close_handle(all);
out:
	kfree(wide);
	kfree(path);
}

/* The name of the class is in the key of the class. */
static void load_class(PDEVICE_OBJECT device, const char *key, u8 *room)
{
	char class[GUID_CHARS], path[PATH_CHARS / 2];
	UNICODE_STRING name = { .Buffer = (WCHAR *)room };
	u32 bytes = gb_cm_read(key, "ClassGUID", room, MOST_BYTES);

	name.Length = (USHORT)min(bytes, 2U * (GUID_CHARS - 1));
	if (gb_utf16_to_ascii(&name, class, sizeof(class)) <= 0) {
		set(device, &of_device, 9, TYPE_STRING, NULL, 0);
		return;
	}
	snprintf(path, sizeof(path), CONTROL_SET "Control\\Class\\%s", class);
	set(device, &of_device, 9, TYPE_STRING, room, gb_cm_read(path, "Class", room, MOST_BYTES));
}

void gb_devprops_load(PDEVICE_OBJECT device, const char *instance)
{
	char *key = kasprintf(GFP_KERNEL, CONTROL_SET "Enum\\%s", instance), *driver_key;
	u8 *room = kzalloc(MOST_BYTES + sizeof(WCHAR), GFP_KERNEL);
	char driver[64];

	if (!key || !room)
		goto out;
	load_others(device, instance, room);
	load_values(device, key, noted, ARRAY_SIZE(noted), room);
	load_class(device, key, room);
	if (gb_devnode_driver(device, driver, sizeof(driver))) {
		driver_key = kasprintf(GFP_KERNEL, CONTROL_SET "Control\\Class\\%s", driver);
		if (driver_key)
			load_values(device, driver_key, noted_of_driver, ARRAY_SIZE(noted_of_driver), room);
		kfree(driver_key);
	}
out:
	kfree(room);
	kfree(key);
}

static void delete_value(const char *path, const char *value)
{
	WCHAR *wide = kcalloc(PATH_CHARS, sizeof(WCHAR), GFP_KERNEL);
	HANDLE key;

	if (wide && NT_SUCCESS(gb_cm_open_key(NULL, wide, gb_ascii_to_utf16(path, wide, PATH_CHARS),
					      GB_OBJ_KERNEL_HANDLE | GB_OBJ_CASE_INSENSITIVE, &key))) {
		gb_cm_delete_value(key, wide, gb_ascii_to_utf16(value, wide, PATH_CHARS));
		gb_ob_close_handle(key);
	}
	kfree(wide);
}

static NTSTATUS write(const char *path, const char *value, u32 type, const void *data, u32 bytes)
{
	NTSTATUS st;

	if (!bytes) {
		delete_value(path, value);
		return STATUS_SUCCESS;
	}
	st = gb_cm_make_key(path);
	return NT_SUCCESS(st) ? gb_cm_write(path, value, type, data, bytes) : st;
}

static const struct noted *find(const struct noted *all, size_t count, const struct property_key *key)
{
	size_t i;

	for (i = 0; i < count; i++)
		if (all[i].id == key->id && !memcmp(all[i].format, &key->format, sizeof(key->format)))
			return &all[i];
	return NULL;
}

NTSTATUS gb_devprops_note(PDEVICE_OBJECT device, const char *instance, const void *wanted, u32 type, const void *data, u32 bytes)
{
	const struct property_key *key = wanted;
	const struct noted *known = find(noted, ARRAY_SIZE(noted), key), *of = NULL;
	char driver[64] = "", *path = NULL;
	WCHAR text[GUID_CHARS];
	NTSTATUS st = STATUS_INSUFFICIENT_RESOURCES;

	if (!known && gb_devnode_driver(device, driver, sizeof(driver)))
		of = find(noted_of_driver, ARRAY_SIZE(noted_of_driver), key);
	if (known || of) {
		if (bytes && type != (known ? known : of)->type)
			return STATUS_INVALID_PARAMETER;
		path = known ? kasprintf(GFP_KERNEL, CONTROL_SET "Enum\\%s", instance) :
			       kasprintf(GFP_KERNEL, CONTROL_SET "Control\\Class\\%s", driver);
		if (path && type == TYPE_GUID && bytes == sizeof(GUID))
			st = write(path, known->value, GB_REG_SZ, text, text_of(data, text, ARRAY_SIZE(text)));
		else if (path)
			st = write(path, (known ? known : of)->value, registry_type(type), data, bytes);
	} else {
		path = kasprintf(GFP_KERNEL, CONTROL_SET "Enum\\%s\\Properties\\{%pUl}\\%04X", instance, &key->format, key->id);
		if (path)
			st = write(path, "", PROPERTY_TYPE(type), data, bytes);
	}
	kfree(path);
	if (NT_SUCCESS(st)) {
		st = gb_pnp_set_dev_prop(device, (PVOID)key, type, bytes, (PVOID)data);
		if (known && known->type == TYPE_GUID && known->format == &of_device && known->id == 10) {
			u8 *room = kzalloc(MOST_BYTES, GFP_KERNEL);

			path = kasprintf(GFP_KERNEL, CONTROL_SET "Enum\\%s", instance);
			if (room && path)
				load_class(device, path, room);
			kfree(path);
			kfree(room);
		}
	}
	return st;
}

NTSTATUS gb_devprops_note_old(PDEVICE_OBJECT device, const char *instance, u32 number, u32 type, const void *data, u32 bytes)
{
	const struct property_key key = { of_device, number + 1 }; /* CM_DRP_* are one less */
	const struct noted *known = find(noted, ARRAY_SIZE(noted), &key);
	GUID guid;

	if (!known)
		return STATUS_NOT_SUPPORTED;
	if (!bytes)
		return gb_devprops_note(device, instance, &key, known->type, NULL, 0);
	if (type != registry_type(known->type))
		return STATUS_INVALID_PARAMETER;
	if (known->type != TYPE_GUID)
		return gb_devprops_note(device, instance, &key, known->type, data, bytes);
	return guid_of(data, bytes, &guid) ? gb_devprops_note(device, instance, &key, TYPE_GUID, &guid, sizeof(guid)) :
					     STATUS_INVALID_PARAMETER;
}

NTSTATUS gb_devprops_note_of_program(const char *instance, u32 number, u32 type, const void *data, u32 bytes)
{
	const struct property_key key = { of_device, number + 1 };
	const struct noted *known = find(noted, ARRAY_SIZE(noted), &key);
	GUID guid;

	if (!known)
		return STATUS_NOT_SUPPORTED;
	if (bytes && (type != registry_type(known->type) || (known->type == TYPE_GUID && !guid_of(data, bytes, &guid))))
		return STATUS_INVALID_PARAMETER;
	if (bytes && known->type == TYPE_GUID)
		return gb_swdevice_set_prop_by_name(false, instance, &key, TYPE_GUID, &guid, sizeof(guid));
	return gb_swdevice_set_prop_by_name(false, instance, &key, known->type, data, bytes);
}

NTSTATUS gb_devprops_old(PDEVICE_OBJECT device, u32 number, void *out, u32 room, u32 *bytes)
{
	/* In the order of DEVICE_REGISTRY_PROPERTY. 0: there is no property for it */
	static const u8 ids[] = { 2, 3, 4, 0, 0, 9, 10, 11, 13, 14, 15, 16, 21, 22, 23, 24, 30, 18, 36, 0, 0, 0, 38 };
	struct property_key key = { of_device, number < ARRAY_SIZE(ids) ? ids[number] : 0 };
	WCHAR text[GUID_CHARS];
	ULONG used = 0, type = 0;
	NTSTATUS st;
	GUID guid;

	*bytes = 0;
	if (!key.id)
		return STATUS_NOT_FOUND;
	if (key.id != 10 && key.id != 38) {
		st = gb_pnp_get_dev_prop(device, &key, room, out, &used, &type);
		*bytes = used;
		return st == STATUS_OBJECT_NAME_NOT_FOUND ? STATUS_NOT_FOUND : st;
	}
	if (!NT_SUCCESS(gb_pnp_get_dev_prop(device, &key, sizeof(guid), &guid, &used, &type)))
		return STATUS_NOT_FOUND;
	*bytes = text_of(&guid, text, ARRAY_SIZE(text));
	if (room < *bytes)
		return STATUS_BUFFER_TOO_SMALL;
	memcpy(out, text, *bytes);
	return STATUS_SUCCESS;
}
