// SPDX-License-Identifier: GPL-2.0-only
/*
 * The database of driver packages, as drvstore.dll sees it through \Device\DeviceApi\CMApi: Windows' setup and its servicing,
 * pnputil and the Device Manager ask it. It lies in the registry, in two parts: packages that a start needs in the hive SYSTEM, the
 * others in a hive of their own, DRIVERS, which is loaded with the first question.
 *
 * What each property comes from was found by comparing Windows 11's answers for its own packages with the hives of its
 * installation medium.
 */
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/slab.h>
#include <linux/string.h>

#include "nt_cm.h"
#include "nt_driverdb.h"
#include "nt_exports.h"
#include "nt_ob.h"

#define NO_MORE_ENTRIES   ((NTSTATUS)0x8000001AL)
#define KEY_BASIC         0U
#define VALUE_PARTIAL     2U
#define PATH_CHARS        400U
#define NAME_CHARS        260U

/* DEVPROP_TYPE_* */
#define TYPE_UINT16       0x05U
#define TYPE_UINT32       0x07U
#define TYPE_UINT64       0x09U
#define TYPE_GUID         0x0DU
#define TYPE_FILETIME     0x10U
#define TYPE_BOOLEAN      0x11U
#define TYPE_STRING       0x12U
#define TYPE_NTSTATUS     0x18U
#define TYPE_STRING_LIST  0x2012U
#define BOOLEAN_TRUE      0xFFU

#define STATUS_FLAG_INBOX 0x02U /* a package of Windows itself */

struct property_key {
	GUID format;
	u32  id;
};

struct partial_value { /* KEY_VALUE_PARTIAL_INFORMATION */
	u32 title, type, bytes;
	u8  data[];
};

struct basic_info { /* KEY_BASIC_INFORMATION */
	u64   written;
	u32   title, name_bytes;
	WCHAR name[NAME_CHARS];
};

static const char *const databases[] = { "SYSTEM", "DRIVERS" };

static NTSTATUS open_path(HANDLE root, const char *path, HANDLE *key)
{
	WCHAR *wide = kmalloc_array(PATH_CHARS, sizeof(WCHAR), GFP_KERNEL);
	NTSTATUS st = STATUS_INSUFFICIENT_RESOURCES;

	*key = NULL;
	if (wide)
		st = gb_cm_open_key(root, wide, gb_ascii_to_utf16(path, wide, PATH_CHARS), GB_OBJ_KERNEL_HANDLE | GB_OBJ_CASE_INSENSITIVE, key);
	kfree(wide);
	if (!NT_SUCCESS(st))
		*key = NULL;
	return st;
}

/* A key of the database with this number, "" for its top. False when there is no such database */
static bool open_part(unsigned int number, const char *part, HANDLE *key)
{
	char path[64];

	if (number)
		(void)gb_cm_load_own_hive(databases[number], "\\SystemRoot\\System32\\config\\DRIVERS");
	snprintf(path, sizeof(path), "\\Registry\\Machine\\%s\\DriverDatabase%s%s", databases[number], part[0] ? "\\" : "", part);
	return NT_SUCCESS(open_path(NULL, path, key));
}

/* ---- Lists ---- */

struct text_list {
	WCHAR *text;
	u32 chars, room;
};

static bool add_text(struct text_list *list, const WCHAR *text, u32 chars)
{
	if (list->chars + chars + 1 > list->room) {
		const u32 room = max(2 * list->room, list->chars + chars + 1 + PATH_CHARS);
		WCHAR *more = kvmalloc_array(room, sizeof(WCHAR), GFP_KERNEL);

		if (!more)
			return false;
		if (list->chars)
			memcpy(more, list->text, list->chars * sizeof(WCHAR));
		kvfree(list->text);
		list->text = more;
		list->room = room;
	}
	memcpy(list->text + list->chars, text, chars * sizeof(WCHAR));
	list->chars += chars;
	list->text[list->chars++] = 0;
	return true;
}

static bool add_subkeys(struct text_list *list, HANDLE key)
{
	struct basic_info *info = kmalloc(sizeof(*info), GFP_KERNEL);
	bool good = info;
	u32 i, used;

	for (i = 0; good; i++) {
		const NTSTATUS st = gb_cm_enumerate_key(key, i, KEY_BASIC, (u8 *)info, sizeof(*info), &used);

		if (st == NO_MORE_ENTRIES)
			break;
		if (NT_SUCCESS(st))
			good = add_text(list, info->name, info->name_bytes / sizeof(WCHAR));
	}
	kfree(info);
	return good;
}

NTSTATUS gb_driverdb_names(u32 kind, WCHAR **out, u32 *bytes)
{
	struct text_list list = {};
	bool good = true;
	unsigned int i;
	HANDLE key;

	for (i = 0; good && i < ARRAY_SIZE(databases); i++) {
		if (!open_part(i, kind == GB_KIND_DRIVER_PACKAGE ? "DriverPackages" : "", &key))
			continue;
		if (kind == GB_KIND_DRIVER_PACKAGE) {
			good = add_subkeys(&list, key);
		} else {
			WCHAR name[16];

			good = add_text(&list, name, gb_ascii_to_utf16(databases[i], name, ARRAY_SIZE(name)));
		}
		gb_ob_close_handle(key);
	}
	if (!good || !add_text(&list, L"", 0)) {
		kvfree(list.text);
		return STATUS_INSUFFICIENT_RESOURCES;
	}
	*out = list.text;
	*bytes = list.chars * sizeof(WCHAR);
	return STATUS_SUCCESS;
}

/* ---- One object ---- */

struct object {
	HANDLE key;
	unsigned int database;
	const char *name;
};

/* The object's key; its database's number. The caller closes the key. */
static NTSTATUS open_object(u32 kind, const char *name, struct object *o)
{
	HANDLE part;

	*o = (struct object){ .name = name };
	if (!name[0] || strchr(name, '\\'))
		return STATUS_OBJECT_NAME_NOT_FOUND;
	for (o->database = 0; o->database < ARRAY_SIZE(databases); o->database++) {
		if (kind == GB_KIND_DRIVER_DATABASE) {
			if (!strcasecmp(name, databases[o->database]))
				return open_part(o->database, "", &o->key) ? STATUS_SUCCESS : STATUS_OBJECT_NAME_NOT_FOUND;
			continue;
		}
		if (!open_part(o->database, "DriverPackages", &part))
			continue;
		(void)open_path(part, name, &o->key);
		gb_ob_close_handle(part);
		if (o->key)
			return STATUS_SUCCESS;
	}
	return STATUS_OBJECT_NAME_NOT_FOUND;
}

NTSTATUS gb_driverdb_open_key(u32 kind, const char *name, HANDLE *key)
{
	struct object o;
	NTSTATUS st = open_object(kind, name, &o);

	*key = NULL;
	if (!NT_SUCCESS(st))
		return st;
	st = gb_cm_open_key(o.key, L"", 0, GB_OBJ_CASE_INSENSITIVE, key);
	gb_ob_close_handle(o.key);
	return st;
}

/* ---- Properties ---- */

#define FORMAT_OBJECT   { 0x0d6c5bd7U, 0xad27U, 0x498dU, { 0x89, 0xff, 0xda, 0x37, 0x2b, 0x38, 0xf7, 0xaf } }
#define FORMAT_DATABASE { 0x8163eb00U, 0x142cU, 0x4f7aU, { 0x94, 0xe1, 0xa2, 0x74, 0xcc, 0x47, 0xdb, 0xba } }
#define FORMAT_PACKAGE  { 0x8163eb01U, 0x142cU, 0x4f7aU, { 0x94, 0xe1, 0xa2, 0x74, 0xcc, 0x47, 0xdb, 0xba } }

enum source {
	A_VALUE,          /* of the key, as it is there */
	PART_OF_VERSION,  /* some bytes of the value "Version" */
	OF_WINDOWS,       /* a constant that packages of Windows have; what it is for others was not seen */
	IS_INBOX,
	IS_SIGNED,
	IS_FIRST,         /* the database that a start needs */
	NAME_OF_DATABASE,
	NAME_OF_FIRST,
	NAME,
	HASH,             /* the end of the name */
	PROVIDER_AND_FILE,
	SIGNER,
	CONFIGURATIONS,
	SCOPES,           /* the same with "ConfigScope" behind each */
	CONSTANT,
};

struct property {
	u32 id;
	u32 type;
	enum source from;
	const WCHAR *value; /* its name */
	u32 number, bytes;  /* a constant, or the place in "Version" with its length */
};

/* In the order in which Windows lists them */
static const struct property package_properties[] = {
	{ 10, TYPE_UINT16, PART_OF_VERSION, NULL, 2, 2 },
	{ 11, TYPE_UINT32, PART_OF_VERSION, NULL, 4, 4 },
	{ 5, TYPE_BOOLEAN, IS_INBOX },
	{ 6, TYPE_BOOLEAN, IS_SIGNED },
	{ 13, TYPE_GUID, PART_OF_VERSION, NULL, 8, 16 },
	{ 14, TYPE_FILETIME, PART_OF_VERSION, NULL, 24, 8 },
	{ 15, TYPE_UINT64, PART_OF_VERSION, NULL, 32, 8 },
	{ 17, TYPE_UINT32, PART_OF_VERSION, NULL, 40, 4 },
	{ 18, TYPE_BOOLEAN, OF_WINDOWS, NULL, BOOLEAN_TRUE, 1 },
	{ 33, TYPE_STRING, PROVIDER_AND_FILE },
	{ 32, TYPE_STRING, NAME },
	{ 38, TYPE_BOOLEAN, OF_WINDOWS, NULL, BOOLEAN_TRUE, 1 },
	{ 40, TYPE_BOOLEAN, OF_WINDOWS, NULL, 0, 1 },
	{ 42, TYPE_STRING, HASH },
	{ 46, TYPE_BOOLEAN, OF_WINDOWS, NULL, 0, 1 },
	{ 29, TYPE_STRING_LIST, CONFIGURATIONS },
	{ 30, TYPE_STRING_LIST, SCOPES },
	{ 2, TYPE_STRING, A_VALUE, L"" },
	{ 7, TYPE_STRING, SIGNER },
	{ 8, TYPE_UINT32, A_VALUE, L"SignerScore" },
	{ 12, TYPE_STRING, A_VALUE, L"Provider" },
	{ 21, TYPE_UINT32, A_VALUE, L"StatusFlags" },
	{ 35, TYPE_UINT64, A_VALUE, L"FileSize" },
};

static const struct property database_properties[] = {
	{ 5, TYPE_BOOLEAN, IS_FIRST },
	{ 6, TYPE_BOOLEAN, CONSTANT, NULL, 0, 1 },
	{ 7, TYPE_BOOLEAN, CONSTANT, NULL, 0, 1 },
	{ 11, TYPE_UINT32, CONSTANT, NULL, 0xD0000000U, 4 },
	{ 15, TYPE_NTSTATUS, CONSTANT, NULL, 0, 4 },
	{ 23, TYPE_BOOLEAN, CONSTANT, NULL, 0, 1 },
	{ 24, TYPE_STRING, NAME_OF_FIRST },
	{ 2, TYPE_UINT32, A_VALUE, L"Version" },
	{ 3, TYPE_UINT16, A_VALUE, L"Architecture", 0, 2 },
	{ 16, TYPE_UINT32, A_VALUE, L"ConfigOptions" },
	{ 17, TYPE_UINT32, A_VALUE, L"SchemaVersion" },
	{ 18, TYPE_FILETIME, A_VALUE, L"UpdateDate" },
	{ 21, TYPE_STRING, A_VALUE, L"SystemRoot" },
};

static NTSTATUS give(const void *data, u32 bytes, u8 *out, u32 room, u32 *needed)
{
	*needed = bytes;
	if (room < bytes)
		return STATUS_BUFFER_TOO_SMALL;
	memcpy(out, data, bytes);
	return STATUS_SUCCESS;
}

static NTSTATUS give_text(const char *text, u8 *out, u32 room, u32 *needed)
{
	const u32 room_chars = strlen(text) + 1;
	WCHAR *wide = kmalloc_array(room_chars, sizeof(WCHAR), GFP_KERNEL);
	NTSTATUS st = STATUS_INSUFFICIENT_RESOURCES;

	if (wide)
		st = give(wide, (gb_ascii_to_utf16(text, wide, room_chars) + 1) * sizeof(WCHAR), out, room, needed);
	kfree(wide);
	return st;
}

/* A value of a key, NULL without it. The caller frees it with kvfree. A zero is behind it. */
static struct partial_value *read_value(HANDLE key, const WCHAR *name)
{
	struct partial_value *value;
	size_t chars = 0;
	u32 needed = 0;

	while (name[chars])
		chars++;
	(void)gb_cm_query_value(key, name, chars, VALUE_PARTIAL, NULL, 0, &needed);
	value = needed ? kvzalloc(needed + sizeof(WCHAR), GFP_KERNEL) : NULL;
	if (value && !NT_SUCCESS(gb_cm_query_value(key, name, chars, VALUE_PARTIAL, (u8 *)value, needed, &needed))) {
		kvfree(value);
		value = NULL;
	}
	return value;
}

static u32 read_number(HANDLE key, const WCHAR *name)
{
	struct partial_value *value = read_value(key, name);
	const u32 number = value && value->bytes >= sizeof(u32) ? *(u32 *)value->data : 0;

	kvfree(value);
	return number;
}

/* The start of a text value as ASCII; "" without it */
static void read_text(HANDLE key, const WCHAR *name, char *out, size_t size)
{
	struct partial_value *value = read_value(key, name);
	UNICODE_STRING text;

	out[0] = '\0';
	if (value) {
		text = (UNICODE_STRING){ min(value->bytes, 510U), 512, (WCHAR *)value->data };
		while (text.Length >= sizeof(WCHAR) && !text.Buffer[text.Length / sizeof(WCHAR) - 1])
			text.Length -= sizeof(WCHAR);
		gb_utf16_to_ascii(&text, out, size);
	}
	kvfree(value);
}

static NTSTATUS give_configurations(const struct object *o, bool with_scope, u8 *out, u32 room, u32 *needed)
{
	struct basic_info *info = kmalloc(sizeof(*info), GFP_KERNEL);
	struct text_list list = {};
	NTSTATUS st = STATUS_NOT_FOUND;
	HANDLE all, one;
	u32 i, used;

	if (!info || !NT_SUCCESS(open_path(o->key, "Configurations", &all))) {
		kfree(info);
		return st;
	}
	for (i = 0; NT_SUCCESS(gb_cm_enumerate_key(all, i, KEY_BASIC, (u8 *)info, sizeof(*info), &used)); i++) {
		u32 chars = info->name_bytes / sizeof(WCHAR);

		if (with_scope && chars + 10 < NAME_CHARS && NT_SUCCESS(gb_cm_open_key(all, info->name, chars, GB_OBJ_KERNEL_HANDLE | GB_OBJ_CASE_INSENSITIVE, &one))) {
			char scope[12];

			snprintf(scope, sizeof(scope), ":%X", read_number(one, L"ConfigScope"));
			chars += gb_ascii_to_utf16(scope, info->name + chars, NAME_CHARS - chars);
			gb_ob_close_handle(one);
		}
		if (!add_text(&list, info->name, chars))
			break;
	}
	gb_ob_close_handle(all);
	if (i && add_text(&list, L"", 0))
		st = give(list.text, list.chars * sizeof(WCHAR), out, room, needed);
	kvfree(list.text);
	kfree(info);
	return st;
}

static NTSTATUS give_property(const struct object *o, const struct property *p, u8 *out, u32 room, u32 *needed)
{
	struct partial_value *value;
	NTSTATUS st = STATUS_NOT_FOUND;
	char text[NAME_CHARS];
	u32 number = 0;

	switch (p->from) {
	case A_VALUE:
	case PART_OF_VERSION:
		value = read_value(o->key, p->from == A_VALUE ? p->value : L"Version");
		if (value && p->from == PART_OF_VERSION && value->bytes >= p->number + p->bytes)
			st = give(value->data + p->number, p->bytes, out, room, needed);
		else if (value && p->from == A_VALUE)
			st = give(value->data, p->bytes ? min(p->bytes, value->bytes) : value->bytes, out, room, needed);
		kvfree(value);
		return st;
	case OF_WINDOWS:
		if (!(read_number(o->key, L"StatusFlags") & STATUS_FLAG_INBOX))
			return st;
		fallthrough;
	case CONSTANT:
		return give(&p->number, p->bytes, out, room, needed);
	case IS_INBOX:
		number = read_number(o->key, L"StatusFlags") & STATUS_FLAG_INBOX ? BOOLEAN_TRUE : 0;
		return give(&number, 1, out, room, needed);
	case IS_SIGNED:
		number = read_number(o->key, L"SignerScore") ? BOOLEAN_TRUE : 0;
		return give(&number, 1, out, room, needed);
	case IS_FIRST:
		number = o->database ? 0 : BOOLEAN_TRUE;
		return give(&number, 1, out, room, needed);
	case NAME_OF_FIRST:
		return o->database ? give_text(databases[0], out, room, needed) : st;
	case NAME_OF_DATABASE:
		return give_text(databases[o->database], out, room, needed);
	case NAME:
		return give_text(o->name, out, room, needed);
	case HASH:
		return strrchr(o->name, '_') ? give_text(strrchr(o->name, '_') + 1, out, room, needed) : st;
	case PROVIDER_AND_FILE:
		read_text(o->key, L"Provider", text, sizeof(text) / 2);
		strcat(text, "-");
		read_text(o->key, L"", text + strlen(text), sizeof(text) / 2 - 1);
		return give_text(text, out, room, needed);
	case SIGNER:
		read_text(o->key, L"SignerName", text, sizeof(text));
		if (!text[0] && (read_number(o->key, L"StatusFlags") & STATUS_FLAG_INBOX))
			strscpy(text, "Microsoft Windows", sizeof(text));
		return text[0] ? give_text(text, out, room, needed) : st;
	case CONFIGURATIONS:
	case SCOPES:
		return give_configurations(o, p->from == SCOPES, out, room, needed);
	}
	return st;
}

static const struct property_key key_of_name = { FORMAT_OBJECT, 2 };
static const struct property property_name = { 2, TYPE_STRING, NAME_OF_DATABASE };

/* The @index-th property that an object of this kind can have; NULL at the end */
static const struct property *property_at(u32 kind, u32 index, struct property_key *key)
{
	static const GUID database = FORMAT_DATABASE, package = FORMAT_PACKAGE;
	const bool is_package = kind == GB_KIND_DRIVER_PACKAGE;
	const struct property *p;

	if (!index) {
		*key = key_of_name;
		return &property_name;
	}
	if (index > (is_package ? ARRAY_SIZE(package_properties) : ARRAY_SIZE(database_properties)))
		return NULL;
	p = (is_package ? package_properties : database_properties) + index - 1;
	*key = (struct property_key){ is_package ? package : database, p->id };
	return p;
}

NTSTATUS gb_driverdb_property(u32 kind, const char *name, const void *wanted, u8 *out, u32 room, u32 *needed, u32 *type)
{
	const struct property *p;
	struct property_key key;
	struct object o;
	NTSTATUS st = open_object(kind, name, &o);
	u32 i;

	if (!NT_SUCCESS(st))
		return st;
	st = STATUS_NOT_FOUND;
	for (i = 0; (p = property_at(kind, i, &key)) != NULL; i++) {
		if (memcmp(&key, wanted, sizeof(key)))
			continue;
		*type = p->type;
		st = give_property(&o, p, out, room, needed);
		break;
	}
	gb_ob_close_handle(o.key);
	return st;
}

NTSTATUS gb_driverdb_property_keys(u32 kind, const char *name, u8 *out, u32 room, u32 *needed)
{
	const struct property *p;
	struct property_key key;
	struct object o;
	NTSTATUS st = open_object(kind, name, &o);
	u32 i, size, used = 0;

	if (!NT_SUCCESS(st))
		return st;
	for (i = 0; (p = property_at(kind, i, &key)) != NULL; i++) {
		if (give_property(&o, p, NULL, 0, &size) != STATUS_BUFFER_TOO_SMALL)
			continue;
		if (used + sizeof(key) <= room)
			memcpy(out + used, &key, sizeof(key));
		used += sizeof(key);
	}
	gb_ob_close_handle(o.key);
	*needed = used;
	return used > room ? STATUS_BUFFER_TOO_SMALL : STATUS_SUCCESS;
}
