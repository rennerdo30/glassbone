// SPDX-License-Identifier: GPL-2.0-only
/*
 * The database of driver packages, as drvstore.dll sees it through \Device\DeviceApi\CMApi: Windows' setup and its servicing,
 * pnputil and the Device Manager ask it. It lies in the registry, in two parts: packages that a start needs in the hive SYSTEM, the
 * others in a hive of their own, DRIVERS, which is loaded with the first question.
 *
 * What each property comes from was found by comparing Windows 11's answers for its own packages with the hives of its
 * installation medium.
 *
 * The installation of a driver writes here, too: the service DeviceInstall starts drvinst.exe, which makes a package, sets its properties
 * one by one, and gives it a name that others find it by ("publishes" it).
 */
#include <linux/ctype.h>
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
#define KEY_SET_VALUE     0x0002U
#define KEY_CREATE_SUB_KEY 0x0004U
#define KEY_DELETE        0x00010000U
#define DEEPEST           8U
#define VERSION_BYTES     48U

/* DEVPROP_TYPE_* */
#define TYPE_UINT16       0x05U
#define TYPE_UINT32       0x07U
#define TYPE_UINT64       0x09U
#define TYPE_GUID         0x0DU
#define TYPE_FILETIME     0x10U
#define TYPE_BOOLEAN      0x11U
#define TYPE_STRING       0x12U
#define TYPE_NTSTATUS     0x18U
#define TYPE_BYTES        0x1003U
#define TYPE_STRING_LIST  0x2012U
#define BOOLEAN_TRUE      0xFFU

#define STATUS_FLAGS_OF_46    0x1007U     /* with one of them property 46 is no, over all packages of a computer */
#define OWN_UNPUBLISHED       L"Unpublished" /* a value of ours */
#define SCORE_OF_WINDOWS      0x0D000003U /* signed as a part of Windows */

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

#define DATABASE_PATH "\\Registry\\Machine\\%s\\DriverDatabase"
static const char *const databases[] = { "SYSTEM", "DRIVERS" };

/* Where the objects of a kind are in a database */
static const char *part_of(u32 kind)
{
	switch (kind) {
	case GB_KIND_DRIVER_PACKAGE:
		return "DriverPackages";
	case GB_KIND_DRIVER_INF:
		return "DriverInfFiles";
	case GB_KIND_DRIVER_FILE:
		return "DriverFiles";
	case GB_KIND_DEVICE_ID:
		return "DeviceIds";
	default:
		return "";
	}
}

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
	snprintf(path, sizeof(path), DATABASE_PATH "%s%s", databases[number], part[0] ? "\\" : "", part);
	return NT_SUCCESS(open_path(NULL, path, key));
}

/* ---- Lists ---- */

struct text_list {
	WCHAR *text;
	u32 chars, room;
};

/* Only the ids of devices have more than one part: "USB\\Class_08" */
static bool is_name(u32 kind, const char *name)
{
	return name[0] && name[0] != '\\' && (kind == GB_KIND_DEVICE_ID || !strchr(name, '\\'));
}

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
		if (!open_part(i, part_of(kind), &key))
			continue;
		if (kind != GB_KIND_DRIVER_DATABASE) {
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

/* The database that is in front of a name, -1 without one; @name goes on behind it */
static int database_in(const char **name)
{
	int i;

	for (i = 0; i < ARRAY_SIZE(databases); i++) {
		const size_t length = strlen(databases[i]);

		if ((*name)[0] == '@' && !strncasecmp(*name + 1, databases[i], length) && (*name)[length + 1] == ':') {
			*name += length + 2;
			return i;
		}
	}
	return -1;
}

/* The object's key; its database's number. The caller closes the key. */
static NTSTATUS open_object(u32 kind, const char *name, struct object *o)
{
	const int only = database_in(&name);
	HANDLE part;

	*o = (struct object){ .name = name };
	if (!is_name(kind, name))
		return STATUS_OBJECT_NAME_NOT_FOUND;
	for (o->database = 0; o->database < ARRAY_SIZE(databases); o->database++) {
		if (only >= 0 && only != o->database)
			continue;
		if (kind == GB_KIND_DRIVER_DATABASE) {
			if (!strcasecmp(name, databases[o->database]))
				return open_part(o->database, "", &o->key) ? STATUS_SUCCESS : STATUS_OBJECT_NAME_NOT_FOUND;
			continue;
		}
		if (!open_part(o->database, part_of(kind), &part))
			continue;
		(void)open_path(part, name, &o->key);
		gb_ob_close_handle(part);
		if (o->key)
			return STATUS_SUCCESS;
	}
	return STATUS_OBJECT_NAME_NOT_FOUND;
}

/* A key and those above it that are missing */
static NTSTATUS create_keys(HANDLE root, const WCHAR *path, u32 chars, HANDLE *key)
{
	NTSTATUS st = STATUS_OBJECT_NAME_INVALID;
	u32 i;

	*key = NULL;
	for (i = 1; i <= chars; i++) {
		if (i < chars && path[i] != '\\')
			continue;
		if (*key)
			gb_ob_close_handle(*key);
		*key = NULL;
		st = gb_cm_create_key(root, path, i, GB_OBJ_KERNEL_HANDLE | GB_OBJ_CASE_INSENSITIVE, NULL, 0, 0, key, NULL);
		if (!NT_SUCCESS(st))
			break;
	}
	return st;
}

/* A new object. Who may make a key where it goes may make it. */
static NTSTATUS create_object(u32 kind, const char *name, struct object *o)
{
	const int database = database_in(&name);
	HANDLE part, may;
	NTSTATUS st;
	WCHAR *wide;

	*o = (struct object){ .name = name, .database = database < 0 ? ARRAY_SIZE(databases) - 1 : database };
	if (kind == GB_KIND_DRIVER_DATABASE || !is_name(kind, name))
		return STATUS_OBJECT_NAME_INVALID;
	if (!open_part(o->database, part_of(kind), &part))
		return STATUS_OBJECT_NAME_NOT_FOUND;
	st = gb_cm_open_key_for_caller(part, L"", 0, KEY_CREATE_SUB_KEY, &may);
	wide = kmalloc_array(NAME_CHARS, sizeof(WCHAR), GFP_KERNEL);
	if (NT_SUCCESS(st)) {
		gb_ob_close_handle(may);
		st = wide ? create_keys(part, wide, gb_ascii_to_utf16(name, wide, NAME_CHARS), &o->key) : STATUS_INSUFFICIENT_RESOURCES;
	}
	kfree(wide);
	gb_ob_close_handle(part);
	return st;
}

NTSTATUS gb_driverdb_open_key(u32 kind, const char *name, ACCESS_MASK access, bool create, HANDLE *key)
{
	struct object o;
	NTSTATUS st = open_object(kind, name, &o);

	*key = NULL;
	if (st == STATUS_OBJECT_NAME_NOT_FOUND && create)
		st = create_object(kind, name, &o);
	if (!NT_SUCCESS(st))
		return st;
	st = gb_cm_open_key_for_caller(o.key, L"", 0, access, key);
	gb_ob_close_handle(o.key);
	return st;
}

/* ---- Properties ---- */

#define FORMAT_OBJECT   { 0x0d6c5bd7U, 0xad27U, 0x498dU, { 0x89, 0xff, 0xda, 0x37, 0x2b, 0x38, 0xf7, 0xaf } }
#define FORMAT_DATABASE { 0x8163eb00U, 0x142cU, 0x4f7aU, { 0x94, 0xe1, 0xa2, 0x74, 0xcc, 0x47, 0xdb, 0xba } }
#define FORMAT_PACKAGE  { 0x8163eb01U, 0x142cU, 0x4f7aU, { 0x94, 0xe1, 0xa2, 0x74, 0xcc, 0x47, 0xdb, 0xba } }
#define FORMAT_INF      { 0x8163eb02U, 0x142cU, 0x4f7aU, { 0x94, 0xe1, 0xa2, 0x74, 0xcc, 0x47, 0xdb, 0xba } }
#define FORMAT_FILE     { 0x8163eb03U, 0x142cU, 0x4f7aU, { 0x94, 0xe1, 0xa2, 0x74, 0xcc, 0x47, 0xdb, 0xba } }
#define FORMAT_ID       { 0x8163eb04U, 0x142cU, 0x4f7aU, { 0x94, 0xe1, 0xa2, 0x74, 0xcc, 0x47, 0xdb, 0xba } }

enum source {
	A_VALUE,          /* of the key, as it is there */
	PART_OF_VERSION,  /* some bytes of the value "Version" */
	IS_INBOX,         /* came with Windows: it is not published as "oem..." */
	IS_PUBLISHED,     /* has its name, and nobody took it back */
	HAS_NO_FLAG_OF_46,
	IS_FIRST,         /* the database that a start needs */
	NAME_OF_DATABASE,
	NAME_OF_FIRST,
	NAME,
	HASH,             /* the end of the name */
	PROVIDER_AND_FILE,
	SIGNER,
	CONFIGURATIONS,
	SCOPES,           /* the same with "ConfigScope" behind each */
	INF_NAMES,        /* the names of the key's values */
	INF_MATCHES,      /* the same with what they say about the match */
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
	{ 6, TYPE_BOOLEAN, IS_PUBLISHED },
	{ 13, TYPE_GUID, PART_OF_VERSION, NULL, 8, 16 },
	{ 14, TYPE_FILETIME, PART_OF_VERSION, NULL, 24, 8 },
	{ 15, TYPE_UINT64, PART_OF_VERSION, NULL, 32, 8 },
	{ 17, TYPE_UINT32, PART_OF_VERSION, NULL, 40, 4 },
	{ 18, TYPE_BOOLEAN, CONSTANT, NULL, BOOLEAN_TRUE, 1 },
	{ 33, TYPE_STRING, PROVIDER_AND_FILE },
	{ 32, TYPE_STRING, NAME },
	{ 38, TYPE_BOOLEAN, IS_INBOX },
	{ 40, TYPE_BOOLEAN, CONSTANT, NULL, 0, 1 },
	{ 42, TYPE_STRING, HASH },
	{ 46, TYPE_BOOLEAN, HAS_NO_FLAG_OF_46 },
	{ 29, TYPE_STRING_LIST, CONFIGURATIONS },
	{ 30, TYPE_STRING_LIST, SCOPES },
	{ 2, TYPE_STRING, A_VALUE, L"" }, /* the published name */
	{ 3, TYPE_STRING, A_VALUE, L"InfName" },
	{ 4, TYPE_STRING, A_VALUE, L"OemPath" },
	{ 7, TYPE_STRING, SIGNER, L"SignerName" },
	{ 8, TYPE_UINT32, A_VALUE, L"SignerScore" },
	{ 12, TYPE_STRING, A_VALUE, L"Provider" },
	{ 21, TYPE_UINT32, A_VALUE, L"StatusFlags" },
	{ 22, TYPE_UINT32, A_VALUE, L"LockLevel" },
	{ 26, TYPE_FILETIME, A_VALUE, L"ImportDate" },
	{ 27, TYPE_UINT32, A_VALUE, L"ClassVersion" },
	{ 35, TYPE_UINT64, A_VALUE, L"FileSize" },
	{ 37, TYPE_STRING, A_VALUE, L"Catalog" },
	{ 43, TYPE_UINT32, A_VALUE, L"OsVersionFloor" },
	/* Only packages that were installed have these, and what they mean was not seen. The names are not those of Windows. */
	{ 41, TYPE_BOOLEAN, A_VALUE, L"Property41" }, /* set before a package is taken apart */
	{ 48, TYPE_UINT64, A_VALUE, L"Property48" },
	{ 50, TYPE_UINT32, A_VALUE, L"Property50" },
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
	{ 4, TYPE_BYTES, A_VALUE, L"OemInfMap" }, /* a bit for each number of an "oem...inf" that is taken */
	{ 16, TYPE_UINT32, A_VALUE, L"ConfigOptions" },
	{ 17, TYPE_UINT32, A_VALUE, L"SchemaVersion" },
	{ 18, TYPE_FILETIME, A_VALUE, L"UpdateDate" },
	{ 21, TYPE_STRING, A_VALUE, L"SystemRoot" },
};

/* A name such as "usb.inf": the packages that have such a file, and which of them is in use */
static const struct property inf_properties[] = {
	{ 2, TYPE_STRING_LIST, A_VALUE, L"" },
	{ 3, TYPE_STRING, A_VALUE, L"Active" },
	{ 4, TYPE_STRING_LIST, A_VALUE, L"Configurations" },
};

/* A file of a driver: the INF that it belongs to */
static const struct property file_properties[] = {
	{ 2, TYPE_STRING, A_VALUE, L"" },
};

static const struct property id_properties[] = {
	{ 3, TYPE_STRING_LIST, INF_MATCHES },
	{ 2, TYPE_STRING_LIST, INF_NAMES },
};

/*
 * The value that the key of a device's id has for each INF file. As text it is "usb.inf\\0" for the id itself, "usb.inf\\1" and so on for
 * the first and the next of the compatible ids, and "usb.inf\\0\\80" with a feature score. Classes have no data: only "usb.inf".
 */
struct match {
	u8 kind;     /* MATCH_ID, MATCH_COMPATIBLE */
	u8 score;    /* NO_SCORE without one */
	u16 place;   /* among the compatible ids, from 0 */
};
#define MATCH_ID         1U
#define MATCH_COMPATIBLE 2U
#define NO_SCORE         0xFFU
#define MATCH_CHARS      16U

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

static bool is_inbox(HANDLE key)
{
	char published[8];

	read_text(key, L"", published, sizeof(published));
	return strncasecmp(published, "oem", 3);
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

struct value_info { /* KEY_VALUE_FULL_INFORMATION */
	u32 title, type, data_at, bytes, name_bytes;
	WCHAR name[NAME_CHARS + MATCH_CHARS];
};
#define VALUE_FULL 1U

static NTSTATUS give_matches(const struct object *o, bool with_data, u8 *out, u32 room, u32 *needed)
{
	struct value_info *info = kmalloc(sizeof(*info), GFP_KERNEL);
	struct text_list list = {};
	NTSTATUS st = STATUS_NOT_FOUND;
	struct match match;
	u32 i, used, chars;

	for (i = 0; info; i++) {
		const NTSTATUS one = gb_cm_enumerate_value(o->key, i, VALUE_FULL, (u8 *)info, sizeof(*info) - MATCH_CHARS * sizeof(WCHAR), &used);

		if (!NT_SUCCESS(one))
			break;
		chars = info->name_bytes / sizeof(WCHAR);
		if (with_data && info->bytes >= sizeof(match)) {
			char text[MATCH_CHARS];

			memcpy(&match, (u8 *)info + info->data_at, sizeof(match));
			used = scnprintf(text, sizeof(text), "\\%X", match.kind == MATCH_COMPATIBLE ? match.place + 1U : match.place);
			if (match.score != NO_SCORE)
				scnprintf(text + used, sizeof(text) - used, "\\%X", match.score);
			chars += gb_ascii_to_utf16(text, info->name + chars, MATCH_CHARS);
		}
		if (!add_text(&list, info->name, chars))
			break;
	}
	if (i && add_text(&list, L"", 0))
		st = give(list.text, list.chars * sizeof(WCHAR), out, room, needed);
	kvfree(list.text);
	kfree(info);
	return st;
}

/* Every INF file that knows this id of a device. Extensions, which only add something to another driver, are left out. */
void gb_driverdb_each_match(const char *id, void (*found)(void *context, const char *inf, const struct gb_driver_match *match),
			    void *context)
{
	struct value_info *info = kmalloc(sizeof(*info), GFP_KERNEL);
	char path[64], inf[64];
	HANDLE ids, one;
	u32 i, k, used;

	for (i = 0; info && i < ARRAY_SIZE(databases); i++) {
		if (!is_name(GB_KIND_DEVICE_ID, id) || !open_part(i, part_of(GB_KIND_DEVICE_ID), &ids))
			continue;
		(void)open_path(ids, id, &one);
		gb_ob_close_handle(ids);
		if (!one)
			continue;
		snprintf(path, sizeof(path), DATABASE_PATH, databases[i]);
		for (k = 0; NT_SUCCESS(gb_cm_enumerate_value(one, k, VALUE_FULL, (u8 *)info, sizeof(*info), &used)); k++) {
			UNICODE_STRING name = { (USHORT)info->name_bytes, (USHORT)info->name_bytes, info->name };
			struct match match;

			if (info->bytes < sizeof(match) || gb_utf16_to_ascii(&name, inf, sizeof(inf)) <= 0)
				continue;
			memcpy(&match, (u8 *)info + info->data_at, sizeof(match));
			if (match.kind != MATCH_ID && match.kind != MATCH_COMPATIBLE)
				continue;
			found(context, inf, &(struct gb_driver_match){ path, match.kind == MATCH_COMPATIBLE, match.score, match.place });
		}
		gb_ob_close_handle(one);
	}
	kfree(info);
}

static NTSTATUS give_property(const struct object *o, const struct property *p, u8 *out, u32 room, u32 *needed)
{
	struct partial_value *value;
	NTSTATUS st = STATUS_NOT_FOUND;
	char text[NAME_CHARS];
	u32 number = 0, used;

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
	case CONSTANT:
		return give(&p->number, p->bytes, out, room, needed);
	case IS_INBOX:
		number = is_inbox(o->key) ? BOOLEAN_TRUE : 0;
		return give(&number, 1, out, room, needed);
	case HAS_NO_FLAG_OF_46:
		number = read_number(o->key, L"StatusFlags") & STATUS_FLAGS_OF_46 ? 0 : BOOLEAN_TRUE;
		return give(&number, 1, out, room, needed);
	case IS_PUBLISHED:
		read_text(o->key, L"", text, sizeof(text));
		number = text[0] && !read_number(o->key, OWN_UNPUBLISHED) ? BOOLEAN_TRUE : 0;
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
		used = strlen(text);
		read_text(o->key, L"InfName", text + used, sizeof(text) / 2 - 1);
		if (!text[used])
			read_text(o->key, L"", text + used, sizeof(text) / 2 - 1);
		return give_text(text, out, room, needed);
	case SIGNER:
		read_text(o->key, L"SignerName", text, sizeof(text));
		if (!text[0] && (is_inbox(o->key) || read_number(o->key, L"SignerScore") == SCORE_OF_WINDOWS))
			strscpy(text, "Microsoft Windows", sizeof(text));
		return text[0] ? give_text(text, out, room, needed) : st;
	case CONFIGURATIONS:
	case SCOPES:
		return give_configurations(o, p->from == SCOPES, out, room, needed);
	case INF_NAMES:
	case INF_MATCHES:
		return give_matches(o, p->from == INF_MATCHES, out, room, needed);
	}
	return st;
}

static const struct property_key key_of_name = { FORMAT_OBJECT, 2 };
static const struct property property_name = { 2, TYPE_STRING, NAME_OF_DATABASE };

/* The @index-th property that an object of this kind can have; NULL at the end */
static const struct property *property_at(u32 kind, u32 index, struct property_key *key)
{
	static const struct {
		u32 kind, count;
		GUID format;
		const struct property *all;
	} kinds[] = {
		{ GB_KIND_DRIVER_DATABASE, ARRAY_SIZE(database_properties), FORMAT_DATABASE, database_properties },
		{ GB_KIND_DRIVER_PACKAGE, ARRAY_SIZE(package_properties), FORMAT_PACKAGE, package_properties },
		{ GB_KIND_DRIVER_INF, ARRAY_SIZE(inf_properties), FORMAT_INF, inf_properties },
		{ GB_KIND_DRIVER_FILE, ARRAY_SIZE(file_properties), FORMAT_FILE, file_properties },
		{ GB_KIND_DEVICE_ID, ARRAY_SIZE(id_properties), FORMAT_ID, id_properties },
	};
	const struct property *p;
	u32 i;

	if (!index) {
		*key = key_of_name;
		return &property_name;
	}
	for (i = 0; i < ARRAY_SIZE(kinds); i++) {
		if (kinds[i].kind != kind || index > kinds[i].count)
			continue;
		p = &kinds[i].all[index - 1];
		*key = (struct property_key){ kinds[i].format, p->id };
		return p;
	}
	return NULL;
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

/* The registry has fewer types than properties have. */
static u32 registry_type(u32 type)
{
	switch (type) {
	case TYPE_STRING:
		return GB_REG_SZ;
	case TYPE_STRING_LIST:
		return GB_REG_MULTI_SZ;
	case TYPE_UINT16:
	case TYPE_UINT32:
	case TYPE_NTSTATUS:
		return GB_REG_DWORD;
	case TYPE_UINT64:
		return GB_REG_QWORD;
	default:
		return GB_REG_BINARY;
	}
}

static NTSTATUS write_value(HANDLE key, const WCHAR *name, u32 type, const void *data, u32 bytes)
{
	size_t chars = 0;

	while (name[chars])
		chars++;
	if (bytes)
		return gb_cm_set_value(key, name, chars, type, data, bytes);
	(void)gb_cm_delete_value(key, name, chars); /* fine as well when it was not there */
	return STATUS_SUCCESS;
}

/* Several properties share the value "Version". */
static NTSTATUS write_version(HANDLE key, const struct property *p, const void *data, u32 bytes)
{
	struct partial_value *old = read_value(key, L"Version");
	u8 version[VERSION_BYTES] = { 0xff, 0xff };

	if (old)
		memcpy(version, old->data, min_t(u32, old->bytes, sizeof(version)));
	kvfree(old);
	if (bytes != p->bytes || p->number + bytes > sizeof(version))
		return STATUS_INVALID_PARAMETER;
	memcpy(version + p->number, data, bytes);
	return write_value(key, L"Version", GB_REG_BINARY, version, sizeof(version));
}

/* "usb.inf\\0\\80" into its name, which ends at the first backslash, and the data of the value */
static bool read_match(WCHAR *text, struct match *match)
{
	u32 numbers[2] = { 0, NO_SCORE }, i, n = 0;
	bool has_data = false;

	for (i = 0; text[i]; i++) {
		if (text[i] == '\\') {
			if (n == ARRAY_SIZE(numbers))
				return false;
			text[i] = 0;
			numbers[n++] = 0;
			has_data = true;
		} else if (n) {
			const char c = text[i] < 0x80 ? (char)tolower(text[i]) : 0;
			const int digit = isdigit(c) ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;

			if (digit < 0 || numbers[n - 1] > 0xFFFU)
				return false;
			numbers[n - 1] = numbers[n - 1] << 4 | digit;
		}
	}
	*match = (struct match){ numbers[0] ? MATCH_COMPATIBLE : MATCH_ID, (u8)numbers[1], numbers[0] ? (u16)(numbers[0] - 1) : 0 };
	return has_data;
}

/* The list is all that the id has: values that are not in it go. */
static NTSTATUS write_matches(HANDLE key, const void *data, u32 bytes)
{
	struct value_info *info = kmalloc(sizeof(*info), GFP_KERNEL);
	WCHAR *list = kvzalloc(bytes + 2 * sizeof(WCHAR), GFP_KERNEL), *p;
	NTSTATUS st = info && list ? STATUS_SUCCESS : STATUS_INSUFFICIENT_RESOURCES;
	struct match match;
	u32 used;

	while (NT_SUCCESS(st) && NT_SUCCESS(gb_cm_enumerate_value(key, 0, VALUE_FULL, (u8 *)info, sizeof(*info), &used)))
		st = gb_cm_delete_value(key, info->name, info->name_bytes / sizeof(WCHAR));
	if (list)
		memcpy(list, data, bytes);
	for (p = list; NT_SUCCESS(st) && *p;) {
		size_t chars = 0, all = 0;

		while (p[all])
			all++;
		if (read_match(p, &match))
			used = sizeof(match);
		else
			used = 0;
		while (p[chars])
			chars++;
		st = gb_cm_set_value(key, p, chars, used ? GB_REG_BINARY : GB_REG_NONE, (const u8 *)&match, used);
		p += all + 1;
	}
	kvfree(list);
	kfree(info);
	return st;
}

/* An object that the calling program may change; the kernel's handle is for the work */
static NTSTATUS open_to_change(u32 kind, const char *name, ACCESS_MASK access, struct object *o)
{
	NTSTATUS st = open_object(kind, name, o);
	HANDLE may;

	if (!NT_SUCCESS(st))
		return st;
	st = gb_cm_open_key_for_caller(o->key, L"", 0, access, &may);
	if (NT_SUCCESS(st))
		gb_ob_close_handle(may);
	else
		gb_ob_close_handle(o->key);
	return st;
}

NTSTATUS gb_driverdb_set_property(u32 kind, const char *name, const void *wanted, u32 type, const void *data, u32 bytes)
{
	const struct property_key *asked = wanted;
	const struct property *p;
	struct property_key key;
	struct object o;
	NTSTATUS st = open_to_change(kind, name, KEY_SET_VALUE, &o);
	u32 i, number;

	if (!NT_SUCCESS(st))
		return st;
	st = STATUS_NOT_SUPPORTED;
	for (i = 0; (p = property_at(kind, i, &key)) != NULL; i++) {
		if (memcmp(&key, wanted, sizeof(key)))
			continue;
		if (p->from == PART_OF_VERSION) {
			st = write_version(o.key, p, data, bytes);
		} else if (p->from == IS_PUBLISHED) {
			number = 1;
			st = write_value(o.key, OWN_UNPUBLISHED, GB_REG_DWORD, &number, bytes && *(const u8 *)data ? 0 : sizeof(number));
		} else if (p->from == A_VALUE && type == TYPE_UINT16 && bytes == sizeof(u16)) {
			number = *(const u16 *)data;
			st = write_value(o.key, p->value, GB_REG_DWORD, &number, sizeof(number));
		} else if (p->from == INF_MATCHES) {
			st = write_matches(o.key, data, bytes);
		} else if (p->from == A_VALUE || p->from == SIGNER) {
			st = write_value(o.key, p->value, registry_type(type), data, bytes);
		}
		break;
	}
	gb_ob_close_handle(o.key);
	if (st == STATUS_NOT_SUPPORTED && !bytes)
		st = STATUS_SUCCESS; /* it is not there */
	if (st == STATUS_NOT_SUPPORTED)
		pr_info_ratelimited("glassbone: %s sets property %08x/%u (type %#x, %u bytes) of %s in the driver database, which is not built\n",
				    current->comm, asked->format.Data1, asked->id, type, bytes, name);
	return st;
}

/* A key with everything below it */
static NTSTATUS delete_tree(HANDLE key, u32 depth)
{
	struct basic_info *info = kmalloc(sizeof(*info), GFP_KERNEL);
	NTSTATUS st = info && depth < DEEPEST ? STATUS_SUCCESS : STATUS_INSUFFICIENT_RESOURCES;
	HANDLE below;
	u32 used;

	while (NT_SUCCESS(st) && NT_SUCCESS(gb_cm_enumerate_key(key, 0, KEY_BASIC, (u8 *)info, sizeof(*info), &used))) {
		st = gb_cm_open_key(key, info->name, info->name_bytes / sizeof(WCHAR), GB_OBJ_KERNEL_HANDLE | GB_OBJ_CASE_INSENSITIVE, &below);
		if (NT_SUCCESS(st)) {
			st = delete_tree(below, depth + 1);
			gb_ob_close_handle(below);
		}
	}
	kfree(info);
	return NT_SUCCESS(st) ? gb_cm_delete_key(key) : st;
}

NTSTATUS gb_driverdb_delete(u32 kind, const char *name)
{
	struct object o;
	NTSTATUS st = kind == GB_KIND_DRIVER_DATABASE ? STATUS_ACCESS_DENIED : open_to_change(kind, name, KEY_DELETE, &o);

	if (!NT_SUCCESS(st))
		return st;
	st = delete_tree(o.key, 0);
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
