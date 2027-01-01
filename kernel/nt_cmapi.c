// SPDX-License-Identifier: GPL-2.0-only
/*
 * \Device\DeviceApi\CMApi: what cfgmgr32.dll asks about devices, their classes and their interfaces.
 */
#include <linux/compat.h>
#include <linux/kernel.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uaccess.h>

#include "nt_cm.h"
#include "nt_cmapi.h"
#include "nt_devquery.h"
#include "nt_devnode.h"
#include "nt_driverdb.h"
#include "nt_exports.h"
#include "nt_ob.h"
#include "nt_pnp.h"
#include "nt_se.h"
#include "nt_wow64.h"

#define GB_STATUS_NO_MORE_ENTRIES ((NTSTATUS)0x8000001AL)
#define GB_STATUS_INVALID_DEV_REQ ((NTSTATUS)0xC0000010L)

#define GB_IOCTL_DEVAPI_GET_DEV_ID_LIST       0x00470803U
#define GB_IOCTL_DEVAPI_GET_IFACE_LIST        0x00470807U
#define GB_IOCTL_DEVAPI_ENUM_NAMES            0x0047080BU
#define GB_IOCTL_DEVAPI_GET_OBJ_PROP_KEYS     0x0047080FU
#define GB_IOCTL_DEVAPI_GET_OBJ_PROP          0x00470813U
#define GB_IOCTL_DEVAPI_SET_OBJ_PROP          0x00470817U
#define GB_IOCTL_DEVAPI_GET_REG_PROP          0x0047081BU
#define GB_IOCTL_DEVAPI_SET_REG_PROP          0x0047081FU
#define GB_IOCTL_DEVAPI_GET_RELATED_DEV       0x00470823U
#define GB_IOCTL_DEVAPI_GET_DEV_STATUS        0x00470827U
#define GB_IOCTL_DEVAPI_STOP_DEVICE           0x00470833U
#define GB_IOCTL_DEVAPI_GET_IFACE_ALIAS       0x0047083FU
#define GB_IOCTL_DEVAPI_VALIDATE_DEV_INST     0x00470843U
#define GB_IOCTL_DEVAPI_UNINSTALL_DEVICE      0x0047084BU
#define GB_IOCTL_DEVAPI_CONTROL_DEVICE        0x0047084FU
#define GB_IOCTL_DEVAPI_OPEN_IFACE_KEY        0x00470853U
#define GB_IOCTL_DEVAPI_OPEN_DEV_KEY          0x0047085BU
#define GB_IOCTL_DEVAPI_OPEN_CLASS_KEY        0x00470863U
#define GB_IOCTL_DEVAPI_OPEN_OBJ_KEY          0x0047086BU
#define GB_IOCTL_DEVAPI_DELETE_OBJ            0x00470873U
#define GB_IOCTL_DEVAPI_LIST_DRIVER_DATABASE  0x00470877U

static NTSTATUS gb_cmapi_read_user_str(u64 user_ptr, u32 byte_len,
				       char *out, size_t cap, bool optional)
{
	WCHAR *wbuf;
	size_t wchars, i, pos = 0;

	if (!out || cap == 0)
		return STATUS_INVALID_PARAMETER;
	out[0] = '\0';

	if (byte_len == 0)
		return optional ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
	if (!user_ptr || byte_len < sizeof(WCHAR) || byte_len > 2048U)
		return STATUS_INVALID_PARAMETER;
	if (user_ptr & 1ULL)
		return (NTSTATUS)0x80000002L; /* STATUS_DATATYPE_MISALIGNMENT */

	wbuf = kmalloc(byte_len + sizeof(WCHAR), GFP_KERNEL);
	if (!wbuf)
		return STATUS_INSUFFICIENT_RESOURCES;
	if (copy_from_user(wbuf, u64_to_user_ptr(user_ptr), byte_len)) {
		kfree(wbuf);
		return STATUS_ACCESS_VIOLATION;
	}
	wchars = byte_len / sizeof(WCHAR);
	for (i = 0; i < wchars && wbuf[i] != 0 && pos + 1 < cap; i++)
		out[pos++] = (wbuf[i] < 0x80U) ? (char)wbuf[i] : '?';
	out[pos] = '\0';
	kfree(wbuf);
	return STATUS_SUCCESS;
}

static NTSTATUS gb_cmapi_reply_data(u64 out_ptr, u32 out_len, u32 hdr_cb_size,
				    NTSTATUS inner_st, u32 data_bytes, u32 extra_u32,
				    const void *payload, bool exact_info, u64 *out_info)
{
	u8 __user *dest = u64_to_user_ptr(out_ptr);
	u32 hdr[5];
	u32 hdr_sz, avail, total_info;

	(void)exact_info;
	hdr_sz = (hdr_cb_size >= (u32)sizeof(hdr)) ? hdr_cb_size : (u32)sizeof(hdr);
	if (!out_ptr || out_len < (u32)sizeof(hdr))
		return STATUS_INVALID_PARAMETER;
	avail = out_len - (u32)sizeof(hdr);

	memset(hdr, 0, sizeof(hdr));
	hdr[0] = hdr_sz;
	hdr[1] = (u32)inner_st;
	hdr[2] = data_bytes;
	hdr[3] = extra_u32;

	if (!NT_SUCCESS(inner_st)) {
		if (copy_to_user(dest, hdr, sizeof(hdr)))
			return STATUS_ACCESS_VIOLATION;
		*out_info = sizeof(hdr);
		return STATUS_SUCCESS;
	}
	if (data_bytes > avail) {
		hdr[1] = (u32)STATUS_BUFFER_TOO_SMALL;
		if (copy_to_user(dest, hdr, sizeof(hdr)))
			return STATUS_ACCESS_VIOLATION;
		*out_info = sizeof(hdr);
		return STATUS_SUCCESS;
	}
	total_info = (u32)sizeof(hdr) + data_bytes;
	if (!access_ok(dest, total_info) || copy_to_user(dest, hdr, 0x10U))
		return STATUS_ACCESS_VIOLATION;
	if (data_bytes > 0 && payload && copy_to_user(dest + 0x10U, payload, data_bytes))
		return STATUS_ACCESS_VIOLATION;
	/* As on Windows the head counts whole, though the data begin in it: the last four bytes are not written. */
	*out_info = total_info;
	return STATUS_SUCCESS;
}

static NTSTATUS gb_cmapi_reply_status(u64 out_ptr, u32 out_len, NTSTATUS inner_st, u64 *out_info)
{
	u32 hdr[2];

	if (!out_ptr || out_len < sizeof(hdr))
		return STATUS_INVALID_PARAMETER;
	hdr[0] = sizeof(hdr);
	hdr[1] = (u32)inner_st;
	if (copy_to_user(u64_to_user_ptr(out_ptr), hdr, sizeof(hdr)))
		return STATUS_ACCESS_VIOLATION;
	*out_info = sizeof(hdr);
	return STATUS_SUCCESS;
}

static NTSTATUS gb_cmapi_reply_handle(u64 out_ptr, u32 out_len, NTSTATUS inner_st,
				      HANDLE h, u64 *out_info)
{
	struct {
		u32 cb_size;
		u32 status;
		u64 handle;
	} rep = { };
	const u32 bytes = gb_wow64_caller() ? offsetof(typeof(rep), handle) + sizeof(u32) : sizeof(rep);

	if (!out_ptr || out_len < bytes) {
		if (NT_SUCCESS(inner_st) && h)
			gb_ob_close_handle(h);
		return STATUS_INVALID_PARAMETER;
	}
	rep.cb_size = bytes;
	rep.status = (u32)inner_st;
	rep.handle = NT_SUCCESS(inner_st) ? (u64)(uintptr_t)h : 0ULL;
	if (copy_to_user(u64_to_user_ptr(out_ptr), &rep, bytes)) {
		if (NT_SUCCESS(inner_st) && h)
			gb_ob_close_handle(h);
		return STATUS_ACCESS_VIOLATION;
	}
	*out_info = bytes;
	return STATUS_SUCCESS;
}

static int hex_nibble(char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return 10 + (c - 'a');
	if (c >= 'A' && c <= 'F')
		return 10 + (c - 'A');
	return -1;
}

static bool parse_hex_byte(const char *s, u8 *out)
{
	int hi = hex_nibble(s[0]);
	int lo = hex_nibble(s[1]);

	if (hi < 0 || lo < 0)
		return false;
	*out = (u8)(hi * 16 + lo);
	return true;
}

static bool parse_guid(const char *s, GUID *out)
{
	u8 b[16];
	u8 raw[16];
	static const int pos[16] = {
		1, 3, 5, 7, 10, 12, 15, 17, 20, 22, 25, 27, 29, 31, 33, 35
	};
	int i;

	if (!s || strlen(s) != 38 || s[0] != '{' || s[9] != '-' ||
	    s[14] != '-' || s[19] != '-' || s[24] != '-' || s[37] != '}')
		return false;
	for (i = 0; i < 16; i++) {
		if (!parse_hex_byte(s + pos[i], &b[i]))
			return false;
	}
	raw[0] = b[3]; raw[1] = b[2]; raw[2] = b[1]; raw[3] = b[0];
	raw[4] = b[5]; raw[5] = b[4];
	raw[6] = b[7]; raw[7] = b[6];
	memcpy(raw + 8, b + 8, 8);
	if (out)
		memcpy(out, raw, sizeof(raw));
	return true;
}

/* ---- the properties of classes ---- */

/* DEVPROP_TYPE_* */
#define TYPE_NUMBER         0x07U
#define TYPE_FILETIME       0x10U
#define TYPE_BOOLEAN        0x11U
#define TYPE_STRING         0x12U
#define TYPE_SECURITY       0x13U
#define TYPE_INDIRECT       0x19U /* "@file,-number": cfgmgr32.dll looks the text up */
#define TYPE_STRING_LIST    0x2012U
#define TYPE_IN_REGISTRY    0xFFFF0000U /* in front of the type of a value below "Properties" */
#define BOOLEAN_TRUE        0xFFU

#define KIND_SETUP_CLASS    2U
#define KIND_CLASS_OF_INTERFACES 3U

#define KEY_BASIC           0U
#define VALUE_PARTIAL       2U
#define CLASS_PATH_CHARS    160U
#define PROPERTY_ID_CHARS   4U

struct property_key {
	GUID format;
	u32  id;
};

struct partial_value { /* KEY_VALUE_PARTIAL_INFORMATION */
	u32 title;
	u32 type;
	u32 bytes;
	u8  data[];
};

#define FORMAT_CLASS   { 0x259abffcU, 0x50a7U, 0x47ceU, { 0xaf, 0x08, 0x68, 0xc9, 0xa7, 0xd7, 0x33, 0x66 } }
#define FORMAT_DEVICES { 0x4321918bU, 0xf69eU, 0x470dU, { 0xa5, 0xde, 0x4d, 0x88, 0xc7, 0x5a, 0xd2, 0x4b } }
#define FORMAT_NAME    { 0xb725f130U, 0x47efU, 0x101aU, { 0xa5, 0xf1, 0x02, 0x60, 0x8c, 0x9e, 0xeb, 0xac } }

/* DEVPKEY_DeviceClass_*: the values of the key of a class, in the order in which Windows lists them */
static const struct class_value {
	struct property_key key;
	const WCHAR *name;  /* NULL: the time of the last change of the key */
	u32  type;
	bool below;         /* a value of the key "Properties" */
} class_values[] = {
	{ { FORMAT_CLASS, 3 }, L"Class", TYPE_STRING },
	{ { FORMAT_CLASS, 2 }, L"ClassDesc", TYPE_STRING },
	{ { FORMAT_DEVICES, 19 }, L"UpperFilters", TYPE_STRING_LIST },
	{ { FORMAT_DEVICES, 20 }, L"LowerFilters", TYPE_STRING_LIST },
	{ { FORMAT_DEVICES, 25 }, L"Security", TYPE_SECURITY, true },
	{ { FORMAT_DEVICES, 27 }, L"DeviceType", TYPE_NUMBER, true },
	{ { FORMAT_DEVICES, 28 }, L"Exclusive", TYPE_NUMBER, true },
	{ { FORMAT_DEVICES, 29 }, L"DeviceCharacteristics", TYPE_NUMBER, true },
	{ { FORMAT_CLASS, 4 }, L"Icon", TYPE_STRING },
	{ { FORMAT_CLASS, 5 }, L"Installer32", TYPE_STRING },
	{ { FORMAT_CLASS, 6 }, L"EnumPropPages32", TYPE_STRING },
	{ { FORMAT_CLASS, 7 }, L"NoInstallClass", TYPE_BOOLEAN },
	{ { FORMAT_CLASS, 8 }, L"NoDisplayClass", TYPE_BOOLEAN },
	{ { FORMAT_CLASS, 9 }, L"SilentInstall", TYPE_BOOLEAN },
	{ { FORMAT_CLASS, 10 }, L"NoUseClass", TYPE_BOOLEAN },
	{ { FORMAT_CLASS, 11 }, L"Default Service", TYPE_STRING },
	{ { FORMAT_CLASS, 12 }, L"IconPath", TYPE_STRING_LIST },
	{ { FORMAT_CLASS, 13 }, L"LowerLogoVersion", TYPE_STRING },
	{ { FORMAT_CLASS, 14 }, NULL, TYPE_FILETIME },
	{ { FORMAT_NAME, 10 }, L"ClassDesc", TYPE_STRING },
};

/* DEVPKEY_DeviceInterfaceClass_DefaultInterface */
static const struct property_key key_default_interface = {
	{ 0x14c83a99U, 0x0b3fU, 0x44b7U, { 0xbe, 0x4c, 0xa1, 0x78, 0xd3, 0x99, 0x05, 0x64 } }, 2
};

struct class_keys {
	HANDLE of_class;
	HANDLE properties; /* NULL: there is none */
};

static void class_close(struct class_keys *keys)
{
	if (keys->properties)
		gb_ob_close_handle(keys->properties);
	if (keys->of_class)
		gb_ob_close_handle(keys->of_class);
}

static NTSTATUS class_open(u32 kind, const char *name, struct class_keys *keys)
{
	static const WCHAR properties[] = L"Properties";
	char path[CLASS_PATH_CHARS];
	WCHAR wide[CLASS_PATH_CHARS];
	NTSTATUS st;
	int chars;

	memset(keys, 0, sizeof(*keys));
	if (!parse_guid(name, NULL))
		return STATUS_OBJECT_NAME_NOT_FOUND;
	snprintf(path, sizeof(path), "\\Registry\\Machine\\System\\CurrentControlSet\\Control\\%s\\%s",
		 kind == KIND_SETUP_CLASS ? "Class" : "DeviceClasses", name);
	chars = gb_ascii_to_utf16(path, wide, ARRAY_SIZE(wide));
	st = gb_cm_open_key(NULL, wide, chars, GB_OBJ_KERNEL_HANDLE | GB_OBJ_CASE_INSENSITIVE, &keys->of_class);
	if (!NT_SUCCESS(st)) {
		keys->of_class = NULL;
		return STATUS_OBJECT_NAME_NOT_FOUND;
	}
	if (!NT_SUCCESS(gb_cm_open_key(keys->of_class, properties, ARRAY_SIZE(properties) - 1,
				       GB_OBJ_KERNEL_HANDLE | GB_OBJ_CASE_INSENSITIVE, &keys->properties)))
		keys->properties = NULL;
	return STATUS_SUCCESS;
}

static size_t text_chars(const WCHAR *text)
{
	size_t chars = 0;

	while (text[chars])
		chars++;
	return chars;
}

/* A value of a key, NULL without it. The caller frees it with kvfree. */
static struct partial_value *read_value(HANDLE key, const WCHAR *name)
{
	const size_t chars = text_chars(name);
	struct partial_value *value;
	u32 needed = 0;
	NTSTATUS st;

	if (!key)
		return NULL;
	st = gb_cm_query_value(key, name, chars, VALUE_PARTIAL, NULL, 0, &needed);
	while (needed) {
		const u32 room = needed;

		value = kvzalloc(room + sizeof(WCHAR), GFP_KERNEL);
		if (!value)
			return NULL;
		st = gb_cm_query_value(key, name, chars, VALUE_PARTIAL, (u8 *)value, room, &needed);
		if (NT_SUCCESS(st))
			return value;
		kvfree(value);
		if (needed <= room)
			break;
	}
	return NULL;
}

/* The value that a program put below "Properties\{format}\id", as CM_Set_Class_Property does */
static struct partial_value *stored_property(HANDLE properties, const struct property_key *key)
{
	char path[64];
	WCHAR wide[64];
	struct partial_value *value;
	HANDLE h;

	if (!properties)
		return NULL;
	snprintf(path, sizeof(path), "{%pUl}\\%04X", &key->format, key->id);
	if (!NT_SUCCESS(gb_cm_open_key(properties, wide, gb_ascii_to_utf16(path, wide, ARRAY_SIZE(wide)),
				       GB_OBJ_KERNEL_HANDLE | GB_OBJ_CASE_INSENSITIVE, &h)))
		return NULL;
	value = read_value(h, L"");
	gb_ob_close_handle(h);
	if (value && (value->type & TYPE_IN_REGISTRY) != TYPE_IN_REGISTRY) {
		kvfree(value);
		return NULL;
	}
	return value;
}

static NTSTATUS give(const void *data, u32 bytes, u32 type, u8 *out, u32 room, u32 *needed, u32 *out_type)
{
	*needed = bytes;
	*out_type = type;
	if (room < bytes)
		return STATUS_BUFFER_TOO_SMALL;
	memcpy(out, data, bytes);
	return STATUS_SUCCESS;
}

static NTSTATUS give_class_value(const struct class_keys *keys, const struct class_value *known, u8 *out, u32 room, u32 *needed,
				 u32 *out_type)
{
	struct { u64 written; u32 title, name_bytes; WCHAR name[64]; } info; /* KEY_BASIC_INFORMATION */
	struct partial_value *value;
	u32 type = known->type, used;
	NTSTATUS st;

	if (!known->name) {
		st = gb_cm_query_key(keys->of_class, KEY_BASIC, (u8 *)&info, sizeof(info), &used);
		return NT_SUCCESS(st) ? give(&info.written, sizeof(info.written), type, out, room, needed, out_type) : st;
	}
	value = read_value(known->below ? keys->properties : keys->of_class, known->name);
	if (!value)
		return STATUS_NOT_FOUND;
	if (type == TYPE_BOOLEAN) {
		const u8 yes = value->bytes >= sizeof(WCHAR) && *(const WCHAR *)value->data == '1' ? BOOLEAN_TRUE : 0;

		st = give(&yes, sizeof(yes), type, out, room, needed, out_type);
	} else {
		if (type == TYPE_STRING && value->bytes >= sizeof(WCHAR) && *(const WCHAR *)value->data == '@')
			type = TYPE_INDIRECT;
		st = give(value->data, value->bytes, type, out, room, needed, out_type);
	}
	kvfree(value);
	return st;
}

/* The first interface of a class that is there, NULL without one. The caller frees it with kvfree. */
static WCHAR *default_interface(const char *name, u32 *bytes)
{
	WCHAR *list = NULL;
	size_t used = 0;
	GUID class;

	if (!parse_guid(name, &class))
		return NULL;
	if (NT_SUCCESS(gb_pnp_query_device_interfaces_utf16(&class, true, &list, &used)))
		(void)gb_swdevice_append_interfaces_utf16(&class, NULL, true, &list, &used);
	if (!list || used <= sizeof(WCHAR) || !list[0]) {
		kvfree(list);
		return NULL;
	}
	*bytes = (u32)((text_chars(list) + 1) * sizeof(WCHAR));
	return list;
}

static NTSTATUS class_property(u32 kind, const char *name, const void *wanted, u8 *out, u32 room, u32 *needed, u32 *type)
{
	NTSTATUS st = STATUS_NOT_FOUND;
	struct partial_value *value;
	struct property_key key;
	struct class_keys keys;
	unsigned int i;

	memcpy(&key, wanted, sizeof(key));
	if (kind == KIND_CLASS_OF_INTERFACES && !memcmp(&key, &key_default_interface, sizeof(key))) {
		u32 bytes;
		WCHAR *path = default_interface(name, &bytes);

		if (path) {
			st = give(path, bytes, TYPE_STRING, out, room, needed, type);
			kvfree(path);
			return st;
		}
	}
	st = class_open(kind, name, &keys);
	if (!NT_SUCCESS(st))
		return st;
	st = STATUS_NOT_FOUND;
	for (i = 0; kind == KIND_SETUP_CLASS && i < ARRAY_SIZE(class_values); i++) {
		if (memcmp(&class_values[i].key, &key, sizeof(key)))
			continue;
		st = give_class_value(&keys, &class_values[i], out, room, needed, type);
		break;
	}
	if (st == STATUS_NOT_FOUND) {
		value = stored_property(keys.properties, &key);
		if (value)
			st = give(value->data, value->bytes, value->type & ~TYPE_IN_REGISTRY, out, room, needed, type);
		kvfree(value);
	}
	class_close(&keys);
	return st;
}

/* Collects keys as far as there is room, and counts them all */
struct key_list {
	u8  *out;
	u32 room, bytes;
};

static void add_key(struct key_list *list, const struct property_key *key)
{
	if (list->room >= sizeof(*key) && list->bytes <= list->room - sizeof(*key))
		memcpy(list->out + list->bytes, key, sizeof(*key));
	list->bytes += sizeof(*key);
}

/* The name of the @index-th key below @parent, as ASCII. False at the end. */
static bool subkey_name(HANDLE parent, u32 index, char *out, size_t size)
{
	struct { u64 written; u32 title, name_bytes; WCHAR name[64]; } info; /* KEY_BASIC_INFORMATION */
	UNICODE_STRING name = { .Buffer = info.name };
	u32 used;

	out[0] = '\0';
	if (gb_cm_enumerate_key(parent, index, KEY_BASIC, (u8 *)&info, sizeof(info), &used) == GB_STATUS_NO_MORE_ENTRIES)
		return false;
	if (used <= sizeof(info)) {
		name.Length = (USHORT)info.name_bytes;
		name.MaximumLength = sizeof(info.name);
		gb_utf16_to_ascii(&name, out, size);
	}
	return true;
}

static void add_stored_keys(struct key_list *list, HANDLE properties)
{
	char name[48], id[48];
	struct property_key key;
	u32 i, j;

	for (i = 0; subkey_name(properties, i, name, sizeof(name)); i++) {
		WCHAR wide[48];
		HANDLE format;

		if (!parse_guid(name, &key.format) ||
		    !NT_SUCCESS(gb_cm_open_key(properties, wide, gb_ascii_to_utf16(name, wide, ARRAY_SIZE(wide)),
					       GB_OBJ_KERNEL_HANDLE | GB_OBJ_CASE_INSENSITIVE, &format)))
			continue;
		for (j = 0; subkey_name(format, j, id, sizeof(id)); j++)
			if (strlen(id) == PROPERTY_ID_CHARS && !kstrtou32(id, 16, &key.id))
				add_key(list, &key);
		gb_ob_close_handle(format);
	}
}

static NTSTATUS class_property_keys(u32 kind, const char *name, u8 *out, u32 room, u32 *needed)
{
	struct key_list list = { .out = out, .room = room };
	struct class_keys keys;
	unsigned int i;
	u32 bytes, type;
	NTSTATUS st;
	WCHAR *path;

	if (!parse_guid(name, NULL))
		return STATUS_OBJECT_NAME_INVALID;
	path = kind == KIND_CLASS_OF_INTERFACES ? default_interface(name, &bytes) : NULL;
	if (path)
		add_key(&list, &key_default_interface);
	st = class_open(kind, name, &keys);
	if (!NT_SUCCESS(st) && !path)
		return st;
	kvfree(path);
	for (i = 0; keys.of_class && kind == KIND_SETUP_CLASS && i < ARRAY_SIZE(class_values); i++)
		if (give_class_value(&keys, &class_values[i], NULL, 0, &bytes, &type) == STATUS_BUFFER_TOO_SMALL)
			add_key(&list, &class_values[i].key);
	if (keys.properties)
		add_stored_keys(&list, keys.properties);
	class_close(&keys);
	*needed = list.bytes;
	return list.bytes > room ? STATUS_BUFFER_TOO_SMALL : STATUS_SUCCESS;
}

#define GB_CMAPI_MAX_OBJ_NAME 256U

/*
 * CM_Enumerate_Enumerators and CM_Enumerate_Classes: the names below a key of the registry, one by one. As measured on Windows 11: an
 * error says how much room there was, except for too little of it, which says how much it takes.
 */
static NTSTATUS gb_cmapi_enumerate(const void *in, u32 in_len, u64 out_ptr, u32 out_len, u64 *out_info)
{
	static const struct {
		const WCHAR *key;
		size_t chars;
		u32 bytes; /* of each name with its zero, if that is always the same */
	} kinds[] = {
#define KIND(name, bytes) { L"\\Registry\\Machine\\System\\CurrentControlSet\\" name, \
			    sizeof(L"\\Registry\\Machine\\System\\CurrentControlSet\\" name) / sizeof(WCHAR) - 1, bytes }
		[1] = KIND(L"Enum", 0),
		[2] = KIND(L"Control\\Class", 78), /* GUIDs */
		[3] = KIND(L"Control\\DeviceClasses", 78),
#undef KIND
	};
	struct { u32 size, flags, kind, index, head; } req;
	struct { s64 written; u32 title, name_bytes; WCHAR name[]; } *key; /* KEY_BASIC_INFORMATION */
	const u32 room = out_len - 0x14U, cap = sizeof(*key) + 256 * sizeof(WCHAR);
	NTSTATUS st = STATUS_INVALID_PARAMETER;
	u32 needed = 0, bytes;
	HANDLE h = NULL;

	if (in_len < sizeof(req) || !out_ptr || out_len < 0x14U)
		return STATUS_INVALID_PARAMETER;
	memcpy(&req, in, sizeof(req));
	if (!room || !req.kind || req.kind >= ARRAY_SIZE(kinds))
		return gb_cmapi_reply_data(out_ptr, out_len, 0x14U, STATUS_INVALID_PARAMETER, room, 0, NULL, false, out_info);
	key = kzalloc(cap + sizeof(WCHAR), GFP_KERNEL);
	if (!key)
		return STATUS_INSUFFICIENT_RESOURCES;
	st = gb_cm_open_key(NULL, kinds[req.kind].key, kinds[req.kind].chars, GB_OBJ_KERNEL_HANDLE | GB_OBJ_CASE_INSENSITIVE, &h);
	if (NT_SUCCESS(st)) {
		st = gb_cm_enumerate_key(h, req.index, 0, (u8 *)key, cap, &needed); /* KeyBasicInformation */
		gb_ob_close_handle(h);
	} else {
		st = GB_STATUS_NO_MORE_ENTRIES;
	}
	bytes = NT_SUCCESS(st) ? key->name_bytes + sizeof(WCHAR) : room;
	if (NT_SUCCESS(st) && max(bytes, kinds[req.kind].bytes) > room) {
		bytes = max(bytes, kinds[req.kind].bytes);
		st = STATUS_BUFFER_TOO_SMALL;
	}
	st = gb_cmapi_reply_data(out_ptr, out_len, 0x14U, st, bytes, 0, key->name, false, out_info);
	kfree(key);
	return st;
}

/* ---- Orders: start, stop, look for new devices, uninstall ---- */

#define PRIVILEGE_LOAD_DRIVER 10

struct order_request {
	u32 size, option, kind, pad;
	u64 name;
	u32 name_bytes, what, answer_size, pad2;
};
static_assert(sizeof(struct order_request) == 40);

static NTSTATUS order_named(const void *in, u32 in_len, struct order_request *req, char **name)
{
	NTSTATUS st;

	*name = NULL;
	if (in_len < sizeof(*req))
		return STATUS_INVALID_PARAMETER;
	memcpy(req, in, sizeof(*req));
	if (req->kind != 1)
		return STATUS_INVALID_PARAMETER;
	*name = kmalloc(GB_CMAPI_MAX_OBJ_NAME, GFP_KERNEL);
	if (!*name)
		return STATUS_INSUFFICIENT_RESOURCES;
	st = gb_cmapi_read_user_str(req->name, req->name_bytes, *name, GB_CMAPI_MAX_OBJ_NAME, false);
	if (!NT_SUCCESS(st)) {
		kfree(*name);
		*name = NULL;
	}
	return st;
}

static bool may_give_orders(void)
{
	return gb_se_single_privilege_check(PRIVILEGE_LOAD_DRIVER, gb_caller_mode());
}

/* CM_Setup_DevNode and CM_Reenumerate_DevNode */
static NTSTATUS control_device(const char *name, const struct order_request *req)
{
	enum { SETUP = 1, REENUMERATE = 2 };
	enum { READY = 1, RESET, CONFIGURE, CONFIGURE_CLASS, CONFIGURE_EXTENSIONS, RESET_CONFIGURATION };
	struct gb_pnp_veto veto;

	if (req->what == REENUMERATE)
		return gb_pnp_order(name, GB_PNP_ENUMERATE, req->option == 2 ? NULL : &veto); /* 2: nobody waits */
	if (req->what != SETUP)
		return STATUS_INVALID_PARAMETER;
	switch (req->option) {
	case READY:
		return gb_pnp_order(name, GB_PNP_START, &veto);
	case CONFIGURE:
		return gb_pnp_order(name, GB_PNP_CONFIGURE, &veto);
	case RESET: /* What the registry says counts at the next start, so there is nothing to throw away or to prepare. */
	case RESET_CONFIGURATION:
	case CONFIGURE_CLASS:
	case CONFIGURE_EXTENSIONS:
		return gb_devnode_exists(name) ? STATUS_SUCCESS : STATUS_NO_SUCH_DEVICE;
	}
	return STATUS_INVALID_PARAMETER;
}

/* CM_Query_And_Remove_SubTree, CM_Request_Device_Eject and CM_Disable_DevNode. Who had something against it goes back, too. */
static NTSTATUS stop_device(const char *name, const struct order_request *req, u64 out_ptr, u32 out_len, u64 *out_info)
{
	static const enum gb_pnp_order orders[] = { [1] = GB_PNP_REMOVE, [2] = GB_PNP_EJECT, [3] = GB_PNP_DISABLE };
	struct { u32 size, status, name_bytes, objection, name; } head = { .size = sizeof(head) }; /* the name begins in it */
	const u32 before = offsetof(typeof(head), name);
	struct gb_pnp_veto veto = { };
	WCHAR wide[GB_DEVNODE_NAME] = { };
	NTSTATUS st;

	if (out_len < sizeof(head) || !req->what || req->what >= ARRAY_SIZE(orders))
		return STATUS_INVALID_PARAMETER;
	st = may_give_orders() ? gb_pnp_order(name, orders[req->what], &veto) : STATUS_PRIVILEGE_NOT_HELD;
	head.status = (u32)st;
	if (st == STATUS_PLUGPLAY_QUERY_VETOED) {
		head.objection = veto.by;
		head.name_bytes = (max(gb_ascii_to_utf16(veto.name, wide, ARRAY_SIZE(wide) - 1), 0) + 1) * sizeof(WCHAR);
		if (head.name_bytes > out_len - before)
			head.name_bytes = 0;
	}
	if (copy_to_user(u64_to_user_ptr(out_ptr), &head, sizeof(head)) ||
	    copy_to_user(u64_to_user_ptr(out_ptr + before), wide, head.name_bytes))
		return STATUS_ACCESS_VIOLATION;
	*out_info = sizeof(head) + head.name_bytes;
	return STATUS_SUCCESS;
}

static NTSTATUS give_order(u32 code, const void *in, u32 in_len, u64 out_ptr, u32 out_len, u64 *out_info)
{
	struct order_request req;
	struct gb_pnp_veto veto;
	char *name;
	NTSTATUS st = order_named(in, in_len, &req, &name);

	if (!NT_SUCCESS(st))
		return st;
	if (code == GB_IOCTL_DEVAPI_STOP_DEVICE) {
		st = stop_device(name, &req, out_ptr, out_len, out_info);
	} else {
		if (code == GB_IOCTL_DEVAPI_UNINSTALL_DEVICE) /* cfgmgr32.dll turns no privilege on for it */
			st = gb_se_caller_is_admin() ? gb_pnp_order(name, GB_PNP_UNINSTALL, &veto) : STATUS_ACCESS_DENIED;
		else
			st = may_give_orders() ? control_device(name, &req) : STATUS_PRIVILEGE_NOT_HELD;
		st = gb_cmapi_reply_status(out_ptr, out_len, st, out_info);
	}
	kfree(name);
	return st;
}

static NTSTATUS answer(u32 ioctl_code, const void *in, u32 in_len, u64 out_ptr, u32 out_len, u64 *out_info)
{
	NTSTATUS st;

	switch (ioctl_code) {
	case GB_IOCTL_DEVAPI_GET_DEV_ID_LIST: {
		u8 req[0x18];
		char *filter_a;
		WCHAR *list_w = NULL;
		size_t list_bytes = 0;
		u32 flags_in, flen, out_hdr_sz;
		u64 fptr;

		if (in_len < sizeof(req) || !out_ptr || out_len < 0x14U)
			return STATUS_INVALID_PARAMETER;
		memcpy(req, in, sizeof(req));
		flags_in = *(const u32 *)(req + 0x04);
		fptr = *(const u64 *)(req + 0x08);
		flen = *(const u32 *)(req + 0x10);
		out_hdr_sz = *(const u32 *)(req + 0x14);

		filter_a = kmalloc(GLASSBONE_MAX_NAME, GFP_KERNEL);
		if (!filter_a)
			return STATUS_INSUFFICIENT_RESOURCES;
		st = gb_cmapi_read_user_str(fptr, flen, filter_a, GLASSBONE_MAX_NAME, true);
		if (!NT_SUCCESS(st)) {
			kfree(filter_a);
			return st;
		}
		st = gb_pnp_query_device_ids_utf16(filter_a[0] ? filter_a : NULL, flags_in,
						   &list_w, &list_bytes);
		if (NT_SUCCESS(st))
			(void)gb_swdevice_append_device_ids_utf16(filter_a[0] ? filter_a : NULL,
								  flags_in, &list_w, &list_bytes);
		if (unlikely(gb_trace_session))
			pr_info("glassbone[cmapi]: pid=%d GET_DEV_ID_LIST flags=0x%x filter='%s' -> st=0x%08x bytes=%zu\n",
				task_pid_nr(current), flags_in, filter_a, (u32)st, list_bytes);
		kfree(filter_a);
		if (!NT_SUCCESS(st))
			return st;
		st = gb_cmapi_reply_data(out_ptr, out_len,
					 (out_hdr_sz >= 0x14U) ? out_hdr_sz : 0x14U,
					 STATUS_SUCCESS, (u32)list_bytes, 0U, list_w,
					 false, out_info);
		kvfree(list_w);
		return st;
	}
	case GB_IOCTL_DEVAPI_GET_IFACE_LIST: {
		u8 req[0x28];
		u32 req_flags, inst_len, out_hdr_sz;
		u64 inst_ptr;
		GUID guid;
		char *inst_a = NULL;
		WCHAR *list_w = NULL;
		size_t list_bytes = 0;

		if (in_len < sizeof(req) || !out_ptr || out_len < 0x14U)
			return STATUS_INVALID_PARAMETER;
		memcpy(req, in, sizeof(req));
		req_flags = *(const u32 *)(req + 0x04);
		memcpy(&guid, req + 0x08, sizeof(guid));
		inst_ptr = *(const u64 *)(req + 0x18);
		inst_len = *(const u32 *)(req + 0x20);
		out_hdr_sz = *(const u32 *)(req + 0x24);
		if (out_hdr_sz < 0x14U)
			return STATUS_INVALID_PARAMETER;

		if (inst_ptr && inst_len) {
			inst_a = kmalloc(GB_CMAPI_MAX_OBJ_NAME, GFP_KERNEL);
			if (!inst_a)
				return STATUS_INSUFFICIENT_RESOURCES;
			st = gb_cmapi_read_user_str(inst_ptr, inst_len, inst_a,
						    GB_CMAPI_MAX_OBJ_NAME, true);
			if (!NT_SUCCESS(st)) {
				kfree(inst_a);
				return st;
			}
		}
		st = gb_pnp_query_device_interfaces_utf16_filtered(
			&guid, (inst_a && inst_a[0]) ? inst_a : NULL,
			(req_flags & 0x10000U) != 0, &list_w, &list_bytes);
		if (NT_SUCCESS(st))
			(void)gb_swdevice_append_interfaces_utf16(
				&guid, (inst_a && inst_a[0]) ? inst_a : NULL,
				(req_flags & 0x10000U) != 0, &list_w, &list_bytes);
		if (unlikely(gb_trace_session))
			pr_info("glassbone[cmapi]: pid=%d comm=%s GET_IFACE_LIST guid={%pUl} inst='%s' flags=0x%x out=%u -> st=0x%08x bytes=%zu\n",
				task_pid_nr(current), current->comm, &guid,
				(inst_a && inst_a[0]) ? inst_a : "",
				req_flags, out_len, (u32)st, list_bytes);
		kfree(inst_a);
		if (!NT_SUCCESS(st))
			return st;
		st = gb_cmapi_reply_data(out_ptr, out_len,
					 (out_hdr_sz >= 0x14U) ? out_hdr_sz : 0x14U,
					 STATUS_SUCCESS, (u32)list_bytes, 0U, list_w,
					 false, out_info);
		kvfree(list_w);
		return st;
	}
	case GB_IOCTL_DEVAPI_ENUM_NAMES:
		return gb_cmapi_enumerate(in, in_len, out_ptr, out_len, out_info);
	case GB_IOCTL_DEVAPI_GET_OBJ_PROP_KEYS: {
		u8 req[0x28];
		u32 obj_type, name_len, out_hdr_sz, cap, req_bytes = 0;
		u64 name_ptr;
		char *name_a;
		u8 *kbuf;
		NTSTATUS inner;

		if (in_len < sizeof(req) || !out_ptr || out_len < 0x14U)
			return STATUS_INVALID_PARAMETER;
		memcpy(req, in, sizeof(req));
		obj_type = *(const u32 *)(req + 0x08);
		name_ptr = *(const u64 *)(req + 0x10);
		name_len = *(const u32 *)(req + 0x18);
		out_hdr_sz = *(const u32 *)(req + 0x20);
		if (obj_type != 1U && obj_type != 2U && obj_type != 3U && obj_type != 4U && !gb_driverdb_has_kind(obj_type))
			return gb_cmapi_reply_data(out_ptr, out_len,
						   (out_hdr_sz >= 0x14U) ? out_hdr_sz : 0x14U,
						   STATUS_OBJECT_NAME_NOT_FOUND, 0U, 0U,
						   NULL, false, out_info);

		name_a = kmalloc(GB_CMAPI_MAX_OBJ_NAME, GFP_KERNEL);
		if (!name_a)
			return STATUS_INSUFFICIENT_RESOURCES;
		st = gb_cmapi_read_user_str(name_ptr, name_len, name_a,
					    GB_CMAPI_MAX_OBJ_NAME, false);
		if (!NT_SUCCESS(st)) {
			kfree(name_a);
			return st;
		}
		cap = min_t(u32, (out_len > 0x14U) ? (out_len - 0x14U) : 0U, 65536U);
		kbuf = cap ? kvmalloc(cap, GFP_KERNEL) : NULL;
		if (cap && !kbuf) {
			kfree(name_a);
			return STATUS_INSUFFICIENT_RESOURCES;
		}
		if (obj_type == 2U || obj_type == 3U) {
			inner = class_property_keys(obj_type, name_a, kbuf, cap, &req_bytes);
		} else if (gb_driverdb_has_kind(obj_type)) {
			inner = gb_driverdb_property_keys(obj_type, name_a, kbuf, cap, &req_bytes);
		} else {
			inner = gb_pnp_get_object_prop_keys(obj_type == 4U, name_a,
							    kbuf, cap, &req_bytes);
			if (inner == STATUS_OBJECT_NAME_NOT_FOUND)
				inner = gb_swdevice_query_prop_keys(obj_type == 4U, name_a,
								    kbuf, cap, &req_bytes);
		}
		kfree(name_a);
		st = gb_cmapi_reply_data(out_ptr, out_len,
					 (out_hdr_sz >= 0x14U) ? out_hdr_sz : 0x14U,
					 inner, req_bytes, 0U, kbuf, false, out_info);
		kvfree(kbuf);
		return st;
	}
	case GB_IOCTL_DEVAPI_GET_OBJ_PROP: {
		u8 req[0x48];
		u32 obj_type, name_len, out_hdr_sz, cap, req_bytes = 0, prop_type = 0;
		u64 name_ptr;
		char *name_a;
		u8 *kbuf;
		NTSTATUS inner;

		if (in_len < sizeof(req) || !out_ptr || out_len < 0x14U)
			return STATUS_INVALID_PARAMETER;
		memcpy(req, in, sizeof(req));
		obj_type = *(const u32 *)(req + 0x08);
		name_ptr = *(const u64 *)(req + 0x10);
		name_len = *(const u32 *)(req + 0x18);
		out_hdr_sz = *(const u32 *)(req + 0x44);
		if (obj_type != 1U && obj_type != 2U && obj_type != 3U && obj_type != 4U && !gb_driverdb_has_kind(obj_type))
			return gb_cmapi_reply_data(out_ptr, out_len,
						   (out_hdr_sz >= 0x14U) ? out_hdr_sz : 0x14U,
						   STATUS_OBJECT_NAME_NOT_FOUND, 0U, 0U,
						   NULL, false, out_info);

		name_a = kmalloc(GB_CMAPI_MAX_OBJ_NAME, GFP_KERNEL);
		if (!name_a)
			return STATUS_INSUFFICIENT_RESOURCES;
		st = gb_cmapi_read_user_str(name_ptr, name_len, name_a,
					    GB_CMAPI_MAX_OBJ_NAME, false);
		if (!NT_SUCCESS(st)) {
			kfree(name_a);
			return st;
		}
		cap = min_t(u32, (out_len > 0x14U) ? (out_len - 0x14U) : 0U, 65536U);
		kbuf = cap ? kvmalloc(cap, GFP_KERNEL) : NULL;
		if (cap && !kbuf) {
			kfree(name_a);
			return STATUS_INSUFFICIENT_RESOURCES;
		}
		if (obj_type == 2U || obj_type == 3U) {
			inner = class_property(obj_type, name_a, req + 0x1C,
							kbuf, cap, &req_bytes, &prop_type);
		} else if (gb_driverdb_has_kind(obj_type)) {
			inner = gb_driverdb_property(obj_type, name_a, req + 0x1C, kbuf, cap, &req_bytes, &prop_type);
		} else {
			inner = gb_pnp_get_object_prop(obj_type == 4U, name_a, req + 0x1C,
						       kbuf, cap, &req_bytes, &prop_type);
			if (inner == STATUS_OBJECT_NAME_NOT_FOUND)
				inner = gb_swdevice_query_prop(obj_type == 4U, name_a, req + 0x1C,
							       kbuf, cap, &req_bytes, &prop_type);
			if (obj_type == 1U && inner == STATUS_NOT_FOUND) {
				/* DEVPKEY_Device_Children {4340a6c5-93fa-4706-972c-7b648008a5a7}, 9 */
				static const u8 pk_children[20] = {
					0xc5, 0xa6, 0x40, 0x43, 0xfa, 0x93, 0x06, 0x47,
					0x97, 0x2c, 0x7b, 0x64, 0x80, 0x08, 0xa5, 0xa7,
					9, 0, 0, 0
				};

				if (memcmp(req + 0x1C, pk_children, 20) == 0)
					inner = gb_swdevice_query_children_prop(
						name_a, kbuf, cap, &req_bytes, &prop_type);
			}
		}
		kfree(name_a);
		st = gb_cmapi_reply_data(out_ptr, out_len,
					 (out_hdr_sz >= 0x14U) ? out_hdr_sz : 0x14U,
					 inner, req_bytes, prop_type, kbuf, false, out_info);
		kvfree(kbuf);
		return st;
	}
	case GB_IOCTL_DEVAPI_SET_OBJ_PROP: {
		u8 req[0x48];
		u32 obj_type, name_len, prop_type, data_size;
		u64 name_ptr, data_ptr;
		char *name_a;
		void *kdata = NULL;
		NTSTATUS inner;

		if (in_len < sizeof(req) || !out_ptr || out_len < 8U)
			return STATUS_INVALID_PARAMETER;
		memcpy(req, in, sizeof(req));
		obj_type = *(const u32 *)(req + 0x08);
		name_ptr = *(const u64 *)(req + 0x10);
		name_len = *(const u32 *)(req + 0x18);
		prop_type = *(const u32 *)(req + 0x30);
		data_ptr = *(const u64 *)(req + 0x38);
		data_size = *(const u32 *)(req + 0x40);
		if (obj_type != 1U && obj_type != 4U && !gb_driverdb_has_kind(obj_type))
			return gb_cmapi_reply_status(out_ptr, out_len,
						     STATUS_OBJECT_NAME_NOT_FOUND, out_info);
		if (data_size > 65536U || (data_size > 0 && !data_ptr))
			return STATUS_INVALID_PARAMETER;

		name_a = kmalloc(GB_CMAPI_MAX_OBJ_NAME, GFP_KERNEL);
		if (!name_a)
			return STATUS_INSUFFICIENT_RESOURCES;
		st = gb_cmapi_read_user_str(name_ptr, name_len, name_a,
					    GB_CMAPI_MAX_OBJ_NAME, false);
		if (!NT_SUCCESS(st)) {
			kfree(name_a);
			return st;
		}
		if (data_size > 0) {
			kdata = kvmalloc(data_size, GFP_KERNEL);
			if (!kdata) {
				kfree(name_a);
				return STATUS_INSUFFICIENT_RESOURCES;
			}
			if (copy_from_user(kdata, u64_to_user_ptr(data_ptr), data_size)) {
				kvfree(kdata);
				kfree(name_a);
				return STATUS_ACCESS_VIOLATION;
			}
		}
		if (gb_driverdb_has_kind(obj_type)) {
			inner = gb_driverdb_set_property(obj_type, name_a, req + 0x1C, prop_type, kdata, data_size);
		} else {
			bool prop_changed = true;
			bool is_del = (prop_type == 0U || prop_type == 1U || data_size == 0U);
			u8 old_small[64];
			void *old_buf = old_small;
			u32 old_cap = sizeof(old_small), old_req = 0, old_type = 0;
			NTSTATUS gst;

			if (!is_del && data_size > sizeof(old_small)) {
				old_buf = kvmalloc(data_size, GFP_KERNEL);
				old_cap = old_buf ? data_size : 0U;
			}
			gst = gb_pnp_get_object_prop(obj_type == 4U, name_a, req + 0x1C,
						     old_buf, old_cap, &old_req, &old_type);
			if (is_del) {
				if (gst == STATUS_OBJECT_NAME_NOT_FOUND ||
				    gst == STATUS_NOT_FOUND)
					prop_changed = false;
			} else if (NT_SUCCESS(gst) && old_type == prop_type &&
				   old_req == data_size && old_buf &&
				   memcmp(old_buf, kdata, data_size) == 0) {
				prop_changed = false;
			}
			if (old_buf && old_buf != old_small)
				kvfree(old_buf);

			inner = gb_pnp_set_object_prop(obj_type == 4U, name_a, req + 0x1C,
						       prop_type, kdata, data_size);
			if (NT_SUCCESS(inner) && prop_changed)
				gb_devquery_notify_prop_change(obj_type == 4U, name_a);
			else if (inner == STATUS_OBJECT_NAME_NOT_FOUND)
				inner = gb_swdevice_set_prop_by_name(obj_type == 4U, name_a,
								     req + 0x1C, prop_type,
								     kdata, data_size);
		}
		if (unlikely(gb_trace_session)) {
			GUID g;
			u32 pid;

			memcpy(&g, req + 0x1C, 16);
			memcpy(&pid, req + 0x2C, 4);
			pr_info("glassbone[cmapi]: pid=%d SET_OBJ_PROP type=%u name='%s' key={%pUl},%u ptype=0x%x sz=%u val=%*ph -> 0x%08x\n",
				task_pid_nr(current), obj_type, name_a, &g, pid, prop_type,
				data_size, (int)min_t(u32, data_size, 8U),
				kdata ? kdata : (const void *)"", (u32)inner);
		}
		kvfree(kdata);
		kfree(name_a);
		return gb_cmapi_reply_status(out_ptr, out_len, inner, out_info);
	}
	case GB_IOCTL_DEVAPI_GET_REG_PROP: {
		u8 req[0x38];
		u32 obj_type, name_len, prop_id, out_hdr_sz, cap, req_bytes = 0, reg_type = 0;
		u64 name_ptr;
		char *name_a;
		u8 *kbuf;
		NTSTATUS inner;

		if (in_len < sizeof(req) || !out_ptr || out_len < 0x14U)
			return STATUS_INVALID_PARAMETER;
		memcpy(req, in, sizeof(req));
		obj_type = *(const u32 *)(req + 0x08);
		name_ptr = *(const u64 *)(req + 0x10);
		name_len = *(const u32 *)(req + 0x18);
		prop_id = *(const u32 *)(req + 0x1C);
		out_hdr_sz = *(const u32 *)(req + 0x34);
		if (obj_type != 1U)
			return gb_cmapi_reply_data(out_ptr, out_len,
						   (out_hdr_sz >= 0x14U) ? out_hdr_sz : 0x14U,
						   STATUS_OBJECT_NAME_NOT_FOUND, 0U, 0U,
						   NULL, false, out_info);

		name_a = kmalloc(GB_CMAPI_MAX_OBJ_NAME, GFP_KERNEL);
		if (!name_a)
			return STATUS_INSUFFICIENT_RESOURCES;
		st = gb_cmapi_read_user_str(name_ptr, name_len, name_a,
					    GB_CMAPI_MAX_OBJ_NAME, false);
		if (!NT_SUCCESS(st)) {
			kfree(name_a);
			return st;
		}
		cap = min_t(u32, (out_len > 0x14U) ? (out_len - 0x14U) : 0U, 65536U);
		kbuf = cap ? kvmalloc(cap, GFP_KERNEL) : NULL;
		if (cap && !kbuf) {
			kfree(name_a);
			return STATUS_INSUFFICIENT_RESOURCES;
		}
		inner = gb_pnp_get_dev_reg_prop(name_a, prop_id, kbuf, cap,
						&req_bytes, &reg_type);
		if (inner == STATUS_OBJECT_NAME_NOT_FOUND)
			inner = gb_swdevice_get_dev_reg_prop(name_a, prop_id, kbuf, cap,
							     &req_bytes, &reg_type);
		kfree(name_a);
		st = gb_cmapi_reply_data(out_ptr, out_len,
					 (out_hdr_sz >= 0x14U) ? out_hdr_sz : 0x14U,
					 inner, req_bytes, reg_type, kbuf, false, out_info);
		kvfree(kbuf);
		return st;
	}
	case GB_IOCTL_DEVAPI_SET_REG_PROP: {
		struct {
			u32 size, flags, kind, pad;
			u64 name;
			u32 name_bytes, property, type, pad2;
			u64 data;
			u32 bytes, answer_size;
		} req;
		char *name_a;
		void *value;

		BUILD_BUG_ON(sizeof(req) != 56);
		if (in_len < sizeof(req) || !out_ptr)
			return STATUS_INVALID_PARAMETER;
		memcpy(&req, in, sizeof(req));
		if (req.kind != 1U || req.bytes > 65536U)
			return gb_cmapi_reply_status(out_ptr, out_len, STATUS_INVALID_PARAMETER, out_info);
		name_a = kmalloc(GB_CMAPI_MAX_OBJ_NAME, GFP_KERNEL);
		value = kvzalloc(req.bytes + sizeof(WCHAR), GFP_KERNEL);
		st = name_a && value ? gb_cmapi_read_user_str(req.name, req.name_bytes, name_a, GB_CMAPI_MAX_OBJ_NAME, false) :
				       STATUS_INSUFFICIENT_RESOURCES;
		if (NT_SUCCESS(st) && copy_from_user(value, u64_to_user_ptr(req.data), req.bytes))
			st = STATUS_ACCESS_VIOLATION;
		if (NT_SUCCESS(st)) {
			const NTSTATUS inner = gb_pnp_set_dev_reg_prop(name_a, req.property, req.type, value, req.bytes);

			if (!NT_SUCCESS(inner))
				pr_info_ratelimited("glassbone: %s sets property %u of %s (type %u, %u bytes): 0x%08x\n", current->comm,
						    req.property, name_a, req.type, req.bytes, (u32)inner);
			st = gb_cmapi_reply_status(out_ptr, out_len, inner, out_info);
		}
		kvfree(value);
		kfree(name_a);
		return st;
	}
	case GB_IOCTL_DEVAPI_GET_RELATED_DEV: {
		u8 req[0x28];
		u32 obj_type, name_len, relation, out_hdr_sz, cap, req_bytes = 0;
		u64 name_ptr;
		char *name_a;
		WCHAR *kbuf;
		NTSTATUS inner;

		if (in_len < sizeof(req) || !out_ptr || out_len < 0x14U)
			return STATUS_INVALID_PARAMETER;
		memcpy(req, in, sizeof(req));
		obj_type = *(const u32 *)(req + 0x08);
		name_ptr = *(const u64 *)(req + 0x10);
		name_len = *(const u32 *)(req + 0x18);
		relation = *(const u32 *)(req + 0x1C);
		out_hdr_sz = *(const u32 *)(req + 0x20);
		if (obj_type != 1U)
			return gb_cmapi_reply_data(out_ptr, out_len,
						   (out_hdr_sz >= 0x14U) ? out_hdr_sz : 0x14U,
						   STATUS_INVALID_PARAMETER, 0U, 0U,
						   NULL, false, out_info);

		name_a = kmalloc(GB_CMAPI_MAX_OBJ_NAME, GFP_KERNEL);
		if (!name_a)
			return STATUS_INSUFFICIENT_RESOURCES;
		st = gb_cmapi_read_user_str(name_ptr, name_len, name_a,
					    GB_CMAPI_MAX_OBJ_NAME, true);
		if (!NT_SUCCESS(st)) {
			kfree(name_a);
			return st;
		}
		cap = min_t(u32, (out_len > 0x14U) ? (out_len - 0x14U) : 0U, 2048U);
		kbuf = cap ? kmalloc(cap, GFP_KERNEL) : NULL;
		if (cap && !kbuf) {
			kfree(name_a);
			return STATUS_INSUFFICIENT_RESOURCES;
		}
		inner = gb_devnode_relative(name_a, relation, kbuf, cap, &req_bytes);
		kfree(name_a);
		st = gb_cmapi_reply_data(out_ptr, out_len,
					 (out_hdr_sz >= 0x14U) ? out_hdr_sz : 0x14U,
					 inner, req_bytes, 0U, kbuf, false, out_info);
		kfree(kbuf);
		return st;
	}
	case GB_IOCTL_DEVAPI_GET_IFACE_ALIAS: {
		u8 req[0x28];
		GUID alias_guid;
		u64 link_ptr;
		u32 link_len, out_hdr_sz, cap, req_bytes = 0;
		char *link_a;
		WCHAR *kbuf;
		NTSTATUS inner;

		if (in_len < sizeof(req) || !out_ptr || out_len < 0x14U)
			return STATUS_INVALID_PARAMETER;
		memcpy(req, in, sizeof(req));
		memcpy(&alias_guid, req + 0x08, sizeof(alias_guid));
		link_ptr = *(const u64 *)(req + 0x18);
		link_len = *(const u32 *)(req + 0x20);
		out_hdr_sz = *(const u32 *)(req + 0x24);

		link_a = kmalloc(GB_CMAPI_MAX_OBJ_NAME, GFP_KERNEL);
		if (!link_a)
			return STATUS_INSUFFICIENT_RESOURCES;
		st = gb_cmapi_read_user_str(link_ptr, link_len, link_a,
					    GB_CMAPI_MAX_OBJ_NAME, false);
		if (!NT_SUCCESS(st)) {
			kfree(link_a);
			return st;
		}
		cap = min_t(u32, (out_len > 0x14U) ? (out_len - 0x14U) : 0U, 2048U);
		kbuf = cap ? kmalloc(cap, GFP_KERNEL) : NULL;
		if (cap && !kbuf) {
			kfree(link_a);
			return STATUS_INSUFFICIENT_RESOURCES;
		}
		inner = gb_pnp_get_iface_alias(link_a, &alias_guid, kbuf, cap, &req_bytes);
		if (inner == STATUS_OBJECT_NAME_NOT_FOUND)
			inner = gb_swdevice_get_iface_alias(link_a, &alias_guid, kbuf, cap,
							    &req_bytes);
		if (unlikely(gb_trace_session))
			pr_info("glassbone[cmapi]: pid=%d GET_IFACE_ALIAS link='%s' alias={%pUl} -> st=0x%08x bytes=%u\n",
				task_pid_nr(current), link_a, &alias_guid, (u32)inner, req_bytes);
		kfree(link_a);
		st = gb_cmapi_reply_data(out_ptr, out_len,
					 (out_hdr_sz >= 0x14U) ? out_hdr_sz : 0x14U,
					 inner, req_bytes, 0U, kbuf, false, out_info);
		kfree(kbuf);
		return st;
	}
	case GB_IOCTL_DEVAPI_GET_DEV_STATUS: {
		u8 req[0x28];
		u32 rep[5];
		u32 obj_type, name_len, out_hdr_sz;
		u64 name_ptr;
		char *name_a;

		if (in_len < sizeof(req) || !out_ptr || out_len < sizeof(rep))
			return STATUS_INVALID_PARAMETER;
		memcpy(req, in, sizeof(req));
		obj_type = *(const u32 *)(req + 0x08);
		name_ptr = *(const u64 *)(req + 0x10);
		name_len = *(const u32 *)(req + 0x18);
		out_hdr_sz = *(const u32 *)(req + 0x20);
		if (out_hdr_sz != 0U && out_hdr_sz != sizeof(rep))
			return STATUS_INVALID_PARAMETER;

		memset(rep, 0, sizeof(rep));
		rep[0] = sizeof(rep); /* 0x14 */
		if (obj_type != 1U) {
			rep[1] = (u32)STATUS_INVALID_PARAMETER;
		} else {
			name_a = kmalloc(GLASSBONE_MAX_NAME, GFP_KERNEL);
			if (!name_a)
				return STATUS_INSUFFICIENT_RESOURCES;
			st = gb_cmapi_read_user_str(name_ptr, name_len, name_a,
						    GLASSBONE_MAX_NAME, true);
			if (!NT_SUCCESS(st)) {
				kfree(name_a);
				return st;
			}
			rep[1] = name_a[0] ? (u32)gb_devnode_status_of(name_a, &rep[2], &rep[3]) : (u32)STATUS_INVALID_PARAMETER;
			kfree(name_a);
		}
		if (copy_to_user(u64_to_user_ptr(out_ptr), rep, sizeof(rep)))
			return STATUS_ACCESS_VIOLATION;
		*out_info = sizeof(rep);
		return STATUS_SUCCESS;
	}
	case GB_IOCTL_DEVAPI_STOP_DEVICE:
	case GB_IOCTL_DEVAPI_UNINSTALL_DEVICE:
	case GB_IOCTL_DEVAPI_CONTROL_DEVICE:
		return give_order(ioctl_code, in, in_len, out_ptr, out_len, out_info);
	case GB_IOCTL_DEVAPI_VALIDATE_DEV_INST: {
		u8 req[0x28];
		u32 obj_type, name_len;
		u64 name_ptr;
		char *name_a;
		bool exists;

		if (in_len < sizeof(req) || !out_ptr || out_len < 8U)
			return STATUS_INVALID_PARAMETER;
		memcpy(req, in, sizeof(req));
		obj_type = *(const u32 *)(req + 0x08);
		name_ptr = *(const u64 *)(req + 0x10);
		name_len = *(const u32 *)(req + 0x18);
		if (obj_type != 1U)
			return gb_cmapi_reply_status(out_ptr, out_len,
						     STATUS_INVALID_PARAMETER, out_info);

		name_a = kmalloc(GB_CMAPI_MAX_OBJ_NAME, GFP_KERNEL);
		if (!name_a)
			return STATUS_INSUFFICIENT_RESOURCES;
		st = gb_cmapi_read_user_str(name_ptr, name_len, name_a,
					    GB_CMAPI_MAX_OBJ_NAME, true);
		if (!NT_SUCCESS(st)) {
			kfree(name_a);
			return st;
		}
		exists = gb_devnode_exists(name_a);
		kfree(name_a);
		return gb_cmapi_reply_status(out_ptr, out_len,
					     exists ? STATUS_SUCCESS : STATUS_OBJECT_NAME_NOT_FOUND,
					     out_info);
	}
	case GB_IOCTL_DEVAPI_OPEN_IFACE_KEY:
	case GB_IOCTL_DEVAPI_OPEN_DEV_KEY:
	case GB_IOCTL_DEVAPI_OPEN_CLASS_KEY:
	case GB_IOCTL_DEVAPI_OPEN_OBJ_KEY: {
		u8 req[0x30];
		u32 cm_flags, obj_type, name_len;
		bool create;
		u64 name_ptr;
		char *name_a;
		HANDLE reg_h = NULL;
		NTSTATUS inner;

		if (in_len < sizeof(req) || !out_ptr)
			return STATUS_INVALID_PARAMETER;
		memcpy(req, in, sizeof(req));
		cm_flags = *(const u32 *)(req + 0x04);
		obj_type = *(const u32 *)(req + 0x08);
		name_ptr = *(const u64 *)(req + 0x10);
		name_len = *(const u32 *)(req + 0x18);
		create = *(const u32 *)(req + 0x20) != 2U; /* as REG_OPENED_EXISTING_KEY; 1 is REG_CREATED_NEW_KEY */

		name_a = kmalloc(GB_CMAPI_MAX_OBJ_NAME, GFP_KERNEL);
		if (!name_a)
			return STATUS_INSUFFICIENT_RESOURCES;
		st = gb_cmapi_read_user_str(name_ptr, name_len, name_a,
					    GB_CMAPI_MAX_OBJ_NAME, false);
		if (!NT_SUCCESS(st)) {
			kfree(name_a);
			return st;
		}
		if (ioctl_code == GB_IOCTL_DEVAPI_OPEN_IFACE_KEY && obj_type == 4U) {
			inner = gb_pnp_open_user_iface_key(name_a, create, &reg_h);
			if (inner == STATUS_OBJECT_NAME_NOT_FOUND)
				inner = gb_swdevice_open_reg_key(true, name_a, cm_flags,
								 create, &reg_h);
		} else if ((ioctl_code == GB_IOCTL_DEVAPI_OPEN_DEV_KEY ||
			    ioctl_code == GB_IOCTL_DEVAPI_OPEN_OBJ_KEY) && obj_type == 1U) {
			inner = gb_pnp_open_user_dev_key(name_a, cm_flags, create, &reg_h);
			if (inner == STATUS_OBJECT_NAME_NOT_FOUND)
				inner = gb_swdevice_open_reg_key(false, name_a, cm_flags,
								 create, &reg_h);
		} else if ((ioctl_code == GB_IOCTL_DEVAPI_OPEN_CLASS_KEY ||
			    ioctl_code == GB_IOCTL_DEVAPI_OPEN_OBJ_KEY) &&
			   (obj_type == 2U || obj_type == 3U)) {
			inner = gb_pnp_open_user_class_key(obj_type == 3U, name_a,
							   create, &reg_h);
		} else if (ioctl_code == GB_IOCTL_DEVAPI_OPEN_OBJ_KEY && gb_driverdb_has_kind(obj_type)) {
			inner = gb_driverdb_open_key(obj_type, name_a, *(const u32 *)(req + 0x1c), create, &reg_h);
		} else if (ioctl_code == GB_IOCTL_DEVAPI_OPEN_OBJ_KEY && obj_type == 4U) {
			inner = gb_pnp_open_user_iface_key(name_a, create, &reg_h);
			if (inner == STATUS_OBJECT_NAME_NOT_FOUND)
				inner = gb_swdevice_open_reg_key(true, name_a, cm_flags,
								 create, &reg_h);
		} else {
			inner = STATUS_INVALID_PARAMETER;
		}
		kfree(name_a);
		return gb_cmapi_reply_handle(out_ptr, out_len, inner, reg_h, out_info);
	}
	case GB_IOCTL_DEVAPI_DELETE_OBJ: {
		struct {
			u32 bytes, flags, kind, pad;
			u64 name;
			u32 name_bytes, rest[3];
		} req;
		char *name;

		if (in_len < sizeof(req) || !out_ptr || out_len < 8U)
			return STATUS_INVALID_PARAMETER;
		memcpy(&req, in, sizeof(req));
		name = kmalloc(GB_CMAPI_MAX_OBJ_NAME, GFP_KERNEL);
		if (!name)
			return STATUS_INSUFFICIENT_RESOURCES;
		st = gb_cmapi_read_user_str(req.name, req.name_bytes, name, GB_CMAPI_MAX_OBJ_NAME, false);
		if (NT_SUCCESS(st))
			st = gb_cmapi_reply_status(out_ptr, out_len, gb_driverdb_has_kind(req.kind) ? gb_driverdb_delete(req.kind, name) :
												      STATUS_NOT_SUPPORTED, out_info);
		kfree(name);
		return st;
	}
	case GB_IOCTL_DEVAPI_LIST_DRIVER_DATABASE: {
		/* Size, flags, kind, 20 bytes that were always zero (a filter?), the size of the answer's head */
		u32 req[10], bytes = 0;
		WCHAR *names = NULL;

		if (in_len < sizeof(req) || !out_ptr)
			return STATUS_INVALID_PARAMETER;
		memcpy(req, in, sizeof(req));
		st = gb_driverdb_has_kind(req[2]) ? gb_driverdb_names(req[2], &names, &bytes) : STATUS_NOT_SUPPORTED;
		if (!gb_driverdb_has_kind(req[2]))
			pr_info_ratelimited("glassbone: %s lists objects %#x of the driver database, which is not built\n", current->comm, req[2]);
		st = gb_cmapi_reply_data(out_ptr, out_len, req[8], st, bytes, 0, names, false, out_info);
		kvfree(names);
		return st;
	}
	default:
		pr_info_ratelimited("glassbone: the device API does not know request %#x of %s\n", ioctl_code, current->comm);
		return GB_STATUS_INVALID_DEV_REQ;
	}
}

/* ---- Requests of 64- and 32-bit programs ---- */

#define REQUEST_MAX 0x48U

/* The fields of a request one after the other: n is a number of 32 bits, p a pointer */
static const struct request {
	u32 code;
	const char *fields;
} requests[] = {
	{ GB_IOCTL_DEVAPI_GET_DEV_ID_LIST, "nnpnn" },
	{ GB_IOCTL_DEVAPI_GET_IFACE_LIST, "nnnnnnpnn" },
	{ GB_IOCTL_DEVAPI_ENUM_NAMES, "nnnnn" },
	{ GB_IOCTL_DEVAPI_GET_OBJ_PROP_KEYS, "nnnpnnn" },
	{ GB_IOCTL_DEVAPI_GET_OBJ_PROP, "nnnpnnnnnnnpnn" },
	{ GB_IOCTL_DEVAPI_SET_OBJ_PROP, "nnnpnnnnnnnpnn" },
	{ GB_IOCTL_DEVAPI_GET_REG_PROP, "nnnpnnnpnn" },
	{ GB_IOCTL_DEVAPI_SET_REG_PROP, "nnnpnnnpnn" },
	{ GB_IOCTL_DEVAPI_GET_RELATED_DEV, "nnnpnnn" },
	{ GB_IOCTL_DEVAPI_GET_DEV_STATUS, "nnnpnnn" },
	{ GB_IOCTL_DEVAPI_STOP_DEVICE, "nnnpnnn" },
	{ GB_IOCTL_DEVAPI_GET_IFACE_ALIAS, "nnnnnnpnn" },
	{ GB_IOCTL_DEVAPI_VALIDATE_DEV_INST, "nnnpnnn" },
	{ GB_IOCTL_DEVAPI_UNINSTALL_DEVICE, "nnnpnnn" },
	{ GB_IOCTL_DEVAPI_CONTROL_DEVICE, "nnnpnnn" },
	{ GB_IOCTL_DEVAPI_OPEN_IFACE_KEY, "nnnpnnnnn" },
	{ GB_IOCTL_DEVAPI_OPEN_DEV_KEY, "nnnpnnnnn" },
	{ GB_IOCTL_DEVAPI_OPEN_CLASS_KEY, "nnnpnnnnn" },
	{ GB_IOCTL_DEVAPI_OPEN_OBJ_KEY, "nnnpnnnnn" },
	{ GB_IOCTL_DEVAPI_DELETE_OBJ, "nnnpnnn" },
	{ GB_IOCTL_DEVAPI_LIST_DRIVER_DATABASE, "nnnpnnn" },
};

/* Gives a request of a 32-bit program the pointers and gaps of a 64-bit one. 0: it is too short or not known */
static u32 widen(const char *fields, const u32 *from, u32 bytes, u8 *to)
{
	const bool has_pointers = strchr(fields, 'p');
	u32 at = 0;

	if (bytes < strlen(fields) * sizeof(u32))
		return 0;
	for (; *fields; fields++, from++) {
		if (*fields == 'p')
			at = ALIGN(at, sizeof(u64));
		memcpy(to + at, from, sizeof(u32));
		at += *fields == 'p' ? sizeof(u64) : sizeof(u32);
	}
	return has_pointers ? ALIGN(at, sizeof(u64)) : at;
}

NTSTATUS gb_cmapi_ioctl(u32 ioctl_code, u64 in_ptr, u32 in_len, u64 out_ptr, u32 out_len, u64 *out_info)
{
	u8 given[REQUEST_MAX] __aligned(8) = { }, wide[REQUEST_MAX] __aligned(8) = { };
	const u32 bytes = min(in_len, REQUEST_MAX);
	unsigned int i;

	if (!in_ptr)
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(given, u64_to_user_ptr(in_ptr), bytes))
		return STATUS_ACCESS_VIOLATION;
	for (i = 0; gb_wow64_caller() && i < ARRAY_SIZE(requests); i++)
		if (requests[i].code == ioctl_code)
			return answer(ioctl_code, wide, widen(requests[i].fields, (const u32 *)given, bytes, wide), out_ptr, out_len, out_info);
	return answer(ioctl_code, given, bytes, out_ptr, out_len, out_info);
}
