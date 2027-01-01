// SPDX-License-Identifier: GPL-2.0-only
/*
 * The names of devices, their status and the tree they form.
 *
 * A bus driver gives its child an id and a number. The Plug and Play manager makes the instance path from
 * them, "DISPLAY\GBN1050\1&2a5f3c&0&UID256", and that names the device everywhere: in the registry, for
 * programs, and in the paths of its interfaces, "\??\DISPLAY#GBN1050#1&2a5f3c&0&UID256#{class}".
 *
 * Devices are those of drivers in the kernel (nt_io_pnp.c) and those that programs make with SwDeviceCreate
 * (nt_cmnotify.c). Both hang in one tree.
 */
#include <linux/jhash.h>
#include <linux/ktime.h>
#include <linux/slab.h>
#include <linux/string.h>
#include "nt_cm.h"
#include "nt_devquery.h"
#include "nt_devnode.h"
#include "nt_exports_internal.h"
#include "nt_input.h"
#include "nt_ob.h"

/* A child number that is only valid on its bus gets this in front: level, hash of the parent's path, bus */
#define CHILD_LEVEL     1U
#define CHILD_BUS       0U

#define TYPE_STRING     0x12U /* DEVPROP_TYPE_STRING */
#define TYPE_BOOLEAN    0x11U /* DEVPROP_TYPE_BOOLEAN */
#define TYPE_NUMBER     0x07U /* DEVPROP_TYPE_UINT32 */
#define TYPE_GUID       0x0DU /* DEVPROP_TYPE_GUID */
#define TYPE_TIME       0x10U /* DEVPROP_TYPE_FILETIME */
#define TYPE_TEXTS      0x2012U /* DEVPROP_TYPE_STRING_LIST */
#define BOOLEAN_TRUE    0xFFU
#define BOOLEAN_FALSE   0x00U

/* DN_* of cfg.h */
#define DN_ROOT_ENUMERATED 0x00000001U
#define DN_DRIVER_LOADED   0x00000002U
#define DN_STARTED         0x00000008U
#define DN_HAS_PROBLEM     0x00000400U
#define DN_DISABLEABLE     0x00002000U
#define DN_REMOVABLE       0x00004000U
#define DN_NT_ENUMERATOR   0x00800000U
#define DN_NT_DRIVER       0x01000000U
#define DN_NO_SHOW_IN_DM   0x40000000U

#define GB_FILETIME_OF_UNIX 116444736000000000ULL

struct property_key {
	GUID  format;
	ULONG id;
};

/* DEVPKEY_Device_InstanceId, _Parent, _DevNodeStatus, _ProblemCode, _Capabilities, _IsPresent, _HasProblem */
static const struct property_key key_instance = {
	{ 0x78c34fc8U, 0x104aU, 0x4acaU, { 0x9e, 0xa4, 0x52, 0x4d, 0x52, 0x99, 0x6e, 0x57 } }, 256U
};
static const struct property_key key_parent = {
	{ 0x4340a6c5U, 0x93faU, 0x4706U, { 0x97, 0x2c, 0x7b, 0x64, 0x80, 0x08, 0xa5, 0xa7 } }, 8U
};
static const struct property_key key_status = {
	{ 0x4340a6c5U, 0x93faU, 0x4706U, { 0x97, 0x2c, 0x7b, 0x64, 0x80, 0x08, 0xa5, 0xa7 } }, 2U
};
static const struct property_key key_problem_code = {
	{ 0x4340a6c5U, 0x93faU, 0x4706U, { 0x97, 0x2c, 0x7b, 0x64, 0x80, 0x08, 0xa5, 0xa7 } }, 3U
};
static const struct property_key key_capabilities = {
	{ 0xa45c254eU, 0xdf1cU, 0x4efdU, { 0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0 } }, 17U
};
static const struct property_key key_description = {
	{ 0xa45c254eU, 0xdf1cU, 0x4efdU, { 0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0 } }, 2U
};
static const struct property_key key_driver = {
	{ 0xa45c254eU, 0xdf1cU, 0x4efdU, { 0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0 } }, 11U
};
static const struct property_key key_present = {
	{ 0x540b947eU, 0x8b40U, 0x45bcU, { 0xa8, 0xa2, 0x6a, 0x0b, 0x89, 0x4c, 0xbd, 0xa2 } }, 5U
};
static const struct property_key key_problem = {
	{ 0x540b947eU, 0x8b40U, 0x45bcU, { 0xa8, 0xa2, 0x6a, 0x0b, 0x89, 0x4c, 0xbd, 0xa2 } }, 6U
};

static void set_text(PDEVICE_OBJECT device, const struct property_key *key, const char *text)
{
	WCHAR wide[GB_DEVNODE_NAME];
	const int chars = gb_ascii_to_utf16(text, wide, ARRAY_SIZE(wide) - 1);

	if (chars <= 0)
		return;
	wide[chars] = 0;
	gb_pnp_set_dev_prop(device, (PVOID)key, TYPE_STRING, (ULONG)((chars + 1) * sizeof(WCHAR)), wide);
}

/* The text of a property. False when the device does not have it. */
static bool get_text(PDEVICE_OBJECT device, const struct property_key *key, char *out, size_t size)
{
	WCHAR wide[GB_DEVNODE_NAME];
	UNICODE_STRING name = { .Buffer = wide };
	ULONG used = 0;

	if (!device || !NT_SUCCESS(gb_pnp_get_dev_prop(device, (PVOID)key, sizeof(wide), wide, &used, NULL)) || used < 2 * sizeof(WCHAR))
		return false;
	name.Length = (USHORT)(used - sizeof(WCHAR));
	name.MaximumLength = (USHORT)used;
	return gb_utf16_to_ascii(&name, out, size) > 0;
}

/* The instance path of a device. False when nobody gave it a name. */
bool gb_devnode_instance(PDEVICE_OBJECT device, char *out, size_t size)
{
	return get_text(device, &key_instance, out, size);
}

/* What the device is, in words */
bool gb_devnode_description(PDEVICE_OBJECT device, char *out, size_t size)
{
	return get_text(device, &key_description, out, size);
}

/* The key of its driver, below "Control\Class": "{class}\0002" */
bool gb_devnode_driver(PDEVICE_OBJECT device, char *out, size_t size)
{
	return get_text(device, &key_driver, out, size);
}

/* The status that a running device of this kind has on Windows 11. @capabilities: GB_DEVCAP_*, @traits: GB_DEVNODE_* */
u32 gb_devnode_status(const char *instance, u32 capabilities, unsigned int traits)
{
	static const char by_hand[] = "ROOT\\";
	u32 status = DN_DRIVER_LOADED | DN_STARTED | DN_NT_ENUMERATOR | DN_NT_DRIVER;

	if (!strcasecmp(instance, GB_DEVNODE_ROOT))
		return status | DN_NO_SHOW_IN_DM;
	if (!strncasecmp(instance, by_hand, sizeof(by_hand) - 1))
		status |= DN_ROOT_ENUMERATED;
	if (!(traits & GB_DEVNODE_STAYS_ON))
		status |= DN_DISABLEABLE;
	if (traits & GB_DEVNODE_HIDDEN)
		status |= DN_NO_SHOW_IN_DM;
	if (capabilities & GB_DEVCAP_REMOVABLE)
		status |= DN_REMOVABLE;
	return status;
}

/* The device has its name, and works or does not */
void gb_devnode_started(PDEVICE_OBJECT device, u32 capabilities, unsigned int traits, u32 problem)
{
	const u8 yes = BOOLEAN_TRUE, no = BOOLEAN_FALSE;
	char name[GB_DEVNODE_NAME];
	u32 status;

	if (!gb_devnode_instance(device, name, sizeof(name)))
		return;
	status = gb_devnode_status(name, capabilities, traits);
	if (problem)
		status &= ~(DN_STARTED | DN_DRIVER_LOADED);
	if (problem == GB_PROBLEM_REMOVED)
		problem = 0;
	if (problem)
		status |= DN_HAS_PROBLEM;
	gb_pnp_set_dev_prop(device, (PVOID)&key_status, TYPE_NUMBER, sizeof(status), &status);
	gb_pnp_set_dev_prop(device, (PVOID)&key_problem_code, TYPE_NUMBER, sizeof(problem), &problem);
	gb_pnp_set_dev_prop(device, (PVOID)&key_capabilities, TYPE_NUMBER, sizeof(capabilities), &capabilities);
	gb_pnp_set_dev_prop(device, (PVOID)&key_present, TYPE_BOOLEAN, sizeof(yes), (PVOID)&yes);
	gb_pnp_set_dev_prop(device, (PVOID)&key_problem, TYPE_BOOLEAN, sizeof(no), (PVOID)(problem ? &yes : &no));
}

/* ---- Devices of the kernel itself ---- */

#define ENUM_KEY     "\\Registry\\Machine\\System\\CurrentControlSet\\Enum\\"
#define CONFIG_FLAGS "ConfigFlags"

/* The formats of property keys: those of a device, of its container, of its installation, of an interface */
#define FORMAT_DEVICE    { 0xa45c254eU, 0xdf1cU, 0x4efdU, { 0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0 } }
#define FORMAT_CONTAINER { 0x8c7ed206U, 0x3f8aU, 0x4827U, { 0xb3, 0xab, 0xae, 0x9e, 0x1f, 0xae, 0xfc, 0x6c } }
#define FORMAT_PRESENT   { 0x540b947eU, 0x8b40U, 0x45bcU, { 0xa8, 0xa2, 0x6a, 0x0b, 0x89, 0x4c, 0xbd, 0xa2 } }
#define FORMAT_DRIVER    { 0xa8b865ddU, 0x2e3dU, 0x4094U, { 0xad, 0x97, 0xe5, 0x93, 0xa7, 0x0c, 0x75, 0xd6 } }
#define FORMAT_INSTALL   { 0x83da6326U, 0x97a6U, 0x4088U, { 0x94, 0x53, 0xa1, 0x92, 0x3f, 0x57, 0x3b, 0x29 } }
#define FORMAT_INTERFACE { 0x026e516eU, 0xb814U, 0x414bU, { 0x83, 0xcd, 0x85, 0x6d, 0x6f, 0xef, 0x48, 0x22 } }

/* The container of everything that is built into the computer */
static const GUID this_computer = { 0, 0, 0, { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff } };

static void set_value(PDEVICE_OBJECT device, const struct property_key key, u32 type, const void *value, u32 size)
{
	gb_pnp_set_dev_prop(device, (PVOID)&key, type, size, (PVOID)value);
}

static void own_instance(const struct gb_devnode_own *own, char *out, size_t size)
{
	snprintf(out, size, "%s\\%s", own->id, own->number ? own->number : "0001");
}

/* What the device setup of Windows writes to the registry. Some programs look there and do not ask for the properties. */
static void note_installation(const struct gb_devnode_own *own, const char *instance)
{
	const struct { const char *name, *value; bool many; } texts[] = {
		{ "DeviceDesc", own->name }, { "HardwareID", own->id, true }, { "Mfg", own->maker },
	};
	char *key = kasprintf(GFP_KERNEL, ENUM_KEY "%s", instance);
	WCHAR wide[GB_DEVNODE_NAME] = { };
	char text[GB_DEVNODE_NAME];
	const u32 none = 0;
	int i, chars;

	if (!key || !NT_SUCCESS(gb_cm_make_key(key)))
		goto out;
	for (i = 0; i < (int)ARRAY_SIZE(texts); i++) {
		if (!texts[i].value)
			continue;
		memset(wide, 0, sizeof(wide));
		chars = gb_ascii_to_utf16(texts[i].value, wide, ARRAY_SIZE(wide) - 2);
		gb_cm_write(key, texts[i].name, texts[i].many ? GB_REG_MULTI_SZ : GB_REG_SZ, wide,
			    (max(chars, 0) + (texts[i].many ? 2 : 1)) * sizeof(WCHAR));
	}
	snprintf(text, sizeof(text), "{%pUl}", &own->class_guid);
	memset(wide, 0, sizeof(wide));
	chars = gb_ascii_to_utf16(text, wide, ARRAY_SIZE(wide) - 1);
	gb_cm_write(key, "ClassGUID", GB_REG_SZ, wide, (chars + 1) * sizeof(WCHAR));
	snprintf(text, sizeof(text), "{%pUl}\\%s", &own->class_guid, own->driver_key);
	memset(wide, 0, sizeof(wide));
	chars = gb_ascii_to_utf16(text, wide, ARRAY_SIZE(wide) - 1);
	gb_cm_write(key, "Driver", GB_REG_SZ, wide, (chars + 1) * sizeof(WCHAR));
	gb_cm_write(key, CONFIG_FLAGS, GB_REG_DWORD, &none, sizeof(none));
	gb_cm_write(key, "Capabilities", GB_REG_DWORD, &none, sizeof(none));
out:
	kfree(key);
}

static NTSTATUS make_interface(PDEVICE_OBJECT device, const struct gb_devnode_own *own, const GUID *class, const char *instance)
{
	const u8 yes = BOOLEAN_TRUE;
	WCHAR wide[GB_DEVNODE_NAME] = { }, wide_instance[GB_DEVNODE_NAME] = { };
	UNICODE_STRING name = { .Buffer = wide };
	struct property_key key = { FORMAT_INTERFACE, 3 }; /* enabled */
	char link[GB_DEVNODE_NAME];
	int chars;

	if (!gb_devnode_interface(device, class, own->reference ? own->reference : "", link, sizeof(link)))
		return STATUS_INSUFFICIENT_RESOURCES;
	chars = gb_ascii_to_utf16(link, wide, ARRAY_SIZE(wide) - 1);
	name.Length = (USHORT)(chars * sizeof(WCHAR));
	name.MaximumLength = name.Length + sizeof(WCHAR);
	gb_pnp_set_iface_prop(&name, &key, TYPE_BOOLEAN, sizeof(yes), (PVOID)&yes);
	key.id = 4;
	gb_pnp_set_iface_prop(&name, &key, TYPE_GUID, sizeof(GUID), (PVOID)class);
	key = (struct property_key){ FORMAT_CONTAINER, 2 };
	gb_pnp_set_iface_prop(&name, &key, TYPE_GUID, sizeof(GUID), (PVOID)&this_computer);
	chars = gb_ascii_to_utf16(instance, wide_instance, ARRAY_SIZE(wide_instance) - 1);
	gb_pnp_set_iface_prop(&name, (PVOID)&key_instance, TYPE_STRING, (chars + 1) * sizeof(WCHAR), wide_instance);
	if (!NT_SUCCESS(gb_host_register_symlink(link, own->nt_name)))
		return STATUS_INSUFFICIENT_RESOURCES;
	if (NT_SUCCESS(gb_dev_iface_register_builtin(device, class, link)))
		return STATUS_SUCCESS;
	gb_host_unregister_symlink(link);
	return STATUS_INSUFFICIENT_RESOURCES;
}

static void end_interfaces(PDEVICE_OBJECT device, const struct gb_devnode_own *own)
{
	char link[GB_DEVNODE_NAME];
	u32 i;

	for (i = 0; i < own->interface_count; i++)
		if (gb_devnode_interface(device, &own->interfaces[i].class, own->reference ? own->reference : "", link, sizeof(link)))
			gb_host_unregister_symlink(link);
	gb_dev_iface_unregister_pdo(device);
}

NTSTATUS gb_devnode_make_own(PDEVICE_OBJECT device, const struct gb_devnode_own *own)
{
	const struct { u32 id; const char *text; } texts[] = {
		{ 2, own->name }, { 9, own->class_name }, { 13, own->maker }, { 14, own->name }, { 16, own->nt_name }, { 24, "ROOT" },
	}, driver_texts[] = {
		{ 4, own->name }, { 8, own->id }, { 9, own->maker }, /* its description, the id that fits, who made it */
	};
	const u8 no = BOOLEAN_FALSE;
	const u64 now = ktime_get_real_ns() / 100 + GB_FILETIME_OF_UNIX;
	char path[GB_DEVNODE_NAME], text[GB_DEVNODE_NAME];
	WCHAR wide[GB_DEVNODE_NAME] = { };
	struct property_key key;
	NTSTATUS st = STATUS_SUCCESS;
	int i, chars;

	for (i = 0; i < (int)ARRAY_SIZE(texts); i++) {
		key = (struct property_key){ FORMAT_DEVICE, texts[i].id };
		if (texts[i].text)
			set_text(device, &key, texts[i].text);
	}
	chars = gb_ascii_to_utf16(own->id, wide, ARRAY_SIZE(wide) - 2);
	set_value(device, (struct property_key){ FORMAT_DEVICE, 3 }, TYPE_TEXTS, wide, (chars + 2) * sizeof(WCHAR));
	set_value(device, (struct property_key){ FORMAT_DEVICE, 10 }, TYPE_GUID, &own->class_guid, sizeof(GUID));
	set_value(device, (struct property_key){ FORMAT_DEVICE, 38 }, TYPE_GUID, &this_computer, sizeof(GUID));
	set_value(device, (struct property_key){ FORMAT_CONTAINER, 2 }, TYPE_GUID, &this_computer, sizeof(GUID));
	own_instance(own, path, sizeof(path));
	if (own->driver_key) {
		snprintf(text, sizeof(text), "{%pUl}\\%s", &own->class_guid, own->driver_key);
		set_text(device, &key_driver, text);
		for (i = 0; i < (int)ARRAY_SIZE(driver_texts); i++) {
			key = (struct property_key){ FORMAT_DRIVER, driver_texts[i].id };
			if (driver_texts[i].text)
				set_text(device, &key, driver_texts[i].text);
		}
		note_installation(own, path);
	}
	set_text(device, &key_instance, path);
	set_text(device, &key_parent, GB_DEVNODE_ROOT);
	gb_devnode_started(device, 0, own->traits, 0);
	/* Nothing is being installed, and no restart is needed. */
	set_value(device, (struct property_key){ FORMAT_PRESENT, 13 }, TYPE_BOOLEAN, &no, sizeof(no));
	set_value(device, (struct property_key){ FORMAT_PRESENT, 16 }, TYPE_BOOLEAN, &no, sizeof(no));
	set_value(device, (struct property_key){ FORMAT_INSTALL, 9 }, TYPE_BOOLEAN, &no, sizeof(no));
	for (i = 100; i <= 102; i++) /* installed, for the first time, last seen */
		set_value(device, (struct property_key){ FORMAT_INSTALL, i }, TYPE_TIME, &now, sizeof(now));
	for (i = 0; i < (int)own->interface_count && NT_SUCCESS(st); i++)
		st = make_interface(device, own, &own->interfaces[i].class, path);
	if (!NT_SUCCESS(st))
		end_interfaces(device, own);
	return st;
}

void gb_devnode_forget_own(PDEVICE_OBJECT device, const struct gb_devnode_own *own)
{
	end_interfaces(device, own);
}

void gb_devnode_end_own(PDEVICE_OBJECT device, const struct gb_devnode_own *own)
{
	end_interfaces(device, own);
	gb_host_unregister_device(device);
}

void gb_devnode_name_child(PDEVICE_OBJECT child, PDEVICE_OBJECT parent, const char *id, const char *number, u32 capabilities,
			   unsigned int traits)
{
	char bus[GB_DEVNODE_NAME] = "", path[GB_DEVNODE_NAME];
	const u32 installed = 0; /* InstallStateInstalled */
	int len;

	gb_devnode_instance(parent, bus, sizeof(bus));
	if (capabilities & GB_DEVCAP_UNIQUE_ID)
		len = snprintf(path, sizeof(path), "%s\\%s", id, number);
	else
		len = snprintf(path, sizeof(path), "%s\\%x&%x&%x&%s", id, CHILD_LEVEL, jhash(bus, strlen(bus), 0),
			       CHILD_BUS, number);
	if (len >= (int)sizeof(path))
		return;
	set_text(child, &key_instance, path);
	set_text(child, &key_parent, bus);
	*strchr(path, '\\') = '\0'; /* the enumerator */
	set_text(child, &(struct property_key){ FORMAT_DEVICE, 24 }, path);
	if (gb_host_lookup_object_name(child, path, sizeof(path)))
		set_text(child, &(struct property_key){ FORMAT_DEVICE, 16 }, path);
	set_value(child, (struct property_key){ FORMAT_DEVICE, 36 }, TYPE_NUMBER, &installed, sizeof(installed));
	gb_devnode_started(child, capabilities, traits, 0);
}

void gb_devnode_reported_as(PDEVICE_OBJECT device, const WCHAR *text, u32 bytes)
{
	set_value(device, (struct property_key){ FORMAT_PRESENT, 4 }, TYPE_STRING, text, bytes);
}

void gb_devnode_on_bus(PDEVICE_OBJECT device, const GUID *type, u32 legacy_type, u32 number)
{
	set_value(device, (struct property_key){ FORMAT_DEVICE, 21 }, TYPE_GUID, type, sizeof(*type));
	set_value(device, (struct property_key){ FORMAT_DEVICE, 22 }, TYPE_NUMBER, &legacy_type, sizeof(legacy_type));
	set_value(device, (struct property_key){ FORMAT_DEVICE, 23 }, TYPE_NUMBER, &number, sizeof(number));
}

void gb_devnode_container(PDEVICE_OBJECT device, GUID *container)
{
	const struct property_key key = { FORMAT_CONTAINER, 2 };
	char name[GB_DEVNODE_NAME];
	u32 used, type;

	if (!gb_devnode_instance(device, name, sizeof(name)) ||
	    !NT_SUCCESS(gb_pnp_get_object_prop(false, name, &key, container, sizeof(*container), &used, &type)))
		*container = this_computer;
}

bool gb_devnode_exists(const char *instance)
{
	return gb_pnp_validate_dev_instance(instance) || gb_swdevice_exists(instance);
}

NTSTATUS gb_devnode_status_of(const char *instance, u32 *status, u32 *problem)
{
	u32 used, type;
	NTSTATUS st;

	*problem = 0;
	if (!strcasecmp(instance, GB_DEVNODE_ROOT)) {
		*status = gb_devnode_status(instance, 0, 0);
		return STATUS_SUCCESS;
	}
	if (gb_swdevice_exists(instance))
		st = gb_swdevice_query_prop(false, instance, &key_status, status, sizeof(*status), &used, &type);
	else
		st = gb_pnp_get_object_prop(false, instance, &key_status, status, sizeof(*status), &used, &type);
	if (NT_SUCCESS(st) && *status & DN_HAS_PROBLEM)
		gb_pnp_get_object_prop(false, instance, &key_problem_code, problem, sizeof(*problem), &used, &type);
	return st == STATUS_OBJECT_NAME_NOT_FOUND ? STATUS_NO_SUCH_DEVICE : st;
}

/* The root of all devices is there without a driver. It has a few properties only, but it is no device that does not exist. */
NTSTATUS gb_devnode_root_property(const void *key, void *out, u32 room, u32 *bytes, u32 *type)
{
	static const u32 no_problem;
	static const u8 yes = BOOLEAN_TRUE, no = BOOLEAN_FALSE;
	const u32 status = gb_devnode_status(GB_DEVNODE_ROOT, 0, 0);
	const struct property_key container = { FORMAT_CONTAINER, 2 };
	WCHAR name[sizeof(GB_DEVNODE_ROOT)] = { };
	const struct { const struct property_key *key; u32 type; const void *value; u32 bytes; } all[] = {
		{ &key_instance, TYPE_STRING, name, sizeof(name) },       { &key_status, TYPE_NUMBER, &status, sizeof(status) },
		{ &key_problem_code, TYPE_NUMBER, &no_problem, sizeof(no_problem) }, { &key_present, TYPE_BOOLEAN, &yes, sizeof(yes) },
		{ &key_problem, TYPE_BOOLEAN, &no, sizeof(no) },          { &container, TYPE_GUID, &this_computer, sizeof(GUID) },
	};
	size_t i;

	if (!key) { /* which ones there are */
		*bytes = ARRAY_SIZE(all) * sizeof(*all[0].key);
		for (i = 0; room >= *bytes && i < ARRAY_SIZE(all); i++)
			memcpy((struct property_key *)out + i, all[i].key, sizeof(*all[i].key));
		return room < *bytes ? STATUS_BUFFER_TOO_SMALL : STATUS_SUCCESS;
	}
	gb_ascii_to_utf16(GB_DEVNODE_ROOT, name, ARRAY_SIZE(name));
	for (i = 0; i < ARRAY_SIZE(all); i++) {
		if (memcmp(all[i].key, key, sizeof(*all[i].key)))
			continue;
		*bytes = all[i].bytes;
		*type = all[i].type;
		if (!out || room < all[i].bytes)
			return STATUS_BUFFER_TOO_SMALL;
		memcpy(out, all[i].value, all[i].bytes);
		return STATUS_SUCCESS;
	}
	return STATUS_NOT_FOUND;
}

/* The devices of programs come after those of drivers. @bytes: also when @out has too little room */
NTSTATUS gb_devnode_relative(const char *instance, u32 relation, WCHAR *out, u32 size, u32 *bytes)
{
	char parent[GB_DEVNODE_NAME];
	NTSTATUS st;

	if (!instance[0])
		instance = GB_DEVNODE_ROOT;
	if (gb_swdevice_exists(instance) && relation != GB_DEVNODE_CHILD)
		return gb_swdevice_get_related_dev_instance(instance, relation, out, size, bytes);
	st = gb_pnp_get_related_dev_instance(instance, relation, parent, sizeof(parent), out, size, bytes);
	if (relation == GB_DEVNODE_CHILD && (st == STATUS_NO_SUCH_DEVICE || st == STATUS_OBJECT_NAME_NOT_FOUND))
		return gb_swdevice_get_related_dev_instance(instance, GB_DEVNODE_CHILD, out, size, bytes);
	if (relation == GB_DEVNODE_SIBLING && st == STATUS_NO_SUCH_DEVICE && parent[0])
		return gb_swdevice_get_related_dev_instance(parent, GB_DEVNODE_CHILD, out, size, bytes);
	return st;
}

/* The path of a device's interface. False when the device has no name. @reference: may be empty */
bool gb_devnode_interface(PDEVICE_OBJECT device, const GUID *class, const char *reference, char *out, size_t size)
{
	char name[GB_DEVNODE_NAME];

	if (!gb_devnode_instance(device, name, sizeof(name)))
		return false;
	strreplace(name, '\\', '#');
	return snprintf(out, size, "\\??\\%s#{%pUl}%s%s", name, class, reference[0] ? "\\" : "", reference) < (int)size;
}

u32 gb_devnode_config_flags(const char *instance)
{
	char *key = kasprintf(GFP_KERNEL, ENUM_KEY "%s", instance);
	u32 flags = 0;

	if (key)
		gb_cm_read(key, CONFIG_FLAGS, &flags, sizeof(flags));
	kfree(key);
	return flags;
}

NTSTATUS gb_devnode_set_config_flags(const char *instance, u32 flags)
{
	char *key = kasprintf(GFP_KERNEL, ENUM_KEY "%s", instance);
	NTSTATUS st = STATUS_INSUFFICIENT_RESOURCES;
	HANDLE h = NULL;

	if (!gb_devnode_exists(instance))
		st = STATUS_OBJECT_NAME_NOT_FOUND;
	else if (key)
		st = gb_cm_open_or_create_path_ex(key, GB_OBJ_CASE_INSENSITIVE | GB_OBJ_KERNEL_HANDLE, true, &h);
	if (NT_SUCCESS(st)) {
		gb_ob_close_handle(h);
		st = gb_cm_write(key, CONFIG_FLAGS, GB_REG_DWORD, &flags, sizeof(flags));
	}
	kfree(key);
	return st;
}
