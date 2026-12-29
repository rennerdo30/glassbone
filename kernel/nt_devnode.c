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
#include <linux/slab.h>
#include <linux/string.h>
#include "nt_cm.h"
#include "nt_cmnotify.h"
#include "nt_devnode.h"
#include "nt_exports_internal.h"
#include "nt_ob.h"

/* A child number that is only valid on its bus gets this in front: level, hash of the parent's path, bus */
#define CHILD_LEVEL     1U
#define CHILD_BUS       0U

#define TYPE_STRING     0x12U /* DEVPROP_TYPE_STRING */
#define TYPE_BOOLEAN    0x11U /* DEVPROP_TYPE_BOOLEAN */
#define TYPE_NUMBER     0x07U /* DEVPROP_TYPE_UINT32 */
#define BOOLEAN_TRUE    0xFFU
#define BOOLEAN_FALSE   0x00U

/* DN_* of cfg.h */
#define DN_ROOT_ENUMERATED 0x00000001U
#define DN_DRIVER_LOADED   0x00000002U
#define DN_STARTED         0x00000008U
#define DN_DISABLEABLE     0x00002000U
#define DN_REMOVABLE       0x00004000U
#define DN_NT_ENUMERATOR   0x00800000U
#define DN_NT_DRIVER       0x01000000U
#define DN_NO_SHOW_IN_DM   0x40000000U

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

/* The instance path of a device. False when nobody gave it a name. */
bool gb_devnode_instance(PDEVICE_OBJECT device, char *out, size_t size)
{
	WCHAR wide[GB_DEVNODE_NAME];
	UNICODE_STRING name = { .Buffer = wide };
	ULONG used = 0;

	if (!device || !NT_SUCCESS(gb_pnp_get_dev_prop(device, (PVOID)&key_instance, sizeof(wide), wide, &used, NULL)) ||
	    used < 2 * sizeof(WCHAR))
		return false;
	name.Length = (USHORT)(used - sizeof(WCHAR));
	name.MaximumLength = (USHORT)used;
	return gb_utf16_to_ascii(&name, out, size) > 0;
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

/* The device has its name and works */
void gb_devnode_started(PDEVICE_OBJECT device, u32 capabilities, unsigned int traits)
{
	const u8 yes = BOOLEAN_TRUE, no = BOOLEAN_FALSE;
	const u32 no_problem = 0;
	char name[GB_DEVNODE_NAME];
	u32 status;

	if (!gb_devnode_instance(device, name, sizeof(name)))
		return;
	status = gb_devnode_status(name, capabilities, traits);
	gb_pnp_set_dev_prop(device, (PVOID)&key_status, TYPE_NUMBER, sizeof(status), &status);
	gb_pnp_set_dev_prop(device, (PVOID)&key_problem_code, TYPE_NUMBER, sizeof(no_problem), (PVOID)&no_problem);
	gb_pnp_set_dev_prop(device, (PVOID)&key_capabilities, TYPE_NUMBER, sizeof(capabilities), &capabilities);
	gb_pnp_set_dev_prop(device, (PVOID)&key_present, TYPE_BOOLEAN, sizeof(yes), (PVOID)&yes);
	gb_pnp_set_dev_prop(device, (PVOID)&key_problem, TYPE_BOOLEAN, sizeof(no), (PVOID)&no);
}

void gb_devnode_name_child(PDEVICE_OBJECT child, PDEVICE_OBJECT parent, const char *id, const char *number, u32 capabilities,
			   unsigned int traits)
{
	char bus[GB_DEVNODE_NAME] = "", path[GB_DEVNODE_NAME];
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
	gb_devnode_started(child, capabilities, traits);
}

bool gb_devnode_exists(const char *instance)
{
	return gb_pnp_validate_dev_instance(instance) || gb_swdevice_exists(instance);
}

NTSTATUS gb_devnode_status_of(const char *instance, u32 *status)
{
	u32 used, type;
	NTSTATUS st;

	if (!strcasecmp(instance, GB_DEVNODE_ROOT)) {
		*status = gb_devnode_status(instance, 0, 0);
		return STATUS_SUCCESS;
	}
	if (gb_swdevice_exists(instance))
		st = gb_swdevice_query_prop(false, instance, &key_status, status, sizeof(*status), &used, &type);
	else
		st = gb_pnp_get_object_prop(false, instance, &key_status, status, sizeof(*status), &used, &type);
	return st == STATUS_OBJECT_NAME_NOT_FOUND ? STATUS_NO_SUCH_DEVICE : st;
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

#define ENUM_KEY     "\\Registry\\Machine\\System\\CurrentControlSet\\Enum\\"
#define CONFIG_FLAGS "ConfigFlags"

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
