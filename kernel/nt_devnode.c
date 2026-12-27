// SPDX-License-Identifier: GPL-2.0-only
/*
 * The names of devices.
 *
 * A bus driver gives its child an id and a number. The Plug and Play manager makes the instance path from
 * them, "DISPLAY\GBN1050\1&2a5f3c&0&UID256", and that names the device everywhere: in the registry, for
 * programs, and in the paths of its interfaces, "\??\DISPLAY#GBN1050#1&2a5f3c&0&UID256#{class}".
 */
#include <linux/jhash.h>
#include <linux/slab.h>
#include <linux/string.h>
#include "nt_devnode.h"
#include "nt_exports.h"

/* A child number that is only valid on its bus gets this in front: level, hash of the parent's path, bus */
#define CHILD_LEVEL     1U
#define CHILD_BUS       0U

#define TYPE_STRING     0x12U /* DEVPROP_TYPE_STRING */
#define TYPE_BOOLEAN    0x11U /* DEVPROP_TYPE_BOOLEAN */
#define BOOLEAN_TRUE    0xFFU
#define BOOLEAN_FALSE   0x00U

struct property_key {
	GUID  format;
	ULONG id;
};

/* DEVPKEY_Device_InstanceId, _Parent, _IsPresent, _HasProblem */
static const struct property_key key_instance = {
	{ 0x78c34fc8U, 0x104aU, 0x4acaU, { 0x9e, 0xa4, 0x52, 0x4d, 0x52, 0x99, 0x6e, 0x57 } }, 256U
};
static const struct property_key key_parent = {
	{ 0x4340a6c5U, 0x93faU, 0x4706U, { 0x97, 0x2c, 0x7b, 0x64, 0x80, 0x08, 0xa5, 0xa7 } }, 8U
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

/* @unique: the bus driver says that no other device in the machine has the number @number */
void gb_devnode_name_child(PDEVICE_OBJECT child, PDEVICE_OBJECT parent, const char *id, const char *number, bool unique)
{
	const u8 yes = BOOLEAN_TRUE, no = BOOLEAN_FALSE;
	char bus[GB_DEVNODE_NAME] = "", path[GB_DEVNODE_NAME];
	int len;

	gb_devnode_instance(parent, bus, sizeof(bus));
	if (unique)
		len = snprintf(path, sizeof(path), "%s\\%s", id, number);
	else
		len = snprintf(path, sizeof(path), "%s\\%x&%x&%x&%s", id, CHILD_LEVEL, jhash(bus, strlen(bus), 0),
			       CHILD_BUS, number);
	if (len >= (int)sizeof(path))
		return;
	set_text(child, &key_instance, path);
	set_text(child, &key_parent, bus);
	gb_pnp_set_dev_prop(child, (PVOID)&key_present, TYPE_BOOLEAN, sizeof(yes), (PVOID)&yes);
	gb_pnp_set_dev_prop(child, (PVOID)&key_problem, TYPE_BOOLEAN, sizeof(no), (PVOID)&no);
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
