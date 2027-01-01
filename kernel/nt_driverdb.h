/* SPDX-License-Identifier: GPL-2.0-only */
/* The database of driver packages (nt_driverdb.c) */
#ifndef _GLASSBONE_NT_DRIVERDB_H
#define _GLASSBONE_NT_DRIVERDB_H

#include "nt_abi.h"

/*
 * Kinds of objects in the requests of the device API: the databases themselves, the packages in them, the names of their INF files, the
 * files of drivers, and the ids of devices (and classes) with the INF files that know them
 */
#define GB_KIND_DRIVER_DATABASE 0x00010001U
#define GB_KIND_DRIVER_PACKAGE  0x00010002U
#define GB_KIND_DRIVER_INF      0x00010003U
#define GB_KIND_DRIVER_FILE     0x00010004U
#define GB_KIND_DEVICE_ID       0x00010005U

static inline bool gb_driverdb_has_kind(u32 kind)
{
	return kind >= GB_KIND_DRIVER_DATABASE && kind <= GB_KIND_DEVICE_ID;
}

/* The names of all objects as a list of texts with an empty one at the end. The caller frees it with kvfree. */
NTSTATUS gb_driverdb_names(u32 kind, WCHAR **list, u32 *bytes);
/*
 * The registry key of an object, for the calling program, with the rights that it wants. @create: also a new object, if the program may
 * write to the database. A name can have its database in front: "@DRIVERS:usb.inf".
 */
NTSTATUS gb_driverdb_open_key(u32 kind, const char *name, ACCESS_MASK access, bool create, HANDLE *key);
/* A property by its DEVPROPKEY, and the keys of all that are there. STATUS_BUFFER_TOO_SMALL with the size that is needed */
NTSTATUS gb_driverdb_property(u32 kind, const char *name, const void *wanted, u8 *out, u32 room, u32 *needed, u32 *type);
NTSTATUS gb_driverdb_property_keys(u32 kind, const char *name, u8 *out, u32 room, u32 *needed);
/* What the installation of a driver writes: a property (@bytes 0: it goes), and the end of an object */
NTSTATUS gb_driverdb_set_property(u32 kind, const char *name, const void *wanted, u32 type, const void *data, u32 bytes);
NTSTATUS gb_driverdb_delete(u32 kind, const char *name);

#define GB_DRIVERDB_NAME 128U /* of a package */

struct gb_driver_match {
	const char *database;  /* its key */
	bool is_compatible;    /* the INF file has the id among its compatible ones */
	u8   score;            /* of its features, 0xFF is the usual one */
	u32  place;            /* among the compatible ids */
};
void gb_driverdb_each_match(const char *id, void (*found)(void *context, const char *inf, const struct gb_driver_match *match),
			    void *context);

#endif
