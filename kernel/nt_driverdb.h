/* SPDX-License-Identifier: GPL-2.0-only */
/* The database of driver packages (nt_driverdb.c) */
#ifndef _GLASSBONE_NT_DRIVERDB_H
#define _GLASSBONE_NT_DRIVERDB_H

#include "nt_abi.h"

/* Kinds of objects in the requests of the device API: the databases themselves, and the packages in them */
#define GB_KIND_DRIVER_DATABASE 0x00010001U
#define GB_KIND_DRIVER_PACKAGE  0x00010002U

static inline bool gb_driverdb_has_kind(u32 kind)
{
	return kind == GB_KIND_DRIVER_DATABASE || kind == GB_KIND_DRIVER_PACKAGE;
}

/* The names of all objects as a list of texts with an empty one at the end. The caller frees it with kvfree. */
NTSTATUS gb_driverdb_names(u32 kind, WCHAR **list, u32 *bytes);
/* The registry key of an object, for the calling program */
NTSTATUS gb_driverdb_open_key(u32 kind, const char *name, HANDLE *key);
/* A property by its DEVPROPKEY, and the keys of all that are there. STATUS_BUFFER_TOO_SMALL with the size that is needed */
NTSTATUS gb_driverdb_property(u32 kind, const char *name, const void *wanted, u8 *out, u32 room, u32 *needed, u32 *type);
NTSTATUS gb_driverdb_property_keys(u32 kind, const char *name, u8 *out, u32 room, u32 *needed);

#endif
