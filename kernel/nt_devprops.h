/* SPDX-License-Identifier: GPL-2.0-only */
/* What the registry says about a device, as properties (nt_devprops.c) */
#ifndef _GLASSBONE_NT_DEVPROPS_H
#define _GLASSBONE_NT_DEVPROPS_H

#include "nt_abi.h"

/* The device gets all properties that its keys in the registry have. */
void gb_devprops_load(PDEVICE_OBJECT device, const char *instance);
/* A program or a driver changes a property: also in the registry, where it stays. @bytes 0: it goes */
NTSTATUS gb_devprops_note(PDEVICE_OBJECT device, const char *instance, const void *key, u32 type, const void *data, u32 bytes);
/* The same with the older numbers (CM_DRP_*), types and forms of the registry */
NTSTATUS gb_devprops_note_old(PDEVICE_OBJECT device, const char *instance, u32 number, u32 type, const void *data, u32 bytes);
/* The same for a device that a program made with SwDeviceCreate. It has no driver and lives as long as the program wants. */
NTSTATUS gb_devprops_note_of_program(const char *instance, u32 number, u32 type, const void *data, u32 bytes);
/* The older numbers of IoGetDeviceProperty. STATUS_NOT_FOUND: the device does not have it */
NTSTATUS gb_devprops_old(PDEVICE_OBJECT device, u32 number, void *out, u32 room, u32 *bytes);

#endif
