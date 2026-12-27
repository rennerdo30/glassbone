/* SPDX-License-Identifier: GPL-2.0-only */
/* The names of devices (nt_devnode.c) */
#ifndef _GLASSBONE_NT_DEVNODE_H
#define _GLASSBONE_NT_DEVNODE_H

#include "nt_abi.h"

#define GB_DEVNODE_NAME 200U /* MAX_DEVICE_ID_LEN */

bool gb_devnode_instance(PDEVICE_OBJECT device, char *out, size_t size);
void gb_devnode_name_child(PDEVICE_OBJECT child, PDEVICE_OBJECT parent, const char *id, const char *number, bool unique);
bool gb_devnode_interface(PDEVICE_OBJECT device, const GUID *class, const char *reference, char *out, size_t size);

#endif
