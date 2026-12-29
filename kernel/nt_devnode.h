/* SPDX-License-Identifier: GPL-2.0-only */
/* The names of devices, their place in the tree and their status (nt_devnode.c) */
#ifndef _GLASSBONE_NT_DEVNODE_H
#define _GLASSBONE_NT_DEVNODE_H

#include "nt_abi.h"

#define GB_DEVNODE_NAME 200U /* MAX_DEVICE_ID_LEN */
#define GB_DEVNODE_ROOT "HTREE\\ROOT\\0"

/* What a device can do, as programs see it (CM_DEVCAP_*) */
#define GB_DEVCAP_REMOVABLE        0x00000004U
#define GB_DEVCAP_UNIQUE_ID        0x00000010U
#define GB_DEVCAP_SILENT_INSTALL   0x00000020U
#define GB_DEVCAP_RAW_DEVICE_OK    0x00000040U
#define GB_DEVCAP_SURPRISE_REMOVAL 0x00000080U

/* What else its driver says about it */
#define GB_DEVNODE_STAYS_ON BIT(0) /* nobody can switch it off, like a keyboard */
#define GB_DEVNODE_HIDDEN   BIT(1) /* the Device Manager leaves it out */

/* How programs ask for the relatives of a device */
#define GB_DEVNODE_PARENT  1U
#define GB_DEVNODE_CHILD   2U
#define GB_DEVNODE_SIBLING 3U

bool gb_devnode_instance(PDEVICE_OBJECT device, char *out, size_t size);
void gb_devnode_name_child(PDEVICE_OBJECT child, PDEVICE_OBJECT parent, const char *id, const char *number, u32 capabilities,
			   unsigned int traits);
u32 gb_devnode_status(const char *instance, u32 capabilities, unsigned int traits);
void gb_devnode_started(PDEVICE_OBJECT device, u32 capabilities, unsigned int traits);
NTSTATUS gb_devnode_status_of(const char *instance, u32 *status);
bool gb_devnode_exists(const char *instance);
/* CONFIGFLAG_*: what setup has noted about the device, in its key below "Enum" */
u32 gb_devnode_config_flags(const char *instance);
NTSTATUS gb_devnode_set_config_flags(const char *instance, u32 flags);
NTSTATUS gb_devnode_relative(const char *instance, u32 relation, WCHAR *out, u32 size, u32 *bytes);
bool gb_devnode_interface(PDEVICE_OBJECT device, const GUID *class, const char *reference, char *out, size_t size);

#endif
