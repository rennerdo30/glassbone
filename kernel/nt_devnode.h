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
bool gb_devnode_description(PDEVICE_OBJECT device, char *out, size_t size);
bool gb_devnode_driver(PDEVICE_OBJECT device, char *out, size_t size);
void gb_devnode_name_child(PDEVICE_OBJECT child, PDEVICE_OBJECT parent, const char *id, const char *number, u32 capabilities,
			   unsigned int traits);
u32 gb_devnode_status(const char *instance, u32 capabilities, unsigned int traits);
/* What is wrong with a device (CM_PROB_*) */
#define GB_PROBLEM_NOT_CONFIGURED      1U
#define GB_PROBLEM_NOT_STARTED         10U
#define GB_PROBLEM_REMOVED             21U /* until somebody looks for new devices. Programs only see that it does not run. */
#define GB_PROBLEM_DISABLED            22U
#define GB_PROBLEM_NOT_ADDED           31U
#define GB_PROBLEM_DRIVER_NOT_LOADED   39U
#define GB_PROBLEM_DRIVER_SAYS_FAILED  43U
#define GB_PROBLEM_EJECTED             47U

/* @problem: 0 when it works */
void gb_devnode_started(PDEVICE_OBJECT device, u32 capabilities, unsigned int traits, u32 problem);
/* What its bus says: the words of the device itself, and the kind and number of the bus */
void gb_devnode_reported_as(PDEVICE_OBJECT device, const WCHAR *text, u32 bytes);
void gb_devnode_on_bus(PDEVICE_OBJECT device, const GUID *type, u32 legacy_type, u32 number);
/* The thing that the device belongs to, for people */
void gb_devnode_container(PDEVICE_OBJECT device, GUID *container);

/* An interface that programs find a device by */
struct gb_devnode_interface {
	GUID class;
};

/* A device that the kernel makes itself, without a driver of Windows and its installation */
struct gb_devnode_own {
	const char *name, *id;       /* "Battery", "ROOT\\GLASSBONE_BATTERY" */
	const char *number;          /* of the device among those with this id; NULL: it is the only one */
	const char *class_name;
	GUID class_guid;             /* of setup */
	const char *maker;           /* may be NULL */
	const char *driver_key;      /* the key with the notes of the installation, below that of the class. NULL: there are none */
	const char *nt_name;         /* "\\Device\\GlassboneBattery" */
	const char *reference;       /* goes behind the names of the interfaces. NULL: nothing */
	const struct gb_devnode_interface *interfaces;
	u32 interface_count;
	unsigned int traits;
};

/* Gives the device everything that programs ask about it, and its interfaces, which are links to it */
NTSTATUS gb_devnode_make_own(PDEVICE_OBJECT device, const struct gb_devnode_own *own);
void gb_devnode_end_own(PDEVICE_OBJECT device, const struct gb_devnode_own *own);
/* The same for a device that goes on without a place in the tree */
void gb_devnode_forget_own(PDEVICE_OBJECT device, const struct gb_devnode_own *own);

/* @key NULL: @out gets the keys of all properties it has */
NTSTATUS gb_devnode_root_property(const void *key, void *out, u32 room, u32 *bytes, u32 *type);
NTSTATUS gb_devnode_status_of(const char *instance, u32 *status, u32 *problem);
bool gb_devnode_exists(const char *instance);
/* CONFIGFLAG_*: what setup has noted about the device, in its key below "Enum" */
u32 gb_devnode_config_flags(const char *instance);
NTSTATUS gb_devnode_set_config_flags(const char *instance, u32 flags);
NTSTATUS gb_devnode_relative(const char *instance, u32 relation, WCHAR *out, u32 size, u32 *bytes);
bool gb_devnode_interface(PDEVICE_OBJECT device, const GUID *class, const char *reference, char *out, size_t size);

#endif
