/* SPDX-License-Identifier: GPL-2.0-only */
/* The devices under the files (nt_volume.c) */
#ifndef _GLASSBONE_NT_VOLUME_H
#define _GLASSBONE_NT_VOLUME_H

#include "nt_abi.h"

int gb_volume_init(void);
void gb_volume_exit(void);
/* The device of a drive, for File objects. It lives as long as the module. */
PDEVICE_OBJECT gb_volume_device(char letter);
/* The letter of such a device, 0 for any other */
char gb_volume_letter(const DEVICE_OBJECT *device);

#define GB_VOLUME_PREFIX "\\Device\\HarddiskVolume"
#define GB_VOLUMES       2

/* C: is Windows' own drive, Z: the Linux file system. */
struct gb_volume {
	char letter;
	u32 number;       /* behind GB_VOLUME_PREFIX */
	const char *guid; /* in \\?\Volume{} */
	u8 id[16];        /* what the mount manager knows it by */
};

extern const struct gb_volume gb_volumes[GB_VOLUMES];

/*
 * The volume of an NT or Win32 path, by its device, letter or GUID, and what follows. NULL if it is none of these. Other
 * letters can be links to one of them; that is for the object manager.
 */
const struct gb_volume *gb_volume_of_path(const char *path, const char **rest);
/* The same path with the device or with the letter in front; false when it is not on a volume */
bool gb_volume_device_path(const char *path, char *out, size_t cap);
bool gb_volume_dos_path(const char *path, char *out, size_t cap);

#endif
