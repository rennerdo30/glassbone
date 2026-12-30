/* SPDX-License-Identifier: GPL-2.0-only */
/* The devices under the files (nt_volume.c) */
#ifndef _GLASSBONE_NT_VOLUME_H
#define _GLASSBONE_NT_VOLUME_H

#include "nt_abi.h"

int gb_volume_init(void);
void gb_volume_exit(void);
/* The device of a drive, for File objects. It lives as long as the module. */
PDEVICE_OBJECT gb_volume_device(char letter);
/* Makes the device of a whole disk; for gb_host_unregister_device */
PDEVICE_OBJECT gb_volume_disk_device(u32 number);
/* The letter of such a device, 0 for any other */
char gb_volume_letter(const DEVICE_OBJECT *device);
/* Whether it is one of those, the disk below them or another device whose files nt_file.c serves */
bool gb_volume_is_ours(const DEVICE_OBJECT *device);

#define GB_VOLUME_PREFIX "\\Device\\HarddiskVolume"

/* The firmware's names of the disk that Windows starts from and of drive C: on it */
#define GB_ARC_DISK      L"multi(0)disk(0)rdisk(0)"
#define GB_ARC_PARTITION GB_ARC_DISK L"partition(1)"
#define GB_VOLUMES       2

/* C: is Windows' own drive, Z: the Linux file system. */
struct gb_volume {
	char letter;
	u32 number;       /* behind GB_VOLUME_PREFIX */
	const char *guid; /* in \\?\Volume{} */
	u8 id[24];        /* what the mount manager knows it by */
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

/* FS_INFORMATION_CLASS */
#define GB_VOLUME_LABEL        1U
#define GB_VOLUME_SET_LABEL    2U
#define GB_VOLUME_SIZE         3U
#define GB_VOLUME_DEVICE       4U
#define GB_VOLUME_ATTRIBUTES   5U
#define GB_VOLUME_CONTROL      6U
#define GB_VOLUME_FULL_SIZE    7U
#define GB_VOLUME_OBJECT_ID    8U
#define GB_VOLUME_DRIVER_PATH  9U
#define GB_VOLUME_FLAGS        10U
#define GB_VOLUME_SECTORS      11U
#define GB_VOLUME_COPIES       12U
#define GB_VOLUME_METADATA     13U
#define GB_VOLUME_FULL_SIZE_EX 14U
#define GB_VOLUME_LAST         15U

struct gb_volume_answer {
	u32 size;  /* of all there is to say */
	u32 least; /* room that the caller must have at least */
	union {
		u8 bytes[128];
		u32 v[32];
	};
};

/* What tells it from others */
u32 gb_volume_serial(char letter);
/* About the volume with a drive letter; @where is on it (nt_volume_info.c). */
struct path;
NTSTATUS gb_volume_information(char letter, const struct path *where, u32 kind, struct gb_volume_answer *answer);
/*
 * What the file system says about itself when it is asked with NtFsControlFile through any of its files, or through the volume (@whole).
 * STATUS_NOT_IMPLEMENTED: @code is none of these questions.
 */
NTSTATUS gb_volume_fs_control(bool whole, u32 code, u64 in, u32 in_len, u64 out, u32 out_len, u64 *info);

#endif
