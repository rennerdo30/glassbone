/* SPDX-License-Identifier: GPL-2.0-only */
/* \??: drive letters and the names of devices for programs (nt_dos_names.c) */
#ifndef _GLASSBONE_NT_DOS_NAMES_H
#define _GLASSBONE_NT_DOS_NAMES_H

#include "nt_abi.h"

/* @shared is \GLOBAL??, which has the names for everyone. It is referenced until gb_dos_names_exit(). */
void gb_dos_names_init(PVOID shared);
void gb_dos_names_exit(void);

/* The folder that \?? means for the calling thread, referenced; NULL only before gb_dos_names_init() */
PVOID gb_dos_names_folder(void);
/* Nobody is signed in with this identifier any more. */
void gb_dos_names_forget(u64 logon);

/* PROCESS_DEVICEMAP_INFORMATION.Query */
struct gb_dos_drives {
	u32 there;    /* a bit for each letter */
	u8  type[32]; /* DOSDEVICE_DRIVE_x */
};

/* The drives of the programs with this token; @own: only those that no other user has */
void gb_dos_names_drives(PVOID token, bool own, struct gb_dos_drives *drives);

#endif
