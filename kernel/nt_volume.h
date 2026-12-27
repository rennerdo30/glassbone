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

#endif
