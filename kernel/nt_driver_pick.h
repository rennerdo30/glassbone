/* SPDX-License-Identifier: GPL-2.0-only */
/* The driver for a new device (nt_driver_pick.c) */
#ifndef _GLASSBONE_NT_DRIVER_PICK_H
#define _GLASSBONE_NT_DRIVER_PICK_H

#include "nt_abi.h"
#include "nt_devnode.h"

struct gb_driver_choice {
	char inf[64];             /* "input.inf" */
	char id[GB_DEVNODE_NAME]; /* of the device, which the INF file knows */
	char package[160];        /* the key of the package */
	char section[64];         /* what the package wants to be written for this device */
	u32  rank;                /* the smaller, the better it fits */
	bool is_prepared;         /* false: the package is only a copy so far. Setup has to read its INF file, which programs do */
};

/* @hardware, @compatible: lists of texts with an empty one at the end, the best first. False: no package knows the device */
bool gb_driver_choose(const char *hardware, const char *compatible, struct gb_driver_choice *choice);
/* Writes to the registry that the device has this driver, with everything that belongs to it */
NTSTATUS gb_driver_configure(const char *instance, const struct gb_driver_choice *choice);

#endif
