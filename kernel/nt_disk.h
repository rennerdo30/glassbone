/* SPDX-License-Identifier: GPL-2.0-only */
/* The disks of the computer, and what programs ask disks and volumes (nt_disk.c) */
#ifndef _GLASSBONE_NT_DISK_H
#define _GLASSBONE_NT_DISK_H

#include "nt_abi.h"

struct gb_disk_info;
struct gb_volume;

/* GLASSBONE_IOC_SET_DISK: gbctl has looked at the disks of Linux. Number 0 begins a new list. An error of Linux; -EBUSY after the start */
int gb_disk_set(const struct gb_disk_info *info, const void __user *partitions);
/* Windows starts: the disks and the partition of drive C: become devices */
void gb_disks_start(void);
void gb_disks_exit(void);

/* False: the device is none of the disks */
bool gb_disk_number_of(const DEVICE_OBJECT *device, u32 *number);

/* What a request is about: a whole disk or a volume */
struct gb_disk_asked {
	const struct gb_volume *volume; /* NULL: the disk */
	u32 disk;
};

/*
 * A device request; @in and @out are the kernel's copies. *@told: how much there is in @out, also with STATUS_BUFFER_OVERFLOW. With other
 * errors nothing is there.
 */
NTSTATUS gb_disk_control(const struct gb_disk_asked *asked, ACCESS_MASK granted, u32 code, const void *in, u32 in_bytes, void *out, u32 room,
			 u32 *told);

#endif
