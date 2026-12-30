/* SPDX-License-Identifier: GPL-2.0-only */
/* Files of programs on the devices of loaded drivers (nt_devfile.c) */
#ifndef _GLASSBONE_NT_DEVFILE_H
#define _GLASSBONE_NT_DEVFILE_H

#include "nt_abi.h"

struct mm_struct;

/* A request with the program's own buffers */
struct gb_device_question {
	u32 code;
	u32 in_len, out_len;
	u64 in, out;
	s64 position; /* to read or write at */
};

/*
 * Who made a request. The owner fills it in; @done is called once, without any lock, if and only if the call that took
 * the request returned STATUS_PENDING.
 */
struct gb_device_request {
	struct mm_struct *mm; /* whose memory the buffers are; the owner holds a reference (mmgrab) */
	void (*done)(struct gb_device_request *r, NTSTATUS st, u64 info);
};

/* Whether a name leads to a whole disk or to a volume itself, by whatever links: the disk's number, or the letter of the volume and else 0 */
bool gb_devfile_is_storage(const char *name, u32 *disk, char *letter);

/*
 * STATUS_OBJECT_NAME_NOT_FOUND when no driver has a device of this name. The caller owns the File object. @extras are the
 * extended attributes in the program's memory: for many drivers they say what the file is to be.
 */
NTSTATUS gb_devfile_open(const char *name, ACCESS_MASK access, ULONG share, ULONG options, ULONG disposition,
			 ULONG attributes, u64 extras, u32 extras_len, PVOID *file, u64 *info);
NTSTATUS gb_devfile_control(PVOID file, ACCESS_MASK granted, const struct gb_device_question *q,
			    struct gb_device_request *r, u64 *info);
NTSTATUS gb_devfile_transfer(PVOID file, ACCESS_MASK granted, bool write, const struct gb_device_question *q,
			     struct gb_device_request *r, u64 *info);
/* Asks the driver to end those requests on the file that @match picks. Returns how many. */
unsigned int gb_devfile_cancel(PVOID file, bool (*match)(struct gb_device_request *r, void *arg), void *arg);

/* The driver's FastIoDeviceControl (driver_host.c). False when it leaves the request to an IRP. */
bool gb_host_fast_control(PDEVICE_OBJECT device, PVOID file, const struct gb_device_question *q, PIO_STATUS_BLOCK iosb);
/* The last handle of a file is closed: tells the driver, once (nt_exports.c). */
void gb_nt_device_file_cleanup(PVOID file);

#endif
