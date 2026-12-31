/* SPDX-License-Identifier: GPL-2.0-only */
/* Files of programs on the devices of loaded drivers (nt_devfile.c) */
#ifndef _GLASSBONE_NT_DEVFILE_H
#define _GLASSBONE_NT_DEVFILE_H

#include "nt_abi.h"

struct mm_struct;

/* How the driver gets the buffers of a request */
enum gb_buffers {
	GB_BUFFERS_BY_DEVICE, /* as the flags of its device say */
	GB_BUFFERS_BY_CODE,   /* as the code of the control request says */
	GB_BUFFERS_COPIED,    /* always a copy, in which it answers too */
};

/* A request about an open file */
struct gb_device_question {
	IO_STACK_LOCATION sl; /* which one, and its parameters */
	u32 flags;            /* of the IRP */
	enum gb_buffers buffers;
	u32 in_len, out_len;
	u64 in, out;          /* the caller's own buffers */
	const void *copied_in; /* instead of @in: the kernel's, only for the time of the call */
	/* These two belong to the request, which gets rid of them at its end or when it cannot be made. */
	void *extra;          /* kmalloc: what the parameters point to */
	PVOID other_file;     /* a File object that the parameters name */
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

/* A file that somebody wants to open */
struct gb_device_open {
	const char *name; /* a full one, or with @root what comes after the name of that file */
	PVOID root;       /* a File object on a device, or NULL */
	ACCESS_MASK access;
	ULONG share, options, disposition, attributes;
	u64 extras;       /* extended attributes in the program's memory: for many drivers they say what the file is to be */
	u32 extras_len;
	bool by_driver;   /* the kernel or a driver asks, and nobody can stop it */
	bool of_folder;   /* not this file, but the folder where it is or would be: to rename something to this name */
	bool *on_device;  /* told whether the name leads to a device, or NULL */
};

/* STATUS_OBJECT_NAME_NOT_FOUND when no driver has a device of this name. The caller owns the File object. */
NTSTATUS gb_devfile_open(const struct gb_device_open *o, PVOID *file, u64 *info);
NTSTATUS gb_devfile_control(PVOID file, ACCESS_MASK granted, const struct gb_device_question *q,
			    struct gb_device_request *r, u64 *info);
/* Any other request. Rights are the caller's business. */
NTSTATUS gb_devfile_ask(PVOID file, const struct gb_device_question *q, struct gb_device_request *r, u64 *info);
/* Gets rid of what belongs to a question that nobody asks. */
void gb_devfile_drop(const struct gb_device_question *q);
/* Asks the driver to end those requests on the file that @match picks. Returns how many. */
unsigned int gb_devfile_cancel(PVOID file, bool (*match)(struct gb_device_request *r, void *arg), void *arg);

/* The driver's FastIoDeviceControl (driver_host.c). False when it leaves the request to an IRP. */
bool gb_host_fast_control(PDEVICE_OBJECT device, PVOID file, const struct gb_device_question *q, PIO_STATUS_BLOCK iosb);
/* The last handle of a file is closed: tells the driver, once (nt_exports.c). */
void gb_nt_device_file_cleanup(PVOID file);

#endif
