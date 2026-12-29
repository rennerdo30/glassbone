/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * \Device\ConDrv: consoles, their programs and their servers. nt_file.c owns the File objects and the calls of
 * a program.
 */
#ifndef _GLASSBONE_NT_CONDRV_H
#define _GLASSBONE_NT_CONDRV_H

#include <linux/types.h>
#include "nt_abi.h"

/* FILE_FS_DEVICE_INFORMATION. conhost.exe looks at it before it takes a handle for that of a console. */
#define GB_CONDRV_DEVICE       L"\\Device\\ConDrv"
#define GB_CONDRV_DEVICE_TYPE  0x50U    /* FILE_DEVICE_CONSOLE */
#define GB_CONDRV_DEVICE_FLAGS 0x20000U /* FILE_DEVICE_ALLOW_APPCONTAINER_TRAVERSAL */

struct mm_struct;
struct con_message;
struct gb_condrv_handle; /* what a File object of the device points to */

/*
 * A request that may wait. The owner fills in the first part; @done is called once, without any lock, if and
 * only if the call that took the request returned STATUS_PENDING.
 */
struct gb_condrv_request {
	struct mm_struct *mm; /* whose memory the request is about; the owner holds a reference (mmgrab) */
	void (*done)(struct gb_condrv_request *r, NTSTATUS st, u64 info);
	/* nt_condrv.c only */
	const struct gb_condrv_handle *owner;
	struct list_head node;
	struct con_message *message;
	u64 user;
	u32 room;
};

void gb_condrv_stop(void);

/* Whether a path is about the device. CON, CONIN$ and CONOUT$ become paths of it. */
bool gb_condrv_is_path(const char *path);
const char *gb_condrv_real_path(const char *path);

/*
 * Opens a file of the device: @path in full, or at @parent. @access: what is wanted, and then what is granted.
 * @ea: the extended attributes in user memory.
 */
NTSTATUS gb_condrv_open(struct gb_condrv_handle **out, struct gb_condrv_handle *parent, const char *path, u32 *access,
			u32 share, u64 ea, u32 ea_size);
void gb_condrv_close(struct gb_condrv_handle *h); /* the last handle */
void gb_condrv_free(struct gb_condrv_handle *h);  /* the last reference */

/* The event that a wait on the file waits for, or NULL for the file's own */
PVOID gb_condrv_event(const struct gb_condrv_handle *h);

/*
 * Whether a request is always over at once. Such a one leaves the file's signal alone: conhost.exe waits at its file for
 * the next message while another of its threads completes earlier ones there.
 */
bool gb_condrv_is_immediate(const struct gb_condrv_handle *h, u32 code);

/* These start a request: STATUS_PENDING, or what it came to at once. */
NTSTATUS gb_condrv_control(struct gb_condrv_handle *h, u32 code, u64 in, u32 in_size, u64 out, u32 out_size,
			   struct gb_condrv_request *r, u64 *info);
NTSTATUS gb_condrv_transfer(struct gb_condrv_handle *h, bool write, u64 user, u32 size, struct gb_condrv_request *r);
NTSTATUS gb_condrv_flush(struct gb_condrv_handle *h, struct gb_condrv_request *r);
/* Ends the waiting requests that match with STATUS_CANCELLED; how many that were */
unsigned int gb_condrv_cancel(struct gb_condrv_handle *h, bool (*match)(struct gb_condrv_request *r, void *arg), void *arg);

NTSTATUS gb_condrv_query_info(u32 granted, u32 mode, bool synchronous, u32 info_class, u8 *buf, u32 size, u32 *written);

/* nt_file.c: the console file of a handle of the caller, or NULL; @out_obj is its File object, referenced */
struct gb_condrv_handle *gb_file_ref_condrv(HANDLE h, PVOID *out_obj);

#endif /* _GLASSBONE_NT_CONDRV_H */
