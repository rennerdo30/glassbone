/* SPDX-License-Identifier: GPL-2.0-only */
/* Help for file systems of drivers (nt_fsrtl*.c, nt_unc.c) */
#ifndef _GLASSBONE_NT_FSRTL_H
#define _GLASSBONE_NT_FSRTL_H

#include "nt_abi.h"

/* FS_FILTER_CALLBACKS: a driver wants to hear when others lock its files. Each pair is called before and after. */
struct gb_fs_filter_callbacks {
	ULONG size;
	ULONG reserved;
	PVOID acquire_for_section[2];
	PVOID release_for_section[2];
	PVOID acquire_for_flush[2];
	PVOID release_for_flush[2];
	PVOID acquire_for_writer[2];
	PVOID release_for_writer[2];
	PVOID query_open[2];
};

/* FSRTL_COMMON_FCB_HEADER and what follows it: a file system begins what it knows about an open file with it (FsContext). */
struct gb_fcb_header {
	s16 type, size;
	u8 flags, fast_io_possible, flags2, version;
	PERESOURCE resource, paging_resource;
	s64 allocation, file_size, valid_length;
	PFAST_MUTEX mutex;
	LIST_ENTRY contexts;
};
static_assert(offsetof(struct gb_fcb_header, contexts) == 0x38);

/* ---- What the kernel itself wants from a file system (nt_fsreq.c) ---- */

struct gb_fs_request {
	IO_STACK_LOCATION sl; /* which request, and its parameters */
	u32 flags;            /* of the IRP */
	PMDL mdl;             /* where the data is; or */
	void *buffer;         /* of the kernel */
};

/* Asks and waits for the answer. */
NTSTATUS gb_fs_ask(PVOID file, const struct gb_fs_request *what, u64 *bytes);

/* In the order of the operations of FS_FILTER_CALLBACK_DATA */
enum gb_fs_purpose { GB_FS_SECTION, GB_FS_LATE_WRITER, GB_FS_FLUSH };

struct gb_fs_hold {
	PVOID file;
	PDEVICE_OBJECT device;
	enum gb_fs_purpose purpose;
	s64 argument;
	PVOID resource;      /* what the file system wants to have released */
	PERESOURCE locks[2]; /* taken without asking it */
	PIRP top_level_irp;  /* of the thread, before */
};

/* The file system takes the locks of a file. @argument: the protection of a section, or where the late writer ends */
bool gb_fs_acquire(struct gb_fs_hold *h, PVOID file, enum gb_fs_purpose purpose, s64 argument);
void gb_fs_release(struct gb_fs_hold *h);

/* A File object is freed: what was hung on it with FsRtlInsertPerFileObjectContext */
void gb_fsrtl_forget_file(PVOID file);

#endif
