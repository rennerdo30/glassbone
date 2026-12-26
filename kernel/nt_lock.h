/* SPDX-License-Identifier: GPL-2.0-only */
/* Byte range locks of files (nt_lock.c) */
#ifndef _GLASSBONE_NT_LOCK_H
#define _GLASSBONE_NT_LOCK_H

#include <linux/types.h>
#include "nt_abi.h"
#include "nt_exports.h"

struct inode;
struct task_struct;

#define GB_STATUS_FILE_LOCK_CONFLICT ((NTSTATUS)0xC0000054L)
#define GB_STATUS_LOCK_NOT_GRANTED   ((NTSTATUS)0xC0000055L)
#define GB_STATUS_RANGE_NOT_LOCKED   ((NTSTATUS)0xC000007EL)
#define GB_STATUS_INVALID_LOCK_RANGE ((NTSTATUS)0xC00001A1L)
#define GB_STATUS_CANCELLED          ((NTSTATUS)0xC0000120L)

/* A lock belongs to a file object, a process and a key. The pointers are only compared. */
struct gb_lock_owner {
	struct inode *inode;
	PVOID file;
	PEPROCESS process;
	u32 key;
};

/* Ends a wait, exactly once: with the lock, or without it. May sleep. */
typedef void (*gb_lock_done_fn)(void *ctx, NTSTATUS st);
typedef bool (*gb_lock_match_fn)(void *ctx, void *arg);

void gb_lock_init(void);
void gb_lock_exit(void);

/* Without `done` a taken range is refused, else STATUS_PENDING is returned and `done` follows. */
NTSTATUS gb_lock_range(const struct gb_lock_owner *owner, u64 offset, u64 length, bool exclusive,
		       gb_lock_done_fn done, void *ctx);
NTSTATUS gb_unlock_range(const struct gb_lock_owner *owner, u64 offset, u64 length);

/* Gives up the locks and waits of a file object (any process), or of a process (any file). */
void gb_unlock_all(PVOID file, PEPROCESS process);

/* Cancels the waits on a file object that match; returns how many. */
unsigned int gb_lock_cancel(PVOID file, gb_lock_match_fn match, void *arg);

/* Whether locks of others keep the owner from reading or writing the range */
bool gb_lock_blocks_io(const struct gb_lock_owner *owner, u64 offset, u64 length, bool write);

#endif /* _GLASSBONE_NT_LOCK_H */
