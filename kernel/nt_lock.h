/* SPDX-License-Identifier: GPL-2.0-only */
/* Byte range locks of files (nt_lock.c) */
#ifndef _GLASSBONE_NT_LOCK_H
#define _GLASSBONE_NT_LOCK_H

#include <linux/types.h>
#include "nt_abi.h"
#include "nt_exports.h"

struct task_struct;

#define GB_STATUS_FILE_LOCK_CONFLICT ((NTSTATUS)0xC0000054L)
#define GB_STATUS_LOCK_NOT_GRANTED   ((NTSTATUS)0xC0000055L)
#define GB_STATUS_RANGE_NOT_LOCKED   ((NTSTATUS)0xC000007EL)
#define GB_STATUS_INVALID_LOCK_RANGE ((NTSTATUS)0xC00001A1L)
#define GB_STATUS_CANCELLED          ((NTSTATUS)0xC0000120L)

/*
 * A lock belongs to a file object, a process and a key. The pointers are only compared. @file_id is what all who have the file
 * open share: the inode, or the FILE_LOCK of a driver.
 */
struct gb_lock_owner {
	const void *file_id;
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

/* What a driver hears of its locks */
struct gb_lock_info {
	u64 offset, length;
	bool exclusive;
	u32 key;
	PVOID file;
	PEPROCESS process;
	u64 serial; /* higher for later ones */
};

/*
 * Gives up the locks on @file_id of a file object and a process, with one key or with any, and says which they were. The
 * waits of the file object end, too. Without @file it is everything. Returns how many locks.
 */
unsigned int gb_unlock_file(const void *file_id, PVOID file, PEPROCESS process, const u32 *key,
			    void (*tell)(void *ctx, const struct gb_lock_info *lock), void *ctx);
/* The first lock on @file_id after the one with this serial */
bool gb_lock_next(const void *file_id, u64 serial, struct gb_lock_info *lock);

/* Cancels the waits on a file object that match; returns how many. */
unsigned int gb_lock_cancel(PVOID file, gb_lock_match_fn match, void *arg);

/* Whether locks of others keep the owner from reading or writing the range */
bool gb_lock_blocks_io(const struct gb_lock_owner *owner, u64 offset, u64 length, bool write);

#endif /* _GLASSBONE_NT_LOCK_H */
