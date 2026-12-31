// SPDX-License-Identifier: GPL-2.0-only
/*
 * Byte range locks of files: NtLockFile, NtUnlockFile and their effect on reads and writes.
 *
 * The rules as measured on Windows 11:
 *   - An exclusive lock conflicts with every lock it overlaps, also with one of the same owner.
 *   - A shared lock conflicts with exclusive locks of other owners only.
 *   - Reading is refused under an exclusive lock of another owner. Writing is refused under that,
 *     and under every shared lock, also the writer's own.
 *   - An empty range conflicts only strictly inside another one, never at its edges, and two empty
 *     ranges never conflict.
 *   - Unlocking names exactly one lock: same owner, same range. An exclusive lock goes first.
 *   - Whoever waits does not keep others from taking a shared lock in the meantime.
 */
#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/hash.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/slab.h>
#include <linux/spinlock.h>

#include "nt_lock.h"
#include "nt_caller.h"
#include "nt_worker.h"

#define GB_LOCK_HASH_BITS 6

struct gb_file_lock {
	struct list_head node; /* in the order of the requests */
	struct gb_lock_owner owner;
	u64 offset, length;
	bool exclusive;
	bool granted;
	u64 serial;
	/* While it waits */
	struct task_struct *task; /* NULL if a driver waits: it cancels by itself */
	gb_lock_done_fn done;
	void *ctx;
	NTSTATUS status;
};

static struct list_head gb_locks[1 << GB_LOCK_HASH_BITS];
static DEFINE_SPINLOCK(gb_locks_lock);
static u64 gb_lock_serial;
static atomic_t gb_locks_held = ATOMIC_INIT(0); /* lets reads and writes skip the search */

static struct list_head *gb_lock_bucket(const void *file_id)
{
	return &gb_locks[hash_ptr(file_id, GB_LOCK_HASH_BITS)];
}

static bool gb_lock_same_owner(const struct gb_lock_owner *a, const struct gb_lock_owner *b)
{
	return a->file == b->file && a->process == b->process && a->key == b->key;
}

/* Ranges can end at 2^64 - 1, so compare the last bytes and not the ends. */
static bool gb_lock_overlaps(u64 a, u64 a_len, u64 b, u64 b_len)
{
	if (!a_len && !b_len)
		return false;
	if (!a_len)
		return b < a && a <= b + (b_len - 1);
	if (!b_len)
		return a < b && b <= a + (a_len - 1);
	return a <= b + (b_len - 1) && b <= a + (a_len - 1);
}

static bool gb_lock_range_valid(u64 offset, u64 length)
{
	return !length || offset + (length - 1) >= offset;
}

/* Caller holds gb_locks_lock. */
static bool gb_lock_conflicts(const struct gb_file_lock *want)
{
	const struct gb_file_lock *l;

	list_for_each_entry(l, gb_lock_bucket(want->owner.file_id), node) {
		if (!l->granted || l->owner.file_id != want->owner.file_id ||
		    !gb_lock_overlaps(l->offset, l->length, want->offset, want->length))
			continue;
		if (want->exclusive ||
		    (l->exclusive && !gb_lock_same_owner(&l->owner, &want->owner)))
			return true;
	}
	return false;
}

/* Ends a wait for the list of finished ones. Caller holds gb_locks_lock. */
static void gb_lock_end_wait(struct gb_file_lock *l, NTSTATUS st, struct list_head *finished)
{
	struct gb_file_lock *note = l;

	if (NT_SUCCESS(st)) {
		/* The lock stays in the table, its wait goes to the list. */
		note = kmemdup(l, sizeof(*l), GFP_ATOMIC);
		if (!note) {
			st = STATUS_INSUFFICIENT_RESOURCES;
			note = l;
		}
	}
	if (note == l) {
		list_del(&l->node);
	} else {
		l->granted = true;
		l->task = NULL;
		l->done = NULL;
		l->ctx = NULL;
		atomic_inc(&gb_locks_held);
	}
	note->status = st;
	list_add_tail(&note->node, finished);
}

/* Something in the bucket was unlocked: serve those who wait, oldest first. */
static void gb_lock_serve_waiters(struct list_head *bucket, struct list_head *finished)
{
	struct gb_file_lock *l, *tmp;

	list_for_each_entry_safe(l, tmp, bucket, node) {
		if (l->granted)
			continue;
		/* Windows cancels the requests of a thread that ends. */
		if (l->task && (READ_ONCE(l->task->flags) & PF_EXITING))
			gb_lock_end_wait(l, GB_STATUS_CANCELLED, finished);
		else if (!gb_lock_conflicts(l))
			gb_lock_end_wait(l, STATUS_SUCCESS, finished);
	}
}

static void gb_lock_report(struct list_head *finished)
{
	struct gb_file_lock *l, *tmp;

	list_for_each_entry_safe(l, tmp, finished, node) {
		list_del(&l->node);
		l->done(l->ctx, l->status);
		if (l->task)
			put_task_struct(l->task);
		kfree(l);
	}
}

NTSTATUS gb_lock_range(const struct gb_lock_owner *owner, u64 offset, u64 length, bool exclusive,
		       gb_lock_done_fn done, void *ctx)
{
	struct gb_file_lock *l;
	NTSTATUS st = STATUS_SUCCESS;

	if (!gb_lock_range_valid(offset, length))
		return GB_STATUS_INVALID_LOCK_RANGE;
	l = kzalloc(sizeof(*l), GFP_KERNEL);
	if (!l)
		return STATUS_INSUFFICIENT_RESOURCES;
	l->owner = *owner;
	l->offset = offset;
	l->length = length;
	l->exclusive = exclusive;

	spin_lock(&gb_locks_lock);
	if (!gb_lock_conflicts(l)) {
		l->granted = true;
		atomic_inc(&gb_locks_held);
	} else if (done) {
		l->task = gb_call_current() ? NULL : get_task_struct(current); /* a worker is not who asks */
		l->done = done;
		l->ctx = ctx;
		st = STATUS_PENDING;
	} else {
		st = GB_STATUS_LOCK_NOT_GRANTED;
	}
	if (NT_SUCCESS(st)) {
		l->serial = ++gb_lock_serial;
		list_add_tail(&l->node, gb_lock_bucket(owner->file_id));
		l = NULL;
	}
	spin_unlock(&gb_locks_lock);
	kfree(l);
	return st;
}

/* Caller holds gb_locks_lock. */
static void gb_lock_drop(struct gb_file_lock *l)
{
	list_del(&l->node);
	atomic_dec(&gb_locks_held);
	kfree(l);
}

NTSTATUS gb_unlock_range(const struct gb_lock_owner *owner, u64 offset, u64 length)
{
	struct list_head *bucket = gb_lock_bucket(owner->file_id);
	struct gb_file_lock *l, *found = NULL;
	LIST_HEAD(finished);

	if (!gb_lock_range_valid(offset, length))
		return GB_STATUS_INVALID_LOCK_RANGE;
	spin_lock(&gb_locks_lock);
	list_for_each_entry(l, bucket, node) {
		if (!l->granted || l->owner.file_id != owner->file_id || l->offset != offset ||
		    l->length != length || !gb_lock_same_owner(&l->owner, owner))
			continue;
		if (!found || l->exclusive)
			found = l;
		if (found->exclusive)
			break;
	}
	if (found) {
		gb_lock_drop(found);
		gb_lock_serve_waiters(bucket, &finished);
	}
	spin_unlock(&gb_locks_lock);
	gb_lock_report(&finished);
	return found ? STATUS_SUCCESS : GB_STATUS_RANGE_NOT_LOCKED;
}

void gb_unlock_all(PVOID file, PEPROCESS process)
{
	struct gb_file_lock *l, *tmp;
	LIST_HEAD(finished);
	unsigned int i;

	spin_lock(&gb_locks_lock);
	for (i = 0; i < ARRAY_SIZE(gb_locks); i++) {
		bool changed = false;

		list_for_each_entry_safe(l, tmp, &gb_locks[i], node) {
			if ((file && l->owner.file != file) ||
			    (process && l->owner.process != process))
				continue;
			if (l->granted)
				gb_lock_drop(l);
			else
				gb_lock_end_wait(l, GB_STATUS_CANCELLED, &finished);
			changed = true;
		}
		if (changed)
			gb_lock_serve_waiters(&gb_locks[i], &finished);
	}
	spin_unlock(&gb_locks_lock);
	gb_lock_report(&finished);
}

static struct gb_lock_info gb_lock_about(const struct gb_file_lock *l)
{
	return (struct gb_lock_info) {
		.offset = l->offset, .length = l->length, .exclusive = l->exclusive, .key = l->owner.key,
		.file = l->owner.file, .process = l->owner.process, .serial = l->serial,
	};
}

unsigned int gb_unlock_file(const void *file_id, PVOID file, PEPROCESS process, const u32 *key,
			    void (*tell)(void *ctx, const struct gb_lock_info *lock), void *ctx)
{
	struct list_head *bucket = gb_lock_bucket(file_id);
	struct gb_file_lock *l, *tmp;
	LIST_HEAD(finished);
	LIST_HEAD(dropped);
	unsigned int count = 0;

	spin_lock(&gb_locks_lock);
	list_for_each_entry_safe(l, tmp, bucket, node) {
		if (l->owner.file_id != file_id || (file && (l->owner.file != file || l->owner.process != process)) ||
		    (key && l->owner.key != *key))
			continue;
		if (l->granted) {
			list_move_tail(&l->node, &dropped);
			atomic_dec(&gb_locks_held);
			count++;
		} else {
			gb_lock_end_wait(l, GB_STATUS_CANCELLED, &finished);
		}
	}
	if (count)
		gb_lock_serve_waiters(bucket, &finished);
	spin_unlock(&gb_locks_lock);
	list_for_each_entry_safe(l, tmp, &dropped, node) {
		const struct gb_lock_info info = gb_lock_about(l);

		if (tell)
			tell(ctx, &info);
		kfree(l);
	}
	gb_lock_report(&finished);
	return count;
}

bool gb_lock_next(const void *file_id, u64 serial, struct gb_lock_info *lock)
{
	const struct gb_file_lock *l, *best = NULL;

	spin_lock(&gb_locks_lock);
	list_for_each_entry(l, gb_lock_bucket(file_id), node)
		if (l->granted && l->owner.file_id == file_id && l->serial > serial && (!best || l->serial < best->serial))
			best = l;
	if (best)
		*lock = gb_lock_about(best);
	spin_unlock(&gb_locks_lock);
	return best;
}

unsigned int gb_lock_cancel(PVOID file, gb_lock_match_fn match, void *arg)
{
	struct gb_file_lock *l, *tmp;
	LIST_HEAD(finished);
	unsigned int i, count = 0;

	spin_lock(&gb_locks_lock);
	for (i = 0; i < ARRAY_SIZE(gb_locks); i++) {
		list_for_each_entry_safe(l, tmp, &gb_locks[i], node) {
			if (l->granted || l->owner.file != file || !match(l->ctx, arg))
				continue;
			gb_lock_end_wait(l, GB_STATUS_CANCELLED, &finished);
			count++;
		}
	}
	spin_unlock(&gb_locks_lock);
	gb_lock_report(&finished);
	return count;
}

bool gb_lock_blocks_io(const struct gb_lock_owner *owner, u64 offset, u64 length, bool write)
{
	const struct gb_file_lock *l;
	bool blocked = false;

	if (!length || !atomic_read(&gb_locks_held))
		return false;
	spin_lock(&gb_locks_lock);
	list_for_each_entry(l, gb_lock_bucket(owner->file_id), node) {
		if (l->granted && l->owner.file_id == owner->file_id &&
		    gb_lock_overlaps(l->offset, l->length, offset, length) &&
		    (l->exclusive ? !gb_lock_same_owner(&l->owner, owner) : write)) {
			blocked = true;
			break;
		}
	}
	spin_unlock(&gb_locks_lock);
	return blocked;
}

void gb_lock_init(void)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(gb_locks); i++)
		INIT_LIST_HEAD(&gb_locks[i]);
}

/* Every file object has been closed, and with it its locks. */
void gb_lock_exit(void)
{
	gb_unlock_all(NULL, NULL);
}
