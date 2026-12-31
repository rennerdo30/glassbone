// SPDX-License-Identifier: GPL-2.0-only
/*
 * Extended attributes: small named values that belong to a file. Windows keeps notes about packaged programs in them, and WSL its own.
 *
 * The list is kept next to the file in the form in which programs see it (FILE_FULL_EA_INFORMATION). All rules are measured on
 * Windows 11: names are kept in capital letters, one that is set again goes to the end, a value without bytes deletes, and a list has to
 * be exact. samples/file_attributes has them.
 */
#include <linux/err.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/mutex.h>
#include <linux/sizes.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uaccess.h>

#include "nt_caller.h"
#include "nt_file.h"
#include "nt_fsfile.h"
#include "nt_file_attrs.h"
#include "nt_file_ea.h"
#include "nt_folder_watch.h"
#include "nt_ob.h"

#define STATUS_NO_MORE_EAS        ((NTSTATUS)0x80000012L)
#define STATUS_INVALID_EA_NAME    ((NTSTATUS)0x80000013L)
#define STATUS_EA_TOO_LARGE       ((NTSTATUS)0xC0000050L)
#define STATUS_NONEXISTENT_EA     ((NTSTATUS)0xC0000051L)
#define STATUS_NO_EAS_ON_FILE     ((NTSTATUS)0xC0000052L)
#define STATUS_MEDIA_WRITE_PROTECTED ((NTSTATUS)0xC00000A2L)
#define STATUS_NOT_OF_THIS_DEVICE ((NTSTATUS)0xC0000010L) /* STATUS_INVALID_DEVICE_REQUEST */

#define FIRST_ERROR   0xC0000000U /* such a status leaves the status block of the program as it is */

#define FILE_READ_EA  0x0008U
#define FILE_WRITE_EA 0x0010U
#define FILE_NEED_EA  0x80U

#define ALIGNMENT     4U
#define MOST_BYTES    SZ_64K /* of one file */
#define MOST_OF_CALL  SZ_1M  /* of a list that comes with a call */

struct entry { /* FILE_FULL_EA_INFORMATION */
	u32  next;
	u8   flags;
	u8   name_length;
	u16  value_length;
	char name[]; /* a zero behind it, then the value */
};

struct question { /* FILE_GET_EA_INFORMATION */
	u32  next;
	u8   name_length;
	char name[]; /* a zero behind it */
};

#define ENTRY_HEAD    offsetof(struct entry, name)
#define QUESTION_HEAD offsetof(struct question, name)

static DEFINE_MUTEX(changes); /* a list is read, changed and written back */

static u32 entry_bytes(const struct entry *e)
{
	return ENTRY_HEAD + e->name_length + 1 + e->value_length;
}

static bool is_name(const char *name, u32 length)
{
	u32 i;

	for (i = 0; i < length; i++)
		if ((u8)name[i] < ' ' || strchr("\"*+,/:;<=>?[\\]|", name[i]))
			return false;
	return length;
}

/* Letters outside of ASCII stay as they are. */
static char capital(char c)
{
	return c >= 'a' && c <= 'z' ? c - ('a' - 'A') : c;
}

static bool same_name(const char *a, u32 a_length, const char *b, u32 b_length)
{
	u32 i;

	if (a_length != b_length)
		return false;
	for (i = 0; i < a_length; i++)
		if (capital(a[i]) != capital(b[i]))
			return false;
	return true;
}

/* ---- Lists that come from programs ---- */

/* @size: how long the entry is that begins at @at, 0 when it does not fit */
static NTSTATUS check_list(const u8 *data, u32 bytes, u32 (*size)(const u8 *at, u32 left), u32 *bad)
{
	u32 at = 0, next, length;

	do {
		*bad = at;
		length = bytes - at < sizeof(next) ? 0 : size(data + at, bytes - at);
		if (!length || length > bytes - at)
			return GB_STATUS_EA_LIST_INCONSISTENT;
		memcpy(&next, data + at, sizeof(next));
		if (next && (next != round_up(length, ALIGNMENT) || next > bytes - at))
			return GB_STATUS_EA_LIST_INCONSISTENT;
		at += next;
	} while (next);
	*bad = 0;
	return STATUS_SUCCESS;
}

static u32 full_size(const u8 *at, u32 left)
{
	const struct entry *e = (const struct entry *)at;

	if (left < ENTRY_HEAD || entry_bytes(e) > left || e->name[e->name_length])
		return 0;
	return entry_bytes(e);
}

static u32 question_size(const u8 *at, u32 left)
{
	const struct question *q = (const struct question *)at;

	return left < QUESTION_HEAD ? 0 : QUESTION_HEAD + q->name_length + 1;
}

/* The caller frees *@out. @bad: where the list has its mistake */
static NTSTATUS read_list(u64 user, u32 bytes, u32 (*size)(const u8 *at, u32 left), u8 **out, u32 *bad)
{
	NTSTATUS st;
	u8 *data;

	*out = NULL;
	*bad = 0;
	if (user % ALIGNMENT)
		return STATUS_DATATYPE_MISALIGNMENT;
	if (!bytes)
		return GB_STATUS_EA_LIST_INCONSISTENT;
	if (bytes > MOST_OF_CALL)
		return STATUS_EA_TOO_LARGE;
	data = vmemdup_user(u64_to_user_ptr(user), bytes);
	if (IS_ERR(data))
		return PTR_ERR(data) == -ENOMEM ? STATUS_NO_MEMORY : STATUS_ACCESS_VIOLATION;
	st = check_list(data, bytes, size, bad);
	if (NT_SUCCESS(st))
		*out = data;
	else
		kvfree(data);
	return st;
}

static const struct entry *first_of(const u8 *data)
{
	return (const struct entry *)data;
}

static const struct entry *next_of(const struct entry *e)
{
	return e->next ? (const struct entry *)((const u8 *)e + e->next) : NULL;
}

/* @bad: where the entry with a bad name is */
static bool names_are_good(const u8 *data, u32 *bad)
{
	const struct entry *e;

	for (e = first_of(data); e; e = next_of(e)) {
		*bad = (u32)((const u8 *)e - data);
		if (!is_name(e->name, e->name_length) || e->flags & ~FILE_NEED_EA)
			return false;
	}
	*bad = 0;
	return true;
}

NTSTATUS gb_ea_from_user(u64 user, u32 bytes, struct gb_ea_list *list)
{
	NTSTATUS st;
	u32 bad;

	memset(list, 0, sizeof(*list));
	if (!user || !bytes)
		return STATUS_SUCCESS;
	st = read_list(user, bytes, full_size, &list->data, &bad);
	if (!NT_SUCCESS(st))
		return st;
	list->bytes = bytes;
	list->bad_names = !names_are_good(list->data, &bad);
	return STATUS_SUCCESS;
}

void gb_ea_free(struct gb_ea_list *list)
{
	kvfree(list->data);
	list->data = NULL;
}

/* ---- What is kept with a file ---- */

/* The list of a file, NULL without one. The caller frees it. A program of Linux may have written there: only an exact list is one. */
static u8 *read_kept(const struct path *file)
{
	u32 bytes, bad;
	u8 *list = gb_file_ea_read(file, &bytes);

	if (list && !NT_SUCCESS(check_list(list, bytes, full_size, &bad))) {
		kvfree(list);
		return NULL;
	}
	return list;
}

/* Adds an entry to a list with room for MOST_BYTES. @last: where the last one begins; -1 for none */
static bool append(u8 *list, u32 *used, int *last, const struct entry *from)
{
	const u32 at = *used, whole = round_up(entry_bytes(from), ALIGNMENT);
	struct entry *e = (struct entry *)(list + at);
	u32 i;

	if (whole > MOST_BYTES - at)
		return false;
	memset(e, 0, whole);
	e->flags = from->flags;
	e->name_length = from->name_length;
	e->value_length = from->value_length;
	for (i = 0; i < from->name_length; i++)
		e->name[i] = capital(from->name[i]);
	memcpy(e->name + e->name_length + 1, from->name + from->name_length + 1, from->value_length);
	if (*last >= 0)
		((struct entry *)(list + *last))->next = at - (u32)*last;
	*last = (int)at;
	*used = at + whole;
	return true;
}

/* Only the kernel sets these. From a program they are taken and forgotten. */
static bool is_for_kernel(const struct entry *e)
{
	static const char start[] = "$KERNEL.";

	return e->name_length >= sizeof(start) - 1 && same_name(e->name, sizeof(start) - 1, start, sizeof(start) - 1) &&
	       !gb_caller_is_kernel();
}

/* Whether a later entry than @e, or one of @data if there is no @e, has this name */
static bool comes_again(const u8 *data, const struct entry *e, const struct entry *name)
{
	for (e = e ? next_of(e) : first_of(data); e; e = next_of(e))
		if (same_name(e->name, e->name_length, name->name, name->name_length))
			return true;
	return false;
}

static NTSTATUS status_of(int err)
{
	switch (err) {
	case 0:
	case -ENODATA: /* there was nothing to take away */
		return STATUS_SUCCESS;
	case -E2BIG:
	case -ENOSPC: /* most file systems of Linux keep less than 64 KB */
	case -ERANGE:
		return STATUS_EA_TOO_LARGE;
	case -ENOMEM:
		return STATUS_NO_MEMORY;
	case -EROFS:
		return STATUS_MEDIA_WRITE_PROTECTED;
	case -EOPNOTSUPP:
		return STATUS_NOT_OF_THIS_DEVICE;
	default:
		return STATUS_ACCESS_DENIED;
	}
}

/* The list @from is added to what the file has, or takes its place. */
static NTSTATUS change(const struct path *file, const u8 *from, bool fresh)
{
	struct gb_folder_meaning meaning;
	u32 used = 0;
	const struct entry *e;
	bool fits = true;
	int last = -1;
	u8 *old, *list;
	NTSTATUS st;

	list = kvmalloc(MOST_BYTES, GFP_KERNEL);
	if (!list)
		return STATUS_NO_MEMORY;
	mutex_lock(&changes);
	old = fresh ? NULL : read_kept(file);
	for (e = old ? first_of(old) : NULL; e && fits; e = next_of(e))
		if (!comes_again(from, NULL, e) || is_for_kernel(e))
			fits = append(list, &used, &last, e);
	for (e = from ? first_of(from) : NULL; e && fits; e = next_of(e))
		if (e->value_length && !is_for_kernel(e) && !comes_again(from, e, e))
			fits = append(list, &used, &last, e);
	if (fits) {
		gb_folder_meaning_begin(&meaning, fresh ? 0 : GB_CHANGE_EA);
		st = status_of(gb_file_ea_write(file, list, used));
		gb_folder_meaning_end(&meaning);
	} else {
		st = STATUS_EA_TOO_LARGE;
	}
	mutex_unlock(&changes);
	kvfree(old);
	kvfree(list);
	return st;
}

NTSTATUS gb_ea_replace(const struct path *file, const struct gb_ea_list *list)
{
	if (!list->data && !gb_ea_bytes(file))
		return STATUS_SUCCESS;
	return change(file, list->data, true);
}

u32 gb_ea_bytes(const struct path *file)
{
	return gb_file_ea_size(file);
}

bool gb_ea_has_needed(const struct path *file)
{
	const struct entry *e;
	bool needed = false;
	u8 *list = read_kept(file);

	for (e = list ? first_of(list) : NULL; e && !needed; e = next_of(e))
		needed = e->flags & FILE_NEED_EA;
	kvfree(list);
	return needed;
}

/* ---- Services ---- */

/* The caller releases both. */
static NTSTATUS file_of(u64 handle, ACCESS_MASK right, PVOID *object, struct file **filp)
{
	ACCESS_MASK granted;
	bool is_folder;
	NTSTATUS st = gb_ob_reference_by_handle((HANDLE)(uintptr_t)handle, gb_io_file_object_type, object, &granted);

	if (!NT_SUCCESS(st))
		return st;
	*filp = NULL;
	if (granted & right)
		*filp = gb_file_ref_object_filp(*object, &is_folder);
	if (*filp)
		return STATUS_SUCCESS;
	gb_ob_dereference(*object);
	return granted & right ? STATUS_NOT_OF_THIS_DEVICE : STATUS_ACCESS_DENIED;
}

/* NtSetEaFile(HANDLE FileHandle, PIO_STATUS_BLOCK IoStatusBlock, PVOID Buffer, ULONG Length) */
NTSTATUS gb_svc_NtSetEaFile(const u64 *a)
{
	struct file *filp;
	ACCESS_MASK granted;
	PVOID object;
	u32 bad = 0;
	u8 *list;
	NTSTATUS st;

	if (gb_file_wait_resumed(a[0], a[1], &st))
		return st;
	object = gb_file_ref_on_driver(a[0], &granted);
	if (object)
		return gb_fsfile_set_ea(object, granted, a);
	st = file_of(a[0], FILE_WRITE_EA, &object, &filp);
	if (!NT_SUCCESS(st))
		return st;
	st = read_list(a[2], (u32)a[3], full_size, &list, &bad);
	if (NT_SUCCESS(st))
		st = names_are_good(list, &bad) ? change(&filp->f_path, list, false) : STATUS_INVALID_EA_NAME;
	kvfree(list);
	fput(filp);
	gb_ob_dereference(object);
	if ((u32)st < FIRST_ERROR && !gb_file_write_iosb_user(a[1], st, bad))
		return STATUS_ACCESS_VIOLATION;
	return st;
}

/* What a program gets: entries behind each other, the last one without bytes to fill up */
struct answer {
	u8  *data;
	u32 room, used;
	int last;
};

static bool give(struct answer *to, const struct entry *e, const char *name, u32 name_length)
{
	const u32 at = round_up(to->used, ALIGNMENT), value = e ? e->value_length : 0, bytes = ENTRY_HEAD + name_length + 1 + value;
	struct entry *out = (struct entry *)(to->data + at);
	u32 i;

	if (at > to->room || bytes > to->room - at)
		return false;
	out->flags = e ? e->flags : 0;
	out->name_length = (u8)name_length;
	out->value_length = (u16)value;
	for (i = 0; i < name_length; i++)
		out->name[i] = capital(name[i]);
	if (value)
		memcpy(out->name + name_length + 1, e->name + e->name_length + 1, value);
	if (to->last >= 0)
		((struct entry *)(to->data + to->last))->next = at - (u32)to->last;
	to->last = (int)at;
	to->used = at + bytes;
	return true;
}

static bool was_asked_before(const u8 *names, const struct question *q)
{
	const struct question *before = (const struct question *)names;

	for (; before != q; before = (const struct question *)((const u8 *)before + before->next))
		if (same_name(before->name, before->name_length, q->name, q->name_length))
			return true;
	return false;
}

/* Everything that is asked for, or nothing. A name that the file does not have gets an empty value. */
static NTSTATUS by_name(const u8 *list, const u8 *names, bool single, struct answer *to, u32 *bad)
{
	const struct question *q = (const struct question *)names;

	for (;;) {
		const struct entry *e = list ? first_of(list) : NULL;

		*bad = (u32)((const u8 *)q - names);
		if (!is_name(q->name, q->name_length))
			return STATUS_INVALID_EA_NAME;
		while (e && !same_name(e->name, e->name_length, q->name, q->name_length))
			e = next_of(e);
		*bad = 0;
		if (!was_asked_before(names, q) && !give(to, e, q->name, q->name_length)) {
			to->used = 0;
			return STATUS_BUFFER_OVERFLOW;
		}
		if (single || !q->next)
			return STATUS_SUCCESS;
		q = (const struct question *)((const u8 *)q + q->next);
	}
}

/* From the entry with this number on, 0 for the first. *@position: the next one that was not given */
static NTSTATUS in_order(const u8 *list, bool single, u32 *position, struct answer *to)
{
	const struct entry *e = first_of(list);
	u32 at = 0;

	for (; e && at < *position; at++)
		e = next_of(e);
	if (!e)
		return STATUS_NO_MORE_EAS;
	do {
		if (!give(to, e, e->name, e->name_length))
			return to->used ? STATUS_BUFFER_OVERFLOW : STATUS_BUFFER_TOO_SMALL;
		(*position)++;
		e = next_of(e);
	} while (e && !single);
	return STATUS_SUCCESS;
}

static u32 count(const u8 *list)
{
	const struct entry *e;
	u32 n = 0;

	for (e = list ? first_of(list) : NULL; e; e = next_of(e))
		n++;
	return n;
}

/*
 * NtQueryEaFile(HANDLE FileHandle, PIO_STATUS_BLOCK IoStatusBlock, PVOID Buffer, ULONG Length, BOOLEAN ReturnSingleEntry, PVOID EaList,
 *               ULONG EaListLength, PULONG EaIndex, BOOLEAN RestartScan)
 */
NTSTATUS gb_svc_NtQueryEaFile(const u64 *a)
{
	const u32 room = min_t(u32, (u32)a[3], MOST_BYTES);
	const bool single = (u8)a[4], restart = (u8)a[8];
	struct answer to = { .room = room, .last = -1 };
	u32 bad = 0, index = 0, position;
	u8 *names = NULL, *list = NULL;
	struct file *filp;
	ACCESS_MASK granted;
	PVOID object;
	NTSTATUS st;

	if (gb_file_wait_resumed(a[0], a[1], &st))
		return st;
	object = gb_file_ref_on_driver(a[0], &granted);
	if (object)
		return gb_fsfile_query_ea(object, granted, a);
	if (a[7] && get_user(index, (u32 __user *)u64_to_user_ptr(a[7])))
		return STATUS_ACCESS_VIOLATION;
	st = file_of(a[0], FILE_READ_EA, &object, &filp);
	if (!NT_SUCCESS(st))
		return st;
	to.data = kvzalloc(room + ALIGNMENT, GFP_KERNEL);
	if (!to.data) {
		st = STATUS_NO_MEMORY;
		goto out;
	}
	if (a[5] && a[6]) {
		st = read_list(a[5], (u32)a[6], question_size, &names, &bad);
		if (!NT_SUCCESS(st))
			goto answer;
	}
	list = read_kept(&filp->f_path);
	if (names) {
		if (restart)
			gb_file_set_ea_position(object, 0);
		st = by_name(list, names, single, &to, &bad);
		goto answer;
	}
	if (!list) {
		st = STATUS_NO_EAS_ON_FILE;
		goto out;
	}
	position = a[7] ? index - 1 : restart ? 0 : gb_file_ea_position(object);
	if (a[7] && (!index || index > count(list) + 1)) {
		st = STATUS_NONEXISTENT_EA;
		goto out;
	}
	st = in_order(list, single, &position, &to);
	if (st == STATUS_BUFFER_TOO_SMALL)
		goto out;
	gb_file_set_ea_position(object, position);
answer:
	if ((to.used && copy_to_user(u64_to_user_ptr(a[2]), to.data, to.used)) ||
	    ((u32)st < FIRST_ERROR && !gb_file_write_iosb_user(a[1], st, bad ? bad : to.used)))
		st = STATUS_ACCESS_VIOLATION;
out:
	kvfree(names);
	kvfree(list);
	kvfree(to.data);
	fput(filp);
	gb_ob_dereference(object);
	return st;
}
