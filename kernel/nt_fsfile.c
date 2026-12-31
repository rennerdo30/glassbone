// SPDX-License-Identifier: GPL-2.0-only
/*
 * Files that belong to the file system of a driver, like those of the network: what the services for files make of a call.
 * Each becomes one request (IRP). The I/O manager of Windows looks at the arguments, at the rights of the handle, and answers
 * itself what only it knows. All the rest is the file system's.
 *
 * nt_file.c calls these when the file is on the device of a driver. How such a request waits, ends and is cancelled is there, too.
 */
#include <linux/slab.h>
#include <linux/uaccess.h>

#include "nt_devfile.h"
#include "nt_exports_internal.h"
#include "nt_file.h"
#include "nt_fsfile.h"
#include "nt_fsrtl.h"
#include "nt_caller.h"

#define FILE_READ_DATA_RIGHT      0x0001U
#define FILE_WRITE_DATA_RIGHT     0x0002U
#define FILE_APPEND_DATA_RIGHT    0x0004U
#define FILE_READ_EA_RIGHT        0x0008U
#define FILE_WRITE_EA_RIGHT       0x0010U
#define FILE_READ_ATTRIBUTES_RIGHT  0x0080U
#define FILE_WRITE_ATTRIBUTES_RIGHT 0x0100U
#define DELETE_RIGHT              0x00010000U
#define SYNCHRONIZE_RIGHT         0x00100000U
#define FILE_OPEN                 1U
#define FILE_OPEN_FOR_BACKUP      0x00004000U
#define FILE_OPEN_REPARSE_POINT   0x00200000U
#define SHARE_ALL                 7U
#define LARGEST_ANSWER            SZ_1M
#define LARGEST_NAME              0xFFFEU
#define FILE_REMOTE_DEVICE        0x10U
#define REPLACE_IF_EXISTS         0x01U
#define SECURITY_OF_EVERYBODY     0x07U /* owner, group and access list, which need no privilege */
#define STATUS_NOT_SAME_DEVICE    ((NTSTATUS)0xC00000D4L)
#define STATUS_INVALID_EA_NAME    ((NTSTATUS)0x80000013L)

/* FILE_INFORMATION_CLASS */
enum {
	BASIC = 4,
	STANDARD = 5,
	INTERNAL = 6,
	EA_SIZE = 7,
	ACCESS = 8,
	NAME = 9,
	RENAME = 10,
	LINK = 11,
	DISPOSITION = 13,
	POSITION = 14,
	MODE = 16,
	ALIGNMENT = 17,
	ALL = 18,
	ALLOCATION = 19,
	END_OF_FILE = 20,
	ALTERNATE_NAME = 21,
	STREAMS = 22,
	PIPE = 23,
	PIPE_LOCAL = 24,
	PIPE_REMOTE = 25,
	MAILSLOT_QUERY = 26,
	MAILSLOT_SET = 27,
	COMPRESSION = 28,
	OBJECT_ID = 29,
	NETWORK_OPEN = 34,
	ATTRIBUTE_TAG = 35,
	VALID_LENGTH = 39,
	SHORT_NAME = 40,
	NORMALIZED_NAME = 48,
	IS_REMOTE = 51,
	STANDARD_LINK = 54,
	REMOTE_PROTOCOL = 55,
	RENAME_WITHOUT_CHECK = 56,
	LINK_WITHOUT_CHECK = 57,
	VOLUME_NAME = 58,
	ID = 59,
	DISPOSITION_EX = 64,
	RENAME_EX = 65,
	RENAME_EX_WITHOUT_CHECK = 66,
	STAT = 68,
	STAT_LX = 70,
	CASE_SENSITIVE = 71,
	LINK_EX = 72,
	LINK_EX_WITHOUT_CHECK = 73,
};

struct rule {
	u8 info_class;
	u16 least; /* bytes */
	u32 right;
};

static const struct rule query_rules[] = {
	{ BASIC, 40, FILE_READ_ATTRIBUTES_RIGHT },
	{ STANDARD, 24, 0 },
	{ INTERNAL, 8, 0 },
	{ EA_SIZE, 4, 0 },
	{ ACCESS, 4, 0 },
	{ NAME, 8, 0 },
	{ POSITION, 8, 0 },
	{ MODE, 4, 0 },
	{ ALIGNMENT, 4, 0 },
	{ ALL, 104, FILE_READ_ATTRIBUTES_RIGHT },
	{ ALTERNATE_NAME, 8, 0 },
	{ STREAMS, 24, 0 },
	{ PIPE, 8, FILE_READ_ATTRIBUTES_RIGHT },
	{ PIPE_LOCAL, 40, FILE_READ_ATTRIBUTES_RIGHT },
	{ PIPE_REMOTE, 16, FILE_READ_ATTRIBUTES_RIGHT },
	{ MAILSLOT_QUERY, 24, 0 },
	{ COMPRESSION, 16, 0 },
	{ OBJECT_ID, 64, 0 },
	{ NETWORK_OPEN, 56, FILE_READ_ATTRIBUTES_RIGHT },
	{ ATTRIBUTE_TAG, 8, FILE_READ_ATTRIBUTES_RIGHT },
	{ NORMALIZED_NAME, 8, 0 },
	{ IS_REMOTE, 1, 0 },
	{ STANDARD_LINK, 16, 0 },
	{ REMOTE_PROTOCOL, 116, 0 },
	{ VOLUME_NAME, 8, 0 },
	{ ID, 24, 0 },
	{ STAT, 72, FILE_READ_ATTRIBUTES_RIGHT },
	{ STAT_LX, 96, FILE_READ_ATTRIBUTES_RIGHT },
	{ CASE_SENSITIVE, 4, FILE_READ_ATTRIBUTES_RIGHT },
};

static const struct rule set_rules[] = {
	{ BASIC, 40, FILE_WRITE_ATTRIBUTES_RIGHT },
	{ RENAME, 24, DELETE_RIGHT },
	{ LINK, 24, 0 },
	{ DISPOSITION, 1, DELETE_RIGHT },
	{ POSITION, 8, 0 },
	{ MODE, 4, 0 },
	{ ALLOCATION, 8, FILE_WRITE_DATA_RIGHT },
	{ END_OF_FILE, 8, FILE_WRITE_DATA_RIGHT },
	{ PIPE, 8, FILE_WRITE_ATTRIBUTES_RIGHT },
	{ PIPE_REMOTE, 16, FILE_WRITE_ATTRIBUTES_RIGHT },
	{ MAILSLOT_SET, 8, 0 },
	{ OBJECT_ID, 64, 0 },
	{ VALID_LENGTH, 8, FILE_WRITE_DATA_RIGHT },
	{ SHORT_NAME, 8, DELETE_RIGHT },
	{ RENAME_WITHOUT_CHECK, 24, DELETE_RIGHT },
	{ LINK_WITHOUT_CHECK, 24, 0 },
	{ DISPOSITION_EX, 4, DELETE_RIGHT },
	{ RENAME_EX, 24, DELETE_RIGHT },
	{ RENAME_EX_WITHOUT_CHECK, 24, DELETE_RIGHT },
	{ CASE_SENSITIVE, 4, FILE_WRITE_ATTRIBUTES_RIGHT },
	{ LINK_EX, 24, 0 },
	{ LINK_EX_WITHOUT_CHECK, 24, 0 },
};

static NTSTATUS check(const struct rule *rules, size_t count, u32 info_class, u32 len, ACCESS_MASK granted)
{
	size_t i;

	for (i = 0; i < count; i++) {
		if (rules[i].info_class != info_class)
			continue;
		if (len < rules[i].least)
			return STATUS_INFO_LENGTH_MISMATCH;
		return rules[i].right & ~granted && !gb_caller_is_kernel() ? STATUS_ACCESS_DENIED : STATUS_SUCCESS;
	}
	return STATUS_INVALID_INFO_CLASS;
}

static NTSTATUS over(PVOID file, NTSTATUS st)
{
	gb_ob_dereference(file);
	return st;
}

/* A service that waits, whatever the handle is. @q->extra and @q->other_file go with it. */
static NTSTATUS ask_and_wait(PVOID file, u64 handle, u64 iosb, struct gb_device_question *q)
{
	const u64 a[5] = { handle, 0, 0, 0, iosb };

	q->flags |= IRP_SYNCHRONOUS_API;
	return gb_file_ask_driver(file, a, q, true);
}

/* ---- About the file ---- */

/* What the kernel knows better than the file system. */
static NTSTATUS own_answer(PVOID file, ACCESS_MASK granted, u32 info_class, u64 *value, u32 *size)
{
	const FILE_OBJECT *fo = file;
	const DEVICE_OBJECT *device = fo->device_object;

	*size = sizeof(u32);
	switch (info_class) {
	case ACCESS:
		*value = granted;
		return STATUS_SUCCESS;
	case MODE:
		*value = gb_file_mode(file);
		return STATUS_SUCCESS;
	case ALIGNMENT:
		*value = device->AlignmentRequirement;
		return STATUS_SUCCESS;
	case POSITION:
		*size = sizeof(u64);
		*value = fo->current_byte_offset;
		return STATUS_SUCCESS;
	case IS_REMOTE:
		*size = 1;
		*value = !!(device->Characteristics & FILE_REMOTE_DEVICE);
		return STATUS_SUCCESS;
	}
	return STATUS_NOT_FOUND;
}

/* FILE_ALL_INFORMATION up to its name */
struct all_information {
	u8 basic[40], standard[24], internal[8];
	u32 ea_size, access;
	u64 position;
	u32 mode, alignment;
};
static_assert(sizeof(struct all_information) == 96);

/* NtQueryInformationFile(File, Iosb, Info, Length, Class) */
NTSTATUS gb_fsfile_query(PVOID file, ACCESS_MASK granted, const u64 *a)
{
	const u32 len = (u32)a[3], info_class = (u32)a[4];
	struct gb_device_question q = {
		.sl.MajorFunction = IRP_MJ_QUERY_INFORMATION,
		.sl.Parameters.Query = { .Length = len, .InformationClass = info_class },
		.buffers = GB_BUFFERS_COPIED,
		.out = a[2],
		.out_len = len,
	};
	struct all_information all = { .access = granted };
	NTSTATUS st = check(query_rules, ARRAY_SIZE(query_rules), info_class, len, granted);
	u64 value;
	u32 size;

	if (!NT_SUCCESS(st))
		return over(file, st);
	if (len > LARGEST_ANSWER)
		return over(file, STATUS_INVALID_PARAMETER);
	if (NT_SUCCESS(own_answer(file, granted, info_class, &value, &size))) {
		st = copy_to_user(u64_to_user_ptr(a[2]), &value, size) || !gb_file_write_iosb_user(a[1], STATUS_SUCCESS, size) ?
			     STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
		return over(file, st);
	}
	if (info_class == ALL) {
		all.mode = gb_file_mode(file);
		all.alignment = ((const DEVICE_OBJECT *)((const FILE_OBJECT *)file)->device_object)->AlignmentRequirement;
		q.copied_in = &all;
		q.in_len = sizeof(all);
	}
	return ask_and_wait(file, a[0], a[1], &q);
}

NTSTATUS gb_fsfile_ask(PVOID file, u32 info_class, void *answer, u32 room, u32 *written)
{
	const struct gb_fs_request ask = {
		.sl.MajorFunction = IRP_MJ_QUERY_INFORMATION,
		.sl.Parameters.Query = { .Length = room, .InformationClass = info_class },
		.flags = IRP_SYNCHRONOUS_API,
		.buffer = answer,
	};
	u64 bytes, value;
	u32 size;
	NTSTATUS st;

	*written = 0;
	st = own_answer(file, gb_file_granted(file), info_class, &value, &size);
	if (NT_SUCCESS(st)) {
		if (room < size)
			return STATUS_INFO_LENGTH_MISMATCH;
		memcpy(answer, &value, size);
		*written = size;
		return st;
	}
	st = gb_fs_ask(file, &ask, &bytes);
	if ((u32)st < 0xC0000000U)
		*written = min_t(u64, bytes, room);
	return st;
}

NTSTATUS gb_fsfile_move(PVOID file, void *data, u32 len, s64 at, u32 key, bool write, u32 *moved)
{
	const ULONG opened = ((const FILE_OBJECT *)file)->flags;
	struct gb_fs_request ask = {
		.sl.MajorFunction = write ? IRP_MJ_WRITE : IRP_MJ_READ,
		.sl.Flags = write && (opened & FO_WRITE_THROUGH) ? SL_WRITE_THROUGH : 0,
		.sl.Parameters.ReadWrite = { .Length = len, .Key = key, .ByteOffset = at },
		.flags = (write ? IRP_WRITE_OPERATION : IRP_READ_OPERATION) | IRP_SYNCHRONOUS_API |
			 (opened & FO_NO_INTERMEDIATE_BUFFERING ? IRP_NOCACHE : 0),
	};
	NTSTATUS st;
	u64 bytes;

	*moved = 0;
	ask.mdl = gb_nt_describe_memory(data, len);
	if (!ask.mdl)
		return STATUS_INSUFFICIENT_RESOURCES;
	st = gb_fs_ask(file, &ask, &bytes);
	gb_nt_free_mdl(ask.mdl);
	if (NT_SUCCESS(st))
		*moved = min_t(u64, bytes, len);
	return st;
}

NTSTATUS gb_fsfile_look(PVOID root, const char *name, u32 info_class, void *answer, u32 room, bool *on_device)
{
	const struct gb_device_open o = {
		.name = name, .root = root, .access = FILE_READ_ATTRIBUTES_RIGHT, .share = SHARE_ALL, .disposition = FILE_OPEN,
		.options = FILE_OPEN_REPARSE_POINT, .on_device = on_device,
	};
	PVOID file;
	u32 written;
	u64 info;
	NTSTATUS st = gb_devfile_open(&o, &file, &info);

	if (!NT_SUCCESS(st))
		return st;
	st = gb_fsfile_ask(file, info_class, answer, room, &written);
	gb_nt_device_file_cleanup(file);
	gb_ob_dereference(file);
	return st;
}

/* FILE_RENAME_INFORMATION, FILE_LINK_INFORMATION and their Ex */
struct new_name {
	u32 flags; /* only a byte without Ex */
	u32 unused;
	u64 root;
	u32 bytes;
	WCHAR name[];
};

static bool is_new_name(u32 info_class)
{
	switch (info_class) {
	case RENAME:
	case LINK:
	case RENAME_WITHOUT_CHECK:
	case LINK_WITHOUT_CHECK:
	case RENAME_EX:
	case RENAME_EX_WITHOUT_CHECK:
	case LINK_EX:
	case LINK_EX_WITHOUT_CHECK:
		return true;
	}
	return false;
}

/* The folder where the file goes, unless it stays in its own. The file system gets a File object that stands for it. */
static NTSTATUS open_new_folder(PVOID file, const struct new_name *to, u32 len, struct gb_device_question *q)
{
	struct gb_device_open o = {
		.access = FILE_WRITE_DATA_RIGHT | SYNCHRONIZE_RIGHT, .share = SHARE_ALL, .disposition = FILE_OPEN,
		.options = FILE_OPEN_FOR_BACKUP, .of_folder = true,
	};
	bool on_device;
	char *name;
	u64 info;
	NTSTATUS st;

	if (to->bytes > len - offsetof(struct new_name, name) || to->bytes > LARGEST_NAME || (to->bytes & 1))
		return STATUS_INVALID_PARAMETER;
	if (!to->bytes)
		return STATUS_OBJECT_NAME_INVALID;
	q->sl.Parameters.SetFile.ReplaceIfExists = to->flags & REPLACE_IF_EXISTS;
	if (!to->root && to->name[0] != '\\')
		return STATUS_SUCCESS;
	st = gb_file_name_alloc(to->name, to->bytes / sizeof(WCHAR), &name);
	if (!NT_SUCCESS(st))
		return st;
	o.name = name;
	o.on_device = &on_device;
	if (to->root)
		st = gb_ob_reference_by_handle((HANDLE)(uintptr_t)to->root, gb_io_file_object_type, &o.root, NULL);
	if (NT_SUCCESS(st) && o.root && !gb_file_open_device(o.root))
		st = STATUS_NOT_SAME_DEVICE;
	if (NT_SUCCESS(st)) {
		st = gb_devfile_open(&o, &q->other_file, &info);
		if (!NT_SUCCESS(st) && !on_device)
			st = STATUS_NOT_SAME_DEVICE; /* it is one of the drives of Linux */
	}
	if (NT_SUCCESS(st) && gb_file_open_device(q->other_file) != gb_file_open_device(file)) {
		gb_nt_device_file_cleanup(q->other_file);
		gb_ob_dereference(q->other_file);
		q->other_file = NULL;
		st = STATUS_NOT_SAME_DEVICE;
	}
	if (o.root)
		gb_ob_dereference(o.root);
	kfree(name);
	q->sl.Parameters.SetFile.FileObject = q->other_file;
	return st;
}

/* NtSetInformationFile(File, Iosb, Info, Length, Class) */
NTSTATUS gb_fsfile_set(PVOID file, ACCESS_MASK granted, const u64 *a)
{
	const u32 len = (u32)a[3], info_class = (u32)a[4];
	struct gb_device_question q = {
		.sl.MajorFunction = IRP_MJ_SET_INFORMATION,
		.sl.Parameters.SetFile = { .Length = len, .FileInformationClass = info_class },
		.buffers = GB_BUFFERS_COPIED,
		.in_len = len,
	};
	FILE_OBJECT *fo = file;
	NTSTATUS st = check(set_rules, ARRAY_SIZE(set_rules), info_class, len, granted);
	void *data;

	if (NT_SUCCESS(st) && len > LARGEST_ANSWER)
		st = STATUS_INVALID_PARAMETER;
	if (!NT_SUCCESS(st))
		return over(file, st);
	data = kvzalloc(len + sizeof(struct new_name), GFP_KERNEL);
	if (!data)
		return over(file, STATUS_INSUFFICIENT_RESOURCES);
	if (copy_from_user(data, u64_to_user_ptr(a[2]), len))
		st = STATUS_ACCESS_VIOLATION;
	else if (info_class == POSITION && *(s64 *)data < 0)
		st = STATUS_INVALID_PARAMETER;
	else if (info_class == POSITION)
		fo->current_byte_offset = *(s64 *)data;
	else if (info_class == MODE)
		st = gb_file_set_mode(file, *(u32 *)data);
	else if (is_new_name(info_class))
		st = open_new_folder(file, data, len, &q);
	if (!NT_SUCCESS(st) || info_class == POSITION || info_class == MODE) {
		if (NT_SUCCESS(st) && !gb_file_write_iosb_user(a[1], st, 0))
			st = STATUS_ACCESS_VIOLATION;
		over(file, st);
	} else {
		q.copied_in = data;
		st = ask_and_wait(file, a[0], a[1], &q);
	}
	kvfree(data);
	return st;
}

/* NtQueryVolumeInformationFile(File, Iosb, Info, Length, Class) */
NTSTATUS gb_fsfile_query_volume(PVOID file, const u64 *a)
{
	struct gb_device_question q = {
		.sl.MajorFunction = IRP_MJ_QUERY_VOLUME_INFORMATION,
		.sl.Parameters.Query = { .Length = (u32)a[3], .InformationClass = (u32)a[4] },
		.buffers = GB_BUFFERS_COPIED,
		.out = a[2],
		.out_len = (u32)a[3],
	};

	if (q.out_len > LARGEST_ANSWER)
		return over(file, STATUS_INVALID_PARAMETER);
	return ask_and_wait(file, a[0], a[1], &q);
}

/* ---- Folders ---- */

/* A name for a parameter of the request, in one piece */
static NTSTATUS take_name(u64 from, UNICODE_STRING **out)
{
	UNICODE_STRING us, *copy;

	*out = NULL;
	if (!from)
		return STATUS_SUCCESS;
	if (copy_from_user(&us, u64_to_user_ptr(from), sizeof(us)))
		return STATUS_ACCESS_VIOLATION;
	if (!us.Length)
		return STATUS_SUCCESS;
	if (us.Length & 1)
		return STATUS_INVALID_PARAMETER;
	copy = kmalloc(sizeof(*copy) + us.Length, GFP_KERNEL);
	if (!copy)
		return STATUS_INSUFFICIENT_RESOURCES;
	*copy = (UNICODE_STRING){ .Length = us.Length, .MaximumLength = us.Length, .Buffer = (WCHAR *)(copy + 1) };
	if (copy_from_user(copy + 1, (const void __user *)us.Buffer, us.Length)) {
		kfree(copy);
		return STATUS_ACCESS_VIOLATION;
	}
	*out = copy;
	return STATUS_SUCCESS;
}

/* NtQueryDirectoryFile(File, Event, ApcRoutine, ApcContext, Iosb, Info, Length, Class, ...) */
NTSTATUS gb_fsfile_list(PVOID file, ACCESS_MASK granted, const u64 *a, u8 flags, u64 pattern)
{
	struct gb_device_question q = {
		.sl.MajorFunction = IRP_MJ_DIRECTORY_CONTROL,
		.sl.MinorFunction = IRP_MN_QUERY_DIRECTORY,
		.sl.Flags = flags,
		.sl.Parameters.QueryDirectory = { .Length = (u32)a[6], .FileInformationClass = (u32)a[7] },
		.out = a[5],
		.out_len = (u32)a[6],
	};
	UNICODE_STRING *name;
	NTSTATUS st;

	if (!(granted & FILE_READ_DATA_RIGHT))
		return over(file, STATUS_ACCESS_DENIED);
	st = take_name(pattern, &name);
	if (!NT_SUCCESS(st))
		return over(file, st);
	q.sl.Parameters.QueryDirectory.FileName = name;
	q.extra = name;
	return gb_file_ask_driver(file, a, &q, false);
}

/* NtNotifyChangeDirectoryFile(File, Event, ApcRoutine, ApcContext, Iosb, Buffer, Length, Filter, WatchTree) */
NTSTATUS gb_fsfile_watch(PVOID file, ACCESS_MASK granted, const u64 *a, u32 form)
{
	const struct gb_device_question q = {
		.sl.MajorFunction = IRP_MJ_DIRECTORY_CONTROL,
		.sl.MinorFunction = form > 1 ? IRP_MN_NOTIFY_CHANGE_DIRECTORY_EX : IRP_MN_NOTIFY_CHANGE_DIRECTORY,
		.sl.Flags = (u8)a[8] ? SL_WATCH_TREE : 0,
		.sl.Parameters.NotifyDirectory = { .Length = (u32)a[6], .CompletionFilter = (u32)a[7], .InformationClass = form },
		.out = a[5],
		.out_len = (u32)a[6],
	};

	if (!(granted & FILE_READ_DATA_RIGHT))
		return over(file, STATUS_ACCESS_DENIED);
	return gb_file_ask_driver(file, a, &q, false);
}

/* ---- Everything else ---- */

/* NtFsControlFile(File, Event, ApcRoutine, ApcContext, Iosb, Code, In, InLength, Out, OutLength) */
NTSTATUS gb_fsfile_control(PVOID file, ACCESS_MASK granted, const u64 *a)
{
	const u32 code = (u32)a[5], wants = (code >> 14) & 3;
	const struct gb_device_question q = {
		.sl.MajorFunction = IRP_MJ_FILE_SYSTEM_CONTROL,
		.sl.Parameters.DeviceIoControl = {
			.IoControlCode = code, .InputBufferLength = (u32)a[7], .OutputBufferLength = (u32)a[9],
		},
		.buffers = GB_BUFFERS_BY_CODE,
		.in = a[6],
		.in_len = (u32)a[7],
		.out = a[8],
		.out_len = (u32)a[9],
	};

	if (wants & ~granted && !gb_caller_is_kernel()) /* FILE_READ_DATA and FILE_WRITE_DATA are the same bits */
		return over(file, STATUS_ACCESS_DENIED);
	return gb_file_ask_driver(file, a, &q, false);
}

static NTSTATUS lock_question(struct gb_device_question *q, u8 minor, u64 offset, u64 length, u32 key)
{
	u64 at;
	u64 *bytes;

	if (get_user(at, (const u64 __user *)u64_to_user_ptr(offset)) || get_user(length, (const u64 __user *)u64_to_user_ptr(length)))
		return STATUS_ACCESS_VIOLATION;
	bytes = kmalloc(sizeof(*bytes), GFP_KERNEL);
	if (!bytes)
		return STATUS_INSUFFICIENT_RESOURCES;
	*bytes = length;
	*q = (struct gb_device_question){
		.sl.MajorFunction = IRP_MJ_LOCK_CONTROL,
		.sl.MinorFunction = minor,
		.sl.Parameters.LockControl = { .Length = (PLARGE_INTEGER)bytes, .Key = key, .ByteOffset = at },
		.extra = bytes,
	};
	return STATUS_SUCCESS;
}

/* NtLockFile(File, Event, ApcRoutine, ApcContext, Iosb, Offset, Length, Key, FailImmediately, Exclusive) */
NTSTATUS gb_fsfile_lock(PVOID file, ACCESS_MASK granted, const u64 *a)
{
	struct gb_device_question q;
	NTSTATUS st = granted & (FILE_READ_DATA_RIGHT | FILE_WRITE_DATA_RIGHT) ?
			      lock_question(&q, IRP_MN_LOCK, a[5], a[6], (u32)a[7]) : STATUS_ACCESS_DENIED;

	if (!NT_SUCCESS(st))
		return over(file, st);
	q.sl.Flags = ((u8)a[8] ? SL_FAIL_IMMEDIATELY : 0) | ((u8)a[9] ? SL_EXCLUSIVE_LOCK : 0);
	((FILE_OBJECT *)file)->lock_operation = 1; /* somebody has to unlock at the end */
	return gb_file_ask_driver(file, a, &q, false);
}

/* NtUnlockFile(File, Iosb, Offset, Length, Key) */
NTSTATUS gb_fsfile_unlock(PVOID file, ACCESS_MASK granted, const u64 *a)
{
	struct gb_device_question q;
	NTSTATUS st = granted & (FILE_READ_DATA_RIGHT | FILE_WRITE_DATA_RIGHT) ?
			      lock_question(&q, IRP_MN_UNLOCK_SINGLE, a[2], a[3], (u32)a[4]) : STATUS_ACCESS_DENIED;

	return NT_SUCCESS(st) ? ask_and_wait(file, a[0], a[1], &q) : over(file, st);
}

NTSTATUS gb_fsfile_flush(PVOID file, ACCESS_MASK granted, u64 handle, u64 iosb)
{
	struct gb_device_question q = { .sl.MajorFunction = IRP_MJ_FLUSH_BUFFERS };

	if (!(granted & (FILE_WRITE_DATA_RIGHT | FILE_APPEND_DATA_RIGHT)))
		return over(file, STATUS_ACCESS_DENIED);
	return ask_and_wait(file, handle, iosb, &q);
}

/* NtQueryEaFile(File, Iosb, Buffer, Length, ReturnSingleEntry, EaList, EaListLength, EaIndex, RestartScan) */
NTSTATUS gb_fsfile_query_ea(PVOID file, ACCESS_MASK granted, const u64 *a)
{
	const u32 list_len = a[5] ? (u32)a[6] : 0;
	struct gb_device_question q = {
		.sl.MajorFunction = IRP_MJ_QUERY_EA,
		.sl.Flags = ((u8)a[8] ? SL_RESTART_SCAN : 0) | ((u8)a[4] ? SL_RETURN_SINGLE_ENTRY : 0) | (a[7] ? SL_INDEX_SPECIFIED : 0),
		.sl.Parameters.QueryEa = { .Length = (u32)a[3], .EaListLength = list_len },
		.out = a[2],
		.out_len = (u32)a[3],
	};
	NTSTATUS st = STATUS_SUCCESS;

	if (!(granted & FILE_READ_EA_RIGHT))
		return over(file, STATUS_ACCESS_DENIED);
	if (a[7] && get_user(q.sl.Parameters.QueryEa.EaIndex, (const u32 __user *)u64_to_user_ptr(a[7])))
		return over(file, STATUS_ACCESS_VIOLATION);
	if (list_len > LARGEST_ANSWER)
		return over(file, STATUS_INVALID_PARAMETER);
	if (list_len) {
		q.extra = kmalloc(list_len, GFP_KERNEL);
		if (!q.extra)
			st = STATUS_INSUFFICIENT_RESOURCES;
		else if (copy_from_user(q.extra, u64_to_user_ptr(a[5]), list_len))
			st = STATUS_ACCESS_VIOLATION;
		q.sl.Parameters.QueryEa.EaList = q.extra;
	}
	if (!NT_SUCCESS(st)) {
		kfree(q.extra);
		return over(file, st);
	}
	return ask_and_wait(file, a[0], a[1], &q);
}

/* NtSetEaFile(File, Iosb, Buffer, Length) */
NTSTATUS gb_fsfile_set_ea(PVOID file, ACCESS_MASK granted, const u64 *a)
{
	struct gb_device_question q = {
		.sl.MajorFunction = IRP_MJ_SET_EA,
		.sl.Parameters.Query.Length = (u32)a[3],
		.in = a[2],
		.in_len = (u32)a[3],
	};

	if (!(granted & FILE_WRITE_EA_RIGHT))
		return over(file, STATUS_ACCESS_DENIED);
	return ask_and_wait(file, a[0], a[1], &q);
}

/* ---- Security ---- */

NTSTATUS gb_fsfile_load_security(PVOID file, u8 **sd, u32 *len)
{
	u64 room = 1024;
	NTSTATUS st;

	*sd = NULL;
	*len = 0;
	for (;;) {
		struct gb_fs_request ask = {
			.sl.MajorFunction = IRP_MJ_QUERY_SECURITY,
			.sl.Parameters.QuerySecurity = { .SecurityInformation = SECURITY_OF_EVERYBODY, .Length = (u32)room },
			.flags = IRP_SYNCHRONOUS_API,
		};
		u64 bytes;

		ask.buffer = kvzalloc(room, GFP_KERNEL);
		if (!ask.buffer)
			return STATUS_INSUFFICIENT_RESOURCES;
		st = gb_fs_ask(file, &ask, &bytes);
		if (st == STATUS_SUCCESS && bytes) {
			*sd = kmemdup(ask.buffer, min(bytes, room), GFP_KERNEL);
			*len = (u32)min(bytes, room);
			st = *sd ? st : STATUS_INSUFFICIENT_RESOURCES;
		}
		kvfree(ask.buffer);
		if ((st != STATUS_BUFFER_OVERFLOW && st != STATUS_BUFFER_TOO_SMALL) || bytes <= room || bytes > LARGEST_ANSWER)
			break;
		room = bytes;
	}
	/* A file system without security: anybody may do anything, and the caller has a descriptor for that. */
	return st == STATUS_INVALID_DEVICE_REQUEST ? STATUS_SUCCESS : st;
}

NTSTATUS gb_fsfile_store_security(PVOID file, const u8 *sd, u32 parts)
{
	const struct gb_fs_request ask = {
		.sl.MajorFunction = IRP_MJ_SET_SECURITY,
		.sl.Parameters.SetSecurity = { .SecurityInformation = parts, .SecurityDescriptor = (PVOID)sd },
		.flags = IRP_SYNCHRONOUS_API,
	};
	const NTSTATUS st = gb_fs_ask(file, &ask, NULL);

	return st == STATUS_INVALID_DEVICE_REQUEST ? STATUS_SUCCESS : st;
}
