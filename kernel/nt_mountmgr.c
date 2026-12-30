// SPDX-License-Identifier: GPL-2.0-only
/*
 * \Device\MountPointManager: which volume has which drive letter and which name. GetFinalPathNameByHandle asks it for
 * the letter of a file's volume, FindFirstVolume and GetVolumeNameForVolumeMountPoint for the names.
 */
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/version.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
#include <linux/unaligned.h>
#else
#include <asm/unaligned.h>
#endif

#include "nt_mountmgr.h"
#include "nt_volume.h"

#define QUERY_POINTS        0x006D0008U
#define QUERY_DOS_PATH      0x006D0030U
#define QUERY_DOS_PATHS     0x006D0034U
#define QUERY_AUTO_MOUNT    0x006D003CU

#define STATUS_MORE_DATA    ((NTSTATUS)0x80000005L) /* STATUS_BUFFER_OVERFLOW */
#define MOST_INPUT          4096U
#define LONGEST_NAME        160U
#define NAMES_OF_VOLUME     2U /* the letter and the GUID */
#define DOS_PATH_CHARS      4U /* "C:" and two zeros */

/* MOUNTMGR_MOUNT_POINT: three pieces of data with their offsets */
struct mount_point {
	u32 name_at;
	u16 name_bytes, pad;
	u32 id_at;
	u16 id_bytes, pad2;
	u32 device_at;
	u16 device_bytes, pad3;
};

struct mount_points {
	u32 size, count;
	struct mount_point points[];
};

struct found_point {
	const struct gb_volume *volume;
	char name[LONGEST_NAME];
};

static bool narrow(const u8 *wide, u32 bytes, char *out, size_t cap)
{
	size_t i, n = 0;

	if (bytes % sizeof(WCHAR))
		return false;
	for (i = 0; i < bytes / sizeof(WCHAR) && n + 1 < cap; i++) {
		const WCHAR c = get_unaligned((const WCHAR *)wide + i);

		if (!c)
			break;
		out[n++] = c < 0x80 ? (char)c : '?';
	}
	out[n] = 0;
	return true;
}

static u32 widen(u8 *out, const char *text)
{
	u32 n = 0;

	for (; text[n]; n++)
		put_unaligned((WCHAR)(u8)text[n], (WCHAR *)out + n);
	return n * sizeof(WCHAR);
}

/* A volume by any of its names, without anything behind it */
static const struct gb_volume *whole_volume(char *name)
{
	const struct gb_volume *volume;
	const char *rest;
	size_t n = strlen(name);

	while (n > 1 && name[n - 1] == '\\')
		name[--n] = 0;
	volume = gb_volume_of_path(name, &rest);
	return volume && !*rest ? volume : NULL;
}

/* What the caller looks for; an empty field is about everything. */
struct wanted {
	bool any;
	bool name, id, device;
	bool by_guid;
	const struct gb_volume *named, *on_device;
	u8 id_bytes[sizeof_field(struct gb_volume, id)];
	bool id_fits;
};

static NTSTATUS read_wanted(u64 in, u32 in_len, struct wanted *w)
{
	const u32 bytes = min(in_len, MOST_INPUT);
	const struct mount_point *point;
	char text[LONGEST_NAME];
	NTSTATUS st = STATUS_SUCCESS;
	u8 *copy;

	memset(w, 0, sizeof(*w));
	if (!in || in_len < sizeof(*point))
		return STATUS_SUCCESS;
	copy = memdup_user(u64_to_user_ptr(in), bytes);
	if (IS_ERR(copy))
		return PTR_ERR(copy) == -ENOMEM ? STATUS_NO_MEMORY : STATUS_ACCESS_VIOLATION;
	point = (const struct mount_point *)copy;
	if ((u64)point->name_at + point->name_bytes > bytes || (u64)point->id_at + point->id_bytes > bytes ||
	    (u64)point->device_at + point->device_bytes > bytes) {
		st = STATUS_INVALID_PARAMETER;
		goto out;
	}
	if (point->name_bytes) {
		w->name = true;
		if (!narrow(copy + point->name_at, point->name_bytes, text, sizeof(text)))
			st = STATUS_INVALID_PARAMETER;
		w->by_guid = strchr(text, '{') != NULL;
		w->named = whole_volume(text);
	}
	if (point->id_bytes) {
		w->id = true;
		w->id_fits = point->id_bytes == sizeof(w->id_bytes);
		if (w->id_fits)
			memcpy(w->id_bytes, copy + point->id_at, sizeof(w->id_bytes));
	}
	if (point->device_bytes) {
		w->device = true;
		if (!narrow(copy + point->device_at, point->device_bytes, text, sizeof(text)))
			st = STATUS_INVALID_PARAMETER;
		w->on_device = whole_volume(text);
	}
	w->any = w->name || w->id || w->device;
out:
	kfree(copy);
	return st;
}

static bool is_wanted(const struct wanted *w, const struct gb_volume *volume, bool guid)
{
	return (!w->name || (w->named == volume && w->by_guid == guid)) &&
	       (!w->id || (w->id_fits && !memcmp(w->id_bytes, volume->id, sizeof(volume->id)))) &&
	       (!w->device || w->on_device == volume);
}

static NTSTATUS query_points(u64 in, u32 in_len, u64 out, u32 out_len, u64 *info)
{
	struct found_point *found;
	struct mount_points *reply = NULL;
	u32 count = 0, size, at, i, which;
	struct wanted w;
	NTSTATUS st = read_wanted(in, in_len, &w);

	if (!NT_SUCCESS(st))
		return st;
	found = kcalloc(GB_VOLUMES * NAMES_OF_VOLUME, sizeof(*found), GFP_KERNEL);
	if (!found)
		return STATUS_NO_MEMORY;
	for (i = 0; i < GB_VOLUMES * NAMES_OF_VOLUME; i++) {
		const struct gb_volume *volume = &gb_volumes[i / NAMES_OF_VOLUME];

		which = i % NAMES_OF_VOLUME;
		if (!is_wanted(&w, volume, which))
			continue;
		found[count].volume = volume;
		if (which)
			snprintf(found[count].name, LONGEST_NAME, "\\??\\Volume{%s}", volume->guid);
		else
			snprintf(found[count].name, LONGEST_NAME, "\\DosDevices\\%c:", volume->letter);
		count++;
	}
	st = STATUS_OBJECT_NAME_NOT_FOUND;
	if (!count && w.any)
		goto out;
	size = sizeof(*reply) + count * (sizeof(struct mount_point) + sizeof(gb_volumes[0].id) + 2 * LONGEST_NAME * sizeof(WCHAR));
	reply = kzalloc(size, GFP_KERNEL);
	st = STATUS_NO_MEMORY;
	if (!reply)
		goto out;
	at = sizeof(*reply) + count * sizeof(struct mount_point);
	for (i = 0; i < count; i++) {
		struct mount_point *point = &reply->points[i];
		u8 *base = (u8 *)reply;
		char device[LONGEST_NAME];

		point->id_at = at;
		point->id_bytes = sizeof(found[i].volume->id);
		memcpy(base + at, found[i].volume->id, point->id_bytes);
		at += point->id_bytes;
		snprintf(device, sizeof(device), GB_VOLUME_PREFIX "%u", found[i].volume->number);
		point->device_at = at;
		point->device_bytes = widen(base + at, device);
		at += point->device_bytes;
		point->name_at = at;
		point->name_bytes = widen(base + at, found[i].name);
		at += point->name_bytes;
	}
	reply->size = at;
	reply->count = count;
	st = STATUS_BUFFER_TOO_SMALL;
	if (!out || out_len < sizeof(*reply))
		goto out;
	*info = out_len < at ? sizeof(*reply) : at;
	st = copy_to_user(u64_to_user_ptr(out), reply, *info) ? STATUS_ACCESS_VIOLATION :
	     out_len < at				      ? STATUS_MORE_DATA :
								STATUS_SUCCESS;
out:
	kfree(reply);
	kfree(found);
	return st;
}

/* The drive is "C:", without a backslash; GetFinalPathNameByHandle adds the rest. */
static NTSTATUS query_dos_path(u64 in, u32 in_len, u64 out, u32 out_len, u64 *info)
{
	struct {
		u32 bytes;
		WCHAR paths[DOS_PATH_CHARS];
	} reply = { .bytes = sizeof(reply.paths) };
	const struct gb_volume *volume;
	char text[LONGEST_NAME];
	u16 bytes;
	bool good;
	u8 *name;

	if (!in || in_len < sizeof(bytes))
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(&bytes, u64_to_user_ptr(in), sizeof(bytes)))
		return STATUS_ACCESS_VIOLATION;
	if (!bytes || bytes + sizeof(bytes) > in_len || bytes > MOST_INPUT)
		return STATUS_INVALID_PARAMETER;
	name = memdup_user(u64_to_user_ptr(in + sizeof(bytes)), bytes);
	if (IS_ERR(name))
		return PTR_ERR(name) == -ENOMEM ? STATUS_NO_MEMORY : STATUS_ACCESS_VIOLATION;
	good = narrow(name, bytes, text, sizeof(text));
	kfree(name);
	if (!good)
		return STATUS_INVALID_PARAMETER;
	volume = whole_volume(text);
	if (!volume)
		return STATUS_OBJECT_NAME_NOT_FOUND;
	reply.paths[0] = volume->letter;
	reply.paths[1] = ':';
	if (!out || out_len < sizeof(reply.bytes))
		return STATUS_BUFFER_TOO_SMALL;
	*info = out_len < sizeof(reply) ? sizeof(reply.bytes) : sizeof(reply);
	if (copy_to_user(u64_to_user_ptr(out), &reply, *info))
		return STATUS_ACCESS_VIOLATION;
	return *info == sizeof(reply) ? STATUS_SUCCESS : STATUS_MORE_DATA;
}

/* Whether a new volume gets a letter by itself. Yes, that is how Windows is installed. */
static NTSTATUS query_auto_mount(u64 out, u32 out_len, u64 *info)
{
	const u32 enabled = 1;

	if (out_len < sizeof(enabled))
		return STATUS_INVALID_PARAMETER;
	if (copy_to_user(u64_to_user_ptr(out), &enabled, sizeof(enabled)))
		return STATUS_ACCESS_VIOLATION;
	*info = sizeof(enabled);
	return STATUS_SUCCESS;
}

NTSTATUS gb_mountmgr_ioctl(u32 code, u64 in, u32 in_len, u64 out, u32 out_len, u64 *info)
{
	switch (code) {
	case QUERY_POINTS:
		return query_points(in, in_len, out, out_len, info);
	case QUERY_DOS_PATH:
	case QUERY_DOS_PATHS:
		return query_dos_path(in, in_len, out, out_len, info);
	case QUERY_AUTO_MOUNT:
		return query_auto_mount(out, out_len, info);
	default:
		return STATUS_INVALID_DEVICE_REQUEST;
	}
}
