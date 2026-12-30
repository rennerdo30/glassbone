// SPDX-License-Identifier: GPL-2.0-only
/*
 * What programs and drivers get to know about the volume of a file: its size, its serial number, and what its file system
 * can do. Everything is as on a drive with NTFS on Windows 11 (samples/volume_info), but only what works here is claimed.
 */
#include <linux/err.h>
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/mutex.h>
#include <linux/namei.h>
#include <linux/overflow.h>
#include <linux/statfs.h>
#include <linux/string.h>
#include <linux/uaccess.h>

#include "nt_exports.h"
#include "nt_file.h"
#include "nt_volume.h"

#define BYTES_PER_SECTOR   512U
#define SECTORS_PER_UNIT   8U
#define UNIT               (BYTES_PER_SECTOR * SECTORS_PER_UNIT)
#define DEVICE_TYPE_DISK   7U
#define DEVICE_FLAGS       0x00220020U /* mounted; programs in a container may go through it */
#define LONGEST_NAME       255U
#define ALIGNED            3U /* the device and its partition are aligned */
#define COPIES             1U
#define MACHINE_ID         "/etc/machine-id"
#define MACHINE_ID_LENGTH  64

/* What the file system can do */
#define FS_CASE_SENSITIVE  0x00000001U
#define FS_KEEPS_CASE      0x00000002U
#define FS_UNICODE         0x00000004U
#define FS_KEEPS_ACLS      0x00000008U
#define FS_REPARSE_POINTS  0x00000080U
#define FS_POSIX_RENAME    0x00000400U
#define FS_HARD_LINKS      0x00400000U
#define FS_FLAGS           (FS_CASE_SENSITIVE | FS_KEEPS_CASE | FS_UNICODE | FS_KEEPS_ACLS | FS_REPARSE_POINTS | FS_POSIX_RENAME | \
			    FS_HARD_LINKS)

struct label_information {
	s64 made;
	u32 serial, label_length;
	u8 supports_objects, rest;
	WCHAR label[3]; /* the least room that Windows wants to have */
} __packed;
struct size_information {
	s64 total, available;
	u32 sectors_per_unit, bytes_per_sector;
};
struct full_size_information {
	s64 total, available, free;
	u32 sectors_per_unit, bytes_per_sector;
};
struct full_size_information_ex {
	s64 total, available, unavailable;
	s64 callers_total, callers_available, callers_unavailable;
	s64 used, reserved, reserve, committed, pool;
	u32 sectors_per_unit, bytes_per_sector;
};
struct attribute_information {
	u32 flags, longest_name, name_length;
	WCHAR name[4];
};
struct sector_information {
	u32 logical, physical_atomic, physical_fast, physical_effective, flags, sector_offset, partition_offset;
};
struct object_information {
	u8 id[16], more[48];
};

/*
 * The serial number comes from the id of the Linux installation, so that it stays the same: programs recognize the
 * computer by it. The volumes are as old as this id.
 */
static void read_machine(u32 *hash, s64 *made)
{
	static DEFINE_MUTEX(lock);
	static u32 known_hash;
	static s64 known_time;
	struct file *f;
	char id[MACHINE_ID_LENGTH];
	loff_t at = 0;
	ssize_t i, n;
	u32 h = 0x811c9dc5U; /* FNV-1a */

	mutex_lock(&lock);
	if (!known_hash) {
		f = filp_open(MACHINE_ID, O_RDONLY, 0);
		if (!IS_ERR(f)) {
			n = kernel_read(f, id, sizeof(id), &at);
			for (i = 0; i < n; i++)
				if (id[i] > ' ')
					h = (h ^ (u8)id[i]) * 0x01000193U;
			known_time = (s64)gb_ts_to_filetime(inode_get_mtime(file_inode(f)));
			filp_close(f, NULL);
		}
		known_hash = h ?: 0x12345678U;
	}
	*hash = known_hash;
	*made = known_time;
	mutex_unlock(&lock);
}

static s64 to_units(u64 blocks, const struct kstatfs *fs)
{
	return (s64)mul_u64_u32_div(blocks, (u32)(fs->f_frsize ?: fs->f_bsize), UNIT);
}

/* The numbers in winioctl.h */
#define GET_COMPRESSION    0x0009003CU
#define IS_VOLUME_DIRTY    0x00090078U
#define QUERY_STATE        0x0009023CU /* FSCTL_QUERY_PERSISTENT_VOLUME_STATE */
#define STATE_VERSION      1U
#define INVALID_USER_BUFFER ((NTSTATUS)0xC00000E8L)
struct persistent_state {
	u32 flags, mask, version, reserved;
};

/* Nothing is set: no repair is due, short names are as always, and nobody asked for a slower or a faster way */
static NTSTATUS persistent_state(u64 in, u32 in_len, u64 out, u32 out_len, u64 *info)
{
	struct persistent_state s;

	if (in_len < sizeof(s) || out_len < sizeof(s))
		return STATUS_INVALID_BUFFER_SIZE;
	if (copy_from_user(&s, u64_to_user_ptr(in), sizeof(s)))
		return INVALID_USER_BUFFER;
	if (s.version != STATE_VERSION)
		return STATUS_NOT_SUPPORTED;
	if (!s.mask)
		return STATUS_INVALID_PARAMETER;
	if (clear_user(u64_to_user_ptr(out), sizeof(s)))
		return INVALID_USER_BUFFER;
	*info = sizeof(s);
	return STATUS_SUCCESS;
}

NTSTATUS gb_volume_fs_control(bool whole, u32 code, u64 in, u32 in_len, u64 out, u32 out_len, u64 *info)
{
	u32 size;

	switch (code) {
	case GET_COMPRESSION: /* COMPRESSION_FORMAT_NONE; the volume itself has no such thing */
		size = whole ? 0 : sizeof(u16);
		break;
	case IS_VOLUME_DIRTY: /* Linux looks after its file system; a file cannot tell */
		size = whole ? sizeof(u32) : 0;
		break;
	case QUERY_STATE:
		return persistent_state(in, in_len, out, out_len, info);
	default:
		return STATUS_NOT_IMPLEMENTED;
	}
	if (!out || !out_len)
		return INVALID_USER_BUFFER;
	if (!size || out_len < size)
		return STATUS_INVALID_PARAMETER;
	if (clear_user(u64_to_user_ptr(out), size))
		return INVALID_USER_BUFFER;
	*info = size;
	return STATUS_SUCCESS;
}

u32 gb_volume_serial(char letter)
{
	s64 made;
	u32 hash;

	read_machine(&hash, &made);
	return hash ^ (letter == 'C' ? 0x43000001U : 0x5a000002U);
}

NTSTATUS gb_volume_information(char letter, const struct path *where, u32 kind, struct gb_volume_answer *answer)
{
	static const WCHAR ntfs[] = { 'N', 'T', 'F', 'S' };
	const struct gb_volume *volume = letter == 'C' ? &gb_volumes[0] : &gb_volumes[1];
	struct label_information *label = (struct label_information *)answer->bytes;
	struct size_information *size = (struct size_information *)answer->bytes;
	struct full_size_information *full = (struct full_size_information *)answer->bytes;
	struct full_size_information_ex *all = (struct full_size_information_ex *)answer->bytes;
	struct attribute_information *attributes = (struct attribute_information *)answer->bytes;
	struct sector_information *sectors = (struct sector_information *)answer->bytes;
	struct object_information *object = (struct object_information *)answer->bytes;
	s64 total, available, free;
	struct kstatfs fs;
	u32 hash;

	BUILD_BUG_ON(sizeof(*label) != 24 || sizeof(*all) != 96 || sizeof(*sectors) != 28);
	BUILD_BUG_ON(sizeof(*all) > sizeof(answer->bytes));
	memset(answer, 0, sizeof(*answer));
	switch (kind) {
	case GB_VOLUME_LABEL:
		read_machine(&hash, &label->made);
		label->serial = gb_volume_serial(letter);
		label->supports_objects = 1;
		answer->size = offsetof(struct label_information, label);
		answer->least = sizeof(*label);
		return STATUS_SUCCESS;
	case GB_VOLUME_SIZE:
	case GB_VOLUME_FULL_SIZE:
	case GB_VOLUME_FULL_SIZE_EX:
		if (vfs_statfs(where, &fs) || !fs.f_bsize)
			return STATUS_UNSUCCESSFUL;
		total = to_units(fs.f_blocks, &fs);
		available = to_units(fs.f_bavail, &fs);
		free = to_units(fs.f_bfree, &fs);
		if (kind == GB_VOLUME_SIZE) {
			*size = (struct size_information){ total, available, SECTORS_PER_UNIT, BYTES_PER_SECTOR };
			answer->size = sizeof(*size);
		} else if (kind == GB_VOLUME_FULL_SIZE) {
			*full = (struct full_size_information){ total, available, free, SECTORS_PER_UNIT, BYTES_PER_SECTOR };
			answer->size = sizeof(*full);
		} else {
			*all = (struct full_size_information_ex){
				.total = total, .available = free, .callers_total = total, .callers_available = available,
				.used = total - free, .sectors_per_unit = SECTORS_PER_UNIT, .bytes_per_sector = BYTES_PER_SECTOR };
			answer->size = sizeof(*all);
		}
		break;
	case GB_VOLUME_DEVICE:
		answer->v[0] = DEVICE_TYPE_DISK;
		answer->v[1] = DEVICE_FLAGS;
		answer->size = 2 * sizeof(u32);
		break;
	case GB_VOLUME_ATTRIBUTES:
		*attributes = (struct attribute_information){ .flags = FS_FLAGS, .longest_name = LONGEST_NAME, .name_length = sizeof(ntfs) };
		memcpy(attributes->name, ntfs, sizeof(ntfs));
		answer->size = sizeof(*attributes);
		answer->least = sizeof(*attributes) - sizeof(u32); /* with the first two letters */
		return STATUS_SUCCESS;
	case GB_VOLUME_OBJECT_ID:
		memcpy(object->id, volume->id, sizeof(object->id));
		answer->size = sizeof(*object);
		break;
	case GB_VOLUME_SECTORS:
		*sectors = (struct sector_information){ BYTES_PER_SECTOR, UNIT, UNIT, UNIT, ALIGNED, 0, 0 };
		answer->size = sizeof(*sectors);
		break;
	case GB_VOLUME_COPIES:
		answer->v[0] = COPIES;
		answer->size = sizeof(u32);
		break;
	case GB_VOLUME_CONTROL: /* quotas; the caller needs the right to read the volume */
		return STATUS_ACCESS_DENIED;
	case GB_VOLUME_DRIVER_PATH:
	case GB_VOLUME_FLAGS:
	case GB_VOLUME_METADATA:
	case GB_VOLUME_LAST:
		return STATUS_INVALID_PARAMETER;
	default:
		return STATUS_INVALID_INFO_CLASS;
	}
	answer->least = answer->size;
	return STATUS_SUCCESS;
}
