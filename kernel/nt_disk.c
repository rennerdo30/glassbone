// SPDX-License-Identifier: GPL-2.0-only
/*
 * The disks of the computer. gbctl looks at those of Linux and tells the kernel what they are and how they are divided, before Windows
 * starts. Programs ask a disk (\\.\PhysicalDrive0) or a volume (\\.\C:) about that; each answer has its size and its errors from
 * Windows 11 (samples/disk_queries). How much is read and written comes from Linux at the moment of the question.
 *
 * Drive C: is an overlay of folders and lies on the partition that takes what Windows changes. Drive Z: is all of Linux, which can be on
 * many disks or on none: as a volume it says that it is on no disk, like a volume on dynamic disks. Nobody gets at the sectors here.
 */
#include <linux/bits.h>
#include <linux/err.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/jhash.h>
#include <linux/kernel.h>
#include <linux/ktime.h>
#include <linux/log2.h>
#include <linux/math64.h>
#include <linux/rwsem.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/uuid.h>

#include "driver_host.h"
#include "glassbone_uapi.h"
#include "nt_devnode.h"
#include "nt_disk.h"
#include "nt_exports.h"
#include "nt_volume.h"

/* The questions, by their numbers in ntdddisk.h, ntddstor.h, ntddscsi.h, ntddvol.h and mountdev.h */
#define SCSI_ADDRESS             0x00041018U
#define DISK_GEOMETRY            0x00070000U
#define DISK_PERFORMANCE         0x00070020U
#define DISK_IS_WRITABLE         0x00070024U
#define DISK_PARTITION_INFO_EX   0x00070048U
#define DISK_LAYOUT_EX           0x00070050U
#define DISK_GEOMETRY_EX         0x000700A0U
#define DISK_ATTRIBUTES          0x000700F0U
#define DISK_IS_CLUSTERED        0x000700F8U
#define DISK_UPDATE_PROPERTIES   0x00070140U
#define DISK_CLUSTER_INFO        0x00070214U
#define DISK_PERFORMANCE_INFO    0x00070224U
#define DISK_LENGTH              0x0007405CU
#define STORAGE_CHECK_VERIFY     0x002D4800U
#define STORAGE_CHECK_VERIFY2    0x002D0800U
#define STORAGE_MEDIA_TYPES_EX   0x002D0C04U
#define STORAGE_HOTPLUG_INFO     0x002D0C14U
#define STORAGE_DEVICE_NUMBER    0x002D1080U
#define STORAGE_DEVICE_NUMBER_EX 0x002D1084U
#define STORAGE_QUERY_PROPERTY   0x002D1400U
#define VOLUME_EXTENTS           0x00560000U
#define VOLUME_CAN_BE_OFF_LINE   0x00560004U
#define VOLUME_IS_OFF_LINE       0x00560010U
#define VOLUME_CAN_READ_WRITE    0x00560014U
#define VOLUME_FAILOVER_SET      0x00560018U
#define VOLUME_NUMBER            0x0056001CU
#define VOLUME_IS_PARTITION      0x00560028U
#define VOLUME_IS_CLUSTERED      0x00560030U
#define VOLUME_GPT_ATTRIBUTES    0x00560038U
#define VOLUME_IS_DYNAMIC        0x00560048U
#define VOLUME_IS_CSV            0x00560060U
#define MOUNTDEV_UNIQUE_ID       0x004D0000U
#define MOUNTDEV_DEVICE_NAME     0x004D0008U
#define MOUNTDEV_STABLE_GUID     0x004D0018U
/* In no header. vds.exe asks each disk; Windows says the size and then only zeros. */
#define PARTITION_MANAGER_STATE  0x00700010U

/* The right that a request takes is in its number: any, read, write */
#define RIGHTS_OF(code) ((code) >> 14 & 3U)

/* STORAGE_PROPERTY_ID and STORAGE_QUERY_TYPE */
#define PROPERTY_DEVICE       0U
#define PROPERTY_ADAPTER      1U
#define PROPERTY_WRITE_CACHE  4U
#define PROPERTY_ALIGNMENT    6U
#define PROPERTY_SEEK_PENALTY 7U
#define PROPERTY_TRIM         8U
#define QUERY_EXISTS          1U

#define TYPE_OF_DISK   7U  /* FILE_DEVICE_DISK */
#define TYPE_OF_MANAGER 0x22U /* FILE_DEVICE_UNKNOWN */
#define DEVICE_INITIALIZING 0x80U
#define FIXED_MEDIA    12U
#define REMOVABLE_MEDIA 11U
#define HEADS          255U
#define SECTORS        63U
#define MEDIA_IN_USE   0x80000008U /* MEDIA_CURRENTLY_MOUNTED | MEDIA_READ_WRITE */
#define BUS_NVME       17U
#define BUS_USB        7U
#define LINUX_SECTOR   512U /* what Linux counts in, whatever the disk has */
#define FILETIME_UNIX  116444736000000000LL
#define PER_MS         10000ULL /* units of 100 ns */
#define MOST_TEXT      160U

struct disk {
	struct gb_disk_info info;
	struct gb_disk_partition *partitions;
	PDEVICE_OBJECT device;
	struct gb_devnode_own own;
	char id[GB_DEVNODE_NAME], number[32], nt_name[48];
};

static DECLARE_RWSEM(disks_lock);
static struct disk *disks[GB_DISKS_MOST];
static u32 disk_count;
static bool started;
static struct {
	PDEVICE_OBJECT device;
	struct gb_devnode_own own;
	char number[80];
} volume_node; /* of drive C: */

static const GUID class_disk = { 0x4d36e967U, 0xe325U, 0x11ceU, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } };
static const GUID class_volume = { 0x71a27cddU, 0x812aU, 0x11d0U, { 0xbe, 0xc7, 0x08, 0x00, 0x2b, 0xe2, 0x09, 0x2f } };
static const struct gb_devnode_interface disk_interface = {
	{ 0x53f56307U, 0xb6bfU, 0x11d0U, { 0x94, 0xf2, 0x00, 0xa0, 0xc9, 0x1e, 0xfb, 0x8b } },
};
static const struct gb_devnode_interface volume_interface = {
	{ 0x53f5630dU, 0xb6bfU, 0x11d0U, { 0x94, 0xf2, 0x00, 0xa0, 0xc9, 0x1e, 0xfb, 0x8b } },
};

/* ---- The list ---- */

static void free_disk(struct disk *d)
{
	if (d)
		kvfree(d->partitions);
	kfree(d);
}

static bool is_sane(const struct gb_disk_info *info)
{
	return info->number < GB_DISKS_MOST && info->partitions <= GB_DISK_PARTITIONS_MOST && info->drive_c <= info->partitions &&
	       info->style <= GB_DISK_RAW && is_power_of_2(info->sector) && info->sector >= LINUX_SECTOR && info->sector <= SZ_64K &&
	       info->bytes >= info->sector && info->linux_name[0] && !strchr(info->linux_name, '/');
}

/* With disks_lock for writing */
static void forget_disks(void)
{
	while (disk_count) {
		free_disk(disks[--disk_count]);
		disks[disk_count] = NULL;
	}
}

int gb_disk_set(const struct gb_disk_info *info, const void __user *partitions)
{
	struct disk *d = kzalloc(sizeof(*d), GFP_KERNEL);
	int rc = 0;

	if (!d)
		return -ENOMEM;
	d->info = *info;
	d->info.linux_name[sizeof(info->linux_name) - 1] = 0;
	d->info.vendor[sizeof(info->vendor) - 1] = 0;
	d->info.product[sizeof(info->product) - 1] = 0;
	d->info.revision[sizeof(info->revision) - 1] = 0;
	d->info.serial[sizeof(info->serial) - 1] = 0;
	if (!is_sane(&d->info)) {
		free_disk(d);
		return -EINVAL;
	}
	if (d->info.partitions) {
		d->partitions = vmemdup_user(partitions, d->info.partitions * sizeof(*d->partitions));
		if (IS_ERR(d->partitions)) {
			rc = PTR_ERR(d->partitions);
			d->partitions = NULL;
			free_disk(d);
			return rc;
		}
	}
	down_write(&disks_lock);
	if (started) {
		rc = -EBUSY; /* Windows knows its disks already */
	} else {
		if (!d->info.number)
			forget_disks();
		if (d->info.number != disk_count)
			rc = -EINVAL;
	}
	if (!rc)
		disks[disk_count++] = d;
	up_write(&disks_lock);
	if (rc)
		free_disk(d);
	return rc;
}

bool gb_disk_number_of(const DEVICE_OBJECT *device, u32 *number)
{
	bool found = false;
	u32 i;

	down_read(&disks_lock);
	for (i = 0; i < disk_count && !found; i++)
		if (disks[i]->device == device) {
			*number = i;
			found = true;
		}
	up_read(&disks_lock);
	return found;
}

/* With disks_lock */
static struct disk *disk_of(const struct gb_volume *volume, u32 *partition)
{
	u32 i;

	*partition = 0;
	for (i = 0; volume->letter == 'C' && i < disk_count; i++)
		if (disks[i]->info.drive_c) {
			*partition = disks[i]->info.drive_c;
			return disks[i];
		}
	return NULL;
}

/* ---- How much is read and written ---- */

/* The numbers in /sys/class/block/<disk>/stat, see Documentation/block/stat.rst */
struct traffic {
	u64 reads, reads_merged, sectors_read, ms_reading;
	u64 writes, writes_merged, sectors_written, ms_writing;
	u64 waiting, ms_busy, ms_waiting;
};

static void look_at_traffic(const struct disk *d, struct traffic *t)
{
	char path[64], text[256];
	struct file *f;
	loff_t at = 0;
	ssize_t got;

	memset(t, 0, sizeof(*t));
	snprintf(path, sizeof(path), "/sys/class/block/%s/stat", d->info.linux_name);
	f = filp_open(path, O_RDONLY, 0);
	if (IS_ERR(f))
		return;
	got = kernel_read(f, text, sizeof(text) - 1, &at);
	filp_close(f, NULL);
	if (got <= 0)
		return;
	text[got] = 0;
	if (sscanf(text, "%llu %llu %llu %llu %llu %llu %llu %llu %llu %llu %llu", &t->reads, &t->reads_merged, &t->sectors_read, &t->ms_reading,
		   &t->writes, &t->writes_merged, &t->sectors_written, &t->ms_writing, &t->waiting, &t->ms_busy, &t->ms_waiting) != 11)
		memset(t, 0, sizeof(*t));
}

static u64 now_as_filetime(void)
{
	return div_u64(ktime_get_real_ns(), 100) + FILETIME_UNIX;
}

static u64 idle_time(const struct traffic *t)
{
	const u64 running = div_u64(ktime_get_boottime_ns(), 100), busy = t->ms_busy * PER_MS;

	return running > busy ? running - busy : 0;
}

/* ---- Answers ---- */

struct reply {
	u8 *out;
	u32 room, told;
};

/* All of it or nothing */
static NTSTATUS whole(struct reply *r, const void *data, u32 size, NTSTATUS too_small)
{
	if (r->room < size)
		return too_small;
	memcpy(r->out, data, size);
	r->told = size;
	return STATUS_SUCCESS;
}

/* What begins with its version and size: who has only room for these gets them. */
#define DESCRIPTION_HEAD 8U
static NTSTATUS described(struct reply *r, const void *data, u32 size, NTSTATUS too_small)
{
	return whole(r, data, r->room < size ? DESCRIPTION_HEAD : size, too_small);
}

struct geometry {
	s64 cylinders;
	u32 media, heads, sectors, bytes;
};

static void look_at_geometry(const struct disk *d, struct geometry *g)
{
	*g = (struct geometry){
		.cylinders = (s64)div64_u64(d->info.bytes, (u64)HEADS * SECTORS * d->info.sector),
		.media = d->info.flags & GB_DISK_REMOVABLE ? REMOVABLE_MEDIA : FIXED_MEDIA,
		.heads = HEADS, .sectors = SECTORS, .bytes = d->info.sector,
	};
}

/* DISK_GEOMETRY_EX with DISK_PARTITION_INFO and DISK_DETECTION_INFO */
static NTSTATUS geometry_ex(const struct disk *d, struct reply *r)
{
	struct {
		struct geometry geometry;
		s64 bytes;
		u32 partition_size, style;
		u8 id[16];
		u32 detection_size, detection[13];
	} g = {
		.bytes = (s64)d->info.bytes, .partition_size = 24, .style = d->info.style, .detection_size = 56,
	};
	u32 size = sizeof(g);

	BUILD_BUG_ON(sizeof(g) != 112);
	look_at_geometry(d, &g.geometry);
	memcpy(g.id, d->info.id, sizeof(g.id));
	if (r->room < size)
		size = offsetof(typeof(g), detection_size);
	if (r->room < size) {
		/* Without what follows, but with the 8 bytes where it would begin */
		memset(&g.partition_size, 0, sizeof(g) - offsetof(typeof(g), partition_size));
		size = clamp_t(u32, r->room, offsetof(typeof(g), partition_size), offsetof(typeof(g), partition_size) + 8U);
	}
	return whole(r, &g, size, STATUS_BUFFER_TOO_SMALL);
}

/* PARTITION_INFORMATION_EX */
struct partition_info {
	u32 style, pad;
	s64 start, length;
	u32 number;
	u8 rewrite, service, pad2[2];
	union {
		struct {
			u8 type[16], id[16];
			u64 attributes;
			u16 name[36];
		} gpt;
		struct {
			u8 type, starts, recognized, pad;
			u32 hidden_sectors;
			u8 id[16];
		} mbr;
	};
};
static_assert(sizeof(struct partition_info) == 144);

/*
 * Windows takes only a partition of its own kind for a volume. The one under drive C: has a type of Linux, but what Windows finds there is
 * drive C: with NTFS. So for Windows it is one of its data partitions, and the attributes that Linux gives a meaning of its own are not told.
 */
#define MBR_DATA           0x07U              /* PARTITION_IFS */
#define ATTRIBUTES_OF_ALL  GENMASK_ULL(47, 0) /* above: what the type makes of them */
static const guid_t gpt_data = GUID_INIT(0xebd0a0a2, 0xb9e5, 0x4433, 0x87, 0xc0, 0x68, 0xb6, 0xb7, 0x26, 0x99, 0xc7);

static u64 attributes_of(const struct disk *d, u32 number)
{
	const u64 all = number ? d->partitions[number - 1].attributes : 0;

	return number == d->info.drive_c ? all & ATTRIBUTES_OF_ALL : all;
}

/* @number from 1; 0: the whole disk */
static void look_at_partition(const struct disk *d, u32 number, struct partition_info *p)
{
	const struct gb_disk_partition *of = number ? &d->partitions[number - 1] : NULL;
	const bool has_c = number == d->info.drive_c;

	*p = (struct partition_info){ .style = d->info.style, .length = (s64)d->info.bytes, .number = number };
	if (!of)
		return;
	p->start = (s64)of->start;
	p->length = (s64)of->length;
	if (d->info.style == GB_DISK_GPT) {
		memcpy(p->gpt.type, has_c ? gpt_data.b : of->type, sizeof(of->type));
		memcpy(p->gpt.id, of->id, sizeof(of->id));
		p->gpt.attributes = attributes_of(d, number);
		memcpy(p->gpt.name, of->name, sizeof(of->name));
	} else {
		p->mbr.type = has_c ? MBR_DATA : of->type[0];
		p->mbr.recognized = 1;
		p->mbr.hidden_sectors = (u32)div_u64(of->start, d->info.sector);
	}
}

/* DRIVE_LAYOUT_INFORMATION_EX */
static NTSTATUS layout(const struct disk *d, struct reply *r)
{
	struct {
		u32 style, count;
		union {
			struct {
				u8 id[16];
				s64 first_usable, usable;
				u32 most, pad;
			} gpt;
			u32 signature;
		};
	} head = { .style = d->info.style };
	/* The table of an MBR has four places. */
	const u32 places = d->info.style == GB_DISK_MBR ? max(4U, d->info.partitions) : d->info.partitions;
	const u32 size = sizeof(head) + places * sizeof(struct partition_info);
	struct partition_info p;
	u32 i;

	BUILD_BUG_ON(sizeof(head) != 48);
	if (r->room < size)
		return STATUS_BUFFER_TOO_SMALL;
	head.count = places;
	if (d->info.style == GB_DISK_GPT) {
		memcpy(head.gpt.id, d->info.id, sizeof(head.gpt.id));
		head.gpt.first_usable = (s64)d->info.first_usable;
		head.gpt.usable = (s64)d->info.usable;
		head.gpt.most = d->info.most_partitions;
	} else {
		memcpy(&head.signature, d->info.id, sizeof(head.signature));
	}
	memcpy(r->out, &head, sizeof(head));
	for (i = 0; i < places; i++) {
		if (i < d->info.partitions)
			look_at_partition(d, i + 1, &p);
		else
			p = (struct partition_info){ .style = d->info.style };
		memcpy(r->out + sizeof(head) + i * sizeof(p), &p, sizeof(p));
	}
	r->told = size;
	return STATUS_SUCCESS;
}

/* DISK_PERFORMANCE */
static NTSTATUS performance(const struct disk *d, bool volume, struct reply *r)
{
	struct {
		s64 bytes_read, bytes_written, read_time, write_time, idle_time;
		u32 reads, writes, waiting, splits;
		s64 now;
		u32 number;
		WCHAR manager[8];
		u32 pad;
	} p = { };
	struct traffic t;

	BUILD_BUG_ON(sizeof(p) != 88);
	look_at_traffic(d, &t);
	p.bytes_read = (s64)(t.sectors_read * LINUX_SECTOR);
	p.bytes_written = (s64)(t.sectors_written * LINUX_SECTOR);
	p.read_time = (s64)(t.ms_reading * PER_MS);
	p.write_time = (s64)(t.ms_writing * PER_MS);
	p.idle_time = (s64)idle_time(&t);
	p.reads = (u32)t.reads;
	p.writes = (u32)t.writes;
	p.waiting = (u32)t.waiting;
	p.now = (s64)now_as_filetime();
	p.number = d->info.number;
	gb_ascii_to_utf16(volume ? "VOLMGR  " : "Partmgr ", p.manager, ARRAY_SIZE(p.manager));
	return whole(r, &p, sizeof(p), volume ? STATUS_INVALID_PARAMETER : STATUS_BUFFER_TOO_SMALL);
}

/* DISK_PERFORMANCE_INFO, asked for with DISK_PERFORMANCE_PARAMETERS */
static NTSTATUS performance_info(const struct disk *d, const u32 *in, u32 in_bytes, struct reply *r)
{
	struct {
		u32 version, type;
		s64 now, bytes_read, bytes_written, read_time, write_time, flush_time, idle_time;
		u32 reads, writes, flushes, waiting, splits, pad;
	} p = { };
	struct traffic t;

	BUILD_BUG_ON(sizeof(p) != 88);
	if (in_bytes < 2 * sizeof(u32) || in[0] != 2 * sizeof(u32) || in[1] > 1)
		return STATUS_INVALID_PARAMETER;
	look_at_traffic(d, &t);
	p.version = sizeof(p);
	p.type = in[1];
	p.now = (s64)now_as_filetime();
	p.bytes_read = (s64)(t.sectors_read * LINUX_SECTOR);
	p.bytes_written = (s64)(t.sectors_written * LINUX_SECTOR);
	p.read_time = (s64)(t.ms_reading * PER_MS);
	p.write_time = (s64)(t.ms_writing * PER_MS);
	p.idle_time = (s64)idle_time(&t);
	p.reads = (u32)t.reads;
	p.writes = (u32)t.writes;
	p.waiting = (u32)t.waiting;
	return whole(r, &p, sizeof(p), STATUS_BUFFER_TOO_SMALL);
}

/* STORAGE_DEVICE_NUMBER, or the longer form with a GUID that stays the same for the disk */
static NTSTATUS device_number(const struct disk *d, u32 partition, bool longer, struct reply *r)
{
	struct {
		u32 version, size, flags, type, number;
		u8 id[16];
		u32 partition;
	} n = {
		.version = sizeof(n), .size = sizeof(n), .flags = 2 /* made here */, .type = TYPE_OF_DISK, .number = d->info.number,
		.partition = partition,
	};
	const u32 shorter[] = { TYPE_OF_DISK, d->info.number, partition };
	u32 i;

	BUILD_BUG_ON(sizeof(n) != 40);
	if (!longer)
		return whole(r, shorter, sizeof(shorter), STATUS_BUFFER_TOO_SMALL);
	for (i = 0; i < 4; i++)
		((u32 *)n.id)[i] = jhash(&d->info.product, sizeof(d->info.product) + sizeof(d->info.revision) + sizeof(d->info.serial), i);
	return whole(r, &n, sizeof(n), STATUS_BUFFER_TOO_SMALL);
}

/* GET_MEDIA_TYPES with one DEVICE_MEDIA_INFO */
static NTSTATUS media_types(const struct disk *d, struct reply *r)
{
	struct {
		u32 type, count;
		s64 cylinders;
		u32 media, heads, sectors, bytes, sides, characteristics;
	} m = { .type = TYPE_OF_DISK, .count = 1, .sides = 1, .characteristics = MEDIA_IN_USE };
	struct geometry g;

	BUILD_BUG_ON(sizeof(m) != 40);
	look_at_geometry(d, &g);
	m.cylinders = g.cylinders;
	m.media = g.media;
	m.heads = g.heads;
	m.sectors = g.sectors;
	m.bytes = g.bytes;
	return whole(r, &m, sizeof(m), STATUS_BUFFER_TOO_SMALL);
}

/* STORAGE_DEVICE_DESCRIPTOR: names behind numbers, and as much of it as there is room for */
static NTSTATUS device_property(const struct disk *d, struct reply *r)
{
	struct {
		u32 version, size;
		u8 type, modifier, removable, queues;
		u32 text[4]; /* where they are; 0: there is none */
		u32 bus, raw_bytes, raw;
		char names[MOST_TEXT];
	} p = {
		.version = offsetof(typeof(p), names), .removable = !!(d->info.flags & GB_DISK_REMOVABLE), .queues = 1, .bus = d->info.bus,
	};
	const char *const texts[4] = { d->info.vendor, d->info.product, d->info.revision, d->info.serial };
	u32 at = 0, i;

	BUILD_BUG_ON(offsetof(typeof(p), names) != 40 || sizeof(d->info.vendor) + sizeof(d->info.product) + sizeof(d->info.revision) +
							 sizeof(d->info.serial) > MOST_TEXT);
	for (i = 0; i < ARRAY_SIZE(texts); i++) {
		if (!texts[i][0])
			continue;
		p.text[i] = offsetof(typeof(p), names) + at;
		at += strscpy(p.names + at, texts[i], sizeof(p.names) - at) + 1;
	}
	p.size = offsetof(typeof(p), names) + at;
	return whole(r, &p, min(r->room, p.size), STATUS_SUCCESS);
}

/* STORAGE_ADAPTER_DESCRIPTOR */
static NTSTATUS adapter_property(const struct disk *d, struct reply *r)
{
	struct {
		u32 version, size, most_bytes, most_pages, alignment;
		u8 programmed_io, scans_down, queues, fast;
		u8 bus, pad;
		u16 major, minor;
		u8 requests, addresses;
	} p = {
		.version = sizeof(p), .size = sizeof(p), .most_bytes = d->info.most_transfer, .most_pages = d->info.most_transfer / PAGE_SIZE + 1,
		.queues = 1, .fast = 1, .bus = (u8)d->info.bus, .major = 2, .requests = 1,
	};

	BUILD_BUG_ON(sizeof(p) != 32);
	/* It was shorter once. */
	if (r->room >= offsetof(typeof(p), requests) && r->room < sizeof(p)) {
		p.version = p.size = offsetof(typeof(p), requests);
		return whole(r, &p, p.size, STATUS_BUFFER_TOO_SMALL);
	}
	return described(r, &p, sizeof(p), STATUS_BUFFER_TOO_SMALL);
}

static NTSTATUS property(const struct disk *d, const u32 *in, u32 in_bytes, struct reply *r)
{
	const bool caches = d->info.flags & GB_DISK_CACHES;
	/* STORAGE_WRITE_CACHE_PROPERTY: write back or through, on or off, cannot be changed, writing through works, and so does flushing */
	const u32 cache[] = { 28, 28, caches ? 2 : 1, caches ? 2 : 1, 1, 2, 1 };
	/* STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR */
	const u32 alignment[] = { 28, 28, 0, 0, d->info.sector, d->info.physical_sector, 0 };
	const u32 seek[] = { 12, 12, !!(d->info.flags & GB_DISK_ROTATES) }, trim[] = { 12, 12, !!(d->info.flags & GB_DISK_TRIMS) };

	if (in_bytes < 3 * sizeof(u32))
		return STATUS_INFO_LENGTH_MISMATCH;
	switch (in[0]) {
	case PROPERTY_DEVICE: case PROPERTY_ADAPTER: case PROPERTY_WRITE_CACHE: case PROPERTY_ALIGNMENT: case PROPERTY_SEEK_PENALTY:
	case PROPERTY_TRIM:
		break;
	default:
		return STATUS_INVALID_DEVICE_REQUEST;
	}
	if (in[1] == QUERY_EXISTS)
		return STATUS_SUCCESS;
	if (in[1])
		return STATUS_INVALID_PARAMETER;
	switch (in[0]) {
	case PROPERTY_DEVICE:
		return device_property(d, r);
	case PROPERTY_ADAPTER:
		return adapter_property(d, r);
	case PROPERTY_WRITE_CACHE:
		return described(r, cache, sizeof(cache), STATUS_INFO_LENGTH_MISMATCH);
	case PROPERTY_ALIGNMENT:
		return described(r, alignment, sizeof(alignment), STATUS_BUFFER_TOO_SMALL);
	case PROPERTY_SEEK_PENALTY:
		return described(r, seek, sizeof(seek), STATUS_BUFFER_TOO_SMALL);
	default:
		return described(r, trim, sizeof(trim), STATUS_BUFFER_TOO_SMALL);
	}
}

/* MOUNTDEV_NAME and MOUNTDEV_UNIQUE_ID: a length, then that many bytes. Who has no room for them gets the length. */
static NTSTATUS counted(struct reply *r, const void *data, u16 bytes, bool volume)
{
	const u32 head = volume ? sizeof(bytes) : 2 * sizeof(bytes); /* the disk counts what the compiler adds to the structure */

	if (r->room < 2 * sizeof(bytes))
		return volume ? STATUS_INVALID_PARAMETER : STATUS_BUFFER_TOO_SMALL;
	memset(r->out, 0, head);
	memcpy(r->out, &bytes, sizeof(bytes));
	r->told = head;
	if (r->room < sizeof(bytes) + bytes)
		return STATUS_BUFFER_OVERFLOW;
	memcpy(r->out + sizeof(bytes), data, bytes);
	r->told = sizeof(bytes) + bytes;
	return STATUS_SUCCESS;
}

static NTSTATUS device_name(const struct gb_disk_asked *asked, struct reply *r)
{
	WCHAR wide[48];
	char name[48];

	if (asked->volume)
		snprintf(name, sizeof(name), GB_VOLUME_PREFIX "%u", asked->volume->number);
	else
		snprintf(name, sizeof(name), "\\Device\\Harddisk%u\\DR%u", asked->disk, asked->disk);
	return counted(r, wide, (u16)(gb_ascii_to_utf16(name, wide, ARRAY_SIZE(wide)) * sizeof(WCHAR)), asked->volume);
}

/* What only a volume knows; also one that is on no disk */
static NTSTATUS volume_control(const struct gb_disk_asked *asked, u32 code, struct reply *r)
{
	const struct gb_volume *volume = asked->volume;
	guid_t guid;

	switch (code) {
	case MOUNTDEV_DEVICE_NAME:
		return device_name(asked, r);
	case MOUNTDEV_UNIQUE_ID:
		return volume ? counted(r, volume->id, sizeof(volume->id), true) : STATUS_INVALID_PARAMETER;
	case MOUNTDEV_STABLE_GUID:
		if (!volume || guid_parse(volume->guid, &guid))
			return STATUS_INVALID_DEVICE_REQUEST;
		return whole(r, &guid, sizeof(guid), STATUS_INVALID_PARAMETER);
	case STORAGE_CHECK_VERIFY2:
	case STORAGE_CHECK_VERIFY: {
		const u32 changes = 0;

		return r->room ? whole(r, &changes, sizeof(changes), STATUS_BUFFER_TOO_SMALL) : STATUS_SUCCESS;
	}
	case DISK_IS_WRITABLE:
		return STATUS_SUCCESS;
	/* Yes and no are statuses here. */
	case VOLUME_CAN_BE_OFF_LINE:
	case VOLUME_CAN_READ_WRITE:
		return volume ? STATUS_SUCCESS : STATUS_INVALID_DEVICE_REQUEST;
	case VOLUME_IS_OFF_LINE:
		return volume ? STATUS_UNSUCCESSFUL : STATUS_INVALID_DEVICE_REQUEST;
	case VOLUME_IS_CLUSTERED:
		return STATUS_UNSUCCESSFUL;
	case VOLUME_NUMBER: {
		const struct {
			u32 number;
			WCHAR manager[8];
		} n = { volume ? volume->number : 0, { 'V', 'O', 'L', 'M', 'G', 'R', ' ', ' ' } };

		return volume ? whole(r, &n, sizeof(n), STATUS_INVALID_PARAMETER) : STATUS_INVALID_DEVICE_REQUEST;
	}
	case VOLUME_IS_DYNAMIC: /* one that the volume manager puts together from several disks */
	case VOLUME_IS_CSV: {   /* one that a cluster shares */
		const u8 no = 0;

		return volume ? whole(r, &no, sizeof(no), STATUS_INVALID_PARAMETER) : STATUS_INVALID_DEVICE_REQUEST;
	}
	default:
		return STATUS_NOT_SUPPORTED; /* a question about the disk */
	}
}

static NTSTATUS disk_control(const struct disk *d, u32 partition, bool volume, u32 code, const void *in, u32 in_bytes, struct reply *r)
{
	const struct gb_disk_partition *of = partition ? &d->partitions[partition - 1] : NULL;

	switch (code) {
	case DISK_GEOMETRY: {
		struct geometry g;

		look_at_geometry(d, &g);
		return whole(r, &g, sizeof(g), STATUS_BUFFER_TOO_SMALL);
	}
	case DISK_GEOMETRY_EX:
		return geometry_ex(d, r);
	case DISK_PARTITION_INFO_EX: {
		struct partition_info p;

		look_at_partition(d, partition, &p);
		return whole(r, &p, sizeof(p), STATUS_BUFFER_TOO_SMALL);
	}
	case DISK_LAYOUT_EX:
		return layout(d, r);
	case DISK_PERFORMANCE:
		return performance(d, volume, r);
	case DISK_PERFORMANCE_INFO:
		return performance_info(d, in, in_bytes, r);
	case DISK_ATTRIBUTES: {
		const u32 attributes[4] = { sizeof(attributes) }; /* on line, and not only for reading */

		return whole(r, attributes, sizeof(attributes), STATUS_BUFFER_TOO_SMALL);
	}
	case DISK_IS_CLUSTERED: {
		const u8 no = 0;

		return whole(r, &no, sizeof(no), STATUS_BUFFER_TOO_SMALL);
	}
	case DISK_CLUSTER_INFO: {
		const u32 none[8] = { sizeof(none) }; /* no cluster owns it */

		return whole(r, none, sizeof(none), STATUS_BUFFER_TOO_SMALL);
	}
	case SCSI_ADDRESS: {
		const struct {
			u32 size;
			u8 port, path, target, unit;
		} address = { sizeof(address), (u8)d->info.number }; /* each disk behind its own adapter */

		return whole(r, &address, sizeof(address), STATUS_BUFFER_TOO_SMALL);
	}
	case DISK_UPDATE_PROPERTIES:
		return STATUS_SUCCESS;
	case DISK_LENGTH: {
		const u64 length = of ? of->length : d->info.bytes;

		return whole(r, &length, sizeof(length), STATUS_BUFFER_TOO_SMALL);
	}
	case STORAGE_MEDIA_TYPES_EX:
		return media_types(d, r);
	case STORAGE_HOTPLUG_INFO: {
		const struct {
			u32 size;
			u8 medium_out, medium_unplugs, unplugs, cache;
		} h = { sizeof(h), !!(d->info.flags & GB_DISK_REMOVABLE), 0, !!(d->info.flags & GB_DISK_UNPLUGGED), 0 };

		return whole(r, &h, sizeof(h), STATUS_BUFFER_TOO_SMALL);
	}
	case STORAGE_DEVICE_NUMBER:
	case STORAGE_DEVICE_NUMBER_EX:
		return device_number(d, partition, code == STORAGE_DEVICE_NUMBER_EX, r);
	case STORAGE_QUERY_PROPERTY:
		return property(d, in, in_bytes, r);
	}
	if (!volume) {
		const u32 state[6] = { sizeof(state) };

		return code == PARTITION_MANAGER_STATE ? whole(r, state, sizeof(state), STATUS_BUFFER_TOO_SMALL) :
							 STATUS_INVALID_DEVICE_REQUEST;
	}
	switch (code) {
	case VOLUME_EXTENTS: {
		const struct {
			u32 count, pad;
			u32 disk, pad2;
			s64 start, length;
		} e = { 1, 0, d->info.number, 0, of ? (s64)of->start : 0, (s64)(of ? of->length : d->info.bytes) };

		return whole(r, &e, sizeof(e), STATUS_INVALID_PARAMETER);
	}
	case VOLUME_IS_PARTITION: /* of one disk, as opposed to a set of several */
		return STATUS_SUCCESS;
	case VOLUME_FAILOVER_SET: { /* the disks that can only change to another computer together */
		const u32 set[] = { 1, d->info.number };

		return whole(r, set, sizeof(set), STATUS_INVALID_PARAMETER);
	}
	case VOLUME_GPT_ATTRIBUTES: {
		const u64 attributes = attributes_of(d, partition);

		return whole(r, &attributes, sizeof(attributes), STATUS_INVALID_PARAMETER);
	}
	default:
		return STATUS_INVALID_DEVICE_REQUEST;
	}
}

NTSTATUS gb_disk_control(const struct gb_disk_asked *asked, ACCESS_MASK granted, u32 code, const void *in, u32 in_bytes, void *out, u32 room,
			 u32 *told)
{
	struct reply r = { .out = out, .room = room };
	const struct disk *d;
	u32 partition = 0;
	NTSTATUS st;

	*told = 0;
	if (RIGHTS_OF(code) & ~granted)
		return STATUS_ACCESS_DENIED;
	st = volume_control(asked, code, &r);
	if (st == STATUS_NOT_SUPPORTED) {
		down_read(&disks_lock);
		d = asked->volume ? disk_of(asked->volume, &partition) : asked->disk < disk_count ? disks[asked->disk] : NULL;
		st = d ? disk_control(d, partition, asked->volume, code, in, in_bytes, &r) : STATUS_INVALID_DEVICE_REQUEST;
		up_read(&disks_lock);
	}
	*told = r.told;
	return st;
}

/* ---- The devices ---- */

/* A name for "Disk&Ven_...&Prod_...": without what cannot be in it */
static void as_id(char *out, size_t room, const char *from)
{
	size_t n = 0;

	for (; *from && n + 1 < room; from++)
		out[n++] = *from > ' ' && *from < 0x7f && *from != '\\' && *from != '#' && *from != '&' && *from != ',' ? *from : '_';
	out[n] = 0;
}

/*
 * \Device\VolMgrControl, where programs ask the volume manager about sets of several disks (dynamic disks). There are none, and
 * none can be made. But Windows' disk service (vds.exe) wants to talk to it before it shows any disk.
 */
static struct {
	PDRIVER_OBJECT driver;
	PDEVICE_OBJECT device;
} manager;

static NTSTATUS manager_answer(PIRP irp, NTSTATUS st, u32 bytes)
{
	irp->IoStatus.Status = st;
	irp->IoStatus.Information = bytes;
	gb_nt_complete_irp(irp);
	return st;
}

static NTSTATUS NTAPI manager_open_close(PDEVICE_OBJECT device, PIRP irp)
{
	return manager_answer(irp, STATUS_SUCCESS, 0);
}

static NTSTATUS NTAPI manager_refuse(PDEVICE_OBJECT device, PIRP irp)
{
	return manager_answer(irp, STATUS_INVALID_DEVICE_REQUEST, 0);
}

/* What it can do with sets of disks: three times yes or no. Windows 11 says yes, yes, no. */
#define MANAGER_ABILITIES       0x00760320U
#define MANAGER_ABILITIES_BYTES 3U

static NTSTATUS NTAPI manager_control(PDEVICE_OBJECT device, PIRP irp)
{
	const IO_STACK_LOCATION *at = irp->Tail.CurrentStackLocation;

	if (at->Parameters.DeviceIoControl.IoControlCode != MANAGER_ABILITIES)
		return manager_refuse(device, irp);
	if (at->Parameters.DeviceIoControl.OutputBufferLength < MANAGER_ABILITIES_BYTES || !irp->AssociatedIrp.SystemBuffer)
		return manager_answer(irp, STATUS_INVALID_PARAMETER, 0);
	memset(irp->AssociatedIrp.SystemBuffer, 0, MANAGER_ABILITIES_BYTES);
	return manager_answer(irp, STATUS_SUCCESS, MANAGER_ABILITIES_BYTES);
}

static void make_manager(void)
{
	WCHAR wide[32];
	UNICODE_STRING name = { .Buffer = wide };
	size_t i;

	manager.driver = kzalloc(sizeof(*manager.driver), GFP_KERNEL);
	if (!manager.driver)
		return;
	manager.driver->Type = 4; /* IO_TYPE_DRIVER */
	manager.driver->Size = sizeof(*manager.driver);
	for (i = 0; i < ARRAY_SIZE(manager.driver->MajorFunction); i++)
		manager.driver->MajorFunction[i] = (PVOID)manager_refuse;
	manager.driver->MajorFunction[IRP_MJ_CREATE] = (PVOID)manager_open_close;
	manager.driver->MajorFunction[IRP_MJ_CLEANUP] = (PVOID)manager_open_close;
	manager.driver->MajorFunction[IRP_MJ_CLOSE] = (PVOID)manager_open_close;
	manager.driver->MajorFunction[IRP_MJ_DEVICE_CONTROL] = (PVOID)manager_control;
	name.Length = (USHORT)(gb_ascii_to_utf16("\\Device\\VolMgrControl", wide, ARRAY_SIZE(wide)) * sizeof(WCHAR));
	name.MaximumLength = name.Length;
	if (NT_SUCCESS(gb_host_register_device(manager.driver, 0, &name, TYPE_OF_MANAGER, 0, 0, &manager.device)))
		manager.device->Flags &= ~DEVICE_INITIALIZING;
	else
		manager.device = NULL;
}

static void end_manager(void)
{
	if (manager.device)
		gb_host_unregister_device(manager.device);
	manager.device = NULL;
	kfree(manager.driver);
	manager.driver = NULL;
}

/* With disks_lock for writing */
static void make_disk(struct disk *d)
{
	const u32 n = d->info.number;
	char vendor[sizeof(d->info.vendor)], product[sizeof(d->info.product)], link[64];

	snprintf(d->nt_name, sizeof(d->nt_name), "\\Device\\Harddisk%u\\DR%u", n, n);
	as_id(vendor, sizeof(vendor), d->info.vendor[0] ? d->info.vendor : d->info.bus == BUS_NVME ? "NVMe" : "");
	as_id(product, sizeof(product), d->info.product);
	snprintf(d->id, sizeof(d->id), "%s\\Disk&Ven_%s&Prod_%s", d->info.bus == BUS_USB ? "USBSTOR" : "SCSI", vendor, product);
	snprintf(d->number, sizeof(d->number), "4&%x&0&%06x", jhash(d->info.serial, strlen(d->info.serial), n), n);
	d->own = (struct gb_devnode_own){
		.name = d->info.product, .id = d->id, .number = d->number, .class_name = "DiskDrive", .class_guid = class_disk,
		.maker = "(Standard disk drives)", .nt_name = d->nt_name, .interfaces = &disk_interface, .interface_count = 1,
	};
	d->device = gb_volume_disk_device(n);
	if (!d->device)
		return;
	if (!NT_SUCCESS(gb_devnode_make_own(d->device, &d->own))) {
		gb_host_unregister_device(d->device);
		d->device = NULL;
		return;
	}
	snprintf(link, sizeof(link), "\\Device\\Harddisk%u\\Partition0", n);
	gb_host_register_symlink(link, d->nt_name);
	snprintf(link, sizeof(link), "\\GLOBAL??\\PhysicalDrive%u", n);
	gb_host_register_symlink(link, d->nt_name);
}

/* Drive C: is a volume on its partition. */
static void make_volume(const struct disk *d)
{
	const struct gb_disk_partition *of = &d->partitions[d->info.drive_c - 1];
	char link[64];

	if (d->info.style == GB_DISK_GPT)
		snprintf(volume_node.number, sizeof(volume_node.number), "{%pUl}#%016llX", d->info.id, of->start);
	else
		snprintf(volume_node.number, sizeof(volume_node.number), "_??_%08x#%016llX", *(const u32 *)d->info.id, of->start);
	volume_node.own = (struct gb_devnode_own){
		.name = "Volume", .id = "STORAGE\\Volume", .number = volume_node.number, .class_name = "Volume", .class_guid = class_volume,
		.maker = "Microsoft", .nt_name = GB_VOLUME_PREFIX "1", .interfaces = &volume_interface, .interface_count = 1,
	};
	volume_node.device = gb_volume_device('C');
	if (volume_node.device && !NT_SUCCESS(gb_devnode_make_own(volume_node.device, &volume_node.own)))
		volume_node.device = NULL;
	snprintf(link, sizeof(link), "\\Device\\Harddisk%u\\Partition%u", d->info.number, d->info.drive_c);
	gb_host_register_symlink(link, GB_VOLUME_PREFIX "1");
}

/* The device of drive C: stays, it belongs to nt_volume.c. */
static void end_devices(void)
{
	char link[64];
	u32 i;

	if (volume_node.device)
		gb_devnode_forget_own(volume_node.device, &volume_node.own);
	volume_node.device = NULL;
	for (i = 0; i < disk_count; i++) {
		if (!disks[i]->device)
			continue;
		if (disks[i]->info.drive_c) {
			snprintf(link, sizeof(link), "\\Device\\Harddisk%u\\Partition%u", i, disks[i]->info.drive_c);
			gb_host_unregister_symlink(link);
		}
		snprintf(link, sizeof(link), "\\Device\\Harddisk%u\\Partition0", i);
		gb_host_unregister_symlink(link);
		snprintf(link, sizeof(link), "\\GLOBAL??\\PhysicalDrive%u", i);
		gb_host_unregister_symlink(link);
		gb_devnode_end_own(disks[i]->device, &disks[i]->own);
		disks[i]->device = NULL;
	}
}

void gb_disks_start(void)
{
	u32 i;

	down_write(&disks_lock);
	for (i = 0; i < disk_count && !started; i++) {
		make_disk(disks[i]);
		if (disks[i]->device && disks[i]->info.drive_c)
			make_volume(disks[i]);
	}
	if (!started)
		make_manager();
	started = true;
	up_write(&disks_lock);
}

void gb_disks_exit(void)
{
	down_write(&disks_lock);
	end_devices();
	end_manager();
	forget_disks();
	started = false;
	up_write(&disks_lock);
}
