// SPDX-License-Identifier: GPL-2.0-only
/*
 * Kernel File objects and I/O system services (docs/KERNEL.md, stage K7b).
 *
 * Registers the real Object Manager `File` type (`IoFileObjectType`) whose body
 * starts with the x64 Windows `_FILE_OBJECT` layout (0xD8 bytes), backed by
 * Linux VFS `struct file *`. Serves regular filesystem files and directories
 * for both Ring-0 drivers (`Zw*File`) and user-mode NT system calls (`Nt*File`),
 * and feeds real kernel `File` handles directly into `nt_section.c` for
 * file-backed sections.
 */
#include <linux/hashtable.h>
#include <linux/kernel.h>
#include <linux/sched/signal.h>
#include <linux/slab.h>
#include <linux/sort.h>
#include <linux/mutex.h>
#include <linux/string.h>
#include <linux/ctype.h>
#include <linux/nls.h>
#include <linux/fs.h>
#include <linux/hash.h>
#include <linux/file.h>
#include <linux/namei.h>
#include <linux/mount.h>
#include <linux/dcache.h>
#include <linux/limits.h>
#include <linux/fcntl.h>
#include <linux/stat.h>
#include <linux/statfs.h>
#include <linux/math64.h>
#include <linux/timekeeping.h>
#include <linux/version.h>
#include <linux/uaccess.h>
#include <linux/major.h>
#include <linux/mm.h>
#include <linux/pagemap.h>
#include <linux/sizes.h>
#include <linux/xattr.h>
#include <linux/falloc.h>
#include <linux/uio.h>

#include "nt_devfile.h"
#include "nt_file.h"
#include "nt_file_attrs.h"
#include "nt_image.h"
#include "nt_links.h"
#include "nt_folder_watch.h"
#include "nt_lock.h"
#include "nt_lookup.h"
#include "nt_nls.h"
#include "nt_pagefile.h"
#include "driver_host.h"
#include "nt_afd.h"
#include "nt_audio.h"
#include "nt_cmnotify.h"
#include "nt_dirindex.h"
#include "nt_rename.h"
#include "nt_condrv.h"
#include "nt_cm.h"

/* DeviceApi DevQuery hooks implemented in nt_cmnotify.c */
extern bool gb_devquery_is_path(const char *nt_path);
extern NTSTATUS gb_devquery_open(struct gb_file *f);
extern void gb_devquery_close(struct gb_file *f);
extern NTSTATUS gb_devquery_ioctl(struct gb_file *f, u32 ioctl, u64 in_ptr, u32 in_len,
				  u64 out_ptr, u32 out_len, HANDLE ev_h, u64 apc_ctx,
				  u64 iosb_ptr);
#include "nt_ob.h"
#include "nt_mountmgr.h"
#include "nt_volume.h"
#include "nt_se.h"
#include "nt_ke.h"
#include "nt_ps.h"
#include "nt_iocp.h"
#include "nt_exports.h"
#include "nt_icmp.h"
#include "nt_nsi.h"
#include "nt_pipe.h"
#include "nt_root.h"
#include "nt_services.h"
#include "nt_wow64.h"
#include "nt_caller.h"

/* ---- NT File ABI constants ---- */

#define GB_FILE_ALL_ACCESS            0x001F01FFU
#define GB_OBJ_INHERIT                0x00000002U

#define GB_FILE_SUPERSEDE             0U
#define GB_FILE_OPEN                  1U
#define GB_FILE_CREATE                2U
#define GB_FILE_OPEN_IF               3U
#define GB_FILE_OVERWRITE             4U
#define GB_FILE_OVERWRITE_IF          5U

#define GB_FILE_SUPERSEDED            0U
#define GB_FILE_OPENED                1U
#define GB_FILE_CREATED               2U
#define GB_FILE_OVERWRITTEN           3U
#define GB_FILE_EXISTS                4U

#define GB_FILE_DIRECTORY_FILE        0x00000001U
#define GB_FILE_WRITE_THROUGH         0x00000002U
#define GB_FILE_NO_INTERMEDIATE_BUFFERING 0x00000008U
#define GB_FILE_SYNCHRONOUS_IO_ALERT  0x00000010U
#define GB_FILE_SYNCHRONOUS_IO_NONALT 0x00000020U
#define GB_FILE_NON_DIRECTORY_FILE    0x00000040U
#define GB_FILE_DELETE_ON_CLOSE       0x00001000U
#define GB_FILE_OPEN_REPARSE_POINT    0x00200000U
/* FileModeInformation: write through, sequential, no buffering, synchronous */
#define GB_FILE_MODE_OPTIONS          0x0000003EU

#define GB_STATUS_NO_MORE_FILES       ((NTSTATUS)0x80000006L)
#define GB_STATUS_NO_SUCH_FILE        ((NTSTATUS)0xC000000FL)
#define GB_STATUS_END_OF_FILE         ((NTSTATUS)0xC0000011L)
#define GB_STATUS_OBJECT_PATH_NOT_FND ((NTSTATUS)0xC000003AL)
#define GB_STATUS_FILE_IS_A_DIRECTORY ((NTSTATUS)0xC00000BAL)
#define GB_STATUS_NOT_A_DIRECTORY     ((NTSTATUS)0xC0000103L)
#define GB_STATUS_BUFFER_OVERFLOW     ((NTSTATUS)0x80000005L)
#define GB_STATUS_NO_MORE_ENTRIES     ((NTSTATUS)0x8000001AL)
#define GB_STATUS_NOT_FOUND           ((NTSTATUS)0xC0000225L)
#define GB_STATUS_INVALID_DEV_REQ     ((NTSTATUS)0xC0000010L)
#define GB_STATUS_DISK_FULL           ((NTSTATUS)0xC000007FL)
#define GB_STATUS_INVALID_USER_BUFFER ((NTSTATUS)0xC00000E8L)
#define GB_STATUS_NOT_A_REPARSE_POINT ((NTSTATUS)0xC0000275L)
#define GB_STATUS_REPARSE_TAG_INVALID ((NTSTATUS)0xC0000276L)
#define GB_STATUS_REPARSE_TAG_MISMATCH ((NTSTATUS)0xC0000277L)
#define GB_STATUS_REPARSE_DATA_INVALID ((NTSTATUS)0xC0000278L)
#define GB_STATUS_REPARSE_NOT_HANDLED ((NTSTATUS)0xC0000279L)
#define GB_STATUS_LINKS_NOT_RESOLVED  ((NTSTATUS)0xC0000280L)
#define GB_STATUS_REPARSE_CONFLICT    ((NTSTATUS)0xC00002B2L)
#define GB_STATUS_DIRECTORY_NOT_EMPTY ((NTSTATUS)0xC0000101L)
#define GB_STATUS_WRITE_PROTECTED     ((NTSTATUS)0xC00000A2L)
#define GB_STATUS_NO_SUCH_RESERVE     ((NTSTATUS)0xC00004AEL)
#define GB_STATUS_NOT_SAME_DEVICE     ((NTSTATUS)0xC00000D4L)
#define GB_STATUS_USER_MAPPED_FILE    ((NTSTATUS)0xC0000243L)
#define GB_STATUS_TOO_MANY_FILES      ((NTSTATUS)0xC000011FL)
#define GB_STATUS_DEVICE_ERROR        ((NTSTATUS)0xC0000185L)
#define GB_STATUS_EA_LIST_INCONSISTENT ((NTSTATUS)0x80000014L)

#define GB_FILE_DEV_NONE              0U
#define GB_FILE_DEV_CMAPI             1U
#define GB_FILE_DEV_CMNOTIFY          2U
#define GB_FILE_DEV_AFD               3U
#define GB_FILE_DEV_AUDIO             4U
#define GB_FILE_DEV_MOUNTMGR          5U
#define GB_FILE_DEV_NPFS_DIR          6U
#define GB_FILE_DEV_NSI               7U
#define GB_FILE_DEV_DEVQUERY          8U
#define GB_FILE_DEV_CONDRV            9U
#define GB_FILE_DEV_SWDEVICE          10U
#define GB_FILE_DEV_PIPE              11U /* an end of a named pipe */
#define GB_FILE_DEV_PIPES             12U /* the device of all pipes or its folder */
#define GB_FILE_DEV_NULL              13U
#define GB_FILE_DEV_DRIVER            14U /* of a loaded driver, see nt_devfile.c */
#define GB_FILE_DEV_HOST              15U /* that Linux gave the program: a pipe, a terminal or a file */
/* FileIoCompletionNotificationInformation and its modes. The third, no event after fast I/O, is only kept. */
#define GB_INFO_NOTIFICATION          41U
#define GB_SKIP_PORT_ON_SUCCESS       1U /* FILE_SKIP_COMPLETION_PORT_ON_SUCCESS */
#define GB_SKIP_EVENT_ON_HANDLE       2U /* FILE_SKIP_SET_EVENT_ON_HANDLE */
#define GB_COMPLETION_MODES           7U
#define GB_AFD_PATH "\\Device\\Afd"
#define GB_MOUNTMGR_PATH "\\Device\\MountPointManager"
#define GB_NSI_PATH "\\Device\\Nsi"
#define GB_NULL_PATH "\\Device\\Null"

#define GB_CMNOTIFY_PATH "\\Device\\DeviceApi\\CMNotify"
#define GB_IOCTL_DEVAPI_GET_DEV_ID_LIST       0x00470803U
#define GB_IOCTL_DEVAPI_GET_IFACE_LIST        0x00470807U
#define GB_IOCTL_DEVAPI_ENUM_CLASSES          0x0047080BU
#define GB_IOCTL_DEVAPI_GET_OBJ_PROP_KEYS     0x0047080FU
#define GB_IOCTL_DEVAPI_GET_OBJ_PROP          0x00470813U
#define GB_IOCTL_DEVAPI_SET_OBJ_PROP          0x00470817U
#define GB_IOCTL_DEVAPI_GET_REG_PROP          0x0047081BU
#define GB_IOCTL_DEVAPI_GET_RELATED_DEV       0x00470823U
#define GB_IOCTL_DEVAPI_GET_DEV_STATUS        0x00470827U
#define GB_IOCTL_DEVAPI_GET_IFACE_ALIAS       0x0047083FU
#define GB_IOCTL_DEVAPI_VALIDATE_DEV_INST     0x00470843U
#define GB_IOCTL_DEVAPI_OPEN_IFACE_KEY        0x00470853U
#define GB_IOCTL_DEVAPI_OPEN_DEV_KEY          0x0047085BU
#define GB_IOCTL_DEVAPI_OPEN_CLASS_KEY        0x00470863U
#define GB_IOCTL_DEVAPI_OPEN_OBJ_KEY          0x0047086BU

/* Standard WDK storage / disk / volume / mountmgr device IOCTLs */
#define GB_IOCTL_DISK_GET_DRIVE_GEOMETRY      0x00070000U
#define GB_IOCTL_DISK_IS_WRITABLE             0x00070024U
#define GB_IOCTL_DISK_GET_PARTITION_INFO_EX   0x00070048U
#define GB_IOCTL_DISK_GET_DRIVE_LAYOUT_EX     0x00070050U
#define GB_IOCTL_DISK_GET_DRIVE_GEOMETRY_EX   0x000700A0U
#define GB_IOCTL_DISK_GET_PERFORMANCE_INFO    0x00070224U
#define GB_IOCTL_DISK_GET_LENGTH_INFO         0x0007405CU
#define GB_IOCTL_STORAGE_CHECK_VERIFY2        0x002D0800U
#define GB_IOCTL_STORAGE_GET_MEDIA_TYPES_EX   0x002D0C00U
#define GB_IOCTL_STORAGE_GET_DEVICE_NUMBER    0x002D1080U
#define GB_IOCTL_STORAGE_QUERY_PROPERTY       0x002D1400U
#define GB_IOCTL_VOLUME_GET_DISK_EXTENTS      0x00560000U
#define GB_IOCTL_MOUNTDEV_QUERY_DEVICE_NAME   0x004D0008U
#define GB_FSCTL_SET_REPARSE_POINT            0x000900A4U
#define GB_FSCTL_GET_REPARSE_POINT            0x000900A8U
#define GB_FSCTL_DELETE_REPARSE_POINT         0x000900ACU
#define GB_FSCTL_READ_FILE_USN_DATA           0x000900EBU
#define GB_FSCTL_WRITE_USN_CLOSE_RECORD       0x000900EFU
#define GB_MOUNTDEV_NAME_MIN                  4U /* sizeof(MOUNTDEV_NAME) */

POBJECT_TYPE gb_io_file_object_type;

/* Exact x64 Windows `_FILE_OBJECT` layout (0xD8 = 216 bytes) */
struct gb_nt_file_object {
	s16 type;                         /* 0x00: IO_TYPE_FILE (5) */
	s16 size;                         /* 0x02: sizeof(FILE_OBJECT) = 0xD8 */
	u32 _pad0;
	PVOID device_object;              /* 0x08 */
	PVOID vpb;                        /* 0x10 */
	PVOID fs_context;                 /* 0x18 */
	PVOID fs_context2;                /* 0x20 */
	PVOID section_object_pointer;     /* 0x28 */
	PVOID private_cache_map;          /* 0x30 */
	NTSTATUS final_status;            /* 0x38 */
	u32 _pad1;
	PVOID related_file_object;        /* 0x40 */
	u8 lock_operation;                /* 0x48 */
	u8 delete_pending;                /* 0x49 */
	u8 read_access;                   /* 0x4A */
	u8 write_access;                  /* 0x4B */
	u8 delete_access;                 /* 0x4C */
	u8 shared_read;                   /* 0x4D */
	u8 shared_write;                  /* 0x4E */
	u8 shared_delete;                 /* 0x4F */
	u32 flags;                        /* 0x50 */
	u32 _pad2;
	UNICODE_STRING file_name;         /* 0x58 (16 bytes) */
	s64 current_byte_offset;          /* 0x68 */
	u32 waiters;                      /* 0x70 */
	u32 busy;                         /* 0x74 */
	PVOID last_lock;                  /* 0x78 */
	KEVENT lock;                      /* 0x80 (24 bytes) */
	KEVENT event;                     /* 0x98 (24 bytes) */
	PVOID completion_context;         /* 0xB0 */
	u64 irp_list_lock;                /* 0xB8 */
	LIST_ENTRY irp_list;              /* 0xC0 (16 bytes) */
	PVOID file_object_extension;      /* 0xD0 */
};

_Static_assert(sizeof(struct gb_nt_file_object) == 0xD8, "x64 FILE_OBJECT size");

struct gb_dir_ent {
	char *name;
	u64 size;
	u64 ino;
	u64 created;
	u64 atime;
	u64 mtime;
	u64 changed;
	u32 attrs;
	u32 tag; /* of a reparse point */
	bool looked; /* only the name is known before */
};

struct gb_old_name {
	struct llist_node node;
	void *text;
};

struct gb_file {
	struct gb_nt_file_object fo;      /* MUST be at offset 0 for Ring-0 drivers */
	PDEVICE_OBJECT held_device;       /* independent of the driver-visible FILE_OBJECT */
	struct hlist_node driver_pin;     /* spans CREATE, all File references and final CLOSE */
	IO_SECURITY_CONTEXT device_security;
	struct gb_access_state *device_access; /* who opened it, for the driver's own checks */
	ULONG create_options;
	USHORT create_attributes, create_share;
	atomic_t cleanup_started;
	bool driver_opened;
	struct mutex io_lock;
	struct file *filp;
	const struct gb_volume *volume;   /* where the file is, or the volume itself; NULL for devices */
	char *nt_name;                    /* from the device on */
	WCHAR *nt_name_w;
	u32 granted_access;
	u32 mode;
	bool is_dir;
	bool is_volume;
	bool vol_is_raw_disk;
	u32 vol_disk_num;
	u32 vol_part_num;
	bool delete_on_close;
	bool delete_posix;                /* its name goes with this handle, whoever has it open */
	bool archived;                    /* written: the archive attribute is there */
	bool keep_written;                /* this handle does not change the time of writing */
	bool was_locked;                  /* a program locked a part of it by this handle */
	struct timespec64 written;        /* which then is this one */
	struct gb_share *share;           /* with the others that have the file open */
	struct list_head share_link;
	struct gb_folder_watch *watch;    /* of a folder whose changes a program waits for */
	struct llist_head old_names;      /* somebody may still be reading them */
	u8 share_access, share_mode;      /* GB_SHARE_* */
	bool sync_io;
	u8 dev_kind;                      /* GB_FILE_DEV_* for kernel-builtin devices */
	u8 completion_modes;              /* FileIoCompletionNotificationInformation flags */
	struct gb_afd *afd;
	struct gb_cmnotify *cmnotify;
	struct gb_audio_handle *audio;
	struct gb_condrv_handle *condrv;
	struct gb_pipe_end *pipe;
	PVOID iocp_obj;                   /* referenced kernel IoCompletion, or NULL */
	u64 iocp_key;
	struct {
		PVOID port;
		u64 key, uses;
	} completion;                     /* the same for drivers, IO_COMPLETION_CONTEXT */
	struct gb_dir_ent *dir_entries;
	size_t dir_count;
	size_t dir_cursor;
	bool dir_scanned;
};

static DEFINE_SPINLOCK(gb_file_port_lock); /* a file's completion port and its key */

/* A thread that reads from or writes to a file of Linux which can make it wait, like a terminal */
struct gb_host_wait {
	struct hlist_node of_thread; /* gb_host_waits */
	PETHREAD thread;
	struct task_struct *task;
	u64 iosb;
	bool cancelled;
};

static DEFINE_HASHTABLE(gb_host_waits, 5);
static DEFINE_SPINLOCK(gb_host_waits_lock);

struct gb_file_network_open_info_u {
	s64 creation_time;
	s64 last_access_time;
	s64 last_write_time;
	s64 change_time;
	s64 allocation_size;
	s64 end_of_file;
	u32 file_attributes;
	u32 _pad;
};

/* ---- Linux 6.x / 7.x portable VFS helpers ---- */

u64 gb_ts_to_filetime(struct timespec64 ts)
{
	if (ts.tv_sec < 0)
		return GB_EPOCH_DIFF_100NS;
	return GB_EPOCH_DIFF_100NS + (u64)ts.tv_sec * 10000000ULL + (u64)(ts.tv_nsec / 100);
}

/* Every folder in a folder is another link to it in Linux. For Windows a folder has only one. */
static u32 gb_inode_links(const struct inode *inode)
{
	return S_ISDIR(inode->i_mode) || !inode->i_nlink ? 1 : inode->i_nlink;
}

/* Remove a name from its folder. It may have been renamed or removed since @p was looked up. */
static int gb_vfs_remove_now(const struct path *p)
{
	struct inode *inode = d_inode(p->dentry); /* only compared after the removal */
	const bool is_dir = d_is_dir(p->dentry);
	struct dentry *parent;
	int err;

	err = mnt_want_write(p->mnt);
	if (err)
		return err;
	/* Linux empties an entry that only one holds, and that one can be the open file */
	dget(p->dentry);
	parent = dget_parent(p->dentry);
	inode_lock_nested(d_inode(parent), I_MUTEX_PARENT);
	if (p->dentry->d_parent != parent || d_unhashed(p->dentry) || d_is_negative(p->dentry)) {
		err = -ENOENT;
	} else if (d_is_dir(p->dentry)) {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(7, 0, 0)
		err = vfs_rmdir(mnt_idmap(p->mnt), d_inode(parent), p->dentry, NULL);
#else
		err = vfs_rmdir(mnt_idmap(p->mnt), d_inode(parent), p->dentry);
#endif
	} else {
		err = vfs_unlink(mnt_idmap(p->mnt), d_inode(parent), p->dentry, NULL);
	}
	inode_unlock(d_inode(parent));
	dput(parent);
	dput(p->dentry);
	mnt_drop_write(p->mnt);
	if (!err && is_dir)
		gb_folder_removed(inode);
	return err;
}

int gb_vfs_truncate(const struct path *file, loff_t size)
{
	int err = 0;

	gb_on_drive_of(file)
		err = vfs_truncate(file, size);
	return err;
}

static int gb_vfs_remove(const struct path *p)
{
	int err = 0;

	gb_on_drive_of(p)
		err = gb_vfs_remove_now(p);
	return err;
}

void gb_file_unlink(const char *linux_path)
{
	struct path p;

	if (kern_path(linux_path, 0, &p))
		return;
	(void)gb_vfs_remove(&p);
	path_put(&p);
}

struct gb_storage_dev_info {
	u32 disk_num;
	u32 part_num;
	bool is_raw_disk;
};

static bool gb_file_parse_u32_exact(const char *s, u32 *out)
{
	u64 val = 0;

	if (!s || !isdigit((unsigned char)s[0]))
		return false;
	while (*s) {
		if (!isdigit((unsigned char)*s))
			return false;
		val = val * 10ULL + (u64)(*s - '0');
		if (val > U32_MAX)
			return false;
		s++;
	}
	if (out)
		*out = (u32)val;
	return true;
}

/*
 * Strip standard Windows NT \??\GLOBALROOT (and \Global??\GLOBALROOT,
 * \DosDevices\GLOBALROOT, \\?\GLOBALROOT) symlink prefixes that map to "\".
 */
static const char *gb_file_strip_globalroot(const char *p)
{
	const char *s = p;

	if (!p)
		return p;
	if (!strncasecmp(s, "\\??\\", 4) || !strncasecmp(s, "\\\\?\\", 4))
		s += 4;
	else if (!strncasecmp(s, "\\Global??\\", 10))
		s += 10;
	else if (!strncasecmp(s, "\\DosDevices\\", 12))
		s += 12;
	else
		return p;
	if (!strncasecmp(s, "GLOBALROOT", 10)) {
		if (s[10] == '\\')
			return s + 10;
		if (s[10] == '\0')
			return "\\";
	}
	return p;
}

/* Names of whole disks and of partitions by their number. Volumes are the tops of drives, see nt_lookup.c. */
static bool gb_file_parse_storage_device_path(HANDLE root_h, const char *nt_path,
					      struct gb_storage_dev_info *info)
{
	static const char * const prefixes[] = { "\\??\\", "\\\\?\\", "\\DosDevices\\", "\\Global??\\" };
	const char *p = gb_file_strip_globalroot(nt_path), *slash;
	bool has_dos_prefix = false;
	char number[16];
	size_t i;

	if (root_h || !p || !p[0])
		return false;
	for (i = 0; i < ARRAY_SIZE(prefixes) && !has_dos_prefix; i++) {
		has_dos_prefix = !strncasecmp(p, prefixes[i], strlen(prefixes[i]));
		if (has_dos_prefix)
			p += strlen(prefixes[i]);
	}
	*info = (struct gb_storage_dev_info){ .is_raw_disk = true };
	if (has_dos_prefix)
		return !strncasecmp(p, "PhysicalDrive", 13) && gb_file_parse_u32_exact(p + 13, &info->disk_num);

	/* \Device\Harddisk<N>\DR<M> and ...\Partition<M> */
	if (strncasecmp(p, "\\Device\\Harddisk", 16))
		return false;
	p += 16;
	slash = strchr(p, '\\');
	if (!slash || slash - p >= sizeof(number))
		return false;
	memcpy(number, p, slash - p);
	number[slash - p] = '\0';
	if (!gb_file_parse_u32_exact(number, &info->disk_num))
		return false;
	if (!strncasecmp(slash + 1, "DR", 2))
		return gb_file_parse_u32_exact(slash + 3, &info->part_num);
	if (strncasecmp(slash + 1, "Partition", 9) || !gb_file_parse_u32_exact(slash + 10, &info->part_num))
		return false;
	info->is_raw_disk = !info->part_num;
	return true;
}

/* The place that a request names: a full name, or one in the open folder @root. For other devices STATUS_NOT_SUPPORTED */
static NTSTATUS gb_file_any_place(HANDLE root, const char *name, enum gb_place_kind kind, struct gb_place *place)
{
	struct gb_place_start start;
	const struct gb_file *f;
	PVOID obj;
	NTSTATUS st;

	memset(place, 0, sizeof(*place));
	if (!root)
		return gb_place_find(NULL, name, kind, place);
	st = gb_ob_reference_by_handle(root, gb_io_file_object_type, &obj, NULL);
	if (!NT_SUCCESS(st))
		return st;
	f = obj;
	if (f->volume && f->filp) {
		start = (struct gb_place_start){ .folder = &f->filp->f_path, .nt_name = READ_ONCE(f->nt_name) };
		st = gb_place_find(&start, name, kind, place);
	} else {
		st = STATUS_NOT_SUPPORTED;
	}
	gb_ob_dereference(obj);
	return st;
}

static NTSTATUS gb_file_place(HANDLE root, const char *name, enum gb_place_kind kind, struct gb_place *place)
{
	const NTSTATUS st = gb_file_any_place(root, name, kind, place);

	return st == STATUS_NOT_SUPPORTED ? STATUS_OBJECT_NAME_NOT_FOUND : st;
}

struct file *gb_file_open_for_kernel(const char *nt_path)
{
	struct gb_place place;
	struct file *f;

	if (!NT_SUCCESS(gb_file_place(NULL, nt_path, GB_PLACE_ANY, &place)))
		return ERR_PTR(-ENOENT);
	f = place.file.dentry ? gb_place_open(&place, O_RDONLY, 0) : ERR_PTR(-ENOENT);
	gb_place_put(&place);
	return f;
}

NTSTATUS gb_file_linux_path(HANDLE root_h, const char *nt_path, char *out, size_t cap)
{
	char *buf = kmalloc(PATH_MAX, GFP_KERNEL);
	const char *name = ERR_PTR(-ENOMEM);
	struct gb_place place;
	NTSTATUS st;
	bool fits;

	if (!buf)
		return STATUS_NO_MEMORY;
	st = gb_file_place(root_h, nt_path, GB_PLACE_ANY, &place);
	if (!NT_SUCCESS(st))
		goto out;
	gb_with_real_root()
		name = d_path(place.file.dentry ? &place.file : &place.folder, buf, PATH_MAX);
	if (IS_ERR(name))
		fits = false;
	else if (place.file.dentry)
		fits = strscpy(out, name, cap) >= 0;
	else
		fits = snprintf(out, cap, "%s/%s", name, place.name) < cap;
	if (!fits)
		st = STATUS_NAME_TOO_LONG;
	gb_place_put(&place);
out:
	kfree(buf);
	return st;
}

/* What an error of Linux about a file is for Windows */
static NTSTATUS gb_file_errno(int err)
{
	switch (err) {
	case 0:
		return STATUS_SUCCESS;
	case -ENOSPC:
	case -EDQUOT:
	case -E2BIG: /* no room for another attribute */
	case -ERANGE:
		return GB_STATUS_DISK_FULL;
	case -EFBIG:
	case -EINVAL:
		return STATUS_INVALID_PARAMETER;
	case -ENOMEM:
		return STATUS_NO_MEMORY;
	case -EROFS:
		return GB_STATUS_WRITE_PROTECTED;
	case -EXDEV:
		return GB_STATUS_NOT_SAME_DEVICE;
	case -EEXIST:
		return STATUS_OBJECT_NAME_COLLISION;
	case -ENOENT:
		return STATUS_OBJECT_NAME_NOT_FOUND;
	case -ENOTEMPTY:
		return GB_STATUS_DIRECTORY_NOT_EMPTY;
	case -ENAMETOOLONG:
		return STATUS_OBJECT_NAME_INVALID;
	case -EISDIR:
		return GB_STATUS_FILE_IS_A_DIRECTORY;
	case -ENOTDIR:
		return GB_STATUS_NOT_A_DIRECTORY;
	case -EOPNOTSUPP:
		return GB_STATUS_INVALID_DEV_REQ; /* FAT and the like: no reparse points there either */
	case -ETXTBSY:
		return STATUS_SHARING_VIOLATION;
	case -EMFILE:
	case -ENFILE:
		return GB_STATUS_TOO_MANY_FILES;
	case -EIO:
		return GB_STATUS_DEVICE_ERROR;
	default:
		return STATUS_ACCESS_DENIED;
	}
}

/* ---- NPFS (\Device\NamedPipe\...) virtual directory namespace ---- */

struct gb_npfs_dir_ent {
	struct list_head node;
	char *norm_path; /* lowercase "\device\namedpipe\..." without trailing '\' */
};

static DEFINE_MUTEX(gb_npfs_dir_lock);
static LIST_HEAD(gb_npfs_dirs);

static const char *gb_npfs_strip_prefix(const char *p)
{
	if (!p)
		return NULL;
	if (!strncasecmp(p, "\\Device\\NamedPipe\\", 18))
		return p + 18;
	if (!strncasecmp(p, "\\??\\PIPE\\", 9))
		return p + 9;
	if (!strncasecmp(p, "\\Global??\\PIPE\\", 15))
		return p + 15;
	if (!strncasecmp(p, "\\DosDevices\\PIPE\\", 17))
		return p + 17;
	if (!strncasecmp(p, "\\\\.\\PIPE\\", 9))
		return p + 9;
	return NULL;
}

static bool gb_npfs_is_session_dir_subpath(const char *sub)
{
	const char *p, *slash;

	if (!sub || !sub[0])
		return false;
	if (strcasecmp(sub, "Sessions") == 0)
		return true;
	if (strncasecmp(sub, "Sessions\\", 9) != 0)
		return false;
	p = sub + 9;
	if (!isdigit((unsigned char)p[0]))
		return false;
	while (isdigit((unsigned char)*p))
		p++;
	if (*p == '\0')
		return true; /* Sessions\<sid> */
	if (*p != '\\')
		return false;
	p++;
	if (strcasecmp(p, "AppContainerNamedObjects") == 0)
		return true; /* Sessions\<sid>\AppContainerNamedObjects */
	if (strncasecmp(p, "AppContainerNamedObjects\\", 25) != 0)
		return false;
	p += 25;
	if (!p[0])
		return false;
	/* Single AppContainer SID leaf (deeper paths are actual pipe endpoints) */
	slash = strchr(p, '\\');
	return slash == NULL;
}

static bool gb_npfs_normalize_dir_path(HANDLE root_h, const char *nt_raw,
				       bool want_dir, bool want_nondir,
				       char *out_norm, size_t out_norm_sz,
				       char *out_nt, size_t out_nt_sz)
{
	char sub_buf[GLASSBONE_MAX_WIN_PATH];
	size_t len, i;

	if (!nt_raw || want_nondir)
		return false;

	if (root_h != NULL) {
		PVOID obj = NULL;
		struct gb_file *rf;
		const char *parent_sub, *rel = nt_raw;

		if (!NT_SUCCESS(gb_ob_reference_by_handle(root_h, gb_io_file_object_type,
							  &obj, NULL)))
			return false;
		rf = obj;
		if (rf->dev_kind != GB_FILE_DEV_NPFS_DIR || !rf->nt_name) {
			gb_ob_dereference(obj);
			return false;
		}
		parent_sub = gb_npfs_strip_prefix(rf->nt_name);
		if (!parent_sub || !parent_sub[0]) {
			gb_ob_dereference(obj);
			return false;
		}
		while (*rel == '\\' || *rel == '/')
			rel++;
		if (*rel)
			snprintf(sub_buf, sizeof(sub_buf), "%s\\%s", parent_sub, rel);
		else
			strscpy(sub_buf, parent_sub, sizeof(sub_buf));
		gb_ob_dereference(obj);
	} else {
		const char *sub = gb_npfs_strip_prefix(nt_raw);

		if (!sub)
			return false;
		while (*sub == '\\' || *sub == '/')
			sub++;
		strscpy(sub_buf, sub, sizeof(sub_buf));
	}

	for (i = 0; sub_buf[i]; i++) {
		if (sub_buf[i] == '/')
			sub_buf[i] = '\\';
	}
	len = strlen(sub_buf);
	while (len > 0 && sub_buf[len - 1] == '\\')
		sub_buf[--len] = '\0';
	/* Never intercept bare \Device\NamedPipe root (handled for pipe IPC/FSCTL_PIPE_WAIT). */
	if (len == 0)
		return false;
	if (!want_dir && !gb_npfs_is_session_dir_subpath(sub_buf))
		return false;

	snprintf(out_nt, out_nt_sz, "\\Device\\NamedPipe\\%s", sub_buf);
	snprintf(out_norm, out_norm_sz, "\\device\\namedpipe\\%s", sub_buf);
	for (i = 0; out_norm[i]; i++)
		out_norm[i] = (char)tolower((unsigned char)out_norm[i]);
	return true;
}

static NTSTATUS gb_npfs_dir_open_or_create(const char *norm_path, ULONG create_disp,
					   u64 *out_info)
{
	struct gb_npfs_dir_ent *e;
	bool existed = false;

	mutex_lock(&gb_npfs_dir_lock);
	list_for_each_entry(e, &gb_npfs_dirs, node) {
		if (strcmp(e->norm_path, norm_path) == 0) {
			existed = true;
			break;
		}
	}
	if (existed) {
		mutex_unlock(&gb_npfs_dir_lock);
		if (create_disp == GB_FILE_CREATE)
			return STATUS_OBJECT_NAME_COLLISION;
		if (out_info) {
			if (create_disp == GB_FILE_SUPERSEDE)
				*out_info = GB_FILE_SUPERSEDED;
			else if (create_disp == GB_FILE_OVERWRITE ||
				 create_disp == GB_FILE_OVERWRITE_IF)
				*out_info = GB_FILE_OVERWRITTEN;
			else
				*out_info = GB_FILE_OPENED;
		}
		return STATUS_SUCCESS;
	}
	if (create_disp == GB_FILE_OPEN || create_disp == GB_FILE_OVERWRITE) {
		mutex_unlock(&gb_npfs_dir_lock);
		return STATUS_OBJECT_NAME_NOT_FOUND;
	}
	e = kzalloc(sizeof(*e), GFP_KERNEL);
	if (!e) {
		mutex_unlock(&gb_npfs_dir_lock);
		return STATUS_NO_MEMORY;
	}
	e->norm_path = kstrdup(norm_path, GFP_KERNEL);
	if (!e->norm_path) {
		kfree(e);
		mutex_unlock(&gb_npfs_dir_lock);
		return STATUS_NO_MEMORY;
	}
	list_add_tail(&e->node, &gb_npfs_dirs);
	mutex_unlock(&gb_npfs_dir_lock);
	if (out_info)
		*out_info = GB_FILE_CREATED;
	return STATUS_SUCCESS;
}

static void gb_npfs_dir_remove_nt(const char *nt_name)
{
	char norm[GLASSBONE_MAX_WIN_PATH];
	struct gb_npfs_dir_ent *e, *tmp;
	size_t i;

	if (!nt_name || !nt_name[0])
		return;
	strscpy(norm, nt_name, sizeof(norm));
	for (i = 0; norm[i]; i++)
		norm[i] = (char)tolower((unsigned char)norm[i]);
	mutex_lock(&gb_npfs_dir_lock);
	list_for_each_entry_safe(e, tmp, &gb_npfs_dirs, node) {
		if (strcmp(e->norm_path, norm) == 0) {
			list_del(&e->node);
			kfree(e->norm_path);
			kfree(e);
			break;
		}
	}
	mutex_unlock(&gb_npfs_dir_lock);
}

static void gb_npfs_dir_cleanup_all(void)
{
	struct gb_npfs_dir_ent *e, *tmp;

	mutex_lock(&gb_npfs_dir_lock);
	list_for_each_entry_safe(e, tmp, &gb_npfs_dirs, node) {
		list_del(&e->node);
		kfree(e->norm_path);
		kfree(e);
	}
	mutex_unlock(&gb_npfs_dir_lock);
}

/* ---- Object Manager Close / Delete ---- */

static void gb_file_free_dir_cache(struct gb_file *f)
{
	size_t i;

	if (f->dir_entries) {
		for (i = 0; i < f->dir_count; i++)
			kfree(f->dir_entries[i].name);
		kvfree(f->dir_entries);
		f->dir_entries = NULL;
	}
	f->dir_count = 0;
	f->dir_cursor = 0;
	f->dir_scanned = false;
}

/* ---- Share modes ---- */

/*
 * One record for each file or folder that somebody has open: who reads, writes and deletes, and what
 * they let others do (the rule of IoCheckShareAccess; samples/file_services checks it like Windows
 * 11 does, pair by pair). It also holds a deletion back until the last open is gone.
 */
#define GB_SHARE_READ      1U /* the bits of FILE_SHARE_*, for the access as well */
#define GB_SHARE_WRITE     2U
#define GB_SHARE_DELETE    4U
#define GB_SHARE_ALL       7U
#define GB_SHARE_HASH_BITS 10

#define GB_ACCESS_READS    0xA0000021U /* GENERIC_READ, GENERIC_EXECUTE, READ_DATA, EXECUTE */
#define GB_ACCESS_WRITES   0x40000006U /* GENERIC_WRITE, WRITE_DATA, APPEND_DATA */
#define GB_ACCESS_WRITES_DATA 0x40000002U /* the same without APPEND_DATA */
#define GB_ACCESS_DELETES  0x00010000U
#define GB_ACCESS_ALL      0x10000000U
#define GB_ACCESS_MAXIMUM  0x02000000U

struct gb_share {
	struct hlist_node node;
	const struct inode *inode; /* held by the open files */
	struct list_head members;  /* these; gb_file.share_link */
	u32 files;                 /* all opens */
	u32 opens;                 /* those that read, write or delete */
	u32 readers, writers, deleters;
	u32 share_read, share_write, share_delete;
	struct path doomed;        /* its name, if that goes with the last open */
};

static DEFINE_MUTEX(gb_share_lock);
static DEFINE_HASHTABLE(gb_shares, GB_SHARE_HASH_BITS);

static struct gb_share *gb_share_find(const struct inode *inode)
{
	struct gb_share *s;

	hash_for_each_possible(gb_shares, s, node, (unsigned long)inode)
		if (s->inode == inode)
			return s;
	return NULL;
}

static u8 gb_share_access(ACCESS_MASK desired, const struct path *file)
{
	u8 want = 0;

	if (desired & GB_ACCESS_ALL)
		return GB_SHARE_ALL;
	if (desired & GB_ACCESS_MAXIMUM) /* the files of Windows belong to nobody who could ask here */
		want = gb_path_is_in_windows(file) ? GB_SHARE_READ : GB_SHARE_ALL;
	if (desired & GB_ACCESS_READS)
		want |= GB_SHARE_READ;
	if (desired & GB_ACCESS_WRITES)
		want |= GB_SHARE_WRITE;
	if (desired & GB_ACCESS_DELETES)
		want |= GB_SHARE_DELETE;
	return want;
}

static NTSTATUS gb_share_check_locked(const struct gb_share *s, u8 want, u8 mode)
{
	if (!s)
		return STATUS_SUCCESS;
	if (s->doomed.dentry)
		return STATUS_DELETE_PENDING;
	if (!want || !s->opens)
		return STATUS_SUCCESS;
	if (((want & GB_SHARE_READ) && s->share_read < s->opens) ||
	    ((want & GB_SHARE_WRITE) && s->share_write < s->opens) ||
	    ((want & GB_SHARE_DELETE) && s->share_delete < s->opens) ||
	    (s->readers && !(mode & GB_SHARE_READ)) || (s->writers && !(mode & GB_SHARE_WRITE)) ||
	    (s->deleters && !(mode & GB_SHARE_DELETE)))
		return STATUS_SHARING_VIOLATION;
	return STATUS_SUCCESS;
}

static NTSTATUS gb_share_check(const struct inode *inode, u8 want, u8 mode)
{
	NTSTATUS st;

	mutex_lock(&gb_share_lock);
	st = gb_share_check_locked(gb_share_find(inode), want, mode);
	mutex_unlock(&gb_share_lock);
	return st;
}

static void gb_share_count(struct gb_share *s, u8 want, u8 mode, int by)
{
	s->files += by;
	if (!want)
		return;
	s->opens += by;
	s->readers += want & GB_SHARE_READ ? by : 0;
	s->writers += want & GB_SHARE_WRITE ? by : 0;
	s->deleters += want & GB_SHARE_DELETE ? by : 0;
	s->share_read += mode & GB_SHARE_READ ? by : 0;
	s->share_write += mode & GB_SHARE_WRITE ? by : 0;
	s->share_delete += mode & GB_SHARE_DELETE ? by : 0;
}

/* Counts an open file, when the others allow it. */
static NTSTATUS gb_share_join(struct gb_file *f, u8 want, u8 mode)
{
	struct inode *inode = file_inode(f->filp);
	struct gb_share *fresh = kzalloc(sizeof(*fresh), GFP_KERNEL);
	struct gb_share *s;
	NTSTATUS st;

	if (!fresh)
		return STATUS_NO_MEMORY;
	mutex_lock(&gb_share_lock);
	s = gb_share_find(inode);
	st = gb_share_check_locked(s, want, mode);
	if (!st) {
		if (!s) {
			s = fresh;
			fresh = NULL;
			s->inode = inode;
			INIT_LIST_HEAD(&s->members);
			hash_add(gb_shares, &s->node, (unsigned long)inode);
		}
		gb_share_count(s, want, mode, 1);
		list_add_tail(&f->share_link, &s->members);
		f->share = s;
		f->share_access = want;
		f->share_mode = mode;
	}
	mutex_unlock(&gb_share_lock);
	kfree(fresh);
	return st;
}

/* The last handle is closed. @gone is the file's name if it goes now, for the caller to put. */
static void gb_share_leave(struct gb_file *f, bool doom, struct path *gone)
{
	struct gb_share *s = f->share;

	memset(gone, 0, sizeof(*gone));
	if (!s)
		return;
	mutex_lock(&gb_share_lock);
	f->share = NULL;
	list_del(&f->share_link);
	gb_share_count(s, f->share_access, f->share_mode, -1);
	if (doom && !s->doomed.dentry) {
		s->doomed = f->filp->f_path;
		path_get(&s->doomed);
	}
	if (!s->files) {
		hash_del(&s->node);
		*gone = s->doomed;
		kfree(s);
	}
	mutex_unlock(&gb_share_lock);
}

/*
 * What to say to somebody who opens a file that runs (samples/section_image). It cannot be written to, replaced or
 * deleted. That it can be opened to append to it is so on Windows, too.
 */
static NTSTATUS gb_file_check_running(const struct inode *inode, ACCESS_MASK desired, ULONG disposition, ULONG options)
{
	const bool replace = disposition == GB_FILE_OVERWRITE || disposition == GB_FILE_OVERWRITE_IF;
	const bool supersede = disposition == GB_FILE_SUPERSEDE, gone = options & GB_FILE_DELETE_ON_CLOSE;
	const bool write = desired & (GB_ACCESS_WRITES_DATA | GB_ACCESS_ALL | GB_ACCESS_MAXIMUM);

	if (!S_ISREG(inode->i_mode) || !(write || replace || supersede || gone) || !gb_image_runs(inode))
		return STATUS_SUCCESS;
	if (write || replace)
		return STATUS_SHARING_VIOLATION;
	return supersede ? GB_STATUS_USER_MAPPED_FILE : STATUS_CANNOT_DELETE;
}

static bool gb_file_on_volume(const struct gb_file *f)
{
	return f->volume && f->filp && !f->is_volume;
}

/* FileDispositionInformation: from now on nobody opens it, or it stays after all. */
static NTSTATUS gb_share_doom(struct gb_file *f, bool doom)
{
	struct path entry = {};

	if (doom && gb_file_on_volume(f)) {
		entry = f->filp->f_path;
		path_get(&entry);
	}
	mutex_lock(&gb_share_lock);
	if (f->share)
		swap(f->share->doomed, entry);
	mutex_unlock(&gb_share_lock);
	if (entry.dentry)
		path_put(&entry);
	return STATUS_SUCCESS;
}

static bool gb_share_is_doomed(const struct gb_file *f)
{
	bool doomed;

	mutex_lock(&gb_share_lock);
	doomed = f->share && f->share->doomed.dentry;
	mutex_unlock(&gb_share_lock);
	return doomed;
}

/* The file's last handle is gone: it leaves the others alone, and its name may go with it. */
static void gb_file_leave(struct gb_file *f)
{
	const bool remove = f->delete_on_close && gb_file_on_volume(f);
	const bool now = remove && (f->delete_posix || !f->share);
	struct path gone;

	gb_share_leave(f, remove && !now, &gone);
	if (now)
		(void)gb_vfs_remove(&f->filp->f_path);
	if (gone.dentry) {
		(void)gb_vfs_remove(&gone);
		path_put(&gone);
	}
}

static void gb_parked_requests_sweep(void);

static void gb_file_close(PEPROCESS proc, PVOID obj, ULONG handle_count)
{
	struct gb_file *f = obj;

	(void)proc;
	if (handle_count <= 1) {
		if (READ_ONCE(f->was_locked))
			gb_unlock_all(f, NULL);
		gb_folder_watch_close(xchg(&f->watch, NULL));
		if (f->dev_kind == GB_FILE_DEV_NSI)
			gb_nsi_close(f);
		if (f->dev_kind == GB_FILE_DEV_DRIVER)
			gb_nt_device_file_cleanup(f);
		gb_afd_close(f->afd);
		gb_cmnotify_close(f->cmnotify);
		if (f->dev_kind == GB_FILE_DEV_DEVQUERY)
			gb_devquery_close(f);
		if (f->dev_kind == GB_FILE_DEV_SWDEVICE)
			gb_swdevice_close(f);
		if (f->condrv)
			gb_condrv_close(f->condrv);
		if (f->pipe)
			gb_pipe_close(f->pipe);
		if (f->audio) {
			gb_audio_close(f->audio);
			f->audio = NULL;
		}
	}
	if (handle_count <= 1)
		gb_file_leave(f);
	if (handle_count <= 1 && f->delete_on_close &&
	    f->dev_kind == GB_FILE_DEV_NPFS_DIR && f->nt_name)
		gb_npfs_dir_remove_nt(f->nt_name);
	gb_parked_requests_sweep();
}

static void gb_file_delete(PVOID obj)
{
	struct gb_file *f = obj;
	struct gb_old_name *old, *next;
	struct path gone;

	llist_for_each_entry_safe(old, next, llist_del_all(&f->old_names), node) {
		kfree(old->text);
		kfree(old);
	}
	if (f->held_device) {
		gb_ob_dereference(f->held_device);
		gb_host_release_request(&f->driver_pin);
	}
	if (f->was_locked) /* while the last handle was being closed */
		gb_unlock_all(f, NULL);
	gb_folder_watch_close(f->watch);
	gb_file_free_dir_cache(f);
	gb_share_leave(f, false, &gone); /* it never got a handle */
	if (gone.dentry)
		path_put(&gone);
	gb_afd_free(f->afd);
	gb_cmnotify_free(f->cmnotify);
	if (f->dev_kind == GB_FILE_DEV_DEVQUERY)
		gb_devquery_close(f);
	if (f->dev_kind == GB_FILE_DEV_SWDEVICE)
		gb_swdevice_close(f);
	if (f->condrv) {
		gb_condrv_free(f->condrv);
		f->condrv = NULL;
	}
	if (f->pipe) {
		gb_pipe_free(f->pipe);
		f->pipe = NULL;
	}
	if (f->audio) {
		gb_audio_close(f->audio);
		f->audio = NULL;
	}
	if (f->iocp_obj) {
		gb_ob_dereference(f->iocp_obj);
		f->iocp_obj = NULL;
	}
	if (f->filp) {
		filp_close(f->filp, NULL);
		f->filp = NULL;
	}
	if (f->device_access) {
		gb_se_end_access(f->device_access);
		kfree(f->device_access);
		f->device_access = NULL;
	}
	kfree(f->nt_name);
	kfree(f->nt_name_w);
}

void gb_file_prepare_create(PVOID file, PIO_STACK_LOCATION stack)
{
	struct gb_file *f = file;

	stack->Parameters.Create.SecurityContext = &f->device_security;
	stack->Parameters.Create.Options = f->create_options;
	stack->Parameters.Create.FileAttributes = f->create_attributes;
	stack->Parameters.Create.ShareAccess = f->create_share;
}

bool gb_file_begin_cleanup(PVOID file)
{
	struct gb_file *f = file;

	return f->driver_opened && !atomic_xchg(&f->cleanup_started, 1);
}

bool gb_file_cleanup_started(PVOID file)
{
	struct gb_file *f = file;

	return atomic_read(&f->cleanup_started) != 0;
}

void gb_file_device_opened(PVOID file)
{
	((struct gb_file *)file)->driver_opened = true;
}

/* Borrowed while the caller holds a File reference. */
PDEVICE_OBJECT gb_file_open_device(PVOID file)
{
	struct gb_file *f = file;

	return f->driver_opened ? f->held_device : NULL;
}

NTSTATUS gb_file_new_device(PDEVICE_OBJECT device, const char *name, ACCESS_MASK access,
			    ULONG share, ULONG options, ULONG disposition, ULONG attrs, PVOID *out)
{
	struct gb_file *f;
	PVOID obj;
	NTSTATUS st;

	if (!out || !device || gb_ob_type_of(device) != gb_ob_device_type)
		return STATUS_INVALID_PARAMETER;
	*out = NULL;
	st = gb_ob_create_object(gb_io_file_object_type, NULL, GB_OBJ_KERNEL_HANDLE, NULL,
				 sizeof(*f), &obj);
	if (!NT_SUCCESS(st))
		return st;
	f = obj;
	mutex_init(&f->io_lock);
	f->nt_name = kstrdup(name, GFP_KERNEL);
	if (!f->nt_name) {
		gb_ob_dereference(obj);
		return STATUS_INSUFFICIENT_RESOURCES;
	}
	gb_ob_reference(device);
	f->held_device = device;
	if (!gb_host_claim_request(device, &f->driver_pin)) {
		gb_ob_dereference(obj);
		return STATUS_NO_SUCH_DEVICE;
	}
	gb_ob_on_last_release(obj, gb_nt_last_device_file_reference);
	f->dev_kind = GB_FILE_DEV_DRIVER;
	f->fo.device_object = device;
	f->fo.type = 5;
	f->fo.size = sizeof(f->fo);
	f->granted_access = gb_ob_map_object_access(obj, access);
	f->device_access = kzalloc(sizeof(*f->device_access), GFP_KERNEL);
	st = f->device_access ? gb_se_begin_access(f->device_access, f->granted_access, 0) : STATUS_INSUFFICIENT_RESOURCES;
	if (!NT_SUCCESS(st)) {
		gb_ob_dereference(obj);
		return st;
	}
	f->device_access->previously_granted_access = f->granted_access;
	f->device_access->remaining_desired_access = 0;
	f->device_security.AccessState = f->device_access;
	f->device_security.DesiredAccess = f->granted_access;
	f->device_security.FullCreateOptions = options;
	f->create_options = (disposition << 24) | (options & 0xffffffU);
	f->create_attributes = (USHORT)attrs;
	f->create_share = (USHORT)share;
	f->fo.read_access = !!(f->granted_access & (1U | 0x20U));
	f->fo.write_access = !!(f->granted_access & (2U | 4U));
	f->fo.delete_access = !!(f->granted_access & 0x10000U);
	f->fo.shared_read = !!(share & 1U);
	f->fo.shared_write = !!(share & 2U);
	f->fo.shared_delete = !!(share & 4U);
	f->sync_io = !!(options & (GB_FILE_SYNCHRONOUS_IO_ALERT | GB_FILE_SYNCHRONOUS_IO_NONALT));
	f->fo.flags = f->sync_io ? 2U : 0; /* FO_SYNCHRONOUS_IO */
	f->fo.irp_list.Flink = &f->fo.irp_list;
	f->fo.irp_list.Blink = &f->fo.irp_list;
	gb_ke_initialize_event(&f->fo.lock, SynchronizationEvent, true);
	gb_ke_initialize_event(&f->fo.event, NotificationEvent, f->sync_io);
	return gb_ob_insert(obj, 0, 0, out, NULL);
}

static size_t gb_file_query_name(PVOID object, WCHAR *buf, size_t buf_chars);

static const struct gb_ob_native_procs gb_file_procs = {
	.close_proc  = gb_file_close,
	.delete_proc = gb_file_delete,
	.query_name  = gb_file_query_name,
};

/* ---- Helpers ---- */

struct file *gb_file_ref_filp(HANDLE file_h, bool *out_is_dir)
{
	PVOID obj = NULL;
	struct file *filp;

	if (!NT_SUCCESS(gb_ob_reference_by_handle(file_h, gb_io_file_object_type, &obj, NULL)))
		return NULL;
	filp = gb_file_ref_object_filp(obj, out_is_dir);
	gb_ob_dereference(obj);
	return filp;
}

struct file *gb_file_ref_object_filp(PVOID object, bool *out_is_dir)
{
	struct gb_file *f = object;

	if (!object || gb_ob_type_of(object) != gb_io_file_object_type)
		return NULL;
	if (out_is_dir)
		*out_is_dir = f->is_dir || f->is_volume;
	return f->filp ? get_file(f->filp) : NULL;
}

/*
 * ---- Security of files and folders ----
 *
 * NTFS keeps the descriptor with the file, so every later handle sees it. Linux has only an owner
 * and mode bits; the descriptor goes into an extended attribute next to them, in the self-relative
 * form. It moves with the file and is gone with it. The rights are not checked at open yet.
 */
#define GB_FILE_SD_XATTR "user.glassbone.sd"

/* The Linux file of a File object that can carry a descriptor. */
static struct file *gb_file_ref_secured(PVOID object)
{
	const struct gb_file *f = object;
	struct file *filp;

	if (!object || !gb_ob_is_object(object))
		return NULL;
	filp = gb_file_ref_object_filp(object, NULL);
	if (!filp)
		return NULL;
	if (gb_file_on_volume(f) &&
	    (S_ISREG(file_inode(filp)->i_mode) || S_ISDIR(file_inode(filp)->i_mode)))
		return filp;
	fput(filp);
	return NULL;
}

NTSTATUS gb_file_load_security(PVOID object, u8 **out_sd, u32 *out_len)
{
	struct file *filp = gb_file_ref_secured(object);
	NTSTATUS st = STATUS_SUCCESS;
	struct mnt_idmap *idmap;
	struct dentry *dentry;
	ssize_t len;
	u8 *sd;

	*out_sd = NULL;
	*out_len = 0;
	if (!filp)
		return STATUS_SUCCESS;
	idmap = mnt_idmap(filp->f_path.mnt);
	dentry = file_dentry(filp);
	do {
		len = vfs_getxattr(idmap, dentry, GB_FILE_SD_XATTR, NULL, 0);
		if (len <= 0)
			break;
		sd = kmalloc(len, GFP_KERNEL);
		if (!sd) {
			st = STATUS_NO_MEMORY;
			break;
		}
		len = vfs_getxattr(idmap, dentry, GB_FILE_SD_XATTR, sd, len);
		if (len > 0) {
			*out_sd = sd;
			*out_len = (u32)len;
			break;
		}
		kfree(sd);
	} while (len == -ERANGE); /* somebody stored a longer one in between */
	fput(filp);
	return st;
}

NTSTATUS gb_file_store_security(PVOID object, const u8 *sd, u32 len)
{
	struct file *filp = gb_file_ref_secured(object);
	struct gb_folder_meaning security;
	int err;

	if (!filp)
		return STATUS_SUCCESS;
	(void)gb_file_keep_number(&filp->f_path);
	err = mnt_want_write_file(filp);
	if (!err) {
		gb_folder_meaning_begin(&security, GB_CHANGE_SECURITY);
		gb_on_drive_of(&filp->f_path)
			err = vfs_setxattr(mnt_idmap(filp->f_path.mnt), file_dentry(filp), GB_FILE_SD_XATTR, sd, len, 0);
		gb_folder_meaning_end(&security);
		mnt_drop_write_file(filp);
	}
	fput(filp);
	switch (err) {
	case -ENOSPC:
	case -EDQUOT:
	case -E2BIG:
	case -ERANGE:
		return GB_STATUS_DISK_FULL;
	case -ENOMEM:
		return STATUS_NO_MEMORY;
	default:
		/* FAT or the like: only this handle's object has it. */
		return STATUS_SUCCESS;
	}
}

struct gb_condrv_handle *gb_file_ref_condrv(HANDLE h, PVOID *out_obj)
{
	PVOID obj = NULL;
	struct gb_file *f;

	if (!out_obj || !h || gb_ob_is_out_of_reach(h))
		return NULL;
	*out_obj = NULL;
	if (!NT_SUCCESS(gb_ob_reference_by_handle(h, gb_io_file_object_type, &obj, NULL)))
		return NULL;
	f = obj;
	if (!f->condrv) {
		gb_ob_dereference(obj);
		return NULL;
	}
	*out_obj = obj;
	return f->condrv;
}

bool gb_file_write_iosb_user(u64 iosb_ptr, NTSTATUS status, u64 info)
{
	return gb_iosb_put(iosb_ptr, status, info);
}

/*
 * The arguments (FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock, ...) of a call that may end later.
 * A 32-bit program gets the end of it in its own status block, if the handle is one that does not wait.
 */
const u64 *gb_file_own_iosb(const struct gb_service_call *req, u64 *own)
{
	struct gb_file *f;
	bool late;
	PVOID obj;

	if (!gb_wow64_caller() ||
	    !NT_SUCCESS(gb_ob_reference_by_handle((HANDLE)(uintptr_t)req->args[0], gb_io_file_object_type, &obj, NULL)))
		return req->args;
	f = obj;
	late = !f->sync_io && !f->cmnotify; /* that one answers at once */
	gb_ob_dereference(obj);
	if (!late)
		return req->args;
	memcpy(own, req->args, sizeof(req->args));
	own[4] = gb_iosb_of_wow64(own[4]);
	return own;
}

#define GB_FILE_OPEN_BY_FILE_ID 0x00002000U

/* Where to read or write, instead of an offset */
#define GB_AT_THE_END      (-1LL) /* FILE_WRITE_TO_END_OF_FILE */
#define GB_AT_THE_POSITION (-2LL) /* FILE_USE_FILE_POINTER_POSITION */

#define GB_FILE_CLASS_CHARS     39U /* {xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}\ */

/* A name as this file keeps it, in UTF-8. The caller frees it. */
static NTSTATUS gb_file_name_alloc(const WCHAR *wide, size_t chars, char **out)
{
	size_t cap = min_t(size_t, GB_NAME_BYTES(chars), PATH_MAX);
	char *name = kmalloc(cap, GFP_KERNEL);

	*out = NULL;
	if (!name)
		return STATUS_NO_MEMORY;
	if (gb_name_from_wide(wide, chars, name, cap) < 0) {
		kfree(name);
		return STATUS_OBJECT_NAME_INVALID;
	}
	*out = name;
	return STATUS_SUCCESS;
}

/*
 * A pin of an audio filter is opened with a name that goes on in binary: "{class of pins}\\" and then
 * the format. The text ends in front of that.
 */
static size_t gb_file_text_chars(HANDLE root, const WCHAR *wide, size_t chars)
{
	char head[GB_FILE_CLASS_CHARS + 1];
	size_t i;

	if (!root || chars <= GB_FILE_CLASS_CHARS || wide[0] != '{')
		return chars;
	for (i = 0; i < GB_FILE_CLASS_CHARS; i++)
		head[i] = wide[i] < 0x80U ? (char)wide[i] : '?';
	head[i] = '\0';
	return gb_audio_is_pin_subpath(head) ? GB_FILE_CLASS_CHARS : chars;
}

/* The name and the folder of a request, and with @out_raw_bytes the name as it came in, too */
static NTSTATUS gb_file_read_oa_user_raw(u64 oa_ptr, HANDLE *out_root, char **out_name,
					 ULONG *out_attrs, u8 **out_raw_bytes,
					 size_t *out_raw_len)
{
	OBJECT_ATTRIBUTES oa;
	UNICODE_STRING us = {};
	WCHAR *wide;
	NTSTATUS st;

	*out_name = NULL;
	*out_root = NULL;
	if (out_attrs)
		*out_attrs = 0;
	if (out_raw_bytes)
		*out_raw_bytes = NULL;
	if (out_raw_len)
		*out_raw_len = 0;
	if (!oa_ptr || copy_from_user(&oa, (const void __user *)(uintptr_t)oa_ptr, sizeof(oa)))
		return STATUS_ACCESS_VIOLATION;
	*out_root = oa.RootDirectory;
	if (out_attrs)
		*out_attrs = oa.Attributes;
	if (oa.ObjectName && copy_from_user(&us, (const void __user *)oa.ObjectName, sizeof(us)))
		return STATUS_ACCESS_VIOLATION;
	if (!us.Length || !us.Buffer)
		return gb_file_name_alloc(NULL, 0, out_name);
	wide = kvmalloc(us.Length, GFP_KERNEL);
	if (!wide)
		return STATUS_NO_MEMORY;
	if (copy_from_user(wide, (const void __user *)us.Buffer, us.Length)) {
		kvfree(wide);
		return STATUS_ACCESS_VIOLATION;
	}
	st = gb_file_name_alloc(wide, gb_file_text_chars(oa.RootDirectory, wide, us.Length / sizeof(WCHAR)),
				out_name);
	if (NT_SUCCESS(st) && out_raw_bytes) {
		*out_raw_bytes = kmemdup(wide, us.Length, GFP_KERNEL);
		if (*out_raw_bytes) {
			*out_raw_len = us.Length;
		} else {
			kfree(*out_name);
			*out_name = NULL;
			st = STATUS_NO_MEMORY;
		}
	}
	kvfree(wide);
	return st;
}

static NTSTATUS gb_file_read_oa_user(u64 oa_ptr, HANDLE *out_root, char **out_name)
{
	return gb_file_read_oa_user_raw(oa_ptr, out_root, out_name, NULL, NULL, NULL);
}


/* ---- Reparse points ---- */

/*
 * A file or folder with a tag and data for whoever handles that tag: app execution aliases and the
 * like, junctions and symbolic links (nt_links.c). Every status below was measured on Windows 11.
 */
#define GB_FILE_WRITE_DATA        0x0002U
#define GB_FILE_WRITE_ATTRIBUTES  0x0100U

#define GB_REPARSE_GUID_LEN       16U
#define GB_REPARSE_TAG_MICROSOFT  0x80000000U /* others have a GUID behind the header */
#define GB_REPARSE_TAG_DIRECTORY  0x10000000U /* allowed on folders that are not empty */
#define GB_REPARSE_TAG_LAST_BAD   1U

static u32 gb_reparse_header_len(u32 tag)
{
	return sizeof(struct gb_reparse_header) +
	       (tag & GB_REPARSE_TAG_MICROSOFT ? 0U : GB_REPARSE_GUID_LEN);
}

static u32 gb_file_attributes(const struct gb_file *f)
{
	struct gb_file_view v;

	if (!gb_file_on_volume(f))
		return f->is_dir ? GB_FILE_ATTR_DIRECTORY : GB_FILE_ATTR_NORMAL;
	gb_file_look(&f->filp->f_path, &v);
	return v.attrs;
}

/* A new or replaced file: what its creator asked for */
static void gb_file_start_attributes(struct gb_file *f, u32 attrs, bool existed)
{
	struct gb_file_dos dos = { 0 }, before;

	dos.attrs = attrs & GB_FILE_ATTRS_AT_CREATE;
	if (!f->is_dir)
		dos.attrs |= GB_FILE_ATTR_ARCHIVE;
	if (dos.attrs == (f->is_dir ? 0U : GB_FILE_ATTR_ARCHIVE) && !(existed && gb_file_dos_read(&f->filp->f_path, &before)))
		return;
	{
		struct gb_folder_meaning nothing;

		gb_folder_meaning_begin(&nothing, 0);
		(void)gb_file_dos_write(&f->filp->f_path, &dos);
		gb_folder_meaning_end(&nothing);
	}
}

void gb_file_change_details(const struct path *file, struct gb_change_details *d)
{
	const struct inode *inode = d_inode(file->dentry);
	struct gb_file_view v;

	if (!inode)
		return;
	gb_file_look(file, &v);
	d->created = v.created;
	d->written = v.written;
	d->changed = v.changed;
	d->accessed = v.accessed;
	d->allocated = (u64)inode->i_blocks << 9;
	d->size = S_ISREG(inode->i_mode) ? i_size_read(inode) : 0;
	d->id = gb_file_number(gb_volume_of_file(file), file);
	d->attributes = v.attrs;
	d->tag = v.tag;
}

static int gb_file_set_times(struct gb_file *f, struct iattr *times)
{
	int err = mnt_want_write(f->filp->f_path.mnt);

	if (err)
		return err;
	gb_on_drive_of(&f->filp->f_path) {
		inode_lock(file_inode(f->filp));
		err = notify_change(mnt_idmap(f->filp->f_path.mnt), file_dentry(f->filp), times, NULL);
		inode_unlock(file_inode(f->filp));
	}
	mnt_drop_write(f->filp->f_path.mnt);
	return err;
}

/* Writing sets the archive attribute, and the time unless the handle must not change it. */
static void gb_file_note_written(struct gb_file *f)
{
	struct gb_file_dos dos;

	if (f->keep_written) { /* not every Linux file system knows FMODE_NOCMTIME */
		struct iattr times = {
			.ia_valid = ATTR_MTIME | ATTR_MTIME_SET, .ia_mtime = f->written,
		};

		(void)gb_file_set_times(f, &times);
	}
	if (f->archived || !gb_file_on_volume(f))
		return;
	f->archived = true;
	if (!gb_file_dos_read(&f->filp->f_path, &dos) || !dos.attrs ||
	    (dos.attrs & GB_FILE_ATTR_ARCHIVE))
		return;
	dos.attrs = (dos.attrs & ~GB_FILE_ATTR_NORMAL) | GB_FILE_ATTR_ARCHIVE;
	(void)gb_file_dos_write(&f->filp->f_path, &dos);
}

static void gb_file_was_written(struct gb_file *f)
{
	struct gb_folder_meaning nothing; /* the write itself is told */

	gb_folder_meaning_begin(&nothing, 0);
	gb_file_note_written(f);
	gb_folder_meaning_end(&nothing);
}

static struct timespec64 gb_filetime_to_ts(u64 filetime)
{
	const u64 units = filetime - GB_EPOCH_DIFF_100NS;
	struct timespec64 ts = {
		.tv_sec = (time64_t)(units / 10000000ULL),
		.tv_nsec = (long)(units % 10000000ULL) * 100L,
	};

	return ts;
}

/* A time in FILE_BASIC_INFORMATION: 0 changes nothing, -1 and -2 switch the updates off and on. */
#define GB_FILE_TIME_KEEP   (-1LL)
#define GB_FILE_TIME_UPDATE (-2LL)

static bool gb_file_time_valid(const LARGE_INTEGER *time)
{
	return time->QuadPart >= GB_FILE_TIME_UPDATE;
}

static bool gb_file_time_given(const LARGE_INTEGER *time)
{
	return time->QuadPart > 0 && (u64)time->QuadPart >= GB_EPOCH_DIFF_100NS;
}


/* FileBasicInformation, as measured on NTFS. Linux has no way to set the time of the last change. */
static NTSTATUS gb_file_set_basic_now(struct gb_file *f, ACCESS_MASK granted,
				      const FILE_BASIC_INFORMATION *bi)
{
	const u32 attrs = bi->FileAttributes;
	struct gb_file_dos dos;
	struct iattr times = { 0 };
	int err;

	if (!gb_file_on_volume(f))
		return STATUS_SUCCESS;
	if (!(granted & GB_FILE_WRITE_ATTRIBUTES))
		return STATUS_ACCESS_DENIED;
	if (!gb_file_time_valid(&bi->CreationTime) || !gb_file_time_valid(&bi->LastAccessTime) ||
	    !gb_file_time_valid(&bi->LastWriteTime) || !gb_file_time_valid(&bi->ChangeTime) ||
	    (attrs & (f->is_dir ? GB_FILE_ATTR_TEMPORARY : GB_FILE_ATTR_DIRECTORY)))
		return STATUS_INVALID_PARAMETER;

	(void)gb_file_keep_number(&f->filp->f_path);
	if (attrs || gb_file_time_given(&bi->CreationTime)) {
		(void)gb_file_dos_read(&f->filp->f_path, &dos);
		if (attrs) {
			dos.attrs = attrs & GB_FILE_ATTRS_KEPT;
			if (!dos.attrs)
				dos.attrs = GB_FILE_ATTR_NORMAL;
			f->archived = false;
		}
		if (gb_file_time_given(&bi->CreationTime))
			dos.created = (u64)bi->CreationTime.QuadPart;
		err = gb_file_dos_write(&f->filp->f_path, &dos);
		if (err)
			return gb_file_errno(err);
	}

	if (bi->LastWriteTime.QuadPart == GB_FILE_TIME_KEEP) {
		f->written = inode_get_mtime(file_inode(f->filp));
		f->keep_written = true;
	} else if (bi->LastWriteTime.QuadPart == GB_FILE_TIME_UPDATE) {
		f->keep_written = false;
	}
	if (gb_file_time_given(&bi->LastAccessTime)) {
		times.ia_valid |= ATTR_ATIME | ATTR_ATIME_SET;
		times.ia_atime = gb_filetime_to_ts((u64)bi->LastAccessTime.QuadPart);
	}
	if (gb_file_time_given(&bi->LastWriteTime)) {
		times.ia_valid |= ATTR_MTIME | ATTR_MTIME_SET;
		times.ia_mtime = gb_filetime_to_ts((u64)bi->LastWriteTime.QuadPart);
		f->written = times.ia_mtime;
	}
	return times.ia_valid ? gb_file_errno(gb_file_set_times(f, &times)) : STATUS_SUCCESS;
}

/* One change for those who watch the folder, whatever it takes in Linux */
static NTSTATUS gb_file_set_basic(struct gb_file *f, ACCESS_MASK granted, const FILE_BASIC_INFORMATION *bi)
{
	struct gb_folder_meaning nothing;
	u32 kinds = 0;
	NTSTATUS st;

	gb_folder_meaning_begin(&nothing, 0);
	st = gb_file_set_basic_now(f, granted, bi);
	gb_folder_meaning_end(&nothing);
	if (!NT_SUCCESS(st) || !gb_file_on_volume(f))
		return st;
	if (bi->FileAttributes)
		kinds |= GB_CHANGE_ATTRIBUTES;
	if (gb_file_time_given(&bi->CreationTime))
		kinds |= GB_CHANGE_CREATED;
	if (gb_file_time_given(&bi->LastAccessTime))
		kinds |= GB_CHANGE_ACCESSED;
	if (gb_file_time_given(&bi->LastWriteTime))
		kinds |= GB_CHANGE_WRITTEN;
	if (kinds)
		gb_folder_file_changed(&f->filp->f_path, kinds);
	return st;
}

struct gb_dir_any {
	struct dir_context ctx;
	bool found;
};

static bool gb_dir_any_filldir(struct dir_context *ctx, const char *name, int len, loff_t offset,
			       u64 ino, unsigned int type)
{
	struct gb_dir_any *any = container_of(ctx, struct gb_dir_any, ctx);

	if (name[0] == '.' && (len == 1 || (len == 2 && name[1] == '.')))
		return true;
	any->found = true;
	return false;
}

static bool gb_dir_has_entries(const struct gb_file *f)
{
	struct gb_dir_any any = { .ctx.actor = gb_dir_any_filldir };
	struct file *dir = dentry_open(&f->filp->f_path, O_RDONLY | O_DIRECTORY, current_cred());

	if (IS_ERR(dir))
		return false;
	iterate_dir(dir, &any.ctx);
	filp_close(dir, NULL);
	return any.found;
}

/* Checks the caller's buffer for setting or removing against the tag the file has. */
static NTSTATUS gb_reparse_check(const struct gb_reparse_header *want, u32 len, bool remove,
				 const struct gb_reparse_header *have)
{
	const u8 *guid = (const u8 *)(want + 1);

	if (want->tag <= GB_REPARSE_TAG_LAST_BAD)
		return GB_STATUS_REPARSE_TAG_INVALID;
	if (len != gb_reparse_header_len(want->tag) + want->length || (remove && want->length))
		return GB_STATUS_REPARSE_DATA_INVALID;
	if (!have)
		return remove ? GB_STATUS_NOT_A_REPARSE_POINT : STATUS_SUCCESS;
	if (have->tag != want->tag)
		return GB_STATUS_REPARSE_TAG_MISMATCH;
	if (!(want->tag & GB_REPARSE_TAG_MICROSOFT) && memcmp(have + 1, guid, GB_REPARSE_GUID_LEN))
		return GB_STATUS_REPARSE_CONFLICT;
	return STATUS_SUCCESS;
}

#define GB_SE_CREATE_SYMBOLIC_LINK 35U

/* Symbolic links are for administrators, or for everybody in developer mode. */
static bool gb_link_is_allowed(void)
{
	static const WCHAR key[] = L"\\Registry\\Machine\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\AppModelUnlock";
	static const WCHAR value[] = L"AllowDevelopmentWithoutDevLicense";
	struct { u32 index, type, size, data; } info = { };
	const u32 partial = 2; /* KeyValuePartialInformation */
	HANDLE h = NULL;
	u32 needed = 0;
	bool on;

	if (gb_se_single_privilege_check(GB_SE_CREATE_SYMBOLIC_LINK, gb_caller_mode()))
		return true;
	if (!NT_SUCCESS(gb_cm_open_key(NULL, key, ARRAY_SIZE(key) - 1, GB_OBJ_KERNEL_HANDLE | GB_OBJ_CASE_INSENSITIVE, &h)))
		return false;
	on = NT_SUCCESS(gb_cm_query_value(h, value, ARRAY_SIZE(value) - 1, partial, (u8 *)&info, sizeof(info), &needed)) &&
	     info.size == sizeof(info.data) && info.data;
	gb_ob_close_handle(h);
	return on;
}

static NTSTATUS gb_reparse_change(struct gb_file *f, ACCESS_MASK granted, bool remove, u64 in,
				  u32 in_len)
{
	struct gb_reparse_header *want, *have;
	NTSTATUS st;

	if (!(granted & (GB_FILE_WRITE_DATA | GB_FILE_WRITE_ATTRIBUTES)))
		return STATUS_ACCESS_DENIED;
	if (!in || in_len < sizeof(*want) || in_len > GB_REPARSE_MAX)
		return GB_STATUS_REPARSE_DATA_INVALID;
	want = memdup_user((const void __user *)(uintptr_t)in, in_len);
	if (IS_ERR(want))
		return PTR_ERR(want) == -ENOMEM ? STATUS_NO_MEMORY : STATUS_ACCESS_VIOLATION;

	mutex_lock(&f->io_lock);
	if (!gb_file_on_volume(f)) {
		st = GB_STATUS_INVALID_DEV_REQ;
		goto out;
	}
	have = gb_reparse_read(&f->filp->f_path, NULL);
	st = gb_reparse_check(want, in_len, remove, have);
	kfree(have);
	if (st)
		goto out;
	if (!remove && gb_link_is_tag(want->tag)) {
		bool relative;
		u32 chars;

		if (!gb_link_name(want, in_len, &chars, &relative))
			st = GB_STATUS_REPARSE_DATA_INVALID;
		else if (want->tag == GB_REPARSE_TAG_MOUNT && !f->is_dir)
			st = GB_STATUS_NOT_A_DIRECTORY;
		else if (want->tag == GB_REPARSE_TAG_SYMLINK && !gb_link_is_allowed())
			st = STATUS_PRIVILEGE_NOT_HELD;
		if (st)
			goto out;
	}
	if (!remove && f->is_dir && !(want->tag & GB_REPARSE_TAG_DIRECTORY) &&
	    gb_dir_has_entries(f)) {
		st = GB_STATUS_DIRECTORY_NOT_EMPTY;
		goto out;
	}
	st = gb_file_errno(gb_reparse_write(&f->filp->f_path, want, remove ? 0 : in_len));
out:
	mutex_unlock(&f->io_lock);
	kfree(want);
	return st;
}

static NTSTATUS gb_reparse_get(struct gb_file *f, u64 out, u32 out_len, u64 *info)
{
	struct gb_reparse_header *data;
	NTSTATUS st = STATUS_SUCCESS;
	u32 len = 0;

	if (!out_len)
		return GB_STATUS_INVALID_USER_BUFFER;
	mutex_lock(&f->io_lock);
	data = gb_file_on_volume(f) ? gb_reparse_read(&f->filp->f_path, &len) : NULL;
	mutex_unlock(&f->io_lock);
	if (!data)
		return GB_STATUS_NOT_A_REPARSE_POINT;
	if (out_len < len)
		st = STATUS_BUFFER_TOO_SMALL;
	else if (copy_to_user((void __user *)(uintptr_t)out, data, len))
		st = STATUS_ACCESS_VIOLATION;
	else
		*info = len;
	kfree(data);
	return st;
}

/* ---- Names of open files ---- */

#define GB_FILE_MIN_NAME_INFO 8U /* sizeof(FILE_NAME_INFORMATION) */

/* A file can get another name while others read the old one. That one goes with the File object. */
static void gb_file_retire_name(struct gb_file *f, void *text)
{
	struct gb_old_name *old;

	if (!text)
		return;
	old = kmalloc(sizeof(*old), GFP_KERNEL | __GFP_NOFAIL);
	old->text = text;
	llist_add(&old->node, &f->old_names);
}

/* Windows names a file as it is on the disk, in whatever case it was opened. FILE_OBJECT.FileName is the name on its volume. */
static bool gb_file_set_name(struct gb_file *f)
{
	char *buf = kmalloc(PATH_MAX, GFP_KERNEL), *full = NULL;
	const char *name = buf ? gb_volume_file_name(f->volume, &f->filp->f_path, buf, PATH_MAX) : NULL;
	WCHAR *wide = NULL;
	size_t chars = 0;

	if (name) {
		full = kasprintf(GFP_KERNEL, GB_VOLUME_PREFIX "%u%s", f->volume->number, name);
		chars = gb_name_to_wide(name, strlen(name), NULL, 0);
		wide = kmalloc_array(chars + 1, sizeof(*wide), GFP_KERNEL);
	}
	if (!full || !wide) {
		kfree(full);
		kfree(wide);
		kfree(buf);
		return false;
	}
	gb_name_to_wide(name, strlen(name), wide, chars);
	wide[chars] = 0;
	gb_file_retire_name(f, xchg(&f->nt_name, full));
	gb_file_retire_name(f, xchg(&f->nt_name_w, wide));
	f->fo.file_name.Length = (u16)(chars * sizeof(*wide));
	f->fo.file_name.MaximumLength = (u16)((chars + 1) * sizeof(*wide));
	f->fo.file_name.Buffer = wide;
	kfree(buf);
	return true;
}

/* FileNameInformation. A volume that was opened itself has no name on it. */
static NTSTATUS gb_file_put_name_info(const struct gb_file *f, u8 *buf, u32 len, u32 *written)
{
	u32 name_bytes = f->fo.file_name.Length;
	u32 fits = min(name_bytes, len - min_t(u32, len, sizeof(name_bytes)));

	if (len < GB_FILE_MIN_NAME_INFO)
		return STATUS_INFO_LENGTH_MISMATCH;
	if (f->is_volume)
		return GB_STATUS_INVALID_DEV_REQ;
	memcpy(buf, &name_bytes, sizeof(name_bytes));
	if (fits && f->nt_name_w)
		memcpy(buf + sizeof(name_bytes), f->nt_name_w, fits);
	*written = sizeof(name_bytes) + fits;
	return fits < name_bytes ? GB_STATUS_BUFFER_OVERFLOW : STATUS_SUCCESS;
}

/* The same for a driver */
NTSTATUS gb_file_name_information(PVOID object, void *buf, u32 len, u32 *written)
{
	if (!object || !gb_io_file_object_type || !gb_ob_is_object(object) ||
	    gb_ob_type_of(object) != gb_io_file_object_type)
		return STATUS_OBJECT_TYPE_MISMATCH;
	return gb_file_put_name_info(object, buf, len, written);
}

/* The name of the object: the volume's device and the name on it. */
static size_t gb_file_query_name(PVOID object, WCHAR *buf, size_t buf_chars)
{
	char *name = kmalloc(PATH_MAX, GFP_KERNEL);
	size_t n = 0;

	if (name && gb_file_query_object_name(object, name, PATH_MAX))
		n = min(gb_name_to_wide(name, strlen(name), buf, buf_chars), buf_chars);
	kfree(name);
	return n;
}

/* The File object of something the kernel serves itself. @shown: its name without the device; @extra: bytes behind it */
static NTSTATUS gb_file_new_builtin(ULONG oa_attrs, u8 kind, const char *nt_name, const char *shown, size_t extra,
				    struct gb_file **out)
{
	const size_t chars = gb_name_to_wide(shown, strlen(shown), NULL, 0);
	struct gb_file *f;
	PVOID obj;
	NTSTATUS st = gb_ob_create_object(gb_io_file_object_type, NULL, oa_attrs & GB_OBJ_INHERIT, NULL,
					  sizeof(*f) + extra, &obj);

	if (!NT_SUCCESS(st))
		return st;
	f = obj;
	mutex_init(&f->io_lock);
	f->fo.type = 5;
	f->fo.size = (s16)sizeof(f->fo);
	f->fo.read_access = 1;
	f->fo.write_access = 1;
	f->fo.shared_read = 1;
	f->fo.shared_write = 1;
	f->fo.irp_list.Flink = &f->fo.irp_list;
	f->fo.irp_list.Blink = &f->fo.irp_list;
	gb_ke_initialize_event(&f->fo.lock, SynchronizationEvent, true);
	gb_ke_initialize_event(&f->fo.event, NotificationEvent, true);
	f->dev_kind = kind;
	f->is_dir = kind == GB_FILE_DEV_NPFS_DIR;
	f->nt_name = kstrdup(nt_name, GFP_KERNEL);
	f->nt_name_w = kmalloc_array(chars + 1, sizeof(WCHAR), GFP_KERNEL);
	if (!f->nt_name || !f->nt_name_w) {
		gb_ob_dereference(obj);
		return STATUS_NO_MEMORY;
	}
	gb_name_to_wide(shown, strlen(shown), f->nt_name_w, chars);
	f->nt_name_w[chars] = 0;
	f->fo.file_name.Length = (u16)(chars * sizeof(WCHAR));
	f->fo.file_name.MaximumLength = (u16)((chars + 1) * sizeof(WCHAR));
	f->fo.file_name.Buffer = f->nt_name_w;
	*out = f;
	return STATUS_SUCCESS;
}

/* A handle for what the calling program has open in Linux under this number. Its children inherit it. */
NTSTATUS gb_file_of_host(int fd, HANDLE *out)
{
	const ACCESS_MASK standard = 0x00120000U; /* READ_CONTROL and SYNCHRONIZE */
	struct file *filp = fget(fd);
	ACCESS_MASK access = standard;
	struct gb_file *f;
	NTSTATUS st;

	if (!filp)
		return STATUS_INVALID_HANDLE;
	st = gb_file_new_builtin(GB_OBJ_INHERIT, GB_FILE_DEV_HOST, "\\Device\\Linux", "", 0, &f);
	if (st) {
		fput(filp);
		return st;
	}
	if (filp->f_mode & FMODE_READ)
		access |= 0x0089U; /* FILE_GENERIC_READ */
	if (filp->f_mode & FMODE_WRITE)
		access |= 0x0196U;
	f->filp = filp;
	f->sync_io = true;
	f->fo.flags = 2; /* FO_SYNCHRONOUS_IO */
	f->granted_access = access;
	st = gb_ob_create_handle(f, access, GB_OBJ_INHERIT, out);
	gb_ob_dereference(f);
	return st;
}

static bool gb_afd_is_path(const char *path)
{
	const size_t n = strlen(GB_AFD_PATH);

	return !strncasecmp(path, GB_AFD_PATH, n) && (!path[n] || path[n] == '\\');
}

/* The null device takes no notice of what follows its name. */
static bool gb_null_is_path(const char *path)
{
	static const char * const names[] = { GB_NULL_PATH, "\\??\\NUL", "\\GLOBAL??\\NUL", "\\DosDevices\\NUL" };
	size_t i, n;

	for (i = 0; i < ARRAY_SIZE(names); i++) {
		n = strlen(names[i]);
		if (!strncasecmp(path, names[i], n) && (!path[n] || path[n] == '\\'))
			return true;
	}
	return false;
}

PVOID gb_file_event(PVOID object)
{
	struct gb_file *f = object;

	if (gb_ob_type_of(object) != gb_io_file_object_type)
		return NULL;
	return (f->condrv ? gb_condrv_event(f->condrv) : NULL) ?: &f->fo.event;
}

/* What a request wants of a file on a volume */
struct gb_open {
	ACCESS_MASK access;
	ULONG share, disposition, options;
	u32 attrs;
};

static bool gb_open_may_create(const struct gb_open *o)
{
	return o->disposition == GB_FILE_SUPERSEDE || o->disposition == GB_FILE_CREATE || o->disposition == GB_FILE_OPEN_IF ||
	       o->disposition == GB_FILE_OVERWRITE_IF;
}

static bool gb_open_replaces(const struct gb_open *o)
{
	return o->disposition == GB_FILE_SUPERSEDE || o->disposition == GB_FILE_OVERWRITE || o->disposition == GB_FILE_OVERWRITE_IF;
}

static bool gb_open_wants_to_write(const struct gb_open *o)
{
	return (o->access & (GB_ACCESS_WRITES | GB_ACCESS_ALL)) || o->disposition != GB_FILE_OPEN;
}

/* What the name has to lead to */
static enum gb_place_kind gb_open_kind(const struct gb_open *o)
{
	if (o->options & GB_FILE_OPEN_REPARSE_POINT)
		return GB_PLACE_LINK_ITSELF;
	return o->options & GB_FILE_DIRECTORY_FILE ? GB_PLACE_FOLDER : o->options & GB_FILE_NON_DIRECTORY_FILE ? GB_PLACE_FILE : GB_PLACE_ANY;
}

/* Whether what is there allows the request */
static NTSTATUS gb_open_check(const struct gb_place *p, const struct gb_open *o)
{
	const struct inode *inode = d_inode(p->file.dentry);
	const bool is_dir = d_is_dir(p->file.dentry), create = o->disposition == GB_FILE_CREATE;
	const bool as_folder = o->options & GB_FILE_DIRECTORY_FILE;
	struct gb_file_view view;
	NTSTATUS st;
	u8 want = gb_share_access(o->access, &p->file);

	/* Replacing the content counts as writing, replacing the file as deleting. */
	if (o->disposition == GB_FILE_SUPERSEDE)
		want |= GB_SHARE_DELETE;
	else if (gb_open_replaces(o))
		want |= GB_SHARE_WRITE;
	if (is_dir && (p->kind == GB_PLACE_FILE || (o->options & GB_FILE_NON_DIRECTORY_FILE)))
		return GB_STATUS_FILE_IS_A_DIRECTORY;
	if (!is_dir && (create ? p->as_folder && !as_folder : p->as_folder || p->kind == GB_PLACE_FOLDER || as_folder))
		return GB_STATUS_NOT_A_DIRECTORY;
	st = gb_share_check(inode, want, (u8)o->share);
	if (create)
		return st == STATUS_DELETE_PENDING && !is_dir ? st : STATUS_OBJECT_NAME_COLLISION;
	if (!st)
		st = gb_file_check_running(inode, o->access, o->disposition, o->options);
	if (st || is_dir)
		return st;
	/* A read-only file keeps its content. Who replaces a hidden one must know that it is. */
	gb_file_look(&p->file, &view);
	if (((view.attrs & GB_FILE_ATTR_READONLY) && (gb_open_replaces(o) || (o->access & (GB_ACCESS_WRITES | GB_ACCESS_ALL)))) ||
	    (gb_open_replaces(o) && (view.attrs & ~o->attrs & (GB_FILE_ATTR_HIDDEN | GB_FILE_ATTR_SYSTEM))))
		return STATUS_ACCESS_DENIED;
	return (view.attrs & GB_FILE_ATTR_READONLY) && (o->options & GB_FILE_DELETE_ON_CLOSE) ? STATUS_CANNOT_DELETE :
												 STATUS_SUCCESS;
}

/* Opens or makes the file in Linux. -EEXIST: somebody else has just made it. */
static struct file *gb_open_in_linux(struct gb_place *p, const struct gb_open *o)
{
	const int through = o->options & GB_FILE_WRITE_THROUGH ? O_DSYNC : 0;
	struct file *filp;
	int rc;

	if (!p->file.dentry && (p->kind == GB_PLACE_FOLDER || (o->options & GB_FILE_DIRECTORY_FILE))) {
		rc = gb_place_make_folder(p);
		if (rc)
			return ERR_PTR(rc);
	}
	if (!p->file.dentry)
		return gb_place_open(p, O_RDWR | O_CREAT | O_EXCL | through, 0644);
	if (d_is_dir(p->file.dentry))
		return gb_place_open(p, O_RDONLY | O_DIRECTORY, 0);
	if (!gb_open_wants_to_write(o))
		return gb_place_open(p, O_RDONLY, 0);
	(void)gb_file_keep_number(&p->file);
	filp = gb_place_open(p, O_RDWR | through, 0);
	/* Who may do everything there is to do with it may read it at least. */
	if (IS_ERR(filp) && filp != ERR_PTR(-EROFS) && o->disposition == GB_FILE_OPEN && !(o->access & GB_ACCESS_WRITES))
		filp = gb_place_open(p, O_RDONLY, 0);
	return filp;
}

/* The File object for an open file of Linux, which now belongs to it */
static NTSTATUS gb_open_object(struct file *filp, const struct gb_volume *volume, const struct gb_open *o, ULONG oa_attrs,
			       struct gb_file **out)
{
	const bool sync = o->options & (GB_FILE_SYNCHRONOUS_IO_ALERT | GB_FILE_SYNCHRONOUS_IO_NONALT);
	struct gb_file *f;
	PVOID obj;
	NTSTATUS st;

	st = gb_ob_create_object(gb_io_file_object_type, NULL, oa_attrs & GB_OBJ_INHERIT, NULL, sizeof(*f), &obj);
	if (!NT_SUCCESS(st)) {
		filp_close(filp, NULL);
		return st;
	}
	f = obj;
	mutex_init(&f->io_lock);
	f->fo.type = 5; /* IO_TYPE_FILE */
	f->fo.size = (s16)sizeof(f->fo);
	f->fo.read_access = 1;
	f->fo.write_access = filp->f_mode & FMODE_WRITE ? 1 : 0;
	f->fo.shared_read = 1;
	f->fo.shared_write = 1;
	f->fo.flags = sync ? 2U : 0U; /* FO_SYNCHRONOUS_IO */
	f->fo.irp_list.Flink = &f->fo.irp_list;
	f->fo.irp_list.Blink = &f->fo.irp_list;
	gb_ke_initialize_event(&f->fo.lock, SynchronizationEvent, true);
	gb_ke_initialize_event(&f->fo.event, NotificationEvent, true);
	f->fo.device_object = gb_volume_device(volume->letter);
	f->filp = filp;
	f->volume = volume;
	f->is_dir = S_ISDIR(file_inode(filp)->i_mode);
	f->sync_io = sync;
	f->granted_access = o->access ? o->access : GB_FILE_ALL_ACCESS;
	f->mode = o->options & GB_FILE_MODE_OPTIONS;
	*out = f;
	return STATUS_SUCCESS;
}

/* A volume itself, or a whole disk: for requests to the device, not for files */
static NTSTATUS gb_file_open_volume(const struct gb_volume *volume, const struct gb_storage_dev_info *disk, const struct gb_open *o,
				    ULONG oa_attrs, HANDLE *out_handle)
{
	struct gb_place top;
	struct file *filp;
	struct gb_file *f;
	char name[48];
	NTSTATUS st;

	if (disk && (o->options & GB_FILE_DIRECTORY_FILE))
		return GB_STATUS_NOT_A_DIRECTORY;
	if (o->disposition == GB_FILE_CREATE)
		return STATUS_OBJECT_NAME_COLLISION;
	snprintf(name, sizeof(name), GB_VOLUME_PREFIX "%u\\", volume->number);
	st = gb_place_find(NULL, name, GB_PLACE_ANY, &top);
	if (!NT_SUCCESS(st))
		return st;
	filp = gb_place_open(&top, O_RDONLY | O_DIRECTORY, 0);
	gb_place_put(&top);
	if (IS_ERR(filp))
		return gb_file_errno(PTR_ERR(filp));
	st = gb_open_object(filp, volume, o, oa_attrs, &f);
	if (!NT_SUCCESS(st))
		return st;
	f->is_dir = false;
	f->is_volume = true;
	f->vol_is_raw_disk = disk;
	f->vol_disk_num = disk ? disk->disk_num : 0;
	f->vol_part_num = disk ? 0 : volume->number;
	if (disk)
		snprintf(name, sizeof(name), "\\Device\\Harddisk%u\\DR%u", disk->disk_num, disk->disk_num);
	else
		name[strlen(name) - 1] = '\0';
	f->nt_name = kstrdup(name, GFP_KERNEL);
	st = f->nt_name ? gb_ob_create_handle(f, f->granted_access, oa_attrs & (GB_OBJ_INHERIT | GB_OBJ_KERNEL_HANDLE), out_handle) :
			  STATUS_NO_MEMORY;
	gb_ob_dereference(f);
	return st;
}

/* From the open file to the handle. @existed: it was there before. */
static NTSTATUS gb_open_finish(struct gb_file *f, const struct gb_open *o, bool existed, ULONG oa_attrs, HANDLE *out_handle)
{
	const bool replace = existed && !f->is_dir && gb_open_replaces(o);
	NTSTATUS st;

	if (!gb_file_set_name(f))
		return STATUS_NO_MEMORY;
	st = gb_share_join(f, gb_share_access(o->access, &f->filp->f_path), (u8)o->share);
	if (!NT_SUCCESS(st))
		return st; /* somebody else was faster: it is theirs */
	if (replace) /* not before it is clear that this program may do it */
		st = gb_file_errno(gb_vfs_truncate(&f->filp->f_path, 0));
	if (!NT_SUCCESS(st))
		return st;
	if (!existed || replace)
		gb_file_start_attributes(f, o->attrs, existed);
	f->delete_on_close = o->options & GB_FILE_DELETE_ON_CLOSE;
	f->fo.delete_pending = f->delete_on_close ? 1 : 0;
	st = gb_ob_create_handle(f, f->granted_access, oa_attrs & (GB_OBJ_INHERIT | GB_OBJ_KERNEL_HANDLE), out_handle);
	if (!NT_SUCCESS(st))
		f->delete_on_close = false;
	return st;
}

/* With GB_STATUS_REPARSE_NOT_HANDLED, `out_info` is the tag of the reparse point. */
static NTSTATUS gb_file_open_on_volume(HANDLE root_h, const char *name, const struct gb_open *o, ULONG oa_attrs, HANDLE *out_handle,
				       u64 *out_info)
{
	const unsigned int tries_most = 3; /* others make and remove the same file at the same time */
	unsigned int tries = 0;
	struct gb_place p;
	struct file *filp;
	struct gb_file *f;
	bool existed;
	NTSTATUS st;

	do {
		st = gb_file_place(root_h, name, gb_open_kind(o), &p);
		if (st == GB_STATUS_REPARSE_NOT_HANDLED && out_info)
			*out_info = p.tag;
		if (st == GB_STATUS_NOT_A_DIRECTORY && o->disposition == GB_FILE_CREATE) /* the link is there already */
			st = STATUS_OBJECT_NAME_COLLISION;
		if (!NT_SUCCESS(st))
			return st;
		if (!p.name[0] && !p.as_folder && !root_h) {
			gb_place_put(&p);
			if (out_info)
				*out_info = GB_FILE_OPENED;
			return gb_file_open_volume(p.volume, NULL, o, oa_attrs, out_handle);
		}
		existed = p.file.dentry;
		if (existed)
			st = gb_open_check(&p, o);
		else if (!gb_open_may_create(o))
			st = STATUS_OBJECT_NAME_NOT_FOUND;
		else if (p.as_folder && p.kind != GB_PLACE_FOLDER && !(o->options & GB_FILE_DIRECTORY_FILE))
			st = GB_STATUS_NOT_A_DIRECTORY;
		filp = NT_SUCCESS(st) ? gb_open_in_linux(&p, o) : NULL;
		gb_place_put(&p);
	} while (IS_ERR(filp) && (filp == ERR_PTR(-EEXIST) || filp == ERR_PTR(-ENOENT)) && ++tries < tries_most);
	if (!NT_SUCCESS(st))
		return st;
	if (IS_ERR(filp))
		return filp == ERR_PTR(-EROFS) ? STATUS_ACCESS_DENIED : gb_file_errno(PTR_ERR(filp));
	st = gb_open_object(filp, p.volume, o, oa_attrs, &f);
	if (!NT_SUCCESS(st))
		return st;
	st = gb_open_finish(f, o, existed, oa_attrs, out_handle);
	gb_ob_dereference(f);
	if (NT_SUCCESS(st) && out_info)
		*out_info = !existed ? GB_FILE_CREATED :
			    o->disposition == GB_FILE_SUPERSEDE ? GB_FILE_SUPERSEDED :
			    gb_open_replaces(o) ? GB_FILE_OVERWRITTEN : GB_FILE_OPENED;
	return st;
}

/* With GB_STATUS_REPARSE_NOT_HANDLED, `out_info` is the tag of the reparse point. */
static NTSTATUS gb_file_open_common(HANDLE root_h, const char *nt_raw, ULONG oa_attrs,
				    ACCESS_MASK desired_access, ULONG share_mode, ULONG create_disp,
				    ULONG create_opts, u32 file_attrs, u64 ea, u32 ea_len,
				    const u8 *raw_bytes, size_t raw_len,
				    HANDLE *out_handle, u64 *out_info)
{
	const bool want_dir = create_opts & GB_FILE_DIRECTORY_FILE, want_nondir = create_opts & GB_FILE_NON_DIRECTORY_FILE;
	char *norm, *nt_full;
	PVOID obj = NULL;
	struct gb_file *f;
	HANDLE h = NULL;
	u64 driver_info = 0;
	NTSTATUS st;

	if (!nt_raw || (!root_h && nt_raw[0] != '\\'))
		return STATUS_OBJECT_PATH_SYNTAX_BAD;
	norm = kmalloc(PATH_MAX, GFP_KERNEL);
	nt_full = kmalloc(PATH_MAX, GFP_KERNEL);
	if (!norm || !nt_full) {
		st = STATUS_NO_MEMORY;
		goto out_free;
	}

	/* Built-in devices with real File handles. */
	{
		u8 dk = GB_FILE_DEV_NONE;
		PVOID parent_obj = NULL;
		struct gb_audio_handle *audio_parent = NULL;
		struct gb_condrv_handle *condrv_parent = NULL;
		const char *dev_nt_name;
		u64 dev_info = GB_FILE_OPENED;

		if (!root_h) {
			nt_raw = gb_condrv_real_path(gb_file_strip_globalroot(nt_raw));
			if (strcmp(nt_raw, "\\") == 0) {
				st = STATUS_OBJECT_TYPE_MISMATCH;
				goto out_free;
			}
			if (!strncasecmp(nt_raw, "\\Device\\Mailslot", 16) &&
			    (nt_raw[16] == '\0' || nt_raw[16] == '\\')) {
				if (want_dir || nt_raw[16] == '\0' ||
				    (nt_raw[16] == '\\' && nt_raw[17] == '\0')) {
					dev_info = want_dir ? GB_FILE_CREATED : GB_FILE_OPENED;
					dk = GB_FILE_DEV_NPFS_DIR;
				} else {
					/* Only services may use the names behind this one. */
					st = strncasecmp(nt_raw + 17, "ProtectedPrefix", 15) ? STATUS_OBJECT_NAME_NOT_FOUND :
											       STATUS_OBJECT_NAME_INVALID;
					goto out_free;
				}
			}
		}
		dev_nt_name = nt_raw;

		if (!root_h) {
			if (strcasecmp(nt_raw, "\\Device\\DeviceApi\\CMApi") == 0 ||
			    strcasecmp(nt_raw, "\\Device\\DeviceApi") == 0)
				dk = GB_FILE_DEV_CMAPI;
			else if (!strcasecmp(nt_raw, GB_CMNOTIFY_PATH))
				dk = GB_FILE_DEV_CMNOTIFY;
			else if (gb_devquery_is_path(nt_raw))
				dk = GB_FILE_DEV_DEVQUERY;
			else if (gb_swdevice_is_path(nt_raw))
				dk = GB_FILE_DEV_SWDEVICE;
			else if (gb_condrv_is_path(nt_raw))
				dk = GB_FILE_DEV_CONDRV;
			else if (gb_afd_is_path(nt_raw))
				dk = GB_FILE_DEV_AFD;
			else if (!strcasecmp(nt_raw, GB_MOUNTMGR_PATH) ||
				 !strcasecmp(nt_raw, "\\??\\MountPointManager") ||
				 !strcasecmp(nt_raw, "\\Global??\\MountPointManager") ||
				 !strcasecmp(nt_raw, "\\DosDevices\\MountPointManager")) {
				dev_nt_name = GB_MOUNTMGR_PATH;
				dk = GB_FILE_DEV_MOUNTMGR;
			}
			else if (!strcasecmp(nt_raw, GB_NSI_PATH) ||
				 !strcasecmp(nt_raw, "\\??\\Nsi") ||
				 !strcasecmp(nt_raw, "\\Global??\\Nsi") ||
				 !strcasecmp(nt_raw, "\\DosDevices\\Nsi")) {
				dev_nt_name = GB_NSI_PATH;
				dk = GB_FILE_DEV_NSI;
			} else if (gb_null_is_path(nt_raw)) {
				dev_nt_name = GB_NULL_PATH;
				dev_info = 0;
				dk = GB_FILE_DEV_NULL;
			} else if (gb_audio_match_path(nt_raw, NULL))
				dk = GB_FILE_DEV_AUDIO;
		} else {
			if (NT_SUCCESS(gb_ob_reference_by_handle(root_h, gb_io_file_object_type,
								 &parent_obj, NULL))) {
				struct gb_file *pf = parent_obj;

				if (pf->audio && gb_audio_is_pin_subpath(nt_raw)) {
					audio_parent = pf->audio;
					dk = GB_FILE_DEV_AUDIO;
				} else if (pf->condrv) {
					condrv_parent = pf->condrv;
					dk = GB_FILE_DEV_CONDRV;
				} else {
					gb_ob_dereference(parent_obj);
					parent_obj = NULL;
				}
			}
		}
		if (dk == GB_FILE_DEV_NONE &&
		    gb_npfs_normalize_dir_path(root_h, nt_raw, want_dir, want_nondir,
					       norm, GLASSBONE_MAX_WIN_PATH,
					       nt_full, GLASSBONE_MAX_WIN_PATH)) {
			st = gb_npfs_dir_open_or_create(norm, create_disp, &dev_info);
			if (!NT_SUCCESS(st))
				goto out_free;
			dev_nt_name = nt_full;
			dk = GB_FILE_DEV_NPFS_DIR;
		}
		if (dk != GB_FILE_DEV_NONE) {
			st = gb_file_new_builtin(oa_attrs, dk, dev_nt_name, dev_nt_name,
						 dk == GB_FILE_DEV_CMNOTIFY ? gb_cmnotify_size() : 0, &f);
			if (!NT_SUCCESS(st)) {
				if (parent_obj)
					gb_ob_dereference(parent_obj);
				goto out_free;
			}
			obj = f;
			f->delete_on_close = (dk == GB_FILE_DEV_NPFS_DIR) &&
					     ((create_opts & GB_FILE_DELETE_ON_CLOSE) != 0);
			f->fo.delete_pending = f->delete_on_close ? 1 : 0;
			f->granted_access = desired_access ? desired_access : GB_FILE_ALL_ACCESS;
			if (dk == GB_FILE_DEV_AFD || dk == GB_FILE_DEV_CMNOTIFY) {
				if (!f->nt_name_w) {
					st = STATUS_NO_MEMORY;
					goto device_fail;
				}
				if (oa_attrs & GB_OBJ_KERNEL_HANDLE) {
					st = STATUS_ACCESS_DENIED;
					goto device_fail;
				}
				if (want_dir || (create_disp != GB_FILE_OPEN &&
				    create_disp != GB_FILE_OPEN_IF && create_disp != GB_FILE_CREATE)) {
					st = STATUS_INVALID_PARAMETER;
					goto device_fail;
				}
				f->granted_access = desired_access & 0x0fffffff;
				if (desired_access & 0x10000000U)
					f->granted_access |= GB_FILE_ALL_ACCESS;
				if (desired_access & 0x80000000U)
					f->granted_access |= 0x120089U;
				if (desired_access & 0x40000000U)
					f->granted_access |= 0x120116U;
				f->fo.read_access = !!(f->granted_access & 1U);
				f->fo.write_access = !!(f->granted_access & 2U);
				if (dk == GB_FILE_DEV_CMNOTIFY) {
					f->cmnotify = gb_cmnotify_create(f + 1);
				} else {
					/* Without the description of a socket it is a file for polls, whatever its name. */
					st = gb_afd_open(&f->afd, !ea_len, ea, ea_len);
				}
				if (!NT_SUCCESS(st))
					goto device_fail;
			} else if (dk == GB_FILE_DEV_NULL) {
				f->granted_access = gb_ob_map_object_access(f, desired_access);
			} else if (dk == GB_FILE_DEV_DEVQUERY) {
				st = gb_devquery_open(f);
				if (!NT_SUCCESS(st)) {
					f->dev_kind = GB_FILE_DEV_NONE;
					goto device_fail;
				}
			} else if (dk == GB_FILE_DEV_SWDEVICE) {
				st = gb_swdevice_open(f);
				if (!NT_SUCCESS(st)) {
					f->dev_kind = GB_FILE_DEV_NONE;
					goto device_fail;
				}
			} else if (dk == GB_FILE_DEV_CONDRV) {
				f->granted_access = desired_access;
				st = gb_condrv_open(&f->condrv, condrv_parent, nt_raw, &f->granted_access,
						    share_mode, ea, ea_len);
				/* The driver keeps no names: all its files are called like the device. */
				strscpy(nt_full, "\\Device\\ConDrv", GLASSBONE_MAX_WIN_PATH);
				if (parent_obj) {
					gb_ob_dereference(parent_obj);
					parent_obj = NULL;
				}
				if (!NT_SUCCESS(st))
					goto device_fail;
				if (nt_full[0]) {
					char *cn = kstrdup(nt_full, GFP_KERNEL);

					if (cn) {
						size_t n = strlen(cn), j;
						WCHAR *cnw = kmalloc_array(n + 1, sizeof(WCHAR),
									   GFP_KERNEL);

						kfree(f->nt_name);
						f->nt_name = cn;
						if (cnw) {
							for (j = 0; j < n; j++)
								cnw[j] = (WCHAR)(unsigned char)cn[j];
							cnw[n] = 0;
							kfree(f->nt_name_w);
							f->nt_name_w = cnw;
							f->fo.file_name.Length = (u16)(n * 2);
							f->fo.file_name.MaximumLength =
								(u16)((n + 1) * 2);
							f->fo.file_name.Buffer = f->nt_name_w;
						}
					}
				}
				dev_info = (create_disp == GB_FILE_CREATE) ?
					   GB_FILE_CREATED : GB_FILE_OPENED;
			} else if (dk == GB_FILE_DEV_AUDIO) {
				st = gb_audio_open(&f->audio, audio_parent, nt_raw,
						   raw_bytes, raw_len);
				if (parent_obj) {
					gb_ob_dereference(parent_obj);
					parent_obj = NULL;
				}
				if (!NT_SUCCESS(st))
					goto device_fail;
			}
			f->mode = create_opts & GB_FILE_MODE_OPTIONS;
			f->sync_io = (create_opts & (GB_FILE_SYNCHRONOUS_IO_ALERT |
						     GB_FILE_SYNCHRONOUS_IO_NONALT)) != 0;
			st = gb_ob_create_handle(obj, f->granted_access,
						 oa_attrs & (GB_OBJ_INHERIT | GB_OBJ_KERNEL_HANDLE),
						 &h);
device_fail:
			if (parent_obj)
				gb_ob_dereference(parent_obj);
			gb_ob_dereference(obj);
			if (!NT_SUCCESS(st))
				goto out_free;
			*out_handle = h;
			if (out_info)
				*out_info = dev_info;
			st = STATUS_SUCCESS;
			goto out_free;
		}
	}

	if (!root_h && !(oa_attrs & GB_OBJ_KERNEL_HANDLE)) {
		st = gb_devfile_open(nt_raw, desired_access, share_mode, create_opts, create_disp, file_attrs, ea, ea_len, &obj,
				     &driver_info);
		if (st != STATUS_OBJECT_NAME_NOT_FOUND) {
			if (!NT_SUCCESS(st))
				goto out_free;
			f = obj;
			f->dev_kind = GB_FILE_DEV_DRIVER;
			f->mode = create_opts & GB_FILE_MODE_OPTIONS;
			st = gb_ob_create_handle(obj, f->granted_access, oa_attrs & GB_OBJ_INHERIT, &h);
			if (!NT_SUCCESS(st))
				gb_nt_device_file_cleanup(f);
			gb_ob_dereference(obj);
			if (!NT_SUCCESS(st))
				goto out_free;
			*out_handle = h;
			if (out_info)
				*out_info = driver_info ?: GB_FILE_OPENED;
			goto out_free;
		}
	}

	{
		const struct gb_open o = {
			.access = desired_access, .share = share_mode, .disposition = create_disp, .options = create_opts,
			.attrs = file_attrs,
		};
		struct gb_storage_dev_info disk;

		if (gb_file_parse_storage_device_path(root_h, nt_raw, &disk)) {
			const u32 partition = clamp_t(u32, disk.part_num, 1, GB_VOLUMES);

			st = gb_file_open_volume(&gb_volumes[partition - 1], disk.is_raw_disk ? &disk : NULL, &o, oa_attrs, out_handle);
			if (NT_SUCCESS(st) && out_info)
				*out_info = GB_FILE_OPENED;
		} else {
			st = gb_file_open_on_volume(root_h, nt_raw, &o, oa_attrs, out_handle, out_info);
		}
	}

out_free:
	kfree(norm);
	kfree(nt_full);
	return st;
}

static u64 gb_file_own_number(const struct gb_file *f)
{
	return f->volume ? gb_file_number(f->volume, &f->filp->f_path) : file_inode(f->filp)->i_ino;
}

static NTSTATUS gb_file_query_info_buf(struct gb_file *f, u32 info_class, u8 *buf, u32 len,
				       u32 *out_written)
{
	struct inode *inode;
	struct gb_file_view view;
	u64 fsz, alloc_sz;
	u32 attrs, tag;

	if (f->condrv)
		return gb_condrv_query_info(f->granted_access, f->mode, f->sync_io, info_class, buf, len, out_written);
	if (!f->filp) {
		*out_written = 0;
		if (info_class == 9 || info_class == 48) {
			u32 name_bytes = f->fo.file_name.Length;
			u32 need = 4 + name_bytes;

			if (len < 4)
				return STATUS_INFO_LENGTH_MISMATCH;
			memcpy(buf, &name_bytes, 4);
			if (len < need) {
				u32 avail = len - 4;

				if (avail && f->nt_name_w)
					memcpy(buf + 4, f->nt_name_w, avail);
				*out_written = len;
				return GB_STATUS_BUFFER_OVERFLOW;
			}
			if (name_bytes && f->nt_name_w)
				memcpy(buf + 4, f->nt_name_w, name_bytes);
			*out_written = need;
			return STATUS_SUCCESS;
		}
		if (f->dev_kind == GB_FILE_DEV_NPFS_DIR) {
			if (info_class == 4) { /* FileBasicInformation (40B) */
				if (len < 40)
					return STATUS_INFO_LENGTH_MISMATCH;
				memset(buf, 0, 40);
				*(u64 *)(buf + 0) = GB_EPOCH_DIFF_100NS;
				*(u64 *)(buf + 8) = GB_EPOCH_DIFF_100NS;
				*(u64 *)(buf + 16) = GB_EPOCH_DIFF_100NS;
				*(u64 *)(buf + 24) = GB_EPOCH_DIFF_100NS;
				*(u32 *)(buf + 32) = GB_FILE_ATTR_DIRECTORY;
				*out_written = 40;
				return STATUS_SUCCESS;
			}
			if (info_class == 5) { /* FileStandardInformation (24B) */
				if (len < 24)
					return STATUS_INFO_LENGTH_MISMATCH;
				memset(buf, 0, 24);
				*(u32 *)(buf + 16) = 1U; /* NumberOfLinks */
				buf[20] = f->delete_on_close ? 1 : 0;
				buf[21] = 1; /* Directory */
				*out_written = 24;
				return STATUS_SUCCESS;
			}
			if (info_class == 35) { /* FileAttributeTagInformation (8B) */
				if (len < 8)
					return STATUS_INFO_LENGTH_MISMATCH;
				*(u32 *)(buf + 0) = GB_FILE_ATTR_DIRECTORY;
				*(u32 *)(buf + 4) = 0U;
				*out_written = 8;
				return STATUS_SUCCESS;
			}
		}
		return GB_STATUS_INVALID_DEV_REQ;
	}
	inode = file_inode(f->filp);
	if (info_class == 4 || info_class == 18 || info_class == 34 || info_class == 35 || info_class == 68)
		gb_file_look(&f->filp->f_path, &view);
	else
		memset(&view, 0, sizeof(view));
	fsz = (f->is_dir || f->is_volume) ? 0 : (u64)i_size_read(inode);
	alloc_sz = ALIGN(fsz, 4096ULL);
	attrs = view.attrs;
	tag = view.tag;

	*out_written = 0;
	switch (info_class) {
	case 4: { /* FileBasicInformation (40B) */
		FILE_BASIC_INFORMATION bi;

		if (len < sizeof(bi))
			return STATUS_INFO_LENGTH_MISMATCH;
		memset(&bi, 0, sizeof(bi));
		bi.CreationTime.QuadPart = (LONGLONG)view.created;
		bi.LastAccessTime.QuadPart = (LONGLONG)view.accessed;
		bi.LastWriteTime.QuadPart = (LONGLONG)view.written;
		bi.ChangeTime.QuadPart = (LONGLONG)view.changed;
		bi.FileAttributes = attrs;
		memcpy(buf, &bi, sizeof(bi));
		*out_written = sizeof(bi);
		return STATUS_SUCCESS;
	}
	case 5: { /* FileStandardInformation (24B) */
		FILE_STANDARD_INFORMATION si;

		if (len < sizeof(si))
			return STATUS_INFO_LENGTH_MISMATCH;
		memset(&si, 0, sizeof(si));
		si.AllocationSize.QuadPart = (LONGLONG)alloc_sz;
		si.EndOfFile.QuadPart = (LONGLONG)fsz;
		si.NumberOfLinks = gb_inode_links(inode);
		si.DeletePending = f->delete_on_close || gb_share_is_doomed(f);
		si.Directory = f->is_dir ? 1 : 0;
		memcpy(buf, &si, sizeof(si));
		*out_written = sizeof(si);
		return STATUS_SUCCESS;
	}
	case 6: { /* FileInternalInformation (8B) */
		u64 ino = gb_file_own_number(f);

		if (len < 8)
			return STATUS_INFO_LENGTH_MISMATCH;
		memcpy(buf, &ino, 8);
		*out_written = 8;
		return STATUS_SUCCESS;
	}
	case 7: { /* FileEaInformation (4B) */
		u32 ea = 0;

		if (len < 4)
			return STATUS_INFO_LENGTH_MISMATCH;
		memcpy(buf, &ea, 4);
		*out_written = 4;
		return STATUS_SUCCESS;
	}
	case 8: { /* FileAccessInformation (4B) */
		if (len < 4)
			return STATUS_INFO_LENGTH_MISMATCH;
		memcpy(buf, &f->granted_access, 4);
		*out_written = 4;
		return STATUS_SUCCESS;
	}
	case 9:   /* FileNameInformation */
	case 48: { /* FileNormalizedNameInformation */
		return gb_file_put_name_info(f, buf, len, out_written);
	}
	case 14: { /* FilePositionInformation (8B) */
		s64 pos = (s64)f->filp->f_pos;

		if (len < 8)
			return STATUS_INFO_LENGTH_MISMATCH;
		memcpy(buf, &pos, 8);
		*out_written = 8;
		return STATUS_SUCCESS;
	}
	case 16: { /* FileModeInformation (4B) */
		if (len < 4)
			return STATUS_INFO_LENGTH_MISMATCH;
		memcpy(buf, &f->mode, 4);
		*out_written = 4;
		return STATUS_SUCCESS;
	}
	case GB_INFO_NOTIFICATION: {
		const u32 modes = f->completion_modes;

		if (len < sizeof(modes))
			return STATUS_INFO_LENGTH_MISMATCH;
		memcpy(buf, &modes, sizeof(modes));
		*out_written = sizeof(modes);
		return STATUS_SUCCESS;
	}
	case 17: { /* FileAlignmentInformation (4B) */
		u32 align = 0;

		if (len < 4)
			return STATUS_INFO_LENGTH_MISMATCH;
		memcpy(buf, &align, 4);
		*out_written = 4;
		return STATUS_SUCCESS;
	}
	case 18: { /* FileAllInformation (100B header + UTF-16 name) */
		u32 name_bytes = f->fo.file_name.Length;
		u32 hdr_sz = 100;
		u32 need = hdr_sz + name_bytes;
		FILE_BASIC_INFORMATION bi;
		FILE_STANDARD_INFORMATION si;
		u64 ino = gb_file_own_number(f);
		s64 pos = (s64)f->filp->f_pos;

		if (len < hdr_sz)
			return STATUS_INFO_LENGTH_MISMATCH;
		memset(buf, 0, hdr_sz);
		memset(&bi, 0, sizeof(bi));
		bi.CreationTime.QuadPart = (LONGLONG)view.created;
		bi.LastAccessTime.QuadPart = (LONGLONG)view.accessed;
		bi.LastWriteTime.QuadPart = (LONGLONG)view.written;
		bi.ChangeTime.QuadPart = (LONGLONG)view.changed;
		bi.FileAttributes = attrs;
		memset(&si, 0, sizeof(si));
		si.AllocationSize.QuadPart = (LONGLONG)alloc_sz;
		si.EndOfFile.QuadPart = (LONGLONG)fsz;
		si.NumberOfLinks = gb_inode_links(inode);
		si.DeletePending = f->delete_on_close || gb_share_is_doomed(f);
		si.Directory = f->is_dir ? 1 : 0;

		memcpy(buf + 0, &bi, sizeof(bi));          /* 0..40 */
		memcpy(buf + 40, &si, sizeof(si));         /* 40..64 */
		memcpy(buf + 64, &ino, 8);                 /* 64..72 Internal */
		/* 72..76 Ea = 0 */
		memcpy(buf + 76, &f->granted_access, 4);   /* 76..80 Access */
		memcpy(buf + 80, &pos, 8);                 /* 80..88 Position */
		memcpy(buf + 88, &f->mode, 4);             /* 88..92 Mode */
		/* 92..96 Alignment = 0 */
		memcpy(buf + 96, &name_bytes, 4);          /* 96..100 NameLength */
		if (len < need) {
			u32 avail = len - hdr_sz;

			if (avail && f->nt_name_w)
				memcpy(buf + hdr_sz, f->nt_name_w, avail);
			*out_written = len;
			return GB_STATUS_BUFFER_OVERFLOW;
		}
		if (name_bytes && f->nt_name_w)
			memcpy(buf + hdr_sz, f->nt_name_w, name_bytes);
		*out_written = need;
		return STATUS_SUCCESS;
	}
	case 34: { /* FileNetworkOpenInformation (56B) */
		struct gb_file_network_open_info_u ni;

		if (len < sizeof(ni))
			return STATUS_INFO_LENGTH_MISMATCH;
		memset(&ni, 0, sizeof(ni));
		ni.creation_time = (s64)view.created;
		ni.last_access_time = (s64)view.accessed;
		ni.last_write_time = (s64)view.written;
		ni.change_time = (s64)view.changed;
		ni.allocation_size = (s64)alloc_sz;
		ni.end_of_file = (s64)fsz;
		ni.file_attributes = attrs;
		memcpy(buf, &ni, sizeof(ni));
		*out_written = sizeof(ni);
		return STATUS_SUCCESS;
	}
	case 55: /* FileRemoteProtocolInformation (116B): only network files have it */
		return len < 116U ? STATUS_INFO_LENGTH_MISMATCH : STATUS_INVALID_PARAMETER;
	case 51: { /* FileIsRemoteDeviceInformation (1B BOOLEAN) */
		if (len < 1)
			return STATUS_INFO_LENGTH_MISMATCH;
		buf[0] = 0; /* local filesystem */
		*out_written = 1;
		return STATUS_SUCCESS;
	}
	case 35: { /* FileAttributeTagInformation (8B) */
		u32 tag_info[2] = { attrs, tag };

		if (len < 8)
			return STATUS_INFO_LENGTH_MISMATCH;
		memcpy(buf, tag_info, 8);
		*out_written = 8;
		return STATUS_SUCCESS;
	}
	case 43: { /* FileIoPriorityHintInformation (4B) */
		u32 prio = 2U; /* IoPriorityNormal */

		if (len < 4)
			return STATUS_INFO_LENGTH_MISMATCH;
		memcpy(buf, &prio, 4);
		*out_written = 4;
		return STATUS_SUCCESS;
	}
	case 59: { /* FileIdInformation (24B: VolumeSerialNumber + 128-bit FileId) */
		u64 info[3] = { f->volume ? gb_volume_serial(f->volume->letter) : 0, gb_file_own_number(f), 0 };

		if (len < sizeof(info))
			return STATUS_INFO_LENGTH_MISMATCH;
		memcpy(buf, info, sizeof(info));
		*out_written = sizeof(info);
		return STATUS_SUCCESS;
	}
	case 68: { /* FileStatInformation (72B, public WDK FILE_STAT_INFORMATION) */
		struct {
			s64 file_id;
			s64 creation_time;
			s64 last_access_time;
			s64 last_write_time;
			s64 change_time;
			s64 allocation_size;
			s64 end_of_file;
			u32 file_attributes;
			u32 reparse_tag;
			u32 number_of_links;
			u32 effective_access;
		} st_info;

		if (len < sizeof(st_info))
			return STATUS_INFO_LENGTH_MISMATCH;
		memset(&st_info, 0, sizeof(st_info));
		st_info.file_id = (s64)gb_file_own_number(f);
		st_info.creation_time = (s64)view.created;
		st_info.last_access_time = (s64)view.accessed;
		st_info.last_write_time = (s64)view.written;
		st_info.change_time = (s64)view.changed;
		st_info.allocation_size = (s64)alloc_sz;
		st_info.end_of_file = (s64)fsz;
		st_info.file_attributes = attrs;
		st_info.reparse_tag = tag;
		st_info.number_of_links = gb_inode_links(inode);
		st_info.effective_access = f->granted_access;
		memcpy(buf, &st_info, sizeof(st_info));
		*out_written = sizeof(st_info);
		return STATUS_SUCCESS;
	}
	case 71:   /* FileCaseSensitiveInformation (4B) */
	case 74: { /* FileStorageReserveIdInformation (4B) */
		u32 flags = 0U;

		if (len < 4)
			return STATUS_INFO_LENGTH_MISMATCH;
		memcpy(buf, &flags, 4);
		*out_written = 4;
		return STATUS_SUCCESS;
	}
	default:
		if (unlikely(gb_trace_session))
			pr_info_ratelimited("glassbone[file]: unhandled QueryInfo class=%u len=%u path='%s'\n",
					    info_class, len, f->nt_name ? f->nt_name : "");
		return STATUS_INVALID_INFO_CLASS;
	}
}


/*
 * ---- Another name for a file or folder ----
 *
 * samples/file_rename has what Windows 11 does, case by case. Nothing is copied: the file stays the same one, with its
 * attributes, its security and all who have it open.
 */
#define GB_RENAME_INFO_BYTES      24U /* FILE_RENAME_INFORMATION; the name begins in front of its end */
#define GB_RENAME_NAME_AT         20U
#define GB_RENAME_REPLACE         0x01U
#define GB_RENAME_POSIX           0x02U
#define GB_RENAME_IGNORE_READONLY 0x40U
#define GB_NTFS_NAME_CHARS        255U

struct gb_new_name {
	struct gb_place place;   /* .file: what has the name now */
	char name[NAME_MAX + 1]; /* the new one, spelled as it was asked for */
};

/* Whether NTFS takes it for the name of a file. A colon would name a stream of the file, which is not possible here. */
static bool gb_file_name_is_good(const char *name)
{
	const char *p;

	if (!name[0] || !strcmp(name, ".") || !strcmp(name, ".."))
		return false;
	for (p = name; *p; p++)
		if ((u8)*p < ' ' || strchr("\"*/:<>?\\|", *p))
			return false;
	return gb_name_to_wide(name, strlen(name), NULL, 0) <= GB_NTFS_NAME_CHARS;
}

/* The place for a name in the folder that has the file */
static NTSTATUS gb_rename_beside(const struct gb_file *f, const char *name, struct gb_place *place)
{
	const struct path folder = { .mnt = f->filp->f_path.mnt, .dentry = dget_parent(f->filp->f_path.dentry) };
	const struct gb_place_start start = { .folder = &folder, .nt_name = READ_ONCE(f->nt_name) };
	const NTSTATUS st = gb_place_find(&start, name, GB_PLACE_LINK_ITSELF, place);

	dput(folder.dentry);
	return st;
}

/* Reads what the program asks for: a name alone, a whole path, or a path in the folder @root. */
static NTSTATUS gb_rename_read_name(const struct gb_file *f, HANDLE root, const char *name, struct gb_new_name *n)
{
	size_t end = strlen(name), at;
	NTSTATUS st;

	while (end > 1 && name[end - 1] == '\\')
		end--;
	for (at = end; at && name[at - 1] != '\\'; at--)
		;
	if (end - at >= sizeof(n->name))
		return STATUS_OBJECT_NAME_INVALID;
	memcpy(n->name, name + at, end - at);
	n->name[end - at] = '\0';

	if (!root && name[0] != '\\') { /* it stays in its folder */
		if (!gb_file_name_is_good(name))
			return STATUS_OBJECT_NAME_INVALID;
		return gb_rename_beside(f, name, &n->place);
	}
	if (root && name[0] == '\\')
		return STATUS_INVALID_PARAMETER;
	if (strchr(name, '/'))
		return STATUS_OBJECT_NAME_INVALID;
	st = gb_file_any_place(root, name, GB_PLACE_LINK_ITSELF, &n->place);
	if (st == STATUS_NOT_SUPPORTED)
		return GB_STATUS_NOT_SAME_DEVICE;
	if (NT_SUCCESS(st) && !gb_file_name_is_good(n->name))
		st = STATUS_OBJECT_NAME_INVALID;
	return st;
}

/* A folder keeps its name as long as anything in it is open. */
static bool gb_share_is_used_below(struct dentry *folder)
{
	struct gb_share *s;
	int i;

	lockdep_assert_held(&gb_share_lock);
	hash_for_each(gb_shares, i, s, node) {
		struct dentry *open = list_first_entry(&s->members, struct gb_file, share_link)->filp->f_path.dentry;

		if (open != folder && !d_unhashed(open) && is_subdir(open, folder))
			return true;
	}
	return false;
}

/* Whether the file or folder that has the name may go */
static NTSTATUS gb_rename_may_replace(const struct gb_file *f, const struct path *target, u32 flags)
{
	const struct gb_share *s = gb_share_find(d_inode(target->dentry));
	const bool is_dir = d_is_dir(target->dentry), posix = flags & GB_RENAME_POSIX;
	struct gb_file_view view;

	if (!(flags & GB_RENAME_REPLACE))
		return STATUS_OBJECT_NAME_COLLISION;
	if (s && s->doomed.dentry)
		return STATUS_DELETE_PENDING;
	if (posix && is_dir != f->is_dir)
		return is_dir ? GB_STATUS_FILE_IS_A_DIRECTORY : GB_STATUS_NOT_A_DIRECTORY;
	if (is_dir ? !posix : gb_image_runs(d_inode(target->dentry)))
		return STATUS_ACCESS_DENIED;
	gb_file_look(target, &view);
	if (!is_dir && (view.attrs & GB_FILE_ATTR_READONLY) && !(flags & GB_RENAME_IGNORE_READONLY))
		return STATUS_ACCESS_DENIED;
	if (!s || !s->files)
		return STATUS_SUCCESS;
	if (!posix)
		return STATUS_ACCESS_DENIED;
	return s->share_delete < s->opens ? STATUS_SHARING_VIOLATION : STATUS_SUCCESS;
}

static NTSTATUS gb_rename_now(struct gb_file *f, struct gb_new_name *n, u32 flags)
{
	const struct path *from = &f->filp->f_path, *folder = &n->place.folder, *target = &n->place.file;
	const bool same = target->dentry == from->dentry;
	bool replace = target->dentry && !same;
	NTSTATUS st;
	int err;

	lockdep_assert_held(&gb_share_lock);
	if ((f->share && f->share->doomed.dentry) || (f->delete_on_close && f->delete_posix))
		return STATUS_ACCESS_DENIED; /* it goes with its old name */
	if (f->is_dir) {
		if (is_subdir(folder->dentry, from->dentry))
			return folder->dentry == from->dentry ? STATUS_INVALID_PARAMETER : STATUS_ACCESS_DENIED;
		if (gb_share_is_used_below(from->dentry))
			return STATUS_ACCESS_DENIED;
	}
	if (same && !strcmp(n->place.name, n->name))
		return STATUS_SUCCESS;
	if (replace) {
		st = gb_rename_may_replace(f, target, flags);
		if (!NT_SUCCESS(st))
			return st;
	}
	err = gb_folder_expect(folder, from) ?: gb_file_keep_number(from);
	/* Linux does not put a folder in place of a file, and takes two names of one file for the same. */
	if (!err && replace && !d_is_dir(target->dentry) && (f->is_dir || d_inode(target->dentry) == file_inode(f->filp))) {
		err = gb_vfs_remove(target);
		replace = false;
	}
	/* Another spelling of the name that is there makes room for the new one. */
	if (!err && replace && strcmp(n->place.name, n->name)) {
		err = gb_vfs_remove(target);
		replace = false;
	}
	return gb_file_errno(err ? err : gb_vfs_rename(from, folder, n->name, replace));
}

/* One more name for a file. What has it goes under the same conditions as when a file is renamed. */
static NTSTATUS gb_link_now(struct gb_file *f, struct gb_new_name *n, u32 flags)
{
	const struct path *from = &f->filp->f_path;
	NTSTATUS st;
	int err;

	lockdep_assert_held(&gb_share_lock);
	if ((f->share && f->share->doomed.dentry) || (f->delete_on_close && f->delete_posix))
		return STATUS_ACCESS_DENIED;
	if (n->place.file.dentry) {
		st = gb_rename_may_replace(f, &n->place.file, flags);
		if (!NT_SUCCESS(st))
			return st;
		err = gb_vfs_remove(&n->place.file);
		if (err)
			return gb_file_errno(err);
	}
	err = gb_folder_expect_link(&n->place.folder, from) ?: gb_file_keep_number(from);
	return gb_file_errno(err ? err : gb_vfs_link(from, &n->place.folder, n->name));
}

/* Everybody who has the file open sees the new name. */
static void gb_rename_tell(struct gb_file *f)
{
	struct gb_file *other;

	lockdep_assert_held(&gb_share_lock);
	if (!f->share) {
		(void)gb_file_set_name(f);
		return;
	}
	list_for_each_entry(other, &f->share->members, share_link)
		(void)gb_file_set_name(other);
}

/* A name in something that is no folder is wrong in another way when a link is to be made. */
static bool gb_link_is_in_file(HANDLE root, char *name)
{
	char *last = strrchr(name, '\\');
	struct gb_place place;
	bool in_file;

	if (!last || last == name)
		return false;
	*last = '\0';
	in_file = NT_SUCCESS(gb_file_any_place(root, name, GB_PLACE_ANY, &place));
	if (in_file) {
		in_file = place.file.dentry && !d_is_dir(place.file.dentry);
		gb_place_put(&place);
	}
	return in_file;
}

/* Another name in place of the old one (`is_link`: next to it) */
static NTSTATUS gb_file_rename_buf(struct gb_file *f, ACCESS_MASK granted, bool is_link, bool is_ex, const u8 *buf, u32 len)
{
	struct gb_new_name *n;
	char *name = NULL;
	u32 flags, bytes;
	HANDLE root;
	NTSTATUS st;

	if (len < GB_RENAME_INFO_BYTES)
		return STATUS_INFO_LENGTH_MISMATCH;
	if (!is_link && !(granted & GB_ACCESS_DELETES))
		return STATUS_ACCESS_DENIED;
	if (!gb_file_on_volume(f))
		return GB_STATUS_INVALID_DEV_REQ;
	if (is_link && f->is_dir)
		return GB_STATUS_FILE_IS_A_DIRECTORY;
	memcpy(&flags, buf, sizeof(flags));
	if (!is_ex)
		flags = buf[0] ? GB_RENAME_REPLACE : 0;
	memcpy(&root, buf + 8, sizeof(root));
	memcpy(&bytes, buf + 16, sizeof(bytes));
	if (!bytes || bytes % sizeof(WCHAR) || bytes > len - GB_RENAME_NAME_AT)
		return STATUS_INVALID_PARAMETER;
	st = gb_file_name_alloc((const WCHAR *)(buf + GB_RENAME_NAME_AT), bytes / sizeof(WCHAR), &name);
	if (!NT_SUCCESS(st))
		return st;
	n = kzalloc(sizeof(*n), GFP_KERNEL);
	if (!n) {
		kfree(name);
		return STATUS_NO_MEMORY;
	}
	st = gb_rename_read_name(f, root, name, n);
	if (is_link && st == GB_STATUS_OBJECT_PATH_NOT_FND && gb_link_is_in_file(root, name))
		st = STATUS_INVALID_PARAMETER;
	if (!NT_SUCCESS(st))
		goto out;
	/* A link that replaces the name of its own file only spells it anew. */
	if (is_link && flags & GB_RENAME_REPLACE && n->place.file.dentry == f->filp->f_path.dentry)
		is_link = false;
	mutex_lock(&gb_share_lock);
	st = is_link ? gb_link_now(f, n, flags) : gb_rename_now(f, n, flags);
	if (NT_SUCCESS(st) && !is_link)
		gb_rename_tell(f);
	mutex_unlock(&gb_share_lock);
out:
	gb_place_put(&n->place);
	kfree(n);
	kfree(name);
	return st;
}

/* Windows only ever adds modes, and does not mind bits without a meaning. The caller holds io_lock. */
static NTSTATUS gb_file_add_modes(struct gb_file *f, const u8 *buf, u32 len)
{
	u32 modes;

	if (len < sizeof(modes))
		return STATUS_INFO_LENGTH_MISMATCH;
	if (f->sync_io)
		return STATUS_INVALID_PARAMETER;
	memcpy(&modes, buf, sizeof(modes));
	f->completion_modes |= modes & GB_COMPLETION_MODES;
	return STATUS_SUCCESS;
}

static NTSTATUS gb_file_set_info_buf(struct gb_file *f, ACCESS_MASK granted, u32 info_class,
				     const u8 *buf, u32 len)
{
	switch (info_class) {
	case 4: { /* FileBasicInformation */
		FILE_BASIC_INFORMATION bi;

		if (len < sizeof(bi))
			return STATUS_INFO_LENGTH_MISMATCH;
		memcpy(&bi, buf, sizeof(bi));
		return gb_file_set_basic(f, granted, &bi);
	}
	case 10: /* FileRenameInformation */
	case 65: /* FileRenameInformationEx */
		return gb_file_rename_buf(f, granted, false, info_class == 65, buf, len);
	case 11: /* FileLinkInformation */
	case 72: /* FileLinkInformationEx */
		return gb_file_rename_buf(f, granted, true, info_class == 72, buf, len);
	case 13: /* FileDispositionInformation */
		if (len < 1)
			return STATUS_INFO_LENGTH_MISMATCH;
		if (buf[0] && (gb_file_attributes(f) & GB_FILE_ATTR_READONLY))
			return STATUS_CANNOT_DELETE;
		if (buf[0] && f->is_dir && gb_file_on_volume(f) && gb_dir_has_entries(f))
			return GB_STATUS_DIRECTORY_NOT_EMPTY;
		if (buf[0] && f->filp && gb_image_runs(file_inode(f->filp)))
			return STATUS_CANNOT_DELETE;
		f->delete_on_close = (buf[0] != 0);
		f->delete_posix = false;
		f->fo.delete_pending = f->delete_on_close ? 1 : 0;
		if (f->delete_on_close && f->is_dir && f->filp)
			gb_folder_removed(file_inode(f->filp));
		return gb_share_doom(f, f->delete_on_close);
	case 64: { /* FileDispositionInformationEx */
		u32 flags;

		if (len < 4)
			return STATUS_INFO_LENGTH_MISMATCH;
		memcpy(&flags, buf, 4);
		if ((flags & 1U) && !(flags & 0x10U) && /* FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE */
		    (gb_file_attributes(f) & GB_FILE_ATTR_READONLY))
			return STATUS_CANNOT_DELETE;
		if ((flags & 1U) && f->is_dir && gb_file_on_volume(f) && gb_dir_has_entries(f))
			return GB_STATUS_DIRECTORY_NOT_EMPTY;
		if ((flags & 1U) && f->filp && gb_image_runs(file_inode(f->filp)))
			return STATUS_CANNOT_DELETE;
		f->delete_on_close = (flags & 1U) != 0;
		f->delete_posix = (flags & 3U) == 3U; /* FILE_DISPOSITION_POSIX_SEMANTICS */
		f->fo.delete_pending = f->delete_on_close ? 1 : 0;
		return gb_share_doom(f, f->delete_on_close && !f->delete_posix);
	}
	case 14: { /* FilePositionInformation */
		s64 pos;

		if (len < 8)
			return STATUS_INFO_LENGTH_MISMATCH;
		memcpy(&pos, buf, 8);
		if (pos < 0)
			return STATUS_INVALID_PARAMETER;
		if (!f->filp)
			return f->condrv ? STATUS_SUCCESS : GB_STATUS_INVALID_DEV_REQ;
		f->filp->f_pos = (loff_t)pos;
		f->fo.current_byte_offset = pos;
		return STATUS_SUCCESS;
	}
	case 16: { /* FileModeInformation */
		if (len < 4)
			return STATUS_INFO_LENGTH_MISMATCH;
		memcpy(&f->mode, buf, 4);
		return STATUS_SUCCESS;
	}
	case 19: { /* FileAllocationInformation */
		s64 alloc_sz;
		loff_t cur_sz;
		int rc;

		if (len < 8)
			return STATUS_INFO_LENGTH_MISMATCH;
		memcpy(&alloc_sz, buf, 8);
		if (alloc_sz < 0)
			return STATUS_INVALID_PARAMETER;
		if (!f->filp)
			return GB_STATUS_INVALID_DEV_REQ;
		cur_sz = i_size_read(file_inode(f->filp));
		if (alloc_sz < cur_sz) {
			rc = gb_vfs_truncate(&f->filp->f_path, alloc_sz);
		} else if (alloc_sz > cur_sz && (f->filp->f_mode & FMODE_WRITE)) {
			rc = vfs_fallocate(f->filp, FALLOC_FL_KEEP_SIZE, cur_sz, alloc_sz - cur_sz);
			if (rc == -EOPNOTSUPP) /* then nobody can know before */
				rc = 0;
		} else {
			rc = 0;
		}
		return gb_file_errno(rc);
	}
	case 20: { /* FileEndOfFileInformation */
		s64 eof;
		int rc;

		if (len < 8)
			return STATUS_INFO_LENGTH_MISMATCH;
		memcpy(&eof, buf, 8);
		if (eof < 0)
			return STATUS_INVALID_PARAMETER;
		if (!f->filp)
			return GB_STATUS_INVALID_DEV_REQ;
		rc = gb_vfs_truncate(&f->filp->f_path, (loff_t)eof);
		return gb_file_errno(rc);
	}
	case 30:   /* FileCompletionInformation */
	case 61: { /* FileReplaceCompletionInformation */
		u64 iocp_h, key;
		PVOID iocp_obj = NULL, old;
		ACCESS_MASK grant;
		NTSTATUS st;

		if (len < 16)
			return STATUS_INFO_LENGTH_MISMATCH;
		memcpy(&iocp_h, buf, 8);
		memcpy(&key, buf + 8, 8);
		if (info_class == 30 && f->afd && (f->sync_io || f->iocp_obj || !iocp_h))
			return STATUS_INVALID_PARAMETER;
		if (iocp_h) {
			if (f->afd && gb_ob_is_out_of_reach((HANDLE)(uintptr_t)iocp_h))
				return STATUS_INVALID_HANDLE;
			st = gb_ob_reference_by_handle((HANDLE)(uintptr_t)iocp_h,
						       gb_io_completion_type, &iocp_obj, &grant);
			if (!NT_SUCCESS(st))
				return st;
			if (f->afd && !(grant & 2U)) { /* IO_COMPLETION_MODIFY_STATE */
				gb_ob_dereference(iocp_obj);
				return STATUS_ACCESS_DENIED;
			}
		}
		spin_lock(&gb_file_port_lock);
		old = f->iocp_obj;
		f->iocp_obj = iocp_obj;
		f->iocp_key = key;
		f->completion.port = iocp_obj;
		f->completion.key = key;
		smp_store_release(&f->fo.completion_context, iocp_obj ? &f->completion : NULL);
		spin_unlock(&gb_file_port_lock);
		if (old)
			gb_ob_dereference(old);
		return STATUS_SUCCESS;
	}
	case 39: { /* FileValidDataLengthInformation */
		s64 vdl;

		if (len < 8)
			return STATUS_INFO_LENGTH_MISMATCH;
		memcpy(&vdl, buf, 8);
		if (vdl < 0)
			return STATUS_INVALID_PARAMETER;
		return STATUS_SUCCESS;
	}
	case 40: /* FileShortNameInformation */
		if (len < 4)
			return STATUS_INFO_LENGTH_MISMATCH;
		return STATUS_SUCCESS;
	case GB_INFO_NOTIFICATION:
		return gb_file_add_modes(f, buf, len);
	case 43: { /* FileIoPriorityHintInformation */
		u32 prio;

		if (len < 4)
			return STATUS_INFO_LENGTH_MISMATCH;
		memcpy(&prio, buf, 4);
		if (prio > 4U)
			return STATUS_INVALID_PARAMETER;
		return STATUS_SUCCESS;
	}
	case 74: { /* FileStorageReserveIdInformation: this volume has no reserves */
		u32 reserve;

		if (len < sizeof(reserve))
			return STATUS_INFO_LENGTH_MISMATCH;
		if (!(granted & GB_FILE_WRITE_ATTRIBUTES))
			return STATUS_ACCESS_DENIED;
		memcpy(&reserve, buf, sizeof(reserve));
		return reserve ? GB_STATUS_NO_SUCH_RESERVE : STATUS_SUCCESS;
	}
	case 71: /* FileCaseSensitiveInformation */
	case 76: /* FileCaseSensitiveInformationForceAccessCheck */
		if (len < 4)
			return STATUS_INFO_LENGTH_MISMATCH;
		return STATUS_SUCCESS;
	default:
		if (unlikely(gb_trace_session))
			pr_info_ratelimited("glassbone[file]: unhandled SetInfo class=%u len=%u path='%s'\n",
					    info_class, len, f->nt_name ? f->nt_name : "");
		return STATUS_INVALID_INFO_CLASS;
	}
}

/* ---- Directory Enumeration ---- */

struct gb_dir_scan_ctx {
	struct dir_context ctx;
	const WCHAR *pattern;
	size_t pattern_chars;
	struct gb_dir_ent *entries;
	size_t count;
	size_t cap;
	size_t seen;
};

static bool gb_dir_scan_filldir(struct dir_context *ctx, const char *name, int namelen,
				loff_t offset, u64 ino, unsigned int d_type)
{
	struct gb_dir_scan_ctx *sc = container_of(ctx, struct gb_dir_scan_ctx, ctx);
	WCHAR wide[NAME_MAX];
	size_t chars;
	char *cname;
	struct gb_dir_ent *e;

	(void)offset;
	sc->seen++;
	/* No name has more units than bytes. */
	chars = min_t(size_t, gb_name_to_wide(name, namelen, wide, ARRAY_SIZE(wide)), ARRAY_SIZE(wide));
	if (!gb_name_fits_pattern(sc->pattern, sc->pattern_chars, wide, chars))
		return true;
	cname = kstrndup(name, namelen, GFP_KERNEL);
	if (!cname)
		return false;
	if (sc->count >= sc->cap) {
		size_t ncap = sc->cap ? sc->cap * 2 : 32;
		struct gb_dir_ent *grown;

		grown = kvmalloc_array(ncap, sizeof(*grown), GFP_KERNEL);
		if (!grown) {
			kfree(cname);
			return false;
		}
		if (sc->entries && sc->count)
			memcpy(grown, sc->entries, sc->count * sizeof(*grown));
		kvfree(sc->entries);
		sc->entries = grown;
		sc->cap = ncap;
	}
	e = &sc->entries[sc->count++];
	memset(e, 0, sizeof(*e));
	e->name = cname;
	e->ino = ino;
	e->attrs = (d_type == DT_DIR) ? GB_FILE_ATTR_DIRECTORY : GB_FILE_ATTR_ARCHIVE;
	e->created = GB_EPOCH_DIFF_100NS;
	e->atime = GB_EPOCH_DIFF_100NS;
	e->mtime = GB_EPOCH_DIFF_100NS;
	e->changed = GB_EPOCH_DIFF_100NS;
	return true;
}

/* All pipes. As Windows shows them: the size is the number of instances. */
static void gb_dir_scan_pipes(struct gb_dir_scan_ctx *sc)
{
	char *name = kmalloc(GLASSBONE_MAX_WIN_PATH, GFP_KERNEL);
	u32 i, instances, max;

	for (i = 0; name && gb_pipe_name_at(i, name, GLASSBONE_MAX_WIN_PATH, &instances, &max); i++) {
		const size_t before = sc->count;

		if (!gb_dir_scan_filldir(&sc->ctx, name, strlen(name), 0, 0, 0))
			break;
		if (sc->count > before) {
			sc->entries[before].size = instances;
			sc->entries[before].attrs = GB_FILE_ATTR_NORMAL;
			sc->entries[before].looked = true;
		}
	}
	kfree(name);
}

/* The order of NTFS: this folder, its parent, then the names in upper case. */
static int gb_dir_order(const void *left, const void *right)
{
	const char *a = ((const struct gb_dir_ent *)left)->name;
	const char *b = ((const struct gb_dir_ent *)right)->name;
	int rank_a = !strcmp(a, ".") ? 0 : !strcmp(a, "..") ? 1 : 2;
	int rank_b = !strcmp(b, ".") ? 0 : !strcmp(b, "..") ? 1 : 2;

	return rank_a != rank_b ? rank_a - rank_b : gb_name_compare(a, strlen(a), b, strlen(b));
}

/* Two files of Linux whose names are the same for Windows: it sees the first one. */
static size_t gb_dir_drop_twins(struct gb_dir_ent *entries, size_t count)
{
	size_t from, to = 0;

	for (from = 0; from < count; from++) {
		const char *name = entries[from].name;

		if (to && gb_name_equal(entries[to - 1].name, strlen(entries[to - 1].name), name, strlen(name)))
			kfree(name);
		else
			entries[to++] = entries[from];
	}
	return to;
}

/* What the entry says besides the name, when it is its turn. Not while the folder is read: that has it locked. */
static void gb_dir_look(const struct gb_file *f, struct gb_dir_ent *e)
{
	struct gb_file_view view;
	struct inode *inode;
	struct path p;

	if (e->looked)
		return;
	e->looked = true;
	if (!strcmp(e->name, ".") || !strcmp(e->name, "..") || gb_look_up_child(&f->filp->f_path, e->name, &p))
		return;
	inode = d_inode(p.dentry);
	gb_file_look(&p, &view);
	e->created = view.created;
	e->atime = view.accessed;
	e->mtime = view.written;
	e->changed = view.changed;
	e->attrs = view.attrs;
	e->tag = view.tag;
	e->ino = gb_file_number(f->volume, &p);
	e->size = S_ISDIR(inode->i_mode) ? 0 : (u64)i_size_read(inode);
	path_put(&p);
}

/* A name without wildcards need not be searched for in the whole folder. */
static bool gb_dir_find_one(const struct gb_file *f, struct gb_dir_scan_ctx *sc)
{
	const struct gb_place_start start = { .folder = &f->filp->f_path, .nt_name = f->nt_name };
	const size_t cap = GB_NAME_BYTES(sc->pattern_chars);
	struct gb_place p;
	size_t i;
	char *name;

	for (i = 0; i < sc->pattern_chars; i++)
		if (sc->pattern[i] < ' ' || (sc->pattern[i] < 0x80 && strchr("*?<>\"\\", sc->pattern[i])))
			return false;
	if (!sc->pattern_chars || (sc->pattern_chars <= 2 && sc->pattern[0] == '.'))
		return false;
	name = kmalloc(cap, GFP_KERNEL);
	if (name && gb_name_from_wide(sc->pattern, sc->pattern_chars, name, cap) >= 0 &&
	    NT_SUCCESS(gb_place_find(&start, name, GB_PLACE_LINK_ITSELF, &p))) {
		if (p.file.dentry)
			gb_dir_scan_filldir(&sc->ctx, p.name, strlen(p.name), 0, 0, d_is_dir(p.file.dentry) ? DT_DIR : DT_REG);
		gb_place_put(&p);
	}
	kfree(name);
	return true;
}

static size_t gb_dir_entry_fixed_size(u32 info_class)
{
	switch (info_class) {
	case 1:  return 64;  /* FileDirectoryInformation */
	case 2:  return 68;  /* FileFullDirectoryInformation */
	case 3:  return 94;  /* FileBothDirectoryInformation */
	case 12: return 12;  /* FileNamesInformation */
	case 37: return 104; /* FileIdBothDirectoryInformation */
	case 38: return 80;  /* FileIdFullDirectoryInformation */
	default: return 0;
	}
}

static size_t gb_dir_pack_entry(u8 *dst, size_t cap, u32 info_class, const struct gb_dir_ent *e)
{
	size_t hdr = gb_dir_entry_fixed_size(info_class);
	size_t len = strlen(e->name), nchars = gb_name_to_wide(e->name, len, NULL, 0);
	u32 name_bytes = (u32)(nchars * 2);
	size_t total = hdr + name_bytes;
	u64 alloc_sz = ALIGN(e->size, 4096ULL);

	if (!hdr || total > cap)
		return 0;
	memset(dst, 0, total);
	if (info_class == 12) { /* FileNamesInformation */
		memcpy(dst + 8, &name_bytes, 4);
	} else {
		memcpy(dst + 8, &e->created, 8);
		memcpy(dst + 16, &e->atime, 8);
		memcpy(dst + 24, &e->mtime, 8);
		memcpy(dst + 32, &e->changed, 8);
		memcpy(dst + 40, &e->size, 8);
		memcpy(dst + 48, &alloc_sz, 8);
		memcpy(dst + 56, &e->attrs, 4);
		memcpy(dst + 60, &name_bytes, 4);
		if (info_class != 1) /* EaSize; of a reparse point its tag */
			memcpy(dst + 64, &e->tag, 4);
		if (info_class == 37) /* FileIdBothDirectoryInformation */
			memcpy(dst + 96, &e->ino, 8);
		else if (info_class == 38) /* FileIdFullDirectoryInformation */
			memcpy(dst + 72, &e->ino, 8);
	}
	gb_name_to_wide(e->name, len, (WCHAR *)(dst + hdr), nchars);
	return total;
}

/* ---- Kernel-pointer API for Ring-0 Zw*File exports ---- */

NTSTATUS gb_file_create_kernel(PHANDLE out_handle, ACCESS_MASK desired_access,
			       POBJECT_ATTRIBUTES obj_attr, PIO_STATUS_BLOCK iosb,
			       ULONG file_attrs, ULONG share_mode, ULONG create_disp,
			       ULONG create_opts)
{
	char *nt_path;
	HANDLE h = NULL;
	u64 info = 0;
	NTSTATUS st;

	if (!out_handle || !obj_attr || !obj_attr->ObjectName || !obj_attr->ObjectName->Buffer)
		return STATUS_INVALID_PARAMETER;
	*out_handle = NULL;
	if (create_opts & GB_FILE_OPEN_BY_FILE_ID)
		return STATUS_NOT_SUPPORTED;
	st = gb_file_name_alloc(obj_attr->ObjectName->Buffer,
				gb_file_text_chars(obj_attr->RootDirectory, obj_attr->ObjectName->Buffer,
						   obj_attr->ObjectName->Length / sizeof(WCHAR)),
				&nt_path);
	if (!NT_SUCCESS(st))
		return st;

	gb_with_real_root()
		st = gb_file_open_common(obj_attr->RootDirectory, nt_path,
					 obj_attr->Attributes | GB_OBJ_KERNEL_HANDLE,
					 desired_access, share_mode, create_disp, create_opts, file_attrs, 0, 0,
					 (const u8 *)obj_attr->ObjectName->Buffer,
					 obj_attr->ObjectName->Length, &h, &info);
	kfree(nt_path);
	if (iosb) {
		iosb->Status = st;
		iosb->Information = NT_SUCCESS(st) || st == GB_STATUS_REPARSE_NOT_HANDLED ?
				    (ULONG_PTR)info : 0;
	}
	if (NT_SUCCESS(st))
		*out_handle = h;
	return st;
}

static ssize_t gb_file_move_kernel(struct file *filp, void *buf, size_t len, loff_t *pos, bool write)
{
	const fmode_t mode = write ? FMODE_WRITE | FMODE_CAN_WRITE : FMODE_READ | FMODE_CAN_READ;
	size_t done = 0;

	if ((filp->f_mode & mode) != mode)
		return -EACCES;
	while (done < len) {
		const ssize_t moved = write ? kernel_write(filp, (u8 *)buf + done, len - done, pos) :
					      kernel_read(filp, (u8 *)buf + done, len - done, pos);

		if (moved < 0)
			return done ? (ssize_t)done : moved;
		if (!moved)
			break;
		done += moved;
	}
	return (ssize_t)done;
}

/*
 * A file that waits has a position and makes one transfer after the other. Those of the others go on side by side: who reads eight
 * places of a database at once does not wait for the slowest one eight times.
 */
static loff_t gb_file_transfer_begins(struct gb_file *f, s64 offset, bool at_the_end)
{
	if (f->sync_io)
		mutex_lock(&f->io_lock);
	return at_the_end ? i_size_read(file_inode(f->filp)) : offset >= 0 ? offset : f->filp->f_pos;
}

/* Nothing else moves the position, not even a transfer of no bytes. */
static void gb_file_transfer_ends(struct gb_file *f, bool moved, loff_t pos)
{
	if (!f->sync_io)
		return;
	if (moved) {
		f->filp->f_pos = pos;
		f->fo.current_byte_offset = (s64)pos;
	}
	mutex_unlock(&f->io_lock);
}

/* ZwReadFile, ZwWriteFile of a driver on a file */
static NTSTATUS gb_file_transfer_kernel(HANDLE file_h, PIO_STATUS_BLOCK iosb, void *buf, u32 len, const LARGE_INTEGER *where, bool write)
{
	const s64 offset = where ? where->QuadPart : GB_AT_THE_POSITION;
	ssize_t moved = 0;
	struct gb_file *f;
	PVOID obj = NULL;
	loff_t pos;
	NTSTATUS st;

	if (!buf && len)
		return STATUS_INVALID_PARAMETER;
	st = gb_ob_reference_by_handle(file_h, gb_io_file_object_type, &obj, NULL);
	if (!NT_SUCCESS(st))
		return st;
	f = obj;
	if (!f->filp) {
		gb_ob_dereference(obj);
		return GB_STATUS_INVALID_DEV_REQ;
	}
	pos = gb_file_transfer_begins(f, offset, write && offset == GB_AT_THE_END);
	moved = gb_file_move_kernel(f->filp, buf, len, &pos, write);
	if (write && moved > 0)
		gb_file_was_written(f);
	gb_file_transfer_ends(f, moved > 0, pos);
	gb_ob_dereference(obj);

	st = moved < 0 ? gb_file_errno((int)moved) : !write && len && !moved ? GB_STATUS_END_OF_FILE : STATUS_SUCCESS;
	if (iosb) {
		iosb->Status = st;
		iosb->Information = moved > 0 ? (ULONG_PTR)moved : 0;
	}
	return st;
}

NTSTATUS gb_file_read_kernel(HANDLE file_h, PIO_STATUS_BLOCK iosb, PVOID buf, ULONG len, PLARGE_INTEGER byte_off)
{
	return gb_file_transfer_kernel(file_h, iosb, buf, len, byte_off, false);
}

NTSTATUS gb_file_write_kernel(HANDLE file_h, PIO_STATUS_BLOCK iosb, const void *buf, ULONG len, PLARGE_INTEGER byte_off)
{
	return gb_file_transfer_kernel(file_h, iosb, (void *)buf, len, byte_off, true);
}

NTSTATUS gb_file_query_info_kernel(HANDLE file_h, PIO_STATUS_BLOCK iosb,
				   PVOID info, ULONG len, ULONG info_class)
{
	PVOID obj = NULL;
	struct gb_file *f;
	u32 written = 0;
	NTSTATUS st;

	if (!info)
		return STATUS_INVALID_PARAMETER;
	st = gb_ob_reference_by_handle(file_h, gb_io_file_object_type, &obj, NULL);
	if (!NT_SUCCESS(st))
		return st;
	f = obj;
	mutex_lock(&f->io_lock);
	st = gb_file_query_info_buf(f, info_class, (u8 *)info, len, &written);
	mutex_unlock(&f->io_lock);
	gb_ob_dereference(obj);
	if (iosb) {
		iosb->Status = st;
		iosb->Information = written;
	}
	return st;
}

NTSTATUS gb_file_set_info_kernel(HANDLE file_h, PIO_STATUS_BLOCK iosb,
				 const void *info, ULONG len, ULONG info_class)
{
	PVOID obj = NULL;
	struct gb_file *f;
	NTSTATUS st;

	if (!info)
		return STATUS_INVALID_PARAMETER;
	st = gb_ob_reference_by_handle(file_h, gb_io_file_object_type, &obj, NULL);
	if (!NT_SUCCESS(st))
		return st;
	f = obj;
	mutex_lock(&f->io_lock);
	st = gb_file_set_info_buf(f, GB_FILE_ALL_ACCESS, info_class, (const u8 *)info, len);
	mutex_unlock(&f->io_lock);
	gb_ob_dereference(obj);
	if (iosb) {
		iosb->Status = st;
		iosb->Information = 0;
	}
	return st;
}

NTSTATUS gb_file_flush_kernel(HANDLE file_h, PIO_STATUS_BLOCK iosb)
{
	PVOID obj = NULL;
	struct gb_file *f;
	int rc;
	NTSTATUS st;

	st = gb_ob_reference_by_handle(file_h, gb_io_file_object_type, &obj, NULL);
	if (!NT_SUCCESS(st))
		return st;
	f = obj;
	rc = f->filp ? vfs_fsync(f->filp, 0) : 0;
	st = f->pipe ? gb_pipe_flush(f->pipe) : f->dev_kind == GB_FILE_DEV_NULL ? GB_STATUS_INVALID_DEV_REQ :
	     (rc == 0 || rc == -EINVAL || rc == -EROFS) ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
	gb_ob_dereference(obj);
	if (iosb) {
		iosb->Status = st;
		iosb->Information = 0;
	}
	return st;
}

/* ---- NT File System Services ---- */

static NTSTATUS gb_pipe_file_open(HANDLE root_h, const char *raw, ULONG oa_attrs, u64 oa_ptr, ACCESS_MASK access,
				  ULONG options, HANDLE *out);

/* A new file or folder gets the descriptor its creator gave. With a wrong one it goes again. */
static NTSTATUS gb_file_set_creator_sd(HANDLE h, u64 oa_ptr)
{
	PVOID obj;
	NTSTATUS st = gb_ob_reference_by_handle(h, gb_io_file_object_type, &obj, NULL);

	if (!NT_SUCCESS(st))
		return st;
	st = gb_se_set_creator_sd(obj, oa_ptr);
	if (!NT_SUCCESS(st))
		((struct gb_file *)obj)->delete_on_close = true;
	gb_ob_dereference(obj);
	return st;
}

/* Which rights and options go together, measured with samples/open_options. The file itself has no say in it. */
#define GB_FILE_OPTIONS               0x00FFFFFFU
#define GB_FILE_DIRECTORY_OPTIONS     0x00A3F573U /* that may come with FILE_DIRECTORY_FILE */
#define GB_FILE_COMPLETE_IF_OPLOCKED  0x00000100U
#define GB_FILE_RESERVE_OPFILTER      0x00100000U
#define GB_FILE_LAST_DISPOSITION      5U
#define GB_FILE_SHARE_ALL             7U
#define GB_FILE_CREATE_ATTRIBUTES     0x005AFFB7U
#define GB_FILE_RIGHT_APPEND          0x00000004U
#define GB_FILE_RIGHT_DELETE          0x00010000U
#define GB_FILE_RIGHT_SYNCHRONIZE     0x00100000U
#define GB_FILE_EXTENDED_CREATE       0x10000000U /* FILE_CONTAINS_EXTENDED_CREATE_INFORMATION */

/*
 * EXTENDED_CREATE_INFORMATION, in place of the extended attributes. CopyFile says with a flag that it opens the source
 * or the target of a copy. That is for filters; Windows takes any flags, and we need none.
 */
struct gb_extended_create {
	u64 flags;
	u64 ea;
	u32 ea_length, pad;
};

#define GB_EA_HEAD_BYTES 8U /* FILE_FULL_EA_INFORMATION up to its name */
#define GB_EA_MOST_BYTES SZ_64K

/* The list of extended attributes has to be one, whether or not they are of use: name, zero, value, all in one line. */
static NTSTATUS gb_file_check_ea(u64 user, u32 length)
{
	NTSTATUS st = GB_STATUS_EA_LIST_INCONSISTENT;
	u32 at = 0, next, bytes;
	u16 value;
	u8 *list;

	if (!user || !length)
		return STATUS_SUCCESS;
	if (user % sizeof(u32))
		return STATUS_DATATYPE_MISALIGNMENT;
	if (length > GB_EA_MOST_BYTES)
		return GB_STATUS_EA_LIST_INCONSISTENT;
	list = vmemdup_user(u64_to_user_ptr(user), length);
	if (IS_ERR(list))
		return PTR_ERR(list) == -ENOMEM ? STATUS_NO_MEMORY : STATUS_ACCESS_VIOLATION;
	do {
		const u8 *entry = list + at;
		const u32 left = length - at;

		if (left < GB_EA_HEAD_BYTES)
			break;
		memcpy(&next, entry, sizeof(next));
		memcpy(&value, entry + 6, sizeof(value));
		bytes = GB_EA_HEAD_BYTES + entry[5] + 1 + value;
		if (bytes > left || entry[GB_EA_HEAD_BYTES + entry[5]])
			break;
		if (!next)
			st = STATUS_SUCCESS;
		else if (next != round_up(bytes, sizeof(u32)) || next > left)
			break;
		at += next;
	} while (next);
	kvfree(list);
	return st;
}

static bool gb_file_arguments_valid(u32 rights, u32 attrs, u32 share, u32 disposition, u32 options)
{
	const u32 synchronous = options & (GB_FILE_SYNCHRONOUS_IO_ALERT | GB_FILE_SYNCHRONOUS_IO_NONALT);

	if (options & ~GB_FILE_OPTIONS || disposition > GB_FILE_LAST_DISPOSITION || share & ~GB_FILE_SHARE_ALL ||
	    attrs & ~GB_FILE_CREATE_ATTRIBUTES)
		return false;
	if (synchronous && (!is_power_of_2(synchronous) || !(rights & GB_FILE_RIGHT_SYNCHRONIZE)))
		return false;
	if (options & GB_FILE_DELETE_ON_CLOSE && !(rights & GB_FILE_RIGHT_DELETE))
		return false;
	if (options & GB_FILE_NO_INTERMEDIATE_BUFFERING && rights & GB_FILE_RIGHT_APPEND)
		return false;
	if (options & GB_FILE_COMPLETE_IF_OPLOCKED && options & GB_FILE_RESERVE_OPFILTER)
		return false;
	return !(options & GB_FILE_DIRECTORY_FILE) ||
	       (!(options & ~GB_FILE_DIRECTORY_OPTIONS) &&
		(disposition == GB_FILE_OPEN || disposition == GB_FILE_CREATE || disposition == GB_FILE_OPEN_IF));
}

static NTSTATUS gb_file_create_or_open_svc(const u64 *a, bool is_create)
{
	u64 out_h_ptr = a[0];
	ACCESS_MASK desired = (ACCESS_MASK)a[1];
	u64 oa_ptr = a[2];
	u64 iosb_ptr = a[3];
	ULONG create_disp = is_create ? (ULONG)a[7] : GB_FILE_OPEN;
	ULONG create_opts = is_create ? (ULONG)a[8] : (ULONG)a[5];
	HANDLE root_h = NULL, h = NULL;
	ULONG oa_attrs = 0;
	char *nt_name;
	u64 info = 0;
	u64 hval;
	NTSTATUS st;
	bool device, socket = false;
	u8 *raw_bytes = NULL;
	size_t raw_len = 0;
	u64 ea = is_create ? a[9] : 0;
	u32 ea_length = is_create ? (u32)a[10] : 0;

	if (ea && create_opts & GB_FILE_EXTENDED_CREATE && ea_length >= sizeof(struct gb_extended_create)) {
		struct gb_extended_create extended;

		if (copy_from_user(&extended, u64_to_user_ptr(ea), sizeof(extended)))
			return STATUS_ACCESS_VIOLATION;
		ea = extended.ea;
		ea_length = ea ? extended.ea_length : 0;
		create_opts &= ~GB_FILE_EXTENDED_CREATE; /* without the structure it is refused */
	}
	if (!out_h_ptr || !gb_file_arguments_valid(desired, is_create ? (u32)a[5] : 0, (u32)a[is_create ? 6 : 4], create_disp,
						    create_opts))
		return STATUS_INVALID_PARAMETER;
	st = gb_file_check_ea(ea, ea_length);
	if (!NT_SUCCESS(st))
		return st;
	/* The name would be a number: files are not found by that. */
	if (create_opts & GB_FILE_OPEN_BY_FILE_ID)
		return STATUS_NOT_SUPPORTED;
	st = gb_file_read_oa_user_raw(oa_ptr, &root_h, &nt_name, &oa_attrs, &raw_bytes, &raw_len);
	if (!NT_SUCCESS(st))
		return st;

	st = gb_pipe_file_open(root_h, nt_name, oa_attrs, oa_ptr, desired, create_opts, &h);
	if (st != STATUS_NOT_IMPLEMENTED) {
		kfree(raw_bytes);
		kfree(nt_name);
		if (!NT_SUCCESS(st))
			return st; /* the status block stays as it is */
		device = true;
		info = GB_FILE_OPENED;
		goto opened;
	}
	st = gb_file_open_common(root_h, nt_name, oa_attrs, desired, (ULONG)a[is_create ? 6 : 4],
				 create_disp, create_opts, is_create ? (u32)a[5] : 0, ea, ea_length, raw_bytes, raw_len, &h,
				 &info);
	kfree(raw_bytes);
	socket = !root_h && gb_afd_is_path(nt_name);
	if (socket)
		info = 0;
	device = !root_h && (socket ||
			     !strcasecmp(nt_name, GB_CMNOTIFY_PATH) ||
			     gb_devquery_is_path(nt_name) ||
			     gb_swdevice_is_path(nt_name));
	kfree(nt_name);
	if (!NT_SUCCESS(st)) {
		/* The status block stays as it is, but for whoever is to handle a tag. */
		if (st == GB_STATUS_REPARSE_NOT_HANDLED)
			gb_file_write_iosb_user(iosb_ptr, st, info);
		return st;
	}
	if (is_create && info == GB_FILE_CREATED) {
		st = gb_file_set_creator_sd(h, oa_ptr);
		if (!NT_SUCCESS(st)) {
			gb_ob_close_handle(h);
			gb_file_write_iosb_user(iosb_ptr, st, 0);
			return st;
		}
	}
opened:
	hval = (u64)(uintptr_t)h;
	if (device && !gb_file_write_iosb_user(iosb_ptr, STATUS_SUCCESS, info)) {
		gb_ob_close_handle(h);
		return STATUS_ACCESS_VIOLATION;
	}
	if (copy_to_user((void __user *)(uintptr_t)out_h_ptr, &hval, sizeof(hval))) {
		gb_ob_close_handle(h);
		return STATUS_ACCESS_VIOLATION;
	}
	if (!device)
		gb_file_write_iosb_user(iosb_ptr, STATUS_SUCCESS, info);
	return STATUS_SUCCESS;
}

NTSTATUS gb_svc_NtCreateFile(const u64 *a)
{
	return gb_file_create_or_open_svc(a, true);
}

NTSTATUS gb_svc_NtOpenFile(const u64 *a)
{
	return gb_file_create_or_open_svc(a, false);
}

#define GB_FILE_FIRST_ERROR 0xC0000000U /* NT_ERROR: a request that fails at once has no APC */

struct gb_io_request;
static NTSTATUS gb_condrv_file_control(struct gb_file *f, const u64 *a);
static NTSTATUS gb_condrv_file_transfer(struct gb_file *f, ACCESS_MASK granted, const u64 *a, bool write);
static NTSTATUS gb_condrv_file_flush(HANDLE file_h, u64 iosb, bool *mine);
static NTSTATUS gb_driver_file_control(struct gb_file *f, ACCESS_MASK granted, const u64 *a);
static NTSTATUS gb_driver_file_transfer(struct gb_file *f, ACCESS_MASK granted, const u64 *a, bool write);
static struct gb_io_request *gb_io_request_resumed(const u64 *a);
static NTSTATUS gb_io_request_waited(struct gb_io_request *r);
static NTSTATUS gb_pipe_file_read(struct gb_file *f, ACCESS_MASK granted, const u64 *a);
static NTSTATUS gb_afd_file_transfer(struct gb_file *f, ACCESS_MASK granted, const u64 *a, bool write);
static NTSTATUS gb_pipe_file_write(struct gb_file *f, ACCESS_MASK granted, const u64 *a);

/* The request is over already when the call returns. */
static void gb_file_queue_apc(u64 routine, u64 ctx, u64 iosb)
{
	const PVOID fn = (PVOID)(uintptr_t)routine;
	struct gb_driver_activity *driver;

	if (!gb_caller_is_kernel()) {
		gb_ke_queue_user_apc(gb_ps_current_thread(), routine, ctx, gb_iosb_address(iosb), 0, false);
		return;
	}
	driver = gb_driver_activity_get(fn, fn);
	if (!driver)
		return;
	gb_ke_queue_io_apc(gb_ps_current_thread(), fn, (PVOID)(uintptr_t)ctx, (PIO_STATUS_BLOCK)(uintptr_t)iosb, driver);
	gb_driver_activity_put(driver);
}

/* The completion port a file has now: Windows looks for it when a request ends, not when it begins. The caller releases it. */
static PVOID gb_file_port(struct gb_file *f, u64 *key)
{
	PVOID port;

	spin_lock(&gb_file_port_lock);
	port = f->iocp_obj;
	*key = f->iocp_key;
	if (port)
		gb_ob_reference(port);
	spin_unlock(&gb_file_port_lock);
	return port;
}

void gb_file_post_iocp(struct gb_file *f, u64 apc_ctx, NTSTATUS st, u64 info)
{
	u64 key;
	PVOID port = f && !f->sync_io ? gb_file_port(f, &key) : NULL;

	if (!port)
		return;
	gb_iocp_post(port, key, apc_ctx, st, info);
	gb_ob_dereference(port);
}

/* `apc_routine`: 0, or PIO_APC_ROUTINE(ApcContext, IoStatusBlock, 0) of the calling thread. */
static void gb_file_complete_io(struct gb_file *f, HANDLE ev_h, u64 apc_routine, u64 apc_ctx,
				u64 iosb_ptr, NTSTATUS st, u64 info)
{
	HANDLE clean_ev = (HANDLE)((uintptr_t)ev_h & ~(uintptr_t)1U);
	bool skip_iocp = !!((uintptr_t)ev_h & 1U);

	if (clean_ev && (u32)st < GB_FILE_FIRST_ERROR) {
		PVOID ev_obj = NULL;

		if (NT_SUCCESS(gb_ob_reference_by_handle(clean_ev, gb_ke_event_type,
							 &ev_obj, NULL))) {
			gb_ke_signal_object((DISPATCHER_HEADER *)ev_obj);
			gb_ob_dereference(ev_obj);
		}
	}
	if ((u32)st < GB_FILE_FIRST_ERROR && st != STATUS_PENDING && apc_ctx && !skip_iocp &&
	    !(f->completion_modes & GB_SKIP_PORT_ON_SUCCESS))
		gb_file_post_iocp(f, apc_ctx, st, info);
	if (apc_routine && st != STATUS_PENDING && (u32)st < GB_FILE_FIRST_ERROR)
		gb_file_queue_apc(apc_routine, apc_ctx, iosb_ptr);
}

/* Whether a byte range lock of someone else is in the way. The key is a part of the owner. */
static bool gb_file_io_is_locked(struct gb_file *f, u64 key_ptr, loff_t pos, u64 len, bool write)
{
	struct gb_lock_owner owner = {
		.inode = file_inode(f->filp), .file = f, .process = gb_ps_current_process(),
	};

	if (key_ptr && get_user(owner.key, (const u32 __user *)(uintptr_t)key_ptr))
		owner.key = 0;
	return gb_lock_blocks_io(&owner, (u64)pos, len, write);
}

/*
 * Between a file and the memory of the caller. Linux moves less than 2 GiB at a time, so go on until
 * everything is there or the file ends: a program takes a short count for the end of the file.
 */
static ssize_t gb_file_move_bytes(struct file *filp, u64 user, u32 len, loff_t *pos, bool write, rwf_t how)
{
	size_t done = 0;

	while (done < len) {
		const size_t part = min_t(size_t, len - done, MAX_RW_COUNT);
		struct iov_iter iter;
		ssize_t moved;

		iov_iter_ubuf(&iter, write ? ITER_SOURCE : ITER_DEST, (void __user *)(uintptr_t)(user + done), part);
		moved = write ? vfs_iter_write(filp, &iter, pos, how) : vfs_iter_read(filp, &iter, pos, 0);
		if (moved < 0)
			return done && moved != -EFAULT ? (ssize_t)done : moved;
		done += moved;
		/* A pipe or a terminal gives what it has. */
		if (!moved || ((size_t)moved < part && !S_ISREG(file_inode(filp)->i_mode)))
			break;
	}
	return (ssize_t)done;
}

/* What is added at the end stays whole, also when several programs add to the same file at once, as they do with logs. */
static ssize_t gb_file_move_user(struct file *filp, u64 user, u32 len, loff_t *pos, bool write, bool at_the_end)
{
	const struct inode *inode = file_inode(filp);
	const bool grows = *pos + len > i_size_read(inode);
	struct gb_folder_meaning writing;
	ssize_t moved;

	if (!write)
		return gb_file_move_bytes(filp, user, len, pos, false, 0);
	gb_folder_meaning_begin(&writing, GB_CHANGE_WRITTEN | GB_CHANGE_ACCESSED | (grows ? GB_CHANGE_SIZE : 0));
	moved = gb_file_move_bytes(filp, user, len, pos, true, at_the_end && S_ISREG(inode->i_mode) ? RWF_APPEND : 0);
	gb_folder_meaning_end(&writing);
	return moved;
}

#define GB_READ_ACCESS  1U
#define GB_WRITE_ACCESS 2U

/* A handle that may only add to the file does that, whatever position it is told. */
static bool gb_file_only_appends(ACCESS_MASK granted)
{
	return (granted & (GB_FILE_WRITE_DATA | GB_FILE_RIGHT_APPEND)) == GB_FILE_RIGHT_APPEND;
}

/*
 * Whether the handle may read or write, and the program says where (samples/file_positions): a handle that does not
 * wait has no position of its own.
 */
static NTSTATUS gb_file_check_position(const struct gb_file *f, ACCESS_MASK granted, bool has_position, s64 position,
				       bool write)
{
	bool good;

	if (!(granted & (write ? GB_FILE_WRITE_DATA | GB_FILE_RIGHT_APPEND : GB_READ_ACCESS)))
		return STATUS_ACCESS_DENIED;
	if (!has_position)
		good = f->sync_io || f->pipe;
	else if (write && gb_file_only_appends(granted))
		good = true;
	else
		good = position >= 0 || (position == GB_AT_THE_END && write) || (position == GB_AT_THE_POSITION && f->sync_io);
	return good ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}

/* The null device: nothing to read, room for everything (samples/null_device). Takes over the reference. */
static NTSTATUS gb_null_move(struct gb_file *f, ACCESS_MASK granted, const u64 *a, bool write)
{
	NTSTATUS st = write ? STATUS_SUCCESS : GB_STATUS_END_OF_FILE;
	const u64 moved = write ? (u32)a[6] : 0;

	if (!(granted & (write ? GB_WRITE_ACCESS : GB_READ_ACCESS))) {
		st = STATUS_ACCESS_DENIED;
	} else {
		if (f->sync_io || (u32)st < GB_FILE_FIRST_ERROR)
			gb_file_write_iosb_user(a[4], st, moved);
		gb_file_complete_io(f, (HANDLE)(uintptr_t)a[1], a[2], a[3], a[4], st, moved);
	}
	gb_ob_dereference(f);
	return st;
}

/* What Linux gave the program. Only this can make it wait, and then another thread can end the wait. */
static ssize_t gb_file_move_host(struct file *filp, u64 user, u32 len, loff_t *pos, bool write, u64 iosb, bool *cancelled)
{
	struct gb_host_wait wait = { .thread = gb_ps_current_thread(), .task = current, .iosb = iosb };
	ssize_t moved;

	spin_lock(&gb_host_waits_lock);
	hash_add(gb_host_waits, &wait.of_thread, (unsigned long)wait.thread);
	spin_unlock(&gb_host_waits_lock);
	moved = gb_file_move_bytes(filp, user, len, pos, write, 0);
	spin_lock(&gb_host_waits_lock);
	hash_del(&wait.of_thread);
	spin_unlock(&gb_host_waits_lock);
	*cancelled = wait.cancelled && (moved == -ERESTARTSYS || moved == -EINTR);
	return moved;
}

/* Nothing is delivered to the thread, it only looks up. */
static bool gb_host_wait_cancel(PETHREAD thread, u64 iosb)
{
	struct gb_host_wait *w;
	bool found = false;

	spin_lock(&gb_host_waits_lock);
	hash_for_each_possible(gb_host_waits, w, of_thread, (unsigned long)thread) {
		if (w->thread != thread || (iosb && gb_iosb_address(w->iosb) != iosb))
			continue;
		w->cancelled = true;
		/* set_notify_signal() of Linux, which modules cannot use */
		if (!test_and_set_tsk_thread_flag(w->task, TIF_NOTIFY_SIGNAL) && (READ_ONCE(w->task->__state) & TASK_INTERRUPTIBLE))
			wake_up_process(w->task);
		found = true;
	}
	spin_unlock(&gb_host_waits_lock);
	return found;
}

/* NtReadFile, NtWriteFile(File, Event, ApcRoutine, ApcContext, IoStatusBlock, Buffer, Length, ByteOffset, Key) */
static NTSTATUS gb_file_transfer(const u64 *a, bool write)
{
	const fmode_t mode = write ? FMODE_WRITE | FMODE_CAN_WRITE : FMODE_READ | FMODE_CAN_READ;
	const u64 iosb = a[4], buffer = a[5];
	const u32 len = (u32)a[6];
	struct gb_io_request *parked = gb_io_request_resumed(a);
	s64 offset = GB_AT_THE_POSITION;
	bool at_the_end, locked, cancelled = false;
	ACCESS_MASK granted = 0;
	ssize_t moved = 0;
	struct gb_file *f;
	PVOID obj = NULL;
	loff_t pos;
	NTSTATUS st;

	if (parked)
		return gb_io_request_waited(parked);
	if (!write && len && !buffer)
		return STATUS_ACCESS_VIOLATION;
	if (a[7] && copy_from_user(&offset, u64_to_user_ptr(a[7]), sizeof(offset)))
		return STATUS_ACCESS_VIOLATION;
	st = gb_ob_reference_by_handle((HANDLE)(uintptr_t)a[0], gb_io_file_object_type, &obj, &granted);
	if (!NT_SUCCESS(st))
		return st;
	f = obj;
	st = gb_file_check_position(f, granted, a[7], offset, write);
	if (!NT_SUCCESS(st))
		goto out;

	/* Each of these takes the reference over. */
	if (f->pipe)
		return write ? gb_pipe_file_write(f, granted, a) : gb_pipe_file_read(f, granted, a);
	if (f->afd)
		return gb_afd_file_transfer(f, granted, a, write);
	if (f->dev_kind == GB_FILE_DEV_NULL)
		return gb_null_move(f, granted, a, write);
	if (f->condrv)
		return gb_condrv_file_transfer(f, granted, a, write);
	if (f->dev_kind == GB_FILE_DEV_DRIVER)
		return gb_driver_file_transfer(f, granted, a, write);

	if (!f->filp)
		st = GB_STATUS_INVALID_DEV_REQ;
	else if ((f->filp->f_mode & mode) != mode)
		st = STATUS_ACCESS_DENIED;
	else if (write && len && (!buffer || fault_in_readable(u64_to_user_ptr(buffer), len)))
		st = GB_STATUS_INVALID_USER_BUFFER; /* when it is not all there, nothing is written */
	if (!NT_SUCCESS(st)) {
		gb_file_write_iosb_user(iosb, st, 0);
		goto out;
	}

	at_the_end = write && (gb_file_only_appends(granted) || offset == GB_AT_THE_END);
	pos = gb_file_transfer_begins(f, offset, at_the_end);
	locked = gb_file_io_is_locked(f, a[8], pos, len, write);
	if (len && !locked && f->dev_kind == GB_FILE_DEV_HOST)
		moved = gb_file_move_host(f->filp, buffer, len, &pos, write, iosb, &cancelled);
	else if (len && !locked)
		moved = gb_file_move_user(f->filp, buffer, len, &pos, write, at_the_end);
	if (write && moved > 0)
		gb_file_was_written(f);
	gb_file_transfer_ends(f, moved > 0, pos);

	if (moved == -EFAULT) {
		st = STATUS_ACCESS_VIOLATION;
		goto out;
	}
	if (!cancelled && (moved == -ERESTARTSYS || moved == -EINTR)) {
		st = STATUS_KERNEL_APC; /* once more, after what interrupted it */
		goto out;
	}
	if (locked)
		st = GB_STATUS_FILE_LOCK_CONFLICT;
	else if (cancelled)
		st = GB_STATUS_CANCELLED;
	else if (moved < 0)
		st = gb_file_errno((int)moved);
	else if (!write && !moved && len)
		st = GB_STATUS_END_OF_FILE;
	moved = max_t(ssize_t, moved, 0);
	gb_file_write_iosb_user(iosb, st, moved);
	gb_file_complete_io(f, (HANDLE)(uintptr_t)a[1], a[2], a[3], iosb, st, moved);
out:
	gb_ob_dereference(obj);
	return st;
}

NTSTATUS gb_svc_NtReadFile(const u64 *a)
{
	return gb_file_transfer(a, false);
}

NTSTATUS gb_svc_NtWriteFile(const u64 *a)
{
	return gb_file_transfer(a, true);
}

#define GB_COPY_BUFFER_SIZE   SZ_64K
#define GB_FILE_READ_DATA     0x0001U
#define GB_FILE_APPEND_DATA   0x0004U

#define GB_FILE_SECTOR_SIZE   512U
#define GB_SEGMENT_PAGES      32U /* moved at once */
#define STATUS_INVALID_PARAMETER_1 ((NTSTATUS)0xC00000EFL)
#define STATUS_INVALID_PARAMETER_4 ((NTSTATUS)0xC00000F2L)
#define GB_STATUS_MISALIGNED  ((NTSTATUS)0xC00002C5L) /* STATUS_DATATYPE_MISALIGNMENT_ERROR */

/* The list of pages of a scattered transfer, checked before anything is moved */
static NTSTATUS gb_file_read_segments(u64 list, u32 count, bool write, u64 **out)
{
	u64 *pages;
	u32 i;

	*out = NULL;
	if (list & 7)
		return GB_STATUS_MISALIGNED;
	if (!count)
		return STATUS_SUCCESS;
	pages = kvmalloc_array(count, sizeof(*pages), GFP_KERNEL);
	if (!pages)
		return STATUS_INSUFFICIENT_RESOURCES;
	if (copy_from_user(pages, (const void __user *)(uintptr_t)list, count * sizeof(*pages)))
		goto fault;
	for (i = 0; i < count; i++) {
		char __user *page = (char __user *)(uintptr_t)pages[i];

		if (pages[i] & ~PAGE_MASK) {
			kvfree(pages);
			return STATUS_INVALID_PARAMETER;
		}
		if (!pages[i] || (write ? fault_in_readable(page, PAGE_SIZE) :
					  fault_in_safe_writeable(page, PAGE_SIZE)))
			goto fault;
	}
	*out = pages;
	return STATUS_SUCCESS;
fault:
	kvfree(pages);
	return STATUS_ACCESS_VIOLATION;
}

static NTSTATUS gb_file_move_pages(struct gb_file *f, const u64 *pages, u32 len, loff_t pos,
				   bool write, u64 *moved)
{
	const u32 most = GB_SEGMENT_PAGES * PAGE_SIZE;
	const u32 room = len < most ? round_up(len, PAGE_SIZE) : most;
	u8 *buf = kvmalloc(room, GFP_KERNEL);
	u32 done = 0;

	if (!buf)
		return STATUS_INSUFFICIENT_RESOURCES;
	while (done < len) {
		const u32 part = min(len - done, room);
		ssize_t n = part;
		u32 at;

		if (!write)
			n = gb_file_move_kernel(f->filp, buf, part, &pos, false);
		for (at = 0; n > 0 && at < n; at += PAGE_SIZE) {
			void __user *page = (void __user *)(uintptr_t)pages[(done + at) / PAGE_SIZE];
			const size_t bytes = min_t(size_t, n - at, PAGE_SIZE);

			if (write ? copy_from_user(buf + at, page, bytes) :
				    copy_to_user(page, buf + at, bytes)) {
				kvfree(buf);
				return STATUS_ACCESS_VIOLATION;
			}
		}
		if (write) {
			n = gb_file_move_kernel(f->filp, buf, part, &pos, true);
			gb_file_was_written(f);
		}
		if (n < 0) {
			kvfree(buf);
			return gb_file_errno((int)n);
		}
		done += n;
		if (n < part)
			break;
	}
	kvfree(buf);
	*moved = done;
	return !write && len && !done ? GB_STATUS_END_OF_FILE : STATUS_SUCCESS;
}

/*
 * NtReadFileScatter, NtWriteFileGather(File, Event, ApcRoutine, ApcCtx, Iosb, Segments, Len, ByteOff, Key):
 * one page per list element. As measured on Windows 11: only for asynchronous files without
 * buffering, whole sectors, and the outcome always comes later. Only the last page may be cut short.
 */
static NTSTATUS gb_file_move_segments(const u64 *a, bool write)
{
	const u64 iosb_ptr = a[4], apc_ctx = a[3];
	const u32 len = (u32)a[6];
	HANDLE ev_h = (HANDLE)((uintptr_t)a[1] & ~(uintptr_t)1U);
	PVOID obj = NULL, ev_obj = NULL;
	ACCESS_MASK access = 0;
	struct gb_file *f;
	u64 *pages = NULL, moved = 0;
	loff_t pos;
	s64 offset;
	NTSTATUS st;

	st = gb_ob_reference_by_handle((HANDLE)(uintptr_t)a[0], gb_io_file_object_type, &obj, &access);
	if (!NT_SUCCESS(st))
		return st;
	f = obj;
	if (!f->filp) {
		st = GB_STATUS_INVALID_DEV_REQ;
		goto out;
	}
	if (!(access & (write ? GB_FILE_WRITE_DATA | GB_FILE_APPEND_DATA : GB_FILE_READ_DATA)) ||
	    (!f->is_dir && !(f->filp->f_mode & (write ? FMODE_WRITE : FMODE_READ)))) {
		st = STATUS_ACCESS_DENIED;
		goto out;
	}
	st = STATUS_INVALID_PARAMETER;
	if (f->sync_io || !(f->mode & GB_FILE_NO_INTERMEDIATE_BUFFERING) || !a[7])
		goto out;
	if (copy_from_user(&offset, (const void __user *)(uintptr_t)a[7], sizeof(offset))) {
		st = STATUS_ACCESS_VIOLATION;
		goto out;
	}
	if (len % GB_FILE_SECTOR_SIZE ||
	    (!(write && offset == GB_AT_THE_END) && (offset < 0 || offset % GB_FILE_SECTOR_SIZE)))
		goto out;
	st = gb_file_read_segments(a[5], DIV_ROUND_UP(len, PAGE_SIZE), write, &pages);
	if (!NT_SUCCESS(st))
		goto out;
	if (ev_h) {
		st = gb_ob_reference_by_handle(ev_h, gb_ke_event_type, &ev_obj, NULL);
		if (!NT_SUCCESS(st))
			goto out;
		gb_ke_unsignal_object((DISPATCHER_HEADER *)ev_obj);
	}

	if (f->is_dir) {
		st = GB_STATUS_INVALID_DEV_REQ;
	} else {
		/* Two that add at the end of the file must not meet. */
		if (offset == GB_AT_THE_END)
			mutex_lock(&f->io_lock);
		pos = offset == GB_AT_THE_END ? i_size_read(file_inode(f->filp)) : offset;
		st = gb_file_io_is_locked(f, a[8], pos, len, write) ? GB_STATUS_FILE_LOCK_CONFLICT :
		     len ? gb_file_move_pages(f, pages, len, pos, write, &moved) : STATUS_SUCCESS;
		if (offset == GB_AT_THE_END)
			mutex_unlock(&f->io_lock);
	}
	gb_file_write_iosb_user(iosb_ptr, st, moved);
	if (ev_obj)
		gb_ke_signal_object((DISPATCHER_HEADER *)ev_obj);
	if (apc_ctx && !(a[1] & 1))
		gb_file_post_iocp(f, apc_ctx, st, moved);
	if (a[2])
		gb_ke_queue_user_apc(gb_ps_current_thread(), a[2], apc_ctx, gb_iosb_address(iosb_ptr), 0, false);
	st = STATUS_PENDING;
out:
	if (ev_obj)
		gb_ob_dereference(ev_obj);
	kvfree(pages);
	gb_ob_dereference(obj);
	return st;
}

NTSTATUS gb_svc_NtReadFileScatter(const u64 *a)
{
	return gb_file_move_segments(a, false);
}

NTSTATUS gb_svc_NtWriteFileGather(const u64 *a)
{
	return gb_file_move_segments(a, true);
}

/* Copies up to `len` bytes between two files; ends early at the end of the source. */
static NTSTATUS gb_file_copy_range(struct gb_file *src, struct gb_file *dst, u32 len,
				   loff_t src_off, loff_t dst_off, u32 *copied)
{
	NTSTATUS st = STATUS_SUCCESS;
	ssize_t nr = 0, nw = 0;
	u8 *buf;

	*copied = 0;
	if (!len)
		return STATUS_SUCCESS;
	buf = kvmalloc(min_t(u32, len, GB_COPY_BUFFER_SIZE), GFP_KERNEL);
	if (!buf)
		return STATUS_NO_MEMORY;

	dst_off = gb_file_transfer_begins(dst, dst_off, dst_off == GB_AT_THE_END);
	while (*copied < len && !fatal_signal_pending(current)) {
		loff_t from = src_off + *copied, to = dst_off + *copied;

		nr = gb_file_move_kernel(src->filp, buf, min_t(u32, len - *copied, GB_COPY_BUFFER_SIZE), &from, false);
		if (nr <= 0)
			break;
		nw = gb_file_move_kernel(dst->filp, buf, (size_t)nr, &to, true);
		if (nw != nr)
			break;
		*copied += (u32)nr;
	}
	gb_file_transfer_ends(dst, *copied, dst_off + *copied);
	kvfree(buf);

	if (nr < 0)
		st = gb_file_errno((int)nr);
	else if (nr > 0 && nw != nr)
		st = nw < 0 ? gb_file_errno((int)nw) : GB_STATUS_DISK_FULL;
	else if (!*copied)
		st = GB_STATUS_END_OF_FILE;
	if (NT_SUCCESS(st) || st == GB_STATUS_END_OF_FILE) {
		(void)gb_file_transfer_begins(src, src_off, false);
		gb_file_transfer_ends(src, true, src_off + *copied);
	}
	return st;
}

/*
 * NtCopyFileChunk(Source, Dest, Event, Iosb, Length, SourceOffset, DestOffset, SourceKey, DestKey,
 *		   Flags)
 * CopyFile's data path. As measured on Windows 11: both offsets are required, the destination may
 * be "write to end", a refused request leaves the status block alone, and asynchronous files answer
 * STATUS_PENDING with the outcome in the status block and the event.
 */
NTSTATUS gb_svc_NtCopyFileChunk(const u64 *a)
{
	HANDLE ev_h = (HANDLE)(uintptr_t)a[2];
	u64 iosb_ptr = a[3];
	u32 len = (u32)a[4], copied = 0;
	PVOID src_obj = NULL, dst_obj = NULL, ev_obj = NULL;
	ACCESS_MASK src_access = 0, dst_access = 0;
	struct gb_file *src, *dst;
	s64 src_off, dst_off;
	NTSTATUS st;

	if ((u32)a[9])
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(&src_off, (const void __user *)(uintptr_t)a[5], sizeof(src_off)) ||
	    copy_from_user(&dst_off, (const void __user *)(uintptr_t)a[6], sizeof(dst_off)))
		return STATUS_ACCESS_VIOLATION;
	st = gb_ob_reference_by_handle((HANDLE)(uintptr_t)a[0], gb_io_file_object_type, &src_obj,
				       &src_access);
	if (!NT_SUCCESS(st))
		return st;
	st = gb_ob_reference_by_handle((HANDLE)(uintptr_t)a[1], gb_io_file_object_type, &dst_obj,
				       &dst_access);
	if (!NT_SUCCESS(st))
		goto out;
	if (ev_h) {
		st = gb_ob_reference_by_handle(ev_h, gb_ke_event_type, &ev_obj, NULL);
		if (!NT_SUCCESS(st))
			goto out;
	}
	src = src_obj;
	dst = dst_obj;
	if (!src->filp || !dst->filp) {
		st = GB_STATUS_INVALID_DEV_REQ;
		goto out;
	}
	/* The handles' rights decide; Linux may have opened a file for more than was granted. */
	if (!(src_access & GB_FILE_READ_DATA) ||
	    !(dst_access & (GB_FILE_WRITE_DATA | GB_FILE_APPEND_DATA)) ||
	    !(src->filp->f_mode & FMODE_READ) || !(src->filp->f_mode & FMODE_CAN_READ) ||
	    !(dst->filp->f_mode & FMODE_WRITE) || !(dst->filp->f_mode & FMODE_CAN_WRITE)) {
		st = STATUS_ACCESS_DENIED;
		goto out;
	}
	if (src_off < 0 || (dst_off < 0 && dst_off != GB_AT_THE_END) ||
	    src_off > S64_MAX - len || dst_off > S64_MAX - len) {
		st = STATUS_INVALID_PARAMETER;
		goto out;
	}
	if (gb_file_io_is_locked(src, a[7], src_off, len, false) ||
	    gb_file_io_is_locked(dst, a[8], dst_off == GB_AT_THE_END ?
				 i_size_read(file_inode(dst->filp)) : dst_off, len, true)) {
		st = GB_STATUS_FILE_LOCK_CONFLICT;
		goto out;
	}

	if (ev_obj)
		gb_ke_unsignal_object((DISPATCHER_HEADER *)ev_obj);
	st = gb_file_copy_range(src, dst, len, src_off, dst_off, &copied);
	gb_file_write_iosb_user(iosb_ptr, st, NT_SUCCESS(st) ? copied : 0);
	if (ev_obj)
		gb_ke_signal_object((DISPATCHER_HEADER *)ev_obj);
	if (!src->sync_io || !dst->sync_io)
		st = STATUS_PENDING;
out:
	if (ev_obj)
		gb_ob_dereference(ev_obj);
	if (dst_obj)
		gb_ob_dereference(dst_obj);
	gb_ob_dereference(src_obj);
	return st;
}

#define GB_STANDARD_INFO  5U
#define GB_ACCESS_INFO    8U
#define GB_POSITION_INFO  14U
#define GB_MODE_INFO      16U

static NTSTATUS gb_null_query(const struct gb_file *f, ACCESS_MASK granted, u32 info_class, u8 *buf, u32 len, u32 *written)
{
	u32 v[6] = {}, size;

	switch (info_class) {
	case GB_STANDARD_INFO: /* no size, one link */
		v[4] = 1;
		size = sizeof(v);
		break;
	case GB_ACCESS_INFO:
		v[0] = granted;
		size = sizeof(u32);
		break;
	case GB_POSITION_INFO:
		size = sizeof(u64);
		break;
	case GB_MODE_INFO:
		v[0] = f->mode;
		size = sizeof(u32);
		break;
	case GB_INFO_NOTIFICATION:
		v[0] = f->completion_modes;
		size = sizeof(u32);
		break;
	default:
		return STATUS_INVALID_INFO_CLASS;
	}
	if (len < size)
		return STATUS_INFO_LENGTH_MISMATCH;
	memcpy(buf, v, size);
	*written = size;
	return STATUS_SUCCESS;
}

static NTSTATUS gb_pipe_file_query(struct gb_file *f, ACCESS_MASK granted, u32 info_class, u8 *buf, u32 len,
				   u32 *written);
static NTSTATUS gb_pipe_file_set(struct gb_file *f, ACCESS_MASK granted, u32 info_class, const u8 *buf, u32 len);

/* NtQueryInformationFile(File, Iosb, Info, Len, Class) */
NTSTATUS gb_svc_NtQueryInformationFile(const u64 *a)
{
	HANDLE file_h = (HANDLE)(uintptr_t)a[0];
	u64 iosb_ptr = a[1];
	u64 out_ptr = a[2];
	u32 len = (u32)a[3];
	u32 info_class = (u32)a[4];
	ACCESS_MASK granted = 0;
	PVOID obj = NULL;
	struct gb_file *f;
	u8 *kbuf;
	u32 written = 0;
	bool untouched;
	NTSTATUS st;

	if (!out_ptr)
		return STATUS_INVALID_PARAMETER;
	st = gb_ob_reference_by_handle(file_h, gb_io_file_object_type, &obj, &granted);
	if (!NT_SUCCESS(st))
		return st;
	f = obj;

	len = min_t(u32, len, 65536U);
	kbuf = kvzalloc(len ? len : 4, GFP_KERNEL);
	if (!kbuf) {
		gb_ob_dereference(obj);
		return STATUS_NO_MEMORY;
	}
	mutex_lock(&f->io_lock);
	if (f->pipe)
		st = gb_pipe_file_query(f, granted, info_class, kbuf, len, &written);
	else if (f->dev_kind == GB_FILE_DEV_NULL)
		st = gb_null_query(f, granted, info_class, kbuf, len, &written);
	else
		st = gb_file_query_info_buf(f, info_class, kbuf, len, &written);
	untouched = (f->pipe || f->dev_kind == GB_FILE_DEV_PIPES || f->dev_kind == GB_FILE_DEV_NULL) &&
		    (u32)st >= GB_FILE_FIRST_ERROR;
	mutex_unlock(&f->io_lock);
	gb_ob_dereference(obj);

	if (written > 0 && copy_to_user((void __user *)(uintptr_t)out_ptr, kbuf, written))
		st = STATUS_ACCESS_VIOLATION;
	kvfree(kbuf);
	if (!untouched)
		gb_file_write_iosb_user(iosb_ptr, st, written);
	return st;
}

/* NtQueryInformationByName(POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK, PVOID, ULONG, FILE_INFORMATION_CLASS), without a handle */
NTSTATUS gb_svc_NtQueryInformationByName(const u64 *a)
{
	const u32 klass = (u32)a[4], stat = 68, stat_lx = 70, case_sensitive = 71, stat_basic = 77;
	u8 answer[256] = { };
	const u32 len = min_t(u32, (u32)a[3], sizeof(answer));
	HANDLE root = NULL, h = NULL;
	char *name;
	u32 written = 0;
	u64 how;
	PVOID obj;
	NTSTATUS st;

	if (klass != stat && klass != stat_lx && klass != case_sensitive && klass != stat_basic)
		return STATUS_INVALID_INFO_CLASS;
	st = gb_file_read_oa_user(a[0], &root, &name);
	if (!NT_SUCCESS(st))
		return st;
	st = gb_file_open_common(root, name, GB_OBJ_KERNEL_HANDLE, 0x00100080U /* attributes */, 7, GB_FILE_OPEN,
				 GB_FILE_SYNCHRONOUS_IO_NONALT, 0, 0, 0, NULL, 0, &h, &how);
	kfree(name);
	if (!NT_SUCCESS(st))
		return st;
	st = gb_ob_reference_by_handle(h, gb_io_file_object_type, &obj, NULL);
	if (NT_SUCCESS(st)) {
		struct gb_file *f = obj;

		mutex_lock(&f->io_lock);
		st = gb_file_query_info_buf(f, klass, answer, len, &written);
		mutex_unlock(&f->io_lock);
		gb_ob_dereference(obj);
	}
	gb_ob_close_handle(h);
	if (written && copy_to_user(u64_to_user_ptr(a[2]), answer, written))
		return STATUS_ACCESS_VIOLATION;
	return gb_file_write_iosb_user(a[1], st, written) ? st : STATUS_ACCESS_VIOLATION;
}

/* NtSetInformationFile(File, Iosb, Info, Len, Class) */
NTSTATUS gb_svc_NtSetInformationFile(const u64 *a)
{
	HANDLE file_h = (HANDLE)(uintptr_t)a[0];
	u64 iosb_ptr = a[1];
	u64 in_ptr = a[2];
	u32 len = (u32)a[3];
	u32 info_class = (u32)a[4];
	ACCESS_MASK granted = 0;
	PVOID obj = NULL;
	struct gb_file *f;
	bool untouched;
	u8 *kbuf;
	NTSTATUS st;

	if (!in_ptr)
		return STATUS_INVALID_PARAMETER;
	st = gb_ob_reference_by_handle(file_h, gb_io_file_object_type, &obj, &granted);
	if (!NT_SUCCESS(st))
		return st;
	f = obj;

	len = min_t(u32, len, 65536U);
	kbuf = kvmalloc(len ? len : 4, GFP_KERNEL);
	if (!kbuf) {
		gb_ob_dereference(obj);
		return STATUS_NO_MEMORY;
	}
	if (len > 0 && copy_from_user(kbuf, (const void __user *)(uintptr_t)in_ptr, len)) {
		kvfree(kbuf);
		gb_ob_dereference(obj);
		return STATUS_ACCESS_VIOLATION;
	}
	mutex_lock(&f->io_lock);
	if (f->pipe)
		st = gb_pipe_file_set(f, granted, info_class, kbuf, len);
	else if (f->dev_kind == GB_FILE_DEV_NULL)
		st = info_class == GB_INFO_NOTIFICATION ? gb_file_add_modes(f, kbuf, len) :
		     info_class == GB_POSITION_INFO     ? STATUS_SUCCESS :
							  GB_STATUS_INVALID_DEV_REQ;
	else
		st = gb_file_set_info_buf(f, granted, info_class, kbuf, len);
	untouched = (f->pipe || f->dev_kind == GB_FILE_DEV_NULL) && (u32)st >= GB_FILE_FIRST_ERROR;
	mutex_unlock(&f->io_lock);
	kvfree(kbuf);
	gb_ob_dereference(obj);
	if (!untouched)
		gb_file_write_iosb_user(iosb_ptr, st, 0);
	return st;
}

NTSTATUS gb_svc_NtFlushBuffersFile(const u64 *a)
{
	HANDLE file_h = (HANDLE)(uintptr_t)a[0];
	u64 iosb_ptr = a[1];
	IO_STATUS_BLOCK iosb;
	bool console;
	NTSTATUS st = gb_condrv_file_flush(file_h, iosb_ptr, &console);

	if (console)
		return st;
	st = gb_file_flush_kernel(file_h, &iosb);
	if (NT_SUCCESS(st))
		gb_file_write_iosb_user(iosb_ptr, iosb.Status, iosb.Information);
	return st;
}

NTSTATUS gb_svc_NtFlushBuffersFileEx(const u64 *a)
{
	HANDLE file_h = (HANDLE)(uintptr_t)a[0];
	u64 iosb_ptr = a[4];
	IO_STATUS_BLOCK iosb;
	bool console;
	NTSTATUS st = gb_condrv_file_flush(file_h, iosb_ptr, &console);

	if (console)
		return st;
	st = gb_file_flush_kernel(file_h, &iosb);
	if (NT_SUCCESS(st))
		gb_file_write_iosb_user(iosb_ptr, iosb.Status, iosb.Information);
	return st;
}

static NTSTATUS gb_file_query_dir_common(const u64 *a, bool is_ex)
{
	HANDLE file_h = (HANDLE)(uintptr_t)a[0];
	HANDLE ev_h = (HANDLE)(uintptr_t)a[1];
	u64 apc_ctx = a[3];
	u64 iosb_ptr = a[4];
	u64 out_ptr = a[5];
	u32 out_len = (u32)a[6];
	u32 info_class = (u32)a[7];
	bool single, restart;
	u64 pat_ptr;
	PVOID obj = NULL;
	struct gb_file *f;
	u8 *kbuf;
	size_t off = 0, prev_off = 0, written_count = 0;
	NTSTATUS st;

	if (is_ex) {
		u32 qflags = (u32)a[8];

		single = (qflags & 0x02U) != 0;  /* SL_RETURN_SINGLE_ENTRY */
		restart = (qflags & 0x01U) != 0; /* SL_RESTART_SCAN */
		pat_ptr = a[9];
	} else {
		single = (a[8] & 0xFFU) != 0;
		pat_ptr = a[9];
		restart = (a[10] & 0xFFU) != 0;
	}

	if (!out_ptr || out_len == 0)
		return STATUS_INVALID_PARAMETER;
	if (!gb_dir_entry_fixed_size(info_class))
		return STATUS_INVALID_INFO_CLASS;

	st = gb_ob_reference_by_handle(file_h, gb_io_file_object_type, &obj, NULL);
	if (!NT_SUCCESS(st))
		return st;
	f = obj;
	if (!f->is_dir) {
		gb_ob_dereference(obj);
		return GB_STATUS_NOT_A_DIRECTORY;
	}

	out_len = min_t(u32, out_len, 256U * 1024U);
	kbuf = kvzalloc(out_len, GFP_KERNEL);
	if (!kbuf) {
		gb_ob_dereference(obj);
		return STATUS_NO_MEMORY;
	}

	mutex_lock(&f->io_lock);
	if (restart || !f->dir_scanned) {
		WCHAR *pat = NULL;
		size_t pat_chars = 0;
		struct file *dir;
		struct gb_dir_scan_ctx sc;

		if (pat_ptr) {
			UNICODE_STRING us;

			if (!copy_from_user(&us, (const void __user *)(uintptr_t)pat_ptr,
					    sizeof(us)) && us.Length > 0 && us.Buffer) {
				pat = kvmalloc(us.Length, GFP_KERNEL);
				if (!pat || copy_from_user(pat, (const void __user *)us.Buffer, us.Length)) {
					st = pat ? STATUS_ACCESS_VIOLATION : STATUS_NO_MEMORY;
					kvfree(pat);
					mutex_unlock(&f->io_lock);
					kvfree(kbuf);
					gb_ob_dereference(obj);
					return st;
				}
				pat_chars = us.Length / sizeof(WCHAR);
			}
		}
		gb_file_free_dir_cache(f);
		f->dir_scanned = true;
		f->dir_cursor = 0;

		memset(&sc, 0, sizeof(sc));
		sc.ctx.actor = gb_dir_scan_filldir;
		sc.pattern = pat;
		sc.pattern_chars = pat_chars;

		if (f->dev_kind == GB_FILE_DEV_PIPES) {
			gb_dir_scan_pipes(&sc);
		} else if (gb_file_on_volume(f) && !gb_dir_find_one(f, &sc)) {
			dir = dentry_open(&f->filp->f_path, O_RDONLY | O_DIRECTORY, current_cred());
			if (!IS_ERR(dir)) {
				size_t before;

				do {
					before = sc.seen;
				} while (iterate_dir(dir, &sc.ctx) >= 0 && sc.seen != before);
				filp_close(dir, NULL);
			}
		}
		kvfree(pat);
		if (sc.count > 1)
			sort(sc.entries, sc.count, sizeof(*sc.entries), gb_dir_order, NULL);
		f->dir_entries = sc.entries;
		f->dir_count = gb_dir_drop_twins(sc.entries, sc.count);
	}

	if (f->dir_count == 0) {
		st = GB_STATUS_NO_SUCH_FILE;
	} else if (f->dir_cursor >= f->dir_count) {
		st = GB_STATUS_NO_MORE_FILES;
	} else {
		while (f->dir_cursor < f->dir_count) {
			size_t aligned_off = ALIGN(off, 8);
			size_t packed;

			if (aligned_off >= out_len)
				break;
			if (info_class != 12) /* the names alone */
				gb_dir_look(f, &f->dir_entries[f->dir_cursor]);
			packed = gb_dir_pack_entry(kbuf + aligned_off, out_len - aligned_off,
						   info_class, &f->dir_entries[f->dir_cursor]);
			if (!packed) {
				if (written_count == 0)
					st = GB_STATUS_BUFFER_OVERFLOW;
				break;
			}
			if (written_count > 0) {
				u32 delta = (u32)(aligned_off - prev_off);

				memcpy(kbuf + prev_off, &delta, 4);
			}
			prev_off = aligned_off;
			off = aligned_off + packed;
			written_count++;
			f->dir_cursor++;
			if (single)
				break;
		}
		if (written_count > 0)
			st = STATUS_SUCCESS;
	}
	mutex_unlock(&f->io_lock);

	if (off > 0 && copy_to_user((void __user *)(uintptr_t)out_ptr, kbuf, off))
		st = STATUS_ACCESS_VIOLATION;
	kvfree(kbuf);
	gb_file_write_iosb_user(iosb_ptr, st, off);
	gb_file_complete_io(f, ev_h, a[2], apc_ctx, iosb_ptr, st, off);
	gb_ob_dereference(obj);
	return st;
}

NTSTATUS gb_svc_NtQueryDirectoryFile(const u64 *a)
{
	return gb_file_query_dir_common(a, false);
}

NTSTATUS gb_svc_NtQueryDirectoryFileEx(const u64 *a)
{
	return gb_file_query_dir_common(a, true);
}

static NTSTATUS gb_file_stat_common(HANDLE root_h, const char *nt_name,
				    bool full, void *out_buf)
{
	struct gb_file_view view;
	struct inode *inode;
	struct gb_place p;
	u64 fsz, alloc_sz;
	NTSTATUS st;

	if (!root_h && nt_name[0] != '\\')
		return STATUS_OBJECT_PATH_SYNTAX_BAD;
	st = gb_file_place(root_h, nt_name, GB_PLACE_LINK_ITSELF, &p);
	if (!NT_SUCCESS(st))
		return st;
	inode = p.file.dentry ? d_inode(p.file.dentry) : NULL;
	if (!inode)
		st = STATUS_OBJECT_NAME_NOT_FOUND;
	else if (!p.name[0] && !p.as_folder && !root_h)
		st = STATUS_INVALID_PARAMETER; /* the volume, not its folder */
	else if (!S_ISDIR(inode->i_mode) && p.as_folder)
		st = GB_STATUS_NOT_A_DIRECTORY;
	else
		st = gb_share_check(inode, 0, GB_SHARE_ALL); /* nobody finds a file that is about to be deleted */
	if (NT_SUCCESS(st)) {
		gb_file_look(&p.file, &view);
		fsz = S_ISDIR(inode->i_mode) ? 0 : (u64)i_size_read(inode);
		alloc_sz = ALIGN(fsz, 4096ULL);
	}
	gb_place_put(&p);
	if (!NT_SUCCESS(st))
		return st;

	if (full) {
		struct gb_file_network_open_info_u *ni = out_buf;

		memset(ni, 0, sizeof(*ni));
		ni->creation_time = (s64)view.created;
		ni->last_access_time = (s64)view.accessed;
		ni->last_write_time = (s64)view.written;
		ni->change_time = (s64)view.changed;
		ni->allocation_size = (s64)alloc_sz;
		ni->end_of_file = (s64)fsz;
		ni->file_attributes = view.attrs;
	} else {
		FILE_BASIC_INFORMATION *bi = out_buf;

		memset(bi, 0, sizeof(*bi));
		bi->CreationTime.QuadPart = (LONGLONG)view.created;
		bi->LastAccessTime.QuadPart = (LONGLONG)view.accessed;
		bi->LastWriteTime.QuadPart = (LONGLONG)view.written;
		bi->ChangeTime.QuadPart = (LONGLONG)view.changed;
		bi->FileAttributes = view.attrs;
	}
	return STATUS_SUCCESS;
}

NTSTATUS gb_file_query_attributes_kernel(POBJECT_ATTRIBUTES oa, PVOID info, bool full)
{
	char *nt_name;
	NTSTATUS st;

	if (!oa || !oa->ObjectName || !oa->ObjectName->Buffer || !info)
		return STATUS_INVALID_PARAMETER;
	st = gb_file_name_alloc(oa->ObjectName->Buffer, oa->ObjectName->Length / sizeof(WCHAR), &nt_name);
	if (!NT_SUCCESS(st))
		return st;

	st = gb_file_stat_common(oa->RootDirectory, nt_name, full, info);
	kfree(nt_name);
	return st;
}

static NTSTATUS gb_file_stat_oa(u64 oa_ptr, bool full, u64 out_ptr)
{
	HANDLE root_h = NULL;
	char *nt_name;
	union {
		struct gb_file_network_open_info_u ni;
		FILE_BASIC_INFORMATION bi;
	} buf;
	NTSTATUS st;

	if (!out_ptr)
		return STATUS_INVALID_PARAMETER;
	st = gb_file_read_oa_user(oa_ptr, &root_h, &nt_name);
	if (!NT_SUCCESS(st))
		return st;

	st = gb_file_stat_common(root_h, nt_name, full, &buf);
	kfree(nt_name);
	if (!NT_SUCCESS(st))
		return st;

	if (full) {
		return copy_to_user((void __user *)(uintptr_t)out_ptr, &buf.ni, sizeof(buf.ni)) ?
		       STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
	}
	return copy_to_user((void __user *)(uintptr_t)out_ptr, &buf.bi, sizeof(buf.bi)) ?
	       STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
}

NTSTATUS gb_svc_NtQueryAttributesFile(const u64 *a)
{
	return gb_file_stat_oa(a[0], false, a[1]);
}

NTSTATUS gb_svc_NtQueryFullAttributesFile(const u64 *a)
{
	return gb_file_stat_oa(a[0], true, a[1]);
}

NTSTATUS gb_svc_NtDeleteFile(const u64 *a)
{
	HANDLE root_h = NULL, h;
	char *nt_name;
	NTSTATUS st;

	st = gb_file_read_oa_user(a[0], &root_h, &nt_name);
	if (!NT_SUCCESS(st))
		return st;
	/* So the rules for deleting are the same as for everybody. */
	st = gb_file_open_common(root_h, nt_name, GB_OBJ_KERNEL_HANDLE, GB_ACCESS_DELETES, GB_SHARE_ALL, GB_FILE_OPEN,
				 GB_FILE_DELETE_ON_CLOSE | GB_FILE_OPEN_REPARSE_POINT, 0, 0, 0, NULL, 0, &h, NULL);
	kfree(nt_name);
	if (NT_SUCCESS(st))
		gb_ob_close_handle(h);
	return st;
}

NTSTATUS gb_file_afd_get(HANDLE h, PVOID *ref, struct gb_afd **ep)
{
	ACCESS_MASK grant;
	NTSTATUS st;

	if (gb_ob_is_out_of_reach(h))
		return STATUS_INVALID_HANDLE;
	st = gb_ob_reference_by_handle(h, gb_io_file_object_type, ref, &grant);
	if (!NT_SUCCESS(st))
		return st;
	*ep = ((struct gb_file *)*ref)->afd;
	if (!*ep) {
		gb_ob_dereference(*ref);
		*ref = NULL;
		return STATUS_OBJECT_TYPE_MISMATCH;
	}
	return STATUS_SUCCESS;
}

/* Waits for locks on the file: those of a thread, and those with a status block, or all */
static unsigned int gb_file_cancel_locks(struct gb_file *f, PETHREAD thread, u64 iosb);

static unsigned int gb_pipe_file_cancel(struct gb_file *f, PETHREAD thread, u64 iosb);
static unsigned int gb_afd_file_cancel(struct gb_file *f, PETHREAD thread, u64 iosb);
static unsigned int gb_condrv_file_cancel(struct gb_file *f, PETHREAD thread, u64 iosb);
static unsigned int gb_driver_file_cancel(struct gb_file *f, PETHREAD thread, u64 iosb);

static NTSTATUS gb_cancel_file_io(const u64 *a, bool extended)
{
	HANDLE h = (HANDLE)(uintptr_t)a[0];
	u64 iosb = a[extended ? 2 : 1];
	struct gb_file *f;
	PVOID obj;
	NTSTATUS st;

	if (gb_ob_is_out_of_reach(h))
		return STATUS_INVALID_HANDLE;
	st = gb_ob_reference_by_handle(h, gb_io_file_object_type, &obj, NULL);
	if (!NT_SUCCESS(st))
		return st;
	f = obj;
	if (!gb_file_write_iosb_user(iosb, STATUS_PENDING, 0)) {
		gb_ob_dereference(obj);
		return STATUS_ACCESS_VIOLATION;
	}
	if (f->pipe) {
		unsigned int count = gb_pipe_file_cancel(f, extended ? NULL : gb_ps_current_thread(), extended ? a[1] : 0);

		st = count || !extended ? STATUS_SUCCESS : STATUS_NOT_FOUND;
	} else if (f->afd) {
		unsigned int count = gb_afd_file_cancel(f, extended ? NULL : gb_ps_current_thread(), extended ? a[1] : 0);

		st = count || !extended ? STATUS_SUCCESS : STATUS_NOT_FOUND;
	} else if (f->condrv) {
		unsigned int count = gb_condrv_file_cancel(f, extended ? NULL : gb_ps_current_thread(),
							   extended ? a[1] : 0);

		st = count || !extended ? STATUS_SUCCESS : STATUS_NOT_FOUND;
	} else if (f->dev_kind == GB_FILE_DEV_DRIVER) {
		unsigned int count = gb_driver_file_cancel(f, extended ? NULL : gb_ps_current_thread(),
							   extended ? a[1] : 0);

		st = count || !extended ? STATUS_SUCCESS : STATUS_NOT_FOUND;
	} else {
		/* Only waits for locks outlive the call that issued them. */
		unsigned int count = gb_file_cancel_locks(f, extended ? NULL : gb_ps_current_thread(),
							  extended ? a[1] : 0);

		st = count || !extended ? STATUS_SUCCESS : STATUS_NOT_FOUND;
	}
	gb_ob_dereference(obj);
	return gb_file_write_iosb_user(iosb, st, 0) ? st : STATUS_ACCESS_VIOLATION;
}

NTSTATUS gb_svc_NtCancelIoFile(const u64 *a)
{
	return gb_cancel_file_io(a, false);
}

NTSTATUS gb_svc_NtCancelIoFileEx(const u64 *a)
{
	return gb_cancel_file_io(a, true);
}

/* Pin the event before starting a wait for devices. Re-resolving the same numeric
 * handle after a wait could signal another object. Bit 0 on the event
 * suppresses completion port delivery for this request.
 */
static NTSTATUS gb_file_device_ioctl(struct gb_file *f, ACCESS_MASK grant, const u64 *a)
{
	PVOID event = NULL, port = NULL;
	bool published = false;
	ACCESS_MASK event_grant;
	HANDLE ev_h = (HANDLE)(uintptr_t)(a[1] & ~1ULL);
	u64 info = 0, key = 0;
	NTSTATUS st;

	if (ev_h) {
		if (gb_ob_is_out_of_reach(ev_h))
			return STATUS_INVALID_HANDLE;
		st = gb_ob_reference_by_handle(ev_h, gb_ke_event_type, &event, &event_grant);
		if (!NT_SUCCESS(st))
			return st;
		if (!(event_grant & 2U)) { /* EVENT_MODIFY_STATE */
			gb_ob_dereference(event);
			return STATUS_ACCESS_DENIED;
		}
	}
	if (!gb_file_write_iosb_user(a[4], STATUS_PENDING, 0)) {
		if (event)
			gb_ob_dereference(event);
		return STATUS_ACCESS_VIOLATION;
	}
	if (event)
		gb_ke_reset_event(event);
	if (!f->sync_io && !(a[1] & 1))
		port = gb_file_port(f, &key);
	st = gb_cmnotify_ioctl(f->cmnotify, grant, a, &info, &published);
	if (!published && !gb_file_write_iosb_user(a[4], st, info))
		st = STATUS_ACCESS_VIOLATION;
	if (event) {
		gb_ke_set_event(event);
		gb_ob_dereference(event);
	}
	if (port) {
		if (NT_SUCCESS(st))
			gb_iocp_post(port, key, a[3], st, info);
		gb_ob_dereference(port);
	}
	return st;
}

static NTSTATUS gb_cmapi_read_user_str(u64 user_ptr, u32 byte_len,
				       char *out, size_t cap, bool optional)
{
	WCHAR *wbuf;
	size_t wchars, i, pos = 0;

	if (!out || cap == 0)
		return STATUS_INVALID_PARAMETER;
	out[0] = '\0';

	if (byte_len == 0)
		return optional ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
	if (!user_ptr || byte_len < sizeof(WCHAR) || byte_len > 2048U)
		return STATUS_INVALID_PARAMETER;
	if (user_ptr & 1ULL)
		return (NTSTATUS)0x80000002L; /* STATUS_DATATYPE_MISALIGNMENT */

	wbuf = kmalloc(byte_len + sizeof(WCHAR), GFP_KERNEL);
	if (!wbuf)
		return STATUS_INSUFFICIENT_RESOURCES;
	if (copy_from_user(wbuf, u64_to_user_ptr(user_ptr), byte_len)) {
		kfree(wbuf);
		return STATUS_ACCESS_VIOLATION;
	}
	wchars = byte_len / sizeof(WCHAR);
	for (i = 0; i < wchars && wbuf[i] != 0 && pos + 1 < cap; i++)
		out[pos++] = (wbuf[i] < 0x80U) ? (char)wbuf[i] : '?';
	out[pos] = '\0';
	kfree(wbuf);
	return STATUS_SUCCESS;
}

static NTSTATUS gb_cmapi_reply_data(u64 out_ptr, u32 out_len, u32 hdr_cb_size,
				    NTSTATUS inner_st, u32 data_bytes, u32 extra_u32,
				    const void *payload, bool exact_info, u64 *out_info)
{
	u8 __user *dest = u64_to_user_ptr(out_ptr);
	u32 hdr[5];
	u32 hdr_sz, avail, total_info;

	(void)exact_info;
	hdr_sz = (hdr_cb_size >= (u32)sizeof(hdr)) ? hdr_cb_size : (u32)sizeof(hdr);
	if (!out_ptr || out_len < (u32)sizeof(hdr))
		return STATUS_INVALID_PARAMETER;
	avail = out_len - (u32)sizeof(hdr);

	memset(hdr, 0, sizeof(hdr));
	hdr[0] = hdr_sz;
	hdr[1] = (u32)inner_st;
	hdr[2] = data_bytes;
	hdr[3] = extra_u32;

	if (!NT_SUCCESS(inner_st)) {
		if (copy_to_user(dest, hdr, sizeof(hdr)))
			return STATUS_ACCESS_VIOLATION;
		*out_info = sizeof(hdr);
		return STATUS_SUCCESS;
	}
	if (data_bytes > avail) {
		hdr[1] = (u32)STATUS_BUFFER_TOO_SMALL;
		if (copy_to_user(dest, hdr, sizeof(hdr)))
			return STATUS_ACCESS_VIOLATION;
		*out_info = sizeof(hdr);
		return STATUS_SUCCESS;
	}
	total_info = (u32)sizeof(hdr) + data_bytes;
	if (!access_ok(dest, total_info) || copy_to_user(dest, hdr, 0x10U))
		return STATUS_ACCESS_VIOLATION;
	if (data_bytes > 0 && payload && copy_to_user(dest + 0x10U, payload, data_bytes))
		return STATUS_ACCESS_VIOLATION;
	/* As on Windows the head counts whole, though the data begin in it: the last four bytes are not written. */
	*out_info = total_info;
	return STATUS_SUCCESS;
}

static NTSTATUS gb_cmapi_reply_status(u64 out_ptr, u32 out_len, NTSTATUS inner_st, u64 *out_info)
{
	u32 hdr[2];

	if (!out_ptr || out_len < sizeof(hdr))
		return STATUS_INVALID_PARAMETER;
	hdr[0] = sizeof(hdr);
	hdr[1] = (u32)inner_st;
	if (copy_to_user(u64_to_user_ptr(out_ptr), hdr, sizeof(hdr)))
		return STATUS_ACCESS_VIOLATION;
	*out_info = sizeof(hdr);
	return STATUS_SUCCESS;
}

static NTSTATUS gb_cmapi_reply_handle(u64 out_ptr, u32 out_len, NTSTATUS inner_st,
				      HANDLE h, u64 *out_info)
{
	struct {
		u32 cb_size;
		u32 status;
		u64 handle;
	} rep;

	if (!out_ptr || out_len < sizeof(rep)) {
		if (NT_SUCCESS(inner_st) && h)
			gb_ob_close_handle(h);
		return STATUS_INVALID_PARAMETER;
	}
	rep.cb_size = sizeof(rep);
	rep.status = (u32)inner_st;
	rep.handle = NT_SUCCESS(inner_st) ? (u64)(uintptr_t)h : 0ULL;
	if (copy_to_user(u64_to_user_ptr(out_ptr), &rep, sizeof(rep))) {
		if (NT_SUCCESS(inner_st) && h)
			gb_ob_close_handle(h);
		return STATUS_ACCESS_VIOLATION;
	}
	*out_info = sizeof(rep);
	return STATUS_SUCCESS;
}

static int gb_file_hex_nibble(char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return 10 + (c - 'a');
	if (c >= 'A' && c <= 'F')
		return 10 + (c - 'A');
	return -1;
}

static bool gb_file_parse_hex_byte(const char *s, u8 *out)
{
	int hi = gb_file_hex_nibble(s[0]);
	int lo = gb_file_hex_nibble(s[1]);

	if (hi < 0 || lo < 0)
		return false;
	*out = (u8)(hi * 16 + lo);
	return true;
}

static bool gb_file_parse_guid_str(const char *s, GUID *out)
{
	u8 b[16];
	u8 raw[16];
	static const int pos[16] = {
		1, 3, 5, 7, 10, 12, 15, 17, 20, 22, 25, 27, 29, 31, 33, 35
	};
	int i;

	if (!s || strlen(s) != 38 || s[0] != '{' || s[9] != '-' ||
	    s[14] != '-' || s[19] != '-' || s[24] != '-' || s[37] != '}')
		return false;
	for (i = 0; i < 16; i++) {
		if (!gb_file_parse_hex_byte(s + pos[i], &b[i]))
			return false;
	}
	raw[0] = b[3]; raw[1] = b[2]; raw[2] = b[1]; raw[3] = b[0];
	raw[4] = b[5]; raw[5] = b[4];
	raw[6] = b[7]; raw[7] = b[6];
	memcpy(raw + 8, b + 8, 8);
	if (out)
		memcpy(out, raw, sizeof(raw));
	return true;
}

static NTSTATUS gb_cmapi_class_prop_keys(u32 obj_type, const char *name_a,
					 u8 *kbuf, u32 cap, u32 *req_bytes)
{
	/* DEVPKEY_DeviceClass_ClassName {259abffc-50a7-47ce-af08-68c9a7d73366}, 2 */
	static const u8 pk_cls_cname[20] = {
		0xfc, 0xbf, 0x9a, 0x25, 0xa7, 0x50, 0xce, 0x47,
		0xaf, 0x08, 0x68, 0xc9, 0xa7, 0xd7, 0x33, 0x66,
		2, 0, 0, 0
	};
	/* DEVPKEY_DeviceClass_Name {259abffc-50a7-47ce-af08-68c9a7d73366}, 3 */
	static const u8 pk_cls_name[20] = {
		0xfc, 0xbf, 0x9a, 0x25, 0xa7, 0x50, 0xce, 0x47,
		0xaf, 0x08, 0x68, 0xc9, 0xa7, 0xd7, 0x33, 0x66,
		3, 0, 0, 0
	};
	/* DEVPKEY_NAME {b725f130-47ef-101a-a5f1-02608c9eebac}, 10 */
	static const u8 pk_name[20] = {
		0x30, 0xf1, 0x25, 0xb7, 0xef, 0x47, 0x1a, 0x10,
		0xa5, 0xf1, 0x02, 0x60, 0x8c, 0x9e, 0xeb, 0xac,
		10, 0, 0, 0
	};
	/* DEVPKEY_DeviceInterfaceClass_DefaultInterface {14c83a99-0b3f-44b7-be4c-a178d3990564}, 2 */
	static const u8 pk_def_iface[20] = {
		0x99, 0x3a, 0xc8, 0x14, 0x3f, 0x0b, 0xb7, 0x44,
		0xbe, 0x4c, 0xa1, 0x78, 0xd3, 0x99, 0x05, 0x64,
		2, 0, 0, 0
	};
	GUID g;

	if (!gb_file_parse_guid_str(name_a, &g))
		return STATUS_OBJECT_NAME_NOT_FOUND;

	if (obj_type == 2U) { /* SetupClass */
		if (strcasecmp(name_a, "{4d36e96c-e325-11ce-bfc1-08002be10318}") == 0 ||
		    strcasecmp(name_a, "{4d36e968-e325-11ce-bfc1-08002be10318}") == 0 ||
		    strcasecmp(name_a, "{62f9c741-b25a-46ce-b54c-9bccce08b6f2}") == 0 ||
		    strcasecmp(name_a, "{c166523c-fe0c-4a94-a586-f1a80cfbbf3e}") == 0) {
			*req_bytes = 60U;
			if (cap < 60U)
				return STATUS_BUFFER_TOO_SMALL;
			memcpy(kbuf + 0, pk_cls_cname, 20);
			memcpy(kbuf + 20, pk_cls_name, 20);
			memcpy(kbuf + 40, pk_name, 20);
			return STATUS_SUCCESS;
		}
		*req_bytes = 0;
		return STATUS_SUCCESS;
	}

	/* obj_type == 3U: DeviceInterfaceClass */
	{
		WCHAR *list_w = NULL;
		size_t list_bytes = 0;

		if (NT_SUCCESS(gb_pnp_query_device_interfaces_utf16(&g, true, &list_w,
								    &list_bytes)))
			(void)gb_swdevice_append_interfaces_utf16(&g, NULL, true,
								  &list_w, &list_bytes);
		if (list_w && list_bytes > sizeof(WCHAR) && list_w[0] != 0) {
			kvfree(list_w);
			*req_bytes = 20U;
			if (cap < 20U)
				return STATUS_BUFFER_TOO_SMALL;
			memcpy(kbuf, pk_def_iface, 20);
			return STATUS_SUCCESS;
		}
		kvfree(list_w);
		*req_bytes = 0;
		return STATUS_SUCCESS;
	}
}

static NTSTATUS gb_cmapi_class_prop_get(u32 obj_type, const char *name_a,
					const u8 *prop_key, u8 *kbuf, u32 cap,
					u32 *req_bytes, u32 *prop_type)
{
	static const u8 guid_devclass[16] = {
		0xfc, 0xbf, 0x9a, 0x25, 0xa7, 0x50, 0xce, 0x47,
		0xaf, 0x08, 0x68, 0xc9, 0xa7, 0xd7, 0x33, 0x66
	};
	static const u8 guid_name[16] = {
		0x30, 0xf1, 0x25, 0xb7, 0xef, 0x47, 0x1a, 0x10,
		0xa5, 0xf1, 0x02, 0x60, 0x8c, 0x9e, 0xeb, 0xac
	};
	/* DEVPKEY_DeviceInterfaceClass_DefaultInterface {14c83a99-0b3f-44b7-be4c-a178d3990564} */
	static const u8 guid_iface_cls[16] = {
		0x99, 0x3a, 0xc8, 0x14, 0x3f, 0x0b, 0xb7, 0x44,
		0xbe, 0x4c, 0xa1, 0x78, 0xd3, 0x99, 0x05, 0x64
	};
	u32 pid = *(const u32 *)(prop_key + 16);
	GUID g;

	if (!gb_file_parse_guid_str(name_a, &g))
		return STATUS_OBJECT_NAME_NOT_FOUND;

	if (obj_type == 2U) { /* SetupClass */
		const char *val = NULL;

		if (strcasecmp(name_a, "{4d36e96c-e325-11ce-bfc1-08002be10318}") == 0) {
			if (memcmp(prop_key, guid_devclass, 16) == 0 && pid == 2U)
				val = "MEDIA";
			else if ((memcmp(prop_key, guid_devclass, 16) == 0 && pid == 3U) ||
				 (memcmp(prop_key, guid_name, 16) == 0 && pid == 10U))
				val = "Sound, video and game controllers";
		} else if (strcasecmp(name_a, "{4d36e968-e325-11ce-bfc1-08002be10318}") == 0) {
			if (memcmp(prop_key, guid_devclass, 16) == 0 && pid == 2U)
				val = "Display";
			else if ((memcmp(prop_key, guid_devclass, 16) == 0 && pid == 3U) ||
				 (memcmp(prop_key, guid_name, 16) == 0 && pid == 10U))
				val = "Display adapters";
		} else if (strcasecmp(name_a, "{62f9c741-b25a-46ce-b54c-9bccce08b6f2}") == 0) {
			if (memcmp(prop_key, guid_devclass, 16) == 0 && pid == 2U)
				val = "SoftwareDevice";
			else if ((memcmp(prop_key, guid_devclass, 16) == 0 && pid == 3U) ||
				 (memcmp(prop_key, guid_name, 16) == 0 && pid == 10U))
				val = "Software devices";
		} else if (strcasecmp(name_a, "{c166523c-fe0c-4a94-a586-f1a80cfbbf3e}") == 0) {
			if (memcmp(prop_key, guid_devclass, 16) == 0 && pid == 2U)
				val = "AudioEndpoint";
			else if ((memcmp(prop_key, guid_devclass, 16) == 0 && pid == 3U) ||
				 (memcmp(prop_key, guid_name, 16) == 0 && pid == 10U))
				val = "Audio inputs and outputs";
		}
		if (val) {
			size_t n = strlen(val), i;
			u32 need = (u32)((n + 1) * sizeof(WCHAR));

			*prop_type = 18U; /* DEVPROP_TYPE_STRING */
			*req_bytes = need;
			if (cap < need)
				return STATUS_BUFFER_TOO_SMALL;
			for (i = 0; i <= n; i++)
				((WCHAR *)kbuf)[i] = (WCHAR)(unsigned char)val[i];
			return STATUS_SUCCESS;
		}
		return GB_STATUS_NOT_FOUND;
	}

	/* obj_type == 3U: DeviceInterfaceClass */
	if (memcmp(prop_key, guid_iface_cls, 16) == 0 && pid == 2U) {
		WCHAR *list_w = NULL;
		size_t list_bytes = 0, len_chars = 0;
		u32 need;

		if (NT_SUCCESS(gb_pnp_query_device_interfaces_utf16(&g, true, &list_w,
								    &list_bytes)))
			(void)gb_swdevice_append_interfaces_utf16(&g, NULL, true,
								  &list_w, &list_bytes);
		if (!list_w || list_bytes <= sizeof(WCHAR) || list_w[0] == 0) {
			kvfree(list_w);
			return GB_STATUS_NOT_FOUND;
		}
		while (len_chars < list_bytes / sizeof(WCHAR) && list_w[len_chars] != 0)
			len_chars++;
		need = (u32)((len_chars + 1) * sizeof(WCHAR));
		*prop_type = 18U; /* DEVPROP_TYPE_STRING */
		*req_bytes = need;
		if (cap < need) {
			kvfree(list_w);
			return STATUS_BUFFER_TOO_SMALL;
		}
		memcpy(kbuf, list_w, len_chars * sizeof(WCHAR));
		((WCHAR *)kbuf)[len_chars] = 0;
		kvfree(list_w);
		return STATUS_SUCCESS;
	}
	return GB_STATUS_NOT_FOUND;
}

#define GB_CMAPI_MAX_OBJ_NAME 256U

static NTSTATUS gb_file_cmapi_ioctl(u32 ioctl_code, u64 in_ptr, u32 in_len,
					  u64 out_ptr, u32 out_len, u64 *out_info)
{
	NTSTATUS st;

	switch (ioctl_code) {
	case GB_IOCTL_DEVAPI_GET_DEV_ID_LIST: {
		u8 req[0x18];
		char *filter_a;
		WCHAR *list_w = NULL;
		size_t list_bytes = 0;
		u32 flags_in, flen, out_hdr_sz;
		u64 fptr;

		if (!in_ptr || in_len < sizeof(req) || !out_ptr || out_len < 0x14U)
			return STATUS_INVALID_PARAMETER;
		if (copy_from_user(req, u64_to_user_ptr(in_ptr), sizeof(req)))
			return STATUS_ACCESS_VIOLATION;
		flags_in = *(const u32 *)(req + 0x04);
		fptr = *(const u64 *)(req + 0x08);
		flen = *(const u32 *)(req + 0x10);
		out_hdr_sz = *(const u32 *)(req + 0x14);

		filter_a = kmalloc(GLASSBONE_MAX_NAME, GFP_KERNEL);
		if (!filter_a)
			return STATUS_INSUFFICIENT_RESOURCES;
		st = gb_cmapi_read_user_str(fptr, flen, filter_a, GLASSBONE_MAX_NAME, true);
		if (!NT_SUCCESS(st)) {
			kfree(filter_a);
			return st;
		}
		st = gb_pnp_query_device_ids_utf16(filter_a[0] ? filter_a : NULL, flags_in,
						   &list_w, &list_bytes);
		if (NT_SUCCESS(st))
			(void)gb_swdevice_append_device_ids_utf16(filter_a[0] ? filter_a : NULL,
								  flags_in, &list_w, &list_bytes);
		if (unlikely(gb_trace_session))
			pr_info("glassbone[cmapi]: pid=%d GET_DEV_ID_LIST flags=0x%x filter='%s' -> st=0x%08x bytes=%zu\n",
				task_pid_nr(current), flags_in, filter_a, (u32)st, list_bytes);
		kfree(filter_a);
		if (!NT_SUCCESS(st))
			return st;
		st = gb_cmapi_reply_data(out_ptr, out_len,
					 (out_hdr_sz >= 0x14U) ? out_hdr_sz : 0x14U,
					 STATUS_SUCCESS, (u32)list_bytes, 0U, list_w,
					 false, out_info);
		kvfree(list_w);
		return st;
	}
	case GB_IOCTL_DEVAPI_GET_IFACE_LIST: {
		u8 req[0x28];
		u32 req_flags, inst_len, out_hdr_sz;
		u64 inst_ptr;
		GUID guid;
		char *inst_a = NULL;
		WCHAR *list_w = NULL;
		size_t list_bytes = 0;

		if (!in_ptr || in_len < sizeof(req) || !out_ptr || out_len < 0x14U)
			return STATUS_INVALID_PARAMETER;
		if (copy_from_user(req, u64_to_user_ptr(in_ptr), sizeof(req)))
			return STATUS_ACCESS_VIOLATION;
		req_flags = *(const u32 *)(req + 0x04);
		memcpy(&guid, req + 0x08, sizeof(guid));
		inst_ptr = *(const u64 *)(req + 0x18);
		inst_len = *(const u32 *)(req + 0x20);
		out_hdr_sz = *(const u32 *)(req + 0x24);
		if (out_hdr_sz < 0x14U)
			return STATUS_INVALID_PARAMETER;

		if (inst_ptr && inst_len) {
			inst_a = kmalloc(GB_CMAPI_MAX_OBJ_NAME, GFP_KERNEL);
			if (!inst_a)
				return STATUS_INSUFFICIENT_RESOURCES;
			st = gb_cmapi_read_user_str(inst_ptr, inst_len, inst_a,
						    GB_CMAPI_MAX_OBJ_NAME, true);
			if (!NT_SUCCESS(st)) {
				kfree(inst_a);
				return st;
			}
		}
		st = gb_pnp_query_device_interfaces_utf16_filtered(
			&guid, (inst_a && inst_a[0]) ? inst_a : NULL,
			(req_flags & 0x10000U) != 0, &list_w, &list_bytes);
		if (NT_SUCCESS(st))
			(void)gb_swdevice_append_interfaces_utf16(
				&guid, (inst_a && inst_a[0]) ? inst_a : NULL,
				(req_flags & 0x10000U) != 0, &list_w, &list_bytes);
		if (unlikely(gb_trace_session))
			pr_info("glassbone[cmapi]: pid=%d comm=%s GET_IFACE_LIST guid={%pUl} inst='%s' flags=0x%x out=%u -> st=0x%08x bytes=%zu\n",
				task_pid_nr(current), current->comm, &guid,
				(inst_a && inst_a[0]) ? inst_a : "",
				req_flags, out_len, (u32)st, list_bytes);
		kfree(inst_a);
		if (!NT_SUCCESS(st))
			return st;
		st = gb_cmapi_reply_data(out_ptr, out_len,
					 (out_hdr_sz >= 0x14U) ? out_hdr_sz : 0x14U,
					 STATUS_SUCCESS, (u32)list_bytes, 0U, list_w,
					 false, out_info);
		kvfree(list_w);
		return st;
	}
	case GB_IOCTL_DEVAPI_ENUM_CLASSES: {
		u32 hdr[2];
		u32 zero_len;
		u8 *kout;

		if (!out_ptr || out_len < sizeof(hdr))
			return GB_STATUS_NO_MORE_ENTRIES;
		zero_len = min_t(u32, out_len, 4096U);
		kout = kzalloc(zero_len, GFP_KERNEL);
		if (!kout)
			return STATUS_INSUFFICIENT_RESOURCES;
		hdr[0] = out_len;
		hdr[1] = (u32)GB_STATUS_NO_MORE_ENTRIES;
		memcpy(kout, hdr, sizeof(hdr));
		if (copy_to_user(u64_to_user_ptr(out_ptr), kout, zero_len)) {
			kfree(kout);
			return STATUS_ACCESS_VIOLATION;
		}
		kfree(kout);
		*out_info = out_len;
		return STATUS_SUCCESS;
	}
	case GB_IOCTL_DEVAPI_GET_OBJ_PROP_KEYS: {
		u8 req[0x28];
		u32 obj_type, name_len, out_hdr_sz, cap, req_bytes = 0;
		u64 name_ptr;
		char *name_a;
		u8 *kbuf;
		NTSTATUS inner;

		if (!in_ptr || in_len < sizeof(req) || !out_ptr || out_len < 0x14U)
			return STATUS_INVALID_PARAMETER;
		if (copy_from_user(req, u64_to_user_ptr(in_ptr), sizeof(req)))
			return STATUS_ACCESS_VIOLATION;
		obj_type = *(const u32 *)(req + 0x08);
		name_ptr = *(const u64 *)(req + 0x10);
		name_len = *(const u32 *)(req + 0x18);
		out_hdr_sz = *(const u32 *)(req + 0x20);
		if (obj_type != 1U && obj_type != 2U && obj_type != 3U && obj_type != 4U)
			return gb_cmapi_reply_data(out_ptr, out_len,
						   (out_hdr_sz >= 0x14U) ? out_hdr_sz : 0x14U,
						   STATUS_OBJECT_NAME_NOT_FOUND, 0U, 0U,
						   NULL, false, out_info);

		name_a = kmalloc(GB_CMAPI_MAX_OBJ_NAME, GFP_KERNEL);
		if (!name_a)
			return STATUS_INSUFFICIENT_RESOURCES;
		st = gb_cmapi_read_user_str(name_ptr, name_len, name_a,
					    GB_CMAPI_MAX_OBJ_NAME, false);
		if (!NT_SUCCESS(st)) {
			kfree(name_a);
			return st;
		}
		cap = min_t(u32, (out_len > 0x14U) ? (out_len - 0x14U) : 0U, 65536U);
		kbuf = cap ? kvmalloc(cap, GFP_KERNEL) : NULL;
		if (cap && !kbuf) {
			kfree(name_a);
			return STATUS_INSUFFICIENT_RESOURCES;
		}
		if (obj_type == 2U || obj_type == 3U) {
			inner = gb_cmapi_class_prop_keys(obj_type, name_a, kbuf, cap, &req_bytes);
		} else {
			inner = gb_pnp_get_object_prop_keys(obj_type == 4U, name_a,
							    kbuf, cap, &req_bytes);
			if (inner == STATUS_OBJECT_NAME_NOT_FOUND)
				inner = gb_swdevice_query_prop_keys(obj_type == 4U, name_a,
								    kbuf, cap, &req_bytes);
		}
		kfree(name_a);
		st = gb_cmapi_reply_data(out_ptr, out_len,
					 (out_hdr_sz >= 0x14U) ? out_hdr_sz : 0x14U,
					 inner, req_bytes, 0U, kbuf, false, out_info);
		kvfree(kbuf);
		return st;
	}
	case GB_IOCTL_DEVAPI_GET_OBJ_PROP: {
		u8 req[0x48];
		u32 obj_type, name_len, out_hdr_sz, cap, req_bytes = 0, prop_type = 0;
		u64 name_ptr;
		char *name_a;
		u8 *kbuf;
		NTSTATUS inner;

		if (!in_ptr || in_len < sizeof(req) || !out_ptr || out_len < 0x14U)
			return STATUS_INVALID_PARAMETER;
		if (copy_from_user(req, u64_to_user_ptr(in_ptr), sizeof(req)))
			return STATUS_ACCESS_VIOLATION;
		obj_type = *(const u32 *)(req + 0x08);
		name_ptr = *(const u64 *)(req + 0x10);
		name_len = *(const u32 *)(req + 0x18);
		out_hdr_sz = *(const u32 *)(req + 0x44);
		if (obj_type != 1U && obj_type != 2U && obj_type != 3U && obj_type != 4U)
			return gb_cmapi_reply_data(out_ptr, out_len,
						   (out_hdr_sz >= 0x14U) ? out_hdr_sz : 0x14U,
						   STATUS_OBJECT_NAME_NOT_FOUND, 0U, 0U,
						   NULL, false, out_info);

		name_a = kmalloc(GB_CMAPI_MAX_OBJ_NAME, GFP_KERNEL);
		if (!name_a)
			return STATUS_INSUFFICIENT_RESOURCES;
		st = gb_cmapi_read_user_str(name_ptr, name_len, name_a,
					    GB_CMAPI_MAX_OBJ_NAME, false);
		if (!NT_SUCCESS(st)) {
			kfree(name_a);
			return st;
		}
		cap = min_t(u32, (out_len > 0x14U) ? (out_len - 0x14U) : 0U, 65536U);
		kbuf = cap ? kvmalloc(cap, GFP_KERNEL) : NULL;
		if (cap && !kbuf) {
			kfree(name_a);
			return STATUS_INSUFFICIENT_RESOURCES;
		}
		if (obj_type == 2U || obj_type == 3U) {
			inner = gb_cmapi_class_prop_get(obj_type, name_a, req + 0x1C,
							kbuf, cap, &req_bytes, &prop_type);
		} else {
			inner = gb_pnp_get_object_prop(obj_type == 4U, name_a, req + 0x1C,
						       kbuf, cap, &req_bytes, &prop_type);
			if (inner == STATUS_OBJECT_NAME_NOT_FOUND)
				inner = gb_swdevice_query_prop(obj_type == 4U, name_a, req + 0x1C,
							       kbuf, cap, &req_bytes, &prop_type);
			if (obj_type == 1U && inner == GB_STATUS_NOT_FOUND) {
				/* DEVPKEY_Device_Children {4340a6c5-93fa-4706-972c-7b648008a5a7}, 9 */
				static const u8 pk_children[20] = {
					0xc5, 0xa6, 0x40, 0x43, 0xfa, 0x93, 0x06, 0x47,
					0x97, 0x2c, 0x7b, 0x64, 0x80, 0x08, 0xa5, 0xa7,
					9, 0, 0, 0
				};

				if (memcmp(req + 0x1C, pk_children, 20) == 0)
					inner = gb_swdevice_query_children_prop(
						name_a, kbuf, cap, &req_bytes, &prop_type);
			}
		}
		kfree(name_a);
		st = gb_cmapi_reply_data(out_ptr, out_len,
					 (out_hdr_sz >= 0x14U) ? out_hdr_sz : 0x14U,
					 inner, req_bytes, prop_type, kbuf, false, out_info);
		kvfree(kbuf);
		return st;
	}
	case GB_IOCTL_DEVAPI_SET_OBJ_PROP: {
		u8 req[0x48];
		u32 obj_type, name_len, prop_type, data_size;
		u64 name_ptr, data_ptr;
		char *name_a;
		void *kdata = NULL;
		NTSTATUS inner;

		if (!in_ptr || in_len < sizeof(req) || !out_ptr || out_len < 8U)
			return STATUS_INVALID_PARAMETER;
		if (copy_from_user(req, u64_to_user_ptr(in_ptr), sizeof(req)))
			return STATUS_ACCESS_VIOLATION;
		obj_type = *(const u32 *)(req + 0x08);
		name_ptr = *(const u64 *)(req + 0x10);
		name_len = *(const u32 *)(req + 0x18);
		prop_type = *(const u32 *)(req + 0x30);
		data_ptr = *(const u64 *)(req + 0x38);
		data_size = *(const u32 *)(req + 0x40);
		if (obj_type != 1U && obj_type != 4U)
			return gb_cmapi_reply_status(out_ptr, out_len,
						     STATUS_OBJECT_NAME_NOT_FOUND, out_info);
		if (data_size > 65536U || (data_size > 0 && !data_ptr))
			return STATUS_INVALID_PARAMETER;

		name_a = kmalloc(GB_CMAPI_MAX_OBJ_NAME, GFP_KERNEL);
		if (!name_a)
			return STATUS_INSUFFICIENT_RESOURCES;
		st = gb_cmapi_read_user_str(name_ptr, name_len, name_a,
					    GB_CMAPI_MAX_OBJ_NAME, false);
		if (!NT_SUCCESS(st)) {
			kfree(name_a);
			return st;
		}
		if (data_size > 0) {
			kdata = kvmalloc(data_size, GFP_KERNEL);
			if (!kdata) {
				kfree(name_a);
				return STATUS_INSUFFICIENT_RESOURCES;
			}
			if (copy_from_user(kdata, u64_to_user_ptr(data_ptr), data_size)) {
				kvfree(kdata);
				kfree(name_a);
				return STATUS_ACCESS_VIOLATION;
			}
		}
		{
			bool prop_changed = true;
			bool is_del = (prop_type == 0U || prop_type == 1U || data_size == 0U);
			u8 old_small[64];
			void *old_buf = old_small;
			u32 old_cap = sizeof(old_small), old_req = 0, old_type = 0;
			NTSTATUS gst;

			if (!is_del && data_size > sizeof(old_small)) {
				old_buf = kvmalloc(data_size, GFP_KERNEL);
				old_cap = old_buf ? data_size : 0U;
			}
			gst = gb_pnp_get_object_prop(obj_type == 4U, name_a, req + 0x1C,
						     old_buf, old_cap, &old_req, &old_type);
			if (is_del) {
				if (gst == STATUS_OBJECT_NAME_NOT_FOUND ||
				    gst == GB_STATUS_NOT_FOUND)
					prop_changed = false;
			} else if (NT_SUCCESS(gst) && old_type == prop_type &&
				   old_req == data_size && old_buf &&
				   memcmp(old_buf, kdata, data_size) == 0) {
				prop_changed = false;
			}
			if (old_buf && old_buf != old_small)
				kvfree(old_buf);

			inner = gb_pnp_set_object_prop(obj_type == 4U, name_a, req + 0x1C,
						       prop_type, kdata, data_size);
			if (NT_SUCCESS(inner) && prop_changed)
				gb_devquery_notify_prop_change(obj_type == 4U, name_a);
			else if (inner == STATUS_OBJECT_NAME_NOT_FOUND)
				inner = gb_swdevice_set_prop_by_name(obj_type == 4U, name_a,
								     req + 0x1C, prop_type,
								     kdata, data_size);
		}
		if (unlikely(gb_trace_session)) {
			GUID g;
			u32 pid;

			memcpy(&g, req + 0x1C, 16);
			memcpy(&pid, req + 0x2C, 4);
			pr_info("glassbone[cmapi]: pid=%d SET_OBJ_PROP type=%u name='%s' key={%pUl},%u ptype=0x%x sz=%u val=%*ph -> 0x%08x\n",
				task_pid_nr(current), obj_type, name_a, &g, pid, prop_type,
				data_size, (int)min_t(u32, data_size, 8U),
				kdata ? kdata : (const void *)"", (u32)inner);
		}
		kvfree(kdata);
		kfree(name_a);
		return gb_cmapi_reply_status(out_ptr, out_len, inner, out_info);
	}
	case GB_IOCTL_DEVAPI_GET_REG_PROP: {
		u8 req[0x38];
		u32 obj_type, name_len, prop_id, out_hdr_sz, cap, req_bytes = 0, reg_type = 0;
		u64 name_ptr;
		char *name_a;
		u8 *kbuf;
		NTSTATUS inner;

		if (!in_ptr || in_len < sizeof(req) || !out_ptr || out_len < 0x14U)
			return STATUS_INVALID_PARAMETER;
		if (copy_from_user(req, u64_to_user_ptr(in_ptr), sizeof(req)))
			return STATUS_ACCESS_VIOLATION;
		obj_type = *(const u32 *)(req + 0x08);
		name_ptr = *(const u64 *)(req + 0x10);
		name_len = *(const u32 *)(req + 0x18);
		prop_id = *(const u32 *)(req + 0x1C);
		out_hdr_sz = *(const u32 *)(req + 0x34);
		if (obj_type != 1U)
			return gb_cmapi_reply_data(out_ptr, out_len,
						   (out_hdr_sz >= 0x14U) ? out_hdr_sz : 0x14U,
						   STATUS_OBJECT_NAME_NOT_FOUND, 0U, 0U,
						   NULL, false, out_info);

		name_a = kmalloc(GB_CMAPI_MAX_OBJ_NAME, GFP_KERNEL);
		if (!name_a)
			return STATUS_INSUFFICIENT_RESOURCES;
		st = gb_cmapi_read_user_str(name_ptr, name_len, name_a,
					    GB_CMAPI_MAX_OBJ_NAME, false);
		if (!NT_SUCCESS(st)) {
			kfree(name_a);
			return st;
		}
		cap = min_t(u32, (out_len > 0x14U) ? (out_len - 0x14U) : 0U, 65536U);
		kbuf = cap ? kvmalloc(cap, GFP_KERNEL) : NULL;
		if (cap && !kbuf) {
			kfree(name_a);
			return STATUS_INSUFFICIENT_RESOURCES;
		}
		inner = gb_pnp_get_dev_reg_prop(name_a, prop_id, kbuf, cap,
						&req_bytes, &reg_type);
		if (inner == STATUS_OBJECT_NAME_NOT_FOUND)
			inner = gb_swdevice_get_dev_reg_prop(name_a, prop_id, kbuf, cap,
							     &req_bytes, &reg_type);
		kfree(name_a);
		st = gb_cmapi_reply_data(out_ptr, out_len,
					 (out_hdr_sz >= 0x14U) ? out_hdr_sz : 0x14U,
					 inner, req_bytes, reg_type, kbuf, false, out_info);
		kvfree(kbuf);
		return st;
	}
	case GB_IOCTL_DEVAPI_GET_RELATED_DEV: {
		u8 req[0x28];
		u32 obj_type, name_len, relation, out_hdr_sz, cap, req_bytes = 0;
		u64 name_ptr;
		char *name_a;
		WCHAR *kbuf;
		NTSTATUS inner;

		if (!in_ptr || in_len < sizeof(req) || !out_ptr || out_len < 0x14U)
			return STATUS_INVALID_PARAMETER;
		if (copy_from_user(req, u64_to_user_ptr(in_ptr), sizeof(req)))
			return STATUS_ACCESS_VIOLATION;
		obj_type = *(const u32 *)(req + 0x08);
		name_ptr = *(const u64 *)(req + 0x10);
		name_len = *(const u32 *)(req + 0x18);
		relation = *(const u32 *)(req + 0x1C);
		out_hdr_sz = *(const u32 *)(req + 0x20);
		if (obj_type != 1U)
			return gb_cmapi_reply_data(out_ptr, out_len,
						   (out_hdr_sz >= 0x14U) ? out_hdr_sz : 0x14U,
						   STATUS_INVALID_PARAMETER, 0U, 0U,
						   NULL, false, out_info);

		name_a = kmalloc(GB_CMAPI_MAX_OBJ_NAME, GFP_KERNEL);
		if (!name_a)
			return STATUS_INSUFFICIENT_RESOURCES;
		st = gb_cmapi_read_user_str(name_ptr, name_len, name_a,
					    GB_CMAPI_MAX_OBJ_NAME, true);
		if (!NT_SUCCESS(st)) {
			kfree(name_a);
			return st;
		}
		cap = min_t(u32, (out_len > 0x14U) ? (out_len - 0x14U) : 0U, 2048U);
		kbuf = cap ? kmalloc(cap, GFP_KERNEL) : NULL;
		if (cap && !kbuf) {
			kfree(name_a);
			return STATUS_INSUFFICIENT_RESOURCES;
		}
		inner = gb_pnp_get_related_dev_instance(name_a, relation, kbuf, cap, &req_bytes);
		if (inner == STATUS_OBJECT_NAME_NOT_FOUND || inner == STATUS_NO_SUCH_DEVICE) {
			NTSTATUS sw_st = gb_swdevice_get_related_dev_instance(name_a, relation,
									      kbuf, cap,
									      &req_bytes);
			if (sw_st != STATUS_OBJECT_NAME_NOT_FOUND ||
			    inner == STATUS_OBJECT_NAME_NOT_FOUND)
				inner = sw_st;
		}
		kfree(name_a);
		st = gb_cmapi_reply_data(out_ptr, out_len,
					 (out_hdr_sz >= 0x14U) ? out_hdr_sz : 0x14U,
					 inner, req_bytes, 0U, kbuf, false, out_info);
		kfree(kbuf);
		return st;
	}
	case GB_IOCTL_DEVAPI_GET_IFACE_ALIAS: {
		u8 req[0x28];
		GUID alias_guid;
		u64 link_ptr;
		u32 link_len, out_hdr_sz, cap, req_bytes = 0;
		char *link_a;
		WCHAR *kbuf;
		NTSTATUS inner;

		if (!in_ptr || in_len < sizeof(req) || !out_ptr || out_len < 0x14U)
			return STATUS_INVALID_PARAMETER;
		if (copy_from_user(req, u64_to_user_ptr(in_ptr), sizeof(req)))
			return STATUS_ACCESS_VIOLATION;
		memcpy(&alias_guid, req + 0x08, sizeof(alias_guid));
		link_ptr = *(const u64 *)(req + 0x18);
		link_len = *(const u32 *)(req + 0x20);
		out_hdr_sz = *(const u32 *)(req + 0x24);

		link_a = kmalloc(GB_CMAPI_MAX_OBJ_NAME, GFP_KERNEL);
		if (!link_a)
			return STATUS_INSUFFICIENT_RESOURCES;
		st = gb_cmapi_read_user_str(link_ptr, link_len, link_a,
					    GB_CMAPI_MAX_OBJ_NAME, false);
		if (!NT_SUCCESS(st)) {
			kfree(link_a);
			return st;
		}
		cap = min_t(u32, (out_len > 0x14U) ? (out_len - 0x14U) : 0U, 2048U);
		kbuf = cap ? kmalloc(cap, GFP_KERNEL) : NULL;
		if (cap && !kbuf) {
			kfree(link_a);
			return STATUS_INSUFFICIENT_RESOURCES;
		}
		inner = gb_pnp_get_iface_alias(link_a, &alias_guid, kbuf, cap, &req_bytes);
		if (inner == STATUS_OBJECT_NAME_NOT_FOUND)
			inner = gb_swdevice_get_iface_alias(link_a, &alias_guid, kbuf, cap,
							    &req_bytes);
		if (unlikely(gb_trace_session))
			pr_info("glassbone[cmapi]: pid=%d GET_IFACE_ALIAS link='%s' alias={%pUl} -> st=0x%08x bytes=%u\n",
				task_pid_nr(current), link_a, &alias_guid, (u32)inner, req_bytes);
		kfree(link_a);
		st = gb_cmapi_reply_data(out_ptr, out_len,
					 (out_hdr_sz >= 0x14U) ? out_hdr_sz : 0x14U,
					 inner, req_bytes, 0U, kbuf, false, out_info);
		kfree(kbuf);
		return st;
	}
	case GB_IOCTL_DEVAPI_GET_DEV_STATUS: {
		u8 req[0x28];
		u32 rep[5];
		u32 obj_type, name_len, out_hdr_sz;
		u64 name_ptr;
		char *name_a;

		if (!in_ptr || in_len < sizeof(req) || !out_ptr || out_len < sizeof(rep))
			return STATUS_INVALID_PARAMETER;
		if (copy_from_user(req, u64_to_user_ptr(in_ptr), sizeof(req)))
			return STATUS_ACCESS_VIOLATION;
		obj_type = *(const u32 *)(req + 0x08);
		name_ptr = *(const u64 *)(req + 0x10);
		name_len = *(const u32 *)(req + 0x18);
		out_hdr_sz = *(const u32 *)(req + 0x20);
		if (out_hdr_sz != 0U && out_hdr_sz != sizeof(rep))
			return STATUS_INVALID_PARAMETER;

		memset(rep, 0, sizeof(rep));
		rep[0] = sizeof(rep); /* 0x14 */
		if (obj_type != 1U) {
			rep[1] = (u32)STATUS_INVALID_PARAMETER;
		} else {
			name_a = kmalloc(GLASSBONE_MAX_NAME, GFP_KERNEL);
			if (!name_a)
				return STATUS_INSUFFICIENT_RESOURCES;
			st = gb_cmapi_read_user_str(name_ptr, name_len, name_a,
						    GLASSBONE_MAX_NAME, true);
			if (!NT_SUCCESS(st)) {
				kfree(name_a);
				return st;
			}
			if (!name_a[0]) {
				rep[1] = (u32)STATUS_INVALID_PARAMETER;
			} else if (gb_pnp_validate_dev_instance(name_a) ||
				   gb_swdevice_exists(name_a)) {
				rep[1] = (u32)STATUS_SUCCESS;
				/* DN_STARTED | DN_DRIVER_LOADED | DN_NT_ENUMERATOR | DN_NT_DRIVER (+ DN_ROOT_ENUMERATED) */
				rep[2] = (strcasecmp(name_a, "HTREE\\ROOT\\0") == 0)
					 ? 0x4180000AU : 0x4180000BU;
				rep[3] = 0U; /* ProblemNumber */
				rep[4] = 0U; /* ProblemStatus */
			} else {
				rep[1] = (u32)STATUS_NO_SUCH_DEVICE;
			}
			kfree(name_a);
		}
		if (copy_to_user(u64_to_user_ptr(out_ptr), rep, sizeof(rep)))
			return STATUS_ACCESS_VIOLATION;
		*out_info = sizeof(rep);
		return STATUS_SUCCESS;
	}
	case GB_IOCTL_DEVAPI_VALIDATE_DEV_INST: {
		u8 req[0x28];
		u32 obj_type, name_len;
		u64 name_ptr;
		char *name_a;
		bool exists;

		if (!in_ptr || in_len < sizeof(req) || !out_ptr || out_len < 8U)
			return STATUS_INVALID_PARAMETER;
		if (copy_from_user(req, u64_to_user_ptr(in_ptr), sizeof(req)))
			return STATUS_ACCESS_VIOLATION;
		obj_type = *(const u32 *)(req + 0x08);
		name_ptr = *(const u64 *)(req + 0x10);
		name_len = *(const u32 *)(req + 0x18);
		if (obj_type != 1U)
			return gb_cmapi_reply_status(out_ptr, out_len,
						     STATUS_INVALID_PARAMETER, out_info);

		name_a = kmalloc(GB_CMAPI_MAX_OBJ_NAME, GFP_KERNEL);
		if (!name_a)
			return STATUS_INSUFFICIENT_RESOURCES;
		st = gb_cmapi_read_user_str(name_ptr, name_len, name_a,
					    GB_CMAPI_MAX_OBJ_NAME, true);
		if (!NT_SUCCESS(st)) {
			kfree(name_a);
			return st;
		}
		exists = gb_pnp_validate_dev_instance(name_a) || gb_swdevice_exists(name_a);
		kfree(name_a);
		return gb_cmapi_reply_status(out_ptr, out_len,
					     exists ? STATUS_SUCCESS : STATUS_OBJECT_NAME_NOT_FOUND,
					     out_info);
	}
	case GB_IOCTL_DEVAPI_OPEN_IFACE_KEY:
	case GB_IOCTL_DEVAPI_OPEN_DEV_KEY:
	case GB_IOCTL_DEVAPI_OPEN_CLASS_KEY:
	case GB_IOCTL_DEVAPI_OPEN_OBJ_KEY: {
		u8 req[0x30];
		u32 cm_flags, obj_type, name_len, disp;
		u64 name_ptr;
		char *name_a;
		HANDLE reg_h = NULL;
		NTSTATUS inner;

		if (!in_ptr || in_len < sizeof(req) || !out_ptr || out_len < 0x10U)
			return STATUS_INVALID_PARAMETER;
		if (copy_from_user(req, u64_to_user_ptr(in_ptr), sizeof(req)))
			return STATUS_ACCESS_VIOLATION;
		cm_flags = *(const u32 *)(req + 0x04);
		obj_type = *(const u32 *)(req + 0x08);
		name_ptr = *(const u64 *)(req + 0x10);
		name_len = *(const u32 *)(req + 0x18);
		disp = *(const u32 *)(req + 0x20);

		name_a = kmalloc(GB_CMAPI_MAX_OBJ_NAME, GFP_KERNEL);
		if (!name_a)
			return STATUS_INSUFFICIENT_RESOURCES;
		st = gb_cmapi_read_user_str(name_ptr, name_len, name_a,
					    GB_CMAPI_MAX_OBJ_NAME, false);
		if (!NT_SUCCESS(st)) {
			kfree(name_a);
			return st;
		}
		if (ioctl_code == GB_IOCTL_DEVAPI_OPEN_IFACE_KEY && obj_type == 4U) {
			inner = gb_pnp_open_user_iface_key(name_a, disp == 0U, &reg_h);
			if (inner == STATUS_OBJECT_NAME_NOT_FOUND)
				inner = gb_swdevice_open_reg_key(true, name_a, cm_flags,
								 disp == 0U, &reg_h);
		} else if ((ioctl_code == GB_IOCTL_DEVAPI_OPEN_DEV_KEY ||
			    ioctl_code == GB_IOCTL_DEVAPI_OPEN_OBJ_KEY) && obj_type == 1U) {
			inner = gb_pnp_open_user_dev_key(name_a, cm_flags, disp == 0U, &reg_h);
			if (inner == STATUS_OBJECT_NAME_NOT_FOUND)
				inner = gb_swdevice_open_reg_key(false, name_a, cm_flags,
								 disp == 0U, &reg_h);
		} else if ((ioctl_code == GB_IOCTL_DEVAPI_OPEN_CLASS_KEY ||
			    ioctl_code == GB_IOCTL_DEVAPI_OPEN_OBJ_KEY) &&
			   (obj_type == 2U || obj_type == 3U)) {
			inner = gb_pnp_open_user_class_key(obj_type == 3U, name_a,
							   disp == 0U, &reg_h);
		} else if (ioctl_code == GB_IOCTL_DEVAPI_OPEN_OBJ_KEY && obj_type == 4U) {
			inner = gb_pnp_open_user_iface_key(name_a, disp == 0U, &reg_h);
			if (inner == STATUS_OBJECT_NAME_NOT_FOUND)
				inner = gb_swdevice_open_reg_key(true, name_a, cm_flags,
								 disp == 0U, &reg_h);
		} else {
			inner = STATUS_INVALID_PARAMETER;
		}
		kfree(name_a);
		return gb_cmapi_reply_handle(out_ptr, out_len, inner, reg_h, out_info);
	}
	default:
		if (out_ptr && out_len >= 8U) {
			u32 hdr[2];
			u32 zero_len = min_t(u32, out_len, 4096U);
			u8 *kout = kzalloc(zero_len, GFP_KERNEL);

			if (!kout)
				return STATUS_INSUFFICIENT_RESOURCES;
			hdr[0] = out_len;
			hdr[1] = (ioctl_code == GB_IOCTL_DEVAPI_ENUM_CLASSES)
				 ? (u32)GB_STATUS_NO_MORE_ENTRIES
				 : (u32)GB_STATUS_NOT_FOUND;
			memcpy(kout, hdr, sizeof(hdr));
			if (copy_to_user(u64_to_user_ptr(out_ptr), kout, zero_len)) {
				kfree(kout);
				return STATUS_ACCESS_VIOLATION;
			}
			kfree(kout);
			*out_info = out_len;
			return STATUS_SUCCESS;
		}
		return GB_STATUS_NO_MORE_ENTRIES;
	}
}

static u64 gb_file_volume_bytes(struct gb_file *f)
{
	struct kstatfs stfs;

	if (f && f->filp && vfs_statfs(&f->filp->f_path, &stfs) == 0 &&
	    stfs.f_bsize > 0 && stfs.f_blocks > 0)
		return (u64)stfs.f_blocks * (u64)stfs.f_bsize;
	return 64ULL * 1024ULL * 1024ULL * 1024ULL;
}

/* Exact Windows x64 PARTITION_INFORMATION_EX (ntdddisk.h, 144 bytes) */
struct gb_partition_info_ex {
	u32 partition_style;      /* 0x00: PARTITION_STYLE_GPT (1) */
	u32 _pad0;                /* 0x04 */
	s64 starting_offset;      /* 0x08 */
	s64 partition_length;     /* 0x10 */
	u32 partition_number;     /* 0x18 */
	u8  rewrite_partition;    /* 0x1C */
	u8  is_service_partition; /* 0x1D */
	u8  _pad1[2];             /* 0x1E */
	u8  partition_type[16];   /* 0x20: GPT PartitionType GUID */
	u8  partition_id[16];     /* 0x30: GPT PartitionId GUID */
	u64 attributes;           /* 0x40: GPT Attributes */
	u16 name[36];             /* 0x48: GPT Name (UTF-16LE) */
};
_Static_assert(sizeof(struct gb_partition_info_ex) == 144, "PARTITION_INFORMATION_EX size");

/* Exact Windows x64 DRIVE_LAYOUT_INFORMATION_EX with 1 GPT entry (192 bytes) */
struct gb_drive_layout_info_ex {
	u32 partition_style;         /* 0x00: PARTITION_STYLE_GPT (1) */
	u32 partition_count;         /* 0x04: 1 */
	u8  disk_id[16];             /* 0x08: GPT DiskId GUID */
	s64 starting_usable_offset;  /* 0x18 */
	s64 usable_length;           /* 0x20 */
	u32 max_partition_count;     /* 0x28 */
	u32 _pad0;                   /* 0x2C */
	struct gb_partition_info_ex entry[1]; /* 0x30..0xBF */
};
_Static_assert(sizeof(struct gb_drive_layout_info_ex) == 192, "DRIVE_LAYOUT_INFORMATION_EX size");

static void gb_file_fill_partition_info_ex(struct gb_file *f,
					   struct gb_partition_info_ex *pinfo,
					   bool force_part1)
{
	/* PARTITION_BASIC_DATA_GUID {ebd0a0a2-b9e5-4433-87c0-68b6b72699c7} */
	static const u8 basic_data_guid[16] = {
		0xa2, 0xa0, 0xd0, 0xeb, 0xe5, 0xb9, 0x33, 0x44,
		0x87, 0xc0, 0x68, 0xb6, 0xb7, 0x26, 0x99, 0xc7
	};
	static const char part_name[] = "Basic data partition";
	bool raw_disk = !force_part1 && f->vol_is_raw_disk;
	u32 part_num = raw_disk ? 0U :
		       ((!force_part1 && f->vol_part_num) ? f->vol_part_num : 1U);
	size_t i;

	memset(pinfo, 0, sizeof(*pinfo));
	pinfo->partition_style = 1U; /* PARTITION_STYLE_GPT */
	pinfo->starting_offset = raw_disk ? 0LL : 0x00100000LL;
	pinfo->partition_length = (s64)gb_file_volume_bytes(f);
	pinfo->partition_number = part_num;
	memcpy(pinfo->partition_type, basic_data_guid, sizeof(basic_data_guid));
	pinfo->partition_id[0] = 0x47;
	pinfo->partition_id[1] = 0x42;
	pinfo->partition_id[2] = 0x56;
	pinfo->partition_id[3] = 0x4f;
	pinfo->partition_id[4] = (u8)(f->vol_disk_num & 0xffU);
	pinfo->partition_id[7] = 0x40;
	pinfo->partition_id[8] = 0x80;
	pinfo->partition_id[14] = (u8)((part_num / 256U) & 0xffU);
	pinfo->partition_id[15] = (u8)(part_num & 0xffU);
	for (i = 0; i < sizeof(part_name) - 1 && i < 35; i++)
		pinfo->name[i] = (u16)(unsigned char)part_name[i];
}

static NTSTATUS gb_file_volume_ioctl(struct gb_file *f, u32 ioctl_code,
				     u64 in_ptr, u32 in_len,
				     u64 out_ptr, u32 out_len, u64 *out_info)
{
	switch (ioctl_code) {
	case GB_IOCTL_STORAGE_QUERY_PROPERTY: {
		u32 query[2];
		u32 prop_id, query_type;
		u8 desc[128] __aligned(8);
		u32 full_size = 0, copy_len;

		if (!in_ptr || in_len < sizeof(query))
			return STATUS_INVALID_PARAMETER;
		if (copy_from_user(query, u64_to_user_ptr(in_ptr), sizeof(query)))
			return STATUS_ACCESS_VIOLATION;
		prop_id = query[0];
		query_type = query[1];

		if (query_type == 1U) { /* PropertyExistsQuery */
			switch (prop_id) {
			case 0U: /* StorageDeviceProperty */
			case 1U: /* StorageAdapterProperty */
			case 4U: /* StorageDeviceWriteCacheProperty */
			case 6U: /* StorageAccessAlignmentProperty */
			case 7U: /* StorageDeviceSeekPenaltyProperty */
			case 8U: /* StorageDeviceTrimProperty */
			case 55U: /* StorageDeviceAttributesProperty */
				*out_info = 0;
				return STATUS_SUCCESS;
			default:
				if (unlikely(gb_trace_session))
					pr_info_ratelimited("glassbone[file]: unhandled storage exists prop id=%u\n",
							    prop_id);
				return STATUS_NOT_SUPPORTED;
			}
		}
		if (query_type != 0U) { /* PropertyStandardQuery */
			if (unlikely(gb_trace_session))
				pr_info_ratelimited("glassbone[file]: unhandled storage query_type=%u prop_id=%u\n",
						    query_type, prop_id);
			return STATUS_INVALID_PARAMETER;
		}

		memset(desc, 0, sizeof(desc));
		switch (prop_id) {
		case 0U: { /* StorageDeviceProperty -> STORAGE_DEVICE_DESCRIPTOR */
			static const char vendor[] = "Glassbone";
			static const char product[] = "VirtualDisk";
			static const char rev[] = "1.0";
			static const char serial[] = "GBVOL0001";
			u32 pos = 40U;
			u32 v_off = pos;
			u32 p_off, r_off, s_off;

			memcpy(desc + pos, vendor, sizeof(vendor));
			pos += sizeof(vendor);
			p_off = pos;
			memcpy(desc + pos, product, sizeof(product));
			pos += sizeof(product);
			r_off = pos;
			memcpy(desc + pos, rev, sizeof(rev));
			pos += sizeof(rev);
			s_off = pos;
			memcpy(desc + pos, serial, sizeof(serial));
			pos += sizeof(serial);
			full_size = pos;

			*(u32 *)(desc + 0x00) = 40U;       /* Version */
			*(u32 *)(desc + 0x04) = full_size; /* Size */
			desc[0x08] = 0U;                   /* DIRECT_ACCESS_DEVICE */
			desc[0x09] = 0U;                   /* DeviceTypeModifier */
			desc[0x0A] = 0U;                   /* RemovableMedia = FALSE */
			desc[0x0B] = 1U;                   /* CommandQueueing = TRUE */
			*(u32 *)(desc + 0x0C) = v_off;
			*(u32 *)(desc + 0x10) = p_off;
			*(u32 *)(desc + 0x14) = r_off;
			*(u32 *)(desc + 0x18) = s_off;
			*(u32 *)(desc + 0x1C) = 0x11U;     /* BusTypeNvme */
			*(u32 *)(desc + 0x20) = 0U;        /* RawPropertiesLength */
			break;
		}
		case 1U: /* StorageAdapterProperty -> STORAGE_ADAPTER_DESCRIPTOR (32B) */
			full_size = 32U;
			*(u32 *)(desc + 0x00) = 32U;             /* Version */
			*(u32 *)(desc + 0x04) = 32U;             /* Size */
			*(u32 *)(desc + 0x08) = 1024U * 1024U;   /* MaximumTransferLength */
			*(u32 *)(desc + 0x0C) = 256U;            /* MaximumPhysicalPages */
			*(u32 *)(desc + 0x10) = 0U;              /* AlignmentMask */
			desc[0x16] = 1U;                         /* CommandQueueing */
			desc[0x17] = 1U;                         /* AcceleratedTransfer */
			desc[0x18] = 0x11U;                      /* BusTypeNvme */
			*(u16 *)(desc + 0x1A) = 2U;              /* BusMajorVersion */
			desc[0x1E] = 1U;                         /* SRB_TYPE_STORAGE_REQUEST_BLOCK */
			break;
		case 4U: /* StorageDeviceWriteCacheProperty -> STORAGE_WRITE_CACHE_DESCRIPTOR (28B) */
			full_size = 28U;
			*(u32 *)(desc + 0x00) = 28U; /* Version */
			*(u32 *)(desc + 0x04) = 28U; /* Size */
			*(u32 *)(desc + 0x08) = 2U;  /* WriteCacheTypeWriteBack */
			*(u32 *)(desc + 0x0C) = 2U;  /* WriteCacheEnabled */
			*(u32 *)(desc + 0x10) = 1U;  /* WriteCacheNotChangeable */
			*(u32 *)(desc + 0x14) = 2U;  /* WriteThroughSupported */
			desc[0x18] = 1U;             /* FlushCacheSupported = TRUE */
			break;
		case 6U: /* StorageAccessAlignmentProperty (28B) */
			full_size = 28U;
			*(u32 *)(desc + 0x00) = 28U;   /* Version */
			*(u32 *)(desc + 0x04) = 28U;   /* Size */
			*(u32 *)(desc + 0x08) = 64U;   /* BytesPerCacheLine */
			*(u32 *)(desc + 0x0C) = 0U;    /* BytesOffsetForCacheAlignment */
			*(u32 *)(desc + 0x10) = 512U;  /* BytesPerLogicalSector */
			*(u32 *)(desc + 0x14) = 4096U; /* BytesPerPhysicalSector */
			*(u32 *)(desc + 0x18) = 0U;    /* BytesOffsetForSectorAlignment */
			break;
		case 7U: /* StorageDeviceSeekPenaltyProperty (12B) */
			full_size = 12U;
			*(u32 *)(desc + 0x00) = 12U; /* Version */
			*(u32 *)(desc + 0x04) = 12U; /* Size */
			desc[0x08] = 0U;             /* IncursSeekPenalty = FALSE (SSD) */
			break;
		case 8U: /* StorageDeviceTrimProperty (12B) */
			full_size = 12U;
			*(u32 *)(desc + 0x00) = 12U; /* Version */
			*(u32 *)(desc + 0x04) = 12U; /* Size */
			desc[0x08] = 1U;             /* TrimEnabled = TRUE */
			break;
		case 55U: /* StorageDeviceAttributesProperty (16B) */
			full_size = 16U;
			*(u32 *)(desc + 0x00) = 16U; /* Version */
			*(u32 *)(desc + 0x04) = 16U; /* Size */
			*(u64 *)(desc + 0x08) = 0ULL; /* Attributes */
			break;
		default:
			if (unlikely(gb_trace_session))
				pr_info_ratelimited("glassbone[file]: unhandled storage property id=%u query=%u out=%u\n",
						    prop_id, query_type, out_len);
			return GB_STATUS_INVALID_DEV_REQ;
		}

		if (!out_ptr || out_len < 8U)
			return STATUS_BUFFER_TOO_SMALL;
		copy_len = min_t(u32, out_len, full_size);
		if (copy_to_user(u64_to_user_ptr(out_ptr), desc, copy_len))
			return STATUS_ACCESS_VIOLATION;
		*out_info = copy_len;
		return STATUS_SUCCESS;
	}
	case GB_IOCTL_MOUNTDEV_QUERY_DEVICE_NAME: {
		/* MOUNTDEV_NAME: a length in bytes, then the device name without a terminator */
		struct {
			u16 bytes;
			WCHAR name[48];
		} __packed reply;
		char name[ARRAY_SIZE(reply.name)];
		u32 chars, total, copied, i;

		if (!out_ptr || out_len < GB_MOUNTDEV_NAME_MIN)
			return STATUS_INVALID_PARAMETER;
		if (f->vol_is_raw_disk)
			chars = scnprintf(name, sizeof(name), "\\Device\\Harddisk%u\\DR%u",
					  f->vol_disk_num, f->vol_disk_num);
		else
			chars = scnprintf(name, sizeof(name), "\\Device\\HarddiskVolume%u",
					  f->vol_part_num);
		for (i = 0; i < chars; i++)
			reply.name[i] = (WCHAR)(unsigned char)name[i];
		reply.bytes = (u16)(chars * sizeof(WCHAR));
		total = sizeof(reply.bytes) + reply.bytes;
		/* A buffer that is too small gets the length only. */
		copied = out_len < total ? (u32)sizeof(reply.bytes) : total;
		if (copy_to_user(u64_to_user_ptr(out_ptr), &reply, copied))
			return STATUS_ACCESS_VIOLATION;
		*out_info = copied;
		return copied == total ? STATUS_SUCCESS : GB_STATUS_BUFFER_OVERFLOW;
	}
	case GB_IOCTL_STORAGE_GET_DEVICE_NUMBER: {
		u32 num[3] = {
			7U /* FILE_DEVICE_DISK */,
			f->vol_disk_num,
			f->vol_is_raw_disk ? 0U : f->vol_part_num
		};

		if (!out_ptr || out_len < sizeof(num))
			return STATUS_BUFFER_TOO_SMALL;
		if (copy_to_user(u64_to_user_ptr(out_ptr), num, sizeof(num)))
			return STATUS_ACCESS_VIOLATION;
		*out_info = sizeof(num);
		return STATUS_SUCCESS;
	}
	case GB_IOCTL_VOLUME_GET_DISK_EXTENTS: {
		u8 ext[32] __aligned(8);

		if (!out_ptr || out_len < 8U)
			return STATUS_BUFFER_TOO_SMALL;
		memset(ext, 0, sizeof(ext));
		*(u32 *)(ext + 0x00) = 1U; /* NumberOfDiskExtents */
		*(u32 *)(ext + 0x08) = f->vol_disk_num; /* DiskNumber */
		*(s64 *)(ext + 0x10) = f->vol_is_raw_disk ? 0LL : 0x00100000LL; /* StartingOffset */
		*(s64 *)(ext + 0x18) = (s64)gb_file_volume_bytes(f);
		if (out_len < sizeof(ext)) {
			if (copy_to_user(u64_to_user_ptr(out_ptr), ext, 8U))
				return STATUS_ACCESS_VIOLATION;
			*out_info = 8U;
			return GB_STATUS_BUFFER_OVERFLOW;
		}
		if (copy_to_user(u64_to_user_ptr(out_ptr), ext, sizeof(ext)))
			return STATUS_ACCESS_VIOLATION;
		*out_info = sizeof(ext);
		return STATUS_SUCCESS;
	}
	case GB_IOCTL_DISK_IS_WRITABLE:
		*out_info = 0;
		return STATUS_SUCCESS;
	case GB_IOCTL_STORAGE_CHECK_VERIFY2: {
		u32 change_cnt = 1U;

		if (out_ptr && out_len >= sizeof(change_cnt)) {
			if (copy_to_user(u64_to_user_ptr(out_ptr), &change_cnt,
					 sizeof(change_cnt)))
				return STATUS_ACCESS_VIOLATION;
			*out_info = sizeof(change_cnt);
		} else {
			*out_info = 0;
		}
		return STATUS_SUCCESS;
	}
	case GB_IOCTL_STORAGE_GET_MEDIA_TYPES_EX: {
		/* Exact x64 GET_MEDIA_TYPES + 1 DEVICE_MEDIA_INFO (40 bytes) */
		u8 mt[40] __aligned(8);
		u64 vol_bytes = gb_file_volume_bytes(f);
		u64 cyls = div_u64(vol_bytes, 255U * 63U * 512U);

		if (!out_ptr || out_len < sizeof(mt))
			return STATUS_BUFFER_TOO_SMALL;
		memset(mt, 0, sizeof(mt));
		*(u32 *)(mt + 0x00) = 7U;                        /* FILE_DEVICE_DISK */
		*(u32 *)(mt + 0x04) = 1U;                        /* MediaInfoCount */
		*(s64 *)(mt + 0x08) = (s64)(cyls ? cyls : 1ULL); /* Cylinders */
		*(u32 *)(mt + 0x10) = 12U;                       /* FixedMedia */
		*(u32 *)(mt + 0x14) = 255U;                      /* TracksPerCylinder */
		*(u32 *)(mt + 0x18) = 63U;                       /* SectorsPerTrack */
		*(u32 *)(mt + 0x1C) = 512U;                      /* BytesPerSector */
		*(u32 *)(mt + 0x20) = 1U;                        /* NumberMediaSides */
		*(u32 *)(mt + 0x24) = 0x80000008U; /* MEDIA_CURRENTLY_MOUNTED | MEDIA_READ_WRITE */
		if (copy_to_user(u64_to_user_ptr(out_ptr), mt, sizeof(mt)))
			return STATUS_ACCESS_VIOLATION;
		*out_info = sizeof(mt);
		return STATUS_SUCCESS;
	}
	case GB_IOCTL_DISK_GET_PARTITION_INFO_EX: {
		struct gb_partition_info_ex pinfo;

		if (!out_ptr || out_len < sizeof(pinfo))
			return STATUS_BUFFER_TOO_SMALL;
		gb_file_fill_partition_info_ex(f, &pinfo, false);
		if (copy_to_user(u64_to_user_ptr(out_ptr), &pinfo, sizeof(pinfo)))
			return STATUS_ACCESS_VIOLATION;
		*out_info = sizeof(pinfo);
		return STATUS_SUCCESS;
	}
	case GB_IOCTL_DISK_GET_DRIVE_LAYOUT_EX: {
		struct gb_drive_layout_info_ex layout;
		u64 vol_bytes = gb_file_volume_bytes(f);

		if (!out_ptr || out_len < sizeof(layout))
			return STATUS_BUFFER_TOO_SMALL;
		memset(&layout, 0, sizeof(layout));
		layout.partition_style = 1U; /* PARTITION_STYLE_GPT */
		layout.partition_count = 1U;
		layout.disk_id[0] = 0x47;
		layout.disk_id[1] = 0x42;
		layout.disk_id[2] = 0x44;
		layout.disk_id[3] = 0x4b;
		layout.disk_id[4] = (u8)(f->vol_disk_num & 0xffU);
		layout.disk_id[7] = 0x40;
		layout.disk_id[8] = 0x80;
		layout.disk_id[15] = 0x01;
		layout.starting_usable_offset = 0x00004400LL; /* LBA 34 */
		layout.usable_length = (s64)vol_bytes;
		layout.max_partition_count = 128U;
		gb_file_fill_partition_info_ex(f, &layout.entry[0], true);
		if (copy_to_user(u64_to_user_ptr(out_ptr), &layout, sizeof(layout)))
			return STATUS_ACCESS_VIOLATION;
		*out_info = sizeof(layout);
		return STATUS_SUCCESS;
	}
	case GB_IOCTL_DISK_GET_DRIVE_GEOMETRY:
	case GB_IOCTL_DISK_GET_DRIVE_GEOMETRY_EX: {
		u8 geom[40] __aligned(8);
		u64 vol_bytes = gb_file_volume_bytes(f);
		u64 cyls = div_u64(vol_bytes, 255U * 63U * 512U);
		bool is_ex = (ioctl_code == GB_IOCTL_DISK_GET_DRIVE_GEOMETRY_EX);
		u32 min_need = is_ex ? 32U : 24U;
		u32 copy_len;

		if (!out_ptr || out_len < min_need)
			return STATUS_BUFFER_TOO_SMALL;
		memset(geom, 0, sizeof(geom));
		*(s64 *)(geom + 0x00) = (s64)(cyls ? cyls : 1ULL);
		*(u32 *)(geom + 0x08) = 12U;  /* FixedMedia */
		*(u32 *)(geom + 0x0C) = 255U; /* TracksPerCylinder */
		*(u32 *)(geom + 0x10) = 63U;  /* SectorsPerTrack */
		*(u32 *)(geom + 0x14) = 512U; /* BytesPerSector */
		*(s64 *)(geom + 0x18) = (s64)vol_bytes;
		copy_len = is_ex ? min_t(u32, out_len, (u32)sizeof(geom)) : 24U;
		if (copy_to_user(u64_to_user_ptr(out_ptr), geom, copy_len))
			return STATUS_ACCESS_VIOLATION;
		*out_info = copy_len;
		return STATUS_SUCCESS;
	}
	case GB_IOCTL_DISK_GET_LENGTH_INFO: {
		s64 vol_bytes = (s64)gb_file_volume_bytes(f);

		if (!out_ptr || out_len < sizeof(vol_bytes))
			return STATUS_BUFFER_TOO_SMALL;
		if (copy_to_user(u64_to_user_ptr(out_ptr), &vol_bytes, sizeof(vol_bytes)))
			return STATUS_ACCESS_VIOLATION;
		*out_info = sizeof(vol_bytes);
		return STATUS_SUCCESS;
	}
	case GB_IOCTL_DISK_GET_PERFORMANCE_INFO: {
		/* Exact WDK ntdddisk.h DISK_PERFORMANCE_PARAMETERS (8B) -> DISK_PERFORMANCE_INFO (88B) */
		u32 params[2];
		struct {
			u32 version;       /* 0x00: sizeof(DISK_PERFORMANCE_INFO) = 88 */
			u32 type;          /* 0x04: DISK_PERFORMANCE_TYPE */
			s64 query_time;    /* 0x08: FILETIME (100ns ticks since 1601) */
			s64 bytes_read;    /* 0x10 */
			s64 bytes_written; /* 0x18 */
			s64 read_time;     /* 0x20 */
			s64 write_time;    /* 0x28 */
			s64 flush_time;    /* 0x30 */
			s64 idle_time;     /* 0x38 */
			u32 read_count;    /* 0x40 */
			u32 write_count;   /* 0x44 */
			u32 flush_count;   /* 0x48 */
			u32 queue_depth;   /* 0x4C */
			u32 split_count;   /* 0x50 */
			u32 _pad;          /* 0x54 */
		} perf;
		struct timespec64 ts;

		BUILD_BUG_ON(sizeof(perf) != 88);
		if (!in_ptr || in_len < sizeof(params))
			return STATUS_INVALID_PARAMETER;
		if (copy_from_user(params, u64_to_user_ptr(in_ptr), sizeof(params)))
			return STATUS_ACCESS_VIOLATION;
		if (params[0] != sizeof(params) || params[1] >= 2U)
			return STATUS_INVALID_PARAMETER;
		if (!out_ptr || out_len < sizeof(perf))
			return STATUS_BUFFER_TOO_SMALL;

		ktime_get_real_ts64(&ts);
		memset(&perf, 0, sizeof(perf));
		perf.version = (u32)sizeof(perf);
		perf.type = params[1];
		perf.query_time = (s64)gb_ts_to_filetime(ts);
		perf.idle_time = (s64)div_u64(ktime_get_ns(), 100U);
		if (copy_to_user(u64_to_user_ptr(out_ptr), &perf, sizeof(perf)))
			return STATUS_ACCESS_VIOLATION;
		*out_info = sizeof(perf);
		return STATUS_SUCCESS;
	}
	default:
		if (unlikely(gb_trace_session))
			pr_info_ratelimited("glassbone[file]: unhandled vol ioctl=0x%08x in=%u out=%u raw=%d name=%s\n",
					    ioctl_code, in_len, out_len,
					    f->vol_is_raw_disk ? 1 : 0,
					    f->nt_name ? f->nt_name : "?");
		return GB_STATUS_INVALID_DEV_REQ;
	}
}

/*
 * NtDeviceIoControlFile(FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock,
 *                       IoControlCode, InputBuffer, InputBufferLength,
 *                       OutputBuffer, OutputBufferLength)
 *
 * Serve the kernel AFD transport, volume device storage queries, and Ring-0 PnP
 * device-interface registry.
 */
static NTSTATUS gb_afd_file_control(struct gb_file *f, const u64 *a);
static NTSTATUS gb_file_nsi_wait(struct gb_file *f, const u64 *a);
static NTSTATUS gb_file_nsi_cancel(struct gb_file *f, u64 in, u32 in_size);

NTSTATUS gb_svc_NtDeviceIoControlFile(const u64 *a)
{
	struct gb_io_request *parked = gb_io_request_resumed(a);
	HANDLE file_h = (HANDLE)(uintptr_t)a[0];
	HANDLE ev_h = (HANDLE)(uintptr_t)a[1];
	u64 apc_ctx = a[3];
	u64 iosb_ptr = a[4];
	u32 ioctl_code = (u32)a[5];
	u64 in_ptr = a[6];
	u32 in_len = (u32)a[7];
	u64 out_ptr = a[8];
	u32 out_len = (u32)a[9];
	PVOID obj = NULL;
	struct gb_file *f;
	NTSTATUS st = GB_STATUS_INVALID_DEV_REQ;
	u64 info = 0;
	ACCESS_MASK grant;

	if (parked)
		return gb_io_request_waited(parked);
	if (gb_ob_is_out_of_reach(file_h))
		return STATUS_INVALID_HANDLE;
	st = gb_ob_reference_by_handle(file_h, gb_io_file_object_type, &obj, &grant);
	if (!NT_SUCCESS(st))
		return st;
	f = obj;

	if (f->dev_kind == GB_FILE_DEV_NULL) {
		gb_ob_dereference(obj);
		return GB_STATUS_INVALID_DEV_REQ;
	}
	if (f->dev_kind == GB_FILE_DEV_DEVQUERY || f->dev_kind == GB_FILE_DEV_SWDEVICE) {
		st = (f->dev_kind == GB_FILE_DEV_DEVQUERY) ?
			gb_devquery_ioctl(f, ioctl_code, in_ptr, in_len,
					  out_ptr, out_len, ev_h, apc_ctx, iosb_ptr) :
			gb_swdevice_ioctl(f, ioctl_code, in_ptr, in_len,
					  out_ptr, out_len, ev_h, apc_ctx, iosb_ptr);
		if (NT_SUCCESS(st) && st != STATUS_PENDING && !f->sync_io && apc_ctx && !((uintptr_t)ev_h & 1U) &&
		    !(f->completion_modes & GB_SKIP_PORT_ON_SUCCESS)) {
			const bool narrow = gb_iosb_is_narrow(iosb_ptr);
			u64 dq_info = 0;

			if (iosb_ptr &&
			    copy_from_user(&dq_info, u64_to_user_ptr(gb_iosb_address(iosb_ptr) + (narrow ? 4 : 8)),
					   narrow ? sizeof(u32) : sizeof(dq_info)))
				dq_info = 0;
			gb_file_post_iocp(f, apc_ctx, st, dq_info);
		}
		gb_ob_dereference(obj);
		return st;
	}
	if (f->afd)
		return gb_afd_file_control(f, a);
	if (f->condrv)
		return gb_condrv_file_control(f, a);
	if (f->cmnotify) {
		st = gb_file_device_ioctl(f, grant, a);
		gb_ob_dereference(obj);
		return st;
	}
	if (f->dev_kind == GB_FILE_DEV_NSI && gb_nsi_waits(ioctl_code)) {
		st = gb_file_nsi_wait(f, a);
		gb_ob_dereference(obj);
		return st;
	}
	if (f->dev_kind == GB_FILE_DEV_DRIVER)
		return gb_driver_file_control(f, grant, a);
	if (f->audio) {
		st = gb_audio_ioctl(f->audio, grant, a, &info);
	} else if (f->dev_kind == GB_FILE_DEV_CMAPI) {
		st = gb_file_cmapi_ioctl(ioctl_code, in_ptr, in_len, out_ptr, out_len, &info);
	} else if (f->dev_kind == GB_FILE_DEV_MOUNTMGR) {
		st = gb_mountmgr_ioctl(ioctl_code, in_ptr, in_len, out_ptr, out_len, &info);
	} else if (f->dev_kind == GB_FILE_DEV_NSI) {
		st = gb_nsi_cancels(ioctl_code) ? gb_file_nsi_cancel(f, in_ptr, in_len) :
		     gb_nsi_ioctl(f, ioctl_code, in_ptr, in_len, out_ptr, out_len, &info);
	} else if (f->is_volume) {
		st = gb_file_volume_ioctl(f, ioctl_code, in_ptr, in_len, out_ptr, out_len, &info);
	} else if (f->filp && f->dev_kind == GB_FILE_DEV_NONE) {
		st = STATUS_INVALID_PARAMETER; /* NTFS: device requests are for the volume */
	} else {
		st = GB_STATUS_INVALID_DEV_REQ;
	}

	if ((u32)st < GB_FILE_FIRST_ERROR) /* a refused request leaves the status block alone */
		gb_file_write_iosb_user(iosb_ptr, st, info);
	gb_file_complete_io(f, ev_h, a[2], apc_ctx, iosb_ptr, st, info);
	gb_ob_dereference(obj);
	return st;
}

static NTSTATUS gb_pipe_file_control(struct gb_file *f, ACCESS_MASK granted, const u64 *a);
static NTSTATUS gb_pipes_folder_control(struct gb_file *f, const u64 *a);

/* ---- The change number of a file ---- */

/* USN_RECORD_V2 and V3: version 3 only has room for longer numbers of files. */
#define GB_USN_VERSION_MIN 2U
#define GB_USN_VERSION_MAX 3U
#define GB_USN_NAME_CHARS  255U /* of NTFS */
#define GB_USN_FIXED_BYTES 44U  /* besides the two numbers of files */

/*
 * There is no change journal. The number of a file only has to grow with every change to it, and the time
 * of the last change does that.
 */
static u64 gb_file_change_number(const struct gb_file *f)
{
	return gb_ts_to_filetime(inode_get_ctime(file_inode(f->filp)));
}

/* What the journal of NTFS would say about the file now (FSCTL_READ_FILE_USN_DATA) */
static NTSTATUS gb_file_change_record(struct gb_file *f, u64 in, u32 in_len, u64 out, u32 out_len, u64 *info)
{
	struct dentry *dentry = f->filp->f_path.dentry, *parent;
	const bool root = f->fo.file_name.Length <= sizeof(WCHAR);
	u16 versions[2] = { GB_USN_VERSION_MIN, GB_USN_VERSION_MIN }, name[GB_USN_NAME_CHARS];
	struct name_snapshot leaf;
	u32 id_bytes, name_at, chars, size;
	NTSTATUS st = STATUS_SUCCESS;
	u8 *record, *p;

	if (in_len >= sizeof(versions)) {
		if (copy_from_user(versions, u64_to_user_ptr(in), sizeof(versions)))
			return GB_STATUS_INVALID_USER_BUFFER;
		if (versions[0] > versions[1] || versions[0] > GB_USN_VERSION_MAX || versions[1] < GB_USN_VERSION_MIN)
			return STATUS_INVALID_PARAMETER;
	}
	id_bytes = versions[1] >= GB_USN_VERSION_MAX ? 2 * sizeof(u64) : sizeof(u64);
	name_at = GB_USN_FIXED_BYTES + 2 * id_bytes;

	take_dentry_name_snapshot(&leaf, dentry);
	if (root) {
		name[0] = '.';
		chars = 1;
	} else {
		/* A stream is kept in a file of its own behind the name of the file. */
		const char *end = strchrnul(leaf.name.name, ':');
		chars = min_t(size_t, gb_name_to_wide(leaf.name.name, end - (const char *)leaf.name.name, name, ARRAY_SIZE(name)),
			      ARRAY_SIZE(name));
	}
	release_dentry_name_snapshot(&leaf);
	size = ALIGN(name_at + chars * sizeof(u16), sizeof(u64));
	if (out_len < size)
		return STATUS_BUFFER_TOO_SMALL;
	record = kzalloc(size, GFP_KERNEL);
	if (!record)
		return STATUS_INSUFFICIENT_RESOURCES;

	parent = root ? dget(dentry) : dget_parent(dentry); /* in Linux there can be something above the top of the drive */
	*(u32 *)record = size;
	*(u16 *)(record + 4) = id_bytes == sizeof(u64) ? GB_USN_VERSION_MIN : GB_USN_VERSION_MAX;
	p = record + 8;
	*(u64 *)p = gb_file_own_number(f);
	*(u64 *)(p + id_bytes) = gb_file_number(f->volume, &(struct path){ .mnt = f->filp->f_path.mnt, .dentry = parent });
	dput(parent);
	p += 2 * id_bytes;
	*(u64 *)p = gb_file_change_number(f);
	/* No time, reason, source or security number: those belong to an entry of the journal. */
	*(u32 *)(p + 28) = gb_file_attributes(f);
	*(u16 *)(p + 32) = chars * sizeof(u16);
	*(u16 *)(p + 34) = name_at;
	memcpy(record + name_at, name, chars * sizeof(u16));
	if (copy_to_user(u64_to_user_ptr(out), record, size))
		st = GB_STATUS_INVALID_USER_BUFFER;
	else
		*info = size;
	kfree(record);
	return st;
}

/* FSCTL_WRITE_USN_CLOSE_RECORD: closes the entry of the journal and tells its number */
static NTSTATUS gb_file_close_change(struct gb_file *f, u64 out, u32 out_len, u64 *info)
{
	const u64 number = gb_file_change_number(f);

	if (out_len < sizeof(number))
		return STATUS_INVALID_PARAMETER;
	if (copy_to_user(u64_to_user_ptr(out), &number, sizeof(number)))
		return GB_STATUS_INVALID_USER_BUFFER;
	*info = sizeof(number);
	return STATUS_SUCCESS;
}

/*
 * NtFsControlFile(FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock, FsControlCode,
 *                 InputBuffer, InputBufferLength, OutputBuffer, OutputBufferLength)
 * for files, folders and volumes, as measured on Windows 11: a refused request leaves the status
 * block alone. Links of the Linux file system are followed when a path is opened, they are no reparse
 * points here.
 */
NTSTATUS gb_svc_NtFsControlFile(const u64 *a)
{
	struct gb_io_request *parked = gb_io_request_resumed(a);
	u32 code = (u32)a[5], out_len = (u32)a[9];
	ACCESS_MASK granted = 0;
	PVOID obj = NULL;
	struct gb_file *f;
	u64 info = 0;
	NTSTATUS st;

	if (parked)
		return gb_io_request_waited(parked);
	st = gb_ob_reference_by_handle((HANDLE)(uintptr_t)a[0], gb_io_file_object_type, &obj,
				       &granted);
	if (!NT_SUCCESS(st))
		return st;
	f = obj;
	if (f->pipe)
		return gb_pipe_file_control(f, granted, a);
	if (f->dev_kind == GB_FILE_DEV_PIPES || f->dev_kind == GB_FILE_DEV_NPFS_DIR)
		return gb_pipes_folder_control(f, a);
	if (f->dev_kind == GB_FILE_DEV_NULL)
		st = GB_STATUS_INVALID_DEV_REQ;
	else if (f->dev_kind != GB_FILE_DEV_NONE || (!f->filp && !f->is_volume))
		st = GB_STATUS_INVALID_DEV_REQ;
	else if (!a[4])
		st = STATUS_ACCESS_VIOLATION;
	else if (f->is_volume)
		st = GB_STATUS_INVALID_DEV_REQ;
	else if (code == GB_FSCTL_GET_REPARSE_POINT)
		st = gb_reparse_get(f, a[8], out_len, &info);
	else if (code == GB_FSCTL_SET_REPARSE_POINT || code == GB_FSCTL_DELETE_REPARSE_POINT)
		st = gb_reparse_change(f, granted, code == GB_FSCTL_DELETE_REPARSE_POINT, a[6],
				       (u32)a[7]);
	else if (code == GB_FSCTL_READ_FILE_USN_DATA)
		st = gb_file_change_record(f, a[6], (u32)a[7], a[8], out_len, &info);
	else if (code == GB_FSCTL_WRITE_USN_CLOSE_RECORD)
		st = gb_file_close_change(f, a[8], out_len, &info);
	else
		st = GB_STATUS_INVALID_DEV_REQ;
	if (NT_SUCCESS(st)) {
		gb_file_write_iosb_user(a[4], st, info);
		gb_file_complete_io(f, (HANDLE)(uintptr_t)a[1], a[2], a[3], a[4], st, info);
	}
	if (unlikely(gb_trace_session && st == GB_STATUS_INVALID_DEV_REQ))
		pr_info_ratelimited("glassbone[file]: unhandled fsctl=0x%08x in=%u out=%u name=%s\n",
				    code, (u32)a[7], out_len, f->nt_name ? f->nt_name : "?");
	gb_ob_dereference(obj);
	return st;
}

/* ---- Requests that may wait: locks, changes of the network, pipes ---- */

struct gb_io_request {
	bool synchronous;
	/* A synchronous handle: the caller waits here. */
	struct completion over;
	NTSTATUS status;
	u64 info;
	u64 handle;
	struct list_head parked; /* gb_parked_requests */
	struct hlist_node of_thread; /* gb_thread_requests or gb_thread_waits */
	bool thread_gone;
	unsigned int (*cancel)(PVOID file, gb_lock_match_fn match, void *arg);
	/* What the end of the wait has to tell, and to whom */
	struct mm_struct *mm; /* NULL: a driver has made the request, and its buffers are the kernel's */
	struct gb_driver_activity *driver; /* whose APC routine it is then */
	struct task_struct *task;
	PETHREAD thread;
	PVOID file, event;
	bool to_port;
	u64 apc_routine, apc_ctx, iosb;
	union { /* zeroed: nothing to release */
		struct gb_pipe_request pipe;
		struct gb_afd_request afd;
		struct gb_condrv_request console;
		struct gb_device_request device;
		struct gb_folder_request folder;
	};
	bool socket;
};

/* Requests whose thread left its wait for a Linux signal */
static LIST_HEAD(gb_parked_requests);
static DEFINE_SPINLOCK(gb_parked_lock);

/* The requests that end with their thread, by its object, and those that the thread waits for */
static DEFINE_HASHTABLE(gb_thread_requests, 8);
static DEFINE_HASHTABLE(gb_thread_waits, 8);
static DEFINE_SPINLOCK(gb_thread_requests_lock);

static void gb_io_request_free(struct gb_io_request *r)
{
	spin_lock(&gb_thread_requests_lock);
	if (!hlist_unhashed(&r->of_thread))
		hash_del(&r->of_thread);
	spin_unlock(&gb_thread_requests_lock);
	if (r->socket)
		gb_afd_release_request(&r->afd);
	if (r->event)
		gb_ob_dereference(r->event);
	if (r->thread)
		gb_ps_dereference(r->thread);
	put_task_struct(r->task);
	if (r->mm)
		mmdrop(r->mm);
	if (r->driver)
		gb_driver_activity_put(r->driver);
	gb_ob_dereference(r->file);
	kfree(r);
}

static void gb_io_request_tell(struct gb_io_request *r, NTSTATUS st, u64 info)
{
	struct gb_file *f = r->file;
	u64 key;
	PVOID port = r->to_port ? gb_file_port(f, &key) : NULL;

	(void)gb_iosb_put_in(r->mm, r->iosb, st, info);
	if (r->event)
		gb_ke_signal_object((DISPATCHER_HEADER *)r->event);
	if ((!r->event || r->synchronous) && !(f->completion_modes & GB_SKIP_EVENT_ON_HANDLE))
		gb_ke_signal_object(&f->fo.event.Header);
	if (port) {
		gb_iocp_post(port, key, r->apc_ctx, st, info);
		gb_ob_dereference(port);
	}
	if (r->driver)
		gb_ke_queue_io_apc(r->thread, (PVOID)(uintptr_t)r->apc_routine, (PVOID)(uintptr_t)r->apc_ctx,
				   (PIO_STATUS_BLOCK)(uintptr_t)r->iosb, r->driver);
	else if (r->apc_routine)
		gb_ke_queue_user_apc(r->thread, r->apc_routine, r->apc_ctx, gb_iosb_address(r->iosb), 0, false);
}

static void gb_io_request_ends(struct gb_io_request *r, NTSTATUS st, u64 info)
{
	if (r->synchronous) {
		r->status = st;
		r->info = info;
		complete(&r->over);
		return;
	}
	gb_io_request_tell(r, st, info);
	gb_io_request_free(r);
}

static void gb_io_request_done(void *ctx, NTSTATUS st)
{
	gb_io_request_ends(ctx, st, 0);
}

static void gb_io_request_pipe_done(struct gb_pipe_request *p, NTSTATUS st, u64 info)
{
	gb_io_request_ends(container_of(p, struct gb_io_request, pipe), st, info);
}

static void gb_io_request_afd_done(struct gb_afd_request *p, NTSTATUS st, u64 info)
{
	gb_io_request_ends(container_of(p, struct gb_io_request, afd), st, info);
}

static void gb_io_request_condrv_done(struct gb_condrv_request *p, NTSTATUS st, u64 info)
{
	gb_io_request_ends(container_of(p, struct gb_io_request, console), st, info);
}

static void gb_io_request_device_done(struct gb_device_request *p, NTSTATUS st, u64 info)
{
	gb_io_request_ends(container_of(p, struct gb_io_request, device), st, info);
}

static void gb_io_request_folder_done(struct gb_folder_request *p, NTSTATUS st, u64 info)
{
	gb_io_request_ends(container_of(p, struct gb_io_request, folder), st, info);
}

struct gb_io_cancel_arg {
	const struct gb_io_request *one; /* or all of a thread, or with a status block */
	PETHREAD thread;
	u64 iosb;
};

static bool gb_io_request_matches(void *ctx, void *arg)
{
	const struct gb_io_request *r = ctx;
	const struct gb_io_cancel_arg *c = arg;

	if (c->one)
		return r == c->one;
	return (!c->thread || r->thread == c->thread) && (!c->iosb || gb_iosb_address(r->iosb) == c->iosb);
}

struct gb_folder_match {
	gb_lock_match_fn match;
	void *arg;
};

static bool gb_folder_request_matches(struct gb_folder_request *p, void *arg)
{
	const struct gb_folder_match *m = arg;

	return m->match(container_of(p, struct gb_io_request, folder), m->arg);
}

static unsigned int gb_folder_request_cancel(PVOID file, gb_lock_match_fn match, void *arg)
{
	struct gb_folder_match m = { .match = match, .arg = arg };
	struct gb_file *f = file;

	return gb_folder_watch_cancel(f->watch, gb_folder_request_matches, &m);
}

static unsigned int gb_file_cancel_locks(struct gb_file *f, PETHREAD thread, u64 iosb)
{
	struct gb_io_cancel_arg arg = { .thread = thread, .iosb = iosb };

	if (f->watch)
		return gb_folder_request_cancel(f, gb_io_request_matches, &arg);
	if (f->dev_kind == GB_FILE_DEV_NSI)
		return gb_nsi_cancel(f, gb_io_request_matches, &arg);
	return gb_lock_cancel(f, gb_io_request_matches, &arg);
}

/*
 * A thread that ends takes its requests along: they are cancelled, and their status is written while it is still there.
 * Those without an event whose end goes to a completion port are not the thread's. Any thread of a pool can send them.
 */
void gb_file_thread_ends(PETHREAD thread)
{
	struct gb_io_cancel_arg arg = { .thread = thread };
	struct gb_io_request *r, *next;
	unsigned int (*cancel)(PVOID file, gb_lock_match_fn match, void *arg);
	PVOID file;

	do {
		file = NULL;
		spin_lock(&gb_thread_requests_lock);
		hash_for_each_possible(gb_thread_requests, r, of_thread, (unsigned long)thread) {
			if (r->thread != thread || r->thread_gone)
				continue;
			file = r->file;
			cancel = r->cancel;
			gb_ob_reference(file);
			hash_for_each_possible(gb_thread_requests, next, of_thread, (unsigned long)thread)
				next->thread_gone |= next->thread == thread && next->file == file;
			break;
		}
		spin_unlock(&gb_thread_requests_lock);
		if (file) {
			cancel(file, gb_io_request_matches, &arg);
			gb_ob_dereference(file);
		}
	} while (file);
}

/*
 * NtCancelSynchronousIoFile(Thread, IoStatusBlock of the request or 0, IoStatusBlock): ends the request that another thread waits
 * for in its call. As measured on Windows 11, a wait for an object is no request.
 */
NTSTATUS gb_svc_NtCancelSynchronousIoFile(const u64 *a)
{
	const ACCESS_MASK terminate = 1U; /* THREAD_TERMINATE */
	unsigned int (*cancel)(PVOID file, gb_lock_match_fn match, void *arg) = NULL;
	struct gb_io_cancel_arg arg = { .iosb = a[1] };
	struct gb_io_request *r;
	bool need_deref = false, ended;
	PVOID file = NULL;
	ACCESS_MASK granted;
	PETHREAD thread;
	NTSTATUS st;

	st = gb_ps_resolve_thread_handle((HANDLE)(uintptr_t)a[0], &thread, &granted, &need_deref);
	if (!NT_SUCCESS(st))
		return st;
	if (!(granted & terminate)) {
		st = STATUS_ACCESS_DENIED;
		goto out;
	}
	arg.thread = thread;
	spin_lock(&gb_thread_requests_lock);
	hash_for_each_possible(gb_thread_waits, r, of_thread, (unsigned long)thread) {
		if (gb_io_request_matches(r, &arg)) {
			cancel = r->cancel;
			file = r->file;
			gb_ob_reference(file);
			break;
		}
	}
	spin_unlock(&gb_thread_requests_lock);
	ended = file ? cancel(file, gb_io_request_matches, &arg) : gb_host_wait_cancel(thread, a[1]);
	if (file)
		gb_ob_dereference(file);
	st = ended ? STATUS_SUCCESS : STATUS_NOT_FOUND;
	if (!gb_file_write_iosb_user(a[2], st, 0))
		st = STATUS_ACCESS_VIOLATION;
out:
	if (need_deref)
		gb_ps_dereference(thread);
	return st;
}

/* A thread that ended does not come back for its request. */
static void gb_parked_requests_sweep(void)
{
	struct gb_io_request *r, *next;
	LIST_HEAD(dead);

	if (list_empty_careful(&gb_parked_requests))
		return;
	spin_lock(&gb_parked_lock);
	list_for_each_entry_safe(r, next, &gb_parked_requests, parked)
		if (READ_ONCE(r->task->flags) & PF_EXITING)
			list_move_tail(&r->parked, &dead);
	spin_unlock(&gb_parked_lock);
	list_for_each_entry_safe(r, next, &dead, parked) {
		struct gb_io_cancel_arg arg = { .one = r };

		list_del(&r->parked);
		r->cancel(r->file, gb_io_request_matches, &arg);
		wait_for_completion(&r->over);
		gb_io_request_free(r);
	}
}

/*
 * With a synchronous handle the caller waits here for the end. A Linux signal ends the call, but not the
 * request: STATUS_KERNEL_APC sends the thread to its signal, and then it makes the same call again, which
 * gb_io_request_resumed finds.
 */
static NTSTATUS gb_io_request_waited(struct gb_io_request *r)
{
	NTSTATUS st;

	if (wait_for_completion_interruptible(&r->over)) {
		gb_parked_requests_sweep();
		spin_lock(&gb_parked_lock);
		list_add_tail(&r->parked, &gb_parked_requests);
		spin_unlock(&gb_parked_lock);
		return STATUS_KERNEL_APC;
	}
	st = r->status;
	gb_io_request_tell(r, st, r->info);
	gb_io_request_free(r);
	return st;
}

/* (FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock, ...) is the call of a thread that a signal took away */
static struct gb_io_request *gb_io_request_resumed(const u64 *a)
{
	struct gb_io_request *r, *found = NULL;

	if (list_empty_careful(&gb_parked_requests))
		return NULL;
	spin_lock(&gb_parked_lock);
	list_for_each_entry(r, &gb_parked_requests, parked) {
		if (r->task == current && r->handle == a[0] && r->iosb == a[4]) {
			list_del_init(&r->parked);
			found = r;
			break;
		}
	}
	spin_unlock(&gb_parked_lock);
	return found;
}

/*
 * A request that may wait: (FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock, ...). It takes over
 * the caller's reference to the file, also when it fails.
 */
static NTSTATUS gb_waiting_request(struct gb_file *f, const u64 *a,
				   unsigned int (*cancel)(PVOID file, gb_lock_match_fn match, void *arg),
				   struct gb_io_request **out)
{
	HANDLE ev_h = (HANDLE)(uintptr_t)(a[1] & ~1ULL);
	struct gb_io_request *r = kzalloc(sizeof(*r), GFP_KERNEL);
	NTSTATUS st;

	if (!r) {
		gb_ob_dereference(f);
		return STATUS_INSUFFICIENT_RESOURCES;
	}
	r->file = f;
	r->handle = a[0];
	r->cancel = cancel;
	r->synchronous = f->sync_io;
	init_completion(&r->over);
	INIT_LIST_HEAD(&r->parked);
	r->task = get_task_struct(current);
	if (!gb_caller_is_kernel()) {
		r->mm = current->mm;
		mmgrab(r->mm);
	} else if (a[2]) {
		r->driver = gb_driver_activity_get((PVOID)(uintptr_t)a[2], (PVOID)(uintptr_t)a[2]);
		if (!r->driver) {
			gb_io_request_free(r);
			return STATUS_INSUFFICIENT_RESOURCES;
		}
	}
	r->iosb = a[4];
	r->apc_routine = a[2];
	r->apc_ctx = a[3];
	r->thread = gb_ps_current_thread();
	if (r->thread && !gb_ps_reference(r->thread))
		r->thread = NULL;
	r->pipe.mm = r->mm;
	r->pipe.waiter = r->synchronous ? r->task : NULL;
	r->pipe.done = gb_io_request_pipe_done;
	if (ev_h) {
		st = gb_ob_reference_by_handle(ev_h, gb_ke_event_type, &r->event, NULL);
		if (!NT_SUCCESS(st)) {
			r->event = NULL;
			gb_io_request_free(r);
			return st;
		}
		gb_ke_reset_event((PKEVENT)r->event);
	}
	gb_ke_reset_event(&f->fo.event);
	r->to_port = !r->synchronous && a[3] && !(a[1] & 1ULL);
	if (r->thread && (r->synchronous || !(r->to_port && READ_ONCE(f->iocp_obj) && !r->event))) {
		spin_lock(&gb_thread_requests_lock);
		if (r->synchronous)
			hash_add(gb_thread_waits, &r->of_thread, (unsigned long)r->thread);
		else
			hash_add(gb_thread_requests, &r->of_thread, (unsigned long)r->thread);
		spin_unlock(&gb_thread_requests_lock);
	}
	*out = r;
	return STATUS_SUCCESS;
}

/* @st: how the request began; @sync: whether the handle is synchronous. Without that the request may be over and gone. */
static NTSTATUS gb_waiting_request_begun(struct gb_io_request *r, const u64 *a, NTSTATUS st, bool sync)
{
	struct gb_file *f;

	if (st == STATUS_PENDING)
		return sync ? gb_io_request_waited(r) : st;
	f = r->file;
	gb_file_write_iosb_user(a[4], st, 0);
	gb_file_complete_io(f, (HANDLE)(uintptr_t)(a[1] & ~1ULL), a[2], a[3], a[4], st, 0);
	if (r->event && !NT_SUCCESS(st))
		gb_ke_signal_object((DISPATCHER_HEADER *)r->event);
	gb_ke_signal_object(&f->fo.event.Header);
	gb_io_request_free(r);
	return st;
}

/* NtDeviceIoControlFile for the requests of \Device\Nsi that wait for a change of the network, and their end */
static NTSTATUS gb_file_nsi_wait(struct gb_file *f, const u64 *a)
{
	struct gb_io_request *r;
	NTSTATUS st;

	if (!a[4])
		return STATUS_ACCESS_VIOLATION;
	gb_ob_reference(f);
	st = gb_waiting_request(f, a, gb_nsi_cancel, &r);
	if (!NT_SUCCESS(st))
		return st;
	st = gb_nsi_wait(f, a[6], (u32)a[7], gb_io_request_done, r);
	if (st == STATUS_PENDING || NT_SUCCESS(st))
		return gb_waiting_request_begun(r, a, st, f->sync_io);
	/* A refused request leaves the event and the status block alone. */
	gb_io_request_free(r);
	return st;
}

static NTSTATUS gb_file_nsi_cancel(struct gb_file *f, u64 in, u32 in_size)
{
	struct gb_io_cancel_arg arg = {};
	const bool narrow = gb_wow64_caller();

	if (in_size != (narrow ? sizeof(u32) : sizeof(arg.iosb)))
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(&arg.iosb, u64_to_user_ptr(in), in_size)) /* a pointer */
		return STATUS_ACCESS_VIOLATION;
	if (narrow) /* Windows does not find the wait of a 32-bit program */
		return STATUS_NOT_FOUND;
	return arg.iosb && gb_nsi_cancel(f, gb_io_request_matches, &arg) ? STATUS_SUCCESS : STATUS_NOT_FOUND;
}

static NTSTATUS gb_file_lock_target(u64 handle, u32 key, struct gb_file **out,
				    struct gb_lock_owner *owner)
{
	HANDLE h = (HANDLE)(uintptr_t)handle;
	ACCESS_MASK grant = 0;
	PVOID obj = NULL;
	struct gb_file *f;
	NTSTATUS st;

	if (gb_ob_is_out_of_reach(h))
		return STATUS_INVALID_HANDLE;
	st = gb_ob_reference_by_handle(h, gb_io_file_object_type, &obj, &grant);
	if (!NT_SUCCESS(st))
		return st;
	f = obj;
	if (!(grant & (GB_FILE_READ_DATA | GB_FILE_WRITE_DATA)))
		st = STATUS_ACCESS_DENIED;
	else if (f->is_dir || f->is_volume)
		st = STATUS_INVALID_PARAMETER;
	else if (!f->filp || f->dev_kind != GB_FILE_DEV_NONE)
		st = GB_STATUS_INVALID_DEV_REQ;
	if (!NT_SUCCESS(st)) {
		gb_ob_dereference(obj);
		return st;
	}
	WRITE_ONCE(f->was_locked, true);
	owner->inode = file_inode(f->filp);
	owner->file = f;
	owner->process = gb_ps_current_process();
	owner->key = key;
	*out = f;
	return STATUS_SUCCESS;
}

/*
 * NtLockFile(FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock, ByteOffset, Length, Key,
 *            FailImmediately, ExclusiveLock)
 * The rules of the locks are in nt_lock.c. As measured on Windows 11, a lock that is not granted
 * is told in the status block and sets the event, too; a wait on an asynchronous handle answers
 * STATUS_PENDING and leaves the status block alone until it is over.
 */
NTSTATUS gb_svc_NtLockFile(const u64 *a)
{
	bool no_wait = (u8)a[8] != 0, exclusive = (u8)a[9] != 0, sync;
	struct gb_io_request *r = gb_io_request_resumed(a);
	struct gb_lock_owner owner;
	struct gb_file *f;
	u64 offset, length;
	NTSTATUS st;

	if (r)
		return gb_io_request_waited(r);
	if (!a[4] || get_user(offset, (const u64 __user *)(uintptr_t)a[5]) ||
	    get_user(length, (const u64 __user *)(uintptr_t)a[6]))
		return STATUS_ACCESS_VIOLATION;
	st = gb_file_lock_target(a[0], (u32)a[7], &f, &owner);
	if (!NT_SUCCESS(st))
		return st;
	sync = f->sync_io;
	st = gb_waiting_request(f, a, gb_lock_cancel, &r);
	if (!NT_SUCCESS(st))
		return st;
	st = gb_lock_range(&owner, offset, length, exclusive,
			   no_wait ? NULL : gb_io_request_done, r);
	return gb_waiting_request_begun(r, a, st, sync);
}

/* (FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock, Buffer, Length, CompletionFilter, WatchTree[, Class]) */
static NTSTATUS gb_file_watch_folder(const u64 *a, u32 form)
{
	const u32 room = (u32)a[6], filter = (u32)a[7];
	struct gb_io_request *r = gb_io_request_resumed(a);
	ACCESS_MASK granted = 0;
	struct gb_file *f;
	PVOID obj = NULL;
	bool sync;
	NTSTATUS st;

	if (r)
		return gb_io_request_waited(r);
	if (form < GB_CHANGE_FORM_NAME || form > GB_CHANGE_FORM_FULL)
		return STATUS_INVALID_INFO_CLASS;
	if (!a[4])
		return STATUS_ACCESS_VIOLATION;
	if (room && (a[5] & 3))
		return STATUS_DATATYPE_MISALIGNMENT;
	if (room && fault_in_safe_writeable(u64_to_user_ptr(a[5]), room))
		return STATUS_ACCESS_VIOLATION;
	if (!filter || (filter & ~GB_CHANGE_ALL))
		return STATUS_INVALID_PARAMETER;
	st = gb_ob_reference_by_handle((HANDLE)(uintptr_t)a[0], gb_io_file_object_type, &obj, &granted);
	if (!NT_SUCCESS(st))
		return st;
	f = obj;
	if (!(granted & GB_FILE_READ_DATA)) /* FILE_LIST_DIRECTORY */
		st = STATUS_ACCESS_DENIED;
	else if (!f->is_dir || !gb_file_on_volume(f))
		st = STATUS_INVALID_PARAMETER;
	else if (f->delete_on_close || gb_share_is_doomed(f))
		st = STATUS_DELETE_PENDING;
	if (!NT_SUCCESS(st)) {
		gb_ob_dereference(obj);
		return st;
	}
	sync = f->sync_io;
	st = gb_waiting_request(f, a, gb_folder_request_cancel, &r);
	if (NT_SUCCESS(st)) {
		r->folder = (struct gb_folder_request){ .mm = r->mm, .buffer = a[5], .room = room,
							.form = form, .done = gb_io_request_folder_done };
		st = gb_folder_watch_ask(&f->watch, &f->filp->f_path, filter, (u8)a[8] != 0, &r->folder);
		if (st == STATUS_PENDING)
			st = gb_waiting_request_begun(r, a, st, sync);
		else
			gb_io_request_free(r); /* refused: the event and the status block stay as they are */
	}
	return st;
}

NTSTATUS gb_svc_NtNotifyChangeDirectoryFile(const u64 *a)
{
	return gb_file_watch_folder(a, GB_CHANGE_FORM_NAME);
}

NTSTATUS gb_svc_NtNotifyChangeDirectoryFileEx(const u64 *a)
{
	return gb_file_watch_folder(a, (u32)a[9]);
}

/*
 * NtGetCachedSigningLevel(File, PULONG Flags, PUCHAR Level, PUCHAR Thumbprint, PULONG Size, PULONG Algorithm): NTFS can
 * keep with a file how well it is signed, once Windows has checked that. This volume cannot; the answers are those of
 * Windows 11 for such a volume.
 */
NTSTATUS gb_svc_NtGetCachedSigningLevel(const u64 *a)
{
	ACCESS_MASK granted = 0;
	const struct gb_file *f;
	PVOID obj = NULL;
	NTSTATUS st;

	st = gb_ob_reference_by_handle((HANDLE)(uintptr_t)a[0], gb_io_file_object_type, &obj, &granted);
	if (!NT_SUCCESS(st))
		return st;
	f = obj;
	st = !(granted & GB_FILE_READ_DATA) ? STATUS_ACCESS_DENIED :
	     !f->filp || f->dev_kind != GB_FILE_DEV_NONE ? STATUS_INVALID_INFO_CLASS : STATUS_NOT_SUPPORTED;
	gb_ob_dereference(obj);
	return st;
}

/* NtSetCachedSigningLevel(ULONG Flags, UCHAR Level, PHANDLE Sources, ULONG Count, HANDLE Target) */
NTSTATUS gb_svc_NtSetCachedSigningLevel(const u64 *a)
{
	const u32 flags = (u32)a[0], ask_the_code_check = 4;

	if (flags == 2)
		return STATUS_INVALID_PARAMETER_1;
	if (flags != ask_the_code_check)
		return STATUS_ACCESS_DENIED;
	if (!a[2] || !(u32)a[3])
		return STATUS_INVALID_PARAMETER_4;
	return a[4] ? STATUS_NOT_SUPPORTED : STATUS_INVALID_PARAMETER_5;
}

/* NtUnlockFile(FileHandle, IoStatusBlock, ByteOffset, Length, Key) */
NTSTATUS gb_svc_NtUnlockFile(const u64 *a)
{
	struct gb_lock_owner owner;
	struct gb_file *f;
	u64 offset, length;
	NTSTATUS st;

	if (!a[1] || get_user(offset, (const u64 __user *)(uintptr_t)a[2]) ||
	    get_user(length, (const u64 __user *)(uintptr_t)a[3]))
		return STATUS_ACCESS_VIOLATION;
	st = gb_file_lock_target(a[0], (u32)a[4], &f, &owner);
	if (!NT_SUCCESS(st))
		return st;
	st = gb_unlock_range(&owner, offset, length);
	gb_file_write_iosb_user(a[1], st, 0);
	gb_ob_dereference(f);
	return st;
}

/* ---- Named pipes: the calls. What they answer was measured on Windows 11 (samples/pipe_services) ---- */

#define GB_PIPE_DEVICE            "\\Device\\NamedPipe"
#define GB_PIPE_OPTION_REJECT     2U /* FILE_PIPE_REJECT_REMOTE_CLIENTS: there are none */
#define GB_PIPE_MAXIMUM_ALLOWED   0x02000000U
#define GB_PIPE_CLIENT_ACCESS     0x0012019FU /* reading and writing */
#define GB_FSCTL_PIPE_DISCONNECT  0x00110004U
#define GB_FSCTL_PIPE_LISTEN      0x00110008U
#define GB_FSCTL_PIPE_PEEK        0x0011400CU
#define GB_FSCTL_PIPE_WAIT        0x00110018U
#define GB_FSCTL_PIPE_IMPERSONATE 0x0011001CU
#define GB_FSCTL_PIPE_CLIENT      0x00110024U /* who the client is */
#define GB_FSCTL_PIPE_GET_ATTR    0x00110028U /* of the pipe */
#define GB_FSCTL_PIPE_SET_ATTR    0x0011002CU
#define GB_FSCTL_PIPE_GET_CONN    0x00110030U /* of the connection */
#define GB_FSCTL_PIPE_SET_CONN    0x00110034U
#define GB_FSCTL_PIPE_GET_HANDLE  0x00110038U /* of the handle */
#define GB_FSCTL_PIPE_NO_IMPERSONATION 0x00110044U
#define GB_FSCTL_PIPE_CLIENT_V2   0x00110054U
#define GB_FSCTL_PIPE_TRANSCEIVE  0x0011C017U
#define GB_PIPE_PEEK_MOST         SZ_16M
#define GB_PIPE_ATTRIBUTE_NAME    64U
#define GB_PIPE_ATTRIBUTE_VALUE   256U

static ACCESS_MASK gb_pipe_map_access(ACCESS_MASK access)
{
	ACCESS_MASK mapped = access & 0x01FFFFFFU;

	if (access & 0x10000000U)
		mapped |= GB_FILE_ALL_ACCESS;
	if (access & 0x20000000U)
		mapped |= 0x001200A0U;
	if (access & 0x40000000U)
		mapped |= 0x00120116U;
	if (access & 0x80000000U)
		mapped |= 0x00120089U;
	if (access & GB_PIPE_MAXIMUM_ALLOWED)
		mapped |= GB_PIPE_CLIENT_ACCESS;
	return mapped;
}

/*
 * What a name is about. @root: the folder or the server's end that it is relative to, referenced, or NULL.
 * @name: the pipe, empty for none. False: it is no business of the pipes.
 */
static bool gb_pipe_file_name(HANDLE root_h, const char *raw, struct gb_file **root, char *name, size_t room)
{
	const char *rest = raw, *folder = "";
	struct gb_file *r = NULL;
	PVOID obj = NULL;

	*root = NULL;
	if (root_h) {
		if (!NT_SUCCESS(gb_ob_reference_by_handle(root_h, gb_io_file_object_type, &obj, NULL)))
			return false;
		r = obj;
		if (r->dev_kind != GB_FILE_DEV_PIPE && r->dev_kind != GB_FILE_DEV_PIPES &&
		    r->dev_kind != GB_FILE_DEV_NPFS_DIR) {
			gb_ob_dereference(obj);
			return false;
		}
		if (r->dev_kind == GB_FILE_DEV_NPFS_DIR && r->nt_name)
			folder = gb_npfs_strip_prefix(r->nt_name) ?: "";
		*root = r;
	} else {
		rest = gb_pipe_strip(gb_file_strip_globalroot(raw));
		if (!rest)
			return false;
	}
	while (*rest == '\\')
		rest++;
	if (*folder && *rest)
		snprintf(name, room, "%s\\%s", folder, rest);
	else
		strscpy(name, *rest ? rest : folder, room);
	if (*name)
		gb_pipe_real_name(name, room);
	return true;
}

/* The File object and the handle of an end, or of the device with all pipes (@end NULL). Takes over the end. */
static NTSTATUS gb_pipe_file_new(ULONG oa_attrs, struct gb_pipe_end *end, const char *name, bool folder,
				 ACCESS_MASK access, ULONG options, HANDLE *out)
{
	char *full = kmalloc(PATH_MAX, GFP_KERNEL);
	struct gb_file *f;
	NTSTATUS st = STATUS_NO_MEMORY;

	if (full) {
		snprintf(full, PATH_MAX, "%s%s%s", GB_PIPE_DEVICE, *name || folder ? "\\" : "", name);
		st = gb_file_new_builtin(oa_attrs, end ? GB_FILE_DEV_PIPE : GB_FILE_DEV_PIPES, full,
					 full + strlen(GB_PIPE_DEVICE), 0, &f);
		kfree(full);
	}
	if (!NT_SUCCESS(st)) {
		if (end)
			gb_pipe_free(end);
		return st;
	}
	f->pipe = end;
	f->is_dir = folder;
	f->granted_access = access;
	f->fo.read_access = !!(access & GB_FILE_READ_DATA);
	f->fo.write_access = !!(access & GB_FILE_WRITE_DATA);
	f->mode = options & GB_FILE_MODE_OPTIONS;
	f->sync_io = (options & (GB_FILE_SYNCHRONOUS_IO_ALERT | GB_FILE_SYNCHRONOUS_IO_NONALT)) != 0;
	f->fo.flags = f->sync_io ? 2U : 0; /* FO_SYNCHRONOUS_IO */
	if (!f->sync_io)
		gb_ke_reset_event(&f->fo.event); /* nothing has ended yet */
	st = gb_ob_create_handle(f, access, oa_attrs & (GB_OBJ_INHERIT | GB_OBJ_KERNEL_HANDLE), out);
	gb_ob_dereference(f);
	return st;
}

/* NtOpenFile and NtCreateFile: a client's end, the device or its folder. STATUS_NOT_IMPLEMENTED: it is something else. */
static NTSTATUS gb_pipe_file_open(HANDLE root_h, const char *raw, ULONG oa_attrs, u64 oa_ptr, ACCESS_MASK access,
				  ULONG options, HANDLE *out)
{
	const bool want_dir = options & GB_FILE_DIRECTORY_FILE, want_nondir = options & GB_FILE_NON_DIRECTORY_FILE;
	const u64 __user *qos_at = u64_to_user_ptr(oa_ptr + offsetof(OBJECT_ATTRIBUTES, SecurityQualityOfService));
	char *name = kmalloc(3 * GLASSBONE_MAX_WIN_PATH, GFP_KERNEL);
	char *norm = name + GLASSBONE_MAX_WIN_PATH, *nt = norm + GLASSBONE_MAX_WIN_PATH;
	struct gb_pipe_end *end = NULL;
	struct gb_file *root = NULL;
	NTSTATUS st = STATUS_NOT_IMPLEMENTED;
	u64 qos = 0;

	if (!name)
		return STATUS_NO_MEMORY;
	if (!gb_pipe_file_name(root_h, raw, &root, name, GLASSBONE_MAX_WIN_PATH))
		goto out;
	if (get_user(qos, qos_at))
		qos = 0;
	access = gb_pipe_map_access(access);
	if (root && root->pipe) {
		st = *raw ? STATUS_OBJECT_NAME_INVALID : gb_pipe_connect(NULL, root->pipe, access, qos, &end);
	} else if (!*name) {
		const size_t length = strlen(raw);

		st = gb_pipe_file_new(oa_attrs, NULL, "", want_dir || root || (length && raw[length - 1] == '\\'), access,
				      options, out);
		goto out;
	} else if (gb_npfs_normalize_dir_path(root_h, raw, want_dir, want_nondir, norm, GLASSBONE_MAX_WIN_PATH, nt,
					      GLASSBONE_MAX_WIN_PATH)) {
		goto out; /* a folder for the pipes of a session or an app container */
	} else {
		st = gb_pipe_connect(name, NULL, access, qos, &end);
	}
	if (NT_SUCCESS(st))
		st = gb_pipe_file_new(oa_attrs, end, name, false, access, options, out);
	if (unlikely(gb_trace_session))
		pr_info_ratelimited("glassbone[pipe]: open '%s' access=%08x: %08x\n", name, access, (u32)st);
out:
	if (root)
		gb_ob_dereference(root);
	kfree(name);
	return st;
}

/*
 * NtCreateNamedPipeFile(FileHandle, DesiredAccess, ObjectAttributes, IoStatusBlock, ShareAccess, CreateDisposition,
 *                       CreateOptions, NamedPipeType, ReadMode, CompletionMode, MaximumInstances, InboundQuota,
 *                       OutboundQuota, DefaultTimeout)
 */
NTSTATUS gb_svc_NtCreateNamedPipeFile(const u64 *a)
{
	struct gb_pipe_shape shape = {
		.type = (u32)a[7] & ~GB_PIPE_OPTION_REJECT, .read_mode = (u32)a[8], .completion = (u32)a[9],
		.max = (u32)a[10], .in_quota = (u32)a[11], .out_quota = (u32)a[12], .timeout_given = a[13] != 0,
	};
	const ACCESS_MASK access = gb_pipe_map_access((ACCESS_MASK)a[1]);
	const u64 __user *sd_at = u64_to_user_ptr(a[2] + offsetof(OBJECT_ATTRIBUTES, SecurityDescriptor));
	char *raw = NULL, *name = kmalloc(GLASSBONE_MAX_WIN_PATH, GFP_KERNEL);
	struct gb_pipe_end *end = NULL;
	struct gb_file *root = NULL;
	HANDLE root_h = NULL, h = NULL;
	bool created = false;
	ULONG attrs = 0;
	u64 sd = 0, value;
	NTSTATUS st;

	if (!name)
		return STATUS_NO_MEMORY;
	st = gb_file_read_oa_user_raw(a[2], &root_h, &raw, &attrs, NULL, NULL);
	if (!NT_SUCCESS(st))
		goto out;
	st = STATUS_ACCESS_VIOLATION;
	if (get_user(sd, sd_at) || (a[13] && copy_from_user(&shape.timeout, u64_to_user_ptr(a[13]), sizeof(shape.timeout))))
		goto out;
	st = STATUS_OBJECT_NAME_INVALID;
	if (!gb_pipe_file_name(root_h, raw, &root, name, GLASSBONE_MAX_WIN_PATH) || (root && root->pipe) ||
	    (!root && !*name))
		goto out;
	/* CreatePipe: no name in the folder, only the server's handle leads to it. */
	st = gb_pipe_create(*name ? name : NULL, &shape, access, (u32)a[4], (u32)a[5], sd, &end, &created);
	if (NT_SUCCESS(st))
		st = gb_pipe_file_new(attrs, end, name, false, access, (ULONG)a[6], &h);
	if (unlikely(gb_trace_session))
		pr_info_ratelimited("glassbone[pipe]: create '%s' access=%08x: %08x\n", name, access, (u32)st);
	if (!NT_SUCCESS(st))
		goto out;
	value = (u64)(uintptr_t)h;
	if (!gb_file_write_iosb_user(a[3], STATUS_SUCCESS, created ? GB_FILE_CREATED : GB_FILE_OPENED) ||
	    copy_to_user(u64_to_user_ptr(a[0]), &value, sizeof(value))) {
		gb_ob_close_handle(h);
		st = STATUS_ACCESS_VIOLATION;
	}
out:
	if (root)
		gb_ob_dereference(root);
	kfree(raw);
	kfree(name);
	return st;
}

struct gb_pipe_match {
	gb_lock_match_fn match;
	void *arg;
};

static bool gb_pipe_request_matches(struct gb_pipe_request *p, void *arg)
{
	const struct gb_pipe_match *m = arg;

	return m->match(container_of(p, struct gb_io_request, pipe), m->arg);
}

static unsigned int gb_pipe_request_cancel(PVOID file, gb_lock_match_fn match, void *arg)
{
	struct gb_pipe_match m = { .match = match, .arg = arg };
	struct gb_file *f = file;

	return gb_pipe_cancel(f->pipe, gb_pipe_request_matches, &m);
}

static unsigned int gb_pipe_file_cancel(struct gb_file *f, PETHREAD thread, u64 iosb)
{
	struct gb_io_cancel_arg arg = { .thread = thread, .iosb = iosb };

	return gb_pipe_request_cancel(f, gb_io_request_matches, &arg);
}

/*
 * How a request of a pipe began. One that is refused at once leaves the status block and the event alone.
 * @later: Windows ends this kind through the status block in any case, and says so with STATUS_PENDING.
 */
static NTSTATUS gb_pipe_request_begun(struct gb_io_request *r, NTSTATUS st, u64 info, bool sync, bool later)
{
	struct gb_file *f;

	if (st == STATUS_PENDING)
		return sync ? gb_io_request_waited(r) : st;
	f = r->file;
	if (later || (u32)st < GB_FILE_FIRST_ERROR) {
		if (!later && (f->completion_modes & GB_SKIP_PORT_ON_SUCCESS))
			r->to_port = false;
		gb_io_request_tell(r, st, info);
		if (later && !sync)
			st = STATUS_PENDING;
	}
	gb_io_request_free(r);
	return st;
}

/* The bytes a program writes; NULL for none */
static NTSTATUS gb_pipe_take_bytes(u64 from, u32 length, u8 **out)
{
	*out = NULL;
	if (!length)
		return STATUS_SUCCESS;
	if (length > INT_MAX)
		return STATUS_INSUFFICIENT_RESOURCES;
	*out = kvmalloc(length, GFP_KERNEL_ACCOUNT);
	if (!*out)
		return STATUS_INSUFFICIENT_RESOURCES;
	if (!copy_from_user(*out, u64_to_user_ptr(from), length))
		return STATUS_SUCCESS;
	kvfree(*out);
	*out = NULL;
	return STATUS_ACCESS_VIOLATION;
}

/* ---- Sockets: the calls ---- */

static bool gb_afd_request_matches(struct gb_afd_request *p, void *arg)
{
	const struct gb_pipe_match *m = arg;

	return m->match(container_of(p, struct gb_io_request, afd), m->arg);
}

static unsigned int gb_afd_request_cancel(PVOID file, gb_lock_match_fn match, void *arg)
{
	struct gb_pipe_match m = { .match = match, .arg = arg };
	struct gb_file *f = file;

	return gb_afd_cancel(f->afd, gb_afd_request_matches, &m);
}

static unsigned int gb_afd_file_cancel(struct gb_file *f, PETHREAD thread, u64 iosb)
{
	struct gb_io_cancel_arg arg = { .thread = thread, .iosb = iosb };

	return gb_afd_request_cancel(f, gb_io_request_matches, &arg);
}

static NTSTATUS gb_afd_request(struct gb_file *f, const u64 *a, struct gb_io_request **out)
{
	struct gb_io_request *r;
	NTSTATUS st = gb_waiting_request(f, a, gb_afd_request_cancel, &r);

	if (!NT_SUCCESS(st))
		return st;
	memset(&r->afd, 0, sizeof(r->afd)); /* the part for pipes was filled in */
	r->socket = true;
	r->afd.mm = r->mm;
	r->afd.done = gb_io_request_afd_done;
	*out = r;
	return STATUS_SUCCESS;
}

/* These take over the caller's reference to the file. */
static NTSTATUS gb_afd_file_control(struct gb_file *f, const u64 *a)
{
	const bool sync = f->sync_io;
	struct gb_io_request *r;
	u64 info = 0;
	NTSTATUS st;

	if (!a[4]) {
		gb_ob_dereference(f);
		return STATUS_ACCESS_VIOLATION;
	}
	st = gb_afd_request(f, a, &r);
	if (!NT_SUCCESS(st))
		return st;
	st = gb_afd_control(f->afd, a, &r->afd, &info);
	return gb_pipe_request_begun(r, st, info, sync, false);
}

static NTSTATUS gb_afd_file_transfer(struct gb_file *f, ACCESS_MASK granted, const u64 *a, bool write)
{
	const bool sync = f->sync_io;
	struct gb_io_request *r;
	u64 info = 0;
	NTSTATUS st;

	if (!a[4] || !(granted & (write ? GB_FILE_WRITE_DATA : GB_FILE_READ_DATA))) {
		gb_ob_dereference(f);
		return a[4] ? STATUS_ACCESS_DENIED : STATUS_ACCESS_VIOLATION;
	}
	if (!sync && !a[7]) { /* every file for overlapped requests wants a position */
		gb_ob_dereference(f);
		return STATUS_INVALID_PARAMETER;
	}
	st = gb_afd_request(f, a, &r);
	if (!NT_SUCCESS(st))
		return st;
	st = gb_afd_transfer(f->afd, write, a[5], (u32)a[6], &r->afd, &info);
	return gb_pipe_request_begun(r, st, info, sync, false);
}

/* ---- Consoles. These take over the caller's reference to the file. ---- */

static bool gb_condrv_request_matches(struct gb_condrv_request *p, void *arg)
{
	const struct gb_pipe_match *m = arg;

	return m->match(container_of(p, struct gb_io_request, console), m->arg);
}

static unsigned int gb_condrv_request_cancel(PVOID file, gb_lock_match_fn match, void *arg)
{
	struct gb_pipe_match m = { .match = match, .arg = arg };
	struct gb_file *f = file;

	return gb_condrv_cancel(f->condrv, gb_condrv_request_matches, &m);
}

static unsigned int gb_condrv_file_cancel(struct gb_file *f, PETHREAD thread, u64 iosb)
{
	struct gb_io_cancel_arg arg = { .thread = thread, .iosb = iosb };

	return gb_condrv_request_cancel(f, gb_io_request_matches, &arg);
}

static NTSTATUS gb_condrv_request(struct gb_file *f, const u64 *a, struct gb_io_request **out)
{
	struct gb_io_request *r;
	NTSTATUS st = gb_waiting_request(f, a, gb_condrv_request_cancel, &r);

	if (!NT_SUCCESS(st))
		return st;
	memset(&r->console, 0, sizeof(r->console)); /* the part for pipes was filled in */
	r->console.mm = r->mm;
	r->console.done = gb_io_request_condrv_done;
	*out = r;
	return STATUS_SUCCESS;
}

static NTSTATUS gb_condrv_file_control(struct gb_file *f, const u64 *a)
{
	const bool sync = f->sync_io;
	struct gb_io_request *r;
	u64 info = 0;
	NTSTATUS st;

	if (!a[4]) {
		gb_ob_dereference(f);
		return STATUS_ACCESS_VIOLATION;
	}
	if (gb_condrv_is_immediate(f->condrv, (u32)a[5])) {
		struct gb_condrv_request none = { .mm = current->mm };

		st = gb_condrv_control(f->condrv, (u32)a[5], a[6], (u32)a[7], a[8], (u32)a[9], &none, &info);
		gb_file_write_iosb_user(a[4], st, info);
		gb_file_complete_io(f, (HANDLE)(uintptr_t)a[1], a[2], a[3], a[4], st, info);
		gb_ob_dereference(f);
		return st;
	}
	st = gb_condrv_request(f, a, &r);
	if (!NT_SUCCESS(st))
		return st;
	st = gb_condrv_control(f->condrv, (u32)a[5], a[6], (u32)a[7], a[8], (u32)a[9], &r->console, &info);
	return gb_pipe_request_begun(r, st, info, sync, false);
}

static NTSTATUS gb_condrv_file_transfer(struct gb_file *f, ACCESS_MASK granted, const u64 *a, bool write)
{
	const bool sync = f->sync_io;
	struct gb_io_request *r;
	NTSTATUS st;

	if (!a[4] || !(granted & (write ? GB_FILE_WRITE_DATA : GB_FILE_READ_DATA))) {
		gb_ob_dereference(f);
		return a[4] ? STATUS_ACCESS_DENIED : STATUS_ACCESS_VIOLATION;
	}
	if (!sync && !a[7]) { /* every file for overlapped requests wants a position */
		gb_ob_dereference(f);
		return STATUS_INVALID_PARAMETER;
	}
	st = gb_condrv_request(f, a, &r);
	if (!NT_SUCCESS(st))
		return st;
	st = gb_condrv_transfer(f->condrv, write, a[5], (u32)a[6], &r->console);
	return gb_pipe_request_begun(r, st, 0, sync, false);
}

/* ---- The devices of loaded drivers ---- */

static bool gb_device_request_matches(struct gb_device_request *p, void *arg)
{
	const struct gb_pipe_match *m = arg;

	return m->match(container_of(p, struct gb_io_request, device), m->arg);
}

static unsigned int gb_device_request_cancel(PVOID file, gb_lock_match_fn match, void *arg)
{
	struct gb_pipe_match m = { .match = match, .arg = arg };

	return gb_devfile_cancel(file, gb_device_request_matches, &m);
}

static unsigned int gb_driver_file_cancel(struct gb_file *f, PETHREAD thread, u64 iosb)
{
	struct gb_io_cancel_arg arg = { .thread = thread, .iosb = iosb };

	return gb_device_request_cancel(f, gb_io_request_matches, &arg);
}

static NTSTATUS gb_driver_file_request(struct gb_file *f, const u64 *a, struct gb_io_request **out)
{
	struct gb_io_request *r;
	NTSTATUS st = gb_waiting_request(f, a, gb_device_request_cancel, &r);

	if (!NT_SUCCESS(st))
		return st;
	memset(&r->pipe, 0, sizeof(r->pipe)); /* gb_waiting_request filled in the part for pipes */
	r->device.mm = r->mm;
	r->device.done = gb_io_request_device_done;
	*out = r;
	return STATUS_SUCCESS;
}

/* These two take over the reference to the file. */
static NTSTATUS gb_driver_file_control(struct gb_file *f, ACCESS_MASK granted, const u64 *a)
{
	const struct gb_device_question q = {
		.code = (u32)a[5], .in = a[6], .in_len = (u32)a[7], .out = a[8], .out_len = (u32)a[9],
	};
	const bool sync = f->sync_io;
	struct gb_io_request *r;
	NTSTATUS st;
	u64 info;

	if (!a[4]) {
		gb_ob_dereference(f);
		return STATUS_ACCESS_VIOLATION;
	}
	st = gb_driver_file_request(f, a, &r);
	if (!NT_SUCCESS(st))
		return st;
	st = gb_devfile_control(f, granted, &q, &r->device, &info);
	return gb_pipe_request_begun(r, st, info, sync, false);
}

static NTSTATUS gb_driver_file_transfer(struct gb_file *f, ACCESS_MASK granted, const u64 *a, bool write)
{
	struct gb_device_question q = { .position = f->fo.current_byte_offset };
	const bool sync = f->sync_io;
	struct gb_io_request *r;
	NTSTATUS st = STATUS_SUCCESS;
	u64 info;

	if (write) {
		q.in = a[5];
		q.in_len = (u32)a[6];
	} else {
		q.out = a[5];
		q.out_len = (u32)a[6];
	}
	if (!a[4] || (a[7] && copy_from_user(&q.position, u64_to_user_ptr(a[7]), sizeof(q.position))))
		st = STATUS_ACCESS_VIOLATION;
	else if (!sync && !a[7]) /* every file for overlapped requests wants a position */
		st = STATUS_INVALID_PARAMETER;
	if (!NT_SUCCESS(st)) {
		gb_ob_dereference(f);
		return st;
	}
	st = gb_driver_file_request(f, a, &r);
	if (!NT_SUCCESS(st))
		return st;
	st = gb_devfile_transfer(f, granted, write, &q, &r->device, &info);
	return gb_pipe_request_begun(r, st, info, sync, false);
}

/* NtFlushBuffersFile and its Ex: they wait, whatever the handle is. */
static NTSTATUS gb_condrv_file_flush(HANDLE file_h, u64 iosb, bool *mine)
{
	const u64 a[5] = { (u64)(uintptr_t)file_h, 0, 0, 0, iosb };
	struct gb_io_request *r = gb_io_request_resumed(a);
	struct gb_file *f;
	PVOID obj;
	NTSTATUS st;

	*mine = true;
	if (r)
		return gb_io_request_waited(r);
	if (gb_ob_is_out_of_reach(file_h) ||
	    !NT_SUCCESS(gb_ob_reference_by_handle(file_h, gb_io_file_object_type, &obj, NULL))) {
		*mine = false;
		return STATUS_INVALID_HANDLE;
	}
	f = obj;
	if (!f->condrv) {
		gb_ob_dereference(obj);
		*mine = false;
		return STATUS_INVALID_HANDLE;
	}
	st = gb_condrv_request(f, a, &r);
	if (!NT_SUCCESS(st))
		return st;
	r->synchronous = true;
	r->to_port = false;
	st = gb_condrv_flush(f->condrv, &r->console);
	return gb_pipe_request_begun(r, st, 0, true, false);
}

/* ---- Pipes: moving data. These four take over the caller's reference to the file. ---- */
static NTSTATUS gb_pipe_file_read(struct gb_file *f, ACCESS_MASK granted, const u64 *a)
{
	const bool sync = f->sync_io;
	struct gb_io_request *r;
	u64 info = 0;
	NTSTATUS st;

	if (!(granted & GB_FILE_READ_DATA) || !a[4]) {
		gb_ob_dereference(f);
		return a[4] ? STATUS_ACCESS_DENIED : STATUS_ACCESS_VIOLATION;
	}
	st = gb_waiting_request(f, a, gb_pipe_request_cancel, &r);
	if (!NT_SUCCESS(st))
		return st;
	r->pipe.user = a[5];
	r->pipe.length = (u32)a[6];
	st = gb_pipe_read(f->pipe, &r->pipe, &info);
	return gb_pipe_request_begun(r, st, info, sync, false);
}

static NTSTATUS gb_pipe_file_write(struct gb_file *f, ACCESS_MASK granted, const u64 *a)
{
	const bool sync = f->sync_io;
	struct gb_io_request *r;
	u8 *bytes = NULL;
	u64 info = 0;
	NTSTATUS st = STATUS_ACCESS_VIOLATION;

	if (a[4])
		st = granted & GB_FILE_WRITE_DATA ? gb_pipe_take_bytes(a[5], (u32)a[6], &bytes) : STATUS_ACCESS_DENIED;
	if (!NT_SUCCESS(st)) {
		gb_ob_dereference(f);
		return st;
	}
	st = gb_waiting_request(f, a, gb_pipe_request_cancel, &r);
	if (!NT_SUCCESS(st)) {
		kvfree(bytes);
		return st;
	}
	st = gb_pipe_write(f->pipe, bytes, (u32)a[6], &r->pipe, &info);
	return gb_pipe_request_begun(r, st, info, sync, false);
}

static NTSTATUS gb_pipe_file_peek(struct gb_file *f, u64 out, u32 room, u64 *info)
{
	u32 written = 0;
	NTSTATUS st;
	u8 *buf;

	room = min_t(u32, room, GB_PIPE_PEEK_MOST);
	buf = kvzalloc(max(room, 1U), GFP_KERNEL);
	if (!buf)
		return STATUS_INSUFFICIENT_RESOURCES;
	st = gb_pipe_peek(f->pipe, buf, room, &written);
	if (written && copy_to_user(u64_to_user_ptr(out), buf, written)) {
		st = STATUS_ACCESS_VIOLATION;
		written = 0;
	}
	kvfree(buf);
	*info = written;
	return st;
}

static NTSTATUS gb_pipe_file_attribute(struct gb_file *f, const u64 *a, u64 *info)
{
	char name[GB_PIPE_ATTRIBUTE_NAME] = "";
	u8 value[GB_PIPE_ATTRIBUTE_VALUE];
	u32 written = 0;
	NTSTATUS st;

	if (!a[6] || copy_from_user(name, u64_to_user_ptr(a[6]), min_t(u32, (u32)a[7], sizeof(name) - 1)))
		return STATUS_ACCESS_VIOLATION;
	st = gb_pipe_attribute(f->pipe, (u32)a[5] == GB_FSCTL_PIPE_GET_ATTR, (u32)a[5] == GB_FSCTL_PIPE_GET_CONN, name, value,
			       min_t(u32, (u32)a[9], sizeof(value)), &written);
	if (written && copy_to_user(u64_to_user_ptr(a[8]), value, written))
		return STATUS_ACCESS_VIOLATION;
	*info = written;
	return st;
}

/* Two numbers: the session of a client from the network, which there is none, and its process */
static NTSTATUS gb_pipe_file_client(struct gb_file *f, bool exact, const u64 *a, u64 *info)
{
	const u64 v[2] = { 0, gb_pipe_client_process(f->pipe) };
	const u32 room = (u32)a[9];

	if (exact ? room != sizeof(v) : room < sizeof(v))
		return STATUS_INVALID_PARAMETER;
	if (copy_to_user(u64_to_user_ptr(a[8]), v, sizeof(v)))
		return STATUS_ACCESS_VIOLATION;
	*info = sizeof(v);
	return STATUS_SUCCESS;
}

static NTSTATUS gb_pipe_file_control(struct gb_file *f, ACCESS_MASK granted, const u64 *a)
{
	const u32 code = (u32)a[5];
	const bool sync = f->sync_io;
	struct gb_io_request *r;
	u8 *bytes = NULL;
	u64 info = 0;
	NTSTATUS st = STATUS_SUCCESS;

	if (!a[4])
		st = STATUS_ACCESS_VIOLATION;
	else if ((code == GB_FSCTL_PIPE_PEEK || code == GB_FSCTL_PIPE_TRANSCEIVE) && !(granted & GB_FILE_READ_DATA))
		st = STATUS_ACCESS_DENIED;
	else if (code == GB_FSCTL_PIPE_TRANSCEIVE)
		st = granted & GB_FILE_WRITE_DATA ? gb_pipe_take_bytes(a[6], (u32)a[7], &bytes) : STATUS_ACCESS_DENIED;
	if (!NT_SUCCESS(st)) {
		gb_ob_dereference(f);
		return st;
	}
	st = gb_waiting_request(f, a, gb_pipe_request_cancel, &r);
	if (!NT_SUCCESS(st)) {
		kvfree(bytes);
		return st;
	}
	switch (code) {
	case GB_FSCTL_PIPE_LISTEN:
		return gb_pipe_request_begun(r, gb_pipe_listen(f->pipe, &r->pipe), 0, sync, false);
	case GB_FSCTL_PIPE_TRANSCEIVE:
		r->pipe.user = a[8];
		r->pipe.length = (u32)a[9];
		st = gb_pipe_transceive(f->pipe, bytes, (u32)a[7], &r->pipe, &info);
		break;
	case GB_FSCTL_PIPE_PEEK:
		st = gb_pipe_file_peek(f, a[8], (u32)a[9], &info);
		break;
	case GB_FSCTL_PIPE_DISCONNECT:
		st = gb_pipe_disconnect(f->pipe);
		break;
	case GB_FSCTL_PIPE_IMPERSONATE:
		st = gb_pipe_impersonate(f->pipe);
		break;
	case GB_FSCTL_PIPE_NO_IMPERSONATION:
		gb_pipe_no_impersonation(f->pipe);
		break;
	case GB_FSCTL_PIPE_CLIENT:
	case GB_FSCTL_PIPE_CLIENT_V2:
		st = gb_pipe_file_client(f, code == GB_FSCTL_PIPE_CLIENT_V2, a, &info);
		break;
	case GB_FSCTL_PIPE_GET_ATTR:
	case GB_FSCTL_PIPE_GET_CONN:
	case GB_FSCTL_PIPE_GET_HANDLE:
		st = gb_pipe_file_attribute(f, a, &info);
		break;
	case GB_FSCTL_PIPE_SET_ATTR: /* for servers in the kernel */
	case GB_FSCTL_PIPE_SET_CONN:
		st = STATUS_INVALID_PARAMETER;
		break;
	default:
		if (unlikely(gb_trace_session))
			pr_info_ratelimited("glassbone[pipe]: unhandled control %08x\n", code);
		st = STATUS_NOT_SUPPORTED;
	}
	return gb_pipe_request_begun(r, st, info, sync, true);
}

struct gb_pipe_wait_for { /* FILE_PIPE_WAIT_FOR_BUFFER, then the name */
	s64 timeout;
	u32 length;
	u8 given, pad;
} __packed;

/* FSCTL_PIPE_WAIT, on the folder of all pipes or one of its folders */
static NTSTATUS gb_pipes_folder_control(struct gb_file *f, const u64 *a)
{
	const u32 room = (u32)a[7], most = GLASSBONE_MAX_WIN_PATH * sizeof(WCHAR);
	struct gb_pipe_wait_for w;
	struct gb_file *root = NULL;
	char *raw = NULL, *name = NULL;
	WCHAR *wide = NULL;
	NTSTATUS st = GB_STATUS_INVALID_DEV_REQ;

	if ((u32)a[5] != GB_FSCTL_PIPE_WAIT) {
		gb_ob_dereference(f);
		return st;
	}
	st = STATUS_INVALID_PARAMETER;
	if (room < sizeof(w) || !a[4])
		goto out;
	st = STATUS_ACCESS_VIOLATION;
	if (copy_from_user(&w, u64_to_user_ptr(a[6]), sizeof(w)))
		goto out;
	if (w.given)
		gb_service_time_left(&w.timeout);
	st = STATUS_INVALID_PARAMETER;
	if (!w.length || w.length > most || w.length > room - sizeof(w))
		goto out;
	st = STATUS_NO_MEMORY;
	wide = kmalloc(w.length, GFP_KERNEL);
	name = kmalloc(GLASSBONE_MAX_WIN_PATH, GFP_KERNEL);
	if (!wide || !name)
		goto out;
	st = STATUS_ACCESS_VIOLATION;
	if (copy_from_user(wide, u64_to_user_ptr(a[6] + sizeof(w)), w.length))
		goto out;
	st = gb_file_name_alloc(wide, w.length / sizeof(WCHAR), &raw);
	if (!NT_SUCCESS(st))
		goto out;
	st = STATUS_OBJECT_NAME_INVALID;
	if (gb_pipe_file_name((HANDLE)(uintptr_t)a[0], raw, &root, name, GLASSBONE_MAX_WIN_PATH) && *name)
		st = gb_pipe_wait(name, w.given ? &w.timeout : NULL);
	if (st != STATUS_KERNEL_APC) { /* then the same call comes again */
		gb_file_write_iosb_user(a[4], st, 0);
		gb_file_complete_io(f, (HANDLE)(uintptr_t)a[1], a[2], a[3], a[4], st, 0);
		if (!f->sync_io)
			st = STATUS_PENDING;
	}
out:
	if (root)
		gb_ob_dereference(root);
	kfree(raw);
	kfree(name);
	kfree(wide);
	gb_ob_dereference(f);
	return st;
}

/* ---- Information ---- */

#define GB_INFO_INTERNAL      6U
#define GB_INFO_EA            7U
#define GB_INFO_ACCESS        8U
#define GB_INFO_NAME          9U
#define GB_INFO_MODE          16U
#define GB_INFO_ALIGNMENT     17U
#define GB_INFO_ALL           18U
#define GB_INFO_PRIORITY      43U
#define GB_PRIORITY_NORMAL    2U
#define GB_PIPE_INFO_MODES    23U

static NTSTATUS gb_pipe_file_put(const void *data, u32 size, u8 *buf, u32 len, u32 *written)
{
	if (len < size)
		return STATUS_INFO_LENGTH_MISMATCH;
	memcpy(buf, data, size);
	*written = size;
	return STATUS_SUCCESS;
}

/* FileAllInformation: the others in a row */
static NTSTATUS gb_pipe_file_query_all(struct gb_file *f, ACCESS_MASK granted, u8 *buf, u32 len, u32 *written)
{
	static const u32 parts[] = {
		4 /* basic */, 5 /* standard */, GB_INFO_INTERNAL, GB_INFO_EA, GB_INFO_ACCESS, 14 /* position */, GB_INFO_MODE,
		GB_INFO_ALIGNMENT, GB_INFO_NAME,
	};
	NTSTATUS st = STATUS_SUCCESS;
	u32 at = 0, part, i;

	for (i = 0; i < ARRAY_SIZE(parts) && NT_SUCCESS(st); i++) {
		part = 0;
		st = gb_pipe_file_query(f, granted, parts[i], buf + at, len - at, &part);
		at += part;
	}
	*written = (u32)st < GB_FILE_FIRST_ERROR ? at : 0;
	return st;
}

static NTSTATUS gb_pipe_file_query(struct gb_file *f, ACCESS_MASK granted, u32 info_class, u8 *buf, u32 len, u32 *written)
{
	NTSTATUS st = gb_pipe_query(f->pipe, granted, info_class, buf, len, written);
	const u64 id = (uintptr_t)hash_ptr(f->pipe, 32);
	u32 value = 0;

	if (st != STATUS_NOT_IMPLEMENTED)
		return st;
	switch (info_class) {
	case GB_INFO_INTERNAL:
		return gb_pipe_file_put(&id, sizeof(id), buf, len, written);
	case GB_INFO_ACCESS:
		value = granted;
		break;
	case GB_INFO_NAME:
		return gb_file_put_name_info(f, buf, len, written);
	case GB_INFO_MODE:
		value = f->mode;
		break;
	case GB_INFO_ALL:
		return gb_pipe_file_query_all(f, granted, buf, len, written);
	case GB_INFO_NOTIFICATION:
		value = f->completion_modes;
		break;
	case GB_INFO_PRIORITY:
		value = GB_PRIORITY_NORMAL;
		break;
	case GB_INFO_EA:
	case GB_INFO_ALIGNMENT:
		break;
	default:
		return STATUS_INVALID_PARAMETER;
	}
	return gb_pipe_file_put(&value, sizeof(value), buf, len, written);
}

static NTSTATUS gb_pipe_file_set(struct gb_file *f, ACCESS_MASK granted, u32 info_class, const u8 *buf, u32 len)
{
	if (info_class != GB_PIPE_INFO_MODES)
		return gb_file_set_info_buf(f, granted, info_class, buf, len);
	if (!(granted & GB_FILE_WRITE_ATTRIBUTES))
		return STATUS_ACCESS_DENIED;
	return gb_pipe_set(f->pipe, info_class, buf, len);
}

#define GB_PIPE_DEVICE_TYPE    0x11U    /* FILE_DEVICE_NAMED_PIPE */
#define GB_PIPE_DEVICE_FLAGS   0x20000U /* FILE_DEVICE_ALLOW_APPCONTAINER_TRAVERSAL */
#define GB_PIPE_FS_FLAGS       2U       /* names keep upper and lower case */
#define GB_NULL_DEVICE_TYPE    0x15U    /* FILE_DEVICE_NULL */
#define GB_NULL_DEVICE_FLAGS   0x100U   /* FILE_DEVICE_SECURE_OPEN */
#define GB_SERIAL_DEVICE_TYPE  0x1bU    /* FILE_DEVICE_SERIAL_PORT */

/* The kind of device behind a descriptor that Linux gave the program */
static u32 gb_file_host_device(const struct gb_file *f)
{
	const umode_t mode = file_inode(f->filp)->i_mode;

	if (S_ISFIFO(mode) || S_ISSOCK(mode))
		return GB_PIPE_DEVICE_TYPE;
	if (!S_ISCHR(mode))
		return 7; /* FILE_DEVICE_DISK */
	/* A terminal is a line to somewhere. It is no console: a program closes the handle of one that it is not connected to. */
	return imajor(file_inode(f->filp)) == MEM_MAJOR ? GB_NULL_DEVICE_TYPE : GB_SERIAL_DEVICE_TYPE;
}

/* About the devices that the kernel serves itself and those of drivers */
static NTSTATUS gb_file_device_volume(struct gb_file *f, PDEVICE_OBJECT device, u32 kind, struct gb_volume_answer *answer)
{
	static const WCHAR label[] = { 'N', 'a', 'm', 'e', 'd', 'P', 'i', 'p', 'e' }, system[] = { 'N', 'P', 'F', 'S' };
	const bool pipes = f->dev_kind == GB_FILE_DEV_PIPE || f->dev_kind == GB_FILE_DEV_PIPES, console = f->condrv;
	const bool null_device = f->dev_kind == GB_FILE_DEV_NULL;
	u32 *v = answer->v;

	memset(answer, 0, sizeof(*answer));
	if (f->dev_kind == GB_FILE_DEV_HOST && kind == GB_VOLUME_DEVICE) {
		v[0] = gb_file_host_device(f);
		answer->least = answer->size = 8;
		return STATUS_SUCCESS;
	}
	if (console && kind == GB_VOLUME_SET_LABEL)
		return STATUS_INVALID_INFO_CLASS;
	if (!pipes && kind != GB_VOLUME_DEVICE)
		return GB_STATUS_INVALID_DEV_REQ;
	switch (kind) {
	case GB_VOLUME_LABEL: /* the time it was made, the serial number, then the label */
		v[3] = sizeof(label);
		memcpy((u8 *)v + 18, label, sizeof(label));
		answer->size = 18 + sizeof(label);
		break;
	case GB_VOLUME_SIZE: /* no units of one sector of one byte */
		v[4] = v[5] = 1;
		answer->size = 24;
		break;
	case GB_VOLUME_DEVICE:
		v[0] = device ? device->DeviceType : console ? GB_CONDRV_DEVICE_TYPE : null_device ? GB_NULL_DEVICE_TYPE : GB_PIPE_DEVICE_TYPE;
		v[1] = device ? device->Characteristics : console ? GB_CONDRV_DEVICE_FLAGS : null_device ? GB_NULL_DEVICE_FLAGS :
		       GB_PIPE_DEVICE_FLAGS;
		answer->size = 8;
		break;
	case GB_VOLUME_ATTRIBUTES:
		v[0] = GB_PIPE_FS_FLAGS;
		v[1] = U32_MAX; /* the longest name */
		v[2] = sizeof(system);
		memcpy(v + 3, system, sizeof(system));
		answer->size = 12 + sizeof(system);
		break;
	case GB_VOLUME_FULL_SIZE:
		answer->size = 32;
		break;
	default:
		return STATUS_NOT_SUPPORTED;
	}
	answer->least = answer->size;
	return STATUS_SUCCESS;
}

/* The device of a driver may belong to another kind of file, too: it comes first. */
NTSTATUS gb_file_volume_information(PVOID object, u32 kind, void *buf, u32 len, u32 *written)
{
	PDEVICE_OBJECT device = gb_file_open_device(object);
	struct gb_volume_answer answer;
	struct gb_file *f = object;
	NTSTATUS st;

	*written = 0;
	if (device || f->condrv || f->dev_kind == GB_FILE_DEV_PIPE || f->dev_kind == GB_FILE_DEV_PIPES || f->dev_kind == GB_FILE_DEV_NULL ||
	    f->dev_kind == GB_FILE_DEV_HOST)
		st = gb_file_device_volume(f, device, kind, &answer);
	else if (f->dev_kind != GB_FILE_DEV_NONE)
		return GB_STATUS_INVALID_DEV_REQ;
	else if (f->volume && f->filp)
		st = gb_volume_information(f->volume->letter, &f->filp->f_path, kind, &answer);
	else
		return GB_STATUS_INVALID_DEV_REQ;
	if (!NT_SUCCESS(st))
		return st;
	if (len < answer.least)
		return STATUS_INFO_LENGTH_MISMATCH;
	*written = min(len, answer.size);
	memcpy(buf, answer.bytes, *written);
	return len < answer.size ? STATUS_BUFFER_OVERFLOW : STATUS_SUCCESS;
}

NTSTATUS gb_svc_NtQueryVolumeInformationFile(const u64 *a)
{
	u8 answer[sizeof_field(struct gb_volume_answer, bytes)];
	u32 written;
	PVOID obj;
	NTSTATUS st;

	st = gb_ob_reference_by_handle((HANDLE)(uintptr_t)a[0], gb_io_file_object_type, &obj, NULL);
	if (!NT_SUCCESS(st))
		return st;
	st = gb_file_volume_information(obj, (u32)a[4], answer, min_t(u32, (u32)a[3], sizeof(answer)), &written);
	gb_ob_dereference(obj);
	if (!NT_SUCCESS(st) && st != STATUS_BUFFER_OVERFLOW)
		return st;
	if (copy_to_user(u64_to_user_ptr(a[2]), answer, written) || !gb_file_write_iosb_user(a[1], st, written))
		return STATUS_ACCESS_VIOLATION;
	return st;
}

bool gb_file_query_object_name(PVOID object, char *out, size_t cap)
{
	const struct gb_file *f = object;
	const char *name;

	if (!object || !out || cap < 2 || !gb_io_file_object_type ||
	    !gb_ob_is_object(object) || gb_ob_type_of(object) != gb_io_file_object_type)
		return false;
	name = READ_ONCE(f->nt_name);
	if (!name || !name[0])
		return false;
	strscpy(out, name, cap);
	return true;
}

/* ---- Module init / exit ---- */

/* What the module itself does under the names of Windows' drivers: files, pipes, the null device, volumes, consoles, input */
static const char *const gb_own_file_systems[] = { "Ntfs", "Npfs" };
static const char *const gb_own_drivers[] = { "Null", "mountmgr", "volmgr", "volume", "partmgr", "disk", "condrv", "kbdclass",
					      "mouclass" };

int gb_file_init(void)
{
	static const WCHAR file_name[] = { 'F', 'i', 'l', 'e', 0 };
	struct gb_object_type_initializer init;
	NTSTATUS st;
	unsigned int i;

	memset(&init, 0, sizeof(init));
	init.Length = sizeof(init);
	init.ObjectTypeFlags = GB_OBTYPE_MAINTAIN_HANDLES;
	init.GenericMapping[0] = 0x00120089U; /* FILE_GENERIC_READ */
	init.GenericMapping[1] = 0x00120116U; /* FILE_GENERIC_WRITE */
	init.GenericMapping[2] = 0x001200A0U; /* FILE_GENERIC_EXECUTE */
	init.GenericMapping[3] = GB_FILE_ALL_ACCESS;
	init.ValidAccessMask = GB_FILE_ALL_ACCESS;
	init.DefaultNonPagedPoolCharge = sizeof(struct gb_nt_file_object);

	st = gb_ob_create_type(file_name, &init, &gb_file_procs, &gb_io_file_object_type);
	if (!NT_SUCCESS(st))
		return -ENOMEM;
	gb_lock_init();
	gb_host_register_builtin_fs_driver("Mup");
	gb_host_register_builtin_driver("nsiproxy"); /* \Device\Nsi, see nt_nsi.c */
	for (i = 0; i < ARRAY_SIZE(gb_own_file_systems); i++)
		gb_host_register_builtin_fs_driver(gb_own_file_systems[i]);
	for (i = 0; i < ARRAY_SIZE(gb_own_drivers); i++)
		gb_host_register_builtin_driver(gb_own_drivers[i]);
	if (gb_pipe_init() || gb_echo_init())
		return -ENOMEM;
	return gb_afd_init();
}

void gb_file_exit(void)
{
	unsigned int i;

	gb_parked_requests_sweep();
	gb_ob_delete_left(gb_io_file_object_type);
	gb_dirindex_forget();
	gb_file_attrs_forget();
	gb_pipe_exit();
	gb_echo_exit();
	gb_nsi_exit();
	gb_folder_watch_exit();
	gb_lock_exit();
	gb_pagefile_exit();
	gb_npfs_dir_cleanup_all();
	gb_condrv_stop();
	gb_cmnotify_exit();
	gb_afd_exit();
	for (i = 0; i < ARRAY_SIZE(gb_own_drivers); i++)
		gb_host_unregister_builtin_driver(gb_own_drivers[i]);
	for (i = 0; i < ARRAY_SIZE(gb_own_file_systems); i++)
		gb_host_unregister_builtin_driver(gb_own_file_systems[i]);
	gb_host_unregister_builtin_driver("nsiproxy");
	gb_host_unregister_builtin_driver("Mup");
	gb_io_file_object_type = NULL;
}
