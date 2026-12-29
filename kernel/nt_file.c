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
#include <linux/shmem_fs.h>
#include <linux/pagemap.h>
#include <linux/sizes.h>
#include <linux/xattr.h>
#include <linux/uio.h>

#include "nt_devfile.h"
#include "nt_file.h"
#include "nt_image.h"
#include "nt_links.h"
#include "nt_folder_watch.h"
#include "nt_lock.h"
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
#define GB_FILE_NO_INTERMEDIATE_BUFFERING 0x00000008U
#define GB_FILE_SYNCHRONOUS_IO_ALERT  0x00000010U
#define GB_FILE_SYNCHRONOUS_IO_NONALT 0x00000020U
#define GB_FILE_NON_DIRECTORY_FILE    0x00000040U
#define GB_FILE_DELETE_ON_CLOSE       0x00001000U
#define GB_FILE_OPEN_REPARSE_POINT    0x00200000U
/* FileModeInformation: write through, sequential, no buffering, synchronous */
#define GB_FILE_MODE_OPTIONS          0x0000003EU

#define GB_FILE_ATTR_READONLY         0x00000001U
#define GB_FILE_ATTR_HIDDEN           0x00000002U
#define GB_FILE_ATTR_SYSTEM           0x00000004U
#define GB_FILE_ATTR_DIRECTORY        0x00000010U
#define GB_FILE_ATTR_ARCHIVE          0x00000020U
#define GB_FILE_ATTR_NORMAL           0x00000080U
#define GB_FILE_ATTR_TEMPORARY        0x00000100U
/* What NTFS keeps of a request: also offline, not indexed, no scrub, pinned and unpinned */
#define GB_FILE_ATTRS_KEPT            0x001A3127U
#define GB_FILE_ATTRS_AT_CREATE       0x00001127U
#define GB_FILE_ATTR_REPARSE_POINT    0x00000400U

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

/* 100ns ticks between 1601-01-01 and 1970-01-01 */
#define GB_EPOCH_DIFF_100NS           116444736000000000ULL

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
};

/* What a folder says about a file besides name and size; the times as FILETIME */
struct gb_file_view {
	u64 created;
	u64 accessed;
	u64 written;
	u64 changed;
	u32 attrs;
	u32 tag; /* of a reparse point */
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
	char *linux_path;
	char *nt_name;
	WCHAR *nt_name_w;
	u32 granted_access;
	u32 mode;
	bool is_dir;
	bool is_volume;
	bool vol_is_raw_disk;
	u32 vol_disk_num;
	u32 vol_part_num;
	bool delete_on_close;
	/*
	 * The name to remove with the last handle, looked up by who asked for that. The handles of a
	 * program that ends are closed by a worker, and paths can mean something else to a worker.
	 */
	struct path entry;
	bool delete_posix;                /* its name goes with this handle, whoever has it open */
	bool archived;                    /* written: the archive attribute is there */
	bool keep_written;                /* this handle does not change the time of writing */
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

static void gb_inode_times(struct inode *inode, u64 *ct, u64 *at, u64 *mt)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 6, 0)
	*ct = gb_ts_to_filetime(inode_get_ctime(inode));
	*at = gb_ts_to_filetime(inode_get_atime(inode));
	*mt = gb_ts_to_filetime(inode_get_mtime(inode));
#else
	*ct = gb_ts_to_filetime(inode->i_ctime);
	*at = gb_ts_to_filetime(inode->i_atime);
	*mt = gb_ts_to_filetime(inode->i_mtime);
#endif
}

/* Every folder in a folder is another link to it in Linux. For Windows a folder has only one. */
static u32 gb_inode_links(const struct inode *inode)
{
	return S_ISDIR(inode->i_mode) || !inode->i_nlink ? 1 : inode->i_nlink;
}

static int gb_vfs_mkdir_one(const char *path)
{
	struct path parent;
	struct dentry *dentry;
	int err = 0;

#if LINUX_VERSION_CODE >= KERNEL_VERSION(7, 0, 0)
	dentry = start_creating_path(AT_FDCWD, path, &parent, 0);
	if (IS_ERR(dentry))
		return PTR_ERR(dentry);
	if (!d_is_negative(dentry)) {
		err = -EEXIST;
	} else {
		/* Linux 6.19+: vfs_mkdir consumes dentry on both success (may return
		 * a new dentry) and failure (calls dput before returning ERR_PTR).
		 * Pass its return value directly to end_creating_path to avoid double dput. */
		dentry = vfs_mkdir(mnt_idmap(parent.mnt), d_inode(parent.dentry),
				   dentry, 0755, NULL);
		if (IS_ERR(dentry))
			err = PTR_ERR(dentry);
	}
	end_creating_path(&parent, dentry);
#else
	dentry = kern_path_create(AT_FDCWD, path, &parent, LOOKUP_DIRECTORY);
	if (IS_ERR(dentry))
		return PTR_ERR(dentry);
	err = vfs_mkdir(mnt_idmap(parent.mnt), d_inode(parent.dentry), dentry, 0755);
	done_path_create(&parent, dentry);
#endif
	return err;
}

static void gb_file_keep_attributes(const char *copy);

static int gb_vfs_mkdir_p(const char *path)
{
	char *tmp;
	char *p;
	int rc = 0;

	if (!path || path[0] != '/')
		return -EINVAL;
	tmp = kstrdup(path, GFP_KERNEL);
	if (!tmp)
		return -ENOMEM;

	for (p = tmp + 1; *p; p++) {
		if (*p == '/') {
			*p = '\0';
			rc = gb_vfs_mkdir_one(tmp);
			if (rc && rc != -EEXIST) {
				kfree(tmp);
				return rc;
			}
			if (!rc)
				gb_file_keep_attributes(tmp);
			*p = '/';
		}
	}
	rc = gb_vfs_mkdir_one(tmp);
	if (!rc)
		gb_file_keep_attributes(tmp);
	kfree(tmp);
	return (rc == -EEXIST) ? 0 : rc;
}

/* Remove a name from its folder. It may have been renamed or removed since @p was looked up. */
static int gb_vfs_remove(const struct path *p)
{
	struct inode *inode = d_inode(p->dentry); /* only compared after the removal */
	const bool is_dir = d_is_dir(p->dentry);
	struct dentry *parent;
	int err;

	err = mnt_want_write(p->mnt);
	if (err)
		return err;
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
	mnt_drop_write(p->mnt);
	if (!err && is_dir)
		gb_folder_removed(inode);
	return err;
}

static int gb_vfs_unlink_or_rmdir(const char *linux_path)
{
	struct path p;
	int err;

	if (!linux_path || !linux_path[0])
		return -EINVAL;
	err = kern_path(linux_path, 0, &p);
	if (err)
		return err;
	err = gb_vfs_remove(&p);
	path_put(&p);
	return err;
}

/* ---- Case-insensitive Linux path resolution ---- */

static bool gb_file_find_ci_entry(const char *dir_path, const char *name, size_t name_len,
				  char *out_match, size_t out_sz)
{
	enum gb_dirindex_answer answer;
	struct path dir;

	if (kern_path(dir_path[0] ? dir_path : "/", LOOKUP_FOLLOW | LOOKUP_DIRECTORY, &dir))
		return false;
	answer = gb_dirindex_find(&dir, name, name_len, out_match, out_sz, true);
	path_put(&dir);
	return answer == GB_DIRINDEX_FOUND;
}

/*
 * The spelling of a name in the folder @dir, whose path is in @probe up to @end. Linux is asked first, except for
 * a folder whose names are known: most questions are for files that are not there.
 */
static bool gb_file_spell_name(const struct path *dir, char *probe, size_t end, const char *name, size_t len,
			       char *match, size_t room)
{
	enum gb_dirindex_answer answer = gb_dirindex_find(dir, name, len, match, room, false);
	struct path there;

	if (answer != GB_DIRINDEX_UNKNOWN)
		return answer == GB_DIRINDEX_FOUND;
	if (len >= room || end + len + 2 > PATH_MAX)
		return false;
	probe[end] = '/';
	memcpy(probe + end + 1, name, len);
	probe[end + 1 + len] = '\0';
	if (!kern_path(probe, LOOKUP_FOLLOW, &there)) {
		path_put(&there);
		memcpy(match, name, len);
		match[len] = '\0';
		return true;
	}
	return gb_dirindex_find(dir, name, len, match, room, true) == GB_DIRINDEX_FOUND;
}

/* The part of a path up to the last name, when Linux knows it as it is written; its length, or 0 */
static size_t gb_file_known_parent(const char *path, char *probe)
{
	size_t len = strlen(path), i, n = 0;
	struct path there;

	while (len && path[len - 1] == '/')
		len--;
	while (len && path[len - 1] != '/')
		len--;
	for (i = 0; i < len && n < PATH_MAX - 1; i++) /* without double strokes */
		if (path[i] != '/' || !n || probe[n - 1] != '/')
			probe[n++] = path[i];
	while (n && probe[n - 1] == '/')
		n--;
	probe[n] = '\0';
	if (!n || strstr(probe, "/.") || kern_path(probe, LOOKUP_FOLLOW | LOOKUP_DIRECTORY, &there))
		return 0;
	path_put(&there);
	return len; /* of @path, where the last name begins */
}

/*
 * Resolves `in_path` component-by-component case-insensitively.
 * If `allow_missing_leaf` is true and the final component does not exist yet,
 * appends the original leaf onto the resolved parent directory so O_CREAT works.
 */
static bool gb_file_resolve_ci(const char *in_path, char *out_path, size_t out_sz,
			       bool allow_missing_leaf)
{
	const char *p = in_path;
	size_t cur_len = 0;
	char match[NAME_MAX + 1];
	char *probe;
	bool found = false;

	if (!in_path || in_path[0] != '/' || out_sz < 4)
		return false;
	probe = kmalloc(PATH_MAX, GFP_KERNEL);
	if (!probe)
		return false;
	p += gb_file_known_parent(in_path, probe);
	if (p != in_path) {
		cur_len = strlen(probe);
		if (cur_len + 1 >= out_sz)
			goto out;
		memcpy(out_path, probe, cur_len);
	}
	out_path[cur_len] = '\0';
	while (*p == '/')
		p++;
	if (*p == '\0') {
		if (!cur_len)
			strscpy(out_path, "/", out_sz);
		found = true;
		goto out;
	}

	while (*p) {
		const char *slash = strchr(p, '/');
		size_t len = slash ? (size_t)(slash - p) : strlen(p);
		const char *next = slash ? slash : p + len;
		struct path dir;
		bool spelled;

		while (*next == '/')
			next++;
		if (len == 0 || (len == 1 && p[0] == '.')) {
			p = next;
			continue;
		}
		if (len > NAME_MAX || kern_path(cur_len ? out_path : "/", LOOKUP_FOLLOW | LOOKUP_DIRECTORY, &dir))
			goto out;
		memcpy(probe, out_path, cur_len);
		spelled = gb_file_spell_name(&dir, probe, cur_len, p, len, match, sizeof(match));
		path_put(&dir);
		if (!spelled) {
			if (*next || !allow_missing_leaf)
				goto out;
			memcpy(match, p, len);
			match[len] = '\0';
		}
		if (cur_len + 1 + strlen(match) + 1 >= out_sz)
			goto out;
		out_path[cur_len++] = '/';
		strcpy(out_path + cur_len, match);
		cur_len += strlen(match);
		p = next;
	}
	found = true;
out:
	kfree(probe);
	return found;
}

static const char *gb_file_match_writable_win_subpath(const char *sub)
{
	static const char *const dirs[] = {
		"Temp",
		"Logs",
		"Registration",
		"ServiceProfiles",
		"System32/Microsoft/Protect",
		"System32/winevt/Logs",
		"System32/LogFiles",
		"System32/config/systemprofile",
	};
	size_t i, j;

	for (i = 0; i < ARRAY_SIZE(dirs); i++) {
		const char *d = dirs[i];
		size_t len = strlen(d);

		for (j = 0; j < len; j++) {
			char sc = sub[j];
			char dc = d[j];

			if (!sc)
				break;
			if (sc == '\\')
				sc = '/';
			if (tolower((unsigned char)sc) != tolower((unsigned char)dc))
				break;
		}
		if (j == len && (sub[len] == '\0' || sub[len] == '\\' || sub[len] == '/'))
			return d;
	}
	return NULL;
}

static bool gb_file_is_writable_win_subpath(const char *sub)
{
	return gb_file_match_writable_win_subpath(sub) != NULL;
}

static DEFINE_MUTEX(gb_file_copyup_lock);

static bool gb_file_overlay_to_ro(const char *ov_path, char *out_ro, size_t out_sz);

/*
 * Spells the directories of an overlay path, in place, as they are on disk: in the overlay,
 * else in the image. Windows ignores case; a second spelling would start a parallel
 * directory whose files are not found under the first.
 */
static void gb_file_spell_parents(char *path)
{
	char *image = kmalloc(PATH_MAX, GFP_KERNEL);
	char *image_dir = kmalloc(PATH_MAX, GFP_KERNEL);
	char *match = kmalloc(NAME_MAX + 1, GFP_KERNEL);
	char *start = path + 1, *end;
	struct path known;

	if (!image || !image_dir || !match || path[0] != '/')
		goto out;
	for (; (end = strchr(start, '/')) != NULL; start = end + 1) {
		size_t len = end - start;
		bool found;

		*end = '\0';
		if (!len || len > NAME_MAX) {
			*end = '/';
			continue;
		}
		if (kern_path(path, LOOKUP_FOLLOW, &known) == 0) {
			path_put(&known);
			*end = '/';
			continue;
		}
		start[-1] = '\0';
		found = gb_file_find_ci_entry(path, start, len, match, NAME_MAX + 1) ||
			(gb_file_overlay_to_ro(path, image, PATH_MAX) &&
			 gb_file_resolve_ci(image, image_dir, PATH_MAX, false) &&
			 gb_file_find_ci_entry(image_dir, start, len, match, NAME_MAX + 1));
		start[-1] = '/';
		if (found && strlen(match) == len)
			memcpy(start, match, len);
		*end = '/';
	}
out:
	kfree(image);
	kfree(image_dir);
	kfree(match);
}

/* Creates the directories above `file_path` and gives them their spelling on disk. */
static void gb_file_ensure_parent_dirs(char *file_path)
{
	char *dup, *slash;

	if (!file_path || !file_path[0])
		return;
	gb_file_spell_parents(file_path);
	dup = kstrdup(file_path, GFP_KERNEL);
	if (!dup)
		return;
	slash = strrchr(dup, '/');
	if (slash && slash > dup) {
		*slash = '\0';
		(void)gb_vfs_mkdir_p(dup);
	}
	kfree(dup);
}

static bool gb_file_is_path_dir(const char *linux_path)
{
	struct path p;
	bool is_dir = false;

	if (kern_path(linux_path, LOOKUP_FOLLOW, &p) == 0) {
		is_dir = d_is_dir(p.dentry);
		path_put(&p);
	}
	return is_dir;
}

static int gb_file_copy_up_now(const char *src_path, char *dst_path)
{
	struct file *src = NULL, *dst = NULL;
	struct path existing;
	char *buf = NULL;
	size_t buf_sz = SZ_64K;
	loff_t rpos = 0, wpos = 0;
	ssize_t n;
	int rc = 0;

	if (!src_path || !dst_path || !src_path[0] || !dst_path[0])
		return -EINVAL;

	mutex_lock(&gb_file_copyup_lock);
	if (kern_path(dst_path, LOOKUP_FOLLOW, &existing) == 0) {
		path_put(&existing);
		mutex_unlock(&gb_file_copyup_lock);
		return 0;
	}

	src = filp_open(src_path, O_RDONLY | O_LARGEFILE, 0);
	if (IS_ERR(src)) {
		rc = PTR_ERR(src);
		mutex_unlock(&gb_file_copyup_lock);
		return rc;
	}
	{
		umode_t mode = file_inode(src)->i_mode;

		if (!S_ISREG(mode)) {
			filp_close(src, NULL);
			if (S_ISDIR(mode)) {
				gb_file_ensure_parent_dirs(dst_path);
				rc = gb_vfs_mkdir_p(dst_path);
			} else {
				rc = -EINVAL;
			}
			mutex_unlock(&gb_file_copyup_lock);
			return rc;
		}
	}
	if (!(src->f_mode & FMODE_READ) || !(src->f_mode & FMODE_CAN_READ)) {
		filp_close(src, NULL);
		mutex_unlock(&gb_file_copyup_lock);
		return -EBADF;
	}

	gb_file_ensure_parent_dirs(dst_path);
	dst = filp_open(dst_path, O_WRONLY | O_CREAT | O_EXCL | O_LARGEFILE, 0644);
	if (IS_ERR(dst)) {
		rc = PTR_ERR(dst);
		filp_close(src, NULL);
		mutex_unlock(&gb_file_copyup_lock);
		return (rc == -EEXIST) ? 0 : rc;
	}
	if (!(dst->f_mode & FMODE_WRITE) || !(dst->f_mode & FMODE_CAN_WRITE)) {
		filp_close(dst, NULL);
		filp_close(src, NULL);
		(void)gb_vfs_unlink_or_rmdir(dst_path);
		mutex_unlock(&gb_file_copyup_lock);
		return -EACCES;
	}

	buf = kvmalloc(buf_sz, GFP_KERNEL);
	if (!buf) {
		rc = -ENOMEM;
	} else {
		while ((n = kernel_read(src, buf, buf_sz, &rpos)) > 0) {
			ssize_t nw = kernel_write(dst, buf, (size_t)n, &wpos);

			if (nw != n) {
				rc = (nw < 0) ? (int)nw : -EIO;
				break;
			}
		}
		if (n < 0)
			rc = (int)n;
		kvfree(buf);
	}
	filp_close(dst, NULL);
	filp_close(src, NULL);
	if (rc != 0)
		(void)gb_vfs_unlink_or_rmdir(dst_path);
	else
		gb_file_keep_attributes(dst_path);
	mutex_unlock(&gb_file_copyup_lock);
	return rc;
}

/* For Windows the file was there before. */
static int gb_file_copy_up_if_needed(const char *src_path, char *dst_path)
{
	struct gb_folder_meaning nothing;
	int rc;

	gb_folder_meaning_begin(&nothing, 0);
	rc = gb_file_copy_up_now(src_path, dst_path);
	gb_folder_meaning_end(&nothing);
	return rc;
}

static bool gb_file_is_virtual_device_path(const char *nt_path)
{
	const char *p = nt_path;

	if (!p || !p[0])
		return false;
	if (!strcasecmp(p, "CONOUT$") || !strcasecmp(p, "CONIN$") || !strcasecmp(p, "NUL"))
		return true;
	if (!strncasecmp(p, "\\Device\\", 8)) {
		const char *dev = p + 8;

		/* Real disk volume paths ARE filesystem files. */
		if (!strncasecmp(dev, "HarddiskVolume", 14))
			return false;
		return true;
	}
	if (!strncasecmp(p, "\\??\\PIPE", 8) || !strncasecmp(p, "\\DosDevices\\pipe", 16) ||
	    !strncasecmp(p, "\\Global??\\pipe", 14) || !strncasecmp(p, "\\\\.\\pipe", 8))
		return true;
	/* Non-drive \??\<DeviceName> (e.g. \??\BEDaisy, \??\Root#...) */
	if (!strncasecmp(p, "\\??\\", 4)) {
		const char *rest = p + 4;

		const char *behind;

		if (!(isalpha((unsigned char)rest[0]) && rest[1] == ':') &&
		    !(gb_volume_of_path(p, &behind) && *behind))
			return true;
	}
	return false;
}

static const char *gb_file_windows_root(char *fallback_buf, size_t cap)
{
	const char *cm_root = gb_cm_get_system_root();

	if (cm_root && cm_root[0])
		return cm_root;
	snprintf(fallback_buf, cap, "%s/Windows",
		 gb_sysroot_dir ? gb_sysroot_dir : "/var/glassbone/glassbone-sysroot");
	return fallback_buf;
}

static void gb_file_ensure_overlay_dir(const char *drive_c, const char *sub)
{
	const char *matched = gb_file_match_writable_win_subpath(sub);
	char *ov_dir;

	if (!matched)
		return;
	ov_dir = kmalloc(PATH_MAX, GFP_KERNEL);
	if (!ov_dir)
		return;
	snprintf(ov_dir, PATH_MAX, "%s/Windows/%s/", drive_c, matched);
	gb_file_ensure_parent_dirs(ov_dir);
	kfree(ov_dir);
}

static bool gb_file_drive_is_hd1(char letter)
{
	WCHAR link_w[16] = {
		'\\', 'G', 'L', 'O', 'B', 'A', 'L', '?', '?', '\\',
		(WCHAR)toupper((unsigned char)letter), ':', 0
	};
	UNICODE_STRING link_us;
	OBJECT_ATTRIBUTES oa;
	HANDLE lh = NULL;
	WCHAR target_w[64];
	UNICODE_STRING target_us;
	char target_a[64];
	size_t i, n;
	NTSTATUS st;

	if (letter == 'C' || letter == 'c')
		return true;
	link_us.Buffer = link_w;
	link_us.Length = 12 * sizeof(WCHAR);
	link_us.MaximumLength = sizeof(link_w);
	memset(&oa, 0, sizeof(oa));
	oa.Length = sizeof(oa);
	oa.ObjectName = &link_us;
	oa.Attributes = GB_OBJ_CASE_INSENSITIVE | GB_OBJ_KERNEL_HANDLE;
	st = gb_ob_open_symlink_kernel(&lh, 0x00000001U, &oa);
	if (!NT_SUCCESS(st))
		return false;
	target_us.Buffer = target_w;
	target_us.Length = 0;
	target_us.MaximumLength = sizeof(target_w);
	st = gb_ob_query_symlink_kernel(lh, &target_us, NULL);
	gb_ob_close_handle(lh);
	if (!NT_SUCCESS(st))
		return false;
	n = min_t(size_t, target_us.Length / sizeof(WCHAR), sizeof(target_a) - 1);
	for (i = 0; i < n; i++)
		target_a[i] = (target_w[i] < 128) ? (char)target_w[i] : '?';
	target_a[n] = '\0';
	return strncasecmp(target_a, "\\Device\\HarddiskVolume", 22) == 0;
}

static bool gb_file_ro_to_overlay(const char *ro_path, char *out_ov, size_t out_sz)
{
	char win_root_buf[GLASSBONE_MAX_WIN_PATH];
	const char *win_root = gb_file_windows_root(win_root_buf, sizeof(win_root_buf));
	const char *drive_c = gb_drive_c_dir ? gb_drive_c_dir :
			      "/home/tom/.local/state/glassbone/drive_c";
	size_t wr_len, dc_len;

	if (!ro_path || !ro_path[0] || !out_ov || out_sz == 0 || !drive_c || !drive_c[0])
		return false;
	dc_len = strlen(drive_c);
	while (dc_len > 1 && drive_c[dc_len - 1] == '/')
		dc_len--;
	if (strncmp(ro_path, drive_c, dc_len) == 0 &&
	    (ro_path[dc_len] == '/' || ro_path[dc_len] == '\0'))
		return false;

	wr_len = win_root ? strlen(win_root) : 0;
	while (wr_len > 1 && win_root[wr_len - 1] == '/')
		wr_len--;
	if (wr_len > 8 && strncasecmp(win_root + wr_len - 8, "/Windows", 8) == 0) {
		size_t img_len = wr_len - 8;

		if (strncmp(ro_path, win_root, img_len) == 0 &&
		    (ro_path[img_len] == '/' || ro_path[img_len] == '\0')) {
			snprintf(out_ov, out_sz, "%.*s%s", (int)dc_len, drive_c,
				 ro_path + img_len);
			return true;
		}
	}
	if (wr_len > 0 && strncmp(ro_path, win_root, wr_len) == 0 &&
	    (ro_path[wr_len] == '/' || ro_path[wr_len] == '\0')) {
		snprintf(out_ov, out_sz, "%.*s/Windows%s", (int)dc_len, drive_c,
			 ro_path + wr_len);
		return true;
	}
	return false;
}

static bool gb_file_overlay_to_ro(const char *ov_path, char *out_ro, size_t out_sz)
{
	char win_root_buf[GLASSBONE_MAX_WIN_PATH];
	const char *win_root = gb_file_windows_root(win_root_buf, sizeof(win_root_buf));
	const char *drive_c = gb_drive_c_dir ? gb_drive_c_dir :
			      "/home/tom/.local/state/glassbone/drive_c";
	size_t wr_len, dc_len;
	const char *rel;

	if (!ov_path || !ov_path[0] || !out_ro || out_sz == 0 || !drive_c || !drive_c[0])
		return false;
	dc_len = strlen(drive_c);
	while (dc_len > 1 && drive_c[dc_len - 1] == '/')
		dc_len--;
	if (strncmp(ov_path, drive_c, dc_len) != 0 ||
	    (ov_path[dc_len] != '/' && ov_path[dc_len] != '\0'))
		return false;
	rel = ov_path + dc_len;

	wr_len = win_root ? strlen(win_root) : 0;
	while (wr_len > 1 && win_root[wr_len - 1] == '/')
		wr_len--;
	if (wr_len > 8 && strncasecmp(win_root + wr_len - 8, "/Windows", 8) == 0) {
		size_t img_len = wr_len - 8;

		snprintf(out_ro, out_sz, "%.*s%s", (int)img_len, win_root, rel);
		return true;
	}
	if (wr_len > 0 && strncasecmp(rel, "/Windows", 8) == 0 &&
	    (rel[8] == '/' || rel[8] == '\0')) {
		snprintf(out_ro, out_sz, "%.*s%s", (int)wr_len, win_root, rel + 8);
		return true;
	}
	return false;
}

static void gb_file_map_win_subpath(const char *win_root, const char *drive_c,
				    const char *sub, bool may_create, bool want_write,
				    char *out, size_t out_sz)
{
	char *cand, *probe, *ro_cand, *ro_probe, *ov_dst;
	size_t i, wr_len;
	bool is_writable_dir;

	while (*sub == '\\' || *sub == '/')
		sub++;
	if (!*sub) {
		strscpy(out, win_root, out_sz);
		return;
	}

	is_writable_dir = gb_file_is_writable_win_subpath(sub);
	if (is_writable_dir && (may_create || want_write || !strncasecmp(sub, "Temp", 4)))
		gb_file_ensure_overlay_dir(drive_c, sub);

	cand = kmalloc(PATH_MAX, GFP_KERNEL);
	probe = kmalloc(PATH_MAX, GFP_KERNEL);
	ro_cand = kmalloc(PATH_MAX, GFP_KERNEL);
	ro_probe = kmalloc(PATH_MAX, GFP_KERNEL);
	ov_dst = kmalloc(PATH_MAX, GFP_KERNEL);
	if (!cand || !probe || !ro_cand || !ro_probe || !ov_dst) {
		snprintf(out, out_sz, "%s/%s", is_writable_dir ? drive_c : win_root, sub);
		goto done;
	}

	snprintf(cand, PATH_MAX, "%s/Windows/%s", drive_c, sub);
	for (i = 0; cand[i]; i++)
		if (cand[i] == '\\')
			cand[i] = '/';

	/* Always prefer an existing overlay copy (from prior copy-up or creation). */
	if (gb_file_resolve_ci(cand, probe, PATH_MAX, false)) {
		strscpy(out, probe, out_sz);
		goto done;
	}

	snprintf(ro_cand, PATH_MAX, "%s/%s", win_root, sub);
	for (i = 0; ro_cand[i]; i++)
		if (ro_cand[i] == '\\')
			ro_cand[i] = '/';

	if (gb_file_resolve_ci(ro_cand, ro_probe, PATH_MAX, false)) {
		if (want_write && !gb_file_is_path_dir(ro_probe)) {
			wr_len = strlen(win_root);
			while (wr_len > 1 && win_root[wr_len - 1] == '/')
				wr_len--;
			if (strncmp(ro_probe, win_root, wr_len) == 0 &&
			    (ro_probe[wr_len] == '/' || ro_probe[wr_len] == '\0'))
				snprintf(ov_dst, PATH_MAX, "%s/Windows%s",
					 drive_c, ro_probe + wr_len);
			else
				strscpy(ov_dst, cand, PATH_MAX);
			if (gb_file_copy_up_if_needed(ro_probe, ov_dst) == 0)
				strscpy(out, ov_dst, out_sz);
			else
				strscpy(out, ro_probe, out_sz);
		} else {
			strscpy(out, ro_probe, out_sz);
		}
		goto done;
	}

	if (may_create) {
		if (is_writable_dir) {
			gb_file_ensure_parent_dirs(cand);
			strscpy(out, cand, out_sz);
			goto done;
		}
		/* Allow creating files under any existing Windows directory in the RAM overlay. */
		{
			char *slash = strrchr(ro_cand, '/');

			if (slash && slash > ro_cand) {
				*slash = '\0';
				if (gb_file_resolve_ci(ro_cand, ro_probe, PATH_MAX, false)) {
					wr_len = strlen(win_root);
					while (wr_len > 1 && win_root[wr_len - 1] == '/')
						wr_len--;
					if (strncmp(ro_probe, win_root, wr_len) == 0)
						snprintf(ov_dst, PATH_MAX, "%s/Windows%s/%s",
							 drive_c, ro_probe + wr_len, slash + 1);
					else
						strscpy(ov_dst, cand, PATH_MAX);
					gb_file_ensure_parent_dirs(ov_dst);
					strscpy(out, ov_dst, out_sz);
					goto done;
				}
			}
		}
		gb_file_ensure_parent_dirs(cand);
		strscpy(out, cand, out_sz);
		goto done;
	}

	strscpy(out, is_writable_dir ? cand : ro_cand, out_sz);
done:
	kfree(cand);
	kfree(probe);
	kfree(ro_cand);
	kfree(ro_probe);
	kfree(ov_dst);
}

static void gb_file_map_volume1(const char *win_root, const char *drive_c,
				const char *rest, bool may_create, bool want_write,
				char *out, size_t out_sz)
{
	while (*rest == '\\' || *rest == '/')
		rest++;
	if (!strncasecmp(rest, "Windows", 7) &&
	    (rest[7] == '\0' || rest[7] == '\\' || rest[7] == '/')) {
		gb_file_map_win_subpath(win_root, drive_c, rest + 7, may_create, want_write,
					out, out_sz);
		return;
	}
	if (!*rest) {
		strscpy(out, drive_c, out_sz);
		return;
	}

	snprintf(out, out_sz, "%s/%s", drive_c, rest);
	{
		size_t wlen = strlen(win_root);
		char *img_root, *cand, *probe, *ov_dst;
		size_t i, img_len;

		while (wlen > 1 && win_root[wlen - 1] == '/')
			wlen--;
		if (wlen <= 8 || strncasecmp(win_root + wlen - 8, "/Windows", 8) != 0)
			return;
		img_len = wlen - 8;
		img_root = kmalloc(PATH_MAX, GFP_KERNEL);
		cand = kmalloc(PATH_MAX, GFP_KERNEL);
		probe = kmalloc(PATH_MAX, GFP_KERNEL);
		ov_dst = kmalloc(PATH_MAX, GFP_KERNEL);
		if (!img_root || !cand || !probe || !ov_dst) {
			kfree(img_root);
			kfree(cand);
			kfree(probe);
			kfree(ov_dst);
			return;
		}
		memcpy(img_root, win_root, img_len);
		img_root[img_len] = '\0';

		strscpy(cand, out, PATH_MAX);
		for (i = 0; cand[i]; i++) {
			if (cand[i] == '\\')
				cand[i] = '/';
		}
		if (gb_file_resolve_ci(cand, probe, PATH_MAX, false)) {
			strscpy(out, probe, out_sz);
		} else {
			snprintf(cand, PATH_MAX, "%s/%s", img_root, rest);
			for (i = 0; cand[i]; i++) {
				if (cand[i] == '\\')
					cand[i] = '/';
			}
			if (gb_file_resolve_ci(cand, probe, PATH_MAX, false)) {
				if (want_write && !gb_file_is_path_dir(probe)) {
					if (strncmp(probe, img_root, img_len) == 0 &&
					    (probe[img_len] == '/' || probe[img_len] == '\0'))
						snprintf(ov_dst, PATH_MAX, "%s%s",
							 drive_c, probe + img_len);
					else
						snprintf(ov_dst, PATH_MAX, "%s/%s",
							 drive_c, rest);
					for (i = 0; ov_dst[i]; i++)
						if (ov_dst[i] == '\\')
							ov_dst[i] = '/';
					if (gb_file_copy_up_if_needed(probe, ov_dst) == 0)
						strscpy(out, ov_dst, out_sz);
					else
						strscpy(out, probe, out_sz);
				} else {
					strscpy(out, probe, out_sz);
				}
			} else if (may_create) {
				char *slash = strrchr(cand, '/');

				if (slash && slash > cand) {
					*slash = '\0';
					if (gb_file_resolve_ci(cand, probe, PATH_MAX, false) &&
					    strncmp(probe, img_root, img_len) == 0) {
						snprintf(ov_dst, PATH_MAX, "%s%s/%s",
							 drive_c, probe + img_len, slash + 1);
						gb_file_ensure_parent_dirs(ov_dst);
						strscpy(out, ov_dst, out_sz);
					} else {
						snprintf(ov_dst, PATH_MAX, "%s/%s",
							 drive_c, rest);
						for (i = 0; ov_dst[i]; i++)
							if (ov_dst[i] == '\\')
								ov_dst[i] = '/';
						gb_file_ensure_parent_dirs(ov_dst);
						strscpy(out, ov_dst, out_sz);
					}
				}
			}
		}
		kfree(img_root);
		kfree(cand);
		kfree(probe);
		kfree(ov_dst);
	}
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

static bool gb_file_parse_storage_device_path(HANDLE root_h, const char *nt_path,
					      struct gb_storage_dev_info *info)
{
	const char *p = gb_file_strip_globalroot(nt_path);
	const struct gb_volume *volume;
	bool has_dos_prefix = false;
	u32 disk = 0, part = 1;
	const char *rest;

	if (root_h != NULL || !p || !p[0])
		return false;

	if (!strncasecmp(p, "\\??\\", 4) || !strncasecmp(p, "\\\\?\\", 4)) {
		p += 4;
		has_dos_prefix = true;
	} else if (!strncasecmp(p, "\\DosDevices\\", 12)) {
		p += 12;
		has_dos_prefix = true;
	} else if (!strncasecmp(p, "\\Global??\\", 10)) {
		p += 10;
		has_dos_prefix = true;
	}

	/* Exact physical disk aliases: \??\PhysicalDrive<N>, \Global??\PhysicalDrive<N> */
	if (has_dos_prefix && !strncasecmp(p, "PhysicalDrive", 13)) {
		if (!gb_file_parse_u32_exact(p + 13, &disk))
			return false;
		if (info) {
			info->disk_num = disk;
			info->part_num = 0;
			info->is_raw_disk = true;
		}
		return true;
	}

	/* Exact volume GUID alias: \??\Volume{4742564f-0000-4000-8000-000000000001} */
	volume = has_dos_prefix && *p == 'V' ? gb_volume_of_path(gb_file_strip_globalroot(nt_path), &rest) : NULL;
	if (volume && !*rest) {
		if (info) {
			info->disk_num = 0;
			info->part_num = volume->number;
			info->is_raw_disk = false;
		}
		return true;
	}

	/* Exact volume device: \Device\HarddiskVolume<N> */
	if (!strncasecmp(p, "\\Device\\HarddiskVolume", 22)) {
		if (!gb_file_parse_u32_exact(p + 22, &part))
			return false;
		if (info) {
			info->disk_num = 0;
			info->part_num = part ? part : 1U;
			info->is_raw_disk = false;
		}
		return true;
	}

	/* Exact disk/partition devices: \Device\Harddisk<N>\DR<M> and ...\Partition<M> */
	if (!strncasecmp(p, "\\Device\\Harddisk", 16)) {
		const char *s = p + 16;
		const char *slash = strchr(s, '\\');
		char num_buf[16];
		size_t nlen;

		if (!slash || slash == s)
			return false;
		nlen = (size_t)(slash - s);
		if (nlen >= sizeof(num_buf))
			return false;
		memcpy(num_buf, s, nlen);
		num_buf[nlen] = '\0';
		if (!gb_file_parse_u32_exact(num_buf, &disk))
			return false;

		s = slash + 1;
		if (!strncasecmp(s, "DR", 2)) {
			u32 dr_num = 0;

			if (!gb_file_parse_u32_exact(s + 2, &dr_num))
				return false;
			if (info) {
				info->disk_num = disk;
				info->part_num = 0;
				info->is_raw_disk = true;
			}
			return true;
		}
		if (!strncasecmp(s, "Partition", 9)) {
			if (!gb_file_parse_u32_exact(s + 9, &part))
				return false;
			if (info) {
				info->disk_num = disk;
				info->part_num = part;
				info->is_raw_disk = (part == 0);
			}
			return true;
		}
		return false;
	}

	/* Exact drive-letter volume device: \??\C:, \Global??\C: (no trailing slash) */
	if (isalpha((unsigned char)p[0]) && p[1] == ':' && p[2] == '\0') {
		if (!(p[0] == 'Z' || p[0] == 'z' || gb_file_drive_is_hd1(p[0])))
			return false;
		if (info) {
			volume = gb_volume_of_path(p, &rest);
			info->disk_num = 0;
			info->part_num = volume ? volume->number : 1;
			info->is_raw_disk = false;
		}
		return true;
	}
	return false;
}

/* ---- In-kernel clean-room WDDM UMD images (glassbone_umd64.dll / glassbone_umd32.dll) ----
 *
 * Byte-for-byte identical to crates/gbexec/src/d3dkmt.rs::build_glassbone_umd_pe{64,32}(),
 * including .rsrc RT_VERSION (VS_VERSION_INFO / VS_FIXEDFILEINFO), so both Ring-0
 * dxgkrnl.sys (ZwQueryAttributesFile / ZwOpenFile / ZwCreateSection) and user-mode
 * d3d11.dll (LdrLoadDll -> NtCreateSection(SEC_IMAGE) -> bind_generated_driver) observe
 * the exact same 3072-byte read-only PE image without polluting the Win11 sysroot.
 */
#define GB_UMD_IMAGE_SIZE 0xC00U

static DEFINE_MUTEX(gb_umd_file_lock);
static struct file *gb_umd64_filp;
static struct file *gb_umd32_filp;
static struct file *gb_wddm_sys_filp;

#define GB_SYNTH_IMG_UMD64    1
#define GB_SYNTH_IMG_UMD32    2
#define GB_SYNTH_IMG_WDDM_SYS 3

#if LINUX_VERSION_CODE >= KERNEL_VERSION(7, 0, 0)
static inline struct file *gb_file_shmem_setup(const char *name, loff_t size)
{
	vma_flags_t flags = { };

	return shmem_file_setup(name, size, flags);
}
#else
static inline struct file *gb_file_shmem_setup(const char *name, loff_t size)
{
	return shmem_file_setup(name, size, 0);
}
#endif

static inline void gb_umd_w16(u8 *b, size_t off, u16 v)
{
	b[off] = (u8)(v & 0xFFU);
	b[off + 1] = (u8)((v >> 8) & 0xFFU);
}

static inline void gb_umd_w32(u8 *b, size_t off, u32 v)
{
	b[off] = (u8)(v & 0xFFU);
	b[off + 1] = (u8)((v >> 8) & 0xFFU);
	b[off + 2] = (u8)((v >> 16) & 0xFFU);
	b[off + 3] = (u8)((v >> 24) & 0xFFU);
}

static inline void gb_umd_w64(u8 *b, size_t off, u64 v)
{
	gb_umd_w32(b, off, (u32)(v & 0xFFFFFFFFULL));
	gb_umd_w32(b, off + 4, (u32)(v >> 32));
}

struct gb_umd_buf {
	u8 *data;
	size_t len;
	size_t cap;
};

static void gb_umd_push_bytes(struct gb_umd_buf *b, const void *src, size_t n)
{
	if (b->len + n <= b->cap)
		memcpy(b->data + b->len, src, n);
	b->len += n;
}

static void gb_umd_push_u16(struct gb_umd_buf *b, u16 v)
{
	u8 tmp[2];

	gb_umd_w16(tmp, 0, v);
	gb_umd_push_bytes(b, tmp, 2);
}

static void gb_umd_align4(struct gb_umd_buf *b)
{
	u8 z = 0;

	while (b->len & 3U)
		gb_umd_push_bytes(b, &z, 1);
}

static size_t gb_umd_vs_begin_node(struct gb_umd_buf *b, const char *key,
				   u16 wtype, const void *val, size_t val_bytes,
				   u16 val_len_field)
{
	size_t start = b->len;
	size_t i, klen = strlen(key);

	gb_umd_push_u16(b, 0); /* wLength placeholder */
	gb_umd_push_u16(b, val_len_field);
	gb_umd_push_u16(b, wtype);
	for (i = 0; i <= klen; i++)
		gb_umd_push_u16(b, (u16)(unsigned char)key[i]);
	gb_umd_align4(b);
	if (val && val_bytes > 0)
		gb_umd_push_bytes(b, val, val_bytes);
	return start;
}

static void gb_umd_vs_end_node(struct gb_umd_buf *b, size_t start)
{
	if (start + 2 <= b->cap)
		gb_umd_w16(b->data, start, (u16)(b->len - start));
}

static void gb_umd_vs_push_str(struct gb_umd_buf *b, const char *key, const char *val)
{
	size_t start, i, vlen = strlen(val);

	start = gb_umd_vs_begin_node(b, key, 1, NULL, 0, (u16)(vlen + 1));
	for (i = 0; i <= vlen; i++)
		gb_umd_push_u16(b, (u16)(unsigned char)val[i]);
	gb_umd_vs_end_node(b, start);
}

static size_t gb_umd_build_vs_version_info(u8 *out, size_t cap, u32 ver_ms, u32 ver_ls)
{
	u32 fi_words[13] = {
		0xFEEF04BDU, /* dwSignature */
		0x00010000U, /* dwStrucVersion */
		ver_ms,      /* dwFileVersionMS */
		ver_ls,      /* dwFileVersionLS */
		ver_ms,      /* dwProductVersionMS */
		ver_ls,      /* dwProductVersionLS */
		0x0000003FU, /* dwFileFlagsMask */
		0x00000000U, /* dwFileFlags */
		0x00040004U, /* VOS_NT_WINDOWS32 */
		0x00000003U, /* VFT_DRV */
		0x00000004U, /* VFT2_DRV_DISPLAY */
		0x00000000U, /* dwFileDateMS */
		0x00000000U, /* dwFileDateLS */
	};
	static const u8 trans_val[4] = { 0x09, 0x04, 0xB0, 0x04 };
	u8 fi_bytes[52];
	struct gb_umd_buf b = { .data = out, .len = 0, .cap = cap };
	size_t i, root_s, sfi_s, tbl_s, vfi_s, tr_s;

	for (i = 0; i < ARRAY_SIZE(fi_words); i++)
		gb_umd_w32(fi_bytes, i * 4, fi_words[i]);

	root_s = gb_umd_vs_begin_node(&b, "VS_VERSION_INFO", 0, fi_bytes,
				      sizeof(fi_bytes), (u16)sizeof(fi_bytes));
	gb_umd_align4(&b);
	sfi_s = gb_umd_vs_begin_node(&b, "StringFileInfo", 1, NULL, 0, 0);
	gb_umd_align4(&b);
	tbl_s = gb_umd_vs_begin_node(&b, "040904b0", 1, NULL, 0, 0);
	gb_umd_align4(&b);
	gb_umd_vs_push_str(&b, "ProductName", "Glassbone WDDM Driver");
	gb_umd_align4(&b);
	gb_umd_vs_push_str(&b, "FileDescription", "Glassbone WDDM Display Driver");
	gb_umd_vs_end_node(&b, tbl_s);
	gb_umd_vs_end_node(&b, sfi_s);

	gb_umd_align4(&b);
	vfi_s = gb_umd_vs_begin_node(&b, "VarFileInfo", 1, NULL, 0, 0);
	gb_umd_align4(&b);
	tr_s = gb_umd_vs_begin_node(&b, "Translation", 0, trans_val, sizeof(trans_val), 4);
	gb_umd_vs_end_node(&b, tr_s);
	gb_umd_vs_end_node(&b, vfi_s);

	gb_umd_vs_end_node(&b, root_s);
	return b.len;
}

static void gb_umd_build_image(int kind, u8 *img)
{
	static const char *const exp_names[4] = {
		"OpenAdapter",
		"OpenAdapter10",
		"OpenAdapter10_2",
		"OpenAdapter12",
	};
	bool is_pe64 = (kind != GB_SYNTH_IMG_UMD32);
	bool is_sys = (kind == GB_SYNTH_IMG_WDDM_SYS);
	const char *dll_str = is_sys ? "gbwddm.sys" :
			      (is_pe64 ? "glassbone_umd64.dll" : "glassbone_umd32.dll");
	const u32 e_notimpl = 0x80004001U;
	u8 vs_blob[512];
	size_t vs_len, sec0, sec1, sec2, str_cur, k, i, copy_len;
	u32 rsrc_size;

	memset(img, 0, GB_UMD_IMAGE_SIZE);
	vs_len = gb_umd_build_vs_version_info(vs_blob, sizeof(vs_blob),
					      is_sys ? 0x00200000U : 0x001E0000U,
					      0x00010000U);
	rsrc_size = (u32)(0x60U + vs_len);

	/* DOS header */
	img[0] = 'M';
	img[1] = 'Z';
	gb_umd_w32(img, 0x3C, 0x80);

	/* PE signature + COFF header @ 0x80 */
	memcpy(img + 0x80, "PE\0\0", 4);
	gb_umd_w16(img, 0x84, is_pe64 ? 0x8664U : 0x014CU);
	gb_umd_w16(img, 0x86, 3);
	gb_umd_w32(img, 0x88, 0x67000000U);
	gb_umd_w16(img, 0x94, is_pe64 ? 0xF0U : 0xE0U);
	gb_umd_w16(img, 0x96, is_sys ? 0x0022U : (is_pe64 ? 0x2022U : 0x2102U));

	/* Optional Header @ 0x98 */
	if (is_pe64) {
		const size_t opt = 0x98;

		gb_umd_w16(img, opt, 0x020B);
		img[opt + 2] = 14;
		gb_umd_w32(img, opt + 4, 0x1000);
		gb_umd_w32(img, opt + 8, 0x2000);
		gb_umd_w32(img, opt + 16, 0x1080);
		gb_umd_w32(img, opt + 20, 0x1000);
		gb_umd_w64(img, opt + 24, 0x0000000180000000ULL);
		gb_umd_w32(img, opt + 32, 0x1000);
		gb_umd_w32(img, opt + 36, 0x200);
		gb_umd_w16(img, opt + 40, 6);
		gb_umd_w16(img, opt + 48, 6);
		gb_umd_w32(img, opt + 56, 0x4000);
		gb_umd_w32(img, opt + 60, 0x400);
		gb_umd_w16(img, opt + 68, is_sys ? 1U : 2U);
		gb_umd_w16(img, opt + 70, 0x0160);
		gb_umd_w64(img, opt + 72, 0x100000ULL);
		gb_umd_w64(img, opt + 80, 0x1000ULL);
		gb_umd_w64(img, opt + 88, 0x100000ULL);
		gb_umd_w64(img, opt + 96, 0x1000ULL);
		gb_umd_w32(img, opt + 108, 16);
		gb_umd_w32(img, opt + 112, 0x2000);
		gb_umd_w32(img, opt + 116, 0x140);
		gb_umd_w32(img, opt + 112 + 2 * 8, 0x3000);
		gb_umd_w32(img, opt + 116 + 2 * 8, rsrc_size);
		gb_umd_w32(img, opt + 112 + 5 * 8, 0x2180);
		gb_umd_w32(img, opt + 116 + 5 * 8, 12);
		sec0 = 0x188;
	} else {
		const size_t opt = 0x98;

		gb_umd_w16(img, opt, 0x010B);
		img[opt + 2] = 14;
		gb_umd_w32(img, opt + 4, 0x1000);
		gb_umd_w32(img, opt + 8, 0x2000);
		gb_umd_w32(img, opt + 16, 0x1080);
		gb_umd_w32(img, opt + 20, 0x1000);
		gb_umd_w32(img, opt + 24, 0x2000);
		gb_umd_w32(img, opt + 28, 0x10000000U);
		gb_umd_w32(img, opt + 32, 0x1000);
		gb_umd_w32(img, opt + 36, 0x200);
		gb_umd_w16(img, opt + 40, 6);
		gb_umd_w16(img, opt + 48, 6);
		gb_umd_w32(img, opt + 56, 0x4000);
		gb_umd_w32(img, opt + 60, 0x400);
		gb_umd_w16(img, opt + 68, 2);
		gb_umd_w16(img, opt + 70, 0x0140);
		gb_umd_w32(img, opt + 72, 0x100000);
		gb_umd_w32(img, opt + 76, 0x1000);
		gb_umd_w32(img, opt + 80, 0x100000);
		gb_umd_w32(img, opt + 84, 0x1000);
		gb_umd_w32(img, opt + 92, 16);
		gb_umd_w32(img, opt + 96, 0x2000);
		gb_umd_w32(img, opt + 100, 0x140);
		gb_umd_w32(img, opt + 112, 0x3000);
		gb_umd_w32(img, opt + 116, rsrc_size);
		gb_umd_w32(img, opt + 136, 0x2180);
		gb_umd_w32(img, opt + 140, 12);
		sec0 = 0x178;
	}

	/* Section Headers */
	memcpy(img + sec0, ".text", 5);
	gb_umd_w32(img, sec0 + 8, 0x200);
	gb_umd_w32(img, sec0 + 12, 0x1000);
	gb_umd_w32(img, sec0 + 16, 0x200);
	gb_umd_w32(img, sec0 + 20, 0x400);
	gb_umd_w32(img, sec0 + 36, 0x60000020U);

	sec1 = sec0 + 40;
	memcpy(img + sec1, ".rdata", 6);
	gb_umd_w32(img, sec1 + 8, 0x200);
	gb_umd_w32(img, sec1 + 12, 0x2000);
	gb_umd_w32(img, sec1 + 16, 0x200);
	gb_umd_w32(img, sec1 + 20, 0x600);
	gb_umd_w32(img, sec1 + 36, 0x40000040U);

	sec2 = sec1 + 40;
	memcpy(img + sec2, ".rsrc", 5);
	gb_umd_w32(img, sec2 + 8, rsrc_size);
	gb_umd_w32(img, sec2 + 12, 0x3000);
	gb_umd_w32(img, sec2 + 16, 0x400);
	gb_umd_w32(img, sec2 + 20, 0x800);
	gb_umd_w32(img, sec2 + 36, 0x40000040U);

	/* .text @ file 0x400 (RVA 0x1000) */
	for (k = 0; k < 4; k++) {
		size_t p = 0x400 + k * 0x20;

		img[p] = 0xB8;
		gb_umd_w32(img, p + 1, e_notimpl);
		if (is_pe64) {
			img[p + 5] = 0xC3;
		} else {
			img[p + 5] = 0xC2;
			gb_umd_w16(img, p + 6, 4);
		}
	}
	/* DllMain @ file 0x480 (RVA 0x1080) */
	img[0x480] = 0xB8;
	gb_umd_w32(img, 0x481, 1);
	if (is_pe64) {
		img[0x485] = 0xC3;
	} else {
		img[0x485] = 0xC2;
		gb_umd_w16(img, 0x486, 12);
	}

	/* .rdata @ file 0x600 (RVA 0x2000): IMAGE_EXPORT_DIRECTORY */
	gb_umd_w32(img, 0x600 + 12, 0x2080);
	gb_umd_w32(img, 0x600 + 16, 1);
	gb_umd_w32(img, 0x600 + 20, 4);
	gb_umd_w32(img, 0x600 + 24, 4);
	gb_umd_w32(img, 0x600 + 28, 0x2030);
	gb_umd_w32(img, 0x600 + 32, 0x2040);
	gb_umd_w32(img, 0x600 + 36, 0x2050);

	memcpy(img + 0x680, dll_str, strlen(dll_str) + 1);
	str_cur = 0x6A0;
	for (i = 0; i < 4; i++) {
		size_t nlen = strlen(exp_names[i]) + 1;

		gb_umd_w32(img, 0x630 + i * 4, 0x1000U + (u32)(i * 0x20U));
		gb_umd_w32(img, 0x640 + i * 4, 0x2000U + (u32)(str_cur - 0x600U));
		gb_umd_w16(img, 0x650 + i * 2, (u16)i);
		memcpy(img + str_cur, exp_names[i], nlen);
		str_cur += nlen;
	}
	/* BaseReloc block @ file 0x780 (RVA 0x2180) */
	gb_umd_w32(img, 0x780, 0x1000);
	gb_umd_w32(img, 0x784, 12);
	gb_umd_w32(img, 0x788, 0);

	/* .rsrc @ file 0x800 (RVA 0x3000): RT_VERSION(16) -> ID(1) -> Lang(0x0409) */
	gb_umd_w16(img, 0x800 + 14, 1);
	gb_umd_w32(img, 0x800 + 16, 16);
	gb_umd_w32(img, 0x800 + 20, 0x80000018U);
	gb_umd_w16(img, 0x818 + 14, 1);
	gb_umd_w32(img, 0x818 + 16, 1);
	gb_umd_w32(img, 0x818 + 20, 0x80000030U);
	gb_umd_w16(img, 0x830 + 14, 1);
	gb_umd_w32(img, 0x830 + 16, 0x0409);
	gb_umd_w32(img, 0x830 + 20, 0x00000048U);
	gb_umd_w32(img, 0x848, 0x3060);
	gb_umd_w32(img, 0x848 + 4, (u32)vs_len);
	copy_len = min(vs_len, (size_t)(GB_UMD_IMAGE_SIZE - 0x860U));
	memcpy(img + 0x860, vs_blob, copy_len);
}

int gb_file_build_wddm_sys_mapped(u8 *out, size_t cap)
{
	u8 *raw;

	if (!out || cap < 0x4000U)
		return -EINVAL;
	raw = kmalloc(GB_UMD_IMAGE_SIZE, GFP_KERNEL);
	if (!raw)
		return -ENOMEM;
	gb_umd_build_image(GB_SYNTH_IMG_WDDM_SYS, raw);
	memset(out, 0, 0x4000U);
	memcpy(out + 0x0000, raw + 0x000, 0x400); /* Headers */
	memcpy(out + 0x1000, raw + 0x400, 0x200); /* .text */
	memcpy(out + 0x2000, raw + 0x600, 0x200); /* .rdata */
	memcpy(out + 0x3000, raw + 0x800, 0x400); /* .rsrc */
	kfree(raw);
	return 0;
}

static struct file *gb_umd_get_filp(int kind)
{
	struct file **slot;
	const char *label;
	struct file *filp;
	u8 *img;
	loff_t pos = 0;
	ssize_t nw;

	if (kind == GB_SYNTH_IMG_UMD64) {
		slot = &gb_umd64_filp;
		label = "glassbone_umd64.dll";
	} else if (kind == GB_SYNTH_IMG_UMD32) {
		slot = &gb_umd32_filp;
		label = "glassbone_umd32.dll";
	} else if (kind == GB_SYNTH_IMG_WDDM_SYS) {
		slot = &gb_wddm_sys_filp;
		label = "gbwddm.sys";
	} else {
		return ERR_PTR(-EINVAL);
	}

	mutex_lock(&gb_umd_file_lock);
	if (*slot) {
		filp = get_file(*slot);
		mutex_unlock(&gb_umd_file_lock);
		return filp;
	}
	img = kmalloc(GB_UMD_IMAGE_SIZE, GFP_KERNEL);
	if (!img) {
		mutex_unlock(&gb_umd_file_lock);
		return ERR_PTR(-ENOMEM);
	}
	gb_umd_build_image(kind, img);
	filp = gb_file_shmem_setup(label, GB_UMD_IMAGE_SIZE);
	if (IS_ERR(filp)) {
		kfree(img);
		mutex_unlock(&gb_umd_file_lock);
		return filp;
	}
	nw = kernel_write(filp, img, GB_UMD_IMAGE_SIZE, &pos);
	kfree(img);
	if (nw != (ssize_t)GB_UMD_IMAGE_SIZE) {
		fput(filp);
		mutex_unlock(&gb_umd_file_lock);
		return ERR_PTR(nw < 0 ? nw : -EIO);
	}
	filp->f_pos = 0;
	*slot = filp;
	filp = get_file(filp);
	mutex_unlock(&gb_umd_file_lock);
	return filp;
}

static void gb_umd_files_exit(void)
{
	mutex_lock(&gb_umd_file_lock);
	if (gb_umd64_filp) {
		fput(gb_umd64_filp);
		gb_umd64_filp = NULL;
	}
	if (gb_umd32_filp) {
		fput(gb_umd32_filp);
		gb_umd32_filp = NULL;
	}
	if (gb_wddm_sys_filp) {
		fput(gb_wddm_sys_filp);
		gb_wddm_sys_filp = NULL;
	}
	mutex_unlock(&gb_umd_file_lock);
}

static int gb_file_match_umd_subpath(const char *sub, char *out_nt_full, size_t out_nt_sz)
{
	while (*sub == '\\' || *sub == '/')
		sub++;
	if (!strncasecmp(sub, "System32", 8) && (sub[8] == '\\' || sub[8] == '/')) {
		const char *leaf = sub + 9;

		while (*leaf == '\\' || *leaf == '/')
			leaf++;
		if (!strcasecmp(leaf, "glassbone_umd64.dll")) {
			if (out_nt_full && out_nt_sz > 0)
				strscpy(out_nt_full, "\\SystemRoot\\System32\\glassbone_umd64.dll",
					out_nt_sz);
			return GB_SYNTH_IMG_UMD64;
		}
		if (!strcasecmp(leaf, "glassbone_umd32.dll")) {
			if (out_nt_full && out_nt_sz > 0)
				strscpy(out_nt_full, "\\SystemRoot\\System32\\glassbone_umd32.dll",
					out_nt_sz);
			return GB_SYNTH_IMG_UMD32;
		}
		if (!strncasecmp(leaf, "drivers", 7) && (leaf[7] == '\\' || leaf[7] == '/')) {
			const char *dleaf = leaf + 8;

			while (*dleaf == '\\' || *dleaf == '/')
				dleaf++;
			if (!strcasecmp(dleaf, "gbwddm.sys")) {
				if (out_nt_full && out_nt_sz > 0)
					strscpy(out_nt_full,
						"\\SystemRoot\\System32\\drivers\\gbwddm.sys",
						out_nt_sz);
				return GB_SYNTH_IMG_WDDM_SYS;
			}
		}
	} else if (!strncasecmp(sub, "SysWOW64", 8) && (sub[8] == '\\' || sub[8] == '/')) {
		const char *leaf = sub + 9;

		while (*leaf == '\\' || *leaf == '/')
			leaf++;
		if (!strcasecmp(leaf, "glassbone_umd32.dll")) {
			if (out_nt_full && out_nt_sz > 0)
				strscpy(out_nt_full, "\\SystemRoot\\SysWOW64\\glassbone_umd32.dll",
					out_nt_sz);
			return GB_SYNTH_IMG_UMD32;
		}
	}
	return 0;
}

static int gb_file_match_umd_abs(const char *path, char *out_nt_full, size_t out_nt_sz)
{
	const char *p = gb_file_strip_globalroot(path);

	if (!p || !p[0])
		return 0;
	if (!strncasecmp(p, "\\??\\", 4) || !strncasecmp(p, "\\\\?\\", 4))
		p += 4;
	else if (!strncasecmp(p, "\\DosDevices\\", 12))
		p += 12;
	else if (!strncasecmp(p, "\\Global??\\", 10))
		p += 10;

	if (!strcasecmp(p, "glassbone_umd64.dll")) {
		if (out_nt_full && out_nt_sz > 0)
			strscpy(out_nt_full, "\\SystemRoot\\System32\\glassbone_umd64.dll",
				out_nt_sz);
		return GB_SYNTH_IMG_UMD64;
	}
	if (!strcasecmp(p, "glassbone_umd32.dll")) {
		if (out_nt_full && out_nt_sz > 0)
			strscpy(out_nt_full, "\\SystemRoot\\System32\\glassbone_umd32.dll",
				out_nt_sz);
		return GB_SYNTH_IMG_UMD32;
	}
	if (!strcasecmp(p, "gbwddm.sys")) {
		if (out_nt_full && out_nt_sz > 0)
			strscpy(out_nt_full, "\\SystemRoot\\System32\\drivers\\gbwddm.sys",
				out_nt_sz);
		return GB_SYNTH_IMG_WDDM_SYS;
	}

	if (!strncasecmp(p, "\\SystemRoot", 11) && (p[11] == '\\' || p[11] == '/'))
		return gb_file_match_umd_subpath(p + 12, out_nt_full, out_nt_sz);
	if (!strncasecmp(p, "\\Device\\HarddiskVolume", 22)) {
		const char *s = p + 22;

		while (*s && *s != '\\' && *s != '/')
			s++;
		if (*s == '\\' || *s == '/') {
			s++;
			if (!strncasecmp(s, "Windows", 7) && (s[7] == '\\' || s[7] == '/'))
				return gb_file_match_umd_subpath(s + 8, out_nt_full, out_nt_sz);
		}
		return 0;
	}
	if (isalpha((unsigned char)p[0]) && p[1] == ':' && gb_file_drive_is_hd1(p[0])) {
		const char *s = p + 2;

		while (*s == '\\' || *s == '/')
			s++;
		if (!strncasecmp(s, "Windows", 7) && (s[7] == '\\' || s[7] == '/'))
			return gb_file_match_umd_subpath(s + 8, out_nt_full, out_nt_sz);
	}
	return 0;
}

static int gb_file_match_umd_image(HANDLE root_h, const char *nt_path,
				   char *out_nt_full, size_t out_nt_sz)
{
	if (!nt_path || !nt_path[0])
		return 0;
	if (!root_h)
		return gb_file_match_umd_abs(nt_path, out_nt_full, out_nt_sz);

	/* Relative open/query against a directory handle (e.g. System32 or Windows). */
	{
		PVOID obj = NULL;
		struct gb_file *rf;
		const char *rel = nt_path;
		char *comb;
		int bits = 0;

		while (*rel == '\\' || *rel == '/')
			rel++;
		if (!*rel)
			return 0;
		if (!NT_SUCCESS(gb_ob_reference_by_handle(root_h, gb_io_file_object_type,
							  &obj, NULL)))
			return 0;
		rf = obj;
		comb = kmalloc(GLASSBONE_MAX_WIN_PATH, GFP_KERNEL);
		if (comb) {
			if (rf->nt_name && rf->nt_name[0]) {
				snprintf(comb, GLASSBONE_MAX_WIN_PATH, "%s\\%s", rf->nt_name, rel);
				bits = gb_file_match_umd_abs(comb, out_nt_full, out_nt_sz);
			}
			if (!bits && rf->linux_path && rf->linux_path[0]) {
				const char *lp = rf->linux_path;
				size_t len = strlen(lp);

				while (len > 0 && lp[len - 1] == '/')
					len--;
				if (len >= 8 && !strncasecmp(lp + len - 8, "System32", 8) &&
				    (len == 8 || lp[len - 9] == '/')) {
					snprintf(comb, GLASSBONE_MAX_WIN_PATH, "System32\\%s", rel);
					bits = gb_file_match_umd_subpath(comb, out_nt_full,
									 out_nt_sz);
				} else if (len >= 16 && !strncasecmp(lp + len - 16, "System32/drivers", 16) &&
					   (len == 16 || lp[len - 17] == '/')) {
					snprintf(comb, GLASSBONE_MAX_WIN_PATH, "System32\\drivers\\%s", rel);
					bits = gb_file_match_umd_subpath(comb, out_nt_full,
									 out_nt_sz);
				} else if (len >= 8 && !strncasecmp(lp + len - 8, "SysWOW64", 8) &&
					   (len == 8 || lp[len - 9] == '/')) {
					snprintf(comb, GLASSBONE_MAX_WIN_PATH, "SysWOW64\\%s", rel);
					bits = gb_file_match_umd_subpath(comb, out_nt_full,
									 out_nt_sz);
				} else if (len >= 7 && !strncasecmp(lp + len - 7, "Windows", 7) &&
					   (len == 7 || lp[len - 8] == '/')) {
					bits = gb_file_match_umd_subpath(rel, out_nt_full,
									 out_nt_sz);
				}
			}
			kfree(comb);
		}
		gb_ob_dereference(obj);
		return bits;
	}
}

static bool gb_file_nt_to_linux(HANDLE root_h, const char *nt_path,
				bool may_create, bool want_write,
				char *out, size_t out_sz,
				char *out_nt_full, size_t out_nt_sz)
{
	const char *p = nt_path ? (root_h ? nt_path : gb_file_strip_globalroot(nt_path)) : "";
	const char *drive_c = gb_drive_c_dir ? gb_drive_c_dir :
			      "/home/tom/.local/state/glassbone/drive_c";
	char win_root_buf[GLASSBONE_MAX_WIN_PATH];
	const char *win_root = gb_file_windows_root(win_root_buf, sizeof(win_root_buf));
	const struct gb_volume *volume;
	const char *rest;
	size_t i = 0;

	out[0] = '\0';
	if (out_nt_full && out_nt_sz > 0)
		strscpy(out_nt_full, p, out_nt_sz);

	if (gb_file_is_virtual_device_path(p))
		return false;

	/* Relative path against an open kernel File directory handle */
	if (root_h != NULL) {
		PVOID obj = NULL;

		if (NT_SUCCESS(gb_ob_reference_by_handle(root_h, gb_io_file_object_type,
							 &obj, NULL))) {
			struct gb_file *rf = obj;
			const char *rel = p;

			while (*rel == '\\' || *rel == '/')
				rel++;
			if (*rel) {
				snprintf(out, out_sz, "%s/%s",
					 rf->linux_path ? rf->linux_path : "/", rel);
				if (out_nt_full && out_nt_sz > 0 && rf->nt_name)
					snprintf(out_nt_full, out_nt_sz, "%s\\%s",
						 rf->nt_name, rel);
			} else {
				strscpy(out, rf->linux_path ? rf->linux_path : "/", out_sz);
				if (out_nt_full && out_nt_sz > 0 && rf->nt_name)
					strscpy(out_nt_full, rf->nt_name, out_nt_sz);
			}
			gb_ob_dereference(obj);
			for (i = 0; out[i]; i++) {
				if (out[i] == '\\')
					out[i] = '/';
			}
			/* Check overlay / RO counterpart for relative opens. */
			{
				char *alt = kmalloc(PATH_MAX, GFP_KERNEL);
				char *probe = kmalloc(PATH_MAX, GFP_KERNEL);
				char *ov_dst = kmalloc(PATH_MAX, GFP_KERNEL);

				if (alt && probe && ov_dst) {
					if (gb_file_ro_to_overlay(out, alt, PATH_MAX)) {
						if (gb_file_resolve_ci(alt, probe, PATH_MAX, false)) {
							strscpy(out, probe, out_sz);
						} else if (gb_file_resolve_ci(out, probe, PATH_MAX, false)) {
							if (want_write && !gb_file_is_path_dir(probe) &&
							    gb_file_ro_to_overlay(probe, ov_dst, PATH_MAX) &&
							    gb_file_copy_up_if_needed(probe, ov_dst) == 0)
								strscpy(out, ov_dst, out_sz);
							else
								strscpy(out, probe, out_sz);
						} else if (may_create) {
							gb_file_ensure_parent_dirs(alt);
							strscpy(out, alt, out_sz);
						}
					} else if (gb_file_overlay_to_ro(out, alt, PATH_MAX)) {
						if (gb_file_resolve_ci(out, probe, PATH_MAX, false)) {
							strscpy(out, probe, out_sz);
						} else if (gb_file_resolve_ci(alt, probe, PATH_MAX, false)) {
							if (want_write && !gb_file_is_path_dir(probe) &&
							    gb_file_ro_to_overlay(probe, ov_dst, PATH_MAX) &&
							    gb_file_copy_up_if_needed(probe, ov_dst) == 0)
								strscpy(out, ov_dst, out_sz);
							else
								strscpy(out, probe, out_sz);
						} else if (may_create) {
							gb_file_ensure_parent_dirs(out);
						}
					}
				}
				kfree(alt);
				kfree(probe);
				kfree(ov_dst);
			}
			return true;
		}
		return false;
	}

	if (gb_file_is_virtual_device_path(p))
		return false;

	volume = gb_volume_of_path(p, &rest);
	if (!strncasecmp(p, "\\??\\", 4) || !strncasecmp(p, "\\\\?\\", 4))
		p += 4;
	else if (!strncasecmp(p, "\\DosDevices\\", 12))
		p += 12;
	else if (!strncasecmp(p, "\\Global??\\", 10))
		p += 10;

	if (!strncasecmp(p, "\\SystemRoot", 11) &&
	    (p[11] == '\0' || p[11] == '\\' || p[11] == '/')) {
		gb_file_map_win_subpath(win_root, drive_c, p + 11, may_create, want_write,
					out, out_sz);
	} else if (volume && volume->letter == 'Z') {
		while (*rest == '\\' || *rest == '/')
			rest++;
		snprintf(out, out_sz, "/%s", rest);
	} else if (volume) {
		gb_file_map_volume1(win_root, drive_c, rest, may_create, want_write, out, out_sz);
	} else if (isalpha((unsigned char)p[0]) && p[1] == ':' && gb_file_drive_is_hd1(p[0])) {
		gb_file_map_volume1(win_root, drive_c, p + 2, may_create, want_write, out, out_sz);
	} else {
		return false;
	}

	for (i = 0; out[i]; i++) {
		if (out[i] == '\\')
			out[i] = '/';
	}
	/* Strip trailing slashes except root "/" */
	i = strlen(out);
	while (i > 1 && out[i - 1] == '/')
		out[--i] = '\0';
	return out[0] == '/';
}

struct file *gb_file_open_for_kernel(const char *nt_path)
{
	char *linux_path = kmalloc(PATH_MAX, GFP_KERNEL);
	struct file *f = ERR_PTR(linux_path ? -ENOENT : -ENOMEM);

	if (linux_path && gb_file_nt_to_linux(NULL, nt_path, false, false, linux_path, PATH_MAX, NULL, 0))
		f = filp_open(linux_path, O_RDONLY | O_LARGEFILE, 0);
	kfree(linux_path);
	return f;
}

/* A trailing backslash asks for a folder: "file.txt\" is STATUS_NOT_A_DIRECTORY on Windows 11. */
static bool gb_file_names_directory(const char *nt_path)
{
	size_t n = strlen(nt_path);

	return n && nt_path[n - 1] == '\\';
}

/*
 * Uninstalled \Device\* paths (e.g. \Device\SrpDevice, \Device\KsecDD,
 * \Device\CNG, \Device\AppID) must return STATUS_OBJECT_NAME_NOT_FOUND rather
 * than STATUS_NOT_IMPLEMENTED. Keep \Device\Null and \Device\NamedPipe* on
 * STATUS_NOT_IMPLEMENTED so the loader's legacy Null/NamedPipe paths still
 * handle them.
 */
static bool gb_file_is_uninstalled_device_path(HANDLE root_h, const char *nt_path)
{
	const char *dev, *slash;
	char dev_root[GLASSBONE_MAX_NAME];
	size_t root_len;

	if (root_h != NULL || !nt_path || strncasecmp(nt_path, "\\Device\\", 8) != 0)
		return false;
	dev = nt_path + 8;
	if (!strcasecmp(dev, "Null"))
		return false;
	if (!strncasecmp(dev, "NamedPipe", 9) &&
	    (dev[9] == '\0' || dev[9] == '\\'))
		return false;
	if (!strncasecmp(dev, "Mailslot", 8) &&
	    (dev[8] == '\0' || dev[8] == '\\'))
		return false;
	slash = strchr(dev, '\\');
	root_len = slash ? (size_t)(slash - nt_path) : strlen(nt_path);
	if (root_len > 8 && root_len < sizeof(dev_root)) {
		memcpy(dev_root, nt_path, root_len);
		dev_root[root_len] = '\0';
		if (gb_host_find_device_object(dev_root) != NULL)
			return false;
	}
	return true;
}

/*
 * The answer for a path without a place in Linux: a drive letter or device that does not exist, or
 * something that gbexec still handles.
 */
static NTSTATUS gb_file_unmapped_status(HANDLE root_h, const char *nt_path)
{
	static const char * const prefixes[] = { "\\??\\", "\\\\?\\", "\\DosDevices\\", "\\GLOBAL??\\" };
	size_t i;

	if (gb_file_is_uninstalled_device_path(root_h, nt_path))
		return STATUS_OBJECT_NAME_NOT_FOUND;
	for (i = 0; !root_h && nt_path && i < ARRAY_SIZE(prefixes); i++) {
		const char *p = nt_path + strlen(prefixes[i]);

		if (!strncasecmp(nt_path, prefixes[i], strlen(prefixes[i])) &&
		    isalpha((unsigned char)p[0]) && p[1] == ':')
			return p[2] ? GB_STATUS_OBJECT_PATH_NOT_FND : STATUS_OBJECT_NAME_NOT_FOUND;
	}
	return STATUS_NOT_IMPLEMENTED;
}

bool gb_file_resolve_nt_path(HANDLE root_h, const char *nt_path, char *out, size_t out_sz)
{
	char *raw;
	bool ok;

	if (!out || out_sz == 0)
		return false;
	raw = kmalloc(PATH_MAX, GFP_KERNEL);
	if (!raw)
		return gb_file_nt_to_linux(root_h, nt_path, false, false, out, out_sz, NULL, 0);
	ok = gb_file_nt_to_linux(root_h, nt_path, false, false, raw, PATH_MAX, NULL, 0);
	if (ok) {
		if (!gb_file_resolve_ci(raw, out, out_sz, false))
			strscpy(out, raw, out_sz);
	}
	kfree(raw);
	return ok;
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

static u8 gb_share_access(ACCESS_MASK desired, bool in_image)
{
	u8 want = 0;

	if (desired & GB_ACCESS_ALL)
		return GB_SHARE_ALL;
	if (desired & GB_ACCESS_MAXIMUM) /* nobody may change the files of the Windows image */
		want = in_image ? GB_SHARE_READ : GB_SHARE_ALL;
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
static NTSTATUS gb_share_join(struct gb_file *f, u8 want, u8 mode, bool check)
{
	struct inode *inode = file_inode(f->filp);
	struct gb_share *fresh = kzalloc(sizeof(*fresh), GFP_KERNEL);
	struct gb_share *s;
	NTSTATUS st;

	if (!fresh)
		return STATUS_NO_MEMORY;
	mutex_lock(&gb_share_lock);
	s = gb_share_find(inode);
	st = check ? gb_share_check_locked(s, want, mode) : STATUS_SUCCESS;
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
	if (doom && !s->doomed.dentry && f->entry.dentry) {
		s->doomed = f->entry;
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

static void gb_file_put_entry(struct path *entry)
{
	if (entry->dentry)
		path_put(entry);
	memset(entry, 0, sizeof(*entry));
}

/* Look up the name that will be removed. Files of the read-only Windows image stay in any case. */
static void gb_file_keep_entry(struct gb_file *f)
{
	struct path entry = {};

	if (f->linux_path && !f->is_volume && !gb_file_in_image(f->linux_path) &&
	    kern_path(f->linux_path, 0, &entry))
		memset(&entry, 0, sizeof(entry));
	swap(f->entry, entry);
	gb_file_put_entry(&entry);
}

/* FileDispositionInformation: from now on nobody opens it, or it stays after all. */
static NTSTATUS gb_share_doom(struct gb_file *f, bool doom)
{
	struct path entry = {};

	if (doom)
		gb_file_keep_entry(f);
	if (doom && f->entry.dentry) {
		entry = f->entry;
		path_get(&entry);
	}
	mutex_lock(&gb_share_lock);
	if (f->share)
		swap(f->share->doomed, entry);
	mutex_unlock(&gb_share_lock);
	gb_file_put_entry(&entry);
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
	const bool remove = f->delete_on_close && f->entry.dentry;
	const bool now = remove && (f->delete_posix || !f->share);
	struct path gone;

	gb_share_leave(f, remove && !now, &gone);
	if (now)
		(void)gb_vfs_remove(&f->entry);
	if (gone.dentry)
		(void)gb_vfs_remove(&gone);
	gb_file_put_entry(&gone);
}

static void gb_parked_requests_sweep(void);

static void gb_file_close(PEPROCESS proc, PVOID obj, ULONG handle_count)
{
	struct gb_file *f = obj;

	(void)proc;
	if (handle_count <= 1) {
		if (f->filp)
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
	gb_folder_watch_close(f->watch);
	gb_file_free_dir_cache(f);
	gb_share_leave(f, false, &gone); /* it never got a handle */
	gb_file_put_entry(&gone);
	gb_file_put_entry(&f->entry);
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
	kfree(f->linux_path);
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

bool gb_file_in_image(const char *linux_path)
{
	char *overlay = kmalloc(PATH_MAX, GFP_KERNEL);
	/* Without memory it is safer not to write. */
	const bool inside = !overlay || gb_file_ro_to_overlay(linux_path, overlay, PATH_MAX);

	kfree(overlay);
	return inside;
}

void gb_file_unlink(const char *linux_path)
{
	(void)gb_vfs_unlink_or_rmdir(linux_path);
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
	if (f->linux_path && !f->is_volume &&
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
	err = mnt_want_write_file(filp);
	if (!err) {
		gb_folder_meaning_begin(&security, GB_CHANGE_SECURITY);
		err = vfs_setxattr(mnt_idmap(filp->f_path.mnt), file_dentry(filp),
				   GB_FILE_SD_XATTR, sd, len, 0);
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
		/* The read-only Windows image, FAT or the like: only this handle's object has it. */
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
 * like, junctions and symbolic links (nt_links.c). The data is in an extended attribute, laid out as
 * REPARSE_DATA_BUFFER. Every status below was measured on Windows 11.
 */
#define GB_FILE_RP_XATTR "user.glassbone.reparse"

#define GB_FILE_WRITE_DATA        0x0002U
#define GB_FILE_WRITE_ATTRIBUTES  0x0100U

#define GB_REPARSE_GUID_LEN       16U
#define GB_REPARSE_MAX            0x4000U     /* MAXIMUM_REPARSE_DATA_BUFFER_SIZE */
#define GB_REPARSE_TAG_MICROSOFT  0x80000000U /* others have a GUID behind the header */
#define GB_REPARSE_TAG_DIRECTORY  0x10000000U /* allowed on folders that are not empty */
#define GB_REPARSE_TAG_LAST_BAD   1U

static u32 gb_reparse_header_len(u32 tag)
{
	return sizeof(struct gb_reparse_header) +
	       (tag & GB_REPARSE_TAG_MICROSOFT ? 0U : GB_REPARSE_GUID_LEN);
}

/* The reparse data of a file, for the caller to free. NULL: it is no reparse point. */
static struct gb_reparse_header *gb_reparse_read(const struct path *p, u32 *out_len)
{
	struct mnt_idmap *idmap = mnt_idmap(p->mnt);
	ssize_t len = vfs_getxattr(idmap, p->dentry, GB_FILE_RP_XATTR, NULL, 0);
	struct gb_reparse_header *data;

	if (len < (ssize_t)sizeof(*data) || len > (ssize_t)GB_REPARSE_MAX)
		return NULL;
	data = kmalloc(len, GFP_KERNEL);
	if (data && vfs_getxattr(idmap, p->dentry, GB_FILE_RP_XATTR, data, len) != len) {
		kfree(data);
		data = NULL;
	}
	if (data && out_len)
		*out_len = (u32)len;
	return data;
}

static u32 gb_reparse_tag(const struct path *p)
{
	struct gb_reparse_header *data = gb_reparse_read(p, NULL);
	const u32 tag = data ? data->tag : 0U;

	kfree(data);
	return tag;
}

static u32 gb_reparse_attributes(u32 attrs, u32 tag)
{
	if (!tag)
		return attrs;
	return (attrs & ~GB_FILE_ATTR_NORMAL) | GB_FILE_ATTR_REPARSE_POINT |
	       (attrs & GB_FILE_ATTR_DIRECTORY ? 0U : GB_FILE_ATTR_ARCHIVE);
}

static bool gb_file_reopen_overlay_rw(struct gb_file *f);
static NTSTATUS gb_reparse_errno(int err);

/*
 * DOS attributes and the time of creation, which Linux cannot set. A file without this has the
 * usual attributes: archive, a folder none.
 */
#define GB_FILE_DOS_XATTR "user.glassbone.attrs"

struct gb_file_dos {
	u32 attrs;   /* 0: the usual ones; a file without any has GB_FILE_ATTR_NORMAL */
	u32 pad;
	u64 created; /* FILETIME, 0: when the Linux file was made */
};

static bool gb_file_dos_read(const struct path *p, struct gb_file_dos *dos)
{
	memset(dos, 0, sizeof(*dos));
	if (vfs_getxattr(mnt_idmap(p->mnt), p->dentry, GB_FILE_DOS_XATTR, dos, sizeof(*dos)) ==
	    sizeof(*dos))
		return true;
	memset(dos, 0, sizeof(*dos));
	return false;
}

static int gb_file_dos_write(const struct path *p, const struct gb_file_dos *dos)
{
	int err = mnt_want_write(p->mnt);

	if (err)
		return err;
	err = vfs_setxattr(mnt_idmap(p->mnt), p->dentry, GB_FILE_DOS_XATTR, dos, sizeof(*dos), 0);
	mnt_drop_write(p->mnt);
	return err;
}

/*
 * Nearly all files of the Windows image have the usual attributes. gbctl marks the folders with others when it imports the
 * image: asking for every file would cost a round trip each when the image is on another computer. The image never changes, so
 * one question for each folder is enough.
 */
#define GB_IMAGE_MARK_XATTR "user.glassbone.unusual"

static DEFINE_XARRAY(gb_image_folders); /* inode number: is it marked? */

static bool gb_image_folder_is_marked(const struct path *p)
{
	struct dentry *folder = dget_parent(p->dentry);
	const unsigned long number = d_inode(folder)->i_ino;
	const void *known = xa_load(&gb_image_folders, number);
	bool marked;
	u8 mark;

	if (known) {
		marked = xa_to_value(known);
	} else {
		marked = vfs_getxattr(mnt_idmap(p->mnt), folder, GB_IMAGE_MARK_XATTR, &mark, sizeof(mark)) > 0;
		(void)xa_err(xa_store(&gb_image_folders, number, xa_mk_value(marked), GFP_KERNEL));
	}
	dput(folder);
	return marked;
}

static bool gb_image_dos_read(const struct path *p, struct gb_file_dos *dos)
{
	return gb_image_folder_is_marked(p) && gb_file_dos_read(p, dos);
}

/* @copy is new in the writable layer. When it stands for something in the image it has the same attributes. */
static void gb_file_keep_attributes(const char *copy)
{
	char *image = kmalloc(PATH_MAX, GFP_KERNEL);
	struct gb_file_dos dos;
	struct path from, to;

	if (image && gb_file_overlay_to_ro(copy, image, PATH_MAX) && !kern_path(image, LOOKUP_FOLLOW, &from)) {
		if (gb_image_dos_read(&from, &dos) && !kern_path(copy, LOOKUP_FOLLOW, &to)) {
			(void)gb_file_dos_write(&to, &dos);
			path_put(&to);
		}
		path_put(&from);
	}
	kfree(image);
}

static void gb_file_look(const struct path *p, bool in_image, struct gb_file_view *v)
{
	struct inode *inode = d_inode(p->dentry);
	const bool dir = S_ISDIR(inode->i_mode);
	struct gb_file_dos dos = { 0 };
	struct kstat stat;

	gb_inode_times(inode, &v->changed, &v->accessed, &v->written);
	v->created = min(v->changed, v->written);
	v->tag = 0U;
	if (!in_image) {
		v->tag = gb_reparse_tag(p);
		(void)gb_file_dos_read(p, &dos);
		if (dos.created)
			v->created = dos.created;
		else if (!vfs_getattr(p, &stat, STATX_BTIME, AT_STATX_DONT_SYNC) &&
			 (stat.result_mask & STATX_BTIME))
			v->created = gb_ts_to_filetime(stat.btime);
	} else if (gb_image_dos_read(p, &dos) && dos.created) {
		v->created = dos.created;
	}
	if (dir)
		v->attrs = (dos.attrs & ~GB_FILE_ATTR_NORMAL) | GB_FILE_ATTR_DIRECTORY;
	else
		v->attrs = dos.attrs ? dos.attrs : GB_FILE_ATTR_ARCHIVE;
	v->attrs = gb_reparse_attributes(v->attrs, v->tag);
}

static u32 gb_file_attributes(const struct gb_file *f)
{
	struct gb_file_view v;

	if (!f->filp || f->is_volume || !f->linux_path)
		return f->is_dir ? GB_FILE_ATTR_DIRECTORY : GB_FILE_ATTR_NORMAL;
	gb_file_look(&f->filp->f_path, gb_file_in_image(f->linux_path), &v);
	return v.attrs;
}

/* A new or replaced file: what its creator asked for */
static void gb_file_start_attributes(struct gb_file *f, u32 attrs, bool existed)
{
	struct gb_file_dos dos = { 0 };

	dos.attrs = attrs & GB_FILE_ATTRS_AT_CREATE;
	if (!f->is_dir)
		dos.attrs |= GB_FILE_ATTR_ARCHIVE;
	if (existed || dos.attrs != (f->is_dir ? 0U : GB_FILE_ATTR_ARCHIVE)) {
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
	gb_file_look(file, false, &v);
	d->created = v.created;
	d->written = v.written;
	d->changed = v.changed;
	d->accessed = v.accessed;
	d->allocated = (u64)inode->i_blocks << 9;
	d->size = S_ISREG(inode->i_mode) ? i_size_read(inode) : 0;
	d->id = inode->i_ino;
	d->attributes = v.attrs;
	d->tag = v.tag;
}

static int gb_file_set_times(struct gb_file *f, struct iattr *times)
{
	int err = mnt_want_write(f->filp->f_path.mnt);

	if (err)
		return err;
	inode_lock(file_inode(f->filp));
	err = notify_change(mnt_idmap(f->filp->f_path.mnt), file_dentry(f->filp), times, NULL);
	inode_unlock(file_inode(f->filp));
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
	if (f->archived || !f->linux_path || f->is_volume)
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

	if (!f->filp || f->is_volume || !f->linux_path)
		return STATUS_SUCCESS;
	if (!(granted & GB_FILE_WRITE_ATTRIBUTES))
		return STATUS_ACCESS_DENIED;
	if (!gb_file_time_valid(&bi->CreationTime) || !gb_file_time_valid(&bi->LastAccessTime) ||
	    !gb_file_time_valid(&bi->LastWriteTime) || !gb_file_time_valid(&bi->ChangeTime) ||
	    (attrs & (f->is_dir ? GB_FILE_ATTR_TEMPORARY : GB_FILE_ATTR_DIRECTORY)))
		return STATUS_INVALID_PARAMETER;
	if (gb_file_in_image(f->linux_path) && !gb_file_reopen_overlay_rw(f))
		return f->is_dir ? STATUS_SUCCESS : GB_STATUS_WRITE_PROTECTED;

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
			return gb_reparse_errno(err);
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
	return times.ia_valid ? gb_reparse_errno(gb_file_set_times(f, &times)) : STATUS_SUCCESS;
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
	if (!NT_SUCCESS(st) || !f->filp || f->is_volume || !f->linux_path)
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

static bool gb_dir_has_entries(const char *path)
{
	struct gb_dir_any any = { .ctx.actor = gb_dir_any_filldir };
	struct file *dir = filp_open(path, O_RDONLY | O_DIRECTORY, 0);

	if (IS_ERR(dir))
		return false;
	iterate_dir(dir, &any.ctx);
	filp_close(dir, NULL);
	return any.found;
}

static NTSTATUS gb_reparse_errno(int err)
{
	switch (err) {
	case 0:
		return STATUS_SUCCESS;
	case -ENOSPC:
	case -EDQUOT:
	case -E2BIG:
	case -ERANGE:
		return GB_STATUS_DISK_FULL;
	case -ENOMEM:
		return STATUS_NO_MEMORY;
	case -EROFS:
		return GB_STATUS_WRITE_PROTECTED;
	case -EOPNOTSUPP:
		return GB_STATUS_INVALID_DEV_REQ; /* FAT and the like: no reparse points there either */
	default:
		return STATUS_ACCESS_DENIED;
	}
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
	int err;

	if (!(granted & (GB_FILE_WRITE_DATA | GB_FILE_WRITE_ATTRIBUTES)))
		return STATUS_ACCESS_DENIED;
	if (!in || in_len < sizeof(*want) || in_len > GB_REPARSE_MAX)
		return GB_STATUS_REPARSE_DATA_INVALID;
	want = memdup_user((const void __user *)(uintptr_t)in, in_len);
	if (IS_ERR(want))
		return PTR_ERR(want) == -ENOMEM ? STATUS_NO_MEMORY : STATUS_ACCESS_VIOLATION;

	mutex_lock(&f->io_lock);
	if (!f->linux_path) {
		st = GB_STATUS_INVALID_DEV_REQ;
		goto out;
	}
	have = gb_file_in_image(f->linux_path) ? NULL : gb_reparse_read(&f->filp->f_path, NULL);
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
	    gb_dir_has_entries(f->linux_path)) {
		st = GB_STATUS_DIRECTORY_NOT_EMPTY;
		goto out;
	}
	if (gb_file_in_image(f->linux_path) && !gb_file_reopen_overlay_rw(f)) {
		st = GB_STATUS_WRITE_PROTECTED;
		goto out;
	}
	err = mnt_want_write(f->filp->f_path.mnt);
	if (!err) {
		struct mnt_idmap *idmap = mnt_idmap(f->filp->f_path.mnt);

		err = remove ? vfs_removexattr(idmap, file_dentry(f->filp), GB_FILE_RP_XATTR) :
			       vfs_setxattr(idmap, file_dentry(f->filp), GB_FILE_RP_XATTR, want,
					    in_len, 0);
		mnt_drop_write(f->filp->f_path.mnt);
	}
	st = gb_reparse_errno(err);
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
	data = f->linux_path && !gb_file_in_image(f->linux_path) ?
	       gb_reparse_read(&f->filp->f_path, &len) : NULL;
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

/* What follows the volume in an NT path, "\Windows" of \Device\HarddiskVolume1\Windows. */
static char *gb_file_volume_part(char *name)
{
	static const char volume[] = "\\Device\\HarddiskVolume";
	char *p = name + sizeof(volume) - 1;

	if (!strncasecmp(name, volume, sizeof(volume) - 1)) {
		while (isdigit(*p))
			p++;
		return p;
	}
	return !strncmp(name, "\\??\\", 4) && name[4] && name[5] == ':' ? name + 6 : NULL;
}

/* Windows names a file as it is on the disk, in whatever case it was opened, and a folder
 * without a backslash at the end.
 */
static void gb_file_name_of_disk(const struct gb_file *f, char *part, size_t cap)
{
	size_t n = strlen(part), len = f->linux_path ? strlen(f->linux_path) : 0, pos, at;
	const char *disk = f->linux_path;

	while (n > 1 && part[n - 1] == '\\')
		part[--n] = 0;
	while (len > 1 && disk[len - 1] == '/')
		len--;
	/* From the end, folder by folder: the same name can have another length in another case. */
	for (pos = n, at = len; pos; pos--, at--) {
		size_t end = pos, disk_end = at;

		while (pos && part[pos - 1] != '\\')
			pos--;
		while (at && disk[at - 1] != '/')
			at--;
		if (!pos || !at || !gb_name_equal(part + pos, end - pos, disk + at, disk_end - at))
			return;
		if (pos == 1)
			break;
	}
	if (!pos || len - at + 2 > cap)
		return;
	for (pos = 1; at < len; pos++, at++)
		part[pos] = disk[at] == '/' ? '\\' : disk[at];
	part[pos] = 0;
}

/* The drive of an NT path: "\\??\\Z:\\..." is on the Linux file system, all else on C:. */
static char gb_file_drive_letter(const char *nt_path)
{
	const char *rest;
	const struct gb_volume *volume = gb_volume_of_path(nt_path, &rest);

	return volume ? volume->letter : 'C';
}

/* FILE_OBJECT.FileName, and what FileNameInformation returns: the name on its volume. */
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

static bool gb_file_set_name(struct gb_file *f, const char *nt_path)
{
	char *full = kmalloc(PATH_MAX, GFP_KERNEL), *name = kstrdup(nt_path, GFP_KERNEL);
	const char *shown = nt_path;
	WCHAR *wide = NULL;
	size_t chars;

	if (!full || !name)
		goto no_memory;
	gb_file_retire_name(f, f->nt_name);
	gb_file_retire_name(f, f->nt_name_w);
	f->nt_name = name;
	f->nt_name_w = NULL;
	if (!f->held_device)
		f->fo.device_object = gb_volume_device(gb_file_drive_letter(name));
	f->fo.file_name.Length = 0;
	f->fo.file_name.MaximumLength = 0;
	f->fo.file_name.Buffer = NULL;
	name = NULL;
	if (f->dev_kind == GB_FILE_DEV_NONE && gb_file_query_object_name(f, full, PATH_MAX))
		shown = gb_file_volume_part(full) ?: nt_path;
	chars = gb_name_to_wide(shown, strlen(shown), NULL, 0);
	wide = kmalloc_array(chars + 1, sizeof(*wide), GFP_KERNEL);
	if (!wide)
		goto no_memory;
	gb_name_to_wide(shown, strlen(shown), wide, chars);
	wide[chars] = 0;
	f->nt_name_w = wide;
	f->fo.file_name.Length = (u16)(chars * sizeof(*wide));
	f->fo.file_name.MaximumLength = (u16)((chars + 1) * sizeof(*wide));
	f->fo.file_name.Buffer = wide;
	kfree(full);
	return true;

no_memory:
	kfree(full);
	kfree(name);
	return false;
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

/* ---- Paths through links ---- */

struct gb_way {
	char *path; /* where the links lead so far: an NT path */
	unsigned int links;
};

/*
 * @path is an NT path, and what it names is not there, or it is the link @itself. If a link is in the way, @way->path is
 * where it goes on, and the caller tries again with that. Only empty folders can be links, so whatever is behind one is
 * missing, and the link is the last thing on the path that is there.
 *
 * @own: so much of the path is that of an open folder; it does not lead anywhere anymore.
 * STATUS_OBJECT_NAME_NOT_FOUND, or _PATH_ if it is not only the last name that is missing: there is no link.
 */
static NTSTATUS gb_file_next_link(struct gb_way *way, const char *path, bool itself, size_t own)
{
	const struct gb_volume *volume;
	struct gb_reparse_header *data = NULL;
	char *part, *linux_path, *found, *target = NULL;
	NTSTATUS st = STATUS_OBJECT_NAME_NOT_FOUND;
	const char *rest;
	unsigned int missing = 0;
	size_t end, root;
	u32 size = 0;

	volume = gb_volume_of_path(path, &rest);
	if (!volume)
		return st;
	root = rest - path;
	part = kstrdup(path, GFP_KERNEL);
	linux_path = kmalloc(PATH_MAX, GFP_KERNEL);
	found = kmalloc(PATH_MAX, GFP_KERNEL);
	if (!part || !linux_path || !found) {
		st = STATUS_NO_MEMORY;
		goto out;
	}
	for (end = strlen(part); end > root && part[end - 1] == '\\'; end--)
		;
	for (;;) {
		struct path p;

		if (!itself) {
			while (end > root && part[end - 1] != '\\')
				end--;
			while (end > root && part[end - 1] == '\\')
				end--;
			missing++;
		}
		itself = false;
		if (end <= root)
			break;
		part[end] = '\0';
		if (!gb_file_nt_to_linux(NULL, part, false, false, linux_path, PATH_MAX, NULL, 0) ||
		    !gb_file_resolve_ci(linux_path, found, PATH_MAX, false) || kern_path(found, LOOKUP_FOLLOW, &p))
			continue;
		if (!gb_file_in_image(found))
			data = gb_reparse_read(&p, &size);
		if (missing && !data && !d_is_dir(p.dentry))
			missing++; /* nothing can be in a file */
		path_put(&p);
		break;
	}
	if (missing > 1)
		st = GB_STATUS_OBJECT_PATH_NOT_FND;
	if (data && gb_link_is_tag(data->tag)) {
		const WCHAR *name;
		bool relative = false;
		u32 chars = 0;

		if (end <= own || ++way->links > GB_LINKS_MOST) {
			st = GB_STATUS_LINKS_NOT_RESOLVED;
			goto out;
		}
		name = gb_link_name(data, size, &chars, &relative);
		st = name ? gb_file_name_alloc(name, chars, &target) : STATUS_OBJECT_NAME_INVALID;
		if (!NT_SUCCESS(st))
			goto out;
		/* @path may be way->path itself */
		st = gb_link_follow(path, end, target, relative, found, PATH_MAX);
		if (!NT_SUCCESS(st))
			goto out;
		if (!way->path)
			way->path = kmalloc(PATH_MAX, GFP_KERNEL);
		if (way->path)
			strscpy(way->path, found, PATH_MAX);
		else
			st = STATUS_NO_MEMORY;
	}
out:
	kfree(target);
	kfree(data);
	kfree(part);
	kfree(linux_path);
	kfree(found);
	return st;
}

/* The length of the folder's name in @path, which is @name in the folder @root */
static size_t gb_file_own_length(HANDLE root, const char *name, const char *path)
{
	const size_t len = strlen(path), rel = strlen(name);

	return root && len > rel ? len - rel - 1 : 0;
}

/* The Linux path of a file that exists, also behind links. Of a link itself. For the caller, PATH_MAX bytes. */
static NTSTATUS gb_file_find(HANDLE root, const char *name, char *out)
{
	char *raw = kmalloc(PATH_MAX, GFP_KERNEL), *path = kmalloc(PATH_MAX, GFP_KERNEL);
	struct gb_way way = { };
	NTSTATUS st;

	if (!raw || !path) {
		st = STATUS_NO_MEMORY;
		goto out;
	}
	for (;;) {
		struct path p;

		if (!gb_file_nt_to_linux(root, name, false, false, raw, PATH_MAX, path, PATH_MAX)) {
			st = gb_file_unmapped_status(root, name);
			break;
		}
		if (gb_file_resolve_ci(raw, out, PATH_MAX, false) && !kern_path(out, LOOKUP_FOLLOW, &p)) {
			path_put(&p);
			st = STATUS_SUCCESS;
			break;
		}
		st = gb_file_next_link(&way, path, false, gb_file_own_length(root, name, path));
		if (!NT_SUCCESS(st))
			break;
		root = NULL;
		name = way.path;
	}
out:
	kfree(way.path);
	kfree(path);
	kfree(raw);
	return st;
}

/* With GB_STATUS_REPARSE_NOT_HANDLED, `out_info` is the tag of the reparse point. */
static NTSTATUS gb_file_open_common(HANDLE root_h, const char *nt_raw, ULONG oa_attrs,
				    ACCESS_MASK desired_access, ULONG share_mode, ULONG create_disp,
				    ULONG create_opts, u32 file_attrs, u64 ea, u32 ea_len,
				    const u8 *raw_bytes, size_t raw_len,
				    HANDLE *out_handle, u64 *out_info)
{
	char *raw_linux = NULL, *resolved = NULL, *nt_full = NULL;
	bool want_dir = (create_opts & GB_FILE_DIRECTORY_FILE) != 0;
	bool want_nondir = (create_opts & GB_FILE_NON_DIRECTORY_FILE) != 0;
	bool may_create = (create_disp == GB_FILE_SUPERSEDE || create_disp == GB_FILE_CREATE ||
			   create_disp == GB_FILE_OPEN_IF || create_disp == GB_FILE_OVERWRITE_IF);
	bool want_write = ((desired_access & 0x50000006U) != 0) || create_disp != GB_FILE_OPEN;
	bool existed = false, is_dir = false, is_volume = false;
	struct gb_storage_dev_info stor_info = { 0 };
	struct path existing_path;
	struct file *filp = NULL;
	PVOID obj = NULL;
	struct gb_file *f;
	HANDLE h = NULL;
	NTSTATUS st, share_st = STATUS_SUCCESS;
	u64 driver_info = 0;
	const bool replace = create_disp == GB_FILE_SUPERSEDE || create_disp == GB_FILE_OVERWRITE ||
			     create_disp == GB_FILE_OVERWRITE_IF;
	struct gb_way way = { };
	u32 had_attrs = 0;

	raw_linux = kmalloc(PATH_MAX, GFP_KERNEL);
	resolved = kmalloc(PATH_MAX, GFP_KERNEL);
	nt_full = kmalloc(PATH_MAX, GFP_KERNEL);
	if (!raw_linux || !resolved || !nt_full) {
		kfree(raw_linux);
		kfree(resolved);
		kfree(nt_full);
		return STATUS_NO_MEMORY;
	}

	/* Built-in devices with real File handles. */
	if (nt_raw) {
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
					st = STATUS_OBJECT_NAME_INVALID;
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
					       raw_linux, GLASSBONE_MAX_WIN_PATH,
					       nt_full, GLASSBONE_MAX_WIN_PATH)) {
			st = gb_npfs_dir_open_or_create(raw_linux, create_disp, &dev_info);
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

	if (nt_raw && !root_h && !(oa_attrs & GB_OBJ_KERNEL_HANDLE)) {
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

follow:
	is_volume = gb_file_parse_storage_device_path(root_h, nt_raw, &stor_info);

	if (!is_volume) {
		int umd_bits = gb_file_match_umd_image(root_h, nt_raw, nt_full,
						       GLASSBONE_MAX_WIN_PATH);
		if (umd_bits != 0) {
			if (want_dir) {
				st = GB_STATUS_NOT_A_DIRECTORY;
				goto out_free;
			}
			if (create_disp == GB_FILE_CREATE) {
				st = STATUS_OBJECT_NAME_COLLISION;
				goto out_free;
			}
			if (create_disp == GB_FILE_SUPERSEDE ||
			    create_disp == GB_FILE_OVERWRITE ||
			    create_disp == GB_FILE_OVERWRITE_IF ||
			    (desired_access & 0x40000006U) != 0) {
				st = STATUS_ACCESS_DENIED;
				goto out_free;
			}
			filp = gb_umd_get_filp(umd_bits);
			if (IS_ERR(filp)) {
				st = STATUS_INSUFFICIENT_RESOURCES;
				goto out_free;
			}
			if (unlikely(gb_trace_session))
				pr_info("glassbone[file]: synth-image open kind=%d '%s' comm=%s\n",
					umd_bits, nt_full, current->comm);
			resolved[0] = '\0';
			existed = true;
			is_dir = false;
			goto open_have_filp;
		}
	}

	if (is_volume) {
		if (want_dir && stor_info.is_raw_disk) {
			st = GB_STATUS_NOT_A_DIRECTORY;
			goto out_free;
		}
		if (create_disp == GB_FILE_CREATE) {
			st = STATUS_OBJECT_NAME_COLLISION;
			goto out_free;
		}
		if (gb_file_nt_to_linux(root_h, nt_raw, false, false, raw_linux, PATH_MAX,
					nt_full, PATH_MAX) &&
		    gb_file_resolve_ci(raw_linux, resolved, PATH_MAX, false)) {
			filp = filp_open(resolved, O_RDONLY | O_DIRECTORY, 0);
		} else {
			const char *drive_c = gb_drive_c_dir ? gb_drive_c_dir :
					      "/home/tom/.local/state/glassbone/drive_c";

			strscpy(nt_full, nt_raw, PATH_MAX);
			resolved[0] = '\0';
			filp = filp_open(drive_c, O_RDONLY | O_DIRECTORY, 0);
			if (IS_ERR(filp))
				filp = filp_open("/", O_RDONLY | O_DIRECTORY, 0);
		}
		if (IS_ERR(filp)) {
			st = STATUS_OBJECT_NAME_NOT_FOUND;
			goto out_free;
		}
		existed = true;
		is_dir = false;
	} else {
		if (!gb_file_nt_to_linux(root_h, nt_raw, may_create, want_write,
					 raw_linux, PATH_MAX,
					 nt_full, PATH_MAX)) {
			st = gb_file_unmapped_status(root_h, nt_raw);
			goto out_free;
		}

		if (gb_file_resolve_ci(raw_linux, resolved, PATH_MAX, may_create) &&
		    kern_path(resolved, LOOKUP_FOLLOW, &existing_path) == 0) {
			struct gb_file_view view;
			u32 tag;

			existed = true;
			is_dir = d_is_dir(existing_path.dentry);
			gb_file_look(&existing_path, gb_file_in_image(resolved), &view);
			had_attrs = view.attrs;
			tag = create_opts & GB_FILE_OPEN_REPARSE_POINT ? 0U : view.tag;
			/* Replacing the content counts as writing, replacing the file as deleting. */
			share_st = gb_share_check(d_inode(existing_path.dentry),
				gb_share_access(desired_access, gb_file_in_image(resolved)) |
				(create_disp == GB_FILE_SUPERSEDE ? GB_SHARE_DELETE :
				 create_disp == GB_FILE_OVERWRITE ||
				 create_disp == GB_FILE_OVERWRITE_IF ? GB_SHARE_WRITE : 0U),
				(u8)share_mode);
			if (!share_st && create_disp != GB_FILE_CREATE)
				share_st = gb_file_check_running(d_inode(existing_path.dentry), desired_access, create_disp,
								 create_opts);
			path_put(&existing_path);
			if (gb_link_is_tag(tag)) {
				/* What it leads to has to be of the same kind. */
				if (create_disp == GB_FILE_CREATE)
					st = STATUS_OBJECT_NAME_COLLISION;
				else if (want_dir && !is_dir)
					st = GB_STATUS_NOT_A_DIRECTORY;
				else if (want_nondir && is_dir)
					st = GB_STATUS_FILE_IS_A_DIRECTORY;
				else
					st = gb_file_next_link(&way, nt_full, true, 0);
				if (!NT_SUCCESS(st))
					goto out_free;
				want_dir = is_dir;
				want_nondir = !is_dir;
				share_st = STATUS_SUCCESS;
				had_attrs = 0;
				existed = false;
				is_dir = false;
				nt_raw = way.path;
				root_h = NULL;
				goto follow;
			}
			if (tag) {
				if (out_info)
					*out_info = tag;
				st = GB_STATUS_REPARSE_NOT_HANDLED;
				goto out_free;
			}
		} else {
			st = gb_file_next_link(&way, nt_full, false, gb_file_own_length(root_h, nt_raw, nt_full));
			if (NT_SUCCESS(st)) {
				nt_raw = way.path;
				root_h = NULL;
				goto follow;
			}
			if (st != STATUS_OBJECT_NAME_NOT_FOUND || !may_create)
				goto out_free;
		}
		if (existed && !is_dir && gb_file_names_directory(nt_raw)) {
			st = GB_STATUS_NOT_A_DIRECTORY;
			goto out_free;
		}
	}

	if (is_volume) {
		/* Storage volume / physical disk handle already opened above. */
	} else if (want_dir || is_dir) {
		if (want_nondir && is_dir) {
			st = GB_STATUS_FILE_IS_A_DIRECTORY;
			goto out_free;
		}
		if (existed && !is_dir && want_dir) {
			st = GB_STATUS_NOT_A_DIRECTORY;
			goto out_free;
		}
		if (existed && create_disp == GB_FILE_CREATE) {
			st = STATUS_OBJECT_NAME_COLLISION;
			goto out_free;
		}
		if (share_st) {
			st = share_st;
			goto out_free;
		}
		if (!existed) {
			if (!may_create) {
				st = STATUS_OBJECT_NAME_NOT_FOUND;
				goto out_free;
			}
			if (gb_vfs_mkdir_p(resolved) != 0) {
				char *ov_dir = kmalloc(PATH_MAX, GFP_KERNEL);

				if (ov_dir && gb_file_ro_to_overlay(resolved, ov_dir, PATH_MAX))
					gb_file_ensure_parent_dirs(ov_dir);
				else if (ov_dir)
					ov_dir[0] = '\0';
				if (ov_dir && ov_dir[0] && gb_vfs_mkdir_p(ov_dir) == 0) {
					strscpy(resolved, ov_dir, PATH_MAX);
					kfree(ov_dir);
				} else {
					kfree(ov_dir);
					st = GB_STATUS_OBJECT_PATH_NOT_FND;
					goto out_free;
				}
			}
		}
		filp = filp_open(resolved, O_RDONLY | O_DIRECTORY, 0);
		if (IS_ERR(filp)) {
			st = STATUS_OBJECT_NAME_NOT_FOUND;
			goto out_free;
		}
		is_dir = true;
	} else {
		int oflags = O_RDONLY;

		if (share_st) {
			st = create_disp == GB_FILE_CREATE && share_st != STATUS_DELETE_PENDING ?
			     STATUS_OBJECT_NAME_COLLISION : share_st;
			goto out_free;
		}
		/* A read-only file keeps its content. Who replaces a hidden one must know that it is. */
		if (existed && create_disp != GB_FILE_CREATE &&
		    (((had_attrs & GB_FILE_ATTR_READONLY) &&
		      (replace || (desired_access & (GB_ACCESS_WRITES | GB_ACCESS_ALL)))) ||
		     (replace && (had_attrs & ~file_attrs &
				  (GB_FILE_ATTR_HIDDEN | GB_FILE_ATTR_SYSTEM))))) {
			st = STATUS_ACCESS_DENIED;
			goto out_free;
		}
		if ((had_attrs & GB_FILE_ATTR_READONLY) && (create_opts & GB_FILE_DELETE_ON_CLOSE)) {
			st = STATUS_CANNOT_DELETE;
			goto out_free;
		}
		switch (create_disp) {
		case GB_FILE_SUPERSEDE:
		case GB_FILE_OVERWRITE_IF:
			oflags = O_RDWR | O_CREAT | O_TRUNC;
			break;
		case GB_FILE_CREATE:
			oflags = O_RDWR | O_CREAT | O_EXCL;
			break;
		case GB_FILE_OPEN_IF:
			oflags = O_RDWR | O_CREAT;
			break;
		case GB_FILE_OVERWRITE:
			oflags = O_RDWR | O_TRUNC;
			break;
		case GB_FILE_OPEN:
		default:
			oflags = want_write ? O_RDWR : O_RDONLY;
			break;
		}

		/*
		 * If opening a file on the read-only backing tree with write/create/overwrite
		 * intent, copy-up into the writable RAM overlay before opening O_RDWR.
		 */
		if (oflags != O_RDONLY) {
			char *ov_path = kmalloc(PATH_MAX, GFP_KERNEL);

			if (ov_path && gb_file_ro_to_overlay(resolved, ov_path, PATH_MAX)) {
				int ov_flags = oflags;

				gb_file_ensure_parent_dirs(ov_path);
				if (existed) {
					if (create_disp == GB_FILE_OVERWRITE ||
					    create_disp == GB_FILE_SUPERSEDE ||
					    create_disp == GB_FILE_OVERWRITE_IF) {
						ov_flags = O_RDWR | O_CREAT | O_TRUNC;
					} else {
						(void)gb_file_copy_up_if_needed(resolved, ov_path);
					}
				}
				filp = filp_open(ov_path, ov_flags | O_LARGEFILE, 0644);
				if (!IS_ERR(filp))
					strscpy(resolved, ov_path, PATH_MAX);
			}
			kfree(ov_path);
		}

		if (!filp || IS_ERR(filp))
			filp = filp_open(resolved, oflags | O_LARGEFILE, 0644);
		if (IS_ERR(filp) && PTR_ERR(filp) == -EROFS && oflags != O_RDONLY) {
			char *ov_path = kmalloc(PATH_MAX, GFP_KERNEL);

			if (ov_path && gb_file_ro_to_overlay(resolved, ov_path, PATH_MAX)) {
				int ov_flags = oflags;

				gb_file_ensure_parent_dirs(ov_path);
				if (existed) {
					if (create_disp == GB_FILE_OVERWRITE ||
					    create_disp == GB_FILE_SUPERSEDE ||
					    create_disp == GB_FILE_OVERWRITE_IF)
						ov_flags = O_RDWR | O_CREAT | O_TRUNC;
					else
						(void)gb_file_copy_up_if_needed(resolved, ov_path);
				}
				filp = filp_open(ov_path, ov_flags | O_LARGEFILE, 0644);
				if (!IS_ERR(filp))
					strscpy(resolved, ov_path, PATH_MAX);
			}
			kfree(ov_path);
		}
		/*
		 * Only fall back to O_RDONLY for non-overlay files when caller did not
		 * explicitly request data write/append (e.g. MAXIMUM_ALLOWED / metadata opens).
		 */
		if (IS_ERR(filp) && create_disp == GB_FILE_OPEN && want_write &&
		    PTR_ERR(filp) != -EROFS && (desired_access & 0x40000006U) == 0)
			filp = filp_open(resolved, O_RDONLY | O_LARGEFILE, 0);
		if (IS_ERR(filp)) {
			long err = PTR_ERR(filp);

			if (err == -EEXIST)
				st = STATUS_OBJECT_NAME_COLLISION;
			else if (err == -EISDIR)
				st = GB_STATUS_FILE_IS_A_DIRECTORY;
			else if (err == -ENOTDIR)
				st = GB_STATUS_NOT_A_DIRECTORY;
			else if (err == -EACCES || err == -EROFS)
				st = STATUS_ACCESS_DENIED;
			else
				st = STATUS_OBJECT_NAME_NOT_FOUND;
			goto out_free;
		}
		is_dir = S_ISDIR(file_inode(filp)->i_mode);
	}

open_have_filp:
	st = gb_ob_create_object(gb_io_file_object_type, NULL, oa_attrs & GB_OBJ_INHERIT,
				 NULL, sizeof(*f), &obj);
	if (!NT_SUCCESS(st)) {
		filp_close(filp, NULL);
		goto out_free;
	}
	f = obj;
	mutex_init(&f->io_lock);
	f->fo.type = 5; /* IO_TYPE_FILE */
	f->fo.size = (s16)sizeof(f->fo);
	f->fo.read_access = 1;
	f->fo.write_access = (resolved[0] && filp && (filp->f_mode & FMODE_WRITE)) ? 1 : 0;
	f->fo.shared_read = 1;
	f->fo.shared_write = 1;
	f->fo.flags = (create_opts & (GB_FILE_SYNCHRONOUS_IO_ALERT | GB_FILE_SYNCHRONOUS_IO_NONALT))
		      ? 0x00000002U : 0U; /* FO_SYNCHRONOUS_IO */
	f->fo.irp_list.Flink = &f->fo.irp_list;
	f->fo.irp_list.Blink = &f->fo.irp_list;
	f->fo.lock.Header.Type = SynchronizationEvent;
	f->fo.lock.Header.Size = sizeof(KEVENT) / sizeof(u32);
	f->fo.lock.Header.SignalState = 1;
	f->fo.lock.Header.WaitListHead.Flink = &f->fo.lock.Header.WaitListHead;
	f->fo.lock.Header.WaitListHead.Blink = &f->fo.lock.Header.WaitListHead;
	f->fo.event.Header.Type = NotificationEvent;
	f->fo.event.Header.Size = sizeof(KEVENT) / sizeof(u32);
	f->fo.event.Header.SignalState = 1;
	f->fo.event.Header.WaitListHead.Flink = &f->fo.event.Header.WaitListHead;
	f->fo.event.Header.WaitListHead.Blink = &f->fo.event.Header.WaitListHead;

	f->filp = filp;
	f->linux_path = resolved[0] ? kstrdup(resolved, GFP_KERNEL) : NULL;
	f->granted_access = desired_access ? desired_access : GB_FILE_ALL_ACCESS;
	f->mode = create_opts & GB_FILE_MODE_OPTIONS;
	f->is_dir = is_dir;
	f->is_volume = is_volume;
	if (is_volume) {
		f->vol_is_raw_disk = stor_info.is_raw_disk;
		f->vol_disk_num = stor_info.disk_num;
		f->vol_part_num = stor_info.part_num;
	}
	if (!gb_file_set_name(f, nt_full)) {
		gb_ob_dereference(obj);
		st = STATUS_INSUFFICIENT_RESOURCES;
		goto out_free;
	}
	f->delete_on_close = !is_volume && ((create_opts & GB_FILE_DELETE_ON_CLOSE) != 0);
	f->fo.delete_pending = f->delete_on_close ? 1 : 0;
	f->sync_io = (create_opts & (GB_FILE_SYNCHRONOUS_IO_ALERT |
				     GB_FILE_SYNCHRONOUS_IO_NONALT)) != 0;
	if (!is_volume && f->linux_path) {
		st = gb_share_join(f, gb_share_access(desired_access,
						      gb_file_in_image(f->linux_path)),
				   (u8)share_mode, true);
		if (!NT_SUCCESS(st)) {
			f->delete_on_close = false; /* somebody else was faster: it is theirs */
			gb_ob_dereference(obj);
			goto out_free;
		}
		if (f->delete_on_close)
			gb_file_keep_entry(f);
		if (!gb_file_in_image(f->linux_path) && (!existed || (replace && !is_dir)))
			gb_file_start_attributes(f, file_attrs, existed);
	}

	st = gb_ob_create_handle(obj, f->granted_access,
				 oa_attrs & (GB_OBJ_INHERIT | GB_OBJ_KERNEL_HANDLE), &h);
	gb_ob_dereference(obj);
	if (!NT_SUCCESS(st))
		goto out_free;

	*out_handle = h;
	if (out_info) {
		if (!existed)
			*out_info = GB_FILE_CREATED;
		else if (create_disp == GB_FILE_SUPERSEDE)
			*out_info = GB_FILE_SUPERSEDED;
		else if (create_disp == GB_FILE_OVERWRITE || create_disp == GB_FILE_OVERWRITE_IF)
			*out_info = GB_FILE_OVERWRITTEN;
		else
			*out_info = GB_FILE_OPENED;
	}
	st = STATUS_SUCCESS;

out_free:
	kfree(way.path);
	kfree(raw_linux);
	kfree(resolved);
	kfree(nt_full);
	return st;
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

	gb_file_look(&f->filp->f_path,
		     f->is_volume || !f->linux_path || gb_file_in_image(f->linux_path), &view);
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
		u64 ino = inode->i_ino;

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
		u64 ino = inode->i_ino;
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
		u64 info[3] = { 0x4742564FULL, inode->i_ino, 0ULL };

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
		st_info.file_id = (s64)inode->i_ino;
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

static ssize_t gb_file_kread_safe(struct file *filp, void *buf, size_t len, loff_t *pos);
static ssize_t gb_file_kwrite_safe(struct file *filp, const void *buf, size_t len, loff_t *pos);

/* The caller holds gb_share_lock: others who have the file open may be renaming it, too. */
static void gb_file_update_names(struct gb_file *f, const char *new_linux, const char *new_nt)
{
	if (new_linux) {
		char *nl = kstrdup(new_linux, GFP_KERNEL);

		if (nl) {
			gb_file_retire_name(f, f->linux_path);
			f->linux_path = nl;
		}
	}
	if (new_nt && new_nt[0])
		(void)gb_file_set_name(f, new_nt);
	if (f->delete_on_close) /* it may be another file now, on another file system */
		gb_file_keep_entry(f);
}

/*
 * Promote an open RO-backed file handle onto the writable RAM overlay in place.
 * Caller must hold f->io_lock.
 */
static bool gb_file_reopen_overlay_rw(struct gb_file *f)
{
	char *ov_path;
	struct file *new_filp;
	loff_t old_pos;

	if (!f || !f->filp || f->is_dir || f->is_volume || !f->linux_path)
		return false;
	ov_path = kmalloc(PATH_MAX, GFP_KERNEL);
	if (!ov_path)
		return false;
	if (!gb_file_ro_to_overlay(f->linux_path, ov_path, PATH_MAX)) {
		kfree(ov_path);
		return false;
	}
	if (gb_file_copy_up_if_needed(f->linux_path, ov_path) != 0) {
		kfree(ov_path);
		return false;
	}
	new_filp = filp_open(ov_path, O_RDWR | O_LARGEFILE, 0644);
	if (IS_ERR(new_filp)) {
		kfree(ov_path);
		return false;
	}
	old_pos = f->filp->f_pos;
	new_filp->f_pos = old_pos;
	{
		const bool shared = f->share;
		struct path gone;

		gb_share_leave(f, false, &gone);
		gb_file_put_entry(&gone);
		filp_close(f->filp, NULL);
		f->filp = new_filp;
		if (shared)
			gb_share_join(f, f->share_access, f->share_mode, false);
	}
	f->fo.write_access = 1;
	mutex_lock(&gb_share_lock);
	gb_file_update_names(f, ov_path, NULL);
	mutex_unlock(&gb_share_lock);
	kfree(ov_path);
	return true;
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
	char paths[5][PATH_MAX];
	char *linux_path;           /* the new one */
	char *image_path;           /* the same place in the image of Windows, or empty */
	char *nt_path, *folder_path, *scratch;
	const char *name;           /* the end of linux_path */
	char there[NAME_MAX + 1];   /* how the one that has the name now is spelled */
	struct path folder, target; /* target: nothing if the name is free */
	bool target_in_image;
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

/* Something that is no folder is there. */
static bool gb_file_is_plain(const char *path)
{
	struct path p;
	bool plain;

	if (!path[0] || kern_path(path, LOOKUP_FOLLOW, &p))
		return false;
	plain = !d_is_dir(p.dentry);
	path_put(&p);
	return plain;
}

/* The path of the folder that has @path */
static void gb_file_folder_of(const char *path, char *folder, size_t cap)
{
	const char *slash = strrchr(path, '/');

	snprintf(folder, cap, "%.*s", slash && slash > path ? (int)(slash - path) : 1, path);
}

static NTSTATUS gb_file_check_folder(HANDLE root)
{
	PVOID obj;
	NTSTATUS st = gb_ob_reference_by_handle(root, gb_io_file_object_type, &obj, NULL);

	if (!NT_SUCCESS(st))
		return st;
	st = ((struct gb_file *)obj)->is_dir ? STATUS_SUCCESS : GB_STATUS_OBJECT_PATH_NOT_FND;
	gb_ob_dereference(obj);
	return st;
}

/* The folder of the new name can be behind links. Other paths are left as they are. */
static NTSTATUS gb_rename_through_links(HANDLE root, const char *name, struct gb_new_name *n)
{
	size_t own = gb_file_own_length(root, name, n->nt_path);
	struct gb_way way = { };
	NTSTATUS st;

	while (NT_SUCCESS(st = gb_file_next_link(&way, n->nt_path, false, own))) {
		own = 0;
		if (!gb_file_nt_to_linux(NULL, way.path, false, false, n->linux_path, PATH_MAX, n->nt_path, PATH_MAX)) {
			st = GB_STATUS_NOT_SAME_DEVICE;
			break;
		}
	}
	kfree(way.path);
	return st == STATUS_OBJECT_NAME_NOT_FOUND || st == GB_STATUS_OBJECT_PATH_NOT_FND ? STATUS_SUCCESS : st;
}

/* Reads what the program asks for: a name alone, a whole path, or a path in the folder @root. */
static NTSTATUS gb_rename_read_name(const struct gb_file *f, HANDLE root, const char *name, struct gb_new_name *n)
{
	const char *slash;
	NTSTATUS st;
	size_t len;
	char *last;

	if (!root && name[0] != '\\') { /* it stays in its folder */
		if (!gb_file_name_is_good(name))
			return STATUS_OBJECT_NAME_INVALID;
		gb_file_folder_of(f->linux_path, n->scratch, PATH_MAX);
		snprintf(n->linux_path, PATH_MAX, "%s/%s", n->scratch, name);
		slash = strrchr(f->nt_name, '\\');
		snprintf(n->nt_path, PATH_MAX, "%.*s\\%s", slash ? (int)(slash - f->nt_name) : 0, f->nt_name, name);
	} else {
		if (root) {
			if (name[0] == '\\')
				return STATUS_INVALID_PARAMETER;
			st = gb_file_check_folder(root);
			if (!NT_SUCCESS(st))
				return st;
		}
		if (strchr(name, '/'))
			return STATUS_OBJECT_NAME_INVALID;
		if (!gb_file_nt_to_linux(root, name, false, false, n->linux_path, PATH_MAX, n->nt_path, PATH_MAX)) {
			st = gb_file_unmapped_status(root, name);
			if (st != STATUS_NOT_IMPLEMENTED)
				return st;
			return strncasecmp(name, "\\Device\\", 8) && strncasecmp(name, "\\??\\", 4) ? STATUS_OBJECT_NAME_NOT_FOUND :
												     GB_STATUS_NOT_SAME_DEVICE;
		}
		st = gb_rename_through_links(root, name, n);
		if (!NT_SUCCESS(st))
			return st;
	}
	for (len = strlen(n->nt_path); len > 1 && n->nt_path[len - 1] == '\\'; len--)
		n->nt_path[len - 1] = 0;
	for (len = strlen(n->linux_path); len > 1 && n->linux_path[len - 1] == '/'; len--)
		n->linux_path[len - 1] = 0;
	/* A name in the path may be spelled as it is on disk by now. The last one gets the spelling that was asked for. */
	last = strrchr(n->linux_path, '/');
	slash = strrchr(n->nt_path, '\\');
	if (!last || !slash || !gb_file_name_is_good(slash + 1))
		return STATUS_OBJECT_NAME_INVALID;
	if (strscpy(last + 1, slash + 1, n->linux_path + PATH_MAX - last - 1) < 0)
		return STATUS_OBJECT_NAME_INVALID;
	return STATUS_SUCCESS;
}

/*
 * Looks up the folder and what has the name now. The image of Windows is not changed: what is new in it is in folders
 * of our own, which are made as soon as there is something for them.
 */
static NTSTATUS gb_rename_look_up(struct gb_new_name *n)
{
	if (gb_file_ro_to_overlay(n->linux_path, n->image_path, PATH_MAX))
		swap(n->linux_path, n->image_path);
	else if (!gb_file_overlay_to_ro(n->linux_path, n->image_path, PATH_MAX))
		n->image_path[0] = 0;
	gb_file_folder_of(n->linux_path, n->scratch, PATH_MAX);
	if (!gb_file_resolve_ci(n->scratch, n->folder_path, PATH_MAX, false)) {
		if (!n->image_path[0])
			return GB_STATUS_OBJECT_PATH_NOT_FND;
		gb_file_folder_of(n->image_path, n->scratch, PATH_MAX);
		if (!gb_file_resolve_ci(n->scratch, n->folder_path, PATH_MAX, false) || !gb_file_is_path_dir(n->folder_path))
			return GB_STATUS_OBJECT_PATH_NOT_FND;
		gb_file_ensure_parent_dirs(n->linux_path);
		gb_file_folder_of(n->linux_path, n->scratch, PATH_MAX);
		if (!gb_file_resolve_ci(n->scratch, n->folder_path, PATH_MAX, false))
			return GB_STATUS_OBJECT_PATH_NOT_FND;
	}
	if (kern_path(n->folder_path, LOOKUP_FOLLOW | LOOKUP_DIRECTORY, &n->folder)) {
		memset(&n->folder, 0, sizeof(n->folder));
		return GB_STATUS_OBJECT_PATH_NOT_FND;
	}
	n->name = strrchr(n->linux_path, '/') + 1;
	if (gb_dirindex_find(&n->folder, n->name, strlen(n->name), n->there, sizeof(n->there), true) == GB_DIRINDEX_FOUND)
		snprintf(n->scratch, PATH_MAX, "%s/%s", n->folder_path, n->there);
	else if (n->image_path[0] && gb_file_resolve_ci(n->image_path, n->scratch, PATH_MAX, false))
		n->target_in_image = true;
	else
		return STATUS_SUCCESS;
	if (kern_path(n->scratch, 0, &n->target))
		memset(&n->target, 0, sizeof(n->target));
	return STATUS_SUCCESS;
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
static NTSTATUS gb_rename_may_replace(const struct gb_file *f, const struct gb_new_name *n, u32 flags)
{
	const struct gb_share *s = gb_share_find(d_inode(n->target.dentry));
	const bool is_dir = d_is_dir(n->target.dentry), posix = flags & GB_RENAME_POSIX;
	struct gb_file_view view;

	if (!(flags & GB_RENAME_REPLACE))
		return STATUS_OBJECT_NAME_COLLISION;
	if (s && s->doomed.dentry)
		return STATUS_DELETE_PENDING;
	if (posix && is_dir != f->is_dir)
		return is_dir ? GB_STATUS_FILE_IS_A_DIRECTORY : GB_STATUS_NOT_A_DIRECTORY;
	if (is_dir ? !posix || n->target_in_image : gb_image_runs(d_inode(n->target.dentry)))
		return STATUS_ACCESS_DENIED;
	gb_file_look(&n->target, n->target_in_image, &view);
	if (!is_dir && (view.attrs & GB_FILE_ATTR_READONLY) && !(flags & GB_RENAME_IGNORE_READONLY))
		return STATUS_ACCESS_DENIED;
	if (!s || !s->files)
		return STATUS_SUCCESS;
	if (!posix)
		return STATUS_ACCESS_DENIED;
	return s->share_delete < s->opens ? STATUS_SHARING_VIOLATION : STATUS_SUCCESS;
}

static NTSTATUS gb_rename_status(int err)
{
	switch (err) {
	case 0:
		return STATUS_SUCCESS;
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
	case -ENOSPC:
	case -EDQUOT:
		return GB_STATUS_DISK_FULL;
	case -ENOMEM:
		return STATUS_NO_MEMORY;
	default:
		return STATUS_ACCESS_DENIED;
	}
}

static NTSTATUS gb_rename_now(struct gb_file *f, struct gb_new_name *n, u32 flags)
{
	const struct path *from = &f->filp->f_path;
	const bool same = n->target.dentry == from->dentry;
	bool replace = n->target.dentry && !same;
	NTSTATUS st;
	int err;

	lockdep_assert_held(&gb_share_lock);
	if ((f->share && f->share->doomed.dentry) || (f->delete_on_close && f->delete_posix))
		return STATUS_ACCESS_DENIED; /* it goes with its old name */
	if (f->is_dir) {
		if (is_subdir(n->folder.dentry, from->dentry))
			return n->folder.dentry == from->dentry ? STATUS_INVALID_PARAMETER : STATUS_ACCESS_DENIED;
		if (gb_share_is_used_below(from->dentry))
			return STATUS_ACCESS_DENIED;
	}
	if (same && !strcmp(n->there, n->name))
		return STATUS_SUCCESS;
	if (replace) {
		st = gb_rename_may_replace(f, n, flags);
		if (!NT_SUCCESS(st))
			return st;
		/* Linux does not put a folder in place of a file, and takes two names of one file for the same. */
		if (!n->target_in_image && !d_is_dir(n->target.dentry) &&
		    (f->is_dir || d_inode(n->target.dentry) == file_inode(f->filp))) {
			err = gb_vfs_remove(&n->target);
			if (err)
				return gb_rename_status(err);
			replace = false;
		}
	}
	return gb_rename_status(gb_vfs_rename(from, &n->folder, n->name, replace));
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
	if (n->target.dentry) {
		st = gb_rename_may_replace(f, n, flags);
		if (!NT_SUCCESS(st))
			return st;
		err = n->target_in_image ? 0 : gb_vfs_remove(&n->target);
		if (err)
			return gb_rename_status(err);
	}
	snprintf(n->scratch, PATH_MAX, "%s/%s", n->folder_path, n->name);
	return gb_rename_status(gb_vfs_link(from, n->scratch));
}

/* Everybody who has the file open sees the new name. */
static void gb_rename_tell(struct gb_file *f, const struct gb_new_name *n)
{
	struct gb_file *other;

	lockdep_assert_held(&gb_share_lock);
	if (!f->share) {
		gb_file_update_names(f, n->scratch, n->nt_path);
		return;
	}
	list_for_each_entry(other, &f->share->members, share_link)
		gb_file_update_names(other, n->scratch, n->nt_path);
}

/* Another name in place of the old one (`is_link`: next to it) */
static NTSTATUS gb_file_rename_buf(struct gb_file *f, ACCESS_MASK granted, bool is_link, bool is_ex, const u8 *buf, u32 len)
{
	struct gb_new_name *n = NULL;
	char *name = NULL;
	u32 flags, bytes;
	HANDLE root;
	NTSTATUS st;

	if (len < GB_RENAME_INFO_BYTES)
		return STATUS_INFO_LENGTH_MISMATCH;
	if (!is_link && !(granted & GB_ACCESS_DELETES))
		return STATUS_ACCESS_DENIED;
	if (!f->filp || !f->linux_path || !f->nt_name || f->is_volume)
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
	n = kvzalloc(sizeof(*n), GFP_KERNEL);
	if (!n) {
		st = STATUS_NO_MEMORY;
		goto out;
	}
	n->linux_path = n->paths[0];
	n->image_path = n->paths[1];
	n->nt_path = n->paths[2];
	n->folder_path = n->paths[3];
	n->scratch = n->paths[4];
	st = gb_rename_read_name(f, root, name, n);
	if (NT_SUCCESS(st))
		st = gb_rename_look_up(n);
	if (is_link && st == GB_STATUS_OBJECT_PATH_NOT_FND && gb_file_is_plain(n->folder_path))
		st = STATUS_INVALID_PARAMETER;
	if (!NT_SUCCESS(st))
		goto out;
	/* A link that replaces the name of its own file only spells it anew. */
	if (is_link && flags & GB_RENAME_REPLACE && n->target.dentry == f->filp->f_path.dentry)
		is_link = false;
	/* A file of the image is copied, and the copy gets the name. That it is gone cannot be told. */
	if (gb_file_in_image(f->linux_path) && !gb_file_reopen_overlay_rw(f)) {
		st = STATUS_ACCESS_DENIED;
		goto out;
	}
	mutex_lock(&gb_share_lock);
	st = is_link ? gb_link_now(f, n, flags) : gb_rename_now(f, n, flags);
	if (NT_SUCCESS(st) && !is_link) {
		snprintf(n->scratch, PATH_MAX, "%s/%s", n->folder_path, n->name);
		gb_rename_tell(f, n);
	}
	mutex_unlock(&gb_share_lock);
out:
	if (n && n->target.dentry)
		path_put(&n->target);
	if (n && n->folder.dentry)
		path_put(&n->folder);
	kvfree(n);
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
		if (buf[0] && f->is_dir && f->linux_path && gb_dir_has_entries(f->linux_path))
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
		if ((flags & 1U) && f->is_dir && f->linux_path && gb_dir_has_entries(f->linux_path))
			return GB_STATUS_DIRECTORY_NOT_EMPTY;
		if ((flags & 1U) && f->filp && gb_image_runs(file_inode(f->filp)))
			return STATUS_CANNOT_DELETE;
		f->delete_on_close = (flags & 1U) != 0;
		f->delete_posix = (flags & 3U) == 3U; /* FILE_DISPOSITION_POSIX_SEMANTICS */
		f->fo.delete_pending = f->delete_on_close ? 1 : 0;
		if (f->delete_on_close)
			gb_file_keep_entry(f);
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
		if ((loff_t)alloc_sz < cur_sz) {
			rc = vfs_truncate(&f->filp->f_path, (loff_t)alloc_sz);
			if (rc == -EROFS && gb_file_reopen_overlay_rw(f))
				rc = vfs_truncate(&f->filp->f_path, (loff_t)alloc_sz);
			if (rc != 0)
				return STATUS_ACCESS_DENIED;
		}
		return STATUS_SUCCESS;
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
		rc = vfs_truncate(&f->filp->f_path, (loff_t)eof);
		if (rc == -EROFS && gb_file_reopen_overlay_rw(f))
			rc = vfs_truncate(&f->filp->f_path, (loff_t)eof);
		return rc == 0 ? STATUS_SUCCESS : STATUS_ACCESS_DENIED;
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
	const char *dir_path;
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
	/* Skip duplicates when union-scanning overlay + read-only backing dirs. */
	{
		size_t di;

		for (di = 0; di < sc->count; di++) {
			if (gb_name_equal(sc->entries[di].name, strlen(sc->entries[di].name), name,
					  namelen)) {
				kfree(cname);
				return true;
			}
		}
	}
	if (sc->count >= sc->cap) {
		size_t ncap = sc->cap ? sc->cap * 2 : 32;
		struct gb_dir_ent *grown;

		if (ncap > 524288U) {
			kfree(cname);
			return false;
		}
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

/*
 * Populate per-entry metadata AFTER iterate_dir() releases the directory's
 * i_rwsem. Calling kern_path() inside filldir self-deadlocks on btrfs/overlayfs
 * because lookup_slow() acquires i_rwsem on the same directory inode.
 */
static void gb_dir_stat_entries(const char *dir_path, struct gb_dir_ent *entries,
				size_t start, size_t end)
{
	bool in_image;
	char *full;
	size_t i;

	if (!dir_path || !entries || start >= end)
		return;
	full = kmalloc(PATH_MAX, GFP_KERNEL);
	if (!full)
		return;
	in_image = gb_file_in_image(dir_path);
	for (i = start; i < end; i++) {
		struct gb_dir_ent *e = &entries[i];
		struct path ep;

		if (!e->name || strcmp(e->name, ".") == 0 || strcmp(e->name, "..") == 0)
			continue;
		snprintf(full, PATH_MAX, "%s/%s", dir_path, e->name);
		if (kern_path(full, LOOKUP_FOLLOW, &ep) == 0) {
			struct inode *ei = d_inode(ep.dentry);

			if (ei) {
				struct gb_file_view view;

				gb_file_look(&ep, in_image, &view);
				e->created = view.created;
				e->atime = view.accessed;
				e->mtime = view.written;
				e->changed = view.changed;
				e->attrs = view.attrs;
				e->tag = view.tag;
				e->ino = ei->i_ino;
				e->size = S_ISDIR(ei->i_mode) ? 0 : (u64)i_size_read(ei);
			}
			path_put(&ep);
		}
	}
	kfree(full);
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

static ssize_t gb_file_kread_safe(struct file *filp, void *buf, size_t len, loff_t *pos)
{
	size_t bounce_sz, done = 0;
	u8 *bounce;

	if (!filp || !(filp->f_mode & FMODE_READ) || !(filp->f_mode & FMODE_CAN_READ))
		return -EBADF;
	if (!len)
		return 0;
	if (!is_vmalloc_addr(buf) && len <= SZ_64K)
		return kernel_read(filp, buf, len, pos);
	bounce_sz = min_t(size_t, len, SZ_64K);
	bounce = kvmalloc(bounce_sz, GFP_KERNEL);
	if (!bounce)
		return -ENOMEM;
	while (done < len) {
		size_t chunk = min(len - done, bounce_sz);
		ssize_t nr = kernel_read(filp, bounce, chunk, pos);

		if (nr < 0) {
			kvfree(bounce);
			return done ? (ssize_t)done : nr;
		}
		if (nr == 0)
			break;
		memcpy((u8 *)buf + done, bounce, (size_t)nr);
		done += (size_t)nr;
	}
	kvfree(bounce);
	return (ssize_t)done;
}

static ssize_t gb_file_kwrite_safe(struct file *filp, const void *buf, size_t len, loff_t *pos)
{
	size_t bounce_sz, done = 0;
	u8 *bounce;

	if (!filp || !(filp->f_mode & FMODE_WRITE) || !(filp->f_mode & FMODE_CAN_WRITE))
		return -EACCES;
	if (!len)
		return 0;
	if (!is_vmalloc_addr(buf) && len <= SZ_64K)
		return kernel_write(filp, buf, len, pos);
	bounce_sz = min_t(size_t, len, SZ_64K);
	bounce = kvmalloc(bounce_sz, GFP_KERNEL);
	if (!bounce)
		return -ENOMEM;
	while (done < len) {
		size_t chunk = min(len - done, bounce_sz);
		ssize_t nw;

		memcpy(bounce, (const u8 *)buf + done, chunk);
		nw = kernel_write(filp, bounce, chunk, pos);
		if (nw < 0) {
			kvfree(bounce);
			return done ? (ssize_t)done : nw;
		}
		if (nw == 0)
			break;
		done += (size_t)nw;
	}
	kvfree(bounce);
	return (ssize_t)done;
}

NTSTATUS gb_file_read_kernel(HANDLE file_h, PIO_STATUS_BLOCK iosb, PVOID buf,
			     ULONG len, PLARGE_INTEGER byte_off)
{
	PVOID obj = NULL;
	struct gb_file *f;
	loff_t pos;
	ssize_t nr;
	NTSTATUS st;

	if (!buf && len > 0)
		return STATUS_INVALID_PARAMETER;
	st = gb_ob_reference_by_handle(file_h, gb_io_file_object_type, &obj, NULL);
	if (!NT_SUCCESS(st))
		return st;
	f = obj;
	if (!f->filp) {
		gb_ob_dereference(obj);
		return GB_STATUS_INVALID_DEV_REQ;
	}
	mutex_lock(&f->io_lock);
	if (!(f->filp->f_mode & FMODE_READ) || !(f->filp->f_mode & FMODE_CAN_READ)) {
		mutex_unlock(&f->io_lock);
		gb_ob_dereference(obj);
		if (iosb) {
			iosb->Status = STATUS_ACCESS_DENIED;
			iosb->Information = 0;
		}
		return STATUS_ACCESS_DENIED;
	}
	pos = (byte_off && byte_off->QuadPart >= 0) ? (loff_t)byte_off->QuadPart : f->filp->f_pos;
	nr = gb_file_kread_safe(f->filp, buf, len, &pos);
	if (nr >= 0) {
		f->filp->f_pos = pos;
		f->fo.current_byte_offset = (s64)pos;
	}
	mutex_unlock(&f->io_lock);
	gb_ob_dereference(obj);

	if (nr == -EACCES || nr == -EBADF)
		st = STATUS_ACCESS_DENIED;
	else if (nr < 0)
		st = STATUS_UNSUCCESSFUL;
	else if (nr == 0 && len > 0)
		st = GB_STATUS_END_OF_FILE;
	else
		st = STATUS_SUCCESS;
	if (iosb) {
		iosb->Status = st;
		iosb->Information = (nr > 0) ? (ULONG_PTR)nr : 0;
	}
	return st;
}

NTSTATUS gb_file_write_kernel(HANDLE file_h, PIO_STATUS_BLOCK iosb, const void *buf,
			      ULONG len, PLARGE_INTEGER byte_off)
{
	PVOID obj = NULL;
	struct gb_file *f;
	loff_t pos;
	ssize_t nw;
	NTSTATUS st;

	if (!buf && len > 0)
		return STATUS_INVALID_PARAMETER;
	st = gb_ob_reference_by_handle(file_h, gb_io_file_object_type, &obj, NULL);
	if (!NT_SUCCESS(st))
		return st;
	f = obj;
	if (!f->filp) {
		gb_ob_dereference(obj);
		return GB_STATUS_INVALID_DEV_REQ;
	}
	mutex_lock(&f->io_lock);
	if (!(f->filp->f_mode & FMODE_WRITE) || !(f->filp->f_mode & FMODE_CAN_WRITE)) {
		mutex_unlock(&f->io_lock);
		gb_ob_dereference(obj);
		if (iosb) {
			iosb->Status = STATUS_ACCESS_DENIED;
			iosb->Information = 0;
		}
		return STATUS_ACCESS_DENIED;
	}
	if (byte_off && byte_off->QuadPart == -1LL)
		pos = i_size_read(file_inode(f->filp));
	else if (byte_off && byte_off->QuadPart >= 0)
		pos = (loff_t)byte_off->QuadPart;
	else
		pos = f->filp->f_pos;
	nw = gb_file_kwrite_safe(f->filp, buf, len, &pos);
	if (nw >= 0) {
		gb_file_was_written(f);
		f->filp->f_pos = pos;
		f->fo.current_byte_offset = (s64)pos;
	}
	mutex_unlock(&f->io_lock);
	gb_ob_dereference(obj);

	if (nw == -EACCES || nw == -EROFS || nw == -EBADF)
		st = STATUS_ACCESS_DENIED;
	else
		st = (nw < 0) ? STATUS_UNSUCCESSFUL : STATUS_SUCCESS;
	if (iosb) {
		iosb->Status = st;
		iosb->Information = (nw > 0) ? (ULONG_PTR)nw : 0;
	}
	return st;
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
	if (!NT_SUCCESS(st)) {
		((struct gb_file *)obj)->delete_on_close = true;
		gb_file_keep_entry(obj);
	}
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
	if ((u32)st < GB_FILE_FIRST_ERROR && st != STATUS_PENDING && f->iocp_obj && !f->sync_io &&
	    apc_ctx != 0 && !skip_iocp && !(f->completion_modes & GB_SKIP_PORT_ON_SUCCESS))
		gb_iocp_post(f->iocp_obj, f->iocp_key, apc_ctx, st, info);
	if (apc_routine && st != STATUS_PENDING && (u32)st < GB_FILE_FIRST_ERROR)
		gb_file_queue_apc(apc_routine, apc_ctx, iosb_ptr);
}

void gb_file_post_iocp(struct gb_file *f, u64 apc_ctx, NTSTATUS st, u64 info)
{
	if (f && f->iocp_obj && !f->sync_io)
		gb_iocp_post(f->iocp_obj, f->iocp_key, apc_ctx, st, info);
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
static ssize_t gb_file_move_bytes(struct file *filp, u64 user, u32 len, loff_t *pos, bool write)
{
	size_t done = 0;

	while (done < len) {
		const size_t part = min_t(size_t, len - done, MAX_RW_COUNT);
		struct iov_iter iter;
		ssize_t moved;

		iov_iter_ubuf(&iter, write ? ITER_SOURCE : ITER_DEST, (void __user *)(uintptr_t)(user + done), part);
		moved = write ? vfs_iter_write(filp, &iter, pos, 0) : vfs_iter_read(filp, &iter, pos, 0);
		if (moved < 0)
			return done && moved != -EFAULT ? (ssize_t)done : moved;
		done += moved;
		/* A pipe or a terminal gives what it has. */
		if (!moved || ((size_t)moved < part && !S_ISREG(file_inode(filp)->i_mode)))
			break;
	}
	return (ssize_t)done;
}

static ssize_t gb_file_move_user(struct file *filp, u64 user, u32 len, loff_t *pos, bool write)
{
	const bool grows = *pos + len > i_size_read(file_inode(filp));
	struct gb_folder_meaning writing;
	ssize_t moved;

	if (!write)
		return gb_file_move_bytes(filp, user, len, pos, false);
	gb_folder_meaning_begin(&writing, GB_CHANGE_WRITTEN | GB_CHANGE_ACCESSED | (grows ? GB_CHANGE_SIZE : 0));
	moved = gb_file_move_bytes(filp, user, len, pos, true);
	gb_folder_meaning_end(&writing);
	return moved;
}

#define GB_READ_ACCESS  1U
#define GB_WRITE_ACCESS 2U

#define GB_AT_THE_END      (-1LL) /* FILE_WRITE_TO_END_OF_FILE */
#define GB_AT_THE_POSITION (-2LL) /* FILE_USE_FILE_POINTER_POSITION */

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

/* NtReadFile(File, Event, ApcRoutine, ApcCtx, Iosb, Buf, Len, ByteOff, Key) */
NTSTATUS gb_svc_NtReadFile(const u64 *a)
{
	HANDLE file_h = (HANDLE)(uintptr_t)a[0];
	HANDLE ev_h = (HANDLE)(uintptr_t)a[1];
	u64 apc_ctx = a[3];
	u64 iosb_ptr = a[4];
	u64 buf_ptr = a[5];
	u32 len = (u32)a[6];
	u64 off_ptr = a[7];
	struct gb_io_request *parked = gb_io_request_resumed(a);
	ACCESS_MASK granted = 0;
	PVOID obj = NULL;
	struct gb_file *f;
	s64 req_off = -2LL;
	bool has_off = false;
	loff_t pos;
	ssize_t nr = 0;
	bool locked;
	NTSTATUS st;

	if (parked)
		return gb_io_request_waited(parked);
	if (len > 0 && !buf_ptr)
		return STATUS_ACCESS_VIOLATION;
	if (off_ptr) {
		if (copy_from_user(&req_off, (const void __user *)(uintptr_t)off_ptr,
				   sizeof(req_off)))
			return STATUS_ACCESS_VIOLATION;
		has_off = true;
	}
	st = gb_ob_reference_by_handle(file_h, gb_io_file_object_type, &obj, &granted);
	if (!NT_SUCCESS(st))
		return st;
	f = obj;
	st = gb_file_check_position(f, granted, has_off, req_off, false);
	if (!NT_SUCCESS(st)) {
		gb_ob_dereference(obj);
		return st;
	}
	if (f->pipe)
		return gb_pipe_file_read(f, granted, a);
	if (f->afd)
		return gb_afd_file_transfer(f, granted, a, false);
	if (f->dev_kind == GB_FILE_DEV_NULL)
		return gb_null_move(f, granted, a, false);
	if (f->condrv)
		return gb_condrv_file_transfer(f, granted, a, false);
	if (f->dev_kind == GB_FILE_DEV_DRIVER)
		return gb_driver_file_transfer(f, granted, a, false);
	if (!f->filp) {
		gb_file_write_iosb_user(iosb_ptr, GB_STATUS_INVALID_DEV_REQ, 0);
		gb_ob_dereference(obj);
		return GB_STATUS_INVALID_DEV_REQ;
	}
	if (!(f->filp->f_mode & FMODE_READ) || !(f->filp->f_mode & FMODE_CAN_READ)) {
		gb_file_write_iosb_user(iosb_ptr, STATUS_ACCESS_DENIED, 0);
		gb_ob_dereference(obj);
		return STATUS_ACCESS_DENIED;
	}

	mutex_lock(&f->io_lock);
	pos = (has_off && req_off >= 0) ? (loff_t)req_off : f->filp->f_pos;
	locked = gb_file_io_is_locked(f, a[8], pos, len, false);
	if (len > 0 && !locked)
		nr = gb_file_move_user(f->filp, buf_ptr, len, &pos, false);
	if (nr > 0) { /* Nothing else moves the position, not even a read of no bytes. */
		f->filp->f_pos = pos;
		f->fo.current_byte_offset = (s64)pos;
	}
	mutex_unlock(&f->io_lock);

	if (nr == -EFAULT) {
		gb_ob_dereference(obj);
		return STATUS_ACCESS_VIOLATION;
	}
	if (locked)
		st = GB_STATUS_FILE_LOCK_CONFLICT;
	else if (nr == -EACCES || nr == -EBADF)
		st = STATUS_ACCESS_DENIED;
	else if (nr == -ERESTARTSYS || nr == -EINTR) {
		gb_ob_dereference(obj);
		return STATUS_KERNEL_APC;
	} else if (nr < 0)
		st = STATUS_UNSUCCESSFUL;
	else if (nr == 0 && len > 0)
		st = GB_STATUS_END_OF_FILE;
	else
		st = STATUS_SUCCESS;

	gb_file_write_iosb_user(iosb_ptr, st, nr > 0 ? (u64)nr : 0);
	gb_file_complete_io(f, ev_h, a[2], apc_ctx, iosb_ptr, st, nr > 0 ? (u64)nr : 0);
	gb_ob_dereference(obj);
	return st;
}

/* NtWriteFile(File, Event, ApcRoutine, ApcCtx, Iosb, Buf, Len, ByteOff, Key) */
NTSTATUS gb_svc_NtWriteFile(const u64 *a)
{
	HANDLE file_h = (HANDLE)(uintptr_t)a[0];
	HANDLE ev_h = (HANDLE)(uintptr_t)a[1];
	u64 apc_ctx = a[3];
	u64 iosb_ptr = a[4];
	u64 buf_ptr = a[5];
	u32 len = (u32)a[6];
	u64 off_ptr = a[7];
	struct gb_io_request *parked = gb_io_request_resumed(a);
	ACCESS_MASK granted = 0;
	PVOID obj = NULL;
	struct gb_file *f;
	s64 req_off = -2LL;
	bool has_off = false;
	loff_t pos;
	ssize_t nw = 0;
	bool locked;
	NTSTATUS st;

	if (parked)
		return gb_io_request_waited(parked);
	if (off_ptr) {
		if (copy_from_user(&req_off, (const void __user *)(uintptr_t)off_ptr,
				   sizeof(req_off)))
			return STATUS_ACCESS_VIOLATION;
		has_off = true;
	}
	st = gb_ob_reference_by_handle(file_h, gb_io_file_object_type, &obj, &granted);
	if (!NT_SUCCESS(st))
		return st;
	f = obj;
	st = gb_file_check_position(f, granted, has_off, req_off, true);
	if (!NT_SUCCESS(st)) {
		gb_ob_dereference(obj);
		return st;
	}
	if (f->pipe)
		return gb_pipe_file_write(f, granted, a);
	if (f->afd)
		return gb_afd_file_transfer(f, granted, a, true);
	if (f->dev_kind == GB_FILE_DEV_NULL)
		return gb_null_move(f, granted, a, true);
	if (f->condrv)
		return gb_condrv_file_transfer(f, granted, a, true);
	if (f->dev_kind == GB_FILE_DEV_DRIVER)
		return gb_driver_file_transfer(f, granted, a, true);
	if (!f->filp) {
		gb_file_write_iosb_user(iosb_ptr, GB_STATUS_INVALID_DEV_REQ, 0);
		gb_ob_dereference(obj);
		return GB_STATUS_INVALID_DEV_REQ;
	}
	if (!(f->filp->f_mode & FMODE_WRITE) || !(f->filp->f_mode & FMODE_CAN_WRITE)) {
		gb_file_write_iosb_user(iosb_ptr, STATUS_ACCESS_DENIED, 0);
		gb_ob_dereference(obj);
		return STATUS_ACCESS_DENIED;
	}

	/* With a buffer that is not all there nothing is written. */
	if (len > 0 && (!buf_ptr || fault_in_readable((const char __user *)(uintptr_t)buf_ptr, len))) {
		gb_file_write_iosb_user(iosb_ptr, GB_STATUS_INVALID_USER_BUFFER, 0);
		gb_ob_dereference(obj);
		return GB_STATUS_INVALID_USER_BUFFER;
	}

	mutex_lock(&f->io_lock);
	if (gb_file_only_appends(granted) || (has_off && req_off == GB_AT_THE_END))
		pos = i_size_read(file_inode(f->filp));
	else if (has_off && req_off >= 0)
		pos = (loff_t)req_off;
	else
		pos = f->filp->f_pos;
	locked = gb_file_io_is_locked(f, a[8], pos, len, true);
	if (len > 0 && !locked)
		nw = gb_file_move_user(f->filp, buf_ptr, len, &pos, true);
	if (nw > 0) {
		gb_file_was_written(f);
		f->filp->f_pos = pos;
		f->fo.current_byte_offset = (s64)pos;
	}
	mutex_unlock(&f->io_lock);

	if (locked)
		st = GB_STATUS_FILE_LOCK_CONFLICT;
	else if (nw == -EACCES || nw == -EROFS || nw == -EBADF)
		st = STATUS_ACCESS_DENIED;
	else
		st = (nw < 0) ? STATUS_UNSUCCESSFUL : STATUS_SUCCESS;
	gb_file_write_iosb_user(iosb_ptr, st, nw > 0 ? (u64)nw : 0);
	gb_file_complete_io(f, ev_h, a[2], apc_ctx, iosb_ptr, st, nw > 0 ? (u64)nw : 0);
	gb_ob_dereference(obj);
	return st;
}

#define GB_COPY_BUFFER_SIZE   SZ_64K
#define GB_WRITE_TO_END       (-1LL) /* FILE_WRITE_TO_END_OF_FILE */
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
			n = gb_file_kread_safe(f->filp, buf, part, &pos);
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
			n = gb_file_kwrite_safe(f->filp, buf, part, &pos);
			gb_file_was_written(f);
		}
		if (n < 0) {
			kvfree(buf);
			return n == -ENOSPC ? GB_STATUS_DISK_FULL : STATUS_UNSUCCESSFUL;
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
	    (!(write && offset == GB_WRITE_TO_END) && (offset < 0 || offset % GB_FILE_SECTOR_SIZE)))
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
		mutex_lock(&f->io_lock);
		pos = offset == GB_WRITE_TO_END ? i_size_read(file_inode(f->filp)) : offset;
		st = gb_file_io_is_locked(f, a[8], pos, len, write) ? GB_STATUS_FILE_LOCK_CONFLICT :
		     len ? gb_file_move_pages(f, pages, len, pos, write, &moved) : STATUS_SUCCESS;
		mutex_unlock(&f->io_lock);
	}
	gb_file_write_iosb_user(iosb_ptr, st, moved);
	if (ev_obj)
		gb_ke_signal_object((DISPATCHER_HEADER *)ev_obj);
	if (f->iocp_obj && apc_ctx && !(a[1] & 1))
		gb_iocp_post(f->iocp_obj, f->iocp_key, apc_ctx, st, moved);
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

	mutex_lock(&dst->io_lock);
	if (dst_off == GB_WRITE_TO_END)
		dst_off = i_size_read(file_inode(dst->filp));
	while (*copied < len && !fatal_signal_pending(current)) {
		loff_t from = src_off + *copied, to = dst_off + *copied;

		nr = gb_file_kread_safe(src->filp, buf,
					min_t(u32, len - *copied, GB_COPY_BUFFER_SIZE), &from);
		if (nr <= 0)
			break;
		nw = gb_file_kwrite_safe(dst->filp, buf, (size_t)nr, &to);
		if (nw != nr)
			break;
		*copied += (u32)nr;
	}
	if (*copied) {
		dst->filp->f_pos = dst_off + *copied;
		dst->fo.current_byte_offset = (s64)dst->filp->f_pos;
	}
	mutex_unlock(&dst->io_lock);
	kvfree(buf);

	if (nr < 0)
		st = (nr == -EACCES || nr == -EBADF) ? STATUS_ACCESS_DENIED : STATUS_UNSUCCESSFUL;
	else if (nr > 0 && nw != nr)
		st = (nw == -EACCES || nw == -EROFS || nw == -EBADF) ? STATUS_ACCESS_DENIED :
		     (nw >= 0 || nw == -ENOSPC || nw == -EDQUOT) ? GB_STATUS_DISK_FULL :
		     STATUS_UNSUCCESSFUL;
	else if (!*copied)
		st = GB_STATUS_END_OF_FILE;
	if (NT_SUCCESS(st) || st == GB_STATUS_END_OF_FILE) {
		mutex_lock(&src->io_lock);
		src->filp->f_pos = src_off + *copied;
		src->fo.current_byte_offset = (s64)src->filp->f_pos;
		mutex_unlock(&src->io_lock);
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
	if (src_off < 0 || (dst_off < 0 && dst_off != GB_WRITE_TO_END) ||
	    src_off > S64_MAX - len || dst_off > S64_MAX - len) {
		st = STATUS_INVALID_PARAMETER;
		goto out;
	}
	if (gb_file_io_is_locked(src, a[7], src_off, len, false) ||
	    gb_file_io_is_locked(dst, a[8], dst_off == GB_WRITE_TO_END ?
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

		/* Union-scan overlay directory first, then read-only counterpart if any. */
		if (f->dev_kind == GB_FILE_DEV_PIPES) {
			gb_dir_scan_pipes(&sc);
		} else if (f->dev_kind == GB_FILE_DEV_NONE) {
			char *ov_dir = kmalloc(PATH_MAX, GFP_KERNEL);
			char *ro_dir = kmalloc(PATH_MAX, GFP_KERNEL);
			char *ro_res = kmalloc(PATH_MAX, GFP_KERNEL);
			const char *primary = f->linux_path ? f->linux_path : "/";
			const char *secondary = NULL;

			if (ov_dir && ro_dir && ro_res && f->linux_path) {
				if (gb_file_ro_to_overlay(f->linux_path, ov_dir, PATH_MAX)) {
					if (gb_file_resolve_ci(ov_dir, ro_res, PATH_MAX, false)) {
						primary = ro_res;
						secondary = f->linux_path;
					}
				} else if (gb_file_overlay_to_ro(f->linux_path, ro_dir, PATH_MAX)) {
					if (gb_file_resolve_ci(ro_dir, ro_res, PATH_MAX, false))
						secondary = ro_res;
				}
			}

			dir = filp_open(primary, O_RDONLY | O_DIRECTORY, 0);
			if (!IS_ERR(dir)) {
				sc.ctx.pos = 0;
				sc.dir_path = primary;
				for (;;) {
					size_t prev_seen = sc.seen;

					if (iterate_dir(dir, &sc.ctx) < 0 || sc.seen == prev_seen)
						break;
				}
				filp_close(dir, NULL);
				gb_dir_stat_entries(primary, sc.entries, 0, sc.count);
			}
			if (secondary) {
				size_t sec_start = sc.count;

				dir = filp_open(secondary, O_RDONLY | O_DIRECTORY, 0);
				if (!IS_ERR(dir)) {
					sc.ctx.pos = 0;
					sc.dir_path = secondary;
					for (;;) {
						size_t prev_seen = sc.seen;

						if (iterate_dir(dir, &sc.ctx) < 0 ||
						    sc.seen == prev_seen)
							break;
					}
					filp_close(dir, NULL);
					gb_dir_stat_entries(secondary, sc.entries,
							    sec_start, sc.count);
				}
			}
			kfree(ov_dir);
			kfree(ro_dir);
			kfree(ro_res);
		}
		kvfree(pat);
		if (sc.count > 1)
			sort(sc.entries, sc.count, sizeof(*sc.entries), gb_dir_order, NULL);
		f->dir_entries = sc.entries;
		f->dir_count = sc.count;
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
	char *resolved = NULL;
	struct path p;
	struct inode *inode;
	struct gb_file_view view;
	u64 fsz, alloc_sz;
	NTSTATUS st;
	int umd_bits;

	umd_bits = gb_file_match_umd_image(root_h, nt_name, NULL, 0);
	if (umd_bits != 0) {
		struct file *ufilp = gb_umd_get_filp(umd_bits);

		if (IS_ERR(ufilp))
			return STATUS_INSUFFICIENT_RESOURCES;
		if (unlikely(gb_trace_session))
			pr_info("glassbone[file]: synth-image stat kind=%d '%s' comm=%s\n",
				umd_bits, nt_name, current->comm);
		gb_file_look(&ufilp->f_path, true, &view);
		fsz = GB_UMD_IMAGE_SIZE;
		alloc_sz = ALIGN(fsz, 4096ULL);
		fput(ufilp);
		goto fill_out;
	}

	resolved = kmalloc(PATH_MAX, GFP_KERNEL);
	if (!resolved)
		return STATUS_NO_MEMORY;
	st = gb_file_find(root_h, nt_name, resolved);
	if (!NT_SUCCESS(st))
		goto out_free;
	if (kern_path(resolved, LOOKUP_FOLLOW, &p) != 0) {
		st = STATUS_OBJECT_NAME_NOT_FOUND;
		goto out_free;
	}
	inode = d_inode(p.dentry);
	if (!S_ISDIR(inode->i_mode) && gb_file_names_directory(nt_name)) {
		path_put(&p);
		st = GB_STATUS_NOT_A_DIRECTORY;
		goto out_free;
	}
	st = gb_share_check(inode, 0, GB_SHARE_ALL); /* nobody finds a file that is about to be deleted */
	if (!NT_SUCCESS(st)) {
		path_put(&p);
		goto out_free;
	}
	gb_file_look(&p, gb_file_in_image(resolved), &view);
	fsz = S_ISDIR(inode->i_mode) ? 0 : (u64)i_size_read(inode);
	alloc_sz = ALIGN(fsz, 4096ULL);
	path_put(&p);

fill_out:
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
	st = STATUS_SUCCESS;

out_free:
	kfree(resolved);
	return st;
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
	if (st == STATUS_NOT_IMPLEMENTED)
		st = STATUS_OBJECT_NAME_NOT_FOUND;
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
	HANDLE root_h = NULL;
	char *nt_name, *resolved;
	int err;
	NTSTATUS st;

	st = gb_file_read_oa_user(a[0], &root_h, &nt_name);
	if (!NT_SUCCESS(st))
		return st;
	resolved = kmalloc(PATH_MAX, GFP_KERNEL);
	st = resolved ? gb_file_find(root_h, nt_name, resolved) : STATUS_NO_MEMORY;
	if (!NT_SUCCESS(st))
		goto out_free;
	err = gb_vfs_unlink_or_rmdir(resolved);
	st = (err == 0) ? STATUS_SUCCESS :
	     (err == -ENOENT) ? STATUS_OBJECT_NAME_NOT_FOUND : STATUS_ACCESS_DENIED;
out_free:
	kfree(nt_name);
	kfree(resolved);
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
	mutex_lock(&f->io_lock);
	if (f->iocp_obj && !f->sync_io && !(a[1] & 1)) {
		port = f->iocp_obj;
		key = f->iocp_key;
		gb_ob_reference(port);
	}
	mutex_unlock(&f->io_lock);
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

static bool gb_cmapi_contains_ci(const char *hay, const char *ndl)
{
	size_t nlen, i;

	if (!hay || !ndl || !ndl[0])
		return false;
	nlen = strlen(ndl);
	for (; *hay; hay++) {
		for (i = 0; i < nlen; i++) {
			char a = hay[i], b = ndl[i];

			if (!a)
				return false;
			if (a >= 'A' && a <= 'Z')
				a += 32;
			if (b >= 'A' && b <= 'Z')
				b += 32;
			if (a != b)
				break;
		}
		if (i == nlen)
			return true;
	}
	return false;
}

static bool gb_cmapi_is_trace_target(const char *s)
{
	return gb_cmapi_contains_ci(s, "gbaudio") || gb_cmapi_contains_ci(s, "mmdevapi");
}

static atomic_t gb_cmapi_err_budget = ATOMIC_INIT(0);

static void gb_cmapi_trace_log(u32 ioctl_code, u32 obj_type, const char *name,
			       const void *prop_key, u32 extra, NTSTATUS inner)
{
	bool hi_prio, is_err, interesting;

	if (likely(!gb_trace_session))
		return;
	hi_prio = (ioctl_code == GB_IOCTL_DEVAPI_GET_IFACE_ALIAS ||
		   ioctl_code == GB_IOCTL_DEVAPI_OPEN_IFACE_KEY ||
		   ioctl_code == GB_IOCTL_DEVAPI_OPEN_DEV_KEY ||
		   ioctl_code == GB_IOCTL_DEVAPI_OPEN_OBJ_KEY ||
		   ioctl_code == GB_IOCTL_DEVAPI_SET_OBJ_PROP);
	is_err = (!NT_SUCCESS(inner) && inner != STATUS_BUFFER_TOO_SMALL &&
		  inner != GB_STATUS_NO_MORE_ENTRIES);
	interesting = hi_prio || is_err || gb_cmapi_is_trace_target(name);
	if (!interesting)
		return;
	if (prop_key) {
		GUID g;
		u32 pid;

		memcpy(&g, prop_key, 16);
		memcpy(&pid, (const u8 *)prop_key + 16, 4);
		if (hi_prio || (is_err && atomic_inc_return(&gb_cmapi_err_budget) <= 80))
			pr_info("glassbone[cmapi]: pid=%d comm=%s ioctl=0x%08x type=%u name='%s' key={%pUl},%u extra=0x%x -> 0x%08x\n",
				task_pid_nr(current), current->comm, ioctl_code, obj_type,
				name ? name : "", &g, pid, extra, (u32)inner);
		else
			pr_info_ratelimited("glassbone[cmapi]: pid=%d comm=%s ioctl=0x%08x type=%u name='%s' key={%pUl},%u extra=0x%x -> 0x%08x\n",
					    task_pid_nr(current), current->comm, ioctl_code, obj_type,
					    name ? name : "", &g, pid, extra, (u32)inner);
	} else if (hi_prio || (is_err && atomic_inc_return(&gb_cmapi_err_budget) <= 80)) {
		pr_info("glassbone[cmapi]: pid=%d comm=%s ioctl=0x%08x type=%u name='%s' extra=0x%x -> 0x%08x\n",
			task_pid_nr(current), current->comm, ioctl_code, obj_type,
			name ? name : "", extra, (u32)inner);
	} else {
		pr_info_ratelimited("glassbone[cmapi]: pid=%d comm=%s ioctl=0x%08x type=%u name='%s' extra=0x%x -> 0x%08x\n",
				    task_pid_nr(current), current->comm, ioctl_code, obj_type,
				    name ? name : "", extra, (u32)inner);
	}
}

static NTSTATUS gb_file_cmapi_ioctl_inner(u32 ioctl_code, u64 in_ptr, u32 in_len,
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
		gb_cmapi_trace_log(ioctl_code, obj_type, name_a, NULL, req_bytes, inner);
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
		gb_cmapi_trace_log(ioctl_code, obj_type, name_a, req + 0x1C, req_bytes, inner);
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
		gb_cmapi_trace_log(ioctl_code, obj_type, name_a, NULL, prop_id, inner);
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
		gb_cmapi_trace_log(ioctl_code, obj_type, name_a, NULL, relation, inner);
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
			gb_cmapi_trace_log(ioctl_code, obj_type, name_a, NULL, rep[2],
					   (NTSTATUS)rep[1]);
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
		gb_cmapi_trace_log(ioctl_code, obj_type, name_a, NULL, exists ? 1U : 0U,
				   exists ? STATUS_SUCCESS : STATUS_OBJECT_NAME_NOT_FOUND);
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
		gb_cmapi_trace_log(ioctl_code, obj_type, name_a, NULL, cm_flags, inner);
		kfree(name_a);
		return gb_cmapi_reply_handle(out_ptr, out_len, inner, reg_h, out_info);
	}
	default:
		if (unlikely(gb_trace_session) && atomic_inc_return(&gb_cmapi_err_budget) <= 80) {
			u8 sample[48];
			u32 slen = min_t(u32, in_len, (u32)sizeof(sample));

			memset(sample, 0, sizeof(sample));
			if (in_ptr && slen && copy_from_user(sample, u64_to_user_ptr(in_ptr), slen))
				slen = 0;
			pr_info("glassbone[cmapi]: UNHANDLED pid=%d comm=%s ioctl=0x%08x in=%u out=%u in[0..%u]=%*ph\n",
				task_pid_nr(current), current->comm, ioctl_code, in_len, out_len,
				slen, (int)slen, sample);
		}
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

static NTSTATUS gb_file_cmapi_ioctl(u32 ioctl_code, u64 in_ptr, u32 in_len,
				    u64 out_ptr, u32 out_len, u64 *out_info)
{
	NTSTATUS st = gb_file_cmapi_ioctl_inner(ioctl_code, in_ptr, in_len,
						out_ptr, out_len, out_info);

	if (!NT_SUCCESS(st) && unlikely(gb_trace_session) &&
	    atomic_inc_return(&gb_cmapi_err_budget) <= 80) {
		u8 sample[48];
		u32 slen = min_t(u32, in_len, (u32)sizeof(sample));

		memset(sample, 0, sizeof(sample));
		if (in_ptr && slen && copy_from_user(sample, u64_to_user_ptr(in_ptr), slen))
			slen = 0;
		pr_info("glassbone[cmapi]: FAIL pid=%d comm=%s ioctl=0x%08x in=%u out=%u -> st=0x%08x in[0..%u]=%*ph\n",
			task_pid_nr(current), current->comm, ioctl_code, in_len, out_len,
			(u32)st, slen, (int)slen, sample);
	}
	return st;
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
		if (NT_SUCCESS(st) && st != STATUS_PENDING && f->iocp_obj && !f->sync_io &&
		    apc_ctx != 0 && !((uintptr_t)ev_h & 1U) &&
		    !(f->completion_modes & GB_SKIP_PORT_ON_SUCCESS)) {
			const bool narrow = gb_iosb_is_narrow(iosb_ptr);
			u64 dq_info = 0;

			if (iosb_ptr &&
			    copy_from_user(&dq_info, u64_to_user_ptr(gb_iosb_address(iosb_ptr) + (narrow ? 4 : 8)),
					   narrow ? sizeof(u32) : sizeof(dq_info)))
				dq_info = 0;
			gb_iocp_post(f->iocp_obj, f->iocp_key, apc_ctx, st, dq_info);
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
	u64 changed, accessed, written;

	gb_inode_times(file_inode(f->filp), &changed, &accessed, &written);
	return changed;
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
		int got = utf8s_to_utf16s(leaf.name.name, end - (const char *)leaf.name.name, UTF16_LITTLE_ENDIAN,
					  (wchar_t *)name, ARRAY_SIZE(name));

		chars = max(got, 0);
	}
	release_dentry_name_snapshot(&leaf);
	size = ALIGN(name_at + chars * sizeof(u16), sizeof(u64));
	if (out_len < size)
		return STATUS_BUFFER_TOO_SMALL;
	record = kzalloc(size, GFP_KERNEL);
	if (!record)
		return STATUS_INSUFFICIENT_RESOURCES;

	parent = dget_parent(dentry);
	*(u32 *)record = size;
	*(u16 *)(record + 4) = id_bytes == sizeof(u64) ? GB_USN_VERSION_MIN : GB_USN_VERSION_MAX;
	p = record + 8;
	*(u64 *)p = file_inode(f->filp)->i_ino;
	*(u64 *)(p + id_bytes) = d_inode(parent)->i_ino;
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
 * points here. STATUS_NOT_IMPLEMENTED leaves the handles of devices to gbexec.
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
		st = STATUS_NOT_IMPLEMENTED;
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
	struct hlist_node of_thread; /* gb_thread_requests */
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

/* The requests that end with their thread, by its object */
static DEFINE_HASHTABLE(gb_thread_requests, 8);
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

/* The completion port a file has now: Windows looks for it when a request ends, not when it begins. */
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
	if (r->thread && !r->synchronous && !(r->to_port && READ_ONCE(f->iocp_obj) && !r->event)) {
		spin_lock(&gb_thread_requests_lock);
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

/*
 * Where the changes of a folder happen. The image of Windows is read-only: what changes below it is written to a folder
 * of the same name on the drive.
 */
static NTSTATUS gb_file_watched_folder(struct gb_file *f, struct path *folder)
{
	char *own = gb_file_in_image(f->linux_path) ? kmalloc(PATH_MAX, GFP_KERNEL) : NULL;
	struct gb_folder_meaning nothing;
	bool found = false;

	if (own && gb_file_ro_to_overlay(f->linux_path, own, PATH_MAX)) {
		gb_folder_meaning_begin(&nothing, 0); /* the folder is not new */
		gb_file_spell_parents(own);
		found = !gb_vfs_mkdir_p(own) && !kern_path(own, LOOKUP_FOLLOW, folder);
		gb_folder_meaning_end(&nothing);
	}
	kfree(own);
	if (!found) {
		*folder = f->filp->f_path;
		path_get(folder);
	}
	return STATUS_SUCCESS;
}

/* (FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock, Buffer, Length, CompletionFilter, WatchTree[, Class]) */
static NTSTATUS gb_file_watch_folder(const u64 *a, u32 form)
{
	const u32 room = (u32)a[6], filter = (u32)a[7];
	struct gb_io_request *r = gb_io_request_resumed(a);
	ACCESS_MASK granted = 0;
	struct gb_file *f;
	PVOID obj = NULL;
	struct path folder;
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
	else if (!f->is_dir || !f->filp || !f->linux_path)
		st = STATUS_INVALID_PARAMETER;
	else if (f->delete_on_close || gb_share_is_doomed(f))
		st = STATUS_DELETE_PENDING;
	else
		st = gb_file_watched_folder(f, &folder);
	if (!NT_SUCCESS(st)) {
		gb_ob_dereference(obj);
		return st;
	}
	sync = f->sync_io;
	st = gb_waiting_request(f, a, gb_folder_request_cancel, &r);
	if (NT_SUCCESS(st)) {
		r->folder = (struct gb_folder_request){ .mm = r->mm, .buffer = a[5], .room = room,
							.form = form, .done = gb_io_request_folder_done };
		st = gb_folder_watch_ask(&f->watch, &folder, filter, (u8)a[8] != 0, &r->folder);
		if (st == STATUS_PENDING)
			st = gb_waiting_request_begun(r, a, st, sync);
		else
			gb_io_request_free(r); /* refused: the event and the status block stay as they are */
	}
	path_put(&folder);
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

/*
 * NtQueryVolumeInformationFile(FileHandle, IoStatusBlock, FsInformation, Length, FsInformationClass): of the
 * pipes and the null device. STATUS_NOT_IMPLEMENTED leaves the volumes to gbexec.
 */
static u32 gb_file_host_device(const struct gb_file *f)
{
	const umode_t mode = file_inode(f->filp)->i_mode;

	if (S_ISFIFO(mode) || S_ISSOCK(mode))
		return GB_PIPE_DEVICE_TYPE;
	if (!S_ISCHR(mode))
		return 7; /* FILE_DEVICE_DISK */
	return imajor(file_inode(f->filp)) == MEM_MAJOR ? GB_NULL_DEVICE_TYPE : GB_CONDRV_DEVICE_TYPE;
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

/* A file that was only opened for its attributes may have no open file of Linux behind it. */
static NTSTATUS gb_file_disk_volume(struct gb_file *f, u32 kind, struct gb_volume_answer *answer)
{
	const char letter = f->nt_name ? gb_file_drive_letter(f->nt_name) : 0;
	struct path where;
	NTSTATUS st;

	if (f->filp)
		return gb_volume_information(letter, &f->filp->f_path, kind, answer);
	if (!f->linux_path || kern_path(f->linux_path, LOOKUP_FOLLOW, &where)) {
		if (kern_path("/", LOOKUP_FOLLOW, &where))
			return STATUS_UNSUCCESSFUL;
	}
	st = gb_volume_information(letter, &where, kind, answer);
	path_put(&where);
	return st;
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
	else
		st = gb_file_disk_volume(f, kind, &answer);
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

/* The path a file was opened with, with the device in place of the drive letter. */
static void gb_file_opened_name(const struct gb_file *f, char *out, size_t cap)
{
	const char *p = f->nt_name;

	if (f->is_volume && f->vol_is_raw_disk && strncasecmp(p, "\\Device\\", 8) != 0) {
		snprintf(out, cap, "\\Device\\Harddisk%u\\DR%u",
			 f->vol_disk_num, f->vol_disk_num);
	} else if (f->is_volume && strncasecmp(p, "\\Device\\", 8) == 0) {
		strscpy(out, p, cap);
	} else if (f->is_volume && !f->vol_is_raw_disk) {
		snprintf(out, cap, "\\Device\\HarddiskVolume%u", f->vol_part_num ? f->vol_part_num : 1U);
	} else if (gb_volume_device_path(p, out, cap)) {
		return;
	} else if (strncasecmp(p, "\\SystemRoot", 11) == 0) {
		snprintf(out, cap, "\\Device\\HarddiskVolume1\\Windows%s", p + 11);
	} else if (f->linux_path && f->linux_path[0]) {
		char win_root_buf[GLASSBONE_MAX_WIN_PATH];
		const char *win_root = gb_file_windows_root(win_root_buf, sizeof(win_root_buf));
		const char *drive_c = gb_drive_c_dir ? gb_drive_c_dir :
				      "/home/tom/.local/state/glassbone/drive_c";
		size_t wr_len = win_root ? strlen(win_root) : 0;
		size_t dc_len = strlen(drive_c);
		bool matched = false;

		if (wr_len > 0 && strncasecmp(f->linux_path, win_root, wr_len) == 0 &&
		    (f->linux_path[wr_len] == '/' || f->linux_path[wr_len] == '\0')) {
			snprintf(out, cap, "\\Device\\HarddiskVolume1\\Windows%s",
				 f->linux_path + wr_len);
			matched = true;
		} else if (dc_len > 0 && strncasecmp(f->linux_path, drive_c, dc_len) == 0 &&
			   (f->linux_path[dc_len] == '/' || f->linux_path[dc_len] == '\0')) {
			snprintf(out, cap, "\\Device\\HarddiskVolume1%s",
				 f->linux_path + dc_len);
			matched = true;
		}
		if (matched) {
			size_t i;

			for (i = 0; out[i]; i++) {
				if (out[i] == '/')
					out[i] = '\\';
			}
		} else {
			strscpy(out, p, cap);
		}
	} else {
		strscpy(out, p, cap);
	}
}

bool gb_file_query_object_name(PVOID object, char *out, size_t cap)
{
	struct gb_file *f = object;
	char *part;

	if (!object || !out || cap < 2 || !gb_io_file_object_type ||
	    !gb_ob_is_object(object) || gb_ob_type_of(object) != gb_io_file_object_type)
		return false;
	if (!f->nt_name || !f->nt_name[0])
		return false;
	gb_file_opened_name(f, out, cap);
	part = f->dev_kind == GB_FILE_DEV_NONE && !f->is_volume ? gb_file_volume_part(out) : NULL;
	/* The root folder of a volume is "\\"; without it the name is that of the volume itself. */
	if (part && !*part && cap - (part - out) > 1)
		strcpy(part, "\\");
	else if (part)
		gb_file_name_of_disk(f, part, cap - (part - out));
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

	gb_dirindex_forget();
	xa_destroy(&gb_image_folders);
	gb_parked_requests_sweep();
	gb_pipe_exit();
	gb_echo_exit();
	gb_nsi_exit();
	gb_folder_watch_exit();
	gb_lock_exit();
	gb_pagefile_exit();
	gb_umd_files_exit();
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
