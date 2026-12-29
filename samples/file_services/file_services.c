// SPDX-License-Identifier: GPL-2.0-only
/*
 * Integration tests for Stage K7b kernel File objects and file-backed Sections.
 */
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../../include/glassbone_uapi.h"

#define STATUS_SUCCESS                0x00000000U
#define STATUS_NO_MORE_FILES          0x80000006U
#define STATUS_END_OF_FILE            0xC0000011U
#define STATUS_OBJECT_NAME_NOT_FOUND  0xC0000034U
#define STATUS_OBJECT_NAME_COLLISION  0xC0000035U

#define FILE_SUPERSEDE                0U
#define FILE_OPEN                     1U
#define FILE_CREATE                   2U
#define FILE_OPEN_IF                  3U
#define FILE_OVERWRITE_IF             5U

#define FILE_DIRECTORY_FILE           0x00000001U
#define FILE_SYNCHRONOUS_IO_NONALERT  0x00000020U
#define FILE_NON_DIRECTORY_FILE       0x00000040U
#define FILE_DELETE_ON_CLOSE          0x00001000U

#define FILE_ALL_ACCESS               0x001F01FFU
#define UNBUFFERED_ACCESS 0x001F01FBU /* a file without buffering cannot be opened to append */
#define PAGE_READWRITE                0x04U
#define SEC_COMMIT                    0x08000000U
#define SECTION_ALL_ACCESS            0x000F001FU

struct ustr {
	uint16_t length;
	uint16_t maximum_length;
	uint32_t _pad;
	const uint16_t *buffer;
};

struct obj_attr {
	uint32_t length;
	uint32_t _pad0;
	uint64_t root_dir;
	const struct ustr *object_name;
	uint32_t attributes;
	uint32_t _pad1;
	uint64_t sd;
	uint64_t qos;
};

struct iosb {
	uint64_t status;
	uint64_t info;
};

struct file_basic_info {
	int64_t ctime;
	int64_t atime;
	int64_t mtime;
	int64_t chgtime;
	uint32_t attrs;
	uint32_t _pad;
};

struct file_std_info {
	int64_t alloc_size;
	int64_t eof;
	uint32_t nlinks;
	uint8_t del_pending;
	uint8_t is_dir;
	uint8_t _pad[2];
};

struct file_net_open_info {
	int64_t ctime;
	int64_t atime;
	int64_t mtime;
	int64_t chgtime;
	int64_t alloc_size;
	int64_t eof;
	uint32_t attrs;
	uint32_t _pad;
};

static int g_fd = -1;
static int g_pass = 0;
static int g_fail = 0;

static void check(int cond, const char *msg)
{
	if (cond) {
		g_pass++;
	} else {
		g_fail++;
		fprintf(stderr, "FAIL: %s\n", msg);
	}
}

static int32_t svc_lookup(const char *name)
{
	struct gb_service_lookup req;

	memset(&req, 0, sizeof(req));
	strncpy(req.name, name, sizeof(req.name) - 1);
	if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_LOOKUP, &req) < 0)
		return -1;
	return req.service;
}

static uint32_t svc_call(int32_t id, const uint64_t args[11])
{
	struct gb_service_call req;

	memset(&req, 0, sizeof(req));
	req.service = (uint32_t)id;
	memcpy(req.args, args, 11 * sizeof(uint64_t));
	if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_CALL, &req) < 0)
		return 0xC0000001U;
	return req.nt_status;
}

static uint32_t close_handle(uint64_t h)
{
	struct gb_handle_op op;

	memset(&op, 0, sizeof(op));
	op.op = GB_HANDLE_OP_CLOSE;
	op.handle = h;
	if (ioctl(g_fd, GLASSBONE_IOC_HANDLE, &op) < 0)
		return 0xC0000001U;
	return op.nt_status;
}

static void make_ustr(struct ustr *us, uint16_t *buf, const char *ascii)
{
	size_t i = 0;

	while (ascii[i]) {
		buf[i] = (uint16_t)(unsigned char)ascii[i];
		i++;
	}
	buf[i] = 0;
	us->length = (uint16_t)(i * 2);
	us->maximum_length = (uint16_t)((i + 1) * 2);
	us->_pad = 0;
	us->buffer = buf;
}

static uint32_t make_wstr_bytes(uint16_t *buf, const char *ascii)
{
	size_t i = 0;

	while (ascii[i]) {
		buf[i] = (uint16_t)(unsigned char)ascii[i];
		i++;
	}
	buf[i] = 0;
	return (uint32_t)((i + 1) * sizeof(uint16_t));
}

static int utf16_eq_ascii(const uint16_t *w, uint32_t bytes, const char *ascii)
{
	size_t i, n = bytes / sizeof(uint16_t);

	while (n > 0 && w[n - 1] == 0)
		n--;
	for (i = 0; i < n && ascii[i]; i++) {
		if (w[i] != (uint16_t)(unsigned char)ascii[i])
			return 0;
	}
	return i == n && ascii[i] == '\0';
}

static int multi_sz_has_ascii(const uint16_t *w, uint32_t bytes, const char *needle)
{
	size_t n = bytes / sizeof(uint16_t);
	size_t nlen = strlen(needle);
	size_t i = 0;

	while (i < n && w[i] != 0) {
		size_t start = i;

		while (i < n && w[i] != 0)
			i++;
		if (i - start == nlen) {
			size_t j;
			int eq = 1;

			for (j = 0; j < nlen; j++) {
				uint16_t a = w[start + j];
				uint16_t b = (uint16_t)(unsigned char)needle[j];

				if (a >= 'A' && a <= 'Z')
					a += 32;
				if (b >= 'A' && b <= 'Z')
					b += 32;
				if (a != b) {
					eq = 0;
					break;
				}
			}
			if (eq)
				return 1;
		}
		if (i < n)
			i++;
	}
	return 0;
}

static uint32_t cmapi_call(int32_t s_ioctl, uint64_t h, uint32_t code,
			   const void *in_buf, uint32_t in_len,
			   void *out_buf, uint32_t out_len, struct iosb *io)
{
	uint64_t a[11];

	memset(io, 0, sizeof(*io));
	memset(a, 0, sizeof(a));
	a[0] = h;
	a[4] = (uintptr_t)io;
	a[5] = code;
	a[6] = (uintptr_t)in_buf;
	a[7] = in_len;
	a[8] = (uintptr_t)out_buf;
	a[9] = out_len;
	return svc_call(s_ioctl, a);
}

static uint64_t open_scratch(const char *dir, const char *leaf, uint32_t access, uint32_t options)
{
	char path[192];
	uint16_t wide[192];
	struct ustr us;
	struct obj_attr oa;
	struct iosb io = { 0, 0 };
	uint64_t args[11] = { 0 }, h = 0;

	snprintf(path, sizeof(path), "%s\\%s", dir, leaf);
	make_ustr(&us, wide, path);
	memset(&oa, 0, sizeof(oa));
	oa.length = sizeof(oa);
	oa.object_name = &us;
	args[0] = (uintptr_t)&h;
	args[1] = access;
	args[2] = (uintptr_t)&oa;
	args[3] = (uintptr_t)&io;
	args[6] = 7; /* share everything */
	args[7] = FILE_OPEN_IF;
	args[8] = FILE_NON_DIRECTORY_FILE | options;
	return svc_call(svc_lookup("NtCreateFile"), args) == STATUS_SUCCESS ? h : 0;
}

#define OWNER_INFO       1U
#define DACL_INFO        4U
#define SE_DACL_PRESENT  0x0004U
#define SE_PROTECTED     0x1000U /* takes nothing over from the parent folder */
#define SD_ROOM          256U

/* An owner and an access list with one entry, absolute, as CreateDirectory gets it */
struct own_security {
	struct { uint8_t revision, zero; uint16_t control; uint32_t pad; uint64_t owner, group, sacl, dacl; } sd;
	struct { uint8_t revision, zero; uint16_t size, count, zero2; } acl;
	struct { uint8_t type, flags; uint16_t size; uint32_t mask; uint8_t sid[12]; } ace;
	uint8_t owner[12];
};

static void make_security(struct own_security *s, uint8_t rid, uint32_t mask)
{
	const uint8_t sid[12] = { 1, 1, 0, 0, 0, 0, 0, 5, rid }; /* S-1-5-rid */

	memset(s, 0, sizeof(*s));
	s->sd.revision = 1;
	s->sd.control = SE_DACL_PRESENT | SE_PROTECTED;
	s->sd.owner = (uintptr_t)s->owner;
	s->sd.dacl = (uintptr_t)&s->acl;
	s->acl.revision = 2;
	s->acl.size = sizeof(s->acl) + sizeof(s->ace);
	s->acl.count = 1;
	s->ace.flags = 3; /* inherited by files and folders */
	s->ace.size = sizeof(s->ace);
	s->ace.mask = mask;
	memcpy(s->ace.sid, sid, sizeof(sid));
	memcpy(s->owner, sid, sizeof(sid));
}

static uint32_t open_secured(const char *path, uint32_t disposition, uint32_t options,
			     const struct own_security *security, uint64_t *h)
{
	uint16_t wide[192];
	struct ustr us;
	struct obj_attr oa = { .length = sizeof(oa), .object_name = &us };
	struct iosb io = { 0, 0 };
	uint64_t args[11] = { (uintptr_t)h, FILE_ALL_ACCESS, (uintptr_t)&oa, (uintptr_t)&io };

	*h = 0;
	make_ustr(&us, wide, path);
	oa.sd = security ? (uintptr_t)&security->sd : 0;
	args[6] = 7; /* share everything */
	args[7] = disposition;
	args[8] = options | FILE_SYNCHRONOUS_IO_NONALERT;
	return svc_call(svc_lookup("NtCreateFile"), args);
}

/* Whether a new handle finds this owner and access list, and the marks of a list of its own. */
static int has_security(const char *path, uint32_t options, uint8_t rid, uint32_t mask)
{
	struct own_security want;
	uint64_t h;
	uint8_t sd[SD_ROOM] = { 0 };
	uint32_t need = 0, owner, dacl, st;
	uint16_t control;

	if (open_secured(path, FILE_OPEN, options, NULL, &h) != STATUS_SUCCESS)
		return 0;
	{
		uint64_t args[11] = { h, OWNER_INFO | DACL_INFO, (uintptr_t)sd, sizeof(sd),
				      (uintptr_t)&need };

		st = svc_call(svc_lookup("NtQuerySecurityObject"), args);
	}
	close_handle(h);
	make_security(&want, rid, mask);
	memcpy(&control, sd + 2, sizeof(control));
	memcpy(&owner, sd + 4, sizeof(owner));
	memcpy(&dacl, sd + 16, sizeof(dacl));
	return st == STATUS_SUCCESS && need <= sizeof(sd) && owner && dacl &&
	       owner + sizeof(want.owner) <= need && dacl + want.acl.size <= need &&
	       (control & (SE_DACL_PRESENT | SE_PROTECTED)) == (SE_DACL_PRESENT | SE_PROTECTED) &&
	       !memcmp(sd + owner, want.owner, sizeof(want.owner)) &&
	       !memcmp(sd + dacl, &want.acl, sizeof(want.acl)) &&
	       !memcmp(sd + dacl + sizeof(want.acl), &want.ace, sizeof(want.ace));
}

/* Security belongs to the file, not to the handle: Explorer refuses a Recycle Bin without it. */
static void test_file_security(const char *dir)
{
	const uint32_t kinds[] = { FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE };
	struct own_security security;
	char path[160];
	uint64_t h;

	for (unsigned i = 0; i < 2; i++) {
		snprintf(path, sizeof(path), "%s\\secured%u", dir, i);
		make_security(&security, 18, FILE_ALL_ACCESS);
		check(open_secured(path, FILE_CREATE, kinds[i], &security, &h) == STATUS_SUCCESS,
		      "a file or folder with its own security is created");
		close_handle(h);
		check(has_security(path, kinds[i], 18, FILE_ALL_ACCESS),
		      "a later handle finds the security given at creation");

		make_security(&security, 19, 0x001200A9U /* read and execute */);
		check(open_secured(path, FILE_OPEN, kinds[i], &security, &h) == STATUS_SUCCESS,
		      "the file or folder opens again");
		check(has_security(path, kinds[i], 18, FILE_ALL_ACCESS),
		      "opening does not change the security");
		{
			uint64_t args[11] = { h, OWNER_INFO | DACL_INFO, (uintptr_t)&security.sd };

			check(svc_call(svc_lookup("NtSetSecurityObject"), args) == STATUS_SUCCESS,
			      "the security of a file is set");
		}
		close_handle(h);
		check(has_security(path, kinds[i], 19, 0x001200A9U),
		      "a later handle finds the security set last");

		check(open_secured(path, FILE_OPEN, kinds[i] | FILE_DELETE_ON_CLOSE, NULL, &h) ==
		      STATUS_SUCCESS, "it opens for deletion");
		close_handle(h);
		security.sd.revision = 9;
		check(open_secured(path, FILE_CREATE, kinds[i], &security, &h) == 0xC0000059U,
		      "an unknown descriptor revision is STATUS_REVISION_MISMATCH");
		check(open_secured(path, FILE_OPEN, kinds[i], NULL, &h) == STATUS_OBJECT_NAME_NOT_FOUND,
		      "and nothing is created");
	}
}

#define COPY_SIZE    200000U /* more than one internal buffer */
#define UNTOUCHED    0x5555U

#define MOUNTDEV_QUERY_DEVICE_NAME  0x004D0008U
#define FSCTL_GET_REPARSE_POINT     0x000900A8U

/* What GetVolumeNameForVolumeMountPoint and GetVolumePathName ask, as measured on Windows 11 */
static void test_mount_queries(void)
{
	static const struct {
		const char *path, *device; /* no device: a file or a folder */
	} cases[] = {
		{ "\\??\\C:", "\\Device\\HarddiskVolume1" },
		{ "\\??\\X:", "\\Device\\HarddiskVolume1" }, /* the image's own registry names X: */
		{ "\\Device\\Harddisk0\\DR0", "\\Device\\Harddisk0\\DR0" },
		{ "\\??\\C:\\", NULL },
		{ "\\??\\C:\\Windows", NULL },
		{ "\\??\\C:\\Windows\\System32\\ntdll.dll", NULL },
	};
	int32_t s_open = svc_lookup("NtOpenFile"), s_ioctl = svc_lookup("NtDeviceIoControlFile");
	int32_t s_fsctl = svc_lookup("NtFsControlFile");
	uint32_t i, st;

	check(s_fsctl >= 0, "NtFsControlFile is a kernel service");
	for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		uint32_t bytes = cases[i].device ? 2 * (uint32_t)strlen(cases[i].device) : 0;
		struct {
			uint16_t bytes, name[127];
		} reply;
		uint16_t wide[128];
		struct ustr us;
		struct obj_attr oa = { .length = sizeof(oa), .object_name = &us, .attributes = 0x40 };
		struct iosb io = { 0, 0 };
		uint64_t args[11] = { 0 }, h = 0;

		make_ustr(&us, wide, cases[i].path);
		args[0] = (uintptr_t)&h;
		args[1] = 0x00100080U; /* SYNCHRONIZE | FILE_READ_ATTRIBUTES */
		args[2] = (uintptr_t)&oa;
		args[3] = (uintptr_t)&io;
		args[4] = 7;
		args[5] = FILE_SYNCHRONOUS_IO_NONALERT;
		st = svc_call(s_open, args);
		check(st == STATUS_SUCCESS && h, cases[i].path);
		if (st || !h)
			continue;

		memset(&reply, 0xa5, sizeof(reply));
		memset(args, 0, sizeof(args));
		args[0] = h;
		args[4] = (uintptr_t)&io;
		args[5] = MOUNTDEV_QUERY_DEVICE_NAME;
		args[8] = (uintptr_t)&reply;
		args[9] = sizeof(reply);
		st = svc_call(s_ioctl, args);
		if (!cases[i].device) {
			check(st == 0xC000000DU, "a file or folder has no device name");
		} else {
			check(st == STATUS_SUCCESS && io.info == bytes + 2 && reply.bytes == bytes &&
			      utf16_eq_ascii(reply.name, bytes, cases[i].device),
			      "a volume tells its device name");
			memset(&reply, 0xa5, sizeof(reply));
			args[9] = 4;
			st = svc_call(s_ioctl, args);
			check(st == 0x80000005U && io.info == 2 && reply.bytes == bytes &&
			      reply.name[0] == 0xa5a5, "a small buffer gets the length only");
			args[9] = 2;
			check(svc_call(s_ioctl, args) == 0xC000000DU,
			      "a buffer below the smallest reply is refused");
		}

		io.status = UNTOUCHED;
		io.info = UNTOUCHED;
		args[5] = FSCTL_GET_REPARSE_POINT;
		args[9] = 28;
		st = svc_call(s_fsctl, args);
		check(st == (cases[i].device ? 0xC0000010U : 0xC0000275U),
		      "a volume has no reparse point, a file or folder is not one");
		args[9] = 0;
		st = svc_call(s_fsctl, args);
		check(st == (cases[i].device ? 0xC0000010U : 0xC00000E8U),
		      "the reparse point query needs an output buffer");
		check(io.status == UNTOUCHED && io.info == UNTOUCHED,
		      "a refused control leaves the status block alone");
		close_handle(h);
	}
}

#define LOCK_NOT_GRANTED     0xC0000055U
#define RANGE_NOT_LOCKED     0xC000007EU
#define FILE_LOCK_CONFLICT   0xC0000054U
#define INVALID_LOCK_RANGE   0xC00001A1U
#define STATUS_CANCELLED     0xC0000120U
#define STATUS_PENDING       0x00000103U

static uint32_t lock_file(uint64_t h, uint64_t offset, uint64_t length, uint32_t key, int exclusive,
			  int wait, uint64_t event, struct iosb *io)
{
	uint64_t args[11] = { h, event, 0, 0, (uintptr_t)io, (uintptr_t)&offset, (uintptr_t)&length,
			      key, !wait, exclusive };

	return svc_call(svc_lookup("NtLockFile"), args);
}

static uint32_t unlock_file(uint64_t h, uint64_t offset, uint64_t length, uint32_t key)
{
	struct iosb io;
	uint64_t args[11] = { h, (uintptr_t)&io, (uintptr_t)&offset, (uintptr_t)&length, key };

	return svc_call(svc_lookup("NtUnlockFile"), args);
}

static uint32_t transfer(const char *service, uint64_t h, int64_t offset, uint32_t bytes, uint32_t *key)
{
	static uint8_t data[16];
	struct iosb io;
	uint64_t args[11] = { h, 0, 0, 0, (uintptr_t)&io, (uintptr_t)data, bytes, (uintptr_t)&offset,
			      (uintptr_t)key };

	return svc_call(svc_lookup(service), args);
}

struct lock_waiter {
	uint64_t handle;
	uint32_t status;
	struct iosb io;
};

static void *wait_for_lock(void *arg)
{
	struct lock_waiter *w = arg;

	w->status = lock_file(w->handle, 0, 10, 0, 1, 1, 0, &w->io);
	return NULL;
}

/* Byte range locks as measured on Windows 11 */
static void test_file_locks(const char *dir)
{
	/* L lock, U unlock, R read, W write; upper case A or B is the handle; x exclusive, s shared */
	static const struct {
		char what, handle, kind;
		uint64_t offset, length;
		uint32_t key, status;
		const char *why;
	} steps[] = {
		{ 'L', 'A', 'x', 0, 10, 0, 0, "a free range is locked" },
		{ 'L', 'B', 'x', 5, 5, 0, LOCK_NOT_GRANTED, "an overlapping exclusive lock is refused" },
		{ 'L', 'A', 'x', 0, 10, 0, LOCK_NOT_GRANTED, "also for the owner itself" },
		{ 'L', 'A', 's', 0, 10, 0, 0, "the owner may add a shared lock" },
		{ 'L', 'B', 's', 0, 10, 0, LOCK_NOT_GRANTED, "others may not" },
		{ 'L', 'B', 'x', 10, 10, 0, 0, "the range next to it is free" },
		{ 'R', 'A', 0, 0, 4, 0, 0, "the owner reads its range" },
		{ 'R', 'B', 0, 0, 4, 0, FILE_LOCK_CONFLICT, "others do not" },
		{ 'W', 'A', 0, 0, 4, 0, FILE_LOCK_CONFLICT, "its own shared lock keeps the owner from writing" },
		{ 'U', 'B', 0, 0, 10, 0, RANGE_NOT_LOCKED, "a lock of others cannot be unlocked" },
		{ 'U', 'A', 0, 0, 5, 0, RANGE_NOT_LOCKED, "nor a part of a range" },
		{ 'U', 'A', 0, 0, 10, 7, RANGE_NOT_LOCKED, "nor with another key" },
		{ 'U', 'A', 0, 0, 10, 0, 0, "the exclusive lock goes first" },
		{ 'L', 'B', 's', 0, 10, 0, 0, "the shared one is left and can be shared" },
		{ 'W', 'A', 0, 0, 4, 0, FILE_LOCK_CONFLICT, "nobody writes under shared locks" },
		{ 'R', 'B', 0, 0, 4, 0, 0, "everybody reads" },
		{ 'U', 'A', 0, 0, 10, 0, 0, "unlock the shared lock" },
		{ 'U', 'A', 0, 0, 10, 0, RANGE_NOT_LOCKED, "only once" },
		{ 'U', 'B', 0, 0, 10, 0, 0, "unlock" },
		{ 'U', 'B', 0, 10, 10, 0, 0, "unlock" },
		{ 'L', 'A', 'x', 0, 4, 7, 0, "a lock with a key" },
		{ 'R', 'A', 0, 0, 4, 0, FILE_LOCK_CONFLICT, "belongs to the key" },
		{ 'R', 'A', 0, 0, 4, 7, 0, "and is read with it" },
		{ 'U', 'A', 0, 0, 4, 7, 0, "and unlocked with it" },
		{ 'L', 'B', 'x', 10, 10, 0, 0, "empty ranges:" },
		{ 'L', 'A', 'x', 10, 0, 0, 0, "are free at the start of a range" },
		{ 'L', 'A', 'x', 11, 0, 0, LOCK_NOT_GRANTED, "conflict inside it" },
		{ 'L', 'A', 's', 19, 0, 0, LOCK_NOT_GRANTED, "up to its last byte" },
		{ 'L', 'A', 'x', 20, 0, 0, 0, "and are free at its end" },
		{ 'U', 'A', 0, 10, 0, 0, 0, "unlock" },
		{ 'U', 'A', 0, 20, 0, 0, 0, "unlock" },
		{ 'U', 'B', 0, 10, 10, 0, 0, "unlock" },
		{ 'L', 'A', 'x', 5, 0, 0, 0, "an empty lock" },
		{ 'L', 'B', 'x', 5, 0, 0, 0, "does not conflict with another empty one" },
		{ 'L', 'B', 'x', 0, 10, 0, LOCK_NOT_GRANTED, "but with a range around it" },
		{ 'R', 'B', 0, 4, 4, 0, FILE_LOCK_CONFLICT, "and with reads" },
		{ 'U', 'A', 0, 5, 0, 0, 0, "unlock" },
		{ 'U', 'B', 0, 5, 0, 0, 0, "unlock" },
		{ 'L', 'A', 'x', 0, UINT64_MAX, 0, 0, "a range up to the end of all bytes" },
		{ 'L', 'B', 'x', UINT64_MAX, 1, 0, 0, "leaves the very last one" },
		{ 'U', 'A', 0, 0, UINT64_MAX, 0, 0, "unlock" },
		{ 'U', 'B', 0, UINT64_MAX, 1, 0, 0, "unlock" },
		{ 'L', 'A', 'x', 10, UINT64_MAX, 0, INVALID_LOCK_RANGE, "a range must not wrap around" },
	};
	uint64_t a = open_scratch(dir, "locks.bin", FILE_ALL_ACCESS, FILE_SYNCHRONOUS_IO_NONALERT);
	uint64_t b = open_scratch(dir, "locks.bin", FILE_ALL_ACCESS, FILE_SYNCHRONOUS_IO_NONALERT);
	uint64_t c, attributes, async, event = 0, args[11] = { 0 };
	int64_t no_time = 0, second = -10000000LL;
	struct lock_waiter waiter = { .handle = b };
	struct iosb io;
	pthread_t thread;
	uint32_t i, st;

	check(svc_lookup("NtLockFile") >= 0 && svc_lookup("NtUnlockFile") >= 0 && a && b,
	      "locks are a kernel service");
	transfer("NtWriteFile", a, 0, 16, NULL);
	transfer("NtWriteFile", a, 16, 16, NULL);
	for (i = 0; i < sizeof(steps) / sizeof(steps[0]); i++) {
		uint64_t h = steps[i].handle == 'A' ? a : b;
		uint32_t key = steps[i].key;

		io.status = io.info = UNTOUCHED;
		switch (steps[i].what) {
		case 'L':
			st = lock_file(h, steps[i].offset, steps[i].length, key, steps[i].kind == 'x', 0, 0, &io);
			check((uint32_t)io.status == steps[i].status && !io.info, "the status block tells the same");
			break;
		case 'U':
			st = unlock_file(h, steps[i].offset, steps[i].length, key);
			break;
		default:
			st = transfer(steps[i].what == 'R' ? "NtReadFile" : "NtWriteFile", h,
				      (int64_t)steps[i].offset, (uint32_t)steps[i].length, key ? &key : NULL);
		}
		check(st == steps[i].status, steps[i].why);
	}

	attributes = open_scratch(dir, "locks.bin", 0x00100080U, FILE_SYNCHRONOUS_IO_NONALERT);
	check(lock_file(attributes, 0, 1, 0, 1, 0, 0, &io) == 0xC0000022U, "a lock needs the right to read or write");
	close_handle(attributes);

	c = open_scratch(dir, "locks.bin", FILE_ALL_ACCESS, FILE_SYNCHRONOUS_IO_NONALERT);
	lock_file(c, 0, 10, 0, 1, 0, 0, &io);
	check(lock_file(b, 0, 10, 0, 1, 0, 0, &io) == LOCK_NOT_GRANTED, "a third handle holds the range");
	close_handle(c);
	check(lock_file(b, 0, 10, 0, 1, 0, 0, &io) == STATUS_SUCCESS, "closing it gives the range back");
	unlock_file(b, 0, 10, 0);

	/* A synchronous handle waits in the call. */
	lock_file(a, 0, 10, 0, 1, 0, 0, &io);
	waiter.status = UNTOUCHED;
	pthread_create(&thread, NULL, wait_for_lock, &waiter);
	usleep(50000);
	check(__atomic_load_n(&waiter.status, __ATOMIC_ACQUIRE) == UNTOUCHED, "a second owner waits");
	unlock_file(a, 0, 10, 0);
	pthread_join(thread, NULL);
	check(waiter.status == STATUS_SUCCESS && !waiter.io.status && !waiter.io.info,
	      "and has the lock once it is free");
	check(lock_file(a, 0, 10, 0, 1, 0, 0, &io) == LOCK_NOT_GRANTED, "it does hold it");
	unlock_file(b, 0, 10, 0);

	/* An asynchronous one answers STATUS_PENDING and tells the end by the event. */
	async = open_scratch(dir, "locks.bin", FILE_ALL_ACCESS & ~0x00100000U, 0);
	args[0] = (uintptr_t)&event;
	args[1] = 0x1F0003;
	args[4] = 1;
	svc_call(svc_lookup("NtCreateEvent"), args);
	lock_file(a, 0, 10, 0, 1, 0, 0, &io);
	check(lock_file(async, 0, 10, 0, 1, 0, event, &io) == LOCK_NOT_GRANTED, "without waiting it is refused");
	memset(args, 0, sizeof(args));
	args[0] = event;
	args[2] = (uintptr_t)&no_time;
	check(svc_call(svc_lookup("NtWaitForSingleObject"), args) == STATUS_SUCCESS, "which sets the event");
	io.status = io.info = UNTOUCHED;
	check(lock_file(async, 0, 10, 0, 1, 1, event, &io) == STATUS_PENDING && io.status == UNTOUCHED &&
	      svc_call(svc_lookup("NtWaitForSingleObject"), args) == 0x102U, "a wait is pending");
	unlock_file(a, 0, 10, 0);
	args[2] = (uintptr_t)&second;
	check(svc_call(svc_lookup("NtWaitForSingleObject"), args) == STATUS_SUCCESS && !io.status && !io.info,
	      "and ends with the lock");
	unlock_file(async, 0, 10, 0);
	lock_file(a, 0, 10, 0, 1, 0, 0, &io);
	io.status = UNTOUCHED;
	st = lock_file(async, 0, 10, 0, 1, 1, event, &io);
	{
		struct iosb cancel;
		uint64_t cargs[11] = { async, (uintptr_t)&io, (uintptr_t)&cancel };

		check(st == STATUS_PENDING && svc_call(svc_lookup("NtCancelIoFileEx"), cargs) == STATUS_SUCCESS &&
		      svc_call(svc_lookup("NtWaitForSingleObject"), args) == STATUS_SUCCESS &&
		      (uint32_t)io.status == STATUS_CANCELLED, "a cancelled wait ends without it");
		check(svc_call(svc_lookup("NtCancelIoFileEx"), cargs) == 0xC0000225U, "and is gone");
	}
	close_handle(event);
	close_handle(async);
	close_handle(a);
	close_handle(b);
	c = open_scratch(dir, "locks.bin", FILE_ALL_ACCESS, FILE_SYNCHRONOUS_IO_NONALERT | FILE_DELETE_ON_CLOSE);
	close_handle(c);
}

/* A trailing backslash asks for a folder, as measured on Windows 11 */
#define FILE_NO_BUFFERING    0x00000008U
#define DATATYPE_MISALIGNED  0xC00002C5U
#define ACCESS_VIOLATION     0xC0000005U
#define INVALID_PARAMETER    0xC000000DU
#define PAGE                 4096U
#define SECTOR               512U

/* Status, and the outcome in the status block: 0xSSSSSSSS_IIIIIIII, or only the status when it fails at once */
static uint64_t scatter(int write, uint64_t h, const uint64_t *pages, uint32_t bytes, int64_t offset, uint64_t event)
{
	struct iosb io = { UNTOUCHED, UNTOUCHED };
	uint64_t args[11] = { h, event, 0, 0, (uintptr_t)&io, (uintptr_t)pages, bytes, (uintptr_t)&offset };
	uint32_t st = svc_call(svc_lookup(write ? "NtWriteFileGather" : "NtReadFileScatter"), args);

	if (st != STATUS_PENDING)
		return io.status == UNTOUCHED ? st : ~0ULL;
	return (uint64_t)(uint32_t)io.status << 32 | (uint32_t)io.info;
}

static uint32_t file_mode(uint64_t h)
{
	struct iosb io;
	uint32_t mode = UNTOUCHED;
	uint64_t args[11] = { h, (uintptr_t)&io, (uintptr_t)&mode, sizeof(mode), 16 };

	svc_call(svc_lookup("NtQueryInformationFile"), args);
	return mode;
}

/* As measured on Windows 11. The database engine of Windows (ESE) moves its pages this way. */
static void test_scattered_transfers(const char *dir)
{
	uint8_t *mem = mmap(NULL, 8 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	uint8_t *fixed = mmap(NULL, PAGE, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	uint8_t *none = mmap(NULL, PAGE, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	uint64_t h = open_scratch(dir, "scatter.bin", UNBUFFERED_ACCESS, FILE_NO_BUFFERING | FILE_DELETE_ON_CLOSE);
	uint64_t buffered = open_scratch(dir, "scatter.bin", FILE_ALL_ACCESS, 0);
	uint64_t waiting = open_scratch(dir, "scatter.bin", UNBUFFERED_ACCESS, FILE_NO_BUFFERING | FILE_SYNCHRONOUS_IO_NONALERT);
	uint64_t reader = open_scratch(dir, "scatter.bin", 0x100001, FILE_NO_BUFFERING);
	uint64_t event = 0, args[11] = { (uintptr_t)&event, 0x1F0003, 0, 0, 0 };
	int64_t now = 0;
	struct iosb io;
	unsigned int i;

	check(h && buffered && waiting && reader && mem != MAP_FAILED && fixed != MAP_FAILED && none != MAP_FAILED,
	      "scattered transfers: files and memory");
	for (i = 0; i < 8; i++)
		memset(mem + i * PAGE, 'A' + i, PAGE);
#define P(n) ((uintptr_t)(mem + (n) * PAGE))
	check(scatter(1, h, (uint64_t[]){ P(2), P(0) }, 2 * PAGE, 0, 0) == 2 * PAGE, "write pages C and A");
	check(scatter(0, h, (uint64_t[]){ P(5), P(7) }, 2 * PAGE, 0, 0) == 2 * PAGE &&
	      mem[5 * PAGE] == 'C' && mem[8 * PAGE - 1] == 'A', "read them into two other pages");
	check(scatter(1, h, (uint64_t[]){ P(1), P(3) }, PAGE + 4 * SECTOR, 2 * PAGE, 0) == PAGE + 4 * SECTOR,
	      "the last page may be cut short");
	check(scatter(0, h, (uint64_t[]){ P(5), P(6), P(7) }, 3 * PAGE, 3 * PAGE, 0) == 4 * SECTOR &&
	      mem[5 * PAGE] == 'D' && mem[6 * PAGE] == 'G', "read over the end of the file");
	check(scatter(0, h, (uint64_t[]){ P(5) }, PAGE, 16 * PAGE, 0) == (uint64_t)STATUS_END_OF_FILE << 32,
	      "read behind it: the error comes later");
	check(scatter(0, h, (uint64_t[]){ P(5) }, 0, 0, 0) == 0 && scatter(1, h, (uint64_t[]){ P(5) }, 0, 0, 0) == 0,
	      "nothing to move");
	check(scatter(1, h, (uint64_t[]){ P(4) }, SECTOR, -1, 0) == SECTOR, "write at the end");
	check(scatter(0, h, (uint64_t[]){ P(5), P(5) }, 2 * PAGE, 0, 0) == 2 * PAGE && mem[5 * PAGE] == 'A',
	      "the same page twice");

	check(scatter(1, h, (uint64_t[]){ P(1) }, 100, 0, 0) == INVALID_PARAMETER &&
	      scatter(1, h, (uint64_t[]){ P(1) }, PAGE, 100, 0) == INVALID_PARAMETER &&
	      scatter(0, h, (uint64_t[]){ P(1) }, PAGE, -2, 0) == INVALID_PARAMETER &&
	      scatter(0, h, (uint64_t[]){ P(1) }, PAGE, -1, 0) == INVALID_PARAMETER, "only whole sectors");
	check(scatter(0, h, (uint64_t[]){ P(1) + SECTOR }, PAGE, 0, 0) == INVALID_PARAMETER, "only whole pages");
	check(scatter(0, h, NULL, PAGE, 0, 0) == ACCESS_VIOLATION &&
	      scatter(0, h, (uint64_t[]){ P(5), 0 }, 2 * PAGE, 0, 0) == ACCESS_VIOLATION &&
	      scatter(0, h, (uint64_t[]){ 0xFFFF800000000000ULL }, PAGE, 0, 0) == ACCESS_VIOLATION, "missing pages");
	check(scatter(0, h, (const uint64_t *)(P(1) + 4), PAGE, 0, 0) == DATATYPE_MISALIGNED, "a list that is not aligned");
	check(scatter(0, h, (uint64_t[]){ (uintptr_t)fixed }, PAGE, 0, 0) == ACCESS_VIOLATION &&
	      scatter(1, h, (uint64_t[]){ (uintptr_t)fixed }, PAGE, 0, 0) == PAGE, "a read-only page is only a source");
	check(scatter(0, h, (uint64_t[]){ (uintptr_t)none }, PAGE, 0, 0) == ACCESS_VIOLATION &&
	      scatter(1, h, (uint64_t[]){ (uintptr_t)none }, PAGE, 0, 0) == ACCESS_VIOLATION, "a page without access");
	check(scatter(0, buffered, (uint64_t[]){ P(5) }, PAGE, 0, 0) == INVALID_PARAMETER &&
	      scatter(1, buffered, (uint64_t[]){ P(5) }, PAGE, 0, 0) == INVALID_PARAMETER, "not for buffered files");
	check(scatter(0, waiting, (uint64_t[]){ P(5) }, PAGE, 0, 0) == INVALID_PARAMETER, "not for synchronous files");
	check(scatter(1, reader, (uint64_t[]){ P(5) }, PAGE, 0, 0) == 0xC0000022U, "not without the right");

	check(!svc_call(svc_lookup("NtCreateEvent"), args) && event, "an event");
	scatter(0, h, (uint64_t[]){ P(5) }, PAGE, 16 * PAGE, event);
	check(!svc_call(svc_lookup("NtWaitForSingleObject"), (uint64_t[11]){ event, 0, (uintptr_t)&now }),
	      "it is set, also by an error");
	check(!lock_file(buffered, 0, PAGE, 0, 1, 0, 0, &io), "a lock of another handle");
	check(scatter(0, h, (uint64_t[]){ P(5) }, PAGE, 0, 0) == (uint64_t)FILE_LOCK_CONFLICT << 32 &&
	      scatter(1, h, (uint64_t[]){ P(5) }, PAGE, 0, 0) == (uint64_t)FILE_LOCK_CONFLICT << 32, "is respected");
	check(file_mode(reader) == FILE_NO_BUFFERING && file_mode(buffered) == 0 &&
	      file_mode(waiting) == (FILE_NO_BUFFERING | FILE_SYNCHRONOUS_IO_NONALERT), "file modes");
#undef P
	close_handle(event);
	close_handle(reader);
	close_handle(waiting);
	close_handle(buffered);
	close_handle(h);
	munmap(mem, 8 * PAGE);
	munmap(fixed, PAGE);
	munmap(none, PAGE);
}

static uint32_t create_paging_file(const char *path, int64_t minimum, int64_t maximum, uint32_t flags)
{
	uint16_t wide[192];
	struct ustr us;
	uint64_t args[11] = { (uintptr_t)&us, (uintptr_t)&minimum, (uintptr_t)&maximum, flags };

	make_ustr(&us, wide, path);
	return svc_call(svc_lookup("NtCreatePagingFile"), args);
}

static uint32_t query_paging_files(uint32_t info_class, void *buf, uint32_t room, uint32_t *need)
{
	uint64_t args[11] = { info_class, (uintptr_t)buf, room, (uintptr_t)need };

	return svc_call(svc_lookup("NtQuerySystemInformation"), args);
}

/* Lengths, sizes and refusals as on Windows 11. The module remembers the file until it is unloaded. */
static void test_paging_files(void)
{
	static const char path[] = "\\??\\C:\\gb-paging-test.sys";
	const uint32_t name = 2 * (sizeof(path) - 1), named = (name + 2 + 7) & ~7U;
	const int64_t mb = 1 << 20;
	uint8_t buf[4096];
	struct {
		uint32_t next, total, in_use, peak;
		uint16_t length, room;
		uint32_t pad;
		uint64_t text;
		uint32_t minimum, maximum;
	} *info = (void *)buf;
	struct __attribute__((packed)) {
		uint32_t count;
		uint64_t luid;
		uint32_t attributes;
	} right = { 1, 15 /* SeCreatePagefilePrivilege */, 2 /* SE_PRIVILEGE_ENABLED */ };
	uint32_t need = 0;
	uint64_t token = 0;

	check(create_paging_file(path, mb - 1, mb, 0) == 0xC0000061U, "nobody makes paging files without the privilege");
	svc_call(svc_lookup("NtOpenProcessToken"), (uint64_t[11]){ ~0ULL, 0x28, (uintptr_t)&token });
	svc_call(svc_lookup("NtAdjustPrivilegesToken"), (uint64_t[11]){ token, 0, (uintptr_t)&right });
	close_handle(token);
	check(create_paging_file(path, mb - 1, 4 * mb, 0) == 0xC00000F0U, "a paging file has at least 1 MB");
	check(create_paging_file(path, 2 * mb, mb, 0) == 0xC00000F1U, "its maximum is not below its minimum");
	check(create_paging_file("", 2 * mb, 4 * mb, 0) == 0xC0000033U, "it has a name");
	check(create_paging_file(path, 2 * mb, 4 * mb, 1) == 0xC00000F2U, "and no unknown flags");
	check(create_paging_file(path, 2 * mb, 4 * mb, 0) == STATUS_SUCCESS, "create a paging file");
	check(query_paging_files(18, buf, 0x1F, &need) == 0xC0000004U && need == 0x20, "first the structure");
	check(query_paging_files(18, buf, 0x20, &need) == 0xC0000004U && need == 0x20 + named, "then with the name");
	check(query_paging_files(18, buf, sizeof(buf), &need) == STATUS_SUCCESS && need == 0x20 + named && !info->next &&
	      info->total == 512 && !info->in_use && info->length == name && info->room == name + 2 &&
	      info->text == (uintptr_t)buf + 0x20 && utf16_eq_ascii((uint16_t *)(buf + 0x20), name, path),
	      "SystemPageFileInformation");
	check(query_paging_files(144, buf, 0x27, &need) == 0xC0000004U && need == 0x28, "the longer one");
	check(query_paging_files(144, buf, sizeof(buf), &need) == STATUS_SUCCESS && need == 0x28 + named &&
	      info->minimum == 512 && info->maximum == 1024 && info->text == (uintptr_t)buf + 0x28,
	      "SystemPageFileInformationEx");
	check(create_paging_file(path, mb, 4 * mb, 0) == 0xC00000F0U &&
	      create_paging_file(path, 2 * mb, 3 * mb, 0) == 0xC00000F1U, "a paging file does not shrink");
	check(create_paging_file(path, 3 * mb, 8 * mb, 0) == STATUS_SUCCESS &&
	      query_paging_files(144, buf, sizeof(buf), &need) == STATUS_SUCCESS && info->total == 768 &&
	      info->maximum == 2048, "but it grows");
	check(create_paging_file("\\??\\C:\\gb-swap-test.sys", 2 * mb, 4 * mb, 0x40000000) == STATUS_SUCCESS &&
	      query_paging_files(18, buf, sizeof(buf), &need) == STATUS_SUCCESS && !info->next,
	      "the file for working sets is not listed");
}

static void test_trailing_backslash(void)
{
	static const struct {
		const char *path;
		uint32_t status;
	} cases[] = {
		{ "\\??\\C:\\Windows\\System32\\ntdll.dll", STATUS_SUCCESS },
		{ "\\??\\C:\\Windows\\System32\\ntdll.dll\\", 0xC0000103U },
		{ "\\??\\C:\\Windows\\System32\\", STATUS_SUCCESS },
		{ "\\??\\C:\\Windows\\gb-missing\\", STATUS_OBJECT_NAME_NOT_FOUND },
	};
	int32_t s_open = svc_lookup("NtOpenFile"), s_query = svc_lookup("NtQueryAttributesFile");
	uint32_t i;

	for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		uint16_t wide[128];
		struct ustr us;
		struct obj_attr oa = { .length = sizeof(oa), .object_name = &us, .attributes = 0x40 };
		struct file_basic_info info;
		struct iosb io = { 0, 0 };
		uint64_t args[11] = { 0 }, h = 0;

		make_ustr(&us, wide, cases[i].path);
		args[0] = (uintptr_t)&h;
		args[1] = 0x00100080U; /* SYNCHRONIZE | FILE_READ_ATTRIBUTES */
		args[2] = (uintptr_t)&oa;
		args[3] = (uintptr_t)&io;
		args[4] = 7;
		args[5] = FILE_SYNCHRONOUS_IO_NONALERT;
		check(svc_call(s_open, args) == cases[i].status, cases[i].path);
		if (h)
			close_handle(h);
		memset(args, 0, sizeof(args));
		args[0] = (uintptr_t)&oa;
		args[1] = (uintptr_t)&info;
		check(svc_call(s_query, args) == cases[i].status, "and so for its attributes");
	}
}

/* NtCopyFileChunk as measured on Windows 11 */
static void test_copy_file_chunk(const char *dir)
{
	int32_t s_copy = svc_lookup("NtCopyFileChunk"), s_write = svc_lookup("NtWriteFile");
	int32_t s_read = svc_lookup("NtReadFile"), s_event = svc_lookup("NtCreateEvent");
	int32_t s_wait = svc_lookup("NtWaitForSingleObject");
	uint8_t *data = malloc(COPY_SIZE), *back = calloc(1, COPY_SIZE);
	uint64_t args[11] = { 0 }, src, dst, ro, ev = 0;
	struct iosb io = { 0, 0 };
	int64_t zero = 0, from = 0, to = 0;
	uint32_t st, i;

	check(s_copy >= 0, "NtCopyFileChunk is a kernel service");
	if (s_copy < 0 || !data || !back)
		goto out;
	for (i = 0; i < COPY_SIZE; i++)
		data[i] = (uint8_t)(i * 7 + (i >> 8));
	src = open_scratch(dir, "copy_src.bin", FILE_ALL_ACCESS,
			   FILE_SYNCHRONOUS_IO_NONALERT | FILE_DELETE_ON_CLOSE);
	dst = open_scratch(dir, "copy_dst.bin", FILE_ALL_ACCESS,
			   FILE_SYNCHRONOUS_IO_NONALERT | FILE_DELETE_ON_CLOSE);
	check(src && dst, "scratch files for the copy open");
	args[0] = src;
	args[4] = (uintptr_t)&io;
	args[5] = (uintptr_t)data;
	args[6] = COPY_SIZE;
	args[7] = (uintptr_t)&zero;
	svc_call(s_write, args);

	memset(args, 0, sizeof(args));
	args[0] = src;
	args[1] = dst;
	args[3] = (uintptr_t)&io;
	args[4] = COPY_SIZE * 2;
	args[5] = (uintptr_t)&from;
	args[6] = (uintptr_t)&to;
	st = svc_call(s_copy, args);
	check(st == STATUS_SUCCESS && (uint32_t)io.status == STATUS_SUCCESS && io.info == COPY_SIZE,
	      "a copy ends at the end of the source and reports the bytes");
	{
		uint64_t rargs[11] = { dst, 0, 0, 0, (uintptr_t)&io, (uintptr_t)back, COPY_SIZE,
				       (uintptr_t)&zero };

		st = svc_call(s_read, rargs);
		check(st == STATUS_SUCCESS && io.info == COPY_SIZE &&
		      memcmp(data, back, COPY_SIZE) == 0, "the copy has the source's bytes");
	}

	from = COPY_SIZE;
	st = svc_call(s_copy, args);
	check(st == STATUS_END_OF_FILE && (uint32_t)io.status == STATUS_END_OF_FILE && !io.info,
	      "a copy that starts at the end reports STATUS_END_OF_FILE");
	from = 0;
	to = -1;
	args[4] = 50;
	st = svc_call(s_copy, args);
	check(st == STATUS_SUCCESS && io.info == 50, "destination offset -1 appends");
	{
		int64_t end = COPY_SIZE;
		uint64_t rargs[11] = { dst, 0, 0, 0, (uintptr_t)&io, (uintptr_t)back, 100,
				       (uintptr_t)&end };

		st = svc_call(s_read, rargs);
		check(st == STATUS_SUCCESS && io.info == 50 && memcmp(data, back, 50) == 0,
		      "the appended bytes are at the end");
	}

	to = 0;
	io.status = io.info = UNTOUCHED;
	args[5] = 0;
	check(svc_call(s_copy, args) == 0xC0000005U && io.status == UNTOUCHED,
	      "a missing offset is STATUS_ACCESS_VIOLATION");
	args[5] = (uintptr_t)&from;
	from = -5;
	check(svc_call(s_copy, args) == 0xC000000DU && io.status == UNTOUCHED,
	      "a negative source offset is STATUS_INVALID_PARAMETER");
	from = 0;
	args[9] = 0x80;
	check(svc_call(s_copy, args) == 0xC000000DU, "unknown flags are STATUS_INVALID_PARAMETER");
	args[9] = 0;
	ro = open_scratch(dir, "copy_src.bin", 0x00120089U /* FILE_GENERIC_READ */,
			  FILE_SYNCHRONOUS_IO_NONALERT);
	args[1] = ro;
	check(ro && svc_call(s_copy, args) == 0xC0000022U && io.status == UNTOUCHED,
	      "a read-only destination is STATUS_ACCESS_DENIED");
	close_handle(ro);
	args[1] = 0x7FFF0;
	check(svc_call(s_copy, args) == 0xC0000008U, "a bad handle is STATUS_INVALID_HANDLE");

	/* Asynchronous destination: pending, the outcome is in the status block and the event */
	{
		uint64_t eargs[11] = { (uintptr_t)&ev, 0x001F0003U };
		uint64_t adst = open_scratch(dir, "copy_async.bin", FILE_ALL_ACCESS,
					     FILE_DELETE_ON_CLOSE);

		svc_call(s_event, eargs);
		args[1] = adst;
		args[2] = ev;
		args[4] = 200;
		st = svc_call(s_copy, args);
		check(st == 0x00000103U && (uint32_t)io.status == STATUS_SUCCESS && io.info == 200,
		      "an asynchronous copy is pending and completes");
		memset(eargs, 0, sizeof(eargs));
		eargs[0] = ev;
		eargs[2] = (uintptr_t)&zero;
		check(svc_call(s_wait, eargs) == STATUS_SUCCESS, "it signals its event");
		close_handle(ev);
		close_handle(adst);
	}
	close_handle(src);
	close_handle(dst);
out:
	free(data);
	free(back);
}

#define FSCTL_SET_REPARSE_POINT    0x900A4U
#define FSCTL_DELETE_REPARSE_POINT 0x900ACU
#define FILE_OPEN_REPARSE_POINT    0x00200000U
#define TAG_ALIAS                  0x8000001BU /* an app execution alias */
#define TAG_FOREIGN                0x00001234U /* no tag of Microsoft: has a GUID */
#define TAG_NOT_HANDLED            0xC0000279U
#define TAG_DATA_INVALID           0xC0000278U
#define TAG_MISMATCH               0xC0000277U
#define TAG_INVALID                0xC0000276U
#define NOT_A_REPARSE_POINT        0xC0000275U
#define DIRECTORY_NOT_EMPTY        0xC0000101U
#define BUFFER_TOO_SMALL           0xC0000023U
#define ACCESS_DENIED              0xC0000022U
#define READ_DATA                  0x100001U
#define WRITE_DATA                 0x100002U
#define WRITE_ATTRIBUTES           0x100100U

struct reparse {
	uint32_t tag;
	uint16_t length, reserved;
	uint8_t data[64];
};

/* The status, and with it what the status block says. */
static uint32_t open_reparse(const char *path, uint32_t access, uint32_t disposition, uint32_t options, uint64_t *h,
			     uint64_t *info)
{
	uint16_t wide[512];
	struct ustr name;
	struct obj_attr oa = { .length = sizeof(oa), .object_name = &name, .attributes = 0x40 };
	struct iosb io = { 0 };
	uint32_t st;

	*h = 0;
	make_ustr(&name, wide, path);
	{
		const uint64_t args[11] = { (uint64_t)(uintptr_t)h, access, (uint64_t)(uintptr_t)&oa,
					    (uint64_t)(uintptr_t)&io, 0, 0x80, 7, disposition,
					    options | FILE_SYNCHRONOUS_IO_NONALERT, 0, 0 };

		st = svc_call(svc_lookup("NtCreateFile"), args);
	}
	if (info)
		*info = io.info;
	return st;
}

static uint32_t reparse_request(uint64_t h, uint32_t code, const struct reparse *in, uint32_t in_len, void *out,
				uint32_t out_len, uint64_t *info)
{
	struct iosb io = { 0x5555, 0x5555 };
	const uint64_t args[11] = { h, 0, 0, 0, (uint64_t)(uintptr_t)&io, code, (uint64_t)(uintptr_t)in, in_len,
				    (uint64_t)(uintptr_t)out, out_len };
	uint32_t st = svc_call(svc_lookup("NtFsControlFile"), args);

	if (info)
		*info = io.info;
	return st;
}

/* Opens the file itself for one request. */
static uint32_t reparse_on(const char *path, uint32_t access, uint32_t code, uint32_t tag, uint16_t length,
			   uint32_t in_len)
{
	struct reparse r = { .tag = tag, .length = length };
	uint32_t st;
	uint64_t h;
	size_t i;

	for (i = 0; i < sizeof(r.data); i++)
		r.data[i] = (uint8_t)(i + 1);
	st = open_reparse(path, access, FILE_OPEN, FILE_OPEN_REPARSE_POINT, &h, NULL);
	if (st)
		return st;
	st = reparse_request(h, code, &r, in_len, NULL, 0, NULL);
	close_handle(h);
	return st;
}

static uint32_t get_reparse(const char *path, uint32_t room, struct reparse *out, uint64_t *info)
{
	uint32_t st;
	uint64_t h;

	memset(out, 0xEE, sizeof(*out));
	st = open_reparse(path, 0x100080, FILE_OPEN, FILE_OPEN_REPARSE_POINT, &h, NULL);
	if (st)
		return st;
	st = reparse_request(h, FSCTL_GET_REPARSE_POINT, NULL, 0, out, room, info);
	close_handle(h);
	return st;
}

/* Attributes and tag by name, from the handle and in the list of its folder */
static int shows(const char *folder, const char *leaf, uint32_t attributes, uint32_t tag)
{
	uint16_t wide[512], pattern[64];
	struct ustr name, wanted;
	struct obj_attr oa = { .length = sizeof(oa), .object_name = &name, .attributes = 0x40 };
	struct { uint64_t times[4]; uint32_t attributes, pad; } basic = { 0 };
	struct { uint32_t attributes, tag; } at = { 0 };
	struct { uint64_t id, times[4], sizes[2]; uint32_t attributes, tag, links, access; } stat = { 0 };
	union {
		uint8_t raw[1024];
		struct { uint32_t next, index; uint64_t times[4], eof, alloc; uint32_t attributes, chars, ea; } e;
	} list = { 0 };
	struct iosb io;
	char path[512];
	uint64_t h;
	int ok;

	snprintf(path, sizeof(path), "%s\\%s", folder, leaf);
	make_ustr(&name, wide, path);
	{
		const uint64_t args[11] = { (uint64_t)(uintptr_t)&oa, (uint64_t)(uintptr_t)&basic };

		ok = svc_call(svc_lookup("NtQueryAttributesFile"), args) == STATUS_SUCCESS &&
		     basic.attributes == attributes;
	}
	open_reparse(path, 0x100080, FILE_OPEN, FILE_OPEN_REPARSE_POINT, &h, NULL);
	{
		const uint64_t tags[11] = { h, (uint64_t)(uintptr_t)&io, (uint64_t)(uintptr_t)&at, sizeof(at), 35 };
		const uint64_t stats[11] = { h, (uint64_t)(uintptr_t)&io, (uint64_t)(uintptr_t)&stat, sizeof(stat), 68 };

		svc_call(svc_lookup("NtQueryInformationFile"), tags);
		svc_call(svc_lookup("NtQueryInformationFile"), stats);
	}
	close_handle(h);
	ok &= at.attributes == attributes && at.tag == tag && stat.attributes == attributes && stat.tag == tag;
	open_reparse(folder, 0x100001, FILE_OPEN, FILE_DIRECTORY_FILE, &h, NULL);
	make_ustr(&wanted, pattern, leaf);
	{
		const uint64_t args[11] = { h, 0, 0, 0, (uint64_t)(uintptr_t)&io, (uint64_t)(uintptr_t)&list, sizeof(list), 2,
					    1, (uint64_t)(uintptr_t)&wanted, 1 };

		svc_call(svc_lookup("NtQueryDirectoryFile"), args);
	}
	close_handle(h);
	ok &= list.e.attributes == attributes && list.e.ea == tag;
	if (!ok)
		printf("  %s: by name %x, handle %x/%x, %x/%x, listed %x/%x\n", leaf, basic.attributes, at.attributes, at.tag,
		       stat.attributes, stat.tag, list.e.attributes, list.e.ea);
	return ok;
}

/* Everything as measured on Windows 11 (NTFS). */
static void test_reparse_points(const char *dir)
{
	static const uint32_t dispositions[] = { FILE_OPEN, FILE_OPEN_IF, FILE_OVERWRITE_IF, 4, FILE_SUPERSEDE, FILE_CREATE };
	char folder[256], alias[300], full[300], used[300], inside[320];
	struct reparse got;
	uint64_t h, info;
	size_t i;

	snprintf(folder, sizeof(folder), "%s\\reparse", dir);
	snprintf(alias, sizeof(alias), "%s\\alias.exe", folder);
	snprintf(full, sizeof(full), "%s\\full.txt", folder);
	snprintf(used, sizeof(used), "%s\\used", folder);
	snprintf(inside, sizeof(inside), "%s\\inside.txt", used);
	check(!open_reparse(folder, 0x100001, FILE_CREATE, FILE_DIRECTORY_FILE, &h, NULL), "a folder for reparse points");
	close_handle(h);
	open_reparse(alias, WRITE_DATA, FILE_CREATE, 0, &h, NULL);
	close_handle(h);

	check(get_reparse(alias, sizeof(got), &got, &info) == NOT_A_REPARSE_POINT && info == 0x5555, "a plain file is none");
	check(reparse_on(alias, WRITE_DATA, FSCTL_DELETE_REPARSE_POINT, TAG_ALIAS, 0, 8) == NOT_A_REPARSE_POINT,
	      "nothing to remove");
	check(reparse_on(alias, READ_DATA, FSCTL_SET_REPARSE_POINT, TAG_ALIAS, 16, 24) == ACCESS_DENIED,
	      "setting needs write access");
	check(reparse_on(alias, WRITE_DATA, FSCTL_SET_REPARSE_POINT, TAG_ALIAS, 16, 7) == TAG_DATA_INVALID &&
	      reparse_on(alias, WRITE_DATA, FSCTL_SET_REPARSE_POINT, TAG_ALIAS, 16, 23) == TAG_DATA_INVALID &&
	      reparse_on(alias, WRITE_DATA, FSCTL_SET_REPARSE_POINT, TAG_ALIAS, 16, 25) == TAG_DATA_INVALID,
	      "the lengths must agree");
	check(reparse_on(alias, WRITE_DATA, FSCTL_SET_REPARSE_POINT, 0, 16, 24) == TAG_INVALID &&
	      reparse_on(alias, WRITE_DATA, FSCTL_SET_REPARSE_POINT, 1, 16, 24) == TAG_INVALID, "reserved tags");
	check(!reparse_on(alias, WRITE_DATA, FSCTL_SET_REPARSE_POINT, TAG_ALIAS, 0, 8), "an alias without data");
	check(!reparse_on(alias, WRITE_ATTRIBUTES, FSCTL_SET_REPARSE_POINT, TAG_ALIAS, 16, 24), "new data for the same tag");
	check(shows(folder, "alias.exe", 0x420, TAG_ALIAS), "attributes and tag of an alias");
	for (i = 0; i < sizeof(dispositions) / sizeof(dispositions[0]); i++) {
		check(open_reparse(alias, READ_DATA, dispositions[i], 0, &h, &info) == TAG_NOT_HANDLED && info == TAG_ALIAS,
		      "nobody handles the tag: not opened, and the status block has the tag");
		if (h)
			close_handle(h);
	}
	check(!get_reparse(alias, sizeof(got), &got, &info) && info == 24 && got.tag == TAG_ALIAS && got.length == 16 &&
	      got.data[0] == 1 && got.data[15] == 16 && got.data[16] == 0xEE, "the data comes back");
	check(!get_reparse(alias, 24, &got, &info) && info == 24, "also into a buffer that just fits");
	check(get_reparse(alias, 23, &got, &info) == BUFFER_TOO_SMALL && info == 0x5555 && got.tag == 0xEEEEEEEEU &&
	      get_reparse(alias, 7, &got, &info) == BUFFER_TOO_SMALL, "but not into a smaller one");
	check(reparse_on(alias, WRITE_DATA, FSCTL_SET_REPARSE_POINT, TAG_FOREIGN, 16, 40) == TAG_MISMATCH &&
	      reparse_on(alias, WRITE_DATA, FSCTL_DELETE_REPARSE_POINT, TAG_FOREIGN, 0, 24) == TAG_MISMATCH,
	      "it has another tag");
	check(reparse_on(alias, WRITE_DATA, FSCTL_DELETE_REPARSE_POINT, TAG_ALIAS, 4, 12) == TAG_DATA_INVALID &&
	      reparse_on(alias, WRITE_DATA, FSCTL_DELETE_REPARSE_POINT, TAG_ALIAS, 0, 7) == TAG_DATA_INVALID &&
	      reparse_on(alias, READ_DATA, FSCTL_DELETE_REPARSE_POINT, TAG_ALIAS, 0, 8) == ACCESS_DENIED,
	      "removing takes the header only, and write access");
	check(!reparse_on(alias, WRITE_DATA, FSCTL_DELETE_REPARSE_POINT, TAG_ALIAS, 0, 8), "remove it");
	check(!open_reparse(alias, READ_DATA, FILE_OPEN, 0, &h, &info) && info == 1, "a plain file again");
	close_handle(h);

	open_reparse(full, WRITE_DATA, FILE_CREATE, 0, &h, NULL);
	close_handle(h);
	check(!reparse_on(full, WRITE_DATA, FSCTL_SET_REPARSE_POINT, TAG_FOREIGN, 16, 40) &&
	      shows(folder, "full.txt", 0x420, TAG_FOREIGN), "a tag that is not Microsoft's, with a GUID");
	check(!open_reparse(used, 0x100001, FILE_CREATE, FILE_DIRECTORY_FILE, &h, NULL), "a folder");
	close_handle(h);
	check(!reparse_on(used, WRITE_DATA, FSCTL_SET_REPARSE_POINT, TAG_ALIAS, 16, 24) &&
	      shows(folder, "used", 0x410, TAG_ALIAS) &&
	      open_reparse(used, READ_DATA, FILE_OPEN, 0, &h, &info) == TAG_NOT_HANDLED, "an empty folder can be one");
	check(!reparse_on(used, WRITE_DATA, FSCTL_DELETE_REPARSE_POINT, TAG_ALIAS, 0, 8), "and be a folder again");
	open_reparse(inside, WRITE_DATA, FILE_CREATE, 0, &h, NULL);
	close_handle(h);
	check(reparse_on(used, WRITE_DATA, FSCTL_SET_REPARSE_POINT, TAG_ALIAS, 16, 24) == DIRECTORY_NOT_EMPTY,
	      "but not with something in it");

	{
		const char *const all[] = { inside, used, full, alias, folder };

		for (i = 0; i < sizeof(all) / sizeof(all[0]); i++) {
			check(!open_reparse(all[i], 0x110000, FILE_OPEN, FILE_OPEN_REPARSE_POINT | FILE_DELETE_ON_CLOSE, &h, NULL),
			      "open to delete");
			close_handle(h);
		}
		check(open_reparse(folder, 0x100001, FILE_OPEN, 0, &h, NULL) == STATUS_OBJECT_NAME_NOT_FOUND, "all are gone");
	}
}

#define SHARING_VIOLATION 0xC0000043U
#define DELETE_PENDING    0xC0000056U
#define ACCESS_READ       0x1U
#define ACCESS_WRITE      0x2U
#define ACCESS_APPEND     0x4U
#define ACCESS_EXECUTE    0x20U
#define ACCESS_ATTRIBUTES 0x80U
#define ACCESS_DELETE     0x10000U
#define ACCESS_MAXIMUM    0x02000000U

static uint32_t open_shared(const char *path, uint32_t access, uint32_t share, uint32_t disposition, uint32_t options,
			    uint64_t *h)
{
	static int32_t s_create = -1;
	uint16_t wide[512];
	struct ustr name;
	struct obj_attr oa = { .length = sizeof(oa), .object_name = &name, .attributes = 0x40 };
	struct iosb io = { 0 };
	const uint64_t args[11] = { (uint64_t)(uintptr_t)h, access | 0x100000U, (uint64_t)(uintptr_t)&oa,
				    (uint64_t)(uintptr_t)&io, 0, 0x80, share, disposition,
				    options | FILE_SYNCHRONOUS_IO_NONALERT, 0, 0 };

	if (s_create < 0)
		s_create = svc_lookup("NtCreateFile");
	*h = 0;
	make_ustr(&name, wide, path);
	return svc_call(s_create, args);
}

static void shut(uint64_t *h)
{
	if (*h)
		close_handle(*h);
	*h = 0;
}

/* The rule documented for IoCheckShareAccess. Windows 11 follows it for all of these pairs. */
static int sharing_allows(uint32_t a1, uint32_t s1, uint32_t a2, uint32_t s2)
{
	const int r1 = !!(a1 & (ACCESS_READ | ACCESS_EXECUTE)), w1 = !!(a1 & (ACCESS_WRITE | ACCESS_APPEND)),
		  d1 = !!(a1 & ACCESS_DELETE);
	const int r2 = !!(a2 & (ACCESS_READ | ACCESS_EXECUTE)), w2 = !!(a2 & (ACCESS_WRITE | ACCESS_APPEND)),
		  d2 = !!(a2 & ACCESS_DELETE);

	if (!(r1 || w1 || d1) || !(r2 || w2 || d2))
		return 1;
	return !((r2 && !(s1 & 1)) || (w2 && !(s1 & 2)) || (d2 && !(s1 & 4)) || (r1 && !(s2 & 1)) || (w1 && !(s2 & 2)) ||
		 (d1 && !(s2 & 4)));
}

static void share_pairs(const char *path, uint32_t options, const char *what)
{
	static const uint32_t kinds[] = { ACCESS_ATTRIBUTES, ACCESS_READ, ACCESS_WRITE, ACCESS_APPEND, ACCESS_EXECUTE,
					  ACCESS_DELETE, ACCESS_READ | ACCESS_WRITE, ACCESS_READ | ACCESS_DELETE };
	const size_t n = sizeof(kinds) / sizeof(kinds[0]);
	uint32_t s1, s2, st, wanted, wrong = 0;
	uint64_t a, b;
	size_t i, j;

	for (i = 0; i < n; i++)
		for (s1 = 0; s1 < 8; s1++)
			for (j = 0; j < n; j++)
				for (s2 = 0; s2 < 8; s2++) {
					st = open_shared(path, kinds[i], s1, FILE_OPEN, options, &a);
					wanted = sharing_allows(kinds[i], s1, kinds[j], s2) ? 0 : SHARING_VIOLATION;
					if (!st)
						st = open_shared(path, kinds[j], s2, FILE_OPEN, options, &b);
					if (st != wanted && wrong++ < 3)
						printf("  %x share %x, then %x share %x: %08x\n", kinds[i], s1, kinds[j], s2, st);
					shut(&b);
					shut(&a);
				}
	check(!wrong, what);
}

static uint32_t delete_by(uint64_t h, uint32_t info_class, uint32_t flags)
{
	struct iosb io;
	const uint64_t args[11] = { h, (uint64_t)(uintptr_t)&io, (uint64_t)(uintptr_t)&flags, info_class == 13 ? 1 : 4,
				    info_class };

	return svc_call(svc_lookup("NtSetInformationFile"), args);
}

/* A second open of a file, by what the first one reads and lets others do */
static uint32_t second_open(const char *path, uint32_t first_share, uint32_t access, uint32_t disposition)
{
	uint64_t a, b;
	uint32_t st = open_shared(path, ACCESS_READ, first_share, FILE_OPEN_IF, 0, &a);

	if (!st)
		st = open_shared(path, access, 7, disposition, 0, &b);
	shut(&b);
	shut(&a);
	return st;
}

static void test_share_modes(const char *dir)
{
	char file[300], folder[300], inside[320];
	uint64_t a, b, c;

	snprintf(file, sizeof(file), "%s\\shared.txt", dir);
	snprintf(folder, sizeof(folder), "%s\\shared", dir);
	snprintf(inside, sizeof(inside), "%s\\inside.txt", folder);
	check(!open_shared(file, ACCESS_WRITE, 7, FILE_CREATE, 0, &a), "a file to share");
	shut(&a);
	check(!open_shared(folder, ACCESS_READ, 7, FILE_CREATE, FILE_DIRECTORY_FILE, &a), "a folder to share");
	shut(&a);
	share_pairs(file, 0, "files are shared as on Windows, in all 4096 pairs");
	share_pairs(folder, FILE_DIRECTORY_FILE, "and folders");

	check(second_open(file, 7, ACCESS_READ, 4) == 0 && second_open(file, 1, ACCESS_READ, 4) == SHARING_VIOLATION &&
	      second_open(file, 1, ACCESS_ATTRIBUTES, 4) == SHARING_VIOLATION, "overwriting counts as writing");
	check(second_open(file, 5, ACCESS_READ, FILE_SUPERSEDE) == 0 &&
	      second_open(file, 3, ACCESS_READ, FILE_SUPERSEDE) == SHARING_VIOLATION, "superseding counts as deleting");
	check(second_open(file, 1, ACCESS_READ, FILE_OPEN_IF) == 0, "opening what is there does not");
	check(second_open(file, 1, ACCESS_READ, FILE_CREATE) == STATUS_OBJECT_NAME_COLLISION, "creating it again fails as always");
	check(second_open(file, 3, ACCESS_MAXIMUM, FILE_OPEN) == SHARING_VIOLATION &&
	      second_open(file, 7, ACCESS_MAXIMUM, FILE_OPEN) == 0, "the maximum is all of it");

	/* DeleteFile on a file that is open without FILE_SHARE_DELETE: the property system relies on it. */
	open_shared(file, ACCESS_READ | ACCESS_WRITE, 3, FILE_OPEN, 0, &a);
	check(open_shared(file, ACCESS_DELETE | ACCESS_ATTRIBUTES, 7, FILE_OPEN, 0, &b) == SHARING_VIOLATION,
	      "an open file is not deleted");
	shut(&a);
	check(!open_shared(file, ACCESS_DELETE, 7, FILE_OPEN, 0, &b), "after it is closed it can be");
	shut(&b);

	/* A pending deletion */
	open_shared(file, ACCESS_READ | ACCESS_DELETE, 7, FILE_OPEN, 0, &a);
	open_shared(file, ACCESS_READ, 7, FILE_OPEN, 0, &c);
	check(!delete_by(a, 13, 1), "delete it");
	check(open_shared(file, ACCESS_ATTRIBUTES, 7, FILE_OPEN, 0, &b) == DELETE_PENDING &&
	      open_shared(file, ACCESS_READ, 7, FILE_CREATE, 0, &b) == DELETE_PENDING, "nobody else opens it any more");
	check(!delete_by(a, 13, 0) && !open_shared(file, ACCESS_ATTRIBUTES, 7, FILE_OPEN, 0, &b), "keep it after all");
	shut(&b);
	delete_by(a, 13, 1);
	shut(&a);
	check(open_shared(file, ACCESS_ATTRIBUTES, 7, FILE_OPEN, 0, &b) == DELETE_PENDING, "it waits for the last one");
	shut(&c);
	check(open_shared(file, ACCESS_ATTRIBUTES, 7, FILE_OPEN, 0, &b) == STATUS_OBJECT_NAME_NOT_FOUND, "and is gone then");

	open_shared(file, ACCESS_WRITE, 7, FILE_CREATE, 0, &a);
	shut(&a);
	open_shared(file, ACCESS_READ | ACCESS_DELETE, 7, FILE_OPEN, 0, &a);
	open_shared(file, ACCESS_READ, 7, FILE_OPEN, 0, &c);
	check(!delete_by(a, 64, 3), "delete it at once (POSIX)");
	shut(&a);
	check(open_shared(file, ACCESS_ATTRIBUTES, 7, FILE_OPEN, 0, &b) == STATUS_OBJECT_NAME_NOT_FOUND,
	      "the name is free although somebody has the file open");
	shut(&c);

	/* FILE_DELETE_ON_CLOSE */
	open_shared(file, ACCESS_WRITE, 7, FILE_CREATE, 0, &a);
	open_shared(file, ACCESS_DELETE, 7, FILE_OPEN, FILE_DELETE_ON_CLOSE, &b);
	check(b != 0, "open to delete on close");
	shut(&b);
	check(open_shared(file, ACCESS_ATTRIBUTES, 7, FILE_OPEN, 0, &b) == DELETE_PENDING, "that waits for the last one too");
	shut(&a);
	check(open_shared(file, ACCESS_ATTRIBUTES, 7, FILE_OPEN, 0, &b) == STATUS_OBJECT_NAME_NOT_FOUND, "and then goes");

	open_shared(inside, ACCESS_WRITE, 7, FILE_CREATE, 0, &a);
	shut(&a);
	open_shared(folder, ACCESS_DELETE, 7, FILE_OPEN, FILE_DIRECTORY_FILE, &a);
	check(delete_by(a, 13, 1) == DIRECTORY_NOT_EMPTY && delete_by(a, 64, 3) == DIRECTORY_NOT_EMPTY,
	      "a folder with something in it stays");
	shut(&a);
	open_shared(inside, ACCESS_DELETE, 7, FILE_OPEN, FILE_DELETE_ON_CLOSE, &a);
	shut(&a);
	open_shared(folder, ACCESS_DELETE, 7, FILE_OPEN, FILE_DIRECTORY_FILE, &a);
	check(!delete_by(a, 13, 1), "an empty one can go");
	shut(&a);
	check(open_shared(folder, ACCESS_READ, 7, FILE_OPEN, 0, &b) == STATUS_OBJECT_NAME_NOT_FOUND, "and goes");
}

/* ---- DOS attributes and times: every value as measured on Windows 11 (NTFS) ---- */

#define ATTR_READONLY     0x1U
#define ATTR_HIDDEN       0x2U
#define ATTR_SYSTEM       0x4U
#define ATTR_FOLDER       0x10U
#define ATTR_ARCHIVE      0x20U
#define ATTR_NORMAL       0x80U
#define ACCESS_SET_ATTR   0x100U
#define CANNOT_DELETE     0xC0000121U
#define OBJECT_PATH_NOT_FOUND 0xC000003AU
#define STATUS_ACCESS_DENIED     0xC0000022U
#define STATUS_INVALID_PARAMETER 0xC000000DU
#define NO_SUCH_RESERVE   0xC00004AEU
#define FILE_OVERWRITE_IF_ANY 5U
#define RESERVE_CLASS     74U

struct basic_info {
	int64_t created, accessed, written, changed;
	uint32_t attributes, pad;
};

static uint32_t open_as(const char *path, uint32_t access, uint32_t attributes, uint32_t disposition, uint32_t options,
			uint64_t *h)
{
	uint16_t wide[512];
	struct ustr name;
	struct obj_attr oa = { .length = sizeof(oa), .object_name = &name, .attributes = 0x40 };
	struct iosb io = { 0 };
	const uint64_t args[11] = { (uint64_t)(uintptr_t)h, access | 0x100000U, (uint64_t)(uintptr_t)&oa,
				    (uint64_t)(uintptr_t)&io, 0, attributes, 7, disposition,
				    options | FILE_SYNCHRONOUS_IO_NONALERT, 0, 0 };

	*h = 0;
	make_ustr(&name, wide, path);
	return svc_call(svc_lookup("NtCreateFile"), args);
}

static uint32_t basic_call(const char *service, uint64_t h, struct basic_info *b)
{
	struct iosb io;
	const uint64_t args[11] = { h, (uint64_t)(uintptr_t)&io, (uint64_t)(uintptr_t)b, sizeof(*b), 4 };

	return svc_call(svc_lookup(service), args);
}

static uint32_t set_attributes(uint64_t h, uint32_t attributes)
{
	struct basic_info b = { .attributes = attributes };

	return basic_call("NtSetInformationFile", h, &b);
}

static uint32_t attributes_of(uint64_t h)
{
	struct basic_info b = { 0 };
	uint32_t st = basic_call("NtQueryInformationFile", h, &b);

	return st ? st : b.attributes;
}

static uint32_t write_byte(uint64_t h)
{
	struct iosb io;
	const uint64_t args[11] = { h, 0, 0, 0, (uint64_t)(uintptr_t)&io, (uint64_t)(uintptr_t)"x", 1 };

	return svc_call(svc_lookup("NtWriteFile"), args);
}

static uint32_t set_reserve(uint64_t h, uint32_t id)
{
	struct iosb io;
	const uint64_t args[11] = { h, (uint64_t)(uintptr_t)&io, (uint64_t)(uintptr_t)&id, sizeof(id), RESERVE_CLASS };

	return svc_call(svc_lookup("NtSetInformationFile"), args);
}

/* Programs that look for drives try every letter. */
static void test_missing_drives(void)
{
	uint64_t h;

	check(open_shared("\\??\\B:", ACCESS_ATTRIBUTES, 7, FILE_OPEN, 0, &h) == STATUS_OBJECT_NAME_NOT_FOUND,
	      "there is no drive B:");
	check(open_shared("\\??\\B:\\", ACCESS_ATTRIBUTES, 7, FILE_OPEN, 0, &h) == OBJECT_PATH_NOT_FOUND &&
	      open_shared("\\??\\b:\\x\\y", ACCESS_ATTRIBUTES, 7, FILE_OPEN, 0, &h) == OBJECT_PATH_NOT_FOUND,
	      "and nothing on it");
}

/* The name of an open file: class 9 on its volume, the object's with the volume's device. */
static int has_names(const char *path, uint32_t options, const char *on_volume)
{
	uint16_t file[512] = { 0 }, object[512] = { 0 };
	struct iosb io = { 0 };
	uint64_t args[11] = { 0 };
	char full[300];
	uint32_t bytes;
	uint64_t h;
	int ok;

	if (open_shared(path, ACCESS_ATTRIBUTES, 7, FILE_OPEN, options, &h))
		return 0;
	args[0] = h;
	args[1] = (uintptr_t)&io;
	args[2] = (uintptr_t)file;
	args[3] = sizeof(file);
	args[4] = 9; /* FileNameInformation */
	ok = svc_call(svc_lookup("NtQueryInformationFile"), args) == STATUS_SUCCESS;
	memcpy(&bytes, file, sizeof(bytes));
	ok = ok && utf16_eq_ascii(file + 2, bytes, on_volume);
	memset(args, 0, sizeof(args));
	args[0] = h;
	args[1] = 1; /* ObjectNameInformation */
	args[2] = (uintptr_t)object;
	args[3] = sizeof(object);
	snprintf(full, sizeof(full), "\\Device\\HarddiskVolume1%s", on_volume);
	ok = ok && svc_call(svc_lookup("NtQueryObject"), args) == STATUS_SUCCESS &&
		utf16_eq_ascii(object + 8, object[0], full);
	close_handle(h);
	return ok;
}

/* GetFinalPathNameByHandle puts a path together from the two names, and gives up with "bad path
 * name" when they do not fit. The answers are those of Windows 11.
 */
static void test_file_names(void)
{
	check(has_names("\\??\\C:\\Windows\\System32\\ntdll.dll", 0, "\\Windows\\System32\\ntdll.dll"),
	      "a file is named by its place on the volume, and by the volume");
	check(has_names("\\??\\c:\\WINDOWS\\system32\\NTDLL.dll", 0, "\\Windows\\System32\\ntdll.dll"),
	      "as it is on the disk, in whatever case it was opened");
	check(has_names("\\SystemRoot\\System32\\ntdll.dll", 0, "\\Windows\\System32\\ntdll.dll"),
	      "or by whatever way");
	check(has_names("\\??\\C:\\Windows\\", 1, "\\Windows") && has_names("\\??\\C:\\", 1, "\\"),
	      "a folder has no backslash at the end, but the top one is one");
}

static int64_t position_of(uint64_t h)
{
	int64_t at = -1;
	struct iosb io = { 0 };

	svc_call(svc_lookup("NtQueryInformationFile"), (uint64_t[11]){ h, (uintptr_t)&io, (uintptr_t)&at, sizeof(at), 14 });
	return at;
}

/* One call moves any number of bytes, and one with a bad buffer moves nothing. As on Windows 11 */
static void test_large_transfers(const char *dir)
{
	enum { BIG = (40 << 20) + 3, HALF = 0x10000, SOME = 4096 };
	const int32_t rd = svc_lookup("NtReadFile"), wr = svc_lookup("NtWriteFile");
	uint8_t *out = malloc(BIG), *in = malloc(BIG);
	uint8_t *half = mmap(NULL, 2 * HALF, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	const struct { const char *what; int write; uintptr_t buffer; uint32_t bytes, status; int told; } bad[] = {
		{ "read half a buffer", 0, (uintptr_t)half, 2 * HALF, 0xC0000005U, 0 },
		{ "read into nothing", 0, 0x10, SOME, 0xC0000005U, 0 },
		{ "read to address 0", 0, 0, SOME, 0xC0000005U, 0 },
		{ "write half a buffer", 1, (uintptr_t)half, 2 * HALF, 0xC00000E8U, 1 },
		{ "write from nothing", 1, 0x10, SOME, 0xC00000E8U, 1 },
		{ "write from address 0", 1, 0, SOME, 0xC00000E8U, 1 },
		{ "read no bytes", 0, 0, 0, 0, 1 },
		{ "write no bytes", 1, 0, 0, 0, 1 },
	};
	struct iosb io = { 0 };
	int64_t start = 0;
	uint64_t h = 0, left = 0;
	char name[320];
	uint32_t i, st;

	snprintf(name, sizeof(name), "%s\\large.bin", dir);
	open_as(name, ACCESS_READ | ACCESS_WRITE | ACCESS_ATTRIBUTES, ATTR_NORMAL, FILE_OVERWRITE_IF_ANY,
		FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT, &h);
	if (!out || !in || half == MAP_FAILED || munmap(half + HALF, HALF)) {
		check(0, "memory for large transfers");
		return;
	}
	for (i = 0; i < BIG; i++)
		out[i] = (uint8_t)(i * 7 + (i >> 16));
	st = svc_call(wr, (uint64_t[11]){ h, 0, 0, 0, (uintptr_t)&io, (uintptr_t)out, BIG });
	check(!st && !io.status && io.info == BIG && position_of(h) == BIG, "40 MiB are written in one call");
	st = svc_call(rd, (uint64_t[11]){ h, 0, 0, 0, (uintptr_t)&io, (uintptr_t)in, BIG, (uintptr_t)&start });
	check(!st && !io.status && io.info == BIG && !memcmp(in, out, BIG), "and read in one call");
	for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
		io.status = UNTOUCHED;
		io.info = UNTOUCHED;
		st = svc_call(bad[i].write ? wr : rd, (uint64_t[11]){ h, 0, 0, 0, (uintptr_t)&io, bad[i].buffer, bad[i].bytes,
								      bad[i].write ? 0 : (uintptr_t)&start });
		check(st == bad[i].status && position_of(h) == BIG &&
		      (bad[i].told ? (uint32_t)io.status == st && !io.info : (uint32_t)io.status == UNTOUCHED), bad[i].what);
	}
	close_handle(h);
	if (!open_shared(name, ACCESS_DELETE, 7, FILE_OPEN, 0, &left)) {
		delete_by(left, 13, 1);
		close_handle(left);
	}
	munmap(half, HALF);
	free(out);
	free(in);
}

/* A section cannot be larger than its file unless it is writable: then the file grows. As on Windows 11 */
/* More than 2 and more than 4 GB. The file takes no room: there is one word in it, at its end. */
static void test_large_file(const char *dir)
{
	const uint32_t access = 0xC0010000U; /* read, write, delete */
	const uint64_t size = 5ULL << 30, at = size - 4;
	char path[192], word[4] = { 0 };
	struct { int64_t allocated, end; uint32_t links; uint8_t doomed, folder, pad[2]; } standard = { 0 };
	struct iosb io;
	uint64_t h;
	uint32_t st;

	snprintf(path, sizeof(path), "%s\\large_file.dat", dir);
	check(open_as(path, access, 0, FILE_OPEN_IF, FILE_NON_DIRECTORY_FILE, &h) == STATUS_SUCCESS, "a new file");
	{
		const uint64_t args[11] = { h, 0, 0, 0, (uint64_t)(uintptr_t)&io, (uint64_t)(uintptr_t)"last", 4,
					    (uint64_t)(uintptr_t)&at };

		st = svc_call(svc_lookup("NtWriteFile"), args);
		check(st == STATUS_SUCCESS && io.info == 4, "write behind 4 GB");
	}
	close_handle(h);
	check(open_as(path, access, 0, FILE_OPEN, FILE_NON_DIRECTORY_FILE | 0x1000U /* gone when closed */, &h) == STATUS_SUCCESS,
	      "a file of 5 GB can be opened");
	{
		const uint64_t query[11] = { h, (uint64_t)(uintptr_t)&io, (uint64_t)(uintptr_t)&standard, sizeof(standard), 5 };
		const uint64_t args[11] = { h, 0, 0, 0, (uint64_t)(uintptr_t)&io, (uint64_t)(uintptr_t)word, 4,
					    (uint64_t)(uintptr_t)&at };

		check(svc_call(svc_lookup("NtQueryInformationFile"), query) == STATUS_SUCCESS && (uint64_t)standard.end == size,
		      "its size");
		check(svc_call(svc_lookup("NtReadFile"), args) == STATUS_SUCCESS && !memcmp(word, "last", 4), "read its end");
	}
	close_handle(h);
}

static void test_section_sizes(const char *dir)
{
	static const uint32_t protections[] = { 0x02, 0x08, 0x20, 0x80, 0x04 }; /* the last one is writable */
	static const int64_t files[] = { 0, 100, 5000 }, sections[] = { -1, 0, 1, 100, 101, 4096, 5000, 8192, 9000 };
	const int32_t create = svc_lookup("NtCreateSection"), set = svc_lookup("NtSetInformationFile");
	const int32_t query = svc_lookup("NtQueryInformationFile");
	uint64_t left = 0;
	char name[320];
	size_t p, f, s;
	int ok = 1;

	snprintf(name, sizeof(name), "%s\\sections.bin", dir);
	for (p = 0; p < sizeof(protections) / sizeof(protections[0]); p++) {
		for (f = 0; f < sizeof(files) / sizeof(files[0]); f++) {
			for (s = 0; s < sizeof(sections) / sizeof(sections[0]); s++) {
				const int writable = protections[p] == 0x04;
				const int64_t asked = sections[s] > 0 ? sections[s] : 0;
				const uint32_t wanted = !asked && !files[f] ? 0xC000011EU /* STATUS_MAPPED_FILE_SIZE_ZERO */ :
					asked > files[f] && !writable ? 0xC0000040U /* STATUS_SECTION_TOO_BIG */ : STATUS_SUCCESS;
				const int64_t size = asked > files[f] && writable ? asked : files[f];
				int64_t end = files[f], request = sections[s];
				struct file_std_info info = { 0 };
				struct iosb io = { 0 };
				uint64_t h = 0, section = 0;
				uint32_t st;

				open_as(name, ACCESS_READ | ACCESS_WRITE | ACCESS_ATTRIBUTES, ATTR_NORMAL, FILE_OVERWRITE_IF_ANY,
					FILE_NON_DIRECTORY_FILE, &h);
				svc_call(set, (uint64_t[11]){ h, (uintptr_t)&io, (uintptr_t)&end, sizeof(end), 20 });
				st = svc_call(create, (uint64_t[11]){ (uintptr_t)&section, SECTION_ALL_ACCESS, 0,
						      sections[s] < 0 ? 0 : (uintptr_t)&request, protections[p], SEC_COMMIT, h });
				svc_call(query, (uint64_t[11]){ h, (uintptr_t)&io, (uintptr_t)&info, sizeof(info), 5 });
				if (st != wanted || info.eof != size) {
					printf("  protection %x, file %lld, section %lld: %08x instead of %08x, the file has %lld\n",
					       protections[p], (long long)files[f], (long long)sections[s], st, wanted,
					       (long long)info.eof);
					ok = 0;
				}
				if (section)
					close_handle(section);
				close_handle(h);
			}
		}
	}
	check(ok, "a section is no larger than its file, or makes it longer");
	if (!open_shared(name, ACCESS_DELETE, 7, FILE_OPEN, 0, &left)) {
		delete_by(left, 13, 1);
		close_handle(left);
	}
}

static void test_file_attributes(const char *dir)
{
	static const struct { uint32_t set, file, folder; } values[] = {
		{ 0x1, 0x1, 0x11 }, { 0x2, 0x2, 0x12 }, { 0x4, 0x4, 0x14 }, { 0x7, 0x7, 0x17 },
		{ 0x20, 0x20, 0x30 }, { 0x40, 0x80, 0x10 }, { 0x80, 0x80, 0x10 }, { 0x82, 0x2, 0x12 },
		{ 0x200, 0x80, 0x10 }, { 0x400, 0x80, 0x10 }, { 0x800, 0x80, 0x10 }, { 0x1000, 0x1000, 0x1010 },
		{ 0x2000, 0x2000, 0x2010 }, { 0x4000, 0x80, 0x10 }, { 0x8000, 0x80, 0x10 }, { 0x20000, 0x20000, 0x20010 },
		{ 0x40000, 0x80, 0x10 }, { 0x80000, 0x80000, 0x80010 }, { 0x100000, 0x100000, 0x100010 },
	};
	static const struct { uint32_t asked, got; } made[] = {
		{ 0, 0x20 }, { 0x80, 0x20 }, { 0x1, 0x21 }, { 0x6, 0x26 }, { 0x10, 0x20 }, { 0x100, 0x120 },
		{ 0x2000, 0x20 }, { 0x800, 0x20 }, { 0x1000, 0x1020 },
	};
	const uint32_t change = ACCESS_READ | ACCESS_WRITE | ACCESS_ATTRIBUTES | ACCESS_SET_ATTR | ACCESS_DELETE;
	struct basic_info b = { 0 }, c = { 0 };
	char file[320], folder[300];
	uint64_t h, d, x;
	size_t i;
	int ok = 1;

	snprintf(folder, sizeof(folder), "%s\\attrs", dir);
	snprintf(file, sizeof(file), "%s\\attrs.txt", folder);
	open_as(folder, change, ATTR_NORMAL, FILE_CREATE, FILE_DIRECTORY_FILE, &d);
	for (i = 0; i < sizeof(made) / sizeof(made[0]); i++) {
		open_as(file, change, made[i].asked, FILE_CREATE, FILE_NON_DIRECTORY_FILE, &h);
		if (attributes_of(h) != made[i].got) {
			printf("  made with %x: %x\n", made[i].asked, attributes_of(h));
			ok = 0;
		}
		delete_by(h, 64, 0x11);
		close_handle(h);
	}
	check(ok, "a new file has the attributes that were asked for, and archive");

	open_as(file, change, ATTR_NORMAL, FILE_CREATE, FILE_NON_DIRECTORY_FILE, &h);
	check(attributes_of(h) == ATTR_ARCHIVE && attributes_of(d) == ATTR_FOLDER, "a file has archive, a folder nothing");
	for (i = 0, ok = 1; i < sizeof(values) / sizeof(values[0]); i++) {
		uint32_t s1 = set_attributes(h, values[i].set), s2 = set_attributes(d, values[i].set);

		if (s1 || s2 || attributes_of(h) != values[i].file || attributes_of(d) != values[i].folder) {
			printf("  %x: file %x %x, folder %x %x\n", values[i].set, s1, attributes_of(h), s2, attributes_of(d));
			ok = 0;
		}
	}
	check(ok, "attributes are kept as on Windows");
	check(set_attributes(h, ATTR_FOLDER) == STATUS_INVALID_PARAMETER && set_attributes(d, 0x100) == STATUS_INVALID_PARAMETER,
	      "a file is no folder, and a folder not temporary");
	set_attributes(h, ATTR_HIDDEN | ATTR_SYSTEM);
	check(!set_attributes(h, 0) && attributes_of(h) == (ATTR_HIDDEN | ATTR_SYSTEM), "0 changes nothing");
	check(shows(folder, "attrs.txt", ATTR_HIDDEN | ATTR_SYSTEM, 0), "names, handles and lists show the same");
	close_handle(h);

	check(open_as(file, ACCESS_WRITE, ATTR_NORMAL, FILE_OVERWRITE_IF_ANY, 0, &x) == STATUS_ACCESS_DENIED,
	      "a hidden file is not replaced by accident");
	check(!open_as(file, change, ATTR_HIDDEN | ATTR_SYSTEM, FILE_OVERWRITE_IF_ANY, 0, &h) &&
	      attributes_of(h) == (ATTR_HIDDEN | ATTR_SYSTEM | ATTR_ARCHIVE), "but by somebody who knows");
	set_attributes(h, ATTR_HIDDEN);
	write_byte(h);
	check(attributes_of(h) == (ATTR_HIDDEN | ATTR_ARCHIVE), "writing sets archive");

	set_attributes(h, ATTR_READONLY);
	check(!write_byte(h), "a read-only file is still written by who has it open");
	check(open_as(file, ACCESS_WRITE, 0, FILE_OPEN, 0, &x) == STATUS_ACCESS_DENIED &&
	      open_as(file, ACCESS_READ, 0, FILE_OVERWRITE_IF_ANY, 0, &x) == STATUS_ACCESS_DENIED, "and by nobody else");
	check(!open_as(file, ACCESS_READ, 0, FILE_OPEN, 0, &x), "it can be read");
	close_handle(x);
	check(open_as(file, ACCESS_DELETE, 0, FILE_OPEN, FILE_DELETE_ON_CLOSE, &x) == CANNOT_DELETE &&
	      delete_by(h, 13, 1) == CANNOT_DELETE && delete_by(h, 64, 1) == CANNOT_DELETE, "and not deleted");
	set_attributes(h, ATTR_NORMAL);

	/* times */
	b.created = 0x01d0000000000000LL;
	b.accessed = 0x01d1000000000000LL;
	b.written = 0x01d2000000000000LL;
	check(!basic_call("NtSetInformationFile", h, &b) && !basic_call("NtQueryInformationFile", h, &c) &&
	      c.created == b.created && c.accessed == b.accessed && c.written == b.written, "times are kept");
	b.created = b.accessed = 0;
	b.written = 0x01d2100000000000LL;
	basic_call("NtSetInformationFile", h, &b);
	basic_call("NtQueryInformationFile", h, &c);
	check(c.created == 0x01d0000000000000LL && c.accessed == 0x01d1000000000000LL && c.written == b.written,
	      "one of them alone, too");
	b.written = -1;
	check(!basic_call("NtSetInformationFile", h, &b) && !write_byte(h) && !basic_call("NtQueryInformationFile", h, &c) &&
	      c.written == 0x01d2100000000000LL, "after -1 this handle does not change the time any more");
	b.written = -5;
	check(basic_call("NtSetInformationFile", h, &b) == STATUS_INVALID_PARAMETER, "-5 is no time");
	open_as(file, ACCESS_READ, 0, FILE_OPEN, 0, &x);
	check(set_attributes(x, ATTR_ARCHIVE) == STATUS_ACCESS_DENIED, "changing them needs the right");
	close_handle(x);

	check(!set_reserve(h, 0) && set_reserve(h, 1) == NO_SUCH_RESERVE && !set_reserve(d, 0), "there is no storage reserve");
	{
		uint8_t remote[116];
		struct iosb io;
		uint64_t args[11] = { h, (uint64_t)(uintptr_t)&io, (uint64_t)(uintptr_t)remote, sizeof(remote), 55 };

		check(svc_call(svc_lookup("NtQueryInformationFile"), args) == STATUS_INVALID_PARAMETER,
		      "a local file has no remote protocol");
	}
	delete_by(h, 13, 1);
	close_handle(h);
	delete_by(d, 13, 1);
	close_handle(d);
}

/* ---- The change numbers of files ---- */

#define FSCTL_READ_FILE_USN_DATA     0x000900EBU
#define FSCTL_WRITE_USN_CLOSE_RECORD 0x000900EFU
#define USN_BUFFER_TOO_SMALL         0xC0000023U
#define USN_BAD_BUFFER               0xC00000E8U

struct usn_facts {
	uint32_t status, version, attributes, name_at;
	uint64_t info, file, parent, number;
	char name[64];
};

static uint32_t usn_request(uint64_t h, uint32_t code, const void *in, uint32_t in_len, void *out, uint32_t out_len,
			    uint64_t *info)
{
	struct iosb io = { 0x5555, 0x5555 };
	const uint64_t args[11] = { h, 0, 0, 0, (uint64_t)(uintptr_t)&io, code, (uint64_t)(uintptr_t)in, in_len,
				    (uint64_t)(uintptr_t)out, out_len };
	uint32_t st = svc_call(svc_lookup("NtFsControlFile"), args);

	*info = io.info;
	return st;
}

static struct usn_facts usn_record(uint64_t h, const uint16_t *versions, uint32_t in_len)
{
	struct usn_facts f = { 0 };
	uint8_t r[640] = { 0 }, *p = r + 8;
	uint32_t wide, bytes, i;

	f.status = usn_request(h, FSCTL_READ_FILE_USN_DATA, versions, in_len, r, sizeof(r), &f.info);
	if (f.status)
		return f;
	f.version = *(uint16_t *)(r + 4);
	wide = f.version == 3 ? 16 : 8;
	f.file = *(uint64_t *)p;
	f.parent = *(uint64_t *)(p + wide);
	p += 2 * wide;
	f.number = *(uint64_t *)p;
	f.attributes = *(uint32_t *)(p + 28);
	bytes = *(uint16_t *)(p + 32);
	f.name_at = *(uint16_t *)(p + 34);
	if (*(uint32_t *)r != f.info || *(uint64_t *)(p + 8) || *(uint64_t *)(p + 16) || *(uint32_t *)(p + 24))
		f.status = 1; /* a length that is wrong, or fields that only the journal fills */
	for (i = 0; i < bytes / 2 && i < sizeof(f.name) - 1; i++)
		f.name[i] = (char)*(uint16_t *)(r + f.name_at + 2 * i);
	return f;
}

static uint64_t file_number(uint64_t h)
{
	uint64_t number = 0;
	struct iosb io = { 0 };
	const uint64_t args[11] = { h, (uint64_t)(uintptr_t)&io, (uint64_t)(uintptr_t)&number, sizeof(number), 6 };

	svc_call(svc_lookup("NtQueryInformationFile"), args);
	return number;
}

static void test_change_numbers(const char *base)
{
	static const struct { const char *name; uint32_t length; } files[] = {
		{ "a", 64 }, { "abc.txt", 80 }, { "a longer name with spaces.dat", 120 },
	};
	const uint32_t access = ACCESS_READ | ACCESS_WRITE | ACCESS_ATTRIBUTES | ACCESS_DELETE;
	uint8_t room[256];
	struct usn_facts f, g;
	uint64_t h, d, x, info, number = 0;
	char dir[200], path[300], text[80];
	uint32_t st, i, k;
	int ok = 1;

	snprintf(dir, sizeof(dir), "%s\\numbers", base);
	open_as(dir, access, 0, FILE_CREATE, FILE_DIRECTORY_FILE, &d);
	for (i = 0; i < 3; i++) {
		snprintf(path, sizeof(path), "%s\\%s", dir, files[i].name);
		open_as(path, access, 0, FILE_CREATE, FILE_NON_DIRECTORY_FILE, &h);
		f = usn_record(h, NULL, 0);
		snprintf(text, sizeof(text), "change record of '%s' (%#x, %u bytes)", files[i].name, f.status, (uint32_t)f.info);
		check(!f.status && f.info == files[i].length && f.version == 2 && f.name_at == 60 && f.file == file_number(h) &&
		      f.parent == file_number(d) && f.number && f.attributes == ATTR_ARCHIVE && !strcmp(f.name, files[i].name),
		      text);
		if (i < 2) {
			delete_by(h, 64, 0x11);
			close_handle(h);
		}
	}
	for (i = 0; i <= 4; i++)
		for (k = 0; k <= 5; k++) {
			const uint16_t want[2] = { (uint16_t)i, (uint16_t)k };
			const int good = i <= k && k >= 2 && i <= 3;

			f = usn_record(h, want, sizeof(want));
			if (f.status != (good ? 0 : STATUS_INVALID_PARAMETER) ||
			    (good && (f.version != (k >= 3 ? 3u : 2u) || f.info != (k >= 3 ? 136u : 120u) ||
				      f.file != file_number(h) || f.parent != file_number(d) || strcmp(f.name, files[2].name)))) {
				printf("  versions %u to %u: %#x version %u, %u bytes\n", i, k, f.status, f.version, (uint32_t)f.info);
				ok = 0;
			}
		}
	check(ok, "the versions of the record");
	check(usn_record(h, (const uint16_t[2]){ 9, 9 }, 3).status == 0, "3 bytes of versions do not count");
	for (i = 0, ok = 1; i <= 128; i += 4) {
		st = usn_request(h, FSCTL_READ_FILE_USN_DATA, NULL, 0, i ? room : NULL, i, &info);
		ok &= i < 120 ? st == USN_BUFFER_TOO_SMALL && info == 0x5555 : !st && info == 120;
	}
	check(ok, "a record needs room for all of it");
	check(usn_request(h, FSCTL_READ_FILE_USN_DATA, NULL, 0, (void *)8, 256, &info) == USN_BAD_BUFFER && info == 0x5555,
	      "a record without memory");

	f = usn_record(h, NULL, 0);
	usleep(20000);
	write_byte(h);
	g = usn_record(h, NULL, 0);
	check(g.number > f.number, "the number grows with a change");
	check(!usn_request(h, FSCTL_WRITE_USN_CLOSE_RECORD, NULL, 0, &number, 8, &info) && info == 8 && number >= g.number,
	      "the number alone");
	check(usn_request(h, FSCTL_WRITE_USN_CLOSE_RECORD, NULL, 0, &number, 4, &info) == STATUS_INVALID_PARAMETER,
	      "half a number");
	delete_by(h, 64, 0x11);
	close_handle(h);

	f = usn_record(d, NULL, 0);
	check(!f.status && f.info == 80 && f.attributes == ATTR_FOLDER && f.file == file_number(d) &&
	      !strcmp(f.name, "numbers"), "a folder");
	delete_by(d, 64, 0x11);
	close_handle(d);
	open_as("\\??\\Z:\\", ACCESS_READ | ACCESS_ATTRIBUTES, 0, FILE_OPEN, FILE_DIRECTORY_FILE, &x);
	f = usn_record(x, NULL, 0);
	check(!f.status && f.info == 64 && !strcmp(f.name, ".") && f.file == f.parent, "the root folder");
	close_handle(x);
}

/*
 * What CM_Enumerate_Enumerators and CM_Enumerate_Classes ask \\Device\\DeviceApi\\CMApi. The answers are those of Windows 11; which names
 * there are is a matter of the installation.
 */
static uint32_t names_request(uint64_t api, uint32_t kind, uint32_t index, uint32_t room, uint32_t *answer, uint64_t *info)
{
	uint32_t in[5] = { sizeof(in), 0, kind, index, 0x14 };
	struct iosb io = { 0 };
	const uint64_t args[11] = { api, 0, 0, 0, (uintptr_t)&io, 0x0047080BU, (uintptr_t)in, sizeof(in), (uintptr_t)answer, room };
	uint32_t st;

	memset(answer, 0xEE, 256);
	st = svc_call(svc_lookup("NtDeviceIoControlFile"), args);
	*info = io.info;
	return st;
}

static void enumerate_names(uint64_t api)
{
	static const struct {
		uint32_t kind, index, room;
		uint32_t status, info, inner, bytes;
	} cases[] = {
		{ 2, 0, 98, 0, 98, 0, 78 },		  { 3, 0, 98, 0, 98, 0, 78 },
		{ 2, 100000, 98, 0, 20, 0x8000001AU, 78 }, { 2, 100000, 50, 0, 20, 0x8000001AU, 30 },
		{ 1, 100000, 98, 0, 20, 0x8000001AU, 78 }, { 2, 0, 97, 0, 20, 0xC0000023U, 78 },
		{ 3, 0, 50, 0, 20, 0xC0000023U, 78 },	  { 4, 0, 50, 0, 20, 0xC000000DU, 30 },
		{ 2, 0, 20, 0, 20, 0xC000000DU, 0 },	  { 2, 0, 8, 0xC000000DU, 0, 0xEEEEEEEEU, 0xEEEEEEEEU },
	};
	uint32_t answer[64], first[4];
	const uint16_t *name = (const uint16_t *)(answer + 4);
	uint64_t info;
	unsigned int i;

	for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		const uint32_t st = names_request(api, cases[i].kind, cases[i].index, cases[i].room, answer, &info);

		if (st != cases[i].status || info != cases[i].info || answer[1] != cases[i].inner || answer[2] != cases[i].bytes)
			printf("  names of kind %u, %u, %u bytes: %#x info %llu, %#x %u\n", cases[i].kind, cases[i].index, cases[i].room,
			       st, (unsigned long long)info, answer[1], answer[2]);
		check(st == cases[i].status && info == cases[i].info && answer[1] == cases[i].inner && answer[2] == cases[i].bytes,
		      "a request for the names of classes");
	}
	names_request(api, 2, 0, 98, answer, &info);
	check(name[0] == '{' && name[37] == '}' && !name[38], "the name of a class is a GUID");
	memcpy(first, answer + 4, sizeof(first));
	names_request(api, 2, 1, 98, answer, &info);
	check(!answer[1] && memcmp(first, answer + 4, sizeof(first)), "the next one is another one");
	for (i = 0; !names_request(api, 2, i, 98, answer, &info) && !answer[1]; i++)
		;
	check(i > 20 && answer[1] == 0x8000001AU, "Windows has many classes");
}

/* A request about the device @name. @what: the relative that is asked for */
static uint32_t device_request(uint64_t api, uint32_t code, const uint16_t *name, uint32_t what, void *answer, uint32_t room)
{
	struct {
		uint32_t size, flags, kind, pad;
		uint64_t name;
		uint32_t bytes, what, header, pad2;
	} in = { sizeof(in), 0, 1, 0, (uintptr_t)name, 0, what, 0x14, 0 };
	struct iosb io = { 0 };
	const uint64_t args[11] = { api, 0, 0, 0, (uintptr_t)&io, code, (uintptr_t)&in, sizeof(in), (uintptr_t)answer, room };
	const uint32_t *inner = answer;
	uint32_t st;

	while (name[in.bytes / 2])
		in.bytes += 2;
	in.bytes += 2;
	if (code == 0x00470827U) {
		in.what = 0x14;
		in.header = 0x14;
	}
	st = svc_call(svc_lookup("NtDeviceIoControlFile"), args);
	return st ? st : inner[1];
}

#define DEVICE_NAME 200

/* Every device below @parent. Returns how many there are */
static int devices_below(uint64_t api, const uint16_t *parent, int depth)
{
	uint8_t answer[0x10 + 2 * DEVICE_NAME + 4];
	uint16_t name[DEVICE_NAME];
	uint32_t status[5];
	int count = 0;

	if (depth > 8 || device_request(api, 0x00470823U, parent, 2, answer, sizeof(answer)))
		return 0;
	do {
		int root = 1;

		memcpy(name, answer + 0x10, sizeof(name));
		for (int i = 0; i < 5; i++)
			root &= name[i] == (uint16_t)"ROOT\\"[i];
		count++;
		check(!device_request(api, 0x00470827U, name, 0, status, sizeof(status)), "a device has a status");
		/* started, with a driver; ROOT devices say so, and only a few are hidden in the Device Manager */
		check((status[2] & 0x0180000BU) == 0x0180000AU + root, "a status that Windows gives");
		if (root)
			check(!(status[2] & 0x40000000U), "the Device Manager shows it");
		check(!device_request(api, 0x00470823U, name, 1, answer, sizeof(answer)) &&
		      !memcmp(answer + 0x10, parent, ((const uint32_t *)answer)[2]), "the parent of a child");
		count += devices_below(api, name, depth + 1);
	} while (!device_request(api, 0x00470823U, name, 3, answer, sizeof(answer)));
	return count;
}

/* The tree has every device of the list once */
static void device_tree(uint64_t api)
{
	static const uint16_t root[] = u"HTREE\\ROOT\\0";
	uint32_t in[6] = { sizeof(in), 0, 0, 0, 0, 0x14 }, status[5];
	static uint8_t list[65536];
	struct iosb io = { 0 };
	const uint64_t args[11] = { api, 0, 0, 0, (uintptr_t)&io, 0x00470803U, (uintptr_t)in, sizeof(in), (uintptr_t)list, sizeof(list) };
	const uint16_t *p = (const uint16_t *)(list + 0x10);
	int listed = 0;

	check(!svc_call(svc_lookup("NtDeviceIoControlFile"), args) && !((uint32_t *)list)[1], "the list of devices");
	while (*p) {
		listed++;
		while (*p++)
			;
	}
	check(devices_below(api, root, 0) + 1 == listed, "the tree has every device once");
	check(!device_request(api, 0x00470827U, root, 0, status, sizeof(status)) && status[2] == 0x4180000AU, "the root");
	check(device_request(api, 0x00470823U, root, 1, list, sizeof(list)) == 0xC000000EU, "nothing above the root");
	check(device_request(api, 0x00470823U, root, 3, list, sizeof(list)) == 0xC000000EU, "nothing beside the root");
}

/* DEVPKEY_DeviceClass_*: what Windows 11 answers for the class Keyboard, whose key every installation has */
static void class_properties(uint64_t api)
{
	static const uint16_t keyboard[] = u"{4d36e96b-e325-11ce-bfc1-08002be10318}", nobody[] = u"{00000000-1111-2222-3333-444444444444}";
	static const uint32_t of_class[4] = { 0x259abffcU, 0x47ce50a7U, 0xc96808afU, 0x6633d7a7U };
	static const uint32_t of_name[4] = { 0xb725f130U, 0x101a47efU, 0x6002f1a5U, 0xaceb9e8cU };
	static const struct {
		const uint16_t *class;
		const uint32_t *format;
		uint32_t id, status, type;
		const char *text;
	} cases[] = {
		{ keyboard, of_class, 3, 0, 0x12, "Keyboard" },
		{ keyboard, of_class, 2, 0, 0x19, "@%SystemRoot%\\System32\\SysClass.Dll,-3002" },
		{ keyboard, of_name, 10, 0, 0x19, "@%SystemRoot%\\System32\\SysClass.Dll,-3002" },
		{ keyboard, of_class, 12, 0, 0x2012, "%SystemRoot%\\System32\\setupapi.dll,-3" },
		{ keyboard, of_class, 7, 0, 0x11, NULL },
		{ keyboard, of_class, 14, 0, 0x10, NULL },
		{ keyboard, of_class, 8, 0xC0000225U, 0, NULL },
		{ nobody, of_class, 3, 0xC0000034U, 0, NULL },
	};
	uint32_t in[18], answer[256];
	struct iosb io;
	unsigned int i;

	for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		const uint64_t args[11] = { api, 0, 0, 0, (uintptr_t)&io, 0x00470813U, (uintptr_t)in, sizeof(in), (uintptr_t)answer,
					    sizeof(answer) };

		memset(in, 0, sizeof(in));
		in[0] = sizeof(in);
		in[2] = 2;
		memcpy(in + 4, &cases[i].class, sizeof(uint64_t));
		in[6] = sizeof(keyboard);
		memcpy(in + 7, cases[i].format, 16);
		in[11] = cases[i].id;
		in[17] = 0x14;
		memset(answer, 0xEE, sizeof(answer));
		check(!svc_call(svc_lookup("NtDeviceIoControlFile"), args) && answer[1] == cases[i].status && answer[3] == cases[i].type,
		      "a property of a class");
		if (cases[i].text)
			check(utf16_eq_ascii((const uint16_t *)(answer + 4), 2 * (uint32_t)strlen(cases[i].text) + 2, cases[i].text) &&
			      answer[2] == 2 * strlen(cases[i].text) + (cases[i].type == 0x2012 ? 4 : 2), "its text");
		if (cases[i].type == 0x11)
			check(answer[2] == 1 && *(uint8_t *)(answer + 4) == 0xFF, "yes");
	}
}

int main(void)
{
	int32_t s_create, s_open, s_read, s_write, s_qinfo, s_sinfo, s_flush;
	int32_t s_qdir, s_qattr, s_qfull, s_del, s_qobj;
	int32_t s_csec, s_map, s_unmap, s_ciocp, s_riocp;
	uint64_t args[11];
	char dir_nt[128], f1_nt[160], f2_nt[160];
	uint16_t dir_w[128], f1_w[160], f2_w[160], pat_w[32];
	struct ustr dir_us, f1_us, f2_us, pat_us;
	struct obj_attr oa;
	struct iosb io;
	uint64_t dh = 0, fh = 0, fh2 = 0;
	uint32_t st;

	g_fd = open("/dev/glassbone", O_RDWR);
	if (g_fd < 0) {
		perror("open /dev/glassbone");
		return 1;
	}

	s_create = svc_lookup("NtCreateFile");
	s_open = svc_lookup("NtOpenFile");
	s_read = svc_lookup("NtReadFile");
	s_write = svc_lookup("NtWriteFile");
	s_qinfo = svc_lookup("NtQueryInformationFile");
	s_sinfo = svc_lookup("NtSetInformationFile");
	s_flush = svc_lookup("NtFlushBuffersFile");
	s_qdir = svc_lookup("NtQueryDirectoryFile");
	s_qattr = svc_lookup("NtQueryAttributesFile");
	s_qfull = svc_lookup("NtQueryFullAttributesFile");
	s_del = svc_lookup("NtDeleteFile");
	s_qobj = svc_lookup("NtQueryObject");
	s_csec = svc_lookup("NtCreateSection");
	s_map = svc_lookup("NtMapViewOfSection");
	s_unmap = svc_lookup("NtUnmapViewOfSection");
	s_ciocp = svc_lookup("NtCreateIoCompletion");
	s_riocp = svc_lookup("NtRemoveIoCompletion");

	check(s_create >= 0 && s_open >= 0 && s_read >= 0 && s_write >= 0 &&
	      s_qinfo >= 0 && s_sinfo >= 0 && s_flush >= 0 && s_qdir >= 0 &&
	      s_qattr >= 0 && s_qfull >= 0 && s_del >= 0,
	      "all file services registered");

	snprintf(dir_nt, sizeof(dir_nt), "\\??\\Z:\\var\\tmp\\gb_k7b_%d", (int)getpid());
	snprintf(f1_nt, sizeof(f1_nt), "%s\\alpha.txt", dir_nt);
	snprintf(f2_nt, sizeof(f2_nt), "%s\\temp_del.txt", dir_nt);
	make_ustr(&dir_us, dir_w, dir_nt);
	make_ustr(&f1_us, f1_w, f1_nt);
	make_ustr(&f2_us, f2_w, f2_nt);

	/* 1. Create directory via NtCreateFile(FILE_DIRECTORY_FILE) */
	memset(&oa, 0, sizeof(oa));
	oa.length = sizeof(oa);
	oa.object_name = &dir_us;
	memset(&io, 0, sizeof(io));
	memset(args, 0, sizeof(args));
	args[0] = (uintptr_t)&dh;
	args[1] = FILE_ALL_ACCESS;
	args[2] = (uintptr_t)&oa;
	args[3] = (uintptr_t)&io;
	args[7] = FILE_CREATE;
	args[8] = FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT;
	st = svc_call(s_create, args);
	check(st == STATUS_SUCCESS && dh != 0 && io.info == 2,
	      "NtCreateFile creates directory");

	/* 2. Relative create via RootDirectory handle */
	{
		uint16_t rel_w[64];
		struct ustr rel_us;
		struct obj_attr roa;
		const char *msg = "glassbone-k7b-file-io";
		char rbuf[64];
		int64_t off0 = 0;

		make_ustr(&rel_us, rel_w, "alpha.txt");
		memset(&roa, 0, sizeof(roa));
		roa.length = sizeof(roa);
		roa.root_dir = dh;
		roa.object_name = &rel_us;

		memset(&io, 0, sizeof(io));
		memset(args, 0, sizeof(args));
		args[0] = (uintptr_t)&fh;
		args[1] = FILE_ALL_ACCESS;
		args[2] = (uintptr_t)&roa;
		args[3] = (uintptr_t)&io;
		args[7] = FILE_CREATE;
		args[8] = FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT;
		st = svc_call(s_create, args);
		check(st == STATUS_SUCCESS && fh != 0 && io.info == 2,
		      "relative NtCreateFile under directory succeeds");

		/* Second FILE_CREATE collides */
		st = svc_call(s_create, args);
		check(st == STATUS_OBJECT_NAME_COLLISION,
		      "FILE_CREATE on existing file collides");

		/* NtQueryObject(Type) */
		{
			uint8_t tbuf[256];
			uint32_t tr = 0;

			memset(args, 0, sizeof(args));
			args[0] = fh;
			args[1] = 2;
			args[2] = (uintptr_t)tbuf;
			args[3] = sizeof(tbuf);
			args[4] = (uintptr_t)&tr;
			st = svc_call(s_qobj, args);
			check(st == STATUS_SUCCESS, "NtQueryObject(Type) on File succeeds");
		}

		/* Write */
		memset(&io, 0, sizeof(io));
		memset(args, 0, sizeof(args));
		args[0] = fh;
		args[4] = (uintptr_t)&io;
		args[5] = (uintptr_t)msg;
		args[6] = (uint64_t)strlen(msg);
		st = svc_call(s_write, args);
		check(st == STATUS_SUCCESS && io.info == strlen(msg),
		      "NtWriteFile writes payload");

		/* Flush */
		memset(&io, 0, sizeof(io));
		memset(args, 0, sizeof(args));
		args[0] = fh;
		args[1] = (uintptr_t)&io;
		st = svc_call(s_flush, args);
		check(st == STATUS_SUCCESS, "NtFlushBuffersFile succeeds");

		/* Query Standard & Position & Basic & Name */
		{
			struct file_std_info si;
			struct file_basic_info bi;
			int64_t pos = -1;
			uint8_t nbuf[512];

			memset(args, 0, sizeof(args));
			args[0] = fh;
			args[1] = (uintptr_t)&io;
			args[2] = (uintptr_t)&si;
			args[3] = sizeof(si);
			args[4] = 5; /* FileStandardInformation */
			st = svc_call(s_qinfo, args);
			check(st == STATUS_SUCCESS && si.eof == (int64_t)strlen(msg) && !si.is_dir,
			      "FileStandardInformation reports exact size");

			args[2] = (uintptr_t)&pos;
			args[3] = sizeof(pos);
			args[4] = 14; /* FilePositionInformation */
			st = svc_call(s_qinfo, args);
			check(st == STATUS_SUCCESS && pos == (int64_t)strlen(msg),
			      "FilePositionInformation tracks cursor");

			args[2] = (uintptr_t)&bi;
			args[3] = sizeof(bi);
			args[4] = 4; /* FileBasicInformation */
			st = svc_call(s_qinfo, args);
			check(st == STATUS_SUCCESS && bi.mtime > 0 && bi.attrs == 0x20 /* archive */,
			      "FileBasicInformation reports timestamp & attributes");

			memset(nbuf, 0, sizeof(nbuf));
			args[2] = (uintptr_t)nbuf;
			args[3] = sizeof(nbuf);
			args[4] = 9; /* FileNameInformation */
			st = svc_call(s_qinfo, args);
			check(st == STATUS_SUCCESS && *(uint32_t *)nbuf > 0,
			      "FileNameInformation returns UTF-16 path");
		}

		/* Read from offset 0 */
		memset(rbuf, 0, sizeof(rbuf));
		memset(&io, 0, sizeof(io));
		memset(args, 0, sizeof(args));
		args[0] = fh;
		args[4] = (uintptr_t)&io;
		args[5] = (uintptr_t)rbuf;
		args[6] = sizeof(rbuf) - 1;
		args[7] = (uintptr_t)&off0;
		st = svc_call(s_read, args);
		check(st == STATUS_SUCCESS && io.info == strlen(msg) &&
		      strcmp(rbuf, msg) == 0, "NtReadFile reads exact payload");

		/* Read at EOF -> STATUS_END_OF_FILE */
		memset(args, 0, sizeof(args));
		args[0] = fh;
		args[4] = (uintptr_t)&io;
		args[5] = (uintptr_t)rbuf;
		args[6] = 16;
		st = svc_call(s_read, args);
		check(st == STATUS_END_OF_FILE, "NtReadFile at EOF returns STATUS_END_OF_FILE");

		/* 3. File-backed kernel Section over real kernel File handle! */
		{
			uint64_t sh = 0, ssz = 4096, base = 0, vsz = 0;

			memset(args, 0, sizeof(args));
			args[0] = (uintptr_t)&sh;
			args[1] = SECTION_ALL_ACCESS;
			args[3] = (uintptr_t)&ssz;
			args[4] = PAGE_READWRITE;
			args[5] = SEC_COMMIT;
			args[6] = fh;
			st = svc_call(s_csec, args);
			check(st == STATUS_SUCCESS && sh != 0,
			      "NtCreateSection over real kernel File handle succeeds");

			memset(args, 0, sizeof(args));
			args[0] = sh;
			args[1] = (uint64_t)-1;
			args[2] = (uintptr_t)&base;
			args[6] = (uintptr_t)&vsz;
			args[9] = PAGE_READWRITE;
			st = svc_call(s_map, args);
			check(st == STATUS_SUCCESS && base != 0 &&
			      memcmp((const void *)(uintptr_t)base, msg, strlen(msg)) == 0,
			      "file-backed kernel Section view contains file bytes");

			memcpy((void *)(uintptr_t)base, "MAPPED-WRITE!", 13);

			memset(args, 0, sizeof(args));
			args[0] = (uint64_t)-1;
			args[1] = base;
			svc_call(s_unmap, args);
			close_handle(sh);

			/* Verify file sees mapped write */
			memset(rbuf, 0, sizeof(rbuf));
			memset(args, 0, sizeof(args));
			args[0] = fh;
			args[4] = (uintptr_t)&io;
			args[5] = (uintptr_t)rbuf;
			args[6] = 13;
			args[7] = (uintptr_t)&off0;
			st = svc_call(s_read, args);
			check(st == STATUS_SUCCESS && memcmp(rbuf, "MAPPED-WRITE!", 13) == 0,
			      "NtReadFile observes write through mapped Section view");
		}

		/* Truncate via FileEndOfFileInformation */
		{
			int64_t new_eof = 13;
			struct file_std_info si;

			memset(args, 0, sizeof(args));
			args[0] = fh;
			args[1] = (uintptr_t)&io;
			args[2] = (uintptr_t)&new_eof;
			args[3] = sizeof(new_eof);
			args[4] = 20; /* FileEndOfFileInformation */
			st = svc_call(s_sinfo, args);
			check(st == STATUS_SUCCESS, "FileEndOfFileInformation truncates file");

			memset(args, 0, sizeof(args));
			args[0] = fh;
			args[1] = (uintptr_t)&io;
			args[2] = (uintptr_t)&si;
			args[3] = sizeof(si);
			args[4] = 5;
			svc_call(s_qinfo, args);
			check(si.eof == 13, "truncated size is 13");
		}
		close_handle(fh);
	}

	/* 4. Case-insensitive NtQueryAttributesFile & NtQueryFullAttributesFile */
	{
		char ci_nt[160];
		uint16_t ci_w[160];
		struct ustr ci_us;
		struct file_basic_info bi;
		struct file_net_open_info ni;

		snprintf(ci_nt, sizeof(ci_nt), "%s\\ALPHA.TXT", dir_nt);
		make_ustr(&ci_us, ci_w, ci_nt);
		memset(&oa, 0, sizeof(oa));
		oa.length = sizeof(oa);
		oa.object_name = &ci_us;

		memset(args, 0, sizeof(args));
		args[0] = (uintptr_t)&oa;
		args[1] = (uintptr_t)&bi;
		st = svc_call(s_qattr, args);
		check(st == STATUS_SUCCESS && bi.attrs == 0x20,
		      "case-insensitive NtQueryAttributesFile succeeds");

		args[1] = (uintptr_t)&ni;
		st = svc_call(s_qfull, args);
		check(st == STATUS_SUCCESS && ni.eof == 13,
		      "case-insensitive NtQueryFullAttributesFile reports size 13");
	}

	/* A directory of the system drive is the same one in every spelling. */
	{
		static const char *const names[] = {
			"\\??\\C:\\Windows\\Temp\\GbCase_%d",
			"\\??\\C:\\WINDOWS\\temp\\GBCASE_%d\\Inner",
			"\\??\\C:\\Windows\\Temp\\GbCase_%d\\inner",
		};
		struct file_basic_info bi;
		char nt[160];
		uint16_t w[160];
		struct ustr us;
		int i;

		for (i = 0; i < 2; i++) {
			uint64_t h = 0;

			snprintf(nt, sizeof(nt), names[i], (int)getpid());
			make_ustr(&us, w, nt);
			memset(&oa, 0, sizeof(oa));
			oa.length = sizeof(oa);
			oa.object_name = &us;
			memset(args, 0, sizeof(args));
			args[0] = (uintptr_t)&h;
			args[1] = FILE_ALL_ACCESS;
			args[2] = (uintptr_t)&oa;
			args[3] = (uintptr_t)&io;
			args[7] = FILE_CREATE;
			args[8] = FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT;
			st = svc_call(s_create, args);
			check(st == STATUS_SUCCESS && h != 0, "directory on the system drive is created");
			if (h)
				close_handle(h);
		}
		for (i = 2; i >= 0; i--) {
			snprintf(nt, sizeof(nt), names[i], (int)getpid());
			make_ustr(&us, w, nt);
			memset(&oa, 0, sizeof(oa));
			oa.length = sizeof(oa);
			oa.object_name = &us;
			memset(args, 0, sizeof(args));
			args[0] = (uintptr_t)&oa;
			args[1] = (uintptr_t)&bi;
			st = svc_call(s_qattr, args);
			if (i == 1)
				check(st == STATUS_OBJECT_NAME_NOT_FOUND,
				      "a directory deleted in one spelling is gone in the other");
			else
				check(st == STATUS_SUCCESS && (bi.attrs & 0x10),
				      "a directory created in one spelling is found in the other");
			svc_call(s_del, args);
		}
	}

	/* 5. Async File + K6b IoCompletion association */
	if (s_ciocp >= 0 && s_riocp >= 0) {
		uint64_t iocp_h = 0, afh = 0;
		uint64_t comp_info[2];
		uint64_t key_out = 0, apc_out = 0;
		const int64_t to = -10000000LL, from_the_start = 0; /* 1s */
		char rbuf[32];

		memset(args, 0, sizeof(args));
		args[0] = (uintptr_t)&iocp_h;
		args[1] = 0x001F0003U;
		svc_call(s_ciocp, args);

		memset(&oa, 0, sizeof(oa));
		oa.length = sizeof(oa);
		oa.object_name = &f1_us;
		memset(args, 0, sizeof(args));
		args[0] = (uintptr_t)&afh;
		args[1] = FILE_ALL_ACCESS;
		args[2] = (uintptr_t)&oa;
		args[3] = (uintptr_t)&io;
		args[5] = FILE_NON_DIRECTORY_FILE; /* async: no SYNCHRONOUS_IO */
		st = svc_call(s_open, args);
		check(st == STATUS_SUCCESS && afh != 0, "async NtOpenFile succeeds");

		comp_info[0] = iocp_h;
		comp_info[1] = 0xCAFEBABEULL;
		memset(args, 0, sizeof(args));
		args[0] = afh;
		args[1] = (uintptr_t)&io;
		args[2] = (uintptr_t)comp_info;
		args[3] = sizeof(comp_info);
		args[4] = 30; /* FileCompletionInformation */
		st = svc_call(s_sinfo, args);
		check(st == STATUS_SUCCESS, "FileCompletionInformation associates kernel IOCP");

		memset(args, 0, sizeof(args));
		args[0] = afh;
		args[3] = 0x12345678ULL; /* ApcContext */
		args[4] = (uintptr_t)&io;
		args[5] = (uintptr_t)rbuf;
		args[6] = 13;
		check(svc_call(s_read, args) == 0xc000000dU, "async NtReadFile has to say where");
		args[7] = (uintptr_t)&from_the_start;
		st = svc_call(s_read, args);
		check(st == STATUS_SUCCESS, "async NtReadFile succeeds");

		memset(&io, 0, sizeof(io));
		memset(args, 0, sizeof(args));
		args[0] = iocp_h;
		args[1] = (uintptr_t)&key_out;
		args[2] = (uintptr_t)&apc_out;
		args[3] = (uintptr_t)&io;
		args[4] = (uintptr_t)&to;
		st = svc_call(s_riocp, args);
		check(st == STATUS_SUCCESS && key_out == 0xCAFEBABEULL &&
		      apc_out == 0x12345678ULL && io.info == 13,
		      "async NtReadFile posts completion packet to kernel IoCompletion");

		close_handle(afh);
		close_handle(iocp_h);
	}

	test_copy_file_chunk(dir_nt);
	test_file_security(dir_nt);
	test_reparse_points(dir_nt);
	test_share_modes(dir_nt);
	test_section_sizes(dir_nt);
	test_large_transfers(dir_nt);
	test_large_file(dir_nt);
	test_file_attributes(dir_nt);
	test_change_numbers(dir_nt);
	test_missing_drives();
	test_file_names();
	test_mount_queries();
	test_trailing_backslash();
	test_file_locks(dir_nt);
	test_scattered_transfers(dir_nt);
	test_paging_files();

	/* 6. NtQueryDirectoryFile wildcard enumeration */
	{
		uint8_t dbuf[4096];

		make_ustr(&pat_us, pat_w, "*.TXT");
		memset(&io, 0, sizeof(io));
		memset(args, 0, sizeof(args));
		args[0] = dh;
		args[4] = (uintptr_t)&io;
		args[5] = (uintptr_t)dbuf;
		args[6] = sizeof(dbuf);
		args[7] = 3; /* FileBothDirectoryInformation */
		args[8] = 0; /* ReturnSingleEntry = FALSE */
		args[9] = (uintptr_t)&pat_us;
		args[10] = 1; /* RestartScan = TRUE */
		st = svc_call(s_qdir, args);
		check(st == STATUS_SUCCESS && io.info > 94,
		      "NtQueryDirectoryFile(*.TXT) finds alpha.txt");

		args[10] = 0;
		st = svc_call(s_qdir, args);
		check(st == STATUS_NO_MORE_FILES,
		      "second NtQueryDirectoryFile returns STATUS_NO_MORE_FILES");
	}

	/* 7. FILE_DELETE_ON_CLOSE and NtDeleteFile cleanup */
	memset(&oa, 0, sizeof(oa));
	oa.length = sizeof(oa);
	oa.object_name = &f2_us;
	memset(args, 0, sizeof(args));
	args[0] = (uintptr_t)&fh2;
	args[1] = FILE_ALL_ACCESS;
	args[2] = (uintptr_t)&oa;
	args[3] = (uintptr_t)&io;
	args[7] = FILE_CREATE;
	args[8] = FILE_NON_DIRECTORY_FILE | FILE_DELETE_ON_CLOSE;
	st = svc_call(s_create, args);
	check(st == STATUS_SUCCESS && fh2 != 0, "FILE_DELETE_ON_CLOSE file created");
	close_handle(fh2);

	{
		struct file_basic_info bi;

		memset(args, 0, sizeof(args));
		args[0] = (uintptr_t)&oa;
		args[1] = (uintptr_t)&bi;
		st = svc_call(s_qattr, args);
		check(st == STATUS_OBJECT_NAME_NOT_FOUND,
		      "FILE_DELETE_ON_CLOSE unlinked file on last handle close");
	}

	/* Delete alpha.txt and test directory */
	oa.object_name = &f1_us;
	memset(args, 0, sizeof(args));
	args[0] = (uintptr_t)&oa;
	st = svc_call(s_del, args);
	check(st == STATUS_SUCCESS, "NtDeleteFile removes alpha.txt");

	close_handle(dh);
	oa.object_name = &dir_us;
	args[0] = (uintptr_t)&oa;
	st = svc_call(s_del, args);
	check(st == STATUS_SUCCESS, "NtDeleteFile removes empty test directory");

	/* 8. Large-directory case-insensitive lookup (multi-page readdir regression) */
	{
		char ldir[128], lpath[192], nt_target[256];
		uint16_t k32_w[256];
		struct ustr k32_us;
		struct file_basic_info bi;
		int ci_ok = 1;

		snprintf(ldir, sizeof(ldir), "/tmp/gb_ci_large_%ld", (long)getpid());
		if (mkdir(ldir, 0755) < 0 && errno != EEXIST)
			ci_ok = 0;
		for (int idx = 0; ci_ok && idx < 500; idx++) {
			int tfd;

			if (idx == 499)
				snprintf(lpath, sizeof(lpath), "%s/Zebra_MixedCase_499.Dll", ldir);
			else
				snprintf(lpath, sizeof(lpath), "%s/entry_%04d_placeholder_name.dat", ldir, idx);
			tfd = open(lpath, O_CREAT | O_WRONLY | O_TRUNC, 0644);
			if (tfd < 0)
				ci_ok = 0;
			else
				close(tfd);
		}
		if (ci_ok) {
			snprintf(nt_target, sizeof(nt_target),
				 "\\??\\Z:\\tmp\\gb_ci_large_%ld\\ZEBRA_MIXEDCASE_499.DLL",
				 (long)getpid());
			make_ustr(&k32_us, k32_w, nt_target);
			memset(&oa, 0, sizeof(oa));
			oa.length = sizeof(oa);
			oa.object_name = &k32_us;
			oa.attributes = 0x40; /* OBJ_CASE_INSENSITIVE */
			memset(&bi, 0, sizeof(bi));
			memset(args, 0, sizeof(args));
			args[0] = (uintptr_t)&oa;
			args[1] = (uintptr_t)&bi;
			st = svc_call(s_qattr, args);
			check(st == STATUS_SUCCESS && bi.attrs == 0x20,
			      "case-insensitive NtQueryAttributesFile finds mixed-case file in 500-entry dir");
		} else {
			check(0, "setup 500-entry dir for case-insensitive NtQueryAttributesFile");
		}
		for (int idx = 0; idx < 500; idx++) {
			if (idx == 499)
				snprintf(lpath, sizeof(lpath), "%s/Zebra_MixedCase_499.Dll", ldir);
			else
				snprintf(lpath, sizeof(lpath), "%s/entry_%04d_placeholder_name.dat", ldir, idx);
			unlink(lpath);
		}
		rmdir(ldir);

		/* Also verify Windows System32 KERNEL32.DLL when Windows sysroot or win11-ro is mounted */
		make_ustr(&k32_us, k32_w, "\\??\\C:\\Windows\\System32");
		memset(&oa, 0, sizeof(oa));
		oa.length = sizeof(oa);
		oa.object_name = &k32_us;
		oa.attributes = 0x40;
		memset(&bi, 0, sizeof(bi));
		memset(args, 0, sizeof(args));
		args[0] = (uintptr_t)&oa;
		args[1] = (uintptr_t)&bi;
		if (svc_call(s_qattr, args) == STATUS_SUCCESS) {
			make_ustr(&k32_us, k32_w, "\\??\\C:\\Windows\\SYSTEM32\\KERNEL32.DLL");
			memset(&bi, 0, sizeof(bi));
			st = svc_call(s_qattr, args);
			check(st == STATUS_SUCCESS && bi.attrs == 0x20,
			      "case-insensitive NtQueryAttributesFile finds KERNEL32.DLL in large System32 dir");
		} else if (access("/tmp/win11-ro/Windows/System32", F_OK) == 0) {
			make_ustr(&k32_us, k32_w, "\\??\\Z:\\tmp\\win11-ro\\Windows\\SYSTEM32\\KERNEL32.DLL");
			memset(&bi, 0, sizeof(bi));
			st = svc_call(s_qattr, args);
			check(st == STATUS_SUCCESS && bi.attrs == 0x20,
			      "case-insensitive NtQueryAttributesFile finds KERNEL32.DLL in large System32 dir");
		}
	}

	/* 9. Milestone 12: Ring-0 \Device\DeviceApi\{CMNotify,CMApi} + NtDeviceIoControlFile */
	{
		int32_t s_ioctl = svc_lookup("NtDeviceIoControlFile");
		int32_t s_sub = svc_lookup("NtSubscribeWnfStateChange");
		int32_t s_unsub = svc_lookup("NtUnsubscribeWnfStateChange");
		int32_t s_info = svc_lookup("NtQueryWnfStateNameInformation");
		uint16_t dev_w[128];
		struct ustr dev_us;
		uint64_t cmn_h = 0, cma_h = 0;

		check(s_ioctl >= 0 && s_sub >= 0 && s_unsub >= 0 && s_info >= 0,
		      "NtDeviceIoControlFile and WNF subscription services are registered");

		/* \Device\DeviceApi\CMNotify */
		make_ustr(&dev_us, dev_w, "\\Device\\DeviceApi\\CMNotify");
		memset(&oa, 0, sizeof(oa));
		oa.length = sizeof(oa);
		oa.object_name = &dev_us;
		oa.attributes = 0x40; /* OBJ_CASE_INSENSITIVE */
		memset(&io, 0, sizeof(io));
		memset(args, 0, sizeof(args));
		args[0] = (uintptr_t)&cmn_h;
		args[1] = 0x00100003U; /* FILE_READ_DATA | FILE_WRITE_DATA | SYNCHRONIZE */
		args[2] = (uintptr_t)&oa;
		args[3] = (uintptr_t)&io;
		args[6] = 3; /* FILE_SHARE_READ | FILE_SHARE_WRITE */
		args[7] = FILE_OPEN;
		args[8] = FILE_SYNCHRONOUS_IO_NONALERT;
		st = svc_call(s_create, args);
		check(st == STATUS_SUCCESS && cmn_h != 0,
		      "NtCreateFile opens Ring-0 \\Device\\DeviceApi\\CMNotify");

		if (cmn_h) {
			/* x64 cfgmgr32 supplies a 416-byte CM_NOTIFY_FILTER at offset 520. */
			uint32_t req[234] = { [130] = 416, [131] = 1 }; /* All interfaces */
			uint64_t state = 0, subscription = 0;
			uint32_t present = 0;

			memset(&io, 0, sizeof(io));
			memset(args, 0, sizeof(args));
			args[0] = cmn_h;
			args[4] = (uintptr_t)&io;
			args[5] = 0x00470800U;
			args[8] = (uintptr_t)&state;
			args[9] = sizeof(state);
			st = svc_call(s_ioctl, args);
			check(st == 0xc000000dU && !io.info && !state,
			      "CMNotify rejects a missing registration filter");
			args[6] = (uintptr_t)req;
			args[7] = sizeof(req);
			st = svc_call(s_ioctl, args);
			check(st == STATUS_SUCCESS && state && io.info == sizeof(state),
			      "CMNotify 0x470800 returns a WNF state name");

			if (state) {
				memset(args, 0, sizeof(args));
				args[0] = (uintptr_t)&state;
				args[2] = 1;
				args[3] = (uintptr_t)&subscription;
				check(!svc_call(s_sub, args) && subscription,
				      "CMNotify accepts a WNF state change subscription");
				args[1] = 1;
				args[2] = 0;
				args[3] = (uintptr_t)&present;
				args[4] = sizeof(present);
				check(!svc_call(s_info, args) && present == 1,
				      "WNF confirms a subscriber on the registration");
				check(!svc_call(s_unsub, args), "WNF unsubscribe succeeds");
			}

			/* 0x470804 GET_NOTIFICATION when idle:
			 * out_len=0 -> STATUS_INVALID_PARAMETER, out_len>=5 -> STATUS_SUCCESS + [u32 0] */
			{
				uint32_t empty_out[2] = { 0xa5a5a5a5U, 0x5a5a5a5aU };

				memset(&io, 0, sizeof(io));
				memset(args, 0, sizeof(args));
				args[0] = cmn_h;
				args[4] = (uintptr_t)&io;
				args[5] = 0x00470804U;
				st = svc_call(s_ioctl, args);
				check(st == 0xc000000dU /* STATUS_INVALID_PARAMETER */,
				      "CMNotify 0x470804 rejects 0-byte output when idle");
				args[8] = (uintptr_t)empty_out;
				args[9] = sizeof(empty_out);
				st = svc_call(s_ioctl, args);
				check(st == STATUS_SUCCESS && io.info == sizeof(uint32_t) &&
				      empty_out[0] == 0U && empty_out[1] == 0x5a5a5a5aU,
				      "CMNotify 0x470804 returns info=4 EventCount=0 when idle");
			}
			memset(&io, 0, sizeof(io));
			memset(args, 0, sizeof(args));
			args[0] = cmn_h;
			args[4] = (uintptr_t)&io;
			args[5] = 0x0047080cU;
			check(!svc_call(s_ioctl, args) && !io.info,
			      "CMNotify 0x47080c unregisters the filter");
			memset(args, 0, sizeof(args));
			args[0] = (uintptr_t)&state;
			args[3] = (uintptr_t)&present;
			args[4] = sizeof(present);
			check(!svc_call(s_info, args) && !present,
			      "The WNF state name disappears on unregister");
			close_handle(cmn_h);
		}

		/* \Device\DeviceApi\CMApi */
		make_ustr(&dev_us, dev_w, "\\Device\\DeviceApi\\CMApi");
		memset(&oa, 0, sizeof(oa));
		oa.length = sizeof(oa);
		oa.object_name = &dev_us;
		oa.attributes = 0x40;
		memset(&io, 0, sizeof(io));
		memset(args, 0, sizeof(args));
		args[0] = (uintptr_t)&cma_h;
		args[1] = 0x00100003U;
		args[2] = (uintptr_t)&oa;
		args[3] = (uintptr_t)&io;
		args[6] = 3;
		args[7] = FILE_OPEN;
		args[8] = FILE_SYNCHRONOUS_IO_NONALERT;
		st = svc_call(s_create, args);
		check(st == STATUS_SUCCESS && cma_h != 0,
		      "NtCreateFile opens Ring-0 \\Device\\DeviceApi\\CMApi");

		if (cma_h) {
			uint8_t req_in[0x28];
			uint8_t out_buf[512];
			uint32_t *hdr = (uint32_t *)out_buf;

			enumerate_names(cma_h);
			device_tree(cma_h);
			class_properties(cma_h);

			/* 0x470807 GET_IFACE_LIST -> STATUS_SUCCESS with header + double-NUL list */
			memset(req_in, 0, sizeof(req_in));
			memset(out_buf, 0xAA, sizeof(out_buf));
			*(uint32_t *)(req_in + 0) = sizeof(req_in);
			*(uint32_t *)(req_in + 0x24) = 0x14U;
			memset(&io, 0, sizeof(io));
			memset(args, 0, sizeof(args));
			args[0] = cma_h;
			args[4] = (uintptr_t)&io;
			args[5] = 0x00470807U;
			args[6] = (uintptr_t)req_in;
			args[7] = sizeof(req_in);
			args[8] = (uintptr_t)out_buf;
			args[9] = sizeof(out_buf);
			st = svc_call(s_ioctl, args);
			check(st == STATUS_SUCCESS && hdr[0] == 0x14U &&
			      hdr[1] == STATUS_SUCCESS && hdr[2] >= 2 && io.info >= 0x12U,
			      "CMApi 0x470807 queries Ring-0 PnP device interfaces");

			/* 10. Ring-0 \Device\GbAudio KS interfaces, properties, aliases & keys via CMApi */
			{
				static const uint8_t kscat_audio[16] = {
					0x04, 0xad, 0x94, 0x69, 0xef, 0x93, 0xd0, 0x11,
					0xa3, 0xcc, 0x00, 0xa0, 0xc9, 0x22, 0x31, 0x96
				};
				static const uint8_t kscat_render[16] = {
					0x3e, 0x77, 0xe8, 0x65, 0x56, 0x8f, 0xd0, 0x11,
					0xa3, 0xb9, 0x00, 0xa0, 0xc9, 0x22, 0x31, 0x96
				};
				static const uint8_t kscat_realtime[16] = {
					0xfc, 0x5f, 0x11, 0xeb, 0xc8, 0x10, 0x64, 0x49,
					0x83, 0x1d, 0x6d, 0xcb, 0x02, 0xe6, 0xf2, 0x3f
				};
				static const uint8_t kscat_topo[16] = {
					0x40, 0x4a, 0xa5, 0xdd, 0x4c, 0x1e, 0xd1, 0x11,
					0xa0, 0x50, 0x40, 0x57, 0x05, 0xc1, 0x00, 0x00
				};
				static const uint8_t pk_iface_fn[20] = {
					0x6e, 0x51, 0x6e, 0x02, 0x14, 0xb8, 0x4b, 0x41,
					0x83, 0xcd, 0x85, 0x6d, 0x6f, 0xef, 0x48, 0x22,
					2, 0, 0, 0
				};
				static const uint8_t pk_iface_en[20] = {
					0x6e, 0x51, 0x6e, 0x02, 0x14, 0xb8, 0x4b, 0x41,
					0x83, 0xcd, 0x85, 0x6d, 0x6f, 0xef, 0x48, 0x22,
					3, 0, 0, 0
				};
				static const uint8_t pk_inst_id[20] = {
					0xc8, 0x4f, 0xc3, 0x78, 0x4a, 0x10, 0xca, 0x4a,
					0x9e, 0xa4, 0x52, 0x4d, 0x52, 0x99, 0x6e, 0x57,
					0x00, 0x01, 0x00, 0x00
				};
				static const uint8_t pk_dev_fn[20] = {
					0x4e, 0x25, 0x5c, 0xa4, 0x1c, 0xdf, 0xfd, 0x4e,
					0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0,
					14, 0, 0, 0
				};
				static const uint8_t pk_dev_pdo[20] = {
					0x4e, 0x25, 0x5c, 0xa4, 0x1c, 0xdf, 0xfd, 0x4e,
					0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0,
					16, 0, 0, 0
				};
				static const uint8_t pk_custom[20] = {
					0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
					0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00,
					99, 0, 0, 0
				};
				const char *wave_link =
					"\\\\?\\ROOT#GBAUDIO#0001#{6994ad04-93ef-11d0-a3cc-00a0c9223196}\\WaveSpeaker";
				const char *topo_link =
					"\\\\?\\ROOT#GBAUDIO#0001#{6994ad04-93ef-11d0-a3cc-00a0c9223196}\\TopologySpeaker";
				const char *wave_render =
					"\\\\?\\ROOT#GBAUDIO#0001#{65e8773e-8f56-11d0-a3b9-00a0c9223196}\\WaveSpeaker";
				const char *wave_rt =
					"\\\\?\\ROOT#GBAUDIO#0001#{eb115ffc-10c8-4964-831d-6dcb02e6f23f}\\WaveSpeaker";
				const char *topo_topo =
					"\\\\?\\ROOT#GBAUDIO#0001#{dda54a40-1e4c-11d1-a050-405705c10000}\\TopologySpeaker";
				const char *dev_inst = "ROOT\\GBAUDIO\\0001";
				const char *missing_inst = "ROOT\\DOES_NOT_EXIST\\9999";
				uint16_t wave_w[160], topo_w[160], dev_w2[64], miss_w[64];
				uint32_t wave_b = make_wstr_bytes(wave_w, wave_link);
				uint32_t topo_b = make_wstr_bytes(topo_w, topo_link);
				uint32_t dev_b = make_wstr_bytes(dev_w2, dev_inst);
				uint32_t miss_b = make_wstr_bytes(miss_w, missing_inst);
				uint8_t big_out[2048];
				uint32_t *bhdr = (uint32_t *)big_out;
				uint8_t req48[0x48];
				uint8_t req38[0x38];
				uint8_t req30[0x30];
				uint8_t req28[0x28];
				uint8_t req18[0x18];

				/* 0x470807 KSCATEGORY_AUDIO returns WaveSpeaker & TopologySpeaker */
				memset(req28, 0, sizeof(req28));
				*(uint32_t *)(req28 + 0x00) = sizeof(req28);
				*(uint32_t *)(req28 + 0x04) = 0x10000U; /* PRESENT */
				memcpy(req28 + 0x08, kscat_audio, 16);
				*(uint32_t *)(req28 + 0x24) = 0x14U;
				memset(big_out, 0, sizeof(big_out));
				st = cmapi_call(s_ioctl, cma_h, 0x00470807U,
						req28, sizeof(req28), big_out, sizeof(big_out), &io);
				check(st == STATUS_SUCCESS && bhdr[0] == 0x14U && bhdr[1] == STATUS_SUCCESS &&
				      multi_sz_has_ascii((const uint16_t *)(big_out + 0x10), bhdr[2], wave_link) &&
				      multi_sz_has_ascii((const uint16_t *)(big_out + 0x10), bhdr[2], topo_link),
				      "CMApi 0x470807 lists \\Device\\GbAudio KSCATEGORY_AUDIO interfaces");

				/* 0x470803 GET_DEVICE_ID_LIST includes ROOT\GBAUDIO\0001 */
				memset(req18, 0, sizeof(req18));
				*(uint32_t *)(req18 + 0x00) = sizeof(req18);
				*(uint32_t *)(req18 + 0x14) = 0x14U;
				memset(big_out, 0, sizeof(big_out));
				st = cmapi_call(s_ioctl, cma_h, 0x00470803U,
						req18, sizeof(req18), big_out, sizeof(big_out), &io);
				check(st == STATUS_SUCCESS && bhdr[0] == 0x14U && bhdr[1] == STATUS_SUCCESS &&
				      multi_sz_has_ascii((const uint16_t *)(big_out + 0x10), bhdr[2], dev_inst),
				      "CMApi 0x470803 lists ROOT\\GBAUDIO\\0001 devnode");

				/* 0x470843 VALIDATE_DEVICE_INSTANCE (CM_Locate_DevNodeW) */
				memset(req28, 0, sizeof(req28));
				*(uint32_t *)(req28 + 0x00) = sizeof(req28);
				*(uint32_t *)(req28 + 0x04) = 1U;
				*(uint32_t *)(req28 + 0x08) = 1U; /* DevNode */
				*(uint64_t *)(req28 + 0x10) = (uintptr_t)dev_w2;
				*(uint32_t *)(req28 + 0x18) = dev_b;
				*(uint32_t *)(req28 + 0x20) = 8U;
				memset(big_out, 0, sizeof(big_out));
				st = cmapi_call(s_ioctl, cma_h, 0x00470843U,
						req28, sizeof(req28), big_out, 64, &io);
				check(st == STATUS_SUCCESS && bhdr[0] == 8U && bhdr[1] == STATUS_SUCCESS,
				      "CMApi 0x470843 locates ROOT\\GBAUDIO\\0001");

				*(uint64_t *)(req28 + 0x10) = (uintptr_t)miss_w;
				*(uint32_t *)(req28 + 0x18) = miss_b;
				st = cmapi_call(s_ioctl, cma_h, 0x00470843U,
						req28, sizeof(req28), big_out, 64, &io);
				check(st == STATUS_SUCCESS && bhdr[0] == 8U &&
				      bhdr[1] == STATUS_OBJECT_NAME_NOT_FOUND,
				      "CMApi 0x470843 reports NOT_FOUND for unknown devnode");

				/* 0x470823 GET_RELATED_DEVICE_INSTANCE parent of ROOT\GBAUDIO\0001 -> HTREE\ROOT\0 */
				memset(req28, 0, sizeof(req28));
				*(uint32_t *)(req28 + 0x00) = sizeof(req28);
				*(uint32_t *)(req28 + 0x08) = 1U;
				*(uint64_t *)(req28 + 0x10) = (uintptr_t)dev_w2;
				*(uint32_t *)(req28 + 0x18) = dev_b;
				*(uint32_t *)(req28 + 0x1C) = 1U; /* Parent */
				*(uint32_t *)(req28 + 0x20) = 0x14U;
				memset(big_out, 0, sizeof(big_out));
				st = cmapi_call(s_ioctl, cma_h, 0x00470823U,
						req28, sizeof(req28), big_out, sizeof(big_out), &io);
				check(st == STATUS_SUCCESS && bhdr[1] == STATUS_SUCCESS &&
				      utf16_eq_ascii((const uint16_t *)(big_out + 0x10), bhdr[2], "HTREE\\ROOT\\0"),
				      "CMApi 0x470823 returns HTREE\\ROOT\\0 as parent of ROOT\\GBAUDIO\\0001");

				/* 0x47083F GET_DEVICE_INTERFACE_ALIAS (Wave->Render/Realtime, Topo->Topo, mismatch) */
				memset(req28, 0, sizeof(req28));
				*(uint32_t *)(req28 + 0x00) = sizeof(req28);
				memcpy(req28 + 0x08, kscat_render, 16);
				*(uint64_t *)(req28 + 0x18) = (uintptr_t)wave_w;
				*(uint32_t *)(req28 + 0x20) = wave_b;
				*(uint32_t *)(req28 + 0x24) = 0x14U;
				memset(big_out, 0, sizeof(big_out));
				st = cmapi_call(s_ioctl, cma_h, 0x0047083FU,
						req28, sizeof(req28), big_out, sizeof(big_out), &io);
				check(st == STATUS_SUCCESS && bhdr[1] == STATUS_SUCCESS &&
				      utf16_eq_ascii((const uint16_t *)(big_out + 0x10), bhdr[2], wave_render),
				      "CMApi 0x47083F maps WaveSpeaker AUDIO -> RENDER alias");

				memcpy(req28 + 0x08, kscat_realtime, 16);
				memset(big_out, 0, sizeof(big_out));
				st = cmapi_call(s_ioctl, cma_h, 0x0047083FU,
						req28, sizeof(req28), big_out, sizeof(big_out), &io);
				check(st == STATUS_SUCCESS && bhdr[1] == STATUS_SUCCESS &&
				      utf16_eq_ascii((const uint16_t *)(big_out + 0x10), bhdr[2], wave_rt),
				      "CMApi 0x47083F maps WaveSpeaker AUDIO -> REALTIME alias");

				memcpy(req28 + 0x08, kscat_topo, 16);
				memset(big_out, 0, sizeof(big_out));
				st = cmapi_call(s_ioctl, cma_h, 0x0047083FU,
						req28, sizeof(req28), big_out, sizeof(big_out), &io);
				check(st == STATUS_SUCCESS && bhdr[1] == 0xC00002B9U,
				      "CMApi 0x47083F rejects WaveSpeaker -> TOPOLOGY with STATUS_NO_INTERFACE");

				*(uint64_t *)(req28 + 0x18) = (uintptr_t)topo_w;
				*(uint32_t *)(req28 + 0x20) = topo_b;
				memset(big_out, 0, sizeof(big_out));
				st = cmapi_call(s_ioctl, cma_h, 0x0047083FU,
						req28, sizeof(req28), big_out, sizeof(big_out), &io);
				check(st == STATUS_SUCCESS && bhdr[1] == STATUS_SUCCESS &&
				      utf16_eq_ascii((const uint16_t *)(big_out + 0x10), bhdr[2], topo_topo),
				      "CMApi 0x47083F maps TopologySpeaker AUDIO -> TOPOLOGY alias");

				/* 0x47080F GET_OBJECT_PROPERTY_KEYS (interface & devnode) */
				memset(req28, 0, sizeof(req28));
				*(uint32_t *)(req28 + 0x00) = sizeof(req28);
				*(uint32_t *)(req28 + 0x08) = 4U; /* DeviceInterface */
				*(uint64_t *)(req28 + 0x10) = (uintptr_t)wave_w;
				*(uint32_t *)(req28 + 0x18) = wave_b;
				*(uint32_t *)(req28 + 0x20) = 0x14U;
				memset(big_out, 0, sizeof(big_out));
				st = cmapi_call(s_ioctl, cma_h, 0x0047080FU,
						req28, sizeof(req28), big_out, sizeof(big_out), &io);
				check(st == STATUS_SUCCESS && bhdr[0] == 0x14U &&
				      bhdr[1] == STATUS_SUCCESS && bhdr[2] >= 80U && (bhdr[2] % 20U) == 0,
				      "CMApi 0x47080F lists WaveSpeaker interface property keys");

				*(uint32_t *)(req28 + 0x08) = 1U; /* DevNode */
				*(uint64_t *)(req28 + 0x10) = (uintptr_t)dev_w2;
				*(uint32_t *)(req28 + 0x18) = dev_b;
				memset(big_out, 0, sizeof(big_out));
				st = cmapi_call(s_ioctl, cma_h, 0x0047080FU,
						req28, sizeof(req28), big_out, sizeof(big_out), &io);
				check(st == STATUS_SUCCESS && bhdr[1] == STATUS_SUCCESS &&
				      bhdr[2] >= 160U && (bhdr[2] % 20U) == 0,
				      "CMApi 0x47080F lists ROOT\\GBAUDIO\\0001 devnode property keys");

				/* 0x470813 GET_OBJECT_PROPERTY: short buffer probe + full read */
				memset(req48, 0, sizeof(req48));
				*(uint32_t *)(req48 + 0x00) = sizeof(req48);
				*(uint32_t *)(req48 + 0x08) = 4U; /* DeviceInterface */
				*(uint64_t *)(req48 + 0x10) = (uintptr_t)wave_w;
				*(uint32_t *)(req48 + 0x18) = wave_b;
				memcpy(req48 + 0x1C, pk_iface_fn, 20);
				*(uint32_t *)(req48 + 0x44) = 0x14U;
				memset(big_out, 0, sizeof(big_out));
				st = cmapi_call(s_ioctl, cma_h, 0x00470813U,
						req48, sizeof(req48), big_out, 0x14U, &io);
				check(st == STATUS_SUCCESS && bhdr[1] == 0xC0000023U &&
				      bhdr[2] == 18U && bhdr[3] == 0x12U && io.info == 0x14U,
				      "CMApi 0x470813 reports BUFFER_TOO_SMALL + size + type on short buffer");

				memset(big_out, 0, sizeof(big_out));
				st = cmapi_call(s_ioctl, cma_h, 0x00470813U,
						req48, sizeof(req48), big_out, sizeof(big_out), &io);
				check(st == STATUS_SUCCESS && bhdr[1] == STATUS_SUCCESS &&
				      bhdr[3] == 0x12U &&
				      utf16_eq_ascii((const uint16_t *)(big_out + 0x10), bhdr[2], "Speakers"),
				      "CMApi 0x470813 returns WaveSpeaker FriendlyName = Speakers");

				memcpy(req48 + 0x1C, pk_iface_en, 20);
				memset(big_out, 0, sizeof(big_out));
				st = cmapi_call(s_ioctl, cma_h, 0x00470813U,
						req48, sizeof(req48), big_out, sizeof(big_out), &io);
				check(st == STATUS_SUCCESS && bhdr[1] == STATUS_SUCCESS &&
				      bhdr[2] == 1U && bhdr[3] == 0x11U && big_out[0x10] == 0xFFU &&
				      io.info >= 0x14U,
				      "CMApi 0x470813 returns WaveSpeaker Enabled = DEVPROP_TRUE");

				memcpy(req48 + 0x1C, pk_inst_id, 20);
				memset(big_out, 0, sizeof(big_out));
				st = cmapi_call(s_ioctl, cma_h, 0x00470813U,
						req48, sizeof(req48), big_out, sizeof(big_out), &io);
				check(st == STATUS_SUCCESS && bhdr[1] == STATUS_SUCCESS &&
				      utf16_eq_ascii((const uint16_t *)(big_out + 0x10), bhdr[2], dev_inst),
				      "CMApi 0x470813 returns WaveSpeaker InstanceId = ROOT\\GBAUDIO\\0001");

				/* DevNode properties via 0x470813 */
				*(uint32_t *)(req48 + 0x08) = 1U;
				*(uint64_t *)(req48 + 0x10) = (uintptr_t)dev_w2;
				*(uint32_t *)(req48 + 0x18) = dev_b;
				memcpy(req48 + 0x1C, pk_dev_fn, 20);
				memset(big_out, 0, sizeof(big_out));
				st = cmapi_call(s_ioctl, cma_h, 0x00470813U,
						req48, sizeof(req48), big_out, sizeof(big_out), &io);
				check(st == STATUS_SUCCESS && bhdr[1] == STATUS_SUCCESS &&
				      utf16_eq_ascii((const uint16_t *)(big_out + 0x10), bhdr[2], "Glassbone Speakers"),
				      "CMApi 0x470813 returns DevNode FriendlyName = Glassbone Speakers");

				memcpy(req48 + 0x1C, pk_dev_pdo, 20);
				memset(big_out, 0, sizeof(big_out));
				st = cmapi_call(s_ioctl, cma_h, 0x00470813U,
						req48, sizeof(req48), big_out, sizeof(big_out), &io);
				check(st == STATUS_SUCCESS && bhdr[1] == STATUS_SUCCESS &&
				      utf16_eq_ascii((const uint16_t *)(big_out + 0x10), bhdr[2], "\\Device\\GbAudio"),
				      "CMApi 0x470813 returns DevNode PDOName = \\Device\\GbAudio");

				/* 0x470817 SET_OBJECT_PROPERTY + round-trip read + delete */
				{
					uint32_t test_val = 0x12345678U;

					memset(req48, 0, sizeof(req48));
					*(uint32_t *)(req48 + 0x00) = sizeof(req48);
					*(uint32_t *)(req48 + 0x08) = 4U;
					*(uint64_t *)(req48 + 0x10) = (uintptr_t)wave_w;
					*(uint32_t *)(req48 + 0x18) = wave_b;
					memcpy(req48 + 0x1C, pk_custom, 20);
					*(uint32_t *)(req48 + 0x30) = 0x07U; /* DEVPROP_TYPE_UINT32 */
					*(uint64_t *)(req48 + 0x38) = (uintptr_t)&test_val;
					*(uint32_t *)(req48 + 0x40) = sizeof(test_val);
					*(uint32_t *)(req48 + 0x44) = 8U;
					memset(big_out, 0, sizeof(big_out));
					st = cmapi_call(s_ioctl, cma_h, 0x00470817U,
							req48, sizeof(req48), big_out, 64, &io);
					check(st == STATUS_SUCCESS && bhdr[0] == 8U && bhdr[1] == STATUS_SUCCESS,
					      "CMApi 0x470817 sets custom interface property");

					*(uint32_t *)(req48 + 0x44) = 0x14U;
					memset(big_out, 0, sizeof(big_out));
					st = cmapi_call(s_ioctl, cma_h, 0x00470813U,
							req48, sizeof(req48), big_out, sizeof(big_out), &io);
					check(st == STATUS_SUCCESS && bhdr[1] == STATUS_SUCCESS &&
					      bhdr[2] == 4U && bhdr[3] == 0x07U &&
					      *(uint32_t *)(big_out + 0x10) == test_val,
					      "CMApi 0x470813 reads back property written via 0x470817");

					*(uint32_t *)(req48 + 0x30) = 0U; /* delete */
					*(uint64_t *)(req48 + 0x38) = 0;
					*(uint32_t *)(req48 + 0x40) = 0U;
					*(uint32_t *)(req48 + 0x44) = 8U;
					st = cmapi_call(s_ioctl, cma_h, 0x00470817U,
							req48, sizeof(req48), big_out, 64, &io);
					check(st == STATUS_SUCCESS && bhdr[1] == STATUS_SUCCESS,
					      "CMApi 0x470817 deletes custom interface property");

					*(uint32_t *)(req48 + 0x44) = 0x14U;
					st = cmapi_call(s_ioctl, cma_h, 0x00470813U,
							req48, sizeof(req48), big_out, sizeof(big_out), &io);
					check(st == STATUS_SUCCESS && bhdr[1] == 0xC0000225U,
					      "CMApi 0x470813 reports STATUS_NOT_FOUND after delete");
				}

				/* 0x47081B GET_REGISTRY_PROPERTY (CM_DRP_DEVICEDESC & CM_DRP_CLASSGUID) */
				memset(req38, 0, sizeof(req38));
				*(uint32_t *)(req38 + 0x00) = sizeof(req38);
				*(uint32_t *)(req38 + 0x08) = 1U;
				*(uint64_t *)(req38 + 0x10) = (uintptr_t)dev_w2;
				*(uint32_t *)(req38 + 0x18) = dev_b;
				*(uint32_t *)(req38 + 0x1C) = 1U; /* CM_DRP_DEVICEDESC */
				*(uint32_t *)(req38 + 0x34) = 0x14U;
				memset(big_out, 0, sizeof(big_out));
				st = cmapi_call(s_ioctl, cma_h, 0x0047081BU,
						req38, sizeof(req38), big_out, sizeof(big_out), &io);
				check(st == STATUS_SUCCESS && bhdr[1] == STATUS_SUCCESS && bhdr[3] == 1U &&
				      utf16_eq_ascii((const uint16_t *)(big_out + 0x10), bhdr[2],
						     "Glassbone Audio Device"),
				      "CMApi 0x47081B returns CM_DRP_DEVICEDESC for ROOT\\GBAUDIO\\0001");

				*(uint32_t *)(req38 + 0x1C) = 9U; /* CM_DRP_CLASSGUID */
				memset(big_out, 0, sizeof(big_out));
				st = cmapi_call(s_ioctl, cma_h, 0x0047081BU,
						req38, sizeof(req38), big_out, sizeof(big_out), &io);
				check(st == STATUS_SUCCESS && bhdr[1] == STATUS_SUCCESS && bhdr[3] == 1U &&
				      utf16_eq_ascii((const uint16_t *)(big_out + 0x10), bhdr[2],
						     "{4d36e96c-e325-11ce-bfc1-08002be10318}"),
				      "CMApi 0x47081B formats CM_DRP_CLASSGUID as REG_SZ GUID");

				/* 0x470853 OPEN_DEVICE_INTERFACE_KEY & 0x47085B OPEN_DEVICE_KEY */
				{
					int32_t s_open_key = svc_lookup("NtOpenKey");
					uint64_t sys_h = 0;
					uint16_t sys_w[64];
					struct ustr sys_us;
					int hive_mounted = 0;

					if (s_open_key >= 0) {
						make_ustr(&sys_us, sys_w, "\\Registry\\Machine\\System");
						memset(&oa, 0, sizeof(oa));
						oa.length = sizeof(oa);
						oa.object_name = &sys_us;
						oa.attributes = 0x40;
						memset(args, 0, sizeof(args));
						args[0] = (uintptr_t)&sys_h;
						args[1] = 0x20019U;
						args[2] = (uintptr_t)&oa;
						if (svc_call(s_open_key, args) == STATUS_SUCCESS && sys_h) {
							hive_mounted = 1;
							close_handle(sys_h);
						}
					}

					/* Missing interface -> STATUS_OBJECT_NAME_NOT_FOUND */
					memset(req30, 0, sizeof(req30));
					*(uint32_t *)(req30 + 0x00) = sizeof(req30);
					*(uint32_t *)(req30 + 0x08) = 4U;
					*(uint64_t *)(req30 + 0x10) = (uintptr_t)miss_w;
					*(uint32_t *)(req30 + 0x18) = miss_b;
					*(uint32_t *)(req30 + 0x1C) = 0x20019U;
					*(uint32_t *)(req30 + 0x28) = 0x10U;
					memset(big_out, 0, sizeof(big_out));
					st = cmapi_call(s_ioctl, cma_h, 0x00470853U,
							req30, sizeof(req30), big_out, 64, &io);
					check(st == STATUS_SUCCESS && bhdr[0] == 0x10U &&
					      bhdr[1] == STATUS_OBJECT_NAME_NOT_FOUND,
					      "CMApi 0x470853 rejects unknown interface key");

					/* WaveSpeaker interface key */
					*(uint64_t *)(req30 + 0x10) = (uintptr_t)wave_w;
					*(uint32_t *)(req30 + 0x18) = wave_b;
					memset(big_out, 0, sizeof(big_out));
					st = cmapi_call(s_ioctl, cma_h, 0x00470853U,
							req30, sizeof(req30), big_out, 64, &io);
					if (hive_mounted) {
						uint64_t kh = *(uint64_t *)(big_out + 8);

						check(st == STATUS_SUCCESS && bhdr[1] == STATUS_SUCCESS && kh != 0,
						      "CMApi 0x470853 opens WaveSpeaker Device Parameters key");
						if (kh)
							check(close_handle(kh) == STATUS_SUCCESS,
							      "WaveSpeaker interface key is a valid user handle");
					} else {
						check(st == STATUS_SUCCESS && bhdr[0] == 0x10U &&
						      (bhdr[1] == STATUS_SUCCESS || bhdr[1] == STATUS_OBJECT_NAME_NOT_FOUND),
						      "CMApi 0x470853 handles unbooted registry cleanly");
					}

					/* DevNode HW (0x11) & SW (0x12) keys */
					memset(req30, 0, sizeof(req30));
					*(uint32_t *)(req30 + 0x00) = sizeof(req30);
					*(uint32_t *)(req30 + 0x04) = 0x11U; /* Hardware/Device */
					*(uint32_t *)(req30 + 0x08) = 1U;
					*(uint64_t *)(req30 + 0x10) = (uintptr_t)dev_w2;
					*(uint32_t *)(req30 + 0x18) = dev_b;
					*(uint32_t *)(req30 + 0x1C) = 0x20019U;
					*(uint32_t *)(req30 + 0x28) = 0x10U;
					memset(big_out, 0, sizeof(big_out));
					st = cmapi_call(s_ioctl, cma_h, 0x0047085BU,
							req30, sizeof(req30), big_out, 64, &io);
					if (hive_mounted) {
						uint64_t kh = *(uint64_t *)(big_out + 8);

						check(st == STATUS_SUCCESS && bhdr[1] == STATUS_SUCCESS && kh != 0,
						      "CMApi 0x47085B opens ROOT\\GBAUDIO\\0001 Hardware key");
						if (kh)
							close_handle(kh);
					} else {
						check(st == STATUS_SUCCESS && bhdr[0] == 0x10U &&
						      (bhdr[1] == STATUS_SUCCESS || bhdr[1] == STATUS_OBJECT_NAME_NOT_FOUND),
						      "CMApi 0x47085B HW key handles unbooted registry cleanly");
					}

					*(uint32_t *)(req30 + 0x04) = 0x12U; /* Software/Driver */
					memset(big_out, 0, sizeof(big_out));
					st = cmapi_call(s_ioctl, cma_h, 0x0047085BU,
							req30, sizeof(req30), big_out, 64, &io);
					if (hive_mounted) {
						uint64_t kh = *(uint64_t *)(big_out + 8);

						check(st == STATUS_SUCCESS && bhdr[1] == STATUS_SUCCESS && kh != 0,
						      "CMApi 0x47085B opens ROOT\\GBAUDIO\\0001 Software/Driver key");
						if (kh)
							close_handle(kh);
					} else {
						check(st == STATUS_SUCCESS && bhdr[0] == 0x10U &&
						      (bhdr[1] == STATUS_SUCCESS || bhdr[1] == STATUS_OBJECT_NAME_NOT_FOUND),
						      "CMApi 0x47085B SW key handles unbooted registry cleanly");
					}

					/* 0x47086B OPEN_OBJ_KEY for obj_type=1 (DeviceInstance) */
					*(uint32_t *)(req30 + 0x04) = 0x11U;
					memset(big_out, 0, sizeof(big_out));
					st = cmapi_call(s_ioctl, cma_h, 0x0047086BU,
							req30, sizeof(req30), big_out, 64, &io);
					if (hive_mounted) {
						uint64_t kh = *(uint64_t *)(big_out + 8);

						check(st == STATUS_SUCCESS && bhdr[1] == STATUS_SUCCESS && kh != 0,
						      "CMApi 0x47086B OPEN_OBJ_KEY opens DeviceInstance key");
						if (kh)
							close_handle(kh);
					} else {
						check(st == STATUS_SUCCESS && bhdr[0] == 0x10U &&
						      (bhdr[1] == STATUS_SUCCESS || bhdr[1] == STATUS_OBJECT_NAME_NOT_FOUND),
						      "CMApi 0x47086B OPEN_OBJ_KEY handles DeviceInstance cleanly");
					}

					/* 0x47080F / 0x470813 on SetupClass (obj_type=2, MEDIA GUID) */
					{
						static const uint8_t pk_cls_cname[20] = {
							0xfc, 0xbf, 0x9a, 0x25, 0xa7, 0x50, 0xce, 0x47,
							0xaf, 0x08, 0x68, 0xc9, 0xa7, 0xd7, 0x33, 0x66,
							3, 0, 0, 0
						};
						uint16_t cls_w[48];
						const char *cls_s = "{4d36e96c-e325-11ce-bfc1-08002be10318}";
						uint32_t cls_b = (uint32_t)((strlen(cls_s) + 1) * 2);
						size_t ci;

						for (ci = 0; ci <= strlen(cls_s); ci++)
							cls_w[ci] = (uint16_t)(unsigned char)cls_s[ci];

						memset(req28, 0, sizeof(req28));
						*(uint32_t *)(req28 + 0x00) = sizeof(req28);
						*(uint32_t *)(req28 + 0x08) = 2U; /* SetupClass */
						*(uint64_t *)(req28 + 0x10) = (uintptr_t)cls_w;
						*(uint32_t *)(req28 + 0x18) = cls_b;
						*(uint32_t *)(req28 + 0x20) = 0x14U;
						memset(big_out, 0, sizeof(big_out));
						st = cmapi_call(s_ioctl, cma_h, 0x0047080FU,
								req28, sizeof(req28), big_out, sizeof(big_out), &io);
						check(st == STATUS_SUCCESS && bhdr[1] == STATUS_SUCCESS &&
						      bhdr[2] >= 60U && (bhdr[2] % 20U) == 0,
						      "CMApi 0x47080F lists MEDIA SetupClass property keys");

						memset(req48, 0, sizeof(req48));
						*(uint32_t *)(req48 + 0x00) = sizeof(req48);
						*(uint32_t *)(req48 + 0x08) = 2U;
						*(uint64_t *)(req48 + 0x10) = (uintptr_t)cls_w;
						*(uint32_t *)(req48 + 0x18) = cls_b;
						memcpy(req48 + 0x1C, pk_cls_cname, 20);
						*(uint32_t *)(req48 + 0x44) = 0x14U;
						memset(big_out, 0, sizeof(big_out));
						st = cmapi_call(s_ioctl, cma_h, 0x00470813U,
								req48, sizeof(req48), big_out, sizeof(big_out), &io);
						check(st == STATUS_SUCCESS && bhdr[1] == STATUS_SUCCESS &&
						      bhdr[3] == 0x12U &&
						      utf16_eq_ascii((const uint16_t *)(big_out + 0x10), bhdr[2], "MEDIA"),
						      "CMApi 0x470813 returns MEDIA SetupClass ClassName");
					}

					/* 0x470827 GET_DEV_STATUS (valid devnode, root devnode, missing devnode) */
					{
						uint32_t srep[5];

						memset(req28, 0, sizeof(req28));
						*(uint32_t *)(req28 + 0x00) = sizeof(req28);
						*(uint32_t *)(req28 + 0x08) = 1U;
						*(uint64_t *)(req28 + 0x10) = (uintptr_t)dev_w2;
						*(uint32_t *)(req28 + 0x18) = dev_b;
						*(uint32_t *)(req28 + 0x20) = 20U;
						memset(srep, 0, sizeof(srep));
						st = cmapi_call(s_ioctl, cma_h, 0x00470827U,
								req28, sizeof(req28), srep, sizeof(srep), &io);
						check(st == STATUS_SUCCESS && io.info == 20U &&
						      srep[0] == 20U && srep[1] == STATUS_SUCCESS &&
						      (srep[2] & 0x0AU) == 0x0AU && srep[3] == 0U,
						      "CMApi 0x470827 returns started status for ROOT\\GBAUDIO\\0001");

						*(uint64_t *)(req28 + 0x10) = (uintptr_t)miss_w;
						*(uint32_t *)(req28 + 0x18) = miss_b;
						memset(srep, 0, sizeof(srep));
						st = cmapi_call(s_ioctl, cma_h, 0x00470827U,
								req28, sizeof(req28), srep, sizeof(srep), &io);
						check(st == STATUS_SUCCESS && io.info == 20U &&
						      srep[0] == 20U && srep[1] == 0xC000000EU /* STATUS_NO_SUCH_DEVICE */,
						      "CMApi 0x470827 returns STATUS_NO_SUCH_DEVICE for missing devnode");
					}
				}
			}

			close_handle(cma_h);
		}
	}

	/* 10. Volume device opens (\??\C:, \GLOBAL??\C:, \Device\HarddiskVolume1) vs root dir (\??\C:\) */
	{
		int32_t s_ioctl = svc_lookup("NtDeviceIoControlFile");
		uint16_t path_w[128];
		struct ustr path_us;
		uint64_t vh = 0;

		/* 10a. \??\C: with FILE_NON_DIRECTORY_FILE opens the volume device */
		make_ustr(&path_us, path_w, "\\??\\C:");
		memset(&oa, 0, sizeof(oa));
		oa.length = sizeof(oa);
		oa.object_name = &path_us;
		oa.attributes = 0x40; /* OBJ_CASE_INSENSITIVE */
		memset(&io, 0, sizeof(io));
		memset(args, 0, sizeof(args));
		args[0] = (uintptr_t)&vh;
		args[1] = 0x00100080U; /* SYNCHRONIZE | FILE_READ_ATTRIBUTES */
		args[2] = (uintptr_t)&oa;
		args[3] = (uintptr_t)&io;
		args[6] = 3; /* FILE_SHARE_READ | FILE_SHARE_WRITE */
		args[7] = FILE_OPEN;
		args[8] = FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE;
		st = svc_call(s_create, args);
		check(st == STATUS_SUCCESS && vh != 0 && io.info == 1,
		      "NtCreateFile('\\??\\C:', FILE_NON_DIRECTORY_FILE) opens volume device");

		if (vh) {
			uint32_t query[3] = { 7U /* StorageDeviceSeekPenaltyProperty */, 0U, 0U };
			_Alignas(8) uint8_t out_buf[128];

			/* StorageDeviceSeekPenaltyProperty (12B) */
			memset(out_buf, 0xa5, sizeof(out_buf));
			memset(&io, 0, sizeof(io));
			memset(args, 0, sizeof(args));
			args[0] = vh;
			args[4] = (uintptr_t)&io;
			args[5] = 0x002D1400U; /* IOCTL_STORAGE_QUERY_PROPERTY */
			args[6] = (uintptr_t)query;
			args[7] = sizeof(query);
			args[8] = (uintptr_t)out_buf;
			args[9] = 12U;
			st = svc_call(s_ioctl, args);
			check(st == STATUS_SUCCESS && io.info == 12U &&
			      *(uint32_t *)(out_buf + 0) == 12U &&
			      *(uint32_t *)(out_buf + 4) == 12U &&
			      out_buf[8] == 0U,
			      "IOCTL_STORAGE_QUERY_PROPERTY SeekPenalty reports non-rotational SSD");

			/* StorageDeviceProperty: 8B header probe then full fetch */
			query[0] = 0U; /* StorageDeviceProperty */
			memset(out_buf, 0, sizeof(out_buf));
			memset(&io, 0, sizeof(io));
			args[8] = (uintptr_t)out_buf;
			args[9] = 8U;
			st = svc_call(s_ioctl, args);
			check(st == STATUS_SUCCESS && io.info == 8U &&
			      *(uint32_t *)(out_buf + 0) == 40U &&
			      *(uint32_t *)(out_buf + 4) >= 40U &&
			      *(uint32_t *)(out_buf + 4) <= sizeof(out_buf),
			      "IOCTL_STORAGE_QUERY_PROPERTY DeviceProperty 8B header probe succeeds");

			{
				uint32_t need = *(uint32_t *)(out_buf + 4);

				memset(out_buf, 0, sizeof(out_buf));
				memset(&io, 0, sizeof(io));
				args[8] = (uintptr_t)out_buf;
				args[9] = need;
				st = svc_call(s_ioctl, args);
				check(st == STATUS_SUCCESS && io.info == need &&
				      *(uint32_t *)(out_buf + 0) == 40U &&
				      *(uint32_t *)(out_buf + 4) == need &&
				      out_buf[10] == 0U && /* RemovableMedia == FALSE */
				      *(uint32_t *)(out_buf + 28) == 0x11U, /* BusTypeNvme */
				      "IOCTL_STORAGE_QUERY_PROPERTY DeviceProperty returns full NVMe descriptor");
			}

			/* StorageAccessAlignmentProperty + StorageDeviceTrimProperty */
			query[0] = 6U;
			memset(out_buf, 0, sizeof(out_buf));
			memset(&io, 0, sizeof(io));
			args[9] = 28U;
			st = svc_call(s_ioctl, args);
			check(st == STATUS_SUCCESS && io.info == 28U &&
			      *(uint32_t *)(out_buf + 16) == 512U &&
			      *(uint32_t *)(out_buf + 20) == 4096U,
			      "IOCTL_STORAGE_QUERY_PROPERTY AccessAlignment reports 512/4096 sectors");

			query[0] = 8U;
			memset(out_buf, 0, sizeof(out_buf));
			memset(&io, 0, sizeof(io));
			args[9] = 12U;
			st = svc_call(s_ioctl, args);
			check(st == STATUS_SUCCESS && io.info == 12U && out_buf[8] == 1U,
			      "IOCTL_STORAGE_QUERY_PROPERTY Trim reports TrimEnabled=1");

			/* IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS */
			memset(out_buf, 0, sizeof(out_buf));
			memset(&io, 0, sizeof(io));
			args[5] = 0x00560000U;
			args[6] = 0;
			args[7] = 0;
			args[9] = 32U;
			st = svc_call(s_ioctl, args);
			check(st == STATUS_SUCCESS && io.info == 32U &&
			      *(uint32_t *)(out_buf + 0) == 1U &&
			      *(int64_t *)(out_buf + 24) > 0,
			      "IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS returns 1 extent with positive length");

			/* IOCTL_DISK_GET_PARTITION_INFO_EX (144B GPT PARTITION_INFORMATION_EX) */
			{
				_Alignas(8) uint8_t pinfo[144];

				memset(pinfo, 0, sizeof(pinfo));
				memset(&io, 0, sizeof(io));
				args[5] = 0x00070048U; /* IOCTL_DISK_GET_PARTITION_INFO_EX */
				args[6] = 0;
				args[7] = 0;
				args[8] = (uintptr_t)pinfo;
				args[9] = sizeof(pinfo);
				st = svc_call(s_ioctl, args);
				check(st == STATUS_SUCCESS && io.info == 144U &&
				      *(uint32_t *)(pinfo + 0x00) == 1U && /* PARTITION_STYLE_GPT */
				      *(int64_t *)(pinfo + 0x08) == 0x00100000LL &&
				      *(int64_t *)(pinfo + 0x10) > 0 &&
				      *(uint32_t *)(pinfo + 0x18) == 1U, /* PartitionNumber */
				      "IOCTL_DISK_GET_PARTITION_INFO_EX returns 144B GPT info on \\??\\C:");
			}

			close_handle(vh);
			vh = 0;
		}

		/* 10b. \??\C: with FILE_DIRECTORY_FILE opens the volume as well (Windows 11) */
		memset(&io, 0, sizeof(io));
		memset(args, 0, sizeof(args));
		args[0] = (uintptr_t)&vh;
		args[1] = 0x00100080U;
		args[2] = (uintptr_t)&oa;
		args[3] = (uintptr_t)&io;
		args[6] = 3;
		args[7] = FILE_OPEN;
		args[8] = FILE_SYNCHRONOUS_IO_NONALERT | FILE_DIRECTORY_FILE;
		st = svc_call(s_create, args);
		check(st == STATUS_SUCCESS && vh != 0, "NtCreateFile('\\??\\C:', FILE_DIRECTORY_FILE) opens the volume");
		close_handle(vh);
		vh = 0;

		/* 10c. \Device\HarddiskVolume1 with FILE_NON_DIRECTORY_FILE opens volume device */
		make_ustr(&path_us, path_w, "\\Device\\HarddiskVolume1");
		memset(&io, 0, sizeof(io));
		memset(args, 0, sizeof(args));
		args[0] = (uintptr_t)&vh;
		args[1] = 0x00100080U;
		args[2] = (uintptr_t)&oa;
		args[3] = (uintptr_t)&io;
		args[6] = 3;
		args[7] = FILE_OPEN;
		args[8] = FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE;
		st = svc_call(s_create, args);
		check(st == STATUS_SUCCESS && vh != 0,
		      "NtCreateFile('\\Device\\HarddiskVolume1', FILE_NON_DIRECTORY_FILE) opens volume device");
		if (vh) {
			uint32_t dev_num[3] = { 0, 0, 0 };

			memset(&io, 0, sizeof(io));
			memset(args, 0, sizeof(args));
			args[0] = vh;
			args[4] = (uintptr_t)&io;
			args[5] = 0x002D1080U; /* IOCTL_STORAGE_GET_DEVICE_NUMBER */
			args[8] = (uintptr_t)dev_num;
			args[9] = sizeof(dev_num);
			st = svc_call(s_ioctl, args);
			check(st == STATUS_SUCCESS && io.info == sizeof(dev_num) &&
			      dev_num[0] == 7U && dev_num[2] == 1U,
			      "IOCTL_STORAGE_GET_DEVICE_NUMBER succeeds on HarddiskVolume1 handle");
			close_handle(vh);
			vh = 0;
		}

		/* 10d. \??\C:\ (with trailing backslash) is still the root directory */
		make_ustr(&path_us, path_w, "\\??\\C:\\");
		memset(&io, 0, sizeof(io));
		memset(args, 0, sizeof(args));
		args[0] = (uintptr_t)&vh;
		args[1] = 0x00100080U;
		args[2] = (uintptr_t)&oa;
		args[3] = (uintptr_t)&io;
		args[6] = 3;
		args[7] = FILE_OPEN;
		args[8] = FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE;
		st = svc_call(s_create, args);
		check(st == 0xC00000BAU /* STATUS_FILE_IS_A_DIRECTORY */ && vh == 0,
		      "NtCreateFile('\\??\\C:\\', FILE_NON_DIRECTORY_FILE) returns STATUS_FILE_IS_A_DIRECTORY");

		args[8] = FILE_SYNCHRONOUS_IO_NONALERT | FILE_DIRECTORY_FILE;
		st = svc_call(s_create, args);
		check(st == STATUS_SUCCESS && vh != 0,
		      "NtCreateFile('\\??\\C:\\', FILE_DIRECTORY_FILE) opens root directory");
		if (vh) {
			close_handle(vh);
			vh = 0;
		}

		/* 10e. \??\PhysicalDrive0 physical disk device open & storage IOCTLs */
		make_ustr(&path_us, path_w, "\\??\\PhysicalDrive0");
		memset(&io, 0, sizeof(io));
		memset(args, 0, sizeof(args));
		args[0] = (uintptr_t)&vh;
		args[1] = 0x00100080U;
		args[2] = (uintptr_t)&oa;
		args[3] = (uintptr_t)&io;
		args[6] = 3;
		args[7] = FILE_OPEN;
		args[8] = FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE;
		st = svc_call(s_create, args);
		check(st == STATUS_SUCCESS && vh != 0 && io.info == 1,
		      "NtCreateFile('\\??\\PhysicalDrive0', FILE_NON_DIRECTORY_FILE) opens physical disk");
		if (vh) {
			uint32_t query[3] = { 7U /* StorageDeviceSeekPenaltyProperty */, 0U, 0U };
			uint32_t dev_num[3] = { 0, 0, 99U };
			_Alignas(8) uint8_t out_buf[128];

			/* StorageDeviceSeekPenaltyProperty */
			memset(out_buf, 0xa5, sizeof(out_buf));
			memset(&io, 0, sizeof(io));
			memset(args, 0, sizeof(args));
			args[0] = vh;
			args[4] = (uintptr_t)&io;
			args[5] = 0x002D1400U; /* IOCTL_STORAGE_QUERY_PROPERTY */
			args[6] = (uintptr_t)query;
			args[7] = sizeof(query);
			args[8] = (uintptr_t)out_buf;
			args[9] = 12U;
			st = svc_call(s_ioctl, args);
			check(st == STATUS_SUCCESS && io.info == 12U && out_buf[8] == 0U,
			      "PhysicalDrive0 StorageDeviceSeekPenaltyProperty returns SSD");

			/* StorageDeviceProperty */
			query[0] = 0U;
			memset(out_buf, 0, sizeof(out_buf));
			memset(&io, 0, sizeof(io));
			args[9] = sizeof(out_buf);
			st = svc_call(s_ioctl, args);
			check(st == STATUS_SUCCESS && io.info >= 40U &&
			      *(uint32_t *)(out_buf + 0) == 40U &&
			      *(uint32_t *)(out_buf + 28) == 0x11U, /* BusTypeNvme */
			      "PhysicalDrive0 StorageDeviceProperty returns NVMe descriptor");

			/* IOCTL_STORAGE_GET_DEVICE_NUMBER -> Disk 0, Partition 0 */
			memset(&io, 0, sizeof(io));
			args[5] = 0x002D1080U;
			args[6] = 0;
			args[7] = 0;
			args[8] = (uintptr_t)dev_num;
			args[9] = sizeof(dev_num);
			st = svc_call(s_ioctl, args);
			check(st == STATUS_SUCCESS && io.info == sizeof(dev_num) &&
			      dev_num[0] == 7U && dev_num[1] == 0U && dev_num[2] == 0U,
			      "PhysicalDrive0 IOCTL_STORAGE_GET_DEVICE_NUMBER reports Disk=0 Partition=0");

			/* IOCTL_DISK_GET_DRIVE_GEOMETRY_EX */
			memset(out_buf, 0, sizeof(out_buf));
			memset(&io, 0, sizeof(io));
			args[5] = 0x000700A0U;
			args[8] = (uintptr_t)out_buf;
			args[9] = 40U;
			st = svc_call(s_ioctl, args);
			check(st == STATUS_SUCCESS && io.info >= 32U &&
			      *(uint32_t *)(out_buf + 0x14) == 512U &&
			      *(int64_t *)(out_buf + 0x18) > 0,
			      "PhysicalDrive0 IOCTL_DISK_GET_DRIVE_GEOMETRY_EX returns 512B sectors and size");

			/* PropertyExistsQuery + StorageDeviceWriteCacheProperty (id=4) */
			query[0] = 4U;
			query[1] = 1U; /* PropertyExistsQuery */
			memset(&io, 0, sizeof(io));
			args[5] = 0x002D1400U;
			args[6] = (uintptr_t)query;
			args[7] = sizeof(query);
			args[8] = 0;
			args[9] = 0;
			st = svc_call(s_ioctl, args);
			check(st == STATUS_SUCCESS && io.info == 0,
			      "PhysicalDrive0 PropertyExistsQuery succeeds for WriteCacheProperty");

			query[1] = 0U; /* PropertyStandardQuery */
			memset(out_buf, 0, sizeof(out_buf));
			memset(&io, 0, sizeof(io));
			args[8] = (uintptr_t)out_buf;
			args[9] = 28U;
			st = svc_call(s_ioctl, args);
			check(st == STATUS_SUCCESS && io.info == 28U &&
			      *(uint32_t *)(out_buf + 0x00) == 28U &&
			      *(uint32_t *)(out_buf + 0x08) == 2U &&
			      out_buf[0x18] == 1U,
			      "PhysicalDrive0 StorageDeviceWriteCacheProperty returns WriteBack descriptor");

			/* IOCTL_DISK_IS_WRITABLE & IOCTL_STORAGE_CHECK_VERIFY2 */
			memset(&io, 0, sizeof(io));
			args[5] = 0x00070024U;
			args[6] = 0;
			args[7] = 0;
			args[8] = 0;
			args[9] = 0;
			st = svc_call(s_ioctl, args);
			check(st == STATUS_SUCCESS,
			      "PhysicalDrive0 IOCTL_DISK_IS_WRITABLE returns STATUS_SUCCESS");

			memset(&io, 0, sizeof(io));
			args[5] = 0x002D0800U;
			st = svc_call(s_ioctl, args);
			check(st == STATUS_SUCCESS,
			      "PhysicalDrive0 IOCTL_STORAGE_CHECK_VERIFY2 returns STATUS_SUCCESS");

			/* IOCTL_STORAGE_GET_MEDIA_TYPES_EX */
			memset(out_buf, 0, sizeof(out_buf));
			memset(&io, 0, sizeof(io));
			args[5] = 0x002D0C00U;
			args[8] = (uintptr_t)out_buf;
			args[9] = 40U;
			st = svc_call(s_ioctl, args);
			check(st == STATUS_SUCCESS && io.info == 40U &&
			      *(uint32_t *)(out_buf + 0x00) == 7U &&
			      *(uint32_t *)(out_buf + 0x04) == 1U &&
			      *(uint32_t *)(out_buf + 0x10) == 12U && /* FixedMedia */
			      *(uint32_t *)(out_buf + 0x1C) == 512U,
			      "PhysicalDrive0 IOCTL_STORAGE_GET_MEDIA_TYPES_EX returns FixedMedia");

			/* IOCTL_DISK_GET_DRIVE_LAYOUT_EX (192B GPT layout with 1 partition) */
			{
				_Alignas(8) uint8_t layout[192];

				memset(layout, 0, sizeof(layout));
				memset(&io, 0, sizeof(io));
				args[5] = 0x00070050U;
				args[8] = (uintptr_t)layout;
				args[9] = sizeof(layout);
				st = svc_call(s_ioctl, args);
				check(st == STATUS_SUCCESS && io.info == 192U &&
				      *(uint32_t *)(layout + 0x00) == 1U && /* PARTITION_STYLE_GPT */
				      *(uint32_t *)(layout + 0x04) == 1U && /* PartitionCount */
				      *(uint32_t *)(layout + 0x30) == 1U && /* Entry[0].PartitionStyle */
				      *(uint32_t *)(layout + 0x48) == 1U && /* Entry[0].PartitionNumber */
				      *(int64_t *)(layout + 0x40) > 0,
				      "PhysicalDrive0 IOCTL_DISK_GET_DRIVE_LAYOUT_EX returns 192B GPT layout");
			}

			/* IOCTL_DISK_GET_PERFORMANCE_INFO (0x00070224, in=8 -> out=88) */
			{
				uint32_t pparams[2] = { 8U, 0U };
				_Alignas(8) uint8_t pperf[88];

				memset(pperf, 0, sizeof(pperf));
				memset(&io, 0, sizeof(io));
				args[5] = 0x00070224U;
				args[6] = (uintptr_t)pparams;
				args[7] = sizeof(pparams);
				args[8] = (uintptr_t)pperf;
				args[9] = sizeof(pperf);
				st = svc_call(s_ioctl, args);
				check(st == STATUS_SUCCESS && io.info == 88U &&
				      *(uint32_t *)(pperf + 0x00) == 88U &&
				      *(uint32_t *)(pperf + 0x04) == 0U &&
				      *(int64_t *)(pperf + 0x08) > 116444736000000000LL,
				      "PhysicalDrive0 IOCTL_DISK_GET_PERFORMANCE_INFO returns 88B perf info");

				pparams[0] = 1U; /* invalid Version != 8 */
				memset(&io, 0, sizeof(io));
				st = svc_call(s_ioctl, args);
				check(st == 0xC000000DU /* STATUS_INVALID_PARAMETER */,
				      "IOCTL_DISK_GET_PERFORMANCE_INFO rejects Version != 8");
			}

			close_handle(vh);
			vh = 0;
		}

		/* 10f. \Device\Harddisk0\DR0 raw disk device open & IOCTLs */
		make_ustr(&path_us, path_w, "\\Device\\Harddisk0\\DR0");
		memset(&io, 0, sizeof(io));
		memset(args, 0, sizeof(args));
		args[0] = (uintptr_t)&vh;
		args[1] = 0x00100080U;
		args[2] = (uintptr_t)&oa;
		args[3] = (uintptr_t)&io;
		args[6] = 3;
		args[7] = FILE_OPEN;
		args[8] = FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE;
		st = svc_call(s_create, args);
		check(st == STATUS_SUCCESS && vh != 0,
		      "NtCreateFile('\\Device\\Harddisk0\\DR0', FILE_NON_DIRECTORY_FILE) opens raw disk");
		if (vh) {
			uint32_t dev_num[3] = { 0, 99U, 99U };
			_Alignas(8) uint8_t geom[40];

			memset(&io, 0, sizeof(io));
			memset(args, 0, sizeof(args));
			args[0] = vh;
			args[4] = (uintptr_t)&io;
			args[5] = 0x002D1080U;
			args[8] = (uintptr_t)dev_num;
			args[9] = sizeof(dev_num);
			st = svc_call(s_ioctl, args);
			check(st == STATUS_SUCCESS && io.info == sizeof(dev_num) &&
			      dev_num[0] == 7U && dev_num[1] == 0U && dev_num[2] == 0U,
			      "Harddisk0\\DR0 IOCTL_STORAGE_GET_DEVICE_NUMBER reports Disk=0 Partition=0");

			memset(geom, 0, sizeof(geom));
			memset(&io, 0, sizeof(io));
			args[5] = 0x000700A0U;
			args[8] = (uintptr_t)geom;
			args[9] = sizeof(geom);
			st = svc_call(s_ioctl, args);
			check(st == STATUS_SUCCESS && io.info >= 32U &&
			      *(int64_t *)(geom + 0x18) > 0,
			      "Harddisk0\\DR0 IOCTL_DISK_GET_DRIVE_GEOMETRY_EX returns positive size");

			close_handle(vh);
			vh = 0;
		}

		/* 10g. \Device\Harddisk0\Partition1 reports Partition=1 and GPT partition info */
		make_ustr(&path_us, path_w, "\\Device\\Harddisk0\\Partition1");
		memset(&io, 0, sizeof(io));
		memset(args, 0, sizeof(args));
		args[0] = (uintptr_t)&vh;
		args[1] = 0x00100080U;
		args[2] = (uintptr_t)&oa;
		args[3] = (uintptr_t)&io;
		args[6] = 3;
		args[7] = FILE_OPEN;
		args[8] = FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE;
		st = svc_call(s_create, args);
		check(st == STATUS_SUCCESS && vh != 0,
		      "NtCreateFile('\\Device\\Harddisk0\\Partition1', FILE_NON_DIRECTORY_FILE) opens partition");
		if (vh) {
			uint32_t dev_num[3] = { 0, 99U, 0 };
			_Alignas(8) uint8_t pinfo[144];

			memset(&io, 0, sizeof(io));
			memset(args, 0, sizeof(args));
			args[0] = vh;
			args[4] = (uintptr_t)&io;
			args[5] = 0x002D1080U;
			args[8] = (uintptr_t)dev_num;
			args[9] = sizeof(dev_num);
			st = svc_call(s_ioctl, args);
			check(st == STATUS_SUCCESS && io.info == sizeof(dev_num) &&
			      dev_num[0] == 7U && dev_num[1] == 0U && dev_num[2] == 1U,
			      "Harddisk0\\Partition1 IOCTL_STORAGE_GET_DEVICE_NUMBER reports Disk=0 Partition=1");

			memset(pinfo, 0, sizeof(pinfo));
			memset(&io, 0, sizeof(io));
			args[5] = 0x00070048U;
			args[8] = (uintptr_t)pinfo;
			args[9] = sizeof(pinfo);
			st = svc_call(s_ioctl, args);
			check(st == STATUS_SUCCESS && io.info == 144U &&
			      *(uint32_t *)(pinfo + 0x00) == 1U &&
			      *(uint32_t *)(pinfo + 0x18) == 1U &&
			      *(int64_t *)(pinfo + 0x10) > 0,
			      "Harddisk0\\Partition1 IOCTL_DISK_GET_PARTITION_INFO_EX succeeds");

			close_handle(vh);
			vh = 0;
		}
	}

	/* 11. \Device\MountPointManager & CMApi SetupClass/OpenObjKey queries */
	{
		int32_t s_ioctl = svc_lookup("NtDeviceIoControlFile");
		uint16_t path_w[128];
		struct ustr path_us;
		uint64_t mh = 0;

		make_ustr(&path_us, path_w, "\\Device\\MountPointManager");
		memset(&oa, 0, sizeof(oa));
		oa.length = sizeof(oa);
		oa.object_name = &path_us;
		oa.attributes = 0x40;
		memset(&io, 0, sizeof(io));
		memset(args, 0, sizeof(args));
		args[0] = (uintptr_t)&mh;
		args[1] = 0x00100080U;
		args[2] = (uintptr_t)&oa;
		args[3] = (uintptr_t)&io;
		args[6] = 3;
		args[7] = FILE_OPEN;
		args[8] = FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE;
		st = svc_call(s_create, args);
		check(st == STATUS_SUCCESS && mh != 0,
		      "NtCreateFile('\\Device\\MountPointManager') opens MountPointManager");

		if (mh) {
			uint8_t qin[24];
			_Alignas(8) uint8_t qout[1024];
			uint32_t need_sz = 0;

			/* 11a. IOCTL_MOUNTMGR_QUERY_POINTS short buffer -> BUFFER_OVERFLOW + Size */
			memset(qin, 0, sizeof(qin));
			memset(qout, 0, sizeof(qout));
			memset(&io, 0, sizeof(io));
			memset(args, 0, sizeof(args));
			args[0] = mh;
			args[4] = (uintptr_t)&io;
			args[5] = 0x006D0008U; /* IOCTL_MOUNTMGR_QUERY_POINTS */
			args[6] = (uintptr_t)qin;
			args[7] = sizeof(qin);
			args[8] = (uintptr_t)qout;
			args[9] = 32U;
			st = svc_call(s_ioctl, args);
			need_sz = *(uint32_t *)(qout + 0x00);
			check(st == 0x80000005U /* STATUS_BUFFER_OVERFLOW */ &&
			      need_sz > 32U && need_sz <= sizeof(qout) &&
			      *(uint32_t *)(qout + 0x04) == 4U,
			      "MOUNTMGR_QUERY_POINTS short buffer returns BUFFER_OVERFLOW with required Size");

			/* 11b. Full IOCTL_MOUNTMGR_QUERY_POINTS returns C: and Z:, each with its Volume GUID */
			memset(qout, 0, sizeof(qout));
			memset(&io, 0, sizeof(io));
			args[9] = need_sz;
			st = svc_call(s_ioctl, args);
			check(st == STATUS_SUCCESS && io.info == need_sz &&
			      *(uint32_t *)(qout + 0x04) == 4U &&
			      utf16_eq_ascii((const uint16_t *)(qout + *(uint32_t *)(qout + 0x08)),
					     *(uint16_t *)(qout + 0x0C), "\\DosDevices\\C:") &&
			      utf16_eq_ascii((const uint16_t *)(qout + *(uint32_t *)(qout + 0x18)),
					     *(uint16_t *)(qout + 0x1C), "\\Device\\HarddiskVolume1"),
			      "MOUNTMGR_QUERY_POINTS maps \\DosDevices\\C: to \\Device\\HarddiskVolume1");
			check(utf16_eq_ascii((const uint16_t *)(qout + *(uint32_t *)(qout + 0x38)),
					     *(uint16_t *)(qout + 0x3C), "\\DosDevices\\Z:") &&
			      utf16_eq_ascii((const uint16_t *)(qout + *(uint32_t *)(qout + 0x48)),
					     *(uint16_t *)(qout + 0x4C), "\\Device\\HarddiskVolume2"),
			      "and \\DosDevices\\Z: to \\Device\\HarddiskVolume2");

			/* 11c. IOCTL_MOUNTMGR_QUERY_DOS_VOLUME_PATH (single-NUL C:\) */
			{
				_Alignas(2) uint8_t tgt[64];
				const char *dev = "\\Device\\HarddiskVolume1";
				uint16_t dlen = (uint16_t)(strlen(dev) * 2U);
				size_t i;

				memset(tgt, 0, sizeof(tgt));
				*(uint16_t *)(tgt + 0) = dlen;
				for (i = 0; i < strlen(dev); i++)
					*(uint16_t *)(tgt + 2 + i * 2) = (uint16_t)(unsigned char)dev[i];

				memset(qout, 0, sizeof(qout));
				memset(&io, 0, sizeof(io));
				args[5] = 0x006D0030U; /* QUERY_DOS_VOLUME_PATH */
				args[6] = (uintptr_t)tgt;
				args[7] = 2U + dlen;
				args[8] = (uintptr_t)qout;
				args[9] = 4U;
				st = svc_call(s_ioctl, args);
				check(st == 0x80000005U && *(uint32_t *)qout == 8U,
				      "QUERY_DOS_VOLUME_PATH short buffer reports MultiSzLength=8");

				memset(qout, 0, sizeof(qout));
				memset(&io, 0, sizeof(io));
				args[9] = 16U;
				st = svc_call(s_ioctl, args);
				check(st == STATUS_SUCCESS && io.info == 12U &&
				      *(uint32_t *)qout == 8U &&
				      !memcmp(qout + 4, "C\0:\0\0\0\0", 8),
				      "QUERY_DOS_VOLUME_PATH returns C: without a backslash, as on Windows 11");

				/* 11d. IOCTL_MOUNTMGR_QUERY_DOS_VOLUME_PATHS: the same */
				memset(qout, 0, sizeof(qout));
				memset(&io, 0, sizeof(io));
				args[5] = 0x006D0034U; /* QUERY_DOS_VOLUME_PATHS */
				args[9] = 4U;
				st = svc_call(s_ioctl, args);
				check(st == 0x80000005U && *(uint32_t *)qout == 8U,
				      "QUERY_DOS_VOLUME_PATHS short buffer reports MultiSzLength=8");

				memset(qout, 0, sizeof(qout));
				memset(&io, 0, sizeof(io));
				args[9] = 16U;
				st = svc_call(s_ioctl, args);
				check(st == STATUS_SUCCESS && io.info == 12U && *(uint32_t *)qout == 8U &&
				      !memcmp(qout + 4, "C\0:\0\0\0\0", 8),
				      "QUERY_DOS_VOLUME_PATHS returns the same list");
			}

			close_handle(mh);
			mh = 0;
		}
	}

	/* 12. NPFS (\Device\NamedPipe\Sessions\...) AppContainer virtual directories */
	{
		uint16_t path_w[160];
		struct ustr path_us;
		uint64_t nh = 0;
		const char *ac_dir =
			"\\Device\\NamedPipe\\Sessions\\1\\AppContainerNamedObjects\\S-1-15-2-test";

		/* 12a. FILE_OPEN on non-existent NPFS directory -> STATUS_OBJECT_NAME_NOT_FOUND */
		make_ustr(&path_us, path_w, ac_dir);
		memset(&oa, 0, sizeof(oa));
		oa.length = sizeof(oa);
		oa.object_name = &path_us;
		oa.attributes = 0x40;
		memset(&io, 0, sizeof(io));
		memset(args, 0, sizeof(args));
		args[0] = (uintptr_t)&nh;
		args[1] = 0x001F0006U;
		args[2] = (uintptr_t)&oa;
		args[3] = (uintptr_t)&io;
		args[6] = 3;
		args[7] = FILE_OPEN;
		args[8] = FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT;
		st = svc_call(s_create, args);
		check(st == STATUS_OBJECT_NAME_NOT_FOUND && nh == 0,
		      "NPFS AppContainer dir FILE_OPEN fails before creation");

		/* 12b. FILE_OPEN_IF creates virtual directory -> FILE_CREATED (2) */
		memset(&io, 0, sizeof(io));
		args[7] = FILE_OPEN_IF;
		st = svc_call(s_create, args);
		check(st == STATUS_SUCCESS && nh != 0 && io.info == 2U,
		      "NPFS AppContainer dir FILE_OPEN_IF creates dir (FILE_CREATED)");
		if (nh) {
			if (s_qinfo >= 0) {
				uint8_t sinfo[24];

				memset(sinfo, 0, sizeof(sinfo));
				memset(&io, 0, sizeof(io));
				memset(args, 0, sizeof(args));
				args[0] = nh;
				args[1] = (uintptr_t)&io;
				args[2] = (uintptr_t)sinfo;
				args[3] = sizeof(sinfo);
				args[4] = 5U; /* FileStandardInformation */
				st = svc_call(s_qinfo, args);
				check(st == STATUS_SUCCESS && sinfo[21] == 1U,
				      "NPFS AppContainer dir reports Directory=1 via FileStandardInformation");
			}
			close_handle(nh);
			nh = 0;
		}

		/* 12c. FILE_CREATE on existing NPFS directory -> STATUS_OBJECT_NAME_COLLISION */
		memset(&io, 0, sizeof(io));
		memset(args, 0, sizeof(args));
		args[0] = (uintptr_t)&nh;
		args[1] = 0x001F0006U;
		args[2] = (uintptr_t)&oa;
		args[3] = (uintptr_t)&io;
		args[6] = 3;
		args[7] = FILE_CREATE;
		args[8] = FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT;
		st = svc_call(s_create, args);
		check(st == 0xC0000035U /* STATUS_OBJECT_NAME_COLLISION */ && nh == 0,
		      "NPFS AppContainer dir FILE_CREATE rejects existing dir with COLLISION");

		/* 12d. FILE_OPEN on existing NPFS directory -> FILE_OPENED (1) + delete_on_close */
		memset(&io, 0, sizeof(io));
		args[7] = FILE_OPEN;
		args[8] = FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT | FILE_DELETE_ON_CLOSE;
		st = svc_call(s_create, args);
		check(st == STATUS_SUCCESS && nh != 0 && io.info == 1U,
		      "NPFS AppContainer dir FILE_OPEN opens existing dir (FILE_OPENED)");
		if (nh) {
			close_handle(nh);
			nh = 0;
		}

		/* 12e. A pipe that nobody made (more in samples/pipe_services) */
		make_ustr(&path_us, path_w, "\\Device\\NamedPipe\\gb-nobody");
		memset(&io, 0, sizeof(io));
		memset(args, 0, sizeof(args));
		args[0] = (uintptr_t)&nh;
		args[1] = 0x0012019FU;
		args[2] = (uintptr_t)&oa;
		args[3] = (uintptr_t)&io;
		args[6] = 3;
		args[7] = FILE_OPEN;
		args[8] = FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT;
		st = svc_call(s_create, args);
		check(st == STATUS_OBJECT_NAME_NOT_FOUND && nh == 0,
		      "a pipe that nobody made is not found");

		/* 12f. Uninstalled \Device\* paths (e.g. \Device\SrpDevice) return OBJECT_NAME_NOT_FOUND */
		make_ustr(&path_us, path_w, "\\Device\\SrpDevice");
		memset(&io, 0, sizeof(io));
		memset(args, 0, sizeof(args));
		args[0] = (uintptr_t)&nh;
		args[1] = 0x00100080U;
		args[2] = (uintptr_t)&oa;
		args[3] = (uintptr_t)&io;
		args[6] = 3;
		args[7] = FILE_OPEN;
		args[8] = FILE_SYNCHRONOUS_IO_NONALERT;
		st = svc_call(s_create, args);
		check(st == STATUS_OBJECT_NAME_NOT_FOUND && nh == 0,
		      "Uninstalled \\Device\\SrpDevice returns STATUS_OBJECT_NAME_NOT_FOUND (not 0xc0000002)");
	}

	/* 13. Cross-session BaseNamedObjects / Session / BNOLINKS namespace resolution */
	{
		int32_t s_cev = svc_lookup("NtCreateEvent");
		int32_t s_oev = svc_lookup("NtOpenEvent");
		uint16_t ev_w[160];
		struct ustr ev_us;
		uint64_t ev_s0 = 0, ev_s1 = 0, ev_open = 0;

		if (s_cev >= 0 && s_oev >= 0) {
			char n0[128], n0_via_s0[128], n0_via_s1[128], n1[128], n1_via_s0[128];

			snprintf(n0, sizeof(n0), "\\BaseNamedObjects\\GbCrossS0_%ld", (long)getpid());
			snprintf(n0_via_s0, sizeof(n0_via_s0),
				 "\\Sessions\\0\\BaseNamedObjects\\GbCrossS0_%ld", (long)getpid());
			snprintf(n0_via_s1, sizeof(n0_via_s1),
				 "\\Sessions\\BNOLINKS\\0\\GbCrossS0_%ld",
				 (long)getpid());
			snprintf(n1, sizeof(n1), "\\Sessions\\1\\BaseNamedObjects\\GbCrossS1_%ld",
				 (long)getpid());
			snprintf(n1_via_s0, sizeof(n1_via_s0),
				 "\\BaseNamedObjects\\Session\\1\\GbCrossS1_%ld", (long)getpid());

			make_ustr(&ev_us, ev_w, n0);
			memset(&oa, 0, sizeof(oa));
			oa.length = sizeof(oa);
			oa.object_name = &ev_us;
			oa.attributes = 0x40;
			memset(args, 0, sizeof(args));
			args[0] = (uintptr_t)&ev_s0;
			args[1] = 0x001F0003U;
			args[2] = (uintptr_t)&oa;
			args[3] = 0;
			args[4] = 0;
			st = svc_call(s_cev, args);
			check(st == STATUS_SUCCESS && ev_s0 != 0,
			      "NtCreateEvent creates event in \\BaseNamedObjects");

			make_ustr(&ev_us, ev_w, n0_via_s0);
			ev_open = 0;
			args[0] = (uintptr_t)&ev_open;
			args[1] = 0x00100002U;
			st = svc_call(s_oev, args);
			check(st == STATUS_SUCCESS && ev_open != 0,
			      "\\Sessions\\0\\BaseNamedObjects aliases \\BaseNamedObjects");
			if (ev_open)
				close_handle(ev_open);

			make_ustr(&ev_us, ev_w, n0_via_s1);
			ev_open = 0;
			args[0] = (uintptr_t)&ev_open;
			st = svc_call(s_oev, args);
			check(st == STATUS_SUCCESS && ev_open != 0,
			      "Session 1 resolves Session\\0\\<name> via BNOLINKS\\0 to \\BaseNamedObjects");
			if (ev_open)
				close_handle(ev_open);

			make_ustr(&ev_us, ev_w, n1);
			memset(args, 0, sizeof(args));
			args[0] = (uintptr_t)&ev_s1;
			args[1] = 0x001F0003U;
			args[2] = (uintptr_t)&oa;
			st = svc_call(s_cev, args);
			check(st == STATUS_SUCCESS && ev_s1 != 0,
			      "NtCreateEvent creates event in \\Sessions\\1\\BaseNamedObjects");

			make_ustr(&ev_us, ev_w, n1_via_s0);
			ev_open = 0;
			args[0] = (uintptr_t)&ev_open;
			args[1] = 0x00100002U;
			st = svc_call(s_oev, args);
			check(st == STATUS_SUCCESS && ev_open != 0,
			      "Session 0 resolves \\BaseNamedObjects\\Session\\1\\<name> via BNOLINKS\\1");
			if (ev_open)
				close_handle(ev_open);

			if (ev_s0)
				close_handle(ev_s0);
			if (ev_s1)
				close_handle(ev_s1);
		}
	}

	/* 14. Round 13: \??\Nsi, \??\GLOBALROOT\, NtOpenFile("\"), Mailslot, StorageProp55, PrivateNamespaces */
	{
		int32_t s_open = svc_lookup("NtOpenFile");
		int32_t s_ioctl = svc_lookup("NtDeviceIoControlFile");
		int32_t s_cpns = svc_lookup("NtCreatePrivateNamespace");
		int32_t s_opns = svc_lookup("NtOpenPrivateNamespace");
		int32_t s_dpns = svc_lookup("NtDeletePrivateNamespace");
		int32_t s_cev = svc_lookup("NtCreateEvent");
		int32_t s_oev = svc_lookup("NtOpenEvent");
		uint16_t p_w[256];
		struct ustr p_us;
		uint64_t h = 0;

		/* 14a. NtOpenFile("\") -> STATUS_OBJECT_TYPE_MISMATCH (0xC0000024) */
		if (s_open >= 0) {
			make_ustr(&p_us, p_w, "\\");
			memset(&oa, 0, sizeof(oa));
			oa.length = sizeof(oa);
			oa.object_name = &p_us;
			oa.attributes = 0x40;
			memset(&io, 0, sizeof(io));
			memset(args, 0, sizeof(args));
			args[0] = (uintptr_t)&h;
			args[1] = 0x00100080U;
			args[2] = (uintptr_t)&oa;
			args[3] = (uintptr_t)&io;
			args[4] = 7;
			args[5] = FILE_SYNCHRONOUS_IO_NONALERT;
			st = svc_call(s_open, args);
			check(st == 0xC0000024U && h == 0,
			      "NtOpenFile(\"\\\") returns STATUS_OBJECT_TYPE_MISMATCH");
		}

		/* 14b. NtCreateFile("\Device\mailslot\ProtectedPrefix") -> STATUS_OBJECT_NAME_INVALID (0xC0000033) */
		make_ustr(&p_us, p_w, "\\Device\\mailslot\\ProtectedPrefix");
		memset(&oa, 0, sizeof(oa));
		oa.length = sizeof(oa);
		oa.object_name = &p_us;
		oa.attributes = 0x40;
		memset(&io, 0, sizeof(io));
		memset(args, 0, sizeof(args));
		args[0] = (uintptr_t)&h;
		args[1] = 0x00100080U;
		args[2] = (uintptr_t)&oa;
		args[3] = (uintptr_t)&io;
		args[6] = 7;
		args[7] = FILE_OPEN;
		args[8] = FILE_SYNCHRONOUS_IO_NONALERT;
		st = svc_call(s_create, args);
		check(st == 0xC0000033U && h == 0,
		      "NtCreateFile(\\Device\\mailslot\\ProtectedPrefix) returns STATUS_OBJECT_NAME_INVALID");

		/* 14c. \??\GLOBALROOT\Device\HarddiskVolume1\... resolves without STATUS_NOT_IMPLEMENTED */
		make_ustr(&p_us, p_w, "\\??\\GLOBALROOT\\Device\\HarddiskVolume1\\GbMissingEfiFile.stl");
		memset(&io, 0, sizeof(io));
		h = 0;
		st = svc_call(s_create, args);
		check(st == STATUS_OBJECT_NAME_NOT_FOUND && h == 0,
		      "\\??\\GLOBALROOT\\Device\\HarddiskVolume1\\... resolves cleanly (not 0xc0000002)");

		/* 14d. \??\Nsi opens the network's device; samples/network_info tests its answers */
		make_ustr(&p_us, p_w, "\\??\\Nsi");
		memset(&io, 0, sizeof(io));
		h = 0;
		st = svc_call(s_create, args);
		check(st == STATUS_SUCCESS && h != 0,
		      "NtCreateFile opens Ring-0 \\??\\Nsi device");
		if (h && s_ioctl >= 0) {
			uint8_t nsi_buf[112];

			memset(nsi_buf, 0, sizeof(nsi_buf));
			*(uint64_t *)(nsi_buf + 0x68) = 99ULL;
			memset(&io, 0, sizeof(io));
			memset(args, 0, sizeof(args));
			args[0] = h;
			args[4] = (uintptr_t)&io;
			args[5] = 0x0012001BU; /* a list */
			args[6] = (uintptr_t)nsi_buf;
			args[7] = sizeof(nsi_buf);
			args[8] = (uintptr_t)nsi_buf;
			args[9] = sizeof(nsi_buf);
			st = svc_call(s_ioctl, args);
			check((st >> 30) == 3U && !io.info && *(uint64_t *)(nsi_buf + 0x68) == 99ULL,
			      "a question that names no table is refused");
		}
		if (h) {
			close_handle(h);
			h = 0;
		}

		/* 14e. StorageDeviceAttributesProperty (55) on \??\C: volume handle */
		if (s_ioctl >= 0) {
			make_ustr(&p_us, p_w, "\\??\\C:");
			memset(&oa, 0, sizeof(oa));
			oa.length = sizeof(oa);
			oa.object_name = &p_us;
			oa.attributes = 0x40;
			memset(&io, 0, sizeof(io));
			memset(args, 0, sizeof(args));
			args[0] = (uintptr_t)&h;
			args[1] = 0x00100080U;
			args[2] = (uintptr_t)&oa;
			args[3] = (uintptr_t)&io;
			args[6] = 7;
			args[7] = FILE_OPEN;
			args[8] = FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT;
			st = svc_call(s_create, args);
			if (st == STATUS_SUCCESS && h) {
				uint32_t q55[3] = { 55U, 0U, 0U };
				uint32_t out55[4] = { 0 };

				memset(&io, 0, sizeof(io));
				memset(args, 0, sizeof(args));
				args[0] = h;
				args[4] = (uintptr_t)&io;
				args[5] = 0x002D1400U; /* IOCTL_STORAGE_QUERY_PROPERTY */
				args[6] = (uintptr_t)q55;
				args[7] = sizeof(q55);
				args[8] = (uintptr_t)out55;
				args[9] = sizeof(out55);
				st = svc_call(s_ioctl, args);
				check(st == STATUS_SUCCESS && io.info == 16U &&
				      out55[0] == 16U && out55[1] == 16U,
				      "IOCTL_STORAGE_QUERY_PROPERTY(55) returns 16B descriptor");
				close_handle(h);
				h = 0;
			}
		}

		/* 14f. Ring-0 Private Namespaces (NtCreate/Open/DeletePrivateNamespace) */
		if (s_cpns >= 0 && s_opns >= 0 && s_dpns >= 0 && s_cev >= 0 && s_oev >= 0) {
			/* OBJECT_BOUNDARY_DESCRIPTOR: ver=1, items=2, total=64, flags=0
			 * Entry 0: type=1 (Name), size=24 ("GbTestNS")
			 * Entry 1: type=2 (SID), size=24 (Everyone S-1-1-0)
			 */
			uint8_t bd[64];
			uint64_t ns1 = 0, ns2 = 0, ns_dup = 0, ev1 = 0, ev2 = 0;

			memset(bd, 0, sizeof(bd));
			*(uint32_t *)(bd + 0x00) = 1U;
			*(uint32_t *)(bd + 0x04) = 2U;
			*(uint32_t *)(bd + 0x08) = 64U;
			*(uint32_t *)(bd + 0x10) = 1U;
			*(uint32_t *)(bd + 0x14) = 24U;
			{
				static const uint16_t ns_name[8] = {
					'G', 'b', 'T', 'e', 's', 't', 'N', 'S'
				};
				memcpy(bd + 0x18, ns_name, sizeof(ns_name));
			}
			*(uint32_t *)(bd + 0x28) = 2U;
			*(uint32_t *)(bd + 0x2C) = 24U;
			{
				static const uint8_t ev_sid[12] = {
					1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0
				};
				memcpy(bd + 0x30, ev_sid, sizeof(ev_sid));
			}

			memset(args, 0, sizeof(args));
			args[0] = (uintptr_t)&ns1;
			args[1] = 0x02000000U;
			args[2] = 0;
			args[3] = (uintptr_t)bd;
			st = svc_call(s_cpns, args);
			check(st == STATUS_SUCCESS && ns1 != 0,
			      "NtCreatePrivateNamespace creates Ring-0 namespace directory");

			args[0] = (uintptr_t)&ns_dup;
			st = svc_call(s_cpns, args);
			check(st == STATUS_OBJECT_NAME_COLLISION && ns_dup == 0,
			      "NtCreatePrivateNamespace rejects duplicate boundary with COLLISION");

			args[0] = (uintptr_t)&ns2;
			st = svc_call(s_opns, args);
			check(st == STATUS_SUCCESS && ns2 != 0,
			      "NtOpenPrivateNamespace opens existing private namespace");

			/* Create an Event inside ns1 via RootDirectory and open via ns2 */
			if (ns1 && ns2) {
				make_ustr(&p_us, p_w, "PrivateEv");
				memset(&oa, 0, sizeof(oa));
				oa.length = sizeof(oa);
				oa.root_dir = ns1;
				oa.object_name = &p_us;
				oa.attributes = 0x40;
				memset(args, 0, sizeof(args));
				args[0] = (uintptr_t)&ev1;
				args[1] = 0x001F0003U;
				args[2] = (uintptr_t)&oa;
				st = svc_call(s_cev, args);
				check(st == STATUS_SUCCESS && ev1 != 0,
				      "NtCreateEvent succeeds inside PrivateNamespace via RootDirectory");

				oa.root_dir = ns2;
				memset(args, 0, sizeof(args));
				args[0] = (uintptr_t)&ev2;
				args[1] = 0x00100002U;
				args[2] = (uintptr_t)&oa;
				st = svc_call(s_oev, args);
				check(st == STATUS_SUCCESS && ev2 != 0,
				      "NtOpenEvent finds Event via opened PrivateNamespace handle");
				if (ev2)
					close_handle(ev2);
				if (ev1)
					close_handle(ev1);
			}

			memset(args, 0, sizeof(args));
			args[0] = ns1;
			st = svc_call(s_dpns, args);
			check(st == STATUS_SUCCESS,
			      "NtDeletePrivateNamespace unlinks private namespace");

			ns_dup = 0;
			memset(args, 0, sizeof(args));
			args[0] = (uintptr_t)&ns_dup;
			args[1] = 0x02000000U;
			args[3] = (uintptr_t)bd;
			st = svc_call(s_opns, args);
			check(st == 0xC000003AU && ns_dup == 0,
			      "NtOpenPrivateNamespace returns OBJECT_PATH_NOT_FOUND after delete");

			if (ns2)
				close_handle(ns2);
			if (ns1)
				close_handle(ns1);
		}
	}

	close(g_fd);
	printf("file_services: %d passed, %d failed\n", g_pass, g_fail);
	return g_fail == 0 ? 0 : 1;
}
