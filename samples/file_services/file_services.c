// SPDX-License-Identifier: GPL-2.0-only
/*
 * Integration tests for Stage K7b kernel File objects and file-backed Sections.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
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
			check(st == STATUS_SUCCESS && bi.mtime > 0 && (bi.attrs & 0x80),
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
		check(st == STATUS_SUCCESS && (bi.attrs & 0x80),
		      "case-insensitive NtQueryAttributesFile succeeds");

		args[1] = (uintptr_t)&ni;
		st = svc_call(s_qfull, args);
		check(st == STATUS_SUCCESS && ni.eof == 13,
		      "case-insensitive NtQueryFullAttributesFile reports size 13");
	}

	/* 5. Async File + K6b IoCompletion association */
	if (s_ciocp >= 0 && s_riocp >= 0) {
		uint64_t iocp_h = 0, afh = 0;
		uint64_t comp_info[2];
		uint64_t key_out = 0, apc_out = 0;
		int64_t to = -10000000LL; /* 1s */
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

	/* 8. Large-directory case-insensitive lookup (virtiofs multi-page readdir regression) */
	{
		uint16_t k32_w[128];
		struct ustr k32_us;
		struct file_basic_info bi;

		make_ustr(&k32_us, k32_w, "\\??\\C:\\Windows\\SYSTEM32\\KERNEL32.DLL");
		memset(&oa, 0, sizeof(oa));
		oa.length = sizeof(oa);
		oa.object_name = &k32_us;
		memset(args, 0, sizeof(args));
		args[0] = (uintptr_t)&oa;
		args[1] = (uintptr_t)&bi;
		st = svc_call(s_qattr, args);
		check(st == STATUS_SUCCESS && (bi.attrs & 0x80),
		      "case-insensitive NtQueryAttributesFile finds KERNEL32.DLL in large System32 dir");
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

			/* 0x470804 GET_NOTIFICATION -> STATUS_NO_MORE_ENTRIES */
			memset(&io, 0, sizeof(io));
			memset(args, 0, sizeof(args));
			args[0] = cmn_h;
			args[4] = (uintptr_t)&io;
			args[5] = 0x00470804U;
			st = svc_call(s_ioctl, args);
			check(st == 0x8000001AU /* STATUS_NO_MORE_ENTRIES */,
			      "CMNotify 0x470804 returns STATUS_NO_MORE_ENTRIES when idle");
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

			/* 0x470807 GET_IFACE_LIST -> STATUS_SUCCESS with header + double-NUL list */
			memset(req_in, 0, sizeof(req_in));
			memset(out_buf, 0xAA, sizeof(out_buf));
			*(uint32_t *)(req_in + 0) = sizeof(req_in);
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
			check(st == STATUS_SUCCESS && hdr[0] == sizeof(out_buf) &&
			      hdr[1] == STATUS_SUCCESS && hdr[2] >= 2 && io.info >= 0x12U,
			      "CMApi 0x470807 queries Ring-0 PnP device interfaces");

			/* 0x47080B ENUM_CLASSES -> header[1] == STATUS_NO_MORE_ENTRIES */
			memset(out_buf, 0, sizeof(out_buf));
			memset(&io, 0, sizeof(io));
			memset(args, 0, sizeof(args));
			args[0] = cma_h;
			args[4] = (uintptr_t)&io;
			args[5] = 0x0047080BU;
			args[8] = (uintptr_t)out_buf;
			args[9] = 64;
			st = svc_call(s_ioctl, args);
			check(st == STATUS_SUCCESS && hdr[0] == 64 && hdr[1] == 0x8000001AU,
			      "CMApi 0x47080B reports STATUS_NO_MORE_ENTRIES in response header");

			close_handle(cma_h);
		}
	}

	close(g_fd);
	printf("file_services: %d passed, %d failed\n", g_pass, g_fail);
	return g_fail == 0 ? 0 : 1;
}
