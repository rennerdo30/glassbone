// SPDX-License-Identifier: GPL-2.0-only
/*
 * Exercises the object manager's system services of glassbone.ko from a Linux
 * process, the way gbexec forwards them: directories, relative names,
 * symbolic links, directory enumeration, handle duplication and closing.
 *
 * Build: cc -O2 -Wall -Wextra -I../../include -o ob_services ob_services.c
 */
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <unistd.h>

#include <linux/types.h>
#include "glassbone_uapi.h"

#define OBJ_CASE_INSENSITIVE 0x40
#define STATUS_SUCCESS 0
#define STATUS_TIMEOUT 0x00000102
#define STATUS_OBJECT_NAME_NOT_FOUND ((int32_t)0xC0000034)
#define STATUS_OBJECT_NAME_COLLISION ((int32_t)0xC0000035)
#define STATUS_NO_MORE_ENTRIES ((int32_t)0x8000001A)
#define STATUS_INVALID_PARAMETER ((int32_t)0xC000000D)
#define STATUS_INVALID_HANDLE ((int32_t)0xC0000008)
#define STATUS_ACCESS_DENIED ((int32_t)0xC0000022)
#define STATUS_ACCESS_VIOLATION ((int32_t)0xc0000005)
#define STATUS_OBJECT_TYPE_MISMATCH ((int32_t)0xc0000024)
#define STATUS_NOT_SUPPORTED ((int32_t)0xc00000bb)
#define STATUS_HANDLE_NOT_CLOSABLE ((int32_t)0xc0000235)
#define CURRENT_PROCESS UINT64_MAX
#define CURRENT_THREAD (UINT64_MAX - 1)
#define DUPLICATE_SAME_ATTRIBUTES 4U
#define OBJ_PROTECT_CLOSE 1U
#define OBJ_INHERIT 2U
#define NAME_MAX_CHARS 128

struct ustr {
	uint16_t length;
	uint16_t maximum_length;
	uint32_t pad;
	uint16_t *buffer;
};

struct oattr {
	uint32_t length;
	uint32_t pad0;
	uint64_t root;
	struct ustr *name;
	uint32_t attributes;
	uint32_t pad1;
	void *sd;
	void *sqos;
};

static int g_fd, g_failures;

static void check(int ok, const char *what)
{
	printf("%s %s\n", ok ? "PASS" : "FAIL", what);
	if (!ok)
		g_failures++;
}

static void make_ustr(struct ustr *u, uint16_t *buf, const char *s)
{
	size_t n = strlen(s), i;

	for (i = 0; i < n; i++)
		buf[i] = (uint16_t)(unsigned char)s[i];
	u->buffer = buf;
	u->length = (uint16_t)(n * 2);
	u->maximum_length = (uint16_t)(n * 2);
}

static int32_t service8(const char *name, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
			uint64_t a4, uint64_t a5, uint64_t a6, uint64_t a7)
{
	struct gb_service_lookup lk = { 0 };
	struct gb_service_call call = { 0 };

	strncpy(lk.name, name, sizeof(lk.name) - 1);
	if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_LOOKUP, &lk) || lk.service < 0) {
		printf("service %s missing\n", name);
		return -1;
	}
	call.service = (uint32_t)lk.service;
	call.args[0] = a0; call.args[1] = a1; call.args[2] = a2; call.args[3] = a3;
	call.args[4] = a4; call.args[5] = a5; call.args[6] = a6; call.args[7] = a7;
	if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_CALL, &call))
		return -2;
	return call.nt_status;
}

static int32_t service(const char *name, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
		       uint64_t a4, uint64_t a5, uint64_t a6)
{
	return service8(name, a0, a1, a2, a3, a4, a5, a6, 0);
}

static int close_handle(uint64_t h)
{
	struct gb_handle_op op = { .op = GB_HANDLE_OP_CLOSE, .handle = h };

	return ioctl(g_fd, GLASSBONE_IOC_HANDLE, &op) == 0 && op.nt_status == 0;
}

static uint32_t handle_kind(uint64_t h)
{
	struct gb_handle_op op = { .op = GB_HANDLE_OP_QUERY, .handle = h };

	return ioctl(g_fd, GLASSBONE_IOC_HANDLE, &op) == 0 ? op.kind : GB_HANDLE_KIND_NONE;
}

/* NtDuplicateObject of a kernel object of process `source_pid` (0: this one) into this process */
static uint64_t duplicate_from(pid_t source_pid, uint64_t h, uint32_t options, int32_t *status)
{
	struct gb_handle_op op = { .op = GB_HANDLE_OP_DUPLICATE, .handle = h,
				   .source_pid = source_pid ? ((uint32_t)source_pid << 2) : 0U,
				   .options = options };

	*status = ioctl(g_fd, GLASSBONE_IOC_HANDLE, &op) ? -1 : op.nt_status;
	return *status ? 0 : op.handle;
}

static uint64_t duplicate(uint64_t h, uint32_t options, int32_t *status)
{
	return duplicate_from(0, h, options, status);
}

static int32_t nt_duplicate(uint64_t source, uint64_t handle, uint64_t target,
			    uint64_t *out, uint32_t desired, uint32_t attrs, uint32_t options)
{
	return service("NtDuplicateObject", source, handle, target, (uintptr_t)out,
		       desired, attrs, options);
}

/* Pull from the parent, push the duplicate back, then close the remote copy. */
static int child_pulls(uint64_t h, uint32_t options)
{
	pid_t parent = getpid(), child = fork();
	int wstatus = 0;

	if (child == 0) {
		uint64_t cid[2] = { (uint64_t)parent << 2, 0 };
		uint64_t process = 0, no_dup = 0, dup_proc = 0, dup_q = 0, dup_thr = 0;
		uint64_t mine = 0, remote = 0;
		uint64_t pbi[6] = { 0 }, tbi[6] = { 0 };
		uint32_t obi[14] = { 0 };
		struct gb_handle_op reserve = { .op = GB_HANDLE_OP_RESERVE_IN,
						.target_pid = (uint32_t)cid[0] };
		int32_t st;

		/* The numeric ABI cannot bypass the process-handle requirement. */
		if (duplicate_from(parent, h, options, &st) || st != STATUS_ACCESS_DENIED ||
		    ioctl(g_fd, GLASSBONE_IOC_HANDLE, &reserve) || reserve.nt_status != STATUS_ACCESS_DENIED)
			_exit(1);
		if (service("NtOpenProcess", (uintptr_t)&no_dup, 0x1000, 0, (uintptr_t)cid, 0, 0, 0))
			_exit(2);
		/* Without PROCESS_DUP_HANDLE, duplicating remote -1 must fail with ACCESS_DENIED. */
		if (nt_duplicate(no_dup, CURRENT_PROCESS, CURRENT_PROCESS, &dup_proc, 0, 0,
				 GB_DUPLICATE_SAME_ACCESS) != STATUS_ACCESS_DENIED || dup_proc)
			_exit(3);
		close_handle(no_dup);
		if (service("NtOpenProcess", (uintptr_t)&process, 0x40, 0, (uintptr_t)cid, 0, 0, 0))
			_exit(2);
		/* With PROCESS_DUP_HANDLE, duplicating remote -1 yields SourceProcessHandle's EPROCESS
		 * with PROCESS_ALL_ACCESS (SAME_ACCESS) or mapped DesiredAccess; CLOSE_SOURCE is a no-op.
		 */
		if (nt_duplicate(process, CURRENT_PROCESS, CURRENT_PROCESS, &dup_proc, 0, 0,
				 GB_DUPLICATE_SAME_ACCESS | GB_DUPLICATE_CLOSE_SOURCE) ||
		    !dup_proc || handle_kind(process) != GB_HANDLE_KIND_KERNEL ||
		    service("NtQueryObject", dup_proc, 0, (uintptr_t)obi, sizeof(obi), 0, 0, 0) ||
		    obi[1] != 0x1fffffU ||
		    service("NtQueryInformationProcess", dup_proc, 0, (uintptr_t)pbi, sizeof(pbi), 0, 0, 0) ||
		    pbi[4] != cid[0] || !close_handle(dup_proc))
			_exit(3);
		if (nt_duplicate(process, CURRENT_PROCESS, CURRENT_PROCESS, &dup_q, 0x400, 0, 0) ||
		    !dup_q ||
		    service("NtQueryObject", dup_q, 0, (uintptr_t)obi, sizeof(obi), 0, 0, 0) ||
		    obi[1] != 0x1400U || !close_handle(dup_q))
			_exit(7);
		if (nt_duplicate(process, CURRENT_PROCESS, 0, NULL, 0, 0, GB_DUPLICATE_CLOSE_SOURCE) ||
		    handle_kind(process) != GB_HANDLE_KIND_KERNEL)
			_exit(8);
		/* Remote SourceProcessHandle + NtCurrentThread (-2) duplicates the calling thread. */
		if (nt_duplicate(process, CURRENT_THREAD, CURRENT_PROCESS, &dup_thr, 0, 0,
				 GB_DUPLICATE_SAME_ACCESS) || !dup_thr ||
		    service("NtQueryObject", dup_thr, 0, (uintptr_t)obi, sizeof(obi), 0, 0, 0) ||
		    obi[1] != 0x1fffffU ||
		    service("NtQueryInformationThread", dup_thr, 0, (uintptr_t)tbi, sizeof(tbi), 0, 0, 0) ||
		    tbi[3] != ((uint64_t)getpid() << 2) || !close_handle(dup_thr))
			_exit(9);
		if (options & GB_DUPLICATE_CLOSE_SOURCE)
			st = nt_duplicate(process, h, CURRENT_PROCESS, &mine, 0, 0, options);
		else
			mine = duplicate_from(parent, h, options, &st);
		if (st || handle_kind(mine) != GB_HANDLE_KIND_KERNEL)
			_exit(4);
		if (nt_duplicate(CURRENT_PROCESS, mine, process, &remote, 0, 0,
				 GB_DUPLICATE_SAME_ACCESS) || !remote ||
		    nt_duplicate(process, remote, 0, NULL, 0, 0, GB_DUPLICATE_CLOSE_SOURCE))
			_exit(5);
		_exit(close_handle(mine) && close_handle(process) ? 0 : 6);
	}
	if (child < 0 || waitpid(child, &wstatus, 0) != child)
		return 0;
	if (!WIFEXITED(wstatus) || WEXITSTATUS(wstatus))
		fprintf(stderr, "duplicate child %ld exit %#x\n", (long)child, wstatus);
	return WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0;
}

static int32_t create_dir(const char *path, uint64_t root, uint64_t *h)
{
	uint16_t buf[NAME_MAX_CHARS];
	struct ustr u;
	struct oattr oa = { .length = sizeof(oa), .root = root, .name = &u,
			    .attributes = OBJ_CASE_INSENSITIVE };

	make_ustr(&u, buf, path);
	return service("NtCreateDirectoryObject", (uint64_t)(uintptr_t)h, 0xf000f,
		       (uint64_t)(uintptr_t)&oa, 0, 0, 0, 0);
}

static int32_t flags_for(uint64_t h, int set, uint8_t *flags)
{
	return service(set ? "NtSetInformationObject" : "NtQueryObject",
			   h, 4, (uintptr_t)flags, 2, 0, 0, 0);
}

static int32_t basic_info(uint64_t h, uint32_t *info)
{
	return service("NtQueryObject", h, 0, (uintptr_t)info, 14 * sizeof(*info), 0, 0, 0);
}

static void test_native_duplicate(uint64_t dir)
{
	struct gb_handle_op loader = { .op = GB_HANDLE_OP_RESERVE };
	const uint32_t same = GB_DUPLICATE_SAME_ACCESS, move = same | GB_DUPLICATE_CLOSE_SOURCE;
	const uint32_t both = OBJ_PROTECT_CLOSE | OBJ_INHERIT;
	const uint64_t current = CURRENT_PROCESS;
	uint64_t source = 0, target = 0, restricted = 0, first = 0, second = 0;
	uint64_t thread = 0, output = 0;
	uint32_t before[14], after[14];
	uint8_t flags[2] = { 0 }, clear[2] = { 0 };

	check(!nt_duplicate(current, CURRENT_PROCESS, current, &source, 0x40, 0, 0) &&
	      !nt_duplicate(source, CURRENT_PROCESS, current, &target, 0x40, 0, 0) &&
	      !nt_duplicate(current, CURRENT_PROCESS, current, &restricted, 0x1000, 0, 0) &&
	      !basic_info(source, before) && before[1] == 0x40,
	      "NtDuplicateObject converts the caller process pseudo handle into a real grant");
	check(nt_duplicate(restricted, dir, current, &output, 0, 0, same) == STATUS_ACCESS_DENIED &&
	      nt_duplicate(current, dir, restricted, &output, 0, 0, same) == STATUS_ACCESS_DENIED &&
	      !output, "both process handles require PROCESS_DUP_HANDLE, even for the caller");
	check(nt_duplicate(UINT64_C(0x300000), dir, current, &output, 0, 0, same) == STATUS_INVALID_HANDLE &&
	      nt_duplicate(current, dir, UINT64_C(0x300000), &output, 0, 0, same) == STATUS_INVALID_HANDLE &&
	      nt_duplicate(dir, dir, current, &output, 0, 0, same) == STATUS_OBJECT_TYPE_MISMATCH &&
	      nt_duplicate(0, dir, current, &output, 0, 0, same) == STATUS_INVALID_HANDLE &&
	      nt_duplicate(current, dir, 0, &output, 0, 0, same) == STATUS_INVALID_PARAMETER &&
	      !output, "invalid and wrong-type process handles never resolve to self");
	check(nt_duplicate(current, 0xffffffff80000004ULL, current, &output, 0, 0, same) ==
		      STATUS_INVALID_HANDLE &&
	      nt_duplicate(current, dir, current, &output, 0, 0x200, same) == STATUS_INVALID_PARAMETER &&
	      !output, "reject kernel handles and kernel-only attributes");
	check(!nt_duplicate(current, dir, current, &output, 0, 0, same | 0x10) && close_handle(output),
	      "unknown options do nothing");
	output = 0;
	/* Current session startup moves a read/write handle to an inheritable
	 * read-only one with Options=9. No duplicate of the new handle has more rights.
	 */
	check(!nt_duplicate(current, dir, current, &first, 0, 0, same) &&
		  !nt_duplicate(current, first, current, &second, 4, OBJ_INHERIT, 9) &&
		  handle_kind(first) == GB_HANDLE_KIND_NONE && !basic_info(second, after) &&
		  after[1] == 4 && !flags_for(second, 0, flags) && flags[0] && !flags[1] &&
		  close_handle(second), "extended move closes its source and preserves the reduced grant");
	check(!nt_duplicate(current, CURRENT_THREAD, current, &first, 0x40, 0, 0) &&
		  !nt_duplicate(current, first, current, &second, 2, OBJ_INHERIT, 9) &&
		  handle_kind(first) == GB_HANDLE_KIND_NONE && !basic_info(second, after) && after[1] == 0x1002 &&
		  nt_duplicate(current, second, current, &output, 0x42, 0, 0) == STATUS_ACCESS_DENIED &&
		  !output && close_handle(second),
		  "an extended move may add rights, a duplicate of its result may not");
	check(!nt_duplicate(current, dir, current, &first, 0x00000001, 0, 8) &&
	      !basic_info(first, before) && before[1] == 0x00000001 &&
	      nt_duplicate(current, first, current, &output, 0x00020001, 0, 0) == STATUS_ACCESS_DENIED &&
	      !output && close_handle(first),
	      "options=8 sets no-rights-upgrade and denies later standard-right elevation");
	{
		uint16_t bbuf[NAME_MAX_CHARS];
		struct ustr bname;
		struct oattr boa = { .length = sizeof(boa), .name = &bname,
				     .attributes = OBJ_CASE_INSENSITIVE };
		uint64_t bno = 0, dup_rc = 0, bno_nru = 0;

		make_ustr(&bname, bbuf, "\\BaseNamedObjects");
		check(!service("NtOpenDirectoryObject", (uintptr_t)&bno, 0x00000001,
			       (uintptr_t)&boa, 0, 0, 0, 0) && bno != 0,
		      "open \\BaseNamedObjects with DIRECTORY_QUERY for SD-backed dup check");
		output = 0;
		check(!nt_duplicate(current, bno, current, &dup_rc, 0x00020001, 0, 0) &&
		      !basic_info(dup_rc, before) && before[1] == 0x00020001,
		      "SD-backed duplicate grants READ_CONTROL when allowed by object SD");
		check(!nt_duplicate(current, bno, current, &bno_nru, 0x00000001, 0, 8) &&
		      !basic_info(bno_nru, after) && after[1] == 0x00000001 &&
		      nt_duplicate(current, bno_nru, current, &output, 0x00020001, 0, 0) == STATUS_ACCESS_DENIED &&
		      !output,
		      "NoRightsUpgrade blocks SD-backed READ_CONTROL elevation");
		if (dup_rc)
			close_handle(dup_rc);
		if (bno_nru)
			close_handle(bno_nru);
		if (bno)
			close_handle(bno);
	}
	check(!nt_duplicate(source, dir | 3, target, &first, 0, both, same) &&
	      !flags_for(first, 0, flags) && flags[0] && flags[1] &&
	      !nt_duplicate(source, first, target, &second, 0, 0, same | DUPLICATE_SAME_ATTRIBUTES) &&
	      !flags_for(second, 0, flags) && flags[0] && flags[1],
	      "tagged source, explicit attributes and SAME_ATTRIBUTES preserve both flags");
	check(nt_duplicate(current, first, target, &output, 0, 0, move) == STATUS_HANDLE_NOT_CLOSABLE &&
	      !output && !close_handle(first) && !close_handle(second) &&
	      !flags_for(first, 1, clear) && !flags_for(second, 1, clear) &&
	      !nt_duplicate(source, first, 0, NULL, 0, 0, GB_DUPLICATE_CLOSE_SOURCE) &&
	      handle_kind(first) == GB_HANDLE_KIND_NONE && close_handle(second),
	      "protected moves fail without publishing and close-only requests allocate nothing");
	check(!basic_info(dir, before) &&
	      nt_duplicate(current, dir, current, (uint64_t *)(uintptr_t)1, 0, both, same) ==
		      STATUS_ACCESS_VIOLATION &&
	      !basic_info(dir, after) && before[2] == after[2],
	      "an invalid result pointer rolls back even a protected destination");
	check(!nt_duplicate(current, dir, target, &first, 0, 0, same) &&
	      nt_duplicate(current, first, target, (uint64_t *)(uintptr_t)1, 0, both, move) ==
		      STATUS_ACCESS_VIOLATION &&
	      handle_kind(first) == GB_HANDLE_KIND_NONE &&
	      !basic_info(dir, after) && before[2] == after[2],
	      "on output fault CLOSE_SOURCE still closes and no target handle leaks");
	check(!nt_duplicate(current, CURRENT_THREAD, current, &thread, 2, 0, 0) &&
	      !basic_info(thread, before) && before[1] == 0x1002 &&
	      nt_duplicate(current, thread, target, &output, 0x200010, 0, GB_DUPLICATE_CLOSE_SOURCE) ==
		      STATUS_ACCESS_DENIED &&
	      handle_kind(thread) == GB_HANDLE_KIND_NONE && !output,
	      "native thread duplicates honor implied grants and close when they are refused");
	check(!ioctl(g_fd, GLASSBONE_IOC_HANDLE, &loader) && !loader.nt_status &&
	      nt_duplicate(source, loader.handle, target, &output, 0, 0, same) == STATUS_NOT_SUPPORTED &&
	      nt_duplicate(source, loader.handle, restricted, &output, 0, 0, same) == STATUS_ACCESS_DENIED &&
	      !output && close_handle(loader.handle) &&
	      nt_duplicate(source, loader.handle, target, &output, 0, 0, same) == STATUS_INVALID_HANDLE,
	      "only an authorized live loader reservation requests descriptor transfer");
	check(close_handle(restricted) && close_handle(source) && close_handle(target),
	      "NtDuplicateObject endpoint grants remain independently closable");
}

static int duplicate_grant(uint64_t source, uint32_t access, uint32_t options,
			   int32_t expected_status, uint32_t expected_access)
{
	struct gb_handle_op op = { .op = GB_HANDLE_OP_DUPLICATE, .handle = source,
				   .access = access, .options = options };
	uint32_t basic[14] = { 0 };

	if (ioctl(g_fd, GLASSBONE_IOC_HANDLE, &op) ||
	    op.kind != GB_HANDLE_KIND_KERNEL || op.nt_status != expected_status)
		return 0;
	if (op.nt_status)
		return handle_kind(source) == GB_HANDLE_KIND_KERNEL;
	return !service("NtQueryObject", op.handle, 0, (uintptr_t)basic, sizeof(basic), 0, 0, 0) &&
	       basic[1] == expected_access && close_handle(op.handle);
}

static void test_dispatcher_grants(void)
{
	const uint64_t current = CURRENT_PROCESS;
	uint64_t event = 0, port = 0, clone = 0;
	uint32_t info[14] = { 0 };

	check(!service("NtCreateEvent", (uintptr_t)&event, 0x20001, 0, 0, 0, 0, 0) &&
		  !service("NtCreateIoCompletion", (uintptr_t)&port, 0x20001, 0, 1, 0, 0, 0),
		  "create query-only event and completion handles");
	check(duplicate_grant(event, 0x80000000, 0, STATUS_SUCCESS, 0x20001) &&
		  duplicate_grant(event, 2, 0, STATUS_SUCCESS, 2) &&
		  duplicate_grant(event, 0x40000000, 0, STATUS_SUCCESS, 0x20002) &&
		  duplicate_grant(event, 0x02000000, 0, STATUS_SUCCESS, 0) &&
		  duplicate_grant(event, 0x00200001, 0, STATUS_ACCESS_DENIED, 0) &&
		  duplicate_grant(event, 0x04000000, 0, STATUS_ACCESS_DENIED, 0) &&
		  duplicate_grant(event, 0x8000, 0, STATUS_SUCCESS, 0),
		  "nothing protects an event without a name: its duplicates have the rights they ask for");
	check(duplicate_grant(port, 1, 0, STATUS_SUCCESS, 1) &&
		  duplicate_grant(port, 0x100000, 0, STATUS_SUCCESS, 0x100000) &&
		  duplicate_grant(port, 0x02000002, 0, STATUS_SUCCESS, 2),
		  "MAXIMUM_ALLOWED adds nothing to the rights of a duplicate");
	check(!nt_duplicate(current, port, current, &clone, 0x02000001, 0, 0) &&
		  !basic_info(clone, info) && info[1] == 1 &&
		  service("NtSetIoCompletion", clone, 1, 2, 0, 0, 0, 0) == STATUS_ACCESS_DENIED,
		  "a completion duplicate with the query right cannot post");
	if (clone)
		check(close_handle(clone), "close native completion duplicate");
	clone = 0;
	check(nt_duplicate(current, event, current, &clone, 0x200002, 0, GB_DUPLICATE_CLOSE_SOURCE) ==
			  STATUS_ACCESS_DENIED && !clone && handle_kind(event) == GB_HANDLE_KIND_NONE,
		  "a refused event duplicate still honors CLOSE_SOURCE");
	if (clone)
		close_handle(clone);
	check(close_handle(port), "original completion handle survived rejected duplication");
}

static void test_duplicate_grants(void)
{
	uint64_t pid = (uint64_t)getpid() << 2;
	uint64_t cid[2] = { pid, pid }; /* Single-threaded sample, PID == TID */
	uint64_t thread = 0, process = 0, token = 0;

	check(!service("NtOpenThread", (uintptr_t)&thread, 0x62, 0, (uintptr_t)cid, 0, 0, 0),
	      "open a thread with only query, set and suspend/resume");
	check(duplicate_grant(thread, 0x1c00, 0, STATUS_SUCCESS, 0x1c00),
	      "thread duplication permits implied resume, query-limited and set-limited");
	check(duplicate_grant(thread, 0x10, 0, STATUS_SUCCESS, 0x10) &&
	      duplicate_grant(thread, 0x10000000, 0, STATUS_SUCCESS, 0x1fffff),
	      "a thread's security lets its own process add rights");
	check(duplicate_grant(thread, 0x10, GB_DUPLICATE_SAME_ACCESS, STATUS_SUCCESS, 0x1c62) &&
	      duplicate_grant(thread, 0x02000000, 0, STATUS_SUCCESS, 0) &&
	      duplicate_grant(thread, 0x02000010, 0, STATUS_SUCCESS, 0x10),
	      "SAME_ACCESS ignores desired rights and MAXIMUM_ALLOWED adds none");
	check(duplicate_grant(thread, 0, 0, STATUS_SUCCESS, 0),
	      "zero desired access stays empty");
	cid[1] = 0;
	check(!service("NtOpenProcess", (uintptr_t)&process, 0x600, 0, (uintptr_t)cid, 0, 0, 0),
	      "open a process with query and set information");
	check(duplicate_grant(process, 0x3000, 0, STATUS_SUCCESS, 0x3000) &&
	      duplicate_grant(process, 0x20, 0, STATUS_SUCCESS, 0x20) &&
	      duplicate_grant(process, 0x80000000, 0, STATUS_SUCCESS, 0x21410),
	      "process duplication includes limited rights and adds VM_WRITE and generic read");
	check(!service("NtOpenProcessToken", UINT64_MAX, 0x20008, (uintptr_t)&token, 0, 0, 0, 0),
	      "open the current process token with TOKEN_READ");
	/* On Windows the process may also add rights to its token. Tokens have no security here yet. */
	check(duplicate_grant(token, 8, 0, STATUS_SUCCESS, 8) &&
	      duplicate_grant(token, 0x02000008, 0, STATUS_SUCCESS, 8),
	      "token duplication keeps rights that the source has");
	check(close_handle(token) && close_handle(process) && close_handle(thread),
	      "denied duplicates leave the source handles usable");

	{
		/* Creator of a Directory requesting specific rights (0xf) can duplicate to 0xf000f,
		 * whereas an NtOpenDirectoryObject(0x1) handle cannot widen to 0xf000f. */
		uint16_t dbuf[NAME_MAX_CHARS];
		struct ustr dname;
		struct oattr doa;
		uint64_t d_new = 0, d_ex = 0, d_dup = 0, d_open = 0;
		uint32_t d_info[14] = { 0 };

		memset(&doa, 0, sizeof(doa));
		doa.length = sizeof(doa);
		doa.name = &dname;
		doa.attributes = OBJ_CASE_INSENSITIVE;

		make_ustr(&dname, dbuf, "\\GbTestDirGrant");
		check(!service("NtCreateDirectoryObject", (uintptr_t)&d_new, 0xf,
			       (uintptr_t)&doa, 0, 0, 0, 0) && d_new != 0,
		      "NtCreateDirectoryObject(desired_access=0xf) succeeds");
		check(!nt_duplicate(CURRENT_PROCESS, d_new, CURRENT_PROCESS, &d_dup,
				    0xf000f, 0, 0) &&
		      !basic_info(d_dup, d_info) && d_info[1] == 0xf000f,
		      "newly created Directory(0xf) duplicates to DIRECTORY_ALL_ACCESS (0xf000f)");
		if (d_dup)
			close_handle(d_dup);
		d_dup = 0;

		check(!service("NtOpenDirectoryObject", (uintptr_t)&d_open, 0x1,
			       (uintptr_t)&doa, 0, 0, 0, 0) && d_open != 0,
		      "NtOpenDirectoryObject(0x1) opens existing directory");
		check(nt_duplicate(CURRENT_PROCESS, d_open, CURRENT_PROCESS, &d_dup,
				   0xf000f, 0, 0) == STATUS_ACCESS_DENIED && !d_dup,
		      "opened Directory(0x1) cannot widen to 0xf000f");
		if (d_open)
			close_handle(d_open);
		if (d_new)
			close_handle(d_new);

		make_ustr(&dname, dbuf, "\\GbTestDirGrantEx");
		check(!service("NtCreateDirectoryObjectEx", (uintptr_t)&d_ex, 0xf,
			       (uintptr_t)&doa, 0, 0, 0, 0) && d_ex != 0,
		      "NtCreateDirectoryObjectEx(desired_access=0xf) succeeds");
		memset(d_info, 0, sizeof(d_info));
		check(!nt_duplicate(CURRENT_PROCESS, d_ex, CURRENT_PROCESS, &d_dup,
				    0xf000f, 0, 0) &&
		      !basic_info(d_dup, d_info) && d_info[1] == 0xf000f,
		      "newly created DirectoryEx(0xf) duplicates to DIRECTORY_ALL_ACCESS (0xf000f)");
		if (d_dup)
			close_handle(d_dup);
		if (d_ex)
			close_handle(d_ex);
	}

	{
		/* Shadow directory insert: creating "Global" inside a child directory whose
		 * shadow already contains a "Global" symlink must create a new local "Global"
		 * directory (STATUS_SUCCESS, NOT STATUS_OBJECT_NAME_EXISTS) and shadow the base. */
		uint16_t bbuf[NAME_MAX_CHARS], tbuf[NAME_MAX_CHARS], sbuf[NAME_MAX_CHARS];
		struct ustr uname, target_u;
		struct oattr oa;
		uint64_t base_dir = 0, target_dir = 0, sym_global = 0, base_other = 0;
		uint64_t child_dir = 0, shadow_global = 0, dup_global = 0;
		uint64_t open_global = 0, open_other = 0;
		uint8_t nbuf[256] = { 0 };
		uint32_t d_info[14] = { 0 }, nret = 0;
		int32_t st;

		memset(&oa, 0, sizeof(oa));
		oa.length = sizeof(oa);
		oa.name = &uname;
		oa.attributes = OBJ_CASE_INSENSITIVE;

		make_ustr(&uname, bbuf, "\\GbShadowBase");
		check(!service("NtCreateDirectoryObject", (uintptr_t)&base_dir, 0xf000f,
			       (uintptr_t)&oa, 0, 0, 0, 0) && base_dir != 0,
		      "shadow test creates base directory");

		make_ustr(&uname, bbuf, "\\GbShadowTarget");
		check(!service("NtCreateDirectoryObject", (uintptr_t)&target_dir, 0xf000f,
			       (uintptr_t)&oa, 0, 0, 0, 0) && target_dir != 0,
		      "shadow test creates target directory");

		oa.root = base_dir;
		make_ustr(&uname, bbuf, "Global");
		make_ustr(&target_u, tbuf, "\\GbShadowTarget");
		check(!service("NtCreateSymbolicLinkObject", (uintptr_t)&sym_global, 0xf0001,
			       (uintptr_t)&oa, (uintptr_t)&target_u, 0, 0, 0) && sym_global != 0,
		      "shadow test creates base\\Global symlink");

		make_ustr(&uname, bbuf, "InheritedDir");
		check(!service("NtCreateDirectoryObject", (uintptr_t)&base_other, 0xf000f,
			       (uintptr_t)&oa, 0, 0, 0, 0) && base_other != 0,
		      "shadow test creates base\\InheritedDir");

		oa.root = 0;
		make_ustr(&uname, bbuf, "\\GbShadowChild");
		check(!service("NtCreateDirectoryObjectEx", (uintptr_t)&child_dir, 0xf000f,
			       (uintptr_t)&oa, base_dir, 0, 0, 0) && child_dir != 0,
		      "shadow test creates child directory with shadow=base");

		/* Mirror winlogon: OBJ_OPENIF | OBJ_CASE_INSENSITIVE, access=0xf, shadow=target_dir */
		oa.root = child_dir;
		oa.attributes = OBJ_CASE_INSENSITIVE | 0x80 /* OBJ_OPENIF */;
		make_ustr(&uname, sbuf, "Global");
		st = service("NtCreateDirectoryObjectEx", (uintptr_t)&shadow_global, 0xf,
			     (uintptr_t)&oa, target_dir, 0, 0, 0);
		check(st == STATUS_SUCCESS && shadow_global != 0,
		      "NtCreateDirectoryObjectEx creates local Global shadowing base symlink (STATUS_SUCCESS)");
		check(!nt_duplicate(CURRENT_PROCESS, shadow_global, CURRENT_PROCESS, &dup_global,
				    0xf000f, 0, 0) &&
		      !basic_info(dup_global, d_info) && d_info[1] == 0xf000f,
		      "shadowing Global(0xf) duplicates to DIRECTORY_ALL_ACCESS (0xf000f)");

		/* Opening child\Global must resolve to \GbShadowChild\Global (NOT \GbShadowTarget) */
		oa.attributes = OBJ_CASE_INSENSITIVE;
		st = service("NtOpenDirectoryObject", (uintptr_t)&open_global, 0x1,
			     (uintptr_t)&oa, 0, 0, 0, 0);
		{
			const uint16_t want_name[] = {
				'\\', 'G', 'b', 'S', 'h', 'a', 'd', 'o', 'w',
				'C', 'h', 'i', 'l', 'd', '\\', 'G', 'l', 'o', 'b', 'a', 'l'
			};
			uint16_t got_len = 0;

			check(st == STATUS_SUCCESS && open_global != 0 &&
			      service("NtQueryObject", open_global, 1, (uintptr_t)nbuf,
				      sizeof(nbuf), (uintptr_t)&nret, 0, 0) == STATUS_SUCCESS,
			      "opening child\\Global succeeds and queries name");
			memcpy(&got_len, nbuf, sizeof(got_len));
			check(got_len == sizeof(want_name) &&
			      memcmp(nbuf + 16, want_name, sizeof(want_name)) == 0,
			      "opening child\\Global opens the new shadowing directory");
		}

		/* Opening child\InheritedDir must still fall back to shadow=base */
		make_ustr(&uname, sbuf, "InheritedDir");
		check(!service("NtOpenDirectoryObject", (uintptr_t)&open_other, 0x1,
			       (uintptr_t)&oa, 0, 0, 0, 0) && open_other != 0,
		      "opening non-shadowed name still falls back to shadow directory");

		if (open_other)
			close_handle(open_other);
		if (open_global)
			close_handle(open_global);
		if (dup_global)
			close_handle(dup_global);
		if (shadow_global)
			close_handle(shadow_global);
		if (child_dir)
			close_handle(child_dir);
		if (base_other)
			close_handle(base_other);
		if (sym_global)
			close_handle(sym_global);
		if (target_dir)
			close_handle(target_dir);
		if (base_dir)
			close_handle(base_dir);
	}
}

static int inherit_child(uint64_t first, uint64_t second, uint64_t hidden, int explicit)
{
	pid_t child = fork();
	int status = 0;

	if (child == 0) {
		uint64_t selection[] = { first };
		struct gb_handle_op op = {
			.op = GB_HANDLE_OP_INHERIT,
			.handle = explicit ? (uintptr_t)selection : 0,
			.options = explicit ? 1 : 0,
		};
		uint8_t flags[2] = { 0 };
		uint32_t basic[14] = { 0 };

		if (ioctl(g_fd, GLASSBONE_IOC_HANDLE, &op) || op.nt_status ||
			op.kind != (explicit ? 1U : 2U))
			_exit(1);
		if (handle_kind(first) != GB_HANDLE_KIND_KERNEL ||
			handle_kind(second) != (explicit ? GB_HANDLE_KIND_NONE : GB_HANDLE_KIND_KERNEL) ||
			handle_kind(hidden) != GB_HANDLE_KIND_NONE)
			_exit(2);
		if (flags_for(first, 0, flags) || flags[0] != 1 || flags[1] != 1 ||
			close_handle(first))
			_exit(3);
		if (service("NtQueryObject", first, 0, (uintptr_t)basic, sizeof(basic), 0, 0, 0) ||
			basic[1] != 0xf000f || basic[2] < 2)
			_exit(4);
		if (ioctl(g_fd, GLASSBONE_IOC_HANDLE, &op) || op.nt_status == STATUS_SUCCESS)
			_exit(5);
		flags[1] = 0;
		if (flags_for(first, 1, flags) || !close_handle(first) ||
			(!explicit && !close_handle(second)))
			_exit(6);
		_exit(0);
	}
	if (child < 0 || waitpid(child, &status, 0) != child)
		return 0;
	if (!WIFEXITED(status) || WEXITSTATUS(status))
		fprintf(stderr, "inherit child %ld exit %#x\n", (long)child, status);
	return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static int inherit_validation(uint64_t first, uint64_t hidden, uint64_t reserve, uint64_t closed)
{
	pid_t child = fork();
	int status = 0;

	if (child == 0) {
		uint64_t bad[] = { hidden, closed, 0x300000, UINT64_MAX, 0xffffffff80000004ULL };
		uint64_t selection[] = { first | 2, reserve, 0 };
		struct gb_handle_op op = {
			.op = GB_HANDLE_OP_INHERIT, .handle = (uintptr_t)selection, .options = 3,
		};
		struct gb_handle_op claim = {
			.op = GB_HANDLE_OP_RESERVE, .handle = reserve, .attributes = OBJ_INHERIT,
		};
		uint8_t clear[2] = { 0 };
		unsigned int i;
		int own = open("/dev/glassbone", O_RDWR | O_CLOEXEC);

		/* A fresh descriptor belongs to the child, not to its parent. */
		selection[2] = first;
		if (own < 0 || ioctl(own, GLASSBONE_IOC_HANDLE, &op) ||
		    op.nt_status != STATUS_ACCESS_DENIED)
			_exit(1);
		close(own);
		op.source_pid = (uint32_t)getppid() << 2;
		if (ioctl(g_fd, GLASSBONE_IOC_HANDLE, &op) || op.nt_status != STATUS_INVALID_PARAMETER)
			_exit(2);
		op.source_pid = 0;
		for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
			selection[2] = bad[i];
			if (ioctl(g_fd, GLASSBONE_IOC_HANDLE, &op) ||
			    op.nt_status != STATUS_INVALID_HANDLE || op.kind ||
			    handle_kind(first) != GB_HANDLE_KIND_NONE ||
			    handle_kind(reserve) != GB_HANDLE_KIND_NONE)
				_exit(3 + (int)i);
		}
		/* Two aliases of one kernel slot select it once. The verified
		 * reserve stays empty until the child restores its descriptor.
		 */
		selection[2] = first;
		if (ioctl(g_fd, GLASSBONE_IOC_HANDLE, &op) || op.nt_status || op.kind != 1 ||
		    handle_kind(first) != GB_HANDLE_KIND_KERNEL ||
		    handle_kind(reserve) != GB_HANDLE_KIND_NONE)
			_exit(10);
		if (ioctl(g_fd, GLASSBONE_IOC_HANDLE, &claim) || claim.nt_status ||
		    claim.handle != reserve || handle_kind(reserve) != GB_HANDLE_KIND_GBEXEC)
			_exit(11);
		if (flags_for(first, 1, clear) || !close_handle(first) || !close_handle(reserve))
			_exit(12);
		_exit(0);
	}
	if (child < 0 || waitpid(child, &status, 0) != child)
		return 0;
	if (!WIFEXITED(status) || WEXITSTATUS(status))
		fprintf(stderr, "inheritance validation child %ld exit %#x\n", (long)child, status);
	return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static void test_inheritance(uint64_t first, uint64_t second)
{
	uint64_t hidden = 0;
	uint8_t both[2] = { 1, 1 }, inherit[2] = { 1, 0 }, clear[2] = { 0 };
	struct gb_handle_op self = { .op = GB_HANDLE_OP_INHERIT };
	struct gb_handle_op marked = { .op = GB_HANDLE_OP_RESERVE, .attributes = OBJ_INHERIT };
	struct gb_handle_op unmarked = { .op = GB_HANDLE_OP_RESERVE };
	struct gb_handle_op stale = { .op = GB_HANDLE_OP_RESERVE, .attributes = OBJ_INHERIT };
	uint32_t basic[14] = { 0 };

	check(!create_dir("\\GbTestPrivate", 0, &hidden), "unmarked object for inheritance");
	check(!ioctl(g_fd, GLASSBONE_IOC_HANDLE, &self) && self.nt_status < 0,
		  "inheritance requires an actual child with the parent descriptor");
	check(!flags_for(first, 1, both) && !flags_for(second, 1, inherit),
		  "inheritance flags belong to kernel handles");
	check(inherit_child(first, second, hidden, 0),
		  "child keeps inheritable slots, rights and flags, excluding private handles");
	check(inherit_child(first, second, hidden, 1),
		  "explicit inheritance list narrows the set of handles");
	check(!ioctl(g_fd, GLASSBONE_IOC_HANDLE, &marked) && !marked.nt_status &&
	      !ioctl(g_fd, GLASSBONE_IOC_HANDLE, &unmarked) && !unmarked.nt_status &&
	      !ioctl(g_fd, GLASSBONE_IOC_HANDLE, &stale) && !stale.nt_status &&
	      close_handle(stale.handle), "reserve marked, private and closed loader slots");
	check(inherit_validation(first, hidden, marked.handle, stale.handle),
	      "invalid lists transfer nothing and a valid retry leaves the loader slot available");
	check(!service("NtQueryObject", marked.handle, 0, (uintptr_t)basic, sizeof(basic), 0, 0, 0) &&
	      basic[2] >= 2 && basic[2] < 0x80000000U,
	      "reservation counts remain balanced across child restoration and close");
	check(close_handle(marked.handle) && close_handle(unmarked.handle),
	      "child claims leave the parent's reservations intact");
	check(!close_handle(first) && !flags_for(first, 1, clear) &&
		  !flags_for(second, 1, clear) && close_handle(hidden),
		  "child changes leave the parent handle flags and lifetime intact");
}

static void test_open_session(void)
{
	uint16_t buf[NAME_MAX_CHARS];
	struct ustr name;
	struct oattr oa;
	uint64_t h = 0, h_all = 0, h_exec = 0, h_rel = 0, h_dup = 0, h_ko = 0, h_bad = 0;
	uint32_t obi[14] = { 0 };
	uint8_t oti[256] = { 0 };
	uint32_t ret = 0;
	int64_t zero_timeout = 0;
	uint64_t null_tok = 0;
	int32_t st;

	memset(&oa, 0, sizeof(oa));
	oa.length = sizeof(oa);
	oa.name = &name;
	oa.attributes = OBJ_CASE_INSENSITIVE;

	make_ustr(&name, buf, "\\KernelObjects\\Session0");
	st = service("NtOpenSession", (uintptr_t)&h, 0xC0000000U, (uintptr_t)&oa, 0, 0, 0, 0);
	check(st == STATUS_SUCCESS && h != 0 && handle_kind(h) == GB_HANDLE_KIND_KERNEL,
	      "NtOpenSession opens \\KernelObjects\\Session0 with GENERIC_READ|GENERIC_WRITE");

	st = service("NtQueryObject", h, 0, (uintptr_t)obi, sizeof(obi), (uintptr_t)&ret, 0, 0);
	check(st == STATUS_SUCCESS && obi[1] == 0x00020003U,
	      "NtOpenSession maps GENERIC_READ|GENERIC_WRITE to 0x00020003");

	st = service("NtQueryObject", h, 2, (uintptr_t)oti, sizeof(oti), (uintptr_t)&ret, 0, 0);
	{
		uint16_t tlen = 0;
		const uint16_t want[7] = { 'S', 'e', 's', 's', 'i', 'o', 'n' };

		memcpy(&tlen, oti, sizeof(tlen));
		check(st == STATUS_SUCCESS && tlen == sizeof(want) &&
		      memcmp(oti + 0x68, want, sizeof(want)) == 0,
		      "NtQueryObject(ObjectTypeInformation) reports type Session");
	}

	st = nt_duplicate(CURRENT_PROCESS, h, CURRENT_PROCESS, &h_dup, 0, 0, GB_DUPLICATE_SAME_ACCESS);
	check(st == STATUS_SUCCESS && h_dup != 0 && h_dup != h,
	      "NtDuplicateObject duplicates Session handle");
	if (h_dup)
		check(close_handle(h_dup), "duplicated Session handle closes");
	if (h)
		check(close_handle(h), "Session0 handle closes");

	st = service("NtOpenSession", (uintptr_t)&h_all, 0x10000000U, (uintptr_t)&oa, 0, 0, 0, 0);
	memset(obi, 0, sizeof(obi));
	check(st == STATUS_SUCCESS &&
	      service("NtQueryObject", h_all, 0, (uintptr_t)obi, sizeof(obi), 0, 0, 0) == STATUS_SUCCESS &&
	      obi[1] == 0x000F0003U,
	      "NtOpenSession maps GENERIC_ALL to SESSION_ALL_ACCESS (0x000F0003)");
	if (h_all)
		close_handle(h_all);

	st = service("NtOpenSession", (uintptr_t)&h_exec, 0x20000000U, (uintptr_t)&oa, 0, 0, 0, 0);
	memset(obi, 0, sizeof(obi));
	check(st == STATUS_SUCCESS &&
	      service("NtQueryObject", h_exec, 0, (uintptr_t)obi, sizeof(obi), 0, 0, 0) == STATUS_SUCCESS &&
	      obi[1] == 0x00120001U,
	      "NtOpenSession maps GENERIC_EXECUTE to 0x00120001 (with SYNCHRONIZE)");
	st = service("NtWaitForSingleObject", h_exec, 0, (uintptr_t)&zero_timeout, 0, 0, 0, 0);
	check(st == STATUS_TIMEOUT, "Session handle is waitable via NtWaitForSingleObject");
	if (h_exec)
		close_handle(h_exec);

	make_ustr(&name, buf, "\\KernelObjects");
	st = service("NtOpenDirectoryObject", (uintptr_t)&h_ko, 0x1, (uintptr_t)&oa, 0, 0, 0, 0);
	check(st == STATUS_SUCCESS && h_ko != 0, "NtOpenDirectoryObject opens \\KernelObjects");
	if (h_ko) {
		oa.root = h_ko;
		make_ustr(&name, buf, "Session0");
		st = service("NtOpenSession", (uintptr_t)&h_rel, 0x1, (uintptr_t)&oa, 0, 0, 0, 0);
		check(st == STATUS_SUCCESS && h_rel != 0,
		      "NtOpenSession opens Session0 relative to \\KernelObjects");
		if (h_rel)
			close_handle(h_rel);
		oa.root = 0;
		close_handle(h_ko);
	}

	make_ustr(&name, buf, "\\KernelObjects\\Session99");
	st = service("NtOpenSession", (uintptr_t)&h_bad, 0x1, (uintptr_t)&oa, 0, 0, 0, 0);
	check(st == STATUS_OBJECT_NAME_NOT_FOUND && h_bad == 0,
	      "NtOpenSession returns STATUS_OBJECT_NAME_NOT_FOUND for missing session");

	make_ustr(&name, buf, "\\KernelObjects");
	st = service("NtOpenSession", (uintptr_t)&h_bad, 0x1, (uintptr_t)&oa, 0, 0, 0, 0);
	check(st == STATUS_OBJECT_TYPE_MISMATCH && h_bad == 0,
	      "NtOpenSession returns STATUS_OBJECT_TYPE_MISMATCH for non-Session object");

	st = service("NtImpersonateAnonymousToken", CURRENT_THREAD, 0, 0, 0, 0, 0, 0);
	check(st == STATUS_SUCCESS, "NtImpersonateAnonymousToken succeeds for Session access test");
	if (st == STATUS_SUCCESS) {
		make_ustr(&name, buf, "\\KernelObjects\\Session0");
		st = service("NtOpenSession", (uintptr_t)&h_bad, 0x1, (uintptr_t)&oa, 0, 0, 0, 0);
		check(st == STATUS_ACCESS_DENIED && h_bad == 0,
		      "NtOpenSession denies unprivileged Anonymous caller");

		make_ustr(&name, buf, "\\KernelObjects\\Session99");
		st = service("NtOpenSession", (uintptr_t)&h_bad, 0x1, (uintptr_t)&oa, 0, 0, 0, 0);
		check(st == STATUS_OBJECT_NAME_NOT_FOUND,
		      "NtOpenSession checks name before access for missing session");

		make_ustr(&name, buf, "\\KernelObjects");
		st = service("NtOpenSession", (uintptr_t)&h_bad, 0x1, (uintptr_t)&oa, 0, 0, 0, 0);
		check(st == STATUS_OBJECT_TYPE_MISMATCH,
		      "NtOpenSession checks object type before access");

		st = service("NtSetInformationThread", CURRENT_THREAD, 5, (uintptr_t)&null_tok,
			     sizeof(null_tok), 0, 0, 0);
		check(st == STATUS_SUCCESS, "revert impersonation after Session access test");
	}

	/* NtNotifyChangeSession tests */
	{
		uint64_t h_mod = 0, h_ro = 0, h_dir = 0;
		int64_t ts = 133000000000000000LL;
		uint8_t payload[16] = { 1, 2, 3, 4 };

		make_ustr(&name, buf, "\\KernelObjects\\Session0");
		st = service("NtOpenSession", (uintptr_t)&h_mod, 0xC0000000U, (uintptr_t)&oa,
			     0, 0, 0, 0);
		check(st == STATUS_SUCCESS && h_mod != 0,
		      "open Session0 with SESSION_MODIFY_ACCESS for NtNotifyChangeSession");
		st = service("NtOpenSession", (uintptr_t)&h_ro, 0x00000001U, (uintptr_t)&oa,
			     0, 0, 0, 0);
		check(st == STATUS_SUCCESS && h_ro != 0,
		      "open Session0 with SESSION_QUERY_ACCESS only");
		make_ustr(&name, buf, "\\KernelObjects");
		st = service("NtOpenDirectoryObject", (uintptr_t)&h_dir, 0x1, (uintptr_t)&oa,
			     0, 0, 0, 0);
		check(st == STATUS_SUCCESS && h_dir != 0,
		      "open \\KernelObjects for NtNotifyChangeSession type-mismatch test");

		st = service8("NtNotifyChangeSession", h_mod, 1, (uintptr_t)&ts, 1, 1, 0, 0, 0);
		check(st == STATUS_SUCCESS,
		      "NtNotifyChangeSession succeeds on SESSION_MODIFY_ACCESS handle");

		st = service8("NtNotifyChangeSession", h_mod, 2, (uintptr_t)&ts, 3, 3, 1,
			      (uintptr_t)payload, sizeof(payload));
		check(st == STATUS_SUCCESS,
		      "NtNotifyChangeSession succeeds with timestamp and payload");

		st = service8("NtNotifyChangeSession", h_ro, 3, (uintptr_t)&ts, 3, 3, 1, 0, 0);
		check(st == STATUS_ACCESS_DENIED,
		      "NtNotifyChangeSession rejects query-only Session handle with ACCESS_DENIED");

		st = service8("NtNotifyChangeSession", 0, 1, (uintptr_t)&ts, 1, 1, 0, 0, 0);
		check(st == STATUS_INVALID_HANDLE,
		      "NtNotifyChangeSession rejects NULL handle with INVALID_HANDLE");

		st = service8("NtNotifyChangeSession", h_dir, 1, (uintptr_t)&ts, 1, 1, 0, 0, 0);
		check(st == STATUS_OBJECT_TYPE_MISMATCH,
		      "NtNotifyChangeSession rejects non-Session handle with OBJECT_TYPE_MISMATCH");

		st = service8("NtNotifyChangeSession", h_mod, 4, (uintptr_t)&ts, 0, 1, 1, 0, 0);
		check(st == STATUS_SUCCESS,
		      "NtNotifyChangeSession accepts IoSessionEventIgnore (Event=0) state sync");

		st = service8("NtNotifyChangeSession", h_mod, 4, (uintptr_t)&ts, 7, 1, 0, 0, 0);
		check(st == STATUS_INVALID_PARAMETER,
		      "NtNotifyChangeSession rejects Event>=Max with INVALID_PARAMETER");

		st = service8("NtNotifyChangeSession", h_mod, 4, (uintptr_t)&ts, 1, 0, 0, 0, 0);
		check(st == STATUS_INVALID_PARAMETER,
		      "NtNotifyChangeSession rejects NewState=0 with INVALID_PARAMETER");

		st = service8("NtNotifyChangeSession", h_mod, 4, (uintptr_t)&ts, 1, 9, 0, 0, 0);
		check(st == STATUS_INVALID_PARAMETER,
		      "NtNotifyChangeSession rejects NewState>=Max with INVALID_PARAMETER");

		st = service8("NtNotifyChangeSession", h_mod, 4, (uintptr_t)&ts, 1, 1, 9, 0, 0);
		check(st == STATUS_INVALID_PARAMETER,
		      "NtNotifyChangeSession rejects PreviousState>=Max with INVALID_PARAMETER");

		st = service8("NtNotifyChangeSession", h_mod, 4, 0x1000, 1, 1, 0, 0, 0);
		check(st == STATUS_ACCESS_VIOLATION,
		      "NtNotifyChangeSession rejects bad ChangeTimeStamp with ACCESS_VIOLATION");

		st = service8("NtNotifyChangeSession", h_mod, 4, (uintptr_t)&ts, 1, 1, 0, 0x1000, 8);
		check(st == STATUS_ACCESS_VIOLATION,
		      "NtNotifyChangeSession rejects bad Payload pointer with ACCESS_VIOLATION");

		st = service8("NtNotifyChangeSession", h_mod, 4, (uintptr_t)&ts, 1, 1, 0, 0, 8);
		check(st == STATUS_ACCESS_VIOLATION,
		      "NtNotifyChangeSession rejects NULL Payload with non-zero size");

		st = service8("NtNotifyChangeSession", h_mod, 4, (uintptr_t)&ts, 1, 1, 0,
			      (uintptr_t)payload, 8192);
		check(st == STATUS_INVALID_PARAMETER,
		      "NtNotifyChangeSession rejects oversized Payload with INVALID_PARAMETER");

		if (h_dir)
			close_handle(h_dir);
		if (h_ro)
			close_handle(h_ro);
		if (h_mod)
			close_handle(h_mod);
	}
}

static void test_partitions(void)
{
	uint16_t buf[NAME_MAX_CHARS];
	struct ustr name;
	struct oattr oa;
	uint64_t h0 = 0, h_dup = 0, h_new = 0, h_bad = 0;
	uint32_t obi[14] = { 0 };
	uint8_t oti[256] = { 0 };
	uint32_t ret = 0;
	uint64_t null_tok = 0;
	int32_t st;

	memset(&oa, 0, sizeof(oa));
	oa.length = sizeof(oa);
	oa.name = &name;
	oa.attributes = OBJ_CASE_INSENSITIVE;

	make_ustr(&name, buf, "\\KernelObjects\\MemoryPartition0");
	st = service("NtOpenPartition", (uintptr_t)&h0, 0x1, (uintptr_t)&oa, 0, 0, 0, 0);
	check(st == STATUS_SUCCESS && h0 != 0 && handle_kind(h0) == GB_HANDLE_KIND_KERNEL,
	      "NtOpenPartition opens \\KernelObjects\\MemoryPartition0 with QUERY_ACCESS");

	st = service("NtQueryObject", h0, 0, (uintptr_t)obi, sizeof(obi), (uintptr_t)&ret, 0, 0);
	check(st == STATUS_SUCCESS && obi[1] == 0x1U,
	      "NtOpenPartition preserves MEMORY_PARTITION_QUERY_ACCESS (0x1)");

	st = service("NtQueryObject", h0, 2, (uintptr_t)oti, sizeof(oti), (uintptr_t)&ret, 0, 0);
	{
		uint16_t tlen = 0;
		const uint16_t want[9] = { 'P', 'a', 'r', 't', 'i', 't', 'i', 'o', 'n' };

		memcpy(&tlen, oti, sizeof(tlen));
		check(st == STATUS_SUCCESS && tlen == sizeof(want) &&
		      memcmp(oti + 0x68, want, sizeof(want)) == 0,
		      "NtQueryObject(ObjectTypeInformation) reports type Partition");
	}

	st = nt_duplicate(CURRENT_PROCESS, h0, CURRENT_PROCESS, &h_dup, 0, 0,
			  GB_DUPLICATE_SAME_ACCESS);
	check(st == STATUS_SUCCESS && h_dup != 0 && h_dup != h0,
	      "NtDuplicateObject duplicates Partition handle");
	if (h_dup)
		check(close_handle(h_dup), "duplicated Partition handle closes");

	/* NtManagePartition(SystemMemoryPartitionInformation = 0, 240 bytes) */
	{
		uint8_t cfg[240];
		uint32_t hdr[4] = { 0, 0xFFFFFFFFU, 0xFFFFFFFFU, 0 };
		uint64_t total_pages = 0, avail_pages = 0, commit_limit = 0;

		memset(cfg, 0, sizeof(cfg));
		memcpy(cfg, hdr, sizeof(hdr));
		st = service("NtManagePartition", h0, 0, 0, (uintptr_t)cfg, 64, 0, 0);
		check(st == (int32_t)0xC0000004,
		      "NtManagePartition(0) rejects wrong length 64 with INFO_LENGTH_MISMATCH");

		st = service("NtManagePartition", h0, 0, 0, (uintptr_t)cfg, sizeof(cfg), 0, 0);
		memcpy(hdr, cfg, sizeof(hdr));
		memcpy(&commit_limit, cfg + 0x20, 8);
		memcpy(&total_pages, cfg + 0x30, 8);
		memcpy(&avail_pages, cfg + 0x38, 8);
		check(st == STATUS_SUCCESS && hdr[3] == 1U && total_pages > 0 &&
		      avail_pages > 0 && commit_limit >= total_pages,
		      "NtManagePartition(SystemMemoryPartitionInformation) returns live memory stats");

		memset(cfg, 0, sizeof(cfg));
		hdr[0] = 0; hdr[1] = 0xFFFFFFFFU; hdr[2] = 0xFFFFFFFFU; hdr[3] = 0;
		memcpy(cfg, hdr, sizeof(hdr));
		st = service("NtManagePartition", CURRENT_PROCESS, 0, 0,
			     (uintptr_t)cfg, sizeof(cfg), 0, 0);
		check(st == STATUS_SUCCESS,
		      "NtManagePartition(0) accepts current partition pseudo-handle (-1)");
	}

	/* NtManagePartition(SystemMemoryPartitionGetMemoryEvents = 5, 40 bytes) */
	{
		struct {
			uint32_t flags;
			uint32_t attrs;
			uint32_t access;
			uint32_t pad;
			uint64_t low_ev;
			uint64_t high_ev;
			uint64_t max_ev;
		} ev;
		int64_t zero_to = 0;

		memset(&ev, 0, sizeof(ev));
		ev.flags = 1; /* CommitEvents */
		ev.access = 0x00100001U; /* SYNCHRONIZE | EVENT_QUERY_STATE */
		st = service("NtManagePartition", h0, 0, 5, (uintptr_t)&ev, sizeof(ev), 0, 0);
		check(st == STATUS_SUCCESS && ev.low_ev && ev.high_ev && ev.max_ev &&
		      service("NtWaitForSingleObject", ev.high_ev, 0, (uintptr_t)&zero_to,
			      0, 0, 0, 0) == STATUS_SUCCESS &&
		      service("NtWaitForSingleObject", ev.low_ev, 0, (uintptr_t)&zero_to,
			      0, 0, 0, 0) == STATUS_TIMEOUT,
		      "NtManagePartition(GetMemoryEvents) returns live commit condition events");
		if (ev.low_ev)
			close_handle(ev.low_ev);
		if (ev.high_ev)
			close_handle(ev.high_ev);
		if (ev.max_ev)
			close_handle(ev.max_ev);
	}

	/* Query-only handle cannot call SetAttributes (6) */
	{
		uint64_t attr = 0;

		st = service("NtManagePartition", h0, 0, 6, (uintptr_t)&attr, sizeof(attr), 0, 0);
		check(st == STATUS_ACCESS_DENIED,
		      "NtManagePartition(SetAttributes) rejects query-only Partition handle");
	}

	/* NtCreatePartition + SetAttributes (6) + NodeInformation (7) */
	st = service("NtCreatePartition", 0, (uintptr_t)&h_new, 0x001F0003U, 0, 0, 0, 0);
	check(st == STATUS_SUCCESS && h_new != 0 && handle_kind(h_new) == GB_HANDLE_KIND_KERNEL,
	      "NtCreatePartition creates unnamed Partition handle");
	if (h_new) {
		uint64_t attr = 1;
		struct { uint32_t nodes, pad; uint64_t ptr; } ni = { 0, 0, 0 };

		st = service("NtManagePartition", h_new, 0, 6, (uintptr_t)&attr, sizeof(attr), 0, 0);
		check(st == STATUS_SUCCESS,
		      "NtManagePartition(SetAttributes) succeeds on MODIFY handle");
		st = service("NtManagePartition", h_new, 0, 7, (uintptr_t)&ni, sizeof(ni), 0, 0);
		check(st == STATUS_SUCCESS && ni.nodes == 1U,
		      "NtManagePartition(NodeInformation) reports 1 NUMA node");
		close_handle(h_new);
	}

	/* Missing partition & type mismatch */
	make_ustr(&name, buf, "\\KernelObjects\\MemoryPartition99");
	st = service("NtOpenPartition", (uintptr_t)&h_bad, 0x1, (uintptr_t)&oa, 0, 0, 0, 0);
	check(st == STATUS_OBJECT_NAME_NOT_FOUND && h_bad == 0,
	      "NtOpenPartition returns STATUS_OBJECT_NAME_NOT_FOUND for missing partition");

	make_ustr(&name, buf, "\\KernelObjects");
	st = service("NtOpenPartition", (uintptr_t)&h_bad, 0x1, (uintptr_t)&oa, 0, 0, 0, 0);
	check(st == STATUS_OBJECT_TYPE_MISMATCH && h_bad == 0,
	      "NtOpenPartition returns STATUS_OBJECT_TYPE_MISMATCH for non-Partition object");

	/* Anonymous impersonation denied on NtOpenPartition & NtCreatePartition */
	st = service("NtImpersonateAnonymousToken", CURRENT_THREAD, 0, 0, 0, 0, 0, 0);
	check(st == STATUS_SUCCESS, "NtImpersonateAnonymousToken succeeds for Partition access test");
	if (st == STATUS_SUCCESS) {
		make_ustr(&name, buf, "\\KernelObjects\\MemoryPartition0");
		st = service("NtOpenPartition", (uintptr_t)&h_bad, 0x1, (uintptr_t)&oa, 0, 0, 0, 0);
		check(st == STATUS_ACCESS_DENIED && h_bad == 0,
		      "NtOpenPartition denies unprivileged Anonymous caller");

		st = service("NtCreatePartition", 0, (uintptr_t)&h_bad, 0x001F0003U, 0, 0, 0, 0);
		check(st == STATUS_ACCESS_DENIED && h_bad == 0,
		      "NtCreatePartition denies unprivileged Anonymous caller");

		st = service("NtSetInformationThread", CURRENT_THREAD, 5, (uintptr_t)&null_tok,
			     sizeof(null_tok), 0, 0, 0);
		check(st == STATUS_SUCCESS, "revert impersonation after Partition access test");
	}

	if (h0)
		check(close_handle(h0), "MemoryPartition0 handle closes");
}

int main(void)
{
	uint16_t buf[NAME_MAX_CHARS], tbuf[NAME_MAX_CHARS], qbuf[NAME_MAX_CHARS];
	uint64_t dir = 0, sub = 0, dup = 0, link = 0, opened = 0, enum_dir = 0, copy, moved;
	struct ustr name, target, out;
	struct oattr oa;
	uint8_t list[4096];
	uint32_t context = 0, ret = 0;
	int32_t st;

	g_fd = open("/dev/glassbone", O_RDWR);
	if (g_fd < 0) {
		perror("/dev/glassbone");
		return 2;
	}
	st = create_dir("\\GbTestDir", 0, &dir);
	check(st == STATUS_SUCCESS && dir >= 0x20000, "NtCreateDirectoryObject gives a process handle");
	check(service("NtSetInformationObject", dir, 5, 0, 0, 0, 0, 0) == (int32_t)0xC0000061 &&
		  service("NtSetInformationObject", dir, 6, 0, 0, 0, 0, 0) == (int32_t)0xC0000061,
		  "directory session binding checks the NT token privilege");
	check(service("NtSetInformationObject", dir, 5, 1, 4, 0, 0, 0) == (int32_t)0xC0000004 &&
		  service("NtQueryObject", dir, 5, 0, 0, 0, 0, 0) == (int32_t)0xC0000003,
		  "directory session binding takes no caller-selected ID and is set-only");
	st = create_dir("\\gbtestdir", 0, &dup);
	check(st == STATUS_OBJECT_NAME_COLLISION, "names are case-insensitive and unique");
	check(handle_kind(dir | 1) == GB_HANDLE_KIND_KERNEL &&
		  handle_kind(dir | 2) == GB_HANDLE_KIND_KERNEL &&
		  handle_kind(dir | 3) == GB_HANDLE_KIND_KERNEL,
		  "the object manager ignores both handle tag bits");
	check(handle_kind((uint64_t)-1) == GB_HANDLE_KIND_NONE &&
		  handle_kind((uint64_t)-2) == GB_HANDLE_KIND_NONE, "pseudo handles are not table entries");
	st = create_dir("Child", dir | 1, &sub);
	check(st == STATUS_SUCCESS, "a name relative to a directory handle");

	test_duplicate_grants();
	test_dispatcher_grants();
	test_native_duplicate(dir);
	test_open_session();
	test_partitions();
	test_inheritance(dir, sub);
	copy = duplicate(dir | 2, GB_DUPLICATE_SAME_ACCESS, &st);
	check(st == STATUS_SUCCESS && copy >= 0x20000 && copy != dir &&
	      handle_kind(copy) == GB_HANDLE_KIND_KERNEL, "a kernel handle duplicates");
	moved = duplicate(copy, GB_DUPLICATE_SAME_ACCESS | GB_DUPLICATE_CLOSE_SOURCE, &st);
	check(st == STATUS_SUCCESS && handle_kind(copy) == GB_HANDLE_KIND_NONE &&
	      handle_kind(moved) == GB_HANDLE_KIND_KERNEL, "DUPLICATE_CLOSE_SOURCE closes the source");
	{
		struct gb_handle_op op = { .op = GB_HANDLE_OP_RESERVE };

		ioctl(g_fd, GLASSBONE_IOC_HANDLE, &op);
		duplicate(op.handle, GB_DUPLICATE_SAME_ACCESS, &st);
		check(op.nt_status == STATUS_SUCCESS && st == STATUS_INVALID_PARAMETER,
		      "gbexec's own objects are not duplicated by the kernel");
		close_handle(op.handle);
	}
	check(child_pulls(moved, GB_DUPLICATE_SAME_ACCESS) &&
	      handle_kind(moved) == GB_HANDLE_KIND_KERNEL,
	      "another process duplicates a kernel handle out of this one");
	copy = duplicate(moved, GB_DUPLICATE_SAME_ACCESS, &st);
	check(child_pulls(copy, GB_DUPLICATE_SAME_ACCESS | GB_DUPLICATE_CLOSE_SOURCE) &&
	      handle_kind(copy) == GB_HANDLE_KIND_NONE,
	      "and DUPLICATE_CLOSE_SOURCE closes the handle in the source process");

	make_ustr(&name, buf, "\\GbTestDir\\Link");
	make_ustr(&target, tbuf, "\\GbTestDir\\Child");
	memset(&oa, 0, sizeof(oa));
	oa.length = sizeof(oa);
	oa.name = &name;
	oa.attributes = OBJ_CASE_INSENSITIVE;
	st = service("NtCreateSymbolicLinkObject", (uint64_t)(uintptr_t)&link, 0xf0001,
		     (uint64_t)(uintptr_t)&oa, (uint64_t)(uintptr_t)&target, 0, 0, 0);
	check(st == STATUS_SUCCESS, "NtCreateSymbolicLinkObject");

	out.buffer = qbuf;
	out.length = 0;
	out.maximum_length = sizeof(qbuf);
	st = service("NtQuerySymbolicLinkObject", link, (uint64_t)(uintptr_t)&out,
		     (uint64_t)(uintptr_t)&ret, 0, 0, 0, 0);
	check(st == STATUS_SUCCESS && out.length == target.length &&
	      !memcmp(qbuf, tbuf, target.length), "NtQuerySymbolicLinkObject returns the target");

	/* Opening through the link reaches the child directory */
	make_ustr(&name, buf, "\\GbTestDir\\Link");
	st = service("NtOpenDirectoryObject", (uint64_t)(uintptr_t)&opened, 0x1,
		     (uint64_t)(uintptr_t)&oa, 0, 0, 0, 0);
	check(st == STATUS_SUCCESS && opened, "NtOpenDirectoryObject follows the symbolic link");

	make_ustr(&name, buf, "\\GbTestDir");
	st = service("NtOpenDirectoryObject", (uint64_t)(uintptr_t)&enum_dir, 0x1,
		     (uint64_t)(uintptr_t)&oa, 0, 0, 0, 0);
	st = service("NtQueryDirectoryObject", enum_dir, (uint64_t)(uintptr_t)list, sizeof(list),
		     0, 1, (uint64_t)(uintptr_t)&context, (uint64_t)(uintptr_t)&ret);
	check(st == STATUS_SUCCESS && context == 2, "NtQueryDirectoryObject lists both entries");
	st = service("NtQueryDirectoryObject", enum_dir, (uint64_t)(uintptr_t)list, sizeof(list),
		     0, 0, (uint64_t)(uintptr_t)&context, (uint64_t)(uintptr_t)&ret);
	check(st == STATUS_NO_MORE_ENTRIES, "and then reports no more entries");

	check(close_handle(link) && close_handle(opened) && close_handle(enum_dir),
	      "handles close");
	check(close_handle(sub) && close_handle(dir), "directory handles close");
	st = create_dir("\\GbTestDir", 0, &dup);
	check(st == STATUS_OBJECT_NAME_COLLISION, "a duplicated handle keeps the name");
	check(close_handle(moved | 3), "the tagged duplicate closes");
	st = create_dir("\\GbTestDir", 0, &dir);
	check(st == STATUS_SUCCESS, "temporary names leave with their last handle");
	close_handle(dir);

	{
		/* Milestone 10: NtAllocateReserveObject (UserApcReserve=0, IoCompletionReserve=1) */
		uint64_t r_apc = 0, r_ioc = 0, r_bad = 0;

		st = service("NtAllocateReserveObject", (uint64_t)(uintptr_t)&r_apc, 0, 0, 0, 0, 0, 0);
		check(st == STATUS_SUCCESS && r_apc != 0 && handle_kind(r_apc) == GB_HANDLE_KIND_KERNEL,
		      "NtAllocateReserveObject allocates UserApcReserve");
		st = service("NtAllocateReserveObject", (uint64_t)(uintptr_t)&r_ioc, 0, 1, 0, 0, 0, 0);
		check(st == STATUS_SUCCESS && r_ioc != 0 && handle_kind(r_ioc) == GB_HANDLE_KIND_KERNEL,
		      "NtAllocateReserveObject allocates IoCompletionReserve");
		st = service("NtAllocateReserveObject", (uint64_t)(uintptr_t)&r_bad, 0, 2, 0, 0, 0, 0);
		check(st == STATUS_INVALID_PARAMETER, "NtAllocateReserveObject rejects invalid type");
		if (r_apc)
			check(close_handle(r_apc), "UserApcReserve handle closes");
		if (r_ioc)
			check(close_handle(r_ioc), "IoCompletionReserve handle closes");
	}
	printf("%d failures\n", g_failures);
	return g_failures ? 1 : 0;
}
