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
#define STATUS_OBJECT_NAME_COLLISION ((int32_t)0xC0000035)
#define STATUS_NO_MORE_ENTRIES ((int32_t)0x8000001A)
#define STATUS_INVALID_PARAMETER ((int32_t)0xC000000D)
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

static int32_t service(const char *name, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
		       uint64_t a4, uint64_t a5, uint64_t a6)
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
	call.args[4] = a4; call.args[5] = a5; call.args[6] = a6;
	if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_CALL, &call))
		return -2;
	return call.nt_status;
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

/* A child process pulls the parent's handle `h`; true when it got a kernel handle. */
static int child_pulls(uint64_t h, uint32_t options)
{
	pid_t parent = getpid(), child = fork();
	int wstatus = 0;

	if (child == 0) {
		int32_t st;
		uint64_t mine = duplicate_from(parent, h, options, &st);
		int ok = st == STATUS_SUCCESS && handle_kind(mine) == GB_HANDLE_KIND_KERNEL;

		/* closed here, not by the process teardown, so the name's lifetime stays exact */
		_exit(ok && close_handle(mine) ? 0 : 1);
	}
	if (child < 0 || waitpid(child, &wstatus, 0) != child)
		return 0;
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
