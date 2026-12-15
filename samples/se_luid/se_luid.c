// SPDX-License-Identifier: GPL-2.0-only
/*
 * cc -O2 -Wall -Wextra -Werror -I../../include se_luid.c -o se_luid
 * Run against the loaded module. Parent and child each open their own device.
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#include <linux/types.h>
#include "glassbone_uapi.h"

#define STATUS_ACCESS_VIOLATION ((int32_t)0xc0000005)
#define TOKEN_DUPLICATE 0x2U
#define TOKEN_QUERY 0x8U
#define TOKEN_PRIMARY 1U
#define TOKEN_STATISTICS 10U
#define N_IDS 34

#define CHECK(expr) do { \
	if (!(expr)) { \
		fprintf(stderr, "FAIL se_luid pid %ld line %d: %s\n", \
			(long)getpid(), __LINE__, #expr); \
		_exit(1); \
	} \
} while (0)

#define CALL(svc, ...) invoke((struct gb_service_lookup){ .name = svc }, \
			       (struct gb_service_call){ .args = { __VA_ARGS__ } })

static int fd;

static int32_t invoke(struct gb_service_lookup lookup, struct gb_service_call req)
{
	CHECK(ioctl(fd, GLASSBONE_IOC_SERVICE_LOOKUP, &lookup) == 0);
	CHECK(lookup.service >= 0);
	req.service = lookup.service;
	CHECK(ioctl(fd, GLASSBONE_IOC_SERVICE_CALL, &req) == 0);
	return req.nt_status;
}

static void close_handle(uint64_t h)
{
	struct gb_handle_op op = { .op = GB_HANDLE_OP_CLOSE, .handle = h };

	CHECK(ioctl(fd, GLASSBONE_IOC_HANDLE, &op) == 0 && !op.nt_status);
}

static void invalid_outputs(void)
{
	long page = sysconf(_SC_PAGESIZE);
	uint8_t *p;

	CHECK(page > 8);
	p = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE,
		 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CHECK(p != MAP_FAILED);
	CHECK(mprotect(p + page, page, PROT_NONE) == 0);
	CHECK(CALL("NtAllocateLocallyUniqueId", 0) == STATUS_ACCESS_VIOLATION);
	CHECK(CALL("NtAllocateLocallyUniqueId", (uintptr_t)(p + page)) ==
	      STATUS_ACCESS_VIOLATION);
	CHECK(CALL("NtAllocateLocallyUniqueId", (uintptr_t)(p + page - 4)) ==
	      STATUS_ACCESS_VIOLATION);
	CHECK(mprotect(p, page, PROT_READ) == 0);
	CHECK(CALL("NtAllocateLocallyUniqueId", (uintptr_t)p) == STATUS_ACCESS_VIOLATION);
	CHECK(munmap(p, 2 * page) == 0);
}

static uint64_t allocate(size_t offset)
{
	_Alignas(8) uint8_t bytes[24];
	uint64_t id;
	size_t i;

	memset(bytes, 0xa5, sizeof(bytes));
	CHECK(CALL("NtAllocateLocallyUniqueId", (uintptr_t)(bytes + offset)) == 0);
	memcpy(&id, bytes + offset, sizeof(id));
	for (i = 0; i < sizeof(bytes); i++)
		if (i < offset || i >= offset + sizeof(id))
			CHECK(bytes[i] == 0xa5);
	CHECK(id != 0);
	return id;
}

static void collect(uint64_t *ids)
{
	uint64_t token = 0, copy = 0, stats[7] = { 0 };
	uint32_t len = 0;
	int i;

	fd = open(GLASSBONE_DEVICE_PATH, O_RDWR | O_CLOEXEC);
	CHECK(fd >= 0);
	invalid_outputs();
	CHECK(CALL("NtOpenProcessToken", UINT64_MAX, TOKEN_DUPLICATE | TOKEN_QUERY,
		   (uintptr_t)&token) == 0 && token);
	/* Bracket a fresh token's TokenId and ModifiedId with service allocations.
	 * Other callers may consume IDs between these operations.
	 */
	ids[0] = allocate(4);
	CHECK(CALL("NtDuplicateToken", token, TOKEN_QUERY, 0, 0, TOKEN_PRIMARY,
		   (uintptr_t)&copy) == 0 && copy);
	CHECK(CALL("NtQueryInformationToken", copy, TOKEN_STATISTICS,
		   (uintptr_t)stats, sizeof(stats), (uintptr_t)&len) == 0);
	CHECK(len == sizeof(stats));
	ids[1] = stats[0];
	ids[2] = stats[6];
	for (i = 3; i < N_IDS; i++)
		ids[i] = allocate((i & 1) ? 8 : 4);
	for (i = 1; i < N_IDS; i++)
		CHECK(ids[i] > ids[i - 1]);
	close_handle(copy);
	close_handle(token);
	close(fd);
}

int main(void)
{
	uint64_t parent[N_IDS], *child;
	int status, i, j;
	pid_t pid;

	alarm(12);
	child = mmap(NULL, sizeof(parent), PROT_READ | PROT_WRITE,
		     MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	CHECK(child != MAP_FAILED);
	pid = fork();
	CHECK(pid >= 0);
	if (!pid) {
		alarm(6);
		collect(child);
		_exit(0);
	}
	collect(parent);
	CHECK(waitpid(pid, &status, 0) == pid);
	CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	for (i = 0; i < N_IDS; i++)
		for (j = 0; j < N_IDS; j++)
			CHECK(parent[i] != child[j]);
	CHECK(munmap(child, sizeof(parent)) == 0);
	puts("PASS se_luid: aligned, 4 mod 8, invalid outputs, 68 unique IDs across two processes and tokens");
	return 0;
}
