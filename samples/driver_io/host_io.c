// SPDX-License-Identifier: GPL-2.0-only
/*
 * cc -std=gnu11 -O2 -Wall -Wextra -Werror -Iinclude samples/driver_io/host_io.c -o /tmp/driver_io_host
 * With the opt-in driver_io.sys already loaded, run timeout 12s /tmp/driver_io_host.
 * Only a program that somebody ends leaves its request to a driver, so children make the ones that the driver keeps.
 * In a fresh guest with driver_io.sys and owner_peer.sys loaded, --ownership
 * checks nested allocation attribution and input APC delivery. After the
 * harness unloads driver_io.sys, --check-peer checks the surviving handle.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <sys/wait.h>
#include <unistd.h>
#include "glassbone_uapi.h"

#define DEVICE "\\Device\\GlassboneDriverIo"
#define RUN_IO       0x00222000U
#define HOLD_FILE    0x00222024U
#define RELEASE_FILE 0x00222028U
#define HOLD_CLEANUP 0x0022203cU
#define RUN_OWNER    0x00222044U
#define CHECK_OWNER  0x00222048U
#define HOLD_INPUT   0x0022204cU
#define CANCEL_INPUT 0x00222050U
#define DRAIN_INPUT  0x00222054U
#define FAST_ECHO    0x0022205bU
#define PEER_DEVICE  "\\Device\\GlassboneOwnerPeer"
#define INVALID_HANDLE 0xc0000008U
#define ACCESS_DENIED  0xc0000022U
#define BAD_PARAMETER  0xc000000dU
#define GUARD          0xa7
#define GUARDED        32
#define ANSWER_GUARD   0x5a5a5a5a5a5a5a5aULL
#define CHECK(expr) do { if (!(expr)) { \
	fprintf(stderr, "FAIL host_io line=%d status=0x%08x bytes=%u errno=%d\n", \
		__LINE__, (uint32_t)req.nt_status, req.bytes_returned, errno); \
	goto out; \
} } while (0)

static int call(int fd, struct gb_device_ioctl *req, uint32_t op, uint32_t id,
		uint32_t code, const uint64_t *cookie, void *output, uint32_t size)
{
	*req = (struct gb_device_ioctl){
		.device_name = DEVICE, .ioctl_code = code,
		.reserved = (id << GB_IRP_FILE_ID_SHIFT) | op,
		.in_ptr = (uintptr_t)cookie, .in_len = cookie ? sizeof(*cookie) : 0,
		.out_ptr = (uintptr_t)output, .out_len = size,
	};
	return ioctl(fd, GLASSBONE_IOC_DEVICE_IOCTL, req);
}

/* A child with our open files makes a request that the driver keeps, and ends in the middle of it. */
static int leaves(int fd, uint32_t op, uint32_t id, uint32_t code, const uint64_t *cookie, void *output, uint32_t size)
{
	const pid_t child = fork();
	int status, early;

	if (!child) {
		struct gb_device_ioctl req;

		(void)call(fd, &req, op, id, code, cookie, output, size);
		_exit(1);
	}
	usleep(200 * 1000);
	early = waitpid(child, &status, WNOHANG);
	if (child < 0 || early || kill(child, SIGKILL))
		return 0;
	return waitpid(child, &status, 0) == child && WIFSIGNALED(status);
}

static int inherit_probe(int fd, uint32_t id)
{
	pid_t child = fork();
	int status;

	if (!child) {
		struct gb_device_ioctl req;
		char reply[32] = { 0 };

		alarm(5);
		_exit(call(fd, &req, GB_IRP_OP_IOCTL, id, RUN_IO, NULL, reply, sizeof(reply)) ||
		      req.nt_status || req.bytes_returned != sizeof("PASS driver IO") ||
		      memcmp(reply, "PASS driver IO", sizeof("PASS driver IO")) ? 1 : 0);
	}
	return child > 0 && waitpid(child, &status, 0) == child &&
	       WIFEXITED(status) && !WEXITSTATUS(status);
}

struct ownership {
	uint32_t a_id, b_id;
	uint32_t a_count, b_count;
};

static int owner_counts(int fd, struct ownership *out)
{
	static struct gb_driver_info drivers[256];
	struct gb_list_drivers list = { .count = 256, .drivers_ptr = (uintptr_t)drivers };

	*out = (struct ownership){ 0 };
	if (ioctl(fd, GLASSBONE_IOC_LIST_DRIVERS, &list) || list.count > 256)
		return 0;
	for (unsigned i = 0; i < list.count; ++i) {
		const struct gb_driver_info *d = &drivers[i];

		if (!strcmp(d->name, "driver_io.sys")) {
			out->a_id = d->driver_id;
			out->a_count = d->alloc_count;
		}
		if (!strcmp(d->name, "owner_peer.sys") && !strcmp(d->device_name, PEER_DEVICE)) {
			out->b_id = d->driver_id;
			out->b_count = d->alloc_count;
		}
	}
	return 1;
}

static int owner_control(int fd, struct gb_device_ioctl *req, uint32_t code, const char *expected)
{
	char reply[32] = { 0 };
	const char *device = code == CHECK_OWNER ? PEER_DEVICE : DEVICE;
	size_t bytes = strlen(expected) + 1;

	*req = (struct gb_device_ioctl){
		.ioctl_code = code, .out_ptr = (uintptr_t)reply, .out_len = sizeof(reply),
		.reserved = GB_IRP_OP_IOCTL,
	};
	snprintf(req->device_name, sizeof(req->device_name), "%s", device);
	return !ioctl(fd, GLASSBONE_IOC_DEVICE_IOCTL, req) && !req->nt_status &&
	       req->bytes_returned == bytes && bytes <= sizeof(reply) && !memcmp(reply, expected, bytes);
}

/* Contained within the test task so the read and APC share a real ETHREAD. */
static int check_ownership(int fd)
{
	struct gb_device_ioctl req = { 0 };
	struct ownership before, after;
	int held = 0, queued = 0, rc = 1;

	CHECK(owner_counts(fd, &before));
	CHECK(before.a_id && before.b_id && before.a_id != before.b_id);
	CHECK(owner_control(fd, &req, RUN_OWNER, "PASS nested"));
	CHECK(owner_counts(fd, &after));
	CHECK(before.a_id == after.a_id && before.b_id == after.b_id);
	printf("pool deltas caller=%u peer=%u\n", after.a_count - before.a_count,
	       after.b_count - before.b_count);
	CHECK(after.a_count == before.a_count + 1 && after.b_count == before.b_count + 3);
	CHECK(owner_control(fd, &req, HOLD_INPUT, "PASS read queued"));
	held = 1;
	CHECK(owner_control(fd, &req, CANCEL_INPUT, "PASS APC queued"));
	held = 0;
	queued = 1;
	CHECK(owner_control(fd, &req, DRAIN_INPUT, "PASS APC"));
	queued = 0;
	rc = 0;
out:
	if (held && owner_control(fd, &req, CANCEL_INPUT, "PASS APC queued"))
		queued = 1;
	if (queued)
		(void)owner_control(fd, &req, DRAIN_INPUT, "PASS APC");
	if (!rc)
		puts("PASS driver ownership");
	return rc;
}

int main(int argc, char **argv)
{
	struct gb_device_ioctl req = { 0 };
	unsigned char *guarded = mmap(NULL, GUARDED, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0), expected[GUARDED];
	char reply[32] = { 0 };
	uint64_t cookie = 0, mismatch, answer[2] = { 0, ANSWER_GUARD };
	uint32_t id = 0, closed;
	int fd, other = -1, copy, held = 0, rc = 1, result;

	fd = open("/dev/glassbone", O_RDWR | O_CLOEXEC);
	if (fd < 0) {
		perror("/dev/glassbone");
		return 1;
	}
	if (argc == 2 && !strcmp(argv[1], "--ownership")) {
		rc = check_ownership(fd);
		close(fd);
		return rc;
	}
	if (argc == 2 && !strcmp(argv[1], "--check-peer")) {
		struct ownership state;

		CHECK(owner_counts(fd, &state) && !state.a_id && state.b_id);
		CHECK(owner_control(fd, &req, CHECK_OWNER, "PASS peer handle"));
		close(fd);
		puts("PASS peer handle");
		return 0;
	}
	CHECK(argc == 1 && guarded != MAP_FAILED);
	other = open("/dev/glassbone", O_RDWR | O_CLOEXEC);
	CHECK(other >= 0);
	CHECK(getrandom(&cookie, sizeof(cookie), 0) == (ssize_t)sizeof(cookie) && cookie);
	CHECK(call(fd, &req, GB_IRP_OP_CREATE, 0, 0, NULL, NULL, 0) == 0 && !req.nt_status);
	id = req.bytes_returned;
	CHECK(id && id <= (UINT32_MAX >> GB_IRP_FILE_ID_SHIFT));
	/* The driver's fast path reads and writes our own buffers. */
	CHECK(!call(fd, &req, GB_IRP_OP_IOCTL, id, FAST_ECHO, &cookie, answer, sizeof(answer)));
	CHECK(!req.nt_status && req.bytes_returned == 1);
	CHECK(answer[0] == ~cookie && answer[1] == ANSWER_GUARD);
	CHECK(!call(fd, &req, GB_IRP_OP_IOCTL, id, FAST_ECHO, NULL, answer, sizeof(answer)));
	CHECK((uint32_t)req.nt_status == BAD_PARAMETER && !req.bytes_returned);
	/* A fresh open by the very same task must not acquire the original ID. */
	CHECK(!call(other, &req, GB_IRP_OP_IOCTL, id, RUN_IO, NULL, reply, sizeof(reply)));
	CHECK((uint32_t)req.nt_status == INVALID_HANDLE && !req.bytes_returned);
	CHECK(!call(other, &req, GB_IRP_OP_CLOSE, id, 0, NULL, NULL, 0));
	CHECK((uint32_t)req.nt_status == INVALID_HANDLE && !req.bytes_returned);
	copy = dup(fd);
	CHECK(copy >= 0);
	close(fd);
	fd = copy;
	CHECK(inherit_probe(fd, id));
	memset(guarded, GUARD, GUARDED);
	memset(expected, GUARD, GUARDED);
	held = 1;
	CHECK(leaves(fd, GB_IRP_OP_IOCTL, id, HOLD_CLEANUP, &cookie, guarded, GUARDED));
	CHECK(!memcmp(guarded, expected, GUARDED));
	closed = id;
	/* Explicit CLEANUP and CLOSE must produce only one CLEANUP. RELEASE_FILE
	 * checks that CLOSE waits for the IRP and the independent File reference.
	 */
	CHECK(leaves(fd, GB_IRP_OP_CLEANUP, id, 0, NULL, NULL, 0));
	CHECK(!call(fd, &req, GB_IRP_OP_IOCTL, id, RUN_IO, NULL, reply, sizeof(reply)));
	CHECK((uint32_t)req.nt_status == INVALID_HANDLE && !req.bytes_returned);
	CHECK(!call(fd, &req, GB_IRP_OP_CLEANUP, id, 0, NULL, NULL, 0));
	CHECK((uint32_t)req.nt_status == INVALID_HANDLE && !req.bytes_returned);
	result = call(fd, &req, GB_IRP_OP_CLOSE, id, 0, NULL, NULL, 0);
	if (!result)
		id = 0;
	CHECK(!result && !req.nt_status);
	CHECK(!call(fd, &req, GB_IRP_OP_IOCTL, closed, RELEASE_FILE, &cookie, reply, sizeof(reply)));
	CHECK((uint32_t)req.nt_status == INVALID_HANDLE && !req.bytes_returned);
	mismatch = cookie ^ (cookie == 1 ? 2 : 1);
	CHECK(!call(fd, &req, GB_IRP_OP_IOCTL, 0, RELEASE_FILE, &mismatch, reply, sizeof(reply)));
	CHECK((uint32_t)req.nt_status == ACCESS_DENIED && !req.bytes_returned);
	CHECK(!call(fd, &req, GB_IRP_OP_IOCTL, 0, RELEASE_FILE, &cookie, reply, sizeof(reply)));
	held = 0;
	CHECK(!req.nt_status && req.bytes_returned == sizeof("PASS file IO"));
	CHECK(!memcmp(reply, "PASS file IO", sizeof("PASS file IO")));
	CHECK(!memcmp(guarded, expected, GUARDED));
	/* Repeat without an explicit file-ID close. Final descriptor release
	 * must send exactly one cleanup before the pending IRP is completed.
	 */
	CHECK(!call(fd, &req, GB_IRP_OP_CREATE, 0, 0, NULL, NULL, 0) && !req.nt_status);
	id = req.bytes_returned;
	CHECK(id && id <= (UINT32_MAX >> GB_IRP_FILE_ID_SHIFT));
	held = 1;
	CHECK(leaves(fd, GB_IRP_OP_IOCTL, id, HOLD_FILE, &cookie, guarded, GUARDED));
	result = close(fd);
	fd = other;
	other = -1;
	id = 0;
	CHECK(!result);
	CHECK(!call(fd, &req, GB_IRP_OP_IOCTL, 0, RELEASE_FILE, &cookie, reply, sizeof(reply)));
	held = 0;
	CHECK(!req.nt_status && req.bytes_returned == sizeof("PASS file IO"));
	CHECK(!memcmp(reply, "PASS file IO", sizeof("PASS file IO")));
	CHECK(!memcmp(guarded, expected, GUARDED));
	rc = 0;
out:
	if (held)
		(void)call(fd, &req, GB_IRP_OP_IOCTL, 0, RELEASE_FILE, &cookie, reply, sizeof(reply));
	if (id && id <= (UINT32_MAX >> GB_IRP_FILE_ID_SHIFT))
		(void)call(fd, &req, GB_IRP_OP_CLOSE, id, 0, NULL, NULL, 0);
	if (other >= 0)
		close(other);
	close(fd);
	if (!rc)
		puts("PASS abandoned file IO");
	return rc;
}
