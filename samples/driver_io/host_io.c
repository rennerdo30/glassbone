// SPDX-License-Identifier: GPL-2.0-only
/*
 * cc -std=gnu11 -O2 -Wall -Wextra -Werror -Iinclude samples/driver_io/host_io.c -o /tmp/driver_io_host
 * With the opt-in driver_io.sys already loaded, run timeout 12s /tmp/driver_io_host.
 * SIGALRM interrupts this process's own ioctl. The outer timeout stays in force.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/random.h>
#include <unistd.h>
#include "glassbone_uapi.h"

#define DEVICE "\\Device\\GlassboneDriverIo"
#define HOLD_FILE    0x00222024U
#define RELEASE_FILE 0x00222028U
#define INVALID_HANDLE 0xc0000008U
#define ACCESS_DENIED  0xc0000022U
#define CANCELLED      0xc0000120U
#define GUARD          0xa7
#define CHECK(expr) do { if (!(expr)) { \
	fprintf(stderr, "FAIL host_io line=%d status=0x%08x bytes=%u errno=%d\n", \
		__LINE__, (uint32_t)req.nt_status, req.bytes_returned, errno); \
	goto out; \
} } while (0)

static volatile sig_atomic_t interrupted;

static void interrupt_wait(int signo)
{
	(void)signo;
	interrupted = 1;
}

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

int main(void)
{
	struct sigaction action = { .sa_handler = interrupt_wait };
	struct gb_device_ioctl req = { 0 };
	unsigned char guarded[32], expected[32];
	char reply[32] = { 0 };
	uint64_t cookie = 0, mismatch;
	uint32_t id = 0, closed;
	int fd, held = 0, rc = 1, result;

	fd = open("/dev/glassbone", O_RDWR | O_CLOEXEC);
	if (fd < 0) {
		perror("/dev/glassbone");
		return 1;
	}
	sigemptyset(&action.sa_mask);
	CHECK(sigaction(SIGALRM, &action, NULL) == 0);
	CHECK(getrandom(&cookie, sizeof(cookie), 0) == (ssize_t)sizeof(cookie) && cookie);
	CHECK(call(fd, &req, GB_IRP_OP_CREATE, 0, 0, NULL, NULL, 0) == 0 && !req.nt_status);
	id = req.bytes_returned;
	CHECK(id && id <= (UINT32_MAX >> GB_IRP_FILE_ID_SHIFT));
	memset(guarded, GUARD, sizeof(guarded));
	memset(expected, GUARD, sizeof(expected));
	held = 1;
	alarm(1);
	result = call(fd, &req, GB_IRP_OP_IOCTL, id, HOLD_FILE, &cookie, guarded, sizeof(guarded));
	alarm(0);
	CHECK(!result && interrupted && (uint32_t)req.nt_status == CANCELLED && !req.bytes_returned);
	CHECK(!memcmp(guarded, expected, sizeof(guarded)));
	closed = id;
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
	CHECK(!memcmp(guarded, expected, sizeof(guarded)));
	rc = 0;
out:
	alarm(0);
	if (held)
		(void)call(fd, &req, GB_IRP_OP_IOCTL, 0, RELEASE_FILE, &cookie, reply, sizeof(reply));
	if (id && id <= (UINT32_MAX >> GB_IRP_FILE_ID_SHIFT))
		(void)call(fd, &req, GB_IRP_OP_CLOSE, id, 0, NULL, NULL, 0);
	close(fd);
	if (!rc)
		puts("PASS interrupted file IO");
	return rc;
}
