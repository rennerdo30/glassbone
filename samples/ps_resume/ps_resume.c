// SPDX-License-Identifier: GPL-2.0-only
/* Initial thread creation barrier. Run before starting any Windows drivers.
 * cc -O2 -Wall -Wextra -Iinclude samples/ps_resume/ps_resume.c -o ps_resume
 */
#include <fcntl.h>
#include <linux/types.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include "glassbone_uapi.h"

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x); exit(1); } } while (0)
#define MISMATCH ((int32_t)0xc0000004)
#define FAULT ((int32_t)0xc0000005)
#define INVALID ((int32_t)0xc0000008)
#define DENIED ((int32_t)0xc0000022)
#define LIMIT ((int32_t)0xc000004a)
#define EXITED ((int32_t)0xc000004b)
#define UNSUPPORTED ((int32_t)0xc00000bb)
#define SUSPEND_RESUME 0x2
#define QUERY 0x40
#define LIMITED_QUERY 0x800
#define RESUME 0x1000
#define SYNCHRONIZE 0x100000

static int fd;

static uint32_t cid(pid_t pid)
{
	return (uint32_t)pid << 2;
}

static int32_t service(const char *name, uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e)
{
	struct gb_service_lookup lk = { 0 };
	struct gb_service_call call = { .args = {a, b, c, d, e} };

	snprintf(lk.name, sizeof(lk.name), "%s", name);
	CHECK(ioctl(fd, GLASSBONE_IOC_SERVICE_LOOKUP, &lk) == 0 && lk.service >= 0);
	call.service = (uint32_t)lk.service;
	CHECK(ioctl(fd, GLASSBONE_IOC_SERVICE_CALL, &call) == 0);
	return call.nt_status;
}

static uint64_t open_target(pid_t pid, int thread, uint32_t access)
{
	uint64_t id[2] = {cid(pid), thread ? cid(pid) : 0}, h = 0;

	CHECK(service(thread ? "NtOpenThread" : "NtOpenProcess", (uintptr_t)&h, access,
		      0, (uintptr_t)id, 0) == 0 && h);
	return h;
}

static uint64_t duplicate(uint64_t h, pid_t target, uint32_t access, int32_t expected)
{
	uint64_t out = 0, proc = target ? open_target(target, 0, 0x40) : UINT64_MAX;
	struct gb_service_lookup lk = { .name = "NtDuplicateObject" };
	struct gb_service_call call = { .args = {
		UINT64_MAX, h, proc, (uintptr_t)&out, access, 0,
		access ? 0 : 2 /* DUPLICATE_SAME_ACCESS */
	} };

	CHECK(ioctl(fd, GLASSBONE_IOC_SERVICE_LOOKUP, &lk) == 0 && lk.service >= 0);
	call.service = (uint32_t)lk.service;
	CHECK(ioctl(fd, GLASSBONE_IOC_SERVICE_CALL, &call) == 0 && call.nt_status == expected);
	if (target) {
		struct gb_handle_op close_op = { .op = GB_HANDLE_OP_CLOSE, .handle = proc };

		CHECK(ioctl(fd, GLASSBONE_IOC_HANDLE, &close_op) == 0 && close_op.nt_status == 0);
	}
	return out;
}

static void drop(uint64_t h)
{
	struct gb_handle_op op = { .op = GB_HANDLE_OP_CLOSE, .handle = h };

	CHECK(ioctl(fd, GLASSBONE_IOC_HANDLE, &op) == 0 && op.nt_status == 0);
}

static int32_t change(uint64_t h, int suspend, uint32_t *old)
{
	return service(suspend ? "NtSuspendThread" : "NtResumeThread", h, (uintptr_t)old, 0, 0, 0);
}

static int32_t query(uint64_t h, uint32_t *count, uint32_t len, uint32_t *required)
{
	return service("NtQueryInformationThread", h, 35, (uintptr_t)count, len, (uintptr_t)required);
}

static uint32_t count_of(uint64_t h)
{
	uint32_t count = UINT32_MAX, len = 0;

	CHECK(query(h, &count, 4, &len) == 0 && len == 4);
	return count;
}

static pid_t fork_peer(int *channel)
{
	pid_t pid, parent = getpid();
	int pair[2];

	CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair) == 0);
	pid = fork();
	CHECK(pid >= 0);
	if (pid) {
		printf("parent=%d child=%d\n", parent, pid);
		close(pair[1]);
		*channel = pair[0];
	} else {
		CHECK(prctl(PR_SET_PDEATHSIG, SIGKILL) == 0 && getppid() == parent);
		alarm(8);
		close(pair[0]);
		*channel = pair[1];
		close(fd);
		fd = open(GLASSBONE_DEVICE_PATH, O_RDWR | O_CLOEXEC);
		CHECK(fd >= 0);
	}
	return pid;
}

static void reap(pid_t pid, int channel, int terminated)
{
	int status;

	CHECK(waitpid(pid, &status, 0) == pid);
	if (terminated)
		CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
	else
		CHECK(WIFEXITED(status) && !WEXITSTATUS(status));
	close(channel);
}

static pid_t start_child(int *channel, uint64_t *thread)
{
	pid_t pid = fork_peer(channel);

	if (!pid) {
		uint32_t sid;
		struct gb_register_process req = {
			.image_base = (uintptr_t)start_child,
			.image_size = 4096,
			.image_path = "\\Device\\HarddiskVolume1\\test\\ps_resume.exe",
		};
		char msg;

		CHECK(read(*channel, &msg, 1) == 1 && msg == 'a');
		CHECK(service("NtQueryInformationProcess", UINT64_MAX, 24, (uintptr_t)&sid, 4, 0) == 0);
		req.peb_addr = (uintptr_t)&req;
		req.flags = GB_PROC_FLAG_HAS_SESSION | GB_PROC_FLAG_START_SUSPENDED |
			    (sid << GB_PROC_SESSION_SHIFT);
		CHECK(ioctl(fd, GLASSBONE_IOC_REGISTER_PROCESS, &req) == 0);
		CHECK(write(*channel, "r", 1) == 1);
		CHECK(read(*channel, &msg, 1) == 1 && msg == 'q');
		close(fd);
		_exit(0);
	}
	/* Open before registration. A positive count is the publication signal. */
	*thread = open_target(pid, 1, SUSPEND_RESUME | QUERY);
	CHECK(count_of(*thread) == 0);
	CHECK(change(*thread, 1, NULL) == UNSUPPORTED);
	CHECK(write(*channel, "a", 1) == 1);
	for (int i = 0; i < 1000; i++) {
		struct pollfd p = { .fd = *channel, .events = POLLIN };

		if (count_of(*thread) == 1)
			return pid;
		CHECK(poll(&p, 1, 1) == 0);
	}
	CHECK(0 && "child did not publish the suspended state");
	return -1;
}

/* Let two different process handle tables compete for the final decrement. */
static void race_resume(uint64_t thread, uint64_t local)
{
	int channel;
	pid_t peer = fork_peer(&channel);
	uint64_t remote;
	uint32_t a = UINT32_MAX, b = UINT32_MAX;

	if (!peer) {
		CHECK(read(channel, &remote, sizeof(remote)) == sizeof(remote));
		CHECK(change(remote, 0, &b) == 0);
		CHECK(write(channel, &b, sizeof(b)) == sizeof(b));
		drop(remote);
		close(fd);
		_exit(0);
	}
	remote = duplicate(thread, peer, RESUME, 0);
	CHECK(write(channel, &remote, sizeof(remote)) == sizeof(remote));
	CHECK(change(local, 0, &a) == 0);
	CHECK(read(channel, &b, sizeof(b)) == sizeof(b));
	CHECK((a == 1 && b == 0) || (a == 0 && b == 1));
	reap(peer, channel, 0);
}

int main(void)
{
	uint64_t original, thread, query_only, resume_only, control, zero, proc;
	uint32_t old = 99, len = 0;
	int channel;
	pid_t child;
	char msg;

	setbuf(stdout, NULL);
	alarm(15);
	fd = open(GLASSBONE_DEVICE_PATH, O_RDWR | O_CLOEXEC);
	CHECK(fd >= 0);
	child = start_child(&channel, &original);
	thread = duplicate(original, 0, 0, 0);
	query_only = duplicate(original, 0, LIMITED_QUERY, 0);
	resume_only = duplicate(original, 0, RESUME, 0);
	control = duplicate(original, 0, SUSPEND_RESUME, 0);
	zero = duplicate(original, 0, SYNCHRONIZE, 0); /* no right to the thread itself */
	drop(original);
	CHECK(change(original, 0, NULL) == INVALID);
	CHECK(change(thread | 0xffffffff80000000ULL, 0, NULL) == INVALID);
	CHECK(count_of(thread) == 1 && count_of(query_only) == 1);
	CHECK(query(thread, &old, 3, &len) == MISMATCH && len == 0 && old == 99); /* the right size is not told */
	CHECK(query(control, &old, 4, NULL) == DENIED && old == 99);
	CHECK(query(zero, &old, 4, NULL) == DENIED);
	CHECK(change(zero, 0, NULL) == DENIED);
	CHECK(change(query_only, 0, &old) == DENIED && old == 99);
	CHECK(change(resume_only, 1, NULL) == DENIED);
	CHECK(change(thread, 0, (uint32_t *)1) == FAULT);
	CHECK(change(thread, 1, (uint32_t *)1) == FAULT);
	CHECK(count_of(thread) == 1);
	puts("PASS registration, duplicate rights, stale handles and failed outputs preserve suspension");

	for (uint32_t i = 1; i < 127; i++)
		CHECK(change(control, 1, &old) == 0 && old == i);
	CHECK(change(thread, 1, NULL) == LIMIT && count_of(thread) == 127);
	for (uint32_t i = 127; i > 1; i--)
		CHECK(change(resume_only, 0, &old) == 0 && old == i);
	CHECK(count_of(thread) == 1);
	CHECK(poll(&(struct pollfd){ .fd = channel, .events = POLLIN }, 1, 0) == 0);
	puts("PASS nested suspension, maximum count, previous counts and blocked registration");

	race_resume(thread, resume_only);
	CHECK(read(channel, &msg, 1) == 1 && msg == 'r');
	CHECK(count_of(thread) == 0 && change(thread, 0, NULL) == 0);
	CHECK(change(thread, 1, NULL) == UNSUPPORTED);
	CHECK(write(channel, "q", 1) == 1);
	reap(child, channel, 0);
	CHECK(change(thread, 1, &old) == EXITED);
	CHECK(change(thread, 0, &old) == 0 && old == 0); /* as Windows 11 says */
	CHECK(query(thread, &old, 4, NULL) == EXITED);
	drop(thread);
	drop(query_only);
	drop(resume_only);
	drop(control);
	drop(zero);
	puts("PASS independent caller tables release once, running suspension rejected, exit observed");

	child = start_child(&channel, &thread);
	proc = open_target(child, 0, 1);
	CHECK(service("NtSetInformationProcess", proc, 9, 0, 16, 0) == DENIED);
	CHECK(service("NtTerminateProcess", proc, 1, 0, 0, 0) == 0);
	reap(child, channel, 1);
	CHECK(change(thread, 0, NULL) == 0 && change(thread, 1, NULL) == EXITED);
	drop(proc);
	drop(thread);
	close(fd);
	puts("PASS fatal termination releases a blocked registration without executing the child");
	return 0;
}
