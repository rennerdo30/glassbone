// SPDX-License-Identifier: GPL-2.0-only
/*
 * cc -O2 -Wall -Wextra -Werror -pthread -I../../include ps_terminate.c -o ps_terminate
 * All targets are created here. No externally supplied PIDs or handles.
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include <linux/types.h>
#include "glassbone_uapi.h"

#define CURRENT_PROCESS UINT64_MAX
#define CURRENT_THREAD (UINT64_MAX - 1)
#define ALL_ACCESS 0x1fffffu
#define STATUS_TIMEOUT 0x102
#define STATUS_PENDING 0x103u
#define STATUS_KERNEL_APC 0x100
#define INVALID_HANDLE ((int32_t)0xc0000008)
#define ACCESS_DENIED ((int32_t)0xc0000022)
#define TYPE_MISMATCH ((int32_t)0xc0000024)
#define CANT_TERMINATE_SELF ((int32_t)0xc00000db)
#define PROCESS_TERMINATING ((int32_t)0xc000010a)
#define THREAD_TERMINATING ((int32_t)0xc000004b)
#define OBJECT_TYPES_INFORMATION 3
#define ALL_HANDLES_INFORMATION 64
#define VIRTUALIZATION_SETTING 48
#define VIRTUALIZATION_ALLOWED 23
#define VIRTUALIZATION_ENABLED 24
#define LPC_CLIENT_DIED 6
#define MOST_HANDLES 200000
#define STEP_US 1000
#define STEPS 2000

enum mode { RUNDOWN, RUNDOWN_PENDING, PSEUDO, REAL, LAST_PSEUDO, LAST_REAL, REMOTE };
#define PAGE_READONLY 0x02U
#define PAGE_READWRITE 0x04U
#define MARK 4711U

static int fd;
static sigset_t drain;
static pthread_barrier_t ready, release;
static _Thread_local uint8_t teb[2 * 4096];

#define CHECK(expr) do { \
	if (!(expr)) { \
		fprintf(stderr, "FAIL ps_terminate pid %ld line %d: %s\n", \
			(long)getpid(), __LINE__, #expr); \
		_exit(1); \
	} \
} while (0)

static int32_t invoke(const char *name, struct gb_service_call *r)
{
	struct gb_service_lookup lookup = { 0 };

	snprintf(lookup.name, sizeof(lookup.name), "%s", name);
	CHECK(ioctl(fd, GLASSBONE_IOC_SERVICE_LOOKUP, &lookup) == 0 && lookup.service >= 0);
	r->service = lookup.service;
	CHECK(ioctl(fd, GLASSBONE_IOC_SERVICE_CALL, r) == 0);
	return r->nt_status;
}

#define CALL(name, ...) invoke(name, &(struct gb_service_call){ .args = { __VA_ARGS__ } })

static int32_t op(uint32_t kind, uint64_t handle)
{
	struct gb_handle_op request = { .op = kind, .handle = handle };

	CHECK(ioctl(fd, GLASSBONE_IOC_HANDLE, &request) == 0);
	return request.nt_status;
}

static void terminate(int thread, uint64_t h, uint32_t code, int32_t expected,
		      unsigned int action, uint32_t effective)
{
	struct gb_service_call r = { .args = { h, code, UINT64_MAX, UINT64_MAX } };
	int32_t st = invoke(thread ? "NtTerminateThread" : "NtTerminateProcess", &r);

	if (st != expected || r.args[GB_TERMINATE_ACTION_INDEX] != action ||
	    r.args[GB_TERMINATE_STATUS_INDEX] != effective) {
		fprintf(stderr, "%s handle %#llx status %#x action %llu code %#llx\n",
			thread ? "thread" : "process", (unsigned long long)h, (unsigned int)st,
			(unsigned long long)r.args[GB_TERMINATE_ACTION_INDEX],
			(unsigned long long)r.args[GB_TERMINATE_STATUS_INDEX]);
		CHECK(0);
	}
}

static uint64_t open_object(pid_t pid, pid_t tid, uint32_t access)
{
	uint64_t id[2] = { (uint64_t)pid << 2, (uint64_t)tid << 2 };
	uint64_t h = 0;

	CHECK(pid > 1 && tid >= 0);
	CHECK(CALL(tid ? "NtOpenThread" : "NtOpenProcess",
		   (uintptr_t)&h, access, 0, (uintptr_t)id) == 0 && h);
	return h;
}

static uint32_t query(int thread, uint64_t h)
{
	uint64_t basic[6] = { 0 };

	CHECK(CALL(thread ? "NtQueryInformationThread" : "NtQueryInformationProcess",
		   h, 0, (uintptr_t)basic, sizeof(basic), 0) == 0);
	return (uint32_t)basic[0];
}

static void check_wait(uint64_t h, int32_t expected)
{
	int64_t timeout = expected == STATUS_TIMEOUT ? 0 : -20000000LL;

	CHECK(CALL("NtWaitForSingleObject", h, 0, (uintptr_t)&timeout) == expected);
}

static void *peer(void *arg)
{
	int registered = arg != NULL;
	static uint64_t frame_of_peer;
	sigset_t pending;

	if (registered) {
		CHECK(op(GB_HANDLE_OP_REGISTER_THREAD, (uintptr_t)teb) == 0);
		CHECK(op(GB_HANDLE_OP_REGISTER_FRAME, (uintptr_t)&frame_of_peer) == 0);
	} else {
		CHECK(query(1, CURRENT_THREAD) == STATUS_PENDING); /* a Ps object alone is insufficient */
	}
	pthread_barrier_wait(&ready);
	if (registered) {
		int64_t for_ever = INT64_MIN;
		int32_t st;

		/* Its wait in the kernel ends, and the kernel says why. */
		st = CALL("NtDelayExecution", 0, (uintptr_t)&for_ever);
		CHECK(st == STATUS_KERNEL_APC);
		CHECK(op(GB_HANDLE_OP_PAUSE, 0) == THREAD_TERMINATING);
		CHECK(op(GB_HANDLE_OP_WAIT_RUNDOWN, 0) == ACCESS_DENIED);
		terminate(0, 0, 0x888, PROCESS_TERMINATING, GB_TERMINATE_RETURN, 0);
	}
	pthread_barrier_wait(&release);
	if (!registered) {
		CHECK(sigpending(&pending) == 0 && !sigismember(&pending, GB_PAUSE_SIGNAL));
		CHECK(op(GB_HANDLE_OP_REGISTER_THREAD, (uintptr_t)teb) == PROCESS_TERMINATING);
	}
	return NULL;
}

/* After NtTerminateProcess without a handle the last thread cleans up: ntdll.dll changes the rights of its pages, for example. */
static void still_works(uint64_t page)
{
	uint64_t base = page, bytes = 4096;
	uint32_t old = 0, value = 0;

	CHECK(CALL("NtProtectVirtualMemory", CURRENT_PROCESS, (uintptr_t)&base, (uintptr_t)&bytes, PAGE_READONLY, (uintptr_t)&old) == 0);
	CHECK(old == PAGE_READWRITE);
	CHECK(CALL("NtReadVirtualMemory", CURRENT_PROCESS, page, (uintptr_t)&value, sizeof(value), 0) == 0 && value == MARK);
	base = 0;
	bytes = 4096;
	CHECK(CALL("NtAllocateVirtualMemory", CURRENT_PROCESS, (uintptr_t)&base, 0, (uintptr_t)&bytes, 0x3000, PAGE_READWRITE) == 0);
}

static uint64_t marked_page(void)
{
	uint64_t base = 0, bytes = 4096;

	CHECK(CALL("NtAllocateVirtualMemory", CURRENT_PROCESS, (uintptr_t)&base, 0, (uintptr_t)&bytes, 0x3000, PAGE_READWRITE) == 0);
	*(uint32_t *)(uintptr_t)base = MARK;
	return base;
}

static void rundown(uint64_t self, uint32_t code)
{
	const uint64_t page = marked_page();
	pthread_t worker, helper;
	sigset_t pending;

	CHECK(pthread_barrier_init(&ready, NULL, 3) == 0);
	CHECK(pthread_barrier_init(&release, NULL, 3) == 0);
	CHECK(pthread_create(&worker, NULL, peer, &self) == 0);
	CHECK(pthread_create(&helper, NULL, peer, NULL) == 0);
	pthread_barrier_wait(&ready);
	terminate(0, 0, code, 0, GB_TERMINATE_DRAIN_PEERS, code);
	CHECK(query(0, self) == code);
	check_wait(self, STATUS_TIMEOUT);
	CHECK(sigpending(&pending) == 0 && !sigismember(&pending, GB_PAUSE_SIGNAL));
	pthread_barrier_wait(&release);
	CHECK(op(GB_HANDLE_OP_WAIT_RUNDOWN, 0) == 0);
	CHECK(pthread_join(worker, NULL) == 0 && pthread_join(helper, NULL) == 0);
	pthread_barrier_destroy(&ready);
	pthread_barrier_destroy(&release);
	check_wait(self, STATUS_TIMEOUT);
	still_works(page);
	terminate(0, 0, 0xbad, 0, GB_TERMINATE_EXIT_GROUP, code);
}

static void *leave_early(void *out)
{
	CHECK(op(GB_HANDLE_OP_REGISTER_THREAD, (uintptr_t)teb) == 0);
	*(uint64_t *)out = open_object(getpid(), (pid_t)syscall(SYS_gettid), ALL_ACCESS);
	terminate(1, 0, STATUS_PENDING, 0, GB_TERMINATE_EXIT_THREAD, STATUS_PENDING);
	terminate(1, CURRENT_THREAD, 9, THREAD_TERMINATING, GB_TERMINATE_RETURN, 0);
	return NULL;
}

static void child(int sock, enum mode mode, uint32_t code)
{
	char b = 0;
	uint64_t proc, thread, limited;

	alarm(7);
	terminate(0, CURRENT_PROCESS, 1, ACCESS_DENIED, GB_TERMINATE_RETURN, 0);
	CHECK(op(GB_HANDLE_OP_REGISTER_THREAD, (uintptr_t)teb) == 0);
	CHECK(op(GB_HANDLE_OP_REGISTER_THREAD, (uintptr_t)teb) == 0);
	CHECK(op(GB_HANDLE_OP_WAIT_RUNDOWN, 0) == ACCESS_DENIED);
	proc = open_object(getpid(), 0, ALL_ACCESS);
	thread = open_object(getpid(), getpid(), ALL_ACCESS);
	limited = open_object(getpid(), 0, 0x400);
	terminate(0, limited, 1, ACCESS_DENIED, GB_TERMINATE_RETURN, 0);
	CHECK(op(GB_HANDLE_OP_CLOSE, limited) == 0);
	terminate(0, limited, 1, INVALID_HANDLE, GB_TERMINATE_RETURN, 0);
	limited = open_object(getpid(), getpid(), 0x40);
	terminate(1, limited, 1, ACCESS_DENIED, GB_TERMINATE_RETURN, 0);
	terminate(0, thread, 1, TYPE_MISMATCH, GB_TERMINATE_RETURN, 0);
	terminate(1, proc, 1, TYPE_MISMATCH, GB_TERMINATE_RETURN, 0);
	terminate(1, 0, 1, CANT_TERMINATE_SELF, GB_TERMINATE_RETURN, 0);
	CHECK(query(0, proc) == STATUS_PENDING && query(1, thread) == STATUS_PENDING);
	CHECK(write(sock, &b, 1) == 1 && read(sock, &b, 1) == 1);
	switch (mode) {
	case RUNDOWN:
	case RUNDOWN_PENDING:
		rundown(proc, code);
		break;
	case PSEUDO:
	case REAL:
		terminate(0, mode == REAL ? proc : CURRENT_PROCESS, code, 0,
			  GB_TERMINATE_EXIT_GROUP, code);
		break;
	case LAST_PSEUDO:
	case LAST_REAL: {
		pthread_t worker;
		uint64_t retained = 0;

		CHECK(pthread_create(&worker, NULL, leave_early, &retained) == 0);
		CHECK(pthread_join(worker, NULL) == 0);
		check_wait(retained, 0);
		CHECK(query(1, retained) == STATUS_PENDING);
		terminate(1, retained, 12, THREAD_TERMINATING, GB_TERMINATE_RETURN, 0);
		terminate(1, 0, 1, CANT_TERMINATE_SELF, GB_TERMINATE_RETURN, 0);
		terminate(1, mode == LAST_REAL ? thread : CURRENT_THREAD, code, 0,
			  GB_TERMINATE_EXIT_GROUP, code);
		break;
	}
	case REMOTE:
		CHECK(0); /* Only the parent's retained handle may end this case. */
	}
	terminate(0, CURRENT_PROCESS, 0xbad, PROCESS_TERMINATING, GB_TERMINATE_RETURN, 0);
	_exit(0); /* The NT exit status must survive a different host exit code. */
}

static void run(enum mode mode, uint32_t code)
{
	int pair[2], status;
	uint64_t proc, thread;
	char b = 0;
	pid_t pid;

	CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
	pid = fork();
	CHECK(pid >= 0);
	if (!pid) {
		close(pair[0]);
		child(pair[1], mode, code);
	}
	close(pair[1]);
	CHECK(read(pair[0], &b, 1) == 1);
	proc = open_object(pid, 0, ALL_ACCESS);
	thread = open_object(pid, pid, ALL_ACCESS);
	check_wait(proc, STATUS_TIMEOUT);
	if (mode == REMOTE)
		terminate(0, proc, code, 0, GB_TERMINATE_RETURN, 0);
	else
		CHECK(write(pair[0], &b, 1) == 1);
	CHECK(waitpid(pid, &status, 0) == pid);
	if (mode == REMOTE)
		CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
	else
		CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	check_wait(proc, 0);
	check_wait(thread, 0);
	terminate(0, proc, 0xbad, PROCESS_TERMINATING, GB_TERMINATE_RETURN, 0);
	CHECK(query(0, proc) == code && query(1, thread) == code);
	CHECK(op(GB_HANDLE_OP_CLOSE, proc) == 0 && op(GB_HANDLE_OP_CLOSE, thread) == 0);
	close(pair[0]);
}

/* A program that hangs while it cleans up can be looked at and ended. The last status counts. */
static void end_while_cleaning_up(int by_itself)
{
	int pair[2], status;
	uint64_t proc, page = 0;
	uint32_t value = 0;
	pid_t pid;

	CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
	pid = fork();
	CHECK(pid >= 0);
	if (!pid) {
		alarm(7);
		CHECK(op(GB_HANDLE_OP_REGISTER_THREAD, (uintptr_t)teb) == 0);
		page = marked_page();
		terminate(0, 0, 0x11, 0, GB_TERMINATE_DRAIN_PEERS, 0x11);
		CHECK(write(pair[1], &page, sizeof(page)) == sizeof(page));
		if (!by_itself)
			pause();
		CHECK(read(pair[1], &value, 1) == 1);
		terminate(0, CURRENT_PROCESS, 0x22, 0, GB_TERMINATE_EXIT_GROUP, 0x22);
		_exit(0);
	}
	CHECK(read(pair[0], &page, sizeof(page)) == sizeof(page));
	proc = open_object(pid, 0, ALL_ACCESS);
	CHECK(query(0, proc) == 0x11);
	check_wait(proc, STATUS_TIMEOUT);
	CHECK(CALL("NtReadVirtualMemory", proc, page, (uintptr_t)&value, sizeof(value), 0) == 0 && value == MARK);
	if (by_itself)
		CHECK(write(pair[0], &value, 1) == 1);
	else
		terminate(0, proc, 0x22, 0, GB_TERMINATE_RETURN, 0);
	CHECK(waitpid(pid, &status, 0) == pid && WIFSIGNALED(status) == !by_itself);
	check_wait(proc, 0);
	CHECK(query(0, proc) == 0x22);
	CHECK(op(GB_HANDLE_OP_CLOSE, proc) == 0);
	close(pair[0]);
	close(pair[1]);
}

/* ---- Ends that nobody announces ---- */

static uint32_t handles_of(pid_t pid)
{
	struct entry { uint64_t object, process, handle; uint32_t access; uint16_t trace, type; uint32_t attributes, reserved; };
	const uint32_t bytes = 2 * sizeof(uint64_t) + MOST_HANDLES * sizeof(struct entry);
	uint64_t *list = malloc(bytes);
	const struct entry *e = (const struct entry *)(list + 2);
	uint32_t count = 0;
	uint64_t i;

	CHECK(list && CALL("NtQuerySystemInformation", ALL_HANDLES_INFORMATION, (uintptr_t)list, bytes, 0) == 0);
	for (i = 0; i < list[0]; i++)
		count += e[i].process == (uint64_t)pid << 2;
	free(list);
	return count;
}

/* @signal_number: how it dies, or 0 for _exit(@code) */
static void end_unannounced(int signal_number, int code, uint32_t expected)
{
	int pair[2], status;
	uint64_t proc, thread;
	char b = 0;
	pid_t pid;

	CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
	pid = fork();
	CHECK(pid >= 0);
	if (!pid) {
		CHECK(op(GB_HANDLE_OP_REGISTER_THREAD, (uintptr_t)teb) == 0);
		open_object(getpid(), 0, ALL_ACCESS);
		CHECK(write(pair[1], &b, 1) == 1 && read(pair[1], &b, 1) == 1);
		if (signal_number) {
			signal(signal_number, SIG_DFL);
			raise(signal_number);
		}
		_exit(code);
	}
	CHECK(read(pair[0], &b, 1) == 1);
	proc = open_object(pid, 0, ALL_ACCESS);
	thread = open_object(pid, pid, ALL_ACCESS);
	CHECK(handles_of(pid) >= 1);
	CHECK(write(pair[0], &b, 1) == 1);
	check_wait(proc, 0);
	CHECK(handles_of(pid) == 0); /* they are closed before the process is signaled */
	if (query(0, proc) != expected || query(1, thread) != expected) {
		fprintf(stderr, "signal %d, code %d: process %#x, thread %#x\n", signal_number, code, query(0, proc), query(1, thread));
		CHECK(0);
	}
	CHECK(waitpid(pid, &status, 0) == pid);
	CHECK(op(GB_HANDLE_OP_CLOSE, proc) == 0 && op(GB_HANDLE_OP_CLOSE, thread) == 0);
	close(pair[0]);
	close(pair[1]);
}

/* ---- What stays behind ---- */

static void count_objects(uint32_t *processes, uint32_t *threads)
{
	static uint8_t list[65536] __attribute__((aligned(8)));
	const uint8_t *at = list + 8;
	uint32_t i, j;

	CHECK(CALL("NtQueryObject", 0, OBJECT_TYPES_INFORMATION, (uintptr_t)list, sizeof(list), 0) == 0);
	*processes = *threads = 0;
	for (i = 0; i < *(const uint32_t *)list; i++) {
		const uint16_t bytes = *(const uint16_t *)at;
		char name[64] = "";

		for (j = 0; j < bytes / 2U && j < sizeof(name) - 1; j++)
			name[j] = (char)at[0x68 + 2 * j];
		if (!strcmp(name, "Process"))
			*processes = *(const uint32_t *)(at + 0x10);
		if (!strcmp(name, "Thread"))
			*threads = *(const uint32_t *)(at + 0x10);
		at += (0x68U + bytes + 2 + 7) & ~7U;
	}
	CHECK(*processes && *threads);
}

/* A walk over all threads, as TlsFree starts one, has kept them all. */
static void check_nothing_stays(uint32_t processes, uint32_t threads)
{
	uint32_t p = 0, t = 0;
	int i;

	for (i = 0; i < STEPS; i++) {
		count_objects(&p, &t);
		if (p <= processes && t <= threads)
			return;
		usleep(STEP_US);
	}
	fprintf(stderr, "processes %u, were %u; threads %u, were %u\n", p, processes, t, threads);
	CHECK(0);
}

static void *walk_and_leave(void *arg)
{
	uint32_t slot = 5;

	(void)arg;
	CHECK(op(GB_HANDLE_OP_REGISTER_THREAD, (uintptr_t)teb) == 0);
	CHECK(CALL("NtSetInformationThread", CURRENT_THREAD, 10, (uintptr_t)&slot, sizeof(slot)) == 0); /* ThreadZeroTlsCell */
	return NULL;
}

/* ---- A port that hears of the end of a thread. csrss.exe has each program open until then ---- */

static void *register_and_leave(void *port)
{
	CHECK(CALL("NtRegisterThreadTerminatePort", *(uint64_t *)port) == 0);
	return (void *)(uintptr_t)syscall(SYS_gettid);
}

static void test_client_died(void)
{
	struct {
		uint16_t data, total, type, offset;
		uint64_t process, thread;
		uint32_t id, callback;
		uint64_t size;
		uint64_t made;
	} message = { 0 };
	int64_t timeout = -20000000LL;
	uint64_t port = 0, bytes = sizeof(message);
	pthread_t thread;
	void *tid;

	CHECK(CALL("NtAlpcCreatePort", (uintptr_t)&port, 0, 0) == 0);
	CHECK(pthread_create(&thread, NULL, register_and_leave, &port) == 0 && pthread_join(thread, &tid) == 0);
	CHECK(CALL("NtAlpcSendWaitReceivePort", port, 0, 0, 0, (uintptr_t)&message, (uintptr_t)&bytes, 0, (uintptr_t)&timeout) == 0);
	CHECK(message.type == LPC_CLIENT_DIED && message.data == sizeof(message.made) && message.made);
	CHECK(message.process == (uint64_t)getpid() << 2 && message.thread == (uint64_t)(uintptr_t)tid << 2);
	CHECK(op(GB_HANDLE_OP_CLOSE, port) == 0);
}

/* ---- Each 32-bit program without a manifest gets this from the one that starts it ---- */

static uint32_t token_number(uint64_t token, uint32_t kind)
{
	uint32_t value = 99, got = 0;

	CHECK(CALL("NtQueryInformationToken", token, kind, (uintptr_t)&value, sizeof(value), (uintptr_t)&got) == 0);
	return value;
}

static void test_virtualization(void)
{
	uint32_t value = 2, allowed;
	uint64_t token = 0;

	CHECK(CALL("NtOpenProcessToken", CURRENT_PROCESS, 0xF01FF, (uintptr_t)&token) == 0);
	allowed = token_number(token, VIRTUALIZATION_ALLOWED);
	CHECK(CALL("NtSetInformationProcess", CURRENT_PROCESS, VIRTUALIZATION_SETTING, (uintptr_t)&value, sizeof(value)) == 0);
	CHECK(token_number(token, VIRTUALIZATION_ENABLED) == allowed);
	value = 0;
	CHECK(CALL("NtSetInformationProcess", CURRENT_PROCESS, VIRTUALIZATION_SETTING, (uintptr_t)&value, sizeof(value)) == 0);
	CHECK(token_number(token, VIRTUALIZATION_ENABLED) == 0);
	CHECK((uint32_t)CALL("NtSetInformationProcess", CURRENT_PROCESS, VIRTUALIZATION_SETTING, (uintptr_t)&value, 1) == 0xC0000004U);
	CHECK(op(GB_HANDLE_OP_CLOSE, token) == 0);
}

int main(void)
{
	uint32_t processes, threads;
	pthread_t walker;

	alarm(20);
	sigemptyset(&drain);
	sigaddset(&drain, GB_PAUSE_SIGNAL);
	CHECK(pthread_sigmask(SIG_BLOCK, &drain, NULL) == 0);
	fd = open(GLASSBONE_DEVICE_PATH, O_RDWR | O_CLOEXEC);
	CHECK(fd >= 0);
	CHECK(query(0, open_object(getpid(), 0, ALL_ACCESS)) == STATUS_PENDING);
	CHECK(query(1, open_object(getpid(), getpid(), ALL_ACCESS)) == STATUS_PENDING);
	count_objects(&processes, &threads);
	end_while_cleaning_up(0);
	end_while_cleaning_up(1);
	run(RUNDOWN, 0xc0000005);
	run(RUNDOWN_PENDING, STATUS_PENDING);
	run(PSEUDO, 0x80001234);
	run(REAL, 0x76543210);
	run(LAST_PSEUDO, STATUS_PENDING);
	run(LAST_REAL, 0x87654321);
	run(REMOTE, 0xc0123456);
	end_unannounced(0, 0, 0);
	end_unannounced(0, 3, 3);
	end_unannounced(SIGSEGV, 0, 0xC0000005);
	end_unannounced(SIGABRT, 0, 0xC0000409);
	end_unannounced(SIGKILL, 0, 1);
	CHECK(pthread_create(&walker, NULL, walk_and_leave, NULL) == 0 && pthread_join(walker, NULL) == 0);
	check_nothing_stays(processes, threads);
	test_client_died();
	test_virtualization();
	close(fd);
	puts("PASS ps_terminate: 12 ends, peer rundown, real and pseudo handles, last thread, remote exit, nothing left behind");
	return 0;
}
