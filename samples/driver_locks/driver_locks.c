// SPDX-License-Identifier: GPL-2.0-only
/*
 * Drivers and their locks, with locker.sys: only one at a time has a lock, also when many programs are there and some of them are
 * killed in the middle of a call. A driver that waits is not cut short when its program ends, unless it waits for the user. It can
 * look into another program, and has a stack like on Windows.
 *
 * Build: make, load locker.sys with gbctl, then
 *        cc -O2 -Wall -Wextra -pthread -I../../include -o driver_locks driver_locks.c && ./driver_locks
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "glassbone_uapi.h"
#include "locker.h"

#define PTR(p)          ((uint64_t)(uintptr_t)(p))
#define CALL(name, ...) call(name, (uint64_t[11]){ __VA_ARGS__ })

#define SYNC_NONALERT   0x20U
#define GENERIC_RW      0xC0100000U
#define THREADS         8
#define ROUNDS          4000U
#define MOST_MS         1500U
#define NAPS            200U
#define KILLS           12
#define STEP_US         1000
#define STEPS           3000 /* of a millisecond: how long to wait for something that has to happen */
#define QUIET_STEPS     200  /* and for something that must not */
#define ID_PER_PID      4U
#define WINDOWS_STACK   0x5000U /* of the 24 KB of a thread of Windows, what a driver may count on */

static const char *const names[LOCKER_KINDS] = {
	"spin lock", "reader/writer spin lock", "fast mutex", "guarded mutex", "push lock", "resource", "fast resource", "mutex",
	"list with a lock", "rundown protection",
};

static int g_fd;
static uint64_t g_file;
static unsigned int g_passed, g_failed;

static void check(int good, const char *what, const char *which, uint64_t got)
{
	if (good) {
		g_passed++;
		return;
	}
	g_failed++;
	printf("FAIL %s%s%s: %llx\n", which, *which ? ": " : "", what, (unsigned long long)got);
}

static unsigned long now_ms(void)
{
	struct timespec now;

	clock_gettime(CLOCK_MONOTONIC, &now);
	return (unsigned long)now.tv_sec * 1000 + (unsigned long)now.tv_nsec / 1000000;
}

static uint32_t call(const char *name, const uint64_t *a)
{
	struct gb_service_lookup lookup = { 0 };
	struct gb_service_call request = { 0 };

	snprintf(lookup.name, sizeof(lookup.name), "%s", name);
	if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_LOOKUP, &lookup) || lookup.service < 0)
		return 0xC0000139U;
	request.service = (uint32_t)lookup.service;
	memcpy(request.args, a, 11 * sizeof(*a));
	return ioctl(g_fd, GLASSBONE_IOC_SERVICE_CALL, &request) ? 0xC0000001U : (uint32_t)request.nt_status;
}

static uint64_t open_locker(void)
{
	static const char name[] = "\\Device\\GlassboneLocker";
	struct {
		uint16_t length, room;
		uint32_t pad;
		uint64_t text;
	} us = { 0 };
	struct {
		uint32_t length, pad;
		uint64_t root, name;
		uint32_t flags, pad2;
		uint64_t sd, qos;
	} oa = { 0 };
	uint16_t wide[sizeof(name)];
	uint64_t io[2], h = 0;
	size_t i;

	for (i = 0; name[i]; i++)
		wide[i] = (uint8_t)name[i];
	us.length = us.room = (uint16_t)(i * 2);
	us.text = PTR(wide);
	oa.length = sizeof(oa);
	oa.name = PTR(&us);
	oa.flags = 0x40;
	return CALL("NtCreateFile", PTR(&h), GENERIC_RW, PTR(&oa), PTR(io), 0, 0, 3, 1, SYNC_NONALERT, 0, 0) ? 0 : h;
}

static uint32_t control(uint64_t file, uint32_t code, const void *in, uint32_t in_len, void *out, uint32_t out_len)
{
	uint64_t io[2];

	return CALL("NtDeviceIoControlFile", file, 0, 0, 0, PTR(io), code, PTR(in), in_len, PTR(out), out_len);
}

static struct locker_result result_of(uint32_t kind)
{
	struct locker_result r = { 0, 1, 1 };

	control(g_file, LOCKER_RESULT, &kind, sizeof(kind), &r, sizeof(r));
	return r;
}

static struct locker_waits waits(void)
{
	struct locker_waits w = { 0 };

	control(g_file, LOCKER_WAITS, NULL, 0, &w, sizeof(w));
	return w;
}

/* Each thread has a file of its own: requests to one synchronous file come one after the other. */
static void *work(void *arg)
{
	const uint64_t file = open_locker();

	return (void *)(uintptr_t)(file ? control(file, LOCKER_RUN, arg, sizeof(struct locker_job), NULL, 0) : 1);
}

static uint32_t work_together(struct locker_job *job)
{
	pthread_t t[THREADS];
	uint32_t st = 0;
	void *one;
	int i;

	for (i = 0; i < THREADS; i++)
		pthread_create(&t[i], NULL, work, job);
	for (i = 0; i < THREADS; i++) {
		pthread_join(t[i], &one);
		st |= (uint32_t)(uintptr_t)one;
	}
	return st;
}

static void check_result(uint32_t kind, const char *when)
{
	const struct locker_result r = result_of(kind);

	check(!r.mistakes, when, names[kind], r.mistakes);
	check(r.number == r.done && r.done, "no work was lost", names[kind], r.done - r.number);
}

static void test_locks(void)
{
	uint32_t kind;

	for (kind = 0; kind < LOCKER_KINDS; kind++) {
		struct locker_job job = { kind, ROUNDS, NAPS, MOST_MS };

		const unsigned long begin = now_ms();

		check(!work_together(&job), "the driver runs", names[kind], 0);
		check_result(kind, "one at a time");
		printf("%s: %lu ms\n", names[kind], now_ms() - begin);
	}
}

/* A new program with a new connection */
static pid_t start(void (*run)(uint64_t value), uint64_t value)
{
	const pid_t pid = fork();

	if (pid)
		return pid;
	close(g_fd);
	g_fd = open("/dev/glassbone", O_RDWR | O_CLOEXEC);
	g_file = open_locker();
	if (g_fd >= 0 && g_file)
		run(value);
	_exit(0);
}

static void run_for_ever(uint64_t kind)
{
	/* Short ones: a killed program ends when the driver has returned. */
	struct locker_job job = { (uint32_t)kind, ROUNDS / 20, NAPS / 4, MOST_MS / 20 };

	for (;;)
		work_together(&job);
}

static int has_ended(pid_t pid, int steps)
{
	int i;

	for (i = 0; i < steps; i++) {
		if (waitpid(pid, NULL, WNOHANG) == pid)
			return 1;
		usleep(STEP_US);
	}
	return 0;
}

static void test_killed_programs(void)
{
	uint32_t kind;
	int i;

	for (kind = 0; kind < LOCKER_KINDS; kind++) {
		struct locker_job job = { kind, ROUNDS / 8, 0, MOST_MS };
		const unsigned long begin = now_ms();

		for (i = 0; i < KILLS; i++) {
			const pid_t pid = start(run_for_ever, kind);

			usleep(4000 + 900 * i);
			kill(pid, SIGKILL);
			if (!has_ended(pid, STEPS)) {
				check(0, "a killed program ends", names[kind], i);
				return;
			}
		}
		check(!work_together(&job), "the lock is still good", names[kind], 0);
		check_result(kind, "one at a time after kills");
		printf("%s with %d kills: %lu ms\n", names[kind], KILLS, now_ms() - begin);
	}
}

static void wait_there(uint64_t user_mode)
{
	struct locker_wait w = { (uint32_t)user_mode };

	control(g_file, LOCKER_WAIT, &w, sizeof(w), NULL, 0);
}

static int waiting_becomes(uint32_t wanted)
{
	int i;

	for (i = 0; i < STEPS && waits().waiting != wanted; i++)
		usleep(STEP_US);
	return i < STEPS;
}

static void test_killed_waits(void)
{
	struct locker_waits before = waits(), now;
	pid_t pid = start(wait_there, 0);

	check(waiting_becomes(1), "the driver waits in kernel mode", "", waits().waiting);
	kill(pid, SIGKILL);
	check(!has_ended(pid, QUIET_STEPS), "a wait in kernel mode is not cut short", "", 0);
	now = waits();
	check(now.waiting == 1 && now.cut_short == before.cut_short, "the driver still waits", "", now.waiting);
	control(g_file, LOCKER_SET, NULL, 0, NULL, 0);
	check(has_ended(pid, STEPS), "the program ends when the driver has returned", "", 0);
	now = waits();
	check(now.ended == before.ended + 1 && !now.waiting && !now.last_status, "the wait ended in order", "", now.last_status);

	before = now;
	pid = start(wait_there, 1);
	check(waiting_becomes(1), "the driver waits for the user", "", waits().waiting);
	kill(pid, SIGKILL);
	check(has_ended(pid, STEPS), "such a wait ends with the program", "", 0);
	now = waits();
	check(now.cut_short == before.cut_short + 1 && now.last_status == 0xC0U, "with STATUS_USER_APC", "", now.last_status);
}

static uint64_t *g_shared_address; /* the same in both programs, but private to each */

static void stay(uint64_t value)
{
	*g_shared_address = value;
	pause();
}

static void test_other_memory(void)
{
	const uint64_t theirs = 0x7468656972730001ULL, ours = 0x6F757273ULL;
	struct locker_peek p;
	uint64_t value = 0;
	uint32_t st;
	pid_t pid;
	int i;

	g_shared_address = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	*g_shared_address = ours;
	pid = start(stay, theirs);
	p = (struct locker_peek){ (uint64_t)pid * ID_PER_PID, PTR(g_shared_address) };
	for (i = 0, st = 1; i < STEPS && (st || value != theirs); i++) {
		st = control(g_file, LOCKER_PEEK, &p, sizeof(p), &value, sizeof(value));
		usleep(STEP_US);
	}
	check(!st && value == theirs, "a driver sees the memory of the program that it is attached to", "", value);
	p.process = (uint64_t)getpid() * ID_PER_PID;
	st = control(g_file, LOCKER_PEEK, &p, sizeof(p), &value, sizeof(value));
	check(!st && value == ours, "and that of its caller", "", value);
	kill(pid, SIGKILL);
	waitpid(pid, NULL, 0);
}

static void test_stack(void)
{
	uint32_t bytes = WINDOWS_STACK;
	uint64_t room = 0;
	const uint32_t st = control(g_file, LOCKER_STACK, &bytes, sizeof(bytes), &room, sizeof(room));

	check(!st && room >= bytes, "a driver has as much stack as on Windows", "", room);
}

int main(void)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	g_fd = open("/dev/glassbone", O_RDWR | O_CLOEXEC);
	if (g_fd < 0) {
		perror("/dev/glassbone");
		return 1;
	}
	g_file = open_locker();
	check(!!g_file, "locker.sys is there", "", 0);
	if (g_file) {
		test_stack();
		test_other_memory();
		test_killed_waits();
		test_locks();
		test_killed_programs();
	}
	printf("driver_locks: %u passed, %u failed\n", g_passed, g_failed);
	return g_failed != 0;
}
