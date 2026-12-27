// SPDX-License-Identifier: GPL-2.0-only
/*
 * Jobs beyond their limits: freezing, usage, the wake channel, identity and the messages to a port.
 * All expected values were measured on Windows 11 25H2 with a C program that makes the same calls.
 *
 * Build: cc -O2 -Wall -Wextra -pthread -I../../include -o job_services job_services.c
 */
#include <fcntl.h>
#include <signal.h>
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

#define STATUS_SUCCESS           0
#define STATUS_TIMEOUT           ((int32_t)0x00000102)
#define STATUS_NOT_IMPLEMENTED   ((int32_t)0xC0000002)
#define STATUS_INVALID_CLASS     ((int32_t)0xC0000003)
#define STATUS_LENGTH_MISMATCH   ((int32_t)0xC0000004)
#define STATUS_ACCESS_VIOLATION  ((int32_t)0xC0000005)
#define STATUS_INVALID_PARAMETER ((int32_t)0xC000000D)
#define STATUS_ACCESS_DENIED     ((int32_t)0xC0000022)
#define STATUS_PRIVILEGE_NOT_HELD ((int32_t)0xC0000061)
#define STATUS_NOT_FOUND         ((int32_t)0xC0000225)
#define STATUS_NOT_A_SILO        ((int32_t)0xC0000509)

#define CURRENT_PROCESS          ((uint64_t)-1LL)
#define PROCESS_ALL_ACCESS       0x001FFFFFU
#define JOB_ALL_ACCESS           0x001F003FU
#define JOB_QUERY                0x4U
#define IOCP_ALL_ACCESS          0x001F0003U

#define FREEZE                   1U
#define FILTER                   2U
#define SWAP                     4U

#define MSG_NEW_PROCESS          6U
#define MSG_EXIT_PROCESS         7U
#define MSG_ACTIVE_PROCESS_ZERO  4U
#define PORT_KEY                 0x77U

struct freeze {
	uint32_t flags;
	uint8_t freeze, swap, reserved[2];
	uint32_t high, low;
};

struct client_id {
	uint64_t process, thread;
};

struct iosb {
	int32_t status;
	uint32_t pad;
	uint64_t info;
};

struct port { /* JOBOBJECT_ASSOCIATE_COMPLETION_PORT */
	uint64_t key, handle;
};

static int fd, passed, failed;
static volatile uint32_t *counter; /* one for each child */

#define CHECK(cond, ...) do { \
	if (cond) { \
		passed++; \
	} else { \
		failed++; \
		fprintf(stderr, "FAIL (line %d): ", __LINE__); \
		fprintf(stderr, __VA_ARGS__); \
		fprintf(stderr, "\n"); \
	} \
} while (0)

static int32_t call(const char *name, uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e)
{
	struct gb_service_lookup find = { 0 };
	struct gb_service_call req = { 0 };

	snprintf(find.name, sizeof(find.name), "%s", name);
	if (ioctl(fd, GLASSBONE_IOC_SERVICE_LOOKUP, &find) < 0) {
		fprintf(stderr, "no service %s\n", name);
		exit(1);
	}
	req.service = (uint32_t)find.service;
	req.args[0] = a;
	req.args[1] = b;
	req.args[2] = c;
	req.args[3] = d;
	req.args[4] = e;
	return ioctl(fd, GLASSBONE_IOC_SERVICE_CALL, &req) < 0 ? (int32_t)0xC0000001 : req.nt_status;
}

static void close_handle(uint64_t h)
{
	struct gb_handle_op op = { 0 };

	op.op = GB_HANDLE_OP_CLOSE;
	op.handle = h;
	ioctl(fd, GLASSBONE_IOC_HANDLE, &op);
}

static int32_t set(uint64_t job, uint32_t info_class, const void *data, uint32_t len)
{
	return call("NtSetInformationJobObject", job, info_class, (uintptr_t)data, len, 0);
}

static int32_t get(uint64_t job, uint32_t info_class, void *data, uint32_t len, uint32_t *got)
{
	*got = UINT32_MAX;
	return call("NtQueryInformationJobObject", job, info_class, (uintptr_t)data, len, (uintptr_t)got);
}

static uint64_t new_job(void)
{
	uint64_t h = 0;

	CHECK(call("NtCreateJobObject", (uintptr_t)&h, JOB_ALL_ACCESS, 0, 0, 0) == STATUS_SUCCESS && h, "new job");
	return h;
}

static int32_t freeze(uint64_t job, uint32_t flags, uint8_t on, uint8_t swap)
{
	struct freeze f = { .flags = flags, .freeze = on, .swap = swap };

	return set(job, 18, &f, sizeof(f));
}

static struct freeze state(uint64_t job)
{
	struct freeze f = { 0 };
	uint32_t got;

	CHECK(get(job, 18, &f, sizeof(f), &got) == STATUS_SUCCESS && got == sizeof(f), "ask whether frozen");
	return f;
}

static int runs(int slot)
{
	uint32_t before = counter[slot];

	usleep(100000);
	return counter[slot] != before;
}

/* A program that counts until it is ended */
static pid_t child(int slot, uint64_t *handle)
{
	pid_t pid = fork();
	struct client_id id = { 0 };
	int i;

	if (!pid) {
		alarm(30);
		for (;;) {
			counter[slot]++;
			usleep(1000);
		}
	}
	for (i = 0; i < 100 && !counter[slot]; i++)
		usleep(10000);
	id.process = (uint64_t)pid * 4;
	CHECK(call("NtOpenProcess", (uintptr_t)handle, PROCESS_ALL_ACCESS, 0, (uintptr_t)&id, 0) == STATUS_SUCCESS,
	      "open the child");
	return pid;
}

static int32_t put(uint64_t job, uint64_t process)
{
	return call("NtAssignProcessToJobObject", job, process, 0, 0, 0);
}

static void ended(pid_t pid, const char *how)
{
	int i, status;

	for (i = 0; i < 200; i++) {
		if (waitpid(pid, &status, WNOHANG) == pid) {
			CHECK(1, "%s", how);
			return;
		}
		usleep(10000);
	}
	CHECK(0, "%s: still there", how);
	kill(pid, SIGKILL);
	waitpid(pid, &status, 0);
}

static void requests(void)
{
	static const int32_t expected[10][2] = { /* freeze and thaw, in this order, for flags 0 to 9 */
		{ STATUS_INVALID_PARAMETER, STATUS_INVALID_PARAMETER },
		{ STATUS_SUCCESS, STATUS_SUCCESS },
		{ STATUS_SUCCESS, STATUS_SUCCESS },
		{ STATUS_SUCCESS, STATUS_SUCCESS },
		{ STATUS_INVALID_PARAMETER, STATUS_INVALID_PARAMETER },
		{ STATUS_INVALID_PARAMETER, STATUS_INVALID_PARAMETER },
		{ STATUS_INVALID_PARAMETER, STATUS_INVALID_PARAMETER },
		{ STATUS_INVALID_PARAMETER, STATUS_INVALID_PARAMETER },
		{ STATUS_INVALID_PARAMETER, STATUS_INVALID_PARAMETER },
		{ STATUS_INVALID_PARAMETER, STATUS_INVALID_PARAMETER },
	};
	struct freeze f = { .flags = FILTER, .high = 3, .low = 5 }, zero[2] = { { 0 } };
	uint64_t job = new_job(), weak = 0;
	uint32_t i, len;

	for (i = 0; i < 10; i++) {
		int32_t on = freeze(job, i, 1, 0), off = freeze(job, i, 0, 0);

		CHECK(on == expected[i][0] && off == expected[i][1], "flags %u: freeze %08x, thaw %08x", i, on, off);
	}
	CHECK(freeze(job, FREEZE, 0, 0) == STATUS_INVALID_PARAMETER, "thaw what isn't frozen");
	CHECK(freeze(job, FREEZE, 2, 0) == STATUS_INVALID_PARAMETER, "freeze with the value 2");
	for (len = 0; len <= 24; len += 4)
		CHECK(set(job, 18, zero, len) == (len == 16 ? STATUS_INVALID_PARAMETER : STATUS_LENGTH_MISMATCH),
		      "length %u", len);
	CHECK(set(job, 18, NULL, 16) == STATUS_ACCESS_VIOLATION, "no buffer");
	f = state(job);
	CHECK(f.flags == 0xF && !f.freeze && !f.swap, "not frozen: flags %x", f.flags);
	f = (struct freeze){ .flags = FILTER, .high = 3, .low = 5 };
	CHECK(set(job, 18, &f, sizeof(f)) == STATUS_SUCCESS && freeze(job, FREEZE, 1, 0) == STATUS_SUCCESS,
	      "filter, then freeze");
	f = state(job);
	CHECK(f.flags == 7 && f.freeze == 1 && f.high == 3 && f.low == 5, "frozen: flags %x, filter %u %u",
	      f.flags, f.high, f.low);
	CHECK(freeze(job, SWAP, 0, 0) == STATUS_INVALID_PARAMETER && freeze(job, SWAP, 0, 1) == STATUS_SUCCESS &&
	      freeze(job, SWAP, 0, 2) == STATUS_INVALID_PARAMETER && state(job).swap == 1, "swap what is frozen");
	CHECK(freeze(job, FREEZE, 0, 0) == STATUS_SUCCESS && !state(job).swap, "thaw");
	CHECK(call("NtDuplicateObject", CURRENT_PROCESS, job, CURRENT_PROCESS, (uintptr_t)&weak, JOB_QUERY) ==
	      STATUS_SUCCESS, "a handle for questions");
	CHECK(freeze(weak, FREEZE, 1, 0) == STATUS_ACCESS_DENIED, "it doesn't freeze");
	close_handle(weak);
	close_handle(job);
}

static void programs(void)
{
	uint64_t job = new_job(), second = new_job(), a, b, c;
	pid_t pa = child(1, &a), pb, pc;

	CHECK(put(job, a) == STATUS_SUCCESS && runs(1), "a program in a job runs");
	CHECK(freeze(job, FREEZE, 1, 0) == STATUS_SUCCESS && !runs(1), "frozen: it stands");
	CHECK(freeze(job, FREEZE, 1, 0) == STATUS_INVALID_PARAMETER && !runs(1), "freeze again");
	pb = child(2, &b);
	CHECK(put(job, b) == STATUS_SUCCESS && !runs(2), "put into the frozen job: it stands");
	CHECK(freeze(job, FREEZE, 0, 0) == STATUS_SUCCESS && runs(1) && runs(2), "thawed: both run");

	CHECK(put(second, a) == STATUS_SUCCESS, "a job in the job");
	freeze(job, FREEZE, 1, 0);
	CHECK(!runs(1), "outer frozen");
	freeze(second, FREEZE, 1, 0);
	freeze(job, FREEZE, 0, 0);
	CHECK(!runs(1) && runs(2), "inner frozen");
	freeze(second, FREEZE, 0, 0);
	CHECK(runs(1), "none frozen");

	freeze(job, FREEZE, 1, 0);
	CHECK(call("NtTerminateProcess", a, 9, 0, 0, 0) == STATUS_SUCCESS, "end a frozen program");
	ended(pa, "the frozen program ended");
	CHECK(call("NtTerminateJobObject", job, 8, 0, 0, 0) == STATUS_SUCCESS, "end a frozen job");
	ended(pb, "the frozen job ended");
	close_handle(a);
	close_handle(b);
	close_handle(second);
	close_handle(job);

	job = new_job();
	pc = child(3, &c);
	put(job, c);
	freeze(job, FREEZE, 1, 0);
	close_handle(job);
	CHECK(!runs(3), "still frozen without a handle to the job");
	CHECK(call("NtTerminateProcess", c, 1, 0, 0, 0) == STATUS_SUCCESS, "end it");
	ended(pc, "the program without a handle to its job ended");
	close_handle(c);
}

/* Which lengths a class takes and which status it has for them */
static void lengths(void)
{
	static const struct {
		uint32_t info_class, first, second;
		int32_t query;
		uint32_t set_len, set_value;
		int32_t set;
	} t[] = {
		{ 1, 48, 0, 0, 48, 0, STATUS_INVALID_CLASS },
		{ 2, 64, 0, 0, 64, 0, 0 },
		{ 4, 4, 0, 0, 4, 0, 0 },
		{ 8, 96, 0, 0, 96, 0, STATUS_INVALID_CLASS },
		{ 9, 144, 152, 0, 152, 0, 0 },
		{ 12, 48, 56, 0, 56, 0, 0 },
		{ 13, 80, 88, 0, 0, 0, STATUS_INVALID_CLASS },
		{ 15, 8, 0, 0, 8, 0, STATUS_INVALID_PARAMETER },
		{ 16, 4, 0, 0, 4, 0x3FFE, 0 },
		{ 19, 432, 448, 0, 432, 0, STATUS_INVALID_CLASS },
		{ 20, 40, 64, 0, 0, 0, STATUS_INVALID_CLASS },
		{ 21, 0, 0, STATUS_LENGTH_MISMATCH, 1, 2, 0 },
		{ 22, 0, 0, STATUS_LENGTH_MISMATCH, 1, 1, STATUS_INVALID_PARAMETER },
		{ 23, 0, 0, STATUS_LENGTH_MISMATCH, 1, 1, 0 },
		{ 23, 0, 0, STATUS_LENGTH_MISMATCH, 1, 0, STATUS_INVALID_PARAMETER },
		{ 24, 8, 0, STATUS_INVALID_CLASS, 8, 0, STATUS_INVALID_PARAMETER },
		{ 25, 0, 0, STATUS_INVALID_CLASS, 0, 0, 0 },
		{ 26, 8, 0, 0, 8, 0, STATUS_INVALID_CLASS },
		{ 27, 0, 0, STATUS_INVALID_CLASS, 0, 0, 0 },
		{ 28, 16, 40, 0, 16, 0, STATUS_INVALID_CLASS },
		{ 29, 8, 0, 0, 8, 0, STATUS_INVALID_CLASS },
		{ 30, 16, 36, 0, 0, 0, STATUS_INVALID_CLASS },
		{ 31, 144, 148, STATUS_NOT_IMPLEMENTED, 48, 0, 0 },
		{ 31, 144, 148, STATUS_NOT_IMPLEMENTED, 96, 0, 0 },
		{ 31, 144, 148, STATUS_NOT_IMPLEMENTED, 56, 0, STATUS_LENGTH_MISMATCH },
		{ 32, 16, 0, 0, 16, 0, STATUS_INVALID_PARAMETER },
		{ 33, 72, 0, 0, 72, 0, 0 },
		{ 34, 104, 0, 0, 104, 0, STATUS_INVALID_CLASS },
		{ 36, 16, 0, STATUS_NOT_A_SILO, 16, 0, STATUS_INVALID_CLASS },
		{ 37, 16, 20, STATUS_NOT_A_SILO, 16, 0, STATUS_PRIVILEGE_NOT_HELD },
		{ 38, 32, 40, STATUS_NOT_A_SILO, 40, 0, STATUS_INVALID_CLASS },
		{ 41, 4, 0, STATUS_INVALID_CLASS, 4, 0, STATUS_INVALID_PARAMETER },
		{ 42, 72, 0, STATUS_NOT_FOUND, 72, 0, STATUS_INVALID_PARAMETER },
		{ 42, 72, 0, STATUS_NOT_FOUND, 72, 1, 0 },
		{ 44, 16, 0, 0, 16, 7, 0 },
		{ 46, 8, 0, 0, 0, 0, STATUS_LENGTH_MISMATCH },
		{ 48, 8, 0, 0, 8, 1, 0 },
		{ 49, 8, 0, 0, 8, 1, 0 },
	};
	static uint8_t data[512];
	uint32_t i, len, got;

	for (i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
		uint64_t job = new_job();
		int32_t st;

		for (len = 4; len <= 480; len += 4) {
			int fits = len == t[i].first || len == t[i].second;
			int32_t want = fits ? t[i].query : STATUS_LENGTH_MISMATCH;

			st = get(job, t[i].info_class, data, len, &got);
			CHECK(st == want && got == (fits ? len : UINT32_MAX),
			      "class %u, length %u: %08x, returned %u", t[i].info_class, len, st, got);
		}
		if (t[i].query == STATUS_INVALID_CLASS && !t[i].first)
			CHECK(get(job, t[i].info_class, data, 0, &got) == STATUS_INVALID_CLASS && !got,
			      "class %u asked", t[i].info_class);
		memset(data, 0, sizeof(data));
		data[0] = (uint8_t)t[i].set_value;
		data[1] = (uint8_t)(t[i].set_value >> 8);
		st = set(job, t[i].info_class, data, t[i].set_len);
		CHECK(st == t[i].set, "class %u, set %u bytes with %u: %08x", t[i].info_class, t[i].set_len,
		      t[i].set_value, st);
		close_handle(job);
	}
}

static void rates(void)
{
	static const struct {
		uint32_t flags, value;
		int32_t status;
		uint32_t flags_now, value_now;
	} cpu[] = {
		{ 0, 0, STATUS_INVALID_PARAMETER, 0, 0 }, { 1, 0, STATUS_INVALID_PARAMETER, 0, 0 },
		{ 1, 5000, 0, 1, 5000 }, { 1, 10001, STATUS_INVALID_PARAMETER, 1, 5000 },
		{ 5, 10000, 0, 5, 10000 }, { 3, 5, 0, 3, 5 }, { 3, 10, STATUS_INVALID_PARAMETER, 3, 5 },
		{ 2, 5, 0, 0, 0 }, { 8, 0, 0, 0, 0 }, { 9, 5000, 0, 9, 5000 },
		{ 0x11, 5000 | 6000U << 16, 0, 0x11, 5000 | 6000U << 16 }, { 0x20, 0, 0, 0, 0 },
		{ 0x80000001, 5000, STATUS_INVALID_PARAMETER, 0, 0 }, { 0, 0, 0, 0, 0 },
	};
	static const struct {
		uint64_t rate;
		uint32_t flags, tag;
		int32_t status;
		uint64_t rate_now;
		uint32_t flags_now, tag_now;
	} net[] = {
		{ 100000, 0, 0, STATUS_INVALID_PARAMETER, 0, 0, 0 },
		{ 100000, 1, 0, STATUS_INVALID_PARAMETER, 0, 0, 0 },
		{ 100000, 3, 0, 0, 100000, 3, 0 }, { 0, 3, 0, 0, 0, 3, 0 }, { 0, 5, 8, 0, 0, 7, 8 },
		{ 0, 4, 8, 0, 0, 0, 0 }, { 0, 5, 64, STATUS_INVALID_PARAMETER, 0, 0, 0 },
		{ 0, 8, 0, STATUS_INVALID_PARAMETER, 0, 0, 0 },
	};
	static const struct {
		uint32_t flags, scheduling_class;
		int32_t status;
		uint32_t class_now, programs_now;
	} limit[] = {
		{ 0, 3, 0, 5, 0 }, { 0x80, 3, 0, 3, 0 }, { 0x80, 9, STATUS_PRIVILEGE_NOT_HELD, 3, 0 },
		{ 0x80, 10, STATUS_INVALID_PARAMETER, 3, 0 }, { 8, 0, 0, 5, 3 },
	};
	uint64_t job = new_job();
	uint32_t i, got;
	int32_t st;

	for (i = 0; i < sizeof(cpu) / sizeof(cpu[0]); i++) {
		uint32_t v[2] = { cpu[i].flags, cpu[i].value }, now[2] = { 0 };

		st = set(job, 15, v, sizeof(v));
		get(job, 15, now, sizeof(now), &got);
		CHECK(st == cpu[i].status && now[0] == cpu[i].flags_now && now[1] == cpu[i].value_now,
		      "processor rate %u: %08x, now %x %u", i, st, now[0], now[1]);
	}
	for (i = 0; i < sizeof(net) / sizeof(net[0]); i++) {
		struct { uint64_t rate; uint32_t flags, tag; } v = { net[i].rate, net[i].flags, net[i].tag }, now = { 0 };

		st = set(job, 32, &v, sizeof(v));
		get(job, 32, &now, sizeof(now), &got);
		CHECK(st == net[i].status && now.rate == net[i].rate_now && now.flags == net[i].flags_now &&
		      now.tag == net[i].tag_now, "network rate %u: %08x, now %x", i, st, now.flags);
	}
	for (i = 0; i < sizeof(limit) / sizeof(limit[0]); i++) {
		uint32_t v[16] = { 0 }, now[16] = { 0 };

		v[4] = limit[i].flags;
		v[10] = 3; /* programs at a time */
		v[14] = 0x20;
		v[15] = limit[i].scheduling_class;
		st = set(job, 2, v, sizeof(v));
		get(job, 2, now, sizeof(now), &got);
		CHECK(st == limit[i].status && now[10] == limit[i].programs_now && !now[14] &&
		      now[15] == limit[i].class_now, "limits %u: %08x, class %u, programs %u", i, st, now[15],
		      now[10]);
	}
	close_handle(job);
}

static uint64_t word(uint64_t job, uint32_t info_class, uint32_t len, uint32_t offset)
{
	uint64_t data[56] = { 0 };
	uint32_t got;

	CHECK(get(job, info_class, data, len, &got) == STATUS_SUCCESS, "class %u", info_class);
	return data[offset / 8];
}

static void contents(void)
{
	uint64_t job = new_job(), other = new_job(), h, channel, telemetry[2] = { 0x1122334455667788, 2 };
	uint32_t pair[2] = { 1, 1 }, got;
	uint64_t used, pages;
	pid_t pid;

	CHECK(word(job, 9, 152, 56) == 0x500000000, "scheduling class 5");
	CHECK((uint32_t)word(job, 16, 4, 0) == 0x3FFE, "all messages are on");
	CHECK(word(job, 48, 8, 0) == 0x500000000 && word(job, 49, 8, 0) == 0x800000000, "priority limits");
	CHECK(set(job, 48, pair, 8) == STATUS_SUCCESS && word(job, 48, 8, 0) == 0x100000001, "priority limit set");
	channel = word(job, 20, 64, 0);
	CHECK(channel && word(job, 20, 40, 0) == channel && word(other, 20, 40, 0) != channel, "a wake channel each");
	CHECK(word(job, 30, 36, 0) != word(other, 30, 36, 0) &&
	      (uint32_t)word(job, 30, 36, 32) != (uint32_t)word(other, 30, 36, 32), "an id each");
	CHECK(set(job, 44, telemetry, 16) == STATUS_SUCCESS && word(job, 30, 36, 16) == telemetry[0] &&
	      word(job, 44, 16, 8) == 2, "telemetry id");
	CHECK(!word(job, 19, 448, 40) && !word(job, 28, 16, 0), "nothing used yet");

	pid = child(4, &h);
	CHECK(put(job, h) == STATUS_SUCCESS, "a program for the job");
	usleep(50000);
	CHECK(word(job, 1, 48, 40) == 1 && word(job, 1, 48, 32) >> 32 == 1, "one program");
	CHECK(word(job, 19, 432, 136) && word(job, 19, 432, 144), "it used the processor");
	used = word(job, 28, 40, 0);
	pages = word(job, 29, 8, 0);
	CHECK(used && word(job, 28, 40, 8) >= used && word(job, 9, 152, 136) >= used, "it used memory");
	CHECK(word(job, 28, 40, 16) == pages * 4096, "shared memory in pages and bytes");
	used = word(job, 19, 448, 136);
	CHECK(call("NtTerminateProcess", h, 1, 0, 0, 0) == STATUS_SUCCESS, "end it");
	ended(pid, "the counting program ended");
	CHECK(word(job, 19, 448, 136) >= used && !word(job, 28, 16, 0) && word(job, 28, 16, 8),
	      "what it used stays, its memory doesn't");
	CHECK(set(job, 27, NULL, 0) == STATUS_SUCCESS && !word(job, 28, 16, 8), "peak cleared");
	CHECK(get(job, 42, telemetry, 16, &got) == STATUS_LENGTH_MISMATCH, "short buffer");
	close_handle(h);
	close_handle(other);
	close_handle(job);
}

/* The next message of the port, or 0 */
static uint32_t message(uint64_t port, uint64_t *value)
{
	uint64_t key = 0;
	int64_t wait = -2000000; /* 200 ms */
	struct iosb io = { 0 };

	*value = 0;
	if (call("NtRemoveIoCompletion", port, (uintptr_t)&key, (uintptr_t)value, (uintptr_t)&io, (uintptr_t)&wait) !=
	    STATUS_SUCCESS)
		return 0;
	CHECK(key == PORT_KEY, "key of the message");
	return (uint32_t)io.info;
}

static void messages(void)
{
	uint32_t filter = 1U << MSG_NEW_PROCESS;
	struct port p = { .key = PORT_KEY };
	uint64_t job, h, value;
	int filtered;
	pid_t pid;

	for (filtered = 0; filtered < 2; filtered++) {
		job = new_job();
		p.handle = 0;
		CHECK(call("NtCreateIoCompletion", (uintptr_t)&p.handle, IOCP_ALL_ACCESS, 0, 0, 0) == STATUS_SUCCESS &&
		      set(job, 7, &p, sizeof(p)) == STATUS_SUCCESS, "a port for the job");
		if (filtered)
			CHECK(set(job, 16, &filter, sizeof(filter)) == STATUS_SUCCESS, "only new programs");
		pid = child(5 + filtered, &h);
		CHECK(put(job, h) == STATUS_SUCCESS && message(p.handle, &value) == MSG_NEW_PROCESS &&
		      value == (uint64_t)pid * 4, "message for a new program");
		freeze(job, FREEZE, 1, 0);
		freeze(job, FREEZE, 0, 0);
		CHECK(!message(p.handle, &value), "no message for freezing");
		call("NtTerminateProcess", h, 0, 0, 0, 0);
		ended(pid, "the program with a port ended");
		if (filtered) {
			CHECK(!message(p.handle, &value), "no message for the end");
		} else {
			CHECK(message(p.handle, &value) == MSG_EXIT_PROCESS && value == (uint64_t)pid * 4,
			      "message for the end");
			CHECK(message(p.handle, &value) == MSG_ACTIVE_PROCESS_ZERO, "message for the last one");
		}
		close_handle(h);
		close_handle(p.handle);
		close_handle(job);
	}
}

/* What came to a port since the last time: the kinds of the messages, and "0" after one without a program */
static const char *came(uint64_t port, const char *expected)
{
	static char line[200];
	uint64_t key, program, io[2];
	int64_t now = 0;
	int i;

	line[0] = 0;
	/* The last ones come when Linux is done with the program. */
	for (i = 0; i < 100 && (i < 5 || strlen(line) < strlen(expected)); i++) {
		while (call("NtRemoveIoCompletion", port, (uintptr_t)&key, (uintptr_t)&program, (uintptr_t)io,
			    (uintptr_t)&now) == STATUS_SUCCESS)
			snprintf(line + strlen(line), sizeof(line) - strlen(line), " %u%s", (unsigned int)io[1],
				 program ? "" : "(0)");
		usleep(10000);
	}
	return line;
}

static uint64_t number(uint64_t job)
{
	uint64_t n = UINT64_MAX;
	uint32_t got;

	get(job, 17, &n, sizeof(n), &got);
	return n;
}

static int32_t give(uint64_t job, uint64_t port)
{
	const uint64_t link[2] = { 0x11, port };

	return set(job, 7, link, sizeof(link));
}

#define TOLD(job, port, count, kinds, ...) do { \
	const char *line_ = came(port, kinds); \
	const uint64_t n_ = number(job); \
	CHECK(n_ == (count) && !strcmp(line_, kinds), __VA_ARGS__); \
	if (n_ != (count) || strcmp(line_, kinds)) \
		printf("  number %llu, messages%s; Windows %u,%s\n", (unsigned long long)n_, line_, count, kinds); \
} while (0)

static void end_with(pid_t pid, uint64_t h, uint32_t status)
{
	call("NtTerminateProcess", h, status, 0, 0, 0);
	ended(pid, "ended");
	close_handle(h);
}

/*
 * The messages of a job and their number, as measured on Windows 11. The thread pool of ntdll frees the
 * memory of a job's port after as many messages as the number says.
 */
static void message_numbers(void)
{
	static const uint32_t abnormal[] = { 0x80000001U, 0x80000003U, 0xC0000005U, 0xC000001DU, 0xC0000094U, 0xC00000FDU,
		0xC000013AU };
	static const uint32_t normal[] = { 0, 3, 0x40010004U, 0x80000005U, 0xC0000001U, 0xC0000142U, 0xC0000374U, 0xC0000409U };
	uint64_t job = new_job(), inner, port = 0, other = 0, a, b;
	uint32_t i, only_none = 0x10, n;
	pid_t pa, pb;

	call("NtCreateIoCompletion", (uintptr_t)&port, 0x1F0003, 0, 1, 0);
	call("NtCreateIoCompletion", (uintptr_t)&other, 0x1F0003, 0, 1, 0);
	pa = child(1, &a);
	put(job, a);
	TOLD(job, port, 0U, "", "a program in a job without a port");
	CHECK(give(job, port) == STATUS_SUCCESS, "give it one");
	TOLD(job, port, 1U, " 6", "it is told about the program");
	end_with(pa, a, 0);
	TOLD(job, port, 3U, " 7 4(0)", "the program ended, and it was the last one");
	for (i = 0, n = 3; i < sizeof(normal) / sizeof(normal[0]); i++, n += 3) {
		pa = child(1, &a);
		put(job, a);
		end_with(pa, a, normal[i]);
		TOLD(job, port, n + 3, " 6 7 4(0)", "%08x is an end like others", normal[i]);
	}
	for (i = 0; i < sizeof(abnormal) / sizeof(abnormal[0]); i++, n += 3) {
		pa = child(1, &a);
		put(job, a);
		end_with(pa, a, abnormal[i]);
		TOLD(job, port, n + 3, " 6 8 4(0)", "%08x is abnormal", abnormal[i]);
	}
	pa = child(1, &a);
	put(job, a);
	TOLD(job, port, n + 1, " 6", "one more program");
	CHECK(give(job, port) == STATUS_INVALID_PARAMETER && give(job, other) == STATUS_INVALID_PARAMETER,
	      "a job has one port at a time");
	CHECK(give(job, 0) == STATUS_SUCCESS, "take it away");
	TOLD(job, port, n + 1, "", "the number stays");
	end_with(pa, a, 0);
	TOLD(job, port, n + 1, "", "nobody is told");
	CHECK(give(job, other) == STATUS_SUCCESS, "another one");
	TOLD(job, other, 0U, "", "starts with nothing");
	CHECK(set(job, 16, &only_none, 4) == STATUS_SUCCESS, "only the message that no program is left");
	pa = child(1, &a);
	put(job, a);
	end_with(pa, a, 0);
	TOLD(job, other, 1U, " 4(0)", "the others do not count");
	close_handle(job);

	job = new_job();
	inner = new_job();
	give(job, port);
	give(inner, other);
	pa = child(1, &a);
	pb = child(2, &b);
	put(job, a);
	put(job, b);
	put(inner, a);
	put(inner, b);
	TOLD(job, port, 2U, " 6 6", "two programs in a job");
	TOLD(inner, other, 2U, " 6 6", "and in one inside it");
	CHECK(call("NtTerminateJobObject", inner, 5, 0, 0, 0) == STATUS_SUCCESS, "terminate the inner one");
	ended(pa, "the first ended");
	ended(pb, "the second ended");
	TOLD(job, port, 3U, " 4(0)", "the outer job hears only that none is left");
	TOLD(inner, other, 3U, " 4(0)", "the inner one as well");
	close_handle(a);
	close_handle(b);
	close_handle(job);
	close_handle(inner);
	close_handle(port);
	close_handle(other);
}

int main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	fd = open("/dev/glassbone", O_RDWR | O_CLOEXEC);
	counter = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	if (fd < 0 || counter == MAP_FAILED) {
		perror("/dev/glassbone");
		return 1;
	}
	requests();
	programs();
	message_numbers();
	lengths();
	rates();
	contents();
	messages();
	printf("job_services: %d passed, %d failed\n", passed, failed);
	return failed != 0;
}
