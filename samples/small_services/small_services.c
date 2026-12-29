// SPDX-License-Identifier: GPL-2.0-only
/*
 * System services with little behind them (kernel/nt_small_svc.c), and handles for files that Linux gave the program. All
 * numbers are what Windows 11 (build 26300) answers, also to wrong arguments.
 *
 * cc -O2 -Wall -Wextra -pthread -I../../include -o small_services small_services.c && ./small_services
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <linux/types.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#include "glassbone_uapi.h"

#define PTR(p)            ((uint64_t)(uintptr_t)(p))
#define CALL(name, ...)   service(name, (uint64_t[11]){ __VA_ARGS__ })
#define ME                (~0ULL)
#define BAD               8 /* an address that is not there */
#define ACCESS_VIOLATION  0xC0000005U
#define INVALID_HANDLE    0xC0000008U
#define INVALID_PARAMETER 0xC000000DU
#define UUID_LOCAL_ONLY   0x40020056U
#define RETRY             0xC000022DU
#define WRONG(n)          (0xC00000EEU + (n)) /* STATUS_INVALID_PARAMETER_1 and so on */
#define LENGTH_MISMATCH   0xC0000004U
#define TIMEOUT           0x102U
#define MS                (-10000LL)

static int g_fd, g_good, g_bad;

static uint32_t service(const char *name, const uint64_t *a)
{
	struct gb_service_lookup lookup = { 0 };
	struct gb_service_call request = { 0 };

	snprintf(lookup.name, sizeof(lookup.name), "%s", name);
	if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_LOOKUP, &lookup) || lookup.service < 0)
		return 0xC0000139U;
	request.service = (uint32_t)lookup.service;
	memcpy(request.args, a, 11 * sizeof(*a));
	return ioctl(g_fd, GLASSBONE_IOC_SERVICE_CALL, &request) ? 0xDEADU : (uint32_t)request.nt_status;
}

static void expect(const char *what, uint32_t got, uint32_t wanted)
{
	if (got == wanted) {
		g_good++;
		return;
	}
	g_bad++;
	printf("FAIL: %s: %#x, not %#x\n", what, got, wanted);
}

static void check(int good, const char *what)
{
	expect(what, !!good, 1);
}

static uint64_t make_event(void)
{
	uint64_t h = 0;

	expect("make an event", CALL("NtCreateEvent", PTR(&h), 0x1F0003, 0, 0, 0), 0);
	return h;
}

static void test_close(void)
{
	uint64_t h = make_event();
	uint8_t flags[2] = { 0, 1 }; /* protected from closing */

	expect("close this program", CALL("NtClose", ME), 0);
	expect("close this thread", CALL("NtClose", -2), 0);
	expect("close a token of this thread", CALL("NtClose", -6), 0);
	expect("close nothing", CALL("NtClose", 0), INVALID_HANDLE);
	expect("close 0xffffffff", CALL("NtClose", 0xFFFFFFFFU), INVALID_HANDLE);
	expect("close what never was", CALL("NtClose", 0xDEADC0DEU), INVALID_HANDLE);
	expect("protect a handle", CALL("NtSetInformationObject", h, 4, PTR(flags), 2), 0);
	expect("close it", CALL("NtClose", h), 0xC0000235U);
	flags[1] = 0;
	CALL("NtSetInformationObject", h, 4, PTR(flags), 2);
	expect("the low bits do not count", CALL("NtClose", h | 1), 0);
	expect("close it again", CALL("NtClose", h), INVALID_HANDLE);
}

static void test_time(void)
{
	uint32_t slow = 0, fast = 0, now = 0, before = 0;
	int64_t counter = 0, frequency = 0;

	expect("timer resolution", CALL("NtQueryTimerResolution", PTR(&slow), PTR(&fast), PTR(&now)), 0);
	check(slow == 156250 && fast == 5000, "15.625 to 0.5 ms");
	expect("without an address", CALL("NtQueryTimerResolution", PTR(&slow), 0, PTR(&now)), ACCESS_VIOLATION);
	expect("take back what was not asked", CALL("NtSetTimerResolution", 10000, 0, PTR(&now)), 0xC0000245U);
	expect("ask for 1 ms", CALL("NtSetTimerResolution", 10000, 1, PTR(&now)), 0);
	check(now <= 10000, "it is there");
	expect("take it back", CALL("NtSetTimerResolution", 10000, 0, PTR(&now)), 0);
	expect("only once", CALL("NtSetTimerResolution", 10000, 0, PTR(&now)), 0xC0000245U);
	expect("performance counter", CALL("NtQueryPerformanceCounter", PTR(&counter), PTR(&frequency)), 0);
	check(counter > 0 && frequency == 10000000, "in units of 100 ns");
	expect("a wrong address", CALL("NtQueryPerformanceCounter", PTR(&counter), BAD), ACCESS_VIOLATION);

	expect("stay awake", CALL("NtSetThreadExecutionState", 0x80000001U, PTR(&before)), 0);
	expect("  before", before, 0x80000000U);
	expect("only once", CALL("NtSetThreadExecutionState", 2, PTR(&before)), 0);
	expect("  before", before, 0x80000001U);
	expect("back", CALL("NtSetThreadExecutionState", 0x80000000U, PTR(&before)), 0);
	expect("  the call for once left no trace", before, 0x80000001U);
	expect("an unknown state", CALL("NtSetThreadExecutionState", 0x100, PTR(&before)), INVALID_PARAMETER);
	expect("nowhere to write", CALL("NtSetThreadExecutionState", 0x80000000U, 0), ACCESS_VIOLATION);
}

static void test_debugging(void)
{
	const int64_t now = 0;
	uint64_t h = 0, other = 0, event[32];
	uint32_t flags = 0, length = 77;

	expect("errors are shown", CALL("NtQueryDebugFilterState", 0x65, 0), 1);
	expect("information is not", CALL("NtQueryDebugFilterState", 0x65, 3), 0);
	expect("a component that is not there", CALL("NtQueryDebugFilterState", 0x7FFFFFFF, 0), 0);
	expect("only debuggers change that", CALL("NtSetDebugFilterState", 0x65, 3, 1), 0xC0000022U);
	expect("  nothing has changed", CALL("NtQueryDebugFilterState", 0x65, 3), 0);

	expect("make a debug object", CALL("NtCreateDebugObject", PTR(&h), 0x1F000F, 0, 1), 0);
	expect("with unknown flags", CALL("NtCreateDebugObject", PTR(&other), 0x1F000F, 0, 2), INVALID_PARAMETER);
	expect("nowhere to write", CALL("NtCreateDebugObject", BAD, 0x1F000F, 0, 0), ACCESS_VIOLATION);
	expect("its flags", CALL("NtSetInformationDebugObject", h, 1, PTR(&flags), 4, PTR(&length)), 0);
	expect("  nothing given back", length, 0);
	expect("a wrong length", CALL("NtSetInformationDebugObject", h, 1, PTR(&flags), 8, PTR(&length)), LENGTH_MISMATCH);
	expect("  the right one", length, 4);
	expect("a wrong class", CALL("NtSetInformationDebugObject", h, 2, PTR(&flags), 4, 0), INVALID_PARAMETER);
	expect("nobody debugs this program", CALL("NtRemoveProcessDebug", ME, h), 0xC0000353U);
	expect("no event", CALL("NtWaitForDebugEvent", h, 0, PTR(&now), PTR(event)), TIMEOUT);
	expect("wait for the object", CALL("NtWaitForSingleObject", h, 0, PTR(&now)), TIMEOUT);
	expect("close it", CALL("NtClose", h), 0);
	CALL("NtCreateDebugObject", PTR(&h), 0x100000, 0, 0);
	expect("without the right to change it", CALL("NtSetInformationDebugObject", h, 1, PTR(&flags), 4, 0), 0xC0000022U);
	CALL("NtClose", h);
}

static void *release_key(void *event)
{
	const int64_t timeout = 2000 * MS;

	return (void *)(uintptr_t)CALL("NtReleaseKeyedEvent", *(uint64_t *)event, 0x1000, 0, PTR(&timeout));
}

static void test_keyed_events(void)
{
	const int64_t shortly = 20 * MS, timeout = 2000 * MS, now = 0;
	uint64_t h = 0, other = make_event();
	pthread_t t;
	void *released = (void *)1;

	expect("make a keyed event", CALL("NtCreateKeyedEvent", PTR(&h), 0xF0003, 0, 0), 0);
	expect("with flags", CALL("NtCreateKeyedEvent", PTR(&h), 0xF0003, 0, 1), WRONG(4));
	expect("nobody releases it", CALL("NtWaitForKeyedEvent", h, 0x1000, 0, PTR(&shortly)), TIMEOUT);
	expect("nobody waits", CALL("NtReleaseKeyedEvent", h, 0x1000, 0, PTR(&shortly)), TIMEOUT);
	expect("an odd key", CALL("NtWaitForKeyedEvent", h, 0x1001, 0, PTR(&shortly)), WRONG(1));
	expect("the one of the system", CALL("NtWaitForKeyedEvent", 0, 0x1000, 0, PTR(&shortly)), TIMEOUT);
	expect("another kind of object", CALL("NtWaitForKeyedEvent", other, 0x1000, 0, PTR(&shortly)), 0xC0000024U);
	expect("nobody can wait for the object", CALL("NtWaitForSingleObject", h, 0, PTR(&now)), 0xC0000022U);
	pthread_create(&t, NULL, release_key, &h);
	expect("another key", CALL("NtWaitForKeyedEvent", h, 0x2000, 0, PTR(&shortly)), TIMEOUT);
	expect("the right key", CALL("NtWaitForKeyedEvent", h, 0x1000, 0, PTR(&timeout)), 0);
	pthread_join(t, &released);
	check(!released, "both threads go on");
	CALL("NtClose", h);
	CALL("NtClose", other);
}

static void test_memory(void)
{
	char *memory = mmap(NULL, 0x4000, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	uint64_t base = PTR(memory) + 0x123, size = 0x1000, range[2] = { PTR(memory), 0x2000 }, status[2];
	uint32_t value = 0, processed = 0;
	struct {
		uint32_t count, reserved;
		uint64_t processed, targets, section, offset;
	} targets = { 1, 0, PTR(&processed), 0, 0, 0 };
	uint64_t target[2] = { 0x1000, 1 };

	expect("lock memory", CALL("NtLockVirtualMemory", ME, PTR(&base), PTR(&size), 1), 0);
	check(base == PTR(memory) && size == 0x2000, "whole pages");
	mlock(memory, size); /* the loader does this */
	expect("again", CALL("NtLockVirtualMemory", ME, PTR(&base), PTR(&size), 1), 0x40000019U);
	expect("unlock it", CALL("NtUnlockVirtualMemory", ME, PTR(&base), PTR(&size), 1), 0);
	munlock(memory, size);
	expect("again", CALL("NtUnlockVirtualMemory", ME, PTR(&base), PTR(&size), 1), 0xC000002AU);
	expect("no kind of lock", CALL("NtLockVirtualMemory", ME, PTR(&base), PTR(&size), 0), INVALID_PARAMETER);
	size = 0;
	expect("lock nothing", CALL("NtLockVirtualMemory", ME, PTR(&base), PTR(&size), 1), INVALID_PARAMETER);
	size = 0x1000;
	expect("lock with a wrong handle", CALL("NtLockVirtualMemory", 0x1234, PTR(&base), PTR(&size), 1), INVALID_HANDLE);
	expect("flush memory that is no view", CALL("NtFlushVirtualMemory", ME, PTR(&base), PTR(&size), PTR(status)), 0xC0000019U);
	base = 0x10;
	expect("lock what is not there", CALL("NtLockVirtualMemory", ME, PTR(&base), PTR(&size), 1), ACCESS_VIOLATION);
	expect("unlock what is not there", CALL("NtUnlockVirtualMemory", ME, PTR(&base), PTR(&size), 1), 0xC000002AU);
	expect("flush instructions", CALL("NtFlushInstructionCache", 0x1234, 0, 0), 0);

#define INFORM(kind, count, list, data, length) CALL("NtSetInformationVirtualMemory", ME, kind, count, list, data, length)
	expect("read ahead", INFORM(0, 1, PTR(range), PTR(&value), 4), 0);
	expect("  no range", INFORM(0, 0, PTR(range), PTR(&value), 4), WRONG(3));
	expect("  a wrong list", INFORM(0, 1, BAD, PTR(&value), 4), ACCESS_VIOLATION);
	value = 5;
	expect("priority 5", INFORM(1, 1, PTR(range), PTR(&value), 4), 0);
	value = 6;
	expect("priority 6", INFORM(1, 1, PTR(range), PTR(&value), 4), WRONG(5));
	expect("targets of calls, wrong length", INFORM(2, 1, PTR(range), PTR(&value), 4), WRONG(6));
	targets.targets = PTR(target);
	expect("targets of calls", INFORM(2, 1, PTR(range), PTR(&targets), sizeof(targets)), 0);
	check(processed == 1 && target[1] == 3, "one was taken");
	expect("an unknown kind", INFORM(8, 1, PTR(range), PTR(&value), 4), WRONG(2));
	munmap(memory, 0x4000);
}

static void test_the_rest(void)
{
	const int64_t now = 0;
	uint64_t h = make_event(), timer = 0;
	uint32_t handles[2] = { (uint32_t)h, (uint32_t)h }, size = 0;
	struct {
		int64_t due;
		uint64_t routine, context, wake;
		uint32_t period, delay;
		uint64_t before;
	} due = { .due = 5 * MS };
	const int64_t second = 1000 * MS;

	expect("the language is settled", CALL("NtIsUILanguageComitted"), 0);
	expect("languages of the registry, wrong flags", CALL("NtGetMUIRegistryInfo", 8, PTR(&size), 0), INVALID_PARAMETER);
	expect("languages of the registry, no size", CALL("NtGetMUIRegistryInfo", 0, 0, 0), INVALID_PARAMETER);
	expect("an audit", CALL("NtCloseObjectAuditAlarm", 0, 0, 0), 0);
	expect("wait for 32-bit handles", CALL("NtWaitForMultipleObjects32", 1, PTR(handles), 1, 0, PTR(&now)), TIMEOUT);
	expect("for two equal ones", CALL("NtWaitForMultipleObjects32", 2, PTR(handles), 0, 0, PTR(&now)), 0xC0000030U);
	expect("for none", CALL("NtWaitForMultipleObjects32", 0, PTR(handles), 1, 0, PTR(&now)), WRONG(1));
	expect("for too many", CALL("NtWaitForMultipleObjects32", 65, PTR(handles), 1, 0, PTR(&now)), WRONG(1));
	expect("a wrong list", CALL("NtWaitForMultipleObjects32", 1, BAD, 1, 0, PTR(&now)), ACCESS_VIOLATION);
	CALL("NtCreateTimer", PTR(&timer), 0x1F0003, 0, 0);
	expect("a timer that may be late", CALL("NtSetTimerEx", timer, 0, PTR(&due), sizeof(due)), 0);
	expect("  it comes", CALL("NtWaitForSingleObject", timer, 0, PTR(&second)), 0);
	expect("  a wrong length", CALL("NtSetTimerEx", timer, 0, PTR(&due), 0x28), LENGTH_MISMATCH);
	expect("  a wrong class", CALL("NtSetTimerEx", timer, 1, PTR(&due), sizeof(due)), 0xC0000003U);
	expect("  no timer", CALL("NtSetTimerEx", 0, 0, PTR(&due), sizeof(due)), INVALID_HANDLE);
	CALL("NtClose", timer);
	CALL("NtClose", h);
}

/* ---- What Linux gave the program ---- */

static uint64_t host_file(int fd, uint32_t expected)
{
	struct gb_handle_op op = { .op = GB_HANDLE_OP_HOST_FILE, .options = (uint32_t)fd };

	check(!ioctl(g_fd, GLASSBONE_IOC_HANDLE, &op), "ask for a handle");
	expect("a handle for a file of Linux", (uint32_t)op.nt_status, expected);
	return op.nt_status ? 0 : op.handle;
}

static uint32_t device_of(uint64_t h)
{
	uint32_t device[2] = { 0 };
	uint64_t status[2];

	return CALL("NtQueryVolumeInformationFile", h, PTR(status), PTR(device), 8, 4) ? 0 : device[0];
}

static uint32_t move(const char *name, uint64_t h, void *data, uint32_t size, uint64_t *moved)
{
	uint64_t status[2] = { 0 };
	uint32_t st = CALL(name, h, 0, 0, 0, PTR(status), PTR(data), size);

	*moved = status[1];
	return st;
}

static void test_host_files(void)
{
	char path[] = "/tmp/gb-small-XXXXXX", text[32] = { 0 };
	const int file = mkstemp(path), null = open("/dev/null", O_RDWR);
	uint64_t h, r, w, moved;
	int ends[2];

	check(pipe(ends) == 0 && file >= 0 && null >= 0, "files to test with");
	r = host_file(ends[0], 0);
	w = host_file(ends[1], 0);
	expect("a pipe", device_of(r), 0x11);
	expect("write to it", move("NtWriteFile", w, "through a pipe", 14, &moved), 0);
	check(moved == 14, "all of it");
	expect("read from it", move("NtReadFile", r, text, sizeof(text), &moved), 0);
	check(moved == 14 && !memcmp(text, "through a pipe", 14), "what was written");
	expect("write to the end for reading", move("NtWriteFile", r, "x", 1, &moved), 0xC0000022U);
	close(ends[1]);
	CALL("NtClose", w);
	expect("the other end is closed", move("NtReadFile", r, text, sizeof(text), &moved), 0xC0000011U);
	CALL("NtClose", r);

	check(write(file, "first ", 6) == 6, "write with Linux");
	h = host_file(file, 0);
	expect("a file", device_of(h), 7);
	expect("write on", move("NtWriteFile", h, "second", 6, &moved), 0);
	check(pread(file, text, sizeof(text), 0) == 12 && !memcmp(text, "first second", 12), "both have one position");
	CALL("NtClose", h);
	h = host_file(null, 0);
	expect("the null device", device_of(h), 0x15);
	CALL("NtClose", h);
	host_file(999, INVALID_HANDLE);
	close(ends[0]);
	close(file);
	close(null);
	unlink(path);
}

/* Pieces of time for identifiers: each call gets a millisecond that nobody else gets. The first one is that of a second ago. */
static void test_identifiers(void)
{
	uint64_t now = 0, time[3] = { 0 }, seed[2] = { 0 };
	uint32_t range = 0, sequence[2] = { 0 }, st = 0, i;

	CALL("NtQuerySystemTime", PTR(&now));
	for (i = 0; i < 3 && (!i || st == UUID_LOCAL_ONLY); i++)
		st = CALL("NtAllocateUuids", PTR(&time[i]), PTR(&range), PTR(&sequence[!!i]), PTR(&seed[!!i]));
	check(st == UUID_LOCAL_ONLY && range == 10000, "a millisecond, and the note that the address is not that of a network card");
	check(time[0] + 11000000 > now && time[0] < now, "it is not longer ago than a second");
	check(time[1] == time[0] + 10000 && time[2] == time[1] + 10000, "the next ones follow without a gap");
	check(seed[0] && seed[0] == seed[1], "always with the same address"); /* NtSetUuidSeed can have given one */
	check(sequence[0] && sequence[0] == sequence[1], "and with the same number");
	for (i = 0; i < 2000 && st == UUID_LOCAL_ONLY; i++)
		st = CALL("NtAllocateUuids", PTR(&time[0]), PTR(&range), PTR(&sequence[0]), PTR(&seed[0]));
	check(st == RETRY, "who takes more than there is has to wait");
}

int main(void)
{
	g_fd = open(GLASSBONE_DEVICE_PATH, O_RDWR);
	if (g_fd < 0) {
		perror("open " GLASSBONE_DEVICE_PATH);
		return 1;
	}
	test_close();
	test_time();
	test_debugging();
	test_keyed_events();
	test_memory();
	test_the_rest();
	test_host_files();
	test_identifiers();
	close(g_fd);
	printf("small_services: %d passed, %d failed\n", g_good, g_bad);
	return g_bad ? 1 : 0;
}
