// SPDX-License-Identifier: GPL-2.0-only
/*
 * What a program has used: memory and time, in NtQueryInformationProcess and in the process list, while it
 * runs and after its end. The rules are measured on Windows 11.
 *
 * Build: cc -O2 -Wall -Wextra -pthread -I../../include -o process_memory process_memory.c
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
#include <time.h>
#include <unistd.h>

#include "glassbone_uapi.h"

#define LENGTH_MISMATCH 0xc0000004U
#define ACCESS_DENIED   0xc0000022U
#define SELF            ((uint64_t)-1)
#define THIS_THREAD     ((uint64_t)-2)
#define PAGE            4096ULL
#define MB              (1024ULL * 1024)
#define READWRITE       0x04U
#define WRITECOPY       0x08U
#define SEC_COMMIT      0x08000000U
#define SEC_RESERVE     0x04000000U
#define SECTION_ALL     0x000f001fU
#define ALL_PROCESS     0x001fffffU

enum { COMMIT, PEAK, PRIVATE_SET, SHARED, SET, PEAK_SET, VIRTUAL, NUMBERS };

static int device, passed, failed;
static uint8_t list[8 * MB] __attribute__((aligned(8)));

static void check(int ok, const char *what)
{
	if (ok) {
		passed++;
	} else {
		failed++;
		printf("FAIL: %s\n", what);
	}
}

static uint32_t call(const char *name, uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f, uint64_t g,
		     uint64_t h, uint64_t i, uint64_t j)
{
	struct gb_service_lookup find = { 0 };
	struct gb_service_call ask = { .args = { a, b, c, d, e, f, g, h, i, j } };

	snprintf(find.name, sizeof(find.name), "%s", name);
	if (ioctl(device, GLASSBONE_IOC_SERVICE_LOOKUP, &find) || find.service < 0) {
		printf("no service %s\n", name);
		exit(2);
	}
	ask.service = (uint32_t)find.service;
	if (ioctl(device, GLASSBONE_IOC_SERVICE_CALL, &ask)) {
		perror(name);
		exit(2);
	}
	return (uint32_t)ask.nt_status;
}

static uint32_t query(uint64_t process, uint32_t class, void *data, uint32_t size)
{
	return call("NtQueryInformationProcess", process, class, (uintptr_t)data, size, 0, 0, 0, 0, 0, 0);
}

static uint32_t query_thread(uint64_t thread, uint32_t class, void *data, uint32_t size)
{
	return call("NtQueryInformationThread", thread, class, (uintptr_t)data, size, 0, 0, 0, 0, 0, 0);
}

static void close_handle(uint64_t handle)
{
	struct gb_handle_op op = { .op = GB_HANDLE_OP_CLOSE, .handle = handle };

	if (ioctl(device, GLASSBONE_IOC_HANDLE, &op) || op.nt_status)
		check(0, "close a handle");
}

static uint64_t field(const uint8_t *at, uint32_t offset)
{
	uint64_t value;

	memcpy(&value, at + offset, sizeof(value));
	return value;
}

static uint32_t field32(const uint8_t *at, uint32_t offset)
{
	uint32_t value;

	memcpy(&value, at + offset, sizeof(value));
	return value;
}

static void measure(uint64_t process, uint64_t n[NUMBERS])
{
	uint8_t c[112];

	check(!query(process, 3, c, sizeof(c)), "ask for the memory of a program");
	n[COMMIT] = field(c, 0x48);
	n[PEAK] = field(c, 0x50);
	n[PRIVATE_SET] = field(c, 0x60);
	n[SHARED] = field(c, 0x68);
	n[SET] = field(c, 0x20);
	n[PEAK_SET] = field(c, 0x18);
	n[VIRTUAL] = field(c, 0x08);
	check(field(c, 0x58) == n[COMMIT], "the private memory is what counts against the page file");
}

static uint64_t before[NUMBERS], now[NUMBERS];

/* The commit changes by this much, and by what the page tables take, at most a page for 2 MB and one of each level */
static int commit_grew(int64_t by)
{
	int64_t grew;

	measure(SELF, now);
	grew = (int64_t)(now[COMMIT] - before[COMMIT]);
	memcpy(before, now, sizeof(now));
	return grew >= by - 40 * (int64_t)PAGE && grew <= by + 40 * (int64_t)PAGE;
}

static int private_memory(uint8_t *at, uint64_t size, uint32_t op, uint32_t protect)
{
	struct gb_private_vm ask = { (uintptr_t)at, size, op, protect };

	return ioctl(device, GLASSBONE_IOC_PRIVATE_VM, &ask);
}

static void lengths(void)
{
	uint8_t room[128];
	uint32_t size;

	for (size = 72; size <= 128; size += 8)
		check(query(SELF, 3, room, size) == (size == 88 || size == 96 || size == 112 ? 0 : LENGTH_MISMATCH),
		      "there are three sizes of the memory counters");
}

static void own_memory(void)
{
	const uint64_t size = 64 * MB;
	uint8_t *at = mmap(NULL, size, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	uint64_t peak;

	measure(SELF, before);
	check(at != MAP_FAILED && !private_memory(at, size, GB_PRIVATE_RESERVE, READWRITE), "reserve 64 MB");
	check(commit_grew(0), "a reservation costs nothing");
	check(!mprotect(at, 16 * MB, PROT_READ | PROT_WRITE) && !private_memory(at, 16 * MB, GB_PRIVATE_COMMIT, READWRITE),
	      "commit 16 MB of them");
	check(commit_grew(16 * MB), "committed memory counts before anybody touches it");
	peak = now[PEAK];
	check(peak >= now[COMMIT], "the most is at least what is there");
	check(!private_memory(at, 16 * MB, GB_PRIVATE_COMMIT, READWRITE) && commit_grew(0), "to commit it again changes nothing");
	memset(at, 1, 8 * MB);
	measure(SELF, now);
	check(now[PRIVATE_SET] >= before[PRIVATE_SET] + 7 * MB && now[SET] >= now[PRIVATE_SET] && now[PEAK_SET] >= now[SET],
	      "what is written to is in memory");
	check(!mprotect(at, 4 * MB, PROT_NONE) && !private_memory(at, 4 * MB, GB_PRIVATE_PROTECT, 1) && commit_grew(0),
	      "memory without access still counts");
	check(private_memory(at + 4 * MB, 8 * MB, GB_PRIVATE_DECOMMIT, 0) && commit_grew(0),
	      "memory that is still accessible is not decommitted");
	check(!mprotect(at + 4 * MB, 8 * MB, PROT_NONE) && !private_memory(at + 4 * MB, 8 * MB, GB_PRIVATE_DECOMMIT, 0) &&
		      commit_grew(-8 * (int64_t)MB), "decommitted memory counts no more");
	check(!private_memory(at + 60 * MB, 4 * MB, GB_PRIVATE_RELEASE, 0) && !munmap(at + 60 * MB, 4 * MB) && commit_grew(0),
	      "a part that was only reserved goes");
	check(!munmap(at + 8 * MB, 8 * MB) && commit_grew(-8 * (int64_t)MB), "memory that Linux takes away counts no more");
	check(!munmap(at, 60 * MB) && commit_grew(0), "nothing is left");
	check(now[PEAK] >= peak, "the most stays");
}

static void many_allocations(void)
{
	enum { COUNT = 6000 };
	const uint64_t each = 2 * PAGE;
	uint8_t *at = mmap(NULL, COUNT * each, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	struct timespec begin, end;
	double seconds;
	int i, bad = 0;

	measure(SELF, before);
	clock_gettime(CLOCK_MONOTONIC, &begin);
	for (i = 0; i < COUNT; i++)
		bad += !!private_memory(at + (uint64_t)(i * 4133 % COUNT) * each, each, GB_PRIVATE_ALLOCATE, READWRITE);
	clock_gettime(CLOCK_MONOTONIC, &end);
	seconds = (double)(end.tv_sec - begin.tv_sec) + (double)(end.tv_nsec - begin.tv_nsec) / 1e9;
	check(!bad, "six thousand allocations");
	check(commit_grew(COUNT * each), "all of them count");
	printf("%.2f us for each of %d allocations\n", seconds * 1e6 / COUNT, COUNT);
	for (i = 0; i < COUNT; i++)
		bad += !!private_memory(at + (uint64_t)(i * 3001 % COUNT) * each, each, GB_PRIVATE_RELEASE, 0);
	check(!bad && commit_grew(-(int64_t)(COUNT * each)), "none of them any more");
	munmap(at, COUNT * each);
}

static uint64_t make_section(uint64_t size, uint32_t attributes)
{
	uint64_t handle = 0;

	check(!call("NtCreateSection", (uintptr_t)&handle, SECTION_ALL, 0, (uintptr_t)&size, READWRITE, attributes, 0, 0, 0, 0),
	      "a section of the page file");
	return handle;
}

static uint8_t *map(uint64_t section, uint32_t protect)
{
	uint64_t base = 0, size = 0;

	check(!call("NtMapViewOfSection", section, SELF, (uintptr_t)&base, 0, 0, 0, (uintptr_t)&size, 2, 0, protect), "map it");
	return (uint8_t *)(uintptr_t)base;
}

static void unmap(uint8_t *at)
{
	check(!call("NtUnmapViewOfSection", SELF, (uintptr_t)at, 0, 0, 0, 0, 0, 0, 0, 0), "unmap it");
}

static void sections(void)
{
	uint64_t section, shared;
	uint8_t *view;

	measure(SELF, before);
	shared = before[SHARED];
	section = make_section(16 * MB, SEC_COMMIT);
	check(commit_grew(0) && now[SHARED] == shared + 16 * MB, "a section counts as shared memory for who made it");
	view = map(section, READWRITE);
	memset(view, 1, 16 * MB);
	check(commit_grew(0) && now[SHARED] == shared + 16 * MB, "a shared view costs nothing more");
	unmap(view);
	view = map(section, WRITECOPY);
	check(commit_grew(16 * MB), "a view that is copied on write counts in full");
	view[0] = 2;
	check(commit_grew(0), "and no more when it is written to");
	unmap(view);
	check(commit_grew(-16 * (int64_t)MB), "until it is gone");
	close_handle(section);
	check(commit_grew(0) && now[SHARED] == shared, "the section counts until its end");
	section = make_section(16 * MB, SEC_RESERVE);
	check(commit_grew(0) && now[SHARED] == shared, "a section that is only reserved does not count");
	close_handle(section);
}

static void burn(double seconds)
{
	struct timespec begin, t;

	clock_gettime(CLOCK_THREAD_CPUTIME_ID, &begin);
	do
		clock_gettime(CLOCK_THREAD_CPUTIME_ID, &t);
	while ((double)(t.tv_sec - begin.tv_sec) + (double)(t.tv_nsec - begin.tv_nsec) / 1e9 < seconds);
}

static uint32_t last_of_two = 9;

static void *busy(void *unused)
{
	(void)unused;
	query_thread(THIS_THREAD, 12, &last_of_two, sizeof(last_of_two));
	burn(0.2);
	return NULL;
}

/* User and kernel time in milliseconds */
static uint64_t time_of(uint64_t process)
{
	uint64_t t[4] = { 0 };

	check(!query(process, 4, t, sizeof(t)), "ask for the time of a program");
	return (t[2] + t[3]) / 10000;
}

static void times(void)
{
	uint64_t first = time_of(SELF), cycles[2], more[2];
	uint32_t last = 9;
	pthread_t thread;

	check(!query(SELF, 38, cycles, sizeof(cycles)) && cycles[0] && cycles[1], "ask for the cycles");
	pthread_create(&thread, NULL, busy, NULL);
	pthread_join(thread, NULL);
	check(time_of(SELF) >= first + 150, "the time of a thread that has ended still counts");
	check(!query(SELF, 38, more, sizeof(more)) && more[0] > cycles[0] && more[1] > cycles[1], "the cycles grow");
	check(last_of_two == 0, "one of two threads is not the last one");
	check(!query_thread(THIS_THREAD, 12, &last, sizeof(last)) && last == 1, "the only thread is the last one");
}

static const uint8_t *entry_of(uint32_t class, uint64_t pid)
{
	const uint8_t *at = list;
	uint32_t got = 0;

	if (call("NtQuerySystemInformation", class, (uintptr_t)list, sizeof(list), (uintptr_t)&got, 0, 0, 0, 0, 0, 0))
		return NULL;
	while (field(at, 0x50) != pid) {
		if (!field32(at, 0))
			return NULL;
		at += field32(at, 0);
	}
	return at;
}

static void process_list(void)
{
	const uint8_t *e;
	uint8_t c[112];
	uint32_t i, threads;
	uint64_t idle;

	e = entry_of(5, (uint64_t)getpid() * 4);
	check(e && !query(SELF, 3, c, sizeof(c)), "this program is in the list");
	if (!e)
		return;
	check(field(e, 0xb8) == field(c, 0x48) && field(e, 0xc8) == field(c, 0x48), "with the memory that it has committed");
	check(field(e, 0x90) && field(e, 0x90) <= field(c, 0x20) + MB && field(e, 0x08) && field(e, 0x78), "and what is in memory");
	check(field32(e, 0x14) >= 2 && field32(e, 0x04) == 1, "with its threads and the most at one time");
	check(field(e, 0x18) && field(e, 0x28) && field32(e, 0x80), "with cycles, time and page faults");
	check(!field(e, 0x68), "the short list has no key");
	{
		const uint8_t *more = e + 0x100 + 0x50 * field32(e, 0x04);

		check(field(e, 0x40) == (uintptr_t)more + 0x170, "a block for the disk and other things comes before the name");
		check(field(more, 0x28) && field(more, 0x50) && !field(more, 0x30), "context switches and cycles are in it");
		check(field(more, 0x158) == field(c, 0x68) && field(more, 0x168), "and shared memory and the number of the program");
	}

	e = entry_of(5, 0);
	threads = e ? field32(e, 4) : 0;
	check(e == list && threads == (uint32_t)sysconf(_SC_NPROCESSORS_ONLN), "the first entry has a thread for each processor");
	check(e && !field(e, 0x38) && !field(e, 0x40), "and no name");
	idle = e ? field(e, 0x30) : 0;
	usleep(100000);
	e = entry_of(5, 0);
	check(idle && e && field(e, 0x30) > idle, "its time is what the processors had nothing to do");

	e = entry_of(5, 4);
	threads = e ? field32(e, 4) : 0;
	check(threads > 2, "the kernel has threads");
	for (i = 0; e && i < threads; i++)
		if (field(e, 0x100 + 0x50 * i + 0x28) != 4 || !field(e, 0x100 + 0x50 * i + 0x30))
			break;
	check(i == threads, "which belong to it");

	e = entry_of(57, (uint64_t)getpid() * 4);
	check(e && field(e, 0x68) == (uint64_t)getpid() * 4, "in the long list the key is the number of the program");
	check(e && field(e, 0x100 + 0x30) == (uint64_t)getpid() * 4, "and there is the thread");
	check(!entry_of(148, 4) && call("NtQuerySystemInformation", 148, (uintptr_t)list, sizeof(list), 0, 0, 0, 0, 0, 0, 0) ==
		      ACCESS_DENIED, "the list with tokens is for administrators");
}

struct name_question {
	uint64_t process;
	uint16_t length, room;
	uint32_t pad;
	uint64_t text;
};

static uint32_t name_of(uint64_t pid, uint16_t length, uint16_t room, uint16_t *text, struct name_question *q, uint32_t size)
{
	uint32_t got = 0;

	*q = (struct name_question){ .process = pid, .length = length, .room = room, .text = (uintptr_t)text };
	return call("NtQuerySystemInformation", 0x58, (uintptr_t)q, size, (uintptr_t)&got, 0, 0, 0, 0, 0, 0);
}

static void names(void)
{
	static const char expected[] = "\\Device\\HarddiskVolume1\\test\\process_memory.exe";
	const uint16_t bytes = 2 * (sizeof(expected) - 1);
	const uint64_t own = (uint64_t)getpid() * 4;
	struct name_question q;
	uint16_t text[300];
	uint32_t i;

	check(!name_of(own, 0, 598, text, &q, 24) && q.length == bytes && q.room == bytes + 2, "the program file by the number");
	for (i = 0; i < sizeof(expected) && text[i] == (uint8_t)expected[i]; i++)
		;
	check(i == sizeof(expected), "is the one of this program");
	check(!name_of(own + 1, 0, 598, text, &q, 24) && q.length == bytes, "the lowest bits do not matter");
	check(name_of(own, 0, 20, text, &q, 24) == LENGTH_MISMATCH && !q.length && q.room == bytes + 2, "too little room says how much it takes");
	check(name_of(own, 4, 598, text, &q, 24) == 0xc000000dU && name_of(own, 0, 599, text, &q, 24) == 0xc000000dU,
	      "the text has to be empty and even");
	check(name_of(own, 0, 598, NULL, &q, 24) == 0xc0000005U, "without a buffer it fails");
	check(name_of(own, 0, 598, text, &q, 16) == LENGTH_MISMATCH && name_of(own, 0, 598, text, &q, 32) == LENGTH_MISMATCH,
	      "the question has one size");
	check(name_of(0, 0, 598, text, &q, 24) == 0xc000000bU && name_of(0x7ffffffc, 0, 598, text, &q, 24) == 0xc000000bU,
	      "nobody has these numbers");
	check(!name_of(4, 0, 598, text, &q, 24) && !q.length && !q.room, "the kernel has no program file");
}

static void ended_program(void)
{
	struct gb_register_process program = {
		.peb_addr = (uintptr_t)list, .image_base = (uintptr_t)ended_program, .image_size = 4096,
		.image_path = "\\Device\\HarddiskVolume1\\test\\child.exe",
	};
	uint64_t id[2] = { 0 }, handle = 0, io[6] = { 0 };
	int ready[2], go[2], status, i;
	pthread_t thread;
	char c = 0;
	pid_t child;

	if (pipe(ready) || pipe(go))
		exit(2);
	child = fork();
	if (!child) {
		uint8_t *at;

		device = open(GLASSBONE_DEVICE_PATH, O_RDWR | O_CLOEXEC);
		if (device < 0 || ioctl(device, GLASSBONE_IOC_REGISTER_PROCESS, &program))
			_exit(1);
		if (write(ready[1], &c, 1) != 1 || read(go[0], &c, 1) != 1)
			_exit(1);
		at = mmap(NULL, 32 * MB, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		if (at == MAP_FAILED || private_memory(at, 32 * MB, GB_PRIVATE_ALLOCATE, READWRITE))
			_exit(1);
		memset(at, 1, 32 * MB);
		pthread_create(&thread, NULL, busy, NULL);
		pthread_join(thread, NULL);
		for (i = 0; i < 20; i++)
			if (pread(open("/proc/self/exe", O_RDONLY), &c, 1, 0) != 1)
				_exit(1);
		_exit(7);
	}
	if (read(ready[0], &c, 1) != 1)
		exit(2);
	id[0] = (uint64_t)child * 4;
	check(!call("NtOpenProcess", (uintptr_t)&handle, ALL_PROCESS, 0, (uintptr_t)id, 0, 0, 0, 0, 0, 0), "open the child");
	if (write(go[1], &c, 1) != 1)
		exit(2);
	check(waitpid(child, &status, 0) == child && WEXITSTATUS(status) == 7, "the child has ended");
	usleep(200000); /* its memory records go in a worker */
	check(time_of(handle) >= 150, "its time stays");
	measure(handle, now);
	check(!now[SET] && !now[COMMIT] && !now[VIRTUAL], "its memory is gone");
	check(now[PEAK_SET] >= 32 * MB && now[PEAK] >= 32 * MB, "the most that it had stays");
	check(!query(handle, 2, io, sizeof(io)) && io[0] >= 20, "and what it has read");
	close_handle(handle);
}

int main(void)
{
	struct gb_register_process program = {
		.peb_addr = (uintptr_t)list, .image_base = (uintptr_t)main, .image_size = 4096,
		.image_path = "\\Device\\HarddiskVolume1\\test\\process_memory.exe",
	};

	alarm(60);
	device = open(GLASSBONE_DEVICE_PATH, O_RDWR | O_CLOEXEC);
	if (device < 0 || ioctl(device, GLASSBONE_IOC_REGISTER_PROCESS, &program)) {
		perror(GLASSBONE_DEVICE_PATH);
		return 2;
	}
	lengths();
	own_memory();
	many_allocations();
	sections();
	times();
	process_list();
	names();
	ended_program();
	printf("process_memory: %d passed, %d failed\n", passed, failed);
	return failed != 0;
}
