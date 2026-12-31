// SPDX-License-Identifier: GPL-2.0-only
/*
 * cc -O2 -Wall -Wextra -Werror -pthread -I../../include ps_tls.c -o ps_tls
 * Uses only owned mappings, registered pthreads and one forked child.
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include <linux/types.h>
#include "glassbone_uapi.h"

#define SELF UINT64_MAX
#define BAD_LENGTH ((int32_t)0xc0000004)
#define FAULT ((int32_t)0xc0000005)
#define DENIED ((int32_t)0xc0000022)
#define INVALID ((int32_t)0xc000000d)
#define SET_INFORMATION 0x200
#define LEN(n) (16u + (n) * 24u)
#define PTR(x) ((uint64_t)(uintptr_t)(x))

struct row {
	uint32_t flags, pad;
	uint64_t data, tid;
};

struct request {
	uint32_t flags, op, count, index;
	struct row rows[4];
};

_Static_assert(sizeof(struct row) == 24 && sizeof(struct request) == LEN(4), "x64 layout");

static int fd;
static uint8_t *teb;
static uint64_t vector[4] = { 1, 2, 3, 4 }, replacement[4] = { 0, 0, 0, 55 };
static uint64_t caller_tid;
static pthread_barrier_t ready, release;

#define CHECK(expr) do { \
	if (!(expr)) { \
		fprintf(stderr, "FAIL ps_tls line %d: %s\n", __LINE__, #expr); \
		_exit(1); \
	} \
} while (0)

static int32_t invoke(const char *name, struct gb_service_call *req)
{
	struct gb_service_lookup lk = { 0 };

	snprintf(lk.name, sizeof(lk.name), "%s", name);
	CHECK(ioctl(fd, GLASSBONE_IOC_SERVICE_LOOKUP, &lk) == 0 && lk.service >= 0);
	req->service = lk.service;
	CHECK(ioctl(fd, GLASSBONE_IOC_SERVICE_CALL, req) == 0);
	return req->nt_status;
}

#define CALL(name, ...) invoke(name, &(struct gb_service_call){ .args = { __VA_ARGS__ } })

static void operation(uint32_t op, uint64_t value)
{
	struct gb_handle_op req = { .op = op, .handle = value };

	CHECK(ioctl(fd, GLASSBONE_IOC_HANDLE, &req) == 0 && req.nt_status == 0);
}

static uint64_t open_process(pid_t pid, unsigned int access)
{
	uint64_t id[2] = { (uint64_t)pid << 2, 0 }, handle = 0;

	CHECK(pid > 1 && CALL("NtOpenProcess", PTR(&handle), access, 0, PTR(id)) == 0);
	CHECK(handle);
	return handle;
}

static int32_t set_tls(uint64_t h, void *buf, uint32_t size)
{
	return CALL("NtSetInformationProcess", h, 35, PTR(buf), size);
}

static void store64(uint8_t *p, uint64_t value)
{
	memcpy(p, &value, 8);
}

static uint64_t fetch64(uint8_t *p)
{
	uint64_t value;

	memcpy(&value, p, 8);
	return value;
}

#define ASSIGNED 2 /* flag of an entry that a thread took */

static void check_access(void)
{
	struct request r = { .op = 1, .count = 1, .rows = { { .data = PTR(vector) } } };
	uint64_t h;
	int p[2], status;
	pid_t child;

	CHECK(set_tls(SELF, &r, LEN(1)) == DENIED);
	operation(GB_HANDLE_OP_REGISTER_THREAD, PTR(teb));
	h = open_process(getpid(), 0x400);
	CHECK(set_tls(h, &r, LEN(1)) == DENIED);
	operation(GB_HANDLE_OP_CLOSE, h);
	CHECK(set_tls(SELF, NULL, LEN(1)) == FAULT);
	CHECK(set_tls(SELF, &r, 15) == BAD_LENGTH);
	CHECK(set_tls(SELF, &r, LEN(1) - 1) == BAD_LENGTH);
	CHECK(set_tls(SELF, &r, LEN(1) + 1) == BAD_LENGTH);
	r.op = 2;
	CHECK(set_tls(SELF, &r, LEN(1)) == INVALID);
	r.op = 1;
	r.count = UINT32_MAX;
	CHECK(set_tls(SELF, &r, LEN(1)) == INVALID);
	r.count = 1;
	r.index = UINT32_MAX;
	CHECK(set_tls(SELF, &r, LEN(1)) == INVALID);
	r.index = 0;
	r.flags = 1;
	CHECK(set_tls(SELF, &r, LEN(1)) == INVALID);
	r.flags = 0;
	CHECK(!fetch64(teb + 0x58));

	CHECK(pipe(p) == 0);
	child = fork();
	CHECK(child >= 0);
	if (!child) {
		char b;

		alarm(4);
		close(p[1]);
		_exit(read(p[0], &b, 1) == 1 ? 0 : 1);
	}
	close(p[0]);
	h = open_process(child, SET_INFORMATION);
	CHECK(set_tls(h, &r, LEN(1)) == DENIED);
	operation(GB_HANDLE_OP_CLOSE, h);
	CHECK(write(p[1], "x", 1) == 1);
	close(p[1]);
	CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status));
	h = open_process(getpid(), SET_INFORMATION);
	/* Measured on Windows 11: a thread that has not set up its TLS is left out */
	CHECK(set_tls(h, &r, LEN(1)) == 0);
	CHECK(!r.rows[0].flags && r.rows[0].data == PTR(vector) && !r.rows[0].tid);
	CHECK(!fetch64(teb + 0x58));
	/* and ntdll's mark for "no modules", a vector that is its own address, is no old vector. */
	store64(teb + 0x58, PTR(teb + 0x58));
	CHECK(set_tls(h, &r, LEN(1)) == 0);
	CHECK(r.rows[0].flags == ASSIGNED && !r.rows[0].data && r.rows[0].tid == caller_tid);
	CHECK(fetch64(teb + 0x58) == PTR(vector));
	operation(GB_HANDLE_OP_CLOSE, h);
}

enum role { ACTIVE, EMPTY, HELPER, LEAVING, EXITED };
struct worker {
	_Alignas(8) uint8_t teb[0x2000];
	uint64_t data[4], next[4], tid;
	enum role role;
};

static void *worker(void *arg)
{
	struct worker *w = arg;
	uint64_t info[6];

	w->tid = (uint64_t)syscall(SYS_gettid) << 2;
	w->data[1] = 7;
	w->next[3] = 66;
	if (w->role != EMPTY)
		store64(w->teb + 0x58, PTR(w->data));
	if (w->role != HELPER)
		operation(GB_HANDLE_OP_REGISTER_THREAD, PTR(w->teb));
	CHECK(CALL("NtQueryInformationThread", SELF - 1, 0, PTR(info), sizeof(info), 0) == 0);
	if (w->role == EXITED)
		return NULL;
	if (w->role == LEAVING) {
		struct gb_service_call req = { .args = { SELF - 1, 0x1234 } };

		CHECK(invoke("NtTerminateThread", &req) == 0);
		CHECK(req.args[GB_TERMINATE_ACTION_INDEX] == GB_TERMINATE_EXIT_THREAD);
	}
	pthread_barrier_wait(&ready);
	pthread_barrier_wait(&release);
	return NULL;
}

static void check_threads(void)
{
	struct worker workers[] = { { .role = EMPTY }, { .role = HELPER },
		{ .role = LEAVING }, { .role = ACTIVE }, { .role = EXITED } };
	struct worker *active = &workers[3];
	struct request r;
	pthread_t threads[5];
	uint8_t *bad;
	unsigned int i;

	CHECK(pthread_barrier_init(&ready, NULL, 5) == 0);
	CHECK(pthread_barrier_init(&release, NULL, 5) == 0);
	for (i = 0; i < 5; i++)
		CHECK(pthread_create(&threads[i], NULL, worker, &workers[i]) == 0);
	CHECK(pthread_join(threads[4], NULL) == 0);
	pthread_barrier_wait(&ready);
	/* The first module of the process: the old length is 0, and there is one entry for each
	 * thread that has set up its TLS. The EMPTY one, first in the list, must not get it.
	 */
	r = (struct request){ .op = 1, .count = 2 };
	r.rows[0].data = PTR(replacement);
	r.rows[1].data = PTR(active->next);
	CHECK(set_tls(SELF, &r, LEN(2)) == 0);
	CHECK(r.rows[0].data == PTR(vector) && r.rows[1].data == PTR(active->data));
	CHECK(r.rows[1].flags == ASSIGNED && r.rows[1].tid == active->tid);
	CHECK(!fetch64(workers[0].teb + 0x58) && fetch64(active->teb + 0x58) == PTR(active->next));
	store64(teb + 0x58, PTR(vector));
	store64(active->teb + 0x58, PTR(active->data));

	r = (struct request){ .count = 4, .index = 1 };
	for (i = 0; i < 4; i++)
		r.rows[i] = (struct row){ .flags = 9, .pad = 17, .data = PTR(teb + 320 + i), .tid = 99 };
	CHECK(set_tls(SELF, &r, LEN(4)) == 0);
	CHECK(r.rows[0].flags == ASSIGNED && r.rows[0].data == 2);
	CHECK(r.rows[1].flags == ASSIGNED && r.rows[1].data == 7);
	CHECK(vector[1] == PTR(teb + 320) && active->data[1] == PTR(teb + 321));
	for (i = 2; i < 4; i++)
		CHECK(!r.rows[i].flags && r.rows[i].pad == 17 && r.rows[i].data == PTR(teb + 320 + i));
	/* Only an exchange of whole vectors names the threads. */
	for (i = 0; i < 4; i++)
		CHECK(r.rows[i].tid == 99);
	for (i = 0; i < 5; i++)
		if (&workers[i] != active)
			CHECK(workers[i].data[1] == 7);

	/* A fault on the second destination must precede any first exchange. */
	bad = mmap(NULL, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CHECK(bad != MAP_FAILED);
	r = (struct request){ .op = 1, .count = 2, .index = 3 };
	r.rows[0].data = PTR(replacement);
	r.rows[1].data = PTR(bad);
	CHECK(set_tls(SELF, &r, LEN(2)) == FAULT);
	CHECK(fetch64(teb + 0x58) == PTR(vector) && !replacement[0]);
	CHECK(fetch64(active->teb + 0x58) == PTR(active->data));
	CHECK(munmap(bad, 4096) == 0);
	r.rows[1].data = PTR(active->next);
	CHECK(set_tls(SELF, &r, LEN(2)) == 0);
	CHECK(r.rows[0].data == PTR(vector) && r.rows[1].data == PTR(active->data));
	CHECK(fetch64(teb + 0x58) == PTR(replacement) && !memcmp(vector, replacement, 24));
	CHECK(fetch64(active->teb + 0x58) == PTR(active->next) &&
	      !memcmp(active->data, active->next, 24));
	CHECK(replacement[3] == 55 && active->next[3] == 66);
	pthread_barrier_wait(&release);
	for (i = 0; i < 4; i++)
		CHECK(pthread_join(threads[i], NULL) == 0);
	pthread_barrier_destroy(&ready);
	pthread_barrier_destroy(&release);
}

/* The worker and loader enter exit and exchange concurrently. The backing
 * storage stays owned by main through join so both legal outcomes are safe
 * to inspect. An unused entry must not lose its incoming pointer.
 */
static void *racing_worker(void *arg)
{
	struct worker *w = arg;

	w->tid = (uint64_t)syscall(SYS_gettid) << 2;
	w->data[0] = 77;
	store64(w->teb + 0x58, PTR(w->data));
	operation(GB_HANDLE_OP_REGISTER_THREAD, PTR(w->teb));
	pthread_barrier_wait(&ready);
	return NULL;
}

static void check_exiting_worker(void)
{
	unsigned int i;

	CHECK(pthread_barrier_init(&ready, NULL, 2) == 0);
	for (i = 0; i < 4; i++) {
		struct worker w = { 0 };
		struct request r = { .count = 2 };
		pthread_t thread;

		r.rows[0].data = PTR(teb + 600 + i);
		r.rows[1].data = PTR(teb + 700 + i);
		CHECK(pthread_create(&thread, NULL, racing_worker, &w) == 0);
		pthread_barrier_wait(&ready);
		CHECK(set_tls(SELF, &r, LEN(2)) == 0);
		CHECK(pthread_join(thread, NULL) == 0);
		CHECK(r.rows[0].flags == ASSIGNED);
		if (r.rows[1].flags)
			CHECK(r.rows[1].flags == ASSIGNED && r.rows[1].data == 77 &&
			      w.data[0] == PTR(teb + 700 + i));
		else
			CHECK(r.rows[1].data == PTR(teb + 700 + i) && w.data[0] == 77);
	}
	pthread_barrier_destroy(&ready);
}

static void check_result_pages(void)
{
	uint8_t *p = mmap(NULL, 8192, PROT_READ | PROT_WRITE,
			  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	struct request r = { .count = 1, .index = 3, .rows = { { .data = 0 } } };
	struct {
		uint32_t flags, op, count, index, previous, pad;
		uint64_t row_flags, data, old, tid;
	} separate = { .count = 1, .index = 2, .data = PTR(teb + 500) };

	CHECK(p != MAP_FAILED);
	memcpy(p + 4080, &r, LEN(1));
	CHECK(mprotect(p + 4096, 4096, PROT_READ) == 0);
	CHECK(set_tls(SELF, p + 4080, LEN(1)) == FAULT && replacement[3] == 55);
	CHECK(mprotect(p + 4096, 4096, PROT_READ | PROT_WRITE) == 0);
	CHECK(set_tls(SELF, p + 4080, LEN(1)) == 0);
	memcpy(&r, p + 4080, LEN(1));
	CHECK(!replacement[3] && r.rows[0].flags == ASSIGNED && r.rows[0].data == 55);
	CHECK(munmap(p, 8192) == 0);
	CHECK(set_tls(SELF, &separate, sizeof(separate)) == 0);
	CHECK(separate.row_flags == ASSIGNED && separate.old == 3 &&
	      separate.data == PTR(teb + 500) && replacement[2] == separate.data);
}

static void check_wow64(void)
{
	struct gb_register_process reg = {
		.flags = GB_PROC_FLAG_WOW64, .peb_addr = PTR(teb + 0x5000),
		.wow64_peb_addr = PTR(teb + 0x6000), .image_path = "ps_tls.exe",
	};
	uint8_t *teb32 = teb + 0x2000;
	uint32_t *v = (uint32_t *)(teb + 0x4000), *n = v + 8;
	uint32_t narrow[7] = { 0, 0, 1, 1, 0, (uint32_t)PTR(teb + 80), 0 };
	struct request r = { .count = 1, .index = 1, .rows = { { .data = PTR(teb + 88) } } };

	CHECK(ioctl(fd, GLASSBONE_IOC_REGISTER_PROCESS, &reg) == 0);
	*(uint32_t *)(teb + 0x180c) = 0x2000;
	*(uint32_t *)(teb32 + 0x18) = (uint32_t)PTR(teb32);
	*(uint32_t *)(teb32 + 0x2c) = (uint32_t)PTR(v);
	v[1] = 17;
	CHECK(set_tls(SELF, &r, LEN(1)) == 0);
	CHECK(replacement[1] == PTR(teb + 88) && v[1] == 17);
	CHECK(set_tls(SELF, narrow, sizeof(narrow)) == 0);
	CHECK(narrow[4] == ASSIGNED && narrow[5] == 17);
	CHECK(v[1] == PTR(teb + 80) && replacement[1] == PTR(teb + 88));
	r.flags = 1;
	r.rows[0].data = UINT64_C(0x100000000);
	CHECK(set_tls(SELF, &r, LEN(1)) == FAULT && v[1] == PTR(teb + 80));
	r.op = 1;
	r.index = 2;
	r.rows[0].data = PTR(n);
	n[2] = 123;
	CHECK(set_tls(SELF, &r, LEN(1)) == 0);
	CHECK(r.rows[0].data == PTR(v) && r.rows[0].tid == caller_tid);
	CHECK(*(uint32_t *)(teb32 + 0x2c) == PTR(n) && n[1] == v[1] && n[2] == 123);
	CHECK(fetch64(teb + 0x58) == PTR(replacement));
	*(uint32_t *)(teb + 0x180c) = 0x4000;
	CHECK(set_tls(SELF, narrow, sizeof(narrow)) == FAULT);
}

/* The 32-bit registers of a thread in 64-bit code are where wow64cpu.dll keeps them. A freed slot is zero again. */
static void check_registers32(void)
{
	enum { KIND = 29, FREE_SLOT = 10, BYTES = 0x2cc, CONTROL = 0x10001, INTEGER = 0x10002, SEGMENTS = 0x10004 };
	enum { AT_FS = 0x90, AT_SI = 0xa0, AT_BP = 0xb4, AT_IP = 0xb8 };
	const uint64_t self = UINT64_MAX - 1;
	uint8_t *area = teb + 0x7000, *slots32 = teb + 0x2000 + 0xe10;
	uint32_t context[BYTES / 4], told = 0, slot = 3;

#define FIELD32(p, at) (*(uint32_t *)((uint8_t *)(p) + (at)))
#define ASK(wanted) (memset(context, 0xcc, sizeof(context)), context[0] = (wanted), \
		     CALL("NtQueryInformationThread", self, KIND, PTR(context), BYTES, PTR(&told)))
#define SET() CALL("NtSetInformationThread", self, KIND, PTR(context), BYTES)

	store64(teb + 0x1488, PTR(area));
	FIELD32(area, 4 + AT_FS) = 0x0f; /* of the LDT, as the loader does it */
	FIELD32(area, 4 + AT_SI) = 5;
	FIELD32(area, 4 + AT_BP) = 6;
	FIELD32(area, 4 + AT_IP) = 7;
	CHECK(ASK(CONTROL) == 0 && told == BYTES && context[0] == CONTROL);
	CHECK(FIELD32(context, AT_BP) == 6 && FIELD32(context, AT_IP) == 7 && FIELD32(context, AT_SI) == 0xcccccccc);
	CHECK(ASK(0x100002) == 0 && context[0] == INTEGER && FIELD32(context, AT_SI) == 5 && FIELD32(context, AT_BP) == 0xcccccccc);
	CHECK(ASK(SEGMENTS) == 0 && FIELD32(context, AT_FS) == 0x53);
	CHECK(SET() == 0 && FIELD32(area, 4 + AT_FS) == 0x0f && FIELD32(area, 0) == 1);
	CHECK(ASK(0xc0010001) == 0 && context[0] == 0xd0010001); /* in a service */
	CHECK(ASK(0) == 0 && context[0] == 0x10000 && ASK(0x10040) == INVALID);
	CHECK(CALL("NtQueryInformationThread", self, KIND, PTR(context), BYTES - 4, 0) == BAD_LENGTH);
	context[0] = INTEGER;
	FIELD32(context, AT_SI) = 8;
	FIELD32(context, AT_BP) = 9;
	CHECK(SET() == 0 && FIELD32(area, 4 + AT_SI) == 8 && FIELD32(area, 4 + AT_BP) == 6);
	store64(teb + 0x1488, 0);

	memset(slots32, 0x55, 5 * 4);
	CHECK(CALL("NtSetInformationThread", self, FREE_SLOT, PTR(&slot), sizeof(slot)) == 0);
	CHECK(FIELD32(slots32, 8) == 0x55555555 && !FIELD32(slots32, 12) && FIELD32(slots32, 16) == 0x55555555);
}

int main(void)
{
	alarm(15);
	fd = open(GLASSBONE_DEVICE_PATH, O_RDWR | O_CLOEXEC);
	CHECK(fd >= 0);
	teb = mmap(NULL, 0x8000, PROT_READ | PROT_WRITE,
		   MAP_PRIVATE | MAP_ANONYMOUS | MAP_32BIT, -1, 0);
	CHECK(teb != MAP_FAILED && PTR(teb + 0x8000) <= UINT32_MAX);
	caller_tid = (uint64_t)syscall(SYS_gettid) << 2;
	check_access();
	check_threads();
	check_exiting_worker();
	check_result_pages();
	check_wow64();
	check_registers32();
	close(fd);
	puts("PASS ps_tls: permissions, lifecycle, slot and vector exchange, result pages, WoW64 and its registers");
	return 0;
}
