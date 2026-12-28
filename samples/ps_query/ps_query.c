// SPDX-License-Identifier: GPL-2.0-only
/* Focused SystemProcessInformation ABI test. Run against an idle, freshly
 * loaded glassbone.ko before starting drivers. Registers test metadata only.
 * cc -O2 -Wall -Wextra -pthread -Iinclude samples/ps_query/ps_query.c -o ps_query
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
#include <sys/wait.h>
#include <uchar.h>
#include <unistd.h>

#include "glassbone_uapi.h"

#define EXTENSION 0x170 /* behind the threads of each entry */
#define MISMATCH ((int32_t)0xc0000004)
#define FAULT ((int32_t)0xc0000005)
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x); exit(1); } } while (0)

static int fd;
static uint64_t worker_id;
static pthread_barrier_t gate;
static uint8_t data[1024 * 1024] __attribute__((aligned(8)));

static uint64_t cid(pid_t pid)
{
	return (uint64_t)pid << 2;
}

static int32_t call_status(const char *name, uint64_t a, uint64_t b, uint64_t c, uint64_t d)
{
	struct gb_service_lookup lk = { 0 };
	struct gb_service_call req = { .args = {a, b, c, d} };

	snprintf(lk.name, sizeof(lk.name), "%s", name);
	CHECK(ioctl(fd, GLASSBONE_IOC_SERVICE_LOOKUP, &lk) == 0 && lk.service >= 0);
	req.service = (uint32_t)lk.service;
	CHECK(ioctl(fd, GLASSBONE_IOC_SERVICE_CALL, &req) == 0);
	return req.nt_status;
}

static void service(const char *name, uint64_t a, uint64_t b, uint64_t c, uint64_t d)
{
	CHECK(call_status(name, a, b, c, d) == 0);
}

static uint64_t identify_thread(void)
{
	uint64_t basic[6] = { 0 };

	service("NtQueryInformationThread", (uint64_t)-2, 0, (uintptr_t)basic, sizeof(basic));
	CHECK(basic[2] == cid(getpid()) && basic[3] == cid(gettid()));
	return basic[3];
}

static void *worker(void *unused)
{
	(void)unused;
	worker_id = identify_thread();
	pthread_barrier_wait(&gate);
	pthread_barrier_wait(&gate);
	return NULL;
}

static void register_test_image(const char *name, uint32_t session)
{
	struct gb_register_process req = {
		.peb_addr = (uintptr_t)data,
		.image_base = (uintptr_t)register_test_image,
		.image_size = 4096,
		.flags = GB_PROC_FLAG_HAS_SESSION | (session << GB_PROC_SESSION_SHIFT),
	};

	snprintf(req.image_path, sizeof(req.image_path), "\\Device\\HarddiskVolume1\\test\\%s", name);
	CHECK(ioctl(fd, GLASSBONE_IOC_REGISTER_PROCESS, &req) == 0);
}

static int32_t query(void *buf, uint32_t size, uint32_t *length)
{
	struct gb_nt_syscall req = {
		.ssn = NT_SSN_QUERY_SYSTEM_INFORMATION,
		.args = {5, (uintptr_t)buf, size, (uintptr_t)length},
	};

	CHECK(ioctl(fd, GLASSBONE_IOC_NT_SYSCALL, &req) == 0);
	return req.nt_status;
}

static uint64_t u64_at(const uint8_t *p)
{
	uint64_t v;
	memcpy(&v, p, sizeof(v));
	return v;
}

static uint32_t u32_at(const uint8_t *p)
{
	uint32_t v;
	memcpy(&v, p, sizeof(v));
	return v;
}

/* Decode by ABI offsets, independently of the module's C structs. */
static void snapshot(int registered, uint64_t child, uint64_t worker_tid, uint32_t handles)
{
	static const char16_t parent_name[] = u"a-long-test-\u03a9-name.exe";
	uint32_t need = 0, got = 0, offset = 0, self = 0, children = 0, system = 0, idle = 0;

	CHECK(query(NULL, 0, &need) == MISMATCH && need >= 0x100 && need < sizeof(data));
	memset(data, 0xa5, sizeof(data));
	CHECK(query(data, need - 1, &got) == MISMATCH && got == need);
	for (size_t i = 0; i < sizeof(data); i++)
		CHECK(data[i] == 0xa5);
	CHECK(query((void *)1, need, NULL) == FAULT);
	CHECK(query(data, need, (uint32_t *)1) == FAULT);
	CHECK(query(data, need, NULL) == 0);
	CHECK(query(data, sizeof(data), &got) == 0 && got == need && data[need] == 0xa5);
	while (offset < got) {
		const uint8_t *p = data + offset;
		uint32_t next, count, bytes, name_len, name_cap, tid_mask = 0;
		uint64_t pid, ppid, name;

		CHECK(got - offset >= 0x100);
		next = u32_at(p);
		bytes = next ? next : got - offset;
		CHECK(!(bytes & 7) && bytes >= 0x100 && bytes <= got - offset);
		CHECK(!next || bytes < got - offset);
		count = u32_at(p + 4);
		CHECK(count <= (bytes - 0x100) / 0x50);
		pid = u64_at(p + 0x50);
		ppid = u64_at(p + 0x58);
		name_len = u32_at(p + 0x38) & 0xffff;
		name_cap = u32_at(p + 0x38) >> 16;
		name = u64_at(p + 0x40);
		if (!pid) { /* a thread for each processor, and no name */
			CHECK(!offset && !ppid && !name && !name_len && bytes == 0x100 + 0x50 * count + EXTENSION);
			CHECK(count == (uint32_t)sysconf(_SC_NPROCESSORS_ONLN));
			for (uint32_t i = 0; i < count; i++)
				CHECK(!u64_at(p + 0x100 + 0x50 * i + 0x28));
			idle++;
			offset += bytes;
			continue;
		}
		CHECK(name == (uintptr_t)(p + 0x100 + 0x50 * count + EXTENSION));
		CHECK(u64_at(p + 0x100 + 0x50 * count + 0x168)); /* the number of the program since the start */
		CHECK(name_cap == name_len + 2 && name_cap <= bytes - 0x100 - 0x50 * count - EXTENSION);
		CHECK(!memcmp((void *)(uintptr_t)(name + name_len), "\0", 2));
		for (uint32_t i = 0; i < count; i++) {
			const uint8_t *t = p + 0x100 + 0x50 * i;
			uint64_t tid = u64_at(t + 0x30);

			CHECK(u64_at(t + 0x28) == pid && u64_at(t + 0x10) != 0);
			CHECK(u64_at(t + 0x20) == 0);
			if (pid == 4) { /* the kernel's own */
				CHECK(tid && !(tid & 3));
				continue;
			}
			CHECK(tid == pid || (pid == cid(getpid()) && tid == worker_tid));
			tid_mask |= tid == pid ? 1 : 2;
		}
		if (pid == 4) {
			CHECK(!ppid && count > 2 && !u32_at(p + 0x64));
			system++;
		} else if (pid == cid(getpid())) {
			CHECK(registered && !ppid && u32_at(p + 0x64) == 7);
			CHECK(count == (worker_tid ? 2U : 1U) && tid_mask == (worker_tid ? 3U : 1U));
			CHECK(u32_at(p + 0x60) == handles && u64_at(p + 0x20) != 0);
			CHECK(name_cap == sizeof(parent_name));
			CHECK(!memcmp((void *)(uintptr_t)name, parent_name, sizeof(parent_name)));
			self++;
		} else {
			CHECK(child && pid == child && ppid == cid(getpid()) && count == 1);
			CHECK(u32_at(p + 0x64) == 9 && tid_mask == 1);
			children++;
		}
		offset += bytes;
	}
	CHECK(offset == need && idle == 1 && system == 1 && self == (uint32_t)registered && children == !!child);
}

struct text { uint16_t length, maximum; uint32_t pad; uint64_t at; };

/* The short list (252) names the same processes as the long one, in the same order. */
static void check_short_list(void)
{
	static uint8_t list[256 * 1024] __attribute__((aligned(8)));
	uint32_t need = 0, whole = 0, next, long_next, entries = 0, at = 0, long_at = 0;

	CHECK(call_status("NtQuerySystemInformation", 252, (uintptr_t)list, 0, (uintptr_t)&whole) == MISMATCH && whole > 48);
	CHECK(call_status("NtQuerySystemInformation", 252, (uintptr_t)list, whole - 1, (uintptr_t)&need) == MISMATCH && need == whole);
	service("NtQuerySystemInformation", 5, (uintptr_t)data, sizeof(data), (uintptr_t)&need);
	service("NtQuerySystemInformation", 252, (uintptr_t)list, whole, (uintptr_t)&need);
	CHECK(need == whole && whole % 8 == 0);
	do {
		uint64_t ids[3], long_ids[2], sequence;
		struct text name, long_name;

		memcpy(&next, list + at, 4);
		memcpy(&long_next, data + long_at, 4);
		memcpy(ids, list + at + 8, sizeof(ids));
		memcpy(long_ids, data + long_at + 0x50, sizeof(long_ids));
		memcpy(&name, list + at + 0x20, sizeof(name));
		memcpy(&long_name, data + long_at + 0x38, sizeof(long_name));
		CHECK(ids[0] == long_ids[0] && ids[1] == long_ids[1]);
		CHECK((next ? next : whole - at) == 0x30U + name.maximum);
		CHECK(name.length == long_name.length);
		if (entries) {
			CHECK(name.maximum == ((name.length + 2 + 7) & ~7) && name.at == (uintptr_t)list + at + 0x30);
			CHECK(!memcmp(list + at + 0x30, (const void *)(uintptr_t)long_name.at, name.length + 2U));
			memcpy(&sequence, (const uint8_t *)(uintptr_t)long_name.at - 8, sizeof(sequence));
			CHECK(ids[2] == sequence);
		} else {
			CHECK(!ids[0] && !ids[2] && !name.maximum && !name.at);
		}
		CHECK(!next == !long_next);
		at += next;
		long_at += long_next;
		entries++;
	} while (next);
	CHECK(entries >= 4);
	printf("PASS the short list has the same %u entries as the long one\n", entries);
}

int main(void)
{
	pthread_t thread;
	int ready[2], release[2], status;
	struct gb_handle_op close_op = { .op = GB_HANDLE_OP_CLOSE };
	uint64_t handle = 0, id[2] = {cid(getpid()), 0};
	char signal;
	pid_t child;

	alarm(12);
	fd = open(GLASSBONE_DEVICE_PATH, O_RDWR | O_CLOEXEC);
	CHECK(fd >= 0);
	identify_thread();
	snapshot(0, 0, 0, 0);
	puts("PASS unregistered Linux process with a Ps object is excluded");
	register_test_image("a-long-test-\xce\xa9-name.exe", 7);
	CHECK(pipe(ready) == 0 && pipe(release) == 0);
	child = fork();
	CHECK(child >= 0);
	if (!child) {
		alarm(8);
		close(ready[0]);
		close(release[1]);
		close(fd);
		fd = open(GLASSBONE_DEVICE_PATH, O_RDWR | O_CLOEXEC);
		CHECK(fd >= 0);
		register_test_image("child.exe", 9);
		CHECK(write(ready[1], "x", 1) == 1);
		CHECK(read(release[0], &signal, 1) == 1);
		close(fd);
		_exit(0);
	}
	printf("parent=%d child=%d\n", getpid(), child);
	close(ready[1]);
	close(release[0]);
	CHECK(read(ready[0], &signal, 1) == 1);
	check_short_list();
	service("NtOpenProcess", (uintptr_t)&handle, 0x001fffff, 0, (uintptr_t)id);
	CHECK(handle != 0);
	CHECK(pthread_barrier_init(&gate, NULL, 2) == 0);
	CHECK(pthread_create(&thread, NULL, worker, NULL) == 0);
	pthread_barrier_wait(&gate);
	snapshot(1, cid(child), worker_id, 1);
	puts("PASS UTF-16 name, PID, parent, thread IDs, live handle count and distinct sessions");
	puts("PASS exact size, short buffer guards, invalid pointers and oversized capacity");
	pthread_barrier_wait(&gate);
	CHECK(pthread_join(thread, NULL) == 0);
	pthread_barrier_destroy(&gate);
	close_op.handle = handle;
	CHECK(ioctl(fd, GLASSBONE_IOC_HANDLE, &close_op) == 0 && close_op.nt_status == 0);
	id[0] = cid(child);
	service("NtOpenProcess", (uintptr_t)&handle, 0x1000, 0, (uintptr_t)id);
	CHECK(write(release[1], "x", 1) == 1);
	{
		siginfo_t info = { 0 };
		uint64_t stale = 0, basic[6] = { 0 };
		uint64_t thread_id[2] = { 0, cid(child) };

		CHECK(waitid(P_PID, child, &info, WEXITED | WNOWAIT) == 0 && info.si_pid == child);
		CHECK(call_status("NtOpenProcess", (uintptr_t)&stale, 0x1000, 0,
				  (uintptr_t)id) == (int32_t)0xc000000b && !stale);
		CHECK(call_status("NtOpenThread", (uintptr_t)&stale, 0x800, 0,
				  (uintptr_t)thread_id) == (int32_t)0xc000000b && !stale);
		service("NtQueryInformationProcess", handle, 0, (uintptr_t)basic, sizeof(basic));
		CHECK(basic[4] == cid(child) && basic[5] == cid(getpid()));
		puts("PASS stale CIDs cannot recreate zombie objects, original handle keeps birth identity");
	}
	CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status));
	close_op.handle = handle;
	CHECK(ioctl(fd, GLASSBONE_IOC_HANDLE, &close_op) == 0 && close_op.nt_status == 0);
	snapshot(1, 0, 0, 0);
	puts("PASS terminated worker, exited child and closed handle disappear");
	close(fd);
	return 0;
}
