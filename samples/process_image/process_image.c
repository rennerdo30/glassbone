// SPDX-License-Identifier: GPL-2.0-only
/*
 * NtQueryInformationProcess(ProcessImageFileMapping): was a process started from this file? The answers are
 * those of Windows 11. The test registers itself as a program that was started from a file it makes.
 *
 * cc -O2 -Wall -Wextra -I../../include -o process_image process_image.c
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/types.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "glassbone_uapi.h"

#define IMAGE_FILE_MAPPING   44U
#define NO_ANSWER            0x77U
#define ACCESS_DENIED        0xC0000022U
#define ACCESS_VIOLATION     0xC0000005U
#define INVALID_HANDLE       0xC0000008U
#define TYPE_MISMATCH        0xC0000024U
#define UNSUCCESSFUL         0xC0000001U
#define LENGTH_MISMATCH      0xC0000004U
#define FILE_READ            0x00120089U
#define FILE_RUN             0x001200A0U
#define FILE_RUN_ONLY        0x00000020U
#define FILE_ATTRIBUTES      0x00000080U
#define FOLDER               0x00000021U /* FILE_DIRECTORY_FILE, synchronous */
#define CURRENT_PROCESS      (~0ULL)
#define QUERY_INFORMATION    0x0400U
#define QUERY_LIMITED        0x1000U

static int g_fd, g_pass, g_fail;
static uint8_t g_peb[4096] __attribute__((aligned(4096)));

static void check(int ok, const char *what)
{
	if (ok) {
		g_pass++;
	} else {
		g_fail++;
		printf("FAIL: %s\n", what);
	}
}

static uint32_t service(const char *name, const uint64_t *args, int count)
{
	struct gb_service_lookup lk = { 0 };
	struct gb_service_call req = { 0 };

	snprintf(lk.name, sizeof(lk.name), "%s", name);
	if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_LOOKUP, &lk) || lk.service < 0)
		return 0xDEAD;
	req.service = (uint32_t)lk.service;
	memcpy(req.args, args, count * sizeof(*args));
	if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_CALL, &req))
		return 0xDEAD;
	return (uint32_t)req.nt_status;
}

struct ustr {
	uint16_t length, room;
	uint32_t pad;
	const uint16_t *text;
};

struct attributes {
	uint32_t length, pad0;
	uint64_t root;
	const struct ustr *name;
	uint32_t flags, pad1;
	uint64_t security, quality;
};

static uint64_t open_file(const char *path, uint32_t access, uint32_t options)
{
	uint16_t wide[256];
	struct ustr name = { .text = wide };
	struct attributes oa = { .length = sizeof(oa), .name = &name, .flags = 0x40 };
	uint64_t h = 0, iosb[2] = { 0 };
	size_t i;

	for (i = 0; path[i] && i < 255; i++)
		wide[i] = (uint8_t)path[i];
	name.length = (uint16_t)(2 * i);
	name.room = name.length;
	const uint64_t args[6] = { (uintptr_t)&h, access | 0x00100000U, (uintptr_t)&oa, (uintptr_t)iosb, 7, options };

	return service("NtOpenFile", args, 6) ? 0 : h;
}

static void close_handle(uint64_t h)
{
	struct gb_handle_op op = { .op = GB_HANDLE_OP_CLOSE, .handle = h };

	ioctl(g_fd, GLASSBONE_IOC_HANDLE, &op);
}

static uint32_t ask_sized(uint64_t process, uint64_t file, uint32_t size, uint32_t *length)
{
	uint64_t data[4] = { file };
	const uint64_t args[5] = { process, IMAGE_FILE_MAPPING, (uintptr_t)data, size, (uintptr_t)length };
	uint32_t st;

	*length = NO_ANSWER;
	st = service("NtQueryInformationProcess", args, 5);
	return data[0] == file ? st : 0xBAD;
}

/* Only a yes writes the length, and it is 0. */
static uint32_t ask(uint64_t process, const char *path, uint32_t access, uint32_t options)
{
	uint64_t h = open_file(path, access, options);
	uint32_t length, st = h ? ask_sized(process, h, sizeof(h), &length) : 0xDEAD;

	if (h)
		close_handle(h);
	return st != 0xDEAD && length != (st ? NO_ANSWER : 0) ? 0xBAD : st;
}

static uint64_t open_process(pid_t pid, uint32_t access)
{
	struct attributes oa = { .length = sizeof(oa) };
	uint64_t h = 0, cid[2] = { (uint64_t)pid << 2 };
	const uint64_t args[4] = { (uintptr_t)&h, access, (uintptr_t)&oa, (uintptr_t)cid };

	return service("NtOpenProcess", args, 4) ? 0 : h;
}

static void make_file(const char *path)
{
	int f = open(path, O_CREAT | O_TRUNC | O_WRONLY, 0755);

	if (f < 0 || write(f, "MZ", 2) != 2)
		perror(path);
	close(f);
}

int main(void)
{
	char dir[64], own[96], moved[96], other[96], hard[96], win[4][128];
	struct gb_register_process req = { .peb_addr = (uintptr_t)g_peb, .image_base = 0x400000, .image_size = 4096 };
	uint32_t length, access, size;
	uint64_t h, process, event = 0;
	int gate[2], ready[2], i;
	pid_t child;
	char c = 0;

	g_fd = open(GLASSBONE_DEVICE_PATH, O_RDWR);
	if (g_fd < 0) {
		perror("open " GLASSBONE_DEVICE_PATH);
		return 1;
	}
	snprintf(dir, sizeof(dir), "/var/tmp/gb_image_%d", (int)getpid());
	mkdir(dir, 0755);
	snprintf(own, sizeof(own), "%s/own.exe", dir);
	snprintf(moved, sizeof(moved), "%s/moved.exe", dir);
	snprintf(other, sizeof(other), "%s/other.exe", dir);
	snprintf(hard, sizeof(hard), "%s/hard.exe", dir);
	make_file(own);
	make_file(other);
	if (link(own, hard))
		perror("link");
	{
		const char *all[4] = { own, moved, other, hard };

		for (i = 0; i < 4; i++) {
			char *p;

			snprintf(win[i], sizeof(win[i]), "\\??\\Z:%s", all[i]);
			for (p = win[i]; *p; p++)
				if (*p == '/')
					*p = '\\';
		}
	}

	if (pipe(gate) || pipe(ready))
		return 1;
	child = fork();
	if (!child) {
		/* The program that is asked about */
		close(g_fd);
		g_fd = open(GLASSBONE_DEVICE_PATH, O_RDWR);
		snprintf(req.image_path, sizeof(req.image_path), "%s", win[0]);
		c = ioctl(g_fd, GLASSBONE_IOC_REGISTER_PROCESS, &req) == 0;
		if (c)
			c = ask(CURRENT_PROCESS, win[0], FILE_RUN, 0) == 0 ? 2 : 1;
		if (write(ready[1], &c, 1) != 1)
			_exit(1);
		if (read(gate[0], &c, 1) != 1)
			_exit(1);
		_exit(0);
	}
	if (read(ready[0], &c, 1) != 1)
		c = 0;
	check(c >= 1, "register a program");
	check(c == 2, "a program knows its own file");
	process = open_process(child, QUERY_INFORMATION);
	check(process != 0, "open the program");

	check(ask(process, win[0], FILE_RUN, 0) == 0, "the file of the program");
	check(ask(process, win[0], FILE_RUN_ONLY, 0) == 0, "with nothing but the right to run it");
	check(ask(process, win[0], FILE_READ, 0) == ACCESS_DENIED, "a file that is open for reading");
	check(ask(process, win[0], FILE_ATTRIBUTES, 0) == ACCESS_DENIED, "a file that is open for its attributes");
	check(ask(process, win[3], FILE_RUN, 0) == 0, "another name of the same file");
	check(ask(process, win[2], FILE_RUN, 0) == UNSUCCESSFUL, "a file with the same content");
	*strrchr(win[2], '\\') = 0;
	check(ask(process, win[2], FILE_RUN, FOLDER) == UNSUCCESSFUL, "a folder");
	if (rename(own, moved))
		perror("rename");
	check(ask(process, win[1], FILE_RUN, 0) == 0, "the file after it was renamed");
	make_file(own);
	check(ask(process, win[0], FILE_RUN, 0) == UNSUCCESSFUL, "a new file with the old name");
	check(ask(CURRENT_PROCESS, win[1], FILE_RUN, 0) == UNSUCCESSFUL, "a process without a program");

	h = open_file(win[1], FILE_RUN, 0);
	for (size = 0; size <= 32; size += 4) {
		char text[48];

		snprintf(text, sizeof(text), "%u bytes", size);
		access = ask_sized(process, h, size, &length);
		check(access == (size == 8 ? 0 : LENGTH_MISMATCH), text);
	}
	check(ask_sized(process, 0, 8, &length) == INVALID_HANDLE, "no handle");
	check(ask_sized(process, 0x12344, 8, &length) == INVALID_HANDLE, "a wrong handle");
	check(ask_sized(process, ~0ULL, 8, &length) == TYPE_MISMATCH, "the handle of this process");
	{
		const uint64_t args[5] = { (uintptr_t)&event, 0x1F0003, 0, 1, 0 };

		service("NtCreateEvent", args, 5);
	}
	check(ask_sized(process, event, 8, &length) == TYPE_MISMATCH, "an event");
	{
		const uint64_t none[5] = { process, IMAGE_FILE_MAPPING, 0, 8, 0 };
		const uint64_t bad[5] = { 0x12344, IMAGE_FILE_MAPPING, 16, 8, 0 };
		const uint64_t still[5] = { process, IMAGE_FILE_MAPPING, (uintptr_t)&h, 8, 0 };

		check(service("NtQueryInformationProcess", none, 5) == ACCESS_VIOLATION, "no memory");
		check(service("NtQueryInformationProcess", bad, 5) == ACCESS_VIOLATION, "the memory counts before the process");
		check(service("NtQueryInformationProcess", still, 5) == 0, "nobody wants to know the length");
	}
	check(ask_sized(0x12344, h, 8, &length) == INVALID_HANDLE, "a wrong process");
	check(ask_sized(0x12344, h, 4, &length) == LENGTH_MISMATCH, "the size counts before the process");
	close_handle(process);
	process = open_process(child, QUERY_LIMITED);
	check(ask_sized(process, h, 8, &length) == ACCESS_DENIED, "the limited right to ask is not enough");
	close_handle(process);

	process = open_process(child, QUERY_INFORMATION);
	if (write(gate[1], &c, 1) != 1)
		perror("write");
	waitpid(child, NULL, 0);
	usleep(200000);
	check(ask_sized(process, h, 8, &length) == UNSUCCESSFUL, "a program that has ended");
	close_handle(h);
	close_handle(process);
	unlink(own);
	unlink(moved);
	unlink(other);
	unlink(hard);
	rmdir(dir);
	close(g_fd);
	printf("process_image: %d passed, %d failed\n", g_pass, g_fail);
	return g_fail ? 1 : 0;
}
