// SPDX-License-Identifier: GPL-2.0-only
/*
 * The null device, told line by line. As pipe_services: the same source runs on Windows 11, which printed
 * null_device.expected, and against glassbone.ko, which has to print the same.
 *
 * Windows: cl /O2 null_device.c, then null_device.exe > null_device.expected
 * Linux:   cc -O2 -Wall -Wextra -I../../include -o null_device null_device.c && ./null_device null_device.expected
 */
#ifndef _WIN32
#define _GNU_SOURCE
#endif
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define PTR(p)          ((uint64_t)(uintptr_t)(p))
#define CALL(name, ...) call(name, (uint64_t[11]){ __VA_ARGS__ })

#ifdef _WIN32
#include <windows.h>

typedef LONG (NTAPI *nt_call)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t,
			      uint64_t, uint64_t);

static uint32_t call(const char *name, const uint64_t *a)
{
	nt_call f = (nt_call)GetProcAddress(GetModuleHandleA("ntdll.dll"), name);

	return f ? (uint32_t)f(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9], a[10]) : 0xC0000139U;
}

static int start(void)
{
	return 1;
}
#else
#include <fcntl.h>
#include <sys/ioctl.h>

#include "glassbone_uapi.h"

static int g_fd;

static uint32_t call(const char *name, const uint64_t *a)
{
	struct gb_service_lookup lookup = { 0 };
	struct gb_service_call request = { 0 };

	if (!strcmp(name, "NtClose")) {
		struct gb_handle_op op = { .op = GB_HANDLE_OP_CLOSE, .handle = a[0] };

		return ioctl(g_fd, GLASSBONE_IOC_HANDLE, &op) ? 0xC0000001U : (uint32_t)op.nt_status;
	}
	snprintf(lookup.name, sizeof(lookup.name), "%s", name);
	if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_LOOKUP, &lookup) || lookup.service < 0)
		return 0xC0000139U;
	request.service = (uint32_t)lookup.service;
	memcpy(request.args, a, 11 * sizeof(*a));
	return ioctl(g_fd, GLASSBONE_IOC_SERVICE_CALL, &request) ? 0xC0000001U : (uint32_t)request.nt_status;
}

static int start(void)
{
	g_fd = open("/dev/glassbone", O_RDWR | O_CLOEXEC);
	return g_fd >= 0;
}
#endif

static FILE *g_expected;
static unsigned int g_same, g_different;

static void say(const char *format, ...)
{
	char line[600], wanted[600];
	va_list ap;

	va_start(ap, format);
	vsnprintf(line, sizeof(line), format, ap);
	va_end(ap);
	if (!g_expected) {
		printf("%s\n", line);
		return;
	}
	if (!fgets(wanted, sizeof(wanted), g_expected))
		snprintf(wanted, sizeof(wanted), "(no more lines)");
	wanted[strcspn(wanted, "\r\n")] = 0;
	if (!strcmp(line, wanted)) {
		g_same++;
		return;
	}
	g_different++;
	printf("FAIL got:     %s\n     Windows: %s\n", line, wanted);
}

#define UNTOUCHED     0x5555U
#define GENERIC_RW    0xC0100080U
#define GENERIC_R     0x80100080U
#define GENERIC_W     0x40100080U
#define SYNC_NONALERT 0x20U

struct ustr {
	uint16_t length, room;
	uint32_t pad;
	uint64_t text;
};

struct oattr {
	uint32_t length, pad;
	uint64_t root, name;
	uint32_t flags, pad2;
	uint64_t sd, qos;
};

struct iosb {
	uint64_t status, info;
};

static uint64_t open_(const char *what, const char *name, uint32_t access, uint32_t disposition, uint32_t options)
{
	struct iosb io = { UNTOUCHED, UNTOUCHED };
	uint16_t wide[80];
	struct ustr us = { 0 };
	struct oattr oa = { 0 };
	uint64_t h = 0;
	uint32_t st;
	size_t i;

	for (i = 0; name[i]; i++)
		wide[i] = (uint8_t)name[i];
	us.length = us.room = (uint16_t)(i * 2);
	us.text = PTR(wide);
	oa.length = sizeof(oa);
	oa.name = PTR(&us);
	oa.flags = 0x40;
	st = CALL("NtCreateFile", PTR(&h), access, PTR(&oa), PTR(&io), 0, 0, 3, disposition, options, 0, 0);
	say("%s: open %08x block %x/%x", what, st, (uint32_t)io.status, (uint32_t)io.info);
	return st >> 31 ? 0 : h;
}

static void rd(const char *what, uint64_t h, uint32_t length)
{
	struct iosb io = { UNTOUCHED, UNTOUCHED };
	char data[32] = "";
	uint32_t st = CALL("NtReadFile", h, 0, 0, 0, PTR(&io), PTR(data), length, 0, 0);

	say("%s: read %u %08x block %x/%x", what, length, st, (uint32_t)io.status, (uint32_t)io.info);
}

static void wr(const char *what, uint64_t h, uint32_t length)
{
	struct iosb io = { UNTOUCHED, UNTOUCHED };
	char data[32] = "";
	uint32_t st = CALL("NtWriteFile", h, 0, 0, 0, PTR(&io), PTR(data), length, 0, 0);

	say("%s: write %u %08x block %x/%x", what, length, st, (uint32_t)io.status, (uint32_t)io.info);
}

static void info(const char *what, const char *call_name, uint64_t h, uint32_t class, uint32_t length)
{
	struct iosb io = { UNTOUCHED, UNTOUCHED };
	uint32_t v[40] = { 0 }, st, i;
	char text[400];
	int at = 0;

	st = CALL(call_name, h, PTR(&io), PTR(v), length, class);
	for (i = 0; i < length / 4 && i < 12; i++)
		at += snprintf(text + at, sizeof(text) - (size_t)at, " %x", v[i]);
	text[at] = 0;
	say("%s: %s %u %08x block %x/%x%s", what, call_name + 7, class, st, (uint32_t)io.status, (uint32_t)io.info, text);
}

/* How a file announces the end of a request (SetFileCompletionNotificationModes): lsass does not start without */
static void modes(const char *what, uint64_t h)
{
	static const uint32_t asked[] = { 0, 2, 0, 4, 1, 8, 0xFFFFFFFF };
	struct iosb io = { UNTOUCHED, UNTOUCHED };
	uint32_t i, st, now;

	for (i = 0; i < sizeof(asked) / sizeof(asked[0]); i++) {
		uint32_t v[2] = { asked[i], 0 };

		st = CALL("NtSetInformationFile", h, PTR(&io), PTR(v), 4, 41);
		v[0] = UNTOUCHED;
		now = CALL("NtQueryInformationFile", h, PTR(&io), PTR(v), 4, 41);
		say("%s: modes %x %08x, now %08x %x", what, asked[i], st, now, v[0]);
	}
	st = CALL("NtSetInformationFile", h, PTR(&io), PTR(asked), 2, 41);
	say("%s: half of the modes %08x", what, st);
}

int main(int argc, char **argv)
{
	uint64_t h, r, w, a;
	struct iosb io = { UNTOUCHED, UNTOUCHED };
	uint64_t v[2] = { 0 }, dup = 0;
	int64_t now = 0;
	uint32_t st;

	if (!start())
		return 1;
	if (argc > 1) {
		g_expected = fopen(argv[1], "r");
		if (!g_expected)
			return 1;
	}
	h = open_("the device", "\\Device\\Null", GENERIC_RW, 1, SYNC_NONALERT);
	CALL("NtClose", h);
	h = open_("a file in it", "\\Device\\Null\\x", GENERIC_RW, 1, SYNC_NONALERT);
	h = open_("create", "\\??\\NUL", GENERIC_RW, 2, SYNC_NONALERT);
	CALL("NtClose", h);
	h = open_("overwrite", "\\??\\nul", GENERIC_RW, 5, SYNC_NONALERT | 0x40);
	CALL("NtClose", h);
	h = open_("as a folder", "\\??\\NUL", GENERIC_RW, 1, SYNC_NONALERT | 1);
	CALL("NtClose", h);
	h = open_("by its short name", "\\??\\NUL", GENERIC_RW, 1, SYNC_NONALERT);
	r = open_("to read", "\\??\\NUL", GENERIC_R, 1, SYNC_NONALERT);
	w = open_("to write", "\\??\\NUL", GENERIC_W, 1, SYNC_NONALERT);
	a = open_("asynchronous", "\\??\\NUL", GENERIC_RW, 1, 0);
	rd("both", h, 8);
	rd("both", h, 0);
	wr("both", h, 8);
	wr("both", h, 0);
	rd("only write", w, 8);
	wr("only read", r, 8);
	rd("asynchronous", a, 8);
	wr("asynchronous", a, 8);
	st = CALL("NtWaitForSingleObject", h, 0, PTR(&now));
	say("wait for the synchronous one: %08x", st);
	info("device", "NtQueryVolumeInformationFile", h, 4, 8);
	info("attributes", "NtQueryVolumeInformationFile", h, 5, 32);
	info("size", "NtQueryVolumeInformationFile", h, 3, 24);
	info("basic", "NtQueryInformationFile", h, 4, 40);
	info("standard", "NtQueryInformationFile", h, 5, 24);
	info("access", "NtQueryInformationFile", h, 8, 4);
	info("name", "NtQueryInformationFile", h, 9, 40);
	info("position", "NtQueryInformationFile", h, 14, 8);
	info("mode", "NtQueryInformationFile", h, 16, 4);
	info("pipe", "NtQueryInformationFile", h, 24, 40);
	st = CALL("NtSetInformationFile", h, PTR(&io), PTR(v), 8, 14);
	say("set the position: %08x block %x/%x", st, (uint32_t)io.status, (uint32_t)io.info);
	io.status = io.info = UNTOUCHED;
	st = CALL("NtSetInformationFile", h, PTR(&io), PTR(v), 8, 20);
	say("set the end: %08x block %x/%x", st, (uint32_t)io.status, (uint32_t)io.info);
	io.status = io.info = UNTOUCHED;
	st = CALL("NtFlushBuffersFile", h, PTR(&io));
	say("flush: %08x block %x/%x", st, (uint32_t)io.status, (uint32_t)io.info);
	io.status = io.info = UNTOUCHED;
	st = CALL("NtDeviceIoControlFile", h, 0, 0, 0, PTR(&io), 0x150000, 0, 0, 0, 0);
	say("control: %08x block %x/%x", st, (uint32_t)io.status, (uint32_t)io.info);
	io.status = io.info = UNTOUCHED;
	st = CALL("NtFsControlFile", h, 0, 0, 0, PTR(&io), 0x11400C, 0, 0, PTR(v), 16);
	say("control of a pipe: %08x block %x/%x", st, (uint32_t)io.status, (uint32_t)io.info);
	st = CALL("NtDuplicateObject", ~0ULL, h, ~0ULL, PTR(&dup), 0, 2, 2);
	say("duplicate: %08x", st);
	wr("the duplicate", dup, 4);
	modes("asynchronous", a);
	modes("synchronous", h);
	CALL("NtClose", dup);
	CALL("NtClose", a);
	CALL("NtClose", w);
	CALL("NtClose", r);
	CALL("NtClose", h);
	if (!g_expected)
		return 0;
	if (fgetc(g_expected) != EOF) {
		printf("FAIL Windows has more lines\n");
		g_different++;
	}
	printf("null_device: %u lines as on Windows, %u different\n", g_same, g_different);
	return g_different != 0;
}
