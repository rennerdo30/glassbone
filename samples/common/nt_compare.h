/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * For tests whose source runs on Windows 11, where it prints the expected file, and against glassbone.ko, which has to
 * print the same. The calls have the arguments of the system services, as 64-bit numbers.
 */
#ifndef GLASSBONE_NT_COMPARE_H
#define GLASSBONE_NT_COMPARE_H

#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PTR(p)          ((uint64_t)(uintptr_t)(p))
#define MOST_ARGUMENTS  16
#define CALL(name, ...) call(name, (uint64_t[MOST_ARGUMENTS]){ __VA_ARGS__ })

#ifdef _WIN32
#include <windows.h>

typedef LONG(NTAPI *nt_call)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t,
			     uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);

static uint32_t call(const char *name, const uint64_t *a)
{
	nt_call f = (nt_call)(void (*)(void))GetProcAddress(GetModuleHandleA("ntdll.dll"), name);

	return f ? (uint32_t)f(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9], a[10], a[11], a[12],
			       a[13], a[14], a[15]) : 0xC0000139U;
}

static int start(void)
{
	return 1;
}

/* A folder for the test's files, as an NT path */
static inline void test_folder(uint16_t *path, size_t room, const char *name)
{
	wchar_t temp[MAX_PATH], full[MAX_PATH] = L"";

	GetTempPathW(MAX_PATH, temp);
	GetLongPathNameW(temp, full, MAX_PATH);
	swprintf((wchar_t *)path, room, L"\\??\\%ls%hs", full, name);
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
	memcpy(request.args, a, MOST_ARGUMENTS * sizeof(*a));
	return ioctl(g_fd, GLASSBONE_IOC_SERVICE_CALL, &request) ? 0xC0000001U : (uint32_t)request.nt_status;
}

static int start(void)
{
	g_fd = open("/dev/glassbone", O_RDWR | O_CLOEXEC);
	return g_fd >= 0;
}

static inline void test_folder(uint16_t *path, size_t room, const char *name)
{
	char text[128];
	size_t i;

	snprintf(text, sizeof(text), "\\??\\C:\\%s", name);
	for (i = 0; text[i] && i + 1 < room; i++)
		path[i] = (uint8_t)text[i];
	path[i] = 0;
}
#endif

static FILE *g_expected;
static unsigned int g_same, g_different;

static inline void say(const char *format, ...)
{
	char line[800], wanted[800];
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

/* With the name of the expected file as argument the lines are compared, without it they are printed. */
static inline int begin_test(int argc, char **argv)
{
	if (!start())
		return 0;
	if (argc > 1) {
		g_expected = fopen(argv[1], "r");
		return g_expected != NULL;
	}
	return 1;
}

static inline int end_test(const char *name)
{
	if (!g_expected)
		return 0;
	if (fgetc(g_expected) != EOF) {
		printf("FAIL Windows has more lines\n");
		g_different++;
	}
	printf("%s: %u lines as on Windows, %u different\n", name, g_same, g_different);
	return g_different != 0;
}

struct nt_text {
	uint16_t length, room;
	uint32_t pad;
	uint64_t text;
};

struct nt_object_attributes {
	uint32_t length, pad;
	uint64_t root, name;
	uint32_t flags, pad2;
	uint64_t sd, qos;
};

struct nt_iosb {
	uint64_t status, info;
};

static size_t units(const uint16_t *s)
{
	size_t n = 0;

	while (s[n])
		n++;
	return n;
}

#define SYNC_NONALERT 0x20U

/* NtCreateFile for a path; the handle or 0, and the status in @status if wanted */
static inline uint64_t open_path(const uint16_t *path, uint32_t access, uint32_t share, uint32_t disposition, uint32_t options,
			  uint32_t *status)
{
	struct nt_text us = { .length = (uint16_t)(units(path) * 2), .room = (uint16_t)(units(path) * 2), .text = PTR(path) };
	struct nt_object_attributes oa = { .length = sizeof(oa), .name = PTR(&us), .flags = 0x40 };
	struct nt_iosb io = { 0 };
	uint64_t h = 0;
	uint32_t st = CALL("NtCreateFile", PTR(&h), access, PTR(&oa), PTR(&io), 0, 0x80, share, disposition, options, 0, 0);

	if (status)
		*status = st;
	return st >> 31 ? 0 : h;
}

#endif
