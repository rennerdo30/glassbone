// SPDX-License-Identifier: GPL-2.0-only
/*
 * What NtCreateFile thinks of its arguments, before it looks at the file: which options go together and which rights
 * they need. As pipe_services: the same source runs on Windows 11, which printed open_options.expected, and against
 * glassbone.ko, which has to print the same. Everything happens to the null device, which has no other opinion.
 *
 * Windows: cl /O2 open_options.c, then open_options.exe > open_options.expected
 * Linux:   cc -O2 -Wall -Wextra -I../../include -o open_options open_options.c && ./open_options open_options.expected
 */
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define PTR(p)          ((uint64_t)(uintptr_t)(p))
#define CALL(name, ...) call(name, (uint64_t[11]){ __VA_ARGS__ })

#ifdef _WIN32
#include <windows.h>

typedef LONG(NTAPI *nt_call)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t,
			     uint64_t);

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

/*
 * Opens the null device. Whether the arguments are refused is all that counts here: the user's rights on the device
 * come after that.
 */
static const char *try_open_with(uint32_t access, uint32_t attributes, uint32_t share, uint32_t disposition, uint32_t options,
				 uint64_t ea, uint32_t ea_length)
{
	struct iosb io = { 0 };
	uint16_t wide[] = { '\\', 'D', 'e', 'v', 'i', 'c', 'e', '\\', 'N', 'u', 'l', 'l' };
	struct ustr us = { .length = sizeof(wide), .room = sizeof(wide), .text = PTR(wide) };
	struct oattr oa = { .length = sizeof(oa), .name = PTR(&us), .flags = 0x40 };
	uint64_t h = 0;
	uint32_t st = CALL("NtCreateFile", PTR(&h), access, PTR(&oa), PTR(&io), 0, attributes, share, disposition, options, ea,
			   ea_length);

	if (!(st >> 31))
		CALL("NtClose", h);
	return st == 0xC0000005U ? "bad address" : st == 0xC000000DU ? "refused" : "taken";
}

static const char *try_open(uint32_t access, uint32_t attributes, uint32_t share, uint32_t disposition, uint32_t options)
{
	return try_open_with(access, attributes, share, disposition, options, 0, 0);
}

#define OPEN        1U
#define READ_SYNC   0x00100001U
#define DIRECTORY   0x00000001U
#define ALERT       0x00000010U
#define NONALERT    0x00000020U
#define EVERYTHING  0x001F01FFU
#define NO_APPEND   0x001F01FBU
#define EXTENDED    0x10000000U

static const char *try_open_ea(uint32_t options, uint64_t ea, uint32_t ea_length)
{
	return try_open_with(READ_SYNC, 0, 7, OPEN, options, ea, ea_length);
}

/* FILE_CONTAINS_EXTENDED_CREATE_INFORMATION: a structure in place of the extended attributes. CopyFile needs it. */
static void extended(void)
{
	struct {
		uint64_t flags, ea;
		uint32_t ea_length, pad;
		uint64_t more[2];
	} x = { 0 };
	uint32_t length;

	for (length = 0; length <= sizeof(x); length += 8)
		say("extended information of %u bytes: %s", length, try_open_ea(EXTENDED, PTR(&x), length));
	say("without the structure: %s", try_open_ea(EXTENDED, 0, 24));
	x.flags = 1;
	say("the source of a copy: %s", try_open_ea(EXTENDED, PTR(&x), 24));
	x.flags = ~0ULL;
	say("all flags: %s", try_open_ea(EXTENDED, PTR(&x), 24));
	x.ea_length = 20;
	say("attributes in it, only their length: %s", try_open_ea(EXTENDED, PTR(&x), 24));
	say("at a bad address: %s", try_open_ea(EXTENDED, 0x10, 24));
	say("for a folder: %s", try_open_ea(EXTENDED | DIRECTORY, PTR(&x), 24));
}

int main(int argc, char **argv)
{
	uint32_t bit, i;

	if (!start())
		return 1;
	if (argc > 1) {
		g_expected = fopen(argv[1], "r");
		if (!g_expected)
			return 1;
	}
	/* Each option alone: with few rights, with all, and together with FILE_DIRECTORY_FILE */
	for (bit = 0; bit < 32; bit++)
		say("option %08x: %s, with all rights %s, all but to append %s, for a folder %s", 1U << bit,
		    try_open(READ_SYNC, 0, 7, OPEN, 1U << bit), try_open(EVERYTHING, 0, 7, OPEN, 1U << bit),
		    try_open(NO_APPEND, 0, 7, OPEN, 1U << bit), try_open(NO_APPEND, 0, 7, OPEN, 1U << bit | DIRECTORY));
	/* Each right alone, for a synchronous file and one that goes with its handle */
	for (bit = 0; bit < 32; bit++)
		say("right %08x: %s, synchronous %s, delete on close %s, unbuffered %s", 1U << bit, try_open(1U << bit, 0, 7, OPEN, 0),
		    try_open(1U << bit, 0, 7, OPEN, NONALERT), try_open(1U << bit, 0, 7, OPEN, 0x1000), try_open(1U << bit, 0, 7, OPEN, 8));
	say("both ways of being synchronous: %s", try_open(READ_SYNC, 0, 7, OPEN, ALERT | NONALERT));
	say("oplock filter and complete if oplocked: %s", try_open(READ_SYNC, 0, 7, OPEN, 0x00100000 | 0x100));
	for (i = 0; i < 8; i++)
		say("disposition %u: %s, for a folder %s", i, try_open(EVERYTHING, 0, 7, i, 0), try_open(EVERYTHING, 0, 7, i, DIRECTORY));
	for (bit = 0; bit < 32; bit++)
		say("share %x: %s, attribute: %s", 1U << bit, try_open(READ_SYNC, 0, 1U << bit, OPEN, 0),
		    try_open(READ_SYNC, 1U << bit, 7, OPEN, 0));
	extended();
	if (!g_expected)
		return 0;
	if (fgetc(g_expected) != EOF) {
		printf("FAIL Windows has more lines\n");
		g_different++;
	}
	printf("open_options: %u lines as on Windows, %u different\n", g_same, g_different);
	return g_different != 0;
}
