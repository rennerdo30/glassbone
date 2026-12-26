// SPDX-License-Identifier: GPL-2.0-only
/* cc -O2 -Wall -Wextra -Werror -Iinclude samples/file_names/file_names.c -o file_names
 * File names that are more than ASCII: made, listed, opened in another case, renamed. The lists and the
 * statuses are those of NTFS on Windows 11. Needs a booted module; makes a folder in C:\ and removes it.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <unistd.h>

#include "glassbone_uapi.h"

#define PTR(p) ((uintptr_t)(p))
#define CALL(name, ...) service(name, (struct gb_service_call){ .args = { __VA_ARGS__ } })
#define COUNT(a) (sizeof(a) / sizeof(*(a)))

#define NAME_INVALID 0xc0000033U
#define NAME_NOT_FOUND 0xc0000034U
#define LENGTH_MISMATCH 0xc0000004U
#define INVALID_REQUEST 0xc0000010U
#define NO_SUCH_FILE 0xc000000fU
#define BUFFER_OVERFLOW 0x80000005U

#define READ_WRITE_DELETE 0x00110183U /* SYNCHRONIZE, DELETE, attributes, read and write data */
#define LIST 0x00100001U
#define ATTRIBUTES 0x00100080U
#define OPEN 1U
#define CREATE 2U
#define FOLDER 0x21U
#define FILE_ONLY 0x60U
#define DELETE_AFTER 0x1000U
#define ANY 0x20U
#define BY_ID 0x2000U
#define NAME_CLASS 9U
#define RENAME_CLASS 10U
#define NAMES_CLASS 12U
#define PATH_UNITS 2048U

static int dev, passed, failed;
static uint16_t base[64]; /* \??\C:\gb-names-<pid> */

static const uint16_t *const names[] = {
	u"plain", u"a.txt", u"b.TXT", u"c.txt2", u"\u00e4pfel.txt", u"\u00d6l", u"\u65e5\u672c.txt", u"\U0001f600.txt",
	u"stra\u00dfe", u"\u0250x", u"half\xd800.x", u"two.dots.txt",
};

static void check(int ok, const char *what)
{
	if (ok) {
		passed++;
	} else {
		failed++;
		printf("FAIL: %s (errno %d)\n", what, errno);
	}
}

static uint32_t service(const char *name, struct gb_service_call call)
{
	struct gb_service_lookup lookup = { 0 };

	snprintf(lookup.name, sizeof(lookup.name), "%s", name);
	if (ioctl(dev, GLASSBONE_IOC_SERVICE_LOOKUP, &lookup) || lookup.service < 0)
		return UINT32_MAX;
	call.service = lookup.service;
	if (ioctl(dev, GLASSBONE_IOC_SERVICE_CALL, &call))
		return UINT32_MAX;
	return call.nt_status;
}

static size_t units(const uint16_t *s)
{
	size_t n = 0;

	while (s[n])
		n++;
	return n;
}

static void show(const uint16_t *s, size_t n)
{
	size_t i;

	for (i = 0; i < n; i++)
		printf(s[i] < 128 ? "%c" : "{%x}", s[i]);
}

static uint32_t open_units(uint64_t root, const uint16_t *name, size_t n, uint32_t access, uint32_t how, uint32_t options,
			   uint64_t *h)
{
	struct { uint16_t len, max; uint32_t pad; uint64_t text; } us = { n * 2, n * 2, 0, PTR(name) };
	uint64_t oa[6] = { sizeof(oa), root, PTR(&us), 0x40 }, io[2];

	*h = 0;
	return CALL("NtCreateFile", PTR(h), access, PTR(oa), PTR(io), 0, 0x80, 7, how, options);
}

/* A file in the test's folder */
static uint32_t open_file(const uint16_t *name, uint32_t access, uint32_t how, uint32_t options, uint64_t *h)
{
	uint16_t path[PATH_UNITS];
	size_t n = units(base), m = units(name);

	memcpy(path, base, n * 2);
	path[n++] = '\\';
	memcpy(path + n, name, m * 2);
	return open_units(0, path, n + m, access, how, options, h);
}

static void leave(uint64_t h)
{
	struct gb_handle_op op = { .op = GB_HANDLE_OP_CLOSE, .handle = h };

	ioctl(dev, GLASSBONE_IOC_HANDLE, &op);
}

static uint32_t name_of(uint64_t h, uint16_t *name, uint32_t room, uint32_t *length)
{
	static struct { uint32_t length; uint16_t text[PATH_UNITS]; } info;
	uint64_t io[2] = { 0 };
	uint32_t st;

	memset(&info, 0, sizeof(info));
	st = CALL("NtQueryInformationFile", h, PTR(io), PTR(&info), room, NAME_CLASS);
	*length = info.length;
	memcpy(name, info.text, sizeof(info.text));
	return st;
}

/* Whether the name of the open file ends with "\" and @want */
static int is_called(uint64_t h, const uint16_t *want)
{
	uint16_t got[PATH_UNITS];
	uint32_t length;
	size_t n = units(want);

	if (name_of(h, got, 4 + sizeof(got), &length) || length / 2 < n + 1 || got[length / 2 - n - 1] != '\\' ||
	    memcmp(got + length / 2 - n, want, n * 2)) {
		printf("  the name is ");
		show(got, length / 2);
		printf("\n");
		return 0;
	}
	return 1;
}

/* What a query with this pattern returns, one name after the other with a slash behind each */
static uint32_t list(const uint16_t *pattern, int with_pattern, uint16_t *out, size_t cap)
{
	static uint8_t b[256];
	struct { uint16_t len, max; uint32_t pad; uint64_t text; } us = { units(pattern) * 2, units(pattern) * 2, 0, PTR(pattern) };
	uint64_t h, io[2];
	size_t n = 0;
	uint32_t st = open_units(0, base, units(base), LIST, OPEN, FOLDER, &h), first = 1, total = 0;

	while (!st) {
		uint8_t *p = b;

		st = CALL("NtQueryDirectoryFile", h, 0, 0, 0, PTR(io), PTR(b), sizeof(b), NAMES_CLASS, 0,
			  with_pattern ? PTR(&us) : 0, first);
		if (st)
			break;
		first = 0;
		for (;;) {
			uint32_t next, bytes;

			memcpy(&next, p, 4);
			memcpy(&bytes, p + 8, 4);
			if (n + bytes / 2 + 2 > cap)
				break;
			memcpy(out + n, p + 12, bytes);
			n += bytes / 2;
			out[n++] = '/';
			total++;
			if (!next)
				break;
			p += next;
		}
	}
	out[n] = 0;
	leave(h);
	return total ? 0 : st;
}

static void expect(const uint16_t *pattern, int with_pattern, const uint16_t *want, const char *what)
{
	uint16_t got[1024];
	uint32_t st = list(pattern, with_pattern, got, COUNT(got));
	int ok = !st && units(got) == units(want) && !memcmp(got, want, units(want) * 2);

	if (!ok) {
		printf("  %08x: ", st);
		show(got, units(got));
		printf("\n");
	}
	check(ok, what);
}

static void test_lists(void)
{
	static const uint16_t all[] = u"./../a.txt/b.TXT/c.txt2/half\xd800.x/plain/stra\u00dfe/two.dots.txt/"
				      u"\u00e4pfel.txt/\u00d6l/\u0250x/\u65e5\u672c.txt/\U0001f600.txt/";
	uint16_t got[1024];

	expect(u"", 0, all, "a folder lists its names in the order of Windows");
	expect(u"", 1, all, "an empty pattern is none");
	expect(u"*", 1, all, "* is every name");
	expect(u"*.*", 1, u"./../a.txt/b.TXT/c.txt2/half\xd800.x/two.dots.txt/\u00e4pfel.txt/\u65e5\u672c.txt/\U0001f600.txt/",
	       "*.* is every name with a dot");
	expect(u"*.txt", 1, u"a.txt/b.TXT/two.dots.txt/\u00e4pfel.txt/\u65e5\u672c.txt/\U0001f600.txt/", "*.txt in any case");
	expect(u"<.txt", 1, u"a.txt/b.TXT/two.dots.txt/\u00e4pfel.txt/\u65e5\u672c.txt/\U0001f600.txt/", "<.txt");
	expect(u"\u00c4*", 1, u"\u00e4pfel.txt/", "a capital umlaut finds the small one");
	expect(u"\u00f6?", 1, u"\u00d6l/", "and the other way round");
	expect(u"?.txt", 1, u"a.txt/b.TXT/", "? is one character");
	expect(u"??.txt", 1, u"\u65e5\u672c.txt/\U0001f600.txt/", "a character beyond 16 bits counts as two");
	expect(u">>>>>.txt", 1, u"a.txt/b.TXT/\u00e4pfel.txt/\u65e5\u672c.txt/\U0001f600.txt/", "> is one character or none");
	expect(u"PLAIN", 1, u"plain/", "a name finds itself");
	check(list(u"nothing", 1, got, COUNT(got)) == NO_SUCH_FILE, "nothing is no such file");
}

static int opens_as(const uint16_t *asked, int file)
{
	uint64_t h;
	int ok = !open_file(asked, READ_WRITE_DELETE, OPEN, FILE_ONLY, &h) && is_called(h, names[file]);

	leave(h);
	return ok;
}

static void test_opens(void)
{
	uint64_t h, other;

	check(opens_as(u"\u00c4PFEL.TXT", 4) && opens_as(u"\u00f6L", 5) && opens_as(u"\u65e5\u672c.TXT", 6), "opened in another case");
	check(opens_as(u"STRA\u00dfE", 8) && open_file(u"STRASSE", ATTRIBUTES, OPEN, ANY, &h) == NAME_NOT_FOUND,
	      "a sharp s is no double s");
	check(opens_as(u"\u2c6fX", 9), "a case that has another length in UTF-8");
	check(opens_as(u"half\xd800.X", 10) && open_file(u"halfx.x", ATTRIBUTES, OPEN, ANY, &h) == NAME_NOT_FOUND,
	      "half a character is a name of its own");
	check(open_file(u"\u00e4", READ_WRITE_DELETE, CREATE, FILE_ONLY | DELETE_AFTER, &h) == 0 &&
	      open_file(u"\u00fc", READ_WRITE_DELETE, CREATE, FILE_ONLY | DELETE_AFTER, &other) == 0, "two umlauts are two files");
	leave(h);
	leave(other);
	check(open_units(0, u"\\??\\C:\\a\0b", 10, ATTRIBUTES, OPEN, ANY, &h) == NAME_INVALID, "no name has a zero in it");
}

static void test_rename(void)
{
	static const uint16_t to[] = u"\u00dcber \u4eca\u65e5.txt";
	struct { uint32_t replace, pad; uint64_t root; uint32_t bytes; uint16_t text[32]; } info = { .bytes = sizeof(to) - 2 };
	uint64_t h, io[2];

	memcpy(info.text, to, sizeof(to));
	check(!open_file(u"old.txt", READ_WRITE_DELETE, CREATE, FILE_ONLY, &h), "a file to rename");
	check(!CALL("NtSetInformationFile", h, PTR(io), PTR(&info), 20 + info.bytes, RENAME_CLASS) && is_called(h, to),
	      "renamed to a name with umlauts");
	leave(h);
	check(!open_file(u"\u00fcBER \u4eca\u65e5.TXT", READ_WRITE_DELETE, OPEN, FILE_ONLY | DELETE_AFTER, &h) && is_called(h, to),
	      "and found under it");
	leave(h);
}

/* The end of a program closes its handles. */
static void test_exit(void)
{
	pid_t child = fork();
	uint64_t h;
	int status = 1, tries;

	if (!child) {
		close(dev);
		dev = open("/dev/glassbone", O_RDWR);
		_exit(open_file(u"\u00e4 at the end", READ_WRITE_DELETE, CREATE, FILE_ONLY | DELETE_AFTER, &h) != 0);
	}
	waitpid(child, &status, 0);
	check(WIFEXITED(status) && !WEXITSTATUS(status), "a program makes a file that is deleted with its handle");
	for (tries = 0; tries < 100 && !open_file(u"\u00e4 at the end", ATTRIBUTES, OPEN, ANY, &h); tries++) {
		leave(h);
		usleep(10000);
	}
	check(tries < 100, "it goes with the program");
}

static void test_long_path(void)
{
	uint64_t folder[10], h = 0;
	uint16_t part[100], path[PATH_UNITS];
	size_t i, n = units(base);
	int ok = 1;

	for (i = 0; i < COUNT(part); i++)
		part[i] = 0xe4;
	memcpy(path, base, n * 2);
	for (i = 0; i < COUNT(folder); i++) {
		path[n++] = '\\';
		memcpy(path + n, part, sizeof(part));
		n += COUNT(part);
		ok &= !open_units(0, path, n, LIST | 0x10000, CREATE, FOLDER | DELETE_AFTER, &folder[i]);
	}
	check(ok, "a path of a thousand characters");
	path[n++] = '\\';
	path[n++] = 0xf6;
	path[n] = 0;
	check(!open_units(0, path, n, READ_WRITE_DELETE, CREATE, FILE_ONLY | DELETE_AFTER, &h) && is_called(h, u"\u00f6"),
	      "and a file at its end");
	leave(h);
	for (i = COUNT(folder); i--;)
		leave(folder[i]);
	check(open_units(0, path, units(base) + 1 + COUNT(part), LIST, OPEN, FOLDER, &h) == NAME_NOT_FOUND, "and gone again");
}

static void test_volumes(void)
{
	static const uint16_t *const roots[] = { u"\\??\\C:\\", u"\\??\\Volume{4742564f-0000-4000-8000-000000000001}\\",
						 u"\\Device\\HarddiskVolume1\\" };
	static const uint16_t *const volumes[] = { u"\\??\\C:", u"\\??\\Volume{4742564f-0000-4000-8000-000000000001}",
						   u"\\Device\\HarddiskVolume1" };
	static const uint16_t device[] = u"\\Device\\HarddiskVolume1\\";
	struct { uint16_t len, max; uint32_t pad; uint64_t text; uint16_t room[256]; } object;
	uint16_t name[PATH_UNITS];
	uint32_t length, got;
	uint64_t h;
	size_t i;
	int ok = 1;

	for (i = 0; i < COUNT(roots); i++) {
		ok &= !open_units(0, roots[i], units(roots[i]), LIST, OPEN, FOLDER, &h);
		ok &= !name_of(h, name, 4096, &length) && length == 2 && name[0] == '\\';
		ok &= !name_of(h, name, 8, &length) && name_of(h, name, 4, &length) == LENGTH_MISMATCH;
		ok &= !CALL("NtQueryObject", h, 1, PTR(&object), sizeof(object), PTR(&got)) && object.len == sizeof(device) - 2 &&
		      !memcmp((void *)(uintptr_t)object.text, device, object.len);
		leave(h);
	}
	check(ok, "the top folder of a volume is called \\, however it is opened");
	for (i = 0, ok = 1; i < COUNT(volumes); i++) {
		ok &= !open_units(0, volumes[i], units(volumes[i]), ATTRIBUTES, OPEN, i ? ANY : FOLDER, &h);
		ok &= name_of(h, name, 4096, &length) == INVALID_REQUEST && name_of(h, name, 4, &length) == LENGTH_MISMATCH;
		ok &= !CALL("NtQueryObject", h, 1, PTR(&object), sizeof(object), PTR(&got)) && object.len == sizeof(device) - 4 &&
		      !memcmp((void *)(uintptr_t)object.text, device, object.len);
		leave(h);
	}
	check(ok, "a volume itself has no name on it");
	check(!open_file(names[0], ATTRIBUTES, OPEN, ANY, &h) && name_of(h, name, 10, &length) == BUFFER_OVERFLOW &&
	      length > 6 && name[0] == '\\' && name[1] && name[2] && !name[3], "a short buffer has the start of the name");
	leave(h);
}

int main(void)
{
	char text[64];
	uint64_t folder, h;
	size_t i;
	int ok = 1;

	setvbuf(stdout, NULL, _IONBF, 0);
	dev = open("/dev/glassbone", O_RDWR);
	if (dev < 0) {
		perror("/dev/glassbone");
		return 1;
	}
	snprintf(text, sizeof(text), "\\??\\C:\\gb-names-%d", getpid());
	for (i = 0; text[i]; i++)
		base[i] = text[i];
	check(!open_units(0, base, units(base), LIST | 0x10000, CREATE, FOLDER, &folder), "a folder for the files");
	leave(folder);
	for (i = 0; i < COUNT(names); i++) {
		ok &= !open_file(names[i], READ_WRITE_DELETE, CREATE, FILE_ONLY, &h) && is_called(h, names[i]);
		leave(h);
	}
	check(ok, "twelve files are made");
	test_lists();
	test_opens();
	test_rename();
	test_exit();
	test_long_path();
	test_volumes();
	for (i = 0, ok = 1; i < COUNT(names); i++) {
		ok &= !open_file(names[i], READ_WRITE_DELETE, OPEN, FILE_ONLY | DELETE_AFTER, &h);
		leave(h);
	}
	check(ok, "every file is found and removed");
	check(!open_units(0, base, units(base), LIST | 0x10000, OPEN, FOLDER | DELETE_AFTER, &folder), "and the folder");
	leave(folder);
	check(open_units(0, base, units(base), LIST, OPEN, FOLDER, &folder) == NAME_NOT_FOUND, "nothing is left");
	printf("file_names: %d passed, %d failed\n", passed, failed);
	return failed != 0;
}
