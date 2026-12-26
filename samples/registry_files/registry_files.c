// SPDX-License-Identifier: GPL-2.0-only
/*
 * Registry files: hives loaded by programs (RegLoadAppKey) and keys saved as a
 * hive (RegSaveKeyEx). The answers were measured on Windows 11.
 *
 *	cc -O2 -Wall -Wextra -Werror -Iinclude samples/registry_files/registry_files.c -o registry_files
 *	registry_files [folder for the files]
 *
 * Needs glassbone.ko after `gbctl boot`. saved15.dat and saved13.dat stay behind:
 * real Windows can load them too.
 */
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "glassbone_uapi.h"

#define PTR(p) ((uint64_t)(uintptr_t)(p))
#define CALL(s, ...) service(s, (uint64_t[11]){ __VA_ARGS__ })

#define SUCCESS            0U
#define ACCESS_DENIED      0xC0000022U
#define NAME_NOT_FOUND     0xC0000034U
#define PATH_NOT_FOUND     0xC000003AU
#define SHARING_VIOLATION  0xC0000043U
#define NO_PRIVILEGE       0xC0000061U
#define INVALID_PARAMETER  0xC000000DU
#define NOT_REGISTRY_FILE  0xC000015CU

#define APP_HIVE           0x10U
#define PROCESS_PRIVATE    0x20U
#define OPEN_READ_ONLY     0x2000U
#define KEY_ALL            0xF003FU
#define KEY_READ_ACCESS    0x20019U
#define VOLATILE           1U
#define NEW_HIVE_BYTES     8192

#define BIG_BYTES          50000U /* four segments in version 1.5 */
#define MANY_KEYS          1203U  /* more than one list holds */
#define MAX_CHARS          300

struct ustr { uint16_t length, maximum; uint32_t pad; uint64_t text; };
struct object { uint64_t length, root, name, attributes, security, quality; };
struct iosb { int64_t status; uint64_t bytes; };

static int fd, passed, failed;
static const char *folder = "/tmp/gb-registry";
static uint8_t big[BIG_BYTES], got[BIG_BYTES + 64];

static uint32_t service(const char *name, const uint64_t *args)
{
	struct gb_service_lookup lookup = { 0 };
	struct gb_service_call call = { 0 };

	strncpy(lookup.name, name, sizeof(lookup.name) - 1);
	if (ioctl(fd, GLASSBONE_IOC_SERVICE_LOOKUP, &lookup) || lookup.service < 0)
		return ~0U;
	call.service = (uint32_t)lookup.service;
	memcpy(call.args, args, 11 * sizeof(*args));
	return ioctl(fd, GLASSBONE_IOC_SERVICE_CALL, &call) ? ~1U : (uint32_t)call.nt_status;
}

static void check(int ok, const char *what)
{
	if (ok)
		passed++;
	else
		failed++;
	if (!ok)
		printf("FAIL %s\n", what);
}

static void check_status(uint32_t st, uint32_t wanted, const char *what)
{
	check(st == wanted, what);
	if (st != wanted)
		printf("     0x%08x instead of 0x%08x\n", st, wanted);
}

/* `text` is ASCII, except that '~' stands for a character no 8-bit name can hold. */
static struct ustr name_of(uint16_t *wide, const char *text)
{
	size_t n = strlen(text), i;

	for (i = 0; i <= n; i++)
		wide[i] = text[i] == '~' ? 0x0142 : (uint8_t)text[i];
	return (struct ustr){ (uint16_t)(2 * n), (uint16_t)(2 * n + 2), 0, PTR(wide) };
}

static void release(uint64_t h)
{
	struct gb_handle_op op = { .op = GB_HANDLE_OP_CLOSE, .handle = h };

	if (h)
		ioctl(fd, GLASSBONE_IOC_HANDLE, &op);
}

static uint32_t key_call(const char *what, uint64_t root, const char *name, uint32_t access, uint32_t options,
			 uint64_t *h)
{
	uint16_t wide[MAX_CHARS];
	struct ustr u = name_of(wide, name);
	struct object oa = { sizeof(oa), root, PTR(&u), 0x40, 0, 0 };

	*h = 0;
	return CALL(what, PTR(h), access, PTR(&oa), 0, 0, options, 0);
}

static uint32_t open_key(uint64_t root, const char *name, uint64_t *h)
{
	return key_call("NtOpenKey", root, name, KEY_READ_ACCESS, 0, h);
}

static uint64_t create_key(uint64_t root, const char *name, uint32_t options)
{
	uint64_t h;

	key_call("NtCreateKey", root, name, KEY_ALL, options, &h);
	return h;
}

static uint32_t set_value(uint64_t key, const char *name, uint32_t type, const void *data, uint32_t len)
{
	uint16_t wide[MAX_CHARS];
	struct ustr u = name_of(wide, name);

	return CALL("NtSetValueKey", key, PTR(&u), 0, type, PTR(data), len);
}

static int has_value(uint64_t key, const char *name, uint32_t type, const void *data, uint32_t len)
{
	uint16_t wide[MAX_CHARS];
	struct ustr u = name_of(wide, name);
	uint32_t need = 0, head[3];

	if (CALL("NtQueryValueKey", key, PTR(&u), 2, PTR(got), sizeof(got), PTR(&need)))
		return 0;
	memcpy(head, got, sizeof(head));
	return head[1] == type && head[2] == len && !memcmp(got + 12, data, len);
}

static uint32_t load(const char *name, const char *file, uint32_t flags, uint32_t access, uint64_t *root)
{
	uint16_t key_wide[MAX_CHARS], file_wide[MAX_CHARS];
	char key_name[100], path[250];
	struct ustr ku, fu;
	struct object key = { sizeof(key), 0, PTR(&ku), 0x40, 0, 0 }, source = { sizeof(source), 0, PTR(&fu), 0x40, 0, 0 };
	char *c;

	snprintf(key_name, sizeof(key_name), "\\REGISTRY\\A\\%s", name);
	snprintf(path, sizeof(path), "\\??\\Z:%s/%s", folder, file);
	for (c = path; *c; c++)
		if (*c == '/')
			*c = '\\';
	ku = name_of(key_wide, key_name);
	fu = name_of(file_wide, path);
	*root = 0;
	return CALL("NtLoadKeyEx", PTR(&key), PTR(&source), flags, 0, 0, access, PTR(root), 0);
}

static const char *path_of(const char *file)
{
	static char path[250];

	snprintf(path, sizeof(path), "%s/%s", folder, file);
	return path;
}

static long size_of(const char *file)
{
	struct stat s;

	return stat(path_of(file), &s) ? -1 : (long)s.st_size;
}

static void put_file(const char *file, size_t bytes)
{
	FILE *f = fopen(path_of(file), "w");

	while (f && bytes--)
		fputc('x', f);
	if (f)
		fclose(f);
}

/* The full name of a key as ASCII */
static const char *name_of_key(uint64_t key)
{
	static char text[MAX_CHARS];
	uint8_t raw[4 + 2 * MAX_CHARS];
	uint32_t need = 0, len = 0, i;

	text[0] = 0;
	if (!CALL("NtQueryKey", key, 3, PTR(raw), sizeof(raw), PTR(&need)))
		memcpy(&len, raw, sizeof(len));
	for (i = 0; i < len / 2 && i + 1 < sizeof(text); i++)
		text[i] = (char)raw[4 + 2 * i];
	text[i] = 0;
	return text;
}

static uint32_t count_keys(uint64_t key)
{
	uint8_t raw[16 + 2 * MAX_CHARS];
	uint32_t n = 0, need;

	while (!CALL("NtEnumerateKey", key, n, 0, PTR(raw), sizeof(raw), PTR(&need)))
		n++;
	return n;
}

static void test_new_files(void)
{
	uint64_t root, other;

	unlink(path_of("new.dat"));
	check_status(load("new", "new.dat", APP_HIVE | OPEN_READ_ONLY, KEY_READ_ACCESS, &root), NAME_NOT_FOUND,
		     "read only, a missing file stays missing");
	check_status(load("new", "nofolder/new.dat", APP_HIVE, KEY_ALL, &root), PATH_NOT_FOUND, "missing folder");
	check_status(load("new", "new.dat", APP_HIVE, KEY_ALL, &root), SUCCESS, "a missing file becomes a new hive");
	check(size_of("new.dat") == NEW_HIVE_BYTES, "a new hive is a header and one bin");
	check(!strcmp(name_of_key(root), "\\REGISTRY\\A\\new"), "the root has the name asked for");
	check_status(open_key(0, "\\REGISTRY\\A\\new", &other), ACCESS_DENIED, "nobody opens an app hive by name");
	release(root);
	check_status(open_key(0, "\\REGISTRY\\A", &other), ACCESS_DENIED, "nor the place where they are");
	put_file("empty.dat", 0);
	check_status(load("empty", "empty.dat", APP_HIVE, KEY_ALL, &root), SUCCESS, "an empty file is a new hive");
	release(root);
	check(size_of("empty.dat") == NEW_HIVE_BYTES, "and is one afterwards");
	put_file("garbage.dat", 2 * 4096);
	check_status(load("garbage", "garbage.dat", APP_HIVE, KEY_ALL, &root), NOT_REGISTRY_FILE, "other files are refused");
}

static void test_life(void)
{
	uint64_t first, second, child, k;
	const uint32_t number = 0x12345678;
	char name[20];
	uint32_t i;

	unlink(path_of("life.dat"));
	check_status(load("first", "life.dat", APP_HIVE, KEY_ALL, &first), SUCCESS, "load a new app hive");
	child = create_key(first, "Child", 0);
	check(child != 0, "create a key in it");
	check(!set_value(child, "big", 3, big, sizeof(big)) && !set_value(child, "", 4, &number, 4) &&
	      !set_value(child, "na~me", 3, big, 5), "set values");
	for (i = 0; i < 40; i++) {
		snprintf(name, sizeof(name), "key %u", i);
		release(create_key(child, name, i % 2 ? VOLATILE : 0));
	}
	check(count_keys(child) == 40, "40 subkeys, half of them volatile");
	check_status(load("second", "life.dat", APP_HIVE, KEY_ALL, &second), SUCCESS, "the same file again");
	check(!strcmp(name_of_key(second), "\\REGISTRY\\A\\first"), "is the same key, under its first name");
	check_status(load("third", "life.dat", APP_HIVE | PROCESS_PRIVATE, KEY_ALL, &k), SHARING_VIOLATION,
		     "a private one needs the file for itself");
	release(second);
	release(first);
	check(!set_value(child, "late", 4, &number, 4), "a key keeps its hive loaded");
	release(child);

	check_status(load("again", "life.dat", APP_HIVE, KEY_ALL, &first), SUCCESS, "load it again");
	check(!strcmp(name_of_key(first), "\\REGISTRY\\A\\again"), "under a new name, the old one is gone");
	check_status(key_call("NtOpenKey", first, "child", KEY_ALL, 0, &child), SUCCESS, "the key is in the file");
	check(has_value(child, "big", 3, big, sizeof(big)), "a big value too");
	check(has_value(child, "", 4, &number, 4) && has_value(child, "NA~ME", 3, big, 5) &&
	      has_value(child, "late", 4, &number, 4), "and the small ones");
	check(count_keys(child) == 20, "volatile keys were not written");
	check_status(open_key(child, "KEY 38", &k), SUCCESS, "a subkey is found by name");
	CALL("NtDeleteKey", k);
	release(k);
	{
		uint16_t wide[MAX_CHARS];
		struct ustr u = name_of(wide, "big");

		check_status(CALL("NtDeleteValueKey", child, PTR(&u)), SUCCESS, "delete a value");
	}
	release(child);
	release(first);

	check_status(load("last", "life.dat", APP_HIVE | OPEN_READ_ONLY, KEY_READ_ACCESS, &first), SUCCESS, "load it read only");
	open_key(first, "Child", &child);
	check(!has_value(child, "big", 3, big, sizeof(big)) && has_value(child, "late", 4, &number, 4),
	      "the deleted value is gone");
	check_status(open_key(child, "key 38", &k), NAME_NOT_FOUND, "the deleted key as well");
	check(count_keys(child) == 19, "the others are there");
	release(child);
	release(first);
}

static uint64_t create_file(const char *file, uint32_t access)
{
	uint16_t wide[MAX_CHARS];
	char path[250], *c;
	struct iosb io = { 0, 0 };
	struct object oa = { sizeof(oa), 0, 0, 0x40, 0, 0 };
	struct ustr u;
	uint64_t h = 0;

	snprintf(path, sizeof(path), "\\??\\Z:%s/%s", folder, file);
	for (c = path; *c; c++)
		if (*c == '/')
			*c = '\\';
	u = name_of(wide, path);
	oa.name = PTR(&u);
	CALL("NtCreateFile", PTR(&h), access | 0x100000, PTR(&oa), PTR(&io), 0, 0x80, 0, 5 /* overwrite */, 0x60);
	return h;
}

static void set_backup_privilege(uint32_t on)
{
	struct __attribute__((packed)) { uint32_t count; uint64_t luid; uint32_t attributes; } right = { 1, 17, on ? 2 : 0 };
	uint64_t token = 0;

	CALL("NtOpenProcessToken", ~0ULL, 0x28, PTR(&token));
	CALL("NtAdjustPrivilegesToken", token, 0, PTR(&right));
	release(token);
}

static uint64_t make_tree(void)
{
	const uint32_t number = 7;
	uint64_t top = create_key(0, "\\Registry\\Machine\\Software\\GlassboneSave", 0), many, deep, next;
	char name[40];
	uint32_t i;

	set_value(top, "", 1, "t\0e\0x\0t\0\0", 10);
	set_value(top, "four", 4, &number, 4);
	set_value(top, "nothing", 0, "", 0);
	set_value(top, "five", 3, big, 5);
	set_value(top, "b~g", 3, big, sizeof(big));
	set_value(top, "one segment", 3, big, 16344);
	set_value(top, "one more", 3, big, 16345);
	many = create_key(top, "Many", 0);
	for (i = 0; i < MANY_KEYS; i++) {
		uint64_t k;

		snprintf(name, sizeof(name), "Subkey number %04u", i);
		k = create_key(many, name, 0);
		set_value(k, "n", 4, &i, 4);
		release(k);
	}
	release(create_key(many, "Volatile", VOLATILE));
	release(many);
	for (i = 0, deep = create_key(top, "Deep", 0); i < 15; i++, deep = next) {
		next = create_key(deep, "Deeper", 0);
		release(deep);
	}
	set_value(deep, "end", 4, &number, 4);
	release(deep);
	release(create_key(top, "W~de", 0));
	return top;
}

/* Deletes a key and all below it. */
static void remove_tree(uint64_t key)
{
	struct { uint64_t time; uint32_t title, length; uint16_t name[MAX_CHARS]; } raw;
	uint32_t need;

	while (!CALL("NtEnumerateKey", key, 0, 0, PTR(&raw), sizeof(raw), PTR(&need))) {
		struct ustr u = { (uint16_t)raw.length, (uint16_t)raw.length, 0, PTR(raw.name) };
		struct object oa = { sizeof(oa), key, PTR(&u), 0x40, 0, 0 };
		uint64_t k = 0;

		if (CALL("NtOpenKey", PTR(&k), KEY_ALL, PTR(&oa)))
			break;
		remove_tree(k);
		release(k);
	}
	CALL("NtDeleteKey", key);
}

static void test_saved(const char *file, const char *what)
{
	const uint32_t number = 7, last = MANY_KEYS - 1;
	uint64_t root, k, sub, deep, next;
	char name[40];
	uint32_t i;

	printf("%s: %ld bytes\n", what, size_of(file));
	check_status(load("saved", file, APP_HIVE, KEY_ALL, &root), SUCCESS, "a saved key loads as a hive");
	check(has_value(root, "", 1, "t\0e\0x\0t\0\0", 10) && has_value(root, "four", 4, &number, 4) &&
	      has_value(root, "nothing", 0, "", 0) && has_value(root, "five", 3, big, 5), "its small values");
	check(has_value(root, "b~g", 3, big, sizeof(big)), "a value of 50000 bytes");
	check(has_value(root, "one segment", 3, big, 16344) && has_value(root, "one more", 3, big, 16345),
	      "values around the length of a segment");
	check(!open_key(root, "Many", &k) && count_keys(k) == MANY_KEYS, "all 1203 subkeys, but not the volatile one");
	snprintf(name, sizeof(name), "subkey NUMBER %04u", last);
	check(!open_key(k, name, &sub) && has_value(sub, "n", 4, &last, 4), "the last one by name");
	release(sub);
	check(!open_key(k, "Subkey number 0500", &sub), "one in the middle by name");
	release(sub);
	release(k);
	open_key(root, "Deep", &deep);
	for (i = 0; i < 15 && deep; i++, deep = next) {
		open_key(deep, "Deeper", &next);
		release(deep);
	}
	check(has_value(deep, "end", 4, &number, 4), "16 levels down");
	release(deep);
	check(!open_key(root, "w~de", &k), "a key with a wide name");
	release(k);
	release(root);
}

static void test_save(void)
{
	uint64_t top = make_tree(), file, machine, reader;

	set_backup_privilege(0);
	file = create_file("saved15.dat", 0x40000000);
	check(top && file, "a key and a file");
	check_status(CALL("NtSaveKeyEx", top, file, 9), NO_PRIVILEGE, "saving needs the backup privilege first of all");
	set_backup_privilege(1);
	check_status(CALL("NtSaveKeyEx", top, file, 0), INVALID_PARAMETER, "format 0");
	check_status(CALL("NtSaveKeyEx", top, file, 3), INVALID_PARAMETER, "format 3");
	open_key(0, "\\Registry\\Machine", &machine);
	check_status(CALL("NtSaveKeyEx", machine, file, 2), ACCESS_DENIED, "nothing above the hives is saved");
	release(machine);
	reader = create_file("reader.dat", 0x80000000);
	check_status(CALL("NtSaveKeyEx", top, reader, 2), ACCESS_DENIED, "the file has to be open for writing");
	release(reader);
	check_status(CALL("NtSaveKeyEx", top, file, 2), SUCCESS, "save in the latest format");
	release(file);
	file = create_file("saved13.dat", 0x40000000);
	check_status(CALL("NtSaveKeyEx", top, file, 1), SUCCESS, "save in the standard format");
	release(file);
	set_backup_privilege(0);
	remove_tree(top);
	release(top);
	test_saved("saved15.dat", "version 1.5");
	test_saved("saved13.dat", "version 1.3");
}

int main(int argc, char **argv)
{
	uint32_t i;

	if (argc > 1)
		folder = argv[1];
	mkdir(folder, 0755);
	fd = open("/dev/glassbone", O_RDWR | O_CLOEXEC);
	if (fd < 0) {
		perror("/dev/glassbone");
		return 2;
	}
	for (i = 0; i < sizeof(big); i++)
		big[i] = (uint8_t)(i * 7 + i / 251);
	test_new_files();
	test_life();
	test_save();
	printf("registry_files: %d passed, %d failed\n", passed, failed);
	return failed != 0;
}
