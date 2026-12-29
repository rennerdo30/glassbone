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
#include <strings.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "glassbone_uapi.h"

#define PTR(p) ((uint64_t)(uintptr_t)(p))
#define CALL(s, ...) service(s, (uint64_t[11]){ __VA_ARGS__ })

#define SUCCESS            0U
#define TIMEOUT            0x102U
#define PENDING            0x103U
#define ACCESS_DENIED      0xC0000022U
#define NAME_NOT_FOUND     0xC0000034U
#define PATH_NOT_FOUND     0xC000003AU
#define SHARING_VIOLATION  0xC0000043U
#define NO_PRIVILEGE       0xC0000061U
#define INVALID_PARAMETER  0xC000000DU
#define NOT_REGISTRY_FILE  0xC000015CU
#define CANNOT_DELETE      0xC0000121U
#define LENGTH_MISMATCH    0xC0000004U
#define ACCESS_VIOLATION   0xC0000005U
#define INVALID_HANDLE     0xC0000008U
#define NOTIFY_CLEANUP     0x10BU
#define NOTIFY_ENUM_DIR    0x10CU /* something has changed, look yourself */
#define KEY_DELETED        0xC000017CU
#define TYPE_MISMATCH      0xC0000024U

#define APP_HIVE           0x10U
#define PROCESS_PRIVATE    0x20U
#define OPEN_READ_ONLY     0x2000U
#define KEY_ALL            0xF003FU
#define KEY_READ_ACCESS    0x20019U
#define VOLATILE           1U
#define NEW_HIVE_BYTES     8192
#define FORCE_UNLOAD       1U
#define LOG_HEADER_BYTES   8

#define BIG_BYTES          50000U /* four segments in version 1.5 */
#define MANY_KEYS          1203U  /* more than one list holds */
#define WATCHED_KEYS       40U
#define WATCHES            100U   /* of each: a desktop has thousands in all */
#define MAX_CHARS          300
#define LONGEST_NAME       16383U /* of a value */
#define LARGE_BYTES        (3U * 1024 * 1024)
#define DEPTH              44U    /* keys in each other, each with a name of 40 characters */
#define MERGED             600U
#define LOGGED             30U
#define TIDY_CHANGES       3000U
#define TIDY_BYTES         4000U
#define TIDY_MOST          (5 * 1024 * 1024)

/* KEY_* */
#define QUERY_VALUE        0x01U
#define SET_VALUE          0x02U
#define CREATE_SUB_KEY     0x04U
#define ENUMERATE          0x08U
#define NOTIFY             0x10U
#define DELETE_ACCESS      0x10000U
#define READ_CONTROL       0x20000U

/* REG_NOTIFY_CHANGE_* */
#define CHANGE_NAME        1U
#define CHANGE_LAST_SET    4U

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

/* The NT name of a file in the folder */
static struct ustr file_name(uint16_t *wide, const char *file)
{
	char path[250];
	char *c;

	snprintf(path, sizeof(path), "\\??\\Z:%s/%s", folder, file);
	for (c = path; *c; c++)
		if (*c == '/')
			*c = '\\';
	return name_of(wide, path);
}

/* A hive that stays: everybody opens it by name, until it is unloaded */
static uint32_t load_named(const char *key_name, const char *file)
{
	uint16_t key_wide[MAX_CHARS], file_wide[MAX_CHARS];
	struct ustr ku = name_of(key_wide, key_name), fu = file_name(file_wide, file);
	struct object key = { sizeof(key), 0, PTR(&ku), 0x40, 0, 0 }, source = { sizeof(source), 0, PTR(&fu), 0x40, 0, 0 };

	return CALL("NtLoadKey", PTR(&key), PTR(&source));
}

static uint32_t unload(const char *key_name, uint32_t flags)
{
	uint16_t wide[MAX_CHARS];
	struct ustr u = name_of(wide, key_name);
	struct object key = { sizeof(key), 0, PTR(&u), 0x40, 0, 0 };

	return CALL("NtUnloadKey2", PTR(&key), flags);
}

static uint32_t load(const char *name, const char *file, uint32_t flags, uint32_t access, uint64_t *root)
{
	uint16_t key_wide[MAX_CHARS], file_wide[MAX_CHARS];
	char key_name[100];
	struct ustr ku, fu;
	struct object key = { sizeof(key), 0, PTR(&ku), 0x40, 0, 0 }, source = { sizeof(source), 0, PTR(&fu), 0x40, 0, 0 };

	snprintf(key_name, sizeof(key_name), "\\REGISTRY\\A\\%s", name);
	ku = name_of(key_wide, key_name);
	fu = file_name(file_wide, file);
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

/* NtQueryObject names a key too, with a zero at the end; GetSecurityInfo depends on it. */
static int object_name_is(uint64_t key, const char *name)
{
	const uint32_t bytes = 2 * (uint32_t)strlen(name), whole = 16 + bytes + 2;
	uint8_t raw[16 + 2 * MAX_CHARS + 2];
	uint16_t lengths[2];
	uint32_t need = 0, short_need = 0, i;
	int same;

	memset(raw, 0x55, sizeof(raw));
	if (CALL("NtQueryObject", key, 1, PTR(raw), whole - 2, PTR(&short_need)) != LENGTH_MISMATCH ||
	    CALL("NtQueryObject", key, 1, PTR(raw), whole, PTR(&need)))
		return 0;
	memcpy(lengths, raw, sizeof(lengths));
	same = short_need == whole && need == whole && lengths[0] == bytes && lengths[1] == bytes + 2 &&
	       !raw[whole - 2] && !raw[whole - 1];
	for (i = 0; name[i]; i++)
		same &= raw[16 + 2 * i] == (uint8_t)name[i] && !raw[17 + 2 * i];
	return same;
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
	check_status(key_call("NtOpenKey", child, "KEY 38", KEY_ALL, 0, &k), SUCCESS, "a subkey is found by name");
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

/* ---- Security ---- */

struct sd_header { uint8_t revision, zero; uint16_t control; uint32_t owner, group, sacl, dacl; };

/* A key's descriptor as text: control, owner, group, and type;flags;rights;SID of every entry */
static const char *security_of(uint64_t key)
{
	static char text[2000];
	uint8_t sd[1500];
	struct sd_header h;
	uint32_t need = 0, part, at, i, n;
	size_t used;
	uint16_t count, size;

	n = CALL("NtQuerySecurityObject", key, 0x1f & ~8U, PTR(sd), sizeof(sd), PTR(&need));
	if (n) {
		snprintf(text, sizeof(text), "%#x", n);
		return text;
	}
	memcpy(&h, sd, sizeof(h));
	used = (size_t)snprintf(text, sizeof(text), "%04x", h.control);
	for (part = 0; part < 4; part++) {
		at = part == 0 ? h.owner : part == 1 ? h.group : part == 2 ? h.dacl : h.sacl;
		if (!at)
			continue;
		used += (size_t)snprintf(text + used, sizeof(text) - used, " %c:", "OGDS"[part]);
		count = 1;
		if (part >= 2) {
			memcpy(&count, sd + at + 4, sizeof(count));
			at += 8;
		}
		for (; count--; at += part >= 2 ? size : 0) {
			const uint8_t *sid = sd + at;

			size = 0;
			if (part >= 2) {
				uint32_t rights;

				memcpy(&size, sd + at + 2, sizeof(size));
				memcpy(&rights, sd + at + 4, sizeof(rights));
				used += (size_t)snprintf(text + used, sizeof(text) - used, "(%x;%x;%x;", sd[at],
							 sd[at + 1], rights);
				sid += 8;
			}
			used += (size_t)snprintf(text + used, sizeof(text) - used, "%u", sid[7]);
			for (i = 0; i < sid[1] && i < 2; i++) { /* two parts tell them apart */
				memcpy(&n, sid + 8 + 4 * i, sizeof(n));
				used += (size_t)snprintf(text + used, sizeof(text) - used, "-%u", n);
			}
			if (part >= 2)
				used += (size_t)snprintf(text + used, sizeof(text) - used, ")");
		}
	}
	return text;
}

static void check_security(uint64_t key, const char *wanted, const char *what)
{
	const char *is = security_of(key);

	if (strcmp(is, wanted))
		fprintf(stderr, "is     %s\nwanted %s\n", is, wanted);
	check(!strcmp(is, wanted), what);
}

struct entry { uint8_t type, flags; uint32_t rights; uint8_t authority, first; uint32_t second; };

/* A self-relative descriptor with owner and group S-1-5-32-544 and these entries */
static void make_sd(uint8_t *sd, uint16_t control, const struct entry *e, uint32_t count)
{
	const uint8_t admins[16] = { 1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2, 0, 0 };
	struct sd_header h = { 1, 0, (uint16_t)(0x8004 | control), 20, 20, 0, 36 };
	uint16_t acl[4] = { 2, 0, (uint16_t)count, 0 };
	uint32_t at = 44, i;

	memcpy(sd, &h, sizeof(h));
	memcpy(sd + 20, admins, sizeof(admins));
	for (i = 0; i < count; i++, e++) {
		const uint8_t parts = e->second ? 2 : 1;
		const uint16_t size = (uint16_t)(16 + 4 * parts);
		const uint32_t first = e->first;

		sd[at] = e->type;
		sd[at + 1] = e->flags;
		memcpy(sd + at + 2, &size, 2);
		memcpy(sd + at + 4, &e->rights, 4);
		memset(sd + at + 8, 0, 8);
		sd[at + 8] = 1;
		sd[at + 9] = parts;
		sd[at + 15] = e->authority;
		memcpy(sd + at + 16, &first, 4);
		if (parts > 1)
			memcpy(sd + at + 20, &e->second, 4);
		at += size;
	}
	acl[1] = (uint16_t)(at - 36);
	memcpy(sd + 36, acl, sizeof(acl));
}

static uint32_t create_secured(uint64_t root, const char *name, const uint8_t *sd, uint64_t *h)
{
	uint16_t wide[MAX_CHARS];
	struct ustr u = name_of(wide, name);
	struct object oa = { sizeof(oa), root, PTR(&u), 0x40, PTR(sd), 0 };

	*h = 0;
	return CALL("NtCreateKey", PTR(h), KEY_ALL, PTR(&oa), 0, 0, 0, 0);
}

#define DACL_INFO 4U
#define CAPABILITY "(0;2;20019;15-3-1024)"
#define NEW_HIVE_LIST "(0;2;f003f;5-18)(0;2;f003f;5-32-544)(0;2;20019;1-0)(0;2;20019;5-12)(0;2;20019;15-2-1)" CAPABILITY

/* The expected answers are Windows 11's (the test program keysec), the splitting as in HKLM\\SOFTWARE. */
static uint64_t time_of(uint64_t key)
{
	struct {
		uint64_t time;
		uint32_t title, name_bytes;
		uint16_t name[128];
	} basic = { 0 };
	uint32_t need;

	CALL("NtQueryKey", key, 0, PTR(&basic), sizeof(basic), PTR(&need));
	return basic.time;
}

static void test_security(void)
{
	static const char top[] = "\\REGISTRY\\USER\\gb-secured";
	const struct entry list[] = {
		{ 0, 2, 0xf003f, 5, 18, 0 },          /* SYSTEM: containers */
		{ 0, 3, 0x20019, 5, 12, 0 },          /* containers and leaves */
		{ 0, 0, 0x20019, 5, 11, 0 },          /* this key only */
		{ 0, 2, 0xf003f, 3, 0, 0 },           /* CREATOR OWNER */
		{ 0, 1, 0x20019, 5, 4, 0 },           /* leaves only */
		{ 0, 6, 0x20019, 5, 2, 0 },           /* one level */
		{ 0, 2, 0x10000000, 1, 0, 0 },        /* everyone: GENERIC_ALL */
	};
	const struct entry own[] = { { 0, 2, 0x80000000, 5, 32, 544 }, { 1, 0, 2, 5, 7, 0 } };
	uint8_t sd[400];
	char owner[60], wanted[600];
	uint64_t root, k, deep, app, before;
	int round;

	unlink(path_of("secured.dat"));
	unlink(path_of("secured.dat.gblog"));
	check_status(load_named(top, "secured.dat"), SUCCESS, "load a new hive");
	root = create_key(0, top, 0);
	check_security(root, "8004 O:5-32-544 G:5-18 D:" NEW_HIVE_LIST, "the root of a new hive has Windows' list");
	k = create_key(root, "plain", 0);
	{
		/* The owner and group are the caller's */
		const char *is = security_of(k), *end = strstr(is, " G:");

		snprintf(owner, sizeof(owner), "%.*s", end ? (int)(end - is - 7) : 0, is + 7);
		check(owner[0] && strstr(is, " D:" NEW_HIVE_LIST) != NULL, "a new key takes over the list");
	}
	before = time_of(k);
	check(before && before == time_of(root), "and has the time of its parent");
	make_sd(sd, 0, own, 2);
	check_status(CALL("NtSetSecurityObject", k, DACL_INFO, PTR(sd)), SUCCESS, "set its list");
	check(time_of(k) > before && time_of(root) == before, "which changes its time, not the parent's");
	release(k);

	make_sd(sd, 0x1000, list, 7);
	check_status(CALL("NtSetSecurityObject", root, DACL_INFO, PTR(sd)), SUCCESS, "set the root's list");
	check_security(root, "9004 O:5-32-544 G:5-18 D:(0;2;f003f;5-18)(0;3;20019;5-12)(0;0;20019;5-11)(0;2;f003f;3-0)"
		       "(0;1;20019;5-4)(0;6;20019;5-2)(0;2;f003f;1-0)", "it is there, with the rights of keys");
	k = create_key(root, "below", 0);
	deep = create_key(k, "deep", 0);
	check_status(create_secured(root, "own", (make_sd(sd, 0, own, 2), sd), &app), SUCCESS, "create a key with a list");
	release(app);
	release(k);
	release(deep);
	release(root);
	for (round = 0; round < 2; round++) {
		open_key(0, top, &root);
		open_key(root, "below", &k);
		snprintf(wanted, sizeof(wanted), "(0;2;f003f;5-18)(0;3;20019;5-12)(0;0;f003f;%s)(0;a;f003f;3-0)"
			 "(0;9;20019;5-4)(0;0;20019;5-2)(0;2;f003f;1-0)", owner);
		check(strstr(security_of(k), wanted) != NULL, "a new key gets the entries for containers");
		open_key(k, "deep", &deep);
		snprintf(wanted, sizeof(wanted), "(0;2;f003f;5-18)(0;3;20019;5-12)(0;0;f003f;%s)(0;a;f003f;3-0)"
			 "(0;9;20019;5-4)(0;2;f003f;1-0)", owner);
		check(strstr(security_of(deep), wanted) != NULL, "and the one below it");
		release(deep);
		release(k);
		open_key(root, "own", &k);
		check_security(k, "8004 O:5-32-544 G:5-32-544 D:(0;2;20019;5-32-544)(1;0;2;5-7)", "its own list, nothing else");
		release(k);
		release(root);
		check_status(unload(top, 0), SUCCESS, "unload it");
		check_status(load_named(top, "secured.dat"), SUCCESS, "load it again: all of it is in the file");
	}
	check_status(unload(top, 0), SUCCESS, "unload it");

	unlink(path_of("secured-app.dat"));
	check_status(load("secured", "secured-app.dat", APP_HIVE, KEY_ALL, &app), SUCCESS, "load a new app hive");
	k = create_key(app, "child", 0);
	snprintf(wanted, sizeof(wanted), "%s", security_of(app));
	check(strstr(wanted, " D:(0;2;f003f;1-0)(0;2;f003f;15-2-1)(0;2;f003f;5-12) S:(11;0;1;16-4096)") != NULL,
	      "an app hive is open for everybody");
	check(!strcmp(wanted, security_of(k)), "its keys have the same security");
	check_status(CALL("NtSetSecurityObject", k, DACL_INFO, PTR(sd)), ACCESS_DENIED, "nobody changes it");
	check_status(create_secured(app, "own", sd, &deep), ACCESS_DENIED, "or creates a key with another one");
	release(k);
	release(app);
}

static void copy_file(const char *from, const char *to, const char *end)
{
	char buf[4096];
	size_t n;
	FILE *in = fopen(path_of(from), "r"), *out = fopen(path_of(to), "w");

	while (in && out && (n = fread(buf, 1, sizeof(buf), in)) > 0)
		fwrite(buf, 1, n, out);
	if (out)
		fputs(end, out);
	if (in)
		fclose(in);
	if (out)
		fclose(out);
}

/* What the key has, and what must be in its file */
static int is_complete(const char *key_name)
{
	const uint32_t number = 0x12345678;
	char child[100];
	uint64_t h, k;
	int ok;

	snprintf(child, sizeof(child), "%s\\Child", key_name);
	open_key(0, child, &h);
	ok = h && has_value(h, "big", 3, big, sizeof(big)) && has_value(h, "number", 4, &number, 4) &&
	     count_keys(h) == 1 && open_key(h, "gone", &k) == NAME_NOT_FOUND;
	release(h);
	return ok;
}

/* NtLoadKey: as the profile service loads the hive of a user */
static void test_named(void)
{
	static const char *const names[] = { "named.dat", "named.dat.gblog", "named.dat.gbnew",
					     "crash.dat", "crash.dat.gblog", "crash.dat.gbnew" };
	static const char top[] = "\\REGISTRY\\USER\\gb-named", other[] = "\\REGISTRY\\USER\\gb-other";
	const uint32_t number = 0x12345678;
	uint64_t root, child, k;
	uint32_t i;

	for (i = 0; i < sizeof(names) / sizeof(names[0]); i++)
		unlink(path_of(names[i]));
	check_status(load_named(top, "named.dat"), SUCCESS, "load a new hive that stays");
	check_status(load_named(other, "named.dat"), SHARING_VIOLATION, "its file cannot be loaded twice");
	root = create_key(0, top, 0);
	check(size_of("named.dat.gblog") == LOG_HEADER_BYTES, "its log is empty");
	child = create_key(root, "Child", 0);
	check(object_name_is(root, "\\REGISTRY\\USER\\gb-named") &&
	      object_name_is(child, "\\REGISTRY\\USER\\gb-named\\Child"), "a key object has the key's name");
	check(!set_value(child, "big", 3, big, sizeof(big)) && !set_value(child, "number", 4, &number, 4),
	      "set values");
	release(create_key(child, "stays", 0));
	release(create_key(child, "volatile", VOLATILE));
	k = create_key(child, "gone", 0);
	set_value(k, "x", 4, &number, 4);
	CALL("NtDeleteKey", k);
	release(k);
	check_status(CALL("NtFlushKey", child), SUCCESS, "have the changes written");
	check(size_of("named.dat.gblog") > BIG_BYTES, "the changes are in the log");
	/* As the disk looks when the machine stops now */
	copy_file("named.dat", "crash.dat", "");
	copy_file("named.dat.gblog", "crash.dat.gblog", "");

	check_status(unload(top, 0), CANNOT_DELETE, "it stays loaded while keys are open");
	release(child);
	release(root);
	check_status(unload(top, 0), SUCCESS, "unload it");
	check_status(open_key(0, top, &k), NAME_NOT_FOUND, "the key is gone");
	check(size_of("named.dat.gblog") < 0 && size_of("named.dat.gbnew") < 0, "nothing is left beside the file");
	check(size_of("named.dat") > BIG_BYTES, "the file has the changes");
	check_status(load_named(other, "named.dat"), SUCCESS, "load it under another name");
	check(is_complete(other), "everything is there");
	check_status(open_key(0, other, &k), SUCCESS, "open its root");
	check_status(unload(other, FORCE_UNLOAD), SUCCESS, "force ends it with open keys");
	check(CALL("NtFlushKey", k) != SUCCESS, "such a key is dead");
	release(k);

	check_status(load_named(other, "crash.dat"), SUCCESS, "load the copy from the crash, under another name");
	check(is_complete(other), "its log has everything");
	check_status(unload(other, 0), SUCCESS, "unload it");

	/* Stopped while the file was written: the next version is complete, the file is not */
	copy_file("named.dat", "crash.dat.gbnew", "GBSAVED1");
	put_file("crash.dat", 5000);
	check_status(load_named(other, "crash.dat"), SUCCESS, "load a file whose save was interrupted");
	check(is_complete(other), "the save was finished");
	check(size_of("crash.dat.gbnew") < 0, "and cleaned up");
	check_status(unload(other, 0), SUCCESS, "unload it");
	/* Stopped earlier: the next version is not complete, the file is still the old one */
	put_file("crash.dat.gbnew", 5000);
	check_status(load_named(other, "crash.dat"), SUCCESS, "load a file with an unfinished next version");
	check(is_complete(other) && size_of("crash.dat.gbnew") < 0, "the old version counts");
	check_status(unload(other, 0), SUCCESS, "unload it");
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

/* RegNotifyChangeKeyValue: many programs watch many keys, and each hears about its own only. */
static void test_watches(void)
{
	static struct iosb io;
	uint64_t root, key[WATCHED_KEYS], event[2] = { 0 };
	const uint32_t number = 1, last_set = 4;
	int64_t now = 0, soon = -10000000;
	uint32_t i, k, begun = 0;
	char name[20];

	unlink(path_of("watch.dat"));
	check_status(load("watch", "watch.dat", APP_HIVE, KEY_ALL, &root), SUCCESS, "a hive to watch");
	for (i = 0; i < 2; i++)
		CALL("NtCreateEvent", PTR(&event[i]), 0x1F0003, 0, 0, 0);
	for (i = 0; i < WATCHED_KEYS; i++) {
		snprintf(name, sizeof(name), "Watched%u", i);
		key[i] = create_key(root, name, 0);
	}
	for (k = 0; k < WATCHES; k++)
		for (i = 0; i < WATCHED_KEYS; i++)
			begun += CALL("NtNotifyChangeKey", key[i], event[i == 7], 0, 0, PTR(&io), last_set, 0, 0, 0, 1) == PENDING;
	check(begun == WATCHES * WATCHED_KEYS, "watch thousands of times");
	check_status(CALL("NtWaitForSingleObject", event[0], 0, PTR(&now)), TIMEOUT, "nothing has changed");
	set_value(key[7], "Number", 4, &number, sizeof(number));
	check_status(CALL("NtWaitForSingleObject", event[1], 0, PTR(&soon)), SUCCESS, "a change is told");
	check_status(CALL("NtWaitForSingleObject", event[0], 0, PTR(&now)), TIMEOUT, "but not to those who watch other keys");
	for (i = 0; i < WATCHED_KEYS; i++)
		release(key[i]);
	check_status(CALL("NtWaitForSingleObject", event[0], 0, PTR(&soon)), SUCCESS, "closing a key ends its watches");
	for (i = 0; i < 2; i++)
		release(event[i]);
	release(root);
}

/* A log that says the same value again and again is written anew while the hive is in use. */
static void test_tidy(void)
{
	static const char top[] = "\\REGISTRY\\USER\\gb-tidy";
	uint64_t root;
	uint32_t i;

	unlink(path_of("tidy.dat"));
	unlink(path_of("tidy.dat.gblog"));
	check_status(load_named(top, "tidy.dat"), SUCCESS, "a hive with many changes");
	root = create_key(0, top, 0);
	for (i = 0; i < TIDY_CHANGES; i++)
		set_value(root, "Value", 3, big + i % 100, TIDY_BYTES);
	check_status(CALL("NtFlushKey", root), SUCCESS, "write them");
	for (i = 0; i < 100 && size_of("tidy.dat.gblog") > TIDY_MOST; i++)
		usleep(20000);
	check(size_of("tidy.dat.gblog") < TIDY_MOST, "the log does not grow forever");
	check(has_value(root, "Value", 3, big + (TIDY_CHANGES - 1) % 100, TIDY_BYTES), "the last change counts");
	copy_file("tidy.dat", "tidy2.dat", "");
	copy_file("tidy.dat.gblog", "tidy2.dat.gblog", "");
	release(root);
	check_status(unload(top, 0), SUCCESS, "unload it");
	check_status(load_named(top, "tidy2.dat"), SUCCESS, "load what a crash would leave");
	root = create_key(0, top, 0);
	check(has_value(root, "Value", 3, big + (TIDY_CHANGES - 1) % 100, TIDY_BYTES), "the last change is in the log");
	release(root);
	check_status(unload(top, 0), SUCCESS, "unload it");
}

static uint32_t rename_key(uint64_t key, const char *name)
{
	uint16_t wide[MAX_CHARS];
	struct ustr u = name_of(wide, name);

	return CALL("NtRenameKey", key, PTR(&u));
}

static struct iosb told[2];

static uint32_t ask(uint64_t key, uint64_t event, uint32_t filter, uint32_t tree, int slot)
{
	told[slot].status = 0x5555;
	return CALL("NtNotifyChangeKey", key, event, 0, 0, PTR(&told[slot]), filter, tree, 0, 0, 1);
}

static int is_told(uint64_t event, int slot)
{
	int64_t now = 0;

	return !CALL("NtWaitForSingleObject", event, 0, PTR(&now)) && (uint32_t)told[slot].status == NOTIFY_ENUM_DIR;
}

static int is_waiting(uint64_t event, int slot)
{
	int64_t now = 0;

	return CALL("NtWaitForSingleObject", event, 0, PTR(&now)) == TIMEOUT && (uint32_t)told[slot].status == PENDING;
}

static uint64_t copy_of(uint64_t root, const char *name, uint32_t access)
{
	uint64_t h;

	key_call("NtOpenKey", root, name, access, 0, &h);
	return h;
}

/* What those who watch hear between two requests, and what counts of a later request */
static void test_told(void)
{
	uint64_t root, key, k, sub, event = 0;
	uint32_t n = 1;

	unlink(path_of("told.dat"));
	check_status(load("told", "told.dat", APP_HIVE, KEY_ALL, &root), SUCCESS, "a hive to hear of");
	CALL("NtCreateEvent", PTR(&event), 0x1F0003, 0, 0, 0);
	k = create_key(root, "Key", 0);
#define SET(key) (n++, set_value(key, "Number", 4, &n, sizeof(n)))
	SET(k);
	key = copy_of(root, "Key", KEY_ALL);
	SET(k);
	check_status(ask(key, event, CHANGE_LAST_SET, 0, 0), PENDING, "what was before the first request does not count");
	check(is_waiting(event, 0), "the block says that it waits");
	SET(k);
	check(is_told(event, 0), "a change is told");
	SET(k);
	check_status(ask(key, event, CHANGE_LAST_SET, 0, 0), SUCCESS, "a change between two requests is not lost");
	check(is_told(event, 0), "it ends the second one at once");
	check_status(ask(key, event, CHANGE_LAST_SET, 0, 0), PENDING, "but only this one");
	set_value(k, "Number", 4, &n, sizeof(n));
	check(is_waiting(event, 0), "the same value once more is no change");
	sub = create_key(k, "Sub", 0);
	SET(sub);
	check(is_waiting(event, 0), "nor are the keys below");
	SET(k);
	check(is_told(event, 0), "the key's own value is");
	release(key);

	key = copy_of(root, "Key", KEY_ALL);
	check_status(ask(key, event, CHANGE_LAST_SET, 0, 0), PENDING, "ask for values");
	SET(k);
	check_status(ask(key, event, CHANGE_NAME, 1, 0), PENDING, "then for names");
	SET(k);
	check(is_told(event, 0), "the first filter stays");
	check_status(ask(key, event, CHANGE_NAME, 1, 0), PENDING, "and once more");
	check_status(CALL("NtDeleteKey", sub), SUCCESS, "delete a subkey");
	check(is_waiting(event, 0), "names were never watched");
	release(key);
	check((uint32_t)told[0].status == NOTIFY_CLEANUP, "the end of the handle is told in the block");
	release(sub);

	key = copy_of(root, "Key", KEY_ALL);
	check_status(ask(key, event, CHANGE_NAME | CHANGE_LAST_SET, 1, 0), PENDING, "everything below");
	check_status(ask(key, event, CHANGE_NAME | CHANGE_LAST_SET, 1, 1), PENDING, "twice");
	sub = create_key(k, "Sub", 0);
	check(is_told(event, 0) && is_told(event, 1), "a new subkey ends both");
	ask(key, event, CHANGE_NAME, 1, 0);
	SET(sub);
	check(is_told(event, 0), "so does a value of it");
	release(key);
	release(sub);

	key = copy_of(root, "Key", KEY_ALL);
	told[0].status = 0x5555;
	check_status(CALL("NtNotifyChangeMultipleKeys", key, 0, 0, event, 0, 0, PTR(&told[0]), CHANGE_LAST_SET, 0, 0, 0), PENDING,
		     "the call for many keys, with one");
	SET(k);
	check(is_told(event, 0), "says the same");
#undef SET
	release(key);
	release(k);
	release(event);
	release(root);
}

/* What a handle was opened for is all that it can do. */
static void test_rights(void)
{
	static const struct { uint32_t access; const char *name; } rights[] = {
		{ QUERY_VALUE, "query" }, { SET_VALUE, "set" }, { CREATE_SUB_KEY, "create" }, { ENUMERATE, "enumerate" },
		{ NOTIFY, "notify" }, { READ_CONTROL, "read control" }, { DELETE_ACCESS, "delete" },
	};
	uint16_t wide[MAX_CHARS], none[MAX_CHARS];
	struct ustr number = name_of(wide, "Number"), missing = name_of(none, "None");
	const uint32_t n = 1;
	uint32_t need, i;
	uint64_t root, k, h, event = 0;

	unlink(path_of("rights.dat"));
	check_status(load("rights", "rights.dat", APP_HIVE, KEY_ALL, &root), SUCCESS, "a hive for rights");
	CALL("NtCreateEvent", PTR(&event), 0x1F0003, 0, 0, 0);
	k = create_key(root, "Key", 0);
	set_value(k, "Number", 4, &n, sizeof(n));
	release(create_key(k, "Sub", 0));
#define WANTED(right, st) (rights[i].access == (right) ? (st) : ACCESS_DENIED)
	for (i = 0; i < sizeof(rights) / sizeof(rights[0]); i++) {
		h = copy_of(root, "Key", rights[i].access);
		check(h != 0, rights[i].name);
		check_status(CALL("NtQueryKey", h, 0, PTR(got), sizeof(got), PTR(&need)), WANTED(QUERY_VALUE, SUCCESS), "NtQueryKey");
		check_status(CALL("NtQueryKey", h, 3, PTR(got), sizeof(got), PTR(&need)), SUCCESS, "the name is for everybody");
		check_status(CALL("NtEnumerateKey", h, 0, 0, PTR(got), sizeof(got), PTR(&need)), WANTED(ENUMERATE, SUCCESS), "NtEnumerateKey");
		check_status(CALL("NtQueryValueKey", h, PTR(&number), 2, PTR(got), sizeof(got), PTR(&need)), WANTED(QUERY_VALUE, SUCCESS),
			     "NtQueryValueKey");
		check_status(CALL("NtEnumerateValueKey", h, 0, 1, PTR(got), sizeof(got), PTR(&need)), WANTED(QUERY_VALUE, SUCCESS),
			     "NtEnumerateValueKey");
		check_status(CALL("NtSetValueKey", h, PTR(&number), 0, 4, PTR(&n), 4), WANTED(SET_VALUE, SUCCESS), "NtSetValueKey");
		check_status(CALL("NtDeleteValueKey", h, PTR(&missing)), WANTED(SET_VALUE, NAME_NOT_FOUND), "NtDeleteValueKey");
		check_status(CALL("NtFlushKey", h), SUCCESS, "NtFlushKey is for everybody");
		check_status(ask(h, event, CHANGE_NAME, 0, 0), WANTED(NOTIFY, PENDING), "NtNotifyChangeKey");
		check_status(rename_key(h, "Other"), ACCESS_DENIED, "NtRenameKey");
		check_status(CALL("NtDeleteKey", h), WANTED(DELETE_ACCESS, CANNOT_DELETE), "NtDeleteKey");
		release(h);
	}
#undef WANTED
	release(event);
	release(k);
	release(root);
}

static uint32_t told_subkeys(uint64_t key)
{
	uint32_t info[12] = { 0 }, need;

	CALL("NtQueryKey", key, 2, PTR(info), sizeof(info), PTR(&need)); /* KeyFullInformation */
	return info[5];
}

/* A key of a file goes, first its subkey and then itself, and comes back without it. bcdboot does that with every boot entry. */
static void test_made_again(void)
{
	uint64_t root, k, sub;

	unlink(path_of("again.dat"));
	load("again", "again.dat", APP_HIVE, KEY_ALL, &root);
	k = create_key(root, "Elements", 0);
	release(create_key(k, "12000004", 0));
	release(k);
	release(root);
	load("again", "again.dat", APP_HIVE, KEY_ALL, &root);
	open_key(root, "Elements", &k);
	check(told_subkeys(k) == 1, "a key of a file with one subkey");
	key_call("NtOpenKey", k, "12000004", KEY_ALL, 0, &sub);
	check_status(CALL("NtDeleteKey", sub), SUCCESS, "delete the subkey");
	release(sub);
	check(told_subkeys(k) == 0, "it has none now");
	release(k);
	key_call("NtOpenKey", root, "Elements", KEY_ALL, 0, &k);
	check_status(CALL("NtDeleteKey", k), SUCCESS, "delete the key, too");
	release(k);
	k = create_key(root, "Elements", 0);
	check(told_subkeys(k) == 0 && count_keys(k) == 0, "the new one of the same name is empty");
	release(create_key(k, "12000004", 0));
	check(told_subkeys(k) == 1 && count_keys(k) == 1, "and gets the subkey again");
	release(k);
	release(root);
}

/* The same value once more, and a key that is deleted while others have it open */
static void test_unchanged(void)
{
	const uint32_t n = 1;
	uint64_t root, k, other, before;

	unlink(path_of("same.dat"));
	check_status(load("same", "same.dat", APP_HIVE, KEY_ALL, &root), SUCCESS, "a hive for the same");
	k = create_key(root, "Key", 0);
	set_value(k, "Number", 4, &n, sizeof(n));
	before = time_of(k);
	usleep(20000);
	check(!set_value(k, "number", 4, &n, sizeof(n)) && time_of(k) == before, "the same value leaves the key's time alone");
	check(!set_value(k, "Number", 3, &n, sizeof(n)) && time_of(k) > before, "another type does not");
	other = copy_of(root, "Key", KEY_ALL);
	check_status(CALL("NtDeleteKey", k), SUCCESS, "delete it");
	check_status(CALL("NtDeleteKey", other), SUCCESS, "once more is no error");
	check_status(set_value(other, "Number", 4, &n, sizeof(n)), KEY_DELETED, "the other handle's key is gone, too");
	release(k);
	k = create_key(root, "Key", 0);
	check(k && !has_value(k, "Number", 3, &n, sizeof(n)), "a new one of this name is empty");
	check_status(set_value(other, "Number", 4, &n, sizeof(n)), KEY_DELETED, "and is another key");
	release(other);
	release(k);
	release(root);
}

/* The largest things, before and after they were in a file */
static void test_large(void)
{
	static uint16_t name[LONGEST_NAME + 1];
	static uint8_t large[LARGE_BYTES], back[LARGE_BYTES + 64];
	const struct ustr longest = { 2 * LONGEST_NAME, 2 * LONGEST_NAME, 0, PTR(name) };
	const struct ustr longer = { 2 * LONGEST_NAME + 2, 2 * LONGEST_NAME + 2, 0, PTR(name) };
	uint16_t wide[MAX_CHARS];
	const struct ustr lu = name_of(wide, "Large");
	const uint32_t n = 77;
	char deep[50];
	uint64_t root, k, next;
	uint32_t i, need, round, head[3];

	for (i = 0; i <= LONGEST_NAME; i++)
		name[i] = 'a' + i % 26;
	for (i = 0; i < LARGE_BYTES; i++)
		large[i] = (uint8_t)(i * 13 + i / 509);
	unlink(path_of("large.dat"));
	for (round = 0; round < 2; round++) {
		check_status(load("large", "large.dat", APP_HIVE, KEY_ALL, &root), SUCCESS, "a hive for large things");
		if (!round) {
			check_status(CALL("NtSetValueKey", root, PTR(&longest), 0, 4, PTR(&n), 4), SUCCESS, "the longest name of a value");
			check_status(CALL("NtSetValueKey", root, PTR(&longer), 0, 4, PTR(&n), 4), INVALID_PARAMETER, "there is none longer");
			check_status(CALL("NtSetValueKey", root, PTR(&lu), 0, 3, PTR(large), LARGE_BYTES), SUCCESS, "a large value");
		}
		check_status(CALL("NtQueryValueKey", root, PTR(&longest), 2, PTR(got), sizeof(got), PTR(&need)), SUCCESS, "the long name is found");
		memcpy(head, got + 12, 4);
		check(head[0] == n, "with its data");
		check_status(CALL("NtQueryValueKey", root, PTR(&longer), 2, PTR(got), sizeof(got), PTR(&need)), NAME_NOT_FOUND, "a longer one is not");
		check_status(CALL("NtQueryValueKey", root, PTR(&lu), 2, PTR(back), sizeof(back), PTR(&need)), SUCCESS, "read the large value");
		check(need == LARGE_BYTES + 12 && !memcmp(back + 12, large, LARGE_BYTES), "all of it");
		CALL("NtQueryKey", root, 2, PTR(got), sizeof(got), PTR(&need));
		memcpy(head, got + 32, 12); /* values, the longest name, the most data */
		check(head[0] == 2 && head[1] == 2 * LONGEST_NAME && head[2] == LARGE_BYTES, "the key knows how large they are");
		for (i = 0, k = root; i < DEPTH && k; i++, k = next) {
			snprintf(deep, sizeof(deep), "%02u-34567890123456789012345678901234567890", i);
			if (round)
				open_key(k, deep, &next);
			else
				next = create_key(k, deep, 0);
			if (k != root)
				release(k);
		}
		check(k != 0, "keys far below each other");
		if (!round)
			check_status(set_value(k, "Number", 4, &n, sizeof(n)), SUCCESS, "a value there");
		check(has_value(k, "Number", 4, &n, sizeof(n)), "which can be read");
		release(k);
		release(root);
	}
}

static const char *subkey_at(uint64_t key, uint32_t i)
{
	static char text[MAX_CHARS];
	uint8_t raw[16 + 2 * MAX_CHARS];
	uint32_t need, bytes = 0, c;

	if (CALL("NtEnumerateKey", key, i, 0, PTR(raw), sizeof(raw), PTR(&need)))
		return "";
	memcpy(&bytes, raw + 12, sizeof(bytes));
	for (c = 0; c < bytes / 2; c++)
		text[c] = (char)raw[16 + 2 * c];
	text[c] = 0;
	return text;
}

/* Keys of the file, new ones between them, and some of both deleted: one list, sorted */
static void test_merged(void)
{
	uint64_t root, k, sub;
	uint32_t i, n = 0, wrong = 0;
	char name[20];

	unlink(path_of("merged.dat"));
	load("merged", "merged.dat", APP_HIVE, KEY_ALL, &root);
	k = create_key(root, "Key", 0);
	for (i = 0; i < MERGED; i += 2) {
		snprintf(name, sizeof(name), "Name%04u", i);
		release(create_key(k, name, 0));
	}
	release(k);
	release(root);
	check_status(load("merged", "merged.dat", APP_HIVE, KEY_ALL, &root), SUCCESS, "a hive with every second key");
	k = copy_of(root, "Key", KEY_ALL);
	for (i = 1; i < MERGED; i += 2) {
		snprintf(name, sizeof(name), "name%04u", i);
		release(create_key(k, name, 0));
	}
	for (i = 0; i < MERGED; i += 5) {
		snprintf(name, sizeof(name), "NAME%04u", i);
		sub = copy_of(k, name, KEY_ALL);
		wrong += CALL("NtDeleteKey", sub) != SUCCESS;
		release(sub);
	}
	check(!wrong, "delete every fifth");
	for (i = 0; i < MERGED; i++) {
		if (i % 5 == 0)
			continue;
		snprintf(name, sizeof(name), i % 2 ? "name%04u" : "Name%04u", i);
		wrong += !!strcmp(subkey_at(k, n++), name);
	}
	check(!wrong && !*subkey_at(k, n), "the others are there, in their order");
	check(count_keys(k) == n, "each of them once");
	/* As programs delete a tree: always the first */
	for (i = 0; *subkey_at(k, 0) && i <= n; i++) {
		sub = copy_of(k, subkey_at(k, 0), KEY_ALL);
		CALL("NtDeleteKey", sub);
		release(sub);
	}
	check(i == n, "delete the first one until there is none");
	release(k);
	release(root);
}

static uint32_t delete_value(uint64_t key, const char *name)
{
	uint16_t wide[MAX_CHARS];
	struct ustr u = name_of(wide, name);

	return CALL("NtDeleteValueKey", key, PTR(&u));
}

/* The names of a key's values, in the order in which a program gets them */
static const char *values_of(uint64_t key)
{
	static char text[MAX_CHARS];
	uint8_t raw[12 + 2 * MAX_CHARS];
	uint32_t i, c, need, bytes, n = 0;

	for (i = 0; !CALL("NtEnumerateValueKey", key, i, 0, PTR(raw), sizeof(raw), PTR(&need)); i++) {
		memcpy(&bytes, raw + 8, sizeof(bytes));
		for (c = 0; c < bytes / 2 && n + 2 < sizeof(text); c++)
			text[n++] = (char)raw[12 + 2 * c];
		text[n++] = ' ';
	}
	text[n] = 0;
	return text;
}

/* Changed values keep their places, new ones go to the end (measured on Windows 11); whether the first ones are in the file or not */
static void test_value_order(int from_file)
{
	uint64_t root, k;
	uint32_t sizes[9], need, i;

	unlink(path_of("order.dat"));
	check_status(load("order", "order.dat", APP_HIVE, KEY_ALL, &root), SUCCESS, "a hive for the order of values");
	k = create_key(root, "Key", 0);
	set_value(k, "delta", 3, big, 4);
	set_value(k, "alpha", 3, big, 4);
	set_value(k, "charlie", 3, big, 4);
	set_value(k, "bravo", 3, big, 4);
	if (from_file) {
		release(k);
		release(root);
		load("order", "order.dat", APP_HIVE, KEY_ALL, &root);
		k = copy_of(root, "Key", KEY_ALL);
	}
	check(!strcmp(values_of(k), "delta alpha charlie bravo "), "values come as they were made");
	set_value(k, "alpha", 3, big + 1, 4);
	set_value(k, "DELTA", 3, big, 3000);
	for (i = 0; values_of(k)[i]; i++)
		;
	check(i == 26 && !strncasecmp(values_of(k), "delta alpha charlie bravo ", i), "a changed one stays where it is");
	check(has_value(k, "delta", 3, big, 3000), "with its new data");
	delete_value(k, "alpha");
	check(!strncasecmp(values_of(k), "delta charlie bravo ", 21), "one less");
	set_value(k, "alpha", 3, big, 4);
	set_value(k, "echo", 3, big, 4);
	check(!strncasecmp(values_of(k), "delta charlie bravo alpha echo ", 32), "a value that was deleted comes back at the end");
	CALL("NtQueryKey", k, 2, PTR(got), sizeof(got), PTR(&need));
	memcpy(sizes, got + 8, sizeof(sizes));
	check(sizes[6] == 5 && sizes[7] == 14 && sizes[8] == 3000, "the key knows how many there are, and how long");
	for (i = 0; *values_of(k) && i < 9; i++) {
		char first[MAX_CHARS];

		snprintf(first, sizeof(first), "%s", values_of(k));
		*strchr(first, ' ') = 0;
		delete_value(k, first);
	}
	check(i == 5, "delete the first one until there is none");
	release(k);
	release(root);
}

/* A damaged place in the log costs what was there, and nothing behind it. */
static void test_damage(void)
{
	static const char *const names[] = { "damage.dat", "damage.dat.gblog", "hurt.dat", "hurt.dat.gblog" };
	static const char top[] = "\\REGISTRY\\USER\\gb-damage", other[] = "\\REGISTRY\\USER\\gb-hurt";
	uint64_t root;
	uint32_t i, round, found;
	char name[20];
	FILE *f;

	for (i = 0; i < sizeof(names) / sizeof(names[0]); i++)
		unlink(path_of(names[i]));
	check_status(load_named(top, "damage.dat"), SUCCESS, "a hive whose log gets damaged");
	root = create_key(0, top, 0);
	for (i = 0; i < LOGGED; i++) {
		snprintf(name, sizeof(name), "Value%02u", i);
		set_value(root, name, 3, big + i, 100);
	}
	check_status(CALL("NtFlushKey", root), SUCCESS, "write it");
	copy_file("damage.dat", "hurt.dat", "");
	copy_file("damage.dat.gblog", "hurt.dat.gblog", "");
	release(root);
	check_status(unload(top, 0), SUCCESS, "unload it");
	f = fopen(path_of("hurt.dat.gblog"), "r+");
	if (f) {
		fseek(f, size_of("hurt.dat.gblog") / 2, SEEK_SET);
		fputs("damaged", f);
		fclose(f);
	}
	for (round = 0; round < 2; round++) {
		check_status(load_named(other, "hurt.dat"), SUCCESS, "load the damaged copy");
		root = create_key(0, other, 0);
		for (i = found = 0; i < LOGGED; i++) {
			snprintf(name, sizeof(name), "Value%02u", i);
			found += has_value(root, name, 3, big + i, 100);
		}
		check(found == LOGGED - 1, "one value is lost, the others are not");
		release(root);
		check_status(unload(other, 0), SUCCESS, "unload it");
	}
}

/* NtRenameKey: the setup program of Office gives its whole registry another name this way. */
static void test_rename(void)
{
	static const struct { uint32_t access, status; } rights[] = {
		{ 0xF003F, SUCCESS }, { 0x20006, SUCCESS }, { 0x30006, SUCCESS }, { 0x20019, ACCESS_DENIED },
		{ 0x2, ACCESS_DENIED }, { 0x4, ACCESS_DENIED }, { 0x10000, ACCESS_DENIED }, { 0x6, ACCESS_DENIED },
	};
	static struct iosb io;
	const uint32_t number = 7, later = 8, names = 1, sets = 4;
	uint64_t root, one, two, three, other, k, event[3] = { 0 }, before;
	int64_t now = 0;
	char name[20];
	uint32_t i;

	unlink(path_of("rename.dat"));
	check_status(load("rename", "rename.dat", APP_HIVE, KEY_ALL, &root), SUCCESS, "a hive to rename in");
	one = create_key(root, "One", 0);
	release(create_key(one, "Old", 0));
	set_value(one, "va", 4, &number, 4);
	release(one);
	release(root);
	/* From now on there are keys of the file and new ones. */
	check_status(load("rename", "rename.dat", APP_HIVE, KEY_ALL, &root), SUCCESS, "loaded again");
	key_call("NtOpenKey", root, "One", KEY_ALL, 0, &one);
	two = create_key(one, "Two", 0);
	three = create_key(two, "Three", 0);
	other = create_key(root, "Other", 0);
	set_value(two, "big", 3, big, sizeof(big));
	set_value(three, "vc", 4, &number, 4);
	for (i = 0; i < 30; i++) {
		snprintf(name, sizeof(name), "sub %u", i);
		release(create_key(two, name, 0));
	}

	for (i = 0; i < sizeof(rights) / sizeof(rights[0]); i++) {
		key_call("NtOpenKey", root, "One", rights[i].access, 0, &k);
		check_status(rename_key(k, "Uno"), rights[i].status, "the rights that renaming needs");
		if (!rights[i].status)
			check_status(rename_key(k, "One"), SUCCESS, "and back");
		release(k);
	}

	for (i = 0; i < 3; i++)
		CALL("NtCreateEvent", PTR(&event[i]), 0x1F0003, 0, 0, 0);
	CALL("NtNotifyChangeKey", root, event[0], 0, 0, PTR(&io), names, 0, 0, 0, 1);
	CALL("NtNotifyChangeKey", root, event[1], 0, 0, PTR(&io), names | sets, 1, 0, 0, 1);
	CALL("NtNotifyChangeKey", one, event[2], 0, 0, PTR(&io), names | sets, 0, 0, 0, 1);
	before = time_of(one);
	check_status(rename_key(one, "Eins"), SUCCESS, "rename a key with everything below it");
	check(time_of(one) == before, "its time stays");
	for (i = 0; i < 3; i++) {
		check_status(CALL("NtWaitForSingleObject", event[i], 0, PTR(&now)), SUCCESS, "who watches hears of it");
		release(event[i]);
	}
	check(!strcmp(name_of_key(one), "\\REGISTRY\\A\\rename\\Eins") &&
	      !strcmp(name_of_key(three), "\\REGISTRY\\A\\rename\\Eins\\Two\\Three"), "open handles have the new name");
	check(has_value(three, "vc", 4, &number, 4) && has_value(two, "big", 3, big, sizeof(big)) && count_keys(two) == 31,
	      "and see everything");
	check_status(set_value(three, "later", 4, &later, 4), SUCCESS, "they can be written to");
	check_status(open_key(root, "One", &k), NAME_NOT_FOUND, "the old name is gone");
	check_status(open_key(root, "eins\\TWO\\three", &k), SUCCESS, "the new one is there");
	check(has_value(k, "later", 4, &later, 4), "with the value");
	release(k);

	check_status(rename_key(one, "other"), CANNOT_DELETE, "a name that exists");
	check_status(rename_key(one, "Eins"), CANNOT_DELETE, "the key's own name");
	check_status(rename_key(one, "EINS"), CANNOT_DELETE, "in other letters");
	check_status(rename_key(one, ""), INVALID_PARAMETER, "no name");
	check_status(CALL("NtRenameKey", one, 0), ACCESS_VIOLATION, "no string");
	check_status(rename_key(one, "x\\y"), INVALID_PARAMETER, "a path");
	check_status(rename_key(root, "root"), ACCESS_DENIED, "the root of the hive");
	check_status(rename_key(0, "root"), INVALID_HANDLE, "no key");
	CALL("NtCreateEvent", PTR(&event[0]), 0x1F0003, 0, 0, 0);
	check_status(rename_key(event[0], "root"), TYPE_MISMATCH, "an event");
	release(event[0]);
	check_status(rename_key(two, "Zwei"), SUCCESS, "a key in the middle");
	check(!strcmp(name_of_key(three), "\\REGISTRY\\A\\rename\\Eins\\Zwei\\Three"), "the one below knows");
	k = create_key(root, "One", 0);
	check(k && !count_keys(k), "the old name can be used again, for an empty key");
	release(k);
	release(three);
	release(two);
	release(one);
	release(other);
	release(root);

	check_status(load("rename", "rename.dat", APP_HIVE, KEY_ALL, &root), SUCCESS, "and once more from the file");
	check(count_keys(root) == 3, "three keys");
	check_status(open_key(root, "Eins\\Old", &k), SUCCESS, "with the oldest");
	release(k);
	check_status(open_key(root, "Eins\\Zwei", &k), SUCCESS, "and the newest name");
	check(has_value(k, "big", 3, big, sizeof(big)) && count_keys(k) == 31, "complete");
	release(k);
	release(root);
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
	test_named();
	test_security();
	test_save();
	test_watches();
	test_told();
	test_rights();
	test_made_again();
	test_unchanged();
	test_large();
	test_merged();
	test_value_order(0);
	test_value_order(1);
	test_damage();
	test_tidy();
	test_rename();
	printf("registry_files: %d passed, %d failed\n", passed, failed);
	return failed != 0;
}
