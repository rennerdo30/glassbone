// SPDX-License-Identifier: GPL-2.0-only
/*
 * Exercises the configuration manager of glassbone.ko from a Linux process:
 * boot on an installation, then the registry system services the way gbexec
 * forwards them.
 *
 * Build: cc -O2 -Wall -Wextra -I../../include -o cm_services cm_services.c
 * Run (root): cm_services /path/to/Windows [write|verify]
 * ("write", then reload the module and run "verify" to check the journal)
 */
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <sys/ioctl.h>
#include <time.h>
#include <unistd.h>

#include <linux/types.h>
#include "glassbone_uapi.h"

#define OBJ_CASE_INSENSITIVE 0x40
#define OBJ_OPENLINK 0x100
#define KEY_READ 0x20019
#define KEY_ALL_ACCESS 0xF003F
#define KEY_BASIC 0
#define KEY_FULL 2
#define KEY_NAME 3
#define KV_PARTIAL 2
#define REG_SZ 1
#define REG_LINK 6
#define REG_OPTION_VOLATILE 0x1
#define REG_OPTION_CREATE_LINK 0x2
#define REG_OPTION_OPEN_LINK 0x8
#define STATUS_SUCCESS 0
#define STATUS_NO_MORE_ENTRIES ((int32_t)0x8000001A)
#define STATUS_BUFFER_OVERFLOW ((int32_t)0x80000005)
#define STATUS_OBJECT_PATH_INVALID ((int32_t)0xC0000039)
#define NAME_CHARS 256
#define BIG_DATA_SEGMENT 16344
#define BIG_VALUE_CAP (256 * 1024)
#define POLICY_END_MARKER 0x45

struct ustr {
	uint16_t length;
	uint16_t maximum_length;
	uint32_t pad;
	uint16_t *buffer;
};

struct oattr {
	uint32_t length;
	uint32_t pad0;
	uint64_t root;
	struct ustr *name;
	uint32_t attributes;
	uint32_t pad1;
	void *sd;
	void *sqos;
};

static int g_fd, g_failures;

static void check(int ok, const char *what)
{
	printf("%s %s\n", ok ? "PASS" : "FAIL", what);
	if (!ok)
		g_failures++;
}

static void make_ustr(struct ustr *u, uint16_t *buf, const char *s)
{
	size_t n = strlen(s), i;

	for (i = 0; i < n; i++)
		buf[i] = (uint16_t)(unsigned char)s[i];
	u->buffer = buf;
	u->length = (uint16_t)(n * 2);
	u->maximum_length = (uint16_t)(n * 2);
}

static int32_t service(const char *name, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
		       uint64_t a4, uint64_t a5)
{
	struct gb_service_lookup lk = { 0 };
	struct gb_service_call call = { 0 };

	strncpy(lk.name, name, sizeof(lk.name) - 1);
	if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_LOOKUP, &lk) || lk.service < 0)
		return -1;
	call.service = (uint32_t)lk.service;
	call.args[0] = a0; call.args[1] = a1; call.args[2] = a2;
	call.args[3] = a3; call.args[4] = a4; call.args[5] = a5;
	if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_CALL, &call))
		return -2;
	return call.nt_status;
}

static int32_t open_key(const char *path, uint64_t root, uint64_t *h)
{
	uint16_t buf[NAME_CHARS];
	struct ustr u;
	struct oattr oa = { .length = sizeof(oa), .root = root, .name = &u,
			    .attributes = OBJ_CASE_INSENSITIVE };

	make_ustr(&u, buf, path);
	return service("NtOpenKey", (uint64_t)(uintptr_t)h, KEY_READ, (uint64_t)(uintptr_t)&oa,
		       0, 0, 0);
}

/* A REG_SZ value as ASCII; empty when absent */
static int32_t query_sz(uint64_t key, const char *value, char *out, size_t cap)
{
	uint16_t nbuf[NAME_CHARS];
	uint8_t rec[512];
	struct ustr u;
	uint32_t ret = 0, type, len, i;
	int32_t st;

	out[0] = 0;
	make_ustr(&u, nbuf, value);
	st = service("NtQueryValueKey", key, (uint64_t)(uintptr_t)&u, KV_PARTIAL,
		     (uint64_t)(uintptr_t)rec, sizeof(rec), (uint64_t)(uintptr_t)&ret);
	if (st)
		return st;
	memcpy(&type, rec + 4, 4);
	memcpy(&len, rec + 8, 4);
	for (i = 0; i + 1 < len / 2 && i + 1 < cap; i++)
		out[i] = (char)rec[12 + 2 * i];
	out[i] = 0;
	return type == REG_SZ ? STATUS_SUCCESS : -3;
}

static int close_handle(uint64_t h)
{
	struct gb_handle_op op = { .op = GB_HANDLE_OP_CLOSE, .handle = h };

	return ioctl(g_fd, GLASSBONE_IOC_HANDLE, &op) == 0 && op.nt_status == 0;
}

#define TEST_KEY "\\Registry\\Machine\\Software\\GlassboneTest"
#define TEST_DWORD 0x12345678u
#define REG_DWORD_TYPE 4
#define REG_CREATED_NEW_KEY 1
#define REG_OPENED_EXISTING_KEY 2
#define STATUS_OBJECT_NAME_NOT_FOUND ((int32_t)0xC0000034)

static int32_t create_key(const char *path, uint64_t *h, uint32_t *disposition)
{
	uint16_t buf[NAME_CHARS];
	struct ustr u;
	struct oattr oa = { .length = sizeof(oa), .name = &u, .attributes = OBJ_CASE_INSENSITIVE };

	struct gb_service_lookup lk = { 0 };
	struct gb_service_call call = { 0 };

	make_ustr(&u, buf, path);
	strncpy(lk.name, "NtCreateKey", sizeof(lk.name) - 1);
	if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_LOOKUP, &lk) || lk.service < 0)
		return -1;
	call.service = (uint32_t)lk.service;
	call.args[0] = (uint64_t)(uintptr_t)h;
	call.args[1] = KEY_ALL_ACCESS;
	call.args[2] = (uint64_t)(uintptr_t)&oa;
	call.args[6] = (uint64_t)(uintptr_t)disposition;
	if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_CALL, &call))
		return -2;
	return call.nt_status;
}

static int32_t set_dword(uint64_t key, const char *value, uint32_t data)
{
	uint16_t nbuf[NAME_CHARS];
	struct ustr u;

	make_ustr(&u, nbuf, value);
	return service("NtSetValueKey", key, (uint64_t)(uintptr_t)&u, 0, REG_DWORD_TYPE,
		       (uint64_t)(uintptr_t)&data, sizeof(data));
}

static int32_t get_dword(uint64_t key, const char *value, uint32_t *data)
{
	uint16_t nbuf[NAME_CHARS];
	uint8_t rec[64];
	struct ustr u;
	uint32_t ret = 0;
	int32_t st;

	make_ustr(&u, nbuf, value);
	st = service("NtQueryValueKey", key, (uint64_t)(uintptr_t)&u, KV_PARTIAL,
		     (uint64_t)(uintptr_t)rec, sizeof(rec), (uint64_t)(uintptr_t)&ret);
	if (!st)
		memcpy(data, rec + 12, 4);
	return st;
}

/* LastWriteTime of a key (KeyBasicInformation), 0 on failure */
static uint64_t key_time(uint64_t key)
{
	uint8_t rec[256];
	uint32_t ret = 0;
	uint64_t t = 0;

	if (service("NtQueryKey", key, KEY_BASIC, (uint64_t)(uintptr_t)rec, sizeof(rec),
		    (uint64_t)(uintptr_t)&ret, 0) == STATUS_SUCCESS)
		memcpy(&t, rec, sizeof(t));
	return t;
}

/* Now as a FILETIME */
#define NT_EPOCH_100NS 116444736000000000ULL
#define FILETIME_PER_SEC 10000000ULL
#define CLOCK_SLACK_SEC 60

static int32_t open_key_opts(const char *path, uint64_t root, uint32_t attrs, uint64_t *h)
{
	uint16_t buf[NAME_CHARS];
	struct ustr u;
	struct oattr oa = { .length = sizeof(oa), .root = root, .name = &u,
			    .attributes = OBJ_CASE_INSENSITIVE | attrs };

	*h = 0;
	make_ustr(&u, buf, path);
	return service("NtOpenKey", (uint64_t)(uintptr_t)h, KEY_ALL_ACCESS,
		       (uint64_t)(uintptr_t)&oa, 0, 0, 0);
}

static uint64_t filetime_now(void)
{
	return (uint64_t)time(NULL) * FILETIME_PER_SEC + NT_EPOCH_100NS;
}

/* Phase "write": creates the test key and a value; phase "verify" (after a module reload)
 * finds both through the journal, then deletes them again. */
static void check_writes(const char *phase)
{
	uint64_t key = 0, software = 0, created, changed;
	uint32_t disposition = 0, data = 0;
	uint16_t nbuf[NAME_CHARS];
	struct ustr u;
	int32_t st;

	if (!strcmp(phase, "write")) {
		uint64_t now = filetime_now(), slack = CLOCK_SLACK_SEC * FILETIME_PER_SEC;

		st = create_key(TEST_KEY, &key, &disposition);
		check(st == STATUS_SUCCESS && disposition == REG_CREATED_NEW_KEY, "NtCreateKey creates");
		created = key_time(key);
		check(created + slack > now && created < now + slack,
		      "a created key's LastWriteTime is the creation time");
		open_key("\\Registry\\Machine\\Software", 0, &software);
		check(key_time(software) == created, "creating a subkey gives its time to the parent");
		close_handle(software);
		check(set_dword(key, "Answer", TEST_DWORD) == STATUS_SUCCESS, "NtSetValueKey");
		changed = key_time(key);
		check(changed >= created, "setting a value updates the key's time");
		check(get_dword(key, "answer", &data) == STATUS_SUCCESS && data == TEST_DWORD,
		      "the value reads back (names ignore case)");
		check(set_dword(key, "Temp", 1) == STATUS_SUCCESS, "a second value");
		make_ustr(&u, nbuf, "Temp");
		check(service("NtDeleteValueKey", key, (uint64_t)(uintptr_t)&u, 0, 0, 0, 0) ==
		      STATUS_SUCCESS && get_dword(key, "Temp", &data) == STATUS_OBJECT_NAME_NOT_FOUND,
		      "NtDeleteValueKey");
		close_handle(key);
		st = create_key(TEST_KEY, &key, &disposition);
		check(st == STATUS_SUCCESS && disposition == REG_OPENED_EXISTING_KEY,
		      "NtCreateKey opens the existing key");
		close_handle(key);
		return;
	}
	st = open_key_opts(TEST_KEY, 0, 0, &key);
	check(st == STATUS_SUCCESS, "the created key survives a reboot (journal)");
	check(key_time(key) != 0, "a replayed key has a LastWriteTime");
	check(get_dword(key, "Answer", &data) == STATUS_SUCCESS && data == TEST_DWORD,
	      "so does its value");
	check(get_dword(key, "Temp", &data) == STATUS_OBJECT_NAME_NOT_FOUND,
	      "and the deletion of the other value");
	check(service("NtDeleteKey", key, 0, 0, 0, 0, 0) == STATUS_SUCCESS, "NtDeleteKey");
	close_handle(key);
	check(open_key(TEST_KEY, 0, &key) == STATUS_OBJECT_NAME_NOT_FOUND,
	      "a deleted key is gone");
}

static int32_t create_key_opts(const char *path, uint32_t attrs, uint32_t options,
			       uint64_t *h, uint32_t *disposition)
{
	uint16_t buf[NAME_CHARS];
	struct ustr u;
	struct oattr oa = { .length = sizeof(oa), .name = &u,
			    .attributes = OBJ_CASE_INSENSITIVE | attrs };
	struct gb_service_lookup lk = { 0 };
	struct gb_service_call call = { 0 };

	*h = 0;
	make_ustr(&u, buf, path);
	strncpy(lk.name, "NtCreateKey", sizeof(lk.name) - 1);
	if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_LOOKUP, &lk) || lk.service < 0)
		return -1;
	call.service = (uint32_t)lk.service;
	call.args[0] = (uint64_t)(uintptr_t)h;
	call.args[1] = KEY_ALL_ACCESS;
	call.args[2] = (uint64_t)(uintptr_t)&oa;
	call.args[5] = options;
	call.args[6] = (uint64_t)(uintptr_t)disposition;
	if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_CALL, &call))
		return -2;
	return call.nt_status;
}

static int32_t set_link_target(uint64_t link_key, const char *target)
{
	uint16_t nbuf[NAME_CHARS], tbuf[NAME_CHARS];
	struct ustr u, tu;

	make_ustr(&u, nbuf, "SymbolicLinkValue");
	make_ustr(&tu, tbuf, target);
	return service("NtSetValueKey", link_key, (uint64_t)(uintptr_t)&u, 0, REG_LINK,
		       (uint64_t)(uintptr_t)tbuf, tu.length);
}

static int query_key_name_ascii(uint64_t key, char *out, size_t cap)
{
	uint8_t rec[512];
	uint32_t ret = 0, len = 0, i;

	out[0] = 0;
	if (service("NtQueryKey", key, KEY_NAME, (uint64_t)(uintptr_t)rec, sizeof(rec),
		    (uint64_t)(uintptr_t)&ret, 0) != STATUS_SUCCESS)
		return 0;
	memcpy(&len, rec, 4);
	for (i = 0; i < len / 2 && i + 1 < cap; i++)
		out[i] = (char)rec[4 + 2 * i];
	out[i] = 0;
	return 1;
}

static void check_symlinks(void)
{
	const char *target = "\\Registry\\Machine\\Software\\GbSymTarget";
	const char *target_sub = "\\Registry\\Machine\\Software\\GbSymTarget\\Sub";
	const char *link = "\\Registry\\Machine\\Software\\GbSymLink";
	const char *link_sub = "\\Registry\\Machine\\Software\\GbSymLink\\Sub";
	const char *loop_a = "\\Registry\\Machine\\Software\\GbSymLoopA";
	const char *loop_b = "\\Registry\\Machine\\Software\\GbSymLoopB";
	uint64_t h_tgt = 0, h_sub = 0, h_lnk = 0, h_via = 0, h_via_sub = 0;
	uint64_t h_la = 0, h_lb = 0, h_bad = 0, h_sam = 0, h_sec_sam = 0, h_sec_lnk = 0;
	uint32_t disp = 0, val = 0, vtype = 0, vlen = 0, ret = 0;
	uint16_t nbuf[NAME_CHARS];
	uint8_t rec[256];
	struct ustr u;
	char kname[256];
	int32_t st;

	st = create_key_opts(target, 0, REG_OPTION_VOLATILE, &h_tgt, &disp);
	check(st == STATUS_SUCCESS && disp == REG_CREATED_NEW_KEY,
	      "REG_LINK test creates volatile target key");
	st = create_key_opts(target_sub, 0, REG_OPTION_VOLATILE, &h_sub, &disp);
	check(st == STATUS_SUCCESS && disp == REG_CREATED_NEW_KEY,
	      "REG_LINK test creates volatile target subkey");
	check(set_dword(h_sub, "Before", 0x11223344u) == STATUS_SUCCESS,
	      "REG_LINK test sets initial value on target subkey");

	st = create_key_opts(link, 0, REG_OPTION_VOLATILE | REG_OPTION_CREATE_LINK, &h_lnk, &disp);
	check(st == STATUS_SUCCESS && disp == REG_CREATED_NEW_KEY && h_lnk != 0,
	      "NtCreateKey creates volatile REG_LINK key");
	st = set_link_target(h_lnk, target);
	check(st == STATUS_SUCCESS, "NtSetValueKey sets SymbolicLinkValue (REG_LINK)");
	close_handle(h_lnk);

	/* Open through symlink and verify canonical resolved path */
	st = open_key(link, 0, &h_via);
	check(st == STATUS_SUCCESS && h_via != 0 &&
	      query_key_name_ascii(h_via, kname, sizeof(kname)) &&
	      !strcasecmp(kname, target),
	      "NtOpenKey follows REG_LINK to target key");
	if (h_via)
		close_handle(h_via);

	/* Open subkey through symlink, read existing value, write new value back to target */
	st = open_key_opts(link_sub, 0, 0, &h_via_sub);
	check(st == STATUS_SUCCESS && h_via_sub != 0,
	      "NtOpenKey traverses subkeys beneath REG_LINK");
	check(get_dword(h_via_sub, "Before", &val) == STATUS_SUCCESS && val == 0x11223344u,
	      "reading value through REG_LINK returns target value");
	check(set_dword(h_via_sub, "ThroughLink", 0x55667788u) == STATUS_SUCCESS &&
	      get_dword(h_sub, "ThroughLink", &val) == STATUS_SUCCESS && val == 0x55667788u,
	      "writing value through REG_LINK updates target key");
	if (h_via_sub)
		close_handle(h_via_sub);

	/* Open link itself with OBJ_OPENLINK and inspect SymbolicLinkValue */
	st = open_key_opts(link, 0, OBJ_OPENLINK, &h_lnk);
	check(st == STATUS_SUCCESS && h_lnk != 0 &&
	      query_key_name_ascii(h_lnk, kname, sizeof(kname)) &&
	      !strcasecmp(kname, link),
	      "NtOpenKey(OBJ_OPENLINK) opens the link key itself");
	make_ustr(&u, nbuf, "SymbolicLinkValue");
	memset(rec, 0, sizeof(rec));
	st = service("NtQueryValueKey", h_lnk, (uint64_t)(uintptr_t)&u, KV_PARTIAL,
		     (uint64_t)(uintptr_t)rec, sizeof(rec), (uint64_t)(uintptr_t)&ret);
	if (st == STATUS_SUCCESS) {
		memcpy(&vtype, rec + 4, 4);
		memcpy(&vlen, rec + 8, 4);
	}
	check(st == STATUS_SUCCESS && vtype == REG_LINK && vlen == strlen(target) * 2,
	      "OBJ_OPENLINK reads SymbolicLinkValue with type REG_LINK");

	/* Also verify NtOpenKeyEx(REG_OPTION_OPEN_LINK) opens the link itself */
	{
		uint16_t lbuf[NAME_CHARS];
		struct ustr lu;
		struct oattr loa = { .length = sizeof(loa), .name = &lu,
				     .attributes = OBJ_CASE_INSENSITIVE };
		uint64_t h_ex = 0;

		make_ustr(&lu, lbuf, link);
		st = service("NtOpenKeyEx", (uint64_t)(uintptr_t)&h_ex, KEY_READ,
			     (uint64_t)(uintptr_t)&loa, REG_OPTION_OPEN_LINK, 0, 0);
		check(st == STATUS_SUCCESS && h_ex != 0 &&
		      query_key_name_ascii(h_ex, kname, sizeof(kname)) &&
		      !strcasecmp(kname, link),
		      "NtOpenKeyEx(REG_OPTION_OPEN_LINK) opens the link key itself");
		if (h_ex)
			close_handle(h_ex);
	}

	/* Delete the link via OBJ_OPENLINK without deleting the target */
	st = service("NtDeleteKey", h_lnk, 0, 0, 0, 0, 0);
	close_handle(h_lnk);
	check(st == STATUS_SUCCESS &&
	      open_key_opts(link, 0, OBJ_OPENLINK, &h_bad) == STATUS_OBJECT_NAME_NOT_FOUND &&
	      get_dword(h_sub, "Before", &val) == STATUS_SUCCESS && val == 0x11223344u,
	      "NtDeleteKey on OBJ_OPENLINK deletes only the link, leaving target intact");

	/* Symlink loop detection */
	st = create_key_opts(loop_a, 0, REG_OPTION_VOLATILE | REG_OPTION_CREATE_LINK, &h_la, &disp);
	if (st == STATUS_SUCCESS)
		(void)set_link_target(h_la, loop_b);
	st = create_key_opts(loop_b, 0, REG_OPTION_VOLATILE | REG_OPTION_CREATE_LINK, &h_lb, &disp);
	if (st == STATUS_SUCCESS)
		(void)set_link_target(h_lb, loop_a);
	st = open_key(loop_a, 0, &h_bad);
	check(st == STATUS_OBJECT_PATH_INVALID && h_bad == 0,
	      "REG_LINK loop stops with STATUS_OBJECT_PATH_INVALID");
	if (h_la) {
		(void)service("NtDeleteKey", h_la, 0, 0, 0, 0, 0);
		close_handle(h_la);
	}
	if (h_lb) {
		(void)service("NtDeleteKey", h_lb, 0, 0, 0, 0, 0);
		close_handle(h_lb);
	}

	/* Cleanup test target */
	if (h_sub) {
		(void)service("NtDeleteKey", h_sub, 0, 0, 0, 0, 0);
		close_handle(h_sub);
	}
	if (h_tgt) {
		(void)service("NtDeleteKey", h_tgt, 0, 0, 0, 0, 0);
		close_handle(h_tgt);
	}

	/* Standard NT boot symlink: \REGISTRY\MACHINE\SECURITY\SAM -> \REGISTRY\MACHINE\SAM\SAM */
	if (open_key("\\Registry\\Machine\\SAM\\SAM", 0, &h_sam) == STATUS_SUCCESS) {
		close_handle(h_sam);
		st = open_key("\\Registry\\Machine\\SECURITY\\SAM", 0, &h_sec_sam);
		check(st == STATUS_SUCCESS && h_sec_sam != 0 &&
		      query_key_name_ascii(h_sec_sam, kname, sizeof(kname)) &&
		      !strcasecmp(kname, "\\Registry\\Machine\\SAM\\SAM"),
		      "\\Registry\\Machine\\SECURITY\\SAM links to \\Registry\\Machine\\SAM\\SAM");
		if (h_sec_sam)
			close_handle(h_sec_sam);

		st = open_key_opts("\\Registry\\Machine\\SECURITY\\SAM", 0, OBJ_OPENLINK,
				   &h_sec_lnk);
		check(st == STATUS_SUCCESS && h_sec_lnk != 0 &&
		      query_key_name_ascii(h_sec_lnk, kname, sizeof(kname)) &&
		      !strcasecmp(kname, "\\Registry\\Machine\\SECURITY\\SAM"),
		      "\\Registry\\Machine\\SECURITY\\SAM opens as link with OBJ_OPENLINK");
		if (h_sec_lnk)
			close_handle(h_sec_lnk);
	}
}

int main(int argc, char **argv)
{
	struct gb_boot boot = { 0 };
	uint64_t cv = 0, lsa = 0, machine = 0, sub = 0;
	char text[128];
	uint8_t rec[1024];
	uint32_t ret = 0, subkeys = 0, index;
	int32_t st;
	int saw_software = 0;

	if (argc < 2) {
		fprintf(stderr, "usage: %s <Windows directory> [write|verify]\n", argv[0]);
		return 2;
	}
	g_fd = open("/dev/glassbone", O_RDWR);
	if (g_fd < 0) {
		perror("/dev/glassbone");
		return 2;
	}
	strncpy(boot.system_root, argv[1], sizeof(boot.system_root) - 1);
	if (ioctl(g_fd, GLASSBONE_IOC_BOOT, &boot))
		perror("boot");
	printf("boot: status %#x, %u hives\n", (unsigned)boot.nt_status, boot.hives_loaded);
	check(boot.hives_loaded == 5 || boot.nt_status == (int32_t)0xC0000035,
	      "the five machine hives are loaded");

	st = open_key("\\Registry\\Machine\\Software\\Microsoft\\Windows NT\\CurrentVersion", 0, &cv);
	check(st == STATUS_SUCCESS, "NtOpenKey SOFTWARE\\...\\CurrentVersion");
	st = query_sz(cv, "CurrentBuild", text, sizeof(text));
	printf("CurrentBuild=%s\n", text);
	check(st == STATUS_SUCCESS && text[0], "NtQueryValueKey CurrentBuild");
	st = query_sz(cv, "ProductName", text, sizeof(text));
	printf("ProductName=%s\n", text);
	check(st == STATUS_SUCCESS && !strncmp(text, "Windows", 7), "NtQueryValueKey ProductName");

	st = open_key("\\REGISTRY\\MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Lsa", 0, &lsa);
	check(st == STATUS_SUCCESS, "CurrentControlSet follows Select\\Current");
	st = open_key("JD", lsa, &sub);
	check(st == STATUS_SUCCESS, "a key relative to a key handle");
	{
		uint64_t missing = 0;
		uint32_t disposition = 0;

		/* Cm reports a missing component anywhere as NAME_NOT_FOUND, never PATH_NOT_FOUND */
		st = open_key("GbNoSuchKey\\Sub", lsa, &missing);
		check(st == STATUS_OBJECT_NAME_NOT_FOUND, "a missing intermediate key is NAME_NOT_FOUND");
		st = create_key("\\REGISTRY\\MACHINE\\SOFTWARE\\GbNoSuchKey\\Sub", &missing, &disposition);
		check(st == STATUS_OBJECT_NAME_NOT_FOUND,
		      "NtCreateKey below a missing parent is NAME_NOT_FOUND");
	}
	st = service("NtQueryKey", lsa, KEY_FULL, (uint64_t)(uintptr_t)rec, sizeof(rec),
		     (uint64_t)(uintptr_t)&ret, 0);
	{
		uint32_t keys, values;

		memcpy(&keys, rec + 0x14, 4);
		memcpy(&values, rec + 0x20, 4);
		check(st == STATUS_SUCCESS && keys > 0 && values > 0 && ret == 0x2c,
		      "NtQueryKey KeyFullInformation counts subkeys and values");
	}

	st = open_key("\\Registry\\Machine", 0, &machine);
	for (index = 0;; index++) {
		uint32_t nlen;

		st = service("NtEnumerateKey", machine, index, KEY_BASIC, (uint64_t)(uintptr_t)rec,
			     sizeof(rec), (uint64_t)(uintptr_t)&ret);
		if (st)
			break;
		memcpy(&nlen, rec + 0xc, 4);
		if (nlen == 16 && rec[0x10] == 'S' && rec[0x12] == 'O')
			saw_software = 1;
		subkeys++;
	}
	/* An installation that has run may also have COMPONENTS, for example. */
	check(st == STATUS_NO_MORE_ENTRIES && subkeys >= 5 && saw_software,
	      "\\Registry\\Machine lists its five hives (HARDWARE, SAM, SECURITY, SOFTWARE, SYSTEM)");

	st = service("NtQueryValueKey", cv, 0, KV_PARTIAL, (uint64_t)(uintptr_t)rec, 4,
		     (uint64_t)(uintptr_t)&ret);
	check(st != STATUS_SUCCESS, "a missing default value is reported");
	/* A size probe: no buffer, the needed size back (the kernel writes nothing past it) */
	ret = 0;
	st = service("NtQueryKey", lsa, KEY_FULL, 0, 0, (uint64_t)(uintptr_t)&ret, 0);
	check(st == (int32_t)0xC0000023 && ret >= 0x2c, "NtQueryKey with no buffer asks for the size");

	{
		/* A value above 16344 bytes is stored in big data segments of 16344 bytes each;
		 * the license policy is one: total size first, end marker 0x45 last */
		static uint8_t big[BIG_VALUE_CAP];
		uint64_t opts = 0;
		uint32_t len = 0, total = 0, marker = 0;
		uint16_t nbuf[NAME_CHARS];
		struct ustr u;

		st = open_key("\\Registry\\Machine\\System\\CurrentControlSet\\Control\\ProductOptions", 0,
			      &opts);
		make_ustr(&u, nbuf, "ProductPolicy");
		st = service("NtQueryValueKey", opts, (uint64_t)(uintptr_t)&u, KV_PARTIAL,
			     (uint64_t)(uintptr_t)big, sizeof(big), (uint64_t)(uintptr_t)&ret);
		memcpy(&len, big + 8, 4);
		if (!st && len > BIG_DATA_SEGMENT && len <= sizeof(big) - 12) {
			memcpy(&total, big + 12, 4);
			memcpy(&marker, big + 12 + len - 4, 4);
		}
		check(st == STATUS_SUCCESS && len > BIG_DATA_SEGMENT && total == len &&
		      marker == POLICY_END_MARKER, "a big data value reads back whole");
		close_handle(opts);
	}

	{
		/* Milestone 9: HKU\S-1-5-18 aliases HKU\.DEFAULT */
		uint64_t s18 = 0;

		st = open_key("\\Registry\\User\\S-1-5-18\\Software", 0, &s18);
		check(st == STATUS_SUCCESS && s18 != 0,
		      "\\Registry\\User\\S-1-5-18 aliases \\Registry\\User\\.DEFAULT");
		if (s18)
			close_handle(s18);
	}

	{
		/* Milestone 9: NtLoadKey / NtUnloadKey dynamic hive lifecycle */
		uint16_t tgt_buf[NAME_CHARS], file_buf[NAME_CHARS];
		struct ustr tgt_u, file_u;
		struct oattr tgt_oa = { sizeof(tgt_oa), 0, 0, &tgt_u, OBJ_CASE_INSENSITIVE, 0, NULL, NULL };
		struct oattr file_oa = { sizeof(file_oa), 0, 0, &file_u, OBJ_CASE_INSENSITIVE, 0, NULL, NULL };
		uint64_t loaded_sw = 0;

		make_ustr(&tgt_u, tgt_buf, "\\Registry\\User\\GB_TEST_M9_HIVE");
		make_ustr(&file_u, file_buf, "\\??\\C:\\Windows\\System32\\config\\DEFAULT");
		st = service("NtLoadKey", (uint64_t)(uintptr_t)&tgt_oa,
			     (uint64_t)(uintptr_t)&file_oa, 0, 0, 0, 0);
		check(st == STATUS_SUCCESS, "NtLoadKey mounts dynamic hive");
		if (st == STATUS_SUCCESS) {
			st = open_key("\\Registry\\User\\GB_TEST_M9_HIVE\\Software", 0, &loaded_sw);
			check(st == STATUS_SUCCESS && loaded_sw != 0,
			      "key inside NtLoadKey hive opens");
			if (loaded_sw)
				close_handle(loaded_sw);
			st = service("NtUnloadKey", (uint64_t)(uintptr_t)&tgt_oa, 0, 0, 0, 0, 0);
			check(st == STATUS_SUCCESS, "NtUnloadKey unmounts dynamic hive");
		}
	}

	{
		/* Milestone 10: Registry Transactions (NtCreateRegistryTransaction / NtOpenKeyTransactedEx / Commit / Rollback) */
		uint64_t tx1 = 0, tx2 = 0, txk = 0;
		uint16_t kbuf[NAME_CHARS];
		struct ustr ku;
		struct oattr koa = { sizeof(koa), 0, 0, &ku, OBJ_CASE_INSENSITIVE, 0, NULL, NULL };

		st = service("NtCreateRegistryTransaction", (uint64_t)(uintptr_t)&tx1,
			     0x000F003FU, 0, 0, 0, 0);
		check(st == STATUS_SUCCESS && tx1 != 0, "NtCreateRegistryTransaction creates tx");
		if (tx1) {
			make_ustr(&ku, kbuf, "\\Registry\\Machine\\Software\\Microsoft\\Windows NT\\CurrentVersion");
			st = service("NtOpenKeyTransactedEx", (uint64_t)(uintptr_t)&txk,
				     0x00020019U, (uint64_t)(uintptr_t)&koa, 0, tx1, 0);
			check(st == STATUS_SUCCESS && txk != 0, "NtOpenKeyTransactedEx opens key in tx");
			if (txk)
				close_handle(txk);
			st = service("NtCommitRegistryTransaction", tx1, 0, 0, 0, 0, 0);
			check(st == STATUS_SUCCESS, "NtCommitRegistryTransaction commits tx");
			close_handle(tx1);
		}
		st = service("NtCreateRegistryTransaction", (uint64_t)(uintptr_t)&tx2,
			     0x000F003FU, 0, 0, 0, 0);
		if (st == STATUS_SUCCESS && tx2) {
			st = service("NtRollbackRegistryTransaction", tx2, 0, 0, 0, 0, 0);
			check(st == STATUS_SUCCESS, "NtRollbackRegistryTransaction rolls back tx");
			close_handle(tx2);
		} else {
			check(0, "NtCreateRegistryTransaction (rollback)");
		}
	}

	{
		/* Milestone 12: Authentic Ring-0 HARDWARE\DESCRIPTION\System\CentralProcessor\0 */
		uint64_t cpu0 = 0;
		char pname[128];
		char vendor[64];
		uint16_t mhz_w[NAME_CHARS];
		uint8_t rec[128];
		struct ustr mhz_u;
		uint32_t ret = 0, vtype = 0, vlen = 0, mhz = 0;

		st = open_key("\\Registry\\Machine\\HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0",
			      0, &cpu0);
		check(st == STATUS_SUCCESS && cpu0 != 0,
		      "HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0 seeded at boot");
		if (cpu0) {
			st = query_sz(cpu0, "ProcessorNameString", pname, sizeof(pname));
			check(st == STATUS_SUCCESS && pname[0] != '\0',
			      "CentralProcessor\\0 ProcessorNameString non-empty");
			st = query_sz(cpu0, "VendorIdentifier", vendor, sizeof(vendor));
			check(st == STATUS_SUCCESS && vendor[0] != '\0',
			      "CentralProcessor\\0 VendorIdentifier non-empty");

			make_ustr(&mhz_u, mhz_w, "~MHz");
			memset(rec, 0, sizeof(rec));
			st = service("NtQueryValueKey", cpu0, (uint64_t)(uintptr_t)&mhz_u,
				     KV_PARTIAL, (uint64_t)(uintptr_t)rec, sizeof(rec),
				     (uint64_t)(uintptr_t)&ret);
			if (st == STATUS_SUCCESS) {
				memcpy(&vtype, rec + 4, 4);
				memcpy(&vlen, rec + 8, 4);
				if (vlen >= 4)
					memcpy(&mhz, rec + 12, 4);
			}
			check(st == STATUS_SUCCESS && vtype == 4 && vlen == 4 && mhz > 0,
			      "CentralProcessor\\0 ~MHz REG_DWORD > 0");
			close_handle(cpu0);
		}
	}

	check_symlinks();

	{
		/* Milestone 14: Win11 ABI checks (KeyCachedInformation 40B, KeyValueFullInformation
		 * 8-byte DataOffset alignment, KeyLayerInformation, NtEnumerateKey class bounds,
		 * and Key handle GrantedAccess propagation) */
		uint8_t kbuf[512];
		uint32_t ret = 0;
		uint16_t vname[NAME_CHARS];
		struct ustr vu;

		/* KeyCachedInformation (4): exact 40B (0x28) struct */
		st = service("NtQueryKey", cv, 4, (uint64_t)(uintptr_t)kbuf, 36,
			     (uint64_t)(uintptr_t)&ret, 0);
		check(st == (int32_t)0xC0000023 && ret == 40U,
		      "NtQueryKey(KeyCachedInformation) requires 40 bytes");
		st = service("NtQueryKey", cv, 4, (uint64_t)(uintptr_t)kbuf, sizeof(kbuf),
			     (uint64_t)(uintptr_t)&ret, 0);
		check(st == STATUS_SUCCESS && ret == 40U,
		      "NtQueryKey(KeyCachedInformation) returns 40 bytes");

		/* KeyLayerInformation (9) -> STATUS_INVALID_PARAMETER on non-layered key */
		st = service("NtQueryKey", cv, 9, (uint64_t)(uintptr_t)kbuf, sizeof(kbuf),
			     (uint64_t)(uintptr_t)&ret, 0);
		check(st == (int32_t)0xC000000D,
		      "NtQueryKey(KeyLayerInformation) returns STATUS_INVALID_PARAMETER");

		/* KeyTrustInformation (8): the keys of the machine are, those of a user are not */
		{
			uint32_t of_machine = 7, of_user = 7;
			uint64_t user = 0;

			service("NtQueryKey", cv, 8, (uint64_t)(uintptr_t)&of_machine, 4, (uint64_t)(uintptr_t)&ret, 0);
			open_key("\\Registry\\User\\.DEFAULT", 0, &user);
			service("NtQueryKey", user, 8, (uint64_t)(uintptr_t)&of_user, 4, (uint64_t)(uintptr_t)&ret, 0);
			check(of_machine == 1 && of_user == 0, "which keys are trusted");
			close_handle(user);
		}

		/* NtEnumerateKey rejects non-enum classes (>= 3) with STATUS_INVALID_PARAMETER */
		st = service("NtEnumerateKey", machine, 0, 3, (uint64_t)(uintptr_t)kbuf,
			     sizeof(kbuf), (uint64_t)(uintptr_t)&ret);
		check(st == (int32_t)0xC000000D,
		      "NtEnumerateKey(KeyNameInformation) returns STATUS_INVALID_PARAMETER");

		/* KeyValueFullInformation (1): DataOffset is 8-byte aligned on x64 */
		make_ustr(&vu, vname, "ProductName");
		memset(kbuf, 0, sizeof(kbuf));
		st = service("NtQueryValueKey", cv, (uint64_t)(uintptr_t)&vu, 1,
			     (uint64_t)(uintptr_t)kbuf, sizeof(kbuf), (uint64_t)(uintptr_t)&ret);
		if (st == STATUS_SUCCESS) {
			uint32_t doff = 0;

			memcpy(&doff, kbuf + 8, 4);
			check((doff & 7U) == 0U && doff == 48U,
			      "NtQueryValueKey(KeyValueFullInformation) 8-byte aligns DataOffset");
		} else {
			check(0, "NtQueryValueKey(KeyValueFullInformation) ProductName succeeded");
		}

		/* Key handle preserves real non-zero GrantedAccess (KEY_READ = 0x20019) */
		memset(kbuf, 0, 64);
		st = service("NtQueryObject", cv, 0 /* ObjectBasicInformation */,
			     (uint64_t)(uintptr_t)kbuf, 56, (uint64_t)(uintptr_t)&ret, 0);
		if (st == STATUS_SUCCESS) {
			uint32_t granted = 0;

			memcpy(&granted, kbuf + 4, 4);
			check((granted & KEY_READ) == KEY_READ,
			      "Registry key handle preserves KEY_READ GrantedAccess");
		} else {
			check(0, "NtQueryObject(ObjectBasicInformation) on key handle");
		}

		/* Lowercase open yields canonical hive casing in KeyNameInformation (3) */
		{
			uint64_t hlow = 0;
			char cname[256];

			st = open_key("\\registry\\machine\\software\\microsoft\\windows nt\\currentversion",
				      0, &hlow);
			check(st == STATUS_SUCCESS && hlow != 0 &&
			      query_key_name_ascii(hlow, cname, sizeof(cname)) &&
			      strcmp(cname, "\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion") == 0,
			      "NtQueryKey(KeyNameInformation) returns canonical hive casing");
			if (hlow)
				close_handle(hlow);
		}

		/* Exact STATUS_BUFFER_TOO_SMALL vs STATUS_BUFFER_OVERFLOW on KeyNameInformation (3) */
		st = service("NtQueryKey", cv, KEY_NAME, (uint64_t)(uintptr_t)kbuf, 3,
			     (uint64_t)(uintptr_t)&ret, 0);
		check(st == (int32_t)0xC0000023 && ret > 4U,
		      "NtQueryKey(KeyNameInformation) len=3 returns STATUS_BUFFER_TOO_SMALL");
		st = service("NtQueryKey", cv, KEY_NAME, (uint64_t)(uintptr_t)kbuf, 4,
			     (uint64_t)(uintptr_t)&ret, 0);
		check(st == STATUS_BUFFER_OVERFLOW && ret > 4U,
		      "NtQueryKey(KeyNameInformation) len=4 returns STATUS_BUFFER_OVERFLOW");
	}

	close_handle(sub);
	close_handle(lsa);
	close_handle(cv);
	close_handle(machine);
	if (argc > 2)
		check_writes(argv[2]);
	printf("%d failures\n", g_failures);
	return g_failures ? 1 : 0;
}
