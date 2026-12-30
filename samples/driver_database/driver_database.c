// SPDX-License-Identifier: GPL-2.0-only
/*
 * The driver database (nt_driverdb.c): which databases and packages there are, and what is known about one package that every
 * Windows has. Windows' servicing and driver installation ask for it through \Device\DeviceApi\CMApi.
 *
 * Runs on Windows 11, where it prints the expected file, and against glassbone.ko (see nt_compare.h).
 * Windows: cl /W3 driver_database.c ntdll.lib    Linux: cc -O2 -Wall -Wextra -I../../include ...
 */
#include "../common/nt_compare.h"

#define LIST       0x00470877U
#define KEYS       0x0047080FU
#define OPEN_KEY   0x0047086BU
#define PROPERTY   0x00470813U
#define DATABASES  0x00010001U
#define PACKAGES   0x00010002U
#define INF_FILES  0x00010003U
#define FILES      0x00010004U
#define DEVICE_IDS 0x00010005U
#define READ_KEY   0x00020019U
#define PACKAGE    "1394.inf_amd64_"
#define AN_INF     "1394.inf"
#define HEAD       16U      /* the answer: its length, the inner status, bytes, type, and then the data */
#define ROOM       (1 << 20)

struct unicode { uint16_t bytes, room; uint32_t pad; uint64_t text; };
struct attributes { uint32_t length, pad; uint64_t root, name; uint32_t flags, pad2; uint64_t security, quality; };
struct question { uint32_t length, flags, kind, pad; uint64_t name; uint32_t bytes, pad2, room, pad3; };

static uint64_t g_device, g_event;
static uint8_t g_out[ROOM];

static uint32_t widen(uint16_t *to, const char *text)
{
	uint32_t n = 0;

	do
		to[n] = (uint8_t)text[n];
	while (text[n++]);
	return n * 2;
}

static uint32_t ask(uint32_t code, const void *in, uint32_t length)
{
	uint64_t io[2] = { 0 };

	memset(g_out, 0, HEAD);
	return CALL("NtDeviceIoControlFile", g_device, g_event, 0, 0, PTR(io), code, PTR(in), length, PTR(g_out), ROOM);
}

static uint32_t word(int at)
{
	uint32_t value;

	memcpy(&value, g_out + at * 4, 4);
	return value;
}

static struct question about(uint32_t kind, const uint16_t *name, uint32_t bytes)
{
	return (struct question){ .length = sizeof(struct question), .kind = kind, .name = PTR(name), .bytes = bytes, .room = HEAD + 4 };
}

/* All names of a kind; @found gets the first one that begins with @start */
static void list(uint32_t kind, const char *start, char *found, size_t room, int show)
{
	const struct question q = about(kind, NULL, 0);
	const uint16_t *p = (const uint16_t *)(g_out + HEAD);
	const uint32_t st = ask(LIST, &q, sizeof(q));
	int names = 0;

	say("list of %x: %08x %08x", kind, st, word(1));
	for (; !st && !word(1) && *p; p++, names++) {
		char name[128];
		size_t n = 0;

		for (; *p; p++)
			if (n + 1 < sizeof(name))
				name[n++] = (char)*p;
		name[n] = '\0';
		if (show)
			say("  %s", name);
		if (start && !strncmp(name, start, strlen(start)))
			snprintf(found, room, "%s", name);
	}
	say("  %s", names > 100 ? "many" : names ? "some" : "none");
}

/* Which properties an object has, and of what type. The values belong to a version of Windows. */
static void properties(uint32_t kind, const char *label, const char *name, int show)
{
	uint16_t wide[128];
	const uint32_t bytes = widen(wide, name);
	const struct question q = about(kind, wide, bytes);
	static uint8_t keys[80 * 20];
	const uint32_t st = ask(KEYS, &q, sizeof(q));
	uint32_t count, i;

	say("%s: %08x %08x", label, st, word(1));
	if (st || word(1))
		return;
	count = word(2) / 20;
	if (!show) { /* which ones a database has depends on what was installed since */
		say("  %s", count > 5 ? "some" : "few");
		return;
	}
	if (count > 80)
		count = 80;
	memcpy(keys, g_out + HEAD, count * 20);
	for (i = 0; i < count; i++) {
		uint8_t raw[72] = { 72 };
		uint32_t id, first, last, again;

		memcpy(raw + 8, &kind, 4);
		memcpy(raw + 16, &q.name, 8);
		memcpy(raw + 24, &bytes, 4);
		memcpy(raw + 28, keys + i * 20, 20);
		raw[0x44] = HEAD + 4;
		memcpy(&first, keys + i * 20, 4);
		memcpy(&last, keys + i * 20 + 12, 4);
		memcpy(&id, keys + i * 20 + 16, 4);
		again = ask(PROPERTY, raw, sizeof(raw));
		say("  %08x-%08x %2u: %08x %08x type %x", first, last, id, again, word(1), word(3));
	}
}

/* A list or a text that is the same on every Windows */
static void property_text(uint32_t kind, const char *name, uint32_t format, uint32_t id)
{
	uint16_t wide[128];
	const uint64_t at = PTR(wide);
	const uint32_t bytes = widen(wide, name), key[5] = { format, 0x4f7a142cU, 0x74a2e194U, 0xbadb47ccU, id };
	uint32_t raw[18] = { sizeof(raw), 0, kind }, st, i;
	char text[300];

	memcpy(raw + 4, &at, 8);
	raw[6] = bytes;
	memcpy(raw + 7, key, sizeof(key));
	raw[17] = HEAD + 4;
	st = ask(PROPERTY, raw, sizeof(raw));
	for (i = 0; i < word(2) / 2 && i + 1 < sizeof(text); i++)
		text[i] = ((const uint16_t *)(g_out + HEAD))[i] ? (char)((const uint16_t *)(g_out + HEAD))[i] : '|';
	text[st || word(1) ? 0 : i] = 0;
	say("%s, %u: %08x %08x type %x %s", name, id, st, word(1), word(3), text);
}

/* The key of an object: where it is, and which values it has. The values themselves belong to a version of Windows. */
static void key_of(uint32_t kind, const char *label, const char *name)
{
	struct {
		uint32_t length, flags, kind, pad;
		uint64_t name;
		uint32_t bytes, access, how, pad2, room, pad3;
	} q = { .length = sizeof(q), .kind = kind, .access = READ_KEY, .how = 2, .room = HEAD };
	static uint32_t info[1024];
	uint16_t wide[128];
	uint32_t st, i, k, used = 0;
	char text[300] = "";
	uint64_t key;

	q.bytes = widen(wide, name);
	q.name = PTR(wide);
	st = ask(OPEN_KEY, &q, sizeof(q));
	say("key of %s: %08x %08x, %u bytes", label, st, word(1), word(0));
	if (st || word(1))
		return;
	memcpy(&key, g_out + 8, sizeof(key));
	st = CALL("NtQueryKey", key, 3, PTR(info), sizeof(info), PTR(&used)); /* its name */
	for (i = 0; !st && i < info[0] / 2 && i + 1 < sizeof(text); i++)
		text[i] = (char)((const uint16_t *)(info + 1))[i];
	text[i] = 0;
	say("  %08x at %s", st, strstr(text, "DriverDatabase") ? strstr(text, "DriverDatabase") : text);
	for (k = 0; kind != DATABASES && k < 40; k++) { /* those of a database depend on what was installed since */
		if (CALL("NtEnumerateValueKey", key, k, 0, PTR(info), sizeof(info), PTR(&used)))
			break;
		for (i = 0; i < info[2] / 2 && i + 1 < sizeof(text); i++)
			text[i] = (char)((const uint16_t *)(info + 3))[i];
		text[i] = 0;
		say("  value \"%s\", type %u", text, info[1]);
	}
	CALL("NtClose", key);
}

#ifndef _WIN32
#define SET_PROPERTY 0x00470817U
#define DELETE       0x00470873U

/* 0 when the request and what it asks for are fine */
static uint32_t answer(uint32_t code, const void *in, uint32_t length)
{
	const uint32_t st = ask(code, in, length);

	return st ? st : word(1);
}

static uint32_t set(uint64_t name, uint32_t bytes, uint32_t id, uint32_t type, const void *data, uint32_t size)
{
	static const uint32_t format[4] = { 0x8163eb01U, 0x4f7a142cU, 0x74a2e194U, 0xbadb47ccU };
	struct {
		uint32_t length, flags, kind, pad;
		uint64_t name;
		uint32_t bytes, format[4], id, type, pad2;
		uint64_t data;
		uint32_t size, room;
	} q = { .length = sizeof(q), .kind = PACKAGES, .name = name, .bytes = bytes, .id = id, .type = type, .data = PTR(data), .size = size,
		.room = 8 };

	memcpy(q.format, format, sizeof(format));
	return answer(SET_PROPERTY, &q, sizeof(q));
}

/* What the installation of a driver does: a new package, its properties, and what others then read. Says something only when it is wrong. */
static void write_package(void)
{
	static const char name[] = "@DRIVERS:gbtest.inf_amd64_0123456789abcdef";
	static const uint8_t date[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
	const uint16_t architecture = 9;
	const uint32_t version = 0x40000;
	uint16_t wide[64], published[16];
	struct {
		uint32_t length, flags, kind, pad;
		uint64_t name;
		uint32_t bytes, access, how, pad2, room, pad3;
	} q = { .length = sizeof(q), .kind = PACKAGES, .name = PTR(wide), .access = 0x0002001FU, .how = 2, .room = HEAD };
	uint32_t raw[18] = { sizeof(raw), 0, PACKAGES }, length = widen(published, "oem77.inf");
	uint64_t key;

	q.bytes = widen(wide, name);
	if (answer(OPEN_KEY, &q, sizeof(q)) != 0xC0000034U)
		say("a package that is not there can be opened");
	q.how = 1;
	if (answer(OPEN_KEY, &q, sizeof(q)))
		say("no new package: %08x", word(1));
	memcpy(&key, g_out + 8, sizeof(key));
	CALL("NtClose", key);
	if (set(PTR(wide), q.bytes, 10, 5, &architecture, 2) || set(PTR(wide), q.bytes, 14, 0x10, date, 8) ||
	    set(PTR(wide), q.bytes, 27, 7, &version, 4) || set(PTR(wide), q.bytes, 2, 0x12, published, length))
		say("a property cannot be written: %08x", word(1));
	/* Now without the database in front: the end of the value "Version" is still the date */
	memcpy(raw + 4, (uint64_t[]){ PTR(wide + 9) }, 8);
	raw[6] = q.bytes - 18;
	memcpy(raw + 7, (uint32_t[]){ 0x8163eb01U, 0x4f7a142cU, 0x74a2e194U, 0xbadb47ccU, 14 }, 20);
	raw[17] = HEAD + 4;
	if (answer(PROPERTY, raw, sizeof(raw)) || memcmp(g_out + HEAD, date, 8))
		say("the date is wrong: %08x", word(1));
	raw[11] = 5;
	if (answer(PROPERTY, raw, sizeof(raw)) || g_out[HEAD])
		say("it says that it came with Windows");
	if (answer(DELETE, &(struct question){ .length = 40, .kind = PACKAGES, .name = PTR(wide), .bytes = q.bytes, .room = 8 }, 40))
		say("it cannot be deleted: %08x", word(1));
	q.how = 2;
	if (answer(OPEN_KEY, &q, sizeof(q)) != 0xC0000034U)
		say("it is still there");
}
#endif

int main(int argc, char **argv)
{
	static const char device[] = "\\Device\\DeviceApi\\CMApi";
	uint16_t wide[64];
	struct unicode name = { .bytes = (uint16_t)(widen(wide, device) - 2), .room = sizeof(wide), .text = PTR(wide) };
	struct attributes oa = { .length = sizeof(oa), .name = PTR(&name), .flags = 0x40 };
	char package[128] = "";
	uint64_t io[2];

	if (!begin_test(argc, argv))
		return 1;
	say("open: %08x", CALL("NtCreateFile", PTR(&g_device), 0x80100000, PTR(&oa), PTR(io), 0, 0, 3, 1, 0x40, 0, 0));
	CALL("NtCreateEvent", PTR(&g_event), 0x1F0003, 0, 1, 0);
	list(DATABASES, NULL, NULL, 0, 1);
	list(PACKAGES, PACKAGE, package, sizeof(package), 0);
	properties(DATABASES, "database SYSTEM", "SYSTEM", 0);
	properties(DATABASES, "database DRIVERS", "DRIVERS", 0);
	properties(PACKAGES, "a package", package, 1);
	properties(PACKAGES, "no package", "nosuch.inf_amd64_0123456789abcdef", 1);
	list(INF_FILES, NULL, NULL, 0, 0);
	list(FILES, NULL, NULL, 0, 0);
	/* The id itself, compatible ids in their order, a feature score, and a class, whose list belongs to the computer */
	property_text(DEVICE_IDS, "USB\\Class_08&SubClass_06&Prot_50", 0x8163eb04U, 3);
	property_text(DEVICE_IDS, "USB\\Class_08&SubClass_06&Prot_50", 0x8163eb04U, 2);
	property_text(DEVICE_IDS, "USB\\Class_03&SubClass_01", 0x8163eb04U, 3);
	property_text(DEVICE_IDS, "HID_DEVICE_SYSTEM_MOUSE", 0x8163eb04U, 3);
	property_text(DEVICE_IDS, "USB\\ROOT_HUB30", 0x8163eb04U, 3);
	property_text(DEVICE_IDS, "PRINTENUM\\LocalPrintQueue", 0x8163eb04U, 3);
	property_text(DEVICE_IDS, "NOSUCH\\Device", 0x8163eb04U, 3);
	property_text(FILES, "usbser.sys", 0x8163eb03U, 2);
	properties(DEVICE_IDS, "an id", "GenDisk", 1);
	properties(FILES, "a file of a driver", "usbser.sys", 1);
	properties(INF_FILES, "a file", AN_INF, 1);
	properties(INF_FILES, "no file", "nosuch.inf", 1);
	key_of(INF_FILES, "a file", AN_INF);
	key_of(INF_FILES, "no file", "nosuch.inf");
	key_of(PACKAGES, "a package", package);
	key_of(DATABASES, "a database", "DRIVERS");
#ifndef _WIN32
	write_package();
#endif
	return end_test("driver_database");
}
