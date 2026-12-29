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
#define PROPERTY   0x00470813U
#define DATABASES  0x00010001U
#define PACKAGES   0x00010002U
#define PACKAGE    "1394.inf_amd64_"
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
		uint32_t id, first, again;

		memcpy(raw + 8, &kind, 4);
		memcpy(raw + 16, &q.name, 8);
		memcpy(raw + 24, &bytes, 4);
		memcpy(raw + 28, keys + i * 20, 20);
		raw[0x44] = HEAD + 4;
		memcpy(&first, keys + i * 20, 4);
		memcpy(&id, keys + i * 20 + 16, 4);
		again = ask(PROPERTY, raw, sizeof(raw));
		say("  %08x %2u: %08x %08x type %x", first, id, again, word(1), word(3));
	}
}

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
	return end_test("driver_database");
}
