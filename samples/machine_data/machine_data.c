// SPDX-License-Identifier: GPL-2.0-only
/*
 * What programs learn about the computer: the tables of its firmware (GetSystemFirmwareTable), and the same SMBIOS table as a
 * block of WMI data, as wmiclnt.dll asks for it. The tables differ from computer to computer; the rules for asking do not. The
 * same source runs on Windows 11 (as a user without administrator rights) and printed machine_data.expected.
 *
 * Windows: cl /O2 machine_data.c, then machine_data.exe > machine_data.expected
 * Linux:   cc -O2 -Wall -Wextra -I../../include -o machine_data machine_data.c && ./machine_data machine_data.expected
 */
#include "../common/nt_compare.h"

#define FIRMWARE_TABLES 76U
#define ACPI            0x41435049U
#define SMBIOS          0x52534D42U
#define NOBODY          0x58585858U
#define HEAD            16U
#define ROOM            0x100000U
#define FILLED          0xCC
#define OBJ_NO_CASE     0x40U
#define SYNCHRONOUS     0x20U
#define READ_WRITE      0xC0100000U

static union {
	struct {
		uint32_t provider, action, table, bytes;
		uint8_t data[ROOM];
	} q;
	uint8_t raw[HEAD + ROOM];
} g_ask;
static uint32_t g_needed;

static uint32_t ask(uint32_t provider, uint32_t action, uint32_t table, uint32_t bytes, uint32_t total)
{
	memset(&g_ask, FILLED, sizeof(g_ask));
	g_ask.q.provider = provider;
	g_ask.q.action = action;
	g_ask.q.table = table;
	g_ask.q.bytes = bytes;
	g_needed = 0xDEAD;
	return CALL("NtQuerySystemInformation", FIRMWARE_TABLES, PTR(&g_ask), total, PTR(&g_needed));
}

/* The status, whether the length is that of the head and the answer, whether there is one */
static void answer(const char *what, uint32_t st)
{
	say("%s: %08x, both lengths %d, data %d", what, st, g_needed == g_ask.q.bytes + HEAD, g_ask.q.data[0] != FILLED);
}

static void firmware(const char *who, uint32_t provider, uint32_t table)
{
	uint32_t bytes, st;

	say("== %s", who);
	answer("list without room", ask(provider, 0, 0, 0, HEAD));
	answer("list with half of the room", ask(provider, 0, 0, 2, HEAD + 2));
	st = ask(provider, 0, 0, ROOM, HEAD + ROOM);
	answer("list", st);
	say("numbers of tables: %d", !st && g_ask.q.bytes >= 4 && g_ask.q.bytes % 4 == 0);
	answer("table without room", ask(provider, 1, table, 0, HEAD));
	bytes = g_ask.q.bytes;
	answer("one byte less", ask(provider, 1, table, bytes, HEAD + bytes - 1));
	answer("just enough, and no length", ask(provider, 1, table, 0, HEAD + bytes));
	answer("table", ask(provider, 1, table, ROOM, HEAD + ROOM));
	answer("another table", ask(provider, 1, 0x12345678, ROOM, HEAD + ROOM));
	answer("no such action", ask(provider, 2, 0, 64, HEAD + 64));
}

static const uint8_t *g_smbios;
static uint32_t g_smbios_bytes;

static void tables(void)
{
	uint8_t *copy;
	uint32_t st;

	firmware("ACPI", ACPI, 0x50434146 /* FACP */);
	ask(ACPI, 1, 0x50434146, ROOM, HEAD + ROOM);
	say("the table begins with its name %d and its length %d", !memcmp(g_ask.q.data, "FACP", 4), *(uint32_t *)(g_ask.q.data + 4) == g_ask.q.bytes);
	answer("the one that belongs to another", ask(ACPI, 1, 0x54445344 /* DSDT */, ROOM, HEAD + ROOM));
	answer("the one that Windows keeps", ask(ACPI, 1, 0x53434146 /* FACS */, ROOM, HEAD + ROOM));
	firmware("SMBIOS", SMBIOS, 0);
	ask(SMBIOS, 1, 0, ROOM, HEAD + ROOM);
	say("a new version %d, the length of the rest %d", g_ask.q.data[1] >= 2, *(uint32_t *)(g_ask.q.data + 4) + 8 == g_ask.q.bytes);
	g_smbios_bytes = g_ask.q.bytes;
	copy = malloc(g_smbios_bytes);
	memcpy(copy, g_ask.q.data, g_smbios_bytes);
	g_smbios = copy;
	say("== nobody");
	st = ask(NOBODY, 0, 0, 64, HEAD + 64);
	say("list: %08x, %u", st, g_needed);
	st = ask(NOBODY, 1, 0, 64, HEAD + 64);
	say("table: %08x, %u", st, g_needed);
	st = ask(SMBIOS, 0, 0, 0, 10);
	say("half of a question: %08x, %u", st, g_needed);
}

/* ---- The same through WMI ---- */

#define QUERY_ALL     0x224000U
#define QUERY_ONE     0x224004U
#define LIST_BLOCKS   0x224134U
#define BLOCK_INFO    0x224138U
#define OPEN_DATA     0x22413CU
#define LIST_CLASSES  0x224158U
#define QUERY_MANY    0x22812CU
#define UNKNOWN       0x224FF0U
#define SMBIOS_BLOCK  "8F680850-A584-11D1-BF38-00A0C9062910"
#define NO_BLOCK      "12345678-1234-1234-0102-030405060708"
#define ALL_DATA      1U
#define ONE_INSTANCE  2U
#define TOO_SMALL     0x20U
#define STATIC_NAMES  0x80U

struct node {
	uint32_t bytes, provider, version, next;
	uint64_t time;
	uint8_t guid[16];
	uint32_t client, flags;
	uint32_t rest[6];
};
struct open_block {
	uint64_t attributes;
	uint32_t access, pad;
	uint64_t handle;
};

static uint64_t g_device;
static struct nt_iosb g_io;
static uint8_t g_out[HEAD + ROOM];

static uint32_t device(uint32_t code, const void *in, uint32_t in_bytes, uint32_t out_bytes)
{
	g_io.status = g_io.info = 0;
	memset(g_out, 0, 256);
	return CALL("NtDeviceIoControlFile", g_device, 0, 0, 0, PTR(&g_io), code, PTR(in), in_bytes, PTR(g_out), out_bytes);
}

static void wide(struct nt_text *to, uint16_t *buffer, const char *text)
{
	int i;

	for (i = 0; text[i]; i++)
		buffer[i] = (uint8_t)text[i];
	to->length = to->room = (uint16_t)(i * 2);
	to->text = PTR(buffer);
}

static uint64_t open_block(const char *guid, uint32_t access, uint32_t *st)
{
	struct nt_object_attributes oa = { .length = sizeof(oa) };
	struct open_block ask_open = { .attributes = PTR(&oa), .access = access };
	struct nt_text name = { 0 };
	uint16_t buffer[64];
	char path[64];

	snprintf(path, sizeof(path), "\\WmiGuid\\%s", guid);
	wide(&name, buffer, path);
	oa.name = PTR(&name);
	*st = device(OPEN_DATA, &ask_open, sizeof(ask_open), sizeof(ask_open));
	return *st ? 0 : ((struct open_block *)g_out)->handle;
}

static void all_data(uint64_t block)
{
	struct node n = { .bytes = 48, .time = block, .flags = ALL_DATA };
	const struct node *got = (const struct node *)g_out;
	uint32_t st = device(QUERY_ALL, &n, 48, 72), needed = got->rest[0];

	say("all without room: %08x, %u bytes, flags %x, the block %d, the handle %d", st, (uint32_t)g_io.info, got->flags, got->guid[0] == 0x50,
	    got->time == block);
	st = device(QUERY_ALL, &n, 48, needed - 1);
	say("one byte less: %08x, as much as before %d", st, got->flags == TOO_SMALL && got->rest[0] == needed);
	st = device(QUERY_ALL, &n, 48, ROOM);
	say("all: %08x, as many bytes as it said %d, flags %x, data at %u, instances %u", st, g_io.info == needed && got->bytes == needed, got->flags,
	    got->rest[0], got->rest[1]);
	say("its place and length: %u, %d, the same table %d", got->rest[3], got->rest[4] == g_smbios_bytes, !memcmp(g_out + got->rest[3], g_smbios, g_smbios_bytes));
	say("the name behind it: %d, %u bytes with its end", got->rest[2] == ((got->rest[3] + g_smbios_bytes + 3) & ~3U),
	    *(uint16_t *)(g_out + *(uint32_t *)(g_out + got->rest[2])));
	say("too little for any answer: %08x", device(QUERY_ALL, &n, 48, 56));
	say("a request that is too short: %08x, too long: %08x", device(QUERY_ALL, &n, 47, 4096), device(QUERY_ALL, &n, 64, 4096));
	n.bytes = 40;
	say("with another length in it: %08x", device(QUERY_ALL, &n, 48, 4096));
	n.bytes = 48;
	n.flags = 0;
	say("without a kind: %08x", device(QUERY_ALL, &n, 48, 4096));
	n.flags = ALL_DATA;
	n.time = 0;
	say("without a block: %08x", device(QUERY_ALL, &n, 48, 4096));
}

static void one_instance(uint64_t block, const char *what, const char *instance)
{
	union {
		struct node n;
		uint8_t raw[128];
	} u;
	const struct node *got = (const struct node *)g_out;
	struct nt_text name;
	uint16_t buffer[32];
	uint32_t bytes, st;

	memset(&u, 0, sizeof(u));
	wide(&name, buffer, instance);
	bytes = (64 + 2 + name.length + 7) & ~7U;
	u.n = (struct node){ .bytes = bytes, .time = block, .flags = ONE_INSTANCE, .rest = { 64, 0, bytes, 0 } };
	memcpy(u.raw + 64, &name.length, 2);
	memcpy(u.raw + 66, buffer, name.length);
	st = device(QUERY_ONE, &u, bytes, 88);
	say("%s without room: %08x, flags %x, what it needs %d", what, st, got->flags, st || got->rest[0] == bytes + g_smbios_bytes);
	st = device(QUERY_ONE, &u, bytes, ROOM);
	if (st) {
		say("%s: %08x", what, st);
		return;
	}
	say("%s: %08x, bytes %d, flags %x, number %u, the same table %d", what, st, g_io.info == bytes + g_smbios_bytes, got->flags, got->rest[1],
	    got->rest[2] == bytes && got->rest[3] == g_smbios_bytes && !memcmp(g_out + bytes, g_smbios, g_smbios_bytes));
}

static void blocks(void)
{
	static const uint32_t rights[] = { 1, 4, 0x80000000, 0x2000000 }; /* everybody has these */
	struct nt_object_attributes oa = { .length = sizeof(oa), .flags = OBJ_NO_CASE };
	struct nt_text name = { 0 };
	struct {
		uint32_t count, pad;
		uint64_t handles[2];
	} many = { .count = 2 };
	uint16_t buffer[64];
	uint64_t block, other, info[2];
	uint32_t st, i;

	say("== WMI");
	wide(&name, buffer, "\\??\\WMIDataDevice");
	oa.name = PTR(&name);
	say("the device: %08x", CALL("NtOpenFile", PTR(&g_device), READ_WRITE, PTR(&oa), PTR(&g_io), 3, SYNCHRONOUS));
	open_block(NO_BLOCK, 1, &st);
	say("a block that nobody has: %08x", st);
	for (i = 0; i < sizeof(rights) / sizeof(rights[0]); i++) {
		block = open_block(SMBIOS_BLOCK, rights[i], &st);
		say("with the right %08x: %08x", rights[i], st);
		if (block)
			CALL("NtClose", block);
	}
	block = open_block(SMBIOS_BLOCK, 1, &st);
	other = open_block(SMBIOS_BLOCK, 4, &st);
	all_data(block);
	{
		struct node n = { .bytes = 48, .time = other, .flags = ALL_DATA };

		say("without the right to ask: %08x", device(QUERY_ALL, &n, 48, ROOM));
	}
	one_instance(block, "the instance", "SMBiosData");
	one_instance(block, "in other capitals", "smbIOSdata");
	one_instance(block, "with another name", "SMBiosDat");
	many.handles[0] = many.handles[1] = block;
	st = device(QUERY_MANY, &many, sizeof(many), ROOM);
	say("twice at once: %08x, the second behind the first %d", st, ((struct node *)g_out)->next == ((struct node *)g_out)->bytes &&
	    g_io.info == 2 * ((struct node *)g_out)->bytes && !((struct node *)(g_out + ((struct node *)g_out)->next))->next);
	info[0] = block;
	info[1] = 0;
	st = device(BLOCK_INFO, info, 16, 16);
	say("about the block: %08x, it costs something %d", st, ((uint64_t *)g_out)[1] != 0);
	say("half of that question: %08x, half of the room: %08x", device(BLOCK_INFO, info, 15, 16), device(BLOCK_INFO, info, 16, 15));
	say("names of blocks: %08x, too little for the number: %08x", device(LIST_BLOCKS, NULL, 0, 8), device(LIST_BLOCKS, NULL, 0, 4));
	st = device(LIST_BLOCKS, NULL, 0, 8 + 36);
	say("one of them: %08x, %u, %u bytes", st, ((uint32_t *)g_out)[1], (uint32_t)g_io.info);
	st = device(LIST_CLASSES, NULL, 0, ROOM);
	say("descriptions: %08x, the first begins behind the list %d, is a file %u", st, ((uint32_t *)g_out)[1] == 4 + 12 * ((uint32_t *)g_out)[0],
	    ((uint32_t *)g_out)[3]);
	i = (uint32_t)g_io.info;
	st = device(LIST_CLASSES, NULL, 0, 60);
	say("too little for them: %08x, %u bytes, the right number %d", st, (uint32_t)g_io.info, *(uint32_t *)g_out == i);
	say("no such request: %08x", device(UNKNOWN, info, 16, 16));
	CALL("NtClose", block);
	CALL("NtClose", other);
	CALL("NtClose", g_device);
}

int main(int argc, char **argv)
{
	if (!begin_test(argc, argv))
		return 1;
	tables();
	blocks();
	return end_test("machine_data");
}
