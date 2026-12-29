// SPDX-License-Identifier: GPL-2.0-only
/*
 * Extended attributes of files: setting, asking in every way, files that are made with some, and all mistakes, told line by line.
 * The same source runs on Windows 11, which printed file_attributes.expected, and against glassbone.ko, which has to print the same.
 *
 * Windows: cl /O2 file_attributes.c, then file_attributes.exe > file_attributes.expected
 * Linux:   cc -O2 -Wall -Wextra -I../../include -o file_attributes file_attributes.c && ./file_attributes file_attributes.expected
 */
#include "../common/nt_compare.h"

#define FILE_NAME       "gb_file_attributes"
#define READ_EA         0x00000008U
#define READ_DATA       0x00000001U
#define ALL_RIGHTS      0x0013019FU /* read, write, extended attributes, delete */
#define SYNCHRONIZE_    0x00100000U
#define SHARE_ALL       7U
#define SUPERSEDE       0U
#define OPEN_ONLY       1U
#define CREATE_ONLY     2U
#define OPEN_OR_MAKE    3U
#define OVERWRITE       4U
#define OVERWRITE_OR_MAKE 5U
#define AS_FOLDER       0x00000001U
#define AS_FILE         0x00000040U
#define KNOWS_NO_EA     0x00000200U
#define ON_CLOSE        0x00001000U
#define NEEDED          0x80U
#define UNTOUCHED       0x7777U

static uint16_t g_path[300];
static uint8_t g_list[200000];
static uint32_t g_size;

/* ---- Lists ---- */

static void begin_list(void)
{
	memset(g_list, 0, 1000);
	g_size = 0;
}

/* FILE_FULL_EA_INFORMATION. The one before it learns where it is. */
static void add(const char *name, const char *value, uint32_t bytes, uint8_t flags)
{
	static uint32_t last;
	const uint8_t length = (uint8_t)strlen(name);
	const uint16_t size = (uint16_t)bytes;
	uint32_t at = (g_size + 3) & ~3U, step;

	if (g_size) {
		step = at - last;
		memcpy(g_list + last, &step, 4);
	}
	memset(g_list + at, 0, 8);
	g_list[at + 4] = flags;
	g_list[at + 5] = length;
	memcpy(g_list + at + 6, &size, 2);
	memcpy(g_list + at + 8, name, length + 1U);
	if (value)
		memcpy(g_list + at + 8 + length + 1, value, bytes);
	last = at;
	g_size = at + 8 + length + 1 + bytes;
}

/* FILE_GET_EA_INFORMATION for names with a line between them */
static uint32_t ask_for(uint8_t *out, const char *names)
{
	uint32_t at = 0, step;

	for (;;) {
		const uint32_t length = (uint32_t)strcspn(names, "|");

		memset(out + at, 0, length + 12);
		out[at + 4] = (uint8_t)length;
		memcpy(out + at + 5, names, length);
		step = (5 + length + 1 + 3) & ~3U;
		names += length;
		if (!*names++)
			return at + 5 + length + 1;
		memcpy(out + at, &step, 4);
		at += step;
	}
}

static void describe(char *out, size_t room, const uint8_t *data, uint64_t bytes)
{
	uint64_t at = 0;
	size_t used = 0;

	out[0] = 0;
	while (at + 8 < bytes && used + 60 < room) {
		uint32_t next;
		uint16_t length, i;

		memcpy(&next, data + at, 4);
		memcpy(&length, data + at + 6, 2);
		used += (size_t)snprintf(out + used, room - used, " [%u %x ", next, data[at + 4]);
		for (i = 0; i < data[at + 5] && used + 20 < room; i++) {
			const uint8_t c = data[at + 8 + i];

			used += (size_t)snprintf(out + used, room - used, c < 128 ? "%c" : "<%02x>", c);
		}
		used += (size_t)snprintf(out + used, room - used, " %u:", length);
		for (i = 0; i < length && i < 4; i++)
			used += (size_t)snprintf(out + used, room - used, "%02x", data[at + 8 + data[at + 5] + 1 + i]);
		used += (size_t)snprintf(out + used, room - used, "]");
		if (!next)
			break;
		at += next;
	}
}

/* ---- Calls ---- */

static void set(uint64_t h, const char *what)
{
	struct nt_iosb io = { UNTOUCHED, UNTOUCHED };
	const uint32_t st = CALL("NtSetEaFile", h, PTR(&io), PTR(g_list), g_size);

	say("set %s: %08x %x", what, st, (uint32_t)io.info);
}

static void set_one(uint64_t h, const char *what, const char *name, const char *value, uint8_t flags)
{
	begin_list();
	add(name, value, (uint32_t)strlen(value), flags);
	set(h, what);
}

static void get(uint64_t h, const char *what, uint32_t room, int single, const char *names, uint32_t *index, int restart)
{
	struct nt_iosb io = { UNTOUCHED, UNTOUCHED };
	static uint8_t data[1024], wanted[300];
	const uint32_t bytes = names ? ask_for(wanted, names) : 0;
	char text[600];
	uint32_t st;

	memset(data, 0xEE, sizeof(data));
	st = CALL("NtQueryEaFile", h, PTR(&io), PTR(data), room, (uint64_t)single, names ? PTR(wanted) : 0, bytes, PTR(index), (uint64_t)restart);
	describe(text, sizeof(text), data, st == 0 || st == 0x80000005U ? io.info : 0);
	say("get %s: %08x %u%s", what, st, (uint32_t)io.info, text);
}

static void size_of(uint64_t h, const char *what)
{
	struct nt_iosb io = { 0 };
	uint32_t bytes = 0x7777;
	const uint32_t st = CALL("NtQueryInformationFile", h, PTR(&io), PTR(&bytes), 4, 7);

	say("size %s: %08x %u", what, st, bytes);
}

/* With the list that was made last, if @with_list */
static uint64_t open_it(const char *what, uint32_t access, uint32_t disposition, uint32_t options, int with_list)
{
	struct nt_text us = { .length = (uint16_t)(units(g_path) * 2), .room = (uint16_t)(units(g_path) * 2), .text = PTR(g_path) };
	struct nt_object_attributes oa = { .length = sizeof(oa), .name = PTR(&us), .flags = 0x40 };
	struct nt_iosb io = { UNTOUCHED, UNTOUCHED };
	uint64_t h = 0;
	const uint32_t st = CALL("NtCreateFile", PTR(&h), access | SYNCHRONIZE_, PTR(&oa), PTR(&io), 0, 0x80, SHARE_ALL, disposition,
				 options | SYNC_NONALERT, with_list ? PTR(g_list) : 0, with_list ? g_size : 0);

	if (what)
		say("open %s: %08x %x", what, st, (uint32_t)io.info);
	return st >> 31 ? 0 : h;
}

static void done(uint64_t h)
{
	if (h)
		CALL("NtClose", h);
}

/* ---- What is told ---- */

static void setting_and_asking(uint64_t h)
{
	static const uint32_t rooms[] = { 0, 8, 24, 25, 48 };
	uint32_t index;
	unsigned int i;

	size_of(h, "of a new file");
	get(h, "of a new file", 1024, 0, NULL, NULL, 1);
	get(h, "names of a new file", 1024, 0, "one|two", NULL, 1);
	set_one(h, "the first", "First", "abc", 0);
	size_of(h, "with one");
	get(h, "all", 1024, 0, NULL, NULL, 1);
	get(h, "no more", 1024, 0, NULL, NULL, 0);
	begin_list();
	add("second", "0123456789", 10, 0);
	add("Third.x", "z", 1, NEEDED);
	add("FIRST", "new value", 9, 0);
	set(h, "three, one of them again");
	size_of(h, "with three");
	get(h, "all", 1024, 0, NULL, NULL, 1);
	for (i = 0; i < 4; i++)
		get(h, "one by one", 1024, 1, NULL, NULL, i == 0);
	for (index = 0; index < 6; index++)
		get(h, "by number", 1024, 0, NULL, &index, 0);
	index = 1;
	get(h, "one by number", 1024, 1, NULL, &index, 1);
	get(h, "those after it", 1024, 0, NULL, NULL, 0);
	for (i = 0; i < sizeof(rooms) / sizeof(rooms[0]); i++)
		get(h, "with little room", rooms[i], 0, NULL, NULL, 1);
	get(h, "the rest", 1024, 0, NULL, NULL, 0);
	get(h, "by name", 1024, 0, "Second|missing|first|SECOND", NULL, 1);
	get(h, "one by name", 1024, 1, "first|second", NULL, 0);
	get(h, "by name in little room", 40, 0, "second|first", NULL, 1);
	get(h, "by a bad name", 1024, 0, "second|a*b", NULL, 1);
	get(h, "by no name", 1024, 0, "", NULL, 1);
}

static void mistakes(uint64_t h)
{
	static const char *const names[] = { "", "a*b", "a b", "a.b", "a[b", "a\tb", "\xe4x", "$Kernel.gb", "a'b" };
	unsigned int i;

	for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
		char what[40];

		snprintf(what, sizeof(what), "name number %u", i);
		set_one(h, what, names[i], "x", 0);
	}
	set_one(h, "with an unknown flag", "flag", "x", 1);
	begin_list();
	add("good", "1", 1, 0);
	add("b*d", "2", 1, 0);
	set(h, "a good and a bad name");
	g_list[0]++;
	set(h, "a list with a bad step");
	begin_list();
	add("short", "0123456789", 10, 0);
	g_size -= 1;
	set(h, "a list that is cut off");
	g_size = 0;
	set(h, "no list");
	begin_list();
	add("twice", "1", 1, 0);
	add("Twice", "22", 2, 0);
	set(h, "a name twice");
	get(h, "after the mistakes", 1024, 0, NULL, NULL, 1);
	set_one(h, "nothing for one", "SECOND", "", 0);
	set_one(h, "nothing for one that is not there", "nobody", "", 0);
	get(h, "after that", 1024, 0, NULL, NULL, 1);
}

static void rights_and_opening(void)
{
	uint64_t h = open_it("for data", READ_DATA, OPEN_ONLY, 0, 0);

	set_one(h, "without the right", "right", "x", 0);
	get(h, "without the right", 1024, 0, NULL, NULL, 1);
	size_of(h, "without the right");
	done(h);
	done(open_it("without knowledge", READ_EA, OPEN_ONLY, KNOWS_NO_EA, 0));
	begin_list();
	add("Opened", "with", 4, 0);
	h = open_it("with a list", ALL_RIGHTS, OPEN_ONLY, 0, 1);
	get(h, "of it", 1024, 1, NULL, NULL, 1);
	done(h);
	h = open_it("to overwrite, with a list", ALL_RIGHTS, OVERWRITE, 0, 1);
	get(h, "of it", 1024, 0, NULL, NULL, 1);
	done(h);
	done(open_it("without knowledge", READ_EA, OPEN_ONLY, KNOWS_NO_EA, 0));
	h = open_it("to overwrite", ALL_RIGHTS, OVERWRITE_OR_MAKE, 0, 0);
	get(h, "of it", 1024, 0, NULL, NULL, 1);
	done(h);
	h = open_it("to supersede, with a list", ALL_RIGHTS, SUPERSEDE, 0, 1);
	get(h, "of it", 1024, 0, NULL, NULL, 1);
	done(h);
}

static void size_limit(uint64_t h)
{
	begin_list();
	add("BIG", (const char *)g_list + 100000, 3000, 0);
	set(h, "a big one");
	size_of(h, "with a big one");
	begin_list();
	add("ONE", (const char *)g_list + 100000, 40000, 0);
	add("TWO", (const char *)g_list + 100000, 30000, 0);
	set(h, "more than there can be");
	size_of(h, "after that");
}

static void making(void)
{
	uint64_t h;

	begin_list();
	add("Made", "new", 3, 0);
	h = open_it("a new folder with a list", ALL_RIGHTS, CREATE_ONLY, AS_FOLDER | ON_CLOSE, 1);
	get(h, "of the folder", 1024, 0, NULL, NULL, 1);
	begin_list();
	add("b*d", "new", 3, 0);
	done(open_it("what is there, with a bad name", READ_EA, OPEN_OR_MAKE, 0, 1));
	done(h);
	done(open_it("a new file with a bad name", ALL_RIGHTS, CREATE_ONLY, 0, 1));
	done(open_it("whether it is there", READ_EA, OPEN_ONLY, 0, 0));
	begin_list();
	add("good", "new", 3, 0);
	g_size--;
	done(open_it("a new file with a list cut off", ALL_RIGHTS, CREATE_ONLY, 0, 1));
	done(open_it("whether it is there", READ_EA, OPEN_ONLY, 0, 0));
	g_size++;
	h = open_it("a new file with a list", ALL_RIGHTS, OPEN_OR_MAKE, ON_CLOSE, 1);
	get(h, "of it", 1024, 0, NULL, NULL, 1);
	done(h);
}

int main(int argc, char **argv)
{
	uint64_t h;

	if (!begin_test(argc, argv))
		return 1;
	test_folder(g_path, sizeof(g_path) / 2, FILE_NAME);
	done(open_it(NULL, ALL_RIGHTS, OPEN_ONLY, ON_CLOSE, 0)); /* of a test that was cut off */
	h = open_it("a new file", ALL_RIGHTS, CREATE_ONLY, AS_FILE, 0);
	setting_and_asking(h);
	mistakes(h);
	rights_and_opening();
	size_limit(h);
	done(h);
	done(open_it(NULL, ALL_RIGHTS, OPEN_ONLY, ON_CLOSE, 0));
	making();
	return end_test("file_attributes");
}
