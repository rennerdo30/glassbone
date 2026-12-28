// SPDX-License-Identifier: GPL-2.0-only
/*
 * Where reads and writes begin: what a handle that waits may leave out and one that does not wait has to say, and that a
 * handle to append ignores it. Also which lists of extended attributes NtCreateFile takes. Windows 11 printed
 * file_positions.expected with the same source; see samples/common/nt_compare.h.
 *
 * Windows: cl /O2 file_positions.c, then file_positions.exe > file_positions.expected
 * Linux:   cc -O2 -Wall -Wextra -I../../include -o file_positions file_positions.c && ./file_positions file_positions.expected
 */
#include "../common/nt_compare.h"

#define READ_WRITE   0x00100003U
#define READ_APPEND  0x00100005U
#define READ_DATA    0x00100001U
#define WRITE_DATA   0x00100002U
#define ALL          7U
#define OPEN         1U
#define OVERWRITE_IF 5U
#define AT_THE_END   0x1000U /* FILE_DELETE_ON_CLOSE */
#define DELETE_      0x00010000U
#define UNTOUCHED    0x5555U
#define PENDING      0x103U
#define WAIT_MS      2000

static uint16_t g_path[200];
static const uint16_t g_null[] = { '\\', 'D', 'e', 'v', 'i', 'c', 'e', '\\', 'N', 'u', 'l', 'l', 0 };

struct outcome {
	uint32_t status, info;
};

static struct outcome move(uint64_t h, const char *service, void *data, uint32_t length, const int64_t *position)
{
	struct nt_iosb io = { UNTOUCHED, UNTOUCHED };
	int64_t limit = -10000LL * WAIT_MS;
	struct outcome o;

	o.status = CALL(service, h, 0, 0, 0, PTR(&io), PTR(data), length, PTR(position), 0);
	if (o.status == PENDING) {
		CALL("NtWaitForSingleObject", h, 0, PTR(&limit));
		o.status = (uint32_t)io.status;
	}
	o.info = (uint32_t)io.info;
	return o;
}

static void positions(const char *what, uint64_t h)
{
	static const int64_t places[] = { 0, 100, -1, -2, -3, INT64_MIN };
	char data[64] = "0123456789abcdef";
	struct outcome w, r;
	int i;

	for (i = -1; i < (int)(sizeof(places) / sizeof(places[0])); i++) {
		w = move(h, "NtWriteFile", data, sizeof(data), i < 0 ? NULL : &places[i]);
		r = move(h, "NtReadFile", data, sizeof(data), i < 0 ? NULL : &places[i]);
		say("%s, %s %lld: write %08x (%x), read %08x (%x)", what, i < 0 ? "no position" : "position",
		    i < 0 ? 0LL : (long long)places[i], w.status, w.info, r.status, r.info);
	}
	w = move(h, "NtWriteFile", data, 0, NULL);
	r = move(h, "NtWriteFile", data, 8, (const int64_t *)(uintptr_t)0x10);
	say("%s: nothing without a position %08x, position at a bad address %08x", what, w.status, r.status);
}

/* A handle for reading only does not hear about a bad position when it writes, and the other way round. */
static void without_right(const char *what, const uint16_t *path)
{
	uint64_t r = open_path(path, READ_DATA, ALL, OPEN, 0, NULL), w = open_path(path, WRITE_DATA, ALL, OPEN, 0, NULL);
	char data[8] = "";

	say("%s, only to read: write without a position %08x", what, move(r, "NtWriteFile", data, 8, NULL).status);
	say("%s, only to write: read without a position %08x", what, move(w, "NtReadFile", data, 8, NULL).status);
	CALL("NtClose", r);
	CALL("NtClose", w);
}

static void kinds(void)
{
	static const struct {
		const char *what;
		uint32_t access, options;
	} all[] = {
		{ "asynchronous file", READ_WRITE, 0 },
		{ "synchronous file", READ_WRITE, SYNC_NONALERT },
		{ "asynchronous file to append", READ_APPEND, 0 },
		{ "synchronous file to append", READ_APPEND, SYNC_NONALERT },
	};
	uint64_t h;
	int i;

	for (i = 0; i < 4; i++) {
		h = open_path(g_path, all[i].access, ALL, OVERWRITE_IF, all[i].options, NULL);
		positions(all[i].what, h);
		CALL("NtClose", h);
	}
	for (i = 0; i < 2; i++) {
		h = open_path(g_null, all[i].access, ALL, OPEN, all[i].options, NULL);
		positions(i ? "synchronous null device" : "asynchronous null device", h);
		CALL("NtClose", h);
	}
	without_right("file", g_path);
	without_right("null device", g_null);
}

static void with_attributes(const char *where, const uint16_t *path, const char *what, const void *list, uint32_t length)
{
	struct nt_text us = { .length = (uint16_t)(units(path) * 2), .room = (uint16_t)(units(path) * 2), .text = PTR(path) };
	struct nt_object_attributes oa = { .length = sizeof(oa), .name = PTR(&us), .flags = 0x40 };
	struct nt_iosb io = { 0 };
	uint64_t h = 0;
	uint32_t st = CALL("NtCreateFile", PTR(&h), READ_DATA, PTR(&oa), PTR(&io), 0, 0, ALL, OPEN, SYNC_NONALERT, PTR(list), length);

	say("%s, attributes with %s: %08x", where, what, st);
	if (!(st >> 31))
		CALL("NtClose", h);
}

static void lists(const char *where, const uint16_t *path)
{
	static const struct {
		const char *what;
		uint32_t next, length;
		uint8_t flags, name_length;
		uint16_t value_length;
		const char *name;
	} all[] = {
		{ "a good one", 0, 16, 0, 3, 4, "ABC\0data" },
		{ "one that is needed", 0, 16, 0x80, 3, 4, "ABC\0data" },
		{ "strange flags", 0, 16, 0x7F, 3, 4, "ABC\0data" },
		{ "no name", 0, 16, 0, 0, 4, "\0data\0\0" },
		{ "a bad letter", 0, 16, 0, 3, 4, "A*C\0data" },
		{ "no end of the name", 0, 16, 0, 3, 4, "ABCDdata" },
		{ "too long a value", 0, 16, 0, 3, 40, "ABC\0data" },
		{ "no value", 0, 12, 0, 3, 0, "ABC\0data" },
		{ "less than one", 0, 7, 0, 3, 4, "ABC\0data" },
		{ "a head alone", 0, 8, 0, 3, 4, "ABC\0data" },
		{ "the next too far", 64, 16, 0, 3, 4, "ABC\0data" },
		{ "the next at an odd place", 17, 40, 0, 3, 4, "ABC\0data" },
		{ "the next in the first", 4, 40, 0, 3, 4, "ABC\0data" },
		{ "a second without a name", 16, 40, 0, 3, 4, "ABC\0data" },
		{ "the next behind the end", 16, 16, 0, 3, 4, "ABC\0data" },
	};
	uint32_t list[16];
	uint8_t *b = (uint8_t *)list;
	size_t i;

	for (i = 0; i < sizeof(all) / sizeof(all[0]); i++) {
		memset(list, 0, sizeof(list));
		list[0] = all[i].next;
		b[4] = all[i].flags;
		b[5] = all[i].name_length;
		memcpy(b + 6, &all[i].value_length, 2);
		memcpy(b + 8, all[i].name, 8);
		with_attributes(where, path, all[i].what, list, all[i].length);
	}
	with_attributes(where, path, "a bad address", (void *)(uintptr_t)0x10, 16);
	with_attributes(where, path, "an address and no length", (void *)(uintptr_t)0x10, 0);
	with_attributes(where, path, "a length and no address", NULL, 16);
	with_attributes(where, path, "an odd address", b + 1, 16);
}

int main(int argc, char **argv)
{
	uint64_t last;

	if (!begin_test(argc, argv))
		return 1;
	test_folder(g_path, sizeof(g_path) / sizeof(g_path[0]), "gb-positions.dat");
	kinds();
	lists("file", g_path);
	lists("null device", g_null);
	last = open_path(g_path, DELETE_, ALL, OPEN, AT_THE_END, NULL);
	CALL("NtClose", last);
	return end_test("file_positions");
}
