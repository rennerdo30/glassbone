// SPDX-License-Identifier: GPL-2.0-only
/*
 * Files and folders get another name: over others, out of open folders, into themselves, or a second one. Windows 11 printed
 * file_rename.expected with the same source; see samples/common/nt_compare.h.
 *
 * Each case starts with the files a and b (with A and B in them), the folder d with the file x and the folder e with y,
 * the folder f with the file g and the empty folder o. It ends with what there is afterwards.
 *
 * Windows: cl /O2 file_rename.c, then file_rename.exe > file_rename.expected
 * Linux:   cc -O2 -Wall -Wextra -I../../include -o file_rename file_rename.c && ./file_rename file_rename.expected
 */
#include "../common/nt_compare.h"

#define SYNCHRONIZE_ 0x00100000U
#define READ_DATA    0x00100001U /* with SYNCHRONIZE, as all of these; LIST_DIRECTORY for a folder */
#define WRITE_DATA   0x00100002U
#define READ_ATTRS   0x00100080U
#define WRITE_ATTRS  0x00100100U
#define DELETE_      0x00110000U
#define ALL          7U
#define NO_DELETE    3U
#define OPEN         1U
#define CREATE       2U
#define FOLDER       0x01U
#define AT_THE_END   0x1000U /* FILE_DELETE_ON_CLOSE */
#define READONLY     0x01U
#define IS_FOLDER    0x10U

#define BASIC_CLASS    4U
#define NAME_CLASS     9U
#define RENAME_CLASS   10U
#define DELETE_CLASS   13U
#define DELETE_EX      64U
#define RENAME_EX      65U
#define LINK_CLASS     11U
#define LINK_EX        72U
#define COUNTS_CLASS   5U
#define GONE_AT_ONCE   0x13U /* delete, POSIX, even if read-only */

#define MOST_NAMES 16

static uint16_t g_base[200];
static char g_tree[600];

static void join(uint16_t *path, const char *name)
{
	size_t n = units(g_base);

	memcpy(path, g_base, n * 2);
	if (*name)
		path[n++] = '\\';
	while (*name)
		path[n++] = (uint8_t)*name++;
	path[n] = 0;
}

static uint64_t at(const char *name, uint32_t access, uint32_t share, uint32_t disposition, uint32_t options)
{
	uint16_t path[1000];

	join(path, name);
	return open_path(path, access, share, disposition, options | SYNC_NONALERT, NULL);
}

static void leave(uint64_t h)
{
	if (h)
		CALL("NtClose", h);
}

static uint32_t set(uint64_t h, const void *info, uint32_t length, uint32_t class)
{
	struct nt_iosb io;

	return CALL("NtSetInformationFile", h, PTR(&io), PTR(info), length, class);
}

static void file(const char *name, const char *text)
{
	uint64_t h = at(name, WRITE_DATA, ALL, CREATE, 0);
	struct nt_iosb io;

	CALL("NtWriteFile", h, 0, 0, 0, PTR(&io), PTR(text), strlen(text), 0, 0);
	leave(h);
}

static void folder(const char *name)
{
	leave(at(name, READ_DATA, ALL, CREATE, FOLDER));
}

struct found {
	char name[300];
	uint32_t attributes;
};

/* The names in a folder, in the order of Windows */
static int names_in(const char *name, struct found *all)
{
	static uint64_t b[1024];
	uint64_t h = at(name, READ_DATA, ALL, OPEN, FOLDER);
	struct nt_iosb io;
	int n = 0;

	while (h && n < MOST_NAMES && !CALL("NtQueryDirectoryFile", h, 0, 0, 0, PTR(&io), PTR(b), sizeof(b), 1, 1, 0, 0)) {
		const uint8_t *e = (const uint8_t *)b;
		uint32_t bytes, i;
		uint16_t c;

		memcpy(&all[n].attributes, e + 56, 4);
		memcpy(&bytes, e + 60, 4);
		for (i = 0; i < bytes / 2 && i < sizeof(all[n].name) - 1; i++) {
			memcpy(&c, e + 64 + i * 2, 2);
			all[n].name[i] = (char)c;
		}
		all[n].name[i] = 0;
		if (strcmp(all[n].name, ".") && strcmp(all[n].name, ".."))
			n++;
	}
	leave(h);
	return n;
}

/* The path of what a folder has in it, as long as the longest name of a test in the deepest folder */
static void join_names(char *path, const char *name, const char *inside)
{
	size_t n = strlen(name);

	memcpy(path, name, n);
	if (n)
		path[n++] = '\\';
	strcpy(path + n, inside);
}

static void wipe(const char *name)
{
	const uint32_t gone = GONE_AT_ONCE;
	struct found all[MOST_NAMES];
	char sub[700];
	uint64_t h;
	int i, n = names_in(name, all);

	for (i = 0; i < n; i++) {
		join_names(sub, name, all[i].name);
		if (all[i].attributes & IS_FOLDER) {
			wipe(sub);
			continue;
		}
		h = at(sub, DELETE_, ALL, OPEN, 0);
		set(h, &gone, 4, DELETE_EX);
		leave(h);
	}
	h = at(name, DELETE_, ALL, OPEN, FOLDER);
	if (h)
		set(h, &gone, 4, DELETE_EX);
	leave(h);
}

static void begin(void)
{
	wipe("");
	folder("");
	file("a", "A");
	file("b", "B");
	folder("d");
	file("d\\x", "X");
	folder("d\\e");
	file("d\\e\\y", "Y");
	folder("f");
	file("f\\g", "G");
	folder("o");
}

static void add(const char *text)
{
	const size_t used = strlen(g_tree), room = sizeof(g_tree) - 1 - used, n = strlen(text);

	memcpy(g_tree + used, text, n < room ? n : room);
	g_tree[used + (n < room ? n : room)] = 0;
}

static void show_tree(const char *name)
{
	struct found all[MOST_NAMES];
	char sub[700], text[4];
	struct nt_iosb io;
	uint64_t h;
	int i, n = names_in(name, all);

	for (i = 0; i < n; i++) {
		join_names(sub, name, all[i].name);
		add(" ");
		add(strlen(all[i].name) > 40 ? "(long)" : all[i].name);
		if (all[i].attributes & IS_FOLDER) {
			add("{");
			show_tree(sub);
			add(" }");
			continue;
		}
		memset(text, 0, sizeof(text));
		h = at(sub, READ_DATA, ALL, OPEN, 0);
		CALL("NtReadFile", h, 0, 0, 0, PTR(&io), PTR(text), sizeof(text) - 1, 0, 0);
		leave(h);
		add("=");
		add(text);
	}
}

static const char *tree(void)
{
	g_tree[0] = 0;
	show_tree("");
	return g_tree;
}

struct rename_info {
	uint32_t flags, pad;
	uint64_t root;
	uint32_t length;
	uint16_t name[700];
};

static uint32_t name_units(uint64_t h, uint32_t class, uint32_t flags, uint64_t root, const uint16_t *name, uint32_t bytes,
			   uint32_t length)
{
	struct rename_info info = { .flags = flags, .root = root, .length = bytes };

	memcpy(info.name, name, (units(name) + 1) * 2);
	return set(h, &info, length, class);
}

/* A name without a path, or one in the folder @root */
static uint32_t name_it(uint64_t h, uint64_t root, const char *name)
{
	uint16_t wide[700];
	uint32_t n = (uint32_t)strlen(name), i;

	for (i = 0; i <= n; i++)
		wide[i] = (uint8_t)name[i];
	return name_units(h, RENAME_CLASS, 0, root, wide, n * 2, n < 2 ? 24 : 20 + n * 2);
}

static uint32_t move(uint64_t h, uint32_t class, uint32_t flags, const char *to)
{
	uint16_t path[1000];
	uint32_t bytes;

	join(path, to);
	bytes = (uint32_t)units(path) * 2;
	return name_units(h, class, flags, 0, path, bytes, 20 + bytes);
}

static const struct {
	uint32_t class, flags;
	const char *name;
} ways[2][8] = { {
	{ RENAME_CLASS, 0, "plain" },
	{ RENAME_CLASS, 1, "replace" },
	{ RENAME_EX, 0, "ex" },
	{ RENAME_EX, 1, "ex replace" },
	{ RENAME_EX, 2, "ex posix" },
	{ RENAME_EX, 3, "ex posix replace" },
	{ RENAME_EX, 0x41, "ex replace read-only" },
	{ RENAME_EX, 0x43, "ex posix replace read-only" },
}, {
	{ LINK_CLASS, 0, "link" },
	{ LINK_CLASS, 1, "link replace" },
	{ LINK_EX, 0, "link ex" },
	{ LINK_EX, 1, "link ex replace" },
	{ LINK_EX, 2, "link ex posix" },
	{ LINK_EX, 3, "link ex posix replace" },
	{ LINK_EX, 0x41, "link ex replace read-only" },
	{ LINK_EX, 0x43, "link ex posix replace read-only" },
} };

#define WAYS 8

/* What to rename to what, and what somebody else has open meanwhile */
static const struct {
	const char *what, *from, *to, *open;
	uint32_t access, share;
} cases[] = {
	{ "file to a new name", "a", "new", NULL, 0, 0 },
	{ "file into a folder", "a", "d\\e\\new", NULL, 0, 0 },
	{ "file to one that is there", "a", "b", NULL, 0, 0 },
	{ "file to an open one", "a", "b", "b", READ_DATA, ALL },
	{ "file to an open one that nobody may delete", "a", "b", "b", READ_DATA, NO_DELETE },
	{ "file to one opened for its attributes", "a", "b", "b", READ_ATTRS, 0 },
	{ "open file to a new name", "a", "new", "a", READ_DATA, ALL },
	{ "file to an empty folder", "a", "o", NULL, 0, 0 },
	{ "file to a full folder", "a", "f", NULL, 0, 0 },
	{ "folder to a new name", "d", "new", NULL, 0, 0 },
	{ "folder into a folder", "d", "f\\new", NULL, 0, 0 },
	{ "folder to an empty one", "d", "o", NULL, 0, 0 },
	{ "folder to a full one", "d", "f", NULL, 0, 0 },
	{ "folder to a file", "d", "b", NULL, 0, 0 },
	{ "folder with an open file", "d", "new", "d\\x", READ_DATA, ALL },
	{ "folder with an open file that nobody may delete", "d", "new", "d\\x", READ_DATA, NO_DELETE },
	{ "folder with a file opened for its attributes", "d", "new", "d\\x", READ_ATTRS, ALL },
	{ "folder with an open file further in", "d", "new", "d\\e\\y", READ_DATA, ALL },
	{ "folder with an open folder", "d", "new", "d\\e", READ_DATA, ALL },
	{ "folder with an open file to one that is there", "d", "f", "d\\x", READ_DATA, ALL },
	{ "folder that is open", "d", "new", "d", READ_DATA, ALL },
	{ "folder to an empty one that is open", "d", "o", "o", READ_DATA, ALL },
	{ "folder into itself", "d", "d\\new", NULL, 0, 0 },
	{ "folder into its folder", "d", "d\\e\\new", NULL, 0, 0 },
	{ "file in other letters", "a", "A", NULL, 0, 0 },
	{ "folder in other letters", "d", "D", NULL, 0, 0 },
	{ "file to itself", "a", "a", NULL, 0, 0 },
	{ "folder to itself", "d", "d", NULL, 0, 0 },
	{ "folder with an open file to itself", "d", "d", "d\\x", READ_DATA, ALL },
	{ "folder with an open file in other letters", "d", "D", "d\\x", READ_DATA, ALL },
	{ "file to nowhere", "a", "none\\a", NULL, 0, 0 },
	{ "file into a file", "a", "b\\a", NULL, 0, 0 },
	{ "file to a name with a stroke at the end", "a", "new\\", NULL, 0, 0 },
	{ "folder to a name with a stroke at the end", "d", "new\\", NULL, 0, 0 },
};

static void set_attributes(const char *name, uint32_t attributes)
{
	uint64_t basic[5] = { 0, 0, 0, 0, attributes }, h = at(name, WRITE_ATTRS, ALL, OPEN, 0);

	set(h, basic, sizeof(basic), BASIC_CLASS);
	leave(h);
}

static void every_way(int link)
{
	size_t c, w;
	uint64_t h, other;
	uint8_t gone = 1;
	uint32_t st;

	for (c = 0; c < sizeof(cases) / sizeof(cases[0]); c++) {
		for (w = 0; w < WAYS; w++) {
			begin();
			other = cases[c].open ? at(cases[c].open, cases[c].access, cases[c].share, OPEN, 0) : 0;
			h = at(cases[c].from, DELETE_, ALL, OPEN, 0);
			st = move(h, ways[link][w].class, ways[link][w].flags, cases[c].to);
			leave(other);
			leave(h);
			say("%s, %s: %08x:%s", cases[c].what, ways[link][w].name, st, tree());
		}
	}
	for (w = 0; w < WAYS; w++) {
		begin();
		set_attributes("b", READONLY);
		h = at("a", DELETE_, ALL, OPEN, 0);
		st = move(h, ways[link][w].class, ways[link][w].flags, "b");
		leave(h);
		say("file to a read-only one, %s: %08x:%s", ways[link][w].name, st, tree());

		begin();
		other = at("b", DELETE_, ALL, OPEN, 0);
		set(other, &gone, 1, DELETE_CLASS);
		h = at("a", DELETE_, ALL, OPEN, 0);
		st = move(h, ways[link][w].class, ways[link][w].flags, "b");
		leave(h);
		leave(other);
		say("file to one that is about to be deleted, %s: %08x:%s", ways[link][w].name, st, tree());
	}
}

static void names(void)
{
	static const char *const simple[] = { "new", "a*b", "a?b", "a<b", "a|b", "a\"b", "a:b", "a/b", "d\\new", "new ", "new.", ".new",
					      ".", "..", " ", "\x01", "b", "a", "A", "\\new", "new\\" };
	static const char *const relative[] = { "new", "e\\new", "\\new", "", "x", "none\\new" };
	uint16_t wide[700];
	uint64_t h, root;
	uint32_t st, i, n;

	for (i = 0; i < sizeof(simple) / sizeof(simple[0]); i++) {
		begin();
		h = at("a", DELETE_, ALL, OPEN, 0);
		st = name_it(h, 0, simple[i]);
		leave(h);
		say("the name '%s': %08x:%s", simple[i][0] == 1 ? "(1)" : simple[i], st, tree());
	}
	for (n = 254; n < 258; n++) {
		begin();
		h = at("a", DELETE_, ALL, OPEN, 0);
		for (i = 0; i < n; i++)
			wide[i] = 'n';
		wide[n] = 0;
		st = name_units(h, RENAME_CLASS, 0, 0, wide, n * 2, 20 + n * 2);
		leave(h);
		say("a name of %u letters: %08x:%s", n, st, tree());
	}
	for (i = 0; i < sizeof(relative) / sizeof(relative[0]); i++) {
		begin();
		h = at("a", DELETE_, ALL, OPEN, 0);
		root = at("d", READ_DATA, ALL, OPEN, 0);
		st = name_it(h, root, relative[i]);
		leave(root);
		leave(h);
		say("'%s' in the folder d: %08x:%s", relative[i], st, tree());
	}
	begin();
	h = at("a", DELETE_, ALL, OPEN, 0);
	root = at("b", READ_DATA, ALL, OPEN, 0);
	st = name_it(h, root, "new");
	leave(root);
	leave(h);
	say("in a file: %08x:%s", st, tree());
}

static void lengths(void)
{
	static const uint16_t new[] = { 'n', 'e', 'w', 0 };
	static const uint32_t info[] = { 0, 8, 16, 20, 22, 23, 24, 25 };
	uint64_t h;
	uint32_t i, st;

	for (i = 0; i < sizeof(info) / sizeof(info[0]); i++) {
		begin();
		h = at("a", DELETE_, ALL, OPEN, 0);
		st = name_units(h, RENAME_CLASS, 0, 0, new, 4, info[i]);
		leave(h);
		say("two letters in %u bytes: %08x:%s", info[i], st, tree());
	}
	begin();
	h = at("a", DELETE_, ALL, OPEN, 0);
	say("no letters %08x, two and a half %08x, more than there are %08x", name_units(h, RENAME_CLASS, 0, 0, new, 0, 26),
	    name_units(h, RENAME_CLASS, 0, 0, new, 5, 26), name_units(h, RENAME_CLASS, 0, 0, new, 60, 26));
	leave(h);
	h = at("a", READ_DATA | WRITE_DATA, ALL, OPEN, 0);
	say("without the right to delete %08x", move(h, RENAME_CLASS, 0, "new"));
	leave(h);
}

static const char *called(uint64_t h)
{
	static struct {
		uint32_t length;
		uint16_t name[400];
	} info;
	static char text[400];
	struct nt_iosb io;
	const char *end;
	uint32_t i, st;

	memset(&info, 0, sizeof(info));
	st = CALL("NtQueryInformationFile", h, PTR(&io), PTR(&info), sizeof(info), NAME_CLASS);
	for (i = 0; i < info.length / 2 && i < sizeof(text) - 1; i++)
		text[i] = (char)info.name[i];
	text[i] = 0;
	end = strstr(text, "gb-rename");
	return st ? "(none)" : end ? end + 9 : text;
}

/* The file stays the same one, and everybody who has it open sees the new name. */
static void what_stays(void)
{
	static const char *const things[] = { "a", "d" };
	uint64_t h, other, before[5], after[5], id[2];
	const uint8_t gone = 1;
	struct nt_iosb io;
	uint32_t i, st;

	for (i = 0; i < 2; i++) {
		begin();
		if (!i)
			set_attributes("a", 2);
		h = at(things[i], DELETE_ | READ_ATTRS, ALL, OPEN, 0);
		other = at(things[i], i ? READ_DATA : READ_DATA | WRITE_DATA, ALL, OPEN, 0);
		CALL("NtQueryInformationFile", h, PTR(&io), PTR(before), 40, BASIC_CLASS);
		CALL("NtQueryInformationFile", h, PTR(&io), PTR(&id[0]), 8, 6);
		st = move(h, RENAME_CLASS, 0, "f\\new");
		CALL("NtQueryInformationFile", h, PTR(&io), PTR(after), 40, BASIC_CLASS);
		CALL("NtQueryInformationFile", h, PTR(&io), PTR(&id[1]), 8, 6);
		say("%s moved %08x: attributes %x and %x, times of creation %s, of writing %s, id %s", things[i], st, (uint32_t)before[4],
		    (uint32_t)after[4], before[0] == after[0] ? "same" : "other", before[2] == after[2] ? "same" : "other",
		    id[0] == id[1] ? "same" : "other");
		say("it is called %s", called(h));
		say("by others %s", called(other));
		if (!i)
			say("others write %08x", CALL("NtWriteFile", other, 0, 0, 0, PTR(&io), PTR("Z"), 1, 0, 0));
		st = move(h, RENAME_CLASS, 0, "again");
		say("moved again %08x, now %s", st, called(h));
		say("for others %s", called(other));
		leave(h);
		leave(other);
		say("afterwards:%s", tree());
	}
	for (i = 0; i < 2; i++) {
		begin();
		h = at("a", DELETE_, ALL, OPEN, 0);
		if (!i)
			set(h, &gone, 1, DELETE_CLASS);
		st = move(h, RENAME_CLASS, 0, "new");
		if (i)
			set(h, &gone, 1, DELETE_CLASS);
		leave(h);
		say("%s: %08x:%s", i ? "deleted under its new name" : "renamed when it is about to be deleted", st, tree());
	}
	begin();
	h = at("a", DELETE_, ALL, OPEN, AT_THE_END);
	st = move(h, RENAME_CLASS, 0, "new");
	leave(h);
	say("opened to be deleted at the end: %08x:%s", st, tree());
}

static uint32_t link_count(uint64_t h)
{
	uint32_t counts[6] = { 0 };
	struct nt_iosb io;

	CALL("NtQueryInformationFile", h, PTR(&io), PTR(counts), sizeof(counts), COUNTS_CLASS);
	return counts[4];
}

/* Two names, one file */
static void two_names(void)
{
	uint64_t h, other, id[2] = { 0, 1 };
	const uint8_t gone = 1;
	struct nt_iosb io;
	uint32_t st;

	begin();
	h = at("a", READ_ATTRS, ALL, OPEN, 0); /* it needs no rights */
	st = move(h, LINK_CLASS, 0, "f\\more");
	say("link without rights %08x, %u names, it is called %s", st, link_count(h), called(h));
	other = at("f\\more", READ_DATA | WRITE_DATA, ALL, OPEN, 0);
	say("the other is called %s, %u names", called(other), link_count(other));
	CALL("NtQueryInformationFile", h, PTR(&io), PTR(&id[0]), 8, 6);
	CALL("NtQueryInformationFile", other, PTR(&io), PTR(&id[1]), 8, 6);
	say("id %s", id[0] == id[1] ? "same" : "other");
	st = CALL("NtWriteFile", other, 0, 0, 0, PTR(&io), PTR("Z"), 1, 0, 0);
	leave(other);
	say("write %08x:%s", st, tree());
	leave(h);
	set_attributes("f\\more", READONLY);
	h = at("a", READ_ATTRS, ALL, OPEN, 0);
	leave(h);
	h = at("a", WRITE_DATA, ALL, OPEN, 0);
	say("read-only by the other name, opened by the first to write: %s", h ? "yes" : "no");
	leave(h);
	set_attributes("a", 0x80);
	h = at("a", DELETE_, ALL, OPEN, 0);
	set(h, &gone, 1, DELETE_CLASS);
	leave(h);
	h = at("f\\more", READ_ATTRS, ALL, OPEN, 0);
	say("the first name deleted, %u left:%s", link_count(h), tree());
	leave(h);
	begin();
	h = at("a", DELETE_, ALL, OPEN, 0);
	set(h, &gone, 1, DELETE_CLASS);
	st = move(h, LINK_CLASS, 0, "new");
	leave(h);
	say("link to a file that is about to be deleted: %08x:%s", st, tree());
}

int main(int argc, char **argv)
{
	if (!begin_test(argc, argv))
		return 1;
	test_folder(g_base, sizeof(g_base) / sizeof(g_base[0]), "gb-rename");
	every_way(0);
	names();
	lengths();
	what_stays();
	every_way(1);
	two_names();
	wipe("");
	return end_test("file_rename");
}
