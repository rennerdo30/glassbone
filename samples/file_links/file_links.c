// SPDX-License-Identifier: GPL-2.0-only
/*
 * Junctions and symbolic links: which file is opened through them, its name, and every way to fail, told line by line.
 * The same source runs on Windows 11, which printed file_links.expected, and against glassbone.ko, which has to print
 * the same. Windows makes symbolic links only for administrators or in developer mode.
 *
 * Windows: cl /O2 file_links.c, then file_links.exe > file_links.expected
 * Linux:   cc -O2 -Wall -Wextra -I../../include -o file_links file_links.c && ./file_links file_links.expected
 */
#include "../common/nt_compare.h"

#define FOLDER_NAME   "gb_file_links"
#define READS         0x00000081U /* data and attributes */
#define WRITES        0x40000000U
#define DELETES       0x00010000U
#define SYNCHRONIZE_  0x00100000U
#define SHARE_ALL     7U
#define OPEN_ONLY     1U
#define CREATE_ONLY   2U
#define OPEN_OR_MAKE  3U
#define OVERWRITE_OR_MAKE 5U
#define AS_FOLDER     0x00000001U
#define AS_FILE       0x00000040U
#define ON_CLOSE      0x00001000U
#define THE_LINK      0x00200000U
#define SET_REPARSE_POINT 0x000900A4U
#define GET_REPARSE_POINT 0x000900A8U
#define DELETE_REPARSE_POINT 0x000900ACU
#define TAG_MOUNT     0xA0000003U
#define TAG_SYMLINK   0xA000000CU

/* REPARSE_DATA_BUFFER */
struct link_data {
	uint32_t tag;
	uint16_t length, reserved;
	uint16_t target, target_size, shown, shown_size;
	uint16_t text[700]; /* of a symbolic link: its flags first */
};

static uint16_t g_base[300];

/* Administrators have the right to make symbolic links, but have to switch it on. */
static void allow_links(void)
{
	struct { uint32_t count, right[2], on; } privileges = { 1, { 35, 0 }, 2 };
	uint64_t token = 0;

	CALL("NtOpenProcessTokenEx", ~0ULL, 0x28, 0, PTR(&token));
	CALL("NtAdjustPrivilegesToken", token, 0, PTR(&privileges), sizeof(privileges), 0, 0);
	if (token)
		CALL("NtClose", token);
}

/* @path is behind the folder of the test, unless it has a colon */
static void full_name(uint16_t *out, const char *path)
{
	size_t n = 0, i;

	if (!strchr(path, ':')) {
		n = units(g_base);
		memcpy(out, g_base, n * 2);
	}
	for (i = 0; path[i]; i++)
		out[n++] = (uint8_t)path[i];
	out[n] = 0;
}

static uint32_t open_at(uint64_t *h, uint64_t root, const char *path, uint32_t access, uint32_t disposition, uint32_t options, uint64_t *info)
{
	uint16_t wide[600];
	struct nt_text us = { .text = PTR(wide) };
	struct nt_object_attributes oa = { .length = sizeof(oa), .root = root, .name = PTR(&us), .flags = 0x40 };
	struct nt_iosb io = { 0, 0x5555 };
	size_t i;
	uint32_t st;

	if (root) {
		for (i = 0; path[i]; i++)
			wide[i] = (uint8_t)path[i];
		wide[i] = 0;
	} else {
		full_name(wide, path);
	}
	us.length = us.room = (uint16_t)(units(wide) * 2);
	*h = 0;
	st = CALL("NtCreateFile", PTR(h), access | SYNCHRONIZE_, PTR(&oa), PTR(&io), 0, 0x80, SHARE_ALL, disposition,
		  options | SYNC_NONALERT, 0, 0);
	if (info)
		*info = io.info;
	return st;
}

static void make(const char *path, const char *text)
{
	struct nt_iosb io;
	uint64_t h;

	open_at(&h, 0, path, WRITES, CREATE_ONLY, text ? AS_FILE : AS_FOLDER, NULL);
	if (text)
		CALL("NtWriteFile", h, 0, 0, 0, PTR(&io), PTR(text), strlen(text), 0, 0);
	CALL("NtClose", h);
}

static uint32_t reparse(uint64_t h, uint32_t code, void *in, uint32_t in_size, void *out, uint32_t out_size, uint64_t *info)
{
	struct nt_iosb io = { 0 };
	uint32_t st = CALL("NtFsControlFile", h, 0, 0, 0, PTR(&io), code, PTR(in), in_size, PTR(out), out_size);

	if (info)
		*info = io.info;
	return st;
}

/* Fills in the data; the size of all of it */
static uint32_t link_data(struct link_data *d, uint32_t tag, const char *target, int relative)
{
	uint16_t *text = d->text + (tag == TAG_SYMLINK ? 2 : 0), name[600];
	size_t n, i;

	if (relative) {
		for (i = 0; target[i]; i++)
			name[i] = (uint8_t)target[i];
		name[i] = 0;
	} else {
		full_name(name, target);
	}
	n = units(name);
	memset(d, 0, sizeof(*d));
	d->tag = tag;
	if (tag == TAG_SYMLINK)
		d->text[0] = relative != 0;
	memcpy(text, name, (n + 1) * 2);
	memcpy(text + n + 1, name, (n + 1) * 2);
	d->target_size = d->shown_size = (uint16_t)(n * 2);
	d->shown = (uint16_t)(n * 2 + 2);
	d->length = (uint16_t)((text - &d->target) * 2 + n * 4 + 4);
	return 8U + d->length;
}

static void make_link(const char *path, uint32_t tag, const char *target, int folder, int relative)
{
	struct link_data d;
	uint32_t size = link_data(&d, tag, target, relative), st;
	uint64_t h;

	st = open_at(&h, 0, path, WRITES, OPEN_OR_MAKE, (folder ? AS_FOLDER : AS_FILE) | THE_LINK, NULL);
	if (!st)
		st = reparse(h, SET_REPARSE_POINT, &d, size, NULL, 0, NULL);
	say("%s %s -> %s: %08x", tag == TAG_MOUNT ? "junction" : folder ? "folder link" : "file link", path, target, st);
	if (h)
		CALL("NtClose", h);
}

static void junction(const char *path, const char *target)
{
	make_link(path, TAG_MOUNT, target, 1, 0);
}

static void show_name(uint64_t h, char *out, size_t room)
{
	struct { uint32_t size; uint16_t text[600]; } name = { 0 };
	struct nt_iosb io;
	char all[600], *from;
	size_t i;

	CALL("NtQueryInformationFile", h, PTR(&io), PTR(&name), sizeof(name) - 2, 9);
	for (i = 0; i < name.size / 2 && i + 1 < sizeof(all); i++)
		all[i] = (char)name.text[i];
	all[i] = 0;
	from = strstr(all, FOLDER_NAME);
	snprintf(out, room, "%s", from ? from + strlen(FOLDER_NAME) : all);
}

static void try_at(uint64_t root, const char *path, uint32_t access, uint32_t disposition, uint32_t options)
{
	struct { int64_t times[4]; uint32_t attributes, pad; } basic = { 0 };
	struct { int64_t allocated, end; uint32_t links; uint8_t doomed, folder, pad[2]; } standard = { 0 };
	struct { uint32_t attributes, tag; } tag = { 0 };
	struct nt_iosb io;
	int64_t zero = 0;
	uint64_t h, info;
	char name[700], text[20] = "";
	uint32_t st = open_at(&h, root, path, access, disposition, options, &info);

	if (st >> 31) {
		say("%s%s, %u %x: %08x, info %llx", root ? "@" : "", path, disposition, options, st, (unsigned long long)info);
		return;
	}
	show_name(h, name, sizeof(name));
	if (access & 0x80) {
		CALL("NtQueryInformationFile", h, PTR(&io), PTR(&basic), 40, 4);
		CALL("NtQueryInformationFile", h, PTR(&io), PTR(&tag), sizeof(tag), 35);
	}
	CALL("NtQueryInformationFile", h, PTR(&io), PTR(&standard), sizeof(standard), 5);
	if (access & 1 && !standard.folder)
		CALL("NtReadFile", h, 0, 0, 0, PTR(&io), PTR(text), 16, PTR(&zero), 0);
	say("%s%s, %u %x: %08x, info %llx, is %s: attributes %x tag %x folder %u size %u [%s]", root ? "@" : "", path, disposition, options, st,
	    (unsigned long long)info, name, basic.attributes, tag.tag, standard.folder, standard.folder ? 0 : (uint32_t)standard.end, text);
	CALL("NtClose", h);
}

static void try_open(const char *path, uint32_t options)
{
	try_at(0, path, READS, OPEN_ONLY, options);
}

static void every_way(const char *path)
{
	try_open(path, 0);
	try_open(path, THE_LINK);
	try_open(path, AS_FOLDER);
	try_open(path, AS_FILE);
}

static void attributes(const char *path)
{
	uint16_t wide[600];
	struct nt_text us = { .text = PTR(wide) };
	struct nt_object_attributes oa = { .length = sizeof(oa), .name = PTR(&us), .flags = 0x40 };
	struct { int64_t times[4]; uint32_t attributes, pad; } basic = { 0 };
	struct { int64_t times[4], allocated, end; uint32_t attributes, pad; } all = { 0 };
	uint32_t st, st2;

	full_name(wide, path);
	us.length = us.room = (uint16_t)(units(wide) * 2);
	st = CALL("NtQueryAttributesFile", PTR(&oa), PTR(&basic));
	st2 = CALL("NtQueryFullAttributesFile", PTR(&oa), PTR(&all));
	say("attributes of %s: %08x %x, %08x %x size %u", path, st, basic.attributes, st2, all.attributes,
	    all.attributes & 16 ? 0 : (uint32_t)all.end);
}

static void list(const char *path)
{
	struct { uint32_t next, index; int64_t times[4], end, allocated; uint32_t attributes, name_size, ea_size; uint16_t name[300]; } e;
	struct nt_iosb io;
	uint64_t h;
	uint32_t st = open_at(&h, 0, path, READS, OPEN_ONLY, AS_FOLDER, NULL);
	int first = 1;

	say("list %s: %08x", path, st);
	while (!st) {
		char name[300];
		size_t i;

		memset(&e, 0, sizeof(e));
		st = CALL("NtQueryDirectoryFile", h, 0, 0, 0, PTR(&io), PTR(&e), sizeof(e), 2, 1, 0, first);
		first = 0;
		if (st)
			break;
		for (i = 0; i < e.name_size / 2 && i + 1 < sizeof(name); i++)
			name[i] = (char)e.name[i];
		name[i] = 0;
		if (name[0] != '.')
			say("  %s: attributes %x size %u tag %x", name, e.attributes, e.attributes & 16 ? 0 : (uint32_t)e.end,
			    e.attributes & 0x400 ? e.ea_size : 0);
	}
	if (h)
		CALL("NtClose", h);
}

/* "." and ".." have the times and attributes of the folder and of its parent. */
static void dots(const char *path, const char *parent)
{
	struct { uint32_t next, index; int64_t times[4], end, allocated; uint32_t attributes, name_size, ea_size; uint16_t name[300]; } e;
	struct { int64_t times[4]; uint32_t attributes, pad; } basic;
	const char *of[2] = { path, parent };
	struct nt_iosb io;
	uint64_t h;
	int i;

	open_at(&h, 0, path, READS, OPEN_ONLY, AS_FOLDER, NULL);
	for (i = 0; h && i < 2; i++) {
		uint16_t wide[600];
		struct nt_text us = { .text = PTR(wide) };
		struct nt_object_attributes oa = { .length = sizeof(oa), .name = PTR(&us), .flags = 0x40 };

		memset(&e, 0, sizeof(e));
		memset(&basic, 0, sizeof(basic));
		CALL("NtQueryDirectoryFile", h, 0, 0, 0, PTR(&io), PTR(&e), sizeof(e), 2, 1, 0, !i);
		full_name(wide, of[i]);
		us.length = us.room = (uint16_t)(units(wide) * 2);
		CALL("NtQueryAttributesFile", PTR(&oa), PTR(&basic));
		say("entry of %u dots: created as the folder %d, written as the folder %d, attributes as the folder %d, a time %d", e.name_size / 2,
		    e.times[0] == basic.times[0], e.times[2] == basic.times[2], e.attributes == basic.attributes, e.times[0] > 116444736000000000);
	}
	if (h)
		CALL("NtClose", h);
}

static void delete_it(const char *path)
{
	uint64_t h;
	uint32_t st = open_at(&h, 0, path, DELETES, OPEN_ONLY, THE_LINK | ON_CLOSE, NULL);

	if (h)
		CALL("NtClose", h);
	say("delete %s: %08x", path, st);
}

static void junctions(void)
{
	uint64_t h;

	junction("\\j", "\\real");
	junction("\\j", "\\real");
	every_way("\\j");
	try_open("\\j\\a.txt", 0);
	try_open("\\J\\SUB\\b.txt", 0);
	try_open("\\j\\a.txt", THE_LINK);
	try_open("\\j\\none.txt", 0);
	try_open("\\j\\none\\none.txt", 0);
	try_open("\\j\\a.txt\\none.txt", 0);
	try_open("\\j\\", 0);
	try_open("\\j\\", THE_LINK);
	attributes("\\j");
	attributes("\\j\\a.txt");
	attributes("\\j\\sub");
	attributes("\\j\\none.txt");
	list("\\j");
	try_at(0, "\\j\\new.txt", READS | 2, CREATE_ONLY, AS_FILE);
	attributes("\\real\\new.txt");
	try_at(0, "\\j\\more", READS, CREATE_ONLY, AS_FOLDER);
	attributes("\\real\\more");
	try_at(0, "\\j", READS, CREATE_ONLY, AS_FOLDER);
	try_at(0, "\\j", READS, OPEN_OR_MAKE, AS_FOLDER);
	open_at(&h, 0, "\\j", READS, OPEN_ONLY, 0, NULL);
	try_at(h, "a.txt", READS, OPEN_ONLY, 0);
	try_at(h, "sub\\b.txt", READS, OPEN_ONLY, 0);
	CALL("NtClose", h);
	open_at(&h, 0, "\\j", READS, OPEN_ONLY, THE_LINK, NULL);
	try_at(h, "a.txt", READS, OPEN_ONLY, 0);
	CALL("NtClose", h);
	open_at(&h, 0, "", READS, OPEN_ONLY, AS_FOLDER, NULL);
	try_at(h, "j\\a.txt", READS, OPEN_ONLY, 0);
	CALL("NtClose", h);

	junction("\\lost", "\\nowhere");
	every_way("\\lost");
	try_open("\\lost\\a.txt", 0);
	attributes("\\lost");
	attributes("\\lost\\a.txt");
	try_at(0, "\\lost", READS, OPEN_OR_MAKE, AS_FOLDER);
	attributes("\\nowhere");
	junction("\\tofile", "\\real\\a.txt");
	try_open("\\tofile", 0);
	try_open("\\tofile\\x", 0);
	junction("\\loop", "\\loop");
	try_open("\\loop", 0);
	try_open("\\loop\\x", 0);
	try_open("\\loop", THE_LINK);
	junction("\\jj", "\\j");
	try_open("\\jj\\a.txt", 0);
	junction("\\slash", "\\real\\");
	try_open("\\slash", 0);
	try_open("\\slash\\a.txt", 0);
	make_link("\\bare", TAG_MOUNT, "C:\\Windows", 1, 1);
	try_open("\\bare", 0);
	make_link("\\nopath", TAG_MOUNT, "real", 1, 1);
	try_open("\\nopath", 0);
	junction("\\real", "\\other");
	delete_it("\\j");
	attributes("\\j");
	attributes("\\real\\a.txt");
	try_open("\\jj\\a.txt", 0);
}

static void symbolic_links(void)
{
	uint64_t h, info;
	struct link_data d;
	uint32_t st;

	make_link("\\s.txt", TAG_SYMLINK, "\\real\\a.txt", 0, 0);
	every_way("\\s.txt");
	attributes("\\s.txt");
	try_at(0, "\\s.txt", READS, CREATE_ONLY, 0);
	try_at(0, "\\s.txt", READS, OPEN_OR_MAKE, 0);
	make_link("\\r.txt", TAG_SYMLINK, "real\\a.txt", 0, 1);
	try_open("\\r.txt", 0);
	make_link("\\dots.txt", TAG_SYMLINK, ".\\other\\..\\real\\.\\a.txt", 0, 1);
	try_open("\\dots.txt", 0);
	make_link("\\real\\up.txt", TAG_SYMLINK, "..\\other\\c.txt", 0, 1);
	try_open("\\real\\up.txt", 0);
	make_link("\\d", TAG_SYMLINK, "\\real", 1, 0);
	every_way("\\d");
	try_open("\\d\\a.txt", 0);
	try_open("\\d\\up.txt", 0);
	attributes("\\d");
	attributes("\\d\\up.txt");
	make_link("\\fd", TAG_SYMLINK, "\\real", 0, 0);
	every_way("\\fd");
	try_open("\\fd\\a.txt", 0);
	make_link("\\df", TAG_SYMLINK, "\\real\\a.txt", 1, 0);
	every_way("\\df");
	make_link("\\n.txt", TAG_SYMLINK, "\\real\\nothing.txt", 0, 0);
	try_open("\\n.txt", 0);
	try_at(0, "\\n.txt", READS, OPEN_OR_MAKE, 0);
	attributes("\\real\\nothing.txt");
	make_link("\\over.txt", TAG_SYMLINK, "\\real\\new.txt", 0, 0);
	try_at(0, "\\over.txt", READS, OVERWRITE_OR_MAKE, 0);
	make_link("\\root", TAG_SYMLINK, "\\gb no such folder", 1, 1);
	try_open("\\root", 0);
	try_open("\\root\\x", 0);
	make_link("\\la", TAG_SYMLINK, "lb", 0, 1);
	make_link("\\lb", TAG_SYMLINK, "la", 0, 1);
	try_open("\\la", 0);
	list("");
	list("\\d");
	dots("\\real\\sub", "\\real");

	open_at(&h, 0, "\\r.txt", READS, OPEN_ONLY, THE_LINK, NULL);
	memset(&d, 0, sizeof(d));
	st = reparse(h, GET_REPARSE_POINT, NULL, 0, &d, sizeof(d), &info);
	say("its data: %08x, %u bytes, tag %x, %u for the name, flags %x", st, (uint32_t)info, d.tag, d.target_size, d.text[0]);
	CALL("NtClose", h);
	open_at(&h, 0, "\\r.txt", WRITES, OPEN_ONLY, THE_LINK, NULL);
	memset(&d, 0, 8);
	d.tag = TAG_SYMLINK;
	st = reparse(h, DELETE_REPARSE_POINT, &d, 8, NULL, 0, NULL);
	say("a plain file again: %08x", st);
	d.length = 10;
	st = reparse(h, SET_REPARSE_POINT, &d, 18, NULL, 0, NULL);
	say("too little data: %08x", st);
	{
		uint32_t size = link_data(&d, TAG_SYMLINK, "\\real\\a.txt", 0);

		d.target_size += 2000;
		say("a name outside of the data: %08x", reparse(h, SET_REPARSE_POINT, &d, size, NULL, 0, NULL));
		size = link_data(&d, TAG_MOUNT, "\\real", 0);
		say("a file as junction: %08x", reparse(h, SET_REPARSE_POINT, &d, size, NULL, 0, NULL));
	}
	CALL("NtClose", h);
	try_open("\\r.txt", 0);

	delete_it("\\s.txt");
	attributes("\\s.txt");
	attributes("\\real\\a.txt");
}

/* A file gets a new name behind a link. */
static void renaming(void)
{
	struct { uint32_t flags, pad; uint64_t root; uint32_t size; uint16_t name[300]; } r = { 0 };
	struct nt_iosb io;
	uint64_t h;

	make("\\move.txt", "moved");
	open_at(&h, 0, "\\move.txt", DELETES, OPEN_ONLY, 0, NULL);
	full_name(r.name, "\\d\\moved.txt");
	r.size = (uint32_t)units(r.name) * 2;
	say("rename: %08x", CALL("NtSetInformationFile", h, PTR(&io), PTR(&r), 20 + r.size + 2, 10));
	CALL("NtClose", h);
	attributes("\\real\\moved.txt");
}

/* A file is made where a link is, which leads to nothing yet; and names with a backslash at the end. */
static void making(void)
{
	make_link("\\mf", TAG_SYMLINK, "\\real\\made", 0, 0);
	try_at(0, "\\mf", READS, CREATE_ONLY, THE_LINK);
	try_at(0, "\\mf", READS, CREATE_ONLY, AS_FOLDER);
	try_at(0, "\\mf", READS, CREATE_ONLY, 0);
	attributes("\\real\\made");
	try_at(0, "\\mf", READS, CREATE_ONLY, 0);
	make_link("\\md", TAG_SYMLINK, "\\real\\madedir", 1, 0);
	try_at(0, "\\md", READS, CREATE_ONLY, AS_FILE);
	try_at(0, "\\md", READS, CREATE_ONLY, 0);
	attributes("\\real\\madedir");
	delete_it("\\real\\madedir");
	try_at(0, "\\md", READS, OPEN_OR_MAKE, 0);
	attributes("\\real\\madedir");
	delete_it("\\real\\madedir");
	try_at(0, "\\md", READS, CREATE_ONLY, AS_FOLDER);
	try_at(0, "\\md", READS, CREATE_ONLY, AS_FOLDER);
	make_link("\\far", TAG_SYMLINK, "\\nofolder\\x", 0, 0);
	try_at(0, "\\far", READS, CREATE_ONLY, 0);
	try_at(0, "\\far", READS, CREATE_ONLY, AS_FOLDER);

	try_at(0, "\\real\\back\\", READS, CREATE_ONLY, 0);
	try_at(0, "\\real\\back\\", READS, CREATE_ONLY, AS_FILE);
	try_at(0, "\\real\\back\\", READS, OPEN_OR_MAKE, 0);
	try_open("\\real\\back\\", 0);
	try_at(0, "\\real\\back\\", READS, CREATE_ONLY, AS_FOLDER);
	try_open("\\real\\back\\", AS_FILE);
	try_open("\\real\\a.txt\\", 0);
	try_open("\\real\\a.txt\\", AS_FILE);
	try_at(0, "\\real\\a.txt\\", READS, CREATE_ONLY, 0);
	attributes("\\real\\back\\");
	attributes("\\real\\a.txt\\");
	attributes("\\md\\");
	try_at(0, "\\real\\a.txt", READS, CREATE_ONLY, AS_FOLDER);
	try_at(0, "\\real\\a.txt\\", READS, CREATE_ONLY, AS_FOLDER);
	try_at(0, "\\real\\back", READS, CREATE_ONLY, AS_FILE);
	try_at(0, "\\real\\back", READS, CREATE_ONLY, 0);
	try_at(0, "\\real\\back\\", READS, CREATE_ONLY, 0);
	try_at(0, "\\df", READS, CREATE_ONLY, 0);
	try_at(0, "\\df", READS, CREATE_ONLY, AS_FOLDER);
	try_at(0, "\\fd", READS, CREATE_ONLY, 0);
	try_at(0, "\\fd", READS, CREATE_ONLY, AS_FILE);
}

static void clean_up(void)
{
	static const char *const all[] = {
		"\\real\\made", "\\real\\madedir", "\\real\\back", "\\real\\sub\\b.txt", "\\real\\sub", "\\real\\more", "\\real\\a.txt", "\\real\\new.txt", "\\real\\up.txt",
		"\\real\\nothing.txt", "\\real\\moved.txt", "\\real\\none.txt", "\\real", "\\other\\c.txt", "\\other", "\\nowhere", "\\j", "\\lost",
		"\\tofile", "\\loop", "\\jj", "\\slash", "\\bare", "\\nopath", "\\s.txt", "\\r.txt", "\\dots.txt", "\\d", "\\fd", "\\df",
		"\\n.txt", "\\over.txt", "\\root", "\\la", "\\lb", "\\move.txt", "\\mf", "\\md", "\\far", "",
	};
	size_t i;
	uint64_t h;

	for (i = 0; i < sizeof(all) / sizeof(*all); i++) {
		open_at(&h, 0, all[i], DELETES, OPEN_ONLY, THE_LINK | ON_CLOSE, NULL);
		if (h)
			CALL("NtClose", h);
	}
}

int main(int argc, char **argv)
{
	if (!begin_test(argc, argv))
		return 1;
	test_folder(g_base, sizeof(g_base) / 2, FOLDER_NAME);
	allow_links();
	clean_up();
	make("", NULL);
	make("\\real", NULL);
	make("\\real\\sub", NULL);
	make("\\other", NULL);
	make("\\real\\a.txt", "file a");
	make("\\real\\sub\\b.txt", "file b");
	make("\\other\\c.txt", "file c");
	junctions();
	symbolic_links();
	renaming();
	making();
	clean_up();
	return end_test("file_links");
}
