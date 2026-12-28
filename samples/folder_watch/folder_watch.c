// SPDX-License-Identifier: GPL-2.0-only
/*
 * Waiting for changes in a folder: what is told, when, and every way to fail, line by line. The same source runs on
 * Windows 11, which printed folder_watch.expected, and against glassbone.ko, which has to print the same.
 *
 * Two things are left out because they are not the same twice on Windows itself: how the changes are spread over the
 * answers while nobody asks, and that the time of a subfolder changes when something happens inside.
 *
 * Windows: cl /O2 folder_watch.c, then folder_watch.exe > folder_watch.expected
 * Linux:   cc -O2 -Wall -Wextra -I../../include -o folder_watch folder_watch.c && ./folder_watch folder_watch.expected
 */
#include "../common/nt_compare.h"

#define FOLDER_NAME      "gb_folder_watch"
#define LIST             0x00000001U
#define LOOK_ONLY  0x00000080U
#define SYNCHRONIZE_     0x00100000U
#define DELETE_          0x00010000U
#define CHANGE_ALL       0xC0040000U /* read, write, and its list of rights */
#define SHARE_ALL        7U
#define OPEN_ONLY        1U
#define OPEN_OR_MAKE     3U
#define OVERWRITE_OR_MAKE 5U
#define AS_FOLDER        0x00000001U
#define AS_FILE          0x00000040U
#define PENDING          0x103U
#define QUIET_100NS      (-1500000LL) /* nothing more comes after 0.15 s */
#define NAMES            3U
#define ROOM             4096U
#define SELF             (~0ULL)

#define SET_BASIC        4U
#define SET_RENAME       10U
#define SET_DISPOSITION  13U
#define SET_END          20U

struct change {
	uint32_t next, action, bytes;
	uint16_t name[];
};

struct rename_info {
	uint8_t replace, pad[7];
	uint64_t root;
	uint32_t bytes;
	uint16_t name[300];
};

struct basic_info {
	int64_t created, accessed, written, changed;
	uint32_t attributes, pad;
};

static uint16_t g_base[300];
static uint64_t g_event;
static struct nt_iosb g_io;
static uint64_t g_space[ROOM / 4]; /* for two answers */
#define g_buffer ((uint8_t *)g_space)

/* The path of something below the test's folder */
static uint16_t *path_of(const char *name)
{
	static uint16_t paths[4][300];
	static unsigned int next;
	uint16_t *p = paths[next++ % 4];
	size_t n = units(g_base), i;

	memcpy(p, g_base, n * 2);
	if (*name)
		p[n++] = '\\';
	for (i = 0; name[i]; i++)
		p[n++] = (uint8_t)name[i];
	p[n] = 0;
	return p;
}

static uint64_t open_file(const char *name, uint32_t access, uint32_t how, uint32_t options)
{
	return open_path(path_of(name), access | SYNCHRONIZE_, SHARE_ALL, how, options | SYNC_NONALERT, NULL);
}

static void make_folder(const char *name)
{
	CALL("NtClose", open_file(name, LIST, OPEN_OR_MAKE, AS_FOLDER));
}

static void write_to(uint64_t file, const char *text, int64_t at)
{
	struct nt_iosb io;

	CALL("NtWriteFile", file, 0, 0, 0, PTR(&io), PTR(text), strlen(text), PTR(&at), 0);
}

static void put(const char *name, const char *text)
{
	uint64_t f = open_file(name, CHANGE_ALL, OVERWRITE_OR_MAKE, AS_FILE);

	if (text)
		write_to(f, text, 0);
	CALL("NtClose", f);
}

static uint32_t set_info(uint64_t file, const void *info, uint32_t size, uint32_t kind)
{
	struct nt_iosb io;

	return CALL("NtSetInformationFile", file, PTR(&io), PTR(info), size, kind);
}

static uint32_t rename_to(const char *from, const char *to, int replace)
{
	static struct rename_info info;
	uint64_t f = open_file(from, DELETE_, OPEN_ONLY, 0);
	const uint16_t *target = path_of(to);
	uint32_t st;

	memset(&info, 0, sizeof(info));
	info.replace = (uint8_t)replace;
	info.bytes = (uint32_t)units(target) * 2;
	memcpy(info.name, target, info.bytes);
	st = set_info(f, &info, 20 + info.bytes, SET_RENAME);
	CALL("NtClose", f);
	return st;
}

static uint32_t delete_it(const char *name)
{
	uint64_t f = open_file(name, DELETE_, OPEN_ONLY, 0);
	uint8_t yes = 1;
	uint32_t st = f ? set_info(f, &yes, 1, SET_DISPOSITION) : 0xC0000034U;

	if (f)
		CALL("NtClose", f);
	return st;
}

static uint64_t watch(const char *name, uint32_t access)
{
	return open_path(path_of(name), access | SYNCHRONIZE_, SHARE_ALL, OPEN_ONLY, AS_FOLDER, NULL);
}

static uint32_t ask(uint64_t folder, uint32_t room, uint32_t filter, int below)
{
	g_io.status = 0x1234;
	g_io.info = 77;
	return CALL("NtNotifyChangeDirectoryFile", folder, g_event, 0, 0, PTR(&g_io), PTR(g_buffer), room, filter, (uint64_t)below);
}

static int answered(void)
{
	int64_t wait = QUIET_100NS;

	return CALL("NtWaitForSingleObject", g_event, 0, PTR(&wait)) == 0;
}

/* Adds the changes of an answer to a line. */
static size_t tell(char *line, size_t used, size_t room)
{
	uint32_t at = 0;

	if ((uint32_t)g_io.status || !g_io.info)
		return used + (size_t)snprintf(line + used, room - used, " (%08x, %u)", (uint32_t)g_io.status, (uint32_t)g_io.info);
	for (;;) {
		const struct change *c = (const struct change *)(g_buffer + at);
		char name[80] = "";
		uint32_t i;

		for (i = 0; i < c->bytes / 2 && i + 1 < sizeof(name); i++)
			name[i] = (char)c->name[i];
		if (c->action != 3 || (strcmp(name, "sub") && strcmp(name, "sub\\deep")))
			used += (size_t)snprintf(line + used, room - used, " %u:%s", c->action, name);
		if (!c->next)
			return used;
		at += c->next;
	}
}

/* Everything that was told about what just happened, asking again after each answer */
static void drain(uint64_t folder, const char *what, uint32_t room, uint32_t filter, int below)
{
	char line[600];
	size_t used = (size_t)snprintf(line, sizeof(line), "%s:", what), empty = used;

	while (answered() && used + 100 < sizeof(line)) {
		uint32_t st;

		used = tell(line, used, sizeof(line));
		st = ask(folder, room, filter, below);
		if (st != PENDING) {
			used += (size_t)snprintf(line + used, sizeof(line) - used, " asked again %08x", st);
			break;
		}
	}
	say("%s%s", line, used == empty ? " nothing" : "");
}

static void test_names(void)
{
	uint64_t d = watch("", LIST);

	say("asked: %08x", ask(d, ROOM, NAMES, 0));
	put("a.txt", "hello");
	drain(d, "new file", ROOM, NAMES, 0);
	put("a.txt", "again");
	drain(d, "written", ROOM, NAMES, 0);
	rename_to("a.txt", "b.txt", 0);
	drain(d, "renamed", ROOM, NAMES, 0);
	rename_to("b.txt", "sub\\b.txt", 0);
	drain(d, "moved below", ROOM, NAMES, 0);
	rename_to("sub\\b.txt", "c.txt", 0);
	drain(d, "moved back", ROOM, NAMES, 0);
	put("d.txt", NULL);
	drain(d, "another file", ROOM, NAMES, 0);
	rename_to("c.txt", "d.txt", 1);
	drain(d, "takes the place of the other", ROOM, NAMES, 0);
	make_folder("dir");
	drain(d, "new folder", ROOM, NAMES, 0);
	delete_it("dir");
	drain(d, "folder deleted", ROOM, NAMES, 0);
	delete_it("d.txt");
	drain(d, "file deleted", ROOM, NAMES, 0);
	put("sub\\x", NULL);
	delete_it("sub\\x");
	drain(d, "file below", ROOM, NAMES, 0);
	CALL("NtClose", d);
	answered();
	say("handle closed: %08x, %u", (uint32_t)g_io.status, (uint32_t)g_io.info);

	d = watch("", LIST);
	ask(d, ROOM, 1, 0);
	make_folder("dir");
	drain(d, "files only, new folder", ROOM, 1, 0);
	CALL("NtClose", d);
	d = watch("", LIST);
	ask(d, ROOM, 2, 0);
	put("e.txt", NULL);
	delete_it("dir");
	drain(d, "folders only, new file, folder deleted", ROOM, 2, 0);
	delete_it("e.txt");
	CALL("NtClose", d);
}

static void do_to_file(unsigned int what)
{
	uint64_t f = open_file("f.txt", CHANGE_ALL, OPEN_ONLY, AS_FILE);
	struct basic_info basic = { 0 };
	int64_t end = 2;
	struct { uint8_t revision, pad; uint16_t control; uint32_t offsets[4]; } sd = { 1, 0, 0x8004, { 0 } };
	struct nt_iosb io;
	char c;

	switch (what) {
	case 0:
		write_to(f, "same!", 0);
		break;
	case 1:
		write_to(f, "longer", 0);
		break;
	case 2:
		end = 0;
		CALL("NtReadFile", f, 0, 0, 0, PTR(&io), PTR(&c), 1, PTR(&end), 0);
		break;
	case 3:
		basic.written = 0x1d0000000000005LL;
		set_info(f, &basic, sizeof(basic), SET_BASIC);
		break;
	case 4:
		basic.created = 0x1d0000000000005LL;
		set_info(f, &basic, sizeof(basic), SET_BASIC);
		break;
	case 5:
		set_info(f, &end, sizeof(end), SET_END);
		break;
	case 6:
		basic.attributes = 0x22; /* archive, hidden */
		set_info(f, &basic, sizeof(basic), SET_BASIC);
		break;
	case 7:
		CALL("NtSetSecurityObject", f, 4, PTR(&sd));
		break;
	}
	CALL("NtClose", f);
}

static void test_kinds(void)
{
	static const uint32_t filters[] = { 3, 4, 8, 0x10, 0x40, 0x100, 0xFFF };
	static const char *const what[] = { "same size written", "longer", "read", "time of writing", "time of creation", "shorter",
					    "attributes", "security" };
	unsigned int i, k;

	for (i = 0; i < sizeof(filters) / sizeof(filters[0]); i++) {
		for (k = 0; k < sizeof(what) / sizeof(what[0]); k++) {
			char text[80];
			uint64_t d;

			delete_it("f.txt");
			put("f.txt", "hello");
			d = watch("", LIST);
			CALL("NtClearEvent", g_event);
			ask(d, ROOM, filters[i], 0);
			do_to_file(k);
			snprintf(text, sizeof(text), "filter %x, %s", filters[i], what[k]);
			drain(d, text, ROOM, filters[i], 0);
			CALL("NtClose", d);
		}
	}
	delete_it("f.txt");
}

static void test_below(void)
{
	const uint32_t filter = 0x1F;
	uint64_t d = watch("", LIST);

	CALL("NtClearEvent", g_event);
	say("with folders below: %08x", ask(d, ROOM, filter, 1));
	put("sub\\u.txt", "x");
	drain(d, "new file", ROOM, filter, 1);
	make_folder("sub\\deep");
	put("sub\\deep\\v.txt", "x");
	drain(d, "new folder, new file in it", ROOM, filter, 1);
	rename_to("sub\\deep\\v.txt", "sub\\w.txt", 0);
	drain(d, "moved between folders", ROOM, filter, 1);
	rename_to("sub\\w.txt", "sub\\x.txt", 0);
	drain(d, "renamed", ROOM, filter, 1);
	delete_it("sub\\x.txt");
	delete_it("sub\\deep");
	delete_it("sub\\u.txt");
	drain(d, "all deleted", ROOM, filter, 1);
	CALL("NtClose", d);
}

static void test_room(void)
{
	uint64_t d = watch("", LIST);
	struct nt_iosb first = { 0 }, second = { 0 }, io;
	uint32_t st;

	CALL("NtClearEvent", g_event);
	ask(d, 24, NAMES, 0);
	put("a-long-name.txt", NULL);
	drain(d, "no room for the name", 24, NAMES, 0);
	CALL("NtCancelIoFileEx", d, PTR(&g_io), PTR(&io));
	answered();
	say("cancelled: %08x, %u", (uint32_t)g_io.status, (uint32_t)g_io.info);
	delete_it("a-long-name.txt");
	st = ask(d, ROOM, NAMES, 0);
	answered();
	say("too much while nobody asked: %08x, then %08x, %u", st, (uint32_t)g_io.status, (uint32_t)g_io.info);
	CALL("NtClearEvent", g_event);
	put("e1", NULL);
	drain(d, "again", ROOM, 0x10, 1); /* another filter changes nothing */
	delete_it("e1");
	CALL("NtClose", d);

	d = watch("", LIST);
	say("two questions: %08x", CALL("NtNotifyChangeDirectoryFile", d, 0, 0, 0, PTR(&first), PTR(g_buffer), 2048, NAMES, 0));
	say("%08x", CALL("NtNotifyChangeDirectoryFile", d, g_event, 0, 0, PTR(&second), PTR(g_buffer + ROOM), 2048, NAMES, 0));
	put("f1", NULL);
	answered();
	say("one change: %u and %u", (uint32_t)first.info, (uint32_t)second.info);
	put("f2", NULL);
	answered();
	say("two: %u and %u", (uint32_t)first.info, (uint32_t)second.info);
	delete_it("f1");
	delete_it("f2");
	CALL("NtClose", d);
}

static void test_forms(void)
{
	uint32_t form;

	put("g", "xyz");
	delete_it("g");
	for (form = 0; form <= 4; form++) {
		uint64_t d = watch("", LIST);
		uint32_t st, i, w[24];

		CALL("NtClearEvent", g_event);
		memset(g_buffer, 0, ROOM);
		st = CALL("NtNotifyChangeDirectoryFileEx", d, g_event, 0, 0, PTR(&g_io), PTR(g_buffer), ROOM, NAMES, 0, form);
		if (st != PENDING) {
			say("form %u: %08x", form, st);
			CALL("NtClose", d);
			continue;
		}
		put("g", NULL);
		answered();
		say("form %u: %08x, %u", form, (uint32_t)g_io.status, (uint32_t)g_io.info);
		memcpy(w, g_buffer, sizeof(w));
		if (form > 1) {
			for (i = 2; i < 10; i += 2) /* the times */
				w[i + 1] = w[i + 1] >> 16 == 0x01dd || w[i + 1] >> 16 == 0x01de;
			say("    next %u, action %u, times %u %u %u %u, size %u of %u, attributes %x, tag %x, name %x: %x", w[0], w[1],
			    w[3], w[5], w[7], w[9], w[12], w[10], w[14], w[15], w[20], w[21] & 0xffff);
			say("    has numbers %u %u", w[16] != 0, w[18] != 0);
		}
		delete_it("g");
		CALL("NtClose", d);
	}
}

static void test_refusals(void)
{
	uint64_t d = watch("", LIST), f;

	say("no filter: %08x", ask(d, ROOM, 0, 0));
	say("every bit: %08x", ask(d, ROOM, 0xFFFFFFFFU, 0));
	say("bit 1000: %08x", ask(d, ROOM, 0x1000, 0));
	say("odd buffer: %08x", CALL("NtNotifyChangeDirectoryFile", d, g_event, 0, 0, PTR(&g_io), PTR(g_buffer + 2), 100, NAMES, 0));
	say("wrong buffer: %08x", CALL("NtNotifyChangeDirectoryFile", d, g_event, 0, 0, PTR(&g_io), 16, 100, NAMES, 0));
	say("wrong handle: %08x", ask(0x7ffffff0, ROOM, NAMES, 0));
	CALL("NtClose", d);
	d = watch("", LIST);
	CALL("NtClearEvent", g_event);
	say("no buffer: %08x", CALL("NtNotifyChangeDirectoryFile", d, g_event, 0, 0, PTR(&g_io), 0, 0, NAMES, 0));
	put("h", NULL);
	answered();
	say("then: %08x, %u", (uint32_t)g_io.status, (uint32_t)g_io.info);
	delete_it("h");
	CALL("NtClose", d);
	d = watch("", LOOK_ONLY);
	say("without the right to list: %08x", ask(d, ROOM, NAMES, 0));
	CALL("NtClose", d);
	put("h", NULL);
	f = open_path(path_of("h"), LIST | SYNCHRONIZE_, SHARE_ALL, OPEN_ONLY, AS_FILE, NULL);
	say("a file: %08x", ask(f, ROOM, NAMES, 0));
	CALL("NtClose", f);
	delete_it("h");
}

/* The thread pool waits for the handle of the folder: that is how programs use FindFirstChangeNotification. */
static void test_packet(void)
{
	uint64_t d = watch("", LIST), port = 0, packet = 0, key = 0, context = 0;
	int64_t wait = QUIET_100NS, none = 0;
	struct nt_iosb io = { 0 };
	uint8_t already = 9;
	uint32_t st;

	CALL("NtCreateIoCompletion", PTR(&port), 0x1F0003, 0, 1);
	CALL("NtCreateWaitCompletionPacket", PTR(&packet), 0x1F0003, 0);
	st = CALL("NtNotifyChangeDirectoryFile", d, 0, 0, 0, PTR(&g_io), PTR(g_buffer), ROOM, NAMES, 0);
	say("asked: %08x, the folder's handle: %08x", st, CALL("NtWaitForSingleObject", d, 0, PTR(&none)));
	st = CALL("NtAssociateWaitCompletionPacket", packet, port, d, 0x10, 0x20, 0, 0x30, PTR(&already));
	say("packet for the folder: %08x, already %u", st, already);
	put("p", NULL);
	st = CALL("NtRemoveIoCompletion", port, PTR(&key), PTR(&context), PTR(&io), PTR(&wait));
	say("after a change: %08x, %x %x %x", st, (uint32_t)key, (uint32_t)context, (uint32_t)io.info);
	delete_it("p");
	CALL("NtClose", packet);
	CALL("NtClose", port);
	CALL("NtClose", d);
}

static void test_end(void)
{
	uint64_t d;
	int told;

	make_folder("sub\\gone");
	d = watch("sub\\gone", LIST);
	CALL("NtClearEvent", g_event);
	ask(d, ROOM, NAMES, 1);
	say("the folder is deleted: %08x", delete_it("sub\\gone"));
	told = answered();
	say("told: %d, %08x, %u", told, (uint32_t)g_io.status, (uint32_t)g_io.info);
	say("asked again: %08x", ask(d, ROOM, NAMES, 1));
	CALL("NtClose", d);
	make_folder("sub\\old");
	d = watch("sub\\old", LIST);
	CALL("NtClearEvent", g_event);
	ask(d, ROOM, NAMES, 0);
	say("the folder is renamed: %08x", rename_to("sub\\old", "sub\\new", 0));
	drain(d, "told", ROOM, NAMES, 0);
	put("sub\\new\\y", NULL);
	drain(d, "new file in it", ROOM, NAMES, 0);
	delete_it("sub\\new\\y");
	CALL("NtClose", d);
	delete_it("sub\\new");
}

int main(int argc, char **argv)
{
	if (!begin_test(argc, argv)) {
		printf("cannot start\n");
		return 1;
	}
	test_folder(g_base, 300, FOLDER_NAME);
	make_folder("");
	make_folder("sub");
	CALL("NtCreateEvent", PTR(&g_event), 0x1F0003, 0, 0, 0);
	test_names();
	test_kinds();
	test_below();
	test_room();
	test_forms();
	test_refusals();
	test_packet();
	test_end();
	CALL("NtClose", g_event);
	delete_it("sub");
	delete_it("");
	return end_test("folder_watch");
}
