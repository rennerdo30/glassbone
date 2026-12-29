// SPDX-License-Identifier: GPL-2.0-only
/*
 * Files that came with Windows and get changed: drive C: is the image of Windows, which stays as it is, and a folder with the
 * changes on top of it. A program must not see that. Everything is as before afterwards.
 *
 * Linux: cc -O2 -Wall -Wextra -I../../include -o image_files image_files.c && ./image_files
 */
#include "../common/nt_compare.h"

#define A_FILE      "\\Windows\\System32\\drivers\\etc\\networks"
#define A_FOLDER    "\\Windows\\L2Schemas"
#define OTHER_NAME  "\\Windows\\gb_image_files"
#define NEW_FILE    "\\Windows\\L2Schemas\\gb_new.txt"

#define READS       0x00100081U /* SYNCHRONIZE, data and attributes */
#define CHANGES     0x00100187U /* the same, and writing them */
#define DELETES     0x00110080U
#define SHARE_ALL   7U
#define OPEN_ONLY   1U
#define CREATE_ONLY 2U
#define AS_FOLDER   0x01U
#define AS_FILE     0x40U
#define ON_CLOSE    0x1000U
#define NOT_THERE   0xC0000034U
#define NO_SUCH_FILE 0xC000000FU
#define HIDDEN      0x02U
#define ARCHIVE     0x20U

#define INFO_BASIC    4U
#define INFO_NUMBER   6U
#define INFO_RENAME   10U
#define LIST_NAMES    12U
#define LIST_NUMBERS  37U /* FileIdBothDirectoryInformation */
#define MOST_BYTES    8192

static unsigned int g_good, g_bad;

static void check(int good, const char *what)
{
	good ? g_good++ : g_bad++;
	if (!good)
		printf("FAIL: %s\n", what);
}

static const uint16_t *wide(const char *path)
{
	static uint16_t text[2][300];
	static unsigned int next;
	uint16_t *out = text[next++ % 2];
	char full[300];
	size_t i;

	snprintf(full, sizeof(full), "\\??\\C:%s", path);
	for (i = 0; full[i]; i++)
		out[i] = (uint8_t)full[i];
	out[i] = 0;
	return out;
}

static uint64_t open_it(const char *path, uint32_t access, uint32_t disposition, uint32_t options, uint32_t *status)
{
	return open_path(wide(path), access, SHARE_ALL, disposition, options | SYNC_NONALERT, status);
}

static uint64_t number_of(uint64_t h)
{
	struct nt_iosb io;
	uint64_t number = 0;

	CALL("NtQueryInformationFile", h, PTR(&io), PTR(&number), sizeof(number), INFO_NUMBER);
	return number;
}

static uint64_t number_at(const char *path)
{
	uint64_t h = open_it(path, READS, OPEN_ONLY, 0, NULL), number = h ? number_of(h) : 0;

	if (h)
		CALL("NtClose", h);
	return number;
}

struct list_entry {
	uint32_t next, index;
	int64_t times[4], end, allocated;
	uint32_t attributes, name_size, ea_size;
	uint8_t short_size, pad;
	uint16_t short_name[12];
	uint64_t number;
	uint16_t name[300];
};

/* What the folder says about `name`, or with NULL about the first file in it, whose name goes to `first`; how often it has it */
static unsigned int list(const char *folder, const char *name, struct list_entry *found, char *first)
{
	struct list_entry e;
	struct nt_iosb io;
	unsigned int count = 0;
	int restart = 1;
	uint64_t h = open_it(folder, READS, OPEN_ONLY, AS_FOLDER, NULL);

	for (;;) {
		char text[300];
		size_t i;

		memset(&e, 0, sizeof(e));
		if (!h || CALL("NtQueryDirectoryFile", h, 0, 0, 0, PTR(&io), PTR(&e), sizeof(e), LIST_NUMBERS, 1, 0, restart))
			break;
		restart = 0;
		for (i = 0; i < e.name_size / 2 && i + 1 < sizeof(text); i++)
			text[i] = (char)e.name[i];
		text[i] = 0;
		if (name ? strcmp(text, name) != 0 : text[0] == '.' || (e.attributes & 0x10))
			continue;
		if (!count++) {
			if (found)
				*found = e;
			if (first)
				strcpy(first, text);
		}
	}
	if (h)
		CALL("NtClose", h);
	return count;
}

static uint32_t rename_it(const char *from, const char *to)
{
	struct { uint32_t flags, pad; uint64_t root; uint32_t size; uint16_t name[300]; } r = { 0 };
	const uint16_t *target = wide(to);
	struct nt_iosb io;
	uint32_t st;
	uint64_t h = open_it(from, DELETES, OPEN_ONLY, 0, &st);

	if (!h)
		return st;
	r.size = (uint32_t)units(target) * 2;
	memcpy(r.name, target, r.size);
	st = CALL("NtSetInformationFile", h, PTR(&io), PTR(&r), 20 + r.size + 2, INFO_RENAME);
	CALL("NtClose", h);
	return st;
}

static uint32_t delete_it(const char *path)
{
	uint32_t st;
	uint64_t h = open_it(path, DELETES, OPEN_ONLY, ON_CLOSE, &st);

	if (h)
		CALL("NtClose", h);
	return st;
}

static void set_attributes(uint64_t h, uint32_t attributes)
{
	struct { int64_t times[4]; uint32_t attributes, pad; } basic = { .attributes = attributes };
	struct nt_iosb io;

	CALL("NtSetInformationFile", h, PTR(&io), PTR(&basic), 40, INFO_BASIC);
}

static void a_file(void)
{
	static uint8_t before[MOST_BYTES], after[MOST_BYTES];
	struct nt_iosb io = { 0 };
	int64_t start_at = 0;
	uint32_t st;
	size_t bytes;
	uint64_t number, h = open_it(A_FILE, READS, OPEN_ONLY, AS_FILE, &st);

	check(h != 0, "open a file of Windows");
	if (!h)
		return;
	CALL("NtReadFile", h, 0, 0, 0, PTR(&io), PTR(before), sizeof(before), PTR(&start_at), 0);
	bytes = io.info;
	number = number_of(h);
	check(bytes && bytes < sizeof(before) && number, "read it");
	CALL("NtClose", h);
	if (!bytes || bytes >= sizeof(before))
		return;

	h = open_it(A_FILE, CHANGES, OPEN_ONLY, AS_FILE, NULL);
	check(CALL("NtWriteFile", h, 0, 0, 0, PTR(&io), PTR(before), bytes, PTR(&start_at), 0) == 0 && io.info == bytes, "write to it");
	check(number_of(h) == number, "it is still the same file");
	CALL("NtClose", h);
	check(number_at(A_FILE) == number, "also for who opens it next");

	check(!delete_it(A_FILE), "delete it");
	check(!open_it(A_FILE, READS, OPEN_ONLY, 0, &st) && st == NOT_THERE, "it is gone");
	check(!list("\\Windows\\System32\\drivers\\etc", "networks", NULL, NULL), "also from the folder");
	h = open_it(A_FILE, CHANGES, CREATE_ONLY, AS_FILE, &st);
	check(h && CALL("NtWriteFile", h, 0, 0, 0, PTR(&io), PTR(before), bytes, PTR(&start_at), 0) == 0, "make it again");
	CALL("NtClose", h);
	check(list("\\Windows\\System32\\drivers\\etc", "networks", NULL, NULL) == 1, "the folder has it once");
	h = open_it("\\WINDOWS\\system32\\Drivers\\ETC\\NETWORKS", READS, OPEN_ONLY, AS_FILE, NULL);
	CALL("NtReadFile", h, 0, 0, 0, PTR(&io), PTR(after), sizeof(after), PTR(&start_at), 0);
	check(io.info == bytes && !memcmp(before, after, bytes), "with the new content");
	CALL("NtClose", h);
}

static void a_folder(void)
{
	char first[300] = "", path[700];
	struct list_entry entry = { 0 }, again = { 0 };
	const unsigned int files = list(A_FOLDER, NULL, &entry, first);
	const uint64_t number = number_at(A_FOLDER);
	uint64_t h, of_new, of_folder;

	check(files && number, "a folder of Windows");
	if (!files || !number)
		return;
	snprintf(path, sizeof(path), "%s\\%s", A_FOLDER, first);
	check(number_at(path) == entry.number, "a file has the number that its folder tells");

	/* A folder that nobody has changed, and one that somebody has */
	for (int changed = 0; changed < 2; changed++) {
		check(!rename_it(A_FOLDER, OTHER_NAME), "give the folder another name");
		check(number_at(OTHER_NAME) == number, "it is still the same folder");
		check(!number_at(A_FOLDER), "nothing has the old name");
		check(list(OTHER_NAME, first, &again, NULL) == 1 && again.number == entry.number, "its files came with it");
		h = open_it(A_FOLDER, READS, CREATE_ONLY, AS_FOLDER, NULL);
		of_new = number_of(h);
		CALL("NtClose", h);
		check(of_new && of_new != number && number_at(A_FOLDER) == of_new, "a new folder with the old name is another one");
		check(!list(A_FOLDER, NULL, NULL, NULL), "with nothing in it");
		check(!delete_it(A_FOLDER), "and goes again");
		check(!rename_it(OTHER_NAME, A_FOLDER) && number_at(A_FOLDER) == number, "the folder gets its name back");
		check(list(A_FOLDER, NULL, NULL, NULL) == files, "with all its files");
		if (!changed) {
			CALL("NtClose", open_it(NEW_FILE, CHANGES, CREATE_ONLY, AS_FILE, NULL));
			check(list(A_FOLDER, NULL, NULL, NULL) == files + 1, "a new file next to those of Windows");
			check(number_at(A_FOLDER) == number, "does not make another folder of it");
			delete_it(NEW_FILE);
		}
	}

	h = open_it(path, CHANGES, OPEN_ONLY, AS_FILE, NULL);
	set_attributes(h, HIDDEN | ARCHIVE);
	list(A_FOLDER, first, &again, NULL);
	check(again.attributes == (HIDDEN | ARCHIVE), "a file of Windows can be hidden");
	check(again.number == entry.number && number_of(h) == entry.number, "and is still the same file");
	set_attributes(h, ARCHIVE);
	list(A_FOLDER, first, &again, NULL);
	check(again.attributes == ARCHIVE, "and be seen again");
	CALL("NtClose", h);

	of_folder = number_at("\\Windows");
	check(of_folder && of_folder != number && of_folder == number_at("\\WINDOWS"), "folders have different numbers");
}

int main(void)
{
	if (!start()) {
		perror("/dev/glassbone");
		return 1;
	}
	if (number_at(OTHER_NAME)) { /* an earlier run did not come to its end */
		delete_it(A_FOLDER);
		rename_it(OTHER_NAME, A_FOLDER);
	}
	a_file();
	a_folder();
	printf("image_files: %u passed, %u failed\n", g_good, g_bad);
	return g_bad != 0;
}
