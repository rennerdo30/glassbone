// SPDX-License-Identifier: GPL-2.0-only
/*
 * Trust labels: how much a process has to be protected to change a file. An ordinary program can read them, but neither give nor take
 * them away. Told line by line; the same source runs on Windows 11, which printed trust_labels.expected, and against glassbone.ko.
 *
 * Windows: cl /O2 trust_labels.c, then trust_labels.exe > trust_labels.expected
 * Linux:   cc -O2 -Wall -Wextra -I../../include -o trust_labels trust_labels.c && ./trust_labels trust_labels.expected
 */
#include "../common/nt_compare.h"

#define FILE_NAME    "gb_trust_labels"
#define ALL_RIGHTS   0x001F019FU
#define SHARE_ALL    7U
#define OPEN_OR_MAKE 3U
#define OPEN_ONLY    1U
#define ON_CLOSE     0x00001000U

#define OF_LABEL 0x10U
#define OF_ATTRIBUTE 0x20U
#define OF_TRUST 0x80U

#define LABEL_ACE 0x11
#define TRUST_ACE 0x14

/* A self-relative descriptor with a system access list of one entry, or of none */
struct descriptor {
	uint8_t  revision, unused;
	uint16_t control;
	uint32_t owner, group, sacl, dacl;
	uint8_t  acl_revision, unused2;
	uint16_t acl_bytes, entries, unused3;
	uint8_t  type, flags;
	uint16_t bytes;
	uint32_t mask;
	uint8_t  sid[16];
};

static uint16_t g_path[300];

static struct descriptor with(uint8_t type, uint32_t mask, uint8_t authority, uint8_t count, uint32_t first, uint32_t second)
{
	const uint16_t sid_bytes = 8 + 4 * count;
	struct descriptor d = { .revision = 1, .control = 0x8010, .sacl = 20, .acl_revision = 2, .acl_bytes = 8 };

	if (type) {
		d.acl_bytes += 8 + sid_bytes;
		d.entries = 1;
		d.type = type;
		d.bytes = 8 + sid_bytes;
		d.mask = mask;
		d.sid[0] = 1;
		d.sid[1] = count;
		d.sid[7] = authority;
		memcpy(d.sid + 8, &first, 4);
		memcpy(d.sid + 12, &second, 4);
	}
	return d;
}

static void ask(uint64_t h, uint32_t what)
{
	uint8_t sd[600] = { 0 };
	uint32_t needed = 0, sacl, i;
	char text[300] = "";
	const uint32_t st = CALL("NtQuerySecurityObject", h, what, PTR(sd), sizeof(sd), PTR(&needed));

	memcpy(&sacl, sd + 12, 4);
	for (i = sacl; !st && sacl && i < needed && strlen(text) + 4 < sizeof(text); i++)
		snprintf(text + strlen(text), 4, "%02x", sd[i]);
	say("  part %02x: %08x %u bytes, control %02x%02x %s", what, st, needed, sd[3], sd[2], text);
}

static void ask_all(uint64_t h)
{
	ask(h, OF_TRUST);
	ask(h, OF_LABEL);
	ask(h, OF_ATTRIBUTE);
	ask(h, OF_TRUST | OF_LABEL);
}

static void set(uint64_t h, const char *what, uint32_t part, const struct descriptor *d)
{
	say("%s as part %02x: %08x", what, part, CALL("NtSetSecurityObject", h, part, PTR(d)));
}

static uint32_t make_with(uint64_t *h, const char *name, const struct descriptor *d)
{
	uint16_t path[320];
	struct nt_text us = { .text = PTR(path) };
	struct nt_object_attributes oa = { .length = sizeof(oa), .name = PTR(&us), .flags = 0x40, .sd = PTR(d) };
	struct nt_iosb io = { 0 };
	size_t n = units(g_path), i;

	memcpy(path, g_path, n * 2);
	for (i = 0; name[i]; i++)
		path[n++] = (uint8_t)name[i];
	path[n] = 0;
	us.length = us.room = (uint16_t)(n * 2);
	*h = 0;
	return CALL("NtCreateFile", PTR(h), ALL_RIGHTS, PTR(&oa), PTR(&io), 0, 0x80, SHARE_ALL, OPEN_OR_MAKE, SYNC_NONALERT | ON_CLOSE, 0, 0);
}

int main(int argc, char **argv)
{
	const struct descriptor windows = with(TRUST_ACE, 0x1F01A9, 19, 2, 512, 4096), none_at_all = with(TRUST_ACE, 0x1F01A9, 19, 2, 0, 0),
				nothing = with(0, 0, 0, 0, 0, 0), low = with(LABEL_ACE, 1, 16, 1, 0x1000, 0);
	uint64_t h;
	uint32_t st;

	if (!begin_test(argc, argv))
		return 1;
	test_folder(g_path, sizeof(g_path) / 2, FILE_NAME);
	st = make_with(&h, "", NULL);
	say("a file: %08x", st);
	ask_all(h);
	set(h, "the trust of Windows", OF_TRUST, &windows);
	set(h, "no trust", OF_TRUST, &none_at_all);
	set(h, "an empty list", OF_TRUST, &nothing);
	set(h, "a low label", OF_TRUST, &low);
	set(h, "the trust of Windows", OF_LABEL, &windows);
	ask_all(h);
	set(h, "a low label", OF_LABEL, &low);
	ask_all(h);
	set(h, "an empty list", OF_LABEL, &nothing);
	ask_all(h);
	CALL("NtClose", h);
	st = make_with(&h, "2", &windows);
	say("a file that is made with the trust of Windows: %08x", st);
	if (h) {
		ask_all(h);
		CALL("NtClose", h);
	}
	st = make_with(&h, "3", &low);
	say("a file that is made with a low label: %08x", st);
	if (h) {
		ask_all(h);
		CALL("NtClose", h);
	}
	return end_test("trust_labels");
}
