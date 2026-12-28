// SPDX-License-Identifier: GPL-2.0-only
/*
 * The security of access tokens: what a new one gets, who may open it, and what a handle of it can become, told line by
 * line. The same source runs on Windows 11, which printed token_security.expected, and against glassbone.ko, which has
 * to print the same. Names of users are written as roles, so the program's own token may be anybody's; the test gives
 * it a default list first.
 *
 * Windows: cl /O2 token_security.c, then token_security.exe > token_security.expected
 * Linux:   cc -O2 -Wall -Wextra -I../../include -o token_security token_security.c && ./token_security token_security.expected
 */
#include "../common/nt_compare.h"

#define SELF              (~0ULL)
#define THIS_THREAD       (~1ULL)
#define TOKEN_EVERYTHING  0xF01FFU
#define QUERY             0x8U
#define COPY_IT           0x2U
#define READ_SECURITY     0x20000U
#define MOST              0x2000000U
#define OWNER_GROUP_LIST  7U
#define LIST              4U
#define INFO_USER         1U
#define INFO_DEFAULT_LIST 6U
#define PRIMARY           1U
#define ACTING            2U
#define NO_PRIVILEGES     1U /* DISABLE_MAX_PRIVILEGE */
#define ALL               0x10000000U
#define READ              0x80000000U

struct list_header {
	uint8_t revision, pad;
	uint16_t size, count, pad2;
};

struct entry {
	uint8_t type, flags;
	uint16_t size;
	uint32_t rights;
	uint8_t sid[68];
};

struct descriptor {
	uint8_t revision, pad;
	uint16_t control;
	uint32_t owner, group, audit, list;
};

struct quality {
	uint32_t length, level;
	uint8_t mode, effective;
};

static const uint8_t g_everyone[] = { 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0 };
static const uint8_t g_system[] = { 1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0 };
static const uint8_t g_admins[] = { 1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2, 0, 0 };
/* An app container: S-1-15-2-1-2-3-4-5-6-7 */
static const uint8_t g_package[] = { 1, 8, 0, 0, 0, 0, 0, 15, 2, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0,
				     4, 0, 0, 0, 5, 0, 0, 0, 6, 0, 0, 0, 7, 0, 0, 0 };
static uint8_t g_user[68];

static uint32_t sid_size(const uint8_t *sid)
{
	return 8U + 4U * sid[1];
}

static const char *role(const uint8_t *sid)
{
	static const struct { const uint8_t *sid; const char *name; } known[] = {
		{ g_user, "user" }, { g_everyone, "everyone" }, { g_system, "system" }, { g_admins, "admins" }, { g_package, "package" },
	};
	size_t i;

	for (i = 0; i < sizeof(known) / sizeof(known[0]); i++)
		if (!memcmp(known[i].sid, sid, sid_size(sid)))
			return known[i].name;
	return "other";
}

/* Adds an entry that allows something, returns the size of the list. */
static uint32_t allow(void *list, uint32_t size, const uint8_t *sid, uint32_t rights)
{
	struct list_header *h = list;
	struct entry *e;

	if (!size) {
		memset(h, 0, sizeof(*h));
		h->revision = 2;
		size = sizeof(*h);
	}
	e = (struct entry *)((uint8_t *)list + size);
	e->type = 0;
	e->flags = 0;
	e->rights = rights;
	memcpy(e->sid, sid, sid_size(sid));
	e->size = (uint16_t)(8 + sid_size(sid));
	h->size = (uint16_t)(size + e->size);
	h->count++;
	return h->size;
}

static void tell_list(char *text, size_t room, const uint8_t *list)
{
	const struct list_header *h = (const struct list_header *)list;
	size_t at = sizeof(*h), used = strlen(text);
	int i;

	for (i = 0; i < h->count && used + 40 < room; i++) {
		const struct entry *e = (const struct entry *)(list + at);

		used += (size_t)snprintf(text + used, room - used, " %s:%x", role(e->sid), e->rights);
		at += e->size;
	}
}

static uint32_t granted(uint64_t handle)
{
	uint32_t basic[14] = { 0 }, n;

	CALL("NtQueryObject", handle, 0, PTR(basic), sizeof(basic), PTR(&n));
	return basic[1];
}

static void tell(const char *what, uint32_t status, uint64_t token)
{
	uint8_t raw[2048];
	struct descriptor *d = (struct descriptor *)raw;
	char text[600] = "";
	uint32_t need = 0, st;

	if (status >> 31) {
		say("%s: %08x", what, status);
		return;
	}
	st = CALL("NtQuerySecurityObject", token, OWNER_GROUP_LIST, PTR(raw), sizeof(raw), PTR(&need));
	if (st) {
		say("%s: %08x, rights %x, its security %08x", what, status, granted(token), st);
		return;
	}
	if (d->list)
		tell_list(text, sizeof(text), raw + d->list);
	say("%s: %08x, rights %x, control %x, owner %s,%s", what, status, granted(token), d->control,
	    d->owner ? role(raw + d->owner) : "none", d->list ? text : " no list");
}

static void tell_default_list(const char *what, uint64_t token)
{
	uint8_t raw[2048];
	char text[600] = "";
	uint32_t n = 0, st = CALL("NtQueryInformationToken", token, INFO_DEFAULT_LIST, PTR(raw), sizeof(raw), PTR(&n));
	uint64_t at;

	memcpy(&at, raw, sizeof(at));
	if (!st && at)
		tell_list(text, sizeof(text), (const uint8_t *)(uintptr_t)at);
	say("default list of %s: %08x%s", what, st, text);
}

static uint32_t set_default_list(uint64_t token, const void *list)
{
	uint64_t value = PTR(list);

	return CALL("NtSetInformationToken", token, INFO_DEFAULT_LIST, PTR(&value), sizeof(value));
}

/* What another handle of the token can have */
static void duplicates(const char *what, uint64_t token)
{
	static const uint32_t wanted[] = { TOKEN_EVERYTHING, QUERY, 0xF00FF, READ_SECURITY, 0x40000, 0x80, ALL, READ, MOST, 0x20008 };
	size_t i;

	for (i = 0; i < sizeof(wanted) / sizeof(wanted[0]); i++) {
		uint64_t h = 0;
		uint32_t st = CALL("NtDuplicateObject", SELF, token, SELF, PTR(&h), wanted[i], 0, 0);

		say("%s, duplicate with %x: %08x, rights %x", what, wanted[i], st, st ? 0 : granted(h));
		if (!st)
			CALL("NtClose", h);
	}
}

static void opens(const char *what)
{
	static const uint32_t wanted[] = { QUERY, 0x20, 0x60000, TOKEN_EVERYTHING, READ, MOST, 0, 0x8000, 0x4000000 };
	size_t i;

	for (i = 0; i < sizeof(wanted) / sizeof(wanted[0]); i++) {
		uint64_t h = 0;
		uint32_t st = CALL("NtOpenProcessTokenEx", SELF, wanted[i], 0, PTR(&h));

		say("%s, open with %x: %08x, rights %x", what, wanted[i], st, st ? 0 : granted(h));
		if (!st)
			CALL("NtClose", h);
	}
}

static uint32_t copy(uint64_t token, uint32_t rights, void *sd, uint32_t type, uint64_t *out)
{
	struct quality q = { .length = 12, .level = 2 };
	struct nt_object_attributes oa = { .length = sizeof(oa), .sd = PTR(sd), .qos = PTR(&q) };

	*out = 0;
	return CALL("NtDuplicateToken", token, rights, PTR(&oa), 0, type, PTR(out));
}

int main(int argc, char **argv)
{
	uint8_t usual[512], strict[512], raw[512];
	struct { struct descriptor d; uint8_t list[256]; } own = { .d = { .revision = 1, .control = 0x8004, .list = sizeof(own.d) } };
	uint64_t all = 0, weak = 0, t = 0, t2 = 0, text;
	uint32_t size, st, n;

	if (!begin_test(argc, argv)) {
		printf("cannot start\n");
		return 1;
	}
	st = CALL("NtOpenProcessTokenEx", SELF, TOKEN_EVERYTHING, 0, PTR(&all));
	say("the program's token: %08x", st);
	CALL("NtQueryInformationToken", all, INFO_USER, PTR(raw), sizeof(raw), PTR(&n));
	memcpy(&text, raw, sizeof(text));
	memcpy(g_user, (const void *)(uintptr_t)text, sid_size((const uint8_t *)(uintptr_t)text));
	size = allow(usual, 0, g_user, ALL);
	size = allow(usual, size, g_system, ALL);
	size = allow(strict, 0, g_everyone, READ);
	say("usual default list: %08x", set_default_list(all, usual));

	/* New tokens get the default list of their maker, and administrators may look at them. */
	CALL("NtOpenProcessTokenEx", SELF, QUERY | COPY_IT, 0, PTR(&weak));
	st = copy(weak, 0, NULL, PRIMARY, &t);
	tell("copy with the same rights", st, t);
	CALL("NtClose", t);
	st = copy(weak, TOKEN_EVERYTHING, NULL, PRIMARY, &t);
	tell("copy", st, t);
	tell_default_list("copy", t);
	say("strict default list for the copy: %08x", set_default_list(t, strict));
	st = copy(t, MOST, NULL, ACTING, &t2);
	tell("copy of the copy", st, t2);
	CALL("NtClose", t2);
	st = CALL("NtDuplicateObject", SELF, t, SELF, PTR(&t2), QUERY, 0, 0);
	duplicates("copy", t2);
	CALL("NtClose", t2);
	CALL("NtClose", t);

	/* A list of its own */
	allow(own.list, 0, g_everyone, QUERY);
	st = copy(weak, TOKEN_EVERYTHING, &own, PRIMARY, &t);
	tell("copy with a list", st, t);
	CALL("NtDuplicateObject", SELF, t, SELF, PTR(&t2), QUERY, 0, 0);
	duplicates("copy with a list", t2);
	CALL("NtClose", t2);
	CALL("NtClose", t);

	/* The maker's list is strict. */
	say("strict default list: %08x", set_default_list(all, strict));
	st = copy(weak, TOKEN_EVERYTHING, NULL, PRIMARY, &t);
	tell("copy", st, t);
	CALL("NtDuplicateObject", SELF, t, SELF, PTR(&t2), QUERY, 0, 0);
	duplicates("strict copy", t2);
	CALL("NtClose", t2);
	CALL("NtClose", t);
	t = 0;
	st = CALL("NtFilterToken", all, NO_PRIVILEGES, 0, 0, 0, PTR(&t));
	tell("filtered", st, t);
	CALL("NtClose", t);
	t = 0;
	{
		struct nt_object_attributes oa = { .length = sizeof(oa) };

		say("usual default list: %08x", set_default_list(all, usual));
		st = CALL("NtCreateLowBoxToken", PTR(&t), all, TOKEN_EVERYTHING, PTR(&oa), PTR(g_package), 0, 0, 0, 0);
		tell("app container", st, t);
		tell_default_list("app container", t);
		CALL("NtClose", t);
	}

	/* A thread's token */
	st = copy(all, TOKEN_EVERYTHING, &own, ACTING, &t);
	say("thread acts with a token of its own list: %08x", CALL("NtSetInformationThread", THIS_THREAD, 5, PTR(&t), sizeof(t)));
	t2 = 0;
	st = CALL("NtOpenThreadTokenEx", THIS_THREAD, TOKEN_EVERYTHING, 1, 0, PTR(&t2));
	say("open it with everything: %08x", st);
	st = CALL("NtOpenThreadTokenEx", THIS_THREAD, QUERY | READ_SECURITY, 1, 0, PTR(&t2));
	tell("open it", st, t2);
	CALL("NtClose", t2);
	st = CALL("NtOpenThreadTokenEx", THIS_THREAD, 0, 1, 0, PTR(&t2));
	say("open it with nothing: %08x", st);
	{
		uint64_t none = 0;

		CALL("NtSetInformationThread", THIS_THREAD, 5, PTR(&none), sizeof(none));
	}
	CALL("NtClose", t);

	/* The list decides who opens the token of the program, and its owner may always change it. */
	allow(own.list, 0, g_everyone, 0x20);
	say("another list for the program's token: %08x", CALL("NtSetSecurityObject", all, LIST, PTR(&own)));
	opens("program");
	tell("program", 0, all);
	return end_test("token_security");
}
