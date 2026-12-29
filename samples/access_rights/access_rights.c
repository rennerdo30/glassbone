// SPDX-License-Identifier: GPL-2.0-only
/*
 * Who may do what with an object: programs with less integrity than the object, programs whose token has a second list of SIDs that has
 * to agree, and apps in a container. Only the tokens that are asked about are like that, the test itself is not. Windows 11 prints the
 * expected file (as a user without administrator rights).
 */
#include "../common/nt_compare.h"

#define MYSELF          ((uint64_t)-1)
#define ALL_OF_A_TOKEN  0xF01FFU
#define MAY_READ        1U
#define MAY_WRITE       2U
#define EVERYTHING      0xF0007U
#define NO_GENERIC_RIGHT 8U /* one that reading, writing and executing do not include */
#define AS_MUCH_AS_IT_GETS 0x02000000U
#define TOKEN_INTEGRITY 25U
#define ONLY_FOR_WRITING 8U
#define AS_IT_IS        0xFFFFFFFFU
#define NO_WRITE_UP     1U
#define NO_READ_UP      2U
#define NO_EXECUTE_UP   4U

struct quality {
	uint32_t length, level;
	uint8_t mode, effective, pad[2];
};
struct capability {
	uint64_t sid;
	uint32_t attributes, pad;
};
struct id {
	uint8_t bytes[68];
	uint32_t length;
};

static struct id sid(uint8_t authority, uint32_t count, const uint32_t *parts)
{
	struct id s = { .bytes = { 1, (uint8_t)count, 0, 0, 0, 0, 0, authority } };

	memcpy(s.bytes + 8, parts, count * sizeof(*parts));
	s.length = 8 + 4 * count;
	return s;
}
#define SID(authority, ...) sid(authority, sizeof((uint32_t[]){ __VA_ARGS__ }) / 4, (uint32_t[]){ __VA_ARGS__ })

static struct id g_everyone, g_app, g_other_app, g_all_apps, g_held, g_named, g_missing, g_restricting;

/* A descriptor in one piece: owner and group are the user's group "everyone" */
struct descriptor {
	uint8_t bytes[1024];
	uint32_t used, list, entries;
};

static void put(struct descriptor *d, const void *what, uint32_t length)
{
	memcpy(d->bytes + d->used, what, length);
	d->used += length;
}

static void point(struct descriptor *d, uint32_t field)
{
	memcpy(d->bytes + field, &d->used, 4);
}

static void begin(struct descriptor *d)
{
	memset(d, 0, sizeof(*d));
	d->bytes[0] = 1;
	d->bytes[3] = 0x80; /* in one piece */
	d->used = 20;
	point(d, 4);
	put(d, g_everyone.bytes, g_everyone.length);
	point(d, 8);
	put(d, g_everyone.bytes, g_everyone.length);
}

static void entry(struct descriptor *d, uint8_t kind, uint32_t mask, const struct id *who)
{
	const uint8_t head[4] = { kind, 0, (uint8_t)(8 + who->length), 0 };
	uint16_t size, count;

	put(d, head, 4);
	put(d, &mask, 4);
	put(d, who->bytes, who->length);
	d->entries++;
	size = (uint16_t)(d->used - d->list);
	count = (uint16_t)d->entries;
	memcpy(d->bytes + d->list + 2, &size, 2);
	memcpy(d->bytes + d->list + 4, &count, 2);
}

static void list(struct descriptor *d, uint32_t field, uint8_t present)
{
	const uint8_t empty[8] = { 2, 0, 8 };

	d->bytes[2] |= present;
	point(d, field);
	d->list = d->used;
	d->entries = 0;
	put(d, empty, sizeof(empty));
}

static void label(struct descriptor *d, uint32_t level, uint32_t policy)
{
	const struct id who = SID(16, level);

	list(d, 12, 0x10);
	entry(d, 0x11, policy, &who);
}

/* Whether the token of an app has @who among its groups, and which privileges are left */
static void look_into(uint64_t token, const struct id *who)
{
	static uint64_t room[4096];
	const uint8_t *data = (const uint8_t *)room;
	uint32_t needed = 0, count, i, found = 0, st;

	st = CALL("NtQueryInformationToken", token, 2 /* groups */, PTR(room), sizeof(room), PTR(&needed));
	memcpy(&count, data, 4);
	for (i = 0; !st && i < count; i++) {
		uint64_t at;

		memcpy(&at, data + 8 + 16 * i, 8);
		found += !memcmp((const void *)(uintptr_t)at, who->bytes, who->length);
	}
	say("all apps among the groups of an app: %08x, %u", st, found);
	st = CALL("NtQueryInformationToken", token, 3 /* privileges */, PTR(room), sizeof(room), PTR(&needed));
	memcpy(&count, data, 4);
	say("privileges of an app: %08x, %u", st, count);
	for (i = 0; !st && i < count && i < 8; i++)
		say("  %u", *(const uint32_t *)(data + 4 + 12 * i));
}

static uint64_t app_token(void)
{
	struct quality quality = { .length = sizeof(quality), .level = 2 };
	struct nt_object_attributes oa = { .length = sizeof(oa), .qos = PTR(&quality) };
	struct capability held[2] = { { PTR(g_held.bytes), 4, 0 }, { PTR(g_named.bytes), 4, 0 } };
	uint64_t own = 0, app = 0, copy = 0;
	uint32_t st = CALL("NtOpenProcessTokenEx", MYSELF, 0xA /* copy, ask */, 0, PTR(&own));

	if (!st)
		st = CALL("NtCreateLowBoxToken", PTR(&app), own, ALL_OF_A_TOKEN, 0, PTR(g_app.bytes), 2, PTR(held), 0, 0);
	if (!st)
		st = CALL("NtDuplicateToken", app, ALL_OF_A_TOKEN, PTR(&oa), 0, 2, PTR(&copy));
	CALL("NtClose", own);
	CALL("NtClose", app);
	say("a token of an app: %08x", st);
	return copy;
}

/* The user's own token with another level, or AS_IT_IS; and with a second list: @restricting is on it */
static uint64_t lesser_token(const char *what, uint32_t level, const struct id *restricting, uint32_t flags)
{
	struct quality quality = { .length = sizeof(quality), .level = 2 };
	struct nt_object_attributes oa = { .length = sizeof(oa), .qos = PTR(&quality) };
	const struct id label = SID(16, level);
	struct capability entry = { PTR(label.bytes), 0x20, 0 };
	struct {
		uint32_t count, pad;
		struct capability one;
	} list = { 1, 0, { PTR(restricting ? restricting->bytes : 0), 0, 0 } };
	uint64_t own = 0, made = 0, copy = 0;
	uint32_t st = CALL("NtOpenProcessTokenEx", MYSELF, 0x8A /* copy, ask, change */, 0, PTR(&own));

	if (!st)
		st = CALL("NtFilterToken", own, flags, 0, 0, restricting ? PTR(&list) : 0, PTR(&made));
	if (!st)
		st = CALL("NtDuplicateToken", made, ALL_OF_A_TOKEN, PTR(&oa), 0, 2, PTR(&copy));
	if (!st && level != AS_IT_IS)
		st = CALL("NtSetInformationToken", copy, TOKEN_INTEGRITY, PTR(&entry), sizeof(entry) + label.length);
	CALL("NtClose", own);
	CALL("NtClose", made);
	say("%s: %08x", what, st);
	return copy;
}

static void ask(const char *what, struct descriptor *d, uint64_t token)
{
	static const uint32_t wanted[5] = { MAY_READ, MAY_WRITE, MAY_READ | MAY_WRITE, AS_MUCH_AS_IT_GETS, 0 };
	static const uint32_t mapping[4] = { 0x20001, 0x20002, 0x20004, EVERYTHING };
	char line[128] = "";
	int i;

	for (i = 0; i < 5; i++) {
		uint8_t privileges[256] = { 0 };
		uint32_t room = sizeof(privileges), granted = 0, status = 0, st;

		st = CALL("NtAccessCheck", PTR(d->bytes), token, wanted[i], PTR(mapping), PTR(privileges), PTR(&room), PTR(&granted), PTR(&status));
		if (st)
			snprintf(line + strlen(line), sizeof(line) - strlen(line), " %08x", st);
		else if (status)
			snprintf(line + strlen(line), sizeof(line) - strlen(line), " no%s", status == 0xC0000022U ? "" : "?");
		else
			snprintf(line + strlen(line), sizeof(line) - strlen(line), " %x", granted);
	}
	say("%s:%s", what, line);
}

struct rights {
	const char *name;
	const struct id *who[2];
	uint32_t mask[2];
};

static void lists(const char *what, uint64_t token, uint32_t level, uint32_t policy, const struct rights *rights, size_t count)
{
	struct descriptor d;
	char text[96];
	size_t i;
	int k;

	for (i = 0; i < count; i++) {
		begin(&d);
		if (level)
			label(&d, level, policy);
		list(&d, 16, 4);
		for (k = 0; k < 2; k++)
			if (rights[i].who[k])
				entry(&d, 0, rights[i].mask[k], rights[i].who[k]);
		snprintf(text, sizeof(text), "%s, %s", what, rights[i].name);
		ask(text, &d, token);
	}
	begin(&d);
	if (level)
		label(&d, level, policy);
	snprintf(text, sizeof(text), "%s, no list", what);
	ask(text, &d, token);
}

static void all_labels(uint64_t token, const struct rights *rights, size_t count)
{
	static const struct {
		const char *name;
		uint32_t level, policy;
	} labels[] = {
		{ "no label", 0, 0 },
		{ "low", 0x1000, NO_WRITE_UP },
		{ "medium", 0x2000, NO_WRITE_UP },
		{ "medium, not to be read", 0x2000, NO_WRITE_UP | NO_READ_UP },
		{ "medium, only not to be read", 0x2000, NO_READ_UP },
		{ "medium, not to be executed", 0x2000, NO_EXECUTE_UP },
		{ "medium, nothing of that", 0x2000, NO_WRITE_UP | NO_READ_UP | NO_EXECUTE_UP },
		{ "medium, nothing said", 0x2000, 0 },
		{ "high", 0x3000, NO_WRITE_UP },
	};
	size_t i;

	for (i = 0; i < sizeof(labels) / sizeof(labels[0]); i++)
		lists(labels[i].name, token, labels[i].level, labels[i].policy, rights, count);
	CALL("NtClose", token);
}

int main(void)
{
	static const struct rights for_apps[] = {
		{ "the user alone", { &g_everyone }, { EVERYTHING } },
		{ "the app alone", { &g_app }, { EVERYTHING } },
		{ "user and app", { &g_everyone, &g_app }, { EVERYTHING, EVERYTHING } },
		{ "user and a capability", { &g_everyone, &g_held }, { EVERYTHING, EVERYTHING } },
		{ "user and a named capability", { &g_everyone, &g_named }, { EVERYTHING, EVERYTHING } },
		{ "user and a capability it does not have", { &g_everyone, &g_missing }, { EVERYTHING, EVERYTHING } },
		{ "user and all apps", { &g_everyone, &g_all_apps }, { EVERYTHING, EVERYTHING } },
		{ "all apps alone", { &g_all_apps }, { EVERYTHING } },
		{ "user and another app", { &g_everyone, &g_other_app }, { EVERYTHING, EVERYTHING } },
		{ "the user reads, the app all", { &g_everyone, &g_app }, { 0x20001, EVERYTHING } },
		{ "the user all, the app reads", { &g_everyone, &g_app }, { EVERYTHING, 0x20001 } },
	};
	static const struct rights for_users[] = {
		{ "everybody all", { &g_everyone }, { EVERYTHING | NO_GENERIC_RIGHT } },
		{ "everybody reads", { &g_everyone }, { 0x20001 } },
		{ "the restricting one alone", { &g_restricting }, { EVERYTHING } },
		{ "both", { &g_everyone, &g_restricting }, { EVERYTHING, EVERYTHING } },
		{ "both, the restricting one reads", { &g_everyone, &g_restricting }, { EVERYTHING, 0x20001 } },
	};
	struct descriptor d;
	uint64_t token;

	if (!start())
		return 1;
	g_everyone = SID(1, 0);
	g_app = SID(15, 2, 11, 12, 13, 14, 15, 16, 17);
	g_other_app = SID(15, 2, 21, 22, 23, 24, 25, 26, 27);
	g_all_apps = SID(15, 2, 1);
	g_held = SID(15, 3, 1);
	g_named = SID(15, 3, 1024, 1, 2, 3, 4, 5, 6, 7, 8);
	g_restricting = SID(5, 12);
	g_missing = SID(15, 3, 1024, 8, 7, 6, 5, 4, 3, 2, 1);

	token = app_token();
	look_into(token, &g_all_apps);
	/* What is forbidden to the app itself does not count. */
	begin(&d);
	list(&d, 16, 4);
	entry(&d, 1, MAY_WRITE, &g_app);
	entry(&d, 0, EVERYTHING, &g_everyone);
	entry(&d, 0, EVERYTHING, &g_all_apps);
	ask("forbidden to the app", &d, token);
	begin(&d);
	list(&d, 16, 4);
	entry(&d, 1, MAY_WRITE, &g_everyone);
	entry(&d, 0, EVERYTHING, &g_everyone);
	entry(&d, 0, EVERYTHING, &g_all_apps);
	ask("forbidden to the user", &d, token);
	all_labels(token, for_apps, sizeof(for_apps) / sizeof(for_apps[0]));
	all_labels(lesser_token("a token with medium integrity", 0x2000, NULL, 0), for_users, 2);
	all_labels(lesser_token("a token with low integrity", 0x1000, NULL, 0), for_users, 2);
	all_labels(lesser_token("a token that is not trusted", 0x0, NULL, 0), for_users, 2);
	lists("restricted", lesser_token("a restricted token", AS_IT_IS, &g_restricting, 0), 0, 0, for_users, 5);
	lists("restricted for writing", lesser_token("a token restricted for writing", AS_IT_IS, &g_restricting, ONLY_FOR_WRITING), 0, 0, for_users, 5);
	return 0;
}
