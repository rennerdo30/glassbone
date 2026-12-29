// SPDX-License-Identifier: GPL-2.0-only
/*
 * The switches of Windows' features, as ntdll.dll gets them for every program: sections with tables, and single questions. Windows 11
 * prints the expected file; which switches there are is another matter on each installation, so the tables are only compared with the
 * answers to single questions. Changes are only tried here, not on Windows.
 */
#include "../common/nt_compare.h"

typedef uint32_t u32;
#include "../../kernel/nt_feature_rules.h"

#define ONE      210U
#define SECTIONS 211U
#define USAGE    212U
#define TABLES   4U
#define BOOT     0U
#define RUNTIME  1U
#define MYSELF   ((uint64_t)-1)
#define MAP_READ 4U
#define NOT_FOUND 0xC0000225U
#define GUARD    0x77U

struct sections {
	uint64_t stamp;
	struct { uint64_t stamp, section, bytes; } of[TABLES];
};
struct one {
	uint64_t stamp;
	uint32_t id, flags, payload, pad;
};

static uint32_t ask(uint32_t what, const void *in, uint32_t in_bytes, void *out, uint32_t room, uint32_t *needed)
{
	*needed = GUARD;
	return CALL("NtQuerySystemInformationEx", what, PTR(in), in_bytes, PTR(out), room, PTR(needed));
}

static uint32_t ask_one(uint32_t state, uint32_t id, struct one *out)
{
	const uint32_t in[2] = { state, id };
	uint32_t needed;

	memset(out, 0, sizeof(*out));
	return ask(ONE, in, sizeof(in), out, sizeof(*out), &needed);
}

static const uint32_t *look_at(uint64_t section, uint32_t protect, uint32_t *status)
{
	uint64_t base = 0, bytes = 0;

	*status = CALL("NtMapViewOfSection", section, MYSELF, PTR(&base), 0, 0, 0, PTR(&bytes), 2, 0, protect);
	return (const uint32_t *)(uintptr_t)base;
}

static void sizes(void)
{
	static const uint32_t ins[] = { 0, 4, 8, 12, 24, 32, 40 }, rooms[] = { 0, 20, 24, 32, 80, 104, 112 };
	static uint64_t in[8], out[16];
	uint32_t i, k, needed, st;

	for (i = 0; i < 7; i++)
		for (k = 0; k < 7; k++) {
			st = ask(ONE, in, ins[i], out, rooms[k], &needed);
			say("one: %u bytes in, %u out: %x, told %x", ins[i], rooms[k], st, needed);
			st = ask(SECTIONS, in, ins[i], out, rooms[k], &needed);
			say("sections: %u bytes in, %u out: %x, told %x", ins[i], rooms[k], st, needed);
			if (!st)
				for (st = 0; st < TABLES; st++)
					CALL("NtClose", ((struct sections *)out)->of[st].section);
			st = ask(USAGE, in, ins[i], out, rooms[k], &needed);
			say("usage: %u bytes in, %u out: %x, told %x", ins[i], rooms[k], st, needed);
		}
	for (i = ONE; i <= USAGE; i++) {
		needed = GUARD;
		st = CALL("NtQuerySystemInformation", i, PTR(out), sizeof(out), PTR(&needed));
		say("%u without a question: %x, told %x", i, st, needed);
	}
	st = ask_one(2, 1, (struct one *)out);
	say("a third state: %x", st);
	st = ask_one(RUNTIME, 1, (struct one *)out);
	say("a feature that does not exist: %x, id %u, flags %x, stamp %d", st, (uint32_t)out[1], (uint32_t)(out[1] >> 32), out[0] != 0);
}

/* What the tables say about a feature */
static uint32_t from_tables(const uint32_t *own, const uint32_t *usage, const uint32_t *groups, uint32_t state, uint32_t id, uint32_t *flags)
{
	const uint32_t *row = groups + 6;
	uint32_t i, found = 0;

	*flags = 0;
	for (i = 0; i < groups[0] && row[4 * i] < id; i++)
		;
	if (i < groups[0] && row[4 * i] == id) {
		const uint32_t its = row[4 * i + 2 + state];

		found = OUT_IS_THERE(its);
		*flags = found ? OUT_PRIORITY(its) | OUT_STATE(its) << 4 | (OUT_EXPERIMENT(its) ? FLAG_EXPERIMENT : 0) : 0;
		if (!found || OUT_FROM(its) != i)
			goto usage;
	}
	for (i = 0; i < own[0]; i++)
		if (own[1 + 4 * i] == id) {
			*flags = own[2 + 4 * i];
			found = 1;
			break;
		}
usage:
	for (i = 0; i < usage[0]; i++)
		if (usage[1 + 4 * i] == id && feature_tells_subscription(*flags)) {
			*flags |= FLAG_SUBSCRIPTION | FLAG_EXPERIMENT;
			return 1;
		}
	return found;
}

static void tables(void)
{
	static const char *const names[TABLES] = { "boot", "runtime", "usage", "groups" };
	const uint32_t *t[TABLES];
	uint64_t before[TABLES] = { 0 };
	struct sections s = { 0 }, again = { 0 };
	uint32_t i, k, needed, st, wrong = 0, sorted, flags, step;

	st = ask(SECTIONS, before, sizeof(before), &s, sizeof(s), &needed);
	say("all tables: %x", st);
	for (i = 0; i < TABLES; i++) {
		struct { uint32_t attributes, access, handles, pointers, rest[10]; } object = { 0 };

		CALL("NtQueryObject", s.of[i].section, 0, PTR(&object), sizeof(object), 0);
		t[i] = look_at(s.of[i].section, 4 /* PAGE_READWRITE */, &st);
		say("%s: access %x, attributes %x, for writing %x", names[i], object.access, object.attributes, st);
		t[i] = look_at(s.of[i].section, 2 /* PAGE_READONLY */, &st);
		say("%s: for reading %x", names[i], st);
		if (!t[i])
			return;
		sorted = 1;
		for (k = 1; k < t[i][0] && i < 3; k++)
			sorted &= t[i][1 + 4 * k] >= t[i][1 + 4 * (k - 1)];
		say("%s: sorted %u, all of it there %u", names[i], sorted, i == 3 || s.of[i].bytes >= 4 + 16ULL * t[i][0]);
		before[i] = s.of[i].stamp;
	}
	/* Enough of them, and not one after the other */
	for (i = BOOT; i <= RUNTIME; i++) {
		step = t[i][0] / 500 + 1;
		for (k = 0; k < t[i][0]; k += step) {
			struct one o;

			st = ask_one(i, t[i][1 + 4 * k], &o);
			if (from_tables(t[i], t[2], t[3], i, t[i][1 + 4 * k], &flags) != !st || flags != o.flags)
				wrong++;
		}
		step = t[3][0] / 500 + 1;
		for (k = 0; k < t[3][0]; k += step) {
			struct one o;

			st = ask_one(i, t[3][6 + 4 * k], &o);
			if (from_tables(t[i], t[2], t[3], i, t[3][6 + 4 * k], &flags) != !st || flags != o.flags)
				wrong++;
		}
	}
	say("answers that are not what the tables say: %u", wrong);
	st = ask(SECTIONS, before, sizeof(before), &again, sizeof(again), &needed);
	say("a second time: %x, the same stamp %u", st, again.stamp == s.stamp);
	for (i = 0; i < TABLES; i++)
		say("%s: stamp %u, section %u, bytes %u", names[i], (uint32_t)again.of[i].stamp, (uint32_t)again.of[i].section, (uint32_t)again.of[i].bytes);
	before[RUNTIME] = 0;
	st = ask(SECTIONS, before, sizeof(before), &again, sizeof(again), &needed);
	say("only one of them: %x: %u %u %u %u", st, again.of[0].section != 0, again.of[1].section != 0, again.of[2].section != 0, again.of[3].section != 0);
}

static int g_failures;

#ifndef _WIN32
#define A_FEATURE 987654321U
#define USER_PRIORITY 8U

struct change {
	uint32_t kind, pad;
	uint64_t stamp;
	uint32_t state, count;
	struct { uint32_t id, priority, state, options, variant, payload_kind, payload, operation; } of[1];
};
struct subscribe {
	uint32_t count, remove, id;
	uint16_t kind, options;
	uint32_t target[2];
};

static void check(int ok, const char *what)
{
	if (!ok) {
		printf("FAIL %s\n", what);
		g_failures++;
	}
}

static uint32_t set(uint32_t priority, uint32_t state, uint64_t stamp, uint32_t which, uint32_t operation)
{
	struct change c = { .stamp = stamp, .state = which, .count = 1, .of = { { A_FEATURE, priority, state, 0, 5, 1, 0x1234, operation } } };

	return CALL("NtSetSystemInformation", ONE, PTR(&c), sizeof(c));
}

static uint64_t stamp_now(void)
{
	struct one o;

	ask_one(RUNTIME, A_FEATURE, &o);
	return o.stamp;
}

static void changes(void)
{
	struct subscribe s = { 1, 0, A_FEATURE, 3, 0, { 1, 2 } };
	uint64_t before[TABLES], stamp = stamp_now();
	struct sections now = { 0 };
	uint32_t needed, i;
	struct one o;

	for (i = 0; i < TABLES; i++)
		before[i] = stamp;
	check(set(USER_PRIORITY, ON, 0, RUNTIME, 3) == 0 && stamp_now() == stamp + 1, "a switch is set, the stamp goes on");
	check(!ask_one(RUNTIME, A_FEATURE, &o) && o.flags == 0x4528 && o.payload == 0x1234, "it is on, with its variant");
	check(ask_one(BOOT, A_FEATURE, &o) == NOT_FOUND, "but not in the state of the start");
	check(!ask(SECTIONS, before, sizeof(before), &now, sizeof(now), &needed) && !now.of[0].section && now.of[1].section && !now.of[2].section &&
	      now.of[3].section, "two tables are new");
	for (i = 0; i < TABLES; i++)
		if (now.of[i].section)
			CALL("NtClose", now.of[i].section);
	check(set(12, OFF, stamp + 1, RUNTIME, 1) == 0 && !ask_one(RUNTIME, A_FEATURE, &o) && o.flags == 0x1c, "a higher priority counts");
	check(set(12, OFF, stamp + 1, RUNTIME, 4) == 0xC0000001U, "who knows an old state changes nothing");
	check(set(12, OFF, 0, RUNTIME, 4) == 0 && !ask_one(RUNTIME, A_FEATURE, &o) && o.flags == 0x4528, "without it the other one counts again");
	for (i = 0; i < 16; i++)
		if (i == 0 || i == 1 || i == 3 || i == 9 || i == 15)
			check(set(i, ON, 0, RUNTIME, 1) == 0xC000000DU, "the image's own priorities stay as they are");
	check(set(USER_PRIORITY, ON, 0, BOOT, 1) == 0xC000000DU && set(16, ON, 0, RUNTIME, 1) == 0xC000000DU, "no such state, no such priority");
	check(set(USER_PRIORITY, ON, 0, RUNTIME, 4) == 0 && ask_one(RUNTIME, A_FEATURE, &o) == NOT_FOUND, "and it is gone");
	check(CALL("NtSetSystemInformation", USAGE, PTR(&s), sizeof(s)) == 0 && !ask_one(BOOT, A_FEATURE, &o) && o.flags == 0xc0,
	      "somebody wants to hear that it is used");
	s.remove = 1;
	check(CALL("NtSetSystemInformation", USAGE, PTR(&s), sizeof(s)) == 0 && ask_one(BOOT, A_FEATURE, &o) == NOT_FOUND, "and not any more");
}
#endif

int main(int argc, char **argv)
{
	if (!begin_test(argc, argv)) {
		perror("feature_switches");
		return 2;
	}
	sizes();
	tables();
#ifndef _WIN32
	changes();
#endif
	return end_test("feature_switches") || g_failures;
}
