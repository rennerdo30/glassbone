// SPDX-License-Identifier: GPL-2.0-only
/*
 * NtPowerInformation: which sizes the questions of programs may have, and what cannot be different on any computer. The same
 * source runs on Windows 11 (as a user without administrator rights) and printed power_levels.expected; against glassbone.ko
 * it has to print the same. The values themselves are those of the computer.
 *
 * Windows: cl /O2 power_levels.c, then power_levels.exe > power_levels.expected
 * Linux:   cc -O2 -Wall -Wextra -I../../include -o power_levels power_levels.c && ./power_levels power_levels.expected
 */
#include "../common/nt_compare.h"

#define FILLED   0xCC
#define ROOM     4096U
#define INTERNAL 87U
#define SETTING_NAME  58U
#define SETTING_VALUE 59U

static uint8_t g_out[ROOM + 16];

static uint32_t ask(uint32_t level, const void *in, uint32_t in_size, uint32_t size)
{
	memset(g_out, FILLED, sizeof(g_out));
	return CALL("NtPowerInformation", level, PTR(in), in_size, size ? PTR(g_out) : 0, size);
}

/* How much was written */
static uint32_t written(void)
{
	uint32_t n = sizeof(g_out);

	while (n && g_out[n - 1] == FILLED)
		n--;
	return n;
}

static void question(const char *what, uint32_t level, uint32_t size)
{
	const uint32_t sizes[] = { 0, 1, size - 1, size, size + 1, size + 16 };
	uint32_t in[4] = { 0 }, st;
	size_t i;

	for (i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
		if (i > 1 && i < 3 && sizes[i] <= 1)
			continue;
		st = ask(level, 0, 0, sizes[i]);
		say("%s, room for %d more: %08x, more than that written %d", what, (int)(sizes[i] - size), st, written() > size);
	}
	say("%s with input: %08x", what, ask(level, in, sizeof(in), size));
	say("%s without a place: %08x", what, CALL("NtPowerInformation", level, 0, 0, 0, size));
}

static void inner(const char *what, uint32_t inner_level, uint32_t size)
{
	const uint32_t in[4] = { inner_level, 0, 0, 0 }, sizes[] = { 0, size, size + 4 };
	size_t i;

	for (i = 0; i < 3; i++)
		say("%s, room for %d more: %08x", what, (int)(sizes[i] - size), ask(INTERNAL, in, 8, sizes[i]));
	say("%s, half of the question: %08x", what, ask(INTERNAL, in, 4, size));
}

/* Three values, for mains, battery and a hot computer: a number that changes with the value, the size, the value */
static void setting(const char *what, const uint32_t guid[4], uint32_t size)
{
	const uint32_t total = 3 * (8 + size);
	const uint32_t *w = (const uint32_t *)g_out;
	uint32_t more[5] = { guid[0], guid[1], guid[2], guid[3], 0 }, st;
	uint64_t name = 0, again = 0;

	st = ask(SETTING_VALUE, guid, 16, 4 + total);
	say("%s: %08x, sizes %d", what, st,
	    !(st >> 31) && w[0] == total && w[2] == size && w[4 + size / 4] == size && w[6 + size / 2] == size);
	say("%s, one byte less: %08x", what, ask(SETTING_VALUE, guid, 16, 3 + total));
	say("%s, more room: %08x, more than that written %d", what, ask(SETTING_VALUE, guid, 16, 100 + total), written() > 4 + total);
	say("%s, a question that is too long: %08x", what, ask(SETTING_VALUE, more, 20, 4 + total));
	st = CALL("NtPowerInformation", SETTING_NAME, PTR(more), 20, PTR(&name), 8);
	CALL("NtPowerInformation", SETTING_NAME, PTR(more), 20, PTR(&again), 8);
	say("%s, a name to watch: %08x, there %d, the same again %d", what, st, name != 0, name == again);
}

static void settings(void)
{
	static const uint32_t display[4] = { 0x6fe69556, 0x47a0704a, 0x8dc2248f, 0x47da6f93 };
	static const uint32_t source[4] = { 0x5d3e9a59, 0x4b00e9d5, 0x34ffbda6, 0x486551ff };
	static const uint32_t display_idle[4] = { 0x3c0bc021, 0x4e07c8a8, 0x146b73a9, 0x7e2bcbcb };
	static const uint32_t personality[4] = { 0x245d8541, 0x44223943, 0xa71325b0, 0xb779f684 };
	static const uint32_t nothing[4] = { 0x12345678, 0x43211234, 0x04030201, 0x08070605 };

	setting("display", display, 4);
	setting("source of power", source, 4);
	setting("time until the display goes off", display_idle, 4);
	setting("personality", personality, 16);
	setting("no setting", nothing, 4);
	say("no setting at all: %08x", ask(SETTING_VALUE, 0, 0, 40));
	say("no place for the value: %08x", ask(SETTING_VALUE, display, 16, 0));
}

int main(int argc, char **argv)
{
	uint32_t st;

	if (!begin_test(argc, argv)) {
		printf("cannot start\n");
		return 1;
	}
	question("capabilities", 4, 76);
	question("battery", 5, 32);
	question("system", 12, 16);
	question("last wake", 14, 8);
	question("last sleep", 15, 8);
	question("execution state", 16, 4);
	question("video state", 29, 4);
	question("fast start", 65, 1);
	question("standby with a network", 66, 1);
	question("role", 75, 4);
	question("precise battery", 83, 32);
	inner("low power idle", 1, 8);
	inner("absence prediction", 4, 1);
	inner("dirty transition", 7, 1);
	say("no such level: %08x", ask(0x7fffffff, 0, 0, 4));
	say("no question at all: %08x", ask(INTERNAL, 0, 0, 4));

	/* What is the same everywhere */
	st = ask(5, 0, 0, 32);
	say("battery: %08x booleans %d, not charging and discharging %d", st, g_out[0] < 2 && g_out[1] < 2 && g_out[2] < 2 && g_out[3] < 2,
	    !(g_out[2] && g_out[3]));
	say("one processor of many: %08x", ask(11, 0, 0, 24));
	st = ask(11, 0, 0, ROOM);
	say("all processors: %08x, number %u, speeds in order %d", st, *(uint32_t *)g_out,
	    ((uint32_t *)g_out)[2] <= ((uint32_t *)g_out)[1] && ((uint32_t *)g_out)[1] < 20000 && ((uint32_t *)g_out)[2] > 0);
	{
		static uint8_t all[ROOM];
		uint16_t group[2] = { 0, 0 };
		uint32_t bytes = 0;

		memcpy(all, g_out, ROOM);
		st = ask(46, group, 2, ROOM);
		for (bytes = 0; bytes < 24 && all[bytes] == g_out[bytes]; bytes++)
			;
		say("the processors of group 0: %08x, the first as before %d", st, bytes == 24 || bytes / 4 == 2); /* the speed changes */
		say("no group: %08x, half a number: %08x, more than a number: %08x", ask(46, 0, 0, ROOM), ask(46, group, 1, ROOM), ask(46, group, 4, ROOM));
		say("one processor of many: %08x, no room: %08x", ask(46, group, 2, 24), ask(46, group, 2, 0));
		group[0] = 1;
		say("group 1: %08x, a group for all processors: %08x", ask(46, group, 2, ROOM), ask(11, group, 2, ROOM));
	}
	settings();
	return end_test("power_levels");
}
