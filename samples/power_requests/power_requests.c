// SPDX-License-Identifier: GPL-2.0-only
/*
 * Power requests: a program makes one with a reason and says with it that the computer or the display has to stay on (PowerCreateRequest,
 * PowerSetRequest). Told line by line; the same source runs on Windows 11, which printed power_requests.expected, and against
 * glassbone.ko.
 *
 * Windows: cl /O2 power_requests.c, then power_requests.exe > power_requests.expected
 * Linux:   cc -O2 -Wall -Wextra -I../../include -o power_requests power_requests.c && ./power_requests power_requests.expected
 */
#include "../common/nt_compare.h"

#define REQUEST_CREATE 43U
#define REQUEST_ACTION 44U
#define REQUEST_LIST   45U

#define SIMPLE        1U
#define DETAILED      2U
#define NOT_SPECIFIED 0x80000000U
#define DISPLAY       0U
#define SYSTEM        1U

/* COUNTED_REASON_CONTEXT; a simple reason has only the first text */
struct reason {
	uint32_t       version, flags;
	struct nt_text text;
	uint16_t       id;
	uint32_t       count;
	uint64_t       texts;
};

struct action {
	uint64_t request;
	uint32_t type;
	uint8_t  set, unused[3];
	uint64_t process;
};

static uint16_t g_text[] = { 't', 'e', 's', 't', 0 };

static struct reason because(uint32_t version, uint32_t flags)
{
	return (struct reason){ .version = version, .flags = flags, .text = { 8, 10, .text = PTR(g_text) } };
}

static uint32_t make(uint64_t *h, const struct reason *r, uint32_t bytes, uint32_t room)
{
	h[0] = h[1] = 0;
	return CALL("NtPowerInformation", REQUEST_CREATE, PTR(r), bytes, PTR(h), room);
}

static void try_make(const char *what, const struct reason *r, uint32_t bytes, uint32_t room)
{
	uint64_t h[2];
	const uint32_t st = make(h, r, bytes, room);

	say("%s, %u bytes, room %u: %08x, handle %d", what, bytes, room, st, h[0] != 0);
	if (h[0])
		CALL("NtClose", h[0]);
}

static uint32_t act(uint64_t h, uint32_t type, uint8_t set, uint32_t bytes)
{
	const struct action a = { .request = h, .type = type, .set = set };

	return CALL("NtPowerInformation", REQUEST_ACTION, PTR(&a), bytes, 0, 0);
}

static void about(uint64_t h)
{
	uint32_t basic[14] = { 0 }, needed = 0, i;
	uint8_t type[200] = { 0 };
	char name[40] = "";

	CALL("NtQueryObject", h, 0, PTR(basic), sizeof(basic), PTR(&needed));
	CALL("NtQueryObject", h, 2, PTR(type), sizeof(type), PTR(&needed));
	for (i = 0; i + 1 < sizeof(name) && i * 2 < *(uint16_t *)type; i++)
		name[i] = ((char *)(uintptr_t)*(uint64_t *)(type + 8))[i * 2];
	say("its type is %s, attributes %x, rights %x", name, basic[0], basic[1]);
}

int main(int argc, char **argv)
{
	struct reason simple = because(0, SIMPLE), other;
	struct nt_text many[2] = { { 8, 10, .text = PTR(g_text) }, { 4, 6, .text = PTR(g_text) } };
	uint64_t h[2], event = 0;
	uint32_t i;

	if (!begin_test(argc, argv))
		return 1;

	for (i = 0; i <= 48; i += 8)
		try_make("a simple reason", &simple, i, 8);
	try_make("a simple reason", &simple, sizeof(simple), 0);
	try_make("a simple reason", &simple, sizeof(simple), 4);
	try_make("a simple reason", &simple, sizeof(simple), 16);
	try_make("no reason", NULL, sizeof(simple), 8);
	try_make("no reason", NULL, 0, 8);
	for (i = 0; i < 5; i++) {
		other = because(0, i);
		if (i == DETAILED) {
			other.id = 5;
			other.count = 2;
			other.texts = PTR(many);
		}
		say("flags %x:", i);
		try_make("  a reason", &other, sizeof(other), 8);
	}
	other = because(0, DETAILED);
	try_make("a detailed reason without texts", &other, sizeof(other), 8);
	other.count = 2;
	try_make("a detailed reason with texts at 0", &other, sizeof(other), 8);
	other = because(0, NOT_SPECIFIED);
	try_make("a reason that is not told", &other, sizeof(other), 8);
	other = because(1, SIMPLE);
	try_make("version 1", &other, sizeof(other), 8);
	other = because(0, SIMPLE);
	other.text = (struct nt_text){ 0 };
	try_make("an empty text", &other, sizeof(other), 8);
	other.text = (struct nt_text){ 7, 10, .text = PTR(g_text) };
	try_make("a text of 7 bytes", &other, sizeof(other), 8);
	other.text = (struct nt_text){ 8, 10, .text = 0x10 };
	try_make("a text at a bad place", &other, sizeof(other), 8);
	say("a reason at a bad place: %08x", CALL("NtPowerInformation", REQUEST_CREATE, 0x10, sizeof(simple), PTR(h), 8));
	say("room at a bad place: %08x", CALL("NtPowerInformation", REQUEST_CREATE, PTR(&simple), sizeof(simple), 0x10, 8));

	say("made: %08x", make(h, &simple, sizeof(simple), 8));
	about(h[0]);
	for (i = 0; i < 9; i++) {
		static const struct { const char *what; uint8_t set; } steps[] = {
			{ "taken back before it is set", 0 }, { "set", 1 }, { "set again", 1 },
			{ "taken back", 0 }, { "taken back again", 0 }, { "taken back once more", 0 },
		};
		uint32_t k;

		say("type %u:", i);
		for (k = 0; k < sizeof(steps) / sizeof(steps[0]); k++)
			say("  %s: %08x", steps[k].what, act(h[0], i, steps[k].set, sizeof(struct action)));
	}
	for (i = 0; i <= 32; i += 8)
		say("an action of %u bytes: %08x", i, act(h[0], SYSTEM, 1, i));
	say("an action at a bad place: %08x", CALL("NtPowerInformation", REQUEST_ACTION, 0x10, sizeof(struct action), 0, 0));
	CALL("NtCreateEvent", PTR(&event), 0x1F0003, 0, 0, 0);
	say("with an event: %08x", act(event, SYSTEM, 1, sizeof(struct action)));
	say("without a request: %08x", act(0, SYSTEM, 1, sizeof(struct action)));
	say("closed while it is set: %08x", CALL("NtClose", h[0]));
	say("after it: %08x", act(h[0], SYSTEM, 0, sizeof(struct action)));
	CALL("NtClose", event);
	return end_test("power_requests");
}
