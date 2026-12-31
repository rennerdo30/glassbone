// SPDX-License-Identifier: GPL-2.0-only
/*
 * Devices that are plugged in and pulled out, with bus.sys: what is connected to a device goes before it, a device that somebody
 * has open is removed when it is closed, programs no longer find it from the moment it is pulled out, and the next one can have
 * its name. No name is twice in the tree of devices: programs that walk through it would never come to its end.
 *
 * Build: make, load bus.sys with gbctl, then
 *        cc -O2 -Wall -Wextra -I../../include -o driver_devices driver_devices.c && ./driver_devices
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include "bus.h"
#include "glassbone_uapi.h"

#define PTR(p)          ((uint64_t)(uintptr_t)(p))
#define CALL(name, ...) call(name, (uint64_t[11]){ __VA_ARGS__ })

#define SYNC_NONALERT   0x20U
#define GENERIC_READ_   0x80100000U
#define STEP_US         1000
#define STEPS           3000 /* how long to wait for something that has to happen, in milliseconds */
#define QUIET_STEPS     200  /* and for something that must not */
#define MOST_DEVICES    2000
#define NAME_CHARS      200
#define ROOT            "HTREE\\ROOT\\0"
#define CHILD_ID        "GBTEST\\CHILD\\"

#define GET_RELATED     0x00470823U /* of \Device\DeviceApi\CMApi: what cfgmgr32.dll asks */
#define OF_DEVICE       1U
#define FIRST_CHILD     2U
#define NEXT_SIBLING    3U
#define REPLY_HEAD      0x14U
#define REPLY_DATA      0x10U

static int g_fd;
static uint64_t g_bus, g_devices;
static unsigned int g_passed, g_failed;

static void check(int good, const char *what, uint64_t got)
{
	if (good) {
		g_passed++;
		return;
	}
	g_failed++;
	printf("FAIL %s: %llx\n", what, (unsigned long long)got);
}

static uint32_t call(const char *name, const uint64_t *a)
{
	struct gb_service_lookup lookup = { 0 };
	struct gb_service_call request = { 0 };

	snprintf(lookup.name, sizeof(lookup.name), "%s", name);
	if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_LOOKUP, &lookup) || lookup.service < 0)
		return 0xC0000139U;
	request.service = (uint32_t)lookup.service;
	memcpy(request.args, a, 11 * sizeof(*a));
	return ioctl(g_fd, GLASSBONE_IOC_SERVICE_CALL, &request) ? 0xC0000001U : (uint32_t)request.nt_status;
}

static size_t widen(const char *text, uint16_t *wide)
{
	size_t i;

	for (i = 0; text[i]; i++)
		wide[i] = (uint8_t)text[i];
	wide[i] = 0;
	return i;
}

static uint64_t open_device(const char *name)
{
	struct {
		uint16_t length, room;
		uint32_t pad;
		uint64_t text;
	} us = { 0 };
	struct {
		uint32_t length, pad;
		uint64_t root, name;
		uint32_t flags, pad2;
		uint64_t sd, qos;
	} oa = { 0 };
	uint16_t wide[NAME_CHARS];
	uint64_t io[2], h = 0;

	us.length = us.room = (uint16_t)(widen(name, wide) * 2);
	us.text = PTR(wide);
	oa.length = sizeof(oa);
	oa.name = PTR(&us);
	oa.flags = 0x40;
	return CALL("NtCreateFile", PTR(&h), GENERIC_READ_, PTR(&oa), PTR(io), 0, 0, 3, 1, SYNC_NONALERT, 0, 0) ? 0 : h;
}

static uint32_t control(uint64_t file, uint32_t code, const void *in, uint32_t in_len, void *out, uint32_t out_len)
{
	uint64_t io[2];

	return CALL("NtDeviceIoControlFile", file, 0, 0, 0, PTR(io), code, PTR(in), in_len, PTR(out), out_len);
}

static uint64_t open_child(enum bus_child which)
{
	char name[NAME_CHARS];

	snprintf(name, sizeof(name), "\\??\\GBTEST#Child#%d#{6d1c2f7a-52c4-4d0e-9a0b-3f2f5b8f6a10}", which + 1);
	return open_device(name);
}

static void close_handle(uint64_t h)
{
	if (h)
		CALL("NtClose", h);
}

/* Whether a program finds the child, within the time that this may take */
static int comes(enum bus_child which)
{
	uint64_t h = 0;
	int i;

	for (i = 0; i < STEPS && !h; i++) {
		h = open_child(which);
		usleep(STEP_US);
	}
	close_handle(h);
	return !!h;
}

static uint32_t bus(uint32_t code, enum bus_child which)
{
	const uint32_t number = which;

	return control(g_bus, code, &number, sizeof(number), NULL, 0);
}

/* What the driver was told since the last time: as many notes as expected, or what comes within @steps */
static struct bus_log told(uint32_t expected, int steps)
{
	struct bus_log all = { 0 }, more;
	uint32_t i;

	do {
		control(g_bus, BUS_LOG, NULL, 0, &more, sizeof(more));
		for (i = 0; i < more.count && all.count < BUS_LOG_SIZE; i++)
			all.notes[all.count++] = more.notes[i];
		usleep(STEP_US);
	} while (steps-- > 0 && (!expected || all.count < expected));
	return all;
}

static int is(const struct bus_log *log, uint32_t count, const uint32_t *notes)
{
	return log->count == count && !memcmp(log->notes, notes, count * sizeof(*notes));
}

#define EXPECT(what, ...) do {                                                                    \
		static const uint32_t notes[] = { __VA_ARGS__ };                                  \
		const uint32_t count = sizeof(notes) / sizeof(*notes);                            \
		const struct bus_log log = told(count, STEPS);                                    \
		check(is(&log, count, notes), what, log.count ? log.notes[log.count - 1] : 0);    \
	} while (0)

static int relative(const char *of, uint32_t relation, char *out)
{
	uint8_t request[0x28] = { sizeof(request) }, reply[REPLY_HEAD + 2 * NAME_CHARS] = { 0 };
	uint16_t wide[NAME_CHARS];
	const uint32_t bytes = (uint32_t)(widen(of, wide) + 1) * 2, type = OF_DEVICE, head = REPLY_HEAD;
	const uint64_t name = PTR(wide);
	uint32_t st, i;

	memcpy(request + 0x08, &type, 4);
	memcpy(request + 0x10, &name, 8);
	memcpy(request + 0x18, &bytes, 4);
	memcpy(request + 0x1c, &relation, 4);
	memcpy(request + 0x20, &head, 4);
	st = control(g_devices, GET_RELATED, request, sizeof(request), reply, sizeof(reply));
	if (!st)
		memcpy(&st, reply + 4, 4);
	if (st)
		return 0;
	memcpy(wide, reply + REPLY_DATA, sizeof(wide));
	for (i = 0; i < NAME_CHARS - 1 && wide[i]; i++)
		out[i] = (char)wide[i];
	out[i] = 0;
	return 1;
}

/* The devices that are connected to nothing else, and how many of them are ours. Ends when it has seen more than there can be. */
static int walk(int *ours)
{
	char name[NAME_CHARS], next[NAME_CHARS];
	int count = 0;

	*ours = 0;
	if (!relative(ROOT, FIRST_CHILD, name))
		return 0;
	do {
		*ours += !strncasecmp(name, CHILD_ID, strlen(CHILD_ID));
		if (!relative(name, NEXT_SIBLING, next))
			next[0] = 0;
		strcpy(name, next);
	} while (++count < MOST_DEVICES && name[0]);
	return count;
}

static void check_walk(const char *what, int expected)
{
	int ours, seen, count = walk(&ours);
	char bus_name[NAME_CHARS], child[NAME_CHARS];

	/* The bus itself is connected to the root and its children to it. */
	seen = ours;
	if (relative(ROOT, FIRST_CHILD, bus_name)) {
		do {
			if (relative(bus_name, FIRST_CHILD, child)) {
				int i = 0;

				do
					seen += !strncasecmp(child, CHILD_ID, strlen(CHILD_ID));
				while (++i < MOST_DEVICES && relative(child, NEXT_SIBLING, child));
				count += i;
			}
		} while (count < MOST_DEVICES && relative(bus_name, NEXT_SIBLING, bus_name));
	}
	check(count > 0 && count < MOST_DEVICES && seen == expected, what, (uint64_t)count << 32 | (uint32_t)seen);
}

static void test_not_open(void)
{
	check(!bus(BUS_PLUG, BUS_FIRST) && comes(BUS_FIRST), "a device that is plugged in is found", 0);
	EXPECT("it is started once", BUS_NOTE(BUS_STARTED, BUS_FIRST));
	check(!bus(BUS_PLUG, BUS_SECOND) && comes(BUS_SECOND), "a second one", 0);
	EXPECT("only the new one is started", BUS_NOTE(BUS_STARTED, BUS_SECOND));
	check_walk("both are in the tree", 2);

	check(!bus(BUS_PULL, BUS_SECOND), "the second is pulled out", 0);
	EXPECT("nobody has it open, so it is removed at once", BUS_NOTE(BUS_PULLED, BUS_SECOND), BUS_NOTE(BUS_REMOVED, BUS_SECOND));
	check(!open_child(BUS_SECOND), "nobody finds it any more", 0);
	check_walk("one is left in the tree", 1);

	check(!bus(BUS_PLUG, BUS_SECOND) && comes(BUS_SECOND), "it comes back under its old name", 0);
	EXPECT("and is started", BUS_NOTE(BUS_STARTED, BUS_SECOND));
	check_walk("no name is twice in the tree", 2);
}

static void test_open(void)
{
	const struct bus_log quiet = { 0 };
	struct bus_log log;
	uint64_t h, again;

	check(!bus(BUS_PLUG, BUS_BELOW) && comes(BUS_BELOW), "a device on a device", 0);
	EXPECT("is started", BUS_NOTE(BUS_STARTED, BUS_BELOW));
	h = open_child(BUS_FIRST);
	check(!!h, "a program opens the first", 0);
	check(!bus(BUS_PULL, BUS_FIRST), "the first is pulled out", 0);
	EXPECT("what is connected to it goes first, and what is open is not removed", BUS_NOTE(BUS_PULLED, BUS_BELOW),
	       BUS_NOTE(BUS_PULLED, BUS_FIRST), BUS_NOTE(BUS_REMOVED, BUS_BELOW));
	log = told(0, QUIET_STEPS);
	check(is(&log, 0, quiet.notes), "it stays as long as it is open", log.notes[0]);
	again = open_child(BUS_FIRST);
	check(!again, "but nobody opens it a second time", again);

	check(!bus(BUS_PLUG, BUS_FIRST) && comes(BUS_FIRST), "the next one can be there before", 0);
	EXPECT("and is started", BUS_NOTE(BUS_STARTED, BUS_FIRST));
	check_walk("with the name only once in the tree", 2);
	close_handle(h);
	EXPECT("the old one is removed when it is closed", BUS_NOTE(BUS_REMOVED, BUS_FIRST));
	check(comes(BUS_FIRST), "the new one stays", 0);
}

static void test_all_out(void)
{
	bus(BUS_PULL, BUS_FIRST);
	bus(BUS_PULL, BUS_SECOND);
	told(4, STEPS);
	check_walk("none is left", 0);
}

int main(void)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	g_fd = open("/dev/glassbone", O_RDWR | O_CLOEXEC);
	if (g_fd < 0) {
		perror("/dev/glassbone");
		return 1;
	}
	g_bus = open_device("\\Device\\GlassboneBus");
	g_devices = open_device("\\Device\\DeviceApi\\CMApi");
	check(!!g_bus, "bus.sys is there", 0);
	check(!!g_devices, "the device API is there", 0);
	if (g_bus && g_devices && !bus(BUS_PLUG, BUS_SECOND) && comes(BUS_SECOND)) { /* else nothing below can work */
		bus(BUS_PULL, BUS_SECOND);
		told(3, STEPS);
		test_not_open();
		test_open();
		test_all_out();
	}
	check(g_passed > 2, "a device can be plugged in", 0);
	printf("driver_devices: %u passed, %u failed\n", g_passed, g_failed);
	return g_failed != 0;
}
