// SPDX-License-Identifier: GPL-2.0-only
/*
 * Exercises NtTraceControl of glassbone.ko the way ntdll's ETW code calls it:
 * the notification event (EtwpRegisterTpNotificationOnce), provider
 * registration (EtwpRegisterProvider), provider traits (EtwpSetProviderTraits)
 * and activity ids.
 *
 * Build: cc -O2 -Wall -Wextra -I../../include -o etw_services etw_services.c
 */
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include <linux/types.h>
#include "glassbone_uapi.h"

#define STATUS_SUCCESS                0
#define STATUS_NO_MORE_ENTRIES        ((int32_t)0x8000001A)
#define STATUS_UNSUCCESSFUL           ((int32_t)0xC0000001)
#define STATUS_INVALID_HANDLE         ((int32_t)0xC0000008)
#define STATUS_INVALID_PARAMETER      ((int32_t)0xC000000D)
#define STATUS_BUFFER_TOO_SMALL       ((int32_t)0xC0000023)
#define STATUS_OBJECT_TYPE_MISMATCH   ((int32_t)0xC0000024)
#define STATUS_OBJECT_NAME_COLLISION  ((int32_t)0xC0000035)
#define STATUS_WMI_GUID_NOT_FOUND     ((int32_t)0xC0000295)
#define STATUS_WMI_INSTANCE_NOT_FOUND ((int32_t)0xC0000296)
#define STATUS_ALREADY_REGISTERED     ((int32_t)0xC0000718)
#define STATUS_NOT_SUPPORTED          ((int32_t)0xC00000BB)
#define ETW_START_LOGGER              1
#define ETW_STOP_LOGGER               2
#define ETW_QUERY_LOGGER              3
#define ETW_UPDATE_LOGGER             4
#define ETW_FLUSH_LOGGER              5
#define ETW_REALTIME_CONNECT          11
#define ETW_ACTIVITY_ID_CREATE        12
#define ETW_REALTIME_DISCONNECT       14
#define ETW_REGISTER_GUIDS            15
#define ETW_RECEIVE_NOTIFICATIONS     16
#define ETW_SEND_DATA_BLOCK           17
#define ETW_SEND_REPLY_DATA_BLOCK     18
#define ETW_RECV_REPLY_DATA_BLOCK     19
#define ETW_ENUM_TRACE_GUID_LIST      21
#define ETW_QUERY_TRACE_GUID          22
#define ETW_REFERENCE_TIME            25
#define ETW_TRACK_BINARY              26
#define ETW_ADD_NOTIFICATION_EVENT    27
#define ETW_SET_DISALLOW_LIST         28
#define ETW_SET_PROVIDER_TRAITS       30
#define ETW_USE_DESCRIPTOR_TYPE       31
#define ETW_ENUM_TRACE_GROUP_LIST     32
#define ETW_GET_TRACE_GROUP_INFO      33
#define ETW_GET_DISALLOW_LIST         34
#define ETW_SET_BINARY_TRACKING       41
#define ETW_MAX_LOGGERS               42
#define ETW_MAX_PMC_COUNTER           43
#define ETW_QUERY_USED_PROC_COUNT     44
#define ETW_GET_PMC_SESSIONS          46
#define ETW_UNREGISTER_REG            47
#define ETW_NARROW_CALL               0x80000000U /* wow64.dll adds it */
#define WLI_SIZE                      0xb0
#define TRAITS_INPUT                  0x18
#define TRAITS_OUTPUT                 0x78
#define REG_BUFFER                    0xa0
#define REG_TYPE_EVENT                3
#define REG_HANDLE                    0x18
#define REG_ENABLE_INFO               0x28
#define OBJ_CASE_INSENSITIVE          0x40

struct ustr {
	uint16_t length;
	uint16_t maximum_length;
	uint32_t pad;
	uint16_t *buffer;
};

struct oattr {
	uint32_t length;
	uint32_t pad0;
	uint64_t root;
	struct ustr *name;
	uint32_t attributes;
	uint32_t pad1;
	void *sd;
	void *sqos;
};

static int g_fd, g_failures;

static void check(int ok, const char *what)
{
	printf("%s %s\n", ok ? "PASS" : "FAIL", what);
	if (!ok)
		g_failures++;
}

static int32_t service(const char *name, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
		       uint64_t a4, uint64_t a5)
{
	struct gb_service_lookup lk = { 0 };
	struct gb_service_call call = { 0 };

	strncpy(lk.name, name, sizeof(lk.name) - 1);
	if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_LOOKUP, &lk) || lk.service < 0)
		return -1;
	call.service = (uint32_t)lk.service;
	call.args[0] = a0; call.args[1] = a1; call.args[2] = a2;
	call.args[3] = a3; call.args[4] = a4; call.args[5] = a5;
	if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_CALL, &call))
		return -2;
	return call.nt_status;
}

static int32_t trace_control(uint32_t fn, void *in, uint32_t in_len, void *out, uint32_t out_len,
			     uint32_t *ret)
{
	return service("NtTraceControl", fn, (uint64_t)(uintptr_t)in, in_len,
		       (uint64_t)(uintptr_t)out, out_len, (uint64_t)(uintptr_t)ret);
}

static int close_handle(uint64_t h)
{
	struct gb_handle_op op = { .op = GB_HANDLE_OP_CLOSE, .handle = h };

	return ioctl(g_fd, GLASSBONE_IOC_HANDLE, &op) == 0 && op.nt_status == 0;
}

/* A session with the given name; its number. */
static uint32_t start_session(const char *name, uint8_t *wli, size_t size)
{
	static uint16_t text[8][32];
	static unsigned int used;
	uint16_t *w = text[used++ % 8];
	struct ustr u = { 0, 0, 0, w };
	uint32_t ret = 0;
	size_t i;

	for (i = 0; name[i]; i++)
		w[i] = (uint8_t)name[i];
	w[i] = 0;
	u.length = (uint16_t)(2 * i);
	u.maximum_length = (uint16_t)(2 * i + 2);
	memset(wli, 0, size);
	*(uint32_t *)wli = (uint32_t)size;
	*(uint32_t *)(wli + 0x30) = 16U;
	*(uint32_t *)(wli + 0x40) = 0x100U; /* real time */
	memcpy(wli + 0x90, &u, sizeof(u));
	if (trace_control(ETW_START_LOGGER, wli, (uint32_t)size, wli, (uint32_t)size, &ret) != STATUS_SUCCESS)
		return 0;
	return (uint32_t)(*(uint64_t *)(wli + 0x08) & 0xffffU);
}

static int32_t enable(const uint8_t *guid, uint32_t logger, int on, uint8_t level, uint64_t any, uint64_t all)
{
	uint8_t block[120] = { 0 }, answer[72];
	uint32_t ret = 0;

	*(uint32_t *)block = 3U;
	*(uint32_t *)(block + 4) = sizeof(block);
	memcpy(block + 0x28, guid, 16);
	*(uint32_t *)(block + 0x48) = (uint32_t)on;
	block[0x4c] = level;
	*(uint16_t *)(block + 0x4e) = (uint16_t)logger;
	*(uint64_t *)(block + 0x58) = any;
	*(uint64_t *)(block + 0x60) = all;
	return trace_control(ETW_SEND_DATA_BLOCK, block, sizeof(block), answer, sizeof(answer), &ret);
}

struct wish {
	uint32_t enabled, property, logger;
	uint8_t level;
	uint64_t any, all;
};

/* What a provider that registers now is told */
static struct wish wish_of(const uint8_t *guid)
{
	uint8_t buf[REG_BUFFER] = { 0 };
	struct wish w = { 0 };
	uint32_t ret = 0;

	memcpy(buf, guid, 16);
	*(uint32_t *)(buf + 0x10) = REG_TYPE_EVENT;
	if (trace_control(ETW_REGISTER_GUIDS, buf, sizeof(buf), buf, sizeof(buf), &ret) != STATUS_SUCCESS)
		return w;
	w.enabled = *(uint32_t *)(buf + 0x70);
	w.level = buf[0x74];
	w.property = *(uint32_t *)(buf + 0x78);
	w.any = *(uint64_t *)(buf + 0x80);
	w.all = *(uint64_t *)(buf + 0x88);
	w.logger = *(uint16_t *)(buf + 0x90);
	close_handle(*(uint64_t *)(buf + REG_HANDLE));
	return w;
}

static int has_signal(uint64_t event)
{
	int64_t now = 0;

	return service("NtWaitForSingleObject", event, 0, (uint64_t)(uintptr_t)&now, 0, 0, 0) == 0;
}

/* What ntdll hands to NtTraceEvent for EventWrite: EVENT_HEADER, then where the data is */
#define EVENT_OF_A_PROVIDER 0x00000300U
#define ETW_FLUSH           5
struct event_request {
	uint8_t header[0x50];
	uint32_t unknown, pieces;
	uint64_t list, rest[3];
};
struct piece {
	uint64_t at;
	uint32_t bytes, type;
};

static int32_t send_event(uint64_t provider, uint32_t number)
{
	uint32_t data[4] = { number, number, number, number };
	struct piece one = { (uint64_t)(uintptr_t)data, sizeof(data), 0 };
	struct event_request ask;

	memset(&ask, 0, sizeof(ask));
	ask.pieces = 1;
	ask.list = (uint64_t)(uintptr_t)&one;
	return service("NtTraceEvent", provider, EVENT_OF_A_PROVIDER, sizeof(ask), (uint64_t)(uintptr_t)&ask, 0, 0);
}

/* The session hands out what it has. Otherwise it waits until a buffer is full or a second is over. */
static int32_t flush_session(uint32_t id)
{
	uint8_t wli[WLI_SIZE + 64] = { 0 };
	uint32_t ret = 0;

	*(uint32_t *)wli = sizeof(wli);
	*(uint64_t *)(wli + 0x08) = id;
	return trace_control(ETW_FLUSH, wli, sizeof(wli), wli, sizeof(wli), &ret);
}

/*
 * A reader hears of the first buffer in its list, not of those that come while it has not looked. It takes the whole list at once, and one
 * that is woken up for nothing takes that for the end of the session.
 */
static void check_reader_signal(uint32_t session, uint64_t provider, uint64_t event, uint64_t *list, uint64_t *pages)
{
	int i;

	for (i = 0; i < 2; i++) {
		__atomic_store_n(&list[0], 0, __ATOMIC_SEQ_CST);
		__atomic_store_n(pages, 0, __ATOMIC_SEQ_CST);
		has_signal(event);
		send_event(provider, 1);
		check(!list[0] && !has_signal(event), "an event waits in the session");
		flush_session(session);
		check(list[0] && has_signal(event) && !has_signal(event), "a reader hears of the first buffer");
		send_event(provider, 2);
		flush_session(session);
		send_event(provider, 3);
		flush_session(session);
		check(!has_signal(event), "it hears nothing of others before it has taken the list");
	}
}

/* More than one session: a provider gets the sum of what they want. */
static void check_wishes(void)
{
	static const uint8_t guid[16] = { 0x81, 0x82, 0x83, 0x84, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 };
	uint8_t one[WLI_SIZE + 64], two[WLI_SIZE + 64];
	uint32_t a = start_session("GbWishOne", one, sizeof(one)), ret = 0;
	uint32_t b = start_session("GbWishTwo", two, sizeof(two));
	struct wish w;

	check(a && b && a != b, "two sessions");
	check(!wish_of(guid).enabled, "a provider nobody asked for is off");
	check(enable(guid, a, 1, 2, 0x1, 0x3) == STATUS_SUCCESS &&
	      enable(guid, b, 1, 5, 0x10, 0x2) == STATUS_SUCCESS, "both sessions enable it");
	w = wish_of(guid);
	check(w.enabled == 1 && w.level == 5 && w.any == 0x11 && w.all == 0x2 && (w.logger == a || w.logger == b),
	      "the highest level, any keyword of both, only the common demand");
	check(w.property == 0x40U, "and events without a keyword");
	check(enable(guid, b, 0, 0, 0, 0) == STATUS_SUCCESS, "one session turns it off");
	w = wish_of(guid);
	check(w.enabled == 1 && w.level == 2 && w.any == 0x1 && w.all == 0x3 && w.logger == a,
	      "the other one still wants it");
	trace_control(ETW_STOP_LOGGER, one, sizeof(one), one, sizeof(one), &ret);
	check(!wish_of(guid).enabled, "a session that ended wants nothing");
	check(enable(guid, b, 1, 0, 0, 0) == STATUS_SUCCESS, "enable everything");
	w = wish_of(guid);
	check(w.enabled == 1 && w.level == 0xff && w.any == ~0ULL && w.property == 0x40U && w.logger == b,
	      "level 0 and no keywords mean all");
	trace_control(ETW_STOP_LOGGER, two, sizeof(two), two, sizeof(two), &ret);
}

/* A driver as provider: samples/hello_drv, when it is loaded */
struct driver_events {
	uint32_t calls, control, level, context_is_right;
	uint64_t any, all;
	uint32_t wants_level_3, wants_level_5, wants_other_keyword, written, without_handle, too_many;
};

static int ask_driver(struct driver_events *e)
{
	struct gb_device_ioctl req = {
		.device_name = "\\Device\\GlassboneHello", .ioctl_code = 0x0022201C,
		.out_ptr = (uint64_t)(uintptr_t)e, .out_len = sizeof(*e),
	};

	memset(e, 0, sizeof(*e));
	usleep(100000); /* a worker tells the drivers */
	return ioctl(g_fd, GLASSBONE_IOC_DEVICE_IOCTL, &req) || req.nt_status || req.bytes_returned != sizeof(*e) ? -1 : 0;
}

static void check_driver(void)
{
	static const uint8_t guid[16] = { 0x91, 0x92, 0x93, 0x94, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 };
	uint8_t one[WLI_SIZE + 64], two[WLI_SIZE + 64];
	struct driver_events e;
	uint32_t a, b, ret = 0, calls;

	if (ask_driver(&e)) {
		printf("(hello_drv.sys is not loaded: no events of drivers)\n");
		return;
	}
	calls = e.calls;
	check(!e.wants_level_3 && e.written == 0 && e.without_handle == 0xC0000008U && e.too_many == 0xC000000DU,
	      "a driver whose events nobody wants");
	a = start_session("GbDriverOne", one, sizeof(one));
	b = start_session("GbDriverTwo", two, sizeof(two));
	check(a && b && enable(guid, a, 1, 4, 0x1, 0) == STATUS_SUCCESS && !ask_driver(&e), "a session switches the driver on");
	check(e.calls == calls + 1 && e.control == 1 && e.level == 4 && e.any == 1 && !e.all && e.context_is_right,
	      "the driver's callback hears of it");
	check(e.wants_level_3 && !e.wants_level_5 && !e.wants_other_keyword && e.written == 0, "it knows which events are wanted");
	check(enable(guid, b, 1, 5, 0x100, 0) == STATUS_SUCCESS && !ask_driver(&e) && e.calls == calls + 2 && e.level == 5 &&
	      e.any == 0x101 && e.wants_level_5 && e.wants_other_keyword, "a second session wants more");
	trace_control(ETW_STOP_LOGGER, two, sizeof(two), two, sizeof(two), &ret);
	check(!ask_driver(&e) && e.calls == calls + 3 && e.level == 4 && e.any == 1 && e.control == 1 && !e.wants_level_5,
	      "it has ended, the first one goes on");
	trace_control(ETW_STOP_LOGGER, one, sizeof(one), one, sizeof(one), &ret);
	check(!ask_driver(&e) && e.calls == calls + 4 && !e.control && !e.wants_level_3, "nobody is left");
}

/* The registry's boot-time sessions enable their providers (only where a Windows registry is loaded). */
static void check_boot_sessions(void)
{
	/* Microsoft-Windows-AppXDeployment-Server, in EventLog-Application */
	static const uint8_t guid[16] = {
		0x39, 0x11, 0x47, 0x3f, 0xb7, 0xac, 0x01, 0x4a, 0xb7, 0xa7, 0xff, 0x5d, 0xa4, 0xba, 0x2d, 0x43
	};
	uint16_t text[] = u"EventLog-Application";
	struct ustr u = { sizeof(text) - 2, sizeof(text), 0, text };
	uint8_t wli[WLI_SIZE + 64] = { 0 };
	uint32_t ret = 0, logger;
	struct wish w;

	*(uint32_t *)wli = sizeof(wli);
	memcpy(wli + 0x90, &u, sizeof(u));
	if (trace_control(ETW_QUERY_LOGGER, wli, sizeof(wli), wli, sizeof(wli), &ret) != STATUS_SUCCESS) {
		printf("SKIP no boot-time session EventLog-Application\n");
		return;
	}
	logger = (uint32_t)(*(uint64_t *)(wli + 0x08) & 0xffffU);
	w = wish_of(guid);
	printf("     enabled %u, level %u, keywords %#llx, session %u (EventLog-Application is %u)\n", w.enabled,
	       w.level, (unsigned long long)w.any, w.logger, logger);
	/* More than one session may want it: any of them can be the one named here. */
	check(w.enabled == 1 && w.logger && w.level && w.any,
	      "a boot-time session enables the providers below its key");
}

/*
 * The reader's map has one bit per page. Hold all pages, let events queue up,
 * and give the pages back: the events come in one buffer of several pages.
 * Later buffers must stay clear of it until exactly its pages come back.
 */
#define READER_PAGE 0x1000U
#define READER_PAGES 8U
#define READER_EVENTS 60U
static void check_reader_pages(uint32_t session, uint64_t reg_h, uint8_t *reserve, uint64_t *map)
{
	const struct timespec pause = { 0, 5 * 1000 * 1000 };
	const uint64_t all = (1ULL << READER_PAGES) - 1U;
	uint32_t used, pages, i;
	uint64_t held;

	__atomic_store_n(map, all, __ATOMIC_SEQ_CST);
	for (i = 0; i < READER_EVENTS; i++)
		(void)send_event(reg_h, i);
	(void)flush_session(session);
	check(__atomic_load_n(map, __ATOMIC_SEQ_CST) == all,
	      "without a free page nothing is delivered");
	memset(reserve, 0, READER_PAGES * READER_PAGE);
	__atomic_store_n(map, 0, __ATOMIC_SEQ_CST);
	for (i = 0; i < 200 && !__atomic_load_n(map, __ATOMIC_SEQ_CST); i++)
		nanosleep(&pause, NULL);
	nanosleep(&pause, NULL);

	used = *(uint32_t *)(reserve + 0x30);
	pages = (used + READER_PAGE - 1U) / READER_PAGE;
	held = __atomic_load_n(map, __ATOMIC_SEQ_CST);
	check(pages > 1U && pages < READER_PAGES && held == (1ULL << pages) - 1U,
	      "a buffer takes one bit per page of its data");
	if (pages <= 1U || pages >= READER_PAGES)
		return;

	(void)send_event(reg_h, 1);
	(void)flush_session(session);
	check(__atomic_load_n(map, __ATOMIC_SEQ_CST) == (held | 1ULL << pages) &&
	      *(uint32_t *)(reserve + pages * READER_PAGE + 0x30) > 0x48U &&
	      *(uint32_t *)(reserve + 0x30) == used,
	      "the next buffer starts on the page after it");

	/* The first buffer comes back; the second is still being read. */
	__atomic_and_fetch(map, ~held, __ATOMIC_SEQ_CST);
	memset(reserve + pages * READER_PAGE + 0x38, 0x5a, 16);
	for (i = 0; i < pages; i++) {
		(void)send_event(reg_h, i);
		(void)flush_session(session);
	}
	check(__atomic_load_n(map, __ATOMIC_SEQ_CST) == (held | 1ULL << pages) &&
	      reserve[pages * READER_PAGE + 0x38] == 0x5a,
	      "buffers fill the free pages and leave one being read alone");
}

#define MOST_DISALLOWED 512U

/* A setting of a session with a number, followed by @guids GUIDs */
static int32_t set_session(uint32_t id, uint32_t fn, uint32_t value, uint32_t guids)
{
	static uint32_t block[2 + 4 * (MOST_DISALLOWED + 1)];
	uint32_t ret, i;

	block[0] = id;
	block[1] = value;
	for (i = 0; i < guids; i++)
		block[2 + 4 * i] = i + 1;
	return trace_control(fn, block, 8 + 16 * guids, NULL, 0, &ret);
}

/* The settings of a session, as measured on Windows 11 */
static void test_settings(uint32_t id)
{
	static uint32_t list[4 * MOST_DISALLOWED];
	uint32_t ask[2] = { id, 0 }, ret = 0;
	int32_t st;

	check(set_session(id, ETW_SET_DISALLOW_LIST, 2, 2) == STATUS_SUCCESS, "SetDisallowList(28) takes two providers");
	st = trace_control(ETW_GET_DISALLOW_LIST, ask, 8, list, sizeof(list), &ret);
	check(st == STATUS_SUCCESS && ret == 32 && list[0] == 1 && list[4] == 2, "GetDisallowList(34) has both");
	check(trace_control(ETW_GET_DISALLOW_LIST, ask, 8, list, 16, &ret) == STATUS_BUFFER_TOO_SMALL && ret == 32,
	      "GetDisallowList(34) says how much room it needs");
	check(set_session(id, ETW_SET_DISALLOW_LIST, 1, 1) == STATUS_SUCCESS &&
	      trace_control(ETW_GET_DISALLOW_LIST, ask, 8, list, sizeof(list), &ret) == STATUS_SUCCESS && ret == 16,
	      "a new list replaces the one before");
	check(set_session(id, ETW_SET_DISALLOW_LIST, 1, 0) == STATUS_INVALID_PARAMETER &&
	      set_session(id, ETW_SET_DISALLOW_LIST, 0, 1) == STATUS_INVALID_PARAMETER, "its number has to be right");
	check(set_session(id, ETW_SET_DISALLOW_LIST, MOST_DISALLOWED, MOST_DISALLOWED) == STATUS_SUCCESS &&
	      set_session(id, ETW_SET_DISALLOW_LIST, MOST_DISALLOWED + 1, MOST_DISALLOWED + 1) ==
	      STATUS_INVALID_PARAMETER, "512 providers at most");
	check(set_session(id, ETW_SET_DISALLOW_LIST, 0, 0) == STATUS_SUCCESS &&
	      trace_control(ETW_GET_DISALLOW_LIST, ask, 8, NULL, 0, &ret) == STATUS_SUCCESS && !ret, "or none");
	check(set_session(id, ETW_SET_BINARY_TRACKING, 1, 0) == STATUS_SUCCESS &&
	      set_session(id, ETW_SET_BINARY_TRACKING, 0, 0) == STATUS_SUCCESS, "SetBinaryTracking(41)");
	check(set_session(0, ETW_SET_DISALLOW_LIST, 0, 0) == STATUS_INVALID_PARAMETER &&
	      set_session(0, ETW_SET_BINARY_TRACKING, 0, 0) == STATUS_INVALID_PARAMETER, "no such session");
}

int main(void)
{
	static const uint8_t guid[16] = { 0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe,
					  0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef };
	uint8_t buf[REG_BUFFER], zero[REG_BUFFER - REG_ENABLE_INFO] = { 0 };
	uint64_t event = 0, reg, dir = 0;
	uint32_t ret = 0, handle32;
	uint8_t id1[16], id2[16];
	int32_t st;

	g_fd = open("/dev/glassbone", O_RDWR);
	if (g_fd < 0) {
		perror("/dev/glassbone");
		return 2;
	}

	/* The notification event */
	service("NtCreateEvent", (uint64_t)(uintptr_t)&event, 0x1f0003, 0, 1, 0, 0);
	handle32 = (uint32_t)event;
	st = trace_control(ETW_ADD_NOTIFICATION_EVENT, &handle32, sizeof(handle32), NULL, 0, &ret);
	check(st == STATUS_SUCCESS, "EtwAddNotificationEvent takes the process's event");
	st = trace_control(ETW_ADD_NOTIFICATION_EVENT, &handle32, sizeof(handle32), NULL, 0, &ret);
	check(st == STATUS_ALREADY_REGISTERED, "one notification event per process");
	{
		uint16_t name[] = { '\\', 'G', 'b', 'E', 't', 'w', 'D', 'i', 'r' };
		struct ustr u = { sizeof(name), sizeof(name), 0, name };
		struct oattr oa = { .length = sizeof(oa), .name = &u,
				    .attributes = OBJ_CASE_INSENSITIVE };

		service("NtCreateDirectoryObject", (uint64_t)(uintptr_t)&dir, 0xf000f,
			(uint64_t)(uintptr_t)&oa, 0, 0, 0);
		handle32 = (uint32_t)dir;
		st = trace_control(ETW_ADD_NOTIFICATION_EVENT, &handle32, sizeof(handle32), NULL, 0,
				   &ret);
		check(st == STATUS_OBJECT_TYPE_MISMATCH, "a directory is not an event");
		close_handle(dir);
	}

	/* Provider registration, as EtwpRegisterProvider fills the buffer */
	memset(buf, 0, sizeof(buf));
	memcpy(buf, guid, sizeof(guid));
	buf[0x10] = REG_TYPE_EVENT;
	st = trace_control(ETW_REGISTER_GUIDS, buf, sizeof(buf), buf, 0x20, &ret);
	check(st == STATUS_BUFFER_TOO_SMALL && ret == REG_BUFFER, "a short buffer asks for 0xa0 bytes");
	memset(buf + REG_ENABLE_INFO, 0xcc, sizeof(buf) - REG_ENABLE_INFO);
	st = trace_control(ETW_REGISTER_GUIDS, buf, sizeof(buf), buf, sizeof(buf), &ret);
	memcpy(&reg, buf + REG_HANDLE, sizeof(reg));
	check(st == STATUS_SUCCESS && ret == REG_BUFFER && reg,
	      "EtwRegisterGuids returns an EtwRegistration handle");
	zero[4] = REG_BUFFER; /* its size is there in any case */
	check(!memcmp(buf + REG_ENABLE_INFO, zero, sizeof(zero)),
	      "no session enables the provider");

	/* The same from a 32-bit program: only the function's number is another one */
	{
		uint8_t again[REG_BUFFER] = { 0 };
		uint64_t second;

		memcpy(again, guid, sizeof(guid));
		again[0x10] = REG_TYPE_EVENT;
		st = trace_control(ETW_REGISTER_GUIDS | ETW_NARROW_CALL, again, sizeof(again), again, sizeof(again), &ret);
		memcpy(&second, again + REG_HANDLE, sizeof(second));
		check(st == STATUS_SUCCESS && ret == REG_BUFFER && second && second != reg,
		      "a 32-bit program registers a provider");
		close_handle(second);
		handle32 = (uint32_t)event;
		st = trace_control(ETW_ADD_NOTIFICATION_EVENT | ETW_NARROW_CALL, &handle32, sizeof(handle32), NULL, 0, &ret);
		check(st == STATUS_SUCCESS, "its ntdll.dll has an event of its own for notifications");
		st = trace_control(ETW_ADD_NOTIFICATION_EVENT | ETW_NARROW_CALL, &handle32, sizeof(handle32), NULL, 0, &ret);
		check(st == STATUS_ALREADY_REGISTERED, "but only one");
	}

	/* Provider traits, as TraceLoggingRegister sets them (EtwpSetProviderTraits) */
	{
		/* size, "GbTest\0", one trait {size 19, type 1 (provider group), group GUID} */
		uint8_t traits[2 + 7 + 19] = { sizeof(traits), 0, 'G', 'b', 'T', 'e', 's', 't', 0,
					       19, 0, 1 };
		uint8_t bad[sizeof(traits)], req[TRAITS_INPUT] = { 0 }, out[TRAITS_OUTPUT];
		uint64_t p = (uint64_t)(uintptr_t)traits;
		uint16_t len = sizeof(traits);

		memcpy(traits + 12, guid, sizeof(guid));
		memcpy(bad, traits, sizeof(bad));
		bad[9] = 40; /* the trait runs past the blob */
		memcpy(req, &reg, sizeof(reg));
		memcpy(req + 0x10, &len, sizeof(len));

		p = (uint64_t)(uintptr_t)bad;
		memcpy(req + 8, &p, sizeof(p));
		st = trace_control(ETW_SET_PROVIDER_TRAITS, req, sizeof(req), out, sizeof(out), &ret);
		check(st == STATUS_INVALID_PARAMETER, "malformed traits are refused");
		p = (uint64_t)(uintptr_t)traits;
		memcpy(req + 8, &p, sizeof(p));
		ret = 0xdead;
		st = trace_control(ETW_SET_PROVIDER_TRAITS, req, sizeof(req), out, sizeof(out), &ret);
		check(st == STATUS_SUCCESS && ret == 0, "traits are set, nothing gets enabled");
		st = trace_control(ETW_SET_PROVIDER_TRAITS, req, sizeof(req), out, sizeof(out), &ret);
		check(st == STATUS_UNSUCCESSFUL, "traits are set once per registration");
		memcpy(req, &event, sizeof(event));
		st = trace_control(ETW_SET_PROVIDER_TRAITS, req, sizeof(req), out, sizeof(out), &ret);
		check(st == STATUS_OBJECT_TYPE_MISMATCH, "traits need a registration handle");
	}
	/* EtwUseDescriptorTypeCode (31) and registration teardown control (47) */
	{
		uint8_t dt_req[16] = { 0 };
		uint64_t zero_h = 0;

		memcpy(dt_req, &reg, sizeof(reg));
		dt_req[8] = 1;
		st = trace_control(ETW_USE_DESCRIPTOR_TYPE, dt_req, sizeof(dt_req), NULL, 0, &ret);
		check(st == STATUS_SUCCESS && ret == 0,
		      "EtwUseDescriptorTypeCode accepts descriptor type 1 on registration");
		dt_req[8] = 2;
		st = trace_control(ETW_USE_DESCRIPTOR_TYPE, dt_req, sizeof(dt_req), NULL, 0, &ret);
		check(st == STATUS_INVALID_PARAMETER,
		      "EtwUseDescriptorTypeCode rejects unknown descriptor type 2");
		dt_req[8] = 0;
		st = trace_control(ETW_USE_DESCRIPTOR_TYPE, dt_req, sizeof(dt_req), &ret, 4, &ret);
		check(st == STATUS_INVALID_PARAMETER,
		      "EtwUseDescriptorTypeCode rejects non-zero output buffer");
		memcpy(dt_req, &event, sizeof(event));
		st = trace_control(ETW_USE_DESCRIPTOR_TYPE, dt_req, sizeof(dt_req), NULL, 0, &ret);
		check(st == STATUS_OBJECT_TYPE_MISMATCH,
		      "EtwUseDescriptorTypeCode requires an EtwRegistration handle");

		st = trace_control(ETW_UNREGISTER_REG, &reg, sizeof(reg), NULL, 0, &ret);
		check(st == STATUS_SUCCESS && ret == 0,
		      "NtTraceControl(47) accepts valid EtwRegistration handle");
		st = trace_control(ETW_UNREGISTER_REG, &reg, 4, NULL, 0, &ret);
		check(st == STATUS_INVALID_PARAMETER,
		      "NtTraceControl(47) requires 8-byte handle input");
		st = trace_control(ETW_UNREGISTER_REG, &zero_h, sizeof(zero_h), NULL, 0, &ret);
		check(st == STATUS_INVALID_HANDLE,
		      "NtTraceControl(47) rejects zero handle");
		st = trace_control(ETW_UNREGISTER_REG, &event, sizeof(event), NULL, 0, &ret);
		check(st == STATUS_OBJECT_TYPE_MISMATCH,
		      "NtTraceControl(47) requires an EtwRegistration handle");
	}
	check(close_handle(reg), "the registration closes (EventUnregister)");

	/* EtwMaxLoggers (42) */
	{
		uint32_t max_loggers = 0;

		st = trace_control(ETW_MAX_LOGGERS, NULL, 0, &max_loggers, 3, &ret);
		check(st == STATUS_INVALID_PARAMETER && ret == 0,
		      "EtwMaxLoggers rejects output buffer < 4 bytes");
		st = trace_control(ETW_MAX_LOGGERS, NULL, 0, &max_loggers, sizeof(max_loggers), &ret);
		check(st == STATUS_SUCCESS && ret == sizeof(max_loggers) && max_loggers == 64,
		      "EtwMaxLoggers returns configured session cap (64)");
	}

	st = trace_control(ETW_ACTIVITY_ID_CREATE, id1, sizeof(id1), id1, sizeof(id1), &ret);
	st |= trace_control(ETW_ACTIVITY_ID_CREATE, id2, sizeof(id2), id2, sizeof(id2), &ret);
	check(st == STATUS_SUCCESS && !ret && memcmp(id1, id2, sizeof(id1)),
	      "activity ids are new each time");

	/* Trace sessions: Start, duplicate collision, Query, Update, Flush, Stop */
	{
		uint8_t sbuf[0x200];
		uint16_t sname[] = { 'G', 'b', 'T', 'e', 's', 't', 'S', 'e', 's', 's' };
		uint64_t handle = 0;

		memset(sbuf, 0, sizeof(sbuf));
		*(uint32_t *)(sbuf + 0x00) = sizeof(sbuf);
		*(uint32_t *)(sbuf + 0x40) = 0x10000190U; /* independent + real-time */
		*(uint16_t *)(sbuf + 0x90) = sizeof(sname);
		*(uint16_t *)(sbuf + 0x92) = sizeof(sname) + 2;
		*(uint64_t *)(sbuf + 0x98) = (uint64_t)(uintptr_t)(sbuf + WLI_SIZE);
		memcpy(sbuf + WLI_SIZE, sname, sizeof(sname));

		st = trace_control(ETW_QUERY_LOGGER, sbuf, sizeof(sbuf), sbuf, sizeof(sbuf), &ret);
		check(st == STATUS_WMI_INSTANCE_NOT_FOUND,
		      "QueryLogger returns WMI_INSTANCE_NOT_FOUND before start");

		st = trace_control(ETW_START_LOGGER, sbuf, sizeof(sbuf), sbuf, sizeof(sbuf), &ret);
		memcpy(&handle, sbuf + 0x08, sizeof(handle));
		check(st == STATUS_SUCCESS && handle > 0 && ret >= WLI_SIZE,
		      "StartLogger starts session and assigns HistoricalContext handle");

		st = trace_control(ETW_START_LOGGER, sbuf, sizeof(sbuf), sbuf, sizeof(sbuf), &ret);
		check(st == STATUS_OBJECT_NAME_COLLISION,
		      "StartLogger rejects duplicate session name");

		*(uint32_t *)(sbuf + 0x44) = 5; /* FlushTimer = 5 */
		st = trace_control(ETW_UPDATE_LOGGER, sbuf, sizeof(sbuf), sbuf, sizeof(sbuf), &ret);
		check(st == STATUS_SUCCESS && *(uint32_t *)(sbuf + 0x44) == 5,
		      "UpdateLogger updates FlushTimer");

		st = trace_control(ETW_FLUSH_LOGGER, sbuf, sizeof(sbuf), sbuf, sizeof(sbuf), &ret);
		check(st == STATUS_SUCCESS, "FlushLogger succeeds on active session");
		test_settings((uint32_t)handle);

		st = trace_control(ETW_QUERY_LOGGER, sbuf, sizeof(sbuf), sbuf, sizeof(sbuf), &ret);
		check(st == STATUS_SUCCESS && *(uint32_t *)(sbuf + 0x44) == 5 &&
		      *(uint64_t *)(sbuf + 0x08) == handle,
		      "QueryLogger returns live session state");

		st = trace_control(ETW_STOP_LOGGER, sbuf, sizeof(sbuf), sbuf, sizeof(sbuf), &ret);
		check(st == STATUS_SUCCESS, "StopLogger stops active session");

		st = trace_control(ETW_QUERY_LOGGER, sbuf, sizeof(sbuf), sbuf, sizeof(sbuf), &ret);
		check(st == STATUS_WMI_INSTANCE_NOT_FOUND,
		      "QueryLogger returns WMI_INSTANCE_NOT_FOUND after stop");
		check(set_session((uint32_t)handle, ETW_SET_BINARY_TRACKING, 1, 0) == STATUS_INVALID_PARAMETER,
		      "a session that ended has no settings");
	}

	/* EtwSendDataBlock (fn = 17 / 0x11): in=120, out=72 ETW_NOTIFICATION_HEADER */
	{
		static const uint8_t target_guid[16] = {
			0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
			0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x17
		};
		uint8_t sdb_in[120];
		uint8_t sdb_out[72];
		uint8_t rbuf[REG_BUFFER];
		uint64_t reg_h = 0;

		memset(sdb_in, 0, sizeof(sdb_in));
		memset(sdb_out, 0, sizeof(sdb_out));

		check(trace_control(ETW_SEND_DATA_BLOCK, NULL, 0, NULL, 0, &ret) ==
		      STATUS_INVALID_PARAMETER,
		      "SendDataBlock(17) rejects NULL/0 buffers");
		check(trace_control(ETW_SEND_DATA_BLOCK, sdb_in, sizeof(sdb_in),
				    sdb_out, sizeof(sdb_out), &ret) == STATUS_INVALID_PARAMETER,
		      "SendDataBlock(17) rejects NotificationSize != in_len");

		*(uint32_t *)(sdb_in + 0x00) = 1U; /* EtwNotificationTypeEnable */
		*(uint32_t *)(sdb_in + 0x04) = sizeof(sdb_in);
		memcpy(sdb_in + 0x28, target_guid, 16);

		check(trace_control(ETW_SEND_DATA_BLOCK, sdb_in, 71, sdb_out, sizeof(sdb_out), &ret) ==
		      STATUS_INVALID_PARAMETER &&
		      trace_control(ETW_SEND_DATA_BLOCK, sdb_in, sizeof(sdb_in), sdb_out, 71, &ret) ==
		      STATUS_INVALID_PARAMETER,
		      "SendDataBlock(17) rejects undersized input/output (< 72)");

		check(trace_control(ETW_SEND_DATA_BLOCK, sdb_in, sizeof(sdb_in),
				    sdb_out, sizeof(sdb_out), &ret) == STATUS_WMI_GUID_NOT_FOUND,
		      "SendDataBlock(17) returns WMI_GUID_NOT_FOUND for unregistered GUID");

		*(uint32_t *)(sdb_in + 0x00) = 3U; /* EtwNotificationTypeReply */
		check(trace_control(ETW_SEND_DATA_BLOCK, sdb_in, sizeof(sdb_in),
				    sdb_out, sizeof(sdb_out), &ret) == STATUS_WMI_INSTANCE_NOT_FOUND,
		      "SendDataBlock(17) returns WMI_INSTANCE_NOT_FOUND for Reply type");

		/* Register target_guid, send notification, verify 72B reply, then unregister */
		memset(rbuf, 0, sizeof(rbuf));
		memcpy(rbuf, target_guid, 16);
		*(uint32_t *)(rbuf + 0x10) = 1; /* providers of events only hear what sessions want */
		st = trace_control(ETW_REGISTER_GUIDS, rbuf, sizeof(rbuf),
				   rbuf, sizeof(rbuf), &ret);
		reg_h = *(uint64_t *)(rbuf + REG_HANDLE);
		check(st == STATUS_SUCCESS && reg_h != 0,
		      "RegisterGuids for SendDataBlock(17) target succeeds");

		*(uint32_t *)(sdb_in + 0x00) = 1U;
		memset(sdb_out, 0, sizeof(sdb_out));
		ret = 0;
		st = trace_control(ETW_SEND_DATA_BLOCK, sdb_in, sizeof(sdb_in),
				   sdb_out, sizeof(sdb_out), &ret);
		check(st == STATUS_SUCCESS && ret == 72U &&
		      *(uint32_t *)(sdb_out + 0x00) == 1U &&
		      *(uint32_t *)(sdb_out + 0x04) == sizeof(sdb_in) &&
		      *(uint32_t *)(sdb_out + 0x14) == 1U && /* ReplyCount == 1 */
		      *(uint32_t *)(sdb_out + 0x24) != 0U && /* SourcePID populated */
		      memcmp(sdb_out + 0x28, target_guid, 16) == 0,
		      "SendDataBlock(17) succeeds for registered provider and fills 72B header");

		if (reg_h)
			close_handle(reg_h);

		check(trace_control(ETW_SEND_DATA_BLOCK, sdb_in, sizeof(sdb_in),
				    sdb_out, sizeof(sdb_out), &ret) == STATUS_WMI_GUID_NOT_FOUND,
		      "SendDataBlock(17) returns WMI_GUID_NOT_FOUND after provider close");

		/* EtwNotificationTypeUpdateEnable (4) succeeds even before provider registers */
		{
			uint8_t en_in[128];

			memset(en_in, 0, sizeof(en_in));
			*(uint32_t *)(en_in + 0x00) = 4U; /* EtwNotificationTypeUpdateEnable */
			*(uint32_t *)(en_in + 0x04) = sizeof(en_in);
			memcpy(en_in + 0x28, target_guid, 16);
			st = trace_control(ETW_SEND_DATA_BLOCK, en_in, sizeof(en_in),
					   sdb_out, sizeof(sdb_out), &ret);
			check(st == STATUS_SUCCESS && ret == 72U &&
			      *(uint32_t *)(sdb_out + 0x14) == 0U,
			      "SendDataBlock(17) UpdateEnable(4) succeeds with 0 registered providers");
		}
	}

	/* EtwReceiveNotificationsCode (16), EtwEnumTraceGuidList (21), EtwReferenceTimeCode (25) */
	{
		uint8_t out_buf[256];
		uint32_t dummy = 0;

		ret = 0x55U;
		check(trace_control(ETW_RECEIVE_NOTIFICATIONS, NULL, 0, out_buf, sizeof(out_buf),
				    &ret) == STATUS_NO_MORE_ENTRIES && ret == 0x55U,
		      "ReceiveNotifications(16) returns STATUS_NO_MORE_ENTRIES when idle");
		check(trace_control(ETW_RECEIVE_NOTIFICATIONS, &dummy, 4, out_buf, sizeof(out_buf),
				    &ret) == STATUS_INVALID_PARAMETER,
		      "ReceiveNotifications(16) rejects non-zero input length");

		/* EtwEnumTraceGuidList (21): lists deduplicated 16B registered provider GUIDs */
		{
			static const uint8_t list_guid[16] = {
				0xaa, 0xbb, 0xcc, 0xdd, 0x11, 0x22, 0x33, 0x44,
				0x55, 0x66, 0x77, 0x88, 0x99, 0x00, 0x21, 0x21
			};
			uint8_t rbuf[REG_BUFFER];
			uint64_t rh = 0;
			int found = 0;

			memset(rbuf, 0, sizeof(rbuf));
			memcpy(rbuf, list_guid, 16);
			*(uint32_t *)(rbuf + 0x10) = REG_TYPE_EVENT;
			st = trace_control(ETW_REGISTER_GUIDS, rbuf, sizeof(rbuf),
					   rbuf, sizeof(rbuf), &ret);
			rh = *(uint64_t *)(rbuf + REG_HANDLE);
			check(st == STATUS_SUCCESS && rh != 0,
			      "RegisterGuids for EnumTraceGuidList(21)");

			st = trace_control(ETW_ENUM_TRACE_GUID_LIST, NULL, 0, NULL, 0, &ret);
			check(st == STATUS_BUFFER_TOO_SMALL && ret >= 16U && (ret % 16U) == 0U,
			      "EnumTraceGuidList(21) reports required 16B-aligned size");

			st = trace_control(ETW_ENUM_TRACE_GUID_LIST, NULL, 0, out_buf,
					   sizeof(out_buf), &ret);
			if (st == STATUS_SUCCESS) {
				for (uint32_t off = 0; off + 16U <= ret; off += 16U) {
					if (memcmp(out_buf + off, list_guid, 16) == 0)
						found = 1;
				}
			}
			check(st == STATUS_SUCCESS && found,
			      "EnumTraceGuidList(21) returns registered provider GUID");
			if (rh)
				close_handle(rh);
		}

		/* EtwReferenceTimeCode (25): validates sizes and returns 16B clock for active logger */
		{
			uint32_t bad_id = 0;
			int64_t clk[2] = { 0, 0 };
			uint8_t wli[WLI_SIZE + 64];
			uint16_t lname[] = { 'G', 'b', 'R', 'e', 'f', 'T', 'i', 'm', 'e', 0 };
			struct ustr lu = { sizeof(lname) - 2, sizeof(lname), 0, lname };
			uint32_t lid = 0;

			check(trace_control(ETW_REFERENCE_TIME, &bad_id, 4, clk, sizeof(clk),
					    &ret) == STATUS_WMI_INSTANCE_NOT_FOUND,
			      "ReferenceTime(25) returns WMI_INSTANCE_NOT_FOUND for logger 0");
			check(trace_control(ETW_REFERENCE_TIME, &bad_id, 4, clk, 8, &ret) ==
			      STATUS_INVALID_PARAMETER,
			      "ReferenceTime(25) rejects non-16B output buffer");

			memset(wli, 0, sizeof(wli));
			*(uint32_t *)(wli + 0x00) = sizeof(wli);
			memcpy(wli + 0x90, &lu, sizeof(lu));
			st = trace_control(ETW_START_LOGGER, wli, sizeof(wli), wli, sizeof(wli),
					   &ret);
			lid = (uint32_t)(*(uint64_t *)(wli + 0x08) & 0xffffU);
			if (st == STATUS_SUCCESS && lid > 0) {
				st = trace_control(ETW_REFERENCE_TIME, &lid, 4, clk, sizeof(clk),
						   &ret);
				check(st == STATUS_SUCCESS && ret == 16U &&
				      clk[0] > 0 && clk[1] > 0,
				      "ReferenceTime(25) returns non-zero StartTime & PerfClock");
				(void)trace_control(ETW_STOP_LOGGER, wli, sizeof(wli),
						    wli, sizeof(wli), &ret);
			} else {
				check(0, "StartLogger for ReferenceTime(25) test");
			}
		}

		/* What does not exist, as measured on Windows 11 */
		{
			uint64_t numbers[] = { 0, 62, 1000 };
			uint8_t nobody[16] = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66 };
			uint32_t cpus;

			for (size_t i = 0; i < sizeof(numbers) / sizeof(numbers[0]); i++)
				check(trace_control(ETW_QUERY_USED_PROC_COUNT, &numbers[i], 8, &cpus, 4, &ret) ==
				      STATUS_INVALID_PARAMETER, "QueryUsedProcessorCount(44) of an unknown session");
			check(trace_control(ETW_QUERY_TRACE_GUID, nobody, 16, out_buf, sizeof(out_buf), &ret) ==
			      STATUS_WMI_GUID_NOT_FOUND, "QueryTraceGuid(22) of an unknown provider");
		}

		/* SendReply(18), RecvReply(19), TrackBinary(26), GroupList(32), GroupInfo(33),
		 * MaxPmcCounter(43), GetPmcSessions(46) */
		{
			uint8_t r72[72];
			uint64_t bad_h = 0;
			uint8_t g16[16] = { 1, 2, 3, 4 };
			uint32_t pmc = 0x55U;

			memset(r72, 0, sizeof(r72));
			*(uint32_t *)(r72 + 0) = 3U;
			*(uint32_t *)(r72 + 4) = sizeof(r72);
			check(trace_control(ETW_SEND_REPLY_DATA_BLOCK, r72, sizeof(r72), NULL, 0,
					    &ret) == STATUS_INVALID_HANDLE,
			      "SendReplyDataBlock(18) returns STATUS_INVALID_HANDLE for unknown reply");
			check(trace_control(ETW_RECV_REPLY_DATA_BLOCK, &bad_h, sizeof(bad_h),
					    out_buf, sizeof(out_buf), &ret) == STATUS_INVALID_HANDLE,
			      "RecvReplyDataBlock(19) returns STATUS_INVALID_HANDLE for bad handle");
			check(trace_control(ETW_TRACK_BINARY, &bad_h, sizeof(bad_h), NULL, 0,
					    &ret) == STATUS_INVALID_HANDLE,
			      "TrackBinary(26) rejects invalid handle");
			check(trace_control(ETW_ENUM_TRACE_GROUP_LIST, NULL, 0, out_buf,
					    sizeof(out_buf), &ret) == STATUS_SUCCESS && ret == 0U,
			      "EnumTraceGroupList(32) returns empty group list cleanly");
			check(trace_control(ETW_GET_TRACE_GROUP_INFO, g16, sizeof(g16), out_buf,
					    sizeof(out_buf), &ret) == STATUS_WMI_GUID_NOT_FOUND,
			      "GetTraceGroupInfo(33) returns WMI_GUID_NOT_FOUND for unknown group");
			check(trace_control(ETW_MAX_PMC_COUNTER, NULL, 0, &pmc, sizeof(pmc),
					    &ret) == STATUS_SUCCESS && ret == 4U && pmc == 0U,
			      "MaxPmcCounter(43) returns 0 cleanly");
			check(trace_control(ETW_GET_PMC_SESSIONS, NULL, 0, out_buf,
					    sizeof(out_buf), &ret) == STATUS_SUCCESS && ret == 0U,
			      "GetPmcSessions(46) returns 0 sessions cleanly");
		}

		/*
		 * Real-time consumer + EVENT_TRACE_NO_PER_PROCESSOR_BUFFERING (0x10000000):
		 * verifies EtwQueryUsedProcessorCount(44) returns 1 for single-stream loggers,
		 * EtwRealtimeConnect(11) connects cleanly, and NtTraceEvent delivers multiple
		 * events into the consumer's buffer slot with ProcessorIndex == 0.
		 */
		{
			uint8_t wli[WLI_SIZE + 64];
			uint16_t lname[] = { 'G', 'b', 'R', 't', 'N', 'o', 'P', 'e', 'r', 'C', 'p', 'u', 0 };
			struct ustr lu = { sizeof(lname) - 2, sizeof(lname), 0, lname };
			uint8_t prov_guid[16] = {
				0x71, 0x72, 0x73, 0x74, 0x10, 0x20, 0x30, 0x40,
				0x50, 0x60, 0x70, 0x80, 0x90, 0xa0, 0xb0, 0xc1
			};
			uint32_t lid = 0, used_cpus = 0;
			uint64_t qh = 0;
			static uint8_t rt_reserve[0x8000] __attribute__((aligned(4096)));
			uint64_t rt_bitmap = 0;
			uint64_t rt_slist[2] = { 0, 0 };
			uint32_t rt_buf_cnt = 0, rt_ev_lost = 0, rt_buf_lost = 0;
			struct {
				uint32_t logger_id;
				uint32_t reserve_sz;
				uint64_t reserve_ptr;
				uint64_t bitmap_ptr;
				uint64_t disc_ev;
				uint64_t data_ev;
				uint64_t buf_list_ptr;
				uint64_t buf_cnt_ptr;
				uint64_t ev_lost_ptr;
				uint64_t buf_lost_ptr;
				uint64_t conn_handle;
				int64_t  ref_time[2];
			} rt_ctx;
			uint8_t enable_blk[120];
			uint8_t reg_buf[REG_BUFFER];
			uint64_t reg_h = 0, data_ev = 0;

			st = service("NtCreateEvent", (uint64_t)(uintptr_t)&data_ev, 0x1f0003U, 0, 1, 0, 0);
			check(st == STATUS_SUCCESS && data_ev != 0,
			      "Create real KEVENT for RealtimeConnect(11)");

			memset(wli, 0, sizeof(wli));
			*(uint32_t *)(wli + 0x00) = sizeof(wli);
			*(uint32_t *)(wli + 0x28) = 2U;                 /* ClientContext: system time */
			*(uint32_t *)(wli + 0x30) = 16U;                /* BufferSize = 16 KiB */
			*(uint32_t *)(wli + 0x40) = 0x10000100U;        /* NO_PER_PROCESSOR_BUFFERING | REAL_TIME_MODE */
			memcpy(wli + 0x90, &lu, sizeof(lu));
			st = trace_control(ETW_START_LOGGER, wli, sizeof(wli), wli, sizeof(wli), &ret);
			lid = (uint32_t)(*(uint64_t *)(wli + 0x08) & 0xffffU);
			check(st == STATUS_SUCCESS && lid > 0,
			      "StartLogger with NO_PER_PROCESSOR_BUFFERING | REAL_TIME_MODE");

			qh = lid;
			st = trace_control(ETW_QUERY_USED_PROC_COUNT, &qh, sizeof(qh),
					   &used_cpus, sizeof(used_cpus), &ret);
			check(st == STATUS_SUCCESS && ret == 4U && used_cpus == 1U,
			      "QueryUsedProcessorCount(44) returns 1 for NO_PER_PROCESSOR_BUFFERING");

			memset(rt_reserve, 0, sizeof(rt_reserve));
			memset(&rt_ctx, 0, sizeof(rt_ctx));
			rt_ctx.logger_id = lid;
			rt_ctx.reserve_sz = sizeof(rt_reserve);
			rt_ctx.reserve_ptr = (uint64_t)(uintptr_t)rt_reserve;
			rt_ctx.bitmap_ptr = (uint64_t)(uintptr_t)&rt_bitmap;
			rt_ctx.data_ev = data_ev;
			rt_ctx.buf_list_ptr = (uint64_t)(uintptr_t)rt_slist;
			rt_ctx.buf_cnt_ptr = (uint64_t)(uintptr_t)&rt_buf_cnt;
			rt_ctx.ev_lost_ptr = (uint64_t)(uintptr_t)&rt_ev_lost;
			rt_ctx.buf_lost_ptr = (uint64_t)(uintptr_t)&rt_buf_lost;
			st = trace_control(ETW_REALTIME_CONNECT, &rt_ctx, sizeof(rt_ctx),
					   &rt_ctx, sizeof(rt_ctx), &ret);
			check(st == STATUS_SUCCESS && ret == sizeof(rt_ctx) && rt_ctx.conn_handle != 0,
			      "RealtimeConnect(11) returns valid connection handle");

			/* Register provider + enable it on this logger + emit 2 events */
			memset(reg_buf, 0, sizeof(reg_buf));
			memcpy(reg_buf, prov_guid, 16);
			*(uint32_t *)(reg_buf + 0x10) = REG_TYPE_EVENT;
			st = trace_control(ETW_REGISTER_GUIDS, reg_buf, sizeof(reg_buf),
					   reg_buf, sizeof(reg_buf), &ret);
			reg_h = *(uint64_t *)(reg_buf + REG_HANDLE);

			memset(enable_blk, 0, sizeof(enable_blk));
			*(uint32_t *)(enable_blk + 0x00) = 3U;          /* EtwNotificationTypeEnable */
			*(uint32_t *)(enable_blk + 0x04) = sizeof(enable_blk);
			memcpy(enable_blk + 0x28, prov_guid, 16);       /* DestinationGuid */
			*(uint32_t *)(enable_blk + 72 + 0x00) = 1U;     /* IsEnabled = 1 */
			*(uint8_t *)(enable_blk + 72 + 0x04) = 4U;      /* Level = INFO */
			*(uint16_t *)(enable_blk + 72 + 0x06) = (uint16_t)lid;
			st = trace_control(ETW_SEND_DATA_BLOCK, enable_blk, sizeof(enable_blk),
					   enable_blk, sizeof(enable_blk), &ret);
			check(st == STATUS_SUCCESS && reg_h != 0,
			      "Enable provider GUID on real-time logger");

			if (st == STATUS_SUCCESS && reg_h != 0 && rt_ctx.conn_handle != 0) {
				check(send_event(reg_h, 0x11223344U) == STATUS_SUCCESS && send_event(reg_h, 0x55667788U) == STATUS_SUCCESS,
				      "two events of the provider");
				check(flush_session(lid) == STATUS_SUCCESS, "FlushLogger(5)");

				uint16_t proc_idx = *(uint16_t *)(rt_reserve + 0x28);
				uint32_t saved_off = *(uint32_t *)(rt_reserve + 0x04);
				int got_ev1 = 0, got_ev2 = 0;

				for (uint32_t p = 0x48U; p + 4U <= sizeof(rt_reserve); p += 4U) {
					uint32_t w = *(uint32_t *)(rt_reserve + p);
					if (w == 0x11223344U)
						got_ev1 = 1;
					if (w == 0x55667788U)
						got_ev2 = 1;
				}
				check(rt_buf_cnt >= 1U && rt_bitmap != 0 && proc_idx == 0U &&
				      saved_off > 0x48U && got_ev1 && got_ev2,
				      "Realtime multi-event delivery uses ProcessorIndex=0 and delivers both payloads");
				check(*(uint64_t *)(rt_reserve + 0x48 + 0x10) > 0x01d0000000000000ULL,
				      "an event has the time of the clock that its session asked for");
				check_reader_pages(lid, reg_h, rt_reserve, &rt_bitmap);
				check_reader_signal(lid, reg_h, data_ev, rt_slist, &rt_bitmap);
			}
			if (rt_ctx.conn_handle) {
				uint64_t ch = rt_ctx.conn_handle;

				st = trace_control(ETW_REALTIME_DISCONNECT, &ch, sizeof(ch),
						   NULL, 0, &ret);
				check(st == STATUS_SUCCESS, "RealtimeDisconnect(14) succeeds cleanly");
			}
			if (reg_h)
				close_handle(reg_h);
			if (data_ev)
				close_handle(data_ev);
			if (lid > 0)
				(void)trace_control(ETW_STOP_LOGGER, wli, sizeof(wli),
						    wli, sizeof(wli), &ret);
		}
	}

	check_wishes();
	check_driver();
	check_boot_sessions();
	close_handle(event);
	printf("%d failures\n", g_failures);
	return g_failures ? 1 : 0;
}
