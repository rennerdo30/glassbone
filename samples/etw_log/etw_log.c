// SPDX-License-Identifier: GPL-2.0-only
/*
 * Log files of event tracing sessions: the header tells how many buffers follow and how large they are, all events are in there in their
 * order, a circular file keeps the newest ones, and a session that only collects writes nothing before it is asked to. Whether Windows
 * can read such a file is checked by hand, with its tracerpt.exe.
 */
#include <unistd.h>

#include "../common/nt_compare.h"

#define START              1U
#define STOP               2U
#define QUERY              3U
#define UPDATE             4U
#define FLUSH              5U
#define TO_REAL_TIME       7U
#define REGISTER           15U
#define SEND_DATA_BLOCK    17U
#define EVENT_OF_A_PROVIDER 0x300U
#define TO_FILE            1U
#define CIRCULAR           2U
#define REAL_TIME          0x100U
#define IN_MEMORY          0x400U
#define SIZE_IN_KBYTES     0x2000U
#define ONE_STREAM         0x10000000U
#define BUFFER_KBYTES      4U
#define BUFFER_BYTES       (BUFFER_KBYTES * 1024U)
#define MOST_BUFFERS       64U
#define BUFFER_HEADER      0x48U
#define SYSTEM_HEADER      0x20U
#define EVENT_HEADER_BYTES 0x50U
#define EVENT_NUMBER_AT    0x28U /* EventDescriptor.Id */
#define MARK_OF_AN_EVENT   0xC013U
#define LOG_HEADER_KIND    4U
#define SESSION_BLOCK      0xB0U
#define NO_SUCH_FILE       0xC0000034U
#define MANY_EVENTS        400U

static const uint8_t g_provider[16] = { 0x31, 0x62, 0x74, 0x4c, 0x6f, 0x67, 0x46, 0x69, 0x6c, 0x65, 1, 2, 3, 4, 5, 6 };
static unsigned int g_failures;
static uint8_t g_file[MOST_BUFFERS * BUFFER_BYTES];

static void check(int ok, const char *what)
{
	printf("%s %s\n", ok ? "PASS" : "FAIL", what);
	g_failures += !ok;
}

static struct nt_text text(uint16_t *room, size_t most, const char *from)
{
	struct nt_text t = { .text = PTR(room) };
	size_t i;

	for (i = 0; from[i] && i + 1 < most; i++)
		room[i] = (uint8_t)from[i];
	room[i] = 0;
	t.length = (uint16_t)(2 * i);
	t.room = (uint16_t)(2 * i + 2);
	return t;
}

static uint32_t control(uint32_t what, void *in, uint32_t in_bytes, void *out, uint32_t out_bytes)
{
	uint32_t got = 0;

	return CALL("NtTraceControl", what, PTR(in), in_bytes, PTR(out), out_bytes, PTR(&got));
}

/* WMI_LOGGER_INFORMATION */
struct session {
	uint8_t block[SESSION_BLOCK];
	uint16_t name[32], file[64];
	uint32_t id;
};

static uint32_t begin(struct session *s, const char *name, const char *file, uint32_t mode, uint32_t most_kbytes)
{
	struct nt_text n = text(s->name, 32, name), f = text(s->file, 64, file);
	uint32_t st;

	memset(s->block, 0, sizeof(s->block));
	*(uint32_t *)s->block = sizeof(s->block);
	*(uint32_t *)(s->block + 0x28) = 2; /* system time */
	*(uint32_t *)(s->block + 0x30) = BUFFER_KBYTES;
	*(uint32_t *)(s->block + 0x3c) = most_kbytes;
	*(uint32_t *)(s->block + 0x40) = mode | ONE_STREAM | (most_kbytes ? SIZE_IN_KBYTES : 0);
	memcpy(s->block + 0x80, &f, sizeof(f));
	memcpy(s->block + 0x90, &n, sizeof(n));
	st = control(START, s->block, sizeof(s->block), s->block, sizeof(s->block));
	s->id = *(uint16_t *)(s->block + 8);
	return st;
}

static uint32_t tell(struct session *s, uint32_t what, const char *file)
{
	struct nt_text f = text(s->file, 64, file);

	memset(s->block, 0, sizeof(s->block));
	*(uint32_t *)s->block = sizeof(s->block);
	*(uint64_t *)(s->block + 8) = s->id;
	if (f.length)
		memcpy(s->block + 0x80, &f, sizeof(f));
	return control(what, s->block, sizeof(s->block), s->block, sizeof(s->block));
}

static uint64_t provider(void)
{
	uint8_t block[0xa0] = { 0 };

	memcpy(block, g_provider, sizeof(g_provider));
	block[0x10] = 3; /* a provider of events */
	return control(REGISTER, block, sizeof(block), block, sizeof(block)) ? 0 : *(uint64_t *)(block + 0x18);
}

static uint32_t enable(uint32_t session)
{
	uint8_t block[120] = { 3 }, answer[72];

	*(uint32_t *)(block + 4) = sizeof(block);
	memcpy(block + 0x28, g_provider, sizeof(g_provider));
	*(uint32_t *)(block + 0x48) = 1;
	block[0x4c] = 5; /* level */
	*(uint16_t *)(block + 0x4e) = (uint16_t)session;
	return control(SEND_DATA_BLOCK, block, sizeof(block), answer, sizeof(answer));
}

static void send(uint64_t from, uint32_t first, uint32_t count)
{
	struct { uint64_t at; uint32_t bytes, type; } piece;
	struct { uint8_t header[EVENT_HEADER_BYTES]; uint32_t unknown, pieces; uint64_t list, rest[3]; } ask;
	uint64_t data[8] = { 0 };
	uint32_t i;

	for (i = first; i < first + count; i++) {
		memset(&ask, 0, sizeof(ask));
		*(uint16_t *)(ask.header + EVENT_NUMBER_AT) = (uint16_t)i;
		data[0] = i;
		piece.at = PTR(data);
		piece.bytes = sizeof(data);
		piece.type = 0;
		ask.pieces = 1;
		ask.list = PTR(&piece);
		CALL("NtTraceEvent", from, EVENT_OF_A_PROVIDER, sizeof(ask), PTR(&ask));
	}
}

static uint32_t open_file(const char *name, uint32_t access, uint32_t options, uint64_t *h)
{
	uint16_t room[64];
	struct nt_text path = text(room, 64, name);
	struct nt_object_attributes oa = { .length = sizeof(oa), .name = PTR(&path), .flags = 0x40 };
	uint64_t io[2] = { 0 };

	return CALL("NtCreateFile", PTR(h), access, PTR(&oa), PTR(io), 0, 0, 7, 1, options, 0, 0);
}

static void remove_file(const char *name)
{
	uint64_t h = 0;

	if (!open_file(name, 0x110000, 0x1020 /* delete on close */, &h))
		CALL("NtClose", h);
}

static uint32_t read_file(const char *name)
{
	uint64_t h = 0, io[2] = { 0 }, at = 0;

	memset(g_file, 0, sizeof(g_file));
	if (open_file(name, 0x120089, 0x20, &h))
		return 0;
	CALL("NtReadFile", h, 0, 0, 0, PTR(io), PTR(g_file), sizeof(g_file), PTR(&at), 0);
	CALL("NtClose", h);
	return (uint32_t)io[1];
}

/* What is in the file: how many events of ours, the lowest and highest number, and whether each buffer has them in their order */
struct content {
	uint32_t events, lowest, highest, in_order, data_right;
};

static struct content look(uint32_t bytes)
{
	struct content c = { .lowest = UINT32_MAX, .in_order = 1, .data_right = 1 };
	uint32_t b, at, last;

	for (b = BUFFER_BYTES; b + BUFFER_BYTES <= bytes; b += BUFFER_BYTES) {
		const uint32_t used = *(uint32_t *)(g_file + b + 0x30);

		last = 0;
		for (at = BUFFER_HEADER; at + EVENT_HEADER_BYTES <= used && used <= BUFFER_BYTES;) {
			const uint8_t *e = g_file + b + at;
			const uint16_t size = *(const uint16_t *)e, kind = *(const uint16_t *)(e + 2);
			const uint16_t number = *(const uint16_t *)(e + EVENT_NUMBER_AT);

			if (size < EVENT_HEADER_BYTES)
				break;
			if (kind == MARK_OF_AN_EVENT && !memcmp(e + 0x18, g_provider, sizeof(g_provider))) {
				c.events++;
				c.in_order &= number > last;
				c.data_right &= *(const uint64_t *)(e + size - 64) == number;
				last = number;
				if (number < c.lowest)
					c.lowest = number;
				if (number > c.highest)
					c.highest = number;
			}
			at += (size + 7U) & ~7U;
		}
	}
	return c;
}

static const uint8_t *log_header(void)
{
	return g_file + BUFFER_HEADER + SYSTEM_HEADER;
}

static void test_whole_file(uint64_t from)
{
	static const char name[] = "\\??\\C:\\gb_etw_whole.etl";
	struct session s;
	struct content c;
	uint32_t bytes, st;

	remove_file(name);
	st = begin(&s, "GbLogWhole", name + 4, TO_FILE, 0);
	check(!st && s.id, "a session with a log file begins");
	check(!enable(s.id), "it wants our events");
	send(from, 1, MANY_EVENTS);
	check(!tell(&s, STOP, ""), "it ends");
	bytes = read_file(name);
	c = look(bytes);
	check(bytes >= 2 * BUFFER_BYTES && !(bytes % BUFFER_BYTES), "the file is a row of whole buffers");
	check(*(uint16_t *)(g_file + 0x36) == LOG_HEADER_KIND, "the first one is the header's");
	check(*(uint32_t *)log_header() == BUFFER_BYTES && *(uint32_t *)(log_header() + 0x24) == bytes / BUFFER_BYTES,
	      "the header has the size and number of buffers");
	check(*(int64_t *)(log_header() + 0x10) > *(int64_t *)(log_header() + 0x100), "and an end behind the start");
	check(c.events == MANY_EVENTS && c.lowest == 1 && c.highest == MANY_EVENTS, "no event is missing");
	check(c.in_order && c.data_right, "they are in their order and have their data");
	remove_file(name);
}

static void test_circular_file(uint64_t from)
{
	static const char name[] = "\\??\\C:\\gb_etw_circle.etl";
	const uint32_t kbytes = 4 * BUFFER_KBYTES;
	struct session s;
	struct content c;
	uint32_t bytes, i;

	remove_file(name);
	check(!begin(&s, "GbLogCircle", name + 4, CIRCULAR, kbytes) && !enable(s.id), "a session with a circular file");
	for (i = 0; i < 4; i++) {
		send(from, 1 + i * (MANY_EVENTS / 4), MANY_EVENTS / 4);
		tell(&s, FLUSH, "");
	}
	tell(&s, STOP, "");
	bytes = read_file(name);
	c = look(bytes);
	check(bytes == kbytes * 1024, "the file is not larger than allowed");
	check(c.highest == MANY_EVENTS && c.lowest > 1 && c.events < MANY_EVENTS, "it has the newest events");
	remove_file(name);
}

static void test_memory(uint64_t from)
{
	static const char name[] = "\\??\\C:\\gb_etw_memory.etl";
	struct session s;
	struct content c;
	uint64_t h = 0;

	remove_file(name);
	check(!begin(&s, "GbLogMemory", "", IN_MEMORY, 0) && !enable(s.id), "a session that only collects");
	send(from, 1, 20);
	check(open_file(name, 0x120089, 0x20, &h) == NO_SUCH_FILE, "it writes nothing by itself");
	check(!tell(&s, FLUSH, name + 4), "it writes what it has when it is asked to");
	c = look(read_file(name));
	check(c.events == 20 && c.lowest == 1 && c.highest == 20, "all events are there");
	tell(&s, STOP, "");
	remove_file(name);
}

/* As sechost.dll asks: the block has only what changes */
static uint32_t change(struct session *s, uint32_t what, uint32_t mode)
{
	memset(s->block, 0, sizeof(s->block));
	*(uint32_t *)s->block = sizeof(s->block);
	*(uint64_t *)(s->block + 8) = s->id;
	*(uint32_t *)(s->block + 0x40) = mode;
	return control(what, s->block, sizeof(s->block), s->block, sizeof(s->block));
}

static uint32_t mode_of(struct session *s)
{
	return change(s, QUERY, 0) ? 0 : *(uint32_t *)(s->block + 0x40);
}

/* EVENT_TRACE_CONTROL_UPDATE switches real time on and off, EVENT_TRACE_CONTROL_CONVERT_TO_REALTIME also gives the file up. */
static void test_to_real_time(uint64_t from)
{
	static const char name[] = "\\??\\C:\\gb_etw_change.etl";
	const uint32_t to_file = TO_FILE | ONE_STREAM;
	struct session s;
	struct content c;
	uint64_t h = 0;

	remove_file(name);
	check(!begin(&s, "GbLogChange", name + 4, TO_FILE, 0) && !enable(s.id), "a session with a file that will change");
	check(!change(&s, UPDATE, REAL_TIME) && mode_of(&s) == (to_file | REAL_TIME), "readers can have it, too");
	check(!change(&s, UPDATE, 0) && mode_of(&s) == to_file, "and not any more");
	send(from, 1, 20);
	check(!change(&s, TO_REAL_TIME, REAL_TIME), "from now on it is only for readers");
	check(mode_of(&s) == (REAL_TIME | ONE_STREAM), "it says so");
	send(from, 21, 20);
	tell(&s, FLUSH, "");
	c = look(read_file(name));
	check(c.events == 20 && c.lowest == 1 && c.highest == 20, "the file has what came before");
	remove_file(name);
	check(open_file(name, 0x120089, 0x20, &h) == NO_SUCH_FILE, "nobody holds the file any more");
	check(change(&s, TO_REAL_TIME, REAL_TIME), "it cannot change twice");
	check(!tell(&s, STOP, ""), "it ends without a file");
	check(open_file(name, 0x120089, 0x20, &h) == NO_SUCH_FILE, "and makes no new one");
}

int main(void)
{
	uint64_t from;

	if (!start()) {
		perror("/dev/glassbone");
		return 2;
	}
	from = provider();
	check(from != 0, "a provider");
	test_whole_file(from);
	test_circular_file(from);
	test_memory(from);
	test_to_real_time(from);
	printf("etw_log: %u failures\n", g_failures);
	return g_failures != 0;
}
