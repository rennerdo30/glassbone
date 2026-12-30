// SPDX-License-Identifier: GPL-2.0-only
/*
 * Named pipes, told line by line: every call, its status, its status block and the data.
 *
 * The same source runs on Windows 11, where it calls ntdll, and against glassbone.ko, where it calls
 * the kernel's services. pipe_services.expected is what Windows 11 x64 prints. The kernel has to print
 * the same.
 *
 * Windows: cl /O2 pipe_services.c, then pipe_services.exe > pipe_services.expected
 * Linux:   cc -O2 -Wall -Wextra -I../../include -o pipe_services pipe_services.c
 *          ./pipe_services pipe_services.expected
 */
#ifndef _WIN32
#define _GNU_SOURCE
#endif
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PTR(p) ((uint64_t)(uintptr_t)(p))
#define CALL(name, ...) call(name, (uint64_t[14]){ __VA_ARGS__ })

#ifdef _WIN32
#include <windows.h>

typedef LONG (NTAPI *nt_call)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t,
			      uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);

static uint32_t call(const char *name, const uint64_t *a)
{
	nt_call f = (nt_call)GetProcAddress(GetModuleHandleA("ntdll.dll"), name);

	return f ? (uint32_t)f(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9], a[10], a[11], a[12], a[13]) :
		   0xC0000139U;
}

static int start(void)
{
	return 1;
}

static uint64_t process_id(void)
{
	return GetCurrentProcessId();
}
#else
#include <fcntl.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include "glassbone_uapi.h"

static int g_fd;

static uint32_t call(const char *name, const uint64_t *a)
{
	struct gb_service_lookup lookup = { 0 };
	struct gb_service_call request = { 0 };
	size_t n = sizeof(request.args) / sizeof(request.args[0]);

	if (!strcmp(name, "NtClose")) {
		struct gb_handle_op op = { .op = GB_HANDLE_OP_CLOSE, .handle = a[0] };

		return ioctl(g_fd, GLASSBONE_IOC_HANDLE, &op) ? 0xC0000001U : (uint32_t)op.nt_status;
	}
	snprintf(lookup.name, sizeof(lookup.name), "%s", name);
	if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_LOOKUP, &lookup) || lookup.service < 0)
		return 0xC0000139U;
	request.service = (uint32_t)lookup.service;
	memcpy(request.args, a, (n < 14 ? n : 14) * sizeof(*a));
	return ioctl(g_fd, GLASSBONE_IOC_SERVICE_CALL, &request) ? 0xC0000001U : (uint32_t)request.nt_status;
}

static int start(void)
{
	g_fd = open("/dev/glassbone", O_RDWR | O_CLOEXEC);
	return g_fd >= 0;
}

static uint64_t process_id(void)
{
	return (uint64_t)getpid() * 4;
}
#endif

/* ---- What is printed, or compared with the lines of Windows ---- */

static FILE *g_expected;
static unsigned int g_same, g_different;

static void say(const char *format, ...)
{
	char line[600], wanted[600];
	va_list ap;

	va_start(ap, format);
	vsnprintf(line, sizeof(line), format, ap);
	va_end(ap);
	if (!g_expected) {
		printf("%s\n", line);
		return;
	}
	if (!fgets(wanted, sizeof(wanted), g_expected))
		snprintf(wanted, sizeof(wanted), "(no more lines)");
	wanted[strcspn(wanted, "\r\n")] = 0;
	if (!strcmp(line, wanted)) {
		g_same++;
		return;
	}
	g_different++;
	printf("FAIL got:     %s\n     Windows: %s\n", line, wanted);
}

/* ---- Calls ---- */

#define UNTOUCHED     0x5555U
#define SYNCHRONIZE_  0x00100000U
#define GENERIC_RW    0xC0100000U /* read, write, synchronize */
#define GENERIC_R     0x80100000U
#define GENERIC_W     0x40100000U
#define WRITE_ATTRS   0x00000100U
#define FULL          0x001F01FFU
#define SYNC_NONALERT 0x20U
#define OPEN_         1U
#define CREATE_       2U
#define OPEN_IF       3U
#define BYTES         0U
#define MESSAGES      1U
#define WAITING       0U
#define COMPLETING    1U
#define NO_LIMIT      0xFFFFFFFFU

#define FSCTL_DISCONNECT   0x110004U
#define FSCTL_LISTEN       0x110008U
#define FSCTL_PEEK         0x11400CU
#define FSCTL_TRANSCEIVE   0x11C017U
#define FSCTL_WAIT         0x110018U
#define FSCTL_IMPERSONATE  0x11001CU
#define FSCTL_GET_PIPE     0x110028U /* an attribute of the pipe */
#define FSCTL_GET_CONN     0x110030U /* one of the connection */
#define FSCTL_GET_HANDLE   0x110038U /* one of the handle */
#define FSCTL_CLIENT       0x110024U
#define FSCTL_CLIENT_V2    0x110054U
#define FSCTL_NO_ACTING    0x110044U /* the server cannot impersonate any more */
#define THIS_THREAD        (~0ULL - 1)

struct ustr {
	uint16_t length, room;
	uint32_t pad;
	uint64_t text;
};

struct oattr {
	uint32_t length, pad;
	uint64_t root, name;
	uint32_t flags, pad2;
	uint64_t sd, qos;
};

struct iosb {
	uint64_t status, info;
};

static char g_dir[80]; /* a part of the names that is different in each run */
static uint16_t g_wide[300];
static struct ustr g_name;

static uint64_t name_oa(struct oattr *oa, uint64_t root, const char *name, uint32_t flags)
{
	size_t i;

	for (i = 0; name && name[i]; i++)
		g_wide[i] = (uint8_t)name[i];
	if (!name)
		i = 0;
	g_name.length = (uint16_t)(i * 2);
	g_name.room = g_name.length;
	g_name.text = PTR(g_wide);
	memset(oa, 0, sizeof(*oa));
	oa->length = sizeof(*oa);
	oa->root = root;
	oa->name = PTR(&g_name);
	oa->flags = 0x40 | flags;
	return PTR(oa);
}

static const char *pipe_name(const char *leaf)
{
	static char full[200];

	snprintf(full, sizeof(full), "\\??\\pipe\\%s%s", g_dir, leaf);
	return full;
}

struct shape {
	uint32_t type, read_mode, completion, max, in, out;
};

static uint64_t g_security; /* of the pipes that are made now */

static uint64_t create(const char *what, const char *leaf, uint32_t access, uint32_t share, uint32_t disposition,
		       uint32_t options, struct shape s)
{
	int64_t timeout = -500000; /* 50 ms */
	struct iosb io = { UNTOUCHED, UNTOUCHED };
	struct oattr oa;
	uint64_t h = 0;
	uint32_t st;

	name_oa(&oa, 0, pipe_name(leaf), 0);
	oa.sd = g_security;
	st = CALL("NtCreateNamedPipeFile", PTR(&h), access, PTR(&oa), PTR(&io), share, disposition, options, s.type, s.read_mode, s.completion, s.max, s.in, s.out, PTR(&timeout));

	say("%s: create %08x block %x/%x", what, st, (uint32_t)io.status, (uint32_t)io.info);
	return st >> 31 ? 0 : h;
}

static uint64_t connect_as(const char *what, const char *leaf, uint32_t access, uint32_t share, uint32_t options)
{
	struct iosb io = { UNTOUCHED, UNTOUCHED };
	struct oattr oa;
	uint64_t h = 0;
	uint32_t st = CALL("NtOpenFile", PTR(&h), access, name_oa(&oa, 0, pipe_name(leaf), 0), PTR(&io), share, options);

	say("%s: open %08x block %x/%x", what, st, (uint32_t)io.status, (uint32_t)io.info);
	return st >> 31 ? 0 : h;
}

static void shut(uint64_t *h)
{
	if (*h)
		CALL("NtClose", *h);
	*h = 0;
}

struct request {
	struct iosb io;
	uint64_t event;
	uint8_t data[64];
	uint32_t length;
};

#define REQUESTS 12
static struct request g_requests[REQUESTS];

static struct request *fresh(int n)
{
	struct request *r = &g_requests[n];

	if (!r->event)
		CALL("NtCreateEvent", PTR(&r->event), 0x1F0003, 0, 0, 0);
	CALL("NtResetEvent", r->event, 0);
	r->io.status = UNTOUCHED;
	r->io.info = UNTOUCHED;
	memset(r->data, '.', sizeof(r->data));
	return r;
}

static const char *shown(const struct request *r)
{
	static char text[80];
	const uint32_t n = (uint32_t)r->io.info;
	uint32_t i;

	if ((uint32_t)r->io.status == UNTOUCHED || n > sizeof(r->data))
		return "";
	text[0] = ' ';
	text[1] = '\'';
	for (i = 0; i < n; i++)
		text[2 + i] = r->data[i] >= 32 && r->data[i] < 127 ? (char)r->data[i] : '?';
	text[2 + n] = '\'';
	text[3 + n] = 0;
	return text;
}

/* Whether the event of a request is set; it stays as it is. */
static int is_set(const struct request *r)
{
	int64_t now = 0;

	return !CALL("NtWaitForSingleObject", r->event, 0, PTR(&now));
}

static void state(const char *what, int n, int with_data)
{
	const struct request *r = &g_requests[n];

	say("%s: block %x/%x event %d%s", what, (uint32_t)r->io.status, (uint32_t)r->io.info, is_set(r),
	    with_data ? shown(r) : "");
}

static void rd(const char *what, uint64_t h, int n, uint32_t length)
{
	struct request *r = fresh(n);
	uint32_t st = CALL("NtReadFile", h, r->event, 0, 0, PTR(&r->io), PTR(r->data), length, 0, 0);

	say("%s: read %u %08x block %x/%x event %d%s", what, length, st, (uint32_t)r->io.status, (uint32_t)r->io.info,
	    is_set(r), shown(r));
}

static void wr(const char *what, uint64_t h, int n, const char *text)
{
	struct request *r = fresh(n);
	uint32_t length = (uint32_t)strlen(text), st;

	memcpy(r->data, text, length);
	st = CALL("NtWriteFile", h, r->event, 0, 0, PTR(&r->io), PTR(r->data), length, 0, 0);
	say("%s: write %u %08x block %x/%x event %d", what, length, st, (uint32_t)r->io.status, (uint32_t)r->io.info, is_set(r));
}

static void control(const char *what, uint64_t h, int n, uint32_t code, const void *in, uint32_t in_length, uint32_t out_length)
{
	struct request *r = fresh(n);
	uint32_t st = CALL("NtFsControlFile", h, r->event, 0, 0, PTR(&r->io), code, PTR(in), in_length, PTR(r->data), out_length);

	say("%s: control %x %08x block %x/%x event %d", what, code, st, (uint32_t)r->io.status, (uint32_t)r->io.info, is_set(r));
}

static void listen_(const char *what, uint64_t h, int n)
{
	control(what, h, n, FSCTL_LISTEN, NULL, 0, 0);
}

static void peek(const char *what, uint64_t h, uint32_t room)
{
	struct {
		uint32_t state, available, messages, length;
		char data[40];
	} p;
	struct iosb io = { UNTOUCHED, UNTOUCHED };
	uint32_t st;

	memset(&p, 0, sizeof(p));
	st = CALL("NtFsControlFile", h, 0, 0, 0, PTR(&io), FSCTL_PEEK, 0, 0, PTR(&p), room);
	say("%s: peek %u %08x block %x/%x state %u available %u messages %u length %u '%s'", what, room, st,
	    (uint32_t)io.status, (uint32_t)io.info, p.state, p.available, p.messages, p.length, p.data);
}

static void info(const char *what, uint64_t h, uint32_t class, uint32_t length)
{
	struct iosb io = { UNTOUCHED, UNTOUCHED };
	uint32_t v[24] = { 0 }, st, i;
	char text[300];
	int at = 0;

	st = CALL("NtQueryInformationFile", h, PTR(&io), PTR(v), length, class);
	for (i = 0; i < length / 4 && i < 24; i++)
		at += snprintf(text + at, sizeof(text) - (size_t)at, " %x", v[i]);
	text[at] = 0;
	say("%s: information %u %08x block %x/%x%s", what, class, st, (uint32_t)io.status, (uint32_t)io.info, text);
}

static void local(const char *what, uint64_t h)
{
	info(what, h, 24, 40);
}

static void modes(const char *what, uint64_t h, uint32_t read_mode, uint32_t completion)
{
	struct iosb io = { UNTOUCHED, UNTOUCHED };
	uint32_t v[2] = { read_mode, completion };
	uint32_t st = CALL("NtSetInformationFile", h, PTR(&io), PTR(v), sizeof(v), 23);

	say("%s: modes %u,%u %08x block %x/%x", what, read_mode, completion, st, (uint32_t)io.status, (uint32_t)io.info);
}

static void cancel(const char *what, uint64_t h, int n)
{
	struct iosb io = { UNTOUCHED, UNTOUCHED };
	uint32_t st = CALL("NtCancelIoFileEx", h, n < 0 ? 0 : PTR(&g_requests[n].io), PTR(&io));

	say("%s: cancel %08x block %x/%x", what, st, (uint32_t)io.status, (uint32_t)io.info);
}

static const struct shape byte_pipe = { BYTES, BYTES, WAITING, NO_LIMIT, 4096, 4096 };
static const struct shape message_pipe = { MESSAGES, MESSAGES, WAITING, NO_LIMIT, 4096, 4096 };

/* A connected pair, without lines of its own as long as nothing goes wrong */
static void pair(const char *leaf, struct shape s, uint64_t *server, uint64_t *client)
{
	*server = create(leaf, leaf, GENERIC_RW | WRITE_ATTRS, 3, OPEN_IF, 0, s);
	*client = connect_as(leaf, leaf, GENERIC_RW | WRITE_ATTRS, 3, 0);
	if (s.read_mode == MESSAGES)
		modes(leaf, *client, MESSAGES, s.completion);
}

/* ---- The tests ---- */

static void test_names(void)
{
	struct shape two = byte_pipe, roomless = byte_pipe, bad;
	uint64_t a, b, c;
	struct iosb io = { UNTOUCHED, UNTOUCHED };
	struct oattr oa;
	uint64_t h = 0;
	uint32_t st;

	say("== names and instances");
	connect_as("nothing there", "none", GENERIC_RW, 3, 0);
	a = create("open what is not there", "one", GENERIC_RW, 3, OPEN_, 0, byte_pipe);
	shut(&a);
	two.max = 2;
	a = create("first of two", "one", GENERIC_RW, 3, CREATE_, 0, two);
	b = create("create it again", "one", GENERIC_RW, 3, CREATE_, 0, two);
	shut(&b);
	b = create("another access", "one", GENERIC_R, 3, OPEN_IF, 0, two);
	shut(&b);
	b = create("another share", "one", GENERIC_RW, 1, OPEN_IF, 0, two);
	shut(&b);
	bad = two;
	bad.type = MESSAGES;
	b = create("another type", "one", GENERIC_RW, 3, OPEN_IF, 0, bad);
	shut(&b);
	bad = two;
	bad.max = 5;
	b = create("another limit", "ONE", GENERIC_RW, 3, OPEN_IF, 0, bad);
	c = create("third of two", "one", GENERIC_RW, 3, OPEN_IF, 0, two);
	shut(&c);
	info("limit", b, 24, 40);
	shut(&b);
	b = create("a place is free again", "one", GENERIC_RW, 3, OPEN_, 0, two);
	shut(&a);
	shut(&b);
	connect_as("all gone", "one", GENERIC_RW, 3, 0);

	a = create("an end that only keeps the name", "keep", SYNCHRONIZE_ | 0x80, 3, CREATE_, 0, byte_pipe);
	local("its state", a);
	c = connect_as("no client gets it", "keep", GENERIC_RW, 3, 0);
	shut(&c);
	b = create("a real one", "keep", GENERIC_RW, 3, OPEN_IF, 0, byte_pipe);
	c = connect_as("this one has a client", "keep", GENERIC_RW, 3, 0);
	local("the first", a);
	local("the second", b);
	shut(&c);
	shut(&b);
	listen_("the first listens", a, 0);
	local("now it is free as well", a);
	shut(&a);

	bad = byte_pipe;
	bad.read_mode = MESSAGES;
	a = create("messages from bytes", "two", GENERIC_RW, 3, CREATE_, 0, bad);
	shut(&a);
	bad = byte_pipe;
	bad.max = 0;
	a = create("no instance", "two", GENERIC_RW, 3, CREATE_, 0, bad);
	shut(&a);
	a = create("share nothing", "two", GENERIC_RW, 0, CREATE_, 0, byte_pipe);
	shut(&a);
	a = create("share delete", "two", GENERIC_RW, 7, CREATE_, 0, byte_pipe);
	shut(&a);
	a = create("overwrite", "two", GENERIC_RW, 3, 4, 0, byte_pipe);
	shut(&a);
	roomless.in = 0;
	roomless.out = 0;
	a = create("no room", "two", GENERIC_RW, 3, CREATE_, 0, roomless);
	local("no room", a);
	shut(&a);

	a = create("only in", "dir", GENERIC_R, 2, CREATE_, 0, byte_pipe);
	b = connect_as("read from it", "dir", GENERIC_R, 3, 0);
	shut(&b);
	b = connect_as("write to it", "dir", GENERIC_W, 3, 0);
	local("server of an inbound pipe", a);
	local("client of an inbound pipe", b);
	shut(&b);
	shut(&a);

	st = CALL("NtOpenFile", PTR(&h), SYNCHRONIZE_ | 1, name_oa(&oa, 0, "\\??\\pipe\\", 0), PTR(&io), 3, SYNC_NONALERT);
	say("the folder of all pipes: open %08x block %x/%x", st, (uint32_t)io.status, (uint32_t)io.info);
	shut(&h);
	st = CALL("NtOpenFile", PTR(&h), SYNCHRONIZE_ | 0x80, name_oa(&oa, 0, "\\Device\\NamedPipe", 0), PTR(&io), 3, SYNC_NONALERT);
	say("the device: open %08x block %x/%x", st, (uint32_t)io.status, (uint32_t)io.info);
	shut(&h);
}

static void test_connecting(void)
{
	uint64_t s, c, d;

	say("== connecting");
	s = create("server", "conn", GENERIC_RW, 3, CREATE_, 0, byte_pipe);
	rd("before anybody comes", s, 0, 8);
	wr("before anybody comes", s, 0, "x");
	peek("before anybody comes", s, 56);
	local("listening", s);
	c = connect_as("a client without a listener", "conn", GENERIC_RW, 3, 0);
	d = connect_as("a second client", "conn", GENERIC_RW, 3, 0);
	shut(&d);
	listen_("listen when connected", s, 0);
	local("connected server", s);
	local("connected client", c);
	info("server modes", s, 23, 8);
	info("client modes", c, 23, 8);
	listen_("a client listens", c, 0);
	control("a client disconnects", c, 0, FSCTL_DISCONNECT, NULL, 0, 0);
	shut(&c);
	local("the client has gone", s);
	listen_("listen when it has gone", s, 0);
	rd("read when it has gone", s, 0, 8);
	wr("write when it has gone", s, 0, "x");
	peek("peek when it has gone", s, 56);
	d = connect_as("no new client before a disconnect", "conn", GENERIC_RW, 3, 0);
	shut(&d);
	control("disconnect", s, 0, FSCTL_DISCONNECT, NULL, 0, 0);
	control("disconnect twice", s, 0, FSCTL_DISCONNECT, NULL, 0, 0);
	local("disconnected", s);
	rd("read when disconnected", s, 0, 8);
	wr("write when disconnected", s, 0, "x");
	peek("peek when disconnected", s, 56);
	d = connect_as("no client yet", "conn", GENERIC_RW, 3, 0);
	shut(&d);
	listen_("listen", s, 1);
	listen_("listen twice", s, 2);
	c = connect_as("a client comes", "conn", GENERIC_RW, 3, 0);
	state("the first listener", 1, 0);
	state("the second listener", 2, 0);
	control("throw the client out", s, 0, FSCTL_DISCONNECT, NULL, 0, 0);
	local("a client that was thrown out", c);
	rd("it reads", c, 0, 8);
	wr("it writes", c, 0, "x");
	shut(&c);
	listen_("listen once more", s, 1);
	cancel("cancel the listener", s, 1);
	state("the cancelled listener", 1, 0);
	listen_("listen a last time", s, 1);
	shut(&s);
	state("the listener of a closed server", 1, 0);
}

/* Everybody has these rights, and nobody any other. */
static void only(uint32_t rights)
{
	static struct {
		uint8_t revision, pad;
		uint16_t control;
		uint32_t owner, group, sacl, dacl;
		uint8_t acl_revision, pad2;
		uint16_t acl_size, count, pad3;
		uint8_t type, flags;
		uint16_t size;
		uint32_t mask;
		uint8_t everybody[12];
	} sd = { 1, 0, 0x8004, 0, 0, 0, 20, 2, 0, 28, 1, 0, 0, 0, 20, 0, { 1, 1, 0, 0, 0, 0, 0, 1 } };

	sd.mask = rights;
	g_security = PTR(&sd);
}

static void rights_of(const char *what, uint64_t h)
{
	struct iosb io = { 0 };
	uint32_t granted = 0;

	if (h)
		CALL("NtQueryInformationFile", h, PTR(&io), PTR(&granted), 4, 8); /* FileAccessInformation */
	say("%s: rights %08x", what, granted);
}

static void test_rights(void)
{
	static const uint32_t asked[] = { GENERIC_RW, 0x0012019F, 0x4, 0x6, GENERIC_W, 0x10000000, 0x40000, 0x02000000 };
	uint64_t s, more, c;
	size_t i;

	say("== rights");
	only(0x0012019B); /* reading and writing, but no further instances: as most services have it */
	s = create("server", "acl", GENERIC_RW, 3, CREATE_, 0, byte_pipe);
	more = create("a further instance", "acl", GENERIC_RW, 3, OPEN_, 0, byte_pipe);
	shut(&more);
	for (i = 0; i < sizeof(asked) / sizeof(*asked); i++) {
		c = connect_as("a client", "acl", asked[i] | SYNCHRONIZE_, 3, 0);
		rights_of("a client", c);
		shut(&c);
		control("disconnect", s, 0, FSCTL_DISCONNECT, NULL, 0, 0);
		listen_("listen again", s, 1);
	}
	shut(&s);
	only(0x00120089);
	s = create("server to read from", "acl2", GENERIC_RW, 3, CREATE_, 0, byte_pipe);
	c = connect_as("a client that writes", "acl2", GENERIC_RW, 3, 0);
	shut(&c);
	c = connect_as("a client that reads", "acl2", GENERIC_R, 3, 0);
	rights_of("a client that reads", c);
	shut(&c);
	shut(&s);
	g_security = 0;
}

static void test_bytes(void)
{
	uint64_t s, c;

	say("== bytes");
	pair("bytes", byte_pipe, &s, &c);
	wr("client", c, 0, "hello");
	wr("client", c, 0, " world");
	local("server with data", s);
	local("client that wrote", c);
	peek("server", s, 56);
	peek("server, no room for data", s, 16);
	peek("server, room for three", s, 19);
	peek("server, hardly any room", s, 8);
	rd("server", s, 0, 3);
	rd("server", s, 0, 64);
	rd("server waits", s, 0, 8);
	rd("server waits as well", s, 1, 2);
	local("server with readers", s);
	wr("client writes no bytes", c, 2, "");
	state("the first reader", 0, 1);
	wr("client writes more than one reader takes", c, 2, "0123456789abc");
	state("the first reader", 0, 1);
	state("the second reader", 1, 1);
	rd("the rest", s, 0, 64);
	rd("read no bytes", s, 0, 0);
	modes("message mode for bytes", s, MESSAGES, WAITING);
	modes("do not wait", s, BYTES, COMPLETING);
	rd("nothing there", s, 0, 8);
	info("modes", s, 23, 8);
	info("the client keeps its modes", c, 23, 8);
	modes("wait again", s, BYTES, WAITING);
	rd("server waits", s, 0, 8);
	cancel("cancel it", s, 0);
	state("the cancelled reader", 0, 1);
	cancel("cancel nothing", s, -1);
	wr("last words", c, 2, "bye");
	shut(&c);
	peek("the client has gone", s, 56);
	rd("its last words", s, 0, 64);
	rd("and then", s, 0, 64);
	shut(&s);

	pair("gone", byte_pipe, &s, &c);
	rd("client waits", c, 0, 8);
	shut(&s);
	state("the reader when the server goes", 0, 1);
	wr("client writes to nobody", c, 1, "x");
	rd("client reads from nobody", c, 1, 8);
	local("a client without a server", c);
	shut(&c);
}

static void test_messages(void)
{
	uint64_t s, c;

	say("== messages");
	pair("messages", message_pipe, &s, &c);
	wr("client", c, 0, "first");
	wr("client", c, 0, "");
	wr("client", c, 0, "third one");
	peek("server", s, 56);
	peek("server, room for two", s, 18);
	rd("a part of the first", s, 0, 2);
	peek("the rest of it", s, 56);
	rd("the rest of it", s, 0, 64);
	rd("the empty one", s, 0, 64);
	rd("the third in bits", s, 0, 5);
	modes("bytes from messages", s, BYTES, WAITING);
	wr("client", c, 0, "fourth");
	rd("bytes over the edge of messages", s, 0, 64);
	modes("messages again", s, MESSAGES, WAITING);
	rd("server waits", s, 0, 4);
	wr("a message too long for the reader", c, 1, "abcdefgh");
	state("the reader", 0, 1);
	rd("the rest", s, 0, 64);
	rd("server waits with no room", s, 0, 0);
	wr("a message for it", c, 1, "xy");
	state("the reader without room", 0, 1);
	rd("the message", s, 0, 64);

	wr("question", c, 0, "question");
	rd("server", s, 0, 64);
	control("transceive", c, 2, FSCTL_TRANSCEIVE, "ping", 4, 64);
	rd("server hears", s, 0, 64);
	wr("server answers", s, 1, "pong");
	state("the caller", 2, 1);
	wr("something unread", s, 1, "old");
	control("transceive with unread data", c, 2, FSCTL_TRANSCEIVE, "ping", 4, 64);
	rd("client", c, 0, 64);
	control("transceive with little room", c, 2, FSCTL_TRANSCEIVE, "ping", 4, 2);
	rd("server hears", s, 0, 64);
	wr("server answers", s, 1, "pong");
	state("the caller", 2, 1);
	rd("the rest of the answer", c, 0, 64);
	shut(&c);
	shut(&s);
}

static void test_room(void)
{
	struct shape tiny = { BYTES, BYTES, WAITING, NO_LIMIT, 8, 8 };
	uint64_t s, c, f;
	uint32_t st;
	struct iosb io = { UNTOUCHED, UNTOUCHED };

	say("== no room");
	pair("room", tiny, &s, &c);
	wr("fits", c, 0, "1234");
	local("the writer", c);
	wr("does not fit", c, 1, "56789abcdef");
	local("the writer", c);
	local("the reader", s);
	peek("server", s, 56);
	rd("server", s, 2, 6);
	state("the writer", 1, 0);
	wr("behind the one that waits", c, 3, "XY");
	rd("server", s, 2, 64);
	state("the first writer", 1, 0);
	state("the second writer", 3, 0);
	modes("do not wait", c, BYTES, COMPLETING);
	wr("too much at once", c, 1, "0123456789ab");
	rd("what has arrived", s, 2, 64);
	modes("wait again", c, BYTES, WAITING);
	wr("waits", c, 1, "0123456789ab");
	cancel("cancel the writer", c, 1);
	state("the cancelled writer", 1, 0);
	local("the reader", s);
	rd("what is left", s, 2, 64);
	shut(&c);
	shut(&s);

	pair("stalled", tiny, &s, &c);
	wr("fits", c, 0, "1234");
	wr("six more", c, 1, "abcdef");
	rd("three of the first", s, 2, 3);
	state("the writer with 7 of 8 left", 1, 0);
	local("the reader", s);
	rd("the last of the first", s, 2, 1);
	state("the writer with all the room", 1, 0);
	local("the reader", s);
	local("the writer", c);
	rd("the rest", s, 2, 64);
	wr("fits", c, 0, "1234");
	wr("eleven more", c, 1, "abcdefghijk");
	rd("seven", s, 2, 7);
	state("the writer with eight unread", 1, 0);
	local("the writer", c);
	rd("one more", s, 2, 1);
	state("the writer with seven unread", 1, 0);
	cancel("cancel the writer", c, 1);
	state("the writer", 1, 0);
	rd("what is left", s, 2, 64);
	wr("eleven", c, 1, "abcdefghijk");
	wr("one", c, 3, "z");
	cancel("cancel the first", c, 1);
	state("the first", 1, 0);
	state("the second", 3, 0);
	rd("only the second", s, 2, 64);
	wr("more than fits", c, 1, "abcdefghijk");
	shut(&c);
	state("the writer when it is closed", 1, 0);
	rd("what was waiting", s, 2, 64);
	shut(&s);
	pair("leaving", tiny, &s, &c);
	wr("more than fits", c, 1, "abcdefghijk");
	control("disconnect", s, 0, FSCTL_DISCONNECT, NULL, 0, 0);
	state("the writer when it is thrown out", 1, 0);
	shut(&c);
	shut(&s);

	tiny.type = tiny.read_mode = MESSAGES;
	pair("roomy", tiny, &s, &c);
	wr("longer than the room", c, 0, "0123456789ab");
	state("the writer", 0, 0);
	peek("server", s, 56);
	rd("server", s, 1, 64);
	state("the writer", 0, 0);
	modes("do not wait", c, MESSAGES, COMPLETING);
	wr("a message too long", c, 0, "0123456789ab");
	rd("server", s, 1, 4);
	cancel("cancel", s, -1);
	shut(&c);
	shut(&s);

	pair("flush", byte_pipe, &s, &c);
	f = connect_as("none for a flush", "flush2", GENERIC_RW, 3, 0);
	shut(&f);
	st = CALL("NtFlushBuffersFile", c, PTR(&io));
	say("flush without data: %08x block %x/%x", st, (uint32_t)io.status, (uint32_t)io.info);
	shut(&c);
	shut(&s);
}

static void test_waiting(void)
{
	struct {
		int64_t timeout;
		uint32_t length;
		uint8_t given, pad;
		uint16_t name[120];
	} w;
	const char *leaf[] = { "none", "wait" };
	struct oattr oa;
	struct iosb io = { UNTOUCHED, UNTOUCHED };
	uint64_t root = 0, s, c;
	uint32_t st;
	char text[200];
	size_t i, k;

	say("== waiting for an instance");
	st = CALL("NtOpenFile", PTR(&root), SYNCHRONIZE_ | 0x80, name_oa(&oa, 0, "\\??\\pipe\\", 0), PTR(&io), 3, SYNC_NONALERT);
	say("the folder: open %08x", st);
	s = create("server", "wait", GENERIC_RW, 3, CREATE_, 0, byte_pipe);
	for (k = 0; k < 4; k++) {
		snprintf(text, sizeof(text), "%s%s", g_dir, leaf[k > 0]);
		memset(&w, 0, sizeof(w));
		for (i = 0; text[i]; i++)
			w.name[i] = (uint8_t)text[i];
		w.length = (uint32_t)i * 2;
		w.timeout = -300000; /* 30 ms */
		w.given = k != 3; /* the last one waits as long as the server said */
		c = k == 2 ? connect_as("take the only instance", "wait", GENERIC_RW, 3, 0) : 0;
		io.status = io.info = UNTOUCHED;
		st = CALL("NtFsControlFile", root, 0, 0, 0, PTR(&io), FSCTL_WAIT, PTR(&w), 14 + w.length, 0, 0);
		say("wait %u: %08x block %x/%x", (unsigned int)k, st, (uint32_t)io.status, (uint32_t)io.info);
		if (k == 3) {
			c = 0;
		} else if (c) {
			/* keep it for the next round */
			continue;
		}
	}
	shut(&s);
	shut(&root);
}

static void test_facts(void)
{
	struct iosb io = { UNTOUCHED, UNTOUCHED };
	uint32_t v[60] = { 0 }, st, i;
	uint8_t raw[120] = { 0 };
	uint64_t s, c, dup = 0, id = 0;
	char text[128];

	say("== facts about the ends");
	pair("facts", byte_pipe, &s, &c);
	wr("client", c, 0, "abc");
	info("server", s, 5, 24);
	info("client", c, 5, 24);
	info("server", s, 4, 40);
	info("server mode", s, 16, 4);
	info("server access", s, 8, 4);
	info("server position", s, 14, 8);
	st = CALL("NtQueryInformationFile", s, PTR(&io), PTR(v), sizeof(v), 9);
	for (i = 0; i < v[0] / 2 && i < 100; i++)
		text[i] = (char)((uint16_t *)&v[1])[i];
	text[i] = 0;
	say("name: %08x length right %d starts with a backslash %d ends with facts %d", st, v[0] == (strlen(g_dir) + 6) * 2,
	    text[0] == '\\', i > 5 && !strcmp(text + i - 5, "facts"));
	memset(v, 0, sizeof(v));
	st = CALL("NtQueryVolumeInformationFile", s, PTR(&io), PTR(v), 8, 4);
	say("device: %08x type %x characteristics %x", st, v[0], v[1]);

	st = CALL("NtFsControlFile", s, 0, 0, 0, PTR(&io), FSCTL_GET_CONN, PTR("ClientProcessId"), 16, PTR(&id), 8);
	say("the client's process: %08x block %x/%x right %d", st, (uint32_t)io.status, (uint32_t)io.info, id == process_id());
	id = 0;
	st = CALL("NtFsControlFile", c, 0, 0, 0, PTR(&io), FSCTL_GET_PIPE, PTR("ServerProcessId"), 16, PTR(&id), 8);
	say("the server's process: %08x block %x/%x right %d", st, (uint32_t)io.status, (uint32_t)io.info, id == process_id());

	st = CALL("NtDuplicateObject", ~0ULL, s, ~0ULL, PTR(&dup), 0, 0, 2);
	say("duplicate the server: %08x", st);
	shut(&s);
	rd("through the duplicate", dup, 0, 64);
	wr("through the duplicate", dup, 0, "still here");
	rd("client", c, 1, 64);
	shut(&dup);
	rd("client, now alone", c, 1, 64);
	shut(&c);
	(void)raw;
}

static void test_anonymous(void)
{
	int64_t timeout = -1200000000;
	struct iosb io = { UNTOUCHED, UNTOUCHED };
	struct oattr oa;
	uint64_t root = 0, s = 0, c = 0;
	uint32_t st;

	say("== without a name, as CreatePipe does it");
	st = CALL("NtOpenFile", PTR(&root), GENERIC_R, name_oa(&oa, 0, "\\Device\\NamedPipe\\", 0), PTR(&io), 3, SYNC_NONALERT);
	say("the folder: open %08x", st);
	st = CALL("NtCreateNamedPipeFile", PTR(&s), GENERIC_R | WRITE_ATTRS, name_oa(&oa, root, NULL, 0), PTR(&io), 3, CREATE_,
		  SYNC_NONALERT, BYTES, BYTES, WAITING, 1, 4096, 4096, PTR(&timeout));
	say("the end to read: %08x block %x/%x", st, (uint32_t)io.status, (uint32_t)io.info);
	st = CALL("NtOpenFile", PTR(&c), GENERIC_W | 0x80, name_oa(&oa, s, NULL, 0), PTR(&io), 1, SYNC_NONALERT | 0x40);
	say("the end to write: %08x block %x/%x", st, (uint32_t)io.status, (uint32_t)io.info);
	wr("in", c, 0, "through the pipe");
	rd("out", s, 1, 64);
	rd("the wrong end", c, 1, 8);
	wr("the wrong end", s, 1, "x");
	local("the end to read", s);
	local("the end to write", c);
	shut(&c);
	rd("the writer has gone", s, 1, 8);
	shut(&s);
	shut(&root);
}

static void question(const char *what, uint64_t h, uint32_t code, const char *name, uint32_t room)
{
	struct iosb io = { UNTOUCHED, UNTOUCHED };
	uint64_t v[4] = { 0 }, none = 0;
	uint32_t st = CALL("NtFsControlFile", h, 0, 0, 0, PTR(&io), code, PTR(name), name ? strlen(name) + 1 : 0, room ? PTR(v) : 0, room);

	say("%s: control %x with room for %u %08x block %x/%x process %d", what, code, room, st, (uint32_t)io.status, (uint32_t)io.info,
	    v[1] == process_id());
	if (code == FSCTL_IMPERSONATE)
		CALL("NtSetInformationThread", THIS_THREAD, 5, PTR(&none), sizeof(none));
}

static void test_client(void)
{
	uint64_t s, c;

	say("== who the client is, and acting as the client");
	s = create("server", "client", GENERIC_RW, 3, CREATE_, 0, byte_pipe);
	question("before a client", s, FSCTL_IMPERSONATE, NULL, 0);
	question("before a client", s, FSCTL_GET_CONN, "ClientProcessId", 8);
	c = connect_as("client", "client", GENERIC_RW, 3, 0);
	question("nothing read yet", s, FSCTL_IMPERSONATE, NULL, 0);
	question("the client asks", c, FSCTL_IMPERSONATE, NULL, 0);
	wr("client", c, 0, "a");
	rd("server", s, 0, 1);
	question("something read", s, FSCTL_IMPERSONATE, NULL, 0);
	question("no room", s, FSCTL_CLIENT, NULL, 8);
	question("enough room", s, FSCTL_CLIENT, NULL, 16);
	question("more room", s, FSCTL_CLIENT, NULL, 24);
	question("no room", s, FSCTL_CLIENT_V2, NULL, 8);
	question("enough room", s, FSCTL_CLIENT_V2, NULL, 16);
	question("more room", s, FSCTL_CLIENT_V2, NULL, 24);
	question("something unknown", s, FSCTL_GET_CONN, "anything", 8);
	question("of the pipe, not the connection", s, FSCTL_GET_CONN, "ServerProcessId", 8);
	question("of the connection, not the pipe", s, FSCTL_GET_PIPE, "ClientProcessId", 8);
	question("too little room", s, FSCTL_GET_CONN, "ClientProcessId", 2);
	question("nothing is known of the handle", s, FSCTL_GET_HANDLE, "ClientProcessId", 8);
	question("an unknown request", s, 0x110010, NULL, 0);
	question("from now on", s, FSCTL_NO_ACTING, NULL, 0);
	question("something read", s, FSCTL_IMPERSONATE, NULL, 0);
	wr("client", c, 0, "a");
	rd("server", s, 0, 1);
	question("something new read", s, FSCTL_IMPERSONATE, NULL, 0);
	shut(&c);
	question("the client has gone", s, FSCTL_CLIENT_V2, NULL, 16);
	control("disconnect", s, 0, FSCTL_DISCONNECT, NULL, 0, 0);
	question("disconnected", s, FSCTL_GET_CONN, "ClientProcessId", 8);
	shut(&s);
}

static void act_as(uint64_t token)
{
	CALL("NtSetInformationThread", THIS_THREAD, 5, PTR(&token), sizeof(token));
}

/* A service acts for an app in a container and looks at the app's token, asking for it as the app. */
static void test_container(void)
{
	static const uint32_t package[] = { 0x0801, 0x0f000000, 2, 11, 22, 33, 44, 55, 66, 77 };
	/* Everything for everyone and for all apps */
	static const uint32_t security[] = {
		0x80040001, 0, 0, 0, 20, /* a list, and all in one piece */
		0x00340002, 2,
		0x00140000, 0x001F01FF, 0x0101, 0x01000000, 0,
		0x00180000, 0x001F01FF, 0x0201, 0x0f000000, 2, 1,
	};
	const uint32_t all = 0x000F01FF;
	struct { uint32_t length, level; uint8_t tracking, effective, pad[2]; } quality = { sizeof(quality), 2, 0, 0, { 0 } };
	struct oattr oa = { .length = sizeof(oa) };
	uint64_t own = 0, low = 0, acting = 0, t = 0, s, c;
	const uint64_t before = g_security;
	uint32_t st;

	say("== acting as an app in a container");
	CALL("NtOpenProcessToken", ~0ULL, all, PTR(&own));
	st = CALL("NtCreateLowBoxToken", PTR(&low), own, all, PTR(&oa), PTR(package), 0, 0, 0, 0);
	oa.qos = PTR(&quality);
	say("a token for the app: %08x %08x", st, CALL("NtDuplicateToken", low, all, PTR(&oa), 0, 2, PTR(&acting)));
	g_security = PTR(security);
	s = create("server", "container", GENERIC_RW, 3, CREATE_, 0, byte_pipe);
	g_security = before;
	act_as(acting);
	c = connect_as("app", "container", GENERIC_RW, 3, 0);
	wr("app", c, 0, "a");
	act_as(0);
	rd("server", s, 0, 1);
	{
		struct iosb io = { UNTOUCHED, UNTOUCHED };

		/* It can say that it is not over yet, and is done nevertheless. */
		st = CALL("NtFsControlFile", s, 0, 0, 0, PTR(&io), FSCTL_IMPERSONATE, 0, 0, 0, 0);
		say("act as the app: %s", st >> 31 ? "no" : "yes");
	}
	say("open its token as the app, to look at it: %08x", CALL("NtOpenThreadToken", THIS_THREAD, 0xe, 0, PTR(&t)));
	shut(&t);
	say("with all rights: %08x", CALL("NtOpenThreadToken", THIS_THREAD, all, 0, PTR(&t)));
	shut(&t);
	act_as(0);
	shut(&c);
	shut(&s);
	shut(&acting);
	shut(&low);
	shut(&own);
}

static void packet(const char *what, uint64_t port)
{
	int64_t moment = -3000000; /* 300 ms */
	struct iosb io = { UNTOUCHED, UNTOUCHED };
	uint64_t key = 0, context = 0;
	uint32_t st = CALL("NtRemoveIoCompletion", port, PTR(&key), PTR(&context), PTR(&io), PTR(&moment));

	say("%s: packet %08x key %x context %x block %x/%x", what, st, (uint32_t)key, (uint32_t)context, (uint32_t)io.status, (uint32_t)io.info);
}

static void test_port(void)
{
	struct iosb io = { UNTOUCHED, UNTOUCHED };
	struct { uint64_t port, key; } bind = { 0, 7 };
	struct request *r = fresh(0);
	uint64_t s, c;
	uint32_t st;

	say("== a completion port");
	s = create("server", "port", GENERIC_RW, 3, CREATE_, 0, byte_pipe);
	st = CALL("NtFsControlFile", s, 0, 0, 0x100, PTR(&r->io), FSCTL_LISTEN, 0, 0, 0, 0);
	say("listen: %08x", st);
	CALL("NtCreateIoCompletion", PTR(&bind.port), 0x1F0003, 0, 1);
	st = CALL("NtSetInformationFile", s, PTR(&io), PTR(&bind), sizeof(bind), 30);
	say("the port comes after the request: %08x", st);
	c = connect_as("client", "port", GENERIC_RW, 3, 0);
	packet("the client has come", bind.port);
	st = CALL("NtReadFile", s, 0, 0, 0x101, PTR(&r->io), PTR(r->data), 4, 0, 0);
	say("read: %08x", st);
	wr("client", c, 1, "abc");
	packet("a read that waited", bind.port);
	wr("client", c, 1, "def");
	st = CALL("NtReadFile", s, 0, 0, 0x102, PTR(&r->io), PTR(r->data), 4, 0, 0);
	say("read: %08x", st);
	packet("a read that did not wait", bind.port);
	st = CALL("NtReadFile", s, 0, 0, 0, PTR(&r->io), PTR(r->data), 4, 0, 0);
	say("read without a context: %08x", st);
	wr("client", c, 1, "ghi");
	packet("nothing for that", bind.port);
	st = CALL("NtReadFile", s, 0, 0, 0x103, PTR(&r->io), PTR(r->data), 4, 0, 0);
	say("read: %08x", st);
	shut(&c);
	packet("the client has gone", bind.port);
	st = CALL("NtReadFile", s, 0, 0, 0x104, PTR(&r->io), PTR(r->data), 4, 0, 0);
	say("read: %08x", st);
	packet("nothing for a request that was refused", bind.port);
	st = CALL("NtFsControlFile", s, 0, 0, 0x105, PTR(&r->io), FSCTL_DISCONNECT, 0, 0, 0, 0);
	say("disconnect: %08x", st);
	packet("disconnected", bind.port);
	st = CALL("NtFsControlFile", s, 0, 0, 0x106, PTR(&r->io), FSCTL_DISCONNECT, 0, 0, 0, 0);
	say("disconnect: %08x", st);
	packet("disconnected twice", bind.port);
	shut(&s);
	shut(&bind.port);
}

int main(int argc, char **argv)
{
	if (!start()) {
		perror("open /dev/glassbone");
		return 1;
	}
	if (argc > 1) {
		g_expected = fopen(argv[1], "r");
		if (!g_expected) {
			perror(argv[1]);
			return 1;
		}
	}
	setvbuf(stdout, NULL, _IONBF, 0);
	snprintf(g_dir, sizeof(g_dir), "gb-%08llx-", (unsigned long long)process_id());
	test_names();
	test_connecting();
	test_rights();
	test_bytes();
	test_messages();
	test_room();
	test_waiting();
	test_facts();
	test_anonymous();
	test_client();
	test_container();
	test_port();
	if (!g_expected)
		return 0;
	if (fgetc(g_expected) != EOF) {
		printf("FAIL Windows has more lines\n");
		g_different++;
	}
	printf("pipe_services: %u lines as on Windows, %u different\n", g_same, g_different);
	return g_different != 0;
}
