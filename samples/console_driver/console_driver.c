// SPDX-License-Identifier: GPL-2.0-only
/*
 * The console driver from both sides, told line by line. The test is the console's server, as conhost.exe, and its
 * programs. As pipe_services: the same source runs on Windows 11, which printed console_driver.expected, and against
 * glassbone.ko, which has to print the same. The requests are those of the public condrv.h
 * (github.com/microsoft/terminal, dep/Console).
 *
 * Windows: cl /O2 console_driver.c, then start /wait console_driver.exe > console_driver.expected
 * Linux:   cc -O2 -Wall -Wextra -pthread -I../../include -o console_driver console_driver.c &&
 *	    ./console_driver console_driver.expected
 */
#ifndef _WIN32
#define _GNU_SOURCE
#endif
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define PTR(p)          ((uint64_t)(uintptr_t)(p))
#define CALL(name, ...) call(name, (uint64_t[11]){ __VA_ARGS__ })

/* The number of the program's own console: ConsoleHandle in its process parameters */
#define PEB_PARAMETERS     0x20
#define PARAMETERS_CONSOLE 0x10

#ifdef _WIN32
#include <windows.h>
#pragma comment(linker, "/SUBSYSTEM:WINDOWS /ENTRY:mainCRTStartup")

typedef LONG(NTAPI *nt_call)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t,
			     uint64_t);
typedef HANDLE thread_t;

static uint32_t call(const char *name, const uint64_t *a)
{
	nt_call f = (nt_call)GetProcAddress(GetModuleHandleA("ntdll.dll"), name);

	return f ? (uint32_t)f(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9], a[10]) : 0xC0000139U;
}

static int start(void)
{
	return 1;
}

static uint64_t *own_console(void)
{
	return (uint64_t *)(*(uint8_t **)(__readgsqword(0x60) + PEB_PARAMETERS) + PARAMETERS_CONSOLE);
}

static uint64_t own_id(void)
{
	return GetCurrentProcessId();
}

static DWORD WINAPI enter(void *job);

static thread_t spawn(void *job)
{
	return CreateThread(NULL, 0, enter, job, 0, NULL);
}

static void join(thread_t t)
{
	WaitForSingleObject(t, INFINITE);
	CloseHandle(t);
}
#else
#include <fcntl.h>
#include <pthread.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include "glassbone_uapi.h"

typedef pthread_t thread_t;
static int g_fd;
static uint8_t g_peb[4096], g_parameters[4096];

static uint32_t call(const char *name, const uint64_t *a)
{
	struct gb_service_lookup lookup = { 0 };
	struct gb_service_call request = { 0 };

	if (!strcmp(name, "NtClose")) {
		struct gb_handle_op op = { .op = GB_HANDLE_OP_CLOSE, .handle = a[0] };

		return ioctl(g_fd, GLASSBONE_IOC_HANDLE, &op) ? 0xC0000001U : (uint32_t)op.nt_status;
	}
	snprintf(lookup.name, sizeof(lookup.name), "%s", name);
	if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_LOOKUP, &lookup) || lookup.service < 0)
		return 0xC0000139U;
	request.service = (uint32_t)lookup.service;
	memcpy(request.args, a, 11 * sizeof(*a));
	return ioctl(g_fd, GLASSBONE_IOC_SERVICE_CALL, &request) ? 0xC0000001U : (uint32_t)request.nt_status;
}

static int start(void)
{
	struct gb_register_process reg = { .peb_addr = PTR(g_peb), .image_path = "console_driver.exe" };
	uint64_t parameters = PTR(g_parameters);

	memcpy(g_peb + PEB_PARAMETERS, &parameters, sizeof(parameters));
	g_fd = open("/dev/glassbone", O_RDWR | O_CLOEXEC);
	return g_fd >= 0 && !ioctl(g_fd, GLASSBONE_IOC_REGISTER_PROCESS, &reg);
}

static uint64_t *own_console(void)
{
	return (uint64_t *)(void *)(g_parameters + PARAMETERS_CONSOLE);
}

static uint64_t own_id(void)
{
	uint64_t basic[6] = { 0 };

	CALL("NtQueryInformationProcess", ~0ULL, 0, PTR(basic), sizeof(basic), 0);
	return basic[4];
}

static void *enter(void *job);

static thread_t spawn(void *job)
{
	pthread_t t;

	if (pthread_create(&t, NULL, enter, job))
		perror("pthread_create");
	return t;
}

static void join(thread_t t)
{
	pthread_join(t, NULL);
}
#endif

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

#define CON(n, method)     ((0x50U << 16) | ((n) << 2) | (method))
#define READ_IO            CON(1, 2)
#define COMPLETE_IO        CON(2, 3)
#define READ_INPUT         CON(3, 3)
#define WRITE_OUTPUT       CON(4, 3)
#define ISSUE_USER_IO      CON(5, 2)
#define SET_SERVER_INFO    CON(7, 3)
#define GET_SERVER_PID     CON(8, 3)
#define NOBODY_KNOWS_THIS  CON(16, 0)

#define PENDING            0x103U
#define RW                 0xC0100000U
#define SYNCHRONOUS        0x20U

enum function { CONNECT = 1, DISCONNECT, CREATE, CLOSE, WRITE, READ, USER, FLUSH };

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

struct message {
	uint64_t id, process, object;
	uint32_t function, in, out, reserved;
	uint8_t data[512];
};

struct piece {
	uint64_t data;
	uint32_t size, offset;
};

struct operation {
	uint64_t id;
	struct piece p;
};

struct completion {
	uint64_t id;
	struct iosb io;
	struct piece p;
};

struct user_io {
	uint64_t client;
	uint32_t in, out;
	struct {
		uint32_t size, pad;
		uint64_t data;
	} b[4];
};

/* FILE_FULL_EA_INFORMATION: what the program says when it connects */
static struct hello {
	uint32_t next;
	uint8_t flags, name_length;
	uint16_t value_length;
	char name[7];
	uint8_t value[33];
} g_hello = { 0, 0, 6, 33, "server", "a server message of 32 letters!!" };

static uint64_t g_server;

static uint32_t open_(uint64_t *h, uint64_t root, const char *name, uint32_t access, uint32_t options, const void *ea, uint32_t ea_size)
{
	struct iosb io = { 0 };
	uint16_t wide[80];
	struct ustr us = { 0 };
	struct oattr oa = { 0 };
	size_t i;

	for (i = 0; name[i]; i++)
		wide[i] = (uint8_t)name[i];
	us.length = us.room = (uint16_t)(i * 2);
	us.text = PTR(wide);
	oa.length = sizeof(oa);
	oa.root = root;
	oa.name = PTR(&us);
	oa.flags = 0x40;
	*h = 0;
	return CALL("NtCreateFile", PTR(h), access, PTR(&oa), PTR(&io), 0, 0, 7, 2, options, PTR(ea), ea_size);
}

static uint32_t ask(uint64_t h, uint32_t code, const void *in, uint32_t in_size, void *out, uint32_t out_size, uint64_t *info)
{
	struct iosb io = { 0 };
	uint32_t st = CALL("NtDeviceIoControlFile", h, 0, 0, 0, PTR(&io), code, PTR(in), in_size, PTR(out), out_size);

	if (st == PENDING) {
		CALL("NtWaitForSingleObject", h, 0, 0);
		st = (uint32_t)io.status;
	}
	if (info)
		*info = io.info;
	return st;
}

/* ---- What a program does while the server answers. One thing at a time, so that the order is always the same. ---- */

enum what { OPEN, CONTROL, WRITE_FILE, READ_FILE, FLUSH_FILE, CLOSE_FILE };

struct job {
	enum what what;
	uint64_t h; /* in, or the new one */
	const char *name;
	uint32_t access;
	const void *data;
	uint32_t size;
	void *room;
	uint32_t st;
	uint64_t info;
	thread_t thread;
};

static void work(struct job *j)
{
	struct iosb io = { 0 };

	switch (j->what) {
	case OPEN:
		j->st = open_(&j->h, j->h, j->name, j->access, SYNCHRONOUS, j->data, j->size);
		break;
	case CONTROL:
		j->st = ask(j->h, ISSUE_USER_IO, j->data, j->size, NULL, 0, &j->info);
		break;
	case WRITE_FILE:
		j->st = CALL("NtWriteFile", j->h, 0, 0, 0, PTR(&io), PTR(j->data), j->size, 0, 0);
		j->info = io.info;
		break;
	case READ_FILE:
		j->st = CALL("NtReadFile", j->h, 0, 0, 0, PTR(&io), PTR(j->room), j->size, 0, 0);
		j->info = io.info;
		break;
	case FLUSH_FILE:
		j->st = CALL("NtFlushBuffersFile", j->h, PTR(&io));
		break;
	case CLOSE_FILE:
		j->st = CALL("NtClose", j->h);
		break;
	}
}

#ifdef _WIN32
static DWORD WINAPI enter(void *job)
{
	work(job);
	return 0;
}
#else
static void *enter(void *job)
{
	work(job);
	return NULL;
}
#endif

/* ---- The server ---- */

static struct completion g_answer; /* goes with the request for the next message */

static uint32_t next(struct message *m, const char *what)
{
	static const char *const names[] = { "?", "connect", "disconnect", "create", "close", "write", "read", "user", "flush" };
	uint64_t got = 0;
	uint32_t st, i, n;
	char hex[80] = "";

	memset(m, 0, sizeof(*m));
	st = ask(g_server, READ_IO, g_answer.id ? &g_answer : NULL, g_answer.id ? sizeof(g_answer) : 0, m, sizeof(*m), &got);
	g_answer.id = 0;
	n = got > 40 ? (uint32_t)got - 40 : 0;
	for (i = 0; i < n && i < 16; i++)
		snprintf(hex + i * 2, sizeof(hex) - i * 2, "%02x", m->data[i]);
	say("%s: server: %08x, %u bytes: %s object %llx in %u out %u [%s]", what, st, (uint32_t)got, m->function < 9 ? names[m->function] : "?",
	    (unsigned long long)(m->function == CONNECT ? 0 : m->object), m->in, m->out, hex);
	return st;
}

static void answer(const struct message *m, uint32_t st, uint64_t info, const void *data, uint32_t size)
{
	memset(&g_answer, 0, sizeof(g_answer));
	g_answer.id = m->id;
	g_answer.io.status = st;
	g_answer.io.info = info;
	g_answer.p.data = PTR(data);
	g_answer.p.size = size;
}

/* The last answer without a request for the next message */
static uint32_t complete(void)
{
	uint32_t st = ask(g_server, COMPLETE_IO, &g_answer, sizeof(g_answer), NULL, 0, NULL);

	g_answer.id = 0;
	return st;
}

static uint32_t move(const struct message *m, uint32_t code, void *data, uint32_t size, uint32_t offset, uint64_t *info)
{
	struct operation o = { m->id, { PTR(data), size, offset } };

	return ask(g_server, code, &o, sizeof(o), NULL, 0, info);
}

/* A program does @j, the server gets one message for it and answers. */
static void exchange(const char *what, struct job *j, uint32_t st, uint64_t info, const void *data, uint32_t size)
{
	struct message m;

	j->thread = spawn(j);
	next(&m, what);
	answer(&m, st, info, data, size);
	complete();
	join(j->thread);
	say("%s: %08x, info %u", what, j->st, (uint32_t)j->info);
}

static void alone(const char *what, uint64_t root, const char *name, uint32_t access)
{
	uint64_t h;
	uint32_t st = open_(&h, root, name, access, SYNCHRONOUS, NULL, 0);

	say("%s: %08x", what, st);
	if (h)
		CALL("NtClose", h);
}

static void about(const char *what, uint64_t h)
{
	static const uint32_t classes[] = { 4, 5, 6, 7, 8, 9, 14, 16, 17, 35, 43, 51 };
	struct iosb io;
	uint32_t data[130], st;
	size_t i;

	for (i = 1; i < 8; i++) {
		memset(&io, 0, sizeof(io));
		memset(data, 0, sizeof(data));
		st = CALL("NtQueryVolumeInformationFile", h, PTR(&io), PTR(data), i == 4 ? 8 : 64, i);
		say("%s: volume class %u %08x, info %u, %x %x", what, (uint32_t)i, st, (uint32_t)io.info, st ? 0 : data[0], st ? 0 : data[1]);
	}
	for (i = 0; i < sizeof(classes) / sizeof(*classes); i++) {
		memset(&io, 0, sizeof(io));
		memset(data, 0, sizeof(data));
		st = CALL("NtQueryInformationFile", h, PTR(&io), PTR(data), sizeof(data), classes[i]);
		say("%s: file class %u %08x, info %u, %x %x", what, classes[i], st, (uint32_t)io.info, st ? 0 : data[0], st ? 0 : data[1]);
	}
}

static uint32_t now(uint64_t h)
{
	int64_t zero = 0;

	return CALL("NtWaitForSingleObject", h, 0, PTR(&zero));
}

/* Opens that need no server, and those that find none */
static void names(uint64_t reference)
{
	alone("the device", 0, "\\Device\\ConDrv", RW);
	alone("nothing", 0, "\\Device\\ConDrv\\Nothing", RW);
	alone("a reference to nothing", 0, "\\Device\\ConDrv\\Reference", RW);
	alone("\\Input without a console", 0, "\\Device\\ConDrv\\Input", RW);
	alone("\\CurrentIn without a console", 0, "\\Device\\ConDrv\\CurrentIn", RW);
	alone("at the server, no name", g_server, "", RW);
	alone("at the server, \\Reference", g_server, "\\Reference", RW);
	alone("at the server, \\Input", g_server, "\\Input", RW);
	alone("at the server, \\Nothing", g_server, "\\Nothing", RW);
	alone("at the server, \\Connect", g_server, "\\Connect", RW);
	alone("at the server, \\Server", g_server, "\\Server", RW);
	alone("at a reference, \\Reference", reference, "\\Reference", RW);
}

static void user_requests(uint64_t connection, uint64_t output)
{
	struct user_io u = { .client = output, .in = 2, .out = 2 };
	struct job j = { .what = CONTROL, .h = connection, .data = &u, .size = 16 + 4 * 16 };
	uint8_t r1[5] = "....", r2[13] = "............", got[8] = "";
	struct message m;
	uint64_t info = 0;
	uint32_t st;

	u.b[0].size = 7;
	u.b[0].data = PTR("abcdefg");
	u.b[1].size = 4;
	u.b[1].data = PTR("1234");
	u.b[2].size = 4;
	u.b[2].data = PTR(r1);
	u.b[3].size = 12;
	u.b[3].data = PTR(r2);
	j.thread = spawn(&j);
	next(&m, "user request");
	st = move(&m, READ_INPUT, got, 6, 4, &info);
	say("its input from 4: %08x, info %u: %s", st, (uint32_t)info, got);
	st = move(&m, WRITE_OUTPUT, "ABCDEF", 6, 2, &info);
	say("its output from 2: %08x, info %u", st, (uint32_t)info);
	st = move(&m, WRITE_OUTPUT, "ABCDEFGHIJKLMNOPQRST", 20, 2, &info);
	say("too much of it: %08x, info %u", st, (uint32_t)info);
	answer(&m, 0, 77, "xy", 2);
	st = complete();
	say("complete %08x", st);
	join(j.thread);
	say("user request: %08x, info %u, got %s %s", j.st, (uint32_t)j.info, r1, r2);
	answer(&m, 0, 0, NULL, 0);
	say("complete it again: %08x", complete());

	u.client = 0;
	u.out = 0;
	j.size = 16 + 2 * 16;
	exchange("without an object", &j, 0x40000001, 5, NULL, 0);
	u.client = connection;
	work(&j);
	say("a connection as the object: %08x", j.st);
	u.client = 0x44444;
	work(&j);
	say("no handle as the object: %08x", j.st);
	u.client = 0;
	j.size = 15;
	work(&j);
	say("15 bytes: %08x", j.st);
	j.size = 16 + 16;
	work(&j);
	say("a buffer less than it says: %08x", j.st);
	j.size = 16 + 2 * 16;
	u.b[1].data = 0x10;
	work(&j);
	say("a bad buffer: %08x", j.st);
}

static void files(uint64_t input, uint64_t output, uint64_t event)
{
	struct job w = { .what = WRITE_FILE, .h = output, .data = "written", .size = 7 };
	char room[13] = "............";
	struct job r = { .what = READ_FILE, .h = input, .room = room, .size = 12 };
	struct job f = { .what = FLUSH_FILE, .h = input };

	exchange("write", &w, 0, 7, NULL, 0);
	exchange("a refused write", &w, 0xC0000022U, 0, NULL, 0);
	exchange("read", &r, 0, 5, "input", 5);
	say("read: %s", room);
	exchange("flush", &f, 0, 0, NULL, 0);
	say("wait for the input %08x, for the output %08x", now(input), now(output));
	CALL("NtSetEvent", event, 0);
	say("with the server's event: the input %08x, the output %08x", now(input), now(output));
	CALL("NtResetEvent", event, 0);
}

static const char *signaled(void)
{
	return now(g_server) ? "not signaled" : "signaled";
}

/*
 * The server waits for its next message at the file itself, while other threads answer earlier ones through the same
 * file. Only the end of a request that had to wait may signal it.
 */
static void signals(uint64_t output)
{
	struct job j = { .what = WRITE_FILE, .h = output, .data = "abc", .size = 3 };
	struct iosb io = { 0 };
	struct message m = { 0 }, second = { 0 };
	uint8_t got[4] = "";
	uint32_t st;

	st = CALL("NtDeviceIoControlFile", g_server, 0, 0, 0, PTR(&io), READ_IO, 0, 0, PTR(&m), sizeof(m));
	say("ask for a message: %08x, the file is %s", st, signaled());
	move(&m, READ_INPUT, got, 3, 0, NULL);
	say("a refused request: the file is %s", signaled());
	j.thread = spawn(&j);
	st = CALL("NtWaitForSingleObject", g_server, 0, 0);
	say("the message comes: %08x, %08x, the file is %s", st, (uint32_t)io.status, signaled());
	st = move(&m, READ_INPUT, got, 3, 0, NULL);
	say("read its input: %08x, the file is %s", st, signaled());
	st = CALL("NtDeviceIoControlFile", g_server, 0, 0, 0, PTR(&io), READ_IO, 0, 0, PTR(&second), sizeof(second));
	say("ask for the next one: %08x, the file is %s", st, signaled());
	st = move(&m, READ_INPUT, got, 3, 0, NULL);
	say("read the input of the first: %08x, the file is %s", st, signaled());
	answer(&m, 0, 3, NULL, 0);
	st = complete();
	say("complete the first: %08x, the file is %s", st, signaled());
	join(j.thread);
	/* The next message ends the waiting request. */
	j.thread = spawn(&j);
	CALL("NtWaitForSingleObject", g_server, 0, 0);
	say("the next message: %08x, the file is %s", (uint32_t)io.status, signaled());
	answer(&second, 0, 3, NULL, 0);
	st = complete();
	say("complete it: %08x, the file is %s", st, signaled());
	join(j.thread);
}

/* ---- The end of a console: the request for the next message stays open meanwhile. ---- */

#define TIMEOUT 0x102U

static struct message g_coming;
static struct iosb g_coming_io;
static int g_asked;

static void look(const char *what)
{
	static const char *const names[] = { "nothing", "connect", "disconnect", "create", "close", "write", "read", "user", "flush" };
	int64_t patience = -2000000; /* 0.2 s */
	uint32_t st = PENDING;

	if (!g_asked) {
		memset(&g_coming, 0, sizeof(g_coming));
		memset(&g_coming_io, 0, sizeof(g_coming_io));
		st = CALL("NtDeviceIoControlFile", g_server, 0, 0, 0, PTR(&g_coming_io), READ_IO, g_answer.id ? PTR(&g_answer) : 0,
			  g_answer.id ? sizeof(g_answer) : 0, PTR(&g_coming), sizeof(g_coming));
		g_answer.id = 0;
		g_asked = 1;
	}
	if (st == PENDING) {
		if (CALL("NtWaitForSingleObject", g_server, 0, PTR(&patience)) == TIMEOUT) {
			say("%s: the server waits", what);
			return;
		}
		st = (uint32_t)g_coming_io.status;
	}
	g_asked = 0;
	say("%s: server: %08x %s", what, st, st ? "" : names[g_coming.function < 9 ? g_coming.function : 0]);
	if (!st)
		answer(&g_coming, 0, 0, NULL, 0);
}

static uint64_t new_server(uint64_t event)
{
	uint64_t reference;

	open_(&g_server, 0, "\\Device\\ConDrv\\Server", 0x10000000U, 0, NULL, 0);
	ask(g_server, SET_SERVER_INFO, &event, 8, NULL, 0, NULL);
	open_(&reference, g_server, "\\Reference", RW, SYNCHRONOUS, NULL, 0);
	g_asked = 0;
	g_answer.id = 0;
	return reference;
}

static uint64_t connect_to(uint64_t reference, const char *what)
{
	struct job j = { .what = OPEN, .h = reference, .name = "\\Connect", .access = RW, .data = &g_hello, .size = sizeof(g_hello) };
	const uint64_t ids[3] = { 0x77, 0x88, 0x99 };

	j.thread = spawn(&j);
	look(what);
	if (g_answer.id) {
		answer(&g_coming, 0, sizeof(ids), ids, sizeof(ids));
		complete();
	}
	join(j.thread);
	say("%s: %08x", what, j.st);
	return j.st ? 0 : j.h;
}

static void ends(uint64_t event)
{
	uint64_t reference, first, second, output;

	open_(&g_server, 0, "\\Device\\ConDrv\\Server", 0x10000000U, 0, NULL, 0);
	look("a new server");
	open_(&reference, g_server, "\\Reference", RW, SYNCHRONOUS, NULL, 0);
	look("it gets a reference");
	CALL("NtClose", reference);
	look("and loses it");
	CALL("NtClose", g_server);

	reference = new_server(event);
	look("a server with a reference");
	CALL("NtClose", reference);
	look("without it");
	look("and again");
	say("another reference: %08x", open_(&reference, g_server, "\\Reference", RW, SYNCHRONOUS, NULL, 0));
	if (reference) {
		look("with another reference");
		first = connect_to(reference, "a connection through it");
		if (first)
			CALL("NtClose", first);
		CALL("NtClose", reference);
	}
	CALL("NtClose", g_server);

	reference = new_server(event);
	first = connect_to(reference, "the first program");
	CALL("NtClose", first);
	look("it goes, the reference stays");
	look("then");
	second = connect_to(reference, "the second program");
	CALL("NtClose", reference);
	look("the reference goes");
	CALL("NtClose", second);
	look("the program goes, too");
	look("nobody is left");
	look("and again");
	CALL("NtClose", g_server);

	reference = new_server(event);
	first = connect_to(reference, "one program");
	second = connect_to(reference, "another program");
	CALL("NtClose", reference);
	*own_console() = first;
	say("\\Output: %08x", open_(&output, 0, "\\Device\\ConDrv\\Output", RW, SYNCHRONOUS, NULL, 0));
	*own_console() = 0;
	CALL("NtClose", first);
	look("one goes");
	look("the other stays");
	CALL("NtClose", second);
	look("the other goes");
	look("only \\Output is left");
	CALL("NtClose", output);
	look("nothing is left");
	CALL("NtClose", g_server);

	reference = new_server(event);
	first = connect_to(reference, "a program with an object");
	CALL("NtClose", reference);
	{
		struct job j = { .what = OPEN, .h = first, .name = "\\Output", .access = RW };

		j.thread = spawn(&j);
		look("it makes an object");
		complete();
		join(j.thread);
		say("the object: %08x", j.st);
		CALL("NtClose", first);
		look("the connection goes");
		look("the object is left");
		CALL("NtClose", j.h);
		look("the object goes");
		look("nobody has it");
	}
	CALL("NtClose", g_server);
}

int main(int argc, char **argv)
{
	static const char *const objects[] = { "\\CurrentIn", "\\CurrentOut", "\\ScreenBuffer", "\\Console" };
	static const uint32_t masks[] = { 0x80000000U, 0x40000000U, 0x0012019FU, 0x00000001U, 0x02000000U, 0x001F01FFU };
	uint64_t reference, h, event = 0, pid = 0, info = 0, connection, input, output, made[4], ids[3] = { 0x111, 0x222, 0x333 };
	struct job j;
	struct message m;
	uint32_t st;
	size_t i;

	if (!start())
		return 1;
	if (argc > 1) {
		g_expected = fopen(argv[1], "r");
		if (!g_expected)
			return 1;
	}
	*own_console() = 0;
	CALL("NtCreateEvent", PTR(&event), 0x1F0003, 0, 0, 0);
	st = open_(&g_server, 0, "\\Device\\ConDrv\\Server", 0x10000000U, 0, NULL, 0);
	say("the server: %08x", st);
	st = open_(&reference, g_server, "\\Reference", RW, SYNCHRONOUS, NULL, 0);
	say("a reference: %08x", st);
	names(reference);
	st = open_(&h, g_server, "\\Output", RW, SYNCHRONOUS, NULL, 0);
	say("\\Output before the server has given its event: %08x", st);
	say("4 bytes as the event: %08x", ask(g_server, SET_SERVER_INFO, &event, 4, NULL, 0, NULL));
	say("the event: %08x", ask(g_server, SET_SERVER_INFO, &event, 8, NULL, 0, NULL));
	say("a second time: %08x", ask(g_server, SET_SERVER_INFO, &event, 8, NULL, 0, NULL));
	say("an unknown request: %08x", ask(g_server, NOBODY_KNOWS_THIS, NULL, 0, NULL, 0, NULL));
	about("server", g_server);
	about("reference", reference);

	j = (struct job){ .what = OPEN, .h = reference, .name = "\\Connect", .access = RW, .data = &g_hello, .size = sizeof(g_hello) };
	exchange("a refused connection", &j, 0xC0000022U, 0, NULL, 0);
	j.h = reference;
	exchange("a connection", &j, 0, sizeof(ids), ids, sizeof(ids));
	connection = j.h;
	st = ask(connection, GET_SERVER_PID, NULL, 0, &pid, sizeof(pid), &info);
	say("the server's process: %08x, info %u, %s", st, (uint32_t)info, pid == own_id() ? "right" : "wrong");
	say("into 4 bytes: %08x", ask(connection, GET_SERVER_PID, NULL, 0, &pid, 4, NULL));
	*own_console() = connection;
	st = open_(&input, 0, "\\Device\\ConDrv\\Input", RW, SYNCHRONOUS, NULL, 0);
	say("\\Input: %08x", st);
	st = open_(&output, 0, "\\Device\\ConDrv\\Output", RW, SYNCHRONOUS, NULL, 0);
	say("\\Output: %08x", st);
	about("output", output);
	for (i = 0; i < 4; i++) {
		j = (struct job){ .what = OPEN, .h = connection, .name = objects[i], .access = RW };
		exchange(objects[i], &j, 0, 0x1001 + i, NULL, 0);
		made[i] = j.h;
	}
	for (i = 0; i < sizeof(masks) / sizeof(*masks); i++) {
		char what[40];

		snprintf(what, sizeof(what), "\\Output with %08x", masks[i]);
		alone(what, 0, "\\Device\\ConDrv\\Output", masks[i]);
	}
	user_requests(connection, output);
	files(input, output, event);
	signals(output);
	j = (struct job){ .what = WRITE_FILE, .h = connection, .data = "x", .size = 1 };
	work(&j);
	say("write to the connection: %08x", j.st);
	*own_console() = 0;
	j.h = output;
	work(&j);
	say("write to \\Output without a console: %08x", j.st);
	*own_console() = connection;

	/* Nobody waits for the end of an object: the server hears of it, and that is all. */
	for (i = 0; i < 4; i++) {
		CALL("NtClose", made[i]);
		next(&m, "closed");
		answer(&m, 0, 0, NULL, 0);
	}
	complete();
	*own_console() = 0;
	CALL("NtClose", connection);
	next(&m, "closed the connection");
	answer(&m, 0, 0, NULL, 0);
	complete();

	/* The server goes while a program waits for it. */
	j = (struct job){ .what = OPEN, .h = reference, .name = "\\Connect", .access = RW, .data = &g_hello, .size = sizeof(g_hello) };
	exchange("another connection", &j, 0, sizeof(ids), ids, sizeof(ids));
	connection = j.h;
	*own_console() = connection;
	j = (struct job){ .what = WRITE_FILE, .h = output, .data = "last", .size = 4 };
	j.thread = spawn(&j);
	next(&m, "the last write");
	CALL("NtClose", g_server);
	join(j.thread);
	say("the last write: %08x", j.st);
	work(&j);
	say("a write after it: %08x", j.st);
	*own_console() = 0;
	CALL("NtClose", connection);
	CALL("NtClose", input);
	CALL("NtClose", output);
	CALL("NtClose", reference);
	ends(event);
	CALL("NtClose", event);
	if (!g_expected)
		return 0;
	if (fgetc(g_expected) != EOF) {
		printf("FAIL Windows has more lines\n");
		g_different++;
	}
	printf("console_driver: %u lines as on Windows, %u different\n", g_same, g_different);
	return g_different != 0;
}
