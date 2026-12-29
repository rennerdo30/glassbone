// SPDX-License-Identifier: GPL-2.0-only
/*
 * Waits on named pipes when threads and processes come and go: synchronous handles, Linux signals, readers
 * that end, memory of another process, the event of the file, completion ports and load.
 * What single calls answer is in samples/pipe_services.
 *
 * cc -O2 -Wall -Wextra -pthread -I../../include -o pipe_waits pipe_waits.c && ./pipe_waits
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include "glassbone_uapi.h"

#define PTR(p)          ((uint64_t)(uintptr_t)(p))
#define CALL(name, ...) service(name, (uint64_t[14]){ __VA_ARGS__ })

#define ST_SUCCESS      0U
#define ST_TIMEOUT      0x102U
#define ST_PENDING      0x103U
#define ST_CLOSING      0xC00000B1U
#define ST_BROKEN       0xC000014BU
#define FAILED_CALL     0xC0000001U

#define ACCESS_RW       0xC0100100U /* read, write, synchronize, write attributes */
#define SYNC_NONALERT   0x20U
#define OPEN_IF         3U
#define SHARE_RW        3U
#define FSCTL_IMPERSONATE 0x11001CU
#define INFO_PORT       30U
#define INFO_PORT_MODES 41U
#define INFO_PIPE_MODES 23U
#define SIGNALS         50
#define PAIRS           6
#define ROUNDS          3000

static int g_fd;
static unsigned int g_good, g_bad;

static uint32_t service(const char *name, const uint64_t *a)
{
	struct gb_service_lookup lookup = { 0 };
	struct gb_service_call request = { 0 };

	if (!strcmp(name, "NtClose")) {
		struct gb_handle_op op = { .op = GB_HANDLE_OP_CLOSE, .handle = a[0] };

		return ioctl(g_fd, GLASSBONE_IOC_HANDLE, &op) ? FAILED_CALL : (uint32_t)op.nt_status;
	}
	snprintf(lookup.name, sizeof(lookup.name), "%s", name);
	if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_LOOKUP, &lookup) || lookup.service < 0)
		return 0xC0000139U;
	request.service = (uint32_t)lookup.service;
	memcpy(request.args, a, 14 * sizeof(*a));
	return ioctl(g_fd, GLASSBONE_IOC_SERVICE_CALL, &request) ? FAILED_CALL : (uint32_t)request.nt_status;
}

static void check(int good, const char *what, uint32_t got)
{
	if (good) {
		__atomic_fetch_add(&g_good, 1, __ATOMIC_RELAXED);
		return;
	}
	__atomic_fetch_add(&g_bad, 1, __ATOMIC_RELAXED);
	printf("FAIL %s (%08x)\n", what, got);
}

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

struct named {
	uint16_t wide[120];
	struct ustr name;
	struct oattr oa;
};

static uint64_t name_oa(struct named *n, const char *leaf, int pid)
{
	char text[120];
	size_t i;

	snprintf(text, sizeof(text), "\\??\\pipe\\gb-waits-%d-%s", pid, leaf);
	for (i = 0; text[i]; i++)
		n->wide[i] = (uint8_t)text[i];
	n->name = (struct ustr){ (uint16_t)(i * 2), (uint16_t)(i * 2), 0, PTR(n->wide) };
	n->oa = (struct oattr){ .length = sizeof(n->oa), .name = PTR(&n->name), .flags = 0x40 };
	return PTR(&n->oa);
}

static uint64_t server(const char *leaf, uint32_t messages, uint32_t options, uint32_t quota)
{
	int64_t timeout = -500000;
	struct iosb io;
	struct named n;
	uint64_t h = 0;
	uint32_t st = CALL("NtCreateNamedPipeFile", PTR(&h), ACCESS_RW, name_oa(&n, leaf, getpid()), PTR(&io), SHARE_RW, OPEN_IF,
			   options, messages, messages, 0, ~0U, quota, quota, PTR(&timeout));

	check(st == ST_SUCCESS, leaf, st);
	return h;
}

static uint64_t client(const char *leaf, int pid, uint32_t options)
{
	struct iosb io;
	struct named n;
	uint64_t h = 0;
	uint32_t st = CALL("NtOpenFile", PTR(&h), ACCESS_RW, name_oa(&n, leaf, pid), PTR(&io), SHARE_RW, options);

	check(st == ST_SUCCESS, leaf, st);
	return h;
}

static uint64_t event(void)
{
	uint64_t h = 0;

	CALL("NtCreateEvent", PTR(&h), 0x1F0003, 0, 0, 0);
	return h;
}

static uint32_t wait_for(uint64_t h, int ms)
{
	int64_t timeout = -(int64_t)ms * 10000;

	return CALL("NtWaitForSingleObject", h, 0, PTR(&timeout));
}

static uint32_t put(uint64_t h, const void *data, uint32_t length, struct iosb *io)
{
	return CALL("NtWriteFile", h, 0, 0, 0, PTR(io), PTR(data), length, 0, 0);
}

static void rest(int ms)
{
	usleep((useconds_t)ms * 1000);
}

/* ---- Synchronous handles and signals ---- */

struct reader {
	uint64_t h;
	char data[32];
	struct iosb io;
	uint32_t status;
	int leaves; /* the first signal ends the thread */
	int tid;
};

static volatile int g_signals;
static __thread int t_leaves;

/* Linux handles the signal in the middle of the wait, and makes the call again after that. */
static void on_signal(int s)
{
	(void)s;
	__atomic_fetch_add(&g_signals, 1, __ATOMIC_RELAXED);
	if (t_leaves)
		syscall(SYS_exit, 0);
}

static void *read_thread(void *arg)
{
	struct reader *r = arg;
	uint64_t a[14] = { r->h, 0, 0, 0, PTR(&r->io), PTR(r->data), sizeof(r->data) };

	r->status = ST_PENDING;
	t_leaves = r->leaves;
	r->tid = gettid();
	r->status = service("NtReadFile", a);
	return NULL;
}

static void test_signals(void)
{
	uint64_t s = server("signals", 0, SYNC_NONALERT, 4096), c = client("signals", getpid(), SYNC_NONALERT);
	struct reader r = { .h = s }, gone = { .h = s, .leaves = 1 }, last = { .h = s };
	struct iosb io;
	pthread_t t, t2;
	int i;

	pthread_create(&t, NULL, read_thread, &r);
	for (i = 0; i < SIGNALS; i++) {
		rest(2);
		tgkill(getpid(), r.tid, SIGUSR1);
	}
	rest(20);
	check(put(c, "once", 4, &io) == ST_SUCCESS && io.info == 4, "write to a reader with signals", 0);
	pthread_join(t, NULL);
	check(r.status == ST_SUCCESS && r.io.info == 4 && !memcmp(r.data, "once", 4), "it reads everything once", r.status);
	check(g_signals > 0, "the thread got its signals while it waited", (uint32_t)g_signals);

	/* A thread that leaves its wait and ends must not swallow what comes next. */
	pthread_create(&t, NULL, read_thread, &gone);
	rest(20);
	pthread_create(&t2, NULL, read_thread, &last);
	rest(20);
	tgkill(getpid(), gone.tid, SIGUSR1);
	pthread_join(t, NULL);
	check(gone.status == ST_PENDING, "the thread ends in the middle of its wait", gone.status);
	rest(20);
	put(c, "next", 4, &io);
	pthread_join(t2, NULL);
	check(last.status == ST_SUCCESS && last.io.info == 4 && !memcmp(last.data, "next", 4), "the next reader gets it", last.status);
	check(!memchr(gone.data, 'n', sizeof(gone.data)), "nothing for the thread that ended", 0);
	CALL("NtClose", s);
	CALL("NtClose", c);
}

/* ---- Another thread ends the wait ---- */

static uint32_t cancel(uint64_t thread, void *which, struct iosb *io)
{
	*io = (struct iosb){ 0x7777, 0x7777 };
	return CALL("NtCancelSynchronousIoFile", thread, PTR(which), PTR(io));
}

/* What Windows 11 answers: without a request it is STATUS_NOT_FOUND, also in the status block; a wait for an object is none. */
static void cancel_read(uint64_t h, const char *what)
{
	const uint32_t no_access = 0xC0000022U, not_found = 0xC0000225U, cancelled = 0xC0000120U;
	struct oattr oa = { .length = sizeof(oa) };
	struct reader r = { .h = h };
	uint64_t cid[2], thread = 0, weak = 0;
	struct iosb io, other;
	pthread_t t;
	uint32_t st;

	pthread_create(&t, NULL, read_thread, &r);
	rest(30);
	cid[0] = (uint64_t)getpid() << 2;
	cid[1] = (uint64_t)r.tid << 2;
	st = CALL("NtOpenThread", PTR(&thread), 1, PTR(&oa), PTR(cid)); /* THREAD_TERMINATE */
	check(st == ST_SUCCESS, "open the thread", st);
	CALL("NtOpenThread", PTR(&weak), 0x40, PTR(&oa), PTR(cid));
	st = cancel(weak, NULL, &io);
	check(st == no_access && io.status == 0x7777, "not without the right to end the thread", st);
	st = cancel(thread, &other, &io);
	check(st == not_found && (uint32_t)io.status == not_found && !io.info, "another request", st);
	st = cancel(thread, &r.io, &io);
	check(st == ST_SUCCESS && !io.status && !io.info, what, st);
	pthread_join(t, NULL);
	check(r.status == cancelled && (uint32_t)r.io.status == cancelled && !r.io.info, "the thread hears of it", r.status);
	st = cancel(thread, NULL, &io);
	check(st == not_found, "and waits for nothing now", st);
	CALL("NtClose", thread);
	CALL("NtClose", weak);
}

static void test_cancel(void)
{
	uint64_t s = server("cancel", 0, SYNC_NONALERT, 4096), c = client("cancel", getpid(), SYNC_NONALERT);
	struct gb_handle_op op = { .op = GB_HANDLE_OP_HOST_FILE };
	char byte = 0;
	int fds[2];

	cancel_read(s, "a read of a pipe");
	CALL("NtClose", s);
	CALL("NtClose", c);
	if (pipe(fds))
		return;
	op.options = (uint32_t)fds[0];
	ioctl(g_fd, GLASSBONE_IOC_HANDLE, &op);
	cancel_read(op.handle, "a read of what Linux gave the program");
	check(write(fds[1], "x", 1) == 1 && read(fds[0], &byte, 1) == 1 && byte == 'x', "which still works", 0);
	CALL("NtClose", op.handle);
	close(fds[0]);
	close(fds[1]);
}

/* ---- Another process ---- */

static int child_reads(int parent)
{
	uint64_t c = client("other", parent, 0), e = event();
	struct iosb io = { ST_PENDING, 0 };
	char *data = aligned_alloc(4096, 8192), *at = data + 4090; /* over the edge of two pages */
	uint32_t st;

	memset(data, '.', 8192);
	st = CALL("NtReadFile", c, e, 0, 0, PTR(&io), PTR(at), 32, 0, 0);
	if (st != ST_PENDING || wait_for(e, 3000) || io.status || io.info != 12 || memcmp(at, "from outside", 12))
		return 1;
	/* and an answer */
	return put(c, "thank you", 9, &io) != ST_SUCCESS;
}

static int child_stays(int parent)
{
	uint64_t c = client("other", parent, 0);
	static struct iosb io;
	static char data[32];

	CALL("NtReadFile", c, 0, 0, 0, PTR(&io), PTR(data), sizeof(data), 0, 0);
	pause();
	return 0;
}

static pid_t child(int (*what)(int parent))
{
	const int parent = getpid();
	pid_t pid = fork();

	if (pid)
		return pid;
	close(g_fd);
	g_fd = open("/dev/glassbone", O_RDWR | O_CLOEXEC);
	_exit(what(parent));
}

static void test_processes(void)
{
	uint64_t s = server("other", 0, 0, 4096), e = event();
	struct iosb io = { 0 };
	char data[32];
	uint32_t st;
	int i, status = 0;
	pid_t pid = child(child_reads);

	rest(150);
	st = put(s, "from outside", 12, &io);
	check(st == ST_SUCCESS && io.info == 12, "write to another process", st);
	waitpid(pid, &status, 0);
	check(WIFEXITED(status) && !WEXITSTATUS(status), "the other process has read it", (uint32_t)status);
	st = CALL("NtReadFile", s, 0, 0, 0, PTR(&io), PTR(data), sizeof(data), 0, 0);
	check(st == ST_SUCCESS && io.info == 9 && !memcmp(data, "thank you", 9), "its last words can be read", st);
	CALL("NtClose", s);

	s = server("other", 0, 0, 4096);
	pid = child(child_stays);
	rest(150);
	st = CALL("NtReadFile", s, e, 0, 0, PTR(&io), PTR(data), sizeof(data), 0, 0);
	check(st == ST_PENDING, "wait for a process that will be killed", st);
	kill(pid, SIGKILL);
	waitpid(pid, &status, 0);
	check(!wait_for(e, 3000) && (uint32_t)io.status == ST_BROKEN, "its end ends the wait", (uint32_t)io.status);
	for (i = 0, st = 0; i < 100 && st != ST_CLOSING; i++, rest(5))
		st = put(s, "x", 1, &io);
	check(st == ST_CLOSING, "nobody is left to write to", st);
	CALL("NtClose", s);
	CALL("NtClose", e);
}

/* ---- Overlapped requests: the thread that made one may end, the file has an event, ports ---- */

static void *start_read(void *arg)
{
	struct reader *r = arg;

	r->status = CALL("NtReadFile", r->h, 0, 0, 0, PTR(&r->io), PTR(r->data), sizeof(r->data), 0, 0);
	return NULL;
}

static void test_overlapped(void)
{
	uint64_t s = server("overlapped", 0, 0, 4096), c = client("overlapped", getpid(), SYNC_NONALERT), port = 0;
	struct reader r = { .h = s };
	struct { uint64_t port, key; } bind;
	struct iosb io, packet = { 0 };
	uint64_t key = 0, context = 0;
	int64_t moment = -2000000;
	uint32_t st, modes = 1;
	pthread_t t;

	check(wait_for(s, 0) == ST_TIMEOUT, "a new asynchronous file is not signaled", 0);
	check(wait_for(c, 0) == ST_SUCCESS, "a new synchronous file is", 0);
	pthread_create(&t, NULL, start_read, &r);
	pthread_join(t, NULL);
	check(r.status == ST_PENDING, "a read begins", r.status);
	check(wait_for(s, 0) == ST_TIMEOUT, "the file is not signaled while it waits", 0);
	put(c, "late", 4, &io);
	check(wait_for(s, 1000) == ST_SUCCESS, "the file is signaled at the end", 0);
	check(!r.io.status && r.io.info == 4 && !memcmp(r.data, "late", 4), "the thread that asked has ended, the data is there",
	      (uint32_t)r.io.status);

	st = CALL("NtCreateIoCompletion", PTR(&port), 0x1F0003, 0, 1);
	check(st == ST_SUCCESS, "a completion port", st);
	bind.port = port;
	bind.key = 77;
	st = CALL("NtSetInformationFile", s, PTR(&io), PTR(&bind), sizeof(bind), INFO_PORT);
	check(st == ST_SUCCESS, "the pipe tells the port", st);
	st = CALL("NtReadFile", s, 0, 0, 0x1234, PTR(&r.io), PTR(r.data), sizeof(r.data), 0, 0);
	put(c, "packet", 6, &io);
	st = CALL("NtRemoveIoCompletion", port, PTR(&key), PTR(&context), PTR(&packet), PTR(&moment));
	check(st == ST_SUCCESS && key == 77 && context == 0x1234 && packet.info == 6, "a packet for a read that waited", st);
	put(c, "direct", 6, &io);
	st = CALL("NtReadFile", s, 0, 0, 0x1235, PTR(&r.io), PTR(r.data), sizeof(r.data), 0, 0);
	check(st == ST_SUCCESS, "a read that need not wait", st);
	st = CALL("NtRemoveIoCompletion", port, PTR(&key), PTR(&context), PTR(&packet), PTR(&moment));
	check(st == ST_SUCCESS && context == 0x1235 && packet.info == 6, "has a packet, too", st);
	st = CALL("NtSetInformationFile", s, PTR(&io), PTR(&modes), sizeof(modes), INFO_PORT_MODES);
	check(st == ST_SUCCESS, "no packets for what ends at once", st);
	put(c, "silent", 6, &io);
	CALL("NtReadFile", s, 0, 0, 0x1236, PTR(&r.io), PTR(r.data), sizeof(r.data), 0, 0);
	moment = -200000;
	st = CALL("NtRemoveIoCompletion", port, PTR(&key), PTR(&context), PTR(&packet), PTR(&moment));
	check(st == ST_TIMEOUT, "then there is none", st);
	CALL("NtClose", s);
	CALL("NtClose", c);
	CALL("NtClose", port);
}

/* ---- Flush and impersonation ---- */

static uint64_t g_flushed;

static void *flush_thread(void *arg)
{
	struct iosb io;
	uint32_t st = CALL("NtFlushBuffersFile", *(uint64_t *)arg, PTR(&io));

	check(st == ST_SUCCESS, "flush", st);
	__atomic_store_n(&g_flushed, 1, __ATOMIC_RELEASE);
	return NULL;
}

static void *impersonate_thread(void *arg)
{
	struct iosb io = { FAILED_CALL, 0 };
	uint32_t st = CALL("NtFsControlFile", *(uint64_t *)arg, 0, 0, 0, PTR(&io), FSCTL_IMPERSONATE, 0, 0, 0, 0);

	check(st == ST_SUCCESS && !io.status, "act as the client", st);
	return NULL;
}

static void test_flush(void)
{
	uint64_t s = server("flush", 0, SYNC_NONALERT, 4096), c = client("flush", getpid(), SYNC_NONALERT);
	struct iosb io;
	char data[8];
	pthread_t t;

	put(c, "wait", 4, &io);
	pthread_create(&t, NULL, flush_thread, &c);
	rest(50);
	check(!__atomic_load_n(&g_flushed, __ATOMIC_ACQUIRE), "a flush waits for the reader", 0);
	CALL("NtReadFile", s, 0, 0, 0, PTR(&io), PTR(data), sizeof(data), 0, 0);
	pthread_join(t, NULL);
	pthread_create(&t, NULL, impersonate_thread, &s);
	pthread_join(t, NULL);
	CALL("NtClose", s);
	CALL("NtClose", c);
}

/* ---- Load: several pairs, messages of all sizes through little room, signals in between ---- */

struct pair {
	char leaf[16];
	uint64_t s, c;
	uint32_t wrong, tid[2];
};

static void *answer_thread(void *arg)
{
	struct pair *p = arg;
	uint8_t data[1024];
	struct iosb io;
	int i;

	p->tid[0] = (uint32_t)gettid();
	for (i = 0; i < ROUNDS; i++) {
		if (CALL("NtReadFile", p->s, 0, 0, 0, PTR(&io), PTR(data), sizeof(data), 0, 0) ||
		    put(p->s, data, (uint32_t)io.info, &io)) {
			p->wrong++;
			break;
		}
	}
	return NULL;
}

static void *ask_thread(void *arg)
{
	struct pair *p = arg;
	uint8_t data[1024], back[1024];
	struct iosb io;
	int i;

	p->tid[1] = (uint32_t)gettid();
	for (i = 0; i < ROUNDS; i++) {
		const uint32_t length = 1 + (uint32_t)i * 37 % 1000;

		memset(data, i, length);
		if (put(p->c, data, length, &io) || io.info != length ||
		    CALL("NtReadFile", p->c, 0, 0, 0, PTR(&io), PTR(back), sizeof(back), 0, 0) || io.info != length ||
		    memcmp(data, back, length)) {
			p->wrong++;
			break;
		}
	}
	return NULL;
}

static void test_load(void)
{
	struct pair p[PAIRS] = { 0 };
	pthread_t t[PAIRS][2];
	uint32_t modes[2] = { 1, 0 };
	struct iosb io;
	int i, k;

	for (i = 0; i < PAIRS; i++) {
		snprintf(p[i].leaf, sizeof(p[i].leaf), "load%d", i);
		p[i].s = server(p[i].leaf, 1, SYNC_NONALERT, 300);
		p[i].c = client(p[i].leaf, getpid(), SYNC_NONALERT);
		CALL("NtSetInformationFile", p[i].c, PTR(&io), PTR(modes), sizeof(modes), INFO_PIPE_MODES);
		pthread_create(&t[i][0], NULL, answer_thread, &p[i]);
		pthread_create(&t[i][1], NULL, ask_thread, &p[i]);
	}
	rest(20);
	for (k = 0; k < 200; k++) {
		for (i = 0; i < PAIRS; i++)
			tgkill(getpid(), (int)p[i].tid[k & 1], SIGUSR1);
		rest(1);
	}
	for (i = 0; i < PAIRS; i++) {
		pthread_join(t[i][0], NULL);
		pthread_join(t[i][1], NULL);
		check(!p[i].wrong, "questions and answers under load", p[i].wrong);
		CALL("NtClose", p[i].s);
		CALL("NtClose", p[i].c);
	}
}

int main(void)
{
	struct sigaction sa = { .sa_handler = on_signal };

	setvbuf(stdout, NULL, _IONBF, 0);
	g_fd = open("/dev/glassbone", O_RDWR | O_CLOEXEC);
	if (g_fd < 0) {
		perror("open /dev/glassbone");
		return 1;
	}
	sigaction(SIGUSR1, &sa, NULL);
	test_signals();
	test_cancel();
	test_processes();
	test_overlapped();
	test_flush();
	test_load();
	printf("pipe_waits: %u checks, %u failures\n", g_good + g_bad, g_bad);
	return g_bad != 0;
}
