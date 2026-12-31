// SPDX-License-Identifier: GPL-2.0-only
/*
 * Pausing running threads, their registers, and ending them from outside. The threads here do what gbexec does for a
 * Windows thread: they have a handler for GB_PAUSE_SIGNAL, and "work for the program" with that signal blocked. The
 * answers are those of Windows 11.
 *
 * cc -O2 -Wall -Wextra -Werror -pthread -Iinclude samples/thread_pause/thread_pause.c -o thread_pause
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
#include <ucontext.h>
#include <unistd.h>

#include "glassbone_uapi.h"

#define PTR(p)          ((uint64_t)(uintptr_t)(p))
#define CALL(name, ...) call(name, (uint64_t[GB_SERVICE_MAX_ARGS]){ __VA_ARGS__ })

#define KERNEL_APC      0x100U
#define TIMEOUT         0x102U
#define MISALIGNED      0x80000002U
#define ACCESS_VIOLATION 0xC0000005U
#define DENIED          0xC0000022U
#define TOO_MANY        0xC000004AU
#define THREAD_ENDS     0xC000004BU
#define PROCESS_ENDS    0xC000010AU
#define THREAD_ALL      0x1FFFFFU
#define THREAD_LIMITED  0x0800U
#define PROCESS_ALL     0x1FFFFFU
#define CONTEXT_CONTROL 0x00100001U
#define CONTEXT_FULL    0x0010000BU
#define ID_UNIT         4U
#define PATIENCE        2000 /* ms */

/* The parts of CONTEXT that are looked at */
struct context {
	uint8_t head[0x30];
	uint32_t flags, mxcsr;
	uint8_t segments[0x10];
	uint64_t debug[6];
	uint64_t ax, cx, dx, bx, sp, bp, si, di, r[8], ip;
	uint8_t rest[0x4D0 - 0x100];
} __attribute__((aligned(16)));
_Static_assert(sizeof(struct context) == 0x4D0, "CONTEXT");

struct thread {
	pthread_t handle;
	pid_t tid;
	uint64_t kernel; /* handle of the thread object */
	volatile uint64_t rounds;
	volatile int stop;
	uint64_t event;
	uint32_t waited;
};

static int g_fd;
static unsigned int g_passed, g_failed;
static __thread volatile uint64_t my_frame;
static volatile uint64_t landed;

static void check(int good, const char *what, uint32_t got)
{
	if (good) {
		g_passed++;
		return;
	}
	g_failed++;
	printf("FAIL %s: %08x\n", what, got);
}

static uint32_t call(const char *name, const uint64_t *a)
{
	struct gb_service_lookup lookup = { 0 };
	struct gb_service_call request = { 0 };

	snprintf(lookup.name, sizeof(lookup.name), "%s", name);
	if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_LOOKUP, &lookup) || lookup.service < 0)
		return 0xC0000139U;
	request.service = (uint32_t)lookup.service;
	memcpy(request.args, a, sizeof(request.args));
	return ioctl(g_fd, GLASSBONE_IOC_SERVICE_CALL, &request) ? 0xC0000001U : (uint32_t)request.nt_status;
}

static uint32_t operation(uint32_t op, uint64_t handle, uint32_t *kind)
{
	struct gb_handle_op request = { .op = op, .handle = handle };

	if (ioctl(g_fd, GLASSBONE_IOC_HANDLE, &request))
		return 0xC0000001U;
	if (kind)
		*kind = request.kind;
	return (uint32_t)request.nt_status;
}

/* ---- What the loader does ---- */

static void end_if_wanted(uint64_t frame)
{
	uint32_t status, code = 0;

	while ((status = operation(GB_HANDLE_OP_PAUSE, frame, &code)) == KERNEL_APC)
		;
	if (status == THREAD_ENDS) {
		CALL("NtTerminateThread", ~1ULL, code);
		pthread_exit(NULL);
	}
}

static void pause_handler(int number, siginfo_t *info, void *context)
{
	(void)number;
	(void)info;
	end_if_wanted(PTR(context));
}

static void block(int on)
{
	sigset_t set;

	sigemptyset(&set);
	sigaddset(&set, GB_PAUSE_SIGNAL);
	pthread_sigmask(on ? SIG_BLOCK : SIG_UNBLOCK, &set, NULL);
}

static void begin(struct thread *t)
{
	static uint8_t tebs[16][2 * 4096];
	static int next;

	block(1);
	check(!operation(GB_HANDLE_OP_REGISTER_THREAD, PTR(tebs[__sync_fetch_and_add(&next, 1)]), NULL), "a thread", 0);
	check(!operation(GB_HANDLE_OP_REGISTER_FRAME, PTR(&my_frame), NULL), "its frame", 0);
	__atomic_store_n(&t->tid, (pid_t)syscall(SYS_gettid), __ATOMIC_RELEASE);
	block(0);
}

/* ---- Threads ---- */

static void *spin(void *arg)
{
	struct thread *t = arg;

	begin(t);
	while (!t->stop)
		t->rounds++;
	return NULL;
}

/* Waits in a service, as a Windows thread does: the signal is blocked, and the registers are where my_frame says. */
static void *wait_in_service(void *arg)
{
	struct thread *t = arg;
	ucontext_t frame;

	begin(t);
	getcontext(&frame);
	frame.uc_mcontext.gregs[REG_RIP] = 0x1234;
	frame.uc_mcontext.gregs[REG_RSP] = 0x5678;
	block(1);
	my_frame = PTR(&frame);
	do {
		t->waited = CALL("NtWaitForSingleObject", t->event, 0, 0);
		if (t->waited == KERNEL_APC)
			end_if_wanted(0);
	} while (t->waited == KERNEL_APC);
	my_frame = 0;
	t->rounds++;
	block(0);
	return NULL;
}

/* rdi is the argument of the first function of Linux; a paused thread is sent here with it */
static void landing(uint64_t number)
{
	landed = number;
	CALL("NtTerminateThread", ~1ULL, 9);
	pthread_exit(NULL);
}

static uint64_t open_thread(const struct thread *t, uint32_t access)
{
	uint64_t cid[2] = { (uint64_t)getpid() * ID_UNIT, (uint64_t)t->tid * ID_UNIT }, h = 0;
	uint32_t st = CALL("NtOpenThread", PTR(&h), access, 0, PTR(cid));

	check(!st, "NtOpenThread", st);
	return h;
}

static void start(struct thread *t, void *(*f)(void *))
{
	pthread_create(&t->handle, NULL, f, t);
	while (!__atomic_load_n(&t->tid, __ATOMIC_ACQUIRE))
		usleep(100);
	t->kernel = open_thread(t, THREAD_ALL);
}

static int moves(const struct thread *t)
{
	const uint64_t before = t->rounds;

	usleep(20000);
	return t->rounds != before;
}

static uint32_t change(uint64_t h, int pause, uint32_t *previous)
{
	return CALL(pause ? "NtSuspendThread" : "NtResumeThread", h, PTR(previous));
}

static uint32_t exit_status(uint64_t h)
{
	int64_t patience = -(int64_t)PATIENCE * 10000;
	uint64_t basic[6] = { 0 };

	if (CALL("NtWaitForSingleObject", h, 0, PTR(&patience)) == TIMEOUT)
		return ~0U;
	CALL("NtQueryInformationThread", h, 0, PTR(basic), sizeof(basic), 0);
	return (uint32_t)basic[0];
}

static void test_counts(void)
{
	struct thread t = { 0 };
	uint32_t old = 99, st, n;
	uint64_t limited;

	start(&t, spin);
	check(moves(&t), "a thread runs", 0);
	st = change(t.kernel, 1, &old);
	usleep(20000);
	check(!st && !old && !moves(&t), "paused", st);
	st = change(t.kernel, 1, &old);
	check(!st && old == 1, "twice", old);
	st = change(t.kernel, 0, &old);
	check(!st && old == 2 && !moves(&t), "still once", old);
	st = change(t.kernel, 0, &old);
	check(!st && old == 1 && moves(&t), "goes on", old);
	st = change(t.kernel, 0, &old);
	check(!st && !old, "nothing to resume", old);
	for (n = 0; !(st = change(t.kernel, 1, &old)); n++)
		;
	check(st == TOO_MANY && n == 127 && !old, "the most pauses", n);
	while (!change(t.kernel, 0, &old) && old > 1)
		;
	check(moves(&t), "all resumed", old);
	st = change(t.kernel, 1, (uint32_t *)0x10);
	check(st == ACCESS_VIOLATION && moves(&t), "a bad place for the count", st);
	limited = open_thread(&t, THREAD_LIMITED);
	st = change(limited, 1, &old);
	check(st == DENIED, "without the right", st);
	t.stop = 1;
	pthread_join(t.handle, NULL);
	exit_status(t.kernel);
	st = change(t.kernel, 1, &old);
	check(st == THREAD_ENDS, "an ended thread", st);
	st = change(t.kernel, 0, &old);
	check(!st && !old, "resuming an ended thread", st);
}

static void test_registers(void)
{
	static uint8_t stack[65536] __attribute__((aligned(16)));
	struct thread t = { 0 };
	struct context c = { .flags = CONTEXT_FULL }, d = { .flags = CONTEXT_CONTROL, .ax = 0x1111 };
	uint32_t st;

	start(&t, spin);
	st = CALL("NtGetContextThread", t.kernel, PTR(&c));
	check(!st && c.ip && moves(&t), "a running thread's registers", st);
	change(t.kernel, 1, NULL);
	st = CALL("NtGetContextThread", t.kernel, PTR(&c));
	check(!st && c.flags == CONTEXT_FULL && c.mxcsr == 0x1F80, "a paused thread's registers", c.flags);
	st = CALL("NtGetContextThread", t.kernel, PTR(&d));
	check(!st && d.ip == c.ip && d.sp == c.sp && d.ax == 0x1111, "only some of them", st);
	st = CALL("NtGetContextThread", t.kernel, PTR(&d) + 8);
	check(st == MISALIGNED, "a CONTEXT at an odd place", st);
	st = CALL("NtGetContextThread", t.kernel, 0);
	check(st == ACCESS_VIOLATION, "no CONTEXT", st);
	c.ip = PTR(landing);
	c.sp = PTR(stack) + sizeof(stack) - 8; /* as after a call */
	c.di = 4711;
	st = CALL("NtSetContextThread", t.kernel, PTR(&c));
	check(!st && !moves(&t), "new registers", st);
	d.flags = CONTEXT_FULL;
	CALL("NtGetContextThread", t.kernel, PTR(&d));
	check(d.ip == c.ip && d.di == 4711, "read back", 0);
	change(t.kernel, 0, NULL);
	check(exit_status(t.kernel) == 9 && landed == 4711, "it went there", (uint32_t)landed);
	pthread_join(t.handle, NULL);
}

static void test_waiting(void)
{
	struct thread t = { 0 };
	struct context c = { .flags = CONTEXT_FULL };
	uint32_t st;

	CALL("NtCreateEvent", PTR(&t.event), 0x1F0003, 0, 0, 0);
	start(&t, wait_in_service);
	usleep(20000);
	change(t.kernel, 1, NULL);
	st = CALL("NtGetContextThread", t.kernel, PTR(&c));
	check(!st && c.ip == 0x1234 && c.sp == 0x5678, "registers of a thread in a service", st);
	/* It gets new ones when it comes out. Until then they are only noted. */
	c.di = 4712;
	c.ip = PTR(landing);
	c.sp = PTR(&c) & ~15ULL;
	c.sp = PTR(malloc(65536)) + 65536 - 8;
	c.sp = (c.sp & ~15ULL) - 8;
	st = CALL("NtSetContextThread", t.kernel, PTR(&c));
	check(!st, "new registers for it", st);
	memset(&c, 0, sizeof(c));
	c.flags = CONTEXT_FULL;
	CALL("NtGetContextThread", t.kernel, PTR(&c));
	check(c.ip == PTR(landing) && c.di == 4712, "read back", 0);
	CALL("NtSetEvent", t.event, 0);
	usleep(20000);
	check(t.rounds == 1 && landed != 4712, "its wait is over, but it is still paused", (uint32_t)t.rounds);
	change(t.kernel, 0, NULL);
	check(exit_status(t.kernel) == 9 && landed == 4712, "then it went there", (uint32_t)landed);
	pthread_join(t.handle, NULL);
}

static void test_ending(void)
{
	struct thread busy = { 0 }, waits = { 0 }, paused = { 0 };
	uint32_t st;

	start(&busy, spin);
	st = CALL("NtTerminateThread", busy.kernel, 21);
	check(!st && exit_status(busy.kernel) == 21, "a busy thread ended", st);
	pthread_join(busy.handle, NULL);
	CALL("NtCreateEvent", PTR(&waits.event), 0x1F0003, 0, 0, 0);
	start(&waits, wait_in_service);
	usleep(20000);
	st = CALL("NtTerminateThread", waits.kernel, 22);
	check(!st && exit_status(waits.kernel) == 22 && !waits.rounds, "a waiting thread ended", st);
	pthread_join(waits.handle, NULL);
	start(&paused, spin);
	change(paused.kernel, 1, NULL);
	usleep(20000);
	st = CALL("NtTerminateThread", paused.kernel, 23);
	check(!st && exit_status(paused.kernel) == 23, "a paused thread ended", st);
	pthread_join(paused.handle, NULL);
	st = CALL("NtTerminateThread", paused.kernel, 24);
	check(st == THREAD_ENDS, "ended twice", st);
}

static void register_image(void)
{
	static uint8_t peb[4096], image[4096];
	struct gb_register_process reg = {
		.peb_addr = PTR(peb), .image_base = PTR(image), .image_size = sizeof(image),
		.image_path = "C:\\GbTest\\thread_pause.exe", .command_line = "thread_pause.exe",
	};

	check(!ioctl(g_fd, GLASSBONE_IOC_REGISTER_PROCESS, &reg), "the program", 0);
}

/* Another program, as a whole */
static void test_process(void)
{
	volatile uint64_t *shared;
	uint64_t cid[2] = { 0 }, h = 0;
	uint32_t st, before;
	int link[2], status;
	pid_t child;

	(void)!pipe(link);
	child = fork();
	if (!child) {
		struct thread t = { 0 };
		uint64_t tell = 0;

		alarm(20);
		g_fd = open(GLASSBONE_DEVICE_PATH, O_RDWR | O_CLOEXEC);
		register_image();
		pthread_create(&t.handle, NULL, spin, &t);
		for (;;) {
			tell = t.rounds;
			if (write(link[1], &tell, sizeof(tell)) != sizeof(tell))
				_exit(1);
			usleep(1000);
		}
	}
	close(link[1]);
	shared = &cid[1];
	cid[0] = (uint64_t)child * ID_UNIT;
	while (read(link[0], (void *)shared, 8) == 8 && !*shared)
		;
	cid[1] = 0;
	st = CALL("NtOpenProcess", PTR(&h), PROCESS_ALL, 0, PTR(cid));
	check(!st, "NtOpenProcess", st);
	st = CALL("NtSuspendProcess", h);
	check(!st, "NtSuspendProcess", st);
	before = CALL("NtResumeProcess", h);
	check(!before, "NtResumeProcess", before);
	kill(child, SIGKILL);
	waitpid(child, &status, 0);
	st = CALL("NtSuspendProcess", h);
	check(st == PROCESS_ENDS, "an ended program", st);
	close(link[0]);
}

int main(void)
{
	struct sigaction action = { .sa_sigaction = pause_handler, .sa_flags = SA_SIGINFO | SA_RESTART };
	struct thread first = { 0 };

	alarm(60);
	g_fd = open(GLASSBONE_DEVICE_PATH, O_RDWR | O_CLOEXEC);
	if (g_fd < 0)
		return 1;
	sigaction(GB_PAUSE_SIGNAL, &action, NULL);
	register_image();
	begin(&first); /* a program ends with its last thread, so this one counts, too */
	test_counts();
	test_registers();
	test_waiting();
	test_ending();
	test_process();
	printf("thread_pause: %u passed, %u failed\n", g_passed, g_failed);
	return g_failed != 0;
}
