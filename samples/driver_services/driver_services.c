// SPDX-License-Identifier: GPL-2.0-only
/*
 * What drivers can count on besides locks, with helper.sys: timers, DPCs, a processor for themselves, APCs, descriptions of memory,
 * and requests to other drivers. Most tests are in the driver, which reports the lines that failed.
 *
 * Build: make, load helper.sys with gbctl, then
 *        cc -O2 -Wall -Wextra -pthread -I../../include -o driver_services driver_services.c && ./driver_services
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

#include "glassbone_uapi.h"
#include "helper.h"

#define PTR(p)          ((uint64_t)(uintptr_t)(p))
#define CALL(name, ...) call(name, (uint64_t[11]){ __VA_ARGS__ })

#define SYNC_NONALERT     0x20U
#define GENERIC_RW        0xC0100000U
#define THREADS           8
#define ROUNDS            3000U
#define STEP_US           1000
#define STEPS             2000
#define BUFFER_BYTES      10000U
#define BUFFER_AT         77U
#define STATUS_USER_APC   0x000000C0U
#define STATUS_KERNEL_APC 0x00000100U
#define ACCESS_VIOLATION  0xC0000005U
#define KERNEL_ADDRESS    0xFFFF800000001000ULL

static const char *const names[HELPER_TESTS] = {
	"timers", "many timers", "timers of the system", "DPCs", "processors", "APCs", "memory", "requests",
};

static int g_fd;
static uint64_t g_file;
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

static uint64_t open_helper(void)
{
	static const char name[] = "\\Device\\GlassboneHelper";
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
	uint16_t wide[sizeof(name)];
	uint64_t io[2], h = 0;
	size_t i;

	for (i = 0; name[i]; i++)
		wide[i] = (uint8_t)name[i];
	us.length = us.room = (uint16_t)(i * 2);
	us.text = PTR(wide);
	oa.length = sizeof(oa);
	oa.name = PTR(&us);
	oa.flags = 0x40;
	/* Not synchronous: one thread sleeps in the driver while another one asks. */
	return CALL("NtCreateFile", PTR(&h), GENERIC_RW, PTR(&oa), PTR(io), 0, 0, 3, 1, 0, 0, 0) ? 0 : h;
}

static uint32_t control(uint32_t code, const void *in, uint32_t in_len, void *out, uint32_t out_len)
{
	uint64_t io[2] = { 0 };

	return CALL("NtDeviceIoControlFile", g_file, 0, 0, 0, PTR(io), code, PTR(in), in_len, PTR(out), out_len);
}

static void run_driver_test(uint32_t which)
{
	struct helper_report r = { 0 };
	const uint32_t st = control(HELPER_TEST, &which, sizeof(which), &r, sizeof(r));
	uint32_t i;

	check(!st && r.passed, names[which], st);
	g_passed += r.passed;
	g_failed += r.failed;
	for (i = 0; i < r.failed && i < HELPER_MOST_MISTAKES; i++)
		printf("FAIL %s: helper.c:%u: %lld\n", names[which], r.mistake[i].line, (long long)r.mistake[i].value);
}

/* ---- A processor for oneself ---- */

static void *use_level(void *arg)
{
	const uint32_t rounds = ROUNDS;

	control(HELPER_LEVEL, &rounds, sizeof(rounds), arg, sizeof(uint64_t));
	return NULL;
}

static void test_level(void)
{
	const uint32_t none = 0;
	uint64_t mistakes[THREADS];
	pthread_t thread[THREADS];
	int i;

	memset(mistakes, 0xFF, sizeof(mistakes));
	for (i = 0; i < THREADS; i++)
		pthread_create(&thread[i], NULL, use_level, &mistakes[i]);
	for (i = 0; i < THREADS; i++)
		pthread_join(thread[i], NULL);
	for (i = 0; i < THREADS; i++)
		check(!mistakes[i], "nobody else runs on a processor at DISPATCH_LEVEL", mistakes[i]);
	control(HELPER_LEVEL, &none, sizeof(none), mistakes, sizeof(mistakes[0]));
	check(!mistakes[0], "counters of a processor without a lock", mistakes[0]);
}

/* ---- Memory ---- */

static void test_memory(void)
{
	static uint8_t buffer[BUFFER_BYTES + 2 * BUFFER_AT];
	uint8_t *shown, from_file[HELPER_PAGE];
	uint64_t address = 0, sum = 0, expected = 0;
	uint32_t st, i, wrong = 0;
	int fd;

	for (i = 0; i < sizeof(buffer); i++)
		buffer[i] = (uint8_t)(i * 3);
	st = control(HELPER_INVERT, buffer + BUFFER_AT, BUFFER_BYTES, NULL, 0);
	check(!st, "a driver locks memory of the program", st);
	for (i = 0; i < sizeof(buffer); i++) {
		const int inside = i >= BUFFER_AT && i < BUFFER_AT + BUFFER_BYTES;

		wrong += buffer[i] != (uint8_t)(inside ? ~(i * 3) : i * 3);
	}
	check(!wrong, "and changes just that", wrong);
	st = control(HELPER_INVERT, (void *)(uintptr_t)KERNEL_ADDRESS, 16, NULL, 0);
	check(st == ACCESS_VIOLATION, "not with an address of the kernel", st);
	shown = mmap(NULL, HELPER_PAGE, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	st = control(HELPER_INVERT, shown, 16, NULL, 0);
	check(st == ACCESS_VIOLATION, "and not where the program may not write", st);
	munmap(shown, HELPER_PAGE);

	st = control(HELPER_SHOW, NULL, 0, &address, sizeof(address));
	check(!st && address, "pages of the kernel in the program", st);
	if (st || !address)
		return;
	shown = (uint8_t *)(uintptr_t)address;
	for (i = 0; i < HELPER_PAGES * HELPER_PAGE; i++)
		expected += shown[i] = (uint8_t)(i * 11);
	control(HELPER_SEEN, NULL, 0, &sum, sizeof(sum));
	check(sum == expected, "the driver sees what the program writes", sum);
	/* Linux writes there on behalf of the program. */
	fd = open("/proc/self/exe", O_RDONLY | O_CLOEXEC);
	check(pread(fd, from_file, HELPER_PAGE, 0) == HELPER_PAGE && pread(fd, shown + HELPER_PAGE, HELPER_PAGE, 0) == HELPER_PAGE,
	      "read() into them", 0);
	check(!memcmp(shown + HELPER_PAGE, from_file, HELPER_PAGE), "the right bytes", 0);
	close(fd);
	st = control(HELPER_HIDE, NULL, 0, NULL, 0);
	check(!st, "taken away again", st);
	check(msync(shown, HELPER_PAGE, MS_ASYNC) != 0, "nothing is left at the address", 0);
}

/* ---- APCs ---- */

static void *sleep_in_driver(void *arg)
{
	control(HELPER_SLEEP, NULL, 0, arg, sizeof(struct helper_counts));
	return NULL;
}

static struct helper_counts counts_now(void)
{
	struct helper_counts c = { 0 };

	control(HELPER_COUNTS, NULL, 0, &c, sizeof(c));
	return c;
}

/* A kernel APC runs in the middle of a wait of another thread, and the wait goes on. */
static void test_apcs_of_others(void)
{
	const uint32_t special = HELPER_SPECIAL_APC, normal = HELPER_NORMAL_APC;
	struct helper_counts at_end = { 0 }, before = counts_now(), after = before;
	pthread_t thread;
	uint32_t st = 1;
	int i;

	pthread_create(&thread, NULL, sleep_in_driver, &at_end);
	for (i = 0; i < STEPS && st; i++) {
		usleep(STEP_US);
		st = control(HELPER_NUDGE, &special, sizeof(special), NULL, 0);
	}
	check(!st, "an APC for a thread that waits", st);
	control(HELPER_NUDGE, &normal, sizeof(normal), NULL, 0);
	for (i = 0; i < STEPS && (after.special == before.special || after.normal == before.normal); i++) {
		usleep(STEP_US);
		after = counts_now();
	}
	check(after.special == before.special + 1, "the special one runs", after.special);
	check(after.normal == before.normal + 1, "the normal one runs", after.normal);
	check(!at_end.special, "the wait goes on", at_end.special);
	control(HELPER_WAKE, NULL, 0, NULL, 0);
	pthread_join(thread, NULL);
	check(at_end.special == after.special, "and ends with its event", at_end.special);
}

static uint32_t operation(uint32_t op, uint64_t handle)
{
	struct gb_handle_op request = { .op = op, .handle = handle };

	return ioctl(g_fd, GLASSBONE_IOC_HANDLE, &request) ? 0xC0000001U : (uint32_t)request.nt_status;
}

static void pause_handler(int number, siginfo_t *info, void *context)
{
	(void)number;
	(void)info;
	while (operation(GB_HANDLE_OP_PAUSE, PTR(context)) == STATUS_KERNEL_APC)
		;
}

static volatile int runs, may_end;

static void *run_in_program(void *arg)
{
	static uint64_t frame;

	(void)arg;
	check(!operation(GB_HANDLE_OP_REGISTER_FRAME, PTR(&frame)), "a thread that can be paused", 0);
	check(!control(HELPER_REMEMBER, NULL, 0, NULL, 0), "the driver knows it", 0);
	runs = 1;
	while (!may_end)
		;
	return NULL;
}

/* The program is in its own code and calls nobody: it is interrupted. */
static void test_apc_of_running(void)
{
	const struct sigaction action = { .sa_sigaction = pause_handler, .sa_flags = SA_SIGINFO | SA_RESTART };
	const uint32_t normal = HELPER_NORMAL_APC;
	struct helper_counts before = counts_now(), after = before;
	pthread_t thread;
	uint32_t st;
	int i;

	sigaction(GB_PAUSE_SIGNAL, &action, NULL);
	pthread_create(&thread, NULL, run_in_program, NULL);
	for (i = 0; i < STEPS && !runs; i++)
		usleep(STEP_US);
	st = control(HELPER_NUDGE, &normal, sizeof(normal), NULL, 0);
	check(!st, "an APC for a thread that runs", st);
	for (i = 0; i < STEPS && after.normal == before.normal; i++) {
		usleep(STEP_US);
		after = counts_now();
	}
	check(after.normal == before.normal + 1, "it runs in between", after.normal);
	may_end = 1;
	pthread_join(thread, NULL);
}

static uint32_t queue_apc(uint64_t context)
{
	const struct helper_user_apc apc = { 0x1234, context, 5, 6 };

	return control(HELPER_QUEUE, &apc, sizeof(apc), NULL, 0);
}

static uint32_t wait_alertable(void)
{
	int64_t time = -10000000; /* a second */

	return CALL("NtDelayExecution", 1, PTR(&time));
}

static void *queue_and_leave(void *arg)
{
	*(uint32_t *)arg = queue_apc(1);
	return NULL;
}

static void test_user_apcs(void)
{
	struct helper_counts before = counts_now(), after;
	struct gb_user_apc take = { .op = GB_USER_APC_TAKE };
	pthread_t thread;
	uint32_t st;
	int i;

	st = queue_apc(0);
	check(!st, "a user APC of a driver", st);
	st = queue_apc(40);
	check(!st, "another one", st);
	st = wait_alertable();
	check(st == STATUS_USER_APC, "it ends the wait", st);
	check(!ioctl(g_fd, GLASSBONE_IOC_USER_APC, &take) && take.nt_status == (int32_t)STATUS_USER_APC, "the program gets it",
	      (uint32_t)take.nt_status);
	check(take.routine == 0x1234 && take.args[0] == 41 && take.args[1] == 5 && take.args[2] == 6,
	      "as the driver's kernel routine wants it, and not the one that it took away", take.args[0]);
	check(!ioctl(g_fd, GLASSBONE_IOC_USER_APC, &take) && !take.nt_status, "no other one", (uint32_t)take.nt_status);
	after = counts_now();
	check(after.user == before.user + 2, "the kernel routine has run for both", after.user);

	/* A thread that ends before */
	pthread_create(&thread, NULL, queue_and_leave, &st);
	pthread_join(thread, NULL);
	check(!st, "a user APC for a thread that ends", st);
	for (i = 0; i < STEPS && after.rundown == before.rundown; i++) {
		usleep(STEP_US);
		after = counts_now();
	}
	check(after.rundown == before.rundown + 1, "the driver hears that it never ran", after.rundown);
	check(after.user == before.user + 2, "and it did not run", after.user);
}

int main(void)
{
	uint32_t i;

	setvbuf(stdout, NULL, _IOLBF, 0);
	g_fd = open("/dev/glassbone", O_RDWR | O_CLOEXEC);
	if (g_fd < 0) {
		perror("/dev/glassbone");
		return 1;
	}
	g_file = open_helper();
	check(!!g_file, "helper.sys is there", 0);
	if (g_file) {
		for (i = 0; i < HELPER_TESTS; i++)
			run_driver_test(i);
		test_level();
		test_memory();
		test_apcs_of_others();
		test_apc_of_running();
		test_user_apcs();
	}
	printf("driver_services: %u passed, %u failed\n", g_passed, g_failed);
	return g_failed != 0;
}
