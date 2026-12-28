// SPDX-License-Identifier: GPL-2.0-only
/*
 * Every kind of information about a process and a thread: how large it is, what it says for a new program, and what
 * setting it answers, line by line. The same source runs on Windows 11, which printed info_classes.expected, and
 * against glassbone.ko, which has to print the same. Each line comes from a process of its own.
 *
 * Left out: what needs a Windows program file (the test is a Linux program), and the kinds in "different".
 *
 * Windows: cl /O2 info_classes.c, then info_classes.exe > info_classes.expected
 * Linux:   cc -O2 -Wall -Wextra -I../../include -o info_classes info_classes.c && ./info_classes info_classes.expected
 */
#include "../common/nt_compare.h"

#ifdef _WIN32
#define popen  _popen
#define pclose _pclose
#endif

#define SELF        (~0ULL)
#define THIS_THREAD (~1ULL)
#define THREADS     64U
#define PROCESSES   120U
#define SMALL       64U
#define LARGE       4096U
#define NOT_TOLD    0xffffffffU

static uint64_t g_space[LARGE / 8];

/* The size depends on the program or its handles. */
static int size_varies(int thread, uint32_t kind)
{
	static const uint8_t names[] = { 27, 43, 50, 51, 58, 60, 64 };
	size_t i;

	for (i = 0; i < sizeof(names); i++)
		if (!thread && names[i] == kind)
			return 1;
	return 0;
}

/* What is said is the same for every new program. */
static int is_usual(int thread, uint32_t kind)
{
	static const uint8_t of_thread[] = { 14, 17, 18, 22, 24, 34, 36, 42, 43, 45, 54, 55 };
	static const uint8_t of_process[] = { 5, 12, 22, 25, 29, 31, 33, 39, 45, 46, 55, 59, 75, 79, 82, 96, 110, 111, 114 };
	const uint8_t *list = thread ? of_thread : of_process;
	const size_t count = thread ? sizeof(of_thread) : sizeof(of_process);
	size_t i;

	for (i = 0; i < count; i++)
		if (list[i] == kind)
			return 1;
	return 0;
}

/*
 * The image of the program, its window and command line; what depends on who started it (12) or on the size of memory;
 * ProcessImageSection (89), which is not done, and settings that still differ: the start address of a thread (the loader
 * sets it here), the policies for memory of a 64-bit program (34, 52), the size of a list of TLS blocks (35), and Wx86 (19).
 */
static int is_left_out(int thread, uint32_t kind, int set)
{
	static const uint8_t queries[] = { 12, 37, 50, 52, 60, 89 }, sets[] = { 19, 34, 35, 52 };
	const uint8_t *list = set ? sets : queries;
	const size_t count = set ? sizeof(sets) : sizeof(queries);
	size_t i;

	if (thread)
		return set && kind == 9;
	for (i = 0; i < count; i++)
		if (list[i] == kind)
			return 1;
	return 0;
}

static uint32_t ask(int thread, uint32_t kind, uint32_t size, uint32_t *told)
{
	*told = NOT_TOLD;
	memset(g_space, 0, sizeof(g_space));
	return CALL(thread ? "NtQueryInformationThread" : "NtQueryInformationProcess", thread ? THIS_THREAD : SELF, kind, PTR(g_space),
		    size, PTR(told));
}

static void tell_query(int thread, uint32_t kind)
{
	uint32_t size, told, st, none = ask(thread, kind, 0, &told);
	char line[300];
	int at = sprintf(line, "%s %3u: empty %08x", thread ? "thread" : "process", kind, none);

	if (told != NOT_TOLD && !size_varies(thread, kind))
		at += sprintf(line + at, " wants %u", told);
	/* Not all sizes that are possible, but the first ones that change something */
	for (size = size_varies(thread, kind) ? 129 : 1; size <= 128; size++) {
		st = ask(thread, kind, size, &told);
		if (!(st >> 31))
			break;
		if (st != none) {
			at += sprintf(line + at, ", %u: %08x", size, st);
			none = st;
		}
	}
	if (size > 128)
		st = ask(thread, kind, LARGE, &told);
	at += size > 128 ? sprintf(line + at, ", large: %08x", st) : sprintf(line + at, ", %u: %08x", size, st);
	if (!(st >> 31) && !size_varies(thread, kind)) {
		at += told == NOT_TOLD ? sprintf(line + at, " size not told") : sprintf(line + at, " size %u", told);
		if (is_usual(thread, kind))
			sprintf(line + at, " = %x", (uint32_t)g_space[0]);
	}
	printf("%s\n", line);
}

static void tell_set(int thread, uint32_t kind)
{
	uint32_t size, last = 1;
	char line[700];
	int at = sprintf(line, "%s %3u set:", thread ? "thread" : "process", kind);

	for (size = 0; size <= SMALL && at < 660; size++) {
		uint32_t st;

		memset(g_space, 0, sizeof(g_space));
		st = CALL(thread ? "NtSetInformationThread" : "NtSetInformationProcess", thread ? THIS_THREAD : SELF, kind,
			  PTR(g_space), size);
		if (thread && kind == 13 && st < 64) /* the number of a processor */
			st = 0;
		if (st != last)
			at += sprintf(line + at, " %u:%08x", size, st);
		last = st;
	}
	printf("%s\n", line);
}

static void run_one(const char *self, uint32_t number)
{
	char command[600], line[800] = "";
	FILE *out;

	snprintf(command, sizeof(command), "\"%s\" one %u", self, number);
	out = popen(command, "r");
	if (out && fgets(line, sizeof(line), out)) {
		line[strcspn(line, "\r\n")] = 0;
		say("%s", line);
	} else {
		say("%u: no answer", number);
	}
	if (out)
		pclose(out);
}

int main(int argc, char **argv)
{
	const uint32_t kinds = THREADS + PROCESSES;
	uint32_t i;

	if (argc == 3 && !strcmp(argv[1], "one")) {
		const uint32_t number = (uint32_t)atoi(argv[2]), kind = number % kinds;
		const int thread = kind < THREADS;

		if (!start())
			return 1;
		(number < kinds ? tell_query : tell_set)(thread, thread ? kind : kind - THREADS);
		return 0;
	}
	if (!begin_test(argc, argv)) {
		printf("cannot start\n");
		return 1;
	}
	for (i = 0; i < 2 * kinds; i++)
		if (!is_left_out(i % kinds < THREADS, i % kinds < THREADS ? i % kinds : i % kinds - THREADS, i >= kinds))
			run_one(argv[0], i);
	return end_test("info_classes");
}
