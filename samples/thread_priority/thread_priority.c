/* SPDX-License-Identifier: GPL-2.0-only */
/* Priorities of a thread, as programs ask for them (GetThreadPriority) and set them. Windows 11 prints the expected file. */
#include "../common/nt_compare.h"

#define THREAD ((uint64_t)-2)
#define PROCESS ((uint64_t)-1)

struct thread_basic {
	uint32_t status, pad;
	uint64_t teb, process, thread, mask;
	int32_t priority, base;
};

struct process_basic {
	uint64_t status, peb, mask;
	int32_t base, pad;
	uint64_t id, parent;
};

static void show(const char *what)
{
	struct thread_basic t = { 0 };
	struct process_basic p = { 0 };
	const uint32_t st = CALL("NtQueryInformationThread", THREAD, 0, PTR(&t), sizeof(t), 0);

	CALL("NtQueryInformationProcess", PROCESS, 0, PTR(&p), sizeof(p), 0);
	say("%s: %08x base %d, of the process %d", what, st, t.base, p.base);
}

static void set(int32_t more)
{
	char what[64];
	uint32_t st = CALL("NtSetInformationThread", THREAD, 3, PTR(&more), sizeof(more));

	sprintf(what, "%d more -> %08x", more, st);
	show(what);
}

static void set_class(uint8_t class)
{
	uint8_t v[2] = { 0, class };
	char what[64];
	uint32_t st = CALL("NtSetInformationProcess", PROCESS, 18, PTR(v), 2);

	sprintf(what, "class %u -> %08x", class, st);
	show(what);
}

int main(int argc, char **argv)
{
	static const int32_t steps[] = { 1, 2, -1, -2, 0, 3, -3, 15, -15, 16, -16, 17, 0 };
	size_t i;

	if (!begin_test(argc, argv))
		return 1;
	set_class(2); /* normal */
	show("at first");
	for (i = 0; i < sizeof(steps) / sizeof(steps[0]); i++)
		set(steps[i]);
	set_class(3); /* high */
	set(2);
	set(15);
	set(-15);
	set(0);
	set_class(1); /* idle */
	set(-2);
	set(0);
	set_class(2);
	return end_test("thread_priority");
}
