// SPDX-License-Identifier: GPL-2.0-only
/*
 * Native-subsystem PE64 fixture for NtQueryInformationProcess
 * ProcessCommandLineInformation (class 60) under real ntdll.dll + gbexec.
 * Verifies live PEB ProcessParameters->CommandLine, native access rights,
 * sizing/ABI, query-only rejection, and live worker query after leader exit.
 * Never prints raw command-line text.
 */
#include <stddef.h>
#include <stdint.h>

typedef uint64_t handle;
typedef uint32_t status;

struct string {
	uint16_t length;
	uint16_t capacity;
	wchar_t *text;
};

struct params {
	uint8_t prefix[0x10];
	handle console;
	uint8_t console_flags_and_padding[8];
	handle input;
	handle out;
	uint8_t reserved[0x30];
	struct string image;
	struct string command;
};

struct peb {
	uint8_t prefix[0x10];
	uint64_t base;
	uint64_t loader;
	struct params *params;
};

struct client_id {
	uint64_t process;
	uint64_t thread;
};

struct oa {
	uint32_t len;
	uint32_t pad;
	handle root;
	struct string *name;
	uint32_t flags;
	uint32_t pad2;
	void *sd;
	void *qos;
};

struct basic {
	status exit_status;
	uint32_t pad;
	uint64_t peb;
	uint64_t affinity;
	uint64_t priority;
	uint64_t pid;
	uint64_t parent;
};

struct tbi {
	uint64_t exit_status;
	uint64_t teb;
	struct client_id id;
	uint64_t mask;
	uint64_t priority;
};

_Static_assert(offsetof(struct params, command) == 0x70 && sizeof(wchar_t) == 2, "PE64");
_Static_assert(sizeof(struct string) == 16 && offsetof(struct string, text) == 8, "UNICODE_STRING64");

#define IMPORT __declspec(dllimport)
#define SELF UINT64_MAX
#define SELF_THREAD (UINT64_MAX - 1ULL)

#define PROC_INFO_BASIC               0U
#define PROC_INFO_COMMAND_LINE        60U
#define PROCESS_VM_READ               0x00000010U
#define PROCESS_SET_INFORMATION       0x00000200U
#define PROCESS_QUERY_INFORMATION     0x00000400U
#define PROCESS_QUERY_LIMITED         0x00001000U
#define THREAD_WAIT_QUERY             0x00100800U

#define STATUS_INVALID_INFO_CLASS     0xC0000003U
#define STATUS_INFO_LENGTH_MISMATCH   0xC0000004U
#define STATUS_ACCESS_VIOLATION       0xC0000005U
#define STATUS_ACCESS_DENIED          0xC0000022U

#define EXPECT(expr, expected) do { \
	status actual_ = (expr); \
	if (actual_ != (status)(expected)) \
		fail(__LINE__, actual_); \
} while (0)
#define OK(expr) EXPECT(expr, 0)
#define CHECK(test) do { if (!(test)) fail(__LINE__, 0); } while (0)

IMPORT status NtQueryInformationProcess(handle, uint32_t, void *, uint32_t, uint32_t *);
IMPORT status NtSetInformationProcess(handle, uint32_t, void *, uint32_t);
IMPORT status NtOpenProcess(handle *, uint32_t, struct oa *, struct client_id *);
IMPORT status NtOpenThread(handle *, uint32_t, struct oa *, struct client_id *);
IMPORT status NtCreateThreadEx(handle *, uint32_t, void *, handle, status (*)(void *), void *,
			       uint32_t, uint64_t, uint64_t, uint64_t, void *);
IMPORT status NtQueryInformationThread(handle, uint32_t, void *, uint32_t, uint32_t *);
IMPORT status NtTerminateThread(handle, status);
IMPORT status NtDelayExecution(uint8_t, const int64_t *);
IMPORT status NtWaitForSingleObject(handle, uint8_t, const int64_t *);
IMPORT status NtWriteFile(handle, handle, void *, void *, void *, const void *, uint32_t,
			  void *, void *);
IMPORT status NtTerminateProcess(handle, status);
IMPORT status NtClose(handle);

static handle g_out;
static handle g_leader;
static uint8_t g_buf_a[65600] __attribute__((aligned(8)));
static uint8_t g_buf_b[65600] __attribute__((aligned(8)));

static void report(const char *message, uint32_t size)
{
	uint64_t iosb[2];

	NtWriteFile(g_out, 0, NULL, NULL, iosb, message, size, NULL, NULL);
}

__attribute__((noreturn)) static void finish(status code)
{
	NtTerminateProcess(SELF, code);
	__builtin_trap();
}

__attribute__((noreturn)) static void fail(unsigned line, status actual)
{
	char message[] = "native_command FAIL line=0000 status=0x00000000\n";
	unsigned i;

	for (i = 0; i < 4; i++, line /= 10)
		message[sizeof("native_command FAIL line=") - 1 + 3 - i] = '0' + line % 10;
	for (i = 0; i < 8; i++, actual >>= 4)
		message[sizeof(message) - 3 - i] = "0123456789abcdef"[actual & 15];
	report(message, sizeof(message) - 1);
	finish(1);
}

static void verify_matches_peb(handle proc, const struct peb *peb)
{
	struct string expected = peb->params->command;
	uint32_t want = (uint32_t)sizeof(struct string) + (uint32_t)expected.length + 2U;
	uint32_t need = 0, got = 0;
	struct string *us;
	uint32_t i;

	CHECK((expected.length & 1U) == 0 && want <= sizeof(g_buf_a));

	EXPECT(NtQueryInformationProcess(proc, PROC_INFO_COMMAND_LINE, NULL, 0, &need),
	       STATUS_INFO_LENGTH_MISMATCH);
	CHECK(need == want);

	for (i = 0; i < want + 16U && i < sizeof(g_buf_a); i++)
		g_buf_a[i] = 0xA5;
	EXPECT(NtQueryInformationProcess(proc, PROC_INFO_COMMAND_LINE, g_buf_a, want - 1U, &got),
	       STATUS_INFO_LENGTH_MISMATCH);
	CHECK(got == want);
	for (i = 0; i < want + 16U && i < sizeof(g_buf_a); i++)
		CHECK(g_buf_a[i] == 0xA5);

	got = 0;
	OK(NtQueryInformationProcess(proc, PROC_INFO_COMMAND_LINE, g_buf_a, want, &got));
	CHECK(got == want);
	us = (struct string *)g_buf_a;
	CHECK(us->length == expected.length);
	CHECK(us->capacity == (uint16_t)(expected.length + 2U));
	CHECK(us->text == (wchar_t *)(g_buf_a + sizeof(struct string)));
	for (i = 0; i < expected.length / 2U; i++)
		CHECK(us->text[i] == expected.text[i]);
	CHECK(us->text[expected.length / 2U] == 0);
	CHECK(g_buf_a[want] == 0xA5);

	/* Distinct output buffer verifies caller-relative pointer. */
	got = 0;
	OK(NtQueryInformationProcess(proc, PROC_INFO_COMMAND_LINE, g_buf_b, sizeof(g_buf_b), &got));
	CHECK(got == want);
	us = (struct string *)g_buf_b;
	CHECK(us->text == (wchar_t *)(g_buf_b + sizeof(struct string)));
}

static status after_leader_exit(void *ctx)
{
	static const char pass[] =
		"native_command PASS class 60 self, access checks, and exited-leader worker\n";
	const int64_t limit = -50000000LL;
	const int64_t settle = -500000LL;
	struct peb *peb = ctx;

	OK(NtWaitForSingleObject(g_leader, 0, &limit));
	OK(NtDelayExecution(0, &settle));
	OK(NtClose(g_leader));
	verify_matches_peb(SELF, peb);
	report(pass, sizeof(pass) - 1);
	finish(0);
}

void NtProcessStartup(struct peb *peb)
{
	struct basic self;
	struct tbi thrd;
	struct oa empty = { .len = sizeof(empty) };
	struct client_id cid = { 0, 0 };
	handle h_qlim = 0, h_qinfo = 0, h_vmr = 0, h_set = 0, worker = 0;
	uint32_t ret = 0;
	uint32_t want;

	CHECK(peb && peb->params);
	g_out = peb->params->out;
	want = (uint32_t)sizeof(struct string) + (uint32_t)peb->params->command.length + 2U;

	OK(NtQueryInformationProcess(SELF, PROC_INFO_BASIC, &self, sizeof(self), NULL));
	CHECK(self.pid && self.peb == (uintptr_t)peb);

	verify_matches_peb(SELF, peb);

	cid.process = self.pid;
	OK(NtOpenProcess(&h_qlim, PROCESS_QUERY_LIMITED, &empty, &cid));
	OK(NtOpenProcess(&h_qinfo, PROCESS_QUERY_INFORMATION, &empty, &cid));
	OK(NtOpenProcess(&h_vmr, PROCESS_VM_READ, &empty, &cid));
	OK(NtOpenProcess(&h_set, PROCESS_SET_INFORMATION, &empty, &cid));

	verify_matches_peb(h_qlim, peb);
	verify_matches_peb(h_qinfo, peb);
	EXPECT(NtQueryInformationProcess(h_vmr, PROC_INFO_COMMAND_LINE,
					 g_buf_a, sizeof(g_buf_a), &ret),
	       STATUS_ACCESS_DENIED);
	EXPECT(NtQueryInformationProcess(h_set, PROC_INFO_COMMAND_LINE,
					 g_buf_a, sizeof(g_buf_a), &ret),
	       STATUS_ACCESS_DENIED);
	EXPECT(NtQueryInformationProcess(h_qlim, PROC_INFO_COMMAND_LINE, NULL, want, &ret),
	       STATUS_ACCESS_VIOLATION);
	EXPECT(NtSetInformationProcess(SELF, PROC_INFO_COMMAND_LINE, g_buf_a, 32),
	       STATUS_INVALID_INFO_CLASS);

	OK(NtClose(h_qlim));
	OK(NtClose(h_qinfo));
	OK(NtClose(h_vmr));
	OK(NtClose(h_set));

	OK(NtQueryInformationThread(SELF_THREAD, 0, &thrd, sizeof(thrd), NULL));
	OK(NtOpenThread(&g_leader, THREAD_WAIT_QUERY, &empty, &thrd.id));
	OK(NtCreateThreadEx(&worker, 0x1fffffU, NULL, SELF, after_leader_exit, peb,
			    0, 0, 0, 0, NULL));
	OK(NtClose(worker));
	fail(__LINE__, NtTerminateThread(SELF_THREAD, 0));
}
