// SPDX-License-Identifier: GPL-2.0-only
/*
 * What becomes of a request, here a wait for changes in a folder, when the thread that sent it ends, when it is cancelled
 * and when its handle is closed. A program may free the memory of the request right after that, so the status has to be
 * there at once. The same source runs on Windows 11 and printed thread_requests.expected; against glassbone.ko it has to
 * print the same.
 *
 * Windows: cl /O2 thread_requests.c, then thread_requests.exe > thread_requests.expected
 * Linux:   cc -O2 -Wall -Wextra -pthread -I../../include -o thread_requests thread_requests.c &&
 *          ./thread_requests thread_requests.expected
 */
#include "../common/nt_compare.h"

#define FOLDER_NAME  "gb_thread_requests"
#define FOLDER       0x01U
#define NEW_FILE     0x02U
#define AS_FILE      0x40U
#define SHARE_ALL    7U
#define OPEN_ONLY    1U
#define MAKE         3U
#define LISTS        0x00100001U /* contents, waiting */
#define DELETES      0x00110000U
#define ALL_EVENT    0x1F0003U
#define ALL_PORT     0x1F0003U
#define NAMES        1U
#define PORT_INFO    30U /* FileCompletionInformation */
#define DELETE_INFO  13U
#define KEY          7U
#define CONTEXT      0x1234U
#define UNTOUCHED    0x55U

enum way { THREAD_ENDS, CANCEL, CANCEL_ONE, CLOSE, WAYS };

static uint16_t g_base[300];
static struct {
	uint64_t folder, event, port, context;
	struct nt_iosb io;
	uint8_t changes[512];
	uint32_t status;
} g;

static void ask(void)
{
	g.io = (struct nt_iosb){ UNTOUCHED, UNTOUCHED };
	g.status = CALL("NtNotifyChangeDirectoryFile", g.folder, g.event, 0, g.context, PTR(&g.io), PTR(g.changes), sizeof(g.changes),
			NAMES, 0);
}

#ifdef _WIN32
static DWORD WINAPI asker(void *unused)
{
	(void)unused;
	ask();
	return 0;
}

static void begin_thread(void)
{
}

static void ask_in_thread(void)
{
	HANDLE t = CreateThread(NULL, 0, asker, NULL, 0, NULL);

	WaitForSingleObject(t, INFINITE);
	CloseHandle(t);
}
#else
#include <pthread.h>

static void begin_thread(void)
{
	static uint8_t tebs[1 + WAYS * 8][2 * 4096];
	static int next;
	struct gb_handle_op op = { .op = GB_HANDLE_OP_REGISTER_THREAD, .handle = PTR(tebs[next++]) };

	if (ioctl(g_fd, GLASSBONE_IOC_HANDLE, &op) || op.nt_status)
		printf("FAIL no thread: %08x\n", (uint32_t)op.nt_status);
}

static void *asker(void *unused)
{
	(void)unused;
	begin_thread();
	ask();
	CALL("NtTerminateThread", ~1ULL, 0); /* as the loader does before the thread is gone */
	return NULL;
}

static void ask_in_thread(void)
{
	pthread_t t;

	pthread_create(&t, NULL, asker, NULL);
	pthread_join(t, NULL);
}
#endif

static void look(const char *when)
{
	const int64_t now = 0;
	struct nt_iosb over = { 0 };
	uint64_t key = 0, context = 0;
	const uint32_t signaled = g.event ? CALL("NtWaitForSingleObject", g.event, 0, PTR(&now)) == 0 : 0;
	const uint32_t st = g.port ? CALL("NtRemoveIoCompletion", g.port, PTR(&key), PTR(&context), PTR(&over), PTR(&now)) : 0;

	if (g.port && !st)
		say("  %s: %08x length %u, event %u, port: key %u context %x status %08x length %u", when, (uint32_t)g.io.status,
		    (uint32_t)g.io.info, signaled, (uint32_t)key, (uint32_t)context, (uint32_t)over.status, (uint32_t)over.info);
	else
		say("  %s: %08x length %u, event %u, port %s", when, (uint32_t)g.io.status, (uint32_t)g.io.info, signaled,
		    g.port ? "empty" : "none");
}

static uint64_t open_in(const char *name, uint32_t access, uint32_t disposition, uint32_t options)
{
	uint16_t path[360];
	size_t n = units(g_base);

	memcpy(path, g_base, n * 2);
	while (*name)
		path[n++] = (uint8_t)*name++;
	path[n] = 0;
	return open_path(path, access, SHARE_ALL, disposition, options, NULL);
}

static void delete_it(const char *name, uint32_t kind)
{
	const uint64_t h = open_in(name, DELETES, OPEN_ONLY, kind | SYNC_NONALERT);
	struct nt_iosb io;
	uint8_t yes = 1;

	CALL("NtSetInformationFile", h, PTR(&io), PTR(&yes), 1, DELETE_INFO);
	CALL("NtClose", h);
}

static void pause_a_little(void)
{
	const int64_t time = -1500000; /* 150 ms */

	CALL("NtDelayExecution", 0, PTR(&time));
}

static void one(enum way way, int with_event, int with_port, int with_context)
{
	static const char *const names[WAYS] = { "the thread ends", "all are cancelled", "this one is cancelled", "the handle is closed" };
	struct nt_iosb io = { 0 };
	uint32_t st = 0;

	memset(&g, 0, sizeof(g));
	g.folder = open_in("", LISTS, OPEN_ONLY, FOLDER);
	if (with_event)
		CALL("NtCreateEvent", PTR(&g.event), ALL_EVENT, 0, 0, 0);
	if (with_port) {
		uint64_t info[2] = { 0, KEY };

		CALL("NtCreateIoCompletion", PTR(&g.port), ALL_PORT, 0, 1);
		info[0] = g.port;
		CALL("NtSetInformationFile", g.folder, PTR(&io), PTR(info), sizeof(info), PORT_INFO);
	}
	g.context = with_context ? CONTEXT : 0;
	if (way == THREAD_ENDS)
		ask_in_thread();
	else
		ask();
	say("%s, event %d, port %d, context %d: asked %08x", names[way], with_event, with_port, with_context, g.status);
	if (way == CANCEL)
		st = CALL("NtCancelIoFile", g.folder, PTR(&io));
	else if (way == CANCEL_ONE)
		st = CALL("NtCancelIoFileEx", g.folder, PTR(&g.io), PTR(&io));
	else if (way == CLOSE)
		st = CALL("NtClose", g.folder);
	look(st ? "refused" : "at once");
	if (way != CLOSE) {
		CALL("NtClose", open_in("\\new", 0x00100002U, NEW_FILE, AS_FILE));
		pause_a_little();
		look("after a new file");
		delete_it("\\new", AS_FILE);
		CALL("NtClose", g.folder);
	}
	CALL("NtClose", g.port);
	CALL("NtClose", g.event);
}

int main(int argc, char **argv)
{
	int way, kind;

	if (!begin_test(argc, argv)) {
		printf("cannot start\n");
		return 1;
	}
	begin_thread(); /* a program ends with its last one */
	test_folder(g_base, 300, FOLDER_NAME);
	CALL("NtClose", open_path(g_base, LISTS, SHARE_ALL, MAKE, FOLDER, NULL));
	for (way = 0; way < WAYS; way++)
		for (kind = 0; kind < 8; kind++)
			one(way, kind & 1, kind >> 1 & 1, kind >> 2 & 1);
	delete_it("", FOLDER);
	return end_test("thread_requests");
}
