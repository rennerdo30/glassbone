// SPDX-License-Identifier: GPL-2.0-only
/*
 * What the kernel puts in the block (TEB) of a new thread: user32's functions for 8-bit texts fail without the static string.
 * The same source runs on Windows 11 and printed thread_block.expected; against glassbone.ko it has to print the same.
 *
 * Windows: cl /O2 thread_block.c, then thread_block.exe > thread_block.expected
 * Linux:   cc -O2 -Wall -Wextra -pthread -I../../include -o thread_block thread_block.c && ./thread_block thread_block.expected
 */
#define _GNU_SOURCE
#include "../common/nt_compare.h"

#define VERSION          0x20U
#define CLIENT_ID        0x40U
#define CURRENT_LOCALE   0x108U
#define TXFS_CONTEXT     0x2E8U
#define REAL_CLIENT_ID   0x7D8U
#define STATIC_STRING    0x1258U
#define IDEAL_PROCESSOR  0x1744U
#define THIS_THREAD      (~1ULL)
#define IDEAL            13U /* ThreadIdealProcessor */

static uint64_t word(const uint8_t *teb, uint32_t at, uint32_t size)
{
	uint64_t value = 0;

	memcpy(&value, teb + at, size);
	return value;
}

static void show(const char *who, const uint8_t *teb)
{
	const uint32_t first = 0;
	uint32_t region = 0;

	CALL("NtQueryDefaultLocale", 1, PTR(&region));
	say("%s: version %x, file view %x, region is the user's: %d, second id is the first: %d", who, (uint32_t)word(teb, VERSION, 4),
	    (uint32_t)word(teb, TXFS_CONTEXT, 4), region && word(teb, CURRENT_LOCALE, 4) == region,
	    word(teb, CLIENT_ID, 8) && !memcmp(teb + CLIENT_ID, teb + REAL_CLIENT_ID, 16));
	say("  string: length %x, room %x, text at +%x", (uint32_t)word(teb, STATIC_STRING, 2), (uint32_t)word(teb, STATIC_STRING + 2, 2),
	    (uint32_t)(word(teb, STATIC_STRING + 8, 8) - PTR(teb)));
	CALL("NtSetInformationThread", THIS_THREAD, IDEAL, PTR(&first), sizeof(first));
	say("  ideal processor when set to the first: %x", (uint32_t)word(teb, IDEAL_PROCESSOR, 4));
}

#ifdef _WIN32
static DWORD WINAPI thread(void *who)
{
	show(who, (const uint8_t *)NtCurrentTeb());
	return 0;
}

static void in_thread(void)
{
	WaitForSingleObject(CreateThread(NULL, 0, thread, "next thread", 0, NULL), INFINITE);
}
#else
#include <pthread.h>
#include <unistd.h>

static void *thread(void *who)
{
	static _Alignas(4096) uint8_t tebs[2][2 * 4096];
	static int next;
	uint8_t *teb = tebs[next++];
	struct gb_handle_op op = { .op = GB_HANDLE_OP_REGISTER_THREAD, .handle = PTR(teb) };

	/* The loader's part */
	*(uint64_t *)(teb + CLIENT_ID) = (uint64_t)getpid();
	*(uint64_t *)(teb + CLIENT_ID + 8) = (uint64_t)gettid();
	if (ioctl(g_fd, GLASSBONE_IOC_HANDLE, &op) || op.nt_status)
		printf("FAIL no thread: %08x\n", (uint32_t)op.nt_status);
	show(who, teb);
	return NULL;
}

static void in_thread(void)
{
	pthread_t t;

	pthread_create(&t, NULL, thread, "next thread");
	pthread_join(t, NULL);
}
#endif

int main(int argc, char **argv)
{
	if (!begin_test(argc, argv)) {
		printf("cannot start\n");
		return 1;
	}
	thread("first thread");
	in_thread();
	return end_test("thread_block");
}
