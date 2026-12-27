// SPDX-License-Identifier: GPL-2.0-only
/*
 * A driver reads memory of the program that calls it, while other threads of the program change its
 * memory map all the time. The page is not present before the driver looks.
 *
 * Linux brings a page in for kernel code, but it does not wait when the memory map is locked at that
 * moment: it takes the access for a mistake. Then the driver saw a bad address where there was none,
 * or the kernel stopped. Drivers of Windows count on the wait.
 *
 * The driver is Windows' own ahcache.sys. A request without a file name is refused, but the driver
 * has to read it first; whatever the answer is, it has to be the same every time.
 *
 * Run only in a disposable guest after `gbctl boot <Windows folder> --drivers`.
 * Build: cc -O2 -Wall -Wextra -pthread -I../../include -o driver_memory driver_memory.c
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#include "glassbone_uapi.h"

#define LOOKUP              0U          /* ApphelpCacheServiceLookup */
#define REQUEST_BYTES       4096
#define SECONDS             10
#define CHANGERS            3
#define CHANGED_BYTES       0x200000U
#define ACCESS_VIOLATION    ((int32_t)0xC0000005)
#define NO_SUCH_DEVICE      ((int32_t)0xC000000E)
#define OBJECT_NOT_FOUND    ((int32_t)0xC0000034)

static atomic_int g_stop;

/* Maps, touches and unmaps: each step takes the lock of the memory map for writing. */
static void *change_map(void *unused)
{
	while (!atomic_load(&g_stop)) {
		char *p = mmap(NULL, CHANGED_BYTES, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_POPULATE, -1, 0);

		if (p != MAP_FAILED) {
			mprotect(p, CHANGED_BYTES / 2, PROT_READ);
			munmap(p, CHANGED_BYTES);
		}
	}
	return unused;
}

int main(void)
{
	struct gb_service_lookup lookup = { .name = "NtApphelpCacheControl" };
	const int fd = open("/dev/glassbone", O_RDWR | O_CLOEXEC);
	const int memory = memfd_create("driver_memory", MFD_CLOEXEC);
	pthread_t threads[CHANGERS];
	const time_t end = time(NULL) + SECONDS;
	uint32_t round, wrong = 0;
	int32_t expected = 0;
	int i;

	if (fd < 0 || memory < 0 || ftruncate(memory, REQUEST_BYTES) ||
	    ioctl(fd, GLASSBONE_IOC_SERVICE_LOOKUP, &lookup) || lookup.service < 0) {
		perror("driver_memory");
		return 1;
	}
	for (round = 0; !round || time(NULL) < end; round++) {
		void *p = mmap(NULL, REQUEST_BYTES, PROT_READ | PROT_WRITE, MAP_SHARED | (round ? 0 : MAP_POPULATE), memory, 0);
		struct gb_service_call call = { .service = (uint32_t)lookup.service, .args = { LOOKUP, (uintptr_t)p } };

		if (p == MAP_FAILED || ioctl(fd, GLASSBONE_IOC_SERVICE_CALL, &call)) {
			perror("driver_memory");
			return 1;
		}
		munmap(p, REQUEST_BYTES);
		if (!round) {
			expected = call.nt_status;
			if (expected == ACCESS_VIOLATION || expected == NO_SUCH_DEVICE || expected == OBJECT_NOT_FOUND) {
				printf("driver_memory: ahcache.sys does not answer: %08x\n", (uint32_t)expected);
				return 1;
			}
			for (i = 0; i < CHANGERS; i++)
				pthread_create(&threads[i], NULL, change_map, NULL);
		} else if (call.nt_status != expected && !wrong++) {
			printf("round %u: %08x instead of %08x\n", round, (uint32_t)call.nt_status, (uint32_t)expected);
		}
	}
	atomic_store(&g_stop, 1);
	for (i = 0; i < CHANGERS; i++)
		pthread_join(threads[i], NULL);
	printf("driver_memory: %u requests answered with %08x, %u wrong\n", round, (uint32_t)expected, wrong);
	return wrong != 0;
}
