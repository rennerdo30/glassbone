/* SPDX-License-Identifier: GPL-2.0-only */
/* What locker.sys and driver_locks.c agree on */
#ifndef LOCKER_H
#define LOCKER_H

#include <stdint.h>

#define LOCKER_RUN    0x00222000U /* locker_job: takes a lock again and again; returns locker_result */
#define LOCKER_RESULT 0x00222004U /* the kind of lock; returns locker_result, over all threads */
#define LOCKER_WAIT   0x00222008U /* locker_wait: waits for LOCKER_SET with an event on the driver's stack */
#define LOCKER_SET    0x0022200CU /* ends one such wait */
#define LOCKER_WAITS  0x00222010U /* returns locker_waits */
#define LOCKER_PEEK   0x00222014U /* locker_peek: reads the memory of another program from inside it; returns a uint64_t */
#define LOCKER_STACK  0x00222018U /* uses that many bytes of stack; returns how many the driver saw below it */

enum locker_kind {
	LOCKER_SPIN,
	LOCKER_EX_SPIN,
	LOCKER_FAST_MUTEX,
	LOCKER_GUARDED_MUTEX,
	LOCKER_PUSH,
	LOCKER_RESOURCE,
	LOCKER_FAST_RESOURCE,
	LOCKER_MUTEX,
	LOCKER_LIST,    /* a list that is changed with ExInterlocked functions and under the same lock by hand */
	LOCKER_RUNDOWN,
	LOCKER_KINDS
};

struct locker_job {
	uint32_t kind, rounds;
	uint32_t naps; /* one of so many rounds sleeps while it has the lock; 0: none */
	uint32_t most_ms; /* then it is enough: a mutex goes to a thread that sleeps, which takes long on a busy computer */
};

struct locker_result {
	uint64_t done;     /* rounds that changed the number, counted outside of the lock */
	uint64_t number;   /* what they did under the lock */
	uint64_t mistakes; /* somebody else was there as well */
};

struct locker_wait {
	uint32_t user_mode;
};

struct locker_waits {
	uint32_t waiting;       /* now */
	uint32_t ended;         /* because of LOCKER_SET */
	uint32_t cut_short;     /* without it */
	uint32_t last_status;
};

struct locker_peek {
	uint64_t process, address;
};

#endif
