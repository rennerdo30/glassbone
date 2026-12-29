// SPDX-License-Identifier: GPL-2.0-only
/*
 * Exercises glassbone.ko stage K2 dispatcher objects and NT system services:
 * Event (Notification & Synchronization), Mutant (recursive ownership,
 * cross-thread contention, thread-exit abandonment), Semaphore (count/limit),
 * Timer (one-shot, periodic, cancel, query), NtWaitForSingleObject,
 * NtWaitForMultipleObjects (WaitAny & WaitAll, duplicate handling),
 * NtSignalAndWaitForSingleObject, NtDelayExecution, alerts by thread id, and access mask checks.
 *
 * Build: cc -O2 -Wall -Wextra -pthread -I../../include -o ke_services ke_services.c
 */
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <linux/types.h>
#include "glassbone_uapi.h"

#define STATUS_SUCCESS                  0
#define STATUS_WAIT_0                   0
#define STATUS_ABANDONED_WAIT_0         ((int32_t)0x00000080)
#define STATUS_KERNEL_APC               ((int32_t)0x00000100)
#define STATUS_ALERTED                  ((int32_t)0x00000101)
#define STATUS_TIMEOUT                  ((int32_t)0x00000102)
#define STATUS_OBJECT_NAME_EXISTS       ((int32_t)0x40000000)
#define STATUS_INVALID_INFO_CLASS       ((int32_t)0xC0000003)
#define STATUS_INFO_LENGTH_MISMATCH     ((int32_t)0xC0000004)
#define STATUS_ACCESS_VIOLATION         ((int32_t)0xC0000005)
#define STATUS_INVALID_HANDLE           ((int32_t)0xC0000008)
#define STATUS_INVALID_CID              ((int32_t)0xC000000B)
#define STATUS_INVALID_PARAMETER        ((int32_t)0xC000000D)
#define STATUS_ACCESS_DENIED            ((int32_t)0xC0000022)
#define STATUS_OBJECT_TYPE_MISMATCH     ((int32_t)0xC0000024)
#define STATUS_MUTANT_NOT_OWNED         ((int32_t)0xC0000046)
#define STATUS_SEMAPHORE_LIMIT_EXCEEDED ((int32_t)0xC0000047)

#define SYNCHRONIZE                     0x00100000U
#define GENERIC_ALL                     0x10000000U
#define EVENT_ALL_ACCESS                0x001F0003U
#define EVENT_MODIFY_STATE              0x0002U
#define MUTANT_ALL_ACCESS               0x001F0001U
#define SEMAPHORE_ALL_ACCESS            0x001F0003U
#define TIMER_ALL_ACCESS                0x001F0003U
#define OBJ_CASE_INSENSITIVE            0x40U
#define OBJ_OPENIF                      0x80U

#define WaitAll                         0
#define WaitAny                         1
#define NotificationEvent               0
#define SynchronizationEvent            1
#define NotificationTimer               0
#define SynchronizationTimer            1

struct ustr {
	uint16_t length;
	uint16_t maximum_length;
	uint32_t pad;
	uint16_t *buffer;
};

struct oattr {
	uint32_t length;
	uint32_t pad0;
	uint64_t root;
	struct ustr *name;
	uint32_t attributes;
	uint32_t pad1;
	void *sd;
	void *sqos;
};

struct event_basic_info {
	uint32_t event_type;
	int32_t  event_state;
};

struct mutant_basic_info {
	int32_t current_count;
	uint8_t owned_by_caller;
	uint8_t abandoned_state;
	uint8_t pad[2];
};

struct sem_basic_info {
	int32_t current_count;
	int32_t maximum_count;
};

struct timer_basic_info {
	int64_t remaining_time;
	uint8_t timer_state;
	uint8_t pad[7];
};

static int g_fd, g_failures;

static void check(int ok, const char *what)
{
	printf("%s %s\n", ok ? "PASS" : "FAIL", what);
	if (!ok)
		g_failures++;
}

static int64_t now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (int64_t)ts.tv_sec * 1000LL + ts.tv_nsec / 1000000LL;
}

static int32_t svc_args(const char *name, const uint64_t *args, size_t count)
{
	struct gb_service_lookup lk = { 0 };
	struct gb_service_call call = { 0 };

	strncpy(lk.name, name, sizeof(lk.name) - 1);
	if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_LOOKUP, &lk) || lk.service < 0)
		return -1;
	call.service = (uint32_t)lk.service;
	if (count > GB_SERVICE_MAX_ARGS)
		count = GB_SERVICE_MAX_ARGS;
	memcpy(call.args, args, count * sizeof(uint64_t));
	if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_CALL, &call))
		return -2;
	return call.nt_status;
}

static int32_t svc(const char *name, uint64_t a0, uint64_t a1, uint64_t a2,
		   uint64_t a3, uint64_t a4, uint64_t a5, uint64_t a6)
{
	uint64_t args[7] = { a0, a1, a2, a3, a4, a5, a6 };

	return svc_args(name, args, 7);
}

static int grant_tcb_privilege(void)
{
	static const uint8_t sid_a[12] = { 1, 1, 0, 0, 0, 0, 0, 5, 99 };
	static const uint8_t sid_b[12] = { 1, 1, 0, 0, 0, 0, 0, 5, 88 };
	struct sid_attrs { uint64_t sid; uint32_t attrs, pad; };
	struct sid_attrs user = { (uintptr_t)sid_a, 0, 0 };
	struct { uint32_t count, pad; struct sid_attrs groups[1]; } groups =
		{ 1, 0, { { (uintptr_t)sid_b, 7, 0 } } };
	struct __attribute__((packed)) { uint32_t count; uint64_t luid; uint32_t attrs; }
		privs = { 1, 7ULL /* SeTcbPrivilege */, 3U };
	uint64_t token = 0, auth_id = 0x1245, owner = (uintptr_t)sid_a, group = (uintptr_t)sid_b;
	int64_t expires = INT64_MAX;
	uint8_t source[16] = "GBKEIR";
	uint64_t args[13] = {
		(uintptr_t)&token, 0x000F01FFU, 0, 1, (uintptr_t)&auth_id, (uintptr_t)&expires,
		(uintptr_t)&user, (uintptr_t)&groups, (uintptr_t)&privs, (uintptr_t)&owner,
		(uintptr_t)&group, 0, (uintptr_t)source
	};
	struct gb_handle_op set_op = { .op = GB_HANDLE_OP_SET_PROCESS_TOKEN };

	if (svc_args("NtCreateToken", args, 13) != STATUS_SUCCESS || !token)
		return 0;
	set_op.handle = token;
	if (ioctl(g_fd, GLASSBONE_IOC_HANDLE, &set_op) || set_op.nt_status) {
		struct gb_handle_op close_op = { .op = GB_HANDLE_OP_CLOSE, .handle = token };
		(void)ioctl(g_fd, GLASSBONE_IOC_HANDLE, &close_op);
		return 0;
	}
	{
		struct gb_handle_op close_op = { .op = GB_HANDLE_OP_CLOSE, .handle = token };
		(void)ioctl(g_fd, GLASSBONE_IOC_HANDLE, &close_op);
	}
	return 1;
}

static int close_handle(uint64_t h)
{
	struct gb_handle_op op = { .op = GB_HANDLE_OP_CLOSE, .handle = h };

	return ioctl(g_fd, GLASSBONE_IOC_HANDLE, &op) == 0 && op.nt_status == 0;
}

/* ---- Thread helpers ---- */

struct wake_arg {
	uint64_t handle;
	int      delay_ms;
	int      kind; /* 0=event, 1=sem, 2=abandon_mutant */
	uint64_t ready_ev;
};

static void *worker_signal(void *p)
{
	struct wake_arg *a = p;

	if (a->kind == 2) {
		/* Acquire mutant, signal ready_ev, then exit without releasing -> abandon! */
		int32_t st = svc("NtWaitForSingleObject", a->handle, 0, 0, 0, 0, 0, 0);

		if (st == STATUS_WAIT_0) {
			svc("NtSetEvent", a->ready_ev, 0, 0, 0, 0, 0, 0);
			usleep(20000);
		}
		return NULL;
	}

	usleep((useconds_t)a->delay_ms * 1000U);
	if (a->kind == 0)
		svc("NtSetEvent", a->handle, 0, 0, 0, 0, 0, 0);
	else if (a->kind == 1)
		svc("NtReleaseSemaphore", a->handle, 1, 0, 0, 0, 0, 0);
	return NULL;
}

struct waiter_arg {
	uint64_t handle;
	int32_t  status;
};

static void *worker_wait(void *p)
{
	struct waiter_arg *a = p;
	int64_t timeout = -20000000LL; /* 2 s */

	a->status = svc("NtWaitForSingleObject", a->handle, 0,
			(uint64_t)(uintptr_t)&timeout, 0, 0, 0, 0);
	return NULL;
}

/* ---- Alerts by thread id: what the locks of ntdll sleep on. As on Windows 11 ---- */

#define ALERT_ROUNDS 20000

static uint64_t nt_thread_id(void)
{
	return (uint64_t)syscall(SYS_gettid) * 4;
}

static int32_t wait_alert(int64_t timeout, int endless)
{
	return svc("NtWaitForAlertByThreadId", 0, endless ? 0 : (uint64_t)(uintptr_t)&timeout, 0, 0, 0, 0, 0);
}

static int32_t alert_id(uint64_t id)
{
	return svc("NtAlertThreadByThreadId", id, 0, 0, 0, 0, 0, 0);
}

struct partner {
	uint64_t id;     /* set by the thread itself */
	uint64_t first;  /* who began */
	int32_t  bad;
};

/* Two threads wake each other in turn: one lost alert and both sleep. */
static void *play(void *p)
{
	struct partner *me = p;
	int i;

	__atomic_store_n(&me->id, nt_thread_id(), __ATOMIC_RELEASE);
	for (i = 0; i < ALERT_ROUNDS && !me->bad; i++) {
		if (wait_alert(-50000000LL, 0) != STATUS_ALERTED || alert_id(me->first) != STATUS_SUCCESS)
			me->bad = 1;
	}
	return NULL;
}

static void nothing(int sig)
{
	(void)sig;
}

struct interrupted {
	pthread_t thread;
};

static void *interrupt(void *p)
{
	struct interrupted *a = p;

	usleep(50000);
	pthread_kill(a->thread, SIGUSR1);
	return NULL;
}

static void test_alerts(void)
{
	const uint64_t me = nt_thread_id();
	struct partner partner = { .first = me };
	struct interrupted self = { pthread_self() };
	uint64_t ids[2] = { me, 0 }, parameter[2] = { 1, 0 };
	struct sigaction act = { .sa_handler = nothing };
	pthread_t th;
	int64_t t0;
	int32_t st;
	int i, ok = 1;
	pid_t child;

	check(wait_alert(0, 0) == STATUS_TIMEOUT, "no alert: a wait without time ends at once");
	t0 = now_ms();
	check(wait_alert(-200000, 0) == STATUS_TIMEOUT && now_ms() - t0 >= 19, "a wait of 20 ms ends in time");
	check(alert_id(me) == STATUS_SUCCESS && alert_id(me) == STATUS_SUCCESS &&
	      wait_alert(0, 0) == STATUS_ALERTED && wait_alert(0, 0) == STATUS_TIMEOUT, "two alerts are one");
	alert_id(me);
	check(wait_alert(0, 1) == STATUS_ALERTED, "an alert waits for an endless wait");
	check(svc("NtWaitForAlertByThreadId", 0, 8, 0, 0, 0, 0, 0) == STATUS_ACCESS_VIOLATION, "a wrong time");
	check(alert_id(0) == STATUS_INVALID_CID && alert_id(0x7ffffff0) == STATUS_INVALID_CID, "wrong ids");

	pthread_create(&th, NULL, play, &partner);
	while (!__atomic_load_n(&partner.id, __ATOMIC_ACQUIRE))
		usleep(100);
	for (i = 0; i < ALERT_ROUNDS && ok; i++)
		ok = alert_id(partner.id) == STATUS_SUCCESS && wait_alert(-50000000LL, 0) == STATUS_ALERTED;
	pthread_join(th, NULL);
	check(ok && !partner.bad, "two threads wake each other 20000 times");

	sigaction(SIGUSR1, &act, NULL);
	pthread_create(&th, NULL, interrupt, &self);
	t0 = now_ms();
	st = wait_alert(-5000000LL, 0);
	pthread_join(th, NULL);
	check(st == STATUS_TIMEOUT && now_ms() - t0 >= 499 && now_ms() - t0 < 1500,
	      "a signal of Linux neither ends the wait nor makes it longer");

	ids[1] = 0x7ffffff0;
	check(svc("NtAlertMultipleThreadByThreadId", (uint64_t)(uintptr_t)ids, 2, 0, 0, 0, 0, 0) == STATUS_INVALID_CID &&
	      wait_alert(0, 0) == STATUS_TIMEOUT, "with one wrong id nobody is alerted");
	check(!svc("NtAlertMultipleThreadByThreadId", (uint64_t)(uintptr_t)ids, 1, 0, 0, 0, 0, 0) &&
	      wait_alert(0, 0) == STATUS_ALERTED, "alert several");
	check(!svc("NtAlertMultipleThreadByThreadId", (uint64_t)(uintptr_t)ids, 0, 0, 0, 0, 0, 0) &&
	      svc("NtAlertMultipleThreadByThreadId", 0, 1, 0, 0, 0, 0, 0) == STATUS_ACCESS_VIOLATION &&
	      svc("NtAlertMultipleThreadByThreadId", (uint64_t)(uintptr_t)ids, 1, (uint64_t)(uintptr_t)parameter, 1,
		  0, 0, 0) == STATUS_INVALID_PARAMETER, "none, a wrong list, an unknown parameter");

	child = fork();
	if (!child) {
		/* A process of its own once it asks for anything */
		_exit(alert_id(me) == STATUS_ACCESS_DENIED ? 0 : 1);
	}
	check(child > 0 && waitpid(child, &i, 0) == child && WIFEXITED(i) && !WEXITSTATUS(i),
	      "a thread of another process cannot be alerted");
}

int main(void)
{
	int32_t st;
	int32_t prev = 0;
	uint32_t retlen = 0;
	int64_t zero_to = 0;
	int64_t short_to = -500000LL; /* 50 ms */
	int64_t long_to = -20000000LL; /* 2 s */

	g_fd = open("/dev/glassbone", O_RDWR);
	if (g_fd < 0) {
		perror("/dev/glassbone");
		return 2;
	}

	/* 1. NotificationEvent & SynchronizationEvent */
	{
		uint64_t ev_n = 0, ev_s = 0, ev_ro = 0;
		struct event_basic_info info;

		st = svc("NtCreateEvent", (uint64_t)(uintptr_t)&ev_n, GENERIC_ALL, 0,
			 NotificationEvent, 0, 0, 0);
		check(st == STATUS_SUCCESS && ev_n >= 0x20000, "NtCreateEvent (Notification, unsignaled)");

		st = svc("NtWaitForSingleObject", ev_n, 0, (uint64_t)(uintptr_t)&zero_to, 0, 0, 0, 0);
		check(st == STATUS_TIMEOUT, "unsignaled NotificationEvent times out immediately");

		st = svc("NtSetEvent", ev_n, (uint64_t)(uintptr_t)&prev, 0, 0, 0, 0, 0);
		check(st == STATUS_SUCCESS && prev == 0, "NtSetEvent returns previous state 0");

		/* NotificationEvent stays signaled across multiple waits */
		st = svc("NtWaitForSingleObject", ev_n, 0, (uint64_t)(uintptr_t)&zero_to, 0, 0, 0, 0);
		check(st == STATUS_WAIT_0, "NotificationEvent wait #1 succeeds");
		st = svc("NtWaitForSingleObject", ev_n, 0, (uint64_t)(uintptr_t)&zero_to, 0, 0, 0, 0);
		check(st == STATUS_WAIT_0, "NotificationEvent wait #2 stays signaled");

		st = svc("NtQueryEvent", ev_n, 0, (uint64_t)(uintptr_t)&info, sizeof(info),
			 (uint64_t)(uintptr_t)&retlen, 0, 0);
		check(st == STATUS_SUCCESS && retlen == sizeof(info) &&
		      info.event_type == NotificationEvent && info.event_state == 1,
		      "NtQueryEvent reports type=Notification, state=1");

		st = svc("NtResetEvent", ev_n, (uint64_t)(uintptr_t)&prev, 0, 0, 0, 0, 0);
		check(st == STATUS_SUCCESS && prev == 1, "NtResetEvent returns previous state 1");
		st = svc("NtWaitForSingleObject", ev_n, 0, (uint64_t)(uintptr_t)&zero_to, 0, 0, 0, 0);
		check(st == STATUS_TIMEOUT, "reset NotificationEvent times out");

		/* SynchronizationEvent auto-resets on wait */
		st = svc("NtCreateEvent", (uint64_t)(uintptr_t)&ev_s, EVENT_ALL_ACCESS, 0,
			 SynchronizationEvent, 1, 0, 0);
		check(st == STATUS_SUCCESS, "NtCreateEvent (Synchronization, signaled)");
		st = svc("NtWaitForSingleObject", ev_s, 0, (uint64_t)(uintptr_t)&zero_to, 0, 0, 0, 0);
		check(st == STATUS_WAIT_0, "SynchronizationEvent wait #1 consumes signal");
		st = svc("NtWaitForSingleObject", ev_s, 0, (uint64_t)(uintptr_t)&zero_to, 0, 0, 0, 0);
		check(st == STATUS_TIMEOUT, "SynchronizationEvent auto-resets after wait");

		/* Access mask enforcement: EVENT_MODIFY_STATE without SYNCHRONIZE */
		st = svc("NtCreateEvent", (uint64_t)(uintptr_t)&ev_ro, EVENT_MODIFY_STATE, 0,
			 NotificationEvent, 1, 0, 0);
		check(st == STATUS_SUCCESS, "NtCreateEvent with EVENT_MODIFY_STATE only");
		st = svc("NtWaitForSingleObject", ev_ro, 0, (uint64_t)(uintptr_t)&zero_to, 0, 0, 0, 0);
		check(st == STATUS_ACCESS_DENIED, "wait without SYNCHRONIZE fails with ACCESS_DENIED");

		/* Pulse wakes waiting threads and leaves event unsignaled */
		{
			pthread_t t1, t2;
			struct waiter_arg w1 = { .handle = ev_n }, w2 = { .handle = ev_n };

			pthread_create(&t1, NULL, worker_wait, &w1);
			pthread_create(&t2, NULL, worker_wait, &w2);
			usleep(30000);
			st = svc("NtPulseEvent", ev_n, (uint64_t)(uintptr_t)&prev, 0, 0, 0, 0, 0);
			pthread_join(t1, NULL);
			pthread_join(t2, NULL);
			check(st == STATUS_SUCCESS && prev == 0 &&
			      w1.status == STATUS_WAIT_0 && w2.status == STATUS_WAIT_0,
			      "NtPulseEvent wakes all waiters on NotificationEvent");
			st = svc("NtWaitForSingleObject", ev_n, 0, (uint64_t)(uintptr_t)&zero_to,
				 0, 0, 0, 0);
			check(st == STATUS_TIMEOUT, "NtPulseEvent leaves event unsignaled");
		}

		/* Named event create + OBJ_OPENIF + NtOpenEvent */
		{
			uint16_t ename[] = { '\\', 'G', 'b', 'K', '2', 'E', 'v', 'e', 'n', 't' };
			struct ustr u = { sizeof(ename), sizeof(ename), 0, ename };
			struct oattr oa = { .length = sizeof(oa), .name = &u,
					    .attributes = OBJ_CASE_INSENSITIVE | OBJ_OPENIF };
			uint64_t h1 = 0, h2 = 0, h3 = 0;

			st = svc("NtCreateEvent", (uint64_t)(uintptr_t)&h1, EVENT_ALL_ACCESS,
				 (uint64_t)(uintptr_t)&oa, NotificationEvent, 0, 0, 0);
			check(st == STATUS_SUCCESS, "named NtCreateEvent creates new object");
			st = svc("NtCreateEvent", (uint64_t)(uintptr_t)&h2, EVENT_ALL_ACCESS,
				 (uint64_t)(uintptr_t)&oa, NotificationEvent, 0, 0, 0);
			check(st == STATUS_OBJECT_NAME_EXISTS, "OBJ_OPENIF opens existing named event");
			st = svc("NtOpenEvent", (uint64_t)(uintptr_t)&h3, EVENT_ALL_ACCESS,
				 (uint64_t)(uintptr_t)&oa, 0, 0, 0, 0);
			check(st == STATUS_SUCCESS, "NtOpenEvent opens named event");
			svc("NtSetEvent", h1, 0, 0, 0, 0, 0, 0);
			st = svc("NtWaitForSingleObject", h3, 0, (uint64_t)(uintptr_t)&zero_to,
				 0, 0, 0, 0);
			check(st == STATUS_WAIT_0, "signal on h1 is visible through h3");
			close_handle(h3);
			close_handle(h2);
			close_handle(h1);
		}

		close_handle(ev_ro);
		close_handle(ev_s);
		close_handle(ev_n);
	}

	/* 2. Mutant: recursion, not-owned error, cross-thread exit abandonment */
	{
		uint64_t mut = 0, ready = 0;
		struct mutant_basic_info minfo;
		pthread_t th;
		struct wake_arg wa;

		st = svc("NtCreateMutant", (uint64_t)(uintptr_t)&mut, MUTANT_ALL_ACCESS, 0, 1, 0, 0, 0);
		check(st == STATUS_SUCCESS, "NtCreateMutant (InitialOwner=TRUE)");

		/* Recursive acquire */
		st = svc("NtWaitForSingleObject", mut, 0, (uint64_t)(uintptr_t)&zero_to, 0, 0, 0, 0);
		check(st == STATUS_WAIT_0, "Mutant recursive acquire succeeds");
		st = svc("NtQueryMutant", mut, 0, (uint64_t)(uintptr_t)&minfo, sizeof(minfo),
			 (uint64_t)(uintptr_t)&retlen, 0, 0);
		check(st == STATUS_SUCCESS && minfo.current_count == -1 &&
		      minfo.owned_by_caller == 1 && minfo.abandoned_state == 0,
		      "NtQueryMutant shows count=-1, owned_by_caller=1");

		st = svc("NtReleaseMutant", mut, (uint64_t)(uintptr_t)&prev, 0, 0, 0, 0, 0);
		check(st == STATUS_SUCCESS && prev == -1, "first NtReleaseMutant prev=-1");
		st = svc("NtReleaseMutant", mut, (uint64_t)(uintptr_t)&prev, 0, 0, 0, 0, 0);
		check(st == STATUS_SUCCESS && prev == 0, "second NtReleaseMutant prev=0 (now free)");
		st = svc("NtReleaseMutant", mut, (uint64_t)(uintptr_t)&prev, 0, 0, 0, 0, 0);
		check(st == STATUS_MUTANT_NOT_OWNED, "releasing unowned mutant fails with MUTANT_NOT_OWNED");

		/* Cross-thread abandonment via sched_process_exit */
		svc("NtCreateEvent", (uint64_t)(uintptr_t)&ready, EVENT_ALL_ACCESS, 0,
		    NotificationEvent, 0, 0, 0);
		wa.handle = mut;
		wa.delay_ms = 0;
		wa.kind = 2;
		wa.ready_ev = ready;
		pthread_create(&th, NULL, worker_signal, &wa);
		svc("NtWaitForSingleObject", ready, 0, (uint64_t)(uintptr_t)&long_to, 0, 0, 0, 0);
		/* Now wait on the mutant while worker exits without releasing it */
		st = svc("NtWaitForSingleObject", mut, 0, (uint64_t)(uintptr_t)&long_to, 0, 0, 0, 0);
		pthread_join(th, NULL);
		check(st == STATUS_ABANDONED_WAIT_0,
		      "exiting thread abandons owned mutant -> STATUS_ABANDONED_WAIT_0");
		st = svc("NtReleaseMutant", mut, 0, 0, 0, 0, 0, 0);
		check(st == STATUS_SUCCESS, "new owner can release abandoned mutant");

		close_handle(ready);
		close_handle(mut);
	}

	/* 3. Semaphore: counts, limit exceeded, blocking wakeup */
	{
		uint64_t sem = 0;
		struct sem_basic_info sinfo;
		pthread_t th;
		struct wake_arg wa;

		st = svc("NtCreateSemaphore", (uint64_t)(uintptr_t)&sem, SEMAPHORE_ALL_ACCESS, 0,
			 3, 2, 0, 0);
		check(st == STATUS_INVALID_PARAMETER, "NtCreateSemaphore rejects initial > max");

		st = svc("NtCreateSemaphore", (uint64_t)(uintptr_t)&sem, SEMAPHORE_ALL_ACCESS, 0,
			 1, 2, 0, 0);
		check(st == STATUS_SUCCESS, "NtCreateSemaphore (1, 2)");
		st = svc("NtReleaseSemaphore", sem, 2, (uint64_t)(uintptr_t)&prev, 0, 0, 0, 0);
		check(st == STATUS_SEMAPHORE_LIMIT_EXCEEDED, "NtReleaseSemaphore rejects > max");
		st = svc("NtQuerySemaphore", sem, 0, (uint64_t)(uintptr_t)&sinfo, sizeof(sinfo),
			 (uint64_t)(uintptr_t)&retlen, 0, 0);
		check(st == STATUS_SUCCESS && sinfo.current_count == 1 && sinfo.maximum_count == 2,
		      "failed release leaves semaphore count unchanged");

		st = svc("NtWaitForSingleObject", sem, 0, (uint64_t)(uintptr_t)&zero_to, 0, 0, 0, 0);
		check(st == STATUS_WAIT_0, "semaphore consume 1 -> 0");

		wa.handle = sem;
		wa.delay_ms = 40;
		wa.kind = 1;
		wa.ready_ev = 0;
		pthread_create(&th, NULL, worker_signal, &wa);
		st = svc("NtWaitForSingleObject", sem, 0, (uint64_t)(uintptr_t)&long_to, 0, 0, 0, 0);
		pthread_join(th, NULL);
		check(st == STATUS_WAIT_0, "blocking semaphore wait woken by NtReleaseSemaphore");
		close_handle(sem);
	}

	/* 4. Timer: one-shot, query, cancel, periodic */
	{
		uint64_t tmr = 0, ptmr = 0;
		struct timer_basic_info tinfo;
		int64_t due = -600000LL; /* 60 ms */
		int64_t t0, elapsed;
		uint8_t prev_b = 99;

		st = svc("NtCreateTimer", (uint64_t)(uintptr_t)&tmr, TIMER_ALL_ACCESS, 0,
			 NotificationTimer, 0, 0, 0);
		check(st == STATUS_SUCCESS, "NtCreateTimer (Notification)");

		t0 = now_ms();
		st = svc("NtSetTimer", tmr, (uint64_t)(uintptr_t)&due, 0, 0, 0, 0,
			 (uint64_t)(uintptr_t)&prev_b);
		check(st == STATUS_SUCCESS && prev_b == 0, "NtSetTimer (60 ms) prev=0");

		st = svc("NtQueryTimer", tmr, 0, (uint64_t)(uintptr_t)&tinfo, sizeof(tinfo),
			 (uint64_t)(uintptr_t)&retlen, 0, 0);
		check(st == STATUS_SUCCESS && tinfo.timer_state == 0 && tinfo.remaining_time > 0,
		      "NtQueryTimer shows pending remaining time");

		st = svc("NtWaitForSingleObject", tmr, 0, (uint64_t)(uintptr_t)&long_to, 0, 0, 0, 0);
		elapsed = now_ms() - t0;
		check(st == STATUS_WAIT_0 && elapsed >= 50 && elapsed < 1000,
		      "NotificationTimer fires after ~60 ms");

		st = svc("NtCancelTimer", tmr, (uint64_t)(uintptr_t)&prev_b, 0, 0, 0, 0, 0);
		check(st == STATUS_SUCCESS && prev_b == 1,
		      "NtCancelTimer reports signaled state=1 after firing");

		/* Periodic SynchronizationTimer: fires 3 times at 30 ms period */
		svc("NtCreateTimer", (uint64_t)(uintptr_t)&ptmr, TIMER_ALL_ACCESS, 0,
		    SynchronizationTimer, 0, 0, 0);
		due = -300000LL; /* 30 ms */
		t0 = now_ms();
		st = svc("NtSetTimer", ptmr, (uint64_t)(uintptr_t)&due, 0, 0, 0, 30, 0);
		check(st == STATUS_SUCCESS, "NtSetTimer periodic 30 ms");
		st = svc("NtWaitForSingleObject", ptmr, 0, (uint64_t)(uintptr_t)&long_to, 0, 0, 0, 0);
		st |= svc("NtWaitForSingleObject", ptmr, 0, (uint64_t)(uintptr_t)&long_to, 0, 0, 0, 0);
		st |= svc("NtWaitForSingleObject", ptmr, 0, (uint64_t)(uintptr_t)&long_to, 0, 0, 0, 0);
		elapsed = now_ms() - t0;
		check(st == STATUS_WAIT_0 && elapsed >= 75 && elapsed < 1000,
		      "periodic SynchronizationTimer delivers 3 ticks");
		svc("NtCancelTimer", ptmr, 0, 0, 0, 0, 0, 0);

		close_handle(ptmr);
		close_handle(tmr);
	}

	/* 5. WaitForMultipleObjects (WaitAny & WaitAll) + SignalAndWait + DelayExecution */
	{
		uint64_t e0 = 0, e1 = 0;
		uint64_t handles[2];
		pthread_t th;
		struct wake_arg wa;
		int64_t t0, elapsed;

		svc("NtCreateEvent", (uint64_t)(uintptr_t)&e0, EVENT_ALL_ACCESS, 0,
		    SynchronizationEvent, 0, 0, 0);
		svc("NtCreateEvent", (uint64_t)(uintptr_t)&e1, EVENT_ALL_ACCESS, 0,
		    SynchronizationEvent, 0, 0, 0);
		handles[0] = e0;
		handles[1] = e1;

		/* WaitAny wakes with index 1 when e1 is signaled */
		wa.handle = e1;
		wa.delay_ms = 35;
		wa.kind = 0;
		wa.ready_ev = 0;
		pthread_create(&th, NULL, worker_signal, &wa);
		st = svc("NtWaitForMultipleObjects", 2, (uint64_t)(uintptr_t)handles, WaitAny, 0,
			 (uint64_t)(uintptr_t)&long_to, 0, 0);
		pthread_join(th, NULL);
		check(st == STATUS_WAIT_0 + 1, "WaitAny returns STATUS_WAIT_0 + 1 for second handle");

		/* WaitAll rejects duplicate objects */
		{
			uint64_t dup[2] = { e0, e0 };

			st = svc("NtWaitForMultipleObjects", 2, (uint64_t)(uintptr_t)dup, WaitAll, 0,
				 (uint64_t)(uintptr_t)&zero_to, 0, 0);
			check(st == (int32_t)0xC0000030, "WaitAll rejects duplicate objects"); /* STATUS_INVALID_PARAMETER_MIX */
		}

		/* WaitAll waits for BOTH e0 and e1 without prematurely consuming e0 */
		svc("NtSetEvent", e0, 0, 0, 0, 0, 0, 0);
		st = svc("NtWaitForMultipleObjects", 2, (uint64_t)(uintptr_t)handles, WaitAll, 0,
			 (uint64_t)(uintptr_t)&short_to, 0, 0);
		check(st == STATUS_TIMEOUT, "WaitAll times out when only e0 is signaled");
		/* e0 must NOT have been consumed by the timed-out WaitAll */
		wa.handle = e1;
		wa.delay_ms = 35;
		wa.kind = 0;
		pthread_create(&th, NULL, worker_signal, &wa);
		st = svc("NtWaitForMultipleObjects", 2, (uint64_t)(uintptr_t)handles, WaitAll, 0,
			 (uint64_t)(uintptr_t)&long_to, 0, 0);
		pthread_join(th, NULL);
		check(st == STATUS_WAIT_0, "WaitAll wakes atomically once e1 is also signaled");

		/* NtSignalAndWaitForSingleObject */
		svc("NtSetEvent", e1, 0, 0, 0, 0, 0, 0);
		st = svc("NtSignalAndWaitForSingleObject", e0, e1, 0,
			 (uint64_t)(uintptr_t)&zero_to, 0, 0, 0);
		check(st == STATUS_WAIT_0, "NtSignalAndWaitForSingleObject succeeds");
		st = svc("NtWaitForSingleObject", e0, 0, (uint64_t)(uintptr_t)&zero_to, 0, 0, 0, 0);
		check(st == STATUS_WAIT_0, "SignalHandle e0 was signaled by SignalAndWait");

		/* NtDelayExecution */
		t0 = now_ms();
		st = svc("NtDelayExecution", 0, (uint64_t)(uintptr_t)&short_to, 0, 0, 0, 0, 0);
		elapsed = now_ms() - t0;
		check(st == STATUS_SUCCESS && elapsed >= 40 && elapsed < 1000,
		      "NtDelayExecution sleeps ~50 ms");

		close_handle(e1);
		close_handle(e0);
	}

	/* 6. Non-waitable handle check */
	{
		uint16_t dname[] = { '\\', 'G', 'b', 'K', '2', 'D', 'i', 'r' };
		struct ustr u = { sizeof(dname), sizeof(dname), 0, dname };
		struct oattr oa = { .length = sizeof(oa), .name = &u,
				    .attributes = OBJ_CASE_INSENSITIVE };
		uint64_t dir = 0;

		st = svc("NtCreateDirectoryObject", (uint64_t)(uintptr_t)&dir, 0x001F000F,
			 (uint64_t)(uintptr_t)&oa, 0, 0, 0, 0);
		check(st == STATUS_SUCCESS, "created Directory for negative wait check");
		st = svc("NtWaitForSingleObject", dir, 0, (uint64_t)(uintptr_t)&zero_to, 0, 0, 0, 0);
		check(st == STATUS_INVALID_HANDLE, "waiting on Directory fails with INVALID_HANDLE");
		close_handle(dir);
	}

	/* 7. ETW notification event integration with real kernel Event handles */
	{
		uint64_t ev_ro = 0, ev_ok = 0;
		uint32_t h32, ret = 0;

		svc("NtCreateEvent", (uint64_t)(uintptr_t)&ev_ro, 0x0001U /* QUERY only */, 0,
		    NotificationEvent, 0, 0, 0);
		h32 = (uint32_t)ev_ro;
		st = svc("NtTraceControl", 27, (uint64_t)(uintptr_t)&h32, sizeof(h32), 0, 0,
			 (uint64_t)(uintptr_t)&ret, 0);
		check(st == STATUS_ACCESS_DENIED,
		      "EtwAddNotificationEvent refuses kernel Event without EVENT_MODIFY_STATE");

		svc("NtCreateEvent", (uint64_t)(uintptr_t)&ev_ok, EVENT_ALL_ACCESS, 0,
		    NotificationEvent, 0, 0, 0);
		h32 = (uint32_t)ev_ok;
		st = svc("NtTraceControl", 27, (uint64_t)(uintptr_t)&h32, sizeof(h32), 0, 0,
			 (uint64_t)(uintptr_t)&ret, 0);
		check(st == STATUS_SUCCESS,
		      "EtwAddNotificationEvent accepts real kernel Event handle");

		close_handle(ev_ok);
		close_handle(ev_ro);
	}

	/* 8. NtQueryObject on kernel Event handle (Basic, Name, Type) */
	{
		uint64_t ev = 0;
		uint8_t qbuf[256];
		uint32_t qret = 0;

		svc("NtCreateEvent", (uint64_t)(uintptr_t)&ev, EVENT_ALL_ACCESS, 0,
		    NotificationEvent, 0, 0, 0);
		memset(qbuf, 0, sizeof(qbuf));
		st = svc("NtQueryObject", ev, 2 /* ObjectTypeInformation */,
			 (uint64_t)(uintptr_t)qbuf, sizeof(qbuf), (uint64_t)(uintptr_t)&qret, 0, 0);
		{
			uint16_t len = *(uint16_t *)qbuf;
			uint64_t buf_ptr = *(uint64_t *)(qbuf + 8);
			const uint16_t *w = (const uint16_t *)(uintptr_t)buf_ptr;
			int ok = (st == STATUS_SUCCESS && len == 10 && buf_ptr == (uint64_t)(uintptr_t)(qbuf + 0x68) &&
				  w[0] == 'E' && w[1] == 'v' && w[2] == 'e' && w[3] == 'n' && w[4] == 't' && w[5] == 0);
			check(ok, "NtQueryObject(ObjectTypeInformation) reports 'Event'");
		}
		st = svc("NtQueryObject", ev, 0 /* ObjectBasicInformation */,
			 (uint64_t)(uintptr_t)qbuf, 0x38, (uint64_t)(uintptr_t)&qret, 0, 0);
		check(st == STATUS_SUCCESS && qret == 0x38 && *(uint32_t *)(qbuf + 4) == EVENT_ALL_ACCESS,
		      "NtQueryObject(ObjectBasicInformation) reports GrantedAccess");
		close_handle(ev);
	}

	/* 9. NtCreateTimer2 / NtSetTimer2 / NtCancelTimer2 & NtCreateIRTimer / NtSetIRTimer */
	{
		uint64_t t2 = 0, ir = 0;
		uint32_t timer_id = 0;
		int64_t due_30ms = -300000LL;
		int64_t due_10s = -100000000LL;
		int64_t wait_1s = -10000000LL;
		struct {
			uint32_t cancel_ctx;
			uint32_t _pad;
		} cancel_out;

		st = svc("NtCreateTimer2", (uint64_t)(uintptr_t)&t2, 0, 0, 0, 0x001F0003U, 0, 0);
		check(st == STATUS_SUCCESS && t2 != 0, "NtCreateTimer2 succeeds");
		st = svc("NtSetTimer2", t2, (uint64_t)(uintptr_t)&due_30ms, 0, 0, 0, 0, 0);
		check(st == STATUS_SUCCESS, "NtSetTimer2 arms 30ms relative timer");
		st = svc("NtWaitForSingleObject", t2, 0, (uint64_t)(uintptr_t)&wait_1s, 0, 0, 0, 0);
		check(st == STATUS_WAIT_0, "NtWaitForSingleObject wakes on NtSetTimer2 expiry");
		st = svc("NtWaitForSingleObject", t2, 0, (uintptr_t)&zero_to, 0, 0, 0, 0);
		check(st == STATUS_TIMEOUT, "default Timer2 expiration is consumed exactly once");

		struct { uint32_t version, reserved; int64_t tolerance; } params = { 1, 0, 0 };
		st = svc("NtSetTimer2", t2, 0, 0, 0, 0, 0, 0);
		check(st == (int32_t)0xc00000f0, "missing Timer2 due time is parameter 2");
		st = svc("NtSetTimer2", t2, (uintptr_t)&due_10s, 0, (uintptr_t)&params, 0, 0, 0);
		check(st == (int32_t)0xc00000f1, "invalid Timer2 parameter version");
		params.version = 0;
		params.tolerance = -2;
		st = svc("NtSetTimer2", t2, (uintptr_t)&due_10s, 0, (uintptr_t)&params, 0, 0, 0);
		check(st == (int32_t)0xc00000f1, "invalid Timer2 wake tolerance");
		params.tolerance = -1;
		for (int64_t period = -200000; period <= 200000; period += 400000) {
			st = svc("NtSetTimer2", t2, (uintptr_t)&due_30ms, (uintptr_t)&period,
				 (uintptr_t)&params, 0, 0, 0);
			check(st == STATUS_SUCCESS, "both signs of periodic Timer2 intervals are valid");
			if (!st) {
				for (int i = 0; i < 2; i++) {
					st = svc("NtWaitForSingleObject", t2, 0, (uintptr_t)&wait_1s, 0, 0, 0, 0);
					check(st == STATUS_WAIT_0, "periodic Timer2 delivers each tick");
				}
				st = svc("NtCancelTimer2", t2, 0, 0, 0, 0, 0, 0);
				check(st == STATUS_SUCCESS, "periodic Timer2 cancelled");
			}
		}

		st = svc("NtSetTimer2", t2, (uint64_t)(uintptr_t)&due_10s, 0, 0, 0, 0, 0);
		check(st == STATUS_SUCCESS, "NtSetTimer2 re-arms 10s timer");
		memset(&cancel_out, 0, sizeof(cancel_out));
		st = svc("NtCancelTimer2", t2, (uint64_t)(uintptr_t)&cancel_out, 0, 0, 0, 0, 0);
		check(st == STATUS_SUCCESS, "NtCancelTimer2 cancels pending timer");
		st = svc("NtWaitForSingleObject", t2, 0, (uint64_t)(uintptr_t)&zero_to, 0, 0, 0, 0);
		check(st == STATUS_TIMEOUT, "cancelled Timer2 is not signaled");
		close_handle(t2);

		const uint32_t modes[] = { 0, 4, 8, 12, 0x80000000, 0x80000004, 0x80000008, 0x8000000c };
		for (unsigned int i = 0; i < sizeof(modes) / sizeof(modes[0]); ++i) {
			t2 = 0;
			st = svc("NtCreateTimer2", (uintptr_t)&t2, 0, 0, modes[i], 0x100002, 0, 0);
			check(!st && t2, "valid Timer2 mode and minimal rights");
			if (st || !t2)
				continue;
			st = svc("NtSetTimer2", t2, (uintptr_t)&zero_to, 0, 0, 0, 0, 0);
			check(!st, "immediately due Timer2");
			st = svc("NtWaitForSingleObject", t2, 0, (uintptr_t)&wait_1s, 0, 0, 0, 0);
			check(st == STATUS_WAIT_0, "first Timer2 wait succeeds");
			st = svc("NtWaitForSingleObject", t2, 0, (uintptr_t)&zero_to, 0, 0, 0, 0);
			check(st == (modes[i] >> 31 ? STATUS_WAIT_0 : STATUS_TIMEOUT),
			      "only notification Timer2 stays signaled");
			close_handle(t2);
		}
		const uint32_t bad[] = { 1, 3, 10, 14, 16, 0x80000001 };
		for (unsigned int i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
			t2 = 0;
			st = svc("NtCreateTimer2", (uintptr_t)&t2, 0, 0, bad[i], 0x1f0003, 0, 0);
			check(st == (int32_t)0xc00000f2 && !t2, "invalid Timer2 attributes leave handle untouched");
			if (!st) close_handle(t2);
		}
		t2 = 0;
		st = svc("NtCreateTimer2", (uintptr_t)&t2, (uintptr_t)&timer_id, 0, 0, 0x1f0003, 0, 0);
		check(st == (int32_t)0xc00000f0 && !t2, "ordinary timer rejects a provider ID");
		if (!st) close_handle(t2);
		t2 = 0;
		st = svc("NtCreateTimer2", (uintptr_t)&t2, 0, (uintptr_t)&params, 0, 0x1f0003, 0, 0);
		check(st == (int32_t)0xc00000f1 && !t2, "Timer2 rejects reserved attributes");
		if (!st) close_handle(t2);
		st = svc("NtCreateIRTimer", (uintptr_t)&ir, 0, 0x1f0003, 0, 0, 0, 0);
		check(st == STATUS_INVALID_PARAMETER && !ir, "IR timer requires a provider ID");
		if (!st) close_handle(ir);
		ir = 0;
		st = svc("NtCreateIRTimer", (uintptr_t)&ir, (uintptr_t)&timer_id, 0x1f0003, 0, 0, 0, 0);
		check(st == STATUS_INVALID_PARAMETER && !ir, "IR timer rejects ID zero");
		if (!st) close_handle(ir);

		/* Without SeTcbPrivilege, a valid provider ID is denied */
		timer_id = 1;
		ir = 0;
		st = svc("NtCreateIRTimer", (uintptr_t)&ir, (uintptr_t)&timer_id, 0x1f0003, 0, 0, 0, 0);
		check(st == STATUS_ACCESS_DENIED && !ir,
		      "IR timer rejects valid provider ID without SeTcbPrivilege");
		if (!st) close_handle(ir);

		/* With SeTcbPrivilege, NtCreateIRTimer creates a working timer; Anonymous stays denied */
		check(grant_tcb_privilege(), "acquire SeTcbPrivilege test token for IR timer");
		ir = 0;
		st = svc("NtCreateIRTimer", (uintptr_t)&ir, (uintptr_t)&timer_id, 0x1f0003, 0, 0, 0, 0);
		check(st == STATUS_SUCCESS && ir != 0,
		      "NtCreateIRTimer succeeds with SeTcbPrivilege and valid provider ID");
		if (ir) {
			st = svc("NtSetIRTimer", ir, (uintptr_t)&due_30ms, 0, 0, 0, 0, 0);
			check(st == STATUS_SUCCESS, "NtSetIRTimer arms 30ms IR timer");
			st = svc("NtWaitForSingleObject", ir, 0, (uintptr_t)&wait_1s, 0, 0, 0, 0);
			check(st == STATUS_WAIT_0, "NtWaitForSingleObject wakes on NtSetIRTimer expiry");
			close_handle(ir);
		}
		st = svc("NtImpersonateAnonymousToken", (uint64_t)-2, 0, 0, 0, 0, 0, 0);
		check(st == STATUS_SUCCESS, "impersonate Anonymous token for IR timer denial check");
		if (st == STATUS_SUCCESS) {
			uint64_t null_tok = 0;

			ir = 0;
			st = svc("NtCreateIRTimer", (uintptr_t)&ir, (uintptr_t)&timer_id, 0x1f0003,
				 0, 0, 0, 0);
			check(st == STATUS_ACCESS_DENIED && !ir,
			      "NtCreateIRTimer denies Anonymous impersonation with ACCESS_DENIED");
			if (ir)
				close_handle(ir);
			st = svc("NtSetInformationThread", (uint64_t)-2, 5, (uintptr_t)&null_tok,
				 sizeof(null_tok), 0, 0, 0);
			check(st == STATUS_SUCCESS, "revert Anonymous impersonation after IR timer test");
		}
	}

	test_alerts();

	printf("%d failures\n", g_failures);
	return g_failures ? 1 : 0;
}
