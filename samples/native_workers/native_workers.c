// SPDX-License-Identifier: GPL-2.0-only
/*
 * Freestanding native-subsystem PE64 probes for real Windows ntdll.dll
 * thread pool primitives (RO-68). Imports ntdll.dll only; no CRT or Win32.
 *
 * Build modes:
 *   -DMODE_WORK  (native_work.exe)    TpAllocWork / TpPostWork on default pool
 *   -DMODE_WAIT  (native_wait.exe)    TpAllocWait with an NT event on default pool
 *   -DMODE_TIMER (native_timer.exe)   TpAllocTimer with finite relative timeouts
 *   -DMODE_POOL  (native_pool.exe)    Custom TpAllocPool running work/wait/timer
 *   -DMODE_ALL   (native_workers.exe) All four suites in sequence
 */
#include <stddef.h>
#include <stdint.h>

#if !defined(MODE_WORK) && !defined(MODE_WAIT) && !defined(MODE_TIMER) && \
    !defined(MODE_POOL) && !defined(MODE_ALL)
#define MODE_ALL 1
#endif

#if defined(MODE_WORK) || defined(MODE_POOL) || defined(MODE_ALL)
#define NEED_WORK 1
#endif
#if defined(MODE_WAIT) || defined(MODE_POOL) || defined(MODE_ALL)
#define NEED_WAIT 1
#endif
#if defined(MODE_TIMER) || defined(MODE_POOL) || defined(MODE_ALL)
#define NEED_TIMER 1
#endif
#if defined(MODE_POOL) || defined(MODE_ALL)
#define NEED_POOL 1
#endif

typedef uint64_t handle;
typedef uint32_t status;

struct string {
	uint16_t length, capacity;
	wchar_t *text;
};
struct params {
	uint8_t prefix[0x10];
	handle console;
	uint8_t console_flags_and_padding[8];
	handle input, out;
	uint8_t reserved[0x30];
	struct string image, command;
};
struct peb {
	uint8_t prefix[0x10];
	uint64_t base, loader;
	struct params *params;
};
struct client_id {
	uint64_t process, thread;
};
struct basic_proc {
	status exit_status;
	uint32_t pad;
	uint64_t peb, affinity, priority, pid, parent;
};
struct basic_thread {
	uint64_t exit_status, teb;
	struct client_id cid;
	uint64_t affinity, priorities;
};
struct tp_environ {
	uint32_t version;
	uint32_t pad0;
	void *pool;
	void *cleanup_group;
	void *cleanup_cancel;
	void *race_dll;
	void *actctx;
	void *finalization_cb;
	uint32_t flags;
	uint32_t callback_priority;
	uint32_t size;
	uint32_t pad1;
};

_Static_assert(offsetof(struct params, out) == 0x28 &&
	       offsetof(struct params, image) == 0x60 &&
	       sizeof(wchar_t) == 2, "PE64 params ABI");
_Static_assert(sizeof(struct basic_proc) == 48 &&
	       sizeof(struct basic_thread) == 48, "NT basic info ABI");
_Static_assert(offsetof(struct tp_environ, pool) == 0x08 &&
	       offsetof(struct tp_environ, flags) == 0x38 &&
	       offsetof(struct tp_environ, callback_priority) == 0x3c &&
	       offsetof(struct tp_environ, size) == 0x40 &&
	       sizeof(struct tp_environ) == 0x48, "TP_CALLBACK_ENVIRON_V3 ABI");

#define IMPORT __declspec(dllimport)
#define SELF_PROCESS (~(handle)0)
#define SELF_THREAD ((handle)-2)

#define STATUS_SUCCESS 0x00000000U
#define STATUS_TIMEOUT 0x00000102U
#define WAIT_OBJECT_0  0x00000000U
#define WAIT_TIMEOUT   0x00000102U

#define EVENT_ALL_ACCESS   0x001F0003U
#define EVENT_NOTIFICATION 0U

#define TP_CALLBACK_PRIORITY_NORMAL 1U

/*
 * Bounded relative timeouts in 100ns units (negative = relative).
 * No strict wall-clock elapsed-time bounds are asserted; delivery waits are
 * generous (5s) while settle/quiet checks use short bounded waits (50-80ms)
 * and cancellation tests arm far-future (60s) deadlines before disarming.
 */
#define TIMEOUT_POLL     0LL
#define TIMEOUT_FIRE     (-200000LL)    /* 20 ms */
#define TIMEOUT_QUIET    (-500000LL)    /* 50 ms */
#define TIMEOUT_SETTLE   (-800000LL)    /* 80 ms */
#define TIMEOUT_DELIVERY (-50000000LL)  /* 5 s */
#define TIMEOUT_CANCEL   (-600000000LL) /* 60 s */

#define CTX_MAGIC_WORK  0x574f524b43545831ULL
#define CTX_MAGIC_WAIT  0x5741495443545832ULL
#define CTX_MAGIC_TIMER 0x54494d5243545833ULL

typedef void (*tp_work_fn)(void *instance, void *context, void *work);
typedef void (*tp_wait_fn)(void *instance, void *context, void *wait, uint32_t wait_result);
typedef void (*tp_timer_fn)(void *instance, void *context, void *timer);

IMPORT status NtQueryInformationProcess(handle, uint32_t, void *, uint32_t, uint32_t *);
IMPORT status NtQueryInformationThread(handle, uint32_t, void *, uint32_t, uint32_t *);
IMPORT status NtCreateEvent(handle *, uint32_t, const void *, uint32_t, uint8_t);
IMPORT status NtSetEvent(handle, int32_t *);
IMPORT status NtResetEvent(handle, int32_t *);
#ifdef NEED_WAIT
IMPORT status NtQueryEvent(handle, uint32_t, void *, uint32_t, uint32_t *);
#endif
IMPORT status NtWaitForSingleObject(handle, uint8_t, const int64_t *);
IMPORT status NtWriteFile(handle, handle, void *, void *, void *, const void *, uint32_t,
			  void *, void *);
IMPORT status NtClose(handle);
IMPORT status NtTerminateProcess(handle, status);

#ifdef NEED_WORK
IMPORT status TpAllocWork(void **, tp_work_fn, void *, struct tp_environ *);
IMPORT void TpPostWork(void *);
IMPORT void TpWaitForWork(void *, uint32_t);
IMPORT void TpReleaseWork(void *);
#endif

#ifdef NEED_WAIT
IMPORT status TpAllocWait(void **, tp_wait_fn, void *, struct tp_environ *);
IMPORT void TpSetWait(void *, handle, const int64_t *);
IMPORT void TpWaitForWait(void *, uint32_t);
IMPORT void TpReleaseWait(void *);
#endif

#ifdef NEED_TIMER
IMPORT status TpAllocTimer(void **, tp_timer_fn, void *, struct tp_environ *);
IMPORT void TpSetTimer(void *, const int64_t *, uint32_t, uint32_t);
IMPORT uint8_t TpIsTimerSet(void *);
IMPORT void TpWaitForTimer(void *, uint32_t);
IMPORT void TpReleaseTimer(void *);
#endif

#ifdef NEED_POOL
IMPORT status TpAllocPool(void **, void *);
IMPORT void TpSetPoolMaxThreads(void *, uint32_t);
IMPORT status TpSetPoolMinThreads(void *, uint32_t);
IMPORT void TpReleasePool(void *);
#endif

struct log_buf {
	char data[192];
	uint32_t len;
};

struct probe_ctx {
	uint64_t magic;
	uint64_t cookie;
	uint64_t expected_obj;
	uint32_t expected_wait_result;
	uint32_t check_wait_result;
	handle done_ev;

	uint32_t calls;
	uint32_t err_claimed;
	uint32_t err_line;
	status err_status;
	uint32_t last_wait_result;
	uint64_t last_pid;
	uint64_t last_tid;
	uint64_t last_teb;
	uint64_t last_cookie;
	uint64_t last_obj;
	uint64_t last_instance;
};

struct probe_result {
	uint64_t worker_tid;
	uint32_t calls;
};

static handle output;
static uint64_t main_pid;
static uint64_t main_tid;
static uint64_t main_teb;
static const char *active_mode = "init";

static void report(const char *message, uint32_t size)
{
	uint64_t iosb[2];

	if (!output || !size)
		return;
	NtWriteFile(output, 0, NULL, NULL, iosb, message, size, NULL, NULL);
}

static void log_char(struct log_buf *b, char c)
{
	if (b->len < sizeof(b->data))
		b->data[b->len++] = c;
}

static void log_str(struct log_buf *b, const char *s)
{
	while (*s)
		log_char(b, *s++);
}

static void log_dec(struct log_buf *b, uint64_t v)
{
	char tmp[24];
	unsigned n = 0;

	do {
		tmp[n++] = (char)('0' + (v % 10ULL));
		v /= 10ULL;
	} while (v && n < sizeof(tmp));
	while (n)
		log_char(b, tmp[--n]);
}

static void log_hex(struct log_buf *b, uint64_t v, unsigned digits)
{
	static const char hex[] = "0123456789abcdef";

	while (digits) {
		digits--;
		log_char(b, hex[(v >> (digits * 4U)) & 0xfU]);
	}
}

static void log_flush(const struct log_buf *b)
{
	report(b->data, b->len);
}

__attribute__((noreturn)) static void finish(status code)
{
	NtTerminateProcess(SELF_PROCESS, code);
	__builtin_trap();
}

__attribute__((noreturn)) static void fail_with(status exit_code, unsigned line, status actual)
{
	struct log_buf b;

	b.len = 0;
	log_str(&b, "native_workers FAIL mode=");
	log_str(&b, active_mode);
	log_str(&b, " line=");
	log_dec(&b, line);
	log_str(&b, " status=0x");
	log_hex(&b, actual, 8);
	log_str(&b, "\n");
	log_flush(&b);
	finish(exit_code);
}

#define EXPECT(expr, expected) do { \
	status actual_ = (expr); \
	if (actual_ != (status)(expected)) \
		fail_with(1U, __LINE__, actual_); \
} while (0)
#define OK(expr) EXPECT(expr, STATUS_SUCCESS)
#define CHECK(test) do { \
	if (!(test)) \
		fail_with(1U, __LINE__, 0U); \
} while (0)

static void init_identity(struct peb *peb)
{
	struct basic_proc proc;
	struct basic_thread thrd;

	output = (peb && peb->params) ? peb->params->out : 0;
	CHECK(peb != NULL && peb->base != 0);

	proc.exit_status = 0;
	proc.pad = 0;
	proc.peb = 0;
	proc.affinity = 0;
	proc.priority = 0;
	proc.pid = 0;
	proc.parent = 0;
	OK(NtQueryInformationProcess(SELF_PROCESS, 0, &proc, sizeof(proc), NULL));
	CHECK(proc.pid != 0 && proc.peb == (uint64_t)(uintptr_t)peb);

	thrd.exit_status = 0;
	thrd.teb = 0;
	thrd.cid.process = 0;
	thrd.cid.thread = 0;
	thrd.affinity = 0;
	thrd.priorities = 0;
	OK(NtQueryInformationThread(SELF_THREAD, 0, &thrd, sizeof(thrd), NULL));
	CHECK(thrd.cid.process == proc.pid && thrd.cid.thread != 0 && thrd.teb != 0);

	__atomic_store_n(&main_pid, proc.pid, __ATOMIC_RELEASE);
	__atomic_store_n(&main_tid, thrd.cid.thread, __ATOMIC_RELEASE);
	__atomic_store_n(&main_teb, thrd.teb, __ATOMIC_RELEASE);
}

static void ctx_init(struct probe_ctx *ctx, uint64_t magic, handle done_ev)
{
	__atomic_store_n(&ctx->magic, magic, __ATOMIC_RELEASE);
	__atomic_store_n(&ctx->cookie, 0ULL, __ATOMIC_RELEASE);
	__atomic_store_n(&ctx->expected_obj, 0ULL, __ATOMIC_RELEASE);
	__atomic_store_n(&ctx->expected_wait_result, 0U, __ATOMIC_RELEASE);
	__atomic_store_n(&ctx->check_wait_result, 0U, __ATOMIC_RELEASE);
	__atomic_store_n(&ctx->done_ev, done_ev, __ATOMIC_RELEASE);

	__atomic_store_n(&ctx->calls, 0U, __ATOMIC_RELEASE);
	__atomic_store_n(&ctx->err_claimed, 0U, __ATOMIC_RELEASE);
	__atomic_store_n(&ctx->err_line, 0U, __ATOMIC_RELEASE);
	__atomic_store_n(&ctx->err_status, 0U, __ATOMIC_RELEASE);
	__atomic_store_n(&ctx->last_wait_result, UINT32_MAX, __ATOMIC_RELEASE);
	__atomic_store_n(&ctx->last_pid, 0ULL, __ATOMIC_RELEASE);
	__atomic_store_n(&ctx->last_tid, 0ULL, __ATOMIC_RELEASE);
	__atomic_store_n(&ctx->last_teb, 0ULL, __ATOMIC_RELEASE);
	__atomic_store_n(&ctx->last_cookie, 0ULL, __ATOMIC_RELEASE);
	__atomic_store_n(&ctx->last_obj, 0ULL, __ATOMIC_RELEASE);
	__atomic_store_n(&ctx->last_instance, 0ULL, __ATOMIC_RELEASE);
}

static void cb_record_error(struct probe_ctx *ctx, uint32_t line, status st)
{
	uint32_t zero = 0;

	if (__atomic_compare_exchange_n(&ctx->err_claimed, &zero, 1U, 0,
					__ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
		__atomic_store_n(&ctx->err_status, st, __ATOMIC_RELAXED);
		__atomic_store_n(&ctx->err_line, line, __ATOMIC_RELEASE);
	}
}

#define CB_CHECK(ctx, cond, st) do { \
	if (!(cond)) \
		cb_record_error((ctx), (uint32_t)__LINE__, (status)(st)); \
} while (0)

static void on_callback(void *instance, void *raw_ctx, void *obj,
			uint64_t expected_magic, uint32_t wait_result,
			uint32_t has_wait_result)
{
	struct probe_ctx *ctx = (struct probe_ctx *)raw_ctx;
	struct basic_thread tbi;
	uint64_t expected_pid, parent_tid, parent_teb, expected_obj, cookie;
	handle done_ev;
	status st;

	if (!ctx)
		return;

	CB_CHECK(ctx, instance != NULL, 0U);
	CB_CHECK(ctx, __atomic_load_n(&ctx->magic, __ATOMIC_ACQUIRE) == expected_magic, 0U);
	expected_obj = __atomic_load_n(&ctx->expected_obj, __ATOMIC_ACQUIRE);
	CB_CHECK(ctx, obj != NULL && (uint64_t)(uintptr_t)obj == expected_obj, 0U);

	tbi.exit_status = 0;
	tbi.teb = 0;
	tbi.cid.process = 0;
	tbi.cid.thread = 0;
	tbi.affinity = 0;
	tbi.priorities = 0;
	st = NtQueryInformationThread(SELF_THREAD, 0, &tbi, sizeof(tbi), NULL);
	CB_CHECK(ctx, st == STATUS_SUCCESS, st);

	expected_pid = __atomic_load_n(&main_pid, __ATOMIC_ACQUIRE);
	parent_tid = __atomic_load_n(&main_tid, __ATOMIC_ACQUIRE);
	parent_teb = __atomic_load_n(&main_teb, __ATOMIC_ACQUIRE);
	CB_CHECK(ctx, tbi.cid.process == expected_pid, (status)tbi.cid.process);
	CB_CHECK(ctx, tbi.cid.thread != 0 && tbi.cid.thread != parent_tid, (status)tbi.cid.thread);
	CB_CHECK(ctx, tbi.teb != 0 && tbi.teb != parent_teb, 0U);

	if (has_wait_result) {
		__atomic_store_n(&ctx->last_wait_result, wait_result, __ATOMIC_RELEASE);
		if (__atomic_load_n(&ctx->check_wait_result, __ATOMIC_ACQUIRE)) {
			uint32_t want = __atomic_load_n(&ctx->expected_wait_result, __ATOMIC_ACQUIRE);
			CB_CHECK(ctx, wait_result == want, wait_result);
		}
	}

	cookie = __atomic_load_n(&ctx->cookie, __ATOMIC_ACQUIRE);
	__atomic_store_n(&ctx->last_pid, tbi.cid.process, __ATOMIC_RELEASE);
	__atomic_store_n(&ctx->last_tid, tbi.cid.thread, __ATOMIC_RELEASE);
	__atomic_store_n(&ctx->last_teb, tbi.teb, __ATOMIC_RELEASE);
	__atomic_store_n(&ctx->last_cookie, cookie, __ATOMIC_RELEASE);
	__atomic_store_n(&ctx->last_obj, (uint64_t)(uintptr_t)obj, __ATOMIC_RELEASE);
	__atomic_store_n(&ctx->last_instance, (uint64_t)(uintptr_t)instance, __ATOMIC_RELEASE);
	__atomic_fetch_add(&ctx->calls, 1U, __ATOMIC_ACQ_REL);

	done_ev = __atomic_load_n(&ctx->done_ev, __ATOMIC_ACQUIRE);
	if (done_ev) {
		st = NtSetEvent(done_ev, NULL);
		CB_CHECK(ctx, st == STATUS_SUCCESS, st);
	}
}

static void check_callback_ok(const struct probe_ctx *ctx)
{
	uint32_t err_line = __atomic_load_n(&ctx->err_line, __ATOMIC_ACQUIRE);

	if (err_line != 0) {
		status err_st = __atomic_load_n(&ctx->err_status, __ATOMIC_ACQUIRE);
		fail_with(2U, err_line, err_st);
	}
}

static void verify_delivery(const struct probe_ctx *ctx, void *obj,
			    uint32_t expected_calls, uint64_t expected_cookie)
{
	uint64_t pid = __atomic_load_n(&ctx->last_pid, __ATOMIC_ACQUIRE);
	uint64_t tid = __atomic_load_n(&ctx->last_tid, __ATOMIC_ACQUIRE);
	uint64_t teb = __atomic_load_n(&ctx->last_teb, __ATOMIC_ACQUIRE);

	check_callback_ok(ctx);
	CHECK(__atomic_load_n(&ctx->calls, __ATOMIC_ACQUIRE) == expected_calls);
	CHECK(pid == main_pid);
	CHECK(tid != 0 && tid != main_tid);
	CHECK(teb != 0 && teb != main_teb);
	CHECK(__atomic_load_n(&ctx->last_cookie, __ATOMIC_ACQUIRE) == expected_cookie);
	CHECK(__atomic_load_n(&ctx->last_obj, __ATOMIC_ACQUIRE) == (uint64_t)(uintptr_t)obj);
	CHECK(__atomic_load_n(&ctx->last_instance, __ATOMIC_ACQUIRE) != 0);
}

static void verify_no_extra_delivery(const struct probe_ctx *ctx, handle done_ev,
				     uint32_t expected_calls)
{
	int64_t settle = TIMEOUT_SETTLE;

	OK(NtResetEvent(done_ev, NULL));
	EXPECT(NtWaitForSingleObject(done_ev, 0, &settle), STATUS_TIMEOUT);
	check_callback_ok(ctx);
	CHECK(__atomic_load_n(&ctx->calls, __ATOMIC_ACQUIRE) == expected_calls);
}

#if defined(MODE_WORK) || defined(MODE_WAIT) || defined(MODE_TIMER) || defined(MODE_ALL)
static void log_single_pass(const char *name, const struct probe_result *res)
{
	struct log_buf b;

	b.len = 0;
	log_str(&b, "native_workers PASS ");
	log_str(&b, name);
	log_str(&b, " pid=0x");
	log_hex(&b, main_pid, 8);
	log_str(&b, " main_tid=0x");
	log_hex(&b, main_tid, 8);
	log_str(&b, " worker_tid=0x");
	log_hex(&b, res->worker_tid, 8);
	log_str(&b, " calls=");
	log_dec(&b, res->calls);
	log_str(&b, "\n");
	log_flush(&b);
}
#endif

#ifdef NEED_WORK
static struct probe_ctx work_ctx;
static struct probe_ctx work_idle_ctx;

static void work_cb(void *instance, void *context, void *work)
{
	on_callback(instance, context, work, CTX_MAGIC_WORK, 0U, 0U);
}

static void probe_work(const char *mode_name, struct tp_environ *cbe,
		       struct probe_result *res)
{
	handle done_ev = 0;
	void *idle_work = NULL;
	void *work = NULL;
	int64_t delivery = TIMEOUT_DELIVERY;
	uint32_t after_cancel;

	active_mode = mode_name;
	OK(NtCreateEvent(&done_ev, EVENT_ALL_ACCESS, NULL, EVENT_NOTIFICATION, 0));

	/* 1. Cancel-wait on an unposted work item must not invoke callback. */
	ctx_init(&work_idle_ctx, CTX_MAGIC_WORK, done_ev);
	OK(TpAllocWork(&idle_work, work_cb, &work_idle_ctx, cbe));
	CHECK(idle_work != NULL);
	__atomic_store_n(&work_idle_ctx.expected_obj, (uint64_t)(uintptr_t)idle_work, __ATOMIC_RELEASE);
	TpWaitForWork(idle_work, 1U);
	check_callback_ok(&work_idle_ctx);
	CHECK(__atomic_load_n(&work_idle_ctx.calls, __ATOMIC_ACQUIRE) == 0U);
	TpReleaseWork(idle_work);

	/* 2. Allocate work, post once, verify delivery on worker thread exactly once. */
	ctx_init(&work_ctx, CTX_MAGIC_WORK, done_ev);
	OK(TpAllocWork(&work, work_cb, &work_ctx, cbe));
	CHECK(work != NULL);
	__atomic_store_n(&work_ctx.expected_obj, (uint64_t)(uintptr_t)work, __ATOMIC_RELEASE);
	__atomic_store_n(&work_ctx.cookie, 0x574f524b00000001ULL, __ATOMIC_RELEASE);

	TpPostWork(work);
	OK(NtWaitForSingleObject(done_ev, 0, &delivery));
	TpWaitForWork(work, 0U);
	verify_delivery(&work_ctx, work, 1U, 0x574f524b00000001ULL);
	verify_no_extra_delivery(&work_ctx, done_ev, 1U);

	/* 3. Repeat after reset on the same TP_WORK object. */
	__atomic_store_n(&work_ctx.cookie, 0x574f524b00000002ULL, __ATOMIC_RELEASE);
	TpPostWork(work);
	OK(NtWaitForSingleObject(done_ev, 0, &delivery));
	TpWaitForWork(work, 0U);
	verify_delivery(&work_ctx, work, 2U, 0x574f524b00000002ULL);
	verify_no_extra_delivery(&work_ctx, done_ev, 2U);

	/* 4. Post a burst and cancel pending callbacks; verify quiescence after return. */
	__atomic_store_n(&work_ctx.cookie, 0x574f524b00000003ULL, __ATOMIC_RELEASE);
	for (unsigned i = 0; i < 8U; i++)
		TpPostWork(work);
	TpWaitForWork(work, 1U);
	check_callback_ok(&work_ctx);
	after_cancel = __atomic_load_n(&work_ctx.calls, __ATOMIC_ACQUIRE);
	CHECK(after_cancel >= 2U && after_cancel <= 10U);
	verify_no_extra_delivery(&work_ctx, done_ev, after_cancel);

	/* 5. Re-post after cancellation to verify the TP_WORK remains reusable. */
	__atomic_store_n(&work_ctx.cookie, 0x574f524b00000004ULL, __ATOMIC_RELEASE);
	TpPostWork(work);
	OK(NtWaitForSingleObject(done_ev, 0, &delivery));
	TpWaitForWork(work, 0U);
	verify_delivery(&work_ctx, work, after_cancel + 1U, 0x574f524b00000004ULL);
	verify_no_extra_delivery(&work_ctx, done_ev, after_cancel + 1U);

	res->worker_tid = __atomic_load_n(&work_ctx.last_tid, __ATOMIC_ACQUIRE);
	res->calls = __atomic_load_n(&work_ctx.calls, __ATOMIC_ACQUIRE);

	TpReleaseWork(work);
	OK(NtClose(done_ev));
}
#endif

#ifdef NEED_WAIT
static struct probe_ctx wait_ctx;

static void wait_cb(void *instance, void *context, void *wait, uint32_t wait_result)
{
	on_callback(instance, context, wait, CTX_MAGIC_WAIT, wait_result, 1U);
}

static void probe_wait(const char *mode_name, struct tp_environ *cbe,
		       struct probe_result *res)
{
	handle done_ev = 0;
	handle trigger_ev = 0;
	void *wait = NULL;
	int64_t delivery = TIMEOUT_DELIVERY;
	int64_t quiet = TIMEOUT_QUIET;
	int64_t fire_due = TIMEOUT_FIRE;
	int64_t cancel_due = TIMEOUT_CANCEL;
	int32_t prev = -1;
	int32_t ev_info[2] = { -1, -1 };

	active_mode = mode_name;
	OK(NtCreateEvent(&done_ev, EVENT_ALL_ACCESS, NULL, EVENT_NOTIFICATION, 0));
	OK(NtCreateEvent(&trigger_ev, EVENT_ALL_ACCESS, NULL, EVENT_NOTIFICATION, 0));

	ctx_init(&wait_ctx, CTX_MAGIC_WAIT, done_ev);
	OK(TpAllocWait(&wait, wait_cb, &wait_ctx, cbe));
	CHECK(wait != NULL);
	__atomic_store_n(&wait_ctx.expected_obj, (uint64_t)(uintptr_t)wait, __ATOMIC_RELEASE);
	__atomic_store_n(&wait_ctx.check_wait_result, 1U, __ATOMIC_RELEASE);

	/* 1. Arm on unsignaled NT event; must not fire before NtSetEvent. */
	__atomic_store_n(&wait_ctx.cookie, 0x5741495400000001ULL, __ATOMIC_RELEASE);
	__atomic_store_n(&wait_ctx.expected_wait_result, WAIT_OBJECT_0, __ATOMIC_RELEASE);
	TpSetWait(wait, trigger_ev, NULL);
	EXPECT(NtWaitForSingleObject(done_ev, 0, &quiet), STATUS_TIMEOUT);
	check_callback_ok(&wait_ctx);
	CHECK(__atomic_load_n(&wait_ctx.calls, __ATOMIC_ACQUIRE) == 0U);

	/* Signal NT event; verify delivery on worker thread exactly once (even while signaled). */
	prev = -1;
	OK(NtSetEvent(trigger_ev, &prev));
	CHECK(prev == 0);
	OK(NtWaitForSingleObject(done_ev, 0, &delivery));
	TpWaitForWait(wait, 0U);
	verify_delivery(&wait_ctx, wait, 1U, 0x5741495400000001ULL);
	CHECK(__atomic_load_n(&wait_ctx.last_wait_result, __ATOMIC_ACQUIRE) == WAIT_OBJECT_0);
	verify_no_extra_delivery(&wait_ctx, done_ev, 1U);

	/* 2. Reset NT event, re-arm, verify quiet while unsignaled, then signal again. */
	prev = -1;
	OK(NtResetEvent(trigger_ev, &prev));
	CHECK(prev == 1);
	OK(NtQueryEvent(trigger_ev, 0, ev_info, sizeof(ev_info), NULL));
	CHECK(ev_info[0] == 0 && ev_info[1] == 0);

	__atomic_store_n(&wait_ctx.cookie, 0x5741495400000002ULL, __ATOMIC_RELEASE);
	__atomic_store_n(&wait_ctx.expected_wait_result, WAIT_OBJECT_0, __ATOMIC_RELEASE);
	TpSetWait(wait, trigger_ev, NULL);
	EXPECT(NtWaitForSingleObject(done_ev, 0, &quiet), STATUS_TIMEOUT);
	check_callback_ok(&wait_ctx);
	CHECK(__atomic_load_n(&wait_ctx.calls, __ATOMIC_ACQUIRE) == 1U);

	prev = -1;
	OK(NtSetEvent(trigger_ev, &prev));
	CHECK(prev == 0);
	OK(NtWaitForSingleObject(done_ev, 0, &delivery));
	TpWaitForWait(wait, 0U);
	verify_delivery(&wait_ctx, wait, 2U, 0x5741495400000002ULL);
	CHECK(__atomic_load_n(&wait_ctx.last_wait_result, __ATOMIC_ACQUIRE) == WAIT_OBJECT_0);
	verify_no_extra_delivery(&wait_ctx, done_ev, 2U);

	/* 3. Reset NT event and arm with finite relative timeout -> WAIT_TIMEOUT delivery. */
	prev = -1;
	OK(NtResetEvent(trigger_ev, &prev));
	CHECK(prev == 1);
	__atomic_store_n(&wait_ctx.cookie, 0x5741495400000003ULL, __ATOMIC_RELEASE);
	__atomic_store_n(&wait_ctx.expected_wait_result, WAIT_TIMEOUT, __ATOMIC_RELEASE);
	TpSetWait(wait, trigger_ev, &fire_due);
	OK(NtWaitForSingleObject(done_ev, 0, &delivery));
	TpWaitForWait(wait, 0U);
	verify_delivery(&wait_ctx, wait, 3U, 0x5741495400000003ULL);
	CHECK(__atomic_load_n(&wait_ctx.last_wait_result, __ATOMIC_ACQUIRE) == WAIT_TIMEOUT);
	verify_no_extra_delivery(&wait_ctx, done_ev, 3U);

	/* 4. Real cancellation of armed infinite wait: disarm, cancel, then signal event. */
	OK(NtQueryEvent(trigger_ev, 0, ev_info, sizeof(ev_info), NULL));
	CHECK(ev_info[0] == 0 && ev_info[1] == 0);
	__atomic_store_n(&wait_ctx.cookie, 0x5741495400000004ULL, __ATOMIC_RELEASE);
	__atomic_store_n(&wait_ctx.expected_wait_result, WAIT_OBJECT_0, __ATOMIC_RELEASE);
	TpSetWait(wait, trigger_ev, NULL);
	TpSetWait(wait, 0, NULL);
	TpWaitForWait(wait, 1U);
	prev = -1;
	OK(NtSetEvent(trigger_ev, &prev));
	CHECK(prev == 0);
	verify_no_extra_delivery(&wait_ctx, done_ev, 3U);

	/* 5. Real cancellation of armed finite-timeout wait: disarm, cancel, then signal. */
	prev = -1;
	OK(NtResetEvent(trigger_ev, &prev));
	CHECK(prev == 1);
	__atomic_store_n(&wait_ctx.cookie, 0x5741495400000005ULL, __ATOMIC_RELEASE);
	TpSetWait(wait, trigger_ev, &cancel_due);
	TpSetWait(wait, 0, NULL);
	TpWaitForWait(wait, 1U);
	prev = -1;
	OK(NtSetEvent(trigger_ev, &prev));
	CHECK(prev == 0);
	verify_no_extra_delivery(&wait_ctx, done_ev, 3U);

	/* 6. Re-arm on already-signaled NT event after cancellations -> delivers once. */
	OK(NtQueryEvent(trigger_ev, 0, ev_info, sizeof(ev_info), NULL));
	CHECK(ev_info[0] == 0 && ev_info[1] == 1);
	__atomic_store_n(&wait_ctx.cookie, 0x5741495400000006ULL, __ATOMIC_RELEASE);
	__atomic_store_n(&wait_ctx.expected_wait_result, WAIT_OBJECT_0, __ATOMIC_RELEASE);
	TpSetWait(wait, trigger_ev, NULL);
	OK(NtWaitForSingleObject(done_ev, 0, &delivery));
	TpWaitForWait(wait, 0U);
	verify_delivery(&wait_ctx, wait, 4U, 0x5741495400000006ULL);
	CHECK(__atomic_load_n(&wait_ctx.last_wait_result, __ATOMIC_ACQUIRE) == WAIT_OBJECT_0);
	verify_no_extra_delivery(&wait_ctx, done_ev, 4U);

	res->worker_tid = __atomic_load_n(&wait_ctx.last_tid, __ATOMIC_ACQUIRE);
	res->calls = __atomic_load_n(&wait_ctx.calls, __ATOMIC_ACQUIRE);

	TpSetWait(wait, 0, NULL);
	TpWaitForWait(wait, 1U);
	TpReleaseWait(wait);
	OK(NtClose(trigger_ev));
	OK(NtClose(done_ev));
}
#endif

#ifdef NEED_TIMER
static struct probe_ctx timer_ctx;

static void timer_cb(void *instance, void *context, void *timer)
{
	on_callback(instance, context, timer, CTX_MAGIC_TIMER, 0U, 0U);
}

static void probe_timer(const char *mode_name, struct tp_environ *cbe,
			struct probe_result *res)
{
	handle done_ev = 0;
	void *timer = NULL;
	int64_t delivery = TIMEOUT_DELIVERY;
	int64_t poll = TIMEOUT_POLL;
	int64_t fire_due = TIMEOUT_FIRE;
	int64_t cancel_due = TIMEOUT_CANCEL;

	active_mode = mode_name;
	OK(NtCreateEvent(&done_ev, EVENT_ALL_ACCESS, NULL, EVENT_NOTIFICATION, 0));

	ctx_init(&timer_ctx, CTX_MAGIC_TIMER, done_ev);
	OK(TpAllocTimer(&timer, timer_cb, &timer_ctx, cbe));
	CHECK(timer != NULL);
	CHECK(TpIsTimerSet(timer) == 0);
	__atomic_store_n(&timer_ctx.expected_obj, (uint64_t)(uintptr_t)timer, __ATOMIC_RELEASE);

	/* 1. Arm one-shot finite relative timeout (20ms); verify single delivery on worker. */
	__atomic_store_n(&timer_ctx.cookie, 0x54494d5200000001ULL, __ATOMIC_RELEASE);
	TpSetTimer(timer, &fire_due, 0U, 0U);
	OK(NtWaitForSingleObject(done_ev, 0, &delivery));
	TpWaitForTimer(timer, 0U);
	verify_delivery(&timer_ctx, timer, 1U, 0x54494d5200000001ULL);
	verify_no_extra_delivery(&timer_ctx, done_ev, 1U);

	/* 2. Reset/disarm, verify TpIsTimerSet clears, then re-arm with finite relative timeout. */
	TpSetTimer(timer, NULL, 0U, 0U);
	TpWaitForTimer(timer, 1U);
	CHECK(TpIsTimerSet(timer) == 0);

	__atomic_store_n(&timer_ctx.cookie, 0x54494d5200000002ULL, __ATOMIC_RELEASE);
	TpSetTimer(timer, &fire_due, 0U, 0U);
	OK(NtWaitForSingleObject(done_ev, 0, &delivery));
	TpWaitForTimer(timer, 0U);
	verify_delivery(&timer_ctx, timer, 2U, 0x54494d5200000002ULL);
	verify_no_extra_delivery(&timer_ctx, done_ev, 2U);

	/* 3. Arm far-future relative timer (60s), verify set & unfired, then re-arm to 20ms. */
	TpSetTimer(timer, NULL, 0U, 0U);
	TpWaitForTimer(timer, 1U);
	CHECK(TpIsTimerSet(timer) == 0);

	__atomic_store_n(&timer_ctx.cookie, 0x54494d5200000003ULL, __ATOMIC_RELEASE);
	TpSetTimer(timer, &cancel_due, 0U, 0U);
	CHECK(TpIsTimerSet(timer) != 0);
	EXPECT(NtWaitForSingleObject(done_ev, 0, &poll), STATUS_TIMEOUT);
	CHECK(__atomic_load_n(&timer_ctx.calls, __ATOMIC_ACQUIRE) == 2U);

	TpSetTimer(timer, &fire_due, 0U, 0U);
	OK(NtWaitForSingleObject(done_ev, 0, &delivery));
	TpWaitForTimer(timer, 0U);
	verify_delivery(&timer_ctx, timer, 3U, 0x54494d5200000003ULL);
	verify_no_extra_delivery(&timer_ctx, done_ev, 3U);

	/* 4. Real cancellation of armed far-future relative timer (60s). */
	TpSetTimer(timer, NULL, 0U, 0U);
	TpWaitForTimer(timer, 1U);
	CHECK(TpIsTimerSet(timer) == 0);

	__atomic_store_n(&timer_ctx.cookie, 0x54494d5200000004ULL, __ATOMIC_RELEASE);
	TpSetTimer(timer, &cancel_due, 0U, 0U);
	CHECK(TpIsTimerSet(timer) != 0);
	EXPECT(NtWaitForSingleObject(done_ev, 0, &poll), STATUS_TIMEOUT);

	TpSetTimer(timer, NULL, 0U, 0U);
	TpWaitForTimer(timer, 1U);
	CHECK(TpIsTimerSet(timer) == 0);
	verify_no_extra_delivery(&timer_ctx, done_ev, 3U);

	res->worker_tid = __atomic_load_n(&timer_ctx.last_tid, __ATOMIC_ACQUIRE);
	res->calls = __atomic_load_n(&timer_ctx.calls, __ATOMIC_ACQUIRE);

	TpReleaseTimer(timer);
	OK(NtClose(done_ev));
}
#endif

#ifdef NEED_POOL
static void init_tp_environ(struct tp_environ *env, void *pool)
{
	env->version = 3U;
	env->pad0 = 0U;
	env->pool = pool;
	env->cleanup_group = NULL;
	env->cleanup_cancel = NULL;
	env->race_dll = NULL;
	env->actctx = NULL;
	env->finalization_cb = NULL;
	env->flags = 0U;
	env->callback_priority = TP_CALLBACK_PRIORITY_NORMAL;
	env->size = (uint32_t)sizeof(*env);
	env->pad1 = 0U;
}

static void probe_pool(void)
{
	void *pool = NULL;
	struct tp_environ env;
	struct probe_result wres, eres, tres;
	struct log_buf b;

	active_mode = "pool";
	OK(TpAllocPool(&pool, NULL));
	CHECK(pool != NULL);
	TpSetPoolMaxThreads(pool, 2U);
	OK(TpSetPoolMinThreads(pool, 1U));
	init_tp_environ(&env, pool);

	probe_work("pool-work", &env, &wres);
	probe_wait("pool-wait", &env, &eres);
	probe_timer("pool-timer", &env, &tres);

	active_mode = "pool";
	TpReleasePool(pool);

	b.len = 0;
	log_str(&b, "native_workers PASS pool pid=0x");
	log_hex(&b, main_pid, 8);
	log_str(&b, " main_tid=0x");
	log_hex(&b, main_tid, 8);
	log_str(&b, " work_tid=0x");
	log_hex(&b, wres.worker_tid, 8);
	log_str(&b, " wait_tid=0x");
	log_hex(&b, eres.worker_tid, 8);
	log_str(&b, " timer_tid=0x");
	log_hex(&b, tres.worker_tid, 8);
	log_str(&b, "\n");
	log_flush(&b);
}
#endif

void NtProcessStartup(struct peb *peb)
{
	init_identity(peb);

#if defined(MODE_WORK)
	{
		struct probe_result res;

		probe_work("work", NULL, &res);
		log_single_pass("work", &res);
	}
#elif defined(MODE_WAIT)
	{
		struct probe_result res;

		probe_wait("wait", NULL, &res);
		log_single_pass("wait", &res);
	}
#elif defined(MODE_TIMER)
	{
		struct probe_result res;

		probe_timer("timer", NULL, &res);
		log_single_pass("timer", &res);
	}
#elif defined(MODE_POOL)
	probe_pool();
#else
	{
		static const char done[] = "native_workers PASS all\n";
		struct probe_result res;

		probe_work("work", NULL, &res);
		log_single_pass("work", &res);
		probe_wait("wait", NULL, &res);
		log_single_pass("wait", &res);
		probe_timer("timer", NULL, &res);
		log_single_pass("timer", &res);
		probe_pool();
		report(done, (uint32_t)(sizeof(done) - 1U));
	}
#endif
	finish(STATUS_SUCCESS);
}
