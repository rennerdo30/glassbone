// SPDX-License-Identifier: GPL-2.0-only
/*
 * Focused kernel contract tests for ProcessSchedulerSharedData (class 112)
 * and adjacent process initialization information classes served by
 * kernel/nt_ps_svc.c.
 *
 * Build: cc -O2 -Wall -Wextra -Werror -pthread -I../../include process_shared.c -o process_shared
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <sys/mman.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <unistd.h>

#include <linux/types.h>
#include "glassbone_uapi.h"

#define CURRENT_PROCESS                UINT64_MAX
#define CURRENT_THREAD                 (UINT64_MAX - 1ULL)

#define STATUS_SUCCESS                 0
#define STATUS_WAIT_0                  0
#define STATUS_NOT_IMPLEMENTED         ((int32_t)0xC0000002)
#define STATUS_INVALID_INFO_CLASS      ((int32_t)0xC0000003)
#define STATUS_INFO_LENGTH_MISMATCH    ((int32_t)0xC0000004)
#define STATUS_ACCESS_VIOLATION        ((int32_t)0xC0000005)
#define STATUS_INVALID_PARAMETER       ((int32_t)0xC000000D)
#define STATUS_ACCESS_DENIED           ((int32_t)0xC0000022)
#define STATUS_PRIVILEGE_NOT_HELD      ((int32_t)0xC0000061)
#define STATUS_PROCESS_IS_TERMINATING  ((int32_t)0xC000010A)

#define PROCESS_SET_INFORMATION        0x00000200U
#define PROCESS_QUERY_INFORMATION      0x00000400U
#define PROCESS_QUERY_LIMITED          0x00001000U
#define PROCESS_SET_LIMITED            0x00002000U
#define PROCESS_ALL_ACCESS             0x001FFFFFU
#define TOKEN_ALL_ACCESS               0x000F01FFU
#define TOKEN_IMPERSONATION            2U
#define SECURITY_IMPERSONATION         2U

#define PROC_INFO_BASIC                0U
#define PROC_INFO_DEFAULT_HARD_ERROR   12U
#define PROC_INFO_AFFINITY_MASK        21U
#define PROC_INFO_PRIORITY_BOOST       22U
#define PROC_INFO_BREAK_ON_TERM        29U
#define PROC_INFO_DEBUG_FLAGS          31U
#define PROC_INFO_IO_PRIORITY          33U
#define PROC_INFO_EXECUTE_FLAGS        34U
#define PROC_INFO_PAGE_PRIORITY        39U
#define PROC_INFO_MEMBERSHIP           109U
#define PROC_INFO_EFFECTIVE_IO_PRIO    110U
#define PROC_INFO_EFFECTIVE_PAGE_PRIO  111U
#define PROC_INFO_SCHEDULER_SHARED     112U

#define PTR(x) ((uint64_t)(uintptr_t)(x))

struct client_id {
	uint64_t unique_process;
	uint64_t unique_thread;
};

struct oattr {
	uint32_t length;
	uint32_t pad0;
	uint64_t root;
	uint64_t name;
	uint32_t attrs;
	uint32_t pad1;
	uint64_t sd;
	uint64_t sqos;
};

struct sqos {
	uint32_t length;
	uint32_t level;
	uint8_t  tracking;
	uint8_t  effective_only;
	uint16_t pad;
};

struct process_basic_info {
	int32_t  exit_status;
	uint32_t pad0;
	uint64_t peb;
	uint64_t affinity;
	int32_t  base_priority;
	uint32_t pad1;
	uint64_t unique_pid;
	uint64_t parent_pid;
};

static int g_fd = -1;
static int32_t g_open_proc = -1;
static int32_t g_q_proc = -1;
static int32_t g_s_proc = -1;
static int32_t g_s_thrd = -1;
static int32_t g_q_thrd = -1;
static int32_t g_open_ptok = -1;
static int32_t g_dup_tok = -1;
static int32_t g_adj_priv = -1;
static int32_t g_wait1 = -1;

static int g_pass;
static int g_fail;

#define CHECK(cond, msg) do { \
	if (cond) { \
		g_pass++; \
	} else { \
		fprintf(stderr, "FAIL process_shared line %d: %s\n", __LINE__, (msg)); \
		g_fail++; \
	} \
} while (0)

static int32_t svc_lookup(const char *name)
{
	struct gb_service_lookup lk;

	memset(&lk, 0, sizeof(lk));
	snprintf(lk.name, sizeof(lk.name), "%s", name);
	if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_LOOKUP, &lk) < 0)
		return -1;
	return lk.service;
}

static int32_t svc_call(int32_t id, uint64_t a0, uint64_t a1, uint64_t a2,
			uint64_t a3, uint64_t a4, uint64_t a5)
{
	struct gb_service_call req;

	memset(&req, 0, sizeof(req));
	req.service = (uint32_t)id;
	req.args[0] = a0;
	req.args[1] = a1;
	req.args[2] = a2;
	req.args[3] = a3;
	req.args[4] = a4;
	req.args[5] = a5;
	if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_CALL, &req) < 0)
		return (int32_t)0xC0000001;
	return req.nt_status;
}

static void close_handle(uint64_t h)
{
	struct gb_handle_op op;

	if (!h)
		return;
	memset(&op, 0, sizeof(op));
	op.op = GB_HANDLE_OP_CLOSE;
	op.handle = h;
	ioctl(g_fd, GLASSBONE_IOC_HANDLE, &op);
}

static uint64_t open_process(pid_t pid, uint32_t access)
{
	struct client_id cid = { (uint64_t)pid << 2, 0 };
	uint64_t h = 0;

	if (svc_call(g_open_proc, PTR(&h), access, 0, PTR(&cid), 0, 0) != STATUS_SUCCESS)
		return 0;
	return h;
}

static int32_t q_proc(uint64_t h, uint32_t cls, void *buf, uint32_t len, uint32_t *ret)
{
	return svc_call(g_q_proc, h, cls, PTR(buf), len, PTR(ret), 0);
}

static int32_t s_proc(uint64_t h, uint32_t cls, void *buf, uint32_t len)
{
	return svc_call(g_s_proc, h, cls, PTR(buf), len, 0, 0);
}

/* Impersonate a disposable duplicate token with one privilege enabled. */
static uint64_t begin_impersonate_priv(uint32_t priv_luid)
{
	uint64_t ptok = 0, itok = 0;
	struct sqos qos = { sizeof(qos), SECURITY_IMPERSONATION, 0, 0, 0 };
	struct oattr oa;
	uint32_t priv[4] = { 1, priv_luid, 0, 2 /* SE_PRIVILEGE_ENABLED */ };

	memset(&oa, 0, sizeof(oa));
	oa.length = sizeof(oa);
	oa.sqos = PTR(&qos);
	if (svc_call(g_open_ptok, CURRENT_PROCESS, TOKEN_ALL_ACCESS, PTR(&ptok), 0, 0, 0) != 0)
		return 0;
	if (svc_call(g_dup_tok, ptok, TOKEN_ALL_ACCESS, PTR(&oa), 0,
		     TOKEN_IMPERSONATION, PTR(&itok)) != 0) {
		close_handle(ptok);
		return 0;
	}
	close_handle(ptok);
	if (svc_call(g_adj_priv, itok, 0, PTR(priv), 0, 0, 0) != 0 ||
	    svc_call(g_s_thrd, CURRENT_THREAD, 5, PTR(&itok), sizeof(itok), 0, 0) != 0) {
		close_handle(itok);
		return 0;
	}
	return itok;
}

static void end_impersonate_priv(uint64_t itok)
{
	uint64_t zero = 0;

	svc_call(g_s_thrd, CURRENT_THREAD, 5, PTR(&zero), sizeof(zero), 0, 0);
	close_handle(itok);
}

struct thread_slot {
	uint32_t action, reserved;
	uint64_t scheduler, address;
};

static int32_t set_slot(const struct thread_slot *slot)
{
	return svc_call(g_s_thrd, CURRENT_THREAD, 57, PTR(slot), sizeof(*slot), 0, 0);
}

static uint64_t query_slot(void)
{
	uint64_t addr = UINT64_MAX;
	uint32_t n = 0;

	if (svc_call(g_q_thrd, CURRENT_THREAD, 57, PTR(&addr), sizeof(addr), PTR(&n), 0) || n != 8)
		return UINT64_MAX;
	return addr;
}

static void *thread_slot_user(void *context)
{
	struct thread_slot *s = context;

	if (query_slot() || set_slot(s) || !s->address || s->address != query_slot())
		return context;
	/* This is application-owned storage. Exit without an explicit Free. */
	((volatile uint8_t *)(uintptr_t)s->address)[63] = 0x5a;
	return NULL;
}

static void check_scheduler_shared_class(uint64_t h_set, uint64_t h_qlim, uint64_t h_slim)
{
	const uint64_t sentinel = 0xDEADBEEFCAFEBABEULL;
	uint64_t slot = sentinel, other = 0;
	uint32_t ret = 0x5555U, before = 0, after = 0, basic[14] = { 0 };
	uint16_t type[128] = { 0 };
	static const uint16_t name[] = u"SchedulerSharedData";
	int q_obj = svc_lookup("NtQueryObject");
	struct thread_slot info = { 0 }, release = { .action = 1 }, child = { 0 };
	void *readonly = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	pthread_t thread;
	void *result = NULL;

	CHECK(q_proc(CURRENT_PROCESS, PROC_INFO_SCHEDULER_SHARED, &slot, sizeof(slot), &ret) ==
	      STATUS_INVALID_INFO_CLASS && slot == sentinel && ret == 0x5555U,
	      "ProcessSchedulerSharedData(112) query is rejected as set-only");
	CHECK(s_proc(CURRENT_PROCESS, 112, &slot, 4) == STATUS_INFO_LENGTH_MISMATCH &&
	      s_proc(CURRENT_PROCESS, 112, &slot, 16) == STATUS_INFO_LENGTH_MISMATCH &&
	      slot == sentinel, "scheduler output must be one HANDLE");
	CHECK(s_proc(h_qlim, 112, &slot, 8) == STATUS_ACCESS_DENIED &&
	      s_proc(h_slim, 112, &slot, 8) == STATUS_ACCESS_DENIED &&
	      slot == sentinel, "scheduler requires PROCESS_SET_INFORMATION");
	CHECK(!s_proc(CURRENT_PROCESS, 112, &slot, 8) && slot && slot != sentinel,
	      "create scheduler through pseudo handle");
	CHECK(!s_proc(h_set, 112, &other, 8) && other && other != slot,
	      "create second scheduler through explicit handle");
	CHECK(!svc_call(q_obj, slot, 0, PTR(basic), sizeof(basic), PTR(&ret), 0) &&
	      basic[0] == 0 && basic[1] == 1 && basic[2] == 1,
	      "unnamed scheduler has grant 1 and independent handle count");
	CHECK(!svc_call(q_obj, slot, 2, PTR(type), sizeof(type), PTR(&ret), 0) &&
	      type[0] == sizeof(name) - 2 && !memcmp(type + 0x34, name, sizeof(name)),
	      "scheduler handle has the dedicated object type");
	info.scheduler = h_set;
	CHECK(set_slot(&info) == (int32_t)0xc0000024 && !query_slot(), "wrong object type");
	info.scheduler = 0x8000000000000004ULL;
	CHECK(set_slot(&info) == (int32_t)0xc0000008 && !query_slot(), "kernel handle refused");
	info.scheduler = slot;
	CHECK(svc_call(g_s_thrd, CURRENT_THREAD, 57, PTR(&info), 16, 0, 0) ==
	      STATUS_INFO_LENGTH_MISMATCH, "short assignment rejected");
	if (readonly != MAP_FAILED) {
		memcpy(readonly, &info, sizeof(info));
		CHECK(!mprotect(readonly, 4096, PROT_READ), "read-only scheduler outputs");
		CHECK(!q_proc(CURRENT_PROCESS, 20, &before, 4, NULL) &&
		      s_proc(h_set, 112, readonly, 8) == STATUS_ACCESS_VIOLATION &&
		      !q_proc(CURRENT_PROCESS, 20, &after, 4, NULL) && before == after,
		      "copyout fault closes newly created scheduler handle");
		CHECK(set_slot(readonly) == STATUS_ACCESS_VIOLATION && !query_slot(),
		      "copyout fault releases slot reservation");
		munmap(readonly, 4096);
	} else {
		CHECK(0, "allocate read-only test page");
	}
	CHECK(!set_slot(&info) && info.address && !(info.address & 4095) &&
	      query_slot() == info.address, "first successful assignment at page start");
	CHECK(set_slot(&info) == (int32_t)0xc00000bb && query_slot() == info.address,
	      "repeat assignment leaves current slot");
	child.scheduler = slot;
	if (!pthread_create(&thread, NULL, thread_slot_user, &child)) {
		CHECK(!pthread_join(thread, &result) && !result && child.address == info.address + 64,
		      "next thread gets a distinct slot on the same shared page");
	} else {
		CHECK(0, "start slot user");
	}
	CHECK(query_slot() == info.address, "other thread exit does not clear this thread");
	{
		uint64_t old = info.address;
		CHECK(!set_slot(&release) && !query_slot() && !set_slot(&release),
		      "idempotent Free clears current thread query");
		CHECK(!set_slot(&info) && info.address == old, "released slot can be reused");
	}
	if (child.address && !pthread_create(&thread, NULL, thread_slot_user, &child)) {
		CHECK(!pthread_join(thread, &result) && !result && child.address == info.address + 64,
		      "thread exit released second slot");
	} else {
		CHECK(0, "start second slot user");
	}
	close_handle(slot);
	CHECK(query_slot() == info.address, "slot pins object beyond handle close");
	CHECK(!set_slot(&release) && !query_slot(), "free after handle close");
	CHECK(set_slot(&info) == (int32_t)0xc0000008, "closed scheduler handle rejected");
	close_handle(other);
}

static void check_membership_and_affinity(uint64_t h_qlim, uint64_t h_set)
{
	struct process_basic_info pbi;
	uint32_t silo = 0xFFFFFFFFU, ret = 0;
	uint64_t aff = 0;

	memset(&pbi, 0, sizeof(pbi));
	CHECK(q_proc(CURRENT_PROCESS, PROC_INFO_BASIC, &pbi, sizeof(pbi), &ret) == 0,
	      "ProcessBasicInformation baseline");

	CHECK(q_proc(h_qlim, PROC_INFO_MEMBERSHIP, &silo, sizeof(silo), &ret) == 0 &&
	      ret == 4 && silo == 0,
	      "ProcessMembershipInformation(109) returns host silo 0 with QUERY_LIMITED");
	CHECK(q_proc(h_set, PROC_INFO_MEMBERSHIP, &silo, sizeof(silo), &ret) == STATUS_ACCESS_DENIED,
	      "ProcessMembershipInformation(109) denied without query access");
	ret = 0;
	CHECK(q_proc(h_qlim, PROC_INFO_MEMBERSHIP, &silo, 3, &ret) == STATUS_INFO_LENGTH_MISMATCH &&
	      ret == 0,
	      "ProcessMembershipInformation(109) rejects short buffer and says nothing about the length");
	CHECK(q_proc(h_qlim, PROC_INFO_MEMBERSHIP, NULL, 4, NULL) == STATUS_ACCESS_VIOLATION,
	      "ProcessMembershipInformation(109) rejects NULL output buffer");
	CHECK(s_proc(CURRENT_PROCESS, PROC_INFO_MEMBERSHIP, &silo, sizeof(silo)) ==
	      STATUS_INVALID_INFO_CLASS,
	      "ProcessMembershipInformation(109) is query-only");

	ret = 0;
	CHECK(q_proc(h_qlim, PROC_INFO_AFFINITY_MASK, &aff, sizeof(aff), &ret) == 0 &&
	      ret == 8 && aff != 0 && aff == pbi.affinity,
	      "ProcessAffinityMask(21) matches ProcessBasicInformation.AffinityMask");
	CHECK(q_proc(h_set, PROC_INFO_AFFINITY_MASK, &aff, sizeof(aff), &ret) == STATUS_ACCESS_DENIED,
	      "ProcessAffinityMask(21) denied without query access");
	ret = 0;
	CHECK(q_proc(h_qlim, PROC_INFO_AFFINITY_MASK, &aff, 4, &ret) == STATUS_INFO_LENGTH_MISMATCH &&
	      ret == 0,
	      "ProcessAffinityMask(21) rejects 4-byte buffer and says nothing about the length");
}

static void check_io_and_page_priorities(uint64_t h_qlim, uint64_t h_set, uint64_t h_slim)
{
	uint32_t val = 0, eff = 0, ret = 0, bad;
	uint64_t itok;

	/* Effective and base I/O priority (110 / 33) */
	CHECK(q_proc(h_qlim, PROC_INFO_IO_PRIORITY, &val, 4, &ret) == 0 && ret == 4 && val == 2,
	      "ProcessIoPriority(33) defaults to IoPriorityNormal(2)");
	CHECK(q_proc(h_qlim, PROC_INFO_EFFECTIVE_IO_PRIO, &eff, 4, &ret) == 0 && ret == 4 && eff == 2,
	      "ProcessEffectiveIoPriority(110) defaults to IoPriorityNormal(2)");
	CHECK(q_proc(h_set, PROC_INFO_IO_PRIORITY, &val, 4, NULL) == STATUS_ACCESS_DENIED &&
	      q_proc(h_set, PROC_INFO_EFFECTIVE_IO_PRIO, &eff, 4, NULL) == STATUS_ACCESS_DENIED,
	      "I/O priority queries require query access");
	ret = 0;
	CHECK(q_proc(h_qlim, PROC_INFO_EFFECTIVE_IO_PRIO, &eff, 2, &ret) ==
	      STATUS_INFO_LENGTH_MISMATCH && ret == 0,
	      "ProcessEffectiveIoPriority(110) enforces 4-byte length");
	CHECK(s_proc(CURRENT_PROCESS, PROC_INFO_EFFECTIVE_IO_PRIO, &eff, 4) ==
	      STATUS_INVALID_INFO_CLASS,
	      "ProcessEffectiveIoPriority(110) is query-only");

	val = 1;
	CHECK(s_proc(h_qlim, PROC_INFO_IO_PRIORITY, &val, 4) == STATUS_ACCESS_DENIED &&
	      s_proc(h_slim, PROC_INFO_IO_PRIORITY, &val, 4) == STATUS_ACCESS_DENIED,
	      "ProcessIoPriority(33) set requires PROCESS_SET_INFORMATION");
	CHECK(s_proc(h_set, PROC_INFO_IO_PRIORITY, &val, 2) == STATUS_INFO_LENGTH_MISMATCH &&
	      s_proc(h_set, PROC_INFO_IO_PRIORITY, NULL, 4) == STATUS_ACCESS_VIOLATION,
	      "ProcessIoPriority(33) validates buffer length and pointer");
	bad = 4; /* IoPriorityCritical is reserved */
	CHECK(s_proc(h_set, PROC_INFO_IO_PRIORITY, &bad, 4) == STATUS_INVALID_PARAMETER,
	      "ProcessIoPriority(33) rejects IoPriorityCritical(4)");
	bad = 3; /* IoPriorityHigh requires SeIncreaseBasePriorityPrivilege */
	CHECK(s_proc(h_set, PROC_INFO_IO_PRIORITY, &bad, 4) == STATUS_PRIVILEGE_NOT_HELD,
	      "ProcessIoPriority(33) High requires SeIncreaseBasePriorityPrivilege");

	CHECK(s_proc(h_set, PROC_INFO_IO_PRIORITY, &val, 4) == 0 &&
	      q_proc(h_qlim, PROC_INFO_IO_PRIORITY, &eff, 4, NULL) == 0 && eff == 1 &&
	      q_proc(h_qlim, PROC_INFO_EFFECTIVE_IO_PRIO, &eff, 4, NULL) == 0 && eff == 1,
	      "ProcessIoPriority(33) update to Low(1) reflected in EffectiveIoPriority(110)");

	itok = begin_impersonate_priv(14); /* SeIncreaseBasePriorityPrivilege */
	CHECK(itok != 0, "impersonate token with SeIncreaseBasePriorityPrivilege");
	if (itok) {
		val = 3;
		CHECK(s_proc(h_set, PROC_INFO_IO_PRIORITY, &val, 4) == 0 &&
		      q_proc(h_qlim, PROC_INFO_EFFECTIVE_IO_PRIO, &eff, 4, NULL) == 0 && eff == 3,
		      "ProcessIoPriority(33) High succeeds with privilege and updates 110");
		end_impersonate_priv(itok);
	}
	val = 2;
	CHECK(s_proc(h_set, PROC_INFO_IO_PRIORITY, &val, 4) == 0 &&
	      q_proc(h_qlim, PROC_INFO_EFFECTIVE_IO_PRIO, &eff, 4, NULL) == 0 && eff == 2,
	      "ProcessIoPriority(33) restored to Normal(2)");

	/* Effective and base Page priority (111 / 39) */
	CHECK(q_proc(h_qlim, PROC_INFO_PAGE_PRIORITY, &val, 4, &ret) == 0 && ret == 4 && val == 5,
	      "ProcessPagePriority(39) defaults to MEMORY_PRIORITY_NORMAL(5)");
	CHECK(q_proc(h_qlim, PROC_INFO_EFFECTIVE_PAGE_PRIO, &eff, 4, &ret) == 0 && ret == 4 && eff == 5,
	      "ProcessEffectivePagePriority(111) defaults to MEMORY_PRIORITY_NORMAL(5)");
	CHECK(q_proc(h_set, PROC_INFO_PAGE_PRIORITY, &val, 4, NULL) == STATUS_ACCESS_DENIED &&
	      q_proc(h_set, PROC_INFO_EFFECTIVE_PAGE_PRIO, &eff, 4, NULL) == STATUS_ACCESS_DENIED,
	      "Page priority queries require query access");
	ret = 0;
	CHECK(q_proc(h_qlim, PROC_INFO_EFFECTIVE_PAGE_PRIO, &eff, 8, &ret) ==
	      STATUS_INFO_LENGTH_MISMATCH && ret == 0,
	      "ProcessEffectivePagePriority(111) enforces 4-byte length");
	CHECK(s_proc(CURRENT_PROCESS, PROC_INFO_EFFECTIVE_PAGE_PRIO, &eff, 4) ==
	      STATUS_INVALID_INFO_CLASS,
	      "ProcessEffectivePagePriority(111) is query-only");

	val = 3;
	CHECK(s_proc(h_qlim, PROC_INFO_PAGE_PRIORITY, &val, 4) == STATUS_ACCESS_DENIED &&
	      s_proc(h_slim, PROC_INFO_PAGE_PRIORITY, &val, 4) == STATUS_ACCESS_DENIED,
	      "ProcessPagePriority(39) set requires PROCESS_SET_INFORMATION");
	CHECK(s_proc(h_set, PROC_INFO_PAGE_PRIORITY, &val, 3) == STATUS_INFO_LENGTH_MISMATCH &&
	      s_proc(h_set, PROC_INFO_PAGE_PRIORITY, NULL, 4) == STATUS_ACCESS_VIOLATION,
	      "ProcessPagePriority(39) validates buffer length and pointer");
	bad = 0;
	CHECK(s_proc(h_set, PROC_INFO_PAGE_PRIORITY, &bad, 4) == STATUS_INVALID_PARAMETER,
	      "ProcessPagePriority(39) rejects 0");
	bad = 6;
	CHECK(s_proc(h_set, PROC_INFO_PAGE_PRIORITY, &bad, 4) == STATUS_INVALID_PARAMETER,
	      "ProcessPagePriority(39) rejects 6");
	CHECK(s_proc(h_set, PROC_INFO_PAGE_PRIORITY, &val, 4) == 0 &&
	      q_proc(h_qlim, PROC_INFO_PAGE_PRIORITY, &eff, 4, NULL) == 0 && eff == 3 &&
	      q_proc(h_qlim, PROC_INFO_EFFECTIVE_PAGE_PRIO, &eff, 4, NULL) == 0 && eff == 3,
	      "ProcessPagePriority(39) update to Medium(3) reflected in EffectivePagePriority(111)");
	val = 5;
	CHECK(s_proc(h_set, PROC_INFO_PAGE_PRIORITY, &val, 4) == 0 &&
	      q_proc(h_qlim, PROC_INFO_EFFECTIVE_PAGE_PRIO, &eff, 4, NULL) == 0 && eff == 5,
	      "ProcessPagePriority(39) restored to Normal(5)");
}

static void check_access_and_privileges(uint64_t h_qfull, uint64_t h_qlim,
					uint64_t h_set, uint64_t h_slim)
{
	uint32_t val = 0, got = 0;
	uint64_t itok;

	/* ProcessDefaultHardErrorMode (12) */
	val = 0x8001U;
	CHECK(s_proc(h_qlim, PROC_INFO_DEFAULT_HARD_ERROR, &val, 4) == STATUS_ACCESS_DENIED &&
	      s_proc(h_slim, PROC_INFO_DEFAULT_HARD_ERROR, &val, 4) == STATUS_ACCESS_DENIED,
	      "ProcessDefaultHardErrorMode(12) set requires PROCESS_SET_INFORMATION");
	CHECK(s_proc(h_set, PROC_INFO_DEFAULT_HARD_ERROR, &val, 4) == 0 &&
	      q_proc(h_qlim, PROC_INFO_DEFAULT_HARD_ERROR, &got, 4, NULL) == 0 && got == 0x8001U,
	      "ProcessDefaultHardErrorMode(12) round-trips");
	val = 0;
	CHECK(s_proc(h_set, PROC_INFO_DEFAULT_HARD_ERROR, &val, 4) == 0,
	      "ProcessDefaultHardErrorMode(12) restored");

	/* ProcessPriorityBoost (22) */
	val = 1;
	CHECK(s_proc(h_qlim, PROC_INFO_PRIORITY_BOOST, &val, 4) == STATUS_ACCESS_DENIED &&
	      s_proc(h_slim, PROC_INFO_PRIORITY_BOOST, &val, 4) == STATUS_ACCESS_DENIED,
	      "ProcessPriorityBoost(22) set requires PROCESS_SET_INFORMATION");
	CHECK(s_proc(h_set, PROC_INFO_PRIORITY_BOOST, &val, 4) == 0 &&
	      q_proc(h_qlim, PROC_INFO_PRIORITY_BOOST, &got, 4, NULL) == 0 && got == 1,
	      "ProcessPriorityBoost(22) round-trips");
	val = 0;
	CHECK(s_proc(h_set, PROC_INFO_PRIORITY_BOOST, &val, 4) == 0,
	      "ProcessPriorityBoost(22) restored");

	/* ProcessDebugFlags (31) query requires full PROCESS_QUERY_INFORMATION */
	CHECK(q_proc(h_qlim, PROC_INFO_DEBUG_FLAGS, &got, 4, NULL) == STATUS_ACCESS_DENIED,
	      "ProcessDebugFlags(31) query denied with QUERY_LIMITED alone");
	CHECK(q_proc(h_qfull, PROC_INFO_DEBUG_FLAGS, &got, 4, NULL) == 0 && got == 1,
	      "ProcessDebugFlags(31) query succeeds with PROCESS_QUERY_INFORMATION");
	CHECK(s_proc(h_qlim, PROC_INFO_DEBUG_FLAGS, &val, 4) == STATUS_ACCESS_DENIED,
	      "ProcessDebugFlags(31) set denied without PROCESS_SET_INFORMATION");

	/* ProcessBreakOnTermination (29) requires SeDebugPrivilege (20) */
	val = 1;
	CHECK(s_proc(h_qlim, PROC_INFO_BREAK_ON_TERM, &val, 4) == STATUS_ACCESS_DENIED,
	      "ProcessBreakOnTermination(29) set denied without PROCESS_SET_INFORMATION");
	CHECK(s_proc(h_set, PROC_INFO_BREAK_ON_TERM, &val, 4) == STATUS_PRIVILEGE_NOT_HELD &&
	      q_proc(h_qlim, PROC_INFO_BREAK_ON_TERM, &got, 4, NULL) == 0 && got == 0,
	      "ProcessBreakOnTermination(29) requires SeDebugPrivilege");

	itok = begin_impersonate_priv(20); /* SeDebugPrivilege */
	CHECK(itok != 0, "impersonate token with SeDebugPrivilege");
	if (itok) {
		val = 1;
		CHECK(s_proc(h_set, PROC_INFO_BREAK_ON_TERM, &val, 4) == 0 &&
		      q_proc(h_qlim, PROC_INFO_BREAK_ON_TERM, &got, 4, NULL) == 0 && got == 1,
		      "ProcessBreakOnTermination(29) succeeds with SeDebugPrivilege");
		val = 0;
		CHECK(s_proc(h_set, PROC_INFO_BREAK_ON_TERM, &val, 4) == 0 &&
		      q_proc(h_qlim, PROC_INFO_BREAK_ON_TERM, &got, 4, NULL) == 0 && got == 0,
		      "ProcessBreakOnTermination(29) cleared with SeDebugPrivilege");
		end_impersonate_priv(itok);
	}
}

static void check_execute_flags_and_terminated_target(uint64_t h_qlim, uint64_t h_set)
{
	int p2c[2], c2p[2], status = 0;
	pid_t child;
	uint64_t child_h = 0;
	uint32_t ex = 0, bad = 0;
	int64_t timeout = -30000000LL; /* 3s */
	char ready = 0;

	CHECK(q_proc(h_qlim, PROC_INFO_EXECUTE_FLAGS, &ex, 4, NULL) == 0 && ex == 0x32U,
	      "ProcessExecuteFlags(34) defaults to 0x32");
	CHECK(q_proc(h_set, PROC_INFO_EXECUTE_FLAGS, &ex, 4, NULL) == STATUS_ACCESS_DENIED,
	      "ProcessExecuteFlags(34) query requires query access");
	CHECK(s_proc(h_qlim, PROC_INFO_EXECUTE_FLAGS, &ex, 4) == STATUS_ACCESS_DENIED,
	      "ProcessExecuteFlags(34) set requires PROCESS_SET_INFORMATION");
	bad = 0x80U;
	CHECK(s_proc(h_set, PROC_INFO_EXECUTE_FLAGS, &bad, 4) == STATUS_INVALID_PARAMETER,
	      "ProcessExecuteFlags(34) rejects unknown option bits");
	bad = 0x03U; /* DISABLE | ENABLE */
	CHECK(s_proc(h_set, PROC_INFO_EXECUTE_FLAGS, &bad, 4) == STATUS_INVALID_PARAMETER,
	      "ProcessExecuteFlags(34) rejects conflicting DISABLE|ENABLE bits");

	/* Fork child to verify self-only restriction, sticky PERMANENT, and terminated set rejection. */
	if (pipe(p2c) != 0) {
		CHECK(0, "create p2c pipe for execute-flags child");
		return;
	}
	if (pipe(c2p) != 0) {
		close(p2c[0]);
		close(p2c[1]);
		CHECK(0, "create c2p pipe for execute-flags child");
		return;
	}
	child = fork();
	if (child < 0) {
		close(p2c[0]);
		close(p2c[1]);
		close(c2p[0]);
		close(c2p[1]);
		CHECK(0, "fork execute-flags child");
		return;
	}
	if (child == 0) {
		char b = 0;
		uint32_t v = 0, q = 0;
		int cfd;

		alarm(8);
		close(p2c[1]);
		close(c2p[0]);
		close(g_fd);
		cfd = open(GLASSBONE_DEVICE_PATH, O_RDWR | O_CLOEXEC);
		if (cfd < 0)
			_exit(10);
		g_fd = cfd;
		v = 0x36U; /* ENABLE | DISABLE_THUNK | EXEC_DISPATCH | IMG_DISPATCH */
		if (s_proc(CURRENT_PROCESS, PROC_INFO_EXECUTE_FLAGS, &v, 4) != 0 ||
		    q_proc(CURRENT_PROCESS, PROC_INFO_EXECUTE_FLAGS, &q, 4, NULL) != 0 ||
		    q != 0x36U)
			_exit(11);
		v = 0x3AU; /* set PERMANENT (0x08) */
		if (s_proc(CURRENT_PROCESS, PROC_INFO_EXECUTE_FLAGS, &v, 4) != 0 ||
		    q_proc(CURRENT_PROCESS, PROC_INFO_EXECUTE_FLAGS, &q, 4, NULL) != 0 ||
		    q != 0x3AU)
			_exit(12);
		v = 0x32U; /* attempt to clear PERMANENT */
		if (s_proc(CURRENT_PROCESS, PROC_INFO_EXECUTE_FLAGS, &v, 4) != STATUS_ACCESS_DENIED ||
		    q_proc(CURRENT_PROCESS, PROC_INFO_EXECUTE_FLAGS, &q, 4, NULL) != 0 ||
		    q != 0x3AU)
			_exit(13);
		if (write(c2p[1], "r", 1) != 1 || read(p2c[0], &b, 1) != 1)
			_exit(14);
		close(p2c[0]);
		close(c2p[1]);
		close(cfd);
		_exit(0);
	}
	close(p2c[0]);
	close(c2p[1]);
	CHECK(read(c2p[0], &ready, 1) == 1 && ready == 'r', "execute-flags child ready");
	close(c2p[0]);
	child_h = open_process(child, PROCESS_ALL_ACCESS);
	CHECK(child_h != 0, "open child process handle");
	if (child_h) {
		ex = 0x32U;
		CHECK(s_proc(child_h, PROC_INFO_EXECUTE_FLAGS, &ex, 4) == STATUS_ACCESS_DENIED,
		      "ProcessExecuteFlags(34) set rejects remote process handle");
	}
	if (ready == 'r')
		CHECK(write(p2c[1], "g", 1) == 1, "release execute-flags child");
	close(p2c[1]);
	CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0,
	      "child verified ProcessExecuteFlags(34) update and sticky PERMANENT bit");
	if (child_h) {
		uint32_t v = 1;

		CHECK(svc_call(g_wait1, child_h, 0, PTR(&timeout), 0, 0, 0) == STATUS_WAIT_0,
		      "wait for child process object signaling");
		CHECK(s_proc(child_h, PROC_INFO_IO_PRIORITY, &v, 4) == STATUS_PROCESS_IS_TERMINATING &&
		      s_proc(child_h, PROC_INFO_PAGE_PRIORITY, &v, 4) == STATUS_PROCESS_IS_TERMINATING &&
		      s_proc(child_h, PROC_INFO_DEFAULT_HARD_ERROR, &v, 4) == STATUS_PROCESS_IS_TERMINATING &&
		      s_proc(child_h, PROC_INFO_PRIORITY_BOOST, &v, 4) == STATUS_PROCESS_IS_TERMINATING,
		      "setting attributes on terminated process fails with STATUS_PROCESS_IS_TERMINATING");
		close_handle(child_h);
	}
}

int main(void)
{
	uint64_t h_qfull, h_qlim, h_set, h_slim;

	alarm(20);
	g_fd = open(GLASSBONE_DEVICE_PATH, O_RDWR | O_CLOEXEC);
	if (g_fd < 0) {
		perror("open /dev/glassbone");
		return 1;
	}

	g_open_proc = svc_lookup("NtOpenProcess");
	g_q_proc = svc_lookup("NtQueryInformationProcess");
	g_s_proc = svc_lookup("NtSetInformationProcess");
	g_s_thrd = svc_lookup("NtSetInformationThread");
	g_q_thrd = svc_lookup("NtQueryInformationThread");
	g_open_ptok = svc_lookup("NtOpenProcessToken");
	g_dup_tok = svc_lookup("NtDuplicateToken");
	g_adj_priv = svc_lookup("NtAdjustPrivilegesToken");
	g_wait1 = svc_lookup("NtWaitForSingleObject");

	CHECK(g_open_proc >= 0 && g_q_proc >= 0 && g_s_proc >= 0 && g_s_thrd >= 0 && g_q_thrd >= 0 &&
	      g_open_ptok >= 0 && g_dup_tok >= 0 && g_adj_priv >= 0 && g_wait1 >= 0,
	      "lookup required kernel NT services");

	h_qfull = open_process(getpid(), PROCESS_QUERY_INFORMATION);
	h_qlim = open_process(getpid(), PROCESS_QUERY_LIMITED);
	h_set = open_process(getpid(), PROCESS_SET_INFORMATION);
	h_slim = open_process(getpid(), PROCESS_SET_LIMITED);
	CHECK(h_qfull && h_qlim && h_set && h_slim, "open scoped self process handles");

	if (h_qfull && h_qlim && h_set && h_slim) {
		check_scheduler_shared_class(h_set, h_qlim, h_slim);
		check_membership_and_affinity(h_qlim, h_set);
		check_io_and_page_priorities(h_qlim, h_set, h_slim);
		check_access_and_privileges(h_qfull, h_qlim, h_set, h_slim);
		check_execute_flags_and_terminated_target(h_qlim, h_set);
	}

	close_handle(h_slim);
	close_handle(h_set);
	close_handle(h_qlim);
	close_handle(h_qfull);
	close(g_fd);

	printf("process_shared: %d passed, %d failed\n", g_pass, g_fail);
	return g_fail ? 1 : 0;
}
