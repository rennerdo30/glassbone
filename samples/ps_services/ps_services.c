// SPDX-License-Identifier: GPL-2.0-only
/*
 * Exercises the Stage K3 Process & Thread subsystem of glassbone.ko:
 *   - Process & Thread first-class Object Manager types (NtQueryObject == "Process"/"Thread")
 *   - NtOpenProcess / NtOpenThread (self, child process, worker thread, invalid CID)
 *   - NtOpenProcessToken / NtOpenThreadToken / NtSetInformationThread(Impersonation) via real handles
 *   - NtQueryInformationProcess (Basic, Times, HandleCount, Session, Cookie, Debug*, ImageFileName*)
 *   - NtQueryInformationThread / NtSetInformationThread (Basic, Times, StartAddr, IsTerminated, Name)
 *   - NtReadVirtualMemory / NtWriteVirtualMemory across processes + access checks
 *   - NtWaitForSingleObject on real kernel Thread & Process handles (woken on exit)
 *   - NtTerminateProcess on a child process handle + ExitStatus propagation
 *   - NtGetNextProcess / NtGetNextThread enumeration
 *
 * Build: cc -O2 -Wall -Wextra -pthread -I../../include -o ps_services ps_services.c
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include <linux/types.h>
#include "glassbone_uapi.h"

#define STATUS_SUCCESS          0
#define STATUS_WAIT_0           0
#define STATUS_TIMEOUT          ((int32_t)0x00000102)
#define STATUS_PENDING          ((int32_t)0x00000103)
#define STATUS_NO_MORE_ENTRIES  ((int32_t)0x8000001A)
#define STATUS_INVALID_CID      ((int32_t)0xC000000B)
#define STATUS_ACCESS_DENIED    ((int32_t)0xC0000022)
#define STATUS_NO_TOKEN         ((int32_t)0xC000007C)
#define STATUS_PORT_NOT_SET     ((int32_t)0xC0000353)

#define CURRENT_PROCESS         ((uint64_t)-1LL)
#define CURRENT_THREAD          ((uint64_t)-2LL)

#define PROCESS_TERMINATE       0x0001U
#define PROCESS_VM_READ         0x0010U
#define PROCESS_VM_WRITE        0x0020U
#define PROCESS_QUERY_INFO      0x0400U
#define SYNCHRONIZE             0x00100000U
#define PROCESS_ALL_ACCESS      0x001FFFFFU
#define THREAD_ALL_ACCESS       0x001FFFFFU

#define TOKEN_IMPERSONATION     2U
#define SEC_IMPERSONATION       2U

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

struct ustr {
	uint16_t length;
	uint16_t max_length;
	uint32_t pad;
	uint64_t buffer;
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

struct thread_basic_info {
	int32_t  exit_status;
	uint32_t pad0;
	uint64_t teb;
	uint64_t unique_pid;
	uint64_t unique_tid;
	uint64_t affinity;
	int32_t  priority;
	int32_t  base_priority;
};

struct kernel_user_times {
	int64_t create_time;
	int64_t exit_time;
	int64_t kernel_time;
	int64_t user_time;
};

static int g_fd = -1;
static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
	if (cond) { \
		g_pass++; \
	} else { \
		fprintf(stderr, "FAIL: %s (line %d)\n", (msg), __LINE__); \
		g_fail++; \
	} \
} while (0)

static int32_t svc_lookup(const char *name)
{
	struct gb_service_lookup req;

	memset(&req, 0, sizeof(req));
	snprintf(req.name, sizeof(req.name), "%s", name);
	if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_LOOKUP, &req) < 0)
		return -1;
	return req.service;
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

	memset(&op, 0, sizeof(op));
	op.op = GB_HANDLE_OP_CLOSE;
	op.handle = h;
	ioctl(g_fd, GLASSBONE_IOC_HANDLE, &op);
}

static uint32_t get_linux_tid(void)
{
	return (uint32_t)syscall(SYS_gettid);
}

static int ustr_equals_ascii(const struct ustr *us, const char *ascii)
{
	size_t n = strlen(ascii), i;
	const uint16_t *w = (const uint16_t *)(uintptr_t)us->buffer;

	if (!w || us->length != n * 2)
		return 0;
	for (i = 0; i < n; i++) {
		if (w[i] != (uint16_t)(unsigned char)ascii[i])
			return 0;
	}
	return 1;
}

struct worker_arg {
	int pipe_ready[2];
	uint32_t tid;
};

static void *worker_thread_fn(void *arg)
{
	struct worker_arg *wa = arg;
	uint32_t tid = get_linux_tid();

	wa->tid = tid;
	if (write(wa->pipe_ready[1], &tid, sizeof(tid)) != sizeof(tid))
		return NULL;
	usleep(120000);
	return NULL;
}

int main(void)
{
	int32_t s_open_proc, s_open_thrd, s_term_proc, s_q_proc, s_q_thrd, s_set_thrd;
	int32_t s_next_proc, s_next_thrd, s_read_vm, s_write_vm, s_q_obj, s_wait1;
	int32_t s_open_ptok, s_open_ttok, s_dup_tok;
	uint32_t my_pid = (uint32_t)getpid();
	uint32_t my_tid = get_linux_tid();
	uint64_t win_pid = (uint64_t)my_pid << 2;
	uint64_t win_tid = (uint64_t)my_tid << 2;

	g_fd = open("/dev/glassbone", O_RDWR);
	if (g_fd < 0) {
		perror("open /dev/glassbone");
		return 1;
	}

	s_open_proc = svc_lookup("NtOpenProcess");
	s_open_thrd = svc_lookup("NtOpenThread");
	s_term_proc = svc_lookup("NtTerminateProcess");
	s_q_proc    = svc_lookup("NtQueryInformationProcess");
	s_q_thrd    = svc_lookup("NtQueryInformationThread");
	s_set_thrd  = svc_lookup("NtSetInformationThread");
	s_next_proc = svc_lookup("NtGetNextProcess");
	s_next_thrd = svc_lookup("NtGetNextThread");
	s_read_vm   = svc_lookup("NtReadVirtualMemory");
	s_write_vm  = svc_lookup("NtWriteVirtualMemory");
	s_q_obj     = svc_lookup("NtQueryObject");
	s_wait1     = svc_lookup("NtWaitForSingleObject");
	s_open_ptok = svc_lookup("NtOpenProcessToken");
	s_open_ttok = svc_lookup("NtOpenThreadToken");
	s_dup_tok   = svc_lookup("NtDuplicateToken");

	CHECK(s_open_proc >= 0 && s_open_thrd >= 0 && s_term_proc >= 0, "lookup open/term services");
	CHECK(s_q_proc >= 0 && s_q_thrd >= 0 && s_set_thrd >= 0, "lookup query/set services");
	CHECK(s_next_proc >= 0 && s_next_thrd >= 0, "lookup NtGetNextProcess/Thread");
	CHECK(s_read_vm >= 0 && s_write_vm >= 0, "lookup NtRead/WriteVirtualMemory");

	/* 1. NtOpenProcess (self + invalid CID) + NtQueryObject("Process") */
	{
		uint64_t h = 0;
		struct client_id cid = { win_pid, 0 };
		struct client_id bad = { 99999999ULL << 2, 0 };
		struct client_id unaligned = { win_pid | 1ULL, 0 };
		uint8_t tbuf[256];
		uint32_t ret_len = 0;
		int32_t st;

		st = svc_call(s_open_proc, (uint64_t)(uintptr_t)&h, PROCESS_ALL_ACCESS, 0,
			      (uint64_t)(uintptr_t)&cid, 0, 0);
		CHECK(st == STATUS_SUCCESS && h != 0, "NtOpenProcess(self) succeeds");

		memset(tbuf, 0, sizeof(tbuf));
		st = svc_call(s_q_obj, h, 2, (uint64_t)(uintptr_t)tbuf, sizeof(tbuf),
			      (uint64_t)(uintptr_t)&ret_len, 0);
		CHECK(st == STATUS_SUCCESS && ustr_equals_ascii((struct ustr *)tbuf, "Process"),
		      "NtQueryObject(Type) == Process");

		/* NtOpenProcessToken on a REAL kernel Process handle */
		uint64_t tok_h = 0;
		st = svc_call(s_open_ptok, h, 0x000F01FFU, (uint64_t)(uintptr_t)&tok_h, 0, 0, 0);
		CHECK(st == STATUS_SUCCESS && tok_h != 0, "NtOpenProcessToken(real Process handle)");
		close_handle(tok_h);

		/* NtQueryInformationProcess on real handle */
		struct process_basic_info pbi;
		memset(&pbi, 0, sizeof(pbi));
		st = svc_call(s_q_proc, h, 0, (uint64_t)(uintptr_t)&pbi, sizeof(pbi),
			      (uint64_t)(uintptr_t)&ret_len, 0);
		CHECK(st == STATUS_SUCCESS && pbi.unique_pid == win_pid &&
		      (pbi.unique_pid & 3ULL) == 0 && pbi.exit_status == STATUS_PENDING,
		      "NtQueryInformationProcess(Basic) matches 4-aligned self PID and STATUS_PENDING");

		uint32_t hcount = 0, cookie1 = 0, cookie2 = 0, dflags = 0, subsys = 0;
		uint64_t dport = 0xdeadbeef;
		struct kernel_user_times ptimes;
		memset(&ptimes, 0, sizeof(ptimes));

		st = svc_call(s_q_proc, h, 4, (uint64_t)(uintptr_t)&ptimes, sizeof(ptimes), 0, 0);
		CHECK(st == STATUS_SUCCESS && ptimes.create_time > 0, "ProcessTimes");
		st = svc_call(s_q_proc, h, 7, (uint64_t)(uintptr_t)&dport, sizeof(dport), 0, 0);
		CHECK(st == STATUS_SUCCESS && dport == 0, "ProcessDebugPort == 0");
		st = svc_call(s_q_proc, h, 20, (uint64_t)(uintptr_t)&hcount, sizeof(hcount), 0, 0);
		CHECK(st == STATUS_SUCCESS && hcount >= 1, "ProcessHandleCount >= 1");
		st = svc_call(s_q_proc, h, 30, (uint64_t)(uintptr_t)&dport, sizeof(dport), 0, 0);
		CHECK(st == STATUS_PORT_NOT_SET, "ProcessDebugObjectHandle == STATUS_PORT_NOT_SET");
		st = svc_call(s_q_proc, h, 31, (uint64_t)(uintptr_t)&dflags, sizeof(dflags), 0, 0);
		CHECK(st == STATUS_SUCCESS && dflags == 1, "ProcessDebugFlags == 1");
		st = svc_call(s_q_proc, h, 36, (uint64_t)(uintptr_t)&cookie1, sizeof(cookie1), 0, 0);
		st = svc_call(s_q_proc, h, 36, (uint64_t)(uintptr_t)&cookie2, sizeof(cookie2), 0, 0);
		CHECK(st == STATUS_SUCCESS && cookie1 != 0 && cookie1 == cookie2, "ProcessCookie stable");
		st = svc_call(s_q_proc, h, 75, (uint64_t)(uintptr_t)&subsys, sizeof(subsys), 0, 0);
		CHECK(st == STATUS_SUCCESS && subsys == 1, "ProcessSubsystemInformation == 1");
		uint32_t set_info = svc_lookup("NtSetInformationProcess");
		uint32_t enable = 1, prior = 0, invalid = 2;
		uint64_t port = 0;
		st = svc_call(set_info, h, 8, (uintptr_t)&port, sizeof(port), 0, 0);
		CHECK(st == (int32_t)0xC0000061, "ProcessExceptionPort requires SeTcbPrivilege");
		st = svc_call(set_info, h, 68, 0, 0, 0, 0);
		CHECK(st == (int32_t)0xC0000061, "ProcessSubsystemProcess requires SeTcbPrivilege");
		st = svc_call(set_info, h, 54, (uintptr_t)&enable, sizeof(enable), 0, 0);
		CHECK(st == STATUS_SUCCESS, "ProcessHandleCheckingMode set");
		st = svc_call(set_info, h, 54, (uintptr_t)&invalid, sizeof(invalid), 0, 0);
		CHECK(st == (int32_t)0xC000000D, "invalid checking mode rejected");
		st = svc_call(s_q_proc, h, 54, (uintptr_t)&prior, sizeof(prior), 0, 0);
		CHECK(st == STATUS_SUCCESS && prior == enable, "checking mode survives rejected update");
		st = svc_call(set_info, h, 73, (uintptr_t)&enable, sizeof(enable), 0, 0);
		CHECK(st < 0, "no unsupported process settings silently accepted");

		uint8_t imgbuf[512];
		memset(imgbuf, 0, sizeof(imgbuf));
		st = svc_call(s_q_proc, h, 27, (uint64_t)(uintptr_t)imgbuf, sizeof(imgbuf),
			      (uint64_t)(uintptr_t)&ret_len, 0);
		CHECK(st == STATUS_SUCCESS && ((struct ustr *)imgbuf)->length > 0,
		      "ProcessImageFileName non-empty");

		close_handle(h);

		h = 0;
		st = svc_call(s_open_proc, (uint64_t)(uintptr_t)&h, PROCESS_ALL_ACCESS, 0,
			      (uint64_t)(uintptr_t)&bad, 0, 0);
		CHECK(st == STATUS_INVALID_CID, "NtOpenProcess(bad PID) -> STATUS_INVALID_CID");

		h = 0;
		st = svc_call(s_open_proc, (uint64_t)(uintptr_t)&h, PROCESS_ALL_ACCESS, 0,
			      (uint64_t)(uintptr_t)&unaligned, 0, 0);
		CHECK(st == STATUS_INVALID_CID, "NtOpenProcess(unaligned PID) -> STATUS_INVALID_CID");
	}

	/* 2. NtOpenThread (self) + NtQueryObject("Thread") + Impersonation + ThreadName */
	{
		uint64_t th = 0, ptok = 0, itok = 0, ttok = 0;
		struct client_id cid = { win_pid, win_tid };
		struct client_id mismatch = { (uint64_t)(my_pid + 1) << 2, win_tid };
		uint8_t tbuf[256];
		uint32_t ret_len = 0;
		int32_t st;

		st = svc_call(s_open_thrd, (uint64_t)(uintptr_t)&th, THREAD_ALL_ACCESS, 0,
			      (uint64_t)(uintptr_t)&cid, 0, 0);
		CHECK(st == STATUS_SUCCESS && th != 0, "NtOpenThread(self) succeeds");

		memset(tbuf, 0, sizeof(tbuf));
		st = svc_call(s_q_obj, th, 2, (uint64_t)(uintptr_t)tbuf, sizeof(tbuf),
			      (uint64_t)(uintptr_t)&ret_len, 0);
		CHECK(st == STATUS_SUCCESS && ustr_equals_ascii((struct ustr *)tbuf, "Thread"),
		      "NtQueryObject(Type) == Thread");

		/* Set & open impersonation token using REAL kernel Thread handle */
		st = svc_call(s_open_ptok, CURRENT_PROCESS, 0x000F01FFU,
			      (uint64_t)(uintptr_t)&ptok, 0, 0, 0);
		CHECK(st == STATUS_SUCCESS, "open self primary token");
		struct sqos qos = { sizeof(qos), SEC_IMPERSONATION, 0, 0, 0 };
		struct oattr oa;
		memset(&oa, 0, sizeof(oa));
		oa.length = sizeof(oa);
		oa.sqos = (uint64_t)(uintptr_t)&qos;
		st = svc_call(s_dup_tok, ptok, 0x000F01FFU, (uint64_t)(uintptr_t)&oa, 0,
			      TOKEN_IMPERSONATION, (uint64_t)(uintptr_t)&itok);
		CHECK(st == STATUS_SUCCESS && itok != 0, "duplicate impersonation token");

		st = svc_call(s_set_thrd, th, 5, (uint64_t)(uintptr_t)&itok, sizeof(itok), 0, 0);
		CHECK(st == STATUS_SUCCESS, "NtSetInformationThread(Impersonation) via real handle");

		st = svc_call(s_open_ttok, th, 0x000F01FFU, 1, (uint64_t)(uintptr_t)&ttok, 0, 0);
		CHECK(st == STATUS_SUCCESS && ttok != 0, "NtOpenThreadToken via real Thread handle");
		close_handle(ttok);

		uint64_t zero_tok = 0;
		st = svc_call(s_set_thrd, th, 5, (uint64_t)(uintptr_t)&zero_tok, sizeof(zero_tok), 0, 0);
		CHECK(st == STATUS_SUCCESS, "revert impersonation via real Thread handle");
		st = svc_call(s_open_ttok, th, 0x000F01FFU, 1, (uint64_t)(uintptr_t)&ttok, 0, 0);
		CHECK(st == STATUS_NO_TOKEN, "NtOpenThreadToken after revert -> STATUS_NO_TOKEN");
		close_handle(itok);
		close_handle(ptok);

		/* ThreadBasicInformation, Win32StartAddress, ThreadNameInformation */
		struct thread_basic_info tbi;
		memset(&tbi, 0, sizeof(tbi));
		st = svc_call(s_q_thrd, th, 0, (uint64_t)(uintptr_t)&tbi, sizeof(tbi), 0, 0);
		CHECK(st == STATUS_SUCCESS && tbi.unique_pid == win_pid &&
		      tbi.unique_tid == win_tid && tbi.exit_status == STATUS_PENDING,
		      "NtQueryInformationThread(Basic) matches 4-aligned self CID");

		uint64_t start_in = 0x00007FF712340000ULL, start_out = 0;
		st = svc_call(s_set_thrd, th, 9, (uint64_t)(uintptr_t)&start_in, sizeof(start_in), 0, 0);
		CHECK(st == STATUS_SUCCESS, "set ThreadQuerySetWin32StartAddress");
		st = svc_call(s_q_thrd, th, 9, (uint64_t)(uintptr_t)&start_out, sizeof(start_out), 0, 0);
		CHECK(st == STATUS_SUCCESS && start_out == start_in, "query Win32StartAddress round-trip");

		uint16_t wname[] = { 'W', 'o', 'r', 'k', 'e', 'r', '-', 'K', '3' };
		struct ustr name_in = { sizeof(wname), sizeof(wname), 0, (uint64_t)(uintptr_t)wname };
		st = svc_call(s_set_thrd, th, 38, (uint64_t)(uintptr_t)&name_in, sizeof(name_in), 0, 0);
		CHECK(st == STATUS_SUCCESS, "set ThreadNameInformation");

		uint8_t nbuf[128];
		memset(nbuf, 0, sizeof(nbuf));
		st = svc_call(s_q_thrd, th, 38, (uint64_t)(uintptr_t)nbuf, sizeof(nbuf),
			      (uint64_t)(uintptr_t)&ret_len, 0);
		CHECK(st == STATUS_SUCCESS && ustr_equals_ascii((struct ustr *)nbuf, "Worker-K3"),
		      "query ThreadNameInformation round-trip");

		uint32_t is_term = 99;
		st = svc_call(s_q_thrd, th, 16, (uint64_t)(uintptr_t)&is_term, sizeof(is_term), 0, 0);
		CHECK(st == STATUS_SUCCESS && is_term == 0, "ThreadIsTerminated == 0 while alive");

		close_handle(th);

		uint64_t bad_th = 0;
		st = svc_call(s_open_thrd, (uint64_t)(uintptr_t)&bad_th, THREAD_ALL_ACCESS, 0,
			      (uint64_t)(uintptr_t)&mismatch, 0, 0);
		CHECK(st == STATUS_INVALID_CID, "NtOpenThread(PID mismatch) -> STATUS_INVALID_CID");
	}

	/* 3. Worker pthread: NtWaitForSingleObject on real kernel Thread handle */
	{
		struct worker_arg wa;
		pthread_t pt;
		uint32_t wtid = 0;
		uint64_t th = 0;
		int64_t timeout = -30000000LL; /* 3 seconds relative */
		uint32_t is_term = 0;
		int32_t st;

		CHECK(pipe(wa.pipe_ready) == 0, "pipe for worker thread");
		CHECK(pthread_create(&pt, NULL, worker_thread_fn, &wa) == 0, "spawn worker pthread");
		CHECK(read(wa.pipe_ready[0], &wtid, sizeof(wtid)) == sizeof(wtid) && wtid != 0,
		      "received worker Linux TID");

		struct client_id cid = { win_pid, (uint64_t)wtid << 2 };
		st = svc_call(s_open_thrd, (uint64_t)(uintptr_t)&th, THREAD_ALL_ACCESS, 0,
			      (uint64_t)(uintptr_t)&cid, 0, 0);
		CHECK(st == STATUS_SUCCESS && th != 0, "NtOpenThread(worker) succeeds");

		st = svc_call(s_wait1, th, 0, (uint64_t)(uintptr_t)&timeout, 0, 0, 0);
		CHECK(st == STATUS_WAIT_0, "NtWaitForSingleObject(Thread handle) wakes on exit");

		st = svc_call(s_q_thrd, th, 16, (uint64_t)(uintptr_t)&is_term, sizeof(is_term), 0, 0);
		CHECK(st == STATUS_SUCCESS && is_term == 1, "ThreadIsTerminated == 1 after exit");

		pthread_join(pt, NULL);
		close_handle(th);
		close(wa.pipe_ready[0]);
		close(wa.pipe_ready[1]);
	}

	/* 4. Cross-process NtReadVirtualMemory, NtWriteVirtualMemory, Wait, NtTerminateProcess */
	{
		static volatile uint64_t shared_sentinel = 0x1122334455667788ULL;
		int p2c[2], c2p[2];
		pid_t cpid;

		CHECK(pipe(p2c) == 0 && pipe(c2p) == 0, "pipes for child process");
		cpid = fork();
		if (cpid == 0) {
			uint64_t addr = (uint64_t)(uintptr_t)&shared_sentinel;
			char go = 0;
			uint64_t observed;

			close(p2c[1]);
			close(c2p[0]);
			if (write(c2p[1], &addr, sizeof(addr)) != sizeof(addr))
				_exit(10);
			if (read(p2c[0], &go, 1) != 1)
				_exit(11);
			observed = shared_sentinel;
			if (write(c2p[1], &observed, sizeof(observed)) != sizeof(observed))
				_exit(12);
			/* Wait to be terminated by parent via NtTerminateProcess */
			for (;;)
				pause();
		}

		close(p2c[0]);
		close(c2p[1]);

		uint64_t remote_addr = 0;
		CHECK(read(c2p[0], &remote_addr, sizeof(remote_addr)) == sizeof(remote_addr),
		      "child sent buffer address");

		struct client_id cid = { (uint64_t)cpid << 2, 0 };
		uint64_t ro_h = 0, rw_h = 0;
		int32_t st;

		/* Read-only handle must reject NtWriteVirtualMemory with STATUS_ACCESS_DENIED */
		st = svc_call(s_open_proc, (uint64_t)(uintptr_t)&ro_h, PROCESS_VM_READ, 0,
			      (uint64_t)(uintptr_t)&cid, 0, 0);
		CHECK(st == STATUS_SUCCESS && ro_h != 0, "NtOpenProcess(child, VM_READ)");

		uint64_t read_val = 0, write_val = 0xAABBCCDDEEFF0011ULL;
		uint64_t xfer = 0;
		st = svc_call(s_read_vm, ro_h, remote_addr, (uint64_t)(uintptr_t)&read_val,
			      sizeof(read_val), (uint64_t)(uintptr_t)&xfer, 0);
		CHECK(st == STATUS_SUCCESS && xfer == sizeof(read_val) &&
		      read_val == 0x1122334455667788ULL,
		      "NtReadVirtualMemory reads child memory");

		st = svc_call(s_write_vm, ro_h, remote_addr, (uint64_t)(uintptr_t)&write_val,
			      sizeof(write_val), (uint64_t)(uintptr_t)&xfer, 0);
		CHECK(st == STATUS_ACCESS_DENIED, "NtWriteVirtualMemory denied without VM_WRITE");
		close_handle(ro_h);

		/* Full-access handle writes child memory, waits (timeout), terminates, waits (signaled) */
		st = svc_call(s_open_proc, (uint64_t)(uintptr_t)&rw_h, PROCESS_ALL_ACCESS, 0,
			      (uint64_t)(uintptr_t)&cid, 0, 0);
		CHECK(st == STATUS_SUCCESS && rw_h != 0, "NtOpenProcess(child, ALL_ACCESS)");

		xfer = 0;
		st = svc_call(s_write_vm, rw_h, remote_addr, (uint64_t)(uintptr_t)&write_val,
			      sizeof(write_val), (uint64_t)(uintptr_t)&xfer, 0);
		CHECK(st == STATUS_SUCCESS && xfer == sizeof(write_val),
		      "NtWriteVirtualMemory writes child memory");

		char go = 1;
		uint64_t child_saw = 0;
		CHECK(write(p2c[1], &go, 1) == 1, "signal child to read modified sentinel");
		CHECK(read(c2p[0], &child_saw, sizeof(child_saw)) == sizeof(child_saw) &&
		      child_saw == write_val,
		      "child observed exact value written by NtWriteVirtualMemory");

		/* Verify basesrv.dll!BaseSrvCreateProcess ownership & sequence checks */
		uint64_t child_owner = 0, parent_seq = 0, child_seq = 0;
		st = svc_call(s_q_proc, rw_h, 49, (uint64_t)(uintptr_t)&child_owner,
			      sizeof(child_owner), 0, 0);
		CHECK(st == STATUS_SUCCESS && (child_owner & 1ULL) == 0 &&
		      (child_owner & ~3ULL) == win_pid,
		      "ProcessConsoleHostProcess(49) matches 4-aligned parent PID");
		st = svc_call(s_q_proc, CURRENT_PROCESS, 92, (uint64_t)(uintptr_t)&parent_seq,
			      sizeof(parent_seq), 0, 0);
		CHECK(st == STATUS_SUCCESS && parent_seq > 0,
		      "ProcessSequenceNumber(92) on parent > 0");
		st = svc_call(s_q_proc, rw_h, 92, (uint64_t)(uintptr_t)&child_seq,
			      sizeof(child_seq), 0, 0);
		CHECK(st == STATUS_SUCCESS && parent_seq < child_seq,
		      "ProcessSequenceNumber(92): parent_seq < child_seq");

		/* Verify PROCESS_EXTENDED_BASIC_INFORMATION (64 bytes) on class 0 */
		struct {
			uint64_t size;
			int32_t exit_status;
			uint32_t pad0;
			uint64_t peb_base;
			uint64_t affinity;
			int32_t base_prio;
			uint32_t pad1;
			uint64_t unique_pid;
			uint64_t inherited_pid;
			uint32_t flags;
			uint32_t pad2;
		} pebi;
		uint32_t pebi_ret = 0;
		memset(&pebi, 0, sizeof(pebi));
		pebi.size = sizeof(pebi);
		st = svc_call(s_q_proc, rw_h, 0, (uint64_t)(uintptr_t)&pebi, sizeof(pebi),
			      (uint64_t)(uintptr_t)&pebi_ret, 0);
		CHECK(st == STATUS_SUCCESS && pebi_ret == sizeof(pebi) &&
		      pebi.size == sizeof(pebi) && pebi.unique_pid == ((uint64_t)cpid << 2) &&
		      pebi.inherited_pid == win_pid && (pebi.flags & 1U) == 0,
		      "NtQueryInformationProcess(ProcessBasicInformation, 64B) fills extended info");

		/* Verify NtSetInformationProcess + NtQueryInformationProcess round-trip (Wx86/HardError/BreakOnTerm) */
		uint32_t s_set_proc = svc_lookup("NtSetInformationProcess");
		uint32_t wx_set = 1, wx_got = 0;
		st = svc_call(s_set_proc, rw_h, 19, (uint64_t)(uintptr_t)&wx_set, sizeof(wx_set), 0, 0);
		CHECK(st == STATUS_SUCCESS, "NtSetInformationProcess(ProcessWx86Information=19) succeeds");
		st = svc_call(s_q_proc, rw_h, 19, (uint64_t)(uintptr_t)&wx_got, sizeof(wx_got), 0, 0);
		CHECK(st == STATUS_SUCCESS && wx_got == 1,
		      "NtQueryInformationProcess(ProcessWx86Information=19) returns stored value");

		int64_t zero_timeout = 0;
		st = svc_call(s_wait1, rw_h, 0, (uint64_t)(uintptr_t)&zero_timeout, 0, 0, 0);
		CHECK(st == STATUS_TIMEOUT, "NtWaitForSingleObject(alive Process) -> STATUS_TIMEOUT");

		st = svc_call(s_term_proc, rw_h, 0x12345678U, 0, 0, 0, 0);
		CHECK(st == STATUS_SUCCESS, "NtTerminateProcess(child, 0x12345678)");

		int64_t wait_timeout = -50000000LL; /* 5s */
		st = svc_call(s_wait1, rw_h, 0, (uint64_t)(uintptr_t)&wait_timeout, 0, 0, 0);
		CHECK(st == STATUS_WAIT_0, "NtWaitForSingleObject(Process) wakes on termination");

		struct process_basic_info cpbi;
		memset(&cpbi, 0, sizeof(cpbi));
		st = svc_call(s_q_proc, rw_h, 0, (uint64_t)(uintptr_t)&cpbi, sizeof(cpbi), 0, 0);
		CHECK(st == STATUS_SUCCESS && (uint32_t)cpbi.exit_status == 0x12345678U,
		      "ProcessBasicInformation.ExitStatus == 0x12345678 after NtTerminateProcess");

		int wstatus = 0;
		waitpid(cpid, &wstatus, 0);
		close_handle(rw_h);
		close(p2c[1]);
		close(c2p[0]);
	}

	/* 5. NtGetNextProcess & NtGetNextThread enumeration */
	{
		uint64_t cur = 0, nxt = 0;
		int found_self_proc = 0, found_self_thrd = 0, procs = 0, thrds = 0;
		int32_t st;

		for (;;) {
			nxt = 0;
			st = svc_call(s_next_proc, cur, PROCESS_QUERY_INFO, 0, 0,
				      (uint64_t)(uintptr_t)&nxt, 0);
			if (cur)
				close_handle(cur);
			if (st == STATUS_NO_MORE_ENTRIES)
				break;
			if (st != STATUS_SUCCESS || !nxt)
				break;
			procs++;
			struct process_basic_info pbi;
			memset(&pbi, 0, sizeof(pbi));
			if (svc_call(s_q_proc, nxt, 0, (uint64_t)(uintptr_t)&pbi,
				     sizeof(pbi), 0, 0) == STATUS_SUCCESS &&
			    pbi.unique_pid == win_pid)
				found_self_proc = 1;
			cur = nxt;
			if (procs > 4096) {
				close_handle(cur);
				break;
			}
		}
		CHECK(found_self_proc, "NtGetNextProcess enumerated self process");

		cur = 0;
		for (;;) {
			nxt = 0;
			st = svc_call(s_next_thrd, CURRENT_PROCESS, cur, THREAD_ALL_ACCESS, 0, 0,
				      (uint64_t)(uintptr_t)&nxt);
			if (cur)
				close_handle(cur);
			if (st == STATUS_NO_MORE_ENTRIES)
				break;
			if (st != STATUS_SUCCESS || !nxt)
				break;
			thrds++;
			struct thread_basic_info tbi;
			memset(&tbi, 0, sizeof(tbi));
			if (svc_call(s_q_thrd, nxt, 0, (uint64_t)(uintptr_t)&tbi,
				     sizeof(tbi), 0, 0) == STATUS_SUCCESS &&
			    tbi.unique_tid == win_tid)
				found_self_thrd = 1;
			cur = nxt;
			if (thrds > 1024) {
				close_handle(cur);
				break;
			}
		}
		CHECK(found_self_thrd, "NtGetNextThread enumerated self thread");
	}

	close(g_fd);
	printf("ps_services: %d passed, %d failed\n", g_pass, g_fail);
	return g_fail ? 1 : 0;
}
