// SPDX-License-Identifier: GPL-2.0-only
/*
 * Exercises the Stage K3 Process & Thread subsystem of glassbone.ko:
 *   - Process & Thread first-class Object Manager types (NtQueryObject == "Process"/"Thread")
 *   - NtOpenProcess / NtOpenThread (self, child process, worker thread, invalid CID)
 *   - NtOpenProcessToken / NtOpenThreadToken / NtSetInformationThread(Impersonation) via real handles
 *   - NtQueryInformationProcess (Basic, Times, HandleCount, Session, Cookie, Debug*, ImageFileName*)
 *   - ProcessPriorityClassEx and legacy priority state, access masks and thread inheritance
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
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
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
#define STATUS_INVALID_CLASS    ((int32_t)0xC0000003)
#define STATUS_LENGTH_MISMATCH  ((int32_t)0xC0000004)
#define STATUS_ACCESS_VIOLATION ((int32_t)0xC0000005)
#define STATUS_INFO_LENGTH_MISMATCH ((int32_t)0xC0000004)
#define STATUS_INVALID_PARAMETER ((int32_t)0xC000000D)
#define STATUS_PRIVILEGE_NOT_HELD ((int32_t)0xC0000061)
#define STATUS_ACCESS_DENIED    ((int32_t)0xC0000022)
#define STATUS_PARTIAL_COPY     ((int32_t)0x8000000D)
#define STATUS_PROCESS_IS_TERMINATING ((int32_t)0xC000010A)
#define STATUS_NO_TOKEN         ((int32_t)0xC000007C)
#define STATUS_NOT_SUPPORTED    ((int32_t)0xC00000BB)
#define STATUS_PORT_NOT_SET     ((int32_t)0xC0000353)

#define CURRENT_PROCESS         ((uint64_t)-1LL)
#define CURRENT_THREAD          ((uint64_t)-2LL)

#define PROCESS_TERMINATE       0x0001U
#define PROCESS_VM_READ         0x0010U
#define PROCESS_VM_WRITE        0x0020U
#define PROCESS_QUERY_INFO      0x0400U
#define PROCESS_SET_INFO        0x0200U
#define PROCESS_QUERY_LIMITED   0x1000U
#define PROCESS_SET_LIMITED     0x2000U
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

struct priority_ex {
	uint16_t valid;
	uint8_t priority_class;
	uint8_t foreground;
};

struct inherited_priority {
	int32_t query, status;
	struct thread_basic_info info;
};

static void *read_inherited_priority(void *arg)
{
	struct inherited_priority *p = arg;

	p->status = svc_call(p->query, CURRENT_THREAD, 0, (uintptr_t)&p->info, sizeof(p->info), 0, 0);
	return NULL;
}

static int priority_matches(int32_t query, uint64_t handle, uint8_t foreground, uint8_t priority_class)
{
	uint8_t pc[2] = { 0xff, 0xff };
	uint32_t actual = 0;

	return svc_call(query, handle, 18, (uintptr_t)pc, sizeof(pc), (uintptr_t)&actual, 0) == 0 &&
	       actual == sizeof(pc) && pc[0] == foreground && pc[1] == priority_class;
}

static int base_matches(int32_t qp, int32_t qt, int32_t process_base, int32_t thread_base)
{
	struct process_basic_info process = { 0 };
	struct thread_basic_info thread = { 0 };

	return svc_call(qp, CURRENT_PROCESS, 0, (uintptr_t)&process, sizeof(process), 0, 0) == 0 &&
	       svc_call(qt, CURRENT_THREAD, 0, (uintptr_t)&thread, sizeof(thread), 0, 0) == 0 &&
	       process.base_priority == process_base && thread.base_priority == thread_base - process_base &&
	       thread.priority == thread_base;
}

/* Ordinary user token with SeIncreaseBasePriorityPrivilege disabled. */
static void priority_checks(int32_t open_proc, int32_t set, int32_t query, int32_t set_thread,
			    int32_t query_thread, const struct client_id *cid)
{
	uint64_t read = 0, write = 0, limited = 0;
	struct priority_ex ex = { 3, 5, 1 };
	struct inherited_priority inherited = { .query = query_thread };
	int nice_before = getpriority(PRIO_PROCESS, 0), policy = sched_getscheduler(0);
	int32_t delta = 2, raw_base = 12;
	uint8_t normal[] = { 0, 2 }, idle[] = { 1, 1 }, realtime[] = { 0, 4 }, foreground = 0;
	pthread_t worker;
	int created;

	CHECK(svc_call(open_proc, (uintptr_t)&read, PROCESS_QUERY_LIMITED, 0, (uintptr_t)cid, 0, 0) == 0,
	      "priority read handle");
	CHECK(svc_call(open_proc, (uintptr_t)&write, PROCESS_SET_INFO, 0, (uintptr_t)cid, 0, 0) == 0,
	      "priority set handle");
	CHECK(svc_call(open_proc, (uintptr_t)&limited, PROCESS_SET_LIMITED, 0, (uintptr_t)cid, 0, 0) == 0,
	      "limited foreground handle");
	{
		uint32_t data[2] = { 6, 0xaa55 }, len = 0;

		CHECK(svc_call(query, read, 52, (uintptr_t)data, 8, (uintptr_t)&len, 0) == 0 &&
		      len == 8 && data[0] == 6 && data[1] == 0, "extension point policy starts clear");
		CHECK(svc_call(query, write, 52, (uintptr_t)data, 8, 0, 0) == STATUS_ACCESS_DENIED &&
		      svc_call(set, read, 52, (uintptr_t)data, 8, 0, 0) == STATUS_ACCESS_DENIED,
		      "process policy requires corresponding rights");
		data[1] = 2;
		CHECK(svc_call(set, write, 52, (uintptr_t)data, 8, 0, 0) == STATUS_INVALID_PARAMETER,
		      "extension point policy rejects reserved bits");
		data[1] = 1;
		CHECK(svc_call(set, write, 52, (uintptr_t)data, 4, 0, 0) == (int32_t)0xc0000004 &&
		      svc_call(set, write, 52, 0, 8, 0, 0) == (int32_t)0xc0000005,
		      "invalid policy buffers fail before update");
		CHECK(svc_call(set, CURRENT_PROCESS, 52, (uintptr_t)data, 8, 0, 0) == 0,
		      "disable legacy extension points");
		data[1] = 0;
		CHECK(svc_call(set, write, 52, (uintptr_t)data, 8, 0, 0) == STATUS_ACCESS_DENIED &&
		      svc_call(query, read, 52, (uintptr_t)data, 8, 0, 0) == 0 &&
		      data[1] == 1, "policy is sticky across handles");
		data[0] = UINT32_MAX;
		CHECK(svc_call(set, write, 52, (uintptr_t)data, 8, 0, 0) == STATUS_NOT_SUPPORTED &&
		      svc_call(query, read, 52, (uintptr_t)data, 8, 0, 0) == STATUS_NOT_SUPPORTED,
		      "unsupported policies never report success");

		/* Unsupported mitigation policy (17) stays honestly unsupported */
		data[0] = 17;
		data[1] = 1;
		CHECK(svc_call(set, write, 52, (uintptr_t)data, 8, 0, 0) == STATUS_NOT_SUPPORTED &&
		      svc_call(query, read, 52, (uintptr_t)data, 8, 0, 0) == STATUS_NOT_SUPPORTED,
		      "unsupported mitigation policy 17 returns STATUS_NOT_SUPPORTED");

		/* ProcessDynamicCodePolicy (2) */
		data[0] = 2;
		data[1] = 0xDEADBEEFU;
		len = 0;
		CHECK(svc_call(query, read, 52, (uintptr_t)data, 8, (uintptr_t)&len, 0) == 0 &&
		      len == 8 && data[0] == 2 && data[1] == 0,
		      "ProcessDynamicCodePolicy starts clear");
		data[1] = 0x10U;
		CHECK(svc_call(set, write, 52, (uintptr_t)data, 8, 0, 0) == STATUS_INVALID_PARAMETER,
		      "ProcessDynamicCodePolicy rejects reserved bit 0x10");
		data[1] = 0x08U;
		CHECK(svc_call(set, write, 52, (uintptr_t)data, 8, 0, 0) == 0,
		      "ProcessDynamicCodePolicy sets AuditProhibitDynamicCode (0x08)");
		data[1] = 0x00U;
		CHECK(svc_call(set, write, 52, (uintptr_t)data, 8, 0, 0) == STATUS_ACCESS_DENIED,
		      "ProcessDynamicCodePolicy refuses clearing audit to 0");
		data[1] = 0x09U;
		CHECK(svc_call(set, write, 52, (uintptr_t)data, 8, 0, 0) == 0,
		      "ProcessDynamicCodePolicy upgrades audit to enforce (0x09 -> 0x01)");
		data[1] = 0;
		CHECK(svc_call(query, read, 52, (uintptr_t)data, 8, 0, 0) == 0 && data[1] == 0x01U,
		      "ProcessDynamicCodePolicy enforce supersedes audit (reads 0x01)");
		data[1] = 0x03U;
		CHECK(svc_call(set, write, 52, (uintptr_t)data, 8, 0, 0) == STATUS_ACCESS_DENIED,
		      "ProcessDynamicCodePolicy refuses relaxing enforce with AllowThreadOptOut");
		data[1] = 0x00U;
		CHECK(svc_call(set, write, 52, (uintptr_t)data, 8, 0, 0) == STATUS_ACCESS_DENIED,
		      "ProcessDynamicCodePolicy refuses clearing ProhibitDynamicCode");

		/* ProcessRedirectionTrustPolicy (16) */
		data[0] = 16;
		data[1] = 0xDEADBEEFU;
		len = 0;
		CHECK(svc_call(query, read, 52, (uintptr_t)data, 8, (uintptr_t)&len, 0) == 0 &&
		      len == 8 && data[0] == 16 && data[1] == 0,
		      "ProcessRedirectionTrustPolicy starts clear");
		data[1] = 0x04U;
		CHECK(svc_call(set, write, 52, (uintptr_t)data, 8, 0, 0) == STATUS_INVALID_PARAMETER,
		      "ProcessRedirectionTrustPolicy rejects reserved bit 0x04");
		data[1] = 0x02U;
		CHECK(svc_call(set, write, 52, (uintptr_t)data, 8, 0, 0) == 0,
		      "ProcessRedirectionTrustPolicy sets AuditRedirectionTrust (0x02)");
		data[1] = 0x00U;
		CHECK(svc_call(set, write, 52, (uintptr_t)data, 8, 0, 0) == STATUS_ACCESS_DENIED,
		      "ProcessRedirectionTrustPolicy refuses clearing audit to 0");
		data[1] = 0x03U;
		CHECK(svc_call(set, write, 52, (uintptr_t)data, 8, 0, 0) == 0,
		      "ProcessRedirectionTrustPolicy upgrades audit to enforce (0x03 -> 0x01)");
		data[1] = 0;
		CHECK(svc_call(query, read, 52, (uintptr_t)data, 8, 0, 0) == 0 && data[1] == 0x01U,
		      "ProcessRedirectionTrustPolicy enforce supersedes audit (reads 0x01)");
		data[1] = 0x02U;
		CHECK(svc_call(set, write, 52, (uintptr_t)data, 8, 0, 0) == STATUS_ACCESS_DENIED,
		      "ProcessRedirectionTrustPolicy refuses downgrading enforce to audit");

		/* ProcessImageLoadPolicy (10) */
		data[0] = 10;
		data[1] = 0xDEADBEEFU;
		len = 0;
		CHECK(svc_call(query, read, 52, (uintptr_t)data, 8, (uintptr_t)&len, 0) == 0 &&
		      len == 8 && data[0] == 10 && data[1] == 0,
		      "ProcessImageLoadPolicy(10) starts clear");
		data[1] = 0x20U;
		CHECK(svc_call(set, write, 52, (uintptr_t)data, 8, 0, 0) == STATUS_INVALID_PARAMETER,
		      "ProcessImageLoadPolicy(10) rejects reserved bit 0x20");
		data[1] = 0x08U;
		CHECK(svc_call(set, write, 52, (uintptr_t)data, 8, 0, 0) == 0,
		      "ProcessImageLoadPolicy(10) sets AuditNoRemoteImages (0x08)");
		data[1] = 0x13U; /* enforce 0x01 + 0x02 supersedes audit 0x10 -> 0x03 */
		CHECK(svc_call(set, write, 52, (uintptr_t)data, 8, 0, 0) == 0,
		      "ProcessImageLoadPolicy(10) upgrades to enforce 0x03 (clearing superseded audit)");
		data[1] = 0;
		CHECK(svc_call(query, read, 52, (uintptr_t)data, 8, 0, 0) == 0 && data[1] == 0x03U,
		      "ProcessImageLoadPolicy(10) reads back 0x03");
		data[1] = 0x01U;
		CHECK(svc_call(set, write, 52, (uintptr_t)data, 8, 0, 0) == STATUS_ACCESS_DENIED,
		      "ProcessImageLoadPolicy(10) refuses dropping NoLowMandatoryLabelImages");

		/* ProcessChildProcessPolicy (13) */
		data[0] = 13;
		data[1] = 0xDEADBEEFU;
		len = 0;
		CHECK(svc_call(query, read, 52, (uintptr_t)data, 8, (uintptr_t)&len, 0) == 0 &&
		      len == 8 && data[0] == 13 && data[1] == 0,
		      "ProcessChildProcessPolicy(13) starts clear");
		data[1] = 0x08U;
		CHECK(svc_call(set, write, 52, (uintptr_t)data, 8, 0, 0) == STATUS_INVALID_PARAMETER,
		      "ProcessChildProcessPolicy(13) rejects reserved bit 0x08");
		data[1] = 0x04U;
		CHECK(svc_call(set, write, 52, (uintptr_t)data, 8, 0, 0) == STATUS_INVALID_PARAMETER,
		      "ProcessChildProcessPolicy(13) rejects AllowSecureProcessCreation without enforce");
		data[1] = 0x02U;
		CHECK(svc_call(set, write, 52, (uintptr_t)data, 8, 0, 0) == 0,
		      "ProcessChildProcessPolicy(13) sets AuditNoChildProcessCreation (0x02)");
		data[1] = 0x05U;
		CHECK(svc_call(set, write, 52, (uintptr_t)data, 8, 0, 0) == 0,
		      "ProcessChildProcessPolicy(13) upgrades audit to enforce+AllowSecure (0x05)");
		data[1] = 0x03U;
		CHECK(svc_call(set, write, 52, (uintptr_t)data, 8, 0, 0) == 0,
		      "ProcessChildProcessPolicy(13) tightens 0x05 -> 0x01 (superseding audit)");
		data[1] = 0;
		CHECK(svc_call(query, read, 52, (uintptr_t)data, 8, 0, 0) == 0 && data[1] == 0x01U,
		      "ProcessChildProcessPolicy(13) reads back 0x01");
		data[1] = 0x05U;
		CHECK(svc_call(set, write, 52, (uintptr_t)data, 8, 0, 0) == STATUS_ACCESS_DENIED,
		      "ProcessChildProcessPolicy(13) refuses re-adding AllowSecureProcessCreation");
		data[1] = 0x00U;
		CHECK(svc_call(set, write, 52, (uintptr_t)data, 8, 0, 0) == STATUS_ACCESS_DENIED,
		      "ProcessChildProcessPolicy(13) refuses clearing enforce");

		/* ProcessQuotaLimits (1): 48-byte QUOTA_LIMITS and 88-byte QUOTA_LIMITS_EX */
		{
			uint64_t ql[11];
			uint32_t qlen = 0;

			memset(ql, 0, sizeof(ql));
			CHECK(svc_call(query, read, 1, (uintptr_t)ql, 40, (uintptr_t)&qlen, 0) ==
			      STATUS_INFO_LENGTH_MISMATCH,
			      "ProcessQuotaLimits rejects invalid buffer length 40");
			CHECK(svc_call(query, write, 1, (uintptr_t)ql, 48, (uintptr_t)&qlen, 0) ==
			      STATUS_ACCESS_DENIED,
			      "ProcessQuotaLimits rejects write-only handle");
			CHECK(svc_call(query, read, 1, (uintptr_t)ql, 48, (uintptr_t)&qlen, 0) == 0 &&
			      qlen == 48 && ql[0] > 0 && ql[2] > 0 && ql[3] >= ql[2],
			      "ProcessQuotaLimits returns 48-byte QUOTA_LIMITS");
			memset(ql, 0, sizeof(ql));
			qlen = 0;
			CHECK(svc_call(query, read, 1, (uintptr_t)ql, 88, (uintptr_t)&qlen, 0) == 0 &&
			      qlen == 88 && ql[0] > 0 && ql[6] == UINT64_MAX,
			      "ProcessQuotaLimits returns 88-byte QUOTA_LIMITS_EX");
		}

		/* ProcessIoCounters (2), ProcessVmCounters (3), ProcessCycleTime (38), ProcessGroupInformation (47) */
		{
			uint64_t io[6], vm[14], cyc[2];
			uint16_t grp[2] = { 0xFFFFU, 0xFFFFU };
			uint32_t rlen = 0;

			memset(io, 0, sizeof(io));
			CHECK(svc_call(query, read, 2, (uintptr_t)io, 40, (uintptr_t)&rlen, 0) ==
			      STATUS_INFO_LENGTH_MISMATCH,
			      "ProcessIoCounters rejects invalid length 40");
			CHECK(svc_call(query, write, 2, (uintptr_t)io, 48, (uintptr_t)&rlen, 0) ==
			      STATUS_ACCESS_DENIED,
			      "ProcessIoCounters rejects write-only handle");
			CHECK(svc_call(query, read, 2, (uintptr_t)io, 48, (uintptr_t)&rlen, 0) == 0 &&
			      rlen == 48,
			      "ProcessIoCounters returns 48-byte IO_COUNTERS");

			memset(vm, 0, sizeof(vm));
			CHECK(svc_call(query, read, 3, (uintptr_t)vm, 80, (uintptr_t)&rlen, 0) ==
			      STATUS_INFO_LENGTH_MISMATCH,
			      "ProcessVmCounters rejects invalid length 80");
			CHECK(svc_call(query, read, 3, (uintptr_t)vm, 88, (uintptr_t)&rlen, 0) == 0 &&
			      rlen == 88 && vm[1] > 0 && vm[4] > 0,
			      "ProcessVmCounters returns 88-byte VM_COUNTERS with live mm stats");
			CHECK(svc_call(query, read, 3, (uintptr_t)vm, 96, (uintptr_t)&rlen, 0) == 0 &&
			      rlen == 96 && vm[11] > 0,
			      "ProcessVmCounters returns 96-byte VM_COUNTERS_EX");
			CHECK(svc_call(query, read, 3, (uintptr_t)vm, 112, (uintptr_t)&rlen, 0) == 0 &&
			      rlen == 112 && vm[12] > 0,
			      "ProcessVmCounters returns 112-byte VM_COUNTERS_EX2");

			memset(cyc, 0, sizeof(cyc));
			CHECK(svc_call(query, read, 38, (uintptr_t)cyc, 8, (uintptr_t)&rlen, 0) ==
			      STATUS_INFO_LENGTH_MISMATCH,
			      "ProcessCycleTime rejects invalid length 8");
			CHECK(svc_call(query, read, 38, (uintptr_t)cyc, 16, (uintptr_t)&rlen, 0) == 0 &&
			      rlen == 16,
			      "ProcessCycleTime returns 16-byte PROCESS_CYCLE_TIME_INFORMATION");

			rlen = 0;
			CHECK(svc_call(query, read, 47, (uintptr_t)grp, 0, (uintptr_t)&rlen, 0) ==
			      (int32_t)0xC0000023 && rlen == 2,
			      "ProcessGroupInformation returns STATUS_BUFFER_TOO_SMALL with ret=2");
			rlen = 0;
			CHECK(svc_call(query, read, 47, (uintptr_t)grp, sizeof(grp), (uintptr_t)&rlen,
				       0) == 0 && rlen == 2 && grp[0] == 0,
			      "ProcessGroupInformation returns group 0 (ret=2)");
		}

		/* ProcessSignaturePolicy (8) and ProcessImageLoadPolicy (9) */
		{
			static const uint32_t policies[2] = { 8U, 9U };
			size_t i;

			for (i = 0; i < 2; i++) {
				uint32_t pol = policies[i];

				data[0] = pol;
				data[1] = 0xaa55U;
				len = 0;
				CHECK(svc_call(query, read, 52, (uintptr_t)data, 8,
					       (uintptr_t)&len, 0) == 0 &&
				      len == 8 && data[0] == pol && data[1] == 0,
				      "signature/image-load policy starts clear");
				CHECK(svc_call(query, write, 52, (uintptr_t)data, 8, 0, 0) ==
				      STATUS_ACCESS_DENIED &&
				      svc_call(set, read, 52, (uintptr_t)data, 8, 0, 0) ==
				      STATUS_ACCESS_DENIED,
				      "signature/image-load policy enforces query/set access");

				/* Reserved bits & mutually-exclusive enforce+audit pairs */
				data[1] = 0x20U;
				CHECK(svc_call(set, write, 52, (uintptr_t)data, 8, 0, 0) ==
				      STATUS_INVALID_PARAMETER,
				      "signature/image-load policy rejects reserved bit 0x20");
				data[1] = 0x80000000U;
				CHECK(svc_call(set, write, 52, (uintptr_t)data, 8, 0, 0) ==
				      STATUS_INVALID_PARAMETER,
				      "signature/image-load policy rejects high reserved bit");
				data[1] = 0x09U;
				CHECK(svc_call(set, write, 52, (uintptr_t)data, 8, 0, 0) ==
				      STATUS_INVALID_PARAMETER,
				      "signature/image-load policy rejects enforce+audit pair 0x09");
				data[1] = 0x12U;
				CHECK(svc_call(set, write, 52, (uintptr_t)data, 8, 0, 0) ==
				      STATUS_INVALID_PARAMETER,
				      "signature/image-load policy rejects enforce+audit pair 0x12");
				data[1] = 0x1FU;
				CHECK(svc_call(set, write, 52, (uintptr_t)data, 8, 0, 0) ==
				      STATUS_INVALID_PARAMETER,
				      "signature/image-load policy rejects combined enforce+audit 0x1f");

				/* Set bit 0 (MicrosoftSignedOnly / NoRemoteImages) and verify round-trip */
				data[1] = 0x01U;
				CHECK(svc_call(set, CURRENT_PROCESS, 52, (uintptr_t)data, 8, 0, 0) == 0,
				      "signature/image-load policy sets bit 0");
				data[1] = 0;
				len = 0;
				CHECK(svc_call(query, read, 52, (uintptr_t)data, 8,
					       (uintptr_t)&len, 0) == 0 &&
				      len == 8 && data[0] == pol && data[1] == 0x01U,
				      "signature/image-load policy query reflects bit 0");

				/* Monotonic tightening: clearing or dropping bit 0 fails */
				data[1] = 0x00U;
				CHECK(svc_call(set, write, 52, (uintptr_t)data, 8, 0, 0) ==
				      STATUS_ACCESS_DENIED,
				      "signature/image-load policy refuses clearing to 0");
				data[1] = 0x04U;
				CHECK(svc_call(set, write, 52, (uintptr_t)data, 8, 0, 0) ==
				      STATUS_ACCESS_DENIED,
				      "signature/image-load policy refuses dropping bit 0 when setting bit 2");

				/* Tightening 0x01 -> 0x05 succeeds; subsequent downgrade 0x05 -> 0x01 fails */
				data[1] = 0x05U;
				CHECK(svc_call(set, write, 52, (uintptr_t)data, 8, 0, 0) == 0 &&
				      svc_call(set, write, 52, (uintptr_t)data, 8, 0, 0) == 0,
				      "signature/image-load policy allows monotonic tightening and idempotent set");
				data[1] = 0x01U;
				CHECK(svc_call(set, write, 52, (uintptr_t)data, 8, 0, 0) ==
				      STATUS_ACCESS_DENIED,
				      "signature/image-load policy refuses downgrading 0x05 -> 0x01");
				data[1] = 0;
				CHECK(svc_call(query, read, 52, (uintptr_t)data, 8, 0, 0) == 0 &&
				      data[1] == 0x05U,
				      "signature/image-load policy retains 0x05 after denied downgrades");
			}
		}
	}
	CHECK(priority_matches(query, read, 0, 2), "default priority class is normal");
	CHECK(svc_call(query, write, 18, (uintptr_t)normal, 2, 0, 0) == STATUS_ACCESS_DENIED,
	      "priority class query requires query access");
	CHECK(svc_call(query, read, 108, (uintptr_t)&ex, sizeof(ex), 0, 0) == STATUS_INVALID_CLASS,
	      "priority class Ex is set-only");
	CHECK(svc_call(set, read, 108, (uintptr_t)&ex, sizeof(ex), 0, 0) == STATUS_ACCESS_DENIED &&
	      svc_call(set, limited, 108, (uintptr_t)&ex, sizeof(ex), 0, 0) == STATUS_ACCESS_DENIED &&
	      svc_call(set, read, 18, (uintptr_t)normal, 2, 0, 0) == STATUS_ACCESS_DENIED &&
	      svc_call(set, read, 25, (uintptr_t)&foreground, 1, 0, 0) == STATUS_ACCESS_DENIED &&
	      svc_call(set, read, 5, (uintptr_t)&raw_base, 4, 0, 0) == STATUS_ACCESS_DENIED,
	      "priority set grants enforced through every process entry point");
	CHECK(svc_call(set, write, 108, (uintptr_t)&ex, 3, 0, 0) == STATUS_LENGTH_MISMATCH &&
	      svc_call(set, write, 108, (uintptr_t)&ex, 5, 0, 0) == STATUS_LENGTH_MISMATCH &&
	      svc_call(set, write, 108, 0, 4, 0, 0) == STATUS_ACCESS_VIOLATION,
	      "priority Ex requires a readable four-byte payload");
	CHECK(svc_call(set, write, 108, (uintptr_t)&ex, 4, 0, 0) == 0 &&
	      priority_matches(query, read, 1, 5) && base_matches(query, query_thread, 6, 6),
	      "priority Ex applies both fields and process and thread bases");
	CHECK(svc_call(set_thread, CURRENT_THREAD, 3, (uintptr_t)&delta, 4, 0, 0) == 0 &&
	      base_matches(query, query_thread, 6, 8), "thread increment uses the active process base");
	ex = (struct priority_ex){ 2, 3, 0 };
	CHECK(svc_call(set, CURRENT_PROCESS, 108, (uintptr_t)&ex, 4, 0, 0) == 0 &&
	      priority_matches(query, read, 1, 3) && base_matches(query, query_thread, 13, 15),
	      "class-only update keeps foreground and the thread increment");
	ex = (struct priority_ex){ 2, 6, 0 };
	CHECK(svc_call(set, write, 108, (uintptr_t)&ex, 4, 0, 0) == 0 &&
	      priority_matches(query, read, 1, 6) && base_matches(query, query_thread, 10, 12),
	      "above-normal class restores the original thread increment");
	created = pthread_create(&worker, NULL, read_inherited_priority, &inherited);
	CHECK(created == 0 && pthread_join(worker, NULL) == 0 && inherited.status == 0 &&
	      inherited.info.base_priority == 0 && inherited.info.priority == 10,
	      "a fresh thread inherits the process base without another thread's increment");
	CHECK(svc_call(set, limited, 25, (uintptr_t)&foreground, 1, 0, 0) == 0 &&
	      priority_matches(query, read, 0, 6), "limited foreground update leaves class untouched");
	ex = (struct priority_ex){ 1, 4, 1 };
	CHECK(svc_call(set, write, 108, (uintptr_t)&ex, 4, 0, 0) == 0 &&
	      priority_matches(query, read, 1, 6), "foreground-only update ignores realtime class byte");
	ex = (struct priority_ex){ 3, 4, 0 };
	CHECK(svc_call(set, write, 108, (uintptr_t)&ex, 4, 0, 0) == STATUS_PRIVILEGE_NOT_HELD &&
	      svc_call(set, write, 18, (uintptr_t)realtime, 2, 0, 0) == STATUS_PRIVILEGE_NOT_HELD &&
	      svc_call(set, write, 5, (uintptr_t)&raw_base, 4, 0, 0) == STATUS_PRIVILEGE_NOT_HELD,
	      "realtime class and direct base raises check the effective NT privilege");
	ex = (struct priority_ex){ 3, 7, 0 };
	CHECK(svc_call(set, write, 108, (uintptr_t)&ex, 4, 0, 0) == STATUS_INVALID_PARAMETER,
	      "out-of-range priority class rejected");
	ex = (struct priority_ex){ 5, 2, 0 };
	CHECK(svc_call(set, write, 108, (uintptr_t)&ex, 4, 0, 0) == STATUS_INVALID_PARAMETER,
	      "reserved priority flags rejected");
	ex.valid = 0;
	CHECK(svc_call(set, write, 108, (uintptr_t)&ex, 4, 0, 0) == STATUS_INVALID_PARAMETER &&
	      priority_matches(query, read, 1, 6) && base_matches(query, query_thread, 10, 12),
	      "failed priority requests leave all state untouched");
	CHECK(svc_call(set, write, 18, (uintptr_t)idle, 2, 0, 0) == 0 &&
	      priority_matches(query, read, 1, 1) && base_matches(query, query_thread, 4, 6),
	      "legacy idle class preserves the thread increment");
	delta = 0;
	CHECK(svc_call(set_thread, CURRENT_THREAD, 3, (uintptr_t)&delta, 4, 0, 0) == 0 &&
	      svc_call(set, write, 18, (uintptr_t)normal, 2, 0, 0) == 0 &&
	      priority_matches(query, read, 0, 2) && base_matches(query, query_thread, 8, 8),
	      "legacy setter and Ex state agree on restoration");
	CHECK(getpriority(PRIO_PROCESS, 0) == nice_before && sched_getscheduler(0) == policy,
	      "NT priority updates preserve Linux nice and scheduling policy");
	close_handle(limited);
	close_handle(write);
	close_handle(read);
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

struct target_services {
	int32_t open, read_vm, write_vm, terminate;
};

static uint64_t open_fixture(const struct target_services *s, pid_t child)
{
	struct client_id id = { (uint64_t)child << 2, 0 };
	uint64_t h = 0;

	return child > 0 && svc_call(s->open, (uintptr_t)&h, PROCESS_ALL_ACCESS, 0,
				     (uintptr_t)&id, 0, 0) == 0 ? h : 0;
}

static int denied_target(const struct target_services *s, uint64_t h, uint64_t marker)
{
	uint64_t probe = 0xabcdef, count = 123;

	return h && svc_call(s->read_vm, h, marker, (uintptr_t)&probe, sizeof(probe),
			     (uintptr_t)&count, 0) == STATUS_ACCESS_DENIED &&
	       probe == 0xabcdef && count == 123 &&
	       svc_call(s->write_vm, h, marker, (uintptr_t)&probe, sizeof(probe),
			(uintptr_t)&count, 0) == STATUS_ACCESS_DENIED &&
	       count == 123 &&
	       svc_call(s->terminate, h, 0x123, 0, 0, 0, 0) == STATUS_ACCESS_DENIED;
}

/* No PID is accepted on the command line. This mode only exchanges a
 * marker and an acknowledgement on the socket inherited from our parent.
 */
static int exec_fixture(void)
{
	static volatile uint64_t value = 0x13579;
	uint64_t addr = (uintptr_t)&value;
	char command;

	alarm(8);
	return send(STDIN_FILENO, &addr, sizeof(addr), MSG_NOSIGNAL) == sizeof(addr) &&
	       read(STDIN_FILENO, &command, 1) == 1 && command == 'q' &&
	       value == 0x13579 ? 0 : 10;
}

static void target_lifetime_checks(const struct target_services *s)
{
	int pair[2], status;
	pid_t child, sibling;
	uint64_t addr = 0, h = 0;

	if (socketpair(AF_UNIX, SOCK_SEQPACKET, 0, pair)) {
		CHECK(0, "create fixture socket pair");
		return;
	}
	child = fork();
	if (!child) {
		static volatile uint64_t value = 0x2468;
		uint64_t self, local = 0, set = 0x3579;
		char command;

		alarm(12);
		self = open_fixture(s, getpid());
		close(pair[0]);
		addr = (uintptr_t)&value;
		if (!self || svc_call(s->read_vm, self, addr, (uintptr_t)&local, 8, 0, 0) ||
		    local != value || svc_call(s->write_vm, self, addr, (uintptr_t)&set, 8, 0, 0) ||
		    value != set || svc_call(s->terminate, self, 0x456, 0, 0, 0, 0) != STATUS_ACCESS_DENIED)
			_exit(11);
		close_handle(self);
		if (send(pair[1], &addr, sizeof(addr), MSG_NOSIGNAL) != sizeof(addr) ||
		    read(pair[1], &command, 1) != 1 || command != 'e' || value != set)
			_exit(12);
		close(g_fd);
		if (dup2(pair[1], STDIN_FILENO) < 0)
			_exit(13);
		if (pair[1] != STDIN_FILENO)
			close(pair[1]);
		execl("/proc/self/exe", "ps_services", "--exec-fixture", (char *)NULL);
		_exit(14);
	}
	close(pair[1]);
	if (child < 0) {
		CHECK(0, "fork lifetime fixture");
		close(pair[0]);
		return;
	}
	if (read(pair[0], &addr, sizeof(addr)) != sizeof(addr) || !addr) {
		CHECK(0, "real self handles permit own memory access but reject self termination");
		goto done;
	}
	h = open_fixture(s, child);
	CHECK(h != 0, "open exact child before exec");
	sibling = fork();
	if (!sibling) {
		uint64_t peer;

		alarm(5);
		close(pair[0]);
		peer = open_fixture(s, child);
		_exit(denied_target(s, peer, addr) ? 0 : 15);
	}
	CHECK(sibling > 0 && waitpid(sibling, &status, 0) == sibling &&
	      WIFEXITED(status) && WEXITSTATUS(status) == 0,
	      "an unregistered Linux sibling stays inaccessible with a full process handle");
	if (send(pair[0], "e", 1, MSG_NOSIGNAL) != 1 ||
	    read(pair[0], &addr, sizeof(addr)) != sizeof(addr) || !addr) {
		CHECK(0, "fixture replaced its address space");
		goto done;
	}
	CHECK(denied_target(s, h, addr), "old process handle cannot follow a Linux exec");
	CHECK(send(pair[0], "q", 1, MSG_NOSIGNAL) == 1, "release the re-executed fixture");
done:
	close(pair[0]);
	if (h)
		close_handle(h);
	CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0,
	      "only the fixture exits, both pre- and post-exec markers remain intact");
}

int main(int argc, char **argv)
{
	int32_t s_open_proc, s_open_thrd, s_term_proc, s_q_proc, s_q_thrd, s_set_thrd;
	int32_t s_next_proc, s_next_thrd, s_read_vm, s_write_vm, s_q_obj, s_wait1;
	int32_t s_open_ptok, s_open_ttok, s_dup_tok;
	uint32_t my_pid = (uint32_t)getpid();
	uint32_t my_tid = get_linux_tid();
	uint64_t win_pid = (uint64_t)my_pid << 2;
	uint64_t win_tid = (uint64_t)my_tid << 2;

	if (argc == 2 && !strcmp(argv[1], "--exec-fixture"))
		return exec_fixture();
	alarm(35);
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
		subsys = 0xdeadbeefU;
		st = svc_call(s_q_proc, h, 75, (uint64_t)(uintptr_t)&subsys, sizeof(subsys), 0, 0);
		CHECK(st == STATUS_SUCCESS && subsys == 0, "ProcessSubsystemInformation == 0 (Win32)");
		uint32_t set_info = svc_lookup("NtSetInformationProcess");
		uint32_t enable = 1, prior = 0, invalid = 2;
		uint64_t port = 0;
		priority_checks(s_open_proc, set_info, s_q_proc, s_set_thrd, s_q_thrd, &cid);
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

		/* Enable the priority privilege only on this disposable NT duplicate. */
		{
			uint32_t privilege[4] = { 1, 14, 0, 2 };
			int32_t adjust = svc_lookup("NtAdjustPrivilegesToken");
			int32_t set = svc_lookup("NtSetInformationProcess");
			struct priority_ex ex = { 2, 4, 0 };
			int nice_before = getpriority(PRIO_PROCESS, 0), policy = sched_getscheduler(0);

			CHECK(adjust >= 0 && svc_call(adjust, itok, 0, (uintptr_t)privilege, 0, 0, 0) == 0,
			      "enable priority privilege on the duplicate impersonation token");
			CHECK(svc_call(set, CURRENT_PROCESS, 108, (uintptr_t)&ex, 4, 0, 0) == 0 &&
			      priority_matches(s_q_proc, CURRENT_PROCESS, 0, 4) &&
			      base_matches(s_q_proc, s_q_thrd, 24, 24) &&
			      getpriority(PRIO_PROCESS, 0) == nice_before && sched_getscheduler(0) == policy,
			      "realtime NT class uses caller impersonation and preserves Linux scheduling");
			ex.priority_class = 2;
			CHECK(svc_call(set, CURRENT_PROCESS, 108, (uintptr_t)&ex, 4, 0, 0) == 0 &&
			      base_matches(s_q_proc, s_q_thrd, 8, 8), "restore normal class after impersonation");
		}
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
		st = svc_call(s_q_thrd, th, 20, (uint64_t)(uintptr_t)&is_term, sizeof(is_term), 0, 0);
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

		st = svc_call(s_q_thrd, th, 20, (uint64_t)(uintptr_t)&is_term, sizeof(is_term), 0, 0);
		CHECK(st == STATUS_SUCCESS && is_term == 1, "ThreadIsTerminated == 1 after exit");

		pthread_join(pt, NULL);
		close_handle(th);
		close(wa.pipe_ready[0]);
		close(wa.pipe_ready[1]);
	}

	/* 4. Cross-process NtReadVirtualMemory, NtWriteVirtualMemory, Wait, NtTerminateProcess */
	target_lifetime_checks(&(struct target_services){ s_open_proc, s_read_vm, s_write_vm, s_term_proc });
	{
		static volatile uint64_t shared_sentinel = 0x1122334455667788ULL;
		int p2c[2], c2p[2];
		pid_t cpid;

		if (pipe(p2c) || pipe(c2p))
			return 1;
		cpid = fork();
		if (cpid < 0)
			return 1;
		if (cpid == 0) {
			uint64_t addr = (uint64_t)(uintptr_t)&shared_sentinel;
			char go = 0;
			uint64_t observed;

			alarm(10);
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
		CHECK(svc_call(s_term_proc, ro_h, 0x456, 0, 0, 0, 0) == STATUS_ACCESS_DENIED,
		      "NtTerminateProcess denied without PROCESS_TERMINATE");
		close_handle(ro_h);

		/* Full-access handle writes child memory, waits (timeout), terminates, waits (signaled) */
		st = svc_call(s_open_proc, (uint64_t)(uintptr_t)&rw_h, PROCESS_ALL_ACCESS, 0,
			      (uint64_t)(uintptr_t)&cid, 0, 0);
		CHECK(st == STATUS_SUCCESS && rw_h != 0, "NtOpenProcess(child, ALL_ACCESS)");
		CHECK(svc_call(s_term_proc, rw_h | 0xffffffff80000000ULL, 0x456, 0, 0, 0, 0) ==
		      (int32_t)0xc0000008, "user termination rejects kernel handles");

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
		CHECK(waitpid(cpid, &wstatus, 0) == cpid && WIFSIGNALED(wstatus) &&
		      WTERMSIG(wstatus) == SIGKILL, "only the held child was terminated");
		xfer = 66;
		CHECK(svc_call(s_read_vm, rw_h, remote_addr, (uintptr_t)&read_val,
			       sizeof(read_val), (uintptr_t)&xfer, 0) == STATUS_PARTIAL_COPY && !xfer,
		      "read of exited process fails with zero bytes");
		xfer = 66;
		CHECK(svc_call(s_write_vm, rw_h, remote_addr, (uintptr_t)&write_val,
			       sizeof(write_val), (uintptr_t)&xfer, 0) == STATUS_PARTIAL_COPY && !xfer,
		      "write of exited process fails with zero bytes");
		CHECK(svc_call(s_term_proc, rw_h, 0x654, 0, 0, 0, 0) == STATUS_PROCESS_IS_TERMINATING &&
		      svc_call(s_q_proc, rw_h, 0, (uintptr_t)&cpbi, sizeof(cpbi), 0, 0) == 0 &&
		      (uint32_t)cpbi.exit_status == 0x12345678U,
		      "repeat termination cannot replace the original exit status");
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

	/* 6. ProcessDefaultCpuSets (0x42), ProcessAllowedCpuSets (0x43), ProcessHandleTracing (0x20) */
	{
		int32_t s_set_proc = svc_lookup("NtSetInformationProcess");
		int32_t s_adj_priv = svc_lookup("NtAdjustPrivilegesToken");
		uint64_t mask = 0, got = 0xdeadbeefULL, bad_mask = 0x8000000000000000ULL;
		uint64_t two_masks[2] = { 0, 0 };
		uint32_t ret_len = 0, ht_flags[2] = { 1U, 64U };
		struct __attribute__((packed)) {
			uint32_t count;
			uint64_t luid;
			uint32_t attrs;
		} tp = { 1U, 14ULL /* SeIncreaseBasePriorityPrivilege */, 2U /* SE_PRIVILEGE_ENABLED */ };

		CHECK(s_set_proc >= 0 && s_adj_priv >= 0, "lookup NtSetInformationProcess & NtAdjustPrivilegesToken");

		/* Query 0x42 / 0x43 length=0 probe, odd length, full read */
		ret_len = 0;
		CHECK(svc_call(s_q_proc, CURRENT_PROCESS, 0x42, 0, 0, (uintptr_t)&ret_len, 0) == STATUS_SUCCESS &&
		      ret_len == 8, "ProcessDefaultCpuSets(0x42) len=0 probe returns 8");
		CHECK(svc_call(s_q_proc, CURRENT_PROCESS, 0x42, (uintptr_t)&got, 4, (uintptr_t)&ret_len, 0) ==
		      STATUS_INFO_LENGTH_MISMATCH, "ProcessDefaultCpuSets(0x42) rejects 4-byte query");
		CHECK(svc_call(s_q_proc, CURRENT_PROCESS, 0x42, (uintptr_t)&got, 8, (uintptr_t)&ret_len, 0) ==
		      STATUS_SUCCESS && ret_len == 8 && got == 0,
		      "ProcessDefaultCpuSets(0x42) defaults to 0");

		/* Set 0x42 mask=1 -> read back -> reject offline CPU / multi-group -> clear via len=0 */
		mask = 1ULL;
		CHECK(svc_call(s_set_proc, CURRENT_PROCESS, 0x42, (uintptr_t)&mask, 4, 0, 0) ==
		      STATUS_INFO_LENGTH_MISMATCH, "ProcessDefaultCpuSets(0x42) rejects 4-byte set");
		CHECK(svc_call(s_set_proc, CURRENT_PROCESS, 0x42, (uintptr_t)&mask, 8, 0, 0) == STATUS_SUCCESS,
		      "ProcessDefaultCpuSets(0x42) accepts valid online CPU mask");
		got = 0;
		CHECK(svc_call(s_q_proc, CURRENT_PROCESS, 0x42, (uintptr_t)&got, 8, (uintptr_t)&ret_len, 0) ==
		      STATUS_SUCCESS && got == 1ULL, "ProcessDefaultCpuSets(0x42) round-trips mask=1");
		CHECK(svc_call(s_set_proc, CURRENT_PROCESS, 0x42, (uintptr_t)&bad_mask, 8, 0, 0) ==
		      (int32_t)0xC00001AF, "ProcessDefaultCpuSets(0x42) rejects offline CPU bit");
		CHECK(svc_call(s_set_proc, CURRENT_PROCESS, 0x42, (uintptr_t)two_masks, 16, 0, 0) ==
		      (int32_t)0xC00001AF, "ProcessDefaultCpuSets(0x42) rejects >1 group mask");
		CHECK(svc_call(s_set_proc, CURRENT_PROCESS, 0x42, 0, 0, 0, 0) == STATUS_SUCCESS,
		      "ProcessDefaultCpuSets(0x42) len=0 clears mask");
		CHECK(svc_call(s_q_proc, CURRENT_PROCESS, 0x42, (uintptr_t)&got, 8, (uintptr_t)&ret_len, 0) ==
		      STATUS_SUCCESS && got == 0ULL, "ProcessDefaultCpuSets(0x42) cleared to 0");

		/* ProcessAllowedCpuSets(0x43): unprivileged denied, privileged succeeds */
		CHECK(svc_call(s_set_proc, CURRENT_PROCESS, 0x43, (uintptr_t)&mask, 4, 0, 0) ==
		      STATUS_INFO_LENGTH_MISMATCH, "ProcessAllowedCpuSets(0x43) checks length before privilege");
		CHECK(svc_call(s_set_proc, CURRENT_PROCESS, 0x43, (uintptr_t)&mask, 8, 0, 0) ==
		      STATUS_ACCESS_DENIED, "ProcessAllowedCpuSets(0x43) denies unprivileged caller");
		CHECK(svc_call(s_adj_priv, (uint64_t)-4LL, 0, (uintptr_t)&tp, sizeof(tp), 0, 0) == STATUS_SUCCESS,
		      "enable SeIncreaseBasePriorityPrivilege for AllowedCpuSets test");
		CHECK(svc_call(s_set_proc, CURRENT_PROCESS, 0x43, (uintptr_t)&mask, 8, 0, 0) == STATUS_SUCCESS,
		      "ProcessAllowedCpuSets(0x43) succeeds with privilege");
		got = 0;
		CHECK(svc_call(s_q_proc, CURRENT_PROCESS, 0x43, (uintptr_t)&got, 8, (uintptr_t)&ret_len, 0) ==
		      STATUS_SUCCESS && got == 1ULL, "ProcessAllowedCpuSets(0x43) round-trips mask=1");
		CHECK(svc_call(s_set_proc, CURRENT_PROCESS, 0x43, 0, 0, 0, 0) == STATUS_SUCCESS,
		      "ProcessAllowedCpuSets(0x43) len=0 clears mask");
		tp.attrs = 0U;
		(void)svc_call(s_adj_priv, (uint64_t)-4LL, 0, (uintptr_t)&tp, sizeof(tp), 0, 0);

		/* ProcessHandleTracing(0x20): 0/4/8 accepted, 2 rejected */
		CHECK(svc_call(s_set_proc, CURRENT_PROCESS, 0x20, (uintptr_t)ht_flags, 2, 0, 0) ==
		      STATUS_INFO_LENGTH_MISMATCH, "ProcessHandleTracing(0x20) rejects 2-byte buffer");
		CHECK(svc_call(s_set_proc, CURRENT_PROCESS, 0x20, (uintptr_t)ht_flags, 4, 0, 0) == STATUS_SUCCESS &&
		      svc_call(s_set_proc, CURRENT_PROCESS, 0x20, (uintptr_t)ht_flags, 8, 0, 0) == STATUS_SUCCESS &&
		      svc_call(s_set_proc, CURRENT_PROCESS, 0x20, 0, 0, 0, 0) == STATUS_SUCCESS,
		      "ProcessHandleTracing(0x20) accepts 4, 8, and 0 bytes");

		/* ProcessDeviceMap(0x17) & ProcessLUIDDeviceMapsEnabled(0x1c) */
		{
			uint8_t dmap[36];
			uint32_t luid_en = 0;

			memset(dmap, 0, sizeof(dmap));
			CHECK(svc_call(s_q_proc, CURRENT_PROCESS, 0x17, (uintptr_t)dmap, 32, (uintptr_t)&ret_len, 0) ==
			      STATUS_INFO_LENGTH_MISMATCH, "ProcessDeviceMap(0x17) rejects 32-byte buffer");
			CHECK(svc_call(s_q_proc, CURRENT_PROCESS, 0x17, (uintptr_t)dmap, sizeof(dmap), (uintptr_t)&ret_len, 0) ==
			      STATUS_SUCCESS && ret_len == 36 && (*(uint32_t *)dmap & 0x4U) != 0 && dmap[4 + 2] == 3,
			      "ProcessDeviceMap(0x17) reports C: DRIVE_FIXED");
			CHECK(svc_call(s_q_proc, CURRENT_PROCESS, 0x1c, (uintptr_t)&luid_en, sizeof(luid_en), (uintptr_t)&ret_len, 0) ==
			      STATUS_SUCCESS && ret_len == 4 && luid_en == 1U,
			      "ProcessLUIDDeviceMapsEnabled(0x1c) returns 1");
		}

		/* ProcessFaultInformation(0x3f), ProcessPowerThrottlingState(0x4d),
		 * ProcessLeapSecondInformation(0x52), ProcessEnclaveInformation(0x56)
		 */
		{
			uint32_t fi[2] = { 1U, 0x42U };
			uint32_t pt[3] = { 1U, 0x05U, 0x05U };
			uint32_t pt_bad[3] = { 2U, 0U, 0U };
			uint32_t pt_out[3] = { 0, 0, 0 };
			uint32_t ls[2] = { 0U, 0U };
			uint32_t ls_bad[2] = { 0U, 1U };
			uint32_t ls_out[2] = { 99U, 99U };

			CHECK(svc_call(s_set_proc, CURRENT_PROCESS, 0x3f, (uintptr_t)fi, sizeof(fi), 0, 0) == STATUS_SUCCESS &&
			      svc_call(s_q_proc, CURRENT_PROCESS, 0x3f, (uintptr_t)fi, sizeof(fi), (uintptr_t)&ret_len, 0) == (int32_t)0xC0000003,
			      "ProcessFaultInformation(0x3f) set succeeds and query returns INVALID_INFO_CLASS");
			CHECK(svc_call(s_set_proc, CURRENT_PROCESS, 0x4d, (uintptr_t)pt_bad, sizeof(pt_bad), 0, 0) == STATUS_INVALID_PARAMETER,
			      "ProcessPowerThrottlingState(0x4d) rejects version != 1");
			pt_bad[0] = 1U; pt_bad[1] = 0x01U; pt_bad[2] = 0x04U;
			CHECK(svc_call(s_set_proc, CURRENT_PROCESS, 0x4d, (uintptr_t)pt_bad, sizeof(pt_bad), 0, 0) == STATUS_INVALID_PARAMETER,
			      "ProcessPowerThrottlingState(0x4d) rejects StateMask outside ControlMask");
			CHECK(svc_call(s_set_proc, CURRENT_PROCESS, 0x4d, (uintptr_t)pt, sizeof(pt), 0, 0) == STATUS_SUCCESS &&
			      svc_call(s_q_proc, CURRENT_PROCESS, 0x4d, (uintptr_t)pt_out, sizeof(pt_out), (uintptr_t)&ret_len, 0) == STATUS_SUCCESS &&
			      ret_len == 12 && pt_out[0] == 1U && pt_out[1] == 0x05U && pt_out[2] == 0x05U,
			      "ProcessPowerThrottlingState(0x4d) round-trips");
			CHECK(svc_call(s_set_proc, CURRENT_PROCESS, 0x52, (uintptr_t)ls_bad, sizeof(ls_bad), 0, 0) == STATUS_INVALID_PARAMETER &&
			      svc_call(s_set_proc, CURRENT_PROCESS, 0x52, (uintptr_t)ls, sizeof(ls), 0, 0) == STATUS_SUCCESS &&
			      svc_call(s_q_proc, CURRENT_PROCESS, 0x52, (uintptr_t)ls_out, sizeof(ls_out), (uintptr_t)&ret_len, 0) == STATUS_SUCCESS &&
			      ret_len == 8 && ls_out[0] == 0U && ls_out[1] == 0U,
			      "ProcessLeapSecondInformation(0x52) validates and round-trips");
			CHECK(svc_call(s_q_proc, CURRENT_PROCESS, 0x56, (uintptr_t)ls_out, sizeof(ls_out), (uintptr_t)&ret_len, 0) == (int32_t)0xC0000003,
			      "ProcessEnclaveInformation(0x56) returns STATUS_INVALID_INFO_CLASS");
		}
	}

	/* 7. NtRegisterThreadTerminatePort (0x017c) */
	{
		int32_t s_reg_tp = svc_lookup("NtRegisterThreadTerminatePort");
		int32_t s_alpc_create = svc_lookup("NtAlpcCreatePort");
		int32_t s_create_ev = svc_lookup("NtCreateEvent");
		uint64_t ev_h = 0, port_h = 0;

		CHECK(s_reg_tp >= 0 && s_alpc_create >= 0 && s_create_ev >= 0,
		      "lookup NtRegisterThreadTerminatePort, NtAlpcCreatePort, NtCreateEvent");
		if (s_reg_tp >= 0) {
			CHECK(svc_call(s_reg_tp, 0, 0, 0, 0, 0, 0) == (int32_t)0xC0000008,
			      "NtRegisterThreadTerminatePort(NULL) -> STATUS_INVALID_HANDLE");
			CHECK(svc_call(s_reg_tp, 0xdeadULL, 0, 0, 0, 0, 0) == (int32_t)0xC0000008,
			      "NtRegisterThreadTerminatePort(0xdead) -> STATUS_INVALID_HANDLE");

			if (s_create_ev >= 0 &&
			    svc_call(s_create_ev, (uintptr_t)&ev_h, 0x1F0003U, 0, 1, 0, 0) == STATUS_SUCCESS &&
			    ev_h != 0) {
				CHECK(svc_call(s_reg_tp, ev_h, 0, 0, 0, 0, 0) == (int32_t)0xC0000024,
				      "NtRegisterThreadTerminatePort(Event) -> STATUS_OBJECT_TYPE_MISMATCH");
				close_handle(ev_h);
			}

			if (s_alpc_create >= 0 &&
			    svc_call(s_alpc_create, (uintptr_t)&port_h, 0, 0, 0, 0, 0) == STATUS_SUCCESS &&
			    port_h != 0) {
				CHECK(svc_call(s_reg_tp, port_h, 0, 0, 0, 0, 0) == STATUS_SUCCESS,
				      "NtRegisterThreadTerminatePort(ALPC port) succeeds (1st)");
				CHECK(svc_call(s_reg_tp, port_h, 0, 0, 0, 0, 0) == STATUS_SUCCESS,
				      "NtRegisterThreadTerminatePort(ALPC port) succeeds (2nd)");
				close_handle(port_h);
			}
		}
	}

	/* 8. ThreadStateChange & ProcessStateChange (Windows 11, when wired) */
	{
		int32_t s_ctsc = svc_lookup("NtCreateThreadStateChange");
		int32_t s_cts = svc_lookup("NtChangeThreadState");
		int32_t s_cpsc = svc_lookup("NtCreateProcessStateChange");
		int32_t s_cps = svc_lookup("NtChangeProcessState");

		if (s_ctsc >= 0 && s_cts >= 0 && s_cpsc >= 0 && s_cps >= 0) {
			uint64_t tsc = 0, psc = 0;
			uint8_t tbuf[256];
			uint32_t tlen = 0;

			CHECK(svc_call(s_ctsc, (uintptr_t)&tsc, 0x001F0003U, 0, CURRENT_THREAD, 1, 0) ==
			      STATUS_INVALID_PARAMETER,
			      "NtCreateThreadStateChange rejects non-zero Flags");
			CHECK(svc_call(s_ctsc, (uintptr_t)&tsc, 0x001F0003U, 0, 0xdeadULL, 0, 0) ==
			      (int32_t)0xC0000008,
			      "NtCreateThreadStateChange rejects invalid ThreadHandle");
			CHECK(svc_call(s_ctsc, (uintptr_t)&tsc, 0x001F0003U, 0, CURRENT_THREAD, 0, 0) ==
			      STATUS_SUCCESS && tsc != 0,
			      "NtCreateThreadStateChange(CURRENT_THREAD) succeeds");
			if (tsc) {
				memset(tbuf, 0, sizeof(tbuf));
				CHECK(svc_call(s_q_obj, tsc, 2, (uintptr_t)tbuf, sizeof(tbuf),
					       (uintptr_t)&tlen, 0) == STATUS_SUCCESS &&
				      ustr_equals_ascii((const struct ustr *)tbuf, "ThreadStateChange"),
				      "NtQueryObject(ThreadStateChange) == ThreadStateChange");
				CHECK(svc_call(s_cts, tsc, CURRENT_THREAD, 0, 0, 0, 1) ==
				      STATUS_INVALID_PARAMETER,
				      "NtChangeThreadState rejects non-zero Flags");
				CHECK(svc_call(s_cts, tsc, CURRENT_THREAD, 2, 0, 0, 0) ==
				      STATUS_INVALID_CLASS,
				      "NtChangeThreadState rejects Action >= 2 with STATUS_INVALID_INFO_CLASS");
				CHECK(svc_call(s_cts, tsc, CURRENT_THREAD, 0, 0, 0, 0) == STATUS_SUCCESS &&
				      svc_call(s_cts, tsc, CURRENT_THREAD, 0, 0, 0, 0) == STATUS_SUCCESS &&
				      svc_call(s_cts, tsc, CURRENT_THREAD, 1, 0, 0, 0) == STATUS_SUCCESS &&
				      svc_call(s_cts, tsc, CURRENT_THREAD, 1, 0, 0, 0) == STATUS_SUCCESS,
				      "NtChangeThreadState Suspend/Resume are idempotent");
				close_handle(tsc);
			}

			CHECK(svc_call(s_cpsc, (uintptr_t)&psc, 0x001F0003U, 0, CURRENT_PROCESS, 1, 0) ==
			      STATUS_INVALID_PARAMETER,
			      "NtCreateProcessStateChange rejects non-zero Flags");
			CHECK(svc_call(s_cpsc, (uintptr_t)&psc, 0x001F0003U, 0, CURRENT_PROCESS, 0, 0) ==
			      STATUS_SUCCESS && psc != 0,
			      "NtCreateProcessStateChange(CURRENT_PROCESS) succeeds");
			if (psc) {
				memset(tbuf, 0, sizeof(tbuf));
				CHECK(svc_call(s_q_obj, psc, 2, (uintptr_t)tbuf, sizeof(tbuf),
					       (uintptr_t)&tlen, 0) == STATUS_SUCCESS &&
				      ustr_equals_ascii((const struct ustr *)tbuf, "ProcessStateChange"),
				      "NtQueryObject(ProcessStateChange) == ProcessStateChange");
				CHECK(svc_call(s_cps, psc, CURRENT_PROCESS, 2, 0, 0, 0) ==
				      STATUS_INVALID_CLASS,
				      "NtChangeProcessState rejects Action >= 2 with STATUS_INVALID_INFO_CLASS");
				CHECK(svc_call(s_cps, psc, CURRENT_PROCESS, 0, 0, 0, 0) == STATUS_SUCCESS &&
				      svc_call(s_cps, psc, CURRENT_PROCESS, 1, 0, 0, 0) == STATUS_SUCCESS,
				      "NtChangeProcessState Suspend/Resume succeed");
				close_handle(psc);
			}
		}
	}

	close(g_fd);
	printf("ps_services: %d passed, %d failed\n", g_pass, g_fail);
	return g_fail ? 1 : 0;
}
