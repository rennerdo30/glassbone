// SPDX-License-Identifier: GPL-2.0-only
/*
 * Exercises the Stage K6a WNF subsystem of glassbone.ko:
 *   - NtCreateWnfStateName / NtDeleteWnfStateName
 *   - NtUpdateWnfStateData / NtQueryWnfStateData (with ChangeStamp & CAS check)
 *   - Cross-process WNF visibility (forked child publishes, parent queries)
 *   - NtDeleteWnfStateData (clears payload & stamp without notifying)
 *   - NtQueryWnfStateNameInformation (Exist, SubscribersPresent, Quiescent)
 *   - NtSetWnfProcessNotificationEvent + NtSubscribeWnfStateChange +
 *     NtGetCompleteWnfStateSubscription + NtUnsubscribeWnfStateChange
 *
 * Build: cc -O2 -Wall -Wextra -I../../include -o wnf_services wnf_services.c
 */
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <unistd.h>

#include <linux/types.h>
#include "glassbone_uapi.h"

#define STATUS_SUCCESS          0
#define STATUS_WAIT_0           0
#define STATUS_TIMEOUT          ((int32_t)0x00000102)
#define STATUS_NO_MORE_ENTRIES  ((int32_t)0x8000001A)
#define STATUS_UNSUCCESSFUL     ((int32_t)0xC0000001)
#define STATUS_BUFFER_TOO_SMALL ((int32_t)0xC0000023)

struct wnf_delivery_desc {
	uint64_t subscription_id;
	uint64_t state_name;
	uint32_t change_stamp;
	uint32_t state_data_size;
	uint32_t event_mask;
	uint8_t  type_id[16];
	uint32_t state_data_offset;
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

static int32_t svc_call7(int32_t id, uint64_t a0, uint64_t a1, uint64_t a2,
			 uint64_t a3, uint64_t a4, uint64_t a5, uint64_t a6)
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
	req.args[6] = a6;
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

int main(void)
{
	int32_t s_create, s_del_name, s_query, s_update, s_del_data, s_info;
	int32_t s_sub, s_unsub, s_set_ev, s_get_sub;
	int32_t s_ev_create, s_wait1, s_ev_reset;

	g_fd = open("/dev/glassbone", O_RDWR);
	if (g_fd < 0) {
		perror("open /dev/glassbone");
		return 1;
	}

	s_create    = svc_lookup("NtCreateWnfStateName");
	s_del_name  = svc_lookup("NtDeleteWnfStateName");
	s_query     = svc_lookup("NtQueryWnfStateData");
	s_update    = svc_lookup("NtUpdateWnfStateData");
	s_del_data  = svc_lookup("NtDeleteWnfStateData");
	s_info      = svc_lookup("NtQueryWnfStateNameInformation");
	s_sub       = svc_lookup("NtSubscribeWnfStateChange");
	s_unsub     = svc_lookup("NtUnsubscribeWnfStateChange");
	s_set_ev    = svc_lookup("NtSetWnfProcessNotificationEvent");
	s_get_sub   = svc_lookup("NtGetCompleteWnfStateSubscription");
	s_ev_create = svc_lookup("NtCreateEvent");
	s_wait1     = svc_lookup("NtWaitForSingleObject");
	s_ev_reset  = svc_lookup("NtResetEvent");

	CHECK(s_create >= 0 && s_query >= 0 && s_update >= 0 && s_del_data >= 0,
	      "lookup core WNF services");
	CHECK(s_sub >= 0 && s_unsub >= 0 && s_set_ev >= 0 && s_get_sub >= 0 && s_info >= 0,
	      "lookup WNF subscription/info services");

	/* 1. Create system-scoped volatile state name + update/query/CAS/delete */
	uint64_t wnf_name = 0;
	int32_t st;

	st = svc_call7(s_create, (uint64_t)(uintptr_t)&wnf_name, 2 /* Volatile */,
		       0 /* System */, 0, 0, 4096, 0);
	CHECK(st == STATUS_SUCCESS && wnf_name != 0, "NtCreateWnfStateName");

	uint32_t exists = 0, has_subs = 99;
	st = svc_call7(s_info, (uint64_t)(uintptr_t)&wnf_name, 0, 0,
		       (uint64_t)(uintptr_t)&exists, sizeof(exists), 0, 0);
	CHECK(st == STATUS_SUCCESS && exists == 1, "WnfInfoStateNameExist == 1");
	st = svc_call7(s_info, (uint64_t)(uintptr_t)&wnf_name, 1, 0,
		       (uint64_t)(uintptr_t)&has_subs, sizeof(has_subs), 0, 0);
	CHECK(st == STATUS_SUCCESS && has_subs == 0, "WnfInfoSubscribersPresent == 0");

	/* Empty query returns stamp 0, size 0 */
	uint32_t stamp = 99, sz = 64;
	uint8_t buf[64];
	st = svc_call7(s_query, (uint64_t)(uintptr_t)&wnf_name, 0, 0,
		       (uint64_t)(uintptr_t)&stamp, (uint64_t)(uintptr_t)buf,
		       (uint64_t)(uintptr_t)&sz, 0);
	CHECK(st == STATUS_SUCCESS && stamp == 0 && sz == 0, "initial empty WNF query");

	/* Update payload + query short buffer -> BUFFER_TOO_SMALL + full read */
	const char msg1[] = "hello-wnf-k6a";
	st = svc_call7(s_update, (uint64_t)(uintptr_t)&wnf_name, (uint64_t)(uintptr_t)msg1,
		       sizeof(msg1), 0, 0, 0, 0);
	CHECK(st == STATUS_SUCCESS, "NtUpdateWnfStateData #1");

	sz = 4;
	st = svc_call7(s_query, (uint64_t)(uintptr_t)&wnf_name, 0, 0,
		       (uint64_t)(uintptr_t)&stamp, (uint64_t)(uintptr_t)buf,
		       (uint64_t)(uintptr_t)&sz, 0);
	CHECK(st == STATUS_BUFFER_TOO_SMALL && stamp == 1 && sz == sizeof(msg1),
	      "short buffer returns BUFFER_TOO_SMALL and required size");

	sz = sizeof(buf);
	memset(buf, 0, sizeof(buf));
	st = svc_call7(s_query, (uint64_t)(uintptr_t)&wnf_name, 0, 0,
		       (uint64_t)(uintptr_t)&stamp, (uint64_t)(uintptr_t)buf,
		       (uint64_t)(uintptr_t)&sz, 0);
	CHECK(st == STATUS_SUCCESS && stamp == 1 && sz == sizeof(msg1) &&
	      memcmp(buf, msg1, sizeof(msg1)) == 0, "WNF payload round-trip");

	/* CAS mismatch rejected, CAS match succeeds */
	const char msg2[] = "cas-updated";
	st = svc_call7(s_update, (uint64_t)(uintptr_t)&wnf_name, (uint64_t)(uintptr_t)msg2,
		       sizeof(msg2), 0, 0, 999, 1);
	CHECK(st == STATUS_UNSUCCESSFUL, "CheckStamp mismatch rejected");
	st = svc_call7(s_update, (uint64_t)(uintptr_t)&wnf_name, (uint64_t)(uintptr_t)msg2,
		       sizeof(msg2), 0, 0, 1, 1);
	CHECK(st == STATUS_SUCCESS, "CheckStamp match succeeds");

	/* 2. Notification event + subscription + cross-process publish! */
	uint64_t ev_h = 0, sub_id = 0;
	st = svc_call7(s_ev_create, (uint64_t)(uintptr_t)&ev_h, 0x001F0003U, 0,
		       0 /* NotificationEvent */, 0 /* initial=unsignaled */, 0, 0);
	CHECK(st == STATUS_SUCCESS && ev_h != 0, "create WNF notification event");

	st = svc_call7(s_set_ev, ev_h, 0, 0, 0, 0, 0, 0);
	CHECK(st == STATUS_SUCCESS, "NtSetWnfProcessNotificationEvent");

	/* Subscribe at current stamp (2) -> not yet dirty */
	st = svc_call7(s_sub, (uint64_t)(uintptr_t)&wnf_name, 2, 1,
		       (uint64_t)(uintptr_t)&sub_id, 0, 0, 0);
	CHECK(st == STATUS_SUCCESS && sub_id != 0, "NtSubscribeWnfStateChange");

	st = svc_call7(s_info, (uint64_t)(uintptr_t)&wnf_name, 1, 0,
		       (uint64_t)(uintptr_t)&has_subs, sizeof(has_subs), 0, 0);
	CHECK(st == STATUS_SUCCESS && has_subs == 1, "WnfInfoSubscribersPresent == 1");

	int64_t zero_to = 0;
	st = svc_call7(s_wait1, ev_h, 0, (uint64_t)(uintptr_t)&zero_to, 0, 0, 0, 0);
	CHECK(st == STATUS_TIMEOUT, "notification event initially unsignaled");

	/* Fork child that publishes a new payload to the SAME system WNF state! */
	pid_t cpid = fork();
	if (cpid == 0) {
		const char cmsg[] = "from-child-proc";
		int cfd = open("/dev/glassbone", O_RDWR);
		if (cfd >= 0) {
			g_fd = cfd;
			svc_call7(s_update, (uint64_t)(uintptr_t)&wnf_name,
				  (uint64_t)(uintptr_t)cmsg, sizeof(cmsg), 0, 0, 0, 0);
			close(cfd);
		}
		_exit(0);
	}
	int wst = 0;
	waitpid(cpid, &wst, 0);

	/* Parent's notification event must now be signaled! */
	int64_t wait_to = -20000000LL;
	st = svc_call7(s_wait1, ev_h, 0, (uint64_t)(uintptr_t)&wait_to, 0, 0, 0, 0);
	CHECK(st == STATUS_WAIT_0, "cross-process WNF update signals subscriber event");

	_Alignas(8) uint8_t desc_buf[0x1030];
	struct wnf_delivery_desc *desc = (struct wnf_delivery_desc *)desc_buf;
	memset(desc_buf, 0, sizeof(desc_buf));
	st = svc_call7(s_get_sub, 0, 0, 0, 0, (uintptr_t)desc_buf, sizeof(desc_buf) - 1, 0);
	CHECK(st == STATUS_BUFFER_TOO_SMALL, "WNF rejects a short descriptor without consuming it");
	st = svc_call7(s_get_sub, 0, 0, 0, 0, (uint64_t)(uintptr_t)desc_buf, sizeof(desc_buf), 0);
	CHECK(st == STATUS_SUCCESS && desc->subscription_id == sub_id &&
	      desc->state_name == wnf_name && desc->change_stamp == 3 &&
	      desc->state_data_offset == sizeof(*desc) &&
	      desc->state_data_size == sizeof("from-child-proc") &&
	      !memcmp(desc_buf + desc->state_data_offset, "from-child-proc", sizeof("from-child-proc")),
	      "NtGetCompleteWnfStateSubscription delivers stamp 3 + inline payload");

	st = svc_call7(s_get_sub, (uintptr_t)&wnf_name, (uintptr_t)&sub_id, 1, 0xc000022dU,
		       (uintptr_t)desc_buf, sizeof(desc_buf), 0);
	CHECK(st == STATUS_SUCCESS && desc->subscription_id == sub_id && desc->change_stamp == 3,
	      "STATUS_RETRY requeues the same subscription");
	st = svc_call7(s_get_sub, (uintptr_t)&wnf_name, (uintptr_t)&sub_id, 1, 0, 0, 0, 0);
	CHECK(st == STATUS_SUCCESS, "WNF acknowledges without retrieving another descriptor");
	st = svc_call7(s_get_sub, 0, 0, 0, 0, (uint64_t)(uintptr_t)desc_buf, sizeof(desc_buf), 0);
	CHECK(st == STATUS_NO_MORE_ENTRIES, "no further delivery after acknowledgement");

	sz = sizeof(buf);
	memset(buf, 0, sizeof(buf));
	st = svc_call7(s_query, (uint64_t)(uintptr_t)&wnf_name, 0, 0,
		       (uint64_t)(uintptr_t)&stamp, (uint64_t)(uintptr_t)buf,
		       (uint64_t)(uintptr_t)&sz, 0);
	CHECK(st == STATUS_SUCCESS && stamp == 3 && strcmp((char *)buf, "from-child-proc") == 0,
	      "parent reads child-published WNF data");

	/* Delete data resets stamp=0 without signaling event */
	svc_call7(s_ev_reset, ev_h, 0, 0, 0, 0, 0, 0);
	st = svc_call7(s_del_data, (uint64_t)(uintptr_t)&wnf_name, 0, 0, 0, 0, 0, 0);
	CHECK(st == STATUS_SUCCESS, "NtDeleteWnfStateData");
	st = svc_call7(s_wait1, ev_h, 0, (uint64_t)(uintptr_t)&zero_to, 0, 0, 0, 0);
	CHECK(st == STATUS_TIMEOUT, "NtDeleteWnfStateData does not signal subscribers");
	sz = sizeof(buf);
	st = svc_call7(s_query, (uint64_t)(uintptr_t)&wnf_name, 0, 0,
		       (uint64_t)(uintptr_t)&stamp, (uint64_t)(uintptr_t)buf,
		       (uint64_t)(uintptr_t)&sz, 0);
	CHECK(st == STATUS_SUCCESS && stamp == 0 && sz == 0, "data cleared after DeleteWnfStateData");

	/* Unsubscribe + delete name */
	st = svc_call7(s_unsub, (uint64_t)(uintptr_t)&wnf_name, 0, 0, 0, 0, 0, 0);
	CHECK(st == STATUS_SUCCESS, "NtUnsubscribeWnfStateChange");
	st = svc_call7(s_del_name, (uint64_t)(uintptr_t)&wnf_name, 0, 0, 0, 0, 0, 0);
	CHECK(st == STATUS_SUCCESS, "NtDeleteWnfStateName");
	st = svc_call7(s_set_ev, 0, 0, 0, 0, 0, 0, 0);
	CHECK(st == STATUS_SUCCESS, "clear WNF notification event");
	close_handle(ev_h);

	close(g_fd);
	printf("wnf_services: %d passed, %d failed\n", g_pass, g_fail);
	return g_fail ? 1 : 0;
}
