// SPDX-License-Identifier: GPL-2.0-only
/*
 * Exercises Ring-0 NtPowerInformation of glassbone.ko and its integration
 * with kernel WNF subscriptions (PowerSettingNotificationName 0x3a,
 * PowerSettingValue 0x3b, level 0x42, SystemPowerCapabilities 4,
 * SystemBatteryState 5, ProcessorInformation 11).
 *
 * Build: cc -O2 -Wall -Wextra -I../../include -o power_services power_services.c
 */
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <unistd.h>

#include <linux/types.h>
#include "glassbone_uapi.h"

#define STATUS_SUCCESS            0
#define STATUS_INVALID_PARAMETER  ((int32_t)0xC000000D)
#define STATUS_PRIVILEGE_NOT_HELD ((int32_t)0xC0000061)
#define STATUS_BUFFER_TOO_SMALL   ((int32_t)0xC0000023)
#define STATUS_NO_MORE_ENTRIES    ((int32_t)0x8000001A)

#define POWER_CAPABILITIES              4U
#define POWER_BATTERY_STATE             5U
#define POWER_PROCESSOR_INFO            11U
#define POWER_EXECUTION_STATE           16U
#define POWER_SETTING_NOTIFICATION_NAME 0x3aU
#define POWER_SETTING_VALUE             0x3bU
#define POWER_LEVEL_66                  0x42U

#define PTR(p) ((uint64_t)(uintptr_t)(p))

struct wnf_delivery_desc {
	uint64_t subscription_id;
	uint64_t state_name;
	uint32_t change_stamp;
	uint32_t state_data_size;
	uint32_t event_mask;
	uint8_t  type_id[16];
	uint32_t state_data_offset;
};

static int g_fd, g_pass, g_fail;

static void check(int ok, const char *what)
{
	if (ok) {
		g_pass++;
		printf("PASS %s\n", what);
	} else {
		g_fail++;
		printf("FAIL %s\n", what);
	}
}

static int svc_lookup(const char *name)
{
	struct gb_service_lookup lk;

	memset(&lk, 0, sizeof(lk));
	strncpy(lk.name, name, sizeof(lk.name) - 1);
	if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_LOOKUP, &lk) < 0)
		return -1;
	return lk.service;
}

static int32_t svc_call(int id, uint64_t a0, uint64_t a1, uint64_t a2,
			uint64_t a3, uint64_t a4, uint64_t a5)
{
	struct gb_service_call call;

	memset(&call, 0, sizeof(call));
	call.service = (uint32_t)id;
	call.args[0] = a0;
	call.args[1] = a1;
	call.args[2] = a2;
	call.args[3] = a3;
	call.args[4] = a4;
	call.args[5] = a5;
	if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_CALL, &call) < 0)
		return -2;
	return call.nt_status;
}

int main(void)
{
	int s_power, s_wnf_q, s_wnf_sub, s_wnf_unsub, s_wnf_comp;

	static const uint8_t guid_console_display[16] = {
		0x56, 0x95, 0xe6, 0x6f, 0x4a, 0x70, 0xa0, 0x47,
		0x8f, 0x24, 0xc2, 0x8d, 0x93, 0x6f, 0xda, 0x47,
	};
	static const uint8_t guid_acdc[16] = {
		0x59, 0x9a, 0x3e, 0x5d, 0xd5, 0xe9, 0x00, 0x4b,
		0xa6, 0xbd, 0xff, 0x34, 0xff, 0x51, 0x65, 0x48,
	};
	static const uint8_t guid_session_display[16] = {
		0x0e, 0xc2, 0x84, 0x2b, 0x23, 0xad, 0xdf, 0x4d,
		0x93, 0xdb, 0x05, 0xff, 0xbd, 0x7e, 0xfc, 0xa5,
	};
	static const uint8_t guid_session_presence[16] = {
		0x48, 0x45, 0x0f, 0x3c, 0x3f, 0xc0, 0x4d, 0x4c,
		0xb9, 0xf2, 0x23, 0x7e, 0xde, 0x68, 0x63, 0x76,
	};

	g_fd = open("/dev/glassbone", O_RDWR);
	if (g_fd < 0) {
		perror("open /dev/glassbone");
		return 1;
	}

	s_power     = svc_lookup("NtPowerInformation");
	s_wnf_q     = svc_lookup("NtQueryWnfStateData");
	s_wnf_sub   = svc_lookup("NtSubscribeWnfStateChange");
	s_wnf_unsub = svc_lookup("NtUnsubscribeWnfStateChange");
	s_wnf_comp  = svc_lookup("NtGetCompleteWnfStateSubscription");
	check(s_power >= 0 && s_wnf_q >= 0 && s_wnf_sub >= 0 &&
	      s_wnf_unsub >= 0 && s_wnf_comp >= 0,
	      "lookup NtPowerInformation and WNF services");

	/* 1. SystemPowerCapabilities (4) */
	{
		uint8_t cap[76];
		uint32_t dummy = 0;

		check(svc_call(s_power, POWER_CAPABILITIES, PTR(&dummy), 4,
			       PTR(cap), sizeof(cap), 0) == STATUS_PRIVILEGE_NOT_HELD,
		      "SystemPowerCapabilities with input needs a right");
		check(svc_call(s_power, POWER_CAPABILITIES, 0, 0,
			       PTR(cap), 32, 0) == STATUS_BUFFER_TOO_SMALL,
		      "SystemPowerCapabilities rejects short output buffer");
		memset(cap, 0, sizeof(cap));
		check(svc_call(s_power, POWER_CAPABILITIES, 0, 0,
			       PTR(cap), sizeof(cap), 0) == STATUS_SUCCESS &&
		      cap[0] == 1 && !cap[3] && !cap[4] && !cap[5] && !cap[6] && cap[7] == 1,
		      "SystemPowerCapabilities: can be switched off, does not sleep");
	}

	/* Never with a valid action: that would end everything, this test as well */
	check(svc_call(svc_lookup("NtShutdownSystem"), 99, 0, 0, 0, 0, 0) < 0, "NtShutdownSystem refuses an unknown action");

	/* 2. SystemBatteryState (5) & ProcessorInformation (11) & level 0x42 (66) */
	{
		uint8_t bat[32];
		uint32_t ppi[6 * 1024];
		uint64_t l66 = 0xDEADBEEFULL;

		check(svc_call(s_power, POWER_BATTERY_STATE, 0, 0,
			       PTR(bat), 16, 0) == STATUS_BUFFER_TOO_SMALL,
		      "SystemBatteryState rejects short output buffer");
		check(svc_call(s_power, POWER_BATTERY_STATE, 0, 0,
			       PTR(bat), sizeof(bat), 0) == STATUS_SUCCESS && (bat[0] == 1 || bat[1] == 1),
		      "SystemBatteryState reports mains or a battery");

		check(svc_call(s_power, POWER_PROCESSOR_INFO, 0, 0,
			       PTR(ppi), 12, 0) == STATUS_BUFFER_TOO_SMALL,
		      "ProcessorInformation rejects < 24-byte output");
		memset(ppi, 0, sizeof(ppi));
		check(svc_call(s_power, POWER_PROCESSOR_INFO, 0, 0,
			       PTR(ppi), sizeof(ppi), 0) == STATUS_SUCCESS &&
		      ppi[0] == 0 && ppi[1] >= ppi[2] && ppi[2] > 0 && ppi[3] <= ppi[1] &&
		      (sysconf(_SC_NPROCESSORS_ONLN) < 2 || (ppi[6] == 1 && ppi[7] >= ppi[8] && ppi[8] > 0)),
		      "ProcessorInformation tells the speed of each processor");

		{
			uint8_t b = 0xAA;

			check(svc_call(s_power, POWER_LEVEL_66, PTR(&l66), 4,
				       PTR(&l66), sizeof(l66), 0) == STATUS_INVALID_PARAMETER,
			      "level 0x42 rejects non-zero input length");
			check(svc_call(s_power, POWER_LEVEL_66, 0, 0,
				       PTR(&b), 0, 0) == STATUS_INVALID_PARAMETER,
			      "level 0x42 rejects zero-byte output");
			check(svc_call(s_power, POWER_LEVEL_66, 0, 0,
				       PTR(&b), sizeof(b), 0) == STATUS_SUCCESS && b == 0,
			      "level 0x42 succeeds and zero-fills 1-byte BOOLEAN output");
			check(svc_call(s_power, POWER_LEVEL_66, 0, 0,
				       PTR(&l66), sizeof(l66), 0) == STATUS_SUCCESS && l66 == 0xDEADBE00ULL,
			      "level 0x42 writes one byte");
		}
	}

	/* 3. PowerSettingNotificationName (0x3a) + WNF query/subscribe/deliver + 0x3b */
	{
		uint8_t in20[20];
		uint64_t wnf_null1 = 0, wnf_null2 = 0;
		uint64_t wnf_disp1 = 0, wnf_disp2 = 0, wnf_acdc = 0;
		uint32_t stamp = 0, qsz = 64;
		uint8_t qbuf[64];
		uint64_t sub_id = 0;
		uint8_t dbuf[0x1030] __attribute__((aligned(8)));
		struct wnf_delivery_desc *desc = (struct wnf_delivery_desc *)dbuf;
		uint8_t val40[40];

		check(svc_call(s_power, POWER_SETTING_NOTIFICATION_NAME, 0, 0,
			       PTR(&wnf_null1), 4, 0) == STATUS_BUFFER_TOO_SMALL,
		      "0x3a rejects out_len != 8");
		check(svc_call(s_power, POWER_SETTING_NOTIFICATION_NAME,
			       PTR(guid_console_display), 16,
			       PTR(&wnf_disp1), 8, 0) == STATUS_BUFFER_TOO_SMALL,
		      "0x3a rejects in_len == 16 (requires 0 or 20)");

		check(svc_call(s_power, POWER_SETTING_NOTIFICATION_NAME, 0, 0,
			       PTR(&wnf_null1), 8, 0) == STATUS_SUCCESS && wnf_null1 != 0,
		      "0x3a(in_len=0) returns non-zero WNF state name");
		check(svc_call(s_power, POWER_SETTING_NOTIFICATION_NAME, 0, 0,
			       PTR(&wnf_null2), 8, 0) == STATUS_SUCCESS &&
		      wnf_null2 == wnf_null1,
		      "0x3a(in_len=0) returns stable cached WNF state name");

		memset(in20, 0, sizeof(in20));
		memcpy(in20, guid_console_display, 16);
		check(svc_call(s_power, POWER_SETTING_NOTIFICATION_NAME,
			       PTR(in20), sizeof(in20),
			       PTR(&wnf_disp1), 8, 0) == STATUS_SUCCESS && wnf_disp1 != 0,
		      "0x3a(GUID_CONSOLE_DISPLAY_STATE) returns non-zero WNF state name");
		in20[16] = 1;
		check(svc_call(s_power, POWER_SETTING_NOTIFICATION_NAME,
			       PTR(in20), sizeof(in20),
			       PTR(&wnf_disp2), 8, 0) == STATUS_SUCCESS &&
		      wnf_disp2 == wnf_disp1,
		      "0x3a returns identical WNF name for same GUID regardless of flags");

		memset(in20, 0, sizeof(in20));
		memcpy(in20, guid_acdc, 16);
		check(svc_call(s_power, POWER_SETTING_NOTIFICATION_NAME,
			       PTR(in20), sizeof(in20),
			       PTR(&wnf_acdc), 8, 0) == STATUS_SUCCESS &&
		      wnf_acdc != 0 && wnf_acdc != wnf_disp1,
		      "0x3a returns distinct WNF name for distinct power GUID");

		/* Query WNF state data */
		memset(qbuf, 0, sizeof(qbuf));
		qsz = sizeof(qbuf);
		stamp = 0;
		check(svc_call(s_wnf_q, PTR(&wnf_disp1), 0, 0,
			       PTR(&stamp), PTR(qbuf), PTR(&qsz)) == STATUS_SUCCESS &&
		      stamp == 1 && qsz == 36 && *(uint32_t *)(qbuf + 8) == 1U,
		      "NtQueryWnfStateData returns initial ConsoleDisplayState (DisplayOn=1)");

		/* Subscribe -> deliver -> ack -> unsubscribe */
		check(svc_call(s_wnf_sub, PTR(&wnf_disp1), 0, 1,
			       PTR(&sub_id), 0, 0) == STATUS_SUCCESS && sub_id != 0,
		      "NtSubscribeWnfStateChange succeeds on 0x3a WNF state name");
		memset(dbuf, 0, sizeof(dbuf));
		check(svc_call(s_wnf_comp, 0, 0, 0, 0,
			       PTR(dbuf), sizeof(dbuf)) == STATUS_SUCCESS &&
		      desc->state_name == wnf_disp1 && desc->change_stamp == 1 &&
		      desc->state_data_size == 36 &&
		      desc->state_data_offset == sizeof(*desc) &&
		      memcmp(dbuf + desc->state_data_offset, qbuf, 36) == 0,
		      "NtGetCompleteWnfStateSubscription delivers initial power setting payload");
		{
			uint64_t ack_name = desc->state_name;
			uint64_t ack_sub = desc->subscription_id;

			check(svc_call(s_wnf_comp, PTR(&ack_name), PTR(&ack_sub),
				       1, 0, PTR(dbuf), sizeof(dbuf)) == STATUS_NO_MORE_ENTRIES,
			      "acknowledging initial delivery drains queue cleanly");
		}
		check(svc_call(s_wnf_unsub, PTR(&wnf_disp1), 0, 0, 0, 0, 0) == STATUS_SUCCESS,
		      "NtUnsubscribeWnfStateChange succeeds");

		/* Explorer has several parts that watch the same setting. */
		sub_id = 0;
		memset(dbuf, 0, sizeof(dbuf));
		check(svc_call(s_wnf_sub, PTR(&wnf_disp1), 0, 1, PTR(&sub_id), 0, 0) == STATUS_SUCCESS &&
		      svc_call(s_wnf_comp, 0, 0, 0, 0, PTR(dbuf), sizeof(dbuf)) == STATUS_SUCCESS &&
		      desc->state_name == wnf_disp1 && desc->state_data_size == 36,
		      "who subscribes later gets the value, too");
		{
			uint64_t ack_name = desc->state_name, ack_sub = desc->subscription_id;

			svc_call(s_wnf_comp, PTR(&ack_name), PTR(&ack_sub), 1, 0, PTR(dbuf), sizeof(dbuf));
		}
		svc_call(s_wnf_unsub, PTR(&wnf_disp1), 0, 0, 0, 0, 0);

		/* PowerSettingValue (0x3b) */
		check(svc_call(s_power, POWER_SETTING_VALUE, 0, 0,
			       PTR(val40), sizeof(val40), 0) == STATUS_INVALID_PARAMETER,
		      "0x3b rejects empty input");
		check(svc_call(s_power, POWER_SETTING_VALUE, PTR(in20), 20,
			       PTR(val40), sizeof(val40), 0) == STATUS_BUFFER_TOO_SMALL,
		      "0x3b rejects in_len != 16");
		check(svc_call(s_power, POWER_SETTING_VALUE, PTR(guid_console_display), 16,
			       PTR(val40), 36, 0) == STATUS_BUFFER_TOO_SMALL,
		      "0x3b rejects out_len < 40");
		memset(val40, 0, sizeof(val40));
		check(svc_call(s_power, POWER_SETTING_VALUE, PTR(guid_console_display), 16,
			       PTR(val40), sizeof(val40), 0) == STATUS_SUCCESS &&
		      *(uint32_t *)val40 == 36U &&
		      memcmp(val40 + 4, qbuf, 36) == 0,
		      "0x3b(GUID_CONSOLE_DISPLAY_STATE) matches 0x3a WNF payload");

		memset(val40, 0, sizeof(val40));
		check(svc_call(s_power, POWER_SETTING_VALUE, PTR(guid_session_display), 16,
			       PTR(val40), sizeof(val40), 0) == STATUS_SUCCESS &&
		      *(uint32_t *)val40 == 36U &&
		      *(uint32_t *)(val40 + 12) == 1U,
		      "0x3b(GUID_SESSION_DISPLAY_STATUS) returns PowerMonitorOn (1)");

		memset(val40, 0xFF, sizeof(val40));
		check(svc_call(s_power, POWER_SETTING_VALUE, PTR(guid_session_presence), 16,
			       PTR(val40), sizeof(val40), 0) == STATUS_SUCCESS &&
		      *(uint32_t *)val40 == 36U &&
		      *(uint32_t *)(val40 + 12) == 0U,
		      "0x3b(GUID_SESSION_USER_PRESENCE) returns PowerUserPresent (0)");

		/* Cross-process isolation & process-exit cleanup */
		pid_t cpid = fork();
		if (cpid == 0) {
			uint64_t cwnf = 0, csub = 0;
			int cfd;

			alarm(10);
			close(g_fd);
			cfd = open("/dev/glassbone", O_RDWR);
			if (cfd < 0)
				_exit(10);
			g_fd = cfd;

			memset(in20, 0, sizeof(in20));
			memcpy(in20, guid_console_display, 16);
			if (svc_call(s_power, POWER_SETTING_NOTIFICATION_NAME,
				     PTR(in20), sizeof(in20), PTR(&cwnf), 8, 0) != STATUS_SUCCESS ||
			    cwnf == 0 || cwnf == wnf_disp1)
				_exit(2);
			if (svc_call(s_wnf_sub, PTR(&cwnf), 0, 1,
				     PTR(&csub), 0, 0) != STATUS_SUCCESS || csub == 0)
				_exit(3);
			close(g_fd);
			_exit(0);
		}
		if (cpid > 0) {
			int wst = 0;
			waitpid(cpid, &wst, 0);
			check(WIFEXITED(wst) && WEXITSTATUS(wst) == 0,
			      "child process gets isolated 0x3a WNF name and exits cleanly");
		}
	}

	close(g_fd);
	printf("power_services: %d passed, %d failed\n", g_pass, g_fail);
	return g_fail ? 1 : 0;
}
