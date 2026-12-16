// SPDX-License-Identifier: GPL-2.0-only
/*
 * Exercises NtTraceControl of glassbone.ko the way ntdll's ETW code calls it:
 * the notification event (EtwpRegisterTpNotificationOnce), provider
 * registration (EtwpRegisterProvider), provider traits (EtwpSetProviderTraits)
 * and activity ids.
 *
 * Build: cc -O2 -Wall -Wextra -I../../include -o etw_services etw_services.c
 */
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include <linux/types.h>
#include "glassbone_uapi.h"

#define STATUS_SUCCESS                0
#define STATUS_UNSUCCESSFUL           ((int32_t)0xC0000001)
#define STATUS_INVALID_HANDLE         ((int32_t)0xC0000008)
#define STATUS_INVALID_PARAMETER      ((int32_t)0xC000000D)
#define STATUS_BUFFER_TOO_SMALL       ((int32_t)0xC0000023)
#define STATUS_OBJECT_TYPE_MISMATCH   ((int32_t)0xC0000024)
#define STATUS_OBJECT_NAME_COLLISION  ((int32_t)0xC0000035)
#define STATUS_WMI_INSTANCE_NOT_FOUND ((int32_t)0xC0000295)
#define STATUS_WMI_ITEMID_NOT_FOUND   ((int32_t)0xC0000296)
#define STATUS_ALREADY_REGISTERED     ((int32_t)0xC0000718)
#define STATUS_NOT_SUPPORTED          ((int32_t)0xC00000BB)
#define ETW_START_LOGGER              1
#define ETW_STOP_LOGGER               2
#define ETW_QUERY_LOGGER              3
#define ETW_UPDATE_LOGGER             4
#define ETW_FLUSH_LOGGER              5
#define ETW_ACTIVITY_ID_CREATE        12
#define ETW_REGISTER_GUIDS            15
#define ETW_SEND_DATA_BLOCK           17
#define ETW_ADD_NOTIFICATION_EVENT    27
#define ETW_SET_PROVIDER_TRAITS       30
#define ETW_USE_DESCRIPTOR_TYPE       31
#define ETW_MAX_LOGGERS               42
#define ETW_UNREGISTER_REG            47
#define WLI_SIZE                      0xb0
#define TRAITS_INPUT                  0x18
#define TRAITS_OUTPUT                 0x78
#define REG_BUFFER                    0xa0
#define REG_TYPE_EVENT                3
#define REG_HANDLE                    0x18
#define REG_ENABLE_INFO               0x28
#define OBJ_CASE_INSENSITIVE          0x40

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

static int g_fd, g_failures;

static void check(int ok, const char *what)
{
	printf("%s %s\n", ok ? "PASS" : "FAIL", what);
	if (!ok)
		g_failures++;
}

static int32_t service(const char *name, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
		       uint64_t a4, uint64_t a5)
{
	struct gb_service_lookup lk = { 0 };
	struct gb_service_call call = { 0 };

	strncpy(lk.name, name, sizeof(lk.name) - 1);
	if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_LOOKUP, &lk) || lk.service < 0)
		return -1;
	call.service = (uint32_t)lk.service;
	call.args[0] = a0; call.args[1] = a1; call.args[2] = a2;
	call.args[3] = a3; call.args[4] = a4; call.args[5] = a5;
	if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_CALL, &call))
		return -2;
	return call.nt_status;
}

static int32_t trace_control(uint32_t fn, void *in, uint32_t in_len, void *out, uint32_t out_len,
			     uint32_t *ret)
{
	return service("NtTraceControl", fn, (uint64_t)(uintptr_t)in, in_len,
		       (uint64_t)(uintptr_t)out, out_len, (uint64_t)(uintptr_t)ret);
}

static uint32_t handle_kind(uint64_t h)
{
	struct gb_handle_op op = { .op = GB_HANDLE_OP_QUERY, .handle = h };

	return ioctl(g_fd, GLASSBONE_IOC_HANDLE, &op) == 0 ? op.kind : GB_HANDLE_KIND_NONE;
}

static int close_handle(uint64_t h)
{
	struct gb_handle_op op = { .op = GB_HANDLE_OP_CLOSE, .handle = h };

	return ioctl(g_fd, GLASSBONE_IOC_HANDLE, &op) == 0 && op.nt_status == 0;
}

int main(void)
{
	static const uint8_t guid[16] = { 0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe,
					  0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef };
	uint8_t buf[REG_BUFFER], zero[REG_BUFFER - REG_ENABLE_INFO] = { 0 };
	struct gb_handle_op event = { .op = GB_HANDLE_OP_RESERVE };
	uint64_t reg, dir = 0;
	uint32_t ret = 0, handle32;
	uint8_t id1[16], id2[16];
	int32_t st;

	g_fd = open("/dev/glassbone", O_RDWR);
	if (g_fd < 0) {
		perror("/dev/glassbone");
		return 2;
	}

	/* The notification event: a handle of this process (events are gbexec's before K2) */
	ioctl(g_fd, GLASSBONE_IOC_HANDLE, &event);
	handle32 = (uint32_t)event.handle;
	st = trace_control(ETW_ADD_NOTIFICATION_EVENT, &handle32, sizeof(handle32), NULL, 0, &ret);
	check(st == STATUS_SUCCESS, "EtwAddNotificationEvent takes the process's event");
	st = trace_control(ETW_ADD_NOTIFICATION_EVENT, &handle32, sizeof(handle32), NULL, 0, &ret);
	check(st == STATUS_ALREADY_REGISTERED, "one notification event per process");
	{
		uint16_t name[] = { '\\', 'G', 'b', 'E', 't', 'w', 'D', 'i', 'r' };
		struct ustr u = { sizeof(name), sizeof(name), 0, name };
		struct oattr oa = { .length = sizeof(oa), .name = &u,
				    .attributes = OBJ_CASE_INSENSITIVE };

		service("NtCreateDirectoryObject", (uint64_t)(uintptr_t)&dir, 0xf000f,
			(uint64_t)(uintptr_t)&oa, 0, 0, 0);
		handle32 = (uint32_t)dir;
		st = trace_control(ETW_ADD_NOTIFICATION_EVENT, &handle32, sizeof(handle32), NULL, 0,
				   &ret);
		check(st == STATUS_OBJECT_TYPE_MISMATCH, "a directory is not an event");
		close_handle(dir);
	}

	/* Provider registration, as EtwpRegisterProvider fills the buffer */
	memset(buf, 0, sizeof(buf));
	memcpy(buf, guid, sizeof(guid));
	buf[0x10] = REG_TYPE_EVENT;
	st = trace_control(ETW_REGISTER_GUIDS, buf, sizeof(buf), buf, 0x20, &ret);
	check(st == STATUS_BUFFER_TOO_SMALL && ret == REG_BUFFER, "a short buffer asks for 0xa0 bytes");
	memset(buf + REG_ENABLE_INFO, 0xcc, sizeof(buf) - REG_ENABLE_INFO);
	st = trace_control(ETW_REGISTER_GUIDS, buf, sizeof(buf), buf, sizeof(buf), &ret);
	memcpy(&reg, buf + REG_HANDLE, sizeof(reg));
	check(st == STATUS_SUCCESS && ret == REG_BUFFER && reg >= 0x20000 &&
	      handle_kind(reg) == GB_HANDLE_KIND_KERNEL,
	      "EtwRegisterGuids returns an EtwRegistration handle");
	check(!memcmp(buf + REG_ENABLE_INFO, zero, sizeof(zero)),
	      "no session enables the provider");

	/* Provider traits, as TraceLoggingRegister sets them (EtwpSetProviderTraits) */
	{
		/* size, "GbTest\0", one trait {size 19, type 1 (provider group), group GUID} */
		uint8_t traits[2 + 7 + 19] = { sizeof(traits), 0, 'G', 'b', 'T', 'e', 's', 't', 0,
					       19, 0, 1 };
		uint8_t bad[sizeof(traits)], req[TRAITS_INPUT] = { 0 }, out[TRAITS_OUTPUT];
		uint64_t p = (uint64_t)(uintptr_t)traits;
		uint16_t len = sizeof(traits);

		memcpy(traits + 12, guid, sizeof(guid));
		memcpy(bad, traits, sizeof(bad));
		bad[9] = 40; /* the trait runs past the blob */
		memcpy(req, &reg, sizeof(reg));
		memcpy(req + 0x10, &len, sizeof(len));

		p = (uint64_t)(uintptr_t)bad;
		memcpy(req + 8, &p, sizeof(p));
		st = trace_control(ETW_SET_PROVIDER_TRAITS, req, sizeof(req), out, sizeof(out), &ret);
		check(st == STATUS_INVALID_PARAMETER, "malformed traits are refused");
		p = (uint64_t)(uintptr_t)traits;
		memcpy(req + 8, &p, sizeof(p));
		ret = 0xdead;
		st = trace_control(ETW_SET_PROVIDER_TRAITS, req, sizeof(req), out, sizeof(out), &ret);
		check(st == STATUS_SUCCESS && ret == 0, "traits are set, nothing gets enabled");
		st = trace_control(ETW_SET_PROVIDER_TRAITS, req, sizeof(req), out, sizeof(out), &ret);
		check(st == STATUS_UNSUCCESSFUL, "traits are set once per registration");
		memcpy(req, &event.handle, sizeof(event.handle));
		st = trace_control(ETW_SET_PROVIDER_TRAITS, req, sizeof(req), out, sizeof(out), &ret);
		check(st == STATUS_OBJECT_TYPE_MISMATCH, "traits need a registration handle");
	}
	/* EtwUseDescriptorTypeCode (31) and registration teardown control (47) */
	{
		uint8_t dt_req[16] = { 0 };
		uint64_t zero_h = 0;

		memcpy(dt_req, &reg, sizeof(reg));
		dt_req[8] = 1;
		st = trace_control(ETW_USE_DESCRIPTOR_TYPE, dt_req, sizeof(dt_req), NULL, 0, &ret);
		check(st == STATUS_SUCCESS && ret == 0,
		      "EtwUseDescriptorTypeCode accepts descriptor type 1 on registration");
		dt_req[8] = 2;
		st = trace_control(ETW_USE_DESCRIPTOR_TYPE, dt_req, sizeof(dt_req), NULL, 0, &ret);
		check(st == STATUS_INVALID_PARAMETER,
		      "EtwUseDescriptorTypeCode rejects unknown descriptor type 2");
		dt_req[8] = 0;
		st = trace_control(ETW_USE_DESCRIPTOR_TYPE, dt_req, sizeof(dt_req), &ret, 4, &ret);
		check(st == STATUS_INVALID_PARAMETER,
		      "EtwUseDescriptorTypeCode rejects non-zero output buffer");
		memcpy(dt_req, &event.handle, sizeof(event.handle));
		st = trace_control(ETW_USE_DESCRIPTOR_TYPE, dt_req, sizeof(dt_req), NULL, 0, &ret);
		check(st == STATUS_OBJECT_TYPE_MISMATCH,
		      "EtwUseDescriptorTypeCode requires an EtwRegistration handle");

		st = trace_control(ETW_UNREGISTER_REG, &reg, sizeof(reg), NULL, 0, &ret);
		check(st == STATUS_SUCCESS && ret == 0,
		      "NtTraceControl(47) accepts valid EtwRegistration handle");
		st = trace_control(ETW_UNREGISTER_REG, &reg, 4, NULL, 0, &ret);
		check(st == STATUS_INVALID_PARAMETER,
		      "NtTraceControl(47) requires 8-byte handle input");
		st = trace_control(ETW_UNREGISTER_REG, &zero_h, sizeof(zero_h), NULL, 0, &ret);
		check(st == STATUS_INVALID_HANDLE,
		      "NtTraceControl(47) rejects zero handle");
		st = trace_control(ETW_UNREGISTER_REG, &event.handle, sizeof(event.handle), NULL, 0, &ret);
		check(st == STATUS_OBJECT_TYPE_MISMATCH,
		      "NtTraceControl(47) requires an EtwRegistration handle");
	}
	check(close_handle(reg), "the registration closes (EventUnregister)");

	/* EtwMaxLoggers (42) */
	{
		uint32_t max_loggers = 0;

		st = trace_control(ETW_MAX_LOGGERS, NULL, 0, &max_loggers, 3, &ret);
		check(st == STATUS_INVALID_PARAMETER && ret == 0,
		      "EtwMaxLoggers rejects output buffer < 4 bytes");
		st = trace_control(ETW_MAX_LOGGERS, NULL, 0, &max_loggers, sizeof(max_loggers), &ret);
		check(st == STATUS_SUCCESS && ret == sizeof(max_loggers) && max_loggers == 64,
		      "EtwMaxLoggers returns configured session cap (64)");
	}

	st = trace_control(ETW_ACTIVITY_ID_CREATE, id1, sizeof(id1), id1, sizeof(id1), &ret);
	st |= trace_control(ETW_ACTIVITY_ID_CREATE, id2, sizeof(id2), id2, sizeof(id2), &ret);
	check(st == STATUS_SUCCESS && ret == 16 && memcmp(id1, id2, sizeof(id1)),
	      "activity ids are new each time");

	/* Trace sessions: Start, duplicate collision, Query, Update, Flush, Stop */
	{
		uint8_t sbuf[0x200];
		uint16_t sname[] = { 'G', 'b', 'T', 'e', 's', 't', 'S', 'e', 's', 's' };
		uint64_t handle = 0;

		memset(sbuf, 0, sizeof(sbuf));
		*(uint32_t *)(sbuf + 0x00) = sizeof(sbuf);
		*(uint32_t *)(sbuf + 0x40) = 0x10000190U; /* independent + real-time */
		*(uint16_t *)(sbuf + 0x90) = sizeof(sname);
		*(uint16_t *)(sbuf + 0x92) = sizeof(sname) + 2;
		*(uint64_t *)(sbuf + 0x98) = (uint64_t)(uintptr_t)(sbuf + WLI_SIZE);
		memcpy(sbuf + WLI_SIZE, sname, sizeof(sname));

		st = trace_control(ETW_QUERY_LOGGER, sbuf, sizeof(sbuf), sbuf, sizeof(sbuf), &ret);
		check(st == STATUS_WMI_INSTANCE_NOT_FOUND,
		      "QueryLogger returns WMI_INSTANCE_NOT_FOUND before start");

		st = trace_control(ETW_START_LOGGER, sbuf, sizeof(sbuf), sbuf, sizeof(sbuf), &ret);
		memcpy(&handle, sbuf + 0x08, sizeof(handle));
		check(st == STATUS_SUCCESS && handle > 0 && ret >= WLI_SIZE,
		      "StartLogger starts session and assigns HistoricalContext handle");

		st = trace_control(ETW_START_LOGGER, sbuf, sizeof(sbuf), sbuf, sizeof(sbuf), &ret);
		check(st == STATUS_OBJECT_NAME_COLLISION,
		      "StartLogger rejects duplicate session name");

		*(uint32_t *)(sbuf + 0x44) = 5; /* FlushTimer = 5 */
		st = trace_control(ETW_UPDATE_LOGGER, sbuf, sizeof(sbuf), sbuf, sizeof(sbuf), &ret);
		check(st == STATUS_SUCCESS && *(uint32_t *)(sbuf + 0x44) == 5,
		      "UpdateLogger updates FlushTimer");

		st = trace_control(ETW_FLUSH_LOGGER, sbuf, sizeof(sbuf), sbuf, sizeof(sbuf), &ret);
		check(st == STATUS_SUCCESS, "FlushLogger succeeds on active session");

		st = trace_control(ETW_QUERY_LOGGER, sbuf, sizeof(sbuf), sbuf, sizeof(sbuf), &ret);
		check(st == STATUS_SUCCESS && *(uint32_t *)(sbuf + 0x44) == 5 &&
		      *(uint64_t *)(sbuf + 0x08) == handle,
		      "QueryLogger returns live session state");

		st = trace_control(ETW_STOP_LOGGER, sbuf, sizeof(sbuf), sbuf, sizeof(sbuf), &ret);
		check(st == STATUS_SUCCESS, "StopLogger stops active session");

		st = trace_control(ETW_QUERY_LOGGER, sbuf, sizeof(sbuf), sbuf, sizeof(sbuf), &ret);
		check(st == STATUS_WMI_INSTANCE_NOT_FOUND,
		      "QueryLogger returns WMI_INSTANCE_NOT_FOUND after stop");
	}

	/* EtwSendDataBlock (fn = 17 / 0x11): in=120, out=72 ETW_NOTIFICATION_HEADER */
	{
		static const uint8_t target_guid[16] = {
			0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
			0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x17
		};
		uint8_t sdb_in[120];
		uint8_t sdb_out[72];
		uint8_t rbuf[REG_BUFFER];
		uint64_t reg_h = 0;

		memset(sdb_in, 0, sizeof(sdb_in));
		memset(sdb_out, 0, sizeof(sdb_out));

		check(trace_control(ETW_SEND_DATA_BLOCK, NULL, 0, NULL, 0, &ret) ==
		      STATUS_INVALID_PARAMETER,
		      "SendDataBlock(17) rejects NULL/0 buffers");
		check(trace_control(ETW_SEND_DATA_BLOCK, sdb_in, sizeof(sdb_in),
				    sdb_out, sizeof(sdb_out), &ret) == STATUS_INVALID_PARAMETER,
		      "SendDataBlock(17) rejects NotificationSize != in_len");

		*(uint32_t *)(sdb_in + 0x00) = 1U; /* EtwNotificationTypeEnable */
		*(uint32_t *)(sdb_in + 0x04) = sizeof(sdb_in);
		memcpy(sdb_in + 0x28, target_guid, 16);

		check(trace_control(ETW_SEND_DATA_BLOCK, sdb_in, 71, sdb_out, sizeof(sdb_out), &ret) ==
		      STATUS_INVALID_PARAMETER &&
		      trace_control(ETW_SEND_DATA_BLOCK, sdb_in, sizeof(sdb_in), sdb_out, 71, &ret) ==
		      STATUS_INVALID_PARAMETER,
		      "SendDataBlock(17) rejects undersized input/output (< 72)");

		check(trace_control(ETW_SEND_DATA_BLOCK, sdb_in, sizeof(sdb_in),
				    sdb_out, sizeof(sdb_out), &ret) == STATUS_WMI_INSTANCE_NOT_FOUND,
		      "SendDataBlock(17) returns WMI_INSTANCE_NOT_FOUND for unregistered GUID");

		*(uint32_t *)(sdb_in + 0x00) = 3U; /* EtwNotificationTypeReply */
		check(trace_control(ETW_SEND_DATA_BLOCK, sdb_in, sizeof(sdb_in),
				    sdb_out, sizeof(sdb_out), &ret) == STATUS_WMI_ITEMID_NOT_FOUND,
		      "SendDataBlock(17) returns WMI_ITEMID_NOT_FOUND for Reply type");

		/* Register target_guid, send notification, verify 72B reply, then unregister */
		memset(rbuf, 0, sizeof(rbuf));
		memcpy(rbuf, target_guid, 16);
		*(uint32_t *)(rbuf + 0x10) = REG_TYPE_EVENT;
		st = trace_control(ETW_REGISTER_GUIDS, rbuf, sizeof(rbuf),
				   rbuf, sizeof(rbuf), &ret);
		reg_h = *(uint64_t *)(rbuf + REG_HANDLE);
		check(st == STATUS_SUCCESS && reg_h != 0,
		      "RegisterGuids for SendDataBlock(17) target succeeds");

		*(uint32_t *)(sdb_in + 0x00) = 1U;
		memset(sdb_out, 0, sizeof(sdb_out));
		ret = 0;
		st = trace_control(ETW_SEND_DATA_BLOCK, sdb_in, sizeof(sdb_in),
				   sdb_out, sizeof(sdb_out), &ret);
		check(st == STATUS_SUCCESS && ret == 72U &&
		      *(uint32_t *)(sdb_out + 0x00) == 1U &&
		      *(uint32_t *)(sdb_out + 0x04) == sizeof(sdb_in) &&
		      *(uint32_t *)(sdb_out + 0x14) == 1U && /* ReplyCount == 1 */
		      *(uint32_t *)(sdb_out + 0x24) != 0U && /* SourcePID populated */
		      memcmp(sdb_out + 0x28, target_guid, 16) == 0,
		      "SendDataBlock(17) succeeds for registered provider and fills 72B header");

		if (reg_h)
			close_handle(reg_h);

		check(trace_control(ETW_SEND_DATA_BLOCK, sdb_in, sizeof(sdb_in),
				    sdb_out, sizeof(sdb_out), &ret) == STATUS_WMI_INSTANCE_NOT_FOUND,
		      "SendDataBlock(17) returns WMI_INSTANCE_NOT_FOUND after provider close");
	}

	close_handle(event.handle);
	printf("%d failures\n", g_failures);
	return g_failures ? 1 : 0;
}
