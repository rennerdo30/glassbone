// SPDX-License-Identifier: GPL-2.0-only
/*
 * Calls that an ordinary program is refused, or that this volume cannot do, line by line: variables of the firmware,
 * entries in the security log, text on the boot screen, and the level a file is signed with. The same source runs on
 * Windows 11 without administrator rights, with the temporary folder on a volume that keeps no signing levels (ReFS), and
 * printed privileged_calls.expected; against glassbone.ko it has to print the same.
 *
 * Windows: cl /O2 privileged_calls.c, then privileged_calls.exe > privileged_calls.expected
 * Linux:   cc -O2 -Wall -Wextra -I../../include -o privileged_calls privileged_calls.c && ./privileged_calls privileged_calls.expected
 */
#include "../common/nt_compare.h"

#define SELF        (~0ULL)
#define FILE_NAME   "gb_privileged_calls"
#define READS       0x00100081U /* data, attributes, waiting */
#define ASKS_ONLY   0x00100080U
#define DELETES     0x00110000U
#define SHARE_ALL   7U
#define OPEN_ONLY   1U
#define MAKE        5U
#define AS_FILE     0x40U

struct one_privilege {
	uint32_t count, control;
	uint32_t luid[2], attributes;
};

static struct nt_text text_of(const uint16_t *s)
{
	return (struct nt_text){ .length = (uint16_t)(units(s) * 2), .room = (uint16_t)(units(s) * 2 + 2), .text = PTR(s) };
}

static uint32_t level_of(uint64_t file)
{
	uint32_t flags = 0;
	uint8_t level = 0;

	return CALL("NtGetCachedSigningLevel", file, PTR(&flags), PTR(&level), 0, 0, 0);
}

/*
 * A server that checks its client writes to the security log: the right to do so is asked of the server's process, whoever
 * the thread acts for at the time.
 */
static void test_audits(void)
{
	static const uint16_t letter[] = { 'x', 0 };
	/* The system owns it, and everybody may do everything */
	static const uint32_t security[] = {
		0x80040001, 20, 20, 0, 32, 0x0101, 0x05000000, 18, 0x001C0002, 1, 0x00140000, 0x001F01FF, 0x0101, 0x01000000, 0,
	};
	static const uint32_t rights[] = { 0x00120089, 0x00120116, 0x001200A0, 0x001F01FF };
	struct { uint32_t length, level; uint8_t tracking, effective, pad[2]; } quality = { sizeof(quality), 2, 0, 0, { 0 } };
	struct nt_object_attributes oa = { .length = sizeof(oa), .qos = PTR(&quality) };
	struct nt_text line = text_of(letter);
	uint64_t own = 0, client = 0, none = 0;
	uint32_t granted, status, st, i;
	uint8_t later;

	CALL("NtOpenProcessTokenEx", SELF, 0xA, 0, PTR(&own));
	st = CALL("NtDuplicateToken", own, 0xE, PTR(&oa), 0, 2, PTR(&client));
	say("a client: %08x", st);
	for (i = 0; i < 2; i++) {
		if (i)
			CALL("NtSetInformationThread", ~1ULL, 5, PTR(&client), sizeof(client));
		say(i ? "acting for a client" : "acting for itself");
		granted = status = 0x55;
		later = 0x55;
		st = CALL("NtAccessCheckAndAuditAlarm", PTR(&line), 0, PTR(&line), PTR(&line), PTR(security), 1, PTR(rights), 0,
			  PTR(&granted), PTR(&status), PTR(&later));
		say("  check and log: %08x, rights %x, answer %08x, later %x", st, granted, status, later);
		granted = status = 0x55;
		st = CALL("NtAccessCheckByTypeAndAuditAlarm", PTR(&line), 0, PTR(&line), PTR(&line), PTR(security), 0, 1, 0, 0, 0, 0,
			  PTR(rights), 0, PTR(&granted), PTR(&status), PTR(&later));
		say("  the same by type: %08x, rights %x, answer %08x, later %x", st, granted, status, later);
		st = CALL("NtOpenObjectAuditAlarm", PTR(&line), 0, PTR(&line), PTR(&line), PTR(security), client, 1, 1, 0, 0, 1,
			  PTR(&later));
		say("  log that it was opened: %08x, later %x", st, later);
		say("  that it was closed: %08x, nothing to log %08x", CALL("NtCloseObjectAuditAlarm", PTR(&line), 0, 1),
		    CALL("NtCloseObjectAuditAlarm", PTR(&line), 0, 0));
		say("  that it was deleted: %08x, nothing to log %08x", CALL("NtDeleteObjectAuditAlarm", PTR(&line), 0, 1),
		    CALL("NtDeleteObjectAuditAlarm", PTR(&line), 0, 0));
	}
	CALL("NtSetInformationThread", ~1ULL, 5, PTR(&none), sizeof(none));
	CALL("NtClose", client);
	CALL("NtClose", own);
}

int main(int argc, char **argv)
{
	static const uint16_t variable[] = { 'S', 'e', 'c', 'u', 'r', 'e', 'B', 'o', 'o', 't', 0 }, letter[] = { 'x', 0 };
	static const uint8_t efi[16] = { 0x61, 0xdf, 0xe4, 0x8b, 0xca, 0x93, 0xd2, 0x11, 0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c };
	struct nt_text name = text_of(variable), line = text_of(letter);
	struct one_privilege privilege = { .count = 1, .luid = { 8, 0 }, .attributes = 2 };
	uint8_t value[256], yes = 1;
	uint16_t path[300];
	uint32_t size = sizeof(value), attributes = 0, i;
	uint64_t token = 0, file, event = 0;
	struct nt_iosb io;

	if (!begin_test(argc, argv)) {
		printf("cannot start\n");
		return 1;
	}
	say("read a firmware variable: %08x", CALL("NtQuerySystemEnvironmentValueEx", PTR(&name), PTR(efi), PTR(value), PTR(&size),
						   PTR(&attributes)));
	say("change one: %08x", CALL("NtSetSystemEnvironmentValueEx", PTR(&name), PTR(efi), PTR(value), 1, 7));
	size = sizeof(value);
	say("list them: %08x", CALL("NtEnumerateSystemEnvironmentValuesEx", 1, PTR(value), PTR(&size)));
	CALL("NtOpenProcessTokenEx", SELF, 8, 0, PTR(&token));
	say("log the use of a privilege: %08x", CALL("NtPrivilegedServiceAuditAlarm", PTR(&line), PTR(&line), token, PTR(&privilege), 1));
	say("log it for an object: %08x", CALL("NtPrivilegeObjectAuditAlarm", PTR(&line), 0, token, 1, PTR(&privilege), 1));
	test_audits();
	say("draw text: %08x", CALL("NtDrawText", PTR(&line)));
	say("display text: %08x", CALL("NtDisplayString", PTR(&line)));

	test_folder(path, 300, FILE_NAME);
	file = open_path(path, READS | DELETES, SHARE_ALL, MAKE, AS_FILE, NULL);
	say("signing level of a file: %08x", level_of(file));
	for (i = 0; i <= 8; i = i ? 2 * i : 1)
		if (i != 4) /* that asks for a check of the signature, which is not done */
			say("set it with flags %u: %08x", i, CALL("NtSetCachedSigningLevel", i, 0, PTR(&file), 1, file));
	say("set it without sources: %08x", CALL("NtSetCachedSigningLevel", 4, 0, 0, 0, file));
	say("set it without a target: %08x", CALL("NtSetCachedSigningLevel", 4, 0, PTR(&file), 1, 0));
	CALL("NtClose", open_path(path, ASKS_ONLY, SHARE_ALL, OPEN_ONLY, AS_FILE, NULL));
	{
		const uint64_t weak = open_path(path, ASKS_ONLY, SHARE_ALL, OPEN_ONLY, AS_FILE, NULL);

		say("without the right to read: %08x", level_of(weak));
		CALL("NtClose", weak);
	}
	CALL("NtSetInformationFile", file, PTR(&io), PTR(&yes), 1, 13);
	CALL("NtClose", file);
	say("of a closed handle: %08x", level_of(file));
	CALL("NtCreateEvent", PTR(&event), 0x1F0003, 0, 0, 0);
	say("of an event: %08x", level_of(event));
	CALL("NtClose", event);
	CALL("NtClose", token);
	return end_test("privileged_calls");
}
