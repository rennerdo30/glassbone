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
