/* SPDX-License-Identifier: GPL-2.0-only */
/* What Windows knows about the computer: the tables of its firmware and the hardware part of the registry (nt_machine.c) */
#ifndef _GLASSBONE_NT_MACHINE_H
#define _GLASSBONE_NT_MACHINE_H

#include "nt_abi.h"

/* What a program wants from a provider of tables (SYSTEM_FIRMWARE_TABLE_ACTION) */
#define GB_FIRMWARE_LIST 0U
#define GB_FIRMWARE_GET  1U

/* The start of every question for a table. The answer comes behind it. */
struct gb_firmware_question {
	u32 provider, action, table, bytes;
};

/* When the module starts, after the registry. Reads the tables once and fills HKLM\HARDWARE. */
int gb_machine_start(void);
void gb_machine_stop(void);

/*
 * @data and @bytes: where the answer is, for as long as the module runs. STATUS_NOT_IMPLEMENTED: nobody provides such
 * tables, STATUS_NOT_FOUND: there is no table with this name.
 */
bool gb_machine_has_provider(u32 provider);
NTSTATUS gb_machine_table(const struct gb_firmware_question *q, const void **data, u32 *bytes);

#endif
