/* SPDX-License-Identifier: GPL-2.0-only */
/* Power settings: their values, and the WNF names that tell about changes (nt_power_settings.c) */
#ifndef _GLASSBONE_NT_POWER_SETTINGS_H
#define _GLASSBONE_NT_POWER_SETTINGS_H

#include "nt_abi.h"

struct pid;

#define GB_POWER_GUID_LEN    16U
/* For mains, battery and a hot computer each: a number that changes with the value, its size and the value */
#define GB_POWER_SETTING_MAX (3U * (8U + GB_POWER_GUID_LEN))

/* STATUS_INVALID_PARAMETER: this computer has no such setting */
NTSTATUS gb_power_setting_value(const u8 guid[GB_POWER_GUID_LEN], u8 out[GB_POWER_SETTING_MAX], u32 *size);
/* The one of the three values that counts now, for drivers; @value has room for GB_POWER_GUID_LEN bytes */
NTSTATUS gb_power_setting_now(const u8 guid[GB_POWER_GUID_LEN], u8 *value, u32 *size);
/* The name that a program can watch for the setting. The first value is waiting there. @guid NULL: a name without a value */
NTSTATUS gb_power_setting_name(const u8 *guid, u64 *name);
/* The states that everybody can watch, once Windows starts */
void gb_power_say_states(void);
void gb_power_say_display_wanted(bool wanted);
/* Batteries or mains have changed. */
void gb_power_settings_changed(void);
void gb_power_process_exit(struct pid *owner, u64 exec_id);
void gb_power_settings_exit(void);

#endif
