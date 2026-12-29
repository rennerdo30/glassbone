/* SPDX-License-Identifier: GPL-2.0-only */
/* The battery as a device of Windows (nt_battery.c) */
#ifndef _GLASSBONE_NT_BATTERY_H
#define _GLASSBONE_NT_BATTERY_H

int gb_battery_init(void);
void gb_battery_exit(void);
/* Batteries or mains have changed. */
void gb_battery_changed(void);

#endif
