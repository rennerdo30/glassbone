/* SPDX-License-Identifier: GPL-2.0-only */
/* What Linux knows about the power of the computer (nt_power_facts.c) */
#ifndef _GLASSBONE_NT_POWER_FACTS_H
#define _GLASSBONE_NT_POWER_FACTS_H

#include <linux/types.h>

/* All batteries of the computer together; those of a mouse or a headset do not count. */
struct gb_batteries {
	bool mains, present, charging, discharging;
	bool relative;          /* the battery only says a percentage: the numbers are of 100 */
	u32 design, full, left; /* milliwatt hours */
	u32 cycles;             /* 0: not known */
	s32 rate;       /* milliwatts; negative while it is discharged, 0 if not known */
};

void gb_power_batteries(struct gb_batteries *b);
u32 gb_power_battery_percent(const struct gb_batteries *b);
/* What the maker wrote on the first battery; "" if there is nothing */
enum gb_battery_text { GB_BATTERY_MODEL, GB_BATTERY_MAKER, GB_BATTERY_SERIAL };
void gb_power_battery_text(enum gb_battery_text which, char *text, size_t room);

struct gb_processor_speed {
	u32 most, now, limit; /* MHz */
	u32 idle_states;      /* that Linux uses */
};

void gb_power_processor(unsigned int cpu, struct gb_processor_speed *speed);

/* POWER_PLATFORM_ROLE */
#define GB_ROLE_DESKTOP 1U
#define GB_ROLE_MOBILE  2U
u32 gb_power_role(void);

/* The interrupt time when the computer went to sleep and when it woke up for the last time; 0: never since Glassbone runs */
void gb_power_sleep_times(u64 *slept, u64 *woke);

/* @changed is called on a work queue after something about the batteries or the mains has changed. */
int gb_power_facts_init(void (*changed)(void));
void gb_power_facts_exit(void);

#endif
