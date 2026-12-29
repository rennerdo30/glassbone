// SPDX-License-Identifier: GPL-2.0-only
/*
 * What Linux knows about the power of the computer: batteries, mains, the speed of the processors, the kind of computer and when
 * it slept. The answers for Windows are made of this in nt_power.c.
 */
#include <linux/acpi.h>
#include <linux/cpufreq.h>
#include <linux/cpuidle.h>
#include <linux/device.h>
#include <linux/dmi.h>
#include <linux/kernel.h>
#include <linux/ktime.h>
#include <linux/math64.h>
#include <linux/notifier.h>
#include <linux/power_supply.h>
#include <linux/suspend.h>
#include <linux/version.h>
#include <linux/workqueue.h>
#include <asm/tsc.h>

#include "nt_power_facts.h"

#define KHZ_PER_MHZ     1000U
#define MICRO_PER_MILLI 1000
#define PERCENT         100U
#define NT_TICK_NS      100U
#define CHANGE_DELAY    (HZ / 4) /* the drivers of a battery tell one change several times */

static atomic64_t last_sleep = ATOMIC64_INIT(0), last_wake = ATOMIC64_INIT(0);

/* ---- Batteries ---- */

#if IS_REACHABLE(CONFIG_POWER_SUPPLY)
static bool get(struct power_supply *psy, enum power_supply_property what, s64 *value)
{
	union power_supply_propval v = { };

	if (power_supply_get_property(psy, what, &v))
		return false;
	*value = v.intval;
	return true;
}

/* Micro-ampere hours or micro-amperes, at the battery's voltage: milliwatt hours or milliwatts */
static s64 at_voltage(struct power_supply *psy, s64 current_ua)
{
	s64 uv = 0;

	if (!get(psy, POWER_SUPPLY_PROP_VOLTAGE_MIN_DESIGN, &uv) || uv <= 0)
		get(psy, POWER_SUPPLY_PROP_VOLTAGE_NOW, &uv);
	return div_s64(div_s64(current_ua, MICRO_PER_MILLI) * div_s64(uv, MICRO_PER_MILLI), MICRO_PER_MILLI);
}

static int add_battery(struct power_supply *psy, void *data)
{
	struct gb_batteries *b = data;
	s64 value, design = 0, full = 0, left = 0, rate = 0;

	if (psy->desc->type != POWER_SUPPLY_TYPE_BATTERY ||
	    (get(psy, POWER_SUPPLY_PROP_SCOPE, &value) && value == POWER_SUPPLY_SCOPE_DEVICE) ||
	    (get(psy, POWER_SUPPLY_PROP_PRESENT, &value) && !value))
		return 0;
	if (get(psy, POWER_SUPPLY_PROP_ENERGY_FULL, &full) && get(psy, POWER_SUPPLY_PROP_ENERGY_NOW, &left)) {
		full = div_s64(full, MICRO_PER_MILLI);
		left = div_s64(left, MICRO_PER_MILLI);
		if (get(psy, POWER_SUPPLY_PROP_ENERGY_FULL_DESIGN, &design))
			design = div_s64(design, MICRO_PER_MILLI);
	} else if (get(psy, POWER_SUPPLY_PROP_CHARGE_FULL, &full) && get(psy, POWER_SUPPLY_PROP_CHARGE_NOW, &left)) {
		full = at_voltage(psy, full);
		left = at_voltage(psy, left);
		if (get(psy, POWER_SUPPLY_PROP_CHARGE_FULL_DESIGN, &design))
			design = at_voltage(psy, design);
	}
	if (full <= 0) { /* it says no more than a percentage */
		if (!get(psy, POWER_SUPPLY_PROP_CAPACITY, &left))
			return 0;
		full = design = PERCENT;
		b->relative = true;
	}
	if (get(psy, POWER_SUPPLY_PROP_POWER_NOW, &rate))
		rate = div_s64(rate, MICRO_PER_MILLI);
	else if (get(psy, POWER_SUPPLY_PROP_CURRENT_NOW, &rate))
		rate = at_voltage(psy, rate);
	rate = abs(rate); /* some drivers have a sign, others have none */
	if (get(psy, POWER_SUPPLY_PROP_STATUS, &value)) {
		if (value == POWER_SUPPLY_STATUS_CHARGING) {
			b->charging = true;
			b->rate += rate;
		} else if (value == POWER_SUPPLY_STATUS_DISCHARGING) {
			b->discharging = true;
			b->rate -= rate;
		}
	}
	if (get(psy, POWER_SUPPLY_PROP_CYCLE_COUNT, &value) && value > 0)
		b->cycles = max_t(u32, b->cycles, value);
	b->present = true;
	b->design += clamp_t(s64, design > 0 ? design : full, 0, S32_MAX);
	b->full += clamp_t(s64, full, 0, S32_MAX);
	b->left += clamp_t(s64, left, 0, S32_MAX);
	return 0;
}

struct text_wanted {
	enum power_supply_property what;
	char *text;
	size_t room;
};

static int find_text(struct power_supply *psy, void *data)
{
	const struct text_wanted *w = data;
	union power_supply_propval v = { };
	s64 value;

	if (psy->desc->type != POWER_SUPPLY_TYPE_BATTERY ||
	    (get(psy, POWER_SUPPLY_PROP_SCOPE, &value) && value == POWER_SUPPLY_SCOPE_DEVICE) ||
	    power_supply_get_property(psy, w->what, &v) || !v.strval)
		return 0;
	strscpy(w->text, v.strval, w->room);
	return 1;
}

/* Until @look says something else than 0 */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 14, 0)
static void for_each_supply(int (*look)(struct power_supply *psy, void *data), void *data)
{
	power_supply_for_each_psy(data, look);
}
#else
struct looking {
	int (*look)(struct power_supply *psy, void *data);
	void *data;
};

static int look_at_device(struct device *dev, void *data)
{
	const struct looking *l = data;

	return l->look(dev_get_drvdata(dev), l->data);
}

static void for_each_supply(int (*look)(struct power_supply *psy, void *data), void *data)
{
	struct looking l = { look, data };

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 9, 0)
	power_supply_for_each_device(&l, look_at_device);
#else
	class_for_each_device(power_supply_class, NULL, &l, look_at_device);
#endif
}
#endif

static void look_at_batteries(struct gb_batteries *b)
{
	b->mains = power_supply_is_system_supplied(); /* also when there is no power supply that Linux knows */
	for_each_supply(add_battery, b);
	if (b->charging && b->discharging) { /* one battery charges the other: what counts is the sum */
		b->charging = b->rate > 0;
		b->discharging = !b->charging;
	}
	if (!b->present)
		b->mains = true;
}

void gb_power_battery_text(enum gb_battery_text which, char *text, size_t room)
{
	static const enum power_supply_property wanted[] = {
		[GB_BATTERY_MODEL] = POWER_SUPPLY_PROP_MODEL_NAME,
		[GB_BATTERY_MAKER] = POWER_SUPPLY_PROP_MANUFACTURER,
		[GB_BATTERY_SERIAL] = POWER_SUPPLY_PROP_SERIAL_NUMBER,
	};
	struct text_wanted w = { wanted[which], text, room };

	text[0] = '\0';
	for_each_supply(find_text, &w);
}
#else
static void look_at_batteries(struct gb_batteries *b)
{
	b->mains = true;
}

void gb_power_battery_text(enum gb_battery_text which, char *text, size_t room)
{
	text[0] = '\0';
}
#endif

void gb_power_batteries(struct gb_batteries *b)
{
	memset(b, 0, sizeof(*b));
	look_at_batteries(b);
}

u32 gb_power_battery_percent(const struct gb_batteries *b)
{
	return b->full ? min_t(u32, div_u64((u64)b->left * PERCENT + b->full / 2, b->full), PERCENT) : 0;
}

/* ---- Processors, and the kind of computer ---- */

void gb_power_processor(unsigned int cpu, struct gb_processor_speed *speed)
{
	const u32 rated = tsc_khz / KHZ_PER_MHZ;
	u32 value = cpufreq_get_hw_max_freq(cpu) / KHZ_PER_MHZ;

	speed->most = value ?: rated;
	value = cpufreq_quick_get_max(cpu) / KHZ_PER_MHZ;
	speed->limit = value ? min(value, speed->most) : speed->most;
	value = cpufreq_quick_get(cpu) / KHZ_PER_MHZ;
	speed->now = value ? min(value, speed->most) : rated;
#if IS_REACHABLE(CONFIG_CPU_IDLE)
	speed->idle_states = cpuidle_get_driver() ? cpuidle_get_driver()->state_count : 0;
#else
	speed->idle_states = 0;
#endif
}

u32 gb_power_role(void)
{
	/* SMBIOS, type of the chassis: portable, laptop, notebook, sub notebook, tablet, convertible, detachable */
	static const u8 mobile[] = { 8, 9, 10, 14, 30, 31, 32 };
	const char *text = dmi_get_system_info(DMI_CHASSIS_TYPE);
	unsigned long type;
	size_t i;

#if IS_ENABLED(CONFIG_ACPI)
	/* The firmware says it with the same numbers as Windows. 0: it does not say it. */
	if (acpi_gbl_FADT.preferred_profile)
		return acpi_gbl_FADT.preferred_profile;
#endif
	if (text && !kstrtoul(text, 10, &type))
		for (i = 0; i < ARRAY_SIZE(mobile); i++)
			if (mobile[i] == type)
				return GB_ROLE_MOBILE;
	return GB_ROLE_DESKTOP;
}

/* ---- Changes ---- */

static void (*tell)(void);

static void tell_change(struct work_struct *work)
{
	tell();
}

static DECLARE_DELAYED_WORK(change_work, tell_change);

#if IS_REACHABLE(CONFIG_POWER_SUPPLY)
static int supply_changed(struct notifier_block *nb, unsigned long event, void *data)
{
	mod_delayed_work(system_wq, &change_work, CHANGE_DELAY);
	return NOTIFY_OK;
}

static struct notifier_block supply_block = { .notifier_call = supply_changed };
#endif

static int sleep_changed(struct notifier_block *nb, unsigned long event, void *data)
{
	const u64 now = div_u64(ktime_get_ns(), NT_TICK_NS);

	if (event == PM_SUSPEND_PREPARE || event == PM_HIBERNATION_PREPARE)
		atomic64_set(&last_sleep, now);
	else if (event == PM_POST_SUSPEND || event == PM_POST_HIBERNATION)
		atomic64_set(&last_wake, now);
	return NOTIFY_OK;
}

static struct notifier_block sleep_block = { .notifier_call = sleep_changed };

void gb_power_sleep_times(u64 *slept, u64 *woke)
{
	*slept = atomic64_read(&last_sleep);
	*woke = atomic64_read(&last_wake);
}

int gb_power_facts_init(void (*changed)(void))
{
	int rc;

	tell = changed;
	rc = register_pm_notifier(&sleep_block);
	if (rc)
		return rc;
#if IS_REACHABLE(CONFIG_POWER_SUPPLY)
	rc = power_supply_reg_notifier(&supply_block);
	if (rc)
		unregister_pm_notifier(&sleep_block);
#endif
	return rc;
}

void gb_power_facts_exit(void)
{
#if IS_REACHABLE(CONFIG_POWER_SUPPLY)
	power_supply_unreg_notifier(&supply_block);
#endif
	unregister_pm_notifier(&sleep_block);
	cancel_delayed_work_sync(&change_work);
}
