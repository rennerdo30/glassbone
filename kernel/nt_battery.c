// SPDX-License-Identifier: GPL-2.0-only
/*
 * The battery as a device: Explorer's icon, the report of powercfg and others look for devices of this class and ask them with
 * the IOCTL_BATTERY_* requests of the Windows SDK (poclass.h). All batteries of the computer are one here, as in Windows'
 * composite battery, with what Linux knows about them (nt_power_facts.c). Without a battery there is no device.
 *
 * Who asks for the status can wait until it is another one. The tag tells one battery from the next in the same place.
 */
#include <linux/jiffies.h>
#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/workqueue.h>

#include "driver_host.h"
#include "nt_battery.h"
#include "nt_devnode.h"
#include "nt_exports_internal.h"
#include "nt_power_facts.h"
#include "nt_worker.h"

#define STATUS_NO_SUCH_FILE ((NTSTATUS)0xC000000FL)

#define FILE_DEVICE_BATTERY 0x29U
#define QUERY_TAG           0x294040U
#define QUERY_INFORMATION   0x294044U
#define QUERY_STATUS        0x29404cU
#define SET_INFORMATION     0x298048U

/* BATTERY_QUERY_INFORMATION_LEVEL */
#define ABOUT          0U
#define SCALES         1U
#define TIME_LEFT      3U
#define DEVICE_NAME    4U
#define MAKER          6U
#define UNIQUE_ID      7U
#define SERIAL_NUMBER  8U

#define SYSTEM_BATTERY 0x80000000U /* capabilities */
#define RELATIVE       0x40000000U
#define RECHARGEABLE   1U
#define ON_MAINS       1U /* the state of power */
#define DISCHARGING    2U
#define CHARGING       4U
#define CRITICAL       8U
#define CRITICAL_PERCENT 5U
#define UNKNOWN        0xffffffffU
#define UNKNOWN_RATE   0x80000000U
#define FOREVER        0xffffffffU
#define MOST_TEXT      64U
#define SECONDS_PER_HOUR 3600U

struct information_wanted {
	u32 tag, level;
	s32 rate; /* milliwatts, for the time that is left; 0: as it is now */
};

struct about {
	u32 capabilities;
	u8 technology, reserved[3], chemistry[4];
	u32 design, full, alert1, alert2, bias, cycles;
};

struct status_wanted {
	u32 tag, timeout, state, low, high;
};

struct status {
	u32 state, left, voltage, rate;
};

struct waiting {
	struct list_head node;
	PIRP irp;
	struct status_wanted wanted;
	unsigned long until;
};

static DEFINE_MUTEX(battery_lock); /* the device comes and goes */
static PDRIVER_OBJECT driver;
static PDEVICE_OBJECT device;
static bool running;
static u32 tag; /* of the battery that is there */
static bool was_present;

static DEFINE_SPINLOCK(waiting_lock);
static LIST_HEAD(all_waiting);

static void look_on_time(struct work_struct *work);
static DECLARE_DELAYED_WORK(time_work, look_on_time);

static NTSTATUS answer(PIRP irp, NTSTATUS st, u32 bytes)
{
	irp->IoStatus.Information = NT_SUCCESS(st) ? bytes : 0;
	irp->IoStatus.Status = st;
	gb_nt_complete_request(irp, 0);
	return st;
}

/* The tag of the battery, 0 when there is none */
static u32 current_tag(const struct gb_batteries *b)
{
	unsigned long flags;
	u32 now;

	spin_lock_irqsave(&waiting_lock, flags);
	if (b->present && !was_present && !++tag)
		tag = 1;
	was_present = b->present;
	now = b->present ? tag : 0;
	spin_unlock_irqrestore(&waiting_lock, flags);
	return now;
}

static void get_status(const struct gb_batteries *b, struct status *s)
{
	s->state = (b->mains ? ON_MAINS : 0) | (b->charging ? CHARGING : 0) | (b->discharging ? DISCHARGING : 0);
	if (b->discharging && gb_power_battery_percent(b) < CRITICAL_PERCENT)
		s->state |= CRITICAL;
	s->left = b->left;
	s->voltage = UNKNOWN;
	s->rate = b->rate || !(b->charging || b->discharging) ? (u32)b->rate : UNKNOWN_RATE;
}

/* ---- Requests for the status that wait ---- */

static bool is_news(const struct status_wanted *w, const struct status *s, u32 now)
{
	return now != w->tag || s->state != w->state || s->left < w->low || s->left > w->high;
}

/* waiting_lock held. Takes the request if nobody else ends it. */
static bool take(struct waiting *w, struct list_head *ready)
{
	if (!xchg(&w->irp->CancelRoutine, NULL))
		return false;
	list_move_tail(&w->node, ready);
	return true;
}

static NTSTATUS answer_status(PIRP irp, const struct status_wanted *wanted, const struct status *s, u32 now)
{
	if (!now || now != wanted->tag)
		return answer(irp, STATUS_NO_SUCH_FILE, 0);
	memcpy(irp->AssociatedIrp.SystemBuffer, s, sizeof(*s));
	return answer(irp, STATUS_SUCCESS, sizeof(*s));
}

/* Ends the requests that have waited long enough, or for this. @all: the device goes away */
static void look_again(bool all)
{
	struct waiting *w, *next;
	struct gb_batteries b;
	unsigned long flags, soonest = 0;
	bool some = false;
	struct status s;
	LIST_HEAD(ready);
	u32 now;

	gb_power_batteries(&b);
	now = current_tag(&b);
	get_status(&b, &s);
	spin_lock_irqsave(&waiting_lock, flags);
	list_for_each_entry_safe(w, next, &all_waiting, node) {
		const bool over = w->wanted.timeout != FOREVER && time_after_eq(jiffies, w->until);

		if ((all || over || is_news(&w->wanted, &s, now)) && take(w, &ready))
			continue;
		if (w->wanted.timeout != FOREVER && (!some || time_before(w->until, soonest))) {
			soonest = w->until;
			some = true;
		}
	}
	spin_unlock_irqrestore(&waiting_lock, flags);
	list_for_each_entry_safe(w, next, &ready, node) {
		answer_status(w->irp, &w->wanted, &s, all ? 0 : now);
		kfree(w);
	}
	if (some && !all)
		mod_delayed_work(system_wq, &time_work, time_after(soonest, jiffies) ? soonest - jiffies : 1);
}

static void look_on_worker(void *arg)
{
	look_again(false);
}

static void look_on_time(struct work_struct *work)
{
	gb_on_system_worker(look_on_worker, NULL);
}

static void NTAPI cancel_waiting(PDEVICE_OBJECT dev, PIRP irp)
{
	struct waiting *w, *found = NULL;
	unsigned long flags;

	(void)dev;
	gb_nt_release_cancel_lock(irp->CancelIrql);
	spin_lock_irqsave(&waiting_lock, flags);
	list_for_each_entry(w, &all_waiting, node) {
		if (w->irp == irp) {
			found = w;
			list_del(&w->node);
			break;
		}
	}
	spin_unlock_irqrestore(&waiting_lock, flags);
	answer(irp, STATUS_CANCELLED, 0);
	kfree(found);
}

static NTSTATUS query_status(PIRP irp, u32 in, u32 out)
{
	const struct status_wanted *wanted = irp->AssociatedIrp.SystemBuffer;
	struct gb_batteries b;
	struct waiting *w;
	unsigned long flags;
	bool cancelled = false;
	struct status s;
	u32 now;

	if (!wanted || in < sizeof(*wanted) || out < sizeof(s))
		return answer(irp, STATUS_INVALID_PARAMETER, 0);
	gb_power_batteries(&b);
	now = current_tag(&b);
	get_status(&b, &s);
	if (!wanted->timeout || is_news(wanted, &s, now)) {
		const struct status_wanted asked = *wanted; /* the answer comes to the same place */

		return answer_status(irp, &asked, &s, now);
	}
	w = kzalloc(sizeof(*w), GFP_KERNEL);
	if (!w)
		return answer(irp, STATUS_INSUFFICIENT_RESOURCES, 0);
	w->irp = irp;
	w->wanted = *wanted;
	if (wanted->timeout != FOREVER)
		w->until = jiffies + msecs_to_jiffies(min_t(u32, wanted->timeout, INT_MAX));
	irp->Tail.CurrentStackLocation->Control |= SL_PENDING_RETURNED;
	spin_lock_irqsave(&waiting_lock, flags);
	WRITE_ONCE(irp->CancelRoutine, (PVOID)cancel_waiting);
	list_add_tail(&w->node, &all_waiting);
	/* Cancelled before there was a routine? Then nobody else ends it. */
	if (READ_ONCE(irp->Cancel) && xchg(&irp->CancelRoutine, NULL)) {
		list_del(&w->node);
		cancelled = true;
	}
	spin_unlock_irqrestore(&waiting_lock, flags);
	if (cancelled) {
		answer(irp, STATUS_CANCELLED, 0);
		kfree(w);
	} else {
		look_again(false); /* it may have changed meanwhile, and there is a new time to look */
	}
	return STATUS_PENDING;
}

/* ---- The other requests ---- */

static NTSTATUS put_text(PIRP irp, const char *text, u32 room)
{
	WCHAR wide[MOST_TEXT];
	const u32 bytes = (u32)(gb_ascii_to_utf16(text, wide, ARRAY_SIZE(wide)) + 1) * sizeof(WCHAR);

	if (!text[0])
		return answer(irp, STATUS_INVALID_DEVICE_REQUEST, 0); /* the battery does not say it */
	if (room < bytes)
		return answer(irp, STATUS_BUFFER_TOO_SMALL, 0);
	memcpy(irp->AssociatedIrp.SystemBuffer, wide, bytes);
	return answer(irp, STATUS_SUCCESS, bytes);
}

static NTSTATUS query_information(PIRP irp, u32 in, u32 room)
{
	struct information_wanted wanted;
	char text[MOST_TEXT] = "", more[MOST_TEXT];
	void *out = irp->AssociatedIrp.SystemBuffer;
	struct gb_batteries b;
	struct about about = { .technology = RECHARGEABLE, .chemistry = "LION" };
	u32 value;
	s32 rate;

	if (!out || in < sizeof(wanted))
		return answer(irp, STATUS_INVALID_PARAMETER, 0);
	memcpy(&wanted, out, sizeof(wanted));
	gb_power_batteries(&b);
	if (!wanted.tag || current_tag(&b) != wanted.tag)
		return answer(irp, STATUS_NO_SUCH_FILE, 0);
	switch (wanted.level) {
	case ABOUT:
		about.capabilities = SYSTEM_BATTERY | (b.relative ? RELATIVE : 0);
		about.design = b.design;
		about.full = b.full;
		about.cycles = b.cycles;
		if (room < sizeof(about))
			return answer(irp, STATUS_BUFFER_TOO_SMALL, 0);
		memcpy(out, &about, sizeof(about));
		return answer(irp, STATUS_SUCCESS, sizeof(about));
	case TIME_LEFT:
		rate = wanted.rate ?: b.rate;
		value = rate < 0 && !b.relative ? (u32)min_t(u64, (u64)b.left * SECONDS_PER_HOUR / (u32)-(s64)rate, UNKNOWN) : UNKNOWN;
		if (room < sizeof(value))
			return answer(irp, STATUS_BUFFER_TOO_SMALL, 0);
		memcpy(out, &value, sizeof(value));
		return answer(irp, STATUS_SUCCESS, sizeof(value));
	case DEVICE_NAME:
		gb_power_battery_text(GB_BATTERY_MODEL, text, sizeof(text));
		if (!text[0])
			strscpy(text, "Battery", sizeof(text));
		return put_text(irp, text, room);
	case MAKER:
		gb_power_battery_text(GB_BATTERY_MAKER, text, sizeof(text));
		return put_text(irp, text, room);
	case SERIAL_NUMBER:
		gb_power_battery_text(GB_BATTERY_SERIAL, text, sizeof(text));
		return put_text(irp, text, room);
	case UNIQUE_ID:
		gb_power_battery_text(GB_BATTERY_SERIAL, text, sizeof(text));
		gb_power_battery_text(GB_BATTERY_MODEL, more, sizeof(more));
		strlcat(text, more, sizeof(text));
		return put_text(irp, text[0] ? text : "Battery", room);
	}
	/* The scales of its numbers, its temperature and the day it was made: Linux does not know them */
	return answer(irp, STATUS_INVALID_DEVICE_REQUEST, 0);
}

static NTSTATUS NTAPI control(PDEVICE_OBJECT dev, PIRP irp)
{
	const IO_STACK_LOCATION *sl = irp->Tail.CurrentStackLocation;
	const u32 in = sl->Parameters.DeviceIoControl.InputBufferLength, out = sl->Parameters.DeviceIoControl.OutputBufferLength;
	struct gb_batteries b;
	u32 now;

	(void)dev;
	switch (sl->Parameters.DeviceIoControl.IoControlCode) {
	case QUERY_TAG:
		if (!irp->AssociatedIrp.SystemBuffer || out < sizeof(now))
			return answer(irp, STATUS_BUFFER_TOO_SMALL, 0);
		gb_power_batteries(&b);
		now = current_tag(&b);
		if (!now)
			return answer(irp, STATUS_NO_SUCH_FILE, 0);
		memcpy(irp->AssociatedIrp.SystemBuffer, &now, sizeof(now));
		return answer(irp, STATUS_SUCCESS, sizeof(now));
	case QUERY_INFORMATION:
		return query_information(irp, in, out);
	case QUERY_STATUS:
		return query_status(irp, in, out);
	}
	/* SET_INFORMATION too: when it is charged is up to Linux and the battery */
	return answer(irp, STATUS_INVALID_DEVICE_REQUEST, 0);
}

static NTSTATUS NTAPI open_close(PDEVICE_OBJECT dev, PIRP irp)
{
	(void)dev;
	return answer(irp, STATUS_SUCCESS, 0);
}

static NTSTATUS NTAPI refuse(PDEVICE_OBJECT dev, PIRP irp)
{
	(void)dev;
	return answer(irp, STATUS_INVALID_DEVICE_REQUEST, 0);
}

/* ---- The device ---- */

static const struct gb_devnode_own own = {
	.name = "Battery",
	.id = "ROOT\\GLASSBONE_BATTERY",
	.class_name = "Battery",
	.class_guid = { 0x72631e54U, 0x78a4U, 0x11d0U, { 0xbc, 0xf7, 0x00, 0xaa, 0x00, 0xb7, 0xb3, 0x2a } },
	.nt_name = "\\Device\\GlassboneBattery",
	.interfaces = (const struct gb_devnode_interface[]){ { { 0x72631e54U, 0x78a4U, 0x11d0U, { 0xbc, 0xf7, 0x00, 0xaa, 0x00, 0xb7, 0xb3, 0x2a } } } },
	.interface_count = 1,
};

static void make_device(void)
{
	WCHAR wide[MOST_TEXT];
	UNICODE_STRING name = { .Buffer = wide };
	PDEVICE_OBJECT made;
	struct gb_batteries b;

	lockdep_assert_held(&battery_lock);
	gb_power_batteries(&b);
	if (device || !b.present)
		return;
	name.Length = (USHORT)(gb_ascii_to_utf16(own.nt_name, wide, ARRAY_SIZE(wide)) * sizeof(WCHAR));
	name.MaximumLength = name.Length + sizeof(WCHAR);
	if (!NT_SUCCESS(gb_host_register_device(driver, 0, &name, FILE_DEVICE_BATTERY, 0, 0, &made)))
		return;
	made->Flags |= DO_BUFFERED_IO;
	made->Flags &= ~DO_DEVICE_INITIALIZING;
	if (!NT_SUCCESS(gb_devnode_make_own(made, &own))) {
		gb_host_unregister_device(made);
		return;
	}
	device = made;
}

void gb_battery_changed(void)
{
	if (!READ_ONCE(running))
		return;
	mutex_lock(&battery_lock);
	if (running)
		make_device();
	mutex_unlock(&battery_lock);
	gb_on_system_worker(look_on_worker, NULL);
}

int gb_battery_init(void)
{
	size_t i;

	BUILD_BUG_ON(sizeof(struct about) != 36 || sizeof(struct status) != 16 || sizeof(struct status_wanted) != 20);
	driver = kzalloc(sizeof(*driver), GFP_KERNEL);
	if (!driver)
		return -ENOMEM;
	driver->Type = 4; /* IO_TYPE_DRIVER */
	driver->Size = sizeof(*driver);
	for (i = 0; i < ARRAY_SIZE(driver->MajorFunction); i++)
		driver->MajorFunction[i] = (PVOID)refuse;
	driver->MajorFunction[IRP_MJ_CREATE] = (PVOID)open_close;
	driver->MajorFunction[IRP_MJ_CLEANUP] = (PVOID)open_close;
	driver->MajorFunction[IRP_MJ_CLOSE] = (PVOID)open_close;
	driver->MajorFunction[IRP_MJ_DEVICE_CONTROL] = (PVOID)control;
	mutex_lock(&battery_lock);
	make_device();
	WRITE_ONCE(running, true);
	mutex_unlock(&battery_lock);
	return 0;
}

void gb_battery_exit(void)
{
	mutex_lock(&battery_lock);
	WRITE_ONCE(running, false);
	mutex_unlock(&battery_lock);
	cancel_delayed_work_sync(&time_work);
	look_again(true);
	if (device) {
		gb_devnode_end_own(device, &own);
		device = NULL;
	}
	kfree(driver);
	driver = NULL;
}
