// SPDX-License-Identifier: GPL-2.0-only
/*
 * Power settings: what a program gets from PowerSettingRegisterNotification, GetPowerSettingValue and their relatives.
 *
 * Some of them are states: is the display on, is there a battery. They come from Linux. The others are settings of the active
 * power scheme, which are in the registry: what the user has chosen, else what Windows has as its default. A setting that is
 * neither is not there, and the caller is told so. Measured on Windows 11 with samples/power_settings.
 *
 * Each program gets a WNF name of its own for a setting, with the value: several parts of Explorer watch the same one, and each
 * gets it at once. States are told when they change. That a setting in the registry has changed is not told, a program sees it
 * when it asks again.
 */
#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/pid.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/uuid.h>

#include "nt_cm.h"
#include "nt_ob.h"
#include "nt_power_facts.h"
#include "nt_power_settings.h"
#include "nt_wnf.h"

#define CONDITIONS 3U /* mains, battery, hot */

/* ---- States ---- */

enum state {
	ALWAYS_OFF,
	ALWAYS_ON,
	DISPLAY_ON,
	USER_IS_THERE,
	POWER_SOURCE,
	BATTERY_PERCENT,
	BATTERY_COUNT,
	SCHEME,
	PERSONALITY,
};

#define SETTING(a, b, c, ...) GUID_INIT(a, b, c, __VA_ARGS__)

static const struct {
	guid_t guid;
	enum state state;
} states[] = {
	{ SETTING(0x6fe69556, 0x704a, 0x47a0, 0x8f, 0x24, 0xc2, 0x8d, 0x93, 0x6f, 0xda, 0x47), DISPLAY_ON }, /* console */
	{ SETTING(0x2b84c20e, 0xad23, 0x4ddf, 0x93, 0xdb, 0x05, 0xff, 0xbd, 0x7e, 0xfc, 0xa5), DISPLAY_ON }, /* session */
	{ SETTING(0x02731015, 0x4510, 0x4526, 0x99, 0xe6, 0xe5, 0xa1, 0x7e, 0xbd, 0x1a, 0xea), DISPLAY_ON }, /* monitor */
	{ SETTING(0x3c0f4548, 0xc03f, 0x4c4d, 0xb9, 0xf2, 0x23, 0x7e, 0xde, 0x68, 0x63, 0x76), USER_IS_THERE }, /* session */
	{ SETTING(0x786e8a1d, 0xb427, 0x4344, 0x92, 0x07, 0x09, 0xe7, 0x0b, 0xdc, 0xbe, 0xa9), USER_IS_THERE }, /* anywhere */
	{ SETTING(0x5d3e9a59, 0xe9d5, 0x4b00, 0xa6, 0xbd, 0xff, 0x34, 0xff, 0x51, 0x65, 0x48), POWER_SOURCE },
	{ SETTING(0xa7ad8041, 0xb45a, 0x4cae, 0x87, 0xa3, 0xee, 0xcb, 0xb4, 0x68, 0xa9, 0xe1), BATTERY_PERCENT },
	{ SETTING(0xe00958c0, 0xc213, 0x4ace, 0xac, 0x77, 0xfe, 0xcc, 0xed, 0x2e, 0xee, 0xa5), ALWAYS_OFF }, /* saving */
	{ SETTING(0x550e8400, 0xe29b, 0x41d4, 0xa7, 0x16, 0x44, 0x66, 0x55, 0x44, 0x00, 0x00), ALWAYS_OFF }, /* saving, new */
	{ SETTING(0x1e626b4e, 0xcf04, 0x4f8d, 0x9c, 0xc7, 0xc9, 0x7c, 0x5b, 0x0f, 0x23, 0x91), ALWAYS_OFF }, /* mixed reality */
	/* Its name is not public. Many programs watch it, and Windows 11 says 0. */
	{ SETTING(0xe1233993, 0xeaa4, 0x470f, 0x9d, 0xe7, 0xa3, 0x51, 0xc1, 0xb6, 0xfb, 0x71), ALWAYS_OFF },
	{ SETTING(0x0e24ce38, 0xc393, 0x4742, 0xbd, 0xb1, 0x74, 0x4f, 0x4b, 0x9e, 0xe0, 0x8e), ALWAYS_ON }, /* active session */
	{ SETTING(0x7d263f15, 0xfca4, 0x49e5, 0x85, 0x4b, 0xa9, 0xf2, 0xbf, 0xbd, 0x5c, 0x24), BATTERY_COUNT },
	{ SETTING(0x31f9f286, 0x5084, 0x42fe, 0xb7, 0x20, 0x2b, 0x02, 0x64, 0x99, 0x37, 0x63), SCHEME },
	{ SETTING(0x245d8541, 0x3943, 0x4422, 0xb0, 0x25, 0x13, 0xa7, 0x84, 0xf6, 0x79, 0xb7), PERSONALITY },
};

/* The schemes that every Windows has. They are their own personality; for any other one that is the balanced one. */
static const guid_t balanced = SETTING(0x381b4222, 0xf694, 0x41f0, 0x96, 0x85, 0xff, 0x5b, 0xb2, 0x60, 0xdf, 0x2e);
static const guid_t performance = SETTING(0x8c5e7fda, 0xe8bf, 0x4a96, 0x9a, 0x85, 0xa6, 0xe2, 0x3a, 0x8c, 0x63, 0x5c);
static const guid_t saver = SETTING(0xa1841308, 0x3541, 0x4fab, 0xbc, 0x81, 0xf7, 0x15, 0x56, 0xf2, 0x0b, 0x4a);

struct value {
	u32 stamp, size;
	u8 data[GB_POWER_GUID_LEN];
};

static void set_u32(struct value *v, u32 value)
{
	v->size = sizeof(value);
	memcpy(v->data, &value, sizeof(value));
}

/* ---- The registry ---- */

#define POWER_KEY    "\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\Power\\"
#define SCHEMES_KEY  POWER_KEY "User\\PowerSchemes"
#define SETTINGS_KEY POWER_KEY "PowerSettings"
#define POLICIES_KEY "\\Registry\\Machine\\SOFTWARE\\Policies\\Microsoft\\Power\\PowerSettings"
#define KEY_ROOM     320U
#define NAME_CHARS   UUID_STRING_LEN

static void active_scheme(guid_t *scheme)
{
	WCHAR wide[NAME_CHARS + 1] = { };
	char text[NAME_CHARS + 1] = "";
	u32 i;

	*scheme = balanced;
	if (gb_cm_read(SCHEMES_KEY, "ActivePowerScheme", wide, NAME_CHARS * sizeof(WCHAR)) < NAME_CHARS * sizeof(WCHAR))
		return;
	for (i = 0; i < NAME_CHARS; i++)
		text[i] = wide[i] < 0x80 ? (char)wide[i] : '?';
	guid_parse(text, scheme);
}

static bool read_index(const char *key, const char *name, struct value *v)
{
	u32 value;

	if (gb_cm_read(key, name, &value, sizeof(value)) != sizeof(value))
		return false;
	set_u32(v, value);
	return true;
}

/* Below the group, or "" for a setting without one. What comes later counts more. */
static bool from_group(const char *group, const guid_t *setting, const guid_t *scheme, struct value v[CONDITIONS])
{
	char *key = kmalloc(KEY_ROOM, GFP_KERNEL);
	bool mains = false, battery = false;
	u32 i;

	if (!key)
		return false;
	for (i = 0; i < 3; i++) {
		if (i == 0)
			snprintf(key, KEY_ROOM, SETTINGS_KEY "\\%s%pUl\\DefaultPowerSchemeValues\\%pUl", group, setting, scheme);
		else if (i == 1)
			snprintf(key, KEY_ROOM, SCHEMES_KEY "\\%pUl\\%s%pUl", scheme, group, setting);
		else
			snprintf(key, KEY_ROOM, POLICIES_KEY "\\%pUl", setting);
		if (i == 2 && !mains && !battery)
			break; /* a policy alone makes no setting */
		mains |= read_index(key, "ACSettingIndex", &v[0]);
		battery |= read_index(key, "DCSettingIndex", &v[1]);
	}
	kfree(key);
	if (!mains && !battery)
		return false;
	if (!mains)
		v[0] = v[1];
	if (!battery)
		v[1] = v[0];
	v[2] = v[1];
	return true;
}

static bool from_registry(const guid_t *setting, struct value v[CONDITIONS])
{
	static const WCHAR groups[] = L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\Power\\PowerSettings";
	struct { /* KEY_BASIC_INFORMATION */
		u64 written;
		u32 title, name_bytes;
		WCHAR name[NAME_CHARS + 4];
	} __packed about;
	guid_t scheme;
	bool found = false;
	HANDLE h;
	u32 i, needed;

	if (!NT_SUCCESS(gb_cm_open_key(NULL, groups, ARRAY_SIZE(groups) - 1, GB_OBJ_CASE_INSENSITIVE | GB_OBJ_KERNEL_HANDLE, &h)))
		return false;
	active_scheme(&scheme);
	found = from_group("", setting, &scheme, v);
	for (i = 0; !found; i++) { /* about a dozen groups */
		const NTSTATUS st = gb_cm_enumerate_key(h, i, 0, (u8 *)&about, sizeof(about), &needed);
		char group[NAME_CHARS + 2];
		u32 k;

		if (st == STATUS_NO_MORE_ENTRIES || (!NT_SUCCESS(st) && st != STATUS_BUFFER_OVERFLOW && st != STATUS_BUFFER_TOO_SMALL))
			break;
		if (!NT_SUCCESS(st) || about.name_bytes != NAME_CHARS * sizeof(WCHAR))
			continue; /* no group */
		for (k = 0; k < NAME_CHARS; k++)
			group[k] = about.name[k] < 0x80 ? (char)about.name[k] : '?';
		group[k++] = '\\';
		group[k] = '\0';
		found = from_group(group, setting, &scheme, v);
	}
	gb_ob_close_handle(h);
	return found;
}

/* ---- The value of a setting ---- */

static bool state_value(enum state state, struct value *v)
{
	struct gb_batteries b;
	guid_t scheme;

	switch (state) {
	case DISPLAY_ON: /* Linux decides when the display goes off, and nobody sees Windows' picture then */
		set_u32(v, 1);
		return true;
	case USER_IS_THERE:
		set_u32(v, 0); /* PowerUserPresent */
		return true;
	case POWER_SOURCE:
		gb_power_batteries(&b);
		set_u32(v, b.mains ? 0 : 1); /* PoAc, PoDc */
		return true;
	case BATTERY_PERCENT:
		gb_power_batteries(&b);
		set_u32(v, gb_power_battery_percent(&b));
		return b.present;
	case BATTERY_COUNT:
		gb_power_batteries(&b);
		set_u32(v, b.present);
		return true;
	case ALWAYS_OFF:
	case ALWAYS_ON:
		set_u32(v, state == ALWAYS_ON);
		return true;
	case SCHEME:
	case PERSONALITY:
		active_scheme(&scheme);
		if (state == PERSONALITY && !guid_equal(&scheme, &performance) && !guid_equal(&scheme, &saver))
			scheme = balanced;
		v->size = sizeof(scheme);
		memcpy(v->data, &scheme, sizeof(scheme));
		return true;
	}
	return false;
}

static bool find_values(const u8 guid[GB_POWER_GUID_LEN], struct value v[CONDITIONS])
{
	guid_t setting;
	bool found = false, is_state = false;
	u32 i;

	memset(v, 0, CONDITIONS * sizeof(*v));
	import_guid(&setting, guid);
	for (i = 0; i < ARRAY_SIZE(states); i++) {
		if (guid_equal(&states[i].guid, &setting)) {
			is_state = true;
			found = state_value(states[i].state, &v[0]);
			v[1] = v[2] = v[0];
		}
	}
	return is_state ? found : from_registry(&setting, v);
}

NTSTATUS gb_power_setting_now(const u8 guid[GB_POWER_GUID_LEN], u8 *value, u32 *size)
{
	struct value v[CONDITIONS];
	struct gb_batteries b;

	if (!find_values(guid, v))
		return STATUS_INVALID_PARAMETER;
	gb_power_batteries(&b);
	*size = v[!b.mains].size;
	memcpy(value, v[!b.mains].data, *size);
	return STATUS_SUCCESS;
}

NTSTATUS gb_power_setting_value(const u8 guid[GB_POWER_GUID_LEN], u8 out[GB_POWER_SETTING_MAX], u32 *size)
{
	struct value v[CONDITIONS];
	u32 i, at = 0;

	if (!find_values(guid, v))
		return STATUS_INVALID_PARAMETER;
	for (i = 0; i < CONDITIONS; i++) {
		v[i].stamp = 1;
		memcpy(out + at, &v[i], 8 + v[i].size);
		at += 8 + v[i].size;
	}
	*size = at;
	return STATUS_SUCCESS;
}

/* ---- What the power manager tells everybody ---- */

/*
 * States with public names (WNF_PO_...). Whoever watches one waits until something is said: the audio service plays nothing
 * before it has read that sound is allowed. The values are those of Windows 11 on a computer that is awake.
 */
void gb_power_say_states(void)
{
	static const struct {
		u64 name;
		u8 size;
		u8 data[12];
	} states[] = {
		{ 0x41c6013da3bde075ULL, 4, { 1 } },                                              /* STANDBY_AUDIO_POLICY: allowed */
		{ 0x41c6013da3bcd875ULL, 4, { 100 } },                                            /* BRIGHTNESS_ALS_OFFSET: no change */
		{ 0x41c6013da3bc6075ULL, 8, { 255, 255, 255, 255, 255, 255, 255, 255 } },         /* CHARGE_ESTIMATE: unknown */
		{ 0x41c6013da3bc5075ULL, 8, { 255, 255, 255, 255, 255, 255, 255, 255 } },         /* DISCHARGE_ESTIMATE: unknown */
		{ 0x41c6013da3bc2875ULL, 12, { 2 } },                                             /* ENERGY_SAVER_SETTING */
		{ 0x41c6013da3bc2075ULL, 8, { 1, 0, 0, 0, 255, 255, 255, 255 } },                 /* ENERGY_SAVER_STATE: off */
		{ 0x41c6013da3bd2875ULL, 1, { 0 } },                                              /* OPPORTUNISTIC_CS */
		{ 0x41c6013da3bca075ULL, 4, { 1 } },                                              /* PRIMARY_DISPLAY_VISIBLE_STATE */
		{ 0x41c6013da3bce075ULL, 1, { 1 } },                                              /* VIDEO_INITIALIALIZED */
	};
	u32 i;

	for (i = 0; i < ARRAY_SIZE(states); i++)
		(void)gb_wnf_update_kernel(&states[i].name, states[i].data, states[i].size, NULL, 0, 0, false);
	gb_power_say_display_wanted(false);
}

/* WNF_PO_DISPLAY_REQUEST_ACTIVE: some program wants the screen to stay on. */
void gb_power_say_display_wanted(bool wanted)
{
	static const u64 name = 0x41c6013da3bc7835ULL;
	const u8 value = wanted;

	(void)gb_wnf_update_kernel(&name, &value, sizeof(value), NULL, 0, 0, false);
}

/* ---- Names to watch ---- */

struct watched {
	struct list_head node;
	struct pid *owner;
	u64 exec_id;
	bool has_guid;
	u8 guid[GB_POWER_GUID_LEN];
	u64 name;
	u8 data[GB_POWER_SETTING_MAX];
	u32 size;
	bool looked_at;
};

static DEFINE_SPINLOCK(watched_lock);
static LIST_HEAD(watched_settings);

#define STATE_OF_A_PROCESS 3U /* WNF_STATE_NAME_LIFETIME, WNF_DATA_SCOPE */
#define FOR_THE_MACHINE    4U

static void publish(u64 name, const u8 *data, u32 size)
{
	(void)gb_wnf_update_kernel(&name, data, size, NULL, 0, 0, false);
}

static struct watched *find_own(const u8 *guid)
{
	const struct pid *own = task_tgid(current);
	const u64 exec_id = READ_ONCE(current->self_exec_id);
	struct watched *w;

	list_for_each_entry(w, &watched_settings, node)
		if (w->owner == own && w->exec_id == exec_id && w->has_guid == !!guid &&
		    (!guid || !memcmp(w->guid, guid, GB_POWER_GUID_LEN)))
			return w;
	return NULL;
}

static void end_watched(struct watched *w)
{
	(void)gb_wnf_delete_kernel(&w->name);
	put_pid(w->owner);
	kfree(w);
}

NTSTATUS gb_power_setting_name(const u8 *guid, u64 *name)
{
	struct watched *w, *old;
	unsigned long flags;
	NTSTATUS st;

	spin_lock_irqsave(&watched_lock, flags);
	old = find_own(guid);
	if (old)
		*name = old->name;
	spin_unlock_irqrestore(&watched_lock, flags);
	if (old)
		return STATUS_SUCCESS;

	w = kzalloc(sizeof(*w), GFP_KERNEL);
	if (!w)
		return STATUS_NO_MEMORY;
	if (guid && !NT_SUCCESS(gb_power_setting_value(guid, w->data, &w->size))) {
		kfree(w);
		return STATUS_NOT_FOUND;
	}
	st = gb_wnf_create_kernel(&w->name, STATE_OF_A_PROCESS, FOR_THE_MACHINE, false, NULL, GB_POWER_SETTING_MAX, NULL);
	if (!NT_SUCCESS(st)) {
		kfree(w);
		return st;
	}
	w->owner = get_pid(task_tgid(current));
	w->exec_id = READ_ONCE(current->self_exec_id);
	w->has_guid = guid;
	if (guid)
		memcpy(w->guid, guid, GB_POWER_GUID_LEN);
	if (w->size)
		publish(w->name, w->data, w->size);

	spin_lock_irqsave(&watched_lock, flags);
	old = current->flags & PF_EXITING ? NULL : find_own(guid);
	if (old || current->flags & PF_EXITING) {
		if (old)
			*name = old->name;
		spin_unlock_irqrestore(&watched_lock, flags);
		end_watched(w);
		return old ? STATUS_SUCCESS : STATUS_PROCESS_IS_TERMINATING;
	}
	list_add_tail(&w->node, &watched_settings);
	*name = w->name;
	spin_unlock_irqrestore(&watched_lock, flags);
	return STATUS_SUCCESS;
}

/* Looks at one state after the other. A setting of the registry has no news. */
void gb_power_settings_changed(void)
{
	u8 data[GB_POWER_SETTING_MAX], guid[GB_POWER_GUID_LEN];
	struct watched *w;
	unsigned long flags;
	u64 name = 0;
	u32 size;

	spin_lock_irqsave(&watched_lock, flags);
	list_for_each_entry(w, &watched_settings, node)
		w->looked_at = !w->has_guid;
	spin_unlock_irqrestore(&watched_lock, flags);
	for (;;) {
		bool found = false, news = false;

		spin_lock_irqsave(&watched_lock, flags);
		list_for_each_entry(w, &watched_settings, node) {
			if (!w->looked_at) {
				w->looked_at = found = true;
				name = w->name;
				memcpy(guid, w->guid, sizeof(guid));
				break;
			}
		}
		spin_unlock_irqrestore(&watched_lock, flags);
		if (!found)
			return;
		if (!NT_SUCCESS(gb_power_setting_value(guid, data, &size)))
			continue;
		spin_lock_irqsave(&watched_lock, flags);
		list_for_each_entry(w, &watched_settings, node) {
			if (w->name == name && (w->size != size || memcmp(w->data, data, size))) {
				memcpy(w->data, data, size);
				w->size = size;
				news = true;
			}
		}
		spin_unlock_irqrestore(&watched_lock, flags);
		if (news)
			publish(name, data, size);
	}
}

static void end_all(struct list_head *gone)
{
	struct watched *w, *next;

	list_for_each_entry_safe(w, next, gone, node)
		end_watched(w);
}

void gb_power_process_exit(struct pid *owner, u64 exec_id)
{
	struct watched *w, *next;
	unsigned long flags;
	LIST_HEAD(gone);

	if (!owner)
		return;
	spin_lock_irqsave(&watched_lock, flags);
	list_for_each_entry_safe(w, next, &watched_settings, node)
		if (w->owner == owner && w->exec_id == exec_id)
			list_move_tail(&w->node, &gone);
	spin_unlock_irqrestore(&watched_lock, flags);
	end_all(&gone);
}

void gb_power_settings_exit(void)
{
	unsigned long flags;
	LIST_HEAD(gone);

	spin_lock_irqsave(&watched_lock, flags);
	list_splice_init(&watched_settings, &gone);
	spin_unlock_irqrestore(&watched_lock, flags);
	end_all(&gone);
}
