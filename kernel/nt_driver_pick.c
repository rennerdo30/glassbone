// SPDX-License-Identifier: GPL-2.0-only
/*
 * Which driver a new device gets, and what is written for it.
 *
 * The packages that came with Windows are prepared in the database of drivers (nt_driverdb.c): for every id that a package knows there
 * is the name of a configuration, and below that name is what has to be written to the registry. So a device that Windows brings a
 * driver for works without any program. All other packages have to be installed by setup, in programs.
 *
 *   DeviceIds\USB\Class_03                  input.inf = how it fits
 *   DriverInfFiles\input.inf                Active = the package
 *   DriverPackages\<package>\Descriptors\USB\Class_03          Configuration, Manufacturer, Description
 *   DriverPackages\<package>\Configurations\<configuration>    Service, and the keys Device, Driver, Properties, Services
 */
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/time.h>

#include "nt_cm.h"
#include "nt_driver_pick.h"
#include "nt_driverdb.h"
#include "nt_exports.h"
#include "nt_ob.h"

#define CONTROL_SET      "\\Registry\\Machine\\System\\CurrentControlSet\\"
#define PATH_CHARS       256U
#define TEXT_CHARS       256U
#define VALUE_FULL       1U
#define KEY_BASIC        0U
#define COPY_ROOM        0x10000U
#define DEEPEST          8U
#define MOST_DRIVERS     10000U
#define DRIVER_CLASS     8U  /* in the value "Version" of a package */
#define DRIVER_DATE      24U
#define DRIVER_VERSION   32U
#define VERSION_BYTES    48U
#define UNIX_IN_FILETIME 11644473600ULL
#define TICKS            10000000ULL

/* ---- Small things in the registry ---- */

static void write_text(const char *key, const char *value, const char *text)
{
	WCHAR *wide = kcalloc(TEXT_CHARS, sizeof(WCHAR), GFP_KERNEL);

	if (wide)
		gb_cm_write(key, value, GB_REG_SZ, wide, (gb_ascii_to_utf16(text, wide, TEXT_CHARS - 1) + 1) * sizeof(WCHAR));
	kfree(wide);
}

/* "" without the value */
static void read_text(const char *key, const char *value, char *out, size_t size)
{
	WCHAR *wide = kcalloc(TEXT_CHARS, sizeof(WCHAR), GFP_KERNEL);
	UNICODE_STRING text = { .Buffer = wide, .MaximumLength = TEXT_CHARS * sizeof(WCHAR) };

	out[0] = '\0';
	if (!wide)
		return;
	text.Length = (USHORT)(gb_cm_read(key, value, wide, (TEXT_CHARS - 1) * sizeof(WCHAR)) & ~1U);
	while (text.Length && !wide[text.Length / sizeof(WCHAR) - 1])
		text.Length -= sizeof(WCHAR);
	if (text.Length)
		gb_utf16_to_ascii(&text, out, size);
	kfree(wide);
}

static bool open_key(HANDLE root, const WCHAR *name, u32 chars, HANDLE *key)
{
	return NT_SUCCESS(gb_cm_open_key(root, name, chars, GB_OBJ_KERNEL_HANDLE | GB_OBJ_CASE_INSENSITIVE, key));
}

static bool open_path(const char *path, HANDLE *key)
{
	WCHAR *wide = kcalloc(PATH_CHARS, sizeof(WCHAR), GFP_KERNEL);
	const bool good = wide && open_key(NULL, wide, gb_ascii_to_utf16(path, wide, PATH_CHARS), key);

	kfree(wide);
	return good;
}

static bool has_key(const char *path)
{
	HANDLE key;

	if (!open_path(path, &key))
		return false;
	gb_ob_close_handle(key);
	return true;
}

struct value_info { /* KEY_VALUE_FULL_INFORMATION */
	u32 title, type, data_at, bytes, name_bytes;
	WCHAR name[];
};

struct basic_info { /* KEY_BASIC_INFORMATION */
	u64   written;
	u32   title, name_bytes;
	WCHAR name[];
};

/* All values and keys. One without a type and without data says that the value has to go. */
static void copy_key(HANDLE from, HANDLE to, unsigned int depth, u8 *room)
{
	const struct value_info *v = (const struct value_info *)room;
	const struct basic_info *k = (const struct basic_info *)room;
	HANDLE below, copy;
	u32 i, used;

	for (i = 0; NT_SUCCESS(gb_cm_enumerate_value(from, i, VALUE_FULL, room, COPY_ROOM, &used)); i++) {
		if (v->type == GB_REG_NONE && !v->bytes)
			gb_cm_delete_value(to, v->name, v->name_bytes / sizeof(WCHAR));
		else
			gb_cm_set_value(to, v->name, v->name_bytes / sizeof(WCHAR), v->type, room + v->data_at, v->bytes);
	}
	for (i = 0; depth && NT_SUCCESS(gb_cm_enumerate_key(from, i, KEY_BASIC, room, COPY_ROOM, &used)); i++) {
		const u32 chars = k->name_bytes / sizeof(WCHAR);

		if (!open_key(from, k->name, chars, &below))
			continue;
		if (NT_SUCCESS(gb_cm_create_key(to, k->name, chars, GB_OBJ_KERNEL_HANDLE | GB_OBJ_CASE_INSENSITIVE, NULL, 0, 0, &copy,
						NULL))) {
			copy_key(below, copy, depth - 1, room);
			gb_ob_close_handle(copy);
		}
		gb_ob_close_handle(below);
	}
}

static void copy_path(const char *package_key, const char *below, const char *to)
{
	char *path = kasprintf(GFP_KERNEL, "%s\\%s", package_key, below);
	u8 *room = kvmalloc(COPY_ROOM, GFP_KERNEL);
	HANDLE source, target;

	if (path && room && open_path(path, &source)) {
		if (NT_SUCCESS(gb_cm_make_key(to)) && open_path(to, &target)) {
			copy_key(source, target, DEEPEST, room);
			gb_ob_close_handle(target);
		}
		gb_ob_close_handle(source);
	}
	kvfree(room);
	kfree(path);
}

/* ---- The choice ---- */

struct search {
	const char *id;
	bool is_compatible;
	u32 place;
	struct gb_driver_choice *best;
	char package[GB_DRIVERDB_NAME], path[PATH_CHARS];
};

/*
 * The lower 16 bits of a driver's rank, as Microsoft documents them ("Identifier Score"), with the feature score above: a hardware id of
 * the device that is one of the INF file's wins over compatible ids, and the first id of a list over the later ones.
 */
static u32 rank_of(const struct search *s, const struct gb_driver_match *m)
{
	return (u32)m->score << 16 | (s->is_compatible ? 0x2000U : 0) | (m->is_compatible ? 0x1000U | min(m->place, 0xFU) << 8 : 0) |
	       min(s->place, 0xFFU);
}

static void consider(void *context, const char *inf, const struct gb_driver_match *m)
{
	struct search *s = context;
	struct gb_driver_choice *best = s->best;
	const u32 rank = rank_of(s, m);

	if (best->inf[0] && best->rank <= rank)
		return;
	snprintf(s->path, sizeof(s->path), "%s\\DriverInfFiles\\%s", m->database, inf);
	read_text(s->path, "Active", s->package, sizeof(s->package));
	if (!s->package[0])
		return;
	*best = (struct gb_driver_choice){ .rank = rank };
	strscpy(best->inf, inf, sizeof(best->inf));
	strscpy(best->id, s->id, sizeof(best->id));
	snprintf(best->package, sizeof(best->package), "%s\\DriverPackages\\%s", m->database, s->package);
	snprintf(s->path, sizeof(s->path), "%s\\Descriptors\\%s", best->package, s->id);
	read_text(s->path, "Configuration", best->section, sizeof(best->section));
	best->is_prepared = best->section[0];
}

static void look_for(struct search *s, const char *list, bool is_compatible)
{
	s->is_compatible = is_compatible;
	s->place = 0;
	for (; list && *list; list += strlen(list) + 1, s->place++) {
		s->id = list;
		gb_driverdb_each_match(list, consider, s);
	}
}

bool gb_driver_choose(const char *hardware, const char *compatible, struct gb_driver_choice *choice)
{
	struct search *s = kzalloc(sizeof(*s), GFP_KERNEL);

	memset(choice, 0, sizeof(*choice));
	if (!s)
		return false;
	s->best = choice;
	look_for(s, hardware, false);
	look_for(s, compatible, true);
	kfree(s);
	return choice->inf[0];
}

/* ---- The installation ---- */

/* "%stdmfg%" stands for a text of the package. */
static void package_text(const struct gb_driver_choice *c, const char *value, char *out, size_t size)
{
	char *key = kasprintf(GFP_KERNEL, "%s\\Descriptors\\%s", c->package, c->id), *strings = NULL, *word = NULL;
	size_t length;

	out[0] = '\0';
	if (key)
		read_text(key, value, out, size);
	length = strlen(out);
	if (length > 2 && out[0] == '%' && out[length - 1] == '%') {
		word = kstrndup(out + 1, length - 2, GFP_KERNEL);
		strings = kasprintf(GFP_KERNEL, "%s\\Strings", c->package);
		if (word && strings)
			read_text(strings, word, out, size);
	}
	kfree(word);
	kfree(strings);
	kfree(key);
}

/* The key that says about the driver what belongs to this device only: the one it has, or the next free number of the class */
static bool driver_key(const char *enum_key, const char *class, char *out, size_t size)
{
	char *path = kmalloc(PATH_CHARS, GFP_KERNEL);
	const size_t length = strlen(class);
	bool good = false;
	u32 i;

	read_text(enum_key, "Driver", out, size);
	if (!strncasecmp(out, class, length) && out[length] == '\\') {
		kfree(path);
		return true;
	}
	for (i = 0; path && !good && i < MOST_DRIVERS; i++) {
		snprintf(out, size, "%s\\%04u", class, i);
		snprintf(path, PATH_CHARS, CONTROL_SET "Control\\Class\\%s", out);
		good = !has_key(path);
	}
	kfree(path);
	return good;
}

static void note_driver(const char *key, const struct gb_driver_choice *c, const u8 *version, const char *description)
{
	char text[64];
	u16 numbers[4];
	struct tm date;
	u64 time;

	read_text(c->package, "Provider", text, sizeof(text));
	write_text(key, "ProviderName", text);
	write_text(key, "InfPath", c->inf);
	write_text(key, "InfSection", c->section);
	write_text(key, "MatchingDeviceId", c->id);
	write_text(key, "DriverDesc", description);
	memcpy(numbers, version + DRIVER_VERSION, sizeof(numbers));
	snprintf(text, sizeof(text), "%u.%u.%u.%u", numbers[3], numbers[2], numbers[1], numbers[0]);
	write_text(key, "DriverVersion", text);
	gb_cm_write(key, "DriverDateData", GB_REG_BINARY, version + DRIVER_DATE, sizeof(time));
	memcpy(&time, version + DRIVER_DATE, sizeof(time));
	time64_to_tm((time64_t)(time / TICKS) - (time64_t)UNIX_IN_FILETIME, 0, &date);
	snprintf(text, sizeof(text), "%d-%d-%ld", date.tm_mon + 1, date.tm_mday, date.tm_year + 1900);
	write_text(key, "DriverDate", text);
}

NTSTATUS gb_driver_configure(const char *instance, const struct gb_driver_choice *c)
{
	char *enum_key = kasprintf(GFP_KERNEL, CONTROL_SET "Enum\\%s", instance);
	char *section = kasprintf(GFP_KERNEL, "%s\\Configurations\\%s", c->package, c->section);
	char *key = kmalloc(PATH_CHARS, GFP_KERNEL), *text = kmalloc(TEXT_CHARS, GFP_KERNEL);
	u8 version[VERSION_BYTES] = { };
	NTSTATUS st = STATUS_INSUFFICIENT_RESOURCES;
	char class[48], driver[64];
	u32 flags = 0;

	if (!enum_key || !section || !key || !text)
		goto out;
	st = STATUS_OBJECT_NAME_NOT_FOUND;
	if (!c->is_prepared || !has_key(section) || gb_cm_read(c->package, "Version", version, sizeof(version)) < sizeof(version))
		goto out;
	snprintf(class, sizeof(class), "{%pUl}", version + DRIVER_CLASS);
	if (!driver_key(enum_key, class, driver, sizeof(driver)))
		goto out;
	snprintf(key, PATH_CHARS, CONTROL_SET "Control\\Class\\%s", driver);
	st = gb_cm_make_key(key);
	if (!NT_SUCCESS(st))
		goto out;
	copy_path(section, "Driver", key);
	package_text(c, "Description", text, TEXT_CHARS);
	note_driver(key, c, version, text);
	write_text(enum_key, "DeviceDesc", text);
	package_text(c, "Manufacturer", text, TEXT_CHARS);
	write_text(enum_key, "Mfg", text);
	write_text(enum_key, "ClassGUID", class);
	write_text(enum_key, "Driver", driver);

	snprintf(key, PATH_CHARS, "%s\\Device Parameters", enum_key);
	copy_path(section, "Device", key);
	snprintf(key, PATH_CHARS, "%s\\Properties", enum_key);
	copy_path(section, "Properties", key);
	copy_path(section, "Services", CONTROL_SET "Services");
	read_text(section, "Service", text, TEXT_CHARS);
	write_text(enum_key, "Service", text); /* "": the device does without a driver */
	gb_cm_read(section, "ConfigFlags", &flags, sizeof(flags));
	st = gb_cm_write(enum_key, "ConfigFlags", GB_REG_DWORD, &flags, sizeof(flags));
	pr_info("glassbone: %s: driver of %s, %s, for %s, service '%s'\n", instance, c->inf, c->section, c->id, text);
out:
	kfree(text);
	kfree(key);
	kfree(section);
	kfree(enum_key);
	return st;
}
