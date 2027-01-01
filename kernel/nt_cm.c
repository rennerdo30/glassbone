// SPDX-License-Identifier: GPL-2.0-only
/*
 * The configuration manager of the glassbone NT kernel (docs/KERNEL.md, K5).
 *
 * Booting loads the machine hives of the installation and mounts them under
 * \REGISTRY\MACHINE and \REGISTRY\USER\.DEFAULT; changes live in the overlay
 * (cm_overlay.c), journaled next to the hives. Keys are objects of type
 * "Key" whose body holds the key's canonical path (CurrentControlSet
 * resolved) and its hive cell, if the hive has the key.
 *
 * The system services serve programs (user-mode buffers); the Zw* exports
 * serve drivers (kernel buffers). Both run the same operations.
 */
#include <linux/kernel.h>
#include <linux/atomic.h>
#include <linux/completion.h>
#include <linux/ctype.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/hashtable.h>
#include <linux/list.h>
#include <linux/mm.h>
#include <linux/namei.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/sizes.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/rwsem.h>
#include <linux/cpumask.h>
#include <asm/processor.h>
#include <asm/tsc.h>

#include "nt_cm.h"
#include "nt_time_zone.h"
#include "nt_codepage.h"
#include "nt_etw.h"
#include "nt_feature.h"
#include "nt_file_attrs.h"
#include "cm_hive.h"
#include "cm_hive_write.h"
#include "cm_journal.h"
#include "cm_overlay.h"
#include "nt_tm.h"
#include "nt_volume.h"
#include "nt_file.h"
#include "nt_ke.h"
#include "nt_lookup.h"
#include "nt_nls.h"
#include "nt_ob.h"
#include "nt_ps.h"
#include "nt_root.h"
#include "nt_services.h"
#include "nt_se.h"
#include "nt_exports.h"
#include "nt_wow64.h"
#include "driver_host.h"
#include "../include/glassbone_uapi.h"
#include "nt_caller.h"

#define GB_CM_MAX_PATH   GB_CMO_PATH_CHARS
#define GB_CM_MOUNT_PATH 512 /* the longest path of a hive's root */
#define GB_CM_MAX_VALUE_NAME 16383
#define GB_CM_MAX_NAME   256
#define GB_CM_MAX_MOUNTS 256 /* most of them app hives */
#define GB_CM_LINUX_PATH 640
#define GB_CM_CCS_MAX    999

/* KEY_INFORMATION_CLASS */
#define GB_KEY_BASIC  0
#define GB_KEY_NODE   1
#define GB_KEY_FULL   2
#define GB_KEY_NAME   3
#define GB_KEY_CACHED 4
#define GB_KEY_FLAGS          5
#define GB_KEY_VIRTUALIZATION 6
#define GB_KEY_HANDLE_TAGS    7
#define GB_KEY_TRUST          8
#define GB_KEY_LAYER          9
#define GB_KEY_FLAGS_SIZE     12
/* KEY_VALUE_INFORMATION_CLASS */
#define GB_KV_BASIC           0
#define GB_KV_FULL            1
#define GB_KV_PARTIAL         2
#define GB_KV_FULL_ALIGN64    3
#define GB_KV_PARTIAL_ALIGN64 4

/* Header sizes of the information structures */
#define GB_KEY_BASIC_HDR    0x10
#define GB_KEY_NODE_HDR     0x18
#define GB_KEY_FULL_HDR     0x2c
#define GB_KEY_NAME_HDR     0x04
#define GB_KEY_CACHED_HDR   0x28
#define GB_KV_BASIC_HDR     0x0c
#define GB_KV_FULL_HDR      0x14
#define GB_KV_PARTIAL_HDR   0x0c
#define GB_KV_PARTIAL64_HDR 0x08

#define GB_REG_LINK                6U
#define GB_CM_MAX_LINK_DEPTH       16U
#ifndef STATUS_OBJECT_PATH_INVALID
#define STATUS_OBJECT_PATH_INVALID ((NTSTATUS)0xC0000039L)
#endif
#ifndef STATUS_PENDING
#define STATUS_PENDING             ((NTSTATUS)0x00000103L)
#endif
#ifndef STATUS_NOTIFY_CLEANUP
#define STATUS_NOTIFY_CLEANUP      ((NTSTATUS)0x0000010BL)
#endif
#ifndef STATUS_NOTIFY_ENUM_DIR
#define STATUS_NOTIFY_ENUM_DIR     ((NTSTATUS)0x0000010CL)
#endif
#ifndef STATUS_ALERTED
#define STATUS_ALERTED             ((NTSTATUS)0x00000101L)
#endif
#ifndef STATUS_CANCELLED
#define STATUS_CANCELLED           ((NTSTATUS)0xC0000120L)
#endif

#define GB_REG_NOTIFY_CHANGE_NAME       0x00000001U
#define GB_REG_NOTIFY_CHANGE_ATTRIBUTES 0x00000002U
#define GB_REG_NOTIFY_CHANGE_LAST_SET   0x00000004U
#define GB_REG_NOTIFY_CHANGE_SECURITY   0x00000008U
#define GB_REG_NOTIFY_CHANGE_MASK       0x0000000FU

/* NtCreateKey / NtOpenKeyEx options and dispositions */
#define GB_REG_OPTION_VOLATILE     0x00000001U
#define GB_REG_OPTION_CREATE_LINK  0x00000002U
#define GB_REG_OPTION_OPEN_LINK    0x00000008U
#define GB_REG_CREATED_NEW_KEY     1
#define GB_REG_OPENED_EXISTING_KEY 2

/* NtLoadKeyEx flags */
#define GB_REG_APP_HIVE            0x00000010U
#define GB_REG_PROCESS_PRIVATE     0x00000020U
#define GB_REG_OPEN_READ_ONLY      0x00002000U
/* NtUnloadKey2: also with open keys, which are dead then */
#define GB_REG_FORCE_UNLOAD        0x00000001U

/* NtSaveKeyEx formats */
#define GB_REG_STANDARD_FORMAT     1U
#define GB_REG_LATEST_FORMAT       2U
#define GB_REG_NO_COMPRESSION      4U

#define GB_CM_BACKUP_PRIVILEGE     17ULL
#define GB_CM_FILE_WRITE_DATA      0x00000002U
#define GB_CM_NEW_FILE_MODE        0644

#define STATUS_REGISTRY_CORRUPT    ((NTSTATUS)0xC000014CL)
#define STATUS_REGISTRY_IO_FAILED  ((NTSTATUS)0xC000014DL)
#define STATUS_NOT_REGISTRY_FILE   ((NTSTATUS)0xC000015CL)

/*
 * A hive loaded from a file after the boot. The mount and every key object have a reference.
 *
 * Those of users and the like (NtLoadKey) stay until somebody unloads them. Meanwhile their
 * changes are in a log next to the file.
 * Those of programs (RegLoadAppKey) are reached through handles only, not by name. They have no
 * log and go away with the last handle.
 */
struct gb_cm_loaded {
	refcount_t   refs;
	atomic_t     keys;       /* key objects */
	struct file *file;       /* also tells when the same file is loaded again */
	char        *path;       /* of the file; NULL for an app hive */
	bool         is_app;
	bool         is_private; /* shared with nobody, not even in the same process */
	bool         read_only;
	bool         has_log;
};

/* Next to the file of a hive */
#define GB_CM_LOG_SUFFIX  ".gblog" /* the changes since the file was written */
#define GB_CM_NEXT_SUFFIX ".gbnew" /* the file's next version, until it is in place */
static const char gb_cm_next_done[8] = { 'G', 'B', 'S', 'A', 'V', 'E', 'D', '1' }; /* its last bytes */

struct gb_cm_mount {
	struct gb_cm_loaded *from; /* NULL for the hives of the boot */
	WCHAR           path[GB_CM_MOUNT_PATH];
	size_t          chars;
	struct gb_hive *hive;
	u32             control_set;        /* SYSTEM: cell CurrentControlSet links to */
	WCHAR           ccs_name[16];       /* e.g. ControlSet001 */
	size_t          ccs_chars;
	bool            dynamic;
};

/*
 * Body of a Key object, and what a path means at some moment. An object remembers what was found out about its path, so that a
 * question about an open key needs no search. That holds until a key or a hive goes away (gb_cm_generation).
 */
struct gb_cm_key {
	struct gb_tx   *tx;      /* of an object: the transaction it belongs to, referenced */
	struct gb_cmo_layer *layer; /* of a resolved path: whose changes it was found with */
	struct gb_hive *hive;    /* the mount's hive; NULL above the hives */
	u32             cell;    /* the hive's copy, GB_HCELL_NIL when only the overlay has it */
	struct gb_cm_loaded *from; /* the mount's */
	bool            is_volatile;
	bool            is_link; /* opened/created as the symbolic link key itself */
	size_t          chars;
	WCHAR          *path;

	/* Of an object: */
	u64             generation; /* when this was found out */
	bool            is_dead;    /* the key was deleted. A new one of the same name is another key. */
	u32             handle_tags; /* a program's own marks, for all handles of the object */
	struct list_head objects;   /* in gb_cm_key_objects */
	struct hlist_node by_path;  /* in gb_cm_objects */
	/* Who wants to hear of changes (under gb_cm_watch_lock). The first request says of which, for good. */
	struct list_head watches;
	u32             watch_filter;
	bool            watch_tree;
	bool            changed;    /* since the last request, while nobody waited */

	WCHAR           room[];     /* of one that is no object: for the path */
};

static DECLARE_RWSEM(gb_cm_lock);
static char gb_cm_system_root[GLASSBONE_MAX_WIN_PATH];
static u32 gb_cm_booted; /* hives of the boot, once all of it is there */
static struct gb_cm_mount gb_cm_mounts[GB_CM_MAX_MOUNTS];
static unsigned int gb_cm_mount_count;
static POBJECT_TYPE gb_cm_key_type;

/*
 * All key objects. Renaming a key changes the paths of the objects at and below it, with this lock
 * and gb_cm_lock (write) held; who holds neither may not look at the path of an object.
 */
static DEFINE_SPINLOCK(gb_cm_path_lock);
static LIST_HEAD(gb_cm_key_objects);
#define GB_CM_OBJECT_BITS 12
static DEFINE_HASHTABLE(gb_cm_objects, GB_CM_OBJECT_BITS); /* by the path */
static u64 gb_cm_generation = 1; /* under gb_cm_lock */

/* Under gb_cm_lock (write): something is not where it was. */
static void gb_cm_forget_places(void)
{
	gb_cm_generation++;
}

/* For working with a path, with room for the longest one. Free it with kfree. */
static struct gb_cm_key *gb_cm_scratch(void)
{
	struct gb_cm_key *k = kmalloc(struct_size(k, room, GB_CM_MAX_PATH), GFP_KERNEL);

	BUILD_BUG_ON(sizeof(*k) + GB_CM_MAX_PATH * sizeof(WCHAR) > SZ_4K);
	if (k) {
		memset(k, 0, sizeof(*k));
		k->cell = GB_HCELL_NIL;
		k->path = k->room;
	}
	return k;
}

/* What @from means, in a scratch key */
static void gb_cm_copy(struct gb_cm_key *to, const struct gb_cm_key *from)
{
	to->tx = NULL;
	to->layer = from->layer;
	to->hive = from->hive;
	to->cell = from->cell;
	to->from = from->from;
	to->is_volatile = from->is_volatile;
	to->is_link = from->is_link;
	to->chars = from->chars;
	memcpy(to->path, from->path, from->chars * sizeof(WCHAR));
}

const char *gb_cm_get_system_root(void)
{
	return gb_cm_system_root[0] ? gb_cm_system_root : NULL;
}

/* Keys above the hives */
static const WCHAR *const gb_cm_virtual[] = {
	L"\\REGISTRY", L"\\REGISTRY\\MACHINE", L"\\REGISTRY\\USER",
};

static size_t gb_wlen(const WCHAR *s)
{
	size_t n = 0;

	while (s[n])
		n++;
	return n;
}

/* Whether `prefix` is `s` or a leading run of whole components of it */
static bool gb_prefix_ci(const WCHAR *s, size_t n, const WCHAR *prefix, size_t pn)
{
	size_t i;

	if (pn > n || (pn < n && s[pn] != '\\'))
		return false;
	for (i = 0; i < pn; i++)
		if (gb_upcase_wchar(s[i]) != gb_upcase_wchar(prefix[i]))
			return false;
	return true;
}

static bool gb_eq_ci(const WCHAR *a, size_t an, const WCHAR *b, size_t bn)
{
	return an == bn && gb_prefix_ci(a, an, b, bn);
}

/* ---- Resolution ---- */

static bool gb_cm_canonicalize_virtual(WCHAR *p, size_t n)
{
	size_t i;

	for (i = 0; i < ARRAY_SIZE(gb_cm_virtual); i++) {
		size_t vn = gb_wlen(gb_cm_virtual[i]);

		if (gb_eq_ci(p, n, gb_cm_virtual[i], vn)) {
			memcpy(p, gb_cm_virtual[i], vn * sizeof(WCHAR));
			return true;
		}
	}
	return false;
}

static bool gb_cm_read_link_target(const struct gb_cmo_layer *layer, const WCHAR *path,
				   size_t chars, const struct gb_hive *hive, u32 cell,
				   WCHAR *target, size_t *out_chars)
{
	static const WCHAR sym_val[] = L"SymbolicLinkValue";
	struct gb_cmo_value_ref r;
	struct gb_hive_value hv;
	size_t tchars = 0;

	switch (gb_cmo_get_value(layer, path, chars, sym_val, ARRAY_SIZE(sym_val) - 1, &r)) {
	case GB_CMO_DELETED:
		return false;
	case GB_CMO_PRESENT:
		if (r.type != GB_REG_LINK || !r.data || r.len < sizeof(WCHAR) || (r.len & 1))
			return false;
		tchars = r.len / sizeof(WCHAR);
		if (tchars >= GB_CM_MAX_PATH)
			return false;
		memcpy(target, r.data, r.len);
		break;
	default:
		if (!hive || cell == GB_HCELL_NIL ||
		    !gb_hive_find_value(hive, cell, sym_val, ARRAY_SIZE(sym_val) - 1, &hv))
			return false;
		if (hv.type != GB_REG_LINK || hv.data_len < sizeof(WCHAR) || (hv.data_len & 1))
			return false;
		tchars = hv.data_len / sizeof(WCHAR);
		if (tchars >= GB_CM_MAX_PATH)
			return false;
		if (gb_hive_value_data(hive, &hv, (u8 *)target, hv.data_len) != hv.data_len)
			return false;
		break;
	}
	/* Per WDK, REG_LINK values are typically not NUL-terminated; trim defensively if present. */
	while (tchars > 0 && target[tchars - 1] == 0)
		tchars--;
	while (tchars > 1 && target[tchars - 1] == '\\')
		tchars--;
	if (!tchars || target[0] != '\\')
		return false;
	*out_chars = tchars;
	return true;
}

/*
 * Resolves a key path into `key` with the canonical path (CurrentControlSet
 * and REG_LINK symbolic links resolved) and the hive cell. A key exists when
 * the hive has it and no deletion hides it, or when the overlay created it.
 * When `open_link` is true (OBJ_OPENLINK), a final symbolic link component is
 * opened as itself instead of being followed. `layer` holds the changes of the
 * transaction that asks, or is NULL.
 */
static NTSTATUS gb_cm_resolve_opts(struct gb_cmo_layer *layer, const WCHAR *in, size_t chars,
				   bool open_link, struct gb_cm_key *key)
{
	static const WCHAR ccs[] = L"CurrentControlSet";
	static const WCHAR s1518[] = L"\\REGISTRY\\USER\\S-1-5-18";
	static const WCHAR def_u[] = L"\\REGISTRY\\USER\\.DEFAULT";
	WCHAR *const p = key->path; /* the path is worked on in place: without a link it never gets longer */
	WCHAR *target = NULL;
	size_t len = chars, tchars, rem, pos, start, out, n;
	struct gb_cmo_look found;
	unsigned int depth;
	bool is_final;
	NTSTATUS st;
	u32 hash;

	key->tx = NULL;
	key->layer = layer;
	key->chars = 0;
	if (chars >= GB_CM_MAX_PATH)
		return STATUS_OBJECT_NAME_INVALID;
	if (chars)
		memmove(p, in, chars * sizeof(WCHAR));

	for (depth = 0; ; depth++) {
		struct gb_cm_mount *m = NULL;
		bool followed = false;
		size_t i;
		u32 cell;

		while (len > 1 && p[len - 1] == '\\')
			len--;
		if (!len || len >= GB_CM_MAX_PATH) {
			st = STATUS_OBJECT_NAME_INVALID;
			goto done;
		}
		/* On Windows, HKU\S-1-5-18 (LocalSystem) is an alias for HKU\.DEFAULT (23 WCHARs). */
		if (gb_prefix_ci(p, len, s1518, ARRAY_SIZE(s1518) - 1))
			memcpy(p, def_u, (ARRAY_SIZE(def_u) - 1) * sizeof(WCHAR));

		key->hive = NULL;
		key->from = NULL;
		key->cell = GB_HCELL_NIL;
		key->is_volatile = false;
		key->is_link = false;

		for (i = 0; i < gb_cm_mount_count; i++)
			if ((!m || gb_cm_mounts[i].chars > m->chars) &&
			    gb_prefix_ci(p, len, gb_cm_mounts[i].path, gb_cm_mounts[i].chars))
				m = &gb_cm_mounts[i];

		if (!m) {
			pos = 0;
			hash = 0;
			start = 0;
			while (pos < len) {
				if (p[pos] == '\\')
					pos++;
				while (pos < len && p[pos] != '\\')
					pos++;
				rem = pos;
				while (rem < len && p[rem] == '\\')
					rem++;
				is_final = rem >= len;
				gb_cmo_look(layer, p, start, pos, &hash, &found);
				start = pos;
				if (found.created && !found.hidden && found.is_link && (!is_final || !open_link)) {
					followed = true;
					out = pos;
					cell = GB_HCELL_NIL;
					break;
				}
			}
			if (!followed) {
				key->chars = len;
				if (gb_cm_canonicalize_virtual(p, len)) {
					st = STATUS_SUCCESS;
				} else if (found.created && !found.hidden) { /* e.g. \REGISTRY\USER\<sid> keys the overlay created */
					key->is_volatile = found.is_volatile;
					key->is_link = found.is_link;
					st = STATUS_SUCCESS;
				} else {
					st = STATUS_OBJECT_NAME_NOT_FOUND;
				}
				goto done;
			}
		} else {
			memcpy(p, m->path, m->chars * sizeof(WCHAR));
			out = m->chars;
			key->hive = m->hive;
			key->from = m->from;
			cell = m->hive->root;
			pos = m->chars;
			hash = 0;
			gb_cmo_look(layer, p, 0, out, &hash, &found);
		}
		while (!followed && pos < len) {
			const WCHAR *comp;
			WCHAR canon[GB_CM_MAX_NAME];

			start = ++pos;
			while (pos < len && p[pos] != '\\')
				pos++;
			n = pos - start;
			if (!n)
				continue;
			rem = pos;
			while (rem < len && p[rem] == '\\')
				rem++;
			is_final = rem >= len;
			comp = p + start;
			if (cell == m->hive->root && m->control_set != GB_HCELL_NIL &&
			    gb_eq_ci(comp, n, ccs, ARRAY_SIZE(ccs) - 1)) {
				comp = m->ccs_name;
				n = m->ccs_chars;
				cell = m->control_set;
			} else if (cell != GB_HCELL_NIL) {
				cell = gb_hive_find_subkey(m->hive, cell, comp, n);
				if (cell != GB_HCELL_NIL && gb_hive_key_name(m->hive, cell, canon, ARRAY_SIZE(canon)) == n)
					comp = canon;
			}
			start = out;
			p[out++] = '\\';
			memmove(p + out, comp, n * sizeof(WCHAR));
			out += n;
			/* What is above was looked at on the way: it is not hidden, or the cell is gone already. */
			gb_cmo_look(layer, p, start, out, &hash, &found);
			if (found.hidden)
				cell = GB_HCELL_NIL;
			if (cell == GB_HCELL_NIL && !found.created) {
				key->chars = out;
				st = is_final ? STATUS_OBJECT_NAME_NOT_FOUND :
						STATUS_OBJECT_PATH_NOT_FOUND;
				goto done;
			}
			found.is_link |= cell != GB_HCELL_NIL && gb_hive_key_is_link(m->hive, cell);
			followed = found.is_link && (!is_final || !open_link);
		}
		if (!followed) {
			key->chars = out;
			key->cell = cell;
			key->is_volatile = found.is_volatile;
			key->is_link = found.is_link;
			st = STATUS_SUCCESS;
			goto done;
		}
		/* The path goes on where the link leads. */
		key->chars = out;
		st = STATUS_OBJECT_PATH_INVALID;
		if (depth >= GB_CM_MAX_LINK_DEPTH)
			goto done;
		if (!target)
			target = kmalloc_array(GB_CM_MAX_PATH, sizeof(WCHAR), GFP_KERNEL);
		st = STATUS_INSUFFICIENT_RESOURCES;
		if (!target)
			goto done;
		st = STATUS_OBJECT_NAME_NOT_FOUND;
		if (!gb_cm_read_link_target(layer, p, out, key->hive, cell, target, &tchars))
			goto done;
		if (!is_final) {
			st = STATUS_OBJECT_NAME_INVALID;
			if (tchars + 1 + len - rem >= GB_CM_MAX_PATH)
				goto done;
			memmove(p + tchars + 1, p + rem, (len - rem) * sizeof(WCHAR));
			p[tchars] = '\\';
		}
		memcpy(p, target, tchars * sizeof(WCHAR));
		len = is_final ? tchars : tchars + 1 + len - rem;
	}
done:
	kfree(target);
	return st;
}

/* ---- Boot ---- */

static u32 gb_cm_find_control_set(struct gb_cm_mount *m)
{
	static const WCHAR select[] = L"Select", current_name[] = L"Current";
	static const WCHAR base[] = L"ControlSet";
	struct gb_hive *h = m->hive;
	struct gb_hive_value v;
	u32 sel, cur = 0;
	size_t n = ARRAY_SIZE(base) - 1;

	sel = gb_hive_find_subkey(h, h->root, select, ARRAY_SIZE(select) - 1);
	if (sel == GB_HCELL_NIL ||
	    !gb_hive_find_value(h, sel, current_name, ARRAY_SIZE(current_name) - 1, &v) ||
	    v.type != GB_REG_DWORD || gb_hive_value_data(h, &v, (u8 *)&cur, sizeof(cur)) != 4 ||
	    !cur || cur > GB_CM_CCS_MAX)
		return GB_HCELL_NIL;
	memcpy(m->ccs_name, base, n * sizeof(WCHAR));
	m->ccs_name[n++] = '0' + cur / 100;
	m->ccs_name[n++] = '0' + cur / 10 % 10;
	m->ccs_name[n++] = '0' + cur % 10;
	m->ccs_chars = n;
	return gb_hive_find_subkey(h, h->root, m->ccs_name, n);
}

static int gb_cm_mount(const char *root, const char *file, const WCHAR *nt_path)
{
	char *path = kmalloc(GB_CM_LINUX_PATH, GFP_KERNEL);
	struct gb_cm_mount *m;
	struct gb_hive *h;
	int rc;

	if (!path)
		return -ENOMEM;
	snprintf(path, GB_CM_LINUX_PATH, "%s/System32/config/%s", root, file);
	rc = gb_hive_load(path, &h);
	if (rc)
		pr_warn("glassbone: registry hive %s not loaded (%d)\n", path, rc);
	kfree(path);
	if (rc)
		return rc;
	m = &gb_cm_mounts[gb_cm_mount_count++];
	m->chars = gb_wlen(nt_path);
	memcpy(m->path, nt_path, (m->chars + 1) * sizeof(WCHAR));
	m->hive = h;
	m->control_set = GB_HCELL_NIL;
	if (!strcmp(file, "SYSTEM")) {
		m->control_set = gb_cm_find_control_set(m);
		if (m->control_set != GB_HCELL_NIL) {
			WCHAR *target = kmalloc_array(GB_CM_MAX_PATH, sizeof(WCHAR), GFP_KERNEL);
			size_t n = m->chars;

			if (target) {
				memcpy(target, m->path, n * sizeof(WCHAR));
				target[n++] = '\\';
				memcpy(target + n, m->ccs_name, m->ccs_chars * sizeof(WCHAR));
				gb_cmo_set_control_set(target, n + m->ccs_chars);
				kfree(target);
			}
		}
	}
	return 0;
}

static const struct { const char *file; const WCHAR *nt; } gb_boot_hives[] = {
	{ "SYSTEM",   L"\\REGISTRY\\MACHINE\\SYSTEM" },
	{ "SOFTWARE", L"\\REGISTRY\\MACHINE\\SOFTWARE" },
	{ "SAM",      L"\\REGISTRY\\MACHINE\\SAM" },
	{ "SECURITY", L"\\REGISTRY\\MACHINE\\SECURITY" },
	{ "DEFAULT",  L"\\REGISTRY\\USER\\.DEFAULT" },
};

/* The privileged boot ioctl mounts these before the first NT process runs.
 * A later user hive must never make a partial installation look complete.
 */
#define GB_MOST_CONTROL_SET 999U

NTSTATUS gb_svc_NtInitializeRegistry(const u64 *a)
{
	u16 condition = (u16)a[0];
	size_t i;
	NTSTATUS st = STATUS_SUCCESS;

	if (!gb_se_single_privilege_check(7, gb_caller_mode())) /* SeTcbPrivilege */
		return STATUS_PRIVILEGE_NOT_HELD;
	/* The services run: this set of settings (its number is behind the 2) is a good one. Windows keeps no copy of it. */
	if (condition > 2 && condition <= 2 + GB_MOST_CONTROL_SET)
		return STATUS_SUCCESS;
	if (condition != 0 && condition != 2)
		return STATUS_INVALID_PARAMETER;
	down_read(&gb_cm_lock);
	for (i = 0; i < ARRAY_SIZE(gb_boot_hives); i++) {
		const WCHAR *path = gb_boot_hives[i].nt;
		struct gb_cm_mount *m = &gb_cm_mounts[i];

		if (i >= gb_cm_mount_count || !m->hive || m->dynamic ||
			!gb_eq_ci(m->path, m->chars, path, gb_wlen(path))) {
			st = STATUS_OBJECT_NAME_NOT_FOUND;
			break;
		}
	}
	up_read(&gb_cm_lock);
	return st;
}

/* Read the installation's own build before publishing the mount. Do not
 * accept overlay keys, a later user edit, or truncated/unterminated text.
 * gb_cm_lock is held for writing throughout initial boot.
 */
static void gb_cm_installation_build(void)
{
	static const WCHAR root[] = L"\\REGISTRY\\MACHINE\\SOFTWARE";
	static const WCHAR * const parts[] = { L"Microsoft", L"Windows NT", L"CurrentVersion" };
	static const WCHAR key[] = L"CurrentBuildNumber";
	unsigned int i, j;

	for (i = 0; i < gb_cm_mount_count; i++) {
		struct gb_cm_mount *m = &gb_cm_mounts[i];
		struct gb_hive_value v;
		WCHAR text[6];
		u32 cell, build = 0, n;

		if (m->dynamic || !m->hive ||
			!gb_eq_ci(m->path, m->chars, root, ARRAY_SIZE(root) - 1))
			continue;
		cell = m->hive->root;
		for (j = 0; j < ARRAY_SIZE(parts); j++) {
			cell = gb_hive_find_subkey(m->hive, cell, parts[j], gb_wlen(parts[j]));
			if (cell == GB_HCELL_NIL)
				return;
		}
		if (!gb_hive_find_value(m->hive, cell, key, ARRAY_SIZE(key) - 1, &v) ||
			v.type != 1 || v.data_len < 4 || v.data_len > sizeof(text) || (v.data_len & 1) ||
			gb_hive_value_data(m->hive, &v, (u8 *)text, v.data_len) != v.data_len)
			return;
		n = v.data_len / sizeof(WCHAR);
		if (text[n - 1])
			return;
		for (j = 0; j < n - 1; j++) {
			if (text[j] < '0' || text[j] > '9')
				return;
			build = build * 10 + text[j] - '0';
		}
		gb_kuser_set_build(build);
		return;
	}
}

/*
 * Creates standard NT kernel volatile registry symbolic links after boot hives
 * are mounted (caller holds gb_cm_lock for writing):
 *   \REGISTRY\MACHINE\SECURITY\SAM -> \REGISTRY\MACHINE\SAM\SAM
 *   \REGISTRY\MACHINE\SYSTEM\ControlSetNNN\Hardware Profiles\Current -> ...\0001
 * and the values that Windows writes at every start: which disk it started from, and with which options.
 */
static void gb_cm_create_volatile_link(const WCHAR *link_path, size_t link_chars,
				       const WCHAR *target_path, size_t target_chars)
{
	static const WCHAR sym_val[] = L"SymbolicLinkValue";

	if (gb_cmo_create_key(NULL, link_path, link_chars, NULL, 0, true, true) == STATUS_SUCCESS)
		(void)gb_cmo_set_value(NULL, link_path, link_chars, sym_val, ARRAY_SIZE(sym_val) - 1,
				       GB_REG_LINK, (const u8 *)target_path,
				       (u32)(target_chars * sizeof(WCHAR)), true);
}

static void gb_cm_seed_boot_links(void)
{
	static const WCHAR sec_root[] = L"\\REGISTRY\\MACHINE\\SECURITY";
	static const WCHAR sec_sam[] = L"\\REGISTRY\\MACHINE\\SECURITY\\SAM";
	static const WCHAR sam_sam[] = L"\\REGISTRY\\MACHINE\\SAM\\SAM";
	static const WCHAR sys_root[] = L"\\REGISTRY\\MACHINE\\SYSTEM";
	static const WCHAR hw_cur_sfx[] = L"\\Hardware Profiles\\Current";
	static const WCHAR hw_0001_sfx[] = L"\\Hardware Profiles\\0001";
	static const WCHAR control[] = L"\\Control";
	static const WCHAR firmware_boot[] = L"FirmwareBootDevice";
	static const WCHAR system_boot[] = L"SystemBootDevice";
	static const WCHAR arc[] = GB_ARC_PARTITION;
	static const WCHAR start_options[] = L"SystemStartOptions";
	static const WCHAR options[] = L" NOEXECUTE=OPTIN"; /* as in the shared page */
	struct gb_cm_key *tmp;
	unsigned int i;

	tmp = gb_cm_scratch();
	if (!tmp)
		return;

	/* \REGISTRY\MACHINE\SECURITY\SAM -> \REGISTRY\MACHINE\SAM\SAM */
	if (gb_cm_resolve_opts(NULL, sec_root, ARRAY_SIZE(sec_root) - 1, false, tmp) == STATUS_SUCCESS &&
	    tmp->hive &&
	    gb_cm_resolve_opts(NULL, sam_sam, ARRAY_SIZE(sam_sam) - 1, false, tmp) == STATUS_SUCCESS &&
	    gb_cm_resolve_opts(NULL, sec_sam, ARRAY_SIZE(sec_sam) - 1, true, tmp) != STATUS_SUCCESS)
		gb_cm_create_volatile_link(sec_sam, ARRAY_SIZE(sec_sam) - 1,
					   sam_sam, ARRAY_SIZE(sam_sam) - 1);

	/* \REGISTRY\MACHINE\SYSTEM\ControlSetNNN\Hardware Profiles\Current -> ...\0001 */
	for (i = 0; i < gb_cm_mount_count; i++) {
		struct gb_cm_mount *m = &gb_cm_mounts[i];
		WCHAR *p_cur, *p_0001;
		size_t base_len, cur_len, p0001_len;

		if (m->dynamic || !m->hive || m->control_set == GB_HCELL_NIL ||
		    !gb_eq_ci(m->path, m->chars, sys_root, ARRAY_SIZE(sys_root) - 1))
			continue;
		base_len = m->chars + 1 + m->ccs_chars;
		cur_len = base_len + ARRAY_SIZE(hw_cur_sfx) - 1;
		p0001_len = base_len + ARRAY_SIZE(hw_0001_sfx) - 1;
		if (cur_len >= GB_CM_MAX_PATH || p0001_len >= GB_CM_MAX_PATH)
			break;
		p_cur = kmalloc_array(GB_CM_MAX_PATH * 2, sizeof(WCHAR), GFP_KERNEL);
		if (!p_cur)
			break;
		p_0001 = p_cur + GB_CM_MAX_PATH;
		memcpy(p_cur, m->path, m->chars * sizeof(WCHAR));
		p_cur[m->chars] = '\\';
		memcpy(p_cur + m->chars + 1, m->ccs_name, m->ccs_chars * sizeof(WCHAR));
		memcpy(p_0001, p_cur, base_len * sizeof(WCHAR));
		memcpy(p_cur + base_len, hw_cur_sfx, (ARRAY_SIZE(hw_cur_sfx) - 1) * sizeof(WCHAR));
		memcpy(p_0001 + base_len, hw_0001_sfx,
		       (ARRAY_SIZE(hw_0001_sfx) - 1) * sizeof(WCHAR));
		if (gb_cm_resolve_opts(NULL, p_0001, p0001_len, false, tmp) == STATUS_SUCCESS &&
		    gb_cm_resolve_opts(NULL, p_cur, cur_len, true, tmp) != STATUS_SUCCESS)
			gb_cm_create_volatile_link(p_cur, cur_len, p_0001, p0001_len);
		memcpy(p_cur + base_len, control, (ARRAY_SIZE(control) - 1) * sizeof(WCHAR));
		cur_len = base_len + ARRAY_SIZE(control) - 1;
		(void)gb_cmo_set_value(NULL, p_cur, cur_len, firmware_boot, ARRAY_SIZE(firmware_boot) - 1,
				       GB_REG_SZ, (const u8 *)arc, sizeof(arc), true);
		(void)gb_cmo_set_value(NULL, p_cur, cur_len, system_boot, ARRAY_SIZE(system_boot) - 1,
				       GB_REG_SZ, (const u8 *)arc, sizeof(arc), true);
		(void)gb_cmo_set_value(NULL, p_cur, cur_len, start_options, ARRAY_SIZE(start_options) - 1,
				       GB_REG_SZ, (const u8 *)options, sizeof(options), true);
		kfree(p_cur);
		break;
	}

	kfree(tmp);
}

/* Whether the hive's file has the key, whatever was changed since. The path has no links in it. */
static bool gb_cm_in_hive(const WCHAR *path, size_t chars)
{
	const struct gb_cm_mount *m = NULL;
	size_t i, at;
	u32 cell;

	for (i = 0; i < gb_cm_mount_count; i++)
		if ((!m || gb_cm_mounts[i].chars > m->chars) &&
		    gb_prefix_ci(path, chars, gb_cm_mounts[i].path, gb_cm_mounts[i].chars))
			m = &gb_cm_mounts[i];
	if (!m)
		return true; /* the hive may come later */
	cell = m->hive->root;
	for (at = m->chars; at < chars && cell != GB_HCELL_NIL; at = i) {
		for (i = ++at; i < chars && path[i] != '\\'; i++)
			;
		cell = gb_hive_find_subkey(m->hive, cell, path + at, i - at);
	}
	return cell != GB_HCELL_NIL;
}

static void gb_cm_remove_mount(u32 index);

int gb_cm_boot(struct gb_boot *req)
{
	char *journal;
	size_t i;
	int rc;

	req->system_root[GLASSBONE_MAX_WIN_PATH - 1] = '\0';
	req->import_journal[GLASSBONE_MAX_WIN_PATH - 1] = '\0';
	req->hives_loaded = req->records_replayed = req->records_imported = 0;
	if (!req->system_root[0] && smp_load_acquire(&gb_cm_booted)) {
		strscpy(req->system_root, gb_cm_system_root, sizeof(req->system_root));
		req->hives_loaded = gb_cm_booted;
		req->nt_status = STATUS_OBJECT_NAME_COLLISION;
		return 0;
	}
	journal = kmalloc(GB_CM_LINUX_PATH, GFP_KERNEL);
	if (!journal)
		return -ENOMEM;
	down_write(&gb_cm_lock);
	if (gb_cm_mount_count || !req->system_root[0]) {
		/* Booted already, or a query: report the installation booted on */
		strscpy(req->system_root, gb_cm_system_root, sizeof(req->system_root));
		for (i = 0; i < gb_cm_mount_count; i++)
			if (!gb_cm_mounts[i].dynamic)
				req->hives_loaded++;
		up_write(&gb_cm_lock);
		kfree(journal);
		req->nt_status = gb_cm_mount_count ? STATUS_OBJECT_NAME_COLLISION :
						     STATUS_OBJECT_NAME_NOT_FOUND;
		return 0;
	}
	rc = gb_drives_open(req->system_root);
	if (rc) {
		up_write(&gb_cm_lock);
		kfree(journal);
		req->nt_status = STATUS_OBJECT_PATH_NOT_FOUND;
		pr_warn_ratelimited("glassbone: no Windows folder at %s (%d)\n", req->system_root, rc);
		return 0;
	}
	/* Names in the hives are compared with it. */
	gb_nls_load(req->system_root);
	for (i = 0; i < ARRAY_SIZE(gb_boot_hives); i++)
		if (!gb_cm_mount(req->system_root, gb_boot_hives[i].file, gb_boot_hives[i].nt))
			req->hives_loaded++;
	if (!req->hives_loaded) {
		/* Nothing booted: a later attempt (e.g. once the filesystem is there) starts over */
		up_write(&gb_cm_lock);
		kfree(journal);
		req->nt_status = STATUS_OBJECT_NAME_NOT_FOUND;
		pr_warn_ratelimited("glassbone: no registry hives in %s/System32/config\n",
				    req->system_root);
		return 0;
	}
	gb_cm_installation_build();
	strscpy(gb_cm_system_root, req->system_root, sizeof(gb_cm_system_root));
	/* The kernel's own journal lives next to the hives */
	snprintf(journal, GB_CM_LINUX_PATH, "%s/System32/config/GLASSBONE.journal",
		 req->system_root);
	rc = gb_cmo_attach_journal(journal, &req->records_replayed);
	if (rc) {
		/* Half a registry is worse than none: Windows would start with old settings and change them. */
		pr_err("glassbone: the registry's journal %s cannot be read (%d). Windows does not start without it.\n",
		       journal, rc);
		while (gb_cm_mount_count) {
			gb_cmo_forget(gb_cm_mounts[gb_cm_mount_count - 1].path, gb_cm_mounts[gb_cm_mount_count - 1].chars);
			gb_cm_remove_mount(gb_cm_mount_count - 1);
		}
		up_write(&gb_cm_lock);
		kfree(journal);
		req->hives_loaded = 0;
		req->nt_status = STATUS_REGISTRY_IO_FAILED;
		return 0;
	}
	/* Imported once: a journal that has records already carries the import */
	if (req->import_journal[0] && !req->records_replayed) {
		rc = gb_cmo_import_journal(req->import_journal, &req->records_imported);
		if (rc)
			pr_warn("glassbone: importing %s: %d\n", req->import_journal, rc);
	}
	gb_cm_seed_boot_links();
	up_write(&gb_cm_lock);
	kfree(journal);
	(void)gb_host_load_apiset_schema(req->system_root);
	gb_codepage_load(req->system_root);
	gb_time_zone_changed();
	gb_feat_boot();
	gb_etw_boot();
	smp_store_release(&gb_cm_booted, req->hives_loaded);
	req->nt_status = STATUS_SUCCESS;
	pr_info("glassbone: booted on %s: %u hives, %u journal records, %u imported\n",
		req->system_root, req->hives_loaded, req->records_replayed,
		req->records_imported);
	return 0;
}

#define GB_KEY_VALUE_PARTIAL       2U
#define GB_KEY_VALUE_PARTIAL_HDR   12U
#define GB_SETTING_CHARS           256U

static NTSTATUS gb_cm_open_setting(const char *key, const char *value, WCHAR *wide, size_t *chars, HANDLE *h)
{
	const size_t n = strlen(key);
	size_t i;
	NTSTATUS st;

	*chars = strlen(value);
	if (WARN_ON_ONCE(n > GB_SETTING_CHARS || *chars > GB_SETTING_CHARS))
		return STATUS_INVALID_PARAMETER;
	for (i = 0; i < n; i++)
		wide[i] = key[i];
	st = gb_cm_open_key(NULL, wide, n, GB_OBJ_KERNEL_HANDLE, h);
	for (i = 0; i < *chars; i++)
		wide[i] = value[i];
	return st;
}

NTSTATUS gb_cm_make_key(const char *path)
{
	const ULONG flags = GB_OBJ_KERNEL_HANDLE | GB_OBJ_CASE_INSENSITIVE;
	WCHAR *wide = kmalloc_array(GB_SETTING_CHARS, sizeof(*wide), GFP_KERNEL);
	const int chars = wide ? gb_ascii_to_utf16(path, wide, GB_SETTING_CHARS) : 0;
	NTSTATUS st = STATUS_INSUFFICIENT_RESOURCES;
	HANDLE h;
	int i;

	for (i = 1; i <= chars; i++) {
		if (i < chars && wide[i] != '\\')
			continue;
		st = gb_cm_open_key(NULL, wide, i, flags, &h);
		if (st == STATUS_OBJECT_NAME_NOT_FOUND)
			st = gb_cm_create_key(NULL, wide, i, flags, NULL, 0, 0, &h, NULL);
		if (NT_SUCCESS(st))
			gb_ob_close_handle(h);
	}
	kfree(wide);
	return st;
}

/* When a key was changed for the last time since the start, 0: not at all */
u64 gb_cm_changed_at(const char *key)
{
	WCHAR *wide = kmalloc_array(GB_SETTING_CHARS, sizeof(*wide), GFP_KERNEL);
	const int chars = wide ? gb_ascii_to_utf16(key, wide, GB_SETTING_CHARS) : 0;
	u64 time = 0;

	if (chars > 0) {
		down_read(&gb_cm_lock);
		time = gb_cmo_key_time(NULL, wide, chars);
		up_read(&gb_cm_lock);
	}
	kfree(wide);
	return time;
}

u32 gb_cm_read(const char *key, const char *value, void *data, u32 room)
{
	u8 *buf = kmalloc(GB_KEY_VALUE_PARTIAL_HDR + room, GFP_KERNEL);
	WCHAR *wide = kmalloc_array(GB_SETTING_CHARS, sizeof(*wide), GFP_KERNEL);
	u32 needed = 0, len = 0;
	HANDLE h = NULL;
	size_t chars;
	NTSTATUS st;

	if (buf && wide && !gb_cm_open_setting(key, value, wide, &chars, &h)) {
		st = gb_cm_query_value(h, wide, chars, GB_KEY_VALUE_PARTIAL, buf, GB_KEY_VALUE_PARTIAL_HDR + room, &needed);
		if (!st || st == STATUS_BUFFER_OVERFLOW) {
			memcpy(&len, buf + 8, sizeof(len));
			len = min(len, room);
			memcpy(data, buf + GB_KEY_VALUE_PARTIAL_HDR, len);
		}
		gb_ob_close_handle(h);
	}
	kfree(wide);
	kfree(buf);
	return len;
}

NTSTATUS gb_cm_write(const char *key, const char *value, u32 type, const void *data, u32 len)
{
	WCHAR *wide = kmalloc_array(GB_SETTING_CHARS, sizeof(*wide), GFP_KERNEL);
	HANDLE h = NULL;
	size_t chars;
	NTSTATUS st;

	if (!wide)
		return STATUS_INSUFFICIENT_RESOURCES;
	st = gb_cm_open_setting(key, value, wide, &chars, &h);
	if (!st) {
		st = gb_cm_set_value(h, wide, chars, type, data, len);
		gb_ob_close_handle(h);
	}
	kfree(wide);
	return st;
}

/* Provisioned WNF policy comes from the immutable SYSTEM hive. A dynamic
 * mount, overlay update or journal record must never confer publication
 * rights. https://docs.rs/wnf/latest/wnf/enum.StateLifetime.html */
NTSTATUS gb_cm_notification_sd(u64 name, struct gb_se_captured_sd **out)
{
	static const WCHAR path[] = L"\\REGISTRY\\MACHINE\\SYSTEM";
	static const WCHAR control[] = L"Control", notifications[] = L"Notifications";
	struct gb_hive_value v = {};
	WCHAR hex[16];
	NTSTATUS st = STATUS_OBJECT_NAME_NOT_FOUND;
	unsigned int i;

	*out = NULL;
	for (i = 0; i < ARRAY_SIZE(hex); i++)
		hex[15 - i] = "0123456789ABCDEF"[(name >> (4 * i)) & 15];
	down_read(&gb_cm_lock);
	for (i = 0; i < gb_cm_mount_count; i++) {
		const struct gb_cm_mount *m = &gb_cm_mounts[i];
		u32 cell;
		u8 *data;

		if (m->dynamic || !m->hive || m->control_set == GB_HCELL_NIL ||
		    !gb_eq_ci(m->path, m->chars, path, ARRAY_SIZE(path) - 1))
			continue;
		cell = gb_hive_find_subkey(m->hive, m->control_set, control, ARRAY_SIZE(control) - 1);
		if (cell != GB_HCELL_NIL)
			cell = gb_hive_find_subkey(m->hive, cell, notifications, ARRAY_SIZE(notifications) - 1);
		if (cell == GB_HCELL_NIL || !gb_hive_find_value(m->hive, cell, hex, ARRAY_SIZE(hex), &v))
			break;
		st = STATUS_NOT_SUPPORTED;
		if (v.type != 3 /* REG_BINARY */ || v.data_len < 20 || v.data_len > 65536)
			break;
		data = kmalloc(v.data_len, GFP_KERNEL_ACCOUNT);
		if (!data) {
			st = STATUS_NO_MEMORY;
			break;
		}
		if (gb_hive_value_data(m->hive, &v, data, v.data_len) == v.data_len)
			st = gb_se_capture_state_sd_blob(data, v.data_len, out);
		kfree_sensitive(data);
		break;
	}
	up_read(&gb_cm_lock);
	if (unlikely(gb_trace_session))
		pr_info_ratelimited("glassbone[wnf]: policy type=%u bytes=%u status=%08x\n",
				    v.type, v.data_len, (u32)st);
	return st;
}

/* ---- Key objects ---- */

static void gb_cm_loaded_release(struct gb_cm_loaded *from);

/* Under gb_cm_lock: as long as it is held, an app hive stays, and others need force to go. */
static void gb_cm_loaded_hold(struct gb_cm_loaded *from)
{
	if (!from)
		return;
	refcount_inc(&from->refs);
	atomic_inc(&from->keys);
}

/*
 * Under gb_cm_lock, so that nobody renames the key before the object is on the list. The caller
 * inserts the object without the lock. `tx`: the transaction the object belongs to, or NULL.
 */
static NTSTATUS gb_cm_new_key_object(const struct gb_cm_key *key, struct gb_tx *tx, PVOID *out)
{
	WCHAR *path = kmemdup(key->path, key->chars * sizeof(WCHAR), GFP_KERNEL);
	struct gb_cm_key *body;
	unsigned long flags;
	NTSTATUS st = path ? gb_ob_create_object(gb_cm_key_type, NULL, 0, NULL, sizeof(*key), (PVOID *)&body) :
			     STATUS_INSUFFICIENT_RESOURCES;

	if (st) {
		kfree(path);
		return st;
	}
	memset(body, 0, sizeof(*body));
	body->path = path;
	gb_cm_copy(body, key);
	body->layer = NULL;
	body->tx = tx;
	body->generation = tx ? 0 : gb_cm_generation;
	INIT_LIST_HEAD(&body->watches);
	if (tx)
		gb_ob_reference(tx);
	gb_cm_loaded_hold(key->from);
	spin_lock_irqsave(&gb_cm_path_lock, flags);
	list_add(&body->objects, &gb_cm_key_objects);
	hash_add(gb_cm_objects, &body->by_path, gb_cmo_path_hash(path, body->chars, 0));
	spin_unlock_irqrestore(&gb_cm_path_lock, flags);
	*out = body;
	return STATUS_SUCCESS;
}

/* Under gb_cm_lock (write): the key at `path` is gone, with `below` everything below it as well. Who has it open notices. */
static void gb_cm_kill_objects(const WCHAR *path, size_t chars, const struct gb_tx *tx, bool below)
{
	struct gb_cm_key *k;
	unsigned long flags;

	spin_lock_irqsave(&gb_cm_path_lock, flags);
	if (below) {
		list_for_each_entry(k, &gb_cm_key_objects, objects)
			k->is_dead |= gb_prefix_ci(k->path, k->chars, path, chars);
	} else {
		hash_for_each_possible(gb_cm_objects, k, by_path, gb_cmo_path_hash(path, chars, 0))
			k->is_dead |= k->tx == tx && gb_eq_ci(k->path, k->chars, path, chars);
	}
	spin_unlock_irqrestore(&gb_cm_path_lock, flags);
	gb_cm_forget_places();
}

/*
 * The full path for a name relative to a key handle (or absolute). `*tx` is the transaction the
 * caller names, or NULL; a key of a transaction leads into the same one. The caller releases it
 * when this succeeds.
 */
static NTSTATUS gb_cm_compose(HANDLE root, const WCHAR *name, size_t chars, WCHAR *out,
			      size_t *out_chars, struct gb_tx **tx)
{
	struct gb_tx *named = *tx;
	size_t n = 0;

	if (root) {
		struct gb_cm_key *rk;
		unsigned long flags;
		PVOID obj;
		NTSTATUS st = gb_ob_reference_by_handle(root, gb_cm_key_type, &obj, NULL);

		if (st)
			return st;
		rk = obj;
		if (rk->tx && named && rk->tx != named) {
			gb_ob_dereference(obj);
			return STATUS_INVALID_TRANSACTION;
		}
		spin_lock_irqsave(&gb_cm_path_lock, flags);
		n = rk->chars;
		memcpy(out, rk->path, n * sizeof(WCHAR));
		spin_unlock_irqrestore(&gb_cm_path_lock, flags);
		if (rk->tx)
			named = rk->tx;
		if (named)
			gb_ob_reference(named);
		gb_ob_dereference(obj);
		if (chars && n + 1 < GB_CM_MAX_PATH)
			out[n++] = '\\';
	} else if (named) {
		gb_ob_reference(named);
	}
	if (n + chars >= GB_CM_MAX_PATH) {
		if (named)
			gb_ob_dereference(named);
		return STATUS_OBJECT_NAME_INVALID;
	}
	if (chars)
		memcpy(out + n, name, chars * sizeof(WCHAR));
	*out_chars = n + chars;
	*tx = named;
	return STATUS_SUCCESS;
}

/* For loading and unloading hives, which takes no part in transactions */
static NTSTATUS gb_cm_compose_plain(HANDLE root, const WCHAR *name, size_t chars, WCHAR *out,
				    size_t *out_chars)
{
	struct gb_tx *tx = NULL;
	NTSTATUS st = gb_cm_compose(root, name, chars, out, out_chars, &tx);

	if (!st && tx)
		gb_ob_dereference(tx);
	return st;
}

/* Under gb_cm_lock: the object itself says what its key is. */
static bool gb_cm_is_known(const struct gb_cm_key *object)
{
	return smp_load_acquire(&object->generation) == gb_cm_generation && !object->is_dead;
}

/* Under gb_cm_lock: what the key behind an object is now. A transaction that ended has no changes. */
static NTSTATUS gb_cm_resolve_object(struct gb_cm_key *object, bool open_link,
				     struct gb_cm_key *cur)
{
	struct gb_cmo_layer *layer = object->tx ? object->tx->layer : NULL;

	if (gb_cm_is_known(object)) {
		gb_cm_copy(cur, object);
		return STATUS_SUCCESS;
	}
	if (object->is_dead || gb_cm_resolve_opts(layer, object->path, object->chars, open_link, cur))
		return STATUS_KEY_DELETED;
	if (object->tx)
		return layer ? STATUS_SUCCESS : STATUS_TRANSACTION_NOT_ACTIVE;
	if (cur->chars == object->chars && !memcmp(cur->path, object->path, cur->chars * sizeof(WCHAR)) &&
	    cur->from == object->from) {
		/* Several may do this at the same time, with the same result. */
		WRITE_ONCE(object->hive, cur->hive);
		WRITE_ONCE(object->cell, cur->cell);
		WRITE_ONCE(object->is_volatile, cur->is_volatile);
		smp_store_release(&object->generation, gb_cm_generation);
	}
	return STATUS_SUCCESS;
}

/* ---- Merged views of the hive and the overlay ---- */

static const WCHAR *gb_cm_leaf(const struct gb_cm_key *k, size_t *chars)
{
	size_t i = k->chars;

	while (i > 0 && k->path[i - 1] != '\\')
		i--;
	*chars = k->chars - i;
	return k->path + i;
}

/* Children of keys above the hives: the next components of mounts and deeper virtual keys */
static bool gb_cm_virtual_child(const struct gb_cm_key *k, u32 index, WCHAR *name,
				size_t *chars)
{
	u32 found = 0;
	size_t v;

	for (v = 0; v < ARRAY_SIZE(gb_cm_virtual) + gb_cm_mount_count; v++) {
		const WCHAR *p = v < ARRAY_SIZE(gb_cm_virtual) ? gb_cm_virtual[v] :
				 gb_cm_mounts[v - ARRAY_SIZE(gb_cm_virtual)].path;
		size_t pn = gb_wlen(p), start, n;

		if (pn <= k->chars || !gb_prefix_ci(p, pn, k->path, k->chars))
			continue;
		start = k->chars + 1;
		n = 0;
		while (start + n < pn && p[start + n] != '\\')
			n++;
		if (start + n != pn)
			continue;
		if (found++ == index) {
			memcpy(name, p + start, n * sizeof(WCHAR));
			*chars = n;
			return true;
		}
	}
	return false;
}

static u32 gb_cm_virtual_child_count(const struct gb_cm_key *k)
{
	WCHAR name[GB_CM_MAX_NAME];
	size_t n;
	u32 i = 0;

	while (gb_cm_virtual_child(k, i, name, &n))
		i++;
	return i;
}

/* Whether the hive copy of child `name` of key `k` is visible */
static bool gb_cm_hive_child_visible(const struct gb_cm_key *k, const WCHAR *name, size_t n)
{
	/* k resolved through the hive, so neither it nor an ancestor is deleted */
	return !gb_cmo_child_hidden(k->layer, k->path, k->chars, name, n);
}

/* One pass over the hive subkeys of a key some of whose children were deleted */
struct gb_cm_visible_walk {
	const struct gb_cm_key *k;
	WCHAR                  *name;      /* out: the name of subkey `want` */
	size_t                  chars;
	u32                     want;      /* U32_MAX: count only */
	u32                     seen;      /* visible subkeys so far */
	u32                     max_name;  /* bytes */
};

static bool gb_cm_visit_visible(const struct gb_hive *h, u32 sub, u32 index, void *ctx)
{
	struct gb_cm_visible_walk *w = ctx;

	w->chars = gb_hive_key_name(h, sub, w->name, GB_CM_MAX_NAME);
	if (!gb_cm_hive_child_visible(w->k, w->name, w->chars))
		return false;
	w->max_name = max_t(u32, w->max_name, (u32)(w->chars * sizeof(WCHAR)));
	return w->seen++ == w->want;
}

/* Hive subkeys of `k` that a deletion does not hide; with `name`, finds the `index`th */
static u32 gb_cm_hive_children(const struct gb_cm_key *k, u32 index, WCHAR *name,
			       size_t *chars, u32 *max_name, bool *found)
{
	u32 n = k->cell != GB_HCELL_NIL ? gb_hive_subkey_count(k->hive, k->cell) : 0;
	struct gb_cm_visible_walk w = { .k = k, .name = name, .want = index };

	*found = false;
	if (!n)
		return 0;
	/* Without deleted children the hive's list is the answer, by index */
	if (!gb_cmo_children_masked(k->layer, k->path, k->chars) &&
	    (!max_name || index != U32_MAX)) {
		if (index < n) {
			u32 sub = gb_hive_subkey_at(k->hive, k->cell, index);

			if (sub == GB_HCELL_NIL)
				return n;
			*chars = gb_hive_key_name(k->hive, sub, name, GB_CM_MAX_NAME);
			*found = true;
		}
		return n;
	}
	*found = gb_hive_walk_subkeys(k->hive, k->cell, gb_cm_visit_visible, &w) != GB_HCELL_NIL;
	if (*found)
		*chars = w.chars;
	if (max_name)
		*max_name = w.max_name;
	return w.seen;
}

/* The key's hive has this subkey, and no deletion hides it. */
static bool gb_cm_hive_has_child(const struct gb_cm_key *k, const WCHAR *name, size_t chars)
{
	return k->cell != GB_HCELL_NIL &&
	       gb_hive_find_subkey(k->hive, k->cell, name, chars) != GB_HCELL_NIL &&
	       gb_cm_hive_child_visible(k, name, chars);
}

/* The next child from `*pos` on that only the overlay has, in name order */
static bool gb_cm_next_added(const struct gb_cm_key *k, u32 *pos, WCHAR *name, size_t *chars)
{
	while (gb_cmo_child_at(k->layer, k->path, k->chars, (*pos)++, name, chars)) {
		if (!gb_cm_hive_has_child(k, name, *chars))
			return true;
	}
	return false;
}

/* As above, for the children that exist in the key's transaction only */
static bool gb_cm_next_pending(const struct gb_cm_key *k, u32 *pos, WCHAR *name, size_t *chars)
{
	while (gb_cmo_new_child_at(k->layer, k->path, k->chars, (*pos)++, name, chars)) {
		if (!gb_cm_hive_has_child(k, name, *chars))
			return true;
	}
	return false;
}

/* How many of the hive's n sorted subkeys come before `name` */
static u32 gb_cm_hive_rank(const struct gb_cm_key *k, u32 n, const WCHAR *name, size_t chars)
{
	WCHAR other[GB_CM_MAX_NAME];
	u32 lo = 0, hi = n;

	while (lo < hi) {
		u32 mid = lo + (hi - lo) / 2, sub = gb_hive_subkey_at(k->hive, k->cell, mid);
		size_t on = sub == GB_HCELL_NIL ? 0 :
			    gb_hive_key_name(k->hive, sub, other, GB_CM_MAX_NAME);

		if (gb_cm_name_cmp(other, on, name, chars) < 0)
			lo = mid + 1;
		else
			hi = mid;
	}
	return lo;
}

/* Merges the visible hive subkeys, met in order, with the keys only the overlay has */
struct gb_cm_merge_walk {
	const struct gb_cm_key *k;
	WCHAR                  *name;      /* out: subkey `want` */
	size_t                  chars;
	WCHAR                   added[GB_CM_MAX_NAME]; /* the next added key */
	size_t                  added_chars;
	bool                    have_added;
	u32                     pos;
	u32                     want;
	u32                     seen;
	bool                    found;
};

static u32 gb_cm_common_subkey_count(const struct gb_cm_key *k, u32 *max_name, WCHAR *name);

static bool gb_cm_merge_take_added(struct gb_cm_merge_walk *w)
{
	if (w->seen++ == w->want) {
		memcpy(w->name, w->added, w->added_chars * sizeof(WCHAR));
		w->chars = w->added_chars;
		w->found = true;
		return true;
	}
	w->have_added = gb_cm_next_added(w->k, &w->pos, w->added, &w->added_chars);
	return false;
}

static bool gb_cm_visit_merge(const struct gb_hive *h, u32 sub, u32 index, void *ctx)
{
	struct gb_cm_merge_walk *w = ctx;
	size_t n = gb_hive_key_name(h, sub, w->name, GB_CM_MAX_NAME);

	if (!gb_cm_hive_child_visible(w->k, w->name, n))
		return false;
	while (w->have_added && gb_cm_name_cmp(w->added, w->added_chars, w->name, n) < 0)
		if (gb_cm_merge_take_added(w))
			return true;
	w->chars = n;
	w->found = w->seen++ == w->want;
	return w->found;
}

static bool gb_cm_merged_subkey_at(const struct gb_cm_key *k, u32 index, WCHAR *name, size_t *chars)
{
	struct gb_cm_merge_walk *w = kzalloc(sizeof(*w), GFP_KERNEL);
	bool found;

	if (!w)
		return false;
	w->k = k;
	w->name = name;
	w->want = index;
	w->have_added = gb_cm_next_added(k, &w->pos, w->added, &w->added_chars);
	if (k->cell != GB_HCELL_NIL)
		gb_hive_walk_subkeys(k->hive, k->cell, gb_cm_visit_merge, w);
	while (!w->found && w->have_added)
		gb_cm_merge_take_added(w);
	found = w->found;
	*chars = w->chars;
	kfree(w);
	return found;
}

/* Without the new ones of a transaction. `name` holds GB_CM_MAX_NAME characters */
static bool gb_cm_top_subkey_at(const struct gb_cm_key *k, u32 index, WCHAR *name, size_t *chars);

static u32 gb_cm_common_subkey_count(const struct gb_cm_key *k, u32 *max_name, WCHAR *name)
{
	size_t chars;
	u32 n = 0, i = 0;
	bool found;

	*max_name = 0;
	if (!k->hive) {
		while (gb_cm_top_subkey_at(k, n, name, &chars)) {
			*max_name = max_t(u32, *max_name, (u32)(chars * sizeof(WCHAR)));
			n++;
		}
		return n;
	}
	/* One pass over the hive's subkeys, then the keys only the overlay has */
	n = gb_cm_hive_children(k, U32_MAX, name, &chars, max_name, &found);
	while (gb_cm_next_added(k, &i, name, &chars)) {
		*max_name = max_t(u32, *max_name, (u32)(chars * sizeof(WCHAR)));
		n++;
	}
	return n;
}

/* What the overlay asks to make one list of the hive's subkeys and the added ones (gb_cmo_merge_fns) */
static bool gb_cm_place_is_hidden(void *ctx, u32 place)
{
	const struct gb_cm_key *k = ctx;
	const u32 sub = gb_hive_subkey_at(k->hive, k->cell, place);
	WCHAR name[GB_CM_MAX_NAME];

	return sub == GB_HCELL_NIL ||
	       !gb_cm_hive_child_visible(k, name, gb_hive_key_name(k->hive, sub, name, GB_CM_MAX_NAME));
}

static bool gb_cm_name_is_in_hive(void *ctx, const WCHAR *name, size_t chars)
{
	return gb_cm_hive_has_child(ctx, name, chars);
}

static u32 gb_cm_rank_in_hive(void *ctx, const WCHAR *name, size_t chars)
{
	const struct gb_cm_key *k = ctx;

	return k->cell == GB_HCELL_NIL ? 0 : gb_cm_hive_rank(k, gb_hive_subkey_count(k->hive, k->cell), name, chars);
}

static const struct gb_cmo_merge_fns gb_cm_merge_fns = {
	.is_hidden = gb_cm_place_is_hidden,
	.is_in_hive = gb_cm_name_is_in_hive,
	.rank = gb_cm_rank_in_hive,
};

/* As gb_cm_subkey_at, for the keys above the hives. The overlay indexes mounts too when it holds keys below them. */
static bool gb_cm_top_subkey_at(const struct gb_cm_key *k, u32 index, WCHAR *name, size_t *chars)
{
	const u32 virt = gb_cm_virtual_child_count(k);
	u32 i, j, seen = virt;

	if (index < virt)
		return gb_cm_virtual_child(k, index, name, chars);
	for (i = 0; gb_cmo_child_at(k->layer, k->path, k->chars, i, name, chars); i++) {
		WCHAR other[GB_CM_MAX_NAME];
		bool dup = false;
		size_t on;

		for (j = 0; j < virt && !dup; j++)
			dup = gb_cm_virtual_child(k, j, other, &on) && gb_eq_ci(other, on, name, *chars);
		if (!dup && seen++ == index)
			return true;
	}
	return false;
}

/* As gb_cm_subkey_at, in a transaction: it sees other keys. Its new ones come after the others, sorted by name (measured). */
static bool gb_cm_tx_subkey_at(const struct gb_cm_key *k, u32 index, WCHAR *name, size_t *chars)
{
	u32 i = 0, max_name, n;
	bool found = k->hive ? gb_cm_merged_subkey_at(k, index, name, chars) : gb_cm_top_subkey_at(k, index, name, chars);

	if (found)
		return true;
	n = gb_cm_common_subkey_count(k, &max_name, name);
	do
		found = index >= n && gb_cm_next_pending(k, &i, name, chars);
	while (found && n++ != index);
	return found;
}

/*
 * Subkey `index` of a key: hive subkeys and added keys as one list sorted by name, as NT keeps it. SAM relies on that order to
 * find its first account. `name` holds GB_CM_MAX_NAME characters. `cell`: the hive's copy of it, or GB_HCELL_NIL
 */
static bool gb_cm_subkey_cell_at(const struct gb_cm_key *k, u32 index, WCHAR *name, size_t *chars, u32 *cell)
{
	const u32 n = k->cell != GB_HCELL_NIL ? gb_hive_subkey_count(k->hive, k->cell) : 0;
	struct gb_cmo_subkey found;

	*cell = GB_HCELL_NIL;
	if (k->layer)
		return gb_cm_tx_subkey_at(k, index, name, chars);
	if (!k->hive)
		return gb_cm_top_subkey_at(k, index, name, chars);
	if (gb_cmo_subkey_at(k->path, k->chars, index, n, &gb_cm_merge_fns, (void *)k, &found))
		return false;
	if (found.name) {
		memcpy(name, found.name, found.chars * sizeof(WCHAR));
		*chars = found.chars;
		return true;
	}
	*cell = gb_hive_subkey_at(k->hive, k->cell, found.place);
	*chars = *cell == GB_HCELL_NIL ? 0 : gb_hive_key_name(k->hive, *cell, name, GB_CM_MAX_NAME);
	return *chars;
}

static bool gb_cm_subkey_at(const struct gb_cm_key *k, u32 index, WCHAR *name, size_t *chars)
{
	u32 cell;

	return gb_cm_subkey_cell_at(k, index, name, chars, &cell);
}

static u32 gb_cm_subkey_count(const struct gb_cm_key *k, u32 *max_name)
{
	struct gb_hive_key info = {};
	WCHAR name[GB_CM_MAX_NAME];
	size_t chars;
	u32 n, i = 0;

	if (k->hive && !k->layer) {
		if (k->cell != GB_HCELL_NIL && !gb_hive_key_info(k->hive, k->cell, &info))
			return 0;
		n = k->cell != GB_HCELL_NIL ? gb_hive_subkey_count(k->hive, k->cell) : 0;
		if (gb_cmo_count_subkeys(k->path, k->chars, n, &gb_cm_merge_fns, (void *)k, &n, max_name))
			return 0;
		*max_name = max_t(u32, *max_name * sizeof(WCHAR), n ? info.max_name : 0);
		return n;
	}
	n = gb_cm_common_subkey_count(k, max_name, name);
	while (k->layer && gb_cm_next_pending(k, &i, name, &chars)) {
		*max_name = max_t(u32, *max_name, (u32)(chars * sizeof(WCHAR)));
		n++;
	}
	return n;
}

/* The key's subkey `name`. `cell` is the hive's copy, if it has one that is not hidden. */
static NTSTATUS gb_cm_go_down(const struct gb_cm_key *k, const WCHAR *name, size_t chars, u32 cell, struct gb_cm_key *sub)
{
	struct gb_cmo_look found;
	u32 hash = 0;

	if (k->chars + 1 + chars >= GB_CM_MAX_PATH)
		return STATUS_NAME_TOO_LONG;
	memcpy(sub->path, k->path, k->chars * sizeof(WCHAR));
	sub->path[k->chars] = '\\';
	memcpy(sub->path + k->chars + 1, name, chars * sizeof(WCHAR));
	if (!k->hive || k->layer)
		return gb_cm_resolve_opts(k->layer, sub->path, k->chars + 1 + chars, true, sub);
	sub->tx = NULL;
	sub->layer = NULL;
	sub->chars = k->chars + 1 + chars;
	sub->hive = k->hive;
	sub->from = k->from;
	sub->cell = cell;
	gb_cmo_look(NULL, sub->path, 0, sub->chars, &hash, &found);
	sub->is_volatile = found.is_volatile;
	sub->is_link = found.is_link || (cell != GB_HCELL_NIL && gb_hive_key_is_link(k->hive, cell));
	return STATUS_SUCCESS;
}

/* A value seen through the overlay */
struct gb_cm_value {
	const WCHAR         *name;
	size_t               name_chars;
	WCHAR                own_name[GB_CM_MAX_NAME];
	WCHAR               *long_name;     /* when that is too short */
	u32                  type;
	u32                  len;
	const u8            *data;          /* overlay data, or NULL: read from the hive */
	struct gb_hive_value hv;
};

static struct gb_cm_value *gb_cm_new_value(void)
{
	return kzalloc(sizeof(struct gb_cm_value), GFP_KERNEL);
}

static void gb_cm_free_value(struct gb_cm_value *v)
{
	if (v)
		kvfree(v->long_name);
	kfree(v);
}

static void gb_cm_value_from_hive(struct gb_cm_value *out, const struct gb_hive_value *hv)
{
	const size_t n = hv->name_ascii ? hv->name_len : hv->name_len / 2u;
	WCHAR *to = out->own_name;
	size_t i;

	kvfree(out->long_name);
	out->long_name = NULL;
	if (n > GB_CM_MAX_NAME) /* at most 32 KB */
		to = out->long_name = kvmalloc_array(n, sizeof(WCHAR), GFP_KERNEL | __GFP_NOFAIL);
	if (hv->name_ascii)
		for (i = 0; i < n; i++)
			to[i] = hv->name[i];
	else
		memcpy(to, hv->name, n * sizeof(WCHAR));
	out->name = to;
	out->name_chars = n;
	out->type = hv->type;
	out->len = hv->data_len;
	out->data = NULL;
	out->hv = *hv;
}

/* The name stays where it is, as long as the registry is locked. */
static void gb_cm_value_from_overlay(struct gb_cm_value *out, const struct gb_cmo_value_ref *r)
{
	out->name = r->name;
	out->name_chars = r->name_chars;
	out->type = r->type;
	out->len = r->len;
	out->data = r->data;
}

static u32 gb_cm_value_data(const struct gb_cm_key *k, const struct gb_cm_value *v, u8 *dst,
			    u32 cap)
{
	u32 n = min(cap, v->len), got;

	if (v->data) {
		memcpy(dst, v->data, n);
		return n;
	}
	got = k->hive ? gb_hive_value_data(k->hive, &v->hv, dst, n) : 0;
	if (got < n) /* a damaged hive */
		memset(dst + got, 0, n - got);
	return n;
}

static bool gb_cm_find_value(const struct gb_cm_key *k, const WCHAR *name, size_t n,
			     struct gb_cm_value *out)
{
	struct gb_cmo_value_ref r;
	struct gb_hive_value hv;

	switch (gb_cmo_get_value(k->layer, k->path, k->chars, name, n, &r)) {
	case GB_CMO_PRESENT:
		gb_cm_value_from_overlay(out, &r);
		return true;
	case GB_CMO_DELETED:
		return false;
	default:
		break;
	}
	if (!k->hive || k->cell == GB_HCELL_NIL ||
	    !gb_hive_find_value(k->hive, k->cell, name, n, &hv))
		return false;
	gb_cm_value_from_hive(out, &hv);
	return true;
}

static bool gb_cm_value_is(const struct gb_cm_key *k, const struct gb_cm_value *v, u32 type, const u8 *data, u32 len)
{
	u8 *now;
	bool same;

	if (v->type != type || v->len != len)
		return false;
	if (!len || v->data)
		return !len || !memcmp(v->data, data, len);
	now = kvmalloc(len, GFP_KERNEL);
	same = now && gb_cm_value_data(k, v, now, len) == len && !memcmp(now, data, len);
	kvfree(now);
	return same;
}

/* What the overlay asks to make one list of the hive's values and the changes (gb_cmo_hive_value_fn) */
struct gb_cm_hive_values {
	const struct gb_cm_key *k;
	struct gb_cm_value     *room;
};

static const WCHAR *gb_cm_hive_value(void *ctx, u32 place, size_t *chars, u32 *len)
{
	const struct gb_cm_hive_values *c = ctx;
	struct gb_hive_value hv;

	if (!gb_hive_value_at(c->k->hive, c->k->cell, place, &hv))
		return NULL;
	gb_cm_value_from_hive(c->room, &hv);
	*chars = c->room->name_chars;
	*len = c->room->len;
	return c->room->name;
}

static u32 gb_cm_values_in_hive(const struct gb_cm_key *k)
{
	struct gb_hive_key info;

	return k->hive && k->cell != GB_HCELL_NIL && gb_hive_key_info(k->hive, k->cell, &info) ? info.values : 0;
}

static bool gb_cm_value_at(const struct gb_cm_key *k, u32 index, struct gb_cm_value *out)
{
	struct gb_cm_hive_values ctx = { k, out };
	struct gb_cmo_value_ref r;
	struct gb_hive_value hv;
	u32 place;

	if (gb_cmo_value_at(k->layer, k->path, k->chars, index, gb_cm_values_in_hive(k), gb_cm_hive_value, &ctx, &r, &place))
		return false;
	if (r.name) {
		gb_cm_value_from_overlay(out, &r);
		return true;
	}
	if (!gb_hive_value_at(k->hive, k->cell, place, &hv))
		return false;
	gb_cm_value_from_hive(out, &hv);
	return true;
}

/* ---- Information records ---- */

/*
 * Record fields go into the caller's buffer only where they fit: a size probe
 * (a buffer shorter than the record's header) gets the needed size, and no
 * byte is written past `cap`.
 */
static void gb_put32(u8 *b, u32 cap, u32 off, u32 v)
{
	if (off + sizeof(v) <= cap)
		memcpy(b + off, &v, sizeof(v));
}

static void gb_put64(u8 *b, u32 cap, u32 off, u64 v)
{
	if (off + sizeof(v) <= cap)
		memcpy(b + off, &v, sizeof(v));
}

static void gb_copy_clamped(u8 *buf, u32 cap, u32 off, const void *src, u32 len)
{
	if (cap > off)
		memcpy(buf + off, src, min(len, cap - off));
}

static const u8 *gb_cm_key_class(const struct gb_cm_key *k, u16 *len)
{
	const u8 *class = k->cell == GB_HCELL_NIL ? NULL : gb_hive_key_class(k->hive, k->cell, len);

	if (!class)
		class = gb_cmo_key_class(k->layer, k->path, k->chars, len);
	if (!class)
		*len = 0;
	return class;
}

static NTSTATUS gb_cm_key_record(const struct gb_cm_key *k, u32 klass, u8 *buf, u32 cap,
				 u32 *needed)
{
	static const WCHAR machine[] = L"\\REGISTRY\\MACHINE";
	struct gb_hive_key info = { 0 };
	const WCHAR *leaf;
	const u8 *class_bytes;
	u16 class_len;
	u32 hdr, size, nb, max_name;
	size_t leaf_chars;
	NTSTATUS st;

	if (k->cell != GB_HCELL_NIL && !gb_hive_key_info(k->hive, k->cell, &info))
		return STATUS_INTERNAL_ERROR;
	class_bytes = gb_cm_key_class(k, &class_len);
	/* The hive's time until the overlay changed the key */
	info.last_write = max(info.last_write, gb_cmo_key_time(k->layer, k->path, k->chars));
	/* Only the full and cached records report counts; the others skip the walk */
	if (klass == GB_KEY_FULL || klass == GB_KEY_CACHED) {
		info.subkeys = gb_cm_subkey_count(k, &max_name);
		info.max_name = max_name;
	}
	/* The hive's record has the numbers, too, unless values were changed since. */
	if (klass == GB_KEY_FULL || klass == GB_KEY_CACHED) {
		struct gb_cm_hive_values ctx = { k, gb_cm_new_value() };
		struct gb_cmo_values values;

		st = ctx.room ? gb_cmo_count_values(k->layer, k->path, k->chars, gb_cm_values_in_hive(k), gb_cm_hive_value, &ctx, &values) :
				STATUS_INSUFFICIENT_RESOURCES;
		gb_cm_free_value(ctx.room);
		if (st)
			return st;
		info.values = values.count;
		if (values.is_changed) {
			info.max_value_name = values.max_name * sizeof(WCHAR);
			info.max_value_data = values.max_data;
		}
	}
	leaf = gb_cm_leaf(k, &leaf_chars);
	nb = (u32)(leaf_chars * sizeof(WCHAR));

	memset(buf, 0, cap);
	switch (klass) {
	case GB_KEY_BASIC:
		hdr = GB_KEY_BASIC_HDR;
		size = hdr + nb;
		gb_put64(buf, cap, 0, info.last_write);
		gb_put32(buf, cap, 0xc, nb);
		gb_copy_clamped(buf, cap, hdr, leaf, nb);
		break;
	case GB_KEY_NODE:
		hdr = GB_KEY_NODE_HDR;
		size = hdr + nb + class_len;
		gb_put64(buf, cap, 0, info.last_write);
		gb_put32(buf, cap, 0xc, class_len ? hdr + nb : U32_MAX);
		gb_put32(buf, cap, 0x10, class_len);
		gb_put32(buf, cap, 0x14, nb);
		gb_copy_clamped(buf, cap, hdr, leaf, nb);
		if (class_len)
			gb_copy_clamped(buf, cap, hdr + nb, class_bytes, class_len);
		break;
	case GB_KEY_FULL:
		hdr = GB_KEY_FULL_HDR;
		size = hdr + class_len;
		gb_put64(buf, cap, 0, info.last_write);
		gb_put32(buf, cap, 0xc, class_len ? hdr : U32_MAX);
		gb_put32(buf, cap, 0x10, class_len);
		gb_put32(buf, cap, 0x14, info.subkeys);
		gb_put32(buf, cap, 0x18, info.max_name);
		gb_put32(buf, cap, 0x1c, info.max_class);
		gb_put32(buf, cap, 0x20, info.values);
		gb_put32(buf, cap, 0x24, info.max_value_name);
		gb_put32(buf, cap, 0x28, info.max_value_data);
		if (class_len)
			gb_copy_clamped(buf, cap, hdr, class_bytes, class_len);
		break;
	case GB_KEY_NAME:
		hdr = GB_KEY_NAME_HDR;
		nb = (u32)(k->chars * sizeof(WCHAR));
		size = hdr + nb;
		gb_put32(buf, cap, 0, nb);
		gb_copy_clamped(buf, cap, hdr, k->path, nb);
		break;
	case GB_KEY_CACHED:
		hdr = GB_KEY_CACHED_HDR;
		size = hdr;
		gb_put64(buf, cap, 0, info.last_write);
		gb_put32(buf, cap, 0xc, info.subkeys);
		gb_put32(buf, cap, 0x10, info.max_name);
		gb_put32(buf, cap, 0x14, info.values);
		gb_put32(buf, cap, 0x18, info.max_value_name);
		gb_put32(buf, cap, 0x1c, info.max_value_data);
		gb_put32(buf, cap, 0x20, nb);
		break;
	case GB_KEY_FLAGS:
		/* Wow64Flags, KeyFlags, ControlFlags: no redirection, no flags */
		hdr = size = GB_KEY_FLAGS_SIZE;
		break;
	case GB_KEY_VIRTUALIZATION: /* it is not */
		hdr = size = sizeof(u32);
		break;
	case GB_KEY_HANDLE_TAGS:
		hdr = size = sizeof(u32);
		gb_put32(buf, cap, 0, READ_ONCE(k->handle_tags));
		break;
	case GB_KEY_LAYER:
		/* Non-layered keys return STATUS_INVALID_PARAMETER on Windows 10/11. */
		return STATUS_INVALID_PARAMETER;
	case GB_KEY_TRUST:
		/* TrustedKey: those of the machine, not those of a user or a program (ntdll loads code only from the former) */
		hdr = size = sizeof(u32);
		gb_put32(buf, cap, 0, gb_prefix_ci(k->path, k->chars, machine, ARRAY_SIZE(machine) - 1));
		break;
	default:
		return STATUS_INVALID_INFO_CLASS;
	}
	*needed = size;
	if (cap < hdr)
		return STATUS_BUFFER_TOO_SMALL;
	return cap < size ? STATUS_BUFFER_OVERFLOW : STATUS_SUCCESS;
}

static NTSTATUS gb_cm_value_record(const struct gb_cm_key *k, const struct gb_cm_value *v,
				   u32 klass, u8 *buf, u32 cap, u32 *needed)
{
	u32 hdr, nb = (u32)(v->name_chars * sizeof(WCHAR)), data_off, size;

	switch (klass) {
	case GB_KV_BASIC:
		hdr = GB_KV_BASIC_HDR;
		size = hdr + nb;
		memset(buf, 0, min(cap, hdr));
		gb_put32(buf, cap, 4, v->type);
		gb_put32(buf, cap, 8, nb);
		gb_copy_clamped(buf, cap, hdr, v->name, nb);
		break;
	case GB_KV_FULL:
	case GB_KV_FULL_ALIGN64:
		hdr = GB_KV_FULL_HDR;
		/* x64 Windows NT aligns KeyValueFullInformation DataOffset to 8 bytes. */
		data_off = ALIGN(hdr + nb, 8);
		size = data_off + v->len;
		memset(buf, 0, min(cap, data_off));
		gb_put32(buf, cap, 4, v->type);
		gb_put32(buf, cap, 8, data_off);
		gb_put32(buf, cap, 0xc, v->len);
		gb_put32(buf, cap, 0x10, nb);
		gb_copy_clamped(buf, cap, hdr, v->name, nb);
		if (cap > data_off)
			gb_cm_value_data(k, v, buf + data_off, cap - data_off);
		break;
	case GB_KV_PARTIAL:
		hdr = GB_KV_PARTIAL_HDR;
		size = hdr + v->len;
		memset(buf, 0, min(cap, hdr));
		gb_put32(buf, cap, 4, v->type);
		gb_put32(buf, cap, 8, v->len);
		if (cap > hdr)
			gb_cm_value_data(k, v, buf + hdr, cap - hdr);
		break;
	case GB_KV_PARTIAL_ALIGN64:
		hdr = GB_KV_PARTIAL64_HDR;
		size = hdr + v->len;
		memset(buf, 0, min(cap, hdr));
		gb_put32(buf, cap, 0, v->type);
		gb_put32(buf, cap, 4, v->len);
		if (cap > hdr)
			gb_cm_value_data(k, v, buf + hdr, cap - hdr);
		break;
	default:
		return STATUS_INVALID_INFO_CLASS;
	}
	*needed = size;
	if (cap < hdr)
		return STATUS_BUFFER_TOO_SMALL;
	return cap < size ? STATUS_BUFFER_OVERFLOW : STATUS_SUCCESS;
}

/* ---- Operations (kernel pointers) ---- */

/* What a handle has to be good for (KEY_*) */
#define GB_KEY_QUERY_VALUE 0x01U
#define GB_KEY_SET_VALUE   0x02U
#define GB_KEY_ENUMERATE   0x08U
#define GB_KEY_NOTIFY      0x10U
#define GB_KEY_DELETE      0x00010000U

/* Somebody who waits for a change of a key */
struct gb_cm_watch {
	struct list_head   node;    /* in the key's watches, under gb_cm_watch_lock */
	struct completion *over;    /* a caller that waits here; else the rest: */
	struct mm_struct  *mm;
	PETHREAD           thread;
	PVOID              event;
	u64                iosb, apc_routine, apc_context;
	bool               of_driver;
	struct gb_work_job *driver_work; /* tells the driver instead of the APC */
};

/* A session has thousands of these, so there is no limit besides the memory of who asks. */
static DEFINE_SPINLOCK(gb_cm_watch_lock);
static bool gb_cm_stopping;

/* Dispatches outside the registry lock, always on the committed path. */
static void gb_cm_notify_watches(const struct gb_tx *tx, const WCHAR *path, size_t chars,
				 u32 event_bits);

/* `changes`: what to tell those who watch, GB_REG_NOTIFY_*. `fn` can still say that nothing changed. NULL: it only reads. */
static NTSTATUS gb_cm_change_key(HANDLE h, ACCESS_MASK access, const u32 *changes,
				 NTSTATUS (*fn)(struct gb_cm_key *cur, void *ctx), void *ctx)
{
	const bool write = changes;
	struct gb_cm_key *cur = NULL, *k;
	PVOID obj;
	NTSTATUS st = gb_ob_is_kernel_handle(h) ? gb_ob_reference_by_handle(h, gb_cm_key_type, &obj, NULL) :
						  gb_ob_reference_user_granted(h, gb_cm_key_type, access, &obj);

	if (st)
		return st;
	k = obj;
	if (write)
		down_write(&gb_cm_lock);
	else
		down_read(&gb_cm_lock);
	if (!write && gb_cm_is_known(k)) {
		st = fn(k, ctx); /* reading changes nothing in it */
	} else {
		cur = gb_cm_scratch();
		st = cur ? gb_cm_resolve_object(k, k->is_link, cur) : STATUS_INSUFFICIENT_RESOURCES;
		if (!st)
			st = fn(cur, ctx);
	}
	if (write)
		up_write(&gb_cm_lock);
	else
		up_read(&gb_cm_lock);
	if (write && NT_SUCCESS(st) && *changes)
		gb_cm_notify_watches(k->tx, cur->path, cur->chars, *changes);
	kfree(cur);
	gb_ob_dereference(obj);
	if (write)
		gb_uac_restore_if_active();
	return st;
}

static NTSTATUS gb_cm_with_key(HANDLE h, ACCESS_MASK access,
			       NTSTATUS (*fn)(struct gb_cm_key *cur, void *ctx), void *ctx)
{
	return gb_cm_change_key(h, access, NULL, fn, ctx);
}

/*
 * The configuration manager's parse routine reports any missing component as
 * STATUS_OBJECT_NAME_NOT_FOUND (ERROR_FILE_NOT_FOUND); callers rely on it, e.g.
 * RegCreateKeyEx creating missing intermediate keys one by one, or the RPC runtime
 * reading optional keys. The resolver's PATH_NOT_FOUND stays internal.
 */
static NTSTATUS gb_cm_service_status(NTSTATUS st)
{
	return st == STATUS_OBJECT_PATH_NOT_FOUND ? STATUS_OBJECT_NAME_NOT_FOUND : st;
}

static ACCESS_MASK gb_cm_map_key_access(ACCESS_MASK desired)
{
	ACCESS_MASK m = desired;

	if (!m || (m & 0x02000000U)) /* 0 or MAXIMUM_ALLOWED */
		return 0x000F003FU;  /* KEY_ALL_ACCESS */
	if (m & 0x80000000U) /* GENERIC_READ */
		m |= 0x00020019U;
	if (m & 0x40000000U) /* GENERIC_WRITE */
		m |= 0x00020006U;
	if (m & 0x20000000U) /* GENERIC_EXECUTE */
		m |= 0x00020019U;
	if (m & 0x10000000U) /* GENERIC_ALL */
		m |= 0x000F003FU;
	m &= 0x000F003FU;
	return m ? m : 0x00020019U;
}

static void gb_cm_free_watch(struct gb_cm_watch *w)
{
	if (w->event)
		gb_ob_dereference(w->event);
	if (w->thread)
		gb_ps_dereference(w->thread);
	if (w->mm)
		mmdrop(w->mm);
	if (w->driver_work)
		gb_ex_work_drop(w->driver_work);
	kfree(w);
}

/*
 * Drivers of Windows have the status block for such a watch on their stack, which is something else by the time the key changes. So
 * a driver hears of the end only through its event and its work item.
 */
static void gb_cm_answer(struct gb_cm_watch *w, NTSTATUS st)
{
	if (!w->of_driver)
		(void)gb_iosb_put_in(w->mm, w->iosb, st, 0);
}

/* The wait is over. The caller has taken it out of its list. */
static void gb_cm_end_watch(struct gb_cm_watch *w, NTSTATUS st)
{
	if (w->over) {
		complete(w->over);
		return;
	}
	gb_cm_answer(w, st);
	if (w->event)
		gb_ke_signal_object((DISPATCHER_HEADER *)w->event);
	if (w->driver_work)
		gb_ex_work_queue(w->driver_work);
	w->driver_work = NULL;
	if (w->apc_routine)
		gb_ke_queue_user_apc(w->thread, w->apc_routine, w->apc_context, gb_iosb_address(w->iosb), 0, false);
	gb_cm_free_watch(w);
}

static void gb_cm_end_watches(struct list_head *ended, NTSTATUS st)
{
	struct gb_cm_watch *w, *tmp;

	list_for_each_entry_safe(w, tmp, ended, node) {
		list_del_init(&w->node);
		gb_cm_end_watch(w, st);
	}
}

/*
 * A key has changed. Only the objects of this key and of those above it can want to know, and these are found by their paths.
 * Who has asked once hears of every change: when nobody waits right now, the next request is answered at once.
 */
static void gb_cm_notify_watches(const struct gb_tx *tx, const WCHAR *path, size_t chars,
				 u32 event_bits)
{
	size_t parent = chars, end, from = 0;
	struct gb_cm_key *k;
	LIST_HEAD(ended);
	unsigned long flags;
	u32 hash = 0;

	if (!path || !chars || !event_bits)
		return;
	while (parent > 0 && path[parent - 1] != '\\')
		parent--;
	parent = parent ? parent - 1 : 0;
	spin_lock_irqsave(&gb_cm_watch_lock, flags);
	spin_lock(&gb_cm_path_lock);
	for (end = 1; end <= chars; end++) {
		if (end < chars && path[end] != '\\')
			continue;
		hash = gb_cmo_path_hash(path + from, end - from, hash);
		from = end;
		hash_for_each_possible(gb_cm_objects, k, by_path, hash) {
			if (!(k->watch_filter & event_bits) || (tx && k->tx != tx) || !gb_eq_ci(k->path, k->chars, path, end))
				continue;
			if (!k->watch_tree && end != chars && !(end == parent && (event_bits & GB_REG_NOTIFY_CHANGE_NAME)))
				continue;
			k->changed = list_empty(&k->watches);
			list_splice_tail_init(&k->watches, &ended);
		}
	}
	spin_unlock(&gb_cm_path_lock);
	spin_unlock_irqrestore(&gb_cm_watch_lock, flags);
	gb_cm_end_watches(&ended, STATUS_NOTIFY_ENUM_DIR);
}

/* The key's last handle is closed, or, without one, everything ends. */
static void gb_cm_cancel_watches_for_key(struct gb_cm_key *key_obj)
{
	struct gb_cm_key *k;
	LIST_HEAD(ended);
	unsigned long flags;

	spin_lock_irqsave(&gb_cm_watch_lock, flags);
	if (key_obj) {
		key_obj->watch_filter = 0;
		list_splice_tail_init(&key_obj->watches, &ended);
	} else {
		spin_lock(&gb_cm_path_lock);
		list_for_each_entry(k, &gb_cm_key_objects, objects)
			list_splice_tail_init(&k->watches, &ended);
		spin_unlock(&gb_cm_path_lock);
	}
	spin_unlock_irqrestore(&gb_cm_watch_lock, flags);
	gb_cm_end_watches(&ended, STATUS_NOTIFY_CLEANUP);
}

static void gb_cm_key_close_proc(PEPROCESS process, PVOID object, ULONG handle_count)
{
	(void)process;
	if (object && handle_count <= 1U)
		gb_cm_cancel_watches_for_key(object);
}

/* Runs without gb_cm_lock: the last key of an app hive unloads it. */
static void gb_cm_key_delete_proc(PVOID object)
{
	struct gb_cm_key *key = object;
	unsigned long flags;

	gb_cm_cancel_watches_for_key(key); /* one that began while the last handle was closed */
	spin_lock_irqsave(&gb_cm_path_lock, flags);
	list_del(&key->objects);
	hash_del(&key->by_path);
	spin_unlock_irqrestore(&gb_cm_path_lock, flags);
	kfree(key->path);
	gb_cm_loaded_release(key->from);
	if (key->tx)
		gb_ob_dereference(key->tx);
}

/* ---- Security of keys ---- */

static u8 *gb_cm_file_security(const u8 *sd, u32 *len);

static const struct gb_generic_mapping gb_cm_key_mapping = {
	.generic_read = 0x00020019U,
	.generic_write = 0x00020006U,
	.generic_execute = 0x00020019U,
	.generic_all = 0x000F003FU,
};

/* Under gb_cm_lock: the key's own descriptor, set since the hive was written or from the hive. */
static const u8 *gb_cm_own_sd(const struct gb_cm_key *k, u32 *len)
{
	const u8 *sd = gb_cmo_key_security(k->layer, k->path, k->chars, len);

	return sd || k->cell == GB_HCELL_NIL ? sd : gb_hive_key_security(k->hive, k->cell, len);
}

/*
 * As above, or that of the next key above which has one: keys that were created before
 * descriptors were kept have none. NULL above the hives.
 */
static const u8 *gb_cm_key_sd(const struct gb_cm_key *k, u32 *len)
{
	const u8 *sd = gb_cm_own_sd(k, len);
	struct gb_cm_key *up;
	size_t n = k->chars;

	if (sd || !k->hive)
		return sd;
	up = gb_cm_scratch();
	while (up && !sd) {
		while (n && k->path[n - 1] != '\\')
			n--;
		if (n < 2 || gb_cm_resolve_opts(k->layer, k->path, --n, true, up) || !up->hive)
			break;
		sd = gb_cm_own_sd(up, len);
	}
	kfree(up);
	return sd;
}

bool gb_cm_is_key_object(PVOID object)
{
	return object && gb_ob_is_object(object) && gb_ob_type_of(object) == gb_cm_key_type;
}

NTSTATUS gb_cm_load_security(PVOID object, u8 **out, u32 *out_len)
{
	struct gb_cm_key *key = object, *cur = gb_cm_scratch();
	const u8 *sd = NULL;
	NTSTATUS st;
	u32 len = 0;

	*out = NULL;
	*out_len = 0;
	if (!cur)
		return STATUS_INSUFFICIENT_RESOURCES;
	down_read(&gb_cm_lock);
	st = gb_cm_resolve_object(key, true, cur);
	if (!st)
		sd = gb_cm_key_sd(cur, &len);
	if (sd) {
		*out = gb_cm_file_security(sd, &len);
		*out_len = len;
		if (!*out)
			st = STATUS_INSUFFICIENT_RESOURCES;
	}
	up_read(&gb_cm_lock);
	kfree(cur);
	return st;
}

NTSTATUS gb_cm_store_security(PVOID object, const u8 *sd, u32 len)
{
	struct gb_cm_key *key = object, *cur = gb_cm_scratch();
	NTSTATUS st;

	if (!cur)
		return STATUS_INSUFFICIENT_RESOURCES;
	down_write(&gb_cm_lock);
	st = gb_cm_resolve_object(key, true, cur);
	/* Nobody changes the security in an app hive (measured on Windows 11). */
	if (!st && ((cur->from && cur->from->is_app) || !cur->hive))
		st = STATUS_ACCESS_DENIED;
	if (!st)
		st = gb_cmo_set_security(cur->layer, cur->path, cur->chars, sd, len,
					 cur->is_volatile, false);
	up_write(&gb_cm_lock);
	if (!st)
		gb_cm_notify_watches(key->tx, cur->path, cur->chars, GB_REG_NOTIFY_CHANGE_SECURITY);
	kfree(cur);
	return st;
}

/* Under gb_cm_lock (write): a new key gets its security from its parent and its creator. */
static NTSTATUS gb_cm_new_key_security(const struct gb_cm_key *key, const struct gb_cm_key *parent,
				       const struct gb_se_creator *creator)
{
	u32 above_len = 0, len = 0;
	const u8 *above = gb_cm_key_sd(parent, &above_len);
	u8 *sd = NULL;
	NTSTATUS st;

	/* In an app hive all keys have the root's; the kernel's own keys take the parent's. */
	if (above && (!creator || (parent->from && parent->from->is_app))) {
		len = above_len;
		sd = kmemdup(above, len, GFP_KERNEL);
	} else if (creator) {
		sd = gb_se_new_container_sd(above, above_len, creator, &gb_cm_key_mapping, &len);
	} else {
		return STATUS_SUCCESS;
	}
	st = sd ? gb_cmo_set_security(key->layer, key->path, key->chars, sd, len,
				      key->is_volatile, true) :
		  STATUS_INSUFFICIENT_RESOURCES;
	kfree(sd);
	return st;
}

static size_t gb_cm_key_query_name(PVOID object, WCHAR *buf, size_t buf_chars)
{
	const struct gb_cm_key *key = object;
	unsigned long flags;
	size_t n;

	spin_lock_irqsave(&gb_cm_path_lock, flags);
	n = key->chars <= buf_chars ? key->chars : 0;
	memcpy(buf, key->path, n * sizeof(WCHAR));
	spin_unlock_irqrestore(&gb_cm_path_lock, flags);
	return n;
}

/* App hives have a place in the namespace, but nobody gets in by name. */
static bool gb_cm_is_app_name(HANDLE root, const WCHAR *name, size_t chars)
{
	static const WCHAR top[] = L"\\REGISTRY\\A";

	return !root && gb_prefix_ci(name, chars, top, ARRAY_SIZE(top) - 1);
}

/* Under gb_cm_lock: what the transaction changed; it has to be running. */
static NTSTATUS gb_cm_layer_of(const struct gb_tx *tx, struct gb_cmo_layer **layer)
{
	*layer = tx ? tx->layer : NULL;
	return tx && !*layer ? STATUS_TRANSACTION_NOT_ACTIVE : STATUS_SUCCESS;
}

/* `tx`: the transaction to open the key in, or NULL for the one of `root` */
static NTSTATUS gb_cm_open_any_key(HANDLE root, const WCHAR *name, size_t chars,
				   ACCESS_MASK desired_access, ULONG attributes, struct gb_tx *tx,
				   PHANDLE out)
{
	struct gb_cmo_layer *layer;
	struct gb_cm_key *key = gb_cm_scratch();
	PVOID obj = NULL;
	size_t n = 0;
	NTSTATUS st;

	if (!key)
		return STATUS_INSUFFICIENT_RESOURCES;
	st = gb_cm_compose(root, name, chars, key->path, &n, &tx);
	if (st) {
		kfree(key);
		return st;
	}
	down_read(&gb_cm_lock);
	st = gb_cm_layer_of(tx, &layer);
	if (!st)
		st = gb_cm_service_status(gb_cm_resolve_opts(
			layer, key->path, n, !!(attributes & GB_OBJ_OPENLINK), key));
	if (!st)
		st = gb_cm_new_key_object(key, tx, &obj);
	up_read(&gb_cm_lock);
	kfree(key);
	if (tx)
		gb_ob_dereference(tx);
	if (!st)
		st = gb_ob_insert(obj, 0, 0, &obj, NULL);
	if (st)
		return st;
	st = gb_ob_create_handle(obj, gb_cm_map_key_access(desired_access), attributes, out);
	gb_ob_dereference(obj);
	return st;
}

static NTSTATUS gb_cm_open_key_access(HANDLE root, const WCHAR *name, size_t chars,
				      ACCESS_MASK desired_access, ULONG attributes,
				      struct gb_tx *tx, PHANDLE out)
{
	if (gb_cm_is_app_name(root, name, chars))
		return STATUS_ACCESS_DENIED;
	return gb_cm_open_any_key(root, name, chars, desired_access, attributes, tx, out);
}

NTSTATUS gb_cm_open_key(HANDLE root, const WCHAR *name, size_t chars, ULONG attributes,
			PHANDLE out)
{
	return gb_cm_open_key_access(root, name, chars, 0x000F003FU, attributes, NULL, out);
}

NTSTATUS gb_cm_open_key_for_caller(HANDLE root, const WCHAR *name, size_t chars, ACCESS_MASK access, PHANDLE out)
{
	return gb_cm_open_key_access(root, name, chars, access, GB_OBJ_CASE_INSENSITIVE, NULL, out);
}

static NTSTATUS gb_cm_create_key_access(HANDLE root, const WCHAR *name, size_t chars,
					ACCESS_MASK desired_access, ULONG attributes,
					const u8 *class_data, u16 class_len, ULONG options,
					struct gb_tx *tx, PHANDLE out, ULONG *disposition,
					const struct gb_se_creator *creator)
{
	struct gb_cmo_layer *layer;
	struct gb_cm_key *key = gb_cm_scratch(), *parent = gb_cm_scratch();
	const bool with_sd = gb_se_creator_has_sd(creator);
	PVOID obj = NULL;
	size_t n, pn;
	bool created_new = false;
	NTSTATUS st;

	if (!key || !parent) {
		st = STATUS_INSUFFICIENT_RESOURCES;
		goto out;
	}
	if (gb_cm_is_app_name(root, name, chars)) {
		st = STATUS_ACCESS_DENIED;
		goto out;
	}
	st = gb_cm_compose(root, name, chars, key->path, &n, &tx);
	if (st)
		goto out;
	down_write(&gb_cm_lock);
	st = gb_cm_layer_of(tx, &layer);
	if (!st) {
		bool open_link = !!(attributes & GB_OBJ_OPENLINK);
		bool is_volatile = !!(options & GB_REG_OPTION_VOLATILE);
		bool is_link = !!(options & GB_REG_OPTION_CREATE_LINK);

		st = gb_cm_resolve_opts(layer, key->path, n, open_link, key);
		if (!st) {
			if (disposition)
				*disposition = GB_REG_OPENED_EXISTING_KEY;
		} else if (st == STATUS_OBJECT_NAME_NOT_FOUND) {
			/* The parent must exist; the key path is canonical up to it */
			pn = key->chars;
			while (pn > 0 && key->path[pn - 1] != '\\')
				pn--;
			if (pn < 2) {
				st = STATUS_OBJECT_NAME_INVALID;
			} else {
				memcpy(parent->path, key->path, (pn - 1) * sizeof(WCHAR));
				st = gb_cm_resolve_opts(layer, parent->path, pn - 1, false, parent);
				if (!st && !parent->hive &&
				    !gb_cmo_key_created(layer, parent->path, parent->chars))
					st = STATUS_ACCESS_DENIED; /* nothing directly above hives */
				if (!st && parent->is_volatile && !is_volatile)
					st = STATUS_CHILD_MUST_BE_VOLATILE;
				if (!st && with_sd && parent->from && parent->from->is_app)
					st = STATUS_ACCESS_DENIED;
				if (!st)
					st = gb_cmo_create_key(layer, key->path, key->chars,
							       class_data, class_len, is_volatile,
							       is_link);
				if (!st)
					st = gb_cm_resolve_opts(layer, key->path, key->chars,
								open_link || is_link, key);
				if (!st)
					st = gb_cm_new_key_security(key, parent, creator);
				if (is_link)
					gb_cm_forget_places();
				if (!st) {
					created_new = true;
					if (disposition)
						*disposition = GB_REG_CREATED_NEW_KEY;
				}
			}
		}
		if (!st)
			st = gb_cm_new_key_object(key, tx, &obj);
	}
	up_write(&gb_cm_lock);
	gb_uac_restore_if_active();
	if (created_new && !st)
		gb_cm_notify_watches(tx, key->path, key->chars, GB_REG_NOTIFY_CHANGE_NAME);
	st = gb_cm_service_status(st);
	if (tx)
		gb_ob_dereference(tx);
	if (!st)
		st = gb_ob_insert(obj, 0, 0, &obj, NULL);
out:
	kfree(parent);
	kfree(key);
	if (st)
		return st;
	st = gb_ob_create_handle(obj, gb_cm_map_key_access(desired_access), attributes, out);
	gb_ob_dereference(obj);
	return st;
}

NTSTATUS gb_cm_create_key(HANDLE root, const WCHAR *name, size_t chars, ULONG attributes,
			  const u8 *class_data, u16 class_len, ULONG options, PHANDLE out,
			  ULONG *disposition)
{
	return gb_cm_create_key_access(root, name, chars, 0x000F003FU, attributes,
				       class_data, class_len, options, NULL, out, disposition,
				       NULL);
}

struct gb_cm_op {
	u32          klass;
	u8          *buf;
	u32          cap;
	u32         *needed;
	u32          index;
	const WCHAR *name;
	size_t       chars;
	u32          type;
	const u8    *data;
	u32          len;
	u32          changes; /* GB_REG_NOTIFY_* */
};

static NTSTATUS gb_cm_do_query_key(struct gb_cm_key *k, void *p)
{
	struct gb_cm_op *c = p;

	return gb_cm_key_record(k, c->klass, c->buf, c->cap, c->needed);
}

NTSTATUS gb_cm_query_key(HANDLE h, u32 klass, u8 *buf, u32 cap, u32 *needed)
{
	struct gb_cm_op c = { .klass = klass, .buf = buf, .cap = cap, .needed = needed };

	/* The name is for everybody who has the key open (as on Windows). */
	return gb_cm_with_key(h, klass == GB_KEY_NAME || klass == GB_KEY_HANDLE_TAGS ? 0 : GB_KEY_QUERY_VALUE, gb_cm_do_query_key, &c);
}

static NTSTATUS gb_cm_do_enumerate_key(struct gb_cm_key *k, void *p)
{
	struct gb_cm_op *c = p;
	struct gb_cm_key *sub = gb_cm_scratch();
	WCHAR name[GB_CM_MAX_NAME];
	NTSTATUS st = STATUS_NO_MORE_ENTRIES;
	size_t n;
	u32 cell;

	if (!sub)
		return STATUS_INSUFFICIENT_RESOURCES;
	if (gb_cm_subkey_cell_at(k, c->index, name, &n, &cell))
		st = gb_cm_go_down(k, name, n, cell, sub);
	if (!st)
		st = gb_cm_key_record(sub, c->klass, c->buf, c->cap, c->needed);
	kfree(sub);
	return st;
}

NTSTATUS gb_cm_enumerate_key(HANDLE h, u32 index, u32 klass, u8 *buf, u32 cap, u32 *needed)
{
	struct gb_cm_op c = { .klass = klass, .buf = buf, .cap = cap, .needed = needed,
			      .index = index };

	/* Windows NT NtEnumerateKey only supports Basic (0), Node (1), and Full (2). */
	if (klass > GB_KEY_FULL)
		return STATUS_INVALID_PARAMETER;
	return gb_cm_with_key(h, GB_KEY_ENUMERATE, gb_cm_do_enumerate_key, &c);
}

static NTSTATUS gb_cm_do_query_value(struct gb_cm_key *k, void *p)
{
	struct gb_cm_op *c = p;
	struct gb_cm_value *v = gb_cm_new_value();
	NTSTATUS st;

	if (!v)
		return STATUS_INSUFFICIENT_RESOURCES;
	if (!gb_cm_find_value(k, c->name, c->chars, v))
		st = STATUS_OBJECT_NAME_NOT_FOUND;
	else
		st = gb_cm_value_record(k, v, c->klass, c->buf, c->cap, c->needed);
	gb_cm_free_value(v);
	return st;
}

NTSTATUS gb_cm_query_value(HANDLE h, const WCHAR *name, size_t chars, u32 klass, u8 *buf,
			   u32 cap, u32 *needed)
{
	struct gb_cm_op c = { .klass = klass, .buf = buf, .cap = cap, .needed = needed,
			      .name = name, .chars = chars };

	return gb_cm_with_key(h, GB_KEY_QUERY_VALUE, gb_cm_do_query_value, &c);
}

static NTSTATUS gb_cm_do_enumerate_value(struct gb_cm_key *k, void *p)
{
	struct gb_cm_op *c = p;
	struct gb_cm_value *v = gb_cm_new_value();
	NTSTATUS st;

	if (!v)
		return STATUS_INSUFFICIENT_RESOURCES;
	if (!gb_cm_value_at(k, c->index, v))
		st = STATUS_NO_MORE_ENTRIES;
	else
		st = gb_cm_value_record(k, v, c->klass, c->buf, c->cap, c->needed);
	gb_cm_free_value(v);
	return st;
}

NTSTATUS gb_cm_enumerate_value(HANDLE h, u32 index, u32 klass, u8 *buf, u32 cap, u32 *needed)
{
	struct gb_cm_op c = { .klass = klass, .buf = buf, .cap = cap, .needed = needed,
			      .index = index };

	return gb_cm_with_key(h, GB_KEY_QUERY_VALUE, gb_cm_do_enumerate_value, &c);
}

static NTSTATUS gb_cm_do_set_value(struct gb_cm_key *k, void *p)
{
	struct gb_cm_op *c = p;
	struct gb_cm_value *v;
	NTSTATUS st;

	if (!k->hive && !gb_cmo_key_created(k->layer, k->path, k->chars))
		return STATUS_ACCESS_DENIED;
	v = gb_cm_new_value();
	if (!v)
		return STATUS_INSUFFICIENT_RESOURCES;
	st = gb_cmo_touch_key(k->layer, k->path, k->chars);
	/* The same once more is a success and changes nothing: the key keeps its time, and nobody is told (measured on Windows 11). */
	if (!st && gb_cm_find_value(k, c->name, c->chars, v) && gb_cm_value_is(k, v, c->type, c->data, c->len))
		c->changes = 0;
	else if (!st)
		st = gb_cmo_set_value(k->layer, k->path, k->chars, c->name, c->chars, c->type,
				      c->data, c->len, k->is_volatile);
	gb_cm_free_value(v);
	return st;
}

NTSTATUS gb_cm_set_value(HANDLE h, const WCHAR *name, size_t chars, u32 type, const u8 *data,
			 u32 len)
{
	struct gb_cm_op c = { .name = name, .chars = chars, .type = type, .data = data, .len = len,
			      .changes = GB_REG_NOTIFY_CHANGE_LAST_SET };

	return gb_cm_change_key(h, GB_KEY_SET_VALUE, &c.changes, gb_cm_do_set_value, &c);
}

static NTSTATUS gb_cm_do_delete_value(struct gb_cm_key *k, void *p)
{
	struct gb_cm_op *c = p;
	struct gb_cm_value *v = gb_cm_new_value();
	NTSTATUS st;

	if (!v)
		return STATUS_INSUFFICIENT_RESOURCES;
	st = gb_cmo_touch_key(k->layer, k->path, k->chars);
	if (!st && !gb_cm_find_value(k, c->name, c->chars, v))
		st = STATUS_OBJECT_NAME_NOT_FOUND;
	if (!st)
		st = gb_cmo_delete_value(k->layer, k->path, k->chars, c->name, c->chars,
					 k->is_volatile);
	gb_cm_free_value(v);
	return st;
}

NTSTATUS gb_cm_delete_value(HANDLE h, const WCHAR *name, size_t chars)
{
	struct gb_cm_op c = { .name = name, .chars = chars, .changes = GB_REG_NOTIFY_CHANGE_LAST_SET };

	return gb_cm_change_key(h, GB_KEY_SET_VALUE, &c.changes, gb_cm_do_delete_value, &c);
}

static NTSTATUS gb_cm_do_delete_key(struct gb_cm_key *k, void *p)
{
	WCHAR name[GB_CM_MAX_NAME];
	NTSTATUS st;
	size_t n;

	/* Hive roots and the keys above them stay */
	if (!k->hive ? !gb_cmo_key_created(k->layer, k->path, k->chars) :
		       k->cell == k->hive->root)
		return STATUS_ACCESS_DENIED;
	if (gb_cm_subkey_at(k, 0, name, &n))
		return STATUS_CANNOT_DELETE;
	st = gb_cmo_delete_key(k->layer, k->path, k->chars);
	if (!st)
		gb_cm_kill_objects(k->path, k->chars, p, false);
	return st;
}

struct gb_cm_subkey { /* KEY_BASIC_INFORMATION */
	s64 written;
	u32 title, name_bytes;
	WCHAR name[256];
};

NTSTATUS gb_cm_delete_key(HANDLE h)
{
	static const u32 changes = GB_REG_NOTIFY_CHANGE_NAME;
	struct gb_tx *tx = NULL;
	NTSTATUS st;
	PVOID obj;

	if (!gb_ob_reference_by_handle(h, gb_cm_key_type, &obj, NULL)) {
		tx = ((struct gb_cm_key *)obj)->tx; /* only compared */
		gb_ob_dereference(obj);
	}
	st = gb_cm_change_key(h, GB_KEY_DELETE, &changes, gb_cm_do_delete_key, tx);
	return st == STATUS_KEY_DELETED ? STATUS_SUCCESS : st; /* measured on Windows 11 */
}

static NTSTATUS gb_cm_delete_below(HANDLE key, struct gb_cm_subkey *below, unsigned int depth)
{
	NTSTATUS st = STATUS_SUCCESS;
	HANDLE child;
	u32 used;

	/* Always the first one: the next has its place when it is gone. */
	while (NT_SUCCESS(st) && NT_SUCCESS(gb_cm_enumerate_key(key, 0, 0, (u8 *)below, sizeof(*below), &used))) {
		st = gb_cm_open_key(key, below->name, below->name_bytes / sizeof(WCHAR), GB_OBJ_KERNEL_HANDLE | GB_OBJ_CASE_INSENSITIVE, &child);
		if (!NT_SUCCESS(st))
			break;
		st = depth ? gb_cm_delete_below(child, below, depth - 1) : STATUS_NAME_TOO_LONG;
		if (NT_SUCCESS(st))
			st = gb_cm_delete_key(child);
		gb_ob_close_handle(child);
	}
	return st;
}

NTSTATUS gb_cm_delete_path(const char *path)
{
	struct gb_cm_subkey *below = kmalloc(sizeof(*below), GFP_KERNEL);
	WCHAR *wide = kmalloc_array(GLASSBONE_MAX_WIN_PATH, sizeof(WCHAR), GFP_KERNEL);
	NTSTATUS st = STATUS_INSUFFICIENT_RESOURCES;
	HANDLE key;
	int chars;

	if (below && wide) {
		chars = gb_ascii_to_utf16(path, wide, GLASSBONE_MAX_WIN_PATH);
		st = gb_cm_open_key(NULL, wide, chars, GB_OBJ_KERNEL_HANDLE | GB_OBJ_CASE_INSENSITIVE, &key);
		if (NT_SUCCESS(st)) {
			st = gb_cm_delete_below(key, below, 16);
			if (NT_SUCCESS(st))
				st = gb_cm_delete_key(key);
			gb_ob_close_handle(key);
		}
	}
	kfree(wide);
	kfree(below);
	return st;
}

/* ---- Renaming ---- */

struct gb_cm_tree_walk {
	struct gb_cm_key  *key;
	struct gb_cm_value value;
	WCHAR              name[GB_CM_MAX_NAME];
	WCHAR              copy[GB_CM_MAX_PATH]; /* path of the key's copy */
	size_t             copy_chars;
	u32                next[GB_CM_MAX_PATH / 2]; /* at each level: the subkey to visit next */
};

static bool gb_cm_push_name(WCHAR *path, size_t *chars, const WCHAR *name, size_t n)
{
	if (*chars + 1 + n >= GB_CM_MAX_PATH)
		return false;
	path[(*chars)++] = '\\';
	memcpy(path + *chars, name, n * sizeof(WCHAR));
	*chars += n;
	return true;
}

static void gb_cm_pop_name(const WCHAR *path, size_t *chars)
{
	while (*chars && path[--*chars] != '\\')
		;
}

static NTSTATUS gb_cm_walk_to(struct gb_cm_tree_walk *w, struct gb_cmo_layer *layer)
{
	return gb_cm_resolve_opts(layer, w->key->path, w->key->chars, true, w->key);
}

/* One key with its class, security and values */
static NTSTATUS gb_cm_copy_key(struct gb_cm_tree_walk *w)
{
	const struct gb_cm_key *k = w->key;
	const struct gb_cm_value *v = &w->value;
	u32 sd_len = 0;
	u16 class_len;
	const u8 *class = gb_cm_key_class(k, &class_len), *sd = gb_cm_own_sd(k, &sd_len);
	NTSTATUS st = gb_cmo_create_key(k->layer, w->copy, w->copy_chars, class, class_len,
					k->is_volatile, k->is_link);

	if (!st && sd)
		st = gb_cmo_set_security(k->layer, w->copy, w->copy_chars, sd, sd_len,
					 k->is_volatile, true);
	for (u32 i = 0; !st && gb_cm_value_at(k, i, &w->value); i++) {
		u8 *data = kvzalloc(max(v->len, 1U), GFP_KERNEL);

		if (!data)
			return STATUS_INSUFFICIENT_RESOURCES;
		gb_cm_value_data(k, v, data, v->len);
		st = gb_cmo_set_value(k->layer, w->copy, w->copy_chars, v->name, v->name_chars,
				      v->type, data, v->len, k->is_volatile);
		kvfree(data);
	}
	return st;
}

/* Copies w->key and everything below it to w->copy. */
static NTSTATUS gb_cm_copy_tree(struct gb_cm_tree_walk *w)
{
	struct gb_cmo_layer *layer = w->key->layer;
	NTSTATUS st = gb_cm_copy_key(w);
	u32 depth = 0;
	size_t n;

	w->next[0] = 0;
	while (!st) {
		struct gb_hive_key info = { 0 };

		if (gb_cm_subkey_at(w->key, w->next[depth]++, w->name, &n)) {
			if (!gb_cm_push_name(w->key->path, &w->key->chars, w->name, n) ||
			    !gb_cm_push_name(w->copy, &w->copy_chars, w->name, n) ||
			    ++depth >= ARRAY_SIZE(w->next))
				return STATUS_NAME_TOO_LONG;
			w->next[depth] = 0;
			st = gb_cm_walk_to(w, layer);
			if (!st)
				st = gb_cm_copy_key(w);
			continue;
		}
		if (w->key->cell != GB_HCELL_NIL)
			gb_hive_key_info(w->key->hive, w->key->cell, &info);
		gb_cmo_set_key_time(layer, w->copy, w->copy_chars,
				    max(info.last_write, gb_cmo_key_time(layer, w->key->path, w->key->chars)));
		if (!depth--)
			break;
		gb_cm_pop_name(w->key->path, &w->key->chars);
		gb_cm_pop_name(w->copy, &w->copy_chars);
		st = gb_cm_walk_to(w, layer);
	}
	return st;
}

/* Deletes the key at `path` and everything below it, from the ends of the tree. */
static NTSTATUS gb_cm_delete_tree(struct gb_cm_tree_walk *w, struct gb_cmo_layer *layer,
				  const WCHAR *path, size_t chars)
{
	NTSTATUS st;
	size_t n;

	memcpy(w->key->path, path, chars * sizeof(WCHAR));
	w->key->chars = chars;
	for (;;) {
		st = gb_cm_walk_to(w, layer);
		if (st)
			return st;
		if (gb_cm_subkey_at(w->key, 0, w->name, &n)) {
			if (!gb_cm_push_name(w->key->path, &w->key->chars, w->name, n))
				return STATUS_NAME_TOO_LONG;
			continue;
		}
		st = gb_cmo_delete_key(layer, w->key->path, w->key->chars);
		gb_cm_forget_places();
		if (st || w->key->chars <= chars)
			return st;
		gb_cm_pop_name(w->key->path, &w->key->chars);
	}
}

/* Open handles follow their keys. */
static void gb_cm_move_objects(const struct gb_cm_key *from, const WCHAR *to, size_t to_chars)
{
	struct gb_cm_key *k;
	unsigned long flags;

	spin_lock_irqsave(&gb_cm_path_lock, flags);
	list_for_each_entry(k, &gb_cm_key_objects, objects) {
		const size_t rest = k->chars - from->chars;
		WCHAR *path;

		if (k->is_dead || !gb_prefix_ci(k->path, k->chars, from->path, from->chars))
			continue;
		path = kmalloc_array(to_chars + rest, sizeof(WCHAR), GFP_ATOMIC);
		if (!path) {
			k->is_dead = true;
			continue;
		}
		memcpy(path, to, to_chars * sizeof(WCHAR));
		memcpy(path + to_chars, k->path + from->chars, rest * sizeof(WCHAR));
		kfree(k->path);
		k->path = path;
		k->chars = to_chars + rest;
		hash_del(&k->by_path);
		hash_add(gb_cm_objects, &k->by_path, gb_cmo_path_hash(path, k->chars, 0));
	}
	spin_unlock_irqrestore(&gb_cm_path_lock, flags);
	gb_cm_forget_places();
}

/*
 * The hives are never written to, so a renamed key is a copy of the whole tree, and the old one is
 * deleted. Both are one record of the journal. Not done: renaming in a transaction.
 */
static NTSTATUS gb_cm_do_rename_key(struct gb_cm_key *k, void *p)
{
	const struct gb_cm_op *c = p;
	struct gb_cm_tree_walk *w;
	size_t to_chars = k->chars;
	WCHAR *to = NULL;
	NTSTATUS st;

	if (!k->hive ? !gb_cmo_key_created(k->layer, k->path, k->chars) :
		       k->cell == k->hive->root)
		return STATUS_ACCESS_DENIED;
	if (k->layer)
		return STATUS_NOT_SUPPORTED;
	w = kvzalloc(sizeof(*w), GFP_KERNEL);
	to = kmalloc_array(GB_CM_MAX_PATH, sizeof(WCHAR), GFP_KERNEL);
	if (w)
		w->key = gb_cm_scratch();
	st = STATUS_INSUFFICIENT_RESOURCES;
	if (!w || !w->key || !to)
		goto out;
	memcpy(to, k->path, k->chars * sizeof(WCHAR));
	gb_cm_pop_name(to, &to_chars);
	st = STATUS_NAME_TOO_LONG;
	if (!gb_cm_push_name(to, &to_chars, c->name, c->chars))
		goto out;
	st = STATUS_CANNOT_DELETE; /* also when only the case is another */
	if (!gb_cm_resolve_opts(k->layer, to, to_chars, true, w->key))
		goto out;
	gb_cm_copy(w->key, k);
	memcpy(w->copy, to, to_chars * sizeof(WCHAR));
	w->copy_chars = to_chars;
	gb_cmo_begin_group();
	st = gb_cm_copy_tree(w);
	if (!st)
		st = gb_cm_delete_tree(w, k->layer, k->path, k->chars);
	else if (!gb_cm_resolve_opts(k->layer, to, to_chars, true, w->key))
		gb_cm_delete_tree(w, k->layer, to, to_chars);
	gb_cmo_commit_group();
	if (!st) {
		gb_cm_move_objects(k, to, to_chars);
		memcpy(k->path, to, to_chars * sizeof(WCHAR)); /* for the notification */
		k->chars = to_chars;
	}
out:
	kfree(to);
	if (w) {
		kvfree(w->value.long_name);
		kfree(w->key);
	}
	kvfree(w);
	return st;
}

static NTSTATUS gb_cm_do_flush(struct gb_cm_key *key, void *arg)
{
	*(struct gb_cmj **)arg = gb_cmo_journal_of(key->path, key->chars);
	return STATUS_SUCCESS;
}

/* Every change is on its way to a journal already. Nobody else waits while the disk is busy. */
NTSTATUS gb_cm_flush_key(HANDLE h)
{
	struct gb_cmj *journal = NULL;
	NTSTATUS st = gb_cm_with_key(h, 0, gb_cm_do_flush, &journal);

	if (journal) {
		if (gb_cmj_flush(journal))
			st = STATUS_REGISTRY_IO_FAILED;
		gb_cmj_put_ref(journal);
	}
	return st;
}

/* Windows ends. */
void gb_cm_flush_all(void)
{
	struct gb_cmj *journal;
	u32 at = 0;

	for (;;) {
		down_read(&gb_cm_lock);
		journal = gb_cmo_journal_at(at++);
		up_read(&gb_cm_lock);
		if (!journal)
			return;
		if (gb_cmj_flush(journal))
			pr_warn("glassbone: changes of the registry could not be written\n");
		gb_cmj_put_ref(journal);
	}
}

/* ---- Writing registry files ---- */

#define GB_CM_FILETIME_1970 116444736000000000ULL
#define GB_CM_NS_PER_TICK   100U

/* Self-relative security descriptor, ACL and ACE: where the parts are */
#define GB_CM_SD_SACL     0x0cU
#define GB_CM_SD_DACL     0x10U
#define GB_CM_SD_HEADER   0x14U
#define GB_CM_ACL_COUNT   4U
#define GB_CM_ACL_HEADER  8U
#define GB_CM_ACE_SIZE    2U
#define GB_CM_ACE_MASK    4U
#define GB_CM_ACE_HEADER  8U
#define GB_CM_GENERIC     0xF0000000U

/*
 * Files hold the rights of keys. Windows replaces generic rights when it gives an object its
 * security; ours keep them until they are checked. Windows denies access for generic rights
 * that it finds in a hive.
 */
static void gb_cm_map_acl(u8 *sd, u32 len, u32 field)
{
	u32 at, mask;
	u16 count, size;

	memcpy(&at, sd + field, sizeof(at));
	if (!at || at > len || len - at < GB_CM_ACL_HEADER)
		return;
	memcpy(&count, sd + at + GB_CM_ACL_COUNT, sizeof(count));
	for (at += GB_CM_ACL_HEADER; count; count--, at += size) {
		if (len - at < GB_CM_ACE_HEADER)
			return;
		memcpy(&size, sd + at + GB_CM_ACE_SIZE, sizeof(size));
		if (size < GB_CM_ACE_HEADER || size > len - at)
			return;
		memcpy(&mask, sd + at + GB_CM_ACE_MASK, sizeof(mask));
		if (!(mask & GB_CM_GENERIC))
			continue;
		mask = gb_cm_map_key_access(mask);
		memcpy(sd + at + GB_CM_ACE_MASK, &mask, sizeof(mask));
	}
}

/* A copy of `sd` for a file, or of the default security without one; free with kfree() */
static u8 *gb_cm_file_security(const u8 *sd, u32 *len)
{
	u8 *copy = sd ? kmemdup(sd, *len, GFP_KERNEL) : gb_se_build_default_object_sd(len);

	if (copy && *len >= GB_CM_SD_HEADER) {
		gb_cm_map_acl(copy, *len, GB_CM_SD_SACL);
		gb_cm_map_acl(copy, *len, GB_CM_SD_DACL);
	}
	return copy;
}

/* A key whose values and subkeys are still to be written */
struct gb_cm_save_item {
	struct list_head link;
	u32              cell; /* the key in the new file */
	size_t           chars;
	WCHAR            path[];
};

struct gb_cm_save {
	struct gb_hive_writer *w;
	struct list_head       todo;
	const u8              *sd;      /* for keys that have none of their own */
	u32                    sd_len;
	struct gb_cm_key      *key;     /* the key being written */
	struct gb_cm_key      *child;
	struct gb_cm_value     value;
};

static u32 gb_cm_save_new_key(struct gb_cm_save *s, const struct gb_cm_key *k, u32 parent,
			      bool own_sd, u16 *class_len)
{
	struct gb_hive_new_key n = { .is_link = k->is_link, .sd = s->sd, .sd_len = s->sd_len };
	struct gb_cm_save_item *item;
	struct gb_hive_key info;
	u32 cell, len = 0;

	n.name = gb_cm_leaf(k, &n.name_chars);
	n.last_write = gb_cmo_key_time(k->layer, k->path, k->chars);
	n.class_data = gb_cmo_key_class(k->layer, k->path, k->chars, &n.class_len);
	if (own_sd) {
		const u8 *sd = gb_cm_own_sd(k, &len);

		if (sd) {
			n.sd = sd;
			n.sd_len = len;
		}
	}
	if (k->cell != GB_HCELL_NIL && gb_hive_key_info(k->hive, k->cell, &info)) {
		n.last_write = max(n.last_write, info.last_write);
		if (!n.class_data)
			n.class_data = gb_hive_key_class(k->hive, k->cell, &n.class_len);
	}
	if (!n.class_data)
		n.class_len = 0;
	*class_len = n.class_len;
	cell = gb_hive_write_key(s->w, parent, &n);
	if (cell == GB_HCELL_NIL)
		return cell;
	item = kmalloc(struct_size(item, path, k->chars), GFP_KERNEL);
	if (!item)
		return GB_HCELL_NIL;
	item->cell = cell;
	item->chars = k->chars;
	memcpy(item->path, k->path, k->chars * sizeof(WCHAR));
	list_add(&item->link, &s->todo);
	return cell;
}

static NTSTATUS gb_cm_save_values(struct gb_cm_save *s, u32 cell)
{
	u32 count = 0, i, max_name = 0, max_data = 0, *cells;
	struct gb_cm_value *v = &s->value;

	while (gb_cm_value_at(s->key, count, v))
		count++;
	if (!count)
		return STATUS_SUCCESS;
	cells = kvmalloc_array(count, sizeof(*cells), GFP_KERNEL);
	if (!cells)
		return STATUS_INSUFFICIENT_RESOURCES;
	for (i = 0; i < count && gb_cm_value_at(s->key, i, v); i++) {
		u8 *copy = NULL;

		if (!v->data && v->len) {
			copy = kvmalloc(v->len, GFP_KERNEL);
			if (!copy) {
				kvfree(cells);
				return STATUS_INSUFFICIENT_RESOURCES;
			}
			v->len = gb_cm_value_data(s->key, v, copy, v->len);
		}
		cells[i] = gb_hive_write_value(s->w, v->name, v->name_chars, v->type,
					       copy ? copy : v->data, v->len);
		kvfree(copy);
		max_name = max_t(u32, max_name, (u32)(v->name_chars * sizeof(WCHAR)));
		max_data = max(max_data, v->len);
	}
	gb_hive_write_values(s->w, cell, cells, i, max_name, max_data);
	kvfree(cells);
	return STATUS_SUCCESS;
}

static NTSTATUS gb_cm_save_children(struct gb_cm_save *s, u32 cell)
{
	u32 count, i, n = 0, max_name = 0, max_class = 0;
	struct gb_hive_child *children;
	NTSTATUS st = STATUS_SUCCESS;
	bool hinted = true;

	count = gb_cm_subkey_count(s->key, &max_name);
	if (!count)
		return STATUS_SUCCESS;
	children = kvmalloc_array(count, sizeof(*children), GFP_KERNEL);
	if (!children)
		return STATUS_INSUFFICIENT_RESOURCES;
	max_name = 0;
	/* Whatever cannot be written ends the save: its caller deletes the changes when this succeeds. */
	for (i = 0; i < count && !st; i++) {
		struct gb_cm_key *c = s->child;
		const size_t at = s->key->chars + 1;
		WCHAR name[GB_CM_MAX_NAME];
		u16 class_len;
		size_t chars;
		u32 from;

		if (!gb_cm_subkey_cell_at(s->key, i, name, &chars, &from))
			st = STATUS_REGISTRY_CORRUPT;
		if (!st)
			st = gb_cm_go_down(s->key, name, chars, from, c);
		if (st)
			break;
		/* A volatile key and everything below it stays in memory only. */
		if (c->is_volatile)
			continue;
		children[n].cell = gb_cm_save_new_key(s, c, cell, true, &class_len);
		if (children[n].cell == GB_HCELL_NIL) {
			st = STATUS_INSUFFICIENT_RESOURCES;
			break;
		}
		hinted &= gb_hive_name_hint(s->w, c->path + at, chars, &children[n].hint);
		max_name = max_t(u32, max_name, (u32)(chars * sizeof(WCHAR)));
		max_class = max_t(u32, max_class, class_len);
		n++;
	}
	if (!st)
		gb_hive_write_children(s->w, cell, children, n, hinted, max_name, max_class);
	kvfree(children);
	return st;
}

/*
 * Writes a key and all below it into a file, as the root of a hive. Under gb_cm_lock.
 * Keys without their own security get the root's.
 */
static NTSTATUS gb_cm_save_tree(const struct gb_cm_key *root, bool latest, struct file *file)
{
	struct gb_cm_save *s = kvzalloc(sizeof(*s), GFP_KERNEL);
	struct gb_cm_save_item *item, *tmp;
	NTSTATUS st = STATUS_SUCCESS;
	u8 *security;
	u16 class_len;
	int rc;

	if (!s)
		return STATUS_INSUFFICIENT_RESOURCES;
	s->key = gb_cm_scratch();
	s->child = gb_cm_scratch();
	INIT_LIST_HEAD(&s->todo);
	s->w = gb_hive_writer_new(latest, ktime_get_real_ns() / GB_CM_NS_PER_TICK +
				  GB_CM_FILETIME_1970);
	security = gb_cm_file_security(gb_cm_key_sd(root, &s->sd_len), &s->sd_len);
	s->sd = security;
	if (!s->w || !s->sd || !s->key || !s->child ||
	    gb_cm_save_new_key(s, root, GB_HCELL_NIL, false, &class_len) == GB_HCELL_NIL)
		st = STATUS_INSUFFICIENT_RESOURCES;
	while (!st && !list_empty(&s->todo)) {
		item = list_first_entry(&s->todo, struct gb_cm_save_item, link);
		list_del(&item->link);
		st = gb_cm_resolve_opts(root->layer, item->path, item->chars, true, s->key);
		if (!st)
			st = gb_cm_save_values(s, item->cell);
		if (!st)
			st = gb_cm_save_children(s, item->cell);
		kfree(item);
	}
	list_for_each_entry_safe(item, tmp, &s->todo, link)
		kfree(item);
	if (!st) {
		rc = gb_hive_writer_finish(s->w, file);
		if (rc)
			st = rc == -ENOMEM ? STATUS_INSUFFICIENT_RESOURCES :
					     STATUS_REGISTRY_IO_FAILED;
	}
	gb_hive_writer_free(s->w);
	kfree(security);
	kvfree(s->value.long_name);
	kfree(s->child);
	kfree(s->key);
	kvfree(s);
	return st;
}

/* A file with nothing but a root key */
static NTSTATUS gb_cm_write_new_hive(const WCHAR *path, size_t chars, bool is_app,
				     struct file *file)
{
	struct gb_cm_key *root = gb_cm_scratch();
	struct gb_hive_new_key n = { 0 };
	struct gb_hive_writer *w;
	NTSTATUS st = STATUS_INSUFFICIENT_RESOURCES;
	u8 *sd = NULL;
	u64 now = ktime_get_real_ns() / GB_CM_NS_PER_TICK + GB_CM_FILETIME_1970;

	w = gb_hive_writer_new(true, now);
	if (root && w)
		sd = gb_se_new_hive_sd(is_app, &n.sd_len);
	if (sd) {
		memcpy(root->path, path, chars * sizeof(WCHAR));
		root->chars = chars;
		n.name = gb_cm_leaf(root, &n.name_chars);
		n.sd = sd;
		n.last_write = now;
		gb_hive_write_key(w, GB_HCELL_NIL, &n);
		st = gb_hive_writer_finish(w, file) ? STATUS_REGISTRY_IO_FAILED : STATUS_SUCCESS;
	}
	kfree(sd);
	gb_hive_writer_free(w);
	kfree(root);
	return st;
}

static void gb_cm_loaded_put(struct gb_cm_loaded *from)
{
	if (!from || !refcount_dec_and_test(&from->refs))
		return;
	fput(from->file);
	kfree(from->path);
	kfree(from);
}

/* Under gb_cm_lock (write): the hive at `index` goes away. */
static void gb_cm_remove_mount(u32 index)
{
	struct gb_cm_mount *m = &gb_cm_mounts[index];

	gb_cmo_break_below(m->path, m->chars);
	gb_cm_kill_objects(m->path, m->chars, NULL, true);
	gb_hive_free(m->hive);
	gb_cm_loaded_put(m->from);
	if (index + 1 < gb_cm_mount_count)
		memmove(m, m + 1, (gb_cm_mount_count - index - 1) * sizeof(*m));
	gb_cm_mount_count--;
}

/* Under gb_cm_lock (write): writes the changes into the file and unloads the hive. */
static void gb_cm_unload_app_hive(u32 index)
{
	struct gb_cm_mount *m = &gb_cm_mounts[index];
	struct gb_cm_key *root = gb_cm_scratch();

	if (!m->from->read_only && gb_cmo_changed_below(m->path, m->chars) &&
	    (!root || gb_cm_resolve_opts(NULL, m->path, m->chars, true, root) ||
	     gb_cm_save_tree(root, true, m->from->file)))
		pr_warn("glassbone: changes of an app hive are lost\n");
	kfree(root);
	gb_cmo_forget(m->path, m->chars);
	gb_cm_remove_mount(index);
}

/*
 * Puts a hive's next version in the place of its file. That version is complete when it ends with
 * the mark; if the machine stops while the file is written, the next load does this again.
 */
static int gb_cm_take_next(struct file *next, struct file *file)
{
	loff_t end = i_size_read(file_inode(next)) - (loff_t)sizeof(gb_cm_next_done), from, to = 0;
	char mark[sizeof(gb_cm_next_done)];
	int rc = 0;
	u8 *buf;

	from = end;
	if (end <= 0 || kernel_read(next, mark, sizeof(mark), &from) != sizeof(mark) ||
	    memcmp(mark, gb_cm_next_done, sizeof(mark)))
		return -ENODATA;
	buf = kvmalloc(SZ_64K, GFP_KERNEL);
	if (!buf)
		return -ENOMEM;
	from = 0;
	while (!rc && from < end) {
		const ssize_t n = kernel_read(next, buf, min_t(loff_t, SZ_64K, end - from), &from);

		if (n <= 0 || kernel_write(file, buf, n, &to) != n)
			rc = -EIO;
	}
	kvfree(buf);
	if (!rc)
		rc = vfs_truncate(&file->f_path, end);
	return rc ? rc : vfs_fsync(file, 0);
}

static char *gb_cm_beside(const struct gb_cm_loaded *from, const char *suffix)
{
	return kasprintf(GFP_KERNEL, "%s%s", from->path, suffix);
}

/* Before the file is read: ends a save that was interrupted. */
static void gb_cm_end_save(const struct gb_cm_loaded *from)
{
	char *path = gb_cm_beside(from, GB_CM_NEXT_SUFFIX);
	struct file *next = path ? filp_open(path, O_RDONLY | O_LARGEFILE, 0) : ERR_PTR(-ENOMEM);
	int rc;

	if (!IS_ERR(next)) {
		rc = gb_cm_take_next(next, from->file);
		filp_close(next, NULL);
		if (!rc || rc == -ENODATA) /* taken over, or it never became complete */
			gb_file_unlink(path);
		else
			pr_warn("glassbone: cannot finish saving a registry file (%d)\n", rc);
	}
	kfree(path);
}

/* Under gb_cm_lock (write): the hive's file gets all changes. */
static int gb_cm_save_loaded(struct gb_cm_mount *m)
{
	struct gb_cm_key *root = gb_cm_scratch();
	char *path = gb_cm_beside(m->from, GB_CM_NEXT_SUFFIX);
	struct file *next;
	loff_t end;
	int rc;

	next = root && path ? filp_open(path, O_RDWR | O_CREAT | O_TRUNC | O_LARGEFILE, 0600) :
			      ERR_PTR(-ENOMEM);
	rc = PTR_ERR_OR_ZERO(next);
	if (rc)
		goto out;
	if (gb_cm_resolve_opts(NULL, m->path, m->chars, true, root) ||
	    gb_cm_save_tree(root, true, next))
		rc = -EIO;
	if (!rc)
		rc = vfs_fsync(next, 0);
	end = i_size_read(file_inode(next));
	if (!rc && kernel_write(next, gb_cm_next_done, sizeof(gb_cm_next_done), &end) !=
		   sizeof(gb_cm_next_done))
		rc = -EIO;
	if (!rc)
		rc = vfs_fsync(next, 0);
	if (!rc)
		rc = gb_cm_take_next(next, m->from->file);
	filp_close(next, NULL);
	if (!rc)
		gb_file_unlink(path);
out:
	kfree(path);
	kfree(root);
	return rc;
}

/* Under gb_cm_lock (write). Without a log the changes stay, in the journal of the boot hives. */
static void gb_cm_unload_named_hive(u32 index)
{
	struct gb_cm_mount *m = &gb_cm_mounts[index];
	char *path;
	int rc;

	if (m->from->has_log) {
		rc = 0;
		if (gb_cmo_changed_below(m->path, m->chars)) /* the last key can be closed on a kernel thread */
			gb_with_real_root()
				rc = gb_cm_save_loaded(m);
		gb_cmo_detach_log(m->path, m->chars);
		gb_cmo_forget(m->path, m->chars);
		path = gb_cm_beside(m->from, GB_CM_LOG_SUFFIX);
		if (rc)
			pr_warn("glassbone: cannot save a registry file (%d), its log stays\n", rc);
		else if (path)
			gb_file_unlink(path);
		kfree(path);
	}
	gb_cm_remove_mount(index);
}

/* People see it next to the registry file otherwise. Windows hides the logs it has there. */
static void gb_cm_hide_log(const char *name)
{
	const struct gb_file_dos hidden = { .attrs = GB_FILE_ATTR_HIDDEN | GB_FILE_ATTR_SYSTEM | GB_FILE_ATTR_ARCHIVE };
	struct gb_file_dos has;
	struct path path;

	if (kern_path(name, 0, &path))
		return;
	if (!gb_file_dos_read(&path, &has) || has.attrs != hidden.attrs)
		(void)gb_file_dos_write(&path, &hidden);
	path_put(&path);
}

/* The new hive's log: what is in it already belongs to the hive. */
static void gb_cm_start_log(struct gb_cm_mount *m)
{
	char *path = gb_cm_beside(m->from, GB_CM_LOG_SUFFIX);
	unsigned int replayed = 0;
	const int rc = path ? gb_cmo_attach_log(m->path, m->chars, path, &replayed) : -ENOMEM;

	m->from->has_log = !rc;
	if (!rc)
		gb_cm_hide_log(path);
	if (rc)
		pr_warn("glassbone: a registry file has no log (%d)\n", rc);
	else if (replayed)
		pr_info("glassbone: %u changes from the log of a registry file\n", replayed);
	kfree(path);
}

/* A key object of a loaded hive is gone. */
static void gb_cm_loaded_release(struct gb_cm_loaded *from)
{
	u32 i;

	if (!from)
		return;
	if (atomic_dec_and_test(&from->keys) && from->is_app) {
		down_write(&gb_cm_lock);
		for (i = 0; i < gb_cm_mount_count; i++)
			if (gb_cm_mounts[i].from == from)
				break;
		if (i < gb_cm_mount_count && !atomic_read(&from->keys))
			gb_cm_unload_app_hive(i);
		up_write(&gb_cm_lock);
	}
	gb_cm_loaded_put(from);
}

/* NtSaveKeyEx; the checks come in the order of Windows. */
static NTSTATUS gb_cm_save_key(HANDLE key_h, HANDLE file_h, u32 format)
{
	PVOID file_obj = NULL, key_obj = NULL;
	struct gb_cm_key *cur = NULL, *k;
	struct file *file = NULL;
	NTSTATUS st;

	if (!gb_se_single_privilege_check(GB_CM_BACKUP_PRIVILEGE, gb_caller_mode()))
		return STATUS_PRIVILEGE_NOT_HELD;
	if (format != GB_REG_STANDARD_FORMAT && format != GB_REG_LATEST_FORMAT &&
	    format != GB_REG_NO_COMPRESSION)
		return STATUS_INVALID_PARAMETER;
	st = gb_ob_reference_user_granted(file_h, gb_io_file_object_type, GB_CM_FILE_WRITE_DATA,
					  &file_obj);
	if (NT_SUCCESS(st))
		st = gb_ob_reference_user_granted(key_h, gb_cm_key_type, 0, &key_obj);
	if (NT_SUCCESS(st)) {
		file = gb_file_ref_object_filp(file_obj, NULL);
		cur = gb_cm_scratch();
		st = !file ? STATUS_OBJECT_TYPE_MISMATCH :
		     !cur ? STATUS_INSUFFICIENT_RESOURCES : STATUS_SUCCESS;
	}
	if (NT_SUCCESS(st)) {
		k = key_obj;
		down_read(&gb_cm_lock);
		st = gb_cm_resolve_object(k, k->is_link, cur);
		if (!st && !cur->hive)
			st = STATUS_ACCESS_DENIED; /* nothing above the hives */
		if (!st)
			st = gb_cm_save_tree(cur, format != GB_REG_STANDARD_FORMAT, file);
		up_read(&gb_cm_lock);
	}
	kfree(cur);
	if (file)
		fput(file);
	if (key_obj)
		gb_ob_dereference(key_obj);
	if (file_obj)
		gb_ob_dereference(file_obj);
	return st;
}

/* ---- System services (user-mode pointers) ---- */

#define GB_CM_RECORD_MAX (GB_CM_DATA_MAX + SZ_64K)
#define GB_CM_RECORD_TRY 1024U /* bytes: most answers are shorter */
#define GB_CM_DATA_MAX   (16U * 1024U * 1024U)

static NTSTATUS gb_cm_user_ustr(u64 uptr, WCHAR *buf, size_t cap, size_t *chars)
{
	UNICODE_STRING us;

	*chars = 0;
	if (!uptr)
		return STATUS_SUCCESS;
	if (copy_from_user(&us, (const void __user *)(uintptr_t)uptr, sizeof(us)))
		return STATUS_ACCESS_VIOLATION;
	if (us.Length & 1U)
		return STATUS_OBJECT_NAME_INVALID;
	*chars = us.Length / sizeof(WCHAR);
	if (*chars > cap)
		return STATUS_OBJECT_NAME_INVALID;
	if (*chars && copy_from_user(buf, (const void __user *)us.Buffer,
				     *chars * sizeof(WCHAR)))
		return STATUS_ACCESS_VIOLATION;
	return STATUS_SUCCESS;
}

static NTSTATUS gb_cm_to_user(NTSTATUS st, const u8 *kbuf, u32 cap, u32 needed, u64 ubuf,
			      u64 uret)
{
	if (st == STATUS_SUCCESS || st == STATUS_BUFFER_OVERFLOW || st == STATUS_BUFFER_TOO_SMALL) {
		if (uret && copy_to_user((void __user *)(uintptr_t)uret, &needed, sizeof(needed)))
			return STATUS_ACCESS_VIOLATION;
		if (st != STATUS_BUFFER_TOO_SMALL && cap &&
		    copy_to_user((void __user *)(uintptr_t)ubuf, kbuf, min(cap, needed)))
			return STATUS_ACCESS_VIOLATION;
	}
	return st;
}

/*
 * Asks for a record and gives the program as much of it as its buffer takes. Programs offer large buffers for small answers, so
 * the first try has a small one; when that was too short, the next has the right size.
 */
static NTSTATUS gb_cm_ask(NTSTATUS (*ask)(const u64 *a, const struct gb_cm_op *op, u8 *buf, u32 cap, u32 *needed), const u64 *a,
			  const struct gb_cm_op *op, u32 room, u64 ubuf, u64 uret)
{
	u32 cap, needed = 0;
	NTSTATUS st;
	u8 *buf;

	room = min(room, GB_CM_RECORD_MAX);
	cap = min(room, GB_CM_RECORD_TRY);
	for (;;) {
		buf = kvmalloc(max(cap, 1U), GFP_KERNEL);
		if (!buf)
			return STATUS_INSUFFICIENT_RESOURCES;
		st = ask(a, op, buf, cap, &needed);
		if ((st != STATUS_BUFFER_OVERFLOW && st != STATUS_BUFFER_TOO_SMALL) || cap >= min(room, needed))
			break;
		kvfree(buf);
		cap = min(room, needed);
	}
	st = gb_cm_to_user(st, buf, cap, needed, ubuf, uret);
	kvfree(buf);
	return st;
}

/* The name of a value. Most fit into @room, which has GB_CM_MAX_NAME characters; free others with gb_cm_free_name. */
static NTSTATUS gb_cm_user_value_name(u64 uptr, WCHAR *room, struct gb_cm_op *op)
{
	UNICODE_STRING us;
	WCHAR *name = room;
	NTSTATUS st;

	op->name = room;
	if (uptr && copy_from_user(&us, (const void __user *)(uintptr_t)uptr, sizeof(us)))
		return STATUS_ACCESS_VIOLATION;
	if (uptr && us.Length > GB_CM_MAX_NAME * sizeof(WCHAR)) {
		if (us.Length > GB_CM_MAX_VALUE_NAME * sizeof(WCHAR))
			return STATUS_NAME_TOO_LONG;
		name = kvmalloc(us.Length, GFP_KERNEL);
		if (!name)
			return STATUS_INSUFFICIENT_RESOURCES;
	}
	st = gb_cm_user_ustr(uptr, name, name == room ? GB_CM_MAX_NAME : us.Length / sizeof(WCHAR), &op->chars);
	op->name = name;
	return st;
}

static void gb_cm_free_name(const struct gb_cm_op *op, const WCHAR *room)
{
	if (op->name != room)
		kvfree(op->name);
}

static NTSTATUS gb_cm_put_handle(u64 uptr, HANDLE h)
{
	if (copy_to_user((void __user *)(uintptr_t)uptr, &h, sizeof(h))) {
		gb_ob_close_handle(h);
		return STATUS_ACCESS_VIOLATION;
	}
	return STATUS_SUCCESS;
}

/* Reads the OBJECT_ATTRIBUTES of a key open or create from user mode. */
static NTSTATUS gb_cm_user_oa(u64 uptr, OBJECT_ATTRIBUTES *oa, WCHAR *name, size_t *chars)
{
	if (!uptr || copy_from_user(oa, (const void __user *)(uintptr_t)uptr, sizeof(*oa)))
		return STATUS_ACCESS_VIOLATION;
	oa->Attributes &= ~GB_OBJ_KERNEL_HANDLE;
	return gb_cm_user_ustr((u64)(uintptr_t)oa->ObjectName, name, GB_CM_MAX_PATH - 1, chars);
}

/* `a`: PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES. `tx`: the transaction the caller names, or NULL */
static NTSTATUS gb_cm_user_open_key(const u64 *a, ULONG options, struct gb_tx *tx)
{
	WCHAR *name = kmalloc_array(GB_CM_MAX_PATH, sizeof(WCHAR), GFP_KERNEL);
	OBJECT_ATTRIBUTES oa;
	size_t chars;
	HANDLE h = NULL;
	NTSTATUS st;

	if (!name)
		return STATUS_INSUFFICIENT_RESOURCES;
	st = gb_cm_user_oa(a[2], &oa, name, &chars);
	if (!st) {
		if (options & GB_REG_OPTION_OPEN_LINK)
			oa.Attributes |= GB_OBJ_OPENLINK;
		st = gb_cm_open_key_access(oa.RootDirectory, name, chars, (ACCESS_MASK)a[1],
					   oa.Attributes, tx, &h);
	}
	if (!st)
		st = gb_cm_put_handle(a[0], h);
	kfree(name);
	return st;
}

/* NtOpenKey(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES) */
NTSTATUS gb_svc_NtOpenKey(const u64 *a)
{
	return gb_cm_user_open_key(a, 0, NULL);
}

/* NtOpenKeyEx(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, ULONG OpenOptions) */
NTSTATUS gb_svc_NtOpenKeyEx(const u64 *a)
{
	return gb_cm_user_open_key(a, (ULONG)a[3], NULL);
}

/*
 * `a`: PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, ULONG TitleIndex, PUNICODE_STRING Class,
 * ULONG CreateOptions. `udisposition`: PULONG
 */
static NTSTATUS gb_cm_user_create_key(const u64 *a, struct gb_tx *tx, u64 udisposition)
{
	WCHAR *name = kmalloc_array(GB_CM_MAX_PATH * 2, sizeof(WCHAR), GFP_KERNEL);
	OBJECT_ATTRIBUTES oa;
	size_t chars, class_chars = 0;
	struct gb_se_creator *creator = NULL;
	ULONG disposition = 0;
	HANDLE h = NULL;
	NTSTATUS st;

	if (!name)
		return STATUS_INSUFFICIENT_RESOURCES;
	st = gb_cm_user_oa(a[2], &oa, name, &chars);
	if (!st)
		st = gb_cm_user_ustr(a[4], name + GB_CM_MAX_PATH, GB_CM_MAX_PATH - 1, &class_chars);
	if (!st)
		st = gb_se_capture_creator((u64)(uintptr_t)oa.SecurityDescriptor, &creator);
	if (!st)
		st = gb_cm_create_key_access(oa.RootDirectory, name, chars, (ACCESS_MASK)a[1],
					     oa.Attributes, (const u8 *)(name + GB_CM_MAX_PATH),
					     (u16)(class_chars * sizeof(WCHAR)), (ULONG)a[5], tx,
					     &h, &disposition, creator);
	gb_se_free_creator(creator);
	if (!st)
		st = gb_cm_put_handle(a[0], h);
	if (!st && udisposition &&
	    copy_to_user((void __user *)(uintptr_t)udisposition, &disposition,
			 sizeof(disposition)))
		st = STATUS_ACCESS_VIOLATION;
	if (unlikely(gb_trace_session) && st == STATUS_OBJECT_NAME_NOT_FOUND) {
		char abuf[160];
		size_t i, lim = min_t(size_t, chars, sizeof(abuf) - 1);

		for (i = 0; i < lim; i++)
			abuf[i] = name[i] < 0x80U ? (char)name[i] : '?';
		abuf[lim] = '\0';
		pr_info_ratelimited("glassbone[cm]: NtCreateKey(pid=%d root=%d access=0x%x opts=0x%x name='%s') -> NOT_FOUND\n",
				    current->tgid, !!oa.RootDirectory, (u32)a[1],
				    (u32)a[5], abuf);
	}
	kfree(name);
	return st;
}

/*
 * NtCreateKey(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, ULONG TitleIndex,
 *             PUNICODE_STRING Class, ULONG CreateOptions, PULONG Disposition)
 */
NTSTATUS gb_svc_NtCreateKey(const u64 *a)
{
	return gb_cm_user_create_key(a, NULL, a[6]);
}

/* NtOpenKeyTransacted(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, HANDLE Transaction) */
NTSTATUS gb_svc_NtOpenKeyTransacted(const u64 *a)
{
	const u64 ex[] = { a[0], a[1], a[2], 0, a[3] };

	return gb_svc_NtOpenKeyTransactedEx(ex);
}

/* NtOpenKeyTransactedEx(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, ULONG OpenOptions, HANDLE) */
NTSTATUS gb_svc_NtOpenKeyTransactedEx(const u64 *a)
{
	struct gb_tx *tx;
	NTSTATUS st = gb_tm_reference((HANDLE)(uintptr_t)a[4], GB_TX_ENLIST, &tx);

	if (st)
		return st;
	st = gb_cm_user_open_key(a, (ULONG)a[3], tx);
	gb_ob_dereference(tx);
	return st;
}

/* As NtCreateKey, with the HANDLE of the transaction before the disposition */
NTSTATUS gb_svc_NtCreateKeyTransacted(const u64 *a)
{
	struct gb_tx *tx;
	NTSTATUS st = gb_tm_reference((HANDLE)(uintptr_t)a[6], GB_TX_ENLIST, &tx);

	if (st)
		return st;
	st = gb_cm_user_create_key(a, tx, a[7]);
	gb_ob_dereference(tx);
	return st;
}

/* ---- Transactions ---- */

/* Under gb_cm_lock (write): a change made outside was in the way. */
static void gb_cm_transaction_broken(struct gb_cmo_layer *layer, void *owner)
{
	struct gb_tx *tx = owner;

	tx->layer = NULL;
	tx->outcome = GB_TX_ABORTED;
	gb_cmo_close_layer(layer);
	gb_cmo_free_layer(layer);
	gb_tm_signal_end(tx);
}

void gb_cm_begin_transaction(struct gb_tx *tx, struct gb_cmo_layer *layer)
{
	down_write(&gb_cm_lock);
	gb_cmo_open_layer(layer, gb_cm_transaction_broken, tx);
	tx->layer = layer;
	up_write(&gb_cm_lock);
}

static void gb_cm_notify_change(const WCHAR *path, size_t chars, enum gb_cmo_kind kind)
{
	gb_cm_notify_watches(NULL, path, chars,
			     kind == GB_CMO_KIND_KEY ? GB_REG_NOTIFY_CHANGE_NAME :
			     kind == GB_CMO_KIND_VALUE ? GB_REG_NOTIFY_CHANGE_LAST_SET :
							 GB_REG_NOTIFY_CHANGE_SECURITY);
}

enum gb_tx_outcome gb_cm_end_transaction(struct gb_tx *tx, bool commit)
{
	struct gb_cmo_layer *layer;
	enum gb_tx_outcome before;

	down_write(&gb_cm_lock);
	before = tx->outcome;
	layer = tx->layer;
	tx->layer = NULL;
	if (layer) {
		gb_cm_forget_places();
		if (commit)
			gb_cmo_commit_layer(layer);
		else
			gb_cmo_close_layer(layer);
		tx->outcome = commit ? GB_TX_COMMITTED : GB_TX_ABORTED;
	}
	up_write(&gb_cm_lock);
	if (!layer)
		return before;
	if (commit)
		gb_cmo_for_each_change(layer, gb_cm_notify_change);
	gb_cmo_free_layer(layer);
	gb_tm_signal_end(tx);
	return before;
}

static NTSTATUS gb_cm_ask_key(const u64 *a, const struct gb_cm_op *op, u8 *buf, u32 cap, u32 *needed)
{
	return gb_cm_query_key((HANDLE)(uintptr_t)a[0], (u32)a[1], buf, cap, needed);
}

/* NtQueryKey(HANDLE, KEY_INFORMATION_CLASS, PVOID, ULONG, PULONG) */
NTSTATUS gb_svc_NtQueryKey(const u64 *a)
{
	return gb_cm_ask(gb_cm_ask_key, a, NULL, (u32)a[3], a[2], a[4]);
}

static NTSTATUS gb_cm_ask_subkey(const u64 *a, const struct gb_cm_op *op, u8 *buf, u32 cap, u32 *needed)
{
	return gb_cm_enumerate_key((HANDLE)(uintptr_t)a[0], (u32)a[1], (u32)a[2], buf, cap, needed);
}

/* NtEnumerateKey(HANDLE, ULONG Index, KEY_INFORMATION_CLASS, PVOID, ULONG, PULONG) */
NTSTATUS gb_svc_NtEnumerateKey(const u64 *a)
{
	return gb_cm_ask(gb_cm_ask_subkey, a, NULL, (u32)a[4], a[3], a[5]);
}

static NTSTATUS gb_cm_ask_value(const u64 *a, const struct gb_cm_op *op, u8 *buf, u32 cap, u32 *needed)
{
	return gb_cm_query_value((HANDLE)(uintptr_t)a[0], op->name, op->chars, (u32)a[2], buf, cap, needed);
}

/* NtQueryValueKey(HANDLE, PUNICODE_STRING, KEY_VALUE_INFORMATION_CLASS, PVOID, ULONG, PULONG) */
NTSTATUS gb_svc_NtQueryValueKey(const u64 *a)
{
	WCHAR room[GB_CM_MAX_NAME];
	struct gb_cm_op op = {};
	NTSTATUS st = gb_cm_user_value_name(a[1], room, &op);

	if (!st)
		st = gb_cm_ask(gb_cm_ask_value, a, &op, (u32)a[4], a[3], a[5]);
	gb_cm_free_name(&op, room);
	return st == STATUS_NAME_TOO_LONG ? STATUS_OBJECT_NAME_NOT_FOUND : st;
}

static NTSTATUS gb_cm_ask_value_at(const u64 *a, const struct gb_cm_op *op, u8 *buf, u32 cap, u32 *needed)
{
	return gb_cm_enumerate_value((HANDLE)(uintptr_t)a[0], (u32)a[1], (u32)a[2], buf, cap, needed);
}

/* NtEnumerateValueKey(HANDLE, ULONG Index, KEY_VALUE_INFORMATION_CLASS, PVOID, ULONG, PULONG) */
NTSTATUS gb_svc_NtEnumerateValueKey(const u64 *a)
{
	return gb_cm_ask(gb_cm_ask_value_at, a, NULL, (u32)a[4], a[3], a[5]);
}

/* KEY_VALUE_ENTRY */
struct gb_cm_asked_value {
	u64 name; /* PUNICODE_STRING */
	u32 length, offset, type, pad;
};
#define GB_CM_MOST_ASKED_VALUES 0x10000U

/* One of several values: as KEY_VALUE_PARTIAL_INFORMATION in memory that the caller frees */
static NTSTATUS gb_cm_one_of_many(HANDLE h, u64 name, u8 **record)
{
	WCHAR room[GB_CM_MAX_NAME];
	struct gb_cm_op op = {};
	u32 size = 256, needed = 0;
	NTSTATUS st = gb_cm_user_value_name(name, room, &op);

	while (!st) {
		*record = kvmalloc(size, GFP_KERNEL);
		if (!*record) {
			st = STATUS_INSUFFICIENT_RESOURCES;
			break;
		}
		st = gb_cm_query_value(h, op.name, op.chars, GB_KEY_VALUE_PARTIAL, *record, size, &needed);
		if (!st)
			break;
		kvfree(*record);
		if ((st == STATUS_BUFFER_OVERFLOW || st == STATUS_BUFFER_TOO_SMALL) && needed > size) {
			size = needed;
			st = STATUS_SUCCESS;
		}
	}
	gb_cm_free_name(&op, room);
	return st;
}

/*
 * NtQueryMultipleValueKey(HANDLE, PKEY_VALUE_ENTRY Values, ULONG Count, PVOID Data, PULONG Length, PULONG Needed)
 * All of the data, or as much of it as fits. Without one of the values there is no answer.
 */
NTSTATUS gb_svc_NtQueryMultipleValueKey(const u64 *a)
{
	struct gb_cm_asked_value __user *values = u64_to_user_ptr(a[1]);
	const u32 count = (u32)a[2];
	u32 room, used = 0, all = 0, i;
	bool fits = true;

	if (count > GB_CM_MOST_ASKED_VALUES)
		return STATUS_INSUFFICIENT_RESOURCES;
	if (get_user(room, (u32 __user *)a[4]) || (a[5] && put_user(0, (u32 __user *)a[5])))
		return STATUS_ACCESS_VIOLATION;
	for (i = 0; i < count; i++) {
		struct gb_cm_asked_value value;
		u8 *record;
		NTSTATUS st;
		u32 head[3]; /* title, type, length */

		if (copy_from_user(&value, &values[i], sizeof(value)))
			return STATUS_ACCESS_VIOLATION;
		st = gb_cm_one_of_many((HANDLE)(uintptr_t)a[0], value.name, &record);
		if (st)
			return st;
		memcpy(head, record, sizeof(head));
		all = ALIGN(all, sizeof(u32));
		value.type = head[1];
		value.length = head[2];
		value.offset = all;
		all += value.length;
		fits = fits && all <= room;
		if (fits && (copy_to_user(u64_to_user_ptr(a[3] + value.offset), record + sizeof(head), value.length) ||
			     copy_to_user(&values[i], &value, sizeof(value))))
			st = STATUS_ACCESS_VIOLATION;
		kvfree(record);
		if (st)
			return st;
		if (fits)
			used = all;
	}
	if (count && (put_user(used, (u32 __user *)a[4]) || (a[5] && put_user(all, (u32 __user *)a[5]))))
		return STATUS_ACCESS_VIOLATION;
	return fits ? STATUS_SUCCESS : STATUS_BUFFER_OVERFLOW;
}

static NTSTATUS gb_cm_do_not_set(struct gb_cm_key *k, void *p)
{
	return STATUS_NOT_SUPPORTED;
}

static NTSTATUS gb_cm_do_set_tags(struct gb_cm_key *k, void *p)
{
	WRITE_ONCE(k->handle_tags, *(const u32 *)p);
	return STATUS_SUCCESS;
}

/*
 * NtSetInformationKey(HANDLE, KEY_SET_INFORMATION_CLASS, PVOID, ULONG). kernelbase.dll marks its handles of the classes
 * and of 32-bit keys with tags. The time and the flags of a key belong to the hive, and cannot be changed here yet.
 */
NTSTATUS gb_svc_NtSetInformationKey(const u64 *a)
{
	enum { WRITE_TIME, WOW64_FLAGS, CONTROL_FLAGS, VIRTUALIZATION, DEBUG, HANDLE_TAGS };
	const u32 klass = (u32)a[1];
	u64 value = 0;

	if (klass > HANDLE_TAGS)
		return STATUS_INVALID_INFO_CLASS;
	if ((u32)a[3] != (klass == WRITE_TIME ? sizeof(u64) : sizeof(u32)))
		return STATUS_INFO_LENGTH_MISMATCH;
	if (copy_from_user(&value, u64_to_user_ptr(a[2]), (u32)a[3]))
		return STATUS_ACCESS_VIOLATION;
	if (klass == HANDLE_TAGS)
		return gb_cm_with_key((HANDLE)(uintptr_t)a[0], 0, gb_cm_do_set_tags, &(u32){ (u32)value });
	return gb_cm_with_key((HANDLE)(uintptr_t)a[0], GB_KEY_SET_VALUE, gb_cm_do_not_set, NULL);
}

/* NtSetValueKey(HANDLE, PUNICODE_STRING, ULONG TitleIndex, ULONG Type, PVOID, ULONG) */
NTSTATUS gb_svc_NtSetValueKey(const u64 *a)
{
	WCHAR room[GB_CM_MAX_NAME];
	struct gb_cm_op op = {};
	u32 len = (u32)a[5];
	u8 *data = NULL;
	NTSTATUS st = gb_cm_user_value_name(a[1], room, &op);

	if (st == STATUS_NAME_TOO_LONG || (!st && len > GB_CM_DATA_MAX))
		st = STATUS_INVALID_PARAMETER;
	if (!st) {
		data = kvmalloc(max(len, 1U), GFP_KERNEL);
		if (!data)
			st = STATUS_INSUFFICIENT_RESOURCES;
		else if (len && copy_from_user(data, (const void __user *)(uintptr_t)a[4], len))
			st = STATUS_ACCESS_VIOLATION;
	}
	if (!st)
		st = gb_cm_set_value((HANDLE)(uintptr_t)a[0], op.name, op.chars, (u32)a[3], data, len);
	kvfree(data);
	gb_cm_free_name(&op, room);
	return st;
}

/* NtDeleteValueKey(HANDLE, PUNICODE_STRING) */
NTSTATUS gb_svc_NtDeleteValueKey(const u64 *a)
{
	WCHAR room[GB_CM_MAX_NAME];
	struct gb_cm_op op = {};
	NTSTATUS st = gb_cm_user_value_name(a[1], room, &op);

	if (!st)
		st = gb_cm_delete_value((HANDLE)(uintptr_t)a[0], op.name, op.chars);
	gb_cm_free_name(&op, room);
	return st;
}

/* NtDeleteKey(HANDLE) */
NTSTATUS gb_svc_NtDeleteKey(const u64 *a)
{
	return gb_cm_delete_key((HANDLE)(uintptr_t)a[0]);
}

/* NtRenameKey(HANDLE, PUNICODE_STRING); the handle needs all rights of KEY_WRITE. */
NTSTATUS gb_svc_NtRenameKey(const u64 *a)
{
	const HANDLE h = (HANDLE)(uintptr_t)a[0];
	WCHAR name[GB_CM_MAX_NAME];
	struct gb_cm_op c = { .name = name, .changes = GB_REG_NOTIFY_CHANGE_NAME };
	PVOID key;
	NTSTATUS st = gb_ob_reference_user_granted(h, gb_cm_key_type, gb_cm_key_mapping.generic_write, &key);

	if (!NT_SUCCESS(st))
		return st;
	gb_ob_dereference(key);
	if (!a[1])
		return STATUS_ACCESS_VIOLATION;
	st = gb_cm_user_ustr(a[1], name, ARRAY_SIZE(name), &c.chars);
	if (st)
		return st == STATUS_OBJECT_NAME_INVALID ? STATUS_INVALID_PARAMETER : st;
	if (!c.chars)
		return STATUS_INVALID_PARAMETER;
	for (size_t i = 0; i < c.chars; i++)
		if (name[i] == '\\')
			return STATUS_INVALID_PARAMETER;
	return gb_cm_change_key(h, gb_cm_key_mapping.generic_write, &c.changes, gb_cm_do_rename_key, &c);
}

/* NtFlushKey(HANDLE) */
NTSTATUS gb_svc_NtFlushKey(const u64 *a)
{
	return gb_cm_flush_key((HANDLE)(uintptr_t)a[0]);
}

/* What a program wants to hear, and how */
struct gb_cm_notify_args {
	HANDLE key, event;
	u64    apc_routine, apc_context, iosb;
	u32    filter;
	bool   tree, asynchronous;
};

/* The request waits, or there was a change since the last one: then this is false. */
static NTSTATUS gb_cm_begin_watch(struct gb_cm_key *k, struct gb_cm_watch *w, const struct gb_cm_notify_args *a, bool *waits)
{
	const u32 filter = a->filter & GB_REG_NOTIFY_CHANGE_MASK;
	NTSTATUS st = STATUS_SUCCESS;
	unsigned long flags;

	*waits = false;
	spin_lock_irqsave(&gb_cm_watch_lock, flags);
	/* The first request counts for as long as the key is open (measured on Windows 11). */
	if (!k->watch_filter) {
		k->watch_filter = filter ? filter : GB_REG_NOTIFY_CHANGE_MASK;
		k->watch_tree = a->tree;
		k->changed = false;
	}
	if (gb_cm_stopping) {
		st = STATUS_NOTIFY_CLEANUP;
	} else if (k->changed) {
		k->changed = false;
	} else {
		*waits = true;
		list_add_tail(&w->node, &k->watches);
	}
	spin_unlock_irqrestore(&gb_cm_watch_lock, flags);
	return st;
}

static NTSTATUS gb_cm_wait_for_change(struct gb_cm_key *k, struct gb_cm_watch *w, const struct gb_cm_notify_args *a)
{
	DECLARE_COMPLETION_ONSTACK(over);
	unsigned long flags;
	bool waits, taken;
	NTSTATUS st;

	w->over = &over;
	st = gb_cm_begin_watch(k, w, a, &waits);
	if (waits && wait_for_completion_interruptible(&over)) {
		spin_lock_irqsave(&gb_cm_watch_lock, flags);
		taken = !list_empty(&w->node);
		list_del_init(&w->node);
		spin_unlock_irqrestore(&gb_cm_watch_lock, flags);
		if (taken) { /* a change from now on is kept with the key */
			gb_cm_free_watch(w);
			return STATUS_KERNEL_APC;
		}
		wait_for_completion(&over);
	}
	if (!st)
		st = READ_ONCE(k->watch_filter) ? STATUS_NOTIFY_ENUM_DIR : STATUS_NOTIFY_CLEANUP;
	gb_cm_answer(w, st);
	gb_cm_free_watch(w);
	return st;
}

/* Unlike with files, wow64.dll passes the address of a 32-bit program's own status block, which is shorter. */
static u64 gb_cm_notify_iosb(u64 iosb)
{
	return iosb && gb_wow64_caller() ? iosb | GB_IOSB_NARROW : iosb;
}

static NTSTATUS gb_cm_notify_common(const struct gb_cm_notify_args *a)
{
	const HANDLE event = (HANDLE)((uintptr_t)a->event & ~(uintptr_t)1U);
	struct gb_cm_watch *w;
	PVOID key;
	bool waits;
	NTSTATUS st;

	if (gb_ob_is_out_of_reach(a->key) || (event && gb_ob_is_out_of_reach(event)))
		return STATUS_INVALID_HANDLE;
	if (!a->iosb)
		return STATUS_INVALID_PARAMETER;
	st = gb_ob_reference_user_granted(a->key, gb_cm_key_type, GB_KEY_NOTIFY, &key);
	if (!NT_SUCCESS(st))
		return st;
	w = kzalloc(sizeof(*w), GFP_KERNEL_ACCOUNT);
	if (!w) {
		gb_ob_dereference(key);
		return STATUS_INSUFFICIENT_RESOURCES;
	}
	INIT_LIST_HEAD(&w->node);
	if (gb_caller_mode() == KernelMode) {
		/* Instead of an APC a driver has a work item, and the context is the queue for it. */
		w->of_driver = true;
		if (a->apc_routine)
			w->driver_work = gb_ex_work_prepare((const WORK_QUEUE_ITEM *)(uintptr_t)a->apc_routine, NULL);
	} else {
		w->iosb = a->iosb;
		w->mm = current->mm;
		mmgrab(w->mm);
		w->apc_routine = a->apc_routine;
		w->apc_context = a->apc_context;
	}
	w->thread = gb_ps_current_thread();
	if (w->thread && !gb_ps_reference(w->thread))
		w->thread = NULL;
	if (event)
		st = gb_ob_reference_by_handle(event, gb_ke_event_type, &w->event, NULL);
	if (!NT_SUCCESS(st)) {
		w->event = NULL;
		gb_cm_free_watch(w);
	} else if (!a->asynchronous) {
		st = gb_cm_wait_for_change(key, w, a);
	} else {
		if (w->event)
			gb_ke_reset_event(w->event);
		gb_cm_answer(w, STATUS_PENDING);
		st = gb_cm_begin_watch(key, w, a, &waits);
		if (waits)
			st = STATUS_PENDING;
		else if (st)
			gb_cm_free_watch(w);
		else
			gb_cm_end_watch(w, STATUS_NOTIFY_ENUM_DIR);
	}
	gb_ob_dereference(key);
	return st;
}

/* NtNotifyChangeKey(KeyHandle, Event, ApcRoutine, ApcContext, IoStatusBlock,
 *                   CompletionFilter, WatchTree, Buffer, BufferSize, Asynchronous) */
NTSTATUS gb_svc_NtNotifyChangeKey(const u64 *a)
{
	const struct gb_cm_notify_args args = {
		.key = (HANDLE)(uintptr_t)a[0], .event = (HANDLE)(uintptr_t)a[1], .apc_routine = a[2], .apc_context = a[3],
		.iosb = gb_cm_notify_iosb(a[4]),
		.filter = (u32)a[5], .tree = (u8)a[6], .asynchronous = (u8)a[9],
	};

	return gb_cm_notify_common(&args);
}

/* NtNotifyChangeMultipleKeys(MasterKeyHandle, Count, SubordinateObjects, Event,
 *                            ApcRoutine, ApcContext, IoStatusBlock, CompletionFilter,
 *                            WatchTree, Buffer, BufferSize, Asynchronous) */
NTSTATUS gb_svc_NtNotifyChangeMultipleKeys(const u64 *a)
{
	/* Only a[0..10] get here, not the last argument. Who wants to be told has said how. */
	const struct gb_cm_notify_args args = {
		.key = (HANDLE)(uintptr_t)a[0], .event = (HANDLE)(uintptr_t)a[3], .apc_routine = a[4], .apc_context = a[5],
		.iosb = gb_cm_notify_iosb(a[6]),
		.filter = (u32)a[7], .tree = (u8)a[8], .asynchronous = a[3] || a[4],
	};

	if ((u32)a[1])
		return STATUS_NOT_IMPLEMENTED; /* a second key: nobody asked for it so far */
	return gb_cm_notify_common(&args);
}

/*
 * Dynamic hive loading: NtLoadKey / NtLoadKey2 / NtLoadKeyEx / NtLoadKey3
 * and NtUnloadKey / NtUnloadKey2 / NtUnloadKeyEx.
 */

/* Opens the file of a hive. A missing or empty one becomes a new hive. */
static NTSTATUS gb_cm_open_hive_file(const char *linux_path, const WCHAR *target, size_t chars,
				     bool is_app, bool *read_only, struct file **out)
{
	struct file *f;
	NTSTATUS st = STATUS_SUCCESS;

	f = filp_open(linux_path, (*read_only ? O_RDONLY : O_RDWR) | O_LARGEFILE, 0);
	if (!*read_only && (f == ERR_PTR(-EACCES) || f == ERR_PTR(-EROFS))) {
		*read_only = true;
		f = filp_open(linux_path, O_RDONLY | O_LARGEFILE, 0);
	}
	if (!*read_only && (f == ERR_PTR(-ENOENT) ||
			    (!IS_ERR(f) && !i_size_read(file_inode(f))))) {
		if (!IS_ERR(f))
			filp_close(f, NULL);
		f = filp_open(linux_path, O_RDWR | O_CREAT | O_LARGEFILE, GB_CM_NEW_FILE_MODE);
		if (f == ERR_PTR(-ENOENT))
			return STATUS_OBJECT_PATH_NOT_FOUND;
		if (!IS_ERR(f))
			st = gb_cm_write_new_hive(target, chars, is_app, f);
	}
	if (IS_ERR(f))
		return f == ERR_PTR(-ENOENT) || f == ERR_PTR(-ENOTDIR) ? STATUS_OBJECT_NAME_NOT_FOUND :
		       f == ERR_PTR(-ENOMEM) ? STATUS_INSUFFICIENT_RESOURCES :
		       f == ERR_PTR(-EACCES) ? STATUS_ACCESS_DENIED : STATUS_UNSUCCESSFUL;
	if (!NT_SUCCESS(st)) {
		filp_close(f, NULL);
		return st;
	}
	*out = f;
	return STATUS_SUCCESS;
}

/* Under gb_cm_lock (write). An app hive is held for the caller. */
static NTSTATUS gb_cm_mount_file(const char *linux_path, WCHAR *target, size_t *chars, u32 flags,
				 struct gb_cm_loaded **held)
{
	const bool is_app = flags & GB_REG_APP_HIVE, is_private = flags & GB_REG_PROCESS_PRIVATE;
	bool read_only = flags & GB_REG_OPEN_READ_ONLY;
	struct gb_cm_loaded *from;
	struct gb_hive *h = NULL;
	struct gb_cm_mount *m;
	struct file *f = NULL;
	NTSTATUS st;
	u32 i;
	int rc;

	if (*chars >= GB_CM_MOUNT_PATH)
		return STATUS_OBJECT_NAME_INVALID;
	for (i = 0; !is_app && i < gb_cm_mount_count; i++)
		if (gb_eq_ci(gb_cm_mounts[i].path, gb_cm_mounts[i].chars, target, *chars))
			return STATUS_ACCESS_DENIED; /* bcd.dll takes the next name then */
	st = gb_cm_open_hive_file(linux_path, target, *chars, is_app, &read_only, &f);
	if (!NT_SUCCESS(st))
		return st;
	for (i = 0; i < gb_cm_mount_count; i++) {
		m = &gb_cm_mounts[i];
		if (!m->from || file_inode(m->from->file) != file_inode(f))
			continue;
		/* The file is loaded already. An app hive: the same key, under its first name */
		filp_close(f, NULL);
		if (!is_app || !m->from->is_app || is_private || m->from->is_private)
			return STATUS_SHARING_VIOLATION;
		memcpy(target, m->path, m->chars * sizeof(WCHAR));
		*chars = m->chars;
		gb_cm_loaded_hold(m->from);
		*held = m->from;
		return STATUS_SUCCESS;
	}
	if (gb_cm_mount_count >= GB_CM_MAX_MOUNTS) {
		filp_close(f, NULL);
		return STATUS_INSUFFICIENT_RESOURCES;
	}
	from = kzalloc(sizeof(*from), GFP_KERNEL);
	if (from && !is_app)
		from->path = kstrdup(linux_path, GFP_KERNEL);
	if (!from || (!is_app && !from->path)) {
		kfree(from);
		filp_close(f, NULL);
		return STATUS_INSUFFICIENT_RESOURCES;
	}
	refcount_set(&from->refs, 1);
	from->file = f;
	from->is_app = is_app;
	from->is_private = is_private;
	from->read_only = read_only;
	if (!is_app && !read_only)
		gb_cm_end_save(from);
	rc = gb_hive_load_file(f, &h);
	if (rc) {
		gb_cm_loaded_put(from);
		return rc == -ENOMEM ? STATUS_INSUFFICIENT_RESOURCES :
		       rc == -EINVAL ? STATUS_NOT_REGISTRY_FILE : STATUS_REGISTRY_IO_FAILED;
	}
	m = &gb_cm_mounts[gb_cm_mount_count++];
	memset(m, 0, sizeof(*m));
	m->chars = *chars;
	memcpy(m->path, target, *chars * sizeof(WCHAR));
	m->hive = h;
	m->control_set = GB_HCELL_NIL;
	m->dynamic = true;
	m->from = from;
	gb_cm_forget_places();
	if (is_app) {
		gb_cm_loaded_hold(from);
		*held = from;
	} else if (!read_only) {
		gb_cm_start_log(m);
	}
	return STATUS_SUCCESS;
}

NTSTATUS gb_cm_load_own_hive(const char *name, const char *file)
{
	char *path = kmalloc(GB_CM_LINUX_PATH, GFP_KERNEL);
	char *key = kasprintf(GFP_KERNEL, "\\REGISTRY\\MACHINE\\%s", name);
	WCHAR *target = kmalloc_array(GB_CM_MOUNT_PATH, sizeof(WCHAR), GFP_KERNEL);
	NTSTATUS st = STATUS_INSUFFICIENT_RESOURCES;
	struct gb_cm_loaded *held = NULL;
	struct path there;
	size_t chars;

	if (path && key && target)
		st = gb_file_linux_path(NULL, file, path, GB_CM_LINUX_PATH);
	if (NT_SUCCESS(st) && kern_path(path, LOOKUP_FOLLOW, &there))
		st = STATUS_OBJECT_NAME_NOT_FOUND;
	if (NT_SUCCESS(st)) {
		path_put(&there);
		chars = gb_ascii_to_utf16(key, target, GB_CM_MOUNT_PATH);
		down_write(&gb_cm_lock);
		st = gb_cm_mount_file(path, target, &chars, 0, &held);
		up_write(&gb_cm_lock);
		if (st == STATUS_ACCESS_DENIED) /* the name is taken: it is loaded */
			st = STATUS_SUCCESS;
	}
	kfree(target);
	kfree(key);
	kfree(path);
	return st;
}

static NTSTATUS gb_cm_load_key_common(u64 target_oa_ptr, u64 file_oa_ptr, u32 flags,
				      u64 ev_h_raw, ACCESS_MASK desired_access,
				      u64 out_root_ptr, u64 iosb_ptr)
{
	WCHAR *target_raw = NULL, *target_full = NULL, *file_raw = NULL;
	char *nt_file_utf8 = NULL, *linux_path = NULL;
	OBJECT_ATTRIBUTES target_oa, file_oa;
	size_t t_chars = 0, full_chars = 0, f_chars = 0;
	struct gb_cm_loaded *held = NULL;
	NTSTATUS st;

	if (!target_oa_ptr || !file_oa_ptr || ((flags & GB_REG_APP_HIVE) && !out_root_ptr))
		return STATUS_INVALID_PARAMETER;

	target_raw = kmalloc_array(GB_CM_MAX_PATH, sizeof(WCHAR), GFP_KERNEL);
	target_full = kmalloc_array(GB_CM_MAX_PATH, sizeof(WCHAR), GFP_KERNEL);
	file_raw = kmalloc_array(GB_CM_MAX_PATH, sizeof(WCHAR), GFP_KERNEL);
	nt_file_utf8 = kmalloc(GB_CM_LINUX_PATH, GFP_KERNEL);
	linux_path = kmalloc(GB_CM_LINUX_PATH, GFP_KERNEL);
	if (!target_raw || !target_full || !file_raw || !nt_file_utf8 || !linux_path) {
		st = STATUS_INSUFFICIENT_RESOURCES;
		goto out;
	}

	st = gb_cm_user_oa(target_oa_ptr, &target_oa, target_raw, &t_chars);
	if (!NT_SUCCESS(st))
		goto out;
	st = gb_cm_compose_plain(target_oa.RootDirectory, target_raw, t_chars, target_full,
				 &full_chars);
	if (!NT_SUCCESS(st))
		goto out;
	while (full_chars > 1 && target_full[full_chars - 1] == '\\')
		full_chars--;
	target_full[full_chars] = 0;

	st = gb_cm_user_oa(file_oa_ptr, &file_oa, file_raw, &f_chars);
	if (!NT_SUCCESS(st))
		goto out;
	st = gb_name_from_wide(file_raw, f_chars, nt_file_utf8, GB_CM_LINUX_PATH) < 0 ? STATUS_OBJECT_NAME_INVALID :
	     gb_file_linux_path(file_oa.RootDirectory, nt_file_utf8, linux_path, GB_CM_LINUX_PATH);
	if (!NT_SUCCESS(st))
		goto out;

	down_write(&gb_cm_lock);
	st = gb_cm_mount_file(linux_path, target_full, &full_chars, flags, &held);
	up_write(&gb_cm_lock);
	if (NT_SUCCESS(st) && out_root_ptr) {
		HANDLE root_h = NULL;

		st = gb_cm_open_any_key(NULL, target_full, full_chars, desired_access,
					GB_OBJ_CASE_INSENSITIVE, NULL, &root_h);
		if (NT_SUCCESS(st))
			st = gb_cm_put_handle(out_root_ptr, root_h);
	}
	gb_cm_loaded_release(held);
out:
	if (iosb_ptr) {
		IO_STATUS_BLOCK iosb = { .Pointer = NULL };

		iosb.Status = st;
		iosb.Information = 0;
		if (copy_to_user((void __user *)(uintptr_t)iosb_ptr, &iosb, sizeof(iosb)))
			st = STATUS_ACCESS_VIOLATION;
	}
	if (ev_h_raw) {
		PVOID ev_obj = NULL;

		if (NT_SUCCESS(gb_ob_reference_by_handle((HANDLE)(uintptr_t)ev_h_raw,
							 gb_ke_event_type, &ev_obj, NULL))) {
			(void)gb_ke_set_event((PKEVENT)ev_obj);
			gb_ob_dereference(ev_obj);
		}
	}
	if (unlikely(gb_trace_session))
		pr_info_ratelimited("glassbone[cm]: LoadKey file='%s' -> 0x%08x\n",
				    linux_path ? linux_path : "?", (u32)st);
	kfree(linux_path);
	kfree(nt_file_utf8);
	kfree(file_raw);
	kfree(target_full);
	kfree(target_raw);
	return st;
}

NTSTATUS gb_svc_NtLoadKey(const u64 *a)
{
	return gb_cm_load_key_common(a[0], a[1], 0, 0, 0, 0, 0);
}

NTSTATUS gb_svc_NtLoadKey2(const u64 *a)
{
	return gb_cm_load_key_common(a[0], a[1], (u32)a[2], 0, 0, 0, 0);
}

NTSTATUS gb_svc_NtLoadKeyEx(const u64 *a)
{
	return gb_cm_load_key_common(a[0], a[1], (u32)a[2], a[4], (ACCESS_MASK)a[5], a[6], a[7]);
}

NTSTATUS gb_svc_NtLoadKey3(const u64 *a)
{
	return gb_cm_load_key_common(a[0], a[1], (u32)a[2], 0, (ACCESS_MASK)a[5], a[6], 0);
}

/* NtSaveKey(HANDLE Key, HANDLE File) */
NTSTATUS gb_svc_NtSaveKey(const u64 *a)
{
	return gb_cm_save_key((HANDLE)(uintptr_t)a[0], (HANDLE)(uintptr_t)a[1],
			      GB_REG_STANDARD_FORMAT);
}

/* NtSaveKeyEx(HANDLE Key, HANDLE File, ULONG Format) */
NTSTATUS gb_svc_NtSaveKeyEx(const u64 *a)
{
	return gb_cm_save_key((HANDLE)(uintptr_t)a[0], (HANDLE)(uintptr_t)a[1], (u32)a[2]);
}

static NTSTATUS gb_cm_unload_key_common(u64 target_oa_ptr, u32 flags)
{
	WCHAR *target_raw, *target_full;
	OBJECT_ATTRIBUTES target_oa;
	size_t t_chars = 0, full_chars = 0, i;
	NTSTATUS st;

	if (!target_oa_ptr)
		return STATUS_INVALID_PARAMETER;
	target_raw = kmalloc_array(GB_CM_MAX_PATH, sizeof(WCHAR), GFP_KERNEL);
	target_full = kmalloc_array(GB_CM_MAX_PATH, sizeof(WCHAR), GFP_KERNEL);
	if (!target_raw || !target_full) {
		kfree(target_raw);
		kfree(target_full);
		return STATUS_INSUFFICIENT_RESOURCES;
	}

	st = gb_cm_user_oa(target_oa_ptr, &target_oa, target_raw, &t_chars);
	if (!NT_SUCCESS(st))
		goto out;
	st = gb_cm_compose_plain(target_oa.RootDirectory, target_raw, t_chars, target_full,
				 &full_chars);
	if (!NT_SUCCESS(st))
		goto out;
	while (full_chars > 1 && target_full[full_chars - 1] == '\\')
		full_chars--;

	down_write(&gb_cm_lock);
	st = STATUS_OBJECT_NAME_NOT_FOUND;
	for (i = 0; i < gb_cm_mount_count; i++) {
		if (gb_eq_ci(gb_cm_mounts[i].path, gb_cm_mounts[i].chars,
			     target_full, full_chars)) {
			struct gb_cm_loaded *from = gb_cm_mounts[i].from;

			st = STATUS_SUCCESS;
			if (!from)
				st = STATUS_ACCESS_DENIED;
			else if (atomic_read(&from->keys) && !(flags & GB_REG_FORCE_UNLOAD))
				st = STATUS_CANNOT_DELETE;
			else if (from->is_app)
				gb_cm_unload_app_hive((u32)i);
			else
				gb_cm_unload_named_hive((u32)i);
			break;
		}
	}
	up_write(&gb_cm_lock);
out:
	kfree(target_full);
	kfree(target_raw);
	return st;
}

NTSTATUS gb_svc_NtUnloadKey(const u64 *a)
{
	return gb_cm_unload_key_common(a[0], 0);
}

NTSTATUS gb_svc_NtUnloadKey2(const u64 *a)
{
	return gb_cm_unload_key_common(a[0], (u32)a[1]);
}

NTSTATUS gb_svc_NtUnloadKeyEx(const u64 *a)
{
	return gb_cm_unload_key_common(a[0], 0);
}

/* ---- Zw* exports for drivers (kernel pointers) ---- */

static NTSTATUS NTAPI cm_ZwOpenKey(PHANDLE out, ACCESS_MASK access, POBJECT_ATTRIBUTES oa)
{
	NTSTATUS st;

	if (!out || !oa)
		return STATUS_INVALID_PARAMETER;
	st = gb_cm_open_key_access(oa->RootDirectory,
				   oa->ObjectName ? oa->ObjectName->Buffer : NULL,
				   oa->ObjectName ? oa->ObjectName->Length / sizeof(WCHAR) : 0,
				   access, oa->Attributes, NULL, out);
	return st;
}

static NTSTATUS NTAPI cm_ZwOpenKeyEx(PHANDLE out, ACCESS_MASK access, POBJECT_ATTRIBUTES oa,
				     ULONG options)
{
	ULONG attrs;

	if (!out || !oa)
		return STATUS_INVALID_PARAMETER;
	attrs = oa->Attributes;
	if (options & GB_REG_OPTION_OPEN_LINK)
		attrs |= GB_OBJ_OPENLINK;
	return gb_cm_open_key_access(oa->RootDirectory,
				     oa->ObjectName ? oa->ObjectName->Buffer : NULL,
				     oa->ObjectName ? oa->ObjectName->Length / sizeof(WCHAR) : 0,
				     access, attrs, NULL, out);
}

static NTSTATUS NTAPI cm_ZwCreateKey(PHANDLE out, ACCESS_MASK access, POBJECT_ATTRIBUTES oa,
				     ULONG title_index, PUNICODE_STRING klass, ULONG options,
				     PULONG disposition)
{
	if (!out || !oa)
		return STATUS_INVALID_PARAMETER;
	return gb_cm_create_key_access(oa->RootDirectory,
				       oa->ObjectName ? oa->ObjectName->Buffer : NULL,
				       oa->ObjectName ? oa->ObjectName->Length / sizeof(WCHAR) : 0,
				       access, oa->Attributes,
				       klass ? (const u8 *)klass->Buffer : NULL,
				       klass ? klass->Length : 0, options, NULL, out, disposition,
				       NULL);
}

static NTSTATUS NTAPI cm_ZwQueryKey(HANDLE h, ULONG klass, PVOID buf, ULONG len, PULONG ret)
{
	u32 needed = 0;
	NTSTATUS st = gb_cm_query_key(h, klass, buf, len, &needed);

	if (ret)
		*ret = needed;
	return st;
}

static NTSTATUS NTAPI cm_ZwEnumerateKey(HANDLE h, ULONG index, ULONG klass, PVOID buf,
					ULONG len, PULONG ret)
{
	u32 needed = 0;
	NTSTATUS st = gb_cm_enumerate_key(h, index, klass, buf, len, &needed);

	if (ret)
		*ret = needed;
	return st;
}

static NTSTATUS NTAPI cm_ZwQueryValueKey(HANDLE h, PUNICODE_STRING name, ULONG klass,
					 PVOID buf, ULONG len, PULONG ret)
{
	u32 needed = 0;
	NTSTATUS st = gb_cm_query_value(h, name ? name->Buffer : NULL,
					name ? name->Length / sizeof(WCHAR) : 0, klass, buf, len,
					&needed);

	if (ret)
		*ret = needed;
	return st;
}

static NTSTATUS NTAPI cm_ZwEnumerateValueKey(HANDLE h, ULONG index, ULONG klass, PVOID buf,
					     ULONG len, PULONG ret)
{
	u32 needed = 0;
	NTSTATUS st = gb_cm_enumerate_value(h, index, klass, buf, len, &needed);

	if (ret)
		*ret = needed;
	return st;
}

static NTSTATUS NTAPI cm_ZwSetValueKey(HANDLE h, PUNICODE_STRING name, ULONG title_index,
				       ULONG type, PVOID data, ULONG len)
{
	return gb_cm_set_value(h, name ? name->Buffer : NULL,
			       name ? name->Length / sizeof(WCHAR) : 0, type, data, len);
}

static NTSTATUS NTAPI cm_ZwDeleteValueKey(HANDLE h, PUNICODE_STRING name)
{
	return gb_cm_delete_value(h, name ? name->Buffer : NULL,
				  name ? name->Length / sizeof(WCHAR) : 0);
}

static NTSTATUS NTAPI cm_ZwDeleteKey(HANDLE h)
{
	return gb_cm_delete_key(h);
}

static NTSTATUS NTAPI cm_ZwFlushKey(HANDLE h)
{
	return gb_cm_flush_key(h);
}

static const struct nt_export_entry gb_cm_exports[] = {
	{ "ZwOpenKey",           (void *)cm_ZwOpenKey },
	{ "ZwOpenKeyEx",         (void *)cm_ZwOpenKeyEx },
	{ "NtOpenKeyEx",         (void *)cm_ZwOpenKeyEx },
	{ "NtOpenKey",           (void *)cm_ZwOpenKey },
	{ "NtCreateKey",         (void *)cm_ZwCreateKey },
	{ "NtQueryValueKey",     (void *)cm_ZwQueryValueKey },
	{ "NtSetValueKey",       (void *)cm_ZwSetValueKey },
	{ "NtEnumerateKey",      (void *)cm_ZwEnumerateKey },
	{ "NtEnumerateValueKey", (void *)cm_ZwEnumerateValueKey },
	{ "NtDeleteKey",         (void *)cm_ZwDeleteKey },
	{ "NtDeleteValueKey",    (void *)cm_ZwDeleteValueKey },
	{ "NtQueryKey",          (void *)cm_ZwQueryKey },
	{ "ZwCreateKey",         (void *)cm_ZwCreateKey },
	{ "ZwQueryKey",          (void *)cm_ZwQueryKey },
	{ "ZwEnumerateKey",      (void *)cm_ZwEnumerateKey },
	{ "ZwQueryValueKey",     (void *)cm_ZwQueryValueKey },
	{ "ZwEnumerateValueKey", (void *)cm_ZwEnumerateValueKey },
	{ "ZwSetValueKey",       (void *)cm_ZwSetValueKey },
	{ "ZwDeleteValueKey",    (void *)cm_ZwDeleteValueKey },
	{ "ZwDeleteKey",         (void *)cm_ZwDeleteKey },
	{ "ZwFlushKey",          (void *)cm_ZwFlushKey },
};

const struct gb_export_table gb_cm_export_table = GB_EXPORT_TABLE(gb_cm_exports);

/* ---- Init ---- */

static const struct gb_object_type_initializer gb_cm_key_type_init = {
	.Length = sizeof(struct gb_object_type_initializer),
	.ObjectTypeFlags = GB_OBTYPE_CASE_INSENSITIVE,
	.GenericMapping = { 0x00020019U, 0x00020006U, 0x00020019U, 0x000F003FU },
	.ValidAccessMask = 0x000F003FU,
};

#define HARDWARE_PATH_CHARS 128U

/* A key below HKLM\HARDWARE, which is gone after a restart, with one value. Without a name only the key is made. */
void gb_cm_put_hardware(const char *key, const char *name, u32 type, const void *data, u32 bytes)
{
	static const char machine[] = "\\REGISTRY\\MACHINE\\";
	WCHAR path[HARDWARE_PATH_CHARS], value[HARDWARE_PATH_CHARS];
	const int chars = gb_ascii_to_utf16(key, path, ARRAY_SIZE(path));
	const int name_chars = name ? gb_ascii_to_utf16(name, value, ARRAY_SIZE(value)) : 0;
	int i;

	if (chars <= 0 || name_chars < 0)
		return;
	down_write(&gb_cm_lock);
	for (i = sizeof(machine); i <= chars; i++) /* also the keys above it */
		if ((i == chars || path[i] == '\\') && !gb_cmo_key_created(NULL, path, i))
			(void)gb_cmo_create_key(NULL, path, i, NULL, 0, true, false);
	if (name)
		(void)gb_cmo_set_value(NULL, path, chars, value, name_chars, type, data, bytes, true);
	up_write(&gb_cm_lock);
}

int gb_cm_init(void)
{
	struct gb_ob_native_procs key_procs = {
		.close_proc = gb_cm_key_close_proc,
		.delete_proc = gb_cm_key_delete_proc,
		.query_name = gb_cm_key_query_name,
	};
	unsigned long flags;
	int rc;

	spin_lock_irqsave(&gb_cm_watch_lock, flags);
	gb_cm_stopping = false;
	spin_unlock_irqrestore(&gb_cm_watch_lock, flags);

	rc = gb_cmo_init(&gb_cm_lock, gb_cm_in_hive);
	if (rc)
		return rc;
	rc = gb_ob_create_type(L"Key", &gb_cm_key_type_init, &key_procs, &gb_cm_key_type) ? -ENOMEM
											  : 0;
	if (!rc)
		rc = gb_tm_init();
	if (rc)
		gb_cmo_exit();
	return rc;
}

void gb_cm_quiesce(void)
{
	unsigned long flags;

	spin_lock_irqsave(&gb_cm_watch_lock, flags);
	gb_cm_stopping = true;
	spin_unlock_irqrestore(&gb_cm_watch_lock, flags);
	gb_cm_cancel_watches_for_key(NULL);
}

void gb_cm_exit(void)
{
	unsigned int i;

	gb_cm_quiesce();
	gb_tm_exit();

	down_write(&gb_cm_lock);
	gb_cmo_exit(); /* what the journals still have to say can need the hives */
	for (i = 0; i < gb_cm_mount_count; i++) {
		gb_hive_free(gb_cm_mounts[i].hive);
		gb_cm_loaded_put(gb_cm_mounts[i].from);
	}
	gb_cm_mount_count = 0;
	gb_cm_key_type = NULL;
	up_write(&gb_cm_lock);
}
