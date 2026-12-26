// SPDX-License-Identifier: GPL-2.0-only
/*
 * Registry changes on top of the loaded hives (see cm_overlay.h).
 *
 * Journal format (shared with the journal gbexec kept before the registry
 * moved into the kernel): "GBREG001", then records
 * {u32 key_len, u32 value_len, u32 type, u32 data_len, key, value, data}
 * with key and value names in UTF-8. Special types: a deleted value, a
 * created key (data: its class, UTF-16LE), a deleted key and a key's security
 * (data: the self-relative descriptor). Later records win.
 *
 * A hive that is loaded later (NtLoadKey) has a log of its own in the same
 * format, next to its file, as Windows has. Its key names start at the hive's
 * root, because the hive may be loaded somewhere else the next time.
 */
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/string.h>
#include <linux/hashtable.h>
#include <linux/jhash.h>
#include <linux/fs.h>
#include <linux/nls.h>
#include <linux/list.h>
#include <linux/timekeeping.h>

#include "cm_hive.h"
#include "cm_overlay.h"

#define GB_CMO_MAGIC          "GBREG001"
#define GB_CMO_MAGIC_LEN      8
#define GB_CMO_RECORD_HDR     16
#define GB_CMO_TOMBSTONE       0xFFFFFFFFU
#define GB_CMO_KEY_CREATE      0xFFFFFFFEU
#define GB_CMO_KEY_DELETE      0xFFFFFFFDU
#define GB_CMO_KEY_CREATE_LINK 0xFFFFFFFCU
#define GB_CMO_KEY_SECURITY    0xFFFFFFFBU
#define GB_CMO_HASH_BITS      14
#define GB_CMO_MAX_PATH       512
#define GB_CMO_MAX_NAME       16383
#define GB_CMO_MAX_DATA       (16U * 1024U * 1024U)
#define GB_CMO_UTF8_PER_UTF16 3
#define GB_CMO_MAX_JOURNAL    (1024LL * 1024 * 1024)
#define GB_CMO_NT_EPOCH_100NS 116444736000000000ULL /* 1601 to 1970 in FILETIME units */
#define GB_CMO_NS_PER_100NS   100U

struct gb_cmo_val {
	struct list_head link;
	WCHAR           *name;
	u16              name_chars;
	bool             deleted;
	u32              type;
	u32              len;
	u8              *data;
};

struct gb_cmo_child {
	struct list_head link;
	u16              chars;
	WCHAR            name[];
};

struct gb_cmo_key {
	struct hlist_node node;
	WCHAR            *path;
	u16               chars;
	bool              created;
	bool              masked;      /* the hive's copy is hidden */
	bool              is_volatile; /* created volatile: its changes are not journaled */
	bool              is_link;     /* created with REG_OPTION_CREATE_LINK */
	u16               class_len;
	u8               *klass;
	u8               *sd;          /* its security, when not the hive's */
	u32               sd_len;
	u32               live_values;
	u32               value_entries;   /* values set or deleted here (the list's length) */
	u32               masked_children; /* children whose hive copy a deletion hides */
	struct list_head  values;
	struct list_head  children;    /* keys created below this one */
	struct gb_cmo_key   *parent_key;
	struct gb_cmo_child *parent_entry;
	u32               child_count;
	u64               last_write;  /* FILETIME of the last change, 0: none */
};

static DEFINE_HASHTABLE(gb_cmo_keys, GB_CMO_HASH_BITS);
static struct file *gb_cmo_journal;

struct gb_cmo_log {
	struct list_head link;
	struct file     *file;
	size_t           chars;
	WCHAR            top[]; /* where its hive is loaded */
};
static LIST_HEAD(gb_cmo_logs);
static bool gb_cmo_any_mask;
/*
 * Journal records carry no time: while replaying, changes are dated with the
 * journal's own modification time (the last moment anything was written).
 */
static u64 gb_cmo_replay_time;

static u64 gb_cmo_filetime(struct timespec64 ts)
{
	return (u64)ts.tv_sec * (NSEC_PER_SEC / GB_CMO_NS_PER_100NS) +
	       ts.tv_nsec / GB_CMO_NS_PER_100NS + GB_CMO_NT_EPOCH_100NS;
}

static u64 gb_cmo_now(void)
{
	struct timespec64 ts;

	if (gb_cmo_replay_time)
		return gb_cmo_replay_time;
	ktime_get_real_ts64(&ts);
	return gb_cmo_filetime(ts);
}

/* SYSTEM\CurrentControlSet is stored under the control set it links to */
static const WCHAR gb_cmo_ccs_prefix[] = L"\\REGISTRY\\MACHINE\\SYSTEM\\CurrentControlSet";
static WCHAR gb_cmo_ccs_target[GB_CMO_MAX_PATH];
static size_t gb_cmo_ccs_target_chars;

void gb_cmo_set_control_set(const WCHAR *target, size_t chars)
{
	if (chars >= GB_CMO_MAX_PATH)
		return;
	memcpy(gb_cmo_ccs_target, target, chars * sizeof(WCHAR));
	gb_cmo_ccs_target_chars = chars;
}

/* Rewrites a journal key path through the CurrentControlSet link, in place. */
static void gb_cmo_canonical(WCHAR *p, size_t *n)
{
	size_t pn = ARRAY_SIZE(gb_cmo_ccs_prefix) - 1, i, rest;

	if (!gb_cmo_ccs_target_chars || *n < pn || (*n > pn && p[pn] != '\\'))
		return;
	for (i = 0; i < pn; i++)
		if ((p[i] >= 'a' && p[i] <= 'z' ? p[i] - 32 : p[i]) !=
		    (gb_cmo_ccs_prefix[i] >= 'a' && gb_cmo_ccs_prefix[i] <= 'z' ?
		     gb_cmo_ccs_prefix[i] - 32 : gb_cmo_ccs_prefix[i]))
			return;
	rest = *n - pn;
	if (gb_cmo_ccs_target_chars + rest >= GB_CMO_MAX_PATH)
		return;
	memmove(p + gb_cmo_ccs_target_chars, p + pn, rest * sizeof(WCHAR));
	memcpy(p, gb_cmo_ccs_target, gb_cmo_ccs_target_chars * sizeof(WCHAR));
	*n = gb_cmo_ccs_target_chars + rest;
}

static WCHAR gb_cmo_up(WCHAR c)
{
	return (c >= 'a' && c <= 'z') ? c - ('a' - 'A') : c;
}

static bool gb_cmo_eq(const WCHAR *a, size_t an, const WCHAR *b, size_t bn)
{
	size_t i;

	if (an != bn)
		return false;
	for (i = 0; i < an; i++)
		if (gb_cmo_up(a[i]) != gb_cmo_up(b[i]))
			return false;
	return true;
}

static const WCHAR gb_cmo_app_hives[] = L"\\REGISTRY\\A";

/* `p` is the key `top` or a key below it. */
static bool gb_cmo_is_below(const WCHAR *p, size_t n, const WCHAR *top, size_t tn)
{
	return n >= tn && (n == tn || p[tn] == '\\') && gb_cmo_eq(p, tn, top, tn);
}

static u32 gb_cmo_hash(const WCHAR *p, size_t n)
{
	u32 h = 0;
	size_t i;

	for (i = 0; i < n; i++)
		h = jhash_1word(gb_cmo_up(p[i]), h);
	return h;
}

static struct gb_cmo_key *gb_cmo_find(const WCHAR *p, size_t n)
{
	struct gb_cmo_key *k;

	hash_for_each_possible(gb_cmo_keys, k, node, gb_cmo_hash(p, n))
		if (gb_cmo_eq(k->path, k->chars, p, n))
			return k;
	return NULL;
}

static struct gb_cmo_key *gb_cmo_get(const WCHAR *p, size_t n)
{
	struct gb_cmo_key *k = gb_cmo_find(p, n);

	if (k || n >= GB_CMO_MAX_PATH)
		return k;
	k = kzalloc(sizeof(*k), GFP_KERNEL);
	if (!k)
		return NULL;
	k->path = kmalloc_array(n + 1, sizeof(WCHAR), GFP_KERNEL);
	if (!k->path) {
		kfree(k);
		return NULL;
	}
	memcpy(k->path, p, n * sizeof(WCHAR));
	k->path[n] = 0;
	k->chars = (u16)n;
	INIT_LIST_HEAD(&k->values);
	INIT_LIST_HEAD(&k->children);
	hash_add(gb_cmo_keys, &k->node, gb_cmo_hash(p, n));
	return k;
}

static size_t gb_cmo_parent_len(const WCHAR *p, size_t n)
{
	while (n > 0 && p[n - 1] != '\\')
		n--;
	return n ? n - 1 : 0;
}

/* A subkey was created or deleted: the parent's LastWriteTime moves, as in NT */
static void gb_cmo_touch_parent(const WCHAR *p, size_t n, u64 now)
{
	size_t pn = gb_cmo_parent_len(p, n);
	struct gb_cmo_key *parent = pn ? gb_cmo_get(p, pn) : NULL;

	if (parent)
		parent->last_write = now;
}

/* Lists the key under each ancestor so enumeration finds it. */
static int gb_cmo_index_ancestors(struct gb_cmo_key *cur)
{
	while (cur && !cur->parent_entry) {
		size_t n = cur->chars;
		size_t pn = gb_cmo_parent_len(cur->path, n);
		struct gb_cmo_key *parent;
		struct gb_cmo_child *c, *before;

		if (!pn)
			break;
		parent = gb_cmo_get(cur->path, pn);
		if (!parent)
			return -ENOMEM;
		c = kmalloc(struct_size(c, name, n - pn - 1), GFP_KERNEL);
		if (!c)
			return -ENOMEM;
		c->chars = (u16)(n - pn - 1);
		memcpy(c->name, cur->path + pn + 1, c->chars * sizeof(WCHAR));
		/* Sorted by name. Keys mostly arrive in order: search from the end. */
		list_for_each_entry_reverse(before, &parent->children, link)
			if (gb_cm_name_cmp(before->name, before->chars, c->name, c->chars) <= 0)
				break;
		list_add(&c->link, &before->link);
		parent->child_count++;
		cur->parent_entry = c;
		cur->parent_key = parent;
		cur = parent;
	}
	return 0;
}

static void gb_cmo_unindex(struct gb_cmo_key *k)
{
	if (!k->parent_entry)
		return;
	list_del(&k->parent_entry->link);
	kfree(k->parent_entry);
	k->parent_entry = NULL;
	k->parent_key->child_count--;
	k->parent_key = NULL;
}

static void gb_cmo_free_value(struct gb_cmo_val *v)
{
	list_del(&v->link);
	kfree(v->name);
	kvfree(v->data);
	kfree(v);
}

static struct gb_cmo_val *gb_cmo_find_value(struct gb_cmo_key *k, const WCHAR *name, size_t n)
{
	struct gb_cmo_val *v;

	list_for_each_entry(v, &k->values, link)
		if (gb_cmo_eq(v->name, v->name_chars, name, n))
			return v;
	return NULL;
}

/* ---- Journal ---- */

static int gb_cmo_utf8(const WCHAR *s, size_t n, u8 **out, size_t *len)
{
	u8 *buf = kmalloc(n * GB_CMO_UTF8_PER_UTF16 + 1, GFP_KERNEL);
	int got;

	if (!buf)
		return -ENOMEM;
	got = utf16s_to_utf8s((const wchar_t *)s, n, UTF16_LITTLE_ENDIAN, buf,
			      n * GB_CMO_UTF8_PER_UTF16);
	if (got < 0) {
		kfree(buf);
		return got;
	}
	*out = buf;
	*len = got;
	return 0;
}

/* The log of the innermost hive that has the key, NULL for the hives of the boot. */
static struct gb_cmo_log *gb_cmo_log_of(const WCHAR *p, size_t n)
{
	struct gb_cmo_log *log, *found = NULL;

	list_for_each_entry(log, &gb_cmo_logs, link)
		if (gb_cmo_is_below(p, n, log->top, log->chars) &&
		    (!found || log->chars > found->chars))
			found = log;
	return found;
}

static void gb_cmo_append(const WCHAR *key, size_t kn, const WCHAR *val, size_t vn, u32 type,
			  const u8 *data, u32 dlen)
{
	const struct gb_cmo_log *log = gb_cmo_log_of(key, kn);
	struct file *file = log ? log->file : gb_cmo_journal;
	u8 *kb = NULL, *vb = NULL, *rec;
	size_t kl = 0, vl = 0, total;
	u32 hdr[4];
	loff_t pos;

	/* The changes of an app hive go into its own file. */
	if (!file || gb_cmo_is_below(key, kn, gb_cmo_app_hives, ARRAY_SIZE(gb_cmo_app_hives) - 1))
		return;
	if (log) {
		key += log->chars;
		kn -= log->chars;
	}
	if ((kn && gb_cmo_utf8(key, kn, &kb, &kl)) || (vn && gb_cmo_utf8(val, vn, &vb, &vl)))
		goto out;
	total = GB_CMO_RECORD_HDR + kl + vl + dlen;
	rec = kvmalloc(total, GFP_KERNEL);
	if (!rec)
		goto out;
	hdr[0] = (u32)kl;
	hdr[1] = (u32)vl;
	hdr[2] = type;
	hdr[3] = dlen;
	memcpy(rec, hdr, sizeof(hdr));
	if (kl)
		memcpy(rec + GB_CMO_RECORD_HDR, kb, kl);
	if (vl)
		memcpy(rec + GB_CMO_RECORD_HDR + kl, vb, vl);
	if (dlen)
		memcpy(rec + GB_CMO_RECORD_HDR + kl + vl, data, dlen);
	pos = i_size_read(file_inode(file));
	if (kernel_write(file, rec, total, &pos) != (ssize_t)total)
		pr_warn_ratelimited("glassbone: registry journal write failed\n");
	kvfree(rec);
out:
	kfree(kb);
	kfree(vb);
}

/* ---- Changes (no journaling) ---- */

static NTSTATUS gb_cmo_do_create(const WCHAR *p, size_t n, const u8 *cls, u16 cls_len,
				 bool is_volatile, bool is_link)
{
	struct gb_cmo_key *k = gb_cmo_get(p, n);

	if (!k || gb_cmo_index_ancestors(k))
		return STATUS_INSUFFICIENT_RESOURCES;
	kfree(k->klass);
	k->klass = NULL;
	k->class_len = 0;
	if (cls_len) {
		k->klass = kmemdup(cls, cls_len, GFP_KERNEL);
		if (k->klass)
			k->class_len = cls_len;
	}
	k->created = true;
	k->is_volatile = is_volatile;
	k->is_link = is_link;
	k->last_write = gb_cmo_now();
	gb_cmo_touch_parent(p, n, k->last_write); /* both have the same time */
	return STATUS_SUCCESS;
}

/* `is_new`: the key gets its first security while it is created, which is no change of it. */
static NTSTATUS gb_cmo_do_security(const WCHAR *p, size_t n, const u8 *sd, u32 len, bool is_new)
{
	struct gb_cmo_key *k = gb_cmo_get(p, n);
	u8 *copy = k ? kmemdup(sd, len, GFP_KERNEL) : NULL;

	if (!copy)
		return STATUS_INSUFFICIENT_RESOURCES;
	kfree(k->sd);
	k->sd = copy;
	k->sd_len = len;
	if (!is_new)
		k->last_write = gb_cmo_now();
	return STATUS_SUCCESS;
}

static void gb_cmo_do_delete_key(const WCHAR *p, size_t n)
{
	struct gb_cmo_key *k = gb_cmo_get(p, n);
	struct gb_cmo_val *v, *tmp;

	if (!k)
		return;
	list_for_each_entry_safe(v, tmp, &k->values, link)
		gb_cmo_free_value(v);
	k->live_values = 0;
	k->value_entries = 0;
	k->created = false;
	k->is_volatile = false;
	k->is_link = false;
	if (!k->masked) {
		size_t pn = gb_cmo_parent_len(p, n);
		struct gb_cmo_key *parent = pn ? gb_cmo_get(p, pn) : NULL;

		if (parent)
			parent->masked_children++;
	}
	k->masked = true;
	gb_cmo_any_mask = true;
	kfree(k->klass);
	k->klass = NULL;
	k->class_len = 0;
	kfree(k->sd);
	k->sd = NULL;
	k->sd_len = 0;
	k->last_write = 0;
	gb_cmo_unindex(k);
	gb_cmo_touch_parent(p, n, gb_cmo_now());
}

static NTSTATUS gb_cmo_do_set(const WCHAR *p, size_t n, const WCHAR *name, size_t nn, u32 type,
			      const u8 *data, u32 len, bool deleted)
{
	struct gb_cmo_key *k = gb_cmo_get(p, n);
	struct gb_cmo_val *v;
	u8 *copy = NULL;

	if (!k)
		return STATUS_INSUFFICIENT_RESOURCES;
	if (!deleted && len) {
		copy = kvmalloc(len, GFP_KERNEL);
		if (!copy)
			return STATUS_INSUFFICIENT_RESOURCES;
		memcpy(copy, data, len);
	}
	v = gb_cmo_find_value(k, name, nn);
	if (!v) {
		v = kzalloc(sizeof(*v), GFP_KERNEL);
		if (v)
			v->name = kmalloc_array(nn + 1, sizeof(WCHAR), GFP_KERNEL);
		if (!v || !v->name) {
			kfree(v);
			kvfree(copy);
			return STATUS_INSUFFICIENT_RESOURCES;
		}
		memcpy(v->name, name, nn * sizeof(WCHAR));
		v->name[nn] = 0;
		v->name_chars = (u16)nn;
		v->deleted = true;
		list_add_tail(&v->link, &k->values);
		k->value_entries++;
	}
	if (v->deleted && !deleted)
		k->live_values++;
	else if (!v->deleted && deleted)
		k->live_values--;
	kvfree(v->data);
	v->data = copy;
	v->len = deleted ? 0 : len;
	v->type = type;
	v->deleted = deleted;
	k->last_write = gb_cmo_now();
	if (!deleted && gb_cmo_index_ancestors(k))
		return STATUS_INSUFFICIENT_RESOURCES;
	return STATUS_SUCCESS;
}

/* ---- Queries ---- */

bool gb_cmo_key_masked(const WCHAR *p, size_t n)
{
	struct gb_cmo_key *k;

	if (!gb_cmo_any_mask)
		return false;
	while (n > 0) {
		k = gb_cmo_find(p, n);
		if (k && k->masked)
			return true;
		n = gb_cmo_parent_len(p, n);
	}
	return false;
}

bool gb_cmo_key_masked_self(const WCHAR *p, size_t n)
{
	struct gb_cmo_key *k;

	if (!gb_cmo_any_mask)
		return false;
	k = gb_cmo_find(p, n);
	return k && k->masked;
}

bool gb_cmo_children_masked(const WCHAR *p, size_t n)
{
	struct gb_cmo_key *k;

	if (!gb_cmo_any_mask)
		return false;
	k = gb_cmo_find(p, n);
	return k && k->masked_children;
}

u32 gb_cmo_value_entries(const WCHAR *p, size_t n)
{
	struct gb_cmo_key *k = gb_cmo_find(p, n);

	return k ? k->value_entries : 0;
}

bool gb_cmo_key_created(const WCHAR *p, size_t n)
{
	struct gb_cmo_key *k = gb_cmo_find(p, n);

	return k && (k->created || k->live_values || k->child_count);
}

bool gb_cmo_key_volatile(const WCHAR *p, size_t n)
{
	struct gb_cmo_key *k = gb_cmo_find(p, n);

	return k && k->created && k->is_volatile;
}

bool gb_cmo_key_is_link(const WCHAR *p, size_t n)
{
	struct gb_cmo_key *k = gb_cmo_find(p, n);

	return k && k->created && k->is_link;
}

u64 gb_cmo_key_time(const WCHAR *p, size_t n)
{
	struct gb_cmo_key *k = gb_cmo_find(p, n);

	return k ? k->last_write : 0;
}

const u8 *gb_cmo_key_class(const WCHAR *p, size_t n, u16 *len)
{
	struct gb_cmo_key *k = gb_cmo_find(p, n);

	if (!k || !k->created || !k->class_len)
		return NULL;
	*len = k->class_len;
	return k->klass;
}

bool gb_cmo_child_at(const WCHAR *p, size_t n, u32 index, WCHAR *name, size_t *name_chars)
{
	struct gb_cmo_key *k = gb_cmo_find(p, n);
	struct gb_cmo_child *c;
	u32 i = 0;

	if (!k)
		return false;
	list_for_each_entry(c, &k->children, link) {
		if (i++ == index) {
			memcpy(name, c->name, c->chars * sizeof(WCHAR));
			*name_chars = c->chars;
			return true;
		}
	}
	return false;
}

u32 gb_cmo_child_count(const WCHAR *p, size_t n)
{
	struct gb_cmo_key *k = gb_cmo_find(p, n);

	return k ? k->child_count : 0;
}

enum gb_cmo_lookup gb_cmo_get_value(const WCHAR *p, size_t n, const WCHAR *name, size_t nn,
				    struct gb_cmo_value_ref *out)
{
	struct gb_cmo_key *k = gb_cmo_find(p, n);
	struct gb_cmo_val *v;

	if (!k)
		return GB_CMO_ABSENT;
	v = gb_cmo_find_value(k, name, nn);
	if (!v)
		return GB_CMO_ABSENT;
	if (v->deleted)
		return GB_CMO_DELETED;
	out->name = v->name;
	out->name_chars = v->name_chars;
	out->type = v->type;
	out->data = v->data;
	out->len = v->len;
	return GB_CMO_PRESENT;
}

bool gb_cmo_value_at(const WCHAR *p, size_t n, u32 index, struct gb_cmo_value_ref *out)
{
	struct gb_cmo_key *k = gb_cmo_find(p, n);
	struct gb_cmo_val *v;
	u32 i = 0;

	if (!k)
		return false;
	list_for_each_entry(v, &k->values, link) {
		if (v->deleted)
			continue;
		if (i++ == index) {
			out->name = v->name;
			out->name_chars = v->name_chars;
			out->type = v->type;
			out->data = v->data;
			out->len = v->len;
			return true;
		}
	}
	return false;
}

u32 gb_cmo_value_count(const WCHAR *p, size_t n)
{
	struct gb_cmo_key *k = gb_cmo_find(p, n);

	return k ? k->live_values : 0;
}

/* ---- Changes (journaled unless volatile) ---- */

NTSTATUS gb_cmo_create_key(const WCHAR *p, size_t n, const u8 *cls, u16 cls_len,
			   bool is_volatile, bool is_link)
{
	NTSTATUS st = gb_cmo_do_create(p, n, cls, cls_len, is_volatile, is_link);

	if (!st && !is_volatile)
		gb_cmo_append(p, n, NULL, 0, is_link ? GB_CMO_KEY_CREATE_LINK : GB_CMO_KEY_CREATE,
			      cls, cls_len);
	return st;
}

NTSTATUS gb_cmo_set_security(const WCHAR *p, size_t n, const u8 *sd, u32 len, bool is_volatile,
			     bool is_new)
{
	NTSTATUS st = gb_cmo_do_security(p, n, sd, len, is_new);

	if (!st && !is_volatile)
		gb_cmo_append(p, n, NULL, 0, GB_CMO_KEY_SECURITY, sd, len);
	return st;
}

const u8 *gb_cmo_key_security(const WCHAR *p, size_t n, u32 *len)
{
	const struct gb_cmo_key *k = gb_cmo_find(p, n);

	if (!k || !k->sd)
		return NULL;
	*len = k->sd_len;
	return k->sd;
}

NTSTATUS gb_cmo_delete_key(const WCHAR *p, size_t n)
{
	bool was_volatile = gb_cmo_key_volatile(p, n);

	gb_cmo_do_delete_key(p, n);
	if (!was_volatile)
		gb_cmo_append(p, n, NULL, 0, GB_CMO_KEY_DELETE, NULL, 0);
	return STATUS_SUCCESS;
}

NTSTATUS gb_cmo_set_value(const WCHAR *p, size_t n, const WCHAR *name, size_t nn, u32 type,
			  const u8 *data, u32 len, bool is_volatile)
{
	NTSTATUS st;

	if (len > GB_CMO_MAX_DATA || nn > GB_CMO_MAX_NAME)
		return STATUS_INVALID_PARAMETER;
	st = gb_cmo_do_set(p, n, name, nn, type, data, len, false);
	if (!st && !is_volatile)
		gb_cmo_append(p, n, name, nn, type, data, len);
	return st;
}

NTSTATUS gb_cmo_delete_value(const WCHAR *p, size_t n, const WCHAR *name, size_t nn,
			     bool is_volatile)
{
	NTSTATUS st = gb_cmo_do_set(p, n, name, nn, 0, NULL, 0, true);

	if (!st && !is_volatile)
		gb_cmo_append(p, n, name, nn, GB_CMO_TOMBSTONE, NULL, 0);
	return st;
}

/* ---- Replay ---- */

static int gb_cmo_utf16(const u8 *s, size_t len, WCHAR *out, size_t cap, size_t *chars)
{
	int got = utf8s_to_utf16s(s, len, UTF16_LITTLE_ENDIAN, (wchar_t *)out, cap);

	if (got < 0)
		return got;
	*chars = got;
	return 0;
}

/* Applies the records of `buf`; returns the number applied. `log`: whose they are, or NULL. */
static unsigned int gb_cmo_replay(const u8 *buf, size_t len, bool persist,
				  const struct gb_cmo_log *log)
{
	const size_t base = log ? log->chars : 0;
	WCHAR *key = kmalloc_array(GB_CMO_MAX_PATH, sizeof(WCHAR), GFP_KERNEL);
	WCHAR *val = kmalloc_array(GB_CMO_MAX_NAME + 1, sizeof(WCHAR), GFP_KERNEL);
	size_t off = GB_CMO_MAGIC_LEN, kn, vn;
	unsigned int applied = 0;

	if (!key || !val || base >= GB_CMO_MAX_PATH)
		goto out;
	if (base)
		memcpy(key, log->top, base * sizeof(WCHAR));
	while (off + GB_CMO_RECORD_HDR <= len) {
		u32 hdr[4];
		const u8 *body;
		size_t end;

		memcpy(hdr, buf + off, sizeof(hdr));
		body = buf + off + GB_CMO_RECORD_HDR;
		end = off + GB_CMO_RECORD_HDR + (size_t)hdr[0] + hdr[1] + hdr[3];
		if (end > len)
			break;  /* incomplete tail */
		off = end;
		if (gb_cmo_utf16(body, hdr[0], key + base, GB_CMO_MAX_PATH - 1 - base, &kn) ||
		    gb_cmo_utf16(body + hdr[0], hdr[1], val, GB_CMO_MAX_NAME, &vn))
			continue;
		kn += base;
		if (!log)
			gb_cmo_canonical(key, &kn);
		switch (hdr[2]) {
		case GB_CMO_TOMBSTONE:
			if (persist)
				gb_cmo_delete_value(key, kn, val, vn, false);
			else
				gb_cmo_do_set(key, kn, val, vn, 0, NULL, 0, true);
			break;
		case GB_CMO_KEY_CREATE:
		case GB_CMO_KEY_CREATE_LINK: {
			bool link = (hdr[2] == GB_CMO_KEY_CREATE_LINK);

			if (persist)
				gb_cmo_create_key(key, kn, body + hdr[0] + hdr[1], (u16)hdr[3],
						  false, link);
			else
				gb_cmo_do_create(key, kn, body + hdr[0] + hdr[1], (u16)hdr[3],
						 false, link);
			break;
		}
		case GB_CMO_KEY_SECURITY:
			if (persist)
				gb_cmo_set_security(key, kn, body + hdr[0] + hdr[1], hdr[3], false,
						    false);
			else
				gb_cmo_do_security(key, kn, body + hdr[0] + hdr[1], hdr[3], false);
			break;
		case GB_CMO_KEY_DELETE:
			if (persist)
				gb_cmo_delete_key(key, kn);
			else
				gb_cmo_do_delete_key(key, kn);
			break;
		default:
			if (persist)
				gb_cmo_set_value(key, kn, val, vn, hdr[2], body + hdr[0] + hdr[1],
						 hdr[3], false);
			else
				gb_cmo_do_set(key, kn, val, vn, hdr[2], body + hdr[0] + hdr[1],
					      hdr[3], false);
			break;
		}
		applied++;
	}
out:
	kfree(key);
	kfree(val);
	return applied;
}

static int gb_cmo_read_file(struct file *f, u8 **out, size_t *len)
{
	loff_t size = i_size_read(file_inode(f)), pos = 0;
	u8 *buf;

	if (size > GB_CMO_MAX_JOURNAL)
		return -EFBIG;
	buf = vmalloc(size ? size : 1);
	if (!buf)
		return -ENOMEM;
	while (pos < size) {
		ssize_t got = kernel_read(f, buf + pos, size - pos, &pos);

		if (got <= 0) {
			vfree(buf);
			return got < 0 ? (int)got : -EIO;
		}
	}
	*out = buf;
	*len = size;
	return 0;
}

int gb_cmo_attach_journal(const char *path, unsigned int *replayed)
{
	struct file *f = filp_open(path, O_RDWR | O_CREAT | O_LARGEFILE, 0600);
	size_t len;
	u8 *buf;
	int rc;

	*replayed = 0;
	if (IS_ERR(f))
		return PTR_ERR(f);
	rc = gb_cmo_read_file(f, &buf, &len);
	if (rc) {
		filp_close(f, NULL);
		return rc;
	}
	if (len == 0) {
		loff_t pos = 0;

		if (kernel_write(f, GB_CMO_MAGIC, GB_CMO_MAGIC_LEN, &pos) != GB_CMO_MAGIC_LEN)
			rc = -EIO;
	} else if (len < GB_CMO_MAGIC_LEN || memcmp(buf, GB_CMO_MAGIC, GB_CMO_MAGIC_LEN)) {
		rc = -EINVAL;
	} else {
		gb_cmo_replay_time = gb_cmo_filetime(inode_get_mtime(file_inode(f)));
		*replayed = gb_cmo_replay(buf, len, false, NULL);
		gb_cmo_replay_time = 0;
	}
	vfree(buf);
	if (rc) {
		filp_close(f, NULL);
		return rc;
	}
	gb_cmo_journal = f;
	return 0;
}

int gb_cmo_import_journal(const char *path, unsigned int *imported)
{
	struct file *f = filp_open(path, O_RDONLY | O_LARGEFILE, 0);
	u64 written;
	size_t len;
	u8 *buf;
	int rc;

	*imported = 0;
	if (IS_ERR(f))
		return PTR_ERR(f);
	written = gb_cmo_filetime(inode_get_mtime(file_inode(f)));
	rc = gb_cmo_read_file(f, &buf, &len);
	filp_close(f, NULL);
	if (rc)
		return rc;
	if (len >= GB_CMO_MAGIC_LEN && !memcmp(buf, GB_CMO_MAGIC, GB_CMO_MAGIC_LEN)) {
		gb_cmo_replay_time = written;
		*imported = gb_cmo_replay(buf, len, true, NULL);
		gb_cmo_replay_time = 0;
	} else
		rc = -EINVAL;
	vfree(buf);
	return rc;
}

/* ---- Logs of hives that are loaded later ---- */

/* Everything known about the log's keys goes into it. Deletions first: they would hide the rest. */
static void gb_cmo_fill_log(const struct gb_cmo_log *log)
{
	const struct gb_cmo_key *k;
	const struct gb_cmo_val *v;
	int bkt;

	hash_for_each(gb_cmo_keys, bkt, k, node)
		if (k->masked && !k->is_volatile &&
		    gb_cmo_is_below(k->path, k->chars, log->top, log->chars))
			gb_cmo_append(k->path, k->chars, NULL, 0, GB_CMO_KEY_DELETE, NULL, 0);
	hash_for_each(gb_cmo_keys, bkt, k, node) {
		if (k->is_volatile || !gb_cmo_is_below(k->path, k->chars, log->top, log->chars))
			continue;
		if (k->created)
			gb_cmo_append(k->path, k->chars, NULL, 0,
				      k->is_link ? GB_CMO_KEY_CREATE_LINK : GB_CMO_KEY_CREATE,
				      k->klass, k->class_len);
		if (k->sd)
			gb_cmo_append(k->path, k->chars, NULL, 0, GB_CMO_KEY_SECURITY, k->sd, k->sd_len);
		list_for_each_entry(v, &k->values, link)
			gb_cmo_append(k->path, k->chars, v->name, v->name_chars,
				      v->deleted ? GB_CMO_TOMBSTONE : v->type, v->data, v->len);
	}
}

int gb_cmo_attach_log(const WCHAR *top, size_t chars, struct file *file, unsigned int *replayed)
{
	struct gb_cmo_log *log = kzalloc(struct_size(log, top, chars), GFP_KERNEL);
	size_t len;
	u8 *buf;
	int rc;

	*replayed = 0;
	if (!log)
		return -ENOMEM;
	rc = gb_cmo_read_file(file, &buf, &len);
	if (rc) {
		kfree(log);
		return rc;
	}
	log->file = file;
	log->chars = chars;
	memcpy(log->top, top, chars * sizeof(WCHAR));
	if (len > GB_CMO_MAGIC_LEN && !memcmp(buf, GB_CMO_MAGIC, GB_CMO_MAGIC_LEN)) {
		gb_cmo_forget(top, chars);
		gb_cmo_replay_time = gb_cmo_filetime(inode_get_mtime(file_inode(file)));
		*replayed = gb_cmo_replay(buf, len, false, log);
		gb_cmo_replay_time = 0;
		list_add(&log->link, &gb_cmo_logs);
	} else if (len > GB_CMO_MAGIC_LEN) {
		rc = -EINVAL;
	} else {
		loff_t pos = 0;

		/* New, or the machine stopped before anything was in it */
		if (kernel_write(file, GB_CMO_MAGIC, GB_CMO_MAGIC_LEN, &pos) == GB_CMO_MAGIC_LEN) {
			list_add(&log->link, &gb_cmo_logs);
			gb_cmo_fill_log(log);
		} else {
			rc = -EIO;
		}
	}
	vfree(buf);
	if (rc)
		kfree(log);
	return rc;
}

static void gb_cmo_free_log(struct gb_cmo_log *log)
{
	list_del(&log->link);
	filp_close(log->file, NULL);
	kfree(log);
}

void gb_cmo_detach_log(const WCHAR *top, size_t chars)
{
	struct gb_cmo_log *log = gb_cmo_log_of(top, chars);

	if (log && log->chars == chars)
		gb_cmo_free_log(log);
}

void gb_cmo_flush(const WCHAR *path, size_t chars)
{
	const struct gb_cmo_log *log = gb_cmo_log_of(path, chars);
	struct file *file = log ? log->file : gb_cmo_journal;

	if (file)
		vfs_fsync(file, 0);
}

/* ---- Init ---- */

bool gb_cmo_changed_below(const WCHAR *p, size_t n)
{
	struct gb_cmo_key *k;
	int bkt;

	hash_for_each(gb_cmo_keys, bkt, k, node)
		if ((k->created || k->masked || k->value_entries || k->sd) &&
		    gb_cmo_is_below(k->path, k->chars, p, n))
			return true;
	return false;
}

void gb_cmo_forget(const WCHAR *p, size_t n)
{
	struct gb_cmo_key *k;
	struct hlist_node *tmp;
	int bkt;

	/* First out of the lists of their parents, which may go in the same pass */
	hash_for_each(gb_cmo_keys, bkt, k, node)
		if (gb_cmo_is_below(k->path, k->chars, p, n))
			gb_cmo_unindex(k);
	hash_for_each_safe(gb_cmo_keys, bkt, tmp, k, node) {
		struct gb_cmo_val *v, *vt;

		if (!gb_cmo_is_below(k->path, k->chars, p, n))
			continue;
		list_for_each_entry_safe(v, vt, &k->values, link)
			gb_cmo_free_value(v);
		hash_del(&k->node);
		kfree(k->sd);
		kfree(k->klass);
		kfree(k->path);
		kfree(k);
	}
}

int gb_cmo_init(void)
{
	return 0;
}

void gb_cmo_exit(void)
{
	struct gb_cmo_key *k;
	struct hlist_node *tmp;
	int bkt;

	while (!list_empty(&gb_cmo_logs))
		gb_cmo_free_log(list_first_entry(&gb_cmo_logs, struct gb_cmo_log, link));
	if (gb_cmo_journal) {
		filp_close(gb_cmo_journal, NULL);
		gb_cmo_journal = NULL;
	}
	hash_for_each_safe(gb_cmo_keys, bkt, tmp, k, node) {
		struct gb_cmo_val *v, *vt;
		struct gb_cmo_child *c, *ct;

		list_for_each_entry_safe(v, vt, &k->values, link)
			gb_cmo_free_value(v);
		list_for_each_entry_safe(c, ct, &k->children, link)
			kfree(c);
		hash_del(&k->node);
		kfree(k->sd);
		kfree(k->klass);
		kfree(k->path);
		kfree(k);
	}
	gb_cmo_any_mask = false;
}
