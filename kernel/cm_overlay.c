// SPDX-License-Identifier: GPL-2.0-only
/*
 * Registry changes on top of the loaded hives (see cm_overlay.h).
 *
 * What is changed is written to a journal (cm_journal.h) that is read again at the next start. Special types of records: a
 * deleted value, a created key (data: its class, UTF-16LE), a deleted key and a key's security (data: the self-relative
 * descriptor). Later records win. The changes of a transaction are one group: after a crash all of them count, or none.
 *
 * A hive that is loaded later (NtLoadKey) has a log of its own in the same
 * format, next to its file, as Windows has. Its key names start at the hive's
 * root, because the hive may be loaded somewhere else the next time.
 *
 * Most of a journal is void after a while. When it is read, and what it says in the end fits into half of it, it is written
 * anew: the new file has only the state.
 *
 * A transaction has a layer of its own above the registry's changes. It holds
 * the keys the transaction changed, each with its whole state (`own`), and
 * entries which only list new subkeys. Whoever is in the transaction finds a
 * key there first. The layer also keeps the changes in their order; the commit
 * repeats them below.
 */
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/string.h>
#include <linux/hash.h>
#include <linux/jhash.h>
#include <linux/fs.h>
#include <linux/list.h>
#include <linux/nls.h>
#include <linux/timekeeping.h>

#include "cm_hive.h"
#include "cm_journal.h"
#include "cm_overlay.h"
#include "nt_file.h"

#define GB_CMO_TOMBSTONE       0xFFFFFFFFU
#define GB_CMO_KEY_CREATE      0xFFFFFFFEU
#define GB_CMO_KEY_DELETE      0xFFFFFFFDU
#define GB_CMO_KEY_CREATE_LINK 0xFFFFFFFCU
#define GB_CMO_KEY_SECURITY    0xFFFFFFFBU
#define GB_CMO_HASH_BITS      14
#define GB_CMO_TX_HASH_BITS   6
#define GB_CMO_GROUP_FIRST    4096U /* bytes the buffer for a group starts with */
#define GB_CMO_MAX_PATH       512
#define GB_CMO_MAX_NAME       16383
#define GB_CMO_MAX_DATA       (16U * 1024U * 1024U)
#define GB_CMO_TIDY_FROM      (4LL * 1024 * 1024) /* bytes: a smaller journal stays as it is */
#define GB_CMO_TIDY_SHARE     2                   /* one that is more than twice as big as its state is written anew */
#define GB_CMO_NEW_SUFFIX     ".new"
#define GB_CMO_FILE_MODE      0600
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
	bool              own;         /* in a transaction: this is the key's state, not the one below */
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

/* A change of a transaction, kept for the commit */
struct gb_cmo_change {
	struct list_head link;
	u32              type;        /* as in the journal */
	bool             is_volatile;
	bool             is_new;
	size_t           chars;
	size_t           name_chars;
	u32              len;
	WCHAR           *path;
	WCHAR           *name;
	u8              *data;
	u8               buf[];
};

struct gb_cmo_layer {
	struct hlist_head *keys;
	unsigned int       bits;
	bool               any_mask;
	/* Only of transactions: */
	struct list_head   link;      /* in gb_cmo_layers while the transaction is open */
	struct list_head   changes;
	gb_cmo_broken_fn   broken;
	void              *owner;
};

static struct hlist_head gb_cmo_base_keys[1U << GB_CMO_HASH_BITS];
/* What everybody sees */
static struct gb_cmo_layer gb_cmo_base = { .keys = gb_cmo_base_keys, .bits = GB_CMO_HASH_BITS };
static LIST_HEAD(gb_cmo_layers);

#define gb_cmo_for_each_key(l, bkt, k) \
	for ((bkt) = 0; (bkt) < 1U << (l)->bits; (bkt)++) \
		hlist_for_each_entry(k, &(l)->keys[bkt], node)
#define gb_cmo_for_each_key_safe(l, bkt, tmp, k) \
	for ((bkt) = 0; (bkt) < 1U << (l)->bits; (bkt)++) \
		hlist_for_each_entry_safe(k, tmp, &(l)->keys[bkt], node)

static struct file *gb_cmo_journal;
static gb_cmo_in_hive_fn gb_cmo_in_hive;

/* The records of a commit, until all are there: the buffer starts with the group's header */
static struct {
	bool         active;
	struct file *file;
	u8          *buf;
	size_t       len;
	size_t       cap;
} gb_cmo_group;

struct gb_cmo_log {
	struct list_head link;
	struct file     *file;
	size_t           chars;
	WCHAR            top[]; /* where its hive is loaded */
};
static LIST_HEAD(gb_cmo_logs);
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

/* A key is opened in several steps, and each looks for the whole path: this has to be quick. */
#define GB_CMO_HASH_FACTOR 0x01000193U

static u32 gb_cmo_hash(const WCHAR *p, size_t n, u32 h)
{
	size_t i;

	for (i = 0; i < n; i++)
		h = (h ^ gb_cmo_up(p[i])) * GB_CMO_HASH_FACTOR;
	return h;
}

static struct hlist_head *gb_cmo_bucket(const struct gb_cmo_layer *l, u32 hash)
{
	return &l->keys[hash_32(hash, l->bits)];
}

/* The layer's entry of a key, whatever it says */
static struct gb_cmo_key *gb_cmo_entry(const struct gb_cmo_layer *l, const WCHAR *p, size_t n)
{
	struct gb_cmo_key *k;

	hlist_for_each_entry(k, gb_cmo_bucket(l, gb_cmo_hash(p, n, 0)), node)
		if (gb_cmo_eq(k->path, k->chars, p, n))
			return k;
	return NULL;
}

/* As above, for a subkey */
static struct gb_cmo_key *gb_cmo_child_entry(const struct gb_cmo_layer *l, const WCHAR *p, size_t n,
					     const struct gb_cmo_child *c)
{
	static const WCHAR separator = '\\';
	u32 hash = gb_cmo_hash(c->name, c->chars, gb_cmo_hash(&separator, 1, gb_cmo_hash(p, n, 0)));
	struct gb_cmo_key *k;

	hlist_for_each_entry(k, gb_cmo_bucket(l, hash), node)
		if (k->chars == n + 1 + c->chars && k->path[n] == separator &&
		    gb_cmo_eq(k->path, n, p, n) &&
		    gb_cmo_eq(k->path + n + 1, c->chars, c->name, c->chars))
			return k;
	return NULL;
}

/* The entry with the state of the key as `l` sees it (NULL: everybody) */
static struct gb_cmo_key *gb_cmo_find(const struct gb_cmo_layer *l, const WCHAR *p, size_t n)
{
	struct gb_cmo_key *k = l ? gb_cmo_entry(l, p, n) : NULL;

	return k && k->own ? k : gb_cmo_entry(&gb_cmo_base, p, n);
}

/* A transaction's entry says that it deleted the key */
static bool gb_cmo_is_gone(const struct gb_cmo_key *k)
{
	return k && k->own && k->masked && !k->created;
}

static struct gb_cmo_key *gb_cmo_get_entry(struct gb_cmo_layer *l, const WCHAR *p, size_t n)
{
	struct gb_cmo_key *k = gb_cmo_entry(l, p, n);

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
	hlist_add_head(&k->node, gb_cmo_bucket(l, gb_cmo_hash(p, n, 0)));
	return k;
}

static size_t gb_cmo_parent_len(const WCHAR *p, size_t n)
{
	while (n > 0 && p[n - 1] != '\\')
		n--;
	return n ? n - 1 : 0;
}

/* A subkey was created or deleted: the parent's LastWriteTime moves, as in NT */
static void gb_cmo_touch_parent(struct gb_cmo_layer *l, const WCHAR *p, size_t n, u64 now)
{
	size_t pn = gb_cmo_parent_len(p, n);
	struct gb_cmo_key *parent = pn ? gb_cmo_get_entry(l, p, pn) : NULL;

	if (parent)
		parent->last_write = now;
}

/* Lists the key under each ancestor so enumeration finds it. */
static int gb_cmo_index_ancestors(struct gb_cmo_layer *l, struct gb_cmo_key *cur)
{
	while (cur && !cur->parent_entry) {
		size_t n = cur->chars;
		size_t pn = gb_cmo_parent_len(cur->path, n);
		struct gb_cmo_key *parent;
		struct gb_cmo_child *c, *before;

		if (!pn)
			break;
		parent = gb_cmo_get_entry(l, cur->path, pn);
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

/* Forgets what the entry says about the key, except that its hive's copy is hidden. */
static void gb_cmo_clear_state(struct gb_cmo_key *k)
{
	struct gb_cmo_val *v, *tmp;

	list_for_each_entry_safe(v, tmp, &k->values, link)
		gb_cmo_free_value(v);
	k->live_values = 0;
	k->value_entries = 0;
	k->created = false;
	k->is_volatile = false;
	k->is_link = false;
	kfree(k->klass);
	k->klass = NULL;
	k->class_len = 0;
	kfree(k->sd);
	k->sd = NULL;
	k->sd_len = 0;
}

static void gb_cmo_free_key(struct gb_cmo_key *k)
{
	struct gb_cmo_child *c, *tmp;

	gb_cmo_clear_state(k);
	list_for_each_entry_safe(c, tmp, &k->children, link)
		kfree(c);
	hlist_del(&k->node);
	kfree(k->path);
	kfree(k);
}

/* A new value counts as deleted until it gets its data. */
static struct gb_cmo_val *gb_cmo_add_value(struct gb_cmo_key *k, const WCHAR *name, size_t nn)
{
	struct gb_cmo_val *v = kzalloc(sizeof(*v), GFP_KERNEL);

	if (v)
		v->name = kmalloc_array(nn + 1, sizeof(WCHAR), GFP_KERNEL);
	if (!v || !v->name) {
		kfree(v);
		return NULL;
	}
	memcpy(v->name, name, nn * sizeof(WCHAR));
	v->name[nn] = 0;
	v->name_chars = (u16)nn;
	v->deleted = true;
	list_add_tail(&v->link, &k->values);
	k->value_entries++;
	return v;
}

static bool gb_cmo_copy_state(struct gb_cmo_key *to, const struct gb_cmo_key *from)
{
	const struct gb_cmo_val *v;

	to->created = from->created;
	to->masked = from->masked;
	to->is_volatile = from->is_volatile;
	to->is_link = from->is_link;
	if (from->klass) {
		to->klass = kmemdup(from->klass, from->class_len, GFP_KERNEL);
		to->class_len = from->class_len;
		if (!to->klass)
			return false;
	}
	if (from->sd) {
		to->sd = kmemdup(from->sd, from->sd_len, GFP_KERNEL);
		to->sd_len = from->sd_len;
		if (!to->sd)
			return false;
	}
	list_for_each_entry(v, &from->values, link) {
		struct gb_cmo_val *copy = gb_cmo_add_value(to, v->name, v->name_chars);

		if (copy && v->len)
			copy->data = kvmalloc(v->len, GFP_KERNEL);
		if (!copy || (v->len && !copy->data))
			return false;
		if (v->len)
			memcpy(copy->data, v->data, v->len);
		copy->len = v->len;
		copy->type = v->type;
		copy->deleted = v->deleted;
		to->live_values += !v->deleted;
	}
	return true;
}

/* The entry in which `l` changes the key itself */
static struct gb_cmo_key *gb_cmo_get(struct gb_cmo_layer *l, const WCHAR *p, size_t n)
{
	struct gb_cmo_key *k = gb_cmo_get_entry(l, p, n);
	const struct gb_cmo_key *below;

	if (l == &gb_cmo_base || !k || k->own)
		return k;
	below = gb_cmo_entry(&gb_cmo_base, p, n);
	if (below && !gb_cmo_copy_state(k, below)) {
		gb_cmo_clear_state(k);
		k->masked = false;
		return NULL;
	}
	k->own = true;
	return k;
}

/* ---- Journal ---- */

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

static void gb_cmo_write_log(struct file *file, const u8 *data, size_t len)
{
	loff_t pos = i_size_read(file_inode(file));

	if (kernel_write(file, data, len, &pos) != (ssize_t)len)
		pr_warn_ratelimited("glassbone: registry journal write failed\n");
}

/* Writes the group that was collected as one record. */
static void gb_cmo_end_group(void)
{
	const size_t len = gb_cmo_group.len;

	if (len > GB_CMJ_HEADER) {
		const u32 hdr[4] = { 0, 0, GB_CMJ_GROUP, (u32)(len - GB_CMJ_HEADER) };

		memcpy(gb_cmo_group.buf, hdr, sizeof(hdr));
		gb_cmo_write_log(gb_cmo_group.file, gb_cmo_group.buf, len);
	}
	gb_cmo_group.len = GB_CMJ_HEADER;
}

/* Room for `more` bytes in the group of `file`; a commit in several files writes one group into each. */
static u8 *gb_cmo_group_room(struct file *file, size_t more)
{
	size_t cap = gb_cmo_group.cap;
	u8 *buf;

	if (gb_cmo_group.file != file || gb_cmo_group.len + more > U32_MAX) {
		gb_cmo_end_group();
		gb_cmo_group.file = file;
	}
	while (cap < gb_cmo_group.len + more)
		cap = cap ? cap * 2 : GB_CMO_GROUP_FIRST;
	if (cap != gb_cmo_group.cap) {
		buf = kvmalloc(cap, GFP_KERNEL);
		if (!buf)
			return NULL;
		if (gb_cmo_group.buf)
			memcpy(buf, gb_cmo_group.buf, gb_cmo_group.len);
		kvfree(gb_cmo_group.buf);
		gb_cmo_group.buf = buf;
		gb_cmo_group.cap = cap;
	}
	buf = gb_cmo_group.buf + gb_cmo_group.len;
	gb_cmo_group.len += more;
	return buf;
}

static void gb_cmo_append(const WCHAR *key, size_t kn, const WCHAR *val, size_t vn, u32 type,
			  const u8 *data, u32 dlen)
{
	const struct gb_cmo_log *log = gb_cmo_log_of(key, kn);
	struct file *file = log ? log->file : gb_cmo_journal;
	struct gb_cmj_names names;
	size_t total;
	u8 *rec;

	/* The changes of an app hive go into its own file. */
	if (!file || gb_cmo_is_below(key, kn, gb_cmo_app_hives, ARRAY_SIZE(gb_cmo_app_hives) - 1))
		return;
	if (log) {
		key += log->chars;
		kn -= log->chars;
	}
	if (gb_cmj_take_names(&names, key, kn, val, vn))
		return;
	total = gb_cmj_length(&names, dlen);
	rec = gb_cmo_group.active ? gb_cmo_group_room(file, total) : kvmalloc(total, GFP_KERNEL);
	if (rec)
		gb_cmj_fill(rec, &names, type, data, dlen);
	else
		pr_warn_ratelimited("glassbone: a registry change is not in the journal\n");
	if (rec && !gb_cmo_group.active) {
		gb_cmo_write_log(file, rec, total);
		kvfree(rec);
	}
	gb_cmj_free_names(&names);
}

/* ---- Changes (no journaling) ---- */

static NTSTATUS gb_cmo_do_create(struct gb_cmo_layer *l, const WCHAR *p, size_t n, const u8 *cls,
				 u16 cls_len, bool is_volatile, bool is_link)
{
	struct gb_cmo_key *k = gb_cmo_get(l, p, n);

	if (!k || gb_cmo_index_ancestors(l, k))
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
	gb_cmo_touch_parent(l, p, n, k->last_write); /* both have the same time */
	return STATUS_SUCCESS;
}

/* `is_new`: the key gets its first security while it is created, which is no change of it. */
static NTSTATUS gb_cmo_do_security(struct gb_cmo_layer *l, const WCHAR *p, size_t n, const u8 *sd,
				   u32 len, bool is_new)
{
	struct gb_cmo_key *k = gb_cmo_get(l, p, n);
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

static NTSTATUS gb_cmo_do_delete_key(struct gb_cmo_layer *l, const WCHAR *p, size_t n)
{
	struct gb_cmo_key *k = gb_cmo_get(l, p, n);

	if (!k)
		return STATUS_INSUFFICIENT_RESOURCES;
	gb_cmo_clear_state(k);
	if (!k->masked) {
		size_t pn = gb_cmo_parent_len(p, n);
		struct gb_cmo_key *parent = pn ? gb_cmo_get_entry(l, p, pn) : NULL;

		if (parent)
			parent->masked_children++;
	}
	k->masked = true;
	l->any_mask = true;
	k->last_write = 0;
	gb_cmo_unindex(k);
	gb_cmo_touch_parent(l, p, n, gb_cmo_now());
	return STATUS_SUCCESS;
}

static NTSTATUS gb_cmo_do_set(struct gb_cmo_layer *l, const WCHAR *p, size_t n, const WCHAR *name,
			      size_t nn, u32 type, const u8 *data, u32 len, bool deleted)
{
	struct gb_cmo_key *k = gb_cmo_get(l, p, n);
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
	if (!v)
		v = gb_cmo_add_value(k, name, nn);
	if (!v) {
		kvfree(copy);
		return STATUS_INSUFFICIENT_RESOURCES;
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
	if (!deleted && gb_cmo_index_ancestors(l, k))
		return STATUS_INSUFFICIENT_RESOURCES;
	return STATUS_SUCCESS;
}

/* ---- Queries ---- */

static bool gb_cmo_no_mask(const struct gb_cmo_layer *l)
{
	return !gb_cmo_base.any_mask && !(l && l->any_mask);
}

bool gb_cmo_key_masked(const struct gb_cmo_layer *l, const WCHAR *p, size_t n)
{
	struct gb_cmo_key *k;

	if (gb_cmo_no_mask(l))
		return false;
	while (n > 0) {
		k = gb_cmo_find(l, p, n);
		if (k && k->masked)
			return true;
		n = gb_cmo_parent_len(p, n);
	}
	return false;
}

bool gb_cmo_key_masked_self(const struct gb_cmo_layer *l, const WCHAR *p, size_t n)
{
	struct gb_cmo_key *k;

	if (gb_cmo_no_mask(l))
		return false;
	k = gb_cmo_find(l, p, n);
	return k && k->masked;
}

bool gb_cmo_children_masked(const struct gb_cmo_layer *l, const WCHAR *p, size_t n)
{
	const struct gb_cmo_key *k;

	if (gb_cmo_no_mask(l))
		return false;
	k = l ? gb_cmo_entry(l, p, n) : NULL;
	if (k && k->masked_children)
		return true;
	k = gb_cmo_entry(&gb_cmo_base, p, n);
	return k && k->masked_children;
}

u32 gb_cmo_value_entries(const struct gb_cmo_layer *l, const WCHAR *p, size_t n)
{
	struct gb_cmo_key *k = gb_cmo_find(l, p, n);

	return k ? k->value_entries : 0;
}

bool gb_cmo_key_created(const struct gb_cmo_layer *l, const WCHAR *p, size_t n)
{
	const struct gb_cmo_key *k = gb_cmo_find(l, p, n);
	const struct gb_cmo_child *c;

	if (k && (k->created || k->live_values || (!l && k->child_count)))
		return true;
	if (!l)
		return false;
	k = gb_cmo_entry(l, p, n);
	if (k && k->child_count)
		return true;
	k = gb_cmo_entry(&gb_cmo_base, p, n);
	if (k)
		list_for_each_entry(c, &k->children, link)
			if (!gb_cmo_is_gone(gb_cmo_child_entry(l, p, n, c)))
				return true;
	return false;
}

bool gb_cmo_key_volatile(const struct gb_cmo_layer *l, const WCHAR *p, size_t n)
{
	struct gb_cmo_key *k = gb_cmo_find(l, p, n);

	return k && k->created && k->is_volatile;
}

bool gb_cmo_key_is_link(const struct gb_cmo_layer *l, const WCHAR *p, size_t n)
{
	struct gb_cmo_key *k = gb_cmo_find(l, p, n);

	return k && k->created && k->is_link;
}

u64 gb_cmo_key_time(const struct gb_cmo_layer *l, const WCHAR *p, size_t n)
{
	const struct gb_cmo_key *k = gb_cmo_entry(&gb_cmo_base, p, n);

	if (k || !l)
		return k ? k->last_write : 0;
	/* Changes of a transaction get the time of its commit; only its new keys have one before. */
	k = gb_cmo_entry(l, p, n);
	return k && k->created ? k->last_write : 0;
}

const u8 *gb_cmo_key_class(const struct gb_cmo_layer *l, const WCHAR *p, size_t n, u16 *len)
{
	struct gb_cmo_key *k = gb_cmo_find(l, p, n);

	if (!k || !k->created || !k->class_len)
		return NULL;
	*len = k->class_len;
	return k->klass;
}

bool gb_cmo_child_at(const struct gb_cmo_layer *l, const WCHAR *p, size_t n, u32 index, WCHAR *name,
		     size_t *name_chars)
{
	const struct gb_cmo_key *k = gb_cmo_entry(&gb_cmo_base, p, n);
	const bool changed = l && gb_cmo_entry(l, p, n);
	const struct gb_cmo_child *c;
	u32 i = 0;

	if (!k)
		return false;
	list_for_each_entry(c, &k->children, link) {
		if (changed && gb_cmo_is_gone(gb_cmo_child_entry(l, p, n, c)))
			continue;
		if (i++ == index) {
			memcpy(name, c->name, c->chars * sizeof(WCHAR));
			*name_chars = c->chars;
			return true;
		}
	}
	return false;
}

bool gb_cmo_new_child_at(const struct gb_cmo_layer *l, const WCHAR *p, size_t n, u32 index,
			 WCHAR *name, size_t *name_chars)
{
	const struct gb_cmo_key *k = l ? gb_cmo_entry(l, p, n) : NULL, *below;
	const struct gb_cmo_child *c;
	u32 i = 0;

	if (!k)
		return false;
	list_for_each_entry(c, &k->children, link) {
		below = gb_cmo_child_entry(&gb_cmo_base, p, n, c);
		if (below && below->parent_entry)
			continue;
		if (i++ == index) {
			memcpy(name, c->name, c->chars * sizeof(WCHAR));
			*name_chars = c->chars;
			return true;
		}
	}
	return false;
}

enum gb_cmo_lookup gb_cmo_get_value(const struct gb_cmo_layer *l, const WCHAR *p, size_t n,
				    const WCHAR *name, size_t nn, struct gb_cmo_value_ref *out)
{
	struct gb_cmo_key *k = gb_cmo_find(l, p, n);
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

bool gb_cmo_value_at(const struct gb_cmo_layer *l, const WCHAR *p, size_t n, u32 index,
		     struct gb_cmo_value_ref *out)
{
	struct gb_cmo_key *k = gb_cmo_find(l, p, n);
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

u32 gb_cmo_value_count(const struct gb_cmo_layer *l, const WCHAR *p, size_t n)
{
	struct gb_cmo_key *k = gb_cmo_find(l, p, n);

	return k ? k->live_values : 0;
}

/* ---- Changes (journaled unless volatile; kept for the commit in a transaction) ---- */

enum gb_cmo_touch {
	GB_CMO_TOUCH_CREATE,
	GB_CMO_TOUCH_CHANGE,
	GB_CMO_TOUCH_DELETE,
};

/*
 * Before a change of a key: what other transactions have to do with it. A change made in a
 * transaction is refused when another one is in the way. A change made outside takes place, and
 * ends the transactions which had changed the same key. Reading is never in anybody's way.
 */
static NTSTATUS gb_cmo_claim(const struct gb_cmo_layer *l, const WCHAR *p, size_t n,
			     enum gb_cmo_touch what)
{
	const size_t pn = gb_cmo_parent_len(p, n);
	struct gb_cmo_layer *o, *tmp;
	const struct gb_cmo_key *k;
	bool hit;

	/* A key which exists in a transaction only cannot be created a second time. */
	if (what == GB_CMO_TOUCH_CREATE)
		list_for_each_entry(o, &gb_cmo_layers, link) {
			k = o == l ? NULL : gb_cmo_entry(o, p, n);
			if (k && k->own && k->created)
				return STATUS_OBJECT_NAME_NOT_FOUND;
		}
	list_for_each_entry_safe(o, tmp, &gb_cmo_layers, link) {
		if (o == l)
			continue;
		if (what == GB_CMO_TOUCH_CREATE) {
			hit = pn && gb_cmo_is_gone(gb_cmo_entry(o, p, pn));
		} else {
			k = gb_cmo_entry(o, p, n);
			hit = k && (k->own || (what == GB_CMO_TOUCH_DELETE && k->child_count));
		}
		if (hit && l)
			return STATUS_TRANSACTIONAL_CONFLICT;
		if (hit)
			o->broken(o, o->owner);
	}
	return STATUS_SUCCESS;
}

NTSTATUS gb_cmo_touch_key(struct gb_cmo_layer *l, const WCHAR *p, size_t n)
{
	return gb_cmo_claim(l, p, n, GB_CMO_TOUCH_CHANGE);
}

static struct gb_cmo_change *gb_cmo_new_change(const WCHAR *p, size_t n, const WCHAR *name,
					       size_t nn, u32 type, const u8 *data, u32 len,
					       bool is_volatile, bool is_new)
{
	struct gb_cmo_change *c = kvzalloc(sizeof(*c) + (n + nn) * sizeof(WCHAR) + len, GFP_KERNEL);

	if (!c)
		return NULL;
	c->type = type;
	c->is_volatile = is_volatile;
	c->is_new = is_new;
	c->chars = n;
	c->name_chars = nn;
	c->len = len;
	c->path = (WCHAR *)c->buf;
	c->name = c->path + n;
	c->data = (u8 *)(c->name + nn);
	memcpy(c->path, p, n * sizeof(WCHAR));
	if (nn)
		memcpy(c->name, name, nn * sizeof(WCHAR));
	if (len)
		memcpy(c->data, data, len);
	return c;
}

static NTSTATUS gb_cmo_do(struct gb_cmo_layer *l, const WCHAR *p, size_t n, const WCHAR *name,
			  size_t nn, u32 type, const u8 *data, u32 len, bool is_volatile,
			  bool is_new)
{
	switch (type) {
	case GB_CMO_KEY_CREATE:
	case GB_CMO_KEY_CREATE_LINK:
		return gb_cmo_do_create(l, p, n, data, (u16)len, is_volatile,
					type == GB_CMO_KEY_CREATE_LINK);
	case GB_CMO_KEY_SECURITY:
		return gb_cmo_do_security(l, p, n, data, len, is_new);
	case GB_CMO_KEY_DELETE:
		return gb_cmo_do_delete_key(l, p, n);
	case GB_CMO_TOMBSTONE:
		return gb_cmo_do_set(l, p, n, name, nn, 0, NULL, 0, true);
	default:
		return gb_cmo_do_set(l, p, n, name, nn, type, data, len, false);
	}
}

/* The change is none: the journal says the same already. Many programs write what is there, some of them all the time. */
static bool gb_cmo_is_known(const WCHAR *p, size_t n, const WCHAR *name, size_t nn, u32 type, const u8 *data, u32 len)
{
	struct gb_cmo_key *k = gb_cmo_entry(&gb_cmo_base, p, n);
	const struct gb_cmo_val *v;

	if (!k || k->is_volatile || type == GB_CMO_KEY_CREATE || type == GB_CMO_KEY_CREATE_LINK || type == GB_CMO_KEY_DELETE)
		return false;
	if (type == GB_CMO_KEY_SECURITY)
		return k->sd && k->sd_len == len && !memcmp(k->sd, data, len);
	v = gb_cmo_find_value(k, name, nn);
	if (!v || v->deleted != (type == GB_CMO_TOMBSTONE))
		return false;
	return v->deleted || (v->type == type && v->len == len && (!len || !memcmp(v->data, data, len)));
}

/* Makes a change and keeps it: in the journal, or in the transaction for its commit. */
static NTSTATUS gb_cmo_make(struct gb_cmo_layer *l, const WCHAR *p, size_t n, const WCHAR *name,
			    size_t nn, u32 type, const u8 *data, u32 len, bool is_volatile,
			    bool is_new, enum gb_cmo_touch what)
{
	struct gb_cmo_change *c = NULL;
	NTSTATUS st = gb_cmo_claim(l, p, n, what);
	bool is_known;

	if (st)
		return st;
	is_known = !l && gb_cmo_is_known(p, n, name, nn, type, data, len);
	if (l) {
		c = gb_cmo_new_change(p, n, name, nn, type, data, len, is_volatile, is_new);
		if (!c)
			return STATUS_INSUFFICIENT_RESOURCES;
	}
	st = gb_cmo_do(l ? l : &gb_cmo_base, p, n, name, nn, type, data, len, is_volatile, is_new);
	if (st)
		kvfree(c);
	else if (l)
		list_add_tail(&c->link, &l->changes);
	else if (!is_volatile && !is_known)
		gb_cmo_append(p, n, name, nn, type, data, len);
	return st;
}

NTSTATUS gb_cmo_create_key(struct gb_cmo_layer *l, const WCHAR *p, size_t n, const u8 *cls,
			   u16 cls_len, bool is_volatile, bool is_link)
{
	return gb_cmo_make(l, p, n, NULL, 0, is_link ? GB_CMO_KEY_CREATE_LINK : GB_CMO_KEY_CREATE,
			   cls, cls_len, is_volatile, true, GB_CMO_TOUCH_CREATE);
}

NTSTATUS gb_cmo_set_security(struct gb_cmo_layer *l, const WCHAR *p, size_t n, const u8 *sd,
			     u32 len, bool is_volatile, bool is_new)
{
	return gb_cmo_make(l, p, n, NULL, 0, GB_CMO_KEY_SECURITY, sd, len, is_volatile, is_new,
			   GB_CMO_TOUCH_CHANGE);
}

const u8 *gb_cmo_key_security(const struct gb_cmo_layer *l, const WCHAR *p, size_t n, u32 *len)
{
	const struct gb_cmo_key *k = gb_cmo_find(l, p, n);

	if (!k || !k->sd)
		return NULL;
	*len = k->sd_len;
	return k->sd;
}

NTSTATUS gb_cmo_delete_key(struct gb_cmo_layer *l, const WCHAR *p, size_t n)
{
	return gb_cmo_make(l, p, n, NULL, 0, GB_CMO_KEY_DELETE, NULL, 0,
			   gb_cmo_key_volatile(l, p, n), false, GB_CMO_TOUCH_DELETE);
}

void gb_cmo_set_key_time(struct gb_cmo_layer *l, const WCHAR *p, size_t n, u64 time)
{
	struct gb_cmo_key *k = gb_cmo_entry(l ? l : &gb_cmo_base, p, n);

	if (k)
		k->last_write = time;
}

NTSTATUS gb_cmo_set_value(struct gb_cmo_layer *l, const WCHAR *p, size_t n, const WCHAR *name,
			  size_t nn, u32 type, const u8 *data, u32 len, bool is_volatile)
{
	/* The last types mean something else in the journal. */
	if (len > GB_CMO_MAX_DATA || nn > GB_CMO_MAX_NAME || type >= GB_CMJ_GROUP)
		return STATUS_INVALID_PARAMETER;
	return gb_cmo_make(l, p, n, name, nn, type, data, len, is_volatile, false,
			   GB_CMO_TOUCH_CHANGE);
}

NTSTATUS gb_cmo_delete_value(struct gb_cmo_layer *l, const WCHAR *p, size_t n, const WCHAR *name,
			     size_t nn, bool is_volatile)
{
	return gb_cmo_make(l, p, n, name, nn, GB_CMO_TOMBSTONE, NULL, 0, is_volatile, false,
			   GB_CMO_TOUCH_CHANGE);
}

/* ---- Transactions ---- */

struct gb_cmo_layer *gb_cmo_new_layer(void)
{
	struct gb_cmo_layer *l = kzalloc(sizeof(*l), GFP_KERNEL);

	if (!l)
		return NULL;
	l->keys = kcalloc(1U << GB_CMO_TX_HASH_BITS, sizeof(*l->keys), GFP_KERNEL);
	if (!l->keys) {
		kfree(l);
		return NULL;
	}
	l->bits = GB_CMO_TX_HASH_BITS;
	INIT_LIST_HEAD(&l->link);
	INIT_LIST_HEAD(&l->changes);
	return l;
}

void gb_cmo_open_layer(struct gb_cmo_layer *l, gb_cmo_broken_fn broken, void *owner)
{
	l->broken = broken;
	l->owner = owner;
	list_add_tail(&l->link, &gb_cmo_layers);
}

void gb_cmo_close_layer(struct gb_cmo_layer *l)
{
	list_del_init(&l->link);
}

void gb_cmo_begin_group(void)
{
	gb_cmo_group.active = true;
	gb_cmo_group.file = NULL;
	gb_cmo_group.len = GB_CMJ_HEADER;
}

void gb_cmo_commit_group(void)
{
	gb_cmo_end_group();
	gb_cmo_group.active = false;
	kvfree(gb_cmo_group.buf);
	gb_cmo_group.buf = NULL;
	gb_cmo_group.cap = 0;
}

void gb_cmo_commit_layer(struct gb_cmo_layer *l)
{
	const struct gb_cmo_change *c;
	NTSTATUS st = STATUS_SUCCESS;

	list_del_init(&l->link);
	gb_cmo_begin_group();
	list_for_each_entry(c, &l->changes, link) {
		const enum gb_cmo_touch what =
			c->type == GB_CMO_KEY_DELETE ? GB_CMO_TOUCH_DELETE : GB_CMO_TOUCH_CHANGE;
		const NTSTATUS one = gb_cmo_make(NULL, c->path, c->chars, c->name, c->name_chars,
						 c->type, c->data, c->len, c->is_volatile,
						 c->is_new, what);

		if (one)
			st = one;
	}
	gb_cmo_commit_group();
	if (st)
		pr_warn("glassbone: not all changes of a registry transaction are made (%08x)\n",
			(u32)st);
}

void gb_cmo_for_each_change(const struct gb_cmo_layer *l,
			    void (*fn)(const WCHAR *path, size_t chars, enum gb_cmo_kind kind))
{
	const struct gb_cmo_change *c;

	list_for_each_entry(c, &l->changes, link) {
		if (c->type == GB_CMO_KEY_CREATE || c->type == GB_CMO_KEY_CREATE_LINK ||
		    c->type == GB_CMO_KEY_DELETE)
			fn(c->path, c->chars, GB_CMO_KIND_KEY);
		else if (c->type != GB_CMO_KEY_SECURITY)
			fn(c->path, c->chars, GB_CMO_KIND_VALUE);
		else if (!c->is_new)
			fn(c->path, c->chars, GB_CMO_KIND_SECURITY);
	}
}

void gb_cmo_free_layer(struct gb_cmo_layer *l)
{
	struct gb_cmo_change *c, *ct;
	struct gb_cmo_key *k;
	struct hlist_node *tmp;
	unsigned int bkt;

	if (!l)
		return;
	list_for_each_entry_safe(c, ct, &l->changes, link)
		kvfree(c);
	gb_cmo_for_each_key_safe(l, bkt, tmp, k)
		gb_cmo_free_key(k);
	kfree(l->keys);
	kfree(l);
}

void gb_cmo_break_below(const WCHAR *p, size_t n)
{
	struct gb_cmo_layer *l, *next;
	const struct gb_cmo_key *k;
	unsigned int bkt;
	bool hit;

	list_for_each_entry_safe(l, next, &gb_cmo_layers, link) {
		hit = false;
		gb_cmo_for_each_key(l, bkt, k)
			hit |= k->own && gb_cmo_is_below(k->path, k->chars, p, n);
		if (hit)
			l->broken(l, l->owner);
	}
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

/*
 * Applies the records of `file`, counts them, and takes away what a crash left of one at the end. `log`: whose they are, or
 * NULL. `persist`: they are new to the journal.
 */
static int gb_cmo_replay(struct file *file, bool persist, const struct gb_cmo_log *log, unsigned int *applied)
{
	const size_t base = log ? log->chars : 0;
	WCHAR *key = kmalloc_array(GB_CMO_MAX_PATH, sizeof(WCHAR), GFP_KERNEL);
	WCHAR *val = kmalloc_array(GB_CMO_MAX_NAME + 1, sizeof(WCHAR), GFP_KERNEL);
	struct gb_cmj_reader reader = {};
	struct gb_cmj_record r;
	size_t kn, vn;
	int rc = key && val && base < GB_CMO_MAX_PATH ? gb_cmj_begin(&reader, file) : -ENOMEM;

	if (rc)
		goto out;
	gb_cmo_replay_time = gb_cmo_filetime(inode_get_mtime(file_inode(file)));
	if (base)
		memcpy(key, log->top, base * sizeof(WCHAR));
	while ((rc = gb_cmj_read(&reader, &r)) > 0) {
		if (gb_cmo_utf16(r.key, r.key_len, key + base, GB_CMO_MAX_PATH - 1 - base, &kn) ||
		    gb_cmo_utf16(r.name, r.name_len, val, GB_CMO_MAX_NAME, &vn))
			continue;
		kn += base;
		if (!log)
			gb_cmo_canonical(key, &kn);
		if (gb_cmo_do(&gb_cmo_base, key, kn, val, vn, r.type, r.data, r.data_len, false, false))
			pr_warn_ratelimited("glassbone: a change of the registry is lost\n");
		else if (persist)
			gb_cmo_append(key, kn, val, vn, r.type, r.data, r.data_len);
		(*applied)++;
	}
	gb_cmo_replay_time = 0;
	if (!rc && !persist && reader.next < reader.size && vfs_truncate(&file->f_path, reader.next))
		pr_warn("glassbone: cannot cut a registry journal\n");
out:
	gb_cmj_end(&reader);
	kfree(key);
	kfree(val);
	return rc;
}

/* ---- Writing the state ---- */

/* Whether the key's changes belong into the log, or into the journal without one */
static bool gb_cmo_belongs(const struct gb_cmo_key *k, const struct gb_cmo_log *log)
{
	return gb_cmo_log_of(k->path, k->chars) == log &&
	       !gb_cmo_is_below(k->path, k->chars, gb_cmo_app_hives, ARRAY_SIZE(gb_cmo_app_hives) - 1);
}

/* What is known about the keys of the log, or of the journal. Deletions first: they would hide the rest. */
static void gb_cmo_put_state(struct gb_cmj_writer *w, const struct gb_cmo_log *log)
{
	const size_t base = log ? log->chars : 0;
	const struct gb_cmo_key *k;
	const struct gb_cmo_val *v;
	unsigned int bkt;

	/* That a key is deleted only matters when a hive has it. */
	gb_cmo_for_each_key(&gb_cmo_base, bkt, k)
		if (k->masked && gb_cmo_belongs(k, log) && gb_cmo_in_hive(k->path, k->chars))
			gb_cmj_put(w, k->path + base, k->chars - base, NULL, 0, GB_CMO_KEY_DELETE, NULL, 0);
	gb_cmo_for_each_key(&gb_cmo_base, bkt, k) {
		if (k->is_volatile || !gb_cmo_belongs(k, log))
			continue;
		if (k->created)
			gb_cmj_put(w, k->path + base, k->chars - base, NULL, 0,
				   k->is_link ? GB_CMO_KEY_CREATE_LINK : GB_CMO_KEY_CREATE, k->klass, k->class_len);
		if (k->sd)
			gb_cmj_put(w, k->path + base, k->chars - base, NULL, 0, GB_CMO_KEY_SECURITY, k->sd, k->sd_len);
		/* The same goes for values that are deleted. */
		list_for_each_entry(v, &k->values, link)
			if (!v->deleted || !k->created)
				gb_cmj_put(w, k->path + base, k->chars - base, v->name, v->name_chars,
					   v->deleted ? GB_CMO_TOMBSTONE : v->type, v->data, v->len);
	}
}

static int gb_cmo_write_state(const char *path, const struct gb_cmo_log *log)
{
	struct file *file = filp_open(path, O_RDWR | O_CREAT | O_TRUNC | O_LARGEFILE, GB_CMO_FILE_MODE);
	struct gb_cmj_writer w;
	int rc;

	if (IS_ERR(file))
		return PTR_ERR(file);
	gb_cmj_start(&w, file);
	gb_cmo_put_state(&w, log);
	rc = gb_cmj_finish(&w);
	filp_close(file, NULL);
	return rc;
}

/*
 * Writes the journal at `path` anew when most of it is void. If the machine stops meanwhile, the old one or the new one is
 * there. Returns the file, open; the caller's is closed when it is another one.
 */
static struct file *gb_cmo_tidy(struct file *file, const char *path, const struct gb_cmo_log *log)
{
	const loff_t before = i_size_read(file_inode(file));
	struct gb_cmj_writer count;
	char *next;
	int rc;

	if (before < GB_CMO_TIDY_FROM)
		return file;
	gb_cmj_start(&count, NULL);
	gb_cmo_put_state(&count, log);
	rc = gb_cmj_finish(&count);
	if (!rc && count.size > before / GB_CMO_TIDY_SHARE)
		return file;
	next = kasprintf(GFP_KERNEL, "%s" GB_CMO_NEW_SUFFIX, path);
	if (!rc)
		rc = next ? gb_cmo_write_state(next, log) : -ENOMEM;
	if (!rc) {
		filp_close(file, NULL);
		rc = gb_cmj_replace(next, path);
		file = filp_open(path, O_RDWR | O_LARGEFILE, 0);
	}
	if (rc) {
		pr_warn("glassbone: cannot write a registry journal anew (%d)\n", rc);
		if (next)
			gb_file_unlink(next);
	} else
		pr_info("glassbone: a registry journal has %lld KB instead of %lld\n", count.size >> 10, before >> 10);
	kfree(next);
	return file;
}

/* Opens the file and applies it. An empty one begins with the state, if there is any. */
static struct file *gb_cmo_open_journal(const char *path, const struct gb_cmo_log *log, unsigned int *replayed)
{
	struct file *file = filp_open(path, O_RDWR | O_CREAT | O_LARGEFILE, GB_CMO_FILE_MODE);
	struct gb_cmj_writer w;
	int rc;

	if (IS_ERR(file))
		return file;
	/* What the log says counts, not what the journal knew about these keys before there was a log. */
	if (log && !gb_cmj_is_empty(file))
		gb_cmo_forget(log->top, log->chars);
	rc = gb_cmo_replay(file, false, log, replayed);
	if (rc == -ENODATA) {
		rc = vfs_truncate(&file->f_path, 0);
		gb_cmj_start(&w, file);
		gb_cmo_put_state(&w, log);
		rc = gb_cmj_finish(&w) ?: rc;
	} else if (!rc) {
		return gb_cmo_tidy(file, path, log);
	}
	if (rc) {
		filp_close(file, NULL);
		return ERR_PTR(rc);
	}
	return file;
}

int gb_cmo_attach_journal(const char *path, unsigned int *replayed)
{
	struct file *file;

	*replayed = 0;
	file = gb_cmo_open_journal(path, NULL, replayed);
	if (IS_ERR(file))
		return PTR_ERR(file);
	gb_cmo_journal = file;
	return 0;
}

int gb_cmo_import_journal(const char *path, unsigned int *imported)
{
	struct file *file = filp_open(path, O_RDONLY | O_LARGEFILE, 0);
	int rc;

	*imported = 0;
	if (IS_ERR(file))
		return PTR_ERR(file);
	rc = gb_cmo_replay(file, true, NULL, imported);
	filp_close(file, NULL);
	return rc;
}

/* ---- Logs of hives that are loaded later ---- */

int gb_cmo_attach_log(const WCHAR *top, size_t chars, const char *path, unsigned int *replayed)
{
	struct gb_cmo_log *log = kzalloc(struct_size(log, top, chars), GFP_KERNEL);
	struct file *file;

	*replayed = 0;
	if (!log)
		return -ENOMEM;
	log->chars = chars;
	memcpy(log->top, top, chars * sizeof(WCHAR));
	list_add(&log->link, &gb_cmo_logs);
	file = gb_cmo_open_journal(path, log, replayed);
	if (IS_ERR(file)) {
		list_del(&log->link);
		kfree(log);
		return PTR_ERR(file);
	}
	log->file = file;
	return 0;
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
	unsigned int bkt;

	gb_cmo_for_each_key(&gb_cmo_base, bkt, k)
		if ((k->created || k->masked || k->value_entries || k->sd) &&
		    gb_cmo_is_below(k->path, k->chars, p, n))
			return true;
	return false;
}

void gb_cmo_forget(const WCHAR *p, size_t n)
{
	struct gb_cmo_key *k;
	struct hlist_node *tmp;
	unsigned int bkt;

	/* First out of the lists of their parents, which may go in the same pass */
	gb_cmo_for_each_key(&gb_cmo_base, bkt, k)
		if (gb_cmo_is_below(k->path, k->chars, p, n))
			gb_cmo_unindex(k);
	gb_cmo_for_each_key_safe(&gb_cmo_base, bkt, tmp, k)
		if (gb_cmo_is_below(k->path, k->chars, p, n))
			gb_cmo_free_key(k);
}

void gb_cmo_init(gb_cmo_in_hive_fn in_hive)
{
	gb_cmo_in_hive = in_hive;
}

void gb_cmo_exit(void)
{
	struct gb_cmo_key *k;
	struct hlist_node *tmp;
	unsigned int bkt;

	while (!list_empty(&gb_cmo_logs))
		gb_cmo_free_log(list_first_entry(&gb_cmo_logs, struct gb_cmo_log, link));
	if (gb_cmo_journal) {
		filp_close(gb_cmo_journal, NULL);
		gb_cmo_journal = NULL;
	}
	gb_cmo_for_each_key_safe(&gb_cmo_base, bkt, tmp, k)
		gb_cmo_free_key(k);
	gb_cmo_base.any_mask = false;
}
