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
#include <linux/bitops.h>
#include <linux/kernel.h>
#include <linux/rbtree.h>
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
#include "nt_nls.h"

#define GB_CMO_TOMBSTONE       0xFFFFFFFFU
#define GB_CMO_KEY_CREATE      0xFFFFFFFEU
#define GB_CMO_KEY_DELETE      0xFFFFFFFDU
#define GB_CMO_KEY_CREATE_LINK 0xFFFFFFFCU
#define GB_CMO_KEY_SECURITY    0xFFFFFFFBU
#define GB_CMO_TIME            0xFFFFFFF9U /* when the changes behind it were made (data: FILETIME) */
#define GB_CMO_FIRST_SPECIAL   GB_CMO_TIME
#define GB_CMO_TIME_STEP       10000000ULL /* one second: how exact these times are */
#define GB_CMO_HASH_BITS      17
#define GB_CMO_CHILDREN_FIRST 4U
#define GB_CMO_TX_HASH_BITS   6
#define GB_CMO_GROUP_FIRST    4096U /* bytes the buffer for a group starts with */
#define GB_CMO_GROUP_MOST     (1024U * 1024U * 1024U)
#define GB_CMO_MAX_PATH       GB_CMO_PATH_CHARS
#define GB_CMO_MAX_NAME       16383
#define GB_CMO_MAX_DATA       (16U * 1024U * 1024U)
#define GB_CMO_NT_EPOCH_100NS 116444736000000000ULL /* 1601 to 1970 in FILETIME units */
#define GB_CMO_NS_PER_100NS   100U

struct gb_cmo_val {
	struct list_head link;
	struct rb_node   by_name;   /* in the key's names: by the hash, then the name */
	WCHAR           *name;
	u16              name_chars;
	bool             deleted;
	bool             is_new;    /* made after one of this name was deleted: not where the hive has that */
	u32              number;    /* below the key's value_entries */
	u32              hash;      /* of the name */
	u32              type;
	u32              len;
	u8              *data;
};

/* A key in the list of its parent, sorted by name */
struct gb_cmo_child {
	struct gb_cmo_key *key;
	u16                chars;
	WCHAR              name[];
};

struct gb_cmo_key {
	struct hlist_node node;
	WCHAR            *path;
	u32               hash;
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
	struct rb_root    names;
	struct gb_cmo_order *order;    /* these and the hive's values as one list; made when somebody asks */
	struct gb_cmo_child **children; /* keys created below this one, and those with changed ones below */
	u32               child_count, child_room;
	u32               walk;        /* while the state is written: the child to go to next */
	struct gb_cmo_merge *merge;    /* how these and the hive's subkeys are one list; made when somebody asks */
	struct gb_cmo_key   *parent_key;
	struct gb_cmo_child *parent_entry;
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

static gb_cmo_in_hive_fn gb_cmo_in_hive;
static struct rw_semaphore *gb_cmo_lock; /* the registry's */

/* The records of a commit, until all are there: the buffer starts with the group's header */
static struct {
	bool               active;
	bool               incomplete;
	struct gb_cmo_log *log;
	u8                *buf;
	size_t             len;
	size_t             cap;
} gb_cmo_group;

struct gb_cmo_log {
	struct list_head link;
	struct gb_cmj   *journal;
	u64              time;  /* that the journal's last record of a time says */
	size_t           chars;
	WCHAR            top[]; /* where its hive is loaded */
};
static LIST_HEAD(gb_cmo_logs);
static struct gb_cmo_log *gb_cmo_boot_log; /* the journal: for all hives that have no log */
/* While a journal is read: when the change was made. Those of the first version do not say it, there it is the file's time. */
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

static bool gb_cmo_eq(const WCHAR *a, size_t an, const WCHAR *b, size_t bn)
{
	size_t i;

	if (an != bn)
		return false;
	for (i = 0; i < an; i++)
		if (a[i] != b[i] && gb_upcase_wchar(a[i]) != gb_upcase_wchar(b[i]))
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
		h = (h ^ gb_upcase_wchar(p[i])) * GB_CMO_HASH_FACTOR;
	return h;
}

u32 gb_cmo_path_hash(const WCHAR *path, size_t chars, u32 hash)
{
	return gb_cmo_hash(path, chars, hash);
}

static struct hlist_head *gb_cmo_bucket(const struct gb_cmo_layer *l, u32 hash)
{
	return &l->keys[hash_32(hash, l->bits)];
}

/* The layer's entry of a key, whatever it says */
static struct gb_cmo_key *gb_cmo_entry_hashed(const struct gb_cmo_layer *l, const WCHAR *p, size_t n, u32 hash)
{
	struct gb_cmo_key *k;

	hlist_for_each_entry(k, gb_cmo_bucket(l, hash), node)
		if (k->hash == hash && gb_cmo_eq(k->path, k->chars, p, n))
			return k;
	return NULL;
}

static struct gb_cmo_key *gb_cmo_entry(const struct gb_cmo_layer *l, const WCHAR *p, size_t n)
{
	return gb_cmo_entry_hashed(l, p, n, gb_cmo_hash(p, n, 0));
}

struct gb_cmo_child_name {
	const WCHAR *name;
	size_t       chars;
};

/* As above, for a subkey */
static struct gb_cmo_key *gb_cmo_child_named(const struct gb_cmo_layer *l, const WCHAR *p, size_t n, const struct gb_cmo_child_name *c)
{
	static const WCHAR separator = '\\';
	u32 hash = gb_cmo_hash(c->name, c->chars, gb_cmo_hash(&separator, 1, gb_cmo_hash(p, n, 0)));
	struct gb_cmo_key *k;

	hlist_for_each_entry(k, gb_cmo_bucket(l, hash), node)
		if (k->hash == hash && k->chars == n + 1 + c->chars && k->path[n] == separator &&
		    gb_cmo_eq(k->path, n, p, n) &&
		    gb_cmo_eq(k->path + n + 1, c->chars, c->name, c->chars))
			return k;
	return NULL;
}

static struct gb_cmo_key *gb_cmo_child_entry(const struct gb_cmo_layer *l, const WCHAR *p, size_t n,
					     const struct gb_cmo_child *c)
{
	return gb_cmo_child_named(l, p, n, &(struct gb_cmo_child_name){ c->name, c->chars });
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

/* The key changed last: the next change is often about the same one. Only for those who have the registry locked for writing */
static struct {
	const struct gb_cmo_layer *layer;
	struct gb_cmo_key         *key;
} gb_cmo_last;

static struct gb_cmo_key *gb_cmo_get_entry(struct gb_cmo_layer *l, const WCHAR *p, size_t n)
{
	struct gb_cmo_key *k = gb_cmo_last.key;
	u32 hash;

	if (k && gb_cmo_last.layer == l && k->chars == n && !memcmp(k->path, p, n * sizeof(WCHAR)))
		return k;
	hash = gb_cmo_hash(p, n, 0);
	k = gb_cmo_entry_hashed(l, p, n, hash);
	if (k) {
		gb_cmo_last.layer = l;
		gb_cmo_last.key = k;
	}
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
	k->hash = hash;
	INIT_LIST_HEAD(&k->values);
	hlist_add_head(&k->node, gb_cmo_bucket(l, hash));
	gb_cmo_last.layer = l;
	gb_cmo_last.key = k;
	return k;
}

static size_t gb_cmo_parent_len(const WCHAR *p, size_t n)
{
	while (n > 0 && p[n - 1] != '\\')
		n--;
	return n ? n - 1 : 0;
}

/* A subkey was created or deleted: the parent's LastWriteTime moves, as in NT */
static void gb_cmo_touch_parent(struct gb_cmo_layer *l, const struct gb_cmo_key *k, u64 now)
{
	const size_t pn = k->parent_key ? 0 : gb_cmo_parent_len(k->path, k->chars);
	struct gb_cmo_key *parent = pn ? gb_cmo_get_entry(l, k->path, pn) : k->parent_key;

	/* A journal that was written anew has the parent, with its own time, before the child. */
	if (parent)
		parent->last_write = gb_cmo_replay_time ? max(parent->last_write, now) : now;
}

/* The place of a name among the children, or where it belongs */
static u32 gb_cmo_child_place(const struct gb_cmo_key *k, const WCHAR *name, size_t chars)
{
	u32 lo = 0, hi = k->child_count, mid;

	/* A journal has them in order. */
	if (hi && gb_cm_name_cmp(k->children[hi - 1]->name, k->children[hi - 1]->chars, name, chars) < 0)
		return hi;
	while (lo < hi) {
		mid = lo + (hi - lo) / 2;
		if (gb_cm_name_cmp(k->children[mid]->name, k->children[mid]->chars, name, chars) < 0)
			lo = mid + 1;
		else
			hi = mid;
	}
	return lo;
}

/* The list of subkeys has changed. */
static void gb_cmo_forget_merge(struct gb_cmo_key *k)
{
	kvfree(k->merge);
	k->merge = NULL;
}

static bool gb_cmo_insert_child(struct gb_cmo_key *k, struct gb_cmo_child *c)
{
	const u32 at = gb_cmo_child_place(k, c->name, c->chars);
	struct gb_cmo_child **more;
	u32 room = k->child_room;

	if (k->child_count == room) {
		room = room ? room * 2 : GB_CMO_CHILDREN_FIRST;
		more = kvmalloc_array(room, sizeof(*more), GFP_KERNEL);
		if (!more)
			return false;
		if (k->child_count)
			memcpy(more, k->children, k->child_count * sizeof(*more));
		kvfree(k->children);
		k->children = more;
		k->child_room = room;
	}
	memmove(k->children + at + 1, k->children + at, (k->child_count - at) * sizeof(c));
	k->children[at] = c;
	k->child_count++;
	gb_cmo_forget_merge(k);
	return true;
}

/* Lists the key under each ancestor so enumeration finds it. */
static int gb_cmo_index_ancestors(struct gb_cmo_layer *l, struct gb_cmo_key *cur)
{
	while (cur && !cur->parent_entry) {
		size_t n = cur->chars;
		size_t pn = gb_cmo_parent_len(cur->path, n);
		struct gb_cmo_key *parent;
		struct gb_cmo_child *c;

		if (!pn)
			break;
		parent = gb_cmo_get_entry(l, cur->path, pn);
		if (!parent)
			return -ENOMEM;
		c = kmalloc(struct_size(c, name, n - pn - 1), GFP_KERNEL);
		if (!c)
			return -ENOMEM;
		c->key = cur;
		c->chars = (u16)(n - pn - 1);
		memcpy(c->name, cur->path + pn + 1, c->chars * sizeof(WCHAR));
		if (!gb_cmo_insert_child(parent, c)) {
			kfree(c);
			return -ENOMEM;
		}
		cur->parent_entry = c;
		cur->parent_key = parent;
		cur = parent;
	}
	return 0;
}

static void gb_cmo_unindex(struct gb_cmo_key *k)
{
	struct gb_cmo_child *c = k->parent_entry;
	struct gb_cmo_key *parent = k->parent_key;
	u32 at;

	if (!c)
		return;
	at = gb_cmo_child_place(parent, c->name, c->chars);
	if (!WARN_ON_ONCE(at >= parent->child_count || parent->children[at] != c)) {
		parent->child_count--;
		memmove(parent->children + at, parent->children + at + 1, (parent->child_count - at) * sizeof(c));
	}
	gb_cmo_forget_merge(parent);
	kfree(c);
	k->parent_entry = NULL;
	k->parent_key = NULL;
}

static void gb_cmo_free_value(struct gb_cmo_val *v)
{
	list_del(&v->link);
	kfree(v->name);
	kvfree(v->data);
	kfree(v);
}

/* The list of values has changed. */
static void gb_cmo_forget_order(struct gb_cmo_key *k)
{
	kvfree(k->order);
	k->order = NULL;
}

/* The value, or NULL and where it belongs */
static struct gb_cmo_val *gb_cmo_search_value(struct rb_node *const *root, const WCHAR *name, size_t n, u32 hash,
					      struct rb_node **parent, struct rb_node *const **link)
{
	struct gb_cmo_val *v;
	int diff;

	*parent = NULL;
	*link = root;
	while (**link) {
		*parent = **link;
		v = rb_entry(*parent, struct gb_cmo_val, by_name);
		diff = hash != v->hash ? (hash < v->hash ? -1 : 1) : gb_cm_name_cmp(name, n, v->name, v->name_chars);
		if (!diff)
			return v;
		*link = diff < 0 ? &(*parent)->rb_left : &(*parent)->rb_right;
	}
	return NULL;
}

static struct gb_cmo_val *gb_cmo_find_value(const struct gb_cmo_key *k, const WCHAR *name, size_t n)
{
	struct rb_node *const *link;
	struct rb_node *parent;

	return k->names.rb_node ? gb_cmo_search_value(&k->names.rb_node, name, n, gb_cmo_hash(name, n, 0), &parent, &link) : NULL;
}

/* Forgets what the entry says about the key, except that its hive's copy is hidden. */
static void gb_cmo_clear_state(struct gb_cmo_key *k)
{
	struct gb_cmo_val *v, *tmp;

	list_for_each_entry_safe(v, tmp, &k->values, link)
		gb_cmo_free_value(v);
	k->names = RB_ROOT;
	gb_cmo_forget_order(k);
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

/* The children, if there are still some, go in the same pass. */
static void gb_cmo_free_key(struct gb_cmo_key *k)
{
	u32 i;

	if (gb_cmo_last.key == k)
		gb_cmo_last.key = NULL;
	gb_cmo_clear_state(k);
	gb_cmo_forget_merge(k);
	for (i = 0; i < k->child_count; i++)
		kfree(k->children[i]);
	kvfree(k->children);
	hlist_del(&k->node);
	kfree(k->path);
	kfree(k);
}

/* For a name that the key does not have. A new value counts as deleted until it gets its data. */
static struct gb_cmo_val *gb_cmo_add_value(struct gb_cmo_key *k, const WCHAR *name, size_t nn)
{
	struct gb_cmo_val *v = kzalloc(sizeof(*v), GFP_KERNEL);
	struct rb_node *const *link;
	struct rb_node *parent;

	if (v)
		v->name = kmalloc_array(nn + 1, sizeof(WCHAR), GFP_KERNEL);
	if (!v || !v->name) {
		kfree(v);
		return NULL;
	}
	memcpy(v->name, name, nn * sizeof(WCHAR));
	v->name[nn] = 0;
	v->name_chars = (u16)nn;
	v->hash = gb_cmo_hash(name, nn, 0);
	v->deleted = true;
	v->number = k->value_entries++;
	gb_cmo_search_value(&k->names.rb_node, name, nn, v->hash, &parent, &link);
	rb_link_node(&v->by_name, parent, (struct rb_node **)link);
	rb_insert_color(&v->by_name, &k->names);
	list_add_tail(&v->link, &k->values);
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
		copy->is_new = v->is_new;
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

/* The log of the innermost hive that has the key, or the journal; NULL while there is none */
static struct gb_cmo_log *gb_cmo_log_of(const WCHAR *p, size_t n)
{
	struct gb_cmo_log *log, *found = NULL;

	list_for_each_entry(log, &gb_cmo_logs, link)
		if (gb_cmo_is_below(p, n, log->top, log->chars) &&
		    (!found || log->chars > found->chars))
			found = log;
	return found ?: gb_cmo_boot_log;
}

/* Writes the group that was collected as one record. */
static void gb_cmo_end_group(void)
{
	if (gb_cmo_group.log && gb_cmo_group.log->journal && (gb_cmo_group.len > GB_CMJ_HEADER || gb_cmo_group.incomplete)) {
		if (!gb_cmo_group.incomplete)
			gb_cmj_seal_group(gb_cmo_group.buf, gb_cmo_group.len);
		gb_cmj_append_group(gb_cmo_group.log->journal, gb_cmo_group.incomplete ? NULL : gb_cmo_group.buf, gb_cmo_group.len);
	}
	gb_cmo_group.len = GB_CMJ_HEADER;
	gb_cmo_group.incomplete = false;
}

/* Room for `more` bytes in the group of `log`; a commit in several journals writes one group into each. */
static u8 *gb_cmo_group_room(struct gb_cmo_log *log, size_t more)
{
	size_t cap = gb_cmo_group.cap;
	u8 *buf;

	if (gb_cmo_group.log != log || gb_cmo_group.len + more > GB_CMO_GROUP_MOST) {
		gb_cmo_end_group();
		gb_cmo_group.log = log;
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

static void gb_cmo_append_record(struct gb_cmo_log *log, const struct gb_cmj_names *n, u32 type, const void *data, u32 len)
{
	u8 *record;

	if (!gb_cmo_group.active) {
		gb_cmj_append(log->journal, n, type, data, len);
		return;
	}
	record = gb_cmo_group_room(log, gb_cmj_length(n, len));
	if (record)
		gb_cmj_fill(record, n, type, data, len, true);
	else
		gb_cmo_group.incomplete = true;
}

static bool gb_cmo_is_in_app_hive(const WCHAR *p, size_t n)
{
	return gb_cmo_is_below(p, n, gb_cmo_app_hives, ARRAY_SIZE(gb_cmo_app_hives) - 1);
}

static void gb_cmo_append(const WCHAR *key, size_t kn, const WCHAR *val, size_t vn, u32 type,
			  const u8 *data, u32 dlen)
{
	const struct gb_cmj_names no_names = {};
	struct gb_cmo_log *log = gb_cmo_log_of(key, kn);
	const u64 now = gb_cmo_now();
	struct gb_cmj_names names;

	/* The changes of an app hive go into its own file. */
	if (!log || !log->journal || gb_cmo_is_in_app_hive(key, kn))
		return;
	if (now - log->time >= GB_CMO_TIME_STEP) {
		log->time = now;
		gb_cmo_append_record(log, &no_names, GB_CMO_TIME, &now, sizeof(now));
	}
	names = (struct gb_cmj_names){ key + log->chars, val, kn - log->chars, vn };
	gb_cmo_append_record(log, &names, type, data, dlen);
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
	gb_cmo_touch_parent(l, k, k->last_write); /* both have the same time */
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
	gb_cmo_forget_merge(k); /* made again, the key has none of the hive's subkeys */
	gb_cmo_touch_parent(l, k, gb_cmo_now());
	gb_cmo_unindex(k);
	k->last_write = 0;
	/* Only a key that a hive has needs a mark; a program that makes and deletes keys all day leaves nothing. */
	if (l == &gb_cmo_base && !k->masked && !gb_cmo_in_hive(p, n)) {
		if (!k->child_count && !k->masked_children)
			gb_cmo_free_key(k);
		return STATUS_SUCCESS;
	}
	if (!k->masked) {
		size_t pn = gb_cmo_parent_len(p, n);
		struct gb_cmo_key *parent = pn ? gb_cmo_get_entry(l, p, pn) : NULL;

		if (parent) {
			parent->masked_children++;
			gb_cmo_forget_merge(parent);
		}
	}
	k->masked = true;
	l->any_mask = true;
	return STATUS_SUCCESS;
}

/*
 * The values of a key: those of its hive in their order, each as it is now, and behind them the new ones. A changed value stays
 * where it is, so a program can change values while it goes through them. The list is made once for each change of it.
 */
struct gb_cmo_order {
	u32 count;
	u32 max_name, max_data; /* characters, bytes */
	struct gb_cmo_place {
		const struct gb_cmo_val *own; /* NULL: the hive's, at @place */
		u32                      place;
	} at[];
};

static NTSTATUS gb_cmo_do_set(struct gb_cmo_layer *l, const WCHAR *p, size_t n, const WCHAR *name,
			      size_t nn, u32 type, const u8 *data, u32 len, bool deleted)
{
	struct gb_cmo_key *k = gb_cmo_get(l, p, n);
	struct gb_cmo_val *v;
	bool was_known;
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
	was_known = v;
	if (!v)
		v = gb_cmo_add_value(k, name, nn);
	if (!v) {
		kvfree(copy);
		return STATUS_INSUFFICIENT_RESOURCES;
	}
	if (v->deleted && !deleted) {
		k->live_values++;
		if (was_known) { /* it comes back, behind all others */
			v->is_new = true;
			list_move_tail(&v->link, &k->values);
		}
	} else if (!v->deleted && deleted) {
		k->live_values--;
	}
	if (!was_known || v->deleted != deleted)
		gb_cmo_forget_order(k);
	else if (k->order)
		k->order->max_data = max(k->order->max_data, len);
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

bool gb_cmo_child_hidden(const struct gb_cmo_layer *l, const WCHAR *p, size_t n, const WCHAR *name, size_t chars)
{
	const struct gb_cmo_child_name c = { name, chars };
	const struct gb_cmo_key *k;

	if (gb_cmo_no_mask(l))
		return false;
	k = l ? gb_cmo_child_named(l, p, n, &c) : NULL;
	if (!k || !k->own)
		k = gb_cmo_child_named(&gb_cmo_base, p, n, &c);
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

bool gb_cmo_key_created(const struct gb_cmo_layer *l, const WCHAR *p, size_t n)
{
	const struct gb_cmo_key *k = gb_cmo_find(l, p, n);
	u32 i;

	if (k && (k->created || k->live_values || (!l && k->child_count)))
		return true;
	if (!l)
		return false;
	k = gb_cmo_entry(l, p, n);
	if (k && k->child_count)
		return true;
	k = gb_cmo_entry(&gb_cmo_base, p, n);
	for (i = 0; k && i < k->child_count; i++)
		if (!gb_cmo_is_gone(gb_cmo_child_entry(l, p, n, k->children[i])))
			return true;
	return false;
}

/* What the entry with the key's state says; `base`: that everybody has */
static bool gb_cmo_makes_key(const struct gb_cmo_key *k, bool base)
{
	return k && (k->created || k->live_values || (base && k->child_count));
}

void gb_cmo_look(const struct gb_cmo_layer *l, const WCHAR *p, size_t from, size_t n, u32 *hash, struct gb_cmo_look *out)
{
	struct gb_cmo_key *k, *found = NULL;

	*hash = gb_cmo_hash(p + from, n - from, *hash);
	if (l) { /* a transaction, which is rare */
		k = gb_cmo_find(l, p, n);
		out->hidden = k && k->masked;
		out->created = gb_cmo_key_created(l, p, n);
	} else {
		hlist_for_each_entry(k, gb_cmo_bucket(&gb_cmo_base, *hash), node) {
			if (k->hash == *hash && gb_cmo_eq(k->path, k->chars, p, n)) {
				found = k;
				break;
			}
		}
		k = found;
		out->hidden = k && k->masked;
		out->created = gb_cmo_makes_key(k, true);
	}
	out->is_volatile = k && k->created && k->is_volatile;
	out->is_link = k && k->created && k->is_link;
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
	const struct gb_cmo_child *c = NULL;
	u32 i, seen = 0;

	if (!k || index >= k->child_count)
		return false;
	if (!changed)
		c = k->children[index];
	for (i = 0; changed && i < k->child_count && !c; i++)
		if (!gb_cmo_is_gone(gb_cmo_child_entry(l, p, n, k->children[i])) && seen++ == index)
			c = k->children[i];
	if (!c)
		return false;
	memcpy(name, c->name, c->chars * sizeof(WCHAR));
	*name_chars = c->chars;
	return true;
}

/*
 * How the subkeys of a hive and the added ones are one list: which of the hive's are hidden (by their place, ascending), and
 * which of ours no hive has. It is made once for each change of the list, by whoever asks first.
 */
struct gb_cmo_merge {
	u32 hidden, added;
	u32 max_chars;  /* the longest name of the added ones */
	u32 place[];    /* the hidden ones, then the numbers of the added ones among the children */
};

static struct gb_cmo_merge *gb_cmo_make_merge(const struct gb_cmo_key *k, u32 in_hive, const struct gb_cmo_merge_fns *fns, void *ctx)
{
	const u32 most = (k->masked_children ? min(in_hive, k->masked_children) : 0) + k->child_count;
	struct gb_cmo_merge *m = kvzalloc(struct_size(m, place, most), GFP_KERNEL);
	u32 i;

	if (!m)
		return NULL;
	for (i = 0; k->masked_children && i < in_hive && m->hidden < most - k->child_count; i++)
		if (fns->is_hidden(ctx, i))
			m->place[m->hidden++] = i;
	for (i = 0; i < k->child_count; i++) {
		const struct gb_cmo_child *c = k->children[i];

		if (fns->is_in_hive(ctx, c->name, c->chars))
			continue;
		m->place[m->hidden + m->added++] = i;
		m->max_chars = max_t(u32, m->max_chars, c->chars);
	}
	return m;
}

/* Under the lock for reading several may do this at the same time. */
static const struct gb_cmo_merge *gb_cmo_get_merge(struct gb_cmo_key *k, u32 in_hive, const struct gb_cmo_merge_fns *fns, void *ctx)
{
	struct gb_cmo_merge *m = smp_load_acquire(&k->merge), *other;

	if (m)
		return m;
	m = gb_cmo_make_merge(k, in_hive, fns, ctx);
	if (!m)
		return NULL;
	other = cmpxchg(&k->merge, NULL, m);
	if (!other)
		return m;
	kvfree(m);
	return other;
}

NTSTATUS gb_cmo_count_subkeys(const WCHAR *p, size_t n, u32 in_hive, const struct gb_cmo_merge_fns *fns, void *ctx, u32 *count, u32 *max_chars)
{
	struct gb_cmo_key *k = gb_cmo_entry(&gb_cmo_base, p, n);
	const struct gb_cmo_merge *m;

	*count = in_hive;
	*max_chars = 0;
	if (!k || (!k->child_count && !k->masked_children))
		return STATUS_SUCCESS;
	m = gb_cmo_get_merge(k, in_hive, fns, ctx);
	if (!m)
		return STATUS_INSUFFICIENT_RESOURCES;
	*count = in_hive - m->hidden + m->added;
	*max_chars = m->max_chars;
	return STATUS_SUCCESS;
}

/* The place in the hive of the `index`th subkey that is not hidden */
static u32 gb_cmo_seen_place(const struct gb_cmo_merge *m, u32 index)
{
	u32 lo = 0, hi = m->hidden, mid;

	/* In front of hidden number i there are place[i] - i others. */
	while (lo < hi) {
		mid = lo + (hi - lo) / 2;
		if (m->place[mid] - mid <= index)
			lo = mid + 1;
		else
			hi = mid;
	}
	return index + lo;
}

/* How many of the first `place` subkeys in the hive are not hidden */
static u32 gb_cmo_seen_before(const struct gb_cmo_merge *m, u32 place)
{
	u32 lo = 0, hi = m->hidden, mid;

	while (lo < hi) {
		mid = lo + (hi - lo) / 2;
		if (m->place[mid] < place)
			lo = mid + 1;
		else
			hi = mid;
	}
	return place - lo;
}

NTSTATUS gb_cmo_subkey_at(const WCHAR *p, size_t n, u32 index, u32 in_hive, const struct gb_cmo_merge_fns *fns, void *ctx,
			  struct gb_cmo_subkey *out)
{
	struct gb_cmo_key *k = gb_cmo_entry(&gb_cmo_base, p, n);
	const struct gb_cmo_merge *m = NULL;
	const struct gb_cmo_child *c;
	u32 lo = 0, hi = 0, mid, at;

	*out = (struct gb_cmo_subkey){ .place = index };
	if (k && (k->child_count || k->masked_children)) {
		m = gb_cmo_get_merge(k, in_hive, fns, ctx);
		if (!m)
			return STATUS_INSUFFICIENT_RESOURCES;
		hi = m->added;
	}
	/* The first added one whose place in the common list is not before `index` */
	while (lo < hi) {
		mid = lo + (hi - lo) / 2;
		c = k->children[m->place[m->hidden + mid]];
		at = mid + gb_cmo_seen_before(m, fns->rank(ctx, c->name, c->chars));
		if (at == index) {
			out->name = c->name;
			out->chars = c->chars;
			return STATUS_SUCCESS;
		}
		if (at < index)
			lo = mid + 1;
		else
			hi = mid;
	}
	if (m)
		out->place = gb_cmo_seen_place(m, index - lo);
	return out->place < in_hive ? STATUS_SUCCESS : STATUS_NO_MORE_ENTRIES;
}

bool gb_cmo_new_child_at(const struct gb_cmo_layer *l, const WCHAR *p, size_t n, u32 index,
			 WCHAR *name, size_t *name_chars)
{
	const struct gb_cmo_key *k = l ? gb_cmo_entry(l, p, n) : NULL, *below;
	const struct gb_cmo_child *c;
	u32 i = 0, j;

	for (j = 0; k && j < k->child_count; j++) {
		c = k->children[j];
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

static void gb_cmo_put_place(struct gb_cmo_order *o, const struct gb_cmo_val *own, u32 place, size_t chars, u32 len)
{
	o->at[o->count++] = (struct gb_cmo_place){ own, place };
	o->max_name = max_t(u32, o->max_name, chars);
	o->max_data = max(o->max_data, len);
}

static struct gb_cmo_order *gb_cmo_make_order(const struct gb_cmo_key *k, u32 in_hive, gb_cmo_hive_value_fn hive_value, void *ctx)
{
	struct gb_cmo_order *o = kvzalloc(struct_size(o, at, (size_t)in_hive + k->live_values), GFP_KERNEL);
	unsigned long *listed = kvcalloc(BITS_TO_LONGS(k->value_entries), sizeof(*listed), GFP_KERNEL);
	const struct gb_cmo_val *v;
	const WCHAR *name;
	size_t chars;
	u32 i, len;

	if (!o || !listed) {
		kvfree(listed);
		kvfree(o);
		return NULL;
	}
	for (i = 0; i < in_hive; i++) {
		name = hive_value(ctx, i, &chars, &len);
		if (!name) /* a damaged hive */
			continue;
		v = gb_cmo_find_value(k, name, chars);
		if (v && (v->deleted || v->is_new || __test_and_set_bit(v->number, listed)))
			continue;
		gb_cmo_put_place(o, v, i, chars, v ? v->len : len);
	}
	list_for_each_entry(v, &k->values, link)
		if (!v->deleted && !test_bit(v->number, listed))
			gb_cmo_put_place(o, v, 0, v->name_chars, v->len);
	kvfree(listed);
	return o;
}

/* Under the lock for reading several may do this at the same time. */
static const struct gb_cmo_order *gb_cmo_get_order(struct gb_cmo_key *k, u32 in_hive, gb_cmo_hive_value_fn hive_value, void *ctx)
{
	struct gb_cmo_order *o = smp_load_acquire(&k->order), *other;

	if (o)
		return o;
	o = gb_cmo_make_order(k, in_hive, hive_value, ctx);
	if (!o)
		return NULL;
	other = cmpxchg(&k->order, NULL, o);
	if (!other)
		return o;
	kvfree(o);
	return other;
}

NTSTATUS gb_cmo_value_at(const struct gb_cmo_layer *l, const WCHAR *p, size_t n, u32 index, u32 in_hive, gb_cmo_hive_value_fn hive_value,
			 void *ctx, struct gb_cmo_value_ref *out, u32 *place)
{
	struct gb_cmo_key *k = gb_cmo_find(l, p, n);
	const struct gb_cmo_order *o;
	const struct gb_cmo_val *v;

	out->name = NULL;
	*place = index;
	if (!k || !k->value_entries)
		return index < in_hive ? STATUS_SUCCESS : STATUS_NO_MORE_ENTRIES;
	o = gb_cmo_get_order(k, in_hive, hive_value, ctx);
	if (!o)
		return STATUS_INSUFFICIENT_RESOURCES;
	if (index >= o->count)
		return STATUS_NO_MORE_ENTRIES;
	*place = o->at[index].place;
	v = o->at[index].own;
	if (v)
		*out = (struct gb_cmo_value_ref){ .name = v->name, .name_chars = v->name_chars, .type = v->type, .data = v->data, .len = v->len };
	return STATUS_SUCCESS;
}

NTSTATUS gb_cmo_count_values(const struct gb_cmo_layer *l, const WCHAR *p, size_t n, u32 in_hive, gb_cmo_hive_value_fn hive_value, void *ctx,
			     struct gb_cmo_values *out)
{
	struct gb_cmo_key *k = gb_cmo_find(l, p, n);
	const struct gb_cmo_order *o;

	*out = (struct gb_cmo_values){ .count = in_hive };
	if (!k || !k->value_entries)
		return STATUS_SUCCESS;
	o = gb_cmo_get_order(k, in_hive, hive_value, ctx);
	if (!o)
		return STATUS_INSUFFICIENT_RESOURCES;
	*out = (struct gb_cmo_values){ o->count, o->max_name, o->max_data, true };
	return STATUS_SUCCESS;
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
	if (len > GB_CMO_MAX_DATA || nn > GB_CMO_MAX_NAME || type >= GB_CMO_FIRST_SPECIAL)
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
	gb_cmo_group.incomplete = false;
	gb_cmo_group.log = NULL;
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

/*
 * Applies the records of `file` and counts them. `log`: whose they are, or NULL for a journal of somebody else, which is added
 * to ours. `*anew`: the file should not be continued as it is.
 */
static int gb_cmo_replay(struct file *file, const struct gb_cmo_log *log, unsigned int *applied, bool *anew)
{
	const size_t base = log ? log->chars : 0;
	WCHAR *key = kmalloc_array(GB_CMO_MAX_PATH, sizeof(WCHAR), GFP_KERNEL);
	WCHAR *val = kvmalloc_array(GB_CMO_MAX_NAME + 1, sizeof(WCHAR), GFP_KERNEL);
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
		if (r.type == GB_CMO_TIME && !reader.is_old && r.data_len == sizeof(gb_cmo_replay_time)) {
			memcpy(&gb_cmo_replay_time, r.data, sizeof(gb_cmo_replay_time));
			continue;
		}
		if (gb_cmj_name(&r.key, key + base, GB_CMO_MAX_PATH - 1 - base, &kn) ||
		    gb_cmj_name(&r.name, val, GB_CMO_MAX_NAME, &vn))
			continue;
		kn += base;
		if (!base)
			gb_cmo_canonical(key, &kn);
		if (gb_cmo_do(&gb_cmo_base, key, kn, val, vn, r.type, r.data, r.data_len, false, false))
			pr_warn_ratelimited("glassbone: a change of the registry is lost\n");
		else if (!log)
			gb_cmo_append(key, kn, val, vn, r.type, r.data, r.data_len);
		(*applied)++;
	}
	gb_cmo_replay_time = 0;
	if (reader.damaged)
		pr_err("glassbone: a registry journal is damaged; what can be read of it is used\n");
	*anew = reader.is_old || reader.damaged;
out:
	gb_cmj_end(&reader);
	kfree(key);
	kvfree(val);
	return rc;
}

/* ---- Writing the state ---- */

struct gb_cmo_state {
	struct gb_cmj_writer    *w;
	const struct gb_cmo_log *log;
	u64                      time; /* that the last record of a time says */
};

static void gb_cmo_put(struct gb_cmo_state *s, const struct gb_cmo_key *k, const struct gb_cmo_val *v, u32 type, const void *data, u32 len)
{
	const struct gb_cmj_names n = { k->path + s->log->chars, v ? v->name : NULL, k->chars - s->log->chars, v ? v->name_chars : 0 };

	gb_cmj_put(s->w, &n, type, data, len);
}

/* The key's changes belong into the log. */
static bool gb_cmo_belongs(const struct gb_cmo_key *k, const struct gb_cmo_log *log)
{
	return gb_cmo_log_of(k->path, k->chars) == log && !gb_cmo_is_in_app_hive(k->path, k->chars);
}

static void gb_cmo_put_key(struct gb_cmo_state *s, const struct gb_cmo_key *k)
{
	const struct gb_cmj_names no_names = {};
	const struct gb_cmo_val *v;

	if (k->is_volatile || !(k->created || k->sd || k->value_entries) || !gb_cmo_belongs(k, s->log))
		return;
	if (k->last_write && k->last_write != s->time) {
		s->time = k->last_write;
		gb_cmj_put(s->w, &no_names, GB_CMO_TIME, &s->time, sizeof(s->time));
	}
	if (k->created)
		gb_cmo_put(s, k, NULL, k->is_link ? GB_CMO_KEY_CREATE_LINK : GB_CMO_KEY_CREATE, k->klass, k->class_len);
	if (k->sd)
		gb_cmo_put(s, k, NULL, GB_CMO_KEY_SECURITY, k->sd, k->sd_len);
	/* That a value is deleted only matters when a hive has the key. */
	list_for_each_entry(v, &k->values, link)
		if (!v->deleted || !k->created)
			gb_cmo_put(s, k, v, v->deleted ? GB_CMO_TOMBSTONE : v->type, v->data, v->len);
}

/* The key and everything below it, in the order in which a reader is quickest */
static void gb_cmo_put_tree(struct gb_cmo_state *s, struct gb_cmo_key *top)
{
	struct gb_cmo_key *k = top;

	gb_cmo_put_key(s, k);
	k->walk = 0;
	for (;;) {
		if (k->walk < k->child_count) {
			k = k->children[k->walk++]->key;
			gb_cmo_put_key(s, k);
			k->walk = 0;
		} else if (k == top) {
			return;
		} else {
			k = k->parent_key;
		}
	}
}

/* gb_cmj_state_fn. Only one journal is written at a time. Deletions first: they would hide the rest. */
static void gb_cmo_put_state(struct gb_cmj_writer *w, const void *context)
{
	static DEFINE_MUTEX(walking);
	struct gb_cmo_state s = { .w = w, .log = context };
	struct gb_cmo_key *k;
	unsigned int bkt;

	mutex_lock(&walking);
	gb_cmo_for_each_key(&gb_cmo_base, bkt, k)
		if (k->masked && gb_cmo_belongs(k, s.log) && gb_cmo_in_hive(k->path, k->chars))
			gb_cmo_put(&s, k, NULL, GB_CMO_KEY_DELETE, NULL, 0);
	gb_cmo_for_each_key(&gb_cmo_base, bkt, k)
		if (!k->parent_entry)
			gb_cmo_put_tree(&s, k);
	mutex_unlock(&walking);
}

/* Opens the journal and applies it. An empty one begins with the state, if there is any. */
static int gb_cmo_open_journal(const char *path, struct gb_cmo_log *log, unsigned int *replayed)
{
	struct gb_cmj *j = gb_cmj_open(path, gb_cmo_lock, gb_cmo_put_state, log);
	bool anew = false;
	int rc;

	if (IS_ERR(j))
		return PTR_ERR(j);
	/* What the log says counts, not what the journal knew about these keys before there was a log. */
	if (log->chars && !gb_cmj_is_empty(gb_cmj_file(j)))
		gb_cmo_forget(log->top, log->chars);
	rc = gb_cmo_replay(gb_cmj_file(j), log, replayed, &anew);
	if (rc == -ENODATA) {
		anew = true;
		rc = 0;
	}
	if (!rc)
		rc = gb_cmj_ready(j, anew);
	if (rc) {
		gb_cmj_put_ref(j);
		return rc;
	}
	log->journal = j;
	return 0;
}

int gb_cmo_attach_journal(const char *path, unsigned int *replayed)
{
	struct gb_cmo_log *log = kzalloc(sizeof(*log), GFP_KERNEL);
	int rc;

	*replayed = 0;
	if (!log)
		return -ENOMEM;
	gb_cmo_boot_log = log;
	rc = gb_cmo_open_journal(path, log, replayed);
	if (rc) {
		gb_cmo_boot_log = NULL;
		kfree(log);
	}
	return rc;
}

int gb_cmo_import_journal(const char *path, unsigned int *imported)
{
	struct file *file = filp_open(path, O_RDONLY | O_LARGEFILE, 0);
	bool anew;
	int rc;

	*imported = 0;
	if (IS_ERR(file))
		return PTR_ERR(file);
	rc = gb_cmo_replay(file, NULL, imported, &anew);
	filp_close(file, NULL);
	return rc;
}

/* ---- Logs of hives that are loaded later ---- */

int gb_cmo_attach_log(const WCHAR *top, size_t chars, const char *path, unsigned int *replayed)
{
	struct gb_cmo_log *log = kzalloc(struct_size(log, top, chars), GFP_KERNEL);
	int rc;

	*replayed = 0;
	if (!log)
		return -ENOMEM;
	log->chars = chars;
	memcpy(log->top, top, chars * sizeof(WCHAR));
	list_add(&log->link, &gb_cmo_logs);
	rc = gb_cmo_open_journal(path, log, replayed);
	if (rc) {
		list_del(&log->link);
		kfree(log);
	}
	return rc;
}

static void gb_cmo_free_log(struct gb_cmo_log *log)
{
	gb_cmj_close(log->journal);
	list_del(&log->link);
	kfree(log);
}

void gb_cmo_detach_log(const WCHAR *top, size_t chars)
{
	struct gb_cmo_log *log = gb_cmo_log_of(top, chars);

	if (log && log->chars && log->chars == chars)
		gb_cmo_free_log(log);
}

struct gb_cmj *gb_cmo_journal_of(const WCHAR *path, size_t chars)
{
	const struct gb_cmo_log *log = gb_cmo_is_in_app_hive(path, chars) ? NULL : gb_cmo_log_of(path, chars);

	return log && log->journal ? gb_cmj_get(log->journal) : NULL;
}

struct gb_cmj *gb_cmo_journal_at(u32 at)
{
	const struct gb_cmo_log *log;

	if (gb_cmo_boot_log && !at--)
		return gb_cmj_get(gb_cmo_boot_log->journal);
	list_for_each_entry(log, &gb_cmo_logs, link)
		if (log->journal && !at--)
			return gb_cmj_get(log->journal);
	return NULL;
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

int gb_cmo_init(struct rw_semaphore *lock, gb_cmo_in_hive_fn in_hive)
{
	gb_cmo_lock = lock;
	gb_cmo_in_hive = in_hive;
	return gb_cmj_init();
}

void gb_cmo_exit(void)
{
	struct gb_cmo_key *k;
	struct hlist_node *tmp;
	unsigned int bkt;

	while (!list_empty(&gb_cmo_logs))
		gb_cmo_free_log(list_first_entry(&gb_cmo_logs, struct gb_cmo_log, link));
	if (gb_cmo_boot_log) {
		gb_cmj_close(gb_cmo_boot_log->journal);
		kfree(gb_cmo_boot_log);
		gb_cmo_boot_log = NULL;
	}
	gb_cmj_exit();
	gb_cmo_for_each_key_safe(&gb_cmo_base, bkt, tmp, k)
		gb_cmo_free_key(k);
	gb_cmo_base.any_mask = false;
}
