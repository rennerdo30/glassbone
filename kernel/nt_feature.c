// SPDX-License-Identifier: GPL-2.0-only
/*
 * The switches of Windows' features. Windows has many functions that are off until a switch in the registry turns them on, below
 * Control\FeatureManagement:
 *
 *   Overrides\<priority>\<feature>             on, off or as the program was built, with a variant; the highest priority counts
 *   Definitions\Associations\<group>\<member>  1: the member goes along with the group; 2: it is off when the group is off
 *   UsageSubscriptions\<feature>\{...}         who wants to hear that a feature is used
 *
 * and in Policies\Microsoft\FeatureManagement\Overrides. The numbers of the features are scrambled there.
 *
 * Every program looks into the same tables. ntdll.dll gets sections of them (SystemFeatureConfigurationSectionInformation) when the
 * change stamp in the shared data page is not zero, and answers RtlQueryFeatureConfiguration from there. Drivers ask here. The
 * layouts are those of the public phnt headers. The rule for groups (nt_feature_rules.h) explains all 2167 grouped features of a real
 * Windows 11.
 */
#include <linux/srcu.h>
#include <linux/rcupdate.h>

#include "linux_compat.h"
#include "nt_exports_internal.h"
#include "nt_feature.h"
#include "nt_feature_rules.h"
#include "nt_section.h"
#include "nt_se.h"
#include "nt_wnf.h"
#include "nt_worker.h"

#define MANAGEMENT    "\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\FeatureManagement\\"
#define POLICIES      "\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Policies\\Microsoft\\FeatureManagement\\Overrides"
#define KEY_FLAGS     0x240U /* OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE */
#define STAMP_AT      0x720U /* KUSER_SHARED_DATA.FeatureConfigurationChangeStamp */
#define MAP_READ      4U     /* SECTION_MAP_READ */
#define READ_WRITE    4U     /* PAGE_READWRITE */
#define COMMITTED     0x08000000U /* SEC_COMMIT */
#define MOST_ENTRIES  0xfff0U /* what fits into 16 bits */

#define INFO_ONE      210U
#define INFO_SECTIONS 211U
#define INFO_USAGE    212U

/* The boot state is that of the registry at the start, the runtime state can change. */
enum { BOOT, RUNTIME, USAGE, GROUPS, TABLES };
#define STATES 2U

#define PRIORITIES        16U
#define PRIORITY_POLICY   10U
/* The image's own ones, those of an update that enables a release, and the security ones: programs cannot change them. */
#define IMMUTABLE         (BIT(0) | BIT(1) | BIT(3) | BIT(PRIORITY_SECURITY) | BIT(PRIORITY_IMAGE))

/* RTL_FEATURE_CONFIGURATION_INTERNAL */
struct switch_entry {
	u32 id;
	u32 flags;
	u32 payload;
	u32 more;
};
#define STATE_BITS        (3U << 4 | FLAG_EXPERIMENT)
#define VARIANT_BITS      (0x3FU << 8 | 3U << 14)

/* RTL_FEATURE_CONFIGURATION_TABLE; sorted by feature, the highest priority first */
struct switch_table {
	u32 count;
	struct switch_entry of[];
};

/* RTL_FEATURE_USAGE_SUBSCRIPTION_TABLE */
struct subscription {
	u32 id;
	u16 kind, options;
	u32 target[2];
};
struct subscription_table {
	u32 count;
	struct subscription of[];
};

/* All features that are in a group or are one, sorted; one more row at the end. Then the members of the groups. */
struct group_row {
	u32 id;
	u16 first; /* member */
	u16 is_top; /* in no group itself */
	u32 state[STATES];
};
struct group_member {
	u16 row;
	u16 kind;
};
struct group_table {
	u32 rows, members;
	u64 rows_at, members_at;
	struct group_row row[];
};

struct tables {
	struct rcu_head rcu;
	u64 stamp;
	u64 stamps[TABLES];
	void *table[TABLES];
	u32 bytes[TABLES];
};

/* SYSTEM_FEATURE_CONFIGURATION_SECTIONS_INFORMATION */
struct sections_answer {
	u64 stamp;
	struct {
		u64 stamp;
		u64 section;
		u64 bytes;
	} of[TABLES];
};

/* A list that grows */
struct growing {
	void *data;
	u32 count, room, each;
};

/* An entry below Associations, by the numbers of the features */
struct pair {
	u32 group, member, kind;
};

struct listener {
	struct list_head node;
	void *function, *context;
};

static struct tables __rcu *now;
static DEFINE_MUTEX(change_lock); /* for the rest */
static struct growing pairs = { .each = sizeof(struct pair) };
static PVOID sections[TABLES];
static u64 section_stamps[TABLES];
static LIST_HEAD(listeners);
DEFINE_STATIC_SRCU(telling); /* while listeners are called */

/* ---- Reading the registry ---- */

static bool add(struct growing *g, const void *one)
{
	if (g->count == g->room) {
		const u32 room = g->room ? g->room * 2U : 256U;
		void *more = g->count < MOST_ENTRIES ? kvmalloc_array(room, g->each, GFP_KERNEL) : NULL;

		if (!more)
			return false;
		if (g->count)
			memcpy(more, g->data, (size_t)g->count * g->each);
		kvfree(g->data);
		g->data = more;
		g->room = room;
	}
	memcpy((u8 *)g->data + (size_t)g->count++ * g->each, one, g->each);
	return true;
}

static void forget(struct growing *g)
{
	kvfree(g->data);
	g->data = NULL;
	g->count = 0;
	g->room = 0;
}

static u16 widen(WCHAR *to, size_t room, const char *from)
{
	u16 n = 0;

	while (n < room && from[n]) {
		to[n] = (u8)from[n];
		n++;
	}
	return n;
}

static HANDLE open_key(HANDLE root, const char *name)
{
	WCHAR wide[160];
	HANDLE h = NULL;

	return NT_SUCCESS(gb_cm_open_key(root, wide, widen(wide, ARRAY_SIZE(wide), name), KEY_FLAGS, &h)) ? h : NULL;
}

static bool read_number(const WCHAR *text, u32 bytes, u32 *out)
{
	const u32 chars = bytes / sizeof(WCHAR);
	u64 n = 0;
	u32 i;

	if (!chars || chars > 10)
		return false;
	for (i = 0; i < chars; i++) {
		if (text[i] < '0' || text[i] > '9')
			return false;
		n = n * 10 + (text[i] - '0');
	}
	*out = (u32)n;
	return n <= U32_MAX;
}

/* KEY_BASIC_INFORMATION and KEY_VALUE_FULL_INFORMATION with short names */
struct key_name {
	s64 written;
	u32 title, bytes;
	WCHAR name[64];
};
struct value_name {
	u32 title, type, data_at, data_bytes, bytes;
	WCHAR name[70];
};

/* The key with number @index, opened; a key whose name is not a number is passed over. */
static HANDLE next_key(HANDLE h, u32 *index, u32 *number)
{
	struct key_name k;
	HANDLE sub = NULL;
	NTSTATUS st;
	u32 needed;

	for (;;) {
		st = gb_cm_enumerate_key(h, (*index)++, 0, (u8 *)&k, sizeof(k), &needed);
		if (st == STATUS_BUFFER_OVERFLOW || st == STATUS_BUFFER_TOO_SMALL)
			continue;
		if (!NT_SUCCESS(st))
			return NULL;
		if (number && !read_number(k.name, k.bytes, number))
			continue;
		if (NT_SUCCESS(gb_cm_open_key(h, k.name, k.bytes / sizeof(WCHAR), KEY_FLAGS, &sub)))
			return sub;
	}
}

static bool read_value(HANDLE h, const char *name, u32 type, void *out, u32 bytes)
{
	struct {
		u32 title, type, bytes;
		u8 data[16];
	} v;
	WCHAR wide[32];
	u32 needed;

	if (!NT_SUCCESS(gb_cm_query_value(h, wide, widen(wide, ARRAY_SIZE(wide), name), 2, (u8 *)&v, sizeof(v), &needed)) ||
	    v.type != type || v.bytes < bytes)
		return false;
	memcpy(out, v.data, bytes);
	return true;
}

static u32 number_in(HANDLE h, const char *name)
{
	u32 n = 0;

	read_value(h, name, GB_REG_DWORD, &n, sizeof(n));
	return n;
}

static void read_overrides(struct growing *to)
{
	HANDLE top = open_key(NULL, MANAGEMENT "Overrides"), level, one;
	u32 i = 0, priority, id;

	while (top && (level = next_key(top, &i, &priority))) {
		u32 k = 0;

		while (priority < PRIORITIES && (one = next_key(level, &k, &id))) {
			const struct switch_entry e = {
				.id = feature_plain_id(id),
				.flags = priority | (number_in(one, "EnabledState") & 3U) << 4 |
					 (number_in(one, "EnabledStateOptions") & 1U ? FLAG_EXPERIMENT : 0U) |
					 (number_in(one, "Variant") & 0x3FU) << 8 | (number_in(one, "VariantPayloadKind") & 3U) << 14,
				.payload = number_in(one, "VariantPayload"),
			};

			add(to, &e);
			gb_ob_close_handle(one);
		}
		gb_ob_close_handle(level);
	}
	if (top)
		gb_ob_close_handle(top);
}

/* The values of a key that are named by the number of a feature */
static bool next_value(HANDLE h, u32 *index, u32 *id, u32 *data)
{
	struct value_name v;
	NTSTATUS st;
	u32 needed;

	for (;;) {
		st = gb_cm_enumerate_value(h, (*index)++, 1, (u8 *)&v, sizeof(v), &needed);
		if (st == STATUS_BUFFER_OVERFLOW || st == STATUS_BUFFER_TOO_SMALL)
			continue;
		if (!NT_SUCCESS(st))
			return false;
		if (v.type != GB_REG_DWORD || v.data_bytes != sizeof(*data) || v.data_at > sizeof(v) - sizeof(*data) ||
		    !read_number(v.name, v.bytes, id))
			continue;
		memcpy(data, (u8 *)&v + v.data_at, sizeof(*data));
		*id = feature_plain_id(*id);
		return true;
	}
}

static void read_policies(struct growing *to)
{
	HANDLE h = open_key(NULL, POLICIES);
	struct switch_entry e = { };
	u32 i = 0, state;

	while (h && next_value(h, &i, &e.id, &state)) {
		e.flags = PRIORITY_POLICY | (state & 3U) << 4;
		add(to, &e);
	}
	if (h)
		gb_ob_close_handle(h);
}

static void read_groups(void)
{
	HANDLE top = open_key(NULL, MANAGEMENT "Definitions\\Associations"), one;
	struct pair p;
	u32 i = 0;

	while (top && (one = next_key(top, &i, &p.group))) {
		u32 k = 0;

		p.group = feature_plain_id(p.group);
		while (next_value(one, &k, &p.member, &p.kind))
			if (p.kind == GOES_ALONG || p.kind == DEPENDS)
				add(&pairs, &p);
		gb_ob_close_handle(one);
	}
	if (top)
		gb_ob_close_handle(top);
}

static void read_subscriptions(struct growing *to)
{
	HANDLE top = open_key(NULL, MANAGEMENT "UsageSubscriptions"), feature, one;
	u32 i = 0, id;

	while (top && (feature = next_key(top, &i, &id))) {
		u32 k = 0;

		while ((one = next_key(feature, &k, NULL))) {
			struct subscription s = {
				.id = feature_plain_id(id), .kind = (u16)number_in(one, "ReportingKind"), .options = (u16)number_in(one, "ReportingOptions"),
			};

			if (read_value(one, "ReportingTarget", GB_REG_BINARY, s.target, sizeof(s.target)))
				add(to, &s);
			gb_ob_close_handle(one);
		}
		gb_ob_close_handle(feature);
	}
	if (top)
		gb_ob_close_handle(top);
}

/* ---- The tables ---- */

static int by_feature(const void *a, const void *b)
{
	const struct switch_entry *x = a, *y = b;

	return cmp_int(x->id, y->id) ?: cmp_int(FLAG_PRIORITY(y->flags), FLAG_PRIORITY(x->flags));
}

static int by_subscriber(const void *a, const void *b)
{
	const struct subscription *x = a, *y = b;

	return cmp_int(x->id, y->id) ?: cmp_int(x->kind, y->kind);
}

static int by_number(const void *a, const void *b)
{
	return cmp_int(*(const u32 *)a, *(const u32 *)b);
}

static int by_group(const void *a, const void *b)
{
	const struct pair *x = a, *y = b;

	return cmp_int(x->group, y->group) ?: cmp_int(x->member, y->member);
}

static int by_member(const void *a, const void *b)
{
	const struct pair *x = a, *y = b;

	return cmp_int(x->member, y->member) ?: cmp_int(x->group, y->group);
}

/* The switch with the highest priority */
static const struct switch_entry *own_switch(const struct switch_table *t, u32 id)
{
	u32 low = 0, high = t->count;

	while (low < high) {
		const u32 middle = low + (high - low) / 2;

		if (t->of[middle].id < id)
			low = middle + 1;
		else
			high = middle;
	}
	return low < t->count && t->of[low].id == id ? &t->of[low] : NULL;
}

static u32 row_of(const struct group_table *g, u32 id)
{
	u32 low = 0, high = g->rows;

	while (low < high) {
		const u32 middle = low + (high - low) / 2;

		if (g->row[middle].id < id)
			low = middle + 1;
		else
			high = middle;
	}
	return low < g->rows && g->row[low].id == id ? low : U32_MAX;
}

static bool is_subscribed(const struct subscription_table *t, u32 id)
{
	u32 low = 0, high = t->count;

	while (low < high) {
		const u32 middle = low + (high - low) / 2;

		if (t->of[middle].id < id)
			low = middle + 1;
		else
			high = middle;
	}
	return low < t->count && t->of[low].id == id;
}

/* What a feature gets from its own switch and the groups @up that it is in */
static u32 decide(const struct group_table *g, u32 row, u32 state, const struct switch_table *own, const struct pair *up, u32 count)
{
	const struct switch_entry *mine = own_switch(own, g->row[row].id);
	u32 best = mine ? feature_own(mine->flags, row) : OUT_NOTHING;
	u32 i, from;

	for (i = 0; i < count; i++) {
		from = row_of(g, up[i].group);
		if (up[i].kind == GOES_ALONG)
			best = feature_goes_along(best, g->row[from].state[state], from);
	}
	for (i = 0; i < count; i++) {
		from = row_of(g, up[i].group);
		if (up[i].kind == DEPENDS)
			best = feature_depends(best, g->row[from].state[state], from);
	}
	return best;
}

/* Groups come before their members. What is left at the end are groups in a circle, whose members only have their own switches. */
static void decide_all(struct group_table *g, const struct switch_table *const *own, const struct pair *ups, const u32 *first_up, u32 *waits,
		       u32 *order)
{
	const struct group_member *members = (const void *)((const u8 *)g + g->members_at);
	u32 done = 0, ready = 0, i, k;

	for (i = 0; i < g->rows; i++) {
		waits[i] = first_up[i + 1] - first_up[i];
		if (!waits[i])
			order[ready++] = i;
	}
	while (done < ready) {
		const u32 row = order[done++];

		for (k = 0; k < STATES; k++)
			g->row[row].state[k] = decide(g, row, k, own[k], ups + first_up[row], first_up[row + 1] - first_up[row]);
		for (i = g->row[row].first; i < g->row[row + 1].first; i++)
			if (!--waits[members[i].row])
				order[ready++] = members[i].row;
	}
	for (i = 0; i < g->rows; i++)
		for (k = 0; waits[i] && k < STATES; k++)
			g->row[i].state[k] = decide(g, i, k, own[k], NULL, 0);
}

static struct group_table *build_groups(const struct switch_table *const *own, u32 *bytes)
{
	const u32 most = pairs.count * 2;
	u32 *ids = kvcalloc(most + 1U, sizeof(u32), GFP_KERNEL), *first_up = kvcalloc(most + 2U, sizeof(u32), GFP_KERNEL);
	u32 *waits = kvcalloc(most + 1U, sizeof(u32), GFP_KERNEL), *order = kvcalloc(most + 1U, sizeof(u32), GFP_KERNEL);
	struct pair *down = kvcalloc(pairs.count + 1U, sizeof(*down), GFP_KERNEL), *ups = kvcalloc(pairs.count + 1U, sizeof(*ups), GFP_KERNEL);
	struct group_table *g = NULL;
	struct group_member *members;
	u32 i, k, rows = 0;

	if (!ids || !first_up || !waits || !order || !down || !ups)
		goto out;
	if (pairs.count) {
		memcpy(down, pairs.data, pairs.count * sizeof(*down));
		memcpy(ups, pairs.data, pairs.count * sizeof(*ups));
	}
	sort(down, pairs.count, sizeof(*down), by_group, NULL);
	sort(ups, pairs.count, sizeof(*ups), by_member, NULL);
	for (i = 0; i < pairs.count; i++) {
		ids[2 * i] = down[i].group;
		ids[2 * i + 1] = down[i].member;
	}
	sort(ids, most, sizeof(*ids), by_number, NULL);
	for (i = 0; i < most; i++)
		if (!i || ids[i] != ids[rows - 1])
			ids[rows++] = ids[i];
	*bytes = struct_size(g, row, rows + 1U) + pairs.count * sizeof(*members);
	if (rows >= MOST_ENTRIES)
		goto out;
	g = kvzalloc(*bytes, GFP_KERNEL);
	if (!g)
		goto out;
	g->rows = rows;
	g->members = pairs.count;
	g->rows_at = offsetof(struct group_table, row);
	g->members_at = struct_size(g, row, rows + 1U);
	members = (void *)((u8 *)g + g->members_at);
	for (i = 0; i < rows; i++)
		g->row[i].id = ids[i];
	for (i = 0, k = 0; i <= rows; i++) {
		g->row[i].first = (u16)k;
		for (; k < pairs.count && i < rows && down[k].group == ids[i]; k++) {
			members[k].row = (u16)row_of(g, down[k].member);
			members[k].kind = (u16)down[k].kind;
		}
	}
	for (i = 0, k = 0; i <= rows; i++) {
		first_up[i] = k;
		while (k < pairs.count && i < rows && ups[k].member == ids[i])
			k++;
		if (i < rows)
			g->row[i].is_top = first_up[i] == k;
	}
	decide_all(g, own, ups, first_up, waits, order);
out:
	kvfree(ids);
	kvfree(first_up);
	kvfree(waits);
	kvfree(order);
	kvfree(down);
	kvfree(ups);
	return g;
}

/* A table with its count in front, sorted */
static void *build_table(const struct growing *from, cmp_func_t order, u32 *bytes)
{
	u32 *t;

	*bytes = sizeof(u32) + from->count * from->each;
	t = kvmalloc(*bytes, GFP_KERNEL);
	if (!t)
		return NULL;
	t[0] = from->count;
	if (from->count)
		memcpy(t + 1, from->data, (size_t)from->count * from->each);
	sort(t + 1, from->count, from->each, order, NULL);
	return t;
}

static void free_tables(struct tables *t)
{
	u32 i;

	for (i = 0; t && i < TABLES; i++)
		kvfree(t->table[i]);
	kfree(t);
}

static void free_tables_rcu(struct rcu_head *head)
{
	free_tables(container_of(head, struct tables, rcu));
}

static struct tables *build(const struct growing *boot, const struct growing *runtime, const struct growing *usage)
{
	struct tables *t = kzalloc(sizeof(*t), GFP_KERNEL);

	if (!t)
		return NULL;
	t->table[BOOT] = build_table(boot, by_feature, &t->bytes[BOOT]);
	t->table[RUNTIME] = build_table(runtime, by_feature, &t->bytes[RUNTIME]);
	t->table[USAGE] = build_table(usage, by_subscriber, &t->bytes[USAGE]);
	if (t->table[BOOT] && t->table[RUNTIME] && t->table[USAGE])
		t->table[GROUPS] = build_groups((const struct switch_table *const *)t->table, &t->bytes[GROUPS]);
	if (t->table[GROUPS])
		return t;
	free_tables(t);
	return NULL;
}

/* A number of 64 bits that programs read without a lock: the upper half is there twice (KSYSTEM_TIME). */
static void tell_stamp(u64 stamp)
{
	const u32 low = lower_32_bits(stamp), high = upper_32_bits(stamp);

	gb_kuser_write(STAMP_AT + 8, &high, sizeof(high));
	smp_wmb();
	gb_kuser_write(STAMP_AT, &low, sizeof(low));
	smp_wmb();
	gb_kuser_write(STAMP_AT + 4, &high, sizeof(high));
}

/* With change_lock. @changed: a bit for each table */
static void publish(struct tables *t, u32 changed)
{
	struct tables *old = rcu_dereference_protected(now, lockdep_is_held(&change_lock));
	u32 i;

	t->stamp = old ? old->stamp + 1 : 1;
	for (i = 0; i < TABLES; i++)
		t->stamps[i] = !old || (changed & BIT(i)) ? t->stamp : old->stamps[i];
	rcu_assign_pointer(now, t);
	tell_stamp(t->stamp);
	if (old)
		call_rcu(&old->rcu, free_tables_rcu);
}

void gb_feat_boot(void)
{
	struct growing found = { .each = sizeof(struct switch_entry) }, wanted = { .each = sizeof(struct subscription) };
	struct tables *t;

	mutex_lock(&change_lock);
	read_overrides(&found);
	read_policies(&found);
	forget(&pairs);
	read_groups();
	read_subscriptions(&wanted);
	t = build(&found, &found, &wanted);
	if (t)
		publish(t, U32_MAX);
	mutex_unlock(&change_lock);
	pr_info("glassbone: %u feature switches, %u in groups\n", found.count, pairs.count);
	forget(&found);
	forget(&wanted);
}

void gb_feat_exit(void)
{
	struct listener *l, *next;
	u32 i;

	mutex_lock(&change_lock);
	for (i = 0; i < TABLES; i++) {
		if (sections[i])
			gb_ob_dereference(sections[i]);
		sections[i] = NULL;
	}
	list_for_each_entry_safe(l, next, &listeners, node) {
		list_del(&l->node);
		kfree(l);
	}
	forget(&pairs);
	free_tables(rcu_replace_pointer(now, NULL, lockdep_is_held(&change_lock)));
	mutex_unlock(&change_lock);
	rcu_barrier();
}

/* ---- Questions ---- */

/* What RtlQueryFeatureConfiguration answers; at any IRQL */
static NTSTATUS look_up(u32 state, u32 id, u64 *stamp, struct switch_entry *out)
{
	const struct switch_entry *own;
	const struct group_table *g;
	const struct tables *t;
	bool found = false;
	u32 row, its;

	memset(out, 0, sizeof(*out));
	*stamp = 0;
	rcu_read_lock();
	t = rcu_dereference(now);
	if (t) {
		*stamp = t->stamp;
		g = t->table[GROUPS];
		own = own_switch(t->table[state], id);
		row = row_of(g, id);
		its = row == U32_MAX ? 0 : g->row[row].state[state];
		if (row == U32_MAX ? own != NULL : OUT_IS_THERE(its) && OUT_FROM(its) == row && own) {
			*out = *own;
			found = true;
		} else if (OUT_IS_THERE(its)) {
			out->id = id;
			out->flags = OUT_PRIORITY(its) | OUT_STATE(its) << 4 | (OUT_EXPERIMENT(its) ? FLAG_EXPERIMENT : 0U);
			found = true;
		}
		if (is_subscribed(t->table[USAGE], id) && feature_tells_subscription(out->flags)) {
			out->id = id;
			out->flags |= FLAG_SUBSCRIPTION | FLAG_EXPERIMENT;
			found = true;
		}
	}
	rcu_read_unlock();
	return found ? STATUS_SUCCESS : STATUS_NOT_FOUND;
}

/* With change_lock: a section with the table, which programs can only read */
static NTSTATUS section_with(const struct tables *t, u32 which, HANDLE *h)
{
	PVOID section, at = NULL;
	SIZE_T size = 0;
	NTSTATUS st;

	if (!sections[which] || section_stamps[which] != t->stamps[which]) {
		st = gb_section_create_kernel(&section, t->bytes[which], READ_WRITE, COMMITTED, NULL);
		if (!NT_SUCCESS(st))
			return st;
		st = gb_section_map_system(section, &at, &size);
		if (!NT_SUCCESS(st)) {
			gb_ob_dereference(section);
			return st;
		}
		memcpy(at, t->table[which], t->bytes[which]);
		gb_section_unmap_system(at);
		if (sections[which])
			gb_ob_dereference(sections[which]);
		sections[which] = section;
		section_stamps[which] = t->stamps[which];
	}
	return gb_ob_create_handle(sections[which], MAP_READ, 0, h);
}

/* Handles for the tables that are newer than what the program has */
static NTSTATUS query_sections(const u64 __user *before, void __user *out)
{
	struct sections_answer answer = { };
	const struct tables *t;
	NTSTATUS st = STATUS_SUCCESS;
	u64 has[TABLES];
	u32 i;

	if (copy_from_user(has, before, sizeof(has)))
		return STATUS_ACCESS_VIOLATION;
	mutex_lock(&change_lock);
	t = rcu_dereference_protected(now, lockdep_is_held(&change_lock));
	answer.stamp = t ? t->stamp : 0;
	for (i = 0; t && i < TABLES && NT_SUCCESS(st); i++) {
		HANDLE h = NULL;

		if (has[i] >= t->stamps[i])
			continue;
		st = section_with(t, i, &h);
		answer.of[i].stamp = t->stamps[i];
		answer.of[i].section = (u64)(uintptr_t)h;
		answer.of[i].bytes = t->bytes[i];
	}
	mutex_unlock(&change_lock);
	if (NT_SUCCESS(st) && copy_to_user(out, &answer, sizeof(answer)))
		st = STATUS_ACCESS_VIOLATION;
	for (i = 0; !NT_SUCCESS(st) && i < TABLES; i++)
		if (answer.of[i].section)
			gb_ob_close_handle((HANDLE)(uintptr_t)answer.of[i].section);
	return st;
}

/* SYSTEM_FEATURE_CONFIGURATION_QUERY and ..._INFORMATION */
struct one_question {
	u32 state, id;
};
struct one_answer {
	u64 stamp;
	u32 id, flags, payload, pad;
};

static NTSTATUS query_one(const void __user *in, void __user *out)
{
	struct one_question ask;
	struct one_answer answer = { };
	struct switch_entry e;
	NTSTATUS st;

	if (copy_from_user(&ask, in, sizeof(ask)))
		return STATUS_ACCESS_VIOLATION;
	if (ask.state >= STATES)
		return STATUS_INVALID_PARAMETER;
	st = look_up(ask.state, ask.id, &answer.stamp, &e);
	answer.id = e.id;
	answer.flags = e.flags;
	answer.payload = e.payload;
	return copy_to_user(out, &answer, sizeof(answer)) ? STATUS_ACCESS_VIOLATION : st;
}

bool gb_feat_has_class(u32 info_class)
{
	return info_class >= INFO_ONE && info_class <= INFO_USAGE;
}

NTSTATUS gb_feat_query_user(const u64 *a)
{
	const void __user *in = (const void __user *)(uintptr_t)a[1];
	void __user *out = (void __user *)(uintptr_t)a[3];
	u32 __user *told = (u32 __user *)(uintptr_t)a[5];
	const u32 in_bytes = (u32)a[2], room = (u32)a[4];
	u32 needed = 0;
	NTSTATUS st = STATUS_INFO_LENGTH_MISMATCH;

	if (!in_bytes)
		return STATUS_INVALID_PARAMETER;
	if ((u32)a[0] == INFO_USAGE)
		return STATUS_INVALID_INFO_CLASS;
	if ((u32)a[0] == INFO_ONE) {
		if (in_bytes == sizeof(struct one_question)) {
			needed = sizeof(struct one_answer);
			if (room == needed)
				st = query_one(in, out);
			if (st == STATUS_INVALID_PARAMETER)
				needed = 0;
		}
	} else if (in_bytes == TABLES * sizeof(u64)) {
		needed = sizeof(struct sections_answer);
		if (room == needed)
			st = query_sections(in, out);
	}
	return told && put_user(needed, told) ? STATUS_ACCESS_VIOLATION : st;
}

/* ---- Changes ---- */

/* RTL_FEATURE_CONFIGURATION_UPDATE behind the head of SYSTEM_FEATURE_CONFIGURATION_UPDATE */
struct update {
	u32 id, priority, state, options, variant, payload_kind, payload, operation;
};
struct update_head {
	u32 kind; /* 0: a list of changes; the other one replaces everything */
	u32 pad;
	u64 stamp;
	u32 state, count;
};
#define CHANGES_STATE   1U
#define CHANGES_VARIANT 2U
#define RESETS          4U

/* SYSTEM_FEATURE_USAGE_SUBSCRIPTION_UPDATE_ENTRY behind a count */
struct subscription_update {
	u32 remove;
	struct subscription of;
};

static bool is_valid(const struct update *u)
{
	return u->priority < PRIORITIES && !(BIT(u->priority) & IMMUTABLE) && u->state <= ON && u->options <= 1 && u->variant <= 0x3F &&
	       u->payload_kind <= 2;
}

static bool change_one(struct growing *g, const struct update *u)
{
	struct switch_entry *e = g->data, fresh = { .id = u->id, .flags = u->priority };
	u32 i;

	for (i = 0; i < g->count; i++, e++)
		if (e->id == u->id && FLAG_PRIORITY(e->flags) == u->priority)
			break;
	if (u->operation & RESETS) {
		if (i < g->count)
			*e = ((struct switch_entry *)g->data)[--g->count];
		return true;
	}
	if (i == g->count) {
		if (!add(g, &fresh))
			return false;
		e = (struct switch_entry *)g->data + i;
	}
	if (u->operation & CHANGES_STATE)
		e->flags = (e->flags & ~STATE_BITS) | u->state << 4 | (u->options ? FLAG_EXPERIMENT : 0U);
	if (u->operation & CHANGES_VARIANT) {
		e->flags = (e->flags & ~VARIANT_BITS) | u->variant << 8 | u->payload_kind << 14;
		e->payload = u->payload;
	}
	return true;
}

static bool change_subscription(struct growing *g, const struct subscription_update *u)
{
	struct subscription *s = g->data;
	u32 i;

	for (i = 0; i < g->count; i++, s++)
		if (!memcmp(s, &u->of, sizeof(*s)))
			break;
	if (!u->remove)
		return i < g->count || add(g, &u->of);
	if (i < g->count)
		*s = ((struct subscription *)g->data)[--g->count];
	return true;
}

static bool copy_table(struct growing *to, const struct tables *t, u32 which)
{
	const u32 *from = t ? t->table[which] : NULL;

	to->count = from ? from[0] : 0;
	to->room = to->count;
	to->data = to->count ? kvmemdup(from + 1, (size_t)to->count * to->each, GFP_KERNEL) : NULL;
	return !to->count || to->data;
}

/* Programs and drivers hear of a change without a lock, so that they can ask. */
static void tell_all(void *unused)
{
	static const u64 changed = 0x0280032EA3BC0875ULL; /* WNF_CMFC_FEATURE_CONFIGURATION_CHANGED */
	struct listener *l;
	int reading;

	(void)gb_wnf_update_kernel(&changed, NULL, 0, NULL, 0, 0, false);
	reading = srcu_read_lock(&telling);
	list_for_each_entry_srcu(l, &listeners, node, srcu_read_lock_held(&telling))
		gb_win64_call3(l->function, (u64)(uintptr_t)l->context, 0, 0);
	srcu_read_unlock(&telling, reading);
}

/* @changes: of the kind @which; a @stamp that is not the last one means that the program does not know the present state */
static NTSTATUS change(u32 which, const void *changes, u32 count, u64 stamp)
{
	struct growing own[STATES] = { { .each = sizeof(struct switch_entry) }, { .each = sizeof(struct switch_entry) } };
	struct growing usage = { .each = sizeof(struct subscription) };
	NTSTATUS st = STATUS_INSUFFICIENT_RESOURCES;
	const struct tables *t;
	struct tables *next;
	bool ok;
	u32 i;

	mutex_lock(&change_lock);
	t = rcu_dereference_protected(now, lockdep_is_held(&change_lock));
	if (stamp && t && stamp != t->stamp) {
		mutex_unlock(&change_lock);
		return STATUS_UNSUCCESSFUL;
	}
	ok = copy_table(&own[BOOT], t, BOOT) && copy_table(&own[RUNTIME], t, RUNTIME) && copy_table(&usage, t, USAGE);
	for (i = 0; ok && i < count; i++)
		ok = which == USAGE ? change_subscription(&usage, (const struct subscription_update *)changes + i) :
				      change_one(&own[RUNTIME], (const struct update *)changes + i);
	next = ok ? build(&own[BOOT], &own[RUNTIME], &usage) : NULL;
	if (next) {
		publish(next, which == USAGE ? BIT(USAGE) : BIT(RUNTIME) | BIT(GROUPS));
		st = STATUS_SUCCESS;
	}
	mutex_unlock(&change_lock);
	forget(&own[BOOT]);
	forget(&own[RUNTIME]);
	forget(&usage);
	if (NT_SUCCESS(st))
		gb_on_system_worker(tell_all, NULL);
	return st;
}

NTSTATUS gb_feat_set_user(const u64 *a)
{
	const u8 __user *in = (const u8 __user *)(uintptr_t)a[1];
	const bool usage = (u32)a[0] == INFO_USAGE;
	const u32 bytes = (u32)a[2], head_bytes = usage ? sizeof(u32) : sizeof(struct update_head);
	const u32 each = usage ? sizeof(struct subscription_update) : sizeof(struct update);
	struct update_head head = { };
	NTSTATUS st = STATUS_SUCCESS;
	void *changes;
	u32 i;

	if ((u32)a[0] == INFO_SECTIONS)
		return STATUS_INVALID_INFO_CLASS;
	if (!gb_se_caller_is_admin())
		return STATUS_ACCESS_DENIED;
	if (bytes < head_bytes)
		return STATUS_INFO_LENGTH_MISMATCH;
	if (usage ? copy_from_user(&head.count, in, sizeof(head.count)) : copy_from_user(&head, in, sizeof(head)))
		return STATUS_ACCESS_VIOLATION;
	/* The state at the next start is that of the registry, and programs write into that themselves. */
	if (!usage && (head.kind || head.state != RUNTIME))
		return STATUS_INVALID_PARAMETER;
	if (!head.count || head.count > MOST_ENTRIES || (bytes - head_bytes) / each < head.count)
		return STATUS_INVALID_PARAMETER;
	changes = vmemdup_user(in + head_bytes, (size_t)head.count * each);
	if (IS_ERR(changes))
		return PTR_ERR(changes) == -EFAULT ? STATUS_ACCESS_VIOLATION : STATUS_INSUFFICIENT_RESOURCES;
	for (i = 0; !usage && i < head.count && NT_SUCCESS(st); i++)
		if (!is_valid((const struct update *)changes + i))
			st = STATUS_INVALID_PARAMETER;
	if (NT_SUCCESS(st))
		st = change(usage ? USAGE : RUNTIME, changes, head.count, head.stamp);
	kvfree(changes);
	return st;
}

/* ---- For drivers ---- */

static NTSTATUS NTAPI nt_RtlQueryFeatureConfiguration(ULONG id, ULONG state, ULONGLONG *stamp, PVOID out)
{
	struct switch_entry e;
	u64 its_stamp;
	NTSTATUS st;

	if (state >= STATES)
		return STATUS_INVALID_PARAMETER;
	st = look_up(state, id, &its_stamp, &e);
	if (stamp)
		*stamp = its_stamp;
	if (out)
		memcpy(out, &e, 3 * sizeof(u32)); /* RTL_FEATURE_CONFIGURATION */
	return st;
}

static ULONGLONG NTAPI nt_RtlQueryFeatureConfigurationChangeStamp(void)
{
	const struct tables *t;
	u64 stamp;

	rcu_read_lock();
	t = rcu_dereference(now);
	stamp = t ? t->stamp : 0;
	rcu_read_unlock();
	return stamp;
}

static NTSTATUS NTAPI nt_RtlRegisterFeatureConfigurationChangeNotification(PVOID function, PVOID context, ULONGLONG *seen, PVOID *registration)
{
	struct listener *l = kzalloc(sizeof(*l), GFP_KERNEL);

	*registration = l;
	if (!l)
		return STATUS_INSUFFICIENT_RESOURCES;
	l->function = function;
	l->context = context;
	mutex_lock(&change_lock);
	list_add_tail_rcu(&l->node, &listeners);
	mutex_unlock(&change_lock);
	/* There was a change since the driver looked. */
	if (seen && *seen != nt_RtlQueryFeatureConfigurationChangeStamp())
		gb_win64_call3(function, (u64)(uintptr_t)context, 0, 0);
	return STATUS_SUCCESS;
}

static void NTAPI nt_RtlUnregisterFeatureConfigurationChangeNotification(PVOID registration)
{
	struct listener *l, *found = NULL;

	mutex_lock(&change_lock);
	list_for_each_entry(l, &listeners, node)
		if (l == registration)
			found = l;
	if (found)
		list_del_rcu(&found->node);
	mutex_unlock(&change_lock);
	if (!found)
		return;
	synchronize_srcu(&telling); /* the driver may go away now, so nobody may be in its function any more */
	kfree(found);
}

/* Nobody collects how often drivers use a feature. */
static NTSTATUS NTAPI nt_RtlRegisterFeatureUsageProvider(PVOID provider, PVOID *registration)
{
	if (registration)
		*registration = &gb_opaque_handle_sentinel;
	return STATUS_SUCCESS;
}

static void NTAPI nt_RtlUnregisterFeatureUsageProvider(PVOID registration)
{
}

static NTSTATUS NTAPI nt_RtlArmFeatureUsageProviderFlushNotification(PVOID registration, PVOID function, PVOID context)
{
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_RtlRecordFeatureUsage(PVOID report, ULONG count)
{
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_RtlNotifyFeatureUsage(PVOID report)
{
	return STATUS_SUCCESS;
}

static ULONGLONG NTAPI nt_RtlGetEnabledExtendedFeatures(ULONGLONG mask)
{
	return mask & 0x7ULL; /* x87 | SSE | AVX */
}

static const struct nt_export_entry exports[] = {
	{ "RtlQueryFeatureConfiguration", (void *)nt_RtlQueryFeatureConfiguration },
	{ "RtlQueryFeatureConfigurationChangeStamp", (void *)nt_RtlQueryFeatureConfigurationChangeStamp },
	{ "RtlRegisterFeatureConfigurationChangeNotification", (void *)nt_RtlRegisterFeatureConfigurationChangeNotification },
	{ "RtlUnregisterFeatureConfigurationChangeNotification", (void *)nt_RtlUnregisterFeatureConfigurationChangeNotification },
	{ "RtlRegisterFeatureUsageProvider", (void *)nt_RtlRegisterFeatureUsageProvider },
	{ "RtlUnregisterFeatureUsageProvider", (void *)nt_RtlUnregisterFeatureUsageProvider },
	{ "RtlArmFeatureUsageProviderFlushNotification", (void *)nt_RtlArmFeatureUsageProviderFlushNotification },
	{ "RtlRecordFeatureUsage", (void *)nt_RtlRecordFeatureUsage },
	{ "RtlNotifyFeatureUsage", (void *)nt_RtlNotifyFeatureUsage },
	{ "RtlGetEnabledExtendedFeatures", (void *)nt_RtlGetEnabledExtendedFeatures },
};

const struct gb_export_table gb_feature_export_table = GB_EXPORT_TABLE(exports);
