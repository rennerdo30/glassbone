// SPDX-License-Identifier: GPL-2.0-only
/*
 * RTL_DYNAMIC_HASH_TABLE (ntddk.h). The caller hashes its keys, compares the entries itself and has its own lock.
 *
 * A table grows and shrinks by one bucket at a time, when its owner asks (linear hashing): the bucket at the pivot is
 * split into two. Drivers read NumEntries and the like from the header, so its layout is fixed. The buckets are only
 * known here.
 */
#include <linux/kernel.h>
#include <linux/log2.h>
#include <linux/string.h>

#include "nt_abi.h"
#include "nt_exports.h"
#include "nt_net_exports.h"

#define TABLE_TAG      0x74487452U /* RtHt */
#define LEAST_BUCKETS  128U
#define MOST_BUCKETS   (1U << 25)
#define OWN_HEADER     BIT(0) /* of the flags: the header was allocated here */
#define NO_ENTRY       0U     /* signature of enumerators, never of an entry */
#define OTHER_THAN_0   1U

struct entry {
	LIST_ENTRY linkage;
	ULONG_PTR signature;
};

struct place {
	LIST_ENTRY *chain, *before;
	ULONG_PTR signature;
};

/* It is part of the chain where it has arrived, so that entries can come and go meanwhile. */
struct enumerator {
	struct entry entry;
	LIST_ENTRY *chain;
	ULONG bucket;
};

struct buckets {
	ULONG room, pad[3];
	LIST_ENTRY heads[];
};

struct table {
	ULONG flags, shift;
	ULONG size, pivot, mask; /* size = mask + 1 + pivot */
	ULONG entries, used_buckets, enumerators;
	struct buckets *buckets;
};
static_assert(offsetof(struct table, entries) == 0x14 && offsetof(struct table, buckets) == 0x20);

static void empty_list(LIST_ENTRY *head)
{
	head->Flink = head->Blink = head;
}

static bool is_empty(const LIST_ENTRY *head)
{
	return head->Flink == head;
}

static void take_out(LIST_ENTRY *e)
{
	e->Blink->Flink = e->Flink;
	e->Flink->Blink = e->Blink;
}

static void put_behind(LIST_ENTRY *before, LIST_ENTRY *e)
{
	e->Blink = before;
	e->Flink = before->Flink;
	before->Flink->Blink = e;
	before->Flink = e;
}

static struct buckets *new_buckets(ULONG room)
{
	struct buckets *b = gb_nt_pool_alloc(struct_size(b, heads, room), TABLE_TAG, false);
	ULONG i;

	if (!b)
		return NULL;
	b->room = room;
	for (i = 0; i < room; i++)
		empty_list(&b->heads[i]);
	return b;
}

static ULONG bucket_of(const struct table *t, ULONG_PTR signature)
{
	const u64 mixed = (u64)signature * 0x9E3779B97F4A7C15ULL;
	const ULONG hash = (ULONG)((mixed >> 32) ^ mixed), at = hash & t->mask;

	return at < t->pivot ? hash & (2 * t->mask + 1) : at; /* those before the pivot are split already */
}

/* An entry is never found with the signature that enumerators have. */
static ULONG_PTR valid(ULONG_PTR signature)
{
	return signature == NO_ENTRY ? OTHER_THAN_0 : signature;
}

static BOOLEAN NTAPI table_create_ex(struct table **out, ULONG size, ULONG shift, ULONG flags)
{
	struct table *t = *out;
	const bool own = !t;

	if (size < LEAST_BUCKETS || size > MOST_BUCKETS || !is_power_of_2(size))
		return 0;
	if (own)
		t = gb_nt_pool_alloc(sizeof(*t), TABLE_TAG, true);
	if (!t)
		return 0;
	*t = (struct table){ .flags = (flags & ~OWN_HEADER) | (own ? OWN_HEADER : 0), .shift = shift, .size = size,
			     .mask = size - 1, .buckets = new_buckets(size) };
	if (!t->buckets) {
		if (own)
			gb_nt_pool_free(t);
		return 0;
	}
	*out = t;
	return 1;
}

static BOOLEAN NTAPI table_create(struct table **out, ULONG shift, ULONG flags)
{
	return table_create_ex(out, LEAST_BUCKETS, shift, flags);
}

static void NTAPI table_delete(struct table *t)
{
	gb_nt_pool_free(t->buckets);
	t->buckets = NULL;
	if (t->flags & OWN_HEADER)
		gb_nt_pool_free(t);
}

static void look_up(struct table *t, ULONG_PTR signature, struct place *p)
{
	LIST_ENTRY *head = &t->buckets->heads[bucket_of(t, signature)];

	*p = (struct place){ .chain = head, .before = head, .signature = signature };
	/* Entries with the same signature are next to each other. */
	while (p->before->Flink != head && container_of(p->before->Flink, struct entry, linkage)->signature != signature)
		p->before = p->before->Flink;
}

/* The entry behind @p->before if it has the signature; enumerators in between do not count. */
static struct entry *entry_at(struct place *p)
{
	LIST_ENTRY *at = p->before->Flink;

	while (at != p->chain) {
		struct entry *e = container_of(at, struct entry, linkage);

		if (e->signature != NO_ENTRY)
			return e->signature == p->signature ? e : NULL;
		at = at->Flink;
	}
	return NULL;
}

static BOOLEAN NTAPI table_insert(struct table *t, struct entry *e, ULONG_PTR signature, struct place *known)
{
	struct place p;

	signature = valid(signature);
	e->signature = signature;
	if (known && known->chain)
		p = *known;
	else
		look_up(t, signature, &p);
	if (known)
		*known = p;
	if (is_empty(p.chain))
		t->used_buckets++;
	put_behind(p.before, &e->linkage);
	t->entries++;
	return 1;
}

static BOOLEAN NTAPI table_remove(struct table *t, struct entry *e, struct place *place)
{
	LIST_ENTRY *before = e->linkage.Blink;

	take_out(&e->linkage);
	t->entries--;
	if (is_empty(before))
		t->used_buckets--;
	if (place && !place->chain)
		look_up(t, e->signature, place);
	return 1;
}

static struct entry *NTAPI table_find(struct table *t, ULONG_PTR signature, struct place *place)
{
	struct place p;

	look_up(t, valid(signature), &p);
	if (place)
		*place = p;
	return entry_at(&p);
}

static struct entry *NTAPI table_find_next(struct table *t, struct place *p)
{
	struct entry *now = entry_at(p);

	(void)t;
	if (!now)
		return NULL;
	p->before = &now->linkage;
	return entry_at(p);
}

static BOOLEAN NTAPI table_enumerate_start(struct table *t, struct enumerator *en)
{
	memset(en, 0, sizeof(*en));
	en->chain = &t->buckets->heads[0];
	en->entry.signature = NO_ENTRY;
	if (is_empty(en->chain))
		t->used_buckets++;
	put_behind(en->chain, &en->entry.linkage);
	t->enumerators++;
	return 1;
}

static void move_enumerator(struct table *t, struct enumerator *en, LIST_ENTRY *chain, LIST_ENTRY *before)
{
	take_out(&en->entry.linkage);
	if (is_empty(en->chain))
		t->used_buckets--;
	en->chain = chain;
	if (is_empty(chain))
		t->used_buckets++;
	put_behind(before, &en->entry.linkage);
}

static struct entry *NTAPI table_enumerate(struct table *t, struct enumerator *en)
{
	LIST_ENTRY *at = en->entry.linkage.Flink;

	for (;;) {
		for (; at != en->chain; at = at->Flink) {
			struct entry *e = container_of(at, struct entry, linkage);

			if (e->signature == NO_ENTRY)
				continue;
			move_enumerator(t, en, en->chain, at);
			return e;
		}
		if (en->bucket + 1 >= t->size)
			return NULL;
		en->bucket++;
		move_enumerator(t, en, &t->buckets->heads[en->bucket], &t->buckets->heads[en->bucket]);
		at = en->entry.linkage.Flink;
	}
}

static void NTAPI table_enumerate_end(struct table *t, struct enumerator *en)
{
	take_out(&en->entry.linkage);
	if (is_empty(en->chain))
		t->used_buckets--;
	t->enumerators--;
	en->chain = NULL;
}

/* Moves the chains to new heads. */
static bool make_room(struct table *t, ULONG room)
{
	struct buckets *old = t->buckets, *b = new_buckets(room);
	ULONG i;

	if (!b)
		return false;
	for (i = 0; i < t->size; i++) {
		if (is_empty(&old->heads[i]))
			continue;
		b->heads[i] = old->heads[i];
		b->heads[i].Flink->Blink = b->heads[i].Blink->Flink = &b->heads[i];
	}
	t->buckets = b;
	gb_nt_pool_free(old);
	return true;
}

/* An enumerator knows its bucket by number, so the table keeps its size as long as there is one. */
static BOOLEAN NTAPI table_expand(struct table *t)
{
	LIST_ENTRY *from, *to, *at, *next;

	if (t->enumerators || t->size >= MOST_BUCKETS)
		return 0;
	if (t->size == t->buckets->room && !make_room(t, 2 * t->size))
		return 0;
	from = &t->buckets->heads[t->pivot];
	to = &t->buckets->heads[t->size];
	empty_list(to);
	if (!is_empty(from))
		t->used_buckets--;
	t->pivot++;
	t->size++;
	for (at = from->Flink; at != from; at = next) {
		next = at->Flink;
		if (&t->buckets->heads[bucket_of(t, container_of(at, struct entry, linkage)->signature)] == from)
			continue;
		take_out(at);
		put_behind(to->Blink, at);
	}
	t->used_buckets += !is_empty(from) + !is_empty(to);
	if (t->pivot > t->mask) {
		t->mask = 2 * t->mask + 1;
		t->pivot = 0;
	}
	return 1;
}

static BOOLEAN NTAPI table_contract(struct table *t)
{
	LIST_ENTRY *from, *to;

	if (t->enumerators || t->size <= LEAST_BUCKETS)
		return 0;
	if (!t->pivot) {
		t->mask /= 2;
		t->pivot = t->mask + 1;
	}
	t->pivot--;
	t->size--;
	from = &t->buckets->heads[t->size];
	to = &t->buckets->heads[t->pivot];
	if (is_empty(from))
		return 1;
	if (!is_empty(to))
		t->used_buckets--;
	from->Flink->Blink = to->Blink;
	to->Blink->Flink = from->Flink;
	from->Blink->Flink = to;
	to->Blink = from->Blink;
	empty_list(from);
	return 1;
}

static const struct nt_export_entry table_exports[] = {
	{ "RtlCreateHashTable",           (void *)table_create },
	{ "RtlCreateHashTableEx",         (void *)table_create_ex },
	{ "RtlDeleteHashTable",           (void *)table_delete },
	{ "RtlInsertEntryHashTable",      (void *)table_insert },
	{ "RtlRemoveEntryHashTable",      (void *)table_remove },
	{ "RtlLookupEntryHashTable",      (void *)table_find },
	{ "RtlGetNextEntryHashTable",     (void *)table_find_next },
	{ "RtlInitEnumerationHashTable",  (void *)table_enumerate_start },
	{ "RtlEnumerateEntryHashTable",   (void *)table_enumerate },
	{ "RtlEndEnumerationHashTable",   (void *)table_enumerate_end },
	{ "RtlInitWeakEnumerationHashTable", (void *)table_enumerate_start },
	{ "RtlWeaklyEnumerateEntryHashTable", (void *)table_enumerate },
	{ "RtlEndWeakEnumerationHashTable", (void *)table_enumerate_end },
	{ "RtlExpandHashTable",           (void *)table_expand },
	{ "RtlContractHashTable",         (void *)table_contract },
};

const struct gb_export_table gb_hash_export_table = GB_EXPORT_TABLE(table_exports);
