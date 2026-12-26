// SPDX-License-Identifier: GPL-2.0-only
/*
 * Registry hive files (regf), write side. A hive is built in memory, key by
 * key, and then written as one file. cm_hive.c describes the cells. Beyond
 * what the reader needs, Windows also wants:
 *
 *   base block: sequence numbers, version 1.3 or 1.5, length of the bins, and a
 *               checksum over the first 508 bytes
 *   bins:       "hbin", offset, size (a multiple of 4 KiB); no cell crosses the
 *               end of its bin, and cells fill the bin (a free cell has a
 *               positive size)
 *   sk:         security descriptors, all in one ring, each with the number of
 *               keys that use it
 */
#include <linux/kernel.h>
#include <linux/fs.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/string.h>
#include <linux/jhash.h>

#include "cm_hive.h"
#include "cm_hive_write.h"

#define GB_HW_BASE          0x1000U
#define GB_HW_BIN           0x1000U
#define GB_HW_BIN_HDR       0x20U
#define GB_HW_CELL_ALIGN    8U
#define GB_HW_FIRST_ALLOC   (64U * 1024U)
#define GB_HW_MAX           (1024U * 1024U * 1024U)
#define GB_HW_CHECKSUM      0x1fcU
#define GB_HW_WRITE_CHUNK   (1024U * 1024U)

#define GB_HW_MAJOR         1U
#define GB_HW_MINOR_COMMON  3U /* every Windows since NT 4 */
#define GB_HW_MINOR_LATEST  5U /* hashed lists and big data */

#define GB_HW_NK            0x4cU
#define GB_HW_VK            0x14U
#define GB_HW_SK            0x14U
#define GB_HW_SK_NEXT       0x04U
#define GB_HW_SK_PREV       0x08U
#define GB_HW_SK_USERS      0x0cU

#define GB_HW_NK_ROOT       0x000cU /* the hive's root, not to be deleted */
#define GB_HW_NK_LINK       0x0010U
#define GB_HW_NK_ASCII      0x0020U
#define GB_HW_VK_ASCII      0x0001U
#define GB_HW_INLINE        0x80000000U
#define GB_HW_INLINE_MAX    4U
#define GB_HW_SEGMENT       16344U

#define GB_HW_LIST_MAX      500U /* a list of this length still fits a 4 KiB bin */
#define GB_HW_HASH_MUL      37U
#define GB_HW_HINT          4U

struct gb_hive_sk {
	u32 cell;
	u32 hash;
	u32 len;
};

struct gb_hive_writer {
	u8  *data;       /* the file so far */
	size_t cap;
	u32  used;       /* bytes of bins handed out, from the first bin on */
	u32  bin_end;    /* end of the current bin */
	u32  root;
	bool latest;
	int  error;
	u64  now;
	struct gb_hive_sk *sks;
	u32  sk_count, sk_cap, sk_last;
};

static void gb_hw_put16(struct gb_hive_writer *w, u32 at, u16 v)
{
	memcpy(w->data + GB_HW_BASE + at, &v, sizeof(v));
}

static void gb_hw_put32(struct gb_hive_writer *w, u32 at, u32 v)
{
	memcpy(w->data + GB_HW_BASE + at, &v, sizeof(v));
}

static u32 gb_hw_get32(const struct gb_hive_writer *w, u32 at)
{
	u32 v;

	memcpy(&v, w->data + GB_HW_BASE + at, sizeof(v));
	return v;
}

static bool gb_hw_room(struct gb_hive_writer *w, size_t end)
{
	size_t cap = w->cap;
	u8 *bigger;

	if (end <= cap)
		return true;
	while (cap < end)
		cap *= 2;
	if (cap > GB_HW_MAX) {
		w->error = -EFBIG;
		return false;
	}
	bigger = vzalloc(cap);
	if (!bigger) {
		w->error = -ENOMEM;
		return false;
	}
	memcpy(bigger, w->data, GB_HW_BASE + w->bin_end);
	vfree(w->data);
	w->data = bigger;
	w->cap = cap;
	return true;
}

/* The rest of a bin is one free cell. */
static void gb_hw_close_bin(struct gb_hive_writer *w)
{
	if (w->used < w->bin_end)
		gb_hw_put32(w, w->used, w->bin_end - w->used);
	w->used = w->bin_end;
}

/* A zeroed cell for `size` bytes. Returns the cell, whose data starts 4 bytes later. */
static u32 gb_hw_cell(struct gb_hive_writer *w, size_t size)
{
	size_t need = ALIGN(size + sizeof(u32), GB_HW_CELL_ALIGN);
	u32 cell;

	if (w->error)
		return GB_HCELL_NIL;
	if (need > GB_HW_MAX / 2) {
		w->error = -EFBIG;
		return GB_HCELL_NIL;
	}
	if (w->used + need > w->bin_end) {
		u32 bin = w->bin_end, bytes = (u32)ALIGN(need + GB_HW_BIN_HDR, GB_HW_BIN);

		if (!gb_hw_room(w, GB_HW_BASE + (size_t)bin + bytes))
			return GB_HCELL_NIL;
		gb_hw_close_bin(w);
		memcpy(w->data + GB_HW_BASE + bin, "hbin", 4);
		gb_hw_put32(w, bin + 4, bin);
		gb_hw_put32(w, bin + 8, bytes);
		if (!bin)
			memcpy(w->data + GB_HW_BASE + 0x14, &w->now, sizeof(w->now));
		w->used = bin + GB_HW_BIN_HDR;
		w->bin_end = bin + bytes;
	}
	cell = w->used;
	gb_hw_put32(w, cell, (u32)-(s32)need);
	w->used += (u32)need;
	return cell;
}

static u32 gb_hw_bytes(struct gb_hive_writer *w, const void *data, size_t len)
{
	u32 cell = gb_hw_cell(w, len);

	if (cell != GB_HCELL_NIL)
		memcpy(w->data + GB_HW_BASE + cell + 4, data, len);
	return cell;
}

/* Names whose characters all fit one byte are stored that way. */
static bool gb_hw_narrow(const WCHAR *name, size_t chars)
{
	size_t i;

	for (i = 0; i < chars; i++)
		if (name[i] > 0xff)
			return false;
	return true;
}

static void gb_hw_put_name(struct gb_hive_writer *w, u32 at, const WCHAR *name, size_t chars,
			   bool narrow)
{
	size_t i;

	for (i = 0; i < chars; i++) {
		if (narrow)
			w->data[GB_HW_BASE + at + i] = (u8)name[i];
		else
			gb_hw_put16(w, at + 2 * (u32)i, name[i]);
	}
}

struct gb_hive_writer *gb_hive_writer_new(bool latest, u64 now)
{
	struct gb_hive_writer *w = kzalloc(sizeof(*w), GFP_KERNEL);

	if (!w)
		return NULL;
	w->cap = GB_HW_FIRST_ALLOC;
	w->data = vzalloc(w->cap);
	if (!w->data) {
		kfree(w);
		return NULL;
	}
	w->latest = latest;
	w->now = now;
	w->root = GB_HCELL_NIL;
	return w;
}

void gb_hive_writer_free(struct gb_hive_writer *w)
{
	if (!w)
		return;
	vfree(w->data);
	kvfree(w->sks);
	kfree(w);
}

/* The cell of a security descriptor; keys with the same one share it. */
static u32 gb_hw_security(struct gb_hive_writer *w, const u8 *sd, u32 len)
{
	u32 hash = jhash(sd, len, 0), i, n, cell, last;

	for (i = 0; i < w->sk_count; i++) {
		/* Neighbours mostly share: start with the one used last. */
		const struct gb_hive_sk *s;

		n = (w->sk_last + i) % w->sk_count;
		s = &w->sks[n];
		if (s->hash != hash || s->len != len ||
		    memcmp(w->data + GB_HW_BASE + s->cell + 4 + GB_HW_SK, sd, len))
			continue;
		w->sk_last = n;
		gb_hw_put32(w, s->cell + 4 + GB_HW_SK_USERS,
			    gb_hw_get32(w, s->cell + 4 + GB_HW_SK_USERS) + 1);
		return s->cell;
	}
	if (w->sk_count == w->sk_cap) {
		u32 cap = w->sk_cap ? w->sk_cap * 2 : 16;
		struct gb_hive_sk *more = kvmalloc_array(cap, sizeof(*more), GFP_KERNEL);

		if (!more) {
			w->error = -ENOMEM;
			return GB_HCELL_NIL;
		}
		if (w->sk_count)
			memcpy(more, w->sks, w->sk_count * sizeof(*more));
		kvfree(w->sks);
		w->sks = more;
		w->sk_cap = cap;
	}
	cell = gb_hw_cell(w, GB_HW_SK + (size_t)len);
	if (cell == GB_HCELL_NIL)
		return cell;
	memcpy(w->data + GB_HW_BASE + cell + 4, "sk", 2);
	gb_hw_put32(w, cell + 4 + GB_HW_SK_USERS, 1);
	gb_hw_put32(w, cell + 4 + 0x10, len);
	memcpy(w->data + GB_HW_BASE + cell + 4 + GB_HW_SK, sd, len);
	/* Into the ring, before the first one */
	if (w->sk_count) {
		u32 first = w->sks[0].cell;

		last = w->sks[w->sk_count - 1].cell;
		gb_hw_put32(w, last + 4 + GB_HW_SK_NEXT, cell);
		gb_hw_put32(w, first + 4 + GB_HW_SK_PREV, cell);
		gb_hw_put32(w, cell + 4 + GB_HW_SK_NEXT, first);
		gb_hw_put32(w, cell + 4 + GB_HW_SK_PREV, last);
	} else {
		gb_hw_put32(w, cell + 4 + GB_HW_SK_NEXT, cell);
		gb_hw_put32(w, cell + 4 + GB_HW_SK_PREV, cell);
	}
	w->sk_last = w->sk_count;
	w->sks[w->sk_count++] = (struct gb_hive_sk){ .cell = cell, .hash = hash, .len = len };
	return cell;
}

u32 gb_hive_write_key(struct gb_hive_writer *w, u32 parent, const struct gb_hive_new_key *key)
{
	const bool narrow = gb_hw_narrow(key->name, key->name_chars);
	const u32 name_len = (u32)(narrow ? key->name_chars : key->name_chars * 2);
	u32 cell = gb_hw_cell(w, GB_HW_NK + (size_t)name_len), nk = cell + 4, sk, class_cell;
	u16 flags = narrow ? GB_HW_NK_ASCII : 0;

	sk = gb_hw_security(w, key->sd, key->sd_len);
	class_cell = key->class_len ? gb_hw_bytes(w, key->class_data, key->class_len) : GB_HCELL_NIL;
	if (w->error)
		return GB_HCELL_NIL;
	if (parent == GB_HCELL_NIL) {
		flags |= GB_HW_NK_ROOT;
		w->root = cell;
	}
	if (key->is_link)
		flags |= GB_HW_NK_LINK;
	memcpy(w->data + GB_HW_BASE + nk, "nk", 2);
	gb_hw_put16(w, nk + 0x02, flags);
	memcpy(w->data + GB_HW_BASE + nk + 0x04, &key->last_write, sizeof(key->last_write));
	gb_hw_put32(w, nk + 0x10, parent);
	gb_hw_put32(w, nk + 0x1c, GB_HCELL_NIL);
	gb_hw_put32(w, nk + 0x20, GB_HCELL_NIL);
	gb_hw_put32(w, nk + 0x28, GB_HCELL_NIL);
	gb_hw_put32(w, nk + 0x2c, sk);
	gb_hw_put32(w, nk + 0x30, class_cell);
	gb_hw_put16(w, nk + 0x48, (u16)name_len);
	gb_hw_put16(w, nk + 0x4a, key->class_len);
	gb_hw_put_name(w, nk + GB_HW_NK, key->name, key->name_chars, narrow);
	return cell;
}

u32 gb_hive_write_value(struct gb_hive_writer *w, const WCHAR *name, size_t chars, u32 type,
			const u8 *data, u32 len)
{
	const bool narrow = gb_hw_narrow(name, chars);
	const u32 name_len = (u32)(narrow ? chars : chars * 2);
	u32 cell = gb_hw_cell(w, GB_HW_VK + (size_t)name_len), vk = cell + 4;
	u32 at = 0, stored = len;

	if (len <= GB_HW_INLINE_MAX) {
		memcpy(&at, data, len);
		stored |= GB_HW_INLINE;
	} else if (!w->latest || len <= GB_HW_SEGMENT) {
		at = gb_hw_bytes(w, data, len);
	} else {
		u32 count = DIV_ROUND_UP(len, GB_HW_SEGMENT), i, list, part;

		at = gb_hw_cell(w, 8);
		list = gb_hw_cell(w, count * sizeof(u32));
		for (i = 0; i < count && !w->error; i++) {
			/* The last one has the full size too, or Windows drops the value. */
			part = gb_hw_cell(w, GB_HW_SEGMENT);
			if (w->error)
				break;
			memcpy(w->data + GB_HW_BASE + part + 4, data + i * GB_HW_SEGMENT,
			       min(len - i * GB_HW_SEGMENT, GB_HW_SEGMENT));
			gb_hw_put32(w, list + 4 + i * 4, part);
		}
		if (!w->error) {
			memcpy(w->data + GB_HW_BASE + at + 4, "db", 2);
			gb_hw_put16(w, at + 4 + 2, (u16)count);
			gb_hw_put32(w, at + 4 + 4, list);
		}
	}
	if (w->error)
		return GB_HCELL_NIL;
	memcpy(w->data + GB_HW_BASE + vk, "vk", 2);
	gb_hw_put16(w, vk + 0x02, (u16)name_len);
	gb_hw_put32(w, vk + 0x04, stored);
	gb_hw_put32(w, vk + 0x08, at);
	gb_hw_put32(w, vk + 0x0c, type);
	gb_hw_put16(w, vk + 0x10, narrow && chars ? GB_HW_VK_ASCII : 0);
	gb_hw_put_name(w, vk + GB_HW_VK, name, chars, narrow);
	return cell;
}

void gb_hive_write_values(struct gb_hive_writer *w, u32 key, const u32 *values, u32 count,
			  u32 max_name, u32 max_data)
{
	u32 list;

	if (!count)
		return;
	list = gb_hw_bytes(w, values, count * sizeof(u32));
	if (w->error)
		return;
	gb_hw_put32(w, key + 4 + 0x24, count);
	gb_hw_put32(w, key + 4 + 0x28, list);
	gb_hw_put32(w, key + 4 + 0x3c, max_name);
	gb_hw_put32(w, key + 4 + 0x40, max_data);
}

static WCHAR gb_hw_up(WCHAR c)
{
	return (c >= 'a' && c <= 'z') ? c - ('a' - 'A') : c;
}

/*
 * What a list says about a name: its hash, or its first characters in the older format.
 * Only ASCII is upcased here, so other names get no hint.
 */
bool gb_hive_name_hint(const struct gb_hive_writer *w, const WCHAR *name, size_t chars, u32 *hint)
{
	size_t i;

	*hint = 0;
	for (i = 0; i < chars; i++) {
		if (name[i] >= 0x80)
			return false;
		if (w->latest)
			*hint = *hint * GB_HW_HASH_MUL + gb_hw_up(name[i]);
		else if (i < GB_HW_HINT)
			*hint |= (u32)name[i] << (8 * i);
	}
	return true;
}

/* A list without hints ("li") makes Windows compare the names themselves. */
static u32 gb_hw_leaf(struct gb_hive_writer *w, const struct gb_hive_child *children, u32 count,
		      bool hinted)
{
	u32 cell = gb_hw_cell(w, 4 + (size_t)count * (hinted ? sizeof(*children) : sizeof(u32))), i;

	if (cell == GB_HCELL_NIL)
		return cell;
	memcpy(w->data + GB_HW_BASE + cell + 4, !hinted ? "li" : w->latest ? "lh" : "lf", 2);
	gb_hw_put16(w, cell + 4 + 2, (u16)count);
	if (hinted)
		memcpy(w->data + GB_HW_BASE + cell + 8, children, count * sizeof(*children));
	for (i = 0; !hinted && i < count; i++)
		gb_hw_put32(w, cell + 8 + i * 4, children[i].cell);
	return cell;
}

void gb_hive_write_children(struct gb_hive_writer *w, u32 key,
			    const struct gb_hive_child *children, u32 count, bool hinted,
			    u32 max_name, u32 max_class)
{
	u32 list, i, lists = DIV_ROUND_UP(count, GB_HW_LIST_MAX);

	if (!count)
		return;
	if (lists == 1) {
		list = gb_hw_leaf(w, children, count, hinted);
	} else if (lists > U16_MAX) {
		w->error = -EFBIG;
		return;
	} else {
		list = gb_hw_cell(w, 4 + (size_t)lists * sizeof(u32));
		for (i = 0; i < lists && !w->error; i++) {
			u32 leaf = gb_hw_leaf(w, children + i * GB_HW_LIST_MAX,
					      min(count - i * GB_HW_LIST_MAX, GB_HW_LIST_MAX),
					      hinted);

			if (!w->error)
				gb_hw_put32(w, list + 8 + i * 4, leaf);
		}
		if (!w->error) {
			memcpy(w->data + GB_HW_BASE + list + 4, "ri", 2);
			gb_hw_put16(w, list + 4 + 2, (u16)lists);
		}
	}
	if (w->error)
		return;
	gb_hw_put32(w, key + 4 + 0x14, count);
	gb_hw_put32(w, key + 4 + 0x1c, list);
	gb_hw_put32(w, key + 4 + 0x34, max_name);
	gb_hw_put32(w, key + 4 + 0x38, max_class);
}

int gb_hive_writer_error(const struct gb_hive_writer *w)
{
	return w->error;
}

static void gb_hw_base_block(struct gb_hive_writer *w)
{
	const u32 fields[][2] = {
		{ 0x04, 1 }, { 0x08, 1 }, /* both sequence numbers: nothing is left in a log */
		{ 0x14, GB_HW_MAJOR }, { 0x18, w->latest ? GB_HW_MINOR_LATEST : GB_HW_MINOR_COMMON },
		{ 0x20, 1 },              /* read directly into memory */
		{ 0x24, w->root }, { 0x28, w->bin_end },
		{ 0x2c, 1 },              /* sectors per cluster */
	};
	u32 sum = 0, i, v;

	memcpy(w->data, "regf", 4);
	memcpy(w->data + 0x0c, &w->now, sizeof(w->now));
	for (i = 0; i < ARRAY_SIZE(fields); i++)
		memcpy(w->data + fields[i][0], &fields[i][1], sizeof(u32));
	for (i = 0; i < GB_HW_CHECKSUM; i += sizeof(u32)) {
		memcpy(&v, w->data + i, sizeof(v));
		sum ^= v;
	}
	/* 0 and -1 are not used as a checksum */
	sum = sum == 0xffffffffU ? 0xfffffffeU : sum ? sum : 1;
	memcpy(w->data + GB_HW_CHECKSUM, &sum, sizeof(sum));
}

int gb_hive_writer_finish(struct gb_hive_writer *w, struct file *f)
{
	loff_t pos = 0;
	size_t len;

	if (w->error)
		return w->error;
	if (w->root == GB_HCELL_NIL)
		return -EINVAL;
	gb_hw_close_bin(w);
	gb_hw_base_block(w);
	len = GB_HW_BASE + (size_t)w->bin_end;
	while (pos < (loff_t)len) {
		ssize_t n = kernel_write(f, w->data + pos,
					 min_t(size_t, len - (size_t)pos, GB_HW_WRITE_CHUNK), &pos);

		if (n <= 0)
			return n < 0 ? (int)n : -EIO;
	}
	return vfs_truncate(&f->f_path, (loff_t)len);
}
