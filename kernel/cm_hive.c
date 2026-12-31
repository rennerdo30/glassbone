// SPDX-License-Identifier: GPL-2.0-only
/*
 * Registry hive files (regf), read side. A hive is loaded whole into kernel
 * memory, as Windows keeps the hives it has loaded. Cell layout:
 * base block (4 KiB), then bins; cell offsets count from the first bin; a
 * cell starts with its size (negative while allocated).
 *
 *   nk: flags @2, last write @4, subkey count @0x14, subkey list @0x1c,
 *       value count @0x24, value list @0x28, security @0x2c, class @0x30, max name @0x34,
 *       max class @0x38, max value name @0x3c, max value data @0x40,
 *       name length @0x48, class length @0x4a, name @0x4c
 *   lf/lh: count @2, entries {cell, hash} from 4; li: count @2, cells from 4;
 *   ri: count @2, list cells from 4
 *   vk: name length @2, data length @4 (bit 31: inline), data @8, type @0xc,
 *       flags @0x10 (bit 0: ASCII name), name @0x14
 *   db: segment count @2, segment list @4
 *   sk: security descriptor length @0x10, descriptor @0x14
 */
#include <linux/kernel.h>
#include <linux/fs.h>
#include <linux/hash.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/string.h>

#include "cm_hive.h"
#include "nt_nls.h"

#define GB_HBASE_SIZE       0x1000
#define GB_HIVE_MIN_SIZE    (GB_HBASE_SIZE + 64)
#define GB_HIVE_MAX_SIZE    (1024U * 1024U * 1024U)
#define GB_HIVE_ROOT_OFF    0x24
#define GB_NK_FLAGS         0x02
#define GB_NK_LAST_WRITE    0x04
#define GB_NK_PARENT        0x10
#define GB_NK_SUBKEYS       0x14
#define GB_NK_SUBKEY_LIST   0x1c
#define GB_NK_VALUES        0x24
#define GB_NK_VALUE_LIST    0x28
#define GB_NK_SECURITY      0x2c
#define GB_NK_CLASS         0x30
#define GB_NK_MAX_NAME      0x34
#define GB_NK_MAX_CLASS     0x38
#define GB_NK_MAX_VNAME     0x3c
#define GB_NK_MAX_VDATA     0x40
#define GB_NK_NAME_LEN      0x48
#define GB_NK_CLASS_LEN     0x4a
#define GB_NK_NAME          0x4c
#define GB_NK_FLAG_ASCII    0x20
#define GB_SK_LEN           0x10
#define GB_SK_DATA          0x14
#define GB_VK_NAME_LEN      0x02
#define GB_VK_DATA_LEN      0x04
#define GB_VK_DATA          0x08
#define GB_VK_TYPE          0x0c
#define GB_VK_FLAGS         0x10
#define GB_VK_NAME          0x14
#define GB_VK_FLAG_ASCII    0x01
#define GB_VK_DATA_INLINE   0x80000000U
#define GB_VK_DATA_LEN_MASK 0x7fffffffU
#define GB_VK_INLINE_MAX    4
#define GB_BIG_DATA_MIN     16344U
/* Bytes of value data in each big data segment */
#define GB_BIG_DATA_SEGMENT 16344U
#define GB_LIST_MAX_DEPTH   4

static const u8 *gb_cell(const struct gb_hive *h, u32 off, u32 *size)
{
	size_t abs;
	s32 raw;
	u32 sz;

	if (off == GB_HCELL_NIL)
		return NULL;
	abs = GB_HBASE_SIZE + (size_t)off;
	if (abs + 4 > h->len)
		return NULL;
	memcpy(&raw, h->data + abs, sizeof(raw));
	sz = raw < 0 ? (u32)-raw : (u32)raw;
	if (sz < 4 || abs + sz > h->len)
		return NULL;
	*size = sz - 4;
	return h->data + abs + 4;
}

static u16 gb_u16(const u8 *c, u32 size, u32 off)
{
	u16 v = 0;

	if (off + 2 <= size)
		memcpy(&v, c + off, 2);
	return v;
}

static u32 gb_u32(const u8 *c, u32 size, u32 off, u32 dflt)
{
	u32 v = dflt;

	if (off + 4 <= size)
		memcpy(&v, c + off, 4);
	return v;
}

static const u8 *gb_nk(const struct gb_hive *h, u32 off, u32 *size)
{
	const u8 *c = gb_cell(h, off, size);

	return (c && *size >= GB_NK_NAME && c[0] == 'n' && c[1] == 'k') ? c : NULL;
}

int gb_hive_load_file(struct file *f, struct gb_hive **out)
{
	struct gb_hive *h;
	loff_t size, pos = 0;
	ssize_t got;
	int rc = 0;

	size = i_size_read(file_inode(f));
	if (size < GB_HIVE_MIN_SIZE || size > GB_HIVE_MAX_SIZE)
		return -EINVAL;
	h = kzalloc(sizeof(*h), GFP_KERNEL);
	if (!h)
		return -ENOMEM;
	h->data = vmalloc(size);
	if (!h->data) {
		kfree(h);
		return -ENOMEM;
	}
	while (pos < size) {
		got = kernel_read(f, h->data + pos, size - pos, &pos);
		if (got <= 0) {
			rc = got < 0 ? (int)got : -EIO;
			break;
		}
	}
	h->len = size;
	if (!rc && memcmp(h->data, "regf", 4))
		rc = -EINVAL;
	if (rc) {
		gb_hive_free(h);
		return rc;
	}
	memcpy(&h->root, h->data + GB_HIVE_ROOT_OFF, sizeof(h->root));
	h->found = kvcalloc(1U << GB_HIVE_FOUND_BITS, sizeof(*h->found), GFP_KERNEL);
	*out = h;
	return 0;
}

int gb_hive_load(const char *path, struct gb_hive **out)
{
	struct file *f = filp_open(path, O_RDONLY | O_LARGEFILE, 0);
	int rc;

	if (IS_ERR(f))
		return PTR_ERR(f);
	rc = gb_hive_load_file(f, out);
	filp_close(f, NULL);
	return rc;
}

const u8 *gb_hive_key_security(const struct gb_hive *h, u32 nk, u32 *len)
{
	const u8 *c, *sk;
	u32 sz;

	c = gb_nk(h, nk, &sz);
	sk = c ? gb_cell(h, gb_u32(c, sz, GB_NK_SECURITY, GB_HCELL_NIL), &sz) : NULL;
	if (!sk || sz < GB_SK_DATA || sk[0] != 's' || sk[1] != 'k')
		return NULL;
	*len = gb_u32(sk, sz, GB_SK_LEN, 0);
	return *len && *len <= sz - GB_SK_DATA ? sk + GB_SK_DATA : NULL;
}

void gb_hive_free(struct gb_hive *hive)
{
	if (!hive)
		return;
	kvfree(hive->found);
	vfree(hive->data);
	kfree(hive);
}

bool gb_hive_key_info(const struct gb_hive *h, u32 nk, struct gb_hive_key *out)
{
	u32 sz;
	const u8 *c = gb_nk(h, nk, &sz);

	if (!c)
		return false;
	out->flags = gb_u16(c, sz, GB_NK_FLAGS);
	memcpy(&out->last_write, c + GB_NK_LAST_WRITE, sizeof(out->last_write));
	out->subkeys = gb_u32(c, sz, GB_NK_SUBKEYS, 0);
	out->values = gb_u32(c, sz, GB_NK_VALUES, 0);
	out->max_name = gb_u32(c, sz, GB_NK_MAX_NAME, 0) & 0xffff;
	out->max_class = gb_u32(c, sz, GB_NK_MAX_CLASS, 0);
	out->max_value_name = gb_u32(c, sz, GB_NK_MAX_VNAME, 0);
	out->max_value_data = gb_u32(c, sz, GB_NK_MAX_VDATA, 0);
	out->class_cell = gb_u32(c, sz, GB_NK_CLASS, GB_HCELL_NIL);
	out->class_len = gb_u16(c, sz, GB_NK_CLASS_LEN);
	return true;
}

static size_t gb_hive_decode(const u8 *raw, size_t len, bool ascii, WCHAR *buf, size_t cap)
{
	size_t n = ascii ? len : len / 2, i;

	if (n > cap)
		n = cap;
	for (i = 0; i < n; i++) {
		if (ascii) {
			buf[i] = raw[i];
		} else {
			u16 w;

			memcpy(&w, raw + 2 * i, 2);
			buf[i] = w;
		}
	}
	return n;
}

size_t gb_hive_key_name(const struct gb_hive *h, u32 nk, WCHAR *buf, size_t cap)
{
	u32 sz;
	const u8 *c = gb_nk(h, nk, &sz);
	u16 len;

	if (!c)
		return 0;
	len = gb_u16(c, sz, GB_NK_NAME_LEN);
	if (GB_NK_NAME + len > sz)
		return 0;
	return gb_hive_decode(c + GB_NK_NAME, len, gb_u16(c, sz, GB_NK_FLAGS) & GB_NK_FLAG_ASCII,
			      buf, cap);
}

static bool gb_hive_name_eq(const u8 *raw, size_t len, bool ascii, const WCHAR *name,
			    size_t chars)
{
	size_t n = ascii ? len : len / 2, i;

	if (n != chars)
		return false;
	for (i = 0; i < n; i++) {
		WCHAR c;

		if (ascii) {
			c = raw[i];
		} else {
			u16 w;

			memcpy(&w, raw + 2 * i, 2);
			c = w;
		}
		if (gb_upcase_wchar(c) != gb_upcase_wchar(name[i]))
			return false;
	}
	return true;
}

/*
 * Walks a subkey list; `visit` returns true to stop. Returns the cell at
 * which the walk stopped, or GB_HCELL_NIL.
 */
static u32 gb_hive_walk_list(const struct gb_hive *h, u32 list, int depth, u32 *index,
			     bool (*visit)(const struct gb_hive *h, u32 nk, u32 index, void *ctx),
			     void *ctx)
{
	u32 sz, count, i, step, cell;
	const u8 *c;

	if (depth > GB_LIST_MAX_DEPTH)
		return GB_HCELL_NIL;
	c = gb_cell(h, list, &sz);
	if (!c || sz < 4)
		return GB_HCELL_NIL;
	count = gb_u16(c, sz, 2);
	if (c[0] == 'r' && c[1] == 'i') {
		for (i = 0; i < count; i++) {
			cell = gb_hive_walk_list(h, gb_u32(c, sz, 4 + i * 4, GB_HCELL_NIL),
						 depth + 1, index, visit, ctx);
			if (cell != GB_HCELL_NIL)
				return cell;
		}
		return GB_HCELL_NIL;
	}
	if (c[0] == 'l' && (c[1] == 'f' || c[1] == 'h'))
		step = 8;
	else if (c[0] == 'l' && c[1] == 'i')
		step = 4;
	else
		return GB_HCELL_NIL;
	for (i = 0; i < count; i++) {
		cell = gb_u32(c, sz, 4 + i * step, GB_HCELL_NIL);
		if (visit(h, cell, (*index)++, ctx))
			return cell;
	}
	return GB_HCELL_NIL;
}

struct gb_find_ctx {
	const WCHAR *name;
	size_t       chars;
};

static bool gb_visit_name(const struct gb_hive *h, u32 nk, u32 index, void *ctx)
{
	struct gb_find_ctx *f = ctx;
	u32 sz;
	const u8 *c = gb_nk(h, nk, &sz);
	u16 len;

	if (!c)
		return false;
	len = gb_u16(c, sz, GB_NK_NAME_LEN);
	return GB_NK_NAME + len <= sz &&
	       gb_hive_name_eq(c + GB_NK_NAME, len, gb_u16(c, sz, GB_NK_FLAGS) & GB_NK_FLAG_ASCII,
			       f->name, f->chars);
}

struct gb_lookup {
	const WCHAR *name;
	size_t       chars;
	bool         damaged; /* a key could not be read: its place says nothing about the others */
};

static bool gb_name_matches(const struct gb_hive *h, u32 nk, const struct gb_lookup *q)
{
	struct gb_find_ctx f = { .name = q->name, .chars = q->chars };

	return gb_visit_name(h, nk, 0, &f);
}

/* Where a key stands to the name that is looked for, as gb_cm_name_cmp() orders them */
static int gb_name_order(const struct gb_hive *h, u32 nk, struct gb_lookup *q)
{
	const u8 *c, *raw;
	bool ascii;
	size_t n, i;
	u32 sz;

	c = gb_nk(h, nk, &sz);
	n = c ? gb_u16(c, sz, GB_NK_NAME_LEN) : 0;
	if (!c || GB_NK_NAME + n > sz) {
		q->damaged = true;
		return -1;
	}
	raw = c + GB_NK_NAME;
	ascii = gb_u16(c, sz, GB_NK_FLAGS) & GB_NK_FLAG_ASCII;
	if (!ascii)
		n /= 2;
	for (i = 0; i < n && i < q->chars; i++) {
		WCHAR x = gb_upcase_wchar(ascii ? raw[i] : raw[2 * i] | raw[2 * i + 1] << 8);
		WCHAR y = gb_upcase_wchar(q->name[i]);

		if (x != y)
			return x < y ? -1 : 1;
	}
	return n == q->chars ? 0 : n < q->chars ? -1 : 1;
}

/* The first key of a subkey list */
static u32 gb_hive_first_of_list(const struct gb_hive *h, u32 list)
{
	const u8 *c;
	u32 sz;
	int depth;

	for (depth = 0; depth <= GB_LIST_MAX_DEPTH; depth++) {
		c = gb_cell(h, list, &sz);
		if (!c || sz < 4 || c[0] == 'l')
			return c && sz >= 4 && gb_u16(c, sz, 2) ? gb_u32(c, sz, 4, GB_HCELL_NIL) : GB_HCELL_NIL;
		list = gb_u32(c, sz, 4, GB_HCELL_NIL);
	}
	return GB_HCELL_NIL;
}

/*
 * Subkeys are sorted by name (see gb_cm_name_cmp), also over the parts of an "ri" list. Classes and interfaces have
 * more than ten thousand brothers, and programs ask for many keys that do not exist: so each step halves the rest.
 */
static u32 gb_hive_find_in_list(const struct gb_hive *h, u32 list, struct gb_lookup *q)
{
	int depth;

	for (depth = 0; depth <= GB_LIST_MAX_DEPTH; depth++) {
		u32 sz, low = 0, high, step;
		const u8 *c = gb_cell(h, list, &sz);
		bool parts;

		if (!c || sz < 4)
			return GB_HCELL_NIL;
		parts = c[0] == 'r' && c[1] == 'i';
		if (!parts && (c[0] != 'l' || (c[1] != 'f' && c[1] != 'h' && c[1] != 'i')))
			return GB_HCELL_NIL;
		step = parts || c[1] == 'i' ? 4 : 8;
		high = min_t(u32, gb_u16(c, sz, 2), (sz - 4) / step);
		while (low < high) {
			u32 mid = low + (high - low) / 2;
			u32 entry = gb_u32(c, sz, 4 + mid * step, GB_HCELL_NIL);
			int order = gb_name_order(h, parts ? gb_hive_first_of_list(h, entry) : entry, q);

			if (!parts && !order)
				return entry;
			if (order < 0 || (parts && !order))
				low = mid + 1;
			else
				high = mid;
		}
		/* It can only be in the last part that does not begin behind it. */
		if (!parts || !low)
			return GB_HCELL_NIL;
		list = gb_u32(c, sz, 4 + (low - 1) * step, GB_HCELL_NIL);
	}
	return GB_HCELL_NIL;
}

u32 gb_hive_find_subkey(const struct gb_hive *h, u32 nk, const WCHAR *name, size_t chars)
{
	struct gb_lookup q = { .name = name, .chars = chars };
	u32 sz, cell, list, index = 0, hash = 0, *hint;
	size_t i;
	const u8 *c = gb_nk(h, nk, &sz);

	if (!c || !gb_u32(c, sz, GB_NK_SUBKEYS, 0))
		return GB_HCELL_NIL;
	for (i = 0; i < chars; i++)
		hash = hash * 37 + gb_upcase_wchar(name[i]);
	hint = h->found ? &h->found[hash_32(hash ^ nk, GB_HIVE_FOUND_BITS)] : NULL;
	cell = hint ? READ_ONCE(*hint) : 0;
	if (cell) {
		c = gb_nk(h, cell, &sz);
		if (c && gb_u32(c, sz, GB_NK_PARENT, GB_HCELL_NIL) == nk && gb_name_matches(h, cell, &q))
			return cell;
		c = gb_nk(h, nk, &sz);
	}
	list = gb_u32(c, sz, GB_NK_SUBKEY_LIST, GB_HCELL_NIL);
	cell = gb_hive_find_in_list(h, list, &q);
	if (cell == GB_HCELL_NIL && q.damaged) {
		struct gb_find_ctx f = { .name = name, .chars = chars };

		cell = gb_hive_walk_list(h, list, 0, &index, gb_visit_name, &f);
	}
	if (hint && cell != GB_HCELL_NIL)
		WRITE_ONCE(*hint, cell);
	return cell;
}

/* Entries of a subkey list (an "ri" list counts the entries of its sublists) */
static u32 gb_hive_list_entries(const struct gb_hive *h, u32 list, int depth)
{
	u32 sz, count, i, total = 0;
	const u8 *c;

	if (depth > GB_LIST_MAX_DEPTH)
		return 0;
	c = gb_cell(h, list, &sz);
	if (!c || sz < 4)
		return 0;
	count = gb_u16(c, sz, 2);
	if (c[0] != 'r' || c[1] != 'i')
		return count;
	for (i = 0; i < count; i++)
		total += gb_hive_list_entries(h, gb_u32(c, sz, 4 + i * 4, GB_HCELL_NIL), depth + 1);
	return total;
}

/* Entry `index` of a subkey list: direct in lf/lh/li lists, by sublist sizes in ri lists */
static u32 gb_hive_list_at(const struct gb_hive *h, u32 list, int depth, u32 index)
{
	u32 sz, count, i, step;
	const u8 *c;

	if (depth > GB_LIST_MAX_DEPTH)
		return GB_HCELL_NIL;
	c = gb_cell(h, list, &sz);
	if (!c || sz < 4)
		return GB_HCELL_NIL;
	count = gb_u16(c, sz, 2);
	if (c[0] == 'r' && c[1] == 'i') {
		for (i = 0; i < count; i++) {
			u32 sub = gb_u32(c, sz, 4 + i * 4, GB_HCELL_NIL);
			u32 n = gb_hive_list_entries(h, sub, depth + 1);

			if (index < n)
				return gb_hive_list_at(h, sub, depth + 1, index);
			index -= n;
		}
		return GB_HCELL_NIL;
	}
	if (c[0] == 'l' && (c[1] == 'f' || c[1] == 'h'))
		step = 8;
	else if (c[0] == 'l' && c[1] == 'i')
		step = 4;
	else
		return GB_HCELL_NIL;
	return index < count ? gb_u32(c, sz, 4 + index * step, GB_HCELL_NIL) : GB_HCELL_NIL;
}

u32 gb_hive_subkey_at(const struct gb_hive *h, u32 nk, u32 index)
{
	u32 sz;
	const u8 *c = gb_nk(h, nk, &sz);

	if (!c || index >= gb_u32(c, sz, GB_NK_SUBKEYS, 0))
		return GB_HCELL_NIL;
	return gb_hive_list_at(h, gb_u32(c, sz, GB_NK_SUBKEY_LIST, GB_HCELL_NIL), 0, index);
}

u32 gb_hive_subkey_count(const struct gb_hive *h, u32 nk)
{
	u32 sz;
	const u8 *c = gb_nk(h, nk, &sz);

	return c ? gb_u32(c, sz, GB_NK_SUBKEYS, 0) : 0;
}

u32 gb_hive_walk_subkeys(const struct gb_hive *h, u32 nk,
			 bool (*visit)(const struct gb_hive *h, u32 sub, u32 index, void *ctx),
			 void *ctx)
{
	u32 sz, index = 0;
	const u8 *c = gb_nk(h, nk, &sz);

	if (!c || !gb_u32(c, sz, GB_NK_SUBKEYS, 0))
		return GB_HCELL_NIL;
	return gb_hive_walk_list(h, gb_u32(c, sz, GB_NK_SUBKEY_LIST, GB_HCELL_NIL), 0, &index,
				 visit, ctx);
}

static bool gb_hive_read_vk(const struct gb_hive *h, u32 vk, struct gb_hive_value *v)
{
	u32 sz, raw_len, data_off;
	const u8 *c = gb_cell(h, vk, &sz);

	if (!c || sz < GB_VK_NAME || c[0] != 'v' || c[1] != 'k')
		return false;
	memset(v, 0, sizeof(*v));
	v->data_cell = GB_HCELL_NIL;
	v->name_len = gb_u16(c, sz, GB_VK_NAME_LEN);
	if (GB_VK_NAME + v->name_len > sz)
		return false;
	v->name = c + GB_VK_NAME;
	v->name_ascii = gb_u16(c, sz, GB_VK_FLAGS) & GB_VK_FLAG_ASCII;
	v->type = gb_u32(c, sz, GB_VK_TYPE, 0);
	raw_len = gb_u32(c, sz, GB_VK_DATA_LEN, 0);
	data_off = gb_u32(c, sz, GB_VK_DATA, GB_HCELL_NIL);
	v->data_len = raw_len & GB_VK_DATA_LEN_MASK;
	if (!v->data_len)
		return true;
	if (raw_len & GB_VK_DATA_INLINE) {
		if (v->data_len > GB_VK_INLINE_MAX)
			v->data_len = GB_VK_INLINE_MAX;
		memcpy(v->inline_data, &data_off, sizeof(v->inline_data));
		v->is_inline = true;
		return true;
	}
	{
		u32 dsz;
		const u8 *d = gb_cell(h, data_off, &dsz);

		if (!d)
			return false;
		if (v->data_len > GB_BIG_DATA_MIN && dsz >= 8 && d[0] == 'd' && d[1] == 'b') {
			v->data_cell = data_off;
			return true;
		}
		if (v->data_len > dsz)
			v->data_len = dsz;
		v->data = d;
	}
	return true;
}

static bool gb_hive_vk_at(const struct gb_hive *h, u32 nk, u32 index, struct gb_hive_value *v)
{
	u32 sz, lsz;
	const u8 *c = gb_nk(h, nk, &sz), *list;

	if (!c || index >= gb_u32(c, sz, GB_NK_VALUES, 0))
		return false;
	list = gb_cell(h, gb_u32(c, sz, GB_NK_VALUE_LIST, GB_HCELL_NIL), &lsz);
	if (!list)
		return false;
	return gb_hive_read_vk(h, gb_u32(list, lsz, index * 4, GB_HCELL_NIL), v);
}

bool gb_hive_value_at(const struct gb_hive *h, u32 nk, u32 index, struct gb_hive_value *out)
{
	return gb_hive_vk_at(h, nk, index, out);
}

bool gb_hive_find_value(const struct gb_hive *h, u32 nk, const WCHAR *name, size_t chars,
			struct gb_hive_value *out)
{
	struct gb_hive_key k;
	u32 i;

	if (!gb_hive_key_info(h, nk, &k))
		return false;
	for (i = 0; i < k.values; i++) {
		if (gb_hive_vk_at(h, nk, i, out) &&
		    gb_hive_name_eq(out->name, out->name_len, out->name_ascii, name, chars))
			return true;
	}
	return false;
}

u32 gb_hive_value_data(const struct gb_hive *h, const struct gb_hive_value *v, u8 *dst, u32 cap)
{
	u32 want = min(cap, v->data_len), done = 0, dsz, lsz, count, i;
	const u8 *db, *list;

	if (v->is_inline) {
		memcpy(dst, v->inline_data, want);
		return want;
	}
	if (v->data) {
		memcpy(dst, v->data, want);
		return want;
	}
	db = gb_cell(h, v->data_cell, &dsz);
	if (!db)
		return 0;
	count = gb_u16(db, dsz, 2);
	list = gb_cell(h, gb_u32(db, dsz, 4, GB_HCELL_NIL), &lsz);
	for (i = 0; list && i < count && done < want; i++) {
		u32 ssz, take;
		const u8 *seg = gb_cell(h, gb_u32(list, lsz, i * 4, GB_HCELL_NIL), &ssz);

		if (!seg)
			break;
		/* The segment's cell is larger than its data (cells are 8-byte aligned) */
		take = min3(want - done, ssz, GB_BIG_DATA_SEGMENT);
		memcpy(dst + done, seg, take);
		done += take;
	}
	return done;
}

const u8 *gb_hive_key_class(const struct gb_hive *h, u32 nk, u16 *len)
{
	struct gb_hive_key k;
	const u8 *c;
	u32 sz;

	if (!gb_hive_key_info(h, nk, &k) || k.class_cell == GB_HCELL_NIL || !k.class_len)
		return NULL;
	c = gb_cell(h, k.class_cell, &sz);
	if (!c || k.class_len > sz)
		return NULL;
	*len = k.class_len;
	return c;
}
