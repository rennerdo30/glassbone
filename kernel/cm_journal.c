// SPDX-License-Identifier: GPL-2.0-only
/* The files with the registry's changes, see cm_journal.h. */
#include <linux/dcache.h>
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/namei.h>
#include <linux/nls.h>
#include <linux/slab.h>
#include <linux/string.h>

#include "cm_journal.h"
#include "nt_rename.h"

#define MAGIC          "GBREG001"
#define MAGIC_LEN      8
#define AT_ONCE        (1024U * 1024U) /* bytes for one access to the file */
#define UTF8_PER_UTF16 3

/* ---- Reading ---- */

/* @bytes at @at, which stay in the buffer until the next call. The caller has looked at the file's size. */
static const u8 *look(struct gb_cmj_reader *r, loff_t at, size_t bytes, int *rc)
{
	loff_t pos = at;
	size_t want;
	ssize_t got;

	if (at >= r->at && at + bytes <= r->at + r->have)
		return r->buf + (at - r->at);
	r->have = 0;
	if (r->room < bytes) {
		kvfree(r->buf);
		r->room = max_t(size_t, bytes, AT_ONCE);
		r->buf = kvmalloc(r->room, GFP_KERNEL);
		if (!r->buf) {
			r->room = 0;
			*rc = -ENOMEM;
			return NULL;
		}
	}
	r->at = at;
	want = min_t(loff_t, r->room, r->size - at);
	while (r->have < want) {
		got = kernel_read(r->file, r->buf + r->have, want - r->have, &pos);
		if (got <= 0) {
			*rc = got < 0 ? (int)got : -EIO;
			return NULL;
		}
		r->have += got;
	}
	return r->buf;
}

bool gb_cmj_is_empty(struct file *file)
{
	return i_size_read(file_inode(file)) <= MAGIC_LEN;
}

int gb_cmj_begin(struct gb_cmj_reader *r, struct file *file)
{
	const u8 *magic;
	int rc = 0;

	*r = (struct gb_cmj_reader){ .file = file, .size = i_size_read(file_inode(file)), .next = MAGIC_LEN };
	if (gb_cmj_is_empty(file))
		return -ENODATA;
	magic = look(r, 0, MAGIC_LEN, &rc);
	if (!magic)
		return rc;
	return memcmp(magic, MAGIC, MAGIC_LEN) ? -EINVAL : 0;
}

int gb_cmj_read(struct gb_cmj_reader *r, struct gb_cmj_record *rec)
{
	const u8 *body;
	loff_t end;
	u32 head[4];
	int rc = 0;

	for (;;) {
		if (r->next + GB_CMJ_HEADER > r->size)
			return 0;
		body = look(r, r->next, GB_CMJ_HEADER, &rc);
		if (!body)
			return rc;
		memcpy(head, body, sizeof(head));
		end = r->next + GB_CMJ_HEADER + head[0] + head[1] + head[3];
		if (end > r->size)
			return 0;
		if (head[2] != GB_CMJ_GROUP)
			break;
		r->next = end - head[3]; /* all of the group is there: its records follow */
	}
	body = look(r, r->next, end - r->next, &rc);
	if (!body)
		return rc;
	r->next = end;
	body += GB_CMJ_HEADER;
	*rec = (struct gb_cmj_record){ .type = head[2], .key_len = head[0], .name_len = head[1], .data_len = head[3], .key = body,
				       .name = body + head[0], .data = body + head[0] + head[1] };
	return 1;
}

void gb_cmj_end(struct gb_cmj_reader *r)
{
	kvfree(r->buf);
	r->buf = NULL;
}

/* ---- One record ---- */

static int in_utf8(const WCHAR *text, size_t chars, u8 **out, size_t *len)
{
	int got;

	*out = NULL;
	*len = 0;
	if (!chars)
		return 0;
	*out = kmalloc(chars * UTF8_PER_UTF16 + 1, GFP_KERNEL);
	if (!*out)
		return -ENOMEM;
	got = utf16s_to_utf8s((const wchar_t *)text, chars, UTF16_LITTLE_ENDIAN, *out, chars * UTF8_PER_UTF16);
	if (got < 0)
		return got;
	*len = got;
	return 0;
}

int gb_cmj_take_names(struct gb_cmj_names *n, const WCHAR *key, size_t key_chars, const WCHAR *name, size_t name_chars)
{
	int rc = in_utf8(key, key_chars, &n->key, &n->key_len);

	n->name = NULL;
	if (!rc)
		rc = in_utf8(name, name_chars, &n->name, &n->name_len);
	if (rc)
		gb_cmj_free_names(n);
	return rc;
}

void gb_cmj_free_names(struct gb_cmj_names *n)
{
	kfree(n->key);
	kfree(n->name);
	n->key = n->name = NULL;
}

size_t gb_cmj_length(const struct gb_cmj_names *n, u32 data_len)
{
	return GB_CMJ_HEADER + n->key_len + n->name_len + data_len;
}

void gb_cmj_fill(u8 *record, const struct gb_cmj_names *n, u32 type, const void *data, u32 data_len)
{
	const u32 head[4] = { (u32)n->key_len, (u32)n->name_len, type, data_len };

	BUILD_BUG_ON(sizeof(head) != GB_CMJ_HEADER);
	memcpy(record, head, sizeof(head));
	record += sizeof(head);
	if (n->key_len)
		memcpy(record, n->key, n->key_len);
	record += n->key_len;
	if (n->name_len)
		memcpy(record, n->name, n->name_len);
	record += n->name_len;
	if (data_len)
		memcpy(record, data, data_len);
}

/* ---- A whole file ---- */

static void write_out(struct gb_cmj_writer *w, const void *data, size_t len)
{
	loff_t pos = i_size_read(file_inode(w->file));

	if (!w->rc && len && kernel_write(w->file, data, len, &pos) != (ssize_t)len)
		w->rc = -EIO;
}

void gb_cmj_start(struct gb_cmj_writer *w, struct file *file)
{
	*w = (struct gb_cmj_writer){ .file = file, .size = MAGIC_LEN };
	if (!file)
		return;
	w->buf = kvmalloc(AT_ONCE, GFP_KERNEL);
	if (!w->buf) {
		w->rc = -ENOMEM;
		return;
	}
	memcpy(w->buf, MAGIC, MAGIC_LEN);
	w->len = MAGIC_LEN;
}

void gb_cmj_put(struct gb_cmj_writer *w, const WCHAR *key, size_t key_chars, const WCHAR *name, size_t name_chars, u32 type,
		const void *data, u32 data_len)
{
	struct gb_cmj_names names;
	size_t length;
	u8 *big;

	if (w->rc)
		return;
	w->rc = gb_cmj_take_names(&names, key, key_chars, name, name_chars);
	if (w->rc)
		return;
	length = gb_cmj_length(&names, data_len);
	w->size += length;
	if (w->file && length > AT_ONCE - w->len) {
		write_out(w, w->buf, w->len);
		w->len = 0;
	}
	if (w->file && length > AT_ONCE) {
		big = kvmalloc(length, GFP_KERNEL);
		if (big) {
			gb_cmj_fill(big, &names, type, data, data_len);
			write_out(w, big, length);
		} else {
			w->rc = -ENOMEM;
		}
		kvfree(big);
	} else if (w->file) {
		gb_cmj_fill(w->buf + w->len, &names, type, data, data_len);
		w->len += length;
	}
	gb_cmj_free_names(&names);
}

int gb_cmj_finish(struct gb_cmj_writer *w)
{
	if (w->file && w->buf) {
		write_out(w, w->buf, w->len);
		if (!w->rc)
			w->rc = vfs_fsync(w->file, 0);
	}
	kvfree(w->buf);
	w->buf = NULL;
	return w->rc;
}

int gb_cmj_replace(const char *from, const char *to)
{
	const char *name = strrchr(to, '/');
	struct path file, folder;
	int rc;

	if (!name)
		return -EINVAL;
	rc = kern_path(from, 0, &file);
	if (rc)
		return rc;
	folder.mnt = file.mnt;
	folder.dentry = dget_parent(file.dentry);
	rc = gb_vfs_rename(&file, &folder, name + 1, true);
	dput(folder.dentry);
	path_put(&file);
	return rc;
}
