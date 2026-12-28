// SPDX-License-Identifier: GPL-2.0-only
/* The files with the registry's changes, see cm_journal.h. */
#include <linux/dcache.h>
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/kref.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/namei.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/version.h>
#include <linux/wait.h>
#include <linux/workqueue.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 14, 0)
#include <linux/crc32.h>
#else
#include <linux/crc32c.h>
#endif

#include "cm_journal.h"
#include "nt_file.h"
#include "nt_nls.h"
#include "nt_rename.h"
#include "nt_root.h"

#define MAGIC_OLD      "GBREG001"
#define MAGIC          "GBREG002"
#define MAGIC_LEN      8
#define OLD_HEADER     16U
#define MARK           0x32724247U /* GBr2: a record */
#define MARK_IN_GROUP  0x69724247U /* GBri: nobody looks for these */
#define NARROW         0x80000000U /* in a length: characters of 8 bits */
#define FILE_MODE      0600
#define NEW_SUFFIX     ".new"

#define AT_ONCE        (1024U * 1024U)       /* bytes for one access to the file */
#define PENDING_FIRST  (64U * 1024U)
#define PENDING_MOST   (64U * 1024U * 1024U) /* then the state is cheaper than the changes */
#define WRITE_DELAY_MS 10U                   /* changes come in crowds */
#define LOCK_DELAY_MS  20U
#define RETRY_MS       5000U
#define TIDY_FROM      (4LL * 1024 * 1024)   /* bytes: a smaller file stays as it is */
#define TIDY_SHARE     2                     /* one that has grown to twice its state is written anew */

struct head {
	__le32 mark, crc, type, key, name, data;
};

struct gb_cmj {
	struct kref          refs;
	char                *path;
	struct rw_semaphore *registry;
	gb_cmj_state_fn      state;
	const void          *context;

	struct mutex         io;        /* the file and these: */
	struct file         *file;
	loff_t               good;      /* where the last complete record ends */
	loff_t               tidy_at;

	struct mutex         pending_lock;
	u8                  *pending;   /* changes on their way to the file: the last @len bytes that came in */
	size_t               len, room;
	u64                  taken;     /* bytes that came in */
	u64                  written;   /* of these are in the file */
	bool                 behind;    /* a change was lost: only the state helps */
	bool                 closing;

	struct delayed_work  work;
	wait_queue_head_t    waiting;
};

static struct workqueue_struct *writers;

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
	r->is_old = !memcmp(magic, MAGIC_OLD, MAGIC_LEN);
	return r->is_old || !memcmp(magic, MAGIC, MAGIC_LEN) ? 0 : -EINVAL;
}

static int read_old(struct gb_cmj_reader *r, struct gb_cmj_record *rec)
{
	const u8 *body;
	loff_t end;
	u32 head[4]; /* bytes of the key, bytes of the name, type, bytes of data */
	int rc = 0;

	for (;;) {
		if (r->next + OLD_HEADER > r->size)
			return 0;
		body = look(r, r->next, OLD_HEADER, &rc);
		if (!body)
			return rc;
		memcpy(head, body, sizeof(head));
		end = r->next + OLD_HEADER + head[0] + head[1] + head[3];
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
	body += OLD_HEADER;
	*rec = (struct gb_cmj_record){
		.type = head[2],
		.key = { body, head[0], GB_CMJ_UTF8 },
		.name = { body + head[0], head[1], GB_CMJ_UTF8 },
		.data = body + head[0] + head[1],
		.data_len = head[3],
	};
	return 1;
}

static struct gb_cmj_text text_of(const u8 *bytes, u32 length)
{
	const bool narrow = length & NARROW;

	length &= ~NARROW;
	return (struct gb_cmj_text){ bytes, narrow ? length : length * 2U, narrow ? GB_CMJ_NARROW : GB_CMJ_WIDE };
}

static u64 length_of(const struct head *h)
{
	return GB_CMJ_HEADER + (u64)text_of(NULL, le32_to_cpu(h->key)).len + text_of(NULL, le32_to_cpu(h->name)).len +
	       le32_to_cpu(h->data);
}

static u32 checksum(const u8 *record, size_t len)
{
	const size_t from = offsetof(struct head, type);

	return crc32c(~0U, record + from, len - from);
}

/* Behind something damaged: goes to the next mark, or to the end of the file. */
static int find_mark(struct gb_cmj_reader *r)
{
	const __le32 mark = cpu_to_le32(MARK);
	const u8 *p;
	size_t n, i;
	int rc = 0;

	r->damaged = true;
	r->next++;
	while (r->next + GB_CMJ_HEADER <= r->size) {
		n = min_t(loff_t, AT_ONCE, r->size - r->next);
		p = look(r, r->next, n, &rc);
		if (!p)
			return rc;
		for (i = 0; i + sizeof(mark) <= n; i++) {
			if (!memcmp(p + i, &mark, sizeof(mark))) {
				r->next += i;
				return 0;
			}
		}
		r->next += n - sizeof(mark) + 1;
	}
	r->next = r->size;
	return 0;
}

/* 1: the record at @next is whole and in @out */
static int take_record(struct gb_cmj_reader *r, struct head *h, const u8 **out)
{
	const loff_t end = r->group_end ?: r->size;
	const u8 *p;
	int rc = 0;

	p = look(r, r->next, GB_CMJ_HEADER, &rc);
	if (!p)
		return rc;
	memcpy(h, p, sizeof(*h));
	if (le32_to_cpu(h->mark) != (r->group_end ? MARK_IN_GROUP : MARK) || length_of(h) > end - r->next)
		return 0;
	p = look(r, r->next, length_of(h), &rc);
	if (!p)
		return rc;
	*out = p;
	return r->group_end || checksum(p, length_of(h)) == le32_to_cpu(h->crc);
}

int gb_cmj_read(struct gb_cmj_reader *r, struct gb_cmj_record *rec)
{
	const u8 *p;
	struct head h;
	int rc;

	if (r->is_old)
		return read_old(r, rec);
	for (;;) {
		if (r->group_end && r->next >= r->group_end)
			r->group_end = 0;
		if (r->next + GB_CMJ_HEADER > (r->group_end ?: r->size)) {
			r->damaged |= r->next != (r->group_end ?: r->size);
			if (!r->group_end)
				return 0;
			r->next = r->group_end;
			continue;
		}
		rc = take_record(r, &h, &p);
		if (rc < 0)
			return rc;
		if (!rc && r->group_end) { /* the checksum was right: our own mistake */
			r->next = r->group_end;
			r->damaged = true;
			continue;
		}
		if (!rc) {
			rc = find_mark(r);
			if (rc)
				return rc;
			continue;
		}
		if (le32_to_cpu(h.type) != GB_CMJ_GROUP)
			break;
		r->group_end = r->next + length_of(&h);
		r->next += GB_CMJ_HEADER;
	}
	r->next += length_of(&h);
	p += GB_CMJ_HEADER;
	rec->type = le32_to_cpu(h.type);
	rec->key = text_of(p, le32_to_cpu(h.key));
	rec->name = text_of(p + rec->key.len, le32_to_cpu(h.name));
	rec->data = p + rec->key.len + rec->name.len;
	rec->data_len = le32_to_cpu(h.data);
	return 1;
}

void gb_cmj_end(struct gb_cmj_reader *r)
{
	kvfree(r->buf);
	r->buf = NULL;
}

int gb_cmj_name(const struct gb_cmj_text *text, WCHAR *out, size_t cap, size_t *chars)
{
	size_t i;

	if (text->form == GB_CMJ_UTF8) {
		*chars = gb_name_to_wide(text->bytes, text->len, out, cap);
		return *chars > cap ? -ENAMETOOLONG : 0;
	}
	*chars = text->form == GB_CMJ_WIDE ? text->len / 2 : text->len;
	if (*chars > cap)
		return -ENAMETOOLONG;
	if (text->form == GB_CMJ_WIDE)
		memcpy(out, text->bytes, text->len);
	else
		for (i = 0; i < text->len; i++)
			out[i] = text->bytes[i];
	return 0;
}

/* ---- One record ---- */

static bool is_narrow(const WCHAR *text, size_t chars)
{
	size_t i;

	for (i = 0; i < chars; i++)
		if (text[i] > 0xFF)
			return false;
	return true;
}

static __le32 put_text(u8 **at, const WCHAR *text, size_t chars)
{
	u8 *p = *at;
	size_t i;

	if (!is_narrow(text, chars)) {
		memcpy(p, text, chars * sizeof(WCHAR));
		*at = p + chars * sizeof(WCHAR);
		return cpu_to_le32((u32)chars);
	}
	for (i = 0; i < chars; i++)
		p[i] = (u8)text[i];
	*at = p + chars;
	return cpu_to_le32((u32)chars | NARROW);
}

size_t gb_cmj_length(const struct gb_cmj_names *n, u32 data_len)
{
	return GB_CMJ_HEADER + (n->key_chars << !is_narrow(n->key, n->key_chars)) +
	       (n->name_chars << !is_narrow(n->name, n->name_chars)) + data_len;
}

void gb_cmj_fill(u8 *record, const struct gb_cmj_names *n, u32 type, const void *data, u32 data_len, bool in_group)
{
	struct head h = { .mark = cpu_to_le32(in_group ? MARK_IN_GROUP : MARK), .type = cpu_to_le32(type), .data = cpu_to_le32(data_len) };
	u8 *at = record + sizeof(h);

	BUILD_BUG_ON(sizeof(h) != GB_CMJ_HEADER);
	h.key = put_text(&at, n->key, n->key_chars);
	h.name = put_text(&at, n->name, n->name_chars);
	if (data_len)
		memcpy(at, data, data_len);
	memcpy(record, &h, sizeof(h));
	h.crc = in_group ? 0 : cpu_to_le32(checksum(record, at + data_len - record));
	memcpy(record, &h, sizeof(h));
}

void gb_cmj_seal_group(u8 *group, size_t len)
{
	struct head h = { .mark = cpu_to_le32(MARK), .type = cpu_to_le32(GB_CMJ_GROUP), .data = cpu_to_le32((u32)(len - GB_CMJ_HEADER)) };

	memcpy(group, &h, sizeof(h));
	h.crc = cpu_to_le32(checksum(group, len));
	memcpy(group, &h, sizeof(h));
}

/* ---- A whole file ---- */

static int write_at_end(struct file *file, const void *data, size_t len)
{
	loff_t pos = i_size_read(file_inode(file));
	const u8 *from = data;
	ssize_t n;

	while (len) {
		n = kernel_write(file, from, len, &pos);
		if (n <= 0)
			return n < 0 ? (int)n : -EIO;
		from += n;
		len -= n;
	}
	return 0;
}

static void write_out(struct gb_cmj_writer *w, const void *data, size_t len)
{
	if (!w->rc)
		w->rc = write_at_end(w->file, data, len);
}

static void start(struct gb_cmj_writer *w, struct file *file)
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

void gb_cmj_put(struct gb_cmj_writer *w, const struct gb_cmj_names *n, u32 type, const void *data, u32 data_len)
{
	const size_t length = gb_cmj_length(n, data_len);
	u8 *big;

	w->size += length;
	if (w->rc || !w->file)
		return;
	if (length > AT_ONCE - w->len) {
		write_out(w, w->buf, w->len);
		w->len = 0;
	}
	if (length <= AT_ONCE) {
		gb_cmj_fill(w->buf + w->len, n, type, data, data_len, false);
		w->len += length;
		return;
	}
	big = kvmalloc(length, GFP_KERNEL);
	if (big) {
		gb_cmj_fill(big, n, type, data, data_len, false);
		write_out(w, big, length);
	} else {
		w->rc = -ENOMEM;
	}
	kvfree(big);
}

static int finish(struct gb_cmj_writer *w)
{
	if (w->buf)
		write_out(w, w->buf, w->len);
	kvfree(w->buf);
	w->buf = NULL;
	return w->rc;
}

/* The file @from takes the place of @to, in one step. */
static int replace(const char *from, const char *to)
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

/* ---- The thread that writes ---- */

/* Under @io: what came in goes into the file. When that fails, it waits for the next time. */
static int write_pending(struct gb_cmj *j)
{
	u8 *data, *both = NULL;
	size_t len, room;
	int rc;

	mutex_lock(&j->pending_lock);
	data = j->pending;
	len = j->len;
	room = j->room;
	j->pending = NULL;
	j->len = j->room = 0;
	mutex_unlock(&j->pending_lock);
	rc = len ? write_at_end(j->file, data, len) : 0;
	if (!rc) {
		j->good += len;
		mutex_lock(&j->pending_lock);
		j->written = j->taken - j->len;
		if (!j->pending && room) { /* the next ones have a place */
			j->pending = data;
			j->room = room;
			data = NULL;
		}
		mutex_unlock(&j->pending_lock);
		kvfree(data);
		return 0;
	}
	if (vfs_truncate(&j->file->f_path, j->good)) /* half a record in the middle would stop nobody, but it is of no use */
		pr_warn_ratelimited("glassbone: cannot cut a registry journal\n");
	mutex_lock(&j->pending_lock);
	if (len + j->len <= PENDING_MOST)
		both = kvmalloc(len + j->len, GFP_KERNEL);
	if (both) {
		memcpy(both, data, len);
		if (j->len)
			memcpy(both + len, j->pending, j->len);
	}
	j->behind |= !both;
	kvfree(j->pending);
	j->pending = both;
	j->len = j->room = both ? len + j->len : 0;
	mutex_unlock(&j->pending_lock);
	kvfree(data);
	pr_warn_ratelimited("glassbone: cannot write to a registry journal (%d), trying again\n", rc);
	return rc;
}

/* The state into the file beside the journal. The registry is locked. @covered: the changes that are in it */
static int write_state(struct gb_cmj *j, const char *path, u64 *covered)
{
	struct file *file = filp_open(path, O_RDWR | O_CREAT | O_TRUNC | O_LARGEFILE, FILE_MODE);
	struct gb_cmj_writer w;
	int rc;

	if (IS_ERR(file))
		return PTR_ERR(file);
	mutex_lock(&j->pending_lock);
	*covered = j->taken;
	mutex_unlock(&j->pending_lock);
	start(&w, file);
	j->state(&w, j->context);
	rc = finish(&w);
	filp_close(file, NULL);
	return rc;
}

static int sync_path(const char *path)
{
	struct file *file = filp_open(path, O_RDWR | O_LARGEFILE, 0);
	int rc = PTR_ERR_OR_ZERO(file);

	if (!rc) {
		rc = vfs_fsync(file, 0);
		filp_close(file, NULL);
	}
	return rc;
}

/* The new file is the journal from now on. What it does not cover yet stays in memory. */
static int take_new_file(struct gb_cmj *j, const char *path, u64 covered)
{
	struct file *file;
	int rc = sync_path(path);
	u64 first;

	if (!rc)
		rc = replace(path, j->path);
	if (rc)
		return rc;
	file = filp_open(j->path, O_RDWR | O_LARGEFILE, 0);
	if (IS_ERR(file))
		return PTR_ERR(file); /* the old one is open, but nobody will find it: the next time makes another */
	filp_close(j->file, NULL);
	j->file = file;
	j->good = i_size_read(file_inode(file));
	mutex_lock(&j->pending_lock);
	first = j->taken - j->len;
	if (covered > first) {
		j->len -= covered - first;
		memmove(j->pending, j->pending + (covered - first), j->len);
	}
	j->written = j->taken - j->len;
	WRITE_ONCE(j->behind, false);
	mutex_unlock(&j->pending_lock);
	return 0;
}

/* Under @io. @locked: the caller has the registry locked, else this takes the lock for as long as it needs it. */
static int write_anew(struct gb_cmj *j, bool locked)
{
	const loff_t before = j->good;
	char *path;
	u64 covered;
	int rc;

	if (!locked && !down_read_trylock(j->registry))
		return -EAGAIN;
	path = kasprintf(GFP_KERNEL, "%s" NEW_SUFFIX, j->path);
	rc = path ? write_state(j, path, &covered) : -ENOMEM;
	if (!locked)
		up_read(j->registry);
	if (!rc)
		rc = take_new_file(j, path, covered);
	if (rc && path)
		gb_file_unlink(path);
	kfree(path);
	j->tidy_at = max(TIDY_FROM, j->good * TIDY_SHARE);
	if (rc)
		pr_warn_ratelimited("glassbone: cannot write a registry journal anew (%d)\n", rc);
	else if (before > TIDY_FROM)
		pr_info("glassbone: a registry journal has %lld KB instead of %lld\n", j->good >> 10, before >> 10);
	return rc;
}

static void write_journal(struct work_struct *work)
{
	struct gb_cmj *j = container_of(to_delayed_work(work), struct gb_cmj, work);
	unsigned int again = 0;
	int rc = 0;

	mutex_lock(&j->io);
	if (write_pending(j))
		again = RETRY_MS;
	if (READ_ONCE(j->behind) || j->good > j->tidy_at) {
		gb_with_real_root()
			rc = write_anew(j, false);
		switch (rc) {
		case 0: again = 0; break;
		case -EAGAIN: again = LOCK_DELAY_MS; break;
		default: again = READ_ONCE(j->behind) ? RETRY_MS : again; break;
		}
	}
	mutex_unlock(&j->io);
	wake_up_all(&j->waiting);
	if (again && !READ_ONCE(j->closing))
		queue_delayed_work(writers, &j->work, msecs_to_jiffies(again));
}

/* ---- An open journal ---- */

int gb_cmj_init(void)
{
	writers = alloc_workqueue("gb_registry", WQ_UNBOUND | WQ_MEM_RECLAIM, 0);
	return writers ? 0 : -ENOMEM;
}

void gb_cmj_exit(void)
{
	if (writers)
		destroy_workqueue(writers);
	writers = NULL;
}

struct gb_cmj *gb_cmj_open(const char *path, struct rw_semaphore *registry, gb_cmj_state_fn state, const void *context)
{
	struct gb_cmj *j = kzalloc(sizeof(*j), GFP_KERNEL);

	if (!j)
		return ERR_PTR(-ENOMEM);
	kref_init(&j->refs);
	mutex_init(&j->io);
	mutex_init(&j->pending_lock);
	init_waitqueue_head(&j->waiting);
	INIT_DELAYED_WORK(&j->work, write_journal);
	j->registry = registry;
	j->state = state;
	j->context = context;
	j->path = kstrdup(path, GFP_KERNEL);
	j->file = j->path ? filp_open(path, O_RDWR | O_CREAT | O_LARGEFILE, FILE_MODE) : ERR_PTR(-ENOMEM);
	if (IS_ERR(j->file)) {
		const int rc = PTR_ERR(j->file);

		kfree(j->path);
		kfree(j);
		return ERR_PTR(rc);
	}
	return j;
}

struct file *gb_cmj_file(struct gb_cmj *j)
{
	return j->file;
}

int gb_cmj_ready(struct gb_cmj *j, bool anew)
{
	struct gb_cmj_writer count;
	int rc = 0;

	mutex_lock(&j->io);
	j->good = i_size_read(file_inode(j->file));
	if (!anew && j->good > TIDY_FROM) {
		start(&count, NULL);
		j->state(&count, j->context);
		anew = j->good > count.size * TIDY_SHARE;
	}
	if (anew)
		rc = write_anew(j, true);
	else
		j->tidy_at = max(TIDY_FROM, j->good * TIDY_SHARE);
	mutex_unlock(&j->io);
	return rc;
}

/* Under @pending_lock: room for @bytes behind what is there, which count as taken */
static u8 *more_room(struct gb_cmj *j, size_t bytes)
{
	size_t room = max_t(size_t, j->room, PENDING_FIRST);
	u8 *buf;

	while (room < j->len + bytes)
		room *= 2;
	if (room != j->room) {
		buf = room <= PENDING_MOST ? kvmalloc(room, GFP_KERNEL) : NULL;
		if (!buf)
			return NULL;
		if (j->len)
			memcpy(buf, j->pending, j->len);
		kvfree(j->pending);
		j->pending = buf;
		j->room = room;
	}
	buf = j->pending + j->len;
	j->len += bytes;
	j->taken += bytes;
	return buf;
}

static void lost_one(struct gb_cmj *j)
{
	j->behind = true;
	pr_warn_ratelimited("glassbone: a registry journal is written anew, it missed a change\n");
}

void gb_cmj_append(struct gb_cmj *j, const struct gb_cmj_names *n, u32 type, const void *data, u32 data_len)
{
	u8 *record;

	mutex_lock(&j->pending_lock);
	record = more_room(j, gb_cmj_length(n, data_len));
	if (record)
		gb_cmj_fill(record, n, type, data, data_len, false);
	else
		lost_one(j);
	mutex_unlock(&j->pending_lock);
	queue_delayed_work(writers, &j->work, msecs_to_jiffies(WRITE_DELAY_MS));
}

void gb_cmj_append_group(struct gb_cmj *j, const u8 *group, size_t len)
{
	u8 *room;

	mutex_lock(&j->pending_lock);
	room = group ? more_room(j, len) : NULL;
	if (room)
		memcpy(room, group, len);
	else
		lost_one(j);
	mutex_unlock(&j->pending_lock);
	queue_delayed_work(writers, &j->work, msecs_to_jiffies(WRITE_DELAY_MS));
}

static void free_journal(struct kref *refs)
{
	struct gb_cmj *j = container_of(refs, struct gb_cmj, refs);

	filp_close(j->file, NULL);
	kvfree(j->pending);
	kfree(j->path);
	kfree(j);
}

struct gb_cmj *gb_cmj_get(struct gb_cmj *j)
{
	kref_get(&j->refs);
	return j;
}

void gb_cmj_put_ref(struct gb_cmj *j)
{
	kref_put(&j->refs, free_journal);
}

void gb_cmj_close(struct gb_cmj *j)
{
	WRITE_ONCE(j->closing, true);
	cancel_delayed_work_sync(&j->work);
	mutex_lock(&j->io);
	if ((write_pending(j) || j->behind) && write_anew(j, true))
		pr_err("glassbone: the last changes of the registry are lost\n");
	mutex_unlock(&j->io);
	wake_up_all(&j->waiting);
	gb_cmj_put_ref(j);
}

static bool is_written(const struct gb_cmj *j, u64 until)
{
	return !READ_ONCE(j->behind) && READ_ONCE(j->written) >= until;
}

int gb_cmj_flush(struct gb_cmj *j)
{
	u64 until;
	int rc = -EIO;

	mutex_lock(&j->pending_lock);
	until = j->taken;
	mutex_unlock(&j->pending_lock);
	if (!is_written(j, until) && !READ_ONCE(j->closing)) {
		mod_delayed_work(writers, &j->work, 0);
		wait_event_timeout(j->waiting, is_written(j, until) || READ_ONCE(j->closing), msecs_to_jiffies(RETRY_MS));
	}
	mutex_lock(&j->io);
	if (is_written(j, until))
		rc = vfs_fsync(j->file, 0);
	mutex_unlock(&j->io);
	return rc;
}
