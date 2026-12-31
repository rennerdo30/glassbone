// SPDX-License-Identifier: GPL-2.0-only
/*
 * The pages of files that belong to the file system of a driver, like files of the network.
 *
 * On Windows the cache manager and the memory manager share the pages of a file. Here a stream is a file in a file system of Linux
 * without a mount point, and Linux does the rest: it finds pages, reads ahead, writes later, and maps them into programs. What it
 * misses it gets from the driver by paging requests (IRP_PAGING_IO).
 *
 * A stream lives as long as somebody uses it, a cache of the driver or a section, and until everything is written. It has a
 * reference to one File object of the driver, which therefore hears of the close of its file only then. The driver knows that.
 *
 * Order of locks: those of the driver's file, then the page. A program that touches a mapped page has only the page. So a paging
 * request may not take the locks of the file, and does not in Windows' drivers either. Who writes late takes them before
 * it looks for pages, by the callbacks that the driver has for that.
 *
 * Not done: the driver does not hear of the valid length of the data when the late writer has written.
 */
#include <linux/backing-dev.h>
#include <linux/completion.h>
#include <linux/delay.h>
#include <linux/file.h>
#include <linux/fs_context.h>
#include <linux/module.h>
#include <linux/mount.h>
#include <linux/pagemap.h>
#include <linux/pseudo_fs.h>
#include <linux/slab.h>
#include <linux/statfs.h>
#include <linux/version.h>
#include <linux/writeback.h>

#include "nt_exports_internal.h"
#include "nt_fsrtl.h"
#include "nt_image.h"
#include "nt_stream.h"

#define STREAM_FS_MAGIC      0x47425354 /* "GBST" */
#define PAGES_TO_READ        64U        /* in one request */
#define PAGES_TO_WRITE       64U
#define WRITE_AFTER          HZ
#define WRITE_TRIES          10U
#define EXIT_PATIENCE        (10 * HZ)
#define FILE_STANDARD_INFO   5U
#define FILE_END_OF_FILE_INFO 20U

DEFINE_MUTEX(gb_stream_lock);
static LIST_HEAD(streams);
static struct vfsmount *stream_mount;
static struct workqueue_struct *stream_wq;
static DECLARE_COMPLETION(stream_fs_gone);

/* ---- Requests ---- */

/* The last reference to a file can send a request to the driver, which our caller may not be ready for. */
struct late_release {
	struct work_struct work;
	PVOID file;
};

static void release_late(struct work_struct *work)
{
	struct late_release *r = container_of(work, struct late_release, work);

	gb_ob_dereference(r->file);
	kfree(r);
}

static void let_go_of_file(PVOID file)
{
	struct late_release *r;

	if (!file)
		return;
	r = kmalloc(sizeof(*r), GFP_KERNEL | __GFP_NOFAIL);
	INIT_WORK(&r->work, release_late);
	r->file = file;
	queue_work(stream_wq, &r->work);
}

static PVOID file_for_requests(struct gb_stream *s)
{
	PVOID file;

	spin_lock(&s->lock);
	file = s->file;
	if (file)
		gb_ob_reference(file);
	spin_unlock(&s->lock);
	return file;
}

static void request_is_over(struct gb_stream *s, PVOID file)
{
	bool more;

	spin_lock(&s->lock);
	more = s->file == file; /* the stream has a reference too, so this is not the last one */
	if (more)
		gb_ob_dereference(file);
	spin_unlock(&s->lock);
	if (!more)
		let_go_of_file(file);
}

/* @done: how much the driver has moved */
static NTSTATUS gb_stream_move_pages(struct gb_stream *s, bool write, loff_t at, struct page *const *pages, u32 count, u64 *done)
{
	struct gb_fs_request r = {
		.sl.MajorFunction = write ? IRP_MJ_WRITE : IRP_MJ_READ,
		.sl.Parameters.ReadWrite = { .Length = count * PAGE_SIZE, .ByteOffset = at },
		.flags = IRP_PAGING_IO | IRP_NOCACHE | IRP_SYNCHRONOUS_PAGING_IO,
	};
	PVOID file = file_for_requests(s);
	NTSTATUS st = STATUS_INSUFFICIENT_RESOURCES;

	*done = 0;
	if (!file)
		return STATUS_FILE_CLOSED;
	r.mdl = gb_nt_describe_pages(pages, count);
	if (r.mdl) {
		st = gb_fs_ask(file, &r, done);
		gb_nt_free_mdl(r.mdl);
	}
	request_is_over(s, file);
	return st;
}

/* The pages are locked. Behind the end of the file there are zeros. */
static NTSTATUS fill_pages(struct gb_stream *s, loff_t at, struct page *const *pages, u32 count)
{
	u64 done;
	NTSTATUS st = gb_stream_move_pages(s, false, at, pages, count, &done);
	u32 i;

	if (st == STATUS_END_OF_FILE) {
		st = STATUS_SUCCESS;
		done = 0;
	}
	if (!NT_SUCCESS(st)) {
		s->read_error = st;
		return st;
	}
	for (i = 0; i < count; i++) {
		const u64 start = (u64)i * PAGE_SIZE;

		if (done < start + PAGE_SIZE)
			zero_user_segment(pages[i], done > start ? done - start : 0, PAGE_SIZE);
		flush_dcache_page(pages[i]);
	}
	return STATUS_SUCCESS;
}

NTSTATUS gb_stream_read_page(struct gb_stream *s, struct folio *folio)
{
	struct page *page = folio_page(folio, 0);
	const NTSTATUS st = fill_pages(s, folio_pos(folio), &page, 1);

	if (NT_SUCCESS(st))
		folio_mark_uptodate(folio);
	return st;
}

static int stream_read_folio(struct file *file, struct folio *folio)
{
	const NTSTATUS st = gb_stream_read_page(folio->mapping->host->i_private, folio);

	(void)file;
	folio_unlock(folio);
	return NT_SUCCESS(st) ? 0 : -EIO;
}

static void stream_readahead(struct readahead_control *rac)
{
	struct gb_stream *s = rac->mapping->host->i_private;
	struct page *pages[PAGES_TO_READ];
	struct folio *folio;
	u32 count, i;

	do {
		loff_t at = readahead_pos(rac);

		for (count = 0; count < ARRAY_SIZE(pages) && (folio = readahead_folio(rac)); count++)
			pages[count] = folio_page(folio, 0);
		if (count) {
			const bool there = NT_SUCCESS(fill_pages(s, at, pages, count));

			for (i = 0; i < count; i++) {
				if (there)
					folio_mark_uptodate(page_folio(pages[i]));
				folio_unlock(page_folio(pages[i]));
			}
		}
	} while (count == ARRAY_SIZE(pages));
}

/* ---- Writing ---- */

struct write_job {
	struct gb_stream *s;
	struct writeback_control *wbc;
	struct page *pages[PAGES_TO_WRITE]; /* that follow each other */
	loff_t at;
	u32 count;
};

/* Somebody has a lock there, or the driver is busy: these stay changed, and the next round tries again. */
static bool is_for_later(NTSTATUS st)
{
	return st == STATUS_FILE_LOCK_CONFLICT || st == STATUS_CANT_WAIT || st == STATUS_INSUFFICIENT_RESOURCES;
}

static void write_batch(struct write_job *job)
{
	u64 done;
	NTSTATUS st;
	u32 i;

	if (!job->count)
		return;
	st = gb_stream_move_pages(job->s, true, job->at, job->pages, job->count, &done);
	if (!NT_SUCCESS(st)) {
		job->s->error = st;
		pr_warn_ratelimited("glassbone: %u pages of a file at %llx could not be written: 0x%08x\n", job->count, job->at,
				    (u32)st);
		if (!is_for_later(st))
			mapping_set_error(job->s->inode->i_mapping, -EIO);
	}
	for (i = 0; i < job->count; i++) {
		struct folio *folio = page_folio(job->pages[i]);

		if (is_for_later(st))
			folio_redirty_for_writepage(job->wbc, folio);
		folio_end_writeback(folio);
		folio_put(folio);
	}
	job->count = 0;
}

static int write_page(struct folio *folio, struct writeback_control *wbc, void *arg)
{
	struct write_job *job = arg;
	const loff_t at = folio_pos(folio), end = i_size_read(job->s->inode);

	(void)wbc;
	if (at >= end) { /* the file has become shorter */
		folio_unlock(folio);
		return 0;
	}
	if (end - at < PAGE_SIZE)
		folio_zero_segment(folio, end - at, PAGE_SIZE);
	if (job->count == ARRAY_SIZE(job->pages) || (job->count && at != job->at + (loff_t)job->count * PAGE_SIZE))
		write_batch(job);
	if (!job->count)
		job->at = at;
	folio_get(folio);
	folio_start_writeback(folio);
	folio_unlock(folio);
	job->pages[job->count++] = folio_page(folio, 0);
	return 0;
}

static void write_pages(struct write_job *job)
{
	struct address_space *mapping = job->s->inode->i_mapping;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 10, 0)
	struct folio *folio = NULL;
	int err = 0;

	while ((folio = writeback_iter(mapping, job->wbc, folio, &err)))
		write_page(folio, job->wbc, job);
#else
	write_cache_pages(mapping, job->wbc, write_page, job);
#endif
	write_batch(job);
}

/* Somebody waits for it. */
static void write_now(void *arg)
{
	struct write_job *job = arg;
	PVOID file = file_for_requests(job->s);
	struct gb_fs_hold hold;

	if (!file)
		return;
	if (gb_fs_acquire(&hold, file, GB_FS_FLUSH, 0)) {
		write_pages(job);
		gb_fs_release(&hold);
	}
	request_is_over(job->s, file);
}

static bool call_back(PVOID routine, PVOID context, bool acquire)
{
	struct gb_driver_scope scope;
	bool yes;

	if (!routine)
		return true;
	if (!gb_driver_callback_enter(&scope, routine))
		return false;
	yes = (u8)gb_win64_call2(routine, (uintptr_t)context, 1 /* Wait */) || !acquire;
	gb_driver_scope_leave(&scope);
	return yes;
}

/*
 * Nobody waits for it: a thread of the system. What the driver's callbacks get lives as long as the file is open, so the stream may
 * not let go of the file meanwhile. When it has, nothing is left to write.
 */
static void write_later(void *arg)
{
	struct write_job *job = arg;
	struct gb_stream *s = job->s;
	PVOID file = file_for_requests(s), context;
	struct gb_cache_callbacks callbacks;
	struct gb_fs_hold hold;
	bool has_callbacks;

	if (!file)
		return;
	spin_lock(&s->lock);
	has_callbacks = s->has_callbacks;
	callbacks = s->callbacks;
	context = s->context;
	spin_unlock(&s->lock);
	if (has_callbacks) {
		if (call_back(callbacks.acquire_for_lazy_write, context, true)) {
			write_pages(job);
			call_back(callbacks.release_from_lazy_write, context, false);
		}
	} else if (gb_fs_acquire(&hold, file, GB_FS_LATE_WRITER, i_size_read(s->inode))) {
		write_pages(job);
		gb_fs_release(&hold);
	}
	request_is_over(s, file);
}

static int stream_writepages(struct address_space *mapping, struct writeback_control *wbc)
{
	struct write_job *job = kmalloc(sizeof(*job), GFP_KERNEL);

	if (!job)
		return -ENOMEM;
	job->s = mapping->host->i_private;
	job->wbc = wbc;
	job->count = 0;
	if (current->flags & PF_WQ_WORKER)
		gb_on_system_worker(write_later, job);
	else
		gb_on_worker(write_now, job);
	kfree(job);
	return 0; /* gb_stream_flush() tells what went wrong */
}

static const struct address_space_operations stream_pages_ops = {
	.read_folio = stream_read_folio,
	.readahead = stream_readahead,
	.writepages = stream_writepages,
	.dirty_folio = filemap_dirty_folio,
	.migrate_folio = filemap_migrate_folio,
};

NTSTATUS gb_stream_flush(struct gb_stream *s, loff_t from, loff_t last)
{
	const int err = filemap_write_and_wait_range(s->inode->i_mapping, from, last);
	const NTSTATUS st = xchg(&s->error, STATUS_SUCCESS);

	return !NT_SUCCESS(st) ? st : err ? STATUS_UNEXPECTED_IO_ERROR : STATUS_SUCCESS;
}

static void lazy_work(struct work_struct *work)
{
	struct gb_stream *s = container_of(to_delayed_work(work), struct gb_stream, lazy);

	filemap_fdatawrite(s->inode->i_mapping);
	if (mapping_tagged(s->inode->i_mapping, PAGECACHE_TAG_DIRTY))
		gb_stream_is_dirty(s);
	iput(s->inode);
}

void gb_stream_is_dirty(struct gb_stream *s)
{
	if (s->writes_only_when_asked || delayed_work_pending(&s->lazy))
		return;
	ihold(s->inode);
	if (!queue_delayed_work(stream_wq, &s->lazy, WRITE_AFTER))
		iput(s->inode);
}

void gb_stream_set_size(struct gb_stream *s, loff_t size)
{
	const loff_t before = i_size_read(s->inode);

	if (size == before)
		return;
	i_size_write(s->inode, size);
	s->cached_size = size;
	if (size > before)
		pagecache_isize_extended(s->inode, before, size);
	else
		truncate_pagecache(s->inode, size);
}

/* ---- The life of a stream ---- */

struct gb_stream *gb_stream_get(const struct gb_section_pointers *at)
{
	struct gb_stream *s = NULL;

	if (!at)
		return NULL;
	mutex_lock(&gb_stream_lock);
	s = at->data_section;
	if (s)
		ihold(s->inode);
	mutex_unlock(&gb_stream_lock);
	return s;
}

void gb_stream_put(struct gb_stream *s)
{
	if (s)
		iput(s->inode);
}

static void tell_waiting(struct gb_uninitialize_event *waiting)
{
	while (waiting) {
		struct gb_uninitialize_event *next = waiting->next; /* it may be gone as soon as it is set */

		gb_ke_set_event(&waiting->event);
		waiting = next;
	}
}

/* With the lock: nobody finds it any more. */
static void take_away(struct gb_stream *s)
{
	struct gb_section_pointers *at = s->at;

	s->at = NULL;
	at->data_section = NULL;
	at->shared_cache_map = NULL;
	at->image_section = NULL;
	list_del_init(&s->node);
}

/* After that, without the lock */
static void end_stream(struct gb_stream *s, bool close_at_once)
{
	PVOID file;

	truncate_inode_pages(s->inode->i_mapping, 0);
	spin_lock(&s->lock);
	file = s->file;
	s->file = NULL;
	spin_unlock(&s->lock);
	if (close_at_once && file)
		gb_ob_dereference(file);
	else
		let_go_of_file(file);
	clear_nlink(s->inode); /* Linux does not keep it */
	iput(s->inode);
}

static void settle_work(struct work_struct *work)
{
	struct gb_stream *s = container_of(work, struct gb_stream, settle);
	struct gb_uninitialize_event *waiting = NULL;
	unsigned int tries;
	bool over = false;

	for (tries = 0; tries < WRITE_TRIES; tries++) {
		filemap_write_and_wait(s->inode->i_mapping);
		if (!mapping_tagged(s->inode->i_mapping, PAGECACHE_TAG_DIRTY))
			break;
		msleep(jiffies_to_msecs(WRITE_AFTER)); /* the driver was busy */
	}
	mutex_lock(&gb_stream_lock);
	waiting = xchg(&s->waiting, NULL);
	if (s->at && list_empty(&s->caches)) {
		s->at->shared_cache_map = NULL;
		s->has_callbacks = false;
		over = !s->users;
		if (over)
			take_away(s);
	}
	mutex_unlock(&gb_stream_lock);
	tell_waiting(waiting);
	if (over)
		end_stream(s, true);
	iput(s->inode);
}

void gb_stream_settle_later(struct gb_stream *s)
{
	ihold(s->inode);
	if (!queue_work(stream_wq, &s->settle))
		iput(s->inode);
}

bool gb_stream_end_now(struct gb_stream *s, bool close_at_once)
{
	struct gb_uninitialize_event *waiting = NULL;
	bool over = false, used;

	if (!gb_stream_forget_image(s) || READ_ONCE(s->users))
		return false;
	gb_stream_flush(s, 0, LLONG_MAX);
	mutex_lock(&gb_stream_lock);
	used = s->users;
	if (!used && s->at) {
		waiting = xchg(&s->waiting, NULL);
		take_away(s);
		over = true;
	}
	mutex_unlock(&gb_stream_lock);
	tell_waiting(waiting);
	if (over)
		end_stream(s, close_at_once);
	return !used;
}

void gb_stream_detach(struct gb_stream *s)
{
	mutex_lock(&gb_stream_lock);
	if (!--s->users && s->at)
		gb_stream_settle_later(s);
	mutex_unlock(&gb_stream_lock);
}

void gb_stream_change_file(struct gb_stream *s, PVOID file)
{
	PVOID before;

	gb_ob_reference(file);
	spin_lock(&s->lock);
	before = s->file;
	s->file = file;
	s->file_writes = ((const FILE_OBJECT *)file)->write_access;
	spin_unlock(&s->lock);
	let_go_of_file(before);
}

static const struct file_operations stream_file_ops;

static struct gb_stream *make_stream(PVOID file, struct gb_section_pointers *at)
{
	struct gb_stream *s = kzalloc(sizeof(*s), GFP_KERNEL_ACCOUNT);
	struct inode *inode = s ? new_inode(stream_mount->mnt_sb) : NULL;

	if (!inode) {
		kfree(s);
		return NULL;
	}
	inode->i_private = s;
	inode->i_ino = get_next_ino();
	inode->i_mode = S_IFREG | 0777;
	inode->i_fop = &stream_file_ops;
	inode->i_mapping->a_ops = &stream_pages_ops;
	mapping_set_gfp_mask(inode->i_mapping, GFP_HIGHUSER_MOVABLE);
	inode_fake_hash(inode); /* only of those does Linux write the changed pages */
	s->inode = inode;
	s->at = at;
	INIT_LIST_HEAD(&s->caches);
	spin_lock_init(&s->lock);
	INIT_DELAYED_WORK(&s->lazy, lazy_work);
	INIT_WORK(&s->settle, settle_work);
	gb_ob_reference(file);
	s->file = file;
	s->file_writes = ((const FILE_OBJECT *)file)->write_access;
	at->data_section = s;
	list_add(&s->node, &streams);
	return s;
}

NTSTATUS gb_stream_attach(PVOID file, struct gb_stream **out, bool *is_new)
{
	const FILE_OBJECT *fo = file;
	struct gb_section_pointers *at = fo->section_object_pointer;
	struct gb_stream *s;
	bool better = false;

	*is_new = false;
	if (!at)
		return STATUS_INVALID_FILE_FOR_SECTION;
	mutex_lock(&gb_stream_lock);
	s = at->data_section;
	if (!s) {
		s = make_stream(file, at);
		*is_new = true;
	} else {
		better = fo->write_access && !s->file_writes;
	}
	if (s)
		s->users++;
	mutex_unlock(&gb_stream_lock);
	if (better) /* changes have to be written with a file that was opened for that */
		gb_stream_change_file(s, file);
	*out = s;
	return s ? STATUS_SUCCESS : STATUS_INSUFFICIENT_RESOURCES;
}

/* ---- Files of Linux ---- */

struct gb_stream *gb_stream_of_file(const struct file *file)
{
	return stream_mount && file_inode(file)->i_sb == stream_mount->mnt_sb ? file_inode(file)->i_private : NULL;
}

struct file *gb_stream_new_file(struct gb_stream *s, int flags, const struct file_operations *ops)
{
	struct file *file;

	ihold(s->inode);
	file = alloc_file_pseudo(s->inode, stream_mount, "gb_stream", flags | O_LARGEFILE | O_NOATIME, ops);
	if (IS_ERR(file))
		iput(s->inode);
	return file;
}

/* The loader opens the file of a program once more. */
static int stream_file_open(struct inode *inode, struct file *file)
{
	struct gb_stream *s = inode->i_private;
	int err = -ESTALE;

	(void)file;
	mutex_lock(&gb_stream_lock);
	if (s->at) {
		s->users++;
		err = 0;
	}
	mutex_unlock(&gb_stream_lock);
	return err;
}

static int stream_file_release(struct inode *inode, struct file *file)
{
	(void)file;
	gb_stream_detach(inode->i_private);
	return 0;
}

void gb_stream_has_image(struct file *file)
{
	struct gb_stream *s = gb_stream_of_file(file);

	if (!s)
		return;
	mutex_lock(&gb_stream_lock);
	if (s->at)
		s->at->image_section = s;
	mutex_unlock(&gb_stream_lock);
}

bool gb_stream_forget_image(struct gb_stream *s)
{
	if (gb_image_runs(s->inode))
		return false;
	mutex_lock(&gb_stream_lock);
	if (s->at)
		s->at->image_section = NULL;
	mutex_unlock(&gb_stream_lock);
	return true;
}

void gb_stream_has_new_data(struct gb_stream *s)
{
	inode_set_mtime_to_ts(s->inode, inode_set_ctime_current(s->inode));
}

static int stream_fsync(struct file *file, loff_t from, loff_t last, int only_data)
{
	(void)only_data;
	return file_write_and_wait_range(file, from, last);
}

static const struct file_operations stream_file_ops = {
	.open = stream_file_open,
	.release = stream_file_release,
	.llseek = generic_file_llseek,
	.read_iter = generic_file_read_iter,
	.mmap = generic_file_mmap,
	.fsync = stream_fsync,
};

static NTSTATUS ask_for_size(PVOID file, loff_t *size)
{
	FILE_STANDARD_INFORMATION info = { };
	struct gb_fs_request r = {
		.sl.MajorFunction = IRP_MJ_QUERY_INFORMATION,
		.sl.Parameters.Query = { .Length = sizeof(info), .InformationClass = FILE_STANDARD_INFO },
		.buffer = &info,
	};
	u64 bytes;
	const NTSTATUS st = gb_fs_ask(file, &r, &bytes);

	*size = info.EndOfFile.QuadPart;
	return st;
}

NTSTATUS gb_stream_extend(struct gb_stream *s, u64 wanted, u64 *size)
{
	LARGE_INTEGER end = { .QuadPart = wanted };
	PVOID file = file_for_requests(s);
	const struct gb_fs_request r = {
		.sl.MajorFunction = IRP_MJ_SET_INFORMATION,
		.sl.Parameters.SetFile = { .Length = sizeof(end), .FileInformationClass = FILE_END_OF_FILE_INFO, .FileObject = file },
		.buffer = &end,
	};
	NTSTATUS st;

	if (!file)
		return STATUS_FILE_CLOSED;
	st = gb_fs_ask(file, &r, NULL);
	request_is_over(s, file);
	if (NT_SUCCESS(st))
		gb_stream_set_size(s, wanted);
	*size = wanted;
	return st;
}

struct section_job {
	PVOID file;
	struct file *result;
};

static void open_for_section(void *arg)
{
	struct section_job *job = arg;
	const FILE_OBJECT *fo = job->file;
	struct gb_fs_hold hold;
	struct gb_stream *s;
	loff_t size;
	bool is_new;

	if (!gb_fs_acquire(&hold, job->file, GB_FS_SECTION, fo->write_access ? NT_PAGE_READWRITE : NT_PAGE_READONLY))
		return;
	if (NT_SUCCESS(gb_stream_attach(job->file, &s, &is_new))) {
		if (is_new && NT_SUCCESS(ask_for_size(job->file, &size)))
			gb_stream_set_size(s, size);
		job->result = gb_stream_new_file(s, fo->write_access ? O_RDWR : O_RDONLY, &stream_file_ops);
		if (IS_ERR(job->result)) {
			job->result = NULL;
			gb_stream_detach(s);
		}
	}
	gb_fs_release(&hold);
}

struct file *gb_stream_file_of(PVOID file)
{
	struct section_job job = { .file = file };

	if (((const FILE_OBJECT *)file)->section_object_pointer)
		gb_on_worker(open_for_section, &job);
	return job.result;
}

/* ---- The file system ---- */

static void stream_evict(struct inode *inode)
{
	truncate_inode_pages_final(&inode->i_data);
	clear_inode(inode);
	kfree(inode->i_private);
}

static const struct super_operations stream_super_ops = {
	.statfs = simple_statfs,
	.evict_inode = stream_evict,
};

static int stream_fs_context(struct fs_context *fc)
{
	struct pseudo_fs_context *ctx = init_pseudo(fc, STREAM_FS_MAGIC);

	if (!ctx)
		return -ENOMEM;
	ctx->ops = &stream_super_ops;
	fc->s_iflags &= ~SB_I_NOEXEC;       /* programs can be there */
	fc->s_iflags |= SB_I_STABLE_WRITES; /* a page does not change while the driver sends it */
	return 0;
}

static void stream_kill_super(struct super_block *sb)
{
	kill_anon_super(sb);
	complete(&stream_fs_gone);
}

static struct file_system_type stream_fs = {
	.name = "glassbone-stream",
	.init_fs_context = stream_fs_context,
	.kill_sb = stream_kill_super,
};

int gb_stream_init(void)
{
	struct vfsmount *mount;
	int err;

	stream_wq = alloc_workqueue("glassbone_stream", WQ_UNBOUND | WQ_MEM_RECLAIM, 0);
	if (!stream_wq)
		return -ENOMEM;
	mount = kern_mount(&stream_fs);
	err = PTR_ERR_OR_ZERO(mount);
	if (!err) {
		err = super_setup_bdi(mount->mnt_sb);
		if (err)
			kern_unmount(mount);
	}
	if (err) {
		destroy_workqueue(stream_wq);
		stream_wq = NULL;
		return err;
	}
	stream_mount = mount;
	return 0;
}

void gb_stream_end_all(void)
{
	unsigned int left = 0;
	struct gb_stream *s;

	if (!stream_wq)
		return;
	flush_delayed_fput();
	mutex_lock(&gb_stream_lock);
	list_for_each_entry(s, &streams, node)
		gb_stream_settle_later(s);
	mutex_unlock(&gb_stream_lock);
	flush_workqueue(stream_wq);
	do { /* the rest are caches that a driver has forgotten */
		mutex_lock(&gb_stream_lock);
		s = NULL;
		list_for_each_entry(s, &streams, node)
			if (!list_empty(&s->caches))
				break;
		if (list_entry_is_head(s, &streams, node))
			s = NULL;
		else
			ihold(s->inode);
		mutex_unlock(&gb_stream_lock);
		if (s) {
			left++;
			gb_cache_forget_all(s);
			gb_stream_settle_later(s);
			gb_stream_put(s);
		}
	} while (s);
	flush_workqueue(stream_wq);
	if (left)
		pr_warn("glassbone: drivers have left %u files in the cache\n", left);
}

void gb_stream_exit(void)
{
	if (!stream_mount)
		return;
	kern_unmount(stream_mount);
	flush_delayed_fput();
	while (!wait_for_completion_timeout(&stream_fs_gone, EXIT_PATIENCE))
		pr_warn("glassbone: somebody still has a file of a driver mapped; waiting for that\n");
	stream_mount = NULL;
	destroy_workqueue(stream_wq);
	stream_wq = NULL;
}
