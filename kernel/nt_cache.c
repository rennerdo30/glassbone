// SPDX-License-Identifier: GPL-2.0-only
/*
 * The cache manager for file systems of drivers. A File object that caches has one of the caches of its file. The pages, and how
 * they get to the driver and back, are in nt_stream.c.
 *
 * Functions that raise an exception return the status of it in the upper half. The part in seh_entry.S raises it.
 */
#include <linux/backing-dev.h>
#include <linux/file.h>
#include <linux/pagemap.h>
#include <linux/slab.h>
#include <linux/uio.h>
#include <linux/writeback.h>

#include "nt_exports_internal.h"
#include "nt_fsrtl.h"
#include "nt_stream.h"

#define RAISE(st)                 ((u64)(u32)(st) << 32)
#define MOST_AT_ONCE              0x10000U /* a write of that size does not have to wait for others */
#define PURGE_UNINITIALIZE        0x01U    /* CcPurgeCacheSection */
#define PURGE_NOT_DIRTY           0x04U
#define PURGE_WITH_VIEWS          0x08U
#define COHERENCY_NO_PURGE        0x01U    /* CcCoherencyFlushAndPurgeCache */
#define STATUS_CACHE_PAGE_LOCKED  ((NTSTATUS)0x00000115L)

/* CC_FILE_SIZES */
struct file_sizes {
	s64 allocation, size, valid;
};

/* FILE_OBJECT.PrivateCacheMap */
struct cache {
	struct list_head node;
	struct gb_stream *stream;
	FILE_OBJECT *owner;
	struct file *file; /* knows how somebody reads: one after the other, or here and there */
};

/* What drivers call instead: see seh_entry.S */
void NTAPI gb_win64_cc_initialize(void);
void NTAPI gb_win64_cc_copy_read(void);
void NTAPI gb_win64_cc_async_copy_read(void);
void NTAPI gb_win64_cc_fast_copy_read(void);
void NTAPI gb_win64_cc_copy_write(void);
void NTAPI gb_win64_cc_fast_copy_write(void);
void NTAPI gb_win64_cc_zero_data(void);
void NTAPI gb_win64_cc_mdl_read(void);
void NTAPI gb_win64_cc_prepare_mdl_write(void);
u64 NTAPI gb_cc_initialize(FILE_OBJECT *fo, const struct file_sizes *sizes, BOOLEAN pin_access,
			   const struct gb_cache_callbacks *callbacks, PVOID context);
u64 NTAPI gb_cc_copy_read(FILE_OBJECT *fo, const LARGE_INTEGER *at, ULONG bytes, BOOLEAN wait, PVOID buffer,
			  IO_STATUS_BLOCK *iosb);
u64 NTAPI gb_cc_async_copy_read(FILE_OBJECT *fo, const LARGE_INTEGER *at, ULONG bytes, BOOLEAN wait, PVOID buffer,
				IO_STATUS_BLOCK *iosb, PETHREAD issuer, PVOID context);
u64 NTAPI gb_cc_fast_copy_read(FILE_OBJECT *fo, ULONG at, ULONG bytes, ULONG pages, PVOID buffer, IO_STATUS_BLOCK *iosb);
u64 NTAPI gb_cc_copy_write(FILE_OBJECT *fo, const LARGE_INTEGER *at, ULONG bytes, BOOLEAN wait, PVOID buffer);
u64 NTAPI gb_cc_fast_copy_write(FILE_OBJECT *fo, ULONG at, ULONG bytes, PVOID buffer);
u64 NTAPI gb_cc_zero_data(FILE_OBJECT *fo, const LARGE_INTEGER *from, const LARGE_INTEGER *end, BOOLEAN wait);
u64 NTAPI gb_cc_mdl_read(FILE_OBJECT *fo, const LARGE_INTEGER *at, ULONG bytes, PMDL *chain, IO_STATUS_BLOCK *iosb);
u64 NTAPI gb_cc_prepare_mdl_write(FILE_OBJECT *fo, const LARGE_INTEGER *at, ULONG bytes, PMDL *chain, IO_STATUS_BLOCK *iosb);

static const struct file_operations cache_file_ops = {
	.llseek = generic_file_llseek,
	.read_iter = generic_file_read_iter,
};

static struct gb_stream *stream_of(const FILE_OBJECT *fo)
{
	const struct cache *c = fo->private_cache_map;

	return c ? c->stream : NULL;
}

/* ---- The beginning and the end ---- */

u64 NTAPI gb_cc_initialize(FILE_OBJECT *fo, const struct file_sizes *sizes, BOOLEAN pin_access,
			       const struct gb_cache_callbacks *callbacks, PVOID context)
{
	struct cache *c;
	struct gb_stream *s;
	bool is_new, first;
	NTSTATUS st;

	(void)pin_access;
	if (fo->private_cache_map)
		return 0;
	c = kzalloc(sizeof(*c), GFP_KERNEL_ACCOUNT);
	if (!c)
		return RAISE(STATUS_INSUFFICIENT_RESOURCES);
	st = gb_stream_attach(fo, &s, &is_new);
	if (!NT_SUCCESS(st)) {
		kfree(c);
		return RAISE(st);
	}
	c->stream = s;
	c->owner = fo;
	c->file = gb_stream_new_file(s, O_RDWR, &cache_file_ops);
	if (IS_ERR(c->file)) {
		kfree(c);
		gb_stream_detach(s);
		return RAISE(STATUS_INSUFFICIENT_RESOURCES);
	}
	mutex_lock(&gb_stream_lock);
	first = list_empty(&s->caches);
	list_add(&c->node, &s->caches);
	fo->private_cache_map = c;
	s->at->shared_cache_map = s;
	if (callbacks) {
		spin_lock(&s->lock);
		s->callbacks = *callbacks;
		s->context = context;
		s->has_callbacks = true;
		spin_unlock(&s->lock);
	}
	mutex_unlock(&gb_stream_lock);
	if (first)
		gb_stream_set_size(s, sizes->size);
	return 0;
}

/* With the lock. The caller frees it. */
static void take_out(struct cache *c, struct list_head *over)
{
	c->owner->private_cache_map = NULL;
	c->stream->users--;
	list_move(&c->node, over);
}

static void free_caches(struct list_head *over)
{
	struct cache *c, *next;

	list_for_each_entry_safe(c, next, over, node) {
		fput(c->file);
		kfree(c);
	}
}

void gb_cache_forget_all(struct gb_stream *s)
{
	LIST_HEAD(over);
	struct cache *c, *next;

	mutex_lock(&gb_stream_lock);
	list_for_each_entry_safe(c, next, &s->caches, node) {
		s->users--;
		list_move(&c->node, &over);
	}
	mutex_unlock(&gb_stream_lock);
	free_caches(&over);
}

static bool has_changes(struct gb_stream *s)
{
	return mapping_tagged(s->inode->i_mapping, PAGECACHE_TAG_DIRTY) || mapping_tagged(s->inode->i_mapping, PAGECACHE_TAG_WRITEBACK);
}

/* True: nothing is left to write. */
static BOOLEAN NTAPI nt_CcUninitializeCacheMap(FILE_OBJECT *fo, const LARGE_INTEGER *size, struct gb_uninitialize_event *event)
{
	struct gb_stream *s = gb_stream_get(fo->section_object_pointer);
	LIST_HEAD(over);
	bool last, clean = false;

	if (!s) {
		if (event)
			gb_ke_set_event(&event->event);
		return 1;
	}
	mutex_lock(&gb_stream_lock);
	if (fo->private_cache_map)
		take_out(fo->private_cache_map, &over);
	last = list_empty(&s->caches);
	if (event) {
		event->next = s->waiting;
		s->waiting = event;
	}
	mutex_unlock(&gb_stream_lock);
	free_caches(&over);
	if (last) {
		if (size && size->QuadPart < i_size_read(s->inode))
			gb_stream_set_size(s, size->QuadPart);
		clean = !has_changes(s);
		if (!clean || !gb_stream_end_now(s, false))
			gb_stream_settle_later(s);
	}
	gb_stream_put(s);
	return clean;
}

static void NTAPI nt_CcSetFileSizes(FILE_OBJECT *fo, const struct file_sizes *sizes)
{
	struct gb_stream *s = gb_stream_get(fo->section_object_pointer);

	if (s)
		gb_stream_set_size(s, sizes->size);
	gb_stream_put(s);
}

static void NTAPI nt_CcSetAdditionalCacheAttributes(FILE_OBJECT *fo, BOOLEAN no_read_ahead, BOOLEAN no_write_behind)
{
	const struct cache *c = fo->private_cache_map;

	if (!c)
		return;
	c->stream->writes_only_when_asked = no_write_behind;
	spin_lock(&c->file->f_lock);
	if (no_read_ahead)
		c->file->f_mode |= FMODE_RANDOM;
	else
		c->file->f_mode &= ~FMODE_RANDOM;
	spin_unlock(&c->file->f_lock);
}

static void NTAPI nt_CcSetReadAheadGranularity(FILE_OBJECT *fo, ULONG bytes)
{
	const struct cache *c = fo->private_cache_map;

	if (c)
		c->file->f_ra.ra_pages = max_t(unsigned long, bytes >> PAGE_SHIFT, inode_to_bdi(c->stream->inode)->ra_pages);
}

/* ---- Reading ---- */

static void describe_buffer(struct iov_iter *iter, struct kvec *vec, bool reads, PVOID buffer, u32 bytes)
{
	if (gb_is_kernel_va((unsigned long)buffer)) {
		*vec = (struct kvec){ .iov_base = buffer, .iov_len = bytes };
		iov_iter_kvec(iter, reads ? ITER_DEST : ITER_SOURCE, vec, 1, bytes);
	} else {
		iov_iter_ubuf(iter, reads ? ITER_DEST : ITER_SOURCE, (void __user *)buffer, bytes);
	}
}

static NTSTATUS copy_read(FILE_OBJECT *fo, s64 at, u32 bytes, bool wait, PVOID buffer, IO_STATUS_BLOCK *iosb)
{
	struct cache *c = fo->private_cache_map;
	NTSTATUS st = STATUS_SUCCESS;
	struct iov_iter iter;
	struct kiocb iocb;
	struct kvec vec;
	ssize_t got;

	if (!c)
		return STATUS_INVALID_PARAMETER;
	describe_buffer(&iter, &vec, true, buffer, bytes);
	init_sync_kiocb(&iocb, c->file);
	iocb.ki_pos = at;
	if (!wait)
		iocb.ki_flags |= IOCB_NOWAIT;
	while (iov_iter_count(&iter)) {
		got = generic_file_read_iter(&iocb, &iter);
		if (got == -EAGAIN)
			st = STATUS_CANT_WAIT;
		else if (got == -EFAULT)
			st = STATUS_ACCESS_VIOLATION;
		else if (got == -ENOMEM)
			st = STATUS_INSUFFICIENT_RESOURCES;
		else if (got < 0)
			st = NT_SUCCESS(c->stream->read_error) ? STATUS_UNEXPECTED_IO_ERROR : c->stream->read_error;
		if (got <= 0) /* zero is the end of the file */
			break;
	}
	gb_uac_restore_if_active();
	if (iosb && NT_SUCCESS(st)) {
		iosb->Status = st;
		iosb->Information = bytes - iov_iter_count(&iter);
	}
	return st;
}

static u64 answer_of(NTSTATUS st)
{
	return st == STATUS_CANT_WAIT ? 0 : NT_SUCCESS(st) ? 1 : RAISE(st);
}

u64 NTAPI gb_cc_copy_read(FILE_OBJECT *fo, const LARGE_INTEGER *at, ULONG bytes, BOOLEAN wait, PVOID buffer, IO_STATUS_BLOCK *iosb)
{
	return answer_of(copy_read(fo, at->QuadPart, bytes, wait, buffer, iosb));
}

/* The driver may not use what it gets before it is told. It is told when everything is there. */
u64 NTAPI gb_cc_async_copy_read(FILE_OBJECT *fo, const LARGE_INTEGER *at, ULONG bytes, BOOLEAN wait, PVOID buffer,
				    IO_STATUS_BLOCK *iosb, PETHREAD issuer, PVOID context)
{
	(void)issuer;
	(void)context;
	return answer_of(copy_read(fo, at->QuadPart, bytes, wait, buffer, iosb));
}

u64 NTAPI gb_cc_fast_copy_read(FILE_OBJECT *fo, ULONG at, ULONG bytes, ULONG pages, PVOID buffer, IO_STATUS_BLOCK *iosb)
{
	(void)pages;
	return answer_of(copy_read(fo, at, bytes, true, buffer, iosb));
}

/* ---- Writing ---- */

/* The page at @at, locked, so that @bytes from there on can be changed. All of it is valid, unless the caller changes all. */
static NTSTATUS get_page_to_change(struct gb_stream *s, loff_t at, size_t bytes, bool wait, struct folio **out)
{
	struct address_space *mapping = s->inode->i_mapping;
	struct folio *folio = __filemap_get_folio(mapping, at >> PAGE_SHIFT, FGP_LOCK | FGP_WRITE | FGP_CREAT | (wait ? FGP_STABLE : FGP_NOWAIT),
						  mapping_gfp_mask(mapping));
	NTSTATUS st = STATUS_SUCCESS;

	if (IS_ERR(folio))
		return PTR_ERR(folio) == -EAGAIN || !wait ? STATUS_CANT_WAIT : STATUS_INSUFFICIENT_RESOURCES;
	if (!wait && folio_test_writeback(folio)) {
		st = STATUS_CANT_WAIT;
	} else if (folio_test_uptodate(folio) || bytes == PAGE_SIZE) {
		st = STATUS_SUCCESS;
	} else if (folio_pos(folio) < i_size_read(s->inode)) {
		st = wait ? gb_stream_read_page(s, folio) : STATUS_CANT_WAIT;
	} else {
		folio_zero_range(folio, 0, PAGE_SIZE);
		folio_mark_uptodate(folio);
	}
	if (NT_SUCCESS(st)) {
		*out = folio;
		return st;
	}
	folio_unlock(folio);
	folio_put(folio);
	return st;
}

/* @from: NULL for zeros */
static NTSTATUS change_pages(struct gb_stream *s, loff_t at, u64 bytes, struct iov_iter *from, bool wait)
{
	NTSTATUS st = STATUS_SUCCESS;
	struct folio *folio;

	if (at + (loff_t)bytes > i_size_read(s->inode))
		gb_stream_set_size(s, at + bytes);
	while (bytes) {
		const size_t offset = offset_in_page(at), part = min_t(u64, bytes, PAGE_SIZE - offset);
		size_t copied = part;

		/* The memory of the program is not touched for the first time while the page is locked: it can be the same page. */
		if (from && fault_in_iov_iter_readable(from, part) == part) {
			st = STATUS_ACCESS_VIOLATION;
			break;
		}
		st = get_page_to_change(s, at, part, wait, &folio);
		if (!NT_SUCCESS(st))
			break;
		if (from)
			copied = copy_folio_from_iter_atomic(folio, offset, part, from);
		else
			folio_zero_range(folio, offset, part);
		if (copied < part && !folio_test_uptodate(folio)) {
			iov_iter_revert(from, copied);
			copied = 0;
		}
		if (copied) {
			folio_mark_uptodate(folio);
			folio_mark_dirty(folio);
		}
		folio_unlock(folio);
		folio_put(folio);
		at += copied;
		bytes -= copied;
		cond_resched();
	}
	gb_uac_restore_if_active();
	gb_stream_is_dirty(s);
	return st;
}

static NTSTATUS copy_write(FILE_OBJECT *fo, s64 at, u32 bytes, bool wait, PVOID buffer)
{
	struct gb_stream *s = stream_of(fo);
	struct iov_iter iter;
	struct kvec vec;
	NTSTATUS st;

	if (!s)
		return STATUS_INVALID_PARAMETER;
	if (!wait && (fo->flags & FO_WRITE_THROUGH))
		return STATUS_CANT_WAIT;
	if (!bytes)
		return STATUS_SUCCESS;
	describe_buffer(&iter, &vec, false, buffer, bytes);
	st = change_pages(s, at, bytes, &iter, wait);
	if (NT_SUCCESS(st) && (fo->flags & FO_WRITE_THROUGH))
		st = gb_stream_flush(s, at, at + bytes - 1);
	return st;
}

u64 NTAPI gb_cc_copy_write(FILE_OBJECT *fo, const LARGE_INTEGER *at, ULONG bytes, BOOLEAN wait, PVOID buffer)
{
	return answer_of(copy_write(fo, at->QuadPart, bytes, wait, buffer));
}

u64 NTAPI gb_cc_fast_copy_write(FILE_OBJECT *fo, ULONG at, ULONG bytes, PVOID buffer)
{
	return answer_of(copy_write(fo, at, bytes, true, buffer));
}

/* The file is not cached: zeros go to the driver at once. Both ends are at a sector. */
static NTSTATUS write_zeros(FILE_OBJECT *fo, s64 at, s64 end)
{
	struct page *pages[16];
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(pages); i++)
		pages[i] = ZERO_PAGE(0);
	while (at < end) {
		const u32 bytes = min_t(s64, end - at, sizeof(pages) / sizeof(*pages) * PAGE_SIZE);
		struct gb_fs_request r = {
			.sl.MajorFunction = IRP_MJ_WRITE,
			.sl.Parameters.ReadWrite = { .Length = bytes, .ByteOffset = at },
			.flags = IRP_PAGING_IO | IRP_NOCACHE | IRP_SYNCHRONOUS_PAGING_IO,
			.mdl = gb_nt_describe_pages(pages, ARRAY_SIZE(pages)),
		};
		NTSTATUS st;

		if (!r.mdl)
			return STATUS_INSUFFICIENT_RESOURCES;
		st = gb_fs_ask(fo, &r, NULL);
		gb_nt_free_mdl(r.mdl);
		if (!NT_SUCCESS(st))
			return st;
		at += bytes;
	}
	return STATUS_SUCCESS;
}

u64 NTAPI gb_cc_zero_data(FILE_OBJECT *fo, const LARGE_INTEGER *from, const LARGE_INTEGER *end, BOOLEAN wait)
{
	const s64 bytes = end->QuadPart - from->QuadPart;
	struct gb_stream *s = stream_of(fo);
	NTSTATUS st;

	if (bytes <= 0)
		return 1;
	if (!wait && (!s || bytes > MOST_AT_ONCE))
		return 0;
	if (!s)
		return answer_of(write_zeros(fo, from->QuadPart, end->QuadPart));
	st = change_pages(s, from->QuadPart, bytes, NULL, wait);
	if (NT_SUCCESS(st) && (fo->flags & FO_WRITE_THROUGH))
		st = gb_stream_flush(s, from->QuadPart, end->QuadPart - 1);
	return answer_of(st);
}

/* A writer waits here, before it takes any lock, when too much is not written yet. */
static BOOLEAN NTAPI nt_CcCanIWrite(FILE_OBJECT *fo, ULONG bytes, BOOLEAN wait, UCHAR retrying)
{
	struct gb_stream *s = fo && wait ? stream_of(fo) : NULL;

	(void)bytes;
	(void)retrying;
	if (s)
		balance_dirty_pages_ratelimited(s->inode->i_mapping);
	return 1;
}

/* Nobody is told by CcCanIWrite to try it later, so there is nothing to wait for. */
static void NTAPI nt_CcDeferWrite(FILE_OBJECT *fo, PVOID routine, PVOID context1, PVOID context2, ULONG bytes, BOOLEAN retrying)
{
	(void)fo;
	(void)bytes;
	(void)retrying;
	gb_win64_call2(routine, (uintptr_t)context1, (uintptr_t)context2);
}

static BOOLEAN NTAPI nt_CcCopyWriteWontFlush(FILE_OBJECT *fo, const LARGE_INTEGER *at, ULONG bytes)
{
	(void)fo;
	(void)at;
	return bytes <= MOST_AT_ONCE;
}

/* ---- The driver uses the pages themselves ---- */

static void put_pages(PMDL mdl, struct gb_stream *changed)
{
	const ULONG_PTR *number = (const ULONG_PTR *)(mdl + 1);
	u32 i;

	for (i = 0; i < DIV_ROUND_UP(mdl->ByteOffset + mdl->ByteCount, PAGE_SIZE); i++) {
		struct folio *folio = page_folio(pfn_to_page(number[i]));

		if (changed) {
			folio_lock(folio);
			if (folio->mapping)
				folio_mark_dirty(folio);
			folio_unlock(folio);
		}
		folio_put(folio);
	}
	gb_nt_free_mdl(mdl);
	if (changed)
		gb_stream_is_dirty(changed);
}

static u64 lend_pages(FILE_OBJECT *fo, s64 at, u32 bytes, bool to_change, PMDL *chain, IO_STATUS_BLOCK *iosb)
{
	const u32 count = DIV_ROUND_UP(offset_in_page(at) + bytes, PAGE_SIZE);
	struct gb_stream *s = stream_of(fo);
	struct page **pages;
	NTSTATUS st = STATUS_SUCCESS;
	struct folio *folio;
	PMDL mdl = NULL;
	u32 i = 0;

	if (!s)
		return RAISE(STATUS_INVALID_PARAMETER);
	if (!to_change)
		bytes = clamp_t(s64, i_size_read(s->inode) - at, 0, bytes);
	iosb->Status = STATUS_SUCCESS;
	iosb->Information = bytes;
	if (!bytes)
		return 0;
	pages = kvmalloc_array(count, sizeof(*pages), GFP_KERNEL);
	if (!pages)
		return RAISE(STATUS_INSUFFICIENT_RESOURCES);
	for (; i < DIV_ROUND_UP(offset_in_page(at) + bytes, PAGE_SIZE) && NT_SUCCESS(st); i++) {
		st = get_page_to_change(s, round_down(at, PAGE_SIZE) + (loff_t)i * PAGE_SIZE, 0, true, &folio);
		if (!NT_SUCCESS(st))
			break;
		folio_unlock(folio);
		pages[i] = folio_page(folio, 0);
	}
	if (NT_SUCCESS(st)) {
		mdl = gb_nt_describe_pages(pages, i);
		st = mdl ? st : STATUS_INSUFFICIENT_RESOURCES;
	}
	if (mdl) {
		mdl->ByteOffset = offset_in_page(at);
		mdl->ByteCount = bytes;
		while (*chain) /* behind what is there */
			chain = &(*chain)->Next;
		*chain = mdl;
	} else {
		while (i--)
			put_page(pages[i]);
	}
	kvfree(pages);
	return NT_SUCCESS(st) ? 0 : RAISE(st);
}

static void take_back(PMDL chain, struct gb_stream *changed)
{
	while (chain) {
		PMDL next = chain->Next;

		put_pages(chain, changed);
		chain = next;
	}
}

u64 NTAPI gb_cc_mdl_read(FILE_OBJECT *fo, const LARGE_INTEGER *at, ULONG bytes, PMDL *chain, IO_STATUS_BLOCK *iosb)
{
	return lend_pages(fo, at->QuadPart, bytes, false, chain, iosb);
}

u64 NTAPI gb_cc_prepare_mdl_write(FILE_OBJECT *fo, const LARGE_INTEGER *at, ULONG bytes, PMDL *chain, IO_STATUS_BLOCK *iosb)
{
	return lend_pages(fo, at->QuadPart, bytes, true, chain, iosb);
}

static void NTAPI nt_CcMdlReadComplete(FILE_OBJECT *fo, PMDL chain)
{
	(void)fo;
	take_back(chain, NULL);
}

static void NTAPI nt_CcMdlWriteComplete(FILE_OBJECT *fo, const LARGE_INTEGER *at, PMDL chain)
{
	struct gb_stream *s = stream_of(fo);

	take_back(chain, s);
	if (s && (fo->flags & FO_WRITE_THROUGH))
		gb_stream_flush(s, at->QuadPart, LLONG_MAX);
}

static void NTAPI nt_CcMdlWriteAbort(FILE_OBJECT *fo, PMDL chain)
{
	(void)fo;
	take_back(chain, NULL);
}

/* ---- Writing everything, and forgetting it ---- */

/* The pages that a part of a file touches. No offset is all of it, no length everything after that. */
static void range_of(const LARGE_INTEGER *at, ULONG bytes, loff_t *from, loff_t *last)
{
	*from = at ? round_down(at->QuadPart, PAGE_SIZE) : 0;
	*last = at && bytes ? round_up(at->QuadPart + bytes, PAGE_SIZE) - 1 : LLONG_MAX;
}

static void NTAPI nt_CcFlushCache(const struct gb_section_pointers *at, const LARGE_INTEGER *offset, ULONG bytes, IO_STATUS_BLOCK *iosb)
{
	struct gb_stream *s = gb_stream_get(at);
	NTSTATUS st = STATUS_SUCCESS;
	loff_t from, last;

	range_of(offset, bytes, &from, &last);
	if (s)
		st = gb_stream_flush(s, from, last);
	gb_stream_put(s);
	if (iosb) {
		iosb->Status = st;
		iosb->Information = NT_SUCCESS(st) ? bytes : 0;
	}
}

static BOOLEAN NTAPI nt_CcPurgeCacheSection(const struct gb_section_pointers *at, const LARGE_INTEGER *offset, ULONG bytes, ULONG flags)
{
	struct gb_stream *s = gb_stream_get(at);
	struct address_space *mapping;
	struct cache *c, *next;
	bool done = false;
	loff_t from, last;
	LIST_HEAD(over);

	if (!s)
		return 1;
	mapping = s->inode->i_mapping;
	range_of(offset, bytes, &from, &last);
	if (flags & PURGE_UNINITIALIZE) {
		mutex_lock(&gb_stream_lock);
		list_for_each_entry_safe(c, next, &s->caches, node)
			take_out(c, &over);
		if (!list_empty(&over))
			gb_stream_settle_later(s);
		mutex_unlock(&gb_stream_lock);
		free_caches(&over);
	}
	if (flags & PURGE_NOT_DIRTY) {
		done = !invalidate_inode_pages2_range(mapping, from >> PAGE_SHIFT, last >> PAGE_SHIFT);
	} else if (!mapping_mapped(mapping) || (flags & PURGE_WITH_VIEWS)) {
		unmap_mapping_range(mapping, from, last == LLONG_MAX ? 0 : last - from + 1, 1);
		truncate_inode_pages_range(mapping, from, last);
		done = true;
	}
	if (done)
		gb_stream_has_new_data(s);
	gb_stream_put(s);
	return done;
}

static void NTAPI nt_CcCoherencyFlushAndPurgeCache(const struct gb_section_pointers *at, const LARGE_INTEGER *offset, ULONG bytes,
						   IO_STATUS_BLOCK *iosb, ULONG flags)
{
	struct gb_stream *s = gb_stream_get(at);
	NTSTATUS st = STATUS_SUCCESS;
	loff_t from, last;

	range_of(offset, bytes, &from, &last);
	if (s) {
		st = gb_stream_flush(s, from, last);
		if (NT_SUCCESS(st) && !(flags & COHERENCY_NO_PURGE)) {
			if (invalidate_inode_pages2_range(s->inode->i_mapping, from >> PAGE_SHIFT, last >> PAGE_SHIFT))
				st = STATUS_CACHE_PAGE_LOCKED;
			gb_stream_has_new_data(s);
		}
	}
	gb_stream_put(s);
	iosb->Status = st;
	iosb->Information = 0;
}

/* ---- What the memory manager tells about files ---- */

/* Nobody runs it as a program. To delete it, nobody may have it mapped either. */
static ULONG NTAPI nt_MmFlushImageSection(const struct gb_section_pointers *at, ULONG for_write)
{
	struct gb_stream *s = gb_stream_get(at);
	const bool used = s && (!gb_stream_forget_image(s) || (!for_write && mapping_mapped(s->inode->i_mapping)));

	gb_stream_put(s);
	return !used;
}

static ULONG NTAPI nt_MmCanFileBeTruncated(const struct gb_section_pointers *at, const LARGE_INTEGER *size)
{
	struct gb_stream *s = gb_stream_get(at);
	const bool used = s && (!gb_stream_forget_image(s) || (mapping_mapped(s->inode->i_mapping) &&
								(!size || size->QuadPart < i_size_read(s->inode))));

	gb_stream_put(s);
	return !used;
}

static ULONG NTAPI nt_MmForceSectionClosed(const struct gb_section_pointers *at, BOOLEAN when_possible)
{
	struct gb_stream *s = gb_stream_get(at);
	const bool gone = !s || gb_stream_end_now(s, true);

	(void)when_possible; /* it ends by itself */
	gb_stream_put(s);
	return gone;
}

#define CLOSE_DATA         0x01U
#define CLOSE_IMAGE        0x02U
#define CLOSE_LATER_IS_OK  0x04U

static ULONG NTAPI nt_MmForceSectionClosedEx(const struct gb_section_pointers *at, ULONG flags)
{
	if ((flags & (CLOSE_DATA | CLOSE_IMAGE)) == CLOSE_IMAGE)
		return nt_MmFlushImageSection(at, 1);
	return nt_MmForceSectionClosed(at, !!(flags & CLOSE_LATER_IS_OK));
}

#define ACTIVE_IMAGE 0x01U
#define ACTIVE_DATA  0x02U
#define ACTIVE_USER  0x04U

static NTSTATUS NTAPI nt_MmIsFileSectionActive(const struct gb_section_pointers *at, ULONG flags, PULONG active)
{
	struct gb_stream *s = gb_stream_get(at);
	bool yes = false;

	if (s && (flags & ACTIVE_IMAGE))
		yes = !gb_stream_forget_image(s);
	if (s && (flags & ACTIVE_DATA))
		yes |= flags & ACTIVE_USER ? mapping_mapped(s->inode->i_mapping) : READ_ONCE(s->users) > 0;
	gb_stream_put(s);
	*active = yes;
	return STATUS_SUCCESS;
}

static ULONG NTAPI nt_MmDoesFileHaveUserWritableReferences(const struct gb_section_pointers *at)
{
	struct gb_stream *s = gb_stream_get(at);
	const bool yes = s && mapping_writably_mapped(s->inode->i_mapping);

	gb_stream_put(s);
	return yes;
}

/* READ_LIST */
struct read_list {
	FILE_OBJECT *file;
	ULONG count, is_image;
	u64 at[]; /* the low bits say something about the page */
};

static NTSTATUS NTAPI nt_MmPrefetchPages(ULONG count, struct read_list *const *lists)
{
	ULONG i, page;

	for (i = 0; i < count; i++) {
		struct gb_stream *s = gb_stream_get(lists[i]->file->section_object_pointer);

		for (page = 0; s && page < lists[i]->count; page++) {
			struct folio *folio = read_mapping_folio(s->inode->i_mapping, lists[i]->at[page] >> PAGE_SHIFT, NULL);

			if (!IS_ERR(folio))
				folio_put(folio);
		}
		gb_stream_put(s);
	}
	return STATUS_SUCCESS;
}

/* Does the owner of the pages change them while a driver works with them? The driver asks before it computes a checksum. */
static ULONG NTAPI nt_MmMdlPageContentsState(PMDL mdl, ULONG state)
{
	enum { DYNAMIC, INVARIANT, QUERY };
	const ULONG before = mdl->MdlFlags & MDL_PAGE_CONTENTS_INVARIANT ? INVARIANT : DYNAMIC;

	if (state == INVARIANT)
		mdl->MdlFlags |= MDL_PAGE_CONTENTS_INVARIANT;
	else if (state == DYNAMIC)
		mdl->MdlFlags &= ~MDL_PAGE_CONTENTS_INVARIANT;
	return before;
}

/* The kernel is to use another File object for its own requests, so that the driver can close the first one. */
static NTSTATUS NTAPI nt_FsRtlChangeBackingFileObject(FILE_OBJECT *current_file, FILE_OBJECT *new_file, ULONG what, ULONG flags)
{
	struct gb_stream *s;

	if (!new_file || !new_file->section_object_pointer)
		return STATUS_INVALID_PARAMETER_2;
	if (what > 2) /* data, image, cache: here it is the same for all */
		return STATUS_INVALID_PARAMETER_3;
	if (flags)
		return STATUS_INVALID_PARAMETER_4;
	s = gb_stream_get(new_file->section_object_pointer);
	if (s && s->file != new_file && (!current_file || s->file == current_file))
		gb_stream_change_file(s, new_file);
	gb_stream_put(s);
	return STATUS_SUCCESS;
}

static const struct nt_export_entry exports[] = {
	{ "CcAsyncCopyRead", (void *)gb_win64_cc_async_copy_read },
	{ "CcCanIWrite", (void *)nt_CcCanIWrite },
	{ "CcCoherencyFlushAndPurgeCache", (void *)nt_CcCoherencyFlushAndPurgeCache },
	{ "CcCopyRead", (void *)gb_win64_cc_copy_read },
	{ "CcCopyWrite", (void *)gb_win64_cc_copy_write },
	{ "CcCopyWriteWontFlush", (void *)nt_CcCopyWriteWontFlush },
	{ "CcDeferWrite", (void *)nt_CcDeferWrite },
	{ "CcFastCopyRead", (void *)gb_win64_cc_fast_copy_read },
	{ "CcFastCopyWrite", (void *)gb_win64_cc_fast_copy_write },
	{ "CcFlushCache", (void *)nt_CcFlushCache },
	{ "CcInitializeCacheMap", (void *)gb_win64_cc_initialize },
	{ "CcMdlRead", (void *)gb_win64_cc_mdl_read },
	{ "CcMdlReadComplete", (void *)nt_CcMdlReadComplete },
	{ "CcMdlWriteAbort", (void *)nt_CcMdlWriteAbort },
	{ "CcMdlWriteComplete", (void *)nt_CcMdlWriteComplete },
	{ "CcPrepareMdlWrite", (void *)gb_win64_cc_prepare_mdl_write },
	{ "CcPurgeCacheSection", (void *)nt_CcPurgeCacheSection },
	{ "CcSetAdditionalCacheAttributes", (void *)nt_CcSetAdditionalCacheAttributes },
	{ "CcSetFileSizes", (void *)nt_CcSetFileSizes },
	{ "CcSetReadAheadGranularity", (void *)nt_CcSetReadAheadGranularity },
	{ "CcSetReadAheadGranularityEx", (void *)nt_CcSetReadAheadGranularity },
	{ "CcUninitializeCacheMap", (void *)nt_CcUninitializeCacheMap },
	{ "CcZeroData", (void *)gb_win64_cc_zero_data },
	{ "FsRtlChangeBackingFileObject", (void *)nt_FsRtlChangeBackingFileObject },
	{ "MmCanFileBeTruncated", (void *)nt_MmCanFileBeTruncated },
	{ "MmDoesFileHaveUserWritableReferences", (void *)nt_MmDoesFileHaveUserWritableReferences },
	{ "MmFlushImageSection", (void *)nt_MmFlushImageSection },
	{ "MmForceSectionClosed", (void *)nt_MmForceSectionClosed },
	{ "MmForceSectionClosedEx", (void *)nt_MmForceSectionClosedEx },
	{ "MmIsFileSectionActive", (void *)nt_MmIsFileSectionActive },
	{ "MmMdlPageContentsState", (void *)nt_MmMdlPageContentsState },
	{ "MmPrefetchPages", (void *)nt_MmPrefetchPages },
};

const struct gb_export_table gb_cache_export_table = GB_EXPORT_TABLE(exports);
