// SPDX-License-Identifier: GPL-2.0-only
/*
 * Programs that read the events of a session at once (EtwRealtimeConnect, see nt_etw_collect.h).
 *
 * A reader gives the kernel memory for the buffers and a map of it. One bit is one page, not one buffer: a buffer takes, and the
 * reader returns, as many bits as its data needs pages. The reader links the buffers it holds inside of their headers, so a page in
 * use must never be written again.
 */
#include <linux/bitmap.h>
#include <linux/highmem.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/sched/mm.h>
#include <linux/sched/task.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/version.h>

#include "nt_etw_collect.h"
#include "nt_exports.h"
#include "nt_ke.h"
#include "nt_ob.h"
#include "nt_wmi.h"

#define READER_PAGE      0x1000U
#define MOST_PAGES       0x10000U
#define MOST_WAITING     64U /* buffers of one reader */

#define STATUS_WMI_INSTANCE_NOT_FOUND ((NTSTATUS)0xC0000296L)

/* ETW_REALTIME_CONNECT_CONTEXT */
struct connect_request {
	u32 session;
	u32 room;        /* bytes at @memory */
	u64 memory;
	u64 map;
	u64 ended;       /* events */
	u64 news;
	u64 list;        /* head of the list of buffers */
	u64 count;
	u64 events_lost;
	u64 buffers_lost;
	u64 handle;
	s64 start_time;
	s64 start_counter;
};
static_assert(sizeof(struct connect_request) == 96);

struct waiting {
	struct list_head node;
	struct gb_etw_buffer *buffer;
};

struct gb_etw_reader {
	struct list_head node;       /* in the collector's list, with its io lock */
	struct gb_etw_collector *of;
	struct task_struct *task;
	u32 pages;
	u64 memory, map, list, count, events_lost, buffers_lost;
	PVOID ended, news;           /* referenced events */
	struct list_head queue;      /* buffers for which there was no room yet */
	u32 queued;
	u32 told_events;
	bool over;
};

static POBJECT_TYPE reader_type;

struct gb_etw_reader *gb_etw_reader_of(struct list_head *node)
{
	return list_entry(node, struct gb_etw_reader, node);
}

/* ---- The reader's memory ---- */

static struct page *pin_page(struct mm_struct *mm, u64 at)
{
	struct page *page = NULL;
	long got;

	mmap_read_lock(mm);
	got = pin_user_pages_remote(mm, (unsigned long)(at & PAGE_MASK), 1, FOLL_WRITE, &page,
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 5, 0)
				    NULL,
#endif
				    NULL);
	mmap_read_unlock(mm);
	return got == 1 ? page : NULL;
}

static void unpin_page(struct page *page)
{
	set_page_dirty_lock(page);
	unpin_user_page(page);
}

/*
 * Sets or clears @count bits from @first in the reader's map. The reader clears bits at any moment (RtlInterlockedClearBitRun), hence
 * word by word and atomically.
 */
static bool change_map(struct mm_struct *mm, u64 map, u32 first, u32 count, bool set)
{
	while (count) {
		const u32 bit = first % 32U, n = min_t(u32, count, 32U - bit);
		const u32 mask = GENMASK(bit + n - 1U, bit);
		const u64 at = map + (first / 32U) * sizeof(u32);
		struct page *page = pin_page(mm, at);
		u32 *word, old;
		u8 *base;

		if (!page)
			return false;
		base = kmap_local_page(page);
		word = (u32 *)(base + (at & ~PAGE_MASK));
		old = READ_ONCE(*word);
		while (!try_cmpxchg(word, &old, set ? old | mask : old & ~mask))
			;
		kunmap_local(base);
		unpin_page(page);
		first += n;
		count -= n;
	}
	return true;
}

/* Finds room for a buffer. Only the kernel sets bits, with the io lock, so pages seen free stay free. */
static bool take_pages(struct gb_etw_reader *r, struct mm_struct *mm, u32 bytes, u32 *first)
{
	const u32 count = DIV_ROUND_UP(bytes, READER_PAGE);
	const int map_bytes = DIV_ROUND_UP(r->pages, 32U) * sizeof(u32);
	unsigned long *map = bitmap_zalloc(r->pages, GFP_KERNEL);
	unsigned long found;
	bool taken = false;

	if (!map)
		return false;
	if (access_process_vm(r->task, (unsigned long)r->map, map, map_bytes, 0) == map_bytes) {
		found = bitmap_find_next_zero_area(map, r->pages, 0, count, 0);
		if (found + count <= r->pages && change_map(mm, r->map, (u32)found, count, true)) {
			*first = (u32)found;
			taken = true;
		}
	}
	bitmap_free(map);
	return taken;
}

/* @was_empty: there was no other buffer in the reader's list */
static bool push(struct mm_struct *mm, u64 list, u64 entry, bool *was_empty)
{
	const bool same = (list & PAGE_MASK) == (entry & PAGE_MASK);
	struct page *list_page = pin_page(mm, list), *entry_page = NULL;
	u8 *list_base, *entry_base;
	u64 *head, *next, old;

	if (!list_page)
		return false;
	if (!same) {
		entry_page = pin_page(mm, entry);
		if (!entry_page) {
			unpin_page(list_page);
			return false;
		}
	}
	list_base = kmap_local_page(list_page);
	entry_base = same ? list_base : kmap_local_page(entry_page);
	head = (u64 *)(list_base + (list & ~PAGE_MASK));
	next = (u64 *)(entry_base + (entry & ~PAGE_MASK));
	old = READ_ONCE(*head);
	for (;;) {
		WRITE_ONCE(*next, old);
		smp_wmb();
		if (try_cmpxchg64(head, &old, entry))
			break;
	}
	*was_empty = !old;
	if (!same)
		kunmap_local(entry_base);
	kunmap_local(list_base);
	if (entry_page)
		unpin_page(entry_page);
	unpin_page(list_page);
	return true;
}

static void add(struct mm_struct *mm, u64 at, u32 more)
{
	struct page *page;
	u32 *value, old;
	u8 *base;

	if (!at || (at & 3ULL))
		return;
	page = pin_page(mm, at);
	if (!page)
		return;
	base = kmap_local_page(page);
	value = (u32 *)(base + (at & ~PAGE_MASK));
	old = READ_ONCE(*value);
	while (!try_cmpxchg(value, &old, old + more))
		;
	kunmap_local(base);
	unpin_page(page);
}

/* ---- Buffers for the reader, with the collector's io lock ---- */

static bool place(struct gb_etw_reader *r, struct mm_struct *mm, const struct gb_etw_buffer *b)
{
	const u64 link = offsetof(struct gb_etw_buffer_header, next);
	bool was_empty;
	u32 first;
	u64 at;

	if (!take_pages(r, mm, b->used, &first))
		return false;
	at = r->memory + (u64)first * READER_PAGE;
	if (access_process_vm(r->task, (unsigned long)at, (void *)b->data, b->used, FOLL_WRITE) != (int)b->used ||
	    !push(mm, r->list, at + link, &was_empty)) {
		(void)change_map(mm, r->map, first, DIV_ROUND_UP(b->used, READER_PAGE), false);
		return false;
	}
	add(mm, r->count, 1);
	smp_wmb();
	/*
	 * Only the first buffer is news. A reader takes the whole list at once, and one that wakes up and finds nothing takes that for the
	 * end of the session: ProcessTrace returns.
	 */
	if (r->news && was_empty)
		(void)gb_ke_set_event((PKEVENT)r->news);
	return true;
}

static void forget_first(struct gb_etw_reader *r)
{
	struct waiting *w = list_first_entry(&r->queue, struct waiting, node);

	list_del(&w->node);
	r->queued--;
	gb_etw_buffer_put(w->buffer);
	kfree(w);
}

bool gb_etw_reader_go_on(struct gb_etw_reader *r)
{
	const u32 lost = atomic_read(&r->of->events_lost);
	struct mm_struct *mm;

	if (r->over || (list_empty(&r->queue) && lost == r->told_events))
		return true;
	mm = get_task_mm(r->task);
	if (!mm) {
		while (!list_empty(&r->queue))
			forget_first(r);
		return true;
	}
	if (lost != r->told_events)
		add(mm, r->events_lost, lost - r->told_events);
	r->told_events = lost;
	while (!list_empty(&r->queue)) {
		const struct waiting *w = list_first_entry(&r->queue, struct waiting, node);

		if (w->buffer->used > r->pages * READER_PAGE)
			add(mm, r->buffers_lost, 1);
		else if (!place(r, mm, w->buffer))
			break;
		forget_first(r);
	}
	while (r->queued > MOST_WAITING) {
		forget_first(r);
		add(mm, r->buffers_lost, 1);
		atomic_inc(&r->of->readers_lost);
	}
	mmput(mm);
	return list_empty(&r->queue);
}

bool gb_etw_reader_give(struct gb_etw_reader *r, struct gb_etw_buffer *b)
{
	struct waiting *w;

	if (r->over)
		return true;
	w = kmalloc(sizeof(*w), GFP_KERNEL);
	if (!w) {
		atomic_inc(&r->of->readers_lost);
		return true;
	}
	refcount_inc(&b->users);
	w->buffer = b;
	list_add_tail(&w->node, &r->queue);
	r->queued++;
	return gb_etw_reader_go_on(r);
}

void gb_etw_reader_end(struct gb_etw_reader *r)
{
	if (!r->over && r->ended)
		(void)gb_ke_set_event((PKEVENT)r->ended);
	r->over = true;
}

/* ---- Coming and going ---- */

static void leave(struct gb_etw_reader *r)
{
	mutex_lock(&r->of->io);
	list_del_init(&r->node);
	/* CloseTrace comes here while another thread of the program sits in ProcessTrace: this makes it return. */
	gb_etw_reader_end(r);
	while (!list_empty(&r->queue))
		forget_first(r);
	mutex_unlock(&r->of->io);
}

static void delete_reader(PVOID object)
{
	struct gb_etw_reader *r = object;

	if (!r->of)
		return;
	leave(r);
	gb_etw_collector_put(r->of);
	put_task_struct(r->task);
	if (r->ended)
		gb_ob_dereference(r->ended);
	if (r->news)
		gb_ob_dereference(r->news);
}

static NTSTATUS event_of(u64 handle, PVOID *event)
{
	*event = NULL;
	return handle ? gb_ob_reference_by_handle((HANDLE)(uintptr_t)handle, gb_ke_event_type, event, NULL) : STATUS_SUCCESS;
}

NTSTATUS gb_etw_reader_connect(u64 in, u32 in_len, u64 out, u32 out_len, u32 *ret)
{
	struct connect_request ask;
	struct gb_etw_collector *c;
	struct gb_etw_buffer *b, *next;
	struct gb_etw_reader *r;
	PVOID ended = NULL, news = NULL;
	char guid[UUID_STRING_LEN + 1];
	HANDLE h;
	NTSTATUS st;

	*ret = 0;
	if (!in || in_len != sizeof(ask))
		return STATUS_INVALID_PARAMETER;
	if (out && out_len < sizeof(ask))
		return STATUS_BUFFER_TOO_SMALL;
	if (copy_from_user(&ask, (const void __user *)(uintptr_t)in, sizeof(ask)))
		return STATUS_ACCESS_VIOLATION;
	if (!ask.memory || !ask.map || (ask.map & 3ULL) || !ask.list || (ask.list & 7ULL) || !ask.count || ask.room < READER_PAGE)
		return STATUS_INVALID_PARAMETER;
	c = gb_etw_collector_get(ask.session);
	if (!c)
		return STATUS_WMI_INSTANCE_NOT_FOUND;
	snprintf(guid, sizeof(guid), "%pUl", &c->rules.guid);
	st = gb_wmi_check_access(guid, TRACELOG_ACCESS_REALTIME);
	if (NT_SUCCESS(st))
		st = event_of(ask.ended, &ended);
	if (NT_SUCCESS(st))
		st = event_of(ask.news, &news);
	if (NT_SUCCESS(st))
		st = gb_ob_create_object(reader_type, NULL, 0, NULL, sizeof(*r), (PVOID *)&r);
	if (!NT_SUCCESS(st)) {
		if (ended)
			gb_ob_dereference(ended);
		if (news)
			gb_ob_dereference(news);
		gb_etw_collector_put(c);
		return st;
	}
	memset(r, 0, sizeof(*r));
	INIT_LIST_HEAD(&r->node);
	INIT_LIST_HEAD(&r->queue);
	r->of = c;
	r->task = current->group_leader;
	get_task_struct(r->task);
	r->pages = min(ask.room / READER_PAGE, MOST_PAGES);
	r->memory = ask.memory;
	r->map = ask.map;
	r->list = ask.list;
	r->count = ask.count;
	r->events_lost = ask.events_lost;
	r->buffers_lost = ask.buffers_lost;
	r->ended = ended;
	r->news = news;
	r->told_events = atomic_read(&c->events_lost);
	st = gb_ob_create_handle(r, GB_ETW_GENERIC_ALL, 0, &h);
	if (!NT_SUCCESS(st)) {
		gb_ob_dereference(r);
		return st;
	}

	mutex_lock(&c->io);
	if (READ_ONCE(c->ended)) {
		gb_etw_reader_end(r);
	} else {
		list_add_tail(&r->node, &c->readers);
		/* What was collected until now is for the first reader, except where the session keeps it anyway. */
		if (!(READ_ONCE(c->rules.mode) & ETW_MODE_IN_MEMORY)) {
			list_for_each_entry_safe(b, next, &c->kept, node) {
				list_del(&b->node);
				(void)gb_etw_reader_give(r, b);
				gb_etw_buffer_put(b);
			}
			c->kept_count = 0;
		}
	}
	mutex_unlock(&c->io);
	ask.handle = (u64)(uintptr_t)h;
	ask.start_time = c->rules.start_time;
	ask.start_counter = c->rules.start_counter;
	gb_ob_dereference(r);
	if (out) {
		if (copy_to_user((void __user *)(uintptr_t)out, &ask, sizeof(ask))) {
			gb_ob_close_handle(h);
			return STATUS_ACCESS_VIOLATION;
		}
		*ret = sizeof(ask);
	}
	return STATUS_SUCCESS;
}

NTSTATUS gb_etw_reader_disconnect(u64 in, u32 in_len)
{
	struct gb_etw_reader *r;
	NTSTATUS st;
	u64 handle;

	if (!in || in_len < sizeof(handle))
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(&handle, (const void __user *)(uintptr_t)in, sizeof(handle)))
		return STATUS_ACCESS_VIOLATION;
	if (!handle)
		return STATUS_INVALID_HANDLE;
	st = gb_ob_reference_by_handle((HANDLE)(uintptr_t)handle, reader_type, (PVOID *)&r, NULL);
	if (!NT_SUCCESS(st))
		return st;
	leave(r);
	gb_ob_dereference(r);
	gb_ob_close_handle((HANDLE)(uintptr_t)handle);
	return STATUS_SUCCESS;
}

int gb_etw_reader_init(void)
{
	static const struct gb_ob_native_procs procs = { .delete_proc = delete_reader };
	static const struct gb_object_type_initializer init = {
		.Length = sizeof(init),
		.GenericMapping = { GB_ETW_GENERIC_READ, GB_ETW_GENERIC_WRITE, GB_ETW_GENERIC_EXECUTE, GB_ETW_GENERIC_ALL },
		.ValidAccessMask = GB_ETW_GENERIC_ALL,
	};

	return gb_ob_create_type(L"EtwConsumer", &init, &procs, &reader_type);
}
