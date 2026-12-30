// SPDX-License-Identifier: GPL-2.0-only
/*
 * The buffers of event tracing sessions (see nt_etw_collect.h).
 *
 * An event is copied into the current buffer of the session. A worker hands the buffer out when it is full, when the flush timer of
 * the session says so (a second after its first event if there are readers), on demand, and at the end: into the log file, to the
 * readers, or into the ring that a session in memory keeps.
 */
#include <linux/kernel.h>
#include <linux/ktime.h>
#include <linux/mm.h>
#include <linux/sizes.h>
#include <linux/slab.h>
#include <linux/timex.h>

#include "nt_etw_collect.h"
#include "nt_ke.h"

#define NT_EPOCH_100NS        116444736000000000ULL
#define DEFAULT_FLUSH_SECONDS 1U
#define LEAST_FLUSH_MS        1U
#define MOST_KEPT_BYTES       (2U << 20) /* of one session, for later */
#define LEAST_KEPT            2U
#define LEAST_WAITING         16U        /* full buffers that the worker has not seen yet */
#define EVENT_TIME            0x10U
#define RETRY_MS              2U
#define MOST_RETRY_MS         256U

static DEFINE_SPINLOCK(sessions_lock);
static struct gb_etw_collector *sessions[GB_ETW_MAX_SESSIONS];
static struct workqueue_struct *worker;

s64 gb_etw_clock(u32 clock)
{
	if (clock == ETW_CLOCK_SYSTEM_TIME)
		return (s64)(ktime_get_real_ns() / 100ULL + NT_EPOCH_100NS);
	if (clock == ETW_CLOCK_CYCLES)
		return (s64)get_cycles();
	return (s64)(ktime_get_ns() / 100ULL);
}

void gb_etw_buffer_put(struct gb_etw_buffer *b)
{
	if (b && refcount_dec_and_test(&b->users))
		kvfree(b);
}

static struct gb_etw_buffer *new_buffer(u32 bytes)
{
	struct gb_etw_buffer *b = kvzalloc(struct_size(b, data, bytes), GFP_KERNEL);

	if (b) {
		INIT_LIST_HEAD(&b->node);
		refcount_set(&b->users, 1);
		b->used = sizeof(struct gb_etw_buffer_header);
	}
	return b;
}

struct gb_etw_collector *gb_etw_collector_get(u32 session)
{
	struct gb_etw_collector *c = NULL;
	unsigned long flags;

	spin_lock_irqsave(&sessions_lock, flags);
	if (session < GB_ETW_MAX_SESSIONS)
		c = sessions[session];
	if (c)
		refcount_inc(&c->users);
	spin_unlock_irqrestore(&sessions_lock, flags);
	return c;
}

static void put_all(struct list_head *buffers)
{
	struct gb_etw_buffer *b, *next;

	list_for_each_entry_safe(b, next, buffers, node) {
		list_del(&b->node);
		gb_etw_buffer_put(b);
	}
}

void gb_etw_collector_put(struct gb_etw_collector *c)
{
	if (!c || !refcount_dec_and_test(&c->users))
		return;
	put_all(&c->full);
	put_all(&c->kept);
	gb_etw_buffer_put(c->now);
	kfree(c->log_name);
	kfree(c->name);
	kfree(c);
}

/* 0: only when a buffer is full */
static unsigned long flush_after(const struct gb_etw_collector *c)
{
	const u32 timer = READ_ONCE(c->rules.flush_timer), mode = READ_ONCE(c->rules.mode);

	if (timer)
		return max(msecs_to_jiffies(mode & ETW_MODE_TIMER_IN_MS ? max(timer, LEAST_FLUSH_MS) : timer * MSEC_PER_SEC), 1UL);
	return mode & ETW_MODE_REAL_TIME ? secs_to_jiffies(DEFAULT_FLUSH_SECONDS) : 0;
}

static bool too_many(const struct gb_etw_collector *c)
{
	return c->full_count >= max(READ_ONCE(c->rules.most_buffers), LEAST_WAITING);
}

void gb_etw_collect_event(u16 session, u8 *event, u32 len, s64 ago)
{
	struct gb_etw_collector *c = gb_etw_collector_get(session);
	struct gb_etw_buffer *b, *spare = NULL;
	unsigned long flags, wait;
	bool lost = false;

	if (!c)
		return;
	if (len > c->rules.buffer_bytes - sizeof(struct gb_etw_buffer_header)) {
		atomic_inc(&c->events_lost);
		gb_etw_collector_put(c);
		return;
	}
	spin_lock_irqsave(&c->lock, flags);
	while (!c->ended) {
		b = c->now;
		if (b && b->used + len > c->rules.buffer_bytes) {
			if (too_many(c)) {
				lost = true;
				break;
			}
			list_add_tail(&b->node, &c->full);
			c->full_count++;
			c->now = NULL;
			mod_delayed_work(worker, &c->work, 0);
		}
		if (!c->now) {
			if (!spare) {
				spin_unlock_irqrestore(&c->lock, flags);
				spare = new_buffer(c->rules.buffer_bytes);
				if (!spare) {
					atomic_inc(&c->events_lost);
					gb_etw_collector_put(c);
					return;
				}
				spin_lock_irqsave(&c->lock, flags);
				continue;
			}
			c->now = spare;
			spare = NULL;
			wait = flush_after(c);
			if (wait) {
				c->due = jiffies + wait;
				/* If the worker is on its way anyway it comes back by itself. */
				queue_delayed_work(worker, &c->work, wait);
			}
		}
		b = c->now;
		/* Within one buffer the time only goes forward. */
		if (ago != ETW_KEEPS_ITS_TIME)
			*(s64 *)(event + EVENT_TIME) = gb_etw_clock(c->rules.clock) -
						       (c->rules.clock == ETW_CLOCK_CYCLES ? div_s64(ago * tsc_khz, 10000) : ago);
		memcpy(b->data + b->used, event, len);
		b->used += len;
		break;
	}
	if (lost)
		atomic_inc(&c->events_lost);
	spin_unlock_irqrestore(&c->lock, flags);
	gb_etw_buffer_put(spare);
	gb_etw_collector_put(c);
}

/* ---- Handing out, all with the io lock ---- */

static void finish(struct gb_etw_collector *c, struct gb_etw_buffer *b)
{
	struct gb_etw_buffer_header *h = (struct gb_etw_buffer_header *)b->data;
	const int lost = atomic_read(&c->events_lost);

	h->bytes = c->rules.buffer_bytes;
	h->saved = b->used;
	h->current_at = c->rules.buffer_bytes + b->used; /* past the end: nothing comes in any more */
	h->time = gb_etw_clock(c->rules.clock);
	h->number = ++c->last_number;
	h->session = c->rules.number;
	h->state = ETW_BUFFER_FLUSHED;
	h->used = b->used;
	h->flags = ETW_BUFFER_FLUSH_MARK | ETW_BUFFER_PROCESSOR;
	if (atomic_xchg(&c->told_lost, lost) != lost)
		h->flags |= ETW_BUFFER_EVENTS_LOST;
	/* Readers take what is behind the last event for an event unless it has a size that cannot be. */
	memset(b->data + b->used, 0xff, c->rules.buffer_bytes - b->used);
}

static void keep(struct gb_etw_collector *c, struct gb_etw_buffer *b, bool ring)
{
	const u32 most = max(min(READ_ONCE(c->rules.most_buffers), MOST_KEPT_BYTES / c->rules.buffer_bytes), LEAST_KEPT);

	refcount_inc(&b->users);
	list_add_tail(&b->node, &c->kept);
	c->kept_count++;
	while (c->kept_count > most) {
		struct gb_etw_buffer *old = list_first_entry(&c->kept, struct gb_etw_buffer, node);

		list_del(&old->node);
		c->kept_count--;
		gb_etw_buffer_put(old);
		if (!ring)
			atomic_inc(&c->readers_lost);
	}
}

static void open_log(struct gb_etw_collector *c)
{
	if (c->log || c->log_failed || !c->log_name)
		return;
	if (!NT_SUCCESS(gb_etw_log_open(&c->rules, c->name, c->log_name, c->log_chars, &c->log))) {
		pr_info("glassbone[etw]: no log file for session %u\n", c->rules.number);
		c->log_failed = true;
	}
}

/* False: a reader has not taken everything yet. */
static bool hand_out(struct gb_etw_collector *c, bool all)
{
	const u32 mode = READ_ONCE(c->rules.mode);
	struct gb_etw_buffer *b, *next;
	struct list_head *node;
	LIST_HEAD(ready);
	unsigned long flags;
	bool done = true;

	spin_lock_irqsave(&c->lock, flags);
	list_splice_init(&c->full, &ready);
	c->full_count = 0;
	if (c->now && (all || (flush_after(c) && time_after_eq(jiffies, c->due)))) {
		list_add_tail(&c->now->node, &ready);
		c->now = NULL;
	}
	spin_unlock_irqrestore(&c->lock, flags);

	if (!list_empty(&ready))
		open_log(c);
	list_for_each_entry_safe(b, next, &ready, node) {
		list_del_init(&b->node);
		finish(c, b);
		if (c->log && !NT_SUCCESS(gb_etw_log_write(c->log, b)))
			atomic_inc(&c->file_lost);
		list_for_each(node, &c->readers)
			done &= gb_etw_reader_give(gb_etw_reader_of(node), b);
		if (mode & ETW_MODE_IN_MEMORY)
			keep(c, b, true);
		else if ((mode & ETW_MODE_REAL_TIME) && list_empty(&c->readers))
			keep(c, b, false);
		atomic_inc(&c->written);
		gb_etw_buffer_put(b);
	}
	list_for_each(node, &c->readers)
		done &= gb_etw_reader_go_on(gb_etw_reader_of(node));
	return done;
}

/* The worker comes back: soon for a reader that had no room, else when the current buffer is due. */
static void come_back(struct gb_etw_collector *c, bool done)
{
	unsigned long flags;

	spin_lock_irqsave(&c->lock, flags);
	c->retry_ms = done ? RETRY_MS : min(c->retry_ms * 2U, MOST_RETRY_MS);
	if (!c->ended && !gb_ke_is_unloading()) {
		if (!done)
			mod_delayed_work(worker, &c->work, msecs_to_jiffies(c->retry_ms));
		else if (c->now && flush_after(c))
			queue_delayed_work(worker, &c->work, time_after(c->due, jiffies) ? c->due - jiffies : 0);
	}
	spin_unlock_irqrestore(&c->lock, flags);
}

static void work_fn(struct work_struct *work)
{
	struct gb_etw_collector *c = container_of(to_delayed_work(work), struct gb_etw_collector, work);
	bool done;

	mutex_lock(&c->io);
	done = hand_out(c, false);
	mutex_unlock(&c->io);
	come_back(c, done);
}

/* ---- The sessions ---- */

static WCHAR *copy_text(const WCHAR *text, u16 chars)
{
	WCHAR *copy = kcalloc(chars + 1U, sizeof(WCHAR), GFP_KERNEL);

	if (copy && chars)
		memcpy(copy, text, chars * sizeof(WCHAR));
	return copy;
}

NTSTATUS gb_etw_collect_start(const struct gb_etw_rules *rules)
{
	struct gb_etw_collector *c = kzalloc(sizeof(*c), GFP_KERNEL);
	unsigned long flags;
	NTSTATUS st = STATUS_SUCCESS;

	if (!c)
		return STATUS_INSUFFICIENT_RESOURCES;
	refcount_set(&c->users, 1);
	c->retry_ms = RETRY_MS;
	c->rules = *rules;
	c->rules.buffer_bytes = ALIGN(clamp(rules->buffer_bytes, SZ_4K, SZ_1M), SZ_4K);
	c->rules.name = NULL;
	c->rules.file = NULL;
	spin_lock_init(&c->lock);
	mutex_init(&c->io);
	INIT_LIST_HEAD(&c->full);
	INIT_LIST_HEAD(&c->kept);
	INIT_LIST_HEAD(&c->readers);
	INIT_DELAYED_WORK(&c->work, work_fn);
	c->name = copy_text(rules->name, rules->name_chars);
	c->log_name = rules->file_chars ? copy_text(rules->file, rules->file_chars) : NULL;
	c->log_chars = rules->file_chars;
	if (!c->name || (rules->file_chars && !c->log_name))
		st = STATUS_INSUFFICIENT_RESOURCES;
	else if (c->log_name && !(rules->mode & (ETW_MODE_OPEN_LATER | ETW_MODE_IN_MEMORY)))
		st = gb_etw_log_open(&c->rules, c->name, c->log_name, c->log_chars, &c->log);
	if (rules->mode & ETW_MODE_IN_MEMORY)
		c->log_failed = true; /* Only a flush writes a file. */
	if (!NT_SUCCESS(st)) {
		gb_etw_collector_put(c);
		return st;
	}
	spin_lock_irqsave(&sessions_lock, flags);
	WARN_ON_ONCE(sessions[rules->number]);
	sessions[rules->number] = c;
	spin_unlock_irqrestore(&sessions_lock, flags);
	return STATUS_SUCCESS;
}

static void read_numbers(struct gb_etw_collector *c, struct gb_etw_numbers *numbers)
{
	numbers->written = atomic_read(&c->written);
	numbers->events_lost = atomic_read(&c->events_lost);
	numbers->file_lost = atomic_read(&c->file_lost);
	numbers->readers_lost = atomic_read(&c->readers_lost);
}

void gb_etw_collect_numbers(u16 session, struct gb_etw_numbers *numbers)
{
	struct gb_etw_collector *c = gb_etw_collector_get(session);

	memset(numbers, 0, sizeof(*numbers));
	if (c)
		read_numbers(c, numbers);
	gb_etw_collector_put(c);
}

void gb_etw_collect_stop(u16 session, struct gb_etw_numbers *numbers)
{
	struct gb_etw_collector *c;
	struct list_head *node, *next;
	unsigned long flags;

	memset(numbers, 0, sizeof(*numbers));
	spin_lock_irqsave(&sessions_lock, flags);
	c = sessions[session];
	sessions[session] = NULL;
	spin_unlock_irqrestore(&sessions_lock, flags);
	if (!c)
		return;
	spin_lock_irqsave(&c->lock, flags);
	c->ended = true;
	spin_unlock_irqrestore(&c->lock, flags);
	cancel_delayed_work_sync(&c->work);

	mutex_lock(&c->io);
	(void)hand_out(c, true);
	read_numbers(c, numbers);
	gb_etw_log_close(c->log, numbers);
	c->log = NULL;
	list_for_each_safe(node, next, &c->readers) {
		list_del_init(node);
		gb_etw_reader_end(gb_etw_reader_of(node));
	}
	mutex_unlock(&c->io);
	gb_etw_collector_put(c);
}

static void change(struct gb_etw_collector *c, u32 mode, u32 flush_timer, u32 most_buffers)
{
	unsigned long flags;

	spin_lock_irqsave(&c->lock, flags);
	WRITE_ONCE(c->rules.mode, mode);
	WRITE_ONCE(c->rules.flush_timer, flush_timer);
	WRITE_ONCE(c->rules.most_buffers, most_buffers);
	if (c->now && !c->ended && flush_after(c)) {
		c->due = jiffies + flush_after(c);
		mod_delayed_work(worker, &c->work, flush_after(c));
	}
	spin_unlock_irqrestore(&c->lock, flags);
}

void gb_etw_collect_change(u16 session, u32 mode, u32 flush_timer, u32 most_buffers)
{
	struct gb_etw_collector *c = gb_etw_collector_get(session);

	if (c)
		change(c, mode, flush_timer, most_buffers);
	gb_etw_collector_put(c);
}

void gb_etw_collect_leave_file(u16 session, u32 mode, u32 flush_timer, u32 most_buffers)
{
	struct gb_etw_collector *c = gb_etw_collector_get(session);
	struct gb_etw_numbers numbers;

	if (!c)
		return;
	mutex_lock(&c->io);
	(void)hand_out(c, true); /* still into the file */
	read_numbers(c, &numbers);
	gb_etw_log_close(c->log, &numbers);
	c->log = NULL;
	kfree(c->log_name);
	c->log_name = NULL;
	change(c, mode, flush_timer, most_buffers);
	mutex_unlock(&c->io);
	gb_etw_collector_put(c);
}

NTSTATUS gb_etw_collect_flush(u16 session, const WCHAR *file, u16 chars)
{
	struct gb_etw_collector *c = gb_etw_collector_get(session);
	struct gb_etw_numbers numbers;
	struct gb_etw_log *log;
	struct gb_etw_buffer *b;
	NTSTATUS st = STATUS_SUCCESS;

	if (!c)
		return STATUS_SUCCESS;
	mutex_lock(&c->io);
	come_back(c, hand_out(c, true));
	if (chars && (READ_ONCE(c->rules.mode) & ETW_MODE_IN_MEMORY)) {
		st = gb_etw_log_open(&c->rules, c->name, file, chars, &log);
		if (NT_SUCCESS(st)) {
			read_numbers(c, &numbers);
			list_for_each_entry(b, &c->kept, node)
				if (NT_SUCCESS(st))
					st = gb_etw_log_write(log, b);
			gb_etw_log_close(log, &numbers);
		}
	}
	mutex_unlock(&c->io);
	gb_etw_collector_put(c);
	return st;
}

NTSTATUS gb_etw_collect_next_file(u16 session, const WCHAR *file, u16 chars)
{
	struct gb_etw_collector *c = gb_etw_collector_get(session);
	struct gb_etw_numbers numbers;
	struct gb_etw_log *log = NULL;
	NTSTATUS st;

	if (!c)
		return STATUS_SUCCESS;
	mutex_lock(&c->io);
	if (!file) {
		st = c->log ? gb_etw_log_next(c->log) : STATUS_INVALID_PARAMETER;
	} else {
		st = gb_etw_log_open(&c->rules, c->name, file, chars, &log);
		if (NT_SUCCESS(st)) {
			(void)hand_out(c, true); /* still into the old one */
			read_numbers(c, &numbers);
			gb_etw_log_close(c->log, &numbers);
			c->log = log;
		}
	}
	mutex_unlock(&c->io);
	gb_etw_collector_put(c);
	return st;
}

int gb_etw_collect_init(void)
{
	worker = alloc_workqueue("glassbone_etw", WQ_UNBOUND | WQ_MEM_RECLAIM, 0);
	return worker ? 0 : -ENOMEM;
}

void gb_etw_collect_exit(void)
{
	struct gb_etw_numbers numbers;
	u16 i;

	for (i = 0; i < GB_ETW_MAX_SESSIONS; i++)
		gb_etw_collect_stop(i, &numbers);
	if (worker)
		destroy_workqueue(worker);
	worker = NULL;
}
