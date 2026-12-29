// SPDX-License-Identifier: GPL-2.0-only
/*
 * What Windows has played, on its way to the sound system of Linux.
 *
 * The audio engine of Windows writes into the ring buffer of the sound card that nt_audio.c is. The buffer holds some 20 ms, and
 * each piece is there until the engine writes the one after the next. So the interrupt of that card copies what it has "played"
 * into the store here, which holds much more. The program that shows Windows, "gbctl display", takes it from there
 * (GLASSBONE_IOC_READ_SOUND) and plays it in the session of the user, who has PipeWire or PulseAudio there.
 *
 * Two clocks never agree. Here Windows' card follows the real one: the listener says how fast that runs, and nt_audio.c asks
 * gb_sound_pace() for it. So nothing has to be stretched or thrown away.
 */
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/spinlock.h>
#include <linux/uaccess.h>
#include <linux/vmalloc.h>
#include <linux/wait.h>

#include "nt_audio.h"
#include "nt_shutdown.h"
#include "nt_sound.h"
#include "../include/glassbone_uapi.h"

#define STORE_BYTES (1U << 20) /* 2.7 seconds at 48 kHz, two channels, 32 bits */
#define PACE_MOST   5000       /* millionths: half a percent, nobody hears that */
#define WAIT_MOST   2000U      /* milliseconds */

static struct {
	spinlock_t lock;
	u8 *store;
	u64 end;                /* bytes that ever went in; the last STORE_BYTES of them are there */
	u64 begin;              /* where the sound that plays now began */
	u32 stream;             /* counts the sounds */
	const void *owner;
	const struct file *listener;
	struct gb_sound_format format;
	s32 pace;
} line;
static DECLARE_WAIT_QUEUE_HEAD(more);

int gb_sound_init(void)
{
	spin_lock_init(&line.lock);
	line.store = vzalloc(STORE_BYTES);
	return line.store ? 0 : -ENOMEM;
}

void gb_sound_exit(void)
{
	vfree(line.store);
	line.store = NULL;
}

void gb_sound_begin(const void *owner, const struct gb_sound_format *format)
{
	unsigned long flags;

	spin_lock_irqsave(&line.lock, flags);
	line.owner = owner;
	line.format = *format;
	line.begin = line.end;
	line.stream++;
	spin_unlock_irqrestore(&line.lock, flags);
	wake_up_interruptible(&more);
}

void gb_sound_end(const void *owner)
{
	unsigned long flags;

	spin_lock_irqsave(&line.lock, flags);
	if (line.owner == owner)
		line.owner = NULL;
	spin_unlock_irqrestore(&line.lock, flags);
	wake_up_interruptible(&more);
}

void gb_sound_played(const void *owner, const void *data, u32 bytes)
{
	unsigned long flags;
	u32 at, first;

	spin_lock_irqsave(&line.lock, flags);
	if (line.owner == owner && line.store && bytes <= STORE_BYTES) {
		at = line.end & (STORE_BYTES - 1);
		first = min(bytes, STORE_BYTES - at);
		memcpy(line.store + at, data, first);
		memcpy(line.store, (const u8 *)data + first, bytes - first);
		line.end += bytes;
	}
	spin_unlock_irqrestore(&line.lock, flags);
	wake_up_interruptible(&more);
}

s32 gb_sound_pace(void)
{
	return READ_ONCE(line.pace);
}

static bool has_news(const struct gb_sound *s)
{
	unsigned long flags;
	bool news;

	spin_lock_irqsave(&line.lock, flags);
	news = s->stream != line.stream || s->position != line.end;
	spin_unlock_irqrestore(&line.lock, flags);
	return news;
}

/* Copies a part of the store. False when it was overwritten meanwhile */
static bool copy_part(u64 from, u32 bytes, u8 __user *to, bool *fault)
{
	const u32 at = from & (STORE_BYTES - 1), first = min(bytes, STORE_BYTES - at);
	unsigned long flags;
	bool there;

	*fault = copy_to_user(to, line.store + at, first) || copy_to_user(to + first, line.store, bytes - first);
	spin_lock_irqsave(&line.lock, flags);
	there = line.end - from <= STORE_BYTES;
	spin_unlock_irqrestore(&line.lock, flags);
	return there;
}

long gb_sound_read(struct file *listener, unsigned long arg)
{
	struct gb_sound s;
	unsigned long flags;
	u32 room, block;
	bool fault, taken;
	u64 from;

	if (copy_from_user(&s, (const void __user *)arg, sizeof(s)))
		return -EFAULT;
	if (!line.store || gb_windows_ended())
		return -ENODEV;
	/* Two windows that show the same Windows: only one of them is heard. */
	spin_lock_irqsave(&line.lock, flags);
	if (!line.listener) {
		line.listener = listener; /* and hears what comes from now on */
		s.stream = line.stream;
		s.position = line.end;
	}
	taken = line.listener != listener;
	if (!taken)
		line.pace = clamp(s.pace, -PACE_MOST, PACE_MOST);
	spin_unlock_irqrestore(&line.lock, flags);
	if (taken)
		return -EBUSY;

	if (wait_event_interruptible_timeout(more, has_news(&s), msecs_to_jiffies(min(s.wait_ms, WAIT_MOST))) < 0)
		return -EINTR;
	if (gb_windows_ended())
		return -ENODEV; /* the listener lets go of the module */
	room = s.length;
	do {
		spin_lock_irqsave(&line.lock, flags);
		from = s.position;
		if (s.stream != line.stream)
			from = line.begin;
		if (from > line.end || line.end - from > STORE_BYTES) /* slept too long */
			from = line.end;
		s.stream = line.stream;
		s.rate = line.format.rate;
		s.channels = line.format.channels;
		s.bits = line.format.bits;
		s.is_float = line.format.is_float;
		s.plays = line.owner != NULL;
		block = max(1U, (u32)s.channels * s.bits / 8U);
		s.length = min_t(u64, line.end - from, room);
		s.length -= s.length % block;
		s.behind = min_t(u64, line.end - from - s.length, U32_MAX);
		spin_unlock_irqrestore(&line.lock, flags);
	} while (!copy_part(from, s.length, u64_to_user_ptr(s.buffer), &fault) && !fault);
	if (fault)
		return -EFAULT;
	s.position = from + s.length;
	gb_audio_levels(s.volume, &s.muted);
	return copy_to_user((void __user *)arg, &s, sizeof(s)) ? -EFAULT : 0;
}

void gb_sound_release(struct file *listener)
{
	unsigned long flags;

	spin_lock_irqsave(&line.lock, flags);
	if (line.listener == listener) {
		line.listener = NULL;
		line.pace = 0;
	}
	spin_unlock_irqrestore(&line.lock, flags);
}
