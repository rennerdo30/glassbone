// SPDX-License-Identifier: GPL-2.0-only
/*
 * What Windows plays and records, on its way to and from the sound system of Linux.
 *
 * The audio engine of Windows writes into the ring buffer of the sound card that nt_audio.c is. The buffer holds some 20 ms, and
 * each piece is there until the engine writes the one after the next. So the interrupt of that card copies what it has "played"
 * into the store here, which holds much more. The program that shows Windows, "gbctl display", takes it from there
 * (GLASSBONE_IOC_READ_SOUND) and plays it in the session of the user, who has PipeWire or PulseAudio there.
 *
 * Two clocks never agree. Here Windows' card follows the real one: the listener says how fast that runs, and nt_audio.c asks
 * gb_sound_pace() for it. So nothing has to be stretched or thrown away.
 *
 * The microphone is the same in the other direction: "gbctl display" records and gives (GLASSBONE_IOC_GIVE_SOUND), nt_audio.c takes.
 * It records only while a program in Windows listens.
 */
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/ktime.h>
#include <linux/math64.h>
#include <linux/mutex.h>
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

/* What waits for Windows in the store of the microphone, in milliseconds: this is wanted, and with so much the oldest part goes */
#define MIC_WANTED_MS 30U
#define MIC_MOST_MS   200U
#define MIC_SILENT_NS (200ULL * NSEC_PER_MSEC) /* who has given nothing for so long gives nothing */
#define PACE_PER_MS   40       /* millionths for each millisecond that the store is off */
#define AVERAGE_OF    64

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

static struct {
	spinlock_t lock;
	u8 *store;
	u64 given, taken;       /* bytes since the recording began; what is between them is in the store */
	u64 given_ns;           /* when something came last; 0: nothing yet */
	s64 waits_us;           /* how much is in the store on average */
	u32 stream;             /* counts the recordings */
	const void *owner;
	const struct file *giver;
	struct gb_sound_format format;
} mic;
static DECLARE_WAIT_QUEUE_HEAD(wanted);
static DEFINE_MUTEX(giving);

int gb_sound_init(void)
{
	spin_lock_init(&line.lock);
	spin_lock_init(&mic.lock);
	line.store = vzalloc(STORE_BYTES);
	mic.store = vzalloc(STORE_BYTES);
	return line.store && mic.store ? 0 : -ENOMEM;
}

void gb_sound_exit(void)
{
	vfree(line.store);
	line.store = NULL;
	vfree(mic.store);
	mic.store = NULL;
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
	gb_audio_levels(false, s.volume, &s.muted);
	return copy_to_user((void __user *)arg, &s, sizeof(s)) ? -EFAULT : 0;
}

/* ---- The microphone ---- */

/* With the lock */
static u32 mic_bytes_of(u32 ms)
{
	return mic.format.rate / 100U * ms / 10U * mic.format.channels * mic.format.bits / 8U;
}

void gb_mic_begin(const void *owner, const struct gb_sound_format *format)
{
	unsigned long flags;

	spin_lock_irqsave(&mic.lock, flags);
	mic.owner = owner;
	mic.format = *format;
	mic.given = 0;
	mic.taken = 0;
	mic.given_ns = 0;
	mic.waits_us = MIC_WANTED_MS * USEC_PER_MSEC;
	mic.stream++;
	spin_unlock_irqrestore(&mic.lock, flags);
	wake_up_interruptible(&wanted);
}

void gb_mic_end(const void *owner)
{
	unsigned long flags;

	spin_lock_irqsave(&mic.lock, flags);
	if (mic.owner == owner)
		mic.owner = NULL;
	spin_unlock_irqrestore(&mic.lock, flags);
	wake_up_interruptible(&wanted);
}

u32 gb_mic_ready(const void *owner, bool *gives)
{
	unsigned long flags;
	u32 ready = 0;

	*gives = false;
	spin_lock_irqsave(&mic.lock, flags);
	if (mic.owner == owner) {
		ready = (u32)(mic.given - mic.taken);
		*gives = mic.given_ns && ktime_get_ns() - mic.given_ns < MIC_SILENT_NS;
	}
	spin_unlock_irqrestore(&mic.lock, flags);
	return ready;
}

void gb_mic_take(const void *owner, void *to, u32 bytes)
{
	unsigned long flags;
	u32 got = 0, at, first;

	spin_lock_irqsave(&mic.lock, flags);
	if (mic.owner == owner && mic.store) {
		got = min_t(u64, bytes, mic.given - mic.taken);
		at = mic.taken & (STORE_BYTES - 1);
		first = min(got, STORE_BYTES - at);
		memcpy(to, mic.store + at, first);
		memcpy((u8 *)to + first, mic.store, got - first);
		mic.taken += got;
	}
	spin_unlock_irqrestore(&mic.lock, flags);
	memset((u8 *)to + got, 0, bytes - got);
}

s32 gb_mic_pace(void)
{
	unsigned long flags;
	u64 second;
	s64 off = 0;

	spin_lock_irqsave(&mic.lock, flags);
	second = mic_bytes_of(MSEC_PER_SEC);
	if (mic.owner && mic.given_ns && second) {
		const s64 waits = div64_u64((mic.given - mic.taken) * USEC_PER_SEC, second);

		mic.waits_us += div_s64(waits - mic.waits_us, AVERAGE_OF);
		off = mic.waits_us - MIC_WANTED_MS * USEC_PER_MSEC;
	}
	spin_unlock_irqrestore(&mic.lock, flags);
	return (s32)clamp_t(s64, div_s64(off * PACE_PER_MS, USEC_PER_MSEC), -PACE_MOST, PACE_MOST);
}

/* Puts samples behind those that are there. The lock is not held while they are copied: nobody looks at that part before it counts. */
static bool take_in(const struct gb_sound_in *s)
{
	u32 at, first, block, most;
	unsigned long flags;
	bool good;
	u64 begin;

	spin_lock_irqsave(&mic.lock, flags);
	begin = mic.given;
	good = mic.owner && s->stream == mic.stream && s->length <= STORE_BYTES - (mic.given - mic.taken);
	spin_unlock_irqrestore(&mic.lock, flags);
	if (!good)
		return true; /* too late, nobody wants it */
	at = begin & (STORE_BYTES - 1);
	first = min(s->length, STORE_BYTES - at);
	if (copy_from_user(mic.store + at, u64_to_user_ptr(s->buffer), first) ||
	    copy_from_user(mic.store, u64_to_user_ptr(s->buffer + first), s->length - first))
		return false;
	spin_lock_irqsave(&mic.lock, flags);
	if (mic.owner && s->stream == mic.stream) {
		block = max(1U, (u32)mic.format.channels * mic.format.bits / 8U);
		mic.given += s->length - s->length % block;
		mic.given_ns = ktime_get_ns();
		most = max(mic_bytes_of(MIC_MOST_MS), 2 * s->length);
		if (mic.given - mic.taken > most) /* Windows was busy, or the first piece was a long one */
			mic.taken = mic.given - rounddown(max(mic_bytes_of(MIC_WANTED_MS), block), block);
	}
	spin_unlock_irqrestore(&mic.lock, flags);
	return true;
}

static bool is_wanted(u32 stream)
{
	unsigned long flags;
	bool news;

	spin_lock_irqsave(&mic.lock, flags);
	news = mic.owner || stream != mic.stream;
	spin_unlock_irqrestore(&mic.lock, flags);
	return news || gb_windows_ended();
}

long gb_mic_give(struct file *giver, unsigned long arg)
{
	struct gb_sound_in s;
	unsigned long flags;
	bool taken;

	if (copy_from_user(&s, (const void __user *)arg, sizeof(s)))
		return -EFAULT;
	if (!mic.store || gb_windows_ended())
		return -ENODEV;
	if (s.length > STORE_BYTES / 2)
		return -EINVAL;
	/* Two windows that show the same Windows: only one of them records. */
	spin_lock_irqsave(&mic.lock, flags);
	if (!mic.giver)
		mic.giver = giver;
	taken = mic.giver != giver;
	spin_unlock_irqrestore(&mic.lock, flags);
	if (taken)
		return -EBUSY;

	if (s.length) {
		mutex_lock(&giving);
		taken = take_in(&s);
		mutex_unlock(&giving);
		if (!taken)
			return -EFAULT;
	} else if (wait_event_interruptible_timeout(wanted, is_wanted(s.stream), msecs_to_jiffies(min(s.wait_ms, WAIT_MOST))) < 0) {
		return -EINTR;
	}
	if (gb_windows_ended())
		return -ENODEV;
	spin_lock_irqsave(&mic.lock, flags);
	s.stream = mic.stream;
	s.rate = mic.format.rate;
	s.channels = mic.format.channels;
	s.bits = mic.format.bits;
	s.is_float = mic.format.is_float;
	s.records = mic.owner != NULL;
	spin_unlock_irqrestore(&mic.lock, flags);
	gb_audio_levels(true, s.volume, &s.muted);
	return copy_to_user((void __user *)arg, &s, sizeof(s)) ? -EFAULT : 0;
}

void gb_sound_release(struct file *listener)
{
	unsigned long flags;

	spin_lock_irqsave(&mic.lock, flags);
	if (mic.giver == listener)
		mic.giver = NULL;
	spin_unlock_irqrestore(&mic.lock, flags);
	spin_lock_irqsave(&line.lock, flags);
	if (line.listener == listener) {
		line.listener = NULL;
		line.pace = 0;
	}
	spin_unlock_irqrestore(&line.lock, flags);
}
