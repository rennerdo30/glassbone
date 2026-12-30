/* SPDX-License-Identifier: GPL-2.0-only */
/* What Windows plays and records, on its way to and from the sound system of Linux (nt_sound.c) */
#ifndef _GLASSBONE_NT_SOUND_H
#define _GLASSBONE_NT_SOUND_H

#include <linux/types.h>

struct file;

struct gb_sound_format {
	u32 rate;
	u16 channels;
	u16 bits;     /* of one sample of one channel */
	bool is_float;
};

int gb_sound_init(void);
void gb_sound_exit(void);
/* @owner plays from now on. Whoever played before is no longer heard. May sleep */
void gb_sound_begin(const void *owner, const struct gb_sound_format *format);
void gb_sound_end(const void *owner);
/* The next piece that @owner has played. Any context */
void gb_sound_played(const void *owner, const void *data, u32 bytes);
/* How much faster the listener's sound card runs than the clock of this computer, in millionths. Any context */
s32 gb_sound_pace(void);

/* @owner records from now on, with the only microphone there is. May sleep */
void gb_mic_begin(const void *owner, const struct gb_sound_format *format);
void gb_mic_end(const void *owner);
/* How many bytes have come for @owner and are not taken yet. @gives: Linux is recording. Any context */
u32 gb_mic_ready(const void *owner, bool *gives);
/* Takes up to @bytes; the rest becomes silence. Any context */
void gb_mic_take(const void *owner, void *to, u32 bytes);
/* How much faster samples should be taken, so that the store neither fills nor runs dry; in millionths. Any context */
s32 gb_mic_pace(void);

/* GLASSBONE_IOC_READ_SOUND, GLASSBONE_IOC_GIVE_SOUND, and the end of a descriptor of the device */
long gb_sound_read(struct file *listener, unsigned long arg);
long gb_mic_give(struct file *giver, unsigned long arg);
void gb_sound_release(struct file *listener);

#endif
