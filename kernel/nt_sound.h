/* SPDX-License-Identifier: GPL-2.0-only */
/* What Windows has played, on its way to the sound system of Linux (nt_sound.c) */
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

/* GLASSBONE_IOC_READ_SOUND, and the end of a descriptor of the device */
long gb_sound_read(struct file *listener, unsigned long arg);
void gb_sound_release(struct file *listener);

#endif
