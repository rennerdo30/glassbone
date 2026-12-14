/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Load-time binding of the Windows per-processor reads gs:[0x188] (current
 * KTHREAD) and gs:[0x30] (current TEB) in kernel images.
 */
#ifndef _GLASSBONE_GS_FIXUP_H
#define _GLASSBONE_GS_FIXUP_H

#include <linux/types.h>

/* Every image allocation carries two pages of stubs behind SizeOfImage. */
#define GB_GS_STUB_AREA_SIZE (2 * PAGE_SIZE)

/*
 * Rewrites the GS reads in the executable sections of a mapped, writable
 * image into calls to stubs placed at `stubs` (GB_GS_STUB_AREA_SIZE bytes,
 * within rel32 reach of the image). Returns the number of rewritten reads or
 * a negative errno.
 */
int gb_gs_fixup_image(u8 *base, u32 image_size, u8 *stubs, const char *name);

#endif /* _GLASSBONE_GS_FIXUP_H */
