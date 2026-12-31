// SPDX-License-Identifier: GPL-2.0-only
/*
 * The mouse pointer. Windows gives its shape to the graphics driver, as to a card that draws the pointer by itself. Here the desktop of
 * Linux draws it: who shows the screen asks for the shape and makes it the pointer of its window. So it moves without delay.
 */
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/uaccess.h>

#include "../include/glassbone_uapi.h"
#include "nt_wddm.h"

/* DXGKARG_SETPOINTERSHAPE */
struct shape_argument {
	u32 flags, width, height, pitch, source, pad;
	const void *pixels;
	u32 hot_x, hot_y;
};
static_assert(offsetof(struct shape_argument, hot_x) == 0x20);

/* DXGKARG_SETPOINTERPOSITION */
struct position_argument {
	u32 source;
	s32 x, y;
	u32 flags;
};

#define POSITION_VISIBLE 1U
#define MOST_PIXELS      64U /* in each direction, as the driver has said to Windows */

static DEFINE_SPINLOCK(pointer_lock);
static struct gb_pointer pointer;
static u8 pointer_pixels[GB_POINTER_BYTES];

NTSTATUS NTAPI gb_ddi_set_pointer_shape(PVOID adapter, PVOID argument)
{
	const struct shape_argument *shape = argument;
	unsigned long flags;
	size_t bytes;

	(void)adapter;
	if (!shape || !shape->pixels || !shape->width || !shape->height || shape->width > MOST_PIXELS || shape->height > MOST_PIXELS)
		return STATUS_INVALID_PARAMETER;
	bytes = (size_t)shape->pitch * shape->height * (shape->flags & GB_POINTER_MONOCHROME ? 2 : 1);
	if (bytes > sizeof(pointer_pixels))
		return STATUS_INVALID_PARAMETER;
	spin_lock_irqsave(&pointer_lock, flags);
	memcpy(pointer_pixels, shape->pixels, bytes);
	memset(pointer_pixels + bytes, 0, sizeof(pointer_pixels) - bytes);
	pointer.kind = shape->flags & (GB_POINTER_MONOCHROME | GB_POINTER_COLOR | GB_POINTER_MASKED);
	pointer.width = shape->width;
	pointer.height = shape->height;
	pointer.pitch = shape->pitch;
	pointer.hot_x = shape->hot_x;
	pointer.hot_y = shape->hot_y;
	pointer.sequence++;
	spin_unlock_irqrestore(&pointer_lock, flags);
	return STATUS_SUCCESS;
}

NTSTATUS NTAPI gb_ddi_set_pointer_position(PVOID adapter, PVOID argument)
{
	const struct position_argument *position = argument;
	unsigned long flags;

	(void)adapter;
	if (!position)
		return STATUS_INVALID_PARAMETER;
	spin_lock_irqsave(&pointer_lock, flags);
	pointer.visible = position->flags & POSITION_VISIBLE;
	pointer.x = position->x;
	pointer.y = position->y;
	spin_unlock_irqrestore(&pointer_lock, flags);
	return STATUS_SUCCESS;
}

long gb_ioctl_get_pointer(unsigned long arg)
{
	struct gb_pointer request, now;
	unsigned long flags;
	u8 *pixels = NULL;
	long rc = 0;

	if (copy_from_user(&request, (void __user *)arg, sizeof(request)))
		return -EFAULT;
	if (request.sequence != READ_ONCE(pointer.sequence)) {
		pixels = kmalloc(GB_POINTER_BYTES, GFP_KERNEL);
		if (!pixels)
			return -ENOMEM;
	}
	spin_lock_irqsave(&pointer_lock, flags);
	now = pointer;
	if (pixels)
		memcpy(pixels, pointer_pixels, GB_POINTER_BYTES);
	else
		now.sequence = request.sequence; /* what came in between is for the next time */
	spin_unlock_irqrestore(&pointer_lock, flags);
	now.x += now.hot_x; /* Windows says where the picture begins */
	now.y += now.hot_y;
	now.pixels = request.pixels;
	if ((pixels && copy_to_user(u64_to_user_ptr(request.pixels), pixels, GB_POINTER_BYTES)) ||
	    copy_to_user((void __user *)arg, &now, sizeof(now)))
		rc = -EFAULT;
	kfree(pixels);
	return rc;
}
