/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef GB_NT_WDDM_LINUX_H
#define GB_NT_WDDM_LINUX_H

#include <linux/iosys-map.h>

struct dma_buf;
struct gb_wddm_surface;

/* A picture in the memory of Linux' graphics driver. See nt_wddm_linux.c */
struct gb_wddm_linux {
	struct dma_buf *buf;
	size_t size;
	u8 *address; /* for the processor, if this driver copies the picture */
	struct iosys_map view; /* set when Linux' driver gave the address, and not a mapping of our own */
	bool shown; /* it may go to the screen or into a window */
};

bool gb_wddm_linux_is(const void *private, u32 size);
NTSTATUS gb_wddm_linux_take(const void *private, struct gb_wddm_linux *memory, struct gb_wddm_surface *surface, u32 *format);
void gb_wddm_linux_put(struct gb_wddm_linux *memory);
int gb_wddm_linux_file(struct dma_buf *buf);

#endif
