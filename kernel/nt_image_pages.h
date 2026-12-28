/* SPDX-License-Identifier: GPL-2.0-only */
/* The pages of program images, made from the image file when somebody needs them (nt_image_pages.c) */
#ifndef _GLASSBONE_NT_IMAGE_PAGES_H
#define _GLASSBONE_NT_IMAGE_PAGES_H

#include <linux/types.h>

struct file;

/* A piece of the file and where it is in memory. What no piece covers is zero. */
struct gb_image_part {
	u32 rva, raw, bytes;
};

/* The relocations of one page of memory: where they are in the file, without their head */
struct gb_image_block {
	u32 page, raw, bytes;
};

/* How an image is made. Parts and blocks are sorted by address. */
struct gb_image_plan {
	struct file *source;
	u8 *headers; /* as programs see them */
	struct gb_image_part *parts;
	struct gb_image_block *blocks;
	u64 delta;   /* what every relocated word gets on top */
	u32 size, header_bytes, part_count, block_count;
};

void gb_image_plan_free(struct gb_image_plan *plan);

/*
 * A file that shows the image, for the owner of the layout. It takes the plan over, also if it fails. Programs get
 * files of their own from gb_image_pages_open(), to read, run and map as private.
 */
struct file *gb_image_pages_create(struct gb_image_plan *plan);
struct file *gb_image_pages_open(const struct file *image);

bool gb_image_is_pages(const struct file *file);

/* Whether anybody has the image open or mapped, besides the owner */
bool gb_image_pages_used(const struct file *image);

int gb_image_pages_init(void);
void gb_image_pages_exit(void);

#endif
