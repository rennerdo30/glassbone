/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Program images in memory (docs/KERNEL.md, stage K7a).
 */
#ifndef _GLASSBONE_NT_IMAGE_H
#define _GLASSBONE_NT_IMAGE_H

#include <linux/build_bug.h>
#include <linux/stddef.h>
#include <linux/types.h>
#include "nt_abi.h"

struct file;
struct inode;

/* Native 64-bit SECTION_IMAGE_INFORMATION, including for a PE32 target. */
struct gb_sec_image_info {
	u64 transfer_address;
	u32 zero_bits, pad;
	u64 stack_reserve, stack_commit;
	u32 subsystem;
	u16 subsystem_minor, subsystem_major;
	u16 os_major, os_minor;
	u16 characteristics, dll_characteristics, machine;
	u8 contains_code, flags;
	u32 loader_flags, file_size, checksum;
};

static_assert(sizeof(struct gb_sec_image_info) == 64);
static_assert(offsetof(struct gb_sec_image_info, machine) == 48);

/* An image laid out as its sections want it, as a file of its own (nt_image_pages.c). */
struct gb_image {
	struct file *file;
	u64 base; /* the address it is relocated to, and what its header says */
	u64 preferred; /* what the file asks for */
	u64 size;
	struct gb_sec_image_info info;
};

enum gb_image_place {
	GB_IMAGE_AS_ASKED, /* where the file wants it */
	GB_IMAGE_SHARED,   /* a DLL has one address in all programs */
	GB_IMAGE_LOW,      /* and that is one a 32-bit pointer reaches, also for a 64-bit DLL */
};

/* The layout that all programs share. The caller owns out->file, which nobody can write to. */
NTSTATUS gb_image_shared(struct file *source, enum gb_image_place place, struct gb_image *out);

/* Whether a file runs: it is mapped as an image, or there is a section of it. Nobody may write to it then. */
bool gb_image_runs(const struct inode *inode);

/* Whether a mapping shows a layout that all programs share. */
bool gb_image_is_shared(const struct file *file);

long gb_image_layout_ioctl(unsigned long arg);
void gb_image_exit(void);

#endif /* _GLASSBONE_NT_IMAGE_H */
