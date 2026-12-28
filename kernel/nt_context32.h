/* SPDX-License-Identifier: GPL-2.0-only */
/* The registers of a thread in 32-bit code as WOW64_CONTEXT (nt_context32.c) */
#ifndef _GLASSBONE_NT_CONTEXT32_H
#define _GLASSBONE_NT_CONTEXT32_H

#include <linux/build_bug.h>
#include <linux/types.h>

/* The start of the ucontext that Linux gives to a signal handler */
struct gb_signal_frame {
	u64 head[5];
	u64 r8, r9, r10, r11, r12, r13, r14, r15, di, si, bp, bx, dx, ax, cx, sp, ip, eflags;
	u16 cs, gs, fs, ss;
	u64 err, trapno, oldmask, cr2;
	u64 fpstate;
};
static_assert(sizeof(struct gb_signal_frame) == 40 + 24 * 8);

#define GB_FXSAVE_BYTES    512
#define GB_SETTABLE_EFLAGS 0x0DD5U /* arithmetic, trap and direction */
#define GB_SELECTOR_CODE32 0x23U
#define GB_SELECTOR_TEB32  0x53U /* what Windows says; here it is an entry of the LDT */

/* WOW64_CONTEXT */
struct gb_context32 {
	u32 flags;
	u32 dr[6];
	struct {
		u32 control, status, tags, error_offset, error_selector, data_offset, data_selector;
		u8 st[8][10];
		u32 cr0;
	} x87;
	u32 gs, fs, es, ds;
	u32 di, si, bx, dx, cx, ax;
	u32 bp, ip, cs, eflags, sp, ss;
	u8 fxsave[GB_FXSAVE_BYTES];
} __packed;
static_assert(sizeof(struct gb_context32) == 0x2CC);

/* Both only do the parts that @c->flags names. @fxsave is the state that belongs to the frame. */
void gb_context32_read(struct gb_context32 *c, const struct gb_signal_frame *f, const u8 *fxsave);
/* True when @fxsave has changed */
bool gb_context32_write(const struct gb_context32 *c, struct gb_signal_frame *f, u8 *fxsave);

#endif
