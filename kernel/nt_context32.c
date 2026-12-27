// SPDX-License-Identifier: GPL-2.0-only
/*
 * The registers of a thread that was stopped in 32-bit code, as WOW64_CONTEXT and back. A 32-bit program sees the
 * state of the x87 unit twice in there: as FNSAVE writes it and as FXSAVE does.
 */
#include <linux/kernel.h>
#include <linux/string.h>
#include "nt_context32.h"

#define CONTEXT_I386      0x00010000U
#define CONTEXT_CONTROL   0x01U
#define CONTEXT_INTEGER   0x02U
#define CONTEXT_SEGMENTS  0x04U
#define CONTEXT_X87       0x08U
#define CONTEXT_DEBUG     0x10U
#define CONTEXT_EXTENDED  0x20U
#define CONTEXT_PARTS     0x3FU
#define SELECTOR_DATA     0x2BU
#define SELECTOR_TEB      0x53U /* what Windows says; here it is an entry of the LDT */

/* FXSAVE */
#define FX_CONTROL        0
#define FX_STATUS         2
#define FX_TAGS           4
#define FX_ERROR_OFFSET   8
#define FX_ERROR_SELECTOR 12
#define FX_DATA_OFFSET    16
#define FX_DATA_SELECTOR  20
#define FX_REGISTERS      32
#define FX_REGISTER_BYTES 16

#define TAG_EMPTY         3U
#define UPPER_ONES        0xFFFF0000U /* of the 16-bit words of FNSAVE */

/* FXSAVE has a bit for each register that is in use, by its number. FNSAVE has two bits, 3 for an empty one. */
static u32 full_tags(u8 in_use)
{
	u32 tags = 0, i;

	for (i = 0; i < 8; i++)
		if (!(in_use & BIT(i)))
			tags |= TAG_EMPTY << (2 * i);
	return tags;
}

static u8 short_tags(u32 tags)
{
	u8 in_use = 0;
	u32 i;

	for (i = 0; i < 8; i++)
		if (((tags >> (2 * i)) & TAG_EMPTY) != TAG_EMPTY)
			in_use |= BIT(i);
	return in_use;
}

static u16 word_at(const u8 *fx, u32 at)
{
	u16 v;

	memcpy(&v, fx + at, sizeof(v));
	return v;
}

static u32 dword_at(const u8 *fx, u32 at)
{
	u32 v;

	memcpy(&v, fx + at, sizeof(v));
	return v;
}

void gb_context32_read(struct gb_context32 *c, const struct gb_signal_frame *f, const u8 *fxsave)
{
	u32 i;

	c->flags = CONTEXT_I386 | (c->flags & CONTEXT_PARTS);
	if (c->flags & CONTEXT_CONTROL) {
		c->bp = (u32)f->bp;
		c->ip = (u32)f->ip;
		c->cs = GB_SELECTOR_CODE32;
		c->eflags = (u32)f->eflags;
		c->sp = (u32)f->sp;
		c->ss = SELECTOR_DATA;
	}
	if (c->flags & CONTEXT_INTEGER) {
		c->di = (u32)f->di;
		c->si = (u32)f->si;
		c->bx = (u32)f->bx;
		c->dx = (u32)f->dx;
		c->cx = (u32)f->cx;
		c->ax = (u32)f->ax;
	}
	if (c->flags & CONTEXT_SEGMENTS) {
		c->gs = c->es = c->ds = SELECTOR_DATA;
		c->fs = SELECTOR_TEB;
	}
	if (c->flags & CONTEXT_X87) {
		c->x87.control = UPPER_ONES | word_at(fxsave, FX_CONTROL);
		c->x87.status = UPPER_ONES | word_at(fxsave, FX_STATUS);
		c->x87.tags = UPPER_ONES | full_tags(fxsave[FX_TAGS]);
		c->x87.error_offset = dword_at(fxsave, FX_ERROR_OFFSET);
		c->x87.error_selector = dword_at(fxsave, FX_ERROR_SELECTOR);
		c->x87.data_offset = dword_at(fxsave, FX_DATA_OFFSET);
		c->x87.data_selector = dword_at(fxsave, FX_DATA_SELECTOR);
		for (i = 0; i < ARRAY_SIZE(c->x87.st); i++)
			memcpy(c->x87.st[i], fxsave + FX_REGISTERS + i * FX_REGISTER_BYTES, sizeof(c->x87.st[i]));
		c->x87.cr0 = 0;
	}
	if (c->flags & CONTEXT_DEBUG) /* hardware breakpoints are not done */
		memset(c->dr, 0, sizeof(c->dr));
	if (c->flags & CONTEXT_EXTENDED)
		memcpy(c->fxsave, fxsave, sizeof(c->fxsave));
}

bool gb_context32_write(const struct gb_context32 *c, struct gb_signal_frame *f, u8 *fxsave)
{
	u16 control, status;
	u32 i;

	if (c->flags & CONTEXT_CONTROL) {
		f->bp = c->bp;
		f->ip = c->ip;
		f->eflags = (f->eflags & ~(u64)GB_SETTABLE_EFLAGS) | (c->eflags & GB_SETTABLE_EFLAGS);
		f->sp = c->sp;
	}
	if (c->flags & CONTEXT_INTEGER) {
		f->di = c->di;
		f->si = c->si;
		f->bx = c->bx;
		f->dx = c->dx;
		f->cx = c->cx;
		f->ax = c->ax;
	}
	if (c->flags & CONTEXT_EXTENDED) { /* this one has everything */
		memcpy(fxsave, c->fxsave, sizeof(c->fxsave));
		return true;
	}
	if (!(c->flags & CONTEXT_X87))
		return false;
	control = (u16)c->x87.control;
	status = (u16)c->x87.status;
	memcpy(fxsave + FX_CONTROL, &control, sizeof(control));
	memcpy(fxsave + FX_STATUS, &status, sizeof(status));
	fxsave[FX_TAGS] = short_tags(c->x87.tags);
	for (i = 0; i < ARRAY_SIZE(c->x87.st); i++)
		memcpy(fxsave + FX_REGISTERS + i * FX_REGISTER_BYTES, c->x87.st[i], sizeof(c->x87.st[i]));
	return true;
}
