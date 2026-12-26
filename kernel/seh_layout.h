/* SPDX-License-Identifier: GPL-2.0-only */
/* Offsets that seh_entry.S and seh.c share; seh.c checks them at build time. */
#ifndef _GLASSBONE_SEH_LAYOUT_H
#define _GLASSBONE_SEH_LAYOUT_H

/* struct gb_seh_trap: the registers as struct pt_regs, then these */
#define GB_SEH_TRAP_KIND   0xa8
#define GB_SEH_TRAP_VALUE  0xb0
#define GB_SEH_TRAP_ERROR  0xb8
#define GB_SEH_TRAP_SIZE   0xc0

/* Kinds: the value is the address, the status or the driver's record */
#define GB_SEH_FAULT       0
#define GB_SEH_DIVIDE      1
#define GB_SEH_STATUS      2
#define GB_SEH_RECORD      3

/* Room for struct gb_seh_work */
#define GB_SEH_WORK_SIZE   5120

/* CONTEXT for x64 */
#define GB_CONTEXT_FLAGS   0x44
#define GB_CONTEXT_RAX     0x78
#define GB_CONTEXT_RCX     0x80
#define GB_CONTEXT_RDX     0x88
#define GB_CONTEXT_RBX     0x90
#define GB_CONTEXT_RSP     0x98
#define GB_CONTEXT_RBP     0xa0
#define GB_CONTEXT_RSI     0xa8
#define GB_CONTEXT_RDI     0xb0
#define GB_CONTEXT_R8      0xb8
#define GB_CONTEXT_RIP     0xf8
#define GB_CONTEXT_XMM     0x1a0

#endif /* _GLASSBONE_SEH_LAYOUT_H */
