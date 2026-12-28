/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _GLASSBONE_NT_WOW64_H
#define _GLASSBONE_NT_WOW64_H

#include <linux/mm_types.h>
#include <linux/types.h>
#include "nt_abi.h"

/*
 * What a driver has to know about 32-bit programs. wow64.dll translates the arguments of a call, but not
 * the structures that a device request points to: they come with pointers and handles of 4 bytes.
 *
 * A form names the fields of such a structure in the order of the 64-bit one:
 *   p  a pointer or a size: 8 bytes, 4 in the 32-bit structure
 *   h  a handle, the same but extended with its sign
 *   d  4 bytes
 *   x  4 bytes that only the 64-bit structure has, to align the next field
 */
bool gb_wow64_caller(void);
u32 gb_wow64_size(const char *form); /* of the 32-bit structure */
void gb_wow64_widen(void *to, const void *from, const char *form);
void gb_wow64_narrow(void *to, const void *from, const char *form);
NTSTATUS gb_wow64_get(void *to, const void __user *from, const char *form);
NTSTATUS gb_wow64_put(void __user *to, const void *from, const char *form);

/* For vm_mmap: a 32-bit program only reaches memory at low addresses. */
unsigned long gb_wow64_map_flag(void);

/*
 * The status block of a request that may end after its call. That of a 32-bit program has 8 bytes. wow64.dll
 * passes a 64-bit one on its stack, which is gone by then, with the address of the program's own in it. It
 * is kept as that address with this bit; the functions below take both kinds. The address of a driver's block has all
 * of the highest bits set, so that both can be told apart.
 */
#define GB_IOSB_NARROW (1ULL << 62)

static inline bool gb_iosb_is_narrow(u64 iosb)
{
	return (iosb & (3ULL << 62)) == GB_IOSB_NARROW;
}

static inline u64 gb_iosb_address(u64 iosb)
{
	return gb_iosb_is_narrow(iosb) ? iosb & ~GB_IOSB_NARROW : iosb;
}

u64 gb_iosb_of_wow64(u64 iosb);                        /* from the 64-bit block of the caller */
bool gb_iosb_put(u64 iosb, NTSTATUS status, u64 info); /* to the caller */
bool gb_iosb_put_in(struct mm_struct *mm, u64 iosb, NTSTATUS status, u64 info);

#endif
