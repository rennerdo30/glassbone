/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Who calls a service. A program passes addresses in its own memory. A driver calls the same service through a Zw function
 * (nt_zw.c), with the previous mode set to KernelMode; then the addresses may be the kernel's.
 *
 * To be included last: in a file with services it takes the place of Linux' functions for user memory. An address of a program
 * goes to those, whoever calls. An address of the kernel is good only when the kernel calls.
 */
#ifndef _GLASSBONE_NT_CALLER_H
#define _GLASSBONE_NT_CALLER_H

#include <linux/uaccess.h>
#include "nt_ob.h"

unsigned long gb_copy_from_kernel_caller(void *to, const void *from, unsigned long bytes);
unsigned long gb_copy_to_kernel_caller(void *to, const void *from, unsigned long bytes);
unsigned long gb_clear_for_kernel_caller(void *to, unsigned long bytes);

static __always_inline unsigned long gb_copy_from_caller(void *to, const void __user *from, unsigned long bytes)
{
	if (likely((__force unsigned long)from < TASK_SIZE_MAX))
		return copy_from_user(to, from, bytes);
	return gb_copy_from_kernel_caller(to, (__force const void *)from, bytes);
}

static __always_inline unsigned long gb_copy_to_caller(void __user *to, const void *from, unsigned long bytes)
{
	if (likely((__force unsigned long)to < TASK_SIZE_MAX))
		return copy_to_user(to, from, bytes);
	return gb_copy_to_kernel_caller((__force void *)to, from, bytes);
}

static __always_inline unsigned long gb_clear_for_caller(void __user *to, unsigned long bytes)
{
	if (likely((__force unsigned long)to < TASK_SIZE_MAX))
		return clear_user(to, bytes);
	return gb_clear_for_kernel_caller((__force void *)to, bytes);
}

static __always_inline bool gb_caller_can_use(const void __user *at, unsigned long bytes)
{
	return access_ok(at, bytes) || ((__force unsigned long)at >= TASK_SIZE_MAX && gb_caller_is_kernel());
}

#undef copy_from_user
#undef copy_to_user
#undef clear_user
#undef get_user
#undef put_user
#undef access_ok
#define copy_from_user(to, from, bytes) gb_copy_from_caller(to, from, bytes)
#define copy_to_user(to, from, bytes)   gb_copy_to_caller(to, from, bytes)
#define clear_user(to, bytes)           gb_clear_for_caller(to, bytes)
#define access_ok(at, bytes)            gb_caller_can_use(at, bytes)
#define get_user(x, ptr) \
	({ \
		__auto_type _from = (ptr); \
		__unqual_scalar_typeof(*_from) _value = 0; \
		const int _failed = gb_copy_from_caller(&_value, _from, sizeof(_value)) ? -EFAULT : 0; \
		(x) = (__force __typeof__(x))_value; \
		_failed; \
	})
#define put_user(x, ptr) \
	({ \
		__auto_type _to = (ptr); \
		__unqual_scalar_typeof(*_to) _value = (__force __typeof__(*_to))(x); \
		gb_copy_to_caller(_to, &_value, sizeof(_value)) ? -EFAULT : 0; \
	})

#endif
