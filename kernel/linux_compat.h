/* SPDX-License-Identifier: GPL-2.0-only */
/* What older kernels name differently or do not have. Linux 6.8 is the oldest that Glassbone is built for. */
#ifndef _GB_LINUX_COMPAT_H
#define _GB_LINUX_COMPAT_H

#include <linux/hrtimer.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/sort.h>
#include <linux/version.h>

#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 8, 0)
#error "Glassbone needs Linux 6.8 or newer"
#endif

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
#include <linux/unaligned.h>
#else
#include <asm/unaligned.h>
#endif

#ifdef GB_NAMESPACE_IS_NO_TEXT
#define GB_IMPORT_NS(name) MODULE_IMPORT_NS(name)
#else
#define GB_IMPORT_NS(name) MODULE_IMPORT_NS(#name)
#endif

#ifndef GB_HAS_HRTIMER_SETUP
static inline void hrtimer_setup(struct hrtimer *timer, enum hrtimer_restart (*function)(struct hrtimer *), clockid_t clock,
				 enum hrtimer_mode mode)
{
	hrtimer_init(timer, clock, mode);
	timer->function = function;
}
#endif

/* How many programs show this page */
static inline int gb_page_mapcount(struct page *page)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 9, 0)
	return folio_mapcount(page_folio(page));
#else
	return page_mapcount(page);
#endif
}

#ifndef cmp_int
#define cmp_int(left, right) (((left) > (right)) - ((left) < (right)))
#endif

#endif
