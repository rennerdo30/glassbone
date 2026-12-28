// SPDX-License-Identifier: GPL-2.0-only
/* Structures of 32-bit programs, see nt_wow64.h */
#include <linux/kernel.h>
#include <linux/mman.h>
#include <linux/uaccess.h>

#include "nt_ps.h"
#include "nt_ob.h"
#include "nt_wow64.h"
#include "nt_caller.h"

#define WOW64_FIELDS 32U /* the most that a form has here */

bool gb_wow64_caller(void)
{
	PEPROCESS process = gb_caller_is_kernel() ? NULL : gb_ps_current_process();

	return process && READ_ONCE(*(u64 *)gb_ps_field(process, gb_ps_layout.eprocess_wow64_process));
}

unsigned long gb_wow64_map_flag(void)
{
	return gb_wow64_caller() ? MAP_32BIT : 0;
}

u32 gb_wow64_size(const char *form)
{
	u32 bytes = 0;

	for (; *form; form++)
		if (*form != 'x')
			bytes += sizeof(u32);
	return bytes;
}

void gb_wow64_widen(void *to, const void *from, const char *form)
{
	const u32 *in = from;
	u32 *out = to;

	for (; *form; form++) {
		const bool wide = *form == 'p' || *form == 'h';
		const u32 value = *form == 'x' ? 0 : *in++;

		*out++ = value;
		if (wide)
			*out++ = *form == 'h' && (s32)value < 0 ? U32_MAX : 0;
	}
}

void gb_wow64_narrow(void *to, const void *from, const char *form)
{
	const u32 *in = from;
	u32 *out = to;

	for (; *form; form++) {
		if (*form != 'x')
			*out++ = *in;
		in += *form == 'p' || *form == 'h' ? 2 : 1;
	}
}

NTSTATUS gb_wow64_get(void *to, const void __user *from, const char *form)
{
	const u32 size = gb_wow64_size(form);
	u32 raw[WOW64_FIELDS];

	if (WARN_ON_ONCE(size > sizeof(raw)))
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(raw, from, size))
		return STATUS_ACCESS_VIOLATION;
	gb_wow64_widen(to, raw, form);
	return STATUS_SUCCESS;
}

NTSTATUS gb_wow64_put(void __user *to, const void *from, const char *form)
{
	const u32 size = gb_wow64_size(form);
	u32 raw[WOW64_FIELDS];

	if (WARN_ON_ONCE(size > sizeof(raw)))
		return STATUS_INVALID_PARAMETER;
	gb_wow64_narrow(raw, from, form);
	return copy_to_user(to, raw, size) ? STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
}

u64 gb_iosb_of_wow64(u64 iosb)
{
	u32 own;

	if (!iosb || get_user(own, (const u32 __user *)u64_to_user_ptr(iosb)) || !own)
		return iosb;
	return own | GB_IOSB_NARROW;
}

struct iosb_image {
	u32 bytes;
	union {
		IO_STATUS_BLOCK wide;
		struct {
			u32 status, information;
		} narrow;
	};
};

static void make_iosb(struct iosb_image *image, u64 iosb, NTSTATUS status, u64 info)
{
	memset(image, 0, sizeof(*image));
	if (gb_iosb_is_narrow(iosb)) {
		image->bytes = sizeof(image->narrow);
		image->narrow.status = (u32)status;
		image->narrow.information = (u32)info;
	} else {
		image->bytes = sizeof(image->wide);
		image->wide.Status = status;
		image->wide.Information = (ULONG_PTR)info;
	}
}

bool gb_iosb_put(u64 iosb, NTSTATUS status, u64 info)
{
	struct iosb_image image;

	if (!iosb)
		return false;
	make_iosb(&image, iosb, status, info);
	return !copy_to_user(u64_to_user_ptr(gb_iosb_address(iosb)), &image.wide, image.bytes);
}

bool gb_iosb_put_in(struct mm_struct *mm, u64 iosb, NTSTATUS status, u64 info)
{
	struct iosb_image image;

	if (!iosb)
		return false;
	make_iosb(&image, iosb, status, info);
	return gb_ps_write_memory(mm, gb_iosb_address(iosb), &image.wide, image.bytes);
}
