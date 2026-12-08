// SPDX-License-Identifier: GPL-2.0-only
/*
 * Clean-room x86_64 NT 10.0 ntoskrnl.exe / HAL.dll export shims.
 *
 * Every exported function uses NTAPI (__attribute__((ms_abi))) so PE64
 * drivers call directly into Linux Ring 0 without trampoline overhead.
 */
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/spinlock.h>
#include <linux/ctype.h>

#include "nt_abi.h"
#include "nt_exports.h"
#include "driver_host.h"

int gb_utf16_to_ascii(const UNICODE_STRING *ustr, char *dst, size_t dst_size)
{
	size_t chars;
	size_t i;

	if (!dst || dst_size == 0)
		return -EINVAL;
	dst[0] = '\0';

	if (!ustr || !ustr->Buffer || ustr->Length == 0)
		return 0;

	chars = ustr->Length / sizeof(WCHAR);
	if (chars >= dst_size)
		chars = dst_size - 1;

	for (i = 0; i < chars; i++) {
		WCHAR ch = ustr->Buffer[i];

		dst[i] = (ch < 0x80 && ch >= 0x20) ? (char)ch : '?';
	}
	dst[chars] = '\0';
	return (int)chars;
}

/* ---------------- MS_ABI safe DbgPrint mini-formatter ---------------- */

static void buf_append_ch(char *buf, size_t cap, size_t *pos, char c)
{
	if (*pos + 1 < cap)
		buf[(*pos)++] = c;
}

static void buf_append_str(char *buf, size_t cap, size_t *pos, const char *s)
{
	if (!s)
		s = "(null)";
	while (*s && *pos + 1 < cap)
		buf[(*pos)++] = *s++;
}

static void buf_append_u64(char *buf, size_t cap, size_t *pos,
			   u64 val, unsigned int base, bool upper, int min_width, char pad)
{
	static const char lo[] = "0123456789abcdef";
	static const char hi[] = "0123456789ABCDEF";
	const char *digits = upper ? hi : lo;
	char tmp[32];
	int n = 0;

	if (val == 0) {
		tmp[n++] = '0';
	} else {
		while (val > 0 && n < (int)sizeof(tmp)) {
			tmp[n++] = digits[val % base];
			val /= base;
		}
	}
	while (n < min_width && *pos + 1 < cap) {
		buf[(*pos)++] = pad;
		min_width--;
	}
	while (n > 0 && *pos + 1 < cap)
		buf[(*pos)++] = tmp[--n];
}

static void gb_format_ms_va(char *out, size_t cap, const char *fmt,
			    __builtin_ms_va_list ap)
{
	size_t pos = 0;

	if (!fmt) {
		out[0] = '\0';
		return;
	}

	while (*fmt && pos + 1 < cap) {
		char pad = ' ';
		int width = 0;
		int lmod = 0;

		if (*fmt != '%') {
			buf_append_ch(out, cap, &pos, *fmt++);
			continue;
		}
		fmt++;
		if (*fmt == '%') {
			buf_append_ch(out, cap, &pos, *fmt++);
			continue;
		}
		if (*fmt == '0') {
			pad = '0';
			fmt++;
		}
		while (*fmt >= '0' && *fmt <= '9') {
			width = width * 10 + (*fmt - '0');
			fmt++;
		}
		if (*fmt == 'w' && fmt[1] == 'Z') {
			const UNICODE_STRING *u = __builtin_va_arg(ap, const UNICODE_STRING *);
			char tmp[GLASSBONE_MAX_NAME];

			gb_utf16_to_ascii(u, tmp, sizeof(tmp));
			buf_append_str(out, cap, &pos, tmp);
			fmt += 2;
			continue;
		}
		if (*fmt == 'I' && fmt[1] == '6' && fmt[2] == '4') {
			lmod = 2;
			fmt += 3;
		} else if (*fmt == 'z') {
			lmod = 2;
			fmt++;
		} else {
			while (*fmt == 'l') {
				lmod++;
				fmt++;
			}
		}

		switch (*fmt++) {
		case 's': {
			const char *s = __builtin_va_arg(ap, const char *);

			buf_append_str(out, cap, &pos, s);
			break;
		}
		case 'c': {
			int ch = __builtin_va_arg(ap, int);

			buf_append_ch(out, cap, &pos, (char)ch);
			break;
		}
		case 'd':
		case 'i': {
			s64 v = (lmod >= 2)
				? __builtin_va_arg(ap, s64)
				: (s64)__builtin_va_arg(ap, s32);

			if (v < 0) {
				buf_append_ch(out, cap, &pos, '-');
				buf_append_u64(out, cap, &pos, (u64)(-(v + 1)) + 1ULL,
					       10, false, width, pad);
			} else {
				buf_append_u64(out, cap, &pos, (u64)v, 10, false, width, pad);
			}
			break;
		}
		case 'u': {
			u64 v = (lmod >= 2)
				? __builtin_va_arg(ap, u64)
				: (u64)__builtin_va_arg(ap, u32);

			buf_append_u64(out, cap, &pos, v, 10, false, width, pad);
			break;
		}
		case 'x':
		case 'X': {
			bool upper = (fmt[-1] == 'X');
			u64 v = (lmod >= 2)
				? __builtin_va_arg(ap, u64)
				: (u64)__builtin_va_arg(ap, u32);

			buf_append_u64(out, cap, &pos, v, 16, upper, width, pad);
			break;
		}
		case 'p': {
			u64 v = (u64)(uintptr_t)__builtin_va_arg(ap, void *);

			buf_append_str(out, cap, &pos, "0x");
			buf_append_u64(out, cap, &pos, v, 16, false, 16, '0');
			break;
		}
		case '\0':
			fmt--;
			break;
		default:
			buf_append_ch(out, cap, &pos, '?');
			break;
		}
	}

	/* Strip trailing newline because pr_info appends one */
	while (pos > 0 && (out[pos - 1] == '\n' || out[pos - 1] == '\r'))
		pos--;
	out[pos] = '\0';
}

static ULONG NTAPI nt_DbgPrint(const char *fmt, ...)
{
	char buf[512];
	__builtin_ms_va_list ap;

	__builtin_ms_va_start(ap, fmt);
	gb_format_ms_va(buf, sizeof(buf), fmt, ap);
	__builtin_ms_va_end(ap);

	pr_info("glassbone[nt]: %s\n", buf);
	return STATUS_SUCCESS;
}

static ULONG NTAPI nt_DbgPrintEx(ULONG component_id, ULONG level, const char *fmt, ...)
{
	char buf[512];
	__builtin_ms_va_list ap;

	(void)component_id;
	(void)level;

	__builtin_ms_va_start(ap, fmt);
	gb_format_ms_va(buf, sizeof(buf), fmt, ap);
	__builtin_ms_va_end(ap);

	pr_info("glassbone[nt]: %s\n", buf);
	return STATUS_SUCCESS;
}

/* ---------------- Pool Memory Allocator (NT 10.0) ---------------- */

static PVOID gb_pool_alloc_common(SIZE_T num_bytes, ULONG tag, bool zero_init)
{
	struct gb_loaded_driver *drv = gb_current_driver();
	struct gb_pool_alloc *rec;
	void *ptr;
	gfp_t gfp = GFP_KERNEL | (zero_init ? __GFP_ZERO : 0);

	if (num_bytes == 0 || num_bytes > (32UL * 1024UL * 1024UL))
		return NULL;

	ptr = kvmalloc(num_bytes, gfp);
	if (!ptr)
		return NULL;

	if (drv) {
		rec = kmalloc(sizeof(*rec), GFP_KERNEL);
		if (rec) {
			unsigned long flags;

			rec->ptr = ptr;
			rec->size = num_bytes;
			rec->tag = tag;
			spin_lock_irqsave(&drv->alloc_lock, flags);
			list_add(&rec->list, &drv->allocs);
			spin_unlock_irqrestore(&drv->alloc_lock, flags);
		}
	}

	return ptr;
}

static PVOID NTAPI nt_ExAllocatePool2(POOL_FLAGS flags, SIZE_T num_bytes, ULONG tag)
{
	bool zero_init = !(flags & POOL_FLAG_UNINITIALIZED);

	return gb_pool_alloc_common(num_bytes, tag, zero_init);
}

static PVOID NTAPI nt_ExAllocatePoolWithTag(ULONG pool_type, SIZE_T num_bytes, ULONG tag)
{
	(void)pool_type;
	return gb_pool_alloc_common(num_bytes, tag, false);
}

static void NTAPI nt_ExFreePoolWithTag(PVOID ptr, ULONG tag)
{
	struct gb_loaded_driver *drv = gb_current_driver();
	struct gb_pool_alloc *rec, *tmp;
	unsigned long flags;

	(void)tag;
	if (!ptr)
		return;

	if (drv) {
		spin_lock_irqsave(&drv->alloc_lock, flags);
		list_for_each_entry_safe(rec, tmp, &drv->allocs, list) {
			if (rec->ptr == ptr) {
				list_del(&rec->list);
				kfree(rec);
				break;
			}
		}
		spin_unlock_irqrestore(&drv->alloc_lock, flags);
	}

	kvfree(ptr);
}

static void NTAPI nt_ExFreePool(PVOID ptr)
{
	nt_ExFreePoolWithTag(ptr, 0);
}

void gb_pool_free_all_for_driver(struct gb_loaded_driver *drv)
{
	struct gb_pool_alloc *rec, *tmp;
	unsigned long flags;
	u32 leaked = 0;

	spin_lock_irqsave(&drv->alloc_lock, flags);
	list_for_each_entry_safe(rec, tmp, &drv->allocs, list) {
		list_del(&rec->list);
		spin_unlock_irqrestore(&drv->alloc_lock, flags);

		kvfree(rec->ptr);
		kfree(rec);
		leaked++;

		spin_lock_irqsave(&drv->alloc_lock, flags);
	}
	spin_unlock_irqrestore(&drv->alloc_lock, flags);

	if (leaked > 0)
		pr_warn("glassbone: driver '%s' leaked %u pool allocation(s); reclaimed\n",
			drv->name, leaked);
}

u32 gb_pool_count_for_driver(struct gb_loaded_driver *drv)
{
	struct gb_pool_alloc *rec;
	unsigned long flags;
	u32 count = 0;

	spin_lock_irqsave(&drv->alloc_lock, flags);
	list_for_each_entry(rec, &drv->allocs, list)
		count++;
	spin_unlock_irqrestore(&drv->alloc_lock, flags);
	return count;
}

/* ---------------- RTL String & Memory Helpers ---------------- */

static void NTAPI nt_RtlInitUnicodeString(PUNICODE_STRING dst, const WCHAR *src)
{
	size_t len = 0;

	if (!dst)
		return;
	if (!src) {
		dst->Length = 0;
		dst->MaximumLength = 0;
		dst->Buffer = NULL;
		return;
	}
	while (src[len] != 0 && len < 32766)
		len++;

	dst->Length = (USHORT)(len * sizeof(WCHAR));
	dst->MaximumLength = (USHORT)((len + 1) * sizeof(WCHAR));
	dst->Buffer = (WCHAR *)src;
}

static void NTAPI nt_RtlCopyMemory(PVOID dst, const void *src, SIZE_T len)
{
	if (dst && src && len > 0)
		memcpy(dst, src, len);
}

static void NTAPI nt_RtlZeroMemory(PVOID dst, SIZE_T len)
{
	if (dst && len > 0)
		memset(dst, 0, len);
}

static SIZE_T NTAPI nt_RtlCompareMemory(const void *s1, const void *s2, SIZE_T len)
{
	const u8 *a = s1;
	const u8 *b = s2;
	SIZE_T i;

	if (!a || !b)
		return 0;
	for (i = 0; i < len; i++) {
		if (a[i] != b[i])
			break;
	}
	return i;
}

/* ---------------- Synchronization Primitives ---------------- */

static void NTAPI nt_KeInitializeSpinLock(KSPIN_LOCK *lock)
{
	if (lock)
		*lock = 0;
}

static KIRQL NTAPI nt_KeAcquireSpinLockRaiseToDpc(KSPIN_LOCK *lock)
{
	if (!lock)
		return 0;
	while (__sync_lock_test_and_set(lock, 1))
		cpu_relax();
	return 2; /* DISPATCH_LEVEL */
}

static void NTAPI nt_KeReleaseSpinLock(KSPIN_LOCK *lock, KIRQL old_irql)
{
	(void)old_irql;
	if (lock)
		__sync_lock_release(lock);
}

static void NTAPI nt_KeInitializeEvent(PKEVENT event, ULONG type, BOOLEAN state)
{
	if (!event)
		return;
	memset(event, 0, sizeof(*event));
	event->Header.Type = (uint8_t)type;
	event->Header.SignalState = state ? 1 : 0;
}

static LONG NTAPI nt_KeSetEvent(PKEVENT event, LONG increment, BOOLEAN wait)
{
	LONG prev;

	(void)increment;
	(void)wait;
	if (!event)
		return 0;
	prev = event->Header.SignalState;
	event->Header.SignalState = 1;
	return prev;
}

static void NTAPI nt_KeClearEvent(PKEVENT event)
{
	if (event)
		event->Header.SignalState = 0;
}

/* ---------------- I/O Manager ---------------- */

static NTSTATUS NTAPI nt_IoCreateDevice(PDRIVER_OBJECT drv_obj,
					ULONG dev_ext_size,
					PUNICODE_STRING dev_name,
					ULONG dev_type,
					ULONG dev_chars,
					BOOLEAN exclusive,
					PDEVICE_OBJECT *out_dev)
{
	return gb_host_register_device(drv_obj, dev_ext_size, dev_name,
				       dev_type, dev_chars, exclusive, out_dev);
}

static void NTAPI nt_IoDeleteDevice(PDEVICE_OBJECT dev_obj)
{
	gb_host_unregister_device(dev_obj);
}

static NTSTATUS NTAPI nt_IoCreateSymbolicLink(PUNICODE_STRING sym_name,
					      PUNICODE_STRING dev_name)
{
	char sym_a[GLASSBONE_MAX_NAME];
	char dev_a[GLASSBONE_MAX_NAME];

	gb_utf16_to_ascii(sym_name, sym_a, sizeof(sym_a));
	gb_utf16_to_ascii(dev_name, dev_a, sizeof(dev_a));
	pr_info("glassbone: IoCreateSymbolicLink '%s' -> '%s'\n", sym_a, dev_a);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_IoDeleteSymbolicLink(PUNICODE_STRING sym_name)
{
	char sym_a[GLASSBONE_MAX_NAME];

	gb_utf16_to_ascii(sym_name, sym_a, sizeof(sym_a));
	pr_info("glassbone: IoDeleteSymbolicLink '%s'\n", sym_a);
	return STATUS_SUCCESS;
}

static void NTAPI nt_IoCompleteRequest(PIRP irp, CCHAR priority_boost)
{
	(void)priority_boost;
	if (!irp)
		return;
	/* Synchronous IRP completion for Milestone 1 */
	irp->PendingReturned = 0;
}

/* ---------------- Compiler / CRT Helpers ---------------- */

static void NTAPI nt_security_check_cookie(ULONG_PTR cookie)
{
	(void)cookie;
}

static void NTAPI nt_chkstk(void)
{
}

/* ---------------- Export Lookup Table ---------------- */

struct nt_export_entry {
	const char *name;
	void       *fn;
};

static const struct nt_export_entry ntoskrnl_exports[] = {
	{ "DbgPrint",                    (void *)nt_DbgPrint },
	{ "DbgPrintEx",                  (void *)nt_DbgPrintEx },
	{ "ExAllocatePool2",             (void *)nt_ExAllocatePool2 },
	{ "ExAllocatePoolWithTag",       (void *)nt_ExAllocatePoolWithTag },
	{ "ExFreePool",                  (void *)nt_ExFreePool },
	{ "ExFreePoolWithTag",           (void *)nt_ExFreePoolWithTag },
	{ "RtlInitUnicodeString",        (void *)nt_RtlInitUnicodeString },
	{ "RtlCopyMemory",               (void *)nt_RtlCopyMemory },
	{ "RtlZeroMemory",               (void *)nt_RtlZeroMemory },
	{ "RtlCompareMemory",            (void *)nt_RtlCompareMemory },
	{ "KeInitializeSpinLock",        (void *)nt_KeInitializeSpinLock },
	{ "KeAcquireSpinLockRaiseToDpc", (void *)nt_KeAcquireSpinLockRaiseToDpc },
	{ "KeReleaseSpinLock",           (void *)nt_KeReleaseSpinLock },
	{ "KeInitializeEvent",           (void *)nt_KeInitializeEvent },
	{ "KeSetEvent",                  (void *)nt_KeSetEvent },
	{ "KeClearEvent",                (void *)nt_KeClearEvent },
	{ "IoCreateDevice",              (void *)nt_IoCreateDevice },
	{ "IoDeleteDevice",              (void *)nt_IoDeleteDevice },
	{ "IoCreateSymbolicLink",        (void *)nt_IoCreateSymbolicLink },
	{ "IoDeleteSymbolicLink",        (void *)nt_IoDeleteSymbolicLink },
	{ "IoCompleteRequest",           (void *)nt_IoCompleteRequest },
	{ "IofCompleteRequest",          (void *)nt_IoCompleteRequest },
	{ "__security_check_cookie",     (void *)nt_security_check_cookie },
	{ "__chkstk",                    (void *)nt_chkstk },
	{ "___chkstk_ms",                (void *)nt_chkstk },
};

static bool mod_name_is_ntoskrnl(const char *mod)
{
	return strcasecmp(mod, "ntoskrnl.exe") == 0 ||
	       strcasecmp(mod, "hal.dll") == 0 ||
	       strcasecmp(mod, "ntkrnlpa.exe") == 0;
}

void *gb_resolve_nt_export(const char *module_name,
			   const char *symbol_name,
			   void *ctx)
{
	size_t i;

	(void)ctx;
	if (!module_name || !symbol_name)
		return NULL;

	if (!mod_name_is_ntoskrnl(module_name)) {
		pr_warn("glassbone: unsupported import module '%s' (symbol '%s')\n",
			module_name, symbol_name);
		return NULL;
	}

	for (i = 0; i < ARRAY_SIZE(ntoskrnl_exports); i++) {
		if (strcmp(ntoskrnl_exports[i].name, symbol_name) == 0)
			return ntoskrnl_exports[i].fn;
	}

	pr_warn("glassbone: unresolved import %s!%s\n", module_name, symbol_name);
	return NULL;
}
