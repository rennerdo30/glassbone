// SPDX-License-Identifier: GPL-2.0-only
/*
 * Text of 8 bits for drivers: the code pages for ANSI and OEM of the installation, from its own files (C_1252.NLS and the like),
 * and UTF-8.
 *
 * Such a file consists of words. The first says how many the header has: number of the page, bytes of a character (1 or 2), what
 * stands for characters that are missing. Behind the header: how far it is to the table for the way back, the characters of the
 * 256 bytes, a second set of them for the console if there is one, and for pages with two bytes the ranges of the first bytes, 256
 * places, and the tables at these places. The way back is one table for all 65,536 characters, behind one more word.
 */
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/string.h>

#include "nt_cm.h"
#include "nt_codepage.h"
#include "nt_exports.h"
#include "nt_nls.h"
#include "nt_ob.h"
#include "nt_codepage_text.h"

#define STATUS_INVALID_PARAMETER_2 ((NTSTATUS)0xC00000F0L)

#define BYTES         256U
#define CHARACTERS    65536U
#define HEADER_WORDS  13U
#define FILE_MOST     (1024U * 1024U)
#define UTF8_PAGE     65001U
#define NUMBER_CHARS  8U
#define POOL_TAG      0x67727453U /* Strg */

static struct codepage ansi, oem;
u16 gb_ansi_code_page = 1252, gb_oem_code_page = 437;

/* ---- The files ---- */

static bool take_file(struct codepage *cp, u16 *words, size_t count)
{
	size_t head = words[0], back, at;
	u32 character_bytes;

	if (head < HEADER_WORDS || head + BYTES + 3 > count)
		return false;
	character_bytes = words[2];
	back = head + words[head] + 1;
	cp->to_wide = words + head + 1;
	at = head + 1 + BYTES;
	at += 1 + (words[at] ? BYTES : 0); /* the second set of characters */
	if (character_bytes == 2) {
		if (at + 1 + BYTES > count || back + CHARACTERS > count)
			return false;
		cp->lead = words + at + 1;
		cp->to_bytes = words + back;
	} else {
		if (character_bytes != 1 || back + CHARACTERS / 2 > count)
			return false;
		cp->to_byte = (const u8 *)(words + back);
	}
	cp->words = words;
	return cp->to_wide['A'] == 'A';
}

static void load_page(struct codepage *cp, u16 number, const char *windows_dir)
{
	struct file *f;
	u16 *words = NULL;
	loff_t size, pos = 0;
	char *path;

	if (cp->words || cp->is_utf8)
		return;
	if (number == UTF8_PAGE) {
		cp->is_utf8 = true;
		return;
	}
	path = kasprintf(GFP_KERNEL, "%s/System32/C_%u.NLS", windows_dir, number);
	f = path ? filp_open(path, O_RDONLY | O_LARGEFILE, 0) : ERR_PTR(-ENOMEM);
	if (IS_ERR(f)) {
		pr_warn("glassbone[nls]: no code page %s (%ld)\n", path ?: "", PTR_ERR(f));
		kfree(path);
		return;
	}
	size = i_size_read(file_inode(f));
	if (size > 0 && size <= FILE_MOST)
		words = kvmalloc(size, GFP_KERNEL);
	if (!words || kernel_read(f, words, size, &pos) != size || !take_file(cp, words, size / sizeof(*words))) {
		pr_warn("glassbone[nls]: %s is no code page\n", path);
		kvfree(words);
		memset(cp, 0, sizeof(*cp));
	}
	filp_close(f, NULL);
	kfree(path);
}

/* A number that the registry has as text */
static u16 page_of(HANDLE key, const WCHAR *name, size_t chars, u16 otherwise)
{
	struct {
		u32 title, type, bytes;
		WCHAR text[NUMBER_CHARS];
	} value = { 0 };
	u32 needed, i, number = 0;

	if (!NT_SUCCESS(gb_cm_query_value(key, name, chars, 2 /* KeyValuePartialInformation */, (u8 *)&value, sizeof(value), &needed)))
		return otherwise;
	for (i = 0; i < NUMBER_CHARS && value.text[i] >= '0' && value.text[i] <= '9'; i++)
		number = number * 10 + value.text[i] - '0';
	return number && number <= U16_MAX ? number : otherwise;
}

void gb_codepage_load(const char *windows_dir)
{
	static const WCHAR key_name[] = L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\Nls\\CodePage";
	HANDLE key;

	if (NT_SUCCESS(gb_cm_open_key(NULL, key_name, ARRAY_SIZE(key_name) - 1, GB_OBJ_CASE_INSENSITIVE | GB_OBJ_KERNEL_HANDLE, &key))) {
		gb_ansi_code_page = page_of(key, L"ACP", 3, gb_ansi_code_page);
		gb_oem_code_page = page_of(key, L"OEMCP", 5, gb_oem_code_page);
		gb_ob_close_handle(key);
	}
	load_page(&ansi, gb_ansi_code_page, windows_dir);
	load_page(&oem, gb_oem_code_page, windows_dir);
}

void gb_codepage_exit(void)
{
	kvfree(ansi.words);
	kvfree(oem.words);
	memset(&ansi, 0, sizeof(ansi));
	memset(&oem, 0, sizeof(oem));
}

/* ---- What drivers call. A text that is too long is cut without an error, except for UTF-8. ---- */

static NTSTATUS wide_n(const struct codepage *cp, WCHAR *dst, ULONG room, PULONG written, const char *src, ULONG bytes)
{
	NTSTATUS st;
	size_t n = to_wide(cp, dst, room / sizeof(WCHAR), src, bytes, &st);

	if (written)
		*written = n * sizeof(WCHAR);
	return STATUS_SUCCESS;
}

static NTSTATUS bytes_n(const struct codepage *cp, char *dst, ULONG room, PULONG written, const WCHAR *src, ULONG bytes, bool in_capitals)
{
	NTSTATUS st;
	size_t n = to_bytes(cp, dst, room, src, bytes / sizeof(WCHAR), in_capitals, &st);

	if (written)
		*written = n;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI cp_RtlMultiByteToUnicodeN(WCHAR *dst, ULONG room, PULONG written, const char *src, ULONG bytes)
{
	return wide_n(&ansi, dst, room, written, src, bytes);
}

static NTSTATUS NTAPI cp_RtlOemToUnicodeN(WCHAR *dst, ULONG room, PULONG written, const char *src, ULONG bytes)
{
	return wide_n(&oem, dst, room, written, src, bytes);
}

static NTSTATUS NTAPI cp_RtlMultiByteToUnicodeSize(PULONG needed, const char *src, ULONG bytes)
{
	return wide_n(&ansi, NULL, 0, needed, src, bytes);
}

static NTSTATUS NTAPI cp_RtlUnicodeToMultiByteN(char *dst, ULONG room, PULONG written, const WCHAR *src, ULONG bytes)
{
	return bytes_n(&ansi, dst, room, written, src, bytes, false);
}

static NTSTATUS NTAPI cp_RtlUpcaseUnicodeToMultiByteN(char *dst, ULONG room, PULONG written, const WCHAR *src, ULONG bytes)
{
	return bytes_n(&ansi, dst, room, written, src, bytes, true);
}

static NTSTATUS NTAPI cp_RtlUnicodeToOemN(char *dst, ULONG room, PULONG written, const WCHAR *src, ULONG bytes)
{
	return bytes_n(&oem, dst, room, written, src, bytes, false);
}

static NTSTATUS NTAPI cp_RtlUpcaseUnicodeToOemN(char *dst, ULONG room, PULONG written, const WCHAR *src, ULONG bytes)
{
	return bytes_n(&oem, dst, room, written, src, bytes, true);
}

static NTSTATUS NTAPI cp_RtlUnicodeToMultiByteSize(PULONG needed, const WCHAR *src, ULONG bytes)
{
	return bytes_n(&ansi, NULL, 0, needed, src, bytes, false);
}

static const struct codepage utf8 = { .is_utf8 = true };

static NTSTATUS NTAPI cp_RtlUTF8ToUnicodeN(WCHAR *dst, ULONG room, PULONG written, const char *src, ULONG bytes)
{
	NTSTATUS st;
	size_t n;

	if (!src || (!dst && !written))
		return STATUS_INVALID_PARAMETER;
	n = to_wide(&utf8, dst, room / sizeof(WCHAR), src, bytes, &st);
	if (written)
		*written = n * sizeof(WCHAR);
	return st;
}

static NTSTATUS NTAPI cp_RtlUnicodeToUTF8N(char *dst, ULONG room, PULONG written, const WCHAR *src, ULONG bytes)
{
	NTSTATUS st;
	size_t n;

	if (!src || (!dst && !written))
		return STATUS_INVALID_PARAMETER;
	n = to_bytes(&utf8, dst, room, src, bytes / sizeof(WCHAR), false, &st);
	if (written)
		*written = n;
	return st;
}

/* The next character of a text, which moves on */
static WCHAR NTAPI cp_RtlAnsiCharToUnicodeChar(UCHAR **src)
{
	const size_t bytes = ansi.lead && ansi.lead[**src] ? 2 : 1;
	WCHAR c = 0;
	NTSTATUS st;

	to_wide(&ansi, &c, 1, *src, bytes, &st);
	*src += bytes;
	return c;
}

static NTSTATUS string_to_wide(const struct codepage *cp, PUNICODE_STRING dst, const ANSI_STRING *src, BOOLEAN allocate)
{
	NTSTATUS st;
	const size_t need = (to_wide(cp, NULL, 0, src->Buffer, src->Length, &st) + 1) * sizeof(WCHAR);

	if (need > U16_MAX - 1U)
		return STATUS_INVALID_PARAMETER_2;
	if (allocate) {
		dst->Buffer = gb_nt_pool_alloc(need, POOL_TAG, false);
		if (!dst->Buffer)
			return STATUS_NO_MEMORY;
		dst->MaximumLength = need;
	} else if (need > dst->MaximumLength) {
		return STATUS_BUFFER_OVERFLOW;
	}
	to_wide(cp, dst->Buffer, need / sizeof(WCHAR), src->Buffer, src->Length, &st);
	dst->Length = need - sizeof(WCHAR);
	dst->Buffer[dst->Length / sizeof(WCHAR)] = 0;
	return STATUS_SUCCESS;
}

static NTSTATUS string_to_bytes(const struct codepage *cp, PANSI_STRING dst, const UNICODE_STRING *src, BOOLEAN allocate, bool in_capitals)
{
	const size_t chars = src->Length / sizeof(WCHAR);
	NTSTATUS st, result = STATUS_SUCCESS;
	const size_t need = to_bytes(cp, NULL, 0, src->Buffer, chars, in_capitals, &st) + 1;

	if (need > U16_MAX)
		return STATUS_INVALID_PARAMETER_2;
	if (allocate) {
		dst->Buffer = gb_nt_pool_alloc(need, POOL_TAG, false);
		if (!dst->Buffer)
			return STATUS_NO_MEMORY;
		dst->MaximumLength = need;
	} else if (need > dst->MaximumLength) {
		if (!dst->MaximumLength)
			return STATUS_BUFFER_OVERFLOW;
		result = STATUS_BUFFER_OVERFLOW; /* and what fits */
	}
	dst->Length = to_bytes(cp, dst->Buffer, min_t(size_t, need, dst->MaximumLength) - 1, src->Buffer, chars, in_capitals, &st);
	dst->Buffer[dst->Length] = 0;
	return result;
}

static NTSTATUS NTAPI cp_RtlAnsiStringToUnicodeString(PUNICODE_STRING dst, const ANSI_STRING *src, BOOLEAN allocate)
{
	return string_to_wide(&ansi, dst, src, allocate);
}

static NTSTATUS NTAPI cp_RtlOemStringToUnicodeString(PUNICODE_STRING dst, const ANSI_STRING *src, BOOLEAN allocate)
{
	return string_to_wide(&oem, dst, src, allocate);
}

static NTSTATUS NTAPI cp_RtlUnicodeStringToAnsiString(PANSI_STRING dst, const UNICODE_STRING *src, BOOLEAN allocate)
{
	return string_to_bytes(&ansi, dst, src, allocate, false);
}

static NTSTATUS NTAPI cp_RtlUnicodeStringToOemString(PANSI_STRING dst, const UNICODE_STRING *src, BOOLEAN allocate)
{
	return string_to_bytes(&oem, dst, src, allocate, false);
}

static NTSTATUS NTAPI cp_RtlUpcaseUnicodeStringToOemString(PANSI_STRING dst, const UNICODE_STRING *src, BOOLEAN allocate)
{
	return string_to_bytes(&oem, dst, src, allocate, true);
}

/* With the zero at the end */
static ULONG NTAPI cp_RtlxAnsiStringToUnicodeSize(const ANSI_STRING *src)
{
	NTSTATUS st;

	return (to_wide(&ansi, NULL, 0, src->Buffer, src->Length, &st) + 1) * sizeof(WCHAR);
}

static ULONG NTAPI cp_RtlxOemStringToUnicodeSize(const ANSI_STRING *src)
{
	NTSTATUS st;

	return (to_wide(&oem, NULL, 0, src->Buffer, src->Length, &st) + 1) * sizeof(WCHAR);
}

static ULONG NTAPI cp_RtlxUnicodeStringToAnsiSize(const UNICODE_STRING *src)
{
	NTSTATUS st;

	return to_bytes(&ansi, NULL, 0, src->Buffer, src->Length / sizeof(WCHAR), false, &st) + 1;
}

static ULONG NTAPI cp_RtlxUnicodeStringToOemSize(const UNICODE_STRING *src)
{
	NTSTATUS st;

	return to_bytes(&oem, NULL, 0, src->Buffer, src->Length / sizeof(WCHAR), false, &st) + 1;
}

static void NTAPI cp_RtlGetDefaultCodePage(USHORT *ansi_page, USHORT *oem_page)
{
	*ansi_page = gb_ansi_code_page;
	*oem_page = gb_oem_code_page;
}

#define EXPORT(name) { #name, (void *)cp_##name }
static const struct nt_export_entry exports[] = {
	EXPORT(RtlMultiByteToUnicodeN),
	EXPORT(RtlMultiByteToUnicodeSize),
	EXPORT(RtlUnicodeToMultiByteN),
	EXPORT(RtlUnicodeToMultiByteSize),
	EXPORT(RtlUpcaseUnicodeToMultiByteN),
	EXPORT(RtlOemToUnicodeN),
	EXPORT(RtlUnicodeToOemN),
	EXPORT(RtlUpcaseUnicodeToOemN),
	EXPORT(RtlUTF8ToUnicodeN),
	EXPORT(RtlUnicodeToUTF8N),
	EXPORT(RtlAnsiCharToUnicodeChar),
	EXPORT(RtlAnsiStringToUnicodeString),
	EXPORT(RtlOemStringToUnicodeString),
	EXPORT(RtlUnicodeStringToAnsiString),
	EXPORT(RtlUnicodeStringToOemString),
	EXPORT(RtlUpcaseUnicodeStringToOemString),
	EXPORT(RtlxAnsiStringToUnicodeSize),
	EXPORT(RtlxOemStringToUnicodeSize),
	EXPORT(RtlxUnicodeStringToAnsiSize),
	EXPORT(RtlxUnicodeStringToOemSize),
	EXPORT(RtlGetDefaultCodePage),
	{ "NlsAnsiCodePage", (void *)&gb_ansi_code_page },
	{ "NlsOemCodePage", (void *)&gb_oem_code_page },
};

const struct gb_export_table gb_codepage_export_table = GB_EXPORT_TABLE(exports);
