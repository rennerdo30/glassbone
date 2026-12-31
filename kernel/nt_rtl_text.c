// SPDX-License-Identifier: GPL-2.0-only
/*
 * Text: strings, the C library, formatting, debug output.
 */
#include "nt_exports_internal.h"
#include <linux/hex.h>

int gb_utf16_to_ascii(const UNICODE_STRING *ustr, char *dst, size_t dst_size)
{
	UNICODE_STRING hdr;
	size_t chars;
	size_t i;

	if (!dst || dst_size == 0)
		return -EINVAL;
	dst[0] = '\0';

	if (!ustr || copy_from_kernel_nofault(&hdr, ustr, sizeof(hdr)) != 0)
		return 0;
	if (!hdr.Buffer || hdr.Length == 0)
		return 0;

	chars = hdr.Length / sizeof(WCHAR);
	if (chars >= dst_size)
		chars = dst_size - 1;

	for (i = 0; i < chars; i++) {
		WCHAR ch = 0;

		if (copy_from_kernel_nofault(&ch, &hdr.Buffer[i], sizeof(ch)) != 0) {
			dst[0] = '\0';
			return 0;
		}
		dst[i] = (ch < 0x80 && ch >= 0x20) ? (char)ch : '?';
	}
	dst[chars] = '\0';
	return (int)chars;
}

int gb_ascii_to_utf16(const char *src, WCHAR *dst, size_t max_chars)
{
	size_t i = 0;

	if (!dst || max_chars == 0)
		return 0;
	if (!src) {
		dst[0] = 0;
		return 0;
	}
	while (src[i] && i + 1 < max_chars) {
		dst[i] = (WCHAR)(unsigned char)src[i];
		i++;
	}
	dst[i] = 0;
	return (int)i;
}

/* The C runtime of ntoskrnl knows A to Z only; the Rtl functions use the table of the installation. */
static WCHAR gb_upcase_ascii(WCHAR c)
{
	if (c >= 'a' && c <= 'z')
		return (WCHAR)(c - ('a' - 'A'));
	return c;
}

#define GB_DEBUG_LINE 512U

/* One message of a driver for the kernel log, which ends every line by itself */
static void gb_debug_print(const char *prefix, const char *fmt, __builtin_ms_va_list ap)
{
	char line[GB_DEBUG_LINE];
	size_t n;

	if (!fmt)
		return;
	gb_vsnprintf_s(line, sizeof(line), GB_FORMAT_TRUNCATE, fmt, ap);
	for (n = strlen(line); n && (line[n - 1] == '\n' || line[n - 1] == '\r'); n--)
		line[n - 1] = '\0';
	pr_info("glassbone[nt]: %s%s\n", prefix ? prefix : "", line);
}

static ULONG NTAPI nt_DbgPrint(const char *fmt, ...)
{
	__builtin_ms_va_list ap;

	__builtin_ms_va_start(ap, fmt);
	gb_debug_print(NULL, fmt, ap);
	__builtin_ms_va_end(ap);
	return STATUS_SUCCESS;
}

static ULONG NTAPI nt_DbgPrintEx(ULONG component_id, ULONG level, const char *fmt, ...)
{
	__builtin_ms_va_list ap;

	(void)component_id;
	(void)level;
	__builtin_ms_va_start(ap, fmt);
	gb_debug_print(NULL, fmt, ap);
	__builtin_ms_va_end(ap);
	return STATUS_SUCCESS;
}

static int NTAPI nt_vsnprintf(char *buf, size_t count, const char *fmt, __builtin_ms_va_list ap)
{
	return gb_vsnprintf(buf, count, fmt, ap);
}

static int NTAPI nt_snprintf(char *buf, size_t count, const char *fmt, ...)
{
	__builtin_ms_va_list ap;
	int n;

	__builtin_ms_va_start(ap, fmt);
	n = gb_vsnprintf(buf, count, fmt, ap);
	__builtin_ms_va_end(ap);
	return n;
}

static int NTAPI nt_sprintf(char *buf, const char *fmt, ...)
{
	__builtin_ms_va_list ap;
	int n;

	__builtin_ms_va_start(ap, fmt);
	n = gb_vsnprintf(buf, GB_FORMAT_UNLIMITED, fmt, ap);
	__builtin_ms_va_end(ap);
	return n;
}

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

static void NTAPI nt_RtlInitAnsiString(PANSI_STRING dst, const char *src)
{
	size_t len;

	if (!dst)
		return;
	if (!src) {
		dst->Length = 0;
		dst->MaximumLength = 0;
		dst->Buffer = NULL;
		return;
	}
	len = strnlen(src, 65534);
	dst->Length = (USHORT)len;
	dst->MaximumLength = (USHORT)(len + 1);
	dst->Buffer = (CHAR *)src;
}

static LONG NTAPI nt_RtlCompareUnicodeString(const UNICODE_STRING *s1,
					     const UNICODE_STRING *s2,
					     BOOLEAN case_insensitive)
{
	size_t n1 = (s1 && s1->Buffer) ? (s1->Length / sizeof(WCHAR)) : 0;
	size_t n2 = (s2 && s2->Buffer) ? (s2->Length / sizeof(WCHAR)) : 0;
	size_t n = min(n1, n2);
	size_t i;

	for (i = 0; i < n; i++) {
		WCHAR c1 = s1->Buffer[i];
		WCHAR c2 = s2->Buffer[i];

		if (case_insensitive) {
			c1 = gb_upcase_wchar(c1);
			c2 = gb_upcase_wchar(c2);
		}
		if (c1 != c2)
			return (LONG)c1 - (LONG)c2;
	}
	if (n1 != n2)
		return (n1 < n2) ? -1 : 1;
	return 0;
}

static ULONG NTAPI nt_RtlEqualUnicodeString(const UNICODE_STRING *s1,
					      const UNICODE_STRING *s2,
					      BOOLEAN case_insensitive)
{
	if (!s1 || !s2 || s1->Length != s2->Length)
		return 0;
	return nt_RtlCompareUnicodeString(s1, s2, case_insensitive) == 0 ? 1 : 0;
}

static void NTAPI nt_RtlCopyUnicodeString(PUNICODE_STRING dst, const UNICODE_STRING *src)
{
	USHORT copy_bytes;

	if (!dst)
		return;
	if (!src || !src->Buffer || src->Length == 0) {
		dst->Length = 0;
		return;
	}
	if (!dst->Buffer || dst->MaximumLength == 0)
		return;

	copy_bytes = min(src->Length, dst->MaximumLength);
	memcpy(dst->Buffer, src->Buffer, copy_bytes);
	dst->Length = copy_bytes;
	if ((size_t)copy_bytes + sizeof(WCHAR) <= dst->MaximumLength)
		dst->Buffer[copy_bytes / sizeof(WCHAR)] = 0;
}

static void NTAPI nt_RtlFreeUnicodeString(PUNICODE_STRING str)
{
	if (!str)
		return;
	if (str->Buffer)
		nt_ExFreePool(str->Buffer);
	str->Buffer = NULL;
	str->Length = 0;
	str->MaximumLength = 0;
}

static void NTAPI nt_RtlFreeAnsiString(PANSI_STRING str)
{
	if (!str)
		return;
	if (str->Buffer)
		nt_ExFreePool(str->Buffer);
	str->Buffer = NULL;
	str->Length = 0;
	str->MaximumLength = 0;
}

static WCHAR NTAPI nt_RtlUpcaseUnicodeChar(WCHAR ch)
{
	return gb_upcase_wchar(ch);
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

static int NTAPI nt_strncmp(const char *s1, const char *s2, SIZE_T n)
{
	return strncmp(s1, s2, n);
}

static int NTAPI nt_strcmp(const char *s1, const char *s2)
{
	return strcmp(s1, s2);
}

static int NTAPI nt_stricmp(const char *s1, const char *s2)
{
	return strcasecmp(s1, s2);
}

static int NTAPI nt_strnicmp(const char *s1, const char *s2, SIZE_T n)
{
	return strncasecmp(s1, s2, n);
}

static SIZE_T NTAPI nt_strlen(const char *s)
{
	return s ? strlen(s) : 0;
}

static SIZE_T NTAPI nt_strnlen(const char *s, SIZE_T maxlen)
{
	return s ? strnlen(s, maxlen) : 0;
}

static char *NTAPI nt_strcpy(char *dst, const char *src)
{
	size_t i = 0;

	if (!dst || !src)
		return dst;
	while ((dst[i] = src[i]) != '\0')
		i++;
	return dst;
}

static char *NTAPI nt_strncpy(char *dst, const char *src, SIZE_T n)
{
	SIZE_T i = 0;

	if (!dst || !src)
		return dst;
	for (; i < n && src[i]; i++)
		dst[i] = src[i];
	for (; i < n; i++)
		dst[i] = '\0';
	return dst;
}

static const char *NTAPI nt_strstr(const char *haystack, const char *needle)
{
	if (!haystack || !needle)
		return NULL;
	return strstr(haystack, needle);
}

static const char *NTAPI nt_strchr(const char *s, int c)
{
	if (!s)
		return NULL;
	return strchr(s, c);
}

static SIZE_T NTAPI nt_wcslen(const WCHAR *s)
{
	SIZE_T n = 0;

	if (!s)
		return 0;
	while (s[n])
		n++;
	return n;
}

static int NTAPI nt_wcscmp(const WCHAR *s1, const WCHAR *s2)
{
	if (!s1 || !s2)
		return (s1 == s2) ? 0 : (s1 ? 1 : -1);
	while (*s1 && *s1 == *s2) {
		s1++;
		s2++;
	}
	return (int)*s1 - (int)*s2;
}

static int NTAPI nt_wcsicmp(const WCHAR *s1, const WCHAR *s2)
{
	if (!s1 || !s2)
		return (s1 == s2) ? 0 : (s1 ? 1 : -1);
	while (*s1 && gb_upcase_ascii(*s1) == gb_upcase_ascii(*s2)) {
		s1++;
		s2++;
	}
	return (int)gb_upcase_ascii(*s1) - (int)gb_upcase_ascii(*s2);
}

static int NTAPI nt_purecall(void)
{
	pr_warn("glassbone: driver invoked _purecall\n");
	return 0;
}

static int NTAPI nt_vsnwprintf(WCHAR *buf, size_t count, const WCHAR *fmt, __builtin_ms_va_list ap)
{
	return gb_vsnwprintf(buf, count, fmt, ap);
}

static int NTAPI nt_snwprintf(WCHAR *buf, size_t count, const WCHAR *fmt, ...)
{
	__builtin_ms_va_list ap;
	int n;

	__builtin_ms_va_start(ap, fmt);
	n = gb_vsnwprintf(buf, count, fmt, ap);
	__builtin_ms_va_end(ap);
	return n;
}

static int NTAPI nt_swprintf(WCHAR *buf, const WCHAR *fmt, ...)
{
	__builtin_ms_va_list ap;
	int n;

	__builtin_ms_va_start(ap, fmt);
	n = gb_vsnwprintf(buf, GB_FORMAT_UNLIMITED, fmt, ap);
	__builtin_ms_va_end(ap);
	return n;
}

static int NTAPI nt_wcsnicmp(const WCHAR *s1, const WCHAR *s2, SIZE_T n)
{
	SIZE_T i;

	if (!s1 || !s2)
		return (s1 == s2) ? 0 : (s1 ? 1 : -1);
	for (i = 0; i < n; i++) {
		WCHAR c1 = gb_upcase_ascii(s1[i]);
		WCHAR c2 = gb_upcase_ascii(s2[i]);

		if (c1 != c2 || c1 == 0)
			return (int)c1 - (int)c2;
	}
	return 0;
}

static int NTAPI nt_wcsncmp(const WCHAR *s1, const WCHAR *s2, SIZE_T n)
{
	SIZE_T i;

	if (!s1 || !s2)
		return (s1 == s2) ? 0 : (s1 ? 1 : -1);
	for (i = 0; i < n; i++) {
		if (s1[i] != s2[i] || s1[i] == 0)
			return (int)s1[i] - (int)s2[i];
	}
	return 0;
}

static const WCHAR *NTAPI nt_wcschr(const WCHAR *s, WCHAR c)
{
	if (!s)
		return NULL;
	while (*s) {
		if (*s == c)
			return s;
		s++;
	}
	return (c == 0) ? s : NULL;
}

static const WCHAR *NTAPI nt_wcsrchr(const WCHAR *s, WCHAR c)
{
	const WCHAR *last = NULL;

	if (!s)
		return NULL;
	while (*s) {
		if (*s == c)
			last = s;
		s++;
	}
	return (c == 0) ? s : last;
}

static const WCHAR *NTAPI nt_wcsstr(const WCHAR *haystack, const WCHAR *needle)
{
	SIZE_T nlen;

	if (!haystack || !needle)
		return NULL;
	if (!*needle)
		return haystack;
	nlen = nt_wcslen(needle);
	while (*haystack) {
		if (*haystack == *needle && nt_wcsncmp(haystack, needle, nlen) == 0)
			return haystack;
		haystack++;
	}
	return NULL;
}

static WCHAR *NTAPI nt_wcscpy(WCHAR *dst, const WCHAR *src)
{
	SIZE_T i = 0;

	if (!dst || !src)
		return dst;
	while ((dst[i] = src[i]) != 0)
		i++;
	return dst;
}

static WCHAR *NTAPI nt_wcsncpy(WCHAR *dst, const WCHAR *src, SIZE_T n)
{
	SIZE_T i = 0;

	if (!dst || !src)
		return dst;
	for (; i < n && src[i]; i++)
		dst[i] = src[i];
	for (; i < n; i++)
		dst[i] = 0;
	return dst;
}

static SIZE_T NTAPI nt_wcsnlen(const WCHAR *s, SIZE_T max_len)
{
	SIZE_T n = 0;

	if (!s)
		return 0;
	while (n < max_len && s[n])
		n++;
	return n;
}

static WCHAR *NTAPI nt_wcscat(WCHAR *dst, const WCHAR *src)
{
	SIZE_T dlen;

	if (!dst || !src)
		return dst;
	dlen = nt_wcslen(dst);
	nt_wcscpy(dst + dlen, src);
	return dst;
}

static WCHAR *NTAPI nt_wcsncat(WCHAR *dst, const WCHAR *src, SIZE_T n)
{
	SIZE_T dlen, i = 0;

	if (!dst || !src)
		return dst;
	dlen = nt_wcslen(dst);
	while (i < n && src[i]) {
		dst[dlen + i] = src[i];
		i++;
	}
	dst[dlen + i] = 0;
	return dst;
}

static int NTAPI nt_wcscpy_s(WCHAR *dst, SIZE_T dst_elems, const WCHAR *src)
{
	SIZE_T slen;

	if (!dst || dst_elems == 0)
		return 22; /* EINVAL */
	if (!src) {
		dst[0] = 0;
		return 22;
	}
	slen = nt_wcslen(src);
	if (slen >= dst_elems) {
		dst[0] = 0;
		return 34; /* ERANGE */
	}
	memcpy(dst, src, (slen + 1) * sizeof(WCHAR));
	return 0;
}

static int NTAPI nt_wcsncpy_s(WCHAR *dst, SIZE_T dst_elems, const WCHAR *src, SIZE_T count)
{
	SIZE_T slen, copy_n;

	if (!dst || dst_elems == 0)
		return 22;
	if (!src) {
		dst[0] = 0;
		return 22;
	}
	if (count == (SIZE_T)-1) { /* _TRUNCATE */
		slen = nt_wcsnlen(src, dst_elems - 1);
		memcpy(dst, src, slen * sizeof(WCHAR));
		dst[slen] = 0;
		return (src[slen] != 0) ? 80 : 0; /* STRUNCATE or 0 */
	}
	slen = nt_wcsnlen(src, count);
	copy_n = slen;
	if (copy_n >= dst_elems) {
		dst[0] = 0;
		return 34;
	}
	memcpy(dst, src, copy_n * sizeof(WCHAR));
	dst[copy_n] = 0;
	return 0;
}

static int NTAPI nt_wcscat_s(WCHAR *dst, SIZE_T dst_elems, const WCHAR *src)
{
	SIZE_T dlen, slen;

	if (!dst || dst_elems == 0)
		return 22;
	if (!src) {
		dst[0] = 0;
		return 22;
	}
	dlen = nt_wcsnlen(dst, dst_elems);
	if (dlen == dst_elems) {
		dst[0] = 0;
		return 22;
	}
	slen = nt_wcslen(src);
	if (dlen + slen >= dst_elems) {
		dst[0] = 0;
		return 34;
	}
	memcpy(dst + dlen, src, (slen + 1) * sizeof(WCHAR));
	return 0;
}

static int NTAPI nt_wcsncat_s(WCHAR *dst, SIZE_T dst_elems, const WCHAR *src, SIZE_T count)
{
	SIZE_T dlen, avail, slen;

	if (!dst || dst_elems == 0)
		return 22;
	if (!src) {
		dst[0] = 0;
		return 22;
	}
	dlen = nt_wcsnlen(dst, dst_elems);
	if (dlen == dst_elems) {
		dst[0] = 0;
		return 22;
	}
	avail = dst_elems - dlen - 1;
	if (count == (SIZE_T)-1) {
		slen = nt_wcsnlen(src, avail);
		memcpy(dst + dlen, src, slen * sizeof(WCHAR));
		dst[dlen + slen] = 0;
		return (src[slen] != 0) ? 80 : 0;
	}
	slen = nt_wcsnlen(src, count);
	if (slen > avail) {
		dst[0] = 0;
		return 34;
	}
	memcpy(dst + dlen, src, slen * sizeof(WCHAR));
	dst[dlen + slen] = 0;
	return 0;
}

static SIZE_T NTAPI nt_wcscspn(const WCHAR *s, const WCHAR *reject)
{
	SIZE_T i = 0;

	if (!s || !reject)
		return 0;
	while (s[i]) {
		if (nt_wcschr(reject, s[i]))
			break;
		i++;
	}
	return i;
}

static SIZE_T NTAPI nt_wcsspn(const WCHAR *s, const WCHAR *accept)
{
	SIZE_T i = 0;

	if (!s || !accept)
		return 0;
	while (s[i] && nt_wcschr(accept, s[i]))
		i++;
	return i;
}

static const WCHAR *NTAPI nt_wcspbrk(const WCHAR *s, const WCHAR *accept)
{
	if (!s || !accept)
		return NULL;
	while (*s) {
		if (nt_wcschr(accept, *s))
			return s;
		s++;
	}
	return NULL;
}

static WCHAR *NTAPI nt_wcslwr(WCHAR *s)
{
	WCHAR *p = s;

	if (!p)
		return NULL;
	for (; *p; p++) {
		if (*p >= 'A' && *p <= 'Z')
			*p = (WCHAR)(*p + ('a' - 'A'));
	}
	return s;
}

static WCHAR *NTAPI nt_wcsupr(WCHAR *s)
{
	WCHAR *p = s;

	if (!p)
		return NULL;
	for (; *p; p++)
		*p = gb_upcase_ascii(*p);
	return s;
}

static WCHAR NTAPI nt_towlower(WCHAR c)
{
	return (c >= 'A' && c <= 'Z') ? (WCHAR)(c + ('a' - 'A')) : c;
}

static WCHAR NTAPI nt_towupper(WCHAR c)
{
	return gb_upcase_ascii(c);
}

static int NTAPI nt_iswalpha(WCHAR c)
{
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

static int NTAPI nt_iswdigit(WCHAR c)
{
	return c >= '0' && c <= '9';
}

static int NTAPI nt_iswalnum(WCHAR c)
{
	return nt_iswalpha(c) || nt_iswdigit(c);
}

static int NTAPI nt_iswspace(WCHAR c)
{
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f';
}

static int NTAPI nt_iswxdigit(WCHAR c)
{
	return nt_iswdigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

static int NTAPI nt_iswupper(WCHAR c)
{
	return c >= 'A' && c <= 'Z';
}

static int NTAPI nt_iswlower(WCHAR c)
{
	return c >= 'a' && c <= 'z';
}

static char *NTAPI nt_strcat(char *dst, const char *src)
{
	if (!dst || !src)
		return dst;
	return strcat(dst, src);
}

static char *NTAPI nt_strncat(char *dst, const char *src, SIZE_T n)
{
	if (!dst || !src)
		return dst;
	return strncat(dst, src, n);
}

static int NTAPI nt_strcpy_s(char *dst, SIZE_T dst_sz, const char *src)
{
	size_t slen;

	if (!dst || dst_sz == 0)
		return 22;
	if (!src) {
		dst[0] = '\0';
		return 22;
	}
	slen = strlen(src);
	if (slen >= dst_sz) {
		dst[0] = '\0';
		return 34;
	}
	memcpy(dst, src, slen + 1);
	return 0;
}

static int NTAPI nt_strncpy_s(char *dst, SIZE_T dst_sz, const char *src, SIZE_T count)
{
	size_t slen;

	if (!dst || dst_sz == 0)
		return 22;
	if (!src) {
		dst[0] = '\0';
		return 22;
	}
	if (count == (SIZE_T)-1) {
		slen = strnlen(src, dst_sz - 1);
		memcpy(dst, src, slen);
		dst[slen] = '\0';
		return (src[slen] != '\0') ? 80 : 0;
	}
	slen = strnlen(src, count);
	if (slen >= dst_sz) {
		dst[0] = '\0';
		return 34;
	}
	memcpy(dst, src, slen);
	dst[slen] = '\0';
	return 0;
}

static int NTAPI nt_strcat_s(char *dst, SIZE_T dst_sz, const char *src)
{
	size_t dlen, slen;

	if (!dst || dst_sz == 0)
		return 22;
	if (!src) {
		dst[0] = '\0';
		return 22;
	}
	dlen = strnlen(dst, dst_sz);
	if (dlen == dst_sz) {
		dst[0] = '\0';
		return 22;
	}
	slen = strlen(src);
	if (dlen + slen >= dst_sz) {
		dst[0] = '\0';
		return 34;
	}
	memcpy(dst + dlen, src, slen + 1);
	return 0;
}

static int NTAPI nt_strncat_s(char *dst, SIZE_T dst_sz, const char *src, SIZE_T count)
{
	size_t dlen, avail, slen;

	if (!dst || dst_sz == 0)
		return 22;
	if (!src) {
		dst[0] = '\0';
		return 22;
	}
	dlen = strnlen(dst, dst_sz);
	if (dlen == dst_sz) {
		dst[0] = '\0';
		return 22;
	}
	avail = dst_sz - dlen - 1;
	if (count == (SIZE_T)-1) {
		slen = strnlen(src, avail);
		memcpy(dst + dlen, src, slen);
		dst[dlen + slen] = '\0';
		return (src[slen] != '\0') ? 80 : 0;
	}
	slen = strnlen(src, count);
	if (slen > avail) {
		dst[0] = '\0';
		return 34;
	}
	memcpy(dst + dlen, src, slen);
	dst[dlen + slen] = '\0';
	return 0;
}

static SIZE_T NTAPI nt_strcspn(const char *s, const char *reject)
{
	if (!s || !reject)
		return 0;
	return strcspn(s, reject);
}

static SIZE_T NTAPI nt_strspn(const char *s, const char *accept)
{
	if (!s || !accept)
		return 0;
	return strspn(s, accept);
}

static const char *NTAPI nt_strpbrk(const char *s, const char *accept)
{
	if (!s || !accept)
		return NULL;
	return strpbrk(s, accept);
}

static char *NTAPI nt_strlwr(char *s)
{
	char *p = s;

	if (!p)
		return NULL;
	for (; *p; p++) {
		if (*p >= 'A' && *p <= 'Z')
			*p = (char)(*p + ('a' - 'A'));
	}
	return s;
}

static char *NTAPI nt_strupr(char *s)
{
	char *p = s;

	if (!p)
		return NULL;
	for (; *p; p++) {
		if (*p >= 'a' && *p <= 'z')
			*p = (char)(*p - ('a' - 'A'));
	}
	return s;
}

static int NTAPI nt_tolower(int c)
{
	return (c >= 'A' && c <= 'Z') ? (c + ('a' - 'A')) : c;
}

static int NTAPI nt_toupper(int c)
{
	return (c >= 'a' && c <= 'z') ? (c - ('a' - 'A')) : c;
}

static int NTAPI nt_isalpha(int c)
{
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

static int NTAPI nt_isdigit(int c)
{
	return c >= '0' && c <= '9';
}

static int NTAPI nt_isalnum(int c)
{
	return nt_isalpha(c) || nt_isdigit(c);
}

static int NTAPI nt_isspace(int c)
{
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f';
}

static int NTAPI nt_isxdigit(int c)
{
	return nt_isdigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

static int NTAPI nt_isupper(int c)
{
	return c >= 'A' && c <= 'Z';
}

static int NTAPI nt_islower(int c)
{
	return c >= 'a' && c <= 'z';
}

static int NTAPI nt_isprint(int c)
{
	return c >= 0x20 && c <= 0x7e;
}

static const void *NTAPI nt_memchr(const void *s, int c, SIZE_T n)
{
	if (!s)
		return NULL;
	return memchr(s, c, n);
}

static int NTAPI nt_memmove_s(void *dst, SIZE_T dst_sz, const void *src, SIZE_T count)
{
	if (count == 0)
		return 0;
	if (!dst || !src)
		return 22;
	if (count > dst_sz)
		return 34;
	memmove(dst, src, count);
	return 0;
}

static s64 gb_parse_int64_base(const char *s, const char **endptr, int base, bool is_signed)
{
	bool neg = false;
	u64 acc = 0;
	const char *p = s;

	if (!p) {
		if (endptr)
			*endptr = NULL;
		return 0;
	}
	while (nt_isspace((unsigned char)*p))
		p++;
	if (*p == '-') {
		neg = true;
		p++;
	} else if (*p == '+') {
		p++;
	}
	if (base == 0) {
		if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) {
			base = 16;
			p += 2;
		} else if (p[0] == '0') {
			base = 8;
		} else {
			base = 10;
		}
	} else if (base == 16 && p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) {
		p += 2;
	}
	while (*p) {
		int d;

		if (*p >= '0' && *p <= '9')
			d = *p - '0';
		else if (*p >= 'a' && *p <= 'z')
			d = *p - 'a' + 10;
		else if (*p >= 'A' && *p <= 'Z')
			d = *p - 'A' + 10;
		else
			break;
		if (d >= base)
			break;
		acc = acc * (u64)base + (u64)d;
		p++;
	}
	if (endptr)
		*endptr = p;
	if (neg && is_signed)
		return -(s64)acc;
	if (neg)
		return (s64)(0ULL - acc);
	return (s64)acc;
}

static s32 NTAPI nt_strtol(const char *s, const char **endptr, int base)
{
	return (s32)gb_parse_int64_base(s, endptr, base, true);
}

static u32 NTAPI nt_strtoul(const char *s, const char **endptr, int base)
{
	return (u32)gb_parse_int64_base(s, endptr, base, false);
}

static s64 NTAPI nt_strtoi64(const char *s, const char **endptr, int base)
{
	return gb_parse_int64_base(s, endptr, base, true);
}

static u64 NTAPI nt_strtoui64(const char *s, const char **endptr, int base)
{
	return (u64)gb_parse_int64_base(s, endptr, base, false);
}

static int NTAPI nt_atoi(const char *s)
{
	return (int)gb_parse_int64_base(s, NULL, 10, true);
}

static s32 NTAPI nt_wcstol(const WCHAR *s, const WCHAR **endptr, int base)
{
	char tmp[64];
	const char *e = NULL;
	size_t i = 0;
	s32 res;

	if (!s) {
		if (endptr)
			*endptr = NULL;
		return 0;
	}
	while (i + 1 < sizeof(tmp) && s[i] && s[i] < 128) {
		tmp[i] = (char)s[i];
		i++;
	}
	tmp[i] = '\0';
	res = (s32)gb_parse_int64_base(tmp, &e, base, true);
	if (endptr)
		*endptr = s + (size_t)(e - tmp);
	return res;
}

static u32 NTAPI nt_wcstoul(const WCHAR *s, const WCHAR **endptr, int base)
{
	char tmp[64];
	const char *e = NULL;
	size_t i = 0;
	u32 res;

	if (!s) {
		if (endptr)
			*endptr = NULL;
		return 0;
	}
	while (i + 1 < sizeof(tmp) && s[i] && s[i] < 128) {
		tmp[i] = (char)s[i];
		i++;
	}
	tmp[i] = '\0';
	res = (u32)gb_parse_int64_base(tmp, &e, base, false);
	if (endptr)
		*endptr = s + (size_t)(e - tmp);
	return res;
}

static int NTAPI nt_wtoi(const WCHAR *s)
{
	return (int)nt_wcstol(s, NULL, 10);
}

static int NTAPI nt_vsprintf(char *buf, const char *fmt, __builtin_ms_va_list ap)
{
	return gb_vsnprintf(buf, GB_FORMAT_UNLIMITED, fmt, ap);
}

static int NTAPI nt_vswprintf(WCHAR *buf, const WCHAR *fmt, __builtin_ms_va_list ap)
{
	return gb_vsnwprintf(buf, GB_FORMAT_UNLIMITED, fmt, ap);
}

static int NTAPI nt_vsnprintf_s(char *buf, SIZE_T size, SIZE_T count, const char *fmt, __builtin_ms_va_list ap)
{
	return gb_vsnprintf_s(buf, size, count, fmt, ap);
}

static int NTAPI nt_vsnwprintf_s(WCHAR *buf, SIZE_T size, SIZE_T count, const WCHAR *fmt, __builtin_ms_va_list ap)
{
	return gb_vsnwprintf_s(buf, size, count, fmt, ap);
}

static int NTAPI nt_vsprintf_s(char *buf, SIZE_T size, const char *fmt, __builtin_ms_va_list ap)
{
	return gb_vsprintf_s(buf, size, fmt, ap);
}

static int NTAPI nt_vswprintf_s(WCHAR *buf, SIZE_T size, const WCHAR *fmt, __builtin_ms_va_list ap)
{
	return gb_vswprintf_s(buf, size, fmt, ap);
}

static int NTAPI nt_snprintf_s(char *buf, SIZE_T size, SIZE_T count, const char *fmt, ...)
{
	__builtin_ms_va_list ap;
	int n;

	__builtin_ms_va_start(ap, fmt);
	n = gb_vsnprintf_s(buf, size, count, fmt, ap);
	__builtin_ms_va_end(ap);
	return n;
}

static int NTAPI nt_snwprintf_s(WCHAR *buf, SIZE_T size, SIZE_T count, const WCHAR *fmt, ...)
{
	__builtin_ms_va_list ap;
	int n;

	__builtin_ms_va_start(ap, fmt);
	n = gb_vsnwprintf_s(buf, size, count, fmt, ap);
	__builtin_ms_va_end(ap);
	return n;
}

static int NTAPI nt_sprintf_s(char *buf, SIZE_T size, const char *fmt, ...)
{
	__builtin_ms_va_list ap;
	int n;

	__builtin_ms_va_start(ap, fmt);
	n = gb_vsprintf_s(buf, size, fmt, ap);
	__builtin_ms_va_end(ap);
	return n;
}

static int NTAPI nt_swprintf_s(WCHAR *buf, SIZE_T size, const WCHAR *fmt, ...)
{
	__builtin_ms_va_list ap;
	int n;

	__builtin_ms_va_start(ap, fmt);
	n = gb_vswprintf_s(buf, size, fmt, ap);
	__builtin_ms_va_end(ap);
	return n;
}

#define GB_SCAN_FIELDS 8U

#define GB_SCAN_CHARS  256U

/* Numbers only. Text fields would come with a size for each buffer. */
static int NTAPI nt_swscanf_s(const WCHAR *text, const WCHAR *fmt, ...)
{
	char ascii[GB_SCAN_CHARS], format[GB_SCAN_CHARS];
	void *out[GB_SCAN_FIELDS] = {};
	__builtin_ms_va_list ap;
	size_t i, n = 0, fields = 0;

	if (!text || !fmt)
		return -1;
	for (i = 0; text[i] && i < sizeof(ascii) - 1; i++)
		ascii[i] = text[i] < 0x80U ? (char)text[i] : '?';
	ascii[i] = '\0';
	for (i = 0; fmt[i]; i++) {
		if (n + 3 > sizeof(format) || fmt[i] >= 0x80U)
			return -1;
		if (fmt[i] == 'I' && fmt[i + 1] == '3' && fmt[i + 2] == '2') {
			i += 2;
			continue;
		}
		if (fmt[i] == 'I' && fmt[i + 1] == '6' && fmt[i + 2] == '4') {
			format[n++] = 'l';
			format[n++] = 'l';
			i += 2;
			continue;
		}
		if (fmt[i] == '%' && fmt[i + 1] != '*' && fmt[i + 1] != '%')
			fields++;
		else if (fmt[i] == 's' || fmt[i] == 'c' || fmt[i] == '[')
			return -1;
		format[n++] = (char)fmt[i];
	}
	format[n] = '\0';
	if (fields > GB_SCAN_FIELDS)
		return -1;
	__builtin_ms_va_start(ap, fmt);
	for (i = 0; i < fields; i++)
		out[i] = __builtin_va_arg(ap, void *);
	__builtin_ms_va_end(ap);
	return sscanf(ascii, format, out[0], out[1], out[2], out[3], out[4], out[5], out[6], out[7]);
}

/* How a driver compares. bsearch_s and qsort_s give it something of the caller first. */
struct gb_order {
	PVOID compare;
	PVOID context;
	bool with_context;
};

static int gb_compare(const struct gb_order *o, const void *a, const void *b)
{
	return (int)(s32)(o->with_context ? gb_win64_call3(o->compare, (uintptr_t)o->context, (uintptr_t)a, (uintptr_t)b) :
					    gb_win64_call2(o->compare, (uintptr_t)a, (uintptr_t)b));
}

static void *gb_search(const void *key, const void *base, SIZE_T count, SIZE_T size, const struct gb_order *o)
{
	SIZE_T lo = 0, hi = count;

	if (!key || !base || !size || !o->compare)
		return NULL;
	while (lo < hi) {
		const SIZE_T mid = lo + (hi - lo) / 2;
		const u8 *at = (const u8 *)base + mid * size;
		const int cmp = gb_compare(o, key, at);

		if (!cmp)
			return (void *)at;
		if (cmp < 0)
			hi = mid;
		else
			lo = mid + 1;
	}
	return NULL;
}

static void *NTAPI nt_bsearch(const void *key, const void *base, SIZE_T count, SIZE_T size, void *compare)
{
	return gb_search(key, base, count, size, &(struct gb_order) { .compare = compare });
}

static void *NTAPI nt_bsearch_s(const void *key, const void *base, SIZE_T count, SIZE_T size, void *compare, void *context)
{
	return gb_search(key, base, count, size, &(struct gb_order) { .compare = compare, .context = context, .with_context = true });
}

static void gb_order_items(void *base, SIZE_T nmemb, SIZE_T size, const struct gb_order *o)
{
	u8 *arr = (u8 *)base;
	u8 *tmp;
	SIZE_T i, j;

	if (!arr || nmemb < 2 || size == 0 || !o->compare)
		return;
	if (in_atomic()) {
		if (size > (2UL * 1024UL * 1024UL))
			return;
		tmp = kmalloc(size, GFP_ATOMIC);
	} else {
		tmp = kvmalloc(size, GFP_KERNEL);
	}
	if (!tmp)
		return;
	for (i = 1; i < nmemb; i++) {
		memcpy(tmp, arr + i * size, size);
		j = i;
		while (j > 0) {
			int cmp = gb_compare(o, arr + (j - 1) * size, tmp);
			if (cmp <= 0)
				break;
			memcpy(arr + j * size, arr + (j - 1) * size, size);
			j--;
		}
		memcpy(arr + j * size, tmp, size);
	}
	kvfree(tmp);
}

static void NTAPI nt_qsort(void *base, SIZE_T count, SIZE_T size, void *compare)
{
	gb_order_items(base, count, size, &(struct gb_order) { .compare = compare });
}

static void NTAPI nt_qsort_s(void *base, SIZE_T count, SIZE_T size, void *compare, void *context)
{
	gb_order_items(base, count, size, &(struct gb_order) { .compare = compare, .context = context, .with_context = true });
}

static const char *NTAPI nt_strrchr(const char *s, int c)
{
	if (!s)
		return NULL;
	return strrchr(s, c);
}

static int NTAPI nt_memcpy_s(PVOID dst, SIZE_T dst_sz, const void *src, SIZE_T count)
{
	if (count == 0)
		return 0;
	if (!dst || !src || count > dst_sz) {
		if (dst && dst_sz > 0)
			memset(dst, 0, dst_sz);
		return 22; /* EINVAL */
	}
	memcpy(dst, src, count);
	return 0;
}

static ULONG NTAPI nt_RtlPrefixUnicodeString(const UNICODE_STRING *prefix,
					       const UNICODE_STRING *str,
					       BOOLEAN case_insensitive)
{
	USHORT n, i;

	if (!prefix || !str)
		return 0;
	if (prefix->Length == 0)
		return 1;
	if (!prefix->Buffer || !str->Buffer || prefix->Length > str->Length)
		return 0;

	n = prefix->Length / sizeof(WCHAR);
	for (i = 0; i < n; i++) {
		WCHAR c1 = prefix->Buffer[i];
		WCHAR c2 = str->Buffer[i];

		if (case_insensitive) {
			c1 = gb_upcase_wchar(c1);
			c2 = gb_upcase_wchar(c2);
		}
		if (c1 != c2)
			return 0;
	}
	return 1;
}

static ULONG NTAPI nt_RtlSuffixUnicodeString(const UNICODE_STRING *suffix, const UNICODE_STRING *str, BOOLEAN case_insensitive)
{
	const UNICODE_STRING tail = {
		.Length = suffix->Length, .MaximumLength = suffix->Length,
		.Buffer = str->Length >= suffix->Length ? str->Buffer + (str->Length - suffix->Length) / sizeof(WCHAR) : NULL,
	};

	return tail.Buffer || !suffix->Length ? nt_RtlPrefixUnicodeString(suffix, &tail, case_insensitive) : 0;
}

static NTSTATUS NTAPI nt_RtlAppendUnicodeStringToString(PUNICODE_STRING dst,
							const UNICODE_STRING *src)
{
	if (!dst)
		return STATUS_INVALID_PARAMETER;
	if (!src || src->Length == 0)
		return STATUS_SUCCESS;
	if (!dst->Buffer || !src->Buffer)
		return STATUS_INVALID_PARAMETER;
	if ((ULONG)dst->Length + (ULONG)src->Length > dst->MaximumLength)
		return STATUS_BUFFER_TOO_SMALL;

	memcpy((u8 *)dst->Buffer + dst->Length, src->Buffer, src->Length);
	dst->Length = (USHORT)(dst->Length + src->Length);
	if ((ULONG)dst->Length + sizeof(WCHAR) <= dst->MaximumLength)
		dst->Buffer[dst->Length / sizeof(WCHAR)] = 0;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_RtlAppendUnicodeToString(PUNICODE_STRING dst, const WCHAR *src)
{
	UNICODE_STRING tmp;

	if (!src)
		return STATUS_SUCCESS;
	nt_RtlInitUnicodeString(&tmp, src);
	return nt_RtlAppendUnicodeStringToString(dst, &tmp);
}

/* @end: how many characters were read */
static NTSTATUS gb_text_to_number(const UNICODE_STRING *str, ULONG base, u64 *value, unsigned int *end)
{
	const unsigned int n = str->Buffer ? str->Length / sizeof(WCHAR) : 0;
	const WCHAR *s = str->Buffer;
	unsigned int i = 0;
	bool neg = false;
	u64 acc = 0;

	*value = 0;
	*end = 0;
	while (i < n && (s[i] == ' ' || s[i] == '\t'))
		i++;
	if (i < n && (s[i] == '+' || s[i] == '-'))
		neg = s[i++] == '-';
	if (!base) {
		const WCHAR kind = i + 1 < n && s[i] == '0' ? s[i + 1] | 0x20 : 0;

		base = kind == 'x' ? 16 : kind == 'o' ? 8 : kind == 'b' ? 2 : 10;
		if (base != 10)
			i += 2;
	}
	if (base != 2 && base != 8 && base != 10 && base != 16)
		return STATUS_INVALID_PARAMETER;
	for (; i < n; i++) {
		const int digit = s[i] < 0x80 ? hex_to_bin((char)s[i]) : -1;

		if (digit < 0 || digit >= (int)base)
			break;
		acc = acc * base + digit;
	}
	*value = neg ? -acc : acc;
	*end = i;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_RtlUnicodeStringToInteger(const UNICODE_STRING *str, ULONG base, PULONG value)
{
	unsigned int end;
	NTSTATUS st;
	u64 v;

	if (!str || !value)
		return STATUS_INVALID_PARAMETER;
	st = gb_text_to_number(str, base, &v, &end);
	*value = (ULONG)v;
	return st;
}

static NTSTATUS NTAPI nt_RtlUnicodeStringToInt64(const UNICODE_STRING *str, ULONG base, s64 *value, WCHAR **end_at)
{
	unsigned int end;
	NTSTATUS st;
	u64 v;

	if (!str || !value)
		return STATUS_INVALID_PARAMETER;
	st = gb_text_to_number(str, base, &v, &end);
	*value = (s64)v;
	if (end_at)
		*end_at = str->Buffer + end;
	return st;
}

static NTSTATUS NTAPI nt_RtlIntegerToUnicodeString(ULONG value,
						   ULONG base,
						   PUNICODE_STRING str)
{
	static const char digits[] = "0123456789ABCDEF";
	char tmp[36];
	int n = 0, i;

	if (!str || !str->Buffer)
		return STATUS_INVALID_PARAMETER;
	if (base == 0)
		base = 10;
	if (base != 2 && base != 8 && base != 10 && base != 16)
		return STATUS_INVALID_PARAMETER;

	if (value == 0) {
		tmp[n++] = '0';
	} else {
		while (value > 0 && n < (int)sizeof(tmp)) {
			tmp[n++] = digits[value % base];
			value /= base;
		}
	}
	if ((ULONG)n * sizeof(WCHAR) > str->MaximumLength)
		return STATUS_BUFFER_OVERFLOW;

	for (i = 0; i < n; i++)
		str->Buffer[i] = (WCHAR)(unsigned char)tmp[n - 1 - i];
	str->Length = (USHORT)(n * sizeof(WCHAR));
	if ((ULONG)(n + 1) * sizeof(WCHAR) <= str->MaximumLength)
		str->Buffer[n] = 0;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_RtlStringFromGUID(const GUID *guid, PUNICODE_STRING out_str)
{
	char ascii[40];
	WCHAR *buf;

	if (!guid || !out_str)
		return STATUS_INVALID_PARAMETER;
	snprintf(ascii, sizeof(ascii),
		 "{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
		 guid->Data1, guid->Data2, guid->Data3,
		 guid->Data4[0], guid->Data4[1], guid->Data4[2], guid->Data4[3],
		 guid->Data4[4], guid->Data4[5], guid->Data4[6], guid->Data4[7]);
	buf = gb_pool_alloc_common(39 * sizeof(WCHAR), 0x44495547U, true);
	if (!buf)
		return STATUS_INSUFFICIENT_RESOURCES;
	gb_ascii_to_utf16(ascii, buf, 39);
	out_str->Buffer = buf;
	out_str->Length = 38 * sizeof(WCHAR);
	out_str->MaximumLength = 39 * sizeof(WCHAR);
	return STATUS_SUCCESS;
}

static int gb_hex_val(char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	if (c >= 'A' && c <= 'F')
		return c - 'A' + 10;
	return -1;
}

static bool gb_parse_hex_u32(const char *s, int n, u32 *out)
{
	u32 v = 0;
	int i;

	for (i = 0; i < n; i++) {
		int d = gb_hex_val(s[i]);

		if (d < 0)
			return false;
		v = (v << 4) | (u32)d;
	}
	*out = v;
	return true;
}

static NTSTATUS NTAPI nt_RtlGUIDFromString(const UNICODE_STRING *str, PGUID guid)
{
	char a[48];
	u32 d1, d2, d3, b;
	int i;

	if (!str || !guid)
		return STATUS_INVALID_PARAMETER;
	if (gb_utf16_to_ascii(str, a, sizeof(a)) < 38)
		return STATUS_INVALID_PARAMETER;
	if (a[0] != '{' || a[9] != '-' || a[14] != '-' || a[19] != '-' || a[24] != '-' || a[37] != '}')
		return STATUS_INVALID_PARAMETER;

	if (!gb_parse_hex_u32(a + 1, 8, &d1) ||
	    !gb_parse_hex_u32(a + 10, 4, &d2) ||
	    !gb_parse_hex_u32(a + 15, 4, &d3))
		return STATUS_INVALID_PARAMETER;

	guid->Data1 = d1;
	guid->Data2 = (USHORT)d2;
	guid->Data3 = (USHORT)d3;

	if (!gb_parse_hex_u32(a + 20, 2, &b))
		return STATUS_INVALID_PARAMETER;
	guid->Data4[0] = (UCHAR)b;
	if (!gb_parse_hex_u32(a + 22, 2, &b))
		return STATUS_INVALID_PARAMETER;
	guid->Data4[1] = (UCHAR)b;
	for (i = 0; i < 6; i++) {
		if (!gb_parse_hex_u32(a + 25 + i * 2, 2, &b))
			return STATUS_INVALID_PARAMETER;
		guid->Data4[2 + i] = (UCHAR)b;
	}
	return STATUS_SUCCESS;
}

NTSTATUS gb_nt_guid_from_string(const UNICODE_STRING *text, GUID *guid)
{
	return nt_RtlGUIDFromString(text, guid);
}

static void NTAPI nt_RtlCopyBitMapEx(const GB_RTL_BITMAP_EX *src, PGB_RTL_BITMAP_EX dst,
				     ULONG64 bit_off)
{
	ULONG64 i, n;

	if (!src || !src->Buffer || !dst || !dst->Buffer || bit_off >= dst->SizeOfBitMap)
		return;
	n = min(src->SizeOfBitMap, dst->SizeOfBitMap - bit_off);
	for (i = 0; i < n; i++) {
		if (gb_bm_ex_test(src, i))
			nt_RtlSetBitEx(dst, bit_off + i);
		else
			nt_RtlClearBitEx(dst, bit_off + i);
	}
}

static ULONG NTAPI nt_RtlCreateUnicodeString(PUNICODE_STRING dst, const WCHAR *src)
{
	SIZE_T n;
	WCHAR *buf;

	if (!dst)
		return 0;
	if (!src) {
		dst->Length = 0;
		dst->MaximumLength = 0;
		dst->Buffer = NULL;
		return 1;
	}
	n = nt_wcslen(src);
	buf = gb_pool_alloc_common((n + 1) * sizeof(WCHAR), 0x73556C52U, false);
	if (!buf)
		return 0;
	memcpy(buf, src, (n + 1) * sizeof(WCHAR));
	dst->Buffer = buf;
	dst->Length = (USHORT)(n * sizeof(WCHAR));
	dst->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
	return 1;
}

static NTSTATUS NTAPI nt_RtlDuplicateUnicodeString(ULONG flags, PCUNICODE_STRING src,
						   PUNICODE_STRING dst)
{
	WCHAR *buf;
	USHORT len, max_len;

	if (!dst)
		return STATUS_INVALID_PARAMETER;
	if (!src || !src->Buffer || src->Length == 0) {
		dst->Length = 0;
		dst->MaximumLength = 0;
		dst->Buffer = NULL;
		return STATUS_SUCCESS;
	}
	len = src->Length;
	max_len = (flags & 1) ? (USHORT)(len + sizeof(WCHAR)) : len;
	buf = gb_pool_alloc_common(max_len, 0x75446C52U, true);
	if (!buf)
		return STATUS_INSUFFICIENT_RESOURCES;
	memcpy(buf, src->Buffer, len);
	dst->Buffer = buf;
	dst->Length = len;
	dst->MaximumLength = max_len;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_RtlUpcaseUnicodeString(PUNICODE_STRING dst, PCUNICODE_STRING src,
						BOOLEAN alloc_dst)
{
	USHORT i, nchars;

	if (!dst || !src)
		return STATUS_INVALID_PARAMETER;
	if (alloc_dst) {
		NTSTATUS st = nt_RtlDuplicateUnicodeString(1, src, dst);

		if (!NT_SUCCESS(st))
			return st;
	} else {
		if (!dst->Buffer || dst->MaximumLength < src->Length)
			return STATUS_BUFFER_OVERFLOW;
		memcpy(dst->Buffer, src->Buffer, src->Length);
		dst->Length = src->Length;
	}
	nchars = dst->Length / sizeof(WCHAR);
	for (i = 0; i < nchars; i++)
		dst->Buffer[i] = gb_upcase_wchar(dst->Buffer[i]);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_RtlDowncaseUnicodeString(PUNICODE_STRING dst, PCUNICODE_STRING src,
						  BOOLEAN alloc_dst)
{
	USHORT i, nchars;

	if (!dst || !src)
		return STATUS_INVALID_PARAMETER;
	if (alloc_dst) {
		NTSTATUS st = nt_RtlDuplicateUnicodeString(1, src, dst);

		if (!NT_SUCCESS(st))
			return st;
	} else {
		if (!dst->Buffer || dst->MaximumLength < src->Length)
			return STATUS_BUFFER_OVERFLOW;
		memcpy(dst->Buffer, src->Buffer, src->Length);
		dst->Length = src->Length;
	}
	nchars = dst->Length / sizeof(WCHAR);
	for (i = 0; i < nchars; i++)
		dst->Buffer[i] = nt_towlower(dst->Buffer[i]);
	return STATUS_SUCCESS;
}

static LONG NTAPI nt_RtlCompareString(const ANSI_STRING *s1, const ANSI_STRING *s2,
				      BOOLEAN case_insensitive)
{
	USHORT i, n;

	if (!s1 || !s2)
		return (s1 == s2) ? 0 : (s1 ? 1 : -1);
	n = min_t(USHORT, s1->Length, s2->Length);
	for (i = 0; i < n; i++) {
		unsigned char c1 = (unsigned char)s1->Buffer[i];
		unsigned char c2 = (unsigned char)s2->Buffer[i];

		if (case_insensitive) {
			c1 = (unsigned char)nt_toupper(c1);
			c2 = (unsigned char)nt_toupper(c2);
		}
		if (c1 != c2)
			return (LONG)c1 - (LONG)c2;
	}
	return (LONG)s1->Length - (LONG)s2->Length;
}

static ULONG NTAPI nt_RtlEqualString(const ANSI_STRING *s1, const ANSI_STRING *s2,
				       BOOLEAN case_insensitive)
{
	return nt_RtlCompareString(s1, s2, case_insensitive) == 0 ? 1 : 0;
}

static void NTAPI nt_RtlCopyString(ANSI_STRING *dst, const ANSI_STRING *src)
{
	USHORT n;

	if (!dst)
		return;
	if (!src || !src->Buffer || src->Length == 0) {
		dst->Length = 0;
		return;
	}
	n = min_t(USHORT, dst->MaximumLength, src->Length);
	memcpy(dst->Buffer, src->Buffer, n);
	dst->Length = n;
}

static NTSTATUS NTAPI nt_RtlHashUnicodeString(PCUNICODE_STRING str, BOOLEAN case_insensitive,
					      ULONG hash_alg, PULONG hash_val)
{
	u32 h = 0;
	USHORT i, n;

	(void)hash_alg;
	if (!str || !hash_val)
		return STATUS_INVALID_PARAMETER;
	n = str->Length / sizeof(WCHAR);
	for (i = 0; i < n; i++) {
		WCHAR c = str->Buffer[i];

		if (case_insensitive)
			c = gb_upcase_wchar(c);
		h = h * 65599U + (u32)c;
	}
	*hash_val = h;
	return STATUS_SUCCESS;
}

static ULONG NTAPI nt_vDbgPrintEx(ULONG comp_id, ULONG level, const char *fmt, __builtin_ms_va_list ap)
{
	(void)comp_id;
	(void)level;
	gb_debug_print(NULL, fmt, ap);
	return STATUS_SUCCESS;
}

static ULONG NTAPI nt_vDbgPrintExWithPrefix(const char *prefix, ULONG comp_id, ULONG level, const char *fmt,
					    __builtin_ms_va_list ap)
{
	(void)comp_id;
	(void)level;
	gb_debug_print(prefix, fmt, ap);
	return STATUS_SUCCESS;
}

static void NTAPI nt_DbgBreakPoint(void)
{
	if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: DbgBreakPoint invoked (ignored)\n");
}

static NTSTATUS NTAPI nt_RtlInitUnicodeStringEx(PUNICODE_STRING dst, const WCHAR *src)
{
	SIZE_T n;

	if (!dst)
		return STATUS_INVALID_PARAMETER;
	if (!src) {
		dst->Length = 0;
		dst->MaximumLength = 0;
		dst->Buffer = NULL;
		return STATUS_SUCCESS;
	}
	n = nt_wcslen(src);
	if (n >= 0x7FFFU)
		return STATUS_NAME_TOO_LONG;
	dst->Buffer = (WCHAR *)src;
	dst->Length = (USHORT)(n * sizeof(WCHAR));
	dst->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
	return STATUS_SUCCESS;
}

static char *NTAPI nt_RtlIpv4AddressToStringA(const u8 *addr, char *s)
{
	int n;

	if (!addr || !s)
		return s;
	n = snprintf(s, 16, "%u.%u.%u.%u", addr[0], addr[1], addr[2], addr[3]);
	return s + (n > 0 ? n : 0);
}

static WCHAR *NTAPI nt_RtlIpv4AddressToStringW(const u8 *addr, WCHAR *s)
{
	char tmp[16];
	int n;

	if (!addr || !s)
		return s;
	snprintf(tmp, sizeof(tmp), "%u.%u.%u.%u", addr[0], addr[1], addr[2], addr[3]);
	n = gb_ascii_to_utf16(tmp, s, 16);
	return s + (n > 0 ? n : 0);
}

static int gb_format_ipv6_ascii(const u8 *addr, char *out, size_t cap)
{
	u16 w[8];
	int i, best_base = -1, best_len = 0, cur_base = -1, cur_len = 0;
	int pos = 0;

	for (i = 0; i < 8; i++)
		w[i] = (u16)((u16)addr[i * 2] * 256U + (u16)addr[i * 2 + 1]);

	/* RFC 5952 IPv4-mapped (::ffff:a.b.c.d) & IPv4-compatible (::a.b.c.d) */
	if (w[0] == 0 && w[1] == 0 && w[2] == 0 && w[3] == 0 && w[4] == 0 && w[5] == 0xFFFFU)
		return snprintf(out, cap, "::ffff:%u.%u.%u.%u",
				addr[12], addr[13], addr[14], addr[15]);
	if (w[0] == 0 && w[1] == 0 && w[2] == 0 && w[3] == 0 && w[4] == 0 && w[5] == 0 &&
	    (w[6] != 0 || (w[7] != 0 && w[7] != 1)))
		return snprintf(out, cap, "::%u.%u.%u.%u",
				addr[12], addr[13], addr[14], addr[15]);

	/* Find longest contiguous run of >= 2 zero 16-bit groups (leftmost wins ties). */
	for (i = 0; i < 8; i++) {
		if (w[i] == 0) {
			if (cur_base < 0) {
				cur_base = i;
				cur_len = 1;
			} else {
				cur_len++;
			}
			if (cur_len >= 2 && cur_len > best_len) {
				best_base = cur_base;
				best_len = cur_len;
			}
		} else {
			cur_base = -1;
			cur_len = 0;
		}
	}

	for (i = 0; i < 8; ) {
		if (i == best_base) {
			pos += snprintf(out + pos, cap > (size_t)pos ? cap - (size_t)pos : 0, "::");
			i += best_len;
			continue;
		}
		if (i > 0 && !(best_base >= 0 && i == best_base + best_len))
			pos += snprintf(out + pos, cap > (size_t)pos ? cap - (size_t)pos : 0, ":");
		pos += snprintf(out + pos, cap > (size_t)pos ? cap - (size_t)pos : 0, "%x", w[i]);
		i++;
	}
	return pos;
}

static char *NTAPI nt_RtlIpv6AddressToStringA(const u8 *addr, char *s)
{
	int n;

	if (!addr || !s)
		return s;
	n = gb_format_ipv6_ascii(addr, s, 46);
	return s + (n > 0 ? n : 0);
}

static WCHAR *NTAPI nt_RtlIpv6AddressToStringW(const u8 *addr, WCHAR *s)
{
	char tmp[46];
	int n;

	if (!addr || !s)
		return s;
	gb_format_ipv6_ascii(addr, tmp, sizeof(tmp));
	n = gb_ascii_to_utf16(tmp, s, 46);
	return s + (n > 0 ? n : 0);
}

/* Who called the driver's function that asks this, and who called that one */
static noinline void NTAPI nt_RtlGetCallersAddress(PVOID *caller, PVOID *callers_caller)
{
	const u64 *frame = __builtin_frame_address(0); /* rbp of the driver, then where it goes on */
	PVOID found[2] = {};

	gb_seh_callers(frame[1], (u64)(uintptr_t)(frame + 2), frame[0], found, ARRAY_SIZE(found));
	*caller = found[0];
	*callers_caller = found[1];
}

static ULONG NTAPI nt_RtlCreateUnicodeStringFromAsciiz(PUNICODE_STRING dst, const char *src)
{
	size_t n;
	WCHAR *buf;

	if (!dst)
		return 0;
	if (!src) {
		dst->Length = 0;
		dst->MaximumLength = 0;
		dst->Buffer = NULL;
		return 1;
	}
	n = strlen(src);
	buf = gb_pool_alloc_common((n + 1) * sizeof(WCHAR), 0x73556C52U, true);
	if (!buf)
		return 0;
	gb_ascii_to_utf16(src, buf, n + 1);
	dst->Buffer = buf;
	dst->Length = (USHORT)(n * sizeof(WCHAR));
	dst->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
	return 1;
}

static NTSTATUS NTAPI nt_RtlInt64ToUnicodeString(ULONGLONG val, ULONG base, PUNICODE_STRING dst)
{
	char tmp[32];
	int n;

	if (!dst || !dst->Buffer)
		return STATUS_INVALID_PARAMETER;
	if (base == 16)
		snprintf(tmp, sizeof(tmp), "%llx", (unsigned long long)val);
	else
		snprintf(tmp, sizeof(tmp), "%llu", (unsigned long long)val);
	n = gb_ascii_to_utf16(tmp, dst->Buffer, dst->MaximumLength / sizeof(WCHAR));
	dst->Length = (USHORT)(n * sizeof(WCHAR));
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_RtlCharToInteger(const char *str, ULONG base, PULONG val)
{
	if (!str || !val)
		return STATUS_INVALID_PARAMETER;
	*val = nt_strtoul(str, NULL, (int)base);
	return STATUS_SUCCESS;
}

static SIZE_T NTAPI nt_RtlCompareMemoryUlong(const void *src, SIZE_T len, ULONG pat)
{
	const ULONG *p = (const ULONG *)src;
	SIZE_T n = len / sizeof(ULONG), i;

	if (!p)
		return 0;
	for (i = 0; i < n; i++) {
		if (p[i] != pat)
			break;
	}
	return i * sizeof(ULONG);
}

static void NTAPI nt_RtlFillMemoryUlong(void *dst, SIZE_T len, ULONG pat)
{
	ULONG *p = (ULONG *)dst;
	SIZE_T n = len / sizeof(ULONG), i;

	if (!p)
		return;
	for (i = 0; i < n; i++)
		p[i] = pat;
}

static ULONG NTAPI nt_RtlPrefixString(const ANSI_STRING *prefix, const ANSI_STRING *str,
					BOOLEAN case_insensitive)
{
	ANSI_STRING slice;

	if (!prefix || !str || prefix->Length > str->Length)
		return 0;
	slice.Length = prefix->Length;
	slice.MaximumLength = prefix->Length;
	slice.Buffer = str->Buffer;
	return nt_RtlEqualString(prefix, &slice, case_insensitive);
}

static NTSTATUS NTAPI nt_RtlAppendAsciizToString(ANSI_STRING *dst, const char *src)
{
	size_t slen;

	if (!dst)
		return STATUS_INVALID_PARAMETER;
	if (!src)
		return STATUS_SUCCESS;
	slen = strlen(src);
	if ((size_t)dst->Length + slen > (size_t)dst->MaximumLength)
		return STATUS_BUFFER_TOO_SMALL;
	memcpy(dst->Buffer + dst->Length, src, slen);
	dst->Length = (USHORT)(dst->Length + slen);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_RtlAppendStringToString(ANSI_STRING *dst, const ANSI_STRING *src)
{
	if (!dst || !src)
		return STATUS_INVALID_PARAMETER;
	if ((size_t)dst->Length + src->Length > (size_t)dst->MaximumLength)
		return STATUS_BUFFER_TOO_SMALL;
	memcpy(dst->Buffer + dst->Length, src->Buffer, src->Length);
	dst->Length = (USHORT)(dst->Length + src->Length);
	return STATUS_SUCCESS;
}

static LONG NTAPI nt_RtlCompareUnicodeStrings(const WCHAR *s1, SIZE_T len1,
					      const WCHAR *s2, SIZE_T len2,
					      BOOLEAN case_insensitive)
{
	SIZE_T i, n = min_t(SIZE_T, len1, len2);

	for (i = 0; i < n; i++) {
		WCHAR c1 = case_insensitive ? gb_upcase_wchar(s1[i]) : s1[i];
		WCHAR c2 = case_insensitive ? gb_upcase_wchar(s2[i]) : s2[i];

		if (c1 != c2)
			return (LONG)c1 - (LONG)c2;
	}
	if (len1 == len2)
		return 0;
	return (len1 < len2) ? -1 : 1;
}

static const struct nt_export_entry exports[] = {
	{ "DbgPrint", (void *)nt_DbgPrint },
	{ "DbgPrintEx", (void *)nt_DbgPrintEx },
	{ "_vsnprintf", (void *)nt_vsnprintf },
	{ "vsnprintf", (void *)nt_vsnprintf },
	{ "_snprintf", (void *)nt_snprintf },
	{ "sprintf", (void *)nt_sprintf },
	{ "RtlInitAnsiString", (void *)nt_RtlInitAnsiString },
	{ "RtlInitString", (void *)nt_RtlInitAnsiString },
	{ "RtlInitUnicodeString", (void *)nt_RtlInitUnicodeString },
	{ "RtlCompareUnicodeString", (void *)nt_RtlCompareUnicodeString },
	{ "RtlEqualUnicodeString", (void *)nt_RtlEqualUnicodeString },
	{ "RtlCopyUnicodeString", (void *)nt_RtlCopyUnicodeString },
	{ "RtlFreeUnicodeString", (void *)nt_RtlFreeUnicodeString },
	{ "RtlFreeAnsiString", (void *)nt_RtlFreeAnsiString },
	{ "RtlUpcaseUnicodeChar", (void *)nt_RtlUpcaseUnicodeChar },
	{ "RtlCopyMemory", (void *)gb_driver_memcpy },
	{ "RtlCopyMemoryNonTemporal", (void *)gb_driver_memcpy },
	{ "RtlMoveMemory", (void *)gb_driver_memmove },
	{ "RtlZeroMemory", (void *)gb_driver_zero_memory },
	{ "RtlFillMemory", (void *)gb_driver_fill_memory },
	{ "RtlCompareMemory", (void *)nt_RtlCompareMemory },
	{ "strncmp", (void *)nt_strncmp },
	{ "strcmp", (void *)nt_strcmp },
	{ "_stricmp", (void *)nt_stricmp },
	{ "_strnicmp", (void *)nt_strnicmp },
	{ "strlen", (void *)nt_strlen },
	{ "strnlen", (void *)nt_strnlen },
	{ "strcpy", (void *)nt_strcpy },
	{ "strncpy", (void *)nt_strncpy },
	{ "strstr", (void *)nt_strstr },
	{ "strchr", (void *)nt_strchr },
	{ "wcslen", (void *)nt_wcslen },
	{ "wcscmp", (void *)nt_wcscmp },
	{ "_wcsicmp", (void *)nt_wcsicmp },
	{ "memcpy", (void *)gb_driver_memcpy },
	{ "memmove", (void *)gb_driver_memmove },
	{ "memset", (void *)gb_driver_memset },
	{ "memcmp", (void *)gb_driver_memcmp },
	{ "_purecall", (void *)nt_purecall },
	{ "_vsnwprintf", (void *)nt_vsnwprintf },
	{ "_snwprintf", (void *)nt_snwprintf },
	{ "swprintf", (void *)nt_swprintf },
	{ "_wcsnicmp", (void *)nt_wcsnicmp },
	{ "wcsncmp", (void *)nt_wcsncmp },
	{ "wcschr", (void *)nt_wcschr },
	{ "wcsrchr", (void *)nt_wcsrchr },
	{ "wcsstr", (void *)nt_wcsstr },
	{ "wcscpy", (void *)nt_wcscpy },
	{ "wcsncpy", (void *)nt_wcsncpy },
	{ "wcsnlen", (void *)nt_wcsnlen },
	{ "wcscat", (void *)nt_wcscat },
	{ "wcsncat", (void *)nt_wcsncat },
	{ "wcscpy_s", (void *)nt_wcscpy_s },
	{ "wcsncpy_s", (void *)nt_wcsncpy_s },
	{ "wcscat_s", (void *)nt_wcscat_s },
	{ "wcsncat_s", (void *)nt_wcsncat_s },
	{ "wcscspn", (void *)nt_wcscspn },
	{ "wcsspn", (void *)nt_wcsspn },
	{ "wcspbrk", (void *)nt_wcspbrk },
	{ "_wcslwr", (void *)nt_wcslwr },
	{ "_wcsupr", (void *)nt_wcsupr },
	{ "towlower", (void *)nt_towlower },
	{ "towupper", (void *)nt_towupper },
	{ "iswalpha", (void *)nt_iswalpha },
	{ "iswdigit", (void *)nt_iswdigit },
	{ "iswalnum", (void *)nt_iswalnum },
	{ "iswspace", (void *)nt_iswspace },
	{ "iswxdigit", (void *)nt_iswxdigit },
	{ "iswupper", (void *)nt_iswupper },
	{ "iswlower", (void *)nt_iswlower },
	{ "strrchr", (void *)nt_strrchr },
	{ "strcat", (void *)nt_strcat },
	{ "strncat", (void *)nt_strncat },
	{ "strcpy_s", (void *)nt_strcpy_s },
	{ "strncpy_s", (void *)nt_strncpy_s },
	{ "strcat_s", (void *)nt_strcat_s },
	{ "strncat_s", (void *)nt_strncat_s },
	{ "strcspn", (void *)nt_strcspn },
	{ "strspn", (void *)nt_strspn },
	{ "strpbrk", (void *)nt_strpbrk },
	{ "_strlwr", (void *)nt_strlwr },
	{ "_strupr", (void *)nt_strupr },
	{ "tolower", (void *)nt_tolower },
	{ "toupper", (void *)nt_toupper },
	{ "isalpha", (void *)nt_isalpha },
	{ "isdigit", (void *)nt_isdigit },
	{ "isalnum", (void *)nt_isalnum },
	{ "isspace", (void *)nt_isspace },
	{ "isxdigit", (void *)nt_isxdigit },
	{ "isupper", (void *)nt_isupper },
	{ "islower", (void *)nt_islower },
	{ "isprint", (void *)nt_isprint },
	{ "memchr", (void *)nt_memchr },
	{ "memcpy_s", (void *)nt_memcpy_s },
	{ "memmove_s", (void *)nt_memmove_s },
	{ "strtol", (void *)nt_strtol },
	{ "strtoul", (void *)nt_strtoul },
	{ "_strtoi64", (void *)nt_strtoi64 },
	{ "_strtoui64", (void *)nt_strtoui64 },
	{ "atoi", (void *)nt_atoi },
	{ "atol", (void *)nt_atoi },
	{ "wcstol", (void *)nt_wcstol },
	{ "wcstoul", (void *)nt_wcstoul },
	{ "_wtoi", (void *)nt_wtoi },
	{ "_wtol", (void *)nt_wtoi },
	{ "snprintf", (void *)nt_snprintf },
	{ "vsprintf", (void *)nt_vsprintf },
	{ "vswprintf", (void *)nt_vswprintf },
	{ "_vsnprintf_s", (void *)nt_vsnprintf_s },
	{ "_vsnwprintf_s", (void *)nt_vsnwprintf_s },
	{ "_snprintf_s", (void *)nt_snprintf_s },
	{ "_snwprintf_s", (void *)nt_snwprintf_s },
	{ "sprintf_s", (void *)nt_sprintf_s },
	{ "vsprintf_s", (void *)nt_vsprintf_s },
	{ "vswprintf_s", (void *)nt_vswprintf_s },
	{ "swprintf_s", (void *)nt_swprintf_s },
	{ "swscanf_s", (void *)nt_swscanf_s },
	{ "bsearch", (void *)nt_bsearch },
	{ "bsearch_s", (void *)nt_bsearch_s },
	{ "qsort", (void *)nt_qsort },
	{ "qsort_s", (void *)nt_qsort_s },
	{ "RtlPrefixUnicodeString", (void *)nt_RtlPrefixUnicodeString },
	{ "RtlSuffixUnicodeString", (void *)nt_RtlSuffixUnicodeString },
	{ "RtlUnicodeStringToInt64", (void *)nt_RtlUnicodeStringToInt64 },
	{ "RtlAppendUnicodeStringToString", (void *)nt_RtlAppendUnicodeStringToString },
	{ "RtlAppendUnicodeToString", (void *)nt_RtlAppendUnicodeToString },
	{ "RtlUnicodeStringToInteger", (void *)nt_RtlUnicodeStringToInteger },
	{ "RtlIntegerToUnicodeString", (void *)nt_RtlIntegerToUnicodeString },
	{ "RtlStringFromGUID", (void *)nt_RtlStringFromGUID },
	{ "RtlGUIDFromString", (void *)nt_RtlGUIDFromString },
	{ "RtlCopyBitMapEx", (void *)nt_RtlCopyBitMapEx },
	{ "RtlCreateUnicodeString", (void *)nt_RtlCreateUnicodeString },
	{ "RtlDuplicateUnicodeString", (void *)nt_RtlDuplicateUnicodeString },
	{ "RtlUpcaseUnicodeString", (void *)nt_RtlUpcaseUnicodeString },
	{ "RtlDowncaseUnicodeString", (void *)nt_RtlDowncaseUnicodeString },
	{ "RtlEqualString", (void *)nt_RtlEqualString },
	{ "RtlCompareString", (void *)nt_RtlCompareString },
	{ "RtlCopyString", (void *)nt_RtlCopyString },
	{ "RtlHashUnicodeString", (void *)nt_RtlHashUnicodeString },
	{ "vDbgPrintEx", (void *)nt_vDbgPrintEx },
	{ "vDbgPrintExWithPrefix", (void *)nt_vDbgPrintExWithPrefix },
	{ "DbgBreakPoint", (void *)nt_DbgBreakPoint },
	{ "RtlInitUnicodeStringEx", (void *)nt_RtlInitUnicodeStringEx },
	{ "RtlIpv4AddressToStringA", (void *)nt_RtlIpv4AddressToStringA },
	{ "RtlIpv4AddressToStringW", (void *)nt_RtlIpv4AddressToStringW },
	{ "RtlGetCallersAddress", (void *)nt_RtlGetCallersAddress },
	{ "RtlCreateUnicodeStringFromAsciiz", (void *)nt_RtlCreateUnicodeStringFromAsciiz },
	{ "RtlInt64ToUnicodeString", (void *)nt_RtlInt64ToUnicodeString },
	{ "RtlCharToInteger", (void *)nt_RtlCharToInteger },
	{ "RtlCompareMemoryUlong", (void *)nt_RtlCompareMemoryUlong },
	{ "RtlFillMemoryUlong", (void *)nt_RtlFillMemoryUlong },
	{ "RtlPrefixString", (void *)nt_RtlPrefixString },
	{ "RtlAppendAsciizToString", (void *)nt_RtlAppendAsciizToString },
	{ "RtlAppendStringToString", (void *)nt_RtlAppendStringToString },
	{ "RtlFreeOemString", (void *)nt_RtlFreeAnsiString },
	{ "RtlCompareUnicodeStrings", (void *)nt_RtlCompareUnicodeStrings },
	{ "RtlIpv6AddressToStringA", (void *)nt_RtlIpv6AddressToStringA },
	{ "RtlIpv6AddressToStringW", (void *)nt_RtlIpv6AddressToStringW },
};

const struct gb_export_table gb_rtl_text_export_table = GB_EXPORT_TABLE(exports);
