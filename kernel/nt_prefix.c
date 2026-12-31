// SPDX-License-Identifier: GPL-2.0-only
/*
 * Tables of name prefixes (RtlXxxUnicodePrefix): which entry is the longest one that a path begins with, component by
 * component. MUP finds the redirector of \\server\share\folder this way.
 *
 * The memory is the driver's, and so are the locks. Only the sizes of the two structures are fixed; what is in them is ours.
 * It is a plain list with the longest names first.
 */
#include "nt_exports_internal.h"

#define TABLE_SIGN 0x0800U
#define ENTRY_SIGN 0x0801U

/* UNICODE_PREFIX_TABLE and UNICODE_PREFIX_TABLE_ENTRY have these sizes. */
struct prefix_table {
	u16 sign, names;
	u32 unused;
	struct prefix_entry *first;
	struct prefix_entry *last_given;
};

struct prefix_entry {
	u16 sign, chars;
	u32 unused;
	struct prefix_entry *next;
	PVOID unused_links[4];
	const UNICODE_STRING *prefix;
};

_Static_assert(sizeof(struct prefix_table) == 24, "UNICODE_PREFIX_TABLE size");
_Static_assert(sizeof(struct prefix_entry) == 56, "UNICODE_PREFIX_TABLE_ENTRY size");

static void NTAPI nt_RtlInitializeUnicodePrefix(struct prefix_table *t)
{
	memset(t, 0, sizeof(*t));
	t->sign = TABLE_SIGN;
}

static bool same_text(const WCHAR *a, const WCHAR *b, unsigned int chars, unsigned int exact)
{
	unsigned int i;

	for (i = 0; i < chars; i++)
		if (a[i] != b[i] && (i < exact || gb_upcase_wchar(a[i]) != gb_upcase_wchar(b[i])))
			return false;
	return true;
}

/* The same name in another case is another entry: a search may ask for the exact one. */
static BOOLEAN NTAPI nt_RtlInsertUnicodePrefix(struct prefix_table *t, const UNICODE_STRING *prefix, struct prefix_entry *e)
{
	const u16 chars = prefix->Length / sizeof(WCHAR);
	struct prefix_entry **at = &t->first;

	for (; *at && (*at)->chars >= chars; at = &(*at)->next)
		if ((*at)->chars == chars && same_text((*at)->prefix->Buffer, prefix->Buffer, chars, chars))
			return 0;
	memset(e, 0, sizeof(*e));
	e->sign = ENTRY_SIGN;
	e->chars = chars;
	e->prefix = prefix;
	e->next = *at;
	*at = e;
	t->names++;
	return 1;
}

static void NTAPI nt_RtlRemoveUnicodePrefix(struct prefix_table *t, struct prefix_entry *e)
{
	struct prefix_entry **at = &t->first;

	while (*at && *at != e)
		at = &(*at)->next;
	if (!*at)
		return;
	if (t->last_given == e) /* the next one is the one after it */
		t->last_given = NULL;
	*at = e->next;
	t->names--;
}

static struct prefix_entry *NTAPI nt_RtlFindUnicodePrefix(struct prefix_table *t, const UNICODE_STRING *name, ULONG exact)
{
	const unsigned int chars = name->Length / sizeof(WCHAR);
	struct prefix_entry *e;

	for (e = t->first; e; e = e->next) {
		const WCHAR *p = e->prefix->Buffer;

		if (e->chars > chars || !same_text(p, name->Buffer, e->chars, exact))
			continue;
		/* \ab is no prefix of \abc; the root is one of everything. */
		if (e->chars == chars || (e->chars && p[e->chars - 1] == '\\') || name->Buffer[e->chars] == '\\')
			return e;
	}
	return NULL;
}

static struct prefix_entry *NTAPI nt_RtlNextUnicodePrefix(struct prefix_table *t, BOOLEAN restart)
{
	t->last_given = restart || !t->last_given ? t->first : t->last_given->next;
	return t->last_given;
}

static const struct nt_export_entry exports[] = {
	{ "RtlFindUnicodePrefix", (void *)nt_RtlFindUnicodePrefix },
	{ "RtlInitializeUnicodePrefix", (void *)nt_RtlInitializeUnicodePrefix },
	{ "RtlInsertUnicodePrefix", (void *)nt_RtlInsertUnicodePrefix },
	{ "RtlNextUnicodePrefix", (void *)nt_RtlNextUnicodePrefix },
	{ "RtlRemoveUnicodePrefix", (void *)nt_RtlRemoveUnicodePrefix },
};

const struct gb_export_table gb_prefix_export_table = GB_EXPORT_TABLE(exports);
