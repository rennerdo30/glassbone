// SPDX-License-Identifier: GPL-2.0-only
/*
 * Names of computers for Windows' drivers (WskGetAddressInfo and WskGetNameInfo). An address as text needs nobody. For a name the
 * kernel asks a program of Linux, as its own network file systems do (dns_resolver, "key.dns_resolver" of the package keyutils), so
 * drivers know the names that Linux programs know.
 *
 * Not done: from an address to a name, and names of services.
 */
#include <linux/time64.h>
#include <linux/dns_resolver.h>
#include <linux/in6.h>
#include <linux/inet.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/nls.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <net/net_namespace.h>

#include "nt_abi.h"
#include "nt_address_text.h"
#include "nt_afd.h"
#include "nt_exports.h"
#include "nt_wsk.h"

#define FLAG_PASSIVE      0x01U /* for a server: every address of this computer */
#define FLAG_WANT_NAME    0x02U
#define FLAG_ONLY_TEXT    0x04U
#define NAME_REQUIRED     0x04U /* of WskGetNameInfo */
#define TAG_ADDRESSES     0x616B7357U /* Wska */
#define MOST_ADDRESSES    16
#define TEXT_MOST         64
#define LITERAL_END       ".ipv6-literal.net" /* an IPv6 address in the name of a share: "-" for ":" and "s" for "%" */

/* ADDRINFOEXW */
struct address_info {
	s32 flags, family, type, protocol;
	u64 length;
	WCHAR *name;
	struct sockaddr *address;
	void *blob;
	u64 blob_length;
	GUID *provider;
	struct address_info *next;
};
/* One piece of memory for a whole answer */
struct answer {
	struct address_info info[MOST_ADDRESSES];
	struct sockaddr_in6 address[MOST_ADDRESSES];
	WCHAR name[GB_WSK_NAME_MOST];
};

static void put_address(struct answer *a, int *count, const struct gb_wsk_name *ask, bool v6, const void *address, u32 scope)
{
	struct address_info *info = &a->info[*count];
	struct sockaddr_in6 *to = &a->address[*count];

	if (*count == MOST_ADDRESSES || (ask->family && ask->family != (v6 ? WIN_AF_INET6 : AF_INET)))
		return;
	if (v6) {
		*to = (struct sockaddr_in6){ .sin6_family = WIN_AF_INET6, .sin6_port = ask->port, .sin6_scope_id = scope };
		memcpy(&to->sin6_addr, address, sizeof(to->sin6_addr));
	} else {
		struct sockaddr_in *to4 = (struct sockaddr_in *)to;

		*to4 = (struct sockaddr_in){ .sin_family = AF_INET, .sin_port = ask->port };
		memcpy(&to4->sin_addr, address, sizeof(to4->sin_addr));
	}
	*info = (struct address_info){ .family = to->sin6_family, .type = ask->type, .protocol = ask->protocol,
		.length = v6 ? sizeof(struct sockaddr_in6) : sizeof(struct sockaddr_in), .address = (struct sockaddr *)to };
	if (*count)
		a->info[*count - 1].next = info;
	else if (ask->flags & FLAG_WANT_NAME)
		info->name = a->name;
	++*count;
}

/* An address as text */
static bool put_text(struct answer *a, int *count, const struct gb_wsk_name *ask)
{
	const size_t length = ask->length, end = sizeof(LITERAL_END) - 1;
	WCHAR text[TEXT_MOST];
	const WCHAR *stop;
	u8 address[16];
	ULONG scope = 0;
	u16 port = 0;
	size_t i;

	if (NT_SUCCESS(gb_text_to_v4(ask->name, false, &stop, address)) && !*stop) {
		put_address(a, count, ask, false, address, 0);
		return true;
	}
	if (length >= TEXT_MOST + end)
		return false;
	for (i = 0; i < end && length > end && (ask->name[length - end + i] | 0x20) == (LITERAL_END[i] | 0x20); i++)
		;
	if (i < end && length >= TEXT_MOST)
		return false;
	memcpy(text, ask->name, sizeof(text));
	if (i == end) {
		text[length - end] = 0;
		for (i = 0; text[i]; i++)
			text[i] = text[i] == '-' ? ':' : (text[i] | 0x20) == 's' ? '%' : text[i];
	}
	text[TEXT_MOST - 1] = 0;
	if (!NT_SUCCESS(gb_text_to_v6_port(text, address, &scope, &port)) || port)
		return false;
	put_address(a, count, ask, true, address, scope);
	return true;
}

/* @text: addresses with commas between them */
static void put_found(struct answer *a, int *count, const struct gb_wsk_name *ask, char *text)
{
	char *one;
	u8 address[16];

	while ((one = strsep(&text, ","))) {
		if (in4_pton(one, -1, address, -1, NULL))
			put_address(a, count, ask, false, address, 0);
		else if (in6_pton(one, -1, address, -1, NULL))
			put_address(a, count, ask, true, address, 0);
	}
}

static NTSTATUS ask_linux(struct answer *a, int *count, const struct gb_wsk_name *ask)
{
#if IS_REACHABLE(CONFIG_DNS_RESOLVER)
	char name[3 * GB_WSK_NAME_MOST], *found = NULL;
	int length;

	length = utf16s_to_utf8s(ask->name, ask->length, UTF16_LITTLE_ENDIAN, name, sizeof(name) - 1);
	name[length] = 0;
	length = dns_query(&init_net, NULL, name, length, "list", &found, NULL, false);
	if (length > 0)
		put_found(a, count, ask, found);
	kfree(found);
	return length == -ENOMEM ? STATUS_INSUFFICIENT_RESOURCES : STATUS_SUCCESS;
#else
	pr_warn_once("glassbone[wsk]: this kernel cannot ask for the names of computers (CONFIG_DNS_RESOLVER)\n");
	return STATUS_NOT_SUPPORTED;
#endif
}

bool gb_wsk_name_is_text(const struct gb_wsk_name *ask)
{
	struct answer *a = kzalloc(sizeof(*a), GFP_ATOMIC);
	int count = 0;
	const bool text = !ask->name[0] || (ask->flags & FLAG_ONLY_TEXT) || (a && put_text(a, &count, ask));

	kfree(a);
	return text;
}

NTSTATUS gb_wsk_find_name(const struct gb_wsk_name *ask, PVOID *result)
{
	struct answer *a = gb_nt_pool_alloc(sizeof(*a), TAG_ADDRESSES, true);
	NTSTATUS st = STATUS_SUCCESS;
	int count = 0;

	*result = NULL;
	if (!a)
		return STATUS_INSUFFICIENT_RESOURCES;
	memcpy(a->name, ask->name, sizeof(a->name));
	if (!ask->name[0]) {
		const bool all = ask->flags & FLAG_PASSIVE;
		const __be32 v4 = htonl(all ? INADDR_ANY : INADDR_LOOPBACK);

		put_address(a, &count, ask, true, all ? &in6addr_any : &in6addr_loopback, 0);
		put_address(a, &count, ask, false, &v4, 0);
	} else if (!put_text(a, &count, ask) && !(ask->flags & FLAG_ONLY_TEXT)) {
		st = ask_linux(a, &count, ask);
	}
	if (NT_SUCCESS(st) && !count)
		st = STATUS_NOT_FOUND;
	if (NT_SUCCESS(st))
		*result = a;
	else
		gb_nt_pool_free(a);
	return st;
}

/* ---- From an address to text ---- */

static NTSTATUS put_string(PUNICODE_STRING to, const char *text)
{
	const u32 length = strlen(text);
	u32 i;

	if (!to || !to->Buffer)
		return STATUS_SUCCESS;
	if (to->MaximumLength < (length + 1) * sizeof(WCHAR))
		return STATUS_BUFFER_TOO_SMALL;
	for (i = 0; i <= length; i++)
		to->Buffer[i] = (u8)text[i];
	to->Length = length * sizeof(WCHAR);
	return STATUS_SUCCESS;
}

NTSTATUS gb_wsk_address_text(const void *address, u32 length, PUNICODE_STRING node, PUNICODE_STRING service, u32 flags)
{
	const struct sockaddr_in6 *v6 = address;
	const struct sockaddr_in *v4 = address;
	char text[TEXT_MOST], port[8];
	NTSTATUS st;

	if (length >= sizeof(*v6) && v6->sin6_family == WIN_AF_INET6)
		snprintf(text, sizeof(text), v6->sin6_scope_id ? "%pI6c%%%u" : "%pI6c", &v6->sin6_addr, v6->sin6_scope_id);
	else if (length >= sizeof(*v4) && v4->sin_family == AF_INET)
		snprintf(text, sizeof(text), "%pI4", &v4->sin_addr);
	else
		return STATUS_INVALID_PARAMETER;
	if (flags & NAME_REQUIRED)
		return STATUS_NOT_FOUND;
	snprintf(port, sizeof(port), "%u", ntohs(v4->sin_port));
	st = put_string(node, text);
	return NT_SUCCESS(st) ? put_string(service, port) : st;
}
