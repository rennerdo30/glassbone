// SPDX-License-Identifier: GPL-2.0-only
/*
 * SIO_ADDRESS_LIST_SORT: which of the addresses of a name to try first. ws2_32 and winhttp ask for it after
 * they have resolved a name, and winhttp gives up when it gets an error.
 *
 * The order is that of RFC 6724 with the source addresses that Linux would take. Where Windows 11 differs, it
 * is done as measured there (samples/socket_services).
 */
#include <linux/in.h>
#include <linux/in6.h>
#include <linux/net.h>
#include <linux/slab.h>
#include <linux/sort.h>
#include <linux/uaccess.h>
#include <net/ipv6.h>
#include <net/net_namespace.h>

#include "nt_afd.h"
#include "nt_wow64.h"

#define WIN_AF_INET6    23U
#define SORT_MAX        1024U
#define SORT_ANY_PORT   9 /* asked for a way, nothing is sent */
#define SORT_SCOPE_LINK 2U
#define SORT_SCOPE_SITE 5U
#define SORT_SCOPE_ALL  14U
#define SORT_PREFIX_MAX 64 /* the rest of an address names a card */

/* SOCKET_ADDRESS */
struct sort_place {
	u64 address;
	u32 length, pad;
};
#define PLACE_FORM "pdx"

struct sort_entry {
	struct sort_place place;
	u32 position;
	bool usable, scope_fits, label_fits, v4;
	u8 precedence, scope, prefix;
};

/* The policy table of RFC 6724, which is also that of Windows. The first match counts. */
static const struct {
	struct in6_addr prefix;
	u8 bits, precedence, label;
} sort_policy[] = {
	{ IN6ADDR_LOOPBACK_INIT, 128, 50, 0 },
	{ { { { [10] = 0xff, [11] = 0xff } } }, 96, 35, 4 },
	{ { { { 0 } } }, 96, 1, 3 },
	{ { { { 0x20, 0x01 } } }, 32, 5, 5 },
	{ { { { 0x20, 0x02 } } }, 16, 30, 2 },
	{ { { { 0x3f, 0xfe } } }, 16, 1, 12 },
	{ { { { 0xfe, 0xc0 } } }, 10, 1, 11 },
	{ { { { 0xfc } } }, 7, 3, 13 },
	{ { { { 0 } } }, 0, 40, 1 },
};

static unsigned int sort_policy_of(const struct in6_addr *a)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(sort_policy) - 1; i++)
		if (ipv6_prefix_equal(a, &sort_policy[i].prefix, sort_policy[i].bits))
			break;
	return i;
}

static u8 sort_scope(const struct in6_addr *a)
{
	if (ipv6_addr_is_multicast(a))
		return a->s6_addr[1] & 15;
	if (ipv6_addr_loopback(a) || (ipv6_addr_type(a) & IPV6_ADDR_LINKLOCAL))
		return SORT_SCOPE_LINK;
	return ipv6_addr_type(a) & IPV6_ADDR_SITELOCAL ? SORT_SCOPE_SITE : SORT_SCOPE_ALL;
}

/* Replaces an address by the one of ours that leads to it. Linux knows after a connect. */
int gb_afd_source_address(struct sockaddr_storage *a, int length)
{
	struct socket *sock;
	int err;

	if (a->ss_family == AF_INET && !((struct sockaddr_in *)a)->sin_port)
		((struct sockaddr_in *)a)->sin_port = htons(SORT_ANY_PORT);
	else if (a->ss_family == AF_INET6 && !((struct sockaddr_in6 *)a)->sin6_port)
		((struct sockaddr_in6 *)a)->sin6_port = htons(SORT_ANY_PORT);
	err = sock_create(a->ss_family, SOCK_DGRAM, IPPROTO_UDP, &sock);
	if (err)
		return err;
	err = kernel_connect(sock, (void *)a, length, O_NONBLOCK);
	if (!err) {
		memset(a, 0, sizeof(*a));
		err = min(kernel_getsockname(sock, (struct sockaddr *)a), 0);
	}
	sock_release(sock);
	return err;
}

/* Whether the address counts at all. One of a link without the number of a card does not. */
static bool sort_describe(struct sort_entry *e, const struct sockaddr_in6 *to)
{
	const struct in6_addr *a = &to->sin6_addr;
	const unsigned int policy = sort_policy_of(a);
	struct sockaddr_storage from = {};
	__be32 v4 = a->s6_addr32[3];

	e->precedence = sort_policy[policy].precedence;
	e->v4 = ipv6_addr_v4mapped(a);
	if (e->v4) {
		*(struct sockaddr_in *)&from = (struct sockaddr_in){ .sin_family = AF_INET, .sin_addr.s_addr = v4 };
		e->usable = gb_afd_source_address(&from, sizeof(struct sockaddr_in)) != -ENETUNREACH;
		/* Windows puts those that are not for one machine anywhere behind the others. */
		e->scope_fits = !ipv4_is_loopback(v4) && !ipv4_is_linklocal_169(v4) && !ipv4_is_multicast(v4) &&
				!ipv4_is_lbcast(v4) && !ipv4_is_zeronet(v4);
		e->label_fits = true;
		return true;
	}
	if ((ipv6_addr_type(a) & IPV6_ADDR_LINKLOCAL) && !ipv6_addr_is_multicast(a) && !to->sin6_scope_id)
		return false;
	memcpy(&from, to, sizeof(*to));
	from.ss_family = AF_INET6;
	e->scope = sort_scope(a);
	e->usable = ipv6_addr_is_multicast(a) || (!ipv6_addr_any(a) && !gb_afd_source_address(&from, sizeof(*to)));
	if (e->usable && !ipv6_addr_is_multicast(a)) {
		const struct in6_addr *source = &((struct sockaddr_in6 *)&from)->sin6_addr;

		e->scope_fits = sort_scope(source) == e->scope;
		e->label_fits = sort_policy[sort_policy_of(source)].label == sort_policy[policy].label;
		e->prefix = min(ipv6_addr_diff(a, source), SORT_PREFIX_MAX);
	}
	return true;
}

static int sort_compare(const void *left, const void *right)
{
	const struct sort_entry *a = left, *b = right;

	if (a->usable != b->usable)
		return a->usable ? -1 : 1;
	if (a->usable) {
		if (a->scope_fits != b->scope_fits)
			return a->scope_fits ? -1 : 1;
		if (a->label_fits != b->label_fits)
			return a->label_fits ? -1 : 1;
		if (a->precedence != b->precedence)
			return a->precedence > b->precedence ? -1 : 1;
		if (!a->v4 && !b->v4 && a->scope != b->scope)
			return a->scope < b->scope ? -1 : 1;
		if (!a->v4 && !b->v4 && a->prefix != b->prefix)
			return a->prefix > b->prefix ? -1 : 1;
	}
	return a->position < b->position ? -1 : 1;
}

static NTSTATUS sort_put(const struct sort_entry *entries, u32 count, void __user *out, bool narrow, u64 *info)
{
	const u32 head = narrow ? sizeof(u32) : sizeof(u64), each = narrow ? gb_wow64_size(PLACE_FORM) : sizeof(struct sort_place);
	u32 i;

	if (put_user(count, (u32 __user *)out))
		return STATUS_ACCESS_VIOLATION;
	for (i = 0; i < count; i++) {
		void __user *to = out + head + i * each;

		if (narrow ? !NT_SUCCESS(gb_wow64_put(to, &entries[i].place, PLACE_FORM)) :
			     copy_to_user(to, &entries[i].place, sizeof(entries[i].place)))
			return STATUS_ACCESS_VIOLATION;
	}
	*info = head + count * each;
	return STATUS_SUCCESS;
}

/* SOCKET_ADDRESS_LIST, in and out. All addresses are IPv6 ones; those of IPv4 are mapped. */
NTSTATUS gb_afd_sort_addresses(const void __user *in, u64 len, void __user *out, u32 size, bool narrow, u64 *info)
{
	const u32 head = narrow ? sizeof(u32) : sizeof(u64), each = narrow ? gb_wow64_size(PLACE_FORM) : sizeof(struct sort_place);
	struct sort_entry *entries;
	struct sockaddr_in6 address;
	NTSTATUS st = STATUS_SUCCESS;
	u32 count, i, kept = 0;
	bool any = false;

	if (len < head)
		return STATUS_INVALID_PARAMETER;
	if (get_user(count, (const u32 __user *)in))
		return STATUS_ACCESS_VIOLATION;
	/* Windows does not compare the length with the count for a 32-bit program. */
	if (count > SORT_MAX || (!narrow && len < head + count * each) || size < head + count * each)
		return STATUS_INVALID_PARAMETER;
	entries = kcalloc(max(count, 1U), sizeof(*entries), GFP_KERNEL);
	if (!entries)
		return STATUS_INSUFFICIENT_RESOURCES;
	for (i = 0; i < count && NT_SUCCESS(st); i++) {
		struct sort_entry *e = &entries[kept];
		const void __user *from = in + head + i * each;

		memset(e, 0, sizeof(*e));
		e->position = i;
		if (narrow ? !NT_SUCCESS(gb_wow64_get(&e->place, from, PLACE_FORM)) : copy_from_user(&e->place, from, sizeof(e->place)))
			st = STATUS_ACCESS_VIOLATION;
		else if (e->place.length < sizeof(address))
			st = STATUS_INVALID_PARAMETER;
		else if (copy_from_user(&address, u64_to_user_ptr(e->place.address), sizeof(address)))
			st = STATUS_ACCESS_VIOLATION;
		else if (address.sin6_family != WIN_AF_INET6)
			st = STATUS_INVALID_PARAMETER;
		else if (sort_describe(e, &address)) {
			any |= e->usable;
			kept++;
		}
	}
	if (NT_SUCCESS(st)) {
		if (!any)
			kept = 0;
		sort(entries, kept, sizeof(*entries), sort_compare, NULL);
		st = sort_put(entries, kept, out, narrow, info);
	}
	kfree(entries);
	return st;
}
