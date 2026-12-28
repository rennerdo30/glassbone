// SPDX-License-Identifier: GPL-2.0-only
/*
 * Reserved ports: a socket takes some ports for itself and gets a number (a token) for them. Only sockets that show this
 * token can be bound to them; for all others they are not there. http.sys does this with the ports of its web servers.
 *
 * Programs of Linux know nothing of this. If one of them has a port already it cannot be reserved, but nothing keeps them
 * away afterwards.
 */
#include <linux/in.h>
#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/net.h>
#include <linux/random.h>
#include <linux/slab.h>
#include <net/ipv6.h>
#include <net/sock.h>

#include "nt_abi.h"
#include "nt_afd.h"

#define PORTS_END   65536U
/* Where a port is looked for when the caller takes any: above those that Linux gives to sockets without one */
#define FIRST_FREE  61000U
#define PORT_IN_USE ((NTSTATUS)0xC0000043L) /* STATUS_SHARING_VIOLATION */
#define NONE_LEFT   ((NTSTATUS)0xC0000209L) /* STATUS_TOO_MANY_ADDRESSES */

struct reservation {
	struct list_head node;
	const void *owner;
	int type; /* SOCK_STREAM or SOCK_DGRAM: each has its own ports */
	u32 token;
	u32 first, count;
};

static DEFINE_MUTEX(ports_lock);
static LIST_HEAD(reservations);

/* ports_lock held */
static struct reservation *find_token(int type, u64 token)
{
	struct reservation *r;

	list_for_each_entry(r, &reservations, node)
		if (r->type == type && r->token == token)
			return r;
	return NULL;
}

/* ports_lock held */
static struct reservation *find_overlap(int type, u32 first, u32 count)
{
	struct reservation *r;

	list_for_each_entry(r, &reservations, node)
		if (r->type == type && first < r->first + r->count && r->first < first + count)
			return r;
	return NULL;
}

/* Is there no socket of Linux at a port? Old connections do not count. */
static bool is_free(int type, u32 port)
{
	const int protocol = type == SOCK_STREAM ? IPPROTO_TCP : IPPROTO_UDP;
	struct sockaddr_in6 six = { .sin6_family = AF_INET6, .sin6_port = htons(port) };
	struct sockaddr_in four = { .sin_family = AF_INET, .sin_port = htons(port) };
	struct socket *sock;
	bool good;

	if (!sock_create_kern(&init_net, AF_INET6, type, protocol, &sock)) {
		sock->sk->sk_ipv6only = false; /* both families at once */
		if (type == SOCK_STREAM)
			sock_set_reuseaddr(sock->sk);
		good = !kernel_bind(sock, (void *)&six, sizeof(six));
	} else {
		if (sock_create_kern(&init_net, AF_INET, type, protocol, &sock))
			return false;
		if (type == SOCK_STREAM)
			sock_set_reuseaddr(sock->sk);
		good = !kernel_bind(sock, (void *)&four, sizeof(four));
	}
	sock_release(sock);
	return good;
}

/* ports_lock held */
static bool are_free(int type, u32 first, u32 count)
{
	u32 i;

	if (find_overlap(type, first, count))
		return false;
	for (i = 0; i < count; i++)
		if (!is_free(type, first + i))
			return false;
	return true;
}

/* ports_lock held. The first of @count ports in a row that nobody has, or 0 */
static u32 look_for_ports(int type, u32 count)
{
	const u32 room = PORTS_END - FIRST_FREE, start = get_random_u32_below(room);
	u32 i, first;

	for (i = 0; i < room; i++) {
		first = FIRST_FREE + (start + i) % room;
		if (first + count <= PORTS_END && are_free(type, first, count))
			return first;
	}
	return 0;
}

/* @first: the first port, 0 for any */
NTSTATUS gb_ports_reserve(const void *owner, int type, u16 first, u16 count, struct gb_ports *out)
{
	struct reservation *r;
	NTSTATUS st = STATUS_SUCCESS;

	if (!count || first + count > PORTS_END || (type != SOCK_STREAM && type != SOCK_DGRAM))
		return STATUS_INVALID_PARAMETER;
	r = kzalloc(sizeof(*r), GFP_KERNEL);
	if (!r)
		return STATUS_INSUFFICIENT_RESOURCES;
	mutex_lock(&ports_lock);
	r->first = first ?: look_for_ports(type, count);
	if (!r->first)
		st = NONE_LEFT;
	else if (first && !are_free(type, first, count))
		st = PORT_IN_USE;
	if (NT_SUCCESS(st)) {
		do {
			r->token = get_random_u32();
		} while (!r->token || find_token(type, r->token));
		r->owner = owner;
		r->type = type;
		r->count = count;
		list_add(&r->node, &reservations);
		*out = (struct gb_ports){ .first = htons(r->first), .count = count, .token = r->token };
	}
	mutex_unlock(&ports_lock);
	if (!NT_SUCCESS(st))
		kfree(r);
	return st;
}

NTSTATUS gb_ports_release(int type, u64 token)
{
	struct reservation *r;

	mutex_lock(&ports_lock);
	r = find_token(type, token);
	if (r)
		list_del(&r->node);
	mutex_unlock(&ports_lock);
	kfree(r);
	return r ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}

/* The socket that reserved them is closed. */
void gb_ports_forget(const void *owner)
{
	struct reservation *r, *next;

	mutex_lock(&ports_lock);
	list_for_each_entry_safe(r, next, &reservations, node)
		if (r->owner == owner) {
			list_del(&r->node);
			kfree(r);
		}
	mutex_unlock(&ports_lock);
}

bool gb_ports_find(int type, u64 token, u16 *first, u16 *count)
{
	const struct reservation *r;

	mutex_lock(&ports_lock);
	r = find_token(type, token);
	if (r) {
		*first = r->first;
		*count = r->count;
	}
	mutex_unlock(&ports_lock);
	return r;
}

/* May a socket that shows @token (0: none) be bound to a port? */
bool gb_ports_allow(int type, u64 token, u16 port)
{
	const struct reservation *r;
	bool allowed;

	mutex_lock(&ports_lock);
	r = find_overlap(type, port, 1);
	allowed = !r || r->token == token;
	mutex_unlock(&ports_lock);
	return allowed;
}
