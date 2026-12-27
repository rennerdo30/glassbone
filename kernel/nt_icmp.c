// SPDX-License-Identifier: GPL-2.0-only
/*
 * Echo requests: IcmpSendEcho and Icmp6SendEcho2, and so ping and tracert.
 *
 * To iphlpapi an echo request is an entry of a table of \Device\Nsi. It adds one, which begins the request. The
 * kernel puts the data that came back into the program's buffer and reports the entry as changed, with all the
 * rest: the time, the sender, or the error of a router. The service "nsi" passes that on to the program. All
 * layouts and statuses are measured on Windows 11.
 *
 * Every program may do this on Windows. So the sockets are the kernel's own, whatever Linux allows its users.
 *
 * Not done: options of IPv4 packets, as "ping -r" uses them.
 */
#include <linux/icmp.h>
#include <linux/icmpv6.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/errqueue.h>
#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/net.h>
#include <linux/nsproxy.h>
#include <linux/random.h>
#include <linux/sched/mm.h>
#include <linux/skbuff.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/uaccess.h>
#include <linux/workqueue.h>
#include <net/checksum.h>
#include <net/ip.h>
#include <net/ipv6.h>
#include <net/net_namespace.h>
#include <net/raw.h>
#include <net/rawv6.h>
#include <net/sock.h>
#include "nt_exports.h"
#include "nt_icmp.h"
#include "nt_nsi.h"
#include "nt_ps.h"

#define STATUS_TIMED_OUT              ((NTSTATUS)0x00000102L) /* STATUS_TIMEOUT */
#define STATUS_WRONG_ADDRESS          ((NTSTATUS)0xC0000207L) /* STATUS_INVALID_ADDRESS_COMPONENT */
#define STATUS_PACKET_TOO_LARGE       ((NTSTATUS)0xC0000206L) /* STATUS_INVALID_BUFFER_SIZE */
#define STATUS_NO_NETWORK             ((NTSTATUS)0xC000023CL) /* STATUS_NETWORK_UNREACHABLE */
#define STATUS_NO_HOST                ((NTSTATUS)0xC000023DL) /* STATUS_HOST_UNREACHABLE */

#define MOST_DATA 65535U

/* What a program asks for; the same in 32-bit programs */
struct question {
	u32 size, room;
	u64 data, reply;
	u32 header; /* the data goes behind that many bytes of the reply */
	u32 timeout;
	u64 options;
	u32 options_size;
	u32 source_scope, scope;
	u8 ttl, reverse, rest[2];
	union {
		struct {
			u32 whole; /* not in fragments */
			__be32 source, target;
			u32 rest;
		} v4;
		struct {
			struct in6_addr source, target;
		} v6;
	};
};
#define QUESTION4_SIZE 72U
#define QUESTION6_SIZE 88U
static_assert(offsetof(struct question, v4.target) == 0x40 && sizeof(struct question) == QUESTION6_SIZE);
static_assert(offsetof(struct question, ttl) == 0x34 && offsetof(struct question, v6.target) == 0x48);

/* What the program hears */
struct answer {
	u32 status;
	u32 is_error, type, code; /* the message of a router or of the target */
	u32 size;
	u8 ttl, tos, rest[2];
	u32 milliseconds;
	union {
		struct {
			__be32 address;
			u32 rest;
		} v4;
		struct {
			struct in6_addr address;
			u32 scope;
		} v6;
	};
};
#define ANSWER4_SIZE 36U
#define ANSWER6_SIZE 48U
static_assert(offsetof(struct answer, v4.address) == 0x1c && sizeof(struct answer) == ANSWER6_SIZE);

struct echo {
	struct list_head node;
	struct work_struct work;
	struct net *net;
	struct socket *socket;
	struct mm_struct *mm;
	bool v6, cancelled;
	__be16 id, sequence;
	u8 key[GB_ECHO_KEY_SIZE];
	u64 reply;
	u32 room, header;
	int error; /* of sending */
	unsigned long end;
	ktime_t sent;
};

static DEFINE_SPINLOCK(echo_lock);
static LIST_HEAD(echoes);
static bool closing;
static struct workqueue_struct *echo_queue;

static void echo_free(struct echo *e)
{
	if (e->socket)
		sock_release(e->socket);
	if (e->net)
		put_net(e->net);
	if (e->mm)
		mmdrop(e->mm);
	kfree(e);
}

static NTSTATUS status_of(int error)
{
	switch (error) {
	case -ETIMEDOUT:
		return STATUS_TIMED_OUT;
	case -EMSGSIZE:
		return STATUS_PACKET_TOO_LARGE;
	case -ENETUNREACH:
	case -ENETDOWN:
		return STATUS_NO_NETWORK;
	case -EHOSTUNREACH:
		return STATUS_NO_HOST;
	case -ENOMEM:
	case -ENOBUFS:
		return STATUS_INSUFFICIENT_RESOURCES;
	default:
		return STATUS_UNSUCCESSFUL;
	}
}

/* Both versions begin with a type, a code, a checksum and the two numbers. */
static bool is_ours(const struct echo *e, const struct sk_buff *skb, int at)
{
	struct icmphdr copy;
	const struct icmphdr *h = skb_header_pointer(skb, at, sizeof(copy), &copy);

	return h && h->un.echo.id == e->id && h->un.echo.sequence == e->sequence;
}

static void set_sender(const struct echo *e, const struct sk_buff *skb, struct answer *a)
{
	if (e->v6) {
		a->ttl = ipv6_hdr(skb)->hop_limit;
		a->v6.address = ipv6_hdr(skb)->saddr;
		if (ipv6_addr_type(&a->v6.address) & IPV6_ADDR_LINKLOCAL)
			a->v6.scope = skb->skb_iif;
	} else {
		a->ttl = ip_hdr(skb)->ttl;
		a->tos = ip_hdr(skb)->tos;
		a->v4.address = ip_hdr(skb)->saddr;
	}
	a->milliseconds = (u32)ktime_ms_delta(ktime_get(), e->sent);
}

/* An answer to this request, from a packet of the socket. Its data goes into the program. */
static bool read_answer(const struct echo *e, const struct sk_buff *skb, struct answer *a)
{
	const int at = skb_transport_offset(skb), data = at + sizeof(struct icmphdr);
	u8 *copy;

	if (!is_ours(e, skb, at) || skb->len < data)
		return false;
	a->size = skb->len - data;
	set_sender(e, skb, a);
	if (e->room < e->header || e->room - e->header < a->size) {
		memset(a, 0, sizeof(*a));
		a->status = (u32)STATUS_BUFFER_TOO_SMALL;
		return true;
	}
	copy = kvmalloc(max(a->size, 1U), GFP_KERNEL);
	if (!copy || skb_copy_bits(skb, data, copy, a->size) ||
	    !gb_ps_write_memory(e->mm, e->reply + e->header, copy, a->size)) {
		memset(a, 0, sizeof(*a));
		a->status = (u32)(copy ? STATUS_ACCESS_VIOLATION : STATUS_INSUFFICIENT_RESOURCES);
	}
	kvfree(copy);
	return true;
}

/* An error that a router or the target has sent about this request */
static bool read_error(const struct echo *e, struct answer *a)
{
	const u8 from_network = e->v6 ? SO_EE_ORIGIN_ICMP6 : SO_EE_ORIGIN_ICMP;
	struct sk_buff *skb;
	bool found = false;

	while (!found && (skb = sock_dequeue_err_skb(e->socket->sk))) {
		const struct sock_extended_err *x = &SKB_EXT_ERR(skb)->ee;

		if (x->ee_origin == SO_EE_ORIGIN_LOCAL) {
			a->status = (u32)status_of(-(int)x->ee_errno);
			found = true;
		} else if (x->ee_origin == from_network && is_ours(e, skb, 0)) {
			a->status = (u32)STATUS_UNSUCCESSFUL;
			a->is_error = 1;
			a->type = x->ee_type;
			a->code = x->ee_code;
			set_sender(e, skb, a);
			found = true;
		}
		kfree_skb(skb);
	}
	return found;
}

/* False when nobody waits for the answer any more */
static bool wait_for_answer(const struct echo *e, struct answer *a)
{
	struct sock *sk = e->socket->sk;
	struct sk_buff *skb;
	int error = 0;
	bool found;

	while (!READ_ONCE(e->cancelled)) {
		const long left = (long)(e->end - jiffies);

		if (left <= 0) {
			a->status = (u32)STATUS_TIMED_OUT;
			return true;
		}
		sk->sk_rcvtimeo = left;
		skb = skb_recv_datagram(sk, 0, &error);
		if (!skb) {
			if (read_error(e, a))
				return true;
			continue;
		}
		found = read_answer(e, skb, a);
		consume_skb(skb);
		if (found)
			return true;
	}
	return false;
}

static void echo_work(struct work_struct *work)
{
	struct echo *e = container_of(work, struct echo, work);
	struct answer a = { };
	bool wanted = true;

	if (e->error)
		a.status = (u32)status_of(e->error);
	else
		wanted = wait_for_answer(e, &a);
	spin_lock(&echo_lock);
	list_del(&e->node);
	wanted &= !e->cancelled;
	spin_unlock(&echo_lock);
	if (wanted)
		gb_nsi_tell_echo(e->v6, e->key, &a, e->v6 ? ANSWER6_SIZE : ANSWER4_SIZE);
	echo_free(e);
}

static int open_socket(struct echo *e, const struct question *q)
{
	struct sock *sk;
	int error;

	e->net = get_net(current->nsproxy ? current->nsproxy->net_ns : &init_net);
	error = sock_create_kern(e->net, e->v6 ? AF_INET6 : AF_INET, SOCK_RAW, e->v6 ? IPPROTO_ICMPV6 : IPPROTO_ICMP,
				 &e->socket);
	if (error)
		return error;
	sk = e->socket->sk;
	if (e->v6) {
		struct sockaddr_in6 from = { .sin6_family = AF_INET6, .sin6_addr = q->v6.source,
					     .sin6_scope_id = q->source_scope };

		/* A bit for each type that the socket does not want */
		memset(&raw6_sk(sk)->filter, 0xff, sizeof(raw6_sk(sk)->filter));
		raw6_sk(sk)->filter.data[ICMPV6_ECHO_REPLY / 32] &= ~(1U << ICMPV6_ECHO_REPLY % 32);
		ip6_sock_set_recverr(sk);
		inet6_sk(sk)->hop_limit = q->ttl;
		return ipv6_addr_any(&from.sin6_addr) ? 0 : kernel_bind(e->socket, (void *)&from, sizeof(from));
	} else {
		struct sockaddr_in from = { .sin_family = AF_INET, .sin_addr.s_addr = q->v4.source };

		raw_sk(sk)->filter.data = ~(1U << ICMP_ECHOREPLY);
		ip_sock_set_recverr(sk);
		ip_sock_set_mtu_discover(sk, q->v4.whole ? IP_PMTUDISC_DO : IP_PMTUDISC_DONT);
		inet_sk(sk)->uc_ttl = q->ttl;
		return !from.sin_addr.s_addr ? 0 : kernel_bind(e->socket, (void *)&from, sizeof(from));
	}
}

/* @packet has room for the header in front of the data. */
static int send_request(struct echo *e, const struct question *q, u8 *packet)
{
	const u32 size = sizeof(struct icmphdr) + q->size;
	struct sockaddr_in6 to6 = { .sin6_family = AF_INET6, .sin6_scope_id = q->scope };
	struct sockaddr_in to4 = { .sin_family = AF_INET };
	struct icmphdr *h = (void *)packet;
	struct kvec part = { .iov_base = packet, .iov_len = size };
	struct msghdr message = { .msg_flags = MSG_NOSIGNAL };
	int sent;

	memset(h, 0, sizeof(*h));
	h->type = e->v6 ? ICMPV6_ECHO_REQUEST : ICMP_ECHO;
	h->un.echo.id = e->id;
	h->un.echo.sequence = e->sequence;
	if (e->v6) { /* Linux puts in the checksum. */
		to6.sin6_addr = q->v6.target;
		message.msg_name = &to6;
		message.msg_namelen = sizeof(to6);
	} else {
		h->checksum = ip_compute_csum(packet, size);
		to4.sin_addr.s_addr = q->v4.target;
		message.msg_name = &to4;
		message.msg_namelen = sizeof(to4);
	}
	e->sent = ktime_get();
	sent = kernel_sendmsg(e->socket, &message, &part, 1, size);
	return sent < 0 ? sent : 0;
}

NTSTATUS gb_echo_start(bool v6, u64 key, u32 key_size, u64 data, u32 size)
{
	struct question q = { };
	struct echo *e = NULL;
	u8 *packet = NULL;
	u32 numbers;
	NTSTATUS st;
	int error;

	if (key_size != GB_ECHO_KEY_SIZE || size != (v6 ? QUESTION6_SIZE : QUESTION4_SIZE))
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(&q, u64_to_user_ptr(data), size))
		return STATUS_ACCESS_VIOLATION;
	if (q.size > MOST_DATA || (!v6 && q.options_size))
		return STATUS_INVALID_PARAMETER;
	if (v6 ? ipv6_addr_any(&q.v6.target) : !q.v4.target)
		return STATUS_WRONG_ADDRESS;
	e = kzalloc(sizeof(*e), GFP_KERNEL);
	packet = kvmalloc(sizeof(struct icmphdr) + q.size, GFP_KERNEL);
	st = STATUS_INSUFFICIENT_RESOURCES;
	if (!e || !packet)
		goto fail;
	st = STATUS_ACCESS_VIOLATION;
	if (copy_from_user(e->key, u64_to_user_ptr(key), sizeof(e->key)) ||
	    copy_from_user(packet + sizeof(struct icmphdr), u64_to_user_ptr(q.data), q.size))
		goto fail;
	e->v6 = v6;
	e->reply = q.reply;
	e->room = q.room;
	e->header = q.header;
	mmgrab(current->mm);
	e->mm = current->mm;
	numbers = get_random_u32();
	e->id = cpu_to_be16((u16)numbers);
	e->sequence = cpu_to_be16((u16)(numbers >> 16));
	error = open_socket(e, &q);
	if (error) {
		st = error == -EADDRNOTAVAIL ? STATUS_WRONG_ADDRESS : status_of(error);
		goto fail;
	}
	e->error = send_request(e, &q, packet);
	e->end = jiffies + msecs_to_jiffies(min_t(u32, q.timeout, INT_MAX));
	INIT_WORK(&e->work, echo_work);

	spin_lock(&echo_lock);
	st = closing ? STATUS_CANCELLED : STATUS_SUCCESS;
	if (!closing) {
		list_add_tail(&e->node, &echoes);
		queue_work(echo_queue, &e->work);
	}
	spin_unlock(&echo_lock);
	if (NT_SUCCESS(st))
		e = NULL;
fail:
	kvfree(packet);
	if (e)
		echo_free(e);
	return st;
}

/* echo_lock held. Its work ends as soon as it runs. */
static void echo_stop(struct echo *e)
{
	struct sock *sk = e->socket->sk;

	WRITE_ONCE(e->cancelled, true);
	WRITE_ONCE(sk->sk_shutdown, SHUTDOWN_MASK);
	sk->sk_state_change(sk);
}

NTSTATUS gb_echo_cancel(u64 key, u32 key_size)
{
	u8 wanted[GB_ECHO_KEY_SIZE];
	bool found = false;
	struct echo *e;

	if (key_size != sizeof(wanted))
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(wanted, u64_to_user_ptr(key), sizeof(wanted)))
		return STATUS_ACCESS_VIOLATION;
	spin_lock(&echo_lock);
	list_for_each_entry(e, &echoes, node)
		if (e->mm == current->mm && !memcmp(e->key, wanted, sizeof(wanted))) {
			echo_stop(e);
			found = true;
		}
	spin_unlock(&echo_lock);
	return found ? STATUS_SUCCESS : STATUS_NOT_FOUND;
}

int gb_echo_init(void)
{
	echo_queue = alloc_workqueue("glassbone_echo", WQ_UNBOUND, 0);
	return echo_queue ? 0 : -ENOMEM;
}

void gb_echo_exit(void)
{
	struct echo *e;

	if (!echo_queue)
		return;
	spin_lock(&echo_lock);
	closing = true;
	list_for_each_entry(e, &echoes, node)
		echo_stop(e);
	spin_unlock(&echo_lock);
	destroy_workqueue(echo_queue);
	echo_queue = NULL;
}
