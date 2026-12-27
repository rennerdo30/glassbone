// SPDX-License-Identifier: GPL-2.0-only
/*
 * What Linux knows about the network, for \Device\Nsi. It comes over the same netlink messages that "ip"
 * uses: they do not change from one kernel to the next, unlike the structures behind them.
 */
#include <linux/if_arp.h>
#include <linux/if_link.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <linux/netlink.h>
#include <linux/nsproxy.h>
#include <linux/rtnetlink.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/socket.h>
#include <linux/workqueue.h>
#include <net/ipv6.h>
#include <net/netlink.h>
#include <net/sock.h>
#include "nt_netinfo.h"

#define REPLY_SIZE     32768
#define MOST_ENTRIES   4096U
#define FIRST_ROOM     16U
#define WAIT_JIFFIES   HZ /* the answers of the kernel do not take long */

typedef int (*entry_fn)(struct gb_net_info *info, const struct nlmsghdr *message);

/* Room for one more entry in a list */
static void *one_more(void **list, u32 count, size_t size)
{
	void *larger;

	if (count >= MOST_ENTRIES)
		return NULL;
	if (!*list || (count >= FIRST_ROOM && is_power_of_2(count))) {
		larger = krealloc_array(*list, count ? 2 * count : FIRST_ROOM, size, GFP_KERNEL);
		if (!larger)
			return NULL;
		*list = larger;
	}
	return memset((u8 *)*list + count * size, 0, size);
}

static int find_card(const struct gb_net_info *info, u32 index, u32 *card)
{
	for (*card = 0; *card < info->card_count; ++*card)
		if (info->cards[*card].index == index)
			return 0;
	return -ENOENT;
}

static int read_card(struct gb_net_info *info, const struct nlmsghdr *message)
{
	const struct ifinfomsg *link = nlmsg_data(message);
	struct gb_net_card *card;
	struct rtnl_link_stats64 stats;
	const struct nlattr *a;
	int left;

	if (message->nlmsg_type != RTM_NEWLINK || nlmsg_len(message) < (int)sizeof(*link))
		return 0;
	card = one_more((void **)&info->cards, info->card_count, sizeof(*card));
	if (!card)
		return -ENOMEM;
	info->card_count++;
	card->index = (u32)link->ifi_index;
	card->loopback = link->ifi_flags & IFF_LOOPBACK;
	card->ethernet = link->ifi_type == ARPHRD_ETHER;
	card->enabled = link->ifi_flags & IFF_UP;
	card->connected = link->ifi_flags & IFF_LOWER_UP;
	nlmsg_for_each_attr(a, message, sizeof(*link), left) {
		switch (nla_type(a)) {
		case IFLA_IFNAME:
			nla_strscpy(card->name, a, sizeof(card->name));
			break;
		case IFLA_MTU:
			card->mtu = nla_get_u32(a);
			break;
		case IFLA_ADDRESS:
			if (card->loopback)
				break;
			card->mac_length = min_t(int, nla_len(a), GB_NET_MAC_MAX);
			memcpy(card->mac, nla_data(a), card->mac_length);
			break;
		case IFLA_STATS64:
			memset(&stats, 0, sizeof(stats));
			memcpy(&stats, nla_data(a), min_t(size_t, nla_len(a), sizeof(stats)));
			card->in_octets = stats.rx_bytes;
			card->in_packets = stats.rx_packets;
			card->in_multicast = stats.multicast;
			card->in_errors = stats.rx_errors;
			card->in_discards = stats.rx_dropped;
			card->in_unknown = stats.rx_nohandler;
			card->out_octets = stats.tx_bytes;
			card->out_packets = stats.tx_packets;
			card->out_errors = stats.tx_errors;
			card->out_discards = stats.tx_dropped;
			break;
		}
	}
	return 0;
}

static int read_address(struct gb_net_info *info, const struct nlmsghdr *message)
{
	const struct ifaddrmsg *set = nlmsg_data(message);
	const struct nlattr *a, *own = NULL, *peer = NULL;
	const u32 bytes = set->ifa_family == AF_INET6 ? 16 : 4;
	struct gb_net_address *address;
	u32 card, flags = set->ifa_flags;
	struct ifa_cacheinfo life = { .ifa_prefered = GB_NET_FOREVER, .ifa_valid = GB_NET_FOREVER };
	int left;

	if (message->nlmsg_type != RTM_NEWADDR || nlmsg_len(message) < (int)sizeof(*set) ||
	    (set->ifa_family != AF_INET && set->ifa_family != AF_INET6) || find_card(info, set->ifa_index, &card))
		return 0;
	nlmsg_for_each_attr(a, message, sizeof(*set), left) {
		if (nla_type(a) == IFA_LOCAL)
			own = a;
		else if (nla_type(a) == IFA_ADDRESS)
			peer = a;
		else if (nla_type(a) == IFA_FLAGS)
			flags = nla_get_u32(a);
		else if (nla_type(a) == IFA_CACHEINFO && nla_len(a) >= (int)sizeof(life))
			memcpy(&life, nla_data(a), sizeof(life));
	}
	/* the other end of a line has the name IFA_ADDRESS when there is one */
	own = own ? own : peer;
	if (!own || nla_len(own) < (int)bytes)
		return 0;
	address = one_more((void **)&info->addresses, info->address_count, sizeof(*address));
	if (!address)
		return -ENOMEM;
	info->address_count++;
	address->card = card;
	address->v6 = set->ifa_family == AF_INET6;
	address->link_local = set->ifa_scope == RT_SCOPE_LINK;
	address->automatic = !(flags & IFA_F_PERMANENT);
	address->tentative = flags & IFA_F_TENTATIVE;
	address->prefix = set->ifa_prefixlen;
	memcpy(address->address, nla_data(own), bytes);
	address->valid = life.ifa_valid;
	address->preferred = life.ifa_prefered;
	address->age = (u32)(jiffies_delta_to_clock_t(jiffies - INITIAL_JIFFIES) - life.cstamp);
	return 0;
}

static int read_route(struct gb_net_info *info, const struct nlmsghdr *message)
{
	const struct rtmsg *entry = nlmsg_data(message);
	const u32 bytes = entry->rtm_family == AF_INET6 ? 16 : 4;
	const struct nlattr *a, *destination = NULL, *gateway = NULL;
	struct gb_net_route *route;
	u32 card, index = 0, metric = 0;
	int left;

	if (message->nlmsg_type != RTM_NEWROUTE || nlmsg_len(message) < (int)sizeof(*entry) ||
	    (entry->rtm_family != AF_INET && entry->rtm_family != AF_INET6) || (entry->rtm_flags & RTM_F_CLONED) ||
	    (entry->rtm_type != RTN_UNICAST && entry->rtm_type != RTN_LOCAL && entry->rtm_type != RTN_BROADCAST &&
	     entry->rtm_type != RTN_MULTICAST))
		return 0;
	nlmsg_for_each_attr(a, message, sizeof(*entry), left) {
		if (nla_type(a) == RTA_DST)
			destination = a;
		else if (nla_type(a) == RTA_GATEWAY)
			gateway = a;
		else if (nla_type(a) == RTA_OIF)
			index = nla_get_u32(a);
		else if (nla_type(a) == RTA_PRIORITY)
			metric = nla_get_u32(a);
	}
	if (find_card(info, index, &card))
		return 0;
	route = one_more((void **)&info->routes, info->route_count, sizeof(*route));
	if (!route)
		return -ENOMEM;
	info->route_count++;
	route->card = card;
	route->v6 = entry->rtm_family == AF_INET6;
	route->local = entry->rtm_type == RTN_LOCAL;
	route->on_link = !gateway && (entry->rtm_protocol == RTPROT_KERNEL || entry->rtm_type != RTN_UNICAST);
	route->automatic = entry->rtm_protocol == RTPROT_DHCP || entry->rtm_protocol == RTPROT_RA;
	route->prefix = entry->rtm_dst_len;
	route->metric = metric;
	if (destination && nla_len(destination) >= (int)bytes)
		memcpy(route->destination, nla_data(destination), bytes);
	if (gateway && nla_len(gateway) >= (int)bytes)
		memcpy(route->gateway, nla_data(gateway), bytes);
	return 0;
}

/* A question for a list has many answers and an end, any other one has one answer. */
static int ask(struct socket *socket, struct gb_net_info *info, struct nlmsghdr *question, void *reply, entry_fn read)
{
	const bool list = question->nlmsg_flags & NLM_F_DUMP;
	struct kvec part = { .iov_base = question, .iov_len = question->nlmsg_len };
	struct msghdr message = {};
	const struct nlmsghdr *entry;
	int got = kernel_sendmsg(socket, &message, &part, 1, question->nlmsg_len), error;

	while (got >= 0) {
		memset(&message, 0, sizeof(message));
		part.iov_base = reply;
		part.iov_len = REPLY_SIZE;
		got = kernel_recvmsg(socket, &message, &part, 1, REPLY_SIZE, 0);
		if (got <= 0)
			return got ? got : -EPIPE;
		for (entry = reply; nlmsg_ok(entry, got); entry = nlmsg_next(entry, &got)) {
			if (entry->nlmsg_type == NLMSG_DONE)
				return 0;
			if (entry->nlmsg_type == NLMSG_ERROR)
				return list ? -EIO : -ENETUNREACH;
			error = read(info, entry);
			if (error || !list)
				return error;
		}
		got = 0;
	}
	return got;
}

static int ask_list(struct socket *socket, struct gb_net_info *info, u16 type, void *reply, entry_fn read)
{
	struct {
		struct nlmsghdr header;
		struct rtgenmsg about;
	} question = {
		.header = { .nlmsg_len = NLMSG_LENGTH(sizeof(struct rtgenmsg)), .nlmsg_type = type,
			    .nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP },
		.about = { .rtgen_family = AF_UNSPEC },
	};

	return ask(socket, info, &question.header, reply, read);
}

/* What Linux does with a packet for @target: with RTM_F_FIB_MATCH the entry of its table, else the outcome */
static int ask_way(struct socket *socket, struct gb_net_info *info, const struct gb_net_target *target, u32 flags,
		   void *reply, entry_fn read)
{
	const int bytes = target->v6 ? 16 : 4;
	struct {
		struct nlmsghdr header;
		struct rtmsg about;
		u8 attributes[NLA_HDRLEN + GB_NET_ADDRESS_MAX + NLA_HDRLEN + sizeof(u32)] __aligned(NLA_ALIGNTO);
	} question = {
		.header = { .nlmsg_type = RTM_GETROUTE, .nlmsg_flags = NLM_F_REQUEST },
		.about = { .rtm_family = target->v6 ? AF_INET6 : AF_INET, .rtm_dst_len = bytes * BITS_PER_BYTE,
			   .rtm_flags = flags },
	};
	struct nlattr *a = (struct nlattr *)question.attributes;

	a->nla_type = RTA_DST;
	a->nla_len = nla_attr_size(bytes);
	memcpy(nla_data(a), target->to, bytes);
	a = (struct nlattr *)((u8 *)a + nla_total_size(bytes));
	if (target->card) {
		a->nla_type = RTA_OIF;
		a->nla_len = nla_attr_size(sizeof(u32));
		*(u32 *)nla_data(a) = target->card;
		a = (struct nlattr *)((u8 *)a + nla_total_size(sizeof(u32)));
	}
	question.header.nlmsg_len = (u32)((u8 *)a - (u8 *)&question);
	return ask(socket, info, &question.header, reply, read);
}

static struct socket *open_route_socket(void)
{
	struct socket *socket;
	const int error = sock_create_kern(current->nsproxy ? current->nsproxy->net_ns : &init_net, AF_NETLINK, SOCK_RAW,
					   NETLINK_ROUTE, &socket);

	if (error)
		return ERR_PTR(error);
	socket->sk->sk_rcvtimeo = WAIT_JIFFIES;
	return socket;
}

void gb_net_free(struct gb_net_info *info)
{
	kfree(info->cards);
	kfree(info->addresses);
	kfree(info->routes);
	kvfree(info->sockets);
	memset(info, 0, sizeof(*info));
}

int gb_net_read(struct gb_net_info *info, u32 lists)
{
	struct socket *socket;
	void *reply;
	int error;

	memset(info, 0, sizeof(*info));
	reply = kvmalloc(REPLY_SIZE, GFP_KERNEL);
	if (!reply)
		return -ENOMEM;
	socket = open_route_socket();
	error = PTR_ERR_OR_ZERO(socket);
	if (error)
		goto out;
	error = ask_list(socket, info, RTM_GETLINK, reply, read_card);
	if (!error && (lists & GB_NET_ADDRESSES))
		error = ask_list(socket, info, RTM_GETADDR, reply, read_address);
	if (!error && (lists & GB_NET_ROUTES))
		error = ask_list(socket, info, RTM_GETROUTE, reply, read_route);
	sock_release(socket);
	if (error)
		gb_net_free(info);
out:
	kvfree(reply);
	return error;
}

/* ---- The way to an address ---- */

static const u8 no_address[GB_NET_ADDRESS_MAX];

/* Which address and which card Linux chooses for a packet */
static int read_outcome(struct gb_net_info *info, const struct nlmsghdr *message)
{
	struct gb_net_way *way = container_of(info, struct gb_net_way, network);
	const struct rtmsg *entry = nlmsg_data(message);
	const struct nlattr *a;
	int left;

	if (message->nlmsg_type != RTM_NEWROUTE || nlmsg_len(message) < (int)sizeof(*entry))
		return -ENETUNREACH;
	nlmsg_for_each_attr(a, message, sizeof(*entry), left) {
		if (nla_type(a) == RTA_PREFSRC)
			memcpy(way->source, nla_data(a), min_t(size_t, nla_len(a), sizeof(way->source)));
		else if (nla_type(a) == RTA_OIF && find_card(info, nla_get_u32(a), &way->card))
			return -ENETUNREACH;
	}
	return 0;
}

static bool is_loopback(const struct gb_net_target *target, const u8 *address)
{
	return target->v6 ? ipv6_addr_loopback((const struct in6_addr *)address) : address[0] == IN_LOOPBACKNET;
}

/* An address of this machine leads over its own card only. */
static int demand_source(const struct gb_net_info *info, struct gb_net_target *target)
{
	const size_t bytes = target->v6 ? 16 : 4;
	const struct gb_net_card *card;
	u32 i;

	for (i = 0; i < info->address_count; i++)
		if (info->addresses[i].v6 == target->v6 && !memcmp(info->addresses[i].address, target->from, bytes))
			break;
	if (i == info->address_count)
		return -EADDRNOTAVAIL;
	card = &info->cards[info->addresses[i].card];
	if (is_loopback(target, target->to) && !card->loopback)
		return -EINVAL;
	if (target->card && target->card != card->index)
		return -ENETUNREACH;
	target->card = card->index;
	return 0;
}

static int find_way(struct socket *socket, void *reply, struct gb_net_way *way, struct gb_net_target *target)
{
	static const u8 far_v4[] = { 1 }, far_v6[] = { 0x20 }; /* 1.0.0.0 and 2000:: */
	const bool chosen = memcmp(target->from, no_address, sizeof(no_address));
	struct gb_net_info *info = &way->network;
	struct gb_net_route *route;
	bool multicast, broadcast;
	u32 card;
	int error;

	error = ask_list(socket, info, RTM_GETLINK, reply, read_card);
	if (!error && target->card && find_card(info, target->card, &card))
		error = -ENODEV;
	if (!error && chosen)
		error = ask_list(socket, info, RTM_GETADDR, reply, read_address);
	if (!error && chosen)
		error = demand_source(info, target);
	if (error)
		return error;

	/* For Linux "no address" is this machine, for Windows it is the way to all others. */
	if (!memcmp(target->to, no_address, sizeof(no_address)))
		memcpy(target->to, target->v6 ? far_v6 : far_v4, 1);
	multicast = target->v6 ? target->to[0] == 0xff : ipv4_is_multicast(*(__be32 *)target->to);
	broadcast = !target->v6 && ipv4_is_lbcast(*(__be32 *)target->to);
	if (!multicast && !broadcast) {
		error = ask_way(socket, info, target, RTM_F_FIB_MATCH, reply, read_route);
		if (error || !info->route_count)
			return error ? error : -ENETUNREACH;
		route = &info->routes[0];
		if (!route->local)
			target->card = info->cards[route->card].index;
	}
	error = ask_way(socket, info, target, 0, reply, read_outcome);
	if (error)
		return error;
	if (chosen)
		memcpy(way->source, target->from, sizeof(way->source));
	if (info->route_count) {
		way->card = info->routes[0].card; /* Linux sends local packets over the loopback card */
	} else if (broadcast) {
		route = one_more((void **)&info->routes, 0, sizeof(*route));
		if (!route)
			return -ENOMEM;
		info->route_count = 1;
		route->card = way->card;
		route->on_link = true;
		route->prefix = sizeof(__be32) * BITS_PER_BYTE;
		memcpy(route->destination, target->to, sizeof(__be32));
	}
	return 0;
}

int gb_net_find_way(struct gb_net_way *way, const struct gb_net_target *wanted)
{
	struct gb_net_target target = *wanted;
	struct socket *socket;
	void *reply;
	int error;

	memset(way, 0, sizeof(*way));
	reply = kvmalloc(REPLY_SIZE, GFP_KERNEL);
	if (!reply)
		return -ENOMEM;
	socket = open_route_socket();
	error = PTR_ERR_OR_ZERO(socket);
	if (!error) {
		error = find_way(socket, reply, way, &target);
		sock_release(socket);
	}
	kvfree(reply);
	if (error)
		gb_net_free(&way->network);
	return error;
}

/* ---- Changes ---- */

#define NEWS_OF(group) BIT(RTNLGRP_##group - 1)

static struct socket *news;
static void (*news_ready_before)(struct sock *socket);
static void (*news_callback)(u32 lists);

static u32 lists_of_message(u16 type)
{
	switch (type) {
	case RTM_NEWLINK:
	case RTM_DELLINK:
		return GB_NET_CARDS;
	case RTM_NEWADDR:
	case RTM_DELADDR:
		return GB_NET_ADDRESSES;
	case RTM_NEWROUTE:
	case RTM_DELROUTE:
		return GB_NET_ROUTES;
	default:
		return 0;
	}
}

static void news_work_fn(struct work_struct *work)
{
	void *reply = kvmalloc(REPLY_SIZE, GFP_KERNEL);
	const struct nlmsghdr *entry;
	u32 lists = 0;
	int got = 1;

	while (reply && got > 0) {
		struct kvec part = { .iov_base = reply, .iov_len = REPLY_SIZE };
		struct msghdr message = {};

		got = kernel_recvmsg(news, &message, &part, 1, REPLY_SIZE, MSG_DONTWAIT);
		if (got == -ENOBUFS) { /* some were lost */
			lists = GB_NET_ALL;
			got = 1;
			continue;
		}
		if (got <= 0)
			break;
		for (entry = reply; nlmsg_ok(entry, got); entry = nlmsg_next(entry, &got))
			lists |= lists_of_message(entry->nlmsg_type);
		got = 1;
	}
	kvfree(reply);
	if (!reply)
		lists = GB_NET_ALL;
	if (lists)
		news_callback(lists);
}
static DECLARE_WORK(news_work, news_work_fn);

static void news_ready(struct sock *socket)
{
	schedule_work(&news_work);
}

int gb_net_listen(void (*changed)(u32 lists))
{
	struct sockaddr_nl groups = {
		.nl_family = AF_NETLINK,
		.nl_groups = NEWS_OF(LINK) | NEWS_OF(IPV4_IFADDR) | NEWS_OF(IPV6_IFADDR) | NEWS_OF(IPV4_ROUTE) |
			     NEWS_OF(IPV6_ROUTE),
	};
	struct socket *socket;
	int error = sock_create_kern(current->nsproxy ? current->nsproxy->net_ns : &init_net, AF_NETLINK, SOCK_RAW,
				     NETLINK_ROUTE, &socket);

	if (error)
		return error;
	news = socket;
	news_callback = changed;
	write_lock_bh(&socket->sk->sk_callback_lock);
	news_ready_before = socket->sk->sk_data_ready;
	socket->sk->sk_data_ready = news_ready;
	write_unlock_bh(&socket->sk->sk_callback_lock);
	error = kernel_bind(socket, (void *)&groups, sizeof(groups));
	if (error)
		gb_net_stop_listening();
	return error;
}

void gb_net_stop_listening(void)
{
	if (!news)
		return;
	write_lock_bh(&news->sk->sk_callback_lock);
	news->sk->sk_data_ready = news_ready_before;
	write_unlock_bh(&news->sk->sk_callback_lock);
	cancel_work_sync(&news_work);
	sock_release(news);
	news = NULL;
}
