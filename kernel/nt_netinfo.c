// SPDX-License-Identifier: GPL-2.0-only
/*
 * What Linux knows about the network, for \Device\Nsi. It comes over the same netlink messages that "ip"
 * uses: they do not change from one kernel to the next, unlike the structures behind them.
 */
#include <linux/if_arp.h>
#include <linux/if_link.h>
#include <linux/netlink.h>
#include <linux/nsproxy.h>
#include <linux/rtnetlink.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/socket.h>
#include <linux/workqueue.h>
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

static int ask(struct socket *socket, struct gb_net_info *info, u16 type, void *reply, entry_fn read)
{
	struct {
		struct nlmsghdr header;
		struct rtgenmsg about;
	} question = {
		.header = { .nlmsg_len = NLMSG_LENGTH(sizeof(struct rtgenmsg)), .nlmsg_type = type,
			    .nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP },
		.about = { .rtgen_family = AF_UNSPEC },
	};
	struct kvec part = { .iov_base = &question, .iov_len = sizeof(question) };
	struct msghdr message = {};
	const struct nlmsghdr *entry;
	int got = kernel_sendmsg(socket, &message, &part, 1, sizeof(question)), error;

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
				return -EIO;
			error = read(info, entry);
			if (error)
				return error;
		}
		got = 0;
	}
	return got;
}

void gb_net_free(struct gb_net_info *info)
{
	kfree(info->cards);
	kfree(info->addresses);
	kfree(info->routes);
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
	error = sock_create_kern(current->nsproxy ? current->nsproxy->net_ns : &init_net, AF_NETLINK, SOCK_RAW,
				 NETLINK_ROUTE, &socket);
	if (error)
		goto out;
	socket->sk->sk_rcvtimeo = WAIT_JIFFIES;
	error = ask(socket, info, RTM_GETLINK, reply, read_card);
	if (!error && (lists & GB_NET_ADDRESSES))
		error = ask(socket, info, RTM_GETADDR, reply, read_address);
	if (!error && (lists & GB_NET_ROUTES))
		error = ask(socket, info, RTM_GETROUTE, reply, read_route);
	sock_release(socket);
	if (error)
		gb_net_free(info);
out:
	kvfree(reply);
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
