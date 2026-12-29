// SPDX-License-Identifier: GPL-2.0-only
/*
 * \Device\Afd: the sockets of Winsock on top of those of Linux. The formats are those of the x64 interface that
 * mswsock.dll of Windows 11 uses, logged there (samples/socket_services). Public descriptions:
 * https://ntdoc.m417z.com/afd_open_packet and its neighbours.
 *
 * The File object owns a Linux socket, never a descriptor a program can see. A request is tried at once. What
 * would block stays in a queue of the socket and goes on in a worker when the socket wakes up, whether or not
 * the thread that asked is still there. Requests of one direction stay in order.
 *
 * Locks: afd_poll_lock before a socket's lock; a listening socket's before the one that gets the connection.
 * Requests end after the locks are dropped, because their end can drop the last reference to a socket.
 */
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <linux/ipv6.h>
#include <linux/kref.h>
#include <linux/mm.h>
#include <linux/net.h>
#include <linux/nsproxy.h>
#include <linux/pagemap.h>
#include <linux/poll.h>
#include <linux/skbuff.h>
#include <linux/slab.h>
#include <linux/sockios.h>
#include <linux/tcp.h>
#include <linux/uaccess.h>
#include <linux/udp.h>
#include <linux/uio.h>
#include <linux/workqueue.h>
#include <net/ip.h>
#include <net/ipv6.h>
#include <net/net_namespace.h>
#include <net/sock.h>
#include <net/tcp_states.h>

#include <asm/ioctls.h>

#include "driver_host.h"
#include "nt_afd.h"
#include "nt_exports.h"
#include "nt_iocp.h"
#include "nt_ke.h"
#include "nt_netinfo.h"
#include "nt_ob.h"
#include "nt_ps.h"
#include "nt_se.h"
#include "nt_wow64.h"

#define AFD_BIND                0x12003U
#define AFD_CONNECT             0x12007U
#define AFD_START_LISTEN        0x1200bU
#define AFD_WAIT_FOR_LISTEN     0x1200cU
#define AFD_ACCEPT              0x12010U
#define AFD_RECEIVE             0x12017U
#define AFD_RECEIVE_DATAGRAM    0x1201bU
#define AFD_SEND                0x1201fU
#define AFD_SEND_DATAGRAM       0x12023U
#define AFD_POLL                0x12024U
#define AFD_DISCONNECT          0x1202bU
#define AFD_ADDRESS             0x1202fU
#define AFD_RECEIVE_INFO        0x12033U
#define AFD_QUERY_HANDLES       0x12037U
#define AFD_SET_INFO            0x1203bU
#define AFD_PEER                0x1203fU
#define AFD_GET_CONTEXT         0x12043U
#define AFD_SET_CONTEXT         0x12047U
#define AFD_GET_INFO            0x1207bU
#define AFD_SUPER_ACCEPT        0x12083U
#define AFD_EVENT_SELECT        0x12087U
#define AFD_ENUM_NETWORK_EVENTS 0x1208bU
#define AFD_DEFER_ACCEPT        0x1208fU
#define AFD_NO_OPERATION        0x1209fU
#define AFD_VALIDATE_GROUP      0x120a3U
#define AFD_ROUTING_QUERY       0x120abU
#define AFD_ROUTING_CHANGE      0x120afU
#define AFD_ADDRESSES_QUERY     0x120b3U
#define AFD_ADDRESSES_CHANGE    0x120b7U
#define AFD_TRANSPORT           0x120bfU
#define AFD_SUPER_CONNECT       0x120c7U
#define AFD_SUPER_DISCONNECT    0x120cbU
#define AFD_RECEIVE_MESSAGE     0x120cfU
#define AFD_SEND_MESSAGE        0x120d3U

#define AFD_ENDPOINT_CONN_LESS  0x00000001U
#define AFD_NUM_POLL_EVENTS     13U

/* What polls and event selects tell */
#define AFD_READABLE       0x001U
#define AFD_URGENT         0x002U
#define AFD_WRITABLE       0x004U
#define AFD_EOF            0x008U
#define AFD_ABORT          0x010U
#define AFD_CLOSED         0x020U
#define AFD_CONNECTED      0x040U
#define AFD_ACCEPTABLE     0x080U
#define AFD_CONNECT_FAILED 0x100U

/* AfdFlags and TdiFlags of a transfer */
#define AFD_OVERLAPPED     0x0002U
#define TDI_NORMAL         0x0020U /* of a receive */
#define TDI_SEND_URGENT    0x0020U
#define TDI_URGENT         0x0040U
#define TDI_PEEK           0x0080U
#define TDI_WAIT_ALL       0x4000U

#define AFD_MAX_VEC        1024U
#define AFD_MAX_HANDLES    4096U
#define AFD_MAX_CONTEXT    65536U
#define AFD_BOUNCE         SZ_256K
#define AFD_CONNECT_TIME   (21 * HZ) /* three attempts, as Windows does it */
#define AFD_BACKLOG        200U
#define AFD_CONTROL_ROOM   512U /* what comes with a message besides its data */
#define AFD_HOPS           128  /* the first TTL on Windows; Linux has 64 */

#define AFD_STATUS(code)       ((NTSTATUS)(code##L))
#define AFD_NOT_READY          AFD_STATUS(0xC00000A3)
#define AFD_SHUT_DOWN          AFD_STATUS(0xC00000B0) /* STATUS_PIPE_DISCONNECTED */
#define AFD_TIMED_OUT          AFD_STATUS(0xC00000B5)
#define AFD_LOCAL_DISCONNECT   AFD_STATUS(0xC000013B)
#define AFD_NOT_CONNECTED      AFD_STATUS(0xC0000140) /* STATUS_INVALID_CONNECTION */
#define AFD_BAD_ADDRESS        AFD_STATUS(0xC0000141)
#define AFD_TOO_LONG           AFD_STATUS(0xC0000206) /* STATUS_INVALID_BUFFER_SIZE */
#define AFD_ADDRESS_IN_USE     AFD_STATUS(0xC000020A)
#define AFD_RESET              AFD_STATUS(0xC000020D)
#define AFD_REFUSED            AFD_STATUS(0xC0000236)
#define AFD_CONNECTION_ACTIVE  AFD_STATUS(0xC000023B)
#define AFD_NETWORK_UNREACHABLE AFD_STATUS(0xC000023C)
#define AFD_HOST_UNREACHABLE   AFD_STATUS(0xC000023D)
#define AFD_PORT_UNREACHABLE   AFD_STATUS(0xC000023F)
#define AFD_CUT_OFF            AFD_STATUS(0x80000005) /* STATUS_BUFFER_OVERFLOW */
#define AFD_NO_PROTOCOL        AFD_STATUS(0xC000000F) /* STATUS_NO_SUCH_FILE */
#define AFD_WRONG_STATE        AFD_STATUS(0xC0000184) /* STATUS_INVALID_DEVICE_STATE */
#define AFD_NOT_OURS           AFD_STATUS(0xC0000207) /* STATUS_INVALID_ADDRESS_COMPONENT */
#define AFD_ALREADY_BOUND      AFD_STATUS(0xC0000238) /* STATUS_ADDRESS_ALREADY_ASSOCIATED */
#define AFD_NO_PORT_LEFT       AFD_STATUS(0xC0000209) /* STATUS_TOO_MANY_ADDRESSES */
#define AFD_ABORTED            AFD_STATUS(0xC0000241) /* STATUS_CONNECTION_ABORTED */

enum afd_queue { AFD_Q_RECEIVE, AFD_Q_SEND, AFD_Q_ACCEPT, AFD_Q_CONNECT, AFD_Q_OTHER, AFD_QUEUES };

struct afd_option_value {
	u32 level, code, value;
};

#define AFD_KEPT_OPTIONS 32U
#define AFD_SYSTEM_PROCESS 4U /* the sockets of drivers belong to it */
#define AFD_TIME_1970 116444736000000000ULL /* in hundreds of nanoseconds since 1601 */

static DEFINE_SPINLOCK(afd_all_lock);
static LIST_HEAD(afd_all); /* every socket, until its memory is freed */
static u32 afd_all_count;

struct gb_afd {
	struct kref refs;
	struct list_head all;
	u32 process; /* that made it */
	u64 made;    /* its connection, when it was accepted */
	bool helper;
	struct socket *sock;
	struct file *file;
	struct mutex lock; /* everything below */
	struct list_head queue[AFD_QUEUES];
	struct list_head incoming; /* connections that WAIT_FOR_LISTEN has told about */
	u32 sequence;
	struct list_head watchers; /* polls, under afd_poll_lock */
	struct list_head connects; /* of a file without a socket: those it has begun for others, under afd_poll_lock */
	atomic_t interest;         /* requests, polls and selects that want to know of a wake-up */
	wait_queue_entry_t wait;
	struct work_struct work;
	struct delayed_work connect_timer;
	bool timed_out;
	void *context;
	u32 context_len;
	u16 win_family, linux_family;
	int type, protocol;
	PKEVENT select_event;
	u32 select_mask, select_told, select_new, select_there;
	bool closed, nonblocking, bound, accepted, listening, connecting, connected, no_send, end_sent, no_receive;
	bool unreachable_ignored; /* SIO_UDP_CONNRESET off */
	bool unreachable;         /* the next receive tells that nobody listens at some port */
	bool context_set;
	NTSTATUS broken;          /* what ended the connection */
	NTSTATUS connect_error;
	time64_t connected_at;
	u64 ports; /* the token of the reserved ports that it may use */
	u32 kept;
	struct afd_option_value option[AFD_KEPT_OPTIONS];
};

struct afd_incoming {
	struct list_head node;
	u32 sequence;
	struct socket *sock;
	struct sockaddr_storage peer;
	int peer_length;
};

struct afd_watch {
	struct list_head node; /* the socket's watchers */
	struct afd_poll *poll;
	struct gb_afd *ep;
	PVOID ref;
};

struct afd_poll_item {
	u64 handle;
	u32 mask;
	NTSTATUS status;
};

struct afd_poll_head {
	s64 timeout;
	u32 count, unique;
};

struct afd_poll {
	struct kref refs; /* the request, and the timer while it is set */
	struct gb_afd_request *r;
	struct delayed_work timer;
	bool attached;
	struct afd_poll_head head;
	struct afd_poll_item *items;
	struct afd_watch *watch;
	u32 watching;
};

static struct workqueue_struct *afd_workers;
static DEFINE_MUTEX(afd_poll_lock);

static NTSTATUS afd_error(int err)
{
	switch (err) {
	case 0: return STATUS_SUCCESS;
	case -EFAULT: return STATUS_ACCESS_VIOLATION;
	case -EINVAL: return STATUS_INVALID_PARAMETER;
	case -EPERM: case -EACCES: return STATUS_ACCESS_DENIED;
	case -EMFILE: case -ENFILE: case -ENOBUFS: case -ENOMEM: return STATUS_INSUFFICIENT_RESOURCES;
	case -EINTR: case -ERESTARTSYS: return STATUS_CANCELLED;
	case -EAGAIN: case -EINPROGRESS: return AFD_NOT_READY;
	case -ETIMEDOUT: return AFD_TIMED_OUT;
	case -ECONNREFUSED: return AFD_REFUSED;
	case -EADDRINUSE: return AFD_ADDRESS_IN_USE;
	case -EADDRNOTAVAIL: return AFD_BAD_ADDRESS;
	case -ECONNRESET: return AFD_RESET;
	case -ECONNABORTED: return AFD_LOCAL_DISCONNECT;
	case -EPIPE: case -ENOTCONN: case -EDESTADDRREQ: return AFD_NOT_CONNECTED;
	case -EISCONN: return AFD_CONNECTION_ACTIVE;
	case -ENETUNREACH: case -ENETDOWN: return AFD_NETWORK_UNREACHABLE;
	case -EHOSTUNREACH: case -EHOSTDOWN: return AFD_HOST_UNREACHABLE;
	case -EMSGSIZE: return AFD_TOO_LONG;
	case -EAFNOSUPPORT: case -EPROTONOSUPPORT: case -EOPNOTSUPP: case -ENOPROTOOPT: return STATUS_NOT_SUPPORTED;
	default: return STATUS_UNSUCCESSFUL;
	}
}

static void afd_poll_detach(struct afd_poll *p);
static void afd_poll_done(struct afd_poll *p);

/* ---- The end of requests ---- */

/* A connect through a helper file has a second status block as its output. */
static void afd_put_outcome(struct gb_afd_request *r, NTSTATUS st)
{
	if (r->code == AFD_CONNECT && r->out_size >= sizeof(IO_STATUS_BLOCK))
		(void)gb_ps_write_memory(r->mm, r->out, &st, sizeof(st)); /* the rest of it stays */
}

static void afd_ends(struct gb_afd_request *r, NTSTATUS st, u64 info, struct list_head *over)
{
	atomic_dec(&r->ep->interest);
	r->queued = false;
	afd_put_outcome(r, st);
	r->status = st;
	r->info = info;
	list_add_tail(&r->node, over);
}

/* Without any lock */
static void afd_tell(struct list_head *over)
{
	struct gb_afd_request *r, *next;

	list_for_each_entry_safe(r, next, over, node) {
		list_del_init(&r->node);
		r->done(r, r->status, r->info);
	}
}

void gb_afd_release_request(struct gb_afd_request *r)
{
	kvfree(r->vec);
	kvfree(r->data);
	kfree(r->extras);
	r->vec = NULL;
	r->data = NULL;
	r->extras = NULL;
	if (r->poll)
		afd_poll_done(r->poll);
	r->poll = NULL;
	if (r->begun.next) { /* zeroed: never in such a list */
		mutex_lock(&afd_poll_lock);
		list_del_init(&r->begun);
		mutex_unlock(&afd_poll_lock);
	}
	if (r->target)
		gb_ob_dereference(r->target);
	r->target = NULL;
}

/* ---- Addresses ---- */

static int afd_address_length(const struct sockaddr_storage *a)
{
	return a->ss_family == AF_INET6 ? sizeof(struct sockaddr_in6) : sizeof(struct sockaddr_in);
}

/* From a program, Windows numbers its families in its own way */
static NTSTATUS afd_get_address(const void __user *from, u32 room, struct sockaddr_storage *a, int *length)
{
	u16 family;

	memset(a, 0, sizeof(*a));
	if (room < sizeof(struct sockaddr_in))
		return STATUS_INVALID_PARAMETER;
	if (get_user(family, (const u16 __user *)from))
		return STATUS_ACCESS_VIOLATION;
	if (family == AF_INET)
		*length = sizeof(struct sockaddr_in);
	else if (family == WIN_AF_INET6)
		*length = sizeof(struct sockaddr_in6);
	else
		return AFD_BAD_ADDRESS;
	if (room < *length)
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(a, from, *length))
		return STATUS_ACCESS_VIOLATION;
	if (family == WIN_AF_INET6)
		a->ss_family = AF_INET6;
	else
		memset(((struct sockaddr_in *)a)->sin_zero, 0, sizeof(((struct sockaddr_in *)a)->sin_zero));
	return STATUS_SUCCESS;
}

static void afd_windows_address(struct sockaddr_storage *a)
{
	if (a->ss_family == AF_INET6)
		a->ss_family = WIN_AF_INET6;
}

/* A structure of @bytes, which @form describes for a 32-bit program (nt_wow64.h) */
static NTSTATUS afd_get(void *to, u32 bytes, const void __user *in, u32 len, const char *form, bool narrow)
{
	if (len < (narrow ? gb_wow64_size(form) : bytes))
		return STATUS_INVALID_PARAMETER;
	if (narrow)
		return gb_wow64_get(to, in, form);
	return copy_from_user(to, in, bytes) ? STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
}

static NTSTATUS afd_put(void __user *out, u32 size, const void *data, u32 len, u64 *info)
{
	if (size < len)
		return STATUS_BUFFER_TOO_SMALL;
	if (len && copy_to_user(out, data, len))
		return STATUS_ACCESS_VIOLATION;
	*info = len;
	return STATUS_SUCCESS;
}

static NTSTATUS afd_address(struct gb_afd *ep, bool peer, void __user *out, u32 size, u64 *info)
{
	struct sockaddr_storage a = {};
	int n;

	if (!peer && !ep->bound)
		return STATUS_INVALID_PARAMETER;
	/* Windows looks into what mswsock.dll has stored with the socket, so without that there is no answer. */
	if (peer && (!ep->connected || !ep->context_len))
		return AFD_NOT_CONNECTED;
	n = peer ? kernel_getpeername(ep->sock, (struct sockaddr *)&a) : kernel_getsockname(ep->sock, (struct sockaddr *)&a);
	if (n < 0)
		return afd_error(n);
	n = afd_address_length(&a);
	afd_windows_address(&a);
	return afd_put(out, size, &a, n, info);
}

/* ---- Sockets ---- */

static void afd_release(struct kref *refs)
{
	struct gb_afd *ep = container_of(refs, struct gb_afd, refs);

	spin_lock(&afd_all_lock);
	if (!list_empty(&ep->all)) {
		list_del(&ep->all);
		afd_all_count--;
	}
	spin_unlock(&afd_all_lock);
	kvfree(ep->context);
	kfree(ep);
}

/* Something happened on the Linux socket. This runs under the lock of its wait queue. */
static int afd_wake(wait_queue_entry_t *w, unsigned int mode, int sync, void *key)
{
	struct gb_afd *ep = container_of(w, struct gb_afd, wait);

	if (!atomic_read(&ep->interest))
		return 0;
	kref_get(&ep->refs);
	if (!queue_work(afd_workers, &ep->work))
		kref_put(&ep->refs, afd_release); /* never the last one: the File object has one */
	return 0;
}

static void afd_kick(struct gb_afd *ep)
{
	kref_get(&ep->refs);
	if (!queue_work(afd_workers, &ep->work))
		kref_put(&ep->refs, afd_release);
}

static int afd_set_linux(struct gb_afd *ep, int level, int code, void *value, u32 bytes)
{
	return level == SOL_SOCKET ? sock_setsockopt(ep->sock, level, code, KERNEL_SOCKPTR(value), bytes) :
				     ep->sock->ops->setsockopt(ep->sock, level, code, KERNEL_SOCKPTR(value), bytes);
}

/* Whether others may bind to the port of this socket, when they ask in the same way */
static void afd_share_port(struct gb_afd *ep, int yes)
{
	afd_set_linux(ep, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
}

static void afd_drop_socket(struct gb_afd *ep)
{
	if (!ep->file)
		return;
	if (ep->type == SOCK_STREAM) /* an old connection does not keep the port */
		afd_share_port(ep, 1);
	remove_wait_queue(&ep->sock->wq.wait, &ep->wait);
	fput(ep->file);
	ep->file = NULL;
	ep->sock = NULL;
}

/* Takes over the socket, also when it fails */
static int afd_use_socket(struct gb_afd *ep, struct socket *sock)
{
	struct file *file = sock_alloc_file(sock, O_NONBLOCK, NULL); /* releases the socket on failure */

	if (IS_ERR(file))
		return PTR_ERR(file);
	afd_drop_socket(ep);
	ep->sock = sock;
	ep->made = ktime_get_real_ns() / 100 + AFD_TIME_1970;
	ep->file = file;
	init_waitqueue_func_entry(&ep->wait, afd_wake);
	add_wait_queue(&sock->wq.wait, &ep->wait);
	return 0;
}

static void afd_work(struct work_struct *work);
static void afd_connect_late(struct work_struct *work);

/* FILE_FULL_EA_INFORMATION "AfdOpenPacketXX" with AFD_OPEN_PACKET */
static NTSTATUS afd_parse_ea(u64 ea, u32 len, struct gb_afd *ep)
{
	struct {
		u32 next;
		u8 flags, name_len;
		u16 value_len;
		char name[16];
		u32 endpoint_flags, group, family, type, protocol, transport_bytes;
	} p;

	if (!ea || len < sizeof(p))
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(&p, u64_to_user_ptr(ea), sizeof(p)))
		return STATUS_ACCESS_VIOLATION;
	if (unlikely(gb_trace_session))
		pr_info_ratelimited("glassbone[afd]: open flags=%x family=%u type=%u protocol=%u transport=%u\n",
				    p.endpoint_flags, p.family, p.type, p.protocol, p.transport_bytes);
	if (p.name_len != 15 || memcmp(p.name, "AfdOpenPacketXX", sizeof(p.name)) || p.value_len < 24)
		return STATUS_INVALID_PARAMETER;
	if (p.transport_bytes) /* the older interface, with the name of a transport's device */
		return STATUS_NOT_SUPPORTED;
	if (p.family != AF_INET && p.family != WIN_AF_INET6)
		return STATUS_INVALID_PARAMETER;
	ep->win_family = p.family;
	ep->linux_family = p.family == AF_INET ? AF_INET : AF_INET6;
	ep->type = p.type;
	ep->protocol = p.protocol;
	return (p.type == SOCK_STREAM && p.protocol == IPPROTO_TCP) || (p.type == SOCK_DGRAM && p.protocol == IPPROTO_UDP) ||
	       p.type == SOCK_RAW ? STATUS_SUCCESS : AFD_NO_PROTOCOL;
}

/* Where a new socket of Linux differs from one of Windows */
static void afd_set_standards(struct gb_afd *ep)
{
	int yes = 1, hops = AFD_HOPS;

	if (ep->linux_family == AF_INET6) {
		afd_set_linux(ep, IPPROTO_IPV6, IPV6_V6ONLY, &yes, sizeof(yes));
		afd_set_linux(ep, IPPROTO_IPV6, IPV6_UNICAST_HOPS, &hops, sizeof(hops));
	} else {
		afd_set_linux(ep, IPPROTO_IP, IP_TTL, &hops, sizeof(hops));
	}
	if (ep->type != SOCK_DGRAM)
		return;
	/* Otherwise only connected sockets hear that nobody listens at a port. */
	if (ep->linux_family == AF_INET6)
		afd_set_linux(ep, IPPROTO_IPV6, IPV6_RECVERR, &yes, sizeof(yes));
	else
		afd_set_linux(ep, IPPROTO_IP, IP_RECVERR, &yes, sizeof(yes));
}

static struct gb_afd *afd_allocate(void)
{
	struct gb_afd *ep = kzalloc(sizeof(*ep), GFP_KERNEL_ACCOUNT);
	int i;

	if (!ep)
		return NULL;
	kref_init(&ep->refs);
	INIT_LIST_HEAD(&ep->all);
	mutex_init(&ep->lock);
	for (i = 0; i < AFD_QUEUES; i++)
		INIT_LIST_HEAD(&ep->queue[i]);
	INIT_LIST_HEAD(&ep->incoming);
	INIT_LIST_HEAD(&ep->watchers);
	INIT_LIST_HEAD(&ep->connects);
	INIT_WORK(&ep->work, afd_work);
	INIT_DELAYED_WORK(&ep->connect_timer, afd_connect_late);
	return ep;
}

static void afd_add_to_all(struct gb_afd *ep, u32 process)
{
	ep->process = process;
	spin_lock(&afd_all_lock);
	list_add_tail(&ep->all, &afd_all);
	afd_all_count++;
	spin_unlock(&afd_all_lock);
}

NTSTATUS gb_afd_open(struct gb_afd **out, bool helper, u64 ea, u32 len)
{
	struct socket *sock;
	struct gb_afd *ep;
	NTSTATUS st;
	int err;

	*out = NULL;
	if (!current->mm || !current->nsproxy || (current->flags & PF_KTHREAD))
		return STATUS_ACCESS_DENIED;
	ep = afd_allocate();
	if (!ep)
		return STATUS_NO_MEMORY;
	ep->helper = helper;
	if (helper) {
		*out = ep;
		return STATUS_SUCCESS;
	}
	st = afd_parse_ea(ea, len, ep);
	if (!NT_SUCCESS(st)) {
		kfree(ep);
		return st;
	}
	/* With the credentials and the network of the caller */
	err = sock_create(ep->linux_family, ep->type, ep->protocol, &sock);
	if (!err)
		err = afd_use_socket(ep, sock);
	if (err) {
		kfree(ep);
		return afd_error(err);
	}
	afd_set_standards(ep);
	afd_add_to_all(ep, (u32)(uintptr_t)gb_ps_process_id(gb_ps_current_process()));
	*out = ep;
	return STATUS_SUCCESS;
}

/* ---- What a socket is ready for ---- */

static u32 afd_queue_bytes(struct sk_buff_head *queue)
{
	struct sk_buff *skb;
	u32 bytes = 0;

	spin_lock_bh(&queue->lock);
	skb_queue_walk(queue, skb)
		bytes += skb->len;
	spin_unlock_bh(&queue->lock);
	return bytes;
}

/* Of a datagram socket, all datagrams together */
static u32 afd_bytes_there(struct gb_afd *ep)
{
	const struct proto *p = READ_ONCE(ep->sock->sk->sk_prot);
	int there = 0;

	if (ep->type == SOCK_DGRAM)
		return afd_queue_bytes(&udp_sk(ep->sock->sk)->reader_queue) + afd_queue_bytes(&ep->sock->sk->sk_receive_queue);
	if (!p->ioctl || p->ioctl(ep->sock->sk, SIOCINQ, &there) || there < 0)
		return 0;
	return there;
}

/* The socket's lock is held. @status: of an event that is an error */
static u32 afd_ready(struct gb_afd *ep, NTSTATUS *status)
{
	const bool stream = ep->type == SOCK_STREAM;
	__poll_t bits;
	u32 mask = 0;

	*status = STATUS_SUCCESS;
	if (ep->closed)
		return AFD_CLOSED;
	if (!ep->sock)
		return 0;
	if (ep->listening)
		return vfs_poll(ep->file, NULL) & EPOLLIN ? AFD_ACCEPTABLE : 0;
	if (stream && !ep->connected) {
		*status = ep->connect_error;
		return NT_SUCCESS(ep->connect_error) ? 0 : AFD_CONNECT_FAILED;
	}
	if (!stream && !ep->bound)
		return AFD_WRITABLE;
	bits = vfs_poll(ep->file, NULL);
	if (stream && (ep->broken || (bits & EPOLLERR)))
		return AFD_ABORT | AFD_CONNECTED | AFD_WRITABLE; /* a send does not wait, it fails */
	if ((bits & EPOLLIN) && (!stream || !(bits & (EPOLLRDHUP | EPOLLHUP)) || afd_bytes_there(ep)))
		mask |= AFD_READABLE;
	if (!stream && !ep->unreachable_ignored && (ep->unreachable || READ_ONCE(ep->sock->sk->sk_err) == ECONNREFUSED))
		mask |= AFD_READABLE; /* there is something to tell */
	if (stream && (bits & EPOLLPRI))
		mask |= AFD_URGENT;
	if (bits & EPOLLOUT)
		mask |= AFD_WRITABLE;
	if (stream && (bits & (EPOLLHUP | EPOLLRDHUP)))
		mask |= AFD_EOF;
	return ep->connected ? mask | AFD_CONNECTED : mask;
}

/* ---- Receiving ---- */

static NTSTATUS afd_get_vec(struct gb_afd_request *r, u64 from, u32 count)
{
	u32 i;

	if (!from || !count || count > AFD_MAX_VEC)
		return STATUS_INVALID_PARAMETER;
	r->vec = kvmalloc_array(count, sizeof(*r->vec), GFP_KERNEL_ACCOUNT);
	if (!r->vec)
		return STATUS_INSUFFICIENT_RESOURCES;
	if (r->narrow) {
		for (i = 0; i < count; i++)
			if (!NT_SUCCESS(gb_wow64_get(&r->vec[i], u64_to_user_ptr(from + i * gb_wow64_size("dxp")), "dxp")))
				return STATUS_ACCESS_VIOLATION;
	} else if (copy_from_user(r->vec, u64_to_user_ptr(from), count * sizeof(*r->vec))) {
		return STATUS_ACCESS_VIOLATION;
	}
	r->count = count;
	for (i = 0; i < count; i++) {
		if (r->vec[i].length > INT_MAX - r->total)
			return STATUS_INVALID_PARAMETER;
		r->total += r->vec[i].length;
	}
	return STATUS_SUCCESS;
}

/* Windows looks at the buffers when the request begins, not when the data comes. */
static bool afd_can_write(const struct gb_afd_request *r)
{
	u32 i;

	for (i = 0; i < r->count; i++) {
		char __user *at = u64_to_user_ptr(r->vec[i].address);
		const u32 length = r->vec[i].length;

		if (length && (!access_ok(at, length) || fault_in_safe_writeable(at, 1) ||
			       fault_in_safe_writeable(at + length - 1, 1)))
			return false;
	}
	return true;
}

/* Into the buffers of the program, from the @at-th byte on */
static bool afd_scatter(const struct gb_afd_request *r, u32 at, const u8 *from, u32 length)
{
	u32 i;

	for (i = 0; i < r->count && length; i++) {
		const struct gb_afd_vec *v = &r->vec[i];
		u32 part;

		if (at >= v->length) {
			at -= v->length;
			continue;
		}
		part = min(length, v->length - at);
		if (!gb_ps_write_memory(r->mm, v->address + at, from, part))
			return false;
		from += part;
		length -= part;
		at = 0;
	}
	return true;
}

static bool afd_put_name(const struct gb_afd_request *r, struct sockaddr_storage *name, int length)
{
	int room = 0;

	if (!r->name || !r->name_length || !length)
		return true;
	/* The request's own copy of the room was taken when it was made (to_length). */
	room = min(r->to_length, length);
	afd_windows_address(name);
	return gb_ps_write_memory(r->mm, r->name, name, room) &&
	       gb_ps_write_memory(r->mm, r->name_length, &length, sizeof(length));
}

/* ---- What comes with a message besides its data ---- */

struct afd_control { /* WSACMSGHDR */
	u64 length;
	u32 level, type;
};

/* In a 32-bit program the length has 4 bytes, and nothing is aligned to more than that. */
static u32 afd_control_head(bool narrow)
{
	return narrow ? 3 * sizeof(u32) : sizeof(struct afd_control);
}

static u32 afd_control_align(bool narrow)
{
	return narrow ? sizeof(u32) : sizeof(u64);
}

/* The types of Winsock */
#define WIN_IP_TOS           3U
#define WIN_IP_TTL           4U
#define WIN_PKTINFO          19U
#define WIN_HOPLIMIT         21U
#define WIN_IPV6_TCLASS      39U
#define WIN_RECVTOS          40U /* an option, IPV6_RECVTCLASS too */
#define WIN_ECN              50U
#define WIN_PKTINFO_EX       51U /* WIN_PKTINFO and the zone of the card */
#define WIN_UDP_SEND_SIZE    2U
#define ECN_BITS             3U

#define MESSAGE_CUT_OFF      0x100U /* MSG_TRUNC */
#define MESSAGE_CONTROL_CUT  0x200U /* MSG_CTRUNC */

static u32 *afd_kept_option(struct gb_afd *ep, u32 level, u32 code, bool make);

struct afd_extras {
	u32 used;
	bool narrow;
	u8 data[AFD_CONTROL_ROOM] __aligned(sizeof(u64));
};

static void afd_add_extra(struct afd_extras *x, u32 level, u32 type, const void *data, u32 bytes)
{
	const u32 head_bytes = afd_control_head(x->narrow);
	const struct afd_control head = { head_bytes + bytes, level, type };
	const u32 whole = ALIGN(head_bytes + bytes, afd_control_align(x->narrow));

	if (x->used + whole > sizeof(x->data))
		return;
	if (x->narrow)
		gb_wow64_narrow(x->data + x->used, &head, "pdd");
	else
		memcpy(x->data + x->used, &head, sizeof(head));
	memcpy(x->data + x->used + head_bytes, data, bytes);
	x->used += whole;
}

static bool afd_wants(struct gb_afd *ep, u32 level, u32 code)
{
	const u32 *kept = afd_kept_option(ep, level, code, false);

	return kept && *kept;
}

static void afd_add_class(struct gb_afd *ep, struct afd_extras *x, u32 level, u32 type, u32 class)
{
	const u32 ecn = class & ECN_BITS;

	if (afd_wants(ep, level, WIN_RECVTOS))
		afd_add_extra(x, level, type, &class, sizeof(class));
	if (afd_wants(ep, level, WIN_ECN))
		afd_add_extra(x, level, WIN_ECN, &ecn, sizeof(ecn));
}

static void afd_translate_received(struct gb_afd *ep, const struct cmsghdr *c, struct afd_extras *x)
{
	const void *data = CMSG_DATA(c);

	if (c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_PKTINFO) {
		const struct in_pktinfo *p = data;
		const struct { __be32 address; u32 card; } w = { p->ipi_addr.s_addr, p->ipi_ifindex };

		afd_add_extra(x, IPPROTO_IP, WIN_PKTINFO, &w, sizeof(w));
	} else if (c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_TTL) {
		afd_add_extra(x, IPPROTO_IP, WIN_IP_TTL, data, sizeof(u32));
	} else if (c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_TOS) {
		afd_add_class(ep, x, IPPROTO_IP, WIN_IP_TOS, *(const u8 *)data);
	} else if (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == IPV6_PKTINFO) {
		afd_add_extra(x, IPPROTO_IPV6, WIN_PKTINFO, data, sizeof(struct in6_pktinfo)); /* the same there */
	} else if (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == IPV6_HOPLIMIT) {
		afd_add_extra(x, IPPROTO_IPV6, WIN_HOPLIMIT, data, sizeof(u32));
	} else if (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == IPV6_TCLASS) {
		afd_add_class(ep, x, IPPROTO_IPV6, WIN_IPV6_TCLASS, *(const u32 *)data);
	}
}

/* STATUS_SUCCESS, or AFD_CUT_OFF when something did not fit. @from: who sent it, as Linux writes it */
static NTSTATUS afd_put_message(struct gb_afd *ep, const struct gb_afd_request *r, const struct sockaddr_storage *from,
				const u8 *control, size_t used, bool cut)
{
	/* A socket for both families gets what belongs to IPv4 with a datagram of IPv4, and nothing of IPv6. */
	const bool mapped = from->ss_family == AF_INET6 && ipv6_addr_v4mapped(&((const struct sockaddr_in6 *)from)->sin6_addr);
	u32 at, flags = cut ? MESSAGE_CUT_OFF : 0;
	struct afd_extras *x;
	bool written = true;

	if (r->control_length) {
		x = kzalloc(sizeof(*x), GFP_KERNEL);
		if (!x)
			return STATUS_INSUFFICIENT_RESOURCES;
		x->narrow = r->narrow;
		for (at = 0; at + sizeof(struct cmsghdr) <= used;) {
			const struct cmsghdr *c = (const void *)(control + at);

			if (c->cmsg_len < sizeof(*c) || c->cmsg_len > used - at)
				break;
			if (!mapped || c->cmsg_level != IPPROTO_IPV6)
				afd_translate_received(ep, c, x);
			at += CMSG_ALIGN(c->cmsg_len);
		}
		if (x->used > r->data_size)
			flags |= MESSAGE_CONTROL_CUT;
		written = gb_ps_write_memory(r->mm, r->control, x->data, min(x->used, r->data_size)) &&
			  gb_ps_write_memory(r->mm, r->control_length, &x->used, sizeof(x->used));
		kfree(x);
	}
	if (r->message_flags && !gb_ps_write_memory(r->mm, r->message_flags, &flags, sizeof(flags)))
		written = false;
	return !written ? STATUS_ACCESS_VIOLATION : flags ? AFD_CUT_OFF : STATUS_SUCCESS;
}

static bool afd_add_linux(struct gb_afd_request *r, int level, int type, const void *data, u32 bytes)
{
	struct cmsghdr *c = (struct cmsghdr *)(r->extras + r->extras_length);

	if (r->extras_length + CMSG_SPACE(bytes) > AFD_CONTROL_ROOM)
		return false;
	c->cmsg_len = CMSG_LEN(bytes);
	c->cmsg_level = level;
	c->cmsg_type = type;
	memcpy(CMSG_DATA(c), data, bytes);
	r->extras_length += CMSG_SPACE(bytes);
	return true;
}

/* Of a message to send. The refusals are measured: IP_TTL is only for receiving, the others are unknown. */
static NTSTATUS afd_translate_sent(struct gb_afd *ep, struct gb_afd_request *r, const struct afd_control *head, const u8 *data)
{
	const u32 bytes = head->length - sizeof(*head);
	struct in_pktinfo info = {};
	u32 value;
	u16 part;

	if (bytes < sizeof(value))
		return STATUS_INVALID_PARAMETER;
	memcpy(&value, data, sizeof(value));
	if (head->level == IPPROTO_UDP && head->type == WIN_UDP_SEND_SIZE) {
		part = min_t(u32, value, U16_MAX);
		return afd_add_linux(r, IPPROTO_UDP, UDP_SEGMENT, &part, sizeof(part)) ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
	}
	if (head->level == IPPROTO_IP) { /* on a socket of IPv6 as well, which can talk to both */
		switch (head->type) {
		case WIN_PKTINFO:
		case WIN_PKTINFO_EX:
			if (bytes < 2 * sizeof(u32))
				return STATUS_INVALID_PARAMETER;
			info.ipi_spec_dst.s_addr = (__force __be32)value;
			memcpy(&info.ipi_ifindex, data + sizeof(u32), sizeof(u32));
			return afd_add_linux(r, IPPROTO_IP, IP_PKTINFO, &info, sizeof(info)) ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
		case WIN_HOPLIMIT:
			return afd_add_linux(r, IPPROTO_IP, IP_TTL, &value, sizeof(value)) ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
		case WIN_ECN:
			value &= ECN_BITS;
			fallthrough;
		case WIN_IP_TOS:
			return afd_add_linux(r, IPPROTO_IP, IP_TOS, &value, sizeof(value)) ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
		case WIN_IP_TTL:
			return STATUS_INVALID_PARAMETER;
		}
	} else if (head->level == IPPROTO_IPV6 && ep->linux_family == AF_INET6) {
		switch (head->type) {
		case WIN_PKTINFO:
		case WIN_PKTINFO_EX:
			if (bytes < sizeof(struct in6_pktinfo))
				return STATUS_INVALID_PARAMETER;
			return afd_add_linux(r, IPPROTO_IPV6, IPV6_PKTINFO, data, sizeof(struct in6_pktinfo)) ? STATUS_SUCCESS :
				STATUS_INVALID_PARAMETER;
		case WIN_HOPLIMIT:
			return afd_add_linux(r, IPPROTO_IPV6, IPV6_HOPLIMIT, &value, sizeof(value)) ? STATUS_SUCCESS :
				STATUS_INVALID_PARAMETER;
		case WIN_ECN:
			value &= ECN_BITS;
			fallthrough;
		case WIN_IPV6_TCLASS:
			return afd_add_linux(r, IPPROTO_IPV6, IPV6_TCLASS, &value, sizeof(value)) ? STATUS_SUCCESS :
				STATUS_INVALID_PARAMETER;
		}
	}
	return STATUS_ACCESS_DENIED;
}

static NTSTATUS afd_get_extras(struct gb_afd *ep, struct gb_afd_request *r, u64 from, u32 length)
{
	const u32 head_bytes = afd_control_head(r->narrow), align = afd_control_align(r->narrow);
	NTSTATUS st = STATUS_SUCCESS;
	struct afd_control head;
	u32 at;
	u8 *in;

	if (!from || !length)
		return STATUS_SUCCESS;
	if (length > AFD_CONTROL_ROOM)
		return STATUS_INVALID_PARAMETER;
	in = memdup_user(u64_to_user_ptr(from), length);
	if (IS_ERR(in))
		return afd_error(PTR_ERR(in));
	r->extras = kzalloc(AFD_CONTROL_ROOM, GFP_KERNEL_ACCOUNT);
	if (!r->extras)
		st = STATUS_INSUFFICIENT_RESOURCES;
	for (at = 0; NT_SUCCESS(st) && at + head_bytes <= length; at += ALIGN((u32)head.length, align)) {
		if (r->narrow)
			gb_wow64_widen(&head, in + at, "pdd");
		else
			memcpy(&head, in + at, sizeof(head));
		if (head.length < head_bytes || head.length > length - at) {
			st = STATUS_INVALID_PARAMETER;
		} else {
			head.length += sizeof(head) - head_bytes; /* as the 64-bit one counts */
			st = afd_translate_sent(ep, r, &head, in + at + head_bytes);
			head.length -= sizeof(head) - head_bytes;
		}
	}
	kfree(in);
	return st;
}

/* ---- Receiving: the data ---- */

/* The copies of refused datagrams that Linux keeps would fill the room for others. */
static void afd_forget_errors(struct gb_afd *ep)
{
	if (!skb_queue_empty_lockless(&ep->sock->sk->sk_error_queue))
		skb_queue_purge(&ep->sock->sk->sk_error_queue);
}

/* Whether an error of a datagram socket is about something sent before, and not about this call */
static bool afd_late_error(struct gb_afd *ep, int err)
{
	switch (err) {
	case -EAGAIN: case -EFAULT: case -EINVAL: case -ENOMEM: case -ENOBUFS: case -ENOTCONN: case -EINTR: case -EPERM:
		return false;
	case -ECONNREFUSED:
		ep->unreachable = true;
		return true;
	default:
		return true;
	}
}

/*
 * One look at what is there. STATUS_PENDING: nothing yet. The socket's lock is held; sockets of UDP that got
 * "port unreachable" for something they sent tell it here.
 */
static NTSTATUS afd_receive(struct gb_afd *ep, struct gb_afd_request *r, u64 *info)
{
	const bool stream = ep->type == SOCK_STREAM, wait_all = stream && (r->tdi & TDI_WAIT_ALL) && !(r->tdi & TDI_PEEK);
	struct sockaddr_storage name;
	u8 control[256] __aligned(sizeof(u64));
	NTSTATUS st = STATUS_PENDING;
	u8 *buf;
	int n;

	*info = r->moved;
	if (ep->no_receive)
		return AFD_SHUT_DOWN;
	if (stream && !ep->connected)
		return AFD_NOT_CONNECTED;
	if (ep->broken)
		return ep->broken;
	if (!stream && !ep->bound)
		return STATUS_INVALID_PARAMETER;
	if (stream && !r->total) /* only wants to know when there is something */
		return vfs_poll(ep->file, NULL) & (EPOLLIN | EPOLLRDHUP | EPOLLHUP | EPOLLERR) ? STATUS_SUCCESS : STATUS_PENDING;
	buf = kvmalloc(max(min(r->total - r->moved, AFD_BOUNCE), 1U), GFP_KERNEL);
	if (!buf)
		return STATUS_INSUFFICIENT_RESOURCES;
	for (;;) {
		struct kvec v = { .iov_base = buf, .iov_len = min(r->total - r->moved, AFD_BOUNCE) };
		struct msghdr msg = { .msg_name = &name };
		const bool with_control = r->control && r->control_length;

		if (!stream)
			afd_forget_errors(ep);
		if (ep->unreachable) {
			ep->unreachable = false;
			if (!ep->unreachable_ignored) {
				st = AFD_PORT_UNREACHABLE;
				break;
			}
		}
		name.ss_family = AF_UNSPEC;
		if (with_control) {
			msg.msg_control = control;
			msg.msg_controllen = sizeof(control);
		}
		n = kernel_recvmsg(ep->sock, &msg, &v, 1, v.iov_len, MSG_DONTWAIT | (r->tdi & TDI_PEEK ? MSG_PEEK : 0) |
				   (stream && (r->tdi & TDI_URGENT) ? MSG_OOB : 0));
		if (n == -EAGAIN || (n == -EINVAL && (r->tdi & TDI_URGENT)))
			break;
		if (n < 0 && !stream && afd_late_error(ep, n))
			continue;
		if (n < 0) {
			st = afd_error(n);
			if (stream)
				ep->broken = st;
			break;
		}
		if (n && !afd_scatter(r, r->moved, buf, n)) {
			st = STATUS_ACCESS_VIOLATION;
			break;
		}
		r->moved += n;
		*info = r->moved;
		st = STATUS_SUCCESS;
		if (!stream) {
			st = afd_put_message(ep, r, &name, control, with_control ? sizeof(control) - msg.msg_controllen : 0,
					     msg.msg_flags & MSG_TRUNC);
			if (!afd_put_name(r, &name, msg.msg_namelen))
				st = STATUS_ACCESS_VIOLATION;
			break;
		}
		if (!n || !wait_all || r->moved == r->total)
			break;
		st = STATUS_PENDING; /* the program wants all of it */
	}
	kvfree(buf);
	return st;
}

/* ---- Sending ---- */

static NTSTATUS afd_gather(struct gb_afd_request *r)
{
	u32 i, at = 0;

	r->data = kvmalloc(max(r->total, 1U), GFP_KERNEL_ACCOUNT);
	if (!r->data)
		return STATUS_INSUFFICIENT_RESOURCES;
	for (i = 0; i < r->count; i++) {
		if (r->vec[i].length &&
		    copy_from_user(r->data + at, u64_to_user_ptr(r->vec[i].address), r->vec[i].length))
			return STATUS_ACCESS_VIOLATION;
		at += r->vec[i].length;
	}
	return STATUS_SUCCESS;
}

/* STATUS_PENDING: Linux has no room for the rest. The socket's lock is held. */
static NTSTATUS afd_send(struct gb_afd *ep, struct gb_afd_request *r, u64 *info)
{
	const bool stream = ep->type == SOCK_STREAM;
	bool again = false;
	int n;

	*info = r->moved;
	if (stream && !ep->connected)
		return AFD_NOT_CONNECTED;
	if (ep->broken)
		return ep->broken;
	if (!stream && !ep->bound)
		return STATUS_INVALID_PARAMETER;
	if (!stream)
		afd_forget_errors(ep);
	for (;;) {
		struct kvec v = { .iov_base = r->data + r->moved, .iov_len = r->total - r->moved };
		struct msghdr msg = {
			.msg_name = r->to_length ? &r->to : NULL, .msg_namelen = r->to_length,
			.msg_control = r->extras_length ? r->extras : NULL, .msg_controllen = r->extras_length,
			.msg_flags = MSG_DONTWAIT | MSG_NOSIGNAL | (stream && (r->tdi & TDI_SEND_URGENT) ? MSG_OOB : 0),
		};

		n = kernel_sendmsg(ep->sock, &msg, &v, 1, v.iov_len);
		if (n == -EAGAIN)
			return STATUS_PENDING;
		if (n < 0 && !stream && !again && afd_late_error(ep, n)) {
			again = true;
			continue;
		}
		if (n < 0) {
			const NTSTATUS st = n == -EPIPE ? AFD_LOCAL_DISCONNECT : afd_error(n);

			if (stream)
				ep->broken = st;
			return st;
		}
		r->moved += n;
		*info = r->moved;
		if (!stream || r->moved >= r->total)
			return STATUS_SUCCESS;
	}
}

/* After shutdown(SD_SEND), once everything before it has gone. The socket's lock is held. */
static void afd_send_end(struct gb_afd *ep)
{
	if (!ep->no_send || ep->end_sent || !ep->sock || ep->type != SOCK_STREAM || !list_empty(&ep->queue[AFD_Q_SEND]))
		return;
	ep->end_sent = true;
	kernel_sock_shutdown(ep->sock, SHUT_WR);
}

/* ---- Connections ---- */

static NTSTATUS afd_connected(struct gb_afd *ep, int err)
{
	ep->connecting = false;
	if (cancel_delayed_work(&ep->connect_timer))
		kref_put(&ep->refs, afd_release); /* never the last one */
	if (err) {
		ep->connect_error = err == -ECONNRESET ? AFD_REFUSED : afd_error(err);
		return ep->connect_error;
	}
	ep->connect_error = STATUS_SUCCESS;
	ep->broken = STATUS_SUCCESS;
	ep->bound = true;
	ep->connected = true;
	ep->connected_at = ktime_get_boottime_seconds();
	return STATUS_SUCCESS;
}

static NTSTATUS afd_give_up_connect(struct gb_afd *ep, int err)
{
	struct sockaddr unspec = { .sa_family = AF_UNSPEC };

	kernel_connect(ep->sock, (void *)&unspec, sizeof(unspec), O_NONBLOCK);
	return afd_connected(ep, err);
}

/* STATUS_PENDING: the other side has not answered yet. The socket's lock is held. */
static NTSTATUS afd_go_on_connecting(struct gb_afd *ep, struct gb_afd_request *r, u64 *info)
{
	NTSTATUS st;
	int err;

	*info = 0;
	if (ep->connected) /* only the data of ConnectEx was missing */
		return afd_send(ep, r, info);
	if (ep->timed_out)
		return afd_give_up_connect(ep, -ETIMEDOUT);
	if (READ_ONCE(ep->sock->sk->sk_state) == TCP_SYN_SENT)
		return STATUS_PENDING;
	err = kernel_connect(ep->sock, (void *)&r->to, r->to_length, O_NONBLOCK);
	if (err == -EALREADY || err == -EINPROGRESS)
		return STATUS_PENDING;
	st = afd_connected(ep, err == -EISCONN ? 0 : err);
	if (!NT_SUCCESS(st) || !r->total)
		return st;
	/* ConnectEx with something to send: that fits into the buffer of a new connection */
	r->to_length = 0;
	return afd_send(ep, r, info);
}

static NTSTATUS afd_start_connect(struct gb_afd *ep, struct gb_afd_request *r, u64 *info)
{
	int err;

	/* mswsock.dll binds before it connects, and knows itself what is connected */
	if (!ep->bound || ep->listening || ep->connecting || (ep->connected && ep->type == SOCK_STREAM))
		return STATUS_INVALID_PARAMETER;
	if (r->to.ss_family != ep->linux_family)
		return AFD_BAD_ADDRESS;
	ep->connect_error = STATUS_SUCCESS;
	ep->timed_out = false;
	err = kernel_connect(ep->sock, (void *)&r->to, r->to_length, O_NONBLOCK);
	if (err != -EINPROGRESS) {
		const NTSTATUS st = afd_connected(ep, err);

		if (!NT_SUCCESS(st) || !r->total)
			return st;
		r->to_length = 0;
		return afd_send(ep, r, info);
	}
	ep->connecting = true;
	kref_get(&ep->refs);
	if (!queue_delayed_work(afd_workers, &ep->connect_timer, AFD_CONNECT_TIME))
		kref_put(&ep->refs, afd_release);
	return STATUS_PENDING;
}

/* Whether a socket can take a connection. The lock of another socket may be held. */
static bool afd_is_fresh(struct gb_afd *ep)
{
	bool fresh;

	mutex_lock_nested(&ep->lock, SINGLE_DEPTH_NESTING);
	fresh = !ep->closed && !ep->helper && !ep->bound && !ep->connected && !ep->connecting && !ep->listening;
	mutex_unlock(&ep->lock);
	return fresh;
}

/* A connection that has come, for a fresh socket. Takes over @sock. */
static NTSTATUS afd_attach(struct gb_afd *target, struct socket *sock)
{
	NTSTATUS st = STATUS_INVALID_PARAMETER;
	int err;

	mutex_lock_nested(&target->lock, SINGLE_DEPTH_NESTING);
	if (target->closed || target->helper || target->connected || target->connecting || target->listening) {
		sock_release(sock);
	} else {
		err = afd_use_socket(target, sock);
		st = err ? afd_error(err) : afd_connected(target, 0);
		if (!err) /* another listener may use the port when this one has gone */
			afd_share_port(target, 1);
	}
	mutex_unlock(&target->lock);
	return st;
}

/* The next connection of a listening socket whose lock is held */
static int afd_next_connection(struct gb_afd *ep, struct socket **out, struct sockaddr_storage *peer, int *length)
{
	int err = kernel_accept(ep->sock, out, O_NONBLOCK), n;

	if (err)
		return err;
	memset(peer, 0, sizeof(*peer));
	n = kernel_getpeername(*out, (struct sockaddr *)peer);
	if (n < 0)
		peer->ss_family = ep->linux_family; /* it has gone again; the program finds out when it reads */
	*length = afd_address_length(peer);
	return 0;
}

/* A slot of AcceptEx: the address, and in the last two bytes its length */
static bool afd_put_slot(const struct gb_afd_request *r, u64 at, u32 size, struct sockaddr_storage *a)
{
	u8 slot[sizeof(struct sockaddr_storage) + sizeof(u16)] = {};
	const u16 length = afd_address_length(a);

	if (!size)
		return true;
	size = min_t(u32, size, sizeof(slot));
	if (size < length + sizeof(u16))
		return false;
	afd_windows_address(a);
	memcpy(slot, a, length);
	memcpy(slot + size - sizeof(u16), &length, sizeof(length));
	return gb_ps_write_memory(r->mm, at, slot, size);
}

static NTSTATUS afd_put_accepted(struct gb_afd_request *r)
{
	struct sockaddr_storage local = {}, peer = {};
	bool written;

	mutex_lock_nested(&r->other->lock, SINGLE_DEPTH_NESTING);
	if (r->other->sock) {
		kernel_getsockname(r->other->sock, (struct sockaddr *)&local);
		if (kernel_getpeername(r->other->sock, (struct sockaddr *)&peer) < 0)
			peer.ss_family = r->other->linux_family;
	}
	mutex_unlock(&r->other->lock);
	written = afd_put_slot(r, r->out + r->data_size, r->local_size, &local) &&
		  afd_put_slot(r, r->out + r->data_size + r->local_size, r->remote_size, &peer);
	return written ? STATUS_SUCCESS : STATUS_ACCESS_VIOLATION;
}

/* WAIT_FOR_LISTEN and AcceptEx. STATUS_PENDING: nobody has come. The listening socket's lock is held. */
static NTSTATUS afd_accept(struct gb_afd *ep, struct gb_afd_request *r, u64 *info)
{
	struct sockaddr_storage peer;
	struct afd_incoming *in;
	struct socket *sock;
	NTSTATUS st;
	int length;

	*info = 0;
	if (!ep->listening)
		return STATUS_INVALID_PARAMETER;
	if (r->code == AFD_SUPER_ACCEPT) {
		int err;

		if (!afd_is_fresh(r->other))
			return STATUS_INVALID_PARAMETER;
		err = afd_next_connection(ep, &sock, &peer, &length);
		if (err == -EAGAIN)
			return STATUS_PENDING;
		if (err)
			return afd_error(err);
		st = afd_attach(r->other, sock);
		return NT_SUCCESS(st) ? afd_put_accepted(r) : st;
	}
	in = kzalloc(sizeof(*in), GFP_KERNEL_ACCOUNT);
	if (!in)
		return STATUS_INSUFFICIENT_RESOURCES;
	length = afd_next_connection(ep, &in->sock, &in->peer, &in->peer_length);
	if (length) {
		kfree(in);
		return length == -EAGAIN ? STATUS_PENDING : afd_error(length);
	}
	in->sequence = ++ep->sequence;
	list_add_tail(&in->node, &ep->incoming);
	peer = in->peer;
	length = in->peer_length;
	afd_windows_address(&peer);
	if (r->out_size < sizeof(u32) + length)
		return STATUS_BUFFER_TOO_SMALL;
	if (!gb_ps_write_memory(r->mm, r->out, &in->sequence, sizeof(u32)) ||
	    !gb_ps_write_memory(r->mm, r->out + sizeof(u32), &peer, length))
		return STATUS_ACCESS_VIOLATION;
	*info = sizeof(u32) + length;
	return STATUS_SUCCESS;
}

static void afd_forget_incoming(struct gb_afd *ep)
{
	struct afd_incoming *in, *next;

	list_for_each_entry_safe(in, next, &ep->incoming, node) {
		list_del(&in->node);
		sock_release(in->sock);
		kfree(in);
	}
}

/* ACCEPT: a connection that WAIT_FOR_LISTEN told about goes to a fresh socket. DEFER_ACCEPT with "reject" ends it. */
static NTSTATUS afd_accept_given(struct gb_afd *ep, const void __user *in, u32 len, bool narrow)
{
	struct { u8 san, pad[3]; u32 sequence; u64 handle; } q;
	struct afd_incoming *i, *found = NULL;
	struct gb_afd *target;
	PVOID ref;
	NTSTATUS st;

	st = afd_get(&q, sizeof(q), in, len, "ddh", narrow);
	if (!NT_SUCCESS(st))
		return st;
	st = gb_file_afd_get((HANDLE)(uintptr_t)q.handle, &ref, &target);
	if (!NT_SUCCESS(st))
		return st;
	mutex_lock(&ep->lock);
	st = STATUS_INVALID_PARAMETER;
	if (target != ep && afd_is_fresh(target)) {
		list_for_each_entry(i, &ep->incoming, node) {
			if (i->sequence == q.sequence) {
				list_del(&i->node);
				found = i;
				break;
			}
		}
		if (found)
			st = afd_attach(target, found->sock);
	}
	mutex_unlock(&ep->lock);
	kfree(found);
	gb_ob_dereference(ref);
	return st;
}

/* ---- The worker ---- */

typedef NTSTATUS (*afd_try_fn)(struct gb_afd *ep, struct gb_afd_request *r, u64 *info);

static const afd_try_fn afd_try[AFD_QUEUES] = {
	[AFD_Q_RECEIVE] = afd_receive, [AFD_Q_SEND] = afd_send, [AFD_Q_ACCEPT] = afd_accept, [AFD_Q_CONNECT] = afd_go_on_connecting,
};

/* AcceptEx that wants the first data as well goes on as a receive of the new socket. */
static NTSTATUS afd_wait_for_data(struct gb_afd_request *r)
{
	struct gb_afd *listener = r->ep, *ep = r->other;
	NTSTATUS st = STATUS_CANCELLED;

	r->vec = kvmalloc(sizeof(*r->vec), GFP_KERNEL_ACCOUNT);
	if (!r->vec)
		return STATUS_INSUFFICIENT_RESOURCES;
	*r->vec = (struct gb_afd_vec){ .length = r->data_size, .address = r->out };
	r->count = 1;
	r->total = r->data_size;
	r->code = AFD_RECEIVE;
	r->tdi = 0;
	mutex_lock_nested(&ep->lock, SINGLE_DEPTH_NESTING);
	if (!ep->closed) {
		r->ep = ep;
		atomic_dec(&listener->interest);
		atomic_inc(&ep->interest);
		list_add_tail(&r->node, &ep->queue[AFD_Q_RECEIVE]);
		st = STATUS_PENDING;
	}
	mutex_unlock(&ep->lock);
	if (st == STATUS_PENDING)
		afd_kick(ep);
	return st;
}

static void afd_advance(struct gb_afd *ep, struct list_head *over)
{
	struct gb_afd_request *r, *next;
	NTSTATUS st;
	u64 info;
	int q;

	for (q = 0; q < AFD_QUEUES; q++) {
		if (!afd_try[q] || !ep->sock)
			continue;
		list_for_each_entry_safe(r, next, &ep->queue[q], node) {
			st = afd_try[q](ep, r, &info);
			if (st == STATUS_PENDING)
				break; /* the others wait behind it */
			list_del(&r->node);
			if (r->code == AFD_SUPER_ACCEPT && NT_SUCCESS(st) && r->data_size) {
				st = afd_wait_for_data(r);
				if (st == STATUS_PENDING)
					continue;
			}
			afd_ends(r, st, info, over);
		}
	}
	afd_send_end(ep);
}

static void afd_run_polls(struct gb_afd *ep);
static void afd_tell_select(struct gb_afd *ep);

static void afd_work(struct work_struct *work)
{
	struct gb_afd *ep = container_of(work, struct gb_afd, work);
	LIST_HEAD(over);

	mutex_lock(&ep->lock);
	afd_advance(ep, &over);
	afd_tell_select(ep);
	mutex_unlock(&ep->lock);
	afd_run_polls(ep);
	afd_tell(&over);
	kref_put(&ep->refs, afd_release);
}

static void afd_connect_late(struct work_struct *work)
{
	struct gb_afd *ep = container_of(to_delayed_work(work), struct gb_afd, connect_timer);

	mutex_lock(&ep->lock);
	ep->timed_out = ep->connecting;
	mutex_unlock(&ep->lock);
	afd_kick(ep);
	kref_put(&ep->refs, afd_release);
}

/* Tries a request in the caller. What would block waits in the queue, when it may. */
static NTSTATUS afd_begin(struct gb_afd *ep, enum afd_queue q, struct gb_afd_request *r, afd_try_fn first, bool may_wait, u64 *info)
{
	NTSTATUS st = STATUS_PENDING;

	r->ep = ep;
	atomic_inc(&ep->interest); /* before the try: a wake-up in between must not get lost */
	mutex_lock(&ep->lock);
	if (ep->closed)
		st = STATUS_CANCELLED;
	else if (q == AFD_Q_CONNECT || list_empty(&ep->queue[q]))
		st = first(ep, r, info);
	if (st == STATUS_PENDING && !may_wait)
		st = r->moved ? STATUS_SUCCESS : AFD_NOT_READY; /* a part has been moved */
	if (st == STATUS_PENDING) {
		list_add_tail(&r->node, &ep->queue[q]);
		r->queued = true;
	}
	/* What the program just did enables the events of WSAEventSelect again. */
	if (q == AFD_Q_RECEIVE)
		ep->select_told &= ~(AFD_READABLE | AFD_URGENT);
	else if (q == AFD_Q_SEND && st != STATUS_SUCCESS)
		ep->select_told &= ~AFD_WRITABLE;
	else if (q == AFD_Q_ACCEPT)
		ep->select_told &= ~AFD_ACCEPTABLE;
	afd_tell_select(ep);
	mutex_unlock(&ep->lock);
	if (st != STATUS_PENDING)
		atomic_dec(&ep->interest);
	return st;
}

unsigned int gb_afd_cancel(struct gb_afd *ep, bool (*match)(struct gb_afd_request *r, void *arg), void *arg)
{
	struct gb_afd_request *r, *next;
	unsigned int count = 0;
	bool aborted;
	LIST_HEAD(over);
	int q;

	mutex_lock(&afd_poll_lock);
	mutex_lock(&ep->lock);
	aborted = ep->closed && ep->connected && ep->type == SOCK_STREAM;
	for (q = 0; q < AFD_QUEUES; q++) {
		list_for_each_entry_safe(r, next, &ep->queue[q], node) {
			if (match && !match(r, arg))
				continue;
			list_del(&r->node);
			if (q == AFD_Q_CONNECT)
				afd_give_up_connect(ep, -EINTR);
			if (r->poll) {
				r->poll->attached = false;
				afd_poll_detach(r->poll);
			}
			afd_ends(r, aborted && (q == AFD_Q_RECEIVE || q == AFD_Q_SEND) ? AFD_ABORTED : STATUS_CANCELLED,
				 r->poll ? sizeof(r->poll->head) : 0, &over);
			count++;
		}
	}
	mutex_unlock(&ep->lock);
	list_for_each_entry(r, &ep->connects, begun) {
		if (match && !match(r, arg))
			continue;
		mutex_lock(&r->ep->lock);
		if (r->queued) {
			list_del(&r->node);
			afd_give_up_connect(r->ep, -EINTR);
			afd_ends(r, STATUS_CANCELLED, 0, &over);
			count++;
		}
		mutex_unlock(&r->ep->lock);
	}
	mutex_unlock(&afd_poll_lock);
	afd_tell(&over);
	return count;
}

/* ---- Polls ---- */

/* afd_poll_lock is held. What is ready moves to the front; how many that is */
static u32 afd_poll_look(struct afd_poll *p)
{
	u32 i, ready = 0;

	for (i = 0; i < p->watching; i++) {
		struct afd_poll_item e = p->items[i];
		struct gb_afd *ep = p->watch[i].ep;
		u32 now;

		mutex_lock(&ep->lock);
		now = afd_ready(ep, &e.status);
		mutex_unlock(&ep->lock);
		e.mask = now & (e.mask | AFD_CLOSED);
		if (e.mask)
			p->items[ready++] = e;
	}
	return ready;
}

static void afd_poll_free(struct kref *refs)
{
	struct afd_poll *p = container_of(refs, struct afd_poll, refs);
	u32 i;

	for (i = 0; i < p->watching; i++)
		gb_ob_dereference(p->watch[i].ref);
	kvfree(p->watch);
	kvfree(p->items);
	kfree(p);
}

/* afd_poll_lock is held. The sockets no longer know the poll; its request is still in the queue of its file. */
static void afd_poll_detach(struct afd_poll *p)
{
	u32 i;

	for (i = 0; i < p->watching; i++) {
		if (list_empty(&p->watch[i].node))
			continue;
		list_del_init(&p->watch[i].node);
		atomic_dec(&p->watch[i].ep->interest);
	}
}

/* Ends a poll that waits, with the first @ready items. afd_poll_lock is held. */
static u32 afd_poll_item_bytes(const struct afd_poll *p)
{
	return p->r->narrow ? gb_wow64_size("hdd") : sizeof(p->items[0]);
}

/* The items of the answer take the form of the program, each in the place of the wider one. */
static void afd_poll_pack(struct afd_poll *p, u32 ready)
{
	const u32 bytes = afd_poll_item_bytes(p);
	struct afd_poll_item item;
	u32 i;

	for (i = 0; p->r->narrow && i < ready; i++) {
		item = p->items[i];
		gb_wow64_narrow((u8 *)p->items + i * bytes, &item, "hdd");
	}
}

static void afd_poll_end(struct afd_poll *p, NTSTATUS st, u32 ready, struct list_head *over)
{
	struct gb_afd_request *r = p->r;
	const u32 bytes = sizeof(p->head) + ready * afd_poll_item_bytes(p);

	afd_poll_detach(p);
	if (!p->attached)
		return;
	p->attached = false;
	p->head.count = ready;
	afd_poll_pack(p, ready);
	if (!gb_ps_write_memory(r->mm, r->out, &p->head, sizeof(p->head)) ||
	    !gb_ps_write_memory(r->mm, r->out + sizeof(p->head), p->items, bytes - sizeof(p->head)))
		st = STATUS_ACCESS_VIOLATION;
	mutex_lock(&r->ep->lock);
	list_del(&r->node);
	mutex_unlock(&r->ep->lock);
	afd_ends(r, st, st == STATUS_ACCESS_VIOLATION ? 0 : bytes, over);
}

static void afd_run_polls(struct gb_afd *ep)
{
	struct afd_watch *w, *next;
	LIST_HEAD(over);

	if (list_empty_careful(&ep->watchers))
		return;
	mutex_lock(&afd_poll_lock);
again:
	list_for_each_entry_safe(w, next, &ep->watchers, node) {
		const u32 ready = afd_poll_look(w->poll);

		if (ready) {
			afd_poll_end(w->poll, STATUS_SUCCESS, ready, &over);
			goto again; /* one poll can have the socket twice */
		}
	}
	mutex_unlock(&afd_poll_lock);
	afd_tell(&over);
}

static void afd_poll_late(struct work_struct *work)
{
	struct afd_poll *p = container_of(to_delayed_work(work), struct afd_poll, timer);
	LIST_HEAD(over);

	mutex_lock(&afd_poll_lock);
	afd_poll_end(p, STATUS_TIMEOUT, 0, &over);
	mutex_unlock(&afd_poll_lock);
	afd_tell(&over);
	kref_put(&p->refs, afd_poll_free);
}

/* The request that a poll belongs to is over */
static void afd_poll_done(struct afd_poll *p)
{
	mutex_lock(&afd_poll_lock);
	p->attached = false;
	afd_poll_detach(p);
	mutex_unlock(&afd_poll_lock);
	if (cancel_delayed_work(&p->timer))
		kref_put(&p->refs, afd_poll_free);
	kref_put(&p->refs, afd_poll_free);
}

static NTSTATUS afd_poll(struct gb_afd *file, struct gb_afd_request *r, const void __user *in, u32 len, void __user *out, u32 size,
			 u64 *info)
{
	struct afd_poll *p = kzalloc(sizeof(*p), GFP_KERNEL_ACCOUNT);
	NTSTATUS st = STATUS_INVALID_PARAMETER;
	ktime_t deadline;
	u32 i, n, ready;
	s64 left;

	if (!p)
		return STATUS_INSUFFICIENT_RESOURCES;
	kref_init(&p->refs);
	p->r = r;
	INIT_DELAYED_WORK(&p->timer, afd_poll_late);
	if (len < sizeof(p->head))
		goto refuse;
	st = STATUS_ACCESS_VIOLATION;
	if (copy_from_user(&p->head, in, sizeof(p->head)))
		goto refuse;
	n = p->head.count;
	st = STATUS_INVALID_PARAMETER;
	if (!n || n > AFD_MAX_HANDLES || len < sizeof(p->head) + n * afd_poll_item_bytes(p) ||
	    size < sizeof(p->head) + n * afd_poll_item_bytes(p))
		goto refuse;
	st = STATUS_INSUFFICIENT_RESOURCES;
	p->items = kvmalloc_array(n, sizeof(p->items[0]), GFP_KERNEL_ACCOUNT);
	p->watch = kvcalloc(n, sizeof(p->watch[0]), GFP_KERNEL_ACCOUNT);
	if (!p->items || !p->watch)
		goto refuse;
	st = STATUS_ACCESS_VIOLATION;
	if (copy_from_user(p->items, in + sizeof(p->head), n * afd_poll_item_bytes(p)))
		goto refuse;
	for (i = n; r->narrow && i--;) { /* from the last one on, because they get wider */
		struct afd_poll_item item;

		gb_wow64_widen(&item, (u8 *)p->items + i * afd_poll_item_bytes(p), "hdd");
		p->items[i] = item;
	}
	for (i = 0; i < n; i++) {
		struct afd_watch *w = &p->watch[i];

		INIT_LIST_HEAD(&w->node);
		w->poll = p;
		/* a file without a socket will do, it never gets ready */
		st = gb_file_afd_get((HANDLE)(uintptr_t)p->items[i].handle, &w->ref, &w->ep);
		if (!NT_SUCCESS(st))
			goto refuse;
		p->watching++;
	}
	r->ep = file;
	r->out = (u64)(uintptr_t)out;
	mutex_lock(&afd_poll_lock);
	for (i = 0; i < n; i++) {
		atomic_inc(&p->watch[i].ep->interest);
		list_add_tail(&p->watch[i].node, &p->watch[i].ep->watchers);
	}
	ready = afd_poll_look(p);
	if (!ready && gb_ke_compute_deadline(p->head.timeout, &deadline)) {
		left = ktime_to_ns(ktime_sub(deadline, ktime_get()));
		r->poll = p;
		p->attached = true;
		atomic_inc(&file->interest);
		mutex_lock(&file->lock);
		list_add_tail(&r->node, &file->queue[AFD_Q_OTHER]);
		mutex_unlock(&file->lock);
		if (left < (s64)jiffies_to_nsecs(MAX_JIFFY_OFFSET)) {
			kref_get(&p->refs);
			queue_delayed_work(afd_workers, &p->timer, nsecs_to_jiffies64(max(left, 0LL)) + 1);
		}
		mutex_unlock(&afd_poll_lock);
		return STATUS_PENDING;
	}
	afd_poll_detach(p);
	mutex_unlock(&afd_poll_lock);
	p->head.count = ready;
	afd_poll_pack(p, ready);
	st = STATUS_SUCCESS;
	if (copy_to_user(out, &p->head, sizeof(p->head)) ||
	    copy_to_user(out + sizeof(p->head), p->items, ready * afd_poll_item_bytes(p)))
		st = STATUS_ACCESS_VIOLATION;
	else
		*info = sizeof(p->head) + ready * afd_poll_item_bytes(p);
refuse:
	kref_put(&p->refs, afd_poll_free);
	return st;
}

/* ---- WSAEventSelect ---- */

/*
 * The socket's lock is held. Each event is told once, until the program does what enables it again. More data
 * than before is an event of its own.
 */
static void afd_tell_select(struct gb_afd *ep)
{
	NTSTATUS status;
	u32 now, there;

	if (!ep->select_event)
		return;
	now = afd_ready(ep, &status) & ep->select_mask;
	there = now & AFD_READABLE && !ep->listening ? afd_bytes_there(ep) : 0;
	if (there > ep->select_there)
		ep->select_told &= ~AFD_READABLE;
	ep->select_there = there;
	now &= ~ep->select_told;
	if (now) {
		ep->select_told |= now;
		ep->select_new |= now;
		gb_ke_set_event(ep->select_event);
	}
}

static NTSTATUS afd_event_select(struct gb_afd *ep, const void __user *in, u32 len, bool narrow)
{
	struct { u64 event; u32 events, pad; } q;
	PVOID event = NULL;
	NTSTATUS st;

	st = afd_get(&q, offsetof(typeof(q), pad), in, len, "hd", narrow);
	if (!NT_SUCCESS(st))
		return st;
	if (q.event && q.events) {
		st = gb_ob_reference_granted((HANDLE)(uintptr_t)q.event, gb_ke_event_type, 2U /* EVENT_MODIFY_STATE */, &event);
		if (!NT_SUCCESS(st))
			return st;
		atomic_inc(&ep->interest);
	}
	mutex_lock(&ep->lock);
	swap(event, *(PVOID *)&ep->select_event);
	ep->select_mask = ep->select_event ? q.events : 0;
	ep->select_told = 0;
	ep->select_new = 0;
	ep->select_there = 0;
	afd_tell_select(ep);
	mutex_unlock(&ep->lock);
	if (event) {
		atomic_dec(&ep->interest);
		gb_ob_dereference(event);
	}
	return STATUS_SUCCESS;
}

static NTSTATUS afd_enum_events(struct gb_afd *ep, const void __user *in, u32 len, void __user *out, u32 size, u64 *info)
{
	struct { u32 events; NTSTATUS status[AFD_NUM_POLL_EVENTS]; } answer = {};
	PVOID event = NULL;
	NTSTATUS status;
	u32 i;

	/* The input buffer is not a buffer: it is the handle of an event to reset. */
	if (!len && in) {
		status = gb_ob_reference_granted((HANDLE)(uintptr_t)in, gb_ke_event_type, 2U, &event);
		if (!NT_SUCCESS(status))
			return status;
	}
	mutex_lock(&ep->lock);
	afd_tell_select(ep); /* what the worker has not seen yet belongs to this answer, too */
	if (event)
		gb_ke_reset_event((PKEVENT)event);
	(void)afd_ready(ep, &status);
	answer.events = ep->select_new;
	ep->select_new = 0;
	mutex_unlock(&ep->lock);
	if (event)
		gb_ob_dereference(event);
	for (i = 0; i < AFD_NUM_POLL_EVENTS; i++)
		if (answer.events & BIT(i) & AFD_CONNECT_FAILED)
			answer.status[i] = status;
	return afd_put(out, size, &answer, sizeof(answer), info);
}

/* ---- Options ---- */

struct afd_option {
	u32 level, code;
	int linux_level, linux_code; /* 0: kept for the program, it changes nothing here */
	u32 standard;                /* what Windows says when nobody has set it */
	u8 bytes;
	u8 type;                     /* the only kind of socket that has it, or 0 */
};

#define WIN_SO_REUSE_UNICASTPORT  0x3007U
#define WIN_IP_HDRINCL            2U
#define WIN_IP_MULTICAST_IF       9U
#define WIN_ADD_MEMBERSHIP        12U
#define WIN_DROP_MEMBERSHIP       13U
#define WIN_IP_DONTFRAGMENT       14U
#define WIN_UNICAST_IF            31U
#define WIN_MCAST_JOIN_GROUP      41U
#define WIN_MCAST_LEAVE_GROUP     42U
#define WIN_IP_MTU_DISCOVER       71U
#define WIN_IP_MTU                73U
#define WIN_TCP_MAXSEG            4U
#define WIN_TCP_TIMESTAMPS        10U
#define WIN_UDP_CHECKSUM_COVERAGE 20U

static const struct afd_option afd_options[] = {
	{ WIN_SOL_SOCKET, 0x0008, SOL_SOCKET, SO_KEEPALIVE, 0, 1 }, { WIN_SOL_SOCKET, 0x0100, SOL_SOCKET, SO_OOBINLINE, 0, 1 },
	{ WIN_SOL_SOCKET, 0x0020, SOL_SOCKET, SO_BROADCAST, 1, 1, SOCK_DGRAM },
	{ WIN_SOL_SOCKET, 0x0004, 0, 0, 0, 1 },      /* SO_REUSEADDR: the bind says it again */
	{ WIN_SOL_SOCKET, 0xfffffffbU, 0, 0, 0, 1 }, /* SO_EXCLUSIVEADDRUSE: so does this one */
	{ WIN_SOL_SOCKET, 0x0010, 0, 0, 0, 1 },      /* SO_DONTROUTE: Windows takes no notice of it either */
	{ WIN_SOL_SOCKET, 0x3002, 0, 0, 0, 1 },      /* SO_CONDITIONAL_ACCEPT */
	{ WIN_SOL_SOCKET, 0x3005, 0, 0, 0, 4 },      /* SO_RANDOMIZE_PORT */
	{ WIN_SOL_SOCKET, 0x3006, 0, 0, 0, 1 },      /* SO_PORT_SCALABILITY */
	{ WIN_SOL_SOCKET, 0x3008, 0, 0, 0, 1 },      /* SO_REUSE_MULTICASTPORT */
	{ IPPROTO_TCP, 1, IPPROTO_TCP, TCP_NODELAY, 0, 1 }, { IPPROTO_TCP, 3, IPPROTO_TCP, TCP_KEEPIDLE, 7200, 4 },
	{ IPPROTO_TCP, 16, IPPROTO_TCP, TCP_KEEPCNT, 10, 4 }, { IPPROTO_TCP, 17, IPPROTO_TCP, TCP_KEEPINTVL, 1, 4 },
	{ IPPROTO_TCP, 2, 0, 0, 0, 1 }, { IPPROTO_TCP, 5, 0, 0, 0, 4 }, /* TCP_EXPEDITED_1122, TCP_MAXRT */
	{ IPPROTO_TCP, 6, 0, 0, 1, 1 }, { IPPROTO_TCP, 7, 0, 0, 0, 1 }, /* TCP_STDURG, TCP_NOURG */
	{ IPPROTO_TCP, WIN_TCP_TIMESTAMPS, 0, 0, 0, 1 }, { IPPROTO_TCP, 15, 0, 0, 0, 1 }, /* TCP_FASTOPEN */
	{ IPPROTO_TCP, 9, 0, 0, 0, 1 }, { IPPROTO_TCP, 12, 0, 0, 0, 4 },  /* TCP_NOSYNRETRIES, TCP_CONGESTION_ALGORITHM */
	{ IPPROTO_TCP, 13, 0, 0, 0, 1 }, { IPPROTO_TCP, 18, 0, 0, 0, 1 }, /* TCP_DELAY_FIN_ACK, TCP_FAIL_CONNECT_ON_ICMP_ERROR */
	{ IPPROTO_TCP, 14, IPPROTO_TCP, TCP_USER_TIMEOUT, 0, 4 },         /* TCP_MAXRTMS: how long to send again without an answer */
	{ IPPROTO_UDP, 1, SOL_SOCKET, SO_NO_CHECK, 0, 1 }, { IPPROTO_UDP, WIN_UDP_SEND_SIZE, IPPROTO_UDP, UDP_SEGMENT, 0, 4 },
	{ IPPROTO_UDP, 3, 0, 0, 0, 4 },              /* UDP_RECV_MAX_COALESCED_SIZE: it may join datagrams, but need not */
	{ IPPROTO_IP, WIN_IP_TOS, IPPROTO_IP, IP_TOS, 0, 4 }, { IPPROTO_IP, WIN_IP_TTL, IPPROTO_IP, IP_TTL, AFD_HOPS, 4 },
	{ IPPROTO_IP, WIN_IP_MULTICAST_IF, IPPROTO_IP, IP_MULTICAST_IF, 0, 4 },
	{ IPPROTO_IP, 10, IPPROTO_IP, IP_MULTICAST_TTL, 1, 4 }, { IPPROTO_IP, 11, IPPROTO_IP, IP_MULTICAST_LOOP, 1, 4 },
	{ IPPROTO_IP, WIN_ADD_MEMBERSHIP, IPPROTO_IP, IP_ADD_MEMBERSHIP, 0, 4 },
	{ IPPROTO_IP, WIN_DROP_MEMBERSHIP, IPPROTO_IP, IP_DROP_MEMBERSHIP, 0, 4 },
	{ IPPROTO_IP, WIN_MCAST_JOIN_GROUP, IPPROTO_IP, MCAST_JOIN_GROUP, 0, 4 },
	{ IPPROTO_IP, WIN_MCAST_LEAVE_GROUP, IPPROTO_IP, MCAST_LEAVE_GROUP, 0, 4 },
	{ IPPROTO_IP, WIN_PKTINFO, IPPROTO_IP, IP_PKTINFO, 0, 4 }, { IPPROTO_IP, WIN_HOPLIMIT, IPPROTO_IP, IP_RECVTTL, 0, 4 },
	{ IPPROTO_IP, WIN_RECVTOS, IPPROTO_IP, IP_RECVTOS, 0, 4 }, { IPPROTO_IP, WIN_ECN, IPPROTO_IP, IP_RECVTOS, 0, 4 },
	{ IPPROTO_IP, 22, 0, 0, 1, 4 },              /* IP_RECEIVE_BROADCAST */
	{ IPPROTO_IP, WIN_UNICAST_IF, IPPROTO_IP, IP_UNICAST_IF, 0, 4 },
	{ IPPROTO_IPV6, 4, IPPROTO_IPV6, IPV6_UNICAST_HOPS, AFD_HOPS, 4 }, { IPPROTO_IPV6, 9, IPPROTO_IPV6, IPV6_MULTICAST_IF, 0, 4 },
	{ IPPROTO_IPV6, 10, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, 1, 4 }, { IPPROTO_IPV6, 11, IPPROTO_IPV6, IPV6_MULTICAST_LOOP, 1, 4 },
	{ IPPROTO_IPV6, WIN_ADD_MEMBERSHIP, IPPROTO_IPV6, IPV6_ADD_MEMBERSHIP, 0, 4 },
	{ IPPROTO_IPV6, WIN_DROP_MEMBERSHIP, IPPROTO_IPV6, IPV6_DROP_MEMBERSHIP, 0, 4 },
	{ IPPROTO_IPV6, WIN_MCAST_JOIN_GROUP, IPPROTO_IPV6, MCAST_JOIN_GROUP, 0, 4 },
	{ IPPROTO_IPV6, WIN_MCAST_LEAVE_GROUP, IPPROTO_IPV6, MCAST_LEAVE_GROUP, 0, 4 },
	{ IPPROTO_IPV6, WIN_PKTINFO, IPPROTO_IPV6, IPV6_RECVPKTINFO, 0, 4 },
	{ IPPROTO_IPV6, WIN_HOPLIMIT, IPPROTO_IPV6, IPV6_RECVHOPLIMIT, 0, 4 },
	{ IPPROTO_IPV6, WIN_RECVTOS, IPPROTO_IPV6, IPV6_RECVTCLASS, 0, 4 },
	{ IPPROTO_IPV6, WIN_ECN, IPPROTO_IPV6, IPV6_RECVTCLASS, 0, 4 },
	{ IPPROTO_IPV6, 27, IPPROTO_IPV6, IPV6_V6ONLY, 1, 4 }, { IPPROTO_IPV6, WIN_IPV6_TCLASS, IPPROTO_IPV6, IPV6_TCLASS, 0, 4 },
	{ IPPROTO_IPV6, WIN_UNICAST_IF, IPPROTO_IPV6, IPV6_UNICAST_IF, 0, 4 },
};

static u32 *afd_kept_option(struct gb_afd *ep, u32 level, u32 code, bool make)
{
	u32 i;

	for (i = 0; i < ep->kept; i++)
		if (ep->option[i].level == level && ep->option[i].code == code)
			return &ep->option[i].value;
	if (!make || ep->kept == AFD_KEPT_OPTIONS)
		return NULL;
	ep->option[ep->kept] = (struct afd_option_value){ level, code, 0 };
	return &ep->option[ep->kept++].value;
}

static NTSTATUS afd_find_option(struct gb_afd *ep, u32 level, u32 code, const struct afd_option **found)
{
	size_t i;

	for (i = 0; i < ARRAY_SIZE(afd_options); i++) {
		*found = &afd_options[i];
		if ((*found)->level == level && (*found)->code == code)
			return (*found)->type && (*found)->type != ep->type ? STATUS_NOT_SUPPORTED : STATUS_SUCCESS;
	}
	if ((level == IPPROTO_IP && code == WIN_IP_HDRINCL) || (level == IPPROTO_UDP && code == WIN_UDP_CHECKSUM_COVERAGE))
		return STATUS_INVALID_PARAMETER;
	return level == WIN_SOL_SOCKET || level == IPPROTO_IP || level == IPPROTO_IPV6 || level == IPPROTO_TCP || level == IPPROTO_UDP ?
		STATUS_NOT_SUPPORTED : STATUS_INVALID_PARAMETER;
}

/* An address of the form 0.0.0.n means the card with the number n. */
static bool afd_is_card(__be32 address)
{
	return address && ipv4_is_zeronet(address);
}

/* Options with a structure or a number that the two systems write differently */
static int afd_set_translated(struct gb_afd *ep, const struct afd_option *o, u8 *data, u32 bytes)
{
	struct ip_mreqn group = {};
	struct ip_mreq asked;
	__be32 word;
	u32 value;

	memcpy(&word, data, sizeof(word));
	if (o->level == IPPROTO_IP && (o->code == WIN_ADD_MEMBERSHIP || o->code == WIN_DROP_MEMBERSHIP) && bytes >= sizeof(asked)) {
		memcpy(&asked, data, sizeof(asked));
		if (!afd_is_card(asked.imr_interface.s_addr))
			return afd_set_linux(ep, o->linux_level, o->linux_code, data, bytes);
		group.imr_multiaddr = asked.imr_multiaddr;
		group.imr_ifindex = ntohl(asked.imr_interface.s_addr);
		return afd_set_linux(ep, o->linux_level, o->linux_code, &group, sizeof(group));
	}
	if (o->level == IPPROTO_IP && o->code == WIN_IP_MULTICAST_IF && afd_is_card(word)) {
		group.imr_ifindex = ntohl(word);
		return afd_set_linux(ep, o->linux_level, o->linux_code, &group, sizeof(group));
	}
	if ((o->code == WIN_MCAST_JOIN_GROUP || o->code == WIN_MCAST_LEAVE_GROUP) && bytes >= sizeof(struct group_req)) {
		struct group_req *q = (struct group_req *)data;

		if (q->gr_group.ss_family == WIN_AF_INET6)
			q->gr_group.ss_family = AF_INET6;
		return afd_set_linux(ep, o->linux_level, o->linux_code, q, sizeof(*q));
	}
	if (o->code == WIN_RECVTOS || o->code == WIN_ECN) { /* two options that are one on Linux */
		value = word || afd_wants(ep, o->level, o->code == WIN_ECN ? WIN_RECVTOS : WIN_ECN);
		return afd_set_linux(ep, o->linux_level, o->linux_code, &value, sizeof(value));
	}
	if (o->level == IPPROTO_IPV6 && o->code == WIN_UNICAST_IF) {
		word = htonl((__force u32)word);
		return afd_set_linux(ep, o->linux_level, o->linux_code, &word, sizeof(word));
	}
	if (bytes < sizeof(value)) { /* one byte is enough for a "yes" */
		value = 0;
		memcpy(&value, data, bytes);
		return afd_set_linux(ep, o->linux_level, o->linux_code, &value, sizeof(value));
	}
	return afd_set_linux(ep, o->linux_level, o->linux_code, data, bytes);
}

static int afd_set_fragments(struct gb_afd *ep, int how)
{
	return ep->linux_family == AF_INET6 ? afd_set_linux(ep, IPPROTO_IPV6, IPV6_MTU_DISCOVER, &how, sizeof(how)) :
					      afd_set_linux(ep, IPPROTO_IP, IP_MTU_DISCOVER, &how, sizeof(how));
}

/* @data has room for a whole word, zero behind the @bytes of the program */
static NTSTATUS afd_set_option(struct gb_afd *ep, u32 level, u32 code, u8 *data, u32 bytes)
{
	/* IP_PMTUDISC_NOT_SET, DO, DONT and PROBE of Winsock */
	static const int discover[] = { IP_PMTUDISC_WANT, IP_PMTUDISC_DO, IP_PMTUDISC_DONT, IP_PMTUDISC_PROBE };
	const bool ip = level == IPPROTO_IP || level == IPPROTO_IPV6;
	const struct afd_option *o;
	u32 value, *kept;
	NTSTATUS st;
	int err = 0, yes;

	if (!bytes)
		return STATUS_INVALID_PARAMETER;
	memcpy(&value, data, sizeof(value));
	if (level == WIN_SOL_SOCKET && code == WIN_SO_REUSE_UNICASTPORT) {
		/* The port is chosen by the connect, so many connections can share one. */
		yes = !!value;
		return ep->linux_family != AF_INET ? STATUS_SUCCESS :
			afd_error(afd_set_linux(ep, IPPROTO_IP, IP_BIND_ADDRESS_NO_PORT, &yes, sizeof(yes)));
	}
	if (ip && code == WIN_IP_DONTFRAGMENT) {
		err = afd_set_fragments(ep, value ? IP_PMTUDISC_DO : IP_PMTUDISC_DONT);
	} else if (ip && code == WIN_IP_MTU_DISCOVER) {
		if (value >= ARRAY_SIZE(discover) || afd_wants(ep, level, WIN_IP_DONTFRAGMENT)) /* one or the other */
			return STATUS_INVALID_PARAMETER;
		err = afd_set_fragments(ep, discover[value]);
	} else {
		st = afd_find_option(ep, level, code, &o);
		if (!NT_SUCCESS(st))
			return st;
		if (level == IPPROTO_TCP && code == WIN_TCP_TIMESTAMPS && ep->connected)
			return AFD_WRONG_STATE;
		if (o->linux_code)
			err = afd_set_translated(ep, o, data, bytes);
		if (level == IPPROTO_IP && code == WIN_UNICAST_IF)
			value = ntohl((__force __be32)value); /* a program gets the other order back */
	}
	if (err)
		return afd_error(err);
	kept = afd_kept_option(ep, level, code, true);
	if (kept)
		*kept = value;
	return STATUS_SUCCESS;
}

static NTSTATUS afd_get_option(struct gb_afd *ep, u32 level, u32 code, u32 *value, u32 *bytes)
{
	const u32 *kept = afd_kept_option(ep, level, code, false);
	const bool ip = level == IPPROTO_IP || level == IPPROTO_IPV6;
	const struct afd_option *o;
	struct dst_entry *dst;
	NTSTATUS st;

	*value = kept ? *kept : 0;
	*bytes = sizeof(*value);
	if (level == WIN_SOL_SOCKET && code == WIN_SO_REUSE_UNICASTPORT) {
		*bytes = 1;
		return STATUS_SUCCESS;
	}
	if (ip && (code == WIN_IP_DONTFRAGMENT || code == WIN_IP_MTU_DISCOVER))
		return STATUS_SUCCESS;
	if (ip && code == WIN_IP_MTU) {
		dst = ep->connected ? sk_dst_get(ep->sock->sk) : NULL;
		if (!dst)
			return AFD_NOT_CONNECTED;
		*value = dst_mtu(dst);
		dst_release(dst);
		return STATUS_SUCCESS;
	}
	if (level == IPPROTO_TCP && code == WIN_TCP_MAXSEG && ep->type == SOCK_STREAM) {
		*value = READ_ONCE(tcp_sk(ep->sock->sk)->mss_cache);
		return STATUS_SUCCESS;
	}
	st = afd_find_option(ep, level, code, &o);
	if (!NT_SUCCESS(st))
		return st;
	*bytes = o->bytes;
	if (!kept)
		*value = o->standard;
	return STATUS_SUCCESS;
}

/* TRANSPORT_IOCTL: https://ntdoc.m417z.com/afd_tl_io_control_info */
/*
 * Wishes of a program about its connection, with the least size of what comes with them. Linux decides for
 * itself about all but one of them: how fast it begins, when it acknowledges, on which processor it works.
 */
static const struct {
	u32 code, bytes;
	int type;
} afd_wishes[] = {
	{ 0x98000010U, 1, SOCK_STREAM }, /* SIO_LOOPBACK_FAST_PATH */
	{ 0x98000011U, 4, SOCK_STREAM }, /* SIO_TCP_INITIAL_RTO */
	{ 0x98000016U, 4, SOCK_STREAM }, /* SIO_TCP_SET_ICW */
	{ 0x98000017U, 1, SOCK_STREAM }, /* SIO_TCP_SET_ACK_FREQUENCY */
	{ 0x98000018U, 4, SOCK_STREAM }, /* SIO_SET_PRIORITY_HINT */
	{ 0x98000012U, 0, SOCK_STREAM }, /* AFD_BROKER_SOCKET */
	{ 0x98000015U, 2, SOCK_DGRAM },	 /* SIO_CPU_AFFINITY */
	/* Windows has these, too: */
	{ 0x98000013U, 0, 0 },		 /* SIO_APPLY_TRANSPORT_SETTING */
	{ 0x98000014U, 0, 0 },		 /* SIO_QUERY_TRANSPORT_SETTING */
	{ 0xd8000027U, 0, 0 },		 /* SIO_TCP_INFO */
};
#define AFD_INITIAL_RTO     0x98000011U
#define AFD_BROKER_SOCKET   0x98000012U
#define AFD_SYN_DEFAULT     0U    /* TCP_INITIAL_RTO_DEFAULT_MAX_SYN_RETRANSMISSIONS */
#define AFD_SYN_UNSPECIFIED 0xffU
#define AFD_SYN_NONE        0xfeU
#define AFD_SYN_MOST        127   /* MAX_TCP_SYNCNT of Linux */

/* O:- D:(A;;0xf003f;;;LS)(A;;0xf003f;;;NS)(A;;0xf003f;;;SY)(A;;0xf003f;;;BA), as Windows' TCP has it */
static const u8 afd_system_only[] = {
	1, 0, 0x04, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 20, 0, 0, 0,
	2, 0, 92, 0, 4, 0, 0, 0,
	0, 0, 20, 0, 0x3f, 0, 0x0f, 0, 1, 1, 0, 0, 0, 0, 0, 5, 19, 0, 0, 0,
	0, 0, 20, 0, 0x3f, 0, 0x0f, 0, 1, 1, 0, 0, 0, 0, 0, 5, 20, 0, 0, 0,
	0, 0, 20, 0, 0x3f, 0, 0x0f, 0, 1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0,
	0, 0, 24, 0, 0x3f, 0, 0x0f, 0, 1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2, 0, 0,
};
#define AFD_WRITE_DATA 2U
static struct gb_se_captured_sd *afd_system_sd;

/*
 * The network connection broker names itself with this request. It would hear of connections that wake the PC
 * from its sleep with a live network. Linux has no such state, so there is nothing to tell. When it was
 * refused, the service ended, and was started again three times each second.
 */
static NTSTATUS afd_broker_socket(void)
{
	static const struct gb_generic_mapping map = { 0x120089, 0x120116, 0x1200a0, 0x1f01ff };

	return NT_SUCCESS(gb_se_check_state_sd(afd_system_sd, AFD_WRITE_DATA, &map)) ? STATUS_SUCCESS :
										       STATUS_ACCESS_DENIED;
}

static NTSTATUS afd_wish(struct gb_afd *ep, u32 code, const u8 *data, u64 bytes)
{
	size_t i;
	int n;

	for (i = 0; i < ARRAY_SIZE(afd_wishes) && afd_wishes[i].code != code; i++)
		;
	if (i == ARRAY_SIZE(afd_wishes))
		return STATUS_INVALID_PARAMETER;
	if (afd_wishes[i].type != ep->type)
		return STATUS_NOT_SUPPORTED;
	if (bytes < afd_wishes[i].bytes)
		return STATUS_BUFFER_TOO_SMALL;
	if (code == AFD_BROKER_SOCKET)
		return afd_broker_socket();
	if (code != AFD_INITIAL_RTO)
		return STATUS_SUCCESS;
	/* TCP_INITIAL_RTO_PARAMETERS: milliseconds, which Linux does not let us choose, and how often to try again */
	if (ep->connected || ep->connecting)
		return AFD_WRONG_STATE;
	n = data[2];
	if (n == AFD_SYN_DEFAULT || n == AFD_SYN_UNSPECIFIED)
		return STATUS_SUCCESS;
	n = n == AFD_SYN_NONE ? 1 : min(n, AFD_SYN_MOST); /* Linux tries at least once more */
	return afd_error(afd_set_linux(ep, IPPROTO_TCP, TCP_SYNCNT, &n, sizeof(n)));
}

#define AFD_RESERVE_PORTS   0x98000064U /* SIO_ACQUIRE_PORT_RESERVATION */
#define AFD_RELEASE_PORTS   0x98000065U
#define AFD_ASSOCIATE_PORTS 0x98000066U

/* The socket's lock is held. */
static NTSTATUS afd_reserved_ports(struct gb_afd *ep, u32 code, const u8 *data, u64 bytes, struct gb_ports *out, u32 room, u32 *out_bytes)
{
	const bool reserve = code == AFD_RESERVE_PORTS;
	u16 want[2], first, count;
	NTSTATUS st;
	u64 token;

	if (bytes < (reserve ? sizeof(want) : sizeof(token)) || (reserve && room < sizeof(*out)))
		return STATUS_BUFFER_TOO_SMALL;
	if (reserve) {
		memcpy(want, data, sizeof(want));
		st = gb_ports_reserve(ep, ep->type, ntohs((__force __be16)want[0]), want[1], out);
		*out_bytes = NT_SUCCESS(st) ? sizeof(*out) : 0;
		return st;
	}
	memcpy(&token, data, sizeof(token));
	if (code == AFD_RELEASE_PORTS)
		return gb_ports_release(ep->type, token);
	if (ep->bound)
		return AFD_ALREADY_BOUND;
	if (!gb_ports_find(ep->type, token, &first, &count))
		return STATUS_INVALID_PARAMETER;
	ep->ports = token;
	return STATUS_SUCCESS;
}

/* What can come back */
union afd_answer {
	u32 value;
	struct gb_ports ports;
};

/* The socket's lock is held. @data is aligned and has room for a whole word. */
static NTSTATUS afd_ask_socket(struct gb_afd *ep, u32 type, u32 level, u32 code, u8 *data, u64 bytes, union afd_answer *answer, u64 room,
			       u32 *value_bytes)
{
	u32 v[3], *value = &answer->value;
	NTSTATUS st;
	int n;

	*value_bytes = 0;
	if (type == GB_AFD_SET_OPTION)
		return afd_set_option(ep, level, code, data, (u32)bytes);
	if (type == GB_AFD_GET_OPTION)
		return afd_get_option(ep, level, code, value, value_bytes);
	if (type != GB_AFD_IOCTL)
		return STATUS_NOT_SUPPORTED;
	if (code == 0x8004667eU) { /* FIONBIO */
		memcpy(value, data, sizeof(*value));
		ep->nonblocking = !!*value;
		return STATUS_SUCCESS;
	}
	if (code == 0x4004667fU) { /* FIONREAD */
		*value = afd_bytes_there(ep);
		*value_bytes = sizeof(*value);
		return STATUS_SUCCESS;
	}
	if (code == AFD_RESERVE_PORTS || code == AFD_RELEASE_PORTS || code == AFD_ASSOCIATE_PORTS)
		return afd_reserved_ports(ep, code, data, bytes, &answer->ports, (u32)min_t(u64, room, U32_MAX), value_bytes);
	if (code != 0x98000004U || bytes < sizeof(v))
		return afd_wish(ep, code, data, bytes);
	/* SIO_KEEPALIVE_VALS, in milliseconds */
	memcpy(v, data, sizeof(v));
	n = !!v[0];
	st = afd_error(afd_set_linux(ep, SOL_SOCKET, SO_KEEPALIVE, &n, sizeof(n)));
	n = clamp(DIV_ROUND_UP(v[1], MSEC_PER_SEC), 1U, 32767U);
	if (NT_SUCCESS(st) && v[0])
		st = afd_error(afd_set_linux(ep, IPPROTO_TCP, TCP_KEEPIDLE, &n, sizeof(n)));
	n = clamp(DIV_ROUND_UP(v[2], MSEC_PER_SEC), 1U, 32767U);
	if (NT_SUCCESS(st) && v[0])
		st = afd_error(afd_set_linux(ep, IPPROTO_TCP, TCP_KEEPINTVL, &n, sizeof(n)));
	return st;
}

static NTSTATUS afd_transport(struct gb_afd *ep, const void __user *in, u32 len, void __user *out, u32 size, bool narrow,
			      u64 *info)
{
	struct { u32 type, level, code; u8 endpoint, pad[3]; u64 data, bytes; } q;
	u8 data[sizeof(struct group_req)] __aligned(__alignof__(struct group_req)) = {};
	union afd_answer answer = {};
	u32 bytes;
	NTSTATUS st;

	st = afd_get(&q, sizeof(q), in, len, "ddddpp", narrow);
	if (!NT_SUCCESS(st))
		return st;
	if (unlikely(gb_trace_session))
		pr_info_ratelimited("glassbone[afd]: transport type=%u level=%x code=%x bytes=%llu\n", q.type, q.level, q.code, q.bytes);
	if (q.type == GB_AFD_IOCTL && q.code == 0xc8000019U) /* SIO_ADDRESS_LIST_SORT */
		return ep->win_family == WIN_AF_INET6 ?
			       gb_afd_sort_addresses(u64_to_user_ptr(q.data), q.bytes, out, size, narrow, info) :
			       STATUS_INVALID_PARAMETER;
	if (q.type != GB_AFD_GET_OPTION && q.bytes) {
		if (q.bytes > sizeof(data))
			return STATUS_NOT_SUPPORTED;
		if (copy_from_user(data, u64_to_user_ptr(q.data), q.bytes))
			return STATUS_ACCESS_VIOLATION;
	}
	mutex_lock(&ep->lock);
	st = afd_ask_socket(ep, q.type, q.level, q.code, data, q.bytes, &answer, size, &bytes);
	if (NT_SUCCESS(st) && bytes)
		st = afd_put(out, size, &answer, q.type == GB_AFD_GET_OPTION ? min(size, bytes) : bytes, info);
	mutex_unlock(&ep->lock);
	return st;
}

/* AFD_INFORMATION: a type and a value */
static NTSTATUS afd_information(struct gb_afd *ep, bool set, const void __user *in, u32 len, void __user *out, u32 size, u64 *info)
{
	struct { u32 type, pad; u64 value; } p;
	NTSTATUS st = STATUS_SUCCESS;
	int n;

	if (len < sizeof(p))
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(&p, in, sizeof(p)))
		return STATUS_ACCESS_VIOLATION;
	mutex_lock(&ep->lock);
	if (set) {
		n = min_t(u64, (u32)p.value, INT_MAX);
		switch (p.type) {
		case 0: /* AFD_INLINE_MODE */
			n = !!(u8)p.value;
			st = afd_error(afd_set_linux(ep, SOL_SOCKET, SO_OOBINLINE, &n, sizeof(n)));
			break;
		case 2: /* AFD_NONBLOCKING_MODE */
			ep->nonblocking = !!(u8)p.value;
			break;
		case 6: /* AFD_RECEIVE_WINDOW_SIZE */
			st = afd_error(afd_set_linux(ep, SOL_SOCKET, SO_RCVBUF, &n, sizeof(n)));
			break;
		case 7: /* AFD_SEND_WINDOW_SIZE */
			st = afd_error(afd_set_linux(ep, SOL_SOCKET, SO_SNDBUF, &n, sizeof(n)));
			break;
		case 11: /* AFD_REPORT_PORT_UNREACHABLE */
			ep->unreachable_ignored = !(u8)p.value;
			break;
		case 9: /* AFD_CIRCULAR_QUEUEING */
			break;
		default:
			st = STATUS_NOT_SUPPORTED;
		}
		mutex_unlock(&ep->lock);
		return st;
	}
	p.pad = 0;
	switch (p.type) {
	case 0: p.value = sock_flag(ep->sock->sk, SOCK_URGINLINE); break;
	case 2: p.value = ep->nonblocking; break;
	case 4: p.value = ep->type == SOCK_DGRAM ? 65507 : 65536; break; /* AFD_MAX_SEND_SIZE */
	case 5: p.value = !list_empty(&ep->queue[AFD_Q_SEND]); break;    /* AFD_SENDS_PENDING */
	case 6: p.value = READ_ONCE(ep->sock->sk->sk_rcvbuf); break;
	case 7: p.value = READ_ONCE(ep->sock->sk->sk_sndbuf); break;
	case 8: p.value = ep->connected ? ktime_get_boottime_seconds() - ep->connected_at : U32_MAX; break; /* AFD_CONNECT_TIME */
	case 9: case 10: p.value = 0; break;
	case 11: p.value = !ep->unreachable_ignored; break;
	default: st = STATUS_NOT_SUPPORTED;
	}
	mutex_unlock(&ep->lock);
	return NT_SUCCESS(st) ? afd_put(out, size, &p, sizeof(p), info) : st;
}

/* ---- The other calls ---- */

/* Only mswsock.dll understands what it keeps here. */
static NTSTATUS afd_context(struct gb_afd *ep, bool set, const void __user *in, u32 len, void __user *out, u32 size, u64 *info)
{
	void *data = NULL;
	NTSTATUS st = STATUS_SUCCESS;

	if (set) {
		if (len > AFD_MAX_CONTEXT)
			return STATUS_INVALID_PARAMETER;
		if (len) {
			data = vmemdup_user(in, len);
			if (IS_ERR(data))
				return afd_error(PTR_ERR(data));
		}
	}
	mutex_lock(&ep->lock);
	if (set) {
		swap(ep->context, data);
		ep->context_len = len;
		ep->context_set = true;
	} else if (!ep->context_set) {
		st = STATUS_INVALID_PARAMETER;
	} else if (size < ep->context_len) { /* as much as there is room for, and how long it is */
		st = size && copy_to_user(out, ep->context, size) ? STATUS_ACCESS_VIOLATION : AFD_CUT_OFF;
		*info = ep->context_len;
	} else {
		st = afd_put(out, size, ep->context, ep->context_len, info);
	}
	mutex_unlock(&ep->lock);
	kvfree(data);
	return st;
}

/*
 * On Windows a port is taken as long as a program is bound to it, but not by old connections. SO_REUSEADDR of
 * Linux would do that, but lets two sockets have one port as long as neither listens. So sockets have it only
 * while they bind, and from the moment they only stand for a connection.
 */
static int afd_bind_linux(struct gb_afd *ep, struct sockaddr_storage *a, int length, bool shared)
{
	int err;

	afd_share_port(ep, shared);
	err = kernel_bind(ep->sock, (void *)a, length);
	if (err != -EADDRINUSE || shared || ep->type != SOCK_STREAM)
		return err;
	afd_share_port(ep, 1);
	err = kernel_bind(ep->sock, (void *)a, length);
	afd_share_port(ep, 0);
	return err;
}

/* The socket's lock is held. */
static NTSTATUS afd_bind_port(struct gb_afd *ep, struct sockaddr_storage *a, int length, bool shared)
{
	__be16 *port = a->ss_family == AF_INET6 ? &((struct sockaddr_in6 *)a)->sin6_port : &((struct sockaddr_in *)a)->sin_port;
	u16 first, count, i;
	int err;

	if (*port && !gb_ports_allow(ep->type, ep->ports, ntohs(*port)))
		return STATUS_ACCESS_DENIED;
	if (*port || !ep->ports || !gb_ports_find(ep->type, ep->ports, &first, &count))
		return afd_error(afd_bind_linux(ep, a, length, shared));
	/* Any port, but it has to be one of those that are reserved */
	for (i = 0; i < count; i++) {
		*port = htons(first + i);
		err = afd_bind_linux(ep, a, length, shared);
		if (err != -EADDRINUSE)
			return afd_error(err);
	}
	return AFD_NO_PORT_LEFT;
}

static NTSTATUS afd_bind(struct gb_afd *ep, const void __user *in, u32 len, void __user *out, u32 size, u64 *info)
{
	struct sockaddr_storage a;
	u32 sharing;
	NTSTATUS st;
	int length;

	if (len < sizeof(sharing))
		return STATUS_INVALID_PARAMETER;
	if (get_user(sharing, (const u32 __user *)in))
		return STATUS_ACCESS_VIOLATION;
	st = afd_get_address(in + sizeof(sharing), len - sizeof(sharing), &a, &length);
	if (!NT_SUCCESS(st))
		return st;
	mutex_lock(&ep->lock);
	if (ep->bound || ep->connecting)
		st = AFD_ALREADY_BOUND;
	else if (a.ss_family != ep->linux_family)
		st = AFD_NOT_OURS;
	else
		st = afd_bind_port(ep, &a, length, sharing == 1);
	if (st == AFD_ADDRESS_IN_USE)
		st = STATUS_SHARING_VIOLATION;
	else if (st == AFD_BAD_ADDRESS)
		st = AFD_NOT_OURS;
	if (NT_SUCCESS(st))
		ep->bound = true;
	if (NT_SUCCESS(st) && size)
		st = afd_address(ep, false, out, size, info);
	mutex_unlock(&ep->lock);
	return st;
}

static NTSTATUS afd_start_listen(struct gb_afd *ep, const void __user *in, u32 len)
{
	struct { u8 san, pad[3]; u32 backlog; u8 delayed, pad1[3]; } q;
	int err;

	if (len < sizeof(q))
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(&q, in, sizeof(q)))
		return STATUS_ACCESS_VIOLATION;
	mutex_lock(&ep->lock);
	err = ep->type != SOCK_STREAM ? -EOPNOTSUPP : !ep->bound || ep->listening || ep->connected || ep->connecting ? -EINVAL :
	      kernel_listen(ep->sock, clamp(q.backlog, 1U, AFD_BACKLOG));
	if (!err)
		ep->listening = true;
	mutex_unlock(&ep->lock);
	return afd_error(err);
}

static NTSTATUS afd_disconnect(struct gb_afd *ep, u32 mode)
{
	struct linger none = { .l_onoff = 1, .l_linger = 0 };
	struct sockaddr unspec = { .sa_family = AF_UNSPEC };
	NTSTATUS st = STATUS_SUCCESS;

	mutex_lock(&ep->lock);
	if (mode & 4) {
		/* The peer gets a reset, unless it knows already that nothing more will come. */
		if (ep->type == SOCK_STREAM && ep->connected && !ep->broken) {
			if (ep->end_sent)
				afd_set_linux(ep, SOL_SOCKET, SO_LINGER, &none, sizeof(none));
			else
				kernel_connect(ep->sock, (void *)&unspec, sizeof(unspec), O_NONBLOCK);
			ep->broken = AFD_LOCAL_DISCONNECT;
		}
	} else if (!ep->connected && ep->type == SOCK_STREAM) {
		st = AFD_NOT_CONNECTED;
	} else {
		if (mode & 1) {
			ep->no_send = true;
			afd_send_end(ep);
		}
		if (mode & 2)
			ep->no_receive = true;
	}
	mutex_unlock(&ep->lock);
	afd_kick(ep); /* requests that wait end now */
	return st;
}

/* What a transfer looks like in a 32-bit program, with as much of it as there is */
static const char *afd_transfer_form(u32 code, u32 len)
{
	const char *whole, *part;

	switch (code) {
	case AFD_SEND_DATAGRAM: /* with a TDI_REQUEST and a TDI_CONNECTION_INFORMATION */
		return "pdd" "hppdx" "p" "dxpdxpdxp";
	case AFD_RECEIVE_DATAGRAM:
		return "pdddx" "pp";
	case AFD_RECEIVE_MESSAGE:
		whole = "pdddx" "ppppp";
		part = "pdddx" "pp";
		break;
	case AFD_SEND_MESSAGE:
		whole = "pdddx" "pdxpdx";
		part = "pdddx" "pdx";
		break;
	default:
		return "pddd";
	}
	return len >= gb_wow64_size(whole) ? whole : part;
}

/* RECEIVE, SEND and their forms for datagrams and messages */
static NTSTATUS afd_get_transfer(struct gb_afd *ep, u32 code, const void __user *in, u32 len, struct gb_afd_request *r)
{
	struct { u64 vec; u32 count, flags, tdi, pad; u64 rest[10]; } q = {};
	const bool datagram = code == AFD_RECEIVE_DATAGRAM || code == AFD_RECEIVE_MESSAGE, receive = datagram || code == AFD_RECEIVE;
	const u32 least = code == AFD_SEND_DATAGRAM ? 104 : datagram ? 40 : code == AFD_SEND_MESSAGE ? 40 : 20;
	const char *form = afd_transfer_form(code, len);
	NTSTATUS st;
	int room;

	if (len < (r->narrow ? gb_wow64_size(form) : least))
		return STATUS_INVALID_PARAMETER;
	if (r->narrow)
		st = gb_wow64_get(&q, in, form);
	else
		st = copy_from_user(&q, in, min_t(u32, len, sizeof(q))) ? STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
	if (!NT_SUCCESS(st))
		return st;
	r->code = code;
	r->flags = q.flags;
	r->tdi = code == AFD_SEND_DATAGRAM ? 0 : q.tdi;
	if (receive && ep->type == SOCK_STREAM && !(q.tdi & (TDI_NORMAL | TDI_URGENT)))
		return STATUS_INVALID_PARAMETER;
	if (receive && ep->type != SOCK_STREAM && !(q.tdi & TDI_NORMAL))
		return STATUS_NOT_SUPPORTED;
	st = afd_get_vec(r, q.vec, q.count);
	if (!NT_SUCCESS(st))
		return st;
	if (receive && !afd_can_write(r))
		return STATUS_ACCESS_VIOLATION;
	if (datagram) {
		r->name = q.rest[0];
		r->name_length = q.rest[1];
		if (r->name && r->name_length) {
			if (get_user(room, (int __user *)u64_to_user_ptr(r->name_length)))
				return STATUS_ACCESS_VIOLATION;
			r->to_length = max(room, 0);
		}
		if (code == AFD_RECEIVE_MESSAGE && (r->narrow || len >= 64)) {
			r->control = q.rest[2];
			r->control_length = q.rest[3];
			r->message_flags = q.rest[4];
			if (r->control_length && get_user(r->data_size, (u32 __user *)u64_to_user_ptr(r->control_length)))
				return STATUS_ACCESS_VIOLATION;
		}
		return STATUS_SUCCESS;
	}
	/* The address of a datagram: at 88 and 96, in a message the pointer comes first */
	if (code == AFD_SEND_DATAGRAM && q.rest[9])
		return afd_get_address(u64_to_user_ptr(q.rest[9]), (u32)q.rest[8], &r->to, &r->to_length);
	if (code == AFD_SEND_MESSAGE) {
		if (q.rest[0])
			st = afd_get_address(u64_to_user_ptr(q.rest[0]), (u32)q.rest[1], &r->to, &r->to_length);
		if (NT_SUCCESS(st))
			st = afd_get_extras(ep, r, q.rest[2], (u32)q.rest[3]);
	}
	return st;
}

static NTSTATUS afd_move(struct gb_afd *ep, bool send, struct gb_afd_request *r, u64 *info)
{
	const bool may_wait = !READ_ONCE(ep->nonblocking) || (r->flags & AFD_OVERLAPPED);
	NTSTATUS st;

	if (!send)
		return afd_begin(ep, AFD_Q_RECEIVE, r, afd_receive, may_wait, info);
	if (READ_ONCE(ep->no_send))
		return AFD_SHUT_DOWN;
	st = afd_gather(r);
	return NT_SUCCESS(st) ? afd_begin(ep, AFD_Q_SEND, r, afd_send, may_wait, info) : st;
}

NTSTATUS gb_afd_transfer(struct gb_afd *ep, bool write, u64 buffer, u32 length, struct gb_afd_request *r, u64 *info)
{
	if (!ep->sock)
		return AFD_NOT_CONNECTED;
	r->vec = kvmalloc(sizeof(*r->vec), GFP_KERNEL_ACCOUNT);
	if (!r->vec)
		return STATUS_INSUFFICIENT_RESOURCES;
	*r->vec = (struct gb_afd_vec){ .length = length, .address = buffer };
	r->count = 1;
	r->total = length;
	r->code = write ? AFD_SEND : AFD_RECEIVE;
	r->flags = AFD_OVERLAPPED;
	return afd_move(ep, write, r, info);
}

/* CONNECT, and SUPER_CONNECT with data to send. A helper file connects a socket that the request names. */
static NTSTATUS afd_connect(struct gb_afd *file, u32 code, const void __user *in, u32 len, void __user *out, u32 size,
			    struct gb_afd_request *r, u64 *info)
{
	/* Two handles are before the address; one names the socket for a file without one. */
	const u32 at = code == AFD_SUPER_CONNECT ? 10 : r->narrow ? 12 : 24;
	struct gb_afd *ep = file;
	NTSTATUS st;
	u64 leaf;
	s32 leaf32;

	if (len <= at)
		return STATUS_INVALID_PARAMETER;
	r->code = code;
	st = afd_get_address(in + at, len - at, &r->to, &r->to_length);
	if (!NT_SUCCESS(st))
		return st;
	if (file->helper) {
		if (r->narrow ? get_user(leaf32, (const s32 __user *)(in + 8)) : get_user(leaf, (const u64 __user *)(in + 16)))
			return STATUS_ACCESS_VIOLATION;
		if (r->narrow)
			leaf = (s64)leaf32;
		st = gb_file_afd_get((HANDLE)(uintptr_t)leaf, &r->target, &ep);
		if (!NT_SUCCESS(st))
			return st;
		if (ep->helper)
			return STATUS_INVALID_PARAMETER;
		r->out = (u64)(uintptr_t)out;
		r->out_size = size;
		r->ep = ep;
		mutex_lock(&afd_poll_lock);
		list_add_tail(&r->begun, &file->connects);
		mutex_unlock(&afd_poll_lock);
	} else if (code == AFD_SUPER_CONNECT && size) {
		r->vec = kvmalloc(sizeof(*r->vec), GFP_KERNEL_ACCOUNT);
		if (!r->vec)
			return STATUS_INSUFFICIENT_RESOURCES;
		*r->vec = (struct gb_afd_vec){ .length = size, .address = (u64)(uintptr_t)out };
		r->count = 1;
		r->total = size;
		st = afd_gather(r);
		if (!NT_SUCCESS(st))
			return st;
	}
	/* A program that does not want to wait uses the helper file, whose request may. */
	st = afd_begin(ep, AFD_Q_CONNECT, r, afd_start_connect, true, info);
	if (st == STATUS_PENDING)
		afd_kick(ep);
	else
		afd_put_outcome(r, st);
	return st;
}

static NTSTATUS afd_wait_listen(struct gb_afd *ep, u32 code, const void __user *in, u32 len, void __user *out, u32 size,
				struct gb_afd_request *r, u64 *info)
{
	struct { u8 san, fix, pad[6]; u64 handle; u32 data, local, remote, pad1; } q;
	NTSTATUS st;

	r->code = code;
	r->out = (u64)(uintptr_t)out;
	r->out_size = size;
	if (code == AFD_SUPER_ACCEPT) {
		st = afd_get(&q, sizeof(q), in, len, "dxhdddx", r->narrow);
		if (!NT_SUCCESS(st))
			return st;
		if ((u64)q.data + q.local + q.remote > size)
			return STATUS_INVALID_PARAMETER;
		st = gb_file_afd_get((HANDLE)(uintptr_t)q.handle, &r->target, &r->other);
		if (!NT_SUCCESS(st))
			return st;
		if (r->other == ep || !afd_is_fresh(r->other))
			return STATUS_INVALID_PARAMETER;
		r->data_size = q.data;
		r->local_size = q.local;
		r->remote_size = q.remote;
		/* The worker does all of it: a connection that wants data first needs both sockets. */
		mutex_lock(&ep->lock);
		st = ep->closed ? STATUS_CANCELLED : !ep->listening ? STATUS_INVALID_PARAMETER : STATUS_PENDING;
		if (st == STATUS_PENDING) {
			r->ep = ep;
			atomic_inc(&ep->interest);
			list_add_tail(&r->node, &ep->queue[AFD_Q_ACCEPT]);
		}
		mutex_unlock(&ep->lock);
		if (st == STATUS_PENDING)
			afd_kick(ep);
		return st;
	}
	return afd_begin(ep, AFD_Q_ACCEPT, r, afd_accept, !READ_ONCE(ep->nonblocking), info);
}

/* SIO_ROUTING_INTERFACE_QUERY: which address of ours leads to another one */
static NTSTATUS afd_route(struct gb_afd *ep, const void __user *in, u32 len, void __user *out, u32 size, u64 *info)
{
	struct sockaddr_storage a;
	NTSTATUS st;
	int length, err;

	st = afd_get_address(in, len, &a, &length);
	if (!NT_SUCCESS(st))
		return st;
	err = gb_afd_source_address(&a, length);
	if (err)
		return afd_error(err);
	if (a.ss_family == AF_INET)
		((struct sockaddr_in *)&a)->sin_port = 0;
	else
		((struct sockaddr_in6 *)&a)->sin6_port = 0;
	afd_windows_address(&a);
	return afd_put(out, size, &a, length, info);
}

/* SIO_ADDRESS_LIST_QUERY: the addresses of this machine besides loopback, as TRANSPORT_ADDRESS has them */
static NTSTATUS afd_address_list(const void __user *in, u32 len, void __user *out, u32 size, u64 *info)
{
	struct {
		__le16 length, family;
		__be16 port;
		union {
			struct { u8 address[4], zero[8]; } __packed v4;
			struct { __be32 flow; u8 address[16]; u32 zone; } __packed v6;
		};
	} __packed entry;
	const u32 head = offsetof(typeof(entry), port), v4 = head + sizeof(entry.port) + sizeof(entry.v4),
		  v6 = head + sizeof(entry.port) + sizeof(entry.v6);
	struct gb_net_info net;
	u32 i, count = 0, at = sizeof(count);
	NTSTATUS st = STATUS_SUCCESS;
	u16 family;

	if (len < sizeof(family) || size < sizeof(count))
		return STATUS_INVALID_PARAMETER;
	if (get_user(family, (const u16 __user *)in))
		return STATUS_ACCESS_VIOLATION;
	if (gb_net_read(&net, GB_NET_ADDRESSES))
		return STATUS_INSUFFICIENT_RESOURCES;
	for (i = 0; i < net.address_count && st != STATUS_ACCESS_VIOLATION; i++) {
		const struct gb_net_address *a = &net.addresses[i];
		const u32 bytes = a->v6 ? v6 : v4;

		if (net.cards[a->card].loopback || a->tentative || family != (a->v6 ? WIN_AF_INET6 : AF_INET))
			continue;
		memset(&entry, 0, sizeof(entry));
		entry.length = cpu_to_le16(bytes - head);
		entry.family = cpu_to_le16(family);
		if (a->v6) {
			memcpy(entry.v6.address, a->address, sizeof(entry.v6.address));
			entry.v6.zone = a->link_local ? net.cards[a->card].index : 0;
		} else {
			memcpy(entry.v4.address, a->address, sizeof(entry.v4.address));
		}
		if (at + bytes > size)
			st = AFD_CUT_OFF;
		else if (copy_to_user(out + at, &entry, bytes))
			st = STATUS_ACCESS_VIOLATION;
		at += bytes;
		count++;
	}
	gb_net_free(&net);
	if (st == STATUS_ACCESS_VIOLATION || put_user(count, (u32 __user *)out))
		return STATUS_ACCESS_VIOLATION;
	*info = at; /* what all of it needs */
	return st;
}

/* Windows does not ask here for which access a handle was opened. */
static NTSTATUS afd_dispatch(struct gb_afd *ep, const u64 *a, struct gb_afd_request *r, u64 *info)
{
	static const u64 no_handles[2] = { U64_MAX, U64_MAX };
	const void __user *in = u64_to_user_ptr(a[6]);
	void __user *out = u64_to_user_ptr(a[8]);
	const u32 code = a[5], len = a[7], size = a[9];
	u32 there[2] = {}, mode;
	NTSTATUS st;

	if (READ_ONCE(ep->closed))
		return STATUS_INVALID_HANDLE;
	if ((len && !access_ok(in, len)) || (size && !access_ok(out, size)))
		return STATUS_ACCESS_VIOLATION;
	if (code == AFD_POLL)
		return afd_poll(ep, r, in, len, out, size, info);
	if (code == AFD_CONNECT || (code == AFD_SUPER_CONNECT && !ep->helper))
		return afd_connect(ep, code, in, len, out, size, r, info);
	if (!ep->sock)
		return code == AFD_RECEIVE || code == AFD_SEND ? AFD_NOT_CONNECTED : STATUS_INVALID_PARAMETER;
	switch (code) {
	case AFD_BIND: return afd_bind(ep, in, len, out, size, info);
	case AFD_START_LISTEN: return afd_start_listen(ep, in, len);
	case AFD_WAIT_FOR_LISTEN: case AFD_SUPER_ACCEPT: return afd_wait_listen(ep, code, in, len, out, size, r, info);
	case AFD_ACCEPT: return afd_accept_given(ep, in, len, r->narrow);
	case AFD_RECEIVE: case AFD_RECEIVE_DATAGRAM: case AFD_RECEIVE_MESSAGE:
	case AFD_SEND: case AFD_SEND_DATAGRAM: case AFD_SEND_MESSAGE:
		st = afd_get_transfer(ep, code, in, len, r);
		return NT_SUCCESS(st) ? afd_move(ep, code == AFD_SEND || code == AFD_SEND_DATAGRAM || code == AFD_SEND_MESSAGE, r, info) : st;
	case AFD_ADDRESS: case AFD_PEER:
		mutex_lock(&ep->lock);
		st = afd_address(ep, code == AFD_PEER, out, size, info);
		mutex_unlock(&ep->lock);
		return st;
	case AFD_SET_CONTEXT: case AFD_GET_CONTEXT: return afd_context(ep, code == AFD_SET_CONTEXT, in, len, out, size, info);
	case AFD_SET_INFO: case AFD_GET_INFO: return afd_information(ep, code == AFD_SET_INFO, in, len, out, size, info);
	case AFD_TRANSPORT: return afd_transport(ep, in, len, out, size, r->narrow, info);
	case AFD_EVENT_SELECT: return afd_event_select(ep, in, len, r->narrow);
	case AFD_ENUM_NETWORK_EVENTS: return afd_enum_events(ep, in, len, out, size, info);
	case AFD_RECEIVE_INFO:
		mutex_lock(&ep->lock);
		there[0] = afd_bytes_there(ep);
		mutex_unlock(&ep->lock);
		return afd_put(out, size, there, sizeof(there), info);
	case AFD_QUERY_HANDLES: return afd_put(out, size, no_handles, sizeof(no_handles) / (r->narrow ? 2 : 1), info);
	case AFD_DISCONNECT: case AFD_SUPER_DISCONNECT:
		if (len < sizeof(mode))
			return STATUS_INVALID_PARAMETER;
		if (get_user(mode, (const u32 __user *)in))
			return STATUS_ACCESS_VIOLATION;
		return afd_disconnect(ep, code == AFD_DISCONNECT ? mode : 1);
	case AFD_ROUTING_QUERY: return afd_route(ep, in, len, out, size, info);
	case AFD_ADDRESSES_QUERY: return afd_address_list(in, len, out, size, info);
	case AFD_VALIDATE_GROUP: return STATUS_SUCCESS;
	case AFD_NO_OPERATION: return STATUS_SUCCESS;
	case AFD_ROUTING_CHANGE: case AFD_ADDRESSES_CHANGE: /* told only by cancelling so far */
		r->ep = ep;
		mutex_lock(&ep->lock);
		atomic_inc(&ep->interest);
		list_add_tail(&r->node, &ep->queue[AFD_Q_OTHER]);
		mutex_unlock(&ep->lock);
		return STATUS_PENDING;
	default: return STATUS_INVALID_DEVICE_REQUEST;
	}
}

NTSTATUS gb_afd_control(struct gb_afd *ep, const u64 *a, struct gb_afd_request *r, u64 *info)
{
	NTSTATUS st;

	r->narrow = gb_wow64_caller();
	st = afd_dispatch(ep, a, r, info);
	if (unlikely(gb_trace_session))
		pr_info_ratelimited("glassbone[afd]: ioctl=%x in=%u out=%u apc=%u event=%u helper=%d ctx=%d -> %08x bytes=%llu\n",
				    (u32)a[5], (u32)a[7], (u32)a[9], !!a[2], !!a[1], ep->helper, !!a[3], (u32)st,
				    st == STATUS_PENDING ? 0 : *info);
	return st;
}

/* ---- Tables of connections and ports ---- */

/* SOCKADDR_INET. A connection of IPv4 over a socket of IPv6 is one of IPv4. */
static void afd_inet(u8 *to, const struct sockaddr_storage *from)
{
	const struct sockaddr_in6 *six = (const void *)from;
	struct sockaddr_in four = { .sin_family = AF_INET, .sin_port = six->sin6_port };
	struct sockaddr_storage a = *from;

	BUILD_BUG_ON(sizeof(*six) != GB_AFD_INET_BYTES);
	memset(to, 0, GB_AFD_INET_BYTES);
	if (from->ss_family == AF_INET6 && ipv6_addr_v4mapped(&six->sin6_addr)) {
		four.sin_addr.s_addr = six->sin6_addr.s6_addr32[3];
		memcpy(to, &four, sizeof(four));
		return;
	}
	afd_windows_address(&a);
	memcpy(to, &a, afd_address_length(from));
}

static u32 afd_tcp_state(const struct sock *sk)
{
	switch (READ_ONCE(sk->sk_state)) {
	case TCP_LISTEN: return GB_AFD_LISTENS;
	case TCP_SYN_SENT: return 3;
	case TCP_SYN_RECV: return 4;
	case TCP_ESTABLISHED: return 5;
	case TCP_FIN_WAIT1: return 6;
	case TCP_FIN_WAIT2: return 7;
	case TCP_CLOSE_WAIT: return 8;
	case TCP_CLOSING: return 9;
	case TCP_LAST_ACK: return 10;
	default: return GB_AFD_BOUND;
	}
}

static bool afd_describe(struct gb_afd *ep, bool tcp, struct gb_afd_entry *e)
{
	struct sockaddr_storage local = {}, peer = {};
	struct sock *sk;

	memset(e, 0, sizeof(*e));
	if (!ep->sock || ep->type != (tcp ? SOCK_STREAM : SOCK_DGRAM) || !ep->bound)
		return false;
	sk = ep->sock->sk;
	if (tcp)
		e->state = afd_tcp_state(sk);
	if (kernel_getsockname(ep->sock, (struct sockaddr *)&local) < 0)
		return false;
	afd_inet(e->local, &local);
	if (kernel_getpeername(ep->sock, (struct sockaddr *)&peer) >= 0)
		afd_inet(e->peer, &peer);
	else if (tcp)
		memcpy(e->peer, e->local, sizeof(u16)); /* the family */
	if (tcp && e->state != GB_AFD_LISTENS && !ep->accepted) {
		e->own_port = true;
		/* Linux has chosen the address of a connection. The program did not. */
		if (sk->sk_userlocks & SOCK_BINDADDR_LOCK)
			memcpy(e->bound, e->local, sizeof(e->bound));
		else
			memcpy(e->bound, e->local, offsetof(struct sockaddr_in, sin_addr));
	}
	e->both = e->state == GB_AFD_LISTENS && ep->linux_family == AF_INET6 && !ipv6_only_sock(sk);
	if (tcp && e->state != GB_AFD_LISTENS && e->state != GB_AFD_BOUND) {
		e->scaled = tcp_sk(sk)->rx_opt.wscale_ok;
		e->send_scale = tcp_sk(sk)->rx_opt.snd_wscale;
		e->receive_scale = tcp_sk(sk)->rx_opt.rcv_wscale;
		e->since = (u32)min_t(time64_t, ktime_get_boottime_seconds() - ep->connected_at, U32_MAX / MSEC_PER_SEC) * MSEC_PER_SEC;
	}
	e->process = ep->process;
	e->made = ep->made;
	return true;
}

int gb_afd_snapshot(bool tcp, struct gb_afd_entry **list, u32 *count)
{
	u32 room = READ_ONCE(afd_all_count) + 16, found = 0, i, n = 0; /* some may come meanwhile */
	struct gb_afd **every = kvmalloc_array(room, sizeof(*every), GFP_KERNEL);
	struct gb_afd *ep;

	*count = 0;
	*list = kvcalloc(room, sizeof(**list), GFP_KERNEL);
	if (!every || !*list) {
		kvfree(every);
		kvfree(*list);
		*list = NULL;
		return -ENOMEM;
	}
	spin_lock(&afd_all_lock);
	list_for_each_entry(ep, &afd_all, all)
		if (n < room && kref_get_unless_zero(&ep->refs))
			every[n++] = ep;
	spin_unlock(&afd_all_lock);
	for (i = 0; i < n; i++) {
		mutex_lock(&every[i]->lock);
		found += afd_describe(every[i], tcp, &(*list)[found]);
		mutex_unlock(&every[i]->lock);
		kref_put(&every[i]->refs, afd_release);
	}
	kvfree(every);
	*count = found;
	return 0;
}

/* ---- The end of a socket ---- */

void gb_afd_close(struct gb_afd *ep)
{
	if (!ep)
		return;
	mutex_lock(&ep->lock);
	ep->closed = true;
	mutex_unlock(&ep->lock);
	gb_ports_forget(ep);
	gb_afd_cancel(ep, NULL, NULL);
	afd_run_polls(ep); /* those of others that watch it */
	mutex_lock(&ep->lock);
	afd_forget_incoming(ep);
	afd_drop_socket(ep);
	mutex_unlock(&ep->lock);
}

void gb_afd_free(struct gb_afd *ep)
{
	PVOID event;

	if (!ep)
		return;
	mutex_lock(&ep->lock);
	afd_forget_incoming(ep);
	afd_drop_socket(ep);
	event = ep->select_event;
	ep->select_event = NULL;
	mutex_unlock(&ep->lock);
	if (event)
		gb_ob_dereference(event);
	if (cancel_delayed_work(&ep->connect_timer))
		kref_put(&ep->refs, afd_release);
	kref_put(&ep->refs, afd_release);
}

/* ---- Sockets of drivers (nt_wsk.c) ---- */

NTSTATUS gb_afd_error(int err)
{
	return afd_error(err);
}

NTSTATUS gb_afd_new(u16 family, int type, int protocol, struct socket *accepted, struct gb_afd **out)
{
	struct gb_afd *ep = afd_allocate();
	struct socket *sock = accepted;
	int err = 0;

	*out = NULL;
	if (!ep) {
		if (accepted)
			sock_release(accepted);
		return STATUS_NO_MEMORY;
	}
	ep->win_family = family;
	ep->linux_family = family == WIN_AF_INET6 ? AF_INET6 : AF_INET;
	ep->type = type;
	ep->protocol = protocol;
	if (!accepted)
		err = sock_create_kern(&init_net, ep->linux_family, type, protocol, &sock);
	if (!err)
		err = afd_use_socket(ep, sock);
	if (err) {
		kfree(ep);
		return afd_error(err);
	}
	if (accepted) {
		ep->bound = ep->accepted = true;
		gb_afd_is_connected(ep);
	} else {
		afd_set_standards(ep);
	}
	afd_add_to_all(ep, AFD_SYSTEM_PROCESS);
	*out = ep;
	return STATUS_SUCCESS;
}

struct socket *gb_afd_socket(const struct gb_afd *ep)
{
	return ep->sock;
}

void gb_afd_is_connected(struct gb_afd *ep)
{
	ep->connected = true;
	ep->connected_at = ktime_get_boottime_seconds();
}

int gb_afd_linux_address(const void *from, struct sockaddr_storage *a)
{
	const u16 family = *(const u16 *)from;

	memset(a, 0, sizeof(*a));
	if (family != AF_INET && family != WIN_AF_INET6)
		return -EAFNOSUPPORT;
	memcpy(a, from, family == AF_INET ? sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6));
	if (family == WIN_AF_INET6)
		a->ss_family = AF_INET6;
	else
		memset(((struct sockaddr_in *)a)->sin_zero, 0, sizeof(((struct sockaddr_in *)a)->sin_zero));
	return afd_address_length(a);
}

NTSTATUS gb_afd_name(struct socket *sock, bool peer, void *out)
{
	struct sockaddr_storage a = {};
	const int n = peer ? kernel_getpeername(sock, (struct sockaddr *)&a) : kernel_getsockname(sock, (struct sockaddr *)&a);
	int length;

	if (n < 0)
		return afd_error(n);
	length = afd_address_length(&a);
	afd_windows_address(&a);
	memcpy(out, &a, length);
	return STATUS_SUCCESS;
}

NTSTATUS gb_afd_bind(struct gb_afd *ep, const void *address)
{
	struct sockaddr_storage a;
	const int length = gb_afd_linux_address(address, &a);
	NTSTATUS st;

	if (length < 0 || a.ss_family != ep->linux_family)
		return AFD_NOT_OURS;
	mutex_lock(&ep->lock);
	st = ep->bound ? AFD_ALREADY_BOUND : afd_bind_port(ep, &a, length, false);
	if (NT_SUCCESS(st))
		ep->bound = true;
	mutex_unlock(&ep->lock);
	return st;
}

NTSTATUS gb_afd_listen(struct gb_afd *ep)
{
	NTSTATUS st;

	mutex_lock(&ep->lock);
	st = !ep->bound || ep->listening ? STATUS_INVALID_PARAMETER : afd_error(kernel_listen(ep->sock, AFD_BACKLOG));
	if (NT_SUCCESS(st))
		ep->listening = true;
	mutex_unlock(&ep->lock);
	return st;
}

NTSTATUS gb_afd_ask(struct gb_afd *ep, u32 type, u32 level, u32 code, const void *in, u64 bytes, void *out, u64 room, u64 *info)
{
	u8 data[sizeof(struct group_req)] __aligned(__alignof__(struct group_req)) = {};
	union afd_answer answer = {};
	u32 answer_bytes;
	NTSTATUS st;

	*info = 0;
	if (bytes > sizeof(data))
		return STATUS_NOT_SUPPORTED;
	if (bytes)
		memcpy(data, in, bytes);
	mutex_lock(&ep->lock);
	st = afd_ask_socket(ep, type, level, code, data, bytes, &answer, room, &answer_bytes);
	mutex_unlock(&ep->lock);
	if (!NT_SUCCESS(st))
		return st;
	*info = min_t(u64, room, answer_bytes);
	if (*info)
		memcpy(out, &answer, *info);
	return STATUS_SUCCESS;
}

int gb_afd_init(void)
{
	afd_workers = alloc_workqueue("glassbone_afd", WQ_UNBOUND, 0);
	if (!afd_workers)
		return -ENOMEM;
	if (!NT_SUCCESS(gb_se_capture_state_sd_blob(afd_system_only, sizeof(afd_system_only), &afd_system_sd))) {
		destroy_workqueue(afd_workers);
		return -ENOMEM;
	}
	gb_host_register_builtin_driver("AFD");
	gb_host_register_builtin_driver("Tcpip");
	return 0;
}

void gb_afd_exit(void)
{
	gb_host_unregister_builtin_driver("Tcpip");
	gb_host_unregister_builtin_driver("AFD");
	destroy_workqueue(afd_workers);
	afd_workers = NULL;
	gb_se_release_state_sd(afd_system_sd);
	afd_system_sd = NULL;
}
