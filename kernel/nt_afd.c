// SPDX-License-Identifier: GPL-2.0-only
/*
 * AFD transport endpoint, x64 TLI interface. Public ABI descriptions:
 * https://ntdoc.m417z.com/afd_open_packet
 * https://ntdoc.m417z.com/afd_connect_join_info_tl
 * https://ntdoc.m417z.com/afd_poll_info
 * https://ntdoc.m417z.com/afd_send_info
 *
 * The File object's lifetime owns a Linux socket, never a user-visible
 * Linux descriptor. This first transport is limited to IPv4 loopback TCP
 * clients. Windows retains its provider and its opaque per-socket context.
 */
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/highmem.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <linux/ipv6.h>
#include <linux/mm.h>
#include <linux/net.h>
#include <linux/nsproxy.h>
#include <linux/pid.h>
#include <linux/poll.h>
#include <linux/sched/signal.h>
#include <linux/skbuff.h>
#include <linux/slab.h>
#include <linux/tcp.h>
#include <linux/uaccess.h>
#include <linux/uio.h>
#include <linux/workqueue.h>
#include <net/ip.h>
#include <net/ipv6.h>
#include <net/net_namespace.h>
#include <net/sock.h>
#include <net/tcp_states.h>

#include "driver_host.h"
#include "nt_afd.h"
#include "nt_exports.h"
#include "nt_iocp.h"
#include "nt_ke.h"
#include "nt_ob.h"

#define AFD_BIND                0x12003
#define AFD_CONNECT             0x12007
#define AFD_START_LISTEN        0x1200b
#define AFD_RECEIVE             0x12017
#define AFD_SEND                0x1201f
#define AFD_POLL                0x12024
#define AFD_DISCONNECT          0x1202b
#define AFD_ADDRESS             0x1202f
#define AFD_SET_INFO            0x1203b
#define AFD_PEER                0x1203f
#define AFD_GET_CONTEXT         0x12043
#define AFD_SET_CONTEXT         0x12047
#define AFD_GET_INFO            0x1207b
#define AFD_EVENT_SELECT        0x12087
#define AFD_ENUM_NETWORK_EVENTS 0x1208b
#define AFD_TRANSPORT           0x120bf

#define WIN_AF_INET6            23U
#define AFD_ENDPOINT_CONN_LESS  0x00000001U
#define AFD_ENDPOINT_MSG_ORIENT 0x00000010U
#define AFD_ENDPOINT_ALLOWED    (AFD_ENDPOINT_CONN_LESS | AFD_ENDPOINT_MSG_ORIENT | BIT(24))
#define AFD_NUM_POLL_EVENTS     13U

#define AFD_READABLE       0x001
#define AFD_URGENT         0x002
#define AFD_WRITABLE       0x004
#define AFD_EOF            0x008
#define AFD_ABORT          0x010
#define AFD_CLOSED         0x020
#define AFD_CONNECTED      0x040
#define AFD_ACCEPT         0x080
#define AFD_CONNECT_FAILED 0x100
#define AFD_READ           1U
#define AFD_WRITE          2U
#define AFD_MAX_IOV        64U
#define AFD_MAX_HANDLES    256U
#define AFD_MAX_CONTEXT    65536U

struct gb_afd {
	struct file *file;
	struct socket *sock;
	/* A connect control file has no transport. It dispatches to a separately
	 * granted ConnectEndpoint in the opening process and net namespace. */
	struct pid *owner;
	struct net *net;
	spinlock_t pending_lock;
	struct list_head pending;
	struct mutex lock;
	void *context;
	u32 context_len;
	u16 win_family;
	u16 linux_family;
	int sock_type;
	int sock_proto;
	PKEVENT select_event;
	u32 select_mask;
	u32 snd_timeout_ms;
	u32 rcv_timeout_ms;
	u16 linger_onoff;
	u16 linger_sec;
	bool closed;
	bool nonblocking;
	bool reuse_unicast;
	bool circular_queueing;
	bool report_port_unreach;
	bool tcp_nodelay;
	bool v6only;
	bool exclusive_addr;
	bool bound;
	bool listening;
	bool connecting;
	bool connected;
	u64 connected_at;
	NTSTATUS connect_error;
	int pending_error;
};

struct afd_request {
	struct list_head entry;
	struct task_struct *task;
	struct pid *process, *thread;
	const struct gb_afd_completion *completion;
	u64 iosb;
	bool cancelled;
};

static NTSTATUS afd_error(int err)
{
	switch (err) {
	case 0: return STATUS_SUCCESS;
	case -EFAULT: return STATUS_ACCESS_VIOLATION;
	case -EINVAL: return STATUS_INVALID_PARAMETER;
	case -EPERM: case -EACCES: return STATUS_ACCESS_DENIED;
	case -EMFILE: case -ENFILE: case -ENOBUFS: case -ENOMEM:
		return STATUS_INSUFFICIENT_RESOURCES;
	case -EINTR: case -ERESTARTSYS: return STATUS_CANCELLED;
	case -EAGAIN: case -EINPROGRESS: return (NTSTATUS)0xc00000a3; /* DEVICE_NOT_READY */
	case -ETIMEDOUT: return (NTSTATUS)0xc00000b5; /* IO_TIMEOUT */
	case -ECONNREFUSED: return (NTSTATUS)0xc0000236;
	case -EADDRINUSE: return (NTSTATUS)0xc0000238;
	case -ECONNRESET: return (NTSTATUS)0xc000020d;
	case -EPIPE: case -ENOTCONN: return (NTSTATUS)0xc000020c;
	case -ENETUNREACH: return (NTSTATUS)0xc000023c;
	case -EAFNOSUPPORT: case -EPROTONOSUPPORT: case -EOPNOTSUPP:
		return STATUS_NOT_SUPPORTED;
	default: return STATUS_UNSUCCESSFUL;
	}
}

static bool afd_current_ns(struct gb_afd *ep)
{
	if (!current->nsproxy || !current->mm)
		return false;
	if (ep->owner)
		return ep->owner == task_tgid(current) && ep->net == current->nsproxy->net_ns;
	return ep->sock && sock_net(ep->sock->sk) == current->nsproxy->net_ns;
}

/* FILE_FULL_EA_INFORMATION followed by AfdOpenPacketXX and
 * AFD_OPEN_PACKET. Supports IPv4/IPv6 loopback TCP and UDP endpoints.
 */
static NTSTATUS afd_parse_ea(u64 ea, u32 len, u16 *win_af, u16 *linux_af,
			     int *sock_type, int *sock_proto)
{
	struct {
		u32 next;
		u8 flags, name_len;
		u16 value_len;
		char name[16];
		u32 endpoint_flags, group, family, type, protocol, transport_bytes;
	} p;

	if (!ea || len < sizeof(p) || len > 512)
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(&p, u64_to_user_ptr(ea), sizeof(p)))
		return STATUS_ACCESS_VIOLATION;
	if (unlikely(gb_trace_session))
		pr_info_ratelimited("glassbone[afd]: open len=%u value=%u flags=%x family=%u type=%u protocol=%u transport=%u\n",
			len, p.value_len, p.endpoint_flags, p.family, p.type, p.protocol, p.transport_bytes);
	if (p.next || (p.flags & ~0x80U) || p.name_len != 15 ||
	    memcmp(p.name, "AfdOpenPacketXX", sizeof(p.name)) ||
	    p.value_len < 24 || p.value_len > len - 24 || len - 24 - p.value_len > 3 ||
	    p.transport_bytes > p.value_len - 24 || (p.transport_bytes & 1))
		return STATUS_INVALID_PARAMETER;
	if (p.transport_bytes || p.group || (p.endpoint_flags & ~AFD_ENDPOINT_ALLOWED))
		goto unsupported;
	if (p.family == AF_INET) {
		*win_af = AF_INET;
		*linux_af = AF_INET;
	} else if (p.family == WIN_AF_INET6) {
		*win_af = WIN_AF_INET6;
		*linux_af = AF_INET6;
	} else {
		goto unsupported;
	}
	if (p.type == SOCK_STREAM && (!p.protocol || p.protocol == IPPROTO_TCP)) {
		*sock_type = SOCK_STREAM;
		*sock_proto = IPPROTO_TCP;
	} else if (p.type == SOCK_DGRAM && (!p.protocol || p.protocol == IPPROTO_UDP)) {
		*sock_type = SOCK_DGRAM;
		*sock_proto = IPPROTO_UDP;
	} else {
		goto unsupported;
	}
	return STATUS_SUCCESS;
unsupported:
	if (unlikely(gb_trace_session))
		pr_info_ratelimited("glassbone[afd]: open UNSUPPORTED flags=%x group=%u family=%u type=%u proto=%u transport=%u\n",
			p.endpoint_flags, p.group, p.family, p.type, p.protocol, p.transport_bytes);
	return STATUS_NOT_SUPPORTED;
}

NTSTATUS gb_afd_open(struct gb_afd **out, bool helper, u64 ea, u32 len)
{
	struct gb_afd *ep;
	u16 win_af = AF_INET, linux_af = AF_INET;
	int sock_type = SOCK_STREAM, sock_proto = IPPROTO_TCP;
	NTSTATUS st;
	int err;

	*out = NULL;
	if (!current->mm || !current->nsproxy || (current->flags & PF_KTHREAD))
		return STATUS_ACCESS_DENIED;
	if (helper) {
		if (unlikely(gb_trace_session))
			pr_info_ratelimited("glassbone[afd]: connect helper ea=%u\n", len);
		if (len)
			return STATUS_NOT_SUPPORTED;
	} else {
		st = afd_parse_ea(ea, len, &win_af, &linux_af, &sock_type, &sock_proto);
		if (!NT_SUCCESS(st))
			return st;
	}
	ep = kzalloc(sizeof(*ep), GFP_KERNEL_ACCOUNT);
	if (!ep)
		return STATUS_NO_MEMORY;
	mutex_init(&ep->lock);
	spin_lock_init(&ep->pending_lock);
	INIT_LIST_HEAD(&ep->pending);
	if (helper) {
		ep->owner = get_pid(task_tgid(current));
		ep->net = get_net(current->nsproxy->net_ns);
		*out = ep;
		return STATUS_SUCCESS;
	}
	ep->win_family = win_af;
	ep->linux_family = linux_af;
	ep->sock_type = sock_type;
	ep->sock_proto = sock_proto;
	ep->v6only = (linux_af == AF_INET6);
	/* sock_create uses the invoking task's credentials and net namespace. */
	err = sock_create(linux_af, sock_type, sock_proto, &ep->sock);
	if (err)
		goto fail;
	ep->file = sock_alloc_file(ep->sock, O_NONBLOCK, NULL);
	if (IS_ERR(ep->file)) {
		err = PTR_ERR(ep->file); /* sock_alloc_file releases on failure */
		goto fail;
	}
	*out = ep;
	return STATUS_SUCCESS;
fail:
	kfree(ep);
	return afd_error(err);
}

/* An IRP stays linked under pending_lock until the wait has finished or
 * a worker takes ownership. A close cancels all issuers, NtCancelIoFile
 * selects the calling thread and Ex can select its process's specific IOSB.
 */
static bool afd_cancel(struct gb_afd *ep, u64 iosb, bool extended, bool closing)
{
	struct afd_request *r;
	bool found = false;

	spin_lock(&ep->pending_lock);
	if (closing)
		WRITE_ONCE(ep->closed, true);
	list_for_each_entry(r, &ep->pending, entry) {
		if (!closing && ((!extended && r->thread != task_pid(current)) ||
		    (extended && r->process != task_tgid(current)) ||
		    (iosb && r->iosb != iosb)))
			continue;
		WRITE_ONCE(r->cancelled, true);
		if (r->task)
			wake_up_process(r->task);
		found = true;
	}
	spin_unlock(&ep->pending_lock);
	return found;
}

NTSTATUS gb_afd_cancel(struct gb_afd *ep, u64 iosb, bool extended)
{
	if (!afd_current_ns(ep))
		return STATUS_ACCESS_DENIED;
	return afd_cancel(ep, iosb, extended, false) || !extended ?
		STATUS_SUCCESS : STATUS_NOT_FOUND;
}

void gb_afd_close(struct gb_afd *ep)
{
	if (!ep)
		return;
	afd_cancel(ep, 0, false, true);
	if (ep->sock)
		wake_up_interruptible_all(&ep->sock->wq.wait);
}

void gb_afd_free(struct gb_afd *ep)
{
	if (ep) {
		if (ep->select_event) {
			gb_ob_dereference(ep->select_event);
			ep->select_event = NULL;
		}
		if (ep->file)
			fput(ep->file);
		if (ep->owner) {
			put_pid(ep->owner);
			put_net(ep->net);
		}
		kvfree(ep->context);
		kfree(ep);
	}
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
	struct sockaddr_storage addr = {};
	u32 out_len;
	int n;

	n = peer ? kernel_getpeername(ep->sock, (struct sockaddr *)&addr) :
		   kernel_getsockname(ep->sock, (struct sockaddr *)&addr);
	if (n < 0)
		return afd_error(n);
	if (addr.ss_family == AF_INET6) {
		addr.ss_family = WIN_AF_INET6;
		out_len = sizeof(struct sockaddr_in6);
	} else {
		out_len = sizeof(struct sockaddr_in);
	}
	return afd_put(out, size, &addr, out_len, info);
}

static NTSTATUS afd_bind(struct gb_afd *ep, const void __user *in, u32 len,
			 void __user *out, u32 size, u64 *info)
{
	struct sockaddr_storage bind_addr = {};
	int bind_len, err;

	if (ep->linux_family == AF_INET6) {
		struct { u32 sharing; struct sockaddr_in6 local; } req6;

		if (len < sizeof(req6))
			return STATUS_INVALID_PARAMETER;
		if (size && size < sizeof(req6.local))
			return STATUS_BUFFER_TOO_SMALL;
		if (copy_from_user(&req6, in, sizeof(req6)))
			return STATUS_ACCESS_VIOLATION;
		if (req6.sharing > 3 || req6.local.sin6_family != WIN_AF_INET6 ||
		    req6.local.sin6_port ||
		    (!ipv6_addr_any(&req6.local.sin6_addr) &&
		     !ipv6_addr_loopback(&req6.local.sin6_addr))) {
			if (unlikely(gb_trace_session))
				pr_info_ratelimited("glassbone[afd]: bind6 UNSUPPORTED sharing=%u af=%u port=%u\n",
					req6.sharing, req6.local.sin6_family, ntohs(req6.local.sin6_port));
			return STATUS_NOT_SUPPORTED;
		}
		static const struct in6_addr loop6 = IN6ADDR_LOOPBACK_INIT;

		req6.local.sin6_family = AF_INET6;
		req6.local.sin6_addr = loop6;
		memcpy(&bind_addr, &req6.local, sizeof(req6.local));
		bind_len = sizeof(req6.local);
	} else {
		struct { u32 sharing; struct sockaddr_in local; } request;

		if (len < sizeof(request))
			return STATUS_INVALID_PARAMETER;
		if (size && size < sizeof(request.local))
			return STATUS_BUFFER_TOO_SMALL;
		if (copy_from_user(&request, in, sizeof(request)))
			return STATUS_ACCESS_VIOLATION;
		if (request.sharing > 3 || request.local.sin_family != AF_INET ||
		    request.local.sin_port || (request.local.sin_addr.s_addr &&
		    request.local.sin_addr.s_addr != htonl(INADDR_LOOPBACK))) {
			if (unlikely(gb_trace_session))
				pr_info_ratelimited("glassbone[afd]: bind4 UNSUPPORTED sharing=%u af=%u port=%u addr=%08x\n",
					request.sharing, request.local.sin_family,
					ntohs(request.local.sin_port), ntohl(request.local.sin_addr.s_addr));
			return STATUS_NOT_SUPPORTED;
		}
		/* A wildcard ephemeral bind is confined to the transport's loopback scope. */
		request.local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		memcpy(&bind_addr, &request.local, sizeof(request.local));
		bind_len = sizeof(request.local);
	}
	mutex_lock(&ep->lock);
	err = ep->bound || ep->connecting ? -EINVAL :
		kernel_bind(ep->sock, (void *)&bind_addr, bind_len);
	if (!err)
		ep->bound = true;
	mutex_unlock(&ep->lock);
	if (err || !size)
		return afd_error(err);
	return afd_address(ep, false, out, size, info);
}

/* Connect on an overlapped control file can outlive the issuing syscall.
 * Capture only two bounded IO_STATUS_BLOCK destinations (not a borrowed mm)
 * and complete to those same pages even if the process changes its mappings.
 */
struct afd_iosb {
	struct page *pages[2];
	unsigned int count, offset;
};

struct afd_async_connect {
	struct work_struct work;
	struct afd_request request;
	struct gb_afd_completion completion;
	struct afd_iosb iosb, result;
	struct gb_afd *helper, *ep;
	PVOID target;
	struct sockaddr_storage remote;
	int remote_len;
};

static struct workqueue_struct *afd_workers;
static atomic_t afd_outstanding = ATOMIC_INIT(0);

int gb_afd_init(void)
{
	afd_workers = alloc_workqueue("glassbone_afd", WQ_UNBOUND, 0);
	if (!afd_workers)
		return -ENOMEM;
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
}

static bool afd_pin_iosb(struct afd_iosb *slot, u64 addr)
{
	unsigned int count;
	long n;

	if (!addr || !access_ok(u64_to_user_ptr(addr), sizeof(IO_STATUS_BLOCK)))
		return false;
	slot->offset = offset_in_page(addr);
	count = DIV_ROUND_UP(slot->offset + sizeof(IO_STATUS_BLOCK), PAGE_SIZE);
	n = pin_user_pages_fast(addr & PAGE_MASK, count, FOLL_WRITE, slot->pages);
	if (n != count) {
		if (n > 0)
			unpin_user_pages(slot->pages, n);
		return false;
	}
	slot->count = count;
	return true;
}

static void afd_release_iosb(struct afd_iosb *slot, bool complete, NTSTATUS st)
{
	IO_STATUS_BLOCK iosb = { .Pointer = NULL };
	size_t first;

	if (!slot->count)
		return;
	if (complete) {
		iosb.Status = st;
		first = min_t(size_t, PAGE_SIZE - slot->offset, sizeof(iosb));
		memcpy_to_page(slot->pages[0], slot->offset, (const char *)&iosb, first);
		if (slot->count > 1)
			memcpy_to_page(slot->pages[1], 0, (const char *)&iosb + first,
				       sizeof(iosb) - first);
	}
	unpin_user_pages_dirty_lock(slot->pages, slot->count, complete);
}

static void afd_free_job(struct afd_async_connect *job)
{
	kfree(job);
	atomic_dec(&afd_outstanding);
}

static NTSTATUS afd_connect_result(struct gb_afd *ep, int err)
{
	if (!err) {
		ep->bound = true;
		ep->connected_at = ktime_get_boottime_seconds();
		WRITE_ONCE(ep->connected, true);
	}
	xchg(&ep->pending_error, -err);
	WRITE_ONCE(ep->connect_error, afd_error(err));
	WRITE_ONCE(ep->connecting, false);
	mutex_unlock(&ep->lock);
	wake_up_interruptible_all(&ep->sock->wq.wait);
	return afd_error(err);
}

/* Only the issuer can start a connect. While connecting is set, a second
 * request cannot replace the peer. Finalize the existing Linux handshake
 * or disconnect it on timeout, explicit cancellation, or last close.
 */
static NTSTATUS afd_finish_connect(struct gb_afd *ep, struct sockaddr_storage *remote,
				   int remote_len, struct afd_request *r)
{
	const struct sock *sk = ep->sock->sk;
	long left;
	int err;

	left = wait_event_interruptible_timeout(ep->sock->wq.wait,
		READ_ONCE(ep->closed) || READ_ONCE(r->cancelled) ||
		READ_ONCE(sk->sk_state) != TCP_SYN_SENT, 5 * HZ);
	mutex_lock(&ep->lock);
	if (left <= 0 || READ_ONCE(ep->closed) || READ_ONCE(r->cancelled)) {
		struct sockaddr unspec = { .sa_family = AF_UNSPEC };

		kernel_connect(ep->sock, (void *)&unspec, sizeof(unspec), O_NONBLOCK);
		err = !left ? -ETIMEDOUT : -EINTR;
	} else if (ep->sock->state == SS_CONNECTING) {
		err = kernel_connect(ep->sock, (void *)remote, remote_len, O_NONBLOCK);
	} else {
		err = -ENOTCONN;
	}
	return afd_connect_result(ep, err);
}

static void afd_complete_connect(struct work_struct *work)
{
	struct afd_async_connect *job = container_of(work, struct afd_async_connect, work);
	struct gb_afd_completion *c = &job->completion;
	struct gb_afd *helper = job->helper;
	NTSTATUS st;

	spin_lock(&helper->pending_lock);
	job->request.task = current;
	spin_unlock(&helper->pending_lock);
	st = afd_finish_connect(job->ep, &job->remote, job->remote_len, &job->request);
	spin_lock(&helper->pending_lock);
	list_del(&job->request.entry);
	spin_unlock(&helper->pending_lock);
	afd_release_iosb(&job->result, true, st);
	afd_release_iosb(&job->iosb, true, st);
	if (c->event) {
		gb_ke_set_event(c->event);
		gb_ob_dereference(c->event);
	}
	if (c->port) {
		gb_iocp_post(c->port, c->key, c->context, st, 0);
		gb_ob_dereference(c->port);
	}
	if (unlikely(gb_trace_session))
		pr_info_ratelimited("glassbone[afd]: connect complete -> %08x\n", (u32)st);
	put_pid(job->request.thread);
	put_pid(job->request.process);
	gb_ob_dereference(job->target);
	gb_ob_dereference(c->file);
	afd_free_job(job);
}

static NTSTATUS afd_connect_socket(struct gb_afd *ep, struct sockaddr_storage *remote,
				   int remote_len, struct afd_request *r,
				   struct afd_async_connect *job)
{
	struct gb_afd *helper;
	int err;

	if (mutex_lock_interruptible(&ep->lock))
		return STATUS_CANCELLED;
	if (READ_ONCE(ep->closed) || READ_ONCE(r->cancelled)) {
		mutex_unlock(&ep->lock);
		return STATUS_CANCELLED;
	}
	if (ep->connected || ep->connecting) {
		mutex_unlock(&ep->lock);
		return (NTSTATUS)0xc000023b; /* CONNECTION_ACTIVE */
	}
	WRITE_ONCE(ep->connecting, true);
	WRITE_ONCE(ep->connect_error, STATUS_SUCCESS);
	xchg(&ep->pending_error, 0);
	err = kernel_connect(ep->sock, (void *)remote, remote_len, O_NONBLOCK);
	if (err != -EINPROGRESS)
		return afd_connect_result(ep, err);
	mutex_unlock(&ep->lock);
	if (!job || READ_ONCE(ep->sock->sk->sk_state) != TCP_SYN_SENT)
		return afd_finish_connect(ep, remote, remote_len, r);
	helper = job->helper;
	INIT_WORK(&job->work, afd_complete_connect);
	job->completion = *r->completion;
	gb_ob_reference(job->completion.file);
	job->ep = ep;
	job->remote = *remote;
	job->remote_len = remote_len;
	job->request.thread = get_pid(r->thread);
	job->request.process = get_pid(r->process);
	job->request.iosb = r->iosb;
	spin_lock(&helper->pending_lock);
	job->request.cancelled = r->cancelled;
	list_replace(&r->entry, &job->request.entry);
	spin_unlock(&helper->pending_lock);
	queue_work(afd_workers, &job->work);
	return STATUS_PENDING;
}

static NTSTATUS afd_connect(struct gb_afd *file, u64 handle, const void __user *in,
			    u32 len, void __user *out, u32 size, struct afd_request *r)
{
	struct { u8 san; u64 root, leaf; } hdr;
	struct sockaddr_storage remote = {};
	int remote_len = 0;
	u16 raw_af = 0;
	struct afd_async_connect *job = NULL;
	struct gb_afd *ep = file;
	PVOID ref = NULL;
	NTSTATUS st;

	if (len < sizeof(hdr) + sizeof(struct sockaddr_in))
		return STATUS_INVALID_PARAMETER;
	if (size && size < sizeof(IO_STATUS_BLOCK))
		return STATUS_BUFFER_TOO_SMALL;
	if (copy_from_user(&hdr, in, sizeof(hdr)) ||
	    copy_from_user(&raw_af, (const u8 __user *)in + sizeof(hdr), sizeof(raw_af)))
		return STATUS_ACCESS_VIOLATION;
	if (unlikely(gb_trace_session))
		pr_info_ratelimited("glassbone[afd]: connect helper=%d san=%d root=%d leaf=%d self=%d af=%u\n",
			!!file->owner, !!hdr.san, hdr.root && hdr.root != U64_MAX,
			hdr.leaf && hdr.leaf != U64_MAX, hdr.leaf == handle, raw_af);
	if (hdr.san || (hdr.root && hdr.root != U64_MAX))
		return STATUS_NOT_SUPPORTED;
	if (raw_af == AF_INET) {
		struct sockaddr_in sa4;

		if (copy_from_user(&sa4, (const u8 __user *)in + sizeof(hdr), sizeof(sa4)))
			return STATUS_ACCESS_VIOLATION;
		if (!sa4.sin_port || sa4.sin_addr.s_addr != htonl(INADDR_LOOPBACK))
			return STATUS_NOT_SUPPORTED;
		memcpy(&remote, &sa4, sizeof(sa4));
		remote_len = sizeof(sa4);
	} else if (raw_af == WIN_AF_INET6) {
		struct sockaddr_in6 sa6;

		if (len < sizeof(hdr) + sizeof(sa6))
			return STATUS_INVALID_PARAMETER;
		if (copy_from_user(&sa6, (const u8 __user *)in + sizeof(hdr), sizeof(sa6)))
			return STATUS_ACCESS_VIOLATION;
		if (!sa6.sin6_port || !ipv6_addr_loopback(&sa6.sin6_addr))
			return STATUS_NOT_SUPPORTED;
		sa6.sin6_family = AF_INET6;
		memcpy(&remote, &sa6, sizeof(sa6));
		remote_len = sizeof(sa6);
	} else {
		return STATUS_NOT_SUPPORTED;
	}
	if (file->owner) {
		ACCESS_MASK grant;

		st = gb_file_afd_get((HANDLE)(uintptr_t)hdr.leaf, &ref, &ep, &grant);
		if (!NT_SUCCESS(st))
			return st;
		if (!ep->sock || !afd_current_ns(ep) || !(grant & AFD_WRITE)) {
			gb_ob_dereference(ref);
			return STATUS_ACCESS_DENIED;
		}
	} else if (hdr.leaf && hdr.leaf != U64_MAX && hdr.leaf != handle) {
		return STATUS_NOT_SUPPORTED;
	}
	if (remote.ss_family != ep->linux_family) {
		st = STATUS_NOT_SUPPORTED;
		goto release;
	}
	if (file->owner && r->completion) {
		/* Bound both worker occupancy and transient pinned memory across
		 * all processes, including callers opening multiple control files. */
		if (atomic_inc_return(&afd_outstanding) <= 64)
			job = kzalloc(sizeof(*job), GFP_KERNEL_ACCOUNT);
		if (!job) {
			atomic_dec(&afd_outstanding);
			st = STATUS_INSUFFICIENT_RESOURCES;
			goto release;
		}
		job->helper = file;
		job->target = ref;
		if (!afd_pin_iosb(&job->iosb, r->iosb) ||
		    (size && !afd_pin_iosb(&job->result, (u64)(uintptr_t)out))) {
			st = STATUS_ACCESS_VIOLATION;
			goto release;
		}
	}
	st = afd_connect_socket(ep, &remote, remote_len, r, job);
	if (st == STATUS_PENDING)
		return st;
release:
	if (job) {
		afd_release_iosb(&job->result, false, st);
		afd_release_iosb(&job->iosb, false, st);
		afd_free_job(job);
	}
	if (ref)
		gb_ob_dereference(ref);
	if (size && st != STATUS_ACCESS_VIOLATION && st != STATUS_INSUFFICIENT_RESOURCES) {
		IO_STATUS_BLOCK result = { .Pointer = NULL };

		result.Status = st;
		if (copy_to_user(out, &result, sizeof(result)))
			return STATUS_ACCESS_VIOLATION;
	}
	return st;
}

struct afd_watch {
	PVOID ref;
	struct gb_afd *ep;
	wait_queue_entry_t wait;
};

struct afd_poll_item {
	u64 handle;
	u32 mask;
	NTSTATUS status;
};

struct afd_poll_data {
	s64 timeout;
	u32 count;
	u8 unique, reserved[3];
	struct afd_poll_item items[];
};

static u32 afd_ready(struct gb_afd *ep, NTSTATUS *status)
{
	u32 mask = 0;
	__poll_t bits;
	int err;

	*status = STATUS_SUCCESS;
	if (READ_ONCE(ep->closed))
		return AFD_CLOSED;
	if (READ_ONCE(ep->listening)) {
		bits = vfs_poll(ep->file, NULL);
		if (bits & EPOLLIN)
			mask |= AFD_ACCEPT | AFD_READABLE;
		if (bits & EPOLLERR) {
			err = READ_ONCE(ep->sock->sk->sk_err);
			*status = afd_error(err ? -err : -ECONNRESET);
			mask |= AFD_ABORT;
		}
		return mask;
	}
	if (!READ_ONCE(ep->connected) &&
	    !(ep->sock_type == SOCK_DGRAM && READ_ONCE(ep->bound))) {
		*status = READ_ONCE(ep->connect_error);
		return NT_SUCCESS(*status) ? 0 : AFD_CONNECT_FAILED;
	}
	bits = vfs_poll(ep->file, NULL);
	if (bits & EPOLLIN)
		mask |= AFD_READABLE;
	if (bits & EPOLLPRI)
		mask |= AFD_URGENT;
	if (bits & EPOLLOUT)
		mask |= AFD_WRITABLE;
	if (bits & (EPOLLHUP | EPOLLRDHUP))
		mask |= AFD_EOF;
	if (bits & EPOLLERR) {
		err = READ_ONCE(ep->sock->sk->sk_err);
		*status = afd_error(err ? -err : -ECONNRESET);
		mask |= AFD_ABORT;
	}
	return READ_ONCE(ep->connected) ? (mask | AFD_CONNECTED) : mask;
}

/* Relative or absolute NT time in units of 100 ns. Threads wait on the
 * real socket queues, with interrupt and last-handle close cancellation.
 */
static NTSTATUS afd_poll(const void __user *in, u32 len, void __user *out, u32 size, u64 *info,
			 struct afd_request *r)
{
	struct afd_poll_data *data;
	struct afd_watch *watch = NULL;
	u32 i, n, ready = 0, installed = 0;
	NTSTATUS st = STATUS_INVALID_PARAMETER;
	ktime_t deadline;
	bool cancelled = false, wait;

	if (len < sizeof(*data) || len > sizeof(*data) + AFD_MAX_HANDLES * sizeof(data->items[0]))
		return STATUS_INVALID_PARAMETER;
	data = memdup_user(in, len);
	if (IS_ERR(data))
		return afd_error(PTR_ERR(data));
	n = data->count;
	if (!n || n > AFD_MAX_HANDLES || len < struct_size(data, items, n))
		goto done;
	if (size < struct_size(data, items, n)) {
		st = STATUS_BUFFER_TOO_SMALL;
		goto done;
	}
	watch = kcalloc(n, sizeof(*watch), GFP_KERNEL_ACCOUNT);
	if (!watch) {
		st = STATUS_NO_MEMORY;
		goto done;
	}
	for (i = 0; i < n; i++) {
		struct afd_poll_item *e = data->items + i;
		struct gb_afd *ep;
		ACCESS_MASK grant;

		st = gb_file_afd_get((HANDLE)(uintptr_t)e->handle, &watch[i].ref, &ep, &grant);
		if (!NT_SUCCESS(st))
			goto done;
		if (!ep->sock || !afd_current_ns(ep) || !(grant & (AFD_READ | AFD_WRITE)) ||
		    ((e->mask & (AFD_READABLE | AFD_URGENT)) && !(grant & AFD_READ)) ||
		    ((e->mask & AFD_WRITABLE) && !(grant & AFD_WRITE))) {
			gb_ob_dereference(watch[i].ref);
			st = STATUS_ACCESS_DENIED;
			goto done;
		}
		watch[i].ep = ep;
		init_waitqueue_entry(&watch[i].wait, current);
		add_wait_queue(&ep->sock->wq.wait, &watch[i].wait);
		installed++;
	}
	wait = gb_ke_compute_deadline(data->timeout, &deadline);
	for (;;) {
		set_current_state(TASK_INTERRUPTIBLE);
		if (READ_ONCE(r->cancelled)) {
			cancelled = true;
			break;
		}
		for (i = 0; i < n; i++) {
			struct afd_poll_item e = data->items[i];
			u32 triggered = afd_ready(watch[i].ep, &e.status);

			e.mask &= triggered;
			if (e.mask)
				data->items[ready++] = e;
			else if (triggered & AFD_CLOSED)
				cancelled = true;
		}
		if (ready || !wait || cancelled || signal_pending(current))
			break;
		wait = schedule_hrtimeout(&deadline, HRTIMER_MODE_ABS) != 0;
	}
	__set_current_state(TASK_RUNNING);
	if (!ready && (cancelled || signal_pending(current))) {
		st = STATUS_CANCELLED;
		goto done;
	}
	data->count = ready;
	st = afd_put(out, size, data, struct_size(data, items, ready), info);
	if (!ready && NT_SUCCESS(st))
		st = STATUS_TIMEOUT;
done:
	while (installed) {
		struct afd_watch *w = &watch[--installed];

		remove_wait_queue(&w->ep->sock->wq.wait, &w->wait);
		gb_ob_dereference(w->ref);
	}
	kfree(watch);
	kfree(data);
	return st;
}

static NTSTATUS afd_transfer(struct gb_afd *ep, bool send, const void __user *in,
			     u32 len, u64 *info, struct afd_request *r)
{
	struct { u64 array; u32 count, flags, tdi; } request = {};
	struct afd_buf { u32 len, pad; u64 address; } *bufs;
	struct iovec *iov;
	struct msghdr msg = {};
	__poll_t mask = EPOLLERR | EPOLLHUP | (send ? EPOLLOUT : EPOLLIN);
	long left = 5 * HZ;
	u32 i, sum = 0;
	int n = -EINVAL;

	if (len < 20)
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(&request, in, 20))
		return STATUS_ACCESS_VIOLATION;
	if (!request.count || request.count > AFD_MAX_IOV)
		return STATUS_INVALID_PARAMETER;
	if (!READ_ONCE(ep->connected))
		return afd_error(-ENOTCONN);
	bufs = memdup_user(u64_to_user_ptr(request.array), request.count * sizeof(*bufs));
	if (IS_ERR(bufs))
		return afd_error(PTR_ERR(bufs));
	iov = kcalloc(request.count, sizeof(*iov), GFP_KERNEL_ACCOUNT);
	if (!iov) {
		kfree(bufs);
		return STATUS_NO_MEMORY;
	}
	for (i = 0; i < request.count; i++) {
		if (bufs[i].len > MAX_RW_COUNT - sum)
			goto done;
		iov[i].iov_base = u64_to_user_ptr(bufs[i].address);
		iov[i].iov_len = bufs[i].len;
		if (bufs[i].len && !access_ok(iov[i].iov_base, iov[i].iov_len)) {
			n = -EFAULT;
			goto done;
		}
		sum += bufs[i].len;
	}
	if (unlikely(gb_trace_session))
		pr_info_ratelimited("glassbone[afd]: %s buffers=%u bytes=%u flags=%x tdi=%x\n",
				    send ? "send" : "read", request.count, sum,
				    request.flags, request.tdi);
	/* x64 WSABUF descriptors point into the issuing address space. The
	 * socket layer copies through the user iterator, including short I/O.
	 */
	for (;;) {
		iov_iter_init(&msg.msg_iter, send ? ITER_SOURCE : ITER_DEST,
			      iov, request.count, sum);
		msg.msg_flags = MSG_DONTWAIT | MSG_NOSIGNAL;
		if (send)
			n = sock_sendmsg(ep->sock, &msg);
		else
			n = sock_recvmsg(ep->sock, &msg, MSG_DONTWAIT |
					 ((request.tdi & 0x80) ? MSG_PEEK : 0));
		if (n != -EAGAIN || READ_ONCE(ep->nonblocking))
			break;
		left = wait_event_interruptible_timeout(ep->sock->wq.wait,
			READ_ONCE(r->cancelled) || (vfs_poll(ep->file, NULL) & mask), left);
		if (left <= 0 || READ_ONCE(r->cancelled)) {
			n = !left ? -ETIMEDOUT : -EINTR;
			break;
		}
	}
done:
	kfree(iov);
	kfree(bufs);
	if (n < 0)
		return afd_error(n);
	*info = n;
	return STATUS_SUCCESS;
}

/* Only the provider interprets the shared context. */
static NTSTATUS afd_context(struct gb_afd *ep, bool set, const void __user *in, u32 len,
			    void __user *out, u32 size, u64 *info)
{
	void *data = NULL;
	NTSTATUS st = STATUS_SUCCESS;

	if (set) {
		if (len > AFD_MAX_CONTEXT)
			return STATUS_INVALID_PARAMETER;
		if (len) {
			data = memdup_user(in, len);
			if (IS_ERR(data))
				return afd_error(PTR_ERR(data));
		}
	}
	mutex_lock(&ep->lock);
	if (set) {
		swap(ep->context, data);
		ep->context_len = len;
	} else {
		st = afd_put(out, size, ep->context, ep->context_len, info);
	}
	mutex_unlock(&ep->lock);
	kfree(data);
	return st;
}

static NTSTATUS afd_information(struct gb_afd *ep, bool set, const void __user *in, u32 len,
				void __user *out, u32 size, u64 *info)
{
	struct { u32 type, pad; u64 value; } p;
	struct sock *sk = ep->sock->sk;
	int val;

	if (len < sizeof(p))
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(&p, in, sizeof(p)))
		return STATUS_ACCESS_VIOLATION;
	if (unlikely(gb_trace_session))
		pr_info_ratelimited("glassbone[afd]: %s information class=%u\n",
				    set ? "set" : "get", p.type);
	if (set) {
		switch (p.type) {
		case 0: /* AFD_INLINE_MODE */
			val = (u8)p.value != 0;
			return afd_error(sock_setsockopt(ep->sock, SOL_SOCKET, SO_OOBINLINE,
							 KERNEL_SOCKPTR(&val), sizeof(val)));
		case 2: /* AFD_NONBLOCKING_MODE */
			WRITE_ONCE(ep->nonblocking, (u8)p.value != 0);
			return STATUS_SUCCESS;
		case 6: /* AFD_RECEIVE_WINDOW_SIZE */
			val = (int)min_t(u64, p.value, (u64)INT_MAX);
			return afd_error(sock_setsockopt(ep->sock, SOL_SOCKET, SO_RCVBUF,
							 KERNEL_SOCKPTR(&val), sizeof(val)));
		case 7: /* AFD_SEND_WINDOW_SIZE */
			val = (int)min_t(u64, p.value, (u64)INT_MAX);
			return afd_error(sock_setsockopt(ep->sock, SOL_SOCKET, SO_SNDBUF,
							 KERNEL_SOCKPTR(&val), sizeof(val)));
		case 9: /* AFD_CIRCULAR_QUEUEING */
			WRITE_ONCE(ep->circular_queueing, (u8)p.value != 0);
			return STATUS_SUCCESS;
		case 11: /* AFD_REPORT_PORT_UNREACHABLE */
			WRITE_ONCE(ep->report_port_unreach, (u8)p.value != 0);
			return STATUS_SUCCESS;
		default:
			return STATUS_NOT_SUPPORTED;
		}
	}
	p.pad = 0;
	switch (p.type) {
	case 0: p.value = sock_flag(sk, SOCK_URGINLINE) ? 1 : 0; break;
	case 2: p.value = READ_ONCE(ep->nonblocking); break;
	case 4: p.value = 65536; break; /* AFD_MAX_SEND_SIZE */
	case 5: p.value = 0; break; /* AFD_SENDS_PENDING */
	case 6: p.value = READ_ONCE(sk->sk_rcvbuf); break;
	case 7: p.value = READ_ONCE(sk->sk_sndbuf); break;
	case 8:
		mutex_lock(&ep->lock);
		p.value = ep->connected ? ktime_get_boottime_seconds() - ep->connected_at : U32_MAX;
		mutex_unlock(&ep->lock);
		break;
	case 9: p.value = READ_ONCE(ep->circular_queueing); break;
	case 10: p.value = 0; break; /* Ungrouped endpoints only. */
	case 11: p.value = READ_ONCE(ep->report_port_unreach); break;
	default: return STATUS_NOT_SUPPORTED;
	}
	return afd_put(out, size, &p, sizeof(p), info);
}

/* https://ntdoc.m417z.com/afd_tl_io_control_info */
static NTSTATUS afd_transport(struct gb_afd *ep, ACCESS_MASK grant, const void __user *in,
			      u32 len, void __user *out, u32 size, u64 *info)
{
	struct { u32 type, level, code; u8 endpoint; u64 data, bytes; } request;
	struct sock *sk = ep->sock->sk;
	int value, opt;

	if (len < sizeof(request))
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(&request, in, sizeof(request)))
		return STATUS_ACCESS_VIOLATION;
	if (unlikely(gb_trace_session))
		pr_info_ratelimited("glassbone[afd]: transport type=%u level=%x code=%x endpoint=%u bytes=%llu\n",
			request.type, request.level, request.code, request.endpoint, request.bytes);
	if (!request.endpoint || request.bytes > AFD_MAX_CONTEXT)
		return STATUS_INVALID_PARAMETER;
	if (request.bytes && !access_ok(u64_to_user_ptr(request.data), request.bytes))
		return STATUS_ACCESS_VIOLATION;
	if (!(grant & (request.type == 2 ? AFD_READ : AFD_WRITE)))
		return STATUS_ACCESS_DENIED;
	/* SO_REUSE_UNICASTPORT defers ephemeral allocation to connect, allowing
	 * different destination tuples to share the same source port. This is
	 * the IP_BIND_ADDRESS_NO_PORT contract, distinct from SO_REUSEADDR.
	 */
	if (request.level == 0xffff && request.code == 0x3007) {
		int err = 0;

		if (request.type == 2) {
			value = READ_ONCE(ep->reuse_unicast);
			return afd_put(out, size, &value, size == 1 ? 1 : sizeof(value), info);
		}
		if (request.type != 1 || (request.bytes != 1 && request.bytes != sizeof(value)))
			return STATUS_INVALID_PARAMETER;
		value = 0;
		if (copy_from_user(&value, u64_to_user_ptr(request.data), request.bytes))
			return STATUS_ACCESS_VIOLATION;
		value = !!value;
		mutex_lock(&ep->lock);
		if (ep->linux_family == AF_INET)
			err = ip_setsockopt(sk, IPPROTO_IP, IP_BIND_ADDRESS_NO_PORT,
					    KERNEL_SOCKPTR(&value), sizeof(value));
		if (!err)
			WRITE_ONCE(ep->reuse_unicast, value);
		mutex_unlock(&ep->lock);
		return afd_error(err);
	}
	if (request.type == 2 && request.level == 0xffff) { /* SOL_SOCKET getsockopt */
		if (request.code == 0x0080) { /* SO_LINGER */
			u16 lg[2] = { READ_ONCE(ep->linger_onoff), READ_ONCE(ep->linger_sec) };

			return afd_put(out, size, lg, sizeof(lg), info);
		}
		if (size < sizeof(value))
			return STATUS_BUFFER_TOO_SMALL;
		switch (request.code) {
		case 0x0004: value = sk->sk_reuse ? 1 : 0; break; /* SO_REUSEADDR */
		case 0x0008: value = sock_flag(sk, SOCK_KEEPOPEN) ? 1 : 0; break; /* SO_KEEPALIVE */
		case 0x0020: value = sock_flag(sk, SOCK_BROADCAST) ? 1 : 0; break; /* SO_BROADCAST */
		case 0x0100: value = sock_flag(sk, SOCK_URGINLINE) ? 1 : 0; break; /* SO_OOBINLINE */
		case 0x1001: value = READ_ONCE(sk->sk_sndbuf); break;
		case 0x1002: value = READ_ONCE(sk->sk_rcvbuf); break;
		case 0x1004: value = READ_ONCE(ep->listening) ? 1 : 0; break; /* SO_ACCEPTCONN */
		case 0x1005: value = (int)READ_ONCE(ep->snd_timeout_ms); break; /* SO_SNDTIMEO */
		case 0x1006: value = (int)READ_ONCE(ep->rcv_timeout_ms); break; /* SO_RCVTIMEO */
		case 0x1007: /* SO_ERROR */
			value = xchg(&ep->pending_error, 0);
			if (!value && !READ_ONCE(ep->connecting))
				value = -sock_error(sk);
			switch (value) {
			case 0: value = 0; break;
			case ECONNREFUSED: value = 10061; break;
			case ECONNRESET: value = 10054; break;
			case ETIMEDOUT: value = 10060; break;
			case EPIPE: case ENOTCONN: value = 10057; break;
			default: value = 10053; break;
			}
			break;
		case 0x1008: value = ep->sock->type; break;
		case 0x2008: value = ep->sock_type == SOCK_DGRAM ? 65507 : -1; break; /* SO_MAX_MSG_SIZE */
		case 0x3005: /* SO_CONNECT_TIME */
			mutex_lock(&ep->lock);
			value = ep->connected ?
				(int)(ktime_get_boottime_seconds() - ep->connected_at) : -1;
			mutex_unlock(&ep->lock);
			break;
		case 0xfffffffbU: value = READ_ONCE(ep->exclusive_addr) ? 1 : 0; break; /* SO_EXCLUSIVEADDRUSE */
		default: return STATUS_NOT_SUPPORTED;
		}
		return afd_put(out, size, &value, sizeof(value), info);
	}
	if (request.type == 1 && request.level == 0xffff) { /* SOL_SOCKET setsockopt */
		if (request.code == 0x0080) { /* SO_LINGER */
			u16 lg[2];
			struct linger l;

			if (request.bytes != sizeof(lg))
				return STATUS_INVALID_PARAMETER;
			if (copy_from_user(lg, u64_to_user_ptr(request.data), sizeof(lg)))
				return STATUS_ACCESS_VIOLATION;
			l.l_onoff = lg[0] ? 1 : 0;
			l.l_linger = lg[1];
			WRITE_ONCE(ep->linger_onoff, lg[0]);
			WRITE_ONCE(ep->linger_sec, lg[1]);
			return afd_error(sock_setsockopt(ep->sock, SOL_SOCKET, SO_LINGER,
							 KERNEL_SOCKPTR(&l), sizeof(l)));
		}
		if (request.code == 0xffffff7fU) { /* SO_DONTLINGER */
			struct linger l = { };

			if (request.bytes != sizeof(value))
				return STATUS_INVALID_PARAMETER;
			if (copy_from_user(&value, u64_to_user_ptr(request.data), sizeof(value)))
				return STATUS_ACCESS_VIOLATION;
			l.l_onoff = value ? 0 : 1;
			WRITE_ONCE(ep->linger_onoff, (u16)l.l_onoff);
			WRITE_ONCE(ep->linger_sec, 0);
			return afd_error(sock_setsockopt(ep->sock, SOL_SOCKET, SO_LINGER,
							 KERNEL_SOCKPTR(&l), sizeof(l)));
		}
		if (request.code == 0xfffffffbU) { /* SO_EXCLUSIVEADDRUSE */
			if (request.bytes != sizeof(value))
				return STATUS_INVALID_PARAMETER;
			if (copy_from_user(&value, u64_to_user_ptr(request.data), sizeof(value)))
				return STATUS_ACCESS_VIOLATION;
			WRITE_ONCE(ep->exclusive_addr, !!value);
			if (value) {
				int zero = 0;

				(void)sock_setsockopt(ep->sock, SOL_SOCKET, SO_REUSEADDR,
						      KERNEL_SOCKPTR(&zero), sizeof(zero));
			}
			return STATUS_SUCCESS;
		}
		if (request.code == 0x1005 || request.code == 0x1006) { /* SO_SNDTIMEO / SO_RCVTIMEO */
			struct __kernel_sock_timeval tv;

			if (request.bytes != sizeof(value))
				return STATUS_INVALID_PARAMETER;
			if (copy_from_user(&value, u64_to_user_ptr(request.data), sizeof(value)))
				return STATUS_ACCESS_VIOLATION;
			tv.tv_sec = (u32)value / 1000U;
			tv.tv_usec = ((u32)value % 1000U) * 1000U;
			if (request.code == 0x1005)
				WRITE_ONCE(ep->snd_timeout_ms, (u32)value);
			else
				WRITE_ONCE(ep->rcv_timeout_ms, (u32)value);
			opt = request.code == 0x1005 ? SO_SNDTIMEO_NEW : SO_RCVTIMEO_NEW;
			return afd_error(sock_setsockopt(ep->sock, SOL_SOCKET, opt,
							 KERNEL_SOCKPTR(&tv), sizeof(tv)));
		}
		switch (request.code) {
		case 0x0004: opt = SO_REUSEADDR; break;
		case 0x0008: opt = SO_KEEPALIVE; break;
		case 0x0020: opt = SO_BROADCAST; break;
		case 0x0100: opt = SO_OOBINLINE; break;
		case 0x1001: opt = SO_SNDBUF; break;
		case 0x1002: opt = SO_RCVBUF; break;
		default: return STATUS_NOT_SUPPORTED;
		}
		if (request.bytes != sizeof(value))
			return STATUS_INVALID_PARAMETER;
		if (copy_from_user(&value, u64_to_user_ptr(request.data), sizeof(value)))
			return STATUS_ACCESS_VIOLATION;
		return afd_error(sock_setsockopt(ep->sock, SOL_SOCKET, opt, KERNEL_SOCKPTR(&value),
						 sizeof(value)));
	}
	if (request.level == IPPROTO_TCP && request.code == 1 && ep->sock_proto == IPPROTO_TCP) {
		/* TCP_NODELAY */
		if (request.type == 2) {
			value = READ_ONCE(ep->tcp_nodelay) ? 1 : 0;
			return afd_put(out, size, &value, sizeof(value), info);
		}
		if (request.type == 1 && ep->sock->ops && ep->sock->ops->setsockopt) {
			int err;

			if (request.bytes != sizeof(value))
				return STATUS_INVALID_PARAMETER;
			if (copy_from_user(&value, u64_to_user_ptr(request.data), sizeof(value)))
				return STATUS_ACCESS_VIOLATION;
			err = ep->sock->ops->setsockopt(ep->sock, IPPROTO_TCP, TCP_NODELAY,
							KERNEL_SOCKPTR(&value), sizeof(value));
			if (!err)
				WRITE_ONCE(ep->tcp_nodelay, !!value);
			return afd_error(err);
		}
	}
	if (request.level == 41 && request.code == 27 && ep->linux_family == AF_INET6) {
		/* IPPROTO_IPV6 / IPV6_V6ONLY */
		if (request.type == 2) {
			value = READ_ONCE(ep->v6only) ? 1 : 0;
			return afd_put(out, size, &value, sizeof(value), info);
		}
		if (request.type == 1 && ep->sock->ops && ep->sock->ops->setsockopt) {
			int err;

			if (request.bytes != sizeof(value))
				return STATUS_INVALID_PARAMETER;
			if (copy_from_user(&value, u64_to_user_ptr(request.data), sizeof(value)))
				return STATUS_ACCESS_VIOLATION;
			err = ep->sock->ops->setsockopt(ep->sock, IPPROTO_IPV6, IPV6_V6ONLY,
							KERNEL_SOCKPTR(&value), sizeof(value));
			if (!err)
				WRITE_ONCE(ep->v6only, !!value);
			return afd_error(err);
		}
	}
	if (request.type == 3 && !request.level && request.code == 0x8004667eU) { /* FIONBIO */
		if (request.bytes != sizeof(value))
			return STATUS_INVALID_PARAMETER;
		if (copy_from_user(&value, u64_to_user_ptr(request.data), sizeof(value)))
			return STATUS_ACCESS_VIOLATION;
		WRITE_ONCE(ep->nonblocking, !!value);
		return STATUS_SUCCESS;
	}
	if (request.type == 3 && !request.level && request.code == 0x4004667fU) { /* FIONREAD */
		struct sk_buff *skb;
		u32 avail = 0;

		spin_lock_bh(&sk->sk_receive_queue.lock);
		skb_queue_walk(&sk->sk_receive_queue, skb)
			avail += skb->len;
		spin_unlock_bh(&sk->sk_receive_queue.lock);
		return afd_put(out, size, &avail, sizeof(avail), info);
	}
	return STATUS_NOT_SUPPORTED;
}

static NTSTATUS afd_start_listen(struct gb_afd *ep, const void __user *in, u32 len)
{
	struct {
		u8 san;
		u8 pad0[3];
		u32 backlog;
		u8 delayed;
		u8 pad1[3];
	} req;
	int err;

	if (len < sizeof(req))
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(&req, in, sizeof(req)))
		return STATUS_ACCESS_VIOLATION;
	if (req.san || ep->sock_type != SOCK_STREAM)
		return STATUS_NOT_SUPPORTED;
	mutex_lock(&ep->lock);
	err = ep->connected || ep->connecting ? -EINVAL :
		kernel_listen(ep->sock, clamp_t(int, req.backlog ? req.backlog : 128U, 1, SOMAXCONN));
	if (!err)
		WRITE_ONCE(ep->listening, true);
	mutex_unlock(&ep->lock);
	return afd_error(err);
}

static NTSTATUS afd_event_select(struct gb_afd *ep, const void __user *in, u32 len)
{
	struct {
		u64 event_h;
		u32 events;
	} req;
	PVOID ev = NULL, old_ev = NULL;
	NTSTATUS st, dummy_st = STATUS_SUCCESS;

	if (len < 12)
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(&req, in, 12))
		return STATUS_ACCESS_VIOLATION;
	if (req.event_h && req.events) {
		st = gb_ob_reference_granted((HANDLE)(uintptr_t)req.event_h,
					     gb_ke_event_type, 0x0002U, &ev);
		if (!NT_SUCCESS(st))
			return st;
	}
	mutex_lock(&ep->lock);
	old_ev = ep->select_event;
	ep->select_event = (PKEVENT)ev;
	ep->select_mask = ev ? req.events : 0U;
	mutex_unlock(&ep->lock);
	if (old_ev)
		gb_ob_dereference(old_ev);
	if (ev && (afd_ready(ep, &dummy_st) & req.events))
		gb_ke_set_event((PKEVENT)ev);
	return STATUS_SUCCESS;
}

static NTSTATUS afd_enum_network_events(struct gb_afd *ep, const void __user *in, u32 len,
					void __user *out, u32 size, u64 *info)
{
	struct {
		u32 events;
		NTSTATUS status[AFD_NUM_POLL_EVENTS];
	} res = { };
	u32 mask, triggered, i;
	NTSTATUS err_st = STATUS_SUCCESS;

	if (len >= sizeof(u64)) {
		u64 event_h = 0;
		PVOID ev = NULL;
		NTSTATUS st;

		if (copy_from_user(&event_h, in, sizeof(event_h)))
			return STATUS_ACCESS_VIOLATION;
		if (event_h) {
			st = gb_ob_reference_granted((HANDLE)(uintptr_t)event_h,
						     gb_ke_event_type, 0x0002U, &ev);
			if (!NT_SUCCESS(st))
				return st;
			gb_ke_reset_event((PKEVENT)ev);
			gb_ob_dereference(ev);
		}
	}
	mask = READ_ONCE(ep->select_mask);
	triggered = afd_ready(ep, &err_st);
	if (mask)
		triggered &= mask;
	res.events = triggered;
	if (!NT_SUCCESS(err_st)) {
		for (i = 0; i < AFD_NUM_POLL_EVENTS; i++) {
			if (triggered & BIT(i))
				res.status[i] = err_st;
		}
	}
	return afd_put(out, size, &res, sizeof(res), info);
}

static NTSTATUS afd_dispatch(struct gb_afd *ep, ACCESS_MASK grant, const u64 *a, u64 *info,
			     struct afd_request *r)
{
	const void __user *in = u64_to_user_ptr(a[6]);
	void __user *out = u64_to_user_ptr(a[8]);
	u32 code = a[5], len = a[7], size = a[9], mode;
	ACCESS_MASK need = AFD_READ;

	if (READ_ONCE(ep->closed))
		return STATUS_INVALID_HANDLE;
	if (!afd_current_ns(ep))
		return STATUS_ACCESS_DENIED;
	if (ep->owner && code != AFD_CONNECT && code != AFD_POLL)
		return STATUS_INVALID_DEVICE_REQUEST;
	if (a[2])
		return STATUS_NOT_SUPPORTED; /* No deferred user APC delivery. */
	if (code == AFD_SEND || code == AFD_SET_INFO || code == AFD_SET_CONTEXT ||
	    code == AFD_BIND || code == AFD_CONNECT || code == AFD_DISCONNECT ||
	    code == AFD_START_LISTEN || code == AFD_EVENT_SELECT)
		need = AFD_WRITE;
	else if (code == AFD_POLL || code == AFD_TRANSPORT)
		need = AFD_READ | AFD_WRITE; /* Each selected file is also checked. */
	if (!(grant & need))
		return STATUS_ACCESS_DENIED;
	if ((len && !access_ok(in, len)) || (size && !access_ok(out, size)))
		return STATUS_ACCESS_VIOLATION;
	switch (code) {
	case AFD_TRANSPORT:
		return afd_transport(ep, grant, in, len, out, size, info);
	case AFD_BIND: return afd_bind(ep, in, len, out, size, info);
	case AFD_CONNECT: return afd_connect(ep, a[0], in, len, out, size, r);
	case AFD_START_LISTEN: return afd_start_listen(ep, in, len);
	case AFD_ADDRESS: case AFD_PEER:
		return afd_address(ep, code == AFD_PEER, out, size, info);
	case AFD_POLL:
		return afd_poll(in, len, out, size, info, r);
	case AFD_SEND: case AFD_RECEIVE:
		return afd_transfer(ep, code == AFD_SEND, in, len, info, r);
	case AFD_SET_CONTEXT: case AFD_GET_CONTEXT:
		return afd_context(ep, code == AFD_SET_CONTEXT, in, len, out, size, info);
	case AFD_SET_INFO: case AFD_GET_INFO:
		return afd_information(ep, code == AFD_SET_INFO, in, len, out, size, info);
	case AFD_EVENT_SELECT:
		return afd_event_select(ep, in, len);
	case AFD_ENUM_NETWORK_EVENTS:
		return afd_enum_network_events(ep, in, len, out, size, info);
	case AFD_DISCONNECT:
		if (len < 16)
			return STATUS_INVALID_PARAMETER;
		if (copy_from_user(&mode, in, sizeof(mode)))
			return STATUS_ACCESS_VIOLATION;
		if (!mode || mode > 3)
			return STATUS_NOT_SUPPORTED;
		if (!READ_ONCE(ep->connected))
			return afd_error(-ENOTCONN);
		return afd_error(kernel_sock_shutdown(ep->sock, mode == 1 ? SHUT_WR :
						mode == 2 ? SHUT_RD : SHUT_RDWR));
	default:
		return STATUS_INVALID_DEVICE_REQUEST;
	}
}

NTSTATUS gb_afd_ioctl(struct gb_afd *ep, ACCESS_MASK grant, const u64 *a, u64 *info,
		      const struct gb_afd_completion *completion)
{
	struct afd_request r = {
		.task = current, .process = task_tgid(current), .thread = task_pid(current),
		.iosb = a[4], .completion = completion,
	};
	u32 code = a[5];
	bool can_wait = code == AFD_CONNECT || code == AFD_POLL ||
			code == AFD_SEND || code == AFD_RECEIVE;
	NTSTATUS st;

	if (can_wait) {
		spin_lock(&ep->pending_lock);
		list_add_tail(&r.entry, &ep->pending);
		spin_unlock(&ep->pending_lock);
	}
	st = afd_dispatch(ep, grant, a, info, &r);
	if (can_wait && st != STATUS_PENDING) {
		spin_lock(&ep->pending_lock);
		list_del(&r.entry);
		spin_unlock(&ep->pending_lock);
	}

	if (unlikely(gb_trace_session))
		pr_info_ratelimited("glassbone[afd]: ioctl=%x grant=%x in=%u out=%u apc=%u event=%u helper=%d ctx=%d -> %08x bytes=%llu\n",
				    code, grant, (u32)a[7], (u32)a[9], !!a[2], !!a[1], !!ep->owner, !!a[3],
				    (u32)st, *info);
	return st;
}
