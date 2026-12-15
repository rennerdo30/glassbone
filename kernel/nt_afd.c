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
#include <linux/in.h>
#include <linux/net.h>
#include <linux/nsproxy.h>
#include <linux/poll.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/uio.h>
#include <net/ip.h>
#include <net/sock.h>
#include <net/tcp_states.h>

#include "nt_afd.h"
#include "nt_exports.h"
#include "nt_ke.h"
#include "nt_ob.h"

#define AFD_BIND           0x12003
#define AFD_CONNECT        0x12007
#define AFD_RECEIVE        0x12017
#define AFD_SEND           0x1201f
#define AFD_POLL           0x12024
#define AFD_DISCONNECT     0x1202b
#define AFD_ADDRESS        0x1202f
#define AFD_SET_INFO       0x1203b
#define AFD_PEER           0x1203f
#define AFD_GET_CONTEXT    0x12043
#define AFD_SET_CONTEXT    0x12047
#define AFD_GET_INFO       0x1207b
#define AFD_TRANSPORT      0x120bf

#define AFD_READABLE       0x001
#define AFD_URGENT         0x002
#define AFD_WRITABLE       0x004
#define AFD_EOF            0x008
#define AFD_ABORT          0x010
#define AFD_CLOSED         0x020
#define AFD_CONNECTED      0x040
#define AFD_CONNECT_FAILED 0x100
#define AFD_READ           1U
#define AFD_WRITE          2U
#define AFD_MAX_IOV        64U
#define AFD_MAX_HANDLES    256U
#define AFD_MAX_CONTEXT    65536U

struct gb_afd {
	struct file *file;
	struct socket *sock;
	struct mutex lock;
	void *context;
	u32 context_len;
	bool closed;
	bool nonblocking;
	bool reuse_unicast;
	bool bound;
	bool connected;
	u64 connected_at;
	NTSTATUS connect_error;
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
	return current->nsproxy && current->mm && ep->sock &&
	       sock_net(ep->sock->sk) == current->nsproxy->net_ns;
}

/* FILE_FULL_EA_INFORMATION followed by AfdOpenPacketXX and
 * AFD_OPEN_PACKET. No named transport, group, raw or datagram support.
 */
static NTSTATUS afd_parse_ea(u64 ea, u32 len)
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
	if (p.transport_bytes || p.group || (p.endpoint_flags & ~BIT(24)) ||
	    p.family != AF_INET || p.type != SOCK_STREAM ||
	    (p.protocol && p.protocol != IPPROTO_TCP))
		return STATUS_NOT_SUPPORTED;
	return STATUS_SUCCESS;
}

NTSTATUS gb_afd_open(struct gb_afd **out, u64 ea, u32 len)
{
	struct gb_afd *ep;
	NTSTATUS st;
	int err;

	*out = NULL;
	if (!current->mm || !current->nsproxy || (current->flags & PF_KTHREAD))
		return STATUS_ACCESS_DENIED;
	st = afd_parse_ea(ea, len);
	if (!NT_SUCCESS(st))
		return st;
	ep = kzalloc(sizeof(*ep), GFP_KERNEL_ACCOUNT);
	if (!ep)
		return STATUS_NO_MEMORY;
	mutex_init(&ep->lock);
	/* sock_create uses the invoking task's credentials and net namespace. */
	err = sock_create(AF_INET, SOCK_STREAM, IPPROTO_TCP, &ep->sock);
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

void gb_afd_close(struct gb_afd *ep)
{
	if (ep) {
		WRITE_ONCE(ep->closed, true);
		wake_up_interruptible_all(&ep->sock->wq.wait);
	}
}

void gb_afd_free(struct gb_afd *ep)
{
	if (ep) {
		fput(ep->file);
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
	struct sockaddr_in addr = {};
	int n;

	n = peer ? kernel_getpeername(ep->sock, (void *)&addr) :
		   kernel_getsockname(ep->sock, (void *)&addr);
	if (n < 0)
		return afd_error(n);
	return afd_put(out, size, &addr, sizeof(addr), info);
}

static NTSTATUS afd_bind(struct gb_afd *ep, const void __user *in, u32 len,
			 void __user *out, u32 size, u64 *info)
{
	struct { u32 sharing; struct sockaddr_in local; } request;
	int err;

	if (len < sizeof(request))
		return STATUS_INVALID_PARAMETER;
	if (size && size < sizeof(request.local))
		return STATUS_BUFFER_TOO_SMALL;
	if (copy_from_user(&request, in, sizeof(request)))
		return STATUS_ACCESS_VIOLATION;
	if (request.sharing > 3 || request.local.sin_family != AF_INET ||
	    request.local.sin_port || (request.local.sin_addr.s_addr &&
	    request.local.sin_addr.s_addr != htonl(INADDR_LOOPBACK)))
		return STATUS_NOT_SUPPORTED;
	/* A wildcard ephemeral bind is confined to the transport's loopback scope. */
	request.local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	mutex_lock(&ep->lock);
	err = ep->bound ? -EINVAL : kernel_bind(ep->sock, (void *)&request.local,
						sizeof(request.local));
	if (!err)
		ep->bound = true;
	mutex_unlock(&ep->lock);
	if (err || !size)
		return afd_error(err);
	return afd_address(ep, false, out, size, info);
}

static NTSTATUS afd_connect(struct gb_afd *ep, u64 handle, const void __user *in, u32 len)
{
	struct { u8 san; u64 root, leaf; struct sockaddr_in remote; } request;
	const struct sock *sk = ep->sock->sk;
	long left;
	int err;

	if (len < sizeof(request))
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(&request, in, sizeof(request)))
		return STATUS_ACCESS_VIOLATION;
	if (request.san || (request.root && request.root != U64_MAX) ||
	    (request.leaf && request.leaf != U64_MAX && request.leaf != handle) ||
	    request.remote.sin_family != AF_INET || !request.remote.sin_port ||
	    request.remote.sin_addr.s_addr != htonl(INADDR_LOOPBACK))
		return STATUS_NOT_SUPPORTED;
	if (mutex_lock_interruptible(&ep->lock))
		return STATUS_CANCELLED;
	if (ep->connected) {
		mutex_unlock(&ep->lock);
		return (NTSTATUS)0xc000023b; /* CONNECTION_ACTIVE */
	}
	err = kernel_connect(ep->sock, (void *)&request.remote, sizeof(request.remote), O_NONBLOCK);
	if (err == -EINPROGRESS) {
		/* Finish this request in the issuing thread. No user pointer
		 * or stack-based completion record survives the syscall.
		 */
		left = wait_event_interruptible_timeout(ep->sock->wq.wait,
			READ_ONCE(ep->closed) || READ_ONCE(sk->sk_state) != TCP_SYN_SENT,
			5 * HZ);
		if (left <= 0 || READ_ONCE(ep->closed))
			err = !left ? -ETIMEDOUT : -EINTR;
		else
			err = kernel_connect(ep->sock, (void *)&request.remote,
					     sizeof(request.remote), O_NONBLOCK);
	}
	if (!err) {
		ep->bound = true;
		ep->connected_at = ktime_get_boottime_seconds();
		WRITE_ONCE(ep->connected, true);
	}
	WRITE_ONCE(ep->connect_error, afd_error(err));
	mutex_unlock(&ep->lock);
	wake_up_interruptible_all(&ep->sock->wq.wait);
	return afd_error(err);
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
	if (!READ_ONCE(ep->connected)) {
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
	return mask | AFD_CONNECTED;
}

/* Relative or absolute NT time in units of 100 ns. Threads wait on the
 * real socket queues, with interrupt and last-handle close cancellation.
 */
static NTSTATUS afd_poll(const void __user *in, u32 len, void __user *out, u32 size, u64 *info)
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
		if (!afd_current_ns(ep) || !(grant & (AFD_READ | AFD_WRITE)) ||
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
			     u32 len, u64 *info)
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
			READ_ONCE(ep->closed) || (vfs_poll(ep->file, NULL) & mask), left);
		if (left <= 0 || READ_ONCE(ep->closed)) {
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

	if (len < sizeof(p))
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(&p, in, sizeof(p)))
		return STATUS_ACCESS_VIOLATION;
	if (unlikely(gb_trace_session))
		pr_info_ratelimited("glassbone[afd]: %s information class=%u\n",
				    set ? "set" : "get", p.type);
	if (set) {
		if (p.type == 2) { /* AFD_NONBLOCKING_MODE */
			WRITE_ONCE(ep->nonblocking, (u8)p.value != 0);
			return STATUS_SUCCESS;
		}
		return STATUS_NOT_SUPPORTED;
	}
	p.pad = 0;
	switch (p.type) {
	case 2: p.value = READ_ONCE(ep->nonblocking); break;
	case 6: p.value = READ_ONCE(sk->sk_rcvbuf); break;
	case 7: p.value = READ_ONCE(sk->sk_sndbuf); break;
	case 8:
		mutex_lock(&ep->lock);
		p.value = ep->connected ? ktime_get_boottime_seconds() - ep->connected_at : U32_MAX;
		mutex_unlock(&ep->lock);
		break;
	case 10: p.value = 0; break; /* Ungrouped endpoints only. */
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
		int err;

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
		err = ip_setsockopt(sk, IPPROTO_IP, IP_BIND_ADDRESS_NO_PORT,
				    KERNEL_SOCKPTR(&value), sizeof(value));
		if (!err)
			WRITE_ONCE(ep->reuse_unicast, value);
		mutex_unlock(&ep->lock);
		return afd_error(err);
	}
	if (request.type == 2 && request.level == 0xffff) { /* SOL_SOCKET */
		if (size < sizeof(value))
			return STATUS_BUFFER_TOO_SMALL;
		switch (request.code) {
		case 0x1001: value = READ_ONCE(sk->sk_sndbuf); break;
		case 0x1002: value = READ_ONCE(sk->sk_rcvbuf); break;
		case 0x1007: /* SO_ERROR */
			switch (-sock_error(sk)) {
			case 0: value = 0; break;
			case ECONNREFUSED: value = 10061; break;
			case ECONNRESET: value = 10054; break;
			case ETIMEDOUT: value = 10060; break;
			case EPIPE: case ENOTCONN: value = 10057; break;
			default: value = 10053; break;
			}
			break;
		case 0x1008: value = ep->sock->type; break;
		default: return STATUS_NOT_SUPPORTED;
		}
		return afd_put(out, size, &value, sizeof(value), info);
	}
	if (request.type == 1 && request.level == 0xffff) {
		switch (request.code) {
		case 8: opt = SO_KEEPALIVE; break;
		case 0x100: opt = SO_OOBINLINE; break;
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
	if (request.type == 3 && !request.level && request.code == 0x8004667eU) { /* FIONBIO */
		if (request.bytes != sizeof(value))
			return STATUS_INVALID_PARAMETER;
		if (copy_from_user(&value, u64_to_user_ptr(request.data), sizeof(value)))
			return STATUS_ACCESS_VIOLATION;
		WRITE_ONCE(ep->nonblocking, !!value);
		return STATUS_SUCCESS;
	}
	return STATUS_NOT_SUPPORTED;
}

static NTSTATUS afd_dispatch(struct gb_afd *ep, ACCESS_MASK grant, const u64 *a, u64 *info)
{
	const void __user *in = u64_to_user_ptr(a[6]);
	void __user *out = u64_to_user_ptr(a[8]);
	u32 code = a[5], len = a[7], size = a[9], mode;
	ACCESS_MASK need = AFD_READ;

	if (READ_ONCE(ep->closed))
		return STATUS_INVALID_HANDLE;
	if (!afd_current_ns(ep))
		return STATUS_ACCESS_DENIED;
	if (a[2])
		return STATUS_NOT_SUPPORTED; /* No deferred user APC delivery. */
	if (code == AFD_SEND || code == AFD_SET_INFO || code == AFD_SET_CONTEXT ||
	    code == AFD_BIND || code == AFD_CONNECT || code == AFD_DISCONNECT)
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
	case AFD_CONNECT: return afd_connect(ep, a[0], in, len);
	case AFD_ADDRESS: case AFD_PEER:
		return afd_address(ep, code == AFD_PEER, out, size, info);
	case AFD_POLL:
		return afd_poll(in, len, out, size, info);
	case AFD_SEND: case AFD_RECEIVE:
		return afd_transfer(ep, code == AFD_SEND, in, len, info);
	case AFD_SET_CONTEXT: case AFD_GET_CONTEXT:
		return afd_context(ep, code == AFD_SET_CONTEXT, in, len, out, size, info);
	case AFD_SET_INFO: case AFD_GET_INFO:
		return afd_information(ep, code == AFD_SET_INFO, in, len, out, size, info);
	case AFD_DISCONNECT:
		if (len < 16)
			return STATUS_INVALID_PARAMETER;
		if (copy_from_user(&mode, in, sizeof(mode)))
			return STATUS_ACCESS_VIOLATION;
		if (!mode || mode > 3)
			return STATUS_NOT_SUPPORTED;
		return afd_error(kernel_sock_shutdown(ep->sock, mode == 1 ? SHUT_WR :
						mode == 2 ? SHUT_RD : SHUT_RDWR));
	default:
		return STATUS_INVALID_DEVICE_REQUEST;
	}
}

NTSTATUS gb_afd_ioctl(struct gb_afd *ep, ACCESS_MASK grant, const u64 *a, u64 *info)
{
	NTSTATUS st = afd_dispatch(ep, grant, a, info);

	if (unlikely(gb_trace_session))
		pr_info_ratelimited("glassbone[afd]: ioctl=%x grant=%x in=%u out=%u apc=%u event=%u -> %08x bytes=%llu\n",
				    (u32)a[5], grant, (u32)a[7], (u32)a[9], !!a[2], !!a[1],
				    (u32)st, *info);
	return st;
}
