// SPDX-License-Identifier: GPL-2.0-only
/*
 * Winsock Kernel (WSK): the sockets of Windows' drivers, such as http.sys and both sides of SMB. On Windows afd.sys offers
 * them, here they are sockets of Linux. The interface is documented (wsk.h); a driver finds it through the registrar of
 * NETIO.SYS (NMR), which is Windows' own.
 *
 * Each socket has two workers, one for each direction of the data. They do everything that may take time. The incoming one also
 * makes connections and calls the driver's event functions, one after the other, as the interface promises. A function of the
 * interface only queues its request, and the request block (IRP) tells the driver of the end. So these functions can be called at
 * any level.
 *
 * A driver may wait for a request where it hears of the end of another one: SMB asks for its own address when the connection
 * stands, and sends. So no worker may be needed for what a driver can reasonably wait for in a call of that worker. Whatever Linux
 * answers at once (addresses, options, binding) is done in the caller, and by a third worker only for callers that must not sleep.
 *
 * Names of computers are in nt_wsk_names.c. Not done: datagrams, who may connect to a socket (security descriptors), ports that are
 * reserved, TDI.
 */
#include <linux/completion.h>
#include <linux/file.h>
#include <linux/kernel.h>
#include <linux/kref.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/net.h>
#include <linux/slab.h>
#include <linux/sockios.h>
#include <linux/spinlock.h>
#include <linux/tcp.h>
#include <linux/uio.h>
#include <linux/workqueue.h>
#include <asm/ioctls.h>
#include <net/sock.h>

#include "driver_host.h"
#include "nt_abi.h"
#include "nt_afd.h"
#include "nt_exports.h"
#include "nt_ke.h"
#include "nt_nmr.h"
#include "nt_wsk.h"
#include "pe_loader.h"

#define REGISTRAR              "NETIO.SYS"
#define VERSION_1_0            0x0100U

#define STATUS_FORCED_CLOSED   ((NTSTATUS)0xC0000128L) /* STATUS_FILE_FORCED_CLOSED */
#define STATUS_DATA_NOT_TAKEN  ((NTSTATUS)0xC000021BL) /* STATUS_DATA_NOT_ACCEPTED */
#define STATUS_WRONG_STATE     ((NTSTATUS)0xC0000184L) /* STATUS_INVALID_DEVICE_STATE */
#define STATUS_CLOSED_HERE     ((NTSTATUS)0xC000013BL) /* STATUS_LOCAL_DISCONNECT */
#define STATUS_CLOSED_THERE    ((NTSTATUS)0xC000013CL) /* STATUS_REMOTE_DISCONNECT */
#define STATUS_EVENT_RUNS      ((NTSTATUS)0x00000110L) /* STATUS_EVENT_PENDING */

/* What a socket is for */
#define FOR_LISTENING          0x01U
#define FOR_CONNECTION         0x02U
#define FOR_DATAGRAMS          0x04U
#define FOR_STREAM             0x08U /* either of the first two, as it turns out */

#define FLAG_ABORTIVE          0x01U
#define FLAG_NO_DELAY          0x02U /* sending */
#define FLAG_WAIT_ALL          0x02U /* receiving */
#define FLAG_DRAIN             0x04U

#define EVENT_BACKLOG          0x00000010U
#define EVENT_RECEIVE          0x00000040U
#define EVENT_DISCONNECT       0x00000080U
#define EVENT_RECEIVE_FROM     0x00000100U
#define EVENT_ACCEPT           0x00000200U
#define EVENT_DISABLE          0x80000000U
#define EVENTS_OF_CONNECTIONS  (EVENT_BACKLOG | EVENT_RECEIVE | EVENT_DISCONNECT)

#define CLIENT_TRANSPORTS      2U
#define CLIENT_CACHE_SD        4U
#define CLIENT_RELEASE_SD      5U
#define CLIENT_TDI_NAMES       6U
#define CLIENT_STATIC_EVENTS   7U
#define CLIENT_TDI_BEHAVIOR    8U

#define SET_OPTION             0U
#define GET_OPTION             1U
#define IO_CONTROL             2U
#define SO_WSK_SECURITY        0x4001U
#define SO_WSK_EVENT_CALLBACK  0x4002U
#define SO_CONDITIONAL_ACCEPT  0x3002U

#define SET_SECURITY           0x980000C8U /* SIO_SET_SECURITY (mstcpip.h) */
#define SET_PEER_NAME          0x980000CAU
#define DELETE_PEER_NAME       0x980000CBU
#define ENCRYPTED_ONLY         0x1U
#define MAY_BE_CLEAR           0x2U

#define INSPECT_REJECT         0U
#define INSPECT_ACCEPT         1U
#define INSPECT_PEND           2U

#define PIECES                 16              /* of memory in one call of Linux */
#define MOST_AT_ONCE           (64U * 1024U)   /* bytes for the event of received data */
#define MOST_LENT              (1024U * 1024U) /* bytes that a driver may keep before it hears of more */
#define TAG_DATA               0x646B7357U     /* Wskd */

/* ---- The structures of the interface ---- */

struct wsk_buf {
	PMDL mdl;
	u32 offset, rest;
	u64 length;
};
struct data_indication {
	struct data_indication *next;
	struct wsk_buf buffer;
};
struct client_dispatch {
	u16 version, reserved;
	u32 rest;
	PVOID event;
};
struct listen_events {
	PVOID accept, inspect, abort;
};
struct connection_events {
	PVOID receive, disconnect, backlog;
};
struct stream_events {
	const struct listen_events *listen;
	const struct connection_events *connection;
};
struct event_control {
	const GUID *interface;
	u32 mask, rest;
};
struct inspect_id {
	u64 key;
	u32 serial, rest;
};
struct transport {
	u16 version, type;
	u32 protocol;
	u16 family, rest;
	GUID provider;
};

/* ---- Our side ---- */

/* A driver that uses the interface */
struct wsk_client {
	struct kref refs;
	u32 static_events; /* for all its sockets */
};

/* Received data on its way to the driver */
struct wsk_data {
	struct data_indication told; /* first: the driver gives it back */
	struct list_head node;
	u32 bytes; /* of the memory behind the list */
	u8 *memory;
};

/* What waits, in the order of the workers */
enum queue { QUICK, OUTGOING, SETUP, ACCEPTS, INCOMING, QUEUES };
enum worker { QUICKLY, OUT, IN, WORKERS };
enum what { BIND, LISTEN, ACCEPT, CONNECT, SEND, RECEIVE, DISCONNECT, CONTROL, LOCAL_NAME, REMOTE_NAME, INSPECTED };

struct wsk_socket;
struct wsk_request {
	struct list_head node;
	struct wsk_socket *socket;
	PIRP irp;
	enum what what;
	enum queue queue;
	bool cancelled;
	bool cancel_seen; /* the cancel routine needs this request no more */
	u32 flags;
	struct wsk_buf data;
	u64 moved;
	union {
		void *address; /* a SOCKADDR to fill in */
		struct {
			void *context;
			const struct connection_events *events;
			void *local, *remote;
		} accept;
		struct {
			struct sockaddr_storage to;
			int length;
			bool begun, over, gives_socket;
		} connect;
		struct {
			u32 type, code, level;
			u64 in_bytes, out_bytes;
			void *in, *out;
		} control;
		struct {
			struct inspect_id id;
			u32 action;
		} inspected;
	};
};

/* A connection that the driver is still thinking about */
struct wsk_guest {
	struct list_head node;
	struct inspect_id id;
	struct socket *sock;
	bool welcome;
};

struct wsk_socket {
	const void *dispatch; /* first: the driver calls the functions there */
	struct kref refs;
	struct list_head all;
	struct wsk_client *client;
	struct gb_afd *ep;
	struct socket *sock;
	u16 family;
	u32 category;
	int type, protocol;
	void *context;
	const struct listen_events *listen_events;
	const struct connection_events *events;
	struct work_struct work[WORKERS];
	wait_queue_entry_t wait;

	spinlock_t lock; /* the queues, the mask and @closing */
	struct list_head queue[QUEUES];
	u32 mask;
	PIRP closing;
	bool is_closing;
	bool quiet; /* a new connection: the driver does not know its socket yet */

	bool listening, conditional, connected;
	NTSTATUS broken;
	bool shut; /* our end of the connection */

	/* Only the incoming worker uses these. */
	bool paused, over;
	bool ended, end_told; /* the other end of the connection, and whether the driver knows of that */
	struct wsk_data *held; /* what the driver did not take yet */
	struct list_head guests;
	u32 serial;

	spinlock_t lent_lock;
	struct list_head lent; /* data that the driver keeps for a while */
	u64 lent_bytes;
};

/* A socket that is about to be made */
struct wsk_birth {
	struct work_struct work;
	struct wsk_client *client;
	u16 family;
	int type, protocol;
	u32 category;
	void *context;
	const void *events;
	PIRP irp;
	bool connects;
	u8 local[sizeof(struct sockaddr_in6)];
	struct sockaddr_storage remote;
	int remote_length;
};

/* {2227E803-8D8B-11D4-ABAD-009027719E09}, NPI_WSK_INTERFACE_ID */
static const GUID wsk_interface = { 0x2227E803, 0x8D8B, 0x11D4, { 0xAB, 0xAD, 0x00, 0x90, 0x27, 0x71, 0x9E, 0x09 } };
static const struct gb_nmr_module wsk_module = {
	.length = sizeof(struct gb_nmr_module), .type = GB_NMR_BY_GUID,
	.guid = { 0x47425753, 0x6B31, 0x4F0E, { 0x9A, 0x2C, 0x5D, 0x11, 0x83, 0x4E, 0x70, 0x01 } },
};
static const u16 wsk_versions[] = { VERSION_1_0, VERSION_1_0 }; /* the highest, the lowest */

static DEFINE_MUTEX(start_lock);
static DEFINE_SPINLOCK(all_lock);
static LIST_HEAD(all_sockets);
static struct workqueue_struct *wsk_workers;
static HANDLE wsk_registration;
static bool wsk_stopping;

static const void *dispatch_of(u32 category);

/* ---- Request blocks ---- */

/* The driver has filled in the place below its own for us. */
static void take_irp(PIRP irp)
{
	irp->CurrentLocation--;
	irp->Tail.CurrentStackLocation--;
}

/* The function returns STATUS_PENDING. Many drivers only look at the end of a request that has this mark. */
static void take_irp_for_later(PIRP irp)
{
	take_irp(irp);
	irp->Tail.CurrentStackLocation->Control |= SL_PENDING_RETURNED;
}

static void end_irp(PIRP irp, NTSTATUS st, u64 info)
{
	irp->IoStatus.Status = st;
	irp->IoStatus.Information = NT_SUCCESS(st) ? info : 0;
	gb_nt_complete_request(irp, 0);
}

/* An answer at once, with or without a request block */
static NTSTATUS answer(PIRP irp, NTSTATUS st, u64 info)
{
	if (irp) {
		take_irp(irp);
		end_irp(irp, st, info);
	}
	return st;
}

static enum worker worker_of(enum queue queue)
{
	return queue == QUICK ? QUICKLY : queue == OUTGOING ? OUT : IN;
}

static void kick(struct wsk_socket *s, enum worker worker)
{
	queue_work(wsk_workers, &s->work[worker]);
}

static void stop_workers(struct wsk_socket *s)
{
	int i;

	for (i = 0; i < WORKERS; i++)
		cancel_work_sync(&s->work[i]);
}

/* IoCancelIrp calls this with its lock held. The worker waits for @cancel_seen before the request goes away. */
static void NTAPI cancel_request(PDEVICE_OBJECT device, PIRP irp)
{
	struct wsk_request *r = irp->Tail.DriverContext[0];

	(void)device;
	gb_nt_release_cancel_lock(irp->CancelIrql);
	WRITE_ONCE(r->cancelled, true);
	kick(r->socket, worker_of(r->queue));
	smp_store_release(&r->cancel_seen, true);
}

static struct wsk_request *new_request(struct wsk_socket *s, enum what what, PIRP irp)
{
	struct wsk_request *r = kzalloc(sizeof(*r), GFP_ATOMIC);

	if (!r)
		return NULL;
	r->socket = s;
	r->what = what;
	r->irp = irp;
	return r;
}

/* The worker of the queue takes it from here. */
static void queue_request(struct wsk_request *r, enum queue queue)
{
	struct wsk_socket *s = r->socket;
	PIRP irp = r->irp;
	unsigned long flags;

	r->queue = queue;
	irp->Tail.DriverContext[0] = r;
	spin_lock_irqsave(&s->lock, flags);
	list_add_tail(&r->node, &s->queue[queue]);
	xchg(&irp->CancelRoutine, (PVOID)cancel_request);
	/* Cancelled before there was a routine? */
	if (READ_ONCE(irp->Cancel) && xchg(&irp->CancelRoutine, NULL)) {
		r->cancelled = true;
		r->cancel_seen = true;
	}
	spin_unlock_irqrestore(&s->lock, flags);
	kick(s, worker_of(queue));
}

static NTSTATUS put(struct wsk_request *r, enum queue queue)
{
	take_irp_for_later(r->irp);
	queue_request(r, queue);
	return STATUS_PENDING;
}

/* Only the worker of its queue ends a request. */
static void end_request(struct wsk_request *r, NTSTATUS st, u64 info)
{
	struct wsk_socket *s = r->socket;
	PIRP irp = r->irp;
	unsigned long flags;

	spin_lock_irqsave(&s->lock, flags);
	list_del(&r->node);
	spin_unlock_irqrestore(&s->lock, flags);
	if (!xchg(&irp->CancelRoutine, NULL))
		while (!smp_load_acquire(&r->cancel_seen))
			cpu_relax();
	kfree(r);
	end_irp(irp, st, info);
}

static struct wsk_request *first_request(struct wsk_socket *s, enum queue queue)
{
	struct wsk_request *r;
	unsigned long flags;

	spin_lock_irqsave(&s->lock, flags);
	r = list_first_entry_or_null(&s->queue[queue], struct wsk_request, node);
	spin_unlock_irqrestore(&s->lock, flags);
	return r;
}

static struct wsk_request *first_cancelled(struct wsk_socket *s, enum worker worker)
{
	struct wsk_request *r, *found = NULL;
	unsigned long flags;
	int q;

	spin_lock_irqsave(&s->lock, flags);
	for (q = 0; q < QUEUES && !found; q++) {
		if (worker_of(q) != worker)
			continue;
		list_for_each_entry(r, &s->queue[q], node)
			if (READ_ONCE(r->cancelled)) {
				found = r;
				break;
			}
	}
	spin_unlock_irqrestore(&s->lock, flags);
	return found;
}

static void end_cancelled(struct wsk_socket *s, enum worker worker)
{
	struct wsk_request *r;

	while ((r = first_cancelled(s, worker)))
		end_request(r, STATUS_CANCELLED, 0);
}

static void end_queue(struct wsk_socket *s, enum queue queue, NTSTATUS st)
{
	struct wsk_request *r;

	while ((r = first_request(s, queue)))
		end_request(r, st, 0);
}

/* ---- Memory ---- */

/* The pieces of memory that a buffer describes, from @skip on. How many, or an error */
static int map_pieces(const struct wsk_buf *b, u64 skip, struct kvec *piece, u64 *bytes)
{
	u64 left = b->length > skip ? b->length - skip : 0;
	PMDL mdl = b->mdl;
	int n = 0;
	u8 *at;

	*bytes = 0;
	skip += b->offset;
	for (; mdl && left && n < PIECES; mdl = mdl->Next) {
		if (skip >= mdl->ByteCount) {
			skip -= mdl->ByteCount;
			continue;
		}
		at = gb_nt_mdl_map_kernel(mdl);
		if (!at)
			return -EFAULT;
		piece[n].iov_base = at + skip;
		piece[n].iov_len = min_t(u64, left, mdl->ByteCount - skip);
		left -= piece[n].iov_len;
		*bytes += piece[n].iov_len;
		n++;
		skip = 0;
	}
	return n;
}

static void free_data(struct wsk_data *d)
{
	if (!d)
		return;
	if (d->told.buffer.mdl)
		gb_nt_free_mdl(d->told.buffer.mdl);
	gb_nt_pool_free(d->memory);
	kfree(d);
}

static struct wsk_data *new_data(u32 room)
{
	struct wsk_data *d = kzalloc(sizeof(*d), GFP_KERNEL);

	if (!d)
		return NULL;
	d->memory = gb_nt_pool_alloc(room, TAG_DATA, false);
	if (d->memory)
		d->told.buffer.mdl = gb_nt_describe_memory(d->memory, room);
	if (!d->told.buffer.mdl) {
		free_data(d);
		return NULL;
	}
	d->bytes = room;
	return d;
}

/* ---- Calls into the driver ---- */

static u64 call_event(PVOID function, const u64 *arguments, u32 count, u64 otherwise)
{
	struct gb_driver_scope scope;
	u64 result;

	if (!gb_driver_callback_enter(&scope, function))
		return otherwise; /* the driver is on its way out */
	result = gb_win64_call_varargs(function, arguments, count);
	gb_driver_scope_leave(&scope);
	return result;
}

#define CALL_EVENT(function, otherwise, ...) \
	call_event(function, (u64[]){ __VA_ARGS__ }, sizeof((u64[]){ __VA_ARGS__ }) / sizeof(u64), otherwise)
#define ARG(p) ((u64)(uintptr_t)(p))

static bool is_wanted(struct wsk_socket *s, u32 event)
{
	return READ_ONCE(s->mask) & event;
}

/* ---- The life of a socket ---- */

static void free_client(struct kref *refs)
{
	kfree(container_of(refs, struct wsk_client, refs));
}

/* Something happened on the socket of Linux. This runs under the lock of its wait queue. */
static int wake(wait_queue_entry_t *w, unsigned int mode, int sync, void *key)
{
	struct wsk_socket *s = container_of(w, struct wsk_socket, wait);

	(void)mode;
	(void)sync;
	(void)key;
	if (!list_empty_careful(&s->queue[OUTGOING]))
		kick(s, OUT);
	kick(s, IN);
	return 0;
}

static void work_quickly(struct work_struct *work);
static void work_out(struct work_struct *work);
static void work_in(struct work_struct *work);

static NTSTATUS make_socket(struct wsk_client *client, u16 family, int type, int protocol, u32 category, struct socket *accepted,
			    struct wsk_socket **out)
{
	struct wsk_socket *s = kzalloc(sizeof(*s), GFP_KERNEL);
	NTSTATUS st;
	int q;

	*out = NULL;
	if (!s) {
		if (accepted)
			sock_release(accepted);
		return STATUS_INSUFFICIENT_RESOURCES;
	}
	st = gb_afd_new(family, type, protocol, accepted, &s->ep);
	if (!NT_SUCCESS(st)) {
		kfree(s);
		return st;
	}
	s->sock = gb_afd_socket(s->ep);
	kref_init(&s->refs);
	s->dispatch = dispatch_of(category);
	s->category = category;
	s->family = family;
	s->type = type;
	s->protocol = protocol;
	s->connected = accepted;
	s->client = client;
	kref_get(&client->refs);
	spin_lock_init(&s->lock);
	spin_lock_init(&s->lent_lock);
	for (q = 0; q < QUEUES; q++)
		INIT_LIST_HEAD(&s->queue[q]);
	INIT_LIST_HEAD(&s->guests);
	INIT_LIST_HEAD(&s->lent);
	INIT_WORK(&s->work[QUICKLY], work_quickly);
	INIT_WORK(&s->work[OUT], work_out);
	INIT_WORK(&s->work[IN], work_in);
	s->mask = client->static_events;
	init_waitqueue_func_entry(&s->wait, wake);
	spin_lock_irq(&all_lock);
	list_add_tail(&s->all, &all_sockets);
	spin_unlock_irq(&all_lock);
	*out = s;
	return STATUS_SUCCESS;
}

/* From now on the driver hears of what happens. */
static void open_ears(struct wsk_socket *s)
{
	add_wait_queue(&s->sock->wq.wait, &s->wait);
	kick(s, IN);
}

/* Gives back what belongs to Linux. Nothing wakes the worker any more. */
static void drop_linux(struct wsk_socket *s)
{
	struct wsk_guest *guest, *next;

	if (!s->ep)
		return;
	if (s->wait.entry.next)
		remove_wait_queue(&s->sock->wq.wait, &s->wait);
	list_for_each_entry_safe(guest, next, &s->guests, node) {
		sock_release(guest->sock);
		kfree(guest);
	}
	INIT_LIST_HEAD(&s->guests);
	if (s->connected && !(s->shut && s->ended) && !s->broken)
		sock_no_linger(s->sock->sk); /* closing without a disconnect before it is an abort */
	gb_afd_close(s->ep);
	gb_afd_free(s->ep);
	s->ep = NULL;
	s->sock = NULL;
	flush_delayed_fput(); /* the port is free when the driver hears of the end */
}

static void free_socket(struct kref *refs)
{
	struct wsk_socket *s = container_of(refs, struct wsk_socket, refs);
	struct wsk_data *d, *next;

	spin_lock_irq(&all_lock);
	list_del(&s->all);
	spin_unlock_irq(&all_lock);
	list_for_each_entry_safe(d, next, &s->lent, node)
		free_data(d);
	free_data(s->held);
	kref_put(&s->client->refs, free_client);
	kfree(s);
}

static void put_socket(struct wsk_socket *s)
{
	kref_put(&s->refs, free_socket);
}

/* ---- What the workers do ---- */

static NTSTATUS break_with(struct wsk_socket *s, int err)
{
	WRITE_ONCE(s->broken, gb_afd_error(err));
	/* Both directions have to know. */
	kick(s, OUT);
	kick(s, IN);
	return s->broken;
}

static NTSTATUS do_send(struct wsk_socket *s, struct wsk_request *r, u64 *info)
{
	struct kvec piece[PIECES];
	u64 bytes;
	int n;

	if (s->broken)
		return s->broken;
	if (!s->connected)
		return STATUS_WRONG_STATE;
	while (r->moved < r->data.length) {
		struct msghdr msg = { .msg_flags = MSG_DONTWAIT | MSG_NOSIGNAL };

		n = map_pieces(&r->data, r->moved, piece, &bytes);
		if (n <= 0)
			return STATUS_INVALID_PARAMETER;
		if (r->moved + bytes < r->data.length)
			msg.msg_flags |= MSG_MORE;
		n = kernel_sendmsg(s->sock, &msg, piece, n, bytes);
		if (n == -EAGAIN)
			return STATUS_PENDING;
		if (n < 0)
			return break_with(s, n);
		r->moved += n;
	}
	*info = r->moved;
	return STATUS_SUCCESS;
}

static NTSTATUS do_connect(struct wsk_socket *s, struct wsk_request *r, u64 *info)
{
	struct sock *sk = s->sock->sk;
	int err;

	if (r->connect.over)
		return do_send(s, r, info);
	if (s->connected)
		return STATUS_WRONG_STATE;
	/* Linux tells the result to whoever asks a second time. */
	if (r->connect.begun && (BIT(READ_ONCE(sk->sk_state)) & (TCPF_SYN_SENT | TCPF_SYN_RECV)))
		return STATUS_PENDING;
	r->connect.begun = true;
	err = kernel_connect(s->sock, (void *)&r->connect.to, r->connect.length, O_NONBLOCK);
	if (err)
		return err == -EINPROGRESS || err == -EALREADY ? STATUS_PENDING : gb_afd_error(err);
	r->connect.over = true;
	s->connected = true;
	gb_afd_is_connected(s->ep);
	*info = 0;
	return r->data.length ? do_send(s, r, info) : STATUS_SUCCESS;
}

static NTSTATUS do_disconnect(struct wsk_socket *s, struct wsk_request *r, u64 *info)
{
	struct sockaddr nowhere = { .sa_family = AF_UNSPEC };
	NTSTATUS st;

	*info = 0;
	if (!s->connected)
		return STATUS_WRONG_STATE;
	if (r->flags & FLAG_ABORTIVE) {
		s->end_told = true;
		if (!xchg(&s->broken, STATUS_CLOSED_HERE))
			kernel_connect(s->sock, (void *)&nowhere, sizeof(nowhere), O_NONBLOCK);
		return STATUS_SUCCESS;
	}
	st = r->data.length ? do_send(s, r, info) : s->broken;
	if (st)
		return st;
	kernel_sock_shutdown(s->sock, SHUT_WR);
	s->shut = true;
	return STATUS_SUCCESS;
}

/* Bytes from the socket. 0 when there are none any more; -EAGAIN when there are none yet */
static int read_socket(struct wsk_socket *s, struct kvec *piece, int count, u64 bytes)
{
	struct msghdr msg = { .msg_flags = MSG_DONTWAIT | MSG_NOSIGNAL };
	int n;

	if (s->ended)
		return 0;
	if (s->broken)
		return -ECONNRESET;
	n = kernel_recvmsg(s->sock, &msg, piece, count, bytes, msg.msg_flags);
	if (!n && bytes)
		s->ended = true;
	else if (n < 0 && n != -EAGAIN)
		break_with(s, n);
	return n;
}

/* What the driver did not take from an event comes first. */
static int read_held(struct wsk_socket *s, struct kvec *piece, int count)
{
	struct wsk_data *d = s->held;
	struct wsk_buf *b = &d->told.buffer;
	int i, copied = 0;

	for (i = 0; i < count && b->length; i++) {
		const u32 n = min_t(u64, piece[i].iov_len, b->length);

		memcpy(piece[i].iov_base, d->memory + b->offset, n);
		b->offset += n;
		b->length -= n;
		copied += n;
	}
	if (!b->length) {
		free_data(d);
		s->held = NULL;
	}
	return copied;
}

static NTSTATUS do_drain(struct wsk_socket *s, u64 *info)
{
	struct kvec piece;
	void *waste = kmalloc(PAGE_SIZE, GFP_KERNEL);
	int n;

	if (!waste)
		return STATUS_INSUFFICIENT_RESOURCES;
	free_data(s->held);
	s->held = NULL;
	do {
		piece.iov_base = waste;
		piece.iov_len = PAGE_SIZE;
		n = read_socket(s, &piece, 1, PAGE_SIZE);
	} while (n > 0);
	kfree(waste);
	*info = 0;
	return n == -EAGAIN ? STATUS_PENDING : n < 0 ? s->broken : STATUS_SUCCESS;
}

static NTSTATUS do_receive(struct wsk_socket *s, struct wsk_request *r, u64 *info)
{
	struct kvec piece[PIECES];
	u64 bytes;
	int count, n;

	if (!s->connected)
		return STATUS_WRONG_STATE;
	s->paused = false; /* the driver wants to hear of data again */
	if (r->flags & FLAG_DRAIN)
		return do_drain(s, info);
	while (r->moved < r->data.length) {
		count = map_pieces(&r->data, r->moved, piece, &bytes);
		if (count <= 0)
			return STATUS_INVALID_PARAMETER;
		n = s->held ? read_held(s, piece, count) : read_socket(s, piece, count, bytes);
		if (n == -EAGAIN && (!r->moved || (r->flags & FLAG_WAIT_ALL)))
			return STATUS_PENDING;
		if (n < 0 && !r->moved)
			return s->broken;
		if (n <= 0)
			break;
		r->moved += n;
	}
	*info = r->moved;
	return STATUS_SUCCESS;
}

static bool copy_name(struct socket *sock, bool peer, void *out)
{
	return !out || NT_SUCCESS(gb_afd_name(sock, peer, out));
}

static void set_events(struct wsk_socket *s, const struct event_control *control)
{
	unsigned long flags;

	spin_lock_irqsave(&s->lock, flags);
	if (control->mask & EVENT_DISABLE)
		s->mask &= ~control->mask | s->client->static_events;
	else
		s->mask |= control->mask;
	spin_unlock_irqrestore(&s->lock, flags);
}

static bool is_events_option(u32 type, u32 level, u32 code, u64 bytes)
{
	return type == SET_OPTION && level == WIN_SOL_SOCKET && code == SO_WSK_EVENT_CALLBACK && bytes >= sizeof(struct event_control);
}

/*
 * What a driver wants from IPsec for its socket. There is none here, and that is fine for a driver that takes a connection without
 * it. All others hear that it does not work, so nobody sends in clear what should be secret.
 */
static NTSTATUS secure(u32 code, const u32 *settings, u64 bytes)
{
	if (code != SET_SECURITY)
		return STATUS_SUCCESS; /* the name that the other side would have to prove */
	if (bytes < 2 * sizeof(u32))
		return STATUS_INVALID_PARAMETER;
	return (settings[1] & (ENCRYPTED_ONLY | MAY_BE_CLEAR)) == MAY_BE_CLEAR ? STATUS_SUCCESS : STATUS_NOT_SUPPORTED;
}

/* May sleep */
static NTSTATUS control(struct wsk_socket *s, u32 type, u32 code, u32 level, const void *in, u64 in_bytes, void *out, u64 out_bytes,
			u64 *info)
{
	static const u32 kinds[] = { GB_AFD_SET_OPTION, GB_AFD_GET_OPTION, GB_AFD_IOCTL };
	NTSTATUS st;

	*info = 0;
	if (type >= ARRAY_SIZE(kinds))
		return STATUS_INVALID_PARAMETER;
	if (is_events_option(type, level, code, in_bytes)) {
		set_events(s, in);
		return STATUS_SUCCESS;
	}
	if (type != IO_CONTROL && level == WIN_SOL_SOCKET && code == SO_WSK_SECURITY)
		return type == SET_OPTION ? STATUS_SUCCESS : STATUS_NOT_SUPPORTED;
	if (type == IO_CONTROL && (code == SET_SECURITY || code == SET_PEER_NAME || code == DELETE_PEER_NAME))
		return secure(code, in, in_bytes);
	if (type == SET_OPTION && level == WIN_SOL_SOCKET && code == SO_CONDITIONAL_ACCEPT && in_bytes)
		s->conditional = *(const u8 *)in;
	st = gb_afd_ask(s->ep, kinds[type], level, code, in, in_bytes, out, out_bytes, info);
	if (!NT_SUCCESS(st))
		pr_info_ratelimited("glassbone[wsk]: kind %u, level %x, code %x, %llu bytes: %08x\n", type, level, code, in_bytes, (u32)st);
	return st;
}

static NTSTATUS do_inspected(struct wsk_socket *s, struct wsk_request *r)
{
	struct wsk_guest *guest;

	list_for_each_entry(guest, &s->guests, node) {
		if (guest->id.serial != r->inspected.id.serial)
			continue;
		if (r->inspected.action == INSPECT_ACCEPT) {
			guest->welcome = true;
			return STATUS_SUCCESS;
		}
		list_del(&guest->node);
		sock_release(guest->sock);
		kfree(guest);
		return STATUS_SUCCESS;
	}
	return STATUS_INVALID_PARAMETER; /* gone meanwhile */
}

static void hear_guests(struct wsk_socket *s)
{
	WRITE_ONCE(s->listening, true);
	kick(s, IN);
}

/* In the caller, or in the worker for callers that must not sleep */
static NTSTATUS do_quick(struct wsk_socket *s, struct wsk_request *r, u64 *info)
{
	NTSTATUS st;

	*info = 0;
	switch (r->what) {
	case BIND:
		st = gb_afd_bind(s->ep, &r->connect.to);
		if (NT_SUCCESS(st) && s->category == FOR_LISTENING)
			st = gb_afd_listen(s->ep);
		if (NT_SUCCESS(st) && s->category == FOR_LISTENING)
			hear_guests(s);
		return st;
	case LISTEN:
		st = gb_afd_listen(s->ep);
		if (NT_SUCCESS(st))
			hear_guests(s);
		return st;
	case CONTROL:
		return control(s, r->control.type, r->control.code, r->control.level, r->control.in, r->control.in_bytes, r->control.out,
			       r->control.out_bytes, info);
	case LOCAL_NAME:
	case REMOTE_NAME:
		return gb_afd_name(s->sock, r->what == REMOTE_NAME, r->address);
	case DISCONNECT:
		st = do_disconnect(s, r, info);
		/* What still waits ends now. */
		kick(s, OUT);
		kick(s, IN);
		return st;
	default:
		return STATUS_NOT_SUPPORTED;
	}
}

static NTSTATUS put_quick(struct wsk_request *r)
{
	PIRP irp = r->irp;
	NTSTATUS st;
	u64 info;

	if (in_atomic() || irqs_disabled())
		return put(r, QUICK);
	take_irp(irp);
	st = do_quick(r->socket, r, &info);
	kfree(r);
	end_irp(irp, st, info);
	return st;
}

static void run_quick(struct wsk_socket *s)
{
	struct wsk_request *r;
	NTSTATUS st;
	u64 info;

	while ((r = first_request(s, QUICK))) {
		st = do_quick(s, r, &info);
		end_request(r, st, info);
	}
}

static void run_outgoing(struct wsk_socket *s)
{
	struct wsk_request *r;
	NTSTATUS st;
	u64 info;

	while ((r = first_request(s, OUTGOING))) {
		info = 0;
		st = r->what == SEND ? do_send(s, r, &info) : do_disconnect(s, r, &info);
		if (st == STATUS_PENDING)
			return;
		end_request(r, st, info);
	}
}

static void run_setup(struct wsk_socket *s)
{
	struct wsk_request *r;
	NTSTATUS st;
	u64 info;

	while ((r = first_request(s, SETUP))) {
		info = 0;
		st = r->what == CONNECT ? do_connect(s, r, &info) : do_inspected(s, r);
		if (st == STATUS_PENDING)
			return;
		end_request(r, st, r->what == CONNECT && r->connect.gives_socket ? ARG(s) : 0);
	}
}

static void run_incoming(struct wsk_socket *s)
{
	struct wsk_request *r;
	NTSTATUS st;
	u64 info;

	while ((r = first_request(s, INCOMING))) {
		info = 0;
		st = do_receive(s, r, &info);
		if (st == STATUS_PENDING)
			return;
		end_request(r, st, info);
	}
}

/* ---- Events of connections ---- */

static bool may_tell_data(struct wsk_socket *s)
{
	return s->connected && !s->paused && !s->quiet && !s->is_closing && s->events && s->events->receive && is_wanted(s, EVENT_RECEIVE) &&
	       READ_ONCE(s->lent_bytes) < MOST_LENT && !first_request(s, INCOMING);
}

static struct wsk_data *read_data(struct wsk_socket *s)
{
	int there = 0, n;
	struct kvec piece;
	struct wsk_data *d;

	if (s->held) {
		d = s->held;
		s->held = NULL;
		return d;
	}
	if (s->ended || s->broken)
		return NULL;
	if (READ_ONCE(s->sock->sk->sk_prot)->ioctl)
		s->sock->sk->sk_prot->ioctl(s->sock->sk, SIOCINQ, &there);
	d = new_data(clamp_t(u32, max(there, 0), PAGE_SIZE, MOST_AT_ONCE));
	if (!d)
		return NULL;
	piece.iov_base = d->memory;
	piece.iov_len = d->bytes;
	n = read_socket(s, &piece, 1, d->bytes);
	if (n <= 0) {
		free_data(d);
		return NULL;
	}
	d->told.buffer.length = n;
	return d;
}

static void tell_data(struct wsk_socket *s)
{
	struct wsk_buf *b;
	struct wsk_data *d;
	u64 taken, length;
	NTSTATUS st;

	while (may_tell_data(s) && (d = read_data(s))) {
		b = &d->told.buffer;
		taken = length = b->length;
		/* The driver may give the data back at once, before it returns. */
		spin_lock_irq(&s->lent_lock);
		list_add_tail(&d->node, &s->lent);
		s->lent_bytes += d->bytes;
		spin_unlock_irq(&s->lent_lock);
		st = (NTSTATUS)CALL_EVENT(s->events->receive, (u32)STATUS_DATA_NOT_TAKEN, ARG(s->context), 0, ARG(&d->told), length, ARG(&taken));
		if (st == STATUS_PENDING)
			continue;
		spin_lock_irq(&s->lent_lock);
		list_del(&d->node);
		s->lent_bytes -= d->bytes;
		spin_unlock_irq(&s->lent_lock);
		if (st == STATUS_SUCCESS && taken >= length) {
			free_data(d);
			continue;
		}
		if (st == STATUS_SUCCESS) {
			b->offset += (u32)taken;
			b->length -= taken;
		}
		s->held = d;
		s->paused = true;
	}
}

/* Has the other side ended the connection, and is everything before that read? */
static void look_for_end(struct wsk_socket *s)
{
	struct msghdr msg = { .msg_flags = MSG_DONTWAIT | MSG_NOSIGNAL | MSG_PEEK };
	struct kvec piece;
	u8 byte;
	int n;

	if (s->ended || s->broken || s->held)
		return;
	piece.iov_base = &byte;
	piece.iov_len = sizeof(byte);
	n = kernel_recvmsg(s->sock, &msg, &piece, 1, sizeof(byte), msg.msg_flags);
	if (!n)
		s->ended = true;
	else if (n < 0 && n != -EAGAIN)
		break_with(s, n);
}

static void tell_end(struct wsk_socket *s)
{
	if (!s->connected || s->quiet || s->end_told || s->is_closing || !s->events || !s->events->disconnect || !is_wanted(s, EVENT_DISCONNECT))
		return;
	look_for_end(s);
	if (s->held || (!s->ended && !s->broken))
		return;
	s->end_told = true;
	CALL_EVENT(s->events->disconnect, 0, ARG(s->context), s->broken ? FLAG_ABORTIVE : 0);
}

/* ---- Listening ---- */

/* The driver says whether it wants to have a connection. */
static void ask_driver(struct wsk_socket *s, struct wsk_guest *guest)
{
	u8 local[sizeof(struct sockaddr_in6)] = {}, remote[sizeof(struct sockaddr_in6)] = {};
	u32 action = INSPECT_REJECT;

	if (copy_name(guest->sock, false, local) && copy_name(guest->sock, true, remote))
		action = (u32)CALL_EVENT(s->listen_events->inspect, INSPECT_REJECT, ARG(s->context), ARG(local), ARG(remote), ARG(&guest->id));
	if (action == INSPECT_ACCEPT) {
		guest->welcome = true;
	} else if (action != INSPECT_PEND) {
		list_del(&guest->node);
		sock_release(guest->sock);
		kfree(guest);
	}
}

/* The next connection that waits, or NULL */
static struct socket *next_connection(struct wsk_socket *s)
{
	struct wsk_guest *guest, *next;
	struct socket *sock;

	for (;;) {
		list_for_each_entry_safe(guest, next, &s->guests, node)
			if (guest->welcome) {
				sock = guest->sock;
				list_del(&guest->node);
				kfree(guest);
				return sock;
			}
		if (kernel_accept(s->sock, &sock, O_NONBLOCK) < 0)
			return NULL;
		if (!s->conditional || !s->listen_events || !s->listen_events->inspect)
			return sock;
		guest = kzalloc(sizeof(*guest), GFP_KERNEL);
		if (!guest) {
			sock_release(sock);
			return NULL;
		}
		guest->sock = sock;
		guest->id = (struct inspect_id){ .key = ARG(s), .serial = ++s->serial };
		list_add_tail(&guest->node, &s->guests);
		ask_driver(s, guest);
	}
}

static void throw_away(struct wsk_socket *s)
{
	drop_linux(s);
	stop_workers(s);
	put_socket(s);
}

/* The driver may have closed it already, from another thread. */
static void end_quiet(struct wsk_socket *s)
{
	WRITE_ONCE(s->quiet, false);
	kick(s, IN);
	put_socket(s);
}

/* Hands a new connection to the driver, to the first request that waits for one or as an event. */
static void hand_over(struct wsk_socket *s, struct wsk_socket *fresh, struct wsk_request *r)
{
	u8 local[sizeof(struct sockaddr_in6)] = {}, remote[sizeof(struct sockaddr_in6)] = {};
	NTSTATUS st;

	fresh->mask |= READ_ONCE(s->mask) & EVENTS_OF_CONNECTIONS;
	fresh->quiet = true;
	if (r) {
		fresh->context = r->accept.context;
		fresh->events = r->accept.events;
		if (!copy_name(fresh->sock, false, r->accept.local) || !copy_name(fresh->sock, true, r->accept.remote)) {
			throw_away(fresh); /* the other side is gone already */
			return;
		}
		open_ears(fresh);
		kref_get(&fresh->refs);
		end_request(r, STATUS_SUCCESS, ARG(fresh));
		end_quiet(fresh);
		return;
	}
	if (!copy_name(fresh->sock, false, local) || !copy_name(fresh->sock, true, remote)) {
		throw_away(fresh);
		return;
	}
	open_ears(fresh);
	kref_get(&fresh->refs);
	st = (NTSTATUS)CALL_EVENT(s->listen_events->accept, (u32)STATUS_UNSUCCESSFUL, ARG(s->context), 0, ARG(local), ARG(remote), ARG(fresh),
				  ARG(&fresh->context), ARG(&fresh->events));
	if (st != STATUS_SUCCESS)
		throw_away(fresh);
	end_quiet(fresh);
}

static void run_accepts(struct wsk_socket *s)
{
	struct wsk_socket *fresh;
	struct wsk_request *r;
	struct socket *sock;

	while (s->listening && !s->is_closing) {
		r = first_request(s, ACCEPTS);
		if (!r && !(s->listen_events && s->listen_events->accept && is_wanted(s, EVENT_ACCEPT)))
			return;
		sock = next_connection(s);
		if (!sock)
			return;
		if (NT_SUCCESS(make_socket(s->client, s->family, s->type, s->protocol, s->category == FOR_STREAM ? FOR_STREAM : FOR_CONNECTION,
					   sock, &fresh)))
			hand_over(s, fresh, r);
	}
}

/* ---- The workers ---- */

static bool is_end(void)
{
	return READ_ONCE(wsk_stopping) || gb_ke_is_unloading();
}

static void work_quickly(struct work_struct *work)
{
	struct wsk_socket *s = container_of(work, struct wsk_socket, work[QUICKLY]);

	if (is_end() || smp_load_acquire(&s->is_closing))
		return;
	end_cancelled(s, QUICKLY);
	run_quick(s);
}

static void work_out(struct work_struct *work)
{
	struct wsk_socket *s = container_of(work, struct wsk_socket, work[OUT]);

	if (is_end() || smp_load_acquire(&s->is_closing))
		return;
	end_cancelled(s, OUT);
	run_outgoing(s);
}

/* The incoming worker does this. The other two see @is_closing and leave the queues alone. */
static void close_down(struct wsk_socket *s)
{
	PIRP irp = s->closing;
	int q;

	cancel_work_sync(&s->work[QUICKLY]);
	cancel_work_sync(&s->work[OUT]);
	for (q = 0; q < QUEUES; q++)
		end_queue(s, q, STATUS_CANCELLED);
	drop_linux(s);
	/* Requests that were cancelled meanwhile have started them again. */
	cancel_work_sync(&s->work[QUICKLY]);
	cancel_work_sync(&s->work[OUT]);
	s->over = true;
	if (work_pending(&s->work[IN])) /* one more run, which only frees it */
		return;
	put_socket(s);
	end_irp(irp, STATUS_SUCCESS, 0);
}

static void work_in(struct work_struct *work)
{
	struct wsk_socket *s = container_of(work, struct wsk_socket, work[IN]);
	PIRP irp;

	if (is_end())
		return;
	if (s->over) {
		irp = s->closing;
		put_socket(s);
		end_irp(irp, STATUS_SUCCESS, 0);
		return;
	}
	end_cancelled(s, IN);
	if (!s->is_closing) {
		run_setup(s);
		run_accepts(s);
		run_incoming(s);
		tell_data(s);
		tell_end(s);
	}
	if (smp_load_acquire(&s->is_closing))
		close_down(s);
}

/* ---- The functions of the interface ---- */

static NTSTATUS NTAPI wsk_close(struct wsk_socket *s, PIRP irp)
{
	take_irp_for_later(irp);
	s->closing = irp;
	smp_store_release(&s->is_closing, true);
	kick(s, IN);
	return STATUS_PENDING;
}

static NTSTATUS NTAPI wsk_control(struct wsk_socket *s, u32 type, u32 code, u32 level, u64 in_bytes, void *in, u64 out_bytes, void *out,
				  u64 *returned, PIRP irp)
{
	struct wsk_request *r;
	u64 info = 0;
	NTSTATUS st;

	if (irp) {
		r = new_request(s, CONTROL, irp);
		if (!r)
			return answer(irp, STATUS_INSUFFICIENT_RESOURCES, 0);
		r->control.type = type;
		r->control.code = code;
		r->control.level = level;
		r->control.in_bytes = in_bytes;
		r->control.in = in;
		r->control.out_bytes = out_bytes;
		r->control.out = out;
		return put_quick(r);
	}
	if (is_events_option(type, level, code, in_bytes)) {
		const bool off = ((const struct event_control *)in)->mask & EVENT_DISABLE;

		set_events(s, in);
		kick(s, IN);
		return off && (work_busy(&s->work[IN]) & WORK_BUSY_RUNNING) ? STATUS_EVENT_RUNS : STATUS_SUCCESS;
	}
	if (in_atomic() || irqs_disabled())
		return STATUS_INVALID_DEVICE_REQUEST;
	st = control(s, type, code, level, in, in_bytes, out, out_bytes, &info);
	if (returned)
		*returned = info;
	return st;
}

static NTSTATUS NTAPI wsk_bind(struct wsk_socket *s, const void *address, u32 flags, PIRP irp)
{
	struct wsk_request *r = new_request(s, BIND, irp);
	const u16 family = *(const u16 *)address;

	(void)flags;
	if (!r)
		return answer(irp, STATUS_INSUFFICIENT_RESOURCES, 0);
	/* As Windows writes it */
	memcpy(&r->connect.to, address, family == WIN_AF_INET6 ? sizeof(struct sockaddr_in6) : sizeof(struct sockaddr_in));
	return put_quick(r);
}

static NTSTATUS NTAPI wsk_listen(struct wsk_socket *s, PIRP irp)
{
	struct wsk_request *r = new_request(s, LISTEN, irp);

	return r ? put_quick(r) : answer(irp, STATUS_INSUFFICIENT_RESOURCES, 0);
}

static NTSTATUS NTAPI wsk_accept(struct wsk_socket *s, u32 flags, void *context, const struct connection_events *events, void *local,
				 void *remote, PIRP irp)
{
	struct wsk_request *r = new_request(s, ACCEPT, irp);

	(void)flags;
	if (!r)
		return answer(irp, STATUS_INSUFFICIENT_RESOURCES, 0);
	r->accept.context = context;
	r->accept.events = events;
	r->accept.local = local;
	r->accept.remote = remote;
	return put(r, ACCEPTS);
}

static NTSTATUS NTAPI wsk_inspect_complete(struct wsk_socket *s, const struct inspect_id *id, u32 action, PIRP irp)
{
	struct wsk_request *r = new_request(s, INSPECTED, irp);

	if (!r)
		return answer(irp, STATUS_INSUFFICIENT_RESOURCES, 0);
	r->inspected.id = *id;
	r->inspected.action = action;
	return put(r, SETUP);
}

static NTSTATUS NTAPI wsk_connect_ex(struct wsk_socket *s, const void *address, const struct wsk_buf *buffer, u32 flags, PIRP irp)
{
	struct wsk_request *r = new_request(s, CONNECT, irp);

	(void)flags;
	if (!r)
		return answer(irp, STATUS_INSUFFICIENT_RESOURCES, 0);
	r->connect.length = gb_afd_linux_address(address, &r->connect.to);
	if (r->connect.length < 0) {
		kfree(r);
		return answer(irp, STATUS_INVALID_PARAMETER, 0);
	}
	if (buffer)
		r->data = *buffer;
	return put(r, SETUP);
}

static NTSTATUS NTAPI wsk_connect(struct wsk_socket *s, const void *address, u32 flags, PIRP irp)
{
	return wsk_connect_ex(s, address, NULL, flags, irp);
}

static NTSTATUS ask_name(struct wsk_socket *s, enum what what, void *address, PIRP irp)
{
	struct wsk_request *r = new_request(s, what, irp);

	if (!r)
		return answer(irp, STATUS_INSUFFICIENT_RESOURCES, 0);
	r->address = address;
	return put_quick(r);
}

static NTSTATUS NTAPI wsk_local_address(struct wsk_socket *s, void *address, PIRP irp)
{
	return ask_name(s, LOCAL_NAME, address, irp);
}

static NTSTATUS NTAPI wsk_remote_address(struct wsk_socket *s, void *address, PIRP irp)
{
	return ask_name(s, REMOTE_NAME, address, irp);
}

static NTSTATUS transfer(struct wsk_socket *s, enum what what, const struct wsk_buf *buffer, u32 flags, PIRP irp)
{
	struct wsk_request *r = new_request(s, what, irp);

	if (!r)
		return answer(irp, STATUS_INSUFFICIENT_RESOURCES, 0);
	if (buffer)
		r->data = *buffer;
	r->flags = flags;
	if (what == RECEIVE)
		return put(r, INCOMING);
	/* An abort does not wait for what is still to be sent. */
	return what == DISCONNECT && (flags & FLAG_ABORTIVE) ? put_quick(r) : put(r, OUTGOING);
}

static NTSTATUS NTAPI wsk_send(struct wsk_socket *s, const struct wsk_buf *buffer, u32 flags, PIRP irp)
{
	return transfer(s, SEND, buffer, flags, irp);
}

static NTSTATUS NTAPI wsk_receive(struct wsk_socket *s, const struct wsk_buf *buffer, u32 flags, PIRP irp)
{
	return transfer(s, RECEIVE, buffer, flags, irp);
}

static NTSTATUS NTAPI wsk_disconnect(struct wsk_socket *s, const struct wsk_buf *buffer, u32 flags, PIRP irp)
{
	return transfer(s, DISCONNECT, buffer, flags, irp);
}

static NTSTATUS NTAPI wsk_release(struct wsk_socket *s, struct data_indication *told)
{
	struct data_indication *next;
	struct wsk_data *d;
	unsigned long flags;

	for (; told; told = next) {
		d = container_of(told, struct wsk_data, told);
		next = told->next;
		spin_lock_irqsave(&s->lent_lock, flags);
		list_del(&d->node);
		s->lent_bytes -= d->bytes;
		spin_unlock_irqrestore(&s->lent_lock, flags);
		free_data(d);
	}
	kick(s, IN);
	return STATUS_SUCCESS;
}

/* Of version 1.11, which we do not claim to have */
static NTSTATUS NTAPI wsk_send_ex(struct wsk_socket *s, const struct wsk_buf *buffer, u32 flags, u32 control_bytes, const void *control_data,
				  PIRP irp)
{
	(void)control_bytes;
	(void)control_data;
	return wsk_send(s, buffer, flags, irp);
}

static NTSTATUS NTAPI wsk_receive_ex(struct wsk_socket *s, const struct wsk_buf *buffer, u32 flags, u32 *control_bytes, void *control_data,
				     u32 *control_flags, PIRP irp)
{
	(void)control_data;
	if (control_bytes)
		*control_bytes = 0;
	if (control_flags)
		*control_flags = 0;
	return wsk_receive(s, buffer, flags, irp);
}

static const PVOID basic_dispatch[] = { (PVOID)wsk_control, (PVOID)wsk_close };
static const PVOID listen_dispatch[] = {
	(PVOID)wsk_control, (PVOID)wsk_close, (PVOID)wsk_bind, (PVOID)wsk_accept, (PVOID)wsk_inspect_complete, (PVOID)wsk_local_address,
};
static const PVOID connection_dispatch[] = {
	(PVOID)wsk_control, (PVOID)wsk_close, (PVOID)wsk_bind, (PVOID)wsk_connect, (PVOID)wsk_local_address, (PVOID)wsk_remote_address,
	(PVOID)wsk_send, (PVOID)wsk_receive, (PVOID)wsk_disconnect, (PVOID)wsk_release, (PVOID)wsk_connect_ex, (PVOID)wsk_send_ex,
	(PVOID)wsk_receive_ex,
};
static const PVOID stream_dispatch[] = {
	(PVOID)wsk_control, (PVOID)wsk_close, (PVOID)wsk_bind, (PVOID)wsk_accept, (PVOID)wsk_connect, (PVOID)wsk_listen, (PVOID)wsk_send,
	(PVOID)wsk_receive, (PVOID)wsk_disconnect, (PVOID)wsk_release, (PVOID)wsk_local_address, (PVOID)wsk_remote_address,
	(PVOID)wsk_connect_ex, (PVOID)wsk_send_ex, (PVOID)wsk_receive_ex,
};

static const void *dispatch_of(u32 category)
{
	switch (category) {
	case FOR_LISTENING: return listen_dispatch;
	case FOR_CONNECTION: return connection_dispatch;
	case FOR_STREAM: return stream_dispatch;
	default: return basic_dispatch;
	}
}

/* ---- Making sockets ---- */

static void give_birth(struct work_struct *work)
{
	struct wsk_birth *b = container_of(work, struct wsk_birth, work);
	const struct stream_events *stream = b->events;
	struct wsk_request *r = NULL;
	struct wsk_socket *s;
	PIRP irp = b->irp;
	NTSTATUS st;

	st = make_socket(b->client, b->family, b->type, b->protocol, b->category, NULL, &s);
	if (NT_SUCCESS(st)) {
		s->context = b->context;
		if (b->category == FOR_LISTENING)
			s->listen_events = b->events;
		else if (b->category == FOR_CONNECTION)
			s->events = b->events;
		else if (b->category == FOR_STREAM && stream) {
			s->listen_events = stream->listen;
			s->events = stream->connection;
		}
		if (b->connects)
			st = gb_afd_bind(s->ep, b->local);
		if (NT_SUCCESS(st) && b->connects) {
			r = new_request(s, CONNECT, irp);
			st = r ? STATUS_SUCCESS : STATUS_INSUFFICIENT_RESOURCES;
		}
		if (!NT_SUCCESS(st))
			throw_away(s);
	}
	if (r) {
		r->connect.to = b->remote;
		r->connect.length = b->remote_length;
		r->connect.gives_socket = true;
		open_ears(s);
		queue_request(r, SETUP);
	} else {
		if (NT_SUCCESS(st))
			open_ears(s);
		end_irp(irp, st, ARG(s));
	}
	kref_put(&b->client->refs, free_client);
	kfree(b);
}

static NTSTATUS begin_birth(struct wsk_birth *b, struct wsk_client *client, PIRP irp)
{
	if (!wsk_workers || READ_ONCE(wsk_stopping)) {
		kfree(b);
		return answer(irp, STATUS_FORCED_CLOSED, 0);
	}
	b->client = client;
	b->irp = irp;
	kref_get(&client->refs);
	take_irp_for_later(irp);
	INIT_WORK(&b->work, give_birth);
	queue_work(wsk_workers, &b->work);
	return STATUS_PENDING;
}

static NTSTATUS NTAPI wsk_socket_new(struct wsk_client *client, u16 family, u16 type, u32 protocol, u32 flags, void *context,
				     const void *events, PEPROCESS process, PETHREAD thread, PVOID security, PIRP irp)
{
	struct wsk_birth *b;

	(void)process;
	(void)thread;
	(void)security;
	if (family != AF_INET && family != WIN_AF_INET6)
		return answer(irp, STATUS_INVALID_PARAMETER, 0);
	if (flags & FOR_DATAGRAMS || type != SOCK_STREAM) {
		pr_info_ratelimited("glassbone[wsk]: a driver wants a socket for datagrams (type %u, protocol %u)\n", type, protocol);
		return answer(irp, STATUS_NOT_SUPPORTED, 0);
	}
	b = kzalloc(sizeof(*b), GFP_ATOMIC);
	if (!b)
		return answer(irp, STATUS_INSUFFICIENT_RESOURCES, 0);
	b->family = family;
	b->type = type;
	b->protocol = protocol;
	b->category = flags & (FOR_LISTENING | FOR_CONNECTION | FOR_STREAM);
	b->context = context;
	b->events = events;
	return begin_birth(b, client, irp);
}

static NTSTATUS NTAPI wsk_socket_connect(struct wsk_client *client, u16 type, u32 protocol, const void *local, const void *remote, u32 flags,
					 void *context, const struct connection_events *events, PEPROCESS process, PETHREAD thread,
					 PVOID security, PIRP irp)
{
	struct wsk_birth *b = kzalloc(sizeof(*b), GFP_ATOMIC);

	(void)flags;
	(void)process;
	(void)thread;
	(void)security;
	if (!b)
		return answer(irp, STATUS_INSUFFICIENT_RESOURCES, 0);
	b->remote_length = gb_afd_linux_address(remote, &b->remote);
	b->family = *(const u16 *)local;
	if (b->remote_length < 0 || b->family != *(const u16 *)remote || type != SOCK_STREAM) {
		kfree(b);
		return answer(irp, STATUS_INVALID_PARAMETER, 0);
	}
	memcpy(b->local, local, b->family == WIN_AF_INET6 ? sizeof(struct sockaddr_in6) : sizeof(struct sockaddr_in));
	b->type = type;
	b->protocol = protocol;
	b->category = FOR_CONNECTION;
	b->context = context;
	b->events = events;
	b->connects = true;
	return begin_birth(b, client, irp);
}

/* ---- What is for a whole driver ---- */

static NTSTATUS list_transports(u64 room, void *out, u64 *returned)
{
	static const u16 families[] = { AF_INET, WIN_AF_INET6 };
	struct transport *t = out;
	size_t i;

	if (returned)
		*returned = sizeof(*t) * ARRAY_SIZE(families);
	if (room < sizeof(*t) * ARRAY_SIZE(families))
		return STATUS_BUFFER_OVERFLOW;
	for (i = 0; i < ARRAY_SIZE(families); i++)
		t[i] = (struct transport){ .version = VERSION_1_0, .type = SOCK_STREAM, .protocol = IPPROTO_TCP, .family = families[i],
					   .provider = wsk_module.guid };
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI wsk_control_client(struct wsk_client *client, u32 code, u64 in_bytes, void *in, u64 out_bytes, void *out,
					 u64 *returned, PIRP irp)
{
	const struct event_control *events = in;

	switch (code) {
	case CLIENT_STATIC_EVENTS:
		if (in_bytes < sizeof(*events))
			return answer(irp, STATUS_INVALID_PARAMETER, 0);
		client->static_events = events->mask;
		return answer(irp, STATUS_SUCCESS, 0);
	case CLIENT_CACHE_SD: /* who may connect is not checked: what the driver has is as good as a copy */
		if (in_bytes < sizeof(PVOID) || out_bytes < sizeof(PVOID))
			return answer(irp, STATUS_INVALID_PARAMETER, 0);
		*(PVOID *)out = *(PVOID *)in;
		return answer(irp, STATUS_SUCCESS, sizeof(PVOID));
	case CLIENT_RELEASE_SD:
	case CLIENT_TDI_NAMES:
	case CLIENT_TDI_BEHAVIOR:
		return answer(irp, STATUS_SUCCESS, 0);
	case CLIENT_TRANSPORTS:
		return answer(irp, list_transports(out_bytes, out, returned), 0);
	default:
		pr_info_ratelimited("glassbone[wsk]: control %u of a driver is not done\n", code);
		return answer(irp, STATUS_NOT_SUPPORTED, 0);
	}
}

/* A driver that waits for the address of a name */
struct name_question {
	struct work_struct work;
	struct gb_wsk_name ask;
	PVOID *result;
	PIRP irp;
};

static void find_name(struct work_struct *work)
{
	struct name_question *q = container_of(work, struct name_question, work);

	end_irp(q->irp, gb_wsk_find_name(&q->ask, q->result), 0);
	kfree(q);
}

/* ADDRINFOEXW up to where the hints end */
struct name_hints {
	s32 flags, family, type, protocol;
};

static NTSTATUS read_name(struct gb_wsk_name *ask, const UNICODE_STRING *node, const UNICODE_STRING *service, const struct name_hints *hints)
{
	u32 i, port = 0;

	if (hints)
		*ask = (struct gb_wsk_name){ .flags = hints->flags, .family = hints->family, .type = hints->type, .protocol = hints->protocol };
	if (node && node->Buffer)
		ask->length = node->Length / sizeof(WCHAR);
	if (ask->length >= GB_WSK_NAME_MOST)
		return STATUS_INVALID_PARAMETER;
	if (ask->length)
		memcpy(ask->name, node->Buffer, ask->length * sizeof(WCHAR));
	for (i = 0; service && service->Buffer && i < service->Length / sizeof(WCHAR) && service->Buffer[i]; i++) {
		if (service->Buffer[i] < '0' || service->Buffer[i] > '9' || port > U16_MAX)
			return STATUS_NOT_FOUND;
		port = port * 10 + service->Buffer[i] - '0';
	}
	ask->port = htons((u16)port);
	return ask->length || i ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}

static NTSTATUS NTAPI wsk_get_address_info(struct wsk_client *client, PUNICODE_STRING node, PUNICODE_STRING service, u32 space, GUID *provider,
					   const struct name_hints *hints, PVOID *result, PEPROCESS process, PETHREAD thread, PIRP irp)
{
	struct name_question *q;
	NTSTATUS st;

	*result = NULL;
	q = kzalloc(sizeof(*q), GFP_ATOMIC);
	if (!q)
		return answer(irp, STATUS_INSUFFICIENT_RESOURCES, 0);
	st = read_name(&q->ask, node, service, hints);
	if (NT_SUCCESS(st) && (!irp || gb_wsk_name_is_text(&q->ask)))
		st = gb_wsk_find_name(&q->ask, result);
	else if (NT_SUCCESS(st))
		goto later;
	kfree(q);
	return answer(irp, st, 0);
later:
	INIT_WORK(&q->work, find_name);
	q->result = result;
	q->irp = irp;
	take_irp_for_later(irp);
	queue_work(wsk_workers, &q->work);
	return STATUS_PENDING;
}

static void NTAPI wsk_free_address_info(struct wsk_client *client, PVOID info)
{
	if (info)
		gb_nt_pool_free(info);
}

static NTSTATUS NTAPI wsk_get_name_info(struct wsk_client *client, const void *address, u32 length, PUNICODE_STRING node,
					PUNICODE_STRING service, u32 flags, PEPROCESS process, PETHREAD thread, PIRP irp)
{
	return answer(irp, gb_wsk_address_text(address, length, node, service, flags), 0);
}

static const struct {
	u16 version, reserved;
	u32 rest;
	PVOID function[6];
} wsk_provider = {
	.version = VERSION_1_0,
	.function = { (PVOID)wsk_socket_new, (PVOID)wsk_socket_connect, (PVOID)wsk_control_client, (PVOID)wsk_get_address_info,
		      (PVOID)wsk_free_address_info, (PVOID)wsk_get_name_info },
};

/* ---- The registrar ---- */

/* A driver that looks for the interface. What it gets as its client goes with every call that makes a socket. */
static NTSTATUS NTAPI attach_client(HANDLE binding, PVOID context, const struct gb_nmr_instance *instance, PVOID client_context,
				    const struct client_dispatch *dispatch, PVOID *provider_context, const void **provider_dispatch)
{
	struct wsk_client *client = kzalloc(sizeof(*client), GFP_KERNEL);

	(void)binding;
	(void)context;
	(void)instance;
	(void)client_context;
	(void)dispatch;
	if (!client)
		return STATUS_INSUFFICIENT_RESOURCES;
	kref_init(&client->refs);
	*provider_context = client;
	*provider_dispatch = &wsk_provider;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI detach_client(PVOID provider_context)
{
	(void)provider_context;
	return STATUS_SUCCESS;
}

static void NTAPI cleanup_client(PVOID provider_context)
{
	kref_put(&((struct wsk_client *)provider_context)->refs, free_client);
}

static struct gb_nmr_provider wsk_npi = {
	.length = sizeof(struct gb_nmr_provider),
	.attach = (PVOID)attach_client,
	.detach = (PVOID)detach_client,
	.cleanup = (PVOID)cleanup_client,
	.instance = { .size = sizeof(struct gb_nmr_instance), .interface = &wsk_interface, .module = &wsk_module, .specific = wsk_versions },
};

NTSTATUS gb_nmr_offer(const struct gb_nmr_provider *provider, PVOID context, HANDLE *registration)
{
	PVOID base = NULL, function;
	u32 size = 0;
	NTSTATUS st;

	*registration = NULL;
	function = gb_host_find_loaded_image(REGISTRAR, &base, &size, NULL) ? gb_pe_find_export(base, size, "NmrRegisterProvider") : NULL;
	if (!function)
		return STATUS_NOT_FOUND;
	st = (NTSTATUS)gb_win64_call3(function, ARG(provider), ARG(context), ARG(registration));
	if (!NT_SUCCESS(st))
		*registration = NULL;
	return st;
}

void gb_wsk_start(void)
{
	NTSTATUS st;

	BUILD_BUG_ON(sizeof(struct wsk_buf) != 24 || sizeof(struct transport) != 28 || sizeof(struct gb_nmr_module) != 24);
	BUILD_BUG_ON(offsetof(struct gb_nmr_instance, specific) != 0x20 || sizeof(struct gb_nmr_provider) != 72);
	mutex_lock(&start_lock);
	if (wsk_registration || !gb_host_find_loaded_image(REGISTRAR, NULL, NULL, NULL))
		goto out;
	if (!wsk_workers)
		wsk_workers = alloc_workqueue("glassbone_wsk", WQ_UNBOUND, 0);
	if (!wsk_workers)
		goto out;
	st = gb_nmr_offer(&wsk_npi, NULL, &wsk_registration);
	if (!NT_SUCCESS(st))
		pr_warn("glassbone: no sockets for drivers: %08x\n", (u32)st);
	gb_nsi_offer_to_drivers();
out:
	mutex_unlock(&start_lock);
}

void gb_wsk_stop(void)
{
	struct wsk_socket *s, *next;

	mutex_lock(&start_lock);
	WRITE_ONCE(wsk_stopping, true);
	if (wsk_workers) {
		flush_workqueue(wsk_workers);
		list_for_each_entry_safe(s, next, &all_sockets, all) {
			drop_linux(s);
			stop_workers(s);
			put_socket(s);
		}
		destroy_workqueue(wsk_workers);
	}
	wsk_workers = NULL;
	mutex_unlock(&start_lock);
}
