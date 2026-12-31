// SPDX-License-Identifier: GPL-2.0-only
/*
 * echo.sys: a driver with sockets (Winsock Kernel, wsk.h). It has an echo server that lives from events and never waits, one
 * that asks for everything with requests, and a client. kernel_sockets.c talks to it.
 */
#include <stddef.h>
#include <stdint.h>

#include "../../kernel/nt_abi.h"
#include "echo.h"

#define IMPORT __declspec(dllimport)

typedef NTSTATUS(NTAPI *completion_t)(PDEVICE_OBJECT device, PIRP irp, PVOID context);

IMPORT void NTAPI RtlInitUnicodeString(PUNICODE_STRING to, const WCHAR *from);
IMPORT void NTAPI KeInitializeEvent(PKEVENT event, ULONG type, BOOLEAN state);
IMPORT LONG NTAPI KeSetEvent(PKEVENT event, LONG boost, BOOLEAN wait);
IMPORT NTSTATUS NTAPI KeWaitForSingleObject(PVOID object, ULONG reason, KPROCESSOR_MODE mode, BOOLEAN alertable, const int64_t *timeout);
IMPORT NTSTATUS NTAPI IoCreateDevice(PDRIVER_OBJECT driver, ULONG extension, PUNICODE_STRING name, ULONG type, ULONG flags,
				     BOOLEAN exclusive, PDEVICE_OBJECT *device);
IMPORT void NTAPI IoDeleteDevice(PDEVICE_OBJECT device);
IMPORT void NTAPI IoCompleteRequest(PIRP irp, CCHAR boost);
IMPORT PIRP NTAPI IoAllocateIrp(CCHAR stack, BOOLEAN quota);
IMPORT void NTAPI IoReuseIrp(PIRP irp, NTSTATUS st);
IMPORT void NTAPI IoFreeIrp(PIRP irp);
IMPORT BOOLEAN NTAPI IoCancelIrp(PIRP irp);
IMPORT PVOID NTAPI IoAllocateWorkItem(PDEVICE_OBJECT device);
IMPORT void NTAPI IoQueueWorkItem(PVOID item, PVOID routine, ULONG queue, PVOID context);
IMPORT void NTAPI IoFreeWorkItem(PVOID item);
IMPORT PMDL NTAPI IoAllocateMdl(PVOID va, ULONG length, BOOLEAN secondary, BOOLEAN quota, PIRP irp);
IMPORT void NTAPI MmBuildMdlForNonPagedPool(PMDL mdl);
IMPORT void NTAPI IoFreeMdl(PMDL mdl);
IMPORT PVOID NTAPI ExAllocatePoolWithTag(ULONG type, SIZE_T bytes, ULONG tag);
IMPORT void NTAPI ExFreePoolWithTag(PVOID memory, ULONG tag);

#define FILE_DEVICE_UNKNOWN 0x22U
#define NON_PAGED_NX        512U
#define TAG                 0x6F686345U
#define SYNCHRONIZATION     1U /* the type of an event that lets one waiter through */
#define DELAYED_WORK        1U
#define TICKS_PER_MS        10000
#define ON_ANY_END          (SL_INVOKE_ON_CANCEL | SL_INVOKE_ON_SUCCESS | SL_INVOKE_ON_ERROR)
#define PIECE               4096U
#define ALREADY_THERE       ((NTSTATUS)0xC0000035L)
#define NOT_WANTED          ((NTSTATUS)0xC0000240L) /* STATUS_REQUEST_ABORTED */

/* ---- From wsk.h ---- */

#define WSK_VERSION            0x0100U
#define WSK_INFINITE           0xFFFFFFFFU
#define SOCK_STREAM            1U
#define PROTOCOL_TCP           6U
#define FLAG_LISTEN_SOCKET     1U
#define FLAG_CONNECTION_SOCKET 2U
#define FLAG_WAITALL           2U
#define SET_STATIC_EVENTS      7U
#define SET_OPTION             0U
#define LEVEL_SOCKET           0xFFFFU
#define SO_EVENT_CALLBACK      0x4002U
#define EVENT_RECEIVE          0x040U
#define EVENT_DISCONNECT       0x080U
#define EVENT_ACCEPT           0x200U
#define DISCONNECT_ABORTIVE    1U

struct wsk_buf {
	PMDL mdl;
	ULONG offset;
	SIZE_T length;
};
struct data_indication {
	struct data_indication *next;
	struct wsk_buf buffer;
};
struct address { /* SOCKADDR_IN, SOCKADDR_IN6 */
	USHORT family, port;
	ULONG first; /* the address of IPv4 */
	uint8_t six[16];
	ULONG scope;
};
struct connection_events {
	PVOID receive, disconnect, backlog;
};
struct listen_events {
	PVOID accept, inspect, abort;
};
struct listener;
struct listener_functions {
	NTSTATUS(NTAPI *control)(struct listener *, ULONG type, ULONG code, ULONG level, SIZE_T in, PVOID input, SIZE_T out, PVOID output,
				 SIZE_T *returned, PIRP);
	NTSTATUS(NTAPI *close)(struct listener *, PIRP);
	NTSTATUS(NTAPI *bind)(struct listener *, const struct address *, ULONG flags, PIRP);
	NTSTATUS(NTAPI *accept)(struct listener *, ULONG flags, PVOID context, const struct connection_events *, struct address *local,
				struct address *remote, PIRP);
	PVOID inspect_complete;
	NTSTATUS(NTAPI *local_address)(struct listener *, struct address *, PIRP);
};
struct listener {
	const struct listener_functions *f;
};
struct connection;
struct connection_functions {
	PVOID control;
	NTSTATUS(NTAPI *close)(struct connection *, PIRP);
	PVOID bind, connect;
	NTSTATUS(NTAPI *local_address)(struct connection *, struct address *, PIRP);
	NTSTATUS(NTAPI *remote_address)(struct connection *, struct address *, PIRP);
	NTSTATUS(NTAPI *send)(struct connection *, const struct wsk_buf *, ULONG flags, PIRP);
	NTSTATUS(NTAPI *receive)(struct connection *, const struct wsk_buf *, ULONG flags, PIRP);
	NTSTATUS(NTAPI *disconnect)(struct connection *, const struct wsk_buf *, ULONG flags, PIRP);
	NTSTATUS(NTAPI *release)(struct connection *, struct data_indication *);
};
struct connection {
	const struct connection_functions *f;
};
struct found { /* ADDRINFOEXW */
	LONG flags, family, type, protocol;
	SIZE_T length;
	WCHAR *name;
	const struct address *address;
	PVOID blob;
	SIZE_T blob_length;
	GUID *provider;
	struct found *next;
};
struct provider {
	PVOID client;
	const struct {
		USHORT version, reserved;
		NTSTATUS(NTAPI *socket)(PVOID client, USHORT family, USHORT type, ULONG protocol, ULONG flags, PVOID context,
					const void *events, PVOID process, PVOID thread, PVOID security, PIRP);
		NTSTATUS(NTAPI *socket_connect)(PVOID client, USHORT type, ULONG protocol, const struct address *local,
						const struct address *remote, ULONG flags, PVOID context, const struct connection_events *,
						PVOID process, PVOID thread, PVOID security, PIRP);
		NTSTATUS(NTAPI *control_client)(PVOID client, ULONG code, SIZE_T in, PVOID input, SIZE_T out, PVOID output, SIZE_T *returned,
						PIRP);
		NTSTATUS(NTAPI *find_name)(PVOID client, PUNICODE_STRING node, PUNICODE_STRING service, ULONG space, const GUID *provider,
					   const void *hints, struct found **result, PVOID process, PVOID thread, PIRP);
		void(NTAPI *free_found)(PVOID client, struct found *);
	} *f;
};
struct client_npi {
	PVOID context;
	const void *dispatch;
};
struct event_control {
	const GUID *interface;
	ULONG mask;
};

IMPORT NTSTATUS NTAPI WskRegister(const struct client_npi *client, PVOID registration);
IMPORT NTSTATUS NTAPI WskCaptureProviderNPI(PVOID registration, ULONG patience, struct provider *provider);
IMPORT void NTAPI WskReleaseProviderNPI(PVOID registration);
IMPORT void NTAPI WskDeregister(PVOID registration);

/* ---- This driver ---- */

/* A request to the sockets that somebody waits for */
struct step {
	PIRP irp;
	KEVENT over;
};

/* A connection of the server that lives from events */
struct peer {
	struct connection *socket;
	PVOID work;
};
struct sending {
	struct peer *peer;
	struct data_indication *data;
};

static const WCHAR device_name[] = L"\\Device\\GlassboneEcho";
static const GUID wsk_interface = { 0x2227E803, 0x8D8B, 0x11D4, { 0xAB, 0xAD, 0x00, 0x90, 0x27, 0x71, 0x9E, 0x09 } };
static const struct {
	USHORT version, reserved;
	ULONG flags;
	PVOID event;
} client_dispatch = { WSK_VERSION, 0, 0, NULL };

static PDEVICE_OBJECT our_device;
static uint64_t registration[4]; /* WSK_REGISTRATION: 24 bytes that belong to NETIO.SYS */
static struct provider provider;
static struct listener *server;
static volatile LONG accepted, open_connections;
static volatile LONGLONG echoed;

static PIO_STACK_LOCATION place(PIRP irp)
{
	return irp->Tail.CurrentStackLocation;
}

static NTSTATUS over(PIRP irp, NTSTATUS st, ULONG_PTR info)
{
	irp->IoStatus.Status = st;
	irp->IoStatus.Information = info;
	IoCompleteRequest(irp, 0);
	return st;
}

static void when_over(PIRP irp, completion_t routine, PVOID context)
{
	PIO_STACK_LOCATION next = irp->Tail.CurrentStackLocation - 1;

	next->CompletionRoutine = (PVOID)routine;
	next->Context = context;
	next->Control = ON_ANY_END;
}

/* ---- Steps with somebody who waits ---- */

static NTSTATUS NTAPI step_is_over(PDEVICE_OBJECT device, PIRP irp, PVOID context)
{
	(void)device;
	(void)irp;
	KeSetEvent(context, 0, 0);
	return STATUS_MORE_PROCESSING_REQUIRED; /* the block stays ours */
}

static PIRP prepare(struct step *s)
{
	IoReuseIrp(s->irp, STATUS_UNSUCCESSFUL);
	KeInitializeEvent(&s->over, SYNCHRONIZATION, 0);
	when_over(s->irp, step_is_over, &s->over);
	return s->irp;
}

/* The interface ends the request block in every case, also when its function returns an error. 0: wait without an end */
static NTSTATUS finish(struct step *s, ULONG patience)
{
	const int64_t timeout = -(int64_t)patience * TICKS_PER_MS;

	if (KeWaitForSingleObject(&s->over, 0, KernelMode, 0, patience ? &timeout : NULL) == STATUS_TIMEOUT) {
		IoCancelIrp(s->irp);
		KeWaitForSingleObject(&s->over, 0, KernelMode, 0, NULL);
	}
	return s->irp->IoStatus.Status;
}

static struct address loopback(ULONG family, ULONG port)
{
	struct address a = { .family = (USHORT)family, .port = (USHORT)(port << 8 | (port >> 8 & 0xFF)) };

	if (family == ECHO_IPV6)
		a.six[15] = 1;
	else
		a.first = 0x0100007F;
	return a;
}

static NTSTATUS open_listener(struct step *s, const struct echo_where *where, const struct listen_events *events, struct listener **socket)
{
	const struct address here = loopback(where->family, where->port);
	NTSTATUS st;

	provider.f->socket(provider.client, here.family, SOCK_STREAM, PROTOCOL_TCP, FLAG_LISTEN_SOCKET, NULL, events, NULL, NULL, NULL, prepare(s));
	st = finish(s, 0);
	if (!NT_SUCCESS(st))
		return st;
	*socket = (struct listener *)s->irp->IoStatus.Information;
	(*socket)->f->bind(*socket, &here, 0, prepare(s));
	st = finish(s, 0);
	if (!NT_SUCCESS(st)) {
		(*socket)->f->close(*socket, prepare(s));
		finish(s, 0);
		*socket = NULL;
	}
	return st;
}

/* Memory that the sockets may read or write */
static NTSTATUS lend(struct wsk_buf *b, PVOID memory, ULONG length)
{
	*b = (struct wsk_buf){ .mdl = IoAllocateMdl(memory, length, 0, 0, NULL), .length = length };
	if (!b->mdl)
		return STATUS_INSUFFICIENT_RESOURCES;
	MmBuildMdlForNonPagedPool(b->mdl);
	return STATUS_SUCCESS;
}

/* ---- The server that lives from events ---- */

static NTSTATUS NTAPI peer_is_closed(PDEVICE_OBJECT device, PIRP irp, PVOID context)
{
	(void)device;
	ExFreePoolWithTag(context, TAG);
	IoFreeIrp(irp);
	__sync_fetch_and_sub(&open_connections, 1);
	return STATUS_MORE_PROCESSING_REQUIRED;
}

/* A socket may only be closed at the lowest level, and the end of a request can come at a higher one. */
static void NTAPI close_peer(PDEVICE_OBJECT device, PVOID context)
{
	struct peer *p = context;
	PIRP irp = IoAllocateIrp(1, 0);

	(void)device;
	IoFreeWorkItem(p->work);
	if (!irp)
		return;
	when_over(irp, peer_is_closed, p);
	p->socket->f->close(p->socket, irp);
}

static NTSTATUS NTAPI peer_is_disconnected(PDEVICE_OBJECT device, PIRP irp, PVOID context)
{
	struct peer *p = context;

	(void)device;
	IoFreeIrp(irp);
	IoQueueWorkItem(p->work, (PVOID)close_peer, DELAYED_WORK, p);
	return STATUS_MORE_PROCESSING_REQUIRED;
}

/* The other side sends no more, or is gone. What is still to be sent goes first. */
static NTSTATUS NTAPI on_disconnect(PVOID context, ULONG flags)
{
	struct peer *p = context;
	PIRP irp = IoAllocateIrp(1, 0);

	if (!irp)
		return STATUS_SUCCESS;
	when_over(irp, peer_is_disconnected, p);
	p->socket->f->disconnect(p->socket, NULL, flags & DISCONNECT_ABORTIVE, irp);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI is_sent(PDEVICE_OBJECT device, PIRP irp, PVOID context)
{
	struct sending *s = context;

	(void)device;
	if (NT_SUCCESS(irp->IoStatus.Status))
		__sync_fetch_and_add(&echoed, (LONGLONG)irp->IoStatus.Information);
	s->peer->socket->f->release(s->peer->socket, s->data);
	ExFreePoolWithTag(s, TAG);
	IoFreeIrp(irp);
	return STATUS_MORE_PROCESSING_REQUIRED;
}

/* The data goes back from where it is, and its memory stays here until it is gone. */
static NTSTATUS NTAPI on_receive(PVOID context, ULONG flags, struct data_indication *data, SIZE_T length, SIZE_T *taken)
{
	struct peer *p = context;
	struct sending *s;
	PIRP irp;

	(void)flags;
	(void)length;
	(void)taken;
	if (!data)
		return STATUS_SUCCESS;
	s = ExAllocatePoolWithTag(NON_PAGED_NX, sizeof(*s), TAG);
	irp = IoAllocateIrp(1, 0);
	if (!s || !irp) {
		if (s)
			ExFreePoolWithTag(s, TAG);
		if (irp)
			IoFreeIrp(irp);
		return STATUS_SUCCESS; /* lost, which the test will see */
	}
	*s = (struct sending){ p, data };
	when_over(irp, is_sent, s);
	p->socket->f->send(p->socket, &data->buffer, 0, irp);
	return STATUS_PENDING;
}

static const struct connection_events peer_events = { (PVOID)on_receive, (PVOID)on_disconnect, NULL };

static NTSTATUS NTAPI on_accept(PVOID context, ULONG flags, const struct address *local, const struct address *remote,
				struct connection *socket, PVOID *socket_context, const struct connection_events **events)
{
	struct peer *p;

	(void)context;
	(void)flags;
	(void)local;
	(void)remote;
	if (!socket) /* the listening socket is no good any more */
		return NOT_WANTED;
	p = ExAllocatePoolWithTag(NON_PAGED_NX, sizeof(*p), TAG);
	if (!p)
		return NOT_WANTED;
	p->socket = socket;
	p->work = IoAllocateWorkItem(our_device);
	if (!p->work) {
		ExFreePoolWithTag(p, TAG);
		return NOT_WANTED;
	}
	__sync_fetch_and_add(&accepted, 1);
	__sync_fetch_and_add(&open_connections, 1);
	*socket_context = p;
	*events = &peer_events;
	return STATUS_SUCCESS;
}

static const struct listen_events server_events = { (PVOID)on_accept, NULL, NULL };

static NTSTATUS stop(struct step *s)
{
	struct listener *old = server;

	if (!old)
		return STATUS_SUCCESS;
	server = NULL;
	old->f->close(old, prepare(s));
	return finish(s, 0);
}

static NTSTATUS start(struct step *s, const struct echo_where *where, ULONG *port)
{
	struct event_control events = { &wsk_interface, EVENT_ACCEPT };
	struct address here;
	NTSTATUS st;

	if (server)
		return ALREADY_THERE;
	st = open_listener(s, where, &server_events, &server);
	if (!NT_SUCCESS(st))
		return st;
	server->f->control(server, SET_OPTION, SO_EVENT_CALLBACK, LEVEL_SOCKET, sizeof(events), &events, 0, NULL, NULL, NULL);
	server->f->local_address(server, &here, prepare(s));
	st = finish(s, 0);
	if (!NT_SUCCESS(st)) {
		stop(s);
		return st;
	}
	*port = (ULONG)(here.port >> 8 | (here.port & 0xFF) << 8);
	return STATUS_SUCCESS;
}

/* ---- The server that asks for everything ---- */

static NTSTATUS echo_all(struct step *s, struct connection *socket, const struct wsk_buf *whole, ULONG *bytes)
{
	struct wsk_buf part = *whole;
	NTSTATUS st;

	for (;;) {
		socket->f->receive(socket, whole, 0, prepare(s));
		st = finish(s, 0);
		part.length = s->irp->IoStatus.Information;
		if (!NT_SUCCESS(st) || !part.length)
			return st;
		*bytes += (ULONG)part.length;
		socket->f->send(socket, &part, 0, prepare(s));
		st = finish(s, 0);
		if (!NT_SUCCESS(st))
			return st;
	}
}

/* The question and the answer are in the same buffer: the answer comes last. */
static NTSTATUS serve(struct step *s, const struct echo_where *where, ULONG *bytes)
{
	PVOID memory = ExAllocatePoolWithTag(NON_PAGED_NX, PIECE, TAG);
	struct connection *guest;
	struct listener *socket;
	struct wsk_buf whole;
	ULONG total = 0;
	NTSTATUS st;

	if (!memory)
		return STATUS_INSUFFICIENT_RESOURCES;
	st = lend(&whole, memory, PIECE);
	if (!NT_SUCCESS(st))
		goto free_memory;
	st = open_listener(s, where, NULL, &socket);
	if (!NT_SUCCESS(st))
		goto free_list;
	socket->f->accept(socket, 0, NULL, NULL, NULL, NULL, prepare(s));
	st = finish(s, where->patience);
	if (NT_SUCCESS(st)) {
		guest = (struct connection *)s->irp->IoStatus.Information;
		st = echo_all(s, guest, &whole, &total);
		guest->f->disconnect(guest, NULL, 0, prepare(s));
		finish(s, 0);
		guest->f->close(guest, prepare(s));
		finish(s, 0);
	}
	socket->f->close(socket, prepare(s));
	finish(s, 0);
	*bytes = total;
free_list:
	IoFreeMdl(whole.mdl);
free_memory:
	ExFreePoolWithTag(memory, TAG);
	return st;
}

/* ---- The client ---- */

/* The two ends of a new connection. The routine for its end waits for them, as the client of Windows' network shares does. */
struct greeting {
	struct step connect, question;
	struct address here, there;
	NTSTATUS st;
};

static NTSTATUS NTAPI is_connected(PDEVICE_OBJECT device, PIRP irp, PVOID context)
{
	struct greeting *g = context;
	struct connection *socket = (struct connection *)irp->IoStatus.Information;

	(void)device;
	g->st = irp->IoStatus.Status;
	if (NT_SUCCESS(g->st)) {
		socket->f->local_address(socket, &g->here, prepare(&g->question));
		g->st = finish(&g->question, 0);
	}
	if (NT_SUCCESS(g->st)) {
		socket->f->remote_address(socket, &g->there, prepare(&g->question));
		g->st = finish(&g->question, 0);
	}
	KeSetEvent(&g->connect.over, 0, 0);
	return STATUS_MORE_PROCESSING_REQUIRED;
}

/* The greeting's second request block is of our own; the first is the one of `s`. */
static NTSTATUS meet(struct step *s, const struct address *there, ULONG patience)
{
	struct greeting *g = ExAllocatePoolWithTag(NON_PAGED_NX, sizeof(*g), TAG);
	struct address any = { .family = there->family };
	NTSTATUS st = STATUS_INSUFFICIENT_RESOURCES;

	if (!g)
		return st;
	*g = (struct greeting){ .connect.irp = s->irp, .question.irp = IoAllocateIrp(1, 0) };
	if (!g->question.irp)
		goto free;
	prepare(&g->connect);
	when_over(s->irp, is_connected, g);
	provider.f->socket_connect(provider.client, SOCK_STREAM, PROTOCOL_TCP, &any, there, 0, NULL, NULL, NULL, NULL, NULL, s->irp);
	st = finish(&g->connect, patience);
	if (NT_SUCCESS(st))
		st = g->st;
	if (NT_SUCCESS(st) && (g->there.port != there->port || g->there.first != there->first || !g->here.port || g->here.first != there->first))
		st = STATUS_UNSUCCESSFUL;
	IoFreeIrp(g->question.irp);
free:
	ExFreePoolWithTag(g, TAG);
	return st;
}

static NTSTATUS find(struct step *s, struct echo_where *where)
{
	WCHAR text[ECHO_LONGEST];
	UNICODE_STRING node = { .Length = (USHORT)(where->length * sizeof(WCHAR)), .MaximumLength = sizeof(text), .Buffer = text };
	struct found *found = NULL;
	NTSTATUS st;

	for (ULONG i = 0; i < where->length; i++)
		text[i] = where->text[i];
	provider.f->find_name(provider.client, &node, NULL, 0, NULL, NULL, &found, NULL, NULL, prepare(s));
	st = finish(s, where->patience);
	if (!NT_SUCCESS(st))
		return st;
	if (!found || found->length > sizeof(where->text))
		return STATUS_UNSUCCESSFUL;
	where->family = found->address->family;
	where->length = (uint32_t)found->length;
	for (ULONG i = 0; i < where->length; i++)
		where->text[i] = ((const uint8_t *)found->address)[i];
	provider.f->free_found(provider.client, found);
	return STATUS_SUCCESS;
}

/* The answer takes the place of the text. */
static NTSTATUS ask(struct step *s, const struct echo_where *where, uint8_t *text)
{
	const struct address there = loopback(where->family, where->port);
	struct connection *socket;
	struct wsk_buf b;
	NTSTATUS st;

	st = lend(&b, text, where->length);
	if (!NT_SUCCESS(st))
		return st;
	st = meet(s, &there, where->patience);
	if (!NT_SUCCESS(st))
		goto free_list;
	socket = (struct connection *)s->irp->IoStatus.Information;
	socket->f->send(socket, &b, 0, prepare(s));
	st = finish(s, where->patience);
	if (NT_SUCCESS(st)) {
		socket->f->receive(socket, &b, FLAG_WAITALL, prepare(s));
		st = finish(s, where->patience);
	}
	if (NT_SUCCESS(st) && s->irp->IoStatus.Information != where->length)
		st = STATUS_UNSUCCESSFUL;
	socket->f->close(socket, prepare(s)); /* without a word: the connection ends all the same */
	finish(s, 0);
free_list:
	IoFreeMdl(b.mdl);
	return st;
}

/* ---- Requests of programs ---- */

static NTSTATUS answer(PIRP irp, struct step *s, ULONG *length)
{
	struct echo_where *where = irp->AssociatedIrp.SystemBuffer;
	struct echo_state *state = irp->AssociatedIrp.SystemBuffer;
	ULONG *number = irp->AssociatedIrp.SystemBuffer;
	const ULONG in = place(irp)->Parameters.DeviceIoControl.InputBufferLength;
	const ULONG out = place(irp)->Parameters.DeviceIoControl.OutputBufferLength;

	*length = 0;
	switch (place(irp)->Parameters.DeviceIoControl.IoControlCode) {
	case ECHO_STOP:
		return stop(s);
	case ECHO_STATE:
		if (out < sizeof(*state))
			return STATUS_INVALID_PARAMETER;
		*state = (struct echo_state){ (ULONG)accepted, (ULONG)open_connections, (uint64_t)echoed };
		*length = sizeof(*state);
		return STATUS_SUCCESS;
	}
	if (in < sizeof(*where) || out < sizeof(*number) || where->length > sizeof(where->text))
		return STATUS_INVALID_PARAMETER;
	*length = sizeof(*number);
	switch (place(irp)->Parameters.DeviceIoControl.IoControlCode) {
	case ECHO_START:
		return start(s, where, number);
	case ECHO_SERVE:
		return serve(s, where, number);
	case ECHO_ASK:
		if (out < sizeof(*where) || !where->length)
			break;
		*length = sizeof(*where);
		return ask(s, where, where->text);
	case ECHO_FIND:
		if (out < sizeof(*where) || !where->length)
			break;
		*length = sizeof(*where);
		return find(s, where);
	}
	*length = 0;
	return STATUS_INVALID_PARAMETER;
}

static NTSTATUS NTAPI control(PDEVICE_OBJECT device, PIRP irp)
{
	struct step s = { .irp = IoAllocateIrp(1, 0) };
	ULONG length;
	NTSTATUS st;

	(void)device;
	if (!s.irp)
		return over(irp, STATUS_INSUFFICIENT_RESOURCES, 0);
	st = answer(irp, &s, &length);
	IoFreeIrp(s.irp);
	return over(irp, st, NT_SUCCESS(st) ? length : 0);
}

static NTSTATUS NTAPI open_or_close(PDEVICE_OBJECT device, PIRP irp)
{
	(void)device;
	return over(irp, STATUS_SUCCESS, 0);
}

/* The registrar waits until all sockets are closed. */
static void NTAPI unload(PDRIVER_OBJECT driver)
{
	struct step s = { .irp = IoAllocateIrp(1, 0) };

	if (s.irp) {
		stop(&s);
		IoFreeIrp(s.irp);
	}
	WskReleaseProviderNPI(registration);
	WskDeregister(registration);
	IoDeleteDevice(driver->DeviceObject);
}

NTSTATUS NTAPI DriverEntry(PDRIVER_OBJECT driver, PUNICODE_STRING path)
{
	static const struct client_npi client = { NULL, &client_dispatch };
	struct event_control events = { &wsk_interface, EVENT_RECEIVE | EVENT_DISCONNECT };
	UNICODE_STRING name;
	NTSTATUS st;

	(void)path;
	st = WskRegister(&client, registration);
	if (!NT_SUCCESS(st))
		return st;
	st = WskCaptureProviderNPI(registration, WSK_INFINITE, &provider);
	if (!NT_SUCCESS(st))
		goto deregister;
	/* Every connection with event functions gets its events from the start. */
	st = provider.f->control_client(provider.client, SET_STATIC_EVENTS, sizeof(events), &events, 0, NULL, NULL, NULL);
	if (!NT_SUCCESS(st))
		goto release;
	RtlInitUnicodeString(&name, device_name);
	st = IoCreateDevice(driver, 0, &name, FILE_DEVICE_UNKNOWN, 0, 0, &our_device);
	if (!NT_SUCCESS(st))
		goto release;
	our_device->Flags |= DO_BUFFERED_IO;
	driver->MajorFunction[IRP_MJ_CREATE] = open_or_close;
	driver->MajorFunction[IRP_MJ_CLOSE] = open_or_close;
	driver->MajorFunction[IRP_MJ_CLEANUP] = open_or_close;
	driver->MajorFunction[IRP_MJ_DEVICE_CONTROL] = control;
	driver->DriverUnload = unload;
	return STATUS_SUCCESS;
release:
	WskReleaseProviderNPI(registration);
deregister:
	WskDeregister(registration);
	return st;
}
