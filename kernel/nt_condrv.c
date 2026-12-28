// SPDX-License-Identifier: GPL-2.0-only
/*
 * \Device\ConDrv: between console programs and the server of their console, conhost.exe. The driver draws
 * nothing and knows no console functions. It carries messages: a program's request becomes a message for the
 * server, the server reads it, fetches the rest of its data, and completes it.
 *
 * The files of the device, all behaviour measured on Windows 11 x64 (samples/console_driver):
 *  - \Server: a console. Whoever opens it is its server, conhost.exe as a rule. The console ends with it.
 *  - \Reference, at a server or a connection: lets others connect. A child program inherits it.
 *  - \Connect, at a reference: the connection of a program with a console. The server hears of it, and of its end.
 *  - \Input, \Output: the standard handles. They belong to no console. Each request goes to the console of the
 *    program that makes it, so a handle works in any program that has a console.
 *  - \CurrentIn, \CurrentOut, \ScreenBuffer, \Console: objects that the server makes and names by a number.
 *
 * "The console of a program" is ProcessParameters->ConsoleHandle of its PEB, a handle of a connection.
 *
 * Public description of the formats: condrv.h of https://github.com/microsoft/terminal (dep/Console).
 *
 * Locks: con_servers_lock before a server's lock. Requests end after the locks are dropped.
 */
#include <linux/completion.h>
#include <linux/kref.h>
#include <linux/list.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uaccess.h>

#include "nt_condrv.h"
#include "nt_exports.h"
#include "nt_file.h"
#include "nt_ke.h"
#include "nt_ob.h"
#include "nt_ps.h"
#include "nt_se.h"
#include "nt_wow64.h"
#include "nt_caller.h"

#define CON_CTL(function, method) (0x500000U | (function) << 2 | (method))
#define CON_READ_IO             CON_CTL(1, 2)
#define CON_COMPLETE_IO         CON_CTL(2, 3)
#define CON_READ_INPUT          CON_CTL(3, 3)
#define CON_WRITE_OUTPUT        CON_CTL(4, 3)
#define CON_ISSUE_USER_IO       CON_CTL(5, 2)
#define CON_DISCONNECT_PIPE     CON_CTL(6, 3)
#define CON_SET_SERVER_INFO     CON_CTL(7, 3)
#define CON_GET_SERVER_PID      CON_CTL(8, 3)
#define CON_ALLOW_VIA_UIACCESS  CON_CTL(12, 3)
#define CON_LAUNCH_SERVER       CON_CTL(13, 3)

#define CON_NOT_FOUND           ((NTSTATUS)0xC0000225L) /* STATUS_NOT_FOUND */
#define CON_NO_BROKER           ((NTSTATUS)0xC0000080L) /* STATUS_SERVER_DISABLED */
#define CON_WRONG_STATE         ((NTSTATUS)0xC0000184L) /* STATUS_INVALID_DEVICE_STATE */
#define CON_WRONG_SIZE          ((NTSTATUS)0xC0000206L) /* STATUS_INVALID_BUFFER_SIZE */
#define CON_WRONG_TYPE          ((NTSTATUS)0xC0000024L) /* STATUS_OBJECT_TYPE_MISMATCH */
#define CON_NO_REQUEST          ((NTSTATUS)0xC0000010L) /* STATUS_INVALID_DEVICE_REQUEST */
#define CON_DISCONNECTED        ((NTSTATUS)0xC00000B0L) /* STATUS_PIPE_DISCONNECTED */
#define CON_NOT_SUPPORTED       ((NTSTATUS)0xC00000BBL) /* STATUS_NOT_SUPPORTED */

#define CON_MOST_DATA           (16U << 20) /* of one request; conhost itself takes 64 KB at a time */
#define CON_FOREIGN_RIGHTS      0xffedfe40U /* more than read, write and execute is refused */
#define CON_FILE_READ           0x120089U
#define CON_FILE_WRITE          0x120116U
#define CON_FILE_EXECUTE        0x1200a0U

enum con_kind { CON_SERVER, CON_REFERENCE, CON_CONNECTION, CON_CLIENT };

/* What a client's handle is for; the server is told the same number when it makes the object */
enum con_type { CON_NO_TYPE, CON_INPUT, CON_OUTPUT, CON_NEW_OUTPUT, CON_GENERIC };

enum con_function {
	CON_CONNECT = 1,
	CON_DISCONNECT,
	CON_CREATE_OBJECT,
	CON_CLOSE_OBJECT,
	CON_RAW_WRITE,
	CON_RAW_READ,
	CON_USER,
	CON_RAW_FLUSH,
};

struct con_server {
	struct kref refs;
	struct list_head all; /* con_servers */
	struct mutex lock;
	struct list_head unread;  /* messages the server has not read */
	struct list_head read;    /* those it has read and not completed */
	struct list_head readers; /* its own requests for the next message */
	PVOID event;              /* the server sets it while there is input */
	u64 pid;                  /* of the process that gave it. The program that made the file is another one. */
	bool gone;
	u32 users;  /* references and connections. Handles for input and output do not count. */
	bool alone; /* there were some and the last one is gone, for good */
	struct gb_se_captured_sd *sd; /* who may attach to it by the number of a program */
};

struct con_piece {
	u64 user;
	u32 size;
};

struct con_message {
	struct list_head node; /* of its server's lists, or empty */
	u64 id;
	u32 function;
	u64 process, object; /* the server's own names for them, but for CON_CONNECT */
	u8 *in;
	u32 in_size, out_size;
	/* Where the answer goes: into the memory of the program, or for the driver itself into @answer */
	struct mm_struct *mm;
	struct con_piece *pieces;
	u32 piece_count;
	u8 *answer;
	/* Once, without locks; frees the message or lets its owner do so. NULL: nobody waits. */
	void (*done)(struct con_message *m, NTSTATUS st, u64 info);
	void *waiter;
};

struct gb_condrv_handle {
	enum con_kind kind;
	struct con_server *server; /* referenced; NULL for \Input and \Output */
	bool counted;		   /* among the users of @server */
	/* A client's */
	PVOID event; /* referenced: what a wait on the handle waits for */
	enum con_type type;
	bool made; /* by the server, with the number @id */
	u64 id;
	/* A connection's */
	struct list_head node; /* con_connections */
	pid_t owner;
	bool connected;
	u64 process, input, output;
};

/* What the server reads: the message without its data, which follows as far as there is room */
struct con_descriptor {
	u64 id, process, object;
	u32 function, in_size, out_size, reserved;
};

struct con_buffer {
	u64 data;
	u32 size, offset;
};

struct con_operation {
	u64 id;
	struct con_buffer buffer;
};

struct con_completion {
	u64 id;
	u32 status, pad;
	u64 info;
	struct con_buffer write;
};

struct con_connection_info {
	u64 process, input, output;
};

static_assert(sizeof(struct con_descriptor) == 40 && sizeof(struct con_operation) == 24 &&
	      sizeof(struct con_completion) == 40);

static DEFINE_MUTEX(con_servers_lock);
static LIST_HEAD(con_servers);
static DEFINE_SPINLOCK(con_connections_lock);
static LIST_HEAD(con_connections);
static atomic64_t con_next_id = ATOMIC64_INIT(0);

/* ---- Messages ---- */

static void con_free(struct con_message *m)
{
	if (!m)
		return;
	kvfree(m->in);
	kfree(m->pieces);
	kfree(m);
}

static struct con_message *con_new(enum con_function function, u64 process, u64 object, u32 in_size)
{
	struct con_message *m = kzalloc(sizeof(*m), GFP_KERNEL_ACCOUNT);

	if (!m)
		return NULL;
	INIT_LIST_HEAD(&m->node);
	m->function = function;
	m->process = process;
	m->object = object;
	m->in_size = in_size;
	if (in_size) {
		m->in = kvmalloc(in_size, GFP_KERNEL_ACCOUNT);
		if (!m->in) {
			kfree(m);
			return NULL;
		}
	}
	return m;
}

static void con_end(struct con_message *m, NTSTATUS st, u64 info)
{
	if (m->done)
		m->done(m, st, info);
	else
		con_free(m);
}

/* Gives a message to a request for the next one. */
static NTSTATUS con_hand_over(const struct con_message *m, struct mm_struct *mm, u64 user, u32 room, u64 *info)
{
	const struct con_descriptor d = {
		.id = m->id, .process = m->process, .object = m->object, .function = m->function,
		.in_size = m->in_size, .out_size = m->out_size,
	};
	const u32 data = min_t(u32, m->in_size, room - sizeof(d));

	if (!gb_ps_write_memory(mm, user, &d, sizeof(d)) ||
	    (data && !gb_ps_write_memory(mm, user + sizeof(d), m->in, data)))
		return STATUS_ACCESS_VIOLATION;
	*info = sizeof(d) + data;
	return STATUS_SUCCESS;
}

/* Sends a message. False: the console is gone, and the message still the caller's. */
static bool con_send(struct con_server *s, struct con_message *m)
{
	struct gb_condrv_request *reader;
	NTSTATUS st = STATUS_SUCCESS;
	u64 info = 0;

	m->id = atomic64_inc_return(&con_next_id);
	mutex_lock(&s->lock);
	if (s->gone || s->alone) {
		mutex_unlock(&s->lock);
		return false;
	}
	reader = list_first_entry_or_null(&s->readers, struct gb_condrv_request, node);
	if (reader) {
		list_del_init(&reader->node);
		st = con_hand_over(m, reader->mm, reader->user, reader->room, &info);
	}
	list_add_tail(&m->node, reader && NT_SUCCESS(st) ? &s->read : &s->unread);
	mutex_unlock(&s->lock);
	if (reader)
		reader->done(reader, st, info);
	return true;
}

struct con_wait {
	struct completion over;
	NTSTATUS status;
	u64 info;
};

static void con_wait_done(struct con_message *m, NTSTATUS st, u64 info)
{
	struct con_wait *w = m->waiter;

	w->status = st;
	w->info = info;
	complete(&w->over);
}

/* Sends a message and waits for its end, but for a thread that is killed. Frees the message. */
static NTSTATUS con_ask(struct con_server *s, struct con_message *m, u64 *info)
{
	struct con_wait w;
	bool taken = true;

	init_completion(&w.over);
	m->waiter = &w;
	m->done = con_wait_done;
	if (!con_send(s, m)) {
		con_free(m);
		return CON_DISCONNECTED;
	}
	if (wait_for_completion_killable(&w.over)) {
		mutex_lock(&s->lock);
		taken = !list_empty(&m->node);
		list_del_init(&m->node);
		mutex_unlock(&s->lock);
		if (taken) {
			con_free(m);
			return STATUS_CANCELLED;
		}
		wait_for_completion(&w.over); /* it ends just now */
	}
	con_free(m);
	*info = w.info;
	return w.status;
}

static void con_request_done(struct con_message *m, NTSTATUS st, u64 info)
{
	struct gb_condrv_request *r = m->waiter;

	con_free(m);
	r->message = NULL;
	r->done(r, st, info);
}

/* Sends the message of a request. */
static NTSTATUS con_begin(struct con_server *s, struct con_message *m, struct gb_condrv_request *r)
{
	m->waiter = r;
	m->done = con_request_done;
	m->mm = r->mm;
	r->message = m;
	if (con_send(s, m))
		return STATUS_PENDING;
	r->message = NULL;
	con_free(m);
	return CON_DISCONNECTED;
}

/* ---- Servers ---- */

static void con_server_free(struct kref *refs)
{
	struct con_server *s = container_of(refs, struct con_server, refs);

	gb_se_release_state_sd(s->sd);
	if (s->event)
		gb_ob_dereference(s->event);
	kfree(s);
}

static void con_server_put(struct con_server *s)
{
	if (s)
		kref_put(&s->refs, con_server_free);
}

static NTSTATUS con_server_new(struct con_server **out)
{
	struct con_server *s = kzalloc(sizeof(*s), GFP_KERNEL_ACCOUNT);
	NTSTATUS st = STATUS_INSUFFICIENT_RESOURCES;
	u32 length = 0;
	u8 *sd;

	if (!s)
		return st;
	kref_init(&s->refs);
	mutex_init(&s->lock);
	INIT_LIST_HEAD(&s->all);
	INIT_LIST_HEAD(&s->unread);
	INIT_LIST_HEAD(&s->read);
	INIT_LIST_HEAD(&s->readers);
	sd = gb_se_build_default_object_sd(&length);
	if (sd)
		st = gb_se_capture_state_sd_blob(sd, length, &s->sd);
	kfree(sd);
	if (!NT_SUCCESS(st)) {
		con_server_put(s);
		return st;
	}
	mutex_lock(&con_servers_lock);
	list_add_tail(&s->all, &con_servers);
	mutex_unlock(&con_servers_lock);
	*out = s;
	return STATUS_SUCCESS;
}

/* The end of a console: every request of its programs ends, and those to come. */
static void con_server_ends(struct con_server *s)
{
	struct gb_condrv_request *r, *next_reader;
	struct con_message *m, *next;
	LIST_HEAD(messages);
	LIST_HEAD(readers);

	mutex_lock(&s->lock);
	s->gone = true;
	list_splice_init(&s->read, &messages);
	list_splice_tail_init(&s->unread, &messages);
	list_splice_init(&s->readers, &readers);
	list_for_each_entry_safe(m, next, &messages, node) {
		if (m->done != con_wait_done)
			continue;
		list_del_init(&m->node); /* a thread that is killed looks under the lock whether it is on a list */
		con_end(m, CON_DISCONNECTED, 0);
	}
	mutex_unlock(&s->lock);
	list_for_each_entry_safe(m, next, &messages, node) {
		list_del_init(&m->node);
		con_end(m, CON_DISCONNECTED, 0);
	}
	list_for_each_entry_safe(r, next_reader, &readers, node) {
		list_del_init(&r->node);
		r->done(r, CON_DISCONNECTED, 0);
	}
}

static void con_count(struct gb_condrv_handle *h)
{
	mutex_lock(&h->server->lock);
	h->server->users++;
	mutex_unlock(&h->server->lock);
	h->counted = true;
}

/* conhost.exe ends when its request for the next message says that nobody is left. Messages come first. */
static void con_uncount(struct gb_condrv_handle *h)
{
	struct con_server *s = h->server;
	struct gb_condrv_request *r, *next;
	LIST_HEAD(readers);

	if (!h->counted)
		return;
	h->counted = false;
	mutex_lock(&s->lock);
	if (!--s->users) {
		s->alone = true;
		list_splice_init(&s->readers, &readers);
	}
	mutex_unlock(&s->lock);
	list_for_each_entry_safe(r, next, &readers, node) {
		list_del_init(&r->node);
		r->done(r, CON_DISCONNECTED, 0);
	}
}

/* The event a wait on a console handle waits for, referenced */
static PVOID con_event(struct con_server *s)
{
	PVOID event;

	mutex_lock(&s->lock);
	event = s->event;
	if (event)
		gb_ob_reference(event);
	mutex_unlock(&s->lock);
	return event;
}

static struct con_message *con_find_read(struct con_server *s, u64 id)
{
	struct con_message *m;

	list_for_each_entry(m, &s->read, node)
		if (m->id == id)
			return m;
	return NULL;
}

/* Writes to the answer of a message what the server has at @from, as far as there is room. */
static NTSTATUS con_put(struct con_message *m, const struct con_buffer *b, u64 *moved)
{
	const u32 size = b->offset < m->out_size ? min(b->size, m->out_size - b->offset) : 0;
	u32 at = 0, piece = 0, skipped = 0;
	u8 *bounce;

	*moved = 0;
	if (!size)
		return STATUS_SUCCESS;
	if (m->answer) {
		if (copy_from_user(m->answer + b->offset, u64_to_user_ptr(b->data), size))
			return STATUS_ACCESS_VIOLATION;
		*moved = size;
		return STATUS_SUCCESS;
	}
	bounce = (u8 *)__get_free_page(GFP_KERNEL);
	if (!bounce)
		return STATUS_INSUFFICIENT_RESOURCES;
	while (at < size) {
		const u32 place = b->offset + at;
		u32 part;

		while (piece < m->piece_count && place >= skipped + m->pieces[piece].size)
			skipped += m->pieces[piece++].size;
		if (piece == m->piece_count)
			break;
		part = min3(size - at, skipped + m->pieces[piece].size - place, (u32)PAGE_SIZE);
		if (copy_from_user(bounce, u64_to_user_ptr(b->data + at), part))
			break;
		if (!gb_ps_write_memory(m->mm, m->pieces[piece].user + (place - skipped), bounce, part))
			break;
		at += part;
	}
	free_page((unsigned long)bounce);
	*moved = at;
	return at == size ? STATUS_SUCCESS : STATUS_ACCESS_VIOLATION;
}

static NTSTATUS con_complete(struct con_server *s, u64 from)
{
	struct con_completion c;
	struct con_message *m;
	NTSTATUS st;
	u64 moved;

	if (copy_from_user(&c, u64_to_user_ptr(from), sizeof(c)))
		return STATUS_ACCESS_VIOLATION;
	mutex_lock(&s->lock);
	m = con_find_read(s, c.id);
	if (!m) {
		mutex_unlock(&s->lock);
		return STATUS_CANCELLED;
	}
	st = con_put(m, &c.write, &moved);
	list_del_init(&m->node);
	mutex_unlock(&s->lock);
	con_end(m, (NTSTATUS)c.status, c.info);
	return st;
}

/* The next message; first the answer to the one before, if there is one. A wrong answer is no reason not to go on. */
static NTSTATUS con_read(struct con_server *s, u64 in, u32 in_size, u64 out, u32 out_size,
			 struct gb_condrv_request *r, u64 *info)
{
	struct con_message *m;
	NTSTATUS st;

	if (in_size && in_size < sizeof(struct con_completion))
		return CON_WRONG_SIZE;
	if (out_size < sizeof(struct con_descriptor))
		return STATUS_BUFFER_TOO_SMALL;
	if (in_size)
		(void)con_complete(s, in);
	mutex_lock(&s->lock);
	m = list_first_entry_or_null(&s->unread, struct con_message, node);
	if (s->gone) {
		st = CON_DISCONNECTED;
	} else if (m) {
		st = con_hand_over(m, r->mm, out, out_size, info);
		if (NT_SUCCESS(st))
			list_move_tail(&m->node, &s->read);
	} else if (s->alone) {
		st = CON_DISCONNECTED;
	} else {
		r->user = out;
		r->room = out_size;
		list_add_tail(&r->node, &s->readers);
		st = STATUS_PENDING;
	}
	mutex_unlock(&s->lock);
	return st;
}

/* The server reads more of a message's data, or writes to its answer. */
static NTSTATUS con_move(struct con_server *s, bool write, u64 in, u32 in_size, u64 *info)
{
	NTSTATUS st = STATUS_CANCELLED;
	struct con_operation o;
	struct con_message *m;

	if (in_size < sizeof(o))
		return CON_WRONG_SIZE;
	if (copy_from_user(&o, u64_to_user_ptr(in), sizeof(o)))
		return STATUS_ACCESS_VIOLATION;
	mutex_lock(&s->lock);
	m = con_find_read(s, o.id);
	if (m && write) {
		st = con_put(m, &o.buffer, info);
	} else if (m) {
		const u32 size = o.buffer.offset < m->in_size ? min(o.buffer.size, m->in_size - o.buffer.offset) : 0;

		st = size && copy_to_user(u64_to_user_ptr(o.buffer.data), m->in + o.buffer.offset, size) ?
			     STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
		*info = NT_SUCCESS(st) ? size : 0;
	}
	mutex_unlock(&s->lock);
	return st;
}

static NTSTATUS con_set_event(struct con_server *s, u64 in, u32 in_size)
{
	PVOID event;
	NTSTATUS st;
	u64 h;

	if (in_size != sizeof(h))
		return CON_WRONG_SIZE;
	if (copy_from_user(&h, u64_to_user_ptr(in), sizeof(h)))
		return STATUS_ACCESS_VIOLATION;
	if (gb_ob_is_out_of_reach((HANDLE)(uintptr_t)h))
		return STATUS_INVALID_HANDLE;
	st = gb_ob_reference_by_handle((HANDLE)(uintptr_t)h, gb_ke_event_type, &event, NULL);
	if (!NT_SUCCESS(st))
		return st;
	mutex_lock(&s->lock);
	if (s->pid) {
		st = CON_WRONG_STATE;
	} else {
		s->pid = (u64)(uintptr_t)gb_ps_process_id(gb_ps_current_process());
		swap(s->event, event);
	}
	mutex_unlock(&s->lock);
	if (event)
		gb_ob_dereference(event);
	return st;
}

/* ---- Programs and their consoles ---- */

/* The connection of the calling program, or NULL; @file is its File object, to be released */
static struct gb_condrv_handle *con_of_caller(PVOID *file)
{
	PEPROCESS process = gb_ps_current_process();
	struct gb_condrv_handle *h;
	u64 handle = 0, at = 0;

	if (!process || !current->mm)
		return NULL;
	if (gb_wow64_caller()) {
		const u32 peb = (u32)gb_win_proc_peb32(process);
		u32 low = 0;

		if (!peb || get_user(low, (const u32 __user *)(uintptr_t)(peb + 0x10)) || !low ||
		    get_user(low, (const u32 __user *)(uintptr_t)(low + 0x10)))
			return NULL;
		handle = low;
	} else {
		at = READ_ONCE(*(u64 *)gb_ps_field(process, gb_ps_layout.eprocess_peb));
		if (!at || get_user(at, (const u64 __user *)u64_to_user_ptr(at + 0x20)) || !at ||
		    get_user(handle, (const u64 __user *)u64_to_user_ptr(at + 0x10)))
			return NULL;
	}
	h = gb_file_ref_condrv((HANDLE)(uintptr_t)handle, file);
	if (!h)
		return NULL;
	if (h->kind == CON_CONNECTION && h->connected && h->owner == task_tgid_nr(current))
		return h;
	gb_ob_dereference(*file);
	return NULL;
}

/* What a request of a client's handle is about */
struct con_target {
	struct con_server *server;
	u64 process, object;
	PVOID file; /* holds the connection, and with it the server */
};

static bool con_target(const struct gb_condrv_handle *h, struct con_target *t)
{
	const struct gb_condrv_handle *c = con_of_caller(&t->file);

	if (!c)
		return false;
	if (h->server && h->server != c->server) {
		gb_ob_dereference(t->file);
		return false;
	}
	t->server = c->server;
	t->process = c->process;
	t->object = h->made ? h->id : h->type == CON_INPUT ? c->input : c->output;
	return true;
}

/* ISSUE_USER_IO: a console function. The buffers of its input and then those of its answer */
static NTSTATUS con_user_request(struct con_target *t, u64 in, u32 in_size, struct gb_condrv_request *r)
{
	const bool narrow = gb_wow64_caller();
	const u32 header = narrow ? 12 : 16, each = narrow ? 8 : 16;
	struct { u64 client; u32 in, out; } q = {};
	struct con_piece *pieces = NULL;
	struct con_message *m;
	u64 total_in = 0, total_out = 0;
	u32 counts[3], i, at = 0;
	NTSTATUS st = STATUS_ACCESS_VIOLATION;

	if (copy_from_user(counts, u64_to_user_ptr(in + header - 8), 8))
		return st;
	q.in = counts[0];
	q.out = counts[1];
	if ((u64)q.in + q.out > (in_size - header) / each)
		return CON_WRONG_SIZE;
	if (q.in + q.out) {
		pieces = kcalloc(q.in + q.out, sizeof(*pieces), GFP_KERNEL_ACCOUNT);
		if (!pieces)
			return STATUS_INSUFFICIENT_RESOURCES;
	}
	for (i = 0; i < q.in + q.out; i++) {
		const u64 place = in + header + i * each;
		u32 low = 0;

		if (get_user(pieces[i].size, (const u32 __user *)u64_to_user_ptr(place)) ||
		    (narrow ? get_user(low, (const u32 __user *)u64_to_user_ptr(place + 4)) :
			      get_user(pieces[i].user, (const u64 __user *)u64_to_user_ptr(place + 8))))
			goto out;
		if (narrow)
			pieces[i].user = low;
		if (i < q.in)
			total_in += pieces[i].size;
		else
			total_out += pieces[i].size;
	}
	st = STATUS_INSUFFICIENT_RESOURCES;
	if (total_in > CON_MOST_DATA || total_out > CON_MOST_DATA)
		goto out;
	m = con_new(CON_USER, t->process, t->object, (u32)total_in);
	if (!m)
		goto out;
	for (i = 0; i < q.in; at += pieces[i++].size) {
		if (pieces[i].size && copy_from_user(m->in + at, u64_to_user_ptr(pieces[i].user), pieces[i].size)) {
			con_free(m);
			st = STATUS_ACCESS_VIOLATION;
			goto out;
		}
	}
	memmove(pieces, pieces + q.in, q.out * sizeof(*pieces));
	m->pieces = pieces;
	m->piece_count = q.out;
	m->out_size = (u32)total_out;
	return con_begin(t->server, m, r);
out:
	kfree(pieces);
	return st;
}

/* A request at a connection names the object it is about, or none. */
static NTSTATUS con_connection_request(struct gb_condrv_handle *h, u64 in, u32 in_size, struct gb_condrv_request *r)
{
	const bool narrow = gb_wow64_caller();
	struct con_target t = { .server = h->server, .process = h->process };
	const struct gb_condrv_handle *client;
	PVOID file = NULL;
	u64 object = 0;
	NTSTATUS st;

	if (in_size < (narrow ? 12 : 16))
		return CON_WRONG_SIZE;
	if (h->owner != task_tgid_nr(current))
		return STATUS_ACCESS_DENIED;
	if (copy_from_user(&object, u64_to_user_ptr(in), narrow ? sizeof(u32) : sizeof(object)))
		return STATUS_ACCESS_VIOLATION;
	if (object) {
		struct con_target own;

		client = gb_file_ref_condrv((HANDLE)(uintptr_t)object, &file);
		if (!client)
			return STATUS_INVALID_HANDLE;
		if (client->kind != CON_CLIENT || !con_target(client, &own)) {
			gb_ob_dereference(file);
			return STATUS_INVALID_HANDLE;
		}
		t.object = own.object;
		gb_ob_dereference(own.file);
	}
	st = con_user_request(&t, in, in_size, r);
	if (file)
		gb_ob_dereference(file);
	return st;
}

/* ---- Opening ---- */

/* The value of an extended attribute that came with the open; NULL when it is not there */
static const u8 *con_attribute(const u8 *ea, u32 size, const char *name, u32 *length)
{
	const size_t name_size = strlen(name);
	u32 at = 0;

	while (ea && at + 8 <= size) {
		const u32 next = *(const u32 *)(ea + at);
		const u8 own = ea[at + 5];
		const u16 value = *(const u16 *)(ea + at + 6);

		if (at + 8ULL + own + 1 + value > size)
			return NULL;
		if (own == name_size && !strncasecmp((const char *)ea + at + 8, name, own)) {
			*length = value;
			return ea + at + 8 + own + 1;
		}
		if (!next || next > size - at || (next & 3))
			return NULL;
		at += next;
	}
	return NULL;
}

/* The console of another program, by its number: AttachConsole */
static NTSTATUS con_server_of(u64 pid, struct con_server **out)
{
	static const struct gb_generic_mapping map = { CON_FILE_READ, CON_FILE_WRITE, CON_FILE_EXECUTE, 0x1f01ff };
	const struct gb_condrv_handle *h;
	struct con_server *s = NULL;
	pid_t wanted;
	NTSTATUS st;

	if ((s64)pid == -1) /* ATTACH_PARENT_PROCESS */
		wanted = task_ppid_nr(current);
	else if (!gb_ps_decode_cid((HANDLE)(uintptr_t)pid, &wanted))
		return STATUS_INVALID_HANDLE;
	spin_lock(&con_connections_lock);
	list_for_each_entry(h, &con_connections, node) {
		if (h->owner == wanted && h->connected) {
			s = h->server;
			kref_get(&s->refs);
			break;
		}
	}
	spin_unlock(&con_connections_lock);
	if (!s)
		return STATUS_INVALID_HANDLE;
	st = gb_se_check_state_sd(s->sd, CON_FILE_READ, &map);
	if (!NT_SUCCESS(st)) {
		con_server_put(s);
		return STATUS_ACCESS_DENIED;
	}
	*out = s;
	return STATUS_SUCCESS;
}

static NTSTATUS con_open_connection(struct gb_condrv_handle *h, const struct gb_condrv_handle *parent, const u8 *ea, u32 ea_size)
{
	struct con_connection_info ids = {};
	PETHREAD thread = gb_ps_current_thread();
	const u8 *hello, *pid;
	struct con_message *m;
	u32 length = 0;
	NTSTATUS st;
	u64 info = 0;

	pid = con_attribute(ea, ea_size, "attach", &length);
	if (pid) {
		u64 number;

		if (length != sizeof(number))
			return STATUS_INVALID_PARAMETER;
		memcpy(&number, pid, sizeof(number));
		st = con_server_of(number, &h->server);
		if (!NT_SUCCESS(st))
			return st;
	} else if (!parent) {
		return CON_NO_BROKER;
	} else if (parent->kind != CON_REFERENCE) {
		return STATUS_INVALID_HANDLE;
	} else {
		h->server = parent->server;
		kref_get(&h->server->refs);
	}
	con_count(h);
	length = 0;
	hello = con_attribute(ea, ea_size, "server", &length);
	/* The one message that has the numbers of Windows for the program and its thread */
	m = con_new(CON_CONNECT, (u64)(uintptr_t)gb_ps_process_id(gb_ps_current_process()),
		    thread ? (u64)(uintptr_t)gb_ps_thread_id(thread) : 0, hello ? length : 0);
	if (!m)
		return STATUS_INSUFFICIENT_RESOURCES;
	if (hello && length)
		memcpy(m->in, hello, length);
	m->out_size = sizeof(ids);
	m->answer = (u8 *)&ids;
	st = con_ask(h->server, m, &info);
	if (!NT_SUCCESS(st))
		return st;
	h->owner = task_tgid_nr(current);
	h->process = ids.process;
	h->input = ids.input;
	h->output = ids.output;
	h->connected = true;
	spin_lock(&con_connections_lock);
	list_add_tail(&h->node, &con_connections);
	spin_unlock(&con_connections_lock);
	return STATUS_SUCCESS;
}

/* \Input and \Output */
static NTSTATUS con_open_standard(struct gb_condrv_handle *h, const struct gb_condrv_handle *parent, u32 access)
{
	const struct gb_condrv_handle *c = parent;
	PVOID file = NULL;

	if (access & CON_FOREIGN_RIGHTS)
		return STATUS_ACCESS_DENIED;
	if (!c || (c->kind != CON_SERVER && (c->kind != CON_CONNECTION || !c->connected)))
		c = con_of_caller(&file);
	if (!c)
		return STATUS_INVALID_HANDLE;
	h->event = con_event(c->server);
	if (file)
		gb_ob_dereference(file);
	return h->event ? STATUS_SUCCESS : CON_WRONG_STATE;
}

/* An object that the server makes */
static NTSTATUS con_open_made(struct gb_condrv_handle *h, const struct gb_condrv_handle *parent, u32 access, u32 share,
			      const u8 *ea, u32 ea_size)
{
	const struct gb_condrv_handle *c = parent;
	struct { u32 type, share, access; } wish = { .type = h->type, .share = 3 };
	struct con_message *m;
	PVOID file = NULL;
	const u8 *more;
	u32 length = 0;
	u64 id = 0;
	NTSTATUS st;

	if (!c || c->kind != CON_CONNECTION || !c->connected || c->owner != task_tgid_nr(current))
		c = con_of_caller(&file);
	if (!c)
		return STATUS_INVALID_HANDLE;
	st = CON_WRONG_STATE;
	h->event = con_event(c->server);
	if (!h->event)
		goto out;
	st = STATUS_ACCESS_DENIED;
	if (access & CON_FOREIGN_RIGHTS)
		goto out;
	if (h->type == CON_NEW_OUTPUT)
		wish.share = share;
	wish.access = ((access & CON_FILE_READ) == CON_FILE_READ ? 0x80000000U : 0) |
		      ((access & CON_FILE_WRITE) == CON_FILE_WRITE ? 0x40000000U : 0) |
		      ((access & CON_FILE_EXECUTE) == CON_FILE_EXECUTE ? 0x20000000U : 0);
	more = con_attribute(ea, ea_size, "", &length);
	if (!more)
		length = 0;
	st = STATUS_INSUFFICIENT_RESOURCES;
	m = con_new(CON_CREATE_OBJECT, c->process, h->type, sizeof(wish) + length);
	if (!m)
		goto out;
	memcpy(m->in, &wish, sizeof(wish));
	if (length)
		memcpy(m->in + sizeof(wish), more, length);
	h->server = c->server;
	kref_get(&h->server->refs);
	st = con_ask(h->server, m, &id);
	if (NT_SUCCESS(st)) {
		h->id = id;
		h->made = true;
	}
out:
	if (file)
		gb_ob_dereference(file);
	return st;
}

static const struct {
	const char *name;
	enum con_kind kind;
	enum con_type type;
} con_files[] = {
	{ "\\Server", CON_SERVER, CON_NO_TYPE },
	{ "\\Reference", CON_REFERENCE, CON_NO_TYPE },
	{ "\\Connect", CON_CONNECTION, CON_NO_TYPE },
	{ "\\Input", CON_CLIENT, CON_INPUT },
	{ "\\Output", CON_CLIENT, CON_OUTPUT },
	{ "\\CurrentIn", CON_CLIENT, CON_INPUT },
	{ "\\CurrentOut", CON_CLIENT, CON_OUTPUT },
	{ "\\ScreenBuffer", CON_CLIENT, CON_NEW_OUTPUT },
	{ "\\Console", CON_CLIENT, CON_GENERIC },
};
#define CON_FIRST_MADE 5U /* in con_files: \CurrentIn and those after it */

static const char con_device[] = "\\Device\\ConDrv";

bool gb_condrv_is_path(const char *path)
{
	const size_t n = sizeof(con_device) - 1;

	return !strncasecmp(path, con_device, n) && (!path[n] || path[n] == '\\');
}

/* In Windows these are links in \\GLOBAL??. */
const char *gb_condrv_real_path(const char *path)
{
	static const char *const folders[] = { "\\??\\", "\\GLOBAL??\\", "\\DosDevices\\" };
	static const struct { const char *name, *path; } links[] = {
		{ "CON", "\\Device\\ConDrv\\Console" },
		{ "CONIN$", "\\Device\\ConDrv\\CurrentIn" },
		{ "CONOUT$", "\\Device\\ConDrv\\CurrentOut" },
	};
	size_t i, k;

	for (i = 0; i < ARRAY_SIZE(folders); i++) {
		const size_t n = strlen(folders[i]);

		if (strncasecmp(path, folders[i], n))
			continue;
		for (k = 0; k < ARRAY_SIZE(links); k++)
			if (!strcasecmp(path + n, links[k].name))
				return links[k].path;
	}
	return path;
}

static u32 con_rights(u32 wanted)
{
	return (wanted & 0x0fffffffU) | (wanted & 0x80000000U ? CON_FILE_READ : 0) |
	       (wanted & 0x40000000U ? CON_FILE_WRITE : 0) | (wanted & 0x20000000U ? CON_FILE_EXECUTE : 0) |
	       (wanted & 0x10000000U ? 0x1f01ffU : 0);
}

NTSTATUS gb_condrv_open(struct gb_condrv_handle **out, struct gb_condrv_handle *parent, const char *path, u32 *access,
			u32 share, u64 ea, u32 ea_size)
{
	const struct gb_condrv_handle *at = parent;
	struct gb_condrv_handle *h;
	u8 *attributes = NULL;
	NTSTATUS st;
	size_t i;

	*out = NULL;
	if (!parent)
		path += sizeof(con_device) - 1;
	for (i = 0; i < ARRAY_SIZE(con_files) && strcasecmp(path, con_files[i].name); i++)
		;
	if (i == ARRAY_SIZE(con_files))
		return CON_NOT_FOUND;
	if (ea && ea_size) {
		if (ea_size > SZ_64K)
			return STATUS_INVALID_PARAMETER;
		attributes = memdup_user(u64_to_user_ptr(ea), ea_size);
		if (IS_ERR(attributes))
			return PTR_ERR(attributes) == -ENOMEM ? STATUS_INSUFFICIENT_RESOURCES : STATUS_ACCESS_VIOLATION;
	}
	h = kzalloc(sizeof(*h), GFP_KERNEL_ACCOUNT);
	if (!h) {
		kfree(attributes);
		return STATUS_INSUFFICIENT_RESOURCES;
	}
	INIT_LIST_HEAD(&h->node);
	h->kind = con_files[i].kind;
	h->type = con_files[i].type;
	*access = con_rights(*access);
	switch (h->kind) {
	case CON_SERVER:
		st = con_server_new(&h->server);
		break;
	case CON_REFERENCE:
		st = !at ? STATUS_INVALID_HANDLE :
		     at->kind == CON_SERVER || at->kind == CON_CONNECTION ? STATUS_SUCCESS : CON_WRONG_TYPE;
		if (NT_SUCCESS(st)) {
			h->server = at->server;
			kref_get(&h->server->refs);
			con_count(h);
		}
		break;
	case CON_CONNECTION:
		st = con_open_connection(h, at, attributes, ea_size);
		break;
	default:
		st = i < CON_FIRST_MADE ? con_open_standard(h, at, *access) :
					  con_open_made(h, at, *access, share, attributes, ea_size);
	}
	kfree(attributes);
	if (!NT_SUCCESS(st)) {
		gb_condrv_free(h);
		return st;
	}
	*out = h;
	return STATUS_SUCCESS;
}

/* ---- Closing ---- */

/* Tells the server something without waiting for its answer. */
static void con_tell(struct con_server *s, enum con_function function, u64 process, u64 object)
{
	struct con_message *m = con_new(function, process, object, 0);

	if (m && !con_send(s, m))
		con_free(m);
}

void gb_condrv_close(struct gb_condrv_handle *h)
{
	if (h->kind == CON_SERVER) {
		if (h->server)
			con_server_ends(h->server);
	} else if (h->kind == CON_CONNECTION && h->connected) {
		spin_lock(&con_connections_lock);
		h->connected = false;
		list_del_init(&h->node);
		spin_unlock(&con_connections_lock);
		con_tell(h->server, CON_DISCONNECT, h->process, 0);
	} else if (h->made) {
		h->made = false;
		con_tell(h->server, CON_CLOSE_OBJECT, 0, h->id);
	}
	if (h->server)
		con_uncount(h);
}

void gb_condrv_free(struct gb_condrv_handle *h)
{
	if (!h)
		return;
	gb_condrv_close(h);
	if (h->event)
		gb_ob_dereference(h->event);
	if (h->kind == CON_SERVER && h->server) {
		mutex_lock(&con_servers_lock);
		list_del_init(&h->server->all);
		mutex_unlock(&con_servers_lock);
	}
	con_server_put(h->server);
	kfree(h);
}

PVOID gb_condrv_event(const struct gb_condrv_handle *h)
{
	return h->event;
}

/* ---- Requests ---- */

static NTSTATUS con_server_request(struct con_server *s, u32 code, u64 in, u32 in_size, u64 out, u32 out_size,
				   struct gb_condrv_request *r, u64 *info)
{
	if (gb_wow64_caller()) /* conhost.exe is always a 64-bit program */
		return CON_NOT_SUPPORTED;
	switch (code) {
	case CON_READ_IO:
		return con_read(s, in, in_size, out, out_size, r, info);
	case CON_COMPLETE_IO:
		return in_size < sizeof(struct con_completion) ? CON_WRONG_SIZE : con_complete(s, in);
	case CON_READ_INPUT:
	case CON_WRITE_OUTPUT:
		return con_move(s, code == CON_WRITE_OUTPUT, in, in_size, info);
	case CON_SET_SERVER_INFO:
		return con_set_event(s, in, in_size);
	case CON_DISCONNECT_PIPE:
		con_server_ends(s);
		return STATUS_SUCCESS;
	case CON_ALLOW_VIA_UIACCESS: /* who may send input to the window; win32k asks nobody about it here */
	case CON_LAUNCH_SERVER: /* the caller starts conhost.exe itself: gbexec, launch_console_server */
		return STATUS_SUCCESS;
	}
	return CON_NO_REQUEST;
}

bool gb_condrv_is_immediate(const struct gb_condrv_handle *h, u32 code)
{
	return h->kind == CON_SERVER ? code != CON_READ_IO : code == CON_GET_SERVER_PID;
}

NTSTATUS gb_condrv_control(struct gb_condrv_handle *h, u32 code, u64 in, u32 in_size, u64 out, u32 out_size,
			   struct gb_condrv_request *r, u64 *info)
{
	const bool narrow = gb_wow64_caller();
	const u32 pointer = narrow ? sizeof(u32) : sizeof(u64);
	struct con_target t;
	NTSTATUS st;

	*info = 0;
	r->owner = h;
	INIT_LIST_HEAD(&r->node);
	/* The server starts for a 32-bit program as well. */
	if (h->kind == CON_SERVER)
		return code == CON_LAUNCH_SERVER ? STATUS_SUCCESS :
						   con_server_request(h->server, code, in, in_size, out, out_size, r, info);
	if (h->kind == CON_CONNECTION && code == CON_GET_SERVER_PID) {
		if (out_size != pointer)
			return CON_WRONG_SIZE;
		return copy_to_user(u64_to_user_ptr(out), &h->server->pid, pointer) ? STATUS_ACCESS_VIOLATION :
										     STATUS_SUCCESS;
	}
	if (code != CON_ISSUE_USER_IO || (h->kind != CON_CONNECTION && h->kind != CON_CLIENT))
		return CON_NO_REQUEST;
	if (h->kind == CON_CONNECTION)
		return con_connection_request(h, in, in_size, r);
	if (in_size < (narrow ? 12 : 16))
		return CON_WRONG_SIZE;
	if (!con_target(h, &t))
		return STATUS_INVALID_HANDLE;
	st = con_user_request(&t, in, in_size, r);
	gb_ob_dereference(t.file);
	return st;
}

/* ReadFile, WriteFile and FlushFileBuffers */
static NTSTATUS con_raw(struct gb_condrv_handle *h, enum con_function function, u64 user, u32 size,
			struct gb_condrv_request *r)
{
	struct con_message *m;
	struct con_target t;
	NTSTATUS st = STATUS_INSUFFICIENT_RESOURCES;

	r->owner = h;
	INIT_LIST_HEAD(&r->node);
	if (h->kind != CON_CLIENT)
		return CON_NOT_SUPPORTED;
	if (!con_target(h, &t))
		return STATUS_INVALID_HANDLE;
	if (size > CON_MOST_DATA)
		goto out;
	m = con_new(function, t.process, t.object, function == CON_RAW_WRITE ? size : 0);
	if (!m)
		goto out;
	if (function == CON_RAW_WRITE && size && copy_from_user(m->in, u64_to_user_ptr(user), size)) {
		con_free(m);
		st = STATUS_ACCESS_VIOLATION;
		goto out;
	}
	if (function == CON_RAW_READ && size) {
		m->pieces = kzalloc(sizeof(*m->pieces), GFP_KERNEL_ACCOUNT);
		if (!m->pieces) {
			con_free(m);
			goto out;
		}
		m->pieces[0] = (struct con_piece){ .user = user, .size = size };
		m->piece_count = 1;
		m->out_size = size;
	}
	st = con_begin(t.server, m, r);
out:
	gb_ob_dereference(t.file);
	return st;
}

NTSTATUS gb_condrv_transfer(struct gb_condrv_handle *h, bool write, u64 user, u32 size, struct gb_condrv_request *r)
{
	return con_raw(h, write ? CON_RAW_WRITE : CON_RAW_READ, user, size, r);
}

NTSTATUS gb_condrv_flush(struct gb_condrv_handle *h, struct gb_condrv_request *r)
{
	return con_raw(h, CON_RAW_FLUSH, 0, 0, r);
}

/* Ends the waiting requests of a handle that match. The server's answer to one of them comes too late. */
unsigned int gb_condrv_cancel(struct gb_condrv_handle *h, bool (*match)(struct gb_condrv_request *r, void *arg), void *arg)
{
	struct gb_condrv_request *r, *next_reader;
	struct con_message *m, *next;
	struct con_server *s;
	unsigned int count = 0;
	LIST_HEAD(messages);
	LIST_HEAD(readers);
	int i;

	mutex_lock(&con_servers_lock);
	list_for_each_entry(s, &con_servers, all) {
		mutex_lock(&s->lock);
		list_for_each_entry_safe(r, next_reader, &s->readers, node)
			if (r->owner == h && match(r, arg))
				list_move_tail(&r->node, &readers);
		for (i = 0; i < 2; i++)
			list_for_each_entry_safe(m, next, i ? &s->read : &s->unread, node)
				if (m->done == con_request_done &&
				    ((struct gb_condrv_request *)m->waiter)->owner == h && match(m->waiter, arg))
					list_move_tail(&m->node, &messages);
		mutex_unlock(&s->lock);
	}
	mutex_unlock(&con_servers_lock);
	list_for_each_entry_safe(r, next_reader, &readers, node) {
		list_del_init(&r->node);
		r->done(r, STATUS_CANCELLED, 0);
		count++;
	}
	list_for_each_entry_safe(m, next, &messages, node) {
		list_del_init(&m->node);
		con_end(m, STATUS_CANCELLED, 0);
		count++;
	}
	return count;
}

/* ---- NtQueryInformationFile: what the I/O manager answers itself. The driver answers nothing. ---- */

NTSTATUS gb_condrv_query_info(u32 granted, u32 mode, bool synchronous, u32 info_class, u8 *buf, u32 size, u32 *written)
{
	const u32 normal = 2;
	const u64 zero = 0;
	const void *answer = &zero;
	u32 length = 4;

	switch (info_class) {
	case 8: answer = &granted; break;
	case 16: answer = &mode; break;
	case 17: break;                   /* alignment */
	case 43: answer = &normal; break; /* priority */
	case 51: length = 1; break;       /* remote */
	case 14:                          /* position: only a synchronous file has one */
		if (!synchronous)
			return CON_NO_REQUEST;
		length = 8;
		break;
	default: return CON_NO_REQUEST;
	}
	*written = 0;
	if (size < length)
		return STATUS_INFO_LENGTH_MISMATCH;
	memcpy(buf, answer, length);
	*written = length;
	return STATUS_SUCCESS;
}

/* The module goes: end what waits, and let go of the events while there is an object manager. */
void gb_condrv_stop(void)
{
	struct con_server *s;

	mutex_lock(&con_servers_lock);
	list_for_each_entry(s, &con_servers, all) {
		PVOID event = NULL;

		con_server_ends(s);
		mutex_lock(&s->lock);
		swap(s->event, event);
		mutex_unlock(&s->lock);
		if (event)
			gb_ob_dereference(event);
	}
	mutex_unlock(&con_servers_lock);
}
