// SPDX-License-Identifier: GPL-2.0-only
/*
 * Named pipes. What every call answers was measured on Windows 11 x64 (samples/pipe_services).
 *
 * A pipe has a name and any number of instances. An instance has a server's end, at most one client's
 * end and two queues, one for each direction. A queue holds either data nobody has read or readers
 * that wait for data. Data beyond the queue's quota belongs to a writer that waits: it counts and can
 * be read like all other data, but its request ends only when what is left of it fits the quota.
 *
 * Locks: gb_pipe_lock (names, instances) before an instance's lock (state, queues). Requests end after
 * the locks are dropped, because the end of a request can drop the last reference to an end.
 */
#include <linux/ctype.h>
#include <linux/hrtimer.h>
#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/mm.h>
#include <linux/moduleparam.h>
#include <linux/mutex.h>
#include <linux/refcount.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/wait.h>

#include "nt_cm.h"
#include "nt_exports.h"
#include "nt_ke.h"
#include "nt_ob.h"
#include "nt_pipe.h"
#include "nt_ps.h"
#include "nt_se.h"

#define GB_PIPE_STATUS(code) ((NTSTATUS)(code##L))
#define PIPE_NOT_AVAILABLE_INSTANCE GB_PIPE_STATUS(0xC00000AB) /* STATUS_INSTANCE_NOT_AVAILABLE */
#define PIPE_NOT_AVAILABLE  GB_PIPE_STATUS(0xC00000AC)
#define PIPE_INVALID_STATE  GB_PIPE_STATUS(0xC00000AD)
#define PIPE_BUSY           GB_PIPE_STATUS(0xC00000AE)
#define PIPE_ILLEGAL        GB_PIPE_STATUS(0xC00000AF)
#define PIPE_DISCONNECTED_  GB_PIPE_STATUS(0xC00000B0)
#define PIPE_CLOSING_       GB_PIPE_STATUS(0xC00000B1)
#define PIPE_CONNECTED_     GB_PIPE_STATUS(0xC00000B2)
#define PIPE_LISTENING_     GB_PIPE_STATUS(0xC00000B3)
#define PIPE_TIMEOUT        GB_PIPE_STATUS(0xC00000B5)
#define PIPE_EMPTY          GB_PIPE_STATUS(0xC00000D9)
#define PIPE_CANCELLED      GB_PIPE_STATUS(0xC0000120)
#define PIPE_BROKEN         GB_PIPE_STATUS(0xC000014B)
#define PIPE_NOT_FOUND      GB_PIPE_STATUS(0xC0000225)
#define PIPE_CANNOT_ACT     GB_PIPE_STATUS(0xC000010D) /* STATUS_CANNOT_IMPERSONATE */
#define PIPE_OVERFLOW       GB_PIPE_STATUS(0x80000005)

/* NtCreateNamedPipeFile */
#define PIPE_SHARE_READ     1U
#define PIPE_SHARE_WRITE    2U
#define PIPE_OPEN           1U
#define PIPE_CREATE         2U
#define PIPE_OPEN_IF        3U

#define PIPE_READ_DATA      0x0001U
#define PIPE_WRITE_DATA     0x0002U
#define PIPE_NEW_INSTANCE   0x0004U
#define PIPE_MAXIMUM_ALLOWED 0x02000000U
#define PIPE_READ_ATTRS     0x0080U

#define PIPE_INFO_BASIC     4U
#define PIPE_INFO_STANDARD  5U
#define PIPE_INFO_POSITION  14U
#define PIPE_INFO_MODES     23U
#define PIPE_INFO_LOCAL     24U
#define PIPE_ATTR_NORMAL    0x80U

#define PIPE_NO_SQOS_LEVEL  2U /* SecurityImpersonation */

enum pipe_state { /* as FilePipeLocalInformation tells it */
	PIPE_DISCONNECTED = 1,
	PIPE_LISTENING,
	PIPE_CONNECTED,
	PIPE_CLOSING, /* one end has gone */
};

enum { FROM_CLIENT, FROM_SERVER };

struct gb_pipe {
	struct list_head node;      /* gb_pipes, while it has instances */
	struct list_head instances;
	refcount_t refs;            /* its instances */
	char *name;                 /* lower case; NULL for none */
	char *shown;                /* as the creator wrote it */
	u32 type, share, max, count;
	s64 timeout;
	struct gb_se_captured_sd *sd; /* for checks */
	u8 *security;                 /* the whole descriptor, for those who ask */
	u32 security_length;
};

/* What has been written and not read */
struct gb_pipe_data {
	struct list_head node;
	struct gb_pipe_request *writer; /* it waits until the rest fits, NULL otherwise */
	u8 *bytes;
	u32 size, at;
};

struct pipe_queue {
	struct list_head data, readers;
	u32 quota;
	u32 unread; /* with what waiting writers have */
	wait_queue_head_t emptied; /* NtFlushBuffersFile waits: the last data is gone, or the connection */
};

struct pipe_instance {
	struct list_head node;
	struct gb_pipe *pipe;
	refcount_t refs; /* the ends */
	struct mutex lock;
	enum pipe_state state;
	struct gb_pipe_end *client; /* the one that is connected */
	struct pipe_queue queue[2];
	struct list_head listeners;
	u32 server_process, server_session, client_process, client_session;
	PVOID client_token; /* referenced */
	u32 client_level;
	bool heard;          /* the server has read something of this client */
	bool no_impersonation;
};

struct gb_pipe_end {
	struct pipe_instance *inst;
	bool is_server, closed;
	u32 access;
	u32 read_mode, completion;
};

static DEFINE_MUTEX(gb_pipe_lock);
static LIST_HEAD(gb_pipes);
static DECLARE_WAIT_QUEUE_HEAD(gb_pipe_free_instance);

static const struct gb_generic_mapping pipe_mapping = {
	.generic_read = 0x120089U, .generic_write = 0x120116U, .generic_execute = 0x1200A0U, .generic_all = 0x1F01FFU,
};

/* ---- The end of requests ---- */

static void pipe_ends(struct gb_pipe_request *r, NTSTATUS st, u32 moved, struct list_head *over)
{
	r->status = st;
	r->moved = moved;
	list_add_tail(&r->node, over);
}

/* Without any lock */
static void pipe_tell(struct list_head *over)
{
	struct gb_pipe_request *r, *next;

	list_for_each_entry_safe(r, next, over, node) {
		list_del_init(&r->node);
		r->done(r, r->status, r->moved);
	}
}

/* ---- Queues ---- */

static struct pipe_queue *pipe_in(const struct gb_pipe_end *end)
{
	return &end->inst->queue[end->is_server ? FROM_CLIENT : FROM_SERVER];
}

static struct pipe_queue *pipe_out(const struct gb_pipe_end *end)
{
	return &end->inst->queue[end->is_server ? FROM_SERVER : FROM_CLIENT];
}

static u32 pipe_room(const struct pipe_queue *q)
{
	return q->quota > q->unread ? q->quota - q->unread : 0;
}

static void pipe_drop_data(struct pipe_queue *q, struct gb_pipe_data *d)
{
	q->unread -= d->size - d->at;
	list_del(&d->node);
	if (list_empty(&q->data) && wq_has_sleeper(&q->emptied))
		wake_up_all(&q->emptied);
	if (d->writer)
		d->writer->data = NULL;
	kvfree(d->bytes);
	kfree(d);
}

/* There is more room: waiting writers go on, one after the other. */
static void pipe_let_writers_go(struct pipe_queue *q, struct list_head *over)
{
	struct gb_pipe_data *d;
	u32 held = 0;

	list_for_each_entry(d, &q->data, node) {
		const u32 left = d->size - d->at;

		if (d->writer) {
			if (held > q->quota || left > q->quota - held)
				break;
			d->writer->data = NULL;
			pipe_ends(d->writer, STATUS_SUCCESS, d->size, over);
			d->writer = NULL;
		}
		held += left;
	}
}

/* Both queues of an end that goes, or of a connection that ends */
static void pipe_end_readers(struct pipe_queue *q, NTSTATUS st, struct list_head *over)
{
	struct gb_pipe_request *r, *next;

	list_for_each_entry_safe(r, next, &q->readers, node) {
		list_del(&r->node);
		pipe_ends(r, st, 0, over);
	}
}

static void pipe_drop_all_data(struct pipe_queue *q, NTSTATUS st, struct list_head *over)
{
	struct gb_pipe_data *d, *next;

	list_for_each_entry_safe(d, next, &q->data, node) {
		struct gb_pipe_request *writer = d->writer;

		pipe_drop_data(q, d);
		if (writer)
			pipe_ends(writer, st, 0, over);
	}
}

/* False: nobody is there any more to read it, or the buffer is not. */
static bool pipe_to_reader(const struct gb_pipe_request *r, u32 at, const u8 *bytes, u32 length)
{
	if (r->waiter && (READ_ONCE(r->waiter->flags) & PF_EXITING))
		return false;
	return !length || gb_ps_write_memory(r->mm, r->user + at, bytes, length);
}

/*
 * Takes data out for a request. By message: from one message, and what does not fit stays. By bytes: over
 * the edges of messages. STATUS_PENDING: there is nothing.
 */
static NTSTATUS pipe_take(struct pipe_queue *q, struct gb_pipe_request *r, bool by_message, u32 *moved,
			  struct list_head *over)
{
	struct gb_pipe_data *d, *next;
	NTSTATUS st = STATUS_PENDING;
	u32 got = 0;

	*moved = 0;
	list_for_each_entry_safe(d, next, &q->data, node) {
		const u32 left = d->size - d->at, part = min(left, r->length - got);

		if (!pipe_to_reader(r, got, d->bytes + d->at, part)) {
			st = STATUS_ACCESS_VIOLATION;
			break;
		}
		got += part;
		d->at += part;
		q->unread -= part;
		if (part < left) {
			st = by_message ? PIPE_OVERFLOW : STATUS_SUCCESS;
			break;
		}
		if (d->writer) {
			d->writer->data = NULL;
			pipe_ends(d->writer, STATUS_SUCCESS, d->size, over);
			d->writer = NULL;
		}
		pipe_drop_data(q, d);
		st = STATUS_SUCCESS;
		if (by_message || got == r->length)
			break;
	}
	pipe_let_writers_go(q, over);
	*moved = got;
	return st;
}

/* ---- Names and instances ---- */

static void pipe_put(struct gb_pipe *p)
{
	if (!refcount_dec_and_test(&p->refs))
		return;
	gb_se_release_state_sd(p->sd);
	kfree(p->security);
	kfree(p->name);
	kfree(p->shown);
	kfree(p);
}

static void pipe_instance_put(struct pipe_instance *i)
{
	LIST_HEAD(over);

	if (!refcount_dec_and_test(&i->refs))
		return;
	pipe_drop_all_data(&i->queue[0], PIPE_BROKEN, &over);
	pipe_drop_all_data(&i->queue[1], PIPE_BROKEN, &over);
	if (i->client_token)
		gb_se_dereference_token(i->client_token);
	pipe_put(i->pipe);
	kfree(i);
}

/* gb_pipe_lock is held. */
static struct gb_pipe *pipe_find(const char *name)
{
	struct gb_pipe *p;

	list_for_each_entry(p, &gb_pipes, node)
		if (p->name && !strcmp(p->name, name))
			return p;
	return NULL;
}

const char *gb_pipe_strip(const char *path)
{
	static const char * const prefixes[] = {
		"\\Device\\NamedPipe", "\\??\\PIPE", "\\GLOBAL??\\PIPE", "\\DosDevices\\PIPE", "\\\\.\\PIPE", "\\\\?\\PIPE",
	};
	size_t i, n;

	for (i = 0; path && i < ARRAY_SIZE(prefixes); i++) {
		n = strlen(prefixes[i]);
		if (!strncasecmp(path, prefixes[i], n) && (path[n] == '\\' || !path[n]))
			return path + n;
	}
	return NULL;
}

/* ---- Aliases: HKLM\System\CurrentControlSet\Services\Npfs\Aliases ---- */

#define PIPE_ALIAS_VALUES   128U
#define PIPE_ALIAS_BYTES    2048U
#define PIPE_ALIAS_FULL     1U /* KeyValueFullInformation */
#define PIPE_REG_SZ         1U
#define PIPE_REG_MULTI_SZ   7U
#define PIPE_KEY_ATTRIBUTES 0x240U /* a kernel handle, upper and lower case are the same */

struct pipe_alias {
	struct list_head node;
	char *from, *to;
};

struct pipe_value_info { /* KEY_VALUE_FULL_INFORMATION without the name */
	u32 title, type, data_offset, data_length, name_length;
};

static DEFINE_MUTEX(pipe_alias_lock);
static LIST_HEAD(pipe_aliases);
static bool pipe_aliases_read;

static char *pipe_narrow(const WCHAR *text, size_t chars)
{
	char *out = kmalloc(chars + 1, GFP_KERNEL);
	size_t i;

	if (!out)
		return NULL;
	for (i = 0; i < chars && text[i]; i++)
		out[i] = text[i] < 0x80 ? tolower((char)text[i]) : '?';
	out[i] = 0;
	return out;
}

/* A value's name is the pipe, its strings are the other names of it. */
static void pipe_read_alias(const u8 *value)
{
	const struct pipe_value_info *info = (const void *)value;
	const WCHAR *data = (const WCHAR *)(value + info->data_offset);
	size_t chars = info->data_length / sizeof(WCHAR), at = 0;

	if ((info->type != PIPE_REG_SZ && info->type != PIPE_REG_MULTI_SZ) || info->data_offset > PIPE_ALIAS_BYTES ||
	    info->data_length > PIPE_ALIAS_BYTES - info->data_offset ||
	    info->name_length > PIPE_ALIAS_BYTES - sizeof(*info))
		return;
	while (at < chars && data[at]) {
		struct pipe_alias *a = kzalloc(sizeof(*a), GFP_KERNEL);

		if (!a)
			return;
		a->from = pipe_narrow(data + at, chars - at);
		a->to = pipe_narrow((const WCHAR *)(value + sizeof(*info)), info->name_length / sizeof(WCHAR));
		if (!a->from || !a->to) {
			kfree(a->from);
			kfree(a->to);
			kfree(a);
			return;
		}
		at += strlen(a->from) + 1;
		list_add_tail(&a->node, &pipe_aliases);
	}
}

static void pipe_read_aliases(void)
{
	static const char path[] = "\\Registry\\Machine\\System\\CurrentControlSet\\Services\\Npfs\\Aliases";
	WCHAR wide[ARRAY_SIZE(path)];
	u8 *value;
	HANDLE key;
	u32 i, needed;

	for (i = 0; i < ARRAY_SIZE(path); i++)
		wide[i] = path[i];
	if (!NT_SUCCESS(gb_cm_open_key(NULL, wide, ARRAY_SIZE(path) - 1, PIPE_KEY_ATTRIBUTES, &key)))
		return; /* before the registry is there */
	value = kzalloc(PIPE_ALIAS_BYTES, GFP_KERNEL);
	for (i = 0; value && i < PIPE_ALIAS_VALUES; i++) {
		if (!NT_SUCCESS(gb_cm_enumerate_value(key, i, PIPE_ALIAS_FULL, value, PIPE_ALIAS_BYTES, &needed)))
			break;
		pipe_read_alias(value);
	}
	pipe_aliases_read = value != NULL;
	kfree(value);
	gb_ob_close_handle(key);
}

static void pipe_drop_aliases(void)
{
	struct pipe_alias *a, *next;

	list_for_each_entry_safe(a, next, &pipe_aliases, node) {
		list_del(&a->node);
		kfree(a->from);
		kfree(a->to);
		kfree(a);
	}
}

#define PIPE_LOCAL_PREFIX "LOCAL\\"

void gb_pipe_real_name(char *name, size_t room)
{
	const size_t local = strlen(PIPE_LOCAL_PREFIX);
	const struct pipe_alias *a;

	if (!strncasecmp(name, PIPE_LOCAL_PREFIX, local)) {
		PEPROCESS process = gb_ps_current_process();
		char *own = kmalloc(room, GFP_KERNEL), sid[GB_SE_SID_TEXT];

		if (own && gb_se_app_container_name(gb_ps_current_process(), sid, sizeof(sid))) {
			snprintf(own, room, "Sessions\\%u\\AppContainerNamedObjects\\%s\\%s",
				 gb_ps_process_session_id(process), sid, name + local);
			strscpy(name, own, room);
		}
		kfree(own);
		return;
	}
	mutex_lock(&pipe_alias_lock);
	if (!pipe_aliases_read)
		pipe_read_aliases();
	list_for_each_entry(a, &pipe_aliases, node) {
		if (!strcasecmp(a->from, name)) {
			strscpy(name, a->to, room);
			break;
		}
	}
	mutex_unlock(&pipe_alias_lock);
}

static char *pipe_lower(const char *name)
{
	char *low = kstrdup(name, GFP_KERNEL), *c;

	for (c = low; c && *c; c++)
		*c = tolower((unsigned char)*c);
	return low;
}

static NTSTATUS pipe_new(const char *name, char *low, const struct gb_pipe_shape *shape, u32 share, u64 sd,
			 struct gb_pipe **out)
{
	struct gb_pipe *p = kzalloc(sizeof(*p), GFP_KERNEL);
	NTSTATUS st = STATUS_SUCCESS;

	if (!p)
		return STATUS_INSUFFICIENT_RESOURCES;
	st = gb_se_make_creator_sd(sd, &pipe_mapping, false, &p->security, &p->security_length);
	if (NT_SUCCESS(st))
		st = gb_se_capture_state_sd_blob(p->security, p->security_length, &p->sd);
	if (!NT_SUCCESS(st)) {
		kfree(p->security);
		kfree(p);
		return st;
	}
	INIT_LIST_HEAD(&p->node);
	INIT_LIST_HEAD(&p->instances);
	refcount_set(&p->refs, 1);
	p->name = low;
	p->shown = name ? kstrdup(name, GFP_KERNEL) : NULL;
	p->type = shape->type;
	p->share = share;
	p->max = shape->max;
	p->timeout = shape->timeout;
	*out = p;
	return STATUS_SUCCESS;
}

/* An end that neither reads nor writes only keeps the name (rpcrt4 does that): no client gets it. */
static struct pipe_instance *pipe_new_instance(struct gb_pipe *p, const struct gb_pipe_shape *shape, u32 access)
{
	struct pipe_instance *i = kzalloc(sizeof(*i), GFP_KERNEL);
	PEPROCESS process = gb_ps_current_process();
	int n;

	if (!i)
		return NULL;
	refcount_set(&i->refs, 1);
	mutex_init(&i->lock);
	INIT_LIST_HEAD(&i->listeners);
	for (n = 0; n < 2; n++) {
		INIT_LIST_HEAD(&i->queue[n].data);
		INIT_LIST_HEAD(&i->queue[n].readers);
		init_waitqueue_head(&i->queue[n].emptied);
	}
	i->queue[FROM_CLIENT].quota = shape->in_quota;
	i->queue[FROM_SERVER].quota = shape->out_quota;
	i->state = access & (PIPE_READ_DATA | PIPE_WRITE_DATA) ? PIPE_LISTENING : PIPE_DISCONNECTED;
	i->pipe = p;
	if (process) {
		i->server_process = (u32)(uintptr_t)gb_ps_process_id(process);
		i->server_session = gb_ps_process_session_id(process);
	}
	return i;
}

NTSTATUS gb_pipe_create(const char *name, const struct gb_pipe_shape *shape, u32 access, u32 share, u32 disposition,
			u64 sd, struct gb_pipe_end **out, bool *created)
{
	struct gb_pipe_end *end;
	struct pipe_instance *i;
	struct gb_pipe *p = NULL;
	char *low = NULL;
	NTSTATUS st = STATUS_SUCCESS;

	if (!share || (share & ~(PIPE_SHARE_READ | PIPE_SHARE_WRITE)) || !shape->max || shape->type > 1 ||
	    shape->read_mode > shape->type || shape->completion > 1 || disposition < PIPE_OPEN || disposition > PIPE_OPEN_IF)
		return STATUS_INVALID_PARAMETER;
	end = kzalloc(sizeof(*end), GFP_KERNEL);
	if (name)
		low = pipe_lower(name);
	if (!end || (name && !low)) {
		kfree(end);
		kfree(low);
		return STATUS_INSUFFICIENT_RESOURCES;
	}
	*created = false;
	mutex_lock(&gb_pipe_lock);
	if (low)
		p = pipe_find(low);
	if (p) {
		if (disposition == PIPE_CREATE || share != p->share)
			st = STATUS_ACCESS_DENIED;
		else if (p->count >= p->max)
			st = PIPE_NOT_AVAILABLE_INSTANCE;
		else
			st = gb_se_check_state_sd(p->sd, PIPE_NEW_INSTANCE, &pipe_mapping);
		if (NT_SUCCESS(st))
			refcount_inc(&p->refs);
	} else if (disposition == PIPE_OPEN) {
		st = STATUS_OBJECT_NAME_NOT_FOUND;
	} else if (!shape->timeout_given) {
		st = STATUS_INVALID_PARAMETER;
	} else if (!gb_se_may_create_pipe()) {
		st = STATUS_ACCESS_DENIED;
	} else {
		st = pipe_new(name, low, shape, share, sd, &p);
		if (NT_SUCCESS(st)) {
			low = NULL;
			*created = true;
		}
	}
	if (NT_SUCCESS(st)) {
		i = pipe_new_instance(p, shape, access);
		if (i) {
			if (list_empty(&p->node))
				list_add_tail(&p->node, &gb_pipes);
			list_add_tail(&i->node, &p->instances);
			p->count++;
			end->inst = i;
		} else {
			st = STATUS_INSUFFICIENT_RESOURCES;
			pipe_put(p);
		}
	}
	mutex_unlock(&gb_pipe_lock);
	kfree(low);
	if (!NT_SUCCESS(st)) {
		kfree(end);
		return st;
	}
	end->is_server = true;
	end->access = access;
	end->read_mode = shape->read_mode;
	end->completion = shape->completion;
	wake_up_all(&gb_pipe_free_instance);
	*out = end;
	return STATUS_SUCCESS;
}

/* Who the client is, for the server to act as: the caller's token now. The locks are held. */
static void pipe_remember_client(struct pipe_instance *i, u64 qos)
{
	struct { u32 length, level; u8 dynamic, effective_only, pad[2]; } q = { .level = PIPE_NO_SQOS_LEVEL };
	PEPROCESS process = gb_ps_current_process();
	BOOLEAN copy = 0, effective = 0;
	u32 level = 0;

	if (qos && copy_from_user(&q, (const void __user *)(uintptr_t)qos, sizeof(q)))
		q.level = PIPE_NO_SQOS_LEVEL;
	if (i->client_token)
		gb_se_dereference_token(i->client_token);
	i->client_token = gb_se_reference_impersonation_token(gb_ps_current_thread(), &copy, &effective, &level);
	if (!i->client_token)
		i->client_token = gb_se_reference_primary_token(process);
	else
		q.level = min(q.level, level);
	i->client_level = q.level;
	i->heard = false;
	i->client_process = process ? (u32)(uintptr_t)gb_ps_process_id(process) : 0;
	i->client_session = process ? gb_ps_process_session_id(process) : 0;
}

NTSTATUS gb_pipe_security(struct gb_pipe_end *end, u8 **sd, u32 *length)
{
	struct gb_pipe *p = end->inst->pipe;

	mutex_lock(&gb_pipe_lock);
	*length = p->security_length;
	*sd = kmemdup(p->security, p->security_length, GFP_KERNEL);
	mutex_unlock(&gb_pipe_lock);
	return *sd ? STATUS_SUCCESS : STATUS_NO_MEMORY;
}

NTSTATUS gb_pipe_set_security(struct gb_pipe_end *end, const u8 *sd, u32 length)
{
	struct gb_pipe *p = end->inst->pipe;
	struct gb_se_captured_sd *checked;
	u8 *own = kmemdup(sd, length, GFP_KERNEL);
	NTSTATUS st;

	if (!own)
		return STATUS_NO_MEMORY;
	st = gb_se_capture_state_sd_blob(own, length, &checked);
	if (NT_SUCCESS(st)) {
		mutex_lock(&gb_pipe_lock);
		swap(p->sd, checked);
		swap(p->security, own);
		p->security_length = length;
		mutex_unlock(&gb_pipe_lock);
		gb_se_release_state_sd(checked);
	}
	kfree(own);
	return st;
}

/* A client that wants to write asks for the right to more instances, too. It gets it whatever the descriptor says: it means nothing. */
static NTSTATUS pipe_rights_of_client(const struct gb_pipe *p, u32 *access)
{
	const u32 asked = gb_se_map_generic(*access, &pipe_mapping);
	u32 granted;
	NTSTATUS st = gb_se_state_sd_rights(p->sd, asked & ~PIPE_NEW_INSTANCE, &pipe_mapping, &granted);

	if (NT_SUCCESS(st))
		*access = asked & PIPE_MAXIMUM_ALLOWED ? granted | (asked & ~PIPE_MAXIMUM_ALLOWED) : asked;
	return st;
}

NTSTATUS gb_pipe_connect(const char *name, struct gb_pipe_end *server, u32 *access, u64 qos, struct gb_pipe_end **out)
{
	struct pipe_instance *i, *found = NULL;
	struct gb_pipe_end *end = kzalloc(sizeof(*end), GFP_KERNEL);
	char *low = name ? pipe_lower(name) : NULL;
	struct gb_pipe *p;
	NTSTATUS st = STATUS_SUCCESS;
	LIST_HEAD(over);

	if (!end || (name && !low)) {
		kfree(end);
		kfree(low);
		return STATUS_INSUFFICIENT_RESOURCES;
	}
	mutex_lock(&gb_pipe_lock);
	p = low ? pipe_find(low) : server->inst->pipe;
	if (!p)
		st = STATUS_OBJECT_NAME_NOT_FOUND;
	else if (low)
		st = pipe_rights_of_client(p, access);
	if (NT_SUCCESS(st) && (((*access & PIPE_READ_DATA) && !(p->share & PIPE_SHARE_READ)) ||
			       ((*access & PIPE_WRITE_DATA) && !(p->share & PIPE_SHARE_WRITE))))
		st = STATUS_ACCESS_DENIED;
	if (NT_SUCCESS(st)) {
		list_for_each_entry(i, &p->instances, node) {
			mutex_lock(&i->lock);
			if (i->state == PIPE_LISTENING && (low || i == server->inst)) {
				found = i;
				break; /* with its lock */
			}
			mutex_unlock(&i->lock);
		}
		if (!found)
			st = PIPE_NOT_AVAILABLE;
	}
	if (found) {
		struct gb_pipe_request *r, *next;

		refcount_inc(&found->refs);
		end->inst = found;
		end->access = *access;
		found->client = end;
		found->state = PIPE_CONNECTED;
		pipe_remember_client(found, qos);
		list_for_each_entry_safe(r, next, &found->listeners, node) {
			list_del(&r->node);
			pipe_ends(r, STATUS_SUCCESS, 0, &over);
		}
		mutex_unlock(&found->lock);
	}
	mutex_unlock(&gb_pipe_lock);
	kfree(low);
	pipe_tell(&over);
	if (!NT_SUCCESS(st)) {
		kfree(end);
		return st;
	}
	*out = end;
	return STATUS_SUCCESS;
}

/* The client that is connected, not one that was thrown out */
static bool pipe_is_attached(const struct gb_pipe_end *end)
{
	return end->is_server || end->inst->client == end;
}

void gb_pipe_close(struct gb_pipe_end *end)
{
	struct pipe_instance *i = end->inst;
	struct gb_pipe *p = i->pipe;
	struct gb_pipe_request *r, *next;
	LIST_HEAD(over);

	mutex_lock(&gb_pipe_lock);
	mutex_lock(&i->lock);
	if (end->closed)
		goto out;
	end->closed = true;
	if (end->is_server) {
		list_del_init(&i->node);
		if (!--p->count)
			list_del_init(&p->node);
		list_for_each_entry_safe(r, next, &i->listeners, node) {
			list_del(&r->node);
			pipe_ends(r, PIPE_BROKEN, 0, &over);
		}
	}
	if (!pipe_is_attached(end))
		goto out;
	/* This end reads no more: what was written to it is lost. What it wrote can still be read. */
	pipe_end_readers(pipe_in(end), PIPE_BROKEN, &over);
	pipe_drop_all_data(pipe_in(end), PIPE_BROKEN, &over);
	pipe_end_readers(pipe_out(end), PIPE_BROKEN, &over);
	if (i->state == PIPE_CONNECTED)
		i->state = PIPE_CLOSING;
	else if (end->is_server)
		i->state = PIPE_DISCONNECTED;
	wake_up_all(&pipe_out(end)->emptied);
out:
	mutex_unlock(&i->lock);
	mutex_unlock(&gb_pipe_lock);
	pipe_tell(&over);
}

void gb_pipe_free(struct gb_pipe_end *end)
{
	struct pipe_instance *i = end->inst;

	gb_pipe_close(end);
	mutex_lock(&i->lock);
	if (i->client == end)
		i->client = NULL;
	mutex_unlock(&i->lock);
	pipe_instance_put(i);
	kfree(end);
}

/* ---- Moving data ---- */

/* What is in the way of a transfer, if anything. The instance's lock is held. */
static NTSTATUS pipe_check(const struct gb_pipe_end *end, bool write)
{
	const struct pipe_instance *i = end->inst;

	if (!pipe_is_attached(end))
		return PIPE_DISCONNECTED_;
	switch (i->state) {
	case PIPE_DISCONNECTED:
		return PIPE_DISCONNECTED_;
	case PIPE_LISTENING:
		return PIPE_LISTENING_;
	case PIPE_CLOSING:
		return write ? PIPE_CLOSING_ : list_empty(&pipe_in(end)->data) ? PIPE_BROKEN : STATUS_SUCCESS;
	default:
		return STATUS_SUCCESS;
	}
}

static NTSTATUS pipe_read_locked(struct gb_pipe_end *end, struct gb_pipe_request *r, u32 *moved, struct list_head *over)
{
	struct pipe_queue *q = pipe_in(end);
	NTSTATUS st = pipe_check(end, false);

	if (!NT_SUCCESS(st))
		return st;
	/* The data is there first only when nobody waits for it. */
	st = list_empty(&q->readers) ? pipe_take(q, r, end->read_mode, moved, over) : STATUS_PENDING;
	if (st != STATUS_PENDING) {
		end->inst->heard |= end->is_server;
		return st;
	}
	if (end->inst->state == PIPE_CLOSING)
		return PIPE_BROKEN;
	if (end->completion)
		return PIPE_EMPTY;
	r->data = NULL;
	r->by_message = end->read_mode;
	list_add_tail(&r->node, &q->readers);
	return STATUS_PENDING;
}

NTSTATUS gb_pipe_read(struct gb_pipe_end *end, struct gb_pipe_request *r, u64 *info)
{
	NTSTATUS st;
	u32 moved = 0;
	LIST_HEAD(over);

	mutex_lock(&end->inst->lock);
	st = pipe_read_locked(end, r, &moved, &over);
	mutex_unlock(&end->inst->lock);
	pipe_tell(&over);
	*info = moved;
	return st;
}

/*
 * Gives what is written to readers that wait, then puts the rest into the queue. @r may be NULL: then the
 * rest is kept whatever the quota says.
 */
static NTSTATUS pipe_write_locked(struct gb_pipe_end *end, u8 *bytes, u32 length, struct gb_pipe_request *r, u32 *moved,
				  struct list_head *over)
{
	struct pipe_instance *i = end->inst;
	struct pipe_queue *q = pipe_out(end);
	const bool messages = i->pipe->type;
	struct gb_pipe_request *reader, *next;
	struct gb_pipe_data *d;
	bool taken = !messages && !length;
	u32 at = 0;
	NTSTATUS st = pipe_check(end, true);

	*moved = 0;
	if (!NT_SUCCESS(st)) {
		kvfree(bytes);
		return st;
	}
	list_for_each_entry_safe(reader, next, &q->readers, node) {
		const u32 left = length - at, part = min(left, reader->length);

		if (taken)
			break;
		list_del(&reader->node);
		if (!pipe_to_reader(reader, 0, bytes + at, part)) {
			pipe_ends(reader, STATUS_ACCESS_VIOLATION, 0, over);
			continue;
		}
		at += part;
		i->heard |= !end->is_server;
		pipe_ends(reader, reader->by_message && part < left ? PIPE_OVERFLOW : STATUS_SUCCESS, part, over);
		taken = at == length;
	}
	if (taken) {
		kvfree(bytes);
		*moved = length;
		return STATUS_SUCCESS;
	}
	if (r && end->completion && length - at > pipe_room(q)) {
		kvfree(bytes);
		*moved = at;
		return STATUS_SUCCESS;
	}
	d = kzalloc(sizeof(*d), GFP_KERNEL);
	if (!d) {
		kvfree(bytes);
		return STATUS_INSUFFICIENT_RESOURCES;
	}
	d->bytes = bytes;
	d->size = length;
	d->at = at;
	if (r && length - at > pipe_room(q)) {
		d->writer = r;
		r->data = d;
		INIT_LIST_HEAD(&r->node);
		st = STATUS_PENDING;
	} else {
		*moved = length;
	}
	q->unread += length - at;
	list_add_tail(&d->node, &q->data);
	return st;
}

NTSTATUS gb_pipe_write(struct gb_pipe_end *end, u8 *bytes, u32 length, struct gb_pipe_request *r, u64 *info)
{
	NTSTATUS st;
	u32 moved;
	LIST_HEAD(over);

	mutex_lock(&end->inst->lock);
	st = pipe_write_locked(end, bytes, length, r, &moved, &over);
	mutex_unlock(&end->inst->lock);
	pipe_tell(&over);
	*info = moved;
	return st;
}

NTSTATUS gb_pipe_transceive(struct gb_pipe_end *end, u8 *bytes, u32 length, struct gb_pipe_request *r, u64 *info)
{
	NTSTATUS st;
	u32 moved = 0;
	LIST_HEAD(over);

	mutex_lock(&end->inst->lock);
	st = pipe_check(end, true);
	if (NT_SUCCESS(st) && !end->read_mode)
		st = PIPE_INVALID_STATE;
	else if (NT_SUCCESS(st) && (!list_empty(&pipe_in(end)->data) || !list_empty(&pipe_in(end)->readers)))
		st = PIPE_BUSY;
	if (NT_SUCCESS(st)) {
		st = pipe_write_locked(end, bytes, length, NULL, &moved, &over);
		moved = 0;
		if (NT_SUCCESS(st)) {
			r->data = NULL;
			r->by_message = true;
			list_add_tail(&r->node, &pipe_in(end)->readers);
			st = STATUS_PENDING;
		}
	} else {
		kvfree(bytes);
	}
	mutex_unlock(&end->inst->lock);
	pipe_tell(&over);
	*info = moved;
	return st;
}

/* ---- Connections ---- */

NTSTATUS gb_pipe_listen(struct gb_pipe_end *end, struct gb_pipe_request *r)
{
	struct pipe_instance *i = end->inst;
	NTSTATUS st = STATUS_PENDING;

	if (!end->is_server)
		return PIPE_ILLEGAL;
	mutex_lock(&i->lock);
	switch (i->state) {
	case PIPE_CONNECTED:
		st = PIPE_CONNECTED_;
		break;
	case PIPE_CLOSING:
		st = PIPE_CLOSING_;
		break;
	default:
		i->state = PIPE_LISTENING;
		if (end->completion) {
			st = PIPE_LISTENING_;
		} else {
			r->data = NULL;
			list_add_tail(&r->node, &i->listeners);
		}
	}
	mutex_unlock(&i->lock);
	wake_up_all(&gb_pipe_free_instance);
	return st;
}

NTSTATUS gb_pipe_disconnect(struct gb_pipe_end *end)
{
	struct pipe_instance *i = end->inst;
	struct gb_pipe_request *r, *next;
	NTSTATUS st = STATUS_SUCCESS;
	LIST_HEAD(over);
	int n;

	if (!end->is_server)
		return PIPE_ILLEGAL;
	mutex_lock(&i->lock);
	if (i->state == PIPE_DISCONNECTED) {
		st = PIPE_DISCONNECTED_;
	} else {
		for (n = 0; n < 2; n++) {
			pipe_end_readers(&i->queue[n], PIPE_DISCONNECTED_, &over);
			pipe_drop_all_data(&i->queue[n], PIPE_DISCONNECTED_, &over);
		}
		list_for_each_entry_safe(r, next, &i->listeners, node) {
			list_del(&r->node);
			pipe_ends(r, PIPE_DISCONNECTED_, 0, &over);
		}
		i->client = NULL;
		i->state = PIPE_DISCONNECTED;
	}
	mutex_unlock(&i->lock);
	pipe_tell(&over);
	return st;
}

unsigned int gb_pipe_cancel(struct gb_pipe_end *end, bool (*match)(struct gb_pipe_request *r, void *arg), void *arg)
{
	struct pipe_instance *i = end->inst;
	struct list_head *waiting[2] = { &pipe_in(end)->readers, end->is_server ? &i->listeners : NULL };
	struct pipe_queue *q = pipe_out(end);
	struct gb_pipe_request *r, *next;
	struct gb_pipe_data *d, *after;
	unsigned int n, count = 0;
	LIST_HEAD(over);

	mutex_lock(&i->lock);
	if (pipe_is_attached(end)) {
		for (n = 0; n < 2 && waiting[n]; n++) {
			list_for_each_entry_safe(r, next, waiting[n], node) {
				if (!match(r, arg))
					continue;
				list_del(&r->node);
				pipe_ends(r, PIPE_CANCELLED, 0, &over);
				count++;
			}
		}
		list_for_each_entry_safe(d, after, &q->data, node) {
			r = d->writer;
			if (!r || !match(r, arg))
				continue;
			pipe_drop_data(q, d);
			pipe_ends(r, PIPE_CANCELLED, 0, &over);
			count++;
		}
		if (count)
			pipe_let_writers_go(q, &over);
	}
	mutex_unlock(&i->lock);
	pipe_tell(&over);
	return count;
}

static bool pipe_has_free_instance(const char *low, s64 *timeout, bool *exists)
{
	struct pipe_instance *i;
	struct gb_pipe *p;
	bool found = false;

	mutex_lock(&gb_pipe_lock);
	p = pipe_find(low);
	*exists = p != NULL;
	if (p) {
		*timeout = p->timeout;
		list_for_each_entry(i, &p->instances, node)
			found |= READ_ONCE(i->state) == PIPE_LISTENING;
	}
	mutex_unlock(&gb_pipe_lock);
	return found;
}

NTSTATUS gb_pipe_wait(const char *name, const s64 *timeout)
{
	char *low = pipe_lower(name);
	bool exists = false, found;
	ktime_t deadline = 0;
	s64 own = 0;
	NTSTATUS st;

	if (!low)
		return STATUS_INSUFFICIENT_RESOURCES;
	found = pipe_has_free_instance(low, &own, &exists);
	if (!found && exists && gb_ke_compute_deadline(timeout ? *timeout : own, &deadline)) {
		DEFINE_WAIT_FUNC(wait, woken_wake_function);

		add_wait_queue(&gb_pipe_free_instance, &wait);
		for (;;) {
			const s64 left = ktime_to_ns(ktime_sub(deadline, ktime_get()));

			found = pipe_has_free_instance(low, &own, &exists);
			if (found || !exists || left <= 0 || signal_pending(current))
				break;
			wait_woken(&wait, TASK_INTERRUPTIBLE,
				   min_t(u64, nsecs_to_jiffies64(left) + 1, MAX_SCHEDULE_TIMEOUT - 1));
		}
		remove_wait_queue(&gb_pipe_free_instance, &wait);
	}
	if (!found && exists && signal_pending(current))
		st = STATUS_KERNEL_APC; /* the thread comes back when it has handled the signal */
	else
		st = found ? STATUS_SUCCESS : exists ? PIPE_TIMEOUT : STATUS_OBJECT_NAME_NOT_FOUND;
	kfree(low);
	return st;
}

/* ---- Questions ---- */

NTSTATUS gb_pipe_peek(struct gb_pipe_end *end, u8 *out, u32 room, u32 *written)
{
	struct pipe_instance *i = end->inst;
	const struct pipe_queue *q = pipe_in(end);
	struct { u32 state, available, messages, length; } head = { 0 };
	const struct gb_pipe_data *d;
	NTSTATUS st = STATUS_SUCCESS;
	u32 got = 0;

	*written = 0;
	if (room < sizeof(head))
		return STATUS_INVALID_PARAMETER;
	room -= sizeof(head);
	mutex_lock(&i->lock);
	if (!pipe_is_attached(end) || (i->state != PIPE_CONNECTED && i->state != PIPE_CLOSING)) {
		mutex_unlock(&i->lock);
		return PIPE_INVALID_STATE;
	}
	if (i->state == PIPE_CLOSING && list_empty(&q->data)) {
		mutex_unlock(&i->lock);
		return PIPE_BROKEN;
	}
	head.state = i->state;
	head.available = q->unread;
	list_for_each_entry(d, &q->data, node) {
		const u32 left = d->size - d->at, part = min(left, room - got);

		if (i->pipe->type && head.messages++)
			continue; /* only the first message, but count them all */
		if (i->pipe->type)
			head.length = left;
		memcpy(out + sizeof(head) + got, d->bytes + d->at, part);
		got += part;
		if (i->pipe->type && part < left)
			st = PIPE_OVERFLOW;
	}
	if (!i->pipe->type && !room && q->unread)
		st = PIPE_OVERFLOW;
	mutex_unlock(&i->lock);
	memcpy(out, &head, sizeof(head));
	*written = sizeof(head) + got;
	return st;
}

/* Without the lock: whoever changes this wakes those who wait for it. */
static bool pipe_is_read(const struct gb_pipe_end *end)
{
	return (!end->is_server && READ_ONCE(end->inst->client) != end) || READ_ONCE(end->inst->state) != PIPE_CONNECTED ||
	       list_empty_careful(&pipe_out(end)->data);
}

/* Until the other end has read everything */
NTSTATUS gb_pipe_flush(struct gb_pipe_end *end)
{
	NTSTATUS st;

	mutex_lock(&end->inst->lock);
	st = pipe_check(end, true);
	mutex_unlock(&end->inst->lock);
	if (!NT_SUCCESS(st))
		return st;
	/* An interrupted thread comes back. */
	return wait_event_interruptible(pipe_out(end)->emptied, pipe_is_read(end)) ? STATUS_KERNEL_APC : STATUS_SUCCESS;
}

NTSTATUS gb_pipe_impersonate(struct gb_pipe_end *end)
{
	struct pipe_instance *i = end->inst;
	PVOID token = NULL;
	u32 level = 0;
	NTSTATUS st;

	if (!end->is_server)
		return PIPE_ILLEGAL;
	mutex_lock(&i->lock);
	if (i->heard && !i->no_impersonation && (i->state == PIPE_CONNECTED || i->state == PIPE_CLOSING)) {
		token = i->client_token;
		level = i->client_level;
		if (token)
			gb_ob_reference(token);
	}
	mutex_unlock(&i->lock);
	if (!token)
		return PIPE_CANNOT_ACT;
	st = level ? gb_se_impersonate_token_kernel(token, level) :
		     gb_se_impersonate_anonymous_kernel(gb_ps_current_thread(), level);
	gb_se_dereference_token(token);
	return st;
}

void gb_pipe_no_impersonation(struct gb_pipe_end *end)
{
	mutex_lock(&end->inst->lock);
	end->inst->no_impersonation = true;
	mutex_unlock(&end->inst->lock);
}

u32 gb_pipe_client_process(struct gb_pipe_end *end)
{
	return READ_ONCE(end->inst->client_process);
}

NTSTATUS gb_pipe_attribute(struct gb_pipe_end *end, bool pipe, bool connection, const char *name, u8 *out, u32 room,
			   u32 *written)
{
	const struct pipe_instance *i = end->inst;
	const bool client = connection && (i->state == PIPE_CONNECTED || i->state == PIPE_CLOSING);
	const struct { const char *name; u32 value; bool known; } known[] = {
		{ "ClientProcessId", i->client_process, client }, { "ClientSessionId", i->client_session, client },
		{ "ServerProcessId", i->server_process, pipe }, { "ServerSessionId", i->server_session, pipe },
	};
	size_t n;

	*written = 0;
	for (n = 0; n < ARRAY_SIZE(known); n++) {
		if (!known[n].known || strcmp(name, known[n].name))
			continue;
		if (room < sizeof(u32))
			return STATUS_BUFFER_TOO_SMALL;
		memcpy(out, &known[n].value, sizeof(u32));
		*written = sizeof(u32);
		return STATUS_SUCCESS;
	}
	return PIPE_NOT_FOUND;
}

static NTSTATUS pipe_answer(const void *data, u32 size, u8 *buf, u32 length, u32 *written)
{
	if (length < size)
		return STATUS_INFO_LENGTH_MISMATCH;
	memcpy(buf, data, size);
	*written = size;
	return STATUS_SUCCESS;
}

NTSTATUS gb_pipe_query(struct gb_pipe_end *end, u32 access, u32 info_class, u8 *buf, u32 length, u32 *written)
{
	struct pipe_instance *i = end->inst;
	const struct pipe_queue *in = pipe_in(end), *out = pipe_out(end);
	const struct gb_pipe *p = i->pipe;
	NTSTATUS st;

	*written = 0;
	if ((info_class == PIPE_INFO_MODES || info_class == PIPE_INFO_LOCAL) && !(access & PIPE_READ_ATTRS))
		return STATUS_ACCESS_DENIED;
	mutex_lock(&i->lock);
	switch (info_class) {
	case PIPE_INFO_BASIC: {
		const u32 v[10] = { [8] = PIPE_ATTR_NORMAL };

		st = pipe_answer(v, sizeof(v), buf, length, written);
		break;
	}
	case PIPE_INFO_STANDARD: {
		/* Allocation, end of file, links, "delete pending": a pipe goes with its last handle. */
		const struct { u64 room, unread; u32 links; u8 goes, folder, pad[2]; } v = {
			(u64)in->quota + out->quota, in->unread, 1, 1, 0, { 0 }
		};

		st = pipe_answer(&v, sizeof(v), buf, length, written);
		break;
	}
	case PIPE_INFO_POSITION: {
		const u64 v = in->unread;

		st = pipe_answer(&v, sizeof(v), buf, length, written);
		break;
	}
	case PIPE_INFO_MODES: {
		const u32 v[2] = { end->read_mode, end->completion };

		st = pipe_is_attached(end) ? pipe_answer(v, sizeof(v), buf, length, written) : PIPE_DISCONNECTED_;
		break;
	}
	case PIPE_INFO_LOCAL: {
		const u32 v[10] = {
			p->type, p->share == PIPE_SHARE_WRITE ? 0 : p->share == PIPE_SHARE_READ ? 1 : 2,
			p->max, READ_ONCE(p->count),
			i->queue[FROM_CLIENT].quota, in->unread, i->queue[FROM_SERVER].quota, pipe_room(out),
			i->state, end->is_server,
		};

		st = pipe_is_attached(end) ? pipe_answer(v, sizeof(v), buf, length, written) : PIPE_DISCONNECTED_;
		break;
	}
	default:
		st = STATUS_NOT_IMPLEMENTED;
	}
	mutex_unlock(&i->lock);
	return st;
}

NTSTATUS gb_pipe_set(struct gb_pipe_end *end, u32 info_class, const u8 *buf, u32 length)
{
	struct pipe_instance *i = end->inst;
	const struct gb_pipe_data *d;
	NTSTATUS st = STATUS_SUCCESS;
	bool waits;
	u32 v[2];

	if (info_class != PIPE_INFO_MODES)
		return STATUS_NOT_IMPLEMENTED;
	if (length < sizeof(v))
		return STATUS_INFO_LENGTH_MISMATCH;
	memcpy(v, buf, sizeof(v));
	if (v[0] > 1 || v[1] > 1 || v[0] > i->pipe->type)
		return STATUS_INVALID_PARAMETER;
	mutex_lock(&i->lock);
	waits = !list_empty(&pipe_in(end)->readers);
	list_for_each_entry(d, &pipe_out(end)->data, node)
		waits |= d->writer != NULL;
	if (!pipe_is_attached(end)) {
		st = PIPE_DISCONNECTED_;
	} else if (v[1] && !end->completion && waits) {
		st = PIPE_BUSY;
	} else {
		end->read_mode = v[0];
		end->completion = v[1];
	}
	mutex_unlock(&i->lock);
	return st;
}

bool gb_pipe_name_at(unsigned int index, char *name, size_t room, u32 *instances, u32 *max)
{
	struct gb_pipe *p;
	bool found = false;

	mutex_lock(&gb_pipe_lock);
	list_for_each_entry(p, &gb_pipes, node) {
		if (!p->shown || index--)
			continue;
		strscpy(name, p->shown, room);
		*instances = p->count;
		*max = p->max;
		found = true;
		break;
	}
	mutex_unlock(&gb_pipe_lock);
	return found;
}

/*
 * Which pipes have a client or a server that does not listen: one line for each instance. For both directions
 * the bytes nobody has read, and the reads that wait. The numbers of the processes are those of Linux.
 */
static int gb_pipes_get(char *buf, const struct kernel_param *kp)
{
	const struct pipe_instance *i;
	const struct gb_pipe *p;
	int len = 0;

	(void)kp;
	mutex_lock(&gb_pipe_lock);
	list_for_each_entry(p, &gb_pipes, node) {
		list_for_each_entry(i, &p->instances, node) {
			if (i->state == PIPE_LISTENING && !list_empty(&i->listeners))
				continue;
			if (len >= (int)PAGE_SIZE - 1)
				break;
			len += scnprintf(buf + len, PAGE_SIZE - len, "%s state %u from %u: %u/%zu from %u: %u/%zu\n",
					 p->shown ?: "-", i->state, i->client_process / 4, i->queue[FROM_CLIENT].unread,
					 list_count_nodes((struct list_head *)&i->queue[FROM_CLIENT].readers),
					 i->server_process / 4, i->queue[FROM_SERVER].unread,
					 list_count_nodes((struct list_head *)&i->queue[FROM_SERVER].readers));
		}
	}
	mutex_unlock(&gb_pipe_lock);
	return len;
}

static const struct kernel_param_ops gb_pipes_ops = {
	.get = gb_pipes_get,
};
module_param_cb(pipes, &gb_pipes_ops, NULL, 0400);

int gb_pipe_init(void)
{
	return 0;
}

void gb_pipe_exit(void)
{
	WARN_ON(!list_empty(&gb_pipes));
	pipe_drop_aliases();
}
