/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Named pipes (\Device\NamedPipe): names, instances, the two queues of an instance and the requests
 * that wait on them. nt_file.c owns the File objects and the calls of a program.
 */
#ifndef _GLASSBONE_NT_PIPE_H
#define _GLASSBONE_NT_PIPE_H

#include <linux/types.h>
#include "nt_abi.h"

#define GB_PIPE_NAME_MAX 520U

/* NtCreateNamedPipeFile's own parameters */
struct gb_pipe_shape {
	u32 type;       /* 1: messages */
	u32 read_mode;  /* 1: by message */
	u32 completion; /* 1: never wait */
	u32 max;
	u32 in_quota, out_quota;
	s64 timeout;    /* what NtFsControlFile(FSCTL_PIPE_WAIT) waits by default */
	bool timeout_given;
};

struct gb_pipe_end; /* what a File object of a pipe points to */

/*
 * A request that may wait. The owner fills in the first part; @done is called once, without any lock,
 * if and only if the call that took the request returned STATUS_PENDING.
 */
struct gb_pipe_request {
	struct mm_struct *mm;       /* whose memory `user` is in; the owner holds a reference (mmgrab) */
	struct task_struct *waiter; /* the thread that waits in its call: without it nobody reads. Or NULL */
	u64 user;                   /* the buffer of a read */
	u32 length;
	void (*done)(struct gb_pipe_request *r, NTSTATUS st, u64 info);
	/* nt_pipe.c only */
	struct list_head node;
	struct gb_pipe_data *data; /* a write that waits: what is left of it */
	bool by_message;           /* a read that waits: it ends with its message */
	NTSTATUS status;
	u32 moved;
};

int  gb_pipe_init(void);
void gb_pipe_exit(void);

/* What follows the device in a path, with its backslashes; NULL: the path is about something else. */
const char *gb_pipe_strip(const char *path);
/* The name a pipe really has: aliases of the registry, and LOCAL\ of an app container's own folder */
void gb_pipe_real_name(char *name, size_t room);

/* @name NULL: a pipe without a name. @sd: the descriptor in user memory or 0. @share as given. */
NTSTATUS gb_pipe_create(const char *name, const struct gb_pipe_shape *shape, u32 access, u32 share, u32 disposition,
			u64 sd, struct gb_pipe_end **out, bool *created);
/* The client's end, by name or of the server's end @server */
/* @access: what is asked for, and then what it gets */
NTSTATUS gb_pipe_connect(const char *name, struct gb_pipe_end *server, u32 *access, u64 qos, struct gb_pipe_end **out);
void gb_pipe_close(struct gb_pipe_end *end); /* the last handle */
/* The descriptor of the pipe, the same for all its instances. The copy is freed with kfree(). */
NTSTATUS gb_pipe_security(struct gb_pipe_end *end, u8 **sd, u32 *length);
NTSTATUS gb_pipe_set_security(struct gb_pipe_end *end, const u8 *sd, u32 length);
void gb_pipe_free(struct gb_pipe_end *end);  /* the last reference */

/* These start a request: STATUS_PENDING, or what it came to at once, with the bytes moved in @info. */
NTSTATUS gb_pipe_read(struct gb_pipe_end *end, struct gb_pipe_request *r, u64 *info);
/* Takes over @bytes, a kvmalloc'ed copy of what the caller writes, NULL for no bytes. */
NTSTATUS gb_pipe_write(struct gb_pipe_end *end, u8 *bytes, u32 length, struct gb_pipe_request *r, u64 *info);
NTSTATUS gb_pipe_listen(struct gb_pipe_end *end, struct gb_pipe_request *r);
/* A message and its answer, which goes to the request's buffer */
NTSTATUS gb_pipe_transceive(struct gb_pipe_end *end, u8 *bytes, u32 length, struct gb_pipe_request *r, u64 *info);
/* Ends the waiting requests that match with STATUS_CANCELLED; how many that were */
unsigned int gb_pipe_cancel(struct gb_pipe_end *end, bool (*match)(struct gb_pipe_request *r, void *arg), void *arg);

NTSTATUS gb_pipe_disconnect(struct gb_pipe_end *end);
/* FILE_PIPE_PEEK_BUFFER with the data that fits into @room bytes at @out */
NTSTATUS gb_pipe_peek(struct gb_pipe_end *end, u8 *out, u32 room, u32 *written);
NTSTATUS gb_pipe_flush(struct gb_pipe_end *end);
NTSTATUS gb_pipe_impersonate(struct gb_pipe_end *end);
/* From now on the server cannot act as its clients. */
void gb_pipe_no_impersonation(struct gb_pipe_end *end);
u32 gb_pipe_client_process(struct gb_pipe_end *end);
/* FSCTL_PIPE_GET_PIPE_ATTRIBUTE and ..._CONNECTION_ATTRIBUTE; neither: one of the handle */
NTSTATUS gb_pipe_attribute(struct gb_pipe_end *end, bool pipe, bool connection, const char *name, u8 *out, u32 room,
			   u32 *written);
/* FSCTL_PIPE_WAIT: @timeout NULL for the pipe's own */
NTSTATUS gb_pipe_wait(const char *name, const s64 *timeout);

/* The classes that are about pipes, STATUS_NOT_IMPLEMENTED for the others */
NTSTATUS gb_pipe_query(struct gb_pipe_end *end, u32 access, u32 info_class, u8 *buf, u32 length, u32 *written);
NTSTATUS gb_pipe_set(struct gb_pipe_end *end, u32 info_class, const u8 *buf, u32 length);

/* The name of the @index-th pipe, for a listing of the device; false at the end */
bool gb_pipe_name_at(unsigned int index, char *name, size_t room, u32 *instances, u32 *max);

#endif /* _GLASSBONE_NT_PIPE_H */
