/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _GLASSBONE_NT_AFD_H
#define _GLASSBONE_NT_AFD_H

#include <linux/socket.h>
#include <linux/types.h>
#include "nt_abi.h"

struct gb_afd;
struct afd_poll;

struct gb_afd_vec { /* WSABUF */
	u32 length, pad;
	u64 address;
};

/*
 * A request that may wait. The owner fills in the first part; @done is called once, without any lock, if and
 * only if the call that took the request returned STATUS_PENDING.
 */
struct gb_afd_request {
	struct mm_struct *mm; /* whose memory the addresses are in; the owner holds a reference (mmgrab) */
	void (*done)(struct gb_afd_request *r, NTSTATUS st, u64 info);
	/* nt_afd.c only */
	struct list_head node;
	struct gb_afd *ep;            /* the socket it waits for */
	bool queued;                  /* there, under the lock of the socket */
	struct list_head begun;       /* a connect over a file without a socket: in the list of that file */
	u32 code, flags, tdi;
	bool narrow;                  /* the structures are those of a 32-bit program */
	struct gb_afd_vec *vec;       /* where received data goes */
	u32 count, total, moved;
	u64 name, name_length;        /* the sender's address */
	u64 control, control_length, message_flags;
	u8 *data;                     /* what is sent */
	u8 *extras;                   /* and what goes with it, as Linux writes it */
	u32 extras_length;
	struct sockaddr_storage to;
	int to_length;
	u64 out;
	u32 out_size, data_size, local_size, remote_size;
	PVOID target;                 /* the File object of another socket, referenced */
	struct gb_afd *other;         /* its socket */
	struct afd_poll *poll;
	NTSTATUS status;
	u64 info;
};

int gb_afd_init(void);
void gb_afd_exit(void);
/* @helper: a file without a socket, for polls and for connects of others */
NTSTATUS gb_afd_open(struct gb_afd **out, bool helper, u64 ea, u32 len);
void gb_afd_close(struct gb_afd *ep); /* the last handle */
void gb_afd_free(struct gb_afd *ep);  /* the last reference */
/* NtDeviceIoControlFile: STATUS_PENDING, or what it came to at once with the bytes in @info */
NTSTATUS gb_afd_control(struct gb_afd *ep, const u64 *args, struct gb_afd_request *r, u64 *info);
/* NtReadFile and NtWriteFile on a socket: @args as there */
NTSTATUS gb_afd_transfer(struct gb_afd *ep, bool write, u64 buffer, u32 length, struct gb_afd_request *r, u64 *info);
/* Ends the waiting requests that match with STATUS_CANCELLED; how many that were */
unsigned int gb_afd_cancel(struct gb_afd *ep, bool (*match)(struct gb_afd_request *r, void *arg), void *arg);
void gb_afd_release_request(struct gb_afd_request *r); /* what nt_afd.c allocated for it */
NTSTATUS gb_file_afd_get(HANDLE h, PVOID *ref, struct gb_afd **ep);

/* A socket in the tables of connections and ports (\Device\Nsi) */
#define GB_AFD_INET_BYTES 28U /* SOCKADDR_INET */
struct gb_afd_entry {
	u8 local[GB_AFD_INET_BYTES], peer[GB_AFD_INET_BYTES];
	u32 state; /* MIB_TCP_STATE */
	bool both; /* takes connections of IPv4, too */
	bool scaled;
	u8 send_scale, receive_scale;
	u32 process;
	u32 since; /* it is in this state, in milliseconds */
	u64 made;  /* when, as Windows counts time */
};
#define GB_AFD_LISTENS 2U /* MIB_TCP_STATE_LISTEN */
/* All open sockets of TCP or UDP of Windows programs. The caller frees the list (kvfree). */
int gb_afd_snapshot(bool tcp, struct gb_afd_entry **list, u32 *count);

/* nt_afd_sort.c */
struct sockaddr_storage;
int gb_afd_source_address(struct sockaddr_storage *a, int length);
NTSTATUS gb_afd_sort_addresses(const void __user *in, u64 len, void __user *out, u32 size, bool narrow, u64 *info);

#endif
