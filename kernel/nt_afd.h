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
	bool own_port;               /* of TCP: taken by the program, not that of a listener */
	u8 bound[GB_AFD_INET_BYTES]; /* and with which address */
	bool both; /* takes connections of IPv4, too */
	bool scaled;
	u8 send_scale, receive_scale;
	u32 process;
	u32 since; /* it is in this state, in milliseconds */
	u64 made;  /* when, as Windows counts time */
};
#define GB_AFD_LISTENS 2U   /* MIB_TCP_STATE_LISTEN */
#define GB_AFD_BOUND   100U /* and nothing else yet */
/* All open sockets of TCP or UDP of Windows programs. The caller frees the list (kvfree). */
int gb_afd_snapshot(bool tcp, struct gb_afd_entry **list, u32 *count);

/* nt_afd_ports.c: ports that a socket reserves, INET_PORT_RESERVATION_INSTANCE */
struct gb_ports {
	__be16 first;
	u16 count;
	u32 pad;
	u64 token;
};
NTSTATUS gb_ports_reserve(const void *owner, int type, u16 first, u16 count, struct gb_ports *out);
NTSTATUS gb_ports_release(int type, u64 token);
void gb_ports_forget(const void *owner);
bool gb_ports_find(int type, u64 token, u16 *first, u16 *count);
bool gb_ports_allow(int type, u64 token, u16 port);

/* nt_afd_sort.c */
/*
 * Sockets of drivers (nt_wsk.c), in the first network of Linux, as those of the process System. gb_afd_close and gb_afd_free
 * end them. The addresses are SOCKADDRs of Windows.
 */
struct socket;
struct sockaddr_storage;
/* A new socket, or one for a connection that Linux has accepted, which it takes over in any case */
NTSTATUS gb_afd_new(u16 family, int type, int protocol, struct socket *accepted, struct gb_afd **out);
struct socket *gb_afd_socket(const struct gb_afd *ep);
void gb_afd_is_connected(struct gb_afd *ep);
NTSTATUS gb_afd_bind(struct gb_afd *ep, const void *address);
NTSTATUS gb_afd_listen(struct gb_afd *ep);
NTSTATUS gb_afd_name(struct socket *sock, bool peer, void *out);
int gb_afd_linux_address(const void *from, struct sockaddr_storage *a); /* its length or an error of Linux */
NTSTATUS gb_afd_error(int err);
#define GB_AFD_SET_OPTION 1U
#define GB_AFD_GET_OPTION 2U
#define GB_AFD_IOCTL      3U
#define WIN_SOL_SOCKET    0xffffU
#define WIN_AF_INET6      23U
NTSTATUS gb_afd_ask(struct gb_afd *ep, u32 type, u32 level, u32 code, const void *in, u64 bytes, void *out, u64 room, u64 *info);

int gb_afd_source_address(struct sockaddr_storage *a, int length);
NTSTATUS gb_afd_sort_addresses(const void __user *in, u64 len, void __user *out, u32 size, bool narrow, u64 *info);

#endif
