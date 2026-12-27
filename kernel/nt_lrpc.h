/* SPDX-License-Identifier: GPL-2.0-only */
/* Calls from the kernel to the RPC server of a service on this machine (nt_lrpc.c) */
#ifndef _GLASSBONE_NT_LRPC_H
#define _GLASSBONE_NT_LRPC_H

#include "nt_abi.h"

/* Parameters on their way to the server, in NDR: everything is aligned to its size. */
#define GB_NDR_ROOM    3072U
#define GB_NDR_POINTER 0x00020000U /* stands for a pointer; what it points to follows */

struct gb_ndr {
	u32 length;
	bool full; /* something did not fit: the call fails */
	u8 data[GB_NDR_ROOM] __aligned(8);
};

void gb_ndr_put(struct gb_ndr *ndr, const void *data, u32 size, u32 alignment);
void gb_ndr_put16(struct gb_ndr *ndr, u16 value);
void gb_ndr_put32(struct gb_ndr *ndr, u32 value);

struct gb_lrpc_interface {
	GUID id;
	u16 major, minor;
};

/*
 * A connection to the service that offers an interface. For one caller at a time, who may sleep. After an
 * error it is of no more use: close it, and connect again.
 */
struct gb_lrpc;
NTSTATUS gb_lrpc_connect(const struct gb_lrpc_interface *wanted, struct gb_lrpc **out);
/* @answer: the first @size bytes that the server returns; it has to return as many */
NTSTATUS gb_lrpc_call(struct gb_lrpc *service, u32 procedure, const struct gb_ndr *in, void *answer, u32 size);
void gb_lrpc_close(struct gb_lrpc *service);

#endif
