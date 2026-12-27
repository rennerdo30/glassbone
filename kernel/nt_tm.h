/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Transactions (nt_tm.c). The registry is what takes part in them: nt_cm.c
 * keeps what a transaction changed, makes it everybody's at the commit, and
 * ends a transaction when a change outside is in its way.
 */
#ifndef _GLASSBONE_NT_TM_H
#define _GLASSBONE_NT_TM_H

#include "nt_abi.h"

/* Rights */
#define GB_TX_QUERY    0x0001U
#define GB_TX_SET      0x0002U
#define GB_TX_ENLIST   0x0004U /* open and create keys in it */
#define GB_TX_COMMIT   0x0008U
#define GB_TX_ROLLBACK 0x0010U

/* As NtQueryInformationTransaction reports it */
enum gb_tx_outcome {
	GB_TX_UNDETERMINED = 1,
	GB_TX_COMMITTED,
	GB_TX_ABORTED,
};

struct gb_cmo_layer;

/* The start of a transaction's object. The registry's lock protects outcome and layer. */
struct gb_tx {
	KEVENT               done;    /* first: programs wait for the object */
	enum gb_tx_outcome   outcome;
	struct gb_cmo_layer *layer;   /* the changes; NULL once it ended */
};

/* With gb_cm_init and gb_cm_exit */
int  gb_tm_init(void);
void gb_tm_exit(void);

bool gb_tm_is_transaction(PVOID object);
/* The transaction behind a handle of the current program, referenced */
NTSTATUS gb_tm_reference(HANDLE handle, ACCESS_MASK right, struct gb_tx **tx);
/* Wakes who waits for the end. Needs no lock and takes none that sleeps. */
void gb_tm_signal_end(struct gb_tx *tx);

/* The registry's side (nt_cm.c). The transaction takes the new @layer and runs from then on. */
void gb_cm_begin_transaction(struct gb_tx *tx, struct gb_cmo_layer *layer);
/* Ends it unless it has ended before; returns the outcome it had until now. */
enum gb_tx_outcome gb_cm_end_transaction(struct gb_tx *tx, bool commit);

#endif /* _GLASSBONE_NT_TM_H */
