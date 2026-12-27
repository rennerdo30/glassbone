// SPDX-License-Identifier: GPL-2.0-only
/*
 * IoCsq*: queues of requests that a driver keeps for later and that can be canceled there at any time. The driver
 * brings the list and its lock as routines. Who takes a request out of a queue is decided by who gets its cancel
 * routine, so a request never ends twice. ksecdd.sys keeps the request in such a queue that lsass waits with.
 */
#include <linux/atomic.h>
#include <linux/kernel.h>
#include "nt_abi.h"
#include "nt_csq.h"
#include "nt_exports.h"

/* IO_CSQ */
struct csq {
	ULONG type;
	NTSTATUS(NTAPI *insert)(struct csq *csq, PIRP irp, PVOID context); /* the third only for TYPE_CSQ_EX */
	void(NTAPI *remove)(struct csq *csq, PIRP irp);
	PIRP(NTAPI *next)(struct csq *csq, PIRP after, PVOID context);
	void(NTAPI *lock)(struct csq *csq, KIRQL *irql);
	void(NTAPI *unlock)(struct csq *csq, KIRQL irql);
	void(NTAPI *complete_canceled)(struct csq *csq, PIRP irp);
	PVOID reserved;
};
static_assert(sizeof(struct csq) == 0x40);

/* IO_CSQ_IRP_CONTEXT: with it a driver finds one certain request again */
struct csq_ticket {
	ULONG type;
	PIRP irp;
	struct csq *csq;
};

#define TYPE_CSQ       1
#define TYPE_TICKET    2
#define TYPE_CSQ_EX    3
#define CSQ_OF_REQUEST 3 /* of the driver's four words in an IRP: the ticket or the queue */

/* Under the lock of the queue */
static void forget(PIRP irp)
{
	struct csq_ticket *ticket = irp->Tail.DriverContext[CSQ_OF_REQUEST];

	if (ticket && ticket->type == TYPE_TICKET)
		ticket->irp = NULL;
	irp->Tail.DriverContext[CSQ_OF_REQUEST] = NULL;
}

/* False when the request is being canceled: then it belongs to the cancel routine. */
static bool claim(PIRP irp)
{
	return xchg(&irp->CancelRoutine, NULL) != NULL;
}

/* The caller, IoCancelIrp, holds the cancel lock. */
static void NTAPI cancel_queued(PDEVICE_OBJECT device, PIRP irp)
{
	const struct csq_ticket *ticket;
	struct csq *csq;
	KIRQL irql;

	(void)device;
	gb_nt_release_cancel_lock(irp->CancelIrql);
	ticket = irp->Tail.DriverContext[CSQ_OF_REQUEST];
	csq = ticket->type == TYPE_TICKET ? ticket->csq : irp->Tail.DriverContext[CSQ_OF_REQUEST];
	csq->lock(csq, &irql);
	csq->remove(csq, irp);
	forget(irp);
	csq->unlock(csq, irql);
	csq->complete_canceled(csq, irp);
}

NTSTATUS NTAPI gb_IoCsqInitialize(struct csq *csq, PVOID insert, PVOID remove, PVOID next, PVOID lock, PVOID unlock,
				  PVOID complete_canceled)
{
	csq->type = TYPE_CSQ;
	csq->insert = insert;
	csq->remove = remove;
	csq->next = next;
	csq->lock = lock;
	csq->unlock = unlock;
	csq->complete_canceled = complete_canceled;
	csq->reserved = NULL;
	return STATUS_SUCCESS;
}

NTSTATUS NTAPI gb_IoCsqInitializeEx(struct csq *csq, PVOID insert, PVOID remove, PVOID next, PVOID lock, PVOID unlock,
				    PVOID complete_canceled)
{
	gb_IoCsqInitialize(csq, insert, remove, next, lock, unlock, complete_canceled);
	csq->type = TYPE_CSQ_EX;
	return STATUS_SUCCESS;
}

/* A queue made with IoCsqInitializeEx may refuse the request; then it stays the caller's. */
NTSTATUS NTAPI gb_IoCsqInsertIrpEx(struct csq *csq, PIRP irp, struct csq_ticket *ticket, PVOID context)
{
	NTSTATUS st;
	KIRQL irql;

	if (ticket) {
		ticket->type = TYPE_TICKET;
		ticket->irp = irp;
		ticket->csq = csq;
	}
	irp->Tail.DriverContext[CSQ_OF_REQUEST] = ticket ? (PVOID)ticket : csq;
	csq->lock(csq, &irql);
	st = csq->insert(csq, irp, context);
	if (csq->type == TYPE_CSQ_EX && !NT_SUCCESS(st)) {
		forget(irp);
		csq->unlock(csq, irql);
		return st;
	}
	irp->Tail.CurrentStackLocation->Control |= SL_PENDING_RETURNED;
	xchg(&irp->CancelRoutine, (PVOID)cancel_queued);
	if (READ_ONCE(irp->Cancel) && claim(irp)) { /* canceled before it had the routine */
		csq->remove(csq, irp);
		forget(irp);
		csq->unlock(csq, irql);
		csq->complete_canceled(csq, irp);
		return STATUS_SUCCESS;
	}
	csq->unlock(csq, irql);
	return STATUS_SUCCESS;
}

void NTAPI gb_IoCsqInsertIrp(struct csq *csq, PIRP irp, struct csq_ticket *ticket)
{
	gb_IoCsqInsertIrpEx(csq, irp, ticket, NULL);
}

PIRP NTAPI gb_IoCsqRemoveNextIrp(struct csq *csq, PVOID context)
{
	KIRQL irql;
	PIRP irp;

	csq->lock(csq, &irql);
	irp = csq->next(csq, NULL, context);
	while (irp && !claim(irp))
		irp = csq->next(csq, irp, context);
	if (irp) {
		csq->remove(csq, irp);
		forget(irp);
	}
	csq->unlock(csq, irql);
	return irp;
}

PIRP NTAPI gb_IoCsqRemoveIrp(struct csq *csq, struct csq_ticket *ticket)
{
	KIRQL irql;
	PIRP irp;

	csq->lock(csq, &irql);
	irp = ticket->irp;
	if (irp && claim(irp)) {
		csq->remove(csq, irp);
		forget(irp);
	} else {
		irp = NULL;
	}
	csq->unlock(csq, irql);
	return irp;
}
