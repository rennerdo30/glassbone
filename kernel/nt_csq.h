/* SPDX-License-Identifier: GPL-2.0-only */
/* Cancel-safe queues of requests for drivers (nt_csq.c) */
#ifndef _GLASSBONE_NT_CSQ_H
#define _GLASSBONE_NT_CSQ_H

#include "nt_abi.h"

struct csq;
struct csq_ticket;

NTSTATUS NTAPI gb_IoCsqInitialize(struct csq *csq, PVOID insert, PVOID remove, PVOID next, PVOID lock, PVOID unlock,
				  PVOID complete_canceled);
NTSTATUS NTAPI gb_IoCsqInitializeEx(struct csq *csq, PVOID insert, PVOID remove, PVOID next, PVOID lock, PVOID unlock,
				    PVOID complete_canceled);
NTSTATUS NTAPI gb_IoCsqInsertIrpEx(struct csq *csq, PIRP irp, struct csq_ticket *ticket, PVOID context);
void NTAPI gb_IoCsqInsertIrp(struct csq *csq, PIRP irp, struct csq_ticket *ticket);
PIRP NTAPI gb_IoCsqRemoveNextIrp(struct csq *csq, PVOID context);
PIRP NTAPI gb_IoCsqRemoveIrp(struct csq *csq, struct csq_ticket *ticket);

#endif
