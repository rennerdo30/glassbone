/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Notifications of Event Tracing for Windows: a program sends a block of data to all who have registered for a GUID, and may
 * ask them for an answer (ntdll's EtwSendNotification, EtwNotificationRegister, EtwReplyNotification). Sessions tell the
 * providers of events the same way what they want.
 */
#ifndef _GLASSBONE_NT_ETW_NOTIFY_H
#define _GLASSBONE_NT_ETW_NOTIFY_H

#include <linux/list.h>
#include <linux/refcount.h>
#include <linux/spinlock.h>
#include "nt_abi.h"

#define GB_ETW_GUID_SIZE       16
#define GB_ETW_MAX_NOTICE      0x10000U /* ETW_MAX_DATA_BLOCK_BUFFER_SIZE */
#define GB_ETW_OPEN_QUESTIONS  4U       /* that a registration has not answered yet */

/* ETW_NOTIFICATION_TYPE */
#define GB_ETW_NOTIF_NO_REPLY       1U /* the sender gets this when a receiver leaves without an answer */
#define GB_ETW_NOTIF_LEGACY_ENABLE  2U
#define GB_ETW_NOTIF_ENABLE         3U
#define GB_ETW_NOTIF_PRIVATE_LOGGER 4U

/* ETW_NOTIFICATION_HEADER */
struct gb_etw_notice_header {
	u32 type;
	u32 size;
	u32 offset;         /* for a receiver: how many have yet to fetch it */
	u8  reply_requested;
	u8  pad[3];
	u32 timeout;        /* for a receiver that shall answer: the number of the question, which goes into the answer */
	u32 count;          /* for the sender: how many got it, for a receiver: the how manyth it is */
	u64 handle;         /* for the sender: where the answers come. For a receiver: the number it gave its registration */
	u32 target_pid;     /* 0: everybody */
	u32 source_pid;
	u8  to[GB_ETW_GUID_SIZE];
	u8  from[GB_ETW_GUID_SIZE];
};
static_assert(sizeof(struct gb_etw_notice_header) == 72);

struct gb_etw_notice {
	refcount_t refs;
	atomic_t to_fetch;     /* how many receivers have it before them */
	struct list_head node; /* an answer: waits for the sender of the question */
	union {
		struct gb_etw_notice_header h;
		DECLARE_FLEX_ARRAY(u8, data); /* h.size bytes */
	};
};

struct gb_etw_question;
struct gb_etw_queue;

/* The body of an EtwRegistration object: of a provider or a receiver, or what the sender of a question waits at */
struct gb_etw_registration {
	struct list_head reg_node;       /* the newest one is the first; not for senders */
	u8  guid[GB_ETW_GUID_SIZE];
	u32 type;                        /* as the notification types: those for sessions hear only them, all others all others */
	u32 owner_pid;
	u16 number;                      /* the registering program's own */
	u64 context;                     /* its own pointer */
	struct gb_etw_queue *queue;      /* where its notifications go */
	struct gb_etw_question *open[GB_ETW_OPEN_QUESTIONS];
	struct gb_etw_question *question; /* a sender's */
	u32 traits_set;                  /* provider traits are set once per registration */
	u8  descriptor_type;             /* EtwUseDescriptorTypeCode (0=normal, 1=extended) */
	u8  enabled;
	u16 logger_id;
	u8  enable_level;
	u32 enable_property;
	u64 match_any;
	u64 match_all;
};

extern POBJECT_TYPE gb_etw_registration_type;
/* The list of registrations and what sessions want of them. gb_etw_notice_send() is called with it. */
extern spinlock_t gb_etw_regs_lock;
extern struct list_head gb_etw_regs;

static inline bool gb_etw_is_for_sessions(u32 type)
{
	return type == GB_ETW_NOTIF_LEGACY_ENABLE || type == GB_ETW_NOTIF_ENABLE;
}

u32 gb_etw_cur_pid(void);

/* With a reference; NULL when there is no memory */
struct gb_etw_queue *gb_etw_queue_of_caller(bool narrow);
void gb_etw_queue_put(struct gb_etw_queue *q);
/* The program has ended: nobody will fetch anything. For its process object, see gb_ps_etw_queue() */
void gb_etw_queue_end(struct gb_etw_queue *q);

/* @size bytes, of which the caller fills in all. With one reference; NULL when there is no memory */
struct gb_etw_notice *gb_etw_notice_new(u32 size);
/* What a program sends, with its size checked */
NTSTATUS gb_etw_notice_from_user(u64 in, u32 size, struct gb_etw_notice **out);
void gb_etw_notice_put(struct gb_etw_notice *n);
/* Puts it into the registration's queue. @question: whom it shall answer, or NULL. False: it has too much to answer already. */
bool gb_etw_notice_send(struct gb_etw_notice *n, struct gb_etw_registration *to, u32 order, struct gb_etw_question *question);
/* After gb_etw_regs_lock was let go: wakes the programs that got something. */
void gb_etw_ring(void);

/* A handle for the caller, where the answers to a question will come */
NTSTATUS gb_etw_ask(HANDLE *handle, struct gb_etw_registration **sender);
/* When a registration goes: its questions stay without an answer, or nobody wants the answers any more. */
void gb_etw_registration_leaves(struct gb_etw_registration *reg);

/* NtTraceControl: EtwAddNotificationEvent, EtwReceiveNotification, EtwSendReplyDataBlock, EtwReceiveReplyDataBlock */
NTSTATUS gb_etw_add_notification_event(bool narrow, u64 in, u32 in_len);
NTSTATUS gb_etw_receive_notification(bool narrow, u32 in_len, u64 out, u32 out_len, u32 *ret);
NTSTATUS gb_etw_send_answer(u64 in, u32 in_len);
NTSTATUS gb_etw_receive_answer(u64 in, u32 in_len, u64 out, u32 out_len, u32 *ret);

#endif /* _GLASSBONE_NT_ETW_NOTIFY_H */
