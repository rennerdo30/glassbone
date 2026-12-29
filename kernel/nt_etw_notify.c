// SPDX-License-Identifier: GPL-2.0-only
/*
 * How notifications of Event Tracing for Windows get to the programs that registered for them, and their answers back, as
 * measured on Windows 11 (docs/KERNEL.md). Each program has a queue; ntdll.dll fetches from it when its event is set and calls
 * the program's functions. A question gives its sender a handle, at which the answers come one by one. A receiver that leaves
 * without an answer counts as one.
 */
#include <linux/hrtimer.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/sched/signal.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/wait.h>

#include "nt_etw_notify.h"
#include "nt_ke.h"
#include "nt_ob.h"
#include "nt_ps.h"
#include "nt_services.h"
#include "nt_caller.h"

#define EVENT_MODIFY_STATE        0x0002U
#define TRACELOG_REGISTER_GUIDS   0x0800U
#define SENDERS_RIGHTS            0x0804U /* measured */
#define TICKS_PER_MS              10000LL /* of 100 ns */
#define WAIT_FOREVER              0xFFFFFFFFU

#define STATUS_WMI_GUID_DISCONNECTED ((NTSTATUS)0xC0000301L)

/* One notification on its way to one receiver */
struct gb_etw_letter {
	struct list_head node;
	struct gb_etw_notice *notice;
	const struct gb_etw_registration *to; /* it takes its letters along when it goes */
	u16 number;  /* of the registration */
	u8  open;    /* the number of the question there */
	u32 order;
};

struct gb_etw_queue {
	refcount_t refs;
	spinlock_t lock;
	struct list_head letters;
	PVOID event;
	bool  ended;
	bool  ring;               /* the event has to be set, see gb_etw_ring() */
	struct list_head ringing;
};

struct gb_etw_question {
	refcount_t refs;          /* the sender's handle, and everybody who has not answered yet */
	struct list_head answers; /* gb_etw_notice */
	wait_queue_head_t come;
	bool gone;                /* the sender does not wait any more */
};

/* The open questions of registrations and the answers. Within gb_etw_regs_lock */
static DEFINE_SPINLOCK(questions_lock);
static DEFINE_SPINLOCK(ringing_lock);
static LIST_HEAD(ringing);

/* ---- What is sent ---- */

struct gb_etw_notice *gb_etw_notice_new(u32 size)
{
	struct gb_etw_notice *n;

	if (size < sizeof(n->h) || size > GB_ETW_MAX_NOTICE)
		return NULL;
	n = kvmalloc(offsetof(struct gb_etw_notice, data) + size, GFP_KERNEL_ACCOUNT);
	if (!n)
		return NULL;
	refcount_set(&n->refs, 1);
	atomic_set(&n->to_fetch, 0);
	INIT_LIST_HEAD(&n->node);
	return n;
}

void gb_etw_notice_put(struct gb_etw_notice *n)
{
	if (n && refcount_dec_and_test(&n->refs))
		kvfree(n);
}

NTSTATUS gb_etw_notice_from_user(u64 in, u32 size, struct gb_etw_notice **out)
{
	struct gb_etw_notice *n;
	u32 said;

	if (!in || size < sizeof(n->h))
		return STATUS_INVALID_PARAMETER;
	if (get_user(said, (const u32 __user *)(uintptr_t)(in + offsetof(struct gb_etw_notice_header, size))))
		return STATUS_ACCESS_VIOLATION;
	if (said != size)
		return STATUS_INVALID_PARAMETER;
	if (size > GB_ETW_MAX_NOTICE)
		return STATUS_INVALID_BUFFER_SIZE;
	n = gb_etw_notice_new(size);
	if (!n)
		return STATUS_INSUFFICIENT_RESOURCES;
	if (copy_from_user(n->data, (const void __user *)(uintptr_t)in, size)) {
		gb_etw_notice_put(n);
		return STATUS_ACCESS_VIOLATION;
	}
	n->h.size = size; /* it may have changed meanwhile */
	*out = n;
	return STATUS_SUCCESS;
}

/* ---- Queues ---- */

static struct gb_etw_queue *queue_new(void)
{
	struct gb_etw_queue *q = kzalloc(sizeof(*q), GFP_KERNEL_ACCOUNT);

	if (!q)
		return NULL;
	refcount_set(&q->refs, 1);
	spin_lock_init(&q->lock);
	INIT_LIST_HEAD(&q->letters);
	INIT_LIST_HEAD(&q->ringing);
	return q;
}

void gb_etw_queue_put(struct gb_etw_queue *q)
{
	if (q && refcount_dec_and_test(&q->refs))
		kfree(q);
}

/* A 32-bit program has two ntdll.dll, and each one its own registrations, event and queue. */
struct gb_etw_queue *gb_etw_queue_of_caller(bool narrow)
{
	void **place = gb_ps_etw_queue(gb_ps_current_process(), narrow);
	struct gb_etw_queue *q, *fresh;

	if (!place)
		return NULL;
	q = READ_ONCE(*place);
	if (!q) {
		fresh = queue_new();
		if (!fresh)
			return NULL;
		q = cmpxchg(place, NULL, fresh);
		if (q)
			gb_etw_queue_put(fresh);
		else
			q = fresh;
	}
	refcount_inc(&q->refs); /* the caller's process holds the other one */
	return q;
}

void gb_etw_queue_end(struct gb_etw_queue *q)
{
	struct gb_etw_letter *l, *next;
	unsigned long flags;
	LIST_HEAD(dead);
	PVOID event;

	if (!q)
		return;
	spin_lock_irqsave(&q->lock, flags);
	q->ended = true;
	event = q->event;
	q->event = NULL;
	list_splice_init(&q->letters, &dead);
	spin_unlock_irqrestore(&q->lock, flags);
	list_for_each_entry_safe(l, next, &dead, node) {
		gb_etw_notice_put(l->notice);
		kfree(l);
	}
	if (event)
		gb_ob_dereference(event);
}

NTSTATUS gb_etw_add_notification_event(bool narrow, u64 in, u32 in_len)
{
	struct gb_etw_queue *q;
	ACCESS_MASK granted = 0;
	unsigned long flags;
	u32 handle = 0;
	NTSTATUS st;
	PVOID event;
	bool waiting = false;

	if (!in || in_len < sizeof(handle))
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(&handle, (const void __user *)in, sizeof(handle)))
		return STATUS_ACCESS_VIOLATION;
	st = gb_ob_reference_by_handle((HANDLE)(uintptr_t)handle, gb_ke_event_type, &event, &granted);
	if (st)
		return st;
	q = granted & EVENT_MODIFY_STATE ? gb_etw_queue_of_caller(narrow) : NULL;
	if (!q) {
		gb_ob_dereference(event);
		return granted & EVENT_MODIFY_STATE ? STATUS_INSUFFICIENT_RESOURCES : STATUS_ACCESS_DENIED;
	}
	spin_lock_irqsave(&q->lock, flags);
	if (q->event || q->ended) {
		st = STATUS_ALREADY_REGISTERED;
	} else {
		q->event = event;
		gb_ob_reference(event);
		waiting = !list_empty(&q->letters);
	}
	spin_unlock_irqrestore(&q->lock, flags);
	if (waiting)
		gb_ke_set_event((PKEVENT)event);
	gb_ob_dereference(event);
	gb_etw_queue_put(q);
	return st;
}

static void ring_later(struct gb_etw_queue *q)
{
	unsigned long flags;

	spin_lock_irqsave(&ringing_lock, flags);
	if (!q->ring) {
		q->ring = true;
		refcount_inc(&q->refs);
		list_add_tail(&q->ringing, &ringing);
	}
	spin_unlock_irqrestore(&ringing_lock, flags);
}

void gb_etw_ring(void)
{
	struct gb_etw_queue *q;
	unsigned long flags;
	PVOID event;

	for (;;) {
		spin_lock_irqsave(&ringing_lock, flags);
		q = list_first_entry_or_null(&ringing, struct gb_etw_queue, ringing);
		if (q) {
			list_del_init(&q->ringing);
			q->ring = false;
		}
		spin_unlock_irqrestore(&ringing_lock, flags);
		if (!q)
			return;
		spin_lock_irqsave(&q->lock, flags);
		event = q->event;
		if (event)
			gb_ob_reference(event);
		spin_unlock_irqrestore(&q->lock, flags);
		if (event) {
			gb_ke_set_event((PKEVENT)event);
			gb_ob_dereference(event);
		}
		gb_etw_queue_put(q);
	}
}

/* ---- Questions ---- */

static void question_put(struct gb_etw_question *question)
{
	struct gb_etw_notice *n, *next;

	if (!question || !refcount_dec_and_test(&question->refs))
		return;
	list_for_each_entry_safe(n, next, &question->answers, node)
		gb_etw_notice_put(n);
	kfree(question);
}

/* Under questions_lock. The notice becomes the question's. False: nobody wants it. */
static bool answer_locked(struct gb_etw_question *question, struct gb_etw_notice *n)
{
	if (question->gone)
		return false;
	list_add_tail(&n->node, &question->answers);
	wake_up_all(&question->come);
	return true;
}

NTSTATUS gb_etw_ask(HANDLE *handle, struct gb_etw_registration **sender)
{
	struct gb_etw_question *question = kzalloc(sizeof(*question), GFP_KERNEL_ACCOUNT);
	struct gb_etw_registration *reg;
	NTSTATUS st;
	PVOID body;

	if (!question)
		return STATUS_INSUFFICIENT_RESOURCES;
	refcount_set(&question->refs, 1);
	INIT_LIST_HEAD(&question->answers);
	init_waitqueue_head(&question->come);
	st = gb_ob_create_object(gb_etw_registration_type, NULL, 0, NULL, sizeof(*reg), &body);
	if (st) {
		question_put(question);
		return st;
	}
	reg = body;
	INIT_LIST_HEAD(&reg->reg_node);
	reg->question = question;
	st = gb_ob_create_handle(body, SENDERS_RIGHTS, 0, handle);
	if (st)
		gb_ob_dereference(body);
	else
		*sender = reg; /* with the reference */
	return st;
}

bool gb_etw_notice_send(struct gb_etw_notice *n, struct gb_etw_registration *to, u32 order, struct gb_etw_question *question)
{
	struct gb_etw_letter *l = kzalloc(sizeof(*l), GFP_ATOMIC | __GFP_ACCOUNT);
	struct gb_etw_queue *q = to->queue;
	unsigned long flags;
	bool sent = false;
	u32 slot = 0;

	if (!l || !q)
		goto out;
	spin_lock_irqsave(&questions_lock, flags);
	while (question && slot < GB_ETW_OPEN_QUESTIONS && to->open[slot])
		slot++;
	if (slot < GB_ETW_OPEN_QUESTIONS) {
		l->notice = n;
		l->to = to;
		l->number = to->number;
		l->open = (u8)slot;
		l->order = order;
		spin_lock(&q->lock);
		if (!q->ended) {
			refcount_inc(&n->refs);
			atomic_inc(&n->to_fetch);
			list_add_tail(&l->node, &q->letters);
			sent = true;
		}
		spin_unlock(&q->lock);
		if (sent && question) {
			refcount_inc(&question->refs);
			to->open[slot] = question;
		}
	}
	spin_unlock_irqrestore(&questions_lock, flags);
	if (sent)
		ring_later(q);
out:
	if (!sent)
		kfree(l);
	return sent;
}

void gb_etw_registration_leaves(struct gb_etw_registration *reg)
{
	struct gb_etw_question *open[GB_ETW_OPEN_QUESTIONS];
	struct gb_etw_queue *q = reg->queue;
	struct gb_etw_letter *l, *next;
	unsigned long flags;
	LIST_HEAD(unread);
	u32 i;

	if (q) {
		spin_lock_irqsave(&q->lock, flags);
		list_for_each_entry_safe(l, next, &q->letters, node)
			if (l->to == reg)
				list_move_tail(&l->node, &unread);
		spin_unlock_irqrestore(&q->lock, flags);
	}
	list_for_each_entry_safe(l, next, &unread, node) {
		atomic_dec(&l->notice->to_fetch);
		gb_etw_notice_put(l->notice);
		kfree(l);
	}
	spin_lock_irqsave(&questions_lock, flags);
	memcpy(open, reg->open, sizeof(open));
	memset(reg->open, 0, sizeof(reg->open));
	if (reg->question)
		reg->question->gone = true;
	spin_unlock_irqrestore(&questions_lock, flags);
	for (i = 0; i < GB_ETW_OPEN_QUESTIONS; i++) {
		struct gb_etw_notice *n;

		if (!open[i])
			continue;
		n = gb_etw_notice_new(sizeof(n->h));
		if (n) {
			n->h = (struct gb_etw_notice_header){
				.type = GB_ETW_NOTIF_NO_REPLY, .size = sizeof(n->h), .offset = 1,
			};
			spin_lock_irqsave(&questions_lock, flags);
			if (answer_locked(open[i], n))
				n = NULL;
			spin_unlock_irqrestore(&questions_lock, flags);
			gb_etw_notice_put(n);
		}
		question_put(open[i]);
	}
	question_put(reg->question);
	reg->question = NULL;
	gb_etw_queue_put(q);
	reg->queue = NULL;
}

/* ---- The system calls ---- */

/* The next notification of the program. STATUS_MORE_ENTRIES when others are waiting behind it */
NTSTATUS gb_etw_receive_notification(bool narrow, u32 in_len, u64 out, u32 out_len, u32 *ret)
{
	struct gb_etw_queue *q;
	struct gb_etw_letter *l;
	struct gb_etw_notice_header h;
	NTSTATUS st = STATUS_NO_MORE_ENTRIES;
	unsigned long flags;

	if (in_len)
		return STATUS_INVALID_PARAMETER;
	q = gb_etw_queue_of_caller(narrow);
	if (!q)
		return STATUS_INSUFFICIENT_RESOURCES;
	spin_lock_irqsave(&q->lock, flags);
	l = list_first_entry_or_null(&q->letters, struct gb_etw_letter, node);
	if (l) {
		*ret = l->notice->h.size;
		if (!out || out_len < *ret) {
			l = NULL;
			st = STATUS_BUFFER_TOO_SMALL;
		} else {
			list_del(&l->node);
			st = list_empty(&q->letters) ? STATUS_SUCCESS : STATUS_MORE_ENTRIES;
		}
	}
	spin_unlock_irqrestore(&q->lock, flags);
	gb_etw_queue_put(q);
	if (!l)
		return st;
	h = l->notice->h;
	h.offset = (u32)atomic_fetch_dec(&l->notice->to_fetch);
	h.count = l->order;
	h.handle = l->number;
	if (h.reply_requested)
		h.timeout = l->open;
	if (copy_to_user((void __user *)(uintptr_t)out, &h, sizeof(h)) ||
	    copy_to_user((void __user *)(uintptr_t)(out + sizeof(h)), l->notice->data + sizeof(h), h.size - sizeof(h)))
		st = STATUS_ACCESS_VIOLATION;
	gb_etw_notice_put(l->notice);
	kfree(l);
	return st;
}

static NTSTATUS registration_of(u64 handle, bool sender, struct gb_etw_registration **out)
{
	ACCESS_MASK granted = 0;
	PVOID body;
	NTSTATUS st = gb_ob_reference_by_handle((HANDLE)(uintptr_t)handle, gb_etw_registration_type, &body, &granted);

	if (st)
		return st;
	*out = body;
	if (!!(*out)->question != sender)
		st = STATUS_INVALID_HANDLE;
	else if (!(granted & TRACELOG_REGISTER_GUIDS))
		st = STATUS_ACCESS_DENIED;
	if (st)
		gb_ob_dereference(body);
	return st;
}

/* The header says who answers which question: the handle of the registration, and the number that came as the timeout. */
NTSTATUS gb_etw_send_answer(u64 in, u32 in_len)
{
	struct gb_etw_question *question = NULL;
	struct gb_etw_registration *reg;
	struct gb_etw_notice *n = NULL;
	unsigned long flags;
	bool taken = false;
	NTSTATUS st;

	st = gb_etw_notice_from_user(in, in_len, &n);
	if (st)
		return st;
	st = registration_of(n->h.handle, false, &reg);
	if (st)
		goto out;
	n->h.offset = 1;
	n->h.source_pid = gb_etw_cur_pid();
	spin_lock_irqsave(&questions_lock, flags);
	if (n->h.timeout < GB_ETW_OPEN_QUESTIONS)
		swap(question, reg->open[n->h.timeout]);
	if (question)
		taken = answer_locked(question, n);
	spin_unlock_irqrestore(&questions_lock, flags);
	gb_ob_dereference(reg);
	if (!question)
		st = STATUS_INVALID_PARAMETER;
	else if (!taken)
		st = STATUS_WMI_GUID_DISCONNECTED;
	question_put(question);
	if (taken)
		n = NULL;
out:
	gb_etw_notice_put(n);
	return st;
}

/* Input: the sender's handle and how many milliseconds to wait */
NTSTATUS gb_etw_receive_answer(u64 in, u32 in_len, u64 out, u32 out_len, u32 *ret)
{
	struct { u32 handle, timeout; } wanted;
	struct gb_etw_notice *n = NULL;
	struct gb_etw_registration *reg;
	struct gb_etw_question *question;
	s64 left;
	unsigned long flags;
	NTSTATUS st;
	int rc = 0;

	if (!in || in_len != sizeof(wanted))
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(&wanted, (const void __user *)(uintptr_t)in, sizeof(wanted)))
		return STATUS_ACCESS_VIOLATION;
	st = registration_of(wanted.handle, true, &reg);
	if (st)
		return st;
	question = reg->question;
	left = wanted.timeout == WAIT_FOREVER ? S64_MIN : -(s64)wanted.timeout * TICKS_PER_MS;
	gb_service_time_left(&left);
	if (left)
		rc = wait_event_interruptible_hrtimeout(question->come, !list_empty_careful(&question->answers) || gb_ke_is_unloading(),
							left == S64_MIN ? KTIME_MAX : ns_to_ktime(-left * 100));
	spin_lock_irqsave(&questions_lock, flags);
	n = list_first_entry_or_null(&question->answers, struct gb_etw_notice, node);
	if (n) {
		*ret = n->h.size;
		if (out && out_len >= n->h.size) {
			list_del_init(&n->node);
		} else {
			n = NULL;
			st = STATUS_BUFFER_TOO_SMALL;
		}
	} else {
		st = rc == -ERESTARTSYS ? STATUS_KERNEL_APC : STATUS_TIMEOUT;
	}
	spin_unlock_irqrestore(&questions_lock, flags);
	if (n && copy_to_user((void __user *)(uintptr_t)out, n->data, n->h.size))
		st = STATUS_ACCESS_VIOLATION;
	gb_etw_notice_put(n);
	gb_ob_dereference(reg);
	return st;
}
