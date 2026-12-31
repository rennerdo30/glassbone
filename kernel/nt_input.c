// SPDX-License-Identifier: GPL-2.0-only
/*
 * Clean-room Ring-0 NT mouse & keyboard class devices (\Device\PointerClass0,
 * \Device\KeyboardClass0) delivering authentic MOUSE_INPUT_DATA (24 B) and
 * KEYBOARD_INPUT_DATA (12 B) packets to win32kbase.sys RawInputThread (RIM).
 */
#include <linux/bitmap.h>
#include <linux/kernel.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/list.h>
#include <linux/string.h>
#include <linux/ktime.h>
#include <linux/workqueue.h>

#include "nt_cm.h"
#include "nt_devnode.h"
#include "nt_input.h"
#include "nt_exports.h"
#include "nt_file.h"
#include "nt_ke.h"
#include "nt_ob.h"
#include "nt_ps.h"
#include "driver_host.h"

/* Standard NT mouse/keyboard IOCTLs (ntddmou.h / ntddkbd.h) */
#define IOCTL_MOUSE_QUERY_ATTRIBUTES          0x000F0000U
#define IOCTL_KEYBOARD_QUERY_ATTRIBUTES       0x000B0000U
#define IOCTL_KEYBOARD_SET_TYPEMATIC          0x000B0004U
#define IOCTL_KEYBOARD_SET_INDICATORS         0x000B0008U
#define IOCTL_KEYBOARD_QUERY_TYPEMATIC        0x000B0020U
#define IOCTL_KEYBOARD_QUERY_INDICATORS       0x000B0040U
#define IOCTL_KEYBOARD_QUERY_INDICATOR_TRANS  0x000B0080U
#define IOCTL_KEYBOARD_QUERY_EXTENDED_ATTRS   0x000B0800U

#define FILE_DEVICE_KEYBOARD 0x0000000BU
#define FILE_DEVICE_MOUSE    0x0000000FU

#define GB_INPUT_RING_CAP 256U

/* Exact Windows x64 MOUSE_INPUT_DATA (24 bytes) */
struct gb_nt_mouse_input_data {
	USHORT UnitId;
	USHORT Flags;
	USHORT ButtonFlags;
	USHORT ButtonData;
	ULONG  RawButtons;
	LONG   LastX;
	LONG   LastY;
	ULONG  ExtraInformation;
} __packed;

/* Exact Windows x64 KEYBOARD_INPUT_DATA (12 bytes) */
struct gb_nt_kbd_input_data {
	USHORT UnitId;
	USHORT MakeCode;
	USHORT Flags;
	USHORT Reserved;
	ULONG  ExtraInformation;
} __packed;

/* Exact Windows x64 MOUSE_ATTRIBUTES (12 bytes) */
struct gb_nt_mouse_attrs {
	USHORT MouseIdentifier;
	USHORT NumberOfButtons;
	USHORT SampleRate;
	USHORT Pad;
	ULONG  InputDataQueueLength;
} __packed;

/* Exact Windows x64 KEYBOARD_TYPEMATIC_PARAMETERS (6 bytes) */
struct gb_nt_kbd_typematic {
	USHORT UnitId;
	USHORT Rate;
	USHORT Delay;
} __packed;

/* Exact Windows x64 KEYBOARD_ATTRIBUTES (28 bytes, ntddkbd.h) */
struct gb_nt_kbd_attrs {
	UCHAR  Type;
	UCHAR  Subtype;
	USHORT KeyboardMode;
	USHORT NumberOfFunctionKeys;
	USHORT NumberOfIndicators;
	USHORT NumberOfKeysTotal;
	USHORT Pad;
	ULONG  InputDataQueueLength;
	struct gb_nt_kbd_typematic KeyRepeatMinimum;
	struct gb_nt_kbd_typematic KeyRepeatMaximum;
} __packed;

/* Exact Windows x64 KEYBOARD_INDICATOR_PARAMETERS (4 bytes) */
struct gb_nt_kbd_indicators {
	USHORT UnitId;
	USHORT LedFlags;
} __packed;

struct gb_input_pending_read {
	struct list_head node;
	struct gb_driver_activity *activity;
	PETHREAD         thread;      /* referenced */
	PVOID            file_obj;    /* referenced through completion */
	PVOID            event_obj;   /* referenced KEVENT or NULL */
	PVOID            apc_routine;
	PVOID            apc_context;
	PIO_STATUS_BLOCK iosb;
	PVOID            buffer;
	ULONG            length;
};

struct gb_input_channel {
	spinlock_t       lock;
	PDEVICE_OBJECT   dev_obj;
	bool             is_mouse;
	struct list_head pending_reads;
	u32              head;
	u32              tail;
	u32              count;
	union {
		struct gb_nt_mouse_input_data mouse[GB_INPUT_RING_CAP];
		struct gb_nt_kbd_input_data   kbd[GB_INPUT_RING_CAP];
	} ring;
	u16              kbd_leds;
	u16              kbd_rate;
	u16              kbd_delay;
};

static DRIVER_OBJECT *gb_input_drv;
static struct gb_input_channel gb_mouse_ch;
static struct gb_input_channel gb_kbd_ch;
static bool gb_input_ready;

/* How often a keyboard can send a key that is held, in keys per second, and after how many milliseconds it begins */
#define RATE_LEAST   2U
#define RATE_MOST    30U
#define DELAY_LEAST  250U
#define DELAY_MOST   1000U

#define MAKE_CODES   0x80U
#define KEY_NUMBERS  (4 * MAKE_CODES) /* with the prefixes E0 and E1 */

static void key_again(struct work_struct *work);

/*
 * What is down. A real keyboard sends the last key again and again until it comes up, and win32k knows from this that a key is held.
 * The mutex keeps the order: nothing may follow the end of a key.
 */
static struct {
	struct mutex order;
	const void *from; /* who sent the last event */
	DECLARE_BITMAP(keys, KEY_NUMBERS);
	USHORT buttons; /* as the bits that press them */
	struct gb_input_event last;
	bool repeats;
	struct delayed_work again;
} held = {
	.order = __MUTEX_INITIALIZER(held.order),
	.again = __DELAYED_WORK_INITIALIZER(held.again, key_again, 0),
};

static struct gb_input_channel *gb_input_ch_for_dev(PDEVICE_OBJECT dev)
{
	if (!READ_ONCE(gb_input_ready) || !dev)
		return NULL;
	if (dev == gb_mouse_ch.dev_obj)
		return &gb_mouse_ch;
	if (dev == gb_kbd_ch.dev_obj)
		return &gb_kbd_ch;
	return NULL;
}

bool gb_input_is_device(PDEVICE_OBJECT dev)
{
	return gb_input_ch_for_dev(dev) != NULL;
}

int gb_input_device_kind(PDEVICE_OBJECT dev)
{
	struct gb_input_channel *ch = gb_input_ch_for_dev(dev);

	if (!ch)
		return 0;
	return ch->is_mouse ? 1 : 2;
}

static NTSTATUS NTAPI gb_input_dispatch_create_close(PDEVICE_OBJECT dev, PIRP irp)
{
	(void)dev;
	if (irp) {
		irp->IoStatus.Status = STATUS_SUCCESS;
		irp->IoStatus.Information = 0;
		gb_nt_complete_request(irp, IO_NO_INCREMENT);
	}
	return STATUS_SUCCESS;
}

/* Windows DEVICE_RELATIONS with a single target PDO (16 bytes on x64). */
struct gb_nt_device_relations_1 {
	ULONG          Count;
	ULONG          Pad;
	PDEVICE_OBJECT Objects[1];
};

static NTSTATUS NTAPI gb_input_dispatch_pnp(PDEVICE_OBJECT dev, PIRP irp)
{
	PIO_STACK_LOCATION sl;
	NTSTATUS st;

	if (!irp || !irp->Tail.CurrentStackLocation)
		return STATUS_INVALID_PARAMETER;

	sl = irp->Tail.CurrentStackLocation;
	st = irp->IoStatus.Status;

	if (sl->MinorFunction == 0x07 /* IRP_MN_QUERY_DEVICE_RELATIONS */) {
		ULONG rel_type = *(const ULONG *)&sl->Parameters;

		if (rel_type == 4U /* TargetDeviceRelation */) {
			struct gb_nt_device_relations_1 *rel =
				gb_nt_pool_alloc(sizeof(*rel), 0x706E5047U /* 'GPnp' */, true);

			if (!rel) {
				st = STATUS_INSUFFICIENT_RESOURCES;
				irp->IoStatus.Information = 0;
			} else {
				rel->Count = 1;
				rel->Objects[0] = dev;
				/*
				 * Per WDK IRP_MN_QUERY_DEVICE_RELATIONS (TargetDeviceRelation),
				 * the PDO MUST take an Object Manager reference on each returned
				 * DEVICE_OBJECT; callers (e.g. win32kbase RIM) release it with
				 * ObfDereferenceObject(pdo).
				 */
				if (dev)
					gb_ob_reference(dev);
				st = STATUS_SUCCESS;
				irp->IoStatus.Information = (ULONG_PTR)rel;
			}
		}
	}

	irp->IoStatus.Status = st;
	gb_nt_complete_request(irp, IO_NO_INCREMENT);
	return st;
}

static NTSTATUS NTAPI gb_input_dispatch_ioctl(PDEVICE_OBJECT dev, PIRP irp)
{
	struct gb_input_channel *ch = gb_input_ch_for_dev(dev);
	PIO_STACK_LOCATION sl;
	ULONG code, out_len, in_len;
	PVOID buf;
	NTSTATUS st = STATUS_SUCCESS;
	ULONG_PTR info = 0;

	if (!irp || !irp->Tail.CurrentStackLocation)
		return STATUS_INVALID_PARAMETER;
	sl = irp->Tail.CurrentStackLocation;
	code = sl->Parameters.DeviceIoControl.IoControlCode;
	out_len = sl->Parameters.DeviceIoControl.OutputBufferLength;
	in_len = sl->Parameters.DeviceIoControl.InputBufferLength;
	buf = irp->AssociatedIrp.SystemBuffer ? irp->AssociatedIrp.SystemBuffer : irp->UserBuffer;

	if (!ch) {
		st = STATUS_NO_SUCH_DEVICE;
		goto complete;
	}

	if (ch->is_mouse) {
		switch (code) {
		case IOCTL_MOUSE_QUERY_ATTRIBUTES: {
			struct gb_nt_mouse_attrs attrs;

			if (!buf || out_len < sizeof(attrs)) {
				st = STATUS_BUFFER_TOO_SMALL;
				break;
			}
			memset(&attrs, 0, sizeof(attrs));
			attrs.MouseIdentifier = 0x0082; /* WHEELMOUSE | I8042 */
			attrs.NumberOfButtons = 5;
			attrs.SampleRate = 100;
			attrs.InputDataQueueLength = GB_INPUT_RING_CAP;
			memcpy(buf, &attrs, sizeof(attrs));
			info = sizeof(attrs);
			break;
		}
		default:
			st = STATUS_INVALID_DEVICE_REQUEST;
			break;
		}
	} else {
		switch (code) {
		case IOCTL_KEYBOARD_QUERY_ATTRIBUTES: {
			struct gb_nt_kbd_attrs attrs;

			if (!buf || out_len < sizeof(attrs)) {
				st = STATUS_BUFFER_TOO_SMALL;
				break;
			}
			memset(&attrs, 0, sizeof(attrs));
			attrs.Type = 4;            /* Enhanced 101/102-key */
			attrs.Subtype = 0;
			attrs.KeyboardMode = 1;    /* PS/2 Set-1 scancodes */
			attrs.NumberOfFunctionKeys = 12;
			attrs.NumberOfIndicators = 3;
			attrs.NumberOfKeysTotal = 104;
			attrs.InputDataQueueLength = GB_INPUT_RING_CAP;
			attrs.KeyRepeatMinimum.Rate = RATE_LEAST;
			attrs.KeyRepeatMinimum.Delay = DELAY_LEAST;
			attrs.KeyRepeatMaximum.Rate = RATE_MOST;
			attrs.KeyRepeatMaximum.Delay = DELAY_MOST;
			memcpy(buf, &attrs, sizeof(attrs));
			info = sizeof(attrs);
			break;
		}
		case IOCTL_KEYBOARD_QUERY_INDICATORS: {
			struct gb_nt_kbd_indicators ind;

			if (!buf || out_len < sizeof(ind)) {
				st = STATUS_BUFFER_TOO_SMALL;
				break;
			}
			ind.UnitId = 0;
			ind.LedFlags = READ_ONCE(ch->kbd_leds);
			memcpy(buf, &ind, sizeof(ind));
			info = sizeof(ind);
			break;
		}
		case IOCTL_KEYBOARD_SET_INDICATORS:
			if (buf && in_len >= sizeof(struct gb_nt_kbd_indicators)) {
				const struct gb_nt_kbd_indicators *ind = buf;

				WRITE_ONCE(ch->kbd_leds, ind->LedFlags);
			}
			break;
		case IOCTL_KEYBOARD_QUERY_TYPEMATIC: {
			struct gb_nt_kbd_typematic tm;

			if (!buf || out_len < sizeof(tm)) {
				st = STATUS_BUFFER_TOO_SMALL;
				break;
			}
			tm.UnitId = 0;
			tm.Rate = READ_ONCE(ch->kbd_rate);
			tm.Delay = READ_ONCE(ch->kbd_delay);
			memcpy(buf, &tm, sizeof(tm));
			info = sizeof(tm);
			break;
		}
		case IOCTL_KEYBOARD_SET_TYPEMATIC:
			if (buf && in_len >= sizeof(struct gb_nt_kbd_typematic)) {
				const struct gb_nt_kbd_typematic *tm = buf;

				WRITE_ONCE(ch->kbd_rate, tm->Rate);
				WRITE_ONCE(ch->kbd_delay, tm->Delay);
			}
			break;
		default:
			st = STATUS_INVALID_DEVICE_REQUEST;
			break;
		}
	}

complete:
	irp->IoStatus.Status = st;
	irp->IoStatus.Information = info;
	gb_nt_complete_request(irp, IO_NO_INCREMENT);
	return st;
}

static void gb_input_release_read(struct gb_input_pending_read *pr)
{
	if (pr->event_obj)
		gb_ob_dereference(pr->event_obj);
	if (pr->thread)
		gb_ps_dereference(pr->thread);
	gb_ob_dereference(pr->file_obj);
	kfree(pr);
}

static void gb_input_complete_read(struct gb_input_pending_read *pr,
				   NTSTATUS st, ULONG_PTR info, struct gb_driver_scope *scope)
{
	if (pr->iosb) {
		pr->iosb->Status = st;
		pr->iosb->Information = info;
	}
	if (pr->event_obj)
		gb_ke_set_event((PKEVENT)pr->event_obj);
	if (pr->apc_routine && pr->thread)
		gb_ke_queue_io_apc(pr->thread, pr->apc_routine, pr->apc_context,
				   pr->iosb, pr->activity);
	gb_driver_scope_leave(scope);
	gb_input_release_read(pr);
}

NTSTATUS gb_input_read_file(PDEVICE_OBJECT dev, PVOID file_obj,
			    HANDLE event_h, PVOID apc_routine, PVOID apc_context,
			    PIO_STATUS_BLOCK iosb, PVOID buffer, ULONG length, PVOID source)
{
	struct gb_input_channel *ch = gb_input_ch_for_dev(dev);
	const size_t pkt_sz = (ch && ch->is_mouse) ?
		sizeof(struct gb_nt_mouse_input_data) :
		sizeof(struct gb_nt_kbd_input_data);
	struct gb_input_pending_read *pr;
	struct gb_driver_activity *activity;
	PVOID event_obj = NULL;
	PETHREAD cur;
	unsigned long flags;
	size_t copied = 0;

	if (!ch || !file_obj || gb_file_open_device(file_obj) != dev)
		return STATUS_INVALID_HANDLE;
	if (!buffer || length < pkt_sz)
		return STATUS_BUFFER_TOO_SMALL;
	activity = gb_driver_activity_get(source, apc_routine);
	if (!activity)
		return STATUS_INSUFFICIENT_RESOURCES;

	if (event_h) {
		if (!NT_SUCCESS(gb_ob_reference_by_handle(event_h, gb_ke_event_type,
							  &event_obj, NULL)))
			event_obj = NULL;
	}

	cur = gb_ps_current_thread();

	if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: input_read(%s len=%u apc=%px ctx=%px queued=%u)\n",
			ch->is_mouse ? "mouse" : "kbd", length, apc_routine, apc_context,
			ch->count);

	spin_lock_irqsave(&ch->lock, flags);
	/* The handle owner marks cleanup before it takes this same lock to
	 * detach reads. Either cancellation finds us or we reject the read
	 * before touching the channel, event, or caller's output buffer.
	 */
	if (!READ_ONCE(gb_input_ready) || gb_file_cleanup_started(file_obj)) {
		spin_unlock_irqrestore(&ch->lock, flags);
		gb_driver_activity_put(activity);
		if (event_obj)
			gb_ob_dereference(event_obj);
		return STATUS_INVALID_HANDLE;
	}
	if (ch->count > 0) {
		u32 max_pkts = length / (u32)pkt_sz;
		u32 n = min(ch->count, max_pkts);
		u8 *dst = buffer;
		u32 i;

		for (i = 0; i < n; i++) {
			if (ch->is_mouse)
				memcpy(dst + i * pkt_sz, &ch->ring.mouse[ch->head], pkt_sz);
			else
				memcpy(dst + i * pkt_sz, &ch->ring.kbd[ch->head], pkt_sz);
			ch->head = (ch->head + 1) % GB_INPUT_RING_CAP;
			ch->count--;
		}
		copied = (size_t)n * pkt_sz;
		spin_unlock_irqrestore(&ch->lock, flags);

		if (event_obj)
			gb_ke_reset_event((PKEVENT)event_obj);
		if (iosb) {
			iosb->Status = STATUS_SUCCESS;
			iosb->Information = copied;
		}
		if (event_obj) {
			gb_ke_set_event((PKEVENT)event_obj);
			gb_ob_dereference(event_obj);
		}
		if (apc_routine && cur)
			gb_ke_queue_io_apc(cur, apc_routine, apc_context,
					   iosb, activity);
		gb_driver_activity_put(activity);
		return STATUS_PENDING;
	}

	pr = kzalloc(sizeof(*pr), GFP_ATOMIC);
	if (!pr) {
		spin_unlock_irqrestore(&ch->lock, flags);
		gb_driver_activity_put(activity);
		if (event_obj)
			gb_ob_dereference(event_obj);
		return STATUS_INSUFFICIENT_RESOURCES;
	}
	if (cur && gb_ps_reference(cur))
		pr->thread = cur;
	if (event_obj)
		gb_ke_reset_event((PKEVENT)event_obj);
	gb_ob_reference(file_obj);
	pr->activity = activity;
	pr->file_obj = file_obj;
	pr->event_obj = event_obj;
	pr->apc_routine = apc_routine;
	pr->apc_context = apc_context;
	pr->iosb = iosb;
	pr->buffer = buffer;
	pr->length = length;
	list_add_tail(&pr->node, &ch->pending_reads);
	spin_unlock_irqrestore(&ch->lock, flags);
	return STATUS_PENDING;
}

static void gb_input_cancel_ch(struct gb_input_channel *ch, PVOID file_obj)
{
	LIST_HEAD(cancel_list);
	struct gb_input_pending_read *pr, *tmp;
	unsigned long flags;

	spin_lock_irqsave(&ch->lock, flags);
	list_for_each_entry_safe(pr, tmp, &ch->pending_reads, node) {
		if (!file_obj || pr->file_obj == file_obj)
			list_move_tail(&pr->node, &cancel_list);
	}
	spin_unlock_irqrestore(&ch->lock, flags);

	list_for_each_entry_safe(pr, tmp, &cancel_list, node) {
		struct gb_driver_scope scope;

		list_del(&pr->node);
		if (gb_driver_activity_enter(&scope, pr->activity))
			gb_input_complete_read(pr, STATUS_CANCELLED, 0, &scope);
		else
			gb_input_release_read(pr);
	}
}

void gb_input_cancel_file(PVOID file_obj)
{
	if (!READ_ONCE(gb_input_ready) || !file_obj)
		return;
	gb_input_cancel_ch(&gb_mouse_ch, file_obj);
	gb_input_cancel_ch(&gb_kbd_ch, file_obj);
}

static int deliver(struct gb_input_event *ev)
{
	struct gb_input_channel *ch;
	struct gb_input_pending_read *pr = NULL;
	struct gb_driver_scope scope;
	struct gb_nt_mouse_input_data mpkt;
	struct gb_nt_kbd_input_data kpkt;
	const void *pkt;
	size_t pkt_sz;
	unsigned long flags;

	if (!READ_ONCE(gb_input_ready) || !ev)
		return -ENODEV;

	if (ev->kind == GB_INPUT_KIND_MOUSE) {
		ch = &gb_mouse_ch;
		memset(&mpkt, 0, sizeof(mpkt));
		mpkt.UnitId = 0;
		mpkt.Flags = ev->flags;
		mpkt.ButtonFlags = ev->button_flags;
		mpkt.ButtonData = (USHORT)ev->button_data;
		mpkt.LastX = ev->dx;
		mpkt.LastY = ev->dy;
		pkt = &mpkt;
		pkt_sz = sizeof(mpkt);
	} else if (ev->kind == GB_INPUT_KIND_KEYBOARD) {
		ch = &gb_kbd_ch;
		memset(&kpkt, 0, sizeof(kpkt));
		kpkt.UnitId = 0;
		kpkt.MakeCode = ev->make_code;
		kpkt.Flags = ev->flags;
		pkt = &kpkt;
		pkt_sz = sizeof(kpkt);
	} else {
		return -EINVAL;
	}

	ev->delivered = 0;

retry:
	spin_lock_irqsave(&ch->lock, flags);
	if (!READ_ONCE(gb_input_ready)) {
		spin_unlock_irqrestore(&ch->lock, flags);
		return -ENODEV;
	}
	if (!list_empty(&ch->pending_reads)) {
		pr = list_first_entry(&ch->pending_reads, struct gb_input_pending_read, node);
		list_del(&pr->node);
		/* A failed initialization can retire an image despite pending
		 * reads. Never touch that image's buffer, IOSB or APC routine.
		 */
		if (!gb_driver_activity_enter(&scope, pr->activity)) {
			spin_unlock_irqrestore(&ch->lock, flags);
			gb_input_release_read(pr);
			pr = NULL;
			goto retry;
		}
		memcpy(pr->buffer, pkt, pkt_sz);
		ev->delivered = 1;
	} else {
		if (ch->count == GB_INPUT_RING_CAP) {
			/* Drop oldest packet to keep input responsive */
			ch->head = (ch->head + 1) % GB_INPUT_RING_CAP;
			ch->count--;
		}
		if (ch->is_mouse)
			ch->ring.mouse[ch->tail] = mpkt;
		else
			ch->ring.kbd[ch->tail] = kpkt;
		ch->tail = (ch->tail + 1) % GB_INPUT_RING_CAP;
		ch->count++;
	}
	spin_unlock_irqrestore(&ch->lock, flags);

	if (pr)
		gb_input_complete_read(pr, STATUS_SUCCESS, pkt_sz, &scope);
	return 0;
}

static u32 key_number(const struct gb_input_event *ev)
{
	return (ev->make_code % MAKE_CODES) + MAKE_CODES * ((ev->flags & (GB_KEY_E0 | GB_KEY_E1)) / GB_KEY_E0);
}

static void send_again_in(u32 ms)
{
	mod_delayed_work(system_highpri_wq, &held.again, msecs_to_jiffies(ms));
}

static void key_again(struct work_struct *work)
{
	(void)work;
	mutex_lock(&held.order);
	if (held.repeats) {
		/* A keyboard does not fill the queue of somebody who does not listen. */
		if (!READ_ONCE(gb_kbd_ch.count))
			deliver(&held.last);
		send_again_in(MSEC_PER_SEC / clamp_t(u32, READ_ONCE(gb_kbd_ch.kbd_rate), RATE_LEAST, RATE_MOST));
	}
	mutex_unlock(&held.order);
}

static void note_key(const struct gb_input_event *ev)
{
	const u32 key = key_number(ev);

	if (!(ev->flags & GB_KEY_BREAK)) {
		__set_bit(key, held.keys);
		held.last = *ev;
		held.repeats = !(ev->flags & GB_KEY_E1); /* the Pause key comes only once */
		send_again_in(clamp_t(u32, READ_ONCE(gb_kbd_ch.kbd_delay), DELAY_LEAST, DELAY_MOST));
		return;
	}
	__clear_bit(key, held.keys);
	if (key_number(&held.last) == key)
		held.repeats = false;
}

#define PRESSING (GB_MOUSE_LEFT_BUTTON_DOWN | GB_MOUSE_RIGHT_BUTTON_DOWN | GB_MOUSE_MIDDLE_BUTTON_DOWN | GB_MOUSE_BUTTON_4_DOWN | \
		  GB_MOUSE_BUTTON_5_DOWN)

static void note_buttons(const struct gb_input_event *ev)
{
	held.buttons |= ev->button_flags & PRESSING;
	held.buttons &= ~((ev->button_flags >> 1) & PRESSING); /* the bit that releases a button is the next one */
}

int gb_input_inject(struct gb_input_event *ev, const void *from)
{
	int rc;

	mutex_lock(&held.order);
	rc = deliver(ev);
	if (!rc) {
		held.from = from;
		if (ev->kind == GB_INPUT_KIND_KEYBOARD)
			note_key(ev);
		else
			note_buttons(ev);
	}
	mutex_unlock(&held.order);
	return rc;
}

void gb_input_release(const void *from)
{
	unsigned int key;

	mutex_lock(&held.order);
	if (held.from == from) {
		held.from = NULL;
		held.repeats = false;
		for_each_set_bit(key, held.keys, KEY_NUMBERS) {
			struct gb_input_event up = {
				.kind = GB_INPUT_KIND_KEYBOARD,
				.make_code = key % MAKE_CODES,
				.flags = GB_KEY_BREAK | key / MAKE_CODES * GB_KEY_E0,
			};

			deliver(&up);
		}
		bitmap_zero(held.keys, KEY_NUMBERS);
		if (held.buttons) {
			struct gb_input_event up = { .kind = GB_INPUT_KIND_MOUSE, .button_flags = held.buttons << 1 };

			deliver(&up);
		}
		held.buttons = 0;
	}
	mutex_unlock(&held.order);
}

u32 gb_input_locks(void)
{
	return READ_ONCE(gb_kbd_ch.kbd_leds) & (GB_LOCK_SCROLL | GB_LOCK_NUM | GB_LOCK_CAPS);
}

#define GB_INPUT_CLASS(first) { first, 0xe325U, 0x11ceU, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } }

static const struct gb_devnode_own gb_input_mouse = {
	.name = "HID-compliant mouse",
	.id = "ROOT\\GLASSBONE_MOU",
	.class_name = "Mouse",
	.class_guid = GB_INPUT_CLASS(0x4d36e96fU),
	.nt_name = "\\Device\\PointerClass0",
	.interfaces = (const struct gb_devnode_interface[]){ { { 0x378de44cU, 0x56efU, 0x11d1U, { 0xbc, 0x8c, 0x00, 0xa0, 0xc9, 0x14, 0x05, 0xdd } } } },
	.interface_count = 1,
};

static const struct gb_devnode_own gb_input_keyboard = {
	.name = "Standard PS/2 Keyboard",
	.id = "ROOT\\GLASSBONE_KBD",
	.class_name = "Keyboard",
	.class_guid = GB_INPUT_CLASS(0x4d36e96bU),
	.nt_name = "\\Device\\KeyboardClass0",
	.interfaces = (const struct gb_devnode_interface[]){ { { 0x884b96c3U, 0x56efU, 0x11d1U, { 0xbc, 0x8c, 0x00, 0xa0, 0xc9, 0x14, 0x05, 0xdd } } } },
	.interface_count = 1,
	.traits = GB_DEVNODE_STAYS_ON,
};

#define DEVICE_MAP       "\\REGISTRY\\MACHINE\\HARDWARE\\DEVICEMAP\\"
#define MOUSE_SERVICE    L"\\REGISTRY\\MACHINE\\SYSTEM\\ControlSet001\\Services\\mouclass"
#define KEYBOARD_SERVICE L"\\REGISTRY\\MACHINE\\SYSTEM\\ControlSet001\\Services\\kbdclass"

static int gb_input_create_class_dev(struct gb_input_channel *ch,
				     ULONG dev_type,
				     const struct gb_devnode_own *own)
{
	WCHAR wide[64];
	UNICODE_STRING us = { .Buffer = wide };
	PDEVICE_OBJECT dev = NULL;
	NTSTATUS st;

	us.Length = (USHORT)(gb_ascii_to_utf16(own->nt_name, wide, ARRAY_SIZE(wide)) * sizeof(WCHAR));
	us.MaximumLength = us.Length + sizeof(WCHAR);

	st = gb_host_register_device(gb_input_drv, 0, &us, dev_type, 0, 0, &dev);
	if (!NT_SUCCESS(st) || !dev)
		return -ENOMEM;

	dev->Flags |= 0x00000004U; /* DO_BUFFERED_IO */
	dev->Flags &= ~0x00000080U; /* clear DO_DEVICE_INITIALIZING */
	ch->dev_obj = dev;
	/* Which driver has the device: programs without setup functions look here for the mouse and the keyboard. */
	gb_cm_put_hardware(ch->is_mouse ? DEVICE_MAP "PointerClass" : DEVICE_MAP "KeyboardClass", own->nt_name, GB_REG_SZ,
			   ch->is_mouse ? MOUSE_SERVICE : KEYBOARD_SERVICE, ch->is_mouse ? sizeof(MOUSE_SERVICE) : sizeof(KEYBOARD_SERVICE));
	st = gb_devnode_make_own(dev, own);
	if (!NT_SUCCESS(st)) {
		gb_host_unregister_device(dev);
		ch->dev_obj = NULL;
		return -ENOMEM;
	}
	return 0;
}

int gb_input_init(void)
{
	int rc;
	u32 i;

	BUILD_BUG_ON(sizeof(struct gb_nt_mouse_input_data) != 24);
	BUILD_BUG_ON(sizeof(struct gb_nt_kbd_input_data) != 12);
	BUILD_BUG_ON(sizeof(struct gb_nt_mouse_attrs) != 12);
	BUILD_BUG_ON(sizeof(struct gb_nt_kbd_attrs) != 28);
	BUILD_BUG_ON(sizeof(struct gb_nt_kbd_typematic) != 6);
	BUILD_BUG_ON(sizeof(struct gb_nt_kbd_indicators) != 4);

	spin_lock_init(&gb_mouse_ch.lock);
	INIT_LIST_HEAD(&gb_mouse_ch.pending_reads);
	gb_mouse_ch.is_mouse = true;
	gb_mouse_ch.head = gb_mouse_ch.tail = gb_mouse_ch.count = 0;
	gb_mouse_ch.dev_obj = NULL;

	spin_lock_init(&gb_kbd_ch.lock);
	INIT_LIST_HEAD(&gb_kbd_ch.pending_reads);
	gb_kbd_ch.is_mouse = false;
	gb_kbd_ch.head = gb_kbd_ch.tail = gb_kbd_ch.count = 0;
	gb_kbd_ch.kbd_leds = 0;
	gb_kbd_ch.kbd_rate = RATE_MOST;
	gb_kbd_ch.kbd_delay = DELAY_LEAST;
	gb_kbd_ch.dev_obj = NULL;

	gb_input_drv = kzalloc(sizeof(*gb_input_drv), GFP_KERNEL);
	if (!gb_input_drv)
		return -ENOMEM;
	gb_input_drv->Type = 4; /* IO_TYPE_DRIVER */
	gb_input_drv->Size = sizeof(*gb_input_drv);
	for (i = 0; i <= 27; i++)
		gb_input_drv->MajorFunction[i] = gb_input_dispatch_create_close;
	gb_input_drv->MajorFunction[14] = gb_input_dispatch_ioctl; /* IRP_MJ_DEVICE_CONTROL */
	gb_input_drv->MajorFunction[27] = gb_input_dispatch_pnp;   /* IRP_MJ_PNP */

	rc = gb_input_create_class_dev(&gb_mouse_ch, FILE_DEVICE_MOUSE, &gb_input_mouse);
	if (rc)
		goto err_drv;

	rc = gb_input_create_class_dev(&gb_kbd_ch, FILE_DEVICE_KEYBOARD, &gb_input_keyboard);
	if (rc)
		goto err_mouse;

	WRITE_ONCE(gb_input_ready, true);
	pr_info("glassbone: Ring-0 input devices ready (\\Device\\PointerClass0, \\Device\\KeyboardClass0)\n");
	return 0;

err_mouse:
	gb_devnode_end_own(gb_mouse_ch.dev_obj, &gb_input_mouse);
	gb_mouse_ch.dev_obj = NULL;
err_drv:
	kfree(gb_input_drv);
	gb_input_drv = NULL;
	return rc;
}

void gb_input_exit(void)
{
	if (!READ_ONCE(gb_input_ready))
		return;
	WRITE_ONCE(gb_input_ready, false);
	mutex_lock(&held.order);
	held.repeats = false;
	mutex_unlock(&held.order);
	cancel_delayed_work_sync(&held.again);

	gb_input_cancel_ch(&gb_mouse_ch, NULL);
	gb_input_cancel_ch(&gb_kbd_ch, NULL);

	if (gb_kbd_ch.dev_obj) {
		gb_devnode_end_own(gb_kbd_ch.dev_obj, &gb_input_keyboard);
		gb_kbd_ch.dev_obj = NULL;
	}
	if (gb_mouse_ch.dev_obj) {
		gb_devnode_end_own(gb_mouse_ch.dev_obj, &gb_input_mouse);
		gb_mouse_ch.dev_obj = NULL;
	}
	kfree(gb_input_drv);
	gb_input_drv = NULL;
}
