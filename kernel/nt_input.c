// SPDX-License-Identifier: GPL-2.0-only
/*
 * Clean-room Ring-0 NT mouse & keyboard class devices (\Device\PointerClass0,
 * \Device\KeyboardClass0) delivering authentic MOUSE_INPUT_DATA (24 B) and
 * KEYBOARD_INPUT_DATA (12 B) packets to win32kbase.sys RawInputThread (RIM).
 */
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/list.h>
#include <linux/string.h>
#include <linux/ktime.h>

#include "nt_input.h"
#include "nt_exports.h"
#include "nt_file.h"
#include "nt_ke.h"
#include "nt_ob.h"
#include "nt_ps.h"
#include "driver_host.h"

/* Standard Windows device interface class GUIDs (ntddmou.h / ntddkbd.h) */
static const GUID gb_guid_deviface_mouse = {
	0x378de44cU, 0x56efU, 0x11d1U,
	{ 0xbc, 0x8c, 0x00, 0xa0, 0xc9, 0x14, 0x05, 0xdd }
};

static const GUID gb_guid_deviface_keyboard = {
	0x884b96c3U, 0x56efU, 0x11d1U,
	{ 0xbc, 0x8c, 0x00, 0xa0, 0xc9, 0x14, 0x05, 0xdd }
};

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
			if (buf && out_len > 0) {
				memset(buf, 0, out_len);
				info = out_len;
			}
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
			attrs.KeyRepeatMinimum.Rate = 2;
			attrs.KeyRepeatMinimum.Delay = 250;
			attrs.KeyRepeatMaximum.Rate = 30;
			attrs.KeyRepeatMaximum.Delay = 1000;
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
			if (buf && out_len > 0) {
				memset(buf, 0, out_len);
				info = out_len;
			}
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

int gb_input_inject(struct gb_input_event *ev)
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

struct gb_nt_devpropkey {
	GUID  fmtid;
	ULONG pid;
} __packed;

static void gb_input_set_utf16_prop(PDEVICE_OBJECT dev, const GUID *fmtid,
				    ULONG pid, ULONG prop_type,
				    const char *ascii, bool multi_sz)
{
	struct gb_nt_devpropkey key;
	WCHAR wide[128];
	int n;
	ULONG bytes;

	key.fmtid = *fmtid;
	key.pid = pid;
	n = gb_ascii_to_utf16(ascii, wide, ARRAY_SIZE(wide) - 2);
	if (n < 0)
		n = 0;
	wide[n] = 0;
	if (multi_sz) {
		wide[n + 1] = 0;
		bytes = (ULONG)((n + 2) * sizeof(WCHAR));
	} else {
		bytes = (ULONG)((n + 1) * sizeof(WCHAR));
	}
	gb_pnp_set_dev_prop(dev, &key, prop_type, bytes, wide);
}

static void gb_input_populate_props(struct gb_input_channel *ch, PDEVICE_OBJECT dev)
{
	/* DEVPKEY_Device_* fmtid: {a45c254e-df1c-4efd-8020-67d146a850e0} */
	static const GUID fmt_dev = {
		0xa45c254eU, 0xdf1cU, 0x4efdU,
		{ 0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0 }
	};
	/* DEVPKEY_Device_InstanceId fmtid: {78c34fc8-104a-4aca-9ea4-524d52996e57}, pid=256 */
	static const GUID fmt_inst = {
		0x78c34fc8U, 0x104aU, 0x4acaU,
		{ 0x9e, 0xa4, 0x52, 0x4d, 0x52, 0x99, 0x6e, 0x57 }
	};
	/* DEVPKEY_Device_ContainerId fmtid: {8c7ed206-3f8a-4827-b3ab-ae9e1faefc6c}, pid=2 */
	static const GUID fmt_cid = {
		0x8c7ed206U, 0x3f8aU, 0x4827U,
		{ 0xb3, 0xab, 0xae, 0x9e, 0x1f, 0xae, 0xfc, 0x6c }
	};
	/* DEVPKEY_Device_DevNodeStatus / ProblemCode / Parent: {4340a6c5-93fa-4706-972c-7b648008a5a7} */
	static const GUID fmt_status = {
		0x4340a6c5U, 0x93faU, 0x4706U,
		{ 0x97, 0x2c, 0x7b, 0x64, 0x80, 0x08, 0xa5, 0xa7 }
	};
	/* DEVPKEY_Device_IsPresent / PostInstallInProgress / IsRebootRequired: {540b947e-8b40-45bc-a8a2-6a0b894cbda2} */
	static const GUID fmt_present = {
		0x540b947eU, 0x8b40U, 0x45bcU,
		{ 0xa8, 0xa2, 0x6a, 0x0b, 0x89, 0x4c, 0xbd, 0xa2 }
	};
	/* DEVPKEY_DeviceContainer_InstallInProgress (9), InstallDate (100..102): {83da6326-97a6-4088-9453-a1923f573b29} */
	static const GUID fmt_install = {
		0x83da6326U, 0x97a6U, 0x4088U,
		{ 0x94, 0x53, 0xa1, 0x92, 0x3f, 0x57, 0x3b, 0x29 }
	};
	static const GUID base_cid = {
		0x00000000U, 0x0000U, 0x0000U,
		{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff }
	};
	static const GUID cls_mouse = {
		0x4d36e96fU, 0xe325U, 0x11ceU,
		{ 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 }
	};
	static const GUID cls_kbd = {
		0x4d36e96bU, 0xe325U, 0x11ceU,
		{ 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 }
	};
	struct gb_nt_devpropkey k;
	GUID cls = ch->is_mouse ? cls_mouse : cls_kbd;
	u32 status_val = 0x0180200AU;
	u32 problem_val = 0U;
	s8 present_val = -1; /* DEVPROP_TRUE */
	s8 false_val = 0;    /* DEVPROP_FALSE */
	u64 install_ft = (ktime_get_real_ns() / 100ULL) + 116444736000000000ULL;

	gb_input_set_utf16_prop(dev, &fmt_dev, 2U, 0x00000012U /* DEVPROP_TYPE_STRING */,
				ch->is_mouse ? "HID-compliant mouse" : "Standard PS/2 Keyboard",
				false);
	gb_input_set_utf16_prop(dev, &fmt_dev, 3U, 0x00002012U /* DEVPROP_TYPE_STRING_LIST */,
				ch->is_mouse ? "ROOT\\GLASSBONE_MOU" : "ROOT\\GLASSBONE_KBD",
				true);
	gb_input_set_utf16_prop(dev, &fmt_dev, 9U, 0x00000012U,
				ch->is_mouse ? "Mouse" : "Keyboard",
				false);
	k.fmtid = fmt_dev;
	k.pid = 10U;
	gb_pnp_set_dev_prop(dev, &k, 0x0000000DU /* DEVPROP_TYPE_GUID */,
			    sizeof(cls), &cls);
	gb_input_set_utf16_prop(dev, &fmt_dev, 14U, 0x00000012U,
				ch->is_mouse ? "HID-compliant mouse" : "Standard PS/2 Keyboard",
				false);
	gb_input_set_utf16_prop(dev, &fmt_dev, 16U, 0x00000012U,
				ch->is_mouse ? "\\Device\\PointerClass0" : "\\Device\\KeyboardClass0",
				false);
	gb_input_set_utf16_prop(dev, &fmt_dev, 24U, 0x00000012U, "ROOT", false);
	k.fmtid = fmt_dev;
	k.pid = 38U; /* BaseContainerId */
	gb_pnp_set_dev_prop(dev, &k, 0x0000000DU, sizeof(base_cid), (PVOID)&base_cid);
	k.fmtid = fmt_cid;
	k.pid = 2U; /* ContainerId */
	gb_pnp_set_dev_prop(dev, &k, 0x0000000DU, sizeof(base_cid), (PVOID)&base_cid);
	gb_input_set_utf16_prop(dev, &fmt_inst, 256U, 0x00000012U,
				ch->is_mouse ? "ROOT\\GLASSBONE_MOU\\0001" : "ROOT\\GLASSBONE_KBD\\0001",
				false);
	k.fmtid = fmt_status;
	k.pid = 2U;
	gb_pnp_set_dev_prop(dev, &k, 0x00000007U, sizeof(status_val), &status_val);
	k.pid = 3U;
	gb_pnp_set_dev_prop(dev, &k, 0x00000007U, sizeof(problem_val), &problem_val);
	gb_input_set_utf16_prop(dev, &fmt_status, 8U, 0x00000012U, "HTREE\\ROOT\\0", false);
	k.fmtid = fmt_present;
	k.pid = 5U;
	gb_pnp_set_dev_prop(dev, &k, 0x00000011U, sizeof(present_val), &present_val);
	k.pid = 13U; /* PostInstallInProgress */
	gb_pnp_set_dev_prop(dev, &k, 0x00000011U, sizeof(false_val), &false_val);
	k.pid = 16U; /* IsRebootRequired */
	gb_pnp_set_dev_prop(dev, &k, 0x00000011U, sizeof(false_val), &false_val);
	k.fmtid = fmt_install;
	k.pid = 9U; /* DeviceContainer_InstallInProgress */
	gb_pnp_set_dev_prop(dev, &k, 0x00000011U, sizeof(false_val), &false_val);
	k.pid = 100U; /* InstallDate */
	gb_pnp_set_dev_prop(dev, &k, 0x00000010U, sizeof(install_ft), &install_ft);
	k.pid = 101U; /* FirstInstallDate */
	gb_pnp_set_dev_prop(dev, &k, 0x00000010U, sizeof(install_ft), &install_ft);
	k.pid = 102U; /* LastArrivalDate */
	gb_pnp_set_dev_prop(dev, &k, 0x00000010U, sizeof(install_ft), &install_ft);
}

static void gb_input_populate_iface_props(struct gb_input_channel *ch,
					  const GUID *iface_guid,
					  const char *iface_link)
{
	static const GUID fmt_if = {
		0x026e516eU, 0xb814U, 0x414bU,
		{ 0x83, 0xcd, 0x85, 0x6d, 0x6f, 0xef, 0x48, 0x22 }
	};
	static const GUID fmt_inst = {
		0x78c34fc8U, 0x104aU, 0x4acaU,
		{ 0x9e, 0xa4, 0x52, 0x4d, 0x52, 0x99, 0x6e, 0x57 }
	};
	static const GUID fmt_cid = {
		0x8c7ed206U, 0x3f8aU, 0x4827U,
		{ 0xb3, 0xab, 0xae, 0x9e, 0x1f, 0xae, 0xfc, 0x6c }
	};
	static const GUID base_cid = {
		0x00000000U, 0x0000U, 0x0000U,
		{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff }
	};
	WCHAR link_w[160], inst_w[64];
	UNICODE_STRING us;
	struct gb_nt_devpropkey k;
	s8 enabled = -1;
	int n;

	n = gb_ascii_to_utf16(iface_link, link_w, ARRAY_SIZE(link_w) - 1);
	if (n <= 0)
		return;
	link_w[n] = 0;
	us.Buffer = link_w;
	us.Length = (USHORT)(n * sizeof(WCHAR));
	us.MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));

	k.fmtid = fmt_if;
	k.pid = 3U; /* Enabled */
	gb_pnp_set_iface_prop(&us, &k, 0x11U, sizeof(enabled), &enabled);
	k.pid = 4U; /* ClassGuid */
	gb_pnp_set_iface_prop(&us, &k, 0x0DU, sizeof(*iface_guid), (PVOID)iface_guid);

	k.fmtid = fmt_inst;
	k.pid = 256U;
	n = gb_ascii_to_utf16(ch->is_mouse ? "ROOT\\GLASSBONE_MOU\\0001" : "ROOT\\GLASSBONE_KBD\\0001",
			      inst_w, ARRAY_SIZE(inst_w) - 1);
	if (n > 0) {
		inst_w[n] = 0;
		gb_pnp_set_iface_prop(&us, &k, 0x12U, (ULONG)((n + 1) * sizeof(WCHAR)), inst_w);
	}
	k.fmtid = fmt_cid;
	k.pid = 2U;
	gb_pnp_set_iface_prop(&us, &k, 0x0DU, sizeof(base_cid), (PVOID)&base_cid);
}

static int gb_input_create_class_dev(struct gb_input_channel *ch,
				     const WCHAR *nt_dev_name,
				     ULONG dev_type,
				     const GUID *iface_guid,
				     const char *iface_link)
{
	UNICODE_STRING us;
	PDEVICE_OBJECT dev = NULL;
	NTSTATUS st;
	size_t nchars = 0;

	while (nt_dev_name[nchars])
		nchars++;
	us.Buffer = (WCHAR *)nt_dev_name;
	us.Length = (USHORT)(nchars * sizeof(WCHAR));
	us.MaximumLength = (USHORT)((nchars + 1) * sizeof(WCHAR));

	st = gb_host_register_device(gb_input_drv, 0, &us, dev_type, 0, 0, &dev);
	if (!NT_SUCCESS(st) || !dev)
		return -ENOMEM;

	dev->Flags |= 0x00000004U; /* DO_BUFFERED_IO */
	dev->Flags &= ~0x00000080U; /* clear DO_DEVICE_INITIALIZING */
	ch->dev_obj = dev;
	gb_input_populate_props(ch, dev);
	gb_input_populate_iface_props(ch, iface_guid, iface_link);

	st = gb_dev_iface_register_builtin(dev, iface_guid, iface_link);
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
	gb_kbd_ch.kbd_rate = 30;
	gb_kbd_ch.kbd_delay = 250;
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

	rc = gb_input_create_class_dev(
		&gb_mouse_ch, u"\\Device\\PointerClass0", FILE_DEVICE_MOUSE,
		&gb_guid_deviface_mouse,
		"\\??\\ROOT#GLASSBONE_MOU#0001#{378de44c-56ef-11d1-bc8c-00a0c91405dd}");
	if (rc)
		goto err_drv;

	rc = gb_input_create_class_dev(
		&gb_kbd_ch, u"\\Device\\KeyboardClass0", FILE_DEVICE_KEYBOARD,
		&gb_guid_deviface_keyboard,
		"\\??\\ROOT#GLASSBONE_KBD#0001#{884b96c3-56ef-11d1-bc8c-00a0c91405dd}");
	if (rc)
		goto err_mouse;

	WRITE_ONCE(gb_input_ready, true);
	pr_info("glassbone: Ring-0 input devices ready (\\Device\\PointerClass0, \\Device\\KeyboardClass0)\n");
	return 0;

err_mouse:
	gb_dev_iface_unregister_pdo(gb_mouse_ch.dev_obj);
	gb_host_unregister_device(gb_mouse_ch.dev_obj);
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

	gb_input_cancel_ch(&gb_mouse_ch, NULL);
	gb_input_cancel_ch(&gb_kbd_ch, NULL);

	if (gb_kbd_ch.dev_obj) {
		gb_dev_iface_unregister_pdo(gb_kbd_ch.dev_obj);
		gb_host_unregister_device(gb_kbd_ch.dev_obj);
		gb_kbd_ch.dev_obj = NULL;
	}
	if (gb_mouse_ch.dev_obj) {
		gb_dev_iface_unregister_pdo(gb_mouse_ch.dev_obj);
		gb_host_unregister_device(gb_mouse_ch.dev_obj);
		gb_mouse_ch.dev_obj = NULL;
	}
	kfree(gb_input_drv);
	gb_input_drv = NULL;
}
