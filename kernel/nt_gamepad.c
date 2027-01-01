// SPDX-License-Identifier: GPL-2.0-only
/*
 * Gamepads.
 *
 * Every gamepad that Linux knows, whatever it is connected with, is an Xbox 360 controller for Windows, because that is what games
 * expect: Microsoft's own driver, xusb22.sys, makes a device for XInput and one for DirectInput from it. So what is built here is only the
 * hardware, a USB bus with such controllers on it. What they say and hear on the wire is public knowledge, for instance from Linux'
 * xpad.c and ViGEmBus. Which button is which is in nt_pad_rules.h.
 *
 * A controller says something when something has changed, each time as the answer to a request that waits for it.
 */
#include <linux/input.h>
#include <linux/kernel.h>
#include <linux/kref.h>
#include <linux/ktime.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/unaligned.h>
#include <linux/workqueue.h>

#include "driver_host.h"
#include "nt_devnode.h"
#include "nt_exports.h"
#include "nt_exports_internal.h"
#include "nt_gamepad.h"
#include "nt_ob.h"
#include "nt_pad_rules.h"
#include "nt_pnp.h"
#include "nt_worker.h"

#define STATUS_DEVICE_NOT_CONNECTED ((NTSTATUS)0xC000009DL)
#define DEVICE_TYPE_UNKNOWN 0x22U
#define POOL_TAG        0x64615047U /* "GPad" */
#define MOST_PADS       8U
#define MOST_MESSAGES   16U
#define TEXT_CHARS      64U

/* ---- What is on the wire ---- */

static const u8 device_descriptor[] = {
	0x12, 0x01, 0x00, 0x02, 0xFF, 0xFF, 0xFF, 0x08, 0x5E, 0x04, 0x8E, 0x02, 0x14, 0x01, 0x01, 0x02, 0x03, 0x01,
};

static const u8 configuration[] = {
	0x09, 0x02, 0x99, 0x00, 0x04, 0x01, 0x00, 0xA0, 0xFA,
	/* The buttons and motors */
	0x09, 0x04, 0x00, 0x00, 0x02, 0xFF, 0x5D, 0x01, 0x00,
	0x11, 0x21, 0x00, 0x01, 0x01, 0x25, 0x81, 0x14, 0x00, 0x00, 0x00, 0x00, 0x13, 0x01, 0x08, 0x00, 0x00,
	0x07, 0x05, 0x81, 0x03, 0x20, 0x00, 0x04,
	0x07, 0x05, 0x01, 0x03, 0x20, 0x00, 0x08,
	/* A headset */
	0x09, 0x04, 0x01, 0x00, 0x04, 0xFF, 0x5D, 0x03, 0x00,
	0x1B, 0x21, 0x00, 0x01, 0x01, 0x01, 0x82, 0x40, 0x01, 0x02, 0x20, 0x16, 0x83, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x16, 0x03, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00,
	0x07, 0x05, 0x82, 0x03, 0x20, 0x00, 0x02,
	0x07, 0x05, 0x02, 0x03, 0x20, 0x00, 0x04,
	0x07, 0x05, 0x83, 0x03, 0x20, 0x00, 0x40,
	0x07, 0x05, 0x03, 0x03, 0x20, 0x00, 0x10,
	/* A keyboard below the controller */
	0x09, 0x04, 0x02, 0x00, 0x01, 0xFF, 0x5D, 0x02, 0x00,
	0x09, 0x21, 0x00, 0x01, 0x01, 0x22, 0x84, 0x07, 0x00,
	0x07, 0x05, 0x84, 0x03, 0x20, 0x00, 0x10,
	/* Security, which a PC does not ask for */
	0x09, 0x04, 0x03, 0x00, 0x00, 0xFF, 0xFD, 0x13, 0x04,
	0x06, 0x41, 0x00, 0x01, 0x01, 0x03,
};
static_assert(sizeof(configuration) == 0x99);

#define DESCRIPTOR_DEVICE        1U
#define DESCRIPTOR_CONFIGURATION 2U
#define DESCRIPTOR_STRING        3U
#define DESCRIPTOR_INTERFACE     4U
#define DESCRIPTOR_ENDPOINT      5U
#define ENDPOINT_BUTTONS 0x81U
#define ENDPOINT_MOTORS  0x01U
#define ENDPOINT_IN      0x80U

static const u8 greetings[][3] = { { 1, 3, 0x0E }, { 2, 3, 0 }, { 3, 3, 3 }, { 8, 3, 0 } };
static const char *const texts[] = { NULL, "Glassbone", "Controller", "1" };

/* ---- Requests for a USB device (usb.h). The layout of an URB, as offsets ---- */

#define URB_LENGTH    0x00U /* u16 */
#define URB_FUNCTION  0x02U /* u16 */
#define URB_STATUS    0x04U
#define URB_PIPE      0x18U /* u64, of transfers and of requests for a pipe */
#define URB_BYTES     0x24U /* of all with a buffer */
#define URB_BUFFER    0x28U
#define URB_MDL       0x30U
#define URB_SETUP     0x80U /* eight bytes of a control transfer */
#define URB_DESCRIPTOR_INDEX 0x82U
#define URB_DESCRIPTOR_TYPE  0x83U
#define CONFIG_DESCRIPTOR    0x18U
#define CONFIG_HANDLE        0x20U
#define CONFIG_INTERFACES    0x28U
#define INTERFACE_LIST       0x20U /* of the selection of one interface */

/* USBD_INTERFACE_INFORMATION and the USBD_PIPE_INFORMATION behind it */
struct interface_info {
	u16 length;
	u8 number, alternate, class, subclass, protocol, reserved;
	u64 handle;
	u32 pipe_count, reserved2;
};
struct pipe_info {
	u16 packet;
	u8 endpoint, interval;
	u32 type;
	u64 handle;
	u32 most, flags;
};
static_assert(sizeof(struct interface_info) == 0x18 && sizeof(struct pipe_info) == 0x18);

enum {
	SELECT_CONFIGURATION = 0, SELECT_INTERFACE = 1, ABORT_PIPE = 2, CURRENT_FRAME = 7, CONTROL_TRANSFER = 8, INTERRUPT_TRANSFER = 9,
	GET_DESCRIPTOR = 0xB, SET_FEATURE = 0xD, CLEAR_FEATURE = 0x10, STATUS_OF_DEVICE = 0x13, STATUS_OF_INTERFACE = 0x14,
	STATUS_OF_ENDPOINT = 0x15, VENDOR_DEVICE = 0x17, VENDOR_INTERFACE = 0x18, VENDOR_ENDPOINT = 0x19, CLASS_DEVICE = 0x1A,
	CLASS_INTERFACE = 0x1B, RESET_PIPE = 0x1E, GET_CONFIGURATION = 0x26, GET_INTERFACE = 0x27, RESET_PIPE_ONLY = 0x30, CLEAR_STALL = 0x31,
	CONTROL_TRANSFER_EX = 0x32,
};

#define USB_SUCCESS   0U
#define USB_STALL     0xC0000004U
#define USB_CANCELED  0xC0010000U
#define USB_GONE      0xC0007000U
#define USB_UNKNOWN   0x80000200U
#define USB_WRONG     0x80000300U

#define SUBMIT_URB        0x220003U
#define RESET_PORT        0x220007U
#define PORT_STATUS       0x220013U
#define WAIT_FOR_IDLE     0x220027U
#define PORT_IN_USE       3U /* enabled and connected */

#define PIPE_INTERRUPT    3U

/* ---- A controller ---- */

struct message {
	u8 size;
	u8 data[PAD_REPORT_BYTES];
};

struct gamepad {
	struct list_head node; /* in all_pads, as long as it is connected */
	struct kref refs;      /* of Linux' side and of the device */
	unsigned int slot;
	PDEVICE_OBJECT device;
	struct input_handle handle;

	spinlock_t lock; /* for all below */
	bool gone;
	struct pad state;
	struct message messages[MOST_MESSAGES];
	u32 first, count;
	bool giving;
	struct list_head readers; /* IRPs that wait for a message */
	struct list_head idle;    /* and those that wait for what never happens */
	u8 strong, weak;          /* the motors */

	struct work_struct give_work, motor_work;
	s16 effect; /* only for the work */
};

static DRIVER_OBJECT usb_driver;
static PDEVICE_OBJECT bus;
static DEFINE_MUTEX(pads_lock); /* all_pads and bus */
static LIST_HEAD(all_pads);
static struct workqueue_struct *pads_wq;

static void free_pad(struct kref *refs)
{
	struct gamepad *g = container_of(refs, struct gamepad, refs);

	cancel_work_sync(&g->give_work);
	kfree(g);
}

/* ---- Requests and their ends ---- */

static struct list_head *link_of(PIRP irp)
{
	BUILD_BUG_ON(sizeof(irp->Tail.ListEntry) != sizeof(struct list_head));
	return (struct list_head *)&irp->Tail.ListEntry;
}

static PIRP irp_of(struct list_head *link)
{
	return (PIRP)((u8 *)link - offsetof(IRP, Tail.ListEntry));
}

static NTSTATUS end(PIRP irp, NTSTATUS st, ULONG_PTR information)
{
	irp->IoStatus.Information = information;
	irp->IoStatus.Status = st;
	gb_nt_complete_request(irp, IO_NO_INCREMENT);
	return st;
}

static u8 *urb_of(PIRP irp)
{
	const IO_STACK_LOCATION *sl = irp->Tail.CurrentStackLocation;

	return sl->Parameters.DeviceIoControl.IoControlCode == SUBMIT_URB ? (u8 *)sl->Parameters.Others.Arg1 : NULL;
}

static NTSTATUS end_urb(PIRP irp, u32 usb_status)
{
	u8 *urb = urb_of(irp);
	NTSTATUS st;

	switch (usb_status) {
	case USB_SUCCESS:
		st = STATUS_SUCCESS;
		break;
	case USB_CANCELED:
		st = STATUS_CANCELLED;
		break;
	case USB_GONE:
		st = STATUS_DEVICE_NOT_CONNECTED;
		break;
	case USB_UNKNOWN:
	case USB_WRONG:
		st = STATUS_INVALID_PARAMETER;
		break;
	default:
		st = STATUS_UNSUCCESSFUL;
	}
	if (urb) {
		put_unaligned(usb_status, (u32 *)(urb + URB_STATUS));
		if (usb_status != USB_SUCCESS && get_unaligned((u16 *)(urb + URB_LENGTH)) > URB_BYTES)
			put_unaligned(0U, (u32 *)(urb + URB_BYTES));
	}
	return end(irp, st, 0);
}

static u8 *buffer_of(const u8 *urb)
{
	void *buffer = *(void *const *)(urb + URB_BUFFER);
	PMDL mdl = *(PMDL const *)(urb + URB_MDL);

	return buffer ? buffer : mdl ? gb_nt_mdl_map_kernel(mdl) : NULL;
}

/* The answer to a request with a buffer, as much as there is room for */
static NTSTATUS answer(PIRP irp, const void *data, u32 bytes)
{
	u8 *urb = urb_of(irp), *out = buffer_of(urb);
	const u32 n = min(bytes, *(u32 *)(urb + URB_BYTES));

	if (!out && n)
		return end_urb(irp, USB_WRONG);
	if (n)
		memcpy(out, data, n);
	*(u32 *)(urb + URB_BYTES) = n;
	return end_urb(irp, USB_SUCCESS);
}

/* ---- Requests that wait ---- */

static void NTAPI cancel(PDEVICE_OBJECT device, PIRP irp)
{
	struct gamepad *g = device->DeviceExtension;
	unsigned long flags;

	gb_nt_release_cancel_lock(irp->CancelIrql);
	spin_lock_irqsave(&g->lock, flags);
	list_del(link_of(irp));
	spin_unlock_irqrestore(&g->lock, flags);
	end_urb(irp, USB_CANCELED);
}

/* g->lock held. Who takes the routine out ends the request. */
static bool take(PIRP irp)
{
	if (!xchg(&irp->CancelRoutine, NULL))
		return false;
	list_del(link_of(irp));
	return true;
}

static NTSTATUS wait_in(struct gamepad *g, struct list_head *where, PIRP irp)
{
	bool cancelled = false, gone;
	unsigned long flags;

	irp->Tail.CurrentStackLocation->Control |= SL_PENDING_RETURNED;
	spin_lock_irqsave(&g->lock, flags);
	gone = g->gone;
	if (!gone) {
		WRITE_ONCE(irp->CancelRoutine, (PVOID)cancel);
		list_add_tail(link_of(irp), where);
		cancelled = READ_ONCE(irp->Cancel) && take(irp);
	}
	spin_unlock_irqrestore(&g->lock, flags);
	if (gone || cancelled)
		end_urb(irp, gone ? USB_GONE : USB_CANCELED);
	return STATUS_PENDING;
}

/* @endpoint 0: all of them */
static void end_waiting(struct gamepad *g, u32 endpoint, u32 usb_status)
{
	struct list_head *const lists[] = { &g->readers, &g->idle };
	struct list_head *at, *next;
	unsigned long flags;
	LIST_HEAD(ready);
	size_t i;

	spin_lock_irqsave(&g->lock, flags);
	for (i = 0; i < ARRAY_SIZE(lists); i++) {
		list_for_each_safe(at, next, lists[i]) {
			const u8 *urb = urb_of(irp_of(at));

			if ((!endpoint || (urb && *(u64 *)(urb + URB_PIPE) == endpoint)) && take(irp_of(at)))
				list_add_tail(at, &ready);
		}
	}
	spin_unlock_irqrestore(&g->lock, flags);
	list_for_each_safe(at, next, &ready) {
		list_del(at);
		end_urb(irp_of(at), usb_status);
	}
}

/* ---- What the controller says ---- */

/* g->lock held */
static void say(struct gamepad *g, const u8 *data, u8 size)
{
	struct message *last = g->count ? &g->messages[(g->first + g->count - 1) % MOST_MESSAGES] : NULL;
	const bool is_report = size == PAD_REPORT_BYTES;

	/* Nobody has read the last report yet: this one replaces it, except when a button would be missed. */
	if (!(last && is_report && last->size == size &&
	      (!memcmp(last->data + AT_BUTTONS, data + AT_BUTTONS, 2) || g->count == MOST_MESSAGES))) {
		if (g->count == MOST_MESSAGES)
			return;
		last = &g->messages[(g->first + g->count++) % MOST_MESSAGES];
	}
	last->size = size;
	memcpy(last->data, data, size);
}

/* Brings messages and readers together. Only one does this at a time, so that the order stays. */
static void give(struct gamepad *g)
{
	struct message m;
	unsigned long flags;
	PIRP irp;

	spin_lock_irqsave(&g->lock, flags);
	if (g->giving) {
		spin_unlock_irqrestore(&g->lock, flags);
		return; /* the other one sees what is new */
	}
	g->giving = true;
	while (g->count && !list_empty(&g->readers)) {
		struct list_head *at;

		irp = NULL;
		list_for_each(at, &g->readers) {
			if (take(irp_of(at))) {
				irp = irp_of(at);
				break;
			}
		}
		if (!irp)
			break; /* all are being cancelled */
		m = g->messages[g->first];
		g->first = (g->first + 1) % MOST_MESSAGES;
		g->count--;
		spin_unlock_irqrestore(&g->lock, flags);
		answer(irp, m.data, m.size);
		spin_lock_irqsave(&g->lock, flags);
	}
	g->giving = false;
	spin_unlock_irqrestore(&g->lock, flags);
}

static void give_on_worker(void *arg)
{
	give(arg);
}

static void give_runs(struct work_struct *work)
{
	gb_on_system_worker(give_on_worker, container_of(work, struct gamepad, give_work));
}

static void greet(struct gamepad *g)
{
	unsigned long flags;
	size_t i;

	spin_lock_irqsave(&g->lock, flags);
	g->count = 0;
	for (i = 0; i < ARRAY_SIZE(greetings); i++)
		say(g, greetings[i], sizeof(greetings[i]));
	say(g, g->state.report, PAD_REPORT_BYTES);
	spin_unlock_irqrestore(&g->lock, flags);
}

/* ---- What it hears ---- */

/* Linux lets its driver turn the motors on, which can take a moment. */
static void motors_run(struct work_struct *work)
{
	struct gamepad *g = container_of(work, struct gamepad, motor_work);
	struct ff_effect effect = { .type = FF_RUMBLE, .id = g->effect };
	struct input_dev *dev = g->handle.dev;
	unsigned long flags;

	spin_lock_irqsave(&g->lock, flags);
	effect.u.rumble.strong_magnitude = g->strong * 0x101;
	effect.u.rumble.weak_magnitude = g->weak * 0x101;
	spin_unlock_irqrestore(&g->lock, flags);
	if (!test_bit(EV_FF, dev->evbit) || !test_bit(FF_RUMBLE, dev->ffbit))
		return;
	if (!effect.u.rumble.strong_magnitude && !effect.u.rumble.weak_magnitude) {
		if (g->effect >= 0)
			input_inject_event(&g->handle, EV_FF, g->effect, 0);
		return;
	}
	/* An effect belongs to somebody, for evdev to the open file. It is only compared. */
	if (input_ff_upload(dev, &effect, (struct file *)g))
		return;
	g->effect = effect.id;
	input_inject_event(&g->handle, EV_FF, g->effect, 1);
}

static NTSTATUS hear(struct gamepad *g, PIRP irp, u32 endpoint)
{
	const u8 *urb = urb_of(irp), *data = buffer_of(urb);
	const u32 bytes = *(u32 *)(urb + URB_BYTES);
	unsigned long flags;
	bool gone;

	if (bytes && !data)
		return end_urb(irp, USB_WRONG);
	spin_lock_irqsave(&g->lock, flags);
	gone = g->gone;
	/* Motors. The other message of this kind is for the lights, which Linux' driver has turned on. */
	if (!gone && endpoint == ENDPOINT_MOTORS && bytes >= 5 && !data[0] && data[1] == 8) {
		g->strong = data[3];
		g->weak = data[4];
		queue_work(pads_wq, &g->motor_work);
	}
	spin_unlock_irqrestore(&g->lock, flags);
	return end_urb(irp, gone ? USB_GONE : USB_SUCCESS);
}

static NTSTATUS transfer(struct gamepad *g, PIRP irp)
{
	const u32 endpoint = (u32)*(u64 *)(urb_of(irp) + URB_PIPE);

	if (!(endpoint & ENDPOINT_IN))
		return hear(g, irp, endpoint);
	if (endpoint != ENDPOINT_BUTTONS)
		return wait_in(g, &g->idle, irp); /* no headset and no keyboard is connected */
	wait_in(g, &g->readers, irp);
	give(g);
	return STATUS_PENDING;
}

static NTSTATUS describe(PIRP irp)
{
	const u8 *urb = urb_of(irp), index = urb[URB_DESCRIPTOR_INDEX];
	u8 text[2 + 2 * TEXT_CHARS] = { 4, DESCRIPTOR_STRING, 0x09, 0x04 }; /* number 0: in English */

	switch (urb[URB_DESCRIPTOR_TYPE]) {
	case DESCRIPTOR_DEVICE:
		return answer(irp, device_descriptor, sizeof(device_descriptor));
	case DESCRIPTOR_CONFIGURATION:
		return index ? end_urb(irp, USB_STALL) : answer(irp, configuration, sizeof(configuration));
	case DESCRIPTOR_STRING:
		if (index >= ARRAY_SIZE(texts))
			break;
		if (index)
			text[0] = (u8)(2 + 2 * gb_ascii_to_utf16(texts[index], (WCHAR *)(text + 2), TEXT_CHARS));
		return answer(irp, text, text[0]);
	}
	return end_urb(irp, USB_STALL);
}

/* Fills in what is known about an interface and its endpoints. The handle of a pipe is its endpoint. */
static bool describe_interface(struct interface_info *info, u32 room)
{
	struct pipe_info *pipe = (struct pipe_info *)(info + 1);
	const u8 *at = configuration;
	bool in_it = false;
	u32 n = 0;

	for (; at < configuration + sizeof(configuration); at += at[0]) {
		if (at[1] == DESCRIPTOR_INTERFACE) {
			in_it = at[2] == info->number && at[3] == info->alternate;
			if (!in_it)
				continue;
			if (room < sizeof(*info) + at[4] * sizeof(*pipe))
				return false;
			info->class = at[5];
			info->subclass = at[6];
			info->protocol = at[7];
			info->handle = 0x100U + at[2];
			info->pipe_count = at[4];
		} else if (in_it && at[1] == DESCRIPTOR_ENDPOINT && n < info->pipe_count) {
			pipe[n].endpoint = at[2];
			pipe[n].type = PIPE_INTERRUPT;
			pipe[n].packet = at[4];
			pipe[n].interval = at[6];
			pipe[n++].handle = at[2];
		}
	}
	return info->handle;
}

static NTSTATUS select_interfaces(struct gamepad *g, PIRP irp, u32 offset)
{
	u8 *urb = urb_of(irp);
	const u32 end_at = *(u16 *)(urb + URB_LENGTH);
	struct interface_info *info;

	for (; offset + sizeof(*info) <= end_at; offset += info->length) {
		info = (struct interface_info *)(urb + offset);
		if (info->length < sizeof(*info) || info->length > end_at - offset)
			break;
		info->handle = 0;
		if (!describe_interface(info, info->length))
			return end_urb(irp, USB_WRONG);
	}
	greet(g);
	return end_urb(irp, USB_SUCCESS);
}

/* Questions to the controller itself. What an Xbox would hear as an answer to some of them must fail on a PC. */
static NTSTATUS control_transfer(PIRP irp)
{
	static const u8 serial_number[] = { 0x31, 0x3F, 0xCF, 0xDC };
	const u32 bytes = *(u32 *)(urb_of(irp) + URB_BYTES);

	if (bytes == sizeof(serial_number))
		return answer(irp, serial_number, sizeof(serial_number));
	return end_urb(irp, bytes == 0x14 || bytes == 8 ? USB_STALL : USB_SUCCESS);
}

static NTSTATUS submit(struct gamepad *g, PIRP irp)
{
	static const u8 zero[2], one = 1;
	u8 *urb = urb_of(irp);

	if (!urb)
		return end(irp, STATUS_INVALID_PARAMETER, 0);
	switch (*(u16 *)(urb + URB_FUNCTION)) {
	case SELECT_CONFIGURATION:
		if (!*(void **)(urb + CONFIG_DESCRIPTOR)) { /* no longer configured */
			end_waiting(g, 0, USB_CANCELED);
			return end_urb(irp, USB_SUCCESS);
		}
		*(u64 *)(urb + CONFIG_HANDLE) = 1;
		return select_interfaces(g, irp, CONFIG_INTERFACES);
	case SELECT_INTERFACE:
		return select_interfaces(g, irp, INTERFACE_LIST);
	case INTERRUPT_TRANSFER:
		return transfer(g, irp);
	case ABORT_PIPE:
		end_waiting(g, (u32)*(u64 *)(urb + URB_PIPE), USB_CANCELED);
		return end_urb(irp, USB_SUCCESS);
	case RESET_PIPE:
	case RESET_PIPE_ONLY:
	case CLEAR_STALL:
	case SET_FEATURE:
	case CLEAR_FEATURE:
		return end_urb(irp, USB_SUCCESS);
	case CURRENT_FRAME:
		*(u32 *)(urb + URB_PIPE) = (u32)ktime_to_ms(ktime_get());
		return end_urb(irp, USB_SUCCESS);
	case GET_DESCRIPTOR:
		return describe(irp);
	case STATUS_OF_DEVICE:
	case STATUS_OF_INTERFACE:
	case STATUS_OF_ENDPOINT:
		return answer(irp, zero, sizeof(zero));
	case GET_CONFIGURATION:
		return answer(irp, &one, 1);
	case GET_INTERFACE:
		return answer(irp, zero, 1);
	case VENDOR_DEVICE:
	case VENDOR_INTERFACE:
	case VENDOR_ENDPOINT:
	case CLASS_DEVICE:
	case CLASS_INTERFACE:
	case CONTROL_TRANSFER:
	case CONTROL_TRANSFER_EX:
		return control_transfer(irp);
	}
	pr_info_ratelimited("glassbone: the gamepad hears an unknown USB request %#x\n", *(u16 *)(urb + URB_FUNCTION));
	return end_urb(irp, USB_UNKNOWN);
}

static NTSTATUS NTAPI usb_request(PDEVICE_OBJECT device, PIRP irp)
{
	const IO_STACK_LOCATION *sl = irp->Tail.CurrentStackLocation;
	struct gamepad *g = device == bus ? NULL : device->DeviceExtension;

	if (!g)
		return end(irp, STATUS_INVALID_DEVICE_REQUEST, 0);
	switch (sl->Parameters.DeviceIoControl.IoControlCode) {
	case SUBMIT_URB:
		return submit(g, irp);
	case RESET_PORT:
		end_waiting(g, 0, USB_CANCELED);
		return end(irp, STATUS_SUCCESS, 0);
	case PORT_STATUS:
		if (!sl->Parameters.Others.Arg1)
			return end(irp, STATUS_INVALID_PARAMETER, 0);
		*(u32 *)sl->Parameters.Others.Arg1 = READ_ONCE(g->gone) ? 0 : PORT_IN_USE;
		return end(irp, STATUS_SUCCESS, 0);
	case WAIT_FOR_IDLE:
		return wait_in(g, &g->idle, irp); /* the bus never sends it to sleep */
	}
	return end(irp, STATUS_NOT_SUPPORTED, 0);
}

/* ---- USB_BUS_INTERFACE_USBDI: functions for what a driver may not ask with a request ---- */

static void NTAPI usbdi_reference(PVOID device)
{
	gb_ob_reference(device);
}

static void NTAPI usbdi_dereference(PVOID device)
{
	gb_ob_dereference(device);
}

static void NTAPI usbdi_version(PVOID device, u32 *version, u32 *capabilities)
{
	(void)device;
	if (version) {
		version[0] = 0x600; /* of the interface to drivers */
		version[1] = 0x200; /* of USB */
	}
	if (capabilities)
		*capabilities = 0;
}

static NTSTATUS NTAPI usbdi_time(PVOID device, u32 *frame)
{
	(void)device;
	if (frame)
		*frame = (u32)ktime_to_ms(ktime_get());
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI usbdi_refuse(void)
{
	return STATUS_NOT_SUPPORTED;
}

static u8 NTAPI usbdi_high_speed(PVOID device)
{
	(void)device;
	return 0;
}

struct usbdi {
	u16 size, version;
	PVOID context, reference, dereference;
	PVOID get_version, query_time, submit_isochronous, query_bus, is_high_speed, log, query_time_ex, controller_type;
};
static_assert(sizeof(struct usbdi) == 0x60);

static NTSTATUS give_interface(PDEVICE_OBJECT device, PIRP irp)
{
	static const GUID usbdi_id = { 0xb1a96a13U, 0x3de0U, 0x4574U, { 0x9b, 0x01, 0xc0, 0x8f, 0xea, 0xb3, 0x18, 0xd6 } };
	const IO_STACK_LOCATION *sl = irp->Tail.CurrentStackLocation;
	const u16 size = (u16)(uintptr_t)sl->Parameters.Others.Arg2, version = (u16)((uintptr_t)sl->Parameters.Others.Arg2 >> 16);
	const struct usbdi all = {
		.size = min_t(u16, size, sizeof(all)), .version = version, .context = device,
		.reference = (PVOID)usbdi_reference, .dereference = (PVOID)usbdi_dereference,
		.get_version = (PVOID)usbdi_version, .query_time = (PVOID)usbdi_time, .submit_isochronous = (PVOID)usbdi_refuse,
		.query_bus = (PVOID)usbdi_refuse, .is_high_speed = (PVOID)usbdi_high_speed, .log = (PVOID)usbdi_refuse,
		.query_time_ex = (PVOID)usbdi_refuse, .controller_type = (PVOID)usbdi_refuse,
	};

	if (!sl->Parameters.Others.Arg1 || memcmp(sl->Parameters.Others.Arg1, &usbdi_id, sizeof(usbdi_id)) || !sl->Parameters.Others.Arg3 ||
	    version > 3)
		return end(irp, irp->IoStatus.Status, irp->IoStatus.Information);
	memcpy(sl->Parameters.Others.Arg3, &all, all.size);
	gb_ob_reference(device);
	return end(irp, STATUS_SUCCESS, 0);
}

/* ---- Plug and Play ---- */

struct relations {
	ULONG count;
	GB_ONE_OR_MORE(PDEVICE_OBJECT, devices);
};

struct capabilities {
	u16 size, version;
	u32 flags, address, number, states[7], system_wake, device_wake, latency[3];
};
static_assert(sizeof(struct capabilities) == 0x40);
#define CAN_BE_PULLED_OUT (BIT(4) | BIT(9)) /* removable, and may go without a warning */
#define STATE_ON  1U
#define STATE_OFF 4U

static NTSTATUS give_text(PIRP irp, const char *text)
{
	WCHAR *out;
	size_t i, n = 0;

	/* "first|second|": a list */
	out = gb_nt_pool_alloc((strlen(text) + 2) * sizeof(WCHAR), POOL_TAG, true);
	if (!out)
		return end(irp, STATUS_INSUFFICIENT_RESOURCES, 0);
	for (i = 0; text[i]; i++)
		out[n++] = text[i] == '|' ? 0 : (WCHAR)text[i];
	out[n] = out[n + 1] = 0;
	return end(irp, STATUS_SUCCESS, (ULONG_PTR)out);
}

static NTSTATUS query_id(const struct gamepad *g, PIRP irp)
{
	char number[8];

	switch ((u32)(uintptr_t)irp->Tail.CurrentStackLocation->Parameters.Others.Arg1) {
	case 0: /* BusQueryDeviceID */
		return give_text(irp, "USB\\VID_045E&PID_028E");
	case 1: /* BusQueryHardwareIDs */
		return give_text(irp, "USB\\VID_045E&PID_028E&REV_0114|USB\\VID_045E&PID_028E|");
	case 2: /* BusQueryCompatibleIDs */
		return give_text(irp, "USB\\MS_COMP_XUSB10|USB\\Class_FF&SubClass_5D&Prot_01|USB\\Class_FF&SubClass_5D|USB\\Class_FF|");
	case 3: /* BusQueryInstanceID */
		snprintf(number, sizeof(number), "%u", g->slot + 1);
		return give_text(irp, number);
	}
	return end(irp, irp->IoStatus.Status, irp->IoStatus.Information);
}

static NTSTATUS give_relations(PIRP irp, struct relations *all)
{
	if (!all)
		return end(irp, STATUS_INSUFFICIENT_RESOURCES, 0);
	return end(irp, STATUS_SUCCESS, (ULONG_PTR)all);
}

static NTSTATUS remove_pad(struct gamepad *g, PIRP irp)
{
	PDEVICE_OBJECT device = g->device;
	const bool gone = READ_ONCE(g->gone);

	end_waiting(g, 0, USB_GONE);
	end(irp, STATUS_SUCCESS, 0);
	if (gone) { /* otherwise it only loses its driver */
		device->DeviceExtension = NULL;
		gb_host_unregister_device(device);
		kref_put(&g->refs, free_pad);
	}
	return STATUS_SUCCESS;
}

static NTSTATUS pad_pnp(struct gamepad *g, PIRP irp)
{
	static const GUID usb = { 0x9d7debbcU, 0xc85dU, 0x11d1U, { 0x9e, 0xb4, 0x00, 0x60, 0x08, 0xc3, 0xa1, 0x9a } };
	const IO_STACK_LOCATION *sl = irp->Tail.CurrentStackLocation;
	struct { GUID type; u32 legacy_type, number; } *on;
	struct capabilities *caps;
	struct relations *self;
	char where[32];
	int i;

	switch (sl->MinorFunction) {
	case IRP_MN_START_DEVICE:
	case IRP_MN_STOP_DEVICE:
	case IRP_MN_QUERY_STOP_DEVICE:
	case IRP_MN_CANCEL_STOP_DEVICE:
	case IRP_MN_QUERY_REMOVE_DEVICE:
	case IRP_MN_CANCEL_REMOVE_DEVICE:
		return end(irp, STATUS_SUCCESS, 0);
	case IRP_MN_SURPRISE_REMOVAL:
		end_waiting(g, 0, USB_GONE);
		return end(irp, STATUS_SUCCESS, 0);
	case IRP_MN_REMOVE_DEVICE:
		return remove_pad(g, irp);
	case IRP_MN_QUERY_ID:
		return query_id(g, irp);
	case IRP_MN_QUERY_DEVICE_TEXT:
		if ((u32)(uintptr_t)sl->Parameters.Others.Arg1 == 0)
			return give_text(irp, texts[device_descriptor[15]]);
		snprintf(where, sizeof(where), "Port_#%04u.Hub_#0001", g->slot + 1);
		return give_text(irp, where);
	case IRP_MN_QUERY_CAPABILITIES:
		caps = sl->Parameters.Others.Arg1;
		if (!caps || caps->size < sizeof(*caps))
			return end(irp, STATUS_INVALID_PARAMETER, 0);
		caps->flags |= CAN_BE_PULLED_OUT;
		caps->address = g->slot + 1;
		for (i = 0; i < (int)ARRAY_SIZE(caps->states); i++)
			caps->states[i] = i == 1 ? STATE_ON : STATE_OFF; /* in S0, where everything is on */
		return end(irp, STATUS_SUCCESS, 0);
	case IRP_MN_QUERY_BUS_INFORMATION:
		on = gb_nt_pool_alloc(sizeof(*on), POOL_TAG, true);
		if (!on)
			return end(irp, STATUS_INSUFFICIENT_RESOURCES, 0);
		on->type = usb;
		on->legacy_type = 15; /* PNPBus */
		on->number = 0;
		return end(irp, STATUS_SUCCESS, (ULONG_PTR)on);
	case IRP_MN_QUERY_DEVICE_RELATIONS:
		if ((u32)(uintptr_t)sl->Parameters.Others.Arg1 != 4) /* TargetDeviceRelation: the device itself */
			break;
		self = gb_nt_pool_alloc(sizeof(*self), POOL_TAG, true);
		if (self) {
			self->count = 1;
			self->devices[0] = g->device;
			gb_ob_reference(g->device);
		}
		return give_relations(irp, self);
	case IRP_MN_QUERY_INTERFACE:
		return give_interface(g->device, irp);
	}
	return end(irp, irp->IoStatus.Status, irp->IoStatus.Information);
}

/* pads_lock held. The device that stands for the controller */
static PDEVICE_OBJECT device_of(struct gamepad *g)
{
	PDEVICE_OBJECT made;

	if (!g->device && NT_SUCCESS(gb_host_register_device(&usb_driver, 0, NULL, DEVICE_TYPE_UNKNOWN, 0, 0, &made))) {
		kref_get(&g->refs);
		made->DeviceExtension = g;
		made->Flags |= DO_BUS_ENUMERATED_DEVICE | DO_POWER_PAGABLE;
		made->Flags &= ~DO_DEVICE_INITIALIZING;
		g->device = made;
	}
	return g->device;
}

static NTSTATUS bus_pnp(PIRP irp)
{
	const IO_STACK_LOCATION *sl = irp->Tail.CurrentStackLocation;
	struct relations *all;
	struct gamepad *g;

	if (sl->MinorFunction != IRP_MN_QUERY_DEVICE_RELATIONS || sl->Parameters.Others.Arg1)
		return end(irp, irp->IoStatus.Status, irp->IoStatus.Information);
	all = gb_nt_pool_alloc(sizeof(*all) + MOST_PADS * sizeof(PDEVICE_OBJECT), POOL_TAG, true);
	if (all) {
		all->count = 0;
		mutex_lock(&pads_lock);
		list_for_each_entry(g, &all_pads, node) {
			if (!device_of(g))
				continue;
			gb_ob_reference(g->device);
			all->devices[all->count++] = g->device;
		}
		mutex_unlock(&pads_lock);
	}
	return give_relations(irp, all);
}

static NTSTATUS NTAPI pnp(PDEVICE_OBJECT device, PIRP irp)
{
	if (device == bus)
		return bus_pnp(irp);
	if (!device->DeviceExtension)
		return end(irp, STATUS_NO_SUCH_DEVICE, 0);
	return pad_pnp(device->DeviceExtension, irp);
}

static NTSTATUS NTAPI power(PDEVICE_OBJECT device, PIRP irp)
{
	(void)device;
	if (irp->Tail.CurrentStackLocation->MinorFunction < IRP_MN_SET_POWER) /* it cannot wake the computer */
		return end(irp, irp->IoStatus.Status, 0);
	return end(irp, STATUS_SUCCESS, 0);
}

static NTSTATUS NTAPI as_it_is(PDEVICE_OBJECT device, PIRP irp)
{
	(void)device;
	return end(irp, irp->IoStatus.Status, irp->IoStatus.Information);
}

static NTSTATUS NTAPI open_close(PDEVICE_OBJECT device, PIRP irp)
{
	(void)device;
	return end(irp, STATUS_SUCCESS, 0);
}

static NTSTATUS NTAPI refuse(PDEVICE_OBJECT device, PIRP irp)
{
	(void)device;
	return end(irp, STATUS_INVALID_DEVICE_REQUEST, 0);
}

/* ---- Linux' side ---- */

static void pad_event(struct input_handle *handle, unsigned int type, unsigned int code, int value)
{
	struct gamepad *g = handle->private;
	struct message *last;
	unsigned long flags;

	spin_lock_irqsave(&g->lock, flags);
	if (type == EV_KEY && value != 2) {
		pad_key(&g->state, code, value);
	} else if (type == EV_ABS) {
		pad_move(&g->state, code, value);
	} else if (type == EV_SYN && code == SYN_REPORT) {
		last = &g->messages[(g->first + g->count + MOST_MESSAGES - 1) % MOST_MESSAGES]; /* said already or not */
		if (last->size != PAD_REPORT_BYTES || memcmp(last->data, g->state.report, PAD_REPORT_BYTES)) {
			say(g, g->state.report, PAD_REPORT_BYTES);
			queue_work(pads_wq, &g->give_work);
		}
	}
	spin_unlock_irqrestore(&g->lock, flags);
}

static void look_at(struct gamepad *g, struct input_dev *dev)
{
	u32 i;

	g->state.maker = dev->id.vendor;
	for (i = 0; i < PAD_AXES; i++)
		if (test_bit(i, dev->absbit) && dev->absinfo)
			g->state.axes[i] = (struct pad_axis){ true, dev->absinfo[i].minimum, dev->absinfo[i].maximum };
	pad_begin(&g->state);
	for (i = 0; i < PAD_AXES; i++)
		if (g->state.axes[i].there)
			pad_move(&g->state, i, dev->absinfo[i].value);
	for (i = PAD_KEYS; i <= PAD_RIGHT; i++)
		if (test_bit(i, dev->key))
			pad_key(&g->state, i, true);
}

static bool find_slot(unsigned int *slot)
{
	const struct gamepad *g;
	unsigned long used = 0;

	lockdep_assert_held(&pads_lock);
	list_for_each_entry(g, &all_pads, node)
		used |= BIT(g->slot);
	*slot = (unsigned int)ffz(used);
	return *slot < MOST_PADS;
}

static int pad_connect(struct input_handler *handler, struct input_dev *dev, const struct input_device_id *id)
{
	struct gamepad *g = kzalloc(sizeof(*g), GFP_KERNEL);
	int rc;

	(void)id;
	if (!g)
		return -ENOMEM;
	kref_init(&g->refs);
	spin_lock_init(&g->lock);
	INIT_LIST_HEAD(&g->readers);
	INIT_LIST_HEAD(&g->idle);
	INIT_WORK(&g->give_work, give_runs);
	INIT_WORK(&g->motor_work, motors_run);
	g->effect = -1;
	g->handle = (struct input_handle){ .dev = dev, .handler = handler, .name = "glassbone_pad", .private = g };
	look_at(g, dev);
	rc = input_register_handle(&g->handle);
	if (!rc) {
		rc = input_open_device(&g->handle);
		if (rc)
			input_unregister_handle(&g->handle);
	}
	if (rc) {
		kfree(g);
		return rc;
	}
	mutex_lock(&pads_lock);
	if (find_slot(&g->slot))
		list_add_tail(&g->node, &all_pads);
	else
		rc = -ENOSPC;
	mutex_unlock(&pads_lock);
	if (rc) {
		input_close_device(&g->handle);
		input_unregister_handle(&g->handle);
		kref_put(&g->refs, free_pad);
		return rc;
	}
	pr_info("glassbone: gamepad %u: %s\n", g->slot + 1, dev->name ?: "without a name");
	gb_pnp_invalidate_device_relations(bus, 0);
	return 0;
}

static void pad_disconnect(struct input_handle *handle)
{
	struct gamepad *g = handle->private;
	unsigned long flags;

	mutex_lock(&pads_lock);
	list_del(&g->node);
	mutex_unlock(&pads_lock);
	spin_lock_irqsave(&g->lock, flags);
	g->gone = true;
	spin_unlock_irqrestore(&g->lock, flags);
	cancel_work_sync(&g->motor_work);
	input_flush_device(handle, (struct file *)g); /* its effects */
	input_close_device(handle);
	input_unregister_handle(handle);
	gb_pnp_invalidate_device_relations(bus, 0);
	kref_put(&g->refs, free_pad);
}

static const struct input_device_id pad_ids[] = {
	{
		.flags = INPUT_DEVICE_ID_MATCH_EVBIT | INPUT_DEVICE_ID_MATCH_KEYBIT | INPUT_DEVICE_ID_MATCH_ABSBIT,
		.evbit = { BIT_MASK(EV_KEY) | BIT_MASK(EV_ABS) },
		.keybit = { [BIT_WORD(BTN_GAMEPAD)] = BIT_MASK(BTN_GAMEPAD) },
		.absbit = { BIT_MASK(ABS_X) },
	},
	{ }
};

static struct input_handler pad_handler = {
	.event = pad_event,
	.connect = pad_connect,
	.disconnect = pad_disconnect,
	.name = "glassbone_pad",
	.id_table = pad_ids,
};

/* ---- The bus ---- */

static const struct gb_devnode_own bus_node = {
	.name = "Glassbone USB Gamepad Bus",
	.id = "ROOT\\GLASSBONE_USB",
	.class_name = "System",
	.class_guid = { 0x4d36e97dU, 0xe325U, 0x11ceU, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } },
	.nt_name = "\\Device\\GlassboneUsb",
};

static bool make_bus(void)
{
	WCHAR wide[TEXT_CHARS];
	UNICODE_STRING name = { .Buffer = wide };
	PDEVICE_OBJECT made;

	name.Length = (USHORT)(gb_ascii_to_utf16(bus_node.nt_name, wide, ARRAY_SIZE(wide)) * sizeof(WCHAR));
	name.MaximumLength = name.Length + sizeof(WCHAR);
	if (!NT_SUCCESS(gb_host_register_device(&usb_driver, 0, &name, DEVICE_TYPE_UNKNOWN, 0, 0, &made)))
		return false;
	made->Flags &= ~DO_DEVICE_INITIALIZING;
	bus = made;
	if (NT_SUCCESS(gb_devnode_make_own(made, &bus_node)))
		return true;
	bus = NULL;
	gb_host_unregister_device(made);
	return false;
}

void gb_gamepads_start(void)
{
	size_t i;

	if (bus)
		return;
	memset(&usb_driver, 0, sizeof(usb_driver));
	usb_driver.Type = 4; /* IO_TYPE_DRIVER */
	usb_driver.Size = sizeof(usb_driver);
	for (i = 0; i < ARRAY_SIZE(usb_driver.MajorFunction); i++)
		usb_driver.MajorFunction[i] = (PVOID)refuse;
	usb_driver.MajorFunction[IRP_MJ_CREATE] = (PVOID)open_close;
	usb_driver.MajorFunction[IRP_MJ_CLEANUP] = (PVOID)open_close;
	usb_driver.MajorFunction[IRP_MJ_CLOSE] = (PVOID)open_close;
	usb_driver.MajorFunction[IRP_MJ_INTERNAL_DEVICE_CONTROL] = (PVOID)usb_request;
	usb_driver.MajorFunction[IRP_MJ_SYSTEM_CONTROL] = (PVOID)as_it_is;
	usb_driver.MajorFunction[IRP_MJ_POWER] = (PVOID)power;
	usb_driver.MajorFunction[IRP_MJ_PNP] = (PVOID)pnp;
	pads_wq = alloc_workqueue("glassbone_pads", WQ_UNBOUND | WQ_HIGHPRI, 0);
	if (!pads_wq)
		return;
	if (!make_bus() || input_register_handler(&pad_handler)) {
		if (bus)
			gb_devnode_end_own(bus, &bus_node);
		bus = NULL;
		destroy_workqueue(pads_wq);
		pads_wq = NULL;
	}
}

void gb_gamepads_stop(void)
{
	if (!bus)
		return;
	input_unregister_handler(&pad_handler);
	gb_pnp_settle(); /* the drivers let go of them */
	gb_devnode_end_own(bus, &bus_node);
	bus = NULL;
	destroy_workqueue(pads_wq);
	pads_wq = NULL;
}
