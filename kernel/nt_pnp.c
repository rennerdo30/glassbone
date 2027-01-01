// SPDX-License-Identifier: GPL-2.0-only
/*
 * The Plug and Play manager.
 *
 * A bus driver reports the devices that are connected to it. Each of them gets its name (nt_devnode.c), its key below "Enum" in the
 * registry, the best driver that Windows has for it (nt_driver_pick.c), and is started: the filters below, the driver, and the filters
 * above attach to it, in this order, and then hear that the device starts. After that it is asked for devices of its own.
 *
 * All of this happens on one thread, one device after the other. So nothing here has to expect that a device goes while it starts.
 *
 * A device that Windows knows but has no prepared driver for is left to setup, as on Windows: the service DeviceInstall hears about it,
 * reads the INF file, writes the registry and has the device started again.
 */
#include <linux/kernel.h>
#include <linux/jhash.h>
#include <linux/completion.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/refcount.h>
#include <linux/sched/signal.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/wait.h>
#include <linux/workqueue.h>

#include "driver_host.h"
#include "nt_cm.h"
#include "nt_cmnotify.h"
#include "nt_devquery.h"
#include "nt_devnode.h"
#include "nt_devprops.h"
#include "nt_driver_load.h"
#include "nt_driver_pick.h"
#include "nt_exports.h"
#include "nt_exports_internal.h"
#include "nt_ob.h"
#include "nt_pnp.h"
#include "nt_pnp_notify.h"
#include "nt_wnf.h"
#include "nt_worker.h"

#define CONTROL_SET   "\\Registry\\Machine\\System\\CurrentControlSet\\"
#define PATH_CHARS    256U
#define SERVICE_CHARS 64U
#define LIST_BYTES    1024U
#define ALREADY_LOADED ((NTSTATUS)0xC000010EL)
#define ENGLISH       0x409U
#define CLOSE_SECONDS 5U /* so long Windows 11 waits for programs to close a device that stops */

/* ---- Requests to the drivers of a device ---- */

static PDEVICE_OBJECT top_of(PDEVICE_OBJECT device)
{
	while (device->AttachedDevice)
		device = device->AttachedDevice;
	return device;
}

/* To the whole stack. Nobody limits how long a driver takes to start a device. */
static NTSTATUS ask(PDEVICE_OBJECT device, UCHAR what, ULONG_PTR arg1, ULONG_PTR arg2, ULONG_PTR *information)
{
	PDEVICE_OBJECT top = top_of(device);
	PIRP irp = gb_nt_alloc_irp((CCHAR)(top->StackSize + 1));
	PIO_STACK_LOCATION sl;
	NTSTATUS st;

	if (information)
		*information = 0;
	if (!irp)
		return STATUS_INSUFFICIENT_RESOURCES;
	irp->IoStatus.Status = STATUS_NOT_SUPPORTED;
	sl = irp->Tail.CurrentStackLocation - 1;
	sl->MajorFunction = IRP_MJ_PNP;
	sl->MinorFunction = what;
	sl->Parameters.Others.Arg1 = (PVOID)arg1;
	sl->Parameters.Others.Arg2 = (PVOID)arg2;
	st = gb_nt_call_driver_and_wait(top, irp);
	if (information && NT_SUCCESS(st))
		*information = irp->IoStatus.Information;
	gb_nt_free_irp(irp);
	return st;
}

/* ---- Devices without a bus ---- */

static DRIVER_OBJECT root_driver;

static NTSTATUS over(PIRP irp, NTSTATUS st)
{
	irp->IoStatus.Status = st;
	gb_nt_complete_request(irp, IO_NO_INCREMENT);
	return st;
}

static NTSTATUS NTAPI root_pnp(PDEVICE_OBJECT dev, PIRP irp)
{
	static const GUID internal_bus = { 0xc8dfebc8U, 0x6205U, 0x11d0U, { 0x9b, 0x05, 0x00, 0xa0, 0xc9, 0x11, 0xe8, 0xc3 } };
	PIO_STACK_LOCATION sl = irp->Tail.CurrentStackLocation;
	struct { GUID type; u32 legacy_type, number; } *bus;

	switch (sl->MinorFunction) {
	case IRP_MN_START_DEVICE:
	case IRP_MN_STOP_DEVICE:
	case IRP_MN_QUERY_REMOVE_DEVICE:
	case IRP_MN_REMOVE_DEVICE:
	case IRP_MN_SURPRISE_REMOVAL:
	case IRP_MN_QUERY_RESOURCES:
	case IRP_MN_QUERY_RESOURCE_REQUIREMENTS:
	case IRP_MN_FILTER_RESOURCE_REQUIREMENTS:
		return over(irp, STATUS_SUCCESS);
	case IRP_MN_QUERY_CAPABILITIES:
		if (sl->Parameters.Others.Arg1)
			((u32 *)sl->Parameters.Others.Arg1)[1] |= 1U << 6; /* SilentInstall */
		return over(irp, STATUS_SUCCESS);
	case IRP_MN_QUERY_PNP_DEVICE_STATE:
		irp->IoStatus.Information = 0;
		return over(irp, STATUS_SUCCESS);
	case IRP_MN_QUERY_BUS_INFORMATION:
		bus = gb_nt_pool_alloc(sizeof(*bus), 0x49426E50U, true);
		if (!bus)
			return over(irp, STATUS_INSUFFICIENT_RESOURCES);
		bus->type = internal_bus;
		irp->IoStatus.Information = (ULONG_PTR)bus;
		return over(irp, STATUS_SUCCESS);
	case IRP_MN_QUERY_INTERFACE:
		return over(irp, STATUS_NOT_SUPPORTED);
	default:
		return over(irp, irp->IoStatus.Status);
	}
}

static NTSTATUS NTAPI root_other(PDEVICE_OBJECT dev, PIRP irp)
{
	(void)dev;
	return over(irp, STATUS_SUCCESS);
}

bool gb_pnp_is_root_driver(const DRIVER_OBJECT *driver)
{
	return driver == &root_driver;
}

static void service_of(const struct gb_loaded_driver *drv, char *out, size_t size)
{
	char *dot;

	strscpy(out, drv->name, size);
	dot = strrchr(out, '.');
	if (dot)
		*dot = '\0';
}

bool gb_host_pdo_service_name(PDEVICE_OBJECT pdo, char *out, size_t size)
{
	if (!pdo || !out || size < 2 || pdo->DriverObject != &root_driver || !pdo->DeviceExtension)
		return false;
	service_of(pdo->DeviceExtension, out, size);
	return out[0];
}

static void start_root_device(struct gb_loaded_driver *drv)
{
	PDEVICE_OBJECT pdo;
	NTSTATUS st;

	if (drv->pnp_pdo || !NT_SUCCESS(gb_host_register_device(&root_driver, 0, NULL, 0x22, 0, 0, &pdo)))
		return;
	pdo->Flags = DO_BUS_ENUMERATED_DEVICE | DO_POWER_PAGABLE;
	pdo->DeviceExtension = drv;
	drv->pnp_pdo = pdo;
	st = (NTSTATUS)gb_win64_call2_catch((void *)drv->drv_obj->DriverExtension->AddDevice, (u64)(uintptr_t)drv->drv_obj,
					    (u64)(uintptr_t)pdo);
	if (NT_SUCCESS(st) && pdo->AttachedDevice)
		st = ask(pdo, IRP_MN_START_DEVICE, 0, 0, NULL);
	pr_info("glassbone: device of '%s' started: 0x%08x (attached=%px)\n", drv->name, (u32)st, pdo->AttachedDevice);
}

/* ---- The devices on buses ---- */

struct pnp_node {
	struct list_head list;
	PDEVICE_OBJECT pdo; /* with the reference that its bus has given for the node */
	PDEVICE_OBJECT bus;
	char name[GB_DEVNODE_NAME]; /* "" when the bus gave it none */
	u32 capabilities;
	unsigned int traits;
	u32 problem; /* GB_PROBLEM_*, 0 when it runs */
	struct list_head branch; /* while it stops, together with everything that is connected to it */
};

struct relations {
	ULONG count;
	GB_ONE_OR_MORE(PDEVICE_OBJECT, devices);
};

struct bus_work {
	struct work_struct work;
	PDEVICE_OBJECT bus;
};

struct order_work {
	struct work_struct work;
	struct completion done;
	refcount_t users; /* the worker, and who waits */
	char name[GB_DEVNODE_NAME];
	enum gb_pnp_order order;
	struct gb_pnp_veto veto;
	NTSTATUS result;
};

static struct workqueue_struct *pnp_wq;
static DECLARE_WAIT_QUEUE_HEAD(device_closed); /* the last file of a device was closed */
static DEFINE_MUTEX(nodes_lock);
static LIST_HEAD(nodes);
static LIST_HEAD(gone_nodes); /* their buses no longer report them; each before the device it was connected to */
static atomic_t unloading = ATOMIC_INIT(0);
/* Work queued but not finished. A work item may queue more before it drops its own count, so 0 means the device tree has settled. */
static atomic_t pending = ATOMIC_INIT(0);
static DECLARE_WAIT_QUEUE_HEAD(idle);
static struct task_struct *worker;
static const char *loading; /* the service whose driver the worker loads for a device */

static void work_done(void)
{
	if (atomic_dec_and_test(&pending))
		wake_up_all(&idle);
}

struct pnp_work {
	void (*fn)(void *arg);
	void *arg;
};

static void run_work(void *arg)
{
	const struct pnp_work *w = arg;

	WRITE_ONCE(worker, current);
	w->fn(w->arg);
	WRITE_ONCE(worker, NULL);
}

/*
 * Runs on a thread for drivers. What a driver causes from there, such as the start of another driver, stays on the same thread. So
 * everything that waits for this work can tell when it is part of it. False when the module goes.
 */
static bool do_work(void (*fn)(void *arg), void *arg)
{
	struct pnp_work w = { .fn = fn, .arg = arg };

	if (atomic_read(&unloading))
		return false;
	gb_on_system_worker(run_work, &w);
	return true;
}

static bool queue(struct work_struct *work)
{
	atomic_inc(&pending);
	return queue_work(pnp_wq, work);
}

/*
 * NT enumerates the devices present at boot in IoInitSystem, before smss starts any session. NtUserInitialize of a session's csrss.exe
 * lets win32k and dxgkrnl walk every display adapter and its children, so it must not run while one of them still starts.
 */
bool gb_host_pnp_wait_idle(unsigned int timeout_ms)
{
	if (READ_ONCE(worker) == current)
		return false; /* waiting on ourselves would only burn the timeout */
	return wait_event_killable_timeout(idle, !atomic_read(&pending) || atomic_read(&unloading), msecs_to_jiffies(timeout_ms)) > 0;
}

void gb_pnp_settle(void)
{
	if (pnp_wq && READ_ONCE(worker) != current)
		flush_workqueue(pnp_wq);
}

bool gb_pnp_is_child(PDEVICE_OBJECT device)
{
	struct pnp_node *n;
	bool found = false;

	mutex_lock(&nodes_lock);
	list_for_each_entry(n, &nodes, list)
		found |= n->pdo == device;
	mutex_unlock(&nodes_lock);
	return device && found;
}

/* ---- What a bus says about a device ---- */

/* BUS_QUERY_ID_TYPE */
#define ID_DEVICE     0U
#define ID_HARDWARE   1U
#define ID_COMPATIBLE 2U
#define ID_INSTANCE   3U
#define ID_CONTAINER  5U
/* DEVICE_TEXT_TYPE */
#define TEXT_DESCRIPTION 0U
#define TEXT_LOCATION    1U

struct device_capabilities {
	u16 size, version;
	u32 flags, address, number;
	u8  rest[0x30]; /* power */
};
static_assert(sizeof(struct device_capabilities) == 0x40);
/* The flags LockSupported to HardwareDisabled are those of CM_DEVCAP, two bits further. */
#define DEVCAP_OF(flags)   (((flags) >> 2) & 0xFFU)
#define CAPS_NO_DISPLAY_IN_UI BIT(17)

/* PNP_DEVICE_STATE */
#define STATE_DONT_DISPLAY   BIT(1)
#define STATE_FAILED         BIT(2)
#define STATE_NOT_DISABLEABLE BIT(5)

/* A text of the device, or a list with an empty text at the end, as the bus wrote it. The caller frees it. NULL: there is none */
static WCHAR *text_of(PDEVICE_OBJECT pdo, UCHAR what, ULONG_PTR which, bool is_list, u32 *chars)
{
	ULONG_PTR given;
	WCHAR *text, *copy;
	u32 n = 0;

	*chars = 0;
	if (!NT_SUCCESS(ask(pdo, what, which, what == IRP_MN_QUERY_DEVICE_TEXT ? ENGLISH : 0, &given)) || !given)
		return NULL;
	text = (WCHAR *)given;
	while (n < LIST_BYTES && (text[n] || (is_list && n && text[n - 1])))
		n++;
	if (!is_list || !n) /* its end */
		n++;
	copy = n > 1 ? kzalloc((n + 2) * sizeof(WCHAR), GFP_KERNEL) : NULL;
	if (copy) {
		memcpy(copy, text, n * sizeof(WCHAR));
		copy[n - 1] = 0;
		*chars = is_list ? n + 1 : n;
		if (is_list)
			copy[n] = 0;
	}
	gb_nt_pool_free(text);
	return copy;
}

static void to_ascii(const WCHAR *text, u32 chars, char *out, size_t size)
{
	size_t i;

	memset(out, 0, size);
	for (i = 0; text && i < chars && i + 1 < size; i++)
		out[i] = text[i] < 0x80 ? (char)text[i] : '?';
}

struct about {
	WCHAR *hardware, *compatible;
	u32 hardware_chars, compatible_chars;
	char hardware_a[LIST_BYTES], compatible_a[LIST_BYTES];
};

static void query_ids(PDEVICE_OBJECT pdo, struct about *a)
{
	a->hardware = text_of(pdo, IRP_MN_QUERY_ID, ID_HARDWARE, true, &a->hardware_chars);
	a->compatible = text_of(pdo, IRP_MN_QUERY_ID, ID_COMPATIBLE, true, &a->compatible_chars);
	to_ascii(a->hardware, a->hardware_chars, a->hardware_a, sizeof(a->hardware_a) - 1);
	to_ascii(a->compatible, a->compatible_chars, a->compatible_a, sizeof(a->compatible_a) - 1);
}

static void free_about(struct about *a)
{
	if (a) {
		kfree(a->hardware);
		kfree(a->compatible);
	}
	kfree(a);
}

/* The name that the whole system knows the device by */
static void name_node(struct pnp_node *n, struct device_capabilities *caps)
{
	WCHAR *id, *number;
	char id_a[96], number_a[64];
	u32 id_chars, number_chars;

	*caps = (struct device_capabilities){ .size = sizeof(*caps), .version = 1, .address = ~0U, .number = ~0U };
	id = text_of(n->pdo, IRP_MN_QUERY_ID, ID_DEVICE, false, &id_chars);
	number = text_of(n->pdo, IRP_MN_QUERY_ID, ID_INSTANCE, false, &number_chars);
	if (!NT_SUCCESS(ask(n->pdo, IRP_MN_QUERY_CAPABILITIES, (ULONG_PTR)caps, 0, NULL)))
		caps->flags = 0;
	n->capabilities = DEVCAP_OF(caps->flags);
	n->traits = caps->flags & CAPS_NO_DISPLAY_IN_UI ? GB_DEVNODE_HIDDEN : 0;
	if (id && number) {
		to_ascii(id, id_chars, id_a, sizeof(id_a));
		to_ascii(number, number_chars, number_a, sizeof(number_a));
		gb_devnode_name_child(n->pdo, n->bus, id_a, number_a, n->capabilities, n->traits);
		if (!gb_devnode_instance(n->pdo, n->name, sizeof(n->name)))
			n->name[0] = '\0';
	}
	kfree(id);
	kfree(number);
}

static void write_number(const char *key, const char *value, u32 number)
{
	gb_cm_write(key, value, GB_REG_DWORD, &number, sizeof(number));
}

/*
 * Everything that is one thing for people, a headset with its microphone and its buttons, has one container. A bus can name it. A device
 * that can be unplugged is one of its own otherwise, and what is connected to it or built in belongs to what it is connected to.
 */
static void note_container(const struct pnp_node *n, const char *key)
{
	u32 chars;
	WCHAR *given = text_of(n->pdo, IRP_MN_QUERY_ID, ID_CONTAINER, false, &chars), wide[40] = { };
	u32 hash[4], i;
	char text[40];
	GUID own;

	if (!given && n->capabilities & GB_DEVCAP_REMOVABLE) {
		for (i = 0; i < ARRAY_SIZE(hash); i++)
			hash[i] = jhash(n->name, strlen(n->name), i);
		memcpy(&own, hash, sizeof(own));
		own.Data3 = (own.Data3 & 0x0FFF) | 0x5000; /* made from a name */
		own.Data4[0] = (own.Data4[0] & 0x3F) | 0x80;
		snprintf(text, sizeof(text), "{%pUl}", &own);
	} else if (!given) {
		gb_devnode_container(n->bus, &own);
		snprintf(text, sizeof(text), "{%pUl}", &own);
	}
	if (given)
		gb_cm_write(key, "ContainerID", GB_REG_SZ, given, chars * sizeof(WCHAR));
	else
		gb_cm_write(key, "ContainerID", GB_REG_SZ, wide, (gb_ascii_to_utf16(text, wide, ARRAY_SIZE(wide) - 1) + 1) * sizeof(WCHAR));
	kfree(given);
}

/* Its key below "Enum". What setup and the driver noted there stays from one time to the next. */
static void note_device(const struct pnp_node *n, const struct about *a, const struct device_capabilities *caps)
{
	char *key = kasprintf(GFP_KERNEL, CONTROL_SET "Enum\\%s", n->name), *parameters;
	WCHAR *text;
	u32 chars;

	if (!key || !NT_SUCCESS(gb_cm_make_key(key))) {
		kfree(key);
		return;
	}
	if (a->hardware)
		gb_cm_write(key, "HardwareID", GB_REG_MULTI_SZ, a->hardware, a->hardware_chars * sizeof(WCHAR));
	if (a->compatible)
		gb_cm_write(key, "CompatibleIDs", GB_REG_MULTI_SZ, a->compatible, a->compatible_chars * sizeof(WCHAR));
	write_number(key, "Capabilities", n->capabilities);
	if (caps->address != ~0U)
		write_number(key, "Address", caps->address);
	if (caps->number != ~0U)
		write_number(key, "UINumber", caps->number);
	text = text_of(n->pdo, IRP_MN_QUERY_DEVICE_TEXT, TEXT_LOCATION, false, &chars);
	if (text)
		gb_cm_write(key, "LocationInformation", GB_REG_SZ, text, chars * sizeof(WCHAR));
	kfree(text);
	text = text_of(n->pdo, IRP_MN_QUERY_DEVICE_TEXT, TEXT_DESCRIPTION, false, &chars);
	if (text)
		gb_devnode_reported_as(n->pdo, text, chars * sizeof(WCHAR));
	kfree(text);
	note_container(n, key);
	parameters = kasprintf(GFP_KERNEL, "%s\\Device Parameters", key);
	if (parameters)
		gb_cm_make_key(parameters);
	kfree(parameters);
	kfree(key);
}

static void note_bus(const struct pnp_node *n)
{
	ULONG_PTR bus;

	if (NT_SUCCESS(ask(n->pdo, IRP_MN_QUERY_BUS_INFORMATION, 0, 0, &bus)) && bus) {
		gb_devnode_on_bus(n->pdo, (const GUID *)bus, ((const u32 *)bus)[4], ((const u32 *)bus)[5]);
		gb_nt_pool_free((void *)bus);
	}
}

/* ---- The drivers of a device ---- */

struct names { /* of services */
	WCHAR text[LIST_BYTES / sizeof(WCHAR)];
	char ascii[LIST_BYTES];
};

/* Loads the driver if it has to, and lets it attach to the device. What is wrong, as the Device Manager knows it, or 0 */
static u32 add_driver(PDEVICE_OBJECT pdo, const char *service)
{
	char key[128], image[GLASSBONE_MAX_NAME];
	WCHAR wide[128];
	UNICODE_STRING name = { .Buffer = wide };
	struct gb_loaded_driver *drv;
	struct gb_driver_scope scope;
	PDRIVER_ADD_DEVICE add;
	NTSTATUS st;

	snprintf(key, sizeof(key), CONTROL_SET "Services\\%s", service);
	name.Length = (USHORT)(gb_ascii_to_utf16(key, wide, ARRAY_SIZE(wide)) * sizeof(WCHAR));
	name.MaximumLength = name.Length;
	WRITE_ONCE(loading, service);
	st = gb_load_driver(&name);
	WRITE_ONCE(loading, NULL);
	if ((!NT_SUCCESS(st) && st != ALREADY_LOADED) || !gb_driver_image(&name, image, sizeof(image)))
		return GB_PROBLEM_DRIVER_NOT_LOADED;
	drv = gb_host_hold_driver(image, &scope);
	if (!drv)
		return GB_PROBLEM_DRIVER_NOT_LOADED;
	add = drv->drv_obj->DriverExtension ? drv->drv_obj->DriverExtension->AddDevice : NULL;
	st = add ? (NTSTATUS)gb_win64_call2_catch((void *)add, (u64)(uintptr_t)drv->drv_obj, (u64)(uintptr_t)pdo) : STATUS_NOT_SUPPORTED;
	gb_driver_scope_leave(&scope);
	if (!NT_SUCCESS(st))
		pr_info("glassbone: %s does not take the device: 0x%08x\n", service, (u32)st);
	return NT_SUCCESS(st) ? 0 : GB_PROBLEM_NOT_ADDED;
}

/* A list in the registry, for instance the filters of a device or of its class */
static u32 add_drivers(PDEVICE_OBJECT pdo, const char *key, const char *value, struct names *names)
{
	const char *service;
	u32 bytes, problem = 0;

	bytes = gb_cm_read(key, value, names->text, sizeof(names->text));
	to_ascii(names->text, bytes / sizeof(WCHAR), names->ascii, sizeof(names->ascii) - 1);
	for (service = names->ascii; *service && !problem; service += strlen(service) + 1)
		problem = add_driver(pdo, service);
	return problem;
}

static u32 add_all_drivers(const struct pnp_node *n, const char *key)
{
	struct names *names = kzalloc(sizeof(*names), GFP_KERNEL);
	char class_key[160] = "", class[48];
	u32 problem = 0, bytes;
	WCHAR *wide;

	if (!names)
		return GB_PROBLEM_NOT_ADDED;
	wide = names->text;
	bytes = gb_cm_read(key, "ClassGUID", wide, sizeof(names->text));
	to_ascii(wide, bytes / sizeof(WCHAR), class, sizeof(class));
	snprintf(class_key, sizeof(class_key), CONTROL_SET "Control\\Class\\%s", class);

	problem = add_drivers(n->pdo, key, "LowerFilters", names);
	if (!problem && class[0])
		problem = add_drivers(n->pdo, class_key, "LowerFilters", names);
	if (!problem)
		problem = add_drivers(n->pdo, key, "Service", names);
	if (!problem)
		problem = add_drivers(n->pdo, key, "UpperFilters", names);
	if (!problem && class[0])
		problem = add_drivers(n->pdo, class_key, "UpperFilters", names);
	kfree(names);
	return problem;
}

/* Setup notes in the flags that it has to look at the device again. Without any flags nobody has looked at it yet. */
#define FLAG_DISABLED       BIT(0)
#define FLAG_FAILED_INSTALL BIT(6)
#define FLAG_REINSTALL      BIT(5)

static bool is_disabled(const char *key)
{
	u32 flags = 0;

	gb_cm_read(key, "ConfigFlags", &flags, sizeof(flags));
	return flags & FLAG_DISABLED;
}

static bool is_configured(const char *key)
{
	u32 flags;

	return gb_cm_read(key, "ConfigFlags", &flags, sizeof(flags)) == sizeof(flags) && !(flags & (FLAG_REINSTALL | FLAG_FAILED_INSTALL));
}

/* umpnpmgr.dll, the service DeviceInstall, is started by this state and looks for devices without a driver. */
static void ask_setup(void)
{
	static const u64 device_install_requested = 0x0296003DA3BC1075ULL; /* WNF_PNPC_DEVICE_INSTALL_REQUESTED */
	const NTSTATUS st = gb_wnf_update_kernel(&device_install_requested, NULL, 0, NULL, 0, 0, false);

	if (!NT_SUCCESS(st))
		pr_info("glassbone: setup does not hear of a new device: 0x%08x\n", (u32)st);
}

static void queue_bus(PDEVICE_OBJECT bus);

/* Gives the device its driver and starts it */
static void start_node(struct pnp_node *n, const struct about *a)
{
	char *key = kasprintf(GFP_KERNEL, CONTROL_SET "Enum\\%s", n->name);
	struct gb_driver_choice *choice = kzalloc(sizeof(*choice), GFP_KERNEL);
	u32 problem = GB_PROBLEM_NOT_CONFIGURED;
	ULONG_PTR state = 0;
	NTSTATUS st = STATUS_SUCCESS;

	if (!key || !choice)
		goto out;
	if (n->name[0] && !is_configured(key) && gb_driver_choose(a->hardware_a, a->compatible_a, choice) && choice->is_prepared)
		gb_driver_configure(n->name, choice);
	if (n->name[0])
		gb_devprops_load(n->pdo, n->name);
	if (n->name[0] && is_disabled(key))
		problem = GB_PROBLEM_DISABLED;
	else if (n->name[0] && is_configured(key))
		problem = add_all_drivers(n, key);
	else if (n->capabilities & GB_DEVCAP_RAW_DEVICE_OK || !n->name[0])
		problem = 0;
	if (!problem)
		gb_cmnotify_device(n->name, GB_CM_DEVICE_FOUND);
	if (!problem) {
		st = ask(n->pdo, IRP_MN_START_DEVICE, 0, 0, NULL);
		problem = NT_SUCCESS(st) ? 0 : GB_PROBLEM_NOT_STARTED;
	}
	if (!problem) {
		ask(n->pdo, IRP_MN_QUERY_PNP_DEVICE_STATE, 0, 0, &state);
		n->traits |= (state & STATE_DONT_DISPLAY ? GB_DEVNODE_HIDDEN : 0) | (state & STATE_NOT_DISABLEABLE ? GB_DEVNODE_STAYS_ON : 0);
		problem = state & STATE_FAILED ? GB_PROBLEM_DRIVER_SAYS_FAILED : 0;
	}
	if (problem && n->pdo->AttachedDevice)
		ask(n->pdo, IRP_MN_REMOVE_DEVICE, 0, 0, NULL);
	n->problem = problem;
	gb_devnode_started(n->pdo, n->capabilities, n->traits, problem);
	pr_info("glassbone: device %s: %s, problem %u, 0x%08x\n", n->name[0] ? n->name : "without a name",
		problem ? "not started" : "started", problem, (u32)st);
	if (!problem) {
		gb_cmnotify_device(n->name, GB_CM_DEVICE_STARTED);
		queue_bus(n->pdo);
	} else if (problem == GB_PROBLEM_NOT_CONFIGURED) {
		gb_cmnotify_device(n->name, GB_CM_DEVICE_FOUND);
		ask_setup();
	}
out:
	kfree(choice);
	kfree(key);
}

static void start_again(struct pnp_node *n)
{
	struct about *a = kzalloc(sizeof(*a), GFP_KERNEL);

	if (!a)
		return;
	query_ids(n->pdo, a);
	start_node(n, a);
	free_about(a);
}

static void new_node(struct pnp_node *n)
{
	struct device_capabilities caps;
	struct about *a = kzalloc(sizeof(*a), GFP_KERNEL);

	if (!a)
		return;
	name_node(n, &caps);
	query_ids(n->pdo, a);
	if (n->name[0])
		note_device(n, a, &caps);
	note_bus(n);
	/* The bus driver hears that the device has its place in the tree, before the driver of the device attaches. */
	ask(n->pdo, IRP_MN_DEVICE_ENUMERATED, 0, 0, NULL);
	start_node(n, a);
	free_about(a);
}

/* ---- Devices that are pulled out ---- */

static bool is_reported(const struct relations *all, PDEVICE_OBJECT device)
{
	ULONG i;

	for (i = 0; all && i < all->count; i++)
		if (all->devices[i] == device)
			return true;
	return false;
}

/* Has a program or a driver opened a device of this stack? */
static bool is_open(PDEVICE_OBJECT device)
{
	for (; device; device = device->AttachedDevice)
		if (atomic_read((atomic_t *)&device->ReferenceCount) > 0)
			return true;
	return false;
}

static struct pnp_node *next_to_remove(void)
{
	struct pnp_node *n, *other;

	list_for_each_entry(n, &gone_nodes, list) {
		bool waits = is_open(n->pdo);

		list_for_each_entry(other, &gone_nodes, list)
			waits |= other->bus == n->pdo;
		if (!waits)
			return n;
	}
	return NULL;
}

/* A device goes when it is closed. Its bus driver deletes it with this request. */
static void remove_gone(void)
{
	struct pnp_node *n;

	for (;;) {
		mutex_lock(&nodes_lock);
		smp_mb(); /* the device is in the list, and only then is it asked who has it open; see gb_host_device_closed */
		n = next_to_remove();
		if (n)
			list_del(&n->list);
		mutex_unlock(&nodes_lock);
		if (!n)
			return;
		ask(n->pdo, IRP_MN_REMOVE_DEVICE, 0, 0, NULL);
		gb_ob_dereference(n->pdo);
		kfree(n);
	}
}

static void remove_gone_by_itself(void *unused)
{
	(void)unused;
	remove_gone();
}

static void gone_work_runs(struct work_struct *work)
{
	(void)work;
	do_work(remove_gone_by_itself, NULL);
}

static DECLARE_WORK(gone_work, gone_work_runs);

void gb_host_device_opened(PDEVICE_OBJECT device)
{
	atomic_inc((atomic_t *)&device->ReferenceCount);
}

void gb_host_device_closed(PDEVICE_OBJECT device)
{
	if (!atomic_dec_and_test((atomic_t *)&device->ReferenceCount))
		return;
	wake_up_all(&device_closed);
	if (!list_empty_careful(&gone_nodes) && !atomic_read(&unloading))
		queue_work(pnp_wq, &gone_work);
}

/*
 * What the bus no longer reports has been pulled out, and with it everything that was connected to it. Programs do not find such a
 * device any more from now on, also when somebody still has it open. The same device can come back at once under the same name.
 * @all NULL: the bus itself stops.
 */
static void pull_out_missing(PDEVICE_OBJECT bus, const struct relations *all)
{
	struct pnp_node *n, *next, *parent;
	LIST_HEAD(gone);

	mutex_lock(&nodes_lock);
	list_for_each_entry_safe(n, next, &nodes, list)
		if (n->bus == bus && !is_reported(all, n->pdo))
			list_move(&n->list, &gone);
	list_for_each_entry_reverse(parent, &gone, list)
		list_for_each_entry_safe(n, next, &nodes, list)
			if (n->bus == parent->pdo)
				list_move(&n->list, &gone);
	mutex_unlock(&nodes_lock);
	if (list_empty(&gone))
		return;
	list_for_each_entry(n, &gone, list) {
		ask(n->pdo, IRP_MN_SURPRISE_REMOVAL, 0, 0, NULL);
		gb_dev_iface_unregister_pdo(n->pdo);
		gb_pnp_tell_target(n->pdo, GB_PNP_REMOVE_COMPLETE);
		gb_cmnotify_target(n->pdo, GB_PNP_REMOVE_COMPLETE, NULL);
		gb_cmnotify_device(n->name, GB_CM_DEVICE_REMOVED);
		pr_info("glassbone: device %s: gone\n", n->name);
	}
	mutex_lock(&nodes_lock);
	list_splice_tail(&gone, &gone_nodes);
	mutex_unlock(&nodes_lock);
	remove_gone();
}

/* ---- Buses ---- */

/* NULL when the device is known. A new one keeps the reference that comes with it. */
static struct pnp_node *add_node(PDEVICE_OBJECT bus, PDEVICE_OBJECT device)
{
	struct pnp_node *n;

	if (gb_pnp_is_child(device))
		return NULL;
	n = kzalloc(sizeof(*n), GFP_KERNEL);
	if (!n)
		return NULL;
	n->pdo = device;
	n->bus = bus;
	mutex_lock(&nodes_lock);
	list_add_tail(&n->list, &nodes);
	mutex_unlock(&nodes_lock);
	return n;
}

static struct pnp_node *node_of(PDEVICE_OBJECT device)
{
	struct pnp_node *n, *found = NULL;

	mutex_lock(&nodes_lock);
	list_for_each_entry(n, &nodes, list)
		if (n->pdo == device)
			found = n;
	mutex_unlock(&nodes_lock);
	return found; /* only the worker takes nodes out */
}

/* @by_hand: somebody wants devices back that were removed by hand */
static void look_at_bus(PDEVICE_OBJECT bus, bool by_hand)
{
	struct relations *all;
	ULONG_PTR given;
	ULONG i;

	if (!NT_SUCCESS(ask(bus, IRP_MN_QUERY_DEVICE_RELATIONS, 0 /* BusRelations */, 0, &given)) || !given)
		return;
	all = (struct relations *)given;
	pull_out_missing(bus, all);
	for (i = 0; i < all->count; i++) {
		struct pnp_node *n;

		if (!all->devices[i])
			continue;
		n = add_node(bus, all->devices[i]);
		if (n) {
			new_node(n);
			continue;
		}
		n = by_hand ? node_of(all->devices[i]) : NULL;
		if (n && n->problem == GB_PROBLEM_REMOVED)
			start_again(n);
		gb_ob_dereference(all->devices[i]);
	}
	gb_nt_pool_free(all);
}

static void look_at_changed_bus(void *bus)
{
	look_at_bus(bus, false);
}

static void bus_work_runs(struct work_struct *work)
{
	struct bus_work *w = container_of(work, struct bus_work, work);

	do_work(look_at_changed_bus, w->bus);
	kfree(w);
	work_done();
}

static void queue_bus(PDEVICE_OBJECT bus)
{
	struct bus_work *w = kzalloc(sizeof(*w), GFP_ATOMIC);

	if (!w)
		return;
	INIT_WORK(&w->work, bus_work_runs);
	w->bus = bus;
	queue(&w->work);
}

void gb_pnp_invalidate_device_relations(PDEVICE_OBJECT bus, ULONG type)
{
	if (bus && !type /* BusRelations */ && pnp_wq && !atomic_read(&unloading))
		queue_bus(bus);
}

/* ---- What programs do with a device ---- */

static struct pnp_node *find_node(const char *name)
{
	struct pnp_node *n, *found = NULL;

	mutex_lock(&nodes_lock);
	list_for_each_entry(n, &nodes, list)
		if (!strcasecmp(n->name, name))
			found = n;
	mutex_unlock(&nodes_lock);
	return found;
}

/* The device and everything that is connected to it, each behind what it is connected to */
static void collect(struct pnp_node *n, struct list_head *branch)
{
	struct pnp_node *above, *other;

	mutex_lock(&nodes_lock);
	list_add_tail(&n->branch, branch);
	list_for_each_entry(above, branch, branch)
		list_for_each_entry(other, &nodes, list)
			if (other->bus == above->pdo)
				list_add_tail(&other->branch, branch);
	mutex_unlock(&nodes_lock);
}

/* It is no longer there. When its bus reports it again, it is a new device. */
static void forget_node(struct pnp_node *n)
{
	gb_dev_iface_unregister_pdo(n->pdo);
	mutex_lock(&nodes_lock);
	list_del(&n->list);
	mutex_unlock(&nodes_lock);
	gb_ob_dereference(n->pdo);
	kfree(n);
}

/* Who has the device open can close it now. What is still open then keeps it. */
static NTSTATUS agrees_to_stop(const struct pnp_node *n, struct gb_pnp_veto *veto)
{
	NTSTATUS st;

	strscpy(veto->name, n->name, sizeof(veto->name));
	if (n->problem)
		return STATUS_SUCCESS;
	st = gb_cmnotify_target(n->pdo, GB_PNP_QUERY_REMOVE, veto);
	if (!NT_SUCCESS(st))
		return st;
	veto->by = GB_PNP_OBJECTION_DRIVER;
	st = gb_pnp_tell_target(n->pdo, GB_PNP_QUERY_REMOVE);
	if (!NT_SUCCESS(st))
		return st;
	veto->by = GB_PNP_OBJECTION_DEVICE;
	st = ask(n->pdo, IRP_MN_QUERY_REMOVE_DEVICE, 0, 0, NULL);
	return st == STATUS_NOT_SUPPORTED ? STATUS_SUCCESS : st;
}

static bool is_branch_open(const struct list_head *branch, struct gb_pnp_veto *veto)
{
	const struct pnp_node *n;

	list_for_each_entry_reverse(n, branch, branch)
		if (!n->problem && is_open(n->pdo)) {
			veto->by = GB_PNP_OBJECTION_OPEN;
			strscpy(veto->name, n->name, sizeof(veto->name));
			return true;
		}
	return false;
}

/*
 * Stops a device in order: everything that is connected to it first. All of them are asked before the first one stops, and when one
 * does not agree, those that were asked hear that it goes on. Afterwards only the device itself is left in the tree, without a driver.
 */
static NTSTATUS stop_branch(struct pnp_node *top, struct gb_pnp_veto *veto)
{
	struct pnp_node *n, *next;
	NTSTATUS st = STATUS_SUCCESS;
	LIST_HEAD(branch);

	collect(top, &branch);
	list_for_each_entry_reverse(n, &branch, branch) {
		st = agrees_to_stop(n, veto);
		if (!NT_SUCCESS(st))
			break;
	}
	/* Many programs only close a device when its interface goes, and drivers let that go now. */
	if (NT_SUCCESS(st) && !wait_event_timeout(device_closed, !is_branch_open(&branch, veto), secs_to_jiffies(CLOSE_SECONDS))) {
		st = STATUS_UNSUCCESSFUL;
		n = list_first_entry(&branch, struct pnp_node, branch);
	}
	if (!NT_SUCCESS(st)) {
		for (; !list_entry_is_head(n, &branch, branch); n = list_next_entry(n, branch)) {
			if (n->problem)
				continue;
			ask(n->pdo, IRP_MN_CANCEL_REMOVE_DEVICE, 0, 0, NULL);
			gb_pnp_tell_target(n->pdo, GB_PNP_REMOVE_CANCELLED);
			if (veto->by != GB_PNP_OBJECTION_PROGRAM)
				gb_cmnotify_target(n->pdo, GB_PNP_REMOVE_CANCELLED, NULL);
		}
		pr_info("glassbone: device %s does not stop: %s, objection %u, 0x%08x\n", top->name, veto->name, veto->by, (u32)st);
		return STATUS_PLUGPLAY_QUERY_VETOED;
	}
	list_for_each_entry_safe_reverse(n, next, &branch, branch) {
		if (!n->problem)
			gb_cmnotify_target(n->pdo, GB_PNP_REMOVE_PENDING, NULL);
		gb_dev_iface_disable_all(n->pdo);
		if (!n->problem) {
			gb_pnp_tell_target(n->pdo, GB_PNP_REMOVE_COMPLETE);
			ask(n->pdo, IRP_MN_REMOVE_DEVICE, 0, 0, NULL);
		}
		if (n != top) {
			gb_cmnotify_device(n->name, GB_CM_DEVICE_REMOVED);
			forget_node(n);
		}
	}
	return STATUS_SUCCESS;
}
static NTSTATUS delete_notes(const char *instance)
{
	char *key = kasprintf(GFP_KERNEL, CONTROL_SET "Enum\\%s", instance);
	const NTSTATUS st = key ? gb_cm_delete_path(key) : STATUS_INSUFFICIENT_RESOURCES;

	kfree(key);
	return st;
}

static void choose_driver(struct pnp_node *n)
{
	struct gb_driver_choice *choice = kzalloc(sizeof(*choice), GFP_KERNEL);
	struct about *a = kzalloc(sizeof(*a), GFP_KERNEL);

	if (choice && a) {
		query_ids(n->pdo, a);
		if (gb_driver_choose(a->hardware_a, a->compatible_a, choice) && choice->is_prepared)
			gb_driver_configure(n->name, choice);
	}
	free_about(a);
	kfree(choice);
}

/* All buses that have devices, and all devices, which may be buses */
static void look_everywhere(void)
{
	struct pnp_node *n;
	PDEVICE_OBJECT *all;
	size_t count = 0, i, j;

	mutex_lock(&nodes_lock);
	list_for_each_entry(n, &nodes, list)
		count += 2;
	all = kvcalloc(count + 1, sizeof(*all), GFP_KERNEL);
	count = 0;
	list_for_each_entry(n, &nodes, list) {
		if (!all)
			break;
		all[count++] = n->bus;
		if (!n->problem)
			all[count++] = n->pdo;
	}
	for (i = 0; i < count; i++)
		gb_ob_reference(all[i]);
	mutex_unlock(&nodes_lock);
	for (i = 0; i < count; i++) {
		for (j = 0; j < i && all[j] != all[i]; j++)
			;
		if (j == i && (!gb_pnp_is_child(all[i]) || node_of(all[i])))
			look_at_bus(all[i], true);
	}
	for (i = 0; i < count; i++)
		gb_ob_dereference(all[i]);
	kvfree(all);
}

static NTSTATUS stop_node(struct pnp_node *n, enum gb_pnp_order order, struct gb_pnp_veto *veto)
{
	const u32 problem = order == GB_PNP_DISABLE ? GB_PROBLEM_DISABLED : order == GB_PNP_EJECT ? GB_PROBLEM_EJECTED : GB_PROBLEM_REMOVED;
	NTSTATUS st;

	if (order == GB_PNP_DISABLE && n->traits & GB_DEVNODE_STAYS_ON) {
		veto->by = GB_PNP_OBJECTION_STAYS_ON;
		strscpy(veto->name, n->name, sizeof(veto->name));
		return STATUS_PLUGPLAY_QUERY_VETOED;
	}
	st = stop_branch(n, veto);
	if (!NT_SUCCESS(st))
		return st;
	if (order == GB_PNP_EJECT)
		ask(n->pdo, IRP_MN_EJECT, 0, 0, NULL);
	n->problem = problem;
	gb_devnode_started(n->pdo, n->capabilities, n->traits, problem);
	gb_devquery_notify_prop_change(false, n->name);
	gb_cmnotify_devices_changed();
	pr_info("glassbone: device %s: stopped, problem %u\n", n->name, problem);
	return STATUS_SUCCESS;
}

static NTSTATUS result_of(struct order_work *w)
{
	struct pnp_node *n = find_node(w->name);
	NTSTATUS st;

	if (w->order == GB_PNP_ENUMERATE && !strcasecmp(w->name, GB_DEVNODE_ROOT)) {
		look_everywhere();
		return STATUS_SUCCESS;
	}
	if (!n && w->order == GB_PNP_UNINSTALL && !gb_devnode_exists(w->name))
		return delete_notes(w->name); /* it is not here now */
	if (!n)
		return STATUS_NO_SUCH_DEVICE;
	switch (w->order) {
	case GB_PNP_START:
		if (n->problem)
			start_again(n);
		gb_devquery_notify_prop_change(false, n->name);
		return STATUS_SUCCESS;
	case GB_PNP_CONFIGURE:
		choose_driver(n);
		return STATUS_SUCCESS;
	case GB_PNP_ENUMERATE:
		if (!n->problem)
			look_at_bus(n->pdo, true);
		return STATUS_SUCCESS;
	case GB_PNP_REMOVE:
	case GB_PNP_DISABLE:
	case GB_PNP_EJECT:
		return stop_node(n, w->order, &w->veto);
	case GB_PNP_UNINSTALL:
		st = stop_node(n, w->order, &w->veto);
		if (!NT_SUCCESS(st))
			return st;
		forget_node(n);
		return delete_notes(w->name);
	}
	return STATUS_INVALID_PARAMETER;
}

static void carry_out(void *work)
{
	struct order_work *w = work;

	w->result = result_of(w);
}

static void order_put(struct order_work *w)
{
	if (refcount_dec_and_test(&w->users))
		kfree(w);
}

static void order_runs(struct work_struct *work)
{
	struct order_work *w = container_of(work, struct order_work, work);

	if (!do_work(carry_out, w))
		w->result = STATUS_DELETE_PENDING;
	complete_all(&w->done);
	order_put(w);
	work_done();
}

NTSTATUS gb_pnp_order(const char *instance, enum gb_pnp_order order, struct gb_pnp_veto *veto)
{
	struct order_work *w;
	NTSTATUS st = STATUS_SUCCESS;

	if (!pnp_wq || atomic_read(&unloading))
		return STATUS_DELETE_PENDING;
	w = kzalloc(sizeof(*w), GFP_KERNEL);
	if (!w)
		return STATUS_INSUFFICIENT_RESOURCES;
	INIT_WORK(&w->work, order_runs);
	init_completion(&w->done);
	refcount_set(&w->users, 2);
	strscpy(w->name, instance, sizeof(w->name));
	w->order = order;
	queue(&w->work);
	if (veto && READ_ONCE(worker) != current) {
		if (wait_for_completion_killable(&w->done)) {
			st = STATUS_THREAD_IS_TERMINATING;
		} else {
			*veto = w->veto;
			st = w->result;
		}
	}
	order_put(w);
	return st;
}

/* ---- Drivers come and go ---- */

/* 0 to 4. Without a service in the registry, such as for a driver of the tests, it counts as one of the system. */
static u32 start_type(const char *service)
{
	char key[160];
	u32 type = 1;

	snprintf(key, sizeof(key), CONTROL_SET "Services\\%s", service);
	gb_cm_read(key, "Start", &type, sizeof(type));
	return type;
}

void gb_pnp_start_driver(struct gb_loaded_driver *drv)
{
	char service[GLASSBONE_MAX_NAME];
	const char *wanted = READ_ONCE(loading);

	if (!drv->drv_obj || !drv->drv_obj->DriverExtension || !drv->drv_obj->DriverExtension->AddDevice)
		return;
	service_of(drv, service, sizeof(service));
	if ((wanted && !strcasecmp(service, wanted)) || start_type(service) > 1U)
		return;
	start_root_device(drv);
	/* The next driver or a session of win32k may use these devices at once. */
	gb_pnp_settle();
}

void gb_pnp_forget_children_of(const DRIVER_OBJECT *driver)
{
	struct list_head *const lists[] = { &nodes, &gone_nodes };
	struct pnp_node *n, *next;
	LIST_HEAD(old);
	size_t i;

	mutex_lock(&nodes_lock);
	for (i = 0; i < ARRAY_SIZE(lists); i++)
		list_for_each_entry_safe(n, next, lists[i], list)
			if (!driver || n->pdo->DriverObject == driver)
				list_move(&n->list, &old);
	mutex_unlock(&nodes_lock);
	list_for_each_entry_safe(n, next, &old, list) {
		gb_ob_dereference(n->pdo);
		kfree(n);
	}
}

int gb_pnp_init(void)
{
	int i;

	atomic_set(&unloading, 0);
	memset(&root_driver, 0, sizeof(root_driver));
	root_driver.Type = 4; /* IO_TYPE_DRIVER */
	root_driver.Size = sizeof(root_driver);
	for (i = 0; i <= IRP_MJ_MAXIMUM_FUNCTION; i++)
		root_driver.MajorFunction[i] = root_other;
	root_driver.MajorFunction[IRP_MJ_PNP] = root_pnp;
	pnp_wq = alloc_ordered_workqueue("glassbone_pnp", WQ_MEM_RECLAIM);
	return pnp_wq ? 0 : -ENOMEM;
}

void gb_pnp_begin_unload(void)
{
	atomic_set(&unloading, 1);
	wake_up_all(&idle);
}

void gb_pnp_end_work(void)
{
	if (pnp_wq)
		destroy_workqueue(pnp_wq);
	pnp_wq = NULL;
}
