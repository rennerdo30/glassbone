// SPDX-License-Identifier: GPL-2.0-only
/*
 * Event Tracing for Windows: NtTraceControl as user-mode providers use it
 * (see nt_etw.h). Layouts and status codes follow ntdll's EtwpRegisterProvider,
 * EtwpRegisterTpNotificationOnce, EtwEventActivityIdControl and
 * EtwpSetProviderTraits and the kernel's EtwpRegisterUMProvider,
 * EtwpAddNotificationEvent and EtwpSetProviderTraitsUm of the image.
 *
 * There are no trace sessions yet, so no provider is enabled: a registration
 * reports empty enable information and no notification is ever queued. The
 * session and consumer functions report STATUS_NOT_SUPPORTED.
 */
#include <linux/kernel.h>
#include <linux/random.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uaccess.h>

#include "nt_etw.h"
#include "nt_ke.h"
#include "nt_ob.h"
#include "nt_ps.h"
#include "nt_services.h"

/* ETWTRACECONTROLCODE */
#define GB_ETW_ACTIVITY_ID_CREATE      12
#define GB_ETW_REGISTER_GUIDS          15
#define GB_ETW_REGISTER_SECURITY_PROV  24
#define GB_ETW_ADD_NOTIFICATION_EVENT  27
#define GB_ETW_SET_PROVIDER_TRAITS     30

/*
 * EtwSetProviderTraitsCode input (ntdll!EtwpSetProviderTraits passes 0x18
 * bytes): registration handle @0, traits pointer @8, traits length (u16)
 * @0x10. The output is enable information (0x78 bytes) ntdll applies when
 * the length returned is not zero.
 */
#define GB_ETW_TRAITS_INPUT    0x18
#define GB_ETW_TRAITS_HANDLE   0x00
#define GB_ETW_TRAITS_POINTER  0x08
#define GB_ETW_TRAITS_LENGTH   0x10
/* Traits blob: u16 total size, provider name (NUL-terminated), then traits of
 * u16 size, u8 type, data */
#define GB_ETW_TRAITS_SIZE_LEN  2
#define GB_ETW_TRAIT_HEADER     3

/*
 * EtwRegisterGuidsCode buffer (input and output, ntdll passes 0xa0 bytes):
 * in: provider GUID @0, registration type @0x10, flags @0x14, user context @0x20;
 * out: registration handle @0x18, enable information from @0x28.
 */
#define GB_ETW_REG_BUFFER     0xa0
#define GB_ETW_REG_GUID       0x00
#define GB_ETW_REG_TYPE       0x10
#define GB_ETW_REG_FLAGS      0x14
#define GB_ETW_REG_HANDLE     0x18
#define GB_ETW_REG_CONTEXT    0x20
#define GB_ETW_REG_INPUT_MIN  (GB_ETW_REG_CONTEXT + sizeof(u64))

#define GB_ETW_GUID_SIZE      16
#define GB_ETW_HANDLE_SIZE    4

/* WMIGUID access: EtwpRegisterUMProvider checks TRACELOG_REGISTER_GUIDS */
#define GB_TRACELOG_REGISTER_GUIDS  0x0800U
#define GB_EVENT_MODIFY_STATE       0x0002U

/* EtwpGenericMapping of the image's ntoskrnl */
#define GB_ETW_GENERIC_READ     0x0002000dU
#define GB_ETW_GENERIC_WRITE    0x00020062U
#define GB_ETW_GENERIC_EXECUTE  0x00021e90U
#define GB_ETW_GENERIC_ALL      0x00021effU

/* The body of an EtwRegistration object */
struct gb_etw_registration {
	u8  guid[GB_ETW_GUID_SIZE];
	u32 type;
	u32 flags;
	u64 context;  /* the registering process's own pointer */
	u32 traits_set;  /* provider traits are set once per registration */
};

static POBJECT_TYPE gb_etw_registration_type;

static NTSTATUS gb_etw_put_length(u64 uptr, u32 len)
{
	if (uptr && put_user(len, (u32 __user *)uptr))
		return STATUS_ACCESS_VIOLATION;
	return STATUS_SUCCESS;
}

/*
 * EtwAddNotificationEvent: the event a process's thread pool waits on for ETW
 * notifications, one per process. Events stay in gbexec until stage K2, so
 * the handle is checked against the table and kept; with no trace sessions
 * nothing signals it yet.
 */
static NTSTATUS gb_etw_add_notification_event(u64 in, u32 in_len)
{
	u32 handle = 0;
	ACCESS_MASK granted = 0;
	PVOID object;
	NTSTATUS st;

	if (!in || in_len < GB_ETW_HANDLE_SIZE)
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(&handle, (const void __user *)in, sizeof(handle)))
		return STATUS_ACCESS_VIOLATION;
	st = gb_ob_reference_by_handle((HANDLE)(uintptr_t)handle, NULL, &object, &granted);
	if (st)
		return st;
	if (gb_ob_type_of(object) == gb_ke_event_type) {
		if (!(granted & GB_EVENT_MODIFY_STATE))
			st = STATUS_ACCESS_DENIED;
	} else if (!gb_ob_is_gbexec_object(object)) {
		st = STATUS_OBJECT_TYPE_MISMATCH;
	}
	gb_ob_dereference(object);
	if (st)
		return st;
	return gb_ps_set_etw_notification(gb_ps_current_process(), handle) ?
		STATUS_SUCCESS : STATUS_ALREADY_REGISTERED;
}

/* EtwRegisterGuidsCode: an EtwRegistration object and its handle for EventRegister */
static NTSTATUS gb_etw_register(u64 in, u32 in_len, u64 out, u32 out_len, u32 *ret)
{
	u8 buf[GB_ETW_REG_BUFFER] = { 0 };
	struct gb_etw_registration *reg;
	HANDLE handle;
	PVOID body;
	NTSTATUS st;

	if (!in || in_len < GB_ETW_REG_INPUT_MIN)
		return STATUS_INVALID_PARAMETER;
	*ret = GB_ETW_REG_BUFFER;
	if (!out || out_len < GB_ETW_REG_BUFFER)
		return STATUS_BUFFER_TOO_SMALL;
	if (copy_from_user(buf, (const void __user *)in, min_t(u32, in_len, sizeof(buf))))
		return STATUS_ACCESS_VIOLATION;

	st = gb_ob_create_object(gb_etw_registration_type, NULL, 0, NULL, sizeof(*reg), &body);
	if (st)
		return st;
	reg = body;
	memcpy(reg->guid, buf + GB_ETW_REG_GUID, sizeof(reg->guid));
	memcpy(&reg->type, buf + GB_ETW_REG_TYPE, sizeof(reg->type));
	reg->flags = *(u16 *)(buf + GB_ETW_REG_FLAGS);
	memcpy(&reg->context, buf + GB_ETW_REG_CONTEXT, sizeof(reg->context));
	st = gb_ob_create_handle(body, GB_TRACELOG_REGISTER_GUIDS, 0, &handle);
	gb_ob_dereference(body);
	if (st)
		return st;

	/* The handle, and enable information that enables nothing */
	memset(buf + GB_ETW_REG_HANDLE, 0, sizeof(buf) - GB_ETW_REG_HANDLE);
	*(u64 *)(buf + GB_ETW_REG_HANDLE) = (u64)(uintptr_t)handle;
	if (copy_to_user((void __user *)out, buf, sizeof(buf))) {
		gb_ob_close_handle(handle);
		return STATUS_ACCESS_VIOLATION;
	}
	return STATUS_SUCCESS;
}

/* The checks of ntoskrnl!EtwpSetProviderTraitsUm on a traits blob */
static bool gb_etw_traits_valid(const u8 *t, u32 len)
{
	u32 off;

	if (len < GB_ETW_TRAIT_HEADER || *(const u16 *)t != len)
		return false;
	off = GB_ETW_TRAITS_SIZE_LEN +
	      strnlen((const char *)t + GB_ETW_TRAITS_SIZE_LEN, len - GB_ETW_TRAITS_SIZE_LEN) + 1;
	if (off > len)
		return false;
	while (off < len) {
		u16 size;

		if (len - off < GB_ETW_TRAIT_HEADER)
			return false;
		size = *(const u16 *)(t + off);
		if (size < GB_ETW_TRAIT_HEADER || size > len - off)
			return false;
		off += size;
	}
	return true;
}

/*
 * EtwSetProviderTraitsCode (EventSetInformation(EventProviderSetTraits), which
 * TraceLogging providers call right after registering): the traits go with
 * the registration, once. Traits select provider groups for sessions; with
 * no sessions nothing gets enabled, so no enable information is returned.
 */
static NTSTATUS gb_etw_set_traits(u64 in, u32 in_len, u32 *ret)
{
	u8 req[GB_ETW_TRAITS_INPUT];
	struct gb_etw_registration *reg;
	ACCESS_MASK granted = 0;
	u64 handle, uptr;
	PVOID object;
	u16 len;
	u8 *traits;
	NTSTATUS st;

	*ret = 0;
	if (!in || in_len < GB_ETW_TRAITS_INPUT)
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(req, (const void __user *)in, sizeof(req)))
		return STATUS_ACCESS_VIOLATION;
	memcpy(&handle, req + GB_ETW_TRAITS_HANDLE, sizeof(handle));
	memcpy(&uptr, req + GB_ETW_TRAITS_POINTER, sizeof(uptr));
	memcpy(&len, req + GB_ETW_TRAITS_LENGTH, sizeof(len));
	if (!uptr || !len)
		return STATUS_INVALID_PARAMETER;

	st = gb_ob_reference_by_handle((HANDLE)(uintptr_t)handle, gb_etw_registration_type,
				       &object, &granted);
	if (st)
		return st;
	if (!(granted & GB_TRACELOG_REGISTER_GUIDS)) {
		st = STATUS_ACCESS_DENIED;
		goto out;
	}
	reg = object;
	if (READ_ONCE(reg->traits_set)) {
		st = STATUS_UNSUCCESSFUL;
		goto out;
	}
	traits = kmalloc(len, GFP_KERNEL);
	if (!traits) {
		st = STATUS_INSUFFICIENT_RESOURCES;
		goto out;
	}
	if (copy_from_user(traits, (const void __user *)uptr, len))
		st = STATUS_ACCESS_VIOLATION;
	else if (!gb_etw_traits_valid(traits, len))
		st = STATUS_INVALID_PARAMETER;
	kfree(traits);
	if (st)
		goto out;
	if (cmpxchg(&reg->traits_set, 0, 1))
		st = STATUS_UNSUCCESSFUL;
out:
	gb_ob_dereference(object);
	return st;
}

/* EtwActivityIdCreate: a new activity id (a GUID callers treat as opaque) */
static NTSTATUS gb_etw_activity_id(u64 out, u32 out_len, u32 *ret)
{
	u8 guid[GB_ETW_GUID_SIZE];

	*ret = sizeof(guid);
	if (!out || out_len < sizeof(guid))
		return STATUS_BUFFER_TOO_SMALL;
	get_random_bytes(guid, sizeof(guid));
	if (copy_to_user((void __user *)out, guid, sizeof(guid)))
		return STATUS_ACCESS_VIOLATION;
	return STATUS_SUCCESS;
}

/* NtTraceControl(ULONG, PVOID InBuffer, ULONG, PVOID OutBuffer, ULONG, PULONG ReturnLength) */
NTSTATUS gb_svc_NtTraceControl(const u64 *a)
{
	u32 fn = (u32)a[0], in_len = (u32)a[2], out_len = (u32)a[4], ret = 0;
	NTSTATUS st;

	switch (fn) {
	case GB_ETW_ADD_NOTIFICATION_EVENT:
		st = gb_etw_add_notification_event(a[1], in_len);
		break;
	case GB_ETW_REGISTER_GUIDS:
		st = gb_etw_register(a[1], in_len, a[3], out_len, &ret);
		break;
	case GB_ETW_ACTIVITY_ID_CREATE:
		st = gb_etw_activity_id(a[3], out_len, &ret);
		break;
	case GB_ETW_SET_PROVIDER_TRAITS:
		st = gb_etw_set_traits(a[1], in_len, &ret);
		break;
	case GB_ETW_REGISTER_SECURITY_PROV:
		/* LSA's audit subsystem announces itself; the kernel records nothing more */
		st = STATUS_SUCCESS;
		break;
	default:
		return STATUS_NOT_SUPPORTED;
	}
	if (gb_etw_put_length(a[5], ret))
		return STATUS_ACCESS_VIOLATION;
	return st;
}

static const struct gb_object_type_initializer gb_etw_registration_init = {
	.Length = sizeof(struct gb_object_type_initializer),
	.GenericMapping = { GB_ETW_GENERIC_READ, GB_ETW_GENERIC_WRITE, GB_ETW_GENERIC_EXECUTE,
			    GB_ETW_GENERIC_ALL },
	.ValidAccessMask = GB_ETW_GENERIC_ALL,
};

int gb_etw_init(void)
{
	struct gb_ob_native_procs none = { 0 };

	return gb_ob_create_type(L"EtwRegistration", &gb_etw_registration_init, &none,
				 &gb_etw_registration_type) ? -ENOMEM : 0;
}

void gb_etw_exit(void)
{
	gb_etw_registration_type = NULL;
}
