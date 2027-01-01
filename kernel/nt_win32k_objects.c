// SPDX-License-Identifier: GPL-2.0-only
/*
 * The six types of objects that belong to win32k
 *
 * Window stations, desktops, and the objects of the compositor, of CoreMessaging, of app activation and of the raw
 * input manager are in the object manager, but what they are is known to win32k only. It keeps them in lists and has
 * to hear when a handle comes or goes and when an object ends. One that ends without a word stays in its list, and
 * the next one that is added writes into freed memory.
 *
 * win32k has one function for everything that the kernel tells it, with a number for what it is. The numbers, and what
 * is in the block for each, are in the symbols that Microsoft publishes for NetAdapterCx.sys
 * (_WIN32_CALLOUTS_OPERATION, _WIN32_OPENMETHOD_PARAMETERS and so on).
 */
#include <linux/build_bug.h>
#include <linux/kernel.h>

#include "driver_host.h"
#include "nt_exports_internal.h"
#include "nt_ob.h"
#include "nt_ps.h"
#include "nt_win32k_exports.h"

POBJECT_TYPE gb_ex_window_station_type;
POBJECT_TYPE gb_ex_desktop_type;
POBJECT_TYPE gb_ex_composition_type;
POBJECT_TYPE gb_ex_core_messaging_type;
POBJECT_TYPE gb_ex_activation_type;
POBJECT_TYPE gb_ex_raw_input_manager_type;

/* In front of every block: for the session that the current process is in, when it is all zero */
struct session_choice {
	u32 attach_mode;
	u32 *session_id;
};

struct open_block {
	struct session_choice session;
	u32 reason;
	PEPROCESS process;
	PVOID object;
	ACCESS_MASK granted;
	u32 handles;
};

struct okay_block {
	struct session_choice session;
	PEPROCESS process;
	PVOID object;
	HANDLE handle;
	s8 previous_mode;
};

struct close_block {
	struct session_choice session;
	PEPROCESS process;
	PVOID object;
	u32 process_handles;
	u32 system_handles;
};

struct delete_block {
	struct session_choice session;
	PVOID object;
};

static_assert(sizeof(struct open_block) == 48 && offsetof(struct open_block, granted) == 0x28);
static_assert(sizeof(struct okay_block) == 48 && offsetof(struct okay_block, previous_mode) == 0x28);
static_assert(sizeof(struct close_block) == 40 && offsetof(struct close_block, process_handles) == 0x20);
static_assert(sizeof(struct delete_block) == 24);

/* The rights are what ObjectTypesInformation tells on Windows 11. */
static const struct w32_type {
	const char *name;
	POBJECT_TYPE *type;
	u32 read, write, execute, all;
	u8 open, okay_to_close, close, delete; /* numbers of win32k's function */
} types[] = {
	{ "WindowStation",   &gb_ex_window_station_type,    0x20303, 0x2001c, 0x20060, 0xf037f, 0x10, 0x0c, 0x0d, 0x0e },
	{ "Desktop",         &gb_ex_desktop_type,           0x20041, 0x200be, 0x20100, 0xf01ff, 0x08, 0x09, 0x0a, 0x0b },
	{ "Composition",     &gb_ex_composition_type,       0x20001, 0x20002, 0x20000, 0xf0003, 0x12, 0x13, 0x14, 0x15 },
	{ "CoreMessaging",   &gb_ex_core_messaging_type,    0x20000, 0x20000, 0x20000, 0xf0000, 0x21, 0x22, 0x23, 0x24 },
	{ "ActivationObject", &gb_ex_activation_type,       0x20001, 0x20002, 0x20000, 0xf0003, 0x25, 0x26, 0x27, 0x28 },
	{ "RawInputManager", &gb_ex_raw_input_manager_type, 0x20001, 0x20002, 0x20000, 0xf0003, 0x1b, 0x1c, 0x1d, 0x1e },
};

static const struct w32_type *type_of(PVOID object)
{
	const POBJECT_TYPE type = gb_ob_type_of(object);
	size_t i;

	for (i = 0; i < ARRAY_SIZE(types) - 1; i++)
		if (*types[i].type == type)
			break;
	return &types[i];
}

/*
 * win32k works with the data of the session that the current process is in, and that must be the session of the
 * object. Most of the time it is. But the last handle of an object can be closed by a program of another session, and
 * an object can end on a worker of ours. Then csrss.exe of the right session is the current process for a moment.
 * While a session ends, win32k waits for the end of its window stations. Afterwards it has no lists any more, and nobody is asked.
 */
static NTSTATUS tell_win32k(u32 what, PVOID object, PEPROCESS process, void *block, NTSTATUS nobody_there)
{
	const u32 session = gb_ob_session_of(object);
	const u64 args[] = { 0, what, (u64)(uintptr_t)block };
	PVOID routine = gb_ps_get_win32_callouts();
	PEPROCESS server = NULL;
	KAPC_STATE before;
	NTSTATUS st;

	if (!routine || gb_w32_session_is_silent(session))
		return nobody_there;
	if (!process)
		process = gb_ps_current_process();
	if (!process || gb_ps_process_session_id(process) != session) {
		process = server = gb_w32_session_server(session);
		if (!server)
			return nobody_there;
	}
	if (process == gb_ps_current_process()) {
		st = (NTSTATUS)gb_win64_call_varargs_uac(routine, args, ARRAY_SIZE(args));
	} else {
		gb_ke_attach_common(process, &before);
		st = (NTSTATUS)gb_win64_call_varargs_uac(routine, args, ARRAY_SIZE(args));
		gb_ke_detach_common(&before);
	}
	if (server)
		gb_ps_dereference(server);
	return st;
}

static NTSTATUS NTAPI opened(ULONG reason, KPROCESSOR_MODE mode, PEPROCESS process, PVOID object, ACCESS_MASK *access,
			     ULONG handles)
{
	struct open_block b = { .reason = reason, .process = process, .object = object, .granted = *access, .handles = handles };

	return tell_win32k(type_of(object)->open, object, process, &b, STATUS_SUCCESS);
}

static BOOLEAN NTAPI okay_to_close(PEPROCESS process, PVOID object, HANDLE handle, KPROCESSOR_MODE mode)
{
	struct okay_block b = { .process = process, .object = object, .handle = handle, .previous_mode = (s8)mode };
	NTSTATUS st = tell_win32k(type_of(object)->okay_to_close, object, process, &b, STATUS_SUCCESS);

	return NT_SUCCESS(st);
}

static void NTAPI closed(PEPROCESS process, PVOID object, ULONG_PTR process_handles, ULONG_PTR system_handles)
{
	struct close_block b = { .process = process, .object = object, .process_handles = (u32)process_handles,
				 .system_handles = (u32)system_handles };

	tell_win32k(type_of(object)->close, object, process, &b, STATUS_SUCCESS);
}

static void NTAPI deleted(PVOID object)
{
	struct delete_block b = { .object = object };

	tell_win32k(type_of(object)->delete, object, NULL, &b, STATUS_SUCCESS);
}

int gb_w32_object_types_init(void)
{
	struct gb_object_type_initializer init = {
		.Length = sizeof(init),
		.ObjectTypeFlags = GB_OBTYPE_SECURITY_REQUIRED | GB_OBTYPE_MAINTAIN_HANDLES,
		.OpenProcedure = (PVOID)opened,
		.OkayToCloseProcedure = (PVOID)okay_to_close,
		.CloseProcedure = (PVOID)closed,
		.DeleteProcedure = (PVOID)deleted,
	};
	WCHAR name[20];
	size_t i, c;

	for (i = 0; i < ARRAY_SIZE(types); i++) {
		const struct w32_type *t = &types[i];

		for (c = 0; t->name[c]; c++)
			name[c] = (WCHAR)t->name[c];
		name[c] = 0;
		init.GenericMapping[0] = t->read;
		init.GenericMapping[1] = t->write;
		init.GenericMapping[2] = t->execute;
		init.GenericMapping[3] = t->all;
		init.ValidAccessMask = t->all;
		if (!NT_SUCCESS(gb_ob_create_type(name, &init, NULL, t->type)))
			return -ENOMEM;
	}
	return 0;
}

void gb_w32_object_types_exit(void)
{
	size_t i;

	for (i = 0; i < ARRAY_SIZE(types); i++)
		*types[i].type = NULL;
}
