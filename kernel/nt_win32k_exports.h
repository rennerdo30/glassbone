/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Win32k / dxgkrnl / cng / msrpc Ring-0 NT kernel exports and runtime
 * subsystems (docs/WIN32K.md, Milestone 2).
 */
#ifndef _GLASSBONE_NT_WIN32K_EXPORTS_H
#define _GLASSBONE_NT_WIN32K_EXPORTS_H

#include <linux/types.h>
#include "nt_abi.h"
#include "nt_exports.h"

int  gb_win32k_exports_init(void);
void gb_win32k_exports_exit(void);
void gb_win32k_kwnf_exit(void);
void gb_w32_workers_shutdown(void);

/* Real Win32k Object Manager types */
extern POBJECT_TYPE gb_ex_window_station_type;
extern POBJECT_TYPE gb_ex_desktop_type;
extern POBJECT_TYPE gb_ex_composition_type;
extern POBJECT_TYPE gb_ex_core_messaging_type;
extern POBJECT_TYPE gb_ex_activation_type;
extern POBJECT_TYPE gb_ex_raw_input_manager_type;

/* Real W32 SSDT registered via KeAddSystemServiceTable (Milestone 3) */
struct gb_w32_service_table {
	PVOID base;
	PVOID image_base;
	PVOID count;
	ULONG limit;
	UCHAR *number;
	bool registered;
};

extern struct gb_w32_service_table gb_w32_ssdt[4];
bool gb_w32_table_ready(void);

struct gb_w32_syscall;
struct gb_w32_callback_return;
int  gb_w32_syscall_ioctl(struct gb_w32_syscall *req);
int  gb_w32_callback_return_ioctl(struct gb_w32_callback_return *req);
/* The session has ended as a whole. */
bool gb_w32_session_is_silent(u32 session);
bool gb_w32_session_has_ended(u32 session);
PEPROCESS gb_w32_session_server(u32 session);
int gb_w32_object_types_init(void);
void gb_w32_object_types_exit(void);
void gb_w32_report_current_call(void);
/* Logs every in-flight W32 frame (gb_trace_session diagnostics) */
void gb_w32_trace_active_frames(const char *why, u32 session_id);
void gb_w32_teardown_current_process(void);
/* True if win32k has to clean up: it still needs the thread's TEB and retires it afterwards. */
bool gb_w32_thread_exit(PETHREAD thread, PEPROCESS process, struct mm_struct *mm,
			bool process_dead);
void gb_w32_wait_process_exit(PEPROCESS process);
/* csrss ends after everything between these two, in every other program of its session. Any context */
atomic_t *gb_w32_exit_begins(PEPROCESS process);
void gb_w32_exit_is_over(atomic_t *exits);
void gb_w32_window_threads_gone(PEPROCESS process);
/* The thread ends: its waits for the user are over. */
void gb_w32_end_waits(PETHREAD thread);
void gb_w32_callback_undelivered(u64 token);
void gb_w32_register_kernel_exports(void *set_fn);
/* Without an @access_state one is made, for the rights @desired and the program's descriptor @sd_ptr. */
NTSTATUS gb_w32_parse_window_station(PVOID parse_obj, PVOID obj_type, PVOID access_state, ACCESS_MASK desired, u64 sd_ptr,
				     KPROCESSOR_MODE access_mode, ULONG attrs,
				     PUNICODE_STRING complete_name,
				     PUNICODE_STRING remaining_name,
				     PVOID parse_ctx, PVOID security_qos, PVOID *out_obj);

/* Runtime exports implemented in nt_win32k_rt.c */
extern const struct gb_export_table gb_win32k_rt_export_table;

/* Remaining Win32k/HAL/Zw/PoFx/Io/Se/Rtl exports implemented in nt_win32k_exports.c */
extern const struct gb_export_table gb_win32k_export_table;

/* Assembly IEEE-754 sqrt thunks in win64_call.S */
extern void gb_win_sqrt(void);
extern void gb_win_sqrtf(void);

/* The functions that a driver offers with ExRegisterExtension, or NULL */
PVOID *gb_ext_table(u16 id, u16 version, u16 count);

#endif /* _GLASSBONE_NT_WIN32K_EXPORTS_H */
