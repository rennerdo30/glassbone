/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Glassbone UAPI - userspace <-> kernel interface for /dev/glassbone.
 */
#ifndef _GLASSBONE_UAPI_H
#define _GLASSBONE_UAPI_H

#ifdef __KERNEL__
#include <linux/types.h>
#include <linux/ioctl.h>
#else
#include <linux/types.h>
#include <stdint.h>
#include <sys/ioctl.h>
#endif

#define GLASSBONE_DEVICE_PATH   "/dev/glassbone"
#define GLASSBONE_IOC_MAGIC     'G'

#define GLASSBONE_MAX_NAME      128
#define GLASSBONE_MAX_IMAGE_SZ  (16U * 1024U * 1024U)
#define GLASSBONE_MAX_IOCTL_BUF (64U * 1024U)

/* Windows 10/11 x64 NT System Service Numbers (SSNs) */
#define NT_SSN_READ_FILE                 0x0006U
#define NT_SSN_DEVICE_IO_CONTROL_FILE    0x0007U
#define NT_SSN_WRITE_FILE                0x0008U
#define NT_SSN_CLOSE                     0x000FU
#define NT_SSN_ALLOCATE_VIRTUAL_MEMORY   0x0018U
#define NT_SSN_FREE_VIRTUAL_MEMORY       0x001EU
#define NT_SSN_TERMINATE_PROCESS         0x002CU
#define NT_SSN_QUERY_PERFORMANCE_COUNTER 0x0031U
#define NT_SSN_DELAY_EXECUTION           0x0034U
#define NT_SSN_QUERY_SYSTEM_INFORMATION  0x0036U
#define NT_SSN_PROTECT_VIRTUAL_MEMORY    0x0050U
#define NT_SSN_CREATE_FILE               0x0055U

/* mmap offset in bytes. The executive shares this one read-only page with
 * every native process at the x64 NT address. Offset zero remains the GOP. */
#define GB_MMAP_KUSER_SHARED_DATA        0x7FFE0000ULL

struct gb_load_driver {
	char name[GLASSBONE_MAX_NAME];
	__u64 image_ptr;     /* userspace pointer to PE64 .sys bytes */
	__u32 image_size;    /* byte length of .sys file */
	__u32 flags;         /* reserved (0) */
	__s32 nt_status;     /* out: NTSTATUS returned by DriverEntry */
	__u32 driver_id;     /* out: assigned driver ID */
	char device_name[GLASSBONE_MAX_NAME]; /* out: first created NT device name */
};

struct gb_unload_driver {
	char name[GLASSBONE_MAX_NAME]; /* driver name or NT device name */
};

/* gb_driver_info.flags records completed entry points. A mapped image can have none. */
#define GB_DRIVER_ENTRY_SUCCEEDED 0x1U
#define GB_DRIVER_INIT_FAILED     0x2U
#define GB_DRIVER_DLL_INITIALIZED 0x4U

struct gb_driver_info {
	__u32 driver_id;
	__u32 image_size;
	__u64 image_base;
	__u64 entry_point;
	__u32 alloc_count;
	__u32 flags;
	char name[GLASSBONE_MAX_NAME];
	char device_name[GLASSBONE_MAX_NAME];
};

struct gb_list_drivers {
	__u32 count; /* in: for how many there is room, out: how many there are */
	__u32 reserved;
	__u64 drivers_ptr; /* struct gb_driver_info */
};

/*
 * WDM IRP major operation selector packed into gb_device_ioctl.reserved:
 *   bits [7:0]  = GB_IRP_OP_* (0 defaults to IRP_MJ_DEVICE_CONTROL)
 *   bits [31:8] = per-open FILE_OBJECT id returned by GB_IRP_OP_CREATE (0 = none)
 */
#define GB_IRP_OP_IOCTL                 0U /* IRP_MJ_DEVICE_CONTROL */
#define GB_IRP_OP_CREATE                1U /* IRP_MJ_CREATE */
#define GB_IRP_OP_CLOSE                 2U /* IRP_MJ_CLOSE (+ IRP_MJ_CLEANUP) */
#define GB_IRP_OP_READ                  3U /* IRP_MJ_READ */
#define GB_IRP_OP_WRITE                 4U /* IRP_MJ_WRITE */
#define GB_IRP_OP_CLEANUP               5U /* IRP_MJ_CLEANUP */
#define GB_IRP_OP_MASK                  0xFFU
#define GB_IRP_FILE_ID_SHIFT            8U

struct gb_device_ioctl {
	char device_name[GLASSBONE_MAX_NAME]; /* e.g. "\Device\GlassboneHello" */
	__u32 ioctl_code;                     /* Windows CTL_CODE */
	__u32 in_len;
	__u64 in_ptr;                         /* userspace input buffer */
	__u32 out_len;                        /* in: output buffer capacity */
	__u32 bytes_returned;                 /* out: IoStatus.Information (or file_id on CREATE) */
	__u64 out_ptr;                        /* userspace output buffer */
	__s32 nt_status;                      /* out: IoStatus.Status / return */
	__u32 reserved;                       /* in: (file_id << 8) | GB_IRP_OP_* */
};

#define GLASSBONE_MAX_WIN_PATH 512

/*
 * Per-process Windows NT image / PEB metadata registered by gbexec once the
 * PE image and PEB are mapped, enabling PsGetProcessPeb, ProcessImageFileName,
 * PsSetCreateProcessNotifyRoutineEx, and PsSetLoadImageNotifyRoutine.
 */
#define GB_PROC_FLAG_WOW64       0x00000001U
#define GB_PROC_FLAG_HAS_SESSION 0x00000002U
#define GB_PROC_FLAG_START_SUSPENDED 0x04
#define GB_PROC_SESSION_SHIFT    16U
#define GB_PROC_SESSION_MASK     0xFFU

struct gb_register_process {
	__u64 peb_addr;
	__u64 wow64_peb_addr;
	__u64 image_base;
	__u32 image_size;
	__u32 flags; /* GB_PROC_FLAG_* + optional session_id in bits [23:16] */
	char  image_path[GLASSBONE_MAX_WIN_PATH];
	char  command_line[GLASSBONE_MAX_WIN_PATH];
};

/* A further loader-mapped PE in the registered caller's own address space.
 * The kernel validates the mapped image. The name is display metadata only.
 */
struct gb_register_image {
	__u64 image_base;
	__u32 image_size;
	__u32 flags; /* reserved, must be zero */
	char  image_path[GLASSBONE_MAX_WIN_PATH];
};

/* Capture the entire initial image set before exposing a suspended child. */
struct gb_register_start {
	struct gb_register_process process;
	__u64 images; /* array of gb_register_image in the calling task */
	__u32 image_count;
	__u32 flags; /* reserved */
};

struct gb_register_image_guarded {
	struct gb_register_image image;
	__u64 cookie; /* zero on input, nonzero registration identity on success */
};

/* A launcher may only claim work for its own process and address space.
 * WAIT reserves one startup. The new thread consumes it with JOIN before
 * entering the loader. DROP returns an unconsumed reservation on failure.
 * JOIN answers with GB_WORKER_HELD in the flags when another process created
 * the thread. Such a thread uses HOLD before it runs any Windows code: it
 * returns once the creator, or whoever resumes it, lets the thread go. ARM
 * does the same for a thread whose creator in the same process wants it held.
 */
#define GB_WORKER_WAIT  1U
#define GB_WORKER_JOIN  2U
#define GB_WORKER_DROP  3U
#define GB_WORKER_TRY   4U
#define GB_WORKER_HOLD  5U
#define GB_WORKER_ARM   6U
#define GB_WORKER_HELD  0x80000000U

struct gb_worker_start {
	__u32 op;
	__u32 flags;
	__u64 ticket;
	__u64 start_routine;
	__u64 start_parameter;
	__u64 stack_commit, stack_reserve; /* 0: as the program's header says */
};

/* Private host mappings in the caller's own mm. These records describe
 * reservation boundaries only and grant no mapping or release rights.
 */
#define GB_PRIVATE_RESERVE     1U
#define GB_PRIVATE_ALLOCATE    2U
#define GB_PRIVATE_COMMIT      3U
#define GB_PRIVATE_DECOMMIT    4U
#define GB_PRIVATE_PROTECT     5U
#define GB_PRIVATE_RELEASE     6U /* discard metadata before munmap */
#define GB_PRIVATE_PLACEHOLDER 7U
#define GB_PRIVATE_MAY_FREE    8U /* EPERM: a driver works with this memory; EBUSY: it is a view of a section */
struct gb_private_vm {
	__u64 base, size;
	__u32 op, protect;
};

/* Validate and consume this exact loader registration. The loader holds its
 * mapping lock across this request and the subsequent unmap of image_size.
 * This operation never changes a VMA or authorizes page-alignment padding.
 */
struct gb_release_image {
	__u64 address; /* image base or an address inside SizeOfImage */
	__u64 image_base;
	__u64 cookie;
	__u32 image_size;
	__u32 flags; /* reserved, must be zero */
};

/*
 * A set of real Windows kernel images loaded together, the way MmLoadSystemImage loads
 * an image and its import closure: all images are mapped first, then every import is
 * bound against the images of the set (cycles allowed), already loaded drivers and the
 * emulated ntoskrnl/HAL. Imports of API-set names follow the aliases (API set -> host
 * module, from the image's apisetschema.dll). Unresolved imports are all reported; then
 * nothing is initialized. Otherwise the entries are initialized in array order.
 */
#define GLASSBONE_MAX_IMAGE_SET      64U
#define GLASSBONE_MAX_IMAGE_ALIASES  512U
#define GLASSBONE_MAX_IMAGE_REPORT   (1024U * 1024U)

#define GB_IMAGE_CALL_DRIVER_ENTRY   0x1U /* boot/service driver: DriverEntry */
#define GB_IMAGE_CALL_DLL_INITIALIZE 0x2U /* export driver: DllInitialize, if exported */

struct gb_image_set_entry {
	char  name[GLASSBONE_MAX_NAME]; /* module name as importers name it, e.g. "win32kbase.sys" */
	__u64 image_ptr;                /* userspace pointer to the PE64 file */
	__u32 image_size;
	__u32 flags;                    /* GB_IMAGE_CALL_* */
	__s32 nt_status;                /* out: DriverEntry / DllInitialize result */
	__u32 reserved;
};

struct gb_image_alias {
	char from[GLASSBONE_MAX_NAME]; /* imported name, e.g. "ext-ms-win-core-win32k-dxgk-l1-1-0.dll" */
	char to[GLASSBONE_MAX_NAME];   /* hosting module, e.g. "dxgkrnl.sys" */
};

struct gb_load_image_set {
	__u64 entries_ptr;   /* struct gb_image_set_entry[entry_count] (in/out) */
	__u64 aliases_ptr;   /* struct gb_image_alias[alias_count] */
	__u64 report_ptr;    /* out: "module!symbol\n" per unresolved import */
	__u32 entry_count;
	__u32 alias_count;
	__u32 report_len;    /* in: report buffer size */
	__u32 report_used;   /* out: bytes written */
	__u32 missing_count; /* out: unresolved imports over the whole set */
	__s32 failed_index;  /* out: entry whose initialization failed, -1 if none */
};

/*
 * What the loader asks for a program or a thread of it (GLASSBONE_IOC_HANDLE). Everything else is a system service.
 */
#define GB_HANDLE_OP_CLOSE      2 /* NtClose, also for programs of Linux that have a handle */

/* Prepare returns a single-use descriptor for a direct child. 'handle' is
 * the primary token (0 inherits), 'options' carries PROCESS_CREATE_FLAGS and
 * 'access' the child's PS_PROTECTION, 0 for a normal process. 'parent' is a
 * handle of the process that the child belongs to and inherits from, 0 for the
 * creator; it needs PROCESS_CREATE_PROCESS.
 * Adopt consumes the descriptor in 'handle', returning the session in 'kind'
 * and the protection in 'access'.
 */
#define GB_HANDLE_OP_PREPARE_CHILD 9
#define GB_HANDLE_OP_ADOPT_CHILD 10
/* Privileged launcher only. kind = requested session, options = initial process.
 * The initial process, the session manager, is protected: see 'access'.
 */
#define GB_HANDLE_OP_SYSTEM_PROCESS 11
/* PREPARE_CHILD with inheritance. On entry handle points to the request.
 * The creator snapshots an optional list of u64 handle values, or all
 * inheritable entries if both handles and count are zero. The result is
 * the same single-use descriptor as PREPARE_CHILD.
 */
#define GB_HANDLE_OP_PREPARE_INHERIT 12
/* The calling Windows thread registers its own TEB in handle before entry.
 * Install the process-wide handler for GB_PAUSE_SIGNAL first: DRAIN_PEERS ends
 * the other threads with it. No PID is accepted. WAIT_RUNDOWN is only for the
 * owner of a DRAIN_PEERS response. It waits up to ten seconds until they have
 * ended (STATUS_TIMEOUT otherwise).
 */
#define GB_HANDLE_OP_REGISTER_THREAD 13
#define GB_HANDLE_OP_WAIT_RUNDOWN 14
/* Returns in handle the TEB of an ended thread of the caller's process, for a
 * new one, or 0. The kernel gives it out once and when nobody uses it any more:
 * win32k still looks at it after the end of the thread.
 */
#define GB_HANDLE_OP_TAKE_TEB 15
/* For NtSuspendThread. The calling thread has a handler for GB_PAUSE_SIGNAL,
 * which it blocks while it works for the Windows program. 'handle' is the
 * address of a word: that of the saved registers (ucontext) while it works,
 * 0 otherwise.
 */
#define GB_HANDLE_OP_REGISTER_FRAME 16
/* From that handler: stands still until the thread may go on. 'handle' is the
 * address of its ucontext, which others may change meanwhile. Again after
 * STATUS_KERNEL_APC (0x100). STATUS_THREAD_IS_TERMINATING: somebody ends the
 * thread, and 'kind' is its exit status. With 'handle' 0 only this is asked.
 */
#define GB_HANDLE_OP_PAUSE 17
/* 'handle' is the address of the CONTEXT with which the calling thread will
 * begin, for others that look at a thread that is held at its start.
 */
#define GB_HANDLE_OP_FIRST_CONTEXT 18
/* Ends the making of a child that adopted its identity, and gives its creator
 * the handles of NtCreateUserProcess. 'target_pid' is the Linux process,
 * 'handle' the address of a struct gb_child_handles. Until then the creator
 * may open the child even if it is protected.
 */
#define GB_HANDLE_OP_FINISH_CHILD 19
/* Waits until the thread 'handle' of a child is ready to run, held at its
 * start. STATUS_THREAD_IS_TERMINATING if it ended before.
 */
#define GB_HANDLE_OP_AWAIT_START 20
/* In: options = a descriptor of the caller. Out: handle of a File object for what it has open there, which children inherit */
#define GB_HANDLE_OP_HOST_FILE 21
/* A program that Linux starts becomes one of the user who is signed in. In: kind = the session, handle = memory for the environment
 * of this user's programs, options = its size. Out: access = the bytes there. Without memory it only asks whether that is
 * possible now. STATUS_NO_SUCH_LOGON_SESSION: nobody is signed in. STATUS_ACCESS_DENIED: this user of Linux is
 * neither root nor the one that the module parameter "owner" names.
 */
#define GB_HANDLE_OP_JOIN_USER 22
struct gb_child_handles {
	__u32 process_access;
	__u32 thread_access;
	__u64 process_attributes; /* OBJECT_ATTRIBUTES of the caller, 0 for none */
	__u64 thread_attributes;
	__u64 process; /* out */
	__u64 thread;  /* out */
};

struct gb_child_inheritance {
	__u64 token;
	__u64 handles;
	__u32 count;
	__u32 reserved;
};

struct gb_handle_op {
	__u32 op;
	__u32 attributes; /* 0 */
	__u64 handle;     /* in/out */
	__u32 target_pid;
	__u32 access;
	__s32 nt_status;  /* out */
	__u32 kind;       /* see each operation */
	__u32 source_pid; /* 0 */
	__u32 options;
	__u64 parent;     /* PREPARE_CHILD and PREPARE_INHERIT */
};

/*
 * NT system services of the kernel, called by name: gbexec looks each name of
 * its ntdll's system call stubs up once (GLASSBONE_IOC_SERVICE_LOOKUP) and
 * forwards the calls the kernel implements (GLASSBONE_IOC_SERVICE_CALL) in
 * the calling thread, with the caller's user-mode pointers.
 */
#define GB_SERVICE_NAME_MAX 64
#define GB_SERVICE_MAX_ARGS 17

/* NtTerminateProcess and NtTerminateThread have two input arguments.
 * Only these services return a host action and effective 32-bit exit code
 * in the following slots. Consume them only after successful completion.
 * DRAIN_PEERS returns to the NT caller after the host waits for rundown.
 */
#define GB_TERMINATE_ACTION_INDEX 2
#define GB_TERMINATE_STATUS_INDEX 3
#define GB_TERMINATE_RETURN       0
#define GB_TERMINATE_EXIT_THREAD  1
#define GB_TERMINATE_EXIT_GROUP   2
#define GB_TERMINATE_DRAIN_PEERS  3
#define GB_PAUSE_SIGNAL           38

struct gb_service_lookup {
	char  name[GB_SERVICE_NAME_MAX];
	__s32 service;  /* out: service id, -1 when the kernel does not implement it */
	__u32 reserved;
};

struct gb_service_call {
	__u32 service;
	__s32 nt_status; /* out */
	__u64 args[GB_SERVICE_MAX_ARGS];
	__u32 user_apc;  /* out: a user APC is due before the thread returns to its program */
	__u32 again;     /* 0. The kernel sets it when Linux makes the call again after a signal. */
};

/*
 * What all programs get from the system: tables in memory that nobody can
 * change, and ntdll.dll. The answer is a descriptor to map.
 */
#define GB_SYSTEM_DATA_ANSI        1U /* the code page of the installation */
#define GB_SYSTEM_DATA_OEM         2U
#define GB_SYSTEM_DATA_CODE_PAGE   3U /* the one with this number */
#define GB_SYSTEM_DATA_CASE        4U /* upper and lower case */
#define GB_SYSTEM_DATA_LOCALE      5U
#define GB_SYSTEM_DATA_NORMAL_FORM 6U /* the number is the NORM_FORM */
#define GB_SYSTEM_DATA_API_SET     7U
#define GB_SYSTEM_DATA_NTDLL       8U
#define GB_SYSTEM_DATA_NTDLL32     9U
#define GB_SYSTEM_DATA_LEAP_SECONDS 10U

struct gb_system_data {
	__u32 kind;   /* in */
	__u32 number; /* in */
	__s32 fd;     /* out */
	__u32 size;   /* out, in bytes */
};

/*
 * User APCs. The kernel owns each thread's queue; a system call that reports
 * `user_apc` has gbexec take the APC and enter ntdll!KiUserApcDispatcher.
 */
#define GB_USER_APC_TAKE        1U /* the next APC that is due: STATUS_USER_APC, or 0 when none is */

#define GB_USER_APC_TEST_ALERT  1U /* flags (out): test for the next APC when this one returns */

struct gb_user_apc {
	__u32 op;        /* in: GB_USER_APC_* */
	__s32 nt_status; /* out */
	__u32 reserved;
	__u32 flags;     /* out */
	__u64 routine;
	__u64 args[3];   /* NormalContext, SystemArgument1, SystemArgument2 */
};

/*
 * Win32k (W32pServiceTable, SSN 0x1000+) system call forwarded directly to
 * Microsoft's win32k.sys loaded in Ring-0. Unlike NT syscalls, W32 syscalls
 * may return full 64-bit handles/pointers/ULONG_PTR, and may suspend mid-call
 * via KeUserModeCallback (cb_state == GB_W32_STATUS_CALLBACK) until userspace
 * executes ntdll!KiUserCallbackDispatcher and completes NtCallbackReturn via
 * GLASSBONE_IOC_W32_CALLBACK_RETURN.
 */
#define GB_W32_STATUS_DONE     0U
#define GB_W32_STATUS_CALLBACK 1U

struct gb_w32_syscall {
	__u32 ssn;                       /* in: 0x1000+ service number */
	__u32 nargs;                     /* in: argument count in args[] (clamped to 17) */
	__u64 ret;                       /* out: full 64-bit RAX return value (when DONE) */
	__u64 args[GB_SERVICE_MAX_ARGS]; /* in: r10, rdx, r8, r9, stack[0..12] */
	__u64 cb_buf_ptr;                /* in: user buffer for KeUserModeCallback input payload (0=disable) */
	__u32 cb_buf_cap;                /* in: capacity of cb_buf_ptr in bytes */
	__u32 cb_state;                  /* out: GB_W32_STATUS_DONE or GB_W32_STATUS_CALLBACK */
	__u64 cb_token;                  /* out (CALLBACK): opaque token of suspended Ring-0 W32 frame */
	__u32 cb_api_num;                /* out (CALLBACK): PEB->KernelCallbackTable index */
	__u32 cb_in_len;                 /* out (CALLBACK): bytes written into cb_buf_ptr */
	__u32 user_apc;                  /* out (DONE): as in gb_service_call */
	__u32 reserved;
};

struct gb_w32_callback_return {
	__u64 cb_token;                  /* in: token from previous CALLBACK */
	__u64 out_buf_ptr;               /* in: user OutputBuffer passed to NtCallbackReturn */
	__u32 out_len;                   /* in: OutputLength passed to NtCallbackReturn */
	__s32 cb_status;                 /* in: NTSTATUS passed to NtCallbackReturn */
	__u64 cb_buf_ptr;                /* in: user buffer for any subsequent callback */
	__u32 cb_buf_cap;                /* in: capacity of cb_buf_ptr */
	__u32 cb_state;                  /* out: GB_W32_STATUS_DONE or GB_W32_STATUS_CALLBACK */
	__u64 ret;                       /* out (DONE): final 64-bit RAX of the W32 syscall */
	__u32 cb_api_num;                /* out (CALLBACK): next KernelCallbackTable index */
	__u32 cb_in_len;                 /* out (CALLBACK): bytes written into cb_buf_ptr */
	__u32 user_apc;                  /* out (DONE): as in gb_service_call */
	__u32 reserved;
};

/*
 * Boots the kernel on a Windows installation: the configuration manager loads
 * the machine hives (SYSTEM, SOFTWARE, SAM, SECURITY, DEFAULT) from
 * <system_root>/System32/config, as the NT kernel does at boot (root only).
 * An empty system_root asks which installation the kernel booted on.
 */
struct gb_boot {
	char  system_root[GLASSBONE_MAX_WIN_PATH];    /* Linux path of the Windows directory */
	char  import_journal[GLASSBONE_MAX_WIN_PATH]; /* optional: gbexec's former registry journal */
	__s32 nt_status;                             /* out */
	__u32 hives_loaded;                          /* out */
	__u32 records_replayed;                      /* out: from the kernel's own journal */
	__u32 records_imported;                      /* out: from import_journal */
};

/*
 * Kernel GOP boot framebuffer geometry for zero-copy /dev/glassbone mmap
 * display presentation (B8G8R8X8 / WL_SHM_FORMAT_XRGB8888).
 */
struct gb_fb_info {
	__u32 width;       /* out: pixels wide; another one as soon as Windows has switched */
	__u32 height;      /* out: pixels high */
	__u32 stride;      /* out: bytes per scanline (width * 4) */
	__u32 format;      /* out: NT SystemPixelFormat (4 = B8G8R8X8) */
	__u64 size;        /* out: total mapped framebuffer bytes */
	__u64 phys_addr;   /* out: virtual GOP physical address */
	__u32 active;      /* out: 1 once backing framebuffer is allocated */
	__u32 picture;     /* out: another number for every new picture */
	__u32 dpi;         /* out: dots per inch that Windows was told last */
	__u32 locks;       /* out: GB_LOCK_*, the lights that Windows has switched on at the keyboard */
};

/*
 * The size of the window or the screen that shows Windows' desktop. Windows is told that a monitor of this size is connected, and
 * switches to it. The size in struct gb_fb_info changes a moment later. How large it draws letters depends on how close the dots are.
 * Programs that wait for the monitor show as many pictures as it does.
 */
#define GB_SCREEN_MIN_WIDTH   800U
#define GB_SCREEN_MIN_HEIGHT  600U
#define GB_SCREEN_MAX_WIDTH   3840U
#define GB_SCREEN_MAX_HEIGHT  2400U
#define GB_SCREEN_USUAL_DPI   96U
#define GB_SCREEN_MAX_DPI     480U
#define GB_SCREEN_USUAL_REFRESH 60000U
#define GB_SCREEN_MIN_REFRESH   23000U
#define GB_SCREEN_MAX_REFRESH   1000000U

struct gb_screen_size {
	__u32 width;  /* in: is brought between the limits */
	__u32 height;
	__u32 dpi;    /* in: dots per inch; 0: the usual ones */
	__u32 refresh; /* in: how many pictures it shows in 1000 seconds; 0: the usual 60 per second */
};

/*
 * The picture on the screen as memory of Linux' graphics driver. Direct3D draws there, and a compositor can show it without a
 * copy. While Windows draws with the processor, the picture is only in the memory that struct gb_fb_info describes, and `file` is -1.
 *
 * GLASSBONE_IOC_SCREEN_SHOWN says that the picture `flip` can be seen. Windows draws in the memory that was shown before only then,
 * or after a moment when nobody says anything. poll() reports POLLIN for a picture that this open file has not asked for yet.
 */
struct gb_screen_picture {
	__u64 flip;     /* out: another number for every picture that Windows shows in this way */
	__u64 memory;   /* out: the same number for the same memory */
	__u64 modifier; /* out: DRM_FORMAT_MOD_* */
	__s32 file;     /* out: a dma-buf that belongs to the caller */
	__u32 format;   /* out: DRM_FORMAT_* */
	__u32 width;
	__u32 height;
	__u32 pitch;
	__u32 offset;
	__u32 picture;  /* out: as in struct gb_fb_info */
	__u32 reserved;
};

/*
 * A disk of the computer, as Linux knows it. gbctl tells about each of them before it starts Windows; number 0 begins a new list.
 * Windows only hears about them and reads files through the Linux file system: nothing here gives access to what is on a disk.
 */
#define GB_DISKS_MOST           16U
#define GB_DISK_PARTITIONS_MOST 128U
#define GB_DISK_NAME            32U

/* flags */
#define GB_DISK_ROTATES    0x1U
#define GB_DISK_REMOVABLE  0x2U /* the medium */
#define GB_DISK_UNPLUGGED  0x4U /* the device can be pulled out while it runs */
#define GB_DISK_READ_ONLY  0x8U
#define GB_DISK_TRIMS      0x10U
#define GB_DISK_CACHES     0x20U /* writes are not on the medium at once */

/* style, as PARTITION_STYLE */
#define GB_DISK_MBR 0U
#define GB_DISK_GPT 1U
#define GB_DISK_RAW 2U

struct gb_disk_partition {
	__u64 start, length;  /* bytes */
	__u64 attributes;     /* GPT */
	__u8  type[16];       /* a GUID as it is on the disk; MBR: the first byte */
	__u8  id[16];
	__u16 name[36];
};

struct gb_disk_info {
	__u32 number;         /* in: 0, 1, ... */
	__u32 bus;            /* in: STORAGE_BUS_TYPE */
	__u32 flags;          /* in: GB_DISK_* */
	__u32 style;
	__u64 bytes;
	__u32 sector, physical_sector;
	__u32 most_transfer;  /* bytes in one request */
	__u32 partitions;     /* in: how many are at partition_list */
	__u64 partition_list; /* in: struct gb_disk_partition[] */
	__u64 first_usable, usable; /* GPT, bytes */
	__u32 most_partitions;
	__u32 drive_c;        /* in: the partition with drive C:, from 1; 0: it is on another disk */
	__u8  id[16];         /* GPT: a GUID as it is on the disk; MBR: the signature */
	char  linux_name[GB_DISK_NAME]; /* "nvme0n1" */
	char  vendor[16];
	char  product[64];
	char  revision[16];
	char  serial[64];
};

/*
 * The mouse pointer that Windows wants to have. Who shows the desktop draws it.
 */
#define GB_POINTER_MONOCHROME 1U /* two planes with a bit for each pixel: what stays of the screen, and what is turned */
#define GB_POINTER_COLOR      2U /* B8G8R8A8 */
#define GB_POINTER_MASKED     4U /* the same, with a mask as alpha: 0 replaces the screen, 0xff turns it */
#define GB_POINTER_BYTES      (64U * 64U * 4U)

struct gb_pointer {
	__u32 sequence; /* in: of the shape that is known; out: another number when there is another shape */
	__u32 visible;  /* out */
	__u32 kind;     /* out: 0 as long as there is none */
	__u32 width;    /* out */
	__u32 height;   /* out */
	__u32 pitch;    /* out: bytes of a line */
	__u32 hot_x;    /* out: the point that points */
	__u32 hot_y;    /* out */
	__u64 pixels;   /* in: room for GB_POINTER_BYTES, written when there is another shape */
	__s32 x;        /* out: where the point that points is on the screen */
	__s32 y;        /* out */
};

/*
 * What Windows has played: the next piece, for whoever shows Windows to play it in the session of the user. Only one descriptor of
 * the device gets it at a time, the others get EBUSY until that one is closed.
 */
struct gb_sound {
	__u64 position; /* in and out: the byte to go on with */
	__u64 buffer;   /* in: room for the piece */
	__u32 length;   /* in: how much room; out: how much has come */
	__u32 wait_ms;  /* in: for how long to wait for something new */
	__s32 pace;     /* in: how much faster the sound card of the listener runs than it should, in millionths */
	__u32 stream;   /* in and out: another number when another sound begins, which can have another format */
	__u32 rate;     /* out: samples in a second */
	__u32 channels; /* out */
	__u32 bits;     /* out: of a sample of one channel */
	__u32 is_float; /* out */
	__u32 plays;    /* out: 0 when nothing plays now */
	__u32 behind;   /* out: bytes that are there already and had no room */
	__s32 volume[2]; /* out: left and right, 1/65536 dB */
	__u32 muted;    /* out: bit 0 left, bit 1 right */
	__u32 reserved;
};

/*
 * What Windows records: it comes from the session of the user, too. Whoever shows Windows asks with @length 0 until a program in Windows
 * listens, and only then records and gives what it has. As soon as @records is 0 nobody listens any more, and the recording has to end.
 */
struct gb_sound_in {
	__u64 buffer;   /* in: samples in the format of the last answer */
	__u32 length;   /* in: bytes of them; 0 only asks */
	__u32 wait_ms;  /* in: how long to wait for a program that listens */
	__u32 stream;   /* in and out: another number when another recording begins; what belongs to an old one is thrown away */
	__u32 rate;     /* out, as in struct gb_sound */
	__u32 channels; /* out */
	__u32 bits;     /* out */
	__u32 is_float; /* out */
	__u32 records;  /* out: 0 when nobody listens */
	__s32 volume[2]; /* out: left and right, 1/65536 dB */
	__u32 muted;    /* out: bit 0 left, bit 1 right */
	__u32 reserved;
};

/*
 * Input event injected from a host presenter (e.g. Wayland wl_seat in
 * `gbctl display`) into glassbone.ko's Ring-0 PointerClass0 / KeyboardClass0
 * NT devices, which deliver authentic MOUSE_INPUT_DATA / KEYBOARD_INPUT_DATA
 * packets to win32kbase.sys's RawInputThread (RIM) via async ZwReadFile APCs.
 */
#define GB_INPUT_KIND_MOUSE    1U
#define GB_INPUT_KIND_KEYBOARD 2U

#define GB_MOUSE_MOVE_RELATIVE      0x0000U
#define GB_MOUSE_MOVE_ABSOLUTE      0x0001U
#define GB_MOUSE_VIRTUAL_DESKTOP    0x0002U

#define GB_MOUSE_LEFT_BUTTON_DOWN   0x0001U
#define GB_MOUSE_LEFT_BUTTON_UP     0x0002U
#define GB_MOUSE_RIGHT_BUTTON_DOWN  0x0004U
#define GB_MOUSE_RIGHT_BUTTON_UP    0x0008U
#define GB_MOUSE_MIDDLE_BUTTON_DOWN 0x0010U
#define GB_MOUSE_MIDDLE_BUTTON_UP   0x0020U
#define GB_MOUSE_BUTTON_4_DOWN      0x0040U
#define GB_MOUSE_BUTTON_4_UP        0x0080U
#define GB_MOUSE_BUTTON_5_DOWN      0x0100U
#define GB_MOUSE_BUTTON_5_UP        0x0200U
#define GB_MOUSE_WHEEL              0x0400U
#define GB_MOUSE_HWHEEL             0x0800U

#define GB_KEY_MAKE                 0x0000U
#define GB_KEY_BREAK                0x0001U
#define GB_KEY_E0                   0x0002U
#define GB_KEY_E1                   0x0004U

/* KEYBOARD_INDICATOR_PARAMETERS.LedFlags */
#define GB_LOCK_SCROLL              0x0001U
#define GB_LOCK_NUM                 0x0002U
#define GB_LOCK_CAPS                0x0004U

/*
 * A key that is down is sent again and again by the kernel, as a keyboard does. Closing the descriptor that keys and buttons came
 * from releases those that are still down.
 */

struct gb_input_event {
	__u32 kind;         /* GB_INPUT_KIND_MOUSE or GB_INPUT_KIND_KEYBOARD */
	__u16 flags;        /* MOUSE_INPUT_DATA.Flags or KEYBOARD_INPUT_DATA.Flags */
	__u16 button_flags; /* MOUSE_INPUT_DATA.ButtonFlags */
	__s16 button_data;  /* mouse wheel delta (multiples of 120) */
	__u16 make_code;    /* PS/2 Set-1 scancode (keyboard) */
	__s32 dx;           /* mouse LastX (0..65535 if ABSOLUTE, delta if RELATIVE) */
	__s32 dy;           /* mouse LastY (0..65535 if ABSOLUTE, delta if RELATIVE) */
	__u32 delivered;    /* out: 1 if completed a pending RIM read immediately */
};

/*
 * The shared memory layout of a program image: laid out as its section table wants it and,
 * for a DLL that allows it, relocated to an address that all programs use. The descriptor
 * cannot be written through; map it MAP_PRIVATE at base, or anywhere and relocate the view.
 */
#define GB_IMAGE_LAYOUT_PREFERRED 0x1U /* keep the address the file asks for */
#define GB_IMAGE_LAYOUT_SECTION   0x2U /* file_handle is an image section */
#define GB_IMAGE_LAYOUT_FILE      0x4U /* fd is the image file as it is, to read; base and size are 0 */

struct gb_image_layout {
	__u64 file_handle; /* in: NT handle of the image file, 0 to use file_fd */
	__u64 base;        /* out: the address the layout is relocated to */
	__u32 size;        /* out: SizeOfImage */
	__u32 file_size;   /* out: length of the image file */
	__s32 file_fd;     /* in: Linux descriptor of the image file */
	__s32 fd;          /* out: descriptor of the layout */
	__u32 flags;       /* in: GB_IMAGE_LAYOUT_* */
	__s32 status;      /* out: NTSTATUS, nothing else is valid unless it is a success */
	__u64 name;        /* in: where the NT path of a section's image goes, or 0 */
	__u32 name_room;   /* in: bytes there */
	__u32 protect;     /* in: with a section: the protection its view is asked for, checked against the handle */
};

#define GB_GRAPHICS_NAME_BYTES 128

/* The graphics card of the computer, as Linux' driver describes it. For GLASSBONE_IOC_SET_GRAPHICS_CARD, before its driver starts */
struct gb_graphics_card {
	__u16 vendor;           /* the numbers on the PCI bus */
	__u16 device;
	__u16 subsystem_vendor;
	__u16 subsystem;
	__u32 revision;
	__u32 reserved;         /* 0 */
	__u64 memory;           /* bytes on the card itself, 0: it uses that of the computer */
	__u64 clock;            /* how often in a second it counts for the times of its work, 0: not known */
	char name[GB_GRAPHICS_NAME_BYTES]; /* ASCII */
};

#define GLASSBONE_IOC_LOAD_DRIVER         _IOWR(GLASSBONE_IOC_MAGIC, 1, struct gb_load_driver)
#define GLASSBONE_IOC_UNLOAD_DRIVER       _IOW(GLASSBONE_IOC_MAGIC,  2, struct gb_unload_driver)
#define GLASSBONE_IOC_LIST_DRIVERS        _IOWR(GLASSBONE_IOC_MAGIC, 3, struct gb_list_drivers)
#define GLASSBONE_IOC_DEVICE_IOCTL        _IOWR(GLASSBONE_IOC_MAGIC, 4, struct gb_device_ioctl)
#define GLASSBONE_IOC_REGISTER_PROCESS    _IOW(GLASSBONE_IOC_MAGIC,  6, struct gb_register_process)
#define GLASSBONE_IOC_LOAD_IMAGE_SET      _IOWR(GLASSBONE_IOC_MAGIC, 7, struct gb_load_image_set)
#define GLASSBONE_IOC_HANDLE              _IOWR(GLASSBONE_IOC_MAGIC, 8, struct gb_handle_op)
#define GLASSBONE_IOC_SERVICE_LOOKUP      _IOWR(GLASSBONE_IOC_MAGIC, 9, struct gb_service_lookup)
#define GLASSBONE_IOC_SERVICE_CALL        _IOWR(GLASSBONE_IOC_MAGIC, 10, struct gb_service_call)
#define GLASSBONE_IOC_BOOT                _IOWR(GLASSBONE_IOC_MAGIC, 11, struct gb_boot)
#define GLASSBONE_IOC_W32_SYSCALL         _IOWR(GLASSBONE_IOC_MAGIC, 12, struct gb_w32_syscall)
#define GLASSBONE_IOC_W32_CALLBACK_RETURN _IOWR(GLASSBONE_IOC_MAGIC, 13, struct gb_w32_callback_return)
#define GLASSBONE_IOC_GET_FB_INFO         _IOR(GLASSBONE_IOC_MAGIC,  14, struct gb_fb_info)
#define GLASSBONE_IOC_INJECT_INPUT        _IOWR(GLASSBONE_IOC_MAGIC, 15, struct gb_input_event)
#define GLASSBONE_IOC_REGISTER_WDDM_GPU   _IO(GLASSBONE_IOC_MAGIC,   16)
#define GLASSBONE_IOC_REGISTER_IMAGE      _IOW(GLASSBONE_IOC_MAGIC,  17, struct gb_register_image)
#define GLASSBONE_IOC_REGISTER_IMAGE_GUARDED _IOWR(GLASSBONE_IOC_MAGIC, 17, struct gb_register_image_guarded)
#define GLASSBONE_IOC_RELEASE_IMAGE       _IOW(GLASSBONE_IOC_MAGIC,  18, struct gb_release_image)
#define GLASSBONE_IOC_PRIVATE_VM          _IOW(GLASSBONE_IOC_MAGIC,  19, struct gb_private_vm)
#define GLASSBONE_IOC_REGISTER_START      _IOW(GLASSBONE_IOC_MAGIC,  21, struct gb_register_start)
#define GLASSBONE_IOC_WORKER_START        _IOWR(GLASSBONE_IOC_MAGIC, 20, struct gb_worker_start)
#define GLASSBONE_IOC_USER_APC            _IOWR(GLASSBONE_IOC_MAGIC, 22, struct gb_user_apc)
#define GLASSBONE_IOC_IMAGE_LAYOUT        _IOWR(GLASSBONE_IOC_MAGIC, 23, struct gb_image_layout)
#define GLASSBONE_IOC_SYSTEM_DATA         _IOWR(GLASSBONE_IOC_MAGIC, 24, struct gb_system_data)
#define GLASSBONE_IOC_SET_SCREEN_SIZE     _IOW(GLASSBONE_IOC_MAGIC,  25, struct gb_screen_size)
#define GLASSBONE_IOC_GET_POINTER         _IOWR(GLASSBONE_IOC_MAGIC, 26, struct gb_pointer)
#define GLASSBONE_IOC_READ_SOUND          _IOWR(GLASSBONE_IOC_MAGIC, 27, struct gb_sound)
#define GLASSBONE_IOC_SET_DISK            _IOW(GLASSBONE_IOC_MAGIC,  28, struct gb_disk_info)
#define GLASSBONE_IOC_GIVE_SOUND          _IOWR(GLASSBONE_IOC_MAGIC, 29, struct gb_sound_in)
#define GLASSBONE_IOC_GET_SCREEN          _IOR(GLASSBONE_IOC_MAGIC,  30, struct gb_screen_picture)
#define GLASSBONE_IOC_SCREEN_SHOWN        _IOW(GLASSBONE_IOC_MAGIC,  31, __u64)
#define GLASSBONE_IOC_SET_GRAPHICS_CARD   _IOW(GLASSBONE_IOC_MAGIC,  32, struct gb_graphics_card)

#endif /* _GLASSBONE_UAPI_H */
