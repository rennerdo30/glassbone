//! Shared UAPI definitions between Linux userspace tools and `glassbone.ko`.
//!
//! Layout matches `include/glassbone_uapi.h` byte-for-byte.

#![no_std]

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;

pub const GLASSBONE_DEVICE_PATH: &str = "/dev/glassbone\0";
pub const GLASSBONE_SCMD_SOCK_PATH: &str = "/run/glassbone/scmd.sock";
pub const GLASSBONE_MAX_NAME: usize = 128;
pub const GLASSBONE_MAX_IMAGE_SZ: usize = 16 * 1024 * 1024;
pub const GLASSBONE_MAX_IOCTL_BUF: usize = 64 * 1024;
pub const GLASSBONE_MAX_WIN_PATH: usize = 512;
pub const GLASSBONE_SCMD_MAX_PATH: usize = 4096;

/* Privileged SCM driver-loader daemon (gbscmd) wire protocol */
pub const GB_SCMD_MAGIC: u32 = 0x4742_5343; // "GBSC"
pub const GB_SCMD_VERSION: u16 = 1;
pub const GB_SCMD_OP_PING: u16 = 0;
pub const GB_SCMD_OP_LOAD_DRIVER: u16 = 1;
pub const GB_SCMD_OP_UNLOAD_DRIVER: u16 = 2;
pub const GB_SCMD_OP_DEVICE_IOCTL: u16 = 3;

/* WDM IRP major operation selector packed into GbDeviceIoctl.reserved / GbScmdReqHeader.flags */
pub const GB_IRP_OP_IOCTL: u32 = 0; // IRP_MJ_DEVICE_CONTROL
pub const GB_IRP_OP_CREATE: u32 = 1; // IRP_MJ_CREATE
pub const GB_IRP_OP_CLOSE: u32 = 2; // IRP_MJ_CLOSE (+ IRP_MJ_CLEANUP)
pub const GB_IRP_OP_READ: u32 = 3; // IRP_MJ_READ
pub const GB_IRP_OP_WRITE: u32 = 4; // IRP_MJ_WRITE
pub const GB_IRP_OP_CLEANUP: u32 = 5; // IRP_MJ_CLEANUP
pub const GB_IRP_OP_MASK: u32 = 0xFF;
pub const GB_IRP_FILE_ID_SHIFT: u32 = 8;

#[inline]
pub const fn gb_irp_pack_flags(op: u32, file_id: u32) -> u32 {
    (op & GB_IRP_OP_MASK) | (file_id & 0x00FF_FFFF).wrapping_shl(GB_IRP_FILE_ID_SHIFT)
}

/* Windows 10/11 x64 NT System Service Numbers (SSNs) */
pub const NT_SSN_READ_FILE: u32 = 0x0006;
pub const NT_SSN_DEVICE_IO_CONTROL_FILE: u32 = 0x0007;
pub const NT_SSN_WRITE_FILE: u32 = 0x0008;
pub const NT_SSN_CLOSE: u32 = 0x000F;
pub const NT_SSN_ALLOCATE_VIRTUAL_MEMORY: u32 = 0x0018;
pub const NT_SSN_FREE_VIRTUAL_MEMORY: u32 = 0x001E;
pub const NT_SSN_TERMINATE_PROCESS: u32 = 0x002C;
pub const NT_SSN_QUERY_PERFORMANCE_COUNTER: u32 = 0x0031;
pub const NT_SSN_DELAY_EXECUTION: u32 = 0x0034;
pub const NT_SSN_QUERY_SYSTEM_INFORMATION: u32 = 0x0036;
pub const NT_SSN_PROTECT_VIRTUAL_MEMORY: u32 = 0x0050;
pub const NT_SSN_CREATE_FILE: u32 = 0x0055;

/// Byte offset and guest address of the executive's read-only shared data.
pub const GB_MMAP_KUSER_SHARED_DATA: u64 = 0x7FFE_0000;

/* Common NTSTATUS codes */
pub const STATUS_SUCCESS: i32 = 0x0000_0000;
pub const STATUS_UNSUCCESSFUL: i32 = 0xC000_0001u32 as i32;
pub const STATUS_NOT_IMPLEMENTED: i32 = 0xC000_0002u32 as i32;
pub const STATUS_INVALID_PARAMETER: i32 = 0xC000_000Du32 as i32;
pub const STATUS_INSUFFICIENT_RESOURCES: i32 = 0xC000_009Au32 as i32;

#[inline]
pub const fn nt_success(status: i32) -> bool {
    status >= 0
}

/* Linux x86_64 _IOC encoding */
const IOC_WRITE: u64 = 1;
const IOC_READ: u64 = 2;

const fn ioc(dir: u64, ty: u8, nr: u8, size: usize) -> u64 {
    (dir << 30) | ((size as u64) << 16) | ((ty as u64) << 8) | (nr as u64)
}

pub const GLASSBONE_IOC_LOAD_DRIVER: u64 = ioc(
    IOC_READ | IOC_WRITE,
    b'G',
    1,
    core::mem::size_of::<GbLoadDriver>(),
);
pub const GLASSBONE_IOC_UNLOAD_DRIVER: u64 =
    ioc(IOC_WRITE, b'G', 2, core::mem::size_of::<GbUnloadDriver>());
pub const GLASSBONE_IOC_LIST_DRIVERS: u64 = ioc(
    IOC_READ | IOC_WRITE,
    b'G',
    3,
    core::mem::size_of::<GbListDrivers>(),
);
pub const GLASSBONE_IOC_DEVICE_IOCTL: u64 = ioc(
    IOC_READ | IOC_WRITE,
    b'G',
    4,
    core::mem::size_of::<GbDeviceIoctl>(),
);
pub const GLASSBONE_IOC_REGISTER_PROCESS: u64 = ioc(
    IOC_WRITE,
    b'G',
    6,
    core::mem::size_of::<GbRegisterProcess>(),
);

pub const GLASSBONE_IOC_LOAD_IMAGE_SET: u64 = ioc(
    IOC_READ | IOC_WRITE,
    b'G',
    7,
    core::mem::size_of::<GbLoadImageSet>(),
);

pub const GLASSBONE_IOC_HANDLE: u64 = ioc(
    IOC_READ | IOC_WRITE,
    b'G',
    8,
    core::mem::size_of::<GbHandleOp>(),
);

/* What the loader asks for a program or a thread of it. Everything else is a system service. */
/// NtClose, also for programs of Linux that have a handle.
pub const GB_HANDLE_OP_CLOSE: u32 = 2;
/* Prepare returns a single-use descriptor for a direct child. 'handle' is
 * the primary token (0 inherits), 'options' carries PROCESS_CREATE_FLAGS and
 * 'access' the child's PS_PROTECTION, 0 for a normal process.
 * Adopt consumes the descriptor in 'handle', returning the session in 'kind'
 * and the protection in 'access'.
 */
pub const GB_HANDLE_OP_PREPARE_CHILD: u32 = 9;
pub const GB_HANDLE_OP_ADOPT_CHILD: u32 = 10;
pub const GB_HANDLE_OP_SYSTEM_PROCESS: u32 = 11;
/// Prepare a child and snapshot inherited handles in the creator.
pub const GB_HANDLE_OP_PREPARE_INHERIT: u32 = 12;
/// Register this thread's TEB before entering Windows code.
pub const GB_HANDLE_OP_REGISTER_THREAD: u32 = 13;
/// Wait for the first NULL NtTerminateProcess request to drain peer threads.
pub const GB_HANDLE_OP_WAIT_RUNDOWN: u32 = 14;
pub const GB_HANDLE_OP_TAKE_TEB: u32 = 15;
/// Tells the kernel where the address of this thread's saved registers is while the loader works for it.
pub const GB_HANDLE_OP_REGISTER_FRAME: u32 = 16;
/// Stands still until the thread may go on; from the handler of [`GB_PAUSE_SIGNAL`].
pub const GB_HANDLE_OP_PAUSE: u32 = 17;
/// Tells the kernel where the CONTEXT is with which this thread will begin.
pub const GB_HANDLE_OP_FIRST_CONTEXT: u32 = 18;
/// Ends the making of the child `target_pid` and gives its creator the handles; `handle` is the address of a
/// [`GbChildHandles`].
pub const GB_HANDLE_OP_FINISH_CHILD: u32 = 19;
pub const GB_HANDLE_OP_AWAIT_START: u32 = 20;
/// A handle for a file that this program has open in Linux: `options` is its descriptor
pub const GB_HANDLE_OP_HOST_FILE: u32 = 21;
pub const GB_HANDLE_OP_JOIN_USER: u32 = 22;

#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct GbChildHandles {
    pub process_access: u32,
    pub thread_access: u32,
    /// OBJECT_ATTRIBUTES of the Windows program, 0 for none
    pub process_attributes: u64,
    pub thread_attributes: u64,
    /// Out: the handles
    pub process: u64,
    pub thread: u64,
}

/// Only termination calls return a disposition and the full NT exit status.
pub const GB_TERMINATE_ACTION_INDEX: usize = 2;
pub const GB_TERMINATE_STATUS_INDEX: usize = 3;
pub const GB_TERMINATE_RETURN: u64 = 0;
pub const GB_TERMINATE_EXIT_THREAD: u64 = 1;
pub const GB_TERMINATE_EXIT_GROUP: u64 = 2;
pub const GB_TERMINATE_DRAIN_PEERS: u64 = 3;
pub const GB_PAUSE_SIGNAL: i32 = 38;

#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct GbChildInheritance {
    pub token: u64,
    /// Optional array of u64 handle values. Zero selects all inheritable entries.
    pub handles: u64,
    pub count: u32,
    pub reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct GbHandleOp {
    pub op: u32,
    pub attributes: u32,
    pub handle: u64,
    pub target_pid: u32,
    pub access: u32,
    pub nt_status: i32,
    /// See each operation.
    pub kind: u32,
    /// 0
    pub source_pid: u32,
    pub options: u32,
    /// GB_HANDLE_OP_PREPARE_CHILD and _INHERIT: the process the child belongs to (0: this process).
    pub parent: u64,
}

/// Boots the kernel on a Windows installation: the machine hives of
/// `<system_root>/System32/config` are loaded, as the NT kernel loads them at boot.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct GbBoot {
    /// Linux path of the installation's Windows directory, NUL-terminated.
    pub system_root: [u8; GLASSBONE_MAX_WIN_PATH],
    /// Optional: the registry journal gbexec kept before the registry moved into the
    /// kernel; its records are imported once.
    pub import_journal: [u8; GLASSBONE_MAX_WIN_PATH],
    pub nt_status: i32,
    pub hives_loaded: u32,
    pub records_replayed: u32,
    pub records_imported: u32,
}

pub const GLASSBONE_IOC_BOOT: u64 = ioc(
    IOC_READ | IOC_WRITE,
    b'G',
    11,
    core::mem::size_of::<GbBoot>(),
);

/* NT system services of the kernel, looked up by name and called by id */
pub const GB_SERVICE_NAME_MAX: usize = 64;
pub const GB_SERVICE_MAX_ARGS: usize = 17;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct GbServiceLookup {
    pub name: [u8; GB_SERVICE_NAME_MAX],
    /// Out: service id, -1 when the kernel does not implement the service.
    pub service: i32,
    pub reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct GbServiceCall {
    pub service: u32,
    pub nt_status: i32,
    pub args: [u64; GB_SERVICE_MAX_ARGS],
    /// Out: a user APC is due before the thread returns to its program.
    pub user_apc: u32,
    /// 0. The kernel sets it when Linux makes the call again after a signal.
    pub again: u32,
}

/// Take the next user APC that is due: `STATUS_USER_APC`, or 0 when none is.
pub const GB_USER_APC_TAKE: u32 = 1;
/// `GbUserApc::flags` (out): test for the next APC when this one returns.
pub const GB_USER_APC_TEST_ALERT: u32 = 1;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct GbUserApc {
    pub op: u32,
    pub nt_status: i32,
    pub reserved: u32,
    pub flags: u32,
    pub routine: u64,
    /// NormalContext, SystemArgument1, SystemArgument2
    pub args: [u64; 3],
}

pub const GLASSBONE_IOC_USER_APC: u64 = ioc(
    IOC_READ | IOC_WRITE,
    b'G',
    22,
    core::mem::size_of::<GbUserApc>(),
);

pub const GLASSBONE_IOC_SERVICE_LOOKUP: u64 = ioc(
    IOC_READ | IOC_WRITE,
    b'G',
    9,
    core::mem::size_of::<GbServiceLookup>(),
);
pub const GLASSBONE_IOC_SERVICE_CALL: u64 = ioc(
    IOC_READ | IOC_WRITE,
    b'G',
    10,
    core::mem::size_of::<GbServiceCall>(),
);

pub const GB_W32_STATUS_DONE: u32 = 0;
pub const GB_W32_STATUS_CALLBACK: u32 = 1;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct GbW32Syscall {
    pub ssn: u32,
    pub nargs: u32,
    pub ret: u64,
    pub args: [u64; GB_SERVICE_MAX_ARGS],
    pub cb_buf_ptr: u64,
    pub cb_buf_cap: u32,
    pub cb_state: u32,
    pub cb_token: u64,
    pub cb_api_num: u32,
    pub cb_in_len: u32,
    /// Out (DONE): as in `GbServiceCall`.
    pub user_apc: u32,
    pub reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct GbW32CallbackReturn {
    pub cb_token: u64,
    pub out_buf_ptr: u64,
    pub out_len: u32,
    pub cb_status: i32,
    pub cb_buf_ptr: u64,
    pub cb_buf_cap: u32,
    pub cb_state: u32,
    pub ret: u64,
    pub cb_api_num: u32,
    pub cb_in_len: u32,
    /// Out (DONE): as in `GbServiceCall`.
    pub user_apc: u32,
    pub reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct GbFbInfo {
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub format: u32,
    pub size: u64,
    pub phys_addr: u64,
    pub active: u32,
    /// Another number for every new picture
    pub picture: u32,
    /// Dots per inch that Windows was told last
    pub dpi: u32,
    /// `GB_LOCK_*`: the lights that Windows has switched on at the keyboard
    pub locks: u32,
}

/// The picture on the screen as memory of Linux' graphics driver, see `struct gb_screen_picture`
#[repr(C)]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct GbScreenPicture {
    pub flip: u64,
    pub memory: u64,
    pub modifier: u64,
    pub file: i32,
    pub format: u32,
    pub width: u32,
    pub height: u32,
    pub pitch: u32,
    pub offset: u32,
    pub picture: u32,
    pub reserved: u32,
}

pub const GB_DISKS_MOST: u32 = 16;
pub const GB_DISK_PARTITIONS_MOST: u32 = 128;
pub const GB_DISK_ROTATES: u32 = 0x1;
pub const GB_DISK_REMOVABLE: u32 = 0x2;
pub const GB_DISK_UNPLUGGED: u32 = 0x4;
pub const GB_DISK_READ_ONLY: u32 = 0x8;
pub const GB_DISK_TRIMS: u32 = 0x10;
pub const GB_DISK_CACHES: u32 = 0x20;
pub const GB_DISK_MBR: u32 = 0;
pub const GB_DISK_GPT: u32 = 1;
pub const GB_DISK_RAW: u32 = 2;

/// A piece of a disk
#[repr(C)]
#[derive(Clone, Copy)]
pub struct GbDiskPartition {
    pub start: u64,
    pub length: u64,
    pub attributes: u64,
    /// `type` in C
    pub kind: [u8; 16],
    pub id: [u8; 16],
    pub name: [u16; 36],
}

/// A disk of the computer, as Linux knows it
#[repr(C)]
#[derive(Clone, Copy)]
pub struct GbDiskInfo {
    pub number: u32,
    pub bus: u32,
    pub flags: u32,
    pub style: u32,
    pub bytes: u64,
    pub sector: u32,
    pub physical_sector: u32,
    pub most_transfer: u32,
    pub partitions: u32,
    pub partition_list: u64,
    pub first_usable: u64,
    pub usable: u64,
    pub most_partitions: u32,
    pub drive_c: u32,
    pub id: [u8; 16],
    pub linux_name: [u8; 32],
    pub vendor: [u8; 16],
    pub product: [u8; 64],
    pub revision: [u8; 16],
    pub serial: [u8; 64],
}

impl Default for GbDiskInfo {
    fn default() -> Self {
        // Only numbers, for which 0 is a value
        unsafe { core::mem::zeroed() }
    }
}

pub const GB_GRAPHICS_NAME_BYTES: usize = 128;

/// The graphics card of the computer, as Linux' driver describes it
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GbGraphicsCard {
    pub vendor: u16,
    pub device: u16,
    pub subsystem_vendor: u16,
    pub subsystem: u16,
    pub revision: u32,
    pub reserved: u32,
    pub memory: u64,
    pub clock: u64,
    pub name: [u8; GB_GRAPHICS_NAME_BYTES],
}

pub const GLASSBONE_IOC_SET_GRAPHICS_CARD: u64 =
    ioc(IOC_WRITE, b'G', 32, core::mem::size_of::<GbGraphicsCard>());

/// The size of the window that shows Windows' desktop
#[repr(C)]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct GbScreenSize {
    pub width: u32,
    pub height: u32,
    pub dpi: u32,
    pub reserved: u32,
}

pub const GLASSBONE_IOC_SET_SCREEN_SIZE: u64 =
    ioc(IOC_WRITE, b'G', 25, core::mem::size_of::<GbScreenSize>());

pub const GB_POINTER_MONOCHROME: u32 = 1;
pub const GB_POINTER_COLOR: u32 = 2;
pub const GB_POINTER_MASKED: u32 = 4;
pub const GB_POINTER_BYTES: usize = 64 * 64 * 4;

/// The mouse pointer that Windows wants to have
#[repr(C)]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct GbPointer {
    pub sequence: u32,
    pub visible: u32,
    pub kind: u32,
    pub width: u32,
    pub height: u32,
    pub pitch: u32,
    pub hot_x: u32,
    pub hot_y: u32,
    pub pixels: u64,
    pub x: i32,
    pub y: i32,
}

pub const GLASSBONE_IOC_GET_POINTER: u64 = ioc(
    IOC_READ | IOC_WRITE,
    b'G',
    26,
    core::mem::size_of::<GbPointer>(),
);

/// What Windows has played: the next piece of it
#[repr(C)]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct GbSound {
    pub position: u64,
    pub buffer: u64,
    pub length: u32,
    pub wait_ms: u32,
    pub pace: i32,
    pub stream: u32,
    pub rate: u32,
    pub channels: u32,
    pub bits: u32,
    pub is_float: u32,
    pub plays: u32,
    pub behind: u32,
    pub volume: [i32; 2],
    pub muted: u32,
    pub reserved: u32,
}

pub const GLASSBONE_IOC_READ_SOUND: u64 = ioc(
    IOC_READ | IOC_WRITE,
    b'G',
    27,
    core::mem::size_of::<GbSound>(),
);

/// What Windows records, on its way from the session of the user
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GbSoundIn {
    pub buffer: u64,
    pub length: u32,
    pub wait_ms: u32,
    pub stream: u32,
    pub rate: u32,
    pub channels: u32,
    pub bits: u32,
    pub is_float: u32,
    pub records: u32,
    pub volume: [i32; 2],
    pub muted: u32,
    pub reserved: u32,
}

pub const GLASSBONE_IOC_GIVE_SOUND: u64 = ioc(
    IOC_READ | IOC_WRITE,
    b'G',
    29,
    core::mem::size_of::<GbSoundIn>(),
);

pub const GLASSBONE_IOC_W32_SYSCALL: u64 = ioc(
    IOC_READ | IOC_WRITE,
    b'G',
    12,
    core::mem::size_of::<GbW32Syscall>(),
);

pub const GLASSBONE_IOC_W32_CALLBACK_RETURN: u64 = ioc(
    IOC_READ | IOC_WRITE,
    b'G',
    13,
    core::mem::size_of::<GbW32CallbackReturn>(),
);

pub const GB_INPUT_KIND_MOUSE: u32 = 1;
pub const GB_INPUT_KIND_KEYBOARD: u32 = 2;

pub const GB_MOUSE_MOVE_RELATIVE: u16 = 0x0000;
pub const GB_MOUSE_MOVE_ABSOLUTE: u16 = 0x0001;
pub const GB_MOUSE_VIRTUAL_DESKTOP: u16 = 0x0002;

pub const GB_MOUSE_LEFT_BUTTON_DOWN: u16 = 0x0001;
pub const GB_MOUSE_LEFT_BUTTON_UP: u16 = 0x0002;
pub const GB_MOUSE_RIGHT_BUTTON_DOWN: u16 = 0x0004;
pub const GB_MOUSE_RIGHT_BUTTON_UP: u16 = 0x0008;
pub const GB_MOUSE_MIDDLE_BUTTON_DOWN: u16 = 0x0010;
pub const GB_MOUSE_MIDDLE_BUTTON_UP: u16 = 0x0020;
pub const GB_MOUSE_BUTTON_4_DOWN: u16 = 0x0040;
pub const GB_MOUSE_BUTTON_4_UP: u16 = 0x0080;
pub const GB_MOUSE_BUTTON_5_DOWN: u16 = 0x0100;
pub const GB_MOUSE_BUTTON_5_UP: u16 = 0x0200;
pub const GB_MOUSE_WHEEL: u16 = 0x0400;
pub const GB_MOUSE_HWHEEL: u16 = 0x0800;

pub const GB_KEY_MAKE: u16 = 0x0000;
pub const GB_KEY_BREAK: u16 = 0x0001;
pub const GB_KEY_E0: u16 = 0x0002;
pub const GB_KEY_E1: u16 = 0x0004;

pub const GB_LOCK_SCROLL: u32 = 0x0001;
pub const GB_LOCK_NUM: u32 = 0x0002;
pub const GB_LOCK_CAPS: u32 = 0x0004;

#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct GbInputEvent {
    pub kind: u32,
    pub flags: u16,
    pub button_flags: u16,
    pub button_data: i16,
    pub make_code: u16,
    pub dx: i32,
    pub dy: i32,
    pub delivered: u32,
}

pub const GLASSBONE_IOC_SET_DISK: u64 =
    ioc(IOC_WRITE, b'G', 28, core::mem::size_of::<GbDiskInfo>());

pub const GLASSBONE_IOC_GET_FB_INFO: u64 =
    ioc(IOC_READ, b'G', 14, core::mem::size_of::<GbFbInfo>());

pub const GLASSBONE_IOC_INJECT_INPUT: u64 = ioc(
    IOC_READ | IOC_WRITE,
    b'G',
    15,
    core::mem::size_of::<GbInputEvent>(),
);

pub const GLASSBONE_IOC_GET_SCREEN: u64 =
    ioc(IOC_READ, b'G', 30, core::mem::size_of::<GbScreenPicture>());
pub const GLASSBONE_IOC_SCREEN_SHOWN: u64 = ioc(IOC_WRITE, b'G', 31, core::mem::size_of::<u64>());

pub const GLASSBONE_IOC_REGISTER_WDDM_GPU: u64 = ioc(0, b'G', 16, 0);
pub const GLASSBONE_IOC_REGISTER_IMAGE: u64 =
    ioc(IOC_WRITE, b'G', 17, core::mem::size_of::<GbRegisterImage>());
pub const GLASSBONE_IOC_REGISTER_IMAGE_GUARDED: u64 = ioc(
    IOC_READ | IOC_WRITE,
    b'G',
    17,
    core::mem::size_of::<GbRegisterImageGuarded>(),
);
pub const GLASSBONE_IOC_RELEASE_IMAGE: u64 =
    ioc(IOC_WRITE, b'G', 18, core::mem::size_of::<GbReleaseImage>());
pub const GLASSBONE_IOC_PRIVATE_VM: u64 =
    ioc(IOC_WRITE, b'G', 19, core::mem::size_of::<GbPrivateVm>());

pub const GLASSBONE_IOC_REGISTER_START: u64 =
    ioc(IOC_WRITE, b'G', 21, core::mem::size_of::<GbRegisterStart>());

#[repr(C)]
#[derive(Clone, Copy)]
pub struct GbRegisterStart {
    pub process: GbRegisterProcess,
    pub images: u64,
    pub image_count: u32,
    pub flags: u32,
}

/// Keep the address the file asks for.
pub const GB_IMAGE_LAYOUT_PREFERRED: u32 = 1;
pub const GB_IMAGE_LAYOUT_SECTION: u32 = 2;
pub const GB_IMAGE_LAYOUT_FILE: u32 = 4;

/// The shared memory layout of a program image, see `struct gb_image_layout`.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct GbImageLayout {
    pub file_handle: u64,
    pub base: u64,
    pub size: u32,
    pub file_size: u32,
    pub file_fd: i32,
    pub fd: i32,
    pub flags: u32,
    pub status: i32,
    pub name: u64,
    pub name_room: u32,
    pub protect: u32,
}

pub const GLASSBONE_IOC_IMAGE_LAYOUT: u64 = ioc(
    IOC_READ | IOC_WRITE,
    b'G',
    23,
    core::mem::size_of::<GbImageLayout>(),
);

pub const GB_SYSTEM_DATA_ANSI: u32 = 1;
pub const GB_SYSTEM_DATA_OEM: u32 = 2;
pub const GB_SYSTEM_DATA_CODE_PAGE: u32 = 3;
pub const GB_SYSTEM_DATA_CASE: u32 = 4;
pub const GB_SYSTEM_DATA_LOCALE: u32 = 5;
pub const GB_SYSTEM_DATA_NORMAL_FORM: u32 = 6;
pub const GB_SYSTEM_DATA_API_SET: u32 = 7;
pub const GB_SYSTEM_DATA_NTDLL: u32 = 8;
pub const GB_SYSTEM_DATA_NTDLL32: u32 = 9;
pub const GB_SYSTEM_DATA_LEAP_SECONDS: u32 = 10;

/// Tables and files that all programs share; the kernel answers with a descriptor to map.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct GbSystemData {
    pub kind: u32,
    pub number: u32,
    pub fd: i32,
    pub size: u32,
}

pub const GLASSBONE_IOC_SYSTEM_DATA: u64 = ioc(
    IOC_READ | IOC_WRITE,
    b'G',
    24,
    core::mem::size_of::<GbSystemData>(),
);

pub const GLASSBONE_IOC_WORKER_START: u64 = ioc(
    IOC_READ | IOC_WRITE,
    b'G',
    20,
    core::mem::size_of::<GbWorkerStart>(),
);

pub const GB_WORKER_WAIT: u32 = 1;
pub const GB_WORKER_JOIN: u32 = 2;
pub const GB_WORKER_DROP: u32 = 3;
pub const GB_WORKER_TRY: u32 = 4;
pub const GB_WORKER_HOLD: u32 = 5;
/// The creator of this thread wants it held at its start.
pub const GB_WORKER_ARM: u32 = 6;
pub const GB_WORKER_HELD: u32 = 0x8000_0000;

#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
pub struct GbWorkerStart {
    pub op: u32,
    pub flags: u32,
    pub ticket: u64,
    pub start_routine: u64,
    pub start_parameter: u64,
    pub stack_commit: u64,
    pub stack_reserve: u64,
}

pub const GB_PRIVATE_RESERVE: u32 = 1;
pub const GB_PRIVATE_ALLOCATE: u32 = 2;
pub const GB_PRIVATE_COMMIT: u32 = 3;
pub const GB_PRIVATE_DECOMMIT: u32 = 4;
pub const GB_PRIVATE_PROTECT: u32 = 5;
pub const GB_PRIVATE_RELEASE: u32 = 6;
pub const GB_PRIVATE_PLACEHOLDER: u32 = 7;
/// EPERM: a driver works with this memory; EBUSY: it is a view of a section
pub const GB_PRIVATE_MAY_FREE: u32 = 8;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct GbPrivateVm {
    pub base: u64,
    pub size: u64,
    pub op: u32,
    pub protect: u32,
}

/* Image sets: a kernel image and its import closure, loaded like MmLoadSystemImage */
pub const GLASSBONE_MAX_IMAGE_SET: usize = 64;
pub const GLASSBONE_MAX_IMAGE_ALIASES: usize = 512;
pub const GLASSBONE_MAX_IMAGE_REPORT: usize = 1024 * 1024;
pub const GB_DRIVER_ENTRY_SUCCEEDED: u32 = 0x1;
pub const GB_DRIVER_INIT_FAILED: u32 = 0x2;
pub const GB_DRIVER_DLL_INITIALIZED: u32 = 0x4;

pub const GB_IMAGE_CALL_DRIVER_ENTRY: u32 = 0x1;
pub const GB_IMAGE_CALL_DLL_INITIALIZE: u32 = 0x2;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct GbImageSetEntry {
    pub name: [u8; GLASSBONE_MAX_NAME],
    pub image_ptr: u64,
    pub image_size: u32,
    pub flags: u32,
    pub nt_status: i32,
    pub reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct GbImageAlias {
    pub from: [u8; GLASSBONE_MAX_NAME],
    pub to: [u8; GLASSBONE_MAX_NAME],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct GbLoadImageSet {
    pub entries_ptr: u64,
    pub aliases_ptr: u64,
    pub report_ptr: u64,
    pub entry_count: u32,
    pub alias_count: u32,
    pub report_len: u32,
    pub report_used: u32,
    pub missing_count: u32,
    pub failed_index: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct GbLoadDriver {
    pub name: [u8; GLASSBONE_MAX_NAME],
    pub image_ptr: u64,
    pub image_size: u32,
    pub flags: u32,
    pub nt_status: i32,
    pub driver_id: u32,
    pub device_name: [u8; GLASSBONE_MAX_NAME],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct GbUnloadDriver {
    pub name: [u8; GLASSBONE_MAX_NAME],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct GbDriverInfo {
    pub driver_id: u32,
    pub image_size: u32,
    pub image_base: u64,
    pub entry_point: u64,
    pub alloc_count: u32,
    pub flags: u32,
    pub name: [u8; GLASSBONE_MAX_NAME],
    pub device_name: [u8; GLASSBONE_MAX_NAME],
}

impl GbDriverInfo {
    pub const EMPTY: Self = Self {
        driver_id: 0,
        image_size: 0,
        image_base: 0,
        entry_point: 0,
        alloc_count: 0,
        flags: 0,
        name: [0; GLASSBONE_MAX_NAME],
        device_name: [0; GLASSBONE_MAX_NAME],
    };
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct GbListDrivers {
    pub count: u32,
    pub reserved: u32,
    pub drivers_ptr: u64,
}

/// The loaded drivers. `ask` makes the request `GLASSBONE_IOC_LIST_DRIVERS`; what it answers is an error of its own.
pub fn list_drivers<E>(
    mut ask: impl FnMut(&mut GbListDrivers) -> Result<(), E>,
) -> Result<Vec<GbDriverInfo>, E> {
    let mut room = 64;
    loop {
        let mut drivers = vec![GbDriverInfo::EMPTY; room];
        let mut request = GbListDrivers {
            count: room as u32,
            reserved: 0,
            drivers_ptr: drivers.as_mut_ptr() as u64,
        };
        ask(&mut request)?;
        let there = request.count as usize;
        if there <= room {
            drivers.truncate(there);
            return Ok(drivers);
        }
        room = there + 8;
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct GbDeviceIoctl {
    pub device_name: [u8; GLASSBONE_MAX_NAME],
    pub ioctl_code: u32,
    pub in_len: u32,
    pub in_ptr: u64,
    pub out_len: u32,
    pub bytes_returned: u32,
    pub out_ptr: u64,
    pub nt_status: i32,
    pub reserved: u32,
}

pub const GB_PROC_FLAG_WOW64: u32 = 0x0000_0001;
pub const GB_PROC_FLAG_HAS_SESSION: u32 = 0x0000_0002;
pub const GB_PROC_FLAG_START_SUSPENDED: u32 = 0x04;
pub const GB_PROC_SESSION_SHIFT: u32 = 16;
pub const GB_PROC_SESSION_MASK: u32 = 0xFF;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct GbRegisterImage {
    pub image_base: u64,
    pub image_size: u32,
    pub flags: u32,
    pub image_path: [u8; GLASSBONE_MAX_WIN_PATH],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct GbRegisterImageGuarded {
    pub image: GbRegisterImage,
    pub cookie: u64,
}

/// Consume a verified image registration under the loader mapping lock.
/// The caller remains responsible for unmapping exactly the image extent.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct GbReleaseImage {
    pub address: u64,
    pub image_base: u64,
    pub cookie: u64,
    pub image_size: u32,
    pub flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct GbRegisterProcess {
    pub peb_addr: u64,
    pub wow64_peb_addr: u64,
    pub image_base: u64,
    pub image_size: u32,
    pub flags: u32,
    pub image_path: [u8; GLASSBONE_MAX_WIN_PATH],
    pub command_line: [u8; GLASSBONE_MAX_WIN_PATH],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct UnicodeString {
    pub length: u16,
    pub maximum_length: u16,
    pub _pad: u32,
    pub buffer: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct IoStatusBlock {
    pub status: i64,
    pub information: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct ObjectAttributes {
    pub length: u32,
    pub _pad0: u32,
    pub root_directory: u64,
    pub object_name: u64,
    pub attributes: u32,
    pub _pad1: u32,
    pub security_descriptor: u64,
    pub security_quality_of_service: u64,
}

/// Request header for the Glassbone privileged SCM driver-loader (`gbscmd`).
/// Followed by `name_len` UTF-8 bytes and `payload_len` bytes (file path for
/// `OP_LOAD_DRIVER`, input buffer for `OP_DEVICE_IOCTL`, or 0 bytes).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct GbScmdReqHeader {
    pub magic: u32,
    pub version: u16,
    pub op: u16,
    pub flags: u32,
    pub name_len: u32,
    pub payload_len: u32,
    pub ioctl_code: u32,
    pub out_len: u32,
}

impl GbScmdReqHeader {
    pub const SIZE: usize = 28;

    pub fn to_le_bytes(&self) -> [u8; Self::SIZE] {
        let mut b = [0u8; Self::SIZE];
        b[0..4].copy_from_slice(&self.magic.to_le_bytes());
        b[4..6].copy_from_slice(&self.version.to_le_bytes());
        b[6..8].copy_from_slice(&self.op.to_le_bytes());
        b[8..12].copy_from_slice(&self.flags.to_le_bytes());
        b[12..16].copy_from_slice(&self.name_len.to_le_bytes());
        b[16..20].copy_from_slice(&self.payload_len.to_le_bytes());
        b[20..24].copy_from_slice(&self.ioctl_code.to_le_bytes());
        b[24..28].copy_from_slice(&self.out_len.to_le_bytes());
        b
    }

    pub fn from_le_bytes(b: &[u8; Self::SIZE]) -> Self {
        Self {
            magic: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            version: u16::from_le_bytes([b[4], b[5]]),
            op: u16::from_le_bytes([b[6], b[7]]),
            flags: u32::from_le_bytes([b[8], b[9], b[10], b[11]]),
            name_len: u32::from_le_bytes([b[12], b[13], b[14], b[15]]),
            payload_len: u32::from_le_bytes([b[16], b[17], b[18], b[19]]),
            ioctl_code: u32::from_le_bytes([b[20], b[21], b[22], b[23]]),
            out_len: u32::from_le_bytes([b[24], b[25], b[26], b[27]]),
        }
    }
}

/// Response header for the Glassbone privileged SCM driver-loader (`gbscmd`).
/// Followed by `dev_name_len` UTF-8 bytes and `out_bytes` payload bytes.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct GbScmdRespHeader {
    pub magic: u32,
    pub errno: i32,
    pub nt_status: i32,
    pub driver_id: u32,
    pub dev_name_len: u32,
    pub out_bytes: u32,
}

impl GbScmdRespHeader {
    pub const SIZE: usize = 24;

    pub fn to_le_bytes(&self) -> [u8; Self::SIZE] {
        let mut b = [0u8; Self::SIZE];
        b[0..4].copy_from_slice(&self.magic.to_le_bytes());
        b[4..8].copy_from_slice(&self.errno.to_le_bytes());
        b[8..12].copy_from_slice(&self.nt_status.to_le_bytes());
        b[12..16].copy_from_slice(&self.driver_id.to_le_bytes());
        b[16..20].copy_from_slice(&self.dev_name_len.to_le_bytes());
        b[20..24].copy_from_slice(&self.out_bytes.to_le_bytes());
        b
    }

    pub fn from_le_bytes(b: &[u8; Self::SIZE]) -> Self {
        Self {
            magic: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            errno: i32::from_le_bytes([b[4], b[5], b[6], b[7]]),
            nt_status: i32::from_le_bytes([b[8], b[9], b[10], b[11]]),
            driver_id: u32::from_le_bytes([b[12], b[13], b[14], b[15]]),
            dev_name_len: u32::from_le_bytes([b[16], b[17], b[18], b[19]]),
            out_bytes: u32::from_le_bytes([b[20], b[21], b[22], b[23]]),
        }
    }
}

pub const GLASSBONE_WM_SHM_PATH: &str = "/run/glassbone/wm_state.bin";
pub const GB_WM_MAGIC: u32 = 0x4742_574D; // "GBWM"
pub const GB_WM_VERSION: u32 = 1;
pub const GB_WM_MAX_WINDOWS: usize = 64;
pub const GB_WM_WINDOWS_OFFSET: usize = 256;
pub const GB_WM_CAPTURE_OFFSET: usize = 65536;
pub const GB_WM_CAPTURE_CAP: usize = 4 * 1024 * 1024;
pub const GB_WM_SHM_SIZE: usize = GB_WM_CAPTURE_OFFSET + GB_WM_CAPTURE_CAP;

pub const GB_WM_FLAG_POPUP: u32 = 1 << 0;
pub const GB_WM_FLAG_ICONIC: u32 = 1 << 1;
pub const GB_WM_FLAG_MAXIMIZED: u32 = 1 << 2;
pub const GB_WM_FLAG_TOOL: u32 = 1 << 3;
pub const GB_WM_FLAG_FOREGROUND: u32 = 1 << 4;
pub const GB_WM_FLAG_RESIZABLE: u32 = 1 << 5;

pub const GB_WM_CMD_NONE: u32 = 0;
pub const GB_WM_CMD_ACTIVATE: u32 = 1;
pub const GB_WM_CMD_RESIZE: u32 = 2;
pub const GB_WM_CMD_CLOSE: u32 = 3;
pub const GB_WM_CMD_RESTORE: u32 = 4;
pub const GB_WM_CMD_NCHITTEST: u32 = 5;
pub const GB_WM_CMD_CAPTURE: u32 = 6;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct GbWmHeader {
    pub magic: u32,
    pub version: u32,
    pub state_seq: u32,
    pub window_count: u32,
    pub foreground_hwnd: u64,
    pub screen_width: u32,
    pub screen_height: u32,
    pub agent_pid: u32,
    pub agent_tick_ms: u32,
    pub cmd_seq: u32,
    pub cmd_ack_seq: u32,
    pub cmd_op: u32,
    pub cmd_arg0: i32,
    pub cmd_arg1: i32,
    pub cmd_result: i32,
    pub cmd_hwnd: u64,
    pub cap_hwnd: u64,
    pub cap_width: u32,
    pub cap_height: u32,
    pub cap_seq: u32,
    pub cap_stride: u32,
    pub reserved: [u8; 160],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct GbWmWindow {
    pub hwnd: u64,
    pub owner_hwnd: u64,
    pub pid: u32,
    pub flags: u32,
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
    pub style: u32,
    pub ex_style: u32,
    pub title: [u8; 128],
    pub class_name: [u8; 64],
    pub reserved: [u8; 16],
}

/// Copy a UTF-8 string into a fixed NUL-terminated byte buffer.
pub fn copy_str_to_fixed<const N: usize>(dst: &mut [u8; N], src: &str) {
    dst.fill(0);
    let bytes = src.as_bytes();
    let n = bytes.len().min(N.saturating_sub(1));
    dst[..n].copy_from_slice(&bytes[..n]);
}

/// Read a NUL-terminated ASCII/UTF-8 string from a fixed byte buffer.
pub fn fixed_bytes_to_str(buf: &[u8]) -> &str {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    core::str::from_utf8(&buf[..end]).unwrap_or("")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uapi_struct_sizes_match_c_abi() {
        assert_eq!(core::mem::size_of::<GbLoadDriver>(), 280);
        assert_eq!(core::mem::size_of::<GbUnloadDriver>(), 128);
        assert_eq!(core::mem::size_of::<GbDeviceIoctl>(), 168);
        assert_eq!(core::mem::size_of::<GbRegisterProcess>(), 1056);
        assert_eq!(core::mem::size_of::<GbRegisterImage>(), 528);
        assert_eq!(core::mem::offset_of!(GbRegisterImage, image_path), 16);
        assert_eq!(GLASSBONE_IOC_REGISTER_IMAGE, 0x42104711);
        assert_eq!(core::mem::size_of::<GbRegisterImageGuarded>(), 536);
        assert_eq!(core::mem::offset_of!(GbRegisterImageGuarded, cookie), 528);
        assert_eq!(GLASSBONE_IOC_REGISTER_IMAGE_GUARDED, 0xc2184711);
        assert_eq!(core::mem::size_of::<GbReleaseImage>(), 32);
        assert_eq!(core::mem::offset_of!(GbReleaseImage, cookie), 16);
        assert_eq!(core::mem::offset_of!(GbReleaseImage, image_size), 24);
        assert_eq!(GLASSBONE_IOC_RELEASE_IMAGE, 0x40204712);
        assert_eq!(core::mem::size_of::<GbPrivateVm>(), 24);
        assert_eq!(core::mem::offset_of!(GbPrivateVm, op), 16);
        assert_eq!(GLASSBONE_IOC_PRIVATE_VM, 0x40184713);
        assert_eq!(core::mem::size_of::<GbImageLayout>(), 56);
        assert_eq!(GLASSBONE_IOC_IMAGE_LAYOUT, 0xc0384717);
        assert_eq!(GLASSBONE_IOC_SYSTEM_DATA, 0xc0104718);
        assert_eq!(GLASSBONE_IOC_SET_SCREEN_SIZE, 0x40104719);
        assert_eq!(GLASSBONE_IOC_GET_POINTER, 0xc030471a);
        assert_eq!(core::mem::size_of::<GbSound>(), 72);
        assert_eq!(GLASSBONE_IOC_READ_SOUND, 0xc048471b);
        assert_eq!(GLASSBONE_IOC_GIVE_SOUND, 0xc038471d);
        assert_eq!(core::mem::size_of::<GbWorkerStart>(), 48);
        assert_eq!(GLASSBONE_IOC_WORKER_START, 0xc0304714);
        assert_eq!(core::mem::size_of::<GbRegisterStart>(), 1072);
        assert_eq!(GLASSBONE_IOC_REGISTER_START, 0x44304715);
        assert_eq!(core::mem::size_of::<GbImageSetEntry>(), 152);
        assert_eq!(core::mem::size_of::<GbImageAlias>(), 256);
        assert_eq!(core::mem::size_of::<GbLoadImageSet>(), 48);
        assert_eq!(core::mem::size_of::<GbHandleOp>(), 48);
        assert_eq!(core::mem::size_of::<GbChildInheritance>(), 24);
        assert_eq!(core::mem::size_of::<GbServiceLookup>(), 72);
        assert_eq!(core::mem::size_of::<GbServiceCall>(), 152);
        assert_eq!(core::mem::size_of::<GbUserApc>(), 48);
        assert_eq!(GLASSBONE_IOC_USER_APC, 0xc0304716);
        assert_eq!(core::mem::size_of::<GbBoot>(), 1040);
        assert_eq!(core::mem::size_of::<GbFbInfo>(), 48);
        assert_eq!(core::mem::size_of::<GbScreenPicture>(), 56);
        assert_eq!(GLASSBONE_IOC_GET_SCREEN, 0x8038471e);
        assert_eq!(GLASSBONE_IOC_SCREEN_SHOWN, 0x4008471f);
        assert_eq!(core::mem::size_of::<GbDiskPartition>(), 128);
        assert_eq!(core::mem::size_of::<GbDiskInfo>(), 280);
        assert_eq!(core::mem::size_of::<GbGraphicsCard>(), 160);
        assert_eq!(GLASSBONE_IOC_SET_GRAPHICS_CARD, 0x40a04720);
        assert_eq!(core::mem::size_of::<GbWmHeader>(), 256);
        assert_eq!(core::mem::size_of::<GbWmWindow>(), 256);
        assert_eq!(core::mem::size_of::<UnicodeString>(), 16);
        assert_eq!(core::mem::size_of::<IoStatusBlock>(), 16);
        assert_eq!(core::mem::size_of::<ObjectAttributes>(), 48);
        assert_eq!(
            core::mem::size_of::<GbScmdReqHeader>(),
            GbScmdReqHeader::SIZE
        );
        assert_eq!(
            core::mem::size_of::<GbScmdRespHeader>(),
            GbScmdRespHeader::SIZE
        );
    }
}
