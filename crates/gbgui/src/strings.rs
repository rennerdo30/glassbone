//! User-facing text, kept in one place so the UI can be translated later.
//! Templates use `{}` placeholders filled in order by [`fill`].

pub const APP_TITLE: &str = "Glassbone Control Center";
pub const BRAND: &str = "Glassbone";
pub const BRAND_SUB: &str = "Control Center";

pub const NAV_DASHBOARD: &str = "Dashboard";
pub const NAV_APPS: &str = "Applications";
pub const NAV_DRIVERS: &str = "Kernel drivers";
pub const NAV_LOGS: &str = "Logs & telemetry";

pub const SUB_DASHBOARD: &str =
    "Live state of glassbone.ko, binfmt_misc, the Windows sysroot and the graphics stack";
pub const SUB_APPS: &str = "Run unmodified Windows programs natively through gbexec";
pub const SUB_DRIVERS: &str = "Unmodified x86_64 Windows .sys drivers running in Linux Ring 0";
pub const SUB_LOGS: &str = "gbexec output, kernel messages and Control Center activity";

pub const REFRESH: &str = "Refresh";
pub const SIDEBAR_SYSTEM: &str = "SYSTEM";
pub const SIDEBAR_MODULE: &str = "Kernel module";
pub const SIDEBAR_BINFMT: &str = "binfmt_misc";
pub const SIDEBAR_PROCS: &str = "Processes";
pub const FOOTER: &str = "v{} · GPL-2.0 · zero VM, zero Wine";

pub const LOADED: &str = "Loaded";
pub const NOT_LOADED: &str = "Not loaded";
pub const REGISTERED: &str = "Registered";
pub const NOT_REGISTERED: &str = "Not registered";
pub const OTHER_HANDLER: &str = "Other MZ handler";
pub const DISABLED: &str = "Disabled";
pub const RUNNING_N: &str = "{} running";
pub const NONE_RUNNING: &str = "None";

pub const TILE_MODULE: &str = "glassbone.ko";
pub const TILE_BINFMT: &str = "binfmt_misc";
pub const TILE_SYSROOT: &str = "Windows sysroot";
pub const TILE_DRIVERS: &str = "Ring-0 drivers";
pub const MODULE_DETAIL: &str = "v{} · /dev/glassbone {}";
pub const DEV_RW: &str = "rw";
pub const DEV_MISSING: &str = "missing";
pub const DEV_NO_ACCESS: &str = "no access";
pub const MODULE_DETAIL_OFF: &str = "insmod kernel/glassbone.ko";
pub const BINFMT_NOT_MOUNTED: &str = "binfmt_misc is not mounted";
pub const BINFMT_HANDLED_BY: &str = "MZ handled by {}";
pub const BINFMT_NO_HANDLER: &str = ".exe files are not auto-launched";
pub const DLLS_N: &str = "{} DLLs";
pub const SYSROOT_DETAIL: &str = "System32 · +{} in WoW64";
pub const SYSROOT_MISSING: &str = "No sysroot";
pub const SYSROOT_MISSING_DETAIL: &str = "gbctl import-iso <windows.iso> <dir>";
pub const DRIVERS_N: &str = "{} loaded";
pub const NO_DRIVERS: &str = "No .sys drivers loaded";
pub const SCANNING: &str = "Scanning…";

pub const CARD_SYSROOT: &str = "Windows 11 sysroot";
pub const CARD_SYSROOT_SUB: &str = "Real Microsoft DLLs and registry hives from your ISO";
pub const KV_PATH: &str = "Location";
pub const KV_SYSTEM32: &str = "System32";
pub const KV_SYSWOW64: &str = "SysWOW64";
pub const KV_NTDLL: &str = "ntdll.dll";
pub const KV_HIVES: &str = "Registry hives";
pub const KV_OPTIONAL_HIVES: &str = "Other hives";
pub const NONE: &str = "none";
pub const DLL_COUNT: &str = "{} DLLs";

pub const CARD_GPU: &str = "Graphics & display";
pub const CARD_GPU_SUB: &str = "Wayland, GPU, Mesa and the gbexec D3DKMT bridge";
pub const KV_SESSION: &str = "Session";
pub const KV_GPU: &str = "GPU";
pub const KV_RENDER: &str = "Render node";
pub const KV_MESA: &str = "OpenGL / EGL";
pub const KV_VULKAN: &str = "Vulkan";
pub const KV_WDDM: &str = "WDDM bridge";
pub const WDDM_READY: &str = "gbexec bridge → Wayland/GL/Vulkan";
pub const WDDM_MISSING: &str = "gbexec not found";
pub const NOT_FOUND: &str = "not found";
pub const VULKAN_LOADER_ONLY: &str = "loader, no ICDs";
pub const VULKAN_ICDS: &str = "loader · {}";

pub const CARD_ACTIONS: &str = "Quick actions";
pub const CARD_ACTIONS_SUB: &str =
    "Actions with a lock ask for administrator rights through polkit";
pub const ACT_REGISTER: &str = "Register binfmt_misc";
pub const ACT_UNREGISTER: &str = "Unregister binfmt_misc";
pub const ACT_LOAD_KO: &str = "Load glassbone.ko";
pub const ACT_UNLOAD_KO: &str = "Unload glassbone.ko";
pub const ACT_LOAD_SAMPLE: &str = "Load hello_drv.sys";
pub const ACT_LAUNCH: &str = "Launch Windows .exe";
pub const ACT_LOGS: &str = "Open live logs";
pub const WORKING: &str = "Working…";

pub const CARD_RUN: &str = "Run a Windows program";
pub const CARD_RUN_SUB: &str = "Any PE32/PE32+ .exe; 32-bit programs run through the WoW64 bridge";
pub const FIELD_EXE: &str = "Path to a Windows .exe";
pub const FIELD_ARGS: &str = "Arguments (optional)";
pub const BROWSE: &str = "Browse";
pub const GFX_AUTO: &str = "Auto";
pub const GFX_GL: &str = "OpenGL";
pub const GFX_D3D: &str = "Direct3D";
pub const OPT_TRACE: &str = "Syscall trace";
pub const OPT_TERMINAL: &str = "Open in terminal";
pub const SAVE_TO_LIBRARY: &str = "Add to library";
pub const LAUNCH: &str = "Launch";
pub const GFX_HINT_GL: &str = "Appends {} to the arguments";
pub const GFX_HINT_D3D: &str = "Removes {} so the program picks Direct3D";
pub const GFX_HINT_AUTO: &str = "Arguments are passed unchanged";

pub const CARD_RUNNING: &str = "Windows processes";
pub const CARD_RUNNING_SUB: &str = "Started here or elsewhere; logs are captured live";
pub const COL_NAME: &str = "Program";
pub const COL_PID: &str = "PID";
pub const COL_STATE: &str = "State";
pub const COL_UPTIME: &str = "Uptime";
pub const STATE_RUNNING: &str = "Running";
pub const STATE_STOPPING: &str = "Stopping";
pub const VIEW_LOG: &str = "Log";
pub const STOP: &str = "Stop";
pub const DISMISS: &str = "Clear finished";
pub const EXTERNAL: &str = "external";

pub const CARD_LIBRARY: &str = "Library";
pub const CARD_LIBRARY_SUB: &str = "Glassbone shortcuts, detected apps and tools from the sysroot";
pub const SRC_SHORTCUT: &str = "Shortcut";
pub const SRC_FOUND: &str = "Detected";
pub const SRC_SYSTEM: &str = "System";
pub const SRC_CUSTOM: &str = "Custom";
pub const CONSOLE: &str = "Console";
pub const LIBRARY_EMPTY: &str = "No Windows programs found yet. Add one above.";

pub const CARD_LOAD_DRIVER: &str = "Load a driver";
pub const CARD_LOAD_DRIVER_SUB: &str =
    "Maps the PE64 image, applies relocations and imports, and calls DriverEntry";
pub const FIELD_SYS: &str = "Path to a .sys driver";
pub const LOAD: &str = "Load";
pub const CARD_LOADED: &str = "Loaded drivers";
pub const CARD_LOADED_SUB: &str = "Queried live from /dev/glassbone";
pub const COL_ID: &str = "ID";
pub const COL_DRIVER: &str = "Driver";
pub const COL_DEVICE: &str = "NT device";
pub const COL_BASE: &str = "Image base";
pub const COL_SIZE: &str = "Size";
pub const COL_ALLOCS: &str = "Pool allocs";
pub const UNLOAD: &str = "Unload";
pub const DRIVERS_EMPTY: &str = "No Windows drivers are loaded";
pub const DRIVERS_EMPTY_HINT: &str =
    "Load hello_drv.sys above to see a real .sys driver running in Ring 0";
pub const MODULE_REQUIRED: &str = "glassbone.ko is not loaded";
pub const MODULE_REQUIRED_HINT: &str = "Driver management needs the kernel module";

pub const SRC_ACTIVITY: &str = "Activity";
pub const SRC_KERNEL: &str = "Kernel (dmesg)";
pub const FIELD_FILTER: &str = "Filter lines";
pub const FOLLOW: &str = "Follow";
pub const ONLY_GLASSBONE: &str = "glassbone only";
pub const COPY: &str = "Copy";
pub const CLEAR: &str = "Clear";
pub const READ_KERNEL: &str = "Read kernel log";
pub const KERNEL_NEEDS_ADMIN: &str = "The kernel log is restricted (kernel.dmesg_restrict = 1)";
pub const KERNEL_HINT: &str = "Reading it asks for administrator rights once per refresh";
pub const LOG_EMPTY: &str = "No lines yet";
pub const LOG_NO_MATCH: &str = "No lines match the filter";
pub const LINES_N: &str = "{} lines";
pub const COPIED_N: &str = "Copied {} lines";

pub const PICKER_TITLE_EXE: &str = "Choose a Windows program";
pub const PICKER_TITLE_SYS: &str = "Choose a .sys driver";
pub const PICKER_EMPTY: &str = "No matching files in this folder";
pub const PICKER_UP: &str = "Up";
pub const CANCEL: &str = "Cancel";

pub const TOAST_LAUNCHED: &str = "Started {} (PID {})";
pub const TOAST_SAVED: &str = "Added {} to the library";
pub const TOAST_NO_GBEXEC: &str = "gbexec was not found (set GLASSBONE_GBEXEC)";
pub const TOAST_NO_GBCTL: &str = "gbctl was not found (set GLASSBONE_GBCTL)";
pub const TOAST_NO_FILE: &str = "File not found: {}";
pub const TOAST_NO_KO: &str = "kernel/glassbone.ko was not found (set GLASSBONE_ROOT)";

/// Replace each `{}` in `tpl` with the next argument.
pub fn fill(tpl: &str, args: &[&str]) -> String {
    let mut out = String::with_capacity(tpl.len() + 16);
    let mut it = args.iter();
    let mut rest = tpl;
    while let Some(pos) = rest.find("{}") {
        out.push_str(&rest[..pos]);
        out.push_str(it.next().copied().unwrap_or(""));
        rest = &rest[pos + 2..];
    }
    out.push_str(rest);
    out
}
