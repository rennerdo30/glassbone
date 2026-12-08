//! Clean-room `ADVAPI32.dll` (in-memory Windows Registry + ETW/Security) and
//! `SHELL32.dll` (`CommandLineToArgvW`, `SHGetKnownFolderPath`) shims.

use crate::runtime::{SudGuard, heap_alloc, read_ansi_cstr, read_wide_cstr, write_wide_cstr};
use core::ffi::c_void;
use core::ptr;
use std::collections::HashMap;
use std::sync::Mutex;

const ERROR_SUCCESS: i32 = 0;
const ERROR_FILE_NOT_FOUND: i32 = 2;
const REG_SZ: u32 = 1;

struct RegKey {
    path: String,
    values: HashMap<String, (u32, Vec<u8>)>,
}

struct RegState {
    next_hkey: usize,
    keys: HashMap<usize, RegKey>,
}

static REG: Mutex<Option<RegState>> = Mutex::new(None);

fn with_reg<R, F: FnOnce(&mut RegState) -> R>(f: F) -> R {
    let mut guard = REG.lock().unwrap();
    let st = guard.get_or_insert_with(|| RegState {
        next_hkey: 0x20000,
        keys: HashMap::new(),
    });
    f(st)
}

fn root_name(hkey: usize) -> String {
    match hkey as u32 {
        0x8000_0000 => "HKCR".into(),
        0x8000_0001 => "HKCU".into(),
        0x8000_0002 => "HKLM".into(),
        0x8000_0003 => "HKU".into(),
        _ => with_reg(|st| {
            st.keys
                .get(&hkey)
                .map(|k| k.path.clone())
                .unwrap_or_else(|| "HKCU".into())
        }),
    }
}

unsafe extern "win64" fn reg_create_key_ex_a(
    hkey: *mut c_void,
    subkey: *const u8,
    _res: u32,
    _class: *const u8,
    _opts: u32,
    _sam: u32,
    _sec: *mut c_void,
    out_key: *mut *mut c_void,
    out_disp: *mut u32,
) -> i32 {
    let _g = SudGuard::enter();
    let root = root_name(hkey as usize);
    let sub = unsafe { read_ansi_cstr(subkey, 512) };
    let full = if sub.is_empty() {
        root
    } else {
        format!("{root}\\{sub}")
    };
    let handle = with_reg(|st| {
        let id = st.next_hkey;
        st.next_hkey += 1;
        st.keys.insert(
            id,
            RegKey {
                path: full,
                values: HashMap::new(),
            },
        );
        id
    });
    if !out_key.is_null() {
        unsafe { *out_key = handle as *mut c_void };
    }
    if !out_disp.is_null() {
        unsafe { *out_disp = 1 }; // REG_CREATED_NEW_KEY
    }
    ERROR_SUCCESS
}

unsafe extern "win64" fn reg_open_key_ex_a(
    hkey: *mut c_void,
    subkey: *const u8,
    _opts: u32,
    _sam: u32,
    out_key: *mut *mut c_void,
) -> i32 {
    unsafe {
        reg_create_key_ex_a(
            hkey,
            subkey,
            0,
            ptr::null(),
            0,
            0,
            ptr::null_mut(),
            out_key,
            ptr::null_mut(),
        )
    }
}

unsafe extern "win64" fn reg_open_key_a(
    hkey: *mut c_void,
    subkey: *const u8,
    out_key: *mut *mut c_void,
) -> i32 {
    unsafe { reg_open_key_ex_a(hkey, subkey, 0, 0, out_key) }
}

unsafe extern "win64" fn reg_set_value_ex_a(
    hkey: *mut c_void,
    val_name: *const u8,
    _res: u32,
    ty: u32,
    data: *const u8,
    cb_data: u32,
) -> i32 {
    let _g = SudGuard::enter();
    let name = unsafe { read_ansi_cstr(val_name, 256) }.to_ascii_lowercase();
    let bytes = if data.is_null() || cb_data == 0 {
        Vec::new()
    } else {
        unsafe { core::slice::from_raw_parts(data, (cb_data as usize).min(65536)) }.to_vec()
    };
    with_reg(|st| {
        if let Some(k) = st.keys.get_mut(&(hkey as usize)) {
            k.values.insert(name, (ty, bytes));
        }
    });
    ERROR_SUCCESS
}

unsafe extern "win64" fn reg_set_value_ex_w(
    hkey: *mut c_void,
    val_name: *const u16,
    _res: u32,
    ty: u32,
    data: *const u8,
    cb_data: u32,
) -> i32 {
    let _g = SudGuard::enter();
    let name = unsafe { read_wide_cstr(val_name, 256) }.to_ascii_lowercase();
    let bytes = if data.is_null() || cb_data == 0 {
        Vec::new()
    } else {
        unsafe { core::slice::from_raw_parts(data, (cb_data as usize).min(65536)) }.to_vec()
    };
    with_reg(|st| {
        if let Some(k) = st.keys.get_mut(&(hkey as usize)) {
            k.values.insert(name, (ty, bytes));
        }
    });
    ERROR_SUCCESS
}

unsafe extern "win64" fn reg_query_value_ex_a(
    hkey: *mut c_void,
    val_name: *const u8,
    _res: *mut u32,
    out_type: *mut u32,
    out_data: *mut u8,
    out_len: *mut u32,
) -> i32 {
    let _g = SudGuard::enter();
    let name = unsafe { read_ansi_cstr(val_name, 256) }.to_ascii_lowercase();
    let found = with_reg(|st| {
        st.keys
            .get(&(hkey as usize))
            .and_then(|k| k.values.get(&name).cloned())
    });
    let Some((ty, bytes)) = found else {
        return ERROR_FILE_NOT_FOUND;
    };
    if !out_type.is_null() {
        unsafe { *out_type = ty };
    }
    if !out_len.is_null() {
        let cap = unsafe { *out_len } as usize;
        unsafe { *out_len = bytes.len() as u32 };
        if !out_data.is_null() && cap >= bytes.len() {
            unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), out_data, bytes.len()) };
        }
    }
    let _ = REG_SZ;
    ERROR_SUCCESS
}

unsafe extern "win64" fn reg_query_value_ex_w(
    hkey: *mut c_void,
    val_name: *const u16,
    _res: *mut u32,
    out_type: *mut u32,
    out_data: *mut u8,
    out_len: *mut u32,
) -> i32 {
    let _g = SudGuard::enter();
    let name = unsafe { read_wide_cstr(val_name, 256) }.to_ascii_lowercase();
    let found = with_reg(|st| {
        st.keys
            .get(&(hkey as usize))
            .and_then(|k| k.values.get(&name).cloned())
    });
    let Some((ty, bytes)) = found else {
        return ERROR_FILE_NOT_FOUND;
    };
    if !out_type.is_null() {
        unsafe { *out_type = ty };
    }
    if !out_len.is_null() {
        let cap = unsafe { *out_len } as usize;
        unsafe { *out_len = bytes.len() as u32 };
        if !out_data.is_null() && cap >= bytes.len() {
            unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), out_data, bytes.len()) };
        }
    }
    ERROR_SUCCESS
}

extern "win64" fn reg_delete_value_a(_hkey: *mut c_void, _val_name: *const u8) -> i32 {
    ERROR_SUCCESS
}

extern "win64" fn reg_close_key(_hkey: *mut c_void) -> i32 {
    ERROR_SUCCESS
}

extern "win64" fn adv_init_sd(_sd: *mut c_void, _rev: u32) -> i32 {
    1
}
extern "win64" fn adv_set_sd_dacl(
    _sd: *mut c_void,
    _present: i32,
    _dacl: *mut c_void,
    _def: i32,
) -> i32 {
    1
}
extern "win64" fn adv_event_ok() -> u32 {
    0
}

extern "win64" fn adv_reg_event_source(_srv: *const u16, _src: *const u16) -> *mut c_void {
    0x20FF_0001usize as *mut c_void
}

extern "win64" fn adv_ret_one(_a: u64) -> i32 {
    1
}

extern "win64" fn shell_is_user_an_admin() -> i32 {
    0 // Standard non-elevated user
}

extern "win64" fn shcore_get_dpi_for_monitor(
    _hmon: *mut c_void,
    _ty: u32,
    dpi_x: *mut u32,
    dpi_y: *mut u32,
) -> i32 {
    if !dpi_x.is_null() {
        unsafe { *dpi_x = 96 };
    }
    if !dpi_y.is_null() {
        unsafe { *dpi_y = 96 };
    }
    0 // S_OK
}

unsafe extern "win64" fn psapi_get_module_info(
    _proc: *mut c_void,
    hmod: *mut c_void,
    out: *mut u8,
    cb: u32,
) -> i32 {
    if out.is_null() || cb < 24 {
        return 0;
    }
    unsafe {
        ptr::write_bytes(out, 0, cb as usize);
        ptr::copy_nonoverlapping((hmod as u64).to_le_bytes().as_ptr(), out, 8);
        ptr::copy_nonoverlapping(0x10_0000u32.to_le_bytes().as_ptr(), out.add(8), 4);
    }
    1
}

unsafe extern "win64" fn psapi_get_process_mem_info(
    _proc: *mut c_void,
    out: *mut u8,
    cb: u32,
) -> i32 {
    if out.is_null() || cb < 40 {
        return 0;
    }
    unsafe {
        ptr::write_bytes(out, 0, cb as usize);
        ptr::copy_nonoverlapping(cb.to_le_bytes().as_ptr(), out, 4);
    }
    1
}

unsafe extern "win64" fn psapi_get_module_filename_ex_w(
    _proc: *mut c_void,
    _hmod: *mut c_void,
    buf: *mut u16,
    len: u32,
) -> u32 {
    let _g = SudGuard::enter();
    let p = crate::runtime::MAIN_EXE_PATH
        .lock()
        .map(|s| format!("Z:{}", s.replace('/', "\\")))
        .unwrap_or_else(|_| "Z:\\app.exe".into());
    unsafe { write_wide_cstr(buf, len as usize, &p) as u32 }
}

extern "win64" fn cert_open_store() -> *mut c_void {
    0x20FE_0001usize as *mut c_void
}

extern "win64" fn cert_ret_zero() -> i32 {
    0
}

extern "win64" fn cert_nop(_p: *mut c_void) {}

pub fn resolve_ordinal_shim(dll: &str, ord: u16) -> Option<u64> {
    if dll.eq_ignore_ascii_case("SHELL32.dll") && ord == 680 {
        return Some(shell_is_user_an_admin as *const () as usize as u64);
    }
    None
}

/* ---------------- SHELL32.dll ---------------- */

unsafe extern "win64" fn sh_command_line_to_argv_w(
    cmd_line: *const u16,
    out_argc: *mut i32,
) -> *mut *mut u16 {
    let _g = SudGuard::enter();
    let line = unsafe { read_wide_cstr(cmd_line, 4096) };
    let parts: Vec<&str> = line.split_whitespace().collect();
    let parts = if parts.is_empty() {
        vec!["app.exe"]
    } else {
        parts
    };
    let argc = parts.len();
    let ptr_table_bytes = (argc + 1) * core::mem::size_of::<*mut u16>();
    let str_units: usize = parts.iter().map(|s| s.encode_utf16().count() + 1).sum();
    let total = ptr_table_bytes + str_units * 2;
    let mem = heap_alloc(total, true) as *mut u8;
    if mem.is_null() {
        return ptr::null_mut();
    }

    let ptrs = mem as *mut *mut u16;
    let mut cur = unsafe { mem.add(ptr_table_bytes) } as *mut u16;
    for (i, part) in parts.iter().enumerate() {
        unsafe { *ptrs.add(i) = cur };
        let written = unsafe { write_wide_cstr(cur, part.encode_utf16().count() + 1, part) };
        cur = unsafe { cur.add(written + 1) };
    }
    if !out_argc.is_null() {
        unsafe { *out_argc = argc as i32 };
    }
    ptrs
}

unsafe extern "win64" fn sh_get_known_folder_path(
    _rfid: *const c_void,
    _flags: u32,
    _token: *mut c_void,
    out_path: *mut *mut u16,
) -> i32 {
    let _g = SudGuard::enter();
    let dir = "/tmp/glassbone-appdata";
    let _ = std::fs::create_dir_all(dir);
    let need = dir.encode_utf16().count() + 1;
    let mem = heap_alloc(need * 2, true) as *mut u16;
    if mem.is_null() {
        return -2147024882i32; // E_OUTOFMEMORY
    }
    unsafe { write_wide_cstr(mem, need, dir) };
    if !out_path.is_null() {
        unsafe { *out_path = mem };
    }
    0 // S_OK
}

extern "win64" fn sh_set_app_user_model_id(_id: *const u16) -> i32 {
    0
}

/* ---------------- COMCTL32 / OLE32 / WINMM ---------------- */

extern "win64" fn comctl_init_ex(_icc: *const c_void) -> i32 {
    1
}

extern "win64" fn comctl_init() {}

extern "win64" fn ole_co_init_ex(_res: *mut c_void, _coinit: u32) -> i32 {
    0 // S_OK
}

extern "win64" fn ole_co_uninit() {}

extern "win64" fn ole_co_task_mem_free(p: *mut c_void) {
    let _g = SudGuard::enter();
    let _ = crate::runtime::heap_free(p);
}

extern "win64" fn winmm_time_ok(_u: u32) -> u32 {
    0
}

unsafe extern "win64" fn bcrypt_gen_random(
    _alg: *mut c_void,
    buf: *mut u8,
    len: u32,
    _flags: u32,
) -> i32 {
    use std::io::Read;
    let _g = SudGuard::enter();
    if buf.is_null() || len == 0 {
        return 0;
    }
    let slice = unsafe { core::slice::from_raw_parts_mut(buf, len as usize) };
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        let _ = f.read_exact(slice);
    }
    0 // STATUS_SUCCESS
}

pub fn resolve_advapi_shell_shim(dll: &str, sym: &str) -> Option<u64> {
    if dll.eq_ignore_ascii_case("ADVAPI32.dll") {
        let addr: usize = match sym {
            "RegCreateKeyExA" => reg_create_key_ex_a as *const () as usize,
            "RegOpenKeyExA" => reg_open_key_ex_a as *const () as usize,
            "RegOpenKeyA" => reg_open_key_a as *const () as usize,
            "RegSetValueExA" => reg_set_value_ex_a as *const () as usize,
            "RegSetValueExW" => reg_set_value_ex_w as *const () as usize,
            "RegQueryValueExA" => reg_query_value_ex_a as *const () as usize,
            "RegQueryValueExW" => reg_query_value_ex_w as *const () as usize,
            "RegDeleteValueA" => reg_delete_value_a as *const () as usize,
            "RegCloseKey" => reg_close_key as *const () as usize,
            "InitializeSecurityDescriptor" => adv_init_sd as *const () as usize,
            "SetSecurityDescriptorDacl" => adv_set_sd_dacl as *const () as usize,
            "EventRegister" | "EventUnregister" | "EventWriteTransfer" | "EventSetInformation" => {
                adv_event_ok as *const () as usize
            }
            "RegisterEventSourceW" => adv_reg_event_source as *const () as usize,
            "DeregisterEventSource" | "ReportEventW" => adv_ret_one as *const () as usize,
            _ => return None,
        };
        return Some(addr as u64);
    }

    if dll.eq_ignore_ascii_case("SHELL32.dll") {
        let addr: usize = match sym {
            "CommandLineToArgvW" => sh_command_line_to_argv_w as *const () as usize,
            "SHGetKnownFolderPath" => sh_get_known_folder_path as *const () as usize,
            "SetCurrentProcessExplicitAppUserModelID" => {
                sh_set_app_user_model_id as *const () as usize
            }
            "SHGetFileInfoW" => cert_ret_zero as *const () as usize,
            "IsUserAnAdmin" => shell_is_user_an_admin as *const () as usize,
            _ => return None,
        };
        return Some(addr as u64);
    }

    if dll.eq_ignore_ascii_case("PSAPI.DLL") {
        let addr: usize = match sym {
            "GetModuleInformation" => psapi_get_module_info as *const () as usize,
            "GetProcessMemoryInfo" => psapi_get_process_mem_info as *const () as usize,
            "GetModuleFileNameExW" => psapi_get_module_filename_ex_w as *const () as usize,
            _ => return None,
        };
        return Some(addr as u64);
    }

    if dll.eq_ignore_ascii_case("api-ms-win-shcore-scaling-l1-1-1.dll")
        || dll.eq_ignore_ascii_case("shcore.dll")
    {
        if sym == "GetDpiForMonitor" {
            return Some(shcore_get_dpi_for_monitor as *const () as usize as u64);
        }
        return None;
    }

    if dll.eq_ignore_ascii_case("VERSION.dll") && sym == "VerQueryValueW" {
        return Some(cert_ret_zero as *const () as usize as u64);
    }

    if dll.eq_ignore_ascii_case("CRYPT32.dll") {
        let addr: usize = match sym {
            "CertOpenStore" => cert_open_store as *const () as usize,
            "CertCloseStore"
            | "CertFreeCertificateContext"
            | "CertAddCertificateContextToStore" => adv_ret_one as *const () as usize,
            "CertCreateCertificateContext" | "CertGetCertificateChain" => {
                cert_ret_zero as *const () as usize
            }
            "CertFreeCertificateChain" => cert_nop as *const () as usize,
            _ => return None,
        };
        return Some(addr as u64);
    }

    if dll.eq_ignore_ascii_case("COMCTL32.dll") {
        let addr: usize = match sym {
            "InitCommonControlsEx" => comctl_init_ex as *const () as usize,
            "InitCommonControls" => comctl_init as *const () as usize,
            _ => return None,
        };
        return Some(addr as u64);
    }

    if dll.eq_ignore_ascii_case("OLE32.dll") {
        let addr: usize = match sym {
            "CoInitializeEx" | "CoInitialize" => ole_co_init_ex as *const () as usize,
            "CoUninitialize" => ole_co_uninit as *const () as usize,
            "CoTaskMemFree" => ole_co_task_mem_free as *const () as usize,
            _ => return None,
        };
        return Some(addr as u64);
    }

    if dll.eq_ignore_ascii_case("WINMM.dll") {
        let addr: usize = match sym {
            "timeBeginPeriod" | "timeEndPeriod" => winmm_time_ok as *const () as usize,
            _ => return None,
        };
        return Some(addr as u64);
    }

    if dll.eq_ignore_ascii_case("bcrypt.dll") && sym == "BCryptGenRandom" {
        return Some(bcrypt_gen_random as *const () as usize as u64);
    }

    None
}
