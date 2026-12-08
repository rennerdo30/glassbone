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

unsafe extern "win64" fn reg_open_key_ex_w(
    hkey: *mut c_void,
    subkey: *const u16,
    _opts: u32,
    _sam: u32,
    out_key: *mut *mut c_void,
) -> i32 {
    let _g = SudGuard::enter();
    let root = root_name(hkey as usize);
    let sub = unsafe { read_wide_cstr(subkey, 512) };
    let full = if sub.is_empty() {
        root
    } else {
        format!("{root}\\{sub}")
    };
    let handle = with_reg(|st| {
        if let Some((&existing_id, _)) = st
            .keys
            .iter()
            .find(|(_, k)| k.path.eq_ignore_ascii_case(&full))
        {
            return existing_id;
        }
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
    ERROR_SUCCESS
}

unsafe extern "win64" fn reg_create_key_ex_w(
    hkey: *mut c_void,
    subkey: *const u16,
    _res: u32,
    _class: *const u16,
    _opts: u32,
    _sam: u32,
    _sec: *mut c_void,
    out_key: *mut *mut c_void,
    out_disp: *mut u32,
) -> i32 {
    let rc = unsafe { reg_open_key_ex_w(hkey, subkey, 0, 0, out_key) };
    if !out_disp.is_null() {
        unsafe { *out_disp = 1 };
    }
    rc
}

extern "win64" fn reg_no_more_items() -> i32 {
    259 // ERROR_NO_MORE_ITEMS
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

unsafe extern "win64" fn psapi_enum_process_modules(
    _proc: *mut c_void,
    out_mods: *mut u64,
    cb: u32,
    needed: *mut u32,
) -> i32 {
    if !needed.is_null() {
        unsafe { *needed = 8 };
    }
    if !out_mods.is_null() && cb >= 8 {
        let base = crate::runtime::MAIN_IMAGE_BASE.load(core::sync::atomic::Ordering::Relaxed);
        unsafe { *out_mods = base };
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

#[repr(C)]
struct WinCertContext {
    encoding_type: u32,
    _pad0: u32,
    encoded_ptr: *mut u8,
    encoded_len: u32,
    _pad1: u32,
    cert_info: *mut c_void,
    cert_store: *mut c_void,
}

#[repr(C)]
struct WinCertChainElement {
    cb_size: u32,
    _pad0: u32,
    cert_context: *mut c_void,
    err_status: u32,
    info_status: u32,
    revocation_info: *mut c_void,
    issuance_usage: *mut c_void,
    app_usage: *mut c_void,
    ext_err_info: *mut c_void,
}

#[repr(C)]
struct WinCertSimpleChain {
    cb_size: u32,
    err_status: u32,
    info_status: u32,
    c_element: u32,
    rgp_element: *mut *mut WinCertChainElement,
    trust_list_info: *mut c_void,
    has_revocation_freshness: i32,
    revocation_freshness: u32,
}

#[repr(C)]
struct WinCertChainContext {
    cb_size: u32,
    err_status: u32,
    info_status: u32,
    c_chain: u32,
    rgp_chain: *mut *mut WinCertSimpleChain,
    c_lower_quality: u32,
    _pad0: u32,
    rgp_lower_quality: *mut c_void,
    has_revocation_freshness: i32,
    revocation_freshness: u32,
    create_flags: u32,
    chain_id: [u8; 16],
}

extern "win64" fn cert_open_store(
    _provider: *const c_void,
    _enc: u32,
    _crypt_prov: usize,
    _flags: u32,
    _para: *const c_void,
) -> *mut c_void {
    0x20FE_0001usize as *mut c_void
}

unsafe extern "win64" fn cert_create_certificate_context(
    encoding_type: u32,
    encoded: *const u8,
    encoded_len: u32,
) -> *mut c_void {
    let _g = SudGuard::enter();
    let ctx = heap_alloc(core::mem::size_of::<WinCertContext>(), true) as *mut WinCertContext;
    if ctx.is_null() {
        return ptr::null_mut();
    }
    let copy = if !encoded.is_null() && encoded_len > 0 {
        let buf = heap_alloc(encoded_len as usize, false) as *mut u8;
        if !buf.is_null() {
            unsafe { ptr::copy_nonoverlapping(encoded, buf, encoded_len as usize) };
        }
        buf
    } else {
        ptr::null_mut()
    };
    let info = heap_alloc(128, true);
    unsafe {
        (*ctx).encoding_type = encoding_type;
        (*ctx).encoded_ptr = copy;
        (*ctx).encoded_len = encoded_len;
        (*ctx).cert_info = info;
        (*ctx).cert_store = 0x20FE_0001usize as *mut c_void;
    }
    ctx as *mut c_void
}

unsafe extern "win64" fn cert_add_context_to_store(
    _store: *mut c_void,
    cert_ctx: *mut c_void,
    _disp: u32,
    out_store_ctx: *mut *mut c_void,
) -> i32 {
    if !out_store_ctx.is_null() {
        unsafe { *out_store_ctx = cert_ctx };
    }
    1
}

#[allow(clippy::too_many_arguments)]
unsafe extern "win64" fn cert_get_certificate_chain(
    _engine: *mut c_void,
    cert_ctx: *mut c_void,
    _time: *mut c_void,
    _add_store: *mut c_void,
    _para: *mut c_void,
    _flags: u32,
    _reserved: *mut c_void,
    out_chain: *mut *mut c_void,
) -> i32 {
    let _g = SudGuard::enter();
    if out_chain.is_null() {
        return 0;
    }
    let elem =
        heap_alloc(core::mem::size_of::<WinCertChainElement>(), true) as *mut WinCertChainElement;
    let elem_arr = heap_alloc(8, true) as *mut *mut WinCertChainElement;
    let simple =
        heap_alloc(core::mem::size_of::<WinCertSimpleChain>(), true) as *mut WinCertSimpleChain;
    let simple_arr = heap_alloc(8, true) as *mut *mut WinCertSimpleChain;
    let chain =
        heap_alloc(core::mem::size_of::<WinCertChainContext>(), true) as *mut WinCertChainContext;
    if elem.is_null()
        || elem_arr.is_null()
        || simple.is_null()
        || simple_arr.is_null()
        || chain.is_null()
    {
        return 0;
    }
    unsafe {
        (*elem).cb_size = core::mem::size_of::<WinCertChainElement>() as u32;
        (*elem).cert_context = cert_ctx;
        *elem_arr = elem;

        (*simple).cb_size = core::mem::size_of::<WinCertSimpleChain>() as u32;
        (*simple).c_element = 1;
        (*simple).rgp_element = elem_arr;
        *simple_arr = simple;

        (*chain).cb_size = core::mem::size_of::<WinCertChainContext>() as u32;
        (*chain).c_chain = 1;
        (*chain).rgp_chain = simple_arr;
        *out_chain = chain as *mut c_void;
    }
    1
}

unsafe extern "win64" fn cert_verify_chain_policy(
    _policy_oid: *const c_void,
    _chain: *const c_void,
    _para: *const c_void,
    status: *mut u32,
) -> i32 {
    if !status.is_null() {
        unsafe { *status.add(1) = 0 }; // dwError = ERROR_SUCCESS
    }
    1
}

extern "win64" fn cert_ret_zero() -> i32 {
    0
}

extern "win64" fn cert_nop(_p: *mut c_void) {}

unsafe extern "win64" fn oleaut_sys_alloc_string_len(src: *const u16, len: u32) -> *mut u16 {
    let _g = SudGuard::enter();
    let n = (len as usize).min(1 << 20);
    let mem = heap_alloc(4 + (n + 1) * 2, true) as *mut u8;
    if mem.is_null() {
        return ptr::null_mut();
    }
    let byte_len = (n * 2) as u32;
    unsafe {
        ptr::copy_nonoverlapping(byte_len.to_le_bytes().as_ptr(), mem, 4);
        let dst = mem.add(4) as *mut u16;
        if !src.is_null() && n > 0 {
            ptr::copy_nonoverlapping(src, dst, n);
        }
        *dst.add(n) = 0;
        dst
    }
}

unsafe extern "win64" fn oleaut_sys_alloc_string(src: *const u16) -> *mut u16 {
    if src.is_null() {
        return ptr::null_mut();
    }
    let mut n = 0u32;
    while (n as usize) < (1 << 20) && unsafe { *src.add(n as usize) } != 0 {
        n += 1;
    }
    unsafe { oleaut_sys_alloc_string_len(src, n) }
}

unsafe extern "win64" fn oleaut_sys_alloc_string_byte_len(src: *const u8, len: u32) -> *mut u16 {
    let _g = SudGuard::enter();
    let n = (len as usize).min(1 << 20);
    let mem = heap_alloc(4 + n + 2, true) as *mut u8;
    if mem.is_null() {
        return ptr::null_mut();
    }
    unsafe {
        ptr::copy_nonoverlapping((n as u32).to_le_bytes().as_ptr(), mem, 4);
        let dst = mem.add(4);
        if !src.is_null() && n > 0 {
            ptr::copy_nonoverlapping(src, dst, n);
        }
        dst as *mut u16
    }
}

unsafe extern "win64" fn oleaut_sys_free_string(bstr: *mut u16) {
    let _g = SudGuard::enter();
    if !bstr.is_null() {
        let base = unsafe { (bstr as *mut u8).sub(4) };
        let _ = crate::runtime::heap_free(base as *mut c_void);
    }
}

unsafe extern "win64" fn oleaut_sys_string_len(bstr: *const u16) -> u32 {
    if bstr.is_null() {
        return 0;
    }
    let mut bytes = [0u8; 4];
    unsafe {
        ptr::copy_nonoverlapping((bstr as *const u8).sub(4), bytes.as_mut_ptr(), 4);
    }
    u32::from_le_bytes(bytes) / 2
}

unsafe extern "win64" fn oleaut_variant_init(v: *mut u8) {
    if !v.is_null() {
        unsafe { ptr::write_bytes(v, 0, 24) };
    }
}

unsafe extern "win64" fn oleaut_variant_clear(v: *mut u8) -> i32 {
    if !v.is_null() {
        unsafe { ptr::write_bytes(v, 0, 24) };
    }
    0 // S_OK
}

#[repr(C)]
struct UrlComponentsW {
    struct_size: u32,
    _pad0: u32,
    scheme: *mut u16,
    scheme_len: u32,
    n_scheme: i32,
    host: *mut u16,
    host_len: u32,
    port: u16,
    _pad1: u16,
    user: *mut u16,
    user_len: u32,
    _pad2: u32,
    pass: *mut u16,
    pass_len: u32,
    _pad3: u32,
    path: *mut u16,
    path_len: u32,
    _pad4: u32,
    extra: *mut u16,
    extra_len: u32,
}

unsafe extern "win64" fn wininet_crack_url_w(
    url_ptr: *const u16,
    url_len: u32,
    _flags: u32,
    comp: *mut UrlComponentsW,
) -> i32 {
    let _g = SudGuard::enter();
    if url_ptr.is_null() || comp.is_null() {
        return 0;
    }
    let units: Vec<u16> = if url_len > 0 {
        unsafe { core::slice::from_raw_parts(url_ptr, (url_len as usize).min(8192)) }.to_vec()
    } else {
        let mut n = 0usize;
        while n < 8192 && unsafe { *url_ptr.add(n) } != 0 {
            n += 1;
        }
        unsafe { core::slice::from_raw_parts(url_ptr, n) }.to_vec()
    };
    let s = String::from_utf16_lossy(&units);
    let Some(sep) = s.find("://") else {
        return 0;
    };
    let scheme_str = &s[..sep];
    let after_scheme_idx = sep + 3;
    let rest = &s[after_scheme_idx..];
    let path_rel = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..path_rel];
    let (host_str, port_val) = if let Some(colon) = authority.rfind(':') {
        if let Ok(p) = authority[colon + 1..].parse::<u16>() {
            (&authority[..colon], p)
        } else {
            (authority, 0)
        }
    } else {
        (authority, 0)
    };
    let (n_scheme, default_port) = if scheme_str.eq_ignore_ascii_case("https") {
        (4, 443)
    } else if scheme_str.eq_ignore_ascii_case("http") {
        (3, 80)
    } else if scheme_str.eq_ignore_ascii_case("ftp") {
        (1, 21)
    } else {
        (0, 0)
    };
    let final_port = if port_val != 0 {
        port_val
    } else {
        default_port
    };
    let path_full = &rest[path_rel..];
    let extra_rel = path_full.find(['?', '#']).unwrap_or(path_full.len());
    let path_str = &path_full[..extra_rel];
    let extra_str = &path_full[extra_rel..];

    let c = unsafe { &mut *comp };
    c.n_scheme = n_scheme;
    c.port = final_port;

    let fill = |dst: &mut *mut u16, dlen: &mut u32, start_u16: usize, txt: &str| {
        let t_len = txt.encode_utf16().count();
        if !dst.is_null() && *dlen > 0 {
            let written = unsafe { write_wide_cstr(*dst, *dlen as usize, txt) };
            *dlen = written as u32;
        } else if dst.is_null() && *dlen != 0 {
            *dst = unsafe { url_ptr.add(start_u16) as *mut u16 };
            *dlen = t_len as u32;
        }
    };
    fill(&mut c.scheme, &mut c.scheme_len, 0, scheme_str);
    fill(&mut c.host, &mut c.host_len, after_scheme_idx, host_str);
    fill(&mut c.user, &mut c.user_len, after_scheme_idx, "");
    fill(&mut c.pass, &mut c.pass_len, after_scheme_idx, "");
    fill(
        &mut c.path,
        &mut c.path_len,
        after_scheme_idx + path_rel,
        path_str,
    );
    fill(
        &mut c.extra,
        &mut c.extra_len,
        after_scheme_idx + path_rel + extra_rel,
        extra_str,
    );
    1
}

unsafe extern "win64" fn adv_open_token(
    _h: *mut c_void,
    _acc: u32,
    out_tok: *mut *mut c_void,
) -> i32 {
    if !out_tok.is_null() {
        unsafe { *out_tok = 0x7001usize as *mut c_void };
    }
    1
}

unsafe extern "win64" fn adv_dup_token_ex(
    _h: *mut c_void,
    _acc: u32,
    _attr: *mut c_void,
    _imp: u32,
    _ty: u32,
    out_tok: *mut *mut c_void,
) -> i32 {
    if !out_tok.is_null() {
        unsafe { *out_tok = 0x7002usize as *mut c_void };
    }
    1
}

#[repr(C)]
struct CryptDataBlob {
    cb_data: u32,
    _pad: u32,
    pb_data: *mut u8,
}

unsafe extern "win64" fn crypt_protect_unprotect_data(
    in_blob: *const CryptDataBlob,
    _a: *mut c_void,
    _b: *mut c_void,
    _c: *mut c_void,
    _d: *mut c_void,
    _flags: u32,
    out_blob: *mut CryptDataBlob,
) -> i32 {
    let _g = SudGuard::enter();
    if in_blob.is_null() || out_blob.is_null() {
        return 0;
    }
    let sz = unsafe { (*in_blob).cb_data } as usize;
    let src = unsafe { (*in_blob).pb_data };
    let mem = heap_alloc(sz.max(1), true) as *mut u8;
    if mem.is_null() {
        return 0;
    }
    if sz > 0 && !src.is_null() {
        unsafe { ptr::copy_nonoverlapping(src, mem, sz) };
    }
    unsafe {
        (*out_blob).cb_data = sz as u32;
        (*out_blob).pb_data = mem;
    }
    1
}

extern "win64" fn winmm_time_get_time() -> u32 {
    let _g = SudGuard::enter();
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    let t0 = START.get_or_init(std::time::Instant::now);
    t0.elapsed().as_millis() as u32
}

pub fn resolve_ordinal_shim(dll: &str, ord: u16) -> Option<u64> {
    if dll.eq_ignore_ascii_case("SHELL32.dll") {
        if ord == 680 {
            return Some(shell_is_user_an_admin as *const () as usize as u64);
        }
        return Some(cert_ret_zero as *const () as usize as u64);
    }
    if dll.eq_ignore_ascii_case("OLEAUT32.dll") {
        let addr: usize = match ord {
            2 => oleaut_sys_alloc_string as *const () as usize,
            4 => oleaut_sys_alloc_string_len as *const () as usize,
            6 => oleaut_sys_free_string as *const () as usize,
            7 => oleaut_sys_string_len as *const () as usize,
            8 => oleaut_variant_init as *const () as usize,
            9 => oleaut_variant_clear as *const () as usize,
            150 => oleaut_sys_alloc_string_byte_len as *const () as usize,
            _ => cert_ret_zero as *const () as usize,
        };
        return Some(addr as u64);
    }
    if dll.eq_ignore_ascii_case("WINSPOOL.DRV") {
        return Some(cert_ret_zero as *const () as usize as u64);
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

extern "win64" fn ole_co_task_mem_alloc(cb: usize) -> *mut c_void {
    let _g = SudGuard::enter();
    heap_alloc(cb, true)
}

extern "win64" fn ole_co_task_mem_free(p: *mut c_void) {
    let _g = SudGuard::enter();
    let _ = crate::runtime::heap_free(p);
}

extern "win64" fn ole_e_nointerface() -> i32 {
    -2_147_467_262 // E_NOINTERFACE
}

unsafe extern "win64" fn sh_get_special_folder_path_w(
    _hwnd: *mut c_void,
    out_path: *mut u16,
    _csidl: i32,
    _create: i32,
) -> i32 {
    let _g = SudGuard::enter();
    let dir = "/tmp/glassbone-appdata";
    let _ = std::fs::create_dir_all(dir);
    unsafe { write_wide_cstr(out_path, 260, "Z:\\tmp\\glassbone-appdata") };
    1
}

unsafe extern "win64" fn sh_get_folder_path_w(
    _hwnd: *mut c_void,
    _csidl: i32,
    _token: *mut c_void,
    _flags: u32,
    out_path: *mut u16,
) -> i32 {
    let _g = SudGuard::enter();
    let dir = "/tmp/glassbone-appdata";
    let _ = std::fs::create_dir_all(dir);
    unsafe { write_wide_cstr(out_path, 260, "Z:\\tmp\\glassbone-appdata") };
    0
}

unsafe extern "win64" fn shlwapi_path_file_exists_w(path: *const u16) -> i32 {
    let _g = SudGuard::enter();
    let s = unsafe { read_wide_cstr(path, 512) };
    let mut t = s.trim();
    if let Some(r) = t.strip_prefix("\\\\?\\") {
        t = r;
    }
    if t.len() >= 2 && t.as_bytes()[1] == b':' {
        t = &t[2..];
    }
    i32::from(std::path::Path::new(&t.replace('\\', "/")).exists())
}

extern "win64" fn winmm_time_ok(_u: u32) -> u32 {
    0
}

unsafe extern "win64" fn rpc_uuid_create(out: *mut u8) -> i32 {
    use std::io::Read;
    let _g = SudGuard::enter();
    if !out.is_null() {
        let slice = unsafe { core::slice::from_raw_parts_mut(out, 16) };
        if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
            let _ = f.read_exact(slice);
        }
        slice[6] = (slice[6] & 0x0F) | 0x40;
        slice[8] = (slice[8] & 0x3F) | 0x80;
    }
    0 // RPC_S_OK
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
            "RegCreateKeyExW" => reg_create_key_ex_w as *const () as usize,
            "RegCreateKeyA" => reg_open_key_a as *const () as usize,
            "RegOpenKeyExA" => reg_open_key_ex_a as *const () as usize,
            "RegOpenKeyExW" => reg_open_key_ex_w as *const () as usize,
            "RegOpenKeyA" => reg_open_key_a as *const () as usize,
            "RegSetValueExA" => reg_set_value_ex_a as *const () as usize,
            "RegSetValueExW" | "RegSetKeyValueW" => reg_set_value_ex_w as *const () as usize,
            "RegQueryValueExA" => reg_query_value_ex_a as *const () as usize,
            "RegQueryValueExW" => reg_query_value_ex_w as *const () as usize,
            "RegDeleteValueA" | "RegDeleteValueW" | "RegDeleteKeyValueW" => {
                reg_delete_value_a as *const () as usize
            }
            "RegEnumKeyExA" | "RegEnumKeyExW" | "RegEnumValueA" => {
                reg_no_more_items as *const () as usize
            }
            "RegCloseKey" => reg_close_key as *const () as usize,
            "InitializeSecurityDescriptor" => adv_init_sd as *const () as usize,
            "SetSecurityDescriptorDacl" => adv_set_sd_dacl as *const () as usize,
            "EventRegister" | "EventUnregister" | "EventWriteTransfer" | "EventSetInformation" => {
                adv_event_ok as *const () as usize
            }
            "RegisterEventSourceW" => adv_reg_event_source as *const () as usize,
            "OpenProcessToken" | "OpenThreadToken" => adv_open_token as *const () as usize,
            "DuplicateTokenEx" => adv_dup_token_ex as *const () as usize,
            "DeregisterEventSource"
            | "ReportEventW"
            | "CloseEventLog"
            | "CloseServiceHandle"
            | "InitializeAcl"
            | "AddAccessAllowedAce"
            | "AdjustTokenPrivileges"
            | "LookupPrivilegeValueA"
            | "LookupPrivilegeValueW"
            | "RevertToSelf"
            | "CryptAcquireContextW"
            | "CryptReleaseContext" => adv_ret_one as *const () as usize,
            _ => cert_ret_zero as *const () as usize,
        };
        return Some(addr as u64);
    }

    if dll.eq_ignore_ascii_case("SHELL32.dll") {
        let addr: usize = match sym {
            "CommandLineToArgvW" => sh_command_line_to_argv_w as *const () as usize,
            "SHGetKnownFolderPath" => sh_get_known_folder_path as *const () as usize,
            "SHGetFolderPathW" => sh_get_folder_path_w as *const () as usize,
            "SHGetSpecialFolderPathW" => sh_get_special_folder_path_w as *const () as usize,
            "SetCurrentProcessExplicitAppUserModelID" => {
                sh_set_app_user_model_id as *const () as usize
            }
            "IsUserAnAdmin" => shell_is_user_an_admin as *const () as usize,
            _ => cert_ret_zero as *const () as usize,
        };
        return Some(addr as u64);
    }

    if dll.eq_ignore_ascii_case("PSAPI.DLL") {
        let addr: usize = match sym {
            "EnumProcessModules" => psapi_enum_process_modules as *const () as usize,
            "GetModuleInformation" => psapi_get_module_info as *const () as usize,
            "GetProcessMemoryInfo" => psapi_get_process_mem_info as *const () as usize,
            "GetModuleFileNameExW" => psapi_get_module_filename_ex_w as *const () as usize,
            _ => cert_ret_zero as *const () as usize,
        };
        return Some(addr as u64);
    }

    if dll.eq_ignore_ascii_case("api-ms-win-shcore-scaling-l1-1-1.dll")
        || dll.eq_ignore_ascii_case("shcore.dll")
    {
        if sym == "GetDpiForMonitor" {
            return Some(shcore_get_dpi_for_monitor as *const () as usize as u64);
        }
        if sym == "SetProcessDpiAwareness" {
            return Some(ole_co_init_ex as *const () as usize as u64);
        }
        return None;
    }

    if dll.eq_ignore_ascii_case("DWrite.dll") {
        return Some(ole_e_nointerface as *const () as usize as u64);
    }

    if dll.eq_ignore_ascii_case("WTSAPI32.dll") {
        return Some(adv_ret_one as *const () as usize as u64);
    }

    if dll.eq_ignore_ascii_case("VERSION.dll") {
        return Some(cert_ret_zero as *const () as usize as u64);
    }

    if dll.eq_ignore_ascii_case("IMM32.dll")
        || dll.eq_ignore_ascii_case("HID.dll")
        || dll.eq_ignore_ascii_case("SETUPAPI.dll")
        || dll.eq_ignore_ascii_case("IPHLPAPI.dll")
        || dll.eq_ignore_ascii_case("SECUR32.dll")
        || dll.eq_ignore_ascii_case("DBGHELP.dll")
        || dll.eq_ignore_ascii_case("DHCPCSVC.dll")
        || dll.eq_ignore_ascii_case("USERENV.dll")
        || dll.eq_ignore_ascii_case("WINTRUST.dll")
        || dll.eq_ignore_ascii_case("WINSPOOL.DRV")
    {
        return Some(cert_ret_zero as *const () as usize as u64);
    }

    if dll.eq_ignore_ascii_case("OLEAUT32.dll") {
        let addr: usize = match sym {
            "SysAllocString" => oleaut_sys_alloc_string as *const () as usize,
            "SysAllocStringLen" => oleaut_sys_alloc_string_len as *const () as usize,
            "SysAllocStringByteLen" => oleaut_sys_alloc_string_byte_len as *const () as usize,
            "SysFreeString" => oleaut_sys_free_string as *const () as usize,
            "SysStringLen" => oleaut_sys_string_len as *const () as usize,
            "VariantInit" => oleaut_variant_init as *const () as usize,
            "VariantClear" => oleaut_variant_clear as *const () as usize,
            _ => cert_ret_zero as *const () as usize,
        };
        return Some(addr as u64);
    }

    if dll.eq_ignore_ascii_case("WININET.dll") || dll.eq_ignore_ascii_case("WINHTTP.dll") {
        let addr: usize = match sym {
            "InternetCrackUrlW" | "WinHttpCrackUrl" => wininet_crack_url_w as *const () as usize,
            "WinHttpCloseHandle" | "InternetCloseHandle" => adv_ret_one as *const () as usize,
            _ => cert_ret_zero as *const () as usize,
        };
        return Some(addr as u64);
    }

    if dll.eq_ignore_ascii_case("CRYPT32.dll") {
        let addr: usize = match sym {
            "CertOpenStore" => cert_open_store as *const () as usize,
            "CertCloseStore" | "CertFreeCertificateContext" => adv_ret_one as *const () as usize,
            "CertAddCertificateContextToStore" => cert_add_context_to_store as *const () as usize,
            "CertCreateCertificateContext" => cert_create_certificate_context as *const () as usize,
            "CertGetCertificateChain" => cert_get_certificate_chain as *const () as usize,
            "CertVerifyCertificateChainPolicy" => cert_verify_chain_policy as *const () as usize,
            "CertFreeCertificateChain" => cert_nop as *const () as usize,
            "CryptProtectData" | "CryptUnprotectData" => {
                crypt_protect_unprotect_data as *const () as usize
            }
            _ => cert_ret_zero as *const () as usize,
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
            "CoInitializeEx" | "CoInitialize" | "OleInitialize" | "PropVariantClear"
            | "CoSetProxyBlanket" | "ReleaseStgMedium" => ole_co_init_ex as *const () as usize,
            "CoUninitialize" | "OleUninitialize" => ole_co_uninit as *const () as usize,
            "CoTaskMemAlloc" => ole_co_task_mem_alloc as *const () as usize,
            "CoTaskMemFree" => ole_co_task_mem_free as *const () as usize,
            "CoCreateInstance" | "RegisterDragDrop" | "RevokeDragDrop" | "CLSIDFromString"
            | "StringFromGUID2" => ole_e_nointerface as *const () as usize,
            _ => return None,
        };
        return Some(addr as u64);
    }

    if dll.eq_ignore_ascii_case("DWMAPI.dll") {
        return Some(ole_co_init_ex as *const () as usize as u64);
    }

    if dll.eq_ignore_ascii_case("SHLWAPI.dll") {
        if sym == "SHDeleteKeyA" {
            return Some(reg_close_key as *const () as usize as u64);
        }
        if sym == "PathFileExistsW" {
            return Some(shlwapi_path_file_exists_w as *const () as usize as u64);
        }
    }

    if dll.eq_ignore_ascii_case("WINMM.dll") {
        let addr: usize = match sym {
            "timeBeginPeriod" | "timeEndPeriod" => winmm_time_ok as *const () as usize,
            "timeGetTime" => winmm_time_get_time as *const () as usize,
            _ => cert_ret_zero as *const () as usize,
        };
        return Some(addr as u64);
    }

    if dll.eq_ignore_ascii_case("bcrypt.dll") && sym == "BCryptGenRandom" {
        return Some(bcrypt_gen_random as *const () as usize as u64);
    }

    if dll.eq_ignore_ascii_case("RPCRT4.dll") && sym == "UuidCreate" {
        return Some(rpc_uuid_create as *const () as usize as u64);
    }

    None
}
