//! Clean-room Windows `sspicli.dll` (LSASS SSPI / Schannel TLS RPC boundary) bridge.
//!
//! Keeps unmodified Windows 11 `secur32.dll` (91 PE forwarders to `SSPICLI.*`),
//! `winhttp.dll`, `wininet.dll`, `crypt32.dll`, `wintrust.dll`, and `urlmon.dll`
//! completely untouched, bridging only the LSASS SSPI client boundary (`sspicli.dll`)
//! to Linux's native OpenSSL 3 (`libssl.so.3` / `libcrypto.so.3` via `dlopen`) and
//! the system CA bundle (`/etc/ssl/certs/ca-certificates.crt`).
//!
//! Supports both 64-bit (PE32+) and 32-bit WoW64 (PE32) callers, including
//! `InitSecurityInterfaceA/W` function tables, `AcquireCredentialsHandleA/W`,
//! `InitializeSecurityContextA/W`, `QueryContextAttributesA/W`, `EncryptMessage`,
//! `DecryptMessage`, `ApplyControlToken`, `DeleteSecurityContext`,
//! `FreeCredentialsHandle`, `FreeContextBuffer`, `EnumerateSecurityPackagesA/W`,
//! and `QuerySecurityPackageInfoA/W`.

use crate::runtime::{
    PROT_READ, PROT_WRITE, SUD_BLOCK, SudGuard, alloc_low32_pages, heap_alloc, heap_free, munmap,
    read_ansi_cstr, sud_set, sud_swap,
};
use core::ffi::{c_char, c_int, c_long, c_void};
use core::ptr;
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

const SEC_E_OK: i32 = 0;
const SEC_I_CONTINUE_NEEDED: i32 = 0x0009_0312;
const SEC_I_CONTEXT_EXPIRED: i32 = 0x0009_0317;
const SEC_E_INVALID_HANDLE: i32 = 0x8009_0301u32 as i32;
const SEC_E_UNSUPPORTED_FUNCTION: i32 = 0x8009_0302u32 as i32;
const SEC_E_INTERNAL_ERROR: i32 = 0x8009_0304u32 as i32;
const SEC_E_SECPKG_NOT_FOUND: i32 = 0x8009_0305u32 as i32;
const SEC_E_INVALID_TOKEN: i32 = 0x8009_0308u32 as i32;
const SEC_E_INCOMPLETE_MESSAGE: i32 = 0x8009_0318u32 as i32;
const SEC_E_UNTRUSTED_ROOT: i32 = 0x8009_0325u32 as i32;
const SEC_E_INSUFFICIENT_MEMORY: i32 = 0x8009_0300u32 as i32;

const SECBUFFER_EMPTY: u32 = 0;
const SECBUFFER_DATA: u32 = 1;
const SECBUFFER_TOKEN: u32 = 2;
const SECBUFFER_MISSING: u32 = 4;
const SECBUFFER_EXTRA: u32 = 5;
const SECBUFFER_STREAM_TRAILER: u32 = 6;
const SECBUFFER_STREAM_HEADER: u32 = 7;
const SECBUFFER_ATTRMASK: u32 = 0xF000_0000;

const ISC_REQ_ALLOCATE_MEMORY: u32 = 0x0000_0100;
const ISC_REQ_MANUAL_CRED_VALIDATION: u32 = 0x0008_0000;
const SCH_CRED_MANUAL_CRED_VALIDATION: u32 = 0x0000_0008;

const SECPKG_ATTR_STREAM_SIZES: u32 = 4;
const SECPKG_ATTR_APPLICATION_PROTOCOL: u32 = 35;
const SECPKG_ATTR_REMOTE_CERT_CONTEXT: u32 = 83;
const SECPKG_ATTR_CONNECTION_INFO: u32 = 90;
const SECPKG_ATTR_CIPHER_INFO: u32 = 100;

const SCHANNEL_SHUTDOWN: u32 = 1;

const UNISP_NAME_A: &str = "Microsoft Unified Security Protocol Provider";
const UNISP_COMMENT_A: &str = "Microsoft Unified Security Protocol Provider";

const SSL_CTRL_SET_TLSEXT_HOSTNAME: c_int = 55;
const TLSEXT_NAMETYPE_HOST_NAME: c_long = 0;
const BIO_CTRL_PENDING: c_int = 10;
const SSL_ERROR_WANT_READ: c_int = 2;
const SSL_ERROR_ZERO_RETURN: c_int = 6;
const SSL_VERIFY_NONE: c_int = 0;
const SSL_RECEIVED_SHUTDOWN: c_int = 2;

const TLS1_2_VERSION: c_int = 0x0303;
const TLS1_3_VERSION: c_int = 0x0304;

unsafe extern "C" {
    fn dlopen(filename: *const c_char, flags: c_int) -> *mut c_void;
    fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
}

const RTLD_NOW: c_int = 2;
const RTLD_GLOBAL: c_int = 0x100;

struct OpenSslApi {
    tls_client_method: unsafe extern "C" fn() -> *const c_void,
    ssl_ctx_new: unsafe extern "C" fn(*const c_void) -> *mut c_void,
    ssl_ctx_free: unsafe extern "C" fn(*mut c_void),
    ssl_ctx_load_verify_locations:
        unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char) -> c_int,
    ssl_ctx_set_default_verify_paths: unsafe extern "C" fn(*mut c_void) -> c_int,
    ssl_ctx_set_verify: unsafe extern "C" fn(*mut c_void, c_int, *const c_void),
    ssl_new: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
    ssl_free: unsafe extern "C" fn(*mut c_void),
    ssl_set_bio: unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void),
    ssl_set_connect_state: unsafe extern "C" fn(*mut c_void),
    ssl_ctrl: unsafe extern "C" fn(*mut c_void, c_int, c_long, *mut c_void) -> c_long,
    ssl_do_handshake: unsafe extern "C" fn(*mut c_void) -> c_int,
    ssl_read: unsafe extern "C" fn(*mut c_void, *mut c_void, c_int) -> c_int,
    ssl_write: unsafe extern "C" fn(*mut c_void, *const c_void, c_int) -> c_int,
    ssl_shutdown: unsafe extern "C" fn(*mut c_void) -> c_int,
    ssl_get_error: unsafe extern "C" fn(*const c_void, c_int) -> c_int,
    ssl_get_shutdown: unsafe extern "C" fn(*const c_void) -> c_int,
    ssl_version: unsafe extern "C" fn(*const c_void) -> c_int,
    ssl_get1_peer_certificate: unsafe extern "C" fn(*const c_void) -> *mut c_void,
    ssl_get_verify_result: unsafe extern "C" fn(*const c_void) -> c_long,
    bio_new: unsafe extern "C" fn(*const c_void) -> *mut c_void,
    bio_s_mem: unsafe extern "C" fn() -> *const c_void,
    bio_write: unsafe extern "C" fn(*mut c_void, *const c_void, c_int) -> c_int,
    bio_read: unsafe extern "C" fn(*mut c_void, *mut c_void, c_int) -> c_int,
    bio_ctrl: unsafe extern "C" fn(*mut c_void, c_int, c_long, *mut c_void) -> c_long,
    i2d_x509: unsafe extern "C" fn(*mut c_void, *mut *mut u8) -> c_int,
    x509_free: unsafe extern "C" fn(*mut c_void),
}

unsafe impl Send for OpenSslApi {}
unsafe impl Sync for OpenSslApi {}

static OPENSSL: OnceLock<Option<OpenSslApi>> = OnceLock::new();

fn openssl() -> Option<&'static OpenSslApi> {
    OPENSSL
        .get_or_init(|| unsafe {
            let mut crypto = ptr::null_mut();
            for lib in [b"libcrypto.so.3\0".as_slice(), b"libcrypto.so\0".as_slice()] {
                crypto = dlopen(lib.as_ptr() as *const c_char, RTLD_NOW | RTLD_GLOBAL);
                if !crypto.is_null() {
                    break;
                }
            }
            let mut ssl = ptr::null_mut();
            for lib in [b"libssl.so.3\0".as_slice(), b"libssl.so\0".as_slice()] {
                ssl = dlopen(lib.as_ptr() as *const c_char, RTLD_NOW | RTLD_GLOBAL);
                if !ssl.is_null() {
                    break;
                }
            }
            if ssl.is_null() || crypto.is_null() {
                return None;
            }
            macro_rules! load {
                ($h:expr, $name:literal) => {{
                    let p = dlsym($h, concat!($name, "\0").as_ptr() as *const c_char);
                    if p.is_null() {
                        return None;
                    }
                    #[allow(clippy::missing_transmute_annotations)]
                    core::mem::transmute(p)
                }};
            }
            let peer_cert_ptr = {
                let p = dlsym(ssl, c"SSL_get1_peer_certificate".as_ptr());
                if !p.is_null() {
                    p
                } else {
                    dlsym(ssl, c"SSL_get_peer_certificate".as_ptr())
                }
            };
            if peer_cert_ptr.is_null() {
                return None;
            }
            Some(OpenSslApi {
                tls_client_method: load!(ssl, "TLS_client_method"),
                ssl_ctx_new: load!(ssl, "SSL_CTX_new"),
                ssl_ctx_free: load!(ssl, "SSL_CTX_free"),
                ssl_ctx_load_verify_locations: load!(ssl, "SSL_CTX_load_verify_locations"),
                ssl_ctx_set_default_verify_paths: load!(ssl, "SSL_CTX_set_default_verify_paths"),
                ssl_ctx_set_verify: load!(ssl, "SSL_CTX_set_verify"),
                ssl_new: load!(ssl, "SSL_new"),
                ssl_free: load!(ssl, "SSL_free"),
                ssl_set_bio: load!(ssl, "SSL_set_bio"),
                ssl_set_connect_state: load!(ssl, "SSL_set_connect_state"),
                ssl_ctrl: load!(ssl, "SSL_ctrl"),
                ssl_do_handshake: load!(ssl, "SSL_do_handshake"),
                ssl_read: load!(ssl, "SSL_read"),
                ssl_write: load!(ssl, "SSL_write"),
                ssl_shutdown: load!(ssl, "SSL_shutdown"),
                ssl_get_error: load!(ssl, "SSL_get_error"),
                ssl_get_shutdown: load!(ssl, "SSL_get_shutdown"),
                ssl_version: load!(ssl, "SSL_version"),
                ssl_get1_peer_certificate: core::mem::transmute::<
                    *mut c_void,
                    unsafe extern "C" fn(*const c_void) -> *mut c_void,
                >(peer_cert_ptr),
                ssl_get_verify_result: load!(ssl, "SSL_get_verify_result"),
                bio_new: load!(crypto, "BIO_new"),
                bio_s_mem: load!(crypto, "BIO_s_mem"),
                bio_write: load!(crypto, "BIO_write"),
                bio_read: load!(crypto, "BIO_read"),
                bio_ctrl: load!(crypto, "BIO_ctrl"),
                i2d_x509: load!(crypto, "i2d_X509"),
                x509_free: load!(crypto, "X509_free"),
            })
        })
        .as_ref()
}

fn sspi_trace_on() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| {
        std::env::var_os("GLASSBONE_TRACE_WS2").is_some()
            || crate::runtime::TRACE_SYSCALLS.load(std::sync::atomic::Ordering::Relaxed) != 0
    })
}

struct SspiCred {
    ctx: *mut c_void,
    manual_verify: bool,
}
unsafe impl Send for SspiCred {}

struct SspiCtx {
    ssl: *mut c_void,
    rbio: *mut c_void,
    wbio: *mut c_void,
    handshake_done: bool,
    manual_verify: bool,
    hs_fed_prefix: Vec<u8>,
}
unsafe impl Send for SspiCtx {}

enum AllocKind {
    Heap64,
    Low32(usize),
}

struct SspiState {
    next_id: u64,
    creds: HashMap<u64, SspiCred>,
    ctxs: HashMap<u64, SspiCtx>,
    allocs: HashMap<usize, AllocKind>,
}

static SSPI_STATE: Mutex<Option<SspiState>> = Mutex::new(None);

fn with_sspi<R>(f: impl FnOnce(&mut SspiState) -> R) -> R {
    let mut g = SSPI_STATE.lock().unwrap_or_else(|e| e.into_inner());
    let st = g.get_or_insert_with(|| SspiState {
        next_id: 0x5353_0001,
        creds: HashMap::new(),
        ctxs: HashMap::new(),
        allocs: HashMap::new(),
    });
    f(st)
}

fn alloc_ctx_buf(size: usize, is_wow64: bool) -> *mut u8 {
    let sz = size.max(1);
    if is_wow64 {
        let map_sz = (sz + 4095) & !4095;
        let Some(p) = alloc_low32_pages(map_sz, 0, PROT_READ | PROT_WRITE) else {
            return ptr::null_mut();
        };
        unsafe { ptr::write_bytes(p, 0, sz) };
        with_sspi(|st| {
            st.allocs.insert(p as usize, AllocKind::Low32(map_sz));
        });
        p
    } else {
        let p = heap_alloc(sz, true) as *mut u8;
        if !p.is_null() {
            with_sspi(|st| {
                st.allocs.insert(p as usize, AllocKind::Heap64);
            });
        }
        p
    }
}

fn free_ctx_buf(ptr_val: usize) -> i32 {
    if ptr_val == 0 {
        return SEC_E_OK;
    }
    let kind = with_sspi(|st| st.allocs.remove(&ptr_val));
    if let Some(k) = kind {
        match k {
            AllocKind::Heap64 => {
                let _ = heap_free(ptr_val as *mut c_void);
            }
            AllocKind::Low32(sz) => unsafe {
                munmap(ptr_val as *mut c_void, sz);
            },
        }
    }
    SEC_E_OK
}

fn read_wide_cstr(p: *const u16, max_chars: usize) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut units = Vec::new();
    for i in 0..max_chars {
        let u = unsafe { *p.add(i) };
        if u == 0 {
            break;
        }
        units.push(u);
    }
    String::from_utf16_lossy(&units)
}

fn is_schannel_pkg(name: &str) -> bool {
    let lo = name.to_ascii_lowercase();
    lo.is_empty()
        || lo.contains("unified security protocol")
        || lo.contains("schannel")
        || lo.contains("ssl")
        || lo.contains("tls")
        || lo.contains("default tls")
}

fn bio_pending(api: &OpenSslApi, bio: *mut c_void) -> usize {
    let n = unsafe { (api.bio_ctrl)(bio, BIO_CTRL_PENDING, 0, ptr::null_mut()) };
    if n > 0 { n as usize } else { 0 }
}

fn bio_drain(api: &OpenSslApi, bio: *mut c_void) -> Vec<u8> {
    let mut out = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        let pend = bio_pending(api, bio);
        if pend == 0 {
            break;
        }
        let want = pend.min(tmp.len()) as c_int;
        let n = unsafe { (api.bio_read)(bio, tmp.as_mut_ptr() as *mut c_void, want) };
        if n <= 0 {
            break;
        }
        out.extend_from_slice(&tmp[..n as usize]);
    }
    out
}

/// Count how many leading bytes of `data` form complete TLS records (header 5B + payload len).
/// Returns `(complete_bytes, missing_bytes_for_first_record)`.
fn tls_complete_prefix(data: &[u8]) -> (usize, usize) {
    let mut off = 0usize;
    while off < data.len() {
        if data.len() - off < 5 {
            if off == 0 {
                return (0, 5 - data.len());
            }
            break;
        }
        let rec_body = u16::from_be_bytes([data[off + 3], data[off + 4]]) as usize;
        let rec_total = 5 + rec_body;
        if data.len() - off < rec_total {
            if off == 0 {
                return (0, rec_total - data.len());
            }
            break;
        }
        off += rec_total;
    }
    (off, 0)
}

/// Extract `dwFlags` from `SCHANNEL_CRED` (dwVersion=4) or `SCH_CREDENTIALS` (dwVersion=5).
unsafe fn parse_schannel_auth_flags(auth_data: *const u8, is_wow64: bool) -> u32 {
    if auth_data.is_null() {
        return 0;
    }
    let ver = unsafe { ptr::read_unaligned(auth_data as *const u32) };
    let off = match (ver, is_wow64) {
        (4, false) => 0x48, // SCHANNEL_CRED.dwFlags on x64
        (4, true) => 0x30,  // SCHANNEL_CRED.dwFlags on x86
        (5, false) => 0x34, // SCH_CREDENTIALS.dwFlags on x64
        (5, true) => 0x20,  // SCH_CREDENTIALS.dwFlags on x86
        _ => return 0,
    };
    unsafe { ptr::read_unaligned(auth_data.add(off) as *const u32) }
}

fn core_acquire_creds(pkg_name: &str, sch_flags: u32) -> Result<u64, i32> {
    if !is_schannel_pkg(pkg_name) {
        if sspi_trace_on() {
            eprintln!("[gbexec-sspi] AcquireCredentialsHandle(pkg='{pkg_name}') -> NOT_FOUND");
        }
        return Err(SEC_E_SECPKG_NOT_FOUND);
    }
    let Some(api) = openssl() else {
        return Err(SEC_E_INTERNAL_ERROR);
    };
    let manual_verify = (sch_flags & SCH_CRED_MANUAL_CRED_VALIDATION) != 0;
    let ctx = unsafe {
        let method = (api.tls_client_method)();
        let c = (api.ssl_ctx_new)(method);
        if c.is_null() {
            return Err(SEC_E_INSUFFICIENT_MEMORY);
        }
        let ca_paths = [
            c"/etc/ssl/certs/ca-certificates.crt",
            c"/etc/pki/tls/certs/ca-bundle.crt",
            c"/etc/ssl/ca-bundle.pem",
        ];
        let mut loaded = false;
        for path in ca_paths {
            if (api.ssl_ctx_load_verify_locations)(c, path.as_ptr(), ptr::null()) == 1 {
                loaded = true;
                break;
            }
        }
        if !loaded {
            let _ = (api.ssl_ctx_set_default_verify_paths)(c);
        }
        // Let handshake complete so callers with SCH_CRED_MANUAL_CRED_VALIDATION /
        // ISC_REQ_MANUAL_CRED_VALIDATION can inspect SECPKG_ATTR_REMOTE_CERT_CONTEXT.
        (api.ssl_ctx_set_verify)(c, SSL_VERIFY_NONE, ptr::null());
        c
    };
    let id = with_sspi(|st| {
        let id = st.next_id;
        st.next_id += 1;
        st.creds.insert(id, SspiCred { ctx, manual_verify });
        id
    });
    if sspi_trace_on() {
        eprintln!(
            "[gbexec-sspi] AcquireCredentialsHandle(pkg='{pkg_name}', flags=0x{sch_flags:x}, manual={manual_verify}) -> cred=0x{id:x}"
        );
    }
    Ok(id)
}

fn core_free_creds(id: u64) -> i32 {
    let removed = with_sspi(|st| st.creds.remove(&id));
    if let Some(c) = removed
        && let Some(api) = openssl()
    {
        unsafe { (api.ssl_ctx_free)(c.ctx) };
    }
    SEC_E_OK
}

fn core_delete_ctx(id: u64) -> i32 {
    let removed = with_sspi(|st| st.ctxs.remove(&id));
    if let Some(c) = removed
        && let Some(api) = openssl()
    {
        unsafe { (api.ssl_free)(c.ssl) };
    }
    SEC_E_OK
}

#[derive(Clone, Copy)]
struct BufView {
    cb: u32,
    ty: u32,
    pv: usize,
}

fn core_init_sec_ctx(
    cred_id: u64,
    existing_ctx_id: u64,
    target_name: &str,
    f_ctx_req: u32,
    in_bufs: &mut [BufView],
    out_bufs: &mut [BufView],
    is_wow64: bool,
) -> (i32, u64, u32) {
    let Some(api) = openssl() else {
        return (SEC_E_INTERNAL_ERROR, 0, 0);
    };

    let ctx_id = if existing_ctx_id != 0 {
        existing_ctx_id
    } else {
        let cred_info = with_sspi(|st| st.creds.get(&cred_id).map(|c| (c.ctx, c.manual_verify)));
        let Some((ssl_ctx, manual_verify)) = cred_info else {
            return (SEC_E_INVALID_HANDLE, 0, 0);
        };
        let (ssl, rbio, wbio) = unsafe {
            let s = (api.ssl_new)(ssl_ctx);
            if s.is_null() {
                return (SEC_E_INSUFFICIENT_MEMORY, 0, 0);
            }
            let r = (api.bio_new)((api.bio_s_mem)());
            let w = (api.bio_new)((api.bio_s_mem)());
            if r.is_null() || w.is_null() {
                (api.ssl_free)(s);
                return (SEC_E_INSUFFICIENT_MEMORY, 0, 0);
            }
            (api.ssl_set_bio)(s, r, w);
            (api.ssl_set_connect_state)(s);
            if !target_name.is_empty() {
                // Strip optional port suffix (e.g. "host:443") and NUL-terminate for SNI.
                let host = target_name.split(':').next().unwrap_or(target_name);
                let mut host_c = host.as_bytes().to_vec();
                host_c.push(0);
                let _ = (api.ssl_ctrl)(
                    s,
                    SSL_CTRL_SET_TLSEXT_HOSTNAME,
                    TLSEXT_NAMETYPE_HOST_NAME,
                    host_c.as_mut_ptr() as *mut c_void,
                );
            }
            (s, r, w)
        };
        with_sspi(|st| {
            let id = st.next_id;
            st.next_id += 1;
            st.ctxs.insert(
                id,
                SspiCtx {
                    ssl,
                    rbio,
                    wbio,
                    handshake_done: false,
                    manual_verify,
                    hs_fed_prefix: Vec::new(),
                },
            );
            id
        })
    };

    let (ssl, rbio, wbio, cred_manual_verify) = match with_sspi(|st| {
        st.ctxs
            .get(&ctx_id)
            .map(|c| (c.ssl, c.rbio, c.wbio, c.manual_verify))
    }) {
        Some(v) => v,
        None => return (SEC_E_INVALID_HANDLE, 0, 0),
    };

    // Inspect incoming SECBUFFER_TOKEN (if any) and feed only NEW complete TLS records so
    // partial or multi-flight records never get duplicated in rbio on SEC_E_INCOMPLETE_MESSAGE retry.
    let mut extra_from_input = 0usize;
    let mut had_input_token = false;
    let mut fed_now: Vec<u8> = Vec::new();
    let prev_prefix = with_sspi(|st| {
        st.ctxs
            .get(&ctx_id)
            .map(|c| c.hs_fed_prefix.clone())
            .unwrap_or_default()
    });
    if let Some(tok_idx) = in_bufs
        .iter()
        .position(|b| (b.ty & !SECBUFFER_ATTRMASK) == SECBUFFER_TOKEN && b.cb > 0 && b.pv != 0)
    {
        had_input_token = true;
        let full_slice = unsafe {
            core::slice::from_raw_parts(
                in_bufs[tok_idx].pv as *const u8,
                in_bufs[tok_idx].cb as usize,
            )
        };
        let skip = if !prev_prefix.is_empty() && full_slice.starts_with(&prev_prefix) {
            prev_prefix.len()
        } else {
            0
        };
        let new_slice = &full_slice[skip..];
        let (complete_n, missing_n) = tls_complete_prefix(new_slice);
        if complete_n == 0 && (missing_n > 0 || new_slice.is_empty()) {
            let need = if missing_n > 0 { missing_n } else { 5 };
            if let Some(slot) = in_bufs
                .iter_mut()
                .find(|b| (b.ty & !SECBUFFER_ATTRMASK) == SECBUFFER_EMPTY)
            {
                slot.ty = SECBUFFER_MISSING;
                slot.cb = need as u32;
                slot.pv = 0;
            }
            if sspi_trace_on() {
                eprintln!(
                    "[gbexec-sspi] InitializeSecurityContext(ctx=0x{ctx_id:x}, in={}B, skip={skip}B) -> INCOMPLETE_MESSAGE (need={need}B)",
                    full_slice.len()
                );
            }
            return (SEC_E_INCOMPLETE_MESSAGE, ctx_id, 0);
        }
        extra_from_input = new_slice.len().saturating_sub(complete_n);
        if complete_n > 0 {
            fed_now.extend_from_slice(&new_slice[..complete_n]);
            unsafe {
                let _ = (api.bio_write)(
                    rbio,
                    new_slice.as_ptr() as *const c_void,
                    complete_n as c_int,
                );
            }
        }
    }

    let hs_rc = unsafe { (api.ssl_do_handshake)(ssl) };
    let hs_err = if hs_rc <= 0 {
        unsafe { (api.ssl_get_error)(ssl, hs_rc) }
    } else {
        0
    };
    let out_bytes = bio_drain(api, wbio);
    let rbio_left = bio_drain(api, rbio).len();
    let total_extra = extra_from_input + rbio_left;

    // Update transactional prefix cache: keep already-fed bytes while returning INCOMPLETE_MESSAGE,
    // clear once we produce a response token or finish the handshake.
    let returning_incomplete =
        hs_rc != 1 && hs_err == SSL_ERROR_WANT_READ && out_bytes.is_empty() && had_input_token;
    with_sspi(|st| {
        if let Some(c) = st.ctxs.get_mut(&ctx_id) {
            if returning_incomplete {
                let unconsumed = rbio_left.min(fed_now.len());
                c.hs_fed_prefix
                    .extend_from_slice(&fed_now[..fed_now.len() - unconsumed]);
            } else {
                c.hs_fed_prefix.clear();
            }
        }
    });

    // Report any unconsumed trailing bytes via SECBUFFER_EXTRA when NOT returning INCOMPLETE_MESSAGE.
    if !returning_incomplete
        && total_extra > 0
        && let Some(slot) = in_bufs
            .iter_mut()
            .find(|b| (b.ty & !SECBUFFER_ATTRMASK) == SECBUFFER_EMPTY)
    {
        slot.ty = SECBUFFER_EXTRA;
        slot.cb = total_extra as u32;
        slot.pv = 0;
    }

    // Write outgoing handshake token (ClientHello / Finished / etc.) to pOutput.
    // Callers with ISC_REQ_ALLOCATE_MEMORY (e.g. libcurl, WinHTTP) pass SECBUFFER_EMPTY or SECBUFFER_TOKEN.
    let mut ret_attr = f_ctx_req & !ISC_REQ_ALLOCATE_MEMORY;
    let out_tok_idx = out_bufs
        .iter()
        .position(|b| (b.ty & !SECBUFFER_ATTRMASK) == SECBUFFER_TOKEN)
        .or_else(|| {
            out_bufs
                .iter()
                .position(|b| (b.ty & !SECBUFFER_ATTRMASK) == SECBUFFER_EMPTY)
        });
    if let Some(idx) = out_tok_idx {
        let out_tok = &mut out_bufs[idx];
        if !out_bytes.is_empty() {
            out_tok.ty = SECBUFFER_TOKEN;
            if (f_ctx_req & ISC_REQ_ALLOCATE_MEMORY) != 0 {
                let p = alloc_ctx_buf(out_bytes.len(), is_wow64);
                if p.is_null() {
                    return (SEC_E_INSUFFICIENT_MEMORY, ctx_id, 0);
                }
                unsafe { ptr::copy_nonoverlapping(out_bytes.as_ptr(), p, out_bytes.len()) };
                out_tok.pv = p as usize;
                out_tok.cb = out_bytes.len() as u32;
                ret_attr |= ISC_REQ_ALLOCATE_MEMORY;
            } else if out_tok.pv != 0 && (out_tok.cb as usize) >= out_bytes.len() {
                unsafe {
                    ptr::copy_nonoverlapping(
                        out_bytes.as_ptr(),
                        out_tok.pv as *mut u8,
                        out_bytes.len(),
                    );
                }
                out_tok.cb = out_bytes.len() as u32;
            } else {
                return (SEC_E_INSUFFICIENT_MEMORY, ctx_id, 0);
            }
        } else {
            out_tok.cb = 0;
            if (f_ctx_req & ISC_REQ_ALLOCATE_MEMORY) != 0 {
                out_tok.pv = 0;
            }
        }
    }

    let status = if hs_rc == 1 {
        with_sspi(|st| {
            if let Some(c) = st.ctxs.get_mut(&ctx_id) {
                c.handshake_done = true;
            }
        });
        let verify_rc = unsafe { (api.ssl_get_verify_result)(ssl) };
        let manual = cred_manual_verify || (f_ctx_req & ISC_REQ_MANUAL_CRED_VALIDATION) != 0;
        if !manual && verify_rc != 0 {
            if sspi_trace_on() {
                eprintln!(
                    "[gbexec-sspi] InitializeSecurityContext(target='{target_name}') cert verify failed ({verify_rc}) -> SEC_E_UNTRUSTED_ROOT"
                );
            }
            SEC_E_UNTRUSTED_ROOT
        } else {
            if sspi_trace_on() {
                let ver = unsafe { (api.ssl_version)(ssl) };
                eprintln!(
                    "[gbexec-sspi] InitializeSecurityContext(target='{target_name}', ctx=0x{ctx_id:x}) -> SEC_E_OK (TLS=0x{ver:x}, out={}B, extra={total_extra}B)",
                    out_bytes.len()
                );
            }
            SEC_E_OK
        }
    } else if hs_err == SSL_ERROR_WANT_READ {
        if !out_bytes.is_empty() || !had_input_token {
            if sspi_trace_on() {
                eprintln!(
                    "[gbexec-sspi] InitializeSecurityContext(target='{target_name}', ctx=0x{ctx_id:x}) -> CONTINUE_NEEDED (out={}B, extra={total_extra}B)",
                    out_bytes.len()
                );
            }
            SEC_I_CONTINUE_NEEDED
        } else {
            if sspi_trace_on() {
                eprintln!(
                    "[gbexec-sspi] InitializeSecurityContext(target='{target_name}', ctx=0x{ctx_id:x}) -> INCOMPLETE_MESSAGE (fed={}B, extra={total_extra}B)",
                    fed_now.len()
                );
            }
            SEC_E_INCOMPLETE_MESSAGE
        }
    } else {
        if sspi_trace_on() {
            eprintln!(
                "[gbexec-sspi] InitializeSecurityContext(target='{target_name}', ctx=0x{ctx_id:x}) -> ERR (hs_rc={hs_rc}, ssl_err={hs_err})"
            );
        }
        SEC_E_INVALID_TOKEN
    };

    (status, ctx_id, ret_attr)
}

fn core_encrypt_message(ctx_id: u64, bufs: &mut [BufView]) -> i32 {
    let Some(api) = openssl() else {
        return SEC_E_INTERNAL_ERROR;
    };
    let Some((ssl, wbio)) = with_sspi(|st| st.ctxs.get(&ctx_id).map(|c| (c.ssl, c.wbio))) else {
        return SEC_E_INVALID_HANDLE;
    };

    let hdr_idx = bufs
        .iter()
        .position(|b| (b.ty & !SECBUFFER_ATTRMASK) == SECBUFFER_STREAM_HEADER);
    let data_idx = bufs
        .iter()
        .position(|b| (b.ty & !SECBUFFER_ATTRMASK) == SECBUFFER_DATA);
    let trl_idx = bufs
        .iter()
        .position(|b| (b.ty & !SECBUFFER_ATTRMASK) == SECBUFFER_STREAM_TRAILER);

    let Some(di) = data_idx else {
        return SEC_E_INVALID_TOKEN;
    };
    let plain = if bufs[di].cb > 0 && bufs[di].pv != 0 {
        unsafe { core::slice::from_raw_parts(bufs[di].pv as *const u8, bufs[di].cb as usize) }
            .to_vec()
    } else {
        Vec::new()
    };

    if !plain.is_empty() {
        let wn =
            unsafe { (api.ssl_write)(ssl, plain.as_ptr() as *const c_void, plain.len() as c_int) };
        if wn <= 0 {
            return SEC_E_INTERNAL_ERROR;
        }
    }
    let cipher = bio_drain(api, wbio);
    if cipher.is_empty() {
        if let Some(hi) = hdr_idx {
            bufs[hi].cb = 0;
        }
        bufs[di].cb = 0;
        if let Some(ti) = trl_idx {
            bufs[ti].cb = 0;
        }
        return SEC_E_OK;
    }

    // Pack ciphertext seamlessly across [header, data, trailer] respecting each buffer's capacity.
    let mut off = 0usize;
    if let Some(hi) = hdr_idx {
        let cap = bufs[hi].cb as usize;
        let n = (cipher.len() - off).min(cap);
        if n > 0 && bufs[hi].pv != 0 {
            unsafe {
                ptr::copy_nonoverlapping(cipher.as_ptr().add(off), bufs[hi].pv as *mut u8, n);
            }
        }
        bufs[hi].cb = n as u32;
        off += n;
    }
    {
        let cap = bufs[di].cb as usize;
        let n = (cipher.len() - off).min(cap);
        if n > 0 && bufs[di].pv != 0 {
            unsafe {
                ptr::copy_nonoverlapping(cipher.as_ptr().add(off), bufs[di].pv as *mut u8, n);
            }
        }
        bufs[di].cb = n as u32;
        off += n;
    }
    if let Some(ti) = trl_idx {
        let cap = bufs[ti].cb as usize;
        let n = (cipher.len() - off).min(cap);
        if n > 0 && bufs[ti].pv != 0 {
            unsafe {
                ptr::copy_nonoverlapping(cipher.as_ptr().add(off), bufs[ti].pv as *mut u8, n);
            }
        }
        bufs[ti].cb = n as u32;
        off += n;
    }
    if off < cipher.len() {
        return SEC_E_INSUFFICIENT_MEMORY;
    }
    SEC_E_OK
}

fn core_decrypt_message(ctx_id: u64, bufs: &mut [BufView]) -> i32 {
    let Some(api) = openssl() else {
        return SEC_E_INTERNAL_ERROR;
    };
    let Some((ssl, rbio)) = with_sspi(|st| st.ctxs.get(&ctx_id).map(|c| (c.ssl, c.rbio))) else {
        return SEC_E_INVALID_HANDLE;
    };

    let Some(di) = bufs
        .iter()
        .position(|b| (b.ty & !SECBUFFER_ATTRMASK) == SECBUFFER_DATA && b.pv != 0)
    else {
        return SEC_E_INVALID_TOKEN;
    };
    let in_ptr = bufs[di].pv;
    let in_len = bufs[di].cb as usize;
    if in_len < 5 {
        let slot = bufs
            .iter()
            .position(|b| (b.ty & !SECBUFFER_ATTRMASK) == SECBUFFER_EMPTY)
            .unwrap_or(0);
        bufs[slot].ty = SECBUFFER_MISSING;
        bufs[slot].cb = (5 - in_len) as u32;
        bufs[slot].pv = 0;
        return SEC_E_INCOMPLETE_MESSAGE;
    }
    let in_slice = unsafe { core::slice::from_raw_parts(in_ptr as *const u8, in_len) };
    let rec_len = 5 + u16::from_be_bytes([in_slice[3], in_slice[4]]) as usize;
    if in_len < rec_len {
        let slot = bufs
            .iter()
            .position(|b| (b.ty & !SECBUFFER_ATTRMASK) == SECBUFFER_EMPTY)
            .unwrap_or(0);
        bufs[slot].ty = SECBUFFER_MISSING;
        bufs[slot].cb = (rec_len - in_len) as u32;
        bufs[slot].pv = 0;
        return SEC_E_INCOMPLETE_MESSAGE;
    }

    // Feed exactly ONE complete TLS record into rbio so trailing bytes map cleanly to SECBUFFER_EXTRA.
    unsafe {
        let _ = (api.bio_write)(rbio, in_ptr as *const c_void, rec_len as c_int);
    }

    let mut plain = Vec::new();
    let mut tmp = [0u8; 4096];
    let mut got_eof = false;
    loop {
        let n = unsafe { (api.ssl_read)(ssl, tmp.as_mut_ptr() as *mut c_void, tmp.len() as c_int) };
        if n > 0 {
            plain.extend_from_slice(&tmp[..n as usize]);
        } else {
            let err = unsafe { (api.ssl_get_error)(ssl, n) };
            let shut = unsafe { (api.ssl_get_shutdown)(ssl) };
            if err == SSL_ERROR_ZERO_RETURN || (shut & SSL_RECEIVED_SHUTDOWN) != 0 {
                got_eof = true;
            }
            break;
        }
    }
    let _ = bio_drain(api, rbio);

    if sspi_trace_on() && !plain.is_empty() && plain.starts_with(b"HTTP/") {
        let first_line = plain
            .split(|&b| b == b'\r' || b == b'\n')
            .next()
            .map(|s| String::from_utf8_lossy(s).into_owned())
            .unwrap_or_default();
        eprintln!(
            "[gbexec-sspi] DecryptMessage(ctx=0x{ctx_id:x}, {}B) -> '{first_line}'",
            plain.len()
        );
    }

    if plain.is_empty() && got_eof {
        return SEC_I_CONTEXT_EXPIRED;
    }

    let hdr_len = if plain.len() + 5 <= rec_len { 5 } else { 0 };
    if !plain.is_empty() {
        unsafe {
            ptr::copy_nonoverlapping(plain.as_ptr(), (in_ptr + hdr_len) as *mut u8, plain.len());
        }
    }
    let trl_len = rec_len.saturating_sub(hdr_len + plain.len());
    let extra_len = in_len.saturating_sub(rec_len);

    // Standard Schannel in-place layout across the 4 caller buffers:
    //   [0] STREAM_HEADER, [1] DATA, [2] STREAM_TRAILER, [3] EXTRA (or EMPTY)
    if bufs.len() >= 4 {
        bufs[0] = BufView {
            ty: SECBUFFER_STREAM_HEADER,
            cb: hdr_len as u32,
            pv: in_ptr,
        };
        bufs[1] = BufView {
            ty: SECBUFFER_DATA,
            cb: plain.len() as u32,
            pv: in_ptr + hdr_len,
        };
        bufs[2] = BufView {
            ty: SECBUFFER_STREAM_TRAILER,
            cb: trl_len as u32,
            pv: in_ptr + hdr_len + plain.len(),
        };
        if extra_len > 0 {
            bufs[3] = BufView {
                ty: SECBUFFER_EXTRA,
                cb: extra_len as u32,
                pv: in_ptr + rec_len,
            };
        } else {
            bufs[3] = BufView {
                ty: SECBUFFER_EMPTY,
                cb: 0,
                pv: 0,
            };
        }
    } else {
        bufs[di].cb = plain.len() as u32;
        bufs[di].pv = in_ptr + hdr_len;
    }
    SEC_E_OK
}

fn core_apply_control_token(ctx_id: u64, bufs: &[BufView]) -> i32 {
    let Some(api) = openssl() else {
        return SEC_E_INTERNAL_ERROR;
    };
    let Some(ssl) = with_sspi(|st| st.ctxs.get(&ctx_id).map(|c| c.ssl)) else {
        return SEC_E_INVALID_HANDLE;
    };
    for b in bufs {
        if (b.ty & !SECBUFFER_ATTRMASK) == SECBUFFER_TOKEN && b.cb >= 4 && b.pv != 0 {
            let code = unsafe { ptr::read_unaligned(b.pv as *const u32) };
            if code == SCHANNEL_SHUTDOWN {
                unsafe {
                    let _ = (api.ssl_shutdown)(ssl);
                }
            }
        }
    }
    SEC_E_OK
}

fn build_peer_cert_context(ssl: *mut c_void, is_wow64: bool) -> Option<usize> {
    let api = openssl()?;
    let x509 = unsafe { (api.ssl_get1_peer_certificate)(ssl) };
    if x509.is_null() {
        return None;
    }
    let der_len = unsafe { (api.i2d_x509)(x509, ptr::null_mut()) };
    if der_len <= 0 || der_len > 65536 {
        unsafe { (api.x509_free)(x509) };
        return None;
    }
    let mut der = vec![0u8; der_len as usize];
    let mut p = der.as_mut_ptr();
    let written = unsafe { (api.i2d_x509)(x509, &mut p) };
    unsafe { (api.x509_free)(x509) };
    if written <= 0 {
        return None;
    }
    let create_fn = crate::nt_syscalls::find_loaded_image_export(
        "crypt32.dll",
        "CertCreateCertificateContext",
        is_wow64,
    )?;
    if is_wow64 {
        let low_buf = alloc_low32_pages(65536, 0, PROT_READ | PROT_WRITE)?;
        unsafe { ptr::copy_nonoverlapping(der.as_ptr(), low_buf, der.len()) };
        let ctx_va = crate::wow64_bridge::call_win32_stdcall4(
            create_fn as u32,
            0x0001_0001, // X509_ASN_ENCODING | PKCS_7_ASN_ENCODING
            low_buf as u32,
            der.len() as u32,
            0,
        );
        unsafe { munmap(low_buf as *mut c_void, 65536) };
        if ctx_va != 0 {
            Some((ctx_va as u32) as usize)
        } else {
            None
        }
    } else {
        type CertCreateFn = unsafe extern "win64" fn(u32, *const u8, u32) -> *mut c_void;
        let f: CertCreateFn = unsafe { core::mem::transmute::<usize, CertCreateFn>(create_fn) };
        let prev = sud_swap(SUD_BLOCK);
        let ctx = unsafe { f(0x0001_0001, der.as_ptr(), der.len() as u32) };
        sud_set(prev);
        if !ctx.is_null() {
            Some(ctx as usize)
        } else {
            None
        }
    }
}

fn core_query_ctx_attr(ctx_id: u64, attr: u32, buf: *mut u8, is_wow64: bool) -> i32 {
    if buf.is_null() {
        return SEC_E_INVALID_TOKEN;
    }
    let Some((ssl, _done)) =
        with_sspi(|st| st.ctxs.get(&ctx_id).map(|c| (c.ssl, c.handshake_done)))
    else {
        return SEC_E_INVALID_HANDLE;
    };
    let res = match attr {
        SECPKG_ATTR_STREAM_SIZES => {
            // SecPkgContext_StreamSizes (20 bytes, identical on x86 and x64):
            // cbHeader=5, cbTrailer=64, cbMaximumMessage=16384, cBuffers=4, cbBlockSize=1
            let vals: [u32; 5] = [5, 64, 16384, 4, 1];
            for (i, v) in vals.iter().enumerate() {
                unsafe { ptr::copy_nonoverlapping(v.to_le_bytes().as_ptr(), buf.add(i * 4), 4) };
            }
            SEC_E_OK
        }
        SECPKG_ATTR_CONNECTION_INFO => {
            let ver = openssl()
                .map(|api| unsafe { (api.ssl_version)(ssl) })
                .unwrap_or(TLS1_2_VERSION);
            let proto: u32 = if ver >= TLS1_3_VERSION {
                0x0000_2000 // SP_PROT_TLS1_3_CLIENT
            } else {
                0x0000_0800 // SP_PROT_TLS1_2_CLIENT
            };
            // dwProtocol, aiCipher(AES_256=0x6610), dwCipherStrength(256),
            // aiHash(SHA_384=0x800D), dwHashStrength(384), aiExch(ECDH_EPHEM=0xAE06), dwExchStrength(256)
            let vals: [u32; 7] = [proto, 0x6610, 256, 0x800D, 384, 0xAE06, 256];
            for (i, v) in vals.iter().enumerate() {
                unsafe { ptr::copy_nonoverlapping(v.to_le_bytes().as_ptr(), buf.add(i * 4), 4) };
            }
            SEC_E_OK
        }
        SECPKG_ATTR_CIPHER_INFO => {
            // SecPkgContext_CipherInfo (680 bytes): dwVersion=1 (+0), dwProtocol (+4),
            // dwCipherLen=256 (+272), dwHashLen=384 (+408).
            let ver = openssl()
                .map(|api| unsafe { (api.ssl_version)(ssl) })
                .unwrap_or(TLS1_2_VERSION);
            let proto: u32 = if ver >= TLS1_3_VERSION {
                0x0000_2000
            } else {
                0x0000_0800
            };
            unsafe {
                ptr::write_bytes(buf, 0, 680);
                ptr::copy_nonoverlapping(1u32.to_le_bytes().as_ptr(), buf, 4);
                ptr::copy_nonoverlapping(proto.to_le_bytes().as_ptr(), buf.add(4), 4);
                ptr::copy_nonoverlapping(256u32.to_le_bytes().as_ptr(), buf.add(272), 4);
                ptr::copy_nonoverlapping(384u32.to_le_bytes().as_ptr(), buf.add(408), 4);
            }
            SEC_E_OK
        }
        SECPKG_ATTR_APPLICATION_PROTOCOL => {
            // SecPkgContext_ApplicationProtocol (264 bytes = 4 + 4 + 1 + 255): ProtoNegoStatus = None (0)
            unsafe { ptr::write_bytes(buf, 0, 264) };
            SEC_E_OK
        }
        SECPKG_ATTR_REMOTE_CERT_CONTEXT => {
            let Some(cert_ptr) = build_peer_cert_context(ssl, is_wow64) else {
                return SEC_E_UNSUPPORTED_FUNCTION;
            };
            if is_wow64 {
                unsafe {
                    ptr::copy_nonoverlapping((cert_ptr as u32).to_le_bytes().as_ptr(), buf, 4);
                }
            } else {
                unsafe {
                    ptr::copy_nonoverlapping((cert_ptr as u64).to_le_bytes().as_ptr(), buf, 8);
                }
            }
            SEC_E_OK
        }
        _ => SEC_E_UNSUPPORTED_FUNCTION,
    };
    if sspi_trace_on() {
        eprintln!(
            "[gbexec-sspi] QueryContextAttributes(ctx=0x{ctx_id:x}, attr={attr}) -> 0x{:08x}",
            res as u32
        );
    }
    res
}

fn build_sec_pkg_info(wide: bool, is_wow64: bool) -> *mut u8 {
    // fCapabilities = INTEGRITY | PRIVACY | CONNECTION | MULTI_REQUIRED | EXTENDED_ERROR | STREAM
    let caps: u32 = 0x0001_07B3;
    let ver: u16 = 1;
    let rpcid: u16 = 14;
    let max_tok: u32 = 32768;
    let hdr_sz = if is_wow64 { 20usize } else { 32usize };
    if wide {
        let name_u: Vec<u16> = UNISP_NAME_A
            .encode_utf16()
            .chain(core::iter::once(0))
            .collect();
        let comm_u: Vec<u16> = UNISP_COMMENT_A
            .encode_utf16()
            .chain(core::iter::once(0))
            .collect();
        let total = hdr_sz + (name_u.len() + comm_u.len()) * 2;
        let p = alloc_ctx_buf(total, is_wow64);
        if p.is_null() {
            return ptr::null_mut();
        }
        let name_off = hdr_sz;
        let comm_off = hdr_sz + name_u.len() * 2;
        unsafe {
            ptr::copy_nonoverlapping(caps.to_le_bytes().as_ptr(), p, 4);
            ptr::copy_nonoverlapping(ver.to_le_bytes().as_ptr(), p.add(4), 2);
            ptr::copy_nonoverlapping(rpcid.to_le_bytes().as_ptr(), p.add(6), 2);
            ptr::copy_nonoverlapping(max_tok.to_le_bytes().as_ptr(), p.add(8), 4);
            for (i, &u) in name_u.iter().enumerate() {
                ptr::copy_nonoverlapping(u.to_le_bytes().as_ptr(), p.add(name_off + i * 2), 2);
            }
            for (i, &u) in comm_u.iter().enumerate() {
                ptr::copy_nonoverlapping(u.to_le_bytes().as_ptr(), p.add(comm_off + i * 2), 2);
            }
            if is_wow64 {
                ptr::copy_nonoverlapping(
                    ((p as usize + name_off) as u32).to_le_bytes().as_ptr(),
                    p.add(12),
                    4,
                );
                ptr::copy_nonoverlapping(
                    ((p as usize + comm_off) as u32).to_le_bytes().as_ptr(),
                    p.add(16),
                    4,
                );
            } else {
                ptr::copy_nonoverlapping(
                    ((p as usize + name_off) as u64).to_le_bytes().as_ptr(),
                    p.add(16),
                    8,
                );
                ptr::copy_nonoverlapping(
                    ((p as usize + comm_off) as u64).to_le_bytes().as_ptr(),
                    p.add(24),
                    8,
                );
            }
        }
        p
    } else {
        let name_b = UNISP_NAME_A.as_bytes();
        let comm_b = UNISP_COMMENT_A.as_bytes();
        let total = hdr_sz + name_b.len() + 1 + comm_b.len() + 1;
        let p = alloc_ctx_buf(total, is_wow64);
        if p.is_null() {
            return ptr::null_mut();
        }
        let name_off = hdr_sz;
        let comm_off = hdr_sz + name_b.len() + 1;
        unsafe {
            ptr::copy_nonoverlapping(caps.to_le_bytes().as_ptr(), p, 4);
            ptr::copy_nonoverlapping(ver.to_le_bytes().as_ptr(), p.add(4), 2);
            ptr::copy_nonoverlapping(rpcid.to_le_bytes().as_ptr(), p.add(6), 2);
            ptr::copy_nonoverlapping(max_tok.to_le_bytes().as_ptr(), p.add(8), 4);
            ptr::copy_nonoverlapping(name_b.as_ptr(), p.add(name_off), name_b.len());
            *p.add(name_off + name_b.len()) = 0;
            ptr::copy_nonoverlapping(comm_b.as_ptr(), p.add(comm_off), comm_b.len());
            *p.add(comm_off + comm_b.len()) = 0;
            if is_wow64 {
                ptr::copy_nonoverlapping(
                    ((p as usize + name_off) as u32).to_le_bytes().as_ptr(),
                    p.add(12),
                    4,
                );
                ptr::copy_nonoverlapping(
                    ((p as usize + comm_off) as u32).to_le_bytes().as_ptr(),
                    p.add(16),
                    4,
                );
            } else {
                ptr::copy_nonoverlapping(
                    ((p as usize + name_off) as u64).to_le_bytes().as_ptr(),
                    p.add(16),
                    8,
                );
                ptr::copy_nonoverlapping(
                    ((p as usize + comm_off) as u64).to_le_bytes().as_ptr(),
                    p.add(24),
                    8,
                );
            }
        }
        p
    }
}

/* ---------------- Win64 (PE32+) `sspicli.dll` Entrypoints ---------------- */

#[repr(C)]
struct SecHandle64 {
    dw_lower: usize,
    dw_upper: usize,
}

#[repr(C)]
struct SecBuffer64 {
    cb_buffer: u32,
    buffer_type: u32,
    pv_buffer: *mut u8,
}

#[repr(C)]
struct SecBufferDesc64 {
    ul_version: u32,
    c_buffers: u32,
    p_buffers: *mut SecBuffer64,
}

unsafe fn read_bufs64(desc: *const SecBufferDesc64) -> Vec<BufView> {
    if desc.is_null() {
        return Vec::new();
    }
    let d = unsafe { &*desc };
    if d.p_buffers.is_null() || d.c_buffers == 0 {
        return Vec::new();
    }
    let cnt = (d.c_buffers as usize).min(16);
    let mut out = Vec::with_capacity(cnt);
    for i in 0..cnt {
        let b = unsafe { &*d.p_buffers.add(i) };
        out.push(BufView {
            cb: b.cb_buffer,
            ty: b.buffer_type,
            pv: b.pv_buffer as usize,
        });
    }
    out
}

unsafe fn write_bufs64(desc: *mut SecBufferDesc64, views: &[BufView]) {
    if desc.is_null() {
        return;
    }
    let d = unsafe { &*desc };
    if d.p_buffers.is_null() {
        return;
    }
    let cnt = (d.c_buffers as usize).min(views.len());
    for (i, v) in views.iter().enumerate().take(cnt) {
        let b = unsafe { &mut *d.p_buffers.add(i) };
        b.cb_buffer = v.cb;
        b.buffer_type = v.ty;
        b.pv_buffer = v.pv as *mut u8;
    }
}

unsafe extern "win64" fn sspi64_enum_packages_a(pc: *mut u32, pp: *mut *mut u8) -> i32 {
    let _g = SudGuard::enter();
    if pc.is_null() || pp.is_null() {
        return SEC_E_INVALID_TOKEN;
    }
    let p = build_sec_pkg_info(false, false);
    if p.is_null() {
        return SEC_E_INSUFFICIENT_MEMORY;
    }
    unsafe {
        *pc = 1;
        *pp = p;
    }
    SEC_E_OK
}

unsafe extern "win64" fn sspi64_enum_packages_w(pc: *mut u32, pp: *mut *mut u8) -> i32 {
    let _g = SudGuard::enter();
    if pc.is_null() || pp.is_null() {
        return SEC_E_INVALID_TOKEN;
    }
    let p = build_sec_pkg_info(true, false);
    if p.is_null() {
        return SEC_E_INSUFFICIENT_MEMORY;
    }
    unsafe {
        *pc = 1;
        *pp = p;
    }
    SEC_E_OK
}

unsafe extern "win64" fn sspi64_query_pkg_info_a(pkg: *const u8, pp: *mut *mut u8) -> i32 {
    let _g = SudGuard::enter();
    let name = if pkg.is_null() {
        String::new()
    } else {
        unsafe { read_ansi_cstr(pkg, 256) }
    };
    if !is_schannel_pkg(&name) {
        return SEC_E_SECPKG_NOT_FOUND;
    }
    if pp.is_null() {
        return SEC_E_INVALID_TOKEN;
    }
    let p = build_sec_pkg_info(false, false);
    if p.is_null() {
        return SEC_E_INSUFFICIENT_MEMORY;
    }
    unsafe { *pp = p };
    SEC_E_OK
}

unsafe extern "win64" fn sspi64_query_pkg_info_w(pkg: *const u16, pp: *mut *mut u8) -> i32 {
    let _g = SudGuard::enter();
    let name = read_wide_cstr(pkg, 256);
    if !is_schannel_pkg(&name) {
        return SEC_E_SECPKG_NOT_FOUND;
    }
    if pp.is_null() {
        return SEC_E_INVALID_TOKEN;
    }
    let p = build_sec_pkg_info(true, false);
    if p.is_null() {
        return SEC_E_INSUFFICIENT_MEMORY;
    }
    unsafe { *pp = p };
    SEC_E_OK
}

#[allow(clippy::too_many_arguments)]
unsafe extern "win64" fn sspi64_acquire_creds_a(
    _principal: *const u8,
    pkg: *const u8,
    _cred_use: u32,
    _logon_id: *const c_void,
    auth_data: *const c_void,
    _get_key_fn: *const c_void,
    _get_key_arg: *const c_void,
    ph_cred: *mut SecHandle64,
    pts_expiry: *mut i64,
) -> i32 {
    let _g = SudGuard::enter();
    let name = if pkg.is_null() {
        String::new()
    } else {
        unsafe { read_ansi_cstr(pkg, 256) }
    };
    let sch_flags = unsafe { parse_schannel_auth_flags(auth_data as *const u8, false) };
    match core_acquire_creds(&name, sch_flags) {
        Ok(id) => {
            if !ph_cred.is_null() {
                unsafe {
                    (*ph_cred).dw_lower = id as usize;
                    (*ph_cred).dw_upper = 0x5343_4841;
                }
            }
            if !pts_expiry.is_null() {
                unsafe { *pts_expiry = i64::MAX };
            }
            SEC_E_OK
        }
        Err(e) => e,
    }
}

#[allow(clippy::too_many_arguments)]
unsafe extern "win64" fn sspi64_acquire_creds_w(
    _principal: *const u16,
    pkg: *const u16,
    _cred_use: u32,
    _logon_id: *const c_void,
    auth_data: *const c_void,
    _get_key_fn: *const c_void,
    _get_key_arg: *const c_void,
    ph_cred: *mut SecHandle64,
    pts_expiry: *mut i64,
) -> i32 {
    let _g = SudGuard::enter();
    let name = read_wide_cstr(pkg, 256);
    let sch_flags = unsafe { parse_schannel_auth_flags(auth_data as *const u8, false) };
    match core_acquire_creds(&name, sch_flags) {
        Ok(id) => {
            if !ph_cred.is_null() {
                unsafe {
                    (*ph_cred).dw_lower = id as usize;
                    (*ph_cred).dw_upper = 0x5343_4841;
                }
            }
            if !pts_expiry.is_null() {
                unsafe { *pts_expiry = i64::MAX };
            }
            SEC_E_OK
        }
        Err(e) => e,
    }
}

unsafe extern "win64" fn sspi64_free_creds(ph_cred: *mut SecHandle64) -> i32 {
    let _g = SudGuard::enter();
    if ph_cred.is_null() {
        return SEC_E_INVALID_HANDLE;
    }
    let id = unsafe { (*ph_cred).dw_lower as u64 };
    core_free_creds(id)
}

#[allow(clippy::too_many_arguments)]
unsafe extern "win64" fn sspi64_init_ctx_a(
    ph_cred: *mut SecHandle64,
    ph_ctx: *mut SecHandle64,
    target: *const u8,
    f_ctx_req: u32,
    _res1: u32,
    _data_rep: u32,
    p_in: *mut SecBufferDesc64,
    _res2: u32,
    ph_new_ctx: *mut SecHandle64,
    p_out: *mut SecBufferDesc64,
    pf_ctx_attr: *mut u32,
    pts_expiry: *mut i64,
) -> i32 {
    let _g = SudGuard::enter();
    let cred_id = if !ph_cred.is_null() {
        unsafe { (*ph_cred).dw_lower as u64 }
    } else {
        0
    };
    let existing = if !ph_ctx.is_null() {
        unsafe { (*ph_ctx).dw_lower as u64 }
    } else {
        0
    };
    let target_s = if target.is_null() {
        String::new()
    } else {
        unsafe { read_ansi_cstr(target, 512) }
    };
    let mut in_v = unsafe { read_bufs64(p_in) };
    let mut out_v = unsafe { read_bufs64(p_out) };
    let (st, new_id, attr) = core_init_sec_ctx(
        cred_id, existing, &target_s, f_ctx_req, &mut in_v, &mut out_v, false,
    );
    unsafe {
        write_bufs64(p_in, &in_v);
        write_bufs64(p_out, &out_v);
        if !ph_new_ctx.is_null() && new_id != 0 {
            (*ph_new_ctx).dw_lower = new_id as usize;
            (*ph_new_ctx).dw_upper = 0x5343_4843;
        }
        if !pf_ctx_attr.is_null() {
            *pf_ctx_attr = attr;
        }
        if !pts_expiry.is_null() {
            *pts_expiry = i64::MAX;
        }
    }
    st
}

#[allow(clippy::too_many_arguments)]
unsafe extern "win64" fn sspi64_init_ctx_w(
    ph_cred: *mut SecHandle64,
    ph_ctx: *mut SecHandle64,
    target: *const u16,
    f_ctx_req: u32,
    _res1: u32,
    _data_rep: u32,
    p_in: *mut SecBufferDesc64,
    _res2: u32,
    ph_new_ctx: *mut SecHandle64,
    p_out: *mut SecBufferDesc64,
    pf_ctx_attr: *mut u32,
    pts_expiry: *mut i64,
) -> i32 {
    let _g = SudGuard::enter();
    let cred_id = if !ph_cred.is_null() {
        unsafe { (*ph_cred).dw_lower as u64 }
    } else {
        0
    };
    let existing = if !ph_ctx.is_null() {
        unsafe { (*ph_ctx).dw_lower as u64 }
    } else {
        0
    };
    let target_s = read_wide_cstr(target, 512);
    let mut in_v = unsafe { read_bufs64(p_in) };
    let mut out_v = unsafe { read_bufs64(p_out) };
    let (st, new_id, attr) = core_init_sec_ctx(
        cred_id, existing, &target_s, f_ctx_req, &mut in_v, &mut out_v, false,
    );
    unsafe {
        write_bufs64(p_in, &in_v);
        write_bufs64(p_out, &out_v);
        if !ph_new_ctx.is_null() && new_id != 0 {
            (*ph_new_ctx).dw_lower = new_id as usize;
            (*ph_new_ctx).dw_upper = 0x5343_4843;
        }
        if !pf_ctx_attr.is_null() {
            *pf_ctx_attr = attr;
        }
        if !pts_expiry.is_null() {
            *pts_expiry = i64::MAX;
        }
    }
    st
}

unsafe extern "win64" fn sspi64_delete_ctx(ph_ctx: *mut SecHandle64) -> i32 {
    let _g = SudGuard::enter();
    if ph_ctx.is_null() {
        return SEC_E_INVALID_HANDLE;
    }
    let id = unsafe { (*ph_ctx).dw_lower as u64 };
    core_delete_ctx(id)
}

unsafe extern "win64" fn sspi64_apply_control_token(
    ph_ctx: *mut SecHandle64,
    p_in: *mut SecBufferDesc64,
) -> i32 {
    let _g = SudGuard::enter();
    if ph_ctx.is_null() {
        return SEC_E_INVALID_HANDLE;
    }
    let id = unsafe { (*ph_ctx).dw_lower as u64 };
    let in_v = unsafe { read_bufs64(p_in) };
    core_apply_control_token(id, &in_v)
}

unsafe extern "win64" fn sspi64_query_ctx_attr(
    ph_ctx: *mut SecHandle64,
    attr: u32,
    buf: *mut u8,
) -> i32 {
    let _g = SudGuard::enter();
    if ph_ctx.is_null() {
        return SEC_E_INVALID_HANDLE;
    }
    let id = unsafe { (*ph_ctx).dw_lower as u64 };
    core_query_ctx_attr(id, attr, buf, false)
}

unsafe extern "win64" fn sspi64_query_ctx_attr_ex(
    ph_ctx: *mut SecHandle64,
    attr: u32,
    buf: *mut u8,
    _cb: u32,
) -> i32 {
    unsafe { sspi64_query_ctx_attr(ph_ctx, attr, buf) }
}

unsafe extern "win64" fn sspi64_encrypt_message(
    ph_ctx: *mut SecHandle64,
    _qop: u32,
    p_msg: *mut SecBufferDesc64,
    _seq_no: u32,
) -> i32 {
    let _g = SudGuard::enter();
    if ph_ctx.is_null() {
        return SEC_E_INVALID_HANDLE;
    }
    let id = unsafe { (*ph_ctx).dw_lower as u64 };
    let mut v = unsafe { read_bufs64(p_msg) };
    let st = core_encrypt_message(id, &mut v);
    unsafe { write_bufs64(p_msg, &v) };
    st
}

unsafe extern "win64" fn sspi64_decrypt_message(
    ph_ctx: *mut SecHandle64,
    p_msg: *mut SecBufferDesc64,
    _seq_no: u32,
    pf_qop: *mut u32,
) -> i32 {
    let _g = SudGuard::enter();
    if ph_ctx.is_null() {
        return SEC_E_INVALID_HANDLE;
    }
    let id = unsafe { (*ph_ctx).dw_lower as u64 };
    let mut v = unsafe { read_bufs64(p_msg) };
    let st = core_decrypt_message(id, &mut v);
    unsafe {
        write_bufs64(p_msg, &v);
        if !pf_qop.is_null() {
            *pf_qop = 0;
        }
    }
    st
}

unsafe extern "win64" fn sspi64_free_ctx_buf(pv: *mut c_void) -> i32 {
    let _g = SudGuard::enter();
    free_ctx_buf(pv as usize)
}

extern "win64" fn sspi64_ret_ok() -> i32 {
    SEC_E_OK
}

extern "win64" fn sspi64_ret_unsupported() -> i32 {
    SEC_E_UNSUPPORTED_FUNCTION
}

#[repr(C)]
struct SecFuncTable64 {
    dw_version: u32,
    _pad: u32,
    slots: [usize; 31],
}

static SEC_TABLE_A64: OnceLock<Box<SecFuncTable64>> = OnceLock::new();
static SEC_TABLE_W64: OnceLock<Box<SecFuncTable64>> = OnceLock::new();

fn build_sec_table64(wide: bool) -> Box<SecFuncTable64> {
    let unsup = sspi64_ret_unsupported as *const () as usize;
    let ok = sspi64_ret_ok as *const () as usize;
    let mut slots = [unsup; 31];
    slots[0] = if wide {
        sspi64_enum_packages_w as *const () as usize
    } else {
        sspi64_enum_packages_a as *const () as usize
    };
    slots[2] = if wide {
        sspi64_acquire_creds_w as *const () as usize
    } else {
        sspi64_acquire_creds_a as *const () as usize
    };
    slots[3] = sspi64_free_creds as *const () as usize;
    slots[4] = 0; // Reserved2
    slots[5] = if wide {
        sspi64_init_ctx_w as *const () as usize
    } else {
        sspi64_init_ctx_a as *const () as usize
    };
    slots[7] = ok; // CompleteAuthToken
    slots[8] = sspi64_delete_ctx as *const () as usize;
    slots[9] = sspi64_apply_control_token as *const () as usize;
    slots[10] = sspi64_query_ctx_attr as *const () as usize;
    slots[15] = sspi64_free_ctx_buf as *const () as usize;
    slots[16] = if wide {
        sspi64_query_pkg_info_w as *const () as usize
    } else {
        sspi64_query_pkg_info_a as *const () as usize
    };
    slots[17] = 0; // Reserved3
    slots[18] = 0; // Reserved4
    slots[22] = 0; // Reserved8
    slots[24] = sspi64_encrypt_message as *const () as usize;
    slots[25] = sspi64_decrypt_message as *const () as usize;
    slots[29] = sspi64_query_ctx_attr_ex as *const () as usize;
    Box::new(SecFuncTable64 {
        dw_version: 1,
        _pad: 0,
        slots,
    })
}

extern "win64" fn sspi64_init_interface_a() -> *const SecFuncTable64 {
    let _g = SudGuard::enter();
    let t = SEC_TABLE_A64.get_or_init(|| build_sec_table64(false));
    t.as_ref() as *const SecFuncTable64
}

extern "win64" fn sspi64_init_interface_w() -> *const SecFuncTable64 {
    let _g = SudGuard::enter();
    let t = SEC_TABLE_W64.get_or_init(|| build_sec_table64(true));
    t.as_ref() as *const SecFuncTable64
}

fn format_user_name_ex(fmt: u32) -> String {
    let user = std::env::var("USER").unwrap_or_else(|_| "User".to_string());
    if fmt == 2 {
        format!("GLASSBONE\\{user}")
    } else {
        user
    }
}

fn core_get_user_name_ex(fmt: u32, buf: *mut u8, size_ptr: *mut u32, wide: bool) -> i32 {
    if size_ptr.is_null() {
        return 0;
    }
    let name = format_user_name_ex(fmt);
    let cap = unsafe { *size_ptr } as usize;
    if wide {
        let u16s: Vec<u16> = name.encode_utf16().chain(core::iter::once(0)).collect();
        if buf.is_null() || cap < u16s.len() {
            unsafe { *size_ptr = u16s.len() as u32 };
            return 0;
        }
        unsafe {
            ptr::copy_nonoverlapping(u16s.as_ptr() as *const u8, buf, u16s.len() * 2);
            *size_ptr = (u16s.len() - 1) as u32;
        }
        1
    } else {
        let mut bytes = name.into_bytes();
        bytes.push(0);
        if buf.is_null() || cap < bytes.len() {
            unsafe { *size_ptr = bytes.len() as u32 };
            return 0;
        }
        unsafe {
            ptr::copy_nonoverlapping(bytes.as_ptr(), buf, bytes.len());
            *size_ptr = (bytes.len() - 1) as u32;
        }
        1
    }
}

extern "win64" fn sspi64_get_user_name_ex_a(fmt: u32, buf: *mut u8, sz: *mut u32) -> i32 {
    let _g = SudGuard::enter();
    core_get_user_name_ex(fmt, buf, sz, false)
}

extern "win64" fn sspi64_get_user_name_ex_w(fmt: u32, buf: *mut u8, sz: *mut u32) -> i32 {
    let _g = SudGuard::enter();
    core_get_user_name_ex(fmt, buf, sz, true)
}

pub fn resolve_sspicli_shim(dll: &str, sym: &str) -> Option<u64> {
    if !dll.eq_ignore_ascii_case("sspicli.dll") {
        return None;
    }
    let addr: usize = match sym {
        "InitSecurityInterfaceA" => sspi64_init_interface_a as *const () as usize,
        "InitSecurityInterfaceW" => sspi64_init_interface_w as *const () as usize,
        "EnumerateSecurityPackagesA" => sspi64_enum_packages_a as *const () as usize,
        "EnumerateSecurityPackagesW" => sspi64_enum_packages_w as *const () as usize,
        "QuerySecurityPackageInfoA" => sspi64_query_pkg_info_a as *const () as usize,
        "QuerySecurityPackageInfoW" => sspi64_query_pkg_info_w as *const () as usize,
        "AcquireCredentialsHandleA" => sspi64_acquire_creds_a as *const () as usize,
        "AcquireCredentialsHandleW" => sspi64_acquire_creds_w as *const () as usize,
        "FreeCredentialsHandle" => sspi64_free_creds as *const () as usize,
        "InitializeSecurityContextA" => sspi64_init_ctx_a as *const () as usize,
        "InitializeSecurityContextW" => sspi64_init_ctx_w as *const () as usize,
        "DeleteSecurityContext" => sspi64_delete_ctx as *const () as usize,
        "ApplyControlToken" => sspi64_apply_control_token as *const () as usize,
        "QueryContextAttributesA" | "QueryContextAttributesW" => {
            sspi64_query_ctx_attr as *const () as usize
        }
        "QueryContextAttributesExA" | "QueryContextAttributesExW" => {
            sspi64_query_ctx_attr_ex as *const () as usize
        }
        "EncryptMessage" => sspi64_encrypt_message as *const () as usize,
        "DecryptMessage" => sspi64_decrypt_message as *const () as usize,
        "FreeContextBuffer" => sspi64_free_ctx_buf as *const () as usize,
        "CompleteAuthToken" => sspi64_ret_ok as *const () as usize,
        "GetUserNameExA" => sspi64_get_user_name_ex_a as *const () as usize,
        "GetUserNameExW" => sspi64_get_user_name_ex_w as *const () as usize,
        "LsaConnectUntrusted" | "LsaDeregisterLogonProcess" => sspi64_ret_ok as *const () as usize,
        _ => return None,
    };
    Some(addr as u64)
}

/* ---------------- Win32 (WoW64 PE32) `sspicli.dll` Dispatcher ---------------- */

#[repr(C)]
struct SecHandle32 {
    dw_lower: u32,
    dw_upper: u32,
}

#[repr(C)]
struct SecBuffer32 {
    cb_buffer: u32,
    buffer_type: u32,
    pv_buffer: u32,
}

#[repr(C)]
struct SecBufferDesc32 {
    ul_version: u32,
    c_buffers: u32,
    p_buffers: u32,
}

unsafe fn read_bufs32(desc_va: u32) -> Vec<BufView> {
    if desc_va == 0 {
        return Vec::new();
    }
    let d = unsafe { &*(desc_va as usize as *const SecBufferDesc32) };
    if d.p_buffers == 0 || d.c_buffers == 0 {
        return Vec::new();
    }
    let cnt = (d.c_buffers as usize).min(16);
    let base = d.p_buffers as usize as *const SecBuffer32;
    let mut out = Vec::with_capacity(cnt);
    for i in 0..cnt {
        let b = unsafe { &*base.add(i) };
        out.push(BufView {
            cb: b.cb_buffer,
            ty: b.buffer_type,
            pv: b.pv_buffer as usize,
        });
    }
    out
}

unsafe fn write_bufs32(desc_va: u32, views: &[BufView]) {
    if desc_va == 0 {
        return;
    }
    let d = unsafe { &*(desc_va as usize as *const SecBufferDesc32) };
    if d.p_buffers == 0 {
        return;
    }
    let cnt = (d.c_buffers as usize).min(views.len());
    let base = d.p_buffers as usize as *mut SecBuffer32;
    for (i, v) in views.iter().enumerate().take(cnt) {
        let b = unsafe { &mut *base.add(i) };
        b.cb_buffer = v.cb;
        b.buffer_type = v.ty;
        b.pv_buffer = v.pv as u32;
    }
}

pub fn sspicli_stdcall_arg_bytes(sym: &str) -> Option<u16> {
    let ab = match sym {
        "InitSecurityInterfaceA" | "InitSecurityInterfaceW" => 0,
        "FreeCredentialsHandle" | "DeleteSecurityContext" | "FreeContextBuffer" => 4,
        "EnumerateSecurityPackagesA"
        | "EnumerateSecurityPackagesW"
        | "QuerySecurityPackageInfoA"
        | "QuerySecurityPackageInfoW"
        | "ApplyControlToken"
        | "CompleteAuthToken" => 8,
        "QueryContextAttributesA"
        | "QueryContextAttributesW"
        | "QueryCredentialsAttributesA"
        | "QueryCredentialsAttributesW" => 12,
        "EncryptMessage"
        | "DecryptMessage"
        | "QueryContextAttributesExA"
        | "QueryContextAttributesExW"
        | "QueryCredentialsAttributesExA"
        | "QueryCredentialsAttributesExW" => 16,
        "AcquireCredentialsHandleA" | "AcquireCredentialsHandleW" => 36,
        "InitializeSecurityContextA" | "InitializeSecurityContextW" => 48,
        "GetUserNameExA" | "GetUserNameExW" => 12,
        "LsaConnectUntrusted" | "LsaDeregisterLogonProcess" => 4,
        _ => return None,
    };
    Some(ab)
}

static SEC_TABLE_32_VA: Mutex<(u32, u32)> = Mutex::new((0, 0));

pub unsafe fn dispatch_sspicli_32<F>(sym: &str, args: *const u32, mut make_stub: F) -> u64
where
    F: FnMut(&str, u16) -> u32,
{
    let a = |i: usize| -> u32 { unsafe { *args.add(i) } };
    let res: i32 = match sym {
        "InitSecurityInterfaceA" | "InitSecurityInterfaceW" => {
            let wide = sym.ends_with('W');
            let mut g = SEC_TABLE_32_VA.lock().unwrap_or_else(|e| e.into_inner());
            let cached = if wide { g.1 } else { g.0 };
            if cached != 0 {
                return cached as u64;
            }
            let Some(page) = alloc_low32_pages(4096, 0, PROT_READ | PROT_WRITE) else {
                return 0;
            };
            let table_va = page as u32;
            unsafe {
                ptr::write_bytes(page, 0, 256);
                // dwVersion = 1 at +0x00, 31 function pointer slots at +0x04..+0x80
                ptr::copy_nonoverlapping(1u32.to_le_bytes().as_ptr(), page, 4);
                let mut set_slot = |idx: usize, name: &str| {
                    if let Some(ab) = sspicli_stdcall_arg_bytes(name) {
                        let stub_va = make_stub(name, ab);
                        ptr::copy_nonoverlapping(
                            stub_va.to_le_bytes().as_ptr(),
                            page.add(4 + idx * 4),
                            4,
                        );
                    }
                };
                set_slot(
                    0,
                    if wide {
                        "EnumerateSecurityPackagesW"
                    } else {
                        "EnumerateSecurityPackagesA"
                    },
                );
                set_slot(
                    2,
                    if wide {
                        "AcquireCredentialsHandleW"
                    } else {
                        "AcquireCredentialsHandleA"
                    },
                );
                set_slot(3, "FreeCredentialsHandle");
                set_slot(
                    5,
                    if wide {
                        "InitializeSecurityContextW"
                    } else {
                        "InitializeSecurityContextA"
                    },
                );
                set_slot(7, "CompleteAuthToken");
                set_slot(8, "DeleteSecurityContext");
                set_slot(9, "ApplyControlToken");
                set_slot(
                    10,
                    if wide {
                        "QueryContextAttributesW"
                    } else {
                        "QueryContextAttributesA"
                    },
                );
                set_slot(15, "FreeContextBuffer");
                set_slot(
                    16,
                    if wide {
                        "QuerySecurityPackageInfoW"
                    } else {
                        "QuerySecurityPackageInfoA"
                    },
                );
                set_slot(24, "EncryptMessage");
                set_slot(25, "DecryptMessage");
                set_slot(
                    29,
                    if wide {
                        "QueryContextAttributesExW"
                    } else {
                        "QueryContextAttributesExA"
                    },
                );
            }
            if wide {
                g.1 = table_va;
            } else {
                g.0 = table_va;
            }
            return table_va as u64;
        }
        "EnumerateSecurityPackagesA" | "EnumerateSecurityPackagesW" => {
            let wide = sym.ends_with('W');
            let pc = a(0) as usize as *mut u32;
            let pp = a(1) as usize as *mut u32;
            if pc.is_null() || pp.is_null() {
                SEC_E_INVALID_TOKEN
            } else {
                let p = build_sec_pkg_info(wide, true);
                if p.is_null() {
                    SEC_E_INSUFFICIENT_MEMORY
                } else {
                    unsafe {
                        *pc = 1;
                        *pp = p as u32;
                    }
                    SEC_E_OK
                }
            }
        }
        "QuerySecurityPackageInfoA" | "QuerySecurityPackageInfoW" => {
            let wide = sym.ends_with('W');
            let name = if a(0) == 0 {
                String::new()
            } else if wide {
                read_wide_cstr(a(0) as usize as *const u16, 256)
            } else {
                unsafe { read_ansi_cstr(a(0) as usize as *const u8, 256) }
            };
            let pp = a(1) as usize as *mut u32;
            if !is_schannel_pkg(&name) {
                SEC_E_SECPKG_NOT_FOUND
            } else if pp.is_null() {
                SEC_E_INVALID_TOKEN
            } else {
                let p = build_sec_pkg_info(wide, true);
                if p.is_null() {
                    SEC_E_INSUFFICIENT_MEMORY
                } else {
                    unsafe { *pp = p as u32 };
                    SEC_E_OK
                }
            }
        }
        "AcquireCredentialsHandleA" | "AcquireCredentialsHandleW" => {
            let wide = sym.ends_with('W');
            let name = if a(1) == 0 {
                String::new()
            } else if wide {
                read_wide_cstr(a(1) as usize as *const u16, 256)
            } else {
                unsafe { read_ansi_cstr(a(1) as usize as *const u8, 256) }
            };
            let ph_cred = a(7) as usize as *mut SecHandle32;
            let pts_exp = a(8) as usize as *mut i64;
            let sch_flags = unsafe { parse_schannel_auth_flags(a(4) as usize as *const u8, true) };
            match core_acquire_creds(&name, sch_flags) {
                Ok(id) => {
                    if !ph_cred.is_null() {
                        unsafe {
                            (*ph_cred).dw_lower = id as u32;
                            (*ph_cred).dw_upper = 0x5343_4841;
                        }
                    }
                    if !pts_exp.is_null() {
                        unsafe { *pts_exp = i64::MAX };
                    }
                    SEC_E_OK
                }
                Err(e) => e,
            }
        }
        "FreeCredentialsHandle" => {
            let ph = a(0) as usize as *mut SecHandle32;
            if ph.is_null() {
                SEC_E_INVALID_HANDLE
            } else {
                core_free_creds(unsafe { (*ph).dw_lower as u64 })
            }
        }
        "InitializeSecurityContextA" | "InitializeSecurityContextW" => {
            let wide = sym.ends_with('W');
            let cred_id = if a(0) != 0 {
                unsafe { (*(a(0) as usize as *const SecHandle32)).dw_lower as u64 }
            } else {
                0
            };
            let existing = if a(1) != 0 {
                unsafe { (*(a(1) as usize as *const SecHandle32)).dw_lower as u64 }
            } else {
                0
            };
            let target = if a(2) == 0 {
                String::new()
            } else if wide {
                read_wide_cstr(a(2) as usize as *const u16, 512)
            } else {
                unsafe { read_ansi_cstr(a(2) as usize as *const u8, 512) }
            };
            let f_ctx_req = a(3);
            let p_in = a(6);
            let ph_new = a(8) as usize as *mut SecHandle32;
            let p_out = a(9);
            let pf_attr = a(10) as usize as *mut u32;
            let pts_exp = a(11) as usize as *mut i64;
            let mut in_v = unsafe { read_bufs32(p_in) };
            let mut out_v = unsafe { read_bufs32(p_out) };
            let (st, new_id, attr) = core_init_sec_ctx(
                cred_id, existing, &target, f_ctx_req, &mut in_v, &mut out_v, true,
            );
            unsafe {
                write_bufs32(p_in, &in_v);
                write_bufs32(p_out, &out_v);
                if !ph_new.is_null() && new_id != 0 {
                    (*ph_new).dw_lower = new_id as u32;
                    (*ph_new).dw_upper = 0x5343_4843;
                }
                if !pf_attr.is_null() {
                    *pf_attr = attr;
                }
                if !pts_exp.is_null() {
                    *pts_exp = i64::MAX;
                }
            }
            st
        }
        "DeleteSecurityContext" => {
            let ph = a(0) as usize as *mut SecHandle32;
            if ph.is_null() {
                SEC_E_INVALID_HANDLE
            } else {
                core_delete_ctx(unsafe { (*ph).dw_lower as u64 })
            }
        }
        "ApplyControlToken" => {
            let ph = a(0) as usize as *mut SecHandle32;
            if ph.is_null() {
                SEC_E_INVALID_HANDLE
            } else {
                let v = unsafe { read_bufs32(a(1)) };
                core_apply_control_token(unsafe { (*ph).dw_lower as u64 }, &v)
            }
        }
        "QueryContextAttributesA"
        | "QueryContextAttributesW"
        | "QueryContextAttributesExA"
        | "QueryContextAttributesExW" => {
            let ph = a(0) as usize as *mut SecHandle32;
            if ph.is_null() {
                SEC_E_INVALID_HANDLE
            } else {
                core_query_ctx_attr(
                    unsafe { (*ph).dw_lower as u64 },
                    a(1),
                    a(2) as usize as *mut u8,
                    true,
                )
            }
        }
        "EncryptMessage" => {
            let ph = a(0) as usize as *mut SecHandle32;
            if ph.is_null() {
                SEC_E_INVALID_HANDLE
            } else {
                let mut v = unsafe { read_bufs32(a(2)) };
                let st = core_encrypt_message(unsafe { (*ph).dw_lower as u64 }, &mut v);
                unsafe { write_bufs32(a(2), &v) };
                st
            }
        }
        "DecryptMessage" => {
            let ph = a(0) as usize as *mut SecHandle32;
            if ph.is_null() {
                SEC_E_INVALID_HANDLE
            } else {
                let mut v = unsafe { read_bufs32(a(1)) };
                let st = core_decrypt_message(unsafe { (*ph).dw_lower as u64 }, &mut v);
                unsafe {
                    write_bufs32(a(1), &v);
                    let pf_qop = a(3) as usize as *mut u32;
                    if !pf_qop.is_null() {
                        *pf_qop = 0;
                    }
                }
                st
            }
        }
        "FreeContextBuffer" => free_ctx_buf(a(0) as usize),
        "GetUserNameExA" => core_get_user_name_ex(
            a(0),
            a(1) as usize as *mut u8,
            a(2) as usize as *mut u32,
            false,
        ),
        "GetUserNameExW" => core_get_user_name_ex(
            a(0),
            a(1) as usize as *mut u8,
            a(2) as usize as *mut u32,
            true,
        ),
        "CompleteAuthToken" | "LsaConnectUntrusted" | "LsaDeregisterLogonProcess" => SEC_E_OK,
        _ => {
            if sspi_trace_on() {
                eprintln!("[gbexec-sspi] dispatch_sspicli_32({sym}) -> UNSUPPORTED");
            }
            SEC_E_UNSUPPORTED_FUNCTION
        }
    };
    (res as u32) as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tls_record_prefix_framing() {
        assert_eq!(tls_complete_prefix(&[]), (0, 0));
        assert_eq!(tls_complete_prefix(&[0x16, 0x03, 0x03]), (0, 2));
        // 1 record header declaring 10 bytes, only 4 payload bytes present
        let partial = [0x16, 0x03, 0x03, 0x00, 0x0A, 1, 2, 3, 4];
        assert_eq!(tls_complete_prefix(&partial), (0, 6));
        // 2 complete records (5+3=8B, 5+2=7B) + partial 3rd record (header says 10B, 1B present)
        let mut multi = Vec::new();
        multi.extend_from_slice(&[0x16, 0x03, 0x03, 0x00, 0x03, 1, 2, 3]);
        multi.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x02, 4, 5]);
        multi.extend_from_slice(&[0x17, 0x03, 0x03, 0x00, 0x0A, 9]);
        assert_eq!(tls_complete_prefix(&multi), (15, 0));
        assert_eq!(tls_complete_prefix(&multi[15..]), (0, 9));
        // Exact complete records -> missing = 0
        assert_eq!(tls_complete_prefix(&multi[..15]), (15, 0));
    }

    #[test]
    fn schannel_auth_flags_v4_and_v5_offsets() {
        let mut cred64 = [0u8; 0x60];
        cred64[0..4].copy_from_slice(&4u32.to_le_bytes());
        cred64[0x48..0x4C].copy_from_slice(&0x1a18u32.to_le_bytes());
        assert_eq!(
            unsafe { parse_schannel_auth_flags(cred64.as_ptr(), false) },
            0x1a18
        );

        let mut cred32 = [0u8; 0x40];
        cred32[0..4].copy_from_slice(&4u32.to_le_bytes());
        cred32[0x30..0x34].copy_from_slice(&SCH_CRED_MANUAL_CRED_VALIDATION.to_le_bytes());
        assert_eq!(
            unsafe { parse_schannel_auth_flags(cred32.as_ptr(), true) },
            SCH_CRED_MANUAL_CRED_VALIDATION
        );

        let mut v5_64 = [0u8; 0x40];
        v5_64[0..4].copy_from_slice(&5u32.to_le_bytes());
        v5_64[0x34..0x38].copy_from_slice(&0x0018u32.to_le_bytes());
        assert_eq!(
            unsafe { parse_schannel_auth_flags(v5_64.as_ptr(), false) },
            0x0018
        );
    }

    #[test]
    fn schannel_pkg_matching_and_arg_bytes() {
        assert!(is_schannel_pkg(
            "Microsoft Unified Security Protocol Provider"
        ));
        assert!(is_schannel_pkg("Schannel"));
        assert!(!is_schannel_pkg("Negotiate"));
        assert_eq!(
            sspicli_stdcall_arg_bytes("InitializeSecurityContextW"),
            Some(48)
        );
        assert_eq!(
            sspicli_stdcall_arg_bytes("AcquireCredentialsHandleW"),
            Some(36)
        );
        assert_eq!(sspicli_stdcall_arg_bytes("EncryptMessage"), Some(16));
        assert_eq!(sspicli_stdcall_arg_bytes("GetUserNameExW"), Some(12));
    }
}
