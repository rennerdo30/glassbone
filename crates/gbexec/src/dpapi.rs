//! Clean-room Windows `dpapi.dll` (LSASS DPAPI RPC boundary) bridge.
//!
//! Keeps unmodified Windows 11 `crypt32.dll` (X.509, TLS, Authenticode, `WINTRUST`)
//! completely untouched and bridges only the thin 7-export `dpapi.dll` RPC client
//! (`CryptProtectDataNoUI`, `CryptUnprotectDataNoUI`, `CryptProtectMemory`,
//! `CryptUnprotectMemory`, `CryptUpdateProtectedState`) to a per-user authenticated
//! local store (`SHA-256-CTR + HMAC-SHA256`) backed by `${XDG_STATE_HOME}/glassbone/dpapi.key`.
//! Output buffers are allocated from the real Windows `PEB->ProcessHeap` via
//! `ntdll!RtlAllocateHeap` so callers' `LocalFree()` works natively.

use crate::runtime::SudGuard;
use core::ffi::c_void;
use core::ptr;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::sync::OnceLock;

const DPAPI_HDR_LEN: usize = 0x34;
const MAGIC: &[u8; 8] = b"GBDPAPI1";
const SALT_LEN: usize = 16;
const TAG_LEN: usize = 32;

/// Standard 52-byte Windows DPAPI envelope header validated by unmodified Windows 11
/// `crypt32.dll!CryptUnprotectData` before dispatching to `dpapi.dll!CryptUnprotectDataNoUI`:
/// - `+0x00`: version = 1
/// - `+0x04`: DPAPI provider GUID `{DF9D8CD0-1501-11D1-8C7A-00C04FC297EB}`
/// - `+0x14`: master-key version (1) + zeroed 16-byte GUID slot
/// - `+0x28`: `dwFlags = 0` (no UI prompt flags)
/// - `+0x2C`: `cbDescription = 2` (1 NUL UTF-16LE wchar at `+0x30`)
/// - `+0x30`: `u16(0)` + 2 zero pad bytes
const DPAPI_ENVELOPE_HDR: [u8; DPAPI_HDR_LEN] = [
    0x01, 0x00, 0x00, 0x00, // +0x00: dwVersion = 1
    0xD0, 0x8C, 0x9D, 0xDF, 0x01, 0x15, 0xD1, 0x11, 0x8C, 0x7A, 0x00, 0xC0, 0x4F, 0xC2, 0x97,
    0xEB, // +0x04: guidProvider
    0x01, 0x00, 0x00, 0x00, // +0x14: dwMasterKeyVersion = 1
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, // +0x18: guidMasterKey
    0x00, 0x00, 0x00, 0x00, // +0x28: dwFlags = 0
    0x02, 0x00, 0x00, 0x00, // +0x2C: cbDescription = 2 (NUL wchar)
    0x00, 0x00, 0x00, 0x00, // +0x30: L"\0" + pad
];

fn protect_blob_bytes(plain: &[u8], descr_bytes: &[u8], entropy: &[u8]) -> Vec<u8> {
    let mut salt = [0u8; SALT_LEN];
    read_urandom(&mut salt);

    let mut payload = Vec::with_capacity(4 + descr_bytes.len() + plain.len());
    payload.extend_from_slice(&(descr_bytes.len() as u32).to_le_bytes());
    payload.extend_from_slice(descr_bytes);
    payload.extend_from_slice(plain);

    let key = master_key();
    xor_keystream(key, &salt, entropy, &mut payload);
    let tag = hmac_sha256(key, &[b"mac", MAGIC, &salt, entropy, &payload]);

    let mut out_vec =
        Vec::with_capacity(DPAPI_HDR_LEN + MAGIC.len() + SALT_LEN + TAG_LEN + payload.len());
    out_vec.extend_from_slice(&DPAPI_ENVELOPE_HDR);
    out_vec.extend_from_slice(MAGIC);
    out_vec.extend_from_slice(&salt);
    out_vec.extend_from_slice(&tag);
    out_vec.extend_from_slice(&payload);
    out_vec
}

fn unprotect_blob_bytes(blob: &[u8], entropy: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let body = if blob.len() >= DPAPI_HDR_LEN + MAGIC.len()
        && &blob[DPAPI_HDR_LEN..DPAPI_HDR_LEN + MAGIC.len()] == MAGIC
    {
        &blob[DPAPI_HDR_LEN..]
    } else if blob.len() >= MAGIC.len() && &blob[..MAGIC.len()] == MAGIC {
        blob
    } else {
        return None;
    };
    let hdr_len = MAGIC.len() + SALT_LEN + TAG_LEN;
    if body.len() < hdr_len + 4 {
        return None;
    }
    let salt = &body[MAGIC.len()..MAGIC.len() + SALT_LEN];
    let want_tag = &body[MAGIC.len() + SALT_LEN..hdr_len];
    let ciphertext = &body[hdr_len..];

    let key = master_key();
    let got_tag = hmac_sha256(key, &[b"mac", MAGIC, salt, entropy, ciphertext]);
    let mut diff = 0u8;
    for (a, b) in want_tag.iter().zip(got_tag.iter()) {
        diff |= a ^ b;
    }
    if diff != 0 {
        return None;
    }

    let mut payload = ciphertext.to_vec();
    xor_keystream(key, salt, entropy, &mut payload);
    if payload.len() < 4 {
        return None;
    }
    let descr_len = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]) as usize;
    if 4 + descr_len > payload.len() {
        return None;
    }
    let descr_bytes = payload[4..4 + descr_len].to_vec();
    let plain = payload[4 + descr_len..].to_vec();
    Some((descr_bytes, plain))
}

#[repr(C)]
struct DataBlob {
    cb_data: u32,
    _pad: u32,
    pb_data: *mut u8,
}

#[repr(C)]
struct DataBlob32 {
    cb_data: u32,
    pb_data: u32,
}

/* ---------------- Pure-Rust Zero-Dep SHA-256 + HMAC-SHA256 ---------------- */

const K256: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

struct Sha256 {
    h: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Sha256 {
    fn new() -> Self {
        Self {
            h: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K256[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (dst, add) in self.h.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *dst = dst.wrapping_add(add);
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let blk = self.buf;
                self.compress(&blk);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let blk: [u8; 64] = data[..64].try_into().unwrap();
            self.compress(&blk);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        let bits = self.total_len.wrapping_mul(8);
        self.update(&[0x80]);
        if self.buf_len > 56 {
            let zeros = [0u8; 64];
            let pad = 64 - self.buf_len;
            self.update(&zeros[..pad]);
        }
        let zeros = [0u8; 56];
        let pad = 56 - self.buf_len;
        if pad > 0 {
            self.update(&zeros[..pad]);
        }
        self.buf[56..64].copy_from_slice(&bits.to_be_bytes());
        let blk = self.buf;
        self.compress(&blk);
        let mut out = [0u8; 32];
        for (i, &w) in self.h.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
        }
        out
    }
}

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        let mut h = Sha256::new();
        h.update(key);
        k[..32].copy_from_slice(&h.finalize());
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut inner = Sha256::new();
    inner.update(&ipad);
    for p in parts {
        inner.update(p);
    }
    let ih = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(&ih);
    outer.finalize()
}

fn xor_keystream(key: &[u8; 32], salt: &[u8], entropy: &[u8], data: &mut [u8]) {
    let mut ctr = 0u32;
    for chunk in data.chunks_mut(32) {
        let ks = hmac_sha256(key, &[b"enc", salt, entropy, &ctr.to_le_bytes()]);
        for (b, k) in chunk.iter_mut().zip(ks.iter()) {
            *b ^= *k;
        }
        ctr = ctr.wrapping_add(1);
    }
}

fn read_urandom(out: &mut [u8]) {
    if let Ok(mut f) = OpenOptions::new().read(true).open("/dev/urandom")
        && f.read_exact(out).is_ok()
    {
        return;
    }
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    for b in out.iter_mut() {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        *b = (seed >> 33) as u8;
    }
}

fn dpapi_key_path() -> PathBuf {
    let base = std::env::var("XDG_STATE_HOME")
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var("HOME")
                .ok()
                .filter(|s| !s.is_empty())
                .map(|h| PathBuf::from(h).join(".local/state"))
        })
        .unwrap_or_else(|| PathBuf::from("/tmp"));
    base.join("glassbone").join("dpapi.key")
}

fn master_key() -> &'static [u8; 32] {
    static KEY: OnceLock<[u8; 32]> = OnceLock::new();
    KEY.get_or_init(|| {
        let p = dpapi_key_path();
        if let Ok(bytes) = fs::read(&p)
            && bytes.len() == 32
        {
            let mut k = [0u8; 32];
            k.copy_from_slice(&bytes);
            return k;
        }
        let mut k = [0u8; 32];
        read_urandom(&mut k);
        if let Some(parent) = p.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let tmp = p.with_extension("key.tmp");
        if let Ok(mut f) = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
            && f.write_all(&k).is_ok()
        {
            let _ = fs::rename(&tmp, &p);
        }
        k
    })
}

unsafe fn read_blob(p: *const DataBlob) -> Option<&'static [u8]> {
    if p.is_null() {
        return None;
    }
    let b = unsafe { &*p };
    if b.cb_data == 0 {
        return Some(&[]);
    }
    if b.pb_data.is_null() || b.cb_data > (64 << 20) {
        return None;
    }
    Some(unsafe { core::slice::from_raw_parts(b.pb_data, b.cb_data as usize) })
}

fn alloc_local_copy(bytes: &[u8]) -> *mut u8 {
    let len = bytes.len().max(1);
    let ptr = crate::alloc_win_process_heap(len);
    if !ptr.is_null() && !bytes.is_empty() {
        unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, bytes.len()) };
    }
    ptr
}

/* ---------------- Win64 `dpapi.dll` Entrypoints ---------------- */

unsafe extern "win64" fn dpapi_protect_data_no_ui(
    p_data_in: *const DataBlob,
    sz_data_descr: *const u16,
    p_opt_entropy: *const DataBlob,
    _pv_reserved: *mut c_void,
    _p_prompt: *mut c_void,
    _dw_flags: u32,
    _pb_opt_pwd: *const u8,
    _cb_opt_pwd: u32,
    p_data_out: *mut DataBlob,
) -> i32 {
    let _g = SudGuard::enter();
    let Some(plain) = (unsafe { read_blob(p_data_in) }) else {
        return 0;
    };
    if p_data_out.is_null() {
        return 0;
    }
    let entropy = unsafe { read_blob(p_opt_entropy) }.unwrap_or(&[]);

    // Optional UTF-16LE description string
    let mut descr_bytes = Vec::new();
    if !sz_data_descr.is_null() {
        let mut i = 0usize;
        while i < 4096 {
            let u = unsafe { *sz_data_descr.add(i) };
            descr_bytes.extend_from_slice(&u.to_le_bytes());
            i += 1;
            if u == 0 {
                break;
            }
        }
    }

    let out_vec = protect_blob_bytes(plain, &descr_bytes, entropy);
    let out_ptr = alloc_local_copy(&out_vec);
    if out_ptr.is_null() {
        return 0;
    }
    unsafe {
        (*p_data_out).cb_data = out_vec.len() as u32;
        (*p_data_out).pb_data = out_ptr;
    }
    1
}

unsafe extern "win64" fn dpapi_unprotect_data_no_ui(
    p_data_in: *const DataBlob,
    ppsz_data_descr: *mut *mut u16,
    p_opt_entropy: *const DataBlob,
    _pv_reserved: *mut c_void,
    _p_prompt: *mut c_void,
    _dw_flags: u32,
    _pb_opt_pwd: *const u8,
    _cb_opt_pwd: u32,
    p_data_out: *mut DataBlob,
) -> i32 {
    let _g = SudGuard::enter();
    let Some(blob) = (unsafe { read_blob(p_data_in) }) else {
        return 0;
    };
    if p_data_out.is_null() {
        return 0;
    }
    let entropy = unsafe { read_blob(p_opt_entropy) }.unwrap_or(&[]);
    let Some((descr_bytes, plain)) = unprotect_blob_bytes(blob, entropy) else {
        return 0;
    };

    if !ppsz_data_descr.is_null() {
        if descr_bytes.len() >= 2 {
            let dp = alloc_local_copy(&descr_bytes) as *mut u16;
            unsafe { *ppsz_data_descr = dp };
        } else {
            let empty = alloc_local_copy(&[0u8, 0u8]) as *mut u16;
            unsafe { *ppsz_data_descr = empty };
        }
    }

    let out_ptr = alloc_local_copy(&plain);
    if out_ptr.is_null() {
        return 0;
    }
    unsafe {
        (*p_data_out).cb_data = plain.len() as u32;
        (*p_data_out).pb_data = out_ptr;
    }
    1
}

unsafe extern "win64" fn dpapi_protect_memory(
    p_data: *mut u8,
    cb_data: u32,
    _dw_flags: u32,
) -> i32 {
    let _g = SudGuard::enter();
    if p_data.is_null() || cb_data == 0 || cb_data > (64 << 20) {
        return 0;
    }
    let slice = unsafe { core::slice::from_raw_parts_mut(p_data, cb_data as usize) };
    xor_keystream(master_key(), b"mem-protect-salt", b"", slice);
    1
}

unsafe extern "win64" fn dpapi_update_protected_state(
    _p_old_sid: *const c_void,
    _p_old_pwd: *const u16,
    _dw_flags: u32,
    _pc_success: *mut u32,
    _pc_fail: *mut u32,
) -> i32 {
    let _g = SudGuard::enter();
    1
}

pub fn resolve_dpapi_shim(dll: &str, sym: &str) -> Option<u64> {
    if !dll.eq_ignore_ascii_case("dpapi.dll") {
        return None;
    }
    let addr: usize = match sym {
        "CryptProtectDataNoUI" => dpapi_protect_data_no_ui as *const () as usize,
        "CryptUnprotectDataNoUI" => dpapi_unprotect_data_no_ui as *const () as usize,
        "CryptProtectMemory" | "CryptUnprotectMemory" => dpapi_protect_memory as *const () as usize,
        "CryptUpdateProtectedState" => dpapi_update_protected_state as *const () as usize,
        _ => return None,
    };
    Some(addr as u64)
}

/* ---------------- Win32 (WoW64 PE32) `dpapi.dll` Dispatcher ---------------- */

unsafe fn read_blob32(addr: u32) -> Option<&'static [u8]> {
    if addr == 0 {
        return None;
    }
    let b = unsafe { &*(addr as usize as *const DataBlob32) };
    if b.cb_data == 0 {
        return Some(&[]);
    }
    if b.pb_data == 0 || b.cb_data > (64 << 20) {
        return None;
    }
    Some(unsafe {
        core::slice::from_raw_parts(b.pb_data as usize as *const u8, b.cb_data as usize)
    })
}

fn alloc_local32_copy(bytes: &[u8]) -> u32 {
    let len = bytes.len().max(1);
    let ptr32 = crate::alloc_win32_process_heap(len);
    if ptr32 != 0 && !bytes.is_empty() {
        unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), ptr32 as usize as *mut u8, bytes.len()) };
    }
    ptr32
}

pub unsafe fn dispatch_dpapi_32(sym: &str, args: *const u32) -> u64 {
    let a = |i: usize| -> u32 { unsafe { *args.add(i) } };
    match sym {
        "CryptProtectDataNoUI" => {
            let p_in = a(0);
            let sz_descr = a(1);
            let p_ent = a(2);
            let p_out = a(8);
            let Some(plain) = (unsafe { read_blob32(p_in) }) else {
                return 0;
            };
            if p_out == 0 {
                return 0;
            }
            let entropy = unsafe { read_blob32(p_ent) }.unwrap_or(&[]);
            let mut descr_bytes = Vec::new();
            if sz_descr != 0 {
                let p = sz_descr as usize as *const u16;
                let mut i = 0usize;
                while i < 4096 {
                    let u = unsafe { *p.add(i) };
                    descr_bytes.extend_from_slice(&u.to_le_bytes());
                    i += 1;
                    if u == 0 {
                        break;
                    }
                }
            }
            let out_vec = protect_blob_bytes(plain, &descr_bytes, entropy);
            let out_ptr = alloc_local32_copy(&out_vec);
            if out_ptr == 0 {
                return 0;
            }
            let dst = p_out as usize as *mut DataBlob32;
            unsafe {
                (*dst).cb_data = out_vec.len() as u32;
                (*dst).pb_data = out_ptr;
            }
            1
        }
        "CryptUnprotectDataNoUI" => {
            let p_in = a(0);
            let ppsz_descr = a(1);
            let p_ent = a(2);
            let p_out = a(8);
            let Some(blob) = (unsafe { read_blob32(p_in) }) else {
                return 0;
            };
            if p_out == 0 {
                return 0;
            }
            let entropy = unsafe { read_blob32(p_ent) }.unwrap_or(&[]);
            let Some((descr_bytes, plain)) = unprotect_blob_bytes(blob, entropy) else {
                return 0;
            };
            if ppsz_descr != 0 {
                let dp = if descr_bytes.len() >= 2 {
                    alloc_local32_copy(&descr_bytes)
                } else {
                    alloc_local32_copy(&[0u8, 0u8])
                };
                unsafe { *(ppsz_descr as usize as *mut u32) = dp };
            }
            let out_ptr = alloc_local32_copy(&plain);
            if out_ptr == 0 {
                return 0;
            }
            let dst = p_out as usize as *mut DataBlob32;
            unsafe {
                (*dst).cb_data = plain.len() as u32;
                (*dst).pb_data = out_ptr;
            }
            1
        }
        "CryptProtectMemory" | "CryptUnprotectMemory" => {
            let p_data = a(0);
            let cb_data = a(1);
            if p_data == 0 || cb_data == 0 || cb_data > (64 << 20) {
                return 0;
            }
            let slice = unsafe {
                core::slice::from_raw_parts_mut(p_data as usize as *mut u8, cb_data as usize)
            };
            xor_keystream(master_key(), b"mem-protect-salt", b"", slice);
            1
        }
        "CryptUpdateProtectedState" => 1,
        _ => 0,
    }
}
