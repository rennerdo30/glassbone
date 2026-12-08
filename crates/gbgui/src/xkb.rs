//! Keyboard layout handling through a runtime-loaded `libxkbcommon.so.0`
//! (`dlopen`, no build-time dependency), so typing follows the user's real
//! KDE layout (QWERTZ, AZERTY, dead keys, AltGr). Falls back to a US evdev map
//! when the library is missing.

use crate::sys;
use crate::{log_info, log_warn};
use core::ffi::{c_char, c_int, c_void};

/// evdev keycodes are offset by 8 in the XKB keycode space.
const EVDEV_OFFSET: u32 = 8;
const XKB_KEYMAP_FORMAT_TEXT_V1: c_int = 1;
const XKB_STATE_MODS_EFFECTIVE: c_int = 1 << 3;

pub mod keysym {
    pub const BACKSPACE: u32 = 0xff08;
    pub const TAB: u32 = 0xff09;
    pub const RETURN: u32 = 0xff0d;
    pub const ESCAPE: u32 = 0xff1b;
    pub const HOME: u32 = 0xff50;
    pub const LEFT: u32 = 0xff51;
    pub const UP: u32 = 0xff52;
    pub const RIGHT: u32 = 0xff53;
    pub const DOWN: u32 = 0xff54;
    pub const PAGE_UP: u32 = 0xff55;
    pub const PAGE_DOWN: u32 = 0xff56;
    pub const END: u32 = 0xff57;
    pub const KP_ENTER: u32 = 0xff8d;
    pub const DELETE: u32 = 0xffff;
    pub const ISO_LEFT_TAB: u32 = 0xfe20;
    pub const F5: u32 = 0xffc2;
}

type CtxNew = unsafe extern "C" fn(c_int) -> *mut c_void;
type KeymapNewFromString =
    unsafe extern "C" fn(*mut c_void, *const c_char, c_int, c_int) -> *mut c_void;
type KeymapUnref = unsafe extern "C" fn(*mut c_void);
type StateNew = unsafe extern "C" fn(*mut c_void) -> *mut c_void;
type StateUnref = unsafe extern "C" fn(*mut c_void);
type StateUpdateMask = unsafe extern "C" fn(*mut c_void, u32, u32, u32, u32, u32, u32) -> c_int;
type StateKeyGetOneSym = unsafe extern "C" fn(*mut c_void, u32) -> u32;
type StateKeyGetUtf8 = unsafe extern "C" fn(*mut c_void, u32, *mut c_char, usize) -> c_int;
type StateModNameIsActive = unsafe extern "C" fn(*mut c_void, *const c_char, c_int) -> c_int;

struct Api {
    ctx: *mut c_void,
    keymap_new: KeymapNewFromString,
    keymap_unref: KeymapUnref,
    state_new: StateNew,
    state_unref: StateUnref,
    update_mask: StateUpdateMask,
    get_one_sym: StateKeyGetOneSym,
    get_utf8: StateKeyGetUtf8,
    mod_active: StateModNameIsActive,
}

/// Result of translating one key press.
pub struct KeyInfo {
    pub sym: u32,
    pub text: String,
    pub ctrl: bool,
    pub shift: bool,
}

pub struct Keyboard {
    api: Option<Api>,
    keymap: *mut c_void,
    state: *mut c_void,
    fallback_shift: bool,
    fallback_ctrl: bool,
}

impl Keyboard {
    pub fn new() -> Keyboard {
        let api = unsafe { load_api() };
        if api.is_none() {
            log_warn!("libxkbcommon not available; using built-in US keyboard map");
        }
        Keyboard {
            api,
            keymap: core::ptr::null_mut(),
            state: core::ptr::null_mut(),
            fallback_shift: false,
            fallback_ctrl: false,
        }
    }

    /// Install the compositor's keymap (fd from `wl_keyboard.keymap`). Takes ownership of `fd`.
    pub fn set_keymap(&mut self, fd: i32, size: u32) {
        let Some(api) = &self.api else {
            unsafe { sys::close(fd) };
            return;
        };
        let len = size as usize;
        let p = unsafe {
            sys::mmap(
                core::ptr::null_mut(),
                len,
                sys::PROT_READ,
                sys::MAP_PRIVATE,
                fd,
                0,
            )
        };
        unsafe { sys::close(fd) };
        if p == sys::map_failed() {
            log_warn!("keymap mmap failed");
            return;
        }
        let km =
            unsafe { (api.keymap_new)(api.ctx, p as *const c_char, XKB_KEYMAP_FORMAT_TEXT_V1, 0) };
        unsafe { sys::munmap(p, len) };
        if km.is_null() {
            log_warn!("xkb_keymap_new_from_string failed");
            return;
        }
        let st = unsafe { (api.state_new)(km) };
        if st.is_null() {
            unsafe { (api.keymap_unref)(km) };
            return;
        }
        self.release();
        self.keymap = km;
        self.state = st;
        log_info!("keyboard: xkb keymap installed ({size} bytes)");
    }

    fn release(&mut self) {
        if let Some(api) = &self.api {
            if !self.state.is_null() {
                unsafe { (api.state_unref)(self.state) };
            }
            if !self.keymap.is_null() {
                unsafe { (api.keymap_unref)(self.keymap) };
            }
        }
        self.state = core::ptr::null_mut();
        self.keymap = core::ptr::null_mut();
    }

    pub fn update_modifiers(&mut self, depressed: u32, latched: u32, locked: u32, group: u32) {
        // Shift = bit 0, Control = bit 2 in the standard XKB modifier map; only
        // used by the fallback path when no keymap is loaded.
        self.fallback_shift = depressed & 1 != 0;
        self.fallback_ctrl = depressed & 4 != 0;
        if let Some(api) = &self.api
            && !self.state.is_null()
        {
            unsafe { (api.update_mask)(self.state, depressed, latched, locked, 0, 0, group) };
        }
    }

    pub fn translate(&self, evdev_key: u32) -> KeyInfo {
        if let Some(api) = &self.api
            && !self.state.is_null()
        {
            let code = evdev_key + EVDEV_OFFSET;
            let sym = unsafe { (api.get_one_sym)(self.state, code) };
            let mut buf = [0 as c_char; 64];
            let n = unsafe { (api.get_utf8)(self.state, code, buf.as_mut_ptr(), buf.len()) };
            let bytes: Vec<u8> = buf[..(n.max(0) as usize).min(buf.len() - 1)]
                .iter()
                .map(|&c| c as u8)
                .collect();
            let text = String::from_utf8_lossy(&bytes).into_owned();
            let ctrl = unsafe {
                (api.mod_active)(self.state, c"Control".as_ptr(), XKB_STATE_MODS_EFFECTIVE)
            } > 0;
            let shift = unsafe {
                (api.mod_active)(self.state, c"Shift".as_ptr(), XKB_STATE_MODS_EFFECTIVE)
            } > 0;
            return KeyInfo {
                sym,
                text,
                ctrl,
                shift,
            };
        }
        fallback_translate(evdev_key, self.fallback_shift, self.fallback_ctrl)
    }
}

impl Drop for Keyboard {
    fn drop(&mut self) {
        self.release();
    }
}

unsafe fn load_api() -> Option<Api> {
    let h = unsafe { sys::dlopen(c"libxkbcommon.so.0".as_ptr(), sys::RTLD_NOW) };
    if h.is_null() {
        return None;
    }
    unsafe {
        let ctx_new: CtxNew = sys::sym(h, c"xkb_context_new")?;
        let ctx = ctx_new(0);
        if ctx.is_null() {
            return None;
        }
        Some(Api {
            ctx,
            keymap_new: sys::sym(h, c"xkb_keymap_new_from_string")?,
            keymap_unref: sys::sym(h, c"xkb_keymap_unref")?,
            state_new: sys::sym(h, c"xkb_state_new")?,
            state_unref: sys::sym(h, c"xkb_state_unref")?,
            update_mask: sys::sym(h, c"xkb_state_update_mask")?,
            get_one_sym: sys::sym(h, c"xkb_state_key_get_one_sym")?,
            get_utf8: sys::sym(h, c"xkb_state_key_get_utf8")?,
            mod_active: sys::sym(h, c"xkb_state_mod_name_is_active")?,
        })
    }
}

/// US-layout evdev fallback.
fn fallback_translate(key: u32, shift: bool, ctrl: bool) -> KeyInfo {
    const ROW_NUM: &[u8] = b"1234567890-=";
    const ROW_NUM_S: &[u8] = b"!@#$%^&*()_+";
    const ROW_Q: &[u8] = b"qwertyuiop[]";
    const ROW_Q_S: &[u8] = b"QWERTYUIOP{}";
    const ROW_A: &[u8] = b"asdfghjkl;'`";
    const ROW_A_S: &[u8] = b"ASDFGHJKL:\"~";
    const ROW_Z: &[u8] = b"\\zxcvbnm,./";
    const ROW_Z_S: &[u8] = b"|ZXCVBNM<>?";
    let ch: Option<u8> = match key {
        2..=13 => Some(if shift { ROW_NUM_S } else { ROW_NUM }[(key - 2) as usize]),
        16..=27 => Some(if shift { ROW_Q_S } else { ROW_Q }[(key - 16) as usize]),
        30..=41 => Some(if shift { ROW_A_S } else { ROW_A }[(key - 30) as usize]),
        43..=53 => Some(if shift { ROW_Z_S } else { ROW_Z }[(key - 43) as usize]),
        57 => Some(b' '),
        _ => None,
    };
    let sym = match key {
        1 => keysym::ESCAPE,
        14 => keysym::BACKSPACE,
        15 => keysym::TAB,
        28 => keysym::RETURN,
        96 => keysym::KP_ENTER,
        102 => keysym::HOME,
        103 => keysym::UP,
        104 => keysym::PAGE_UP,
        105 => keysym::LEFT,
        106 => keysym::RIGHT,
        107 => keysym::END,
        108 => keysym::DOWN,
        109 => keysym::PAGE_DOWN,
        111 => keysym::DELETE,
        63 => keysym::F5,
        _ => ch.map_or(0, |c| c.to_ascii_lowercase() as u32),
    };
    let text = if ctrl {
        String::new()
    } else {
        ch.map(|c| (c as char).to_string()).unwrap_or_default()
    };
    KeyInfo {
        sym,
        text,
        ctrl,
        shift,
    }
}
