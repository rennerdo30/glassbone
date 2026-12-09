//! Clean-room Windows Core Audio / WASAPI COM provider (`glassbone_audio64.dll`),
//! backed by Linux PipeWire / PulseAudio (`libpulse-simple.so.0` via `dlopen`) with
//! a real-time-paced null-sink fallback when no audio daemon is reachable.
//!
//! Architecture (Rule #5 — preserve unmodified Windows DLLs):
//! Unmodified `combase.dll` resolves `CLSID_MMDeviceEnumerator`
//! (`{BCDE0395-E52F-467C-8E3D-C4579291692E}`) from the registry to
//! `C:\Windows\System32\glassbone_audio64.dll`. `bridge_pe.rs` patches its two
//! COM exports (`DllGetClassObject`, `DllCanUnloadNow`) to this module, exposing
//! authentic Windows SDK COM vtables for:
//!   - `IClassFactory`
//!   - `IMMDeviceEnumerator`
//!   - `IMMDeviceCollection`
//!   - `IMMDevice` & `IMMEndpoint`
//!   - `IPropertyStore`
//!   - `IAudioClient` / `IAudioClient2` / `IAudioClient3`
//!   - `IAudioRenderClient`
//!   - `IAudioClock`
//!   - `ISimpleAudioVolume`
//!   - `IAudioSessionControl`
//!   - `IAudioEndpointVolume`

use crate::runtime::{SudGuard, prctl};
use core::ffi::{c_char, c_int, c_void};
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::collections::VecDeque;
use std::ffi::CString;
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------
// Constants: COM HRESULTs, WASAPI HRESULTs, GUIDs, PropertyKeys, Formats
// ---------------------------------------------------------------------------

const S_OK: i32 = 0;
const S_FALSE: i32 = 1;
const E_NOTIMPL: i32 = 0x8000_4001u32 as i32;
const E_NOINTERFACE: i32 = 0x8000_4002u32 as i32;
const E_POINTER: i32 = 0x8000_4003u32 as i32;
const E_OUTOFMEMORY: i32 = 0x8007_000Eu32 as i32;
const E_INVALIDARG: i32 = 0x8007_0057u32 as i32;
const E_NOTFOUND: i32 = 0x8007_0490u32 as i32;
const CLASS_E_NOAGGREGATION: i32 = 0x8004_0110u32 as i32;
const CLASS_E_CLASSNOTAVAILABLE: i32 = 0x8004_0111u32 as i32;
const STG_E_ACCESSDENIED: i32 = 0x8003_0005u32 as i32;

const AUDCLNT_E_NOT_INITIALIZED: i32 = 0x8889_0001u32 as i32;
const AUDCLNT_E_ALREADY_INITIALIZED: i32 = 0x8889_0002u32 as i32;
const AUDCLNT_E_NOT_STOPPED: i32 = 0x8889_0005u32 as i32;
const AUDCLNT_E_BUFFER_TOO_LARGE: i32 = 0x8889_0006u32 as i32;
const AUDCLNT_E_OUT_OF_ORDER: i32 = 0x8889_0007u32 as i32;
const AUDCLNT_E_UNSUPPORTED_FORMAT: i32 = 0x8889_0008u32 as i32;
const AUDCLNT_E_INVALID_SIZE: i32 = 0x8889_0009u32 as i32;
const AUDCLNT_E_EVENTHANDLE_NOT_EXPECTED: i32 = 0x8889_0011u32 as i32;
const AUDCLNT_E_EVENTHANDLE_NOT_SET: i32 = 0x8889_0014u32 as i32;

const DEVICE_STATE_ACTIVE: u32 = 0x0000_0001;
const E_RENDER: u32 = 0;
const E_CAPTURE: u32 = 1;
const E_ALL: u32 = 2;

const AUDCLNT_SHAREMODE_SHARED: u32 = 0;
const AUDCLNT_SHAREMODE_EXCLUSIVE: u32 = 1;
const AUDCLNT_STREAMFLAGS_EVENTCALLBACK: u32 = 0x0004_0000;
const AUDCLNT_BUFFERFLAGS_SILENT: u32 = 0x0000_0002;
const AUDIOCLOCK_CHARACTERISTIC_FIXED_FREQ: u32 = 0x0000_0001;

const WAVE_FORMAT_PCM: u16 = 0x0001;
const WAVE_FORMAT_IEEE_FLOAT: u16 = 0x0003;
const WAVE_FORMAT_EXTENSIBLE: u16 = 0xFFFE;
const SPEAKER_FRONT_LEFT_RIGHT: u32 = 0x0000_0003;

const DEFAULT_SAMPLE_RATE: u32 = 48_000;
const DEFAULT_CHANNELS: u16 = 2;
const DEFAULT_BITS_PER_SAMPLE: u16 = 32;
const DEFAULT_PERIOD_HNS: i64 = 100_000; // 10 ms in 100ns units
const MIN_PERIOD_HNS: i64 = 30_000; // 3 ms in 100ns units
const DEFAULT_BUFFER_HNS: i64 = 300_000; // 30 ms default buffer

const VT_EMPTY: u16 = 0;
const VT_UI4: u16 = 19;
const VT_LPWSTR: u16 = 31;
const VT_BLOB: u16 = 65;

const DEFAULT_DEVICE_ID: &str = "{0.0.0.00000000}.{11111111-2222-3333-4444-555555555555}";
const DEFAULT_FRIENDLY_NAME: &str = "Speakers (Glassbone PipeWire Audio)";
const DEFAULT_DEVICE_DESC: &str = "Glassbone PipeWire Audio";
const DEFAULT_IFACE_NAME: &str = "PipeWire Audio";

const ENDPOINT_MIN_DB: f32 = -65.25;
const ENDPOINT_MAX_DB: f32 = 0.0;
const ENDPOINT_INC_DB: f32 = 0.03125;

// {00000000-0000-0000-C000-000000000046}
const IID_IUNKNOWN: [u8; 16] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
];
// {00000001-0000-0000-C000-000000000046}
const IID_ICLASSFACTORY: [u8; 16] = [
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
];
// {BCDE0395-E52F-467C-8E3D-C4579291692E}
const CLSID_MMDEVICEENUMERATOR: [u8; 16] = [
    0x95, 0x03, 0xDE, 0xBC, 0x2F, 0xE5, 0x7C, 0x46, 0x8E, 0x3D, 0xC4, 0x57, 0x92, 0x91, 0x69, 0x2E,
];
// {A95664D2-9614-4F35-A746-DE8DB63617E6}
const IID_IMMDEVICEENUMERATOR: [u8; 16] = [
    0xD2, 0x64, 0x56, 0xA9, 0x14, 0x96, 0x35, 0x4F, 0xA7, 0x46, 0xDE, 0x8D, 0xB6, 0x36, 0x17, 0xE6,
];
// {0BD7A1BE-7A1A-44DB-8397-CC5392387B5E}
const IID_IMMDEVICECOLLECTION: [u8; 16] = [
    0xBE, 0xA1, 0xD7, 0x0B, 0x1A, 0x7A, 0xDB, 0x44, 0x83, 0x97, 0xCC, 0x53, 0x92, 0x38, 0x7B, 0x5E,
];
// {D666063F-1587-4E43-81F1-B948E807363F}
const IID_IMMDEVICE: [u8; 16] = [
    0x3F, 0x06, 0x66, 0xD6, 0x87, 0x15, 0x43, 0x4E, 0x81, 0xF1, 0xB9, 0x48, 0xE8, 0x07, 0x36, 0x3F,
];
// {1BE09788-6894-4089-8586-9A2A6C265AC5}
const IID_IMMENDPOINT: [u8; 16] = [
    0x88, 0x97, 0xE0, 0x1B, 0x94, 0x68, 0x89, 0x40, 0x85, 0x86, 0x9A, 0x2A, 0x6C, 0x26, 0x5A, 0xC5,
];
// {886D8EEB-8CF2-4446-8D02-CDBA1DBDCF99}
const IID_IPROPERTYSTORE: [u8; 16] = [
    0xEB, 0x8E, 0x6D, 0x88, 0xF2, 0x8C, 0x46, 0x44, 0x8D, 0x02, 0xCD, 0xBA, 0x1D, 0xBD, 0xCF, 0x99,
];
// {1CB9AD4C-DBFA-4C32-B178-C2F568A703B2}
const IID_IAUDIOCLIENT: [u8; 16] = [
    0x4C, 0xAD, 0xB9, 0x1C, 0xFA, 0xDB, 0x32, 0x4C, 0xB1, 0x78, 0xC2, 0xF5, 0x68, 0xA7, 0x03, 0xB2,
];
// {726778CD-F60A-4EDA-82DE-E47610CD78AA}
const IID_IAUDIOCLIENT2: [u8; 16] = [
    0xCD, 0x78, 0x67, 0x72, 0x0A, 0xF6, 0xDA, 0x4E, 0x82, 0xDE, 0xE4, 0x76, 0x10, 0xCD, 0x78, 0xAA,
];
// {7ED4EE07-8E67-4CD4-8C1A-2B7A5987AD42}
const IID_IAUDIOCLIENT3: [u8; 16] = [
    0x07, 0xEE, 0xD4, 0x7E, 0x67, 0x8E, 0xD4, 0x4C, 0x8C, 0x1A, 0x2B, 0x7A, 0x59, 0x87, 0xAD, 0x42,
];
// {F294ACFC-3146-4483-A7BF-ADDCA7C260E2}
const IID_IAUDIORENDERCLIENT: [u8; 16] = [
    0xFC, 0xAC, 0x94, 0xF2, 0x46, 0x31, 0x83, 0x44, 0xA7, 0xBF, 0xAD, 0xDC, 0xA7, 0xC2, 0x60, 0xE2,
];
// {CD63314F-3FBA-4A1B-812C-EF96358728E7}
const IID_IAUDIOCLOCK: [u8; 16] = [
    0x4F, 0x31, 0x63, 0xCD, 0xBA, 0x3F, 0x1B, 0x4A, 0x81, 0x2C, 0xEF, 0x96, 0x35, 0x87, 0x28, 0xE7,
];
// {87CE5498-68D6-44E5-9215-6DA47EF883D8}
const IID_ISIMPLEAUDIOVOLUME: [u8; 16] = [
    0x98, 0x54, 0xCE, 0x87, 0xD6, 0x68, 0xE5, 0x44, 0x92, 0x15, 0x6D, 0xA4, 0x7E, 0xF8, 0x83, 0xD8,
];
// {F4B1A599-7266-4319-A8CA-E70ACB11E8CD}
const IID_IAUDIOSESSIONCONTROL: [u8; 16] = [
    0x99, 0xA5, 0xB1, 0xF4, 0x66, 0x72, 0x19, 0x43, 0xA8, 0xCA, 0xE7, 0x0A, 0xCB, 0x11, 0xE8, 0xCD,
];
// {5CDF2C82-841E-4546-9722-0CF74078229A}
const IID_IAUDIOENDPOINTVOLUME: [u8; 16] = [
    0x82, 0x2C, 0xDF, 0x5C, 0x1E, 0x84, 0x46, 0x45, 0x97, 0x22, 0x0C, 0xF7, 0x40, 0x78, 0x22, 0x9A,
];

// {00000001-0000-0010-8000-00AA00389B71}
const KSDATAFORMAT_SUBTYPE_PCM: [u8; 16] = [
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71,
];
// {00000003-0000-0010-8000-00AA00389B71}
const KSDATAFORMAT_SUBTYPE_IEEE_FLOAT: [u8; 16] = [
    0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71,
];

// PropertyKey format GUIDs
// {A45C254E-DF1C-4EFD-8020-67D146A850E0}
const FMTID_DEVPKEY_DEVICE: [u8; 16] = [
    0x4E, 0x25, 0x5C, 0xA4, 0x1C, 0xDF, 0xFD, 0x4E, 0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0,
];
// {026E516E-B814-414B-83CD-856D6FEF4822}
const FMTID_DEVPKEY_DEVINTERFACE: [u8; 16] = [
    0x6E, 0x51, 0x6E, 0x02, 0x14, 0xB8, 0x4B, 0x41, 0x83, 0xCD, 0x85, 0x6D, 0x6F, 0xEF, 0x48, 0x22,
];
// {F19F064D-082C-4E27-BC73-6882A1BB8E4C}
const FMTID_AUDIOENGINE_DEVICEFORMAT: [u8; 16] = [
    0x4D, 0x06, 0x9F, 0xF1, 0x2C, 0x08, 0x27, 0x4E, 0xBC, 0x73, 0x68, 0x82, 0xA1, 0xBB, 0x8E, 0x4C,
];
// {E4870E26-3CC5-4CD2-BA46-CA0A9A70ED04}
const FMTID_AUDIOENGINE_OEMFORMAT: [u8; 16] = [
    0x26, 0x0E, 0x87, 0xE4, 0xC5, 0x3C, 0xD2, 0x4C, 0xBA, 0x46, 0xCA, 0x0A, 0x9A, 0x70, 0xED, 0x04,
];
// {1DA5D803-D492-4EDD-8C23-E0C0FFEE7F0E}
const FMTID_AUDIOENDPOINT_FORMFACTOR: [u8; 16] = [
    0x03, 0xD8, 0xA5, 0x1D, 0x92, 0xD4, 0xDD, 0x4E, 0x8C, 0x23, 0xE0, 0xC0, 0xFF, 0xEE, 0x7F, 0x0E,
];

const PR_SET_SYSCALL_USER_DISPATCH: i32 = 59;
const PR_SYS_DISPATCH_OFF: u64 = 0;

// ---------------------------------------------------------------------------
// Trace helper + monotonic 100ns clock
// ---------------------------------------------------------------------------

fn wasapi_trace_on() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| {
        std::env::var("GLASSBONE_WASAPI_TRACE")
            .map(|v| v != "0" && !v.is_empty())
            .unwrap_or(false)
    })
}

fn monotonic_hns() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    let t0 = START.get_or_init(Instant::now);
    let nanos = t0.elapsed().as_nanos();
    (nanos / 100) as u64
}

// ---------------------------------------------------------------------------
// Windows COM / Audio ABI Structs
// ---------------------------------------------------------------------------

#[repr(transparent)]
struct SyncPtr(*const c_void);
unsafe impl Sync for SyncPtr {}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct WaveFormatEx {
    w_format_tag: u16,
    n_channels: u16,
    n_samples_per_sec: u32,
    n_avg_bytes_per_sec: u32,
    n_block_align: u16,
    w_bits_per_sample: u16,
    cb_size: u16,
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct WaveFormatExtensible {
    format: WaveFormatEx,
    w_valid_bits_per_sample: u16,
    dw_channel_mask: u32,
    sub_format: [u8; 16],
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
struct PropertyKey {
    fmtid: [u8; 16],
    pid: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct PropVariant {
    vt: u16,
    w_reserved1: u16,
    w_reserved2: u16,
    w_reserved3: u16,
    val_lo: u64,
    val_hi: u64,
}

#[repr(C)]
struct AudioClientProperties {
    cb_size: u32,
    b_is_offload: i32,
    e_category: u32,
    options: u32,
}

const PROPERTY_KEYS: [PropertyKey; 5] = [
    PropertyKey {
        fmtid: FMTID_DEVPKEY_DEVICE,
        pid: 14, // PKEY_Device_FriendlyName
    },
    PropertyKey {
        fmtid: FMTID_DEVPKEY_DEVICE,
        pid: 2, // PKEY_Device_DeviceDesc
    },
    PropertyKey {
        fmtid: FMTID_DEVPKEY_DEVINTERFACE,
        pid: 2, // PKEY_DeviceInterface_FriendlyName
    },
    PropertyKey {
        fmtid: FMTID_AUDIOENGINE_DEVICEFORMAT,
        pid: 0, // PKEY_AudioEngine_DeviceFormat
    },
    PropertyKey {
        fmtid: FMTID_AUDIOENDPOINT_FORMFACTOR,
        pid: 0, // PKEY_AudioEndpoint_FormFactor
    },
];

// ---------------------------------------------------------------------------
// Process-heap allocation helpers (compatible with combase/ole32 CoTaskMemFree)
// ---------------------------------------------------------------------------

fn alloc_com_bytes(size: usize) -> *mut u8 {
    crate::alloc_win_process_heap(size.max(1))
}

fn alloc_com_wide_str(s: &str) -> *mut u16 {
    let units: Vec<u16> = s.encode_utf16().chain(core::iter::once(0)).collect();
    let byte_len = units.len() * 2;
    let ptr = alloc_com_bytes(byte_len) as *mut u16;
    if !ptr.is_null() {
        unsafe {
            ptr::copy_nonoverlapping(units.as_ptr(), ptr, units.len());
        }
    }
    ptr
}

fn default_mix_format_struct() -> WaveFormatExtensible {
    let block_align = DEFAULT_CHANNELS * (DEFAULT_BITS_PER_SAMPLE / 8);
    WaveFormatExtensible {
        format: WaveFormatEx {
            w_format_tag: WAVE_FORMAT_EXTENSIBLE,
            n_channels: DEFAULT_CHANNELS,
            n_samples_per_sec: DEFAULT_SAMPLE_RATE,
            n_avg_bytes_per_sec: DEFAULT_SAMPLE_RATE * u32::from(block_align),
            n_block_align: block_align,
            w_bits_per_sample: DEFAULT_BITS_PER_SAMPLE,
            cb_size: 22,
        },
        w_valid_bits_per_sample: DEFAULT_BITS_PER_SAMPLE,
        dw_channel_mask: SPEAKER_FRONT_LEFT_RIGHT,
        sub_format: KSDATAFORMAT_SUBTYPE_IEEE_FLOAT,
    }
}

fn alloc_default_mix_format() -> *mut WaveFormatEx {
    let wf = default_mix_format_struct();
    let sz = core::mem::size_of::<WaveFormatExtensible>();
    let mem = alloc_com_bytes(sz);
    if mem.is_null() {
        return ptr::null_mut();
    }
    unsafe {
        ptr::write_unaligned(mem as *mut WaveFormatExtensible, wf);
    }
    mem as *mut WaveFormatEx
}

fn read_wide_string(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut units = Vec::new();
    for i in 0..1024usize {
        let u = unsafe { *p.add(i) };
        if u == 0 {
            break;
        }
        units.push(u);
    }
    String::from_utf16_lossy(&units)
}

// ---------------------------------------------------------------------------
// Dynamic PipeWire / PulseAudio (`libpulse-simple.so.0`) Backend
// ---------------------------------------------------------------------------

const RTLD_LAZY: c_int = 1;
const PA_STREAM_PLAYBACK: c_int = 1;

const PA_SAMPLE_U8: i32 = 0;
const PA_SAMPLE_S16LE: i32 = 3;
const PA_SAMPLE_FLOAT32LE: i32 = 5;
const PA_SAMPLE_S32LE: i32 = 7;
const PA_SAMPLE_S24LE: i32 = 9;

#[repr(C)]
struct PaSampleSpec {
    format: i32,
    rate: u32,
    channels: u8,
}

#[repr(C)]
struct PaBufferAttr {
    maxlength: u32,
    tlength: u32,
    prebuf: u32,
    minreq: u32,
    fragsize: u32,
}

type PaSimpleNewFn = unsafe extern "C" fn(
    server: *const c_char,
    name: *const c_char,
    dir: c_int,
    dev: *const c_char,
    stream_name: *const c_char,
    ss: *const PaSampleSpec,
    map: *const c_void,
    attr: *const PaBufferAttr,
    error: *mut c_int,
) -> *mut c_void;
type PaSimpleWriteFn = unsafe extern "C" fn(
    s: *mut c_void,
    data: *const c_void,
    bytes: usize,
    error: *mut c_int,
) -> c_int;
type PaSimpleFlushFn = unsafe extern "C" fn(s: *mut c_void, error: *mut c_int) -> c_int;
type PaSimpleGetLatencyFn = unsafe extern "C" fn(s: *mut c_void, error: *mut c_int) -> u64;
type PaSimpleFreeFn = unsafe extern "C" fn(s: *mut c_void);

unsafe extern "C" {
    fn dlopen(filename: *const c_char, flags: c_int) -> *mut c_void;
    fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
    fn getuid() -> u32;
}

struct PulseSimpleApi {
    pa_simple_new: PaSimpleNewFn,
    pa_simple_write: PaSimpleWriteFn,
    pa_simple_flush: PaSimpleFlushFn,
    pa_simple_get_latency: PaSimpleGetLatencyFn,
    pa_simple_free: PaSimpleFreeFn,
}

unsafe impl Send for PulseSimpleApi {}
unsafe impl Sync for PulseSimpleApi {}

fn load_pulse_simple() -> Option<&'static PulseSimpleApi> {
    static API: OnceLock<Option<PulseSimpleApi>> = OnceLock::new();
    API.get_or_init(|| {
        let mut handle = unsafe { dlopen(c"libpulse-simple.so.0".as_ptr(), RTLD_LAZY) };
        if handle.is_null() {
            handle = unsafe { dlopen(c"libpulse-simple.so".as_ptr(), RTLD_LAZY) };
        }
        if handle.is_null() {
            if wasapi_trace_on() {
                eprintln!(
                    "[gbexec-wasapi] libpulse-simple.so.0 not found; using null-sink fallback"
                );
            }
            return None;
        }
        let s_new = unsafe { dlsym(handle, c"pa_simple_new".as_ptr()) };
        let s_write = unsafe { dlsym(handle, c"pa_simple_write".as_ptr()) };
        let s_flush = unsafe { dlsym(handle, c"pa_simple_flush".as_ptr()) };
        let s_lat = unsafe { dlsym(handle, c"pa_simple_get_latency".as_ptr()) };
        let s_free = unsafe { dlsym(handle, c"pa_simple_free".as_ptr()) };
        if s_new.is_null()
            || s_write.is_null()
            || s_flush.is_null()
            || s_lat.is_null()
            || s_free.is_null()
        {
            return None;
        }
        Some(PulseSimpleApi {
            pa_simple_new: unsafe { core::mem::transmute::<*mut c_void, PaSimpleNewFn>(s_new) },
            pa_simple_write: unsafe {
                core::mem::transmute::<*mut c_void, PaSimpleWriteFn>(s_write)
            },
            pa_simple_flush: unsafe {
                core::mem::transmute::<*mut c_void, PaSimpleFlushFn>(s_flush)
            },
            pa_simple_get_latency: unsafe {
                core::mem::transmute::<*mut c_void, PaSimpleGetLatencyFn>(s_lat)
            },
            pa_simple_free: unsafe { core::mem::transmute::<*mut c_void, PaSimpleFreeFn>(s_free) },
        })
    })
    .as_ref()
}

// ---------------------------------------------------------------------------
// Parsed Audio Format & Software Gain/Mute Scaling
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SampleFmt {
    U8,
    S16Le,
    S24Le,
    S32Le,
    F32Le,
}

impl SampleFmt {
    fn to_pa_format(self) -> i32 {
        match self {
            SampleFmt::U8 => PA_SAMPLE_U8,
            SampleFmt::S16Le => PA_SAMPLE_S16LE,
            SampleFmt::S24Le => PA_SAMPLE_S24LE,
            SampleFmt::S32Le => PA_SAMPLE_S32LE,
            SampleFmt::F32Le => PA_SAMPLE_FLOAT32LE,
        }
    }

    fn silence_byte(self) -> u8 {
        match self {
            SampleFmt::U8 => 0x80,
            _ => 0x00,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ParsedFormat {
    sample_fmt: SampleFmt,
    channels: u16,
    sample_rate: u32,
    bits_per_sample: u16,
    block_align: u16,
    channel_mask: u32,
}

impl Default for ParsedFormat {
    fn default() -> Self {
        Self {
            sample_fmt: SampleFmt::F32Le,
            channels: DEFAULT_CHANNELS,
            sample_rate: DEFAULT_SAMPLE_RATE,
            bits_per_sample: DEFAULT_BITS_PER_SAMPLE,
            block_align: DEFAULT_CHANNELS * (DEFAULT_BITS_PER_SAMPLE / 8),
            channel_mask: SPEAKER_FRONT_LEFT_RIGHT,
        }
    }
}

impl ParsedFormat {
    fn to_wave_format_extensible(self) -> WaveFormatExtensible {
        let sub_format = match self.sample_fmt {
            SampleFmt::F32Le => KSDATAFORMAT_SUBTYPE_IEEE_FLOAT,
            _ => KSDATAFORMAT_SUBTYPE_PCM,
        };
        WaveFormatExtensible {
            format: WaveFormatEx {
                w_format_tag: WAVE_FORMAT_EXTENSIBLE,
                n_channels: self.channels,
                n_samples_per_sec: self.sample_rate,
                n_avg_bytes_per_sec: self.sample_rate * u32::from(self.block_align),
                n_block_align: self.block_align,
                w_bits_per_sample: self.bits_per_sample,
                cb_size: 22,
            },
            w_valid_bits_per_sample: self.bits_per_sample,
            dw_channel_mask: self.channel_mask,
            sub_format,
        }
    }
}

fn parse_wave_format(p_fmt: *const WaveFormatEx) -> Option<ParsedFormat> {
    if p_fmt.is_null() {
        return None;
    }
    let wf = unsafe { ptr::read_unaligned(p_fmt) };
    let tag = wf.w_format_tag;
    let channels = wf.n_channels;
    let rate = wf.n_samples_per_sec;
    let bits = wf.w_bits_per_sample;
    let align = wf.n_block_align;
    let cb_size = wf.cb_size;

    if channels == 0 || channels > 8 {
        return None;
    }
    if !(8_000..=192_000).contains(&rate) {
        return None;
    }
    if !matches!(bits, 8 | 16 | 24 | 32) {
        return None;
    }
    let expected_align = channels.checked_mul(bits / 8)?;
    if align != expected_align {
        return None;
    }

    let mut channel_mask = match channels {
        1 => 0x0004,
        2 => SPEAKER_FRONT_LEFT_RIGHT,
        4 => 0x0033,
        6 => 0x003F,
        8 => 0x063F,
        _ => SPEAKER_FRONT_LEFT_RIGHT,
    };

    let sample_fmt = match tag {
        WAVE_FORMAT_PCM => match bits {
            8 => SampleFmt::U8,
            16 => SampleFmt::S16Le,
            24 => SampleFmt::S24Le,
            32 => SampleFmt::S32Le,
            _ => return None,
        },
        WAVE_FORMAT_IEEE_FLOAT => {
            if bits == 32 {
                SampleFmt::F32Le
            } else {
                return None;
            }
        }
        WAVE_FORMAT_EXTENSIBLE => {
            if cb_size < 22 {
                return None;
            }
            let ext = unsafe { ptr::read_unaligned(p_fmt as *const WaveFormatExtensible) };
            let sub = ext.sub_format;
            if ext.dw_channel_mask != 0 {
                channel_mask = ext.dw_channel_mask;
            }
            if sub == KSDATAFORMAT_SUBTYPE_IEEE_FLOAT {
                if bits == 32 {
                    SampleFmt::F32Le
                } else {
                    return None;
                }
            } else if sub == KSDATAFORMAT_SUBTYPE_PCM {
                match bits {
                    8 => SampleFmt::U8,
                    16 => SampleFmt::S16Le,
                    24 => SampleFmt::S24Le,
                    32 => SampleFmt::S32Le,
                    _ => return None,
                }
            } else {
                return None;
            }
        }
        _ => return None,
    };

    Some(ParsedFormat {
        sample_fmt,
        channels,
        sample_rate: rate,
        bits_per_sample: bits,
        block_align: align,
        channel_mask,
    })
}

fn apply_gain_in_place(buf: &mut [u8], fmt: SampleFmt, gain: f32) {
    if gain <= 0.0 {
        buf.fill(fmt.silence_byte());
        return;
    }
    if (gain - 1.0).abs() <= 1e-6 {
        return;
    }
    match fmt {
        SampleFmt::F32Le => {
            for chunk in buf.as_chunks_mut::<4>().0 {
                let s = f32::from_le_bytes(*chunk);
                let out = (s * gain).clamp(-1.0, 1.0);
                *chunk = out.to_le_bytes();
            }
        }
        SampleFmt::S16Le => {
            for chunk in buf.as_chunks_mut::<2>().0 {
                let s = i16::from_le_bytes(*chunk) as f32;
                let out = (s * gain).clamp(i16::MIN as f32, i16::MAX as f32) as i16;
                *chunk = out.to_le_bytes();
            }
        }
        SampleFmt::S32Le => {
            for chunk in buf.as_chunks_mut::<4>().0 {
                let s = i32::from_le_bytes(*chunk) as f64;
                let out = (s * f64::from(gain)).clamp(i32::MIN as f64, i32::MAX as f64) as i32;
                *chunk = out.to_le_bytes();
            }
        }
        SampleFmt::S24Le => {
            for chunk in buf.as_chunks_mut::<3>().0 {
                let raw = (chunk[0] as i32) | ((chunk[1] as i32) << 8) | ((chunk[2] as i32) << 16);
                let signed = (raw << 8) >> 8;
                let out = ((signed as f32) * gain).clamp(-8_388_608.0, 8_388_607.0) as i32;
                chunk[0] = (out & 0xFF) as u8;
                chunk[1] = ((out >> 8) & 0xFF) as u8;
                chunk[2] = ((out >> 16) & 0xFF) as u8;
            }
        }
        SampleFmt::U8 => {
            for b in buf.iter_mut() {
                let centered = (*b as f32) - 128.0;
                let out = (centered * gain + 128.0).clamp(0.0, 255.0) as u8;
                *b = out;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Global Endpoint Master Volume State (shared by IAudioEndpointVolume + render)
// ---------------------------------------------------------------------------

static ENDPOINT_VOLUME_BITS: AtomicU32 = AtomicU32::new(1.0f32.to_bits());
static ENDPOINT_CH0_VOLUME_BITS: AtomicU32 = AtomicU32::new(1.0f32.to_bits());
static ENDPOINT_CH1_VOLUME_BITS: AtomicU32 = AtomicU32::new(1.0f32.to_bits());
static ENDPOINT_MUTE: AtomicBool = AtomicBool::new(false);

fn endpoint_volume_scalar() -> f32 {
    f32::from_bits(ENDPOINT_VOLUME_BITS.load(Ordering::Relaxed)).clamp(0.0, 1.0)
}

fn scalar_to_db(scalar: f32) -> f32 {
    if scalar <= 0.000_546 {
        ENDPOINT_MIN_DB
    } else {
        (20.0 * scalar.log10()).clamp(ENDPOINT_MIN_DB, ENDPOINT_MAX_DB)
    }
}

fn db_to_scalar(db: f32) -> f32 {
    if db <= ENDPOINT_MIN_DB {
        0.0
    } else {
        10.0f32.powf(db / 20.0).clamp(0.0, 1.0)
    }
}

// ---------------------------------------------------------------------------
// Ring Buffer & AudioClient State
// ---------------------------------------------------------------------------

struct AudioRingBuffer {
    data: VecDeque<u8>,
    capacity_frames: u32,
    block_align: usize,
}

impl AudioRingBuffer {
    fn new(capacity_frames: u32, block_align: usize) -> Self {
        let cap_bytes = (capacity_frames as usize).saturating_mul(block_align);
        Self {
            data: VecDeque::with_capacity(cap_bytes),
            capacity_frames,
            block_align,
        }
    }

    fn queued_frames(&self) -> u32 {
        if self.block_align == 0 {
            return 0;
        }
        (self.data.len() / self.block_align) as u32
    }

    fn free_frames(&self) -> u32 {
        self.capacity_frames.saturating_sub(self.queued_frames())
    }

    fn push_bytes(&mut self, src: &[u8]) {
        self.data.extend(src.iter().copied());
    }

    fn push_silence(&mut self, frames: u32, silence_byte: u8) {
        let bytes = (frames as usize).saturating_mul(self.block_align);
        self.data.extend(core::iter::repeat_n(silence_byte, bytes));
    }

    fn pop_frames(&mut self, dst: &mut [u8], max_frames: u32, silence_byte: u8) -> u32 {
        let avail_frames = self.queued_frames().min(max_frames);
        let avail_bytes = (avail_frames as usize).saturating_mul(self.block_align);
        let want_bytes = (max_frames as usize).saturating_mul(self.block_align);
        let (s1, s2) = self.data.as_slices();
        let take1 = s1.len().min(avail_bytes);
        dst[..take1].copy_from_slice(&s1[..take1]);
        let rem = avail_bytes - take1;
        if rem > 0 {
            dst[take1..avail_bytes].copy_from_slice(&s2[..rem]);
        }
        self.data.drain(..avail_bytes);
        if avail_bytes < want_bytes {
            dst[avail_bytes..want_bytes].fill(silence_byte);
        }
        avail_frames
    }

    fn clear(&mut self) {
        self.data.clear();
    }
}

struct AudioClientInner {
    initialized: bool,
    share_mode: u32,
    stream_flags: u32,
    format: ParsedFormat,
    buffer_frames: u32,
    period_frames: u32,
    event_handle: u64,
    ring: AudioRingBuffer,
    staging: Vec<u8>,
    pending_get_frames: Option<u32>,
    running: bool,
    worker: Option<JoinHandle<()>>,
    session_display_name: String,
    session_icon_path: String,
    session_grouping: [u8; 16],
}

struct AudioClientState {
    inner: Mutex<AudioClientInner>,
    wake: Condvar,
    stop_signal: AtomicBool,
    frames_played: AtomicU64,
    last_qpc_hns: AtomicU64,
    session_volume_bits: AtomicU32,
    session_mute: AtomicBool,
    pa_latency_us: AtomicU64,
}

impl AudioClientState {
    fn new() -> Arc<Self> {
        let fmt = ParsedFormat::default();
        Arc::new(Self {
            inner: Mutex::new(AudioClientInner {
                initialized: false,
                share_mode: AUDCLNT_SHAREMODE_SHARED,
                stream_flags: 0,
                format: fmt,
                buffer_frames: 0,
                period_frames: 0,
                event_handle: 0,
                ring: AudioRingBuffer::new(0, fmt.block_align as usize),
                staging: Vec::new(),
                pending_get_frames: None,
                running: false,
                worker: None,
                session_display_name: String::from("Glassbone Audio Session"),
                session_icon_path: String::new(),
                session_grouping: [0u8; 16],
            }),
            wake: Condvar::new(),
            stop_signal: AtomicBool::new(false),
            frames_played: AtomicU64::new(0),
            last_qpc_hns: AtomicU64::new(0),
            session_volume_bits: AtomicU32::new(1.0f32.to_bits()),
            session_mute: AtomicBool::new(false),
            pa_latency_us: AtomicU64::new(10_000),
        })
    }

    fn effective_gain(&self) -> f32 {
        if self.session_mute.load(Ordering::Relaxed) || ENDPOINT_MUTE.load(Ordering::Relaxed) {
            return 0.0;
        }
        let sv = f32::from_bits(self.session_volume_bits.load(Ordering::Relaxed)).clamp(0.0, 1.0);
        (sv * endpoint_volume_scalar()).clamp(0.0, 1.0)
    }

    fn stop_worker(&self) {
        self.stop_signal.store(true, Ordering::SeqCst);
        self.wake.notify_all();
        let handle = if let Ok(mut g) = self.inner.lock() {
            g.running = false;
            g.worker.take()
        } else {
            None
        };
        if let Some(h) = handle {
            let _ = h.join();
        }
    }
}

impl Drop for AudioClientState {
    fn drop(&mut self) {
        self.stop_worker();
    }
}

fn open_pulse_stream(
    fmt: ParsedFormat,
    period_frames: u32,
) -> Option<(*mut c_void, &'static PulseSimpleApi)> {
    let api = load_pulse_simple()?;
    let spec = PaSampleSpec {
        format: fmt.sample_fmt.to_pa_format(),
        rate: fmt.sample_rate,
        channels: fmt.channels as u8,
    };
    let period_bytes = period_frames
        .saturating_mul(u32::from(fmt.block_align))
        .max(256);
    let attr = PaBufferAttr {
        maxlength: u32::MAX,
        tlength: period_bytes.saturating_mul(2),
        prebuf: u32::MAX,
        minreq: period_bytes,
        fragsize: u32::MAX,
    };
    let mut err: c_int = 0;

    // 1. Default PulseAudio / PipeWire-Pulse discovery (PULSE_SERVER / XDG_RUNTIME_DIR)
    let stream = unsafe {
        (api.pa_simple_new)(
            ptr::null(),
            c"Glassbone".as_ptr(),
            PA_STREAM_PLAYBACK,
            ptr::null(),
            c"WASAPI Audio Render".as_ptr(),
            &spec,
            ptr::null(),
            &attr,
            &mut err,
        )
    };
    if !stream.is_null() {
        return Some((stream, api));
    }

    // 2. Retry explicit PipeWire-Pulse runtime socket paths if XDG_RUNTIME_DIR wasn't inherited
    let uid = unsafe { getuid() };
    let candidates = [
        format!("unix:/run/user/{uid}/pulse/native"),
        String::from("unix:/run/user/1000/pulse/native"),
    ];
    for cand in &candidates {
        if let Ok(c_srv) = CString::new(cand.as_str()) {
            let s = unsafe {
                (api.pa_simple_new)(
                    c_srv.as_ptr(),
                    c"Glassbone".as_ptr(),
                    PA_STREAM_PLAYBACK,
                    ptr::null(),
                    c"WASAPI Audio Render".as_ptr(),
                    &spec,
                    ptr::null(),
                    &attr,
                    &mut err,
                )
            };
            if !s.is_null() {
                return Some((s, api));
            }
        }
    }

    if wasapi_trace_on() {
        eprintln!(
            "[gbexec-wasapi] pa_simple_new failed (err={err}); falling back to timed null-sink"
        );
    }
    None
}

fn render_worker_loop(state: Arc<AudioClientState>, fmt: ParsedFormat, period_frames: u32) {
    // Disable SYSCALL_USER_DISPATCH on this pure-Linux worker thread so that both
    // our syscalls and libpulse-simple's internal pa_threaded_mainloop threads never
    // trap into Glassbone's Windows SIGSYS dispatcher.
    unsafe {
        let _ = prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0, 0, 0);
    }

    let mut pulse = open_pulse_stream(fmt, period_frames);
    let block_align = fmt.block_align as usize;
    let chunk_frames = period_frames.max(64);
    let chunk_bytes = (chunk_frames as usize).saturating_mul(block_align);
    let mut chunk = vec![fmt.sample_fmt.silence_byte(); chunk_bytes];
    let period_dur = Duration::from_nanos(
        (u64::from(chunk_frames) * 1_000_000_000) / u64::from(fmt.sample_rate.max(1)),
    );

    if wasapi_trace_on() {
        eprintln!(
            "[gbexec-wasapi] render worker started: {}Hz {}ch {:?} period={}fr backend={}",
            fmt.sample_rate,
            fmt.channels,
            fmt.sample_fmt,
            chunk_frames,
            if pulse.is_some() {
                "pipewire-pulse"
            } else {
                "null-sink"
            }
        );
    }

    // Signal event handle once right after Start() so event-driven clients wake up
    // to fill the initial render buffer.
    let init_ev = state
        .inner
        .lock()
        .ok()
        .filter(|g| (g.stream_flags & AUDCLNT_STREAMFLAGS_EVENTCALLBACK) != 0)
        .map(|g| g.event_handle)
        .unwrap_or(0);
    if init_ev != 0 {
        crate::nt_syscalls::set_event(init_ev);
    }

    let mut next_tick = Instant::now() + period_dur;

    while !state.stop_signal.load(Ordering::Acquire) {
        let (popped, ev_h, has_free) = {
            let Ok(mut g) = state.inner.lock() else {
                break;
            };
            let popped = g
                .ring
                .pop_frames(&mut chunk, chunk_frames, fmt.sample_fmt.silence_byte());
            let ev_h = if (g.stream_flags & AUDCLNT_STREAMFLAGS_EVENTCALLBACK) != 0 {
                g.event_handle
            } else {
                0
            };
            let has_free = g.ring.free_frames() >= chunk_frames || g.ring.free_frames() > 0;
            (popped, ev_h, has_free)
        };

        let gain = state.effective_gain();
        apply_gain_in_place(&mut chunk, fmt.sample_fmt, gain);

        if let Some((pa_ptr, api)) = pulse {
            let mut err: c_int = 0;
            let rc = unsafe {
                (api.pa_simple_write)(
                    pa_ptr,
                    chunk.as_ptr() as *const c_void,
                    chunk.len(),
                    &mut err,
                )
            };
            if rc < 0 {
                unsafe { (api.pa_simple_free)(pa_ptr) };
                pulse = None;
            } else {
                let lat = unsafe { (api.pa_simple_get_latency)(pa_ptr, &mut err) };
                if lat != u64::MAX {
                    state.pa_latency_us.store(lat, Ordering::Relaxed);
                }
            }
        } else {
            let now = Instant::now();
            if next_tick > now {
                if let Ok(g) = state.inner.lock() {
                    let _ = state.wake.wait_timeout(g, next_tick - now);
                } else {
                    std::thread::sleep(next_tick - now);
                }
            }
            next_tick += period_dur;
            let now2 = Instant::now();
            if next_tick + period_dur * 4 < now2 {
                next_tick = now2 + period_dur;
            }
        }

        if state.stop_signal.load(Ordering::Acquire) {
            break;
        }

        let played_delta = if popped > 0 {
            u64::from(popped)
        } else {
            u64::from(chunk_frames)
        };
        state
            .frames_played
            .fetch_add(played_delta, Ordering::Release);
        state.last_qpc_hns.store(monotonic_hns(), Ordering::Release);

        if ev_h != 0 && has_free {
            crate::nt_syscalls::set_event(ev_h);
        }
    }

    if let Some((pa_ptr, api)) = pulse {
        let mut err: c_int = 0;
        unsafe {
            let _ = (api.pa_simple_flush)(pa_ptr, &mut err);
            (api.pa_simple_free)(pa_ptr);
        }
    }
}

// ---------------------------------------------------------------------------
// COM Object Implementations (exact Windows SDK vtable layouts)
// ---------------------------------------------------------------------------

// === 1. IClassFactory (static singleton) ===

#[repr(C)]
struct StaticComObj {
    vtable: *const SyncPtr,
}
unsafe impl Sync for StaticComObj {}

extern "win64" fn cf_addref(_this: *mut c_void) -> u32 {
    let _g = SudGuard::enter();
    2
}

extern "win64" fn cf_release(_this: *mut c_void) -> u32 {
    let _g = SudGuard::enter();
    1
}

unsafe extern "win64" fn cf_qi(
    _this: *mut c_void,
    riid: *const [u8; 16],
    ppv: *mut *mut c_void,
) -> i32 {
    let _g = SudGuard::enter();
    if ppv.is_null() || riid.is_null() {
        return E_POINTER;
    }
    let g = unsafe { *riid };
    if g == IID_IUNKNOWN || g == IID_ICLASSFACTORY {
        unsafe { *ppv = &AUDIO_CF_OBJ as *const StaticComObj as *mut c_void };
        S_OK
    } else {
        unsafe { *ppv = ptr::null_mut() };
        E_NOINTERFACE
    }
}

unsafe extern "win64" fn cf_create_instance(
    _this: *mut c_void,
    outer: *mut c_void,
    riid: *const [u8; 16],
    ppv: *mut *mut c_void,
) -> i32 {
    let _g = SudGuard::enter();
    if ppv.is_null() || riid.is_null() {
        return E_POINTER;
    }
    if !outer.is_null() {
        unsafe { *ppv = ptr::null_mut() };
        return CLASS_E_NOAGGREGATION;
    }
    let g = unsafe { *riid };
    if g == IID_IUNKNOWN || g == IID_IMMDEVICEENUMERATOR {
        let obj = Box::new(MMDeviceEnumeratorObj {
            vtable: MM_DEV_ENUM_VTBL.as_ptr(),
            refcount: AtomicU32::new(1),
        });
        unsafe { *ppv = Box::into_raw(obj) as *mut c_void };
        if wasapi_trace_on() {
            eprintln!("[gbexec-wasapi] IClassFactory::CreateInstance(IMMDeviceEnumerator) -> S_OK");
        }
        S_OK
    } else {
        unsafe { *ppv = ptr::null_mut() };
        E_NOINTERFACE
    }
}

extern "win64" fn cf_lock_server(_this: *mut c_void, _lock: i32) -> i32 {
    let _g = SudGuard::enter();
    S_OK
}

static AUDIO_CF_VTBL: [SyncPtr; 5] = [
    SyncPtr(cf_qi as *const c_void),
    SyncPtr(cf_addref as *const c_void),
    SyncPtr(cf_release as *const c_void),
    SyncPtr(cf_create_instance as *const c_void),
    SyncPtr(cf_lock_server as *const c_void),
];

static AUDIO_CF_OBJ: StaticComObj = StaticComObj {
    vtable: AUDIO_CF_VTBL.as_ptr(),
};

// === 2. IMMDeviceEnumerator (8 vtable slots) ===

#[repr(C)]
struct MMDeviceEnumeratorObj {
    vtable: *const SyncPtr,
    refcount: AtomicU32,
}

unsafe extern "win64" fn enum_qi(
    this: *mut c_void,
    riid: *const [u8; 16],
    ppv: *mut *mut c_void,
) -> i32 {
    let _g = SudGuard::enter();
    if ppv.is_null() || riid.is_null() {
        return E_POINTER;
    }
    let g = unsafe { *riid };
    if g == IID_IUNKNOWN || g == IID_IMMDEVICEENUMERATOR {
        let obj = unsafe { &*(this as *const MMDeviceEnumeratorObj) };
        obj.refcount.fetch_add(1, Ordering::Relaxed);
        unsafe { *ppv = this };
        S_OK
    } else {
        unsafe { *ppv = ptr::null_mut() };
        E_NOINTERFACE
    }
}

unsafe extern "win64" fn enum_addref(this: *mut c_void) -> u32 {
    let _g = SudGuard::enter();
    let obj = unsafe { &*(this as *const MMDeviceEnumeratorObj) };
    obj.refcount.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "win64" fn enum_release(this: *mut c_void) -> u32 {
    let _g = SudGuard::enter();
    let obj = unsafe { &*(this as *const MMDeviceEnumeratorObj) };
    let prev = obj.refcount.fetch_sub(1, Ordering::AcqRel);
    if prev == 1 {
        unsafe { drop(Box::from_raw(this as *mut MMDeviceEnumeratorObj)) };
        0
    } else {
        prev.saturating_sub(1)
    }
}

unsafe extern "win64" fn enum_audio_endpoints(
    _this: *mut c_void,
    data_flow: u32,
    state_mask: u32,
    pp_devices: *mut *mut c_void,
) -> i32 {
    let _g = SudGuard::enter();
    if pp_devices.is_null() {
        return E_POINTER;
    }
    if data_flow > E_ALL {
        unsafe { *pp_devices = ptr::null_mut() };
        return E_INVALIDARG;
    }
    let count = if (data_flow == E_RENDER || data_flow == E_ALL)
        && (state_mask & DEVICE_STATE_ACTIVE) != 0
    {
        1
    } else {
        0
    };
    let coll = Box::new(MMDeviceCollectionObj {
        vtable: MM_DEV_COLL_VTBL.as_ptr(),
        refcount: AtomicU32::new(1),
        count,
    });
    unsafe { *pp_devices = Box::into_raw(coll) as *mut c_void };
    S_OK
}

unsafe extern "win64" fn enum_get_default_endpoint(
    _this: *mut c_void,
    data_flow: u32,
    role: u32,
    pp_endpoint: *mut *mut c_void,
) -> i32 {
    let _g = SudGuard::enter();
    if pp_endpoint.is_null() {
        return E_POINTER;
    }
    if data_flow > E_CAPTURE || role > 2 {
        unsafe { *pp_endpoint = ptr::null_mut() };
        return E_INVALIDARG;
    }
    if data_flow == E_CAPTURE {
        unsafe { *pp_endpoint = ptr::null_mut() };
        return E_NOTFOUND;
    }
    let dev = create_default_mmdevice();
    unsafe { *pp_endpoint = dev };
    if wasapi_trace_on() {
        eprintln!(
            "[gbexec-wasapi] IMMDeviceEnumerator::GetDefaultAudioEndpoint(flow={data_flow}, role={role}) -> S_OK"
        );
    }
    S_OK
}

unsafe extern "win64" fn enum_get_device(
    _this: *mut c_void,
    pwstr_id: *const u16,
    pp_device: *mut *mut c_void,
) -> i32 {
    let _g = SudGuard::enter();
    if pp_device.is_null() || pwstr_id.is_null() {
        return E_POINTER;
    }
    let id = read_wide_string(pwstr_id);
    if id.eq_ignore_ascii_case(DEFAULT_DEVICE_ID) {
        unsafe { *pp_device = create_default_mmdevice() };
        S_OK
    } else {
        unsafe { *pp_device = ptr::null_mut() };
        E_NOTFOUND
    }
}

unsafe extern "win64" fn enum_register_notify(_this: *mut c_void, p_client: *mut c_void) -> i32 {
    let _g = SudGuard::enter();
    if p_client.is_null() {
        return E_POINTER;
    }
    S_OK
}

unsafe extern "win64" fn enum_unregister_notify(_this: *mut c_void, p_client: *mut c_void) -> i32 {
    let _g = SudGuard::enter();
    if p_client.is_null() {
        return E_POINTER;
    }
    S_OK
}

static MM_DEV_ENUM_VTBL: [SyncPtr; 8] = [
    SyncPtr(enum_qi as *const c_void),
    SyncPtr(enum_addref as *const c_void),
    SyncPtr(enum_release as *const c_void),
    SyncPtr(enum_audio_endpoints as *const c_void),
    SyncPtr(enum_get_default_endpoint as *const c_void),
    SyncPtr(enum_get_device as *const c_void),
    SyncPtr(enum_register_notify as *const c_void),
    SyncPtr(enum_unregister_notify as *const c_void),
];

// === 3. IMMDeviceCollection (5 vtable slots) ===

#[repr(C)]
struct MMDeviceCollectionObj {
    vtable: *const SyncPtr,
    refcount: AtomicU32,
    count: u32,
}

unsafe extern "win64" fn coll_qi(
    this: *mut c_void,
    riid: *const [u8; 16],
    ppv: *mut *mut c_void,
) -> i32 {
    let _g = SudGuard::enter();
    if ppv.is_null() || riid.is_null() {
        return E_POINTER;
    }
    let g = unsafe { *riid };
    if g == IID_IUNKNOWN || g == IID_IMMDEVICECOLLECTION {
        let obj = unsafe { &*(this as *const MMDeviceCollectionObj) };
        obj.refcount.fetch_add(1, Ordering::Relaxed);
        unsafe { *ppv = this };
        S_OK
    } else {
        unsafe { *ppv = ptr::null_mut() };
        E_NOINTERFACE
    }
}

unsafe extern "win64" fn coll_addref(this: *mut c_void) -> u32 {
    let _g = SudGuard::enter();
    let obj = unsafe { &*(this as *const MMDeviceCollectionObj) };
    obj.refcount.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "win64" fn coll_release(this: *mut c_void) -> u32 {
    let _g = SudGuard::enter();
    let obj = unsafe { &*(this as *const MMDeviceCollectionObj) };
    let prev = obj.refcount.fetch_sub(1, Ordering::AcqRel);
    if prev == 1 {
        unsafe { drop(Box::from_raw(this as *mut MMDeviceCollectionObj)) };
        0
    } else {
        prev.saturating_sub(1)
    }
}

unsafe extern "win64" fn coll_get_count(this: *mut c_void, pc_devices: *mut u32) -> i32 {
    let _g = SudGuard::enter();
    if pc_devices.is_null() {
        return E_POINTER;
    }
    let obj = unsafe { &*(this as *const MMDeviceCollectionObj) };
    unsafe { *pc_devices = obj.count };
    S_OK
}

unsafe extern "win64" fn coll_item(
    this: *mut c_void,
    n_device: u32,
    pp_device: *mut *mut c_void,
) -> i32 {
    let _g = SudGuard::enter();
    if pp_device.is_null() {
        return E_POINTER;
    }
    let obj = unsafe { &*(this as *const MMDeviceCollectionObj) };
    if n_device >= obj.count {
        unsafe { *pp_device = ptr::null_mut() };
        return E_INVALIDARG;
    }
    unsafe { *pp_device = create_default_mmdevice() };
    S_OK
}

static MM_DEV_COLL_VTBL: [SyncPtr; 5] = [
    SyncPtr(coll_qi as *const c_void),
    SyncPtr(coll_addref as *const c_void),
    SyncPtr(coll_release as *const c_void),
    SyncPtr(coll_get_count as *const c_void),
    SyncPtr(coll_item as *const c_void),
];

// === 4. IMMDevice (7 slots) + IMMEndpoint (4 slots) ===

#[repr(C)]
struct MMDeviceObj {
    vtable: *const SyncPtr,
    endpoint_vtable: *const SyncPtr,
    refcount: AtomicU32,
}

fn create_default_mmdevice() -> *mut c_void {
    let obj = Box::new(MMDeviceObj {
        vtable: MM_DEV_VTBL.as_ptr(),
        endpoint_vtable: MM_ENDPOINT_VTBL.as_ptr(),
        refcount: AtomicU32::new(1),
    });
    Box::into_raw(obj) as *mut c_void
}

unsafe fn mmdevice_qi_impl(
    obj_ptr: *mut MMDeviceObj,
    riid: *const [u8; 16],
    ppv: *mut *mut c_void,
) -> i32 {
    if ppv.is_null() || riid.is_null() {
        return E_POINTER;
    }
    let g = unsafe { *riid };
    let obj = unsafe { &*obj_ptr };
    if g == IID_IUNKNOWN || g == IID_IMMDEVICE {
        obj.refcount.fetch_add(1, Ordering::Relaxed);
        unsafe { *ppv = obj_ptr as *mut c_void };
        S_OK
    } else if g == IID_IMMENDPOINT {
        obj.refcount.fetch_add(1, Ordering::Relaxed);
        unsafe { *ppv = ptr::addr_of_mut!((*obj_ptr).endpoint_vtable) as *mut c_void };
        S_OK
    } else {
        unsafe { *ppv = ptr::null_mut() };
        E_NOINTERFACE
    }
}

unsafe extern "win64" fn dev_qi(
    this: *mut c_void,
    riid: *const [u8; 16],
    ppv: *mut *mut c_void,
) -> i32 {
    let _g = SudGuard::enter();
    unsafe { mmdevice_qi_impl(this as *mut MMDeviceObj, riid, ppv) }
}

unsafe extern "win64" fn dev_addref(this: *mut c_void) -> u32 {
    let _g = SudGuard::enter();
    let obj = unsafe { &*(this as *const MMDeviceObj) };
    obj.refcount.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "win64" fn dev_release(this: *mut c_void) -> u32 {
    let _g = SudGuard::enter();
    let obj = unsafe { &*(this as *const MMDeviceObj) };
    let prev = obj.refcount.fetch_sub(1, Ordering::AcqRel);
    if prev == 1 {
        unsafe { drop(Box::from_raw(this as *mut MMDeviceObj)) };
        0
    } else {
        prev.saturating_sub(1)
    }
}

unsafe extern "win64" fn dev_activate(
    _this: *mut c_void,
    iid: *const [u8; 16],
    _dw_cls_ctx: u32,
    _p_activation_params: *mut c_void,
    pp_interface: *mut *mut c_void,
) -> i32 {
    let _g = SudGuard::enter();
    if pp_interface.is_null() || iid.is_null() {
        return E_POINTER;
    }
    let g = unsafe { *iid };
    if g == IID_IAUDIOCLIENT || g == IID_IAUDIOCLIENT2 || g == IID_IAUDIOCLIENT3 {
        let client = Box::new(AudioClientObj {
            vtable: AUDIO_CLIENT_VTBL.as_ptr(),
            refcount: AtomicU32::new(1),
            state: AudioClientState::new(),
        });
        unsafe { *pp_interface = Box::into_raw(client) as *mut c_void };
        if wasapi_trace_on() {
            eprintln!("[gbexec-wasapi] IMMDevice::Activate(IAudioClient*) -> S_OK");
        }
        S_OK
    } else if g == IID_IAUDIOENDPOINTVOLUME {
        let vol = Box::new(AudioEndpointVolumeObj {
            vtable: AUDIO_ENDPOINT_VOL_VTBL.as_ptr(),
            refcount: AtomicU32::new(1),
        });
        unsafe { *pp_interface = Box::into_raw(vol) as *mut c_void };
        if wasapi_trace_on() {
            eprintln!("[gbexec-wasapi] IMMDevice::Activate(IAudioEndpointVolume) -> S_OK");
        }
        S_OK
    } else {
        unsafe { *pp_interface = ptr::null_mut() };
        E_NOINTERFACE
    }
}

unsafe extern "win64" fn dev_open_property_store(
    _this: *mut c_void,
    _stgm_access: u32,
    pp_properties: *mut *mut c_void,
) -> i32 {
    let _g = SudGuard::enter();
    if pp_properties.is_null() {
        return E_POINTER;
    }
    let store = Box::new(PropertyStoreObj {
        vtable: PROP_STORE_VTBL.as_ptr(),
        refcount: AtomicU32::new(1),
    });
    unsafe { *pp_properties = Box::into_raw(store) as *mut c_void };
    S_OK
}

unsafe extern "win64" fn dev_get_id(_this: *mut c_void, ppstr_id: *mut *mut u16) -> i32 {
    let _g = SudGuard::enter();
    if ppstr_id.is_null() {
        return E_POINTER;
    }
    let ptr = alloc_com_wide_str(DEFAULT_DEVICE_ID);
    if ptr.is_null() {
        return E_OUTOFMEMORY;
    }
    unsafe { *ppstr_id = ptr };
    S_OK
}

unsafe extern "win64" fn dev_get_state(_this: *mut c_void, pdw_state: *mut u32) -> i32 {
    let _g = SudGuard::enter();
    if pdw_state.is_null() {
        return E_POINTER;
    }
    unsafe { *pdw_state = DEVICE_STATE_ACTIVE };
    S_OK
}

static MM_DEV_VTBL: [SyncPtr; 7] = [
    SyncPtr(dev_qi as *const c_void),
    SyncPtr(dev_addref as *const c_void),
    SyncPtr(dev_release as *const c_void),
    SyncPtr(dev_activate as *const c_void),
    SyncPtr(dev_open_property_store as *const c_void),
    SyncPtr(dev_get_id as *const c_void),
    SyncPtr(dev_get_state as *const c_void),
];

// IMMEndpoint methods (this points to MMDeviceObj::endpoint_vtable at offset +8)
unsafe fn endpoint_to_dev(this: *mut c_void) -> *mut MMDeviceObj {
    let off = core::mem::offset_of!(MMDeviceObj, endpoint_vtable);
    unsafe { (this as *mut u8).sub(off) as *mut MMDeviceObj }
}

unsafe extern "win64" fn ep_qi(
    this: *mut c_void,
    riid: *const [u8; 16],
    ppv: *mut *mut c_void,
) -> i32 {
    let _g = SudGuard::enter();
    let dev = unsafe { endpoint_to_dev(this) };
    unsafe { mmdevice_qi_impl(dev, riid, ppv) }
}

unsafe extern "win64" fn ep_addref(this: *mut c_void) -> u32 {
    let _g = SudGuard::enter();
    let dev = unsafe { &*endpoint_to_dev(this) };
    dev.refcount.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "win64" fn ep_release(this: *mut c_void) -> u32 {
    let _g = SudGuard::enter();
    let dev_ptr = unsafe { endpoint_to_dev(this) };
    let prev = unsafe { (*dev_ptr).refcount.fetch_sub(1, Ordering::AcqRel) };
    if prev == 1 {
        unsafe { drop(Box::from_raw(dev_ptr)) };
        0
    } else {
        prev.saturating_sub(1)
    }
}

unsafe extern "win64" fn ep_get_data_flow(_this: *mut c_void, p_data_flow: *mut u32) -> i32 {
    let _g = SudGuard::enter();
    if p_data_flow.is_null() {
        return E_POINTER;
    }
    unsafe { *p_data_flow = E_RENDER };
    S_OK
}

static MM_ENDPOINT_VTBL: [SyncPtr; 4] = [
    SyncPtr(ep_qi as *const c_void),
    SyncPtr(ep_addref as *const c_void),
    SyncPtr(ep_release as *const c_void),
    SyncPtr(ep_get_data_flow as *const c_void),
];

// === 5. IPropertyStore (8 vtable slots) ===

#[repr(C)]
struct PropertyStoreObj {
    vtable: *const SyncPtr,
    refcount: AtomicU32,
}

unsafe extern "win64" fn ps_qi(
    this: *mut c_void,
    riid: *const [u8; 16],
    ppv: *mut *mut c_void,
) -> i32 {
    let _g = SudGuard::enter();
    if ppv.is_null() || riid.is_null() {
        return E_POINTER;
    }
    let g = unsafe { *riid };
    if g == IID_IUNKNOWN || g == IID_IPROPERTYSTORE {
        let obj = unsafe { &*(this as *const PropertyStoreObj) };
        obj.refcount.fetch_add(1, Ordering::Relaxed);
        unsafe { *ppv = this };
        S_OK
    } else {
        unsafe { *ppv = ptr::null_mut() };
        E_NOINTERFACE
    }
}

unsafe extern "win64" fn ps_addref(this: *mut c_void) -> u32 {
    let _g = SudGuard::enter();
    let obj = unsafe { &*(this as *const PropertyStoreObj) };
    obj.refcount.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "win64" fn ps_release(this: *mut c_void) -> u32 {
    let _g = SudGuard::enter();
    let obj = unsafe { &*(this as *const PropertyStoreObj) };
    let prev = obj.refcount.fetch_sub(1, Ordering::AcqRel);
    if prev == 1 {
        unsafe { drop(Box::from_raw(this as *mut PropertyStoreObj)) };
        0
    } else {
        prev.saturating_sub(1)
    }
}

unsafe extern "win64" fn ps_get_count(_this: *mut c_void, c_props: *mut u32) -> i32 {
    let _g = SudGuard::enter();
    if c_props.is_null() {
        return E_POINTER;
    }
    unsafe { *c_props = PROPERTY_KEYS.len() as u32 };
    S_OK
}

unsafe extern "win64" fn ps_get_at(_this: *mut c_void, i_prop: u32, pkey: *mut PropertyKey) -> i32 {
    let _g = SudGuard::enter();
    if pkey.is_null() {
        return E_POINTER;
    }
    let Some(&k) = PROPERTY_KEYS.get(i_prop as usize) else {
        return E_INVALIDARG;
    };
    unsafe { *pkey = k };
    S_OK
}

unsafe extern "win64" fn ps_get_value(
    _this: *mut c_void,
    key: *const PropertyKey,
    pv: *mut PropVariant,
) -> i32 {
    let _g = SudGuard::enter();
    if key.is_null() || pv.is_null() {
        return E_POINTER;
    }
    let k = unsafe { *key };
    let mut out = PropVariant {
        vt: VT_EMPTY,
        w_reserved1: 0,
        w_reserved2: 0,
        w_reserved3: 0,
        val_lo: 0,
        val_hi: 0,
    };

    if k.fmtid == FMTID_DEVPKEY_DEVICE && k.pid == 14 {
        let p = alloc_com_wide_str(DEFAULT_FRIENDLY_NAME);
        if p.is_null() {
            return E_OUTOFMEMORY;
        }
        out.vt = VT_LPWSTR;
        out.val_lo = p as u64;
    } else if k.fmtid == FMTID_DEVPKEY_DEVICE && k.pid == 2 {
        let p = alloc_com_wide_str(DEFAULT_DEVICE_DESC);
        if p.is_null() {
            return E_OUTOFMEMORY;
        }
        out.vt = VT_LPWSTR;
        out.val_lo = p as u64;
    } else if k.fmtid == FMTID_DEVPKEY_DEVINTERFACE && k.pid == 2 {
        let p = alloc_com_wide_str(DEFAULT_IFACE_NAME);
        if p.is_null() {
            return E_OUTOFMEMORY;
        }
        out.vt = VT_LPWSTR;
        out.val_lo = p as u64;
    } else if (k.fmtid == FMTID_AUDIOENGINE_DEVICEFORMAT && k.pid == 0)
        || (k.fmtid == FMTID_AUDIOENGINE_OEMFORMAT && k.pid == 3)
    {
        let blob_sz = core::mem::size_of::<WaveFormatExtensible>();
        let blob_ptr = alloc_default_mix_format() as *mut u8;
        if blob_ptr.is_null() {
            return E_OUTOFMEMORY;
        }
        // PROPVARIANT::blob (x64): cbSize (u32 at +8), pad (u32 at +12), pBlobData (*mut u8 at +16)
        out.vt = VT_BLOB;
        out.val_lo = blob_sz as u64;
        out.val_hi = blob_ptr as u64;
    } else if k.fmtid == FMTID_AUDIOENDPOINT_FORMFACTOR && k.pid == 0 {
        out.vt = VT_UI4;
        out.val_lo = 1; // Speakers
    }

    unsafe { *pv = out };
    S_OK
}

unsafe extern "win64" fn ps_set_value(
    _this: *mut c_void,
    _key: *const PropertyKey,
    _propvar: *const PropVariant,
) -> i32 {
    let _g = SudGuard::enter();
    STG_E_ACCESSDENIED
}

extern "win64" fn ps_commit(_this: *mut c_void) -> i32 {
    let _g = SudGuard::enter();
    S_OK
}

static PROP_STORE_VTBL: [SyncPtr; 8] = [
    SyncPtr(ps_qi as *const c_void),
    SyncPtr(ps_addref as *const c_void),
    SyncPtr(ps_release as *const c_void),
    SyncPtr(ps_get_count as *const c_void),
    SyncPtr(ps_get_at as *const c_void),
    SyncPtr(ps_get_value as *const c_void),
    SyncPtr(ps_set_value as *const c_void),
    SyncPtr(ps_commit as *const c_void),
];

// === 6. IAudioClient / IAudioClient2 / IAudioClient3 (21 vtable slots) ===

#[repr(C)]
struct AudioClientObj {
    vtable: *const SyncPtr,
    refcount: AtomicU32,
    state: Arc<AudioClientState>,
}

fn hns_to_frames(hns: i64, sample_rate: u32) -> u32 {
    if hns <= 0 {
        return 0;
    }
    let frames = (u128::from(hns as u64) * u128::from(sample_rate)).div_ceil(10_000_000);
    frames.min(u128::from(u32::MAX)) as u32
}

struct InitParams {
    share_mode: u32,
    stream_flags: u32,
    hns_buffer_duration: i64,
    hns_periodicity: i64,
    explicit_period_frames: Option<u32>,
    p_format: *const WaveFormatEx,
    session_guid: *const [u8; 16],
}

fn initialize_client_common(state: &AudioClientState, params: InitParams) -> i32 {
    let InitParams {
        share_mode,
        stream_flags,
        hns_buffer_duration,
        hns_periodicity,
        explicit_period_frames,
        p_format,
        session_guid,
    } = params;
    if p_format.is_null() {
        return E_POINTER;
    }
    if share_mode != AUDCLNT_SHAREMODE_SHARED && share_mode != AUDCLNT_SHAREMODE_EXCLUSIVE {
        return E_INVALIDARG;
    }
    let Some(parsed) = parse_wave_format(p_format) else {
        return AUDCLNT_E_UNSUPPORTED_FORMAT;
    };

    let Ok(mut g) = state.inner.lock() else {
        return E_OUTOFMEMORY;
    };
    if g.initialized {
        return AUDCLNT_E_ALREADY_INITIALIZED;
    }

    let default_period_fr = hns_to_frames(DEFAULT_PERIOD_HNS, parsed.sample_rate).max(64);
    let min_period_fr = hns_to_frames(MIN_PERIOD_HNS, parsed.sample_rate).max(32);

    let period_frames = if let Some(pf) = explicit_period_frames {
        if pf == 0 {
            default_period_fr
        } else {
            pf.clamp(min_period_fr, parsed.sample_rate)
        }
    } else if hns_periodicity > 0 {
        hns_to_frames(hns_periodicity, parsed.sample_rate).clamp(min_period_fr, parsed.sample_rate)
    } else {
        default_period_fr
    };

    let req_buf_frames = if let Some(pf) = explicit_period_frames {
        let p = if pf == 0 { default_period_fr } else { pf };
        p.saturating_mul(2).max(p)
    } else if hns_buffer_duration > 0 {
        hns_to_frames(hns_buffer_duration, parsed.sample_rate)
    } else {
        hns_to_frames(DEFAULT_BUFFER_HNS, parsed.sample_rate)
    };
    let buffer_frames = req_buf_frames
        .max(period_frames)
        .min(parsed.sample_rate.saturating_mul(4));

    let block_align = parsed.block_align as usize;
    let staging_bytes = (buffer_frames as usize).saturating_mul(block_align);

    g.initialized = true;
    g.share_mode = share_mode;
    g.stream_flags = stream_flags;
    g.format = parsed;
    g.buffer_frames = buffer_frames;
    g.period_frames = period_frames;
    g.ring = AudioRingBuffer::new(buffer_frames, block_align);
    g.staging = vec![parsed.sample_fmt.silence_byte(); staging_bytes];
    g.pending_get_frames = None;
    if !session_guid.is_null() {
        g.session_grouping = unsafe { *session_guid };
    }

    state.frames_played.store(0, Ordering::Relaxed);
    state.last_qpc_hns.store(monotonic_hns(), Ordering::Relaxed);

    if wasapi_trace_on() {
        eprintln!(
            "[gbexec-wasapi] IAudioClient::Initialize(mode={share_mode}, flags=0x{stream_flags:x}, {}Hz {}ch {:?}, buf={}fr, period={}fr) -> S_OK",
            parsed.sample_rate, parsed.channels, parsed.sample_fmt, buffer_frames, period_frames
        );
    }
    S_OK
}

unsafe extern "win64" fn ac_qi(
    this: *mut c_void,
    riid: *const [u8; 16],
    ppv: *mut *mut c_void,
) -> i32 {
    let _g = SudGuard::enter();
    if ppv.is_null() || riid.is_null() {
        return E_POINTER;
    }
    let g = unsafe { *riid };
    if g == IID_IUNKNOWN
        || g == IID_IAUDIOCLIENT
        || g == IID_IAUDIOCLIENT2
        || g == IID_IAUDIOCLIENT3
    {
        let obj = unsafe { &*(this as *const AudioClientObj) };
        obj.refcount.fetch_add(1, Ordering::Relaxed);
        unsafe { *ppv = this };
        S_OK
    } else {
        unsafe { *ppv = ptr::null_mut() };
        E_NOINTERFACE
    }
}

unsafe extern "win64" fn ac_addref(this: *mut c_void) -> u32 {
    let _g = SudGuard::enter();
    let obj = unsafe { &*(this as *const AudioClientObj) };
    obj.refcount.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "win64" fn ac_release(this: *mut c_void) -> u32 {
    let _g = SudGuard::enter();
    let obj = unsafe { &*(this as *const AudioClientObj) };
    let prev = obj.refcount.fetch_sub(1, Ordering::AcqRel);
    if prev == 1 {
        unsafe { drop(Box::from_raw(this as *mut AudioClientObj)) };
        0
    } else {
        prev.saturating_sub(1)
    }
}

unsafe extern "win64" fn ac_initialize(
    this: *mut c_void,
    share_mode: u32,
    stream_flags: u32,
    hns_buffer_duration: i64,
    hns_periodicity: i64,
    p_format: *const WaveFormatEx,
    audio_session_guid: *const [u8; 16],
) -> i32 {
    let _g = SudGuard::enter();
    let obj = unsafe { &*(this as *const AudioClientObj) };
    initialize_client_common(
        &obj.state,
        InitParams {
            share_mode,
            stream_flags,
            hns_buffer_duration,
            hns_periodicity,
            explicit_period_frames: None,
            p_format,
            session_guid: audio_session_guid,
        },
    )
}

unsafe extern "win64" fn ac_get_buffer_size(
    this: *mut c_void,
    p_num_buffer_frames: *mut u32,
) -> i32 {
    let _g = SudGuard::enter();
    if p_num_buffer_frames.is_null() {
        return E_POINTER;
    }
    let obj = unsafe { &*(this as *const AudioClientObj) };
    let Ok(g) = obj.state.inner.lock() else {
        return E_OUTOFMEMORY;
    };
    if !g.initialized {
        return AUDCLNT_E_NOT_INITIALIZED;
    }
    unsafe { *p_num_buffer_frames = g.buffer_frames };
    S_OK
}

unsafe extern "win64" fn ac_get_stream_latency(this: *mut c_void, phns_latency: *mut i64) -> i32 {
    let _g = SudGuard::enter();
    if phns_latency.is_null() {
        return E_POINTER;
    }
    let obj = unsafe { &*(this as *const AudioClientObj) };
    let Ok(g) = obj.state.inner.lock() else {
        return E_OUTOFMEMORY;
    };
    if !g.initialized {
        return AUDCLNT_E_NOT_INITIALIZED;
    }
    let lat_us = obj.state.pa_latency_us.load(Ordering::Relaxed);
    let lat_hns = (lat_us.saturating_mul(10) as i64).max(DEFAULT_PERIOD_HNS);
    unsafe { *phns_latency = lat_hns };
    S_OK
}

unsafe extern "win64" fn ac_get_current_padding(
    this: *mut c_void,
    p_num_padding_frames: *mut u32,
) -> i32 {
    let _g = SudGuard::enter();
    if p_num_padding_frames.is_null() {
        return E_POINTER;
    }
    let obj = unsafe { &*(this as *const AudioClientObj) };
    let Ok(g) = obj.state.inner.lock() else {
        return E_OUTOFMEMORY;
    };
    if !g.initialized {
        return AUDCLNT_E_NOT_INITIALIZED;
    }
    unsafe { *p_num_padding_frames = g.ring.queued_frames() };
    S_OK
}

unsafe extern "win64" fn ac_is_format_supported(
    _this: *mut c_void,
    share_mode: u32,
    p_format: *const WaveFormatEx,
    pp_closest_match: *mut *mut WaveFormatEx,
) -> i32 {
    let _g = SudGuard::enter();
    if p_format.is_null() {
        return E_POINTER;
    }
    if share_mode != AUDCLNT_SHAREMODE_SHARED && share_mode != AUDCLNT_SHAREMODE_EXCLUSIVE {
        return E_INVALIDARG;
    }
    if !pp_closest_match.is_null() {
        unsafe { *pp_closest_match = ptr::null_mut() };
    }
    if parse_wave_format(p_format).is_some() {
        return S_OK;
    }
    if share_mode == AUDCLNT_SHAREMODE_SHARED && !pp_closest_match.is_null() {
        let closest = alloc_default_mix_format();
        if closest.is_null() {
            return E_OUTOFMEMORY;
        }
        unsafe { *pp_closest_match = closest };
        return S_FALSE;
    }
    AUDCLNT_E_UNSUPPORTED_FORMAT
}

unsafe extern "win64" fn ac_get_mix_format(
    _this: *mut c_void,
    pp_device_format: *mut *mut WaveFormatEx,
) -> i32 {
    let _g = SudGuard::enter();
    if pp_device_format.is_null() {
        return E_POINTER;
    }
    let fmt = alloc_default_mix_format();
    if fmt.is_null() {
        return E_OUTOFMEMORY;
    }
    unsafe { *pp_device_format = fmt };
    S_OK
}

unsafe extern "win64" fn ac_get_device_period(
    _this: *mut c_void,
    phns_default_device_period: *mut i64,
    phns_minimum_device_period: *mut i64,
) -> i32 {
    let _g = SudGuard::enter();
    if phns_default_device_period.is_null() && phns_minimum_device_period.is_null() {
        return E_POINTER;
    }
    if !phns_default_device_period.is_null() {
        unsafe { *phns_default_device_period = DEFAULT_PERIOD_HNS };
    }
    if !phns_minimum_device_period.is_null() {
        unsafe { *phns_minimum_device_period = MIN_PERIOD_HNS };
    }
    S_OK
}

unsafe extern "win64" fn ac_start(this: *mut c_void) -> i32 {
    let _g = SudGuard::enter();
    let obj = unsafe { &*(this as *const AudioClientObj) };
    let Ok(mut g) = obj.state.inner.lock() else {
        return E_OUTOFMEMORY;
    };
    if !g.initialized {
        return AUDCLNT_E_NOT_INITIALIZED;
    }
    if g.running {
        return AUDCLNT_E_NOT_STOPPED;
    }
    if (g.stream_flags & AUDCLNT_STREAMFLAGS_EVENTCALLBACK) != 0 && g.event_handle == 0 {
        return AUDCLNT_E_EVENTHANDLE_NOT_SET;
    }
    obj.state.stop_signal.store(false, Ordering::SeqCst);
    let fmt = g.format;
    let period_frames = g.period_frames;
    let st = Arc::clone(&obj.state);
    match std::thread::Builder::new()
        .name("gb-wasapi-render".into())
        .spawn(move || render_worker_loop(st, fmt, period_frames))
    {
        Ok(handle) => {
            g.running = true;
            g.worker = Some(handle);
            S_OK
        }
        Err(_) => E_OUTOFMEMORY,
    }
}

unsafe extern "win64" fn ac_stop(this: *mut c_void) -> i32 {
    let _g = SudGuard::enter();
    let obj = unsafe { &*(this as *const AudioClientObj) };
    let was_running = {
        let Ok(g) = obj.state.inner.lock() else {
            return E_OUTOFMEMORY;
        };
        if !g.initialized {
            return AUDCLNT_E_NOT_INITIALIZED;
        }
        g.running
    };
    if !was_running {
        return S_FALSE;
    }
    obj.state.stop_worker();
    S_OK
}

unsafe extern "win64" fn ac_reset(this: *mut c_void) -> i32 {
    let _g = SudGuard::enter();
    let obj = unsafe { &*(this as *const AudioClientObj) };
    let Ok(mut g) = obj.state.inner.lock() else {
        return E_OUTOFMEMORY;
    };
    if !g.initialized {
        return AUDCLNT_E_NOT_INITIALIZED;
    }
    if g.running {
        return AUDCLNT_E_NOT_STOPPED;
    }
    g.ring.clear();
    g.pending_get_frames = None;
    obj.state.frames_played.store(0, Ordering::Release);
    obj.state
        .last_qpc_hns
        .store(monotonic_hns(), Ordering::Release);
    S_OK
}

unsafe extern "win64" fn ac_set_event_handle(this: *mut c_void, event_handle: u64) -> i32 {
    let _g = SudGuard::enter();
    if event_handle == 0 {
        return E_INVALIDARG;
    }
    let obj = unsafe { &*(this as *const AudioClientObj) };
    let Ok(mut g) = obj.state.inner.lock() else {
        return E_OUTOFMEMORY;
    };
    if !g.initialized {
        return AUDCLNT_E_NOT_INITIALIZED;
    }
    if (g.stream_flags & AUDCLNT_STREAMFLAGS_EVENTCALLBACK) == 0 {
        return AUDCLNT_E_EVENTHANDLE_NOT_EXPECTED;
    }
    g.event_handle = event_handle;
    S_OK
}

unsafe extern "win64" fn ac_get_service(
    this: *mut c_void,
    riid: *const [u8; 16],
    ppv: *mut *mut c_void,
) -> i32 {
    let _g = SudGuard::enter();
    if ppv.is_null() || riid.is_null() {
        return E_POINTER;
    }
    let obj = unsafe { &*(this as *const AudioClientObj) };
    {
        let Ok(g) = obj.state.inner.lock() else {
            return E_OUTOFMEMORY;
        };
        if !g.initialized {
            unsafe { *ppv = ptr::null_mut() };
            return AUDCLNT_E_NOT_INITIALIZED;
        }
    }
    let g = unsafe { *riid };
    if g == IID_IAUDIORENDERCLIENT {
        let rc = Box::new(AudioRenderClientObj {
            vtable: AUDIO_RENDER_CLIENT_VTBL.as_ptr(),
            refcount: AtomicU32::new(1),
            state: Arc::clone(&obj.state),
        });
        unsafe { *ppv = Box::into_raw(rc) as *mut c_void };
        S_OK
    } else if g == IID_IAUDIOCLOCK {
        let clk = Box::new(AudioClockObj {
            vtable: AUDIO_CLOCK_VTBL.as_ptr(),
            refcount: AtomicU32::new(1),
            state: Arc::clone(&obj.state),
        });
        unsafe { *ppv = Box::into_raw(clk) as *mut c_void };
        S_OK
    } else if g == IID_ISIMPLEAUDIOVOLUME {
        let vol = Box::new(SimpleAudioVolumeObj {
            vtable: SIMPLE_AUDIO_VOL_VTBL.as_ptr(),
            refcount: AtomicU32::new(1),
            state: Arc::clone(&obj.state),
        });
        unsafe { *ppv = Box::into_raw(vol) as *mut c_void };
        S_OK
    } else if g == IID_IAUDIOSESSIONCONTROL {
        let sc = Box::new(AudioSessionControlObj {
            vtable: AUDIO_SESSION_CTRL_VTBL.as_ptr(),
            refcount: AtomicU32::new(1),
            state: Arc::clone(&obj.state),
        });
        unsafe { *ppv = Box::into_raw(sc) as *mut c_void };
        S_OK
    } else if g == IID_IAUDIOCLIENT || g == IID_IAUDIOCLIENT2 || g == IID_IAUDIOCLIENT3 {
        obj.refcount.fetch_add(1, Ordering::Relaxed);
        unsafe { *ppv = this };
        S_OK
    } else {
        unsafe { *ppv = ptr::null_mut() };
        E_NOINTERFACE
    }
}

// --- IAudioClient2 methods (slots 15..17) ---

unsafe extern "win64" fn ac2_is_offload_capable(
    _this: *mut c_void,
    _category: u32,
    pb_offload_capable: *mut i32,
) -> i32 {
    let _g = SudGuard::enter();
    if pb_offload_capable.is_null() {
        return E_POINTER;
    }
    unsafe { *pb_offload_capable = 0 };
    S_OK
}

unsafe extern "win64" fn ac2_set_client_properties(
    _this: *mut c_void,
    p_properties: *const AudioClientProperties,
) -> i32 {
    let _g = SudGuard::enter();
    if p_properties.is_null() {
        return E_POINTER;
    }
    S_OK
}

unsafe extern "win64" fn ac2_get_buffer_size_limits(
    _this: *mut c_void,
    p_format: *const WaveFormatEx,
    _b_event_driven: i32,
    phns_min_buffer_duration: *mut i64,
    phns_max_buffer_duration: *mut i64,
) -> i32 {
    let _g = SudGuard::enter();
    if p_format.is_null()
        || phns_min_buffer_duration.is_null()
        || phns_max_buffer_duration.is_null()
    {
        return E_POINTER;
    }
    if parse_wave_format(p_format).is_none() {
        return AUDCLNT_E_UNSUPPORTED_FORMAT;
    }
    unsafe {
        *phns_min_buffer_duration = MIN_PERIOD_HNS;
        *phns_max_buffer_duration = 20_000_000; // 2 seconds
    }
    S_OK
}

// --- IAudioClient3 methods (slots 18..20) ---

unsafe extern "win64" fn ac3_get_shared_mode_engine_period(
    _this: *mut c_void,
    p_format: *const WaveFormatEx,
    p_default_period_in_frames: *mut u32,
    p_fundamental_period_in_frames: *mut u32,
    p_min_period_in_frames: *mut u32,
    p_max_period_in_frames: *mut u32,
) -> i32 {
    let _g = SudGuard::enter();
    if p_format.is_null()
        || p_default_period_in_frames.is_null()
        || p_fundamental_period_in_frames.is_null()
        || p_min_period_in_frames.is_null()
        || p_max_period_in_frames.is_null()
    {
        return E_POINTER;
    }
    let Some(parsed) = parse_wave_format(p_format) else {
        return AUDCLNT_E_UNSUPPORTED_FORMAT;
    };
    let def_fr = hns_to_frames(DEFAULT_PERIOD_HNS, parsed.sample_rate).max(64);
    let min_fr = hns_to_frames(MIN_PERIOD_HNS, parsed.sample_rate).max(32);
    unsafe {
        *p_default_period_in_frames = def_fr;
        *p_fundamental_period_in_frames = min_fr;
        *p_min_period_in_frames = min_fr;
        *p_max_period_in_frames = def_fr;
    }
    S_OK
}

unsafe extern "win64" fn ac3_get_current_shared_mode_engine_period(
    this: *mut c_void,
    pp_format: *mut *mut WaveFormatEx,
    p_current_period_in_frames: *mut u32,
) -> i32 {
    let _g = SudGuard::enter();
    if pp_format.is_null() || p_current_period_in_frames.is_null() {
        return E_POINTER;
    }
    let obj = unsafe { &*(this as *const AudioClientObj) };
    let (fmt_struct, period_fr) = {
        let Ok(g) = obj.state.inner.lock() else {
            return E_OUTOFMEMORY;
        };
        if g.initialized {
            (g.format.to_wave_format_extensible(), g.period_frames)
        } else {
            let def = ParsedFormat::default();
            (
                def.to_wave_format_extensible(),
                hns_to_frames(DEFAULT_PERIOD_HNS, def.sample_rate),
            )
        }
    };
    let mem = alloc_com_bytes(core::mem::size_of::<WaveFormatExtensible>());
    if mem.is_null() {
        return E_OUTOFMEMORY;
    }
    unsafe {
        ptr::write_unaligned(mem as *mut WaveFormatExtensible, fmt_struct);
        *pp_format = mem as *mut WaveFormatEx;
        *p_current_period_in_frames = period_fr;
    }
    S_OK
}

unsafe extern "win64" fn ac3_initialize_shared_audio_stream(
    this: *mut c_void,
    stream_flags: u32,
    period_in_frames: u32,
    p_format: *const WaveFormatEx,
    audio_session_guid: *const [u8; 16],
) -> i32 {
    let _g = SudGuard::enter();
    let obj = unsafe { &*(this as *const AudioClientObj) };
    initialize_client_common(
        &obj.state,
        InitParams {
            share_mode: AUDCLNT_SHAREMODE_SHARED,
            stream_flags,
            hns_buffer_duration: 0,
            hns_periodicity: 0,
            explicit_period_frames: Some(period_in_frames),
            p_format,
            session_guid: audio_session_guid,
        },
    )
}

static AUDIO_CLIENT_VTBL: [SyncPtr; 21] = [
    // IUnknown (0..2)
    SyncPtr(ac_qi as *const c_void),
    SyncPtr(ac_addref as *const c_void),
    SyncPtr(ac_release as *const c_void),
    // IAudioClient (3..14)
    SyncPtr(ac_initialize as *const c_void),
    SyncPtr(ac_get_buffer_size as *const c_void),
    SyncPtr(ac_get_stream_latency as *const c_void),
    SyncPtr(ac_get_current_padding as *const c_void),
    SyncPtr(ac_is_format_supported as *const c_void),
    SyncPtr(ac_get_mix_format as *const c_void),
    SyncPtr(ac_get_device_period as *const c_void),
    SyncPtr(ac_start as *const c_void),
    SyncPtr(ac_stop as *const c_void),
    SyncPtr(ac_reset as *const c_void),
    SyncPtr(ac_set_event_handle as *const c_void),
    SyncPtr(ac_get_service as *const c_void),
    // IAudioClient2 (15..17)
    SyncPtr(ac2_is_offload_capable as *const c_void),
    SyncPtr(ac2_set_client_properties as *const c_void),
    SyncPtr(ac2_get_buffer_size_limits as *const c_void),
    // IAudioClient3 (18..20)
    SyncPtr(ac3_get_shared_mode_engine_period as *const c_void),
    SyncPtr(ac3_get_current_shared_mode_engine_period as *const c_void),
    SyncPtr(ac3_initialize_shared_audio_stream as *const c_void),
];

// === 7. IAudioRenderClient (5 vtable slots) ===

#[repr(C)]
struct AudioRenderClientObj {
    vtable: *const SyncPtr,
    refcount: AtomicU32,
    state: Arc<AudioClientState>,
}

unsafe extern "win64" fn rc_qi(
    this: *mut c_void,
    riid: *const [u8; 16],
    ppv: *mut *mut c_void,
) -> i32 {
    let _g = SudGuard::enter();
    if ppv.is_null() || riid.is_null() {
        return E_POINTER;
    }
    let g = unsafe { *riid };
    if g == IID_IUNKNOWN || g == IID_IAUDIORENDERCLIENT {
        let obj = unsafe { &*(this as *const AudioRenderClientObj) };
        obj.refcount.fetch_add(1, Ordering::Relaxed);
        unsafe { *ppv = this };
        S_OK
    } else {
        unsafe { *ppv = ptr::null_mut() };
        E_NOINTERFACE
    }
}

unsafe extern "win64" fn rc_addref(this: *mut c_void) -> u32 {
    let _g = SudGuard::enter();
    let obj = unsafe { &*(this as *const AudioRenderClientObj) };
    obj.refcount.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "win64" fn rc_release(this: *mut c_void) -> u32 {
    let _g = SudGuard::enter();
    let obj = unsafe { &*(this as *const AudioRenderClientObj) };
    let prev = obj.refcount.fetch_sub(1, Ordering::AcqRel);
    if prev == 1 {
        unsafe { drop(Box::from_raw(this as *mut AudioRenderClientObj)) };
        0
    } else {
        prev.saturating_sub(1)
    }
}

unsafe extern "win64" fn rc_get_buffer(
    this: *mut c_void,
    num_frames_requested: u32,
    pp_data: *mut *mut u8,
) -> i32 {
    let _g = SudGuard::enter();
    if pp_data.is_null() {
        return E_POINTER;
    }
    let obj = unsafe { &*(this as *const AudioRenderClientObj) };
    let Ok(mut g) = obj.state.inner.lock() else {
        return E_OUTOFMEMORY;
    };
    if !g.initialized {
        unsafe { *pp_data = ptr::null_mut() };
        return AUDCLNT_E_NOT_INITIALIZED;
    }
    if g.pending_get_frames.is_some() {
        unsafe { *pp_data = ptr::null_mut() };
        return AUDCLNT_E_OUT_OF_ORDER;
    }
    if num_frames_requested > g.ring.free_frames() {
        unsafe { *pp_data = ptr::null_mut() };
        return AUDCLNT_E_BUFFER_TOO_LARGE;
    }
    let byte_len = (num_frames_requested as usize).saturating_mul(g.format.block_align as usize);
    let silence = g.format.sample_fmt.silence_byte();
    if byte_len > 0 && byte_len <= g.staging.len() {
        g.staging[..byte_len].fill(silence);
    }
    g.pending_get_frames = Some(num_frames_requested);
    unsafe { *pp_data = g.staging.as_mut_ptr() };
    S_OK
}

unsafe extern "win64" fn rc_release_buffer(
    this: *mut c_void,
    num_frames_written: u32,
    dw_flags: u32,
) -> i32 {
    let _g = SudGuard::enter();
    let obj = unsafe { &*(this as *const AudioRenderClientObj) };
    let Ok(mut g) = obj.state.inner.lock() else {
        return E_OUTOFMEMORY;
    };
    if !g.initialized {
        return AUDCLNT_E_NOT_INITIALIZED;
    }
    let Some(requested) = g.pending_get_frames else {
        return AUDCLNT_E_OUT_OF_ORDER;
    };
    if num_frames_written > requested {
        return AUDCLNT_E_INVALID_SIZE;
    }
    g.pending_get_frames = None;
    if num_frames_written > 0 {
        let silence = g.format.sample_fmt.silence_byte();
        if (dw_flags & AUDCLNT_BUFFERFLAGS_SILENT) != 0 {
            g.ring.push_silence(num_frames_written, silence);
        } else {
            let byte_len =
                (num_frames_written as usize).saturating_mul(g.format.block_align as usize);
            let inner = &mut *g;
            let len = byte_len.min(inner.staging.len());
            inner.ring.push_bytes(&inner.staging[..len]);
        }
    }
    S_OK
}

static AUDIO_RENDER_CLIENT_VTBL: [SyncPtr; 5] = [
    SyncPtr(rc_qi as *const c_void),
    SyncPtr(rc_addref as *const c_void),
    SyncPtr(rc_release as *const c_void),
    SyncPtr(rc_get_buffer as *const c_void),
    SyncPtr(rc_release_buffer as *const c_void),
];

// === 8. IAudioClock (6 vtable slots) ===

#[repr(C)]
struct AudioClockObj {
    vtable: *const SyncPtr,
    refcount: AtomicU32,
    state: Arc<AudioClientState>,
}

unsafe extern "win64" fn clk_qi(
    this: *mut c_void,
    riid: *const [u8; 16],
    ppv: *mut *mut c_void,
) -> i32 {
    let _g = SudGuard::enter();
    if ppv.is_null() || riid.is_null() {
        return E_POINTER;
    }
    let g = unsafe { *riid };
    if g == IID_IUNKNOWN || g == IID_IAUDIOCLOCK {
        let obj = unsafe { &*(this as *const AudioClockObj) };
        obj.refcount.fetch_add(1, Ordering::Relaxed);
        unsafe { *ppv = this };
        S_OK
    } else {
        unsafe { *ppv = ptr::null_mut() };
        E_NOINTERFACE
    }
}

unsafe extern "win64" fn clk_addref(this: *mut c_void) -> u32 {
    let _g = SudGuard::enter();
    let obj = unsafe { &*(this as *const AudioClockObj) };
    obj.refcount.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "win64" fn clk_release(this: *mut c_void) -> u32 {
    let _g = SudGuard::enter();
    let obj = unsafe { &*(this as *const AudioClockObj) };
    let prev = obj.refcount.fetch_sub(1, Ordering::AcqRel);
    if prev == 1 {
        unsafe { drop(Box::from_raw(this as *mut AudioClockObj)) };
        0
    } else {
        prev.saturating_sub(1)
    }
}

unsafe extern "win64" fn clk_get_frequency(this: *mut c_void, pu64_frequency: *mut u64) -> i32 {
    let _g = SudGuard::enter();
    if pu64_frequency.is_null() {
        return E_POINTER;
    }
    let obj = unsafe { &*(this as *const AudioClockObj) };
    let Ok(g) = obj.state.inner.lock() else {
        return E_OUTOFMEMORY;
    };
    let freq = u64::from(g.format.sample_rate) * u64::from(g.format.block_align);
    unsafe { *pu64_frequency = freq };
    S_OK
}

unsafe extern "win64" fn clk_get_position(
    this: *mut c_void,
    pu64_position: *mut u64,
    pu64_qpc_position: *mut u64,
) -> i32 {
    let _g = SudGuard::enter();
    if pu64_position.is_null() {
        return E_POINTER;
    }
    let obj = unsafe { &*(this as *const AudioClockObj) };
    let block_align = obj
        .state
        .inner
        .lock()
        .map(|g| u64::from(g.format.block_align))
        .unwrap_or(8);
    let pos = obj.state.frames_played.load(Ordering::Acquire) * block_align;
    unsafe { *pu64_position = pos };
    if !pu64_qpc_position.is_null() {
        let qpc = obj.state.last_qpc_hns.load(Ordering::Acquire);
        let val = if qpc != 0 { qpc } else { monotonic_hns() };
        unsafe { *pu64_qpc_position = val };
    }
    S_OK
}

unsafe extern "win64" fn clk_get_characteristics(
    _this: *mut c_void,
    pdw_characteristics: *mut u32,
) -> i32 {
    let _g = SudGuard::enter();
    if pdw_characteristics.is_null() {
        return E_POINTER;
    }
    unsafe { *pdw_characteristics = AUDIOCLOCK_CHARACTERISTIC_FIXED_FREQ };
    S_OK
}

static AUDIO_CLOCK_VTBL: [SyncPtr; 6] = [
    SyncPtr(clk_qi as *const c_void),
    SyncPtr(clk_addref as *const c_void),
    SyncPtr(clk_release as *const c_void),
    SyncPtr(clk_get_frequency as *const c_void),
    SyncPtr(clk_get_position as *const c_void),
    SyncPtr(clk_get_characteristics as *const c_void),
];

// === 9. ISimpleAudioVolume (7 vtable slots) ===

#[repr(C)]
struct SimpleAudioVolumeObj {
    vtable: *const SyncPtr,
    refcount: AtomicU32,
    state: Arc<AudioClientState>,
}

unsafe extern "win64" fn sv_qi(
    this: *mut c_void,
    riid: *const [u8; 16],
    ppv: *mut *mut c_void,
) -> i32 {
    let _g = SudGuard::enter();
    if ppv.is_null() || riid.is_null() {
        return E_POINTER;
    }
    let g = unsafe { *riid };
    if g == IID_IUNKNOWN || g == IID_ISIMPLEAUDIOVOLUME {
        let obj = unsafe { &*(this as *const SimpleAudioVolumeObj) };
        obj.refcount.fetch_add(1, Ordering::Relaxed);
        unsafe { *ppv = this };
        S_OK
    } else {
        unsafe { *ppv = ptr::null_mut() };
        E_NOINTERFACE
    }
}

unsafe extern "win64" fn sv_addref(this: *mut c_void) -> u32 {
    let _g = SudGuard::enter();
    let obj = unsafe { &*(this as *const SimpleAudioVolumeObj) };
    obj.refcount.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "win64" fn sv_release(this: *mut c_void) -> u32 {
    let _g = SudGuard::enter();
    let obj = unsafe { &*(this as *const SimpleAudioVolumeObj) };
    let prev = obj.refcount.fetch_sub(1, Ordering::AcqRel);
    if prev == 1 {
        unsafe { drop(Box::from_raw(this as *mut SimpleAudioVolumeObj)) };
        0
    } else {
        prev.saturating_sub(1)
    }
}

unsafe extern "win64" fn sv_set_master_volume(
    this: *mut c_void,
    f_level: f32,
    _event_context: *const [u8; 16],
) -> i32 {
    let _g = SudGuard::enter();
    if f_level.is_nan() || !(0.0..=1.0).contains(&f_level) {
        return E_INVALIDARG;
    }
    let obj = unsafe { &*(this as *const SimpleAudioVolumeObj) };
    obj.state
        .session_volume_bits
        .store(f_level.to_bits(), Ordering::Relaxed);
    S_OK
}

unsafe extern "win64" fn sv_get_master_volume(this: *mut c_void, pf_level: *mut f32) -> i32 {
    let _g = SudGuard::enter();
    if pf_level.is_null() {
        return E_POINTER;
    }
    let obj = unsafe { &*(this as *const SimpleAudioVolumeObj) };
    let v = f32::from_bits(obj.state.session_volume_bits.load(Ordering::Relaxed));
    unsafe { *pf_level = v };
    S_OK
}

unsafe extern "win64" fn sv_set_mute(
    this: *mut c_void,
    b_mute: i32,
    _event_context: *const [u8; 16],
) -> i32 {
    let _g = SudGuard::enter();
    let obj = unsafe { &*(this as *const SimpleAudioVolumeObj) };
    obj.state.session_mute.store(b_mute != 0, Ordering::Relaxed);
    S_OK
}

unsafe extern "win64" fn sv_get_mute(this: *mut c_void, pb_mute: *mut i32) -> i32 {
    let _g = SudGuard::enter();
    if pb_mute.is_null() {
        return E_POINTER;
    }
    let obj = unsafe { &*(this as *const SimpleAudioVolumeObj) };
    unsafe { *pb_mute = i32::from(obj.state.session_mute.load(Ordering::Relaxed)) };
    S_OK
}

static SIMPLE_AUDIO_VOL_VTBL: [SyncPtr; 7] = [
    SyncPtr(sv_qi as *const c_void),
    SyncPtr(sv_addref as *const c_void),
    SyncPtr(sv_release as *const c_void),
    SyncPtr(sv_set_master_volume as *const c_void),
    SyncPtr(sv_get_master_volume as *const c_void),
    SyncPtr(sv_set_mute as *const c_void),
    SyncPtr(sv_get_mute as *const c_void),
];

// === 10. IAudioSessionControl (12 vtable slots) ===

#[repr(C)]
struct AudioSessionControlObj {
    vtable: *const SyncPtr,
    refcount: AtomicU32,
    state: Arc<AudioClientState>,
}

unsafe extern "win64" fn sc_qi(
    this: *mut c_void,
    riid: *const [u8; 16],
    ppv: *mut *mut c_void,
) -> i32 {
    let _g = SudGuard::enter();
    if ppv.is_null() || riid.is_null() {
        return E_POINTER;
    }
    let g = unsafe { *riid };
    if g == IID_IUNKNOWN || g == IID_IAUDIOSESSIONCONTROL {
        let obj = unsafe { &*(this as *const AudioSessionControlObj) };
        obj.refcount.fetch_add(1, Ordering::Relaxed);
        unsafe { *ppv = this };
        S_OK
    } else {
        unsafe { *ppv = ptr::null_mut() };
        E_NOINTERFACE
    }
}

unsafe extern "win64" fn sc_addref(this: *mut c_void) -> u32 {
    let _g = SudGuard::enter();
    let obj = unsafe { &*(this as *const AudioSessionControlObj) };
    obj.refcount.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "win64" fn sc_release(this: *mut c_void) -> u32 {
    let _g = SudGuard::enter();
    let obj = unsafe { &*(this as *const AudioSessionControlObj) };
    let prev = obj.refcount.fetch_sub(1, Ordering::AcqRel);
    if prev == 1 {
        unsafe { drop(Box::from_raw(this as *mut AudioSessionControlObj)) };
        0
    } else {
        prev.saturating_sub(1)
    }
}

unsafe extern "win64" fn sc_get_state(this: *mut c_void, p_ret_val: *mut u32) -> i32 {
    let _g = SudGuard::enter();
    if p_ret_val.is_null() {
        return E_POINTER;
    }
    let obj = unsafe { &*(this as *const AudioSessionControlObj) };
    let active = obj.state.inner.lock().map(|g| g.running).unwrap_or(false);
    // AudioSessionStateInactive = 0, AudioSessionStateActive = 1
    unsafe { *p_ret_val = u32::from(active) };
    S_OK
}

unsafe extern "win64" fn sc_get_display_name(this: *mut c_void, p_ret_val: *mut *mut u16) -> i32 {
    let _g = SudGuard::enter();
    if p_ret_val.is_null() {
        return E_POINTER;
    }
    let obj = unsafe { &*(this as *const AudioSessionControlObj) };
    let name = obj
        .state
        .inner
        .lock()
        .map(|g| g.session_display_name.clone())
        .unwrap_or_default();
    let ptr = alloc_com_wide_str(&name);
    if ptr.is_null() {
        return E_OUTOFMEMORY;
    }
    unsafe { *p_ret_val = ptr };
    S_OK
}

unsafe extern "win64" fn sc_set_display_name(
    this: *mut c_void,
    value: *const u16,
    _event_context: *const [u8; 16],
) -> i32 {
    let _g = SudGuard::enter();
    if value.is_null() {
        return E_POINTER;
    }
    let obj = unsafe { &*(this as *const AudioSessionControlObj) };
    if let Ok(mut g) = obj.state.inner.lock() {
        g.session_display_name = read_wide_string(value);
    }
    S_OK
}

unsafe extern "win64" fn sc_get_icon_path(this: *mut c_void, p_ret_val: *mut *mut u16) -> i32 {
    let _g = SudGuard::enter();
    if p_ret_val.is_null() {
        return E_POINTER;
    }
    let obj = unsafe { &*(this as *const AudioSessionControlObj) };
    let path = obj
        .state
        .inner
        .lock()
        .map(|g| g.session_icon_path.clone())
        .unwrap_or_default();
    let ptr = alloc_com_wide_str(&path);
    if ptr.is_null() {
        return E_OUTOFMEMORY;
    }
    unsafe { *p_ret_val = ptr };
    S_OK
}

unsafe extern "win64" fn sc_set_icon_path(
    this: *mut c_void,
    value: *const u16,
    _event_context: *const [u8; 16],
) -> i32 {
    let _g = SudGuard::enter();
    if value.is_null() {
        return E_POINTER;
    }
    let obj = unsafe { &*(this as *const AudioSessionControlObj) };
    if let Ok(mut g) = obj.state.inner.lock() {
        g.session_icon_path = read_wide_string(value);
    }
    S_OK
}

unsafe extern "win64" fn sc_get_grouping_param(this: *mut c_void, p_ret_val: *mut [u8; 16]) -> i32 {
    let _g = SudGuard::enter();
    if p_ret_val.is_null() {
        return E_POINTER;
    }
    let obj = unsafe { &*(this as *const AudioSessionControlObj) };
    let grp = obj
        .state
        .inner
        .lock()
        .map(|g| g.session_grouping)
        .unwrap_or([0u8; 16]);
    unsafe { *p_ret_val = grp };
    S_OK
}

unsafe extern "win64" fn sc_set_grouping_param(
    this: *mut c_void,
    override_guid: *const [u8; 16],
    _event_context: *const [u8; 16],
) -> i32 {
    let _g = SudGuard::enter();
    if override_guid.is_null() {
        return E_POINTER;
    }
    let obj = unsafe { &*(this as *const AudioSessionControlObj) };
    if let Ok(mut g) = obj.state.inner.lock() {
        g.session_grouping = unsafe { *override_guid };
    }
    S_OK
}

unsafe extern "win64" fn sc_register_notify(
    _this: *mut c_void,
    new_notifications: *mut c_void,
) -> i32 {
    let _g = SudGuard::enter();
    if new_notifications.is_null() {
        return E_POINTER;
    }
    S_OK
}

unsafe extern "win64" fn sc_unregister_notify(
    _this: *mut c_void,
    new_notifications: *mut c_void,
) -> i32 {
    let _g = SudGuard::enter();
    if new_notifications.is_null() {
        return E_POINTER;
    }
    S_OK
}

static AUDIO_SESSION_CTRL_VTBL: [SyncPtr; 12] = [
    SyncPtr(sc_qi as *const c_void),
    SyncPtr(sc_addref as *const c_void),
    SyncPtr(sc_release as *const c_void),
    SyncPtr(sc_get_state as *const c_void),
    SyncPtr(sc_get_display_name as *const c_void),
    SyncPtr(sc_set_display_name as *const c_void),
    SyncPtr(sc_get_icon_path as *const c_void),
    SyncPtr(sc_set_icon_path as *const c_void),
    SyncPtr(sc_get_grouping_param as *const c_void),
    SyncPtr(sc_set_grouping_param as *const c_void),
    SyncPtr(sc_register_notify as *const c_void),
    SyncPtr(sc_unregister_notify as *const c_void),
];

// === 11. IAudioEndpointVolume (21 vtable slots) ===

#[repr(C)]
struct AudioEndpointVolumeObj {
    vtable: *const SyncPtr,
    refcount: AtomicU32,
}

unsafe extern "win64" fn ev_qi(
    this: *mut c_void,
    riid: *const [u8; 16],
    ppv: *mut *mut c_void,
) -> i32 {
    let _g = SudGuard::enter();
    if ppv.is_null() || riid.is_null() {
        return E_POINTER;
    }
    let g = unsafe { *riid };
    if g == IID_IUNKNOWN || g == IID_IAUDIOENDPOINTVOLUME {
        let obj = unsafe { &*(this as *const AudioEndpointVolumeObj) };
        obj.refcount.fetch_add(1, Ordering::Relaxed);
        unsafe { *ppv = this };
        S_OK
    } else {
        unsafe { *ppv = ptr::null_mut() };
        E_NOINTERFACE
    }
}

unsafe extern "win64" fn ev_addref(this: *mut c_void) -> u32 {
    let _g = SudGuard::enter();
    let obj = unsafe { &*(this as *const AudioEndpointVolumeObj) };
    obj.refcount.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "win64" fn ev_release(this: *mut c_void) -> u32 {
    let _g = SudGuard::enter();
    let obj = unsafe { &*(this as *const AudioEndpointVolumeObj) };
    let prev = obj.refcount.fetch_sub(1, Ordering::AcqRel);
    if prev == 1 {
        unsafe { drop(Box::from_raw(this as *mut AudioEndpointVolumeObj)) };
        0
    } else {
        prev.saturating_sub(1)
    }
}

unsafe extern "win64" fn ev_register_notify(_this: *mut c_void, p_notify: *mut c_void) -> i32 {
    let _g = SudGuard::enter();
    if p_notify.is_null() {
        return E_POINTER;
    }
    S_OK
}

unsafe extern "win64" fn ev_unregister_notify(_this: *mut c_void, p_notify: *mut c_void) -> i32 {
    let _g = SudGuard::enter();
    if p_notify.is_null() {
        return E_POINTER;
    }
    S_OK
}

unsafe extern "win64" fn ev_get_channel_count(
    _this: *mut c_void,
    pn_channel_count: *mut u32,
) -> i32 {
    let _g = SudGuard::enter();
    if pn_channel_count.is_null() {
        return E_POINTER;
    }
    unsafe { *pn_channel_count = u32::from(DEFAULT_CHANNELS) };
    S_OK
}

unsafe extern "win64" fn ev_set_master_volume_db(
    _this: *mut c_void,
    f_level_db: f32,
    _ctx: *const [u8; 16],
) -> i32 {
    let _g = SudGuard::enter();
    if f_level_db.is_nan() || !(ENDPOINT_MIN_DB..=ENDPOINT_MAX_DB).contains(&f_level_db) {
        return E_INVALIDARG;
    }
    let s = db_to_scalar(f_level_db);
    let bits = s.to_bits();
    ENDPOINT_VOLUME_BITS.store(bits, Ordering::Relaxed);
    ENDPOINT_CH0_VOLUME_BITS.store(bits, Ordering::Relaxed);
    ENDPOINT_CH1_VOLUME_BITS.store(bits, Ordering::Relaxed);
    S_OK
}

unsafe extern "win64" fn ev_set_master_volume_scalar(
    _this: *mut c_void,
    f_level: f32,
    _ctx: *const [u8; 16],
) -> i32 {
    let _g = SudGuard::enter();
    if f_level.is_nan() || !(0.0..=1.0).contains(&f_level) {
        return E_INVALIDARG;
    }
    let bits = f_level.to_bits();
    ENDPOINT_VOLUME_BITS.store(bits, Ordering::Relaxed);
    ENDPOINT_CH0_VOLUME_BITS.store(bits, Ordering::Relaxed);
    ENDPOINT_CH1_VOLUME_BITS.store(bits, Ordering::Relaxed);
    S_OK
}

unsafe extern "win64" fn ev_get_master_volume_db(_this: *mut c_void, pf_level_db: *mut f32) -> i32 {
    let _g = SudGuard::enter();
    if pf_level_db.is_null() {
        return E_POINTER;
    }
    unsafe { *pf_level_db = scalar_to_db(endpoint_volume_scalar()) };
    S_OK
}

unsafe extern "win64" fn ev_get_master_volume_scalar(
    _this: *mut c_void,
    pf_level: *mut f32,
) -> i32 {
    let _g = SudGuard::enter();
    if pf_level.is_null() {
        return E_POINTER;
    }
    unsafe { *pf_level = endpoint_volume_scalar() };
    S_OK
}

unsafe extern "win64" fn ev_set_channel_volume_db(
    _this: *mut c_void,
    n_channel: u32,
    f_level_db: f32,
    _ctx: *const [u8; 16],
) -> i32 {
    let _g = SudGuard::enter();
    if n_channel >= u32::from(DEFAULT_CHANNELS)
        || f_level_db.is_nan()
        || !(ENDPOINT_MIN_DB..=ENDPOINT_MAX_DB).contains(&f_level_db)
    {
        return E_INVALIDARG;
    }
    let bits = db_to_scalar(f_level_db).to_bits();
    if n_channel == 0 {
        ENDPOINT_CH0_VOLUME_BITS.store(bits, Ordering::Relaxed);
    } else {
        ENDPOINT_CH1_VOLUME_BITS.store(bits, Ordering::Relaxed);
    }
    S_OK
}

unsafe extern "win64" fn ev_set_channel_volume_scalar(
    _this: *mut c_void,
    n_channel: u32,
    f_level: f32,
    _ctx: *const [u8; 16],
) -> i32 {
    let _g = SudGuard::enter();
    if n_channel >= u32::from(DEFAULT_CHANNELS)
        || f_level.is_nan()
        || !(0.0..=1.0).contains(&f_level)
    {
        return E_INVALIDARG;
    }
    let bits = f_level.to_bits();
    if n_channel == 0 {
        ENDPOINT_CH0_VOLUME_BITS.store(bits, Ordering::Relaxed);
    } else {
        ENDPOINT_CH1_VOLUME_BITS.store(bits, Ordering::Relaxed);
    }
    S_OK
}

unsafe extern "win64" fn ev_get_channel_volume_db(
    _this: *mut c_void,
    n_channel: u32,
    pf_level_db: *mut f32,
) -> i32 {
    let _g = SudGuard::enter();
    if pf_level_db.is_null() {
        return E_POINTER;
    }
    let s = match n_channel {
        0 => f32::from_bits(ENDPOINT_CH0_VOLUME_BITS.load(Ordering::Relaxed)),
        1 => f32::from_bits(ENDPOINT_CH1_VOLUME_BITS.load(Ordering::Relaxed)),
        _ => return E_INVALIDARG,
    };
    unsafe { *pf_level_db = scalar_to_db(s) };
    S_OK
}

unsafe extern "win64" fn ev_get_channel_volume_scalar(
    _this: *mut c_void,
    n_channel: u32,
    pf_level: *mut f32,
) -> i32 {
    let _g = SudGuard::enter();
    if pf_level.is_null() {
        return E_POINTER;
    }
    let s = match n_channel {
        0 => f32::from_bits(ENDPOINT_CH0_VOLUME_BITS.load(Ordering::Relaxed)),
        1 => f32::from_bits(ENDPOINT_CH1_VOLUME_BITS.load(Ordering::Relaxed)),
        _ => return E_INVALIDARG,
    };
    unsafe { *pf_level = s };
    S_OK
}

unsafe extern "win64" fn ev_set_mute(
    _this: *mut c_void,
    b_mute: i32,
    _ctx: *const [u8; 16],
) -> i32 {
    let _g = SudGuard::enter();
    ENDPOINT_MUTE.store(b_mute != 0, Ordering::Relaxed);
    S_OK
}

unsafe extern "win64" fn ev_get_mute(_this: *mut c_void, pb_mute: *mut i32) -> i32 {
    let _g = SudGuard::enter();
    if pb_mute.is_null() {
        return E_POINTER;
    }
    unsafe { *pb_mute = i32::from(ENDPOINT_MUTE.load(Ordering::Relaxed)) };
    S_OK
}

unsafe extern "win64" fn ev_get_volume_step_info(
    _this: *mut c_void,
    pn_step: *mut u32,
    pn_step_count: *mut u32,
) -> i32 {
    let _g = SudGuard::enter();
    if pn_step.is_null() || pn_step_count.is_null() {
        return E_POINTER;
    }
    let step = (endpoint_volume_scalar() * 100.0).round() as u32;
    unsafe {
        *pn_step = step.min(100);
        *pn_step_count = 100;
    }
    S_OK
}

unsafe extern "win64" fn ev_volume_step_up(_this: *mut c_void, _ctx: *const [u8; 16]) -> i32 {
    let _g = SudGuard::enter();
    let next = (endpoint_volume_scalar() + 0.01).min(1.0);
    ENDPOINT_VOLUME_BITS.store(next.to_bits(), Ordering::Relaxed);
    S_OK
}

unsafe extern "win64" fn ev_volume_step_down(_this: *mut c_void, _ctx: *const [u8; 16]) -> i32 {
    let _g = SudGuard::enter();
    let next = (endpoint_volume_scalar() - 0.01).max(0.0);
    ENDPOINT_VOLUME_BITS.store(next.to_bits(), Ordering::Relaxed);
    S_OK
}

unsafe extern "win64" fn ev_query_hardware_support(
    _this: *mut c_void,
    pdw_hardware_support_mask: *mut u32,
) -> i32 {
    let _g = SudGuard::enter();
    if pdw_hardware_support_mask.is_null() {
        return E_POINTER;
    }
    // ENDPOINT_HARDWARE_SUPPORT_VOLUME (0x1) | ENDPOINT_HARDWARE_SUPPORT_MUTE (0x2)
    unsafe { *pdw_hardware_support_mask = 0x3 };
    S_OK
}

unsafe extern "win64" fn ev_get_volume_range(
    _this: *mut c_void,
    pfl_volume_min_db: *mut f32,
    pfl_volume_max_db: *mut f32,
    pfl_volume_increment_db: *mut f32,
) -> i32 {
    let _g = SudGuard::enter();
    if pfl_volume_min_db.is_null()
        || pfl_volume_max_db.is_null()
        || pfl_volume_increment_db.is_null()
    {
        return E_POINTER;
    }
    unsafe {
        *pfl_volume_min_db = ENDPOINT_MIN_DB;
        *pfl_volume_max_db = ENDPOINT_MAX_DB;
        *pfl_volume_increment_db = ENDPOINT_INC_DB;
    }
    S_OK
}

static AUDIO_ENDPOINT_VOL_VTBL: [SyncPtr; 21] = [
    SyncPtr(ev_qi as *const c_void),
    SyncPtr(ev_addref as *const c_void),
    SyncPtr(ev_release as *const c_void),
    SyncPtr(ev_register_notify as *const c_void),
    SyncPtr(ev_unregister_notify as *const c_void),
    SyncPtr(ev_get_channel_count as *const c_void),
    SyncPtr(ev_set_master_volume_db as *const c_void),
    SyncPtr(ev_set_master_volume_scalar as *const c_void),
    SyncPtr(ev_get_master_volume_db as *const c_void),
    SyncPtr(ev_get_master_volume_scalar as *const c_void),
    SyncPtr(ev_set_channel_volume_db as *const c_void),
    SyncPtr(ev_set_channel_volume_scalar as *const c_void),
    SyncPtr(ev_get_channel_volume_db as *const c_void),
    SyncPtr(ev_get_channel_volume_scalar as *const c_void),
    SyncPtr(ev_set_mute as *const c_void),
    SyncPtr(ev_get_mute as *const c_void),
    SyncPtr(ev_get_volume_step_info as *const c_void),
    SyncPtr(ev_volume_step_up as *const c_void),
    SyncPtr(ev_volume_step_down as *const c_void),
    SyncPtr(ev_query_hardware_support as *const c_void),
    SyncPtr(ev_get_volume_range as *const c_void),
];

// ---------------------------------------------------------------------------
// COM DLL Exports + PE32+ Image Builder + Bridge Resolver
// ---------------------------------------------------------------------------

unsafe extern "win64" fn audio_dll_get_class_object(
    rclsid: *const [u8; 16],
    riid: *const [u8; 16],
    ppv: *mut *mut c_void,
) -> i32 {
    let _g = SudGuard::enter();
    if ppv.is_null() || riid.is_null() {
        return E_POINTER;
    }
    if !rclsid.is_null() {
        let clsid = unsafe { *rclsid };
        if clsid != CLSID_MMDEVICEENUMERATOR {
            unsafe { *ppv = ptr::null_mut() };
            return CLASS_E_CLASSNOTAVAILABLE;
        }
    }
    if wasapi_trace_on() {
        eprintln!("[gbexec-wasapi] glassbone_audio64!DllGetClassObject() -> S_OK");
    }
    unsafe { cf_qi(ptr::null_mut(), riid, ppv) }
}

extern "win64" fn audio_dll_can_unload_now() -> i32 {
    let _g = SudGuard::enter();
    S_FALSE
}

/// Resolve exports for `glassbone_audio64.dll` used by `bridge_pe.rs` / `main.rs`.
pub fn resolve_wasapi_shim(dll_name: &str, sym: &str) -> Option<u64> {
    if dll_name.eq_ignore_ascii_case("glassbone_audio64.dll") {
        let addr: usize = match sym {
            "DllGetClassObject" => audio_dll_get_class_object as *const () as usize,
            "DllCanUnloadNow" => audio_dll_can_unload_now as *const () as usize,
            _ => return None,
        };
        return Some(addr as u64);
    }
    None
}

/// Build a minimal, valid clean-room PE32+ DLL (`glassbone_audio64.dll`) exporting
/// `DllCanUnloadNow` and `DllGetClassObject` for `bridge_pe.rs` and unmodified `combase.dll`.
pub fn build_glassbone_audio_pe64() -> Vec<u8> {
    let mut img = vec![0u8; 0x800];
    let w16 = |b: &mut [u8], o: usize, v: u16| b[o..o + 2].copy_from_slice(&v.to_le_bytes());
    let w32 = |b: &mut [u8], o: usize, v: u32| b[o..o + 4].copy_from_slice(&v.to_le_bytes());
    let w64 = |b: &mut [u8], o: usize, v: u64| b[o..o + 8].copy_from_slice(&v.to_le_bytes());

    img[0] = b'M';
    img[1] = b'Z';
    w32(&mut img, 0x3C, 0x80);
    let pe = 0x80;
    img[pe..pe + 4].copy_from_slice(b"PE\0\0");
    w16(&mut img, pe + 4, 0x8664); // AMD64
    w16(&mut img, pe + 6, 2); // 2 sections (.text, .rdata)
    w32(&mut img, pe + 8, 0x6700_0000); // non-zero TimeDateStamp
    w16(&mut img, pe + 20, 0xF0); // SizeOfOptionalHeader
    w16(&mut img, pe + 22, 0x2022); // DLL | EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE

    let opt = pe + 24;
    w16(&mut img, opt, 0x020B); // PE32+
    img[opt + 2] = 14;
    w32(&mut img, opt + 4, 0x1000); // SizeOfCode
    w32(&mut img, opt + 8, 0x1000); // SizeOfInitializedData
    w32(&mut img, opt + 16, 0x1040); // AddressOfEntryPoint (DllMain)
    w32(&mut img, opt + 20, 0x1000); // BaseOfCode
    w64(&mut img, opt + 24, 0x1_8000_0000); // ImageBase
    w32(&mut img, opt + 32, 0x1000); // SectionAlignment
    w32(&mut img, opt + 36, 0x200); // FileAlignment
    w16(&mut img, opt + 40, 6); // MajorOSVersion
    w16(&mut img, opt + 48, 6); // MajorSubsystemVersion
    w32(&mut img, opt + 56, 0x3000); // SizeOfImage
    w32(&mut img, opt + 60, 0x400); // SizeOfHeaders
    w16(&mut img, opt + 68, 2); // WINDOWS_GUI
    w16(&mut img, opt + 70, 0x0160); // DYNAMIC_BASE | NX_COMPAT | HIGH_ENTROPY_VA
    w64(&mut img, opt + 72, 0x10_0000);
    w64(&mut img, opt + 80, 0x1000);
    w64(&mut img, opt + 88, 0x10_0000);
    w64(&mut img, opt + 96, 0x1000);
    w32(&mut img, opt + 108, 16); // NumberOfRvaAndSizes
    w32(&mut img, opt + 112, 0x2000); // Export RVA
    w32(&mut img, opt + 116, 0x140); // Export Size
    w32(&mut img, opt + 112 + 5 * 8, 0x2180); // BaseReloc RVA
    w32(&mut img, opt + 116 + 5 * 8, 12); // BaseReloc Size

    let sec0 = 0x188;
    img[sec0..sec0 + 5].copy_from_slice(b".text");
    w32(&mut img, sec0 + 8, 0x200);
    w32(&mut img, sec0 + 12, 0x1000);
    w32(&mut img, sec0 + 16, 0x200);
    w32(&mut img, sec0 + 20, 0x400);
    w32(&mut img, sec0 + 36, 0x6000_0020);

    let sec1 = sec0 + 40;
    img[sec1..sec1 + 6].copy_from_slice(b".rdata");
    w32(&mut img, sec1 + 8, 0x200);
    w32(&mut img, sec1 + 12, 0x2000);
    w32(&mut img, sec1 + 16, 0x200);
    w32(&mut img, sec1 + 20, 0x600);
    w32(&mut img, sec1 + 36, 0x4000_0040);

    // .text @ file 0x400: 2 export stubs + DllMain @ +0x40
    for k in 0..2usize {
        let p = 0x400 + k * 0x20;
        img[p] = 0xB8;
        w32(&mut img, p + 1, E_NOTIMPL as u32);
        img[p + 5] = 0xC3;
    }
    img[0x440] = 0xB8;
    w32(&mut img, 0x441, 1);
    img[0x445] = 0xC3;

    // .rdata @ file 0x600 (RVA 0x2000): IMAGE_EXPORT_DIRECTORY
    // Sorted alphabetically for binary-search GetProcAddress!
    let names = [
        b"DllCanUnloadNow\0".as_slice(),
        b"DllGetClassObject\0".as_slice(),
    ];
    w32(&mut img, 0x600 + 12, 0x2080); // DLL name RVA
    w32(&mut img, 0x600 + 16, 1); // Base ordinal
    w32(&mut img, 0x600 + 20, 2); // NumberOfFunctions
    w32(&mut img, 0x600 + 24, 2); // NumberOfNames
    w32(&mut img, 0x600 + 28, 0x2030); // EAT RVA
    w32(&mut img, 0x600 + 32, 0x2040); // ENT RVA
    w32(&mut img, 0x600 + 36, 0x2050); // EOT RVA
    let dll_str = b"glassbone_audio64.dll\0";
    img[0x680..0x680 + dll_str.len()].copy_from_slice(dll_str);
    let mut cur = 0x6A0usize;
    for (i, n) in names.iter().enumerate() {
        w32(&mut img, 0x630 + i * 4, 0x1000 + (i as u32) * 0x20);
        w32(&mut img, 0x640 + i * 4, 0x2000 + (cur - 0x600) as u32);
        w16(&mut img, 0x650 + i * 2, i as u16);
        img[cur..cur + n.len()].copy_from_slice(n);
        cur += n.len();
    }
    // Minimal BaseReloc block @ RVA 0x2180 (file 0x780) so ntdll!LdrRelocateImage accepts any base
    w32(&mut img, 0x780, 0x1000);
    w32(&mut img, 0x784, 12);
    w32(&mut img, 0x788, 0);
    img
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use glassbone_pe::{ExportTarget, find_export, map_sections, validate};

    unsafe fn vtbl_fn<F: Copy>(obj: *mut c_void, slot: usize) -> F {
        let vtbl = unsafe { *(obj as *const *const *const c_void) };
        let fptr = unsafe { *vtbl.add(slot) };
        unsafe { core::mem::transmute_copy(&fptr) }
    }

    #[test]
    fn pe64_image_valid_and_exports_com_entry_points() {
        let img = build_glassbone_audio_pe64();
        let meta = validate(&img).expect("glassbone_audio64.dll PE64 must validate");
        assert!(!meta.is_pe32);
        let mut mapped = vec![0u8; meta.size_of_image as usize];
        map_sections(&img, &meta, &mut mapped).expect("map_sections");
        assert!(matches!(
            find_export(&mapped, &meta, "DllGetClassObject"),
            Ok(Some(ExportTarget::Rva(_)))
        ));
        assert!(matches!(
            find_export(&mapped, &meta, "DllCanUnloadNow"),
            Ok(Some(ExportTarget::Rva(_)))
        ));
        assert!(resolve_wasapi_shim("glassbone_audio64.dll", "DllGetClassObject").is_some());
        assert!(resolve_wasapi_shim("GLASSBONE_AUDIO64.DLL", "DllCanUnloadNow").is_some());
        assert!(resolve_wasapi_shim("other.dll", "DllGetClassObject").is_none());
    }

    #[test]
    fn com_factory_enumerator_device_and_property_store_lifecycle() {
        type QiFn = unsafe extern "win64" fn(*mut c_void, *const [u8; 16], *mut *mut c_void) -> i32;
        type AddRefFn = unsafe extern "win64" fn(*mut c_void) -> u32;
        type ReleaseFn = unsafe extern "win64" fn(*mut c_void) -> u32;
        type CreateInstFn = unsafe extern "win64" fn(
            *mut c_void,
            *mut c_void,
            *const [u8; 16],
            *mut *mut c_void,
        ) -> i32;
        type EnumEndpointsFn =
            unsafe extern "win64" fn(*mut c_void, u32, u32, *mut *mut c_void) -> i32;
        type GetDefaultFn =
            unsafe extern "win64" fn(*mut c_void, u32, u32, *mut *mut c_void) -> i32;
        type GetCountFn = unsafe extern "win64" fn(*mut c_void, *mut u32) -> i32;
        type ItemFn = unsafe extern "win64" fn(*mut c_void, u32, *mut *mut c_void) -> i32;
        type GetIdFn = unsafe extern "win64" fn(*mut c_void, *mut *mut u16) -> i32;
        type GetStateFn = unsafe extern "win64" fn(*mut c_void, *mut u32) -> i32;
        type OpenPropsFn = unsafe extern "win64" fn(*mut c_void, u32, *mut *mut c_void) -> i32;
        type GetDataFlowFn = unsafe extern "win64" fn(*mut c_void, *mut u32) -> i32;
        type PsGetValueFn =
            unsafe extern "win64" fn(*mut c_void, *const PropertyKey, *mut PropVariant) -> i32;

        unsafe {
            // Wrong CLSID rejected
            let mut bad_cf: *mut c_void = ptr::null_mut();
            let hr_bad = audio_dll_get_class_object(&IID_IUNKNOWN, &IID_ICLASSFACTORY, &mut bad_cf);
            assert_eq!(hr_bad, CLASS_E_CLASSNOTAVAILABLE);

            // Obtain IClassFactory
            let mut cf: *mut c_void = ptr::null_mut();
            assert_eq!(
                audio_dll_get_class_object(&CLSID_MMDEVICEENUMERATOR, &IID_ICLASSFACTORY, &mut cf),
                S_OK
            );
            assert!(!cf.is_null());

            // CreateInstance -> IMMDeviceEnumerator
            let create_inst: CreateInstFn = vtbl_fn(cf, 3);
            let mut enumerator: *mut c_void = ptr::null_mut();
            assert_eq!(
                create_inst(
                    cf,
                    ptr::null_mut(),
                    &IID_IMMDEVICEENUMERATOR,
                    &mut enumerator
                ),
                S_OK
            );
            assert!(!enumerator.is_null());

            // QI / AddRef / Release refcount checks
            let enum_qi: QiFn = vtbl_fn(enumerator, 0);
            let enum_addref: AddRefFn = vtbl_fn(enumerator, 1);
            let enum_release: ReleaseFn = vtbl_fn(enumerator, 2);
            let mut unk: *mut c_void = ptr::null_mut();
            assert_eq!(enum_qi(enumerator, &IID_IUNKNOWN, &mut unk), S_OK);
            assert_eq!(unk, enumerator);
            assert_eq!(enum_addref(enumerator), 3);
            assert_eq!(enum_release(enumerator), 2);
            assert_eq!(enum_release(unk), 1);

            // EnumAudioEndpoints (render -> 1, capture -> 0)
            let enum_eps: EnumEndpointsFn = vtbl_fn(enumerator, 3);
            let mut coll: *mut c_void = ptr::null_mut();
            assert_eq!(
                enum_eps(enumerator, E_RENDER, DEVICE_STATE_ACTIVE, &mut coll),
                S_OK
            );
            let get_count: GetCountFn = vtbl_fn(coll, 3);
            let mut count = 0u32;
            assert_eq!(get_count(coll, &mut count), S_OK);
            assert_eq!(count, 1);

            let item: ItemFn = vtbl_fn(coll, 4);
            let mut dev0: *mut c_void = ptr::null_mut();
            assert_eq!(item(coll, 0, &mut dev0), S_OK);
            assert!(!dev0.is_null());
            let dev0_rel: ReleaseFn = vtbl_fn(dev0, 2);
            assert_eq!(dev0_rel(dev0), 0);
            let coll_rel: ReleaseFn = vtbl_fn(coll, 2);
            assert_eq!(coll_rel(coll), 0);

            // GetDefaultAudioEndpoint
            let get_def: GetDefaultFn = vtbl_fn(enumerator, 4);
            let mut dev: *mut c_void = ptr::null_mut();
            assert_eq!(get_def(enumerator, E_RENDER, 0, &mut dev), S_OK);
            assert!(!dev.is_null());

            // GetId + GetState
            let get_id: GetIdFn = vtbl_fn(dev, 5);
            let mut id_ptr: *mut u16 = ptr::null_mut();
            assert_eq!(get_id(dev, &mut id_ptr), S_OK);
            assert_eq!(read_wide_string(id_ptr), DEFAULT_DEVICE_ID);

            let get_state: GetStateFn = vtbl_fn(dev, 6);
            let mut st = 0u32;
            assert_eq!(get_state(dev, &mut st), S_OK);
            assert_eq!(st, DEVICE_STATE_ACTIVE);

            // QI IMMDevice -> IMMEndpoint -> GetDataFlow
            let d_qi: QiFn = vtbl_fn(dev, 0);
            let mut ep: *mut c_void = ptr::null_mut();
            assert_eq!(d_qi(dev, &IID_IMMENDPOINT, &mut ep), S_OK);
            let get_flow: GetDataFlowFn = vtbl_fn(ep, 3);
            let mut flow = 99u32;
            assert_eq!(get_flow(ep, &mut flow), S_OK);
            assert_eq!(flow, E_RENDER);
            let ep_rel: ReleaseFn = vtbl_fn(ep, 2);
            assert_eq!(ep_rel(ep), 1);

            // OpenPropertyStore -> FriendlyName & DeviceFormat
            let open_ps: OpenPropsFn = vtbl_fn(dev, 4);
            let mut store: *mut c_void = ptr::null_mut();
            assert_eq!(open_ps(dev, 0, &mut store), S_OK);
            let ps_get_val: PsGetValueFn = vtbl_fn(store, 5);
            let mut pv = PropVariant {
                vt: 0,
                w_reserved1: 0,
                w_reserved2: 0,
                w_reserved3: 0,
                val_lo: 0,
                val_hi: 0,
            };
            assert_eq!(ps_get_val(store, &PROPERTY_KEYS[0], &mut pv), S_OK);
            assert_eq!(pv.vt, VT_LPWSTR);
            assert_eq!(
                read_wide_string(pv.val_lo as *const u16),
                DEFAULT_FRIENDLY_NAME
            );

            assert_eq!(ps_get_val(store, &PROPERTY_KEYS[3], &mut pv), S_OK);
            assert_eq!(pv.vt, VT_BLOB);
            assert_eq!(
                pv.val_lo as usize,
                core::mem::size_of::<WaveFormatExtensible>()
            );

            let ps_rel: ReleaseFn = vtbl_fn(store, 2);
            assert_eq!(ps_rel(store), 0);
            let dev_rel: ReleaseFn = vtbl_fn(dev, 2);
            assert_eq!(dev_rel(dev), 0);
            assert_eq!(enum_release(enumerator), 0);
        }
    }

    #[test]
    fn audio_client_initialize_ring_buffer_clock_volume_and_event() {
        type CreateInstFn = unsafe extern "win64" fn(
            *mut c_void,
            *mut c_void,
            *const [u8; 16],
            *mut *mut c_void,
        ) -> i32;
        type GetDefaultFn =
            unsafe extern "win64" fn(*mut c_void, u32, u32, *mut *mut c_void) -> i32;
        type ActivateFn = unsafe extern "win64" fn(
            *mut c_void,
            *const [u8; 16],
            u32,
            *mut c_void,
            *mut *mut c_void,
        ) -> i32;
        type ReleaseFn = unsafe extern "win64" fn(*mut c_void) -> u32;
        type GetMixFmtFn = unsafe extern "win64" fn(*mut c_void, *mut *mut WaveFormatEx) -> i32;
        type IsFmtSupFn = unsafe extern "win64" fn(
            *mut c_void,
            u32,
            *const WaveFormatEx,
            *mut *mut WaveFormatEx,
        ) -> i32;
        type InitFn = unsafe extern "win64" fn(
            *mut c_void,
            u32,
            u32,
            i64,
            i64,
            *const WaveFormatEx,
            *const [u8; 16],
        ) -> i32;
        type GetU32Fn = unsafe extern "win64" fn(*mut c_void, *mut u32) -> i32;
        type SetEventFn = unsafe extern "win64" fn(*mut c_void, u64) -> i32;
        type GetServiceFn =
            unsafe extern "win64" fn(*mut c_void, *const [u8; 16], *mut *mut c_void) -> i32;
        type StartStopResetFn = unsafe extern "win64" fn(*mut c_void) -> i32;
        type GetBufferFn = unsafe extern "win64" fn(*mut c_void, u32, *mut *mut u8) -> i32;
        type ReleaseBufferFn = unsafe extern "win64" fn(*mut c_void, u32, u32) -> i32;
        type GetFreqFn = unsafe extern "win64" fn(*mut c_void, *mut u64) -> i32;
        type GetPosFn = unsafe extern "win64" fn(*mut c_void, *mut u64, *mut u64) -> i32;
        type SetVolFn = unsafe extern "win64" fn(*mut c_void, f32, *const [u8; 16]) -> i32;
        type GetVolFn = unsafe extern "win64" fn(*mut c_void, *mut f32) -> i32;

        unsafe {
            let mut cf: *mut c_void = ptr::null_mut();
            assert_eq!(
                audio_dll_get_class_object(&CLSID_MMDEVICEENUMERATOR, &IID_ICLASSFACTORY, &mut cf),
                S_OK
            );
            let create_inst: CreateInstFn = vtbl_fn(cf, 3);
            let mut enumerator: *mut c_void = ptr::null_mut();
            assert_eq!(
                create_inst(
                    cf,
                    ptr::null_mut(),
                    &IID_IMMDEVICEENUMERATOR,
                    &mut enumerator
                ),
                S_OK
            );
            let get_def: GetDefaultFn = vtbl_fn(enumerator, 4);
            let mut dev: *mut c_void = ptr::null_mut();
            assert_eq!(get_def(enumerator, E_RENDER, 0, &mut dev), S_OK);

            // Activate IAudioClient3
            let activate: ActivateFn = vtbl_fn(dev, 3);
            let mut client: *mut c_void = ptr::null_mut();
            assert_eq!(
                activate(dev, &IID_IAUDIOCLIENT3, 0x17, ptr::null_mut(), &mut client),
                S_OK
            );

            // GetMixFormat (48kHz, 2ch, 32-bit IEEE float WAVEFORMATEXTENSIBLE)
            let get_mix: GetMixFmtFn = vtbl_fn(client, 8);
            let mut pwfx: *mut WaveFormatEx = ptr::null_mut();
            assert_eq!(get_mix(client, &mut pwfx), S_OK);
            let parsed = parse_wave_format(pwfx).expect("mix format must parse");
            assert_eq!(parsed.sample_rate, 48_000);
            assert_eq!(parsed.channels, 2);
            assert_eq!(parsed.sample_fmt, SampleFmt::F32Le);

            // IsFormatSupported
            let is_sup: IsFmtSupFn = vtbl_fn(client, 7);
            let mut closest: *mut WaveFormatEx = ptr::null_mut();
            assert_eq!(
                is_sup(client, AUDCLNT_SHAREMODE_SHARED, pwfx, &mut closest),
                S_OK
            );
            assert!(closest.is_null());

            // Initialize with EVENTCALLBACK
            let init: InitFn = vtbl_fn(client, 3);
            assert_eq!(
                init(
                    client,
                    AUDCLNT_SHAREMODE_SHARED,
                    AUDCLNT_STREAMFLAGS_EVENTCALLBACK,
                    400_000, // 40ms
                    0,
                    pwfx,
                    ptr::null(),
                ),
                S_OK
            );

            // Buffer size
            let get_buf_sz: GetU32Fn = vtbl_fn(client, 4);
            let mut buf_frames = 0u32;
            assert_eq!(get_buf_sz(client, &mut buf_frames), S_OK);
            assert_eq!(buf_frames, 1920);

            // SetEventHandle using real NT event
            let ev_h = crate::nt_syscalls::create_manual_event();
            let set_ev: SetEventFn = vtbl_fn(client, 13);
            assert_eq!(set_ev(client, ev_h), S_OK);

            // GetService: IAudioRenderClient, IAudioClock, ISimpleAudioVolume
            let get_svc: GetServiceFn = vtbl_fn(client, 14);
            let mut render: *mut c_void = ptr::null_mut();
            let mut clock: *mut c_void = ptr::null_mut();
            let mut svol: *mut c_void = ptr::null_mut();
            assert_eq!(get_svc(client, &IID_IAUDIORENDERCLIENT, &mut render), S_OK);
            assert_eq!(get_svc(client, &IID_IAUDIOCLOCK, &mut clock), S_OK);
            assert_eq!(get_svc(client, &IID_ISIMPLEAUDIOVOLUME, &mut svol), S_OK);

            // Ring buffer GetBuffer -> write -> ReleaseBuffer -> GetCurrentPadding
            let get_buf: GetBufferFn = vtbl_fn(render, 3);
            let rel_buf: ReleaseBufferFn = vtbl_fn(render, 4);
            let get_pad: GetU32Fn = vtbl_fn(client, 6);

            let mut data_ptr: *mut u8 = ptr::null_mut();
            assert_eq!(get_buf(render, 480, &mut data_ptr), S_OK);
            assert!(!data_ptr.is_null());
            // Write 480 stereo f32 frames (0.25f)
            let samples = core::slice::from_raw_parts_mut(data_ptr as *mut f32, 480 * 2);
            samples.fill(0.25);
            assert_eq!(rel_buf(render, 480, 0), S_OK);

            let mut pad = 0u32;
            assert_eq!(get_pad(client, &mut pad), S_OK);
            assert_eq!(pad, 480);

            // Volume check
            let set_vol: SetVolFn = vtbl_fn(svol, 3);
            let get_vol: GetVolFn = vtbl_fn(svol, 4);
            assert_eq!(set_vol(svol, 0.5, ptr::null()), S_OK);
            let mut vol_out = 0.0f32;
            assert_eq!(get_vol(svol, &mut vol_out), S_OK);
            assert!((vol_out - 0.5).abs() < 1e-6);

            // Clock frequency check
            let get_freq: GetFreqFn = vtbl_fn(clock, 3);
            let mut freq = 0u64;
            assert_eq!(get_freq(clock, &mut freq), S_OK);
            assert_eq!(freq, 48_000 * 8);

            // Start -> verify event fires + clock advances -> Stop -> Reset
            let start: StartStopResetFn = vtbl_fn(client, 10);
            let stop: StartStopResetFn = vtbl_fn(client, 11);
            let reset: StartStopResetFn = vtbl_fn(client, 12);
            assert_eq!(start(client), S_OK);

            // Wait for event handle to be signaled by the render thread
            let wait_rc = crate::nt_syscalls::wait_multiple_events(&[ev_h], false, 500);
            assert_eq!(
                wait_rc, 0,
                "WASAPI event handle must be signaled by render thread"
            );

            std::thread::sleep(Duration::from_millis(35));
            let get_pos: GetPosFn = vtbl_fn(clock, 4);
            let mut pos = 0u64;
            let mut qpc = 0u64;
            assert_eq!(get_pos(clock, &mut pos, &mut qpc), S_OK);
            assert!(
                pos > 0,
                "IAudioClock::GetPosition must advance while started"
            );
            assert!(qpc > 0);

            assert_eq!(stop(client), S_OK);
            assert_eq!(reset(client), S_OK);
            assert_eq!(get_pad(client, &mut pad), S_OK);
            assert_eq!(pad, 0);

            // Clean up
            let _ = crate::nt_syscalls::close_event(ev_h);
            let r_svol: ReleaseFn = vtbl_fn(svol, 2);
            let r_clk: ReleaseFn = vtbl_fn(clock, 2);
            let r_ren: ReleaseFn = vtbl_fn(render, 2);
            let r_cli: ReleaseFn = vtbl_fn(client, 2);
            let r_dev: ReleaseFn = vtbl_fn(dev, 2);
            let r_enu: ReleaseFn = vtbl_fn(enumerator, 2);
            assert_eq!(r_svol(svol), 0);
            assert_eq!(r_clk(clock), 0);
            assert_eq!(r_ren(render), 0);
            assert_eq!(r_cli(client), 0);
            assert_eq!(r_dev(dev), 0);
            assert_eq!(r_enu(enumerator), 0);
        }
    }

    #[test]
    fn gain_scaling_handles_f32_and_s16_and_mute() {
        let mut f32_buf = [0u8; 8];
        f32_buf[0..4].copy_from_slice(&0.5f32.to_le_bytes());
        f32_buf[4..8].copy_from_slice(&(-0.5f32).to_le_bytes());
        apply_gain_in_place(&mut f32_buf, SampleFmt::F32Le, 0.5);
        assert!((f32::from_le_bytes(f32_buf[0..4].try_into().unwrap()) - 0.25).abs() < 1e-6);
        assert!((f32::from_le_bytes(f32_buf[4..8].try_into().unwrap()) + 0.25).abs() < 1e-6);

        let mut s16_buf = [0u8; 4];
        s16_buf[0..2].copy_from_slice(&1000i16.to_le_bytes());
        s16_buf[2..4].copy_from_slice(&(-1000i16).to_le_bytes());
        apply_gain_in_place(&mut s16_buf, SampleFmt::S16Le, 0.5);
        assert_eq!(i16::from_le_bytes(s16_buf[0..2].try_into().unwrap()), 500);
        assert_eq!(i16::from_le_bytes(s16_buf[2..4].try_into().unwrap()), -500);

        apply_gain_in_place(&mut s16_buf, SampleFmt::S16Le, 0.0);
        assert_eq!(s16_buf, [0, 0, 0, 0]);
    }
}
