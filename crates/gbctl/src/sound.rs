//! The sound of Windows. The kernel hands out what the sound card of Windows has played (`kernel/nt_sound.c`). Here it goes to the
//! sound system of the user's session: PipeWire or PulseAudio, through the small library that comes with both.
//!
//! The real sound card has a clock of its own. When it runs faster or slower than the one of Windows' card, the queue in front of
//! it gets shorter or longer. The kernel hears about that and lets Windows' card run a little faster or slower.

use crate::module::{self, Windows};
use glassbone_uapi::{GLASSBONE_DEVICE_PATH, GLASSBONE_IOC_READ_SOUND, GbSound};
use std::ffi::{CStr, c_char, c_int, c_void};
use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::ptr::{null, null_mut};
use std::time::Duration;

const LIBRARY: &CStr = c"libpulse-simple.so.0";
const LOAD_NOW: c_int = 2;
const PLAYBACK: c_int = 1;
const RECORD: c_int = 2;
const FLOAT32LE: c_int = 5;
const EINTR: i32 = 4;
const EBUSY: i32 = 16;
const ENODEV: i32 = 19;

/// What waits in front of the sound server when it starts to play: less is closer to the picture, more survives a busy moment
const QUEUE_MS: f64 = 60.0;
/// Room for the queue: so much that writing never waits. How long it really is, the pace decides
const ROOM_MS: f64 = 250.0;
/// In what portions the sound server takes the samples
const PORTION_MS: f64 = 10.0;
/// Millionths of speed for each millisecond that the queue is off
const PACE_PER_MS: f64 = 40.0;
const PACE_MOST: f64 = 5000.0;
/// How long nothing has to play before the stream is closed, so that the sound card can sleep
const QUIET_MS: u32 = 3000;
const WAIT_MS: u32 = 500;
pub const RETRY: Duration = Duration::from_secs(2);
/// The volume control ends here, below it is silence.
const LEAST_VOLUME: i32 = -96 * 65536;

pub type Simple = c_void;
type New = unsafe extern "C" fn(
    *const c_char,
    *const c_char,
    c_int,
    *const c_char,
    *const c_char,
    *const SampleSpec,
    *const c_void,
    *const BufferAttributes,
    *mut c_int,
) -> *mut Simple;
type Write = unsafe extern "C" fn(*mut Simple, *const c_void, usize, *mut c_int) -> c_int;
type Read = unsafe extern "C" fn(*mut Simple, *mut c_void, usize, *mut c_int) -> c_int;
type Latency = unsafe extern "C" fn(*mut Simple, *mut c_int) -> u64;
type Drain = unsafe extern "C" fn(*mut Simple, *mut c_int) -> c_int;
type Free = unsafe extern "C" fn(*mut Simple);
type ErrorText = unsafe extern "C" fn(c_int) -> *const c_char;

#[repr(C)]
struct SampleSpec {
    format: c_int,
    rate: u32,
    channels: u8,
}

#[repr(C)]
struct BufferAttributes {
    most: u32,
    target: u32,
    before_start: u32,
    least_request: u32,
    fragment: u32,
}

unsafe extern "C" {
    fn dlopen(name: *const c_char, mode: c_int) -> *mut c_void;
    fn dlsym(library: *mut c_void, name: *const c_char) -> *mut c_void;
    pub fn ioctl(fd: c_int, request: u64, ...) -> c_int;
}

/// Which way the sound goes, and in what portions of bytes a recording comes
pub enum Stream {
    Play,
    Record { portion: u32 },
}

/// The library, which works for every session of the user
#[derive(Clone, Copy)]
pub struct Pulse {
    new: New,
    write: Write,
    pub read: Read,
    latency: Latency,
    drain: Drain,
    pub free: Free,
    error_text: ErrorText,
}

unsafe fn function<F: Copy>(library: *mut c_void, name: &CStr) -> Result<F, String> {
    let found = unsafe { dlsym(library, name.as_ptr()) };
    if found.is_null() {
        return Err(format!("libpulse-simple has no {}", name.to_string_lossy()));
    }
    assert_eq!(size_of::<F>(), size_of::<*mut c_void>());
    Ok(unsafe { std::mem::transmute_copy(&found) })
}

impl Pulse {
    fn load() -> Result<Self, String> {
        let library = unsafe { dlopen(LIBRARY.as_ptr(), LOAD_NOW) };
        if library.is_null() {
            return Err("libpulse-simple.so.0 is not there (install libpulse)".into());
        }
        unsafe {
            Ok(Self {
                new: function(library, c"pa_simple_new")?,
                write: function(library, c"pa_simple_write")?,
                read: function(library, c"pa_simple_read")?,
                latency: function(library, c"pa_simple_get_latency")?,
                drain: function(library, c"pa_simple_drain")?,
                free: function(library, c"pa_simple_free")?,
                error_text: function(library, c"pa_strerror")?,
            })
        }
    }

    pub fn error(self, code: c_int) -> String {
        let text = unsafe { (self.error_text)(code) };
        if text.is_null() {
            return format!("error {code}");
        }
        unsafe { CStr::from_ptr(text) }
            .to_string_lossy()
            .into_owned()
    }

    /// Samples are numbers from -1 to 1 here.
    pub fn open(self, stream: Stream, rate: u32, channels: u32) -> Result<*mut Simple, String> {
        let spec = SampleSpec {
            format: FLOAT32LE,
            rate,
            channels: u8::try_from(channels).map_err(|e| e.to_string())?,
        };
        let queue = |ms: f64| (f64::from(rate) * ms / 1000.0) as u32 * channels * 4;
        let (direction, attributes) = match stream {
            Stream::Play => (
                PLAYBACK,
                BufferAttributes {
                    most: u32::MAX,
                    target: queue(ROOM_MS),
                    before_start: queue(QUEUE_MS),
                    least_request: queue(PORTION_MS),
                    fragment: u32::MAX,
                },
            ),
            Stream::Record { portion } => (
                RECORD,
                BufferAttributes {
                    most: u32::MAX,
                    target: u32::MAX,
                    before_start: u32::MAX,
                    least_request: u32::MAX,
                    fragment: portion,
                },
            ),
        };
        let mut code = 0;
        let opened = unsafe {
            (self.new)(
                null(),
                c"Windows".as_ptr(),
                direction,
                null(),
                c"Glassbone".as_ptr(),
                &raw const spec,
                null(),
                &raw const attributes,
                &raw mut code,
            )
        };
        if opened.is_null() {
            let what = if direction == RECORD {
                "microphone"
            } else {
                "sound"
            };
            return Err(format!("no {what}: {}", self.error(code)));
        }
        Ok(opened)
    }
}

struct Player {
    pulse: Pulse,
    stream: *mut Simple,
    rate: u32,
    channels: u32,
}

impl Player {
    fn open(pulse: Pulse, rate: u32, channels: u32) -> Result<Self, String> {
        let stream = pulse.open(Stream::Play, rate, channels)?;
        Ok(Self {
            pulse,
            stream,
            rate,
            channels,
        })
    }

    /// Waits only when the queue is much too long.
    fn play(&mut self, samples: &[f32]) -> Result<(), String> {
        let mut code = 0;
        let bad = unsafe {
            (self.pulse.write)(
                self.stream,
                samples.as_ptr().cast(),
                size_of_val(samples),
                &raw mut code,
            )
        } < 0;
        if bad {
            return Err(self.pulse.error(code));
        }
        Ok(())
    }

    /// Milliseconds until something that is written now is heard
    fn queue(&mut self) -> f64 {
        let mut code = 0;
        unsafe { (self.pulse.latency)(self.stream, &raw mut code) as f64 / 1000.0 }
    }
}

impl Drop for Player {
    fn drop(&mut self) {
        unsafe {
            (self.pulse.drain)(self.stream, null_mut());
            (self.pulse.free)(self.stream);
        }
    }
}

/// How fast Windows' sound card should run, from the queue in front of the real one. What is measured also has the delay of the
/// sound server and of the card in it, which nobody tells. But at the start the queue is as long as it should be: so it is to
/// stay what it was then.
#[derive(Default)]
struct Pace {
    pieces: u32,
    average: f64,
    wanted: f64,
}

impl Pace {
    /// Pieces of sound, about ten milliseconds each: these at first are left out, and those after them count for the start
    const SETTLES: u32 = 20;
    const STARTS: u32 = 70;

    fn next(&mut self, queue: f64) -> i32 {
        self.pieces += 1;
        if self.pieces <= Self::SETTLES {
            return 0;
        }
        if self.pieces <= Self::STARTS {
            let n = f64::from(self.pieces - Self::SETTLES);
            self.average += (queue - self.average) / n;
            self.wanted = self.average.max(QUEUE_MS);
            return 0;
        }
        self.average += (queue - self.average) * 0.02;
        ((self.wanted - self.average) * PACE_PER_MS).clamp(-PACE_MOST, PACE_MOST) as i32
    }
}

pub fn gain(volume: i32, muted: bool) -> f32 {
    if muted || volume <= LEAST_VOLUME {
        return 0.0;
    }
    10f32.powf(volume as f32 / 65536.0 / 20.0)
}

/// The samples as numbers from -1 to 1. A new volume comes gradually: a jump would click.
fn convert(
    raw: &[u8],
    bits: u32,
    is_float: bool,
    channels: usize,
    gains: ([f32; 2], [f32; 2]),
) -> Vec<f32> {
    let sample = |b: &[u8]| match (bits, is_float) {
        (16, _) => f32::from(i16::from_le_bytes([b[0], b[1]])) / 32768.0,
        (24, _) => i32::from_le_bytes([0, b[0], b[1], b[2]]) as f32 / 2_147_483_648.0,
        (32, true) => f32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        (32, false) => i32::from_le_bytes([b[0], b[1], b[2], b[3]]) as f32 / 2_147_483_648.0,
        _ => 0.0,
    };
    let bytes = (bits / 8).max(1) as usize;
    let frames = (raw.len() / bytes / channels.max(1)).max(1) as f32;
    raw.chunks_exact(bytes)
        .enumerate()
        .map(|(i, b)| {
            let side = (i % channels).min(1);
            let way = (i / channels + 1) as f32 / frames;
            sample(b) * (gains.0[side] + (gains.1[side] - gains.0[side]) * way)
        })
        .collect()
}

/// Plays until Windows ends or something goes wrong.
fn listen(pulse: Pulse, device: &File) -> Result<(), String> {
    let mut raw = vec![0u8; 1 << 16];
    let mut sound = GbSound {
        wait_ms: WAIT_MS,
        ..GbSound::default()
    };
    let mut player: Option<Player> = None;
    let mut pace = Pace::default();
    let mut gains = [0f32; 2];
    let mut quiet = 0;
    loop {
        sound.buffer = raw.as_mut_ptr() as u64;
        sound.length = raw.len() as u32;
        if unsafe { ioctl(device.as_raw_fd(), GLASSBONE_IOC_READ_SOUND, &raw mut sound) } < 0 {
            let error = io::Error::last_os_error();
            match error.raw_os_error() {
                Some(EINTR) => continue,
                Some(EBUSY) => {
                    std::thread::sleep(RETRY); /* another window is heard */
                    continue;
                }
                Some(ENODEV) => return Ok(()),
                _ => return Err(format!("sound of Windows: {error}")),
            }
        }
        if sound.length == 0 {
            quiet += if sound.plays == 0 { WAIT_MS } else { 0 };
            if quiet >= QUIET_MS {
                player = None;
            }
            continue;
        }
        quiet = 0;
        if player
            .as_ref()
            .is_some_and(|p| (p.rate, p.channels) != (sound.rate, sound.channels))
        {
            player = None;
        }
        let p = match &mut player {
            Some(p) => p,
            None => {
                pace = Pace::default();
                player.insert(Player::open(pulse, sound.rate, sound.channels)?)
            }
        };
        let wanted = [
            gain(sound.volume[0], sound.muted & 1 != 0),
            gain(sound.volume[1], sound.muted & 2 != 0),
        ];
        let samples = convert(
            &raw[..sound.length as usize],
            sound.bits,
            sound.is_float != 0,
            sound.channels as usize,
            (gains, wanted),
        );
        gains = wanted;
        p.play(&samples)?;
        let second = f64::from(sound.rate * sound.channels * sound.bits / 8);
        sound.pace = pace.next(p.queue() + f64::from(sound.behind) * 1000.0 / second);
    }
}

/// Plays what Windows plays, and records for it, for as long as this program runs.
pub fn start() {
    std::thread::spawn(|| {
        let pulse = match Pulse::load() {
            Ok(pulse) => pulse,
            Err(e) => {
                eprintln!("gbctl: no sound: {e}");
                return;
            }
        };
        crate::microphone::start(pulse);
        let mut said = String::new();
        loop {
            std::thread::sleep(RETRY);
            /* An open device would keep the kernel module when Windows restarts. */
            if !matches!(module::windows(), Ok(Some(Windows::Running))) {
                continue;
            }
            let result = OpenOptions::new()
                .read(true)
                .write(true)
                .open(GLASSBONE_DEVICE_PATH.trim_end_matches('\0'))
                .map_err(|e| format!("{GLASSBONE_DEVICE_PATH}: {e}"))
                .and_then(|device| listen(pulse, &device));
            if let Err(e) = result
                && e != said
            {
                eprintln!("gbctl: {e}");
                said = e;
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    const FULL: ([f32; 2], [f32; 2]) = ([1.0; 2], [1.0; 2]);

    #[test]
    fn every_format_gives_the_same_numbers() {
        let half = [0.5f32, -0.5];
        let raw16: Vec<u8> = [16384i16, -16384]
            .iter()
            .flat_map(|v| v.to_le_bytes())
            .collect();
        let raw32: Vec<u8> = [1i32 << 30, -(1 << 30)]
            .iter()
            .flat_map(|v| v.to_le_bytes())
            .collect();
        let raw_float: Vec<u8> = half.iter().flat_map(|v| v.to_le_bytes()).collect();
        assert_eq!(convert(&raw16, 16, false, 2, FULL), half);
        assert_eq!(convert(&[0, 0, 0x40, 0, 0, 0xc0], 24, false, 2, FULL), half);
        assert_eq!(convert(&raw32, 32, false, 2, FULL), half);
        assert_eq!(convert(&raw_float, 32, true, 2, FULL), half);
    }

    #[test]
    fn volume_belongs_to_a_side_and_changes_gradually() {
        let raw: Vec<u8> = [1.0f32; 8].iter().flat_map(|v| v.to_le_bytes()).collect();
        let out = convert(&raw, 32, true, 2, ([1.0, 0.0], [0.0, 0.0]));
        assert_eq!(out, [0.75, 0.0, 0.5, 0.0, 0.25, 0.0, 0.0, 0.0]);
        assert_eq!(gain(0, false), 1.0);
        assert_eq!(gain(0, true), 0.0);
        assert_eq!(gain(LEAST_VOLUME, false), 0.0);
        assert!((gain(-20 * 65536, false) - 0.1).abs() < 1e-6);
    }

    #[test]
    fn the_queue_stays_as_long_as_it_was_at_the_start() {
        let mut pace = Pace::default();
        for _ in 0..Pace::STARTS {
            assert_eq!(pace.next(100.0), 0);
        }
        assert_eq!(pace.next(100.0), 0);
        for _ in 0..500 {
            pace.next(110.0);
        }
        assert!((-400..-390).contains(&pace.next(110.0)));
        for _ in 0..1000 {
            pace.next(90.0);
        }
        assert!((390..=400).contains(&pace.next(90.0)));
        for _ in 0..1000 {
            pace.next(10_000.0);
        }
        assert_eq!(pace.next(10_000.0), -5000);
    }
}
