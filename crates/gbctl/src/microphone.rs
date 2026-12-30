//! What Windows records. The kernel says when a program in Windows listens to the microphone, and in which format it wants the samples
//! (`kernel/nt_sound.c`). Only then is there a recording in the session of the user, from the microphone that is chosen there, and it
//! ends with the last program that listens.

use crate::module::{self, Windows};
use crate::sound::{Pulse, RETRY, Simple, Stream, gain, ioctl};
use glassbone_uapi::{GLASSBONE_DEVICE_PATH, GLASSBONE_IOC_GIVE_SOUND, GbSoundIn};
use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;

const EINTR: i32 = 4;
const EBUSY: i32 = 16;
const ENODEV: i32 = 19;
const WAIT_MS: u32 = 500;
/// How much is given at once
const PORTION_MS: u32 = 10;

struct Recorder {
    pulse: Pulse,
    stream: *mut Simple,
    /// Another number when Windows begins another recording
    number: u32,
    samples: Vec<f32>,
}

impl Recorder {
    fn open(pulse: Pulse, asked: &GbSoundIn) -> Result<Self, String> {
        let samples = vec![0f32; (asked.rate / 1000 * PORTION_MS * asked.channels) as usize];
        let stream = pulse.open(
            Stream::Record {
                portion: size_of_val(samples.as_slice()) as u32,
            },
            asked.rate,
            asked.channels,
        )?;
        Ok(Self {
            pulse,
            stream,
            number: asked.stream,
            samples,
        })
    }

    /// Waits for the next portion.
    fn listen(&mut self) -> Result<&[f32], String> {
        let mut code = 0;
        let bad = unsafe {
            (self.pulse.read)(
                self.stream,
                self.samples.as_mut_ptr().cast(),
                size_of_val(self.samples.as_slice()),
                &raw mut code,
            )
        } < 0;
        if bad {
            return Err(self.pulse.error(code));
        }
        Ok(&self.samples)
    }
}

impl Drop for Recorder {
    fn drop(&mut self) {
        unsafe { (self.pulse.free)(self.stream) }
    }
}

/// The samples as Windows wants them. A new volume comes gradually: a jump would click.
fn convert(
    samples: &[f32],
    bits: u32,
    is_float: bool,
    channels: usize,
    gains: ([f32; 2], [f32; 2]),
) -> Vec<u8> {
    let channels = channels.max(1);
    let frames = (samples.len() / channels).max(1) as f32;
    let mut out = Vec::with_capacity(samples.len() * (bits / 8) as usize);
    for (i, sample) in samples.iter().enumerate() {
        let side = (i % channels).min(1);
        let way = (i / channels + 1) as f32 / frames;
        let value =
            (sample * (gains.0[side] + (gains.1[side] - gains.0[side]) * way)).clamp(-1.0, 1.0);
        match (bits, is_float) {
            (32, true) => out.extend(value.to_le_bytes()),
            (32, false) => out.extend(((f64::from(value) * 2_147_483_647.0) as i32).to_le_bytes()),
            (24, _) => out.extend(&((value * 8_388_607.0) as i32).to_le_bytes()[..3]),
            _ => out.extend(((value * 32767.0) as i16).to_le_bytes()),
        }
    }
    out
}

/// Records whenever Windows listens, until Windows ends or something goes wrong.
fn give(pulse: Pulse, device: &File) -> Result<(), String> {
    let mut asked = GbSoundIn {
        wait_ms: WAIT_MS,
        ..GbSoundIn::default()
    };
    let mut raw: Vec<u8>;
    let mut recorder: Option<Recorder> = None;
    let mut gains = [0f32; 2];
    loop {
        if unsafe { ioctl(device.as_raw_fd(), GLASSBONE_IOC_GIVE_SOUND, &raw mut asked) } < 0 {
            let error = io::Error::last_os_error();
            match error.raw_os_error() {
                Some(EINTR) => continue,
                Some(EBUSY) => {
                    std::thread::sleep(RETRY); /* another window records */
                    continue;
                }
                Some(ENODEV) => return Ok(()),
                _ => return Err(format!("microphone of Windows: {error}")),
            }
        }
        asked.length = 0;
        if asked.records == 0 {
            recorder = None;
            continue;
        }
        if recorder.as_ref().is_some_and(|r| r.number != asked.stream) {
            recorder = None;
        }
        let from = match &mut recorder {
            Some(from) => from,
            None => {
                gains = [0.0; 2];
                recorder.insert(Recorder::open(pulse, &asked)?)
            }
        };
        let wanted = [
            gain(asked.volume[0], asked.muted & 1 != 0),
            gain(asked.volume[1], asked.muted & 2 != 0),
        ];
        raw = convert(
            from.listen()?,
            asked.bits,
            asked.is_float != 0,
            asked.channels as usize,
            (gains, wanted),
        );
        gains = wanted;
        asked.buffer = raw.as_ptr() as u64;
        asked.length = raw.len() as u32;
    }
}

/// Gives Windows a microphone for as long as this program runs.
pub fn start(pulse: Pulse) {
    std::thread::spawn(move || {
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
                .and_then(|device| give(pulse, &device));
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
    fn every_format_has_the_same_sound() {
        let sound = [0.5f32, -1.0, 2.0];
        let as_i16: Vec<u8> = [16383i16, -32767, 32767]
            .iter()
            .flat_map(|v| v.to_le_bytes())
            .collect();
        assert_eq!(convert(&sound, 16, false, 1, FULL), as_i16);
        assert_eq!(convert(&sound[..1], 24, false, 1, FULL), [0xff, 0xff, 0x3f]);
        assert_eq!(
            convert(&sound[..1], 32, false, 1, FULL),
            0x3fff_ffffi32.to_le_bytes()
        );
        assert_eq!(
            convert(&sound[1..2], 32, true, 1, FULL),
            (-1.0f32).to_le_bytes()
        );
    }

    #[test]
    fn who_is_muted_is_not_heard() {
        let out = convert(&[1.0; 8], 32, true, 2, ([1.0, 0.0], [0.0, 0.0]));
        let out: Vec<f32> = out
            .as_chunks::<4>()
            .0
            .iter()
            .map(|b| f32::from_le_bytes(*b))
            .collect();
        assert_eq!(out, [0.75, 0.0, 0.5, 0.0, 0.25, 0.0, 0.0, 0.0]);
    }
}
