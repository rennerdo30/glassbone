//! The graphics card of the computer, as Linux' Vulkan driver describes it.
//!
//! Games look at its maker, its name and its memory, and choose their settings by them. The kernel cannot find these out: it knows
//! numbers on the PCI bus, and in a virtual machine not even those of the card that does the work.
//!
//! A graphics driver may take its time, or fail badly. So another process asks it, and Windows starts without an answer too.

use crate::readback::Instance;
use glassbone_uapi::{GB_GRAPHICS_NAME_BYTES, GLASSBONE_IOC_SET_GRAPHICS_CARD, GbGraphicsCard};
use std::ffi::CStr;
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::thread;
use std::time::Duration;

/// The command of gbctl that asks the driver
pub const COMMAND: &str = "graphics-card";

const LONGEST_WAIT: Duration = Duration::from_secs(10);
const PCI_DEVICES: &str = "/sys/bus/pci/devices";

/// What Vulkan says about the kind of a card
const INTEGRATED: i32 = 1;
const DISCRETE: i32 = 2;

/// A card without memory of its own gets a piece of the computer's from the firmware. This is what the drivers for Windows of the
/// biggest maker report then.
const MEMORY_OF_INTEGRATED: u64 = 128 << 20;

unsafe extern "C" {
    fn ioctl(fd: i32, request: u64, ...) -> i32;
}

/// The answer of a driver
struct Described {
    vendor: u32,
    device: u32,
    kind: i32,
    memory: u64,
    clock: u64,
    name: String,
}

/// The name of the card in the name that the driver gives: without the name of the driver itself.
///
/// `AMD Radeon RX 9070 XT (RADV NAVI48)`, `Intel(R) Arc(tm) A770 Graphics (DG2)`, and in a virtual machine
/// `Virtio-GPU Venus (AMD Radeon RX 9070 XT)`
fn name_of_card(given: &str) -> String {
    let inner = given
        .strip_prefix("Virtio-GPU Venus (")
        .and_then(|rest| rest.strip_suffix(')'))
        .unwrap_or(given);
    let name = match inner.rsplit_once(" (") {
        Some((name, rest)) if rest.ends_with(')') => name,
        _ => inner,
    };
    let printable = |c: &char| matches!(c, ' '..='~');
    let mut name: String = name.trim().chars().filter(printable).collect();
    name.truncate(GB_GRAPHICS_NAME_BYTES - 1);
    name
}

/// The card on the PCI bus with these numbers: its other numbers
fn on_the_bus(devices: &Path, vendor: u16, device: u16) -> Option<(u16, u16, u8)> {
    let number = |folder: &Path, name: &str| {
        let text = fs::read_to_string(folder.join(name)).ok()?;
        u16::from_str_radix(text.trim().strip_prefix("0x")?, 16).ok()
    };
    fs::read_dir(devices)
        .ok()?
        .flatten()
        .map(|entry| entry.path())
        .find(|at| number(at, "vendor") == Some(vendor) && number(at, "device") == Some(device))
        .and_then(|at| {
            Some((
                number(&at, "subsystem_vendor")?,
                number(&at, "subsystem_device")?,
                number(&at, "revision")? as u8,
            ))
        })
}

fn card_for_windows(card: &Described, devices: &Path) -> Option<GbGraphicsCard> {
    let text = name_of_card(&card.name);
    // A driver that computes everything on the processor has a number that is not one of the PCI bus.
    let (vendor, device) = (card.vendor.try_into().ok()?, card.device.try_into().ok()?);
    let (subsystem_vendor, subsystem, revision) =
        on_the_bus(devices, vendor, device).unwrap_or_default();
    let mut name = [0; GB_GRAPHICS_NAME_BYTES];
    name[..text.len()].copy_from_slice(text.as_bytes());
    (!text.is_empty()).then_some(GbGraphicsCard {
        vendor,
        device,
        subsystem_vendor,
        subsystem,
        revision: revision.into(),
        reserved: 0,
        memory: match card.kind {
            INTEGRATED => MEMORY_OF_INTEGRATED,
            _ => card.memory,
        },
        clock: card.clock,
        name,
    })
}

/// All cards, the one that draws for Windows first
fn ask_driver() -> Result<Vec<Described>, String> {
    let instance = Instance::new()?;
    let mut cards: Vec<_> = instance
        .cards()
        .into_iter()
        .map(|card| {
            let facts = instance.facts(card);
            let name = CStr::from_bytes_until_nul(&facts.name).unwrap_or_default();
            Described {
                vendor: facts.vendor,
                device: facts.device,
                kind: facts.kind,
                memory: instance.memory_on(card),
                clock: facts.clock(),
                name: name.to_string_lossy().into_owned(),
            }
        })
        .collect();
    cards.sort_by_key(|card| card.kind != DISCRETE);
    Ok(cards)
}

/// A line for [`from_line`], and for people
fn to_line(card: &GbGraphicsCard) -> String {
    let name = CStr::from_bytes_until_nul(&card.name).unwrap_or_default();
    format!(
        "{:04x}:{:04x} {:04x}:{:04x} {:02x} {} {} {}",
        card.vendor,
        card.device,
        card.subsystem_vendor,
        card.subsystem,
        card.revision,
        card.memory,
        card.clock,
        name.to_string_lossy()
    )
}

fn from_line(line: &str) -> Option<GbGraphicsCard> {
    let pair = |text: &str| {
        let (a, b) = text.split_once(':')?;
        Some((
            u16::from_str_radix(a, 16).ok()?,
            u16::from_str_radix(b, 16).ok()?,
        ))
    };
    let mut parts = line.trim_end().splitn(6, ' ');
    let (vendor, device) = pair(parts.next()?)?;
    let (subsystem_vendor, subsystem) = pair(parts.next()?)?;
    let revision = u8::from_str_radix(parts.next()?, 16).ok()?.into();
    let memory = parts.next()?.parse().ok()?;
    let clock = parts.next()?.parse().ok()?;
    let text = parts.next()?.as_bytes();
    let mut name = [0; GB_GRAPHICS_NAME_BYTES];
    name.get_mut(..text.len())?.copy_from_slice(text);
    Some(GbGraphicsCard {
        vendor,
        device,
        subsystem_vendor,
        subsystem,
        revision,
        reserved: 0,
        memory,
        clock,
        name,
    })
}

/// `gbctl graphics-card`
pub fn cmd_graphics_card() -> Result<(), String> {
    let cards = ask_driver()?;
    let first = cards
        .first()
        .ok_or("Linux' Vulkan knows no graphics card")?;
    let card = card_for_windows(first, Path::new(PCI_DEVICES))
        .ok_or_else(|| format!("{} is no graphics card", first.name))?;
    println!("{}", to_line(&card));
    Ok(())
}

/// A question that another process works on while Windows starts
pub struct Question {
    process: Child,
    answer: Receiver<String>,
}

pub fn ask() -> Option<Question> {
    let mut process = Command::new(std::env::current_exe().ok()?)
        .arg(COMMAND)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .ok()?;
    let mut output = process.stdout.take()?;
    let (sender, answer) = channel();
    thread::spawn(move || {
        let mut text = String::new();
        let _ = output.read_to_string(&mut text);
        sender.send(text)
    });
    Some(Question { process, answer })
}

impl Question {
    fn answer(mut self) -> Option<GbGraphicsCard> {
        let text = self.answer.recv_timeout(LONGEST_WAIT);
        // It may hang in the driver.
        let _ = self.process.kill();
        let _ = self.process.wait();
        from_line(&text.ok()?)
    }
}

/// Tells the kernel about the graphics card. Without an answer of the driver Windows has a card without a known maker.
pub fn tell(module: &File, question: Option<Question>) -> Result<(), String> {
    let Some(card) = question.and_then(Question::answer) else {
        eprintln!("warning: Linux' Vulkan driver does not say which graphics card this is");
        return Ok(());
    };
    let told = unsafe {
        ioctl(
            module.as_raw_fd(),
            GLASSBONE_IOC_SET_GRAPHICS_CARD,
            &raw const card,
        )
    };
    let error = io::Error::last_os_error();
    // Windows runs already, and knows its card.
    if told < 0 && error.kind() != io::ErrorKind::ResourceBusy {
        return Err(format!(
            "the kernel does not take the graphics card: {error}"
        ));
    }
    println!("graphics card: {}", to_line(&card));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn described(kind: i32, name: &str) -> Described {
        Described {
            vendor: 0x1002,
            device: 0x7550,
            kind,
            memory: 16304 << 20,
            clock: 100_000_000,
            name: name.into(),
        }
    }

    #[test]
    fn names_without_the_driver() {
        for (given, name) in [
            (
                "AMD Radeon RX 9070 XT (RADV NAVI48)",
                "AMD Radeon RX 9070 XT",
            ),
            (
                "Virtio-GPU Venus (AMD Radeon RX 9070 XT)",
                "AMD Radeon RX 9070 XT",
            ),
            (
                "Virtio-GPU Venus (AMD Radeon RX 9070 XT (RADV NAVI48))",
                "AMD Radeon RX 9070 XT",
            ),
            (
                "Intel(R) Arc(tm) A770 Graphics (DG2)",
                "Intel(R) Arc(tm) A770 Graphics",
            ),
            ("NVIDIA GeForce RTX 4090", "NVIDIA GeForce RTX 4090"),
            ("Intel(R) UHD Graphics 770", "Intel(R) UHD Graphics 770"),
        ] {
            assert_eq!(name_of_card(given), name);
        }
        assert_eq!(name_of_card("Gr\u{e4}fik\n").as_str(), "Grfik");
        assert_eq!(name_of_card(&"x".repeat(300)).len(), 127);
    }

    #[test]
    fn the_line_says_everything() {
        let nowhere = Path::new("/nowhere");
        let card =
            card_for_windows(&described(DISCRETE, "AMD Radeon RX 9070 XT"), nowhere).unwrap();
        assert_eq!(
            to_line(&card),
            "1002:7550 0000:0000 00 17095983104 100000000 AMD Radeon RX 9070 XT"
        );
        assert_eq!(from_line(&to_line(&card)), Some(card));
        for wrong in [
            "",
            "1002:7550",
            "1002:7550 0:0 0 x 0 name",
            "1:1 0:0 100 0 0 name",
        ] {
            assert_eq!(from_line(wrong), None);
        }
    }

    #[test]
    fn memory_and_numbers() {
        let nowhere = Path::new("/nowhere");
        let integrated = card_for_windows(&described(INTEGRATED, "AMD Radeon 780M"), nowhere);
        assert_eq!(integrated.unwrap().memory, MEMORY_OF_INTEGRATED);
        let on_the_processor = Described {
            vendor: 0x10005,
            ..described(4, "llvmpipe (LLVM 20.1.0, 256 bits)")
        };
        assert_eq!(card_for_windows(&on_the_processor, nowhere), None);
    }
}
