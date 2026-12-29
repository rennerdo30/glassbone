//! The end of a program that made a mistake, told so that the cause can be found.

use super::services::{Args, ask_kernel};
use super::*;

/// Names addresses for a crash report: `module+offset` for Windows images and Linux libraries.
struct AddressNames {
    /// Executable file mappings: start, end, file offset, file name.
    linux: Vec<(u64, u64, u64, String)>,
}

impl AddressNames {
    fn load() -> Self {
        let maps = std::fs::read_to_string("/proc/self/maps").unwrap_or_default();
        Self {
            linux: maps.lines().filter_map(Self::parse_mapping).collect(),
        }
    }

    /// `start-end perms offset device inode path`
    fn parse_mapping(line: &str) -> Option<(u64, u64, u64, String)> {
        let mut fields = line.split_ascii_whitespace();
        let (start, end) = fields.next()?.split_once('-')?;
        let executable = fields.next()?.contains('x');
        let offset = fields.next()?;
        let path = fields.nth(2)?;
        if !executable || !path.starts_with('/') {
            return None;
        }
        let hex = |text| u64::from_str_radix(text, 16).ok();
        let name = path.rsplit('/').next()?.to_string();
        Some((hex(start)?, hex(end)?, hex(offset)?, name))
    }

    fn name(&self, address: u64) -> Option<String> {
        if let Some((name, start, _)) = find_image_for_addr(address) {
            return Some(format!("{name}+0x{:x}", address - start));
        }
        self.linux
            .iter()
            .find(|(start, end, ..)| (*start..*end).contains(&address))
            .map(|(start, _, offset, name)| format!("{name}+0x{:x}", address - start + offset))
    }

    /// Return address candidates on the stack at `rsp` (a scan, so stale ones are included).
    fn stack(&self, rsp: u64) -> Vec<String> {
        const MAX_FRAMES: usize = 40;
        const MAX_SLOTS: u64 = 1024;
        const PAGE: u64 = 0x1000;
        let mut names = Vec::new();
        for address in (0..MAX_SLOTS).map(|slot| (rsp & !7) + slot * 8) {
            if (address & (PAGE - 1) < 8 || address == rsp & !7)
                && creation::read::<8>(address).is_err()
            {
                break;
            }
            let value = unsafe { ptr::read_volatile(address as *const u64) };
            names.extend(self.name(value));
            if names.len() == MAX_FRAMES {
                break;
            }
        }
        names
    }
}

/// Nobody has handled an exception: the program ends here.
pub fn raise_exception(args: &Args) -> i32 {
    let er = args[0] as *const u8;
    let ctx = args[1] as *const u8;
    if !er.is_null() {
        let code = unsafe { *(er as *const u32) };
        let flags = unsafe { *(er.add(4) as *const u32) };
        let addr = unsafe { *(er.add(16) as *const u64) };
        let nparams = unsafe { *(er.add(24) as *const u32) }.min(15) as usize;
        let names = AddressNames::load();
        let mod_str = names.name(addr).unwrap_or_else(|| format!("0x{addr:x}"));
        let fc = args[2] & 0xFF;
        let pid = std::process::id();
        let program = crate::runtime::program_name(pid);
        let _ = writeln!(
            std::io::stderr(),
            "[gbexec-nt] {program} ({pid}) NtRaiseException(code=0x{code:08x}, flags=0x{flags:x}, first_chance={fc}, addr={mod_str})"
        );
        // The process ends here: say what is needed to find the cause.
        {
            if nparams > 0 {
                let _ = write!(std::io::stderr(), "[gbexec-nt]   exc_params:");
                for i in 0..nparams {
                    let pv = unsafe { *(er.add(32 + i * 8) as *const u64) };
                    let _ = write!(std::io::stderr(), " p[{i}]=0x{pv:x}");
                }
                let _ = writeln!(std::io::stderr());
            }
            if code == crate::STATUS_STOWED_EXCEPTION && nparams == 2 {
                unsafe { crate::print_stowed_errors(er) };
            }
            if !ctx.is_null() {
                let r64 = |off: usize| -> u64 {
                    unsafe { ptr::read_unaligned(ctx.add(off) as *const u64) }
                };
                let efl = unsafe { ptr::read_unaligned(ctx.add(0x44) as *const u32) };
                let _ = writeln!(
                    std::io::stderr(),
                    "[gbexec-nt]   RAX=0x{:016x} RCX=0x{:016x} RDX=0x{:016x} RBX=0x{:016x}",
                    r64(0x78),
                    r64(0x80),
                    r64(0x88),
                    r64(0x90),
                );
                let _ = writeln!(
                    std::io::stderr(),
                    "[gbexec-nt]   RSP=0x{:016x} RBP=0x{:016x} RSI=0x{:016x} RDI=0x{:016x}",
                    r64(0x98),
                    r64(0xA0),
                    r64(0xA8),
                    r64(0xB0),
                );
                let _ = writeln!(
                    std::io::stderr(),
                    "[gbexec-nt]   R8 =0x{:016x} R9 =0x{:016x} R10=0x{:016x} R11=0x{:016x}",
                    r64(0xB8),
                    r64(0xC0),
                    r64(0xC8),
                    r64(0xD0),
                );
                let _ = writeln!(
                    std::io::stderr(),
                    "[gbexec-nt]   R12=0x{:016x} R13=0x{:016x} R14=0x{:016x} R15=0x{:016x} RIP=0x{:016x} EFL=0x{efl:x}",
                    r64(0xD8),
                    r64(0xE0),
                    r64(0xE8),
                    r64(0xF0),
                    r64(0xF8),
                );
                let _ = writeln!(
                    std::io::stderr(),
                    "[gbexec-nt]   stack: {}",
                    names.stack(r64(0x98)).join(" ")
                );
            }
            if let Some((_, start, sz)) = find_image_for_addr(addr) {
                let pre = addr.saturating_sub(start).min(16) as usize;
                let avail = (start + sz - addr).min(32) as usize;
                let pre_bytes =
                    unsafe { core::slice::from_raw_parts((addr - pre as u64) as *const u8, pre) };
                let bytes = unsafe { core::slice::from_raw_parts(addr as *const u8, avail) };
                let _ = write!(std::io::stderr(), "[gbexec-nt]   code [-{pre}..+0]:");
                for b in pre_bytes {
                    let _ = write!(std::io::stderr(), " {b:02x}");
                }
                let _ = write!(std::io::stderr(), " | @RIP:");
                for b in bytes {
                    let _ = write!(std::io::stderr(), " {b:02x}");
                }
                let _ = writeln!(std::io::stderr());
            }
        }
        if crate::runtime::WOW64_MODE.load(Ordering::Relaxed) != 0 {
            let teb32: u64;
            let cpu_area: u64;
            unsafe {
                core::arch::asm!(
                    "mov {}, gs:[0x00]",
                    "mov {}, gs:[0x1488]",
                    out(reg) teb32,
                    out(reg) cpu_area,
                    options(nostack, readonly)
                );
            }
            if teb32 > 0x10000 && cpu_area > 0x10000 {
                let ex_list = unsafe { *(teb32 as usize as *const u32) };
                let sbase = unsafe { *((teb32 as usize + 4) as *const u32) };
                let slim = unsafe { *((teb32 as usize + 8) as *const u32) };
                let esp32 = unsafe { *((cpu_area as usize + 4 + 0xC4) as *const u32) };
                let _ = writeln!(
                    std::io::stderr(),
                    "[gbexec-nt] wow64 TEB32 ex_list=0x{ex_list:x} stack=0x{slim:x}..0x{sbase:x} esp32=0x{esp32:x}"
                );
            }
        }
    }
    let code = if er.is_null() {
        STATUS_UNSUCCESSFUL as u32
    } else {
        unsafe { *(er as *const u32) }
    };
    kernel_ps::end_this_process(code)
}

pub fn raise_hard_error(args: &Args) -> i32 {
    // Only numbers go to the host log, never a caller's string. The kernel
    // validates the request and transmits it to the registered port.
    const MAX_PARAMETERS: u64 = 4; // of an unhandled exception: its code and address, and what it accessed
    let strings = args[2];
    let names = AddressNames::load();
    let details: String = (0..(args[1] & 0xffff_ffff).min(MAX_PARAMETERS))
        .filter(|i| strings >> i & 1 == 0)
        .filter_map(|i| creation::read::<8>(args[3] + i * 8).ok())
        .map(u64::from_le_bytes)
        .map(|value| match names.name(value) {
            Some(place) => format!(", {place}"),
            None => format!(", {value:#010x}"),
        })
        .collect();
    crate::runtime::log_process_event(&format!(
        "NtRaiseHardError(status={:#010x}{details})",
        args[0] as u32
    ));
    ask_kernel("NtRaiseHardError", args)
}
