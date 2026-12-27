//! Tells Windows the name servers of Linux.
//!
//! The kernel module answers for cards, addresses and routes itself. Name servers are no matter of a
//! kernel: Windows keeps them in the registry, for every card, and its DNS client reads them there.

use glassbone_uapi::{
    GB_HANDLE_OP_CLOSE, GB_SERVICE_NAME_MAX, GLASSBONE_IOC_HANDLE, GLASSBONE_IOC_SERVICE_CALL,
    GLASSBONE_IOC_SERVICE_LOOKUP, GbHandleOp, GbServiceCall, GbServiceLookup, copy_str_to_fixed,
    fixed_bytes_to_str,
};
use std::ffi::c_void;
use std::fs::{self, File};
use std::net::IpAddr;
use std::os::fd::AsRawFd;
use std::path::Path;
use std::ptr::null_mut;

use crate::ioctl;

const RESOLV_CONF: &str = "/etc/resolv.conf";
/// The servers behind the local one of systemd-resolved
const RESOLVED_CONF: &str = "/run/systemd/resolve/resolv.conf";
const NETWORK_CARDS: &str = "/sys/class/net";
const ROUTES_V4: &str = "/proc/net/route";
const ROUTES_V6: &str = "/proc/net/ipv6_route";
const SERVICES_KEY: &str = r"\Registry\Machine\System\CurrentControlSet\Services";

/* Types of cards: as Linux tells them, and as Windows numbers them (`nt_nsi.c`) */
const ARPHRD_ETHER: u32 = 1;
const ARPHRD_LOOPBACK: u32 = 772;
const IF_TYPE_OTHER: u16 = 1;
const IF_TYPE_ETHERNET: u16 = 6;

const KEY_SET_VALUE: u64 = 0x2;
const KEY_CREATE_SUB_KEY: u64 = 0x4;
const OBJ_CASE_INSENSITIVE: u32 = 0x40;
const REG_SZ: u64 = 1;

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *const u16,
}

#[repr(C)]
struct ObjectAttributes {
    length: u32,
    root: u64,
    name: *const UnicodeString,
    attributes: u32,
    security: *const c_void,
    quality: *const c_void,
}

struct Card {
    name: String,
    index: u32,
    kind: u16,
}

impl Card {
    /// The identifier that the kernel module gives to this card.
    fn identifier(&self) -> String {
        format!(
            "{{67626E69-{:04X}-4000-8000-000000{:06X}}}",
            self.kind,
            self.index & 0xff_ffff
        )
    }
}

/// The addresses in the `nameserver` lines of a resolv.conf. Windows takes no zone of an address here.
fn servers_in(text: &str) -> Vec<IpAddr> {
    let mut found = Vec::new();
    for line in text.lines() {
        let mut words = line.split_whitespace();
        if words.next() != Some("nameserver") {
            continue;
        }
        if let Some(server) = words.next().and_then(|word| word.parse().ok())
            && !found.contains(&server)
        {
            found.push(server);
        }
    }
    found
}

fn name_servers() -> Result<Vec<IpAddr>, String> {
    let text = fs::read_to_string(RESOLV_CONF).map_err(|e| format!("read {RESOLV_CONF}: {e}"))?;
    let servers = servers_in(&text);
    if !servers.iter().all(IpAddr::is_loopback) {
        return Ok(servers);
    }
    let behind = fs::read_to_string(RESOLVED_CONF).map_or_else(|_| Vec::new(), |t| servers_in(&t));
    Ok(if behind.is_empty() { servers } else { behind })
}

/// The cards with a route to everywhere, from /proc/net/route.
fn default_cards_v4(routes: &str) -> Vec<&str> {
    routes
        .lines()
        .skip(1)
        .filter_map(|line| {
            let words: Vec<&str> = line.split_whitespace().collect();
            (words.len() > 7 && words[1] == "00000000" && words[7] == "00000000").then(|| words[0])
        })
        .collect()
}

/// The cards with a route to everywhere, from /proc/net/ipv6_route.
fn default_cards_v6(routes: &str) -> Vec<&str> {
    routes
        .lines()
        .filter_map(|line| {
            let words: Vec<&str> = line.split_whitespace().collect();
            (words.len() == 10 && words[0].bytes().all(|b| b == b'0') && words[1] == "00")
                .then(|| words[9])
        })
        .filter(|card| *card != "lo")
        .collect()
}

fn read_number(path: &Path) -> Result<u32, String> {
    fs::read_to_string(path)
        .map_err(|e| format!("read {}: {e}", path.display()))?
        .trim()
        .parse()
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// Every card but the loopback one.
fn cards() -> Result<Vec<Card>, String> {
    let mut cards = Vec::new();
    let entries = fs::read_dir(NETWORK_CARDS).map_err(|e| format!("read {NETWORK_CARDS}: {e}"))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("read {NETWORK_CARDS}: {e}"))?;
        if !entry.path().join("ifindex").exists() {
            continue;
        }
        let kind = match read_number(&entry.path().join("type"))? {
            ARPHRD_LOOPBACK => continue,
            ARPHRD_ETHER => IF_TYPE_ETHERNET,
            _ => IF_TYPE_OTHER,
        };
        cards.push(Card {
            name: entry.file_name().to_string_lossy().into_owned(),
            index: read_number(&entry.path().join("ifindex"))?,
            kind,
        });
    }
    Ok(cards)
}

/// The list of one family as Windows writes it into the registry.
fn server_list(servers: &[IpAddr], v6: bool) -> String {
    let list: Vec<String> = servers
        .iter()
        .filter(|server| server.is_ipv6() == v6)
        .map(ToString::to_string)
        .collect();
    list.join(",")
}

struct Registry<'a> {
    device: &'a File,
    create_key: u32,
    set_value: u32,
}

impl<'a> Registry<'a> {
    fn new(device: &'a File) -> Result<Self, String> {
        Ok(Self {
            device,
            create_key: find_service(device, "NtCreateKey")?,
            set_value: find_service(device, "NtSetValueKey")?,
        })
    }

    fn call(&self, service: u32, args: &[u64], what: &str) -> Result<(), String> {
        let mut request = GbServiceCall {
            service,
            ..Default::default()
        };
        request.args[..args.len()].copy_from_slice(args);
        let rc = unsafe {
            ioctl(
                self.device.as_raw_fd(),
                GLASSBONE_IOC_SERVICE_CALL,
                &mut request,
            )
        };
        if rc < 0 {
            return Err(format!("{what}: {}", std::io::Error::last_os_error()));
        }
        if request.nt_status < 0 {
            return Err(format!(
                "{what}: NTSTATUS=0x{:08x}",
                request.nt_status as u32
            ));
        }
        Ok(())
    }

    fn close(&self, key: u64) -> Result<(), String> {
        let mut request = GbHandleOp {
            op: GB_HANDLE_OP_CLOSE,
            handle: key,
            ..Default::default()
        };
        let rc = unsafe { ioctl(self.device.as_raw_fd(), GLASSBONE_IOC_HANDLE, &mut request) };
        if rc < 0 || request.nt_status < 0 {
            return Err(format!(
                "closing a key: NTSTATUS=0x{:08x}",
                request.nt_status as u32
            ));
        }
        Ok(())
    }

    fn open_or_create(&self, path: &str) -> Result<u64, String> {
        let wide: Vec<u16> = path.encode_utf16().collect();
        let name = unicode_string(&wide)?;
        let attributes = ObjectAttributes {
            length: size_of::<ObjectAttributes>() as u32,
            root: 0,
            name: &raw const name,
            attributes: OBJ_CASE_INSENSITIVE,
            security: null_mut(),
            quality: null_mut(),
        };
        let mut key = 0u64;
        let args = [
            &raw mut key as u64,
            KEY_SET_VALUE | KEY_CREATE_SUB_KEY,
            &raw const attributes as u64,
            0, /* title index */
            0, /* class */
            0, /* options: the key stays */
            0, /* disposition */
        ];
        self.call(self.create_key, &args, path)?;
        Ok(key)
    }

    fn write_text(&self, path: &str, value: &str, text: &str) -> Result<(), String> {
        let key = self.open_or_create(path)?;
        let wide: Vec<u16> = value.encode_utf16().collect();
        let name = unicode_string(&wide)?;
        let data: Vec<u16> = text.encode_utf16().chain([0]).collect();
        let args = [
            key,
            &raw const name as u64,
            0, /* title index */
            REG_SZ,
            data.as_ptr() as u64,
            size_of_val(data.as_slice()) as u64,
        ];
        let written = self.call(self.set_value, &args, path);
        self.close(key)?;
        written
    }
}

fn unicode_string(text: &[u16]) -> Result<UnicodeString, String> {
    let length = u16::try_from(size_of_val(text)).map_err(|_| "registry name too long")?;
    Ok(UnicodeString {
        length,
        maximum_length: length,
        buffer: text.as_ptr(),
    })
}

fn find_service(device: &File, name: &str) -> Result<u32, String> {
    let mut request = GbServiceLookup {
        name: [0; GB_SERVICE_NAME_MAX],
        service: -1,
        reserved: 0,
    };
    copy_str_to_fixed(&mut request.name, name);
    let rc = unsafe {
        ioctl(
            device.as_raw_fd(),
            GLASSBONE_IOC_SERVICE_LOOKUP,
            &mut request,
        )
    };
    u32::try_from(request.service)
        .ok()
        .filter(|_| rc == 0)
        .ok_or_else(|| format!("the kernel has no {}", fixed_bytes_to_str(&request.name)))
}

/// Writes the name servers of Linux to the cards that lead to the internet, none to the others.
pub fn enter_name_servers(device: &File) -> Result<(), String> {
    let servers = name_servers()?;
    let routes_v4 = fs::read_to_string(ROUTES_V4).unwrap_or_default();
    let routes_v6 = fs::read_to_string(ROUTES_V6).unwrap_or_default(); /* Linux without IPv6 */
    let mut leading = default_cards_v4(&routes_v4);
    leading.extend(default_cards_v6(&routes_v6));

    let registry = Registry::new(device)?;
    for card in cards()? {
        let servers = if leading.contains(&card.name.as_str()) {
            servers.as_slice()
        } else {
            &[]
        };
        for (protocol, v6) in [("Tcpip", false), ("Tcpip6", true)] {
            let interfaces = format!(r"{SERVICES_KEY}\{protocol}\Parameters\Interfaces");
            let parent = registry.open_or_create(&interfaces)?;
            registry.close(parent)?;
            let list = server_list(servers, v6);
            let key = format!(r"{interfaces}\{}", card.identifier());
            registry.write_text(&key, "NameServer", &list)?;
            if !list.is_empty() {
                println!("name servers of {}: {list}", card.name);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_name_servers() {
        let text = "# comment\nnameserver 10.0.2.3\nsearch example\n nameserver  fec0::3 \n\
                    nameserver fe80::1%eth0\nnameserver 10.0.2.3\nnameserver\n";
        let servers = servers_in(text);
        assert_eq!(server_list(&servers, false), "10.0.2.3");
        assert_eq!(server_list(&servers, true), "fec0::3");
    }

    #[test]
    fn finds_cards_with_a_default_route() {
        let v4 = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n\
                  enp0s1\t00000000\t0202000A\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
                  docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n";
        assert_eq!(default_cards_v4(v4), ["enp0s1"]);
        let zero = "0".repeat(32);
        let v6 = format!(
            "{zero} 00 {zero} 00 fe800000000000000000000000000002 00000064 1 0 00000003 enp0s1\n\
             fe80{} 40 {zero} 00 {zero} 00000100 1 0 00000001 eth1\n\
             {zero} 00 {zero} 00 {zero} ffffffff 1 0 00200200 lo\n",
            "0".repeat(28)
        );
        assert_eq!(default_cards_v6(&v6), ["enp0s1"]);
    }

    #[test]
    fn names_a_card_as_the_kernel_does() {
        let card = Card {
            name: "enp0s1".into(),
            index: 2,
            kind: IF_TYPE_ETHERNET,
        };
        assert_eq!(card.identifier(), "{67626E69-0006-4000-8000-000000000002}");
    }
}
