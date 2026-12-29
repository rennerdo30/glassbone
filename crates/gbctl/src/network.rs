//! Tells Windows the name servers of Linux.
//!
//! The kernel module answers for cards, addresses and routes itself. Name servers are no matter of a
//! kernel: Windows keeps them in the registry, for every card, and its DNS client reads them there.

use crate::registry::Registry;
use std::fs::{self, File};
use std::net::IpAddr;
use std::path::Path;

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
