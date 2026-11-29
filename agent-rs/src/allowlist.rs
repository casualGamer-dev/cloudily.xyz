//! Never act on ourselves: private ranges, public resolvers and every address this machine has (port of `_local_networks` / `allowed`).

use crate::flowmeter::Ip;

/// (network, mask) pairs in host byte order.
pub struct Allowlist {
    nets: Vec<(u32, u32)>,
    /// Addresses and networks the customer put on the dashboard allowlist; replaced as a whole on every signed update.
    extra: Vec<(u32, u32)>,
    /// The addresses of the servers this node itself depends on (platform API, ledger endpoint); the agent refreshes them, never judges or blocks them.
    pinned: Vec<(u32, u32)>,
}

const STATIC_NETS: [(Ip, u8); 13] = [
    ([0, 0, 0, 0], 8),     // "this host": the source of DHCP discovery, never an attacker
    ([224, 0, 0, 0], 3),   // multicast, reserved and the limited broadcast 255.255.255.255
    ([127, 0, 0, 0], 8),
    ([10, 0, 0, 0], 8),
    ([172, 16, 0, 0], 12),
    ([192, 168, 0, 0], 16),
    ([169, 254, 0, 0], 16),
    ([192, 0, 2, 0], 24),
    ([8, 8, 8, 8], 32),
    ([8, 8, 4, 4], 32),
    ([1, 1, 1, 1], 32),
    ([1, 0, 0, 1], 32),
    ([9, 9, 9, 9], 32),
];

fn mask(prefix: u8) -> u32 {
    if prefix == 0 { 0 } else { u32::MAX << (32 - prefix as u32) }
}

impl Default for Allowlist {
    fn default() -> Self {
        Allowlist { nets: STATIC_NETS.iter().map(|&(ip, p)| (u32::from_be_bytes(ip) & mask(p), mask(p))).collect(), extra: Vec::new(), pinned: Vec::new() }
    }
}

impl Allowlist {
    /// The built-in ranges plus these addresses (this machine's own).
    pub fn with_addresses(mut self, addrs: impl IntoIterator<Item = Ip>) -> Self {
        self.nets.extend(addrs.into_iter().map(|a| (u32::from_be_bytes(a), u32::MAX)));
        self
    }

    /// Every IPv4 address of every interface of this machine.
    #[cfg(target_os = "linux")]
    pub fn local_addresses() -> Vec<Ip> {
        let mut found = Vec::new();
        unsafe {
            let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
            if libc::getifaddrs(&mut head) == 0 {
                let mut p = head;
                while !p.is_null() {
                    let a = &*p;
                    if !a.ifa_addr.is_null() && (*a.ifa_addr).sa_family as i32 == libc::AF_INET {
                        found.push((*(a.ifa_addr as *const libc::sockaddr_in)).sin_addr.s_addr.to_ne_bytes()); // already network order
                    }
                    p = a.ifa_next;
                }
                libc::freeifaddrs(head);
            }
        }
        found
    }

    /// The built-in ranges plus every IPv4 address of every interface of this machine.
    #[cfg(target_os = "linux")]
    pub fn detect() -> Allowlist {
        Allowlist::default().with_addresses(Allowlist::local_addresses())
    }

    /// Replace the dashboard allowlist (`a.b.c.d` or `a.b.c.d/nn`); entries that do not parse are ignored.
    pub fn set_extra(&mut self, entries: &[String]) {
        self.extra = entries
            .iter()
            .filter_map(|e| {
                let (addr, prefix) = e.split_once('/').map_or((e.as_str(), Some(32u8)), |(a, p)| (a, p.parse().ok()));
                let prefix = prefix.filter(|p| *p <= 32)?;
                let o: Vec<u8> = addr.split('.').map(|x| x.parse().ok()).collect::<Option<Vec<u8>>>()?;
                (o.len() == 4).then(|| (u32::from_be_bytes([o[0], o[1], o[2], o[3]]) & mask(prefix), mask(prefix)))
            })
            .collect();
    }

    /// Replace the pinned server addresses (see `pinned`).
    pub fn set_pinned(&mut self, addrs: &[Ip]) {
        self.pinned = addrs.iter().map(|a| (u32::from_be_bytes(*a), u32::MAX)).collect();
    }

    pub fn contains(&self, ip: Ip) -> bool {
        let v = u32::from_be_bytes(ip);
        self.nets.iter().chain(&self.extra).chain(&self.pinned).any(|&(net, m)| v & m == net)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn never_blocks_itself_or_private_ranges() {
        let a = Allowlist::default();
        for ip in [[0, 0, 0, 0], [224, 0, 0, 251], [255, 255, 255, 255], [127, 0, 0, 1], [10, 1, 2, 3], [192, 168, 1, 9], [172, 31, 255, 1], [8, 8, 8, 8], [1, 1, 1, 1], [169, 254, 7, 7]] {
            assert!(a.contains(ip), "{ip:?}");
        }
        for ip in [[203, 0, 113, 9], [198, 51, 100, 8], [172, 32, 0, 1], [8, 8, 8, 9], [11, 0, 0, 1]] {
            assert!(!a.contains(ip), "{ip:?}");
        }
    }

    #[test]
    fn this_machines_addresses_are_allowed() {
        let a = Allowlist::default().with_addresses([[203, 0, 113, 5]]);
        assert!(a.contains([203, 0, 113, 5]) && !a.contains([203, 0, 113, 6]));
    }

    #[test]
    fn the_dashboard_allowlist_adds_and_is_replaced_as_a_whole() {
        let mut a = Allowlist::default();
        a.set_extra(&["203.0.113.0/24".into(), "198.51.100.7".into(), "garbage".into(), "1.2.3.4/99".into()]);
        assert!(a.contains([203, 0, 113, 77]) && a.contains([198, 51, 100, 7]) && !a.contains([198, 51, 100, 8]) && !a.contains([1, 2, 3, 4]));
        a.set_extra(&[]);
        assert!(!a.contains([203, 0, 113, 77]) && a.contains([10, 0, 0, 1]), "built-in ranges stay");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn detect_finds_loopback() {
        assert!(Allowlist::detect().contains([127, 0, 0, 1]));
    }

    #[test]
    fn pinned_server_addresses_are_never_judged_and_can_be_replaced() {
        let mut a = Allowlist::default();
        assert!(!a.contains([104, 21, 88, 233]));
        a.set_pinned(&[[104, 21, 88, 233]]);
        assert!(a.contains([104, 21, 88, 233]) && !a.contains([104, 21, 88, 234]));
        a.set_pinned(&[]);
        assert!(!a.contains([104, 21, 88, 233]));
    }
}
