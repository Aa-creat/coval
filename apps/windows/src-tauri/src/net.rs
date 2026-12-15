use std::net::{IpAddr, Ipv4Addr};

/// Enumerates local non-loopback, non-link-local IPv4 addresses, prioritizing
/// private LAN/hotspot subnets (`192.168.x`, `172.16-31.x`, `10.x`).
pub fn local_ipv4_addresses() -> Vec<IpAddr> {
    let Ok(ifaces) = if_addrs::get_if_addrs() else {
        return Vec::new();
    };
    let mut preferred = Vec::new();
    let mut others = Vec::new();
    for iface in ifaces {
        if iface.is_loopback() {
            continue;
        }
        if let IpAddr::V4(v4) = iface.ip() {
            if v4.is_loopback() || v4.is_link_local() || v4 == Ipv4Addr::UNSPECIFIED {
                continue;
            }
            if v4.is_private() {
                preferred.push(IpAddr::V4(v4));
            } else {
                others.push(IpAddr::V4(v4));
            }
        }
    }
    preferred.extend(others);
    preferred
}
