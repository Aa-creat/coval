use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalInterfaceDto {
    pub name: String,
    pub ip: String,
    pub kind: String,
    pub recommended: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FirewallStatusDto {
    pub rule_present: bool,
    pub detail: String,
}

pub fn is_virtual_or_tunnel_adapter(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    const PATTERNS: &[&str] = &[
        "vethernet",
        "wsl",
        "hyper-v",
        "vmware",
        "virtualbox",
        "vbox",
        "docker",
        "tailscale",
        "zerotier",
        "wireguard",
        "clash",
        "mihomo",
        "sing-box",
        "singbox",
        "tap-",
        "wintun",
        "utun",
        "tun0",
        "loopback",
        "pseudo",
        "hamachi",
        "radmin",
        "npcap",
    ];
    PATTERNS.iter().any(|p| lower.contains(p))
}

pub fn is_excluded_ipv4(v4: Ipv4Addr) -> bool {
    if v4.is_loopback()
        || v4.is_link_local()
        || v4 == Ipv4Addr::UNSPECIFIED
        || v4.is_multicast()
        || v4.is_broadcast()
    {
        return true;
    }
    let octets = v4.octets();
    // 198.18.0.0/15 (proxy Fake-IP / TUN benchmarks)
    if octets[0] == 198 && (octets[1] == 18 || octets[1] == 19) {
        return true;
    }
    // 100.64.0.0/10 (CGNAT / overlay VPNs such as Tailscale)
    if octets[0] == 100 && (64..=127).contains(&octets[1]) {
        return true;
    }
    false
}

fn is_wifi_adapter(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("wi-fi")
        || lower.contains("wifi")
        || lower.contains("wlan")
        || lower.contains("wireless")
        || lower.contains("802.11")
}

fn is_hotspot_subnet(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    // Common Android / iOS mobile hotspot subnets
    (o[0] == 192 && o[1] == 168 && o[2] == 43) || (o[0] == 172 && o[1] == 20 && o[2] == 10)
}

pub fn nic_priority(name: &str, v4: Ipv4Addr) -> u8 {
    if v4.is_private() {
        if is_wifi_adapter(name) {
            0
        } else if is_hotspot_subnet(v4) {
            1
        } else {
            2
        }
    } else {
        3
    }
}

fn classify_interface(name: &str, v4: Ipv4Addr) -> String {
    if is_hotspot_subnet(v4) {
        "热点网段".into()
    } else if is_wifi_adapter(name) {
        "Wi-Fi".into()
    } else if name.to_ascii_lowercase().contains("ethernet") || name.contains("以太网") {
        "以太网".into()
    } else {
        "局域网".into()
    }
}

/// Enumerates filtered, prioritized physical LAN/hotspot IPv4 interfaces.
pub fn local_interfaces() -> Vec<LocalInterfaceDto> {
    let Ok(ifaces) = if_addrs::get_if_addrs() else {
        return Vec::new();
    };
    let mut ranked: Vec<(u8, LocalInterfaceDto)> = Vec::new();
    for iface in ifaces {
        if iface.is_loopback() || is_virtual_or_tunnel_adapter(&iface.name) {
            continue;
        }
        if let IpAddr::V4(v4) = iface.ip() {
            if is_excluded_ipv4(v4) {
                continue;
            }
            let prio = nic_priority(&iface.name, v4);
            ranked.push((
                prio,
                LocalInterfaceDto {
                    name: iface.name.clone(),
                    ip: v4.to_string(),
                    kind: classify_interface(&iface.name, v4),
                    recommended: false,
                },
            ));
        }
    }
    ranked.sort_by_key(|(prio, dto)| (*prio, dto.ip.clone()));
    let mut out: Vec<LocalInterfaceDto> = ranked.into_iter().map(|(_, dto)| dto).collect();
    out.dedup_by(|a, b| a.ip == b.ip);
    if let Some(first) = out.first_mut() {
        first.recommended = true;
    }
    out
}

/// Enumerates local non-loopback, non-virtual, non-link-local IPv4 addresses,
/// prioritizing physical Wi-Fi and hotspot subnets.
pub fn local_ipv4_addresses() -> Vec<IpAddr> {
    local_interfaces()
        .into_iter()
        .filter_map(|i| i.ip.parse::<IpAddr>().ok())
        .collect()
}

pub fn check_coval_firewall_rule() -> FirewallStatusDto {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let out = std::process::Command::new("netsh")
            .args([
                "advfirewall",
                "firewall",
                "show",
                "rule",
                "name=Coval PQ QUIC",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        match out {
            Ok(res) if res.status.success() => FirewallStatusDto {
                rule_present: true,
                detail: "已配置 Coval UDP 入站放行规则".into(),
            },
            _ => FirewallStatusDto {
                rule_present: false,
                detail: "未检测到 Coval UDP 入站防火墙规则，热点/公用网络下手机可能无法主动连入".into(),
            },
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        FirewallStatusDto {
            rule_present: true,
            detail: "非 Windows 平台无需配置 Windows Defender 防火墙".into(),
        }
    }
}

pub fn install_coval_firewall_rule(port: u16) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let ps_cmd = format!(
            "Start-Process netsh -Verb RunAs -Wait -ArgumentList 'advfirewall firewall delete rule name=\"Coval PQ QUIC\"'; \
             Start-Process netsh -Verb RunAs -Wait -ArgumentList 'advfirewall firewall add rule name=\"Coval PQ QUIC\" dir=in action=allow protocol=UDP localport={port} profile=any'"
        );
        let status = std::process::Command::new("powershell")
            .args(["-NoProfile", "-Command", &ps_cmd])
            .creation_flags(CREATE_NO_WINDOW)
            .status()
            .map_err(|e| format!("启动防火墙配置失败: {e}"))?;
        if status.success() {
            Ok(())
        } else {
            Err("用户取消了管理员授权或防火墙规则添加失败".into())
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = port;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_virtual_adapters_and_tun_subnets() {
        assert!(is_virtual_or_tunnel_adapter("vEthernet (WSL)"));
        assert!(is_virtual_or_tunnel_adapter("VMware Network Adapter VMnet8"));
        assert!(is_virtual_or_tunnel_adapter("Tailscale"));
        assert!(is_virtual_or_tunnel_adapter("Clash"));
        assert!(!is_virtual_or_tunnel_adapter("WLAN"));
        assert!(!is_virtual_or_tunnel_adapter("Wi-Fi"));

        assert!(is_excluded_ipv4(Ipv4Addr::new(198, 18, 0, 1)));
        assert!(is_excluded_ipv4(Ipv4Addr::new(100, 64, 12, 3)));
        assert!(is_excluded_ipv4(Ipv4Addr::new(169, 254, 10, 2)));
        assert!(!is_excluded_ipv4(Ipv4Addr::new(192, 168, 43, 15)));
    }

    #[test]
    fn prioritizes_wifi_and_hotspot_over_ethernet() {
        let wifi_p = nic_priority("Wi-Fi", Ipv4Addr::new(192, 168, 1, 20));
        let hotspot_p = nic_priority("Local Area Connection", Ipv4Addr::new(192, 168, 43, 15));
        let eth_p = nic_priority("Ethernet", Ipv4Addr::new(10, 0, 0, 5));
        assert!(wifi_p < hotspot_p);
        assert!(hotspot_p < eth_p);
    }
}
