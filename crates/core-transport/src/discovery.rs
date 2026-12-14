use crate::TransportError;
use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, RwLock};

pub const SERVICE_TYPE: &str = "_coval._udp.local.";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredPeer {
    pub instance_name: String,
    pub device_name: String,
    pub os_name: String,
    pub fingerprint: String,
    pub tier: u8,
    pub addresses: Vec<IpAddr>,
    pub port: u16,
}

pub struct LanDiscovery {
    daemon: ServiceDaemon,
    registered_fullname: Option<String>,
    peers: Arc<RwLock<HashMap<String, DiscoveredPeer>>>,
}

#[derive(Clone, Debug)]
pub struct AdvertiseConfig<'a> {
    pub instance_name: &'a str,
    pub device_name: &'a str,
    pub os_name: &'a str,
    pub fingerprint_hex: &'a str,
    pub tier: u8,
    pub port: u16,
    pub local_ips: &'a [IpAddr],
}

impl LanDiscovery {
    pub fn new() -> Result<Self, TransportError> {
        let daemon = ServiceDaemon::new()
            .map_err(|e| TransportError::Discovery(format!("mDNS init failed: {e}")))?;
        Ok(Self {
            daemon,
            registered_fullname: None,
            peers: Arc::new(RwLock::new(HashMap::new())),
        })
    }

    pub fn advertise(&mut self, cfg: AdvertiseConfig<'_>) -> Result<(), TransportError> {
        let host = format!("{}.local.", cfg.instance_name);
        let short_fp: String = cfg.fingerprint_hex.chars().take(16).collect();
        let props = [
            ("ver", "1"),
            ("fp", short_fp.as_str()),
            ("device", cfg.device_name),
            ("os", cfg.os_name),
            ("tier", if cfg.tier == 2 { "2" } else { "1" }),
        ];

        let info = ServiceInfo::new(
            SERVICE_TYPE,
            cfg.instance_name,
            &host,
            cfg.local_ips,
            cfg.port,
            &props[..],
        )
        .map_err(|e| TransportError::Discovery(format!("ServiceInfo invalid: {e}")))?;

        let fullname = info.get_fullname().to_string();
        self.daemon
            .register(info)
            .map_err(|e| TransportError::Discovery(format!("mDNS register failed: {e}")))?;
        self.registered_fullname = Some(fullname);
        Ok(())
    }

    pub fn start_browsing(&self, self_short_fp: String) -> Result<(), TransportError> {
        let receiver = self
            .daemon
            .browse(SERVICE_TYPE)
            .map_err(|e| TransportError::Discovery(format!("mDNS browse failed: {e}")))?;
        let peers = Arc::clone(&self.peers);

        std::thread::Builder::new()
            .name("coval-mdns-browse".into())
            .spawn(move || {
                while let Ok(event) = receiver.recv() {
                    match event {
                        ServiceEvent::ServiceResolved(resolved) => {
                            let fp = resolved
                                .get_property_val_str("fp")
                                .unwrap_or_default()
                                .to_string();
                            if fp.is_empty() || fp == self_short_fp {
                                continue;
                            }
                            let peer = DiscoveredPeer {
                                instance_name: resolved.get_fullname().to_string(),
                                device_name: resolved
                                    .get_property_val_str("device")
                                    .unwrap_or("Unknown")
                                    .to_string(),
                                os_name: resolved
                                    .get_property_val_str("os")
                                    .unwrap_or("Unknown")
                                    .to_string(),
                                fingerprint: fp,
                                tier: resolved
                                    .get_property_val_str("tier")
                                    .and_then(|v| v.parse::<u8>().ok())
                                    .unwrap_or(1),
                                addresses: resolved
                                    .get_addresses()
                                    .iter()
                                    .map(|ip| ip.to_ip_addr())
                                    .collect(),
                                port: resolved.get_port(),
                            };
                            if let Ok(mut guard) = peers.write() {
                                guard.insert(resolved.get_fullname().to_string(), peer);
                            }
                        }
                        ServiceEvent::ServiceRemoved(_, fullname) => {
                            if let Ok(mut guard) = peers.write() {
                                guard.remove(&fullname);
                            }
                        }
                        _ => {}
                    }
                }
            })
            .map_err(|e| TransportError::Discovery(format!("mDNS thread failed: {e}")))?;
        Ok(())
    }

    pub fn snapshot_peers(&self) -> Vec<DiscoveredPeer> {
        self.peers
            .read()
            .map(|g| g.values().cloned().collect())
            .unwrap_or_default()
    }

    pub fn shutdown(self) {
        if let Some(ref fullname) = self.registered_fullname {
            let _ = self.daemon.unregister(fullname);
        }
        let _ = self.daemon.shutdown();
    }
}
