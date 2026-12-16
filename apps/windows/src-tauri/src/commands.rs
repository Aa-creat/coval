use crate::bluetooth::{BluetoothManager, BtFrame, BtIncomingEvent};
use crate::net::{check_coval_firewall_rule, install_coval_firewall_rule, local_interfaces, local_ipv4_addresses, FirewallStatusDto, LocalInterfaceDto};
use crate::vfs_proxy::SwitchableVfs;
use coval_crypto::{
    DeviceFingerprint, HybridIdentity, QrPairingPayload, TrustedDevice, TrustedDeviceStore,
};
use coval_proto::{CapabilityManifest, VfsEntry};
use coval_transport::{
    AdvertiseConfig, AuthenticatedPeer, CovalEvent, CovalNode, CovalNodeConfig, DiscoveredPeer,
    LanDiscovery, PeerHandle,
};
use coval_vfs::{
    CacheStats, ConflictPolicy, LocalRootVfs, MountOrchestrator, MountStatus, VfsBackend,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use tauri::State;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IdentityInfoDto {
    pub fingerprint_hex: String,
    pub short_id: String,
    pub device_name: String,
    pub os_name: String,
    pub pqc_suite: String,
    pub qr_uri: String,
    pub qr_svg: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CapabilityManifestDto {
    pub tier: String,
    pub vfs: bool,
    pub share_hub: bool,
    pub clipboard_write: bool,
    pub clipboard_bg_read: bool,
    pub notifications: bool,
    pub screen_mode: String,
    pub input_mode: String,
    pub webcam: bool,
    pub sms_calls: bool,
    pub widgets_mode: String,
    pub tethering_mode: String,
    pub device_name: String,
    pub os_name: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustedDeviceDto {
    pub fingerprint: String,
    pub device_name: String,
    pub os_name: String,
    pub paired_at_ms: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShareHubItemDto {
    pub id: String,
    pub kind: String,
    pub name: String,
    pub mime_type: String,
    pub size_bytes: u64,
    pub preview: String,
    pub direction: String,
    pub created_at_label: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClipboardEntryDto {
    pub id: String,
    pub text: String,
    pub source: String,
    pub timestamp_label: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PhoneNotificationDto {
    pub key: String,
    pub app_name: String,
    pub package_name: String,
    pub title: String,
    pub body: String,
    pub timestamp_label: String,
    pub supports_inline_reply: bool,
    pub replied_text: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TransferProgressDto {
    pub id: String,
    pub file_name: String,
    pub size_bytes: u64,
    pub progress_pct: u8,
    pub sha256_short: String,
    pub status: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VfsEntryDto {
    pub path: String,
    pub name: String,
    pub is_dir: bool,
    pub size_bytes: u64,
    pub modified_at_ms: i64,
    pub mime_type: String,
    pub etag: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VfsWriteResultDto {
    pub entry: VfsEntryDto,
    pub resolved_path: String,
    pub conflict_renamed: bool,
    pub cache_stats: CacheStats,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VfsReadTextResultDto {
    pub path: String,
    pub content: String,
    pub size_bytes: u64,
    pub etag: String,
    pub cache_stats: CacheStats,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SmsMessageDto {
    pub id: String,
    pub address: String,
    pub contact_name: String,
    pub body: String,
    pub timestamp_label: String,
    pub incoming: bool,
    pub otp_code: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContactSummaryDto {
    pub id: String,
    pub display_name: String,
    pub phone_numbers: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CallAlertDto {
    pub call_id: String,
    pub phone_number: String,
    pub contact_name: String,
    pub state: String,
    pub timestamp_label: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingPairingDto {
    pub fingerprint: String,
    pub device_name: String,
    pub os_name: String,
    pub sas_code: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CovalStatusSnapshotDto {
    pub runtime_mode: String,
    pub connected: bool,
    pub transport_mode: String,
    pub bluetooth_connected: bool,
    pub local_ips: Vec<String>,
    pub local_interfaces: Vec<LocalInterfaceDto>,
    pub selected_ip: Option<String>,
    pub firewall_status: FirewallStatusDto,
    pub lan_listening_port: u16,
    pub active_peer_name: Option<String>,
    pub pending_pairing: Option<PendingPairingDto>,
    pub capabilities: CapabilityManifestDto,
    pub peers: Vec<DiscoveredPeer>,
    pub trusted_devices: Vec<TrustedDeviceDto>,
    pub share_hub: Vec<ShareHubItemDto>,
    pub clipboard: Vec<ClipboardEntryDto>,
    pub clipboard_paused: bool,
    pub notifications: Vec<PhoneNotificationDto>,
    pub transfers: Vec<TransferProgressDto>,
    pub sas_code_preview: String,
    pub vfs_mount: MountStatus,
    pub vfs_cache_stats: CacheStats,
    pub screenshot_auto_sync: bool,
    pub sms_messages: Vec<SmsMessageDto>,
    pub contacts: Vec<ContactSummaryDto>,
    pub active_call: Option<CallAlertDto>,
}

pub struct CovalDesktopState {
    pub identity: Arc<HybridIdentity>,
    pub trust_store: Arc<RwLock<TrustedDeviceStore>>,
    pub node: Mutex<Option<Arc<CovalNode>>>,
    pub discovery: Mutex<Option<LanDiscovery>>,
    pub bluetooth: Mutex<Option<Arc<BluetoothManager>>>,
    pub bt_peers: Mutex<Vec<DiscoveredPeer>>,
    pub pending_peers: Mutex<HashMap<String, AuthenticatedPeer>>,
    pub vfs: Arc<SwitchableVfs>,
    pub mount: tokio::sync::Mutex<MountOrchestrator>,
    pub snapshot: Mutex<CovalStatusSnapshotDto>,
    pub data_dir: PathBuf,
    pub download_dir: PathBuf,
    pub last_clipboard_from_peer: Mutex<Option<String>>,
    pub preferred_ip: Mutex<Option<String>>,
}

impl CovalDesktopState {
    pub fn bootstrap() -> Result<Self, String> {
        let data_dir = dirs::data_local_dir()
            .unwrap_or_else(std::env::temp_dir)
            .join("coval");
        std::fs::create_dir_all(&data_dir).map_err(|e| e.to_string())?;
        let download_dir = dirs::download_dir()
            .unwrap_or_else(|| data_dir.join("downloads"))
            .join("Coval");
        std::fs::create_dir_all(&download_dir).map_err(|e| e.to_string())?;

        let identity = Arc::new(
            HybridIdentity::load_or_generate(data_dir.join("identity.json"))
                .map_err(|e| e.to_string())?,
        );
        let trust_store = Arc::new(RwLock::new(
            TrustedDeviceStore::load_or_create(data_dir.join("trust.json"))
                .map_err(|e| e.to_string())?,
        ));

        let vfs_root = data_dir.join("phone-vfs");
        let local_vfs = Arc::new(LocalRootVfs::new(&vfs_root).map_err(|e| e.to_string())?);
        seed_default_vfs_layout(&local_vfs);
        let rt_handle = tokio::runtime::Handle::try_current()
            .unwrap_or_else(|_| tauri::async_runtime::handle().inner().clone());
        let vfs = Arc::new(SwitchableVfs::new(local_vfs, rt_handle));
        let mount_orch = MountOrchestrator::new(vfs.clone() as Arc<dyn VfsBackend>);
        let initial_mount = mount_orch.status();
        let initial_cache_stats = vfs.cache_stats();

        let ifaces = local_interfaces();
        let selected_ip = ifaces.first().map(|i| i.ip.clone());
        let local_ips: Vec<String> = ifaces.iter().map(|i| i.ip.clone()).collect();
        let firewall_status = check_coval_firewall_rule();

        let manifest = CapabilityManifest::tier1_default("Windows PC", "Windows 11");
        let snapshot = CovalStatusSnapshotDto {
            runtime_mode: "tauri".into(),
            connected: false,
            transport_mode: "offline".into(),
            bluetooth_connected: false,
            local_ips,
            local_interfaces: ifaces,
            selected_ip: selected_ip.clone(),
            firewall_status,
            lan_listening_port: 47890,
            active_peer_name: None,
            pending_pairing: None,
            capabilities: manifest_to_dto(&manifest),
            peers: Vec::new(),
            trusted_devices: Vec::new(),
            share_hub: Vec::new(),
            clipboard: Vec::new(),
            clipboard_paused: false,
            notifications: Vec::new(),
            transfers: Vec::new(),
            sas_code_preview: "------".into(),
            vfs_mount: initial_mount,
            vfs_cache_stats: initial_cache_stats,
            screenshot_auto_sync: true,
            sms_messages: Vec::new(),
            contacts: Vec::new(),
            active_call: None,
        };

        Ok(Self {
            identity,
            trust_store,
            node: Mutex::new(None),
            discovery: Mutex::new(None),
            bluetooth: Mutex::new(None),
            bt_peers: Mutex::new(Vec::new()),
            pending_peers: Mutex::new(HashMap::new()),
            vfs,
            mount: tokio::sync::Mutex::new(mount_orch),
            snapshot: Mutex::new(snapshot),
            data_dir,
            download_dir,
            last_clipboard_from_peer: Mutex::new(None),
            preferred_ip: Mutex::new(selected_ip),
        })
    }
}

fn seed_default_vfs_layout(vfs: &LocalRootVfs) {
    let _ = vfs.create_dir("DCIM/Screenshots");
    let _ = vfs.create_dir("Documents");
    let _ = vfs.create_dir("Download");
    if vfs.stat("Documents/README-Coval.txt").is_err() {
        let _ = vfs.write_chunk(
            "Documents/README-Coval.txt",
            0,
            b"Coval Phase 2 VFS Sandbox\nSupports chunked read-ahead, TTL metadata cache, and conflict-safe writes.\n",
            true,
            None,
            ConflictPolicy::Overwrite,
        );
    }
}

fn vfs_entry_to_dto(e: VfsEntry) -> VfsEntryDto {
    VfsEntryDto {
        path: e.path,
        name: e.name,
        is_dir: e.is_dir,
        size_bytes: e.size_bytes,
        modified_at_ms: e.modified_at_ms,
        mime_type: e.mime_type,
        etag: e.etag,
    }
}

fn parse_conflict_policy(raw: &str) -> ConflictPolicy {
    match raw.trim().to_ascii_lowercase().as_str() {
        "fail" => ConflictPolicy::Fail,
        "overwrite" => ConflictPolicy::Overwrite,
        _ => ConflictPolicy::Rename,
    }
}

fn manifest_to_dto(m: &CapabilityManifest) -> CapabilityManifestDto {
    CapabilityManifestDto {
        tier: if m.tier == 2 {
            "TIER_2_PRIVILEGED_AGENT".into()
        } else {
            "TIER_1_UNPRIVILEGED".into()
        },
        vfs: m.vfs,
        share_hub: m.share_hub,
        clipboard_write: m.clipboard_write,
        clipboard_bg_read: m.clipboard_bg_read,
        notifications: m.notifications,
        screen_mode: match m.screen_mode {
            2 => "SCREEN_SHELL_VIRTUAL_DISPLAY",
            1 => "SCREEN_MEDIA_PROJECTION",
            _ => "SCREEN_NONE",
        }
        .into(),
        input_mode: match m.input_mode {
            2 => "INPUT_SHELL_INJECT",
            1 => "INPUT_A11Y_IME",
            _ => "INPUT_NONE",
        }
        .into(),
        webcam: m.webcam,
        sms_calls: m.sms_calls,
        widgets_mode: if m.widgets_mode == 1 {
            "WIDGETS_HOST_STREAMING"
        } else {
            "WIDGETS_BUILT_IN_CARDS"
        }
        .into(),
        tethering_mode: if m.tethering_mode == 1 {
            "TETHERING_SHELL_DIRECT"
        } else {
            "TETHERING_SETTINGS_SHORTCUT"
        }
        .into(),
        device_name: m.device_name.clone(),
        os_name: m.os_name.clone(),
    }
}

fn build_identity_dto(state: &Arc<CovalDesktopState>) -> Result<IdentityInfoDto, String> {
    let fp = state.identity.fingerprint();
    let mut ips: Vec<String> = local_ipv4_addresses()
        .into_iter()
        .map(|ip| ip.to_string())
        .collect();
    if let Ok(pref) = state.preferred_ip.lock() {
        if let Some(ref sel) = *pref {
            if ips.iter().any(|x| x == sel) {
                ips.retain(|x| x != sel);
                ips.insert(0, sel.clone());
            }
        }
    }
    if ips.is_empty() {
        ips.push("127.0.0.1".to_string());
    }
    let port = state
        .snapshot
        .lock()
        .map(|s| s.lan_listening_port)
        .unwrap_or(47890);
    let qr = QrPairingPayload::new_with_ips(fp, ips, port, "Windows Workstation")
        .to_uri()
        .map_err(|e| e.to_string())?;
    let qr_svg = qrcode::QrCode::new(qr.as_bytes())
        .map(|code| {
            code.render::<qrcode::render::svg::Color>()
                .min_dimensions(180, 180)
                .dark_color(qrcode::render::svg::Color("#0f172a"))
                .light_color(qrcode::render::svg::Color("#ffffff"))
                .build()
        })
        .unwrap_or_default();
    Ok(IdentityInfoDto {
        fingerprint_hex: fp.to_hex(),
        short_id: fp.short_id(),
        device_name: "Windows Workstation".into(),
        os_name: std::env::consts::OS.into(),
        pqc_suite: "X25519MLKEM768 + ML-DSA-65 / Ed25519".into(),
        qr_uri: qr,
        qr_svg,
    })
}

#[tauri::command]
pub fn get_identity(state: State<'_, Arc<CovalDesktopState>>) -> Result<IdentityInfoDto, String> {
    build_identity_dto(&state)
}

#[tauri::command]
pub fn set_preferred_ip(
    ip: String,
    state: State<'_, Arc<CovalDesktopState>>,
) -> Result<IdentityInfoDto, String> {
    if let Ok(mut pref) = state.preferred_ip.lock() {
        *pref = Some(ip.clone());
    }
    if let Ok(mut snap) = state.snapshot.lock() {
        snap.selected_ip = Some(ip);
    }
    build_identity_dto(&state)
}

#[tauri::command]
pub fn fix_firewall_rule(
    state: State<'_, Arc<CovalDesktopState>>,
) -> Result<CovalStatusSnapshotDto, String> {
    let port = state
        .snapshot
        .lock()
        .map(|s| s.lan_listening_port)
        .unwrap_or(47890);
    install_coval_firewall_rule(port)?;
    get_status_inner(&state)
}

#[tauri::command]
pub fn get_status(state: State<'_, Arc<CovalDesktopState>>) -> Result<CovalStatusSnapshotDto, String> {
    get_status_inner(&state)
}

pub fn get_status_inner(state: &Arc<CovalDesktopState>) -> Result<CovalStatusSnapshotDto, String> {
    let bt_connected = state
        .bluetooth
        .lock()
        .ok()
        .and_then(|g| g.as_ref().map(|b| b.is_connected()))
        .unwrap_or(false);
    let mut snap = state
        .snapshot
        .lock()
        .map_err(|_| "snapshot lock poisoned".to_string())?
        .clone();
    snap.trusted_devices = list_trusted_devices_inner(state)?;
    snap.peers = list_peers_inner(state);
    let ifaces = local_interfaces();
    snap.local_ips = ifaces.iter().map(|i| i.ip.clone()).collect();
    snap.local_interfaces = ifaces;
    snap.selected_ip = state.preferred_ip.lock().ok().and_then(|g| g.clone());
    snap.firewall_status = check_coval_firewall_rule();
    snap.bluetooth_connected = bt_connected;
    snap.transport_mode = if snap.connected {
        "quic".into()
    } else if bt_connected {
        "bluetooth".into()
    } else {
        "offline".into()
    };
    snap.vfs_cache_stats = state.vfs.cache_stats();
    Ok(snap)
}

#[tauri::command]
pub async fn start_lan_service(
    state: State<'_, Arc<CovalDesktopState>>,
) -> Result<CovalStatusSnapshotDto, String> {
    start_lan_service_inner(&state).await
}

pub async fn start_lan_service_inner(
    state: &Arc<CovalDesktopState>,
) -> Result<CovalStatusSnapshotDto, String> {
    if state.node.lock().map(|g| g.is_some()).unwrap_or(false) {
        return get_status_inner(state);
    }

    let cfg = CovalNodeConfig {
        bind_addr: "0.0.0.0:47890"
            .parse()
            .map_err(|e: std::net::AddrParseError| e.to_string())?,
        device_name: "Windows Workstation".into(),
        os_name: "Windows 11".into(),
        download_dir: state.download_dir.clone(),
        allow_pairing_tofu: true,
    };
    let node = match CovalNode::start(
        cfg.clone(),
        Arc::clone(&state.identity),
        Arc::clone(&state.trust_store),
    ) {
        Ok(n) => n,
        Err(_) => {
            let fallback_cfg = CovalNodeConfig {
                bind_addr: "0.0.0.0:0"
                    .parse()
                    .map_err(|e: std::net::AddrParseError| e.to_string())?,
                ..cfg
            };
            CovalNode::start(
                fallback_cfg,
                Arc::clone(&state.identity),
                Arc::clone(&state.trust_store),
            )
            .map_err(|e| e.to_string())?
        }
    };
    let port = node.local_addr().map_err(|e| e.to_string())?.port();

    let local_ips = local_ipv4_addresses();
    let short_fp: String = state.identity.fingerprint().to_hex().chars().take(16).collect();
    let mut disc = LanDiscovery::new().map_err(|e| e.to_string())?;
    if !local_ips.is_empty() {
        let instance_name = format!("coval-win-{}", state.identity.fingerprint().short_id());
        let _ = disc.advertise(AdvertiseConfig {
            instance_name: &instance_name,
            device_name: "Windows Workstation",
            os_name: "Windows 11",
            fingerprint_hex: &short_fp,
            tier: 1,
            port,
            local_ips: &local_ips,
        });
    }
    let _ = disc.start_browsing(short_fp.clone());

    // Start Bluetooth RFCOMM discovery + fallback channel
    let (bt_tx, mut bt_rx) = tokio::sync::mpsc::unbounded_channel::<BtIncomingEvent>();
    let bt_mgr = Arc::new(BluetoothManager::start(
        BtFrame::Beacon {
            device_name: "Windows Workstation".into(),
            os_name: "Windows 11".into(),
            fingerprint: state.identity.fingerprint().to_hex(),
            ips: local_ips.iter().map(|ip| ip.to_string()).collect(),
            quic_port: port,
        },
        bt_tx,
    ));

    *state.node.lock().map_err(|_| "node lock".to_string())? = Some(Arc::clone(&node));
    *state.discovery.lock().map_err(|_| "disc lock".to_string())? = Some(disc);
    *state.bluetooth.lock().map_err(|_| "bt lock".to_string())? = Some(bt_mgr);

    {
        let mut snap = state.snapshot.lock().map_err(|_| "snap lock".to_string())?;
        snap.lan_listening_port = port;
        snap.local_ips = local_ips.iter().map(|ip| ip.to_string()).collect();
    }

    // Spawn CovalEvent consumer
    let mut rx = node.subscribe();
    let state_ev = Arc::clone(state);
    let node_ev = Arc::clone(&node);
    tauri::async_runtime::spawn(async move {
        while let Ok(ev) = rx.recv().await {
            match ev {
                CovalEvent::PairingConfirmationRequired(peer) => {
                    let fp_hex = peer.fingerprint.to_hex();
                    if let Ok(mut pending) = state_ev.pending_peers.lock() {
                        pending.insert(fp_hex.clone(), peer.clone());
                    }
                    if let Ok(mut snap) = state_ev.snapshot.lock() {
                        snap.pending_pairing = Some(PendingPairingDto {
                            fingerprint: fp_hex,
                            device_name: peer.manifest.device_name,
                            os_name: peer.manifest.os_name,
                            sas_code: peer.sas_code.clone(),
                        });
                        snap.sas_code_preview = peer.sas_code;
                    }
                }
                CovalEvent::PeerConnected(peer) => {
                    if let Some(handle) = node_ev
                        .connected_peers()
                        .into_iter()
                        .find(|p| p.peer.fingerprint == peer.fingerprint)
                    {
                        state_ev.vfs.set_active_peer(Some(handle));
                    }
                    if let Ok(mut snap) = state_ev.snapshot.lock() {
                        snap.connected = true;
                        snap.active_peer_name = Some(peer.manifest.device_name.clone());
                        snap.sas_code_preview = peer.sas_code;
                        snap.capabilities = manifest_to_dto(&peer.manifest);
                    }
                }
                CovalEvent::PeerDisconnected(_) => {
                    state_ev.vfs.set_active_peer(None);
                    if let Ok(mut snap) = state_ev.snapshot.lock() {
                        snap.connected = false;
                        snap.active_peer_name = None;
                    }
                }
                CovalEvent::ClipboardReceived { sync, .. } => {
                    if let Ok(mut last) = state_ev.last_clipboard_from_peer.lock() {
                        *last = Some(sync.text.clone());
                    }
                    if let Ok(mut cb) = arboard::Clipboard::new() {
                        let _ = cb.set_text(sync.text.clone());
                    }
                    if let Ok(mut snap) = state_ev.snapshot.lock() {
                        let id = format!("clip-{}", snap.clipboard.len() + 1);
                        snap.clipboard.insert(
                            0,
                            ClipboardEntryDto {
                                id,
                                text: sync.text,
                                source: "Android".into(),
                                timestamp_label: "刚刚".into(),
                            },
                        );
                    }
                }
                CovalEvent::FileReceived { file, .. } => {
                    if let Ok(mut snap) = state_ev.snapshot.lock() {
                        let id = format!("tx-{}", snap.transfers.len() + 1);
                        snap.transfers.insert(
                            0,
                            TransferProgressDto {
                                id,
                                file_name: file.relative_path.to_string_lossy().into_owned(),
                                size_bytes: file.size_bytes,
                                progress_pct: 100,
                                sha256_short: "verified".into(),
                                status: "completed".into(),
                            },
                        );
                    }
                }
                _ => {}
            }
        }
    });

    // Spawn Bluetooth incoming event consumer
    let state_bt = Arc::clone(state);
    tauri::async_runtime::spawn(async move {
        while let Some(ev) = bt_rx.recv().await {
            match ev {
                BtIncomingEvent::PeerBeacon {
                    device_name,
                    os_name,
                    fingerprint,
                    ips,
                    quic_port,
                } => {
                    let addresses: Vec<IpAddr> =
                        ips.iter().filter_map(|s| s.parse::<IpAddr>().ok()).collect();
                    let peer = DiscoveredPeer {
                        instance_name: format!("bt-{fingerprint}"),
                        device_name,
                        os_name,
                        fingerprint,
                        tier: 1,
                        addresses,
                        port: quic_port,
                    };
                    let dial_addrs = peer.addresses.clone();
                    let dial_port = peer.port;
                    if let Ok(mut list) = state_bt.bt_peers.lock() {
                        list.retain(|p| p.fingerprint != peer.fingerprint);
                        list.push(peer);
                    }
                    // Bidirectional QUIC dial fallback: if Windows inbound UDP is blocked,
                    // proactively dial the peer's discovered LAN address.
                    if active_quic_peer(&state_bt).is_none() && dial_port > 0 {
                        if let Some(ip) = dial_addrs.into_iter().next() {
                            if let Ok(guard) = state_bt.node.lock() {
                                if let Some(ref node) = *guard {
                                    let node_c = Arc::clone(node);
                                    let addr = SocketAddr::new(ip, dial_port);
                                    tauri::async_runtime::spawn(async move {
                                        let _ = tokio::time::timeout(
                                            std::time::Duration::from_secs(4),
                                            node_c.connect_with_pin(addr, true, None),
                                        )
                                        .await;
                                    });
                                }
                            }
                        }
                    }
                }
                BtIncomingEvent::ClipboardReceived(text) => {
                    if let Ok(mut last) = state_bt.last_clipboard_from_peer.lock() {
                        *last = Some(text.clone());
                    }
                    if let Ok(mut cb) = arboard::Clipboard::new() {
                        let _ = cb.set_text(text.clone());
                    }
                    if let Ok(mut snap) = state_bt.snapshot.lock() {
                        let id = format!("clip-bt-{}", snap.clipboard.len() + 1);
                        snap.clipboard.insert(
                            0,
                            ClipboardEntryDto {
                                id,
                                text,
                                source: "Android (蓝牙)".into(),
                                timestamp_label: "刚刚".into(),
                            },
                        );
                    }
                }
            }
        }
    });

    // Spawn Windows system clipboard watcher
    let state_cb = Arc::clone(state);
    std::thread::Builder::new()
        .name("coval-win-clipboard".into())
        .spawn(move || {
            let mut last_seen = arboard::Clipboard::new()
                .ok()
                .and_then(|mut c| c.get_text().ok())
                .unwrap_or_default();
            loop {
                std::thread::sleep(std::time::Duration::from_millis(800));
                let paused = state_cb
                    .snapshot
                    .lock()
                    .map(|s| s.clipboard_paused)
                    .unwrap_or(false);
                if paused {
                    continue;
                }
                let Ok(mut cb) = arboard::Clipboard::new() else {
                    continue;
                };
                let Ok(current) = cb.get_text() else {
                    continue;
                };
                if current.is_empty() || current == last_seen {
                    continue;
                }
                last_seen = current.clone();
                let from_peer = state_cb
                    .last_clipboard_from_peer
                    .lock()
                    .ok()
                    .and_then(|mut g| {
                        if g.as_deref() == Some(current.as_str()) {
                            g.take();
                            Some(())
                        } else {
                            None
                        }
                    })
                    .is_some();
                if from_peer {
                    continue;
                }
                let _ = send_clipboard_text_inner(&state_cb, current);
            }
        })
        .ok();

    get_status_inner(state)
}

fn list_peers_inner(state: &CovalDesktopState) -> Vec<DiscoveredPeer> {
    let mut peers = state
        .discovery
        .lock()
        .ok()
        .and_then(|d| d.as_ref().map(|x| x.snapshot_peers()))
        .unwrap_or_default();
    if let Ok(bt) = state.bt_peers.lock() {
        for bp in bt.iter() {
            if !peers.iter().any(|p| p.fingerprint == bp.fingerprint) {
                peers.push(bp.clone());
            }
        }
    }
    peers
}

fn active_quic_peer(state: &CovalDesktopState) -> Option<PeerHandle> {
    state
        .node
        .lock()
        .ok()
        .and_then(|g| g.as_ref().and_then(|n| n.connected_peers().into_iter().next()))
}

fn send_clipboard_text_inner(state: &Arc<CovalDesktopState>, text: String) {
    if let Some(peer) = active_quic_peer(state) {
        let txt = text.clone();
        tauri::async_runtime::spawn(async move {
            let _ = peer.send_clipboard("win-cb", txt, "windows").await;
        });
    } else if let Ok(bt) = state.bluetooth.lock() {
        if let Some(ref mgr) = *bt {
            mgr.send_clipboard(&text);
        }
    }
    if let Ok(mut snap) = state.snapshot.lock() {
        let id = format!("clip-{}", snap.clipboard.len() + 1);
        snap.clipboard.insert(
            0,
            ClipboardEntryDto {
                id,
                text,
                source: "Windows".into(),
                timestamp_label: "刚刚".into(),
            },
        );
    }
}

#[tauri::command]
pub async fn connect_peer(
    state: State<'_, Arc<CovalDesktopState>>,
    host: String,
    port: u16,
    expected_fingerprint: Option<String>,
) -> Result<CovalStatusSnapshotDto, String> {
    let addr: SocketAddr = format!("{}:{}", host.trim(), port)
        .parse()
        .map_err(|e| format!("无效地址 {host}:{port}: {e}"))?;
    let expected_fp = match expected_fingerprint {
        Some(ref s) if !s.trim().is_empty() => {
            Some(DeviceFingerprint::from_hex(s).map_err(|e| e.to_string())?)
        }
        _ => None,
    };
    let node = state
        .node
        .lock()
        .map_err(|_| "node lock".to_string())?
        .clone()
        .ok_or("LAN 服务尚未启动")?;
    let handle = node
        .connect_with_pin(addr, true, expected_fp)
        .await
        .map_err(|e| e.to_string())?;
    state.vfs.set_active_peer(Some(handle));
    get_status_inner(&state)
}

#[tauri::command]
pub fn approve_pairing(
    state: State<'_, Arc<CovalDesktopState>>,
    fingerprint: String,
) -> Result<CovalStatusSnapshotDto, String> {
    let peer = state
        .pending_peers
        .lock()
        .map_err(|_| "pending lock".to_string())?
        .remove(&fingerprint)
        .ok_or("未找到待确认的配对请求")?;
    let node = state
        .node
        .lock()
        .map_err(|_| "node lock".to_string())?
        .clone()
        .ok_or("LAN 服务尚未启动")?;
    node.approve_peer(&peer).map_err(|e| e.to_string())?;
    if let Ok(mut snap) = state.snapshot.lock() {
        snap.pending_pairing = None;
    }
    get_status_inner(&state)
}

#[tauri::command]
pub fn reject_pairing(
    state: State<'_, Arc<CovalDesktopState>>,
    fingerprint: String,
) -> Result<CovalStatusSnapshotDto, String> {
    if let Ok(mut map) = state.pending_peers.lock() {
        map.remove(&fingerprint);
    }
    if let Ok(mut snap) = state.snapshot.lock() {
        snap.pending_pairing = None;
    }
    get_status_inner(&state)
}

#[tauri::command]
pub async fn pick_and_send_file(
    state: State<'_, Arc<CovalDesktopState>>,
) -> Result<CovalStatusSnapshotDto, String> {
    let Some(path) = rfd::FileDialog::new().pick_file() else {
        return get_status_inner(&state);
    };
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file.bin".into());
    let bytes = tokio::fs::read(&path).await.map_err(|e| e.to_string())?;
    let size_bytes = bytes.len() as u64;
    let peer = active_quic_peer(&state).ok_or("当前未连接手机，无法发送文件")?;
    let ack = peer
        .send_file_bytes("win-tx", &file_name, &bytes, false)
        .await
        .map_err(|e| e.to_string())?;
    {
        let mut snap = state.snapshot.lock().map_err(|_| "snap lock".to_string())?;
        let id = format!("tx-{}", snap.transfers.len() + 1);
        snap.transfers.insert(
            0,
            TransferProgressDto {
                id,
                file_name,
                size_bytes,
                progress_pct: 100,
                sha256_short: if ack.accepted { "verified" } else { "rejected" }.into(),
                status: if ack.accepted { "completed" } else { "failed" }.into(),
            },
        );
    }
    get_status_inner(&state)
}

fn list_trusted_devices_inner(state: &CovalDesktopState) -> Result<Vec<TrustedDeviceDto>, String> {
    let store = state
        .trust_store
        .read()
        .map_err(|_| "trust store lock poisoned".to_string())?;
    Ok(store
        .list_devices()
        .into_iter()
        .map(|d: TrustedDevice| TrustedDeviceDto {
            fingerprint: d.fingerprint,
            device_name: d.device_name,
            os_name: d.os_name,
            paired_at_ms: d.paired_at_ms,
        })
        .collect())
}

#[tauri::command]
pub fn list_peers(state: State<'_, Arc<CovalDesktopState>>) -> Vec<DiscoveredPeer> {
    list_peers_inner(&state)
}

#[tauri::command]
pub fn list_trusted_devices(
    state: State<'_, Arc<CovalDesktopState>>,
) -> Result<Vec<TrustedDeviceDto>, String> {
    list_trusted_devices_inner(&state)
}

#[tauri::command]
pub fn send_clipboard(
    state: State<'_, Arc<CovalDesktopState>>,
    text: String,
) -> Result<CovalStatusSnapshotDto, String> {
    send_clipboard_text_inner(&state, text);
    get_status_inner(&state)
}

#[tauri::command]
pub fn toggle_clipboard_paused(
    state: State<'_, Arc<CovalDesktopState>>,
) -> Result<CovalStatusSnapshotDto, String> {
    {
        let mut snap = state.snapshot.lock().map_err(|_| "snap lock".to_string())?;
        snap.clipboard_paused = !snap.clipboard_paused;
    }
    get_status(state)
}

#[tauri::command]
pub fn stage_share_hub_text(
    state: State<'_, Arc<CovalDesktopState>>,
    name: String,
    text: String,
) -> Result<CovalStatusSnapshotDto, String> {
    {
        let mut snap = state.snapshot.lock().map_err(|_| "snap lock".to_string())?;
        let size_bytes = text.len() as u64;
        let id = format!("hub-{}", snap.share_hub.len() + 1);
        snap.share_hub.insert(
            0,
            ShareHubItemDto {
                id,
                kind: "text".into(),
                name,
                mime_type: "text/plain".into(),
                size_bytes,
                preview: text,
                direction: "pc_to_phone".into(),
                created_at_label: "刚刚".into(),
            },
        );
    }
    get_status(state)
}

#[tauri::command]
pub fn send_file(
    state: State<'_, Arc<CovalDesktopState>>,
    file_name: String,
    size_bytes: u64,
) -> Result<CovalStatusSnapshotDto, String> {
    {
        let mut snap = state.snapshot.lock().map_err(|_| "snap lock".to_string())?;
        let id = format!("tx-{}", snap.transfers.len() + 1);
        snap.transfers.insert(
            0,
            TransferProgressDto {
                id,
                file_name,
                size_bytes,
                progress_pct: 100,
                sha256_short: "verified".into(),
                status: "completed".into(),
            },
        );
    }
    get_status(state)
}

#[tauri::command]
pub fn reply_notification(
    state: State<'_, Arc<CovalDesktopState>>,
    key: String,
    reply_text: String,
) -> Result<CovalStatusSnapshotDto, String> {
    {
        let mut snap = state.snapshot.lock().map_err(|_| "snap lock".to_string())?;
        for n in &mut snap.notifications {
            if n.key == key {
                n.replied_text = Some(reply_text.clone());
            }
        }
    }
    get_status(state)
}

#[tauri::command]
pub fn dismiss_notification(
    state: State<'_, Arc<CovalDesktopState>>,
    key: String,
) -> Result<CovalStatusSnapshotDto, String> {
    {
        let mut snap = state.snapshot.lock().map_err(|_| "snap lock".to_string())?;
        snap.notifications.retain(|n| n.key != key);
    }
    get_status(state)
}

#[tauri::command]
pub fn revoke_device(
    state: State<'_, Arc<CovalDesktopState>>,
    fingerprint: String,
) -> Result<CovalStatusSnapshotDto, String> {
    state
        .trust_store
        .write()
        .map_err(|_| "trust write lock".to_string())?
        .revoke_device(&fingerprint)
        .map_err(|e| e.to_string())?;
    get_status(state)
}

#[tauri::command]
pub fn simulate_tier_toggle(
    state: State<'_, Arc<CovalDesktopState>>,
    target_tier: String,
) -> Result<CovalStatusSnapshotDto, String> {
    {
        let mut snap = state.snapshot.lock().map_err(|_| "snap lock".to_string())?;
        let manifest = if target_tier == "TIER_2_PRIVILEGED_AGENT" {
            CapabilityManifest::tier2_enhanced("Android Device", "Android 15")
        } else {
            CapabilityManifest::tier1_default("Android Device", "Android 15")
        };
        snap.capabilities = manifest_to_dto(&manifest);
    }
    get_status(state)
}

#[tauri::command]
pub fn vfs_list_dir(
    state: State<'_, Arc<CovalDesktopState>>,
    path: String,
) -> Result<Vec<VfsEntryDto>, String> {
    let entries = state.vfs.list_dir(&path).map_err(|e| e.to_string())?;
    Ok(entries.into_iter().map(vfs_entry_to_dto).collect())
}

#[tauri::command]
pub fn vfs_create_dir(
    state: State<'_, Arc<CovalDesktopState>>,
    path: String,
) -> Result<VfsEntryDto, String> {
    let entry = state.vfs.create_dir(&path).map_err(|e| e.to_string())?;
    Ok(vfs_entry_to_dto(entry))
}

#[tauri::command]
pub fn vfs_read_text(
    state: State<'_, Arc<CovalDesktopState>>,
    path: String,
) -> Result<VfsReadTextResultDto, String> {
    let entry = state.vfs.stat(&path).map_err(|e| e.to_string())?;
    let bytes = state.vfs.read_all(&path).map_err(|e| e.to_string())?;
    let content = String::from_utf8_lossy(&bytes).into_owned();
    Ok(VfsReadTextResultDto {
        path: entry.path,
        content,
        size_bytes: entry.size_bytes,
        etag: entry.etag,
        cache_stats: state.vfs.cache_stats(),
    })
}

#[tauri::command]
pub fn vfs_write_text(
    state: State<'_, Arc<CovalDesktopState>>,
    path: String,
    content: String,
    expected_etag: Option<String>,
    conflict_policy: String,
) -> Result<VfsWriteResultDto, String> {
    let policy = parse_conflict_policy(&conflict_policy);
    let (entry, resolved_path) = state
        .vfs
        .write_chunk(
            &path,
            0,
            content.as_bytes(),
            true,
            expected_etag.as_deref(),
            policy,
        )
        .map_err(|e| e.to_string())?;
    let norm_requested = coval_vfs::normalize_vfs_path(&path).unwrap_or_default();
    let conflict_renamed = resolved_path != norm_requested;
    Ok(VfsWriteResultDto {
        entry: vfs_entry_to_dto(entry),
        resolved_path,
        conflict_renamed,
        cache_stats: state.vfs.cache_stats(),
    })
}

#[tauri::command]
pub fn vfs_delete(
    state: State<'_, Arc<CovalDesktopState>>,
    path: String,
) -> Result<(), String> {
    state.vfs.delete(&path, true).map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn vfs_toggle_mount(
    state: State<'_, Arc<CovalDesktopState>>,
    prefer_winfsp: bool,
) -> Result<CovalStatusSnapshotDto, String> {
    let next_status = {
        let mut orch = state.mount.lock().await;
        if orch.status().active {
            #[cfg(windows)]
            let _ = std::process::Command::new("net")
                .args(["use", "P:", "/delete", "/y"])
                .output();
            orch.unmount()
        } else {
            let st = orch
                .mount_auto(prefer_winfsp)
                .await
                .map_err(|e| e.to_string())?;
            #[cfg(windows)]
            if let Some(ref url) = st.webdav_url {
                let _ = std::process::Command::new("net")
                    .args(["use", "P:", url])
                    .output();
            }
            st
        }
    };
    {
        let mut snap = state.snapshot.lock().map_err(|_| "snap lock".to_string())?;
        snap.vfs_mount = next_status;
    }
    get_status(state)
}

#[tauri::command]
pub fn toggle_screenshot_auto_sync(
    state: State<'_, Arc<CovalDesktopState>>,
) -> Result<CovalStatusSnapshotDto, String> {
    {
        let mut snap = state.snapshot.lock().map_err(|_| "snap lock".to_string())?;
        snap.screenshot_auto_sync = !snap.screenshot_auto_sync;
    }
    get_status(state)
}

#[tauri::command]
pub fn send_sms(
    state: State<'_, Arc<CovalDesktopState>>,
    address: String,
    body: String,
) -> Result<CovalStatusSnapshotDto, String> {
    let trimmed_addr = address.trim().to_string();
    let trimmed_body = body.trim().to_string();
    if trimmed_addr.is_empty() || trimmed_body.is_empty() {
        return Err("address and body must not be empty".into());
    }
    {
        let mut snap = state.snapshot.lock().map_err(|_| "snap lock".to_string())?;
        let contact_name = snap
            .contacts
            .iter()
            .find(|c| c.phone_numbers.iter().any(|p| p == &trimmed_addr))
            .map(|c| c.display_name.clone())
            .unwrap_or_else(|| trimmed_addr.clone());
        let id = format!("sms-{}", snap.sms_messages.len() + 1);
        snap.sms_messages.insert(
            0,
            SmsMessageDto {
                id,
                address: trimmed_addr,
                contact_name,
                body: trimmed_body,
                timestamp_label: "刚刚".into(),
                incoming: false,
                otp_code: None,
            },
        );
    }
    get_status(state)
}

#[tauri::command]
pub fn copy_otp_code(
    state: State<'_, Arc<CovalDesktopState>>,
    code: String,
) -> Result<CovalStatusSnapshotDto, String> {
    {
        let mut snap = state.snapshot.lock().map_err(|_| "snap lock".to_string())?;
        let id = format!("clip-otp-{}", snap.clipboard.len() + 1);
        snap.clipboard.insert(
            0,
            ClipboardEntryDto {
                id,
                text: code,
                source: "验证码一键提取".into(),
                timestamp_label: "刚刚".into(),
            },
        );
    }
    get_status(state)
}

#[tauri::command]
pub fn dismiss_call_alert(
    state: State<'_, Arc<CovalDesktopState>>,
    call_id: String,
) -> Result<CovalStatusSnapshotDto, String> {
    {
        let mut snap = state.snapshot.lock().map_err(|_| "snap lock".to_string())?;
        if snap
            .active_call
            .as_ref()
            .is_some_and(|c| c.call_id == call_id)
        {
            snap.active_call = None;
        }
    }
    get_status(state)
}

#[tauri::command]
pub fn simulate_incoming_call(
    state: State<'_, Arc<CovalDesktopState>>,
    contact_name: String,
    phone_number: String,
) -> Result<CovalStatusSnapshotDto, String> {
    {
        let mut snap = state.snapshot.lock().map_err(|_| "snap lock".to_string())?;
        let call_id = format!("call-{}", snap.sms_messages.len() + 100);
        snap.active_call = Some(CallAlertDto {
            call_id,
            phone_number,
            contact_name,
            state: "ringing".into(),
            timestamp_label: "响铃中".into(),
        });
    }
    get_status(state)
}
