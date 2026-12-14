use coval_crypto::{HybridIdentity, QrPairingPayload, TrustedDevice, TrustedDeviceStore};
use coval_proto::{CapabilityManifest, VfsEntry};
use coval_transport::{CovalNode, CovalNodeConfig, DiscoveredPeer, LanDiscovery};
use coval_vfs::{CacheStats, ConflictPolicy, LocalRootVfs, MountOrchestrator, MountStatus};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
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
pub struct CovalStatusSnapshotDto {
    pub runtime_mode: String,
    pub connected: bool,
    pub lan_listening_port: u16,
    pub active_peer_name: Option<String>,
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
    pub vfs: Arc<LocalRootVfs>,
    pub mount: tokio::sync::Mutex<MountOrchestrator>,
    pub snapshot: Mutex<CovalStatusSnapshotDto>,
    pub data_dir: PathBuf,
}

impl CovalDesktopState {
    pub fn bootstrap() -> Result<Self, String> {
        let data_dir = std::env::temp_dir().join("coval-desktop");
        std::fs::create_dir_all(&data_dir).map_err(|e| e.to_string())?;
        let identity = Arc::new(HybridIdentity::generate().map_err(|e| e.to_string())?);
        let trust_store = Arc::new(RwLock::new(
            TrustedDeviceStore::load_or_create(data_dir.join("trust.json"))
                .map_err(|e| e.to_string())?,
        ));

        let vfs_root = data_dir.join("phone-vfs");
        let vfs = Arc::new(LocalRootVfs::new(&vfs_root).map_err(|e| e.to_string())?);
        seed_default_vfs_layout(&vfs);
        let mount_orch = MountOrchestrator::new(Arc::clone(&vfs));
        let initial_mount = mount_orch.status();
        let initial_cache_stats = vfs.cache_stats();

        let manifest = CapabilityManifest::tier1_default("Windows PC", "Windows 11");
        let snapshot = CovalStatusSnapshotDto {
            runtime_mode: "tauri".into(),
            connected: false,
            lan_listening_port: 47890,
            active_peer_name: None,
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
            vfs,
            mount: tokio::sync::Mutex::new(mount_orch),
            snapshot: Mutex::new(snapshot),
            data_dir,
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

#[tauri::command]
pub fn get_identity(state: State<'_, Arc<CovalDesktopState>>) -> Result<IdentityInfoDto, String> {
    let fp = state.identity.fingerprint();
    let qr = QrPairingPayload::new(fp, "0.0.0.0", 47890, "Windows Workstation")
        .to_uri()
        .map_err(|e| e.to_string())?;
    Ok(IdentityInfoDto {
        fingerprint_hex: fp.to_hex(),
        short_id: fp.short_id(),
        device_name: "Windows Workstation".into(),
        os_name: std::env::consts::OS.into(),
        pqc_suite: "X25519MLKEM768 + ML-DSA-65 / Ed25519".into(),
        qr_uri: qr,
    })
}

#[tauri::command]
pub fn get_status(state: State<'_, Arc<CovalDesktopState>>) -> Result<CovalStatusSnapshotDto, String> {
    let mut snap = state
        .snapshot
        .lock()
        .map_err(|_| "snapshot lock poisoned".to_string())?
        .clone();
    snap.trusted_devices = list_trusted_devices_inner(&state)?;
    snap.peers = list_peers_inner(&state);
    snap.vfs_cache_stats = state.vfs.cache_stats();
    Ok(snap)
}

#[tauri::command]
pub async fn start_lan_service(
    state: State<'_, Arc<CovalDesktopState>>,
) -> Result<CovalStatusSnapshotDto, String> {
    let bind_addr: SocketAddr =
        "0.0.0.0:0".parse().map_err(|e: std::net::AddrParseError| e.to_string())?;
    let node = CovalNode::start(
        CovalNodeConfig {
            bind_addr,
            device_name: "Windows Workstation".into(),
            os_name: "Windows 11".into(),
            download_dir: state.data_dir.join("downloads"),
            allow_pairing_tofu: true,
        },
        Arc::clone(&state.identity),
        Arc::clone(&state.trust_store),
    )
    .map_err(|e| e.to_string())?;
    let port = node.local_addr().map_err(|e| e.to_string())?.port();

    let disc = LanDiscovery::new().map_err(|e| e.to_string())?;
    let short_fp = state.identity.fingerprint().to_hex();
    let _ = disc.start_browsing(short_fp.chars().take(16).collect());

    *state.node.lock().map_err(|_| "node lock".to_string())? = Some(node);
    *state.discovery.lock().map_err(|_| "disc lock".to_string())? = Some(disc);

    {
        let mut snap = state.snapshot.lock().map_err(|_| "snap lock".to_string())?;
        snap.lan_listening_port = port;
    }
    get_status(state)
}

fn list_peers_inner(state: &CovalDesktopState) -> Vec<DiscoveredPeer> {
    state
        .discovery
        .lock()
        .ok()
        .and_then(|d| d.as_ref().map(|x| x.snapshot_peers()))
        .unwrap_or_default()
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
    {
        let mut snap = state.snapshot.lock().map_err(|_| "snap lock".to_string())?;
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
    get_status(state)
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
            orch.unmount()
        } else {
            orch.mount_auto(prefer_winfsp)
                .await
                .map_err(|e| e.to_string())?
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
