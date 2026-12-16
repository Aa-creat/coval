use coval_crypto::{DeviceFingerprint, HybridIdentity, QrPairingPayload, TrustedDeviceStore};
use coval_transport::{AuthenticatedPeer, CovalEvent, CovalNode, CovalNodeConfig, PeerHandle};
use coval_vfs::LocalRootVfs;
use jni::objects::{JClass, JString};
use jni::sys::{jboolean, jint, jstring, JNI_FALSE, JNI_TRUE};
use jni::JNIEnv;
use serde::Serialize;
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use tokio::runtime::Runtime;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct StartNodeResult {
    ok: bool,
    port: u16,
    fingerprint_hex: String,
    short_id: String,
    qr_uri: String,
    error: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ConnectResult {
    ok: bool,
    fingerprint: Option<String>,
    device_name: Option<String>,
    os_name: Option<String>,
    sas_code: Option<String>,
    requires_confirmation: bool,
    error: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct NativeEventDto {
    kind: String,
    fingerprint: Option<String>,
    device_name: Option<String>,
    os_name: Option<String>,
    sas_code: Option<String>,
    text: Option<String>,
    file_name: Option<String>,
    file_path: Option<String>,
    size_bytes: Option<u64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TrustedDeviceDto {
    fingerprint: String,
    device_name: String,
    os_name: String,
    paired_at_ms: i64,
}

struct AndroidRuntime {
    rt: Runtime,
    node: Arc<CovalNode>,
    trust_store: Arc<RwLock<TrustedDeviceStore>>,
    pending_peers: Arc<Mutex<HashMap<String, AuthenticatedPeer>>>,
    events: Arc<Mutex<VecDeque<NativeEventDto>>>,
}

static RUNTIME: OnceLock<Mutex<Option<AndroidRuntime>>> = OnceLock::new();

fn runtime_cell() -> &'static Mutex<Option<AndroidRuntime>> {
    RUNTIME.get_or_init(|| Mutex::new(None))
}

fn get_str(env: &mut JNIEnv, s: &JString) -> String {
    env.get_string(s)
        .map(|js| js.to_string_lossy().into_owned())
        .unwrap_or_default()
}

fn new_jstring(env: &mut JNIEnv, s: &str) -> jstring {
    env.new_string(s)
        .map(|js| js.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

fn active_peer(node: &CovalNode) -> Option<PeerHandle> {
    node.connected_peers().into_iter().next()
}

fn clone_node_and_handle() -> Result<(Arc<CovalNode>, tokio::runtime::Handle), String> {
    let guard = runtime_cell()
        .lock()
        .map_err(|_| "runtime lock poisoned".to_string())?;
    let rt_ref = guard.as_ref().ok_or("native node not started")?;
    Ok((Arc::clone(&rt_ref.node), rt_ref.rt.handle().clone()))
}

fn connect_result_err(e: String) -> ConnectResult {
    ConnectResult {
        ok: false,
        fingerprint: None,
        device_name: None,
        os_name: None,
        sas_code: None,
        requires_confirmation: false,
        error: Some(e),
    }
}

#[no_mangle]
pub extern "system" fn Java_dev_coval_app_nativecore_CovalNative_nativeStartNode(
    mut env: JNIEnv,
    _class: JClass,
    data_dir: JString,
    download_dir: JString,
    vfs_root: JString,
    device_name: JString,
    os_name: JString,
) -> jstring {
    let data_dir_str = get_str(&mut env, &data_dir);
    let download_dir_str = get_str(&mut env, &download_dir);
    let vfs_root_str = get_str(&mut env, &vfs_root);
    let dev_name = get_str(&mut env, &device_name);
    let os = get_str(&mut env, &os_name);

    let res = (|| -> Result<StartNodeResult, String> {
        let mut guard = runtime_cell()
            .lock()
            .map_err(|_| "runtime lock poisoned".to_string())?;
        if let Some(existing) = guard.take() {
            existing.rt.shutdown_background();
        }

        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("tokio init failed: {e}"))?;

        let data_path = PathBuf::from(&data_dir_str);
        std::fs::create_dir_all(&data_path).map_err(|e| e.to_string())?;
        let dl_path = PathBuf::from(&download_dir_str);
        std::fs::create_dir_all(&dl_path).map_err(|e| e.to_string())?;
        let vfs_path = PathBuf::from(&vfs_root_str);
        let vfs = Arc::new(LocalRootVfs::new(&vfs_path).map_err(|e| e.to_string())?);

        let identity = Arc::new(
            HybridIdentity::load_or_generate(data_path.join("identity.json"))
                .map_err(|e| e.to_string())?,
        );
        let trust_store = Arc::new(RwLock::new(
            TrustedDeviceStore::load_or_create(data_path.join("trust.json"))
                .map_err(|e| e.to_string())?,
        ));

        let bind_addr: SocketAddr = "0.0.0.0:47890".parse().unwrap();
        let cfg = CovalNodeConfig {
            bind_addr,
            device_name: dev_name.clone(),
            os_name: os,
            download_dir: dl_path,
            allow_pairing_tofu: true,
        };

        let node = rt
            .block_on(async {
                match CovalNode::start(cfg.clone(), Arc::clone(&identity), Arc::clone(&trust_store)) {
                    Ok(n) => Ok(n),
                    Err(_) => {
                        let fallback_cfg = CovalNodeConfig {
                            bind_addr: "0.0.0.0:0".parse().unwrap(),
                            ..cfg
                        };
                        CovalNode::start(fallback_cfg, Arc::clone(&identity), Arc::clone(&trust_store))
                    }
                }
            })
            .map_err(|e| e.to_string())?;

        let port = node.local_addr().map_err(|e| e.to_string())?.port();
        let fp = identity.fingerprint();
        let qr_uri = QrPairingPayload::new(fp, "0.0.0.0", port, &dev_name)
            .to_uri()
            .map_err(|e| e.to_string())?;

        let events = Arc::new(Mutex::new(VecDeque::new()));
        let pending_peers = Arc::new(Mutex::new(HashMap::new()));

        let mut rx = node.subscribe();
        let node_ev = Arc::clone(&node);
        let events_ev = Arc::clone(&events);
        let pending_ev = Arc::clone(&pending_peers);
        let vfs_ev = Arc::clone(&vfs);

        rt.spawn(async move {
            while let Ok(ev) = rx.recv().await {
                match ev {
                    CovalEvent::PairingConfirmationRequired(peer) => {
                        let fp_hex = peer.fingerprint.to_hex();
                        if let Ok(mut map) = pending_ev.lock() {
                            map.insert(fp_hex.clone(), peer.clone());
                        }
                        if let Ok(mut q) = events_ev.lock() {
                            q.push_back(NativeEventDto {
                                kind: "pairing_required".into(),
                                fingerprint: Some(fp_hex),
                                device_name: Some(peer.manifest.device_name),
                                os_name: Some(peer.manifest.os_name),
                                sas_code: Some(peer.sas_code),
                                text: None,
                                file_name: None,
                                file_path: None,
                                size_bytes: None,
                            });
                        }
                    }
                    CovalEvent::PeerConnected(peer) => {
                        if let Ok(mut q) = events_ev.lock() {
                            q.push_back(NativeEventDto {
                                kind: "peer_connected".into(),
                                fingerprint: Some(peer.fingerprint.to_hex()),
                                device_name: Some(peer.manifest.device_name),
                                os_name: Some(peer.manifest.os_name),
                                sas_code: Some(peer.sas_code),
                                text: None,
                                file_name: None,
                                file_path: None,
                                size_bytes: None,
                            });
                        }
                    }
                    CovalEvent::PeerDisconnected(fp) => {
                        if let Ok(mut q) = events_ev.lock() {
                            q.push_back(NativeEventDto {
                                kind: "peer_disconnected".into(),
                                fingerprint: Some(fp.to_hex()),
                                device_name: None,
                                os_name: None,
                                sas_code: None,
                                text: None,
                                file_name: None,
                                file_path: None,
                                size_bytes: None,
                            });
                        }
                    }
                    CovalEvent::ClipboardReceived { from, sync } => {
                        if let Ok(mut q) = events_ev.lock() {
                            q.push_back(NativeEventDto {
                                kind: "clipboard_received".into(),
                                fingerprint: Some(from.to_hex()),
                                device_name: None,
                                os_name: None,
                                sas_code: None,
                                text: Some(sync.text),
                                file_name: None,
                                file_path: None,
                                size_bytes: None,
                            });
                        }
                    }
                    CovalEvent::FileReceived { from, file } => {
                        if let Ok(mut q) = events_ev.lock() {
                            q.push_back(NativeEventDto {
                                kind: "file_received".into(),
                                fingerprint: Some(from.to_hex()),
                                device_name: None,
                                os_name: None,
                                sas_code: None,
                                text: None,
                                file_name: Some(file.relative_path.to_string_lossy().into_owned()),
                                file_path: Some(file.saved_path.to_string_lossy().into_owned()),
                                size_bytes: Some(file.size_bytes),
                            });
                        }
                    }
                    CovalEvent::VfsRequestReceived { from, request } => {
                        let resp = vfs_ev.handle_rpc(request);
                        if let Some(peer) = node_ev
                            .connected_peers()
                            .into_iter()
                            .find(|p| p.peer.fingerprint == from)
                        {
                            let _ = peer.send_vfs_response(resp).await;
                        }
                    }
                    _ => {}
                }
            }
        });

        *guard = Some(AndroidRuntime {
            rt,
            node,
            trust_store,
            pending_peers,
            events,
        });

        Ok(StartNodeResult {
            ok: true,
            port,
            fingerprint_hex: fp.to_hex(),
            short_id: fp.short_id(),
            qr_uri,
            error: None,
        })
    })();

    let out = match res {
        Ok(v) => v,
        Err(e) => StartNodeResult {
            ok: false,
            port: 0,
            fingerprint_hex: String::new(),
            short_id: String::new(),
            qr_uri: String::new(),
            error: Some(e),
        },
    };
    let json = serde_json::to_string(&out).unwrap_or_else(|_| r#"{"ok":false}"#.into());
    new_jstring(&mut env, &json)
}

#[no_mangle]
pub extern "system" fn Java_dev_coval_app_nativecore_CovalNative_nativeStopNode(
    _env: JNIEnv,
    _class: JClass,
) {
    if let Ok(mut guard) = runtime_cell().lock() {
        if let Some(rt) = guard.take() {
            rt.rt.shutdown_background();
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_dev_coval_app_nativecore_CovalNative_nativeConnectPeer(
    mut env: JNIEnv,
    _class: JClass,
    host: JString,
    port: jint,
    expected_fp_hex: JString,
) -> jstring {
    let host_str = get_str(&mut env, &host);
    let fp_str = get_str(&mut env, &expected_fp_hex);

    let res = (|| -> Result<ConnectResult, String> {
        let addr: SocketAddr = format!("{}:{}", host_str.trim(), port)
            .parse()
            .map_err(|e| format!("invalid address: {e}"))?;
        let expected_fp = if fp_str.trim().is_empty() {
            None
        } else {
            Some(DeviceFingerprint::from_hex(&fp_str).map_err(|e| e.to_string())?)
        };

        let (node, rt_handle) = clone_node_and_handle()?;
        let handle = rt_handle
            .block_on(async move {
                tokio::time::timeout(
                    std::time::Duration::from_secs(4),
                    node.connect_with_pin(addr, true, expected_fp),
                )
                .await
                .map_err(|_| format!("connection to {addr} timed out"))?
                .map_err(|e| e.to_string())
            })?;

        Ok(ConnectResult {
            ok: true,
            fingerprint: Some(handle.peer.fingerprint.to_hex()),
            device_name: Some(handle.peer.manifest.device_name),
            os_name: Some(handle.peer.manifest.os_name),
            sas_code: Some(handle.peer.sas_code),
            requires_confirmation: !handle.peer.already_trusted,
            error: None,
        })
    })();

    let out = match res {
        Ok(v) => v,
        Err(connect_err) => connect_result_err(connect_err),
    };
    let json = serde_json::to_string(&out).unwrap_or_else(|_| r#"{"ok":false}"#.into());
    new_jstring(&mut env, &json)
}

#[no_mangle]
pub extern "system" fn Java_dev_coval_app_nativecore_CovalNative_nativeConnectAny(
    mut env: JNIEnv,
    _class: JClass,
    hosts_json: JString,
    port: jint,
    expected_fp_hex: JString,
) -> jstring {
    let hosts_raw = get_str(&mut env, &hosts_json);
    let fp_str = get_str(&mut env, &expected_fp_hex);

    let res = (|| -> Result<ConnectResult, String> {
        let hosts: Vec<String> = serde_json::from_str(&hosts_raw)
            .map_err(|e| format!("invalid hosts_json: {e}"))?;
        let addrs: Vec<SocketAddr> = hosts
            .into_iter()
            .filter_map(|h| format!("{}:{}", h.trim(), port).parse::<SocketAddr>().ok())
            .collect();
        if addrs.is_empty() {
            return Err("no valid candidate IP addresses".into());
        }
        let expected_fp = if fp_str.trim().is_empty() {
            None
        } else {
            Some(DeviceFingerprint::from_hex(&fp_str).map_err(|e| e.to_string())?)
        };

        let (node, rt_handle) = clone_node_and_handle()?;
        let handle = rt_handle.block_on(async move {
            let mut set = tokio::task::JoinSet::new();
            for (idx, addr) in addrs.into_iter().enumerate() {
                let node_c = Arc::clone(&node);
                set.spawn(async move {
                    if idx > 0 {
                        tokio::time::sleep(std::time::Duration::from_millis((idx as u64) * 50)).await;
                    }
                    tokio::time::timeout(
                        std::time::Duration::from_secs(4),
                        node_c.connect_with_pin(addr, true, expected_fp),
                    )
                    .await
                    .map_err(|_| format!("{addr} timed out"))?
                    .map_err(|e| format!("{addr}: {e}"))
                });
            }
            let mut errors = Vec::new();
            while let Some(joined) = set.join_next().await {
                match joined {
                    Ok(Ok(peer_handle)) => {
                        set.abort_all();
                        return Ok(peer_handle);
                    }
                    Ok(Err(err)) => errors.push(err),
                    Err(join_err) => errors.push(join_err.to_string()),
                }
            }
            Err(if errors.is_empty() {
                "all connection attempts failed".into()
            } else {
                errors.join("; ")
            })
        })?;

        Ok(ConnectResult {
            ok: true,
            fingerprint: Some(handle.peer.fingerprint.to_hex()),
            device_name: Some(handle.peer.manifest.device_name),
            os_name: Some(handle.peer.manifest.os_name),
            sas_code: Some(handle.peer.sas_code),
            requires_confirmation: !handle.peer.already_trusted,
            error: None,
        })
    })();

    let out = match res {
        Ok(v) => v,
        Err(e) => connect_result_err(e),
    };
    let json = serde_json::to_string(&out).unwrap_or_else(|_| r#"{"ok":false}"#.into());
    new_jstring(&mut env, &json)
}

#[no_mangle]
pub extern "system" fn Java_dev_coval_app_nativecore_CovalNative_nativeApprovePairing(
    mut env: JNIEnv,
    _class: JClass,
    fingerprint_hex: JString,
) -> jboolean {
    let fp_str = get_str(&mut env, &fingerprint_hex);
    let ok = (|| -> Result<(), String> {
        let guard = runtime_cell().lock().map_err(|_| "lock".to_string())?;
        let rt_ref = guard.as_ref().ok_or("not started")?;
        let peer = rt_ref
            .pending_peers
            .lock()
            .map_err(|_| "pending lock".to_string())?
            .remove(&fp_str)
            .ok_or("no pending peer")?;
        rt_ref.node.approve_peer(&peer).map_err(|e| e.to_string())
    })()
    .is_ok();
    if ok { JNI_TRUE } else { JNI_FALSE }
}

#[no_mangle]
pub extern "system" fn Java_dev_coval_app_nativecore_CovalNative_nativeRejectPairing(
    mut env: JNIEnv,
    _class: JClass,
    fingerprint_hex: JString,
) {
    let fp_str = get_str(&mut env, &fingerprint_hex);
    if let Ok(guard) = runtime_cell().lock() {
        if let Some(rt_ref) = guard.as_ref() {
            if let Ok(mut map) = rt_ref.pending_peers.lock() {
                map.remove(&fp_str);
            }
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_dev_coval_app_nativecore_CovalNative_nativeSendClipboard(
    mut env: JNIEnv,
    _class: JClass,
    text: JString,
) -> jboolean {
    let text_str = get_str(&mut env, &text);
    let ok = (|| -> Result<(), String> {
        let (node, rt_handle) = clone_node_and_handle()?;
        let peer = active_peer(&node).ok_or("no connected peer")?;
        rt_handle
            .block_on(peer.send_clipboard("android-cb", text_str, "android"))
            .map(|_| ())
            .map_err(|e| e.to_string())
    })()
    .is_ok();
    if ok { JNI_TRUE } else { JNI_FALSE }
}

#[no_mangle]
pub extern "system" fn Java_dev_coval_app_nativecore_CovalNative_nativeSendFile(
    mut env: JNIEnv,
    _class: JClass,
    file_path: JString,
    file_name: JString,
) -> jboolean {
    let path_str = get_str(&mut env, &file_path);
    let name_str = get_str(&mut env, &file_name);
    let ok = (|| -> Result<(), String> {
        let bytes = std::fs::read(&path_str).map_err(|e| e.to_string())?;
        let (node, rt_handle) = clone_node_and_handle()?;
        let peer = active_peer(&node).ok_or("no connected peer")?;
        rt_handle
            .block_on(peer.send_file_bytes("android-tx", &name_str, &bytes, false))
            .map(|_| ())
            .map_err(|e| e.to_string())
    })()
    .is_ok();
    if ok { JNI_TRUE } else { JNI_FALSE }
}

#[no_mangle]
pub extern "system" fn Java_dev_coval_app_nativecore_CovalNative_nativePollEvents(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    let mut drained = Vec::new();
    if let Ok(guard) = runtime_cell().lock() {
        if let Some(rt_ref) = guard.as_ref() {
            if let Ok(mut q) = rt_ref.events.lock() {
                while let Some(ev) = q.pop_front() {
                    drained.push(ev);
                }
            }
        }
    }
    let json = serde_json::to_string(&drained).unwrap_or_else(|_| "[]".into());
    new_jstring(&mut env, &json)
}

#[no_mangle]
pub extern "system" fn Java_dev_coval_app_nativecore_CovalNative_nativeListTrustedDevices(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    let list: Vec<TrustedDeviceDto> = runtime_cell()
        .lock()
        .ok()
        .and_then(|g| {
            g.as_ref().and_then(|rt_ref| {
                rt_ref.trust_store.read().ok().map(|s| {
                    s.list_devices()
                        .into_iter()
                        .map(|d| TrustedDeviceDto {
                            fingerprint: d.fingerprint,
                            device_name: d.device_name,
                            os_name: d.os_name,
                            paired_at_ms: d.paired_at_ms,
                        })
                        .collect()
                })
            })
        })
        .unwrap_or_default();
    let json = serde_json::to_string(&list).unwrap_or_else(|_| "[]".into());
    new_jstring(&mut env, &json)
}

#[no_mangle]
pub extern "system" fn Java_dev_coval_app_nativecore_CovalNative_nativeRevokeDevice(
    mut env: JNIEnv,
    _class: JClass,
    fingerprint_hex: JString,
) -> jboolean {
    let fp_str = get_str(&mut env, &fingerprint_hex);
    let ok = runtime_cell()
        .lock()
        .ok()
        .and_then(|g| {
            g.as_ref().and_then(|rt_ref| {
                rt_ref
                    .trust_store
                    .write()
                    .ok()
                    .and_then(|mut s| s.revoke_device(&fp_str).ok())
            })
        })
        .is_some();
    if ok { JNI_TRUE } else { JNI_FALSE }
}
