use crate::auth::{
    perform_mutual_pq_auth, perform_mutual_pq_auth_with_pin, read_envelope, write_envelope,
    AuthRole, AuthenticatedPeer,
};
use crate::clipboard::ClipboardDedupGuard;
use crate::tls::{build_client_config, build_server_config};
use crate::transfer::{receive_file_stream, send_file_bytes_stream, ReceivedFile};
use crate::TransportError;
use coval_crypto::{DeviceFingerprint, HybridIdentity, TrustedDeviceStore};
use coval_proto::{
    envelope::Payload, CallAlertEvent, CapabilityDelta, CapabilityManifest, CapabilityState,
    ClipboardSync, ContactsSync, Envelope, FileTransferAck, Heartbeat, NotificationActionCommand,
    NotificationEvent, SendSmsCommand, ShareHubSync, SmsSync, VfsRequest, VfsResponse,
    PROTOCOL_VERSION,
};
use quinn::{Connection, Endpoint};
use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::{broadcast, mpsc};

#[derive(Clone, Debug)]
pub struct CovalNodeConfig {
    pub bind_addr: SocketAddr,
    pub device_name: String,
    pub os_name: String,
    pub download_dir: PathBuf,
    pub allow_pairing_tofu: bool,
}

#[derive(Clone, Debug)]
pub enum CovalEvent {
    PeerConnected(AuthenticatedPeer),
    PairingConfirmationRequired(AuthenticatedPeer),
    PeerDisconnected(DeviceFingerprint),
    CapabilityUpdated {
        fingerprint: DeviceFingerprint,
        manifest: CapabilityManifest,
        reason: String,
    },
    ClipboardReceived {
        from: DeviceFingerprint,
        sync: ClipboardSync,
    },
    NotificationReceived {
        from: DeviceFingerprint,
        event: NotificationEvent,
    },
    NotificationCommandReceived {
        from: DeviceFingerprint,
        command: NotificationActionCommand,
    },
    ShareHubReceived {
        from: DeviceFingerprint,
        sync: ShareHubSync,
    },
    FileReceived {
        from: DeviceFingerprint,
        file: ReceivedFile,
    },
    VfsRequestReceived {
        from: DeviceFingerprint,
        request: VfsRequest,
    },
    VfsResponseReceived {
        from: DeviceFingerprint,
        response: VfsResponse,
    },
    SmsReceived {
        from: DeviceFingerprint,
        sync: SmsSync,
    },
    SendSmsRequested {
        from: DeviceFingerprint,
        command: SendSmsCommand,
    },
    ContactsReceived {
        from: DeviceFingerprint,
        sync: ContactsSync,
    },
    CallAlertReceived {
        from: DeviceFingerprint,
        event: CallAlertEvent,
    },
}

#[derive(Clone)]
pub struct PeerHandle {
    pub peer: AuthenticatedPeer,
    conn: Connection,
    ctrl_tx: mpsc::Sender<Envelope>,
    cap_state: Arc<RwLock<CapabilityState>>,
    seq: Arc<AtomicU64>,
    clipboard_guard: Arc<Mutex<ClipboardDedupGuard>>,
    pending_vfs: Arc<Mutex<std::collections::HashMap<String, tokio::sync::oneshot::Sender<VfsResponse>>>>,
}

impl std::fmt::Debug for PeerHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerHandle")
            .field("fingerprint", &self.peer.fingerprint)
            .field("device", &self.peer.manifest.device_name)
            .finish()
    }
}

impl PeerHandle {
    fn next_seq(&self) -> u64 {
        self.seq.fetch_add(1, Ordering::Relaxed)
    }

    pub fn capabilities(&self) -> CapabilityManifest {
        self.cap_state
            .read()
            .map(|s| s.current().clone())
            .unwrap_or_else(|_| self.peer.manifest.clone())
    }

    pub fn is_tier2(&self) -> bool {
        self.cap_state.read().map(|s| s.is_tier2()).unwrap_or(false)
    }

    pub async fn send_clipboard(
        &self,
        item_id: impl Into<String>,
        text: impl Into<String>,
        source_trigger: impl Into<String>,
    ) -> Result<(), TransportError> {
        let text = text.into();
        let digest = Sha256::digest(text.as_bytes());
        let mut sha_arr = [0u8; 32];
        sha_arr.copy_from_slice(&digest);
        if let Ok(mut guard) = self.clipboard_guard.lock() {
            guard.record_local_send(sha_arr, Instant::now());
        }
        let env = Envelope {
            protocol_version: PROTOCOL_VERSION,
            seq: self.next_seq(),
            payload: Some(Payload::ClipboardSync(ClipboardSync {
                item_id: item_id.into(),
                mime_type: "text/plain".into(),
                text,
                binary_data: Vec::new(),
                content_sha256: digest.to_vec(),
                source_trigger: source_trigger.into(),
                timestamp_ms: now_ms(),
            })),
        };
        self.ctrl_tx
            .send(env)
            .await
            .map_err(|_| TransportError::Protocol("control channel closed".into()))
    }

    pub async fn send_notification(&self, event: NotificationEvent) -> Result<(), TransportError> {
        let env = Envelope {
            protocol_version: PROTOCOL_VERSION,
            seq: self.next_seq(),
            payload: Some(Payload::NotificationEvent(event)),
        };
        self.ctrl_tx
            .send(env)
            .await
            .map_err(|_| TransportError::Protocol("control channel closed".into()))
    }

    pub async fn send_notification_action(
        &self,
        cmd: NotificationActionCommand,
    ) -> Result<(), TransportError> {
        let env = Envelope {
            protocol_version: PROTOCOL_VERSION,
            seq: self.next_seq(),
            payload: Some(Payload::NotificationActionCommand(cmd)),
        };
        self.ctrl_tx
            .send(env)
            .await
            .map_err(|_| TransportError::Protocol("control channel closed".into()))
    }

    pub async fn send_share_hub(&self, sync: ShareHubSync) -> Result<(), TransportError> {
        let env = Envelope {
            protocol_version: PROTOCOL_VERSION,
            seq: self.next_seq(),
            payload: Some(Payload::ShareHubSync(sync)),
        };
        self.ctrl_tx
            .send(env)
            .await
            .map_err(|_| TransportError::Protocol("control channel closed".into()))
    }

    pub async fn send_vfs_request(&self, request: VfsRequest) -> Result<(), TransportError> {
        let env = Envelope {
            protocol_version: PROTOCOL_VERSION,
            seq: self.next_seq(),
            payload: Some(Payload::VfsRequest(request)),
        };
        self.ctrl_tx
            .send(env)
            .await
            .map_err(|_| TransportError::Protocol("control channel closed".into()))
    }

    pub async fn request_vfs(&self, mut request: VfsRequest) -> Result<VfsResponse, TransportError> {
        if request.request_id.is_empty() {
            request.request_id = self.next_seq().to_string();
        }
        let req_id = request.request_id.clone();
        let (tx, rx) = tokio::sync::oneshot::channel();
        if let Ok(mut map) = self.pending_vfs.lock() {
            map.insert(req_id.clone(), tx);
        }
        if let Err(e) = self.send_vfs_request(request).await {
            if let Ok(mut map) = self.pending_vfs.lock() {
                map.remove(&req_id);
            }
            return Err(e);
        }
        match tokio::time::timeout(Duration::from_secs(10), rx).await {
            Ok(Ok(resp)) => Ok(resp),
            Ok(Err(_)) => Err(TransportError::Protocol("VFS response channel closed".into())),
            Err(_) => {
                if let Ok(mut map) = self.pending_vfs.lock() {
                    map.remove(&req_id);
                }
                Err(TransportError::Protocol("VFS request timed out".into()))
            }
        }
    }

    pub async fn send_vfs_response(&self, response: VfsResponse) -> Result<(), TransportError> {
        let env = Envelope {
            protocol_version: PROTOCOL_VERSION,
            seq: self.next_seq(),
            payload: Some(Payload::VfsResponse(response)),
        };
        self.ctrl_tx
            .send(env)
            .await
            .map_err(|_| TransportError::Protocol("control channel closed".into()))
    }

    pub async fn send_sms_sync(&self, sync: SmsSync) -> Result<(), TransportError> {
        let env = Envelope {
            protocol_version: PROTOCOL_VERSION,
            seq: self.next_seq(),
            payload: Some(Payload::SmsSync(sync)),
        };
        self.ctrl_tx
            .send(env)
            .await
            .map_err(|_| TransportError::Protocol("control channel closed".into()))
    }

    pub async fn send_sms_command(&self, command: SendSmsCommand) -> Result<(), TransportError> {
        let env = Envelope {
            protocol_version: PROTOCOL_VERSION,
            seq: self.next_seq(),
            payload: Some(Payload::SendSmsCommand(command)),
        };
        self.ctrl_tx
            .send(env)
            .await
            .map_err(|_| TransportError::Protocol("control channel closed".into()))
    }

    pub async fn send_contacts_sync(&self, sync: ContactsSync) -> Result<(), TransportError> {
        let env = Envelope {
            protocol_version: PROTOCOL_VERSION,
            seq: self.next_seq(),
            payload: Some(Payload::ContactsSync(sync)),
        };
        self.ctrl_tx
            .send(env)
            .await
            .map_err(|_| TransportError::Protocol("control channel closed".into()))
    }

    pub async fn send_call_alert(&self, event: CallAlertEvent) -> Result<(), TransportError> {
        let env = Envelope {
            protocol_version: PROTOCOL_VERSION,
            seq: self.next_seq(),
            payload: Some(Payload::CallAlertEvent(event)),
        };
        self.ctrl_tx
            .send(env)
            .await
            .map_err(|_| TransportError::Protocol("control channel closed".into()))
    }

    pub async fn push_capability_delta(
        &self,
        manifest: CapabilityManifest,
        reason: impl Into<String>,
    ) -> Result<(), TransportError> {
        let env = Envelope {
            protocol_version: PROTOCOL_VERSION,
            seq: self.next_seq(),
            payload: Some(Payload::CapabilityDelta(CapabilityDelta {
                manifest: Some(manifest),
                reason: reason.into(),
            })),
        };
        self.ctrl_tx
            .send(env)
            .await
            .map_err(|_| TransportError::Protocol("control channel closed".into()))
    }

    pub async fn send_heartbeat(&self, nonce: u64) -> Result<(), TransportError> {
        let env = Envelope {
            protocol_version: PROTOCOL_VERSION,
            seq: self.next_seq(),
            payload: Some(Payload::Heartbeat(Heartbeat {
                nonce,
                sent_at_ms: now_ms(),
                is_pong: false,
            })),
        };
        self.ctrl_tx
            .send(env)
            .await
            .map_err(|_| TransportError::Protocol("control channel closed".into()))
    }

    pub async fn send_file_bytes(
        &self,
        transfer_id: &str,
        relative_path: &str,
        data: &[u8],
        is_share_hub: bool,
    ) -> Result<FileTransferAck, TransportError> {
        send_file_bytes_stream(&self.conn, transfer_id, relative_path, data, is_share_hub).await
    }

    pub fn close(&self) {
        self.conn.close(0u32.into(), b"session closed");
    }
}

pub struct CovalNode {
    endpoint: Endpoint,
    identity: Arc<HybridIdentity>,
    trust_store: Arc<RwLock<TrustedDeviceStore>>,
    local_manifest: CapabilityManifest,
    download_dir: PathBuf,
    allow_pairing_tofu: bool,
    events_tx: broadcast::Sender<CovalEvent>,
    peers: Arc<RwLock<Vec<PeerHandle>>>,
}

impl CovalNode {
    pub fn start(
        config: CovalNodeConfig,
        identity: Arc<HybridIdentity>,
        trust_store: Arc<RwLock<TrustedDeviceStore>>,
    ) -> Result<Arc<Self>, TransportError> {
        let server_config = build_server_config(&config.device_name)?;
        let client_config = build_client_config()?;
        let mut endpoint = Endpoint::server(server_config, config.bind_addr)?;
        endpoint.set_default_client_config(client_config);

        let (events_tx, _) = broadcast::channel(256);
        let local_manifest =
            CapabilityManifest::tier1_default(config.device_name, config.os_name);

        let node = Arc::new(Self {
            endpoint,
            identity,
            trust_store,
            local_manifest,
            download_dir: config.download_dir,
            allow_pairing_tofu: config.allow_pairing_tofu,
            events_tx,
            peers: Arc::new(RwLock::new(Vec::new())),
        });

        let accept_node = Arc::clone(&node);
        tokio::spawn(async move {
            accept_node.accept_loop().await;
        });

        Ok(node)
    }

    pub fn local_addr(&self) -> Result<SocketAddr, TransportError> {
        Ok(self.endpoint.local_addr()?)
    }

    pub fn fingerprint(&self) -> DeviceFingerprint {
        self.identity.fingerprint()
    }

    pub fn subscribe(&self) -> broadcast::Receiver<CovalEvent> {
        self.events_tx.subscribe()
    }

    pub fn connected_peers(&self) -> Vec<PeerHandle> {
        self.peers
            .read()
            .map(|p| p.clone())
            .unwrap_or_default()
    }

    pub async fn connect(
        &self,
        addr: SocketAddr,
        allow_pairing_tofu: bool,
    ) -> Result<PeerHandle, TransportError> {
        self.connect_with_pin(addr, allow_pairing_tofu, None).await
    }

    pub async fn connect_with_pin(
        &self,
        addr: SocketAddr,
        allow_pairing_tofu: bool,
        expected_fp: Option<DeviceFingerprint>,
    ) -> Result<PeerHandle, TransportError> {
        let conn = self.endpoint.connect(addr, "coval.local")?.await?;
        let (mut send, mut recv) = conn.open_bi().await?;
        let peer = perform_mutual_pq_auth_with_pin(
            &conn,
            &mut send,
            &mut recv,
            AuthRole::Client,
            crate::auth::LocalAuthContext {
                local_id: &self.identity,
                local_manifest: &self.local_manifest,
                trust_store: &self.trust_store,
                allow_pairing_tofu,
            },
            expected_fp,
        )
        .await?;

        let handle = self.spawn_session(conn, send, recv, peer.clone());
        if !peer.already_trusted {
            let _ = self
                .events_tx
                .send(CovalEvent::PairingConfirmationRequired(peer.clone()));
        }
        let _ = self.events_tx.send(CovalEvent::PeerConnected(peer));
        Ok(handle)
    }

    pub fn approve_peer(&self, peer: &AuthenticatedPeer) -> Result<(), TransportError> {
        let mut store = self
            .trust_store
            .write()
            .map_err(|_| TransportError::AuthFailed("trust store write lock poisoned".into()))?;
        if !store.is_trusted(&peer.fingerprint) {
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as i64)
                .unwrap_or(0);
            store.pin_device(
                peer.manifest.device_name.clone(),
                peer.manifest.os_name.clone(),
                peer.public_key.clone(),
                now_ms,
            )?;
        }
        Ok(())
    }

    async fn accept_loop(self: Arc<Self>) {
        while let Some(incoming) = self.endpoint.accept().await {
            let node = Arc::clone(&self);
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else {
                    return;
                };
                let Ok((mut send, mut recv)) = conn.accept_bi().await else {
                    return;
                };
                let auth_res = perform_mutual_pq_auth(
                    &conn,
                    &mut send,
                    &mut recv,
                    AuthRole::Server,
                    crate::auth::LocalAuthContext {
                        local_id: &node.identity,
                        local_manifest: &node.local_manifest,
                        trust_store: &node.trust_store,
                        allow_pairing_tofu: node.allow_pairing_tofu,
                    },
                )
                .await;

                match auth_res {
                    Ok(peer) => {
                        let _handle = node.spawn_session(conn, send, recv, peer.clone());
                        if !peer.already_trusted {
                            let _ = node
                                .events_tx
                                .send(CovalEvent::PairingConfirmationRequired(peer.clone()));
                        }
                        let _ = node.events_tx.send(CovalEvent::PeerConnected(peer));
                    }
                    Err(err) => {
                        tracing::warn!(%err, "rejected unauthenticated or untrusted QUIC peer");
                        conn.close(401u32.into(), b"auth failed");
                    }
                }
            });
        }
    }

    fn spawn_session(
        &self,
        conn: Connection,
        mut ctrl_send: quinn::SendStream,
        mut ctrl_recv: quinn::RecvStream,
        peer: AuthenticatedPeer,
    ) -> PeerHandle {
        let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<Envelope>(128);
        let cap_state = Arc::new(RwLock::new(CapabilityState::new(peer.manifest.clone())));
        let clipboard_guard = Arc::new(Mutex::new(ClipboardDedupGuard::new(Duration::from_secs(5))));
        let pending_vfs = Arc::new(Mutex::new(std::collections::HashMap::new()));
        let handle = PeerHandle {
            peer: peer.clone(),
            conn: conn.clone(),
            ctrl_tx,
            cap_state: Arc::clone(&cap_state),
            seq: Arc::new(AtomicU64::new(10)),
            clipboard_guard: Arc::clone(&clipboard_guard),
            pending_vfs: Arc::clone(&pending_vfs),
        };

        if let Ok(mut list) = self.peers.write() {
            list.push(handle.clone());
        }

        // Writer loop for control stream
        tokio::spawn(async move {
            while let Some(env) = ctrl_rx.recv().await {
                if write_envelope(&mut ctrl_send, &env).await.is_err() {
                    break;
                }
            }
        });

        // Reader loop for control stream
        let events_tx = self.events_tx.clone();
        let peer_fp = peer.fingerprint;
        let cap_state_reader = Arc::clone(&cap_state);
        let guard_reader = Arc::clone(&clipboard_guard);
        let reply_tx = handle.ctrl_tx.clone();
        tokio::spawn(async move {
            while let Ok(env) = read_envelope(&mut ctrl_recv).await {
                match env.payload {
                    Some(Payload::CapabilityDelta(delta)) => {
                        let reason = delta.reason.clone();
                        if let Some(m) = delta.manifest.clone() {
                            if let Ok(mut guard) = cap_state_reader.write() {
                                guard.apply_delta(delta);
                            }
                            let _ = events_tx.send(CovalEvent::CapabilityUpdated {
                                fingerprint: peer_fp,
                                manifest: m,
                                reason,
                            });
                        }
                    }
                    Some(Payload::ClipboardSync(sync)) => {
                        let apply = if sync.content_sha256.len() == 32 {
                            let mut arr = [0u8; 32];
                            arr.copy_from_slice(&sync.content_sha256);
                            guard_reader
                                .lock()
                                .map(|mut g| g.should_apply_remote(arr, Instant::now()))
                                .unwrap_or(true)
                        } else {
                            true
                        };
                        if apply {
                            let _ = events_tx.send(CovalEvent::ClipboardReceived {
                                from: peer_fp,
                                sync,
                            });
                        }
                    }
                    Some(Payload::NotificationEvent(event)) => {
                        let _ = events_tx.send(CovalEvent::NotificationReceived {
                            from: peer_fp,
                            event,
                        });
                    }
                    Some(Payload::NotificationActionCommand(command)) => {
                        let _ = events_tx.send(CovalEvent::NotificationCommandReceived {
                            from: peer_fp,
                            command,
                        });
                    }
                    Some(Payload::ShareHubSync(sync)) => {
                        let _ = events_tx.send(CovalEvent::ShareHubReceived {
                            from: peer_fp,
                            sync,
                        });
                    }
                    Some(Payload::VfsRequest(request)) => {
                        let _ = events_tx.send(CovalEvent::VfsRequestReceived {
                            from: peer_fp,
                            request,
                        });
                    }
                    Some(Payload::VfsResponse(response)) => {
                        let waiter = pending_vfs
                            .lock()
                            .ok()
                            .and_then(|mut map| map.remove(&response.request_id));
                        if let Some(tx) = waiter {
                            let _ = tx.send(response);
                        } else {
                            let _ = events_tx.send(CovalEvent::VfsResponseReceived {
                                from: peer_fp,
                                response,
                            });
                        }
                    }
                    Some(Payload::SmsSync(sync)) => {
                        let _ = events_tx.send(CovalEvent::SmsReceived {
                            from: peer_fp,
                            sync,
                        });
                    }
                    Some(Payload::SendSmsCommand(command)) => {
                        let _ = events_tx.send(CovalEvent::SendSmsRequested {
                            from: peer_fp,
                            command,
                        });
                    }
                    Some(Payload::ContactsSync(sync)) => {
                        let _ = events_tx.send(CovalEvent::ContactsReceived {
                            from: peer_fp,
                            sync,
                        });
                    }
                    Some(Payload::CallAlertEvent(event)) => {
                        let _ = events_tx.send(CovalEvent::CallAlertReceived {
                            from: peer_fp,
                            event,
                        });
                    }
                    Some(Payload::Heartbeat(hb)) if !hb.is_pong => {
                        let _ = reply_tx
                            .send(Envelope {
                                protocol_version: PROTOCOL_VERSION,
                                seq: env.seq,
                                payload: Some(Payload::Heartbeat(Heartbeat {
                                    nonce: hb.nonce,
                                    sent_at_ms: now_ms(),
                                    is_pong: true,
                                })),
                            })
                            .await;
                    }
                    _ => {}
                }
            }
            let _ = events_tx.send(CovalEvent::PeerDisconnected(peer_fp));
        });

        // Dedicated data/transfer stream acceptor loop (non-blocking w.r.t. control stream)
        let download_dir = self.download_dir.clone();
        let file_events_tx = self.events_tx.clone();
        tokio::spawn(async move {
            while let Ok((send, recv)) = conn.accept_bi().await {
                let root = download_dir.clone();
                let ev_tx = file_events_tx.clone();
                tokio::spawn(async move {
                    if let Ok(received) = receive_file_stream(send, recv, &root).await {
                        let _ = ev_tx.send(CovalEvent::FileReceived {
                            from: peer_fp,
                            file: received,
                        });
                    }
                });
            }
        });

        handle
    }

    pub fn shutdown(&self) {
        self.endpoint.close(0u32.into(), b"node shutdown");
    }
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}
