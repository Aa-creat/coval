use coval_crypto::{HybridIdentity, TrustedDeviceStore};
use coval_proto::{
    CapabilityManifest, InputInjectMode, NotificationActionCommand, NotificationActionDef,
    NotificationEvent, ScreenCaptureMode, ShareHubItem, ShareHubSync, TetheringMode, WidgetsMode,
};
use coval_transport::{CovalEvent, CovalNode, CovalNodeConfig, TransportError};
use sha2::{Digest, Sha256};
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn temp_dir(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("coval-it-{name}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[tokio::test]
async fn quic_pq_auth_and_reject_impostor() {
    let dir = temp_dir("auth");
    let phone_id = Arc::new(HybridIdentity::generate().unwrap());
    let pc_id = Arc::new(HybridIdentity::generate().unwrap());
    let impostor_id = Arc::new(HybridIdentity::generate().unwrap());

    // Mutual pinning (as established after QR + SAS pairing)
    let mut phone_trust = TrustedDeviceStore::in_memory();
    phone_trust
        .pin_device("PC", "Windows 11", pc_id.public_key().clone(), 1)
        .unwrap();
    let mut pc_trust = TrustedDeviceStore::in_memory();
    pc_trust
        .pin_device("Phone", "Android 15", phone_id.public_key().clone(), 1)
        .unwrap();

    let phone_node = CovalNode::start(
        CovalNodeConfig {
            bind_addr: "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
            device_name: "Pixel 9".into(),
            os_name: "Android 15".into(),
            download_dir: dir.join("phone_dl"),
            allow_pairing_tofu: false,
        },
        Arc::clone(&phone_id),
        Arc::new(RwLock::new(phone_trust)),
    )
    .unwrap();

    let pc_node = CovalNode::start(
        CovalNodeConfig {
            bind_addr: "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
            device_name: "ThinkPad".into(),
            os_name: "Windows 11".into(),
            download_dir: dir.join("pc_dl"),
            allow_pairing_tofu: false,
        },
        Arc::clone(&pc_id),
        Arc::new(RwLock::new(pc_trust)),
    )
    .unwrap();

    let phone_addr = phone_node.local_addr().unwrap();
    let mut phone_events = phone_node.subscribe();
    let handle = pc_node.connect(phone_addr, false).await.unwrap();
    assert_eq!(handle.peer.fingerprint, phone_id.fingerprint());
    assert!(!handle.is_tier2());
    assert!(handle.capabilities().notifications);
    assert!(handle.capabilities().share_hub);

    let ev = tokio::time::timeout(Duration::from_secs(3), phone_events.recv())
        .await
        .unwrap()
        .unwrap();
    match ev {
        CovalEvent::PeerConnected(p) => assert_eq!(p.fingerprint, pc_id.fingerprint()),
        other => panic!("unexpected event: {other:?}"),
    }

    // Untrusted impostor node MUST be rejected
    let impostor_node = CovalNode::start(
        CovalNodeConfig {
            bind_addr: "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
            device_name: "Evil".into(),
            os_name: "Linux".into(),
            download_dir: dir.join("evil_dl"),
            allow_pairing_tofu: false,
        },
        impostor_id,
        Arc::new(RwLock::new(TrustedDeviceStore::in_memory())),
    )
    .unwrap();

    let err = impostor_node
        .connect(phone_addr, false)
        .await
        .expect_err("impostor must be rejected");
    assert!(
        matches!(err, TransportError::UntrustedPeer(_) | TransportError::AuthFailed(_) | TransportError::Connection(_)),
        "unexpected error: {err:?}"
    );

    phone_node.shutdown();
    pc_node.shutdown();
    impostor_node.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn concurrent_file_transfer_and_control_non_blocking() {
    let dir = temp_dir("xfer");
    let phone_id = Arc::new(HybridIdentity::generate().unwrap());
    let pc_id = Arc::new(HybridIdentity::generate().unwrap());

    let mut phone_trust = TrustedDeviceStore::in_memory();
    phone_trust
        .pin_device("PC", "Windows 11", pc_id.public_key().clone(), 1)
        .unwrap();
    let mut pc_trust = TrustedDeviceStore::in_memory();
    pc_trust
        .pin_device("Phone", "Android 15", phone_id.public_key().clone(), 1)
        .unwrap();

    let phone_node = CovalNode::start(
        CovalNodeConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            device_name: "Phone".into(),
            os_name: "Android 15".into(),
            download_dir: dir.join("phone_dl"),
            allow_pairing_tofu: false,
        },
        phone_id,
        Arc::new(RwLock::new(phone_trust)),
    )
    .unwrap();

    let pc_node = CovalNode::start(
        CovalNodeConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            device_name: "PC".into(),
            os_name: "Windows 11".into(),
            download_dir: dir.join("pc_dl"),
            allow_pairing_tofu: false,
        },
        pc_id,
        Arc::new(RwLock::new(pc_trust)),
    )
    .unwrap();

    let mut phone_events = phone_node.subscribe();
    let handle = pc_node.connect(phone_node.local_addr().unwrap(), false).await.unwrap();

    // 5 MiB payload streamed concurrently with clipboard, notification, and ShareHub frames
    let payload: Vec<u8> = (0..(5 * 1024 * 1024)).map(|i| (i % 251) as u8).collect();
    let expected_sha = Sha256::digest(&payload).to_vec();

    let h_file = handle.clone();
    let payload_clone = payload.clone();
    let xfer_task = tokio::spawn(async move {
        h_file
            .send_file_bytes("tx-1", "sharehub/archive.bin", &payload_clone, true)
            .await
    });

    handle
        .send_clipboard("clip-1", "OTP 482910", "tile")
        .await
        .unwrap();
    handle
        .send_notification(NotificationEvent {
            key: "notif-1".into(),
            package_name: "com.example.chat".into(),
            app_name: "Chat".into(),
            title: "Alice".into(),
            body: "Ping".into(),
            timestamp_ms: 1234,
            removed: false,
            actions: vec![NotificationActionDef {
                action_id: "reply".into(),
                label: "Reply".into(),
                supports_inline_reply: true,
            }],
        })
        .await
        .unwrap();
    handle
        .send_notification_action(NotificationActionCommand {
            key: "notif-1".into(),
            action_id: "reply".into(),
            reply_text: "On my way".into(),
            dismiss: false,
        })
        .await
        .unwrap();
    handle
        .send_share_hub(ShareHubSync {
            items: vec![ShareHubItem {
                id: "item-1".into(),
                kind: "file".into(),
                name: "archive.bin".into(),
                mime_type: "application/octet-stream".into(),
                size_bytes: payload.len() as u64,
                sha256: expected_sha.clone(),
                text_preview: String::new(),
                created_at_ms: 1234,
            }],
            replace_all: false,
        })
        .await
        .unwrap();

    let ack = xfer_task.await.unwrap().unwrap();
    assert!(ack.accepted);
    assert_eq!(ack.verified_sha256, expected_sha);

    // Path traversal must be rejected before writing anything
    let bad_path = handle
        .send_file_bytes("tx-bad", "../evil.txt", b"pwn", false)
        .await;
    assert!(bad_path.is_err());

    let mut saw_clip = false;
    let mut saw_notif = false;
    let mut saw_cmd = false;
    let mut saw_hub = false;
    let mut saw_file = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !(saw_clip && saw_notif && saw_cmd && saw_hub && saw_file) {
        let ev = tokio::time::timeout_at(deadline, phone_events.recv())
            .await
            .expect("timed out waiting for events")
            .unwrap();
        match ev {
            CovalEvent::ClipboardReceived { sync, .. } => {
                assert_eq!(sync.text, "OTP 482910");
                saw_clip = true;
            }
            CovalEvent::NotificationReceived { event, .. } => {
                assert_eq!(event.title, "Alice");
                saw_notif = true;
            }
            CovalEvent::NotificationCommandReceived { command, .. } => {
                assert_eq!(command.reply_text, "On my way");
                saw_cmd = true;
            }
            CovalEvent::ShareHubReceived { sync, .. } => {
                assert_eq!(sync.items.len(), 1);
                saw_hub = true;
            }
            CovalEvent::FileReceived { file, .. } => {
                let saved = fs::read(&file.saved_path).unwrap();
                assert_eq!(saved.len(), payload.len());
                assert_eq!(file.sha256, expected_sha);
                saw_file = true;
            }
            _ => {}
        }
    }

    phone_node.shutdown();
    pc_node.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn capability_tier_upgrade_and_graceful_fallback() {
    let dir = temp_dir("tier");
    let phone_id = Arc::new(HybridIdentity::generate().unwrap());
    let pc_id = Arc::new(HybridIdentity::generate().unwrap());

    let mut phone_trust = TrustedDeviceStore::in_memory();
    phone_trust
        .pin_device("PC", "Windows 11", pc_id.public_key().clone(), 1)
        .unwrap();
    let mut pc_trust = TrustedDeviceStore::in_memory();
    pc_trust
        .pin_device("Phone", "Android 15", phone_id.public_key().clone(), 1)
        .unwrap();

    let phone_node = CovalNode::start(
        CovalNodeConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            device_name: "Phone".into(),
            os_name: "Android 15".into(),
            download_dir: dir.join("phone_dl"),
            allow_pairing_tofu: false,
        },
        phone_id,
        Arc::new(RwLock::new(phone_trust)),
    )
    .unwrap();

    let pc_node = CovalNode::start(
        CovalNodeConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            device_name: "PC".into(),
            os_name: "Windows 11".into(),
            download_dir: dir.join("pc_dl"),
            allow_pairing_tofu: false,
        },
        pc_id,
        Arc::new(RwLock::new(pc_trust)),
    )
    .unwrap();

    let mut phone_events = phone_node.subscribe();
    let pc_handle = pc_node.connect(phone_node.local_addr().unwrap(), false).await.unwrap();

    // Wait for Phone to finish PeerConnected
    loop {
        if let CovalEvent::PeerConnected(_) =
            tokio::time::timeout(Duration::from_secs(3), phone_events.recv())
                .await
                .unwrap()
                .unwrap()
        {
            break;
        }
    }

    let phone_peer = phone_node.connected_peers().pop().unwrap();
    assert!(!phone_peer.is_tier2());

    // Simulate USB plug-in promoting Android -> Tier 2
    let mut pc_events = pc_node.subscribe();
    phone_peer
        .push_capability_delta(
            CapabilityManifest::tier2_enhanced("Phone", "Android 15"),
            "usb-shell-agent-online",
        )
        .await
        .unwrap();

    let ev1 = tokio::time::timeout(Duration::from_secs(3), pc_events.recv())
        .await
        .unwrap()
        .unwrap();
    match ev1 {
        CovalEvent::CapabilityUpdated { manifest, reason, .. } => {
            assert_eq!(reason, "usb-shell-agent-online");
            assert_eq!(manifest.screen_mode, ScreenCaptureMode::ScreenShellVirtualDisplay as i32);
            assert_eq!(manifest.input_mode, InputInjectMode::InputShellInject as i32);
            assert!(manifest.clipboard_bg_read);
            assert_eq!(manifest.widgets_mode, WidgetsMode::WidgetsHostStreaming as i32);
            assert_eq!(manifest.tethering_mode, TetheringMode::TetheringShellDirect as i32);
        }
        other => panic!("expected CapabilityUpdated, got {other:?}"),
    }
    assert!(pc_handle.is_tier2());

    // Simulate USB unplug falling back to Tier 1 without dropping the QUIC session
    phone_peer
        .push_capability_delta(
            CapabilityManifest::tier1_default("Phone", "Android 15"),
            "usb-unplugged",
        )
        .await
        .unwrap();

    let ev2 = tokio::time::timeout(Duration::from_secs(3), pc_events.recv())
        .await
        .unwrap()
        .unwrap();
    match ev2 {
        CovalEvent::CapabilityUpdated { manifest, reason, .. } => {
            assert_eq!(reason, "usb-unplugged");
            assert!(manifest.vfs);
            assert!(manifest.share_hub);
            assert!(manifest.notifications);
            assert!(manifest.webcam);
            assert_eq!(manifest.screen_mode, ScreenCaptureMode::ScreenMediaProjection as i32);
        }
        other => panic!("expected fallback CapabilityUpdated, got {other:?}"),
    }
    assert!(!pc_handle.is_tier2());

    // Confirm control session remains alive after tier fallback
    pc_handle
        .send_clipboard("clip-after-fallback", "still works", "tile")
        .await
        .unwrap();
    let ack_ev = tokio::time::timeout(Duration::from_secs(3), phone_events.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(ack_ev, CovalEvent::ClipboardReceived { .. }));

    phone_node.shutdown();
    pc_node.shutdown();
    let _ = fs::remove_dir_all(&dir);
}
