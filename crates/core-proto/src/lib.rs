use prost::Message;
use thiserror::Error;

pub mod v1 {
    include!(concat!(env!("OUT_DIR"), "/coval.v1.rs"));
}

pub use v1::*;

pub const PROTOCOL_VERSION: u32 = 1;
pub const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024; // 16 MiB admission cap

#[derive(Debug, Error)]
pub enum FrameError {
    #[error("frame length {0} exceeds maximum allowed {MAX_FRAME_BYTES} bytes")]
    FrameTooLarge(usize),
    #[error("empty frame payload")]
    EmptyFrame,
    #[error("incomplete frame header: need 4 bytes, got {0}")]
    IncompleteHeader(usize),
    #[error("incomplete frame payload: declared {declared} bytes, available {available}")]
    IncompletePayload { declared: usize, available: usize },
    #[error("protobuf encode error: {0}")]
    Encode(#[from] prost::EncodeError),
    #[error("protobuf decode error: {0}")]
    Decode(#[from] prost::DecodeError),
}

pub fn encode_frame(envelope: &Envelope) -> Result<Vec<u8>, FrameError> {
    let payload_len = envelope.encoded_len();
    if payload_len == 0 {
        return Err(FrameError::EmptyFrame);
    }
    if payload_len > MAX_FRAME_BYTES {
        return Err(FrameError::FrameTooLarge(payload_len));
    }
    let mut buf = Vec::with_capacity(4 + payload_len);
    buf.extend_from_slice(&(payload_len as u32).to_be_bytes());
    envelope.encode(&mut buf)?;
    Ok(buf)
}

pub fn decode_frame(bytes: &[u8]) -> Result<(Envelope, usize), FrameError> {
    if bytes.len() < 4 {
        return Err(FrameError::IncompleteHeader(bytes.len()));
    }
    let declared = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    if declared == 0 {
        return Err(FrameError::EmptyFrame);
    }
    if declared > MAX_FRAME_BYTES {
        return Err(FrameError::FrameTooLarge(declared));
    }
    let total = 4 + declared;
    if bytes.len() < total {
        return Err(FrameError::IncompletePayload {
            declared,
            available: bytes.len() - 4,
        });
    }
    let env = Envelope::decode(&bytes[4..total])?;
    Ok((env, total))
}

impl CapabilityManifest {
    pub fn tier1_default(device_name: impl Into<String>, os_name: impl Into<String>) -> Self {
        Self {
            tier: CapabilityTier::Tier1Unprivileged as i32,
            vfs: true,
            share_hub: true,
            clipboard_write: true,
            clipboard_bg_read: false,
            notifications: true,
            screen_mode: ScreenCaptureMode::ScreenMediaProjection as i32,
            input_mode: InputInjectMode::InputA11yIme as i32,
            webcam: true,
            sms_calls: false,
            widgets_mode: WidgetsMode::WidgetsBuiltInCards as i32,
            tethering_mode: TetheringMode::TetheringSettingsShortcut as i32,
            device_name: device_name.into(),
            os_name: os_name.into(),
            app_version: env!("CARGO_PKG_VERSION").to_string(),
        }
    }

    pub fn tier2_enhanced(device_name: impl Into<String>, os_name: impl Into<String>) -> Self {
        Self {
            tier: CapabilityTier::Tier2PrivilegedAgent as i32,
            vfs: true,
            share_hub: true,
            clipboard_write: true,
            clipboard_bg_read: true,
            notifications: true,
            screen_mode: ScreenCaptureMode::ScreenShellVirtualDisplay as i32,
            input_mode: InputInjectMode::InputShellInject as i32,
            webcam: true,
            sms_calls: true,
            widgets_mode: WidgetsMode::WidgetsHostStreaming as i32,
            tethering_mode: TetheringMode::TetheringShellDirect as i32,
            device_name: device_name.into(),
            os_name: os_name.into(),
            app_version: env!("CARGO_PKG_VERSION").to_string(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct CapabilityState {
    current: CapabilityManifest,
    history: Vec<String>,
}

impl CapabilityState {
    pub fn new(initial: CapabilityManifest) -> Self {
        Self {
            current: initial,
            history: vec!["initial".to_string()],
        }
    }

    pub fn current(&self) -> &CapabilityManifest {
        &self.current
    }

    pub fn history(&self) -> &[String] {
        &self.history
    }

    pub fn is_tier2(&self) -> bool {
        self.current.tier == CapabilityTier::Tier2PrivilegedAgent as i32
    }

    pub fn apply_delta(&mut self, delta: CapabilityDelta) {
        if let Some(manifest) = delta.manifest {
            self.current = manifest;
            if !delta.reason.is_empty() {
                self.history.push(delta.reason);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_roundtrip_and_admission_limit() {
        let env = Envelope {
            protocol_version: PROTOCOL_VERSION,
            seq: 42,
            payload: Some(envelope::Payload::Heartbeat(Heartbeat {
                nonce: 999,
                sent_at_ms: 1_700_000_000_000,
                is_pong: false,
            })),
        };
        let encoded = encode_frame(&env).expect("encode succeeds");
        let (decoded, consumed) = decode_frame(&encoded).expect("decode succeeds");
        assert_eq!(consumed, encoded.len());
        assert_eq!(decoded.seq, 42);

        let oversized = (MAX_FRAME_BYTES as u32 + 1).to_be_bytes();
        let err = decode_frame(&oversized).expect_err("oversized header rejected before alloc");
        assert!(matches!(err, FrameError::FrameTooLarge(_)));
    }

    #[test]
    fn capability_state_upgrade_and_graceful_fallback() {
        let mut state = CapabilityState::new(CapabilityManifest::tier1_default("Pixel", "Android 15"));
        assert!(!state.is_tier2());
        assert!(state.current().vfs);
        assert!(state.current().notifications);

        state.apply_delta(CapabilityDelta {
            manifest: Some(CapabilityManifest::tier2_enhanced("Pixel", "Android 15")),
            reason: "usb-shell-agent-attached".to_string(),
        });
        assert!(state.is_tier2());
        assert_eq!(
            state.current().screen_mode,
            ScreenCaptureMode::ScreenShellVirtualDisplay as i32
        );

        state.apply_delta(CapabilityDelta {
            manifest: Some(CapabilityManifest::tier1_default("Pixel", "Android 15")),
            reason: "usb-unplugged".to_string(),
        });
        assert!(!state.is_tier2());
        assert!(state.current().vfs);
        assert!(state.current().share_hub);
        assert!(state.current().notifications);
        assert!(state.current().webcam);
    }
}
