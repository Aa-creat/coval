#[cfg(target_os = "android")]
pub mod android_jni;

use coval_crypto::{
    CryptoError, HybridIdentity, HybridIdentityRecord, HybridKemInitiator, HybridKemResponder,
    HybridPublicKey, PairingContext, QrPairingPayload,
};
use coval_proto::{
    envelope::Payload, CapabilityManifest, Envelope, FrameError, Heartbeat, PROTOCOL_VERSION,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum FfiError {
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("frame error: {0}")]
    Frame(#[from] FrameError),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IdentitySummary {
    pub fingerprint_hex: String,
    pub short_id: String,
    pub ed25519_pk_hex: String,
    pub mldsa65_pk_len: usize,
}

pub struct CovalCoreFacade {
    identity: HybridIdentity,
}

impl CovalCoreFacade {
    pub fn generate() -> Result<Self, FfiError> {
        Ok(Self {
            identity: HybridIdentity::generate()?,
        })
    }

    pub fn from_record_json(json: &str) -> Result<Self, FfiError> {
        let record: HybridIdentityRecord = serde_json::from_str(json)?;
        Ok(Self {
            identity: HybridIdentity::from_record(&record)?,
        })
    }

    pub fn export_record_json(&self) -> Result<String, FfiError> {
        let rec = self.identity.to_record();
        Ok(serde_json::to_string(&rec)?)
    }

    pub fn summary(&self) -> IdentitySummary {
        let pk = self.identity.public_key();
        let fp = self.identity.fingerprint();
        IdentitySummary {
            fingerprint_hex: fp.to_hex(),
            short_id: fp.short_id(),
            ed25519_pk_hex: hex::encode(pk.ed25519_pk),
            mldsa65_pk_len: pk.mldsa65_pk.len(),
        }
    }

    pub fn public_key(&self) -> &HybridPublicKey {
        self.identity.public_key()
    }

    pub fn create_qr_uri(
        &self,
        host: &str,
        port: u16,
        device_name: &str,
    ) -> Result<String, FfiError> {
        let payload = QrPairingPayload::new(self.identity.fingerprint(), host, port, device_name);
        Ok(payload.to_uri()?)
    }

    pub fn parse_qr_uri(uri: &str) -> Result<QrPairingPayload, FfiError> {
        Ok(QrPairingPayload::from_uri(uri)?)
    }

    pub fn default_tier1_manifest(device_name: &str, os_name: &str) -> CapabilityManifest {
        CapabilityManifest::tier1_default(device_name, os_name)
    }

    pub fn encode_heartbeat(seq: u64, nonce: u64, sent_at_ms: i64) -> Result<Vec<u8>, FfiError> {
        let env = Envelope {
            protocol_version: PROTOCOL_VERSION,
            seq,
            payload: Some(Payload::Heartbeat(Heartbeat {
                nonce,
                sent_at_ms,
                is_pong: false,
            })),
        };
        Ok(coval_proto::encode_frame(&env)?)
    }

    pub fn decode_envelope(framed: &[u8]) -> Result<Envelope, FfiError> {
        let (env, _) = coval_proto::decode_frame(framed)?;
        Ok(env)
    }

    pub fn derive_pairing_sas_pair(
        initiator_fp_hex: &str,
        responder_fp_hex: &str,
    ) -> Result<(String, String), FfiError> {
        let init_fp = coval_crypto::DeviceFingerprint::from_hex(initiator_fp_hex)?;
        let resp_fp = coval_crypto::DeviceFingerprint::from_hex(responder_fp_hex)?;
        let ctx = PairingContext {
            initiator_fp: init_fp,
            responder_fp: resp_fp,
            initiator_nonce: [0xA5; 32],
            responder_nonce: [0x5A; 32],
        };
        let init = HybridKemInitiator::generate()?;
        let resp = HybridKemResponder::respond(
            &init.x25519_public_bytes(),
            init.mlkem768_encaps_bytes(),
            &ctx,
        )?;
        let init_sec =
            init.finish(&resp.x25519_public_bytes, &resp.mlkem768_ciphertext, &ctx)?;
        Ok((
            init_sec.sas_6digit.clone(),
            resp.secrets.sas_6digit.clone(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn facade_identity_qr_and_frame_roundtrip() {
        let phone = CovalCoreFacade::generate().unwrap();
        let json = phone.export_record_json().unwrap();
        let restored = CovalCoreFacade::from_record_json(&json).unwrap();
        assert_eq!(phone.summary().fingerprint_hex, restored.summary().fingerprint_hex);
        assert_eq!(restored.summary().mldsa65_pk_len, 1952);

        let uri = restored
            .create_qr_uri("192.168.1.10", 47890, "Pixel 9")
            .unwrap();
        let parsed = CovalCoreFacade::parse_qr_uri(&uri).unwrap();
        assert_eq!(parsed.fp, restored.summary().fingerprint_hex);

        let frame = CovalCoreFacade::encode_heartbeat(1, 777, 1_700_000_000).unwrap();
        let env = CovalCoreFacade::decode_envelope(&frame).unwrap();
        assert_eq!(env.seq, 1);

        let pc = CovalCoreFacade::generate().unwrap();
        let (s1, s2) = CovalCoreFacade::derive_pairing_sas_pair(
            &phone.summary().fingerprint_hex,
            &pc.summary().fingerprint_hex,
        )
        .unwrap();
        assert_eq!(s1, s2);
        assert_eq!(s1.len(), 6);
    }
}
