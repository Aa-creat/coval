use crate::CryptoError;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{Signature as EdSignature, Signer as _, SigningKey, Verifier as _, VerifyingKey};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer as _, Verifier as _};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const ED25519_PK_LEN: usize = 32;
pub const ED25519_SIG_LEN: usize = 64;
pub const MLDSA65_PK_LEN: usize = ml_dsa_65::PK_LEN;
pub const MLDSA65_SK_LEN: usize = ml_dsa_65::SK_LEN;
pub const MLDSA65_SIG_LEN: usize = ml_dsa_65::SIG_LEN;

const FINGERPRINT_DOMAIN: &[u8] = b"coval-v1-id";

#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DeviceFingerprint(pub [u8; 32]);

impl DeviceFingerprint {
    pub fn from_public_key(pk: &HybridPublicKey) -> Self {
        let mut hasher = Sha3_256::new();
        hasher.update(FINGERPRINT_DOMAIN);
        hasher.update(pk.ed25519_pk);
        hasher.update(&pk.mldsa65_pk);
        let digest = hasher.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        Self(out)
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    pub fn short_id(&self) -> String {
        hex::encode(&self.0[..6]).to_uppercase()
    }

    pub fn from_hex(s: &str) -> Result<Self, CryptoError> {
        let bytes = hex::decode(s.trim())
            .map_err(|e| CryptoError::InvalidKey(format!("invalid fingerprint hex: {e}")))?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| CryptoError::InvalidKey("fingerprint must be 32 bytes".to_string()))?;
        Ok(Self(arr))
    }
}

impl std::fmt::Debug for DeviceFingerprint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DeviceFingerprint({})", self.short_id())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridPublicKey {
    pub ed25519_pk: [u8; ED25519_PK_LEN],
    pub mldsa65_pk: Vec<u8>,
}

impl HybridPublicKey {
    pub fn from_raw(ed25519_pk: Vec<u8>, mldsa65_pk: Vec<u8>) -> Result<Self, CryptoError> {
        let ed: [u8; ED25519_PK_LEN] = ed25519_pk.try_into().map_err(|_| {
            CryptoError::InvalidKey(format!("expected {ED25519_PK_LEN}-byte Ed25519 public key"))
        })?;
        // Validate both public keys parse cleanly.
        VerifyingKey::from_bytes(&ed)
            .map_err(|e| CryptoError::InvalidKey(format!("invalid Ed25519 key: {e}")))?;
        let mldsa_arr: [u8; MLDSA65_PK_LEN] = mldsa65_pk.clone().try_into().map_err(|_| {
            CryptoError::InvalidKey(format!("expected {MLDSA65_PK_LEN}-byte ML-DSA-65 public key"))
        })?;
        ml_dsa_65::PublicKey::try_from_bytes(mldsa_arr)
            .map_err(|e| CryptoError::InvalidKey(format!("invalid ML-DSA-65 key: {e}")))?;
        Ok(Self {
            ed25519_pk: ed,
            mldsa65_pk,
        })
    }

    pub fn fingerprint(&self) -> DeviceFingerprint {
        DeviceFingerprint::from_public_key(self)
    }

    pub fn verify(
        &self,
        context: &[u8],
        message: &[u8],
        sig: &HybridSignature,
    ) -> Result<(), CryptoError> {
        if context.len() > 255 {
            return Err(CryptoError::ContextTooLong);
        }

        // 1. Classical Ed25519 verification over domain-separated (context || message)
        let ed_vk = VerifyingKey::from_bytes(&self.ed25519_pk)
            .map_err(|e| CryptoError::InvalidKey(format!("invalid Ed25519 key: {e}")))?;
        let ed_sig = EdSignature::from_bytes(&sig.ed25519_sig);
        let mut ed_msg = Vec::with_capacity(1 + context.len() + message.len());
        ed_msg.push(context.len() as u8);
        ed_msg.extend_from_slice(context);
        ed_msg.extend_from_slice(message);
        if ed_vk.verify(&ed_msg, &ed_sig).is_err() {
            return Err(CryptoError::VerificationFailed("Ed25519 signature invalid"));
        }

        // 2. Post-Quantum FIPS 204 ML-DSA-65 verification
        let mldsa_pk_arr: [u8; MLDSA65_PK_LEN] = self
            .mldsa65_pk
            .clone()
            .try_into()
            .map_err(|_| CryptoError::InvalidKey("invalid ML-DSA-65 key length".to_string()))?;
        let mldsa_pk = ml_dsa_65::PublicKey::try_from_bytes(mldsa_pk_arr)
            .map_err(|e| CryptoError::InvalidKey(format!("invalid ML-DSA-65 key: {e}")))?;
        let mldsa_sig_arr: [u8; MLDSA65_SIG_LEN] = sig
            .mldsa65_sig
            .clone()
            .try_into()
            .map_err(|_| CryptoError::InvalidSignature("invalid ML-DSA-65 signature length".to_string()))?;

        if !mldsa_pk.verify(message, &mldsa_sig_arr, context) {
            return Err(CryptoError::VerificationFailed("ML-DSA-65 signature invalid"));
        }

        Ok(())
    }
}

mod serde_sig64 {
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8; 64], ser: S) -> Result<S::Ok, S::Error> {
        ser.serialize_bytes(bytes)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(de: D) -> Result<[u8; 64], D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = [u8; 64];

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("64-byte Ed25519 signature")
            }

            fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                v.try_into()
                    .map_err(|_| E::invalid_length(v.len(), &"64 bytes"))
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let mut out = [0u8; 64];
                for (idx, slot) in out.iter_mut().enumerate() {
                    *slot = seq
                        .next_element()?
                        .ok_or_else(|| serde::de::Error::invalid_length(idx, &"64 bytes"))?;
                }
                if seq.next_element::<u8>()?.is_some() {
                    return Err(serde::de::Error::invalid_length(65, &"64 bytes"));
                }
                Ok(out)
            }
        }
        de.deserialize_bytes(Visitor)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridSignature {
    #[serde(with = "serde_sig64")]
    pub ed25519_sig: [u8; ED25519_SIG_LEN],
    pub mldsa65_sig: Vec<u8>,
}

impl HybridSignature {
    pub fn from_raw(ed25519_sig: Vec<u8>, mldsa65_sig: Vec<u8>) -> Result<Self, CryptoError> {
        let ed: [u8; ED25519_SIG_LEN] = ed25519_sig.try_into().map_err(|_| {
            CryptoError::InvalidSignature(format!(
                "expected {ED25519_SIG_LEN}-byte Ed25519 signature"
            ))
        })?;
        if mldsa65_sig.len() != MLDSA65_SIG_LEN {
            return Err(CryptoError::InvalidSignature(format!(
                "expected {MLDSA65_SIG_LEN}-byte ML-DSA-65 signature, got {}",
                mldsa65_sig.len()
            )));
        }
        Ok(Self {
            ed25519_sig: ed,
            mldsa65_sig,
        })
    }
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct HybridIdentityRecord {
    pub ed25519_sk: [u8; 32],
    pub mldsa65_sk: Vec<u8>,
}

pub struct HybridIdentity {
    ed_signing: SigningKey,
    mldsa_sk: ml_dsa_65::PrivateKey,
    public: HybridPublicKey,
}

impl HybridIdentity {
    pub fn generate() -> Result<Self, CryptoError> {
        let ed_signing = SigningKey::generate(&mut OsRng);
        let (mldsa_pk, mldsa_sk) =
            ml_dsa_65::KG::try_keygen().map_err(|e| CryptoError::KeyGen(e.to_string()))?;

        let public = HybridPublicKey {
            ed25519_pk: ed_signing.verifying_key().to_bytes(),
            mldsa65_pk: mldsa_pk.into_bytes().to_vec(),
        };

        Ok(Self {
            ed_signing,
            mldsa_sk,
            public,
        })
    }

    /// Loads a persisted `HybridIdentityRecord` from `path` if it exists, or generates
    /// a fresh identity and atomically writes it to disk.
    pub fn load_or_generate(path: impl AsRef<std::path::Path>) -> Result<Self, CryptoError> {
        let path = path.as_ref();
        if path.exists() {
            let raw = std::fs::read_to_string(path)
                .map_err(|e| CryptoError::InvalidKey(format!("failed to read identity: {e}")))?;
            let record: HybridIdentityRecord = serde_json::from_str(&raw)
                .map_err(|e| CryptoError::InvalidKey(format!("invalid identity JSON: {e}")))?;
            return Self::from_record(&record);
        }
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| CryptoError::InvalidKey(format!("failed to create identity dir: {e}")))?;
        }
        let id = Self::generate()?;
        let json = serde_json::to_string_pretty(&id.to_record())
            .map_err(|e| CryptoError::InvalidKey(format!("failed to serialize identity: {e}")))?;
        let tmp_path = path.with_extension("json.tmp");
        std::fs::write(&tmp_path, json)
            .map_err(|e| CryptoError::InvalidKey(format!("failed to write identity tmp: {e}")))?;
        std::fs::rename(&tmp_path, path)
            .map_err(|e| CryptoError::InvalidKey(format!("failed to rename identity: {e}")))?;
        Ok(id)
    }

    pub fn to_record(&self) -> HybridIdentityRecord {
        HybridIdentityRecord {
            ed25519_sk: self.ed_signing.to_bytes(),
            mldsa65_sk: self.mldsa_sk.clone().into_bytes().to_vec(),
        }
    }

    pub fn from_record(record: &HybridIdentityRecord) -> Result<Self, CryptoError> {
        let ed_signing = SigningKey::from_bytes(&record.ed25519_sk);
        let sk_arr: [u8; MLDSA65_SK_LEN] = record.mldsa65_sk.clone().try_into().map_err(|_| {
            CryptoError::InvalidKey(format!(
                "expected {MLDSA65_SK_LEN}-byte ML-DSA-65 secret key"
            ))
        })?;
        let mldsa_sk = ml_dsa_65::PrivateKey::try_from_bytes(sk_arr)
            .map_err(|e| CryptoError::InvalidKey(format!("invalid ML-DSA-65 secret key: {e}")))?;
        let mldsa_pk = mldsa_sk.get_public_key();
        let public = HybridPublicKey {
            ed25519_pk: ed_signing.verifying_key().to_bytes(),
            mldsa65_pk: mldsa_pk.into_bytes().to_vec(),
        };
        Ok(Self {
            ed_signing,
            mldsa_sk,
            public,
        })
    }

    pub fn public_key(&self) -> &HybridPublicKey {
        &self.public
    }

    pub fn fingerprint(&self) -> DeviceFingerprint {
        self.public.fingerprint()
    }

    pub fn sign(&self, context: &[u8], message: &[u8]) -> Result<HybridSignature, CryptoError> {
        if context.len() > 255 {
            return Err(CryptoError::ContextTooLong);
        }

        let mut ed_msg = Vec::with_capacity(1 + context.len() + message.len());
        ed_msg.push(context.len() as u8);
        ed_msg.extend_from_slice(context);
        ed_msg.extend_from_slice(message);
        let ed_sig = self.ed_signing.sign(&ed_msg);

        let mldsa_sig = self
            .mldsa_sk
            .try_sign(message, context)
            .map_err(|e| CryptoError::KeyGen(format!("ML-DSA-65 signing failed: {e}")))?;

        Ok(HybridSignature {
            ed25519_sig: ed_sig.to_bytes(),
            mldsa65_sig: mldsa_sig.to_vec(),
        })
    }
}

/// Compact QR payload (~180 bytes) carrying only the SHA3-256 fingerprint instead of the
/// 1,952-byte raw ML-DSA-65 public key so mobile cameras scan reliably.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QrPairingPayload {
    pub ver: u8,
    pub fp: String,
    pub nonce: String,
    pub host: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ips: Vec<String>,
    pub port: u16,
    pub device_name: String,
}

impl QrPairingPayload {
    pub fn new(
        fingerprint: DeviceFingerprint,
        host: impl Into<String>,
        port: u16,
        device_name: impl Into<String>,
    ) -> Self {
        let mut nonce = [0u8; 32];
        OsRng.fill_bytes(&mut nonce);
        let primary = host.into();
        Self {
            ver: 1,
            fp: fingerprint.to_hex(),
            nonce: URL_SAFE_NO_PAD.encode(nonce),
            host: primary,
            ips: Vec::new(),
            port,
            device_name: device_name.into(),
        }
    }

    /// Creates a v2 QR payload embedding up to 4 prioritized candidate LAN IPs
    /// while keeping `host` populated for backward compatibility with v1 parsers.
    pub fn new_with_ips(
        fingerprint: DeviceFingerprint,
        ips: Vec<String>,
        port: u16,
        device_name: impl Into<String>,
    ) -> Self {
        let mut nonce = [0u8; 32];
        OsRng.fill_bytes(&mut nonce);
        let deduped: Vec<String> = ips
            .into_iter()
            .filter(|s| !s.trim().is_empty())
            .take(4)
            .collect();
        let primary = deduped
            .first()
            .cloned()
            .unwrap_or_else(|| "127.0.0.1".to_string());
        Self {
            ver: 2,
            fp: fingerprint.to_hex(),
            nonce: URL_SAFE_NO_PAD.encode(nonce),
            host: primary,
            ips: deduped,
            port,
            device_name: device_name.into(),
        }
    }

    /// Returns all unique non-empty candidate hosts in priority order.
    pub fn candidate_hosts(&self) -> Vec<String> {
        let mut out = Vec::new();
        if !self.host.trim().is_empty() && self.host != "0.0.0.0" {
            out.push(self.host.clone());
        }
        for ip in &self.ips {
            let trimmed = ip.trim();
            if !trimmed.is_empty() && trimmed != "0.0.0.0" && !out.iter().any(|x| x == trimmed) {
                out.push(trimmed.to_string());
            }
        }
        out
    }

    pub fn to_uri(&self) -> Result<String, CryptoError> {
        let json = serde_json::to_vec(self)?;
        Ok(format!("coval://pair/{}", URL_SAFE_NO_PAD.encode(json)))
    }

    pub fn from_uri(uri: &str) -> Result<Self, CryptoError> {
        let encoded = uri
            .strip_prefix("coval://pair/")
            .ok_or_else(|| CryptoError::InvalidQrPayload("missing coval://pair/ prefix".into()))?;
        let raw = URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|e| CryptoError::InvalidQrPayload(format!("base64 decode failed: {e}")))?;
        let parsed: Self = serde_json::from_slice(&raw)?;
        if parsed.ver != 1 && parsed.ver != 2 {
            return Err(CryptoError::InvalidQrPayload(format!(
                "unsupported version {}",
                parsed.ver
            )));
        }
        DeviceFingerprint::from_hex(&parsed.fp)?;
        Ok(parsed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_identity_sign_verify_and_tamper_rejection() {
        let id = HybridIdentity::generate().expect("keygen succeeds");
        let rec = id.to_record();
        let restored = HybridIdentity::from_record(&rec).expect("record roundtrip succeeds");
        assert_eq!(id.fingerprint(), restored.fingerprint());
        assert_eq!(id.public_key().mldsa65_pk.len(), MLDSA65_PK_LEN);

        let ctx = b"coval-v1-test";
        let msg = b"hello post-quantum world";
        let sig = id.sign(ctx, msg).expect("sign succeeds");
        assert_eq!(sig.mldsa65_sig.len(), MLDSA65_SIG_LEN);

        restored
            .public_key()
            .verify(ctx, msg, &sig)
            .expect("valid hybrid signature must verify");

        // Flip 1 bit in message
        let mut bad_msg = msg.to_vec();
        bad_msg[0] ^= 0x01;
        assert!(id.public_key().verify(ctx, &bad_msg, &sig).is_err());

        // Flip 1 bit in context
        assert!(id.public_key().verify(b"coval-v1-evil", msg, &sig).is_err());

        // Flip 1 bit in Ed25519 signature (ML-DSA still valid -> MUST fail closed!)
        let mut bad_ed = sig.clone();
        bad_ed.ed25519_sig[0] ^= 0x80;
        assert!(id.public_key().verify(ctx, msg, &bad_ed).is_err());

        // Flip 1 bit in ML-DSA-65 signature (Ed25519 still valid -> MUST fail closed!)
        let mut bad_pq = sig.clone();
        bad_pq.mldsa65_sig[10] ^= 0x01;
        assert!(id.public_key().verify(ctx, msg, &bad_pq).is_err());
    }

    #[test]
    fn qr_payload_stays_compact_and_roundtrips() {
        let id = HybridIdentity::generate().unwrap();
        let qr = QrPairingPayload::new(id.fingerprint(), "192.168.1.42", 47890, "ThinkPad X1");
        let uri = qr.to_uri().unwrap();
        assert!(uri.len() < 320, "QR payload should be compact, got {} bytes", uri.len());
        let decoded = QrPairingPayload::from_uri(&uri).unwrap();
        assert_eq!(decoded, qr);

        let qr_v2 = QrPairingPayload::new_with_ips(
            id.fingerprint(),
            vec!["192.168.43.12".into(), "192.168.1.42".into()],
            47890,
            "ThinkPad X1",
        );
        let uri_v2 = qr_v2.to_uri().unwrap();
        assert!(uri_v2.len() < 420, "QR v2 payload should stay compact, got {} bytes", uri_v2.len());
        let decoded_v2 = QrPairingPayload::from_uri(&uri_v2).unwrap();
        assert_eq!(decoded_v2.ver, 2);
        assert_eq!(decoded_v2.candidate_hosts(), vec!["192.168.43.12", "192.168.1.42"]);
    }
}
