pub mod identity;
pub mod pairing;
pub mod session;
pub mod trust;

pub use identity::{
    DeviceFingerprint, HybridIdentity, HybridIdentityRecord, HybridPublicKey, HybridSignature,
    QrPairingPayload,
};
pub use pairing::{
    HybridKemInitiator, HybridKemOutput, HybridKemResponder, PairingContext, SessionSecrets,
};
pub use session::{Direction, PqSessionCipher};
pub use trust::{TrustedDevice, TrustedDeviceStore};

use thiserror::Error;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("key generation failed: {0}")]
    KeyGen(String),
    #[error("invalid key length or encoding: {0}")]
    InvalidKey(String),
    #[error("invalid signature length or encoding: {0}")]
    InvalidSignature(String),
    #[error("hybrid signature verification failed: {0}")]
    VerificationFailed(&'static str),
    #[error("context string exceeds FIPS 204 maximum of 255 bytes")]
    ContextTooLong,
    #[error("KEM encapsulation/decapsulation failed: {0}")]
    KemFailed(String),
    #[error("HKDF key derivation failed")]
    KdfFailed,
    #[error("AEAD encryption/decryption failed")]
    AeadFailed,
    #[error("counter overflow or replay detected (seq={seq})")]
    ReplayDetected { seq: u64 },
    #[error("trust store I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("invalid QR pairing payload: {0}")]
    InvalidQrPayload(String),
}
