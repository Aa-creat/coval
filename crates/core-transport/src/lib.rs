pub mod auth;
pub mod clipboard;
pub mod discovery;
pub mod node;
pub mod tls;
pub mod transfer;

pub use auth::{AuthenticatedPeer, AuthRole};
pub use clipboard::ClipboardDedupGuard;
pub use discovery::{AdvertiseConfig, DiscoveredPeer, LanDiscovery, SERVICE_TYPE};
pub use node::{CovalEvent, CovalNode, CovalNodeConfig, PeerHandle};
pub use tls::{build_client_config, build_server_config, pq_crypto_provider};
pub use transfer::{receive_file_stream, sanitize_relative_path, send_file_bytes_stream, CHUNK_SIZE};

use thiserror::Error;

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("crypto error: {0}")]
    Crypto(#[from] coval_crypto::CryptoError),
    #[error("frame error: {0}")]
    Frame(#[from] coval_proto::FrameError),
    #[error("TLS/QUIC configuration error: {0}")]
    TlsConfig(String),
    #[error("QUIC connection error: {0}")]
    Connection(#[from] quinn::ConnectionError),
    #[error("QUIC connect error: {0}")]
    Connect(#[from] quinn::ConnectError),
    #[error("QUIC stream write error: {0}")]
    Write(#[from] quinn::WriteError),
    #[error("QUIC stream read error: {0}")]
    Read(#[from] quinn::ReadExactError),
    #[error("QUIC stream closed cleanly error: {0}")]
    ClosedStream(#[from] quinn::ClosedStream),
    #[error("mutual post-quantum authentication failed: {0}")]
    AuthFailed(String),
    #[error("untrusted peer fingerprint: {0}")]
    UntrustedPeer(String),
    #[error("invalid transfer path: {0}")]
    InvalidPath(String),
    #[error("file transfer integrity error: {0}")]
    IntegrityMismatch(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("mDNS discovery error: {0}")]
    Discovery(String),
    #[error("protocol sequence error: {0}")]
    Protocol(String),
}
