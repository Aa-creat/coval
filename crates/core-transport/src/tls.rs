use crate::TransportError;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rcgen::{CertificateParams, DnType, KeyPair, PKCS_ML_DSA_65};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{aws_lc_rs, verify_tls13_signature, CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as TlsError, PeerIncompatible, SignatureScheme};
use std::sync::Arc;

pub const ALPN_COVAL_V1: &[u8] = b"coval/1";

/// Constructs a strict post-quantum CryptoProvider backed by aws-lc-rs (never `ring`),
/// permitting ONLY the hybrid post-quantum `X25519MLKEM768` key exchange group.
pub fn pq_crypto_provider() -> Arc<CryptoProvider> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
    Arc::new(provider)
}

pub fn generate_ephemeral_mldsa65_cert(
    common_name: &str,
) -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>), TransportError> {
    let key_pair = KeyPair::generate_for(&PKCS_ML_DSA_65)
        .map_err(|e| TransportError::TlsConfig(format!("ML-DSA-65 cert keygen failed: {e}")))?;

    let mut params = CertificateParams::new(vec!["coval.local".to_string()])
        .map_err(|e| TransportError::TlsConfig(format!("cert params failed: {e}")))?;
    params
        .distinguished_name
        .push(DnType::CommonName, common_name);

    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| TransportError::TlsConfig(format!("self-signed ML-DSA-65 cert failed: {e}")))?;

    let cert_der = cert.der().clone();
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));
    Ok((cert_der, key_der))
}

#[derive(Debug)]
struct PqcTransportVerifier {
    supported_algs: WebPkiSupportedAlgorithms,
}

impl PqcTransportVerifier {
    fn new(provider: &CryptoProvider) -> Self {
        Self {
            supported_algs: provider.signature_verification_algorithms,
        }
    }
}

impl ServerCertVerifier for PqcTransportVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        if end_entity.is_empty() {
            return Err(TlsError::InvalidCertificate(
                rustls::CertificateError::BadEncoding,
            ));
        }
        // Long-term peer identity trust is enforced on stream 0 via TLS-exporter-bound
        // Hybrid (Ed25519 + ML-DSA-65) mutual authentication pinned against TrustedDeviceStore.
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::PeerIncompatible(PeerIncompatible::Tls12NotOffered))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(message, cert, dss, &self.supported_algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported_algs.supported_schemes()
    }
}

pub fn build_server_config(common_name: &str) -> Result<quinn::ServerConfig, TransportError> {
    let provider = pq_crypto_provider();
    let (cert_der, key_der) = generate_ephemeral_mldsa65_cert(common_name)?;

    let mut tls_config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| TransportError::TlsConfig(format!("TLS 1.3 setup failed: {e}")))?
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .map_err(|e| TransportError::TlsConfig(format!("ML-DSA-65 cert install failed: {e}")))?;

    tls_config.alpn_protocols = vec![ALPN_COVAL_V1.to_vec()];
    tls_config.max_early_data_size = 0; // Disallow 0-RTT to prevent replay prior to exporter auth.

    let quic_tls = QuicServerConfig::try_from(tls_config)
        .map_err(|e| TransportError::TlsConfig(format!("QuicServerConfig failed: {e}")))?;
    Ok(quinn::ServerConfig::with_crypto(Arc::new(quic_tls)))
}

pub fn build_client_config() -> Result<quinn::ClientConfig, TransportError> {
    let provider = pq_crypto_provider();
    let verifier = Arc::new(PqcTransportVerifier::new(&provider));

    let mut tls_config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| TransportError::TlsConfig(format!("TLS 1.3 client setup failed: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();

    tls_config.alpn_protocols = vec![ALPN_COVAL_V1.to_vec()];
    tls_config.enable_early_data = false;

    let quic_tls = QuicClientConfig::try_from(tls_config)
        .map_err(|e| TransportError::TlsConfig(format!("QuicClientConfig failed: {e}")))?;
    Ok(quinn::ClientConfig::new(Arc::new(quic_tls)))
}
