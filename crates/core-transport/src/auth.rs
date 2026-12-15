use crate::TransportError;
use coval_crypto::{
    DeviceFingerprint, HybridIdentity, HybridPublicKey, HybridSignature, TrustedDeviceStore,
};
use coval_proto::{
    envelope::Payload, AuthChallenge, AuthResponse, CapabilityManifest, Envelope, FrameError,
    MAX_FRAME_BYTES, PROTOCOL_VERSION,
};
use quinn::{Connection, RecvStream, SendStream};
use rand::rngs::OsRng;
use rand::RngCore;
use std::sync::{Arc, RwLock};

const QUIC_AUTH_CONTEXT: &[u8] = b"coval-v1-quic-auth";
const TLS_EXPORTER_LABEL: &[u8] = b"EXPERIMENTAL-coval-v1-quic-auth";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthRole {
    Client,
    Server,
}

#[derive(Clone, Debug)]
pub struct AuthenticatedPeer {
    pub fingerprint: DeviceFingerprint,
    pub public_key: HybridPublicKey,
    pub manifest: CapabilityManifest,
    pub sas_code: String,
    pub already_trusted: bool,
}

pub async fn write_envelope(send: &mut SendStream, envelope: &Envelope) -> Result<(), TransportError> {
    let frame = coval_proto::encode_frame(envelope)?;
    send.write_all(&frame).await?;
    Ok(())
}

pub async fn read_envelope(recv: &mut RecvStream) -> Result<Envelope, TransportError> {
    let mut len_buf = [0u8; 4];
    recv.read_exact(&mut len_buf).await?;
    let declared = u32::from_be_bytes(len_buf) as usize;
    if declared == 0 {
        return Err(TransportError::Frame(FrameError::EmptyFrame));
    }
    if declared > MAX_FRAME_BYTES {
        return Err(TransportError::Frame(FrameError::FrameTooLarge(declared)));
    }
    let mut framed = Vec::with_capacity(4 + declared);
    framed.extend_from_slice(&len_buf);
    framed.resize(4 + declared, 0);
    recv.read_exact(&mut framed[4..]).await?;
    let (env, _) = coval_proto::decode_frame(&framed)?;
    Ok(env)
}

#[derive(Clone, Copy)]
pub struct LocalAuthContext<'a> {
    pub local_id: &'a HybridIdentity,
    pub local_manifest: &'a CapabilityManifest,
    pub trust_store: &'a Arc<RwLock<TrustedDeviceStore>>,
    pub allow_pairing_tofu: bool,
}

pub async fn perform_mutual_pq_auth(
    conn: &Connection,
    send: &mut SendStream,
    recv: &mut RecvStream,
    role: AuthRole,
    ctx: LocalAuthContext<'_>,
) -> Result<AuthenticatedPeer, TransportError> {
    perform_mutual_pq_auth_with_pin(conn, send, recv, role, ctx, None).await
}

pub async fn perform_mutual_pq_auth_with_pin(
    conn: &Connection,
    send: &mut SendStream,
    recv: &mut RecvStream,
    role: AuthRole,
    ctx: LocalAuthContext<'_>,
    expected_fp: Option<DeviceFingerprint>,
) -> Result<AuthenticatedPeer, TransportError> {
    let LocalAuthContext {
        local_id,
        local_manifest,
        trust_store,
        allow_pairing_tofu,
    } = ctx;
    let mut tls_exporter = [0u8; 32];
    conn.export_keying_material(&mut tls_exporter, TLS_EXPORTER_LABEL, b"")
        .map_err(|e| TransportError::AuthFailed(format!("TLS exporter failed: {e:?}")))?;

    let mut local_nonce = [0u8; 32];
    OsRng.fill_bytes(&mut local_nonce);
    let local_pk = local_id.public_key();

    match role {
        AuthRole::Client => {
            // 1. Send AuthChallenge
            let challenge = Envelope {
                protocol_version: PROTOCOL_VERSION,
                seq: 1,
                payload: Some(Payload::AuthChallenge(AuthChallenge {
                    nonce: local_nonce.to_vec(),
                    hybrid_ed25519_pk: local_pk.ed25519_pk.to_vec(),
                    hybrid_mldsa65_pk: local_pk.mldsa65_pk.clone(),
                    device_name: local_manifest.device_name.clone(),
                    os_name: local_manifest.os_name.clone(),
                })),
            };
            write_envelope(send, &challenge).await?;

            // 2. Receive Server AuthResponse and verify it
            let resp_env = read_envelope(recv).await?;
            let resp = match resp_env.payload {
                Some(Payload::AuthResponse(r)) => r,
                _ => {
                    return Err(TransportError::AuthFailed(
                        "expected AuthResponse from server".into(),
                    ))
                }
            };
            let peer = verify_peer_response(
                b"srv",
                &tls_exporter,
                &local_nonce,
                local_id.fingerprint(),
                resp,
                trust_store,
                allow_pairing_tofu,
                expected_fp,
            )?;

            // 3. Send Client AuthResponse bound to server's nonce
            let client_resp = build_auth_response(
                2,
                b"cli",
                &tls_exporter,
                &peer_nonce_from_slice(&peer.nonce)?,
                &local_nonce,
                peer.peer.fingerprint,
                local_id,
                local_manifest,
            )?;
            write_envelope(send, &client_resp).await?;

            Ok(peer.peer)
        }
        AuthRole::Server => {
            // 1. Receive Client AuthChallenge
            let chal_env = read_envelope(recv).await?;
            let chal = match chal_env.payload {
                Some(Payload::AuthChallenge(c)) => c,
                _ => {
                    return Err(TransportError::AuthFailed(
                        "expected AuthChallenge from client".into(),
                    ))
                }
            };
            let client_nonce = peer_nonce_from_slice(&chal.nonce)?;
            let client_pk_claimed = HybridPublicKey::from_raw(
                chal.hybrid_ed25519_pk.clone(),
                chal.hybrid_mldsa65_pk.clone(),
            )?;
            let client_fp = client_pk_claimed.fingerprint();

            // 2. Send Server AuthResponse signing client's challenge + TLS exporter
            let server_resp = build_auth_response(
                1,
                b"srv",
                &tls_exporter,
                &client_nonce,
                &local_nonce,
                client_fp,
                local_id,
                local_manifest,
            )?;
            write_envelope(send, &server_resp).await?;

            // 3. Receive Client AuthResponse and verify against trust store & challenge PK
            let cli_env = read_envelope(recv).await?;
            let cli_resp = match cli_env.payload {
                Some(Payload::AuthResponse(r)) => r,
                _ => {
                    return Err(TransportError::AuthFailed(
                        "expected AuthResponse from client".into(),
                    ))
                }
            };
            let verified = verify_peer_response(
                b"cli",
                &tls_exporter,
                &local_nonce,
                local_id.fingerprint(),
                cli_resp,
                trust_store,
                allow_pairing_tofu,
                expected_fp,
            )?;
            if verified.peer.fingerprint != client_fp {
                return Err(TransportError::AuthFailed(
                    "client identity mismatch between AuthChallenge and AuthResponse".into(),
                ));
            }
            Ok(verified.peer)
        }
    }
}

struct VerifiedResponse {
    peer: AuthenticatedPeer,
    nonce: Vec<u8>,
}

#[allow(clippy::too_many_arguments)]
fn build_auth_response(
    seq: u64,
    role_tag: &[u8; 3],
    tls_exporter: &[u8; 32],
    peer_nonce: &[u8; 32],
    local_nonce: &[u8; 32],
    peer_fp: DeviceFingerprint,
    local_id: &HybridIdentity,
    local_manifest: &CapabilityManifest,
) -> Result<Envelope, TransportError> {
    let transcript = build_auth_transcript(
        role_tag,
        tls_exporter,
        peer_nonce,
        local_nonce,
        peer_fp,
        local_id.fingerprint(),
    );
    let sig = local_id.sign(QUIC_AUTH_CONTEXT, &transcript)?;
    let pk = local_id.public_key();
    Ok(Envelope {
        protocol_version: PROTOCOL_VERSION,
        seq,
        payload: Some(Payload::AuthResponse(AuthResponse {
            nonce: local_nonce.to_vec(),
            hybrid_ed25519_pk: pk.ed25519_pk.to_vec(),
            hybrid_mldsa65_pk: pk.mldsa65_pk.clone(),
            ed25519_sig: sig.ed25519_sig.to_vec(),
            mldsa65_sig: sig.mldsa65_sig,
            device_name: local_manifest.device_name.clone(),
            os_name: local_manifest.os_name.clone(),
            manifest: Some(local_manifest.clone()),
        })),
    })
}

#[allow(clippy::too_many_arguments)]
fn verify_peer_response(
    expected_role_tag: &[u8; 3],
    tls_exporter: &[u8; 32],
    local_nonce: &[u8; 32],
    local_fp: DeviceFingerprint,
    resp: AuthResponse,
    trust_store: &Arc<RwLock<TrustedDeviceStore>>,
    allow_pairing_tofu: bool,
    expected_fp: Option<DeviceFingerprint>,
) -> Result<VerifiedResponse, TransportError> {
    let peer_nonce = peer_nonce_from_slice(&resp.nonce)?;
    let presented_pk =
        HybridPublicKey::from_raw(resp.hybrid_ed25519_pk, resp.hybrid_mldsa65_pk)?;
    let fp = presented_pk.fingerprint();

    if let Some(pinned_expected) = expected_fp {
        if fp != pinned_expected {
            return Err(TransportError::AuthFailed(format!(
                "QR fingerprint mismatch: expected {}, got {}",
                pinned_expected.short_id(),
                fp.short_id()
            )));
        }
    }

    // Enforce trust store pin BEFORE accepting peer unless explicit pairing mode is enabled.
    let mut already_trusted = false;
    {
        let store = trust_store
            .read()
            .map_err(|_| TransportError::AuthFailed("trust store lock poisoned".into()))?;
        if let Some(pinned_pk) = store.get_public_key(&fp) {
            if pinned_pk != &presented_pk {
                return Err(TransportError::AuthFailed(format!(
                    "key mismatch for pinned device {}",
                    fp.short_id()
                )));
            }
            already_trusted = true;
        } else if expected_fp.is_none() && !allow_pairing_tofu {
            return Err(TransportError::UntrustedPeer(fp.to_hex()));
        }
    }

    let sig = HybridSignature::from_raw(resp.ed25519_sig, resp.mldsa65_sig)?;
    let transcript = build_auth_transcript(
        expected_role_tag,
        tls_exporter,
        local_nonce,
        &peer_nonce,
        local_fp,
        fp,
    );
    presented_pk.verify(QUIC_AUTH_CONTEXT, &transcript, &sig)?;

    if !already_trusted && expected_fp.is_some() {
        let mut store = trust_store
            .write()
            .map_err(|_| TransportError::AuthFailed("trust store write lock poisoned".into()))?;
        if !store.is_trusted(&fp) {
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as i64)
                .unwrap_or(0);
            store.pin_device(
                resp.device_name.clone(),
                resp.os_name.clone(),
                presented_pk.clone(),
                now_ms,
            )?;
        }
        already_trusted = true;
    }

    let sas_code = compute_sas_code(tls_exporter, local_fp, fp);
    let manifest = resp.manifest.unwrap_or_else(|| {
        CapabilityManifest::tier1_default(resp.device_name.clone(), resp.os_name.clone())
    });

    Ok(VerifiedResponse {
        peer: AuthenticatedPeer {
            fingerprint: fp,
            public_key: presented_pk,
            manifest,
            sas_code,
            already_trusted,
        },
        nonce: resp.nonce,
    })
}

fn compute_sas_code(
    tls_exporter: &[u8; 32],
    a: DeviceFingerprint,
    b: DeviceFingerprint,
) -> String {
    use sha3::{Digest, Sha3_256};
    let (first, second) = if a.0 <= b.0 { (a.0, b.0) } else { (b.0, a.0) };
    let mut hasher = Sha3_256::new();
    hasher.update(b"coval-v1-sas");
    hasher.update(tls_exporter);
    hasher.update(first);
    hasher.update(second);
    let digest = hasher.finalize();
    let val = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]) % 1_000_000;
    format!("{:03} {:03}", val / 1000, val % 1000)
}

fn peer_nonce_from_slice(raw: &[u8]) -> Result<[u8; 32], TransportError> {
    raw.try_into()
        .map_err(|_| TransportError::AuthFailed("auth nonce must be 32 bytes".into()))
}

fn build_auth_transcript(
    signer_role: &[u8; 3],
    tls_exporter: &[u8; 32],
    verifier_nonce: &[u8; 32],
    signer_nonce: &[u8; 32],
    verifier_fp: DeviceFingerprint,
    signer_fp: DeviceFingerprint,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(QUIC_AUTH_CONTEXT.len() + 3 + 32 * 5);
    buf.extend_from_slice(QUIC_AUTH_CONTEXT);
    buf.extend_from_slice(signer_role);
    buf.extend_from_slice(tls_exporter);
    buf.extend_from_slice(verifier_nonce);
    buf.extend_from_slice(signer_nonce);
    buf.extend_from_slice(&verifier_fp.0);
    buf.extend_from_slice(&signer_fp.0);
    buf
}
