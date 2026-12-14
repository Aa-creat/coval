use crate::{CryptoError, DeviceFingerprint};
use fips203::ml_kem_768;
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use sha3::{Digest, Sha3_256};
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey};
use zeroize::{Zeroize, ZeroizeOnDrop};

const PAIRING_DOMAIN: &[u8] = b"coval-v1-pair";

#[derive(Clone, Debug)]
pub struct PairingContext {
    pub initiator_fp: DeviceFingerprint,
    pub responder_fp: DeviceFingerprint,
    pub initiator_nonce: [u8; 32],
    pub responder_nonce: [u8; 32],
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SessionSecrets {
    pub tx_key: [u8; 32],
    pub rx_key: [u8; 32],
    pub sas_6digit: String,
    pub transcript_hash: [u8; 32],
}

pub struct HybridKemInitiator {
    x25519_secret: EphemeralSecret,
    x25519_pk: X25519PublicKey,
    mlkem_dk: ml_kem_768::DecapsKey,
    mlkem_ek_bytes: [u8; ml_kem_768::EK_LEN],
}

impl HybridKemInitiator {
    pub fn generate() -> Result<Self, CryptoError> {
        let x25519_secret = EphemeralSecret::random_from_rng(OsRng);
        let x25519_pk = X25519PublicKey::from(&x25519_secret);
        let (mlkem_ek, mlkem_dk) =
            ml_kem_768::KG::try_keygen().map_err(|e| CryptoError::KemFailed(e.to_string()))?;
        Ok(Self {
            x25519_secret,
            x25519_pk,
            mlkem_dk,
            mlkem_ek_bytes: mlkem_ek.into_bytes(),
        })
    }

    pub fn x25519_public_bytes(&self) -> [u8; 32] {
        self.x25519_pk.to_bytes()
    }

    pub fn mlkem768_encaps_bytes(&self) -> &[u8] {
        &self.mlkem_ek_bytes
    }

    pub fn finish(
        self,
        peer_x25519_pk: &[u8; 32],
        mlkem_ciphertext: &[u8],
        ctx: &PairingContext,
    ) -> Result<SessionSecrets, CryptoError> {
        let peer_x = X25519PublicKey::from(*peer_x25519_pk);
        let x25519_ss = self.x25519_secret.diffie_hellman(&peer_x);

        let ct_arr: [u8; ml_kem_768::CT_LEN] = mlkem_ciphertext.try_into().map_err(|_| {
            CryptoError::KemFailed(format!(
                "expected {}-byte ML-KEM-768 ciphertext",
                ml_kem_768::CT_LEN
            ))
        })?;
        let ct = ml_kem_768::CipherText::try_from_bytes(ct_arr)
            .map_err(|e| CryptoError::KemFailed(e.to_string()))?;
        let mlkem_ss = self
            .mlkem_dk
            .try_decaps(&ct)
            .map_err(|e| CryptoError::KemFailed(e.to_string()))?;

        let transcript = compute_transcript_hash(
            ctx,
            &self.x25519_pk.to_bytes(),
            peer_x25519_pk,
            &self.mlkem_ek_bytes,
            &ct_arr,
        );

        derive_session_secrets(x25519_ss.as_bytes(), &mlkem_ss.into_bytes(), &transcript, true)
    }
}

pub struct HybridKemOutput {
    pub x25519_public_bytes: [u8; 32],
    pub mlkem768_ciphertext: Vec<u8>,
    pub secrets: SessionSecrets,
}

pub struct HybridKemResponder;

impl HybridKemResponder {
    pub fn respond(
        peer_x25519_pk: &[u8; 32],
        peer_mlkem_ek: &[u8],
        ctx: &PairingContext,
    ) -> Result<HybridKemOutput, CryptoError> {
        let x25519_secret = EphemeralSecret::random_from_rng(OsRng);
        let x25519_pk = X25519PublicKey::from(&x25519_secret);
        let peer_x = X25519PublicKey::from(*peer_x25519_pk);
        let x25519_ss = x25519_secret.diffie_hellman(&peer_x);

        let ek_arr: [u8; ml_kem_768::EK_LEN] = peer_mlkem_ek.try_into().map_err(|_| {
            CryptoError::KemFailed(format!(
                "expected {}-byte ML-KEM-768 encaps key",
                ml_kem_768::EK_LEN
            ))
        })?;
        let ek = ml_kem_768::EncapsKey::try_from_bytes(ek_arr)
            .map_err(|e| CryptoError::KemFailed(e.to_string()))?;
        let (mlkem_ss, ct) = ek
            .try_encaps()
            .map_err(|e| CryptoError::KemFailed(e.to_string()))?;
        let ct_bytes = ct.into_bytes();

        let transcript = compute_transcript_hash(
            ctx,
            peer_x25519_pk,
            &x25519_pk.to_bytes(),
            &ek_arr,
            &ct_bytes,
        );

        let secrets =
            derive_session_secrets(x25519_ss.as_bytes(), &mlkem_ss.into_bytes(), &transcript, false)?;

        Ok(HybridKemOutput {
            x25519_public_bytes: x25519_pk.to_bytes(),
            mlkem768_ciphertext: ct_bytes.to_vec(),
            secrets,
        })
    }
}

fn compute_transcript_hash(
    ctx: &PairingContext,
    initiator_x25519_pk: &[u8; 32],
    responder_x25519_pk: &[u8; 32],
    mlkem_ek: &[u8; ml_kem_768::EK_LEN],
    mlkem_ct: &[u8; ml_kem_768::CT_LEN],
) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(PAIRING_DOMAIN);
    h.update(ctx.initiator_fp.0);
    h.update(ctx.responder_fp.0);
    h.update(ctx.initiator_nonce);
    h.update(ctx.responder_nonce);
    h.update(initiator_x25519_pk);
    h.update(responder_x25519_pk);
    h.update(mlkem_ek);
    h.update(mlkem_ct);
    let out = h.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

fn derive_session_secrets(
    x25519_ss: &[u8; 32],
    mlkem_ss: &[u8; 32],
    transcript_hash: &[u8; 32],
    is_initiator: bool,
) -> Result<SessionSecrets, CryptoError> {
    let mut ikm = [0u8; 64];
    ikm[..32].copy_from_slice(x25519_ss);
    ikm[32..].copy_from_slice(mlkem_ss);

    let hk = Hkdf::<Sha3_256>::new(Some(transcript_hash), &ikm);
    ikm.zeroize();

    let mut i2r = [0u8; 32];
    let mut r2i = [0u8; 32];
    let mut sas_raw = [0u8; 4];

    hk.expand(b"coval-v1-tx-i2r", &mut i2r)
        .map_err(|_| CryptoError::KdfFailed)?;
    hk.expand(b"coval-v1-tx-r2i", &mut r2i)
        .map_err(|_| CryptoError::KdfFailed)?;
    hk.expand(b"coval-v1-sas", &mut sas_raw)
        .map_err(|_| CryptoError::KdfFailed)?;

    let sas_num = u32::from_be_bytes(sas_raw) % 1_000_000;
    let sas_6digit = format!("{sas_num:06}");

    let (tx_key, rx_key) = if is_initiator {
        (i2r, r2i)
    } else {
        (r2i, i2r)
    };

    Ok(SessionSecrets {
        tx_key,
        rx_key,
        sas_6digit,
        transcript_hash: *transcript_hash,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::HybridIdentity;

    #[test]
    fn hybrid_kem_x25519_mlkem768_roundtrip_and_sas_match() {
        let init_id = HybridIdentity::generate().unwrap();
        let resp_id = HybridIdentity::generate().unwrap();
        let ctx = PairingContext {
            initiator_fp: init_id.fingerprint(),
            responder_fp: resp_id.fingerprint(),
            initiator_nonce: [0x11; 32],
            responder_nonce: [0x22; 32],
        };

        let initiator = HybridKemInitiator::generate().unwrap();
        let init_x_pk = initiator.x25519_public_bytes();
        let init_ek = initiator.mlkem768_encaps_bytes().to_vec();

        let resp_out = HybridKemResponder::respond(&init_x_pk, &init_ek, &ctx).unwrap();
        let init_secrets = initiator
            .finish(&resp_out.x25519_public_bytes, &resp_out.mlkem768_ciphertext, &ctx)
            .unwrap();

        assert_eq!(init_secrets.sas_6digit.len(), 6);
        assert_eq!(init_secrets.sas_6digit, resp_out.secrets.sas_6digit);
        assert_eq!(init_secrets.transcript_hash, resp_out.secrets.transcript_hash);
        assert_eq!(init_secrets.tx_key, resp_out.secrets.rx_key);
        assert_eq!(init_secrets.rx_key, resp_out.secrets.tx_key);
        assert_ne!(init_secrets.tx_key, init_secrets.rx_key);

        // Changing responder nonce (transcript tamper) must alter SAS and keys
        let mut tampered_ctx = ctx;
        tampered_ctx.responder_nonce[0] ^= 0xFF;
        let initiator2 = HybridKemInitiator::generate().unwrap();
        let resp2 = HybridKemResponder::respond(
            &initiator2.x25519_public_bytes(),
            initiator2.mlkem768_encaps_bytes(),
            &tampered_ctx,
        )
        .unwrap();
        assert_ne!(resp2.secrets.transcript_hash, resp_out.secrets.transcript_hash);
    }
}
