use crate::pairing::SessionSecrets;
use crate::CryptoError;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Initiator,
    Responder,
}

pub struct PqSessionCipher {
    tx: ChaCha20Poly1305,
    rx: ChaCha20Poly1305,
    tx_dir_byte: u8,
    rx_dir_byte: u8,
    tx_counter: u64,
    rx_highest: Option<u64>,
}

impl PqSessionCipher {
    pub fn from_secrets(secrets: &SessionSecrets, direction: Direction) -> Self {
        let (tx_dir_byte, rx_dir_byte) = match direction {
            Direction::Initiator => (0x01, 0x02),
            Direction::Responder => (0x02, 0x01),
        };
        Self {
            tx: ChaCha20Poly1305::new(Key::from_slice(&secrets.tx_key)),
            rx: ChaCha20Poly1305::new(Key::from_slice(&secrets.rx_key)),
            tx_dir_byte,
            rx_dir_byte,
            tx_counter: 0,
            rx_highest: None,
        }
    }

    pub fn encrypt(&mut self, aad: &[u8], plaintext: &[u8]) -> Result<(u64, Vec<u8>), CryptoError> {
        let seq = self.tx_counter;
        let next = self
            .tx_counter
            .checked_add(1)
            .ok_or(CryptoError::ReplayDetected { seq })?;
        self.tx_counter = next;

        let nonce = build_nonce(self.tx_dir_byte, seq);
        let ct = self
            .tx
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| CryptoError::AeadFailed)?;
        Ok((seq, ct))
    }

    pub fn decrypt(
        &mut self,
        seq: u64,
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        if let Some(prev) = self.rx_highest {
            if seq <= prev {
                return Err(CryptoError::ReplayDetected { seq });
            }
        }
        let nonce = build_nonce(self.rx_dir_byte, seq);
        let pt = self
            .rx
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|_| CryptoError::AeadFailed)?;
        self.rx_highest = Some(seq);
        Ok(pt)
    }
}

fn build_nonce(dir_byte: u8, seq: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[0] = dir_byte;
    nonce[4..12].copy_from_slice(&seq.to_be_bytes());
    nonce
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pairing::{HybridKemInitiator, HybridKemResponder, PairingContext};
    use crate::HybridIdentity;

    #[test]
    fn pq_session_cipher_encrypt_decrypt_and_replay_rejection() {
        let a = HybridIdentity::generate().unwrap();
        let b = HybridIdentity::generate().unwrap();
        let ctx = PairingContext {
            initiator_fp: a.fingerprint(),
            responder_fp: b.fingerprint(),
            initiator_nonce: [1; 32],
            responder_nonce: [2; 32],
        };
        let init = HybridKemInitiator::generate().unwrap();
        let resp = HybridKemResponder::respond(
            &init.x25519_public_bytes(),
            init.mlkem768_encaps_bytes(),
            &ctx,
        )
        .unwrap();
        let init_sec = init
            .finish(&resp.x25519_public_bytes, &resp.mlkem768_ciphertext, &ctx)
            .unwrap();

        let mut c_init = PqSessionCipher::from_secrets(&init_sec, Direction::Initiator);
        let mut c_resp = PqSessionCipher::from_secrets(&resp.secrets, Direction::Responder);

        let (seq, ct) = c_init.encrypt(b"ctrl-stream", b"clipboard:hello").unwrap();
        let pt = c_resp.decrypt(seq, b"ctrl-stream", &ct).unwrap();
        assert_eq!(pt, b"clipboard:hello");

        // Replay of the same seq MUST fail
        let replay = c_resp.decrypt(seq, b"ctrl-stream", &ct);
        assert!(matches!(replay, Err(CryptoError::ReplayDetected { .. })));

        // Wrong AAD MUST fail AEAD
        let (seq2, ct2) = c_init.encrypt(b"ctrl-stream", b"secret").unwrap();
        assert!(matches!(
            c_resp.decrypt(seq2, b"wrong-aad", &ct2),
            Err(CryptoError::AeadFailed)
        ));
    }
}
