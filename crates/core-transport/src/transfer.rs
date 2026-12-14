use crate::auth::{read_envelope, write_envelope};
use crate::TransportError;
use coval_proto::{
    envelope::Payload, Envelope, FileTransferAck, FileTransferChunk, FileTransferOffer,
    PROTOCOL_VERSION,
};
use quinn::{Connection, RecvStream, SendStream};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Component, Path, PathBuf};
use tokio::io::AsyncWriteExt;

pub const CHUNK_SIZE: usize = 64 * 1024;

/// Strictly validates relative file transfer paths to block traversal (`..`), absolute paths,
/// Windows drive prefixes (`C:\`), backslashes pretending to traverse, and NUL bytes.
pub fn sanitize_relative_path(raw: &str) -> Result<PathBuf, TransportError> {
    if raw.is_empty() || raw.contains('\0') {
        return Err(TransportError::InvalidPath("empty or NUL path".into()));
    }
    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err(TransportError::InvalidPath(format!(
            "absolute path rejected: {raw}"
        )));
    }
    let normalized = raw.replace('\\', "/");
    let mut clean = PathBuf::new();
    for seg in normalized.split('/') {
        if seg.is_empty() || seg == "." {
            return Err(TransportError::InvalidPath(format!(
                "invalid path segment in: {raw}"
            )));
        }
        if seg == ".." || seg.contains(':') {
            return Err(TransportError::InvalidPath(format!(
                "traversal or drive prefix rejected: {raw}"
            )));
        }
        let p = Path::new(seg);
        match p.components().next() {
            Some(Component::Normal(_)) if p.components().count() == 1 => clean.push(seg),
            _ => {
                return Err(TransportError::InvalidPath(format!(
                    "non-normal path component rejected: {raw}"
                )))
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(TransportError::InvalidPath("empty sanitized path".into()));
    }
    Ok(clean)
}

pub async fn send_file_bytes_stream(
    conn: &Connection,
    transfer_id: &str,
    relative_path: &str,
    data: &[u8],
    is_share_hub: bool,
) -> Result<FileTransferAck, TransportError> {
    let clean_rel = sanitize_relative_path(relative_path)?;
    let sha = Sha256::digest(data).to_vec();

    let (mut send, mut recv) = conn.open_bi().await?;
    let offer = Envelope {
        protocol_version: PROTOCOL_VERSION,
        seq: 1,
        payload: Some(Payload::FileTransferOffer(FileTransferOffer {
            transfer_id: transfer_id.to_string(),
            relative_path: clean_rel.to_string_lossy().into_owned(),
            size_bytes: data.len() as u64,
            sha256: sha,
            chunk_size: CHUNK_SIZE as u32,
            is_share_hub,
        })),
    };
    write_envelope(&mut send, &offer).await?;

    let mut seq = 2u64;
    if data.is_empty() {
        let empty = Envelope {
            protocol_version: PROTOCOL_VERSION,
            seq,
            payload: Some(Payload::FileTransferChunk(FileTransferChunk {
                transfer_id: transfer_id.to_string(),
                offset: 0,
                data: Vec::new(),
                is_last: true,
            })),
        };
        write_envelope(&mut send, &empty).await?;
    } else {
        let total_chunks = data.len().div_ceil(CHUNK_SIZE);
        for (idx, slice) in data.chunks(CHUNK_SIZE).enumerate() {
            let chunk = Envelope {
                protocol_version: PROTOCOL_VERSION,
                seq,
                payload: Some(Payload::FileTransferChunk(FileTransferChunk {
                    transfer_id: transfer_id.to_string(),
                    offset: (idx * CHUNK_SIZE) as u64,
                    data: slice.to_vec(),
                    is_last: idx + 1 == total_chunks,
                })),
            };
            write_envelope(&mut send, &chunk).await?;
            seq += 1;
        }
    }
    send.finish()?;

    let ack_env = read_envelope(&mut recv).await?;
    match ack_env.payload {
        Some(Payload::FileTransferAck(ack)) => {
            if !ack.accepted {
                return Err(TransportError::IntegrityMismatch(ack.error_message));
            }
            Ok(ack)
        }
        _ => Err(TransportError::Protocol("expected FileTransferAck".into())),
    }
}

#[derive(Clone, Debug)]
pub struct ReceivedFile {
    pub transfer_id: String,
    pub relative_path: PathBuf,
    pub saved_path: PathBuf,
    pub size_bytes: u64,
    pub sha256: Vec<u8>,
    pub is_share_hub: bool,
}

pub async fn receive_file_stream(
    mut send: SendStream,
    mut recv: RecvStream,
    dest_root: &Path,
) -> Result<ReceivedFile, TransportError> {
    let offer_env = read_envelope(&mut recv).await?;
    let offer = match offer_env.payload {
        Some(Payload::FileTransferOffer(o)) => o,
        _ => {
            return Err(TransportError::Protocol(
                "expected FileTransferOffer on transfer stream".into(),
            ))
        }
    };

    let rel_path = match sanitize_relative_path(&offer.relative_path) {
        Ok(p) => p,
        Err(e) => {
            let _ = write_envelope(
                &mut send,
                &Envelope {
                    protocol_version: PROTOCOL_VERSION,
                    seq: 1,
                    payload: Some(Payload::FileTransferAck(FileTransferAck {
                        transfer_id: offer.transfer_id.clone(),
                        accepted: false,
                        verified_sha256: Vec::new(),
                        error_message: e.to_string(),
                    })),
                },
            )
            .await;
            let _ = send.finish();
            return Err(e);
        }
    };

    let target_path = dest_root.join(&rel_path);
    if let Some(parent) = target_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp_path = target_path.with_extension("coval.part");
    let mut file = tokio::fs::File::create(&tmp_path).await?;
    let mut hasher = Sha256::new();
    let mut received: u64 = 0;

    loop {
        let env = read_envelope(&mut recv).await?;
        match env.payload {
            Some(Payload::FileTransferChunk(chunk)) => {
                if chunk.transfer_id != offer.transfer_id {
                    let _ = tokio::fs::remove_file(&tmp_path).await;
                    return Err(TransportError::Protocol("mismatched transfer_id".into()));
                }
                if chunk.offset != received {
                    let _ = tokio::fs::remove_file(&tmp_path).await;
                    return Err(TransportError::Protocol(format!(
                        "chunk offset mismatch: expected {received}, got {}",
                        chunk.offset
                    )));
                }
                file.write_all(&chunk.data).await?;
                hasher.update(&chunk.data);
                received += chunk.data.len() as u64;
                if chunk.is_last {
                    break;
                }
            }
            _ => {
                let _ = tokio::fs::remove_file(&tmp_path).await;
                return Err(TransportError::Protocol(
                    "expected FileTransferChunk".into(),
                ));
            }
        }
    }
    file.flush().await?;
    drop(file);

    let computed = hasher.finalize().to_vec();
    if received != offer.size_bytes || computed != offer.sha256 {
        let _ = tokio::fs::remove_file(&tmp_path).await;
        let err_msg = format!(
            "integrity mismatch (size {received}/{}, digest match={})",
            offer.size_bytes,
            computed == offer.sha256
        );
        let _ = write_envelope(
            &mut send,
            &Envelope {
                protocol_version: PROTOCOL_VERSION,
                seq: 2,
                payload: Some(Payload::FileTransferAck(FileTransferAck {
                    transfer_id: offer.transfer_id,
                    accepted: false,
                    verified_sha256: computed,
                    error_message: err_msg.clone(),
                })),
            },
        )
        .await;
        let _ = send.finish();
        return Err(TransportError::IntegrityMismatch(err_msg));
    }

    tokio::fs::rename(&tmp_path, &target_path).await?;
    write_envelope(
        &mut send,
        &Envelope {
            protocol_version: PROTOCOL_VERSION,
            seq: 2,
            payload: Some(Payload::FileTransferAck(FileTransferAck {
                transfer_id: offer.transfer_id.clone(),
                accepted: true,
                verified_sha256: computed.clone(),
                error_message: String::new(),
            })),
        },
    )
    .await?;
    send.finish()?;

    Ok(ReceivedFile {
        transfer_id: offer.transfer_id,
        relative_path: rel_path,
        saved_path: target_path,
        size_bytes: received,
        sha256: computed,
        is_share_hub: offer.is_share_hub,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_relative_path_rejects_traversal_and_absolute() {
        assert!(sanitize_relative_path("photos/2026/img.jpg").is_ok());
        assert!(sanitize_relative_path("../evil.txt").is_err());
        assert!(sanitize_relative_path("foo/../../evil.txt").is_err());
        assert!(sanitize_relative_path("/etc/passwd").is_err());
        assert!(sanitize_relative_path("C:\\Windows\\System32\\cmd.exe").is_err());
        assert!(sanitize_relative_path("..\\evil.txt").is_err());
        assert!(sanitize_relative_path("").is_err());
        assert!(sanitize_relative_path("a\0b").is_err());
    }
}
