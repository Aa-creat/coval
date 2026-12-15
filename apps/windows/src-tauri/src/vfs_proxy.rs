use coval_proto::{
    vfs_request::Op, VfsConflictPolicy, VfsEntry, VfsRequest, VfsResponse, VfsStatusCode,
};
use coval_transport::PeerHandle;
use coval_vfs::{CacheStats, ConflictPolicy, LocalRootVfs, VfsBackend, VfsError};
use std::sync::{Arc, RwLock};
use tokio::runtime::Handle;

/// Routes VFS operations to the connected Android peer over PQ QUIC when online,
/// falling back seamlessly to the local sandbox `LocalRootVfs` when offline.
pub struct SwitchableVfs {
    fallback: Arc<LocalRootVfs>,
    active_peer: Arc<RwLock<Option<PeerHandle>>>,
    rt_handle: Handle,
}

impl SwitchableVfs {
    pub fn new(fallback: Arc<LocalRootVfs>, rt_handle: Handle) -> Self {
        Self {
            fallback,
            active_peer: Arc::new(RwLock::new(None)),
            rt_handle,
        }
    }

    pub fn set_active_peer(&self, peer: Option<PeerHandle>) {
        if let Ok(mut guard) = self.active_peer.write() {
            *guard = peer;
        }
    }

    fn current_peer(&self) -> Option<PeerHandle> {
        self.active_peer.read().ok().and_then(|g| g.clone())
    }

    fn rpc(&self, peer: &PeerHandle, op: Op, path: &str) -> Result<VfsResponse, VfsError> {
        let req = VfsRequest {
            request_id: String::new(),
            op: op as i32,
            path: path.to_string(),
            dest_path: String::new(),
            offset: 0,
            length: 0,
            data: Vec::new(),
            truncate_after: false,
            expected_etag: String::new(),
            conflict_policy: VfsConflictPolicy::VfsConflictRename as i32,
            recursive: false,
        };
        self.rpc_full(peer, req)
    }

    fn rpc_full(&self, peer: &PeerHandle, req: VfsRequest) -> Result<VfsResponse, VfsError> {
        let resp = tokio::task::block_in_place(|| self.rt_handle.block_on(peer.request_vfs(req)))
            .map_err(|e| VfsError::Io(std::io::Error::other(e.to_string())))?;
        match VfsStatusCode::try_from(resp.status).unwrap_or(VfsStatusCode::VfsIoError) {
            VfsStatusCode::VfsOk => Ok(resp),
            VfsStatusCode::VfsNotFound => Err(VfsError::NotFound(resp.error_message)),
            VfsStatusCode::VfsAlreadyExists => Err(VfsError::AlreadyExists(resp.error_message)),
            VfsStatusCode::VfsConflict => Err(VfsError::Conflict(resp.error_message)),
            VfsStatusCode::VfsInvalidPath => Err(VfsError::InvalidPath(resp.error_message)),
            VfsStatusCode::VfsPermissionDenied => {
                Err(VfsError::PermissionDenied(resp.error_message))
            }
            VfsStatusCode::VfsIoError => Err(VfsError::Io(std::io::Error::other(resp.error_message))),
        }
    }
}

impl VfsBackend for SwitchableVfs {
    fn list_dir(&self, vfs_path: &str) -> Result<Vec<VfsEntry>, VfsError> {
        if let Some(peer) = self.current_peer() {
            return Ok(self.rpc(&peer, Op::VfsListDir, vfs_path)?.entries);
        }
        self.fallback.list_dir(vfs_path)
    }

    fn stat(&self, vfs_path: &str) -> Result<VfsEntry, VfsError> {
        if let Some(peer) = self.current_peer() {
            return self
                .rpc(&peer, Op::VfsStat, vfs_path)?
                .entry
                .ok_or_else(|| VfsError::NotFound(vfs_path.to_string()));
        }
        self.fallback.stat(vfs_path)
    }

    fn read_chunk(
        &self,
        vfs_path: &str,
        offset: u64,
        length: usize,
    ) -> Result<(Vec<u8>, bool), VfsError> {
        if let Some(peer) = self.current_peer() {
            let req = VfsRequest {
                request_id: String::new(),
                op: Op::VfsReadChunk as i32,
                path: vfs_path.to_string(),
                dest_path: String::new(),
                offset,
                length: length as u32,
                data: Vec::new(),
                truncate_after: false,
                expected_etag: String::new(),
                conflict_policy: VfsConflictPolicy::VfsConflictRename as i32,
                recursive: false,
            };
            let resp = self.rpc_full(&peer, req)?;
            return Ok((resp.data, resp.eof));
        }
        self.fallback.read_chunk(vfs_path, offset, length)
    }

    fn read_all(&self, vfs_path: &str) -> Result<Vec<u8>, VfsError> {
        if let Some(peer) = self.current_peer() {
            let mut out = Vec::new();
            let mut offset = 0u64;
            loop {
                let (chunk, eof) = self.read_chunk(vfs_path, offset, 64 * 1024)?;
                offset += chunk.len() as u64;
                out.extend_from_slice(&chunk);
                if eof || chunk.is_empty() {
                    break;
                }
            }
            return Ok(out);
        }
        self.fallback.read_all(vfs_path)
    }

    fn write_chunk(
        &self,
        vfs_path: &str,
        offset: u64,
        data: &[u8],
        truncate_after: bool,
        expected_etag: Option<&str>,
        policy: ConflictPolicy,
    ) -> Result<(VfsEntry, String), VfsError> {
        if let Some(peer) = self.current_peer() {
            let req = VfsRequest {
                request_id: String::new(),
                op: Op::VfsWriteChunk as i32,
                path: vfs_path.to_string(),
                dest_path: String::new(),
                offset,
                length: data.len() as u32,
                data: data.to_vec(),
                truncate_after,
                expected_etag: expected_etag.unwrap_or_default().to_string(),
                conflict_policy: match policy {
                    ConflictPolicy::Fail => VfsConflictPolicy::VfsConflictFail as i32,
                    ConflictPolicy::Rename => VfsConflictPolicy::VfsConflictRename as i32,
                    ConflictPolicy::Overwrite => VfsConflictPolicy::VfsConflictOverwrite as i32,
                },
                recursive: false,
            };
            let resp = self.rpc_full(&peer, req)?;
            let entry = resp
                .entry
                .ok_or_else(|| VfsError::Io(std::io::Error::other("missing entry in VFS write")))?;
            let resolved = if resp.resolved_path.is_empty() {
                entry.path.clone()
            } else {
                resp.resolved_path
            };
            return Ok((entry, resolved));
        }
        self.fallback
            .write_chunk(vfs_path, offset, data, truncate_after, expected_etag, policy)
    }

    fn create_dir(&self, vfs_path: &str) -> Result<VfsEntry, VfsError> {
        if let Some(peer) = self.current_peer() {
            return self
                .rpc(&peer, Op::VfsCreateDir, vfs_path)?
                .entry
                .ok_or_else(|| VfsError::Io(std::io::Error::other("missing entry in create_dir")));
        }
        self.fallback.create_dir(vfs_path)
    }

    fn rename(
        &self,
        from_path: &str,
        to_path: &str,
        policy: ConflictPolicy,
    ) -> Result<(VfsEntry, String), VfsError> {
        if let Some(peer) = self.current_peer() {
            let req = VfsRequest {
                request_id: String::new(),
                op: Op::VfsRename as i32,
                path: from_path.to_string(),
                dest_path: to_path.to_string(),
                offset: 0,
                length: 0,
                data: Vec::new(),
                truncate_after: false,
                expected_etag: String::new(),
                conflict_policy: match policy {
                    ConflictPolicy::Fail => VfsConflictPolicy::VfsConflictFail as i32,
                    ConflictPolicy::Rename => VfsConflictPolicy::VfsConflictRename as i32,
                    ConflictPolicy::Overwrite => VfsConflictPolicy::VfsConflictOverwrite as i32,
                },
                recursive: false,
            };
            let resp = self.rpc_full(&peer, req)?;
            let entry = resp
                .entry
                .ok_or_else(|| VfsError::Io(std::io::Error::other("missing entry in rename")))?;
            let resolved = if resp.resolved_path.is_empty() {
                entry.path.clone()
            } else {
                resp.resolved_path
            };
            return Ok((entry, resolved));
        }
        self.fallback.rename(from_path, to_path, policy)
    }

    fn delete(&self, vfs_path: &str, recursive: bool) -> Result<(), VfsError> {
        if let Some(peer) = self.current_peer() {
            let req = VfsRequest {
                request_id: String::new(),
                op: Op::VfsDelete as i32,
                path: vfs_path.to_string(),
                dest_path: String::new(),
                offset: 0,
                length: 0,
                data: Vec::new(),
                truncate_after: false,
                expected_etag: String::new(),
                conflict_policy: VfsConflictPolicy::VfsConflictRename as i32,
                recursive,
            };
            self.rpc_full(&peer, req)?;
            return Ok(());
        }
        self.fallback.delete(vfs_path, recursive)
    }

    fn cache_stats(&self) -> CacheStats {
        self.fallback.cache_stats()
    }
}
