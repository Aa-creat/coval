use crate::cache::{
    CacheStats, ReadAheadCache, VfsMetadataCache, DEFAULT_METADATA_TTL, READ_AHEAD_WINDOW_BYTES,
};
use crate::path::{
    conflict_rename_path, file_name_from_vfs_path, guess_mime_type, normalize_vfs_path,
};
use crate::VfsError;
use coval_proto::{
    vfs_request::Op, VfsConflictPolicy, VfsEntry, VfsRequest, VfsResponse, VfsStatusCode,
};
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const DEFAULT_CHUNK_BYTES: usize = 64 * 1024;

pub trait VfsBackend: Send + Sync {
    fn list_dir(&self, vfs_path: &str) -> Result<Vec<VfsEntry>, VfsError>;
    fn stat(&self, vfs_path: &str) -> Result<VfsEntry, VfsError>;
    fn read_chunk(&self, vfs_path: &str, offset: u64, length: usize) -> Result<(Vec<u8>, bool), VfsError>;
    fn read_all(&self, vfs_path: &str) -> Result<Vec<u8>, VfsError>;
    fn write_chunk(
        &self,
        vfs_path: &str,
        offset: u64,
        data: &[u8],
        truncate_after: bool,
        expected_etag: Option<&str>,
        policy: ConflictPolicy,
    ) -> Result<(VfsEntry, String), VfsError>;
    fn create_dir(&self, vfs_path: &str) -> Result<VfsEntry, VfsError>;
    fn rename(&self, from_path: &str, to_path: &str, policy: ConflictPolicy) -> Result<(VfsEntry, String), VfsError>;
    fn delete(&self, vfs_path: &str, recursive: bool) -> Result<(), VfsError>;
    fn cache_stats(&self) -> CacheStats;
}

impl VfsBackend for LocalRootVfs {
    fn list_dir(&self, vfs_path: &str) -> Result<Vec<VfsEntry>, VfsError> {
        LocalRootVfs::list_dir(self, vfs_path)
    }

    fn stat(&self, vfs_path: &str) -> Result<VfsEntry, VfsError> {
        LocalRootVfs::stat(self, vfs_path)
    }

    fn read_chunk(&self, vfs_path: &str, offset: u64, length: usize) -> Result<(Vec<u8>, bool), VfsError> {
        LocalRootVfs::read_chunk(self, vfs_path, offset, length)
    }

    fn read_all(&self, vfs_path: &str) -> Result<Vec<u8>, VfsError> {
        LocalRootVfs::read_all(self, vfs_path)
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
        LocalRootVfs::write_chunk(self, vfs_path, offset, data, truncate_after, expected_etag, policy)
    }

    fn create_dir(&self, vfs_path: &str) -> Result<VfsEntry, VfsError> {
        LocalRootVfs::create_dir(self, vfs_path)
    }

    fn rename(&self, from_path: &str, to_path: &str, policy: ConflictPolicy) -> Result<(VfsEntry, String), VfsError> {
        LocalRootVfs::rename(self, from_path, to_path, policy)
    }

    fn delete(&self, vfs_path: &str, recursive: bool) -> Result<(), VfsError> {
        LocalRootVfs::delete(self, vfs_path, recursive)
    }

    fn cache_stats(&self) -> CacheStats {
        LocalRootVfs::cache_stats(self)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConflictPolicy {
    Fail,
    Rename,
    Overwrite,
}

impl From<i32> for ConflictPolicy {
    fn from(value: i32) -> Self {
        match VfsConflictPolicy::try_from(value).unwrap_or(VfsConflictPolicy::VfsConflictFail) {
            VfsConflictPolicy::VfsConflictFail => Self::Fail,
            VfsConflictPolicy::VfsConflictRename => Self::Rename,
            VfsConflictPolicy::VfsConflictOverwrite => Self::Overwrite,
        }
    }
}

/// Sandboxed local-root Virtual File System implementing chunked random access,
/// 128 KiB sequential read-ahead, short-TTL metadata caching, and conflict-safe writes.
pub struct LocalRootVfs {
    root: PathBuf,
    meta_cache: Mutex<VfsMetadataCache>,
    read_ahead: Mutex<ReadAheadCache>,
}

impl LocalRootVfs {
    pub fn new(root: impl AsRef<Path>) -> Result<Self, VfsError> {
        Self::with_ttl(root, DEFAULT_METADATA_TTL)
    }

    pub fn with_ttl(root: impl AsRef<Path>, metadata_ttl: Duration) -> Result<Self, VfsError> {
        let root_path = root.as_ref().to_path_buf();
        fs::create_dir_all(&root_path)?;
        Ok(Self {
            root: root_path,
            meta_cache: Mutex::new(VfsMetadataCache::new(metadata_ttl)),
            read_ahead: Mutex::new(ReadAheadCache::new()),
        })
    }

    pub fn root_dir(&self) -> &Path {
        &self.root
    }

    pub fn cache_stats(&self) -> CacheStats {
        let (metadata_hits, metadata_misses) = self
            .meta_cache
            .lock()
            .map(|c| c.counts())
            .unwrap_or((0, 0));
        let (read_ahead_hits, read_ahead_misses) = self
            .read_ahead
            .lock()
            .map(|c| c.counts())
            .unwrap_or((0, 0));
        CacheStats {
            metadata_hits,
            metadata_misses,
            read_ahead_hits,
            read_ahead_misses,
        }
    }

    fn resolve_fs_path(&self, norm: &str) -> PathBuf {
        if norm.is_empty() {
            self.root.clone()
        } else {
            let mut p = self.root.clone();
            for seg in norm.split('/') {
                p.push(seg);
            }
            p
        }
    }

    fn build_entry(norm: &str, meta: &fs::Metadata) -> VfsEntry {
        let is_dir = meta.is_dir();
        let size_bytes = if is_dir { 0 } else { meta.len() };
        let modified_at_ms = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        let etag = format!("v1-{size_bytes}-{modified_at_ms}");
        VfsEntry {
            path: norm.to_string(),
            name: file_name_from_vfs_path(norm),
            is_dir,
            size_bytes,
            modified_at_ms,
            mime_type: guess_mime_type(norm, is_dir),
            etag,
        }
    }

    pub fn stat(&self, raw_path: &str) -> Result<VfsEntry, VfsError> {
        let norm = normalize_vfs_path(raw_path)?;
        let now = Instant::now();
        let cached = self
            .meta_cache
            .lock()
            .ok()
            .and_then(|mut cache| cache.get_stat(&norm, now));
        if let Some(hit) = cached {
            return Ok(hit);
        }
        let fs_path = self.resolve_fs_path(&norm);
        let meta = fs::metadata(&fs_path).map_err(|e| map_io_err(e, &norm))?;
        let entry = Self::build_entry(&norm, &meta);
        if let Ok(mut cache) = self.meta_cache.lock() {
            cache.put_stat(&norm, entry.clone(), now);
        }
        Ok(entry)
    }

    pub fn list_dir(&self, raw_path: &str) -> Result<Vec<VfsEntry>, VfsError> {
        let norm = normalize_vfs_path(raw_path)?;
        let now = Instant::now();
        let cached = self
            .meta_cache
            .lock()
            .ok()
            .and_then(|mut cache| cache.get_dir(&norm, now));
        if let Some(hit) = cached {
            return Ok(hit);
        }
        let fs_path = self.resolve_fs_path(&norm);
        let dir_meta = fs::metadata(&fs_path).map_err(|e| map_io_err(e, &norm))?;
        if !dir_meta.is_dir() {
            return Err(VfsError::InvalidPath(format!("'{norm}' is not a directory")));
        }

        let mut entries = Vec::new();
        for item in fs::read_dir(&fs_path)? {
            let item = item?;
            let name = item.file_name().to_string_lossy().into_owned();
            if name.ends_with(".coval-vfs.tmp") {
                continue;
            }
            let child_norm = if norm.is_empty() {
                name
            } else {
                format!("{norm}/{name}")
            };
            if let Ok(meta) = item.metadata() {
                entries.push(Self::build_entry(&child_norm, &meta));
            }
        }
        entries.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.name.cmp(&b.name)));

        if let Ok(mut cache) = self.meta_cache.lock() {
            cache.put_dir(&norm, entries.clone(), now);
        }
        Ok(entries)
    }

    pub fn read_chunk(
        &self,
        raw_path: &str,
        offset: u64,
        length: usize,
    ) -> Result<(Vec<u8>, bool), VfsError> {
        let norm = normalize_vfs_path(raw_path)?;
        let entry = self.stat(&norm)?;
        if entry.is_dir {
            return Err(VfsError::InvalidPath(format!("cannot read directory '{norm}'")));
        }
        let req_len = if length == 0 {
            DEFAULT_CHUNK_BYTES
        } else {
            length.min(4 * 1024 * 1024)
        };
        if offset >= entry.size_bytes {
            return Ok((Vec::new(), true));
        }

        let now = Instant::now();
        let cached = self
            .read_ahead
            .lock()
            .ok()
            .and_then(|mut ra| ra.read_slice(&norm, &entry.etag, offset, req_len, now));
        if let Some(hit) = cached {
            return Ok(hit);
        }

        let fs_path = self.resolve_fs_path(&norm);
        let mut file = fs::File::open(&fs_path).map_err(|e| map_io_err(e, &norm))?;
        file.seek(SeekFrom::Start(offset))?;

        let window_len = req_len.max(READ_AHEAD_WINDOW_BYTES);
        let mut buf = vec![0u8; window_len];
        let mut total_read = 0usize;
        while total_read < window_len {
            let n = file.read(&mut buf[total_read..])?;
            if n == 0 {
                break;
            }
            total_read += n;
        }
        buf.truncate(total_read);
        let window_eof = offset + total_read as u64 >= entry.size_bytes;

        let take = total_read.min(req_len);
        let result_slice = buf[..take].to_vec();
        let result_eof = offset + take as u64 >= entry.size_bytes;

        if let Ok(mut ra) = self.read_ahead.lock() {
            ra.insert_window(&norm, entry.etag, offset, buf, window_eof, now);
        }
        Ok((result_slice, result_eof))
    }

    pub fn read_all(&self, raw_path: &str) -> Result<Vec<u8>, VfsError> {
        let entry = self.stat(raw_path)?;
        if entry.is_dir {
            return Err(VfsError::InvalidPath(format!(
                "cannot read directory '{raw_path}'"
            )));
        }
        let mut out = Vec::with_capacity(entry.size_bytes as usize);
        let mut offset = 0u64;
        loop {
            let (chunk, eof) = self.read_chunk(raw_path, offset, DEFAULT_CHUNK_BYTES)?;
            offset += chunk.len() as u64;
            out.extend_from_slice(&chunk);
            if eof || chunk.is_empty() {
                break;
            }
        }
        Ok(out)
    }

    pub fn write_chunk(
        &self,
        raw_path: &str,
        offset: u64,
        data: &[u8],
        truncate: bool,
        expected_etag: Option<&str>,
        policy: ConflictPolicy,
    ) -> Result<(VfsEntry, String), VfsError> {
        let norm = normalize_vfs_path(raw_path)?;
        if norm.is_empty() {
            return Err(VfsError::InvalidPath("cannot write to root directory".into()));
        }

        let target_norm = self.resolve_conflict_target(&norm, expected_etag, policy)?;
        let fs_path = self.resolve_fs_path(&target_norm);
        if let Some(parent) = fs_path.parent() {
            fs::create_dir_all(parent)?;
        }

        if truncate && offset == 0 {
            let tmp_name = format!(
                "{}.{}.coval-vfs.tmp",
                fs_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("file"),
                now_nanos()
            );
            let tmp_path = fs_path.with_file_name(tmp_name);
            fs::write(&tmp_path, data)?;
            fs::rename(&tmp_path, &fs_path)?;
        } else {
            let mut file = OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(truncate)
                .open(&fs_path)?;
            file.seek(SeekFrom::Start(offset))?;
            file.write_all(data)?;
            file.flush()?;
        }

        self.invalidate(&norm);
        self.invalidate(&target_norm);
        let entry = self.stat(&target_norm)?;
        Ok((entry, target_norm))
    }

    pub fn create_dir(&self, raw_path: &str) -> Result<VfsEntry, VfsError> {
        let norm = normalize_vfs_path(raw_path)?;
        if norm.is_empty() {
            return self.stat("");
        }
        let fs_path = self.resolve_fs_path(&norm);
        if fs_path.exists() {
            return Err(VfsError::AlreadyExists(norm));
        }
        fs::create_dir_all(&fs_path)?;
        self.invalidate(&norm);
        self.stat(&norm)
    }

    pub fn delete(&self, raw_path: &str, recursive: bool) -> Result<(), VfsError> {
        let norm = normalize_vfs_path(raw_path)?;
        if norm.is_empty() {
            return Err(VfsError::PermissionDenied("cannot delete root directory".into()));
        }
        let fs_path = self.resolve_fs_path(&norm);
        let meta = fs::metadata(&fs_path).map_err(|e| map_io_err(e, &norm))?;
        if meta.is_dir() {
            if recursive {
                fs::remove_dir_all(&fs_path)?;
            } else {
                fs::remove_dir(&fs_path)?;
            }
        } else {
            fs::remove_file(&fs_path)?;
        }
        self.invalidate(&norm);
        Ok(())
    }

    pub fn rename(
        &self,
        raw_from: &str,
        raw_to: &str,
        policy: ConflictPolicy,
    ) -> Result<(VfsEntry, String), VfsError> {
        let from_norm = normalize_vfs_path(raw_from)?;
        let to_norm = normalize_vfs_path(raw_to)?;
        if from_norm.is_empty() || to_norm.is_empty() {
            return Err(VfsError::InvalidPath("cannot rename root directory".into()));
        }
        let from_fs = self.resolve_fs_path(&from_norm);
        if !from_fs.exists() {
            return Err(VfsError::NotFound(from_norm));
        }

        let resolved_to = if self.resolve_fs_path(&to_norm).exists() {
            match policy {
                ConflictPolicy::Fail => {
                    return Err(VfsError::Conflict(format!(
                        "destination already exists: {to_norm}"
                    )));
                }
                ConflictPolicy::Rename => self.find_free_conflict_name(&to_norm),
                ConflictPolicy::Overwrite => to_norm.clone(),
            }
        } else {
            to_norm.clone()
        };

        let to_fs = self.resolve_fs_path(&resolved_to);
        if let Some(parent) = to_fs.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::rename(&from_fs, &to_fs)?;
        self.invalidate(&from_norm);
        self.invalidate(&resolved_to);
        let entry = self.stat(&resolved_to)?;
        Ok((entry, resolved_to))
    }

    pub fn handle_rpc(&self, req: VfsRequest) -> VfsResponse {
        let request_id = req.request_id.clone();
        match req.op {
            Some(Op::ListDir(r)) => match self.list_dir(&r.path) {
                Ok(entries) => VfsResponse {
                    request_id,
                    status: VfsStatusCode::VfsOk as i32,
                    error_message: String::new(),
                    entries,
                    entry: None,
                    data: Vec::new(),
                    eof: true,
                    resolved_path: normalize_vfs_path(&r.path).unwrap_or_default(),
                },
                Err(e) => error_response(request_id, e),
            },
            Some(Op::Stat(r)) => match self.stat(&r.path) {
                Ok(entry) => VfsResponse {
                    request_id,
                    status: VfsStatusCode::VfsOk as i32,
                    error_message: String::new(),
                    entries: Vec::new(),
                    resolved_path: entry.path.clone(),
                    entry: Some(entry),
                    data: Vec::new(),
                    eof: true,
                },
                Err(e) => error_response(request_id, e),
            },
            Some(Op::ReadChunk(r)) => {
                match self.read_chunk(&r.path, r.offset, r.length as usize) {
                    Ok((data, eof)) => VfsResponse {
                        request_id,
                        status: VfsStatusCode::VfsOk as i32,
                        error_message: String::new(),
                        entries: Vec::new(),
                        entry: None,
                        data,
                        eof,
                        resolved_path: normalize_vfs_path(&r.path).unwrap_or_default(),
                    },
                    Err(e) => error_response(request_id, e),
                }
            }
            Some(Op::WriteChunk(r)) => {
                let expected = if r.expected_etag.is_empty() {
                    None
                } else {
                    Some(r.expected_etag.as_str())
                };
                match self.write_chunk(
                    &r.path,
                    r.offset,
                    &r.data,
                    r.truncate,
                    expected,
                    ConflictPolicy::from(r.conflict_policy),
                ) {
                    Ok((entry, resolved_path)) => VfsResponse {
                        request_id,
                        status: VfsStatusCode::VfsOk as i32,
                        error_message: String::new(),
                        entries: Vec::new(),
                        entry: Some(entry),
                        data: Vec::new(),
                        eof: true,
                        resolved_path,
                    },
                    Err(e) => error_response(request_id, e),
                }
            }
            Some(Op::CreateDir(r)) => match self.create_dir(&r.path) {
                Ok(entry) => VfsResponse {
                    request_id,
                    status: VfsStatusCode::VfsOk as i32,
                    error_message: String::new(),
                    entries: Vec::new(),
                    resolved_path: entry.path.clone(),
                    entry: Some(entry),
                    data: Vec::new(),
                    eof: true,
                },
                Err(e) => error_response(request_id, e),
            },
            Some(Op::Delete(r)) => match self.delete(&r.path, r.recursive) {
                Ok(()) => VfsResponse {
                    request_id,
                    status: VfsStatusCode::VfsOk as i32,
                    error_message: String::new(),
                    entries: Vec::new(),
                    entry: None,
                    data: Vec::new(),
                    eof: true,
                    resolved_path: normalize_vfs_path(&r.path).unwrap_or_default(),
                },
                Err(e) => error_response(request_id, e),
            },
            Some(Op::Rename(r)) => {
                match self.rename(&r.from_path, &r.to_path, ConflictPolicy::from(r.conflict_policy))
                {
                    Ok((entry, resolved_path)) => VfsResponse {
                        request_id,
                        status: VfsStatusCode::VfsOk as i32,
                        error_message: String::new(),
                        entries: Vec::new(),
                        entry: Some(entry),
                        data: Vec::new(),
                        eof: true,
                        resolved_path,
                    },
                    Err(e) => error_response(request_id, e),
                }
            }
            None => error_response(
                request_id,
                VfsError::InvalidPath("missing VfsRequest op".into()),
            ),
        }
    }

    fn resolve_conflict_target(
        &self,
        norm: &str,
        expected_etag: Option<&str>,
        policy: ConflictPolicy,
    ) -> Result<String, VfsError> {
        let fs_path = self.resolve_fs_path(norm);
        if !fs_path.exists() {
            return Ok(norm.to_string());
        }
        let current_etag = self.stat(norm).map(|e| e.etag).unwrap_or_default();
        let has_conflict = match expected_etag {
            Some(exp) => exp != current_etag,
            None => policy != ConflictPolicy::Overwrite,
        };
        if !has_conflict {
            return Ok(norm.to_string());
        }
        match policy {
            ConflictPolicy::Fail => Err(VfsError::Conflict(format!(
                "write conflict on '{norm}' (current etag={current_etag})"
            ))),
            ConflictPolicy::Rename => Ok(self.find_free_conflict_name(norm)),
            ConflictPolicy::Overwrite => Ok(norm.to_string()),
        }
    }

    fn find_free_conflict_name(&self, norm: &str) -> String {
        for attempt in 1..=999 {
            let candidate = conflict_rename_path(norm, attempt);
            if !self.resolve_fs_path(&candidate).exists() {
                return candidate;
            }
        }
        conflict_rename_path(norm, 1000)
    }

    fn invalidate(&self, norm: &str) {
        if let Ok(mut meta) = self.meta_cache.lock() {
            meta.invalidate_path(norm);
        }
        if let Ok(mut ra) = self.read_ahead.lock() {
            ra.invalidate_path(norm);
        }
    }
}

fn error_response(request_id: String, err: VfsError) -> VfsResponse {
    let status = match &err {
        VfsError::NotFound(_) => VfsStatusCode::VfsNotFound,
        VfsError::AlreadyExists(_) => VfsStatusCode::VfsAlreadyExists,
        VfsError::Conflict(_) => VfsStatusCode::VfsConflict,
        VfsError::InvalidPath(_) => VfsStatusCode::VfsInvalidPath,
        VfsError::PermissionDenied(_) => VfsStatusCode::VfsPermissionDenied,
        VfsError::Io(_) => VfsStatusCode::VfsIoError,
    };
    VfsResponse {
        request_id,
        status: status as i32,
        error_message: err.to_string(),
        entries: Vec::new(),
        entry: None,
        data: Vec::new(),
        eof: true,
        resolved_path: String::new(),
    }
}

fn map_io_err(err: std::io::Error, path: &str) -> VfsError {
    match err.kind() {
        std::io::ErrorKind::NotFound => VfsError::NotFound(path.to_string()),
        std::io::ErrorKind::PermissionDenied => VfsError::PermissionDenied(path.to_string()),
        _ => VfsError::Io(err),
    }
}

fn now_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use coval_proto::{VfsListDirRequest, VfsWriteChunkRequest};

    fn temp_root(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "coval-vfs-{tag}-{}-{}",
            std::process::id(),
            now_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn chunked_read_ahead_and_conflict_safe_writes() {
        let root = temp_root("rw");
        let vfs = LocalRootVfs::new(&root).unwrap();

        let payload: Vec<u8> = (0..(200 * 1024)).map(|i| (i % 251) as u8).collect();
        let (entry, resolved) = vfs
            .write_chunk(
                "DCIM/sample.bin",
                0,
                &payload,
                true,
                None,
                ConflictPolicy::Overwrite,
            )
            .unwrap();
        assert_eq!(resolved, "DCIM/sample.bin");
        assert_eq!(entry.size_bytes, payload.len() as u64);

        // First read populates 128 KiB read-ahead window; second sequential read hits cache.
        let (c1, eof1) = vfs.read_chunk("DCIM/sample.bin", 0, 32 * 1024).unwrap();
        assert_eq!(c1, payload[0..32 * 1024]);
        assert!(!eof1);
        let (c2, _) = vfs
            .read_chunk("DCIM/sample.bin", 32 * 1024, 32 * 1024)
            .unwrap();
        assert_eq!(c2, payload[32 * 1024..64 * 1024]);
        assert!(vfs.cache_stats().read_ahead_hits >= 1);

        // Stale ETag with Fail policy must reject
        let err = vfs.write_chunk(
            "DCIM/sample.bin",
            0,
            b"new",
            true,
            Some("stale-etag"),
            ConflictPolicy::Fail,
        );
        assert!(matches!(err, Err(VfsError::Conflict(_))));

        // Stale ETag with Rename policy writes a conflict copy without overwriting original
        let (_, conflict_path) = vfs
            .write_chunk(
                "DCIM/sample.bin",
                0,
                b"conflict-safe",
                true,
                Some("stale-etag"),
                ConflictPolicy::Rename,
            )
            .unwrap();
        assert_eq!(conflict_path, "DCIM/sample (conflict 1).bin");
        assert_eq!(vfs.read_all(&conflict_path).unwrap(), b"conflict-safe");
        assert_eq!(vfs.read_all("DCIM/sample.bin").unwrap().len(), payload.len());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rpc_dispatcher_roundtrips_write_and_list() {
        let root = temp_root("rpc");
        let vfs = LocalRootVfs::new(&root).unwrap();

        let write_resp = vfs.handle_rpc(VfsRequest {
            request_id: "r1".into(),
            op: Some(Op::WriteChunk(VfsWriteChunkRequest {
                path: "Notes/todo.md".into(),
                offset: 0,
                data: b"# Coval Phase 2".to_vec(),
                truncate: true,
                expected_etag: String::new(),
                conflict_policy: VfsConflictPolicy::VfsConflictOverwrite as i32,
            })),
        });
        assert_eq!(write_resp.status, VfsStatusCode::VfsOk as i32);

        let list_resp = vfs.handle_rpc(VfsRequest {
            request_id: "r2".into(),
            op: Some(Op::ListDir(VfsListDirRequest {
                path: "Notes".into(),
            })),
        });
        assert_eq!(list_resp.status, VfsStatusCode::VfsOk as i32);
        assert_eq!(list_resp.entries.len(), 1);
        assert_eq!(list_resp.entries[0].name, "todo.md");

        let _ = fs::remove_dir_all(&root);
    }
}
