pub mod backend;
pub mod cache;
pub mod mount;
pub mod path;
pub mod webdav;

pub use backend::{ConflictPolicy, LocalRootVfs, VfsBackend, DEFAULT_CHUNK_BYTES};
pub use cache::{CacheStats, ReadAheadCache, VfsMetadataCache, DEFAULT_METADATA_TTL, READ_AHEAD_WINDOW_BYTES};
pub use mount::{MountBackendKind, MountOrchestrator, MountStatus, WinFspAdapter};
pub use path::{conflict_rename_path, guess_mime_type, normalize_vfs_path, parent_vfs_path};
pub use webdav::LoopbackWebDavServer;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum VfsError {
    #[error("path not found: {0}")]
    NotFound(String),
    #[error("path already exists: {0}")]
    AlreadyExists(String),
    #[error("write or rename conflict: {0}")]
    Conflict(String),
    #[error("invalid VFS path: {0}")]
    InvalidPath(String),
    #[error("permission denied: {0}")]
    PermissionDenied(String),
    #[error("VFS I/O error: {0}")]
    Io(#[from] std::io::Error),
}
