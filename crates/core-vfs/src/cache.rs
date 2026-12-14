use crate::path::parent_vfs_path;
use coval_proto::VfsEntry;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::time::{Duration, Instant};

pub const DEFAULT_METADATA_TTL: Duration = Duration::from_secs(5);
pub const READ_AHEAD_WINDOW_BYTES: usize = 128 * 1024;
const MAX_READ_AHEAD_FILES: usize = 8;

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CacheStats {
    pub metadata_hits: u64,
    pub metadata_misses: u64,
    pub read_ahead_hits: u64,
    pub read_ahead_misses: u64,
}

#[derive(Clone, Debug)]
struct TimedEntry<T> {
    value: T,
    inserted_at: Instant,
}

/// Short-TTL directory and stat metadata cache that eliminates repetitive stat/readdir
/// round-trips when Windows Explorer generates thumbnails or browses folders.
#[derive(Debug)]
pub struct VfsMetadataCache {
    ttl: Duration,
    dirs: HashMap<String, TimedEntry<Vec<VfsEntry>>>,
    stats: HashMap<String, TimedEntry<VfsEntry>>,
    hits: u64,
    misses: u64,
}

impl VfsMetadataCache {
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            dirs: HashMap::new(),
            stats: HashMap::new(),
            hits: 0,
            misses: 0,
        }
    }

    pub fn get_dir(&mut self, path: &str, now: Instant) -> Option<Vec<VfsEntry>> {
        if let Some(entry) = self
            .dirs
            .get(path)
            .filter(|e| now.duration_since(e.inserted_at) < self.ttl)
        {
            self.hits += 1;
            return Some(entry.value.clone());
        }
        self.dirs.remove(path);
        self.misses += 1;
        None
    }

    pub fn put_dir(&mut self, path: &str, entries: Vec<VfsEntry>, now: Instant) {
        for item in &entries {
            self.stats.insert(
                item.path.clone(),
                TimedEntry {
                    value: item.clone(),
                    inserted_at: now,
                },
            );
        }
        self.dirs.insert(
            path.to_string(),
            TimedEntry {
                value: entries,
                inserted_at: now,
            },
        );
    }

    pub fn get_stat(&mut self, path: &str, now: Instant) -> Option<VfsEntry> {
        if let Some(entry) = self
            .stats
            .get(path)
            .filter(|e| now.duration_since(e.inserted_at) < self.ttl)
        {
            self.hits += 1;
            return Some(entry.value.clone());
        }
        self.stats.remove(path);
        self.misses += 1;
        None
    }

    pub fn put_stat(&mut self, path: &str, entry: VfsEntry, now: Instant) {
        self.stats.insert(
            path.to_string(),
            TimedEntry {
                value: entry,
                inserted_at: now,
            },
        );
    }

    pub fn invalidate_path(&mut self, path: &str) {
        let parent = parent_vfs_path(path);
        self.dirs.remove(path);
        self.dirs.remove(&parent);
        self.stats.remove(path);

        let prefix = if path.is_empty() {
            String::new()
        } else {
            format!("{path}/")
        };
        if !prefix.is_empty() {
            self.dirs.retain(|k, _| !k.starts_with(&prefix));
            self.stats.retain(|k, _| !k.starts_with(&prefix));
        }
    }

    pub fn clear(&mut self) {
        self.dirs.clear();
        self.stats.clear();
    }

    pub fn counts(&self) -> (u64, u64) {
        (self.hits, self.misses)
    }
}

#[derive(Clone, Debug)]
struct CachedWindow {
    etag: String,
    start_offset: u64,
    data: Vec<u8>,
    eof: bool,
    last_used: Instant,
}

/// 128 KiB sequential read-ahead buffer keyed by normalized VFS path and ETag.
#[derive(Debug, Default)]
pub struct ReadAheadCache {
    windows: HashMap<String, CachedWindow>,
    hits: u64,
    misses: u64,
}

impl ReadAheadCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn read_slice(
        &mut self,
        path: &str,
        etag: &str,
        offset: u64,
        length: usize,
        now: Instant,
    ) -> Option<(Vec<u8>, bool)> {
        let win = self.windows.get_mut(path)?;
        if win.etag != etag {
            self.windows.remove(path);
            self.misses += 1;
            return None;
        }
        let win_end = win.start_offset + win.data.len() as u64;
        if offset < win.start_offset || offset > win_end {
            self.misses += 1;
            return None;
        }
        let rel_start = (offset - win.start_offset) as usize;
        let available = win.data.len().saturating_sub(rel_start);
        if available == 0 {
            if win.eof {
                win.last_used = now;
                self.hits += 1;
                return Some((Vec::new(), true));
            }
            self.misses += 1;
            return None;
        }
        if available >= length || win.eof {
            let take = available.min(length);
            let slice = win.data[rel_start..rel_start + take].to_vec();
            let eof = win.eof && (rel_start + take >= win.data.len());
            win.last_used = now;
            self.hits += 1;
            return Some((slice, eof));
        }
        self.misses += 1;
        None
    }

    pub fn insert_window(
        &mut self,
        path: &str,
        etag: String,
        start_offset: u64,
        data: Vec<u8>,
        eof: bool,
        now: Instant,
    ) {
        let evict_key = if self.windows.len() >= MAX_READ_AHEAD_FILES
            && !self.windows.contains_key(path)
        {
            self.windows
                .iter()
                .min_by_key(|(_, w)| w.last_used)
                .map(|(k, _)| k.clone())
        } else {
            None
        };
        if let Some(oldest_key) = evict_key {
            self.windows.remove(&oldest_key);
        }
        self.windows.insert(
            path.to_string(),
            CachedWindow {
                etag,
                start_offset,
                data,
                eof,
                last_used: now,
            },
        );
    }

    pub fn invalidate_path(&mut self, path: &str) {
        self.windows.remove(path);
        let prefix = if path.is_empty() {
            String::new()
        } else {
            format!("{path}/")
        };
        if !prefix.is_empty() {
            self.windows.retain(|k, _| !k.starts_with(&prefix));
        }
    }

    pub fn counts(&self) -> (u64, u64) {
        (self.hits, self.misses)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_cache_respects_ttl_and_invalidation() {
        let t0 = Instant::now();
        let mut cache = VfsMetadataCache::new(Duration::from_secs(5));
        assert!(cache.get_dir("DCIM", t0).is_none());

        let item = VfsEntry {
            path: "DCIM/shot.png".into(),
            name: "shot.png".into(),
            is_dir: false,
            size_bytes: 1200,
            modified_at_ms: 1000,
            mime_type: "image/png".into(),
            etag: "v1-1200-1000".into(),
        };
        cache.put_dir("DCIM", vec![item.clone()], t0);
        assert_eq!(cache.get_dir("DCIM", t0 + Duration::from_secs(2)).unwrap().len(), 1);
        assert_eq!(cache.get_stat("DCIM/shot.png", t0 + Duration::from_secs(2)).unwrap().name, "shot.png");

        cache.invalidate_path("DCIM/shot.png");
        assert!(cache.get_dir("DCIM", t0 + Duration::from_secs(3)).is_none());
        assert!(cache.get_stat("DCIM/shot.png", t0 + Duration::from_secs(3)).is_none());

        cache.put_stat("DCIM/shot.png", item, t0);
        assert!(cache.get_stat("DCIM/shot.png", t0 + Duration::from_secs(6)).is_none());
    }

    #[test]
    fn read_ahead_serves_sequential_slices_and_invalidates_on_etag_change() {
        let t0 = Instant::now();
        let mut ra = ReadAheadCache::new();
        let block: Vec<u8> = (0..READ_AHEAD_WINDOW_BYTES).map(|i| (i % 251) as u8).collect();
        ra.insert_window("video.mp4", "etag-1".into(), 0, block.clone(), false, t0);

        let (s1, eof1) = ra.read_slice("video.mp4", "etag-1", 0, 16 * 1024, t0).unwrap();
        assert_eq!(s1, block[0..16 * 1024]);
        assert!(!eof1);

        let (s2, _) = ra
            .read_slice("video.mp4", "etag-1", 16 * 1024, 32 * 1024, t0)
            .unwrap();
        assert_eq!(s2, block[16 * 1024..48 * 1024]);
        assert_eq!(ra.counts().0, 2);

        // Changed ETag must miss instead of serving stale bytes
        assert!(ra.read_slice("video.mp4", "etag-2", 0, 1024, t0).is_none());
    }
}
