use std::collections::HashMap;
use std::time::{Duration, Instant};

/// Suppresses cross-device clipboard echo loops by remembering recently observed or applied
/// SHA-256 content digests for a short TTL window.
#[derive(Debug)]
pub struct ClipboardDedupGuard {
    ttl: Duration,
    seen: HashMap<[u8; 32], Instant>,
}

impl ClipboardDedupGuard {
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            seen: HashMap::new(),
        }
    }

    pub fn should_apply_remote(&mut self, sha256: [u8; 32], now: Instant) -> bool {
        self.prune(now);
        if self
            .seen
            .get(&sha256)
            .is_some_and(|prev| now.duration_since(*prev) < self.ttl)
        {
            return false;
        }
        self.seen.insert(sha256, now);
        true
    }

    pub fn record_local_send(&mut self, sha256: [u8; 32], now: Instant) {
        self.prune(now);
        self.seen.insert(sha256, now);
    }

    fn prune(&mut self, now: Instant) {
        self.seen
            .retain(|_, ts| now.duration_since(*ts) < self.ttl);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dedup_suppresses_echo_within_ttl_and_expires() {
        let t0 = Instant::now();
        let mut guard = ClipboardDedupGuard::new(Duration::from_secs(5));
        let digest = [0xAA; 32];

        assert!(guard.should_apply_remote(digest, t0));
        assert!(!guard.should_apply_remote(digest, t0 + Duration::from_secs(2)));
        assert!(guard.should_apply_remote(digest, t0 + Duration::from_secs(6)));
    }
}
