//! Bounded sliding-window FIFO replay guard for stateless control/pairing frames.
//!
//! Ordered byte streams (`SecureStream`, WAN signalling) already enforce
//! strictly monotonic sequence numbers. For stateless or out-of-band endpoints
//! (pairing challenges, control RPCs), [`ReplayGuard`] enforces an absolute
//! timestamp acceptance window (`±5m` by default) plus bounded FIFO-pruned
//! deduplication over `(peer_id, req_id)` pairs.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Default allowed absolute clock skew between peer timestamp and local clock.
pub const DEFAULT_REPLAY_WINDOW: Duration = Duration::from_secs(5 * 60);
/// Default maximum tracked entries in the sliding replay cache.
pub const DEFAULT_REPLAY_MAX_ENTRIES: usize = 16_384;

/// Reason a request was rejected by [`ReplayGuard::check_at`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayReject {
    /// Request identifier length is outside `[8, 128]` characters.
    InvalidId,
    /// Timestamp is zero/negative or outside the allowed `±window` clock skew.
    ClockSkew,
    /// `(peer_id, req_id)` was already seen within the active TTL window.
    Replayed,
}

type ReplayKey = (String, String);

/// Bounded sliding-window FIFO replay deduplicator.
pub struct ReplayGuard {
    window: Duration,
    ttl: Duration,
    max_entries: usize,
    order: VecDeque<(ReplayKey, u64)>,
    index: HashMap<ReplayKey, u64>,
}

impl Default for ReplayGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplayGuard {
    /// Create a guard with defaults (`±5m` window, `10m` TTL, `16,384` max entries).
    pub fn new() -> Self {
        Self::with_options(DEFAULT_REPLAY_WINDOW, DEFAULT_REPLAY_MAX_ENTRIES)
    }

    /// Create a guard with explicit clock-skew window and maximum entry cap.
    pub fn with_options(window: Duration, max_entries: usize) -> Self {
        let window = if window.is_zero() {
            DEFAULT_REPLAY_WINDOW
        } else {
            window
        };
        let max_entries = max_entries.max(1);
        Self {
            window,
            ttl: window.saturating_mul(2),
            max_entries,
            order: VecDeque::new(),
            index: HashMap::with_capacity(256.min(max_entries)),
        }
    }

    /// Validate `(peer_id, req_id, ts_ms)` against the current wall clock.
    pub fn check(&mut self, peer_id: &str, req_id: &str, ts_ms: i64) -> Result<i64, ReplayReject> {
        let now_ms = i64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis(),
        )
        .unwrap_or(i64::MAX);
        self.check_at(peer_id, req_id, ts_ms, now_ms)
    }

    /// Deterministic validation at an explicit `now_ms` (Unix milliseconds).
    ///
    /// Returns `Ok(now_ms)` when accepted and atomically records `(peer_id, req_id)`.
    pub fn check_at(
        &mut self,
        peer_id: &str,
        req_id: &str,
        ts_ms: i64,
        now_ms: i64,
    ) -> Result<i64, ReplayReject> {
        let req_id = req_id.trim();
        if req_id.len() < 8 || req_id.len() > 128 {
            return Err(ReplayReject::InvalidId);
        }
        if ts_ms <= 0 || now_ms <= 0 {
            return Err(ReplayReject::ClockSkew);
        }
        let window_ms = i64::try_from(self.window.as_millis()).unwrap_or(i64::MAX);
        if now_ms.abs_diff(ts_ms) > window_ms as u64 {
            return Err(ReplayReject::ClockSkew);
        }

        let now_u64 = now_ms as u64;
        self.prune_expired(now_u64);

        let key: ReplayKey = (peer_id.trim().to_string(), req_id.to_string());
        if let Some(&expires_at) = self.index.get(&key) {
            if now_u64 < expires_at {
                return Err(ReplayReject::Replayed);
            }
            self.index.remove(&key);
        }

        while self.index.len() >= self.max_entries {
            if let Some((old_key, old_exp)) = self.order.pop_front() {
                if self.index.get(&old_key) == Some(&old_exp) {
                    self.index.remove(&old_key);
                }
            } else {
                break;
            }
        }

        let ttl_ms = u64::try_from(self.ttl.as_millis()).unwrap_or(u64::MAX);
        let expires_at = now_u64.saturating_add(ttl_ms);
        self.order.push_back((key.clone(), expires_at));
        self.index.insert(key, expires_at);
        Ok(now_ms)
    }

    /// Number of currently tracked non-expired entries.
    pub fn len(&self) -> usize {
        self.index.len()
    }

    /// Returns `true` if no entries are currently tracked.
    pub fn is_empty(&self) -> bool {
        self.index.is_empty()
    }

    fn prune_expired(&mut self, now_ms: u64) {
        // Fixed TTL means entries expire in strict FIFO order from the front.
        while let Some((_, exp)) = self.order.front() {
            if now_ms < *exp {
                break;
            }
            if let Some((key, exp)) = self.order.pop_front() {
                if self.index.get(&key) == Some(&exp) {
                    self.index.remove(&key);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_fresh_rejects_replay_and_clock_skew() {
        let mut guard = ReplayGuard::with_options(Duration::from_secs(60), 100);
        let now = 1_700_000_000_000i64;

        assert_eq!(guard.check_at("peer-a", "req-00000001", now, now), Ok(now));
        // Duplicate within TTL is rejected.
        assert_eq!(
            guard.check_at("peer-a", "req-00000001", now + 1000, now + 1000),
            Err(ReplayReject::Replayed)
        );
        // Different peer with same req_id is isolated.
        assert_eq!(guard.check_at("peer-b", "req-00000001", now, now), Ok(now));
        // Outside ±60s window is rejected.
        assert_eq!(
            guard.check_at("peer-a", "req-00000002", now - 61_000, now),
            Err(ReplayReject::ClockSkew)
        );
        // Short ID rejected.
        assert_eq!(
            guard.check_at("peer-a", "short", now, now),
            Err(ReplayReject::InvalidId)
        );
    }

    #[test]
    fn fifo_expiry_and_capacity_eviction_bound_memory() {
        let mut guard = ReplayGuard::with_options(Duration::from_secs(10), 2);
        let t0 = 1_700_000_000_000i64;

        assert!(guard.check_at("p", "req-00000001", t0, t0).is_ok());
        assert!(guard.check_at("p", "req-00000002", t0, t0).is_ok());
        assert_eq!(guard.len(), 2);

        // Third entry evicts oldest to respect max_entries=2.
        assert!(guard.check_at("p", "req-00000003", t0, t0).is_ok());
        assert_eq!(guard.len(), 2);

        // After TTL (20s), old entries are pruned on next check.
        let t1 = t0 + 25_000;
        assert!(guard.check_at("p", "req-00000004", t1, t1).is_ok());
        assert_eq!(guard.len(), 1);
    }
}
