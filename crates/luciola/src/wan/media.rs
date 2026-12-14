//! Low-latency unreliable media transport primitives and link-quality metrics.
//!
//! Video frames for remote desktop cannot share the reliable, strictly-ordered
//! ARQ window (`wan/arq.rs`) without causing head-of-line (HOL) blocking under
//! packet loss. This module provides:
//!
//! 1. [`LinkMetrics`] and [`LinkMetricsTracker`]: a lightweight, lock-minimal
//!    snapshot of RTT, jitter, packet loss, estimated send bandwidth, active
//!    path kind, and outbound media queue depth for upper-layer bitrate control.
//! 2. [`MediaDatagramQueue`]: a bounded **Drop-Oldest** queue (with optional
//!    pre-keyframe eviction) used on WSS/TCP relay fallback and LAN sessions so
//!    stale video frames never accumulate latency.
//! 3. [`MediaCipher`] and [`UnreliableMediaPacket`]: AEAD-encrypted (AES-256-GCM)
//!    unreliable media packets (`KIND_MEDIA`) that bypass ARQ retransmission and
//!    the ordered receive window on direct UDP paths.

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU16, AtomicU32, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::Notify;
use zeroize::Zeroize;

/// Active transport path classification exposed in [`LinkMetrics`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum LinkPathKind {
    /// Direct local-area network connection.
    #[default]
    LanDirect = 0,
    /// Direct WAN UDP hole-punched connection.
    WanDirect = 1,
    /// WAN connection forwarded through a WSS/TCP relay.
    WanRelay = 2,
}

impl LinkPathKind {
    fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::WanDirect,
            2 => Self::WanRelay,
            _ => Self::LanDirect,
        }
    }
}

/// Read-only link quality snapshot for adaptive media encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkMetrics {
    /// Smoothed round-trip time in milliseconds.
    pub rtt_ms: u32,
    /// Estimated inter-arrival / RTT jitter in milliseconds.
    pub jitter_ms: u32,
    /// Packet loss ratio in permille (`0..=1000`, where `50` = 5.0%).
    pub loss_permille: u16,
    /// Estimated available send bandwidth in bits per second.
    pub estimated_bps: u64,
    /// Active transport path class (`LanDirect`, `WanDirect`, or `WanRelay`).
    pub path_kind: LinkPathKind,
    /// Current number of media datagrams waiting in the outbound queue.
    pub media_queue_depth: u32,
}

impl Default for LinkMetrics {
    fn default() -> Self {
        Self {
            rtt_ms: 0,
            jitter_ms: 0,
            loss_permille: 0,
            estimated_bps: 10_000_000,
            path_kind: LinkPathKind::LanDirect,
            media_queue_depth: 0,
        }
    }
}

/// Thread-safe live tracker backing [`LinkMetrics`] snapshots.
#[derive(Debug)]
pub struct LinkMetricsTracker {
    rtt_ms: AtomicU32,
    jitter_ms: AtomicU32,
    loss_permille: AtomicU16,
    estimated_bps: AtomicU64,
    path_kind: AtomicU8,
    media_queue_depth: AtomicU32,
}

impl Default for LinkMetricsTracker {
    fn default() -> Self {
        Self::new(LinkPathKind::LanDirect)
    }
}

impl LinkMetricsTracker {
    /// Create a new tracker initialized for the given [`LinkPathKind`].
    pub fn new(path_kind: LinkPathKind) -> Self {
        let initial_bps = match path_kind {
            LinkPathKind::LanDirect => 50_000_000,
            LinkPathKind::WanDirect => 15_000_000,
            LinkPathKind::WanRelay => 4_000_000,
        };
        Self {
            rtt_ms: AtomicU32::new(0),
            jitter_ms: AtomicU32::new(0),
            loss_permille: AtomicU16::new(0),
            estimated_bps: AtomicU64::new(initial_bps),
            path_kind: AtomicU8::new(path_kind as u8),
            media_queue_depth: AtomicU32::new(0),
        }
    }

    /// Record a new RTT sample (EWMA alpha = 1/4) and update jitter estimate.
    pub fn record_rtt_ms(&self, sample_ms: u32) {
        let prev = self.rtt_ms.load(Ordering::Relaxed);
        if prev == 0 {
            self.rtt_ms.store(sample_ms, Ordering::Relaxed);
            return;
        }
        let diff = sample_ms.abs_diff(prev);
        let prev_jitter = self.jitter_ms.load(Ordering::Relaxed);
        let next_jitter = (prev_jitter.saturating_mul(3).saturating_add(diff)) / 4;
        let next_rtt = (prev.saturating_mul(3).saturating_add(sample_ms)) / 4;
        self.rtt_ms.store(next_rtt, Ordering::Relaxed);
        self.jitter_ms.store(next_jitter, Ordering::Relaxed);
    }

    /// Update the observed packet loss ratio in permille (`0..=1000`).
    pub fn set_loss_permille(&self, permille: u16) {
        self.loss_permille
            .store(permille.min(1000), Ordering::Relaxed);
    }

    /// Update the estimated available send bandwidth in bits per second.
    pub fn set_estimated_bps(&self, bps: u64) {
        self.estimated_bps.store(bps, Ordering::Relaxed);
    }

    /// Update the active transport path classification.
    pub fn set_path_kind(&self, kind: LinkPathKind) {
        self.path_kind.store(kind as u8, Ordering::Relaxed);
    }

    /// Update the current outbound media queue depth.
    pub fn set_media_queue_depth(&self, depth: u32) {
        self.media_queue_depth.store(depth, Ordering::Relaxed);
    }

    /// Take a point-in-time [`LinkMetrics`] snapshot.
    pub fn snapshot(&self) -> LinkMetrics {
        LinkMetrics {
            rtt_ms: self.rtt_ms.load(Ordering::Relaxed),
            jitter_ms: self.jitter_ms.load(Ordering::Relaxed),
            loss_permille: self.loss_permille.load(Ordering::Relaxed),
            estimated_bps: self.estimated_bps.load(Ordering::Relaxed),
            path_kind: LinkPathKind::from_u8(self.path_kind.load(Ordering::Relaxed)),
            media_queue_depth: self.media_queue_depth.load(Ordering::Relaxed),
        }
    }
}

/// One queued unreliable media datagram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaDatagram {
    /// Monotonic media datagram sequence number.
    pub seq: u64,
    /// True when this datagram belongs to a keyframe (IDR) boundary.
    pub is_keyframe: bool,
    /// Opaque media payload (e.g., fragmented H.264/HEVC access unit).
    pub payload: Vec<u8>,
}

/// Bounded **Drop-Oldest** outbound queue for real-time media frames.
///
/// Guarantees that stale video frames never build up latency on congested
/// links or WSS/TCP relays. When `evict_on_keyframe` is enabled, pushing a
/// keyframe datagram drops older non-keyframe packets still waiting in the queue.
#[derive(Clone)]
pub struct MediaDatagramQueue {
    inner: Arc<MediaQueueInner>,
}

struct MediaQueueInner {
    capacity: usize,
    evict_on_keyframe: bool,
    queue: Mutex<VecDeque<MediaDatagram>>,
    notify: Notify,
    dropped: AtomicU64,
    next_seq: AtomicU64,
    metrics: Option<Arc<LinkMetricsTracker>>,
}

impl MediaDatagramQueue {
    /// Create a bounded Drop-Oldest media queue.
    pub fn new(
        capacity: usize,
        evict_on_keyframe: bool,
        metrics: Option<Arc<LinkMetricsTracker>>,
    ) -> Self {
        Self {
            inner: Arc::new(MediaQueueInner {
                capacity: capacity.max(1),
                evict_on_keyframe,
                queue: Mutex::new(VecDeque::with_capacity(capacity.max(1))),
                notify: Notify::new(),
                dropped: AtomicU64::new(0),
                next_seq: AtomicU64::new(1),
                metrics,
            }),
        }
    }

    /// Enqueue a media datagram, dropping the oldest entry (or stale inter-frames
    /// ahead of a new keyframe) if necessary. Returns the number of evicted items.
    pub fn push(&self, payload: Vec<u8>, is_keyframe: bool) -> usize {
        let seq = self.inner.next_seq.fetch_add(1, Ordering::Relaxed);
        let mut evicted = 0usize;
        {
            let mut q = self.inner.queue.lock().unwrap();
            if is_keyframe && self.inner.evict_on_keyframe {
                while let Some(front) = q.front() {
                    if !front.is_keyframe {
                        q.pop_front();
                        evicted += 1;
                    } else {
                        break;
                    }
                }
            }
            while q.len() >= self.inner.capacity {
                q.pop_front();
                evicted += 1;
            }
            q.push_back(MediaDatagram {
                seq,
                is_keyframe,
                payload,
            });
            if let Some(m) = &self.inner.metrics {
                m.set_media_queue_depth(q.len() as u32);
            }
        }
        if evicted > 0 {
            self.inner
                .dropped
                .fetch_add(evicted as u64, Ordering::Relaxed);
        }
        self.inner.notify.notify_one();
        evicted
    }

    /// Try to pop the oldest queued datagram without blocking.
    pub fn try_pop(&self) -> Option<MediaDatagram> {
        let mut q = self.inner.queue.lock().unwrap();
        let item = q.pop_front();
        if let Some(m) = &self.inner.metrics {
            m.set_media_queue_depth(q.len() as u32);
        }
        item
    }

    /// Wait until a media datagram is available and pop it.
    pub async fn pop(&self) -> MediaDatagram {
        loop {
            let notified = self.inner.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(item) = self.try_pop() {
                return item;
            }
            notified.await;
        }
    }

    /// Current number of queued datagrams.
    pub fn len(&self) -> usize {
        self.inner.queue.lock().unwrap().len()
    }

    /// True when no datagrams are queued.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Total number of datagrams dropped due to congestion or keyframe eviction.
    pub fn dropped_total(&self) -> u64 {
        self.inner.dropped.load(Ordering::Relaxed)
    }
}

/// Stateless-nonce AEAD cipher for unreliable UDP `KIND_MEDIA` datagrams.
///
/// Unlike ordered stream ciphers that reject out-of-order packets, each media
/// datagram derives its unique 96-bit AES-256-GCM nonce from `(direction, seq)`,
/// allowing out-of-order delivery and packet loss without breaking decryption.
pub struct MediaCipher {
    key: [u8; 32],
    send_dir: u8,
    recv_dir: u8,
    send_seq: AtomicU64,
}

impl Drop for MediaCipher {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl MediaCipher {
    /// Create a media cipher with explicit direction tags (initiator = `0x01`, responder = `0x02`).
    pub fn new(key: [u8; 32], is_initiator: bool) -> Self {
        let (send_dir, recv_dir) = if is_initiator {
            (0x01, 0x02)
        } else {
            (0x02, 0x01)
        };
        Self {
            key,
            send_dir,
            recv_dir,
            send_seq: AtomicU64::new(1),
        }
    }

    fn nonce_for(dir: u8, seq: u64) -> [u8; 12] {
        let mut n = [0u8; 12];
        n[0] = dir;
        n[4..12].copy_from_slice(&seq.to_be_bytes());
        n
    }

    /// Seal a media payload with a fresh monotonic sequence number.
    /// Returns `(seq, ciphertext)`.
    pub fn seal(&self, plaintext: &[u8]) -> Result<(u64, Vec<u8>), &'static str> {
        let seq = self.send_seq.fetch_add(1, Ordering::Relaxed);
        let cipher = Aes256Gcm::new_from_slice(&self.key).map_err(|_| "invalid key")?;
        let nonce_bytes = Self::nonce_for(self.send_dir, seq);
        let ct = cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), plaintext)
            .map_err(|_| "aead encrypt failed")?;
        Ok((seq, ct))
    }

    /// Open a received media datagram identified by its wire `seq`.
    pub fn open(&self, seq: u64, ciphertext: &[u8]) -> Result<Vec<u8>, &'static str> {
        let cipher = Aes256Gcm::new_from_slice(&self.key).map_err(|_| "invalid key")?;
        let nonce_bytes = Self::nonce_for(self.recv_dir, seq);
        cipher
            .decrypt(Nonce::from_slice(&nonce_bytes), ciphertext)
            .map_err(|_| "aead decrypt failed")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drop_oldest_queue_evicts_stale_frames_and_updates_metrics() {
        let metrics = Arc::new(LinkMetricsTracker::new(LinkPathKind::WanRelay));
        let q = MediaDatagramQueue::new(3, true, Some(metrics.clone()));
        assert_eq!(q.push(vec![1], false), 0);
        assert_eq!(q.push(vec![2], false), 0);
        assert_eq!(q.push(vec![3], false), 0);
        assert_eq!(metrics.snapshot().media_queue_depth, 3);

        // Overflow drops oldest (payload [1]).
        assert_eq!(q.push(vec![4], false), 1);
        assert_eq!(q.dropped_total(), 1);
        assert_eq!(q.try_pop().unwrap().payload, vec![2]);

        // Keyframe evicts remaining stale inter-frames ([3], [4]).
        assert_eq!(q.push(vec![99], true), 2);
        assert_eq!(q.len(), 1);
        let kf = q.try_pop().unwrap();
        assert!(kf.is_keyframe);
        assert_eq!(kf.payload, vec![99]);
        assert_eq!(metrics.snapshot().media_queue_depth, 0);
    }

    #[test]
    fn media_cipher_handles_out_of_order_and_loss() {
        let key = [0x5Au8; 32];
        let a = MediaCipher::new(key, true);
        let b = MediaCipher::new(key, false);

        let (s1, c1) = a.seal(b"frame-1").unwrap();
        let (_s2, _c2) = a.seal(b"frame-2-lost").unwrap();
        let (s3, c3) = a.seal(b"frame-3").unwrap();

        // Receive 3 before 1 while 2 is lost: both decrypt cleanly.
        assert_eq!(b.open(s3, &c3).unwrap(), b"frame-3");
        assert_eq!(b.open(s1, &c1).unwrap(), b"frame-1");
        assert!(b.open(s3, &c1).is_err());
    }

    #[test]
    fn metrics_tracker_smooths_rtt_and_jitter() {
        let t = LinkMetricsTracker::new(LinkPathKind::WanDirect);
        t.record_rtt_ms(40);
        t.record_rtt_ms(60);
        t.set_loss_permille(50);
        t.set_estimated_bps(8_000_000);
        let snap = t.snapshot();
        assert_eq!(snap.path_kind, LinkPathKind::WanDirect);
        assert_eq!(snap.rtt_ms, 45);
        assert_eq!(snap.jitter_ms, 5);
        assert_eq!(snap.loss_permille, 50);
        assert_eq!(snap.estimated_bps, 8_000_000);
    }
}
