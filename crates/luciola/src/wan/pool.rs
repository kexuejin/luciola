//! Multi-endpoint WAN signalling pool: loss-aware multi-sample scoring,
//! hysteresis pinning, and deterministic symmetric failover ordering.
//!
//! Because Luciola WAN rendezvous is symmetric (both peers must meet in the
//! same room on the same signalling server), [`deterministic_endpoint_order`]
//! rotates a shared endpoint list by a SHA-256 hash of `room` so both peers
//! try the exact same primary endpoint first and fail over in the exact same
//! order if that endpoint is unreachable.
//!
//! For deployments that actively probe candidate relays (e.g. choosing an
//! initial regional endpoint), [`score_probe_samples`], [`rank_probe_results`],
//! and [`should_migrate_idle`] provide 3-sample loss- and jitter-aware ranking
//! with hysteresis pinning to prevent oscillation.

use sha2::{Digest, Sha256};
use std::time::Duration;

/// Single-loss penalty added when 2 of 3 probes succeed.
pub const PROBE_SINGLE_LOSS_PENALTY: Duration = Duration::from_millis(100);
/// Severe-loss penalty added when <= 1 of >= 2 probes succeed.
pub const PROBE_SEVERE_LOSS_PENALTY: Duration = Duration::from_millis(1000);
/// Cold-start TCP+TLS RTT above which a mild SYN-retransmit penalty is added.
pub const PROBE_COLD_SPIKE_CUTOFF: Duration = Duration::from_millis(900);
/// Maximum penalty contributed by a slow cold-start handshake.
pub const PROBE_COLD_SPIKE_MAX_PENALTY: Duration = Duration::from_millis(200);
/// Ties within this margin respect the caller's original priority order.
pub const PROBE_TIE_MARGIN: Duration = Duration::from_millis(15);
/// Minimum absolute improvement required for idle migration (hysteresis).
pub const MIGRATE_MIN_IMPROVEMENT: Duration = Duration::from_millis(40);

/// Aggregated health probe result for one signalling/relay endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointProbeResult {
    /// Signalling endpoint URL (`wss://...`).
    pub endpoint: String,
    /// Loss- and jitter-adjusted effective score used for ranking.
    pub score: Duration,
    /// Raw median RTT across successful samples.
    pub median_rtt: Duration,
    /// Number of successful probes.
    pub successes: usize,
    /// Total probe attempts executed.
    pub attempts: usize,
    /// Whether at least one probe succeeded.
    pub ok: bool,
    /// Original priority index from configuration (lower = higher priority).
    pub priority_idx: usize,
}

impl EndpointProbeResult {
    /// Returns `true` if at least one probe attempt failed.
    pub fn had_loss(&self) -> bool {
        self.attempts > 0 && self.successes < self.attempts
    }

    /// Returns `true` if >= 50% of probes failed (<= 1 success out of >= 2 attempts).
    pub fn severe_loss(&self) -> bool {
        self.attempts >= 2 && self.successes <= 1
    }
}

/// Parse a single or comma-separated list of signalling endpoints, trimming
/// whitespace and deduplicating while preserving order.
pub fn parse_endpoint_list(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !out.iter().any(|existing: &String| existing == trimmed) {
            out.push(trimmed.to_string());
        }
    }
    out
}

/// Produce a deterministic, room-keyed failover order over `endpoints`.
///
/// Both peers with the same `endpoints` slice and `room` compute the exact
/// same order, so they attempt rendezvous on the same primary node and fail
/// over together if it is down.
pub fn deterministic_endpoint_order(endpoints: &[String], room: &str) -> Vec<String> {
    let mut deduped = Vec::with_capacity(endpoints.len());
    for ep in endpoints {
        let trimmed = ep.trim();
        if !trimmed.is_empty() && !deduped.iter().any(|e: &String| e == trimmed) {
            deduped.push(trimmed.to_string());
        }
    }
    if deduped.len() <= 1 {
        return deduped;
    }
    let digest = Sha256::digest(room.as_bytes());
    let start =
        u64::from_be_bytes(digest[..8].try_into().expect("8-byte prefix")) as usize % deduped.len();
    deduped.rotate_left(start);
    deduped
}

/// Turn raw multi-sample probe RTTs (typically 1 cold + 2 warm keep-alive
/// probes) into a loss- and jitter-adjusted effective score:
///
/// - `3/3 ok`: `25% warm_min + 75% warm_max` so retransmit spikes are penalized
///   instead of hidden by `min()`, plus a capped cold-start penalty above 900 ms.
/// - `2/3 ok`: adds `+100 ms` single-loss penalty.
/// - `1/3 ok` (>= 50% loss): adds `+1000 ms` severe-loss penalty.
pub fn score_probe_samples(rtts: &[Duration], cold_rtt: Duration, attempts: usize) -> Duration {
    if rtts.is_empty() {
        return Duration::ZERO;
    }
    let mut score = if rtts.len() >= 3 {
        let warm_min = rtts[1..].iter().copied().min().unwrap_or(rtts[1]);
        let warm_max = rtts[1..].iter().copied().max().unwrap_or(rtts[1]);
        let mut s = (warm_min + warm_max * 3) / 4;
        if cold_rtt > PROBE_COLD_SPIKE_CUTOFF {
            let extra =
                ((cold_rtt - PROBE_COLD_SPIKE_CUTOFF) / 4).min(PROBE_COLD_SPIKE_MAX_PENALTY);
            s += extra;
        }
        s
    } else if rtts.len() == 2 {
        let warm = rtts[1];
        let mut s = if warm > rtts[0] {
            (rtts[0] + warm * 3) / 4
        } else {
            warm
        };
        if rtts[0] > PROBE_COLD_SPIKE_CUTOFF {
            let extra = ((rtts[0] - PROBE_COLD_SPIKE_CUTOFF) / 4).min(PROBE_COLD_SPIKE_MAX_PENALTY);
            s += extra;
        }
        s
    } else {
        rtts[0]
    };

    let failures = attempts.saturating_sub(rtts.len());
    if failures >= 2 || (attempts >= 2 && rtts.len() == 1) {
        score += PROBE_SEVERE_LOSS_PENALTY;
    } else if failures == 1 {
        score += PROBE_SINGLE_LOSS_PENALTY;
    }

    score.max(Duration::from_millis(1))
}

/// Rank probed endpoints in place: reachable before unreachable, healthy
/// before severe-loss, lower effective score first, with a 15 ms tie margin
/// preserving configured priority order for the winning slot.
///
/// Sorting uses a strict total order (`(!ok, severe_loss, score, priority_idx)`)
/// to satisfy Rust's `Ord` contract, then promotes the highest-priority peer
/// within [`PROBE_TIE_MARGIN`] of the fastest healthy score to index 0.
pub fn rank_probe_results(results: &mut [EndpointProbeResult]) {
    results.sort_by(|a, b| {
        b.ok.cmp(&a.ok)
            .then_with(|| a.severe_loss().cmp(&b.severe_loss()))
            .then_with(|| a.score.cmp(&b.score))
            .then_with(|| a.priority_idx.cmp(&b.priority_idx))
    });
    if results.len() <= 1 || !results[0].ok || results[0].severe_loss() {
        return;
    }
    let cutoff = results[0].score.saturating_add(PROBE_TIE_MARGIN);
    let mut best_idx = 0;
    for (idx, item) in results.iter().enumerate().skip(1) {
        if !item.ok || item.severe_loss() || item.score > cutoff {
            break;
        }
        if item.priority_idx < results[best_idx].priority_idx {
            best_idx = idx;
        }
    }
    if best_idx != 0 {
        results.swap(0, best_idx);
    }
}

/// Hysteresis pinning policy for deciding whether an idle tunnel should migrate
/// from `cur` to `best`.
///
/// - Always escapes an unreachable or lossy `cur` when a zero-loss faster peer exists.
/// - When `degraded` (e.g. runtime ping > 450 ms), migrates if `best` beats `cur`
///   by at least 40 ms.
/// - Otherwise requires `best` to be both >= 25% faster and >= 40 ms lower to
///   avoid oscillating between nearby regions.
pub fn should_migrate_idle(
    cur: &EndpointProbeResult,
    best: &EndpointProbeResult,
    degraded: bool,
) -> bool {
    if !best.ok || best.endpoint == cur.endpoint {
        return false;
    }
    if !cur.ok {
        return true;
    }
    if cur.had_loss() && !best.had_loss() && best.score < cur.score {
        return true;
    }
    if degraded {
        return best.score.saturating_add(MIGRATE_MIN_IMPROVEMENT) < cur.score;
    }
    // Require >= 25% AND >= 40ms improvement during healthy steady state.
    let threshold = cur.score * 3 / 4;
    best.score <= threshold && best.score.saturating_add(MIGRATE_MIN_IMPROVEMENT) <= cur.score
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    #[test]
    fn parse_endpoint_list_trims_and_deduplicates() {
        let list =
            parse_endpoint_list(" wss://a.example/ws , wss://b.example/ws, , wss://a.example/ws ");
        assert_eq!(
            list,
            vec![
                "wss://a.example/ws".to_string(),
                "wss://b.example/ws".to_string()
            ]
        );
    }

    #[test]
    fn deterministic_order_is_symmetric_and_complete() {
        let eps = vec![
            "wss://jp.example/ws".to_string(),
            "wss://sg.example/ws".to_string(),
            "wss://us.example/ws".to_string(),
        ];
        let a = deterministic_endpoint_order(&eps, "00112233445566778899aabbccddeeff");
        let b = deterministic_endpoint_order(&eps, "00112233445566778899aabbccddeeff");
        assert_eq!(a, b);
        assert_eq!(a.len(), 3);
        for ep in &eps {
            assert!(a.contains(ep));
        }
    }

    #[test]
    fn loss_aware_scoring_penalizes_jitter_and_loss() {
        // Steady 40ms across 3 probes
        let steady = score_probe_samples(&[ms(80), ms(40), ms(40)], ms(80), 3);
        assert_eq!(steady, ms(40));

        // Spiky warm sample (40ms -> 200ms) gets 25% min + 75% max = 160ms
        let spiky = score_probe_samples(&[ms(80), ms(40), ms(200)], ms(80), 3);
        assert_eq!(spiky, ms(160));

        // 1 loss out of 3 adds +100ms penalty
        let one_loss = score_probe_samples(&[ms(80), ms(40)], ms(80), 3);
        assert_eq!(one_loss, ms(140));

        // Severe loss (1/3) adds +1000ms penalty
        let severe = score_probe_samples(&[ms(40)], ms(40), 3);
        assert_eq!(severe, ms(1040));
    }

    #[test]
    fn rank_and_hysteresis_prevent_flapping_but_escape_loss() {
        let healthy_p0 = EndpointProbeResult {
            endpoint: "wss://jp.example/ws".into(),
            score: ms(55),
            median_rtt: ms(55),
            successes: 3,
            attempts: 3,
            ok: true,
            priority_idx: 0,
        };
        let slightly_faster_p1 = EndpointProbeResult {
            endpoint: "wss://sg.example/ws".into(),
            score: ms(45), // within 15ms tie margin
            median_rtt: ms(45),
            successes: 3,
            attempts: 3,
            ok: true,
            priority_idx: 1,
        };
        let lossy_p2 = EndpointProbeResult {
            endpoint: "wss://lossy.example/ws".into(),
            score: ms(1040),
            median_rtt: ms(40),
            successes: 1,
            attempts: 3,
            ok: true,
            priority_idx: 2,
        };

        let mut ranked = vec![
            lossy_p2.clone(),
            slightly_faster_p1.clone(),
            healthy_p0.clone(),
        ];
        rank_probe_results(&mut ranked);
        // Priority 0 wins the 15ms tie; severe-loss node is last.
        assert_eq!(ranked[0].endpoint, "wss://jp.example/ws");
        assert_eq!(ranked[2].endpoint, "wss://lossy.example/ws");

        // Do not flap on a small 10ms difference.
        assert!(!should_migrate_idle(
            &healthy_p0,
            &slightly_faster_p1,
            false
        ));
        // Always escape a lossy current node to a healthy faster one.
        assert!(should_migrate_idle(&lossy_p2, &healthy_p0, false));
        // Escape a degraded node when alternative is > 40ms faster.
        let slow_degraded = EndpointProbeResult {
            score: ms(500),
            ..healthy_p0.clone()
        };
        assert!(should_migrate_idle(
            &slow_degraded,
            &slightly_faster_p1,
            true
        ));
    }
}
