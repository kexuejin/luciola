//! OS sleep/wake clock-jump detection for fast half-open tunnel recovery.
//!
//! Comparing wall-clock (`SystemTime`) and monotonic (`Instant`) elapsed time
//! between lightweight ticks detects OS suspend/resume across platforms:
//! macOS and Linux pause the monotonic clock during sleep while wall clock
//! jumps forward, whereas some Windows sleep states advance both. Taking
//! `max(wall_gap, mono_gap)` catches both while ignoring backward NTP clock
//! adjustments.

use std::time::{Duration, Instant, SystemTime};

/// Lightweight tick cadence for checking sleep/wake clock jumps.
pub(crate) const WAKE_CHECK_INTERVAL: Duration = Duration::from_secs(5);
/// Forward jump beyond `WAKE_CHECK_INTERVAL` that signals an OS sleep/wake.
pub(crate) const WAKE_JUMP_THRESHOLD: Duration = Duration::from_secs(25);
/// Fast Ping/Pong probe window right after wake before declaring a tunnel dead.
pub(crate) const WAKE_PROBE_TIMEOUT: Duration = Duration::from_secs(4);
/// Periodic WebSocket Ping cadence (well below Cloudflare's 100s idle timeout).
pub(crate) const WS_PING_INTERVAL: Duration = Duration::from_secs(25);

/// Tracks successive wall-clock and monotonic timestamps to detect OS sleep/wake.
pub(crate) struct SleepWakeDetector {
    last_wall: SystemTime,
    last_mono: Instant,
    tick_interval: Duration,
    jump_threshold: Duration,
}

impl SleepWakeDetector {
    /// Create a detector using the default 5s tick / 25s jump threshold.
    pub(crate) fn new() -> Self {
        Self::with_params(
            SystemTime::now(),
            Instant::now(),
            WAKE_CHECK_INTERVAL,
            WAKE_JUMP_THRESHOLD,
        )
    }

    /// Create a detector with explicit initial timestamps and thresholds (for tests).
    pub(crate) fn with_params(
        initial_wall: SystemTime,
        initial_mono: Instant,
        tick_interval: Duration,
        jump_threshold: Duration,
    ) -> Self {
        Self {
            last_wall: initial_wall,
            last_mono: initial_mono,
            tick_interval,
            jump_threshold,
        }
    }

    /// Advance the detector and return `Some(gap)` when a sleep/wake jump occurred.
    pub(crate) fn check(&mut self, now_wall: SystemTime, now_mono: Instant) -> Option<Duration> {
        let wall_gap = now_wall
            .duration_since(self.last_wall)
            .unwrap_or(Duration::ZERO);
        let mono_gap = now_mono.saturating_duration_since(self.last_mono);
        self.last_wall = now_wall;
        self.last_mono = now_mono;

        if self.jump_threshold.is_zero() {
            return None;
        }
        let gap = wall_gap.max(mono_gap);
        if gap >= self.tick_interval.saturating_add(self.jump_threshold) {
            Some(gap)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normal_ticks_do_not_trigger_wake() {
        let wall = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let mono = Instant::now();
        let mut det = SleepWakeDetector::with_params(
            wall,
            mono,
            Duration::from_secs(5),
            Duration::from_secs(25),
        );
        assert_eq!(
            det.check(wall + Duration::from_secs(5), mono + Duration::from_secs(5)),
            None
        );
        assert_eq!(
            det.check(
                wall + Duration::from_secs(20),
                mono + Duration::from_secs(20)
            ),
            None
        );
    }

    #[test]
    fn wall_clock_jump_triggers_macos_linux_wake() {
        let wall = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let mono = Instant::now();
        let mut det = SleepWakeDetector::with_params(
            wall,
            mono,
            Duration::from_secs(5),
            Duration::from_secs(25),
        );
        // macOS/Linux: monotonic paused (+5s) while wall jumped +45s.
        let gap = det.check(
            wall + Duration::from_secs(45),
            mono + Duration::from_secs(5),
        );
        assert_eq!(gap, Some(Duration::from_secs(45)));
    }

    #[test]
    fn monotonic_jump_triggers_windows_wake() {
        let wall = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let mono = Instant::now();
        let mut det = SleepWakeDetector::with_params(
            wall,
            mono,
            Duration::from_secs(5),
            Duration::from_secs(25),
        );
        let gap = det.check(
            wall + Duration::from_secs(5),
            mono + Duration::from_secs(35),
        );
        assert_eq!(gap, Some(Duration::from_secs(35)));
    }

    #[test]
    fn backward_ntp_step_is_ignored() {
        let wall = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let mono = Instant::now();
        let mut det = SleepWakeDetector::with_params(
            wall,
            mono,
            Duration::from_secs(5),
            Duration::from_secs(25),
        );
        // Wall clock stepped backward by 60s via NTP; monotonic moved normally.
        assert_eq!(
            det.check(
                wall - Duration::from_secs(60),
                mono + Duration::from_secs(5)
            ),
            None
        );
    }
}
