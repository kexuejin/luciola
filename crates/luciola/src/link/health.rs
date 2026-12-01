//! Four-state link health evaluator (`Unknown / Connected / Attention / Disconnected`).
//!
//! Provides a consistent, UI-ready connection health model shared across Rust
//! core and platform shells so apps do not have to reinvent heartbeat-age
//! thresholds or reconnect grace periods.

use std::time::Duration;

/// Heartbeat age past which a live link degrades to [`LinkHealthState::Attention`].
pub const ATTENTION_AFTER: Duration = Duration::from_secs(12);
/// Heartbeat age past which a live link is reported as [`LinkHealthState::Disconnected`].
pub const DISCONNECTED_AFTER: Duration = Duration::from_secs(30);
/// Grace window during initial connect or reconnect before turning red.
pub const CONNECTING_GRACE: Duration = Duration::from_secs(10);

/// High-level observable health state of a peer link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkHealthState {
    /// Session not started yet or initial connection still within grace window.
    Unknown,
    /// Transport is up and heartbeats are fresh.
    Connected,
    /// Reconnecting within grace, heartbeat late, or remote peer degraded.
    Attention,
    /// Socket closed past grace window or heartbeats silent too long.
    Disconnected,
}

/// Snapshot of link signals fed into [`evaluate_link_health`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkHealthInput {
    /// Whether the session has been started.
    pub is_started: bool,
    /// Whether the underlying transport currently reports connected.
    pub is_connected: bool,
    /// Whether this session has previously completed at least one connection.
    pub has_ever_connected: bool,
    /// Whether the peer/transport emits periodic heartbeats.
    pub supports_heartbeat: bool,
    /// Time elapsed since the last heartbeat (if any).
    pub last_beat_age: Option<Duration>,
    /// Time elapsed since the current connect/reconnect attempt began.
    pub started_age: Option<Duration>,
    /// Whether an application/peer-side health signal reports degraded state.
    pub peer_degraded: bool,
}

/// Evaluate the four-state [`LinkHealthState`] from a point-in-time snapshot.
pub fn evaluate_link_health(input: LinkHealthInput) -> LinkHealthState {
    if !input.is_started {
        return LinkHealthState::Unknown;
    }
    if !input.is_connected {
        let in_grace = input.started_age.is_some_and(|age| age < CONNECTING_GRACE);
        if in_grace {
            return if input.has_ever_connected {
                LinkHealthState::Attention
            } else {
                LinkHealthState::Unknown
            };
        }
        return LinkHealthState::Disconnected;
    }
    if !input.supports_heartbeat {
        return if input.peer_degraded {
            LinkHealthState::Attention
        } else {
            LinkHealthState::Connected
        };
    }
    let Some(age) = input.last_beat_age else {
        return LinkHealthState::Attention;
    };
    if age >= DISCONNECTED_AFTER {
        return LinkHealthState::Disconnected;
    }
    if age >= ATTENTION_AFTER || input.peer_degraded {
        return LinkHealthState::Attention;
    }
    LinkHealthState::Connected
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> LinkHealthInput {
        LinkHealthInput {
            is_started: true,
            is_connected: true,
            has_ever_connected: true,
            supports_heartbeat: true,
            last_beat_age: Some(Duration::from_secs(3)),
            started_age: Some(Duration::from_secs(60)),
            peer_degraded: false,
        }
    }

    #[test]
    fn evaluates_all_four_states_cleanly() {
        assert_eq!(
            evaluate_link_health(LinkHealthInput {
                is_started: false,
                ..base()
            }),
            LinkHealthState::Unknown
        );
        assert_eq!(evaluate_link_health(base()), LinkHealthState::Connected);
        assert_eq!(
            evaluate_link_health(LinkHealthInput {
                last_beat_age: Some(Duration::from_secs(15)),
                ..base()
            }),
            LinkHealthState::Attention
        );
        assert_eq!(
            evaluate_link_health(LinkHealthInput {
                last_beat_age: Some(Duration::from_secs(31)),
                ..base()
            }),
            LinkHealthState::Disconnected
        );
    }

    #[test]
    fn connecting_grace_distinguishes_initial_vs_reconnect() {
        assert_eq!(
            evaluate_link_health(LinkHealthInput {
                is_connected: false,
                has_ever_connected: false,
                started_age: Some(Duration::from_secs(2)),
                ..base()
            }),
            LinkHealthState::Unknown
        );
        assert_eq!(
            evaluate_link_health(LinkHealthInput {
                is_connected: false,
                has_ever_connected: true,
                started_age: Some(Duration::from_secs(2)),
                ..base()
            }),
            LinkHealthState::Attention
        );
        assert_eq!(
            evaluate_link_health(LinkHealthInput {
                is_connected: false,
                has_ever_connected: true,
                started_age: Some(Duration::from_secs(11)),
                ..base()
            }),
            LinkHealthState::Disconnected
        );
    }
}
