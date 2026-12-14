//! Fail-closed security policy, trust verification, and honest degradation error codes.

use crate::{ProtoError, RemoteRole};
use serde::{Deserialize, Serialize};

/// Peer trust level checked at every session boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustLevel {
    /// Untrusted or unknown peer.
    Untrusted,
    /// Temporary transfer ticket / low-trust pairing.
    Temporary,
    /// Full Ed25519 mutually verified trust required for all remote control/PTY sessions.
    Full,
}

/// Structured error codes returned honestly to the controller UI when policy or
/// OS permissions prevent an operation (R7 honest degradation).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteErrorCode {
    /// Peer does not hold `TrustLevel::Full`.
    TrustRequired,
    /// Host user has not opted in to remote PTY or remote screen hosting (default OFF).
    FeatureDisabled,
    /// Session is currently `view_only`; HID input is disallowed until upgraded.
    ViewOnlyMode,
    /// OS input injection permission missing (e.g., macOS Accessibility / Linux portal).
    InputPermissionMissing,
    /// OS screen capture permission missing (e.g., macOS Screen Recording).
    ScreenPermissionMissing,
    /// Linux Wayland xdg-desktop-portal authorization was denied by user.
    PortalDenied,
    /// Windows UAC / secure desktop elevation blocked injection without system service.
    UacBlocked,
    /// Hardware encoder unavailable; downgraded or failed honestly.
    HardwareEncoderUnavailable,
    /// Session terminated or not found.
    SessionClosed,
}

/// Host-side opt-in policy. **All remote hosting capabilities default to OFF**
/// (fail-closed) and require explicit local user opt-in plus `TrustLevel::Full`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionPolicy {
    /// Require `TrustLevel::Full` for every session and keyframe/input action.
    pub require_full_trust: bool,
    /// Host opt-in for remote PTY terminal hosting (default: `false`).
    pub allow_remote_pty: bool,
    /// Host opt-in for remote desktop screen streaming (default: `false`).
    pub allow_remote_screen: bool,
    /// Host opt-in for interactive HID input control (default: `false`).
    pub allow_remote_hid: bool,
    /// Default role granted when a remote screen session starts (default: `ViewOnly`).
    pub initial_role: RemoteRole,
}

impl Default for SessionPolicy {
    fn default() -> Self {
        Self {
            require_full_trust: true,
            allow_remote_pty: false,
            allow_remote_screen: false,
            allow_remote_hid: false,
            initial_role: RemoteRole::ViewOnly,
        }
    }
}

/// Live session security gate enforcing double-gate (trust + opt-in) and
/// instant host-side downgrade to `ViewOnly`.
#[derive(Debug, Clone)]
pub struct RemoteSessionGate {
    policy: SessionPolicy,
    peer_trust: TrustLevel,
    active_role: RemoteRole,
}

impl RemoteSessionGate {
    /// Construct a gate for a peer with verified [`TrustLevel`].
    pub fn new(policy: SessionPolicy, peer_trust: TrustLevel) -> Result<Self, ProtoError> {
        if policy.require_full_trust && peer_trust != TrustLevel::Full {
            return Err(ProtoError::PolicyRejected {
                code: RemoteErrorCode::TrustRequired,
                message: "remote sessions require TrustLevel::Full".into(),
            });
        }
        let initial_role = if policy.allow_remote_hid {
            policy.initial_role
        } else {
            RemoteRole::ViewOnly
        };
        Ok(Self {
            policy,
            peer_trust,
            active_role: initial_role,
        })
    }

    /// Verify trust and opt-in before opening a PTY session.
    pub fn authorize_pty(&self) -> Result<(), ProtoError> {
        self.check_trust()?;
        if !self.policy.allow_remote_pty {
            return Err(ProtoError::PolicyRejected {
                code: RemoteErrorCode::FeatureDisabled,
                message: "remote PTY hosting is disabled on this device".into(),
            });
        }
        Ok(())
    }

    /// Verify trust and opt-in before starting screen streaming.
    pub fn authorize_screen(&self) -> Result<(), ProtoError> {
        self.check_trust()?;
        if !self.policy.allow_remote_screen {
            return Err(ProtoError::PolicyRejected {
                code: RemoteErrorCode::FeatureDisabled,
                message: "remote screen hosting is disabled on this device".into(),
            });
        }
        Ok(())
    }

    /// Verify trust, opt-in, and active `Interactive` role before injecting HID input.
    pub fn authorize_hid(&self) -> Result<(), ProtoError> {
        self.check_trust()?;
        if !self.policy.allow_remote_hid {
            return Err(ProtoError::PolicyRejected {
                code: RemoteErrorCode::FeatureDisabled,
                message: "remote HID control is disabled on this device".into(),
            });
        }
        if self.active_role != RemoteRole::Interactive {
            return Err(ProtoError::PolicyRejected {
                code: RemoteErrorCode::ViewOnlyMode,
                message: "session is currently in view_only mode".into(),
            });
        }
        Ok(())
    }

    /// Change the active role (`ViewOnly` <-> `Interactive`), respecting host policy.
    pub fn set_role(&mut self, role: RemoteRole) -> Result<RemoteRole, ProtoError> {
        self.check_trust()?;
        if role == RemoteRole::Interactive && !self.policy.allow_remote_hid {
            return Err(ProtoError::PolicyRejected {
                code: RemoteErrorCode::FeatureDisabled,
                message: "cannot upgrade to interactive while remote HID is disabled".into(),
            });
        }
        self.active_role = role;
        Ok(self.active_role)
    }

    /// Instant one-click host downgrade back to read-only viewing.
    pub fn downgrade_to_view_only(&mut self) {
        self.active_role = RemoteRole::ViewOnly;
    }

    /// Current active role.
    pub fn active_role(&self) -> RemoteRole {
        self.active_role
    }

    fn check_trust(&self) -> Result<(), ProtoError> {
        if self.policy.require_full_trust && self.peer_trust != TrustLevel::Full {
            return Err(ProtoError::PolicyRejected {
                code: RemoteErrorCode::TrustRequired,
                message: "TrustLevel::Full required".into(),
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_policy_is_fail_closed() {
        let p = SessionPolicy::default();
        assert!(p.require_full_trust);
        assert!(!p.allow_remote_pty);
        assert!(!p.allow_remote_screen);
        assert!(!p.allow_remote_hid);
        assert_eq!(p.initial_role, RemoteRole::ViewOnly);

        // Temporary/untrusted peers are rejected immediately.
        assert!(matches!(
            RemoteSessionGate::new(p.clone(), TrustLevel::Temporary),
            Err(ProtoError::PolicyRejected {
                code: RemoteErrorCode::TrustRequired,
                ..
            })
        ));

        // Even Full-trust peers cannot use PTY/Screen/HID until host opts in.
        let gate = RemoteSessionGate::new(p, TrustLevel::Full).unwrap();
        assert!(matches!(
            gate.authorize_pty(),
            Err(ProtoError::PolicyRejected {
                code: RemoteErrorCode::FeatureDisabled,
                ..
            })
        ));
        assert!(matches!(
            gate.authorize_screen(),
            Err(ProtoError::PolicyRejected {
                code: RemoteErrorCode::FeatureDisabled,
                ..
            })
        ));
        assert!(matches!(
            gate.authorize_hid(),
            Err(ProtoError::PolicyRejected {
                code: RemoteErrorCode::FeatureDisabled,
                ..
            })
        ));
    }

    #[test]
    fn host_can_upgrade_and_instantly_downgrade_role() {
        let policy = SessionPolicy {
            allow_remote_screen: true,
            allow_remote_hid: true,
            ..SessionPolicy::default()
        };
        let mut gate = RemoteSessionGate::new(policy, TrustLevel::Full).unwrap();
        assert_eq!(gate.active_role(), RemoteRole::ViewOnly);
        assert!(matches!(
            gate.authorize_hid(),
            Err(ProtoError::PolicyRejected {
                code: RemoteErrorCode::ViewOnlyMode,
                ..
            })
        ));

        gate.set_role(RemoteRole::Interactive).unwrap();
        assert!(gate.authorize_hid().is_ok());

        gate.downgrade_to_view_only();
        assert_eq!(gate.active_role(), RemoteRole::ViewOnly);
        assert!(gate.authorize_hid().is_err());
    }
}
