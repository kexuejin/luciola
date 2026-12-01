//! Explicit route selection (`LanOnly` / `LanThenWan` / `WanOnly`).
//!
//! Covers initial connection establishment only — never silently downgrades an
//! already-established direct connection (see `docs/DECISIONS.md`) and always
//! reports the true transport plane via [`SecureStream::channel_type`].

use std::fmt;
use std::time::Duration;

use thiserror::Error;
use zeroize::Zeroizing;

use crate::link::secure::{connect_secure_raced, LinkError, SecureStream};
use crate::wan::{connect_wan, WanConfig, WanError};

/// Route policy for [`connect_with_policy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoutePolicy {
    /// Dial LAN candidates only; never contact signalling/relay.
    LanOnly,
    /// Race LAN candidates for up to `lan_budget`, then fall back to WAN on failure.
    LanThenWan {
        /// Maximum time spent trying LAN before starting WAN rendezvous.
        lan_budget: Duration,
    },
    /// Skip LAN and dial WAN directly.
    WanOnly,
}

/// LAN dial parameters for [`connect_with_policy`].
#[derive(Clone)]
pub struct LanDialConfig {
    /// Candidate LAN IPv4 / IPv6 addresses.
    pub addresses: Vec<String>,
    /// Peer's secure TCP port.
    pub port: u16,
    /// Local 32-byte Ed25519 identity seed (zeroized on drop; redacted in `Debug`).
    pub identity_seed: Zeroizing<[u8; 32]>,
    /// Pinned 32-byte Ed25519 peer public key (mandatory; no TOFU).
    pub peer_public_key: [u8; 32],
}

impl fmt::Debug for LanDialConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LanDialConfig")
            .field("addresses", &self.addresses)
            .field("port", &self.port)
            .field("identity_seed", &"[REDACTED]")
            .field("peer_public_key", &self.peer_public_key)
            .finish()
    }
}

/// Overlay VPN dial parameters (e.g. Tailscale / WireGuard) for
/// [`connect_with_overlay_policy`].
///
/// Unlike physical LAN addresses, overlay addresses remain reachable when the
/// device switches from Wi-Fi to cellular.
#[derive(Clone)]
pub struct OverlayDialConfig {
    /// Candidate overlay IPv4 / IPv6 / MagicDNS addresses.
    pub addresses: Vec<String>,
    /// Peer's secure TCP port.
    pub port: u16,
    /// Local 32-byte Ed25519 identity seed (zeroized on drop; redacted in `Debug`).
    pub identity_seed: Zeroizing<[u8; 32]>,
    /// Pinned 32-byte Ed25519 peer public key (mandatory; no TOFU).
    pub peer_public_key: [u8; 32],
}

impl fmt::Debug for OverlayDialConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OverlayDialConfig")
            .field("addresses", &self.addresses)
            .field("port", &self.port)
            .field("identity_seed", &"[REDACTED]")
            .field("peer_public_key", &self.peer_public_key)
            .finish()
    }
}

/// Errors returned by [`connect_with_policy`].
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ConnectPolicyError {
    /// Required configuration for the chosen route policy was not supplied.
    #[error("missing route configuration: {0}")]
    MissingConfig(&'static str),
    /// LAN dial failed (or exceeded `lan_budget`).
    #[error("lan connect failed: {0}")]
    Lan(String),
    /// WAN rendezvous failed.
    #[error("wan connect failed: {0}")]
    Wan(#[from] WanError),
    /// Both LAN and WAN attempts failed under [`RoutePolicy::LanThenWan`].
    #[error("lan failed ({lan}); wan failed ({wan})")]
    BothFailed {
        /// Reason the LAN attempt failed.
        lan: String,
        /// Reason the WAN attempt failed.
        wan: WanError,
    },
}

struct LanAttemptError {
    message: String,
    /// True for authentication / identity / tamper failures that must NOT fall
    /// back to WAN (security errors are terminal, not connectivity failures).
    security_fatal: bool,
}

fn is_security_link_error(err: &LinkError) -> bool {
    matches!(err, LinkError::UntrustedPeer | LinkError::Tamper(_))
}

async fn try_lan(
    lan: &LanDialConfig,
    budget: Option<Duration>,
) -> Result<SecureStream, LanAttemptError> {
    if lan.addresses.is_empty() {
        return Err(LanAttemptError {
            message: "no LAN candidate addresses".into(),
            security_fatal: false,
        });
    }
    let fut = connect_secure_raced(
        lan.addresses.clone(),
        lan.port,
        lan.identity_seed.as_slice(),
        &lan.peer_public_key,
    );
    match budget {
        Some(limit) => match tokio::time::timeout(limit, fut).await {
            Ok(Ok(stream)) => Ok(stream),
            Ok(Err(e)) => Err(LanAttemptError {
                security_fatal: is_security_link_error(&e),
                message: e.to_string(),
            }),
            Err(_) => Err(LanAttemptError {
                message: format!("LAN dial timed out after {limit:?}"),
                security_fatal: false,
            }),
        },
        None => fut.await.map_err(|e| LanAttemptError {
            security_fatal: is_security_link_error(&e),
            message: e.to_string(),
        }),
    }
}

async fn try_overlay(
    overlay: &OverlayDialConfig,
    budget: Duration,
) -> Result<SecureStream, LanAttemptError> {
    if overlay.addresses.is_empty() {
        return Err(LanAttemptError {
            message: "no overlay candidate addresses".into(),
            security_fatal: false,
        });
    }
    let fut = connect_secure_raced(
        overlay.addresses.clone(),
        overlay.port,
        overlay.identity_seed.as_slice(),
        &overlay.peer_public_key,
    );
    match tokio::time::timeout(budget, fut).await {
        Ok(Ok(mut stream)) => {
            // Overlay VPN (Tailscale / WireGuard) is a cross-network path, never
            // physical LAN; report `HolePunchedDirect` so UIs and policy checks
            // never misclassify cellular overlay links as `LanDirect`.
            stream.set_channel_type(luciola_proto::ChannelType::HolePunchedDirect);
            Ok(stream)
        }
        Ok(Err(e)) => Err(LanAttemptError {
            security_fatal: is_security_link_error(&e),
            message: e.to_string(),
        }),
        Err(_) => Err(LanAttemptError {
            message: format!("overlay dial timed out after {budget:?}"),
            security_fatal: false,
        }),
    }
}

/// Establish a [`SecureStream`] across three tiers:
/// **LAN (skipped on cellular) → Overlay VPN (Wi-Fi & cellular) → WAN**.
///
/// Security errors (`UntrustedPeer` / `Tamper`) on LAN or Overlay are terminal
/// and never fall back to a lower tier.
pub async fn connect_with_overlay_policy(
    policy: RoutePolicy,
    lan: Option<LanDialConfig>,
    overlay: Option<OverlayDialConfig>,
    overlay_budget: Duration,
    wan: Option<WanConfig>,
    is_cellular: bool,
) -> Result<SecureStream, ConnectPolicyError> {
    match policy {
        RoutePolicy::WanOnly => connect_with_policy(policy, lan, wan).await,
        RoutePolicy::LanOnly => {
            let mut errs = Vec::new();
            if !is_cellular {
                if let Some(ref cfg) = lan {
                    match try_lan(cfg, None).await {
                        Ok(stream) => return Ok(stream),
                        Err(err) if err.security_fatal => {
                            return Err(ConnectPolicyError::Lan(err.message));
                        }
                        Err(err) => errs.push(format!("lan: {}", err.message)),
                    }
                }
            } else if lan.is_some() {
                errs.push("lan: skipped on cellular".into());
            }
            if let Some(ref ov) = overlay {
                match try_overlay(ov, overlay_budget).await {
                    Ok(stream) => return Ok(stream),
                    Err(err) => errs.push(format!("overlay: {}", err.message)),
                }
            }
            if errs.is_empty() {
                Err(ConnectPolicyError::MissingConfig("lan"))
            } else {
                Err(ConnectPolicyError::Lan(errs.join("; ")))
            }
        }
        RoutePolicy::LanThenWan { lan_budget } => {
            let mut direct_errs = Vec::new();
            if !is_cellular {
                if let Some(ref cfg) = lan {
                    match try_lan(cfg, Some(lan_budget)).await {
                        Ok(stream) => return Ok(stream),
                        Err(err) if err.security_fatal => {
                            return Err(ConnectPolicyError::Lan(err.message));
                        }
                        Err(err) => direct_errs.push(format!("lan: {}", err.message)),
                    }
                }
            } else if lan.is_some() {
                direct_errs.push("lan: skipped on cellular".into());
            }
            if let Some(ref ov) = overlay {
                match try_overlay(ov, overlay_budget).await {
                    Ok(stream) => return Ok(stream),
                    Err(err) if err.security_fatal => {
                        return Err(ConnectPolicyError::Lan(err.message));
                    }
                    Err(err) => direct_errs.push(format!("overlay: {}", err.message)),
                }
            }
            let summary = if direct_errs.is_empty() {
                "no LAN or overlay config supplied".into()
            } else {
                direct_errs.join("; ")
            };
            let wan = wan.ok_or_else(|| ConnectPolicyError::Lan(summary.clone()))?;
            connect_wan(wan)
                .await
                .map_err(|wan_err| ConnectPolicyError::BothFailed {
                    lan: summary,
                    wan: wan_err,
                })
        }
    }
}

/// Establish a [`SecureStream`] according to `policy`.
///
/// The returned stream always reports its true [`crate::ChannelType`] (`LanDirect`,
/// `HolePunchedDirect`, or `RelayForwarded`).
pub async fn connect_with_policy(
    policy: RoutePolicy,
    lan: Option<LanDialConfig>,
    wan: Option<WanConfig>,
) -> Result<SecureStream, ConnectPolicyError> {
    match policy {
        RoutePolicy::LanOnly => {
            let lan = lan.ok_or(ConnectPolicyError::MissingConfig("lan"))?;
            try_lan(&lan, None)
                .await
                .map_err(|e| ConnectPolicyError::Lan(e.message))
        }
        RoutePolicy::WanOnly => {
            let wan = wan.ok_or(ConnectPolicyError::MissingConfig("wan"))?;
            connect_wan(wan).await.map_err(ConnectPolicyError::Wan)
        }
        RoutePolicy::LanThenWan { lan_budget } => {
            let lan_err = match lan {
                Some(ref cfg) => match try_lan(cfg, Some(lan_budget)).await {
                    Ok(stream) => return Ok(stream),
                    Err(err) if err.security_fatal => {
                        return Err(ConnectPolicyError::Lan(err.message));
                    }
                    Err(err) => err.message,
                },
                None => "no LAN config supplied".into(),
            };
            let wan = wan.ok_or(ConnectPolicyError::Lan(lan_err.clone()))?;
            connect_wan(wan)
                .await
                .map_err(|wan_err| ConnectPolicyError::BothFailed {
                    lan: lan_err,
                    wan: wan_err,
                })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::link::secure::accept_secure;
    use crate::trust::generate_identity;
    use luciola_proto::ChannelType;
    use tokio::net::TcpListener;

    #[tokio::test(flavor = "multi_thread")]
    async fn lan_then_wan_returns_honest_lan_channel_when_lan_succeeds() {
        let a = generate_identity();
        let b = generate_identity();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seed_b = b.seed.clone();
        let pk_a = a.public_key.clone();
        let srv = tokio::spawn(async move {
            accept_secure(&listener, &seed_b, Some(&pk_a))
                .await
                .unwrap()
        });

        let stream = connect_with_policy(
            RoutePolicy::LanThenWan {
                lan_budget: Duration::from_secs(2),
            },
            Some(LanDialConfig {
                addresses: vec!["127.0.0.1".into()],
                port,
                identity_seed: Zeroizing::new(a.seed.clone().try_into().unwrap()),
                peer_public_key: b.public_key.clone().try_into().unwrap(),
            }),
            None,
        )
        .await
        .expect("LAN succeeds without needing WAN");

        assert_eq!(stream.channel_type(), ChannelType::LanDirect);
        let _ = srv.await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn lan_then_wan_falls_through_to_wan_and_respects_policy_deny() {
        let a = generate_identity();
        let b = generate_identity();
        // Bind then drop to obtain an unreachable local port.
        let dead = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_port = dead.local_addr().unwrap().port();
        drop(dead);

        let Err(err) = connect_with_policy(
            RoutePolicy::LanThenWan {
                lan_budget: Duration::from_millis(200),
            },
            Some(LanDialConfig {
                addresses: vec!["127.0.0.1".into()],
                port: dead_port,
                identity_seed: Zeroizing::new(a.seed.clone().try_into().unwrap()),
                peer_public_key: b.public_key.clone().try_into().unwrap(),
            }),
            // Default WanConfig has allow_wan_signaling=false (deny by default).
            Some(WanConfig::default()),
        )
        .await
        else {
            panic!("must fail when LAN fails and WAN is denied by policy");
        };

        assert!(
            matches!(
                err,
                ConnectPolicyError::BothFailed {
                    wan: WanError::PolicyDenied(_),
                    ..
                }
            ),
            "unexpected error: {err}"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn lan_then_wan_does_not_fallback_to_wan_on_pin_mismatch() {
        let a = generate_identity();
        let b = generate_identity();
        let wrong_peer = generate_identity();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seed_b = b.seed.clone();
        let srv = tokio::spawn(async move {
            let _ = accept_secure(&listener, &seed_b, None).await;
        });

        let Err(err) = connect_with_policy(
            RoutePolicy::LanThenWan {
                lan_budget: Duration::from_secs(2),
            },
            Some(LanDialConfig {
                addresses: vec!["127.0.0.1".into()],
                port,
                identity_seed: Zeroizing::new(a.seed.clone().try_into().unwrap()),
                // Expect `wrong_peer` while `b` is actually listening -> UntrustedPeer.
                peer_public_key: wrong_peer.public_key.clone().try_into().unwrap(),
            }),
            Some(WanConfig::default()),
        )
        .await
        else {
            panic!("pin mismatch must fail");
        };

        assert!(
            matches!(err, ConnectPolicyError::Lan(_)),
            "security error on LAN must NOT fall back to WAN; got {err:?}"
        );
        let _ = srv.await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn overlay_policy_skips_lan_on_cellular_and_dials_overlay() {
        let a = generate_identity();
        let b = generate_identity();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let overlay_port = listener.local_addr().unwrap().port();
        let seed_b = b.seed.clone();
        let pk_a = a.public_key.clone();
        let srv = tokio::spawn(async move {
            accept_secure(&listener, &seed_b, Some(&pk_a))
                .await
                .unwrap()
        });

        // Unreachable LAN port that would otherwise burn a 5s budget if not skipped on cellular.
        let dead = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_lan_port = dead.local_addr().unwrap().port();
        drop(dead);

        let stream = connect_with_overlay_policy(
            RoutePolicy::LanThenWan {
                lan_budget: Duration::from_secs(5),
            },
            Some(LanDialConfig {
                addresses: vec!["127.0.0.1".into()],
                port: dead_lan_port,
                identity_seed: Zeroizing::new(a.seed.clone().try_into().unwrap()),
                peer_public_key: b.public_key.clone().try_into().unwrap(),
            }),
            Some(OverlayDialConfig {
                addresses: vec!["127.0.0.1".into()],
                port: overlay_port,
                identity_seed: Zeroizing::new(a.seed.clone().try_into().unwrap()),
                peer_public_key: b.public_key.clone().try_into().unwrap(),
            }),
            Duration::from_secs(2),
            None,
            true, // cellular: skip LAN immediately
        )
        .await
        .expect("overlay succeeds on cellular without hitting WAN");

        assert_eq!(stream.channel_type(), ChannelType::HolePunchedDirect);
        let _ = srv.await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn overlay_pin_mismatch_never_falls_back_to_wan() {
        let a = generate_identity();
        let b = generate_identity();
        let wrong_peer = generate_identity();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seed_b = b.seed.clone();
        let srv = tokio::spawn(async move {
            let _ = accept_secure(&listener, &seed_b, None).await;
        });

        let Err(err) = connect_with_overlay_policy(
            RoutePolicy::LanThenWan {
                lan_budget: Duration::from_millis(50),
            },
            None,
            Some(OverlayDialConfig {
                addresses: vec!["127.0.0.1".into()],
                port,
                identity_seed: Zeroizing::new(a.seed.clone().try_into().unwrap()),
                peer_public_key: wrong_peer.public_key.clone().try_into().unwrap(),
            }),
            Duration::from_secs(2),
            Some(WanConfig::default()),
            true,
        )
        .await
        else {
            panic!("overlay pin mismatch must fail");
        };

        assert!(
            matches!(err, ConnectPolicyError::Lan(_)),
            "security error on overlay must NOT fall back to WAN; got {err:?}"
        );
        let _ = srv.await;
    }
}
