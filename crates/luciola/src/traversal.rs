//! WAN NAT traversal: candidate gathering, ranking and UDP target selection.
//!
//! The single most important invariant lives here: **one UDP socket** is used
//! for STUN discovery, hole punching and the data plane. A server-reflexive
//! address is only valid for the exact local binding that produced it; binding
//! a second socket (or dropping the first) invalidates the mapping the peer
//! was told to dial.
//!
//! That socket is bound dual-stack (`[::]` with `IPV6_V6ONLY` cleared) so the
//! same port can reach native IPv6 peers and IPv4 peers (through IPv4-mapped
//! destinations). Where dual-stack UDP is unavailable the socket falls back to
//! IPv4-only and no IPv6 candidate is advertised. STUN remains an IPv4 probe on
//! this socket so the existing `srflx` candidate keeps describing the IPv4 NAT
//! mapping every older peer expects.

use crate::link::{race_connect, RaceConfig, RaceOutcome};
pub use crate::stun::{NatClassification, NatFilteringBehavior, NatMappingBehavior, NatReport};
use luciola_proto::{ChannelType, TraversalCandidates};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tokio::net::UdpSocket;

/// Strategic decision for WAN NAT traversal based on RFC 5780 classification matrix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TraversalDecision {
    /// 100% reachable: Open Internet, Native IPv6, or Full Cone.
    DirectConnect {
        /// Direct connect attempt timeout in milliseconds.
        timeout_ms: u64,
    },
    /// Bi-directional simultaneous UDP hole punching (Restricted Cone peers).
    BidirectionalPunch {
        /// Hole punch attempt timeout in milliseconds.
        timeout_ms: u64,
    },
    /// Asymmetric reverse hole punch (Symmetric peer dials Cone peer's fixed endpoint).
    ReversePunch {
        /// Hole punch attempt timeout in milliseconds.
        timeout_ms: u64,
    },
    /// Both Symmetric NATs: 0% punch probability. Zero-delay fast-bypass to relay!
    DirectRelayImmediate,
}

/// Evaluates optimal traversal strategy between two peers given their NAT fingerprints.
pub fn decide_traversal_strategy(
    local_nat: NatClassification,
    remote_nat: NatClassification,
    has_ipv6_gua: bool,
) -> TraversalDecision {
    if has_ipv6_gua
        || local_nat == NatClassification::OpenInternet
        || remote_nat == NatClassification::OpenInternet
    {
        return TraversalDecision::DirectConnect { timeout_ms: 200 };
    }
    if local_nat == NatClassification::FullCone || remote_nat == NatClassification::FullCone {
        return TraversalDecision::DirectConnect { timeout_ms: 300 };
    }
    if local_nat == NatClassification::Symmetric && remote_nat == NatClassification::Symmetric {
        return TraversalDecision::DirectRelayImmediate;
    }
    if local_nat == NatClassification::Symmetric || remote_nat == NatClassification::Symmetric {
        return TraversalDecision::ReversePunch { timeout_ms: 800 };
    }
    TraversalDecision::BidirectionalPunch { timeout_ms: 500 }
}

/// Errors from candidate racing.
#[derive(Error, Debug)]
#[non_exhaustive]
pub enum TraversalError {
    /// No candidate could be reached, and no relay was established.
    #[error("no reachable candidate and no relay connection was established")]
    NoRoute,
}

/// Local candidates plus the **live** UDP socket that produced `srflx`.
///
/// Keep this session alive for the whole WAN connection attempt: dropping the
/// socket releases the NAT mapping.
pub struct TraversalSession {
    /// Candidates to exchange with the peer through the signalling plane.
    pub candidates: TraversalCandidates,
    socket: Arc<UdpSocket>,
}

impl TraversalSession {
    /// The socket that must be reused for punching and the data plane.
    pub fn socket(&self) -> Arc<UdpSocket> {
        self.socket.clone()
    }

    /// Local UDP port behind the advertised reflexive candidate.
    pub fn udp_port(&self) -> u16 {
        self.candidates.udp_port
    }
}

/// Gather local candidates while retaining the STUN socket for punching.
///
/// `stun_server` overrides the built-in public STUN list. SRFLX carries its
/// full `ip:port`; callers must not strip the port.
pub async fn gather_traversal_session(
    public_key: &str,
    tcp_port: u16,
    stun_server: Option<&str>,
) -> std::io::Result<TraversalSession> {
    let socket = Arc::new(bind_wan_udp_socket().await?);
    let dual_stack = socket.local_addr().map(|a| a.is_ipv6()).unwrap_or(false);
    let udp_port = socket.local_addr().map(|a| a.port()).unwrap_or(0);

    let mut lan_ipv4 = Vec::new();
    let mut ipv6_gua = Vec::new();
    for addr in luciola_net::NetworkDetector::local_candidate_addresses() {
        if addr.contains(':') {
            if dual_stack {
                if let Some(scope) = luciola_ip::get_ipv6_scope(&addr) {
                    if matches!(scope, luciola_ip::Ipv6Scope::Global) {
                        ipv6_gua.push(addr);
                    }
                }
            }
        } else {
            lan_ipv4.push(addr);
        }
    }

    let servers: Vec<&str> = match stun_server {
        Some(s) => vec![s],
        None => crate::stun::DEFAULT_STUN_SERVERS.to_vec(),
    };
    let (srflx, nat_type) = match tokio::time::timeout(
        Duration::from_millis(1500),
        crate::stun::probe_nat_behavior_v4(&socket, &servers),
    )
    .await
    {
        Ok(Ok(report)) => (
            report
                .reflexive_addr
                .map(canonical_socket_addr)
                .map(|a| a.to_string()),
            report.classification() as u8,
        ),
        _ => {
            let addr = match tokio::time::timeout(
                Duration::from_millis(1000),
                crate::stun::query_public_address_v4(&socket, &servers),
            )
            .await
            {
                Ok(Ok(a)) => Some(canonical_socket_addr(a).to_string()),
                _ => None,
            };
            (addr, 0)
        }
    };

    Ok(TraversalSession {
        candidates: TraversalCandidates {
            public_key: public_key.to_string(),
            lan_ipv4,
            ipv6_gua,
            srflx,
            tcp_port,
            udp_port,
            nat_type,
        },
        socket,
    })
}

/// Diagnostic-only variant: gathers candidates but **drops** the STUN socket.
///
/// WAN callers must use [`gather_traversal_session`] instead; the `srflx`
/// candidate returned here is not usable for punching because its mapping is
/// released when this function returns.
pub async fn gather_traversal_candidates(
    public_key: &str,
    tcp_port: u16,
    stun_server: Option<&str>,
) -> TraversalCandidates {
    match gather_traversal_session(public_key, tcp_port, stun_server).await {
        Ok(session) => session.candidates,
        Err(_) => TraversalCandidates {
            public_key: public_key.to_string(),
            lan_ipv4: Vec::new(),
            ipv6_gua: Vec::new(),
            srflx: None,
            tcp_port,
            udp_port: 0,
            nat_type: 0,
        },
    }
}

/// Full UDP endpoints to punch, in priority order. Unlike
/// [`prioritize_peer_candidates`] this **keeps the srflx port**, which is the
/// NAT-mapped port the peer actually listens on.
pub fn peer_udp_targets(candidates: &TraversalCandidates) -> Vec<SocketAddr> {
    let mut targets: Vec<SocketAddr> = Vec::new();

    // 1. IPv6 global unicast: end-to-end, no port mapping.
    for v6 in &candidates.ipv6_gua {
        if let Ok(addr) = format!("[{v6}]:{}", candidates.udp_port).parse() {
            targets.push(addr);
        }
    }
    // 2. LAN IPv4 (peers may still share a subnet even across WAN pairing).
    for v4 in &candidates.lan_ipv4 {
        if let Ok(addr) = format!("{v4}:{}", candidates.udp_port).parse() {
            targets.push(addr);
        }
    }
    // 3. Server-reflexive endpoint, with its mapped port intact.
    if let Some(ref srflx) = candidates.srflx {
        if let Ok(addr) = srflx.parse() {
            if !targets.contains(&addr) {
                targets.push(addr);
            }
        }
    }
    targets
}

/// Adapt peer targets to the local WAN socket capability. A dual-stack `[::]`
/// socket reaches IPv4 through IPv4-mapped IPv6 destinations (required on
/// Windows); an IPv4-only fallback drops IPv6 targets.
pub(crate) fn peer_udp_targets_for_socket(
    candidates: &TraversalCandidates,
    local: SocketAddr,
) -> Vec<SocketAddr> {
    peer_udp_targets(candidates)
        .into_iter()
        .filter_map(|target| match (local, target) {
            (SocketAddr::V6(_), SocketAddr::V4(v4)) => {
                let mapped = v4.ip().to_ipv6_mapped();
                Some(SocketAddr::V6(std::net::SocketAddrV6::new(
                    mapped,
                    v4.port(),
                    0,
                    0,
                )))
            }
            (SocketAddr::V4(_), SocketAddr::V6(_)) => None,
            (_, target) => Some(target),
        })
        .collect()
}

/// Bind one WAN UDP socket that can serve both IPv4 STUN/srflx and native IPv6
/// candidates. Falls back to IPv4-only where dual-stack UDP is unavailable.
///
/// The dual-stack property is verified **by behaviour, never by reading
/// `IPV6_V6ONLY` back**. `Socket::only_v6()` must not be reintroduced here:
/// socket2 0.5.x implements it with `getsockopt::<c_int>`, while Winsock
/// reports that option with a 1-byte `optlen` (Wine hardcodes `*optlen = 1`;
/// see rust-lang/socket2#655, fixed upstream only in 0.6). socket2 0.5's
/// `getsockopt` carries `debug_assert_eq!(optlen, size_of::<T>())`, so the
/// read-back panics in every **debug** build on Windows — that is what turned
/// five dual-stack tests red on `windows-latest` at 0.13.0 while every release
/// binary was unaffected.
///
/// Binding `0.0.0.0:<same port>` is the stronger gate anyway: it can only
/// succeed if the IPv6 socket is *not* accepting IPv4 mappings.
pub(crate) async fn bind_wan_udp_socket() -> std::io::Result<UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let dual = tokio::task::spawn_blocking(move || {
        let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
        socket.set_only_v6(false)?;
        socket.set_nonblocking(true)?;
        socket.bind(&std::net::SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 0)).into())?;
        let bound = socket
            .local_addr()?
            .as_socket()
            .ok_or_else(|| std::io::Error::other("dual-stack UDP bind lost its address"))?;
        // A v6-only socket leaves the IPv4 port free; a dual-stack one holds it.
        match std::net::UdpSocket::bind((std::net::Ipv4Addr::UNSPECIFIED, bound.port())) {
            Err(_) => {}
            Ok(intruder) => {
                drop(intruder);
                return Err(std::io::Error::other(
                    "dual-stack UDP did not clear IPV6_V6ONLY",
                ));
            }
        }
        UdpSocket::from_std(socket.into())
    })
    .await
    .map_err(std::io::Error::other)?;
    match dual {
        Ok(socket) => Ok(socket),
        Err(err) => {
            tracing::warn!(?err, "dual-stack WAN UDP unavailable; falling back to IPv4");
            UdpSocket::bind("0.0.0.0:0").await
        }
    }
}

pub(crate) use crate::stun::canonical_socket_addr;

/// TCP host candidates for LAN Happy Eyeballs (no ports; `race_connect`
/// appends the secure TCP port itself).
pub fn prioritize_peer_candidates(candidates: &TraversalCandidates) -> Vec<String> {
    let mut targets = Vec::new();
    for v6 in &candidates.ipv6_gua {
        targets.push(format!("[{v6}]"));
    }
    for v4 in &candidates.lan_ipv4 {
        targets.push(v4.clone());
    }
    if let Some(ref srflx) = candidates.srflx {
        let host = match srflx.rsplit_once(':') {
            Some((h, _)) => h.trim_matches('[').trim_matches(']'),
            None => srflx.as_str(),
        };
        let shaped = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.to_string()
        };
        if !targets.contains(&shaped) {
            targets.push(shaped);
        }
    }
    targets
}

/// Race LAN TCP candidates and classify the winner.
///
/// A failed race is an **error**, never `RelayForwarded`: that channel type is
/// only legitimate once a relay connection has actually been established.
pub async fn race_lan_candidates(
    candidates: &TraversalCandidates,
    config: RaceConfig,
) -> Result<(RaceOutcome, ChannelType), TraversalError> {
    let prioritized = prioritize_peer_candidates(candidates);
    let outcome = race_connect(prioritized, candidates.tcp_port, config).await;
    let Some(winner) = outcome.winner.as_ref() else {
        return Err(TraversalError::NoRoute);
    };
    let clean = winner.trim_matches('[').trim_matches(']');
    let channel_type = if candidates.lan_ipv4.iter().any(|v| v == clean) {
        ChannelType::LanDirect
    } else {
        // IPv6 GUA or a reflexive endpoint reached directly.
        ChannelType::HolePunchedDirect
    };
    Ok((outcome, channel_type))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> TraversalCandidates {
        TraversalCandidates {
            public_key: "abc123".into(),
            lan_ipv4: vec!["192.168.1.50".into(), "10.0.0.5".into()],
            ipv6_gua: vec!["2408:8248::1".into()],
            srflx: Some("203.0.113.10:45678".into()),
            tcp_port: 17879,
            udp_port: 43210,
            nat_type: 0,
        }
    }

    #[test]
    fn udp_targets_keep_the_reflexive_port() {
        let targets = peer_udp_targets(&sample());
        assert_eq!(
            targets,
            vec![
                "[2408:8248::1]:43210".parse().unwrap(),
                "192.168.1.50:43210".parse().unwrap(),
                "10.0.0.5:43210".parse().unwrap(),
                "203.0.113.10:45678".parse().unwrap(),
            ]
        );
        // The classic bug: srflx port must not collapse onto the TCP/UDP port.
        assert_eq!(targets.last().unwrap().port(), 45678);
    }

    #[test]
    fn target_shaping_maps_ipv4_only_for_dual_stack() {
        let dual = peer_udp_targets_for_socket(&sample(), "[::]:0".parse().unwrap());
        assert_eq!(dual[0], "[2408:8248::1]:43210".parse().unwrap());
        assert_eq!(dual[1], "[::ffff:192.168.1.50]:43210".parse().unwrap());
        assert_eq!(
            dual.last().unwrap(),
            &"[::ffff:203.0.113.10]:45678".parse().unwrap()
        );

        let v4 = peer_udp_targets_for_socket(&sample(), "0.0.0.0:0".parse().unwrap());
        assert!(v4.iter().all(|a| a.is_ipv4()));
        assert_eq!(v4.len(), 3);
        assert_eq!(v4.last().unwrap().port(), 45678);
    }

    #[tokio::test]
    async fn wan_udp_socket_uses_one_port_for_both_families() {
        let socket = bind_wan_udp_socket().await.unwrap();
        let local = socket.local_addr().unwrap();
        if !local.is_ipv6() {
            eprintln!("skip: dual-stack UDP unavailable; IPv4 fallback active");
            return;
        }
        let port = local.port();
        let v4_peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let v6_peer = match UdpSocket::bind("[::1]:0").await {
            Ok(peer) => peer,
            Err(err) => {
                eprintln!("skip: IPv6 loopback unavailable: {err}");
                return;
            }
        };
        let v4_local = v4_peer.local_addr().unwrap();
        let std::net::IpAddr::V4(v4_ip) = v4_local.ip() else {
            unreachable!("bound to 127.0.0.1")
        };
        let v4_target = std::net::SocketAddr::V6(std::net::SocketAddrV6::new(
            v4_ip.to_ipv6_mapped(),
            v4_local.port(),
            0,
            0,
        ));
        socket.send_to(b"v4", v4_target).await.unwrap();
        let mut buf = [0u8; 16];
        let (n, from) = tokio::time::timeout(Duration::from_secs(2), v4_peer.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"v4");
        assert_eq!(from.port(), port);

        socket
            .send_to(b"v6", v6_peer.local_addr().unwrap())
            .await
            .unwrap();
        let (n, from) = tokio::time::timeout(Duration::from_secs(2), v6_peer.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"v6");
        assert_eq!(from.port(), port);
    }

    #[test]
    fn tcp_host_priority_orders_ipv6_first() {
        assert_eq!(
            prioritize_peer_candidates(&sample()),
            vec![
                "[2408:8248::1]".to_string(),
                "192.168.1.50".to_string(),
                "10.0.0.5".to_string(),
                "203.0.113.10".to_string(),
            ]
        );
    }

    #[test]
    fn malformed_srflx_is_ignored_not_panicking() {
        let mut cand = sample();
        cand.srflx = Some("not-an-address".into());
        assert_eq!(peer_udp_targets(&cand).len(), 3);
    }

    #[test]
    fn test_nat_decision_matrix() {
        // 1. Symmetric + Symmetric => DirectRelayImmediate (0 ms bypass)
        let decision = decide_traversal_strategy(
            NatClassification::Symmetric,
            NatClassification::Symmetric,
            false,
        );
        assert_eq!(decision, TraversalDecision::DirectRelayImmediate);

        // 2. Symmetric + Cone => ReversePunch (800 ms)
        let decision = decide_traversal_strategy(
            NatClassification::Symmetric,
            NatClassification::RestrictedCone,
            false,
        );
        assert_eq!(
            decision,
            TraversalDecision::ReversePunch { timeout_ms: 800 }
        );

        // 3. Cone + Cone => BidirectionalPunch (500 ms)
        let decision = decide_traversal_strategy(
            NatClassification::RestrictedCone,
            NatClassification::RestrictedCone,
            false,
        );
        assert_eq!(
            decision,
            TraversalDecision::BidirectionalPunch { timeout_ms: 500 }
        );

        // 4. FullCone on either side => DirectConnect (300 ms)
        let decision = decide_traversal_strategy(
            NatClassification::FullCone,
            NatClassification::PortRestrictedCone,
            false,
        );
        assert_eq!(
            decision,
            TraversalDecision::DirectConnect { timeout_ms: 300 }
        );

        // 5. Native IPv6 GUA present => DirectConnect (200 ms)
        let decision = decide_traversal_strategy(
            NatClassification::Symmetric,
            NatClassification::Symmetric,
            true,
        );
        assert_eq!(
            decision,
            TraversalDecision::DirectConnect { timeout_ms: 200 }
        );
    }
}
