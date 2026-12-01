//! Direct-connect DNS pollution filtering and IPv4/IPv6 racing for WAN signalling.
//!
//! When dialling a Cloudflare-hosted signalling endpoint (`*.workers.dev`,
//! `*.pages.dev`, `*.trycloudflare.com`, or a custom domain returning mixed
//! Cloudflare + non-Cloudflare answers), this module strips DNS-polluted
//! addresses while explicitly exempting local proxy TUN Fake-IP ranges
//! (`198.18.0.0/15`, `fc00::/7`), then races the clean IPv4/IPv6 candidates
//! concurrently so the fastest healthy edge wins.

use super::WanError;
use luciola_ip::{is_cloudflare_edge_ip, is_proxy_fake_ip};
use std::net::{IpAddr, SocketAddr};
use tokio::net::{lookup_host, TcpStream};
use tokio::task::JoinSet;

/// Result of filtering resolved DNS addresses for a signalling host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct EdgeFilterResult {
    /// Clean addresses eligible for connection (order preserved: interleaved v6/v4).
    pub(super) clean: Vec<SocketAddr>,
    /// Addresses dropped as suspected DNS pollution.
    pub(super) polluted: Vec<IpAddr>,
}

/// Returns `true` for hostnames known to be fronted exclusively by Cloudflare edge.
pub(super) fn is_cloudflare_managed_host(host: &str) -> bool {
    let lower = host.trim().trim_end_matches('.').to_ascii_lowercase();
    lower.ends_with(".workers.dev")
        || lower.ends_with(".pages.dev")
        || lower.ends_with(".trycloudflare.com")
        || lower.ends_with(".argotunnel.com")
}

/// Filter resolved `SocketAddr` candidates for DNS pollution while exempting
/// local TUN Fake-IPs (`198.18.0.0/15`, `fc00::/7`) and self-hosted non-CF hosts.
pub(super) fn filter_resolved_edges(host: &str, addrs: Vec<SocketAddr>) -> EdgeFilterResult {
    let cf_managed = is_cloudflare_managed_host(host);
    let has_any_cf_ip = addrs.iter().any(|a| is_cloudflare_edge_ip(a.ip()));

    // Self-hosted non-Cloudflare domains (and loopback) are never filtered.
    if !cf_managed && !has_any_cf_ip {
        return EdgeFilterResult {
            clean: addrs,
            polluted: Vec::new(),
        };
    }

    let mut clean_v6 = Vec::new();
    let mut clean_v4 = Vec::new();
    let mut polluted = Vec::new();

    for addr in addrs {
        let ip = addr.ip();
        if is_cloudflare_edge_ip(ip) || is_proxy_fake_ip(&ip.to_string()) {
            match ip {
                IpAddr::V6(_) if clean_v6.len() < 4 => clean_v6.push(addr),
                IpAddr::V4(_) if clean_v4.len() < 4 => clean_v4.push(addr),
                _ => {}
            }
        } else {
            polluted.push(ip);
        }
    }

    // Interleave IPv6 and IPv4 so concurrent racing covers both families early.
    let mut clean = Vec::with_capacity(clean_v6.len() + clean_v4.len());
    let max_len = clean_v6.len().max(clean_v4.len());
    for i in 0..max_len {
        if let Some(&a) = clean_v6.get(i) {
            clean.push(a);
        }
        if let Some(&a) = clean_v4.get(i) {
            clean.push(a);
        }
    }

    EdgeFilterResult { clean, polluted }
}

/// Resolve `host:port`, drop polluted Cloudflare answers (preserving Fake-IPs
/// and self-hosted non-CF endpoints), and race TCP connects across clean targets.
pub(super) async fn connect_direct_edge(host: &str, port: u16) -> Result<TcpStream, WanError> {
    // Literal IP addresses skip DNS filtering altogether.
    if let Ok(ip) = host.parse::<IpAddr>() {
        return TcpStream::connect(SocketAddr::new(ip, port))
            .await
            .map_err(|e| WanError::Signaling(format!("rendezvous connect failed: {e}")));
    }

    let resolved: Vec<SocketAddr> = lookup_host((host, port))
        .await
        .map_err(|e| WanError::Signaling(format!("rendezvous DNS lookup failed: {e}")))?
        .collect();

    if resolved.is_empty() {
        return Err(WanError::Signaling(format!(
            "rendezvous DNS lookup returned no addresses for {host}"
        )));
    }

    let filtered = filter_resolved_edges(host, resolved);
    if !filtered.polluted.is_empty() {
        tracing::warn!(
            host = %host,
            polluted = ?filtered.polluted,
            clean_count = filtered.clean.len(),
            "dropped suspected DNS-polluted addresses for Cloudflare signalling host"
        );
    }

    if filtered.clean.is_empty() {
        return Err(WanError::Signaling(format!(
            "DNS resolution for {host} returned only polluted addresses: {:?}",
            filtered.polluted
        )));
    }

    if filtered.clean.len() == 1 {
        return TcpStream::connect(filtered.clean[0])
            .await
            .map_err(|e| WanError::Signaling(format!("rendezvous connect failed: {e}")));
    }

    // Race clean IPv6/IPv4 candidates concurrently; first connected TCP stream wins.
    let mut set = JoinSet::new();
    for addr in filtered.clean {
        set.spawn(async move { TcpStream::connect(addr).await });
    }

    let mut last_err = None;
    while let Some(joined) = set.join_next().await {
        match joined {
            Ok(Ok(stream)) => {
                set.abort_all();
                return Ok(stream);
            }
            Ok(Err(e)) => last_err = Some(e),
            Err(_) => {}
        }
    }

    Err(WanError::Signaling(format!(
        "rendezvous connect failed: {}",
        last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "all edge candidates failed".into())
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn polluted_ip_for_workers_dev_is_filtered_out() {
        let res = filter_resolved_edges(
            "luciola.example.workers.dev",
            vec![sa("103.73.220.188:443"), sa("104.21.1.1:443")],
        );
        assert_eq!(res.clean, vec![sa("104.21.1.1:443")]);
        assert_eq!(
            res.polluted,
            vec!["103.73.220.188".parse::<IpAddr>().unwrap()]
        );
    }

    #[test]
    fn all_polluted_workers_dev_yields_empty_clean_list() {
        let res = filter_resolved_edges(
            "luciola.example.workers.dev",
            vec![sa("103.73.220.188:443"), sa("31.13.72.1:443")],
        );
        assert!(res.clean.is_empty());
        assert_eq!(res.polluted.len(), 2);
    }

    #[test]
    fn tun_fake_ips_are_exempt_from_pollution_filter() {
        let res = filter_resolved_edges(
            "luciola.example.workers.dev",
            vec![sa("198.18.0.5:443"), sa("[fdfe:dcba:9876::5]:443")],
        );
        assert_eq!(res.clean.len(), 2);
        assert!(res.polluted.is_empty());
    }

    #[test]
    fn self_hosted_non_cloudflare_domain_is_not_filtered() {
        let res = filter_resolved_edges(
            "relay.selfhosted.example",
            vec![sa("203.0.113.10:443"), sa("[2001:db8::10]:443")],
        );
        assert_eq!(res.clean.len(), 2);
        assert!(res.polluted.is_empty());
    }

    #[test]
    fn mixed_custom_cf_domain_filters_polluted_while_interleaving_v6_v4() {
        let res = filter_resolved_edges(
            "signal.custom.example",
            vec![
                sa("103.73.220.188:443"),
                sa("104.21.1.1:443"),
                sa("[2606:4700::1]:443"),
            ],
        );
        assert_eq!(
            res.clean,
            vec![sa("[2606:4700::1]:443"), sa("104.21.1.1:443")]
        );
        assert_eq!(
            res.polluted,
            vec!["103.73.220.188".parse::<IpAddr>().unwrap()]
        );
    }

    #[tokio::test]
    async fn connect_direct_edge_connects_to_loopback_listener() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accept = tokio::spawn(async move { listener.accept().await.unwrap() });
        let stream = connect_direct_edge("127.0.0.1", port).await.unwrap();
        assert_eq!(stream.peer_addr().unwrap().port(), port);
        let _ = accept.await.unwrap();
    }
}
