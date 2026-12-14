//! LAN-DNS client for `deploy/lan-dns-worker`.
//!
//! Registers private RFC 1918 / CGNAT IPv4 `A` records and `_acme-challenge`
//! `TXT` records using Ed25519 device-key ownership proofs (`<slug>-<shortId>`).

use ed25519_dalek::{Signer, SigningKey};
use rand::RngCore;
use rustls::pki_types::ServerName;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const MAX_HTTP_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const HTTP_TIMEOUT: Duration = Duration::from_secs(30);

/// Errors returned by LAN-DNS registration and HTTP transport.
#[derive(Debug, Error)]
pub enum LanDnsError {
    /// Provided IPv4 address is not a private LAN / CGNAT address.
    #[error("non-private IPv4 address rejected: {0}")]
    NonPrivateIp(Ipv4Addr),
    /// Invalid URL or hostname configuration.
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),
    /// Local filesystem persistence error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Network or TLS transport failure.
    #[error("HTTP transport error: {0}")]
    Transport(String),
    /// Remote worker rejected the request with non-2xx HTTP status.
    #[error("LAN-DNS worker returned HTTP {status}: {body}")]
    WorkerRejected {
        /// HTTP status code returned by the worker.
        status: u16,
        /// Response body returned by the worker.
        body: String,
    },
}

/// Persistent Ed25519 device identity owning `<slug>-<short_id><zone_suffix>`.
#[derive(Clone)]
pub struct LanDnsIdentity {
    signing_key: SigningKey,
}

impl std::fmt::Debug for LanDnsIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LanDnsIdentity")
            .field("short_id", &self.short_id())
            .field("pubkey_hex", &self.pubkey_hex())
            .finish()
    }
}

impl LanDnsIdentity {
    /// Generate a fresh random Ed25519 device identity.
    pub fn generate() -> Self {
        let mut seed = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut seed);
        Self {
            signing_key: SigningKey::from_bytes(&seed),
        }
    }

    /// Construct a device identity deterministically from a 32-byte Ed25519 seed.
    pub fn from_seed_bytes(seed: [u8; 32]) -> Self {
        Self {
            signing_key: SigningKey::from_bytes(&seed),
        }
    }

    /// Load an existing Ed25519 seed from `path`, or generate and persist a new one (`0600`).
    pub fn load_or_create(path: &Path) -> Result<Self, LanDnsError> {
        if path.exists() {
            let text = std::fs::read_to_string(path)?;
            let raw = hex_decode(text.trim())
                .ok_or_else(|| LanDnsError::InvalidConfig("corrupted identity seed hex".into()))?;
            if raw.len() != 32 {
                return Err(LanDnsError::InvalidConfig(
                    "identity seed must be 32 bytes".into(),
                ));
            }
            let mut seed = [0u8; 32];
            seed.copy_from_slice(&raw);
            return Ok(Self::from_seed_bytes(seed));
        }

        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let id = Self::generate();
        let hex = hex_encode(&id.signing_key.to_bytes());
        write_secret_file(path, hex.as_bytes())?;
        Ok(id)
    }

    /// Raw 32-byte Ed25519 verifying public key bytes.
    pub fn pubkey_bytes(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    /// Lowercase 64-char hex Ed25519 public key.
    pub fn pubkey_hex(&self) -> String {
        hex_encode(&self.pubkey_bytes())
    }

    /// Stable 6-hex-char device short ID (`SHA-256(pubkey)[..3]`), matching `deploy/lan-dns-worker`.
    pub fn short_id(&self) -> String {
        let digest = Sha256::digest(self.pubkey_bytes());
        hex_encode(&digest[..3])
    }

    /// Derive a worker-compliant hostname `<sanitized-slug>-<short_id><zone_suffix>`.
    pub fn hostname(&self, slug: &str, zone_suffix: &str) -> Result<String, LanDnsError> {
        let suffix = normalize_zone_suffix(zone_suffix)?;
        let short_id = self.short_id();
        let sanitized = sanitize_slug(slug);
        let max_slug_len = 41usize.saturating_sub(1 + short_id.len());
        let mut prefix: String = sanitized.chars().take(max_slug_len).collect();
        while prefix.ends_with('-') {
            prefix.pop();
        }
        if prefix.is_empty() {
            prefix = "host".to_string();
        }
        Ok(format!("{prefix}-{short_id}{suffix}"))
    }

    /// Sign a canonical UTF-8 payload with Ed25519 and return lowercase 128-char hex.
    pub fn sign_hex(&self, message: &str) -> String {
        let sig = self.signing_key.sign(message.as_bytes());
        hex_encode(&sig.to_bytes())
    }
}

/// Strict RFC 1918 + CGNAT (`100.64.0.0/10`) private IPv4 check matching `deploy/lan-dns-worker`.
pub fn is_private_lan_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    a == 10
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 168)
        || (a == 100 && (64..=127).contains(&b))
}

/// Client for updating LAN `A` records and ACME DNS-01 `TXT` records via `deploy/lan-dns-worker`.
#[derive(Debug, Clone)]
pub struct LanDnsClient {
    worker_base_url: String,
    zone_suffix: String,
    identity: LanDnsIdentity,
}

#[derive(Serialize)]
struct LanDnsUpdatePayload<'a> {
    hostname: &'a str,
    lan_ipv4: String,
    timestamp_sec: u64,
    nonce: String,
    pubkey_hex: String,
    signature_hex: String,
}

#[derive(Serialize)]
struct AcmeTxtPayload<'a> {
    hostname: &'a str,
    txt_value: &'a str,
    timestamp_sec: u64,
    nonce: String,
    pubkey_hex: String,
    signature_hex: String,
}

impl LanDnsClient {
    /// Construct a new LAN-DNS worker client.
    pub fn new(
        worker_base_url: impl Into<String>,
        zone_suffix: impl Into<String>,
        identity: LanDnsIdentity,
    ) -> Result<Self, LanDnsError> {
        let base = worker_base_url.into().trim().trim_end_matches('/').to_string();
        if !base.starts_with("https://") && !base.starts_with("http://") {
            return Err(LanDnsError::InvalidConfig(format!(
                "worker_base_url must start with http:// or https://, got: {base}"
            )));
        }
        let suffix = normalize_zone_suffix(&zone_suffix.into())?;
        Ok(Self {
            worker_base_url: base,
            zone_suffix: suffix,
            identity,
        })
    }

    /// Borrow the underlying device identity.
    pub fn identity(&self) -> &LanDnsIdentity {
        &self.identity
    }

    /// Normalized zone suffix (e.g. `.lan.diyunc.cc`).
    pub fn zone_suffix(&self) -> &str {
        &self.zone_suffix
    }

    /// Derive this device's owned hostname for `slug`.
    pub fn hostname_for_slug(&self, slug: &str) -> Result<String, LanDnsError> {
        self.identity.hostname(slug, &self.zone_suffix)
    }

    /// Register or update the private LAN IPv4 `A` record (`PUT /v1/lan-dns`).
    pub async fn register_lan_ip(
        &self,
        hostname: &str,
        lan_ipv4: Ipv4Addr,
    ) -> Result<(), LanDnsError> {
        if !is_private_lan_ipv4(lan_ipv4) {
            return Err(LanDnsError::NonPrivateIp(lan_ipv4));
        }
        let host_lower = hostname.to_ascii_lowercase();
        let timestamp_sec = now_unix_sec();
        let nonce = random_nonce_hex();
        let ip_str = lan_ipv4.to_string();
        let canonical = format!("lan-dns|{host_lower}|{ip_str}|{timestamp_sec}|{nonce}");
        let signature_hex = self.identity.sign_hex(&canonical);

        let payload = LanDnsUpdatePayload {
            hostname: &host_lower,
            lan_ipv4: ip_str,
            timestamp_sec,
            nonce,
            pubkey_hex: self.identity.pubkey_hex(),
            signature_hex,
        };
        let body = serde_json::to_vec(&payload)
            .map_err(|e| LanDnsError::InvalidConfig(e.to_string()))?;

        let url = format!("{}/v1/lan-dns", self.worker_base_url);
        let resp = http_request(
            "PUT",
            &url,
            &[("Content-Type", "application/json")],
            Some(&body),
        )
        .await?;
        if !(200..300).contains(&resp.status) {
            return Err(LanDnsError::WorkerRejected {
                status: resp.status,
                body: String::from_utf8_lossy(&resp.body).into_owned(),
            });
        }
        Ok(())
    }

    /// Upsert the `_acme-challenge.<hostname>` `TXT` record (`POST /v1/acme-txt`).
    pub async fn set_acme_txt(
        &self,
        hostname: &str,
        txt_value: &str,
    ) -> Result<(), LanDnsError> {
        if txt_value.is_empty() {
            return Err(LanDnsError::InvalidConfig("txt_value cannot be empty".into()));
        }
        let host_lower = hostname.to_ascii_lowercase();
        let timestamp_sec = now_unix_sec();
        let nonce = random_nonce_hex();
        let canonical = format!("acme-txt|{host_lower}|{txt_value}|{timestamp_sec}|{nonce}");
        let signature_hex = self.identity.sign_hex(&canonical);

        let payload = AcmeTxtPayload {
            hostname: &host_lower,
            txt_value,
            timestamp_sec,
            nonce,
            pubkey_hex: self.identity.pubkey_hex(),
            signature_hex,
        };
        let body = serde_json::to_vec(&payload)
            .map_err(|e| LanDnsError::InvalidConfig(e.to_string()))?;

        let url = format!("{}/v1/acme-txt", self.worker_base_url);
        let resp = http_request(
            "POST",
            &url,
            &[("Content-Type", "application/json")],
            Some(&body),
        )
        .await?;
        if !(200..300).contains(&resp.status) {
            return Err(LanDnsError::WorkerRejected {
                status: resp.status,
                body: String::from_utf8_lossy(&resp.body).into_owned(),
            });
        }
        Ok(())
    }
}

/// Minimal HTTP/1.1 response returned by the internal rustls transport.
#[derive(Debug, Clone)]
pub(crate) struct HttpResponse {
    pub(crate) status: u16,
    pub(crate) headers: HashMap<String, String>,
    pub(crate) body: Vec<u8>,
}

impl HttpResponse {
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(&name.to_ascii_lowercase()).map(|s| s.as_str())
    }
}

struct ParsedUrl {
    https: bool,
    host: String,
    port: u16,
    path_and_query: String,
}

fn parse_url(url: &str) -> Result<ParsedUrl, LanDnsError> {
    let (https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(LanDnsError::InvalidConfig(format!("unsupported URL scheme: {url}")));
    };

    let (authority, path_and_query) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, "/".to_string()),
    };
    if authority.is_empty() {
        return Err(LanDnsError::InvalidConfig(format!("missing host in URL: {url}")));
    }

    let default_port = if https { 443 } else { 80 };
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let end = stripped
            .find(']')
            .ok_or_else(|| LanDnsError::InvalidConfig(format!("malformed IPv6 host: {url}")))?;
        let h = &stripped[..end];
        let after = &stripped[end + 1..];
        let p = if let Some(ps) = after.strip_prefix(':') {
            ps.parse::<u16>()
                .map_err(|_| LanDnsError::InvalidConfig(format!("invalid port in URL: {url}")))?
        } else {
            default_port
        };
        (h.to_string(), p)
    } else if let Some((h, ps)) = authority.rsplit_once(':') {
        let p = ps
            .parse::<u16>()
            .map_err(|_| LanDnsError::InvalidConfig(format!("invalid port in URL: {url}")))?;
        (h.to_string(), p)
    } else {
        (authority.to_string(), default_port)
    };

    Ok(ParsedUrl {
        https,
        host,
        port,
        path_and_query,
    })
}

fn tls_client_config() -> Arc<rustls::ClientConfig> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

/// Perform a minimal HTTP/1.1 request over plain TCP (`http://`) or rustls (`https://`).
pub(crate) async fn http_request(
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
) -> Result<HttpResponse, LanDnsError> {
    let parsed = parse_url(url)?;
    let addr = if parsed.host.contains(':') {
        format!("[{}]:{}", parsed.host, parsed.port)
    } else {
        format!("{}:{}", parsed.host, parsed.port)
    };

    let host_header = if (parsed.https && parsed.port == 443) || (!parsed.https && parsed.port == 80) {
        parsed.host.clone()
    } else if parsed.host.contains(':') {
        format!("[{}]:{}", parsed.host, parsed.port)
    } else {
        format!("{}:{}", parsed.host, parsed.port)
    };

    let mut req = format!(
        "{method} {} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: luciola-remote-web/0.18\r\nAccept: */*\r\nConnection: close\r\n",
        parsed.path_and_query
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if let Some(b) = body {
        req.push_str(&format!("Content-Length: {}\r\n", b.len()));
    } else if matches!(method, "POST" | "PUT") {
        req.push_str("Content-Length: 0\r\n");
    }
    req.push_str("\r\n");

    let mut addrs: Vec<std::net::SocketAddr> = tokio::time::timeout(HTTP_TIMEOUT, tokio::net::lookup_host(&addr))
        .await
        .map_err(|_| LanDnsError::Transport(format!("DNS lookup timeout for {addr}")))?
        .map_err(|e| LanDnsError::Transport(format!("DNS lookup for {addr} failed: {e}")))?
        .collect();
    if addrs.is_empty() {
        return Err(LanDnsError::Transport(format!("no addresses resolved for {addr}")));
    }
    addrs.sort_by_key(|a| if a.is_ipv4() { 0 } else { 1 });

    let per_addr_timeout = Duration::from_secs(6);
    let mut last_err: Option<String> = None;
    let mut connected_tcp: Option<TcpStream> = None;
    for sa in addrs {
        match tokio::time::timeout(per_addr_timeout, TcpStream::connect(sa)).await {
            Ok(Ok(s)) => {
                connected_tcp = Some(s);
                break;
            }
            Ok(Err(e)) => last_err = Some(format!("connect to {sa} failed: {e}")),
            Err(_) => last_err = Some(format!("connect timeout to {sa}")),
        }
    }
    let tcp = connected_tcp.ok_or_else(|| {
        LanDnsError::Transport(last_err.unwrap_or_else(|| format!("connect to {addr} failed")))
    })?;

    if parsed.https {
        let connector = TlsConnector::from(tls_client_config());
        let server_name = ServerName::try_from(parsed.host.clone())
            .map_err(|e| LanDnsError::InvalidConfig(format!("invalid TLS SNI {}: {e}", parsed.host)))?;
        let mut tls = tokio::time::timeout(HTTP_TIMEOUT, connector.connect(server_name, tcp))
            .await
            .map_err(|_| LanDnsError::Transport(format!("TLS handshake timeout to {addr}")))?
            .map_err(|e| LanDnsError::Transport(format!("TLS handshake to {addr} failed: {e}")))?;
        exchange_http(&mut tls, method, req.as_bytes(), body).await
    } else {
        let mut stream = tcp;
        exchange_http(&mut stream, method, req.as_bytes(), body).await
    }
}

async fn exchange_http<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    method: &str,
    head: &[u8],
    body: Option<&[u8]>,
) -> Result<HttpResponse, LanDnsError> {
    tokio::time::timeout(HTTP_TIMEOUT, async {
        stream.write_all(head).await?;
        if let Some(b) = body {
            if !b.is_empty() {
                stream.write_all(b).await?;
            }
        }
        stream.flush().await?;
        Ok::<(), std::io::Error>(())
    })
    .await
    .map_err(|_| LanDnsError::Transport("HTTP write timeout".into()))?
    .map_err(|e| LanDnsError::Transport(format!("HTTP write failed: {e}")))?;

    let mut raw = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let header_end = tokio::time::timeout(HTTP_TIMEOUT, async {
        loop {
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&chunk[..n]);
            if raw.len() > MAX_HTTP_RESPONSE_BYTES {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "HTTP response exceeded size limit",
                ));
            }
            if let Some(pos) = find_header_end(&raw) {
                return Ok(Some(pos));
            }
        }
        Ok(find_header_end(&raw))
    })
    .await
    .map_err(|_| LanDnsError::Transport("HTTP read header timeout".into()))?
    .map_err(|e| LanDnsError::Transport(format!("HTTP read header failed: {e}")))?
    .ok_or_else(|| LanDnsError::Transport("incomplete HTTP response headers".into()))?;

    let header_text = String::from_utf8_lossy(&raw[..header_end]);
    let mut lines = header_text.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| LanDnsError::Transport("missing HTTP status line".into()))?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| LanDnsError::Transport(format!("malformed status line: {status_line}")))?;

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    if method.eq_ignore_ascii_case("HEAD") || status == 204 || status == 304 {
        return Ok(HttpResponse {
            status,
            headers,
            body: Vec::new(),
        });
    }

    let mut body_buf = raw[(header_end + 4)..].to_vec();
    let content_length = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok());
    let is_chunked = headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));

    tokio::time::timeout(HTTP_TIMEOUT, async {
        if let Some(len) = content_length {
            while body_buf.len() < len {
                let n = stream.read(&mut chunk).await?;
                if n == 0 {
                    break;
                }
                body_buf.extend_from_slice(&chunk[..n]);
                if body_buf.len() > MAX_HTTP_RESPONSE_BYTES {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "HTTP body exceeded size limit",
                    ));
                }
            }
            body_buf.truncate(len);
        } else {
            loop {
                let n = stream.read(&mut chunk).await?;
                if n == 0 {
                    break;
                }
                body_buf.extend_from_slice(&chunk[..n]);
                if body_buf.len() > MAX_HTTP_RESPONSE_BYTES {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "HTTP body exceeded size limit",
                    ));
                }
            }
        }
        Ok::<(), std::io::Error>(())
    })
    .await
    .map_err(|_| LanDnsError::Transport("HTTP read body timeout".into()))?
    .map_err(|e| LanDnsError::Transport(format!("HTTP read body failed: {e}")))?;

    let body = if is_chunked {
        decode_chunked(&body_buf)?
    } else {
        body_buf
    };

    Ok(HttpResponse {
        status,
        headers,
        body,
    })
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn decode_chunked(input: &[u8]) -> Result<Vec<u8>, LanDnsError> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < input.len() {
        let Some(rel) = input[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_line = std::str::from_utf8(&input[pos..pos + rel])
            .map_err(|_| LanDnsError::Transport("invalid chunked size UTF-8".into()))?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| LanDnsError::Transport(format!("invalid chunk size: {size_hex}")))?;
        pos += rel + 2;
        if size == 0 {
            break;
        }
        if pos + size > input.len() {
            return Err(LanDnsError::Transport("truncated chunked body".into()));
        }
        out.extend_from_slice(&input[pos..pos + size]);
        pos += size;
        if input.get(pos..pos + 2) == Some(b"\r\n") {
            pos += 2;
        }
    }
    Ok(out)
}

fn normalize_zone_suffix(suffix: &str) -> Result<String, LanDnsError> {
    let s = suffix.trim().to_ascii_lowercase();
    if s.is_empty() {
        return Err(LanDnsError::InvalidConfig("zone_suffix cannot be empty".into()));
    }
    let normalized = if s.starts_with('.') { s } else { format!(".{s}") };
    if normalized.len() < 4 || !normalized[1..].contains('.') {
        return Err(LanDnsError::InvalidConfig(format!(
            "invalid zone_suffix: {suffix}"
        )));
    }
    Ok(normalized)
}

fn sanitize_slug(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in raw.chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_alphanumeric() {
            out.push(lower);
            prev_dash = false;
        } else if !out.is_empty() && !prev_dash {
            out.push('-');
            prev_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    out
}

pub(crate) fn now_unix_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn random_nonce_hex() -> String {
    let mut bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut bytes);
    hex_encode(&bytes)
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

pub(crate) fn hex_decode(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let bytes = hex.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = from_hex_digit(bytes[i])?;
        let lo = from_hex_digit(bytes[i + 1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn from_hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub(crate) fn write_secret_file(path: &Path, bytes: &[u8]) -> Result<(), std::io::Error> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};

    #[test]
    fn private_ipv4_validation_matches_worker_policy() {
        assert!(is_private_lan_ipv4(Ipv4Addr::new(10, 0, 0, 1)));
        assert!(is_private_lan_ipv4(Ipv4Addr::new(172, 16, 0, 1)));
        assert!(is_private_lan_ipv4(Ipv4Addr::new(172, 31, 255, 254)));
        assert!(is_private_lan_ipv4(Ipv4Addr::new(192, 168, 1, 42)));
        assert!(is_private_lan_ipv4(Ipv4Addr::new(100, 64, 1, 2)));
        assert!(is_private_lan_ipv4(Ipv4Addr::new(100, 127, 255, 1)));

        assert!(!is_private_lan_ipv4(Ipv4Addr::new(127, 0, 0, 1)));
        assert!(!is_private_lan_ipv4(Ipv4Addr::new(172, 15, 0, 1)));
        assert!(!is_private_lan_ipv4(Ipv4Addr::new(172, 32, 0, 1)));
        assert!(!is_private_lan_ipv4(Ipv4Addr::new(8, 8, 8, 8)));
        assert!(!is_private_lan_ipv4(Ipv4Addr::new(1, 1, 1, 1)));
    }

    #[test]
    fn hostname_derivation_and_ed25519_signature_roundtrip() {
        let id = LanDnsIdentity::from_seed_bytes([7u8; 32]);
        let short_id = id.short_id();
        assert_eq!(short_id.len(), 6);

        let host = id.hostname("My MacBook Pro!!", ".lan.diyunc.cc").unwrap();
        assert!(host.ends_with(&format!("-{short_id}.lan.diyunc.cc")));
        assert!(host.starts_with("my-macbook-pro-"));

        let canonical = format!("lan-dns|{host}|192.168.1.50|1797240000|abcdef0123456789");
        let sig_hex = id.sign_hex(&canonical);
        let sig_bytes = hex_decode(&sig_hex).unwrap();
        let vk = VerifyingKey::from_bytes(&id.pubkey_bytes()).unwrap();
        let sig = Signature::from_slice(&sig_bytes).unwrap();
        vk.verify(canonical.as_bytes(), &sig).unwrap();
    }
}
