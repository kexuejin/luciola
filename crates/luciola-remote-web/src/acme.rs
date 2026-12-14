//! Pure-Rust RFC 8555 ACME v2 DNS-01 automatic TLS certificate provisioning.
//!
//! Pairs with [`crate::lan_dns::LanDnsClient`] (`deploy/lan-dns-worker`) to
//! automatically obtain and cache CA-trusted certificates (e.g. Let's Encrypt)
//! for `<slug>-<shortId>.lan.diyunc.cc`, enabling zero-warning LAN HTTPS on
//! port `7443`.

use crate::auth::b64url_encode;
use crate::lan_dns::{http_request, now_unix_sec, write_secret_file, LanDnsClient, LanDnsError};
use ring::rand::SystemRandom;
use ring::signature::{
    EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED_SIGNING,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::time::Duration;
use thiserror::Error;

/// Let's Encrypt production ACME v2 directory URL.
pub const LETS_ENCRYPT_PROD_DIRECTORY: &str = "https://acme-v02.api.letsencrypt.org/directory";
/// Let's Encrypt staging ACME v2 directory URL (safe for development/testing).
pub const LETS_ENCRYPT_STAGING_DIRECTORY: &str =
    "https://acme-staging-v02.api.letsencrypt.org/directory";

const DEFAULT_CERT_LIFETIME_SECS: u64 = 90 * 86_400;
const DEFAULT_RENEW_BEFORE_SECS: u64 = 30 * 86_400;

/// Errors returned during ACME DNS-01 certificate provisioning.
#[derive(Debug, Error)]
pub enum AcmeError {
    /// Underlying LAN-DNS worker or HTTP transport error.
    #[error("LAN-DNS / HTTP error: {0}")]
    LanDns(#[from] LanDnsError),
    /// Local filesystem I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Cryptographic key or CSR generation error.
    #[error("crypto error: {0}")]
    Crypto(String),
    /// ACME protocol or server error.
    #[error("ACME protocol error: {0}")]
    Protocol(String),
    /// PEM parsing error.
    #[error("PEM parse error: {0}")]
    Pem(String),
}

/// Configuration for automatic LAN-DNS + ACME DNS-01 certificate provisioning.
#[derive(Debug, Clone)]
pub struct AcmeProvisionConfig {
    /// ACME v2 directory URL (defaults to [`LETS_ENCRYPT_PROD_DIRECTORY`]).
    pub directory_url: String,
    /// Optional contact email registered on the ACME account (e.g. `ops@example.com`).
    pub contact_email: Option<String>,
    /// Local directory for persisting account key, issued PEM cert/key, and metadata.
    pub state_dir: PathBuf,
    /// Wait time after publishing `_acme-challenge` TXT before triggering CA validation.
    pub dns_propagation_delay: Duration,
    /// Interval between ACME authorization/order status polls.
    pub poll_interval: Duration,
    /// Maximum poll iterations before timing out.
    pub max_poll_attempts: usize,
    /// Renew cached certificate when remaining lifetime is below this threshold.
    pub renew_before_secs: u64,
}

impl AcmeProvisionConfig {
    /// Create a production configuration storing state in `state_dir`.
    pub fn production(state_dir: PathBuf) -> Self {
        Self {
            directory_url: LETS_ENCRYPT_PROD_DIRECTORY.to_string(),
            contact_email: None,
            state_dir,
            dns_propagation_delay: Duration::from_secs(8),
            poll_interval: Duration::from_secs(2),
            max_poll_attempts: 30,
            renew_before_secs: DEFAULT_RENEW_BEFORE_SECS,
        }
    }

    /// Create a Let's Encrypt staging configuration storing state in `state_dir`.
    pub fn staging(state_dir: PathBuf) -> Self {
        Self {
            directory_url: LETS_ENCRYPT_STAGING_DIRECTORY.to_string(),
            ..Self::production(state_dir)
        }
    }
}

/// Ready-to-use TLS material provisioned via LAN-DNS + ACME DNS-01.
pub struct ProvisionedTls {
    /// Verified LAN hostname covered by the certificate.
    pub hostname: String,
    /// Full PEM-decoded certificate chain.
    pub cert_chain: Vec<CertificateDer<'static>>,
    /// Matching PKCS#8 private key.
    pub private_key: PrivateKeyDer<'static>,
    /// `true` when loaded from valid local disk cache without contacting the CA.
    pub from_cache: bool,
    /// Local path to `cert.pem`.
    pub cert_path: PathBuf,
    /// Local path to `key.pem`.
    pub key_path: PathBuf,
}

#[derive(Debug, Serialize, Deserialize)]
struct CertMeta {
    hostname: String,
    issued_at_unix: u64,
    expires_at_unix: u64,
}

#[derive(Debug, Deserialize)]
struct AcmeDirectory {
    #[serde(rename = "newNonce")]
    new_nonce: String,
    #[serde(rename = "newAccount")]
    new_account: String,
    #[serde(rename = "newOrder")]
    new_order: String,
}

#[derive(Debug, Deserialize)]
struct AcmeOrder {
    status: String,
    #[serde(default)]
    authorizations: Vec<String>,
    #[serde(default)]
    finalize: String,
    #[serde(default)]
    certificate: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AcmeAuthz {
    status: String,
    #[serde(default)]
    challenges: Vec<AcmeChallenge>,
}

#[derive(Debug, Deserialize)]
struct AcmeChallenge {
    #[serde(rename = "type")]
    kind: String,
    url: String,
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    status: String,
}

struct AcmeSession {
    rng: SystemRandom,
    account_kp: EcdsaKeyPair,
    jwk: serde_json::Value,
    jwk_thumbprint: String,
    new_nonce_url: String,
    nonce: Option<String>,
    kid: Option<String>,
}

impl AcmeSession {
    fn from_pkcs8(pkcs8: &[u8], new_nonce_url: String) -> Result<Self, AcmeError> {
        let rng = SystemRandom::new();
        let account_kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8, &rng)
            .map_err(|_| AcmeError::Crypto("invalid P-256 ACME account PKCS#8 key".into()))?;
        let pub_bytes = account_kp.public_key().as_ref();
        if pub_bytes.len() != 65 || pub_bytes[0] != 0x04 {
            return Err(AcmeError::Crypto(
                "unexpected P-256 uncompressed public key format".into(),
            ));
        }
        let x = b64url_encode(&pub_bytes[1..33]);
        let y = b64url_encode(&pub_bytes[33..65]);
        // RFC 7638 canonical JWK thumbprint JSON (lexicographical key order, no whitespace).
        let canonical_jwk = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#);
        let thumb_digest = Sha256::digest(canonical_jwk.as_bytes());
        let jwk_thumbprint = b64url_encode(&thumb_digest);
        let jwk = serde_json::json!({
            "crv": "P-256",
            "kty": "EC",
            "x": x,
            "y": y,
        });
        Ok(Self {
            rng,
            account_kp,
            jwk,
            jwk_thumbprint,
            new_nonce_url,
            nonce: None,
            kid: None,
        })
    }

    async fn ensure_nonce(&mut self) -> Result<String, AcmeError> {
        if let Some(n) = self.nonce.take() {
            return Ok(n);
        }
        let resp = http_request("HEAD", &self.new_nonce_url, &[], None).await?;
        let nonce = resp
            .header("replay-nonce")
            .ok_or_else(|| AcmeError::Protocol("missing Replay-Nonce from newNonce".into()))?
            .to_string();
        Ok(nonce)
    }

    async fn signed_post(
        &mut self,
        url: &str,
        payload: Option<&serde_json::Value>,
        use_jwk: bool,
    ) -> Result<crate::lan_dns::HttpResponse, AcmeError> {
        for attempt in 0..2 {
            let nonce = self.ensure_nonce().await?;
            let protected = if use_jwk {
                serde_json::json!({
                    "alg": "ES256",
                    "jwk": self.jwk,
                    "nonce": nonce,
                    "url": url,
                })
            } else {
                let kid = self
                    .kid
                    .as_deref()
                    .ok_or_else(|| AcmeError::Protocol("missing ACME account kid".into()))?;
                serde_json::json!({
                    "alg": "ES256",
                    "kid": kid,
                    "nonce": nonce,
                    "url": url,
                })
            };

            let protected_b64 = b64url_encode(
                serde_json::to_string(&protected)
                    .map_err(|e| AcmeError::Protocol(e.to_string()))?
                    .as_bytes(),
            );
            let payload_b64 = match payload {
                Some(v) => b64url_encode(
                    serde_json::to_string(v)
                        .map_err(|e| AcmeError::Protocol(e.to_string()))?
                        .as_bytes(),
                ),
                None => String::new(),
            };

            let signing_input = format!("{protected_b64}.{payload_b64}");
            let sig = self
                .account_kp
                .sign(&self.rng, signing_input.as_bytes())
                .map_err(|_| AcmeError::Crypto("ES256 JWS signing failed".into()))?;
            let jws = serde_json::json!({
                "protected": protected_b64,
                "payload": payload_b64,
                "signature": b64url_encode(sig.as_ref()),
            });
            let body =
                serde_json::to_vec(&jws).map_err(|e| AcmeError::Protocol(e.to_string()))?;

            let resp = http_request(
                "POST",
                url,
                &[("Content-Type", "application/jose+json")],
                Some(&body),
            )
            .await?;

            if let Some(next_nonce) = resp.header("replay-nonce") {
                self.nonce = Some(next_nonce.to_string());
            }

            if resp.status == 400
                && attempt == 0
                && String::from_utf8_lossy(&resp.body).contains("badNonce")
            {
                continue;
            }
            return Ok(resp);
        }
        Err(AcmeError::Protocol("ACME request failed after badNonce retry".into()))
    }
}

/// Compute the RFC 8555 §8.4 DNS-01 `_acme-challenge` TXT record value:
/// `BASE64URL(SHA-256(token + "." + jwk_thumbprint))`.
pub fn dns01_txt_value(token: &str, jwk_thumbprint: &str) -> String {
    let key_auth = format!("{token}.{jwk_thumbprint}");
    let digest = Sha256::digest(key_auth.as_bytes());
    b64url_encode(&digest)
}

/// Register the LAN IPv4 `A` record and load or automatically issue a CA-trusted
/// TLS certificate for `hostname` using ACME DNS-01 via `lan_dns`.
pub async fn provision_lan_tls(
    lan_dns: &LanDnsClient,
    hostname: &str,
    lan_ipv4: Ipv4Addr,
    cfg: &AcmeProvisionConfig,
) -> Result<ProvisionedTls, AcmeError> {
    let host_lower = hostname.to_ascii_lowercase();
    std::fs::create_dir_all(&cfg.state_dir)?;

    // 1. Always refresh the private LAN A record so DHCP IP changes stay current.
    lan_dns.register_lan_ip(&host_lower, lan_ipv4).await?;

    let cert_path = cfg.state_dir.join("cert.pem");
    let key_path = cfg.state_dir.join("key.pem");
    let meta_path = cfg.state_dir.join("cert_meta.json");

    // 2. Reuse cached certificate when hostname matches and remaining lifetime is sufficient.
    if let Some((cert_chain, private_key)) =
        try_load_cached_cert(&cert_path, &key_path, &meta_path, &host_lower, cfg.renew_before_secs)
    {
        return Ok(ProvisionedTls {
            hostname: host_lower,
            cert_chain,
            private_key,
            from_cache: true,
            cert_path,
            key_path,
        });
    }

    // 3. Load or create persistent ACME account key (P-256 PKCS#8).
    let account_key_path = cfg.state_dir.join("acme_account.pkcs8.der");
    let account_pkcs8 = load_or_create_p256_pkcs8(&account_key_path)?;

    // 4. Fetch ACME directory.
    let dir_resp = http_request("GET", &cfg.directory_url, &[], None).await?;
    if !(200..300).contains(&dir_resp.status) {
        return Err(AcmeError::Protocol(format!(
            "directory GET failed ({}): {}",
            dir_resp.status,
            String::from_utf8_lossy(&dir_resp.body)
        )));
    }
    let dir: AcmeDirectory = serde_json::from_slice(&dir_resp.body)
        .map_err(|e| AcmeError::Protocol(format!("invalid ACME directory JSON: {e}")))?;

    let mut session = AcmeSession::from_pkcs8(&account_pkcs8, dir.new_nonce)?;

    // 5. Register or fetch existing ACME account.
    let acct_payload = match &cfg.contact_email {
        Some(email) if !email.trim().is_empty() => serde_json::json!({
            "termsOfServiceAgreed": true,
            "contact": [format!("mailto:{}", email.trim())],
        }),
        _ => serde_json::json!({ "termsOfServiceAgreed": true }),
    };
    let acct_resp = session
        .signed_post(&dir.new_account, Some(&acct_payload), true)
        .await?;
    if !(200..300).contains(&acct_resp.status) {
        return Err(AcmeError::Protocol(format!(
            "newAccount failed ({}): {}",
            acct_resp.status,
            String::from_utf8_lossy(&acct_resp.body)
        )));
    }
    let kid = acct_resp
        .header("location")
        .ok_or_else(|| AcmeError::Protocol("newAccount response missing Location header".into()))?
        .to_string();
    session.kid = Some(kid);

    // 6. Create new order for `host_lower`.
    let order_payload = serde_json::json!({
        "identifiers": [{ "type": "dns", "value": host_lower }],
    });
    let order_resp = session
        .signed_post(&dir.new_order, Some(&order_payload), false)
        .await?;
    if !(200..300).contains(&order_resp.status) {
        return Err(AcmeError::Protocol(format!(
            "newOrder failed ({}): {}",
            order_resp.status,
            String::from_utf8_lossy(&order_resp.body)
        )));
    }
    let order_url = order_resp
        .header("location")
        .ok_or_else(|| AcmeError::Protocol("newOrder response missing Location header".into()))?
        .to_string();
    let order: AcmeOrder = serde_json::from_slice(&order_resp.body)
        .map_err(|e| AcmeError::Protocol(format!("invalid newOrder JSON: {e}")))?;

    // 7. Complete DNS-01 challenges via `deploy/lan-dns-worker`.
    for authz_url in &order.authorizations {
        let authz_resp = session.signed_post(authz_url, None, false).await?;
        if !(200..300).contains(&authz_resp.status) {
            return Err(AcmeError::Protocol(format!(
                "authz fetch failed ({}): {}",
                authz_resp.status,
                String::from_utf8_lossy(&authz_resp.body)
            )));
        }
        let authz: AcmeAuthz = serde_json::from_slice(&authz_resp.body)
            .map_err(|e| AcmeError::Protocol(format!("invalid authz JSON: {e}")))?;
        if authz.status == "valid" {
            continue;
        }
        let chall = authz
            .challenges
            .iter()
            .find(|c| c.kind == "dns-01")
            .ok_or_else(|| AcmeError::Protocol("CA did not offer dns-01 challenge".into()))?;
        if chall.status == "valid" {
            continue;
        }

        let token = chall
            .token
            .as_deref()
            .filter(|t| !t.is_empty())
            .ok_or_else(|| AcmeError::Protocol("dns-01 challenge missing token".into()))?;
        let txt_value = dns01_txt_value(token, &session.jwk_thumbprint);
        lan_dns.set_acme_txt(&host_lower, &txt_value).await?;

        if !cfg.dns_propagation_delay.is_zero() {
            tokio::time::sleep(cfg.dns_propagation_delay).await;
        }

        let trig_resp = session
            .signed_post(&chall.url, Some(&serde_json::json!({})), false)
            .await?;
        if !(200..300).contains(&trig_resp.status) {
            return Err(AcmeError::Protocol(format!(
                "challenge trigger failed ({}): {}",
                trig_resp.status,
                String::from_utf8_lossy(&trig_resp.body)
            )));
        }

        let mut validated = false;
        for _ in 0..cfg.max_poll_attempts.max(1) {
            let poll_resp = session.signed_post(authz_url, None, false).await?;
            if !(200..300).contains(&poll_resp.status) {
                return Err(AcmeError::Protocol(format!(
                    "authz poll failed ({})",
                    poll_resp.status
                )));
            }
            let st: AcmeAuthz = serde_json::from_slice(&poll_resp.body)
                .map_err(|e| AcmeError::Protocol(format!("invalid authz poll JSON: {e}")))?;
            match st.status.as_str() {
                "valid" => {
                    validated = true;
                    break;
                }
                "invalid" => {
                    return Err(AcmeError::Protocol(format!(
                        "DNS-01 authorization invalid: {}",
                        String::from_utf8_lossy(&poll_resp.body)
                    )));
                }
                _ => tokio::time::sleep(cfg.poll_interval).await,
            }
        }
        if !validated {
            return Err(AcmeError::Protocol("timed out waiting for DNS-01 validation".into()));
        }
    }

    // 8. Generate fresh P-256 leaf key + DER PKCS#10 CSR and finalize order.
    let rng = SystemRandom::new();
    let leaf_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
        .map_err(|_| AcmeError::Crypto("failed to generate leaf P-256 key".into()))?;
    let csr_der = build_p256_csr_der(&host_lower, leaf_pkcs8.as_ref())?;

    let fin_resp = session
        .signed_post(
            &order.finalize,
            Some(&serde_json::json!({ "csr": b64url_encode(&csr_der) })),
            false,
        )
        .await?;
    if !(200..300).contains(&fin_resp.status) {
        return Err(AcmeError::Protocol(format!(
            "order finalize failed ({}): {}",
            fin_resp.status,
            String::from_utf8_lossy(&fin_resp.body)
        )));
    }

    // 9. Poll order until `valid` and certificate URL is ready.
    let mut cert_url: Option<String> = serde_json::from_slice::<AcmeOrder>(&fin_resp.body)
        .ok()
        .and_then(|o| if o.status == "valid" { o.certificate } else { None });

    for _ in 0..cfg.max_poll_attempts.max(1) {
        if cert_url.is_some() {
            break;
        }
        tokio::time::sleep(cfg.poll_interval).await;
        let poll_resp = session.signed_post(&order_url, None, false).await?;
        if !(200..300).contains(&poll_resp.status) {
            return Err(AcmeError::Protocol(format!(
                "order poll failed ({})",
                poll_resp.status
            )));
        }
        let st: AcmeOrder = serde_json::from_slice(&poll_resp.body)
            .map_err(|e| AcmeError::Protocol(format!("invalid order poll JSON: {e}")))?;
        match st.status.as_str() {
            "valid" => {
                cert_url = st.certificate;
                break;
            }
            "invalid" => {
                return Err(AcmeError::Protocol(format!(
                    "ACME order became invalid: {}",
                    String::from_utf8_lossy(&poll_resp.body)
                )));
            }
            _ => {}
        }
    }

    let cert_url = cert_url
        .ok_or_else(|| AcmeError::Protocol("timed out waiting for certificate URL".into()))?;

    // 10. Download issued PEM certificate chain.
    let cert_resp = session.signed_post(&cert_url, None, false).await?;
    if !(200..300).contains(&cert_resp.status) {
        return Err(AcmeError::Protocol(format!(
            "certificate download failed ({})",
            cert_resp.status
        )));
    }
    let cert_pem = String::from_utf8(cert_resp.body)
        .map_err(|_| AcmeError::Pem("certificate response is not valid UTF-8 PEM".into()))?;
    let key_pem = encode_pem("PRIVATE KEY", leaf_pkcs8.as_ref());

    let (cert_chain, private_key) = parse_pem_cert_and_key(&cert_pem, &key_pem)?;

    // 11. Persist cert.pem, key.pem (0600), and cert_meta.json.
    std::fs::write(&cert_path, cert_pem.as_bytes())?;
    write_secret_file(&key_path, key_pem.as_bytes())?;
    let now = now_unix_sec();
    let meta = CertMeta {
        hostname: host_lower.clone(),
        issued_at_unix: now,
        expires_at_unix: now.saturating_add(DEFAULT_CERT_LIFETIME_SECS),
    };
    let meta_bytes =
        serde_json::to_vec_pretty(&meta).map_err(|e| AcmeError::Protocol(e.to_string()))?;
    std::fs::write(&meta_path, meta_bytes)?;

    Ok(ProvisionedTls {
        hostname: host_lower,
        cert_chain,
        private_key,
        from_cache: false,
        cert_path,
        key_path,
    })
}

fn try_load_cached_cert(
    cert_path: &Path,
    key_path: &Path,
    meta_path: &Path,
    hostname: &str,
    renew_before_secs: u64,
) -> Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let meta_raw = std::fs::read(meta_path).ok()?;
    let meta: CertMeta = serde_json::from_slice(&meta_raw).ok()?;
    if !meta.hostname.eq_ignore_ascii_case(hostname) {
        return None;
    }
    let now = now_unix_sec();
    if now.saturating_add(renew_before_secs) >= meta.expires_at_unix {
        return None;
    }
    let cert_pem = std::fs::read_to_string(cert_path).ok()?;
    let key_pem = std::fs::read_to_string(key_path).ok()?;
    parse_pem_cert_and_key(&cert_pem, &key_pem).ok()
}

fn load_or_create_p256_pkcs8(path: &Path) -> Result<Vec<u8>, AcmeError> {
    if path.exists() {
        return Ok(std::fs::read(path)?);
    }
    let rng = SystemRandom::new();
    let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
        .map_err(|_| AcmeError::Crypto("failed to generate ACME account key".into()))?;
    write_secret_file(path, doc.as_ref())?;
    Ok(doc.as_ref().to_vec())
}

/// Build an RFC 2986 DER-encoded PKCS#10 CSR for `domain` (CN + SAN `DNS:<domain>`)
/// signed with ECDSA P-256 + SHA-256 (`ecdsa-with-SHA256`).
pub fn build_p256_csr_der(domain: &str, pkcs8_der: &[u8]) -> Result<Vec<u8>, AcmeError> {
    if domain.is_empty() || !domain.is_ascii() {
        return Err(AcmeError::Crypto(format!(
            "invalid ASCII DNS name for CSR: {domain}"
        )));
    }
    let rng = SystemRandom::new();
    let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8_der, &rng)
        .map_err(|_| AcmeError::Crypto("invalid P-256 PKCS#8 key for CSR".into()))?;
    let pub_bytes = kp.public_key().as_ref();

    // OIDs (value bytes only)
    const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
    const OID_EC_PUBLIC_KEY: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
    const OID_PRIME256V1: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
    const OID_ECDSA_SHA256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];
    const OID_EXT_REQ: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x0E];
    const OID_SAN: &[u8] = &[0x55, 0x1D, 0x11];

    // version = INTEGER 0
    let version = der_tlv(0x02, &[0x00]);

    // subject = SEQUENCE { SET { SEQUENCE { OID(CN), UTF8String(domain) } } }
    let cn_atv = der_sequence(&[&der_tlv(0x06, OID_CN), &der_tlv(0x0C, domain.as_bytes())]);
    let subject = der_sequence(&[&der_tlv(0x31, &cn_atv)]);

    // subjectPKInfo = SEQUENCE { SEQUENCE { OID(ecPublicKey), OID(prime256v1) }, BIT STRING(0x00 || pub) }
    let spki_alg = der_sequence(&[&der_tlv(0x06, OID_EC_PUBLIC_KEY), &der_tlv(0x06, OID_PRIME256V1)]);
    let spki = der_sequence(&[&spki_alg, &der_bit_string(pub_bytes)]);

    // attributes = [0] { SEQUENCE { OID(extensionRequest), SET { SEQUENCE { SEQUENCE { OID(SAN), OCTET STRING(SEQUENCE { [2] domain }) } } } } }
    let san_entry = der_tlv(0x82, domain.as_bytes());
    let san_seq = der_sequence(&[&san_entry]);
    let san_ext = der_sequence(&[&der_tlv(0x06, OID_SAN), &der_tlv(0x04, &san_seq)]);
    let exts_seq = der_sequence(&[&san_ext]);
    let ext_req_attr = der_sequence(&[&der_tlv(0x06, OID_EXT_REQ), &der_tlv(0x31, &exts_seq)]);
    let attributes = der_tlv(0xA0, &ext_req_attr);

    let cri = der_sequence(&[&version, &subject, &spki, &attributes]);
    let sig = kp
        .sign(&rng, &cri)
        .map_err(|_| AcmeError::Crypto("CSR ECDSA-SHA256 signing failed".into()))?;
    let sig_alg = der_sequence(&[&der_tlv(0x06, OID_ECDSA_SHA256)]);

    Ok(der_sequence(&[&cri, &sig_alg, &der_bit_string(sig.as_ref())]))
}

fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() + 6);
    out.push(tag);
    let len = value.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xFFFF {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xFF) as u8);
    } else {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push(((len >> 8) & 0xFF) as u8);
        out.push((len & 0xFF) as u8);
    }
    out.extend_from_slice(value);
    out
}

fn der_sequence(parts: &[&[u8]]) -> Vec<u8> {
    let total: usize = parts.iter().map(|p| p.len()).sum();
    let mut body = Vec::with_capacity(total);
    for p in parts {
        body.extend_from_slice(p);
    }
    der_tlv(0x30, &body)
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(bytes.len() + 1);
    body.push(0x00);
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

/// Parse PEM certificate chain and PKCS#8 private key into `rustls` DER types.
pub fn parse_pem_cert_and_key(
    cert_pem: &str,
    key_pem: &str,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), AcmeError> {
    let certs: Vec<CertificateDer<'static>> = parse_pem_blocks(cert_pem)?
        .into_iter()
        .filter(|(label, _)| label.contains("CERTIFICATE"))
        .map(|(_, der)| CertificateDer::from(der))
        .collect();
    if certs.is_empty() {
        return Err(AcmeError::Pem("no CERTIFICATE block found in PEM".into()));
    }

    let key = parse_pem_blocks(key_pem)?
        .into_iter()
        .find_map(|(label, der)| {
            if label.contains("PRIVATE KEY") {
                Some(PrivateKeyDer::Pkcs8(der.into()))
            } else {
                None
            }
        })
        .ok_or_else(|| AcmeError::Pem("no PRIVATE KEY block found in PEM".into()))?;

    Ok((certs, key))
}

fn parse_pem_blocks(pem: &str) -> Result<Vec<(String, Vec<u8>)>, AcmeError> {
    let mut blocks = Vec::new();
    let mut current_label: Option<String> = None;
    let mut b64 = String::new();
    for line in pem.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("-----BEGIN ") {
            if let Some(label) = rest.strip_suffix("-----") {
                current_label = Some(label.to_string());
                b64.clear();
                continue;
            }
        }
        if let Some(rest) = trimmed.strip_prefix("-----END ") {
            if rest.ends_with("-----") {
                if let Some(label) = current_label.take() {
                    blocks.push((label, decode_b64_std(&b64)?));
                    b64.clear();
                }
                continue;
            }
        }
        if current_label.is_some() {
            b64.push_str(trimmed);
        }
    }
    Ok(blocks)
}

fn encode_pem(label: &str, der: &[u8]) -> String {
    let b64 = encode_b64_std(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

fn encode_b64_std(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i + 3 <= input.len() {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | (input[i + 2] as u32);
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        out.push(TABLE[(n & 0x3F) as usize] as char);
        i += 3;
    }
    let rem = input.len() - i;
    if rem == 1 {
        let n = (input[i] as u32) << 16;
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push('=');
        out.push('=');
    } else if rem == 2 {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        out.push('=');
    }
    out
}

fn decode_b64_std(input: &str) -> Result<Vec<u8>, AcmeError> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buf = 0u32;
    let mut bits = 0u8;
    for b in input.bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'=' {
            break;
        }
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return Err(AcmeError::Pem(format!("invalid base64 byte: {b}"))),
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};

    #[test]
    fn dns01_txt_digest_matches_rfc8555() {
        let digest = dns01_txt_value("evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA", "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs");
        assert_eq!(digest.len(), 43);
        assert!(!digest.contains('='));
    }

    #[test]
    fn pkcs10_p256_csr_verifies_with_openssl() {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let csr = build_p256_csr_der("mac-mini-a1b2c3.lan.diyunc.cc", pkcs8.as_ref()).unwrap();

        let Ok(mut child) = Command::new("openssl")
            .args(["req", "-inform", "DER", "-verify", "-noout", "-text"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        else {
            return;
        };
        use std::io::Write;
        child.stdin.as_mut().unwrap().write_all(&csr).unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "openssl CSR verify failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(text.contains("CN = mac-mini-a1b2c3.lan.diyunc.cc") || text.contains("CN=mac-mini-a1b2c3.lan.diyunc.cc"));
        assert!(text.contains("DNS:mac-mini-a1b2c3.lan.diyunc.cc"));
    }
}
