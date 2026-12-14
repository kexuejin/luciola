use rand::RngCore;
use ring::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_FIXED};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

struct EphemeralToken {
    value: String,
    expires_at: Instant,
}

#[derive(Debug, Serialize, Deserialize)]
struct PersistedBrowser {
    key_id: String,
    sec1_pub_b64url: String,
    label: String,
}

/// Trusted paired browser record holding an uncompressed 65-byte SEC1 P-256 public key.
#[derive(Debug, Clone)]
pub struct TrustedBrowser {
    /// Stable browser key ID.
    pub key_id: String,
    /// Uncompressed SEC1 ECDSA P-256 public key (`0x04 || x(32) || y(32)`).
    pub sec1_uncompressed_pub: [u8; 65],
    /// Browser User-Agent label displayed in host UI.
    pub label: String,
}

/// Fail-closed browser authentication store managing single-use QR pairing
/// tokens and paired WebCrypto ECDSA P-256 public keys.
pub struct WebAuthStore {
    active_token: Mutex<Option<EphemeralToken>>,
    trusted: Mutex<HashMap<String, TrustedBrowser>>,
    persist_path: Option<PathBuf>,
}

impl Default for WebAuthStore {
    fn default() -> Self {
        Self::new()
    }
}

impl WebAuthStore {
    /// Create an empty in-memory authentication store (no trusted browsers, no active token).
    pub fn new() -> Self {
        Self {
            active_token: Mutex::new(None),
            trusted: Mutex::new(HashMap::new()),
            persist_path: None,
        }
    }

    /// Create a persistent authentication store backed by a `0600` JSON file.
    ///
    /// Existing paired browsers are loaded on startup so restarts never force re-pairing.
    pub fn with_persistence(path: impl Into<PathBuf>) -> Result<Self, String> {
        let path = path.into();
        let mut map = HashMap::new();
        if path.exists() {
            let raw = std::fs::read_to_string(&path)
                .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
            let records: Vec<PersistedBrowser> = serde_json::from_str(&raw)
                .map_err(|e| format!("failed to parse {}: {e}", path.display()))?;
            for rec in records {
                if let Some(bytes) = b64url_decode(&rec.sec1_pub_b64url) {
                    if bytes.len() == 65 && bytes[0] == 0x04 {
                        let mut sec1 = [0u8; 65];
                        sec1.copy_from_slice(&bytes);
                        map.insert(
                            rec.key_id.clone(),
                            TrustedBrowser {
                                key_id: rec.key_id,
                                sec1_uncompressed_pub: sec1,
                                label: rec.label,
                            },
                        );
                    }
                }
            }
        }
        Ok(Self {
            active_token: Mutex::new(None),
            trusted: Mutex::new(map),
            persist_path: Some(path),
        })
    }

    fn persist_snapshot(&self, map: &HashMap<String, TrustedBrowser>) {
        let Some(path) = &self.persist_path else {
            return;
        };
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let records: Vec<PersistedBrowser> = map
            .values()
            .map(|b| PersistedBrowser {
                key_id: b.key_id.clone(),
                sec1_pub_b64url: b64url_encode(&b.sec1_uncompressed_pub),
                label: b.label.clone(),
            })
            .collect();
        let Ok(json) = serde_json::to_string_pretty(&records) else {
            return;
        };
        let tmp_path = path.with_extension("json.tmp");
        if std::fs::write(&tmp_path, json).is_ok() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600));
            }
            let _ = std::fs::rename(&tmp_path, path);
        }
    }

    /// Issue a fresh 256-bit single-use base64url pairing token with TTL.
    pub fn issue_pair_token(&self, ttl: Duration) -> String {
        let mut raw = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut raw);
        let token = b64url_encode(&raw);
        if let Ok(mut guard) = self.active_token.lock() {
            *guard = Some(EphemeralToken {
                value: token.clone(),
                expires_at: Instant::now() + ttl,
            });
        }
        token
    }

    /// Check whether a pairing token matches the active token and has not expired,
    /// without burning it yet.
    pub fn verify_pair_token(&self, candidate: &str) -> bool {
        let Ok(guard) = self.active_token.lock() else {
            return false;
        };
        guard.as_ref().is_some_and(|t| {
            constant_time_eq(t.value.as_bytes(), candidate.as_bytes())
                && Instant::now() <= t.expires_at
        })
    }

    /// Verify and immediately burn the single-use pairing token.
    pub fn consume_pair_token(&self, candidate: &str) -> bool {
        let Ok(mut guard) = self.active_token.lock() else {
            return false;
        };
        let valid = guard.as_ref().is_some_and(|t| {
            constant_time_eq(t.value.as_bytes(), candidate.as_bytes())
                && Instant::now() <= t.expires_at
        });
        if valid {
            *guard = None;
        }
        valid
    }

    /// Register a paired browser's WebCrypto ECDSA P-256 JWK (`{kty:"EC", crv:"P-256", x, y}`).
    pub fn trust_browser_jwk(
        &self,
        key_id: String,
        jwk: &serde_json::Value,
        label: String,
    ) -> Result<(), String> {
        let kty = jwk.get("kty").and_then(|v| v.as_str()).unwrap_or("");
        let crv = jwk.get("crv").and_then(|v| v.as_str()).unwrap_or("");
        if kty != "EC" || crv != "P-256" {
            return Err(format!("unsupported JWK key type/curve: {kty}/{crv}"));
        }
        let x_b64 = jwk
            .get("x")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "missing JWK x coordinate".to_string())?;
        let y_b64 = jwk
            .get("y")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "missing JWK y coordinate".to_string())?;

        let x = b64url_decode(x_b64).ok_or_else(|| "invalid base64url JWK x".to_string())?;
        let y = b64url_decode(y_b64).ok_or_else(|| "invalid base64url JWK y".to_string())?;
        if x.len() != 32 || y.len() != 32 {
            return Err("P-256 JWK coordinates must be 32 bytes each".into());
        }

        let mut sec1 = [0u8; 65];
        sec1[0] = 0x04;
        sec1[1..33].copy_from_slice(&x);
        sec1[33..65].copy_from_slice(&y);

        if let Ok(mut map) = self.trusted.lock() {
            map.insert(
                key_id.clone(),
                TrustedBrowser {
                    key_id,
                    sec1_uncompressed_pub: sec1,
                    label,
                },
            );
            self.persist_snapshot(&map);
        }
        Ok(())
    }

    /// List currently trusted paired browsers for host settings UI.
    pub fn list_trusted(&self) -> Vec<TrustedBrowser> {
        self.trusted
            .lock()
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default()
    }

    /// Revoke a paired browser by `key_id`.
    pub fn revoke_browser(&self, key_id: &str) -> bool {
        if let Ok(mut map) = self.trusted.lock() {
            let removed = map.remove(key_id).is_some();
            if removed {
                self.persist_snapshot(&map);
            }
            return removed;
        }
        false
    }

    /// Verify a browser's IEEE P1363 64-byte `(r || s)` ECDSA P-256 signature over `nonce`.
    pub fn verify_challenge(&self, key_id: &str, nonce: &str, sig_b64url: &str) -> bool {
        let sec1 = {
            let Ok(map) = self.trusted.lock() else {
                return false;
            };
            match map.get(key_id) {
                Some(b) => b.sec1_uncompressed_pub,
                None => return false,
            }
        };
        let Some(sig_bytes) = b64url_decode(sig_b64url) else {
            return false;
        };
        if sig_bytes.len() != 64 {
            return false;
        }
        let pk = UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &sec1);
        pk.verify(nonce.as_bytes(), &sig_bytes).is_ok()
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Encode bytes as unpadded URL-safe Base64 (`RFC 4648 §5`).
pub(crate) fn b64url_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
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
    } else if rem == 2 {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
    }
    out
}

/// Decode unpadded (or padded) URL-safe Base64 (`RFC 4648 §5`).
pub(crate) fn b64url_decode(s: &str) -> Option<Vec<u8>> {
    let s = s.trim_end_matches('=');
    let mut out = Vec::with_capacity((s.len() * 3) / 4);
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for b in s.bytes() {
        let val = match b {
            b'A'..=b'Z' => (b - b'A') as u32,
            b'a'..=b'z' => (b - b'a' + 26) as u32,
            b'0'..=b'9' => (b - b'0' + 52) as u32,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            _ => return None,
        };
        buf = (buf << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};

    #[test]
    fn ephemeral_token_is_single_use() {
        let store = WebAuthStore::new();
        let tok = store.issue_pair_token(Duration::from_secs(60));
        assert!(store.consume_pair_token(&tok));
        assert!(!store.consume_pair_token(&tok));
    }

    #[test]
    fn jwk_registration_and_p256_challenge_verify_and_revoke() {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let kp = EcdsaKeyPair::from_pkcs8(
            &ECDSA_P256_SHA256_FIXED_SIGNING,
            pkcs8.as_ref(),
            &rng,
        )
        .unwrap();
        let pub_bytes = kp.public_key().as_ref();
        assert_eq!(pub_bytes.len(), 65);
        assert_eq!(pub_bytes[0], 0x04);

        let jwk = serde_json::json!({
            "kty": "EC",
            "crv": "P-256",
            "x": b64url_encode(&pub_bytes[1..33]),
            "y": b64url_encode(&pub_bytes[33..65]),
        });

        let store = WebAuthStore::new();
        store
            .trust_browser_jwk("br-01".into(), &jwk, "Safari iPad".into())
            .unwrap();

        let nonce = "challenge-nonce-12345";
        let sig = kp.sign(&rng, nonce.as_bytes()).unwrap();
        let sig_b64 = b64url_encode(sig.as_ref());

        assert!(store.verify_challenge("br-01", nonce, &sig_b64));
        assert!(!store.verify_challenge("br-01", "wrong-nonce", &sig_b64));
        assert!(store.revoke_browser("br-01"));
        assert!(!store.verify_challenge("br-01", nonce, &sig_b64));
    }

    #[test]
    fn trusted_browsers_persist_across_restart_and_revoke() {
        let dir = std::env::temp_dir().join(format!(
            "luciola_auth_persist_{}_{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        let path = dir.join("trusted_browsers.json");

        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let kp = EcdsaKeyPair::from_pkcs8(
            &ECDSA_P256_SHA256_FIXED_SIGNING,
            pkcs8.as_ref(),
            &rng,
        )
        .unwrap();
        let pub_bytes = kp.public_key().as_ref();
        let jwk = serde_json::json!({
            "kty": "EC",
            "crv": "P-256",
            "x": b64url_encode(&pub_bytes[1..33]),
            "y": b64url_encode(&pub_bytes[33..65]),
        });
        let nonce = "persist-nonce-999";
        let sig_b64 = b64url_encode(kp.sign(&rng, nonce.as_bytes()).unwrap().as_ref());

        let store1 = WebAuthStore::with_persistence(&path).unwrap();
        store1
            .trust_browser_jwk("phone-01".into(), &jwk, "iPhone Safari".into())
            .unwrap();
        drop(store1);

        let store2 = WebAuthStore::with_persistence(&path).unwrap();
        assert_eq!(store2.list_trusted().len(), 1);
        assert!(store2.verify_challenge("phone-01", nonce, &sig_b64));
        assert!(store2.revoke_browser("phone-01"));
        drop(store2);

        let store3 = WebAuthStore::with_persistence(&path).unwrap();
        assert!(store3.list_trusted().is_empty());
        assert!(!store3.verify_challenge("phone-01", nonce, &sig_b64));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
