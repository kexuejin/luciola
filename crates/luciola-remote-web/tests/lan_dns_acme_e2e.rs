use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use luciola_remote_web::{
    dns01_txt_value, generate_ephemeral_self_signed, is_private_lan_ipv4, provision_lan_tls,
    AcmeError, AcmeProvisionConfig, LanDnsClient, LanDnsError, LanDnsIdentity,
};
use ring::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_FIXED};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[derive(Default)]
struct WorkerState {
    a_records: HashMap<String, String>,
    txt_records: HashMap<String, String>,
}

struct AcmeMockState {
    worker_state: Arc<Mutex<WorkerState>>,
    account_sec1: Option<[u8; 65]>,
    account_thumbprint: Option<String>,
    order_hostname: Option<String>,
    challenge_token: String,
    authz_valid: bool,
    order_valid: bool,
    nonce_seq: usize,
    request_count: Arc<AtomicUsize>,
    cert_pem: String,
}

fn hex_decode(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let b = hex.as_bytes();
    for i in (0..b.len()).step_by(2) {
        let hi = u8::from_str_radix(std::str::from_utf8(&b[i..i + 1]).ok()?, 16).ok()?;
        let lo = u8::from_str_radix(std::str::from_utf8(&b[i + 1..i + 2]).ok()?, 16).ok()?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn b64url_decode(s: &str) -> Option<Vec<u8>> {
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

fn b64url_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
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

fn der_to_pem_cert(der: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = String::new();
    let mut i = 0;
    while i + 3 <= der.len() {
        let n = ((der[i] as u32) << 16) | ((der[i + 1] as u32) << 8) | (der[i + 2] as u32);
        b64.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        b64.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        b64.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        b64.push(TABLE[(n & 0x3F) as usize] as char);
        i += 3;
    }
    let rem = der.len() - i;
    if rem == 1 {
        let n = (der[i] as u32) << 16;
        b64.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        b64.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        b64.push_str("==");
    } else if rem == 2 {
        let n = ((der[i] as u32) << 16) | ((der[i + 1] as u32) << 8);
        b64.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        b64.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        b64.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        b64.push('=');
    }
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for c in b64.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(c).unwrap());
        pem.push('\n');
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    pem
}

async fn read_http_req(stream: &mut tokio::net::TcpStream) -> Option<(String, String, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = head.split("\r\n");
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();
    let mut content_len = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse().unwrap_or(0);
            }
        }
    }
    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < content_len {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_len);
    Some((method, path, body))
}

async fn write_http_resp(
    stream: &mut tokio::net::TcpStream,
    status: u16,
    extra_headers: &[(&str, String)],
    body: &[u8],
) {
    let mut head = format!(
        "HTTP/1.1 {status} OK\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes()).await;
    if !body.is_empty() {
        let _ = stream.write_all(body).await;
    }
    let _ = stream.flush().await;
}

async fn spawn_mock_lan_dns_worker(state: Arc<Mutex<WorkerState>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let st = state.clone();
            tokio::spawn(async move {
                let Some((method, path, body)) = read_http_req(&mut stream).await else {
                    return;
                };
                let json: serde_json::Value = match serde_json::from_slice(&body) {
                    Ok(v) => v,
                    Err(_) => {
                        write_http_resp(&mut stream, 400, &[], b"{\"error\":\"bad_json\"}").await;
                        return;
                    }
                };
                let hostname = json["hostname"].as_str().unwrap_or("").to_ascii_lowercase();
                let ts = json["timestamp_sec"].as_u64().unwrap_or(0);
                let nonce = json["nonce"].as_str().unwrap_or("");
                let pub_hex = json["pubkey_hex"].as_str().unwrap_or("");
                let sig_hex = json["signature_hex"].as_str().unwrap_or("");

                let Some(pub_bytes) = hex_decode(pub_hex) else {
                    write_http_resp(&mut stream, 400, &[], b"{\"error\":\"bad_pub\"}").await;
                    return;
                };
                let Some(sig_bytes) = hex_decode(sig_hex) else {
                    write_http_resp(&mut stream, 401, &[], b"{\"error\":\"bad_sig\"}").await;
                    return;
                };
                let Ok(pub_arr): Result<[u8; 32], _> = pub_bytes.clone().try_into() else {
                    write_http_resp(&mut stream, 400, &[], b"{\"error\":\"pub_len\"}").await;
                    return;
                };
                let short_id = hex_encode(&Sha256::digest(pub_arr)[..3]);
                let expected_suffix = format!("-{short_id}.lan.diyunc.cc");
                if !hostname.ends_with(&expected_suffix) {
                    write_http_resp(&mut stream, 403, &[], b"{\"error\":\"ownership\"}").await;
                    return;
                }
                let vk = VerifyingKey::from_bytes(&pub_arr).unwrap();
                let sig = Signature::from_slice(&sig_bytes).unwrap();

                match (method.as_str(), path.as_str()) {
                    ("PUT", "/v1/lan-dns") => {
                        let ip_str = json["lan_ipv4"].as_str().unwrap_or("");
                        let Ok(ip) = ip_str.parse::<Ipv4Addr>() else {
                            write_http_resp(&mut stream, 403, &[], b"{\"error\":\"bad_ip\"}").await;
                            return;
                        };
                        if !is_private_lan_ipv4(ip) {
                            write_http_resp(&mut stream, 403, &[], b"{\"error\":\"non_private\"}").await;
                            return;
                        }
                        let canonical = format!("lan-dns|{hostname}|{ip_str}|{ts}|{nonce}");
                        if vk.verify(canonical.as_bytes(), &sig).is_err() {
                            write_http_resp(&mut stream, 401, &[], b"{\"error\":\"sig_invalid\"}").await;
                            return;
                        }
                        st.lock().unwrap().a_records.insert(hostname, ip_str.to_string());
                        write_http_resp(&mut stream, 200, &[], b"{\"ok\":true}").await;
                    }
                    ("POST", "/v1/acme-txt") => {
                        let txt = json["txt_value"].as_str().unwrap_or("");
                        let canonical = format!("acme-txt|{hostname}|{txt}|{ts}|{nonce}");
                        if vk.verify(canonical.as_bytes(), &sig).is_err() {
                            write_http_resp(&mut stream, 401, &[], b"{\"error\":\"sig_invalid\"}").await;
                            return;
                        }
                        let fqdn = format!("_acme-challenge.{hostname}");
                        st.lock().unwrap().txt_records.insert(fqdn, txt.to_string());
                        write_http_resp(&mut stream, 200, &[], b"{\"ok\":true}").await;
                    }
                    _ => {
                        write_http_resp(&mut stream, 404, &[], b"{\"error\":\"not_found\"}").await;
                    }
                }
            });
        }
    });
    format!("http://{addr}")
}

struct VerifiedJws {
    payload: serde_json::Value,
    sec1: [u8; 65],
    thumbprint: Option<String>,
}

fn verify_jws_and_extract(
    body: &[u8],
    existing_sec1: Option<[u8; 65]>,
) -> Result<VerifiedJws, String> {
    let jws: serde_json::Value = serde_json::from_slice(body).map_err(|e| e.to_string())?;
    let prot_b64 = jws["protected"].as_str().ok_or("missing protected")?;
    let pay_b64 = jws["payload"].as_str().ok_or("missing payload")?;
    let sig_b64 = jws["signature"].as_str().ok_or("missing signature")?;

    let prot_bytes = b64url_decode(prot_b64).ok_or("bad protected b64")?;
    let prot: serde_json::Value = serde_json::from_slice(&prot_bytes).map_err(|e| e.to_string())?;
    if prot["alg"].as_str() != Some("ES256") {
        return Err("expected ES256".into());
    }

    let (sec1, thumbprint) = if let Some(jwk) = prot.get("jwk") {
        let x = jwk["x"].as_str().ok_or("missing x")?;
        let y = jwk["y"].as_str().ok_or("missing y")?;
        let xb = b64url_decode(x).ok_or("bad x")?;
        let yb = b64url_decode(y).ok_or("bad y")?;
        let mut s = [0u8; 65];
        s[0] = 0x04;
        s[1..33].copy_from_slice(&xb);
        s[33..65].copy_from_slice(&yb);
        let canonical = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#);
        let tp = b64url_encode(&Sha256::digest(canonical.as_bytes()));
        (s, Some(tp))
    } else {
        (existing_sec1.ok_or("missing account key")?, None)
    };

    let sig_bytes = b64url_decode(sig_b64).ok_or("bad sig b64")?;
    let signing_input = format!("{prot_b64}.{pay_b64}");
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &sec1)
        .verify(signing_input.as_bytes(), &sig_bytes)
        .map_err(|_| "ES256 JWS signature invalid".to_string())?;

    let payload = if pay_b64.is_empty() {
        serde_json::Value::Null
    } else {
        let pb = b64url_decode(pay_b64).ok_or("bad payload b64")?;
        serde_json::from_slice(&pb).map_err(|e| e.to_string())?
    };

    Ok(VerifiedJws {
        payload,
        sec1,
        thumbprint,
    })
}

async fn spawn_mock_acme_server(state: Arc<Mutex<AcmeMockState>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let base_clone = base.clone();

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let st = state.clone();
            let base = base_clone.clone();
            tokio::spawn(async move {
                let Some((method, path, body)) = read_http_req(&mut stream).await else {
                    return;
                };
                st.lock().unwrap().request_count.fetch_add(1, Ordering::SeqCst);

                let next_nonce = {
                    let mut g = st.lock().unwrap();
                    g.nonce_seq += 1;
                    format!("mock-nonce-{}", g.nonce_seq)
                };

                match (method.as_str(), path.as_str()) {
                    ("GET", "/directory") => {
                        let body = serde_json::json!({
                            "newNonce": format!("{base}/new-nonce"),
                            "newAccount": format!("{base}/new-acct"),
                            "newOrder": format!("{base}/new-order"),
                        })
                        .to_string();
                        write_http_resp(&mut stream, 200, &[], body.as_bytes()).await;
                    }
                    ("HEAD", "/new-nonce") => {
                        write_http_resp(
                            &mut stream,
                            200,
                            &[("Replay-Nonce", next_nonce)],
                            b"",
                        )
                        .await;
                    }
                    ("POST", "/new-acct") => {
                        let Ok(v) = verify_jws_and_extract(&body, None) else {
                            write_http_resp(&mut stream, 400, &[], b"{\"error\":\"jws\"}").await;
                            return;
                        };
                        {
                            let mut g = st.lock().unwrap();
                            g.account_sec1 = Some(v.sec1);
                            g.account_thumbprint = v.thumbprint;
                        }
                        write_http_resp(
                            &mut stream,
                            201,
                            &[
                                ("Replay-Nonce", next_nonce),
                                ("Location", format!("{base}/acct/1")),
                            ],
                            b"{\"status\":\"valid\"}",
                        )
                        .await;
                    }
                    ("POST", "/new-order") => {
                        let sec1 = st.lock().unwrap().account_sec1;
                        let Ok(v) = verify_jws_and_extract(&body, sec1) else {
                            write_http_resp(&mut stream, 400, &[], b"{\"error\":\"jws\"}").await;
                            return;
                        };
                        let host = v.payload["identifiers"][0]["value"]
                            .as_str()
                            .unwrap_or("")
                            .to_string();
                        st.lock().unwrap().order_hostname = Some(host);
                        let resp = serde_json::json!({
                            "status": "pending",
                            "authorizations": [format!("{base}/authz/1")],
                            "finalize": format!("{base}/order/1/finalize"),
                        })
                        .to_string();
                        write_http_resp(
                            &mut stream,
                            201,
                            &[
                                ("Replay-Nonce", next_nonce),
                                ("Location", format!("{base}/order/1")),
                            ],
                            resp.as_bytes(),
                        )
                        .await;
                    }
                    ("POST", "/authz/1") => {
                        let sec1 = st.lock().unwrap().account_sec1;
                        if verify_jws_and_extract(&body, sec1).is_err() {
                            write_http_resp(&mut stream, 400, &[], b"{\"error\":\"jws\"}").await;
                            return;
                        }
                        let (valid, token) = {
                            let g = st.lock().unwrap();
                            (g.authz_valid, g.challenge_token.clone())
                        };
                        let status = if valid { "valid" } else { "pending" };
                        let resp = serde_json::json!({
                            "status": status,
                            "challenges": [{
                                "type": "dns-01",
                                "url": format!("{base}/chall/1"),
                                "token": token,
                                "status": status,
                            }],
                        })
                        .to_string();
                        write_http_resp(
                            &mut stream,
                            200,
                            &[("Replay-Nonce", next_nonce)],
                            resp.as_bytes(),
                        )
                        .await;
                    }
                    ("POST", "/chall/1") => {
                        let sec1 = st.lock().unwrap().account_sec1;
                        if verify_jws_and_extract(&body, sec1).is_err() {
                            write_http_resp(&mut stream, 400, &[], b"{\"error\":\"jws\"}").await;
                            return;
                        }
                        let ok = {
                            let mut g = st.lock().unwrap();
                            let host = g.order_hostname.clone().unwrap_or_default();
                            let tp = g.account_thumbprint.clone().unwrap_or_default();
                            let expected = dns01_txt_value(&g.challenge_token, &tp);
                            let txt_key = format!("_acme-challenge.{host}");
                            let actual = g.worker_state.lock().unwrap().txt_records.get(&txt_key).cloned();
                            if actual.as_deref() == Some(expected.as_str()) {
                                g.authz_valid = true;
                                true
                            } else {
                                false
                            }
                        };
                        if ok {
                            write_http_resp(
                                &mut stream,
                                200,
                                &[("Replay-Nonce", next_nonce)],
                                b"{\"status\":\"valid\"}",
                            )
                            .await;
                        } else {
                            write_http_resp(
                                &mut stream,
                                400,
                                &[("Replay-Nonce", next_nonce)],
                                b"{\"error\":\"txt_mismatch\"}",
                            )
                            .await;
                        }
                    }
                    ("POST", "/order/1/finalize") => {
                        let sec1 = st.lock().unwrap().account_sec1;
                        let Ok(v) = verify_jws_and_extract(&body, sec1) else {
                            write_http_resp(&mut stream, 400, &[], b"{\"error\":\"jws\"}").await;
                            return;
                        };
                        let csr_b64 = v.payload["csr"].as_str().unwrap_or("");
                        let csr_der = b64url_decode(csr_b64).unwrap_or_default();
                        let host = st.lock().unwrap().order_hostname.clone().unwrap_or_default();
                        // Verify DER SEQUENCE tag + hostname embedded in CSR.
                        let has_host = csr_der
                            .windows(host.len())
                            .any(|w| w == host.as_bytes());
                        if csr_der.first() != Some(&0x30) || !has_host {
                            write_http_resp(&mut stream, 400, &[], b"{\"error\":\"bad_csr\"}").await;
                            return;
                        }
                        st.lock().unwrap().order_valid = true;
                        let resp = serde_json::json!({
                            "status": "valid",
                            "certificate": format!("{base}/cert/1"),
                        })
                        .to_string();
                        write_http_resp(
                            &mut stream,
                            200,
                            &[("Replay-Nonce", next_nonce)],
                            resp.as_bytes(),
                        )
                        .await;
                    }
                    ("POST", "/cert/1") => {
                        let sec1 = st.lock().unwrap().account_sec1;
                        if verify_jws_and_extract(&body, sec1).is_err() {
                            write_http_resp(&mut stream, 400, &[], b"{\"error\":\"jws\"}").await;
                            return;
                        }
                        let pem = st.lock().unwrap().cert_pem.clone();
                        write_http_resp(
                            &mut stream,
                            200,
                            &[
                                ("Replay-Nonce", next_nonce),
                                ("Content-Type", "application/pem-certificate-chain".into()),
                            ],
                            pem.as_bytes(),
                        )
                        .await;
                    }
                    _ => {
                        write_http_resp(&mut stream, 404, &[], b"{\"error\":\"not_found\"}").await;
                    }
                }
            });
        }
    });
    base
}

#[tokio::test]
async fn lan_dns_and_acme_dns01_full_issuance_and_cache_reuse() {
    let worker_state = Arc::new(Mutex::new(WorkerState::default()));
    let worker_url = spawn_mock_lan_dns_worker(worker_state.clone()).await;

    let temp_dir = std::env::temp_dir().join(format!(
        "luciola_acme_e2e_{}_{}",
        std::process::id(),
        rand::random::<u32>()
    ));
    let id = LanDnsIdentity::load_or_create(&temp_dir.join("lan_dns_identity.hex")).unwrap();
    let client = LanDnsClient::new(&worker_url, ".lan.diyunc.cc", id).unwrap();
    let fqdn = client.hostname_for_slug("Ke Mac Mini").unwrap();

    // Generate a real X.509 cert DER for the mock CA to return.
    let (sample_certs, _) =
        generate_ephemeral_self_signed(&fqdn, Ipv4Addr::new(192, 168, 1, 88)).unwrap();
    let sample_pem = der_to_pem_cert(sample_certs[0].as_ref());

    let acme_reqs = Arc::new(AtomicUsize::new(0));
    let acme_state = Arc::new(Mutex::new(AcmeMockState {
        worker_state: worker_state.clone(),
        account_sec1: None,
        account_thumbprint: None,
        order_hostname: None,
        challenge_token: "test-dns01-token-xyz12345".into(),
        authz_valid: false,
        order_valid: false,
        nonce_seq: 0,
        request_count: acme_reqs.clone(),
        cert_pem: sample_pem,
    }));
    let acme_base = spawn_mock_acme_server(acme_state).await;

    let mut cfg = AcmeProvisionConfig::production(temp_dir.clone());
    cfg.directory_url = format!("{acme_base}/directory");
    cfg.contact_email = Some("dev@diyunc.cc".into());
    cfg.dns_propagation_delay = Duration::from_millis(0);
    cfg.poll_interval = Duration::from_millis(10);

    // 1. Public IP must be rejected fail-closed before any network call.
    let err = provision_lan_tls(&client, &fqdn, Ipv4Addr::new(8, 8, 8, 8), &cfg)
        .await
        .err()
        .expect("public IP should fail");
    assert!(matches!(err, AcmeError::LanDns(LanDnsError::NonPrivateIp(_))));
    assert_eq!(acme_reqs.load(Ordering::SeqCst), 0);

    // 2. First issuance registers A + TXT records, validates DNS-01, and caches cert/key.
    let first = provision_lan_tls(&client, &fqdn, Ipv4Addr::new(192, 168, 1, 88), &cfg)
        .await
        .expect("initial ACME DNS-01 issuance should succeed");
    assert!(!first.from_cache);
    assert_eq!(first.hostname, fqdn);
    assert_eq!(first.cert_chain.len(), 1);
    assert!(first.cert_path.exists());
    assert!(first.key_path.exists());

    {
        let ws = worker_state.lock().unwrap();
        assert_eq!(ws.a_records.get(&fqdn).map(String::as_str), Some("192.168.1.88"));
        assert!(ws.txt_records.contains_key(&format!("_acme-challenge.{fqdn}")));
    }
    let reqs_after_first = acme_reqs.load(Ordering::SeqCst);
    assert!(reqs_after_first >= 7, "expected full ACME flow, got {reqs_after_first} requests");

    // 3. Second call with a new LAN IP reuses cached cert (0 ACME calls) while updating A record!
    let second = provision_lan_tls(&client, &fqdn, Ipv4Addr::new(192, 168, 1, 99), &cfg)
        .await
        .expect("cached cert reload should succeed");
    assert!(second.from_cache);
    assert_eq!(acme_reqs.load(Ordering::SeqCst), reqs_after_first);
    assert_eq!(
        worker_state.lock().unwrap().a_records.get(&fqdn).map(String::as_str),
        Some("192.168.1.99")
    );

    let _ = std::fs::remove_dir_all(&temp_dir);
}
