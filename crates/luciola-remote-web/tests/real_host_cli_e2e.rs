use futures_util::{SinkExt, StreamExt};
use luciola_remote_proto::{ControlMessage, RemoteCapability, RemoteErrorCode, RemoteHello, RemoteRole};
use luciola_remote_web::{
    encode_pty_packet, AuthMessage, TextEnvelope, BIN_TAG_PTY, BIN_TAG_VIDEO,
};

fn b64url_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        }
    }
    out
}
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as RustlsError, SignatureScheme};
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite::Message;

#[derive(Debug)]
struct AcceptSelfSignedVerifier;

impl ServerCertVerifier for AcceptSelfSignedVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ED25519,
        ]
    }
}

#[tokio::test]
async fn real_standalone_cli_serves_https_pairs_with_stdin_and_runs_live_pty_and_screen() {
    let _ = rustls::crypto::ring::default_provider().install_default();

    let bin = env!("CARGO_BIN_EXE_luciola-remote-web");
    let mut cmd = Command::new(bin);
    cmd.args(["--port", "0", "--domain", "localhost", "--idle-mins", "1"]);
    #[cfg(target_os = "macos")]
    cmd.args(["--virtual-display", "1280x720"]);

    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn luciola-remote-web binary");

    let stdout = child.stdout.take().expect("child stdout");
    let mut stdin = child.stdin.take().expect("child stdin");

    // Read stdout on a background thread until we see `URL: https://localhost:<port>/#pair=<token>`.
    let (url_tx, url_rx) = tokio::sync::oneshot::channel::<String>();
    std::thread::spawn(move || {
        let reader = BufReader::new(stdout);
        let mut tx = Some(url_tx);
        for line in reader.lines().map_while(Result::ok) {
            if let Some(rest) = line.strip_prefix("URL:") {
                if let Some(sender) = tx.take() {
                    let _ = sender.send(rest.trim().to_string());
                }
            }
        }
    });

    let url = tokio::time::timeout(Duration::from_secs(10), url_rx)
        .await
        .expect("timed out waiting for CLI URL output")
        .expect("CLI exited before printing URL");

    let without_scheme = url
        .strip_prefix("https://")
        .expect("URL should start with https://");
    let (host_port, pair_frag) = without_scheme
        .split_once("/#pair=")
        .expect("URL should contain /#pair=<token>");
    let (_, port_str) = host_port.split_once(':').expect("URL should include port");
    let port: u16 = port_str.parse().expect("valid port");
    let pair_token = pair_frag.to_string();

    let client_cfg = Arc::new(
        rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptSelfSignedVerifier))
            .with_no_client_auth(),
    );
    let connector = TlsConnector::from(client_cfg);

    // 1. Verify HTTPS GET / serves embedded HTML.
    {
        let tcp = TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("connect HTTPS");
        let mut tls = connector
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .expect("TLS handshake");
        tls.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        tls.read_to_end(&mut resp).await.unwrap();
        let text = String::from_utf8_lossy(&resp);
        assert!(text.starts_with("HTTP/1.1 200 OK"), "unexpected GET /: {text}");
        assert!(
            text.contains("<!DOCTYPE html>") || text.contains("<!doctype html>"),
            "missing HTML body"
        );
    }

    // 2. Connect WSS /ws, send PairRequest, approve via stdin `y\n`, exchange Hello -> HelloAck.
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
        .unwrap();
    let pub_bytes = kp.public_key().as_ref();
    let jwk = serde_json::json!({
        "kty": "EC",
        "crv": "P-256",
        "x": b64url_encode(&pub_bytes[1..33]),
        "y": b64url_encode(&pub_bytes[33..65]),
    });

    let tcp = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect WSS");
    let tls = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .expect("TLS handshake for WS");
    let (mut ws, _) = tokio_tungstenite::client_async(format!("wss://localhost:{port}/ws"), tls)
        .await
        .expect("WSS upgrade");

    let pair_req = serde_json::to_string(&TextEnvelope::Auth(AuthMessage::PairRequest {
        token: pair_token,
        browser_key_id: "real-e2e-browser".into(),
        browser_pub_jwk: jwk,
        user_agent_label: "RealE2E/1.0".into(),
    }))
    .unwrap();
    ws.send(Message::Text(pair_req.into())).await.unwrap();

    // Approve pairing on the host's stdin.
    tokio::time::sleep(Duration::from_millis(100)).await;
    stdin.write_all(b"y\n").expect("write y to host stdin");
    stdin.flush().expect("flush host stdin");

    let auth_msg = tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await
        .expect("timed out waiting for AuthOk")
        .unwrap()
        .unwrap();
    match auth_msg {
        Message::Text(txt) => {
            let env: TextEnvelope = serde_json::from_str(&txt).unwrap();
            assert!(matches!(env, TextEnvelope::Auth(AuthMessage::AuthOk)));
        }
        other => panic!("expected AuthOk, got {other:?}"),
    }

    // 3. Send Hello and verify HelloAck + live PTY echo + screen/honest permission signal.
    let hello = serde_json::to_string(&TextEnvelope::Control(ControlMessage::Hello(RemoteHello {
        version: 1,
        device_name: "RealE2E".into(),
        capabilities: vec![
            RemoteCapability::RemotePtyV1,
            RemoteCapability::RemoteHidV1,
            RemoteCapability::RemoteScreenV1,
            RemoteCapability::RemoteHevcV1,
        ],
        role: RemoteRole::ViewOnly,
    })))
    .unwrap();
    ws.send(Message::Text(hello.into())).await.unwrap();

    // Send a marker command to PTY session #1.
    let cmd_bytes = encode_pty_packet(1, b"echo LUCIOLA_CLI_PTY_OK\n");
    ws.send(Message::Binary(cmd_bytes.into())).await.unwrap();

    let mut got_hello_ack = false;
    let mut pty_buf = String::new();
    let mut got_video_or_honest_perm = false;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    while tokio::time::Instant::now() < deadline {
        if got_hello_ack && pty_buf.contains("LUCIOLA_CLI_PTY_OK") && got_video_or_honest_perm {
            break;
        }
        let Ok(Some(Ok(msg))) = tokio::time::timeout(Duration::from_millis(400), ws.next()).await
        else {
            continue;
        };
        match msg {
            Message::Text(txt) => {
                if let Ok(TextEnvelope::Control(ctrl)) = serde_json::from_str(&txt) {
                    match ctrl {
                        ControlMessage::HelloAck {
                            active_role,
                            displays,
                            ..
                        } => {
                            assert_eq!(active_role, RemoteRole::ViewOnly);
                            #[cfg(target_os = "macos")]
                            assert!(!displays.is_empty(), "expected at least one macOS display");
                            got_hello_ack = true;
                        }
                        ControlMessage::Error {
                            code: RemoteErrorCode::ScreenPermissionMissing,
                            ..
                        } => {
                            got_video_or_honest_perm = true;
                        }
                        _ => {}
                    }
                }
            }
            Message::Binary(bin) if !bin.is_empty() => match bin[0] {
                BIN_TAG_PTY if bin.len() > 5 => {
                    pty_buf.push_str(&String::from_utf8_lossy(&bin[5..]));
                }
                BIN_TAG_VIDEO if bin.len() > 16 => {
                    got_video_or_honest_perm = true;
                }
                _ => {}
            },
            _ => {}
        }
    }

    assert!(got_hello_ack, "never received HelloAck from real CLI");
    assert!(
        pty_buf.contains("LUCIOLA_CLI_PTY_OK"),
        "expected live PTY echo output, got: {pty_buf:?}"
    );
    assert!(
        got_video_or_honest_perm,
        "expected either real VideoToolbox frame or honest ScreenPermissionMissing"
    );

    let _ = ws.close(None).await;
    let _ = child.kill();
    let _ = child.wait();
}
