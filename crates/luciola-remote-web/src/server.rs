use crate::auth::WebAuthStore;
use crate::session::{serve_ws_session, WebSessionChannels, WebSessionHooks};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;
use tracing::{info, warn};

/// Configuration for the single-port TLS static asset + `/ws` server.
pub struct WebServerConfig {
    /// Listen address (typically `0.0.0.0:7443`).
    pub bind_addr: SocketAddr,
    /// DER-encoded TLS certificate chain (ACME or offline fallback).
    pub cert_chain: Vec<CertificateDer<'static>>,
    /// DER-encoded local private key (never leaves host).
    pub private_key: PrivateKeyDer<'static>,
    /// Idle duration with zero active WebSocket sessions before auto-shutdown.
    pub idle_timeout: Duration,
}

/// Handle to a running `luciola-remote-web` TLS server.
pub struct WebServerHandle {
    /// Actual bound socket address (useful when port `7443` fell back to another port).
    pub local_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl WebServerHandle {
    /// Immediately stop the server and release the listening port.
    pub fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        self.task.abort();
    }

    /// Wait until the server exits (e.g. due to idle auto-shutdown).
    pub async fn wait(self) {
        let _ = self.task.await;
    }

    /// Clone a shutdown trigger that stops the server cleanly when signaled.
    pub fn shutdown_trigger(&self) -> watch::Sender<bool> {
        self.shutdown_tx.clone()
    }
}

struct PrefixedStream<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let rem = &self.prefix[self.pos..];
            let n = rem.len().min(buf.remaining());
            buf.put_slice(&rem[..n]);
            self.pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn lookup_static_asset(path: &str) -> Option<(&'static str, &'static [u8])> {
    let clean = path.split('?').next().unwrap_or("/");
    match clean {
        "/" | "/index.html" => Some(("text/html; charset=utf-8", include_bytes!("../assets/index.html"))),
        "/style.css" => Some(("text/css; charset=utf-8", include_bytes!("../assets/style.css"))),
        "/app.js" => Some(("application/javascript; charset=utf-8", include_bytes!("../assets/app.js"))),
        "/viewer.js" => Some(("application/javascript; charset=utf-8", include_bytes!("../assets/viewer.js"))),
        "/input.js" => Some(("application/javascript; charset=utf-8", include_bytes!("../assets/input.js"))),
        "/terminal.js" => Some(("application/javascript; charset=utf-8", include_bytes!("../assets/terminal.js"))),
        "/manifest.webmanifest" => Some((
            "application/manifest+json; charset=utf-8",
            include_bytes!("../assets/manifest.webmanifest"),
        )),
        _ => None,
    }
}

async fn read_http_head<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> io::Result<(Vec<u8>, String, bool)> {
    let mut head = Vec::with_capacity(1024);
    let mut chunk = [0u8; 512];
    loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "closed before HTTP head",
            ));
        }
        head.extend_from_slice(&chunk[..n]);
        if head.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
        if head.len() > 8192 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP header too large",
            ));
        }
    }
    let text = String::from_utf8_lossy(&head);
    let first_line = text.lines().next().unwrap_or("");
    let path = first_line
        .split_whitespace()
        .nth(1)
        .unwrap_or("/")
        .to_string();
    let is_ws = text.lines().any(|line| {
        let lower = line.to_ascii_lowercase();
        lower.starts_with("upgrade:") && lower.contains("websocket")
    });
    Ok((head, path, is_ws))
}

async fn write_http_response<S: AsyncWrite + Unpin>(
    stream: &mut S,
    status: &str,
    content_type: &str,
    body: &[u8],
) -> io::Result<()> {
    let resp = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Referrer-Policy: no-referrer\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await?;
    stream.shutdown().await
}

/// Start the single-port TLS static asset + `/ws` server with automatic idle shutdown.
pub async fn start_web_server<F>(
    cfg: WebServerConfig,
    auth: Arc<WebAuthStore>,
    hooks: Arc<dyn WebSessionHooks>,
    on_session_ready: F,
) -> Result<WebServerHandle, String>
where
    F: Fn(WebSessionChannels) + Send + Sync + 'static,
{
    let _ = rustls::crypto::ring::default_provider().install_default();

    let tls_cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(cfg.cert_chain, cfg.private_key)
        .map_err(|e| format!("invalid TLS cert/key: {e}"))?;
    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));

    let listener = TcpListener::bind(cfg.bind_addr)
        .await
        .map_err(|e| format!("failed to bind {}: {e}", cfg.bind_addr))?;
    let local_addr = listener.local_addr().map_err(|e| e.to_string())?;

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let active_ws = Arc::new(AtomicUsize::new(0));
    let last_activity = Arc::new(Mutex::new(Instant::now()));
    let on_session_ready = Arc::new(on_session_ready);
    let idle_timeout = cfg.idle_timeout;

    info!("luciola-remote-web listening on https://{local_addr}");

    let task = tokio::spawn(async move {
        let tick_dur = idle_timeout
            .min(Duration::from_secs(15))
            .max(Duration::from_millis(50));
        let mut idle_tick = tokio::time::interval(tick_dur);
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        info!("luciola-remote-web stopped by host");
                        break;
                    }
                }
                _ = idle_tick.tick() => {
                    let sessions = active_ws.load(Ordering::Relaxed);
                    let elapsed = last_activity.lock().map(|t| t.elapsed()).unwrap_or_default();
                    if sessions == 0 && elapsed >= idle_timeout {
                        info!("luciola-remote-web idle for {:?}, shutting down", elapsed);
                        break;
                    }
                }
                accept_res = listener.accept() => {
                    let (tcp, peer_addr) = match accept_res {
                        Ok(pair) => pair,
                        Err(e) => {
                            warn!("accept error: {e}");
                            continue;
                        }
                    };
                    if let Ok(mut ts) = last_activity.lock() {
                        *ts = Instant::now();
                    }

                    let acceptor = acceptor.clone();
                    let auth = auth.clone();
                    let hooks = hooks.clone();
                    let active_ws = active_ws.clone();
                    let last_activity = last_activity.clone();
                    let on_ready = on_session_ready.clone();

                    tokio::spawn(async move {
                        let Ok(Ok(mut tls)) = tokio::time::timeout(
                            Duration::from_secs(5),
                            acceptor.accept(tcp),
                        )
                        .await
                        else {
                            return;
                        };

                        let Ok(Ok((head, path, is_ws))) = tokio::time::timeout(
                            Duration::from_secs(5),
                            read_http_head(&mut tls),
                        )
                        .await
                        else {
                            return;
                        };

                        if is_ws && path == "/ws" {
                            let prefixed = PrefixedStream {
                                prefix: head,
                                pos: 0,
                                inner: tls,
                            };
                            let Ok(ws) = tokio_tungstenite::accept_async(prefixed).await else {
                                return;
                            };
                            active_ws.fetch_add(1, Ordering::Relaxed);
                            if let Ok((channels, sess_handle)) = serve_ws_session(
                                ws,
                                peer_addr.to_string(),
                                auth,
                                hooks,
                            )
                            .await
                            {
                                on_ready(channels);
                                let _ = sess_handle.await;
                            }
                            active_ws.fetch_sub(1, Ordering::Relaxed);
                            if let Ok(mut ts) = last_activity.lock() {
                                *ts = Instant::now();
                            }
                        } else if let Some((mime, body)) = lookup_static_asset(&path) {
                            let _ = write_http_response(&mut tls, "200 OK", mime, body).await;
                        } else {
                            let _ = write_http_response(
                                &mut tls,
                                "404 Not Found",
                                "text/plain; charset=utf-8",
                                b"Not Found",
                            )
                            .await;
                        }
                    });
                }
            }
        }
    });

    Ok(WebServerHandle {
        local_addr,
        shutdown_tx,
        task,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::b64url_encode;
    use crate::protocol::{AuthMessage, TextEnvelope, BIN_TAG_PTY, BIN_TAG_VIDEO};
    use futures_util::{SinkExt, StreamExt};
    use luciola_remote_proto::{ControlMessage, HidEvent, PtyMessage, VideoCodec};
    use luciola_remote_screen::EncodedAccessUnit;
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
    use rustls::pki_types::ServerName;
    use std::process::Command;
    use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
    use tokio::net::TcpStream;
    use tokio_rustls::TlsConnector;
    use tokio_tungstenite::tungstenite::Message;

    struct ApproveAllHooks {
        approved: AtomicBool,
    }

    impl WebSessionHooks for ApproveAllHooks {
        fn approve_pairing(&self, _browser_label: &str, _remote_addr: &str) -> bool {
            self.approved.store(true, AtomicOrdering::SeqCst);
            true
        }
        fn on_control(&self, _msg: ControlMessage) {}
        fn on_hid(&self, _evt: HidEvent) {}
        fn on_pty_input(&self, _session_id: u32, _bytes: Vec<u8>) {}
        fn on_pty_ctrl(&self, _msg: PtyMessage) {}
    }

    fn generate_ephemeral_cert_der() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
        let dir = std::env::temp_dir().join(format!(
            "luciola_web_test_{}_{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let key_der_path = dir.join("key.der");
        let cert_der_path = dir.join("cert.der");
        let key_pem_path = dir.join("key.pem");
        let cert_pem_path = dir.join("cert.pem");

        let st = Command::new("/usr/bin/openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                key_pem_path.to_str().unwrap(),
                "-out",
                cert_pem_path.to_str().unwrap(),
                "-days",
                "1",
                "-subj",
                "/CN=localhost",
                "-addext",
                "subjectAltName=DNS:localhost,IP:127.0.0.1",
            ])
            .status()
            .expect("openssl req should run");
        assert!(st.success(), "openssl req failed");

        assert!(Command::new("/usr/bin/openssl")
            .args([
                "x509",
                "-in",
                cert_pem_path.to_str().unwrap(),
                "-outform",
                "DER",
                "-out",
                cert_der_path.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success());
        assert!(Command::new("/usr/bin/openssl")
            .args([
                "pkcs8",
                "-topk8",
                "-nocrypt",
                "-in",
                key_pem_path.to_str().unwrap(),
                "-outform",
                "DER",
                "-out",
                key_der_path.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success());

        let cert_bytes = std::fs::read(&cert_der_path).unwrap();
        let key_bytes = std::fs::read(&key_der_path).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        (
            CertificateDer::from(cert_bytes),
            PrivateKeyDer::Pkcs8(key_bytes.into()),
        )
    }

    #[tokio::test]
    async fn single_port_tls_serves_static_assets_and_ws_upgrade_and_idle_shutdown() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let (cert, key) = generate_ephemeral_cert_der();

        let mut root_store = rustls::RootCertStore::empty();
        root_store.add(cert.clone()).unwrap();
        let client_cfg = Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(root_store)
                .with_no_client_auth(),
        );
        let connector = TlsConnector::from(client_cfg);

        let auth = Arc::new(WebAuthStore::new());
        let pair_token = auth.issue_pair_token(Duration::from_secs(60));
        let hooks = Arc::new(ApproveAllHooks {
            approved: AtomicBool::new(false),
        });

        let handle = start_web_server(
            WebServerConfig {
                bind_addr: "127.0.0.1:0".parse().unwrap(),
                cert_chain: vec![cert],
                private_key: key,
                idle_timeout: Duration::from_millis(250),
            },
            auth.clone(),
            hooks.clone(),
            |channels| {
                tokio::spawn(async move {
                    let _ = channels.p1_pty_tx.send((1, b"hello-pty".to_vec())).await;
                    channels.p2_video_slot.push(&EncodedAccessUnit {
                        display_id: 1,
                        pts_us: 0,
                        codec: VideoCodec::H264,
                        is_keyframe: true,
                        chroma_444: false,
                        nal_bytes: vec![0x00, 0x00, 0x00, 0x01, 0x67],
                    });
                });
            },
        )
        .await
        .expect("start_web_server should succeed");
        let addr = handle.local_addr;

        // 1. HTTPS GET / should serve embedded index.html with security headers.
        {
            let tcp = TcpStream::connect(addr).await.unwrap();
            let mut tls = connector
                .connect(ServerName::try_from("localhost").unwrap(), tcp)
                .await
                .unwrap();
            tls.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let mut resp = Vec::new();
            tls.read_to_end(&mut resp).await.unwrap();
            let text = String::from_utf8_lossy(&resp);
            assert!(text.starts_with("HTTP/1.1 200 OK"), "unexpected response: {text}");
            assert!(text.contains("text/html; charset=utf-8"));
            assert!(text.contains("Cache-Control: no-store"));
            assert!(text.contains("<!DOCTYPE html>") || text.contains("<!doctype html>"));
        }

        // 2. HTTPS WSS /ws upgrade + PairRequest -> AuthOk -> receive P1 PTY & P2 Video frames.
        {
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

            let tcp = TcpStream::connect(addr).await.unwrap();
            let tls = connector
                .connect(ServerName::try_from("localhost").unwrap(), tcp)
                .await
                .unwrap();
            let (mut ws, _) = tokio_tungstenite::client_async(
                format!("wss://localhost:{}/ws", addr.port()),
                tls,
            )
            .await
            .expect("WSS upgrade on /ws should succeed");

            let pair_req = serde_json::to_string(&TextEnvelope::Auth(AuthMessage::PairRequest {
                token: pair_token,
                browser_key_id: "browser-e2e-1".into(),
                browser_pub_jwk: jwk,
                user_agent_label: "TestBrowser/1.0".into(),
            }))
            .unwrap();
            ws.send(Message::Text(pair_req.into())).await.unwrap();

            let auth_reply = ws.next().await.unwrap().unwrap();
            match auth_reply {
                Message::Text(txt) => {
                    let env: TextEnvelope = serde_json::from_str(&txt).unwrap();
                    assert!(matches!(env, TextEnvelope::Auth(AuthMessage::AuthOk)));
                }
                other => panic!("expected AuthOk text frame, got {other:?}"),
            }
            assert!(hooks.approved.load(AtomicOrdering::SeqCst));

            // Receive P1 PTY (prioritized before P2 Video) and P2 Video.
            let f1 = ws.next().await.unwrap().unwrap();
            let f2 = ws.next().await.unwrap().unwrap();
            let tags: Vec<u8> = [f1, f2]
                .into_iter()
                .map(|m| match m {
                    Message::Binary(b) => b[0],
                    other => panic!("expected binary frame, got {other:?}"),
                })
                .collect();
            assert!(tags.contains(&BIN_TAG_PTY));
            assert!(tags.contains(&BIN_TAG_VIDEO));

            let _ = ws.close(None).await;
        }

        // 3. After WS closes and idle_timeout (250ms) elapses, server task exits automatically.
        tokio::time::timeout(Duration::from_secs(2), handle.task)
            .await
            .expect("server should auto-shutdown after idle_timeout")
            .expect("server task should exit cleanly");
    }
}
