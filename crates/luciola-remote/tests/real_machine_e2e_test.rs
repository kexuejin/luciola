//! Independent real-machine end-to-end verification suite.
//!
//! Unlike in-memory duplex / mock-PTY unit tests, every test in this file uses:
//! - Real OS kernel TCP/UDP sockets (`127.0.0.1:0`)
//! - Real Ed25519 + Noise encrypted handshake (`luciola::link::secure`)
//! - Real `portable-pty` OS shell (`/bin/sh`) with real `TIOCSWINSZ` resize (`stty size`)
//! - Real AES-256-GCM stateless-nonce `MediaCipher` over real UDP sockets

use luciola::link::secure::{secure_handshake_client, secure_handshake_server};
use luciola::trust::generate_identity;
use luciola::wan::media::MediaCipher;
use luciola_remote::proto::{
    ControlMessage, DisplayInfo, ProtoError, PtyMessage, RemoteCapability, RemoteChannel,
    RemoteErrorCode, RemoteRole, SessionPolicy, TrustLevel, VideoCodec, VideoFrameFragmenter,
    VideoFrameReassembler, FLAG_KEYFRAME,
};
use luciola_remote::pty::{
    read_pty_frame, write_pty_frame, PortablePtyBackend, PtyHostManager, PtySpawnConfig,
};
use luciola_remote::{
    build_controller_hello, open_remote_channel, recv_control, send_control, RemoteHostSession,
};
use luciola_tunnel::{DialTarget, MuxConfig, MuxSession, Role, StreamPriority};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

async fn connected_real_tcp_mux_pair() -> (MuxSession, MuxSession) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let id_client = generate_identity();
    let id_server = generate_identity();
    let seed_server = id_server.seed.clone();
    let pk_client = id_client.public_key.clone();

    let server_task = tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        let _ = sock.set_nodelay(true);
        secure_handshake_server(sock, &seed_server, Some(&pk_client))
            .await
            .unwrap()
    });

    let client_sock = TcpStream::connect(addr).await.unwrap();
    let _ = client_sock.set_nodelay(true);
    let client_sec =
        secure_handshake_client(client_sock, &id_client.seed, Some(&id_server.public_key))
            .await
            .unwrap();
    let server_sec = server_task.await.unwrap();

    let cfg = MuxConfig::default();
    (
        MuxSession::start(client_sec, Role::Initiator, cfg.clone()),
        MuxSession::start(server_sec, Role::Responder, cfg),
    )
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn real_tcp_noise_mux_native_pty_shell_resize_and_reap() {
    let (controller_mux, host_mux) = connected_real_tcp_mux_pair().await;

    let policy = SessionPolicy {
        require_full_trust: true,
        allow_remote_pty: true,
        allow_remote_screen: false,
        allow_remote_hid: false,
        initial_role: RemoteRole::ViewOnly,
    };
    let pty_mgr = Arc::new(PtyHostManager::new(
        Arc::new(PortablePtyBackend),
        Duration::from_millis(40),
    ));

    let host_task = tokio::spawn({
        let host_mux = host_mux.clone();
        let pty_mgr = pty_mgr.clone();
        async move {
            let mut host = RemoteHostSession::new(
                policy,
                TrustLevel::Full,
                vec![RemoteCapability::RemotePtyV1],
                vec![],
            )
            .unwrap();

            let mut ctrl_stream = host_mux.accept_open().await.unwrap().grant().await.unwrap();
            ctrl_stream.set_priority(StreamPriority::P0Critical);
            let mut pty_stream = host_mux.accept_open().await.unwrap().grant().await.unwrap();
            pty_stream.set_priority(StreamPriority::P1Interactive);

            let hello = recv_control(&mut ctrl_stream).await.unwrap().unwrap();
            let ack = host.handle_control(hello).unwrap();
            send_control(&mut ctrl_stream, &ack).await.unwrap();

            host.gate().authorize_pty().unwrap();
            let (sid, mut stdout_rx) = pty_mgr
                .open_session(&PtySpawnConfig {
                    cols: 80,
                    rows: 24,
                    shell: Some("/bin/sh".to_string()),
                    cwd: None,
                })
                .unwrap();

            let (mut pty_r, mut pty_w) = tokio::io::split(pty_stream);
            let out_task = tokio::spawn(async move {
                while let Some(chunk) = stdout_rx.recv().await {
                    if write_pty_frame(
                        &mut pty_w,
                        &PtyMessage::Data {
                            session_id: sid,
                            bytes: chunk,
                        },
                    )
                    .await
                    .is_err()
                    {
                        break;
                    }
                }
            });

            while let Ok(Some(msg)) = read_pty_frame(&mut pty_r).await {
                let mapped = match msg {
                    PtyMessage::Data { bytes, .. } => PtyMessage::Data {
                        session_id: sid,
                        bytes,
                    },
                    PtyMessage::Resize { cols, rows, .. } => PtyMessage::Resize {
                        session_id: sid,
                        cols,
                        rows,
                    },
                    PtyMessage::Signal { signal, .. } => PtyMessage::Signal {
                        session_id: sid,
                        signal,
                    },
                };
                let _ = pty_mgr.handle_message(&mapped);
            }
            out_task.abort();
        }
    });

    let mut ctrl = open_remote_channel(&controller_mux, RemoteChannel::Control)
        .await
        .unwrap();
    let pty = open_remote_channel(&controller_mux, RemoteChannel::Pty)
        .await
        .unwrap();
    let (mut pty_r, mut pty_w) = tokio::io::split(pty);

    send_control(
        &mut ctrl,
        &ControlMessage::Hello(build_controller_hello(
            "RealMacController",
            vec![RemoteCapability::RemotePtyV1],
            RemoteRole::ViewOnly,
        )),
    )
    .await
    .unwrap();
    let ack = recv_control(&mut ctrl).await.unwrap().unwrap();
    assert!(matches!(ack, ControlMessage::HelloAck { .. }));

    // 1. Real TIOCSWINSZ resize on macOS /dev/ptmx
    write_pty_frame(
        &mut pty_w,
        &PtyMessage::Resize {
            session_id: 1,
            cols: 132,
            rows: 42,
        },
    )
    .await
    .unwrap();

    // 2. Execute real OS commands inside /bin/sh (use printf split so PTY echo cannot false-match)
    write_pty_frame(
        &mut pty_w,
        &PtyMessage::Data {
            session_id: 1,
            bytes: b"stty size; uname -s; printf 'LUCIOLA_%s_OK\\n' 'REAL_PTY'\n".to_vec(),
        },
    )
    .await
    .unwrap();

    let mut collected = String::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_millis(500), read_pty_frame(&mut pty_r)).await {
            Ok(Ok(Some(PtyMessage::Data { bytes, .. }))) => {
                collected.push_str(&String::from_utf8_lossy(&bytes));
                if collected.contains("LUCIOLA_REAL_PTY_OK") && collected.contains("42 132") {
                    break;
                }
            }
            _ => {}
        }
    }

    assert!(
        collected.contains("42 132"),
        "expected real PTY TIOCSWINSZ resize '42 132', got: {collected:?}"
    );
    assert!(
        collected.contains("LUCIOLA_REAL_PTY_OK"),
        "expected real shell output marker, got: {collected:?}"
    );
    #[cfg(target_os = "macos")]
    assert!(
        collected.contains("Darwin"),
        "expected macOS uname -s == Darwin, got: {collected:?}"
    );

    // 3. Disconnect + grace-period reaping of the real OS child shell
    controller_mux.shutdown();
    host_mux.shutdown();
    let _ = tokio::time::timeout(Duration::from_secs(2), host_task).await;

    pty_mgr.on_transport_disconnected();
    assert_eq!(pty_mgr.reap_expired(), Vec::<u32>::new());
    tokio::time::sleep(Duration::from_millis(60)).await;
    let reaped = pty_mgr.reap_expired();
    assert_eq!(reaped.len(), 1, "real OS child PTY must be reaped after grace period");
    assert_eq!(pty_mgr.active_count(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn real_udp_aead_media_keyframe_reassembly_and_fail_closed_security() {
    // 1. Real OS UDP sockets + real AES-256-GCM MediaCipher + fragmentation/reassembly
    let rx_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let tx_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let rx_addr = rx_sock.local_addr().unwrap();

    let key = [0x42u8; 32];
    let sender_cipher = MediaCipher::new(key, true);
    let receiver_cipher = MediaCipher::new(key, false);

    // Simulate a 12 KiB H.264 IDR keyframe split across ~11 UDP datagrams
    let original_nal: Vec<u8> = (0..(12 * 1024)).map(|i| ((i * 31) & 0xFF) as u8).collect();
    let frags = VideoFrameFragmenter::new(1100)
        .fragment(
            1,
            7,
            99_000,
            VideoCodec::H264,
            FLAG_KEYFRAME,
            &original_nal,
        )
        .unwrap();
    assert!(frags.len() >= 10, "expected multi-fragment UDP keyframe");

    // Send an earlier non-keyframe packet that we drop (simulating real UDP loss)
    let _dropped = sender_cipher.seal(b"stale-p-frame").unwrap();

    // Send real UDP fragments in reverse order to prove stateless-nonce out-of-order decryption
    for frag in frags.iter().rev() {
        let (seq, ct) = sender_cipher.seal(frag).unwrap();
        let mut wire = Vec::with_capacity(8 + ct.len());
        wire.extend_from_slice(&seq.to_be_bytes());
        wire.extend_from_slice(&ct);
        tx_sock.send_to(&wire, rx_addr).await.unwrap();
    }

    let mut reasm = VideoFrameReassembler::default();
    let mut completed = None;
    let mut buf = [0u8; 2048];
    for _ in 0..frags.len() {
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), rx_sock.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 8);
        let seq = u64::from_be_bytes(buf[0..8].try_into().unwrap());
        let plain = receiver_cipher.open(seq, &buf[8..n]).unwrap();
        if let (Some(frame), _) = reasm.push_fragment(&plain, 1000).unwrap() {
            completed = Some(frame);
        }
    }

    let frame = completed.expect("all UDP fragments should reassemble into keyframe");
    assert_eq!(frame.frame_id, 7);
    assert_eq!(frame.pts_us, 99_000);
    assert_eq!(frame.flags & FLAG_KEYFRAME, FLAG_KEYFRAME);
    assert_eq!(frame.nal_bytes, original_nal);

    // 2. Fail-Closed security enforcement
    let default_policy = SessionPolicy::default();
    assert!(!default_policy.allow_remote_pty);
    assert!(!default_policy.allow_remote_screen);
    assert!(!default_policy.allow_remote_hid);

    assert!(RemoteHostSession::new(
        default_policy.clone(),
        TrustLevel::Untrusted,
        vec![],
        vec![]
    )
    .is_err());
    assert!(RemoteHostSession::new(
        default_policy.clone(),
        TrustLevel::Temporary,
        vec![],
        vec![]
    )
    .is_err());

    let host_default = RemoteHostSession::new(
        default_policy,
        TrustLevel::Full,
        vec![RemoteCapability::RemotePtyV1],
        vec![],
    )
    .unwrap();
    assert!(host_default.gate().authorize_pty().is_err());
    assert!(host_default.gate().authorize_screen().is_err());
    assert!(host_default.gate().authorize_hid().is_err());

    let mut host_interactive = RemoteHostSession::new(
        SessionPolicy {
            require_full_trust: true,
            allow_remote_pty: true,
            allow_remote_screen: true,
            allow_remote_hid: true,
            initial_role: RemoteRole::ViewOnly,
        },
        TrustLevel::Full,
        vec![
            RemoteCapability::RemotePtyV1,
            RemoteCapability::RemoteScreenV1,
            RemoteCapability::RemoteHidV1,
        ],
        vec![DisplayInfo {
            display_id: 1,
            name: "Built-in".into(),
            width: 1920,
            height: 1080,
            scale_permille: 2000,
            is_primary: true,
        }],
    )
    .unwrap();

    // Initially ViewOnly -> HID rejected
    assert!(matches!(
        host_interactive.gate().authorize_hid(),
        Err(ProtoError::PolicyRejected {
            code: RemoteErrorCode::ViewOnlyMode,
            ..
        })
    ));
    // Upgrade to Interactive -> HID allowed
    host_interactive
        .handle_control(ControlMessage::SetRole {
            role: RemoteRole::Interactive,
        })
        .unwrap();
    assert!(host_interactive.gate().authorize_hid().is_ok());
    // Instant host downgrade -> HID immediately rejected again
    let _ = host_interactive.downgrade_to_view_only();
    assert!(matches!(
        host_interactive.gate().authorize_hid(),
        Err(ProtoError::PolicyRejected {
            code: RemoteErrorCode::ViewOnlyMode,
            ..
        })
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn real_tcp_4tier_priority_p0_p2_under_8mib_p3_bulk_load() {
    let (init, resp) = connected_real_tcp_mux_pair().await;

    let accept_task = tokio::spawn({
        let resp = resp.clone();
        async move {
            let mut bulk_stream = resp.accept_open().await.unwrap().grant().await.unwrap();
            let mut ctrl_stream = resp.accept_open().await.unwrap().grant().await.unwrap();
            ctrl_stream.set_priority(StreamPriority::P0Critical);

            let bulk_drain = tokio::spawn(async move {
                let mut buf = vec![0u8; 64 * 1024];
                let mut total = 0usize;
                loop {
                    let n = bulk_stream.read(&mut buf).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    total += n;
                }
                total
            });

            let ctrl_echo = tokio::spawn(async move {
                let mut buf = [0u8; 32];
                for _ in 0..10 {
                    ctrl_stream.read_exact(&mut buf).await.unwrap();
                    ctrl_stream.write_all(&buf).await.unwrap();
                }
            });

            (bulk_drain.await.unwrap(), ctrl_echo.await.unwrap())
        }
    });

    let mut bulk = init
        .open_with_priority(
            DialTarget::new("remote.local", 9003),
            StreamPriority::P3Bulk,
        )
        .await
        .unwrap();
    let mut ctrl = init
        .open_with_priority(
            DialTarget::new("remote.local", 9000),
            StreamPriority::P0Critical,
        )
        .await
        .unwrap();

    // 8 MiB real TCP bulk transfer
    let bulk_writer = tokio::spawn(async move {
        let chunk = vec![0xCDu8; 64 * 1024];
        for _ in 0..128 {
            bulk.write_all(&chunk).await.unwrap();
        }
        bulk.shutdown().await.unwrap();
    });

    let media_rx_task = tokio::spawn({
        let resp = resp.clone();
        async move {
            let mut received = 0usize;
            while let Ok(Some(_)) =
                tokio::time::timeout(Duration::from_millis(600), resp.recv_media_datagram()).await
            {
                received += 1;
                if received >= 20 {
                    break;
                }
            }
            received
        }
    });

    for seq in 0u32..30 {
        let _ = init.send_media_datagram(1, &seq.to_be_bytes(), seq % 15 == 0);
    }

    let mut max_rtt = Duration::ZERO;
    for i in 0u8..10 {
        let t0 = Instant::now();
        let req = [i; 32];
        ctrl.write_all(&req).await.unwrap();
        let mut resp_buf = [0u8; 32];
        ctrl.read_exact(&mut resp_buf).await.unwrap();
        assert_eq!(resp_buf, req);
        max_rtt = max_rtt.max(t0.elapsed());
    }
    assert!(
        max_rtt < Duration::from_millis(250),
        "P0 control RTT degraded over real TCP under 8MiB bulk load: {max_rtt:?}"
    );

    bulk_writer.await.unwrap();
    let (bulk_bytes, ()) = accept_task.await.unwrap();
    assert_eq!(bulk_bytes, 8 * 1024 * 1024);
    assert!(media_rx_task.await.unwrap() > 0);
    init.shutdown();
}
