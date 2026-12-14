//! Real end-to-end acceptance test connecting `NativeRemoteHost` (desktop)
//! directly to `MobileRemoteController` (`luciola-remote-uniffi`) over a real
//! TCP Noise-encrypted Luciola `MuxSession`.
//!
//! Verifies:
//! 1. Fail-closed `TrustLevel::Full` rejection for untrusted peers
//! 2. Real P0 Control handshake (`Hello` -> `HelloAck` with HEVC + DisplayInfo) & Heartbeat
//! 3. Real P1 native PTY shell execution, resize, and stdout delivery into `FfiRemoteEvent::PtyOutput`
//! 4. Real P2 Drop-Oldest fragmented H.264/HEVC video datagrams over `MuxSession` ->
//!    `MobileRemoteController::push_screen_fragment` -> `FfiVideoAccessUnit` with valid
//!    `avcc_sample_bytes`, `vps`/`sps`/`pps` ready for iOS `AVSampleBufferDisplayLayer` & Android `MediaCodec`
//! 5. Host-side instant `downgrade_to_view_only()` notifying the mobile controller

use luciola::link::secure::{secure_handshake_client, secure_handshake_server};
use luciola::trust::generate_identity;
use luciola_remote::proto::{
    DisplayInfo, RemoteChannel, RemoteRole, SessionPolicy, TrustLevel, VideoCodec,
};
use luciola_remote::{
    open_remote_channel, NativeRemoteHost, NativeRemoteHostConfig,
};
use luciola_remote_uniffi::{
    FfiRemoteEvent, FfiRemoteRole, FfiVideoAccessUnit, FfiVideoCodec, MobileRemoteController,
    RemoteEventCallback, RemoteWireSink, VideoAccessUnitCallback,
};
use luciola_tunnel::{MuxConfig, MuxSession, Role};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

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

struct MuxWireSink {
    ctrl_tx: mpsc::UnboundedSender<Vec<u8>>,
    hid_tx: mpsc::UnboundedSender<Vec<u8>>,
    pty_tx: mpsc::UnboundedSender<Vec<u8>>,
}

impl RemoteWireSink for MuxWireSink {
    fn send_control_frame(&self, bytes: Vec<u8>) {
        let _ = self.ctrl_tx.send(bytes);
    }
    fn send_hid_frame(&self, bytes: Vec<u8>) {
        let _ = self.hid_tx.send(bytes);
    }
    fn send_pty_frame(&self, bytes: Vec<u8>) {
        let _ = self.pty_tx.send(bytes);
    }
}

struct CollectingVideoCb {
    units: Arc<Mutex<Vec<FfiVideoAccessUnit>>>,
}

impl VideoAccessUnitCallback for CollectingVideoCb {
    fn on_video_access_unit(&self, unit: FfiVideoAccessUnit) {
        self.units.lock().unwrap().push(unit);
    }
    fn on_request_keyframe(&self, _display_id: u32) {}
}

struct CollectingEventCb {
    events: Arc<Mutex<Vec<FfiRemoteEvent>>>,
}

impl RemoteEventCallback for CollectingEventCb {
    fn on_event(&self, event: FfiRemoteEvent) {
        self.events.lock().unwrap().push(event);
    }
}

async fn read_length_prefixed_frame<R: tokio::io::AsyncRead + Unpin>(
    r: &mut R,
) -> Option<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf).await.ok()?;
    let len = u32::from_be_bytes(len_buf) as usize;
    let mut frame = Vec::with_capacity(4 + len);
    frame.extend_from_slice(&len_buf);
    frame.resize(4 + len, 0);
    r.read_exact(&mut frame[4..]).await.ok()?;
    Some(frame)
}

async fn read_pty_wire_frame<R: tokio::io::AsyncRead + Unpin>(r: &mut R) -> Option<Vec<u8>> {
    let mut hdr = [0u8; 9];
    r.read_exact(&mut hdr).await.ok()?;
    let len = u32::from_be_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]) as usize;
    let mut frame = Vec::with_capacity(9 + len);
    frame.extend_from_slice(&hdr);
    frame.resize(9 + len, 0);
    r.read_exact(&mut frame[9..]).await.ok()?;
    Some(frame)
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn native_host_and_uniffi_mobile_controller_full_real_e2e() {
    let (controller_mux, host_mux) = connected_real_tcp_mux_pair().await;

    let policy = SessionPolicy {
        require_full_trust: true,
        allow_remote_pty: true,
        allow_remote_screen: true,
        allow_remote_hid: true,
        initial_role: RemoteRole::ViewOnly,
    };
    let host = NativeRemoteHost::new(NativeRemoteHostConfig {
        policy,
        target_fps: 30,
        preferred_display_id: Some(7),
        mtu_payload: 1100,
        pty_disconnect_grace: Duration::from_millis(80),
        pty_shell: Some("/bin/sh".into()),
        no_screen: true, // Video access units pushed deterministically below
    });
    host.set_displays(vec![DisplayInfo {
        display_id: 7,
        name: "Virtual Studio Display".into(),
        width: 2560,
        height: 1440,
        scale_permille: 2000,
        is_primary: true,
    }]);

    // 1. Fail-closed TrustLevel gate: non-Full peer must be rejected immediately.
    assert!(host
        .serve_session(host_mux.clone(), TrustLevel::Temporary)
        .is_err());

    // 2. Start real NativeRemoteHost for Full-trust peer.
    let (host_handle, host_join) = host
        .serve_session(host_mux.clone(), TrustLevel::Full)
        .expect("Full trust peer accepted");

    // 3. Open real P0 Control, P0 HID, and P1 PTY streams from controller side.
    let ctrl_stream = open_remote_channel(&controller_mux, RemoteChannel::Control)
        .await
        .unwrap();
    let mut hid_stream = open_remote_channel(&controller_mux, RemoteChannel::Hid)
        .await
        .unwrap();
    let pty_stream = open_remote_channel(&controller_mux, RemoteChannel::Pty)
        .await
        .unwrap();

    let (mut ctrl_r, mut ctrl_w) = tokio::io::split(ctrl_stream);
    let (mut pty_r, mut pty_w) = tokio::io::split(pty_stream);

    let (ctrl_tx, mut ctrl_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let (hid_tx, mut hid_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let (pty_tx, mut pty_rx) = mpsc::unbounded_channel::<Vec<u8>>();

    tokio::spawn(async move {
        while let Some(b) = ctrl_rx.recv().await {
            if ctrl_w.write_all(&b).await.is_err() || ctrl_w.flush().await.is_err() {
                break;
            }
        }
    });
    tokio::spawn(async move {
        while let Some(b) = hid_rx.recv().await {
            if hid_stream.write_all(&b).await.is_err() || hid_stream.flush().await.is_err() {
                break;
            }
        }
    });
    tokio::spawn(async move {
        while let Some(b) = pty_rx.recv().await {
            if pty_w.write_all(&b).await.is_err() || pty_w.flush().await.is_err() {
                break;
            }
        }
    });

    let units = Arc::new(Mutex::new(Vec::<FfiVideoAccessUnit>::new()));
    let events = Arc::new(Mutex::new(Vec::<FfiRemoteEvent>::new()));

    let mobile = MobileRemoteController::new(
        Box::new(MuxWireSink {
            ctrl_tx,
            hid_tx,
            pty_tx,
        }),
        Box::new(CollectingVideoCb {
            units: units.clone(),
        }),
        Box::new(CollectingEventCb {
            events: events.clone(),
        }),
    );

    // Wire inbound Control, PTY, and P2 media datagrams directly into `MobileRemoteController`.
    let mobile_c = mobile.clone();
    tokio::spawn(async move {
        while let Some(frame) = read_length_prefixed_frame(&mut ctrl_r).await {
            let _ = mobile_c.push_control_frame(frame);
        }
    });
    let mobile_p = mobile.clone();
    tokio::spawn(async move {
        while let Some(frame) = read_pty_wire_frame(&mut pty_r).await {
            let _ = mobile_p.push_pty_frame(frame);
        }
    });
    let mobile_v = mobile.clone();
    let mux_v = controller_mux.clone();
    tokio::spawn(async move {
        let mut ts = 1000u64;
        while let Some((_ch, pkt)) = mux_v.recv_media_datagram().await {
            ts += 1;
            let _ = mobile_v.push_screen_fragment(pkt, ts);
        }
    });

    // 4. Mobile sends Hello + Heartbeat -> expect HelloAck (ViewOnly) + HeartbeatPong.
    mobile
        .send_hello("iPhone 16 Pro".into(), true, true, FfiRemoteRole::ViewOnly)
        .unwrap();
    mobile.send_heartbeat(777_888).unwrap();

    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let ready = {
                let evs = events.lock().unwrap();
                let has_ack = evs.iter().any(|e| {
                    matches!(
                        e,
                        FfiRemoteEvent::HelloAck {
                            active_role: FfiRemoteRole::ViewOnly,
                            ..
                        }
                    )
                });
                let has_pong = evs
                    .iter()
                    .any(|e| matches!(e, FfiRemoteEvent::HeartbeatPong { ts_ms: 777_888 }));
                has_ack && has_pong
            };
            if ready {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("timed out waiting for HelloAck and HeartbeatPong");

    // 5. Real PTY execution through NativeRemoteHost -> MobileRemoteController::push_pty_frame.
    mobile.send_pty_resize(1, 120, 40);
    mobile.send_pty_input(1, b"echo NATIVE_UNIFFI_E2E_OK\n".to_vec());

    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let combined: String = events
                .lock()
                .unwrap()
                .iter()
                .filter_map(|e| match e {
                    FfiRemoteEvent::PtyOutput { bytes, .. } => {
                        Some(String::from_utf8_lossy(bytes).into_owned())
                    }
                    _ => None,
                })
                .collect();
            if combined.contains("NATIVE_UNIFFI_E2E_OK") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("timed out waiting for real PTY stdout via MobileRemoteController");

    // 6. Real fragmented HEVC Annex-B IDR over MuxSession P2 media datagrams ->
    //    MobileRemoteController produces FfiVideoAccessUnit with VPS/SPS/PPS & HVCC bytes.
    let mut hevc_idr = vec![
        0x00, 0x00, 0x00, 0x01, 0x40, 0x01, 0x0c, // VPS
        0x00, 0x00, 0x00, 0x01, 0x42, 0x01, 0x01, // SPS
        0x00, 0x00, 0x00, 0x01, 0x44, 0x01, 0xc1, // PPS
        0x00, 0x00, 0x00, 0x01, 0x26, 0x01, // IDR_W_RADL header
    ];
    // Pad slice payload > 2500 bytes so VideoFrameFragmenter splits across 3 real datagrams.
    hevc_idr.extend(std::iter::repeat_n(0xABu8, 2600));

    host_handle
        .send_video_access_unit(
            &host_mux,
            7,
            1,
            33_333,
            VideoCodec::Hevc,
            true,
            true,
            &hevc_idr,
        )
        .expect("send fragmented HEVC keyframe over MuxSession");

    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if !units.lock().unwrap().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("timed out waiting for reassembled HEVC FfiVideoAccessUnit");

    {
        let u = units.lock().unwrap();
        assert_eq!(u[0].display_id, 7);
        assert_eq!(u[0].codec, FfiVideoCodec::Hevc);
        assert!(u[0].is_keyframe);
        assert!(u[0].is_chroma_444);
        assert_eq!(u[0].vps, vec![vec![0x40, 0x01, 0x0c]]);
        assert_eq!(u[0].sps, vec![vec![0x42, 0x01, 0x01]]);
        assert_eq!(u[0].pps, vec![vec![0x44, 0x01, 0xc1]]);
        // 4-byte length prefix (2602 = 0x00000A2A) + 2602-byte IDR slice
        assert_eq!(u[0].avcc_sample_bytes.len(), 4 + 2602);
        assert_eq!(&u[0].avcc_sample_bytes[0..4], &(2602u32.to_be_bytes()));
    }

    // 7. Host instant downgrade notifies controller cleanly.
    host_handle.downgrade_to_view_only();
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let has_role = events.lock().unwrap().iter().any(|e| {
                matches!(
                    e,
                    FfiRemoteEvent::RoleChanged {
                        role: FfiRemoteRole::ViewOnly
                    }
                )
            });
            if has_role {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("timed out waiting for RoleChanged(ViewOnly)");

    // Clean shutdown
    mobile.send_disconnect("user_closed".into()).unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    host_handle.terminate_all_pty();
    controller_mux.shutdown();
    host_mux.shutdown();
    let _ = tokio::time::timeout(Duration::from_secs(2), host_join).await;
}
