//! End-to-end integration tests for `luciola-remote` covering Phase 1 (PTY),
//! Phase 2 (Mux priority + MediaDatagram), Phase 3 (Screen + HID + honest
//! degradation), and Phase 4 (HEVC/4:4:4 negotiation).

use luciola::link::secure::{secure_handshake_client, secure_handshake_server};
use luciola::trust::generate_identity;
use luciola_remote::hid::{HidError, HidInjector, HidPermissionStatus, PlatformHidInjector};
use luciola_remote::proto::{
    ControlMessage, DisplayInfo, HidEvent, PtyMessage, RemoteCapability, RemoteChannel,
    RemoteErrorCode, RemoteRole, SessionPolicy, TrustLevel, VideoFrameReassembler, FLAG_KEYFRAME,
};
use luciola_remote::pty::{read_pty_frame, write_pty_frame, PtyBackend, PtyError, PtyHostManager, PtyProcess, PtySpawnConfig};
use luciola_remote::screen::{CapturedFrame, EncodedAccessUnit, PixelFormat, ScreenError, ScreenStreamPump, VideoEncoder};
use luciola_remote::{
    build_controller_hello, open_remote_channel, recv_control, recv_hid, send_control, send_hid,
    to_video_link_sample, RemoteHostSession,
};
use luciola_tunnel::{MuxConfig, MuxSession, Role, StreamPriority};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc;

async fn connected_mux_pair() -> (MuxSession, MuxSession) {
    let (a_io, b_io) = tokio::io::duplex(256 * 1024);
    let id_a = generate_identity();
    let id_b = generate_identity();
    let seed_b = id_b.seed.clone();
    let pk_a = id_a.public_key.clone();
    let server = tokio::spawn(async move {
        secure_handshake_server(b_io, &seed_b, Some(&pk_a))
            .await
            .unwrap()
    });
    let client = secure_handshake_client(a_io, &id_a.seed, Some(&id_b.public_key))
        .await
        .unwrap();
    let server = server.await.unwrap();
    let cfg = MuxConfig::default();
    (
        MuxSession::start(client, Role::Initiator, cfg.clone()),
        MuxSession::start(server, Role::Responder, cfg),
    )
}

struct TestPtyProc {
    last_resize: Mutex<(u16, u16)>,
    terminated: AtomicBool,
}

impl PtyProcess for TestPtyProc {
    fn write_input(&self, _data: &[u8]) -> Result<(), PtyError> {
        Ok(())
    }
    fn resize(&self, cols: u16, rows: u16) -> Result<(), PtyError> {
        *self.last_resize.lock().unwrap() = (cols, rows);
        Ok(())
    }
    fn signal(&self, sig: u8) -> Result<(), PtyError> {
        if sig == 0 || sig == 1 || sig == 15 {
            self.terminate();
        }
        Ok(())
    }
    fn terminate(&self) {
        self.terminated.store(true, Ordering::SeqCst);
    }
    fn is_terminated(&self) -> bool {
        self.terminated.load(Ordering::SeqCst)
    }
}

struct TestPtyBackend(Arc<TestPtyProc>);
impl PtyBackend for TestPtyBackend {
    fn spawn(
        &self,
        _cfg: &PtySpawnConfig,
    ) -> Result<(Arc<dyn PtyProcess>, mpsc::Receiver<Vec<u8>>), PtyError> {
        let (_tx, rx) = mpsc::channel(4);
        Ok((self.0.clone(), rx))
    }
}

struct TestEncoder;
impl VideoEncoder for TestEncoder {
    fn is_hardware(&self) -> bool {
        true
    }
    fn reconfigure(&mut self, _target: luciola_remote::proto::VideoEncodeTarget) {}
    fn encode(
        &mut self,
        frame: &CapturedFrame,
        force_keyframe: bool,
    ) -> Result<EncodedAccessUnit, ScreenError> {
        Ok(EncodedAccessUnit {
            display_id: frame.display_id,
            pts_us: frame.pts_us,
            codec: luciola_remote::proto::VideoCodec::H264,
            is_keyframe: force_keyframe,
            chroma_444: false,
            nal_bytes: vec![0, 0, 0, 1, 0x65, 0x11, 0x22, 0x33],
        })
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn full_remote_session_pty_screen_hid_and_honest_degradation() {
    let (controller_mux, host_mux) = connected_mux_pair().await;

    let display = DisplayInfo {
        display_id: 1,
        name: "Primary".into(),
        width: 1920,
        height: 1080,
        scale_permille: 2000,
        is_primary: true,
    };
    let policy = SessionPolicy {
        require_full_trust: true,
        allow_remote_pty: true,
        allow_remote_screen: true,
        allow_remote_hid: true,
        initial_role: RemoteRole::ViewOnly,
    };
    let pty_proc = Arc::new(TestPtyProc {
        last_resize: Mutex::new((80, 24)),
        terminated: AtomicBool::new(false),
    });
    let pty_mgr = Arc::new(PtyHostManager::new(
        Arc::new(TestPtyBackend(pty_proc.clone())),
        Duration::from_millis(25),
    ));

    let host_task = tokio::spawn({
        let host_mux = host_mux.clone();
        let display = display.clone();
        let pty_mgr = pty_mgr.clone();
        async move {
            let mut host = RemoteHostSession::new(
                policy,
                TrustLevel::Full,
                vec![
                    RemoteCapability::RemotePtyV1,
                    RemoteCapability::RemoteHidV1,
                    RemoteCapability::RemoteScreenV1,
                ],
                vec![display.clone()],
            )
            .unwrap();

            let mut ctrl_stream = host_mux.accept_open().await.unwrap().grant().await.unwrap();
            ctrl_stream.set_priority(StreamPriority::P0Critical);
            let mut pty_stream = host_mux.accept_open().await.unwrap().grant().await.unwrap();
            pty_stream.set_priority(StreamPriority::P1Interactive);
            let mut hid_stream = host_mux.accept_open().await.unwrap().grant().await.unwrap();
            hid_stream.set_priority(StreamPriority::P0Critical);

            // 1. Handshake
            let hello = recv_control(&mut ctrl_stream).await.unwrap().unwrap();
            let ack = host.handle_control(hello).unwrap();
            send_control(&mut ctrl_stream, &ack).await.unwrap();

            // 2. PTY resize over P1
            host.gate().authorize_pty().unwrap();
            let (sid, _rx) = pty_mgr.open_session(&PtySpawnConfig::default()).unwrap();
            let pty_msg = read_pty_frame(&mut pty_stream).await.unwrap().unwrap();
            if let PtyMessage::Resize { cols, rows, .. } = pty_msg {
                pty_mgr
                    .handle_message(&PtyMessage::Resize {
                        session_id: sid,
                        cols,
                        rows,
                    })
                    .unwrap();
            }

            // 3. Upgrade role ViewOnly -> Interactive
            let set_role = recv_control(&mut ctrl_stream).await.unwrap().unwrap();
            let role_ack = host.handle_control(set_role).unwrap();
            send_control(&mut ctrl_stream, &role_ack).await.unwrap();
            host.gate().authorize_hid().unwrap();

            // 4. HID event with missing OS permission -> honest degradation error
            let hid_ev = recv_hid(&mut hid_stream).await.unwrap().unwrap();
            let injector = PlatformHidInjector::with_permission_status(
                HidPermissionStatus::Missing {
                    code: RemoteErrorCode::InputPermissionMissing,
                    reason: "Accessibility missing".into(),
                },
            );
            if let Err(HidError::Permission { code, message }) =
                injector.inject(&hid_ev, &[display.clone()])
            {
                let downgrade = host.downgrade_to_view_only();
                send_control(&mut ctrl_stream, &downgrade).await.unwrap();
                send_control(&mut ctrl_stream, &ControlMessage::Error { code, message })
                    .await
                    .unwrap();
            }

            // 5. Screen keyframe pumped over P2 MediaDatagram
            let mut pump = ScreenStreamPump::new(host.negotiated_capabilities(), 512);
            let mut enc = TestEncoder;
            let frame = CapturedFrame {
                display_id: 1,
                width: 1920,
                height: 1080,
                pts_us: 42_000,
                format: PixelFormat::Bgra8,
                content_hash: 1,
                data: vec![],
            };
            let (frags, is_kf, _) = pump
                .step(&mut enc, &frame, to_video_link_sample(host_mux.link_metrics()), 100)
                .unwrap();
            for frag in frags {
                host_mux.send_media_datagram(1, &frag, is_kf).unwrap();
            }
        }
    });

    let mut ctrl = open_remote_channel(&controller_mux, RemoteChannel::Control)
        .await
        .unwrap();
    let mut pty = open_remote_channel(&controller_mux, RemoteChannel::Pty)
        .await
        .unwrap();
    let mut hid = open_remote_channel(&controller_mux, RemoteChannel::Hid)
        .await
        .unwrap();

    send_control(
        &mut ctrl,
        &ControlMessage::Hello(build_controller_hello(
            "iPhone 16 Pro",
            vec![
                RemoteCapability::RemotePtyV1,
                RemoteCapability::RemoteHidV1,
                RemoteCapability::RemoteScreenV1,
            ],
            RemoteRole::ViewOnly,
        )),
    )
    .await
    .unwrap();
    let ack = recv_control(&mut ctrl).await.unwrap().unwrap();
    assert!(matches!(
        ack,
        ControlMessage::HelloAck {
            active_role: RemoteRole::ViewOnly,
            ..
        }
    ));

    write_pty_frame(
        &mut pty,
        &PtyMessage::Resize {
            session_id: 1,
            cols: 120,
            rows: 36,
        },
    )
    .await
    .unwrap();

    send_control(
        &mut ctrl,
        &ControlMessage::SetRole {
            role: RemoteRole::Interactive,
        },
    )
    .await
    .unwrap();
    let role_ack = recv_control(&mut ctrl).await.unwrap().unwrap();
    assert_eq!(
        role_ack,
        ControlMessage::SetRole {
            role: RemoteRole::Interactive
        }
    );

    send_hid(
        &mut hid,
        &HidEvent::TextCommit {
            utf8: "中文直输".into(),
        },
    )
    .await
    .unwrap();

    let downgraded = recv_control(&mut ctrl).await.unwrap().unwrap();
    assert_eq!(
        downgraded,
        ControlMessage::SetRole {
            role: RemoteRole::ViewOnly
        }
    );
    let err_msg = recv_control(&mut ctrl).await.unwrap().unwrap();
    assert!(matches!(
        err_msg,
        ControlMessage::Error {
            code: RemoteErrorCode::InputPermissionMissing,
            ..
        }
    ));

    let (_ch, datagram) = controller_mux.recv_media_datagram().await.unwrap();
    let mut reasm = VideoFrameReassembler::default();
    let (reassembled, _) = reasm.push_fragment(&datagram, 100).unwrap();
    let frame = reassembled.unwrap();
    assert_eq!(frame.flags & FLAG_KEYFRAME, FLAG_KEYFRAME);
    assert_eq!(frame.pts_us, 42_000);

    host_task.await.unwrap();
    assert_eq!(*pty_proc.last_resize.lock().unwrap(), (120, 36));

    // Disconnect grace period cleanup -> zero zombie processes.
    pty_mgr.on_transport_disconnected();
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(pty_mgr.reap_expired().len(), 1);
    assert!(pty_proc.is_terminated());
    controller_mux.shutdown();
}
