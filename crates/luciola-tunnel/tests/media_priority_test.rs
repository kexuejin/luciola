//! Phase 2 acceptance tests for L1 media datagram transport, 4-tier priority
//! scheduling, and LinkMetrics snapshots.

use luciola::link::secure::{secure_handshake_client, secure_handshake_server};
use luciola::trust::generate_identity;
use luciola_tunnel::{DialTarget, MuxConfig, MuxSession, Role, StreamPriority};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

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
    let init = MuxSession::start(client, Role::Initiator, cfg.clone());
    let resp = MuxSession::start(server, Role::Responder, cfg);
    (init, resp)
}

#[tokio::test(flavor = "multi_thread")]
async fn p0_control_and_p2_media_are_not_starved_by_p3_bulk() {
    let (init, resp) = connected_mux_pair().await;

    let accept_task = tokio::spawn({
        let resp = resp.clone();
        async move {
            let req_bulk = resp.accept_open().await.unwrap();
            let mut bulk_stream = req_bulk.grant().await.unwrap();
            let req_ctrl = resp.accept_open().await.unwrap();
            let mut ctrl_stream = req_ctrl.grant().await.unwrap();
            ctrl_stream.set_priority(StreamPriority::P0Critical);

            let bulk_drain = tokio::spawn(async move {
                let mut buf = vec![0u8; 32 * 1024];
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

    // Concurrent bulk transfer (4 MiB in unit test; scales linearly to 50 MiB in bench).
    let bulk_writer = tokio::spawn(async move {
        let chunk = vec![0xABu8; 64 * 1024];
        for _ in 0..64 {
            bulk.write_all(&chunk).await.unwrap();
        }
        bulk.shutdown().await.unwrap();
    });

    // Concurrent P2 media datagrams at 60fps cadence.
    let media_rx_task = tokio::spawn({
        let resp = resp.clone();
        async move {
            let mut received = 0usize;
            while let Ok(Some((_ch, _payload))) =
                tokio::time::timeout(Duration::from_millis(500), resp.recv_media_datagram()).await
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

    // Measure P0 control round-trip latency while bulk + media are active.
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
        "P0 control RTT degraded under bulk+media load: {max_rtt:?}"
    );

    bulk_writer.await.unwrap();
    let (bulk_bytes, ()) = accept_task.await.unwrap();
    assert_eq!(bulk_bytes, 4 * 1024 * 1024);
    let media_received = media_rx_task.await.unwrap();
    assert!(media_received > 0, "media datagrams should flow concurrently");

    let metrics = init.link_metrics();
    assert!(metrics.estimated_bps > 0);
    init.shutdown();
}
