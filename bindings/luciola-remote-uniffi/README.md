# Luciola Remote Native Stack (`NativeRemoteHost` + `luciola-remote-uniffi`)

Zero-HTTP, zero-WebSocket native remote desktop & terminal stack built directly on Luciola `MuxSession` (Noise + Ed25519 + QUIC/TCP mux + P2 Drop-Oldest datagrams), designed to be shared verbatim by **Firefly** and **Tenon** on Desktop, iOS, and Android.

## Architecture

1. **Desktop Host (`luciola_remote::native_host::NativeRemoteHost`)**
   - Runs directly inside Firefly's `src-tauri` or Tenon's `desktop-native` on top of an existing `MuxSession`.
   - **Fail-Closed Trust Gate**: Rejects any peer without `TrustLevel::Full`, always starts in `SessionRole::ViewOnly`, and exposes `NativeHostControlHandle::downgrade_to_view_only()` for one-click host override.
   - **Three QoS Lanes**:
     - `P0` (`open_control_stream` / `open_hid_stream`): Control handshake, heartbeat, display list, role switch, and HID injection with automatic stuck-key/button release on disconnect or role downgrade.
     - `P1` (`open_pty_stream`): Native PTY terminal with 60-second grace period across transient reconnects.
     - `P2` (`send_media_datagram` / `recv_media_datagram`): Fragmented H.264 / HEVC (4:4:4 capable) video frames with Drop-Oldest semantics, `AdaptiveVideoController`, resolution-change encoder hot-rebuild, and transient capture backoff.

2. **Mobile Core (`bindings/luciola-remote-uniffi`)**
   - Pure-Rust UniFFI controller (`MobileRemoteController`) that reassembles fragmented video datagrams, extracts H.264 `SPS/PPS` & HEVC `VPS/SPS/PPS`, converts Annex-B bitstreams into 4-byte length-prefixed AVCC/HVCC sample buffers, and dispatches `FfiRemoteEvent` (`HelloAck`, `RoleChanged`, `DisplayList`, `PtyOutput`, `HeartbeatPong`, `Error`, `Disconnected`) via `RemoteEventCallback`.

3. **Native Hardware Decoders & Gesture Surfaces**
   - **iOS / macOS (`bindings/luciola-remote-swift`, `LuciolaRemoteKit`)**: Zero-copy `AVSampleBufferDisplayLayer` (VideoToolbox, `kCMSampleAttachmentKey_DisplayImmediately`), `LuciolaRemoteGestureMapper` (Direct / Trackpad / Pan + 1x–5x zoom), and SwiftUI `LuciolaRemoteSurfaceView`.
   - **Android (`bindings/luciola-remote-android`)**: Zero-copy `MediaCodec` (`KEY_LOW_LATENCY=1`, `KEY_PRIORITY=0`) rendering directly to `SurfaceView`, `LuciolaRemoteGestureMapper`, and Jetpack Compose `LuciolaRemoteSurface`.

## Wiring Into Firefly / Tenon

### Desktop Host (Rust)

```rust
use luciola_remote::native_host::{NativeRemoteHost, NativeRemoteHostConfig};

let host = NativeRemoteHost::new(NativeRemoteHostConfig::default());
let control = host.control_handle();
// For each accepted MuxSession whose peer has TrustLevel::Full:
host.serve_session(mux_session, TrustLevel::Full, screen_backend, hid_injector).await?;
```

### Mobile Client (Swift / Kotlin)

1. Feed incoming Luciola `MuxSession` bytes into `MobileRemoteController`:
   - `P2` datagrams -> `pushScreenFragment(datagram)` -> `FfiVideoAccessUnit` -> `LuciolaRemoteVideoDecoder.enqueue(unit)` / `.decode(unit)`
   - `P0` control frames -> `pushControlFrame(frameBytes)` -> triggers `RemoteEventCallback.onEvent(...)`
   - `P1` PTY frames -> `pushPtyFrame(frameBytes)` -> triggers `RemoteEventCallback.onEvent(.ptyOutput(...))`
2. Forward outgoing callbacks from `RemoteTransportCallback` (`sendControl`, `sendHid`, `sendPty`) straight to the corresponding `MuxSession` streams.
3. Wire `LuciolaRemoteSurfaceView` (iOS) or `LuciolaRemoteSurface` (Android) gesture callbacks into `sendPointerMoveAbs`, `sendPointerMoveRel`, `sendPointerButton`, and `sendPointerScroll`.
