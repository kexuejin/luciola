# Upgrade guide

Breaking changes and behavioural shifts between published versions, from the
consumer's point of view. For what each release added, see [CHANGELOG.md](../CHANGELOG.md).

## 0.13.x

1. **The uniffi (KMP/Swift) surface gained a blocking duplex stream.**
   `connectWanStream` / `WanDataStream` (read / write / close, bounded buffers)
   and a new `WanFfiError::Timeout` variant exist as of `0.13.0`; the Node
   surface does not have them. Kotlin and Swift callers that match exhaustively
   on `WanFfiError` must handle `Timeout`. **Regenerate the bindings** —
   `0.13.0` and `0.13.1` native libraries fail the embedded metadata checksum
   against `0.12.x` bindings.
2. **`0.13.1` fixes a Windows-only panic, not a behaviour change.** On Windows
   in any build with `debug-assertions` enabled, `0.13.0` panicked while creating
   its dual-stack WAN UDP socket (`assertion left == right failed` inside
   socket2). Release binaries were unaffected. If your dependency graph resolves
   `luciola` to `0.13.0` and you build in debug on Windows, move to `0.13.1`;
   nothing else changes and no source edit is required.
3. **Desktop native libraries start shipping at `0.13.1`.** `v0.11.0`–`v0.13.0`
   had no `libluciola_uniffi.{dylib,so,dll}` on the release page; `v0.13.1`
   carries all three with a merged `SHA256SUMS`. They are attached flat by
   basename, not under a `v<tag>/<platform>/` prefix.

## 0.11.0

1. **WAN is a new, opt-in path, not a LAN replacement.** `connect_wan` refuses
   to touch DNS or sockets until both `allow_wan_signaling` and (for punching)
   `allow_relay` are enabled in `RelayConfig`; the defaults are `false`. The
   signalling Worker observes public keys, public IPs, room IDs and online
   times, so review [SECURITY.md](../SECURITY.md) before enabling it.
2. **The secure handshake wire format changed (breaking).** Handshake message 2
   now carries the responder's Ed25519 identity key so an initiator can learn
   and pin it (TOFU). A 0.10.x peer against a 0.11.x peer fails signature
   verification rather than connecting; upgrade both ends together.
3. **`SecureSession.connect` now takes an optional pinned key.** Passing no key
   performs TOFU; `SecureSession.peerPublicKey()` returns the learned raw key
   for pinning on later dials, and `closeCurrentChannel()` drops one inbound
   connection without tearing down the listener. The uniffi, KMP, Swift and
   Node surfaces all gained these methods, so **regenerate the bindings** —
   an old binding paired with the 0.11.0 native library fails on the embedded
   metadata checksum.
4. **`SecureStream` no longer exposes `socket_mut()`.** It is replaced by
   `shutdown()` / `remote_addr()`, and `into_split()` now splits the erased
   transport, so the same handshake runs over TCP, the ordered UDP ARQ or the
   signalling relay. Existing LAN TCP callers are source-compatible apart
   from direct socket access.

## 0.10.0

1. **Every public error enum is `#[non_exhaustive]`.** `ProtoError`,
   `NetError`, `CoreError`, `LinkError`, `RelayCryptoError`,
   `PortRegistryError`, `TransferError`, `TunnelError`, `MuxError`. Rust
   callers that matched one of these exhaustively need a `_ =>` arm; in
   exchange a new variant can ship in a patch release. The FFI surfaces are
   unaffected — they project onto the `ErrorCode` table, whose unknown codes
   degrade to `unknown`.
2. **Errors are classified, not string-matched.** `luciola_proto::ErrorCode`
   (21 stable `snake_case` codes) and `ErrorInfo { code, message, retryable }`
   are now the shared taxonomy; every crate maps its own enum through
   `From<&Err> for ErrorInfo`. `ErrorInfo::wire_detail()` keeps the legacy
   `"<code>: <message>"` shape and `parse_detail()` inverts it, including the
   TUNNEL_SPEC prefixes (`forward_bind_failed:`, `tunnel_bind_failed:`,
   `tunnel_link_failed:`, `tunnel_handshake_failed:`). Hosts that branch on
   error strings should branch on the code instead — the strings were never a
   contract.
3. **Node discovery `error` events changed shape (behavioural break).**
   `message` is now the bare human detail; `code` and `retryable` are separate
   fields. A host that parsed the old flattened `"<code>: <message>"` string
   must read `code`. `SecureChannel` `error`/`retrying` events gained a nested
   `error` object next to the legacy `detail` string, which still parses.
   `getErrorCodes()` and `classifyError(detail)` are new. uniffi and KMP/Swift
   keep their existing `onError(code, message)` signatures — additive only.
4. **Regenerate the bindings.** The uniffi interface gained `errorCodes()`,
   `classifyError()` and `ErrorInfoDto`, and the new doc comments are folded
   into the metadata checksum: an old KMP/Swift binding paired with the 0.10.0
   dylib fails loudly (checksum mismatch). Regenerate with
   `scripts/generate-kmp-bindings.sh` and
   `cargo run -p luciola-uniffi --bin uniffi-bindgen -- generate --language swift`,
   or take the committed artifacts — 0.10.0 is on crates.io, Maven Central and
   the `v0.10.0` release.
5. **`luciola-cli transfer send|recv|pin` exists.** Not a breaking change for
   library consumers: `luciola-transfer` still has no KMP / Swift / Node
   surface, and both sides must supply a pinned peer key — there is no TOFU
   path by design (see [DECISIONS.md](DECISIONS.md)).

## 0.9.1

1. **A stalled channel no longer stalls the session (behavioural shift).**
   `luciola-tunnel` used to serialise the whole session behind one channel whose
   consumer stopped reading; that channel now has its own forwarder and the
   session read task never waits on it. For v2 peers the visible behaviour is
   unchanged. A v1 peer that ignores window credit can now be cut off at the
   per-channel inbound budget (`window_size` + one frame) with CLOSE(2) — the
   old code would first block the whole session and then cut the same channel.
   No API change; no action required for clients that respect the window.

## 0.9.0

1. **An occupied discovery port is now a hard error, not a silent fallback.**
   Rust hosts get `CoreError::BindFailed`; uniffi/KMP/Swift sessions report
   `onError("bind_failed", ...)` after a 5 s retry and `isBound() == false`;
   Node emits `{type:"error"}`. Hosts that must keep running without the
   well-known port set `DiscoveryConfig::allow_ephemeral_fallback = true` and
   must surface `local_port()` — broadcast discovery is degraded in that mode.
   UI that used to claim "online" while the engine sat on an ephemeral port
   now has to show the bind error.
2. **Handshakes are time-bounded.** 5 s on the listening side, 10 s on the
   dialling side (`DEFAULT_HANDSHAKE_TIMEOUT` / `DEFAULT_DIAL_HANDSHAKE_TIMEOUT`).
   A client that connects and sends nothing is dropped instead of holding the
   single accept slot forever; a dialler behind a busy listener now fails and
   reconnects instead of hanging as "connecting". Custom `accept_secure`
   callers that need a different window use
   `accept_secure_with_timeout` / `handshake_client_timed`.
3. **New option: product isolation.** `DiscoverySession.setProductFilter([...])`
   (uniffi / KMP / Swift) and `setProductFilter(products?)` (Node) restrict
   discovery to the given `Profile.product` labels; `None`/empty keeps the
   historical open mesh. Rust hosts use `DiscoveryConfig::product_filter`.
   Call it before `start()`; `restart()` re-applies it.
4. **Regenerate the bindings.** The uniffi interface gained a method, so the
   committed KMP/Swift bindings carry a new metadata checksum: an old binding
   paired with the 0.9.0 dylib fails loudly (checksum mismatch) rather than
   silently. Consumers pin the git commit or publish 0.9.0 locally until it
   reaches the registries — 0.9.0 is **not published** at the time of writing.

## 0.6.0

1. **SecureSessionListener.on_message takes three arguments.**
   `onMessage(message, peerFingerprint, remoteAddr)` — the last two are the sender
   fingerprint the engine verified during the handshake and the real socket origin
   of the frame. Every implementation (Kotlin / Swift / Node) must update its
   signature. Attribute inbound binary frames to these two values; **do not** infer
   ownership from session state machines anymore.
2. **DiscoverySession::new gained four optional parameters** after `extra`:
   `nodeId / tcpPort / publicKey`. Hosts should pin the beacon identity to their own
   zero-trust store: beacon identity = channel identity, and peers get a dialable
   port plus a trustworthy key straight from the discovery layer.
3. **Beacon `Profile` now carries `public_key: Option<Vec<u8>>`.** Serde-compatible
   in both directions — beacons from older builds still parse.
4. **Zombie accept fixed.** The `listen()` loop's bind/accept is now interruptible by
   shutdown, so `stop()` releases the listening port immediately. Code that relied on
   the old behaviour (port lingering after stop) needs a self-check.
5. **New crate `luciola-transfer`** (chunked file-transfer data plane), re-exported
   from `luciola` behind the `transfer` feature. Existing app-side transfer managers
   are unaffected.

KMP: `UniffiEngineAdapter` mirrors the new `nodeId / tcpPort / publicKey` constructor
arguments (nullable, defaults preserve the old behaviour). **Swift bindings must be
regenerated** (`cargo run -p luciola-uniffi --bin uniffi-bindgen -- generate
--language swift`): the uniffi metadata checksum rejects an old binding paired with
a new dylib, so the mismatch fails loudly rather than silently.

## Behaviour worth knowing when replacing a hand-rolled LAN stack

A product migrating off its own UDP/TCP transport layer typically deletes these,
because the engine already covers them:

| Was hand-rolled | Now provided by |
| :-- | :-- |
| peer registry + event fan-out | `DiscoveryController` peer table with found/updated/lost ageing |
| UDP socket + bind/retry logic | Rust dual-stack engine (per-family routing, send timeouts, EPIPE self-heal) |
| network change watching | `NetworkMonitorPort` + debounced rebuild + watchdog |
| ad-hoc TLS/SPKI pinning | `SecureChannel` / TrustStore (Ed25519 pins, fail-closed) |
| cross-subnet raw dialer | `race_connect` + pairing-payload addresses + `manualPeers` |
| length-prefixed TCP framing | built-in channel frames (≤ 8 MiB) |
| mDNS helper service type | subnet-directed broadcasts + `manualPeers` |

Notes from live migrations:

- **First message costs one handshake RTT** (plain UDP used to send immediately).
  On a LAN this is inaudible; on an overlay network it is one extra round trip.
- **Keepalive and Android Doze:** slow `setKeepalive` when idle (e.g. 45000/90000 ms)
  and drive it from `PowerManager.isDeviceIdleMode`. Screen-off is *not* a good signal —
  NAT entries usually stay alive while the screen is off.
- **Retry semantics** map onto `setRetryPolicy(1000, 60000, 20)`; keep the app-side ACK
  and backoff logic untouched, and watch `stats().reconnectAttempts` after a network
  recovery to confirm the backlog drains.
- **Trust stores do not convert.** If the old scheme pinned P-256/SPKI fingerprints,
  there is no automatic translation to Ed25519: existing pairs must re-pair (re-scan).
- **Frame limit is 8 MiB**, so keep chunk sizes below it.
- **GPL apps may depend on luciola:** luciola is MIT OR Apache-2.0, which is safe in
  that direction.
