# Luciola (萤火) — Resilient LAN Peer Discovery & Secure Local Connections

[![CI](https://github.com/kexuejin/luciola/actions/workflows/ci.yml/badge.svg)](https://github.com/kexuejin/luciola/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/luciola.svg)](https://crates.io/crates/luciola)
[![Maven Central](https://img.shields.io/maven-central/v/io.github.kexuejin/luciola)](https://central.sonatype.com/artifact/io.github.kexuejin/luciola)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)

<p align="center">
  <a href="https://kexuejin.github.io/luciola/"><img src="docs/assets/desktop-radar.png" width="860" alt="Luciola web radar console — GitHub Pages static preview with sample data"></a>
  <br>
  <sub>Web radar console (<code>examples/web-radar-demo</code>). This screenshot is the <b>GitHub Pages static preview — sample data, not a real discovery run</b>. <a href="https://kexuejin.github.io/luciola/">Open the demo</a>, or run it locally against the engine to see real peers.</sub>
</p>

**Discover peer devices on a LAN, race the best connection path, and move data over authenticated encrypted channels — on the networks where mDNS dies** (Clash/Sing-box TUN modes, IPv6-only China broadband, virtual NICs, routers that drop multicast). One Rust core with first-class **Kotlin Multiplatform (Android/JVM/iOS)**, **Swift** and **Node.js/Electron** bindings.

**Live demo (static preview, clearly-labelled sample data):** <https://kexuejin.github.io/luciola/> — GitHub Pages has no engine, so the page never fakes a discovery result.

**Run the real thing (the first build compiles the Rust engine — a couple of minutes):**

```bash
# 1) CLI from crates.io — inspect this machine's LAN in one command
cargo install luciola-cli
luciola-cli ip       # NIC / TUN detection + candidate IPs (--qr prints a terminal QR)
luciola-cli scan     # live peer radar

# 2) Real web radar console (Node 18+; the demo loads the native engine)
git clone https://github.com/kexuejin/luciola.git
cd luciola
cargo build -p luciola-node
cd examples/web-radar-demo
node server.js       # then open http://localhost:3000
```

## What this is — and why not mDNS

| | mDNS / Bonjour | **Luciola** |
| :--- | :--- | :--- |
| Multicast dropped (hotel / enterprise Wi-Fi, most consumer routers) | peers disappear | per-NIC subnet-directed broadcast + unicast reconciliation |
| Clash / Sing-box TUN hijacks `0.0.0.0/1` | silently dead | `/24` broadcasts stay outside the intercepted ranges |
| Once a peer is reachable | whatever the app bolts on | authenticated encrypted channel (pre-audit crypto), deny-by-default data plane |

**Contents** · [Features](#features) · [Why Luciola](#why-luciola-real-world-networks) · [Install](#install) · [CLI](#cli-diagnose-your-lan-in-one-command) · [KMP library](#kmp-library-android--jvm--ios) · [Node.js](#nodejs--electron) · [Demos](#demos) · [Docs](#documentation) · [Architecture](#architecture) · [Goals](#project-goals) · [License](#license)

## Features

- 🛡️ **Survives proxy TUN interception** — Clash/Sing-box enhanced mode hijacks `0.0.0.0/1` and swallows limited broadcasts; Luciola computes per-NIC **subnet-directed broadcasts** (`192.168.2.255`) whose `/24` direct routes can't be captured.
- 🌐 **IPv6 for real broadband** — RFC scope taxonomy + `/64` prefix matching treats ISP-assigned GUAs (`2408:…`, China Telecom/Unicom/Mobile) as same-LAN; dual-stack engine, `ff02::1` link-local multicast, IPv6-only discovery.
- 🎯 **Interface intelligence** — physical-NIC scoring and virtual-adapter filtering (Docker/VMware/Tailscale/Radmin/Windows ICS); WSL2 passthrough resolves the Windows host's real IP; QR codes are designed to always yield a dialable address.
- ⚡ **Happy Eyeballs path racing** — staggered concurrent dials across every candidate subnet (IPv4 + IPv6 GUA); the secure handshake runs on the winning socket — no race-then-dial gap.
- 🔐 **Trust & pairing primitives** — Ed25519 identities, `sha256:` fingerprints, 6-digit comparison PINs, leveled trust store (Full = silent push, Partial = per-action confirm, unpaired = deny). *Discovery is open; data planes are not.*
- 📡 **Keyed beacons** — discovery profiles carry the device's Ed25519 public key, so the advertised identity is the channel identity; wire-compatible both ways with pre-key peers.
- 🔒 **Authenticated encrypted channels** — SIGMA-style handshake (X25519 + Ed25519 transcript signatures + HKDF + AES-256-GCM, replay-proof counters), deny-by-default pinning, TOFU capture, auto-reconnect with backoff, keepalive, bounded queues. One dual-stack listener serves IPv4+IPv6; `dial()` injects link-local scope ids; `stop()` leaves no zombie accepts.
- 📦 **File-transfer data plane** (`luciola-transfer`) — sliding-window chunks with absolute-offset writes (out-of-order safe), contiguous-prefix ACKs, timeout retransmit, 30 s completion cache; 50 MiB E2E over a real secure channel, SHA-256 verified. A `luciola-cli transfer send|recv` driver now ships with it: dual-stack pin-verified listener, basename-only destination (no path traversal), progress reporting and a verified checksum on completion. **Rust core + CLI only** — no KMP/Swift/Node surface yet.
- 🚇 **Tunnel — encrypted forwarding & multiplexing** (`luciola-tunnel`) — TCP/UDP multiplexing with port forwarding (ssh `-L`/`-R` equivalents) and UDP session mapping over a `SecureStream`: a phone browser hits loopback and transparently reaches the desktop's web/NAS/AI services. Per-channel WINDOW flow control (no cross-channel stalls), PING/PONG keepalive, hostname resolve pinning, idle recycling — wire-compatible with v1 peers; deny-by-default ACL, independent supervisor link.
- 🧭 **Supervision built in** — stable identity across restarts, `bind_failed` port-conflict events for same-device multi-product setups, watchdog + debounced network-change rebuilds, Android `MulticastLock` handling.
- 🔌 **One core, every platform** — Rust core; KMP library (`io.github.kexuejin:luciola`, arm64 `.so` inside the AAR, JVM/iOS variants), Swift bindings + xcframework, Node.js N-API, and a desktop agent that funnels discovery to same-machine products over a unix socket.

## Why Luciola (real-world networks)

| Real-world hazard | mDNS / Bonjour | Naive scripts | **Luciola** |
| :--- | :--- | :--- | :--- |
| Enterprise / hotel / campus Wi-Fi (multicast dropped) | dead | — | subnet-directed broadcast + unicast reconciliation |
| Clash / Sing-box TUN mode (`0.0.0.0/1`) | silently dead | ignored | per-NIC `/24` broadcasts bypass the capture |
| China broadband IPv6 (GUA-only LAN) | treated as public WAN | IPv4-only | `/64` same-prefix matching + IPv6 discovery/dial |
| WSL2 / Docker / Tailscale virtual NICs | — | picks the wrong IP | NIC scoring + WSL2 host passthrough |
| Router blocks STA→STA multicast | flaky mDNS | — | manualPeers unicast fallback (documented after live testing) |
| Android Doze / app freezer | listeners die | PC-only thinking | watchdog, network-change rebuilds, foreground-service playbook |
| Multiple products on one device | port fights | — | `device_id` grouping, per-product ports, desktop agent |

## Quick Start

> **Released 0.16.0 (2026-12-02).** All eight crates are on crates.io at `0.16.0`,
> and the iOS xcframework plus the three desktop native libraries are attached to
> tag `v0.16.0` (`LuciolaUniFFI-0.16.0.zip`, `libluciola_uniffi.{dylib,so}`,
> `luciola_uniffi.dll`, `SHA256SUMS`, read back from the release page).
> `0.16.0` adds the identity-derived WAN link secret: `derive_wan_link_psk`
> turns the two pinned Ed25519 keys into the rendezvous PSK, so a trusted pair
> needs no invite transfer. `0.15.0` added the self-hosted Rust signalling/relay server
> `luciola-signaling`, wire-compatible with the Cloudflare Worker; a
> `luciola-cli doctor` one-command environment diagnostic; a `cargo-fuzz` suite
> over the protocol parsers; and UniFFI/Node alignment on `WanConfig.proxy`,
> `ConfirmationCodeChallenge` and `ReplayGuard`, with `connectWanStream` /
> `createWanDuplex` on the Node side. The `0.14.0` line under it (no public API
> removed) added the replay guard, six-character confirmation codes, four-state
> link health, WAN edge DNS filtering plus endpoint-pool racing, and sleep/wake
> detection. An API change regenerates the bindings: a stale binding against a
> new native library fails on the embedded metadata checksum. See
> [CHANGELOG.md](CHANGELOG.md) §0.15.0 and
> [docs/UPGRADING.md](docs/UPGRADING.md) §0.13.x for the last shape change.
>
> **Maven Central still serves `0.11.0`, and cannot serve anything new until
> 2027-01-01**: every upload since `0.12.0` was accepted by the Portal and then
> blocked by the organization's monthly release-size quota, whose reset the API
> reports as 2027-01-01. For Kotlin/JVM in the meantime, publish locally
> (`scripts/publish-maven-local.sh`, which produces `0.15.0`) and use
> `mavenLocal()` in a throwaway verification project, or stay on the published
> `0.11.0`. `@luciola/core` is still source-only on npm.

### Install

```kotlin
// Gradle — KMP (Android / JVM / iOS). Never add mavenLocal() here:
// a stale local build silently shadows the published artifact (AGENTS.md §3).
repositories { google(); mavenCentral() }
implementation("io.github.kexuejin:luciola:0.11.0") // root coordinate; the android variant resolves to the luciola-android AAR (ships the arm64 .so)
```

```toml
# Rust — crates.io (all eight crates at 0.15.0)
luciola = "0.15.0"           # engine, secure channels, trust primitives
luciola-tunnel = "0.15.0"    # mux v2 forwarding (the tunnel section below)
luciola-signaling = "0.15.0" # self-hosted signalling + blind relay server
# CLI: cargo install luciola-cli --version 0.15.0
```

- **Node.js** — `@luciola/core` is not on npm; build `bindings/luciola-node` from source (see [Node.js](#nodejs--electron)).

> **Released 0.11.0 (2026-11-16).** The WAN/STUN work is published and
> registry-verified on crates.io and Maven Central, with the Swift xcframework
> attached to tag `v0.11.0`. The WAN data plane is implemented in the **Rust core**
> (`luciola::wan::connect_wan`: encrypted WSS rendezvous, UDP hole punching
> with a reliable ordered ARQ, and an opt-in encrypted relay fallback), plus
> progressive relay→direct migration, RFC 5780 NAT diagnostics, resumable
> checkpoints, an AIMD congestion window, an optional USB ADB path and native
> HTTP CONNECT proxy support for `wss://` signalling (`HTTPS_PROXY` /
> `NO_PROXY`, or `WanConfig::proxy` in Rust). Those
> data-plane features are **Rust-core + CLI only**: the uniffi (KMP/Swift) and
> Node surfaces expose `connectWan` / `WanChannel` (establishment, channel
> type, shutdown) but not the WAN data plane or file transfer. Verified at the
> unit / loopback layer plus the deployed **staging** signalling Worker, now
> reached directly over `wss://` through the native proxy — not on real NATs,
> in production, or with mobile background presence. No external audit either.
> The real-NAT matrix now has an [operator runbook](docs/field-test-record.md),
> but no paired two-network rows exist yet. A production deployment plan lives
> in the [signalling Worker README](deploy/cloudflare-signaling/README.md).
> Production went live on 2026-11-14 as deployment `0.11.0-wan.1` (verified by
> `/health`, a signed upgrade and two-peer rendezvous, all single-host and
> relay-only). See the 0.11.0 section of [CHANGELOG.md](CHANGELOG.md) and the
> WAN section of [SECURITY.md](SECURITY.md). The published coordinate is
> `io.github.kexuejin:luciola:0.11.0`; do **not** add `mavenLocal()` to a
> normal consumer — a stale local build can silently shadow the artifact.

> **Since 0.11.0 (crates.io now at `0.15.0`):** the uniffi (KMP/Swift) and Node
> surfaces now carry the WAN message data plane, file transfer and tunnel
> sessions; `0.13.0` added `connect_wan_stream` / `WanDataStream` /
> `WanFfiError::Timeout` on the uniffi surface, and `0.15.0` brought
> `connectWanStream` / `createWanDuplex` to Node. The "Rust-core + CLI only"
> restriction above describes the published 0.11.0 line. The Maven coordinate is
> the one thing that has not moved past it — see the release note above.

> **Previous release 0.10.0** (2026-11-05) carried the structured error
> taxonomy and the transfer CLI. Breaking changes in 0.11.0 (WAN handshake,
> TOFU-capable `SecureSession.connect`, new binding methods):
> [docs/UPGRADING.md](docs/UPGRADING.md).

### CLI (diagnose your LAN in one command)

```bash
cargo run -p luciola-cli -- ip      # NIC diagnostics, TUN detection, candidate IPs, QR
cargo run -p luciola-cli -- scan    # live peer radar
cargo run -p luciola-cli -- beacon --name "My Laptop" --qr
cargo run -p luciola-cli -- agent   # per-device discovery daemon (unix-socket event stream)

# Port forwarding (tunnel) — v2 also adds: --remote-forward (-R), --allow-udp,
#   --remote-allow, --udp (UDP session mapping), and hostname targets
cargo run -p luciola-cli -- forward serve --tunnel-port 3001 --seed <hex> --pin-peer <pin> --allow 127.0.0.1:3080
cargo run -p luciola-cli -- forward dial --listen 3080 --connect <peer-ip>:3001 --target 127.0.0.1:3080 --seed <hex> --pin-peer <pin>
cargo run -p luciola-cli -- forward pin --seed <hex>  # derive public key & PIN

# Single-file transfer over a pin-verified secure channel (no TOFU).
# Both peers derive their key with `transfer pin --seed` and pin the OTHER side.
cargo run -p luciola-cli -- transfer recv --port 3020 --seed <hex-b> --accept-pin <pub-a> --out ./received
cargo run -p luciola-cli -- transfer send --file ./photo.zip --connect <peer-ip>:3020 --seed <hex-a> --pin-peer <pub-b>
cargo run -p luciola-cli -- transfer pin --seed <hex>  # print public key, fingerprint & PIN
```

### KMP library (Android / JVM / iOS)

The cross-platform entry point is **`DiscoveryController`** in `commonMain` —
peer table, debounced network-change rebuilds, and the watchdog — fed by three
injected ports (`DiscoveryEnginePort`, `NetworkMonitorPort`, `TaskScheduler`).
Each platform ships a thin shell that wires those ports:

| Platform | Shell | Network monitor |
| :-- | :-- | :-- |
| Android | `AndroidDiscoveryController` | `AndroidNetworkMonitor` (ConnectivityManager) |
| Desktop JVM | `DesktopDiscoveryController` | `DesktopNetworkMonitor` (interface polling) |
| iOS (Kotlin) | `DiscoveryController` + `UniffiEngineAdapter` | `IosNetworkMonitor` (Network.framework path monitor) |
| iOS (Swift) | uniffi Swift bindings (`DiscoverySession`, `SecureSession`) | your own `NWPathMonitor` — what [examples/ios-demo](examples/ios-demo) runs |

```kotlin
// Android — convenience shell, callbacks marshalled to the main thread
val androidController = AndroidDiscoveryController(
    context = this,
    sessionName = Build.MODEL,
    product = "my-clipboard-app",
    onPeersChanged = { peers -> /* PeerUiModel list, main thread */ },
    onEngineError = { code, msg -> /* surface bind_failed etc. */ },
)
androidController.start()

// Desktop JVM — same supervision core; polls interfaces instead of push events
val desktopController = DesktopDiscoveryController(
    sessionName = System.getenv("USER") ?: "desktop",
    product = "my-app",
    onPeersChanged = { peers -> /* PeerUiModel list, any thread */ },
)
desktopController.start()
// later: desktopController.close()  — stops the engine and the timer thread
```

**iOS, honestly:** the Swift path above is what runs in
[examples/ios-demo](examples/ios-demo) (simulator-verified). The Kotlin path
(`IosNetworkMonitor` + cinterop bindings + a tunnel loopback e2e) is
**runtime-verified on the iOS simulator** — `cd examples/android-demo && ./gradlew :luciola:iosSimulatorArm64Test`
executes inside the simulator: binding smoke over cinterop, the Network.framework
path monitor, tunnel control-plane contracts, and a full tunnel TCP loopback
(`bindings/luciola-kmp/src/iosTest/`). A physical-device run of the Kotlin path
is still outstanding.

### Node.js / Electron

Build the native addon from the repository root first (it is not on npm), then load it:

```bash
cargo build -p luciola-node
```

```js
const luciola = require('./bindings/luciola-node'); // built from source (not on npm — see Install)

const ip = luciola.selectLanIp();               // best dialable LAN IP (TUN/WSL/ICS-aware)
const broadcasts = luciola.subnetBroadcastAddresses(); // anti-TUN targets

const session = new luciola.DiscoverySession('My App', 17878, null, 'my-app');
session.start((ev) => {  // found | updated | lost | error
  if (ev.type === 'found') console.log('peer:', ev.peer.name, ev.peer.ip);
});

// encrypted channel with a paired peer
const id = luciola.generateDeviceIdentity();     // persist the seed securely!
const channel = new luciola.SecureChannel(id.seed);
channel.connect(['192.168.2.82'], 3000, pinnedPeerKey, true, (ev) => {
  if (ev.message) console.log('decrypted:', ev.message);
});

// Port forwarding (tunnel) — v2: udp flag, remote forward (-R), UDP mapping, hostname targets
channel.enableForwardEndpoint([{ host: '127.0.0.1', portFrom: 3080, portTo: 3080, udp: false }]); // responder ACL
channel.startLocalForward(3080, '127.0.0.1', 3080); // initiator local bind & transparent tunnel
```

### Demos

- **Web radar console** ([examples/web-radar-demo](examples/web-radar-demo)) — live peer radar, real wire-protocol beacons, pairing QR with fingerprint + PIN. [Live static preview](https://kexuejin.github.io/luciola/) runs on GitHub Pages with **sample data only** (no backend there); run it locally for real peers.
- **Android app** ([examples/android-demo](examples/android-demo)) — KMP-based Compose app, QR scan + Happy Eyeballs racing, verified on real devices across Wi-Fi/ZeroTier.
- **iOS app** ([examples/ios-demo](examples/ios-demo)) — SwiftUI over uniffi Swift bindings, verified in the simulator.

## Desktop native release assets

Desktop hosts need `libluciola_uniffi.{dylib,so,dll}` as a versioned release asset —
the JVM/KMP publishes contain only the Android `.so`. `scripts/publish-desktop-native.sh`
stages one platform with a sha256 manifest; the
[desktop native release workflow](.github/workflows/desktop-native-release.yml)
builds all three on their own runners and attaches them to the version tag.
Consumers verify both the sha256 and the 85-entry UniFFI checksum against the
published bindings. See [docs/DESKTOP-NATIVE-RELEASE.md](docs/DESKTOP-NATIVE-RELEASE.md).
`v0.11.0`, `v0.12.0` and `v0.13.0` shipped **without** desktop native assets — the
upload step failed on a manifest path collision (`HTTP 400: Bad Content-Length` on a
zero-byte file), not on a transport problem. Fixed in 0.13.1, and every release
since (`v0.15.0` is current) carries all three libraries plus the merged
`SHA256SUMS`; the assets are attached flat by basename, so download them with
`gh release download v0.15.0 --pattern 'libluciola_uniffi.dylib'`.

## Documentation

- 📖 **[Integration handbook](docs/INTEGRATION.md)** — ports, Android foreground service & freezer behavior, trust/pairing UX, secure-channel states, tunnel control plane, troubleshooting table (every row from live testing).
- 🔐 **[Security policy](SECURITY.md)** — cryptographic inventory, pre-audit status, review checklist.
- 📦 **Releasing** — `scripts/publish-crates.sh` (crates.io), `scripts/publish-central.sh` (Maven Central), `scripts/publish-maven-local.sh` (local Maven), `scripts/publish-desktop-native.sh` (desktop libraries); native artifacts never enter git. Afterwards `scripts/verify-release-state.sh --deep` reads every surface back and reports `OK` / `WARN` (not verified) / `FAIL` (verified broken) instead of trusting the bump.

## Architecture

```
luciola/
├── crates/
│   ├── luciola-ip/       # RFC scopes, /64 GUA matching, 198.18.0.0/15 TUN filter (no_std)
│   ├── luciola-net/      # NIC scoring, WSL2 passthrough, subnet broadcasts, device meta
│   ├── luciola-proto/    # wire protocol: versioned envelopes, jitter/dedup state machine
│   ├── luciola/          # tokio engine: dual-stack discovery, link racing,
│   │                     #   secure channels, trust & pairing primitives,
│   │                     #   stun / traversal / wan (channel API on bindings)
│   ├── luciola-transfer/ # chunked file transfer: offset writes, ACK prefix, retransmit
│   ├── luciola-tunnel/   # mux v2: TCP/UDP multiplexing, port forwarding (ssh -L/-R), WINDOW flow control
│   └── luciola-cli/      # ip / scan / beacon / agent / forward / transfer / stun
├── bindings/
│   ├── luciola-kmp/      # Kotlin Multiplatform library (Android AAR + JVM + iOS klib)
│   ├── luciola-swift/    # Swift bindings + xcframework
│   └── luciola-node/     # @luciola/core (N-API)
└── deploy/
    └── cloudflare-signaling/  # WSS rendezvous Worker + Durable Object (source; staging deployed separately)
```

## Project Goals

1. **Make LAN peer networking boring** for app developers: discovery, best-path connection, and trusted encrypted channels as one dependency.
2. **Work where real users are** — VPN TUN modes, ISP IPv6, virtualized NICs, budget routers, battery-constrained phones. Every hazard in the table above is covered by a test or a documented live verification.
3. **One core, every platform** — a single Rust implementation of the hard parts; thin, idiomatic bindings instead of N divergent reimplementations.
4. **Security honest by default** — open discovery, deny-by-default data planes, pre-audit status disclosed (see [SECURITY.md](SECURITY.md)).

## Suggested repo topics

`rust` `lan` `discovery` `peer-to-peer` `p2p` `kotlin-multiplatform` `kmp` `android` `ios` `nodejs` `ipv6` `happy-eyeballs` `local-first` `zeroconf-alternative` `mdns-alternative` `clipboard-sync` `file-transfer` `vpn-tun` `clash`

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE) — pick either. GPL projects may depend on Luciola safely.

---

**中文文档** · [README.zh-CN.md](README.zh-CN.md)
