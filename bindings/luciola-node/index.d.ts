/**
 * @luciola/core TypeScript definitions
 */

/**
 * A classified engine error: a stable machine-readable `code` plus the
 * original human-readable `message`. `retryable` is a hint — an untrusted
 * peer stays untrusted, while a busy port or a dropped socket often clears.
 *
 * Codes are `snake_case` and are part of the FFI contract: they may be
 * appended to, never renamed or removed without a breaking release. An
 * unrecognised code is reported as `"unknown"` with the whole text kept in
 * `message`, so a newer engine degrades instead of crashing an older host.
 */
export interface JsErrorInfo {
  code: string;
  message: string;
  retryable: boolean;
}

/**
 * The closed set of stable wire codes delivered by `error` events. A host can
 * validate its `switch` at startup and detect a newer engine by diffing this
 * list against the codes it knows.
 */
export function getErrorCodes(): string[];

/**
 * Normalise a callback detail (`"<code>: <message>"`, including the legacy
 * `forward_bind_failed:` / `tunnel_*` prefixes) into a structured record.
 * Unrecognised text is preserved in `message` with `code = "unknown"`.
 */
export function classifyError(detail: string): JsErrorInfo;

/**
 * Select the single best LAN IPv4 address for QR code generation / local direct connections.
 * Automatically handles physical NIC prioritization, virtual NIC filtering (Docker, Tailscale),
 * Windows ICS mobile hotspot exclusion, and WSL2 host physical passthrough.
 */
export function selectLanIp(): string | null;

/**
 * Retrieve all clean local candidate addresses (IPv4 & domestic broadband IPv6 GUA/ULA).
 */
export function localCandidateAddresses(): string[];

/**
 * Retrieve targeted subnet broadcast addresses (e.g. `192.168.2.255`) for each physical NIC.
 * These addresses bypass Clash / Sing-box TUN mode (0.0.0.0/1) interception.
 */
export function subnetBroadcastAddresses(): string[];

/**
 * Retrieve all local addresses including VPN/tunnels (for unicast overlay sync).
 */
export function advertisedAddresses(): string[];

/**
 * Check if a peer IP belongs to the same LAN (RFC private or domestic broadband /64 GUA matching).
 */
export function isLanPeer(peerAddress: string, localAddresses: string[]): boolean;

/**
 * Check if an IP address belongs to a proxy software TUN virtual network (198.18.0.0/15).
 */
export function isTunVirtualIp(address: string): boolean;

/**
 * Check if an interface name corresponds to a virtual adapter (utun, feth, tailscale, docker, etc.).
 */
export function isVirtualNic(name: string): boolean;

/**
 * Check if an interface name looks like a real physical network interface (Wi-Fi, Ethernet).
 */
export function isPhysicalNic(name: string): boolean;

/**
 * Render a standard vector SVG QR code string for HTML/Web/Mobile display.
 */
export function renderQrSvg(content: string): string | null;

/**
 * Render a UTF-8 compact terminal QR code with proper dark terminal optical contrast.
 */
export function renderQrAscii(content: string): string | null;

export interface JsDeviceMeta {
  deviceType: 'mobile' | 'tablet' | 'laptop' | 'desktop' | 'server' | 'wsl' | 'unknown';
  icon: string;
  os: string;
  arch: string;
  model?: string;
  hostname?: string;
  /** Stable per-device grouping id (display-grade, not a security identity). */
  deviceId?: string;
}

/**
 * Detect the current machine's hardware profile, OS, architecture, and form factor.
 */
export function getDeviceMeta(): JsDeviceMeta;

/**
 * Manually configured peer for cross-subnet / VPN / localhost setups.
 * `port` is the peer's UDP discovery port.
 */
export interface JsManualPeer {
  host: string;
  port: number;
}

export interface JsPeerRecord {
  nodeId: string;
  name: string;
  ip: string;
  udpPort: number;
  tcpPort: number;
  device?: JsDeviceMeta;
  deviceId?: string;
  /** Product label running on the peer, e.g. "luciola-clipboard". */
  product?: string;
  /** Free-form extra field advertised in the peer profile (may be absent). */
  extra?: string;
}

/**
 * Active P2P discovery session in Node.js.
 */
export class DiscoverySession {
  constructor(
    name?: string,
    port?: number,
    manualPeers?: JsManualPeer[] | null,
    product?: string,
    deviceId?: string,
    extra?: string,
    nodeId?: string,
    tcpPort?: number,
    publicKey?: Buffer,
  );
  /**
   * This session's engine node id (available after `start`).
   */
  nodeId(): string | null;
  /**
   * Restrict discovery to these `product` labels (the `product` field of a
   * peer profile). `null`/`undefined` or an empty array accepts every
   * product. Takes effect on the next `start()` call.
   *
   * Use it when several luciola products share one discovery port or one
   * machine: without a filter each product sees the others as peers and
   * dials the channel port advertised in their profiles.
   */
  setProductFilter(products?: string[] | null): void;
  /**
   * Start discovery and consume lifecycle events.
   * `found`/`updated` carry `peer`; `lost` carries `nodeId` (remove it from
   * your UI); `error` carries the structured triple `code` / `message` /
   * `retryable` (e.g. code `"bind_failed"` when the port is occupied).
   * `message` is the human detail **without** a code prefix; branch on `code`.
   */
  start(callback: (event: {
    type: 'found' | 'updated' | 'lost' | 'error';
    peer?: JsPeerRecord;
    nodeId?: string;
    /** Present on `error`: canonical wire code, e.g. `"bind_failed"`. */
    code?: string;
    /** Present on `error`: human detail, without a code prefix. */
    message?: string;
    /** Present on `error`: whether retrying the operation may succeed. */
    retryable?: boolean;
  }) => void): void;
  /**
   * Stop discovery session and broadcast exit to neighbors.
   */
  stop(): void;
}

/**
 * Per-channel dial outcome of a Happy Eyeballs race.
 */
export interface JsDialChannel {
  address: string;
  status: 'won' | 'cancelled' | 'timeout';
  rttMs: number | null;
}

/**
 * Overall race outcome: winning address plus per-channel detail.
 */
export interface JsRaceOutcome {
  winner: string | null;
  rttMs: number | null;
  channels: JsDialChannel[];
}

/**
 * Selection policy shared across platforms: first 3 IPv4 candidates plus the
 * first IPv6 GUA. Feed the result into `happyEyeballsRace`.
 */
export function defaultRaceCandidates(addresses: string[]): string[];

/**
 * Race TCP dials across `addresses` on `port` (Happy Eyeballs): the first
 * connect wins, the rest are cancelled. Resolves with the outcome.
 */
export function happyEyeballsRace(
  addresses: string[],
  port: number,
  attemptTimeoutMs?: number,
  staggerMs?: number,
): Promise<JsRaceOutcome>;

/**
 * A generated or restored device identity. Keep `seed` secret.
 */
export interface JsDeviceIdentity {
  seed: Buffer;
  publicKey: Buffer;
  fingerprint: string;
  shortPin: string;
}

/**
 * Generate a fresh Ed25519 device identity for pairing/trust.
 */
export function generateDeviceIdentity(): JsDeviceIdentity;

/**
 * Restore an identity from a persisted 32-byte seed.
 */
export function identityFromSeed(seed: Buffer): JsDeviceIdentity;

/**
 * `sha256:<hex>` fingerprint of an Ed25519 public key.
 */
export function identityFingerprint(publicKey: Buffer): string;

/**
 * 6-digit on-screen comparison pin for pairing.
 */
export function identityShortPin(publicKey: Buffer): string;

/**
 * Sign a message with a persisted seed.
 */
export function signMessage(seed: Buffer, message: Buffer): Buffer;

/**
 * Verify a signature against an Ed25519 public key.
 */
export function verifyMessage(publicKey: Buffer, message: Buffer, signature: Buffer): boolean;

/**
 * One lifecycle event from a `SecureChannel` callback.
 *
 * `detail` is kept for backward compatibility: on `error` / `retrying` it is
 * the legacy `"<code>: <message>"` wire string, on `connected` it is the
 * peer fingerprint. The nested `error` object is the structured companion —
 * it exists only for `state === "error" | "retrying"` so hosts can branch on
 * `error.code` without parsing prose.
 */
export interface JsChannelEvent {
  state?: string;
  detail?: string;
  message?: Buffer;
  /** Structured companion for `error` and `retrying` states. */
  error?: JsErrorInfo;
}

/**
 * One authenticated encrypted channel (SIGMA-style handshake: X25519 +
 * Ed25519 identity signatures + HKDF/AES-256-GCM, replay-proof counters).
 * Message-oriented: send() queues an encrypted frame; decrypted inbound
 * frames arrive through the onEvent callback.
 */
export class SecureChannel {
  constructor(identitySeed: Buffer);
  /**
   * Race-dial every candidate address (Happy Eyeballs), handshake on the
   * winning socket with a PINNED peer public key. With autoReconnect the
   * channel re-dials with 1s..30s backoff after drops until close().
   * States: 'connected' | 'retrying' | 'closed' | 'error'.
   */
  connect(
    addresses: string[],
    port: number,
    pinnedPeerPublicKey: Buffer,
    autoReconnect: boolean,
    onEvent: (event: JsChannelEvent) => void,
  ): void;
  /**
   * Accept ONE connection; expectedPeerPublicKey pins the peer, or
   * null/undefined for TOFU (verify the reported fingerprint out-of-band).
   */
  listen(
    port: number,
    expectedPeerPublicKey: Buffer | null | undefined,
    onEvent: (event: JsChannelEvent) => void,
  ): void;
  /**
   * Take ownership of an established `WanChannel` and drive its authenticated
   * stream through this channel's `send` / `onEvent` / `stats` / `close` surface.
   */
  attachWanChannel(
    channel: WanChannel,
    onEvent: (event: JsChannelEvent) => void,
  ): void;
  /**
   * Queue an encrypted frame. False when not connected OR the bounded queue
   * (64) is full because the peer stalled — back off and retry.
   */
  send(message: Buffer): boolean;
  /**
   * Retry policy for auto-reconnect: 2x exponential from minMs to maxMs,
   * each delay jittered +-jitterPct percent (anti-thundering-herd).
   * Defaults: 1000..60000ms, 20%.
   */
  setRetryPolicy(minMs: number, maxMs: number, jitterPct: number): void;
  /**
   * Keepalive cadence: ping after intervalMs idle; peer considered dead after
   * deadAfterMs of silence. Raise both under Android Doze. Defaults 15000/30000.
   */
  setKeepalive(intervalMs: number, deadAfterMs: number): void;
  isConnected(): boolean;
  /** Link health counters (sent/received frames, connections, retries, outbound queue in/out). */
  stats(): {
    framesSent: number;
    framesReceived: number;
    connectionsEstablished: number;
    reconnectAttempts: number;
    framesEnqueued: number;
    framesDequeued: number;
  };
  close(): void;
  /**
   * T3/T4 本地转发（发起端）：本机监听 → 经隧道 → target。`host` 为 IP 字面量
   * 或主机名（v2：主机名由对端解析并按会话钉扎）。同步失败（未连接 /
   * 角色不符 / 端口冲突 / 非法目标）返回 false 并经 onEvent 报 "error"
   *（端口冲突 detail 前缀 "forward_bind_failed: "）。
   */
  startLocalForward(listenPort: number, host: string, port: number): boolean;
  /** T3 停止一个本地转发并释放端口；重复停止返回 false。 */
  stopLocalForward(listenPort: number): boolean;
  /**
   * T4 UDP 转发（发起端，NAT 式会话映射）：本机 127.0.0.1:listenPort 的每个
   * 源地址映射一条数据报通道到对端 host:port；对端 ACL 规则须 udp=true 放行。
   * 映射空闲超时自动回收（默认 60s）。
   */
  startUdpForward(listenPort: number, host: string, port: number): boolean;
  /** T4 注销 UDP 转发；未注册返回 false。 */
  stopUdpForward(listenPort: number): boolean;
  /**
   * T3/T4 端点（响应端）：在 tunnelPort 上 accept 并按 rules 做拨入 ACL。
   * 规则主机为 IP 字面量或主机名；udp=true 的规则同时放行 UDP 拨号（DOPEN）。
   * 空 rules = 全拒绝。失败返回 false 并经 onEvent 报 "error"。
   */
  enableForwardEndpoint(rules: JsForwardRule[]): boolean;
  /** T3 撤下端点（隧道保持，仅停 accept 与转发）。 */
  disableForwardEndpoint(): boolean;
  /**
   * T4 remote endpoint ACL（发起端）：放行响应端 remote forward（-R）拨入的
   * 本机目标；未启用 = 默认拒绝。
   */
  enableRemoteEndpoint(rules: JsForwardRule[]): boolean;
  /** T4 关闭 remote endpoint（幂等）。 */
  disableRemoteEndpoint(): boolean;
  /**
   * T4 remote forward（响应端，`-R`）：本机 127.0.0.1:listenPort 的每条入站
   * 连接经隧道（偶数通道）转发到对端机上的 host:port；对端须启用
   * remote endpoint 放行目标，且对端须为 v2。
   */
  startRemoteForward(listenPort: number, host: string, port: number): boolean;
  /** T4 注销 remote forward；未注册返回 false。 */
  stopRemoteForward(listenPort: number): boolean;
  /**
   * T4 隧道 mux keepalive（v2）：intervalMs=0 关闭；deadAfterMs 被 clamp 到
   * ≥ intervalMs。仅对证明过 v2 的对端执行判死（v1 对端永不误杀）。
   * 随下一次隧道链路重建生效。
   */
  setTunnelKeepalive(intervalMs: number, deadAfterMs: number): void;
  /** T3 覆盖隧道端口（0 = 默认 securePort+1）；运行中随下一次隧道重建生效。 */
  setTunnelPort(port: number): boolean;
  /**
   * T3/T4 状态表：每个转发/端点一行（active = 已绑定）。
   * kind ∈ {"local", "udp_local", "remote_endpoint", "endpoint", "remote"}。
   */
  forwardStats(): JsForwardStatus[];
}

/** T3/T4 转发 ACL 规则（主机为 IP 字面量或主机名；udp 同时放行 UDP 拨号）。 */
export interface JsForwardRule {
  host: string;
  portFrom: number;
  portTo: number;
  udp: boolean;
}

/** T3/T4 转发状态行。 */
export interface JsForwardStatus {
  active: boolean;
  listenPort: number;
  channelsOpen: number;
  channelsTotal: number;
  dialDenied: number;
  dialFailed: number;
  kind: string;
}

/** Canonical pairing payload (`luciola://pair` v2). */
export interface JsPairingInfo {
  name: string;
  product?: string;
  port: number;
  addrs: string[];
  /** Host identity fingerprint (`sha256:<hex>`) — bind trust on it. */
  fingerprint?: string;
  /** Optional base64 host identity public key (trust pinning without a QR scan). */
  publicKey?: string;
  /** Optional 6-digit on-screen comparison pin. */
  pin?: string;
  /** Optional pre-shared key for WAN rendezvous room derivation. */
  psk?: string;
}

/** Build the canonical pairing URI (URL-encoded). */
export function buildPairingUri(
  name: string,
  product?: string | null,
  port: number,
  addrs: string[],
  fingerprint?: string | null,
  publicKey?: string | null,
  pin?: string | null,
): string;

/** Build a v3 pairing URI (with optional PSK for WAN rendezvous). */
export function buildPairingUriV3(
  name: string,
  product?: string | null,
  port: number,
  addrs: string[],
  fingerprint?: string | null,
  publicKey?: string | null,
  pin?: string | null,
  psk?: string | null,
): string;

/** Parse a pairing URI (`luciola://pair` v1/v2/v3 or plain `http://host:port`). */
export function parsePairingUri(uri: string): JsPairingInfo | null;

/** Derive deterministic Cloudflare Worker rendezvous room ID from two public keys and optional PSK. */
export function deriveRendezvousRoomId(
  myPk: string,
  peerPk: string,
  psk?: string | null,
  epoch?: number | null,
): string;

/**
 * Relay and signalling policy for one WAN channel. Both flags default to
 * `false`, so a host must opt in to third-party signalling explicitly.
 */
export interface JsWanRelayConfig {
  allowRelay: boolean;
  allowWanSignaling: boolean;
  relayEndpoints: string[];
  connectionTimeoutMs: number;
}

/**
 * Everything a host supplies to establish one WAN channel.
 *
 * The identity fields are the same pinned Ed25519 material the LAN secure
 * channel uses; `psk` is the high-entropy secret from the v3 pairing URI.
 * Byte buffers are length-checked at the FFI boundary.
 */
export interface JsWanConfig {
  signalingEndpoint: string;
  room: string;
  epoch: number;
  psk: Buffer;
  identitySeed: Buffer;
  myPublicKey: Buffer;
  peerPublicKey: Buffer;
  relay: JsWanRelayConfig;
  stunServer?: string | null;
  punchTimeoutMs?: number | null;
  enableHolePunching?: boolean | null;
  tcpPort?: number | null;
  progressive?: boolean | null;
  /** Optional HTTP CONNECT proxy (`""` disables env proxy; `"http://..."` forces one). */
  proxy?: string | null;
}

/**
 * An established WAN channel. `connectWan` returns a Promise; shut the
 * channel down when the host is done with it.
 */
export class WanChannel {
  /**
   * The data plane this channel actually uses: `lan_direct`,
   * `hole_punched_direct`, `relay_forwarded`, `usb_adb_direct`, or `unknown`
   * after shutdown.
   */
  channelType(): string;
  /** The peer's socket endpoint, when the transport exposes one. */
  remoteAddr(): string | null;
  /** Close the channel. Idempotent; a second call is a no-op. */
  shutdown(): Promise<void>;
}

/**
 * Establish a WAN secure channel. Order of attempts: encrypted candidate
 * exchange over WSS, simultaneous UDP hole punching on the same socket, then
 * an end-to-end encrypted relay over the signalling WebSocket only when both
 * peers allow it and agree on the route.
 */
export function connectWan(config: JsWanConfig): Promise<WanChannel>;

/** The current 10-minute rendezvous epoch (`unix_seconds / 600`). */
export function wanCurrentEpoch(): number;

/**
 * Derive the room id both peers must use for `epoch`. The PSK is required:
 * without one the engine returns an empty room id rather than deriving a
 * room any third party could predict from the public keys.
 */
export function wanDeriveRoomId(
  myPublicKey: Buffer,
  peerPublicKey: Buffer,
  psk: Buffer,
  epoch: number,
): string;

/** Route selection policy for `connectWithPolicy`. */
export type RoutePolicyKind = 'lan_only' | 'lan_then_wan' | 'wan_only';

/** LAN dial parameters for `connectWithPolicy` (pinned peer identity required; no TOFU). */
export interface JsLanDialConfig {
  addresses: string[];
  port: number;
  identitySeed: Buffer;
  peerPublicKey: Buffer;
}

/**
 * Establish an authenticated channel according to `policy`.
 * Under `'lan_then_wan'`, `lanBudgetMs == 0` or `undefined` uses a 1500 ms default budget,
 * and security failures (pin mismatch / tamper) fail immediately without WAN fallback.
 */
export function connectWithPolicy(
  policy: RoutePolicyKind,
  lanBudgetMs?: number | null,
  lan?: JsLanDialConfig | null,
  wan?: JsWanConfig | null,
): Promise<WanChannel>;

/** Progress event delivered during a file transfer. */
export interface JsTransferProgress {
  transferId: string;
  bytesDone: number;
  totalBytes: number;
  channelType: string;
  resumed: boolean;
}

/** Cooperative cancellation handle shared with any `transfer*` call. */
export class TransferCancelHandle {
  constructor();
  cancel(): void;
  isCancelled(): boolean;
}

/** Verified receipt returned when a file transfer finishes. */
export interface JsTransferReceipt {
  transferId: string;
  fileName: string;
  totalBytes: number;
  sha256Hex: string;
  savedPath?: string | null;
  channelType: string;
}

/** Send one file over a pin-verified LAN connection (no TOFU). */
export function transferSendLan(
  identitySeed: Buffer,
  addresses: string[],
  port: number,
  pinnedPeerPublicKey: Buffer,
  filePath: string,
  onProgress?: ((progress: JsTransferProgress) => void) | null,
  cancel?: TransferCancelHandle | null,
): Promise<JsTransferReceipt>;

/** Accept one pin-verified LAN file transfer into `destDir` (no TOFU). */
export function transferRecvLan(
  identitySeed: Buffer,
  listenPort: number,
  acceptPeerPublicKey: Buffer,
  destDir: string,
  onProgress?: ((progress: JsTransferProgress) => void) | null,
  cancel?: TransferCancelHandle | null,
): Promise<JsTransferReceipt>;

/** Send one file over an established `WanChannel` (consumes the channel). */
export function transferSendWan(
  channel: WanChannel,
  filePath: string,
  maxRelayBytes?: number | null,
  onProgress?: ((progress: JsTransferProgress) => void) | null,
  cancel?: TransferCancelHandle | null,
): Promise<JsTransferReceipt>;

/** Receive one file over an established `WanChannel` (consumes the channel). */
export function transferRecvWan(
  channel: WanChannel,
  destDir: string,
  onProgress?: ((progress: JsTransferProgress) => void) | null,
  cancel?: TransferCancelHandle | null,
): Promise<JsTransferReceipt>;

/** Multiplexed TCP/UDP port-forwarding session running over one `WanChannel`. */
export class WanTunnelSession {
  static fromWanChannel(channel: WanChannel, isInitiator: boolean): Promise<WanTunnelSession>;
  startLocalForward(listenPort: number, host: string, port: number): Promise<number>;
  stopLocalForward(listenPort: number): Promise<boolean>;
  startUdpForward(listenPort: number, host: string, port: number): Promise<number>;
  stopUdpForward(listenPort: number): Promise<boolean>;
  enableForwardEndpoint(rules: JsForwardRule[]): Promise<void>;
  disableForwardEndpoint(): Promise<void>;
  isAlive(): boolean;
  channelType(): string;
  stats(): JsForwardStatus[];
  shutdown(): Promise<void>;
}

/** Metadata for a peer currently connected to `SecureHub`. */
export interface JsHubPeerInfo {
  fingerprint: string;
  publicKey: Buffer;
  remoteAddr: string;
}

/** Lifecycle or message event delivered by `SecureHub`. */
export interface JsHubEvent {
  type: 'peer_connected' | 'message' | 'peer_disconnected' | 'peer_rejected';
  peer?: JsHubPeerInfo;
  fingerprint?: string;
  remoteAddr?: string;
  payload?: Buffer;
  reason?: string;
}

/** Concurrent multi-peer authenticated TCP server on a single dual-stack port. */
export class SecureHub {
  static start(
    port: number,
    identitySeed: Buffer,
    allowedPeerPublicKeys: Buffer[],
    onEvent: (event: JsHubEvent) => void,
  ): Promise<SecureHub>;
  localPort(): number;
  localAddr(): string;
  addAllowedPeer(publicKey: Buffer): boolean;
  removeAllowedPeer(publicKey: Buffer): boolean;
  connectedPeers(): JsHubPeerInfo[];
  sendTo(fingerprint: string, payload: Buffer): boolean;
  broadcast(payload: Buffer): string[];
  kick(fingerprint: string): boolean;
  stop(): void;
}

/**
 * NOTE: event callbacks are invoked from engine threads and MUST NOT throw —
 * wrap their bodies in try/catch (an uncaught throw can abort the process).
 */

/** One bridged engine log line (tracing event). */
export interface JsLogEvent {
  level: string;
  message: string;
}

/**
 * Install (or clear) the platform log sink: engine tracing logs arrive as
 * { level, message }. The process-wide tracing subscriber can only be
 * installed once - the first call tries; if the host already installed its
 * own subscriber, this bridge silently yields to it. Do not call
 * logging engine APIs from inside the callback.
 */
export function setLogSink(
  callback: ((event: JsLogEvent) => void) | null,
): void;

/** Async full-duplex encrypted byte stream over an authenticated WAN session. */
export class WanDataStream {
  /** Read up to `maxBytes` (default 256 KiB). Returns `null` on clean EOF. */
  read(maxBytes?: number | null): Promise<Buffer | null>;
  /** Write raw bytes to the peer (automatically split into 256 KiB encrypted frames). */
  write(data: Buffer): Promise<void>;
  /** Gracefully half-close the write side. Idempotent. */
  shutdown(): Promise<void>;
  channelType(): string;
  remoteAddr(): string | null;
  peerFingerprint(): string;
}

/**
 * Establish a full-duplex encrypted WAN byte stream.
 * When `config.room` is empty, the room id is derived automatically from the PSK and keys.
 */
export function connectWanStream(config: JsWanConfig): Promise<WanDataStream>;

/** Wrap a `WanDataStream` into a standard Node.js `stream.Duplex`. */
export function createWanDuplex(
  stream: WanDataStream,
  options?: import('node:stream').DuplexOptions,
): import('node:stream').Duplex & { wanStream: WanDataStream };

/** Verification outcome from `ConfirmationCodeChallenge.verify()`. */
export interface JsConfirmationCodeResult {
  status: 'accepted' | 'mismatch' | 'expired' | 'locked_or_consumed';
  remainingAttempts?: number | null;
}

/** Six-character confirmation code challenge with TTL and retry limit. */
export class ConfirmationCodeChallenge {
  static generate(): ConfirmationCodeChallenge;
  static withCode(
    code: string,
    ttlMs: number,
    maxAttempts: number,
  ): ConfirmationCodeChallenge;
  displayCode(): string;
  verify(candidate: string): JsConfirmationCodeResult;
}

/** Bounded sliding-window FIFO replay guard for stateless control/pairing frames. */
export class ReplayGuard {
  constructor(windowMs?: number | null, maxEntries?: number | null);
  check(peerId: string, reqId: string, tsMs: number): number;
  checkAt(peerId: string, reqId: string, tsMs: number, nowMs: number): number;
}

/** Return the built-in default Cloudflare Worker WAN signaling endpoint (`wss://.../ws`). */
export function defaultSignalingEndpoint(): string;

/**
 * Derive a symmetric 32-byte WAN link PSK from our 32-byte Ed25519 identity
 * seed and a locally trusted peer's 32-byte Ed25519 public key (X25519 DH + HKDF).
 */
export function deriveWanLinkPsk(identitySeed: Buffer, peerPublicKey: Buffer): Buffer;

/** Return active Overlay VPN unicast IPv4 addresses (ZeroTier / Tailscale / WireGuard). */
export function overlayAddresses(): string[];

/** Return subnet-directed broadcast addresses for active Overlay VPN interfaces. */
export function overlayBroadcastAddresses(): string[];

/** Return `true` if at least one active Overlay VPN interface is present on this device. */
export function hasActiveOverlayNic(): boolean;

/** Active transport plane for a peer managed by `LuciolaNode`. */
export type NodeRouteKind =
  | 'offline'
  | 'lan_direct'
  | 'overlay_direct'
  | 'wan_hole_punched'
  | 'wan_relay';

/** WAN transport policy inside `JsNodeTransportPolicy`. */
export interface JsNodeWanPolicy {
  enabled: boolean;
  signalingEndpoint: string;
  allowRelay: boolean;
  enableHolePunching: boolean;
  proxy?: string | null;
}

/** Unified multi-path transport policy for `LuciolaNode`. */
export interface JsNodeTransportPolicy {
  enableLan: boolean;
  enableOverlay: boolean;
  wan: JsNodeWanPolicy;
}

/** Default seamless connectivity policy: LAN + Overlay VPN + automatic WAN enabled. */
export function defaultSeamlessTransportPolicy(): JsNodeTransportPolicy;

/** Strictly local-network-only policy (Overlay and WAN disabled). */
export function defaultLanOnlyTransportPolicy(): JsNodeTransportPolicy;

/** Startup configuration for `LuciolaNode.start`. */
export interface JsNodeConfig {
  product: string;
  deviceName: string;
  dataDir: string;
  identitySeed?: Buffer | null;
  discoveryPort: number;
  tcpPort: number;
  transport: JsNodeTransportPolicy;
}

/** Observable snapshot of a peer managed by `LuciolaNode`. */
export interface JsNodePeerSnapshot {
  fingerprint: string;
  name: string;
  trustLevel: 'full' | 'partial' | null;
  route: NodeRouteKind;
  connected: boolean;
  lanAddrs: string[];
  overlayAddrs: string[];
  lastSeenMs: number;
}

/** Multiplexed, flow-controlled full-duplex byte stream over a `LuciolaNode` peer session. */
export class NodeStream {
  peerFingerprint(): string;
  route(): NodeRouteKind;
  label(): string;
  streamId(): number;
  isInitiator(): boolean;
  read(maxBytes?: number | null, timeoutMs?: number | null): Promise<Buffer | null>;
  write(data: Buffer, deadlineMs?: number | null): Promise<void>;
  shutdown(): Promise<void>;
}

/** Event delivered by `LuciolaNode`. */
export type JsNodeEvent =
  | { type: 'peer_changed'; peer: JsNodePeerSnapshot }
  | { type: 'message'; fingerprint: string; route: NodeRouteKind; payload: Buffer }
  | { type: 'stream_opened'; stream: NodeStream }
  | { type: 'health_changed'; code: string; detail: string };

/**
 * Unified, zero-boilerplate Luciola peer connectivity node.
 * Manages LAN, Overlay VPN, WAN Standby Mailbox + STUN/Relay, automatic route
 * upgrades, and multiplexed duplex streams.
 */
export class LuciolaNode {
  static start(
    config: JsNodeConfig,
    onEvent: (event: JsNodeEvent) => void,
  ): Promise<LuciolaNode>;
  fingerprint(): string;
  publicKey(): Buffer;
  tcpPort(): number;
  setTrust(name: string, publicKey: Buffer, level: 'full' | 'partial'): Promise<string>;
  revokeTrust(fingerprint: string): Promise<boolean>;
  addPeerAddresses(
    fingerprint: string,
    lanAddrs: string[],
    overlayAddrs: string[],
    tcpPort: number,
  ): void;
  updateTransportPolicy(policy: JsNodeTransportPolicy): Promise<void>;
  notifyNetworkChanged(): Promise<void>;
  connectPeer(fingerprint: string): Promise<NodeRouteKind>;
  send(fingerprint: string, payload: Buffer): Promise<NodeRouteKind>;
  openStream(fingerprint: string, label: string): Promise<NodeStream>;
  peerRoute(fingerprint: string): NodeRouteKind;
  peers(): Promise<JsNodePeerSnapshot[]>;
  shutdown(): Promise<void>;
}
