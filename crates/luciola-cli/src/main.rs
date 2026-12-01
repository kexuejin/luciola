//! Command-line front end: IP inspection, discovery, beaconing, port
//! forwarding and pin-verified file transfer.

#![deny(missing_docs)]

use clap::{Parser, Subcommand};
use luciola::link::bind_dual_stack_listener;
use luciola::link::secure::{accept_secure, connect_secure_raced};
use luciola::{DiscoveryConfig, DiscoveryEngine, PeerEvent};
use luciola_net::NetworkDetector;
use luciola_proto::Profile;
use luciola_tunnel::{
    start_forward_endpoint, start_local_forward, start_remote_forward, start_udp_forward,
    DialTarget, ForwardAcl, ForwardRule, LocalForwardConfig, MuxConfig, MuxSession, Role,
    UdpForwardConfig,
};
use qrcode::render::unicode;
use qrcode::QrCode;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};
use tracing_subscriber::EnvFilter;

/// Render a UTF-8 compact QR code for terminal display.
///
/// In standard dark-background developer terminals, foreground is white/light and background is black/dark.
/// Therefore, QR dark modules must be mapped to Dense1x2::Light (spaces/background = black) and
/// QR light modules/margins must be mapped to Dense1x2::Dark (full blocks/foreground = white).
pub fn render_qr_terminal(content: &str) -> Option<String> {
    let code = QrCode::new(content.as_bytes()).ok()?;
    let string = code
        .render::<unicode::Dense1x2>()
        .dark_color(unicode::Dense1x2::Light)
        .light_color(unicode::Dense1x2::Dark)
        .build();
    Some(string)
}

mod doctor;
mod power;
mod service;
mod transfer;

#[derive(Parser)]
#[command(name = "luciola-cli")]
#[command(about = "Luciola: resilient LAN peer discovery and interface intelligence", long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan and radar for nearby peers in the local network
    Scan {
        #[arg(short, long, default_value_t = 17878)]
        port: u16,
        #[arg(short, long, default_value_t = 10)]
        timeout_secs: u64,
    },
    /// Broadcast presence beacon so other peers can discover you
    Beacon {
        #[arg(short, long, default_value = "Luciola Node")]
        name: String,
        #[arg(short, long, default_value_t = 17878)]
        port: u16,
        /// Print terminal QR code for instant mobile pairing
        #[arg(long)]
        qr: bool,
    },
    /// Run the per-device discovery agent: owns UDP 17878 for the whole
    /// machine and streams peer events to local products over a unix socket
    /// (the desktop answer to several luciola products on one device).
    Agent {
        /// Unix socket path (default: $TMPDIR/luciola-agent.sock)
        #[arg(long)]
        socket: Option<String>,
        #[arg(short, long, default_value_t = 17878)]
        port: u16,
        /// Only stream peers of these product labels (repeatable; default: all)
        #[arg(long = "product")]
        product: Vec<String>,
    },
    /// Inspect local network interfaces, TUN detection, and candidate IPs
    Ip {
        /// Render terminal QR code for the top local LAN IP
        #[arg(long)]
        qr: bool,
        /// Port to use in QR URL (default: 8080)
        #[arg(short, long, default_value_t = 8080)]
        port: u16,
    },
    /// Validate the fleet port registry and optionally probe the ports on
    /// this machine (the executable half of docs/PORTS.md).
    Ports {
        /// Registry JSON (default: docs/ports.json)
        #[arg(long, default_value = "docs/ports.json")]
        registry: String,
        /// Try to bind every claimed port and report which are open
        #[arg(long)]
        probe: bool,
        /// Machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// 端口隧道：secure 链路上的 LAN TCP 转发
    Forward {
        #[command(subcommand)]
        action: ForwardCommands,
    },
    /// Transfer one file over an authenticated secure channel (pin is required; no TOFU)
    Transfer {
        #[command(subcommand)]
        action: TransferCommands,
    },
    /// Probe the public STUN reflexive address of one UDP binding
    Stun {
        /// STUN servers to query
        #[arg(short, long, default_values_t = default_stun_servers())]
        servers: Vec<String>,
        /// Probe over IPv6 instead of IPv4
        #[arg(short = '6', long)]
        ipv6: bool,
        /// Overall probe budget in seconds
        #[arg(long, default_value_t = 8)]
        timeout_secs: u64,
        /// Perform full RFC 5780 NAT mapping and filtering behavior discovery
        #[arg(long, alias = "probe-nat-behavior")]
        probe_nat: bool,
        /// Emit machine-readable JSON instead of the human report
        ///
        /// Intended for `scripts/field-nat-matrix.sh`: stdout is then a single
        /// JSON object and nothing else, so a caller can pipe it straight into
        /// a record file.
        #[arg(long)]
        json: bool,
    },
    /// Install, inspect, or remove the background `agent` daemon for this user
    Service {
        #[command(subcommand)]
        action: ServiceCommands,
    },
    /// Run a one-shot environment, port, STUN/NAT, and signaling /health check
    Doctor {
        /// Discovery UDP port to check for bind conflicts (default: 17878)
        #[arg(short, long, default_value_t = 17878)]
        port: u16,
        /// STUN servers to query
        #[arg(short, long, default_values_t = default_stun_servers())]
        servers: Vec<String>,
        /// Perform full RFC 5780 NAT mapping and filtering behavior discovery
        #[arg(long, alias = "probe-nat-behavior")]
        probe_nat: bool,
        /// Skip STUN probes (useful for offline diagnostics)
        #[arg(long)]
        skip_stun: bool,
        /// Signaling server URL(s) whose /health endpoint should be probed (repeatable)
        #[arg(long = "signaling")]
        signaling: Vec<String>,
        /// Per-probe timeout in seconds
        #[arg(long, default_value_t = 6)]
        timeout_secs: u64,
        /// Emit machine-readable JSON instead of the human report
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum ServiceCommands {
    /// Install and start the user-level background `agent` service (launchd / systemd / Windows Task)
    Install {
        /// Discovery UDP port passed to `agent --port`
        #[arg(short, long, default_value_t = 17878)]
        port: u16,
        /// Optional unix socket override passed to `agent --socket`
        #[arg(long)]
        socket: Option<String>,
    },
    /// Stop and remove the user-level background `agent` service
    Uninstall,
    /// Show whether the user-level background `agent` service is installed
    Status,
    /// Print the generated service manifest for this platform without writing files
    PrintConfig {
        /// Discovery UDP port passed to `agent --port`
        #[arg(short, long, default_value_t = 17878)]
        port: u16,
        /// Optional unix socket override passed to `agent --socket`
        #[arg(long)]
        socket: Option<String>,
    },
}

fn default_stun_servers() -> Vec<String> {
    luciola::stun::DEFAULT_STUN_SERVERS
        .iter()
        .map(|s| s.to_string())
        .collect()
}

#[derive(Subcommand)]
enum TransferCommands {
    /// Send a file: dial the peer's secure port, slide a window, exit when done
    Send {
        /// Path of the file to send
        #[arg(long)]
        file: String,
        /// Peer secure endpoint host:port (IPv6 uses [::1]:port). Optional if --room and --signaling are set.
        #[arg(long, default_value = "")]
        connect: String,
        /// Local identity seed (hex, 32 bytes)
        #[arg(long)]
        seed: String,
        /// Peer public-key pin (raw 32 bytes as hex; `transfer pin --seed` derives it)
        #[arg(long)]
        pin_peer: String,
        /// Optional WAN room id for rendezvous signaling
        #[arg(long)]
        room: Option<String>,
        /// Optional signaling server URL — the rendezvous route is /ws (e.g. wss://host.example/ws)
        #[arg(long)]
        signaling: Option<String>,
        /// Optional pairing PSK for WAN encryption (or set LUCIOLA_PSK)
        #[arg(long)]
        psk: Option<String>,
        /// Allow encrypted relay fallback when direct UDP hole punching fails (deny-by-default)
        #[arg(long, default_value_t = false)]
        allow_relay: bool,
        /// Enable progressive zero-wait relay with background direct upgrade (requires --allow-relay)
        #[arg(long, default_value_t = false)]
        progressive: bool,
        /// Seconds to wait for the peer's candidates and for hole punching
        /// (default 5). A two-machine field run needs both sides alive inside
        /// one window, so it is usually raised well above the default.
        #[arg(long, default_value_t = 5)]
        punch_timeout_secs: u64,
        /// ADB device serial number for physical direct USB transmission
        #[arg(long)]
        adb_device: Option<String>,
    },
    /// Receive a file: listen on a secure port, exit after one completed transfer
    Recv {
        /// Listen port (0 = system-assigned; dual-stack IPv4+IPv6)
        #[arg(long, default_value_t = 3020)]
        port: u16,
        /// Local identity seed (hex, 32 bytes)
        #[arg(long)]
        seed: String,
        /// Sender public-key pin (raw 32 bytes as hex). Missing pin = deny, no TOFU
        #[arg(long)]
        accept_pin: String,
        /// Destination directory (default: current dir; only the basename is used)
        #[arg(long, default_value = ".")]
        out: String,
        /// Optional WAN room id for rendezvous signaling
        #[arg(long)]
        room: Option<String>,
        /// Optional signaling server URL — the rendezvous route is /ws (e.g. wss://host.example/ws)
        #[arg(long)]
        signaling: Option<String>,
        /// Optional pairing PSK for WAN encryption (or set LUCIOLA_PSK)
        #[arg(long)]
        psk: Option<String>,
        /// Allow encrypted relay fallback when direct UDP hole punching fails (deny-by-default)
        #[arg(long, default_value_t = false)]
        allow_relay: bool,
        /// Enable progressive zero-wait relay with background direct upgrade (requires --allow-relay)
        #[arg(long, default_value_t = false)]
        progressive: bool,
        /// Seconds to wait for the peer's candidates and for hole punching
        /// (default 5). Both peers must be alive in the same window, so a field
        /// run usually raises this.
        #[arg(long, default_value_t = 5)]
        punch_timeout_secs: u64,
        /// ADB device serial number for physical direct USB transmission
        #[arg(long)]
        adb_device: Option<String>,
    },
    /// Print this identity's public key hex (for --pin-peer / --accept-pin)
    Pin {
        /// Identity seed (hex, 32 bytes)
        #[arg(long)]
        seed: String,
    },
}

#[derive(Subcommand)]
enum ForwardCommands {
    /// Responder：监听隧道端口（或接入 WAN 会合房间），按 ACL 白名单为对端拨号本机目标
    Serve {
        /// 隧道监听端口（0 = 系统分配；使用 --room + --signaling 时忽略）
        #[arg(long, default_value_t = 3001)]
        tunnel_port: u16,
        /// 本端身份种子（hex，32 字节）
        #[arg(long)]
        seed: String,
        /// 对端公钥 pin（32 字节原文 hex；"forward pin --seed" 可推导）。缺省即拒绝，无 TOFU
        #[arg(long)]
        pin_peer: String,
        /// 允许拨号的目标白名单（可多次）：IP/主机名:PORT 或 :FROM-TO；缺省全拒绝
        #[arg(long = "allow", required = true)]
        allow: Vec<String>,
        /// 同时放行 UDP 拨号（DOPEN）的白名单（可多次），格式同 --allow
        #[arg(long = "allow-udp")]
        allow_udp: Vec<String>,
        /// Remote forward（v2 `-R`）：本机 127.0.0.1:LISTEN 的连接经隧道转发到
        /// 对端机上的 TARGET（可多次），格式 LISTEN=IP/主机名:PORT。
        /// 对端须以 --remote-allow 放行对应目标。
        #[arg(long = "remote-forward")]
        remote_forward: Vec<String>,
        /// 可选 WAN 会合房间 ID（与 --signaling 同时传入时走 WAN 隧道）
        #[arg(long)]
        room: Option<String>,
        /// 可选 WAN 信令服务 URL（例如 wss://host.example/ws）
        #[arg(long)]
        signaling: Option<String>,
        /// 可选 WAN 配对 PSK
        #[arg(long)]
        psk: Option<String>,
        /// 允许在直连打洞失败时回退到加密中继（默认 false，deny-by-default）
        #[arg(long, default_value_t = false)]
        allow_relay: bool,
        /// 启用渐进式零等待中继 + 后台直连升级
        #[arg(long, default_value_t = false)]
        progressive: bool,
        /// WAN 候选交换与打洞超时（秒）
        #[arg(long, default_value_t = 15)]
        punch_timeout_secs: u64,
    },
    /// Initiator：本机 127.0.0.1:listen → 对端隧道（LAN 或 WAN）→ target
    Dial {
        /// 本机监听端口（仅 127.0.0.1；0 = 系统分配）
        #[arg(long, default_value_t = 3080)]
        listen: u16,
        /// 对端隧道地址 host:port（使用 --room + --signaling 时可省略）
        #[arg(long, default_value = "")]
        connect: String,
        /// 经隧道到达的目标地址 IP/主机名:PORT（对端机上，主机名由对端解析并钉扎）
        #[arg(long)]
        target: String,
        /// 本端身份种子（hex，32 字节）
        #[arg(long)]
        seed: String,
        /// 对端公钥 pin（32 字节原文 hex；"forward pin --seed" 可推导）
        #[arg(long)]
        pin_peer: String,
        /// 放行对端 remote forward（-R）拨入的本地目标白名单（可多次），
        /// 格式同 --allow；缺省 = 拒绝一切 remote forward 拨入
        #[arg(long = "remote-allow")]
        remote_allow: Vec<String>,
        /// UDP 转发（v2 NAT 式映射，可多次）：本机 127.0.0.1:LISTEN 的 UDP 数据报
        /// 经隧道到对端 TARGET，格式 LISTEN=IP/主机名:PORT；对端须 --allow-udp 放行
        #[arg(long = "udp")]
        udp: Vec<String>,
        /// 可选 WAN 会合房间 ID（与 --signaling 同时传入时走 WAN 隧道）
        #[arg(long)]
        room: Option<String>,
        /// 可选 WAN 信令服务 URL（例如 wss://host.example/ws）
        #[arg(long)]
        signaling: Option<String>,
        /// 可选 WAN 配对 PSK
        #[arg(long)]
        psk: Option<String>,
        /// 允许在直连打洞失败时回退到加密中继（默认 false，deny-by-default）
        #[arg(long, default_value_t = false)]
        allow_relay: bool,
        /// 启用渐进式零等待中继 + 后台直连升级
        #[arg(long, default_value_t = false)]
        progressive: bool,
        /// WAN 候选交换与打洞超时（秒）
        #[arg(long, default_value_t = 15)]
        punch_timeout_secs: u64,
    },
    /// 从身份种子推导公钥 / 指纹 / 短码（供对端 --pin-peer 与配对展示）
    Pin {
        /// 本端身份种子（hex，32 字节）
        #[arg(long)]
        seed: String,
    },
}

/// Validate the port registry and (optionally) probe the current machine.
///
/// Exit code 1 when the registry has a live conflict; warnings (legacy
/// overlaps) are printed but do not fail, because the whole fleet cannot be
/// migrated in one release.
fn run_ports(
    registry_path: &str,
    do_probe: bool,
    as_json: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let text = std::fs::read_to_string(registry_path)
        .map_err(|e| format!("cannot read {registry_path}: {e}"))?;
    let registry = luciola::ports::PortRegistry::from_json(&text)?;
    let conflicts = registry.conflicts();
    let probes = if do_probe {
        registry.probe()
    } else {
        Vec::new()
    };

    if as_json {
        let payload = serde_json::json!({
            "registry": registry_path,
            "blockSize": registry.block_size,
            "products": registry.products.iter().map(|p| serde_json::json!({
                "product": p.product,
                "discoveryUdp": p.discovery_udp,
                "channelTcp": p.channel_tcp,
                "extraTcp": p.extra_tcp,
                "legacyTcp": p.legacy_tcp,
                "tunnelPort": p.tunnel_port(),
                "screenPort": p.screen_port(),
            })).collect::<Vec<_>>(),
            "conflicts": conflicts.iter().map(|c| serde_json::json!({
                "severity": c.severity.as_str(),
                "protocol": c.protocol.as_str(),
                "port": c.port,
                "products": c.products,
                "message": c.message,
            })).collect::<Vec<_>>(),
            "probe": probes.iter().map(|p| serde_json::json!({
                "product": p.product,
                "protocol": p.protocol.as_str(),
                "port": p.port,
                "inUse": p.in_use,
            })).collect::<Vec<_>>(),
            "ok": registry.errors().is_empty(),
        });
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        println!(
            "Port registry: {registry_path} ({} product(s), block size {})",
            registry.products.len(),
            registry.block_size
        );
        for plan in &registry.products {
            let channel = plan
                .channel_tcp
                .map(|port| port.to_string())
                .unwrap_or_else(|| "-".to_string());
            println!(
                "  {:<14} discovery udp {:<6} channel tcp {:<6} extra {:?} legacy {:?}",
                plan.product, plan.discovery_udp, channel, plan.extra_tcp, plan.legacy_tcp
            );
        }
        if conflicts.is_empty() {
            println!("\nNo port conflicts.");
        } else {
            println!("\nClaims:");
            for conflict in &conflicts {
                println!(
                    "  [{}] {}",
                    conflict.severity.as_str().to_uppercase(),
                    conflict.message
                );
            }
        }
        if do_probe {
            println!("\nProbe (this machine):");
            for probe in &probes {
                println!(
                    "  {:<14} {} {:<6} {}",
                    probe.product,
                    probe.protocol.as_str(),
                    probe.port,
                    if probe.in_use { "IN USE" } else { "free" }
                );
            }
            println!(
                "\nNote: IN USE is not a conflict by itself — it usually means the owner is running."
            );
        }
    }

    if !registry.errors().is_empty() {
        eprintln!("\nPort registry has live conflicts; fix the registry before shipping.");
        std::process::exit(1);
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // RUST_LOG wins when set; `add_directive(INFO)` on top of it silently
    // degraded every debug target back to info, hiding the WAN driver's
    // diagnostics exactly when they were needed.
    let filter = match std::env::var("RUST_LOG") {
        Ok(spec) if !spec.trim().is_empty() => EnvFilter::new(spec),
        _ => EnvFilter::new("info"),
    };
    tracing_subscriber::fmt().with_env_filter(filter).init();

    let cli = Cli::parse();

    match cli.command {
        Commands::Ports {
            registry,
            probe,
            json,
        } => run_ports(&registry, probe, json)?,
        Commands::Scan { port, timeout_secs } => {
            println!(
                "🔍 Scanning for peers on port {} (timeout: {}s)...",
                port, timeout_secs
            );
            let config = DiscoveryConfig {
                listen_port: 0, // Random ephemeral port to avoid conflict
                broadcast_port: port,
                ..Default::default()
            };

            let engine = DiscoveryEngine::bind(config).await?;
            let mut events = engine.subscribe();
            engine.clone().spawn();

            // Broadcast entry to request peers
            engine.announce().await;

            let deadline = tokio::time::Instant::now() + Duration::from_secs(timeout_secs);
            loop {
                tokio::select! {
                    Ok(event) = events.recv() => {
                        match event {
                            PeerEvent::Found(peer) => {
                                let (icon, desc) = match &peer.device {
                                    Some(d) => (d.device_type.icon(), format!(" [{} / {}]", d.os, d.model.as_deref().unwrap_or(&d.arch))),
                                    None => ("✨", String::new()),
                                };
                                println!("{} [FOUND] Node: {}{} ({}) @ {}:{}", icon, peer.name, desc, peer.node_id, peer.ip, peer.udp_port);
                            }
                            PeerEvent::Updated(peer) => {
                                println!("🔄 [UPDATED] Node: {} ({}) @ {}:{}", peer.name, peer.node_id, peer.ip, peer.udp_port);
                            }
                            PeerEvent::Lost(id) => {
                                println!("💨 [LOST] Node {} went offline", id);
                            }
                        }
                    }
                    _ = tokio::time::sleep_until(deadline) => {
                        println!("⏱️ Scan completed.");
                        break;
                    }
                }
            }
        }
        Commands::Beacon { name, port, qr } => {
            let node_id = format!("luciola_{:x}", rand::random::<u32>());
            println!(
                "📢 Broadcasting beacon as '{}' ({}) on port {}...",
                name, node_id, port
            );

            let candidates = NetworkDetector::local_candidate_addresses();
            let profile = Profile {
                node_id: node_id.clone(),
                name,
                profile_rev: 1,
                addresses: candidates.clone(),
                udp_port: port,
                tcp_port: port + 1,
                device: Some(luciola_net::DeviceDetector::detect()),
                device_id: None,
                product: None,
                extra: None,
                public_key: None,
            };

            if qr {
                if let Some(best_ip) = candidates.first() {
                    let url = if best_ip.contains(':') {
                        format!("http://[{}]:{}", best_ip, port + 1)
                    } else {
                        format!("http://{}:{}", best_ip, port + 1)
                    };
                    println!("\n📱 Scan with your phone to connect:");
                    println!("👉 URL: {}", url);
                    if let Some(qr_art) = render_qr_terminal(&url) {
                        println!("\n{}", qr_art);
                    }
                }
            }

            let config = DiscoveryConfig {
                self_profile: profile,
                listen_port: port,
                broadcast_port: port,
                presence_interval: Duration::from_secs(3),
                ..Default::default()
            };

            let engine = DiscoveryEngine::bind(config).await?;
            let mut events = engine.subscribe();
            engine.clone().spawn();

            engine.announce().await;
            println!("🚀 Beacon active. Press Ctrl+C to exit.");

            tokio::spawn(async move {
                loop {
                    // Lagged 只说明错过了一批事件，监视图必须存活；
                    // 仅 Closed（引擎已亡）才退出。
                    match events.recv().await {
                        Ok(PeerEvent::Found(peer)) => {
                            println!("👋 Discovered neighbor: {} @ {}", peer.name, peer.ip);
                        }
                        Ok(_) => {}
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                            eprintln!("⚠️  Neighbor watcher lagged, {n} events skipped");
                        }
                        Err(_) => break,
                    }
                }
            });

            tokio::signal::ctrl_c().await?;
            println!("\n👋 Shutting down, sending exit announcement...");
            engine.announce_exit().await;
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        Commands::Agent {
            socket,
            port,
            product,
        } => {
            #[cfg(windows)]
            let path = socket.unwrap_or_else(|| r"\\.\pipe\luciola-agent".to_string());
            #[cfg(not(windows))]
            let path = socket.unwrap_or_else(|| {
                std::env::var("TMPDIR")
                    .or_else(|_| std::env::var("XDG_RUNTIME_DIR"))
                    .map(|d| format!("{d}/luciola-agent.sock"))
                    .unwrap_or_else(|_| "/tmp/luciola-agent.sock".to_string())
            });
            run_agent(&path, port, product).await?;
        }
        Commands::Ip { qr, port } => {
            println!("========================================================");
            println!("       Luciola Network Interface & Route Intelligence    ");
            println!("========================================================");

            let device_meta = luciola_net::DeviceDetector::detect();
            println!("\n[0] Local Device Hardware Identity:");
            if let Some(ref name) = device_meta.hostname {
                println!("  🏷️  Friendly Device Name: {}", name);
            }
            if let Some(ref model) = device_meta.model {
                println!("  💻 Hardware Model: {}", model);
            }
            println!(
                "  {} Form Factor: {:?} ({})",
                device_meta.device_type.icon(),
                device_meta.device_type,
                device_meta.device_type.as_str()
            );
            println!(
                "  🌐 OS & Architecture: {} ({})",
                device_meta.os, device_meta.arch
            );

            println!("\n[1] Subnet Broadcast Targets (Bypassing Clash/TUN 0.0.0.0/1 capture):");
            let broadcasts = NetworkDetector::subnet_broadcast_addresses();
            if broadcasts.is_empty() {
                println!("  (None found)");
            } else {
                for b in broadcasts {
                    println!("  👉 Subnet broadcast: {}", b);
                }
            }

            println!("\n[2] Clean Local Candidate IPs (For QR code and LAN discovery):");
            let candidates = NetworkDetector::local_candidate_addresses();
            if candidates.is_empty() {
                println!("  (None found)");
            } else {
                for (idx, c) in candidates.iter().enumerate() {
                    println!("  [{}] {}", idx + 1, c);
                }
            }

            if qr {
                if let Some(best_ip) = candidates.first() {
                    let url = if best_ip.contains(':') {
                        format!("http://[{}]:{}", best_ip, port)
                    } else {
                        format!("http://{}:{}", best_ip, port)
                    };
                    println!(
                        "\n📱 [Single-Subnet Web QR] Primary Wi-Fi Direct URL (Port {}):",
                        port
                    );
                    println!("👉 Direct URL: {}", url);
                    if let Some(qr_art) = render_qr_terminal(&url) {
                        println!("\n{}", qr_art);
                    }
                }

                if candidates.len() > 1 {
                    println!("💡 Multi-Subnet Notice: This device is connected to {} candidate network interfaces.", candidates.len());
                    println!("   If the scanning device is on a different subnet/dock, use these direct URLs:");
                    for (i, c) in candidates.iter().enumerate().skip(1) {
                        let u = if c.contains(':') {
                            format!("http://[{}]:{}", c, port)
                        } else {
                            format!("http://{}:{}", c, port)
                        };
                        println!("   [{}] Subnet candidate: {}", i + 1, u);
                    }

                    let clean_name = device_meta
                        .hostname
                        .as_deref()
                        .unwrap_or("node")
                        .replace(' ', "%20");
                    let pair_payload = format!(
                        "luciola://pair?name={}&port={}&addrs={}",
                        clean_name,
                        port,
                        candidates.join(",")
                    );
                    println!("\n⚡ [Multi-Subnet Universal QR] (For Apps: dials all subnets in parallel via Happy Eyeballs):");
                    println!("👉 Universal Pairing URI: {}", pair_payload);
                    if let Some(qr_art) = render_qr_terminal(&pair_payload) {
                        println!("\n{}", qr_art);
                    }
                }
            }

            println!("\n[3] Advertised Overlay Addresses (Including VPN/tunnels):");
            let advertised = NetworkDetector::advertised_addresses();
            for a in advertised {
                println!("  🌐 {}", a);
            }
            println!("========================================================");
        }
        Commands::Forward { action } => {
            let _power_guard = if !matches!(action, ForwardCommands::Pin { .. }) {
                let g = power::PowerGuard::system(power::DEFAULT_RELEASE_GRACE);
                g.set_active(true);
                Some(g)
            } else {
                None
            };
            match action {
                ForwardCommands::Serve {
                    tunnel_port,
                    seed,
                    pin_peer,
                    allow,
                    allow_udp,
                    remote_forward,
                    room,
                    signaling,
                    psk,
                    allow_relay,
                    progressive,
                    punch_timeout_secs,
                } => {
                    let wan = ForwardWanOptions::from_args(
                        room,
                        signaling,
                        psk,
                        allow_relay,
                        progressive,
                        punch_timeout_secs,
                    )?;
                    forward_serve(
                        tunnel_port,
                        &seed,
                        &pin_peer,
                        allow,
                        allow_udp,
                        remote_forward,
                        wan,
                    )
                    .await?
                }
                ForwardCommands::Dial {
                    listen,
                    connect,
                    target,
                    seed,
                    pin_peer,
                    remote_allow,
                    udp,
                    room,
                    signaling,
                    psk,
                    allow_relay,
                    progressive,
                    punch_timeout_secs,
                } => {
                    let wan = ForwardWanOptions::from_args(
                        room,
                        signaling,
                        psk,
                        allow_relay,
                        progressive,
                        punch_timeout_secs,
                    )?;
                    forward_dial(
                        listen,
                        &connect,
                        &target,
                        &seed,
                        &pin_peer,
                        remote_allow,
                        udp,
                        wan,
                    )
                    .await?
                }
                ForwardCommands::Pin { seed } => {
                    let id = luciola::trust::identity_from_seed(&parse_seed(&seed)?);
                    println!("public_key={}", encode_hex(&id.public_key));
                    println!("fingerprint={}", id.fingerprint);
                    println!("short_pin={}", id.short_pin);
                }
            }
        }
        Commands::Transfer { action } => {
            let _power_guard = if !matches!(action, TransferCommands::Pin { .. }) {
                let g = power::PowerGuard::system(power::DEFAULT_RELEASE_GRACE);
                g.set_active(true);
                Some(g)
            } else {
                None
            };
            match action {
                TransferCommands::Send {
                    file,
                    connect,
                    seed,
                    pin_peer,
                    room,
                    signaling,
                    psk,
                    allow_relay,
                    progressive,
                    punch_timeout_secs,
                    adb_device,
                } => {
                    let seed = parse_seed(&seed)?;
                    let pin = parse_pin(&pin_peer)?;
                    let wan = ForwardWanOptions::from_args(
                        room,
                        signaling,
                        psk,
                        allow_relay,
                        progressive,
                        punch_timeout_secs,
                    )?;
                    let src = std::path::PathBuf::from(&file);
                    let total = std::fs::metadata(&src)
                        .map_err(|e| format!("--file: {e}"))?
                        .len();
                    let id = transfer::make_transfer_id(&file, total);

                    // Kept alive for the whole transfer: dropping it removes the
                    // port forward instead of leaving one behind on the host.
                    let mut adb_forward_guard: Option<AdbForward> = None;
                    let stream = if let Some(ref device_serial) = adb_device {
                        let target_port = adb_target_port(&connect)?;
                        eprintln!(
                        "[INFO] adb forward tcp:{target_port} -> device tcp:{target_port} ({device_serial})"
                    );
                        // A failed forward is fatal. Ignoring it used to leave the
                        // dial below connecting to a *local* listener, which made a
                        // same-machine test look like a successful USB transfer.
                        adb_forward_guard =
                            Some(AdbForward::add(device_serial, target_port).await?);
                        println!("📡 Dialing 127.0.0.1:{target_port} over the USB bus …");
                        let mut s = luciola::link::secure::connect_secure_raced(
                            vec!["127.0.0.1".to_string()],
                            target_port,
                            &seed,
                            &pin,
                        )
                        .await
                        .map_err(|e| {
                            format!("adb forward is up but the device side did not answer: {e}")
                        })?;
                        s.set_channel_type(luciola_proto::ChannelType::UsbAdbDirect);
                        s
                    } else if let Some(ref w) = wan {
                        let wan_cfg = w.to_wan_config(seed, pin)?;
                        println!(
                        "📡 Connecting to WAN rendezvous {} (room={}) allow_relay={} progressive={} …",
                        w.signaling, w.room, w.allow_relay, w.progressive
                    );
                        luciola::wan::connect_wan(wan_cfg)
                            .await
                            .map_err(|e| format!("WAN connection failed: {e}"))?
                    } else {
                        let (host, port) = parse_host_port(&connect)?;
                        println!("📡 Dialing {host}:{port} …");
                        luciola::link::secure::connect_secure_raced(
                            vec![host.clone()],
                            port,
                            &seed,
                            &pin,
                        )
                        .await
                        .map_err(|e| format!("secure dial failed: {e}"))?
                    };
                    // Lives until this command arm ends, i.e. until the transfer is
                    // over; its Drop removes the adb port forward.
                    let _adb_guard = adb_forward_guard;

                    println!("🔐 Secure channel established, sending {file} ({total} bytes) …");
                    let tx = luciola_transfer::FileSender::open(id, &src, Default::default())
                        .await
                        .map_err(|e| format!("open file: {e}"))?;
                    let done = transfer::run_send(stream, tx, &file).await?;
                    println!(
                        "✅ Transfer complete: {}/{} bytes acked (in flight: {})",
                        done.acked_up_to(),
                        done.total_size(),
                        done.in_flight_count()
                    );
                }
                TransferCommands::Recv {
                    port,
                    seed,
                    accept_pin,
                    out,
                    room,
                    signaling,
                    psk,
                    allow_relay,
                    progressive,
                    punch_timeout_secs,
                    adb_device,
                } => {
                    let seed = parse_seed(&seed)?;
                    let pin = parse_pin(&accept_pin)?;
                    let wan = ForwardWanOptions::from_args(
                        room,
                        signaling,
                        psk,
                        allow_relay,
                        progressive,
                        punch_timeout_secs,
                    )?;

                    // No adb setup on this side on purpose. The sender's
                    // `adb forward tcp:P` already delivers host:P to device:P,
                    // which is exactly the port this process listens on. An
                    // `adb reverse tcp:P tcp:P` here would bind the same device
                    // port and fight the listener for it.
                    if let Some(ref device_serial) = adb_device {
                        eprintln!(
                        "[INFO] --adb-device {device_serial}: nothing to set up on the receiving side; \
                         the sender's adb forward already reaches this port."
                    );
                    }

                    let stream = if let Some(ref w) = wan {
                        let wan_cfg = w.to_wan_config(seed, pin)?;
                        println!(
                        "📡 Waiting on WAN rendezvous {} (room={}) allow_relay={} progressive={} …",
                        w.signaling, w.room, w.allow_relay, w.progressive
                    );
                        luciola::wan::connect_wan(wan_cfg)
                            .await
                            .map_err(|e| format!("WAN connection failed: {e}"))?
                    } else {
                        let listener = luciola::link::bind_dual_stack_listener(port)
                            .await
                            .map_err(|e| e.to_string())?;
                        let local = listener.local_addr().map_err(|e| e.to_string())?;
                        println!("🎧 Listening on {local} (pin-verified, deny-by-default) …");
                        luciola::link::secure::accept_secure(&listener, &seed, Some(&pin))
                            .await
                            .map_err(|e| format!("secure accept failed: {e}"))?
                    };

                    println!("🔐 Peer verified, receiving into {} …", out);
                    let rx = transfer::run_recv(
                        stream,
                        std::path::Path::new(&out),
                        Duration::from_secs(30),
                    )
                    .await?;
                    let (acked, dest) = (rx.acked_up_to(), rx.dest().display().to_string());
                    let sha = rx.finalize().await.map_err(|e| e.to_string())?;
                    println!(
                        "✅ Received {acked} bytes into {dest} — SHA-256: {}",
                        encode_hex(&sha)
                    );
                }
                TransferCommands::Pin { seed } => {
                    let id = luciola::trust::identity_from_seed(&parse_seed(&seed)?);
                    println!("public_key={}", encode_hex(&id.public_key));
                    println!("fingerprint={}", id.fingerprint);
                    println!("short_pin={}", id.short_pin);
                }
            }
        }
        Commands::Stun {
            servers,
            ipv6,
            timeout_secs,
            probe_nat,
            json,
        } => {
            let bind_addr = if ipv6 { "[::]:0" } else { "0.0.0.0:0" };
            let socket = tokio::net::UdpSocket::bind(bind_addr).await?;
            let local_endpoint = socket.local_addr()?;
            let server_refs: Vec<&str> = servers.iter().map(|s| s.as_str()).collect();

            if probe_nat {
                if !json {
                    println!("🔍 Probing RFC 5780 NAT mapping and filtering behavior...");
                }
                let report = tokio::time::timeout(
                    Duration::from_secs(timeout_secs),
                    luciola::stun::probe_nat_behavior(&socket, &server_refs),
                )
                .await
                .map_err(|_| format!("NAT probe timed out after {timeout_secs}s"))?
                .map_err(|e| format!("NAT probe failed: {e}"))?;

                let class = report.classification();
                let v6_caps: Vec<_> = luciola_net::NetworkDetector::local_candidate_addresses()
                    .into_iter()
                    .filter(|a| a.contains(':'))
                    .collect();
                let v6_status = if v6_caps.is_empty() {
                    "None".to_string()
                } else {
                    format!("Native Global Unicast ({})", v6_caps[0])
                };

                if json {
                    // One object, nothing else on stdout: the field matrix
                    // script appends this verbatim to a record file.
                    let payload = serde_json::json!({
                        "schema": "luciola.nat-probe/1",
                        "local_addr": local_endpoint.to_string(),
                        "reflexive_addr": report.reflexive_addr.map(|a| a.to_string()),
                        "mapping": report.mapping.as_str(),
                        "filtering": report.filtering.as_str(),
                        "classification": class.as_str(),
                        "classification_code": class as u8,
                        "ipv6_candidates": v6_caps,
                        "ipv6_status": v6_status,
                        // A single-sided probe cannot know the peer's NAT, so
                        // this is a prediction for *this* side only.
                        "prediction": match class {
                            luciola::stun::NatClassification::OpenInternet
                            | luciola::stun::NatClassification::FullCone
                            | luciola::stun::NatClassification::RestrictedCone
                            | luciola::stun::NatClassification::PortRestrictedCone => {
                                "punch-likely"
                            }
                            luciola::stun::NatClassification::Symmetric => "relay-likely",
                            luciola::stun::NatClassification::Unknown => "unknown",
                        },
                        "epoch": luciola::wan::current_epoch(),
                    });
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string())
                    );
                    return Ok(());
                }

                println!("=== Luciola NAT Diagnostics (RFC 5780) ===");
                println!("Local Endpoint   : {}", local_endpoint);
                println!(
                    "Reflexive Addr   : {}",
                    report
                        .reflexive_addr
                        .map(|a| a.to_string())
                        .unwrap_or_else(|| "None".into())
                );
                println!("Mapping Behavior : {}", report.mapping.as_str());
                println!("Filtering Behavior: {}", report.filtering.as_str());
                println!("IPv6 Capability  : {}", v6_status);
                println!("NAT Classification: {}", class.as_str());
                return Ok(());
            }

            println!(
                "🔍 Probing STUN reflexive address via {}...",
                if ipv6 { "IPv6" } else { "IPv4" }
            );
            println!("  Local bound port: {}", local_endpoint.port());
            let public_addr = tokio::time::timeout(
                Duration::from_secs(timeout_secs),
                luciola::stun::query_public_address(&socket, &server_refs),
            )
            .await
            .map_err(|_| format!("STUN query timed out after {timeout_secs}s"))?
            .map_err(|e| format!("STUN query failed: {e}"))?;

            println!("✅ STUN probe successful!");
            println!("  Public Reflected Address: {}", public_addr);
            if public_addr.port() == local_endpoint.port() {
                println!("  Port mapping: external port preserved on this binding");
            } else {
                println!(
                    "  Port mapping: rewritten from {} to {} on this binding",
                    local_endpoint.port(),
                    public_addr.port()
                );
            }
            println!(
                "  Note: one response reveals ONE mapped endpoint only. Use --probe-nat-behavior \
                 to execute full RFC 5780 NAT mapping and filtering classification."
            );
        }
        Commands::Service { action } => match action {
            ServiceCommands::Install { port, socket } => {
                let path = service::install_service(port, socket)?;
                println!("✅ Installed luciola agent service: {}", path.display());
            }
            ServiceCommands::Uninstall => {
                let path = service::uninstall_service()?;
                println!("✅ Removed luciola agent service: {}", path.display());
            }
            ServiceCommands::Status => {
                let (path, installed) = service::service_status()?;
                println!(
                    "service_installed={} manifest={}",
                    installed,
                    path.display()
                );
            }
            ServiceCommands::PrintConfig { port, socket } => {
                let home = service::resolve_home_dir()?;
                let binary_path = std::env::current_exe()?;
                let spec = service::ServiceSpec {
                    binary_path,
                    port,
                    socket,
                    log_dir: home.join(".luciola").join("logs"),
                };
                print!(
                    "{}",
                    service::render_manifest(service::ServicePlatform::current(), &spec)
                );
            }
        },
        Commands::Doctor {
            port,
            servers,
            probe_nat,
            skip_stun,
            signaling,
            timeout_secs,
            json,
        } => {
            doctor::run_doctor(doctor::DoctorOptions {
                discovery_port: port,
                stun_servers: servers,
                probe_nat,
                skip_stun,
                signaling_urls: signaling,
                timeout: Duration::from_secs(timeout_secs),
                json,
            })
            .await;
        }
    }

    Ok(())
}

#[cfg(unix)]
async fn run_agent(
    socket_path: &str,
    port: u16,
    products: Vec<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    let _ = std::fs::remove_file(socket_path);
    let listener = UnixListener::bind(socket_path)?;
    println!("🛰️  [Agent] listening on {socket_path} (UDP :{port} owned machine-wide)");

    let profile = luciola::proto::Profile {
        node_id: format!("agent_{:x}", rand::random::<u32>()),
        name: luciola_net::DeviceDetector::detect()
            .hostname
            .unwrap_or_else(|| "Desktop".into()),
        profile_rev: 1,
        addresses: NetworkDetector::local_candidate_addresses(),
        udp_port: port,
        tcp_port: 0,
        device: Some(luciola_net::DeviceDetector::detect()),
        device_id: None,
        product: Some("luciola-agent".into()),
        extra: None,
        public_key: None,
    };
    let config = DiscoveryConfig {
        self_profile: profile,
        listen_port: port,
        broadcast_port: port,
        // Empty = stream every product (historical behaviour). One or more
        // labels isolates this agent's clients from other products sharing
        // the discovery port.
        product_filter: (!products.is_empty()).then_some(products),
        ..Default::default()
    };

    let engine = DiscoveryEngine::bind(config).await?;
    let mut events = engine.subscribe();
    engine.clone().spawn();
    engine.announce().await;

    // Fanout: every connected product client receives every engine event.
    let (tx, _) = tokio::sync::broadcast::channel::<String>(256);
    let tx_pump = tx.clone();
    tokio::spawn(async move {
        loop {
            let line = match events.recv().await {
                Ok(PeerEvent::Found(p)) => serde_json::json!({
                    "type": "found",
                    "nodeId": p.node_id,
                    "name": p.name,
                    "ip": p.ip,
                    "udpPort": p.udp_port,
                })
                .to_string(),
                Ok(PeerEvent::Updated(p)) => serde_json::json!({
                    "type": "updated",
                    "nodeId": p.node_id,
                    "name": p.name,
                    "ip": p.ip,
                })
                .to_string(),
                Ok(PeerEvent::Lost(id)) => serde_json::json!({
                    "type": "lost",
                    "nodeId": id,
                })
                .to_string(),
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            };
            let _ = tx_pump.send(line);
        }
    });

    loop {
        let (stream, _) = listener.accept().await?;
        let rx = tx.subscribe();
        let engine = engine.clone();
        tokio::spawn(handle_agent_client(stream, rx, engine));
    }
}

async fn handle_agent_stream<S>(
    stream: S,
    mut rx: tokio::sync::broadcast::Receiver<String>,
    engine: std::sync::Arc<DiscoveryEngine>,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (reader, mut writer) = tokio::io::split(stream);
    let _ = writer
        .write_all(b"{\"type\":\"hello\",\"product\":\"luciola-agent\"}\n")
        .await;
    // Late joiners get the current peer table first: Found events fired
    // before this client connected are gone (broadcast fanout).
    for p in engine.online_peers().await {
        let line = serde_json::json!({
            "type": "found",
            "nodeId": p.node_id,
            "name": p.name,
            "ip": p.ip,
            "udpPort": p.udp_port,
        })
        .to_string();
        let _ = writer.write_all(line.as_bytes()).await;
        let _ = writer.write_all(b"\n").await;
    }
    let mut lines = BufReader::new(reader).lines();
    loop {
        tokio::select! {
            line = rx.recv() => {
                if let Ok(l) = line {
                    if writer.write_all(l.as_bytes()).await.is_err() || writer.write_all(b"\n").await.is_err() {
                        break;
                    }
                }
            }
            cmd = lines.next_line() => {
                match cmd {
                    Ok(Some(text)) => {
                        let t = text.trim();
                        if t == "ping"
                            && writer.write_all(b"{\"type\":\"pong\"}\n").await.is_err() { break; }
                        // unknown commands are ignored; the event stream continues
                    }
                    _ => break,
                }
            }
        }
    }
}

#[cfg(unix)]
async fn handle_agent_client(
    stream: UnixStream,
    rx: tokio::sync::broadcast::Receiver<String>,
    engine: std::sync::Arc<DiscoveryEngine>,
) {
    handle_agent_stream(stream, rx, engine).await;
}

#[cfg(windows)]
async fn run_agent(
    socket_path: &str,
    port: u16,
    products: Vec<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    use tokio::net::windows::named_pipe::ServerOptions;

    let pipe_name = if socket_path.starts_with(r"\\.\pipe\") {
        socket_path.to_string()
    } else {
        let trimmed = socket_path.trim().trim_start_matches(['\\', '/']);
        if trimmed.is_empty() {
            r"\\.\pipe\luciola-agent".to_string()
        } else {
            format!(r"\\.\pipe\{trimmed}")
        }
    };
    println!("🛰️  [Agent] listening on {pipe_name} (UDP :{port} owned machine-wide)");

    let profile = luciola::proto::Profile {
        node_id: format!("agent_{:x}", rand::random::<u32>()),
        name: luciola_net::DeviceDetector::detect()
            .hostname
            .unwrap_or_else(|| "Desktop".into()),
        profile_rev: 1,
        addresses: NetworkDetector::local_candidate_addresses(),
        udp_port: port,
        tcp_port: 0,
        device: Some(luciola_net::DeviceDetector::detect()),
        device_id: None,
        product: Some("luciola-agent".into()),
        extra: None,
        public_key: None,
    };
    let config = DiscoveryConfig {
        self_profile: profile,
        listen_port: port,
        broadcast_port: port,
        product_filter: (!products.is_empty()).then_some(products),
        ..Default::default()
    };
    let engine = DiscoveryEngine::bind(config).await?;
    let mut events = engine.subscribe();
    engine.clone().spawn();
    engine.announce().await;

    let (tx, _) = tokio::sync::broadcast::channel::<String>(256);
    let tx_pump = tx.clone();
    tokio::spawn(async move {
        loop {
            let line = match events.recv().await {
                Ok(PeerEvent::Found(p)) => serde_json::json!({
                    "type": "found",
                    "nodeId": p.node_id,
                    "name": p.name,
                    "ip": p.ip,
                    "udpPort": p.udp_port,
                })
                .to_string(),
                Ok(PeerEvent::Updated(p)) => serde_json::json!({
                    "type": "updated",
                    "nodeId": p.node_id,
                    "name": p.name,
                    "ip": p.ip,
                })
                .to_string(),
                Ok(PeerEvent::Lost(id)) => serde_json::json!({
                    "type": "lost",
                    "nodeId": id,
                })
                .to_string(),
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            };
            let _ = tx_pump.send(line);
        }
    });

    let mut server = ServerOptions::new()
        .first_pipe_instance(true)
        .reject_remote_clients(true)
        .create(&pipe_name)?;
    loop {
        server.connect().await?;
        let connected = server;
        server = ServerOptions::new()
            .reject_remote_clients(true)
            .create(&pipe_name)?;
        let rx = tx.subscribe();
        let eng = engine.clone();
        tokio::spawn(handle_agent_stream(connected, rx, eng));
    }
}

#[cfg(not(any(unix, windows)))]
async fn run_agent(
    _socket_path: &str,
    _port: u16,
    _products: Vec<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    Err("the discovery agent requires unix domain sockets or windows named pipes".into())
}

// =========================== 端口隧道（forward） ===========================

/// hex 解码（CLI 不引入额外依赖的最小实现）。
fn decode_hex(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();
    if !s.is_ascii() || !s.len().is_multiple_of(2) {
        return Err(format!("hex 必须是偶数长度的 ASCII：{s}"));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| e.to_string()))
        .collect()
}

/// hex 编码（`forward pin` 与启动行输出）。
fn encode_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// 身份种子（hex → 32 字节）。握手端 `SigningKey::from_bytes` 只收 32 字节，提前给出清晰报错。
fn parse_seed(hex: &str) -> Result<[u8; 32], String> {
    let v = decode_hex(hex).map_err(|e| format!("bad --seed: {e}"))?;
    <[u8; 32]>::try_from(v.as_slice())
        .map_err(|_| format!("--seed 必须是 32 字节，实际 {} 字节", v.len()))
}

/// 对端 pin = **公钥原文 32 字节 hex**（配对交换的 `public_key`，或 `forward pin` 输出）。
/// **pin 缺省 = 拒绝连接（deny-by-default，无 TOFU）**。
///
/// 注意：配对 URI 的 `fp=sha256:<hex>` 是公钥的 SHA-256 **摘要**，不可反推——
/// 误传摘要不会被悄悄当公钥用（握手必失败且难懂），这里显式拒绝并给替代路径。
fn parse_pin(s: &str) -> Result<[u8; 32], String> {
    let s = s.trim();
    if let Some(digest) = s.strip_prefix("sha256:") {
        return Err(format!(
            "sha256:{digest} 是公钥的摘要指纹，无法反推公钥；--pin-peer 需要公钥原文 hex（对端执行 luciola-cli forward pin --seed <其种子> 得到 public_key，或取配对交换的 public_key）"
        ));
    }
    let v = decode_hex(s).map_err(|e| format!("bad --pin-peer: {e}"))?;
    <[u8; 32]>::try_from(v.as_slice()).map_err(|_| {
        format!(
            "--pin-peer 必须是 32 字节公钥原文 hex，实际 {} 字节",
            v.len()
        )
    })
}

/// `host:port`（IPv6 支持 `[::1]:port`）→ (host, port)。
fn parse_host_port(s: &str) -> Result<(String, u16), String> {
    let err = || format!("地址必须是 host:port 形式：{s}");
    if let Some(rest) = s.strip_prefix('[') {
        let (h, p) = rest.split_once("]:").ok_or_else(err)?;
        let port: u16 = p.parse().map_err(|_| err())?;
        return Ok((h.to_string(), port));
    }
    let (h, p) = s.rsplit_once(':').ok_or_else(err)?;
    let port: u16 = p.parse().map_err(|_| err())?;
    Ok((h.to_string(), port))
}

/// Default TCP port of the ADB USB bridge.
const ADB_DEFAULT_PORT: u16 = 3020;

/// Port to forward when `--adb-device` is used.
///
/// An explicit `--connect host:port` wins; otherwise the documented default is
/// used rather than silently falling back after a malformed address.
fn adb_target_port(connect: &str) -> Result<u16, String> {
    if connect.is_empty() {
        return Ok(ADB_DEFAULT_PORT);
    }
    parse_host_port(connect)
        .map(|(_, port)| port)
        .map_err(|e| format!("--connect must be host:port when --adb-device is used: {e}"))
}

fn adb_forward_args(serial: &str, port: u16) -> Vec<String> {
    vec![
        "-s".to_string(),
        serial.to_string(),
        "forward".to_string(),
        format!("tcp:{port}"),
        format!("tcp:{port}"),
    ]
}

fn adb_remove_args(serial: &str, port: u16) -> Vec<String> {
    vec![
        "-s".to_string(),
        serial.to_string(),
        "forward".to_string(),
        "--remove".to_string(),
        format!("tcp:{port}"),
    ]
}

/// A host-side `adb forward` that removes itself when dropped.
///
/// Without the cleanup every run leaves a forward behind: the host port stays
/// bound, and the next run silently talks to a stale bridge.
struct AdbForward {
    serial: String,
    port: u16,
}

impl AdbForward {
    async fn add(serial: &str, port: u16) -> Result<Self, String> {
        let args = adb_forward_args(serial, port);
        let output = tokio::process::Command::new("adb")
            .args(&args)
            .output()
            .await
            .map_err(|e| format!("could not run adb ({e}); is platform-tools on PATH?"))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!("adb {} failed: {}", args.join(" "), stderr.trim()));
        }
        Ok(Self {
            serial: serial.to_string(),
            port,
        })
    }
}

impl Drop for AdbForward {
    fn drop(&mut self) {
        // Best effort: the transfer is over and a leftover forward would keep
        // the host port bound for whoever runs next.
        let _ = std::process::Command::new("adb")
            .args(adb_remove_args(&self.serial, self.port))
            .output();
    }
}

/// `IP/主机名:PORT` → [DialTarget]（§1.2 合法性在解析阶段即检查；主机名由
/// 拨号侧解析并按会话钉扎，v2）。
fn parse_target(s: &str) -> Result<DialTarget, String> {
    let (host, port) = parse_host_port(s)?;
    let t = DialTarget::new(host, port);
    if !t.validate() {
        return Err(format!(
            "非法目标（port=0 / 未指定 / 组播 / 广播 / 非法主机名）：{s}"
        ));
    }
    Ok(t)
}

/// `LISTEN=TARGET`（如 `9090=127.0.0.1:8080`）→ (listen_port, target)。
fn parse_listen_target(s: &str) -> Result<(u16, DialTarget), String> {
    let (listen, target) = s
        .split_once('=')
        .ok_or_else(|| format!("必须是 LISTEN=TARGET 形式（如 9090=127.0.0.1:8080）：{s}"))?;
    let listen: u16 = listen.parse().map_err(|_| format!("非法监听端口：{s}"))?;
    Ok((listen, parse_target(target)?))
}

struct ForwardWanOptions {
    room: String,
    signaling: String,
    psk: Option<String>,
    allow_relay: bool,
    progressive: bool,
    punch_timeout_secs: u64,
}

impl ForwardWanOptions {
    fn from_args(
        room: Option<String>,
        signaling: Option<String>,
        psk: Option<String>,
        allow_relay: bool,
        progressive: bool,
        punch_timeout_secs: u64,
    ) -> Result<Option<Self>, String> {
        if progressive && !allow_relay {
            return Err("--progressive 必须与 --allow-relay 同时指定".to_string());
        }
        match (room, signaling) {
            (Some(room), Some(signaling)) => {
                let effective_psk = psk
                    .or_else(|| std::env::var("LUCIOLA_PSK").ok())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        "WAN 模式必须显式提供非空 --psk 或设置环境变量 LUCIOLA_PSK".to_string()
                    })?;
                Ok(Some(Self {
                    room,
                    signaling,
                    psk: Some(effective_psk),
                    allow_relay,
                    progressive,
                    punch_timeout_secs,
                }))
            }
            (None, None) => Ok(None),
            _ => Err("--room 与 --signaling 必须同时指定以启用 WAN 隧道".to_string()),
        }
    }

    fn to_wan_config(
        &self,
        seed: [u8; 32],
        pin: [u8; 32],
    ) -> Result<luciola::wan::WanConfig, String> {
        let id_self = luciola::trust::identity_from_seed(&seed);
        let my_pk: [u8; 32] = id_self
            .public_key
            .as_slice()
            .try_into()
            .map_err(|_| "invalid local public key".to_string())?;
        let psk_bytes = self
            .psk
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "WAN 模式必须提供非空 --psk 或环境变量 LUCIOLA_PSK".to_string())?
            .as_bytes()
            .to_vec();
        Ok(luciola::wan::WanConfig {
            signaling_endpoint: self.signaling.clone(),
            room: self.room.clone(),
            epoch: 0,
            psk: zeroize::Zeroizing::new(psk_bytes),
            identity_seed: seed,
            my_public_key: my_pk,
            peer_public_key: pin,
            relay: luciola_proto::RelayConfig {
                allow_wan_signaling: true,
                allow_relay: self.allow_relay,
                connection_timeout_ms: 3000,
                ..Default::default()
            },
            progressive: self.progressive,
            punch_timeout: Duration::from_secs(self.punch_timeout_secs),
            ..Default::default()
        })
    }
}

/// T2 responder 侧（r4 §2.3 链路引导契约）：
/// LAN 走 `bind_dual_stack_listener` + `accept_secure(pin 必填)`，WAN 走 `connect_wan`，
/// 随后进入监督循环 —— 会话结束（或握手被拒）后继续等待下一条链路；Ctrl+C 优雅退出。
/// 监听失败打印 `forward_bind_failed` 并 `exit != 0`。
async fn forward_serve(
    tunnel_port: u16,
    seed_hex: &str,
    pin_peer: &str,
    allow: Vec<String>,
    allow_udp: Vec<String>,
    remote_forward: Vec<String>,
    wan: Option<ForwardWanOptions>,
) -> Result<(), Box<dyn std::error::Error>> {
    let seed = parse_seed(seed_hex)?;
    let pin = parse_pin(pin_peer)?;
    let mut rules = allow
        .iter()
        .map(|s| ForwardRule::parse(s))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("非法 --allow 规则：{e}"))?;
    for s in &allow_udp {
        let mut r = ForwardRule::parse(s).map_err(|e| format!("非法 --allow-udp 规则：{e}"))?;
        r.udp = true;
        rules.push(r);
    }
    let mut remotes = Vec::new();
    for s in &remote_forward {
        remotes.push(parse_listen_target(s).map_err(|e| format!("非法 --remote-forward：{e}"))?);
    }
    let acl = ForwardAcl::new(rules);

    // 本端公钥公示：对端把它填进自己的 --pin-peer（改种子后须同步）。
    let local_pub = encode_hex(&luciola::trust::identity_from_seed(&seed).public_key);

    let listener = if let Some(ref w) = wan {
        println!(
            "forward_serving_wan signaling={} room={} allow_relay={} progressive={} local_pub={local_pub} allow={allow:?} allow_udp={allow_udp:?} remote_forward={remote_forward:?}",
            w.signaling, w.room, w.allow_relay, w.progressive
        );
        None
    } else {
        let l = match bind_dual_stack_listener(tunnel_port).await {
            Ok(l) => l,
            Err(e) => {
                eprintln!("forward_bind_failed: {e}");
                std::process::exit(1);
            }
        };
        println!(
            "forward_serving tunnel_port={} local_pub={local_pub} allow={allow:?} allow_udp={allow_udp:?} remote_forward={remote_forward:?}",
            l.local_addr()?.port(),
        );
        Some(l)
    };

    let mut backoff = Duration::from_millis(500);
    loop {
        let accepted = if let Some(ref w) = wan {
            let wan_cfg = w.to_wan_config(seed, pin)?;
            tokio::select! {
                r = luciola::wan::connect_wan(wan_cfg) => r.map_err(|e| e.to_string()),
                _ = tokio::signal::ctrl_c() => {
                    println!("forward_stopped");
                    return Ok(());
                }
            }
        } else {
            let l = listener.as_ref().expect("LAN listener initialized");
            tokio::select! {
                r = accept_secure(l, &seed, Some(&pin)) => r.map_err(|e| e.to_string()),
                _ = tokio::signal::ctrl_c() => {
                    println!("forward_stopped");
                    return Ok(());
                }
            }
        };
        match accepted {
            Ok(stream) => {
                backoff = Duration::from_millis(500);
                let session = Arc::new(MuxSession::start(
                    stream,
                    Role::Responder,
                    MuxConfig::default(),
                ));
                let endpoint = start_forward_endpoint(session.clone(), acl.clone())?;
                // v2 remote forward（-R）：Responder 主动向对端发起偶数通道
                //（对端证明 v2 后可用；对端须 --remote-allow 放行目标）。
                let mut remote_guards = Vec::new();
                for (listen, target) in &remotes {
                    match start_remote_forward(
                        session.clone(),
                        LocalForwardConfig {
                            listen_port: *listen,
                            target: target.clone(),
                        },
                    ) {
                        Ok(g) => remote_guards.push(g),
                        Err(e) => {
                            eprintln!("forward_bind_failed: {e}");
                            std::process::exit(1);
                        }
                    }
                }
                println!("link_up mux_session_ready");
                let reason = tokio::select! {
                    r = session.wait_closed() => Some(r),
                    _ = tokio::signal::ctrl_c() => None,
                };
                let st = endpoint.status();
                endpoint.stop().await;
                for g in &remote_guards {
                    g.stop().await;
                }
                match reason {
                    None => {
                        session.shutdown();
                        println!("forward_stopped status={st:?}");
                        return Ok(());
                    }
                    Some(r) => println!(
                        "link_closed reason={r} peer_close={} status={st:?} → accept next",
                        session.peer_closed()
                    ),
                }
            }
            Err(e) => {
                // 握手失败（扫描器 / pin 不符）：退避，避免成为廉价旋转入口。
                println!("handshake_failed: {e}");
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(5));
            }
        }
    }
}

/// T2 initiator 侧：本地 127.0.0.1 转发 + 链路监督（LAN 或 WAN）。
///
/// 按 §2.2 `peer_close` 语义分流：
/// - 对端**主动 CLOSE(ch 0)** → 计划内关闭 → **优雅退出**（e2e 验收：会话断开后客户端 CLI 优雅退出）；
/// - **传输层断开**（peer_close=false）→ **退避重建**：链路 → MuxSession → forward 规则整链重建
///   （r4 §2.3「CLI 侧监督」，与 T3 同语义）。
#[allow(clippy::too_many_arguments)]
async fn forward_dial(
    listen: u16,
    connect: &str,
    target: &str,
    seed_hex: &str,
    pin_peer: &str,
    remote_allow: Vec<String>,
    udp: Vec<String>,
    wan: Option<ForwardWanOptions>,
) -> Result<(), Box<dyn std::error::Error>> {
    let lan_target = if wan.is_none() {
        Some(parse_host_port(connect)?)
    } else {
        None
    };
    let target = parse_target(target)?;
    let seed = parse_seed(seed_hex)?;
    let pin = parse_pin(pin_peer)?;
    let remote_acl = ForwardAcl::new(
        remote_allow
            .iter()
            .map(|s| ForwardRule::parse(s))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("非法 --remote-allow 规则：{e}"))?,
    );
    let mut udps = Vec::new();
    for s in &udp {
        let (listen, target) =
            parse_listen_target(s).map_err(|e| format!("非法 --udp 转发：{e}"))?;
        udps.push((listen, target));
    }
    println!(
        "local_pub={}",
        encode_hex(&luciola::trust::identity_from_seed(&seed).public_key)
    );

    let mut backoff = Duration::from_millis(500);
    loop {
        let dialed = if let Some(ref w) = wan {
            let wan_cfg = w.to_wan_config(seed, pin)?;
            tokio::select! {
                r = luciola::wan::connect_wan(wan_cfg) => r.map_err(|e| e.to_string()),
                _ = tokio::signal::ctrl_c() => {
                    println!("forward_stopped");
                    return Ok(());
                }
            }
        } else {
            let (host, tunnel_port) = lan_target.as_ref().expect("LAN connect parsed");
            tokio::select! {
                r = connect_secure_raced(vec![host.clone()], *tunnel_port, &seed, &pin) => {
                    r.map_err(|e| e.to_string())
                }
                _ = tokio::signal::ctrl_c() => {
                    println!("forward_stopped");
                    return Ok(());
                }
            }
        };
        match dialed {
            Ok(stream) => {
                backoff = Duration::from_millis(500);
                let session = Arc::new(MuxSession::start(
                    stream,
                    Role::Initiator,
                    MuxConfig::default(),
                ));
                let guard = match start_local_forward(
                    session.clone(),
                    LocalForwardConfig {
                        listen_port: listen,
                        target: target.clone(),
                    },
                ) {
                    Ok(g) => g,
                    Err(e) => {
                        eprintln!("forward_bind_failed: {e}");
                        std::process::exit(1);
                    }
                };
                // v2：接受对端 remote forward（-R）的拨入（缺省 = 全拒，deny-by-default）
                let remote_endpoint = if !remote_acl.rules.is_empty() {
                    match start_forward_endpoint(session.clone(), remote_acl.clone()) {
                        Ok(g) => Some(g),
                        Err(e) => {
                            eprintln!("remote endpoint failed: {e}");
                            std::process::exit(1);
                        }
                    }
                } else {
                    None
                };
                // v2：UDP 转发（NAT 式映射；对端须 --allow-udp 放行目标）
                let mut udp_guards = Vec::new();
                for (udp_listen, udp_target) in &udps {
                    match start_udp_forward(
                        session.clone(),
                        UdpForwardConfig {
                            listen_port: *udp_listen,
                            target: udp_target.clone(),
                        },
                    ) {
                        Ok(g) => udp_guards.push(g),
                        Err(e) => {
                            eprintln!("forward_bind_failed: {e}");
                            std::process::exit(1);
                        }
                    }
                }
                println!(
                    "forward_ready listen={} target={target} udp={}",
                    guard.local_addr(),
                    udp_guards
                        .iter()
                        .map(|g| g.local_addr().port().to_string())
                        .collect::<Vec<_>>()
                        .join(",")
                );

                let peer_closed = tokio::select! {
                    _ = session.wait_closed() => session.peer_closed(),
                    _ = tokio::signal::ctrl_c() => {
                        session.shutdown();
                        guard.stop().await;
                        if let Some(g) = &remote_endpoint {
                            g.stop().await;
                        }
                        for g in &udp_guards {
                            g.stop().await;
                        }
                        println!("forward_stopped");
                        return Ok(());
                    }
                };
                let st = guard.status();
                guard.stop().await;
                if let Some(g) = &remote_endpoint {
                    g.stop().await;
                }
                for g in &udp_guards {
                    g.stop().await;
                }
                if peer_closed {
                    // 对端计划内关闭 → 优雅退出，不重建。
                    println!("link_closed_by_peer → graceful exit status={st:?}");
                    return Ok(());
                }
                println!("link_lost → rebuild in {backoff:?} status={st:?}");
            }
            Err(e) => {
                println!("link_failed: {e} → retry in {backoff:?}");
            }
        }
        tokio::select! {
            _ = tokio::time::sleep(backoff) => {}
            _ = tokio::signal::ctrl_c() => {
                println!("forward_stopped");
                return Ok(());
            }
        }
        backoff = (backoff * 2).min(Duration::from_secs(30));
    }
}

#[cfg(test)]
mod tests {
    use super::{
        adb_forward_args, adb_remove_args, adb_target_port, decode_hex, encode_hex,
        parse_host_port, parse_listen_target, parse_pin, parse_seed, ADB_DEFAULT_PORT,
    };

    #[test]
    fn hex_roundtrip_and_rejections() {
        let bytes = decode_hex("00ffA9").expect("valid hex");
        assert_eq!(bytes, vec![0x00, 0xff, 0xa9]);
        assert_eq!(encode_hex(&bytes), "00ffa9");
        assert!(decode_hex("abc").is_err(), "odd length must be rejected");
        assert!(decode_hex("zz").is_err(), "non-hex must be rejected");
        assert!(
            decode_hex(" 0f0f ").is_ok(),
            "surrounding whitespace is trimmed"
        );
    }

    #[test]
    fn seed_requires_exactly_32_bytes() {
        assert!(parse_seed(&encode_hex(&[7u8; 32])).is_ok());
        assert!(parse_seed(&encode_hex(&[7u8; 31])).is_err());
        assert!(parse_seed(&encode_hex(&[7u8; 33])).is_err());
    }

    #[test]
    fn pin_rejects_fingerprint_digests_with_an_actionable_message() {
        let fp = "sha256:deadbeef";
        let err = parse_pin(fp).expect_err("digest must be rejected");
        assert!(
            err.contains("无法反推公钥"),
            "message must point at the public-key path: {err}"
        );
        assert!(parse_pin(&encode_hex(&[9u8; 32])).is_ok());
        assert!(parse_pin(&encode_hex(&[9u8; 16])).is_err());
    }

    #[test]
    fn adb_forward_and_cleanup_args_are_symmetric() {
        assert_eq!(
            adb_forward_args("ABC123", 3020),
            vec!["-s", "ABC123", "forward", "tcp:3020", "tcp:3020"]
                .into_iter()
                .map(String::from)
                .collect::<Vec<_>>()
        );
        assert_eq!(
            adb_remove_args("ABC123", 3020),
            vec!["-s", "ABC123", "forward", "--remove", "tcp:3020"]
                .into_iter()
                .map(String::from)
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn adb_target_port_defaults_and_respects_connect() {
        assert_eq!(adb_target_port("").unwrap(), ADB_DEFAULT_PORT);
        assert_eq!(adb_target_port("127.0.0.1:9999").unwrap(), 9999);
        assert_eq!(adb_target_port("[::1]:4000").unwrap(), 4000);
        assert!(
            adb_target_port("no-port-here").is_err(),
            "a malformed --connect must be rejected, not silently defaulted"
        );
    }

    #[test]
    fn host_port_parses_ipv4_and_bracketed_ipv6() {
        assert_eq!(
            parse_host_port("127.0.0.1:8080").unwrap(),
            ("127.0.0.1".into(), 8080)
        );
        assert_eq!(parse_host_port("[::1]:9090").unwrap(), ("::1".into(), 9090));
        assert!(parse_host_port("no-port").is_err());
        assert!(parse_host_port("host:notaport").is_err());
    }

    #[test]
    fn listen_target_requires_listen_eq_target() {
        let (listen, target) = parse_listen_target("9090=127.0.0.1:8080").expect("valid");
        assert_eq!(listen, 9090);
        assert_eq!(target.host, "127.0.0.1");
        assert!(
            parse_listen_target("9090127.0.0.1:8080").is_err(),
            "missing '='"
        );
        // LISTEN=0（系统分配）合法；非法的是 TARGET 侧的 port 0。
        assert!(parse_listen_target("0=127.0.0.1:8080").is_ok());
        assert!(
            parse_listen_target("9090=127.0.0.1:0").is_err(),
            "port 0 target is invalid"
        );
    }

    #[test]
    fn forward_wan_options_validates_room_signaling_psk_and_progressive() {
        assert!(
            super::ForwardWanOptions::from_args(None, None, None, false, false, 15)
                .unwrap()
                .is_none()
        );
        assert!(super::ForwardWanOptions::from_args(
            Some("r".into()),
            None,
            Some("secret".into()),
            false,
            false,
            15
        )
        .is_err());
        assert!(super::ForwardWanOptions::from_args(
            None,
            Some("wss://example/ws".into()),
            Some("secret".into()),
            false,
            false,
            15
        )
        .is_err());
        // `--progressive` without `--allow-relay` must fail fast instead of being silently ignored.
        assert!(super::ForwardWanOptions::from_args(
            Some("r".into()),
            Some("wss://example/ws".into()),
            Some("secret".into()),
            false,
            true,
            20,
        )
        .is_err());
        // Empty PSK must be rejected (no hardcoded default PSK).
        assert!(super::ForwardWanOptions::from_args(
            Some("r".into()),
            Some("wss://example/ws".into()),
            Some("   ".into()),
            false,
            false,
            20,
        )
        .is_err());
        let opts = super::ForwardWanOptions::from_args(
            Some("r".into()),
            Some("wss://example/ws".into()),
            Some("secret".into()),
            false,
            false,
            20,
        )
        .unwrap()
        .expect("both present");
        let cfg = opts.to_wan_config([1u8; 32], [2u8; 32]).unwrap();
        assert!(!cfg.relay.allow_relay, "relay must stay deny-by-default");
        assert!(cfg.relay.allow_wan_signaling);
        assert!(!cfg.progressive);

        let prog = super::ForwardWanOptions::from_args(
            Some("r".into()),
            Some("wss://example/ws".into()),
            Some("secret".into()),
            true,
            true,
            20,
        )
        .unwrap()
        .expect("progressive with allow_relay");
        let prog_cfg = prog.to_wan_config([1u8; 32], [2u8; 32]).unwrap();
        assert!(prog_cfg.relay.allow_relay);
        assert!(prog_cfg.progressive);
    }
}
