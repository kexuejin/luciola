//! Standalone LAN browser gateway CLI for Luciola Remote.
//!
//! Launches the single-port TLS (`7443`) WebCodecs + HID/IME + terminal server,
//! prints a one-time pairing QR code to the terminal, and enforces fail-closed
//! local `[y/N]` approval for first-time browser pairing.

use luciola_remote_web::{
    start_web_server, DesktopHostBridge, DesktopHostConfig, WebAuthStore, WebServerConfig,
};
use network_interface::{Addr, NetworkInterface, NetworkInterfaceConfig};
use qrcode::render::unicode;
use qrcode::QrCode;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

struct CliArgs {
    port: u16,
    fps: u8,
    idle_mins: u64,
    domain: Option<String>,
    cert: Option<PathBuf>,
    key: Option<PathBuf>,
    no_screen: bool,
    view_only: bool,
    virtual_display: Option<(u32, u32)>,
}

impl Default for CliArgs {
    fn default() -> Self {
        Self {
            port: 7443,
            fps: 30,
            idle_mins: 15,
            domain: None,
            cert: None,
            key: None,
            no_screen: false,
            view_only: false,
            virtual_display: None,
        }
    }
}

fn parse_args() -> Result<CliArgs, String> {
    let mut cfg = CliArgs::default();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print_usage();
                std::process::exit(0);
            }
            "--port" => {
                let v = args.next().ok_or("--port requires a value")?;
                cfg.port = v.parse().map_err(|_| format!("invalid port: {v}"))?;
            }
            "--fps" => {
                let v = args.next().ok_or("--fps requires a value")?;
                let fps: u8 = v.parse().map_err(|_| format!("invalid fps: {v}"))?;
                cfg.fps = fps.clamp(1, 60);
            }
            "--idle-mins" => {
                let v = args.next().ok_or("--idle-mins requires a value")?;
                cfg.idle_mins = v.parse().map_err(|_| format!("invalid idle-mins: {v}"))?;
            }
            "--domain" => {
                cfg.domain = Some(args.next().ok_or("--domain requires a hostname")?);
            }
            "--cert" => {
                cfg.cert = Some(PathBuf::from(
                    args.next().ok_or("--cert requires a file path")?,
                ));
            }
            "--key" => {
                cfg.key = Some(PathBuf::from(
                    args.next().ok_or("--key requires a file path")?,
                ));
            }
            "--no-screen" => cfg.no_screen = true,
            "--view-only" => cfg.view_only = true,
            "--virtual-display" => {
                let raw = args
                    .next()
                    .unwrap_or_else(|| "1920x1080".to_string());
                let (w, h) = raw
                    .split_once('x')
                    .ok_or_else(|| format!("expected WxH for --virtual-display, got {raw}"))?;
                let pw: u32 = w.parse().map_err(|_| format!("invalid width: {w}"))?;
                let ph: u32 = h.parse().map_err(|_| format!("invalid height: {h}"))?;
                cfg.virtual_display = Some((pw, ph));
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    Ok(cfg)
}

fn print_usage() {
    println!(
        "luciola-remote-web — Single-port TLS WebCodecs + Terminal LAN Host\n\n\
         USAGE:\n  luciola-remote-web [OPTIONS]\n\n\
         OPTIONS:\n\
           --port <PORT>                Listen port (default: 7443)\n\
           --fps <1..60>                Capture frame rate (default: 30)\n\
           --idle-mins <MINS>           Auto-shutdown after idle minutes (default: 15)\n\
           --domain <HOST>              Public/LAN hostname for QR URL and TLS SAN\n\
           --cert <PEM>                 TLS certificate chain PEM file\n\
           --key <PEM>                  TLS private key PEM file (PKCS#8)\n\
           --virtual-display <WxH>      Create macOS HiDPI virtual display (e.g. 1920x1080)\n\
           --no-screen                  Terminal-only mode (disable screen capture)\n\
           --view-only                  Disallow upgrading sessions to Interactive\n\
           -h, --help                   Show this help"
    );
}

fn detect_lan_ipv4() -> Ipv4Addr {
    if let Ok(ifaces) = NetworkInterface::show() {
        for iface in ifaces {
            for addr in iface.addr {
                if let Addr::V4(v4) = addr {
                    let ip = v4.ip;
                    if !ip.is_loopback() && !ip.is_link_local() && !ip.is_unspecified() {
                        return ip;
                    }
                }
            }
        }
    }
    Ipv4Addr::LOCALHOST
}

fn decode_b64_std(input: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buf = 0u32;
    let mut bits = 0u8;
    for b in input.bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'=' {
            break;
        }
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return Err(format!("invalid base64 byte: {b}")),
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    Ok(out)
}

fn parse_pem_blocks(pem: &str) -> Result<Vec<(String, Vec<u8>)>, String> {
    let mut blocks = Vec::new();
    let mut current_label: Option<String> = None;
    let mut b64 = String::new();
    for line in pem.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("-----BEGIN ") {
            if let Some(label) = rest.strip_suffix("-----") {
                current_label = Some(label.to_string());
                b64.clear();
                continue;
            }
        }
        if let Some(rest) = trimmed.strip_prefix("-----END ") {
            if rest.ends_with("-----") {
                if let Some(label) = current_label.take() {
                    blocks.push((label, decode_b64_std(&b64)?));
                    b64.clear();
                }
                continue;
            }
        }
        if current_label.is_some() {
            b64.push_str(trimmed);
        }
    }
    Ok(blocks)
}

fn load_pem_tls(
    cert_path: &PathBuf,
    key_path: &PathBuf,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), String> {
    let cert_pem = std::fs::read_to_string(cert_path)
        .map_err(|e| format!("failed to read {}: {e}", cert_path.display()))?;
    let key_pem = std::fs::read_to_string(key_path)
        .map_err(|e| format!("failed to read {}: {e}", key_path.display()))?;

    let certs: Vec<CertificateDer<'static>> = parse_pem_blocks(&cert_pem)?
        .into_iter()
        .filter(|(label, _)| label.contains("CERTIFICATE"))
        .map(|(_, der)| CertificateDer::from(der))
        .collect();
    if certs.is_empty() {
        return Err("no CERTIFICATE block found in --cert PEM".into());
    }

    let key = parse_pem_blocks(&key_pem)?
        .into_iter()
        .find_map(|(label, der)| {
            if label.contains("PRIVATE KEY") {
                Some(PrivateKeyDer::Pkcs8(der.into()))
            } else {
                None
            }
        })
        .ok_or_else(|| "no PRIVATE KEY block found in --key PEM".to_string())?;

    Ok((certs, key))
}

fn generate_ephemeral_self_signed(
    host_label: &str,
    lan_ip: Ipv4Addr,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), String> {
    let dir = std::env::temp_dir().join(format!(
        "luciola_remote_web_{}_{}",
        std::process::id(),
        rand::random::<u32>()
    ));
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let key_pem = dir.join("key.pem");
    let cert_pem = dir.join("cert.pem");
    let key_der = dir.join("key.der");
    let cert_der = dir.join("cert.der");

    let san = format!("subjectAltName=DNS:{host_label},DNS:localhost,IP:{lan_ip},IP:127.0.0.1");
    let status = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            key_pem.to_str().unwrap_or_default(),
            "-out",
            cert_pem.to_str().unwrap_or_default(),
            "-days",
            "1",
            "-subj",
            &format!("/CN={host_label}"),
            "-addext",
            &san,
        ])
        .status()
        .map_err(|e| format!("failed to invoke openssl: {e}"))?;
    if !status.success() {
        let _ = std::fs::remove_dir_all(&dir);
        return Err("openssl req exited with non-zero status".into());
    }

    let ok_cert = Command::new("openssl")
        .args([
            "x509",
            "-in",
            cert_pem.to_str().unwrap_or_default(),
            "-outform",
            "DER",
            "-out",
            cert_der.to_str().unwrap_or_default(),
        ])
        .status()
        .map_err(|e| e.to_string())?
        .success();
    let ok_key = Command::new("openssl")
        .args([
            "pkcs8",
            "-topk8",
            "-nocrypt",
            "-in",
            key_pem.to_str().unwrap_or_default(),
            "-outform",
            "DER",
            "-out",
            key_der.to_str().unwrap_or_default(),
        ])
        .status()
        .map_err(|e| e.to_string())?
        .success();

    let result = if ok_cert && ok_key {
        let c = std::fs::read(&cert_der).map_err(|e| e.to_string())?;
        let k = std::fs::read(&key_der).map_err(|e| e.to_string())?;
        Ok((vec![CertificateDer::from(c)], PrivateKeyDer::Pkcs8(k.into())))
    } else {
        Err("openssl DER conversion failed".into())
    };
    let _ = std::fs::remove_dir_all(&dir);
    result
}

fn print_qr(url: &str) {
    if let Ok(code) = QrCode::new(url.as_bytes()) {
        let rendered = code
            .render::<unicode::Dense1x2>()
            .dark_color(unicode::Dense1x2::Light)
            .light_color(unicode::Dense1x2::Dark)
            .build();
        println!("\n{rendered}\n");
    }
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: {e}\nRun with --help for usage.");
            std::process::exit(2);
        }
    };

    let lan_ip = detect_lan_ipv4();
    let host_label = args
        .domain
        .clone()
        .unwrap_or_else(|| lan_ip.to_string());

    let (cert_chain, private_key, self_signed) = match (&args.cert, &args.key) {
        (Some(c), Some(k)) => match load_pem_tls(c, k) {
            Ok((cc, pk)) => (cc, pk, false),
            Err(e) => {
                eprintln!("TLS load error: {e}");
                std::process::exit(1);
            }
        },
        (None, None) => match generate_ephemeral_self_signed(&host_label, lan_ip) {
            Ok((cc, pk)) => (cc, pk, true),
            Err(e) => {
                eprintln!("TLS self-signed cert error: {e}");
                std::process::exit(1);
            }
        },
        _ => {
            eprintln!("error: --cert and --key must be provided together");
            std::process::exit(2);
        }
    };

    #[cfg(target_os = "macos")]
    let _virtual_display_guard = if let Some((w, h)) = args.virtual_display {
        let spec = luciola_remote_screen::VirtualDisplaySpec {
            name: "Luciola Remote Display".into(),
            logical_width: w,
            logical_height: h,
            refresh_hz: 60.0,
            hi_dpi: true,
        };
        match luciola_remote_screen::MacOsVirtualDisplay::create(&spec) {
            Ok(vd) => {
                println!(
                    "Virtual display active: ID={} ({}x{} HiDPI)",
                    vd.display_id(),
                    w,
                    h
                );
                Some(vd)
            }
            Err(e) => {
                eprintln!("warning: virtual display creation failed: {e}");
                None
            }
        }
    } else {
        None
    };

    #[cfg(target_os = "macos")]
    let preferred_display_id = _virtual_display_guard.as_ref().map(|vd| vd.display_id());
    #[cfg(not(target_os = "macos"))]
    let preferred_display_id = None;

    let bridge = DesktopHostBridge::new(DesktopHostConfig {
        target_fps: args.fps,
        preferred_display_id,
        allow_interactive: !args.view_only,
        no_screen: args.no_screen,
    });

    #[cfg(target_os = "macos")]
    let screen_ok = luciola_remote_screen::has_screen_recording_permission();
    #[cfg(not(target_os = "macos"))]
    let screen_ok = false;
    let hid_ok = bridge.hid_permission_granted();

    let auth = Arc::new(WebAuthStore::new());
    let pair_token = auth.issue_pair_token(Duration::from_secs(600));

    let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), args.port);
    let bridge_for_cb = bridge.clone();
    let handle = match start_web_server(
        WebServerConfig {
            bind_addr,
            cert_chain,
            private_key,
            idle_timeout: Duration::from_secs(args.idle_mins.max(1) * 60),
        },
        auth,
        bridge.clone(),
        move |channels| {
            bridge_for_cb.attach_session(channels);
        },
    )
    .await
    {
        Ok(h) => h,
        Err(e) => {
            eprintln!("failed to start server: {e}");
            std::process::exit(1);
        }
    };

    let url = format!("https://{}:{}/#pair={pair_token}", host_label, handle.local_addr.port());
    println!("\n=== Luciola Remote Web Host ===");
    println!("URL:         {url}");
    println!("TLS:         {}", if self_signed { "ephemeral self-signed (accept browser cert once)" } else { "custom PEM certificate" });
    println!("Permissions: ScreenRecording={} | Accessibility={}", screen_ok, hid_ok);
    println!("Policy:      Fail-Closed ([y/N] local approval, starts ViewOnly, {}m idle shutdown)", args.idle_mins.max(1));
    print_qr(&url);
    println!("Press Ctrl+C to stop.");

    let shutdown_tx = handle.shutdown_trigger();
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {
            println!("\nShutting down...");
            let _ = shutdown_tx.send(true);
            bridge.terminate_all_pty();
        }
        _ = handle.wait() => {
            println!("\nIdle timeout reached; server stopped.");
            bridge.terminate_all_pty();
        }
    }
}
