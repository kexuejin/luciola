//! Standalone LAN browser gateway CLI for Luciola Remote.
//!
//! Launches the single-port TLS (`7443`) WebCodecs + HID/IME + terminal server,
//! prints a one-time pairing QR code to the terminal, and enforces fail-closed
//! local `[y/N]` approval for first-time browser pairing.

use luciola_remote_web::{
    detect_lan_ipv4, generate_ephemeral_self_signed, parse_pem_cert_and_key, provision_lan_tls,
    start_web_server, AcmeProvisionConfig, DesktopHostBridge, DesktopHostConfig, LanDnsClient,
    LanDnsIdentity, WebAuthStore, WebServerConfig, LETS_ENCRYPT_PROD_DIRECTORY,
    LETS_ENCRYPT_STAGING_DIRECTORY,
};
use qrcode::render::unicode;
use qrcode::QrCode;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

struct CliArgs {
    port: u16,
    fps: u8,
    idle_mins: u64,
    domain: Option<String>,
    cert: Option<PathBuf>,
    key: Option<PathBuf>,
    lan_dns_worker: Option<String>,
    lan_dns_zone: String,
    lan_dns_slug: Option<String>,
    acme_directory: String,
    acme_email: Option<String>,
    state_dir: Option<PathBuf>,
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
            lan_dns_worker: None,
            lan_dns_zone: ".lan.diyunc.cc".to_string(),
            lan_dns_slug: None,
            acme_directory: LETS_ENCRYPT_PROD_DIRECTORY.to_string(),
            acme_email: None,
            state_dir: None,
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
            "--lan-dns-worker" => {
                cfg.lan_dns_worker = Some(args.next().ok_or("--lan-dns-worker requires a URL")?);
            }
            "--lan-dns-zone" => {
                cfg.lan_dns_zone = args.next().ok_or("--lan-dns-zone requires a suffix")?;
            }
            "--lan-dns-slug" => {
                cfg.lan_dns_slug = Some(args.next().ok_or("--lan-dns-slug requires a label")?);
            }
            "--acme-directory" => {
                cfg.acme_directory = args.next().ok_or("--acme-directory requires a URL")?;
            }
            "--acme-staging" => {
                cfg.acme_directory = LETS_ENCRYPT_STAGING_DIRECTORY.to_string();
            }
            "--acme-email" => {
                cfg.acme_email = Some(args.next().ok_or("--acme-email requires an address")?);
            }
            "--state-dir" => {
                cfg.state_dir = Some(PathBuf::from(
                    args.next().ok_or("--state-dir requires a directory path")?,
                ));
            }
            "--no-screen" => cfg.no_screen = true,
            "--view-only" => cfg.view_only = true,
            "--virtual-display" => {
                let raw = args.next().unwrap_or_else(|| "1920x1080".to_string());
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
           --lan-dns-worker <URL>       Cloudflare LAN-DNS Worker URL for zero-warning HTTPS\n\
           --lan-dns-zone <SUFFIX>      LAN-DNS zone suffix (default: .lan.diyunc.cc)\n\
           --lan-dns-slug <SLUG>        Device hostname prefix (default: local machine name)\n\
           --acme-directory <URL>       ACME v2 directory URL (default: Let's Encrypt prod)\n\
           --acme-staging               Use Let's Encrypt staging directory\n\
           --acme-email <EMAIL>         Optional ACME account contact email\n\
           --state-dir <DIR>            Directory for device key & cached ACME certs\n\
           --virtual-display <WxH>      Create macOS HiDPI virtual display (e.g. 1920x1080)\n\
           --no-screen                  Terminal-only mode (disable screen capture)\n\
           --view-only                  Disallow upgrading sessions to Interactive\n\
           -h, --help                   Show this help"
    );
}

fn default_state_dir() -> PathBuf {
    if let Ok(home) = std::env::var("HOME") {
        PathBuf::from(home).join(".luciola").join("remote-web")
    } else {
        std::env::temp_dir().join("luciola-remote-web")
    }
}

fn default_machine_slug() -> String {
    if let Ok(name) = std::env::var("HOSTNAME") {
        if !name.trim().is_empty() {
            return name;
        }
    }
    if let Ok(out) = std::process::Command::new("hostname").arg("-s").output() {
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !s.is_empty() {
                return s;
            }
        }
    }
    "host".to_string()
}

fn load_pem_tls(
    cert_path: &PathBuf,
    key_path: &PathBuf,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), String> {
    let cert_pem = std::fs::read_to_string(cert_path)
        .map_err(|e| format!("failed to read {}: {e}", cert_path.display()))?;
    let key_pem = std::fs::read_to_string(key_path)
        .map_err(|e| format!("failed to read {}: {e}", key_path.display()))?;
    parse_pem_cert_and_key(&cert_pem, &key_pem).map_err(|e| e.to_string())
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
    let mut host_label = args.domain.clone().unwrap_or_else(|| lan_ip.to_string());

    let (cert_chain, private_key, tls_mode) = match (&args.cert, &args.key, &args.lan_dns_worker) {
        (Some(c), Some(k), _) => match load_pem_tls(c, k) {
            Ok((cc, pk)) => (cc, pk, "custom PEM certificate".to_string()),
            Err(e) => {
                eprintln!("TLS load error: {e}");
                std::process::exit(1);
            }
        },
        (None, None, Some(worker_url)) => {
            let state_dir = args.state_dir.clone().unwrap_or_else(default_state_dir);
            let id_path = state_dir.join("lan_dns_identity.hex");
            let identity = match LanDnsIdentity::load_or_create(&id_path) {
                Ok(id) => id,
                Err(e) => {
                    eprintln!("LAN-DNS identity error: {e}");
                    std::process::exit(1);
                }
            };
            let client = match LanDnsClient::new(worker_url, &args.lan_dns_zone, identity) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("LAN-DNS client config error: {e}");
                    std::process::exit(1);
                }
            };
            let slug = args
                .lan_dns_slug
                .clone()
                .unwrap_or_else(default_machine_slug);
            let fqdn = match args.domain.clone() {
                Some(d) => d,
                None => match client.hostname_for_slug(&slug) {
                    Ok(h) => h,
                    Err(e) => {
                        eprintln!("LAN-DNS hostname error: {e}");
                        std::process::exit(1);
                    }
                },
            };
            let mut acme_cfg = AcmeProvisionConfig::production(state_dir);
            acme_cfg.directory_url = args.acme_directory.clone();
            acme_cfg.contact_email = args.acme_email.clone();

            println!("Provisioning LAN-DNS + ACME DNS-01 TLS for {fqdn} -> {lan_ip} ...");
            match provision_lan_tls(&client, &fqdn, lan_ip, &acme_cfg).await {
                Ok(prov) => {
                    host_label = prov.hostname;
                    let label = if prov.from_cache {
                        format!(
                            "ACME DNS-01 trusted certificate (cached at {})",
                            prov.cert_path.display()
                        )
                    } else {
                        format!(
                            "ACME DNS-01 trusted certificate (freshly issued -> {})",
                            prov.cert_path.display()
                        )
                    };
                    (prov.cert_chain, prov.private_key, label)
                }
                Err(e) => {
                    eprintln!("LAN-DNS / ACME provisioning failed: {e}");
                    std::process::exit(1);
                }
            }
        }
        (None, None, None) => match generate_ephemeral_self_signed(&host_label, lan_ip) {
            Ok((cc, pk)) => (
                cc,
                pk,
                "ephemeral self-signed (accept browser cert once)".to_string(),
            ),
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

    let state_dir = args.state_dir.clone().unwrap_or_else(default_state_dir);
    let trusted_path = state_dir.join("trusted_browsers.json");
    let auth = match WebAuthStore::with_persistence(&trusted_path) {
        Ok(store) => Arc::new(store),
        Err(e) => {
            eprintln!("warning: failed to load {}: {e}; starting empty", trusted_path.display());
            Arc::new(WebAuthStore::new())
        }
    };
    let trusted_count = auth.list_trusted().len();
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

    let url = format!(
        "https://{}:{}/#pair={pair_token}",
        host_label,
        handle.local_addr.port()
    );
    println!("\n=== Luciola Remote Web Host ===");
    println!("URL:         {url}");
    println!("TLS:         {tls_mode}");
    println!("Trusted:     {trusted_count} paired browser(s) ({})", trusted_path.display());
    println!("Permissions: ScreenRecording={} | Accessibility={}", screen_ok, hid_ok);
    println!(
        "Policy:      Fail-Closed ([y/N] local approval, starts ViewOnly, {}m idle shutdown)",
        args.idle_mins.max(1)
    );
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
