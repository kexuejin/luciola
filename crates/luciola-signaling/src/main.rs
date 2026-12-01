//! Standalone CLI binary for the self-hostable Luciola WAN signaling/relay server.

use std::net::SocketAddr;

use clap::Parser;
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(
    name = "luciola-signaling",
    about = "Self-hostable Luciola WAN rendezvous signaling & encrypted relay server"
)]
struct Args {
    /// Listen address (host:port; falls back to LUCIOLA_SIGNALING_BIND or 0.0.0.0:8787)
    #[arg(long)]
    bind: Option<SocketAddr>,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let args = Args::parse();
    let bind: SocketAddr = match args.bind {
        Some(addr) => addr,
        None => std::env::var("LUCIOLA_SIGNALING_BIND")
            .unwrap_or_else(|_| "0.0.0.0:8787".to_string())
            .parse()?,
    };
    let server = luciola_signaling::start_server(bind).await?;
    tracing::info!(addr = %server.local_addr(), "luciola-signaling listening (/ws, /health)");

    tokio::signal::ctrl_c().await?;
    tracing::info!("shutting down luciola-signaling");
    server.shutdown().await;
    Ok(())
}
