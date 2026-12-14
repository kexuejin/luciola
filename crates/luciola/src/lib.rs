//! # luciola
//!
//! Lightweight, resilient peer discovery & interface intelligence for the real-world LAN.

#![deny(missing_docs)]

pub use luciola_ip as ip;

pub mod errors;
pub mod link;
pub mod node;
pub mod pairing;
pub mod ports;
pub mod relay_crypto;
pub mod replay;
pub mod stun;
pub mod traversal;
pub mod trust;
pub mod wan;
pub use luciola_net as net;
pub use luciola_proto as proto;
#[cfg(feature = "transfer")]
pub use luciola_transfer as transfer;
#[cfg(feature = "transfer")]
pub mod transfer_driver;
pub use proto::{ChannelType, RelayConfig, TraversalCandidates};
pub use wan::{
    LinkMetrics, LinkMetricsTracker, LinkPathKind, MediaCipher, MediaDatagram, MediaDatagramQueue,
};

mod engine;
mod registry;

pub use engine::{DiscoveryConfig, DiscoveryEngine};
pub use registry::{PeerEvent, PeerRecord, PeerRegistry};

use thiserror::Error;

/// crate 级错误：绑定层把它映射成各自的错误回调/枚举。
#[derive(Error, Debug)]
#[non_exhaustive]
pub enum CoreError {
    /// An operating-system I/O failure.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    /// Binding the discovery listener on `port` failed.
    #[error("bind error on port {0}: {1}")]
    BindFailed(u16, std::io::Error),
}
