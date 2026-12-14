//! Cross-platform PTY host and client engine with multi-session support,
//! live window resize, and strict session-bound disconnect grace-period cleanup.
//!
//! When the underlying Luciola session drops, active PTY children survive for
//! `disconnect_grace` (default 60 seconds, configurable) to allow seamless
//! reconnection. If the controller does not reconnect before the deadline,
//! the reaper sends `SIGHUP` / `Terminate` and reaps every child process so no
//! background zombie shell can leak.

#![deny(missing_docs)]

use luciola_remote_proto::{decode_pty, encode_pty, PtyMessage};
use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

/// Default grace period before reaping orphaned PTY shells after disconnect (60s).
pub const DEFAULT_DISCONNECT_GRACE: Duration = Duration::from_secs(60);

/// Maximum allowed wire payload size for one framed PTY message (1 MiB).
pub const MAX_PTY_FRAME_BYTES: usize = 1024 * 1024;

/// PTY host/client errors.
#[derive(Debug, Error)]
pub enum PtyError {
    /// Failed to spawn or interact with the OS PTY.
    #[error("pty backend error: {0}")]
    Backend(String),
    /// Requested session ID does not exist.
    #[error("unknown pty session {0}")]
    UnknownSession(u32),
    /// Wire framing or I/O error.
    #[error("io error: {0}")]
    Io(#[from] io::Error),
    /// Protocol decode error.
    #[error("protocol error: {0}")]
    Proto(#[from] luciola_remote_proto::ProtoError),
}

/// Configuration for spawning one PTY shell session.
#[derive(Debug, Clone)]
pub struct PtySpawnConfig {
    /// Initial terminal columns.
    pub cols: u16,
    /// Initial terminal rows.
    pub rows: u16,
    /// Optional explicit shell executable (defaults to `$SHELL` on Unix, PowerShell/cmd on Windows).
    pub shell: Option<String>,
    /// Optional initial working directory.
    pub cwd: Option<String>,
}

impl Default for PtySpawnConfig {
    fn default() -> Self {
        Self {
            cols: 80,
            rows: 24,
            shell: None,
            cwd: None,
        }
    }
}

/// Resolve the user's default login shell path for the current platform.
pub fn default_login_shell() -> String {
    #[cfg(windows)]
    {
        std::env::var("COMSPEC").unwrap_or_else(|_| "powershell.exe".to_string())
    }
    #[cfg(not(windows))]
    {
        std::env::var("SHELL").unwrap_or_else(|_| "/bin/sh".to_string())
    }
}

/// Handle to one live OS (or mock) PTY child process.
pub trait PtyProcess: Send + Sync {
    /// Write stdin bytes to the PTY master.
    fn write_input(&self, data: &[u8]) -> Result<(), PtyError>;
    /// Resize the PTY window (`cols x rows`).
    fn resize(&self, cols: u16, rows: u16) -> Result<(), PtyError>;
    /// Deliver a POSIX signal (`1`=SIGHUP, `2`=SIGINT, `15`=SIGTERM) or terminate the child.
    fn signal(&self, sig: u8) -> Result<(), PtyError>;
    /// Forcefully terminate and reap the child process (idempotent).
    fn terminate(&self);
    /// True once the child process has been terminated or exited.
    fn is_terminated(&self) -> bool;
}

/// Factory for spawning PTY child processes (real `portable-pty` or test double).
pub trait PtyBackend: Send + Sync {
    /// Spawn a new PTY process and return `(handle, stdout_receiver)`.
    fn spawn(
        &self,
        cfg: &PtySpawnConfig,
    ) -> Result<(Arc<dyn PtyProcess>, mpsc::Receiver<Vec<u8>>), PtyError>;
}

/// Native cross-platform PTY backend powered by `portable-pty` (macOS/Linux/Windows ConPTY).
#[cfg(feature = "native-pty")]
pub struct PortablePtyBackend;

#[cfg(feature = "native-pty")]
struct PortablePtyHandle {
    master: Mutex<Box<dyn portable_pty::MasterPty + Send>>,
    writer: Mutex<Box<dyn io::Write + Send>>,
    child: Mutex<Box<dyn portable_pty::Child + Send + Sync>>,
    terminated: AtomicBool,
}

#[cfg(feature = "native-pty")]
impl PtyProcess for PortablePtyHandle {
    fn write_input(&self, data: &[u8]) -> Result<(), PtyError> {
        let mut w = self.writer.lock().unwrap();
        w.write_all(data)
            .and_then(|_| w.flush())
            .map_err(|e| PtyError::Backend(e.to_string()))
    }

    fn resize(&self, cols: u16, rows: u16) -> Result<(), PtyError> {
        let m = self.master.lock().unwrap();
        m.resize(portable_pty::PtySize {
            rows,
            cols,
            pixel_width: 0,
            pixel_height: 0,
        })
        .map_err(|e| PtyError::Backend(e.to_string()))
    }

    fn signal(&self, sig: u8) -> Result<(), PtyError> {
        if sig == 0 || sig == 1 || sig == 15 {
            self.terminate();
            return Ok(());
        }
        // Ctrl-C / SIGINT forwarded as ETX byte over PTY line discipline.
        if sig == 2 {
            return self.write_input(&[0x03]);
        }
        Ok(())
    }

    fn terminate(&self) {
        if self.terminated.swap(true, Ordering::SeqCst) {
            return;
        }
        if let Ok(mut child) = self.child.lock() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    fn is_terminated(&self) -> bool {
        self.terminated.load(Ordering::SeqCst)
    }
}

#[cfg(feature = "native-pty")]
impl PtyBackend for PortablePtyBackend {
    fn spawn(
        &self,
        cfg: &PtySpawnConfig,
    ) -> Result<(Arc<dyn PtyProcess>, mpsc::Receiver<Vec<u8>>), PtyError> {
        let pty_system = portable_pty::native_pty_system();
        let pair = pty_system
            .openpty(portable_pty::PtySize {
                rows: cfg.rows.max(1),
                cols: cfg.cols.max(1),
                pixel_width: 0,
                pixel_height: 0,
            })
            .map_err(|e| PtyError::Backend(e.to_string()))?;

        let shell = cfg.shell.clone().unwrap_or_else(default_login_shell);
        let mut cmd = portable_pty::CommandBuilder::new(shell);
        if let Some(cwd) = &cfg.cwd {
            cmd.cwd(cwd);
        }
        cmd.env("TERM", "xterm-256color");

        let child = pair
            .slave
            .spawn_command(cmd)
            .map_err(|e| PtyError::Backend(e.to_string()))?;
        drop(pair.slave);

        let mut reader = pair
            .master
            .try_clone_reader()
            .map_err(|e| PtyError::Backend(e.to_string()))?;
        let writer = pair
            .master
            .take_writer()
            .map_err(|e| PtyError::Backend(e.to_string()))?;

        let (tx, rx) = mpsc::channel::<Vec<u8>>(128);
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if tx.blocking_send(buf[..n].to_vec()).is_err() {
                            break;
                        }
                    }
                }
            }
        });

        let handle = Arc::new(PortablePtyHandle {
            master: Mutex::new(pair.master),
            writer: Mutex::new(writer),
            child: Mutex::new(child),
            terminated: AtomicBool::new(false),
        });
        Ok((handle, rx))
    }
}

struct ManagedSession {
    process: Arc<dyn PtyProcess>,
    disconnected_at: Option<Instant>,
}

/// Multi-session PTY host manager with automatic disconnect grace-period reaping.
pub struct PtyHostManager {
    backend: Arc<dyn PtyBackend>,
    disconnect_grace: Duration,
    next_id: AtomicU32,
    sessions: Mutex<HashMap<u32, ManagedSession>>,
}

impl PtyHostManager {
    /// Create a PTY manager with explicit backend and disconnect grace duration.
    pub fn new(backend: Arc<dyn PtyBackend>, disconnect_grace: Duration) -> Self {
        Self {
            backend,
            disconnect_grace,
            next_id: AtomicU32::new(1),
            sessions: Mutex::new(HashMap::new()),
        }
    }

    /// Open a new PTY session and return `(session_id, stdout_rx)`.
    pub fn open_session(
        &self,
        cfg: &PtySpawnConfig,
    ) -> Result<(u32, mpsc::Receiver<Vec<u8>>), PtyError> {
        let (process, rx) = self.backend.spawn(cfg)?;
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        self.sessions.lock().unwrap().insert(
            id,
            ManagedSession {
                process,
                disconnected_at: None,
            },
        );
        Ok((id, rx))
    }

    /// Dispatch one inbound [`PtyMessage`] from the controller.
    pub fn handle_message(&self, msg: &PtyMessage) -> Result<(), PtyError> {
        match msg {
            PtyMessage::Data { session_id, bytes } => {
                let proc = self.get_process(*session_id)?;
                proc.write_input(bytes)
            }
            PtyMessage::Resize {
                session_id,
                cols,
                rows,
            } => {
                let proc = self.get_process(*session_id)?;
                proc.resize(*cols, *rows)
            }
            PtyMessage::Signal { session_id, signal } => {
                let proc = self.get_process(*session_id)?;
                let res = proc.signal(*signal);
                if *signal == 0 || *signal == 1 || *signal == 15 {
                    self.sessions.lock().unwrap().remove(session_id);
                }
                res
            }
        }
    }

    /// Mark all active sessions as disconnected (starts the grace-period timer).
    pub fn on_transport_disconnected(&self) {
        let now = Instant::now();
        let mut sessions = self.sessions.lock().unwrap();
        for s in sessions.values_mut() {
            if s.disconnected_at.is_none() {
                s.disconnected_at = Some(now);
            }
        }
    }

    /// Clear disconnect timers when the controller reconnects within the grace period.
    pub fn on_transport_reconnected(&self) {
        let mut sessions = self.sessions.lock().unwrap();
        for s in sessions.values_mut() {
            s.disconnected_at = None;
        }
    }

    /// Reap every session whose disconnect grace period has elapsed.
    /// Returns the list of reaped session IDs.
    pub fn reap_expired(&self) -> Vec<u32> {
        let now = Instant::now();
        let mut reaped = Vec::new();
        let mut sessions = self.sessions.lock().unwrap();
        sessions.retain(|id, s| {
            let expired = s
                .disconnected_at
                .is_some_and(|t| now.saturating_duration_since(t) >= self.disconnect_grace);
            if expired {
                s.process.terminate();
                reaped.push(*id);
                false
            } else {
                true
            }
        });
        reaped
    }

    /// Immediately terminate and reap all managed PTY sessions (e.g., on host disable/shutdown).
    pub fn terminate_all(&self) {
        let mut sessions = self.sessions.lock().unwrap();
        for (_, s) in sessions.drain() {
            s.process.terminate();
        }
    }

    /// Number of currently active PTY sessions.
    pub fn active_count(&self) -> usize {
        self.sessions.lock().unwrap().len()
    }

    fn get_process(&self, session_id: u32) -> Result<Arc<dyn PtyProcess>, PtyError> {
        self.sessions
            .lock()
            .unwrap()
            .get(&session_id)
            .map(|s| s.process.clone())
            .ok_or(PtyError::UnknownSession(session_id))
    }
}

/// Write one framed [`PtyMessage`] to an async stream (e.g., `MuxStream` on P1).
pub async fn write_pty_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    msg: &PtyMessage,
) -> Result<(), PtyError> {
    let encoded = encode_pty(msg);
    writer.write_all(&encoded).await?;
    writer.flush().await?;
    Ok(())
}

/// Read one framed [`PtyMessage`] from an async stream; returns `Ok(None)` on clean EOF.
pub async fn read_pty_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Option<PtyMessage>, PtyError> {
    let mut header = [0u8; 9];
    match reader.read_exact(&mut header).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(PtyError::Io(e)),
    }
    let payload_len = u32::from_be_bytes([header[5], header[6], header[7], header[8]]) as usize;
    if payload_len > MAX_PTY_FRAME_BYTES {
        return Err(PtyError::Proto(luciola_remote_proto::ProtoError::Malformed(
            format!("pty frame payload {payload_len} exceeds limit {MAX_PTY_FRAME_BYTES}"),
        )));
    }
    let mut frame = Vec::with_capacity(9 + payload_len);
    frame.extend_from_slice(&header);
    frame.resize(9 + payload_len, 0);
    reader.read_exact(&mut frame[9..]).await?;
    Ok(Some(decode_pty(&frame)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockPtyProcess {
        writes: Mutex<Vec<Vec<u8>>>,
        resizes: Mutex<Vec<(u16, u16)>>,
        terminated: AtomicBool,
    }

    impl PtyProcess for MockPtyProcess {
        fn write_input(&self, data: &[u8]) -> Result<(), PtyError> {
            self.writes.lock().unwrap().push(data.to_vec());
            Ok(())
        }
        fn resize(&self, cols: u16, rows: u16) -> Result<(), PtyError> {
            self.resizes.lock().unwrap().push((cols, rows));
            Ok(())
        }
        fn signal(&self, sig: u8) -> Result<(), PtyError> {
            if sig == 0 || sig == 1 || sig == 15 {
                self.terminate();
            }
            Ok(())
        }
        fn terminate(&self) {
            self.terminated.store(true, Ordering::SeqCst);
        }
        fn is_terminated(&self) -> bool {
            self.terminated.load(Ordering::SeqCst)
        }
    }

    struct MockBackend {
        last: Mutex<Option<Arc<MockPtyProcess>>>,
    }

    impl PtyBackend for MockBackend {
        fn spawn(
            &self,
            _cfg: &PtySpawnConfig,
        ) -> Result<(Arc<dyn PtyProcess>, mpsc::Receiver<Vec<u8>>), PtyError> {
            let p = Arc::new(MockPtyProcess {
                writes: Mutex::new(Vec::new()),
                resizes: Mutex::new(Vec::new()),
                terminated: AtomicBool::new(false),
            });
            *self.last.lock().unwrap() = Some(p.clone());
            let (_tx, rx) = mpsc::channel(8);
            Ok((p, rx))
        }
    }

    #[test]
    fn pty_manager_handles_resize_and_reaps_after_grace_period() {
        let backend = Arc::new(MockBackend {
            last: Mutex::new(None),
        });
        let mgr = PtyHostManager::new(backend.clone(), Duration::from_millis(20));
        let (sid, _rx) = mgr.open_session(&PtySpawnConfig::default()).unwrap();
        let proc = backend.last.lock().unwrap().clone().unwrap();

        mgr.handle_message(&PtyMessage::Resize {
            session_id: sid,
            cols: 132,
            rows: 43,
        })
        .unwrap();
        assert_eq!(*proc.resizes.lock().unwrap(), vec![(132, 43)]);

        mgr.on_transport_disconnected();
        assert_eq!(mgr.reap_expired(), Vec::<u32>::new());
        std::thread::sleep(Duration::from_millis(30));
        assert_eq!(mgr.reap_expired(), vec![sid]);
        assert!(proc.is_terminated());
        assert_eq!(mgr.active_count(), 0);
    }
}
