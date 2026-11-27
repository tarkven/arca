//! Application state and session management with strict zeroization on drop.

use std::path::PathBuf;
use std::sync::atomic::AtomicU64;
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use vault_core::model::document::VaultDocument;
use vault_core::pairing::PairingKeypair;
use vault_format::UnlockedVault;

/// Pending browser extension pairing request awaiting user confirmation.
pub struct PendingPairing {
    pub client_id: String,
    pub client_name: String,
    pub public_key: [u8; 32],
    pub shared_secret: [u8; 32],
    pub desktop_public_key: [u8; 32],
    pub sas_code: String,
    pub response_tx: Sender<bool>,
}

/// In-memory state of the RAM-only OpenSSH agent daemon.
pub struct SshAgentState {
    pub is_running: bool,
    pub stop_tx: Option<Sender<()>>,
    pub pipe_or_socket: String,
    pub key_count: usize,
}

/// An active unlocked session holding the decrypted document and container.
pub struct UnlockedSession {
    /// Active unlocked vault handle (holds VEK with ZeroizeOnDrop).
    pub unlocked: UnlockedVault,
    /// Current container file byte buffer.
    pub container_bytes: Vec<u8>,
    /// Decrypted in-memory CBOR vault document.
    pub document: VaultDocument,
    /// Path on disk to the active `.vlt` file.
    pub vault_path: PathBuf,
    /// Timestamp of the last user interaction.
    pub last_activity: Instant,
    /// Configured auto-lock duration.
    pub auto_lock_duration: Duration,
    /// Whether any changes have been made that need saving.
    pub is_dirty: bool,
}

impl Drop for UnlockedSession {
    fn drop(&mut self) {
        // Rust RAII ensures UnlockedVault's VEK and VaultDocument's secrets
        // execute their ZeroizeOnDrop implementations automatically when dropped.
    }
}

impl UnlockedSession {
    /// Creates a new unlocked session.
    pub fn new(
        unlocked: UnlockedVault,
        container_bytes: Vec<u8>,
        document: VaultDocument,
        vault_path: PathBuf,
        auto_lock_duration: Duration,
    ) -> Self {
        Self {
            unlocked,
            container_bytes,
            document,
            vault_path,
            last_activity: Instant::now(),
            auto_lock_duration,
            is_dirty: false,
        }
    }

    /// Touches the activity timestamp to keep the session alive.
    pub fn touch(&mut self) {
        self.last_activity = Instant::now();
    }

    /// Checks if the session has exceeded its idle timeout.
    pub fn is_expired(&self) -> bool {
        self.last_activity.elapsed() >= self.auto_lock_duration
    }
}

/// Global shared application state.
#[derive(Clone)]
pub struct AppState {
    /// Active unlocked session, protected by a Mutex. None means locked.
    pub session: Arc<Mutex<Option<UnlockedSession>>>,
    /// Global counter for clipboard clear operations.
    pub clipboard_op_id: Arc<AtomicU64>,
    /// Path to portable settings file (`arca.settings.json`).
    pub settings_path: PathBuf,
    /// Pending browser pairing request.
    pub pending_pairing: Arc<Mutex<Option<PendingPairing>>>,
    /// Local desktop X25519 pairing keypair.
    pub desktop_keypair: Arc<Mutex<PairingKeypair>>,
    /// In-memory OpenSSH agent daemon state.
    pub ssh_agent: Arc<Mutex<SshAgentState>>,
}

impl AppState {
    /// Initializes application state.
    pub fn new() -> Self {
        let exe_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .unwrap_or_else(|| PathBuf::from("."));
        let settings_path = exe_dir.join("arca.settings.json");

        #[cfg(windows)]
        let pipe_or_socket = {
            let user = std::env::var("USERNAME").unwrap_or_else(|_| "user".to_string());
            let hash = blake3::hash(user.as_bytes()).to_hex()[..8].to_string();
            format!(r"\\.\pipe\arca-ssh-agent-{hash}")
        };

        #[cfg(not(windows))]
        let pipe_or_socket = {
            let runtime_dir =
                std::env::var("XDG_RUNTIME_DIR").unwrap_or_else(|_| "/tmp".to_string());
            format!("{runtime_dir}/arca-ssh-agent.sock")
        };

        Self {
            session: Arc::new(Mutex::new(None)),
            clipboard_op_id: Arc::new(AtomicU64::new(0)),
            settings_path,
            pending_pairing: Arc::new(Mutex::new(None)),
            desktop_keypair: Arc::new(Mutex::new(PairingKeypair::generate())),
            ssh_agent: Arc::new(Mutex::new(SshAgentState {
                is_running: false,
                stop_tx: None,
                pipe_or_socket,
                key_count: 0,
            })),
        }
    }

    /// Locks the vault and explicitly drops the session, zeroizing all sensitive data in memory.
    /// Also stops the SSH agent daemon and wipes all keys in RAM.
    pub fn lock(&self) {
        let mut guard = self.session.lock().unwrap_or_else(|p| p.into_inner());
        *guard = None;

        if let Ok(mut agent_guard) = self.ssh_agent.lock() {
            if let Some(tx) = agent_guard.stop_tx.take() {
                let _ = tx.send(());
                #[cfg(windows)]
                {
                    let _ = std::fs::OpenOptions::new()
                        .read(true)
                        .write(true)
                        .open(&agent_guard.pipe_or_socket);
                }
                #[cfg(not(windows))]
                {
                    let _ = std::os::unix::net::UnixStream::connect(&agent_guard.pipe_or_socket);
                }
            }
            agent_guard.is_running = false;
            agent_guard.key_count = 0;
        }
    }

    /// Returns true if a session is currently unlocked and not expired.
    pub fn is_unlocked(&self) -> bool {
        let mut guard = self.session.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(session) = guard.as_mut() {
            if session.is_expired() {
                *guard = None;

                if let Ok(mut agent_guard) = self.ssh_agent.lock() {
                    if let Some(tx) = agent_guard.stop_tx.take() {
                        let _ = tx.send(());
                        #[cfg(windows)]
                        {
                            let _ = std::fs::OpenOptions::new()
                                .read(true)
                                .write(true)
                                .open(&agent_guard.pipe_or_socket);
                        }
                        #[cfg(not(windows))]
                        {
                            let _ = std::os::unix::net::UnixStream::connect(
                                &agent_guard.pipe_or_socket,
                            );
                        }
                    }
                    agent_guard.is_running = false;
                    agent_guard.key_count = 0;
                }

                false
            } else {
                true
            }
        } else {
            false
        }
    }
}

impl Default for AppState {
    fn default() -> Self {
        Self::new()
    }
}
