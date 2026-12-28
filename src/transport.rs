//! The transport abstraction.
//!
//! The escape mechanisms are pure data transformations, but *executing* them
//! requires talking to a daemon. This trait lets the same logic drive either:
//!
//! * a **wireless AFC/lockdown** path (Mac-side, over usbmuxd/TCP), or
//! * an **on-device XPC** path (inside a sandboxed app, dialling
//!   `com.apple.siri.VoiceShortcuts.xpc`).
//!
//! Implement [`Transport`] for each backend; the [`Escaper`](crate::escape::Escaper)
//! is backend-agnostic.

use anyhow::Result;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::bookmark::FileProviderId;

/// Errors that can occur while driving a transport.
#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    /// The daemon refused the request.
    #[error("daemon refused: {0}")]
    Refused(String),
    /// The request timed out.
    #[error("timeout after {0}ms")]
    Timeout(u64),
    /// The connection dropped.
    #[error("connection dropped")]
    Dropped,
    /// Any other failure.
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

/// The result of resolving a forged bookmark.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolveResult {
    /// The resolved filesystem path handed back by the daemon.
    pub resolved_path: String,
    /// The raw URL string.
    pub url: String,
    /// The sandbox-extension token class (`read`, `read-write`, `exception`, ...).
    pub token_class: String,
    /// Token length in bytes.
    pub token_bytes: usize,
    /// Whether the path is writable.
    pub writable: bool,
    /// Number of directory entries (if the path is a directory).
    pub entries: Option<usize>,
}

/// A transport that can resolve forged bookmarks and probe paths.
#[async_trait]
pub trait Transport: Send + Sync {
    /// Resolve a bookmark blob and return the wrapper details.
    ///
    /// `bookmark` is the raw (possibly forged) bookmark bytes.
    async fn resolve_bookmark(&self, bookmark: &[u8]) -> Result<ResolveResult, TransportError>;

    /// Probe a resolved path: is it readable/writable/listable, how many entries.
    async fn probe_path(&self, path: &str) -> Result<PathProbe, TransportError>;

    /// Read up to `max_bytes` from `path` starting at `offset`.
    async fn read_file(
        &self,
        path: &str,
        offset: u64,
        max_bytes: u64,
    ) -> Result<Vec<u8>, TransportError>;

    /// Write `data` to `path` (creating/truncating).
    async fn write_file(&self, path: &str, data: &[u8]) -> Result<(), TransportError>;
}

/// The result of probing a path.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PathProbe {
    /// Whether the path exists.
    pub exists: bool,
    /// Whether it is a directory.
    pub is_dir: bool,
    /// Whether it is readable.
    pub readable: bool,
    /// Whether it is writable.
    pub writable: bool,
    /// Whether it is listable.
    pub listable: bool,
    /// Number of entries (if a directory).
    pub entry_count: Option<usize>,
    /// File size in bytes (if a file).
    pub size: Option<u64>,
    /// Mode string (e.g. `-rw-r--r--`).
    pub mode_string: String,
    /// Owner uid.
    pub uid: Option<u32>,
    /// Owner gid.
    pub gid: Option<u32>,
}

/// Helper: build a FileProvider identifier string from parts.
pub fn fp_id_string(blob: &str, provider: &str, domain: &str, item: &str) -> String {
    format!("fp:/{blob}/{provider}/{domain}/{item}")
}

/// Helper: parse an FileProvider identifier.
pub fn parse_fp_id(s: &str) -> Result<FileProviderId> {
    FileProviderId::parse(s)
}
