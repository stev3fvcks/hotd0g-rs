//! Wireless AFC transport — talks to the iPhone over usbmuxd/TCP via pymobiledevice3.
//!
//! This drives the iPhone over usbmuxd/TCP using the existing pair record.
//! It reaches the media domain (`/DCIM`, `/PhotoData`, `/Downloads`,
//! `/iTunes_Control`) but NOT the app containers or user Library — those
//! require the on-device escape (see [`crate::escape`]).
//!
//! This transport is the "fast lane" for authorized testing: no app install,
//! no provisioning profile, just a paired device already visible to usbmuxd.

use async_trait::async_trait;
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::transport::{PathProbe, ResolveResult, Transport, TransportError};

/// Monotonic counter folded into temp-file names so concurrent calls in the
/// same process never collide on a staging path.
static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Build a unique staging path for a transfer, tagged with `kind`.
fn temp_transfer_path(kind: &str) -> std::path::PathBuf {
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!(
        "hotd0g_{}_{seq}_{nanos}_{kind}",
        std::process::id()
    ))
}

/// Internal result type: every helper returns a [`TransportError`] so the
/// caller never has to untangle `anyhow` and `TransportError`.
type TResult<T> = Result<T, TransportError>;

/// A wireless AFC transport that shells out to pymobiledevice3.
pub struct AfcTransport {
    /// The device UDID.
    pub udid: String,
    /// The device IP (for wifi).
    pub ip: String,
    /// Known-reachable AFC roots (confirmed by probing).
    pub reachable_roots: Vec<String>,
}

impl AfcTransport {
    /// Create a new AFC transport for a device.
    pub fn new(udid: impl Into<String>, ip: impl Into<String>) -> Self {
        AfcTransport {
            udid: udid.into(),
            ip: ip.into(),
            reachable_roots: vec![
                "/DCIM".into(),
                "/PhotoData".into(),
                "/Downloads".into(),
                "/iTunes_Control".into(),
                "/Music".into(),
                "/Books".into(),
                "/Podcasts".into(),
                "/MotionAssets".into(),
                "/Espresso".into(),
                "/MediaAnalysis".into(),
                "/Photos".into(),
                "/Deferred".into(),
                "/EnhancedAudioSharedKeys".into(),
                "/PublicStaging".into(),
                "/AirFair".into(),
            ],
        }
    }

    /// Whether a path is within the reachable AFC media domain.
    ///
    /// The check is lexical and deliberately strict: the path must be absolute,
    /// free of `.`/`..` segments and NUL bytes, and either equal to a reachable
    /// root or nested beneath it at a path-component boundary. This keeps
    /// `/DCIMfoo` and `/DCIM/../private/var` out of the media-domain guard.
    pub fn is_reachable(&self, path: &str) -> bool {
        if !path.starts_with('/') || path.contains('\0') {
            return false;
        }
        if path
            .split('/')
            .any(|component| component == "." || component == "..")
        {
            return false;
        }
        self.reachable_roots.iter().any(|root| {
            path == root
                || path
                    .strip_prefix(root)
                    .is_some_and(|rest| rest.starts_with('/'))
        })
    }

    /// Build a `pymobiledevice3 afc <args...> --udid <udid>` command.
    ///
    /// `--udid` is a per-subcommand device option in pymobiledevice3, so it
    /// must follow the subcommand rather than lead the process args.
    fn pmd3_command(&self, args: &[&str]) -> tokio::process::Command {
        let mut cmd = tokio::process::Command::new("pymobiledevice3");
        cmd.arg("afc")
            .args(args)
            .arg("--udid")
            .arg(&self.udid)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        cmd
    }

    /// Run a prepared command, mapping a spawn failure or non-zero exit into a
    /// [`TransportError`]. `not_found_markers` lets callers turn an AFC
    /// `OBJECT_NOT_FOUND` into a [`TransportError::Refused`].
    async fn run(&self, mut cmd: tokio::process::Command, what: &str) -> TResult<Vec<u8>> {
        let output = cmd.output().await.map_err(|e| {
            TransportError::Other(anyhow::anyhow!("failed to spawn pymobiledevice3: {e}"))
        })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            if stderr.contains("OBJECT_NOT_FOUND") || stderr.contains("status: 8") {
                return Err(TransportError::Refused(format!(
                    "{what}: not found on device"
                )));
            }
            return Err(TransportError::Other(anyhow::anyhow!(
                "pymobiledevice3 {what} failed: {}",
                stderr.trim()
            )));
        }

        Ok(output.stdout)
    }

    /// List a directory on the device, returning the absolute remote paths.
    pub async fn list_dir(&self, path: &str) -> TResult<Vec<String>> {
        let cmd = self.pmd3_command(&["ls", path]);
        let stdout = self.run(cmd, &format!("afc ls {path}")).await?;

        let entries = String::from_utf8_lossy(&stdout)
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(str::to_string)
            .collect();
        Ok(entries)
    }

    /// Pull a file from the device to a local path.
    async fn pull_file(&self, remote_path: &str, local_path: &str) -> TResult<()> {
        let cmd = self.pmd3_command(&["pull", remote_path, local_path]);
        self.run(cmd, &format!("afc pull {remote_path}")).await?;
        Ok(())
    }

    /// Push a local file to the device.
    async fn push_file(&self, local_path: &str, remote_path: &str) -> TResult<()> {
        let cmd = self.pmd3_command(&["push", local_path, remote_path]);
        self.run(cmd, &format!("afc push {remote_path}")).await?;
        Ok(())
    }
}

#[async_trait]
impl Transport for AfcTransport {
    async fn resolve_bookmark(&self, _bookmark: &[u8]) -> Result<ResolveResult, TransportError> {
        // AFC doesn't do bookmark resolution — that's the escape's job.
        Err(TransportError::Refused(
            "AFC transport does not resolve bookmarks; use the escape (on-device XPC) for that"
                .into(),
        ))
    }

    async fn probe_path(&self, path: &str) -> Result<PathProbe, TransportError> {
        if !self.is_reachable(path) {
            return Err(TransportError::Refused(format!(
                "path {path} outside AFC media domain"
            )));
        }

        match self.list_dir(path).await {
            Ok(entries) => Ok(PathProbe {
                exists: true,
                is_dir: true,
                readable: true,
                // AFC's ls does not expose the write bit.
                writable: false,
                listable: true,
                entry_count: Some(entries.len()),
                size: None,
                mode_string: "drwxr-xr-x".into(),
                uid: Some(501),
                gid: Some(501),
            }),
            Err(TransportError::Refused(_)) => Ok(PathProbe {
                exists: false,
                is_dir: false,
                readable: false,
                writable: false,
                listable: false,
                entry_count: None,
                size: None,
                mode_string: String::new(),
                uid: None,
                gid: None,
            }),
            Err(e) => Err(e),
        }
    }

    async fn read_file(
        &self,
        path: &str,
        offset: u64,
        max_bytes: u64,
    ) -> Result<Vec<u8>, TransportError> {
        if !self.is_reachable(path) {
            return Err(TransportError::Refused(format!(
                "path {path} outside AFC media domain"
            )));
        }

        let temp_path = temp_transfer_path("read");
        let temp_str = temp_path.to_string_lossy().to_string();

        let pulled = async {
            self.pull_file(path, &temp_str).await?;
            tokio::fs::read(&temp_path).await.map_err(|e| {
                TransportError::Other(anyhow::anyhow!("failed to read pulled file: {e}"))
            })
        }
        .await;
        // Always remove the staging file, whether the pull/read succeeded or not.
        let _ = tokio::fs::remove_file(&temp_path).await;
        let all = pulled?;

        let start = (offset as usize).min(all.len());
        let end = start.saturating_add(max_bytes as usize).min(all.len());
        Ok(all[start..end].to_vec())
    }

    async fn write_file(&self, path: &str, data: &[u8]) -> Result<(), TransportError> {
        if !self.is_reachable(path) {
            return Err(TransportError::Refused(format!(
                "path {path} outside AFC media domain"
            )));
        }

        let temp_path = temp_transfer_path("write");
        let temp_str = temp_path.to_string_lossy().to_string();

        let write_result = async {
            let mut options = tokio::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            options.mode(0o600);
            let mut file = options.open(&temp_path).await.map_err(|e| {
                TransportError::Other(anyhow::anyhow!("failed to create temp file: {e}"))
            })?;
            tokio::io::AsyncWriteExt::write_all(&mut file, data)
                .await
                .map_err(|e| {
                    TransportError::Other(anyhow::anyhow!("failed to write temp file: {e}"))
                })?;
            tokio::io::AsyncWriteExt::flush(&mut file)
                .await
                .map_err(|e| {
                    TransportError::Other(anyhow::anyhow!("failed to flush temp file: {e}"))
                })?;
            Ok::<(), TransportError>(())
        }
        .await;

        let result = match write_result {
            Ok(()) => self.push_file(&temp_str, path).await,
            Err(e) => Err(e),
        };
        let _ = tokio::fs::remove_file(&temp_path).await;
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_transport_creation() {
        let transport = AfcTransport::new("TEST_UDID", "192.0.2.10");
        assert_eq!(transport.udid, "TEST_UDID");
        assert_eq!(transport.ip, "192.0.2.10");
        assert!(transport.is_reachable("/DCIM"));
        assert!(transport.is_reachable("/DCIM/100APPLE"));
        assert!(transport.is_reachable("/Downloads"));
        assert!(!transport.is_reachable("/Download"));
        assert!(!transport.is_reachable("/private/var"));
        assert!(!transport.is_reachable("/DCIMfoo"));
        assert!(!transport.is_reachable("/DCIM/../private/var"));
        assert!(!transport.is_reachable("DCIM/100APPLE"));
        assert!(!transport.is_reachable("/DCIM\0/100APPLE"));
    }

    #[tokio::test]
    async fn test_unreachable_path() {
        let transport = AfcTransport::new("TEST_UDID", "192.0.2.10");
        let result = transport.probe_path("/private/var/mobile").await;
        assert!(result.is_err());
        if let Err(TransportError::Refused(msg)) = result {
            assert!(msg.contains("outside AFC media domain"));
        } else {
            panic!("expected Refused error");
        }
    }
}
