//! An in-process stand-in for `siriactionsd`, so the escape's XPC path is
//! testable without a device install.
//!
//! [`MockSiriactionsd`] speaks the same [`XpcMessage`] protocol as
//! [`XpcTransport`](crate::xpc_transport::XpcTransport): it parses the
//! FileProvider identifier out of TOC key `0x2070`, resolves the claimed item
//! under a chosen root, and answers with an [`XpcReply::Wrapper`] carrying that
//! URL plus a sandbox-extension token. The transport's real decode path runs
//! against the mock's real bytes — nothing is stubbed inside the transport.
//!
//! The three selectable modes matter for the test suite:
//!
//! * [`MockMode::Success`] — the vulnerable daemon as shipped.
//! * [`MockMode::Refusal`] — the daemon *with* the `allowFileBookmarksAccess`
//!   check. This is the negative control: a fixed device must fail here.
//! * [`MockMode::Timeout`] — a wedged daemon, to prove the timeout path fires.

use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use async_trait::async_trait;

use crate::bookmark::{Bookmark, FP_ID_KEY};
use crate::transport::TransportError;
use crate::xpc_transport::{
    ReplyShape, SandboxToken, TokenClass, XpcChannel, XpcMessage, XpcReply,
};

/// How the mock daemon answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MockMode {
    /// Vulnerable: always return a wrapper for the claimed item.
    Success,
    /// Patched: the entitlement check is present, so the call is refused.
    Refusal,
    /// Wedged: the reply never arrives within the caller's timeout.
    Timeout,
}

/// A fake `siriactionsd` VoiceShortcuts service.
pub struct MockSiriactionsd {
    /// Answering mode.
    pub mode: MockMode,
    /// The container the Photos provider's traversal items resolve against.
    pub root: PathBuf,
    /// Token class the mock mints. Defaults to `read-write`.
    pub token_class: TokenClass,
    /// Token body. Defaults to a plausible extension string; tests override it
    /// to check length accounting.
    pub token_body: String,
    /// How long [`MockMode::Timeout`] stalls before answering.
    pub timeout_delay: Duration,
    /// Every message the mock received, in order.
    received: Mutex<Vec<XpcMessage>>,
}

impl std::fmt::Debug for MockSiriactionsd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MockSiriactionsd")
            .field("mode", &self.mode)
            .field("root", &self.root)
            .field("token_class", &self.token_class)
            .finish_non_exhaustive()
    }
}

impl MockSiriactionsd {
    /// A vulnerable daemon resolving items under `root`.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        MockSiriactionsd {
            mode: MockMode::Success,
            root: root.into(),
            token_class: TokenClass::ReadWrite,
            token_body: "com.apple.app-sandbox.read-write+mock-token".to_string(),
            timeout_delay: Duration::from_millis(250),
            received: Mutex::new(Vec::new()),
        }
    }

    /// Switch the answering mode.
    pub fn with_mode(mut self, mode: MockMode) -> Self {
        self.mode = mode;
        self
    }

    /// Override the minted token class.
    pub fn with_token_class(mut self, class: TokenClass) -> Self {
        self.token_class = class;
        self
    }

    /// Override the stall duration used by [`MockMode::Timeout`].
    pub fn with_timeout_delay(mut self, delay: Duration) -> Self {
        self.timeout_delay = delay;
        self
    }

    /// Messages received so far, in order.
    pub fn received(&self) -> Vec<XpcMessage> {
        self.received.lock().map(|g| g.clone()).unwrap_or_default()
    }

    /// Resolve a message to a reply without any timing behaviour. Exposed so a
    /// test can assert on the wrapper directly.
    pub fn answer(&self, message: &XpcMessage) -> Result<XpcReply, TransportError> {
        if message.reply_shape != ReplyShape::SandboxingUrlWrapper {
            return Err(TransportError::Other(anyhow::anyhow!(
                "mock only answers SandboxingUrlWrapper replies, got {:?}",
                message.reply_shape
            )));
        }
        if message.selector != crate::xpc_transport::RESOLVE_BOOKMARK_SELECTOR {
            return Err(TransportError::Refused(format!(
                "unexpected selector {}",
                message.selector
            )));
        }

        if self.mode == MockMode::Refusal {
            return Ok(XpcReply::Refusal {
                reason: "allowFileBookmarksAccess entitlement missing on caller".to_string(),
            });
        }

        let resolved = self.claimed_path(&message.argument)?;
        Ok(XpcReply::Wrapper {
            url: format!("file://{}", resolved.display()),
            token: SandboxToken::new(self.token_class, self.token_body.as_bytes()),
        })
    }

    /// Parse the bookmark's FileProvider id and resolve its item under `root`.
    ///
    /// This is the daemon half of the bug: it trusts the identifier. The item is
    /// joined lexically (no filesystem access needed to answer), so a traversal
    /// item escapes the provider's tree exactly as it does on device.
    fn claimed_path(&self, bookmark: &[u8]) -> Result<PathBuf, TransportError> {
        let bm = Bookmark::new(bookmark.to_vec())
            .map_err(|e| TransportError::Other(anyhow::anyhow!("bookmark parse failed: {e}")))?;
        let record = bm.record_for(FP_ID_KEY)?.ok_or_else(|| {
            TransportError::Refused(format!(
                "bookmark has no FileProvider id (key {FP_ID_KEY:#06x})"
            ))
        })?;
        let ident = record.as_str().ok_or_else(|| {
            TransportError::Other(anyhow::anyhow!("FileProvider id is not UTF-8"))
        })?;
        let id = crate::bookmark::FileProviderId::parse(ident).map_err(|e| {
            TransportError::Other(anyhow::anyhow!("bad FileProvider id {ident:?}: {e}"))
        })?;
        Ok(lexical_join(&self.root, &id.item))
    }
}

/// Join `item` onto `root`, resolving `.` and `..` lexically.
///
/// Lexical resolution is deliberate: the mock must produce the path the daemon
/// *reports*, which need not exist. A `..` that would climb above the root is
/// clamped at the root, matching how a real provider sandbox would fail closed.
fn lexical_join(root: &Path, item: &str) -> PathBuf {
    let mut out: Vec<Component> = root.components().collect();
    for comp in Path::new(item).components() {
        match comp {
            Component::ParentDir => {
                if out.len() > 1 {
                    out.pop();
                }
            }
            Component::CurDir => {}
            other => out.push(other),
        }
    }
    out.iter().collect()
}

#[async_trait]
impl XpcChannel for MockSiriactionsd {
    async fn send(&self, message: &XpcMessage) -> Result<XpcReply, TransportError> {
        if let Ok(mut log) = self.received.lock() {
            log.push(message.clone());
        }
        match self.mode {
            MockMode::Timeout => {
                tokio::time::sleep(self.timeout_delay).await;
                Ok(XpcReply::Refusal {
                    reason: "mock: reply after the caller gave up".to_string(),
                })
            }
            _ => self.answer(message),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(bookmark: Vec<u8>) -> XpcMessage {
        XpcMessage::resolve_bookmark(crate::xpc_transport::SERVICE_NAME, &bookmark)
    }

    #[test]
    fn lexical_join_climbs_and_clamps() {
        let root = Path::new("/private/var/mobile/Containers/Data/Application/APP");
        assert_eq!(
            lexical_join(root, "../../../../Media/DCIM"),
            Path::new("/private/var/mobile/Media/DCIM")
        );
        assert_eq!(
            lexical_join(root, "./Documents/a"),
            root.join("Documents/a")
        );
        // Climbing past the root is clamped, never allowed to reach "/".
        assert_eq!(
            lexical_join(root, "../../../../../../etc"),
            Path::new("/private/etc")
        );
        assert_eq!(
            lexical_join(Path::new("/private/x"), "../../../../../../etc"),
            Path::new("/etc")
        );
    }

    #[test]
    fn refusal_mode_answers_without_a_wrapper() {
        let mock = MockSiriactionsd::new("/tmp").with_mode(MockMode::Refusal);
        let reply = mock.answer(&message(vec![0u8; 32])).expect("answer");
        match reply {
            XpcReply::Refusal { reason } => assert!(reason.contains("allowFileBookmarksAccess")),
            other => panic!("expected refusal, got {other:?}"),
        }
    }

    #[test]
    fn missing_file_provider_id_is_refused() {
        // A real plain bookmark (no security scope) carries no 0x2070 entry.
        let plain = include_bytes!("../tests/fixtures/documents.bookmark").to_vec();
        assert!(Bookmark::new(plain.clone())
            .unwrap()
            .file_provider_id()
            .unwrap()
            .is_none());

        let mock = MockSiriactionsd::new("/tmp");
        match mock.answer(&message(plain)) {
            Err(TransportError::Refused(reason)) => assert!(reason.contains("0x2070")),
            other => panic!("expected Refused for an id-less bookmark, got {other:?}"),
        }
    }
}
