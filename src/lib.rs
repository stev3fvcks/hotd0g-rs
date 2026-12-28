//! hotd0g — clean Rust implementation of the iOS sandbox-escape mechanisms.
//!
//! The escape: `siriactionsd`'s `VCVoiceShortcutManagerAccessWrapper
//! resolveBookmarkData:completion:` forgets the `allowFileBookmarksAccess`
//! check every other method has. Any sandboxed app can hand it bookmark data
//! and receive an `FPSandboxingURLWrapper` carrying a sandbox-extension token.
//!
//! The bookmark contains a FileProvider identifier (TOC key `0x2070`):
//!
//! ```text
//! fp:/<HMAC-blob>/<provider>/<domain>/<item>
//! ```
//!
//! `siriactionsd` resolves the blob on a path that never checks it, so we can
//! keep a real HMAC blob but swap `provider`/`domain`/`item` to anything.
//! Two routes follow:
//!
//! * **PhotosFileProvider** — vulnerable to path traversal out of its own tree
//!   into `/private/var/mobile/Containers` and `/private/var/mobile/Media`.
//! * **LocalStorage** — resolves `fid=<inode>` via `fsgetpath`, covering paths
//!   the sandbox hides (and therefore cannot be bookmarked by path at all).
//!
//! This crate models those mechanisms as data + pure functions, plus a
//! [`Transport`] trait so the same logic drives either a wireless AFC/lockdown
//! path or an on-device XPC path.

#![deny(missing_docs)]

pub mod afc_transport;
pub mod bookmark;
pub mod containers;
pub mod escape;
pub mod fileprovider;
pub mod harvest;
#[cfg(any(test, feature = "mock"))]
pub mod mock_xpc;
pub mod transport;
pub mod xpc_transport;

pub use afc_transport::AfcTransport;
pub use bookmark::{Bookmark, Entry, FileProviderId, Tag};
pub use containers::{top_targets, AppSurface, SurfaceKind};
pub use escape::{EscapeResult, EscapeRoute, Escaper};
pub use fileprovider::{Provider, ProviderDomain};
pub use harvest::{HarvestTarget, HarvestedFile};
pub use transport::{Transport, TransportError};
pub use xpc_transport::{SandboxToken, TokenClass, XpcChannel, XpcMessage, XpcTransport};
