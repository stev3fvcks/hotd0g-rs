# hotd0g-rs

[![CI](https://github.com/stev3fvcks/hotd0g-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/stev3fvcks/hotd0g-rs/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.87%2B-orange.svg)](https://www.rust-lang.org)

Clean, production-ready Rust implementation of the **hotd0g iOS sandbox-escape
mechanisms**, built for authorized security research and bounty-pentest
workflows.

> **Authorized use only.** Use this software only on devices you own or have
> explicit written permission to test. You are responsible for complying with
> applicable laws, platform terms, and disclosure rules. See
> [SECURITY.md](SECURITY.md).

## The mechanism (what we're implementing)

`siriactionsd`'s `VCVoiceShortcutManagerAccessWrapper
resolveBookmarkData:completion:` **forgets the `allowFileBookmarksAccess`
check** every other method has. Any sandboxed app can hand it bookmark data and
receive an `FPSandboxingURLWrapper` carrying a sandbox-extension token.

The bookmark contains a FileProvider identifier (TOC key `0x2070`):

```
fp:/<HMAC-blob>/<provider>/<domain>/<item>
```

`siriactionsd` resolves the blob on a path that **never checks it**, so we keep
a real HMAC blob but swap `provider`/`domain`/`item` to anything. Two routes:

- **PhotosFileProvider** — path traversal out of its own tree into
  `/private/var/mobile/Containers` and `/private/var/mobile/Media`.
- **LocalStorage** — `fid=<inode>` namespace via `fsgetpath`, covering paths the
  sandbox hides (and therefore cannot be bookmarked by path at all).

## Architecture

```
src/
  lib.rs            — crate root, re-exports
  bookmark.rs       — bookmark blob parsing + the forge (rebuild_with_key)
  fileprovider.rs   — FileProvider identifiers + provider routing
  escape.rs         — the escaper: forge -> resolve -> probe
  transport.rs      — Transport trait (backend-agnostic)
  afc_transport.rs  — wireless AFC transport (works TODAY from the Mac)
  harvest.rs        — harvest targets + data-protection assessment
  containers.rs     — app container mapping + local-storage surfaces
  xpc_transport.rs  — on-device XPC transport model
  mock_xpc.rs       — in-process `siriactionsd` stand-in (feature = "mock")
  main.rs           — CLI
```

The escape mechanisms are **pure data transformations** (bookmark parsing,
FileProvider id forging, record rewriting). *Executing* them requires a daemon,
so the [`Transport`](src/transport.rs) trait lets the same logic drive either:

- a **wireless AFC/lockdown** path (Mac-side, over usbmuxd/TCP), or
- an **on-device XPC** path (inside a sandboxed app, dialling
  `com.apple.siri.VoiceShortcuts.xpc`).

## Two paths, one codebase

### Path A — wireless AFC (fast lane, works today)

No app install, no provisioning profile. Uses an existing pair record over
usbmuxd/TCP. Reaches the **media domain only**:

```
/DCIM /PhotoData /Downloads /iTunes_Control /Music /Books /Podcasts
/MotionAssets /Espresso /MediaAnalysis /Photos /Deferred
/EnhancedAudioSharedKeys /PublicStaging /AirFair
```

The app containers and user Library are **NOT** reachable over plain AFC —
that's the wall the escape breaks.

### Path B — on-device escape (the real escape)

Run inside a sandboxed app on the device. Dials `com.apple.siri.VoiceShortcuts.xpc`
and forges bookmarks to reach:

- `/private/var/mobile/Containers/Data/Application/<UUID>/` — every app's sandbox
- `/private/var/mobile/Library/` — Cookies, Preferences, Caches, Safari, WebKit
- `/private/var/mobile/Media/` — full media tree

## Harvest scope (login / wallet / personal data)

**Yes — harvestable**, subject to data protection:

| Data | Where | Harvestable |
|------|-------|-------------|
| Login/session tokens | `Library/Cookies`, `Library/Preferences`, app SQLite | ✅ |
| Wallet/balance | App databases, key/value stores | ✅ |
| Personal data | App documents, caches, messages, notes | ✅ |
| Web content | WebKit localStorage, IndexedDB, HTTP cookies | ✅ |
| Photos | `Media/DCIM`, `Media/PhotoData` | ✅ (AFC already reaches these) |

**Caveat:** files marked `NSFileProtectionComplete` are encrypted at rest with a
key that requires the device unlocked. A device with `PasswordProtected: false`
is likely using `CompleteUntilFirstUserAuthentication` or weaker → **readable**.

**Not harvestable:** Keychain (excluded), TCC, live Health.

## Requirements

- Rust **1.87+** (edition 2021, Unix platform)
- [`pymobiledevice3`](https://github.com/doronz88/pymobiledevice3) on `PATH` for
  live wireless AFC commands
- A paired iOS device visible to `usbmuxd` for live integration tests

## Build, test, and install

```sh
cargo build --release
cargo test --features mock
cargo install --path .
```

Live AFC integration tests are opt-in and never fail when no device is
configured:

```sh
HOTD0G_TEST_UDID=<device-udid> \
HOTD0G_TEST_IP=<device-ip> \
cargo test --test afc_integration -- --test-threads=1
```

Without those variables the live tests skip with a clear message; the offline
test suite still runs.

The quality gate used by CI is:

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --locked -- --test-threads=1
cargo test --locked --features mock -- --test-threads=1
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features --locked
```

## Usage

```sh
# Probe reachable AFC roots
hotd0g probe <udid> <ip>

# List harvest targets + protection assessment
hotd0g harvest <udid> <ip> [--password-protected]

# Run the escape to an item path
hotd0g escape <udid> <ip> "<item>"

# Map common app-container targets
hotd0g map

# Show enumeration commands for one bundle id
hotd0g enumerate <bundle-id>
```

`hotd0g --help` lists all subcommands; `hotd0g <command> --help` lists
per-command flags.

## Library usage

```rust
use hotd0g::afc_transport::AfcTransport;
use hotd0g::escape::Escaper;
use hotd0g::bookmark::Bookmark;

let transport = AfcTransport::new("<device-udid>", "192.0.2.10");
let mut escaper = Escaper::new(transport);
escaper.set_carrier(carrier_bookmark);

// Escape to another app's container via Photos traversal
let result = escaper.escape_photos("../../../../Data/Application").await?;
println!("resolved: {:?}, writable: {}", result.resolved_path, result.writable);

// Escape to a hidden path via LocalStorage inode
let result = escaper.escape_fid(12345).await?;
```

## Bounty-workflow note

The escape gives **write** access to other apps' containers, not just read.
That's a **trust-boundary violation**: iOS apps trust their own containers, so
writing to another app's container can influence what that app does when it
reads its own data (plist injection, cache poisoning, SQLite injection). This
is the escalation path that turns a file-read bug into a bounty-worthy finding.

## Status

- ✅ Bookmark parsing + forge (rebuild_with_key) — tested against real Apple bytes
- ✅ FileProvider identifier model — tested
- ✅ Escape routes (Photos traversal, LocalStorage fid) — modeled
- ✅ Transport trait (wireless AFC + on-device XPC backends)
- ✅ Harvest target model + data-protection assessment — tested
- ✅ CLI (`probe` / `harvest` / `escape` / `map` / `enumerate`)
- ✅ Wireless AFC transport — implemented over `pymobiledevice3`, live tests opt-in
- 🚧 On-device XPC transport — wire model + in-process mock tested; real Mach
  channel and on-device app runner are still needed for a device run

## Reference

Original PoC: [`github.com/lostfnm/hotd0g`](https://github.com/lostfnm/hotd0g)
(Simon Münch, GPL-3.0). This is an independent clean-room Rust implementation
of the same mechanisms; it does not copy the original source.

## Verification status (honest)

The crate's one hard-won asset is the **bookmark writer**, and it is verified
against Apple rather than against itself:

* `tests/fixtures/` holds four real `NSURL.bookmarkData()` blobs. Their local
  path components and volume UUID have been scrubbed to neutral placeholders
  (`user01`, zero UUID); payload lengths and record layout are unchanged.
* The parser is pinned to their actual byte layout (TOC at `root_offset +
  root_len`, tag `(type<<8)|element_size`, 12-byte root entries, root-relative
  offsets).
* A rewrite of the path component `Documents` -> `Downloads` was handed to
  Foundation's own `URL(resolvingBookmarkData:)`, which returned
  `OK url=/Users/user01/Downloads`. Apple accepts the writer's output.

What is **not** verified here:

* `fp:` FileProvider identifier resolution. macOS on a development host
  resolves no `fp:` identifier at all, for any provider, so the
  confused-deputy question (does key `0x2070` override the bookmark's own path
  in `0x1004`?) needs an iOS device or `siriactionsd` itself.
* The live AFC path. `tests/afc_integration.rs` skips when no device is
  configured or the device is off the host's network instead of failing, so a
  red suite always means a real regression.

## License

MIT — see [LICENSE](LICENSE). See [CONTRIBUTING.md](CONTRIBUTING.md) for
development guidelines and [SECURITY.md](SECURITY.md) for reporting and scope.
