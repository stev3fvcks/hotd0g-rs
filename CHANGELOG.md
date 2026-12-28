# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-28

### Added

- Bookmark blob parser and in-place/record rewrite primitives pinned to real
  Apple `NSURL.bookmarkData()` fixtures.
- FileProvider identifier model for the PhotosFileProvider and LocalStorage
  routes.
- Backend-agnostic `Transport` trait with wireless AFC (`pymobiledevice3`) and
  on-device XPC transport implementations.
- In-process `siriactionsd` mock (`mock` feature) covering vulnerable, patched,
  and timeout behaviors.
- CLI commands: `probe`, `harvest`, `escape`, `map`, and `enumerate`.
- Harvest-target and data-protection assessment models.
- MIT license, README, contributing and security guidance, and CI workflow.

[0.1.0]: https://github.com/stev3fvcks/hotd0g-rs/releases/tag/v0.1.0
