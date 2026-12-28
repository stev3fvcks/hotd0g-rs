# Contributing

Thanks for your interest in improving `hotd0g-rs`.

## Ground rules

- This project is for **authorized** security research. Do not submit code,
  tests, fixtures, or documentation that target third-party devices or accounts
  without authorization.
- Never commit real device UDIDs, IP addresses, carrier bookmarks, pairing
  records, Apple ID / iCloud data, or any other personal or credential material.
  Use placeholders such as `00000000-0000000000000000`, `192.0.2.10`, and
  `user01` in tests and docs.
- Be honest in documentation and tests about what is verified against real
  Apple behavior and what is modeled or still untested.

## Development setup

Requirements:

- Rust 1.87 or newer
- `pymobiledevice3` on `PATH` only if you want to run live AFC tests

Run the local quality gate before opening a pull request:

```sh
cargo fmt --all
cargo clippy --all-targets --all-features -- -D warnings
cargo test --locked -- --test-threads=1
cargo test --locked --features mock -- --test-threads=1
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features --locked
```

Live integration tests are opt-in:

```sh
HOTD0G_TEST_UDID=<device-udid> \
HOTD0G_TEST_IP=<device-ip> \
cargo test --test afc_integration -- --test-threads=1
```

## Pull requests

- Keep changes focused and include tests for behavior changes.
- Update `README.md` and `CHANGELOG.md` when behavior or public API changes.
- Do not add new runtime dependencies without a clear reason; prefer the
  standard library and existing dependencies.
- By submitting a contribution you agree that it is licensed under the
  repository's MIT license.
