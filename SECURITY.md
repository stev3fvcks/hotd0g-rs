# Security Policy

## Authorized use

`hotd0g-rs` is a security research tool for testing iOS sandbox boundaries. Use
it **only** on devices you own or have explicit written permission to test.
Never use it against third-party devices, accounts, or data without
authorization. Researchers are responsible for following applicable laws,
platform terms, and coordinated disclosure rules.

## Reporting a vulnerability in this project

If you find a security issue in this repository's own code (for example, a
parsing bug, unsafe memory issue, or a way the AFC media-domain guard could be
bypassed):

- Use GitHub's private vulnerability reporting:
  <https://github.com/stev3fvcks/hotd0g-rs/security/advisories/new>
- Include a clear description, affected version/commit, and a minimal
  reproduction if possible.
- Do not open a public issue for a security-sensitive report.

## Reporting an iOS platform vulnerability

This repository documents a suspected `siriactionsd` issue that originates
upstream. Follow Apple's responsible disclosure process for platform findings;
do not include third-party user data in reports or tests. If you are working
through a bug-bounty program, follow that program's scope and disclosure rules.
