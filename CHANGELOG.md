# Changelog

All notable changes to `pathguard` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [0.1.0] - 2026-12-27

### Added
- Zero-dependency Rust 2021 filesystem security, symlink-escape, permission, and secret auditor.
- Pure-Rust POSIX/ustar/GNU TAR metadata parser (checksum, GNU `L`/`K`, PAX `x` headers, link-target checks).
- Pure-Rust ZIP EOCD/Central Directory/Local File Header metadata parser (Zip-Slip, Unix symlink mode, duplicate case-insensitive entries, zip-bomb ratio check).
- Explicit `PG034` notice for gzip-compressed `.tar.gz`/`.tgz` streams in zero-dependency mode.
- Redacted secret filename and linear token-pattern scanners (AWS, GitHub, PEM private keys, Slack).
- `terminal`, `json`, `markdown`, and SARIF 2.1.0 formatters with deterministic exit codes (`0`/`1`/`2`/`3`).
- Offline integration test suite and cross-platform GitHub Actions CI workflow.
- Status note: `NOT EXECUTED LOCALLY (SDK unavailable — CI-pending)`.
