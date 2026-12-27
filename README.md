# pathguard

Memory-safe, offline filesystem security, symlink-escape, permission, secret, and Zip/Tar-Slip auditor written in pure Rust 2021 edition with **zero external crates**.

> **Verification Status:** `NOT EXECUTED LOCALLY (SDK unavailable — CI-pending)` — Rust (`rustc`/`cargo`) is not installed on the authoring machine. Formatting, Clippy (`-D warnings`), tests, and release builds across Linux, macOS, and Windows are configured in [`.github/workflows/ci.yml`](.github/workflows/ci.yml).

## Features

- **Path-safety & traversal auditing:** Detects NUL bytes (`PG001`), control chars (`PG002`), Unicode bidi overrides (`PG003`), absolute/UNC paths (`PG004`), Windows drive prefixes (`PG005`), backslash escapes (`PG006`), `..` traversal segments (`PG007`), and Windows reserved device names (`PG008`).
- **Symlink & link-escape detection:** Walks directories via `symlink_metadata` (never following symlink loops), validates canonical containment for live symlinks and lexical normalization for broken symlinks, and checks archive hardlink/symlink targets (`PG009`).
- **Zero-dependency archive metadata parsers (never extracts payloads):**
  - **TAR (`tar_check.rs`):** POSIX/ustar/GNU 512-byte header parser with checksum verification, octal and GNU base-256 sizes, GNU `L`/`K` long names/links, PAX `x` extended headers (`path`/`linkpath`), and duplicate case-insensitive detection.
  - **ZIP (`zip_check.rs`):** Central Directory (`PK\x01\x02`) and End of Central Directory (`PK\x05\x06`) parser with Local File Header (`PK\x03\x04`) fallback, Unix symlink mode detection, duplicate case-insensitive entry checks, and compression-ratio zip-bomb checks (`PG031`).
  - **Honest gzip note:** Because `pathguard` has zero external crates (no `zlib`/`flate2`), `.tar.gz`/`.tgz` streams are identified via gzip magic bytes (`1f 8b`) and emitted as `PG034` (`info`) recommending decompression to raw `.tar` before auditing.
- **Unix permission checks:** Flags setuid/setgid files (`PG010`), world-writable files (`PG011`), and world-writable directories without sticky bit (`PG012`).
- **Secret exposure checks:** Flags risky filenames (`.env`, private keys, credential files — ignoring `.env.example`/`.sample`/`.template`) and high-confidence token patterns (AWS keys, GitHub tokens, PEM private keys, Slack tokens) without printing raw secret values.
- **Report formats:** `terminal`, `json`, `markdown`, and **SARIF 2.1.0** for GitHub Code Scanning.
- **Deterministic exit codes:**
  - `0` — Clean (or all findings below `--fail-on`)
  - `1` — Non-critical findings at or above `--fail-on`
  - `2` — Critical finding detected
  - `3` — Usage or I/O error

## Quick Start

Requires Rust 1.70+.

```bash
cargo build --release
```

### Scan a directory or CI artifact folder

```bash
./target/release/pathguard scan --format terminal ./dist
./target/release/pathguard scan --format sarif --fail-on high ./dist > pathguard.sarif
```

### Audit an archive without extracting it

```bash
./target/release/pathguard archive --format markdown ./bundle.zip
./target/release/pathguard archive --max-ratio 50 --format json ./release.tar
```

### List built-in rules

```bash
./target/release/pathguard rules
```

## Architecture

- `src/model.rs` — `Severity`, `RuleMeta`, `Finding`, `ScanConfig`, `ScanReport`, exit codes.
- `src/rules.rs` — Path safety, symlink containment, Unix permission, secret filename, and linear token-pattern rules.
- `src/tar_check.rs` — Pure-Rust POSIX/ustar/GNU TAR header parser.
- `src/zip_check.rs` — Pure-Rust ZIP EOCD/Central Directory/Local Header parser.
- `src/scanner.rs` — Bounded recursive filesystem walker.
- `src/report.rs` — `terminal`, `json`, `markdown`, and `sarif` (2.1.0) serializers.
- `src/cli.rs` — Zero-dependency CLI parser.
- `tests/integration_tests.rs` — Synthetic TAR/ZIP headers, traversal, secrets, Unix symlink/mode, report format, and exit-code tests.

## Development & Testing

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## License

MIT — Copyright (c) 2026 S. M. Mohiuddin Khan Shiam. See [LICENSE](LICENSE).
