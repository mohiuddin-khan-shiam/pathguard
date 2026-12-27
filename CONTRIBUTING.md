# Contributing to pathguard

Thank you for contributing to `pathguard`.

## Guidelines

1. Preserve **zero external crate dependencies** in `Cargo.toml`.
2. Never extract archive payloads or execute untrusted files during auditing.
3. Redact secret values in all findings, logs, and error messages.
4. Keep changes clean across Linux, macOS, and Windows (guard Unix-only APIs with `#[cfg(unix)]`).
5. Run locally before opening a PR:
   ```bash
   cargo fmt --check
   cargo clippy --all-targets -- -D warnings
   cargo test
   ```
