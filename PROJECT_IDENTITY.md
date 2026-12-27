# Project Identity: `pathguard`

- **Project Name:** `pathguard`
- **Category:** Application Security / DevSecOps / Filesystem & Archive Auditing
- **Language & Edition:** Rust 2021 edition, MSRV 1.70+ (**zero external crates**)
- **Author & Copyright:** 2026 S. M. Mohiuddin Khan Shiam
- **License:** MIT
- **Repository Status:** Independent standalone repository (no remotes configured yet)
- **Local Verification Status:** `NOT EXECUTED LOCALLY (SDK unavailable — CI-pending)`
  - Neither `rustc` nor `cargo` is installed on the authoring Windows machine.
  - All modules, byte offsets, ownership/borrows, `#[cfg(unix)]` guards, clippy rules, and integration tests were manually audited; `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, and release builds run via `.github/workflows/ci.yml`.
