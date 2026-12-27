# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.1.x` | Yes |

## Reporting a Vulnerability

Please do **not** open a public issue for security vulnerabilities (such as parser bypasses, panics on crafted archives, or symlink-check escapes).

Report privately via GitHub Security Advisories once published, with:
- Affected version and command
- Minimal synthetic reproducer (do not include real secrets or malware)
- Expected vs. actual finding or exit code

## Security Guarantees & Limits

- `pathguard` inspects TAR/ZIP headers only and **never extracts or executes archive contents**.
- Secret scanners intentionally redact matched values from findings.
- Gzip-compressed streams (`.tar.gz`/`.tgz`) are reported as `PG034` (`info`) and not decompressed in zero-dependency mode.
