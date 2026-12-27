//! Path-safety, symlink-escape, permission-mode, and secret-pattern rules.

use crate::model::{Finding, RuleMeta, Severity};

/// Returns the catalog of all built-in `pathguard` rules.
pub fn all_rules() -> &'static [RuleMeta] {
    &[
        RuleMeta {
            id: "PG001",
            name: "NullByteInPath",
            default_severity: Severity::Critical,
            description: "Path or archive entry contains a NUL byte.",
        },
        RuleMeta {
            id: "PG002",
            name: "ControlCharInPath",
            default_severity: Severity::High,
            description: "Path or archive entry contains ASCII control characters.",
        },
        RuleMeta {
            id: "PG003",
            name: "UnicodeBidiOverride",
            default_severity: Severity::High,
            description: "Path contains Unicode bidirectional override characters.",
        },
        RuleMeta {
            id: "PG004",
            name: "AbsoluteOrUncPath",
            default_severity: Severity::Critical,
            description: "Archive entry or link target uses an absolute or UNC path.",
        },
        RuleMeta {
            id: "PG005",
            name: "WindowsDrivePrefix",
            default_severity: Severity::Critical,
            description: "Path contains a Windows drive-letter prefix (e.g. C:).",
        },
        RuleMeta {
            id: "PG006",
            name: "BackslashEscape",
            default_severity: Severity::Medium,
            description: "Archive entry contains Windows backslash path separators.",
        },
        RuleMeta {
            id: "PG007",
            name: "PathTraversalSegment",
            default_severity: Severity::Critical,
            description: "Path contains a parent-directory traversal segment (..).",
        },
        RuleMeta {
            id: "PG008",
            name: "WindowsReservedName",
            default_severity: Severity::Medium,
            description: "Path segment uses a Windows reserved device name.",
        },
        RuleMeta {
            id: "PG009",
            name: "SymlinkEscape",
            default_severity: Severity::Critical,
            description: "Symlink or hardlink target resolves outside the root directory.",
        },
        RuleMeta {
            id: "PG010",
            name: "SetuidOrSetgidBit",
            default_severity: Severity::High,
            description: "File has Unix setuid (04000) or setgid (02000) mode bit set.",
        },
        RuleMeta {
            id: "PG011",
            name: "WorldWritableFile",
            default_severity: Severity::High,
            description: "File is world-writable (Unix mode o+w).",
        },
        RuleMeta {
            id: "PG012",
            name: "WorldWritableDirNoSticky",
            default_severity: Severity::Medium,
            description: "Directory is world-writable without the sticky bit (01000).",
        },
        RuleMeta {
            id: "PG020",
            name: "SensitiveFilename",
            default_severity: Severity::High,
            description: "Filename matches a sensitive credential or private-key pattern.",
        },
        RuleMeta {
            id: "PG021",
            name: "AwsAccessKeyPattern",
            default_severity: Severity::Critical,
            description: "Text content contains an AWS access key ID pattern.",
        },
        RuleMeta {
            id: "PG022",
            name: "GitHubTokenPattern",
            default_severity: Severity::Critical,
            description: "Text content contains a GitHub personal/app token pattern.",
        },
        RuleMeta {
            id: "PG023",
            name: "PrivateKeyPemHeader",
            default_severity: Severity::Critical,
            description: "Text content contains a PEM private key header.",
        },
        RuleMeta {
            id: "PG024",
            name: "SlackTokenPattern",
            default_severity: Severity::High,
            description: "Text content contains a Slack token pattern.",
        },
        RuleMeta {
            id: "PG030",
            name: "DuplicateCaseInsensitiveEntry",
            default_severity: Severity::Medium,
            description: "Archive contains duplicate entries colliding case-insensitively.",
        },
        RuleMeta {
            id: "PG031",
            name: "ZipBombRatioExceeded",
            default_severity: Severity::High,
            description: "ZIP entry decompression ratio exceeds configured safety limit.",
        },
        RuleMeta {
            id: "PG032",
            name: "ArchiveEntryLimitExceeded",
            default_severity: Severity::High,
            description: "Archive contains more entries than the configured maximum.",
        },
        RuleMeta {
            id: "PG033",
            name: "MalformedArchiveHeader",
            default_severity: Severity::Medium,
            description: "Archive header checksum or structure is invalid or truncated.",
        },
        RuleMeta {
            id: "PG034",
            name: "CompressedArchiveSkipped",
            default_severity: Severity::Info,
            description: "Gzip-compressed archive skipped in zero-dependency mode.",
        },
    ]
}

/// Validates a relative archive entry path against traversal, prefix, encoding, and reserved names.
pub fn check_entry_path(raw: &str, source: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    let display = format!("{source}:{raw}");

    if raw.contains('\0') {
        out.push(Finding {
            rule_id: "PG001".to_string(),
            severity: Severity::Critical,
            path: display.clone(),
            message: "path contains NUL byte".to_string(),
            detail: None,
        });
    }

    if raw.chars().any(|c| (c as u32) < 0x20 || c == '\x7f') {
        out.push(Finding {
            rule_id: "PG002".to_string(),
            severity: Severity::High,
            path: display.clone(),
            message: "path contains ASCII control character".to_string(),
            detail: None,
        });
    }

    if raw.chars().any(is_bidi_control) {
        out.push(Finding {
            rule_id: "PG003".to_string(),
            severity: Severity::High,
            path: display.clone(),
            message: "path contains Unicode bidi override character".to_string(),
            detail: None,
        });
    }

    if raw.starts_with('/') || raw.starts_with("\\\\") || raw.starts_with("//") {
        out.push(Finding {
            rule_id: "PG004".to_string(),
            severity: Severity::Critical,
            path: display.clone(),
            message: "archive entry uses an absolute or UNC path".to_string(),
            detail: Some(raw.to_string()),
        });
    }

    if has_windows_drive_prefix(raw) {
        out.push(Finding {
            rule_id: "PG005".to_string(),
            severity: Severity::Critical,
            path: display.clone(),
            message: "path contains a Windows drive-letter prefix".to_string(),
            detail: Some(raw.to_string()),
        });
    }

    if raw.contains('\\') {
        let sev = if raw.contains("..") {
            Severity::High
        } else {
            Severity::Medium
        };
        out.push(Finding {
            rule_id: "PG006".to_string(),
            severity: sev,
            path: display.clone(),
            message: "path contains backslash separator".to_string(),
            detail: Some(raw.to_string()),
        });
    }

    let normalized = raw.replace('\\', "/");
    let mut has_traversal = false;
    for seg in normalized.split('/') {
        if seg == ".." {
            has_traversal = true;
        } else if is_windows_reserved_name(seg) {
            out.push(Finding {
                rule_id: "PG008".to_string(),
                severity: Severity::Medium,
                path: display.clone(),
                message: format!("path segment '{seg}' is a Windows reserved device name"),
                detail: None,
            });
        }
    }
    if has_traversal {
        out.push(Finding {
            rule_id: "PG007".to_string(),
            severity: Severity::Critical,
            path: display,
            message: "path traversal segment ('..') detected".to_string(),
            detail: Some(raw.to_string()),
        });
    }

    out
}

/// Validates a relative symlink or hardlink target inside an archive.
pub fn check_archive_link_target(
    entry_path: &str,
    link_target: &str,
    source: &str,
) -> Vec<Finding> {
    let mut out = Vec::new();
    let display = format!("{source}:{entry_path}");

    if link_target.contains('\0') {
        out.push(Finding {
            rule_id: "PG001".to_string(),
            severity: Severity::Critical,
            path: display.clone(),
            message: "link target contains NUL byte".to_string(),
            detail: None,
        });
    }

    if link_target.starts_with('/')
        || link_target.starts_with("\\\\")
        || link_target.starts_with("//")
        || has_windows_drive_prefix(link_target)
    {
        out.push(Finding {
            rule_id: "PG009".to_string(),
            severity: Severity::Critical,
            path: display,
            message: "archive link target is absolute and escapes archive root".to_string(),
            detail: Some(link_target.to_string()),
        });
        return out;
    }

    if escapes_relative_root(entry_path, link_target) {
        out.push(Finding {
            rule_id: "PG009".to_string(),
            severity: Severity::Critical,
            path: display,
            message: "archive link target escapes archive root directory".to_string(),
            detail: Some(link_target.to_string()),
        });
    }
    out
}

/// Returns `true` if resolving `link_target` relative to `entry_path`'s parent ascends above root.
pub fn escapes_relative_root(entry_path: &str, link_target: &str) -> bool {
    let mut depth: isize = 0;
    let norm_entry = entry_path.replace('\\', "/");
    let parts: Vec<&str> = norm_entry
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    if parts.len() > 1 {
        for seg in &parts[..parts.len() - 1] {
            if *seg == ".." {
                depth -= 1;
                if depth < 0 {
                    return true;
                }
            } else {
                depth += 1;
            }
        }
    }

    let norm_target = link_target.replace('\\', "/");
    for seg in norm_target.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            depth -= 1;
            if depth < 0 {
                return true;
            }
        } else {
            depth += 1;
        }
    }
    false
}

/// Checks Unix permission bits for setuid/setgid and world-writable hazards.
pub fn check_unix_mode(path: &str, mode: u32, is_dir: bool) -> Vec<Finding> {
    let mut out = Vec::new();
    let perm = mode & 0o7777;
    if !is_dir && (perm & 0o6000) != 0 {
        out.push(Finding {
            rule_id: "PG010".to_string(),
            severity: Severity::High,
            path: path.to_string(),
            message: format!("file has setuid/setgid mode ({perm:04o})"),
            detail: None,
        });
    }
    if (perm & 0o002) != 0 {
        if is_dir {
            if (perm & 0o1000) == 0 {
                out.push(Finding {
                    rule_id: "PG012".to_string(),
                    severity: Severity::Medium,
                    path: path.to_string(),
                    message: format!("directory is world-writable without sticky bit ({perm:04o})"),
                    detail: None,
                });
            }
        } else {
            out.push(Finding {
                rule_id: "PG011".to_string(),
                severity: Severity::High,
                path: path.to_string(),
                message: format!("file is world-writable ({perm:04o})"),
                detail: None,
            });
        }
    }
    out
}

/// Checks whether a filename matches high-risk secret or private-key naming conventions.
pub fn check_secret_filename(path: &str) -> Option<Finding> {
    let file_name = path
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(path)
        .to_ascii_lowercase();

    let safe_suffixes = [
        ".env.example",
        ".env.sample",
        ".env.template",
        ".env.dist",
        "public.pem",
        "pub.pem",
    ];
    if safe_suffixes.iter().any(|s| file_name.ends_with(s)) {
        return None;
    }

    let high_exact = [
        ".env",
        ".env.local",
        ".env.production",
        ".env.staging",
        ".env.development",
        "id_rsa",
        "id_dsa",
        "id_ecdsa",
        "id_ed25519",
        ".npmrc",
        ".pypirc",
        ".netrc",
        ".htpasswd",
        "credentials.json",
    ];
    let high_exts = [".pem", ".key", ".p12", ".pfx", ".jks", ".keystore"];

    if high_exact.contains(&file_name.as_str())
        || high_exts.iter().any(|ext| file_name.ends_with(ext))
    {
        return Some(Finding {
            rule_id: "PG020".to_string(),
            severity: Severity::High,
            path: path.to_string(),
            message: format!("sensitive filename detected: '{file_name}'"),
            detail: Some(
                "Ensure credentials and private keys are excluded from artifacts".to_string(),
            ),
        });
    }
    None
}

/// Scans UTF-8 text content for high-confidence secret token signatures without leaking values.
pub fn check_secret_content(path: &str, content: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut seen_aws = false;
    let mut seen_gh = false;
    let mut seen_pem = false;
    let mut seen_slack = false;

    for (idx, line) in content.lines().enumerate() {
        let line_no = idx + 1;

        if !seen_pem && contains_pem_private_key(line) {
            seen_pem = true;
            out.push(Finding {
                rule_id: "PG023".to_string(),
                severity: Severity::Critical,
                path: path.to_string(),
                message: format!("PEM private key header detected on line {line_no}"),
                detail: Some("Secret value intentionally redacted".to_string()),
            });
        }
        if !seen_aws && contains_aws_access_key(line) {
            seen_aws = true;
            out.push(Finding {
                rule_id: "PG021".to_string(),
                severity: Severity::Critical,
                path: path.to_string(),
                message: format!("AWS access key ID pattern detected on line {line_no}"),
                detail: Some("Secret value intentionally redacted".to_string()),
            });
        }
        if !seen_gh && contains_github_token(line) {
            seen_gh = true;
            out.push(Finding {
                rule_id: "PG022".to_string(),
                severity: Severity::Critical,
                path: path.to_string(),
                message: format!("GitHub token pattern detected on line {line_no}"),
                detail: Some("Secret value intentionally redacted".to_string()),
            });
        }
        if !seen_slack && contains_slack_token(line) {
            seen_slack = true;
            out.push(Finding {
                rule_id: "PG024".to_string(),
                severity: Severity::High,
                path: path.to_string(),
                message: format!("Slack token pattern detected on line {line_no}"),
                detail: Some("Secret value intentionally redacted".to_string()),
            });
        }
    }

    out
}

/// Checks for Windows drive-letter prefix such as `C:\`, `c:/`, or `D:foo`.
pub fn has_windows_drive_prefix(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

/// Checks whether a path segment matches a Windows reserved device name.
pub fn is_windows_reserved_name(segment: &str) -> bool {
    let trimmed = segment.trim_end_matches([' ', '.']);
    if trimmed.is_empty() {
        return false;
    }
    let stem = trimmed.split('.').next().unwrap_or(trimmed);
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

fn is_bidi_control(c: char) -> bool {
    matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

fn contains_pem_private_key(line: &str) -> bool {
    line.contains("-----BEGIN ") && line.contains("PRIVATE KEY-----")
}

fn contains_aws_access_key(line: &str) -> bool {
    let bytes = line.as_bytes();
    if bytes.len() < 20 {
        return false;
    }
    for i in 0..=bytes.len() - 20 {
        let slice = &bytes[i..i + 20];
        let prefix_ok = slice.starts_with(b"AKIA") || slice.starts_with(b"ASIA");
        if !prefix_ok {
            continue;
        }
        let prev_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        let next_ok = i + 20 == bytes.len() || !bytes[i + 20].is_ascii_alphanumeric();
        let tail_ok = slice[4..]
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit());
        if prev_ok && next_ok && tail_ok {
            return true;
        }
    }
    false
}

fn contains_github_token(line: &str) -> bool {
    for prefix in ["ghp_", "gho_", "ghu_", "ghs_", "ghr_"] {
        if has_token_with_prefix(line, prefix, 20, false) {
            return true;
        }
    }
    has_token_with_prefix(line, "github_pat_", 20, true)
}

fn contains_slack_token(line: &str) -> bool {
    for prefix in ["xoxb-", "xoxp-", "xoxa-", "xoxr-"] {
        if has_token_with_prefix(line, prefix, 10, true) {
            return true;
        }
    }
    false
}

fn has_token_with_prefix(
    line: &str,
    prefix: &str,
    min_tail: usize,
    allow_dash_underscore: bool,
) -> bool {
    let mut start = 0;
    while let Some(pos) = line[start..].find(prefix) {
        let abs = start + pos;
        let tail_start = abs + prefix.len();
        let count = line[tail_start..]
            .bytes()
            .take_while(|b| {
                b.is_ascii_alphanumeric() || (allow_dash_underscore && (*b == b'_' || *b == b'-'))
            })
            .count();
        if count >= min_tail {
            return true;
        }
        start = tail_start;
    }
    false
}
