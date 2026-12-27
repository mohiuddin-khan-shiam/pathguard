//! Safe recursive filesystem scanner that detects symlink escapes, suspicious modes,
//! sensitive filenames, token patterns, and embedded TAR/ZIP archives.

use std::fs;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use crate::audit_archive_bytes;
use crate::model::{Finding, ScanConfig, Severity};
use crate::rules;

/// Aggregate traversal counters collected during a scan.
#[derive(Debug, Default, Clone, Copy)]
pub struct ScanStats {
    pub files_scanned: usize,
    pub dirs_scanned: usize,
    pub archives_scanned: usize,
    pub symlinks_scanned: usize,
}

/// Scans `root` (a file or directory) without following symlinked directories.
pub fn scan_path(
    root: &Path,
    config: &ScanConfig,
    findings: &mut Vec<Finding>,
) -> io::Result<ScanStats> {
    let mut stats = ScanStats::default();
    let canonical_root = fs::canonicalize(root)?;
    let meta = fs::symlink_metadata(root)?;

    if meta.file_type().is_symlink() {
        stats.symlinks_scanned += 1;
        inspect_symlink(root, &canonical_root, findings);
        return Ok(stats);
    }

    if meta.is_file() {
        inspect_file(root, &meta, config, &mut stats, findings);
        return Ok(stats);
    }

    if meta.is_dir() {
        walk_dir(root, &canonical_root, 0, config, &mut stats, findings)?;
    }

    Ok(stats)
}

fn walk_dir(
    dir: &Path,
    canonical_root: &Path,
    depth: usize,
    config: &ScanConfig,
    stats: &mut ScanStats,
    findings: &mut Vec<Finding>,
) -> io::Result<()> {
    if depth > config.max_depth {
        return Ok(());
    }
    stats.dirs_scanned += 1;

    #[cfg(unix)]
    {
        if let Ok(meta) = fs::symlink_metadata(dir) {
            let mode = meta.permissions().mode();
            findings.extend(rules::check_unix_mode(
                &dir.display().to_string(),
                mode,
                true,
            ));
        }
    }

    let mut entries: Vec<fs::DirEntry> = Vec::new();
    for entry in fs::read_dir(dir)? {
        entries.push(entry?);
    }
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let name = entry.file_name().to_string_lossy().into_owned();
        if config.ignore_prefixes.iter().any(|p| p == &name) {
            continue;
        }
        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        let ft = meta.file_type();
        if ft.is_symlink() {
            stats.symlinks_scanned += 1;
            inspect_symlink(&path, canonical_root, findings);
        } else if ft.is_dir() {
            walk_dir(&path, canonical_root, depth + 1, config, stats, findings)?;
        } else if ft.is_file() {
            inspect_file(&path, &meta, config, stats, findings);
        }
    }

    Ok(())
}

fn inspect_file(
    path: &Path,
    meta: &fs::Metadata,
    config: &ScanConfig,
    stats: &mut ScanStats,
    findings: &mut Vec<Finding>,
) {
    stats.files_scanned += 1;
    let display = path.display().to_string();

    if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
        if rules::is_windows_reserved_name(name) {
            findings.push(Finding {
                rule_id: "PG008".to_string(),
                severity: Severity::Medium,
                path: display.clone(),
                message: format!("filename '{name}' is a Windows reserved device name"),
                detail: None,
            });
        }
    }

    #[cfg(unix)]
    {
        let mode = meta.permissions().mode();
        findings.extend(rules::check_unix_mode(&display, mode, false));
    }

    if let Some(f) = rules::check_secret_filename(&display) {
        findings.push(f);
    }

    let lower = display.to_ascii_lowercase();
    let is_archive = lower.ends_with(".zip")
        || lower.ends_with(".tar")
        || lower.ends_with(".tar.gz")
        || lower.ends_with(".tgz");

    if config.scan_archives && is_archive && meta.len() <= config.max_archive_bytes {
        if let Ok(bytes) = fs::read(path) {
            stats.archives_scanned += 1;
            findings.extend(audit_archive_bytes(&bytes, &display, config));
        }
        return;
    }

    if config.scan_content && meta.len() <= config.max_file_bytes {
        if let Ok(content) = read_utf8_bounded(path, config.max_file_bytes as usize) {
            findings.extend(rules::check_secret_content(&display, &content));
        }
    }
}

fn inspect_symlink(path: &Path, canonical_root: &Path, findings: &mut Vec<Finding>) {
    let display = path.display().to_string();
    let target = match fs::read_link(path) {
        Ok(t) => t,
        Err(_) => return,
    };
    let target_str = target.display().to_string();

    // If the symlink target resolves on disk, check canonical path containment.
    let resolved_candidate = if target.is_absolute() {
        target.clone()
    } else {
        path.parent().unwrap_or(canonical_root).join(&target)
    };

    let escapes = match fs::canonicalize(&resolved_candidate) {
        Ok(canonical_target) => !canonical_target.starts_with(canonical_root),
        Err(_) => {
            // Broken symlink: lexically normalize candidate against canonical_root.
            let normalized = lexical_normalize(&resolved_candidate);
            !normalized.starts_with(canonical_root)
        }
    };

    if escapes {
        findings.push(Finding {
            rule_id: "PG009".to_string(),
            severity: Severity::Critical,
            path: display,
            message: format!("symlink target '{target_str}' escapes scan root"),
            detail: Some(format!("root={}", canonical_root.display())),
        });
    }
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn read_utf8_bounded(path: &Path, limit: usize) -> io::Result<String> {
    let file = fs::File::open(path)?;
    let mut buf = Vec::new();
    file.take(limit as u64).read_to_end(&mut buf)?;
    // Skip obvious binary files containing NUL bytes.
    if buf.contains(&0) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "binary file"));
    }
    String::from_utf8(buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}
