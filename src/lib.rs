//! `pathguard` is a zero-dependency filesystem security, symlink-escape,
//! permission, secret, and Zip/Tar-Slip archive metadata auditor.

pub mod cli;
pub mod model;
pub mod report;
pub mod rules;
pub mod scanner;
pub mod tar_check;
pub mod zip_check;

use std::fs;
use std::io;
use std::path::Path;

use model::{Finding, ScanConfig, ScanReport, Severity};

/// Audits a filesystem directory or single file without following symlink loops
/// and without extracting any archive contents.
pub fn audit_path(root: &Path, config: &ScanConfig) -> io::Result<ScanReport> {
    let mut findings = Vec::new();
    let stats = scanner::scan_path(root, config, &mut findings)?;
    Ok(finalize_report(
        root.display().to_string(),
        findings,
        stats.files_scanned,
        stats.dirs_scanned,
        stats.archives_scanned,
        stats.symlinks_scanned,
    ))
}

/// Audits a single archive file (`.tar` or `.zip`) strictly from metadata headers
/// without extracting or decompressing payload bytes.
pub fn audit_archive(path: &Path, config: &ScanConfig) -> io::Result<ScanReport> {
    let data = fs::read(path)?;
    let source = path.display().to_string();
    let findings = audit_archive_bytes(&data, &source, config);
    Ok(finalize_report(source, findings, 0, 0, 1, 0))
}

/// Audits raw archive bytes (detecting ZIP, uncompressed TAR, or gzip-compressed TAR).
pub fn audit_archive_bytes(data: &[u8], source: &str, config: &ScanConfig) -> Vec<Finding> {
    if zip_check::looks_like_zip(data) || source.to_ascii_lowercase().ends_with(".zip") {
        return zip_check::scan_zip_bytes(data, source, config);
    }
    if is_gzip_magic(data) {
        return vec![Finding {
            rule_id: "PG034".to_string(),
            severity: Severity::Info,
            path: source.to_string(),
            message: "gzip-compressed archive skipped \
                      (zero-dependency mode does not decompress gzip streams)"
                .to_string(),
            detail: Some(
                "Decompress to a raw .tar stream before auditing with pathguard".to_string(),
            ),
        }];
    }
    tar_check::scan_tar_bytes(data, source, config)
}

fn is_gzip_magic(data: &[u8]) -> bool {
    data.len() >= 2 && data[0] == 0x1f && data[1] == 0x8b
}

fn finalize_report(
    target: String,
    mut findings: Vec<Finding>,
    files_scanned: usize,
    dirs_scanned: usize,
    archives_scanned: usize,
    symlinks_scanned: usize,
) -> ScanReport {
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.path.cmp(&b.path))
    });
    ScanReport {
        target,
        files_scanned,
        dirs_scanned,
        archives_scanned,
        symlinks_scanned,
        findings,
    }
}
