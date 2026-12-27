//! Zero-dependency ZIP metadata parser for Zip-Slip, symlink, duplicate-entry,
//! and compression-ratio zip-bomb checks without extracting or decompressing bytes.

use std::collections::HashSet;

use crate::model::{Finding, ScanConfig, Severity};
use crate::rules;

const SIG_LFH: u32 = 0x0403_4b50;
const SIG_CDH: u32 = 0x0201_4b50;
const SIG_EOCD: u32 = 0x0605_4b50;
const MAX_EOCD_SEARCH: usize = 65_535 + 22;

/// Returns `true` if `data` starts with a standard ZIP signature.
pub fn looks_like_zip(data: &[u8]) -> bool {
    data.len() >= 4
        && matches!(
            read_u32_le(data, 0),
            Some(SIG_LFH) | Some(SIG_CDH) | Some(SIG_EOCD)
        )
}

/// Audits ZIP archive metadata from Central Directory headers (or Local File Headers as fallback).
pub fn scan_zip_bytes(data: &[u8], source: &str, config: &ScanConfig) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut seen_lower: HashSet<String> = HashSet::new();

    if let Some(eocd_off) = find_eocd(data) {
        let total_entries = read_u16_le(data, eocd_off + 10).unwrap_or(0) as usize;
        let cd_size = read_u32_le(data, eocd_off + 12).unwrap_or(0) as usize;
        let cd_offset = read_u32_le(data, eocd_off + 16).unwrap_or(0) as usize;

        if cd_offset == 0xffff_ffff || total_entries == 0xffff {
            findings.push(Finding {
                rule_id: "PG033".to_string(),
                severity: Severity::Medium,
                path: source.to_string(),
                message: "ZIP64 archive markers detected; falling back to local header scan"
                    .to_string(),
                detail: None,
            });
            scan_local_headers(data, source, config, &mut seen_lower, &mut findings);
            return findings;
        }

        if total_entries > config.max_archive_entries {
            findings.push(Finding {
                rule_id: "PG032".to_string(),
                severity: Severity::High,
                path: source.to_string(),
                message: format!(
                    "ZIP entry count ({total_entries}) exceeded limit ({})",
                    config.max_archive_entries
                ),
                detail: None,
            });
        }

        let cd_end = cd_offset.saturating_add(cd_size).min(data.len());
        let mut pos = cd_offset;
        let mut count = 0usize;

        while pos + 46 <= cd_end && count < config.max_archive_entries {
            if read_u32_le(data, pos) != Some(SIG_CDH) {
                findings.push(Finding {
                    rule_id: "PG033".to_string(),
                    severity: Severity::Medium,
                    path: source.to_string(),
                    message: format!("invalid ZIP central directory signature at offset {pos}"),
                    detail: None,
                });
                break;
            }
            let ver_made_by = read_u16_le(data, pos + 4).unwrap_or(0);
            let comp_size = read_u32_le(data, pos + 20).unwrap_or(0) as u64;
            let uncomp_size = read_u32_le(data, pos + 24).unwrap_or(0) as u64;
            let name_len = read_u16_le(data, pos + 28).unwrap_or(0) as usize;
            let extra_len = read_u16_le(data, pos + 30).unwrap_or(0) as usize;
            let comment_len = read_u16_le(data, pos + 32).unwrap_or(0) as usize;
            let ext_attr = read_u32_le(data, pos + 38).unwrap_or(0);

            let name_start = pos + 46;
            let Some(name_end) = name_start.checked_add(name_len) else {
                break;
            };
            if name_end > data.len() {
                findings.push(Finding {
                    rule_id: "PG033".to_string(),
                    severity: Severity::Medium,
                    path: source.to_string(),
                    message: format!("truncated ZIP central directory filename at offset {pos}"),
                    detail: None,
                });
                break;
            }

            let name = String::from_utf8_lossy(&data[name_start..name_end]).into_owned();
            inspect_zip_entry(
                &name,
                comp_size,
                uncomp_size,
                ver_made_by,
                ext_attr,
                source,
                config,
                &mut seen_lower,
                &mut findings,
            );

            count += 1;
            let step = 46usize
                .saturating_add(name_len)
                .saturating_add(extra_len)
                .saturating_add(comment_len);
            pos = pos.saturating_add(step);
        }
    } else {
        findings.push(Finding {
            rule_id: "PG033".to_string(),
            severity: Severity::Medium,
            path: source.to_string(),
            message: "ZIP end-of-central-directory record missing; scanning local headers"
                .to_string(),
            detail: None,
        });
        scan_local_headers(data, source, config, &mut seen_lower, &mut findings);
    }

    findings
}

fn scan_local_headers(
    data: &[u8],
    source: &str,
    config: &ScanConfig,
    seen_lower: &mut HashSet<String>,
    findings: &mut Vec<Finding>,
) {
    let mut pos = 0usize;
    let mut count = 0usize;
    while pos + 30 <= data.len() && count < config.max_archive_entries {
        if read_u32_le(data, pos) != Some(SIG_LFH) {
            break;
        }
        let comp_size = read_u32_le(data, pos + 18).unwrap_or(0) as u64;
        let uncomp_size = read_u32_le(data, pos + 22).unwrap_or(0) as u64;
        let name_len = read_u16_le(data, pos + 26).unwrap_or(0) as usize;
        let extra_len = read_u16_le(data, pos + 28).unwrap_or(0) as usize;

        let name_start = pos + 30;
        let Some(name_end) = name_start.checked_add(name_len) else {
            break;
        };
        if name_end > data.len() {
            break;
        }
        let name = String::from_utf8_lossy(&data[name_start..name_end]).into_owned();
        inspect_zip_entry(
            &name,
            comp_size,
            uncomp_size,
            0,
            0,
            source,
            config,
            seen_lower,
            findings,
        );

        count += 1;
        let next = name_end
            .saturating_add(extra_len)
            .saturating_add(comp_size as usize);
        if next <= pos {
            break;
        }
        pos = next;
    }
}

#[allow(clippy::too_many_arguments)]
fn inspect_zip_entry(
    name: &str,
    comp_size: u64,
    uncomp_size: u64,
    ver_made_by: u16,
    ext_attr: u32,
    source: &str,
    config: &ScanConfig,
    seen_lower: &mut HashSet<String>,
    findings: &mut Vec<Finding>,
) {
    let display = format!("{source}:{name}");
    findings.extend(rules::check_entry_path(name, source));

    let lower = name.replace('\\', "/").to_ascii_lowercase();
    if !lower.is_empty() && !seen_lower.insert(lower) {
        findings.push(Finding {
            rule_id: "PG030".to_string(),
            severity: Severity::Medium,
            path: display.clone(),
            message: "duplicate case-insensitive ZIP entry detected".to_string(),
            detail: None,
        });
    }

    if uncomp_size >= config.bomb_min_uncompressed_bytes {
        let ratio = if comp_size == 0 {
            f64::INFINITY
        } else {
            uncomp_size as f64 / comp_size as f64
        };
        if ratio > config.max_compression_ratio {
            findings.push(Finding {
                rule_id: "PG031".to_string(),
                severity: Severity::High,
                path: display.clone(),
                message: format!(
                    "potential zip bomb: compression ratio {ratio:.1}:1 exceeds {:.1}:1",
                    config.max_compression_ratio
                ),
                detail: Some(format!(
                    "compressed={comp_size} bytes, uncompressed={uncomp_size} bytes"
                )),
            });
        }
    }

    // Unix creator OS is 3 in upper byte of version-made-by.
    if (ver_made_by >> 8) == 3 {
        let unix_mode = (ext_attr >> 16) & 0xffff;
        let file_type = unix_mode & 0o170000;
        let is_dir = file_type == 0o040000 || name.ends_with('/');
        if file_type == 0o120000 {
            findings.push(Finding {
                rule_id: "PG009".to_string(),
                severity: Severity::Critical,
                path: display.clone(),
                message: "ZIP entry carries Unix symlink file mode (0120000)".to_string(),
                detail: Some("Verify symlink target before extracting".to_string()),
            });
        } else if unix_mode != 0 {
            findings.extend(rules::check_unix_mode(&display, unix_mode, is_dir));
        }
    }

    if !name.ends_with('/') {
        if let Some(f) = rules::check_secret_filename(name) {
            findings.push(Finding { path: display, ..f });
        }
    }
}

fn find_eocd(data: &[u8]) -> Option<usize> {
    if data.len() < 22 {
        return None;
    }
    let min_pos = data.len().saturating_sub(MAX_EOCD_SEARCH);
    for i in (min_pos..=data.len() - 22).rev() {
        if read_u32_le(data, i) == Some(SIG_EOCD) {
            return Some(i);
        }
    }
    None
}

fn read_u16_le(data: &[u8], offset: usize) -> Option<u16> {
    let bytes = data.get(offset..offset + 2)?;
    Some(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn read_u32_le(data: &[u8], offset: usize) -> Option<u32> {
    let bytes = data.get(offset..offset + 4)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}
