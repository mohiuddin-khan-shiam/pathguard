//! Zero-dependency POSIX/ustar/GNU TAR metadata parser for Tar-Slip and link-escape auditing.

use std::collections::HashSet;

use crate::model::{Finding, ScanConfig, Severity};
use crate::rules;

const TAR_BLOCK: usize = 512;

/// Audits an uncompressed TAR archive byte slice without extracting any files.
pub fn scan_tar_bytes(data: &[u8], source: &str, config: &ScanConfig) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut seen_lower: HashSet<String> = HashSet::new();
    let mut offset = 0usize;
    let mut entries = 0usize;

    let mut pending_long_name: Option<String> = None;
    let mut pending_long_link: Option<String> = None;
    let mut pax_path: Option<String> = None;
    let mut pax_linkpath: Option<String> = None;

    while offset + TAR_BLOCK <= data.len() {
        let header = &data[offset..offset + TAR_BLOCK];
        if header.iter().all(|&b| b == 0) {
            break;
        }

        if !verify_checksum(header) {
            findings.push(Finding {
                rule_id: "PG033".to_string(),
                severity: Severity::Medium,
                path: source.to_string(),
                message: format!("invalid TAR header checksum at offset {offset}"),
                detail: None,
            });
            break;
        }

        let size = match parse_tar_size(&header[124..136]) {
            Some(sz) => sz,
            None => {
                findings.push(Finding {
                    rule_id: "PG033".to_string(),
                    severity: Severity::Medium,
                    path: source.to_string(),
                    message: format!("invalid TAR entry size field at offset {offset}"),
                    detail: None,
                });
                break;
            }
        };

        let typeflag = header[156];
        let payload_start = offset + TAR_BLOCK;
        let payload_end = match payload_start.checked_add(size) {
            Some(end) if end <= data.len() => end,
            _ => {
                findings.push(Finding {
                    rule_id: "PG033".to_string(),
                    severity: Severity::Medium,
                    path: source.to_string(),
                    message: format!("truncated TAR entry payload at offset {offset}"),
                    detail: Some(format!("expected {size} byte(s)")),
                });
                break;
            }
        };

        let padded_size = align_up_block(size);
        let next_offset = match payload_start.checked_add(padded_size) {
            Some(next) => next,
            None => break,
        };

        // Handle GNU LongName ('L'), GNU LongLink ('K'), and PAX extended header ('x').
        if typeflag == b'L' {
            let raw = trim_nul(&data[payload_start..payload_end]);
            pending_long_name = Some(String::from_utf8_lossy(raw).into_owned());
            offset = next_offset;
            continue;
        }
        if typeflag == b'K' {
            let raw = trim_nul(&data[payload_start..payload_end]);
            pending_long_link = Some(String::from_utf8_lossy(raw).into_owned());
            offset = next_offset;
            continue;
        }
        if typeflag == b'x' {
            parse_pax_records(
                &data[payload_start..payload_end],
                &mut pax_path,
                &mut pax_linkpath,
            );
            offset = next_offset;
            continue;
        }
        if typeflag == b'g' {
            offset = next_offset;
            continue;
        }

        entries += 1;
        if entries > config.max_archive_entries {
            findings.push(Finding {
                rule_id: "PG032".to_string(),
                severity: Severity::High,
                path: source.to_string(),
                message: format!(
                    "TAR entry count exceeded limit ({})",
                    config.max_archive_entries
                ),
                detail: None,
            });
            break;
        }

        let name = pax_path
            .take()
            .or_else(|| pending_long_name.take())
            .unwrap_or_else(|| extract_ustar_name(header));
        let linkname = pax_linkpath
            .take()
            .or_else(|| pending_long_link.take())
            .unwrap_or_else(|| String::from_utf8_lossy(trim_nul(&header[157..257])).into_owned());

        findings.extend(rules::check_entry_path(&name, source));

        let lower = name.replace('\\', "/").to_ascii_lowercase();
        if !lower.is_empty() && !seen_lower.insert(lower) {
            findings.push(Finding {
                rule_id: "PG030".to_string(),
                severity: Severity::Medium,
                path: format!("{source}:{name}"),
                message: "duplicate case-insensitive TAR entry detected".to_string(),
                detail: None,
            });
        }

        if typeflag == b'1' || typeflag == b'2' {
            findings.extend(rules::check_archive_link_target(&name, &linkname, source));
        }

        if let Some(mode) = parse_octal(&header[100..108]) {
            let is_dir = typeflag == b'5' || name.ends_with('/');
            findings.extend(rules::check_unix_mode(
                &format!("{source}:{name}"),
                mode as u32,
                is_dir,
            ));
        }

        if typeflag == b'0' || typeflag == 0 {
            if let Some(f) = rules::check_secret_filename(&name) {
                findings.push(Finding {
                    path: format!("{source}:{name}"),
                    ..f
                });
            }
        }

        offset = next_offset;
    }

    findings
}

fn verify_checksum(header: &[u8]) -> bool {
    let expected = match parse_octal(&header[148..156]) {
        Some(v) => v as u32,
        None => return false,
    };

    let mut unsigned_sum: u32 = 0;
    let mut signed_sum: i32 = 0;
    for (idx, &byte) in header.iter().enumerate() {
        let b = if (148..156).contains(&idx) {
            b' '
        } else {
            byte
        };
        unsigned_sum += b as u32;
        signed_sum += (b as i8) as i32;
    }

    unsigned_sum == expected || (signed_sum >= 0 && signed_sum as u32 == expected)
}

fn extract_ustar_name(header: &[u8]) -> String {
    let name = String::from_utf8_lossy(trim_nul(&header[0..100])).into_owned();
    let is_ustar = header[257..262] == *b"ustar";
    if is_ustar {
        let prefix = String::from_utf8_lossy(trim_nul(&header[345..500])).into_owned();
        if !prefix.is_empty() {
            return format!("{prefix}/{name}");
        }
    }
    name
}

fn parse_octal(field: &[u8]) -> Option<u64> {
    let s = trim_nul(field);
    let mut value: u64 = 0;
    let mut saw_digit = false;
    for &b in s {
        if b == b' ' || b == b'\t' {
            if saw_digit {
                break;
            }
            continue;
        }
        if (b'0'..=b'7').contains(&b) {
            saw_digit = true;
            value = value.checked_mul(8)?.checked_add((b - b'0') as u64)?;
        } else {
            return None;
        }
    }
    if saw_digit {
        Some(value)
    } else {
        Some(0)
    }
}

fn parse_tar_size(field: &[u8]) -> Option<usize> {
    if field.first().is_some_and(|&b| b & 0x80 != 0) {
        // GNU base-256 positive integer encoding.
        let mut val: u64 = (field[0] & 0x7f) as u64;
        for &b in &field[1..] {
            val = val.checked_shl(8)?.checked_add(b as u64)?;
        }
        return usize::try_from(val).ok();
    }
    let val = parse_octal(field)?;
    usize::try_from(val).ok()
}

fn trim_nul(field: &[u8]) -> &[u8] {
    match field.iter().position(|&b| b == 0) {
        Some(pos) => &field[..pos],
        None => field,
    }
}

fn align_up_block(size: usize) -> usize {
    let rem = size % TAR_BLOCK;
    if rem == 0 {
        size
    } else {
        size + (TAR_BLOCK - rem)
    }
}

fn parse_pax_records(buf: &[u8], out_path: &mut Option<String>, out_linkpath: &mut Option<String>) {
    let mut pos = 0usize;
    while pos < buf.len() {
        let Some(space_rel) = buf[pos..].iter().position(|&b| b == b' ') else {
            break;
        };
        let len_bytes = &buf[pos..pos + space_rel];
        let Ok(len_str) = std::str::from_utf8(len_bytes) else {
            break;
        };
        let Ok(rec_len) = len_str.parse::<usize>() else {
            break;
        };
        if rec_len == 0 || pos + rec_len > buf.len() || space_rel + 1 >= rec_len {
            break;
        }
        let body = &buf[pos + space_rel + 1..pos + rec_len];
        let body = body.strip_suffix(b"\n").unwrap_or(body);
        if let Some(eq) = body.iter().position(|&b| b == b'=') {
            let key = &body[..eq];
            let val = String::from_utf8_lossy(&body[eq + 1..]).into_owned();
            if key == b"path" {
                *out_path = Some(val);
            } else if key == b"linkpath" {
                *out_linkpath = Some(val);
            }
        }
        pos += rec_len;
    }
}
