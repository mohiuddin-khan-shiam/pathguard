//! Core data types shared across scanners, rule checks, and report formatters.

use std::fmt;

/// Deterministic severity levels ordered from lowest to highest risk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    /// Returns the lowercase canonical name of this severity.
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }

    /// Maps severity to SARIF 2.1.0 result level.
    pub fn sarif_level(self) -> &'static str {
        match self {
            Severity::Critical | Severity::High => "error",
            Severity::Medium => "warning",
            Severity::Low | Severity::Info => "note",
        }
    }

    /// Parses a severity name case-insensitively.
    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "info" => Some(Severity::Info),
            "low" => Some(Severity::Low),
            "medium" | "med" => Some(Severity::Medium),
            "high" => Some(Severity::High),
            "critical" | "crit" => Some(Severity::Critical),
            _ => None,
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Static metadata describing a security audit rule.
#[derive(Debug, Clone, Copy)]
pub struct RuleMeta {
    pub id: &'static str,
    pub name: &'static str,
    pub default_severity: Severity,
    pub description: &'static str,
}

/// A single finding emitted during filesystem or archive auditing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub rule_id: String,
    pub severity: Severity,
    pub path: String,
    pub message: String,
    pub detail: Option<String>,
}

/// Configuration controlling filesystem and archive security checks.
#[derive(Debug, Clone)]
pub struct ScanConfig {
    pub max_depth: usize,
    pub max_file_bytes: u64,
    pub max_archive_bytes: u64,
    pub max_archive_entries: usize,
    pub max_compression_ratio: f64,
    pub bomb_min_uncompressed_bytes: u64,
    pub scan_archives: bool,
    pub scan_content: bool,
    pub fail_on: Severity,
    pub ignore_prefixes: Vec<String>,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            max_depth: 64,
            max_file_bytes: 2 * 1024 * 1024,
            max_archive_bytes: 64 * 1024 * 1024,
            max_archive_entries: 50_000,
            max_compression_ratio: 100.0,
            bomb_min_uncompressed_bytes: 10 * 1024 * 1024,
            scan_archives: true,
            scan_content: true,
            fail_on: Severity::High,
            ignore_prefixes: vec![".git".to_string()],
        }
    }
}

/// Complete output of a filesystem or archive audit.
#[derive(Debug, Clone)]
pub struct ScanReport {
    pub target: String,
    pub files_scanned: usize,
    pub dirs_scanned: usize,
    pub archives_scanned: usize,
    pub symlinks_scanned: usize,
    pub findings: Vec<Finding>,
}

impl ScanReport {
    /// Returns the highest severity present in `findings`, if any.
    pub fn max_severity(&self) -> Option<Severity> {
        self.findings.iter().map(|f| f.severity).max()
    }

    /// Counts findings matching the given severity.
    pub fn count_by_severity(&self, sev: Severity) -> usize {
        self.findings.iter().filter(|f| f.severity == sev).count()
    }

    /// Computes deterministic CLI exit code:
    /// `0` = clean (or below `fail_on`), `1` = finding at/above `fail_on`, `2` = critical finding.
    pub fn exit_code(&self, fail_on: Severity) -> u8 {
        match self.max_severity() {
            Some(Severity::Critical) => 2,
            Some(max) if max >= fail_on => 1,
            _ => 0,
        }
    }
}
