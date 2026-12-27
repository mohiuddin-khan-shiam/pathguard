//! Deterministic output renderers: terminal, JSON, Markdown, and SARIF 2.1.0.

use std::fmt::Write as _;

use crate::model::{ScanReport, Severity};
use crate::rules;

/// Supported report serialization formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    Terminal,
    Json,
    Markdown,
    Sarif,
}

impl OutputFormat {
    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "terminal" | "text" => Some(OutputFormat::Terminal),
            "json" => Some(OutputFormat::Json),
            "markdown" | "md" => Some(OutputFormat::Markdown),
            "sarif" => Some(OutputFormat::Sarif),
            _ => None,
        }
    }
}

/// Renders `report` into a `String` using the requested format.
pub fn render(report: &ScanReport, format: OutputFormat) -> String {
    match format {
        OutputFormat::Terminal => render_terminal(report),
        OutputFormat::Json => render_json(report),
        OutputFormat::Markdown => render_markdown(report),
        OutputFormat::Sarif => render_sarif(report),
    }
}

/// Renders a concise human-readable terminal report.
pub fn render_terminal(report: &ScanReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "pathguard report for {} (files={}, dirs={}, archives={}, symlinks={})",
        report.target,
        report.files_scanned,
        report.dirs_scanned,
        report.archives_scanned,
        report.symlinks_scanned
    );
    if report.findings.is_empty() {
        let _ = writeln!(out, "OK: no findings detected.");
        return out;
    }

    for f in &report.findings {
        let _ = writeln!(
            out,
            "[{}] {} {} - {}",
            f.severity.as_str().to_uppercase(),
            f.rule_id,
            f.path,
            f.message
        );
        if let Some(detail) = &f.detail {
            let _ = writeln!(out, "    detail: {detail}");
        }
    }

    let _ = writeln!(
        out,
        "\nSummary: total={} critical={} high={} medium={} low={} info={}",
        report.findings.len(),
        report.count_by_severity(Severity::Critical),
        report.count_by_severity(Severity::High),
        report.count_by_severity(Severity::Medium),
        report.count_by_severity(Severity::Low),
        report.count_by_severity(Severity::Info)
    );
    out
}

/// Renders a structured JSON report using zero external dependencies.
pub fn render_json(report: &ScanReport) -> String {
    let mut out = String::new();
    out.push_str("{\n");
    let _ = writeln!(out, "  \"target\": \"{}\",", json_escape(&report.target));
    let _ = writeln!(out, "  \"summary\": {{");
    let _ = writeln!(out, "    \"files_scanned\": {},", report.files_scanned);
    let _ = writeln!(out, "    \"dirs_scanned\": {},", report.dirs_scanned);
    let _ = writeln!(
        out,
        "    \"archives_scanned\": {},",
        report.archives_scanned
    );
    let _ = writeln!(
        out,
        "    \"symlinks_scanned\": {},",
        report.symlinks_scanned
    );
    let _ = writeln!(out, "    \"total_findings\": {},", report.findings.len());
    let _ = writeln!(
        out,
        "    \"critical\": {},",
        report.count_by_severity(Severity::Critical)
    );
    let _ = writeln!(
        out,
        "    \"high\": {},",
        report.count_by_severity(Severity::High)
    );
    let _ = writeln!(
        out,
        "    \"medium\": {},",
        report.count_by_severity(Severity::Medium)
    );
    let _ = writeln!(
        out,
        "    \"low\": {},",
        report.count_by_severity(Severity::Low)
    );
    let _ = writeln!(
        out,
        "    \"info\": {}",
        report.count_by_severity(Severity::Info)
    );
    out.push_str("  },\n");
    out.push_str("  \"findings\": [");

    if !report.findings.is_empty() {
        out.push('\n');
        for (idx, f) in report.findings.iter().enumerate() {
            out.push_str("    {\n");
            let _ = writeln!(out, "      \"rule_id\": \"{}\",", json_escape(&f.rule_id));
            let _ = writeln!(out, "      \"severity\": \"{}\",", f.severity.as_str());
            let _ = writeln!(out, "      \"path\": \"{}\",", json_escape(&f.path));
            let _ = writeln!(out, "      \"message\": \"{}\",", json_escape(&f.message));
            match &f.detail {
                Some(d) => {
                    let _ = writeln!(out, "      \"detail\": \"{}\"", json_escape(d));
                }
                None => {
                    let _ = writeln!(out, "      \"detail\": null");
                }
            }
            if idx + 1 < report.findings.len() {
                out.push_str("    },\n");
            } else {
                out.push_str("    }\n");
            }
        }
        out.push_str("  ]\n");
    } else {
        out.push_str("]\n");
    }
    out.push_str("}\n");
    out
}

/// Renders a GitHub-flavored Markdown security audit summary.
pub fn render_markdown(report: &ScanReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "## pathguard Audit Report\n");
    let _ = writeln!(
        out,
        "**Target:** `{}` | **Files:** {} | **Archives:** {} \
         | **Symlinks:** {} | **Findings:** {}\n",
        report.target,
        report.files_scanned,
        report.archives_scanned,
        report.symlinks_scanned,
        report.findings.len()
    );
    if report.findings.is_empty() {
        let _ = writeln!(out, "No security findings detected.");
        return out;
    }

    out.push_str("| Severity | Rule | Path | Message |\n");
    out.push_str("| --- | --- | --- | --- |\n");
    for f in &report.findings {
        let p = f.path.replace('|', "\\|");
        let m = f.message.replace('|', "\\|");
        let _ = writeln!(
            out,
            "| `{}` | `{}` | `{}` | {} |",
            f.severity.as_str().to_uppercase(),
            f.rule_id,
            p,
            m
        );
    }
    out
}

/// Renders a SARIF 2.1.0 report compatible with GitHub Code Scanning.
pub fn render_sarif(report: &ScanReport) -> String {
    let mut out = String::new();
    out.push_str("{\n");
    out.push_str("  \"$schema\": \"https://json.schemastore.org/sarif-2.1.0.json\",\n");
    out.push_str("  \"version\": \"2.1.0\",\n");
    out.push_str("  \"runs\": [\n");
    out.push_str("    {\n");
    out.push_str("      \"tool\": {\n");
    out.push_str("        \"driver\": {\n");
    out.push_str("          \"name\": \"pathguard\",\n");
    let _ = writeln!(
        out,
        "          \"version\": \"{}\",",
        env!("CARGO_PKG_VERSION")
    );
    out.push_str("          \"rules\": [\n");

    let catalog = rules::all_rules();
    for (idx, r) in catalog.iter().enumerate() {
        out.push_str("            {\n");
        let _ = writeln!(out, "              \"id\": \"{}\",", json_escape(r.id));
        let _ = writeln!(out, "              \"name\": \"{}\",", json_escape(r.name));
        let _ = writeln!(
            out,
            "              \"shortDescription\": {{ \"text\": \"{}\" }},",
            json_escape(r.description)
        );
        let _ = writeln!(
            out,
            "              \"defaultConfiguration\": {{ \"level\": \"{}\" }}",
            r.default_severity.sarif_level()
        );
        if idx + 1 < catalog.len() {
            out.push_str("            },\n");
        } else {
            out.push_str("            }\n");
        }
    }

    out.push_str("          ]\n");
    out.push_str("        }\n");
    out.push_str("      },\n");
    out.push_str("      \"results\": [");

    if !report.findings.is_empty() {
        out.push('\n');
        for (idx, f) in report.findings.iter().enumerate() {
            out.push_str("        {\n");
            let _ = writeln!(
                out,
                "          \"ruleId\": \"{}\",",
                json_escape(&f.rule_id)
            );
            let _ = writeln!(
                out,
                "          \"level\": \"{}\",",
                f.severity.sarif_level()
            );
            let _ = writeln!(
                out,
                "          \"message\": {{ \"text\": \"{}\" }},",
                json_escape(&f.message)
            );
            out.push_str("          \"locations\": [\n");
            out.push_str("            {\n");
            out.push_str("              \"physicalLocation\": {\n");
            out.push_str("                \"artifactLocation\": {\n");
            let _ = writeln!(
                out,
                "                  \"uri\": \"{}\"",
                json_escape(&f.path.replace('\\', "/"))
            );
            out.push_str("                }\n");
            out.push_str("              }\n");
            out.push_str("            }\n");
            out.push_str("          ]\n");
            if idx + 1 < report.findings.len() {
                out.push_str("        },\n");
            } else {
                out.push_str("        }\n");
            }
        }
        out.push_str("      ]\n");
    } else {
        out.push_str("]\n");
    }

    out.push_str("    }\n");
    out.push_str("  ]\n");
    out.push_str("}\n");
    out
}

/// Escapes a string for safe embedding inside a JSON double-quoted value.
pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}
