//! Zero-dependency command-line interface for `pathguard`.

use std::io::Write;
use std::path::Path;

use crate::model::{ScanConfig, Severity};
use crate::report::{self, OutputFormat};
use crate::rules;

/// Executes the CLI with `args` (excluding argv[0]) and returns a process exit code.
pub fn run(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> u8 {
    let Some(cmd) = args.first() else {
        print_usage(stderr);
        return 3;
    };

    match cmd.as_str() {
        "scan" => run_target_cmd(&args[1..], false, stdout, stderr),
        "archive" => run_target_cmd(&args[1..], true, stdout, stderr),
        "rules" => {
            for r in rules::all_rules() {
                let _ = writeln!(
                    stdout,
                    "{} [{}] {} - {}",
                    r.id,
                    r.default_severity.as_str().to_uppercase(),
                    r.name,
                    r.description
                );
            }
            0
        }
        "version" | "-v" | "--version" => {
            let _ = writeln!(stdout, "pathguard {}", env!("CARGO_PKG_VERSION"));
            0
        }
        "help" | "-h" | "--help" => {
            print_usage(stdout);
            0
        }
        other => {
            let _ = writeln!(stderr, "unknown command: {other}\n");
            print_usage(stderr);
            3
        }
    }
}

fn run_target_cmd(
    args: &[String],
    archive_only: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> u8 {
    let mut cfg = ScanConfig::default();
    let mut format = OutputFormat::Terminal;
    let mut target: Option<String> = None;

    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "--format" => {
                let Some(val) = args.get(i + 1) else {
                    let _ = writeln!(stderr, "missing value for --format");
                    return 3;
                };
                match OutputFormat::parse_str(val) {
                    Some(f) => format = f,
                    None => {
                        let _ = writeln!(
                            stderr,
                            "unsupported format '{val}' \
                             (expected terminal, json, markdown, or sarif)"
                        );
                        return 3;
                    }
                }
                i += 2;
            }
            "--fail-on" => {
                let Some(val) = args.get(i + 1) else {
                    let _ = writeln!(stderr, "missing value for --fail-on");
                    return 3;
                };
                match Severity::parse_str(val) {
                    Some(s) => cfg.fail_on = s,
                    None => {
                        let _ = writeln!(stderr, "invalid severity '{val}'");
                        return 3;
                    }
                }
                i += 2;
            }
            "--max-depth" => {
                let Some(val) = args.get(i + 1) else {
                    let _ = writeln!(stderr, "missing value for --max-depth");
                    return 3;
                };
                match val.parse::<usize>() {
                    Ok(n) => cfg.max_depth = n,
                    Err(_) => {
                        let _ = writeln!(stderr, "invalid integer for --max-depth: '{val}'");
                        return 3;
                    }
                }
                i += 2;
            }
            "--max-ratio" => {
                let Some(val) = args.get(i + 1) else {
                    let _ = writeln!(stderr, "missing value for --max-ratio");
                    return 3;
                };
                match val.parse::<f64>() {
                    Ok(n) if n.is_finite() && n > 0.0 => cfg.max_compression_ratio = n,
                    _ => {
                        let _ = writeln!(
                            stderr,
                            "invalid positive number for --max-ratio: '{val}'"
                        );
                        return 3;
                    }
                }
                i += 2;
            }
            "--ignore" => {
                let Some(val) = args.get(i + 1) else {
                    let _ = writeln!(stderr, "missing value for --ignore");
                    return 3;
                };
                cfg.ignore_prefixes.push(val.clone());
                i += 2;
            }
            "--no-archives" => {
                cfg.scan_archives = false;
                i += 1;
            }
            "--no-content" => {
                cfg.scan_content = false;
                i += 1;
            }
            "-h" | "--help" => {
                print_usage(stdout);
                return 0;
            }
            s if s.starts_with('-') => {
                let _ = writeln!(stderr, "unknown flag: {s}");
                return 3;
            }
            _ => {
                if target.is_some() {
                    let _ = writeln!(stderr, "unexpected extra argument: {arg}");
                    return 3;
                }
                target = Some(arg.to_string());
                i += 1;
            }
        }
    }

    let Some(target_str) = target else {
        let _ = writeln!(stderr, "missing target path");
        print_usage(stderr);
        return 3;
    };
    let path = Path::new(&target_str);

    let result = if archive_only {
        crate::audit_archive(path, &cfg)
    } else {
        crate::audit_path(path, &cfg)
    };

    match result {
        Ok(report) => {
            let rendered = report::render(&report, format);
            let _ = stdout.write_all(rendered.as_bytes());
            report.exit_code(cfg.fail_on)
        }
        Err(err) => {
            let _ = writeln!(stderr, "audit failed for '{target_str}': {err}");
            3
        }
    }
}

fn print_usage(w: &mut dyn Write) {
    let _ = writeln!(
        w,
        "pathguard {} - zero-dependency filesystem & archive security auditor

Usage:
  pathguard scan [flags] <path>
  pathguard archive [flags] <file.tar|file.zip>
  pathguard rules
  pathguard version
  pathguard help

Flags:
  --format <fmt>      terminal, json, markdown, or sarif (default: terminal)
  --fail-on <sev>     info, low, medium, high, or critical (default: high)
  --max-depth <n>     maximum recursion depth (default: 64)
  --max-ratio <f>     max ZIP compression ratio before flagging (default: 100.0)
  --ignore <name>     skip directory/file name (repeatable)
  --no-archives       skip inspecting embedded archives during scan
  --no-content        skip scanning text file contents for tokens

Exit codes:
  0  Clean (or all findings below --fail-on threshold)
  1  Findings at or above --fail-on (non-critical)
  2  Critical finding detected
  3  Usage or I/O error",
        env!("CARGO_PKG_VERSION")
    );
}
