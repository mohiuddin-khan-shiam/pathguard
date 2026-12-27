use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use pathguard::cli;
use pathguard::model::{ScanConfig, Severity};
use pathguard::report::{self, OutputFormat};
use pathguard::rules;
use pathguard::tar_check::scan_tar_bytes;
use pathguard::zip_check::scan_zip_bytes;
use pathguard::{audit_archive_bytes, audit_path};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn make_temp_dir(label: &str) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "pathguard_test_{}_{}_{}",
        label,
        std::process::id(),
        id
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn write_tar_header(
    out: &mut Vec<u8>,
    name: &str,
    mode: u32,
    size: usize,
    typeflag: u8,
    linkname: &str,
) {
    let mut hdr = [0u8; 512];
    let nb = name.as_bytes();
    let nlen = nb.len().min(100);
    hdr[..nlen].copy_from_slice(&nb[..nlen]);

    let mode_s = format!("{mode:07o}\0");
    hdr[100..108].copy_from_slice(mode_s.as_bytes());
    hdr[108..116].copy_from_slice(b"0000000\0");
    hdr[116..124].copy_from_slice(b"0000000\0");

    let size_s = format!("{size:011o}\0");
    hdr[124..136].copy_from_slice(size_s.as_bytes());
    hdr[136..148].copy_from_slice(b"00000000000\0");
    hdr[148..156].copy_from_slice(b"        ");
    hdr[156] = typeflag;

    let lb = linkname.as_bytes();
    let llen = lb.len().min(100);
    hdr[157..157 + llen].copy_from_slice(&lb[..llen]);
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");

    let sum: u32 = hdr.iter().map(|&b| b as u32).sum();
    let sum_s = format!("{sum:06o}\0 ");
    hdr[148..156].copy_from_slice(sum_s.as_bytes());

    out.extend_from_slice(&hdr);
}

fn append_tar_entry(
    out: &mut Vec<u8>,
    name: &str,
    mode: u32,
    typeflag: u8,
    linkname: &str,
    payload: &[u8],
) {
    write_tar_header(out, name, mode, payload.len(), typeflag, linkname);
    out.extend_from_slice(payload);
    let rem = payload.len() % 512;
    if rem != 0 {
        out.resize(out.len() + (512 - rem), 0);
    }
}

fn finish_tar(out: &mut Vec<u8>) {
    out.resize(out.len() + 1024, 0);
}

struct ZipSpec<'a> {
    name: &'a str,
    comp_size: u32,
    uncomp_size: u32,
    ver_made_by: u16,
    ext_attr: u32,
}

fn build_synthetic_zip(entries: &[ZipSpec<'_>]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut offsets = Vec::with_capacity(entries.len());

    for e in entries {
        offsets.push(out.len() as u32);
        let nb = e.name.as_bytes();
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes()); // LFH sig
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&8u16.to_le_bytes()); // method (deflate)
        out.extend_from_slice(&0u16.to_le_bytes()); // mod time
        out.extend_from_slice(&0u16.to_le_bytes()); // mod date
        out.extend_from_slice(&0u32.to_le_bytes()); // crc
        out.extend_from_slice(&0u32.to_le_bytes()); // stored payload omitted (comp_size in CDH)
        out.extend_from_slice(&e.uncomp_size.to_le_bytes());
        out.extend_from_slice(&(nb.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(nb);
    }

    let cd_start = out.len() as u32;
    for (e, &off) in entries.iter().zip(offsets.iter()) {
        let nb = e.name.as_bytes();
        out.extend_from_slice(&0x0201_4b50u32.to_le_bytes()); // CDH sig
        out.extend_from_slice(&e.ver_made_by.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&8u16.to_le_bytes()); // method
        out.extend_from_slice(&0u16.to_le_bytes()); // mod time
        out.extend_from_slice(&0u16.to_le_bytes()); // mod date
        out.extend_from_slice(&0u32.to_le_bytes()); // crc
        out.extend_from_slice(&e.comp_size.to_le_bytes());
        out.extend_from_slice(&e.uncomp_size.to_le_bytes());
        out.extend_from_slice(&(nb.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(&0u16.to_le_bytes()); // comment len
        out.extend_from_slice(&0u16.to_le_bytes()); // disk number
        out.extend_from_slice(&0u16.to_le_bytes()); // internal attr
        out.extend_from_slice(&e.ext_attr.to_le_bytes());
        out.extend_from_slice(&off.to_le_bytes());
        out.extend_from_slice(nb);
    }

    let cd_size = out.len() as u32 - cd_start;
    let count = entries.len() as u16;
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes()); // EOCD sig
    out.extend_from_slice(&0u16.to_le_bytes()); // disk
    out.extend_from_slice(&0u16.to_le_bytes()); // cd disk
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_start.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len
    out
}

#[test]
fn detects_path_traversal_and_reserved_names() {
    let f1 = rules::check_entry_path("../../etc/passwd", "a.zip");
    assert!(f1.iter().any(|f| f.rule_id == "PG007"));

    let f2 = rules::check_entry_path("C:\\Windows\\System32\\cmd.exe", "b.zip");
    assert!(f2.iter().any(|f| f.rule_id == "PG005"));
    assert!(f2.iter().any(|f| f.rule_id == "PG006"));

    let f3 = rules::check_entry_path("dir/CON.txt", "c.tar");
    assert!(f3.iter().any(|f| f.rule_id == "PG008"));

    let f4 = rules::check_entry_path("good\0evil.txt", "d.tar");
    assert!(f4.iter().any(|f| f.rule_id == "PG001"));

    let f5 = rules::check_entry_path("safe/subdir/file.txt", "e.tar");
    assert!(f5.is_empty(), "expected no findings, got {f5:?}");
}

#[test]
fn detects_tar_slip_symlink_and_pax_long_path() {
    let mut tar = Vec::new();
    append_tar_entry(&mut tar, "ok/readme.md", 0o644, b'0', "", b"hello");
    append_tar_entry(&mut tar, "../escape.sh", 0o755, b'0', "", b"echo hi");
    append_tar_entry(
        &mut tar,
        "links/bad",
        0o777,
        b'2',
        "../../../etc/shadow",
        b"",
    );
    let pax_entry = b"26 path=../pax_escape.txt\n";
    append_tar_entry(&mut tar, "PaxHeader/p", 0o644, b'x', "", pax_entry);
    append_tar_entry(&mut tar, "placeholder.txt", 0o644, b'0', "", b"x");
    finish_tar(&mut tar);

    let findings = scan_tar_bytes(&tar, "test.tar", &ScanConfig::default());
    assert!(findings.iter().any(|f| f.path.contains("../escape.sh")));
    assert!(findings.iter().any(|f| f.rule_id == "PG009"));
    assert!(findings
        .iter()
        .any(|f| f.path.contains("../pax_escape.txt")));
}

#[test]
fn detects_tar_bad_checksum_and_gzip_notice() {
    let bad = vec![0x41u8; 512];
    let findings = scan_tar_bytes(&bad, "bad.tar", &ScanConfig::default());
    assert!(findings.iter().any(|f| f.rule_id == "PG033"));

    let gz = vec![0x1f, 0x8b, 0x08, 0x00, 0x00];
    let gz_findings = audit_archive_bytes(&gz, "bundle.tar.gz", &ScanConfig::default());
    assert!(gz_findings.iter().any(|f| f.rule_id == "PG034"));
}

#[test]
fn detects_zip_slip_bomb_duplicate_and_symlink() {
    let zip = build_synthetic_zip(&[
        ZipSpec {
            name: "app/index.js",
            comp_size: 100,
            uncomp_size: 300,
            ver_made_by: 0x0314,
            ext_attr: 0o100644 << 16,
        },
        ZipSpec {
            name: "APP/INDEX.JS",
            comp_size: 100,
            uncomp_size: 300,
            ver_made_by: 0x0314,
            ext_attr: 0o100644 << 16,
        },
        ZipSpec {
            name: "..\\evil.dll",
            comp_size: 50,
            uncomp_size: 50,
            ver_made_by: 0x0014,
            ext_attr: 0,
        },
        ZipSpec {
            name: "huge.bin",
            comp_size: 1024,
            uncomp_size: 20 * 1024 * 1024,
            ver_made_by: 0x0314,
            ext_attr: 0o100644 << 16,
        },
        ZipSpec {
            name: "link_out",
            comp_size: 10,
            uncomp_size: 10,
            ver_made_by: 0x0314,
            ext_attr: 0o120777 << 16,
        },
    ]);

    let findings = scan_zip_bytes(&zip, "pkg.zip", &ScanConfig::default());
    assert!(findings.iter().any(|f| f.rule_id == "PG030"));
    assert!(findings.iter().any(|f| f.rule_id == "PG006"));
    assert!(findings.iter().any(|f| f.rule_id == "PG007"));
    assert!(findings.iter().any(|f| f.rule_id == "PG031"));
    assert!(findings.iter().any(|f| f.rule_id == "PG009"));
}

#[test]
fn detects_secrets_without_leaking_values() {
    let fake_aws = format!("{}{}", "AKIA", "0123456789ABCDEF");
    let fake_gh = format!("{}{}", "ghp_", "abcdefghijklmnopqrstuvwxyz123456");
    let content = format!("aws={fake_aws}\ngh={fake_gh}\n");

    let findings = rules::check_secret_content("ci.log", &content);
    assert!(findings.iter().any(|f| f.rule_id == "PG021"));
    assert!(findings.iter().any(|f| f.rule_id == "PG022"));
    for f in &findings {
        assert!(!f.message.contains(&fake_aws));
        assert!(!f.message.contains(&fake_gh));
    }

    assert!(rules::check_secret_filename("deploy/.env.production").is_some());
    assert!(rules::check_secret_filename("deploy/.env.example").is_none());
}

#[test]
fn scans_directory_and_formats_reports() {
    let dir = make_temp_dir("scan");
    fs::write(dir.join("ok.txt"), "clean file").expect("write ok.txt");
    fs::write(dir.join(".env"), "KEY=VALUE").expect("write .env");

    let report = audit_path(&dir, &ScanConfig::default()).expect("audit_path");
    assert_eq!(report.files_scanned, 2);
    assert!(report.findings.iter().any(|f| f.rule_id == "PG020"));
    assert_eq!(report.exit_code(Severity::High), 1);

    let json = report::render(&report, OutputFormat::Json);
    assert!(json.contains("\"rule_id\": \"PG020\""));
    assert!(json.contains("\"total_findings\":"));

    let sarif = report::render(&report, OutputFormat::Sarif);
    assert!(sarif.contains("\"version\": \"2.1.0\""));
    assert!(sarif.contains("\"ruleId\": \"PG020\""));

    let md = report::render(&report, OutputFormat::Markdown);
    assert!(md.contains("## pathguard Audit Report"));

    let term = report::render(&report, OutputFormat::Terminal);
    assert!(term.contains("[HIGH] PG020"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_exit_codes_and_version() {
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = cli::run(&["version".to_string()], &mut out, &mut err);
    assert_eq!(code, 0);
    assert!(String::from_utf8_lossy(&out).contains("pathguard"));

    out.clear();
    let code = cli::run(&["rules".to_string()], &mut out, &mut err);
    assert_eq!(code, 0);
    assert!(String::from_utf8_lossy(&out).contains("PG007"));

    let dir = make_temp_dir("cli_clean");
    fs::write(dir.join("hello.txt"), "hello world").expect("write hello.txt");
    out.clear();
    let code = cli::run(
        &[
            "scan".to_string(),
            "--format".to_string(),
            "json".to_string(),
            dir.display().to_string(),
        ],
        &mut out,
        &mut err,
    );
    assert_eq!(code, 0);

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn detects_unix_symlink_escape_and_world_writable() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let dir = make_temp_dir("unix");
    let inside = dir.join("inside.txt");
    fs::write(&inside, "safe").expect("write inside");
    fs::set_permissions(&inside, fs::Permissions::from_mode(0o666)).expect("chmod");

    symlink(&inside, dir.join("safe_link")).expect("create safe link");
    symlink("/etc/passwd", dir.join("escape_link")).expect("create escape link");

    let report = audit_path(&dir, &ScanConfig::default()).expect("audit_path");
    assert!(report.findings.iter().any(|f| f.rule_id == "PG009"));
    assert!(report.findings.iter().any(|f| f.rule_id == "PG011"));
    assert_eq!(report.exit_code(Severity::High), 2);

    let _ = fs::remove_dir_all(&dir);
}
