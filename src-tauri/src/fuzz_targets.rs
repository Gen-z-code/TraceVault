//! Fuzz targets for every parser that reads untrusted input.
//!
//! Each target takes arbitrary bytes. Returning an error is the expected outcome
//! for malformed input; a **panic, abort, hang or runaway allocation is a bug**.
//!
//! The same functions are driven two ways:
//! - by libFuzzer through `cargo fuzz` (crate in `src-tauri/fuzz/`, nightly Rust), and
//! - by the deterministic mutation smoke test at the bottom of this file, which
//!   runs in the normal `cargo test` on stable Rust.
//!
//! Path-based parsers get the bytes through a per-thread scratch file. The
//! extension is chosen from the content's magic bytes, so mutations keep
//! exercising the same parser.

use std::cell::RefCell;
use std::io::Cursor;
use std::path::PathBuf;

use crate::backup;
use crate::core::{cases, ioc, osint};
use crate::forensics::{hashing, metadata, timefmt, timefmt::TzSpec};
use crate::parsers::{android, documents, email, logs, pcap, zipsafe::SafeZip};

/// A fuzz entry point: takes arbitrary bytes, must never panic.
pub type Target = fn(&[u8]);

/// Name → target, for the smoke test and for tooling.
pub const TARGETS: &[(&str, Target)] = &[
    ("pcap", pcap_capture),
    ("email", email_message),
    ("logs", log_stream),
    ("zip", zip_container),
    ("documents", document),
    ("metadata", metadata_file),
    ("android", android_artifact),
    ("ioc_osint", ioc_osint_import),
    ("text_formats", text_formats),
    ("backup", backup_container),
];

fn propagate_panics() {
    crate::util::PROPAGATE_PANICS.with(|c| c.set(true));
}

fn utc() -> TzSpec {
    TzSpec::utc()
}

thread_local! {
    static SCRATCH: PathBuf = {
        let d = std::env::temp_dir().join(format!("tracevault-fuzz-{}-{:?}", std::process::id(), std::thread::current().id()).replace(['(', ')'], ""));
        std::fs::create_dir_all(&d).expect("create fuzz scratch dir");
        d
    };
    static DB: RefCell<Option<(rusqlite::Connection, String, u32)>> = const { RefCell::new(None) };
}

/// Write `data` to a scratch file with the given extension and return its path.
fn scratch_file(name: &str, data: &[u8]) -> PathBuf {
    let p = SCRATCH.with(|d| d.join(name));
    std::fs::write(&p, data).expect("write fuzz scratch file");
    p
}

fn scratch_dir(name: &str) -> PathBuf {
    let p = SCRATCH.with(|d| d.join(name));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("create fuzz scratch subdir");
    p
}

/// Run `f` with an in-memory workspace database holding one case.
/// The database is recreated every 500 uses so it does not grow without bound.
fn with_case_db(f: impl FnOnce(&rusqlite::Connection, &str)) {
    DB.with(|cell| {
        let mut slot = cell.borrow_mut();
        let fresh = match slot.as_ref() {
            Some((_, _, n)) => *n >= 500,
            None => true,
        };
        if fresh {
            let conn = crate::database::test_conn();
            let input: cases::CaseInput = serde_json::from_value(serde_json::json!({ "title": "Fuzz case", "category": "osint" })).expect("case input");
            let case = cases::create(&conn, "fuzz", &input).expect("create fuzz case");
            *slot = Some((conn, case.id, 0));
        }
        let (conn, case_id, n) = slot.as_mut().expect("db present");
        *n += 1;
        f(conn, case_id);
    });
}

fn lossy(data: &[u8]) -> String {
    String::from_utf8_lossy(data).into_owned()
}

// ---------------------------------------------------------------- targets

/// PCAP / PCAPNG capture files.
pub fn pcap_capture(data: &[u8]) {
    propagate_panics();
    let _ = pcap::analyze(Cursor::new(data), None, |_| {});
}

/// RFC 5322 / MIME messages and the helpers applied to header values.
pub fn email_message(data: &[u8]) {
    propagate_panics();
    let _ = email::analyze(data, "eml", utc());
    let _ = email::split_headers(data);
    let _ = email::decode_qp(data);
    let s = lossy(data);
    let _ = email::parse_addresses(&s);
    let _ = email::url_indicators(&s);
    let _ = email::org_domain(&s);
}

const LOG_FORMATS: &[&str] = &["linux_auth", "syslog", "apache", "nginx", "firewall", "json", "csv", "windows_events"];

/// Log files: format auto-detection plus one forced format, then the built-in rules.
pub fn log_stream(data: &[u8]) {
    propagate_panics();
    let forced = LOG_FORMATS[data.len() % LOG_FORMATS.len()];
    let mut events = Vec::new();
    for format in ["auto", forced] {
        let mut ctx = logs::ParseContext { year: 2024, tz: utc(), tz_known: false, csv_headers: Vec::new() };
        let _ = logs::parse_stream(Cursor::new(data), format, &mut ctx, None, |e| {
            if events.len() < 5_000 {
                events.push(e);
            }
            Ok(())
        });
    }
    // The built-in rules are fixed input; compile them once per thread (regex compilation under
    // ASan dominates otherwise) and fuzz only the evaluation over the parsed events.
    thread_local! {
        static RULES: Vec<logs::CompiledRule> = {
            let conn = crate::database::test_conn();
            logs::compile_rules(&logs::list_rules(&conn).expect("built-in rules")).expect("built-in rules compile")
        };
    }
    RULES.with(|rules| {
        let _ = logs::evaluate_compiled(rules, &events);
    });
}

/// ZIP containers (OOXML documents, backups) through the bounded reader.
pub fn zip_container(data: &[u8]) {
    propagate_panics();
    let Ok(mut z) = SafeZip::new(Cursor::new(data)) else { return };
    let Ok(entries) = z.entries() else { return };
    for e in entries.iter().filter(|e| !e.is_dir).take(64) {
        let _ = z.read(&e.name, 1024 * 1024);
    }
}

fn doc_ext(data: &[u8]) -> &'static str {
    match data {
        [b'%', b'P', b'D', b'F', ..] => "pdf",
        [b'P', b'K', ..] => {
            if data.len() % 2 == 0 {
                "docx"
            } else {
                "xlsx"
            }
        }
        [0xD0, 0xCF, 0x11, 0xE0, ..] => "doc",
        [b'{', ..] | [b'[', ..] => "json",
        _ if data.len() % 2 == 0 => "csv",
        _ => "txt",
    }
}

/// Document analyzer (PDF, OOXML, legacy OLE, CSV, JSON, text).
pub fn document(data: &[u8]) {
    propagate_panics();
    let ext = doc_ext(data);
    let p = scratch_file(&format!("doc.{ext}"), data);
    let _ = documents::analyze(&p, "", ext);
    let s = lossy(data);
    let _ = documents::keyword_search(&s, "invoice", 50);
}

fn media_type(data: &[u8]) -> (&'static str, &'static str) {
    match data {
        [0xFF, 0xD8, ..] => ("jpg", "image/jpeg"),
        [0x89, b'P', b'N', b'G', ..] => ("png", "image/png"),
        [b'I', b'I', 0x2A, 0, ..] | [b'M', b'M', 0, 0x2A, ..] => ("tiff", "image/tiff"),
        [b'R', b'I', b'F', b'F', _, _, _, _, b'W', b'E', b'B', b'P', ..] => ("webp", "image/webp"),
        [b'R', b'I', b'F', b'F', _, _, _, _, b'W', b'A', b'V', b'E', ..] => ("wav", "audio/wav"),
        [b'%', b'P', b'D', b'F', ..] => ("pdf", "application/pdf"),
        [b'P', b'K', ..] => ("docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
        [b'I', b'D', b'3', ..] | [0xFF, 0xFB, ..] => ("mp3", "audio/mpeg"),
        [b'f', b'L', b'a', b'C', ..] => ("flac", "audio/flac"),
        [b'O', b'g', b'g', b'S', ..] => ("ogg", "audio/ogg"),
        [_, _, _, _, b'f', b't', b'y', b'p', ..] => ("mp4", "video/mp4"),
        _ => ("jpg", "image/jpeg"),
    }
}

/// Embedded-metadata extraction (EXIF, PDF info, OOXML core properties, media tags).
pub fn metadata_file(data: &[u8]) {
    propagate_panics();
    let (ext, mime) = media_type(data);
    let p = scratch_file(&format!("meta.{ext}"), data);
    let _ = metadata::extract(&p, mime, ext, utc());
    let s = lossy(data);
    let _ = metadata::xml_simple_fields(&s);
    let _ = metadata::parse_pdf_date(&s);
}

/// Android artifacts: text parsers directly, and the file analyzer (which also
/// opens SQLite databases read-only).
pub fn android_artifact(data: &[u8]) {
    propagate_panics();
    let s = lossy(data);
    let _ = android::parse_getprop(&s);
    let _ = android::parse_package_list(&s);
    let _ = android::parse_dumpsys_package(&s);
    let _ = android::parse_logcat(&s, 2024, utc(), false);
    let name = if data.starts_with(b"SQLite format 3\0") { "artifact.db" } else { "artifact.txt" };
    let p = scratch_file(name, data);
    let opts = android::AndroidOptions { year: 2024, tz: utc(), tz_known: false };
    let _ = android::analyze(&p, name, &opts);
    if name == "artifact.db" {
        if let Ok(tables) = android::sqlite_tables(&p) {
            for t in tables.iter().take(8) {
                let _ = android::sqlite_rows(&p, &t.name, 0, 50);
            }
        }
    }
}

/// IOC and OSINT imports (CSV, JSON, STIX 2.1) and indicator normalisation.
pub fn ioc_osint_import(data: &[u8]) {
    propagate_panics();
    let s = lossy(data);
    let _ = ioc::refang(&s);
    if let Some(t) = ioc::detect_type(&s) {
        let _ = ioc::normalize(t, &s);
    }
    let _ = ioc::normalize_url(&s);
    let _ = ioc::parse_stix_pattern(&s);
    let _ = ioc::extract_observables(&s);
    if let Ok(v) = serde_json::from_slice::<serde_json::Value>(data) {
        let _ = ioc::validate_stix_bundle(&v);
    }
    let format = ["csv", "json", "stix"][data.len() % 3];
    with_case_db(|conn, case_id| {
        let _ = ioc::import(conn, "fuzz", case_id, &s, format);
        let _ = osint::import(conn, "fuzz", case_id, &s, if format == "csv" { "csv" } else { "json" }, None);
    });
}

/// Small text formats: timestamps and hash manifests.
pub fn text_formats(data: &[u8]) {
    propagate_panics();
    let s = lossy(data);
    let _ = timefmt::parse_any(&s, utc(), false);
    let _ = timefmt::parse_any(&s, utc(), true);
    let _ = timefmt::parse_syslog(&s, 2024, utc());
    let _ = timefmt::convert(&s, utc());
    let _ = hashing::parse_manifest(&s);
    let _ = hashing::detect_algorithm(&s);
}

/// Backup files given to "Verify / restore a backup" (unencrypted path; the
/// encrypted path is Argon2id-gated and covered by the crypto unit tests).
pub fn backup_container(data: &[u8]) {
    propagate_panics();
    let p = scratch_file("candidate.tvbak", data);
    let scratch = scratch_dir("backup-scratch");
    let _ = backup::verify_backup(&p, None, &scratch, None, |_, _| {});
    let _ = backup::preview_backup(&p, None, &scratch);
}

// ---------------------------------------------------------- smoke harness

#[cfg(test)]
mod smoke {
    use super::*;
    use std::path::Path;

    /// Deterministic xorshift64* generator (no external dependency, reproducible).
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }
        fn below(&mut self, n: usize) -> usize {
            if n == 0 {
                0
            } else {
                (self.next() % n as u64) as usize
            }
        }
    }

    const INTERESTING: &[u8] = &[0x00, 0x01, 0x7F, 0x80, 0xFF, b'\n', b'\r', b'"', b'<', b'>', b'&', b'%', b'\\', b'/', b'=', b'{'];

    fn mutate(rng: &mut Rng, seed: &[u8], other: &[u8]) -> Vec<u8> {
        let mut d = seed.to_vec();
        for _ in 0..1 + rng.below(8) {
            let len = d.len();
            match rng.below(8) {
                0 if len > 0 => {
                    let i = rng.below(len);
                    d[i] ^= 1 << rng.below(8);
                }
                1 if len > 0 => {
                    let i = rng.below(len);
                    d[i] = INTERESTING[rng.below(INTERESTING.len())];
                }
                2 if len > 0 => {
                    let a = rng.below(len);
                    let b = (a + 1 + rng.below(64)).min(len);
                    d.drain(a..b);
                }
                3 if len > 0 => {
                    let a = rng.below(len);
                    let b = (a + 1 + rng.below(64)).min(len);
                    let chunk = d[a..b].to_vec();
                    let at = rng.below(len);
                    d.splice(at..at, chunk.iter().cycle().take(chunk.len() * (1 + rng.below(4))).copied());
                }
                4 => {
                    let at = rng.below(len + 1);
                    let n = 1 + rng.below(16);
                    let ins: Vec<u8> = (0..n).map(|_| rng.next() as u8).collect();
                    d.splice(at..at, ins);
                }
                5 if len > 0 => d.truncate(rng.below(len)),
                6 if !other.is_empty() => {
                    let a = rng.below(other.len());
                    let b = (a + 1 + rng.below(256)).min(other.len());
                    let at = rng.below(len + 1);
                    d.splice(at..at, other[a..b].iter().copied());
                }
                _ if len >= 4 => {
                    // overwrite a 32-bit field with a boundary value (length/offset fields)
                    let i = rng.below(len - 3);
                    let v: u32 = [0, 1, 0x7FFF_FFFF, 0x8000_0000, 0xFFFF_FFFF, len as u32][rng.below(6)];
                    d[i..i + 4].copy_from_slice(&v.to_le_bytes());
                }
                _ => d.push(rng.next() as u8),
            }
        }
        d.truncate(256 * 1024);
        d
    }

    fn read_dir_files(dir: &Path) -> Vec<Vec<u8>> {
        let mut v: Vec<(String, Vec<u8>)> = std::fs::read_dir(dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| e.path().is_file())
            .filter_map(|e| std::fs::read(e.path()).ok().map(|b| (e.file_name().to_string_lossy().into_owned(), b)))
            .collect();
        v.sort();
        v.into_iter().map(|(_, b)| b).collect()
    }

    /// Seeds: the committed libFuzzer corpus and regression inputs for the target,
    /// plus the synthetic fixtures, plus an empty input.
    fn seeds(target: &str) -> Vec<Vec<u8>> {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut s = read_dir_files(&root.join("fuzz").join("corpus").join(target));
        s.extend(read_dir_files(&root.join("fuzz").join("regressions").join(target)));
        s.extend(read_dir_files(&root.join("..").join("tests").join("fixtures").join("synthetic")));
        s.push(Vec::new());
        s
    }

    fn run_target(name: &str, f: fn(&[u8]), iterations: usize) {
        let seeds = seeds(name);
        // Every seed unmodified first (this replays all saved regressions).
        for s in &seeds {
            check(name, f, s, "seed");
        }
        let mut rng = Rng(0x7261_6365_7661_756C ^ name.bytes().fold(0u64, |h, b| h.wrapping_mul(31).wrapping_add(b as u64)));
        for i in 0..iterations {
            let a = &seeds[rng.below(seeds.len())];
            let b = &seeds[rng.below(seeds.len())];
            let input = mutate(&mut rng, a, b);
            check(name, f, &input, &i.to_string());
        }
    }

    fn check(name: &str, f: fn(&[u8]), input: &[u8], label: &str) {
        let r = std::panic::catch_unwind(|| f(input));
        if let Err(e) = r {
            let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("target").join("fuzz-smoke-failures");
            let _ = std::fs::create_dir_all(&dir);
            let path = dir.join(format!("{name}-{label}.bin"));
            let _ = std::fs::write(&path, input);
            eprintln!("fuzz target '{name}' panicked on input saved to {}", path.display());
            std::panic::resume_unwind(e);
        }
    }

    /// Iterations per target; raise with TV_FUZZ_ITERS for a longer local run.
    fn iterations() -> usize {
        std::env::var("TV_FUZZ_ITERS").ok().and_then(|v| v.parse().ok()).unwrap_or(250)
    }

    macro_rules! smoke {
        ($test:ident, $name:literal) => {
            #[test]
            fn $test() {
                let f = TARGETS.iter().find(|(n, _)| *n == $name).expect("target registered").1;
                run_target($name, f, iterations());
            }
        };
    }

    smoke!(fuzz_smoke_pcap, "pcap");
    smoke!(fuzz_smoke_email, "email");
    smoke!(fuzz_smoke_logs, "logs");
    smoke!(fuzz_smoke_zip, "zip");
    smoke!(fuzz_smoke_documents, "documents");
    smoke!(fuzz_smoke_metadata, "metadata");
    smoke!(fuzz_smoke_android, "android");
    smoke!(fuzz_smoke_ioc_osint, "ioc_osint");
    smoke!(fuzz_smoke_text_formats, "text_formats");
    smoke!(fuzz_smoke_backup, "backup");

    #[test]
    fn every_target_has_a_smoke_test() {
        assert_eq!(TARGETS.len(), 10);
    }
}
