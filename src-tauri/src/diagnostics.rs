//! Local diagnostics: database and chain integrity, storage, environment.
//! Nothing here is ever transmitted; the export is a file the user saves.

use crate::audit::{self, custody};
use crate::database::{self, Workspace};
use crate::error::{AppError, AppResult};
use crate::security::paths;
use crate::util::now_utc;
use rusqlite::Connection;
use serde::Serialize;
use std::io::Write;

const ERROR_LOG: &str = "errors.log";
const MAX_LOG_BYTES: u64 = 1024 * 1024;

/// Append an error to the workspace error log. Callers pass only the error
/// kind and message (never evidence content or credentials); the line is
/// additionally length-limited and stripped of control characters.
pub fn log_error(ws: &Workspace, context: &str, kind: &str, message: &str) {
    let dir = ws.logs_dir();
    let path = dir.join(ERROR_LOG);
    if std::fs::metadata(&path).map(|m| m.len() > MAX_LOG_BYTES).unwrap_or(false) {
        let _ = std::fs::rename(&path, dir.join("errors.1.log"));
    }
    let line = format!("{} [{}] {}: {}\n", now_utc(), crate::util::clean_line(kind, 40), crate::util::clean_line(context, 80), crate::util::clean_line(message, 500));
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
        let _ = f.write_all(line.as_bytes());
    }
}

pub fn recent_errors(ws: &Workspace, max: usize) -> Vec<String> {
    let s = std::fs::read_to_string(ws.logs_dir().join(ERROR_LOG)).unwrap_or_default();
    let v: Vec<String> = s.lines().map(String::from).collect();
    v[v.len().saturating_sub(max)..].to_vec()
}

#[derive(Debug, Serialize)]
pub struct Check {
    pub name: String,
    pub status: String, // ok | warn | fail
    pub detail: String,
}

#[derive(Debug, Serialize)]
pub struct Diagnostics {
    pub generated_at: String,
    pub app_version: String,
    pub os: String,
    pub arch: String,
    pub sqlite_version: String,
    pub schema_version: i64,
    pub workspace_path: String,
    pub checks: Vec<Check>,
    pub counts: Vec<(String, i64)>,
    pub storage: Vec<(String, u64)>,
    pub parsers: Vec<(String, String)>,
    pub recent_errors: Vec<String>,
}

fn check(name: &str, ok: bool, warn: bool, detail: String) -> Check {
    Check { name: name.into(), status: if ok { "ok" } else if warn { "warn" } else { "fail" }.into(), detail }
}

pub const PARSERS: &[(&str, &str)] = &[
    ("Metadata (EXIF, PDF, OOXML, media)", "kamadak-exif 0.6, lopdf 0.34, lofty 0.22, imagesize 0.13"),
    ("Security logs (syslog, auth, Apache/Nginx, JSON, CSV, Windows export)", "built-in 1"),
    ("PCAP / PCAPNG", "built-in 1"),
    ("E-mail (RFC 5322 / MIME)", "built-in 1"),
    ("Documents (PDF, DOCX, XLSX, TXT, CSV, JSON)", "built-in 1 + lopdf, quick-xml"),
    ("Android exports", "built-in 1"),
    ("STIX 2.1", "built-in 1"),
];

pub fn run(ws: &Workspace, conn: &Connection, redact_paths: bool) -> AppResult<Diagnostics> {
    let mut checks = Vec::new();
    let ic: String = conn.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
    checks.push(check("Database integrity (PRAGMA integrity_check)", ic == "ok", false, ic));
    let fk: i64 = conn.query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |r| r.get(0))?;
    checks.push(check("Foreign key consistency", fk == 0, false, format!("{fk} violation(s)")));
    let a = audit::verify(conn)?;
    checks.push(check("Audit log hash chain", a.ok, false, format!("{} entries; head {}", a.entries_checked, &a.head_hash[..16.min(a.head_hash.len())])));
    let c = custody::verify(conn)?;
    checks.push(check("Chain of custody hash chain", c.ok, false, format!("{} events; head {}", c.events_checked, &c.head_hash[..16.min(c.head_hash.len())])));
    // Every evidence row must have its vault file (existence and size only; full re-hash is a separate action).
    let mut missing = 0;
    let mut size_mismatch = 0;
    {
        let mut st = conn.prepare("SELECT DISTINCT sha256, file_size FROM evidence")?;
        let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?;
        for r in rows {
            let (sha, size) = r?;
            if sha.len() < 4 {
                missing += 1;
                continue;
            }
            let p = ws.evidence_dir().join(&sha[..2]).join(&sha[2..4]).join(format!("{sha}.bin"));
            match std::fs::metadata(&p) {
                Ok(m) if m.len() as i64 == size => {}
                Ok(_) => size_mismatch += 1,
                Err(_) => missing += 1,
            }
        }
    }
    checks.push(check("Evidence vault files present", missing == 0 && size_mismatch == 0, false, format!("{missing} missing, {size_mismatch} size mismatch")));
    let failed: i64 = conn.query_row("SELECT count(*) FROM evidence WHERE integrity_status IN ('failed','missing')", [], |r| r.get(0))?;
    checks.push(check("Evidence integrity status", failed == 0, true, format!("{failed} item(s) failed or missing at last verification")));
    let jobs_failed: i64 = conn.query_row("SELECT count(*) FROM background_jobs WHERE status = 'failed'", [], |r| r.get(0))?;
    checks.push(check("Background jobs", jobs_failed == 0, true, format!("{jobs_failed} failed job(s) recorded")));
    let tmp_files = std::fs::read_dir(ws.tmp_dir()).map(|r| r.count()).unwrap_or(0);
    checks.push(check("Temporary staging area", true, true, format!("{tmp_files} item(s)")));
    let mut counts = Vec::new();
    for t in ["cases", "evidence", "timeline_events", "osint_findings", "indicators", "security_events", "network_captures", "email_artifacts", "document_artifacts", "android_artifacts", "investigation_notes", "reports", "audit_logs", "custody_events"] {
        let n: i64 = conn.query_row(&format!("SELECT count(*) FROM {t}"), [], |r| r.get(0))?;
        counts.push((t.to_string(), n));
    }
    let storage = vec![
        ("database".to_string(), std::fs::metadata(ws.db_path()).map(|m| m.len()).unwrap_or(0)),
        ("evidence".to_string(), crate::core::dashboard::dir_size(&ws.evidence_dir())),
        ("reports".to_string(), crate::core::dashboard::dir_size(&ws.reports_dir())),
        ("exports".to_string(), crate::core::dashboard::dir_size(&ws.exports_dir())),
        ("backups".to_string(), crate::core::dashboard::dir_size(&ws.backups_dir())),
    ];
    let info = os_info::get();
    let path = ws.root.to_string_lossy().into_owned();
    let mut errors = recent_errors(ws, 50);
    if redact_paths {
        errors = errors.into_iter().map(|e| redact_path_text(&e, &path)).collect();
    }
    Ok(Diagnostics {
        generated_at: now_utc(),
        app_version: env!("CARGO_PKG_VERSION").into(),
        os: format!("{} {}", info.os_type(), info.version()),
        arch: std::env::consts::ARCH.into(),
        sqlite_version: rusqlite::version().into(),
        schema_version: database::schema_version(conn)?,
        workspace_path: if redact_paths { "[workspace]".into() } else { path },
        checks,
        counts,
        storage,
        parsers: PARSERS.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect(),
        recent_errors: errors,
    })
}

fn redact_path_text(s: &str, ws_path: &str) -> String {
    let mut out = s.replace(ws_path, "[workspace]");
    if let Some(home) = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")) {
        let h = home.to_string_lossy();
        if h.len() > 3 {
            out = out.replace(h.as_ref(), "[home]");
        }
    }
    out
}

/// Save diagnostics as JSON to a user-chosen path.
pub fn export(ws: &Workspace, conn: &Connection, dest: &std::path::Path, redact_paths: bool) -> AppResult<()> {
    paths::validate_output_path(dest, &ws.evidence_dir())?;
    let d = run(ws, conn, redact_paths)?;
    let mut json = serde_json::to_string_pretty(&d)?;
    if redact_paths {
        json = redact_path_text(&json, &ws.root.to_string_lossy().replace('\\', "\\\\"));
        json = redact_path_text(&json, &ws.root.to_string_lossy());
    }
    paths::atomic_write(dest, json.as_bytes(), &ws.tmp_dir()).map_err(|e| AppError::Other(format!("could not save diagnostics: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diagnostics_runs_and_redacts() {
        let (dir, ws, conn, _case) = crate::evidence::tests::setup();
        log_error(&ws, "test", "parse", &format!("failed at {}", ws.root.display()));
        let d = run(&ws, &conn, true).unwrap();
        assert!(d.checks.iter().all(|c| c.status != "fail"), "{:?}", d.checks.iter().map(|c| (&c.name, &c.status, &c.detail)).collect::<Vec<_>>());
        assert_eq!(d.workspace_path, "[workspace]");
        assert!(d.recent_errors[0].contains("[workspace]"));
        let out = dir.path().join("diag.json");
        export(&ws, &conn, &out, true).unwrap();
        let s = std::fs::read_to_string(&out).unwrap();
        assert!(!s.contains(&ws.root.to_string_lossy().replace('\\', "\\\\")));
    }
}
