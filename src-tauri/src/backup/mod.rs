//! Workspace backup, verification, preview and restore; case export.
//!
//! A backup is a zip archive with a `manifest.json` listing every file with
//! its SHA-256 and size, a consistent database snapshot (`VACUUM INTO`), the
//! evidence vault and stored reports. It can optionally be wrapped in the
//! TVENC1 authenticated-encryption format (Argon2id + XChaCha20-Poly1305).
//!
//! Restore never touches the open workspace: it only extracts into an empty
//! directory, verifies every hash, then opens the result as a new workspace.

use crate::audit;
use crate::database::{self, Workspace, DB_FILE, WORKSPACE_MARKER};
use crate::error::{AppError, AppResult};
use crate::security::{crypto, paths};
use crate::util::{new_id, now_utc};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

pub const FORMAT: &str = "tracevault-backup";
pub const FORMAT_VERSION: u32 = 1;
const MANIFEST: &str = "manifest.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestFile {
    pub path: String,
    pub size: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    pub format: String,
    pub format_version: u32,
    pub scope: String,
    pub case_id: Option<String>,
    pub created_at: String,
    pub created_by: String,
    pub app_version: String,
    pub schema_version: i64,
    pub workspace_name: String,
    pub files: Vec<ManifestFile>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BackupRecord {
    pub id: String,
    pub scope: String,
    pub case_id: Option<String>,
    pub file_path: String,
    pub encrypted: bool,
    pub sha256: String,
    pub size_bytes: i64,
    pub file_count: i64,
    pub created_at: String,
    pub verified_at: Option<String>,
    pub verify_ok: Option<bool>,
}

struct HashingWriter<W: Write> {
    inner: W,
    hasher: Sha256,
    n: u64,
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        self.n += n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

fn check(cancel: Option<&AtomicBool>) -> AppResult<()> {
    if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
        return Err(AppError::Cancelled);
    }
    Ok(())
}

fn walk(dir: &Path, base: &Path, out: &mut Vec<(String, PathBuf)>) -> AppResult<()> {
    if !dir.is_dir() {
        return Ok(());
    }
    for e in std::fs::read_dir(dir)? {
        let e = e?;
        let p = e.path();
        let m = std::fs::symlink_metadata(&p)?;
        if m.file_type().is_symlink() {
            continue; // never follow links out of the workspace
        }
        if m.is_dir() {
            walk(&p, base, out)?;
        } else if m.is_file() {
            let rel = p.strip_prefix(base).map_err(|_| AppError::Other("path outside base".into()))?.to_string_lossy().replace('\\', "/");
            out.push((rel, p));
        }
    }
    Ok(())
}

/// Stream files into a zip, hashing each as it is written.
fn write_archive(out: &Path, entries: &[(String, PathBuf)], extra: &[(String, Vec<u8>)], manifest_base: Manifest, cancel: Option<&AtomicBool>, progress: &mut dyn FnMut(f64, &str)) -> AppResult<Manifest> {
    let f = std::fs::OpenOptions::new().write(true).create_new(true).open(out)?;
    let mut z = zip::ZipWriter::new(std::io::BufWriter::new(f));
    let mut manifest = manifest_base;
    let total: u64 = entries.iter().map(|(_, p)| std::fs::metadata(p).map(|m| m.len()).unwrap_or(0)).sum::<u64>().max(1);
    let mut done = 0u64;
    for (name, data) in extra {
        z.start_file(name.as_str(), zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated))?;
        z.write_all(data)?;
        manifest.files.push(ManifestFile { path: name.clone(), size: data.len() as u64, sha256: hex::encode(Sha256::digest(data)) });
    }
    for (name, path) in entries {
        check(cancel)?;
        let size = std::fs::metadata(path)?.len();
        // Evidence is often already compressed; store it, deflate only the database.
        let method = if name == DB_FILE { zip::CompressionMethod::Deflated } else { zip::CompressionMethod::Stored };
        let opts = zip::write::SimpleFileOptions::default().compression_method(method).large_file(size >= u32::MAX as u64);
        z.start_file(name.as_str(), opts)?;
        let mut hw = HashingWriter { inner: &mut z, hasher: Sha256::new(), n: 0 };
        let mut src = std::fs::File::open(path)?;
        let mut buf = vec![0u8; 1 << 20];
        loop {
            let n = src.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hw.write_all(&buf[..n])?;
            done += n as u64;
            if done % (64 << 20) < n as u64 {
                check(cancel)?;
                progress(0.1 + 0.8 * done as f64 / total as f64, "Archiving files");
            }
        }
        let (sha, n) = (hex::encode(hw.hasher.finalize()), hw.n);
        if n != size {
            return Err(AppError::Integrity(format!("{name} changed while it was being archived")));
        }
        manifest.files.push(ManifestFile { path: name.clone(), size, sha256: sha });
    }
    z.start_file(MANIFEST, zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated))?;
    z.write_all(serde_json::to_string_pretty(&manifest)?.as_bytes())?;
    let mut w = z.finish()?;
    w.flush()?;
    w.into_inner().map_err(|e| AppError::Io(e.into_error()))?.sync_all()?;
    Ok(manifest)
}

fn file_sha256(p: &Path) -> AppResult<(String, u64)> {
    let mut f = std::fs::File::open(p)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    let mut n = 0u64;
    loop {
        let k = f.read(&mut buf)?;
        if k == 0 {
            break;
        }
        h.update(&buf[..k]);
        n += k as u64;
    }
    Ok((hex::encode(h.finalize()), n))
}

fn finalize(ws: &Workspace, conn: &Connection, actor: &str, zip_tmp: &Path, dest: &Path, passphrase: Option<&str>, manifest: &Manifest) -> AppResult<BackupRecord> {
    if let Some(p) = passphrase {
        let tmp_enc = ws.tmp_dir().join(format!("backup-{}.enc", crate::util::random_base32(8)));
        {
            let input = std::io::BufReader::new(std::fs::File::open(zip_tmp)?);
            let out = std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp_enc)?;
            let mut out = std::io::BufWriter::new(out);
            crypto::encrypt_stream(input, &mut out, p)?;
            out.flush()?;
            out.into_inner().map_err(|e| AppError::Io(e.into_error()))?.sync_all()?;
        }
        std::fs::remove_file(zip_tmp)?;
        paths::persist(&tmp_enc, dest)?;
    } else {
        paths::persist(zip_tmp, dest)?;
    }
    let (sha, size) = file_sha256(dest)?;
    let id = new_id("BAK");
    let now = now_utc();
    conn.execute(
        "INSERT INTO backups (id, scope, case_id, file_path, encrypted, sha256, size_bytes, file_count, created_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
        params![id, manifest.scope, manifest.case_id, dest.to_string_lossy(), passphrase.is_some(), sha, size as i64, manifest.files.len() as i64, now],
    )?;
    audit::append(conn, actor, if manifest.scope == "case" { "case.export" } else { "backup.create" }, "backup", &id, manifest.case_id.as_deref(), serde_json::json!({"encrypted": passphrase.is_some(), "sha256": sha, "files": manifest.files.len()}))?;
    get(conn, &id)
}

fn dest_path(dest: &Path, ws: &Workspace) -> AppResult<()> {
    paths::validate_output_path(dest, &ws.evidence_dir())?;
    if paths::is_within(&ws.tmp_dir(), dest) {
        return Err(AppError::Invalid("choose a location outside the workspace temp folder".into()));
    }
    Ok(())
}

/// Full workspace backup.
pub fn create_backup(ws: &Workspace, conn: &Connection, actor: &str, dest: &Path, passphrase: Option<&str>, cancel: Option<&AtomicBool>, mut progress: impl FnMut(f64, &str)) -> AppResult<BackupRecord> {
    dest_path(dest, ws)?;
    if let Some(p) = passphrase {
        crypto::validate_passphrase(p)?;
    }
    progress(0.02, "Creating database snapshot");
    let snap = ws.tmp_dir().join(format!("snapshot-{}.db", crate::util::random_base32(8)));
    conn.execute("VACUUM INTO ?1", [snap.to_string_lossy()])?;
    let mut entries = vec![(DB_FILE.to_string(), snap.clone()), (WORKSPACE_MARKER.to_string(), ws.root.join(WORKSPACE_MARKER))];
    walk(&ws.evidence_dir(), &ws.root, &mut entries)?;
    walk(&ws.reports_dir(), &ws.root, &mut entries)?;
    let name: String = conn.query_row("SELECT name FROM workspaces ORDER BY created_at LIMIT 1", [], |r| r.get(0)).optional()?.unwrap_or_default();
    let base = Manifest { format: FORMAT.into(), format_version: FORMAT_VERSION, scope: "workspace".into(), case_id: None, created_at: now_utc(), created_by: actor.into(), app_version: env!("CARGO_PKG_VERSION").into(), schema_version: database::schema_version(conn)?, workspace_name: name, files: vec![] };
    let zip_tmp = ws.tmp_dir().join(format!("backup-{}.zip", crate::util::random_base32(8)));
    let r = write_archive(&zip_tmp, &entries, &[], base, cancel, &mut progress);
    let _ = std::fs::remove_file(&snap);
    let manifest = match r {
        Ok(m) => m,
        Err(e) => {
            let _ = std::fs::remove_file(&zip_tmp);
            return Err(e);
        }
    };
    progress(0.92, if passphrase.is_some() { "Encrypting" } else { "Finalizing" });
    let rec = finalize(ws, conn, actor, &zip_tmp, dest, passphrase, &manifest);
    let _ = std::fs::remove_file(&zip_tmp);
    progress(1.0, "Done");
    rec
}

/// Export one case: its records as JSON, its evidence files and reports.
/// The package is for transfer and archiving; it is not restorable as a workspace.
// Mirrors `create_backup`'s parameters (workspace, connection, actor, scope, destination, secret, cancellation, progress).
#[allow(clippy::too_many_arguments)]
pub fn export_case(ws: &Workspace, conn: &Connection, actor: &str, case_id: &str, dest: &Path, passphrase: Option<&str>, cancel: Option<&AtomicBool>, mut progress: impl FnMut(f64, &str)) -> AppResult<BackupRecord> {
    dest_path(dest, ws)?;
    if let Some(p) = passphrase {
        crypto::validate_passphrase(p)?;
    }
    crate::core::cases::get(conn, case_id)?;
    progress(0.02, "Collecting case records");
    let tables: Vec<String> = {
        let mut st = conn.prepare("SELECT m.name FROM sqlite_master m WHERE m.type='table' AND m.name NOT LIKE 'sqlite_%' AND m.name NOT LIKE 'search_index%' AND EXISTS (SELECT 1 FROM pragma_table_info(m.name) WHERE name='case_id') ORDER BY m.name")?;
        let v = st.query_map([], |r| r.get::<_, String>(0))?.collect::<Result<Vec<_>, _>>()?;
        v
    };
    let mut data = serde_json::Map::new();
    let dump = |sql: &str, p: &str| -> AppResult<Vec<serde_json::Value>> {
        let mut st = conn.prepare(sql)?;
        let cols: Vec<String> = st.column_names().map(String::from).collect();
        let mut rows = st.query([p])?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            let mut m = serde_json::Map::new();
            for (i, c) in cols.iter().enumerate() {
                use rusqlite::types::ValueRef;
                let v = match r.get_ref(i)? {
                    ValueRef::Null => serde_json::Value::Null,
                    ValueRef::Integer(x) => x.into(),
                    ValueRef::Real(x) => x.into(),
                    ValueRef::Text(t) => String::from_utf8_lossy(t).into_owned().into(),
                    ValueRef::Blob(b) => hex::encode(b).into(),
                };
                m.insert(c.clone(), v);
            }
            out.push(serde_json::Value::Object(m));
        }
        Ok(out)
    };
    let q = |t: &str| format!("SELECT * FROM \"{}\" WHERE case_id = ?1", t.replace('"', ""));
    data.insert("cases".into(), dump("SELECT * FROM cases WHERE id = ?1", case_id)?.into());
    for t in &tables {
        data.insert(t.clone(), dump(&q(t), case_id)?.into());
    }
    for (t, sql) in [
        ("evidence_hashes", "SELECT h.* FROM evidence_hashes h JOIN evidence e ON e.id = h.evidence_id WHERE e.case_id = ?1"),
        ("evidence_metadata", "SELECT m.* FROM evidence_metadata m JOIN evidence e ON e.id = m.evidence_id WHERE e.case_id = ?1"),
        ("evidence_integrity_checks", "SELECT c.* FROM evidence_integrity_checks c JOIN evidence e ON e.id = c.evidence_id WHERE e.case_id = ?1"),
        ("network_observations", "SELECT o.* FROM network_observations o JOIN network_captures c ON c.id = o.capture_id WHERE c.case_id = ?1"),
        ("note_versions", "SELECT v.* FROM note_versions v JOIN investigation_notes n ON n.id = v.note_id WHERE n.case_id = ?1"),
    ] {
        if let Ok(rows) = dump(sql, case_id) {
            data.insert(t.into(), rows.into());
        }
    }
    let custody = crate::audit::custody::verify(conn)?;
    data.insert("custody_chain_verification".into(), serde_json::to_value(&custody)?);
    let mut entries: Vec<(String, PathBuf)> = Vec::new();
    {
        let mut st = conn.prepare("SELECT DISTINCT sha256 FROM evidence WHERE case_id = ?1")?;
        let shas = st.query_map([case_id], |r| r.get::<_, String>(0))?.collect::<Result<Vec<_>, _>>()?;
        for s in shas {
            let rel = format!("evidence/{}/{}/{}.bin", &s[..2], &s[2..4], s);
            let p = ws.root.join(&rel);
            if p.is_file() {
                entries.push((rel, p));
            }
        }
    }
    walk(&ws.reports_dir().join(case_id), &ws.root, &mut entries)?;
    let extra = vec![("case.json".to_string(), serde_json::to_vec_pretty(&data)?)];
    let base = Manifest { format: FORMAT.into(), format_version: FORMAT_VERSION, scope: "case".into(), case_id: Some(case_id.into()), created_at: now_utc(), created_by: actor.into(), app_version: env!("CARGO_PKG_VERSION").into(), schema_version: database::schema_version(conn)?, workspace_name: String::new(), files: vec![] };
    let zip_tmp = ws.tmp_dir().join(format!("case-{}.zip", crate::util::random_base32(8)));
    let manifest = match write_archive(&zip_tmp, &entries, &extra, base, cancel, &mut progress) {
        Ok(m) => m,
        Err(e) => {
            let _ = std::fs::remove_file(&zip_tmp);
            return Err(e);
        }
    };
    let rec = finalize(ws, conn, actor, &zip_tmp, dest, passphrase, &manifest);
    let _ = std::fs::remove_file(&zip_tmp);
    progress(1.0, "Done");
    rec
}

/// A plaintext zip of the backup in a scratch directory (decrypting if needed).
struct Opened {
    zip_path: PathBuf,
    temp: Option<PathBuf>,
}

impl Drop for Opened {
    fn drop(&mut self) {
        if let Some(t) = &self.temp {
            let _ = std::fs::remove_file(t);
        }
    }
}

fn open_backup(path: &Path, passphrase: Option<&str>, scratch: &Path) -> AppResult<Opened> {
    paths::require_regular_file(path)?;
    std::fs::create_dir_all(scratch)?;
    if crypto::is_encrypted_file(path) {
        let p = passphrase.filter(|p| !p.is_empty()).ok_or_else(|| AppError::Invalid("this backup is encrypted; enter its passphrase".into()))?;
        std::fs::create_dir_all(scratch)?;
        let tmp = scratch.join(format!("restore-{}.zip", crate::util::random_base32(8)));
        let r = (|| -> AppResult<()> {
            let input = std::io::BufReader::new(std::fs::File::open(path)?);
            let mut out = std::io::BufWriter::new(std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?);
            crypto::decrypt_stream(input, &mut out, p)?;
            out.flush()?;
            Ok(())
        })();
        if let Err(e) = r {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        Ok(Opened { zip_path: tmp.clone(), temp: Some(tmp) })
    } else {
        Ok(Opened { zip_path: path.to_path_buf(), temp: None })
    }
}

fn read_manifest(z: &mut zip::ZipArchive<std::fs::File>) -> AppResult<Manifest> {
    let mut f = z.by_name(MANIFEST).map_err(|_| AppError::Integrity("backup has no manifest.json".into()))?;
    if f.size() > 64 * 1024 * 1024 {
        return Err(AppError::Limit("manifest too large".into()));
    }
    let mut s = String::new();
    f.read_to_string(&mut s)?;
    let m: Manifest = serde_json::from_str(&s).map_err(|e| AppError::Integrity(format!("manifest is not valid: {e}")))?;
    if m.format != FORMAT || m.format_version > FORMAT_VERSION {
        return Err(AppError::Invalid(format!("unsupported backup format {} v{}", m.format, m.format_version)));
    }
    for f in &m.files {
        paths::safe_relative(&f.path)?;
    }
    Ok(m)
}

#[derive(Debug, Clone, Serialize)]
pub struct VerifyResult {
    pub ok: bool,
    pub encrypted: bool,
    pub files_checked: usize,
    pub problems: Vec<String>,
    pub manifest: Option<Manifest>,
    pub database_integrity: Option<String>,
}

/// Verify a backup: decrypt (authenticated), re-hash every entry against the
/// manifest, reject unlisted entries, and run SQLite integrity_check on the snapshot.
pub fn verify_backup(path: &Path, passphrase: Option<&str>, scratch: &Path, cancel: Option<&AtomicBool>, mut progress: impl FnMut(f64, &str)) -> AppResult<VerifyResult> {
    let encrypted = crypto::is_encrypted_file(path);
    progress(0.02, if encrypted { "Decrypting" } else { "Opening" });
    let opened = open_backup(path, passphrase, scratch)?;
    let mut z = zip::ZipArchive::new(std::fs::File::open(&opened.zip_path)?).map_err(|e| AppError::Integrity(format!("not a valid backup archive: {e}")))?;
    let manifest = read_manifest(&mut z)?;
    let mut problems = Vec::new();
    let listed: std::collections::HashSet<&str> = manifest.files.iter().map(|f| f.path.as_str()).collect();
    for i in 0..z.len() {
        let name = z.by_index(i)?.name()?.into_owned();
        if name != MANIFEST && !name.ends_with('/') && !listed.contains(name.as_str()) {
            problems.push(format!("unlisted entry in archive: {name}"));
        }
    }
    let total = manifest.files.iter().map(|f| f.size).sum::<u64>().max(1);
    let mut done = 0;
    let mut db_check = None;
    for (i, f) in manifest.files.iter().enumerate() {
        check(cancel)?;
        let mut e = match z.by_name(&f.path) {
            Ok(e) => e,
            Err(_) => {
                problems.push(format!("missing file: {}", f.path));
                continue;
            }
        };
        let mut h = Sha256::new();
        let mut n = 0u64;
        let mut buf = vec![0u8; 1 << 20];
        let is_db = f.path == DB_FILE && manifest.scope == "workspace";
        let db_tmp = scratch.join(format!("verify-{}.db", crate::util::random_base32(8)));
        let mut db_out = if is_db { Some(std::fs::OpenOptions::new().write(true).create_new(true).open(&db_tmp)?) } else { None };
        loop {
            let k = e.read(&mut buf)?;
            if k == 0 {
                break;
            }
            n += k as u64;
            if n > f.size {
                break;
            }
            h.update(&buf[..k]);
            if let Some(o) = db_out.as_mut() {
                o.write_all(&buf[..k])?;
            }
        }
        drop(db_out);
        if n != f.size {
            problems.push(format!("size mismatch: {} (expected {}, found {})", f.path, f.size, n));
        } else if hex::encode(h.finalize()) != f.sha256 {
            problems.push(format!("hash mismatch: {}", f.path));
        }
        if is_db {
            let r = database::open_readonly(&db_tmp).and_then(|c| Ok(c.query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0))?));
            match r {
                Ok(s) => {
                    if s != "ok" {
                        problems.push(format!("database integrity_check: {s}"));
                    }
                    db_check = Some(s);
                }
                Err(e) => problems.push(format!("database snapshot unreadable: {e}")),
            }
            let _ = std::fs::remove_file(&db_tmp);
        }
        done += f.size;
        if i % 50 == 0 {
            progress(0.05 + 0.9 * done as f64 / total as f64, "Verifying hashes");
        }
    }
    progress(1.0, "Done");
    Ok(VerifyResult { ok: problems.is_empty(), encrypted, files_checked: manifest.files.len(), problems, manifest: Some(manifest), database_integrity: db_check })
}

/// Record a verification outcome against a known backup (matched by file hash).
pub fn record_verification(conn: &Connection, actor: &str, path: &Path, ok: bool) -> AppResult<()> {
    let (sha, _) = file_sha256(path)?;
    let id: Option<String> = conn.query_row("SELECT id FROM backups WHERE sha256 = ?1 ORDER BY created_at DESC LIMIT 1", [&sha], |r| r.get(0)).optional()?;
    if let Some(id) = id {
        conn.execute("UPDATE backups SET verified_at = ?2, verify_ok = ?3 WHERE id = ?1", params![id, now_utc(), ok])?;
        audit::append(conn, actor, "backup.verify", "backup", &id, None, serde_json::json!({"ok": ok}))?;
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize)]
pub struct PreviewCase {
    pub id: String,
    pub title: String,
    pub status: String,
    pub evidence_count: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct RestorePreview {
    pub manifest: Manifest,
    pub encrypted: bool,
    pub total_bytes: u64,
    pub evidence_files: usize,
    pub report_files: usize,
    pub cases: Vec<PreviewCase>,
    pub restorable: bool,
    pub note: String,
}

pub fn preview_backup(path: &Path, passphrase: Option<&str>, scratch: &Path) -> AppResult<RestorePreview> {
    let encrypted = crypto::is_encrypted_file(path);
    let opened = open_backup(path, passphrase, scratch)?;
    let mut z = zip::ZipArchive::new(std::fs::File::open(&opened.zip_path)?).map_err(|e| AppError::Integrity(format!("not a valid backup archive: {e}")))?;
    let manifest = read_manifest(&mut z)?;
    let mut cases = Vec::new();
    if manifest.scope == "workspace" {
        let db_tmp = scratch.join(format!("preview-{}.db", crate::util::random_base32(8)));
        {
            let mut e = z.by_name(DB_FILE).map_err(|_| AppError::Integrity("backup has no database".into()))?;
            let mut o = std::fs::OpenOptions::new().write(true).create_new(true).open(&db_tmp)?;
            std::io::copy(&mut e, &mut o)?;
        }
        let r = (|| -> AppResult<Vec<PreviewCase>> {
            let c = database::open_readonly(&db_tmp)?;
            let mut st = c.prepare("SELECT c.id, c.title, c.status, (SELECT count(*) FROM evidence e WHERE e.case_id = c.id) FROM cases c ORDER BY c.created_at")?;
            let v = st.query_map([], |r| Ok(PreviewCase { id: r.get(0)?, title: r.get(1)?, status: r.get(2)?, evidence_count: r.get(3)? }))?.collect::<Result<Vec<_>, _>>()?;
            Ok(v)
        })();
        let _ = std::fs::remove_file(&db_tmp);
        cases = r?;
    } else if let Ok(mut e) = z.by_name("case.json") {
        let mut s = String::new();
        e.read_to_string(&mut s)?;
        let v: serde_json::Value = serde_json::from_str(&s).unwrap_or_default();
        if let Some(c) = v["cases"].as_array().and_then(|a| a.first()) {
            cases.push(PreviewCase { id: c["id"].as_str().unwrap_or("").into(), title: c["title"].as_str().unwrap_or("").into(), status: c["status"].as_str().unwrap_or("").into(), evidence_count: v["evidence"].as_array().map_or(0, |a| a.len() as i64) });
        }
    }
    let restorable = manifest.scope == "workspace";
    Ok(RestorePreview {
        total_bytes: manifest.files.iter().map(|f| f.size).sum(),
        evidence_files: manifest.files.iter().filter(|f| f.path.starts_with("evidence/")).count(),
        report_files: manifest.files.iter().filter(|f| f.path.starts_with("reports/")).count(),
        encrypted,
        cases,
        restorable,
        note: if restorable { "Restoring creates a new, separate workspace in an empty folder. The open workspace is not modified.".into() } else { "This is a case export package. It can be verified and inspected but is not restored as a workspace.".into() },
        manifest,
    })
}

/// Restore a workspace backup into an empty (or new) directory.
pub fn restore_backup(path: &Path, passphrase: Option<&str>, target: &Path, actor: &str, cancel: Option<&AtomicBool>, mut progress: impl FnMut(f64, &str)) -> AppResult<Workspace> {
    if target.exists() {
        let m = std::fs::symlink_metadata(target)?;
        if !m.is_dir() || m.file_type().is_symlink() {
            return Err(AppError::Invalid("restore target must be a directory".into()));
        }
        if std::fs::read_dir(target)?.next().is_some() {
            return Err(AppError::Conflict("restore target must be an empty folder; existing data is never overwritten".into()));
        }
    } else {
        std::fs::create_dir_all(target)?;
    }
    let scratch = target.join("tmp");
    std::fs::create_dir_all(&scratch)?;
    let v = verify_backup(path, passphrase, &scratch, cancel, |f, m| progress(f * 0.5, m))?;
    if !v.ok {
        return Err(AppError::Integrity(format!("backup failed verification: {}", v.problems.join("; "))));
    }
    let manifest = v.manifest.expect("verified manifest");
    if manifest.scope != "workspace" {
        return Err(AppError::Invalid("case export packages cannot be restored as a workspace".into()));
    }
    let opened = open_backup(path, passphrase, &scratch)?;
    let mut z = zip::ZipArchive::new(std::fs::File::open(&opened.zip_path)?)?;
    let total = manifest.files.iter().map(|f| f.size).sum::<u64>().max(1);
    let mut done = 0;
    for f in &manifest.files {
        check(cancel)?;
        let dest = paths::join_inside(target, &f.path)?;
        if let Some(p) = dest.parent() {
            std::fs::create_dir_all(p)?;
        }
        let mut e = z.by_name(&f.path)?;
        let mut out = std::fs::OpenOptions::new().write(true).create_new(true).open(&dest)?;
        let mut hw = HashingWriter { inner: &mut out, hasher: Sha256::new(), n: 0 };
        std::io::copy(&mut (&mut e).take(f.size), &mut hw)?;
        let sha = hex::encode(hw.hasher.finalize());
        if sha != f.sha256 {
            return Err(AppError::Integrity(format!("hash mismatch while extracting {}", f.path)));
        }
        out.sync_all()?;
        if f.path.starts_with("evidence/") {
            paths::set_readonly(&dest)?;
        }
        done += f.size;
        progress(0.5 + 0.45 * done as f64 / total as f64, "Restoring files");
    }
    drop(opened);
    let ws = Workspace::open(target)?;
    let conn = ws.conn()?;
    audit::append(&conn, actor, "workspace.restore", "workspace", "", None, serde_json::json!({"backup_created_at": manifest.created_at, "files": manifest.files.len(), "source_sha256": file_sha256(path)?.0}))?;
    progress(1.0, "Done");
    Ok(ws)
}

pub fn get(conn: &Connection, id: &str) -> AppResult<BackupRecord> {
    list_where(conn, "id = ?1", id)?.pop().ok_or_else(|| AppError::NotFound(format!("backup {id}")))
}

pub fn list(conn: &Connection) -> AppResult<Vec<BackupRecord>> {
    list_where(conn, "?1 = ?1", "")
}

fn list_where(conn: &Connection, wh: &str, v: &str) -> AppResult<Vec<BackupRecord>> {
    let mut st = conn.prepare(&format!("SELECT id, scope, case_id, file_path, encrypted, sha256, size_bytes, file_count, created_at, verified_at, verify_ok FROM backups WHERE {wh} ORDER BY created_at DESC"))?;
    let rows = st.query_map([v], |r| {
        Ok(BackupRecord { id: r.get(0)?, scope: r.get(1)?, case_id: r.get(2)?, file_path: r.get(3)?, encrypted: r.get(4)?, sha256: r.get(5)?, size_bytes: r.get(6)?, file_count: r.get(7)?, created_at: r.get(8)?, verified_at: r.get(9)?, verify_ok: r.get(10)? })
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::tests::{opts, setup, write_src};

    fn populated() -> (tempfile::TempDir, Workspace, Connection, String) {
        let (dir, ws, conn, case_id) = setup();
        let src = write_src(&dir, "a.txt", b"synthetic evidence bytes");
        let req = crate::evidence::ImportRequest { case_id: case_id.clone(), source_path: src, source_description: String::new(), acquisition_date: None, notes: String::new() };
        crate::evidence::import(&ws, &conn, &req, &opts(), None, |_, _| {}).unwrap();
        (dir, ws, conn, case_id)
    }

    #[test]
    fn plain_and_encrypted_roundtrip() {
        let (dir, ws, conn, case_id) = populated();
        for pass in [None, Some("correct horse battery staple")] {
            let dest = dir.path().join(if pass.is_some() { "b.tvbak.enc" } else { "b.tvbak" });
            let rec = create_backup(&ws, &conn, "t", &dest, pass, None, |_, _| {}).unwrap();
            assert_eq!(rec.encrypted, pass.is_some());
            let scratch = dir.path().join("scratch");
            let v = verify_backup(&dest, pass, &scratch, None, |_, _| {}).unwrap();
            assert!(v.ok, "{:?}", v.problems);
            assert_eq!(v.database_integrity.as_deref(), Some("ok"));
            record_verification(&conn, "t", &dest, v.ok).unwrap();
            let p = preview_backup(&dest, pass, &scratch).unwrap();
            assert_eq!(p.cases.len(), 1);
            assert_eq!(p.cases[0].id, case_id);
            assert_eq!(p.evidence_files, 1);
            let target = dir.path().join(format!("restored-{}", pass.is_some()));
            let rws = restore_backup(&dest, pass, &target, "t", None, |_, _| {}).unwrap();
            let rc = rws.conn().unwrap();
            assert_eq!(crate::core::cases::get(&rc, &case_id).unwrap().id, case_id);
            let ev = crate::evidence::list(&rc, Some(&case_id), "", "").unwrap();
            let iv = crate::evidence::verify_integrity(&rws, &rc, &ev[0].id, "t", None).unwrap();
            assert_eq!(iv.result, "pass");
            assert!(audit::verify(&rc).unwrap().ok);
        }
        assert!(list(&conn).unwrap().iter().any(|b| b.verify_ok == Some(true)));
        assert!(audit::verify(&conn).unwrap().ok);
    }

    #[test]
    fn wrong_passphrase_tamper_and_nonempty_target_rejected() {
        let (dir, ws, conn, _) = populated();
        let dest = dir.path().join("b.enc");
        create_backup(&ws, &conn, "t", &dest, Some("correct horse battery staple"), None, |_, _| {}).unwrap();
        let scratch = dir.path().join("s");
        assert!(verify_backup(&dest, Some("wrong passphrase here"), &scratch, None, |_, _| {}).is_err());
        assert!(verify_backup(&dest, None, &scratch, None, |_, _| {}).is_err());
        // Tamper with a plaintext backup: flip a byte inside stored evidence.
        let plain = dir.path().join("p.tvbak");
        create_backup(&ws, &conn, "t", &plain, None, None, |_, _| {}).unwrap();
        let mut bytes = std::fs::read(&plain).unwrap();
        let pos = bytes.windows(9).position(|w| w == b"synthetic").unwrap();
        bytes[pos] ^= 0x20;
        let tampered = dir.path().join("t.tvbak");
        std::fs::write(&tampered, &bytes).unwrap();
        let v = verify_backup(&tampered, None, &scratch, None, |_, _| {});
        assert!(v.map(|v| !v.ok).unwrap_or(true), "tampering must be detected");
        // Non-empty target.
        let busy = dir.path().join("busy");
        std::fs::create_dir_all(&busy).unwrap();
        std::fs::write(busy.join("x"), b"x").unwrap();
        assert!(matches!(restore_backup(&plain, None, &busy, "t", None, |_, _| {}), Err(AppError::Conflict(_))));
        // Refuse to overwrite an existing destination.
        assert!(create_backup(&ws, &conn, "t", &plain, None, None, |_, _| {}).is_err());
    }

    #[test]
    fn case_export_package() {
        let (dir, ws, conn, case_id) = populated();
        let dest = dir.path().join("case.tvcase");
        let rec = export_case(&ws, &conn, "t", &case_id, &dest, None, None, |_, _| {}).unwrap();
        assert_eq!(rec.scope, "case");
        let scratch = dir.path().join("s");
        let v = verify_backup(&dest, None, &scratch, None, |_, _| {}).unwrap();
        assert!(v.ok, "{:?}", v.problems);
        let p = preview_backup(&dest, None, &scratch).unwrap();
        assert!(!p.restorable);
        assert_eq!(p.cases[0].id, case_id);
        assert_eq!(p.evidence_files, 1);
        assert!(restore_backup(&dest, None, &dir.path().join("r"), "t", None, |_, _| {}).is_err());
    }
}
