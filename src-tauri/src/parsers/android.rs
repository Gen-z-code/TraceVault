//! Android artifact parsing for exports the analyst already acquired
//! lawfully (adb bugreport, `getprop`, `pm list packages`, `dumpsys package`,
//! logcat text, app SQLite databases copied from a device backup).
//!
//! This module never talks to a device, never bypasses locks or encryption,
//! and opens SQLite databases strictly read-only and immutable.

use crate::error::{AppError, AppResult};
use crate::forensics::timefmt::{self, TzSpec};
use crate::parsers::zipsafe::SafeZip;
use regex::Regex;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Seek};
use std::path::Path;
use std::sync::LazyLock;

/// Permissions Android classifies as "dangerous" (runtime) plus a few
/// special-access ones investigators usually want highlighted.
pub const SENSITIVE_PERMISSIONS: &[(&str, &str)] = &[
    ("android.permission.READ_SMS", "Read SMS messages"),
    ("android.permission.RECEIVE_SMS", "Receive SMS messages"),
    ("android.permission.SEND_SMS", "Send SMS messages"),
    ("android.permission.READ_CALL_LOG", "Read call log"),
    ("android.permission.WRITE_CALL_LOG", "Modify call log"),
    ("android.permission.READ_CONTACTS", "Read contacts"),
    ("android.permission.WRITE_CONTACTS", "Modify contacts"),
    ("android.permission.ACCESS_FINE_LOCATION", "Precise location"),
    ("android.permission.ACCESS_COARSE_LOCATION", "Approximate location"),
    ("android.permission.ACCESS_BACKGROUND_LOCATION", "Location in background"),
    ("android.permission.RECORD_AUDIO", "Microphone"),
    ("android.permission.CAMERA", "Camera"),
    ("android.permission.READ_PHONE_STATE", "Phone state / identifiers"),
    ("android.permission.CALL_PHONE", "Place calls"),
    ("android.permission.PROCESS_OUTGOING_CALLS", "Observe outgoing calls"),
    ("android.permission.READ_EXTERNAL_STORAGE", "Read shared storage"),
    ("android.permission.WRITE_EXTERNAL_STORAGE", "Write shared storage"),
    ("android.permission.MANAGE_EXTERNAL_STORAGE", "All files access"),
    ("android.permission.READ_MEDIA_IMAGES", "Read photos"),
    ("android.permission.READ_MEDIA_VIDEO", "Read videos"),
    ("android.permission.READ_MEDIA_AUDIO", "Read audio"),
    ("android.permission.BODY_SENSORS", "Body sensors"),
    ("android.permission.GET_ACCOUNTS", "List accounts"),
    ("android.permission.SYSTEM_ALERT_WINDOW", "Draw over other apps"),
    ("android.permission.BIND_ACCESSIBILITY_SERVICE", "Accessibility service"),
    ("android.permission.BIND_DEVICE_ADMIN", "Device administrator"),
    ("android.permission.BIND_NOTIFICATION_LISTENER_SERVICE", "Read notifications"),
    ("android.permission.REQUEST_INSTALL_PACKAGES", "Install other apps"),
    ("android.permission.PACKAGE_USAGE_STATS", "App usage statistics"),
    ("android.permission.QUERY_ALL_PACKAGES", "See all installed apps"),
];

fn perm_label(p: &str) -> Option<&'static str> {
    SENSITIVE_PERMISSIONS.iter().find(|(k, _)| *k == p).map(|(_, v)| *v)
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct PackageInfo {
    pub name: String,
    pub path: String,
    pub uid: Option<i64>,
    pub installer: String,
    pub version_name: String,
    pub version_code: String,
    pub first_install: String,
    pub last_update: String,
    pub system: Option<bool>,
    pub requested_permissions: Vec<String>,
    pub granted_permissions: Vec<String>,
    pub sensitive_permissions: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct LogcatSummary {
    pub lines: usize,
    pub parsed: usize,
    pub by_level: BTreeMap<String, usize>,
    pub top_tags: Vec<(String, usize)>,
    pub first_ts: Option<String>,
    pub last_ts: Option<String>,
    pub crashes: Vec<String>,
    pub notable: Vec<String>,
    pub year_assumed: Option<i32>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct AndroidSummary {
    pub artifact_type: String,
    pub device: BTreeMap<String, String>,
    pub packages: Vec<PackageInfo>,
    pub package_count: usize,
    pub third_party_count: usize,
    pub permission_summary: Vec<PermissionCount>,
    pub logcat: Option<LogcatSummary>,
    pub sections: Vec<String>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PermissionCount {
    pub permission: String,
    pub label: String,
    pub packages: Vec<String>,
}

/// Device properties worth showing first (others are kept too).
pub const KEY_PROPS: &[(&str, &str)] = &[
    ("ro.product.manufacturer", "Manufacturer"),
    ("ro.product.model", "Model"),
    ("ro.product.device", "Device"),
    ("ro.build.version.release", "Android version"),
    ("ro.build.version.sdk", "SDK level"),
    ("ro.build.version.security_patch", "Security patch"),
    ("ro.build.fingerprint", "Build fingerprint"),
    ("ro.build.display.id", "Build ID"),
    ("ro.serialno", "Serial number"),
    ("ro.boot.serialno", "Boot serial"),
    ("persist.sys.timezone", "Timezone"),
    ("ro.crypto.state", "Encryption state"),
    ("ro.crypto.type", "Encryption type"),
    ("ro.boot.verifiedbootstate", "Verified boot state"),
    ("ro.boot.flash.locked", "Bootloader locked"),
    ("ro.debuggable", "Debuggable build"),
    ("ro.build.type", "Build type"),
];

static PROP_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\[([^\]]{1,200})\]:\s*\[(.{0,2000})\]\s*$").expect("valid"));

/// Parse `getprop` output (`[key]: [value]`).
pub fn parse_getprop(text: &str) -> BTreeMap<String, String> {
    text.lines()
        .filter_map(|l| PROP_RE.captures(l.trim()).map(|c| (c[1].to_string(), crate::util::clean_line(&c[2], 2000))))
        .collect()
}

static PM_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^package:(?:(.+\.apk)=)?([A-Za-z0-9_.]+)(.*)$").expect("valid"));

/// Parse `pm list packages [-f] [-U] [-i]` output.
pub fn parse_package_list(text: &str) -> Vec<PackageInfo> {
    let mut out = Vec::new();
    for l in text.lines() {
        let l = l.trim();
        if let Some(c) = PM_RE.captures(l) {
            let mut p = PackageInfo { name: c[2].to_string(), path: c.get(1).map(|m| m.as_str().to_string()).unwrap_or_default(), ..Default::default() };
            let rest = c.get(3).map_or("", |m| m.as_str());
            for tok in rest.split_whitespace() {
                if let Some(u) = tok.strip_prefix("uid:") {
                    p.uid = u.parse().ok();
                } else if let Some(i) = tok.strip_prefix("installer=") {
                    p.installer = i.to_string();
                }
            }
            if !p.path.is_empty() {
                p.system = Some(p.path.starts_with("/system") || p.path.starts_with("/product") || p.path.starts_with("/vendor") || p.path.starts_with("/apex") || p.path.starts_with("/system_ext"));
            }
            out.push(p);
        }
    }
    out
}

static DUMPSYS_PKG_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*Package \[([A-Za-z0-9_.]+)\] \(").expect("valid"));
static KV_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*(versionName|versionCode|firstInstallTime|lastUpdateTime|installerPackageName|codePath|userId|appId|pkgFlags)=(\S.*)$").expect("valid"));
static PERM_GRANT_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*([a-zA-Z0-9_.]+\.permission\.[A-Z0-9_]+|android\.permission\.[A-Z0-9_]+): granted=(true|false)").expect("valid"));
static PERM_ONLY_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*([a-zA-Z0-9_.]*permission\.[A-Z0-9_]+)\s*$").expect("valid"));

/// Parse `dumpsys package` output (the "Packages:" section).
pub fn parse_dumpsys_package(text: &str) -> Vec<PackageInfo> {
    let mut out: Vec<PackageInfo> = Vec::new();
    let mut cur: Option<PackageInfo> = None;
    let mut section = "";
    for line in text.lines() {
        if let Some(c) = DUMPSYS_PKG_RE.captures(line) {
            if let Some(p) = cur.take() {
                out.push(p);
            }
            cur = Some(PackageInfo { name: c[1].to_string(), ..Default::default() });
            section = "";
            continue;
        }
        let Some(p) = cur.as_mut() else { continue };
        let t = line.trim();
        if t.starts_with("requested permissions:") {
            section = "requested";
            continue;
        }
        if t.starts_with("install permissions:") || t.starts_with("runtime permissions:") {
            section = "granted";
            continue;
        }
        if t.ends_with(':') && !t.contains('=') {
            section = "";
        }
        if let Some(c) = KV_RE.captures(line) {
            let v = c[2].trim().to_string();
            match &c[1] {
                "versionName" => p.version_name = v,
                "versionCode" => p.version_code = v.split_whitespace().next().unwrap_or("").to_string(),
                "firstInstallTime" => p.first_install = v,
                "lastUpdateTime" => p.last_update = v,
                "installerPackageName" => p.installer = v,
                "codePath" => {
                    p.system = Some(v.starts_with("/system") || v.starts_with("/product") || v.starts_with("/vendor") || v.starts_with("/apex"));
                    p.path = v;
                }
                "userId" | "appId" => p.uid = p.uid.or(v.parse().ok()),
                "pkgFlags"
                    if v.contains("SYSTEM") => {
                        p.system = Some(true);
                    }
                _ => {}
            }
            continue;
        }
        match section {
            "requested" => {
                if let Some(c) = PERM_ONLY_RE.captures(line) {
                    p.requested_permissions.push(c[1].to_string());
                } else if let Some(c) = PERM_GRANT_RE.captures(line) {
                    p.requested_permissions.push(c[1].to_string());
                }
            }
            "granted" => {
                if let Some(c) = PERM_GRANT_RE.captures(line) {
                    if &c[2] == "true" {
                        p.granted_permissions.push(c[1].to_string());
                    }
                }
            }
            _ => {}
        }
    }
    if let Some(p) = cur.take() {
        out.push(p);
    }
    for p in &mut out {
        p.requested_permissions.sort();
        p.requested_permissions.dedup();
        p.granted_permissions.sort();
        p.granted_permissions.dedup();
    }
    out
}

fn finalize_packages(s: &mut AndroidSummary) {
    let mut by_perm: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for p in &mut s.packages {
        let src: Vec<String> = if p.granted_permissions.is_empty() { p.requested_permissions.clone() } else { p.granted_permissions.clone() };
        p.sensitive_permissions = src.iter().filter(|x| perm_label(x).is_some()).cloned().collect();
        for perm in &p.sensitive_permissions {
            by_perm.entry(perm.clone()).or_default().push(p.name.clone());
        }
    }
    s.packages.sort_by(|a, b| a.name.cmp(&b.name));
    s.package_count = s.packages.len();
    s.third_party_count = s.packages.iter().filter(|p| p.system == Some(false)).count();
    s.permission_summary = by_perm
        .into_iter()
        .map(|(perm, pk)| PermissionCount { label: perm_label(&perm).unwrap_or("").into(), permission: perm, packages: pk })
        .collect();
    s.permission_summary.sort_by_key(|p| std::cmp::Reverse(p.packages.len()));
    if s.packages.iter().any(|p| !p.granted_permissions.is_empty()) {
        s.notes.push("Sensitive permissions are taken from granted state where dumpsys reported it, otherwise from requested permissions.".into());
    } else if !s.packages.is_empty() {
        s.notes.push("Only requested permissions were available; requested does not mean granted.".into());
    }
}

// threadtime: "MM-DD HH:MM:SS.mmm  PID  TID L TAG: message"
static LOGCAT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:(\d{4})-)?(\d{2})-(\d{2})\s+(\d{2}):(\d{2}):(\d{2})\.(\d{3})\s+(\d+)\s+(\d+)\s+([VDIWEFA])\s+([^:]{0,120}?)\s*:\s?(.*)$").expect("valid")
});

/// Summarise logcat (`threadtime` format; others are counted but not parsed).
pub fn parse_logcat(text: &str, year: i32, tz: TzSpec, tz_known: bool) -> LogcatSummary {
    let mut s = LogcatSummary { year_assumed: Some(year), ..Default::default() };
    let mut tags: HashMap<String, usize> = HashMap::new();
    let mut year_seen = false;
    for line in text.lines() {
        s.lines += 1;
        let Some(c) = LOGCAT_RE.captures(line) else { continue };
        s.parsed += 1;
        let y: i32 = c.get(1).and_then(|m| m.as_str().parse().ok()).inspect(|_| year_seen = true).unwrap_or(year);
        let raw = format!("{y}-{}-{} {}:{}:{}.{}", &c[2], &c[3], &c[4], &c[5], &c[6], &c[7]);
        if let Ok(n) = chrono::NaiveDateTime::parse_from_str(&raw, "%Y-%m-%d %H:%M:%S%.3f") {
            let ts = timefmt::from_naive(n, tz, &raw, if tz_known { "exact" } else { "uncertain" });
            if let Some(u) = ts.utc {
                if s.first_ts.as_ref().is_none_or(|f| &u < f) {
                    s.first_ts = Some(u.clone());
                }
                if s.last_ts.as_ref().is_none_or(|l| &u > l) {
                    s.last_ts = Some(u);
                }
            }
        }
        let level = match &c[10] {
            "V" => "verbose",
            "D" => "debug",
            "I" => "info",
            "W" => "warn",
            "E" => "error",
            _ => "fatal",
        };
        *s.by_level.entry(level.into()).or_default() += 1;
        let tag = c[11].trim().to_string();
        *tags.entry(tag.clone()).or_default() += 1;
        let msg = &c[12];
        if (tag == "AndroidRuntime" && msg.contains("FATAL EXCEPTION")) || msg.starts_with("ANR in ") || (tag == "DEBUG" && msg.contains("signal")) {
            if s.crashes.len() < 200 {
                s.crashes.push(crate::util::clean_line(line, 500));
            }
        } else if ((tag == "PackageManager" && (msg.contains("install") || msg.contains("Removing"))) || tag == "AccountManagerService" || msg.contains("Bluetooth") && msg.contains("connected"))
            && s.notable.len() < 200 {
                s.notable.push(crate::util::clean_line(line, 500));
            }
    }
    if year_seen {
        s.year_assumed = None;
    }
    let mut v: Vec<(String, usize)> = tags.into_iter().collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    v.truncate(25);
    s.top_tags = v;
    s
}

/// Extract the dumpstate sections from a bugreport text body.
fn bugreport_sections(text: &str) -> BTreeMap<String, String> {
    // Sections look like "------ SYSTEM PROPERTIES (getprop) ------".
    let re = Regex::new(r"(?m)^------ (.{1,200}?) ------\s*$").expect("valid");
    let mut out = BTreeMap::new();
    let marks: Vec<(usize, usize, String)> = re.captures_iter(text).map(|c| { let m = c.get(0).expect("match"); (m.start(), m.end(), c[1].to_string()) }).collect();
    for (i, (_, end, name)) in marks.iter().enumerate() {
        let next = marks.get(i + 1).map_or(text.len(), |m| m.0);
        let key = name.split(" (").next().unwrap_or(name).trim().to_string();
        let body = &text[*end..next];
        out.entry(key).and_modify(|e: &mut String| e.push_str(body)).or_insert_with(|| body.to_string());
    }
    out
}

const MAX_TEXT: u64 = 512 * 1024 * 1024;

fn read_text_file(path: &Path) -> AppResult<String> {
    let mut f = std::fs::File::open(path)?;
    let mut buf = Vec::new();
    (&mut f).take(MAX_TEXT).read_to_end(&mut buf)?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

pub fn detect_artifact_type(path: &Path, filename: &str) -> AppResult<&'static str> {
    let mut head = [0u8; 16];
    let n = std::fs::File::open(path)?.read(&mut head)?;
    if head[..n].starts_with(b"SQLite format 3\0") {
        return Ok("sqlite_db");
    }
    if head[..n].starts_with(b"PK\x03\x04") {
        return Ok("bugreport");
    }
    let mut sample = String::new();
    std::fs::File::open(path)?.take(64 * 1024).read_to_string(&mut sample).ok();
    if sample.is_empty() {
        let mut b = Vec::new();
        std::fs::File::open(path)?.take(64 * 1024).read_to_end(&mut b)?;
        sample = String::from_utf8_lossy(&b).into_owned();
    }
    let lower = filename.to_lowercase();
    if sample.contains("== dumpstate:") || lower.starts_with("bugreport") {
        return Ok("bugreport");
    }
    if sample.lines().take(20).filter(|l| PROP_RE.is_match(l.trim())).count() >= 3 {
        return Ok("device_info");
    }
    if sample.lines().take(20).filter(|l| l.starts_with("package:")).count() >= 2 {
        return Ok("package_list");
    }
    if sample.contains("Package [") && (sample.contains("versionCode=") || sample.contains("Packages:")) {
        return Ok("app_metadata");
    }
    if sample.lines().take(50).filter(|l| LOGCAT_RE.is_match(l)).count() >= 3 {
        return Ok("logcat");
    }
    Ok("other")
}

pub struct AndroidOptions {
    pub year: i32,
    pub tz: TzSpec,
    pub tz_known: bool,
}

pub fn analyze(path: &Path, filename: &str, opts: &AndroidOptions) -> AppResult<AndroidSummary> {
    let kind = detect_artifact_type(path, filename)?;
    let mut s = AndroidSummary { artifact_type: kind.into(), ..Default::default() };
    match kind {
        "sqlite_db" => {
            let tables = sqlite_tables(path)?;
            s.sections = tables.iter().map(|t| format!("{} ({} rows)", t.name, t.row_count)).collect();
            s.notes.push("Database opened read-only and immutable; no journal or WAL is replayed and the vault copy is never modified.".into());
        }
        "device_info" => s.device = parse_getprop(&read_text_file(path)?),
        "package_list" => {
            s.packages = parse_package_list(&read_text_file(path)?);
            finalize_packages(&mut s);
        }
        "app_metadata" => {
            s.packages = parse_dumpsys_package(&read_text_file(path)?);
            finalize_packages(&mut s);
        }
        "logcat" => {
            s.logcat = Some(parse_logcat(&read_text_file(path)?, opts.year, opts.tz, opts.tz_known));
        }
        "bugreport" => {
            let mut head = [0u8; 4];
            let n = std::fs::File::open(path)?.read(&mut head)?;
            let text = if head[..n] == *b"PK\x03\x04" { bugreport_zip_text(std::fs::File::open(path)?, &mut s)? } else { read_text_file(path)? };
            let secs = bugreport_sections(&text);
            s.sections = secs.keys().take(500).cloned().collect();
            if let Some(p) = secs.get("SYSTEM PROPERTIES") {
                s.device = parse_getprop(p);
            }
            if let Some(d) = secs.iter().find(|(k, _)| k.starts_with("DUMPSYS") && k.contains("package")).map(|(_, v)| v) {
                s.packages = parse_dumpsys_package(d);
            } else if let Some(i) = text.find("DUMP OF SERVICE package:") {
                let end = text[i..].find("DUMP OF SERVICE ").and_then(|_| text[i + 24..].find("DUMP OF SERVICE ")).map_or(text.len(), |e| i + 24 + e);
                s.packages = parse_dumpsys_package(&text[i..end]);
            }
            finalize_packages(&mut s);
            if let Some(l) = secs.get("SYSTEM LOG") {
                s.logcat = Some(parse_logcat(l, opts.year, opts.tz, opts.tz_known));
            }
            if s.sections.is_empty() {
                s.notes.push("No dumpstate section markers found; the file may not be a bugreport.".into());
            }
        }
        _ => s.notes.push("Not a recognised Android artifact. Supported: bugreport (.zip/.txt), getprop output, pm list packages output, dumpsys package output, logcat (threadtime) and SQLite databases.".into()),
    }
    if !s.device.is_empty()
        && s.device.get("ro.crypto.state").is_some_and(|v| v == "encrypted") {
            s.notes.push("Device reports encrypted storage. TraceVault does not and will not attempt to bypass encryption.".into());
        }
    Ok(s)
}

fn bugreport_zip_text<R: Read + Seek>(r: R, s: &mut AndroidSummary) -> AppResult<String> {
    let mut z = SafeZip::new(r)?;
    let entries = z.entries()?;
    let main = entries
        .iter()
        .filter(|e| !e.is_dir && e.name.to_lowercase().ends_with(".txt") && e.name.to_lowercase().contains("bugreport"))
        .max_by_key(|e| e.size)
        .or_else(|| entries.iter().filter(|e| !e.is_dir && e.name.ends_with(".txt")).max_by_key(|e| e.size))
        .ok_or_else(|| AppError::Parse("bugreport archive contains no text report".into()))?
        .name
        .clone();
    s.notes.push(format!("Main report entry: {main} ({} archive entries)", entries.len()));
    let bytes = z.read(&main, 512 * 1024 * 1024)?.unwrap_or_default();
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

#[derive(Debug, Clone, Serialize)]
pub struct TableInfo {
    pub name: String,
    pub row_count: i64,
    pub columns: Vec<String>,
}

fn quote_ident(s: &str) -> String {
    format!("\"{}\"", s.replace('"', "\"\""))
}

/// List tables of a SQLite file opened strictly read-only and immutable.
pub fn sqlite_tables(path: &Path) -> AppResult<Vec<TableInfo>> {
    let conn = crate::database::open_readonly(path).map_err(|e| AppError::Parse(format!("not a readable SQLite database: {e}")))?;
    let names: Vec<String> = {
        let mut st = conn.prepare("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name").map_err(|e| AppError::Parse(format!("cannot read schema: {e}")))?;
        let rows = st.query_map([], |r| r.get::<_, String>(0))?;
        rows.collect::<Result<_, _>>()?
    };
    let mut out = Vec::new();
    for n in names.into_iter().take(2000) {
        let q = quote_ident(&n);
        let cols: Vec<String> = match conn.prepare(&format!("SELECT * FROM {q} LIMIT 0")) {
            Ok(st) => st.column_names().map(String::from).collect(),
            Err(_) => vec![],
        };
        let row_count = conn.query_row(&format!("SELECT count(*) FROM {q}"), [], |r| r.get(0)).unwrap_or(-1);
        out.push(TableInfo { name: n, row_count, columns: cols });
    }
    Ok(out)
}

#[derive(Debug, Serialize)]
pub struct TablePage {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<serde_json::Value>>,
    pub total: i64,
    pub offset: i64,
}

/// Read one page of rows; BLOBs are summarised, never returned raw.
pub fn sqlite_rows(path: &Path, table: &str, offset: i64, limit: i64) -> AppResult<TablePage> {
    let conn = crate::database::open_readonly(path)?;
    let exists: bool = conn.query_row("SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?1", [table], |r| r.get::<_, i64>(0))? > 0;
    if !exists {
        return Err(AppError::NotFound(format!("table '{table}'")));
    }
    let q = quote_ident(table);
    let limit = limit.clamp(1, 500);
    let offset = offset.max(0);
    let total: i64 = conn.query_row(&format!("SELECT count(*) FROM {q}"), [], |r| r.get(0))?;
    let mut st = conn.prepare(&format!("SELECT * FROM {q} LIMIT ?1 OFFSET ?2"))?;
    let columns: Vec<String> = st.column_names().map(String::from).collect();
    let ncol = columns.len();
    let mut rows = Vec::new();
    let mut it = st.query(rusqlite::params![limit, offset])?;
    while let Some(r) = it.next()? {
        let mut row = Vec::with_capacity(ncol);
        for i in 0..ncol {
            use rusqlite::types::ValueRef;
            row.push(match r.get_ref(i)? {
                ValueRef::Null => serde_json::Value::Null,
                ValueRef::Integer(v) => serde_json::json!(v),
                ValueRef::Real(v) => serde_json::json!(v),
                ValueRef::Text(t) => serde_json::json!(crate::util::clean_text(&String::from_utf8_lossy(t), 4000)),
                ValueRef::Blob(b) => serde_json::json!(format!("<BLOB {} bytes, sha256 {}>", b.len(), &hex::encode(<sha2::Sha256 as sha2::Digest>::digest(b))[..16])),
            });
        }
        rows.push(row);
    }
    Ok(TablePage { columns, rows, total, offset })
}

#[cfg(test)]
mod tests {
    use super::*;

    pub const GETPROP: &str = "[ro.product.manufacturer]: [ExampleCorp]\n[ro.product.model]: [EX-1]\n[ro.build.version.release]: [14]\n[ro.crypto.state]: [encrypted]\n";
    pub const DUMPSYS: &str = "Packages:\n  Package [com.example.notes] (abc):\n    userId=10123\n    codePath=/data/app/~~x/com.example.notes-1\n    versionCode=42 minSdk=24 targetSdk=34\n    versionName=1.4.2\n    firstInstallTime=2024-01-02 10:00:00\n    lastUpdateTime=2024-02-01 09:00:00\n    installerPackageName=com.android.vending\n    requested permissions:\n      android.permission.INTERNET\n      android.permission.READ_CONTACTS\n      android.permission.CAMERA\n    install permissions:\n      android.permission.INTERNET: granted=true\n    runtime permissions:\n      android.permission.READ_CONTACTS: granted=true\n      android.permission.CAMERA: granted=false\n  Package [com.android.settings] (def):\n    userId=1000\n    codePath=/system/priv-app/Settings\n    versionName=14\n";

    #[test]
    fn getprop_and_packages() {
        let p = parse_getprop(GETPROP);
        assert_eq!(p["ro.product.model"], "EX-1");
        let pk = parse_dumpsys_package(DUMPSYS);
        assert_eq!(pk.len(), 2);
        let notes = &pk[0];
        assert_eq!(notes.version_code, "42");
        assert_eq!(notes.system, Some(false));
        assert_eq!(notes.granted_permissions, vec!["android.permission.INTERNET", "android.permission.READ_CONTACTS"]);
        let mut s = AndroidSummary { packages: pk, ..Default::default() };
        finalize_packages(&mut s);
        assert_eq!(s.third_party_count, 1);
        let n = s.packages.iter().find(|p| p.name == "com.example.notes").unwrap();
        assert_eq!(n.sensitive_permissions, vec!["android.permission.READ_CONTACTS"], "camera was not granted");
        let list = parse_package_list("package:/data/app/a/base.apk=com.a uid:10001 installer=com.android.vending\npackage:/system/app/B.apk=com.b\n");
        assert_eq!(list[0].uid, Some(10001));
        assert_eq!(list[1].system, Some(true));
    }

    #[test]
    fn logcat_and_bugreport() {
        let lc = "01-05 10:00:00.123  1234  1234 I ActivityManager: Start proc\n01-05 10:00:01.000  2222  2222 E AndroidRuntime: FATAL EXCEPTION: main\ngarbage line\n";
        let s = parse_logcat(lc, 2024, TzSpec::utc(), false);
        assert_eq!(s.parsed, 2);
        assert_eq!(s.crashes.len(), 1);
        assert_eq!(s.first_ts.as_deref(), Some("2024-01-05T10:00:00.123Z"));
        let d = tempfile::tempdir().unwrap();
        let br = d.path().join("bugreport-x.txt");
        std::fs::write(&br, format!("== dumpstate: 2024-01-05\n------ SYSTEM PROPERTIES (getprop) ------\n{GETPROP}------ DUMPSYS package (dumpsys package) ------\n{DUMPSYS}------ SYSTEM LOG (logcat -v threadtime) ------\n{lc}")).unwrap();
        let s = analyze(&br, "bugreport-x.txt", &AndroidOptions { year: 2024, tz: TzSpec::utc(), tz_known: false }).unwrap();
        assert_eq!(s.artifact_type, "bugreport");
        assert_eq!(s.device["ro.product.manufacturer"], "ExampleCorp");
        assert_eq!(s.package_count, 2);
        assert_eq!(s.logcat.unwrap().parsed, 2);
        assert!(s.notes.iter().any(|n| n.contains("encrypted")));
    }

    #[test]
    fn sqlite_readonly_browse() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("app.db");
        {
            let c = rusqlite::Connection::open(&p).unwrap();
            c.execute_batch("CREATE TABLE msgs(id INTEGER, body TEXT, pic BLOB); INSERT INTO msgs VALUES (1,'hi',x'0102'),(2,'there',NULL);").unwrap();
        }
        let before = crate::forensics::hashing::hash_file(&p, &["sha256"], None, |_| {}).unwrap();
        assert_eq!(detect_artifact_type(&p, "app.db").unwrap(), "sqlite_db");
        let t = sqlite_tables(&p).unwrap();
        assert_eq!(t[0].row_count, 2);
        let page = sqlite_rows(&p, "msgs", 0, 10).unwrap();
        assert_eq!(page.total, 2);
        assert!(page.rows[0][2].as_str().unwrap().starts_with("<BLOB 2 bytes"));
        assert!(sqlite_rows(&p, "nope\"; DROP TABLE msgs;--", 0, 10).is_err());
        let after = crate::forensics::hashing::hash_file(&p, &["sha256"], None, |_| {}).unwrap();
        assert_eq!(before.get("sha256"), after.get("sha256"), "browsing must not modify the database");
    }
}
