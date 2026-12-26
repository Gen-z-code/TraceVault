//! Analysis services: run a parser against the protected vault copy of an
//! evidence item and persist the results (artifact rows, timeline events,
//! search index, audit trail). Parsers themselves stay pure.
//!
//! Every function reads only the read-only vault copy; originals are never
//! touched, and nothing is executed or fetched.

use crate::audit;
use crate::core::{cases, timeline};
use crate::database::{search, Workspace};
use crate::error::{AppError, AppResult};
use crate::evidence;
use crate::forensics::{metadata, timefmt::TzSpec};
use crate::parsers::{android, documents, email, logs, pcap};
use crate::util::{new_id, now_utc};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::atomic::AtomicBool;

fn load_evidence(ws: &Workspace, conn: &Connection, evidence_id: &str) -> AppResult<(evidence::Evidence, std::path::PathBuf)> {
    let ev = evidence::get(conn, evidence_id)?;
    cases::ensure_writable(conn, &ev.case_id)?;
    let path = evidence::vault_path(ws, conn, evidence_id)?;
    Ok((ev, path))
}

// ---------------------------------------------------------------- metadata

#[derive(Debug, Serialize)]
pub struct StoredMetadata {
    pub evidence_id: String,
    pub extractor: String,
    pub extractor_version: String,
    pub extracted_at: String,
    pub status: String,
    pub raw: serde_json::Value,
    pub interpreted: serde_json::Value,
    pub warnings: Vec<String>,
    pub timestamps: serde_json::Value,
}

pub fn extract_metadata(ws: &Workspace, conn: &Connection, actor: &str, evidence_id: &str, tz: TzSpec) -> AppResult<StoredMetadata> {
    let (ev, path) = load_evidence(ws, conn, evidence_id)?;
    let r = metadata::extract(&path, &ev.mime_type, &ev.extension, tz);
    let now = now_utc();
    let mut interpreted = serde_json::Value::Object(r.interpreted.clone());
    let ts_json = serde_json::to_value(r.timestamps.iter().map(|t| json!({"label": t.label, "kind": t.kind, "utc": t.ts.utc, "raw": t.ts.raw, "assumed_tz": t.ts.assumed_tz, "quality": t.ts.quality})).collect::<Vec<_>>())?;
    interpreted["_timestamps"] = ts_json.clone();
    let tx = conn.unchecked_transaction()?;
    tx.execute(
        "INSERT INTO evidence_metadata (evidence_id, extractor, extractor_version, extracted_at, status, raw_json, interpreted_json, warnings_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
         ON CONFLICT(evidence_id, extractor) DO UPDATE SET extractor_version=excluded.extractor_version, extracted_at=excluded.extracted_at,
           status=excluded.status, raw_json=excluded.raw_json, interpreted_json=excluded.interpreted_json, warnings_json=excluded.warnings_json",
        params![evidence_id, r.extractor, r.extractor_version, now, r.status, serde_json::to_string(&r.raw)?, serde_json::to_string(&interpreted)?, serde_json::to_string(&r.warnings)?],
    )?;
    for t in &r.timestamps {
        timeline::record_derived(
            &tx,
            &ev.case_id,
            "metadata",
            &format!("Metadata {}: {}", t.label, ev.original_filename),
            &format!("Embedded {} timestamp ({}) extracted by {} from {}. Embedded metadata can be edited by anyone who handled the file.", t.kind, t.label, r.extractor, ev.original_filename),
            t.ts.utc.as_deref(),
            &t.ts.raw,
            &t.ts.assumed_tz,
            t.ts.quality,
            &format!("metadata_{}", t.kind),
            evidence_id,
            Some(evidence_id),
        )?;
    }
    let body: String = r.interpreted.iter().map(|(k, v)| format!("{k}: {}", v.as_str().map(String::from).unwrap_or_else(|| v.to_string()))).collect::<Vec<_>>().join("\n");
    search::index(&tx, "metadata", evidence_id, Some(&ev.case_id), &format!("Metadata: {}", ev.original_filename), &body)?;
    audit::append(&tx, actor, "metadata.extract", "evidence", evidence_id, Some(&ev.case_id), json!({"extractor": r.extractor, "status": r.status, "fields": r.interpreted.len(), "timestamps": r.timestamps.len()}))?;
    tx.commit()?;
    Ok(StoredMetadata { evidence_id: evidence_id.into(), extractor: r.extractor, extractor_version: r.extractor_version, extracted_at: now, status: r.status, raw: serde_json::Value::Object(r.raw), interpreted, warnings: r.warnings, timestamps: ts_json })
}

pub fn get_metadata(conn: &Connection, evidence_id: &str) -> AppResult<Vec<StoredMetadata>> {
    let mut st = conn.prepare("SELECT evidence_id, extractor, extractor_version, extracted_at, status, raw_json, interpreted_json, warnings_json FROM evidence_metadata WHERE evidence_id = ?1 ORDER BY extractor")?;
    let rows = st.query_map([evidence_id], |r| {
        let interp: serde_json::Value = serde_json::from_str(&r.get::<_, String>(6)?).unwrap_or_default();
        Ok(StoredMetadata {
            evidence_id: r.get(0)?,
            extractor: r.get(1)?,
            extractor_version: r.get(2)?,
            extracted_at: r.get(3)?,
            status: r.get(4)?,
            raw: serde_json::from_str(&r.get::<_, String>(5)?).unwrap_or_default(),
            timestamps: interp.get("_timestamps").cloned().unwrap_or(json!([])),
            interpreted: interp,
            warnings: serde_json::from_str(&r.get::<_, String>(7)?).unwrap_or_default(),
        })
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

// ---------------------------------------------------------------- logs

#[derive(Debug, Clone, Deserialize)]
pub struct LogImportOptions {
    #[serde(default)]
    pub format: String,
    pub year: Option<i32>,
    #[serde(default)]
    pub timezone: String,
    #[serde(default)]
    pub run_rules: Option<bool>,
}

#[derive(Debug, Serialize)]
pub struct LogImportSummary {
    pub id: String,
    pub case_id: String,
    pub evidence_id: Option<String>,
    pub filename: String,
    pub format: String,
    pub line_count: i64,
    pub parsed_count: i64,
    pub error_count: i64,
    pub truncated: bool,
    pub assumed_year: Option<i32>,
    pub assumed_tz: String,
    pub imported_at: String,
    pub finding_count: i64,
}

pub fn import_log(ws: &Workspace, conn: &Connection, actor: &str, evidence_id: &str, o: &LogImportOptions, cancel: Option<&AtomicBool>, mut progress: impl FnMut(f64, &str)) -> AppResult<LogImportSummary> {
    let (ev, path) = load_evidence(ws, conn, evidence_id)?;
    let tz_known = !o.timezone.trim().is_empty();
    let tz: TzSpec = if tz_known { o.timezone.parse().map_err(AppError::Invalid)? } else { TzSpec::utc() };
    let year = o.year.unwrap_or_else(|| ev.acquisition_date.as_deref().and_then(|d| d.get(..4)).and_then(|y| y.parse().ok()).unwrap_or_else(|| chrono::Datelike::year(&chrono::Utc::now())));
    let mut ctx = logs::ParseContext { year, tz, tz_known, csv_headers: vec![] };
    let file = std::fs::File::open(&path)?;
    let size = ev.file_size.max(1) as f64;
    let mut on_read = |n: u64| progress((n as f64 / size).min(0.95) * 0.8, "Parsing log lines");
    let reader = std::io::BufReader::with_capacity(256 * 1024, ProgressReader { inner: file, read: 0, last: 0, cb: &mut on_read });
    let id = new_id("LOG");
    let now = now_utc();
    let tx = conn.unchecked_transaction()?;
    tx.execute(
        "INSERT INTO log_imports (id, case_id, evidence_id, filename, format, sha256, imported_at, assumed_year, assumed_tz) VALUES (?1, ?2, ?3, ?4, '', ?5, ?6, ?7, ?8)",
        params![id, ev.case_id, evidence_id, ev.original_filename, ev.sha256, now, year, tz.label()],
    )?;
    let mut events: Vec<logs::ParsedEvent> = Vec::new();
    let outcome = {
        let mut ins = tx.prepare(
            "INSERT INTO security_events (log_import_id, case_id, line_no, ts_utc, raw_timestamp, event_type, severity, host, process, src_ip, dst_ip, user_name, http_method, http_path, http_status, bytes, message, raw_line)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)",
        )?;
        logs::parse_stream(reader, &o.format, &mut ctx, cancel, |e| {
            ins.execute(params![id, ev.case_id, e.line_no, e.ts, e.raw_timestamp, e.event_type, e.severity, e.host, e.process, e.src_ip, e.dst_ip, e.user_name, e.http_method, e.http_path, e.http_status, e.bytes, e.message, e.raw_line])?;
            events.push(e);
            Ok(())
        })?
    };
    // Year inference is only relevant to year-less formats.
    let assumed_year = matches!(outcome.format.as_str(), "syslog" | "linux_auth").then_some(year);
    tx.execute(
        "UPDATE log_imports SET format=?2, line_count=?3, parsed_count=?4, error_count=?5, truncated=?6, assumed_year=?7 WHERE id=?1",
        params![id, outcome.format, outcome.line_count, outcome.parsed, outcome.errors, outcome.truncated, assumed_year],
    )?;
    progress(0.85, "Evaluating detection rules");
    let mut finding_count = 0;
    if o.run_rules.unwrap_or(true) {
        let rules = logs::list_rules(&tx)?;
        let findings = logs::evaluate(&rules, &events)?;
        finding_count = findings.len() as i64;
        for f in &findings {
            tx.execute(
                "INSERT INTO log_findings (log_import_id, case_id, rule_id, rule_name, severity, reason, group_key, first_ts, last_ts, event_count, sample_lines, created_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
                params![id, ev.case_id, f.rule_id, f.rule_name, f.severity, f.reason, f.group_key, f.first_ts, f.last_ts, f.event_count, serde_json::to_string(&f.sample_lines)?, now],
            )?;
            let q = if tz_known || f.first_ts.is_none() { "exact" } else { "uncertain" };
            timeline::record_derived(&tx, &ev.case_id, "log", &format!("Log finding: {}", f.rule_name), &f.reason, f.first_ts.as_deref(), f.first_ts.as_deref().unwrap_or(""), &tz.label(), if f.first_ts.is_some() { q } else { "missing" }, "log_finding", &format!("{id}:{}:{}", f.rule_id, f.group_key), Some(evidence_id))?;
        }
    }
    // High-severity individual events also go on the timeline (bounded).
    for e in events.iter().filter(|e| e.severity == "high").take(2000) {
        timeline::record_derived(&tx, &ev.case_id, "log", &format!("{}: {}", e.event_type, crate::util::clean_line(&e.message, 120)), &e.raw_line, e.ts.as_deref(), &e.raw_timestamp, &tz.label(), &e.ts_quality, "log_event", &format!("{id}:{}", e.line_no), Some(evidence_id))?;
    }
    let body: String = events.iter().filter(|e| e.event_type != "unparsed").take(20_000).map(|e| e.message.as_str()).collect::<Vec<_>>().join("\n");
    search::index(&tx, "log_import", &id, Some(&ev.case_id), &format!("Log: {}", ev.original_filename), &body)?;
    audit::append(&tx, actor, "log.import", "log_import", &id, Some(&ev.case_id), json!({"evidence_id": evidence_id, "format": outcome.format, "lines": outcome.line_count, "parsed": outcome.parsed, "findings": finding_count}))?;
    tx.commit()?;
    progress(1.0, "Done");
    Ok(LogImportSummary { id, case_id: ev.case_id, evidence_id: Some(evidence_id.into()), filename: ev.original_filename, format: outcome.format, line_count: outcome.line_count, parsed_count: outcome.parsed, error_count: outcome.errors, truncated: outcome.truncated, assumed_year, assumed_tz: tz.label(), imported_at: now, finding_count })
}

struct ProgressReader<'a, R> {
    inner: R,
    read: u64,
    last: u64,
    cb: &'a mut dyn FnMut(u64),
}

impl<R: std::io::Read> std::io::Read for ProgressReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.read += n as u64;
        if self.read - self.last > 4 * 1024 * 1024 {
            self.last = self.read;
            (self.cb)(self.read);
        }
        Ok(n)
    }
}

pub fn list_log_imports(conn: &Connection, case_id: &str) -> AppResult<Vec<LogImportSummary>> {
    let mut st = conn.prepare(
        "SELECT l.id, l.case_id, l.evidence_id, l.filename, l.format, l.line_count, l.parsed_count, l.error_count, l.truncated, l.assumed_year, l.assumed_tz, l.imported_at,
                (SELECT count(*) FROM log_findings f WHERE f.log_import_id = l.id)
         FROM log_imports l WHERE l.case_id = ?1 ORDER BY l.imported_at DESC",
    )?;
    let rows = st.query_map([case_id], |r| {
        Ok(LogImportSummary { id: r.get(0)?, case_id: r.get(1)?, evidence_id: r.get(2)?, filename: r.get(3)?, format: r.get(4)?, line_count: r.get(5)?, parsed_count: r.get(6)?, error_count: r.get(7)?, truncated: r.get(8)?, assumed_year: r.get(9)?, assumed_tz: r.get(10)?, imported_at: r.get(11)?, finding_count: r.get(12)? })
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

#[derive(Debug, Default, Deserialize)]
pub struct EventFilter {
    pub log_import_id: String,
    #[serde(default)]
    pub query: String,
    #[serde(default)]
    pub severity: String,
    #[serde(default)]
    pub event_type: String,
    #[serde(default)]
    pub src_ip: String,
    #[serde(default)]
    pub offset: i64,
    #[serde(default)]
    pub limit: i64,
}

#[derive(Debug, Serialize)]
pub struct SecurityEventRow {
    pub id: i64,
    pub line_no: i64,
    pub ts_utc: Option<String>,
    pub raw_timestamp: String,
    pub event_type: String,
    pub severity: String,
    pub host: String,
    pub process: String,
    pub src_ip: String,
    pub dst_ip: String,
    pub user_name: String,
    pub http_method: String,
    pub http_path: String,
    pub http_status: Option<i64>,
    pub bytes: Option<i64>,
    pub message: String,
    pub raw_line: String,
}

#[derive(Debug, Serialize)]
pub struct EventPage {
    pub total: i64,
    pub rows: Vec<SecurityEventRow>,
    pub by_type: Vec<(String, i64)>,
    pub by_severity: Vec<(String, i64)>,
    pub top_src: Vec<(String, i64)>,
}

pub fn list_events(conn: &Connection, f: &EventFilter) -> AppResult<EventPage> {
    let like = format!("%{}%", f.query.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_"));
    let wh = "log_import_id = ?1 AND (?2 = '' OR message LIKE ?3 ESCAPE '\\' OR raw_line LIKE ?3 ESCAPE '\\') AND (?4 = '' OR severity = ?4) AND (?5 = '' OR event_type = ?5) AND (?6 = '' OR src_ip = ?6)";
    let p = params![f.log_import_id, f.query, like, f.severity, f.event_type, f.src_ip];
    let total: i64 = conn.query_row(&format!("SELECT count(*) FROM security_events WHERE {wh}"), p, |r| r.get(0))?;
    let limit = if f.limit <= 0 { 200 } else { f.limit.min(1000) };
    let mut st = conn.prepare(&format!(
        "SELECT id, line_no, ts_utc, raw_timestamp, event_type, severity, host, process, src_ip, dst_ip, user_name, http_method, http_path, http_status, bytes, message, raw_line
         FROM security_events WHERE {wh} ORDER BY line_no LIMIT {limit} OFFSET {}", f.offset.max(0)
    ))?;
    let rows = st
        .query_map(p, |r| {
            Ok(SecurityEventRow { id: r.get(0)?, line_no: r.get(1)?, ts_utc: r.get(2)?, raw_timestamp: r.get(3)?, event_type: r.get(4)?, severity: r.get(5)?, host: r.get(6)?, process: r.get(7)?, src_ip: r.get(8)?, dst_ip: r.get(9)?, user_name: r.get(10)?, http_method: r.get(11)?, http_path: r.get(12)?, http_status: r.get(13)?, bytes: r.get(14)?, message: r.get(15)?, raw_line: r.get(16)? })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    let group = |col: &str, extra: &str| -> AppResult<Vec<(String, i64)>> {
        let mut st = conn.prepare(&format!("SELECT {col}, count(*) c FROM security_events WHERE log_import_id = ?1 {extra} GROUP BY {col} ORDER BY c DESC LIMIT 20"))?;
        let v = st.query_map([&f.log_import_id], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<Vec<_>, _>>()?;
        Ok(v)
    };
    Ok(EventPage { total, rows, by_type: group("event_type", "")?, by_severity: group("severity", "")?, top_src: group("src_ip", "AND src_ip <> ''")? })
}

#[derive(Debug, Serialize)]
pub struct LogFindingRow {
    pub id: i64,
    pub log_import_id: String,
    pub rule_id: String,
    pub rule_name: String,
    pub severity: String,
    pub reason: String,
    pub group_key: String,
    pub first_ts: Option<String>,
    pub last_ts: Option<String>,
    pub event_count: i64,
    pub sample_lines: Vec<String>,
}

pub fn list_findings(conn: &Connection, case_id: &str, log_import_id: Option<&str>) -> AppResult<Vec<LogFindingRow>> {
    let mut st = conn.prepare(
        "SELECT id, log_import_id, rule_id, rule_name, severity, reason, group_key, first_ts, last_ts, event_count, sample_lines FROM log_findings
         WHERE case_id = ?1 AND (?2 IS NULL OR log_import_id = ?2)
         ORDER BY CASE severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 WHEN 'low' THEN 2 ELSE 3 END, first_ts",
    )?;
    let rows = st.query_map(params![case_id, log_import_id], |r| {
        Ok(LogFindingRow { id: r.get(0)?, log_import_id: r.get(1)?, rule_id: r.get(2)?, rule_name: r.get(3)?, severity: r.get(4)?, reason: r.get(5)?, group_key: r.get(6)?, first_ts: r.get(7)?, last_ts: r.get(8)?, event_count: r.get(9)?, sample_lines: serde_json::from_str(&r.get::<_, String>(10)?).unwrap_or_default() })
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

// ---------------------------------------------------------------- pcap

#[derive(Debug, Serialize)]
pub struct CaptureRecord {
    pub id: String,
    pub case_id: String,
    pub evidence_id: Option<String>,
    pub filename: String,
    pub format: String,
    pub packet_count: i64,
    pub total_bytes: i64,
    pub first_ts: Option<String>,
    pub last_ts: Option<String>,
    pub truncated: bool,
    pub malformed: i64,
    pub analyzed_at: String,
    pub summary: serde_json::Value,
}

pub fn analyze_capture(ws: &Workspace, conn: &Connection, actor: &str, evidence_id: &str, cancel: Option<&AtomicBool>, mut progress: impl FnMut(f64, &str)) -> AppResult<CaptureRecord> {
    let (ev, path) = load_evidence(ws, conn, evidence_id)?;
    let size = ev.file_size.max(1) as f64;
    let f = std::io::BufReader::with_capacity(1 << 20, std::fs::File::open(&path)?);
    let s = pcap::analyze(f, cancel, |n| progress((n as f64 / size).min(1.0) * 0.9, "Decoding packets"))?;
    let id = new_id("PCAP");
    let now = now_utc();
    let tx = conn.unchecked_transaction()?;
    let mut summary = serde_json::to_value(&s)?;
    // Conversations and DNS live in their own table; keep the summary compact.
    if let Some(m) = summary.as_object_mut() {
        m.remove("conversations");
        m.remove("dns");
    }
    tx.execute(
        "INSERT INTO network_captures (id, case_id, evidence_id, filename, format, sha256, link_type, packet_count, total_bytes, first_ts, last_ts, truncated, malformed, summary_json, analyzed_at)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)",
        params![id, ev.case_id, evidence_id, ev.original_filename, s.format, ev.sha256, s.link_types.join(","), s.packet_count as i64, s.total_bytes as i64, s.first_ts, s.last_ts, s.truncated, s.malformed as i64, serde_json::to_string(&summary)?, now],
    )?;
    {
        let mut ins = tx.prepare("INSERT INTO network_observations (capture_id, obs_type, protocol, src_ip, src_port, dst_ip, dst_port, packets, bytes, first_ts, last_ts, detail) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)")?;
        for c in &s.conversations {
            ins.execute(params![id, "conversation", c.protocol, c.a_ip, c.a_port, c.b_ip, c.b_port, c.packets as i64, c.bytes as i64, c.first_ts, c.last_ts, ""])?;
        }
        for d in &s.dns {
            let kind = if d.kind == "answer" { "dns_answer" } else { "dns_query" };
            ins.execute(params![id, kind, "DNS", d.src_ip, Option::<i64>::None, d.dst_ip, Option::<i64>::None, 1, 0, d.ts, d.ts, json!({"name": d.name, "qtype": d.qtype, "answer": d.answer}).to_string()])?;
        }
    }
    if let Some(t) = &s.first_ts {
        timeline::record_derived(&tx, &ev.case_id, "network", &format!("Capture starts: {}", ev.original_filename), &format!("{} packets, {} bytes", s.packet_count, s.total_bytes), Some(t), t, "", "exact", "pcap_start", &id, Some(evidence_id))?;
    }
    if let Some(t) = &s.last_ts {
        timeline::record_derived(&tx, &ev.case_id, "network", &format!("Capture ends: {}", ev.original_filename), &format!("Duration {:.1} s", s.duration_seconds), Some(t), t, "", "exact", "pcap_end", &id, Some(evidence_id))?;
    }
    let mut body: Vec<String> = s.dns.iter().take(5000).map(|d| format!("{} {}", d.name, d.answer)).collect();
    body.extend(s.top_src.iter().chain(s.top_dst.iter()).map(|x| x.0.clone()));
    search::index(&tx, "capture", &id, Some(&ev.case_id), &format!("Capture: {}", ev.original_filename), &body.join("\n"))?;
    audit::append(&tx, actor, "pcap.analyze", "capture", &id, Some(&ev.case_id), json!({"evidence_id": evidence_id, "packets": s.packet_count, "format": s.format, "malformed": s.malformed}))?;
    tx.commit()?;
    progress(1.0, "Done");
    get_capture(conn, &id)
}

pub fn get_capture(conn: &Connection, id: &str) -> AppResult<CaptureRecord> {
    list_captures_where(conn, "id = ?1", id)?.pop().ok_or_else(|| AppError::NotFound(format!("capture {id}")))
}

pub fn list_captures(conn: &Connection, case_id: &str) -> AppResult<Vec<CaptureRecord>> {
    list_captures_where(conn, "case_id = ?1", case_id)
}

fn list_captures_where(conn: &Connection, wh: &str, v: &str) -> AppResult<Vec<CaptureRecord>> {
    let mut st = conn.prepare(&format!("SELECT id, case_id, evidence_id, filename, format, packet_count, total_bytes, first_ts, last_ts, truncated, malformed, analyzed_at, summary_json FROM network_captures WHERE {wh} ORDER BY analyzed_at DESC"))?;
    let rows = st.query_map([v], |r| {
        Ok(CaptureRecord { id: r.get(0)?, case_id: r.get(1)?, evidence_id: r.get(2)?, filename: r.get(3)?, format: r.get(4)?, packet_count: r.get(5)?, total_bytes: r.get(6)?, first_ts: r.get(7)?, last_ts: r.get(8)?, truncated: r.get(9)?, malformed: r.get(10)?, analyzed_at: r.get(11)?, summary: serde_json::from_str(&r.get::<_, String>(12)?).unwrap_or_default() })
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

#[derive(Debug, Serialize)]
pub struct ObservationRow {
    pub obs_type: String,
    pub protocol: String,
    pub src_ip: String,
    pub src_port: Option<i64>,
    pub dst_ip: String,
    pub dst_port: Option<i64>,
    pub packets: i64,
    pub bytes: i64,
    pub first_ts: Option<String>,
    pub last_ts: Option<String>,
    pub detail: serde_json::Value,
}

pub fn list_observations(conn: &Connection, capture_id: &str, obs_type: &str, query: &str, limit: i64) -> AppResult<Vec<ObservationRow>> {
    let like = format!("%{}%", query.replace('%', ""));
    let mut st = conn.prepare(
        "SELECT obs_type, protocol, src_ip, src_port, dst_ip, dst_port, packets, bytes, first_ts, last_ts, detail FROM network_observations
         WHERE capture_id = ?1 AND (?2 = '' OR obs_type = ?2 OR (?2 = 'dns' AND obs_type LIKE 'dns_%'))
           AND (?3 = '%%' OR src_ip LIKE ?3 OR dst_ip LIKE ?3 OR detail LIKE ?3)
         ORDER BY CASE WHEN obs_type = 'conversation' THEN -bytes ELSE id END LIMIT ?4",
    )?;
    let rows = st.query_map(params![capture_id, obs_type, like, limit.clamp(1, 5000)], |r| {
        let d: String = r.get(10)?;
        Ok(ObservationRow { obs_type: r.get(0)?, protocol: r.get(1)?, src_ip: r.get(2)?, src_port: r.get(3)?, dst_ip: r.get(4)?, dst_port: r.get(5)?, packets: r.get(6)?, bytes: r.get(7)?, first_ts: r.get(8)?, last_ts: r.get(9)?, detail: if d.is_empty() { json!({}) } else { serde_json::from_str(&d).unwrap_or(json!(d)) } })
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

// ---------------------------------------------------------------- email

#[derive(Debug, Serialize)]
pub struct EmailRecord {
    pub id: String,
    pub case_id: String,
    pub evidence_id: Option<String>,
    pub source_kind: String,
    pub sha256: String,
    pub subject: String,
    pub from_addr: String,
    pub to_addrs: String,
    pub message_id: String,
    pub date_raw: String,
    pub date_utc: Option<String>,
    pub parsed_at: String,
    pub analysis: serde_json::Value,
}

fn persist_email(conn: &Connection, actor: &str, case_id: &str, evidence_id: Option<&str>, sha256: &str, a: &email::EmailAnalysis, label: &str) -> AppResult<EmailRecord> {
    let id = new_id("EML");
    let now = now_utc();
    let from = a.from.first().map(|f| f.address.clone()).unwrap_or_default();
    let to = a.to.iter().map(|t| t.address.as_str()).collect::<Vec<_>>().join(", ");
    let tx = conn.unchecked_transaction()?;
    tx.execute(
        "INSERT INTO email_artifacts (id, case_id, evidence_id, source_kind, sha256, subject, from_addr, to_addrs, message_id, date_raw, date_utc, analysis_json, parsed_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)",
        params![id, case_id, evidence_id, a.source_kind, sha256, a.subject, from, to, a.message_id, a.date_raw, a.date_utc, serde_json::to_string(a)?, now],
    )?;
    let quality = if a.date_utc.is_some() { "exact" } else { "missing" };
    timeline::record_derived(&tx, case_id, "email", &format!("Email Date header: {}", crate::util::clean_line(&a.subject, 100)), &format!("From {from} to {to}. The Date header is set by the sender's client and is not independently verified."), a.date_utc.as_deref(), &a.date_raw, "", quality, "email_date", &id, evidence_id)?;
    for h in &a.hops {
        if h.utc.is_some() {
            timeline::record_derived(&tx, case_id, "email", &format!("Mail hop {}: {} → {}", h.index, if h.from_host.is_empty() { &h.from_ip } else { &h.from_host }, h.by_host), &h.raw, h.utc.as_deref(), &h.raw_date, "", "exact", "email_hop", &format!("{id}:{}", h.index), evidence_id)?;
        }
    }
    let body = format!("{} {} {} {}\n{}", a.subject, from, to, a.message_id, a.body_preview);
    search::index(&tx, "email", &id, Some(case_id), &format!("Email: {}", if a.subject.is_empty() { label } else { &a.subject }), &body)?;
    audit::append(&tx, actor, "email.analyze", "email", &id, Some(case_id), json!({"evidence_id": evidence_id, "source_kind": a.source_kind, "hops": a.hops.len(), "attachments": a.attachments.len(), "warnings": a.warnings.len()}))?;
    tx.commit()?;
    get_email(conn, &id)
}

pub fn analyze_email_evidence(ws: &Workspace, conn: &Connection, actor: &str, evidence_id: &str, tz: TzSpec) -> AppResult<EmailRecord> {
    let (ev, path) = load_evidence(ws, conn, evidence_id)?;
    if ev.file_size as u64 > crate::security::limits::MAX_EMAIL_BYTES {
        return Err(AppError::Limit("message exceeds the maximum size for analysis".into()));
    }
    let raw = std::fs::read(&path)?;
    let a = email::analyze(&raw, "eml", tz)?;
    persist_email(conn, actor, &ev.case_id, Some(evidence_id), &ev.sha256, &a, &ev.original_filename)
}

/// Analyse pasted headers (no evidence file). The pasted text is stored as analysis only.
pub fn analyze_pasted_headers(conn: &Connection, actor: &str, case_id: &str, text: &str, tz: TzSpec) -> AppResult<EmailRecord> {
    cases::ensure_writable(conn, case_id)?;
    if text.trim().is_empty() {
        return Err(AppError::Invalid("paste the message headers first".into()));
    }
    let a = email::analyze(text.as_bytes(), "headers", tz)?;
    let sha = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(text.as_bytes()));
    persist_email(conn, actor, case_id, None, &sha, &a, "pasted headers")
}

pub fn get_email(conn: &Connection, id: &str) -> AppResult<EmailRecord> {
    list_emails_where(conn, "id = ?1", id)?.pop().ok_or_else(|| AppError::NotFound(format!("email {id}")))
}

pub fn list_emails(conn: &Connection, case_id: &str) -> AppResult<Vec<EmailRecord>> {
    let mut v = list_emails_where(conn, "case_id = ?1", case_id)?;
    for e in &mut v {
        e.analysis = json!({"warnings": e.analysis.get("warnings"), "attachments": e.analysis.get("attachments").and_then(|a| a.as_array()).map(|a| a.len())});
    }
    Ok(v)
}

/// Emails with their full stored analysis (used by reporting).
pub fn list_emails_full(conn: &Connection, case_id: &str) -> AppResult<Vec<EmailRecord>> {
    list_emails_where(conn, "case_id = ?1", case_id)
}

fn list_emails_where(conn: &Connection, wh: &str, v: &str) -> AppResult<Vec<EmailRecord>> {
    let mut st = conn.prepare(&format!("SELECT id, case_id, evidence_id, source_kind, sha256, subject, from_addr, to_addrs, message_id, date_raw, date_utc, parsed_at, analysis_json FROM email_artifacts WHERE {wh} ORDER BY parsed_at DESC"))?;
    let rows = st.query_map([v], |r| {
        Ok(EmailRecord { id: r.get(0)?, case_id: r.get(1)?, evidence_id: r.get(2)?, source_kind: r.get(3)?, sha256: r.get(4)?, subject: r.get(5)?, from_addr: r.get(6)?, to_addrs: r.get(7)?, message_id: r.get(8)?, date_raw: r.get(9)?, date_utc: r.get(10)?, parsed_at: r.get(11)?, analysis: serde_json::from_str(&r.get::<_, String>(12)?).unwrap_or_default() })
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

// ---------------------------------------------------------------- documents

#[derive(Debug, Serialize)]
pub struct DocumentRecord {
    pub id: String,
    pub case_id: String,
    pub evidence_id: Option<String>,
    pub filename: String,
    pub doc_type: String,
    pub sha256: String,
    pub page_count: Option<i64>,
    pub word_count: i64,
    pub analyzed_at: String,
    pub analysis: serde_json::Value,
}

pub fn analyze_document(ws: &Workspace, conn: &Connection, actor: &str, evidence_id: &str) -> AppResult<DocumentRecord> {
    let (ev, path) = load_evidence(ws, conn, evidence_id)?;
    let a = documents::analyze(&path, &ev.mime_type, &ev.extension)?;
    let id = new_id("DOC");
    let now = now_utc();
    let tx = conn.unchecked_transaction()?;
    tx.execute(
        "INSERT INTO document_artifacts (id, case_id, evidence_id, filename, doc_type, sha256, page_count, word_count, analysis_json, text_content, analyzed_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
        params![id, ev.case_id, evidence_id, ev.original_filename, a.doc_type, ev.sha256, a.page_count, a.word_count, serde_json::to_string(&a)?, a.text, now],
    )?;
    search::index(&tx, "document", &id, Some(&ev.case_id), &format!("Document: {}", ev.original_filename), &a.text)?;
    audit::append(&tx, actor, "document.analyze", "document", &id, Some(&ev.case_id), json!({"evidence_id": evidence_id, "doc_type": a.doc_type, "words": a.word_count, "active_content": a.active_content.len()}))?;
    tx.commit()?;
    get_document(conn, &id)
}

pub fn get_document(conn: &Connection, id: &str) -> AppResult<DocumentRecord> {
    list_documents_where(conn, "id = ?1", id)?.pop().ok_or_else(|| AppError::NotFound(format!("document {id}")))
}

pub fn list_documents(conn: &Connection, case_id: &str) -> AppResult<Vec<DocumentRecord>> {
    list_documents_where(conn, "case_id = ?1", case_id)
}

fn list_documents_where(conn: &Connection, wh: &str, v: &str) -> AppResult<Vec<DocumentRecord>> {
    let mut st = conn.prepare(&format!("SELECT id, case_id, evidence_id, filename, doc_type, sha256, page_count, word_count, analyzed_at, analysis_json FROM document_artifacts WHERE {wh} ORDER BY analyzed_at DESC"))?;
    let rows = st.query_map([v], |r| {
        Ok(DocumentRecord { id: r.get(0)?, case_id: r.get(1)?, evidence_id: r.get(2)?, filename: r.get(3)?, doc_type: r.get(4)?, sha256: r.get(5)?, page_count: r.get(6)?, word_count: r.get(7)?, analyzed_at: r.get(8)?, analysis: serde_json::from_str(&r.get::<_, String>(9)?).unwrap_or_default() })
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

pub fn document_text(conn: &Connection, id: &str) -> AppResult<String> {
    conn.query_row("SELECT text_content FROM document_artifacts WHERE id = ?1", [id], |r| r.get(0)).optional()?.ok_or_else(|| AppError::NotFound(format!("document {id}")))
}

// ---------------------------------------------------------------- android

#[derive(Debug, Serialize)]
pub struct AndroidRecord {
    pub id: String,
    pub case_id: String,
    pub evidence_id: Option<String>,
    pub artifact_type: String,
    pub filename: String,
    pub sha256: String,
    pub parsed_at: String,
    pub summary: serde_json::Value,
}

#[derive(Debug, Deserialize, Default)]
pub struct AndroidAnalyzeOptions {
    pub year: Option<i32>,
    #[serde(default)]
    pub timezone: String,
}

pub fn analyze_android(ws: &Workspace, conn: &Connection, actor: &str, evidence_id: &str, o: &AndroidAnalyzeOptions) -> AppResult<AndroidRecord> {
    let (ev, path) = load_evidence(ws, conn, evidence_id)?;
    let tz_known = !o.timezone.trim().is_empty();
    let tz: TzSpec = if tz_known { o.timezone.parse().map_err(AppError::Invalid)? } else { TzSpec::utc() };
    let year = o.year.unwrap_or_else(|| chrono::Datelike::year(&chrono::Utc::now()));
    let s = android::analyze(&path, &ev.original_filename, &android::AndroidOptions { year, tz, tz_known })?;
    let id = new_id("AND");
    let now = now_utc();
    let tx = conn.unchecked_transaction()?;
    tx.execute(
        "INSERT INTO android_artifacts (id, case_id, evidence_id, artifact_type, filename, sha256, summary_json, parsed_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
        params![id, ev.case_id, evidence_id, s.artifact_type, ev.original_filename, ev.sha256, serde_json::to_string(&s)?, now],
    )?;
    for p in s.packages.iter().filter(|p| p.system == Some(false)).take(1000) {
        if !p.first_install.is_empty() {
            let ts = crate::forensics::timefmt::parse_any(&p.first_install, tz, tz_known);
            timeline::record_derived(&tx, &ev.case_id, "android", &format!("App installed: {}", p.name), &format!("firstInstallTime from dumpsys (version {}). Device-local time; timezone {}.", p.version_name, if tz_known { tz.label() } else { "unknown".into() }), ts.utc.as_deref(), &p.first_install, &ts.assumed_tz, if ts.utc.is_some() { ts.quality } else { "missing" }, "android_install", &format!("{id}:{}", p.name), Some(evidence_id))?;
        }
    }
    if let Some(l) = &s.logcat {
        for c in l.crashes.iter().take(200) {
            timeline::record_derived(&tx, &ev.case_id, "android", "App crash / ANR in logcat", c, None, c.get(..18).unwrap_or(""), "", "missing", "android_crash", &format!("{id}:{}", &crate::audit::sha256_hex(c)[..12]), Some(evidence_id))?;
        }
    }
    let mut body: Vec<String> = s.device.iter().map(|(k, v)| format!("{k}={v}")).collect();
    body.extend(s.packages.iter().map(|p| p.name.clone()));
    search::index(&tx, "android", &id, Some(&ev.case_id), &format!("Android {}: {}", s.artifact_type, ev.original_filename), &body.join("\n"))?;
    audit::append(&tx, actor, "android.analyze", "android", &id, Some(&ev.case_id), json!({"evidence_id": evidence_id, "artifact_type": s.artifact_type, "packages": s.package_count}))?;
    tx.commit()?;
    get_android(conn, &id)
}

pub fn get_android(conn: &Connection, id: &str) -> AppResult<AndroidRecord> {
    list_android_where(conn, "id = ?1", id)?.pop().ok_or_else(|| AppError::NotFound(format!("android artifact {id}")))
}

pub fn list_android(conn: &Connection, case_id: &str) -> AppResult<Vec<AndroidRecord>> {
    list_android_where(conn, "case_id = ?1", case_id)
}

fn list_android_where(conn: &Connection, wh: &str, v: &str) -> AppResult<Vec<AndroidRecord>> {
    let mut st = conn.prepare(&format!("SELECT id, case_id, evidence_id, artifact_type, filename, sha256, parsed_at, summary_json FROM android_artifacts WHERE {wh} ORDER BY parsed_at DESC"))?;
    let rows = st.query_map([v], |r| {
        Ok(AndroidRecord { id: r.get(0)?, case_id: r.get(1)?, evidence_id: r.get(2)?, artifact_type: r.get(3)?, filename: r.get(4)?, sha256: r.get(5)?, parsed_at: r.get(6)?, summary: serde_json::from_str(&r.get::<_, String>(7)?).unwrap_or_default() })
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::tests::{opts, setup, write_src};

    fn import(ws: &Workspace, conn: &Connection, case_id: &str, dir: &tempfile::TempDir, name: &str, data: &[u8]) -> String {
        let src = write_src(dir, name, data);
        let req = evidence::ImportRequest { case_id: case_id.into(), source_path: src, source_description: "synthetic".into(), acquisition_date: Some("2024-03-01".into()), notes: String::new() };
        evidence::import(ws, conn, &req, &opts(), None, |_, _| {}).unwrap().evidence.id
    }

    #[test]
    fn log_import_persists_events_findings_and_timeline() {
        let (dir, ws, conn, case_id) = setup();
        let mut log = String::new();
        for i in 0..8 {
            log.push_str(&format!("Mar  1 10:00:0{i} srv sshd[100]: Failed password for root from 203.0.113.9 port 4{i}000 ssh2\n"));
        }
        log.push_str("not a syslog line\n");
        let id = import(&ws, &conn, &case_id, &dir, "auth.log", log.as_bytes());
        let s = import_log(&ws, &conn, "tester", &id, &LogImportOptions { format: String::new(), year: None, timezone: String::new(), run_rules: None }, None, |_, _| {}).unwrap();
        assert_eq!(s.line_count, 9);
        assert_eq!(s.assumed_year, Some(2024), "year comes from acquisition date");
        assert!(s.finding_count >= 1);
        let page = list_events(&conn, &EventFilter { log_import_id: s.id.clone(), src_ip: "203.0.113.9".into(), ..Default::default() }).unwrap();
        assert_eq!(page.total, 8);
        let f = list_findings(&conn, &case_id, Some(&s.id)).unwrap();
        assert!(f.iter().any(|x| x.reason.contains("203.0.113.9")));
        let tl = timeline::list(&conn, &timeline::TimelineFilter { case_id: case_id.clone(), ..Default::default() }).unwrap();
        assert!(tl.iter().any(|e| e.category == "log" && e.timestamp_quality == "uncertain"), "no timezone given -> uncertain");
        assert!(audit::verify(&conn).unwrap().ok);
    }

    #[test]
    fn capture_email_document_android_metadata() {
        let (dir, ws, conn, case_id) = setup();
        let p = import(&ws, &conn, &case_id, &dir, "c.pcap", &crate::parsers::pcap::tests::synthetic_pcap());
        let c = analyze_capture(&ws, &conn, "t", &p, None, |_, _| {}).unwrap();
        assert_eq!(c.packet_count, 3);
        let obs = list_observations(&conn, &c.id, "dns", "", 100).unwrap();
        assert_eq!(obs.len(), 1);
        assert_eq!(obs[0].detail["name"], "evil.example.test");

        let e = import(&ws, &conn, &case_id, &dir, "m.eml", crate::parsers::email::tests::SAMPLE.as_bytes());
        let r = analyze_email_evidence(&ws, &conn, "t", &e, TzSpec::utc()).unwrap();
        assert!(!r.subject.is_empty());
        let pasted = analyze_pasted_headers(&conn, "t", &case_id, "From: a@example.test\nSubject: hi\nDate: Mon, 1 Jan 2024 10:00:00 +0000\n\n", TzSpec::utc()).unwrap();
        assert_eq!(pasted.source_kind, "headers");
        assert_eq!(pasted.date_utc.as_deref(), Some("2024-01-01T10:00:00.000Z"));

        let dtxt = import(&ws, &conn, &case_id, &dir, "n.txt", b"Contact http://drop.example.test/x now\n");
        let d = analyze_document(&ws, &conn, "t", &dtxt).unwrap();
        assert_eq!(d.word_count, 3);
        assert!(document_text(&conn, &d.id).unwrap().contains("drop.example.test"));

        let a = import(&ws, &conn, &case_id, &dir, "props.txt", b"[ro.product.model]: [EX-1]\n[ro.build.version.release]: [14]\n[ro.product.manufacturer]: [X]\n");
        let ar = analyze_android(&ws, &conn, "t", &a, &AndroidAnalyzeOptions::default()).unwrap();
        assert_eq!(ar.artifact_type, "device_info");
        assert_eq!(ar.summary["device"]["ro.product.model"], "EX-1");

        let m = extract_metadata(&ws, &conn, "t", &dtxt, TzSpec::utc()).unwrap();
        assert!(!m.status.is_empty());
        assert_eq!(get_metadata(&conn, &dtxt).unwrap().len(), 1);
        // Re-extracting replaces instead of duplicating.
        extract_metadata(&ws, &conn, "t", &dtxt, TzSpec::utc()).unwrap();
        assert_eq!(get_metadata(&conn, &dtxt).unwrap().len(), 1);

        // IOC matching sees the new artifacts.
        crate::core::ioc::create(&conn, "t", &crate::core::ioc::IndicatorInput { case_id: case_id.clone(), ioc_type: "domain".into(), value: "evil.example.test".into(), confidence: "medium".into(), description: String::new(), source_ref: String::new(), tags: vec![], first_seen: None, last_seen: None }, false).unwrap();
        let ms = crate::core::ioc::match_case(&conn, "t", &case_id, None).unwrap();
        assert!(ms.total_matches >= 1);
        assert!(audit::verify(&conn).unwrap().ok);
        assert!(crate::audit::custody::verify(&conn).unwrap().ok);
    }
}
