//! Security log parsing and local detection rules.
//!
//! Raw lines are always preserved. Classification is pattern-based and
//! explained; rule matches are *observations requiring investigation*, never
//! confirmed attacks.

use crate::error::{AppError, AppResult};
use crate::forensics::timefmt::{self, NormalizedTs, TzSpec};
use crate::security::limits;
use regex::Regex;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::BufRead;
use std::sync::LazyLock;

pub const FORMATS: &[&str] = &["auto", "linux_auth", "syslog", "apache", "nginx", "firewall", "json", "csv", "windows_events"];

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct ParsedEvent {
    pub line_no: i64,
    pub ts: Option<String>,
    pub raw_timestamp: String,
    pub ts_quality: String,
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

pub struct ParseContext {
    pub year: i32,
    pub tz: TzSpec,
    pub tz_known: bool,
    pub csv_headers: Vec<String>,
}

static SYSLOG_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+(?P<proc>[^:\[\s]+)(?:\[(?P<pid>\d+)\])?:\s?(?P<msg>.*)$").expect("valid")
});
static SYSLOG_ISO_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+(?P<host>\S+)\s+(?P<proc>[^:\[\s]+)(?:\[(?P<pid>\d+)\])?:\s?(?P<msg>.*)$").expect("valid")
});
static ACCESS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"^(?P<ip>\S+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<ts>[^\]]+)\]\s+"(?P<method>[A-Z]{3,10})\s+(?P<path>\S+)(?:\s+(?P<proto>HTTP/[\d.]+))?"\s+(?P<status>\d{3})\s+(?P<bytes>\d+|-)(?:\s+"(?P<ref>[^"]*)"\s+"(?P<ua>[^"]*)")?"#).expect("valid")
});
static IP_IN_TEXT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bfrom\s+(?P<ip>(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]{3,39})\b").expect("valid"));
static USER_FAIL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?:Failed \S+ for (?:invalid user )?|Invalid user |Accepted \S+ for |user[= ])(?P<user>[^\s;]+)").expect("valid"));
static KV_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b(?P<k>SRC|DST|PROTO|SPT|DPT|IN|OUT)=(?P<v>\S*)").expect("valid"));

fn ip_ok(s: &str) -> String {
    s.parse::<std::net::IpAddr>().map(|i| i.to_string()).unwrap_or_default()
}

fn apply_ts(e: &mut ParsedEvent, n: NormalizedTs) {
    e.ts = n.utc;
    e.raw_timestamp = n.raw;
    e.ts_quality = n.quality.to_string();
}

/// Classify syslog/auth messages.
fn classify_syslog(e: &mut ParsedEvent) {
    let m = e.message.as_str();
    let (t, sev) = if m.contains("Failed password") || m.contains("authentication failure") || m.contains("Failed publickey") || m.contains("FAILED LOGIN") || m.contains("Failed keyboard-interactive") || m.starts_with("Invalid user") || m.contains("invalid user") {
        ("auth_failure", "low")
    } else if m.starts_with("Accepted ") {
        ("auth_success", "info")
    } else if e.process == "sudo" && m.contains("COMMAND=") {
        ("privilege_use", "info")
    } else if m.contains("session opened") {
        ("session_open", "info")
    } else if m.contains("session closed") {
        ("session_close", "info")
    } else if m.contains("[UFW BLOCK]") || (m.contains("SRC=") && m.contains("DST=") && (m.contains("DROP") || m.contains("REJECT") || m.contains("BLOCK"))) {
        ("firewall_block", "low")
    } else if m.contains("[UFW ALLOW]") || (m.contains("SRC=") && m.contains("ACCEPT")) {
        ("firewall_allow", "info")
    } else if m.contains("useradd") || m.contains("new user") {
        ("account_created", "medium")
    } else if m.contains("Disconnected from") || m.contains("Connection closed") {
        ("connection_closed", "info")
    } else {
        ("syslog", "info")
    };
    e.event_type = t.into();
    e.severity = sev.into();
    if e.src_ip.is_empty() {
        if let Some(c) = IP_IN_TEXT.captures(m) {
            e.src_ip = ip_ok(&c["ip"]);
        }
    }
    if e.user_name.is_empty() {
        if let Some(c) = USER_FAIL.captures(m) {
            e.user_name = crate::util::clean_line(&c["user"], 100);
        }
    }
    if m.contains("SRC=") {
        for c in KV_RE.captures_iter(m) {
            match &c["k"] {
                "SRC" => e.src_ip = ip_ok(&c["v"]),
                "DST" => e.dst_ip = ip_ok(&c["v"]),
                _ => {}
            }
        }
    }
}

fn parse_syslog_line(line: &str, ctx: &ParseContext) -> Option<ParsedEvent> {
    let (c, iso) = match SYSLOG_RE.captures(line) {
        Some(c) => (c, false),
        None => (SYSLOG_ISO_RE.captures(line)?, true),
    };
    let mut e = ParsedEvent { host: c["host"].to_string(), process: c["proc"].to_string(), message: c["msg"].to_string(), ..Default::default() };
    let ts = if iso { timefmt::parse_any(&c["ts"], ctx.tz, ctx.tz_known) } else { timefmt::parse_syslog(&c["ts"], ctx.year, ctx.tz) };
    apply_ts(&mut e, ts);
    classify_syslog(&mut e);
    Some(e)
}

fn parse_access_line(line: &str, ctx: &ParseContext) -> Option<ParsedEvent> {
    let c = ACCESS_RE.captures(line)?;
    let status: i64 = c["status"].parse().ok()?;
    let mut e = ParsedEvent {
        src_ip: ip_ok(&c["ip"]),
        user_name: if &c["user"] == "-" { String::new() } else { c["user"].to_string() },
        http_method: c["method"].to_string(),
        http_path: crate::util::clean_line(&c["path"], 2000),
        http_status: Some(status),
        bytes: c["bytes"].parse().ok(),
        message: c.name("ua").map(|u| format!("UA: {}", u.as_str())).unwrap_or_default(),
        ..Default::default()
    };
    apply_ts(&mut e, timefmt::parse_any(&c["ts"], ctx.tz, ctx.tz_known));
    let (t, sev) = match status {
        200..=299 => ("http_2xx", "info"),
        300..=399 => ("http_3xx", "info"),
        401 | 403 => ("http_4xx", "low"),
        400..=499 => ("http_4xx", "info"),
        _ => ("http_5xx", "low"),
    };
    e.event_type = t.into();
    e.severity = sev.into();
    Some(e)
}

const TS_KEYS: &[&str] = &["@timestamp", "timestamp", "time", "datetime", "date", "ts", "eventtime", "timecreated", "event_time", "time_generated", "date and time"];
const SRC_KEYS: &[&str] = &["src_ip", "source_ip", "src", "srcip", "client_ip", "clientip", "remote_addr", "ip", "ipaddress", "sourceaddress", "source.ip", "src_addr"];
const DST_KEYS: &[&str] = &["dst_ip", "dest_ip", "destination_ip", "dst", "dstip", "destinationaddress", "destination.ip", "dst_addr"];
const USER_KEYS: &[&str] = &["user", "username", "user_name", "targetusername", "account", "subjectusername", "user.name"];
const TYPE_KEYS: &[&str] = &["event_type", "eventtype", "event", "action", "category", "type"];
const MSG_KEYS: &[&str] = &["message", "msg", "description", "details"];
const ID_KEYS: &[&str] = &["eventid", "event id", "event_id", "id"];
const STATUS_KEYS: &[&str] = &["status", "http_status", "status_code", "response_code", "sc-status"];
const HOST_KEYS: &[&str] = &["host", "hostname", "computer", "machinename", "device"];
const PATH_KEYS: &[&str] = &["path", "url", "uri", "request", "cs-uri-stem"];
const METHOD_KEYS: &[&str] = &["method", "http_method", "cs-method"];
const LEVEL_KEYS: &[&str] = &["level", "leveldisplayname", "severity"];
const PROVIDER_KEYS: &[&str] = &["providername", "source", "provider"];

fn pick(map: &HashMap<String, String>, keys: &[&str]) -> String {
    for k in keys {
        if let Some(v) = map.get(*k) {
            if !v.trim().is_empty() {
                return v.trim().to_string();
            }
        }
    }
    String::new()
}

/// Windows Security event IDs with stable, well-documented meanings.
fn windows_event(id: i64) -> Option<(&'static str, &'static str)> {
    Some(match id {
        4624 => ("auth_success", "info"),
        4625 => ("auth_failure", "low"),
        4634 | 4647 => ("session_close", "info"),
        4648 => ("explicit_credentials", "low"),
        4672 => ("privilege_use", "info"),
        4688 => ("process_creation", "info"),
        4697 | 7045 => ("service_installed", "medium"),
        4698 => ("scheduled_task_created", "medium"),
        4720 => ("account_created", "medium"),
        4722 => ("account_enabled", "low"),
        4724 => ("password_reset", "low"),
        4728 | 4732 | 4756 => ("group_member_added", "medium"),
        4740 => ("account_locked", "low"),
        1102 | 104 => ("audit_log_cleared", "high"),
        _ => return None,
    })
}

fn parse_record(map: HashMap<String, String>, raw: &str, ctx: &ParseContext, windows: bool) -> ParsedEvent {
    let mut e = ParsedEvent {
        src_ip: ip_ok(&pick(&map, SRC_KEYS)),
        dst_ip: ip_ok(&pick(&map, DST_KEYS)),
        user_name: crate::util::clean_line(&pick(&map, USER_KEYS), 200),
        host: crate::util::clean_line(&pick(&map, HOST_KEYS), 200),
        http_method: pick(&map, METHOD_KEYS).to_uppercase().chars().take(10).collect(),
        http_path: crate::util::clean_line(&pick(&map, PATH_KEYS), 2000),
        process: crate::util::clean_line(&pick(&map, PROVIDER_KEYS), 200),
        message: crate::util::clean_line(&pick(&map, MSG_KEYS), 4000),
        raw_line: raw.to_string(),
        ..Default::default()
    };
    apply_ts(&mut e, timefmt::parse_any(&pick(&map, TS_KEYS), ctx.tz, ctx.tz_known));
    let status: Option<i64> = pick(&map, STATUS_KEYS).parse().ok().filter(|s| (100..600).contains(s));
    e.http_status = status;
    let ev_id: Option<i64> = pick(&map, ID_KEYS).parse().ok();
    let declared_type = pick(&map, TYPE_KEYS).to_lowercase();
    let level = pick(&map, LEVEL_KEYS).to_lowercase();
    if let Some((t, s)) = ev_id.filter(|_| windows || map.contains_key("eventid") || map.contains_key("event id")).and_then(windows_event) {
        e.event_type = t.into();
        e.severity = s.into();
        if e.message.is_empty() {
            e.message = format!("Windows event {}", ev_id.unwrap_or_default());
        }
    } else if let Some(st) = status {
        e.event_type = match st { 200..=299 => "http_2xx", 300..=399 => "http_3xx", 400..=499 => "http_4xx", _ => "http_5xx" }.into();
        e.severity = if st >= 500 || st == 401 || st == 403 { "low" } else { "info" }.into();
    } else if !declared_type.is_empty() {
        let d = declared_type.as_str();
        e.event_type = if d.contains("fail") && (d.contains("login") || d.contains("logon") || d.contains("auth")) {
            "auth_failure".into()
        } else if (d.contains("login") || d.contains("logon") || d.contains("auth")) && d.contains("success") {
            "auth_success".into()
        } else if d.contains("block") || d.contains("deny") || d.contains("drop") {
            "firewall_block".into()
        } else {
            crate::util::clean_line(d, 60).replace(' ', "_")
        };
        e.severity = if e.event_type == "auth_failure" || e.event_type == "firewall_block" { "low" } else { "info" }.into();
    } else {
        e.event_type = if windows { format!("windows_event_{}", ev_id.unwrap_or_default()) } else { "record".into() };
        e.severity = match level.as_str() { "critical" | "error" => "low", _ => "info" }.into();
    }
    e
}

fn parse_json_line(line: &str, ctx: &ParseContext) -> Option<ParsedEvent> {
    let v: serde_json::Value = serde_json::from_str(line).ok()?;
    let obj = v.as_object()?;
    let mut map = HashMap::new();
    flatten("", obj, &mut map, 0);
    let windows = map.contains_key("eventid") || map.contains_key("timecreated");
    Some(parse_record(map, line, ctx, windows))
}

fn flatten(prefix: &str, obj: &serde_json::Map<String, serde_json::Value>, out: &mut HashMap<String, String>, depth: usize) {
    if depth > 4 {
        return;
    }
    for (k, v) in obj {
        let key = if prefix.is_empty() { k.to_lowercase() } else { format!("{prefix}.{}", k.to_lowercase()) };
        match v {
            serde_json::Value::Object(o) => flatten(&key, o, out, depth + 1),
            serde_json::Value::String(s) => {
                // PowerShell ConvertTo-Json serialises dates as "/Date(1700000000000)/".
                let s = s.strip_prefix("/Date(").and_then(|r| r.strip_suffix(")/")).map(|ms| ms.chars().take_while(|c| c.is_ascii_digit()).collect::<String>()).unwrap_or_else(|| s.clone());
                out.insert(key.clone(), s);
                // Also expose the leaf name for nested objects (source.ip -> ip lookups).
                if let Some(leaf) = key.rsplit('.').next() {
                    out.entry(leaf.to_string()).or_insert_with(|| v.as_str().unwrap_or_default().to_string());
                }
            }
            serde_json::Value::Null => {}
            other => {
                out.insert(key, other.to_string());
            }
        }
    }
}

fn parse_csv_line(line: &str, ctx: &ParseContext, windows: bool) -> Option<ParsedEvent> {
    let mut rdr = csv::ReaderBuilder::new().has_headers(false).flexible(true).from_reader(line.as_bytes());
    let rec = rdr.records().next()?.ok()?;
    let map: HashMap<String, String> = ctx.csv_headers.iter().cloned().zip(rec.iter().map(String::from)).collect();
    Some(parse_record(map, line, ctx, windows))
}

/// Detect the most likely format from sample lines.
pub fn detect_format(sample: &[String]) -> &'static str {
    let lines: Vec<&String> = sample.iter().filter(|l| !l.trim().is_empty()).take(50).collect();
    if lines.is_empty() {
        return "syslog";
    }
    let first = lines[0].trim_start_matches('\u{feff}').to_lowercase();
    let count = |f: &dyn Fn(&str) -> bool| lines.iter().filter(|l| f(l)).count();
    if count(&|l: &str| l.trim_start().starts_with('{')) * 2 > lines.len() {
        return "json";
    }
    if first.contains(',') && (first.contains("event id") || first.contains("eventid") || first.contains("task category")) {
        return "windows_events";
    }
    if count(&|l: &str| ACCESS_RE.is_match(l)) * 2 > lines.len() {
        return "apache";
    }
    let syslog = count(&|l: &str| SYSLOG_RE.is_match(l) || SYSLOG_ISO_RE.is_match(l));
    if syslog * 2 > lines.len() {
        let fw = count(&|l: &str| l.contains("SRC=") && l.contains("DST="));
        if fw * 2 > lines.len() {
            return "firewall";
        }
        let auth = count(&|l: &str| l.contains("sshd") || l.contains("sudo") || l.contains("pam_unix") || l.contains("login"));
        return if auth * 3 > lines.len() { "linux_auth" } else { "syslog" };
    }
    if first.contains(',') {
        return "csv";
    }
    "syslog"
}

pub struct ParseOutcome {
    pub format: String,
    pub line_count: i64,
    pub parsed: i64,
    pub errors: i64,
    pub truncated: bool,
}

/// Stream a log file, calling `sink` for each parsed event (unparsed lines are
/// kept as `unparsed` events so no raw line is lost).
pub fn parse_stream<R: BufRead>(
    mut reader: R,
    format: &str,
    ctx: &mut ParseContext,
    cancel: Option<&std::sync::atomic::AtomicBool>,
    mut sink: impl FnMut(ParsedEvent) -> AppResult<()>,
) -> AppResult<ParseOutcome> {
    // Read a sample for detection without consuming the stream permanently.
    let mut buf: Vec<u8> = Vec::new();
    let mut pending: Vec<String> = Vec::new();
    for _ in 0..50 {
        buf.clear();
        let n = std::io::Read::take(&mut reader, limits::MAX_LINE_CHARS as u64 * 4).read_until(b'\n', &mut buf)?;
        if n == 0 {
            break;
        }
        pending.push(String::from_utf8_lossy(&buf).trim_end_matches(['\r', '\n']).to_string());
    }
    let fmt: String = if format == "auto" || format.is_empty() { detect_format(&pending).to_string() } else { format.to_string() };
    let mut out = ParseOutcome { format: fmt.clone(), line_count: 0, parsed: 0, errors: 0, truncated: false };
    let is_csv = fmt == "csv" || fmt == "windows_events";
    let mut header_done = !is_csv;
    let mut json_array_mode = false;
    let mut handle = |line: String, out: &mut ParseOutcome, ctx: &mut ParseContext, header_done: &mut bool| -> AppResult<()> {
        out.line_count += 1;
        let line_no = out.line_count;
        let trimmed = line.trim_start_matches('\u{feff}');
        if trimmed.trim().is_empty() {
            return Ok(());
        }
        if !*header_done {
            let mut rdr = csv::ReaderBuilder::new().has_headers(false).flexible(true).from_reader(trimmed.as_bytes());
            if let Some(Ok(rec)) = rdr.records().next() {
                ctx.csv_headers = rec.iter().map(|h| h.trim().to_lowercase()).collect();
            }
            *header_done = true;
            return Ok(());
        }
        let raw = crate::util::clean_line(trimmed, limits::MAX_LINE_CHARS);
        let parsed = match fmt.as_str() {
            "apache" | "nginx" => parse_access_line(trimmed, ctx),
            "json" => {
                let t = trimmed.trim().trim_end_matches(',');
                if t == "[" || t == "]" {
                    json_array_mode = true;
                    return Ok(());
                }
                parse_json_line(t, ctx)
            }
            "csv" => parse_csv_line(trimmed, ctx, false),
            "windows_events" => parse_csv_line(trimmed, ctx, true),
            _ => parse_syslog_line(trimmed, ctx),
        };
        let ev = match parsed {
            Some(mut e) => {
                out.parsed += 1;
                e.raw_line = raw;
                e.line_no = line_no;
                e
            }
            None => {
                out.errors += 1;
                ParsedEvent { line_no, event_type: "unparsed".into(), severity: "info".into(), ts_quality: "missing".into(), raw_line: raw, ..Default::default() }
            }
        };
        sink(ev)
    };
    for line in pending.drain(..) {
        handle(line, &mut out, ctx, &mut header_done)?;
    }
    loop {
        if out.line_count as usize >= limits::MAX_LOG_LINES {
            out.truncated = true;
            break;
        }
        if out.line_count % 5000 == 0 && cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed)) {
            return Err(AppError::Cancelled);
        }
        buf.clear();
        let n = std::io::Read::take(&mut reader, limits::MAX_LINE_CHARS as u64 * 4).read_until(b'\n', &mut buf)?;
        if n == 0 {
            break;
        }
        // Drain an over-long line's remainder so it does not become several lines.
        if !buf.ends_with(b"\n") && n as u64 == limits::MAX_LINE_CHARS as u64 * 4 {
            let mut skip = Vec::new();
            reader.read_until(b'\n', &mut skip)?;
        }
        handle(String::from_utf8_lossy(&buf).trim_end_matches(['\r', '\n']).to_string(), &mut out, ctx, &mut header_done)?;
    }
    let _ = json_array_mode;
    Ok(out)
}

// ---- Detection rules -------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rule {
    pub id: String,
    pub name: String,
    pub description: String,
    pub rule_kind: String,
    pub field: String,
    pub pattern: String,
    pub event_type: String,
    pub group_by: String,
    pub threshold: i64,
    pub window_secs: i64,
    pub severity: String,
    pub enabled: bool,
    pub builtin: bool,
}

pub const RULE_FIELDS: &[&str] = &["raw_line", "message", "http_path", "user_name", "src_ip", "dst_ip", "host", "process", "event_type"];

pub fn list_rules(conn: &Connection) -> AppResult<Vec<Rule>> {
    let mut st = conn.prepare("SELECT id, name, description, rule_kind, field, pattern, event_type, group_by, threshold, window_secs, severity, enabled, builtin FROM detection_rules ORDER BY builtin DESC, name")?;
    let rows = st.query_map([], |r| {
        Ok(Rule { id: r.get(0)?, name: r.get(1)?, description: r.get(2)?, rule_kind: r.get(3)?, field: r.get(4)?, pattern: r.get(5)?, event_type: r.get(6)?, group_by: r.get(7)?, threshold: r.get(8)?, window_secs: r.get(9)?, severity: r.get(10)?, enabled: r.get::<_, i64>(11)? == 1, builtin: r.get::<_, i64>(12)? == 1 })
    })?;
    Ok(rows.collect::<Result<Vec<_>, _>>()?)
}

pub fn validate_rule(r: &Rule) -> AppResult<()> {
    crate::util::required("rule name", &r.name, 200)?;
    crate::util::one_of("rule kind", &r.rule_kind, &["regex", "threshold"])?;
    crate::util::one_of("severity", &r.severity, &["info", "low", "medium", "high"])?;
    match r.rule_kind.as_str() {
        "regex" => {
            crate::util::one_of("field", &r.field, RULE_FIELDS)?;
            if r.pattern.is_empty() || r.pattern.len() > 2000 {
                return Err(AppError::Invalid("regex pattern must be 1-2000 characters".into()));
            }
            // The regex crate guarantees linear-time matching (no catastrophic backtracking); bound compiled size too.
            regex::RegexBuilder::new(&r.pattern).size_limit(1 << 20).build()?;
        }
        _ => {
            crate::util::one_of("group by", &r.group_by, &["src_ip", "dst_ip", "user_name", "host", "http_path"])?;
            if r.event_type.trim().is_empty() {
                return Err(AppError::Invalid("threshold rules need an event type".into()));
            }
            if !(2..=1_000_000).contains(&r.threshold) || !(1..=31_536_000).contains(&r.window_secs) {
                return Err(AppError::Invalid("threshold must be 2..1000000 and window 1s..1 year".into()));
            }
        }
    }
    Ok(())
}

pub fn save_rule(conn: &Connection, r: &Rule) -> AppResult<Rule> {
    validate_rule(r)?;
    let existing_builtin: Option<bool> = conn.query_row("SELECT builtin FROM detection_rules WHERE id = ?1", [&r.id], |x| x.get::<_, i64>(0).map(|b| b == 1)).ok();
    match existing_builtin {
        Some(true) => {
            // Built-ins can only be enabled/disabled, not rewritten.
            conn.execute("UPDATE detection_rules SET enabled = ?2 WHERE id = ?1", params![r.id, r.enabled as i64])?;
        }
        Some(false) => {
            conn.execute(
                "UPDATE detection_rules SET name=?2, description=?3, rule_kind=?4, field=?5, pattern=?6, event_type=?7, group_by=?8, threshold=?9, window_secs=?10, severity=?11, enabled=?12 WHERE id=?1",
                params![r.id, r.name.trim(), r.description, r.rule_kind, r.field, r.pattern, r.event_type, r.group_by, r.threshold, r.window_secs, r.severity, r.enabled as i64],
            )?;
        }
        None => {
            let id = crate::util::new_id("RULE");
            conn.execute(
                "INSERT INTO detection_rules (id, name, description, rule_kind, field, pattern, event_type, group_by, threshold, window_secs, severity, enabled, builtin, created_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,0,?13)",
                params![id, r.name.trim(), r.description, r.rule_kind, r.field, r.pattern, r.event_type, r.group_by, r.threshold, r.window_secs, r.severity, r.enabled as i64, crate::util::now_utc()],
            )?;
            return list_rules(conn)?.into_iter().find(|x| x.id == id).ok_or_else(|| AppError::NotFound(id));
        }
    }
    list_rules(conn)?.into_iter().find(|x| x.id == r.id).ok_or_else(|| AppError::NotFound(r.id.clone()))
}

pub fn delete_rule(conn: &Connection, id: &str) -> AppResult<()> {
    let n = conn.execute("DELETE FROM detection_rules WHERE id = ?1 AND builtin = 0", [id])?;
    if n == 0 {
        return Err(AppError::Conflict("built-in rules cannot be deleted (disable them instead)".into()));
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize)]
pub struct RuleFinding {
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

fn field_of<'a>(e: &'a ParsedEvent, f: &str) -> &'a str {
    match f {
        "message" => &e.message,
        "http_path" => &e.http_path,
        "user_name" => &e.user_name,
        "src_ip" => &e.src_ip,
        "dst_ip" => &e.dst_ip,
        "host" => &e.host,
        "process" => &e.process,
        "event_type" => &e.event_type,
        _ => &e.raw_line,
    }
}

/// An enabled rule with its pattern compiled (regex rules only).
pub struct CompiledRule {
    pub rule: Rule,
    re: Option<Regex>,
}

/// Compile the enabled rules once, so the same set can be applied to many event batches.
pub fn compile_rules(rules: &[Rule]) -> AppResult<Vec<CompiledRule>> {
    rules
        .iter()
        .filter(|r| r.enabled)
        .map(|r| {
            let re = if r.rule_kind == "regex" { Some(regex::RegexBuilder::new(&r.pattern).size_limit(1 << 20).build()?) } else { None };
            Ok(CompiledRule { rule: r.clone(), re })
        })
        .collect()
}

/// Evaluate enabled rules over a set of events. Each finding explains exactly why it matched.
pub fn evaluate(rules: &[Rule], events: &[ParsedEvent]) -> AppResult<Vec<RuleFinding>> {
    Ok(evaluate_compiled(&compile_rules(rules)?, events))
}

/// Evaluate already-compiled rules over a set of events.
pub fn evaluate_compiled(rules: &[CompiledRule], events: &[ParsedEvent]) -> Vec<RuleFinding> {
    let mut out = Vec::new();
    for CompiledRule { rule: r, re } in rules {
        if let Some(re) = re {
            let mut hits: Vec<&ParsedEvent> = Vec::new();
            for e in events {
                if re.is_match(field_of(e, &r.field)) {
                    hits.push(e);
                }
            }
            if !hits.is_empty() {
                let ts: Vec<&String> = hits.iter().filter_map(|e| e.ts.as_ref()).collect();
                out.push(RuleFinding {
                    rule_id: r.id.clone(),
                    rule_name: r.name.clone(),
                    severity: r.severity.clone(),
                    reason: format!("Field '{}' matched the pattern /{}/ in {} event(s). This is an observation that requires investigation, not a confirmed attack.", r.field, r.pattern, hits.len()),
                    group_key: String::new(),
                    first_ts: ts.iter().min().map(|s| s.to_string()),
                    last_ts: ts.iter().max().map(|s| s.to_string()),
                    event_count: hits.len() as i64,
                    sample_lines: hits.iter().take(5).map(|e| format!("line {}: {}", e.line_no, e.raw_line)).collect(),
                });
            }
        } else {
            let mut groups: HashMap<String, Vec<&ParsedEvent>> = HashMap::new();
            let mut untimed = 0;
            for e in events.iter().filter(|e| e.event_type == r.event_type) {
                let key = field_of(e, &r.group_by);
                if key.is_empty() {
                    continue;
                }
                if e.ts.is_none() {
                    untimed += 1;
                    continue;
                }
                groups.entry(key.to_string()).or_default().push(e);
            }
            for (key, mut evs) in groups {
                evs.sort_by(|a, b| a.ts.cmp(&b.ts));
                let secs: Vec<i64> = evs.iter().map(|e| chrono::DateTime::parse_from_rfc3339(e.ts.as_deref().unwrap_or_default()).map(|d| d.timestamp()).unwrap_or(0)).collect();
                // Sliding window: find the densest window.
                let (mut best, mut best_i, mut j) = (0usize, 0usize, 0usize);
                for i in 0..secs.len() {
                    while secs[i] - secs[j] > r.window_secs {
                        j += 1;
                    }
                    if i - j + 1 > best {
                        best = i - j + 1;
                        best_i = j;
                    }
                }
                if best as i64 >= r.threshold {
                    let window = &evs[best_i..best_i + best];
                    out.push(RuleFinding {
                        rule_id: r.id.clone(),
                        rule_name: r.name.clone(),
                        severity: r.severity.clone(),
                        reason: format!(
                            "{best} '{}' events with {}={} occurred within {} seconds (threshold {} in {}s). Total for this {}: {}.{} This is an observation that requires investigation, not a confirmed attack.",
                            r.event_type, r.group_by, key, secs[best_i + best - 1] - secs[best_i], r.threshold, r.window_secs, r.group_by, evs.len(),
                            if untimed > 0 { format!(" {untimed} matching events without timestamps were excluded.") } else { String::new() }
                        ),
                        group_key: key,
                        first_ts: window.first().and_then(|e| e.ts.clone()),
                        last_ts: window.last().and_then(|e| e.ts.clone()),
                        event_count: best as i64,
                        sample_lines: window.iter().take(5).map(|e| format!("line {}: {}", e.line_no, e.raw_line)).collect(),
                    });
                }
            }
        }
    }
    out.sort_by(|a, b| sev_rank(&b.severity).cmp(&sev_rank(&a.severity)).then(b.event_count.cmp(&a.event_count)));
    out
}

fn sev_rank(s: &str) -> u8 {
    match s {
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx() -> ParseContext {
        ParseContext { year: 2024, tz: TzSpec::utc(), tz_known: false, csv_headers: vec![] }
    }

    fn parse_all(text: &str, fmt: &str) -> (ParseOutcome, Vec<ParsedEvent>) {
        let mut evs = Vec::new();
        let mut c = ctx();
        let o = parse_stream(std::io::Cursor::new(text.as_bytes().to_vec()), fmt, &mut c, None, |e| {
            evs.push(e);
            Ok(())
        })
        .unwrap();
        (o, evs)
    }

    const AUTH: &str = "Mar  3 14:02:11 web01 sshd[1201]: Failed password for invalid user admin from 203.0.113.50 port 51122 ssh2
Mar  3 14:02:13 web01 sshd[1201]: Failed password for root from 203.0.113.50 port 51124 ssh2
Mar  3 14:05:00 web01 sshd[1300]: Accepted publickey for analyst from 198.51.100.7 port 40000 ssh2
Mar  3 14:06:00 web01 sudo:  analyst : TTY=pts/0 ; PWD=/home/analyst ; USER=root ; COMMAND=/usr/bin/ls
this line is garbage
";

    #[test]
    fn auth_log_parsing() {
        let (o, evs) = parse_all(AUTH, "auto");
        assert_eq!(o.format, "linux_auth");
        assert_eq!(o.line_count, 5);
        assert_eq!(o.parsed, 4);
        assert_eq!(o.errors, 1);
        assert_eq!(evs[0].event_type, "auth_failure");
        assert_eq!(evs[0].src_ip, "203.0.113.50");
        assert_eq!(evs[0].user_name, "admin");
        assert_eq!(evs[0].ts.as_deref(), Some("2024-03-03T14:02:11.000Z"));
        assert_eq!(evs[0].ts_quality, "approximate");
        assert_eq!(evs[2].event_type, "auth_success");
        assert_eq!(evs[3].event_type, "privilege_use");
        assert_eq!(evs[4].event_type, "unparsed");
        assert_eq!(evs[4].raw_line, "this line is garbage", "raw lines preserved");
    }

    #[test]
    fn access_log_parsing() {
        let log = r#"203.0.113.9 - - [10/Oct/2024:13:55:36 +0000] "GET /index.php?id=1%20UNION%20SELECT%201 HTTP/1.1" 200 512 "-" "sqlmap/1.7"
198.51.100.2 - bob [10/Oct/2024:13:55:37 +0000] "POST /login HTTP/1.1" 401 0 "-" "Mozilla/5.0"
"#;
        let (o, evs) = parse_all(log, "auto");
        assert_eq!(o.format, "apache");
        assert_eq!(evs[0].http_status, Some(200));
        assert_eq!(evs[1].event_type, "http_4xx");
        assert_eq!(evs[1].user_name, "bob");
    }

    #[test]
    fn json_and_windows_csv() {
        let j = r#"{"@timestamp":"2024-01-01T00:00:00Z","source":{"ip":"192.0.2.5"},"event":{"action":"logon-failed"},"user":{"name":"x"}}
{"TimeCreated":"/Date(1700000000000)/","Id":4625,"Message":"An account failed to log on.","IpAddress":"192.0.2.6"}
"#;
        let (o, evs) = parse_all(j, "auto");
        assert_eq!(o.format, "json");
        assert_eq!(evs[0].src_ip, "192.0.2.5");
        assert_eq!(evs[1].event_type, "auth_failure");
        assert_eq!(evs[1].ts.as_deref(), Some("2023-11-14T22:13:20.000Z"));
        let w = "Level,Date and Time,Source,Event ID,Task Category\nInformation,2024-02-01 10:00:00,Microsoft-Windows-Security-Auditing,1102,Log clear\n";
        let (o, evs) = parse_all(w, "auto");
        assert_eq!(o.format, "windows_events");
        assert_eq!(evs[0].event_type, "audit_log_cleared");
        assert_eq!(evs[0].severity, "high");
        assert_eq!(evs[0].ts_quality, "uncertain");
    }

    #[test]
    fn firewall_lines() {
        let fw = "Mar  3 10:00:00 gw kernel: [UFW BLOCK] IN=eth0 OUT= SRC=203.0.113.1 DST=192.0.2.10 PROTO=TCP SPT=1234 DPT=22\n";
        let (o, evs) = parse_all(&fw.repeat(3), "auto");
        assert_eq!(o.format, "firewall");
        assert_eq!(evs[0].event_type, "firewall_block");
        assert_eq!(evs[0].dst_ip, "192.0.2.10");
    }

    #[test]
    fn rules_explain_matches() {
        let mut text = String::new();
        for i in 0..6 {
            text.push_str(&format!("Mar  3 14:0{i}:00 web01 sshd[1]: Failed password for root from 203.0.113.50 port 1 ssh2\n"));
        }
        let (_, evs) = parse_all(&text, "auto");
        let rule = Rule { id: "R".into(), name: "brute".into(), description: String::new(), rule_kind: "threshold".into(), field: String::new(), pattern: String::new(), event_type: "auth_failure".into(), group_by: "src_ip".into(), threshold: 5, window_secs: 300, severity: "medium".into(), enabled: true, builtin: false };
        let f = evaluate(std::slice::from_ref(&rule), &evs).unwrap();
        assert_eq!(f.len(), 1);
        assert!(f[0].reason.contains("src_ip=203.0.113.50"));
        assert!(f[0].reason.contains("not a confirmed attack"));
        let strict = Rule { window_secs: 60, ..rule };
        assert!(evaluate(&[strict], &evs).unwrap().is_empty());
        let rx = Rule { id: "X".into(), name: "root".into(), description: String::new(), rule_kind: "regex".into(), field: "raw_line".into(), pattern: "for root".into(), event_type: String::new(), group_by: String::new(), threshold: 0, window_secs: 0, severity: "low".into(), enabled: true, builtin: false };
        assert_eq!(evaluate(&[rx], &evs).unwrap()[0].event_count, 6);
    }

    #[test]
    fn rule_validation() {
        let bad = Rule { id: String::new(), name: "x".into(), description: String::new(), rule_kind: "regex".into(), field: "raw_line".into(), pattern: "(unclosed".into(), event_type: String::new(), group_by: String::new(), threshold: 0, window_secs: 0, severity: "low".into(), enabled: true, builtin: false };
        assert!(validate_rule(&bad).is_err());
        let bad2 = Rule { rule_kind: "threshold".into(), event_type: "x".into(), group_by: "src_ip".into(), threshold: 1, window_secs: 10, ..bad };
        assert!(validate_rule(&bad2).is_err());
    }

    #[test]
    fn builtin_rules_compile() {
        let conn = crate::database::test_conn();
        for r in list_rules(&conn).unwrap() {
            validate_rule(&r).unwrap_or_else(|e| panic!("{}: {e}", r.name));
        }
    }
}
