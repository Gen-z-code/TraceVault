//! IOC manager: validation, normalisation, import/export (CSV, JSON, STIX 2.1)
//! and local matching against imported logs, captures, emails, documents and
//! evidence hashes. No external reputation lookups are performed.

use crate::audit;
use crate::database::search;
use crate::error::{AppError, AppResult};
use crate::util::{new_id, now_utc, one_of, optional};
use regex::Regex;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::LazyLock;

pub const IOC_TYPES: &[&str] = &["ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256", "sha512"];

/// Undo common defanging: `hxxp`, `[.]`, `(.)`, `[:]`, `[at]`.
pub fn refang(s: &str) -> String {
    let mut out = s.trim().to_string();
    for (a, b) in [("[.]", "."), ("(.)", "."), ("{.}", "."), ("[dot]", "."), ("[:]", ":"), ("[://]", "://"), ("[at]", "@")] {
        out = out.replace(a, b);
    }
    let lower = out.to_ascii_lowercase();
    for (a, b) in [("hxxps://", "https://"), ("hxxp://", "http://"), ("fxp://", "ftp://")] {
        if lower.starts_with(a) {
            out = format!("{b}{}", &out[a.len()..]);
        }
    }
    out
}

static DOMAIN_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$").expect("valid regex"));

pub fn is_valid_domain(d: &str) -> bool {
    d.len() <= 253 && DOMAIN_RE.is_match(d)
}

/// Normalise a URL: lowercase scheme and host, drop default ports, keep path/query.
pub fn normalize_url(u: &str) -> Option<String> {
    let (scheme, rest) = u.trim().split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    if !["http", "https", "ftp", "ftps", "ws", "wss"].contains(&scheme.as_str()) {
        return None;
    }
    let (authority, path) = match rest.find(['/', '?', '#']) {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let host_port = authority.rsplit('@').next()?;
    if host_port.is_empty() || host_port.contains(char::is_whitespace) {
        return None;
    }
    let (host, port) = if host_port.starts_with('[') {
        let end = host_port.find(']')?;
        (&host_port[..=end], host_port[end + 1..].strip_prefix(':'))
    } else {
        match host_port.rsplit_once(':') {
            Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) => (h, Some(p)),
            _ => (host_port, None),
        }
    };
    let host = host.to_ascii_lowercase().trim_end_matches('.').to_string();
    let port = match (scheme.as_str(), port) {
        ("http", Some("80")) | ("https", Some("443")) | ("ftp", Some("21")) => None,
        (_, p) => p.filter(|p| !p.is_empty()),
    };
    let path = if path.is_empty() { "/" } else { path };
    Some(match port {
        Some(p) => format!("{scheme}://{host}:{p}{path}"),
        None => format!("{scheme}://{host}{path}"),
    })
}

pub fn url_host(u: &str) -> Option<String> {
    let n = normalize_url(u)?;
    let rest = n.split_once("://")?.1;
    let hp = rest.split('/').next()?;
    let host = if hp.starts_with('[') { hp.split(']').next().map(|h| format!("{h}]")) } else { hp.split(':').next().map(String::from) }?;
    Some(host.trim_matches(['[', ']']).to_string())
}

/// Validate and normalise an indicator of the given type.
pub fn normalize(ioc_type: &str, value: &str) -> AppResult<String> {
    let v = refang(value);
    let bad = || AppError::Invalid(format!("'{}' is not a valid {ioc_type} indicator", crate::util::clean_line(value, 100)));
    match ioc_type {
        "ipv4" => {
            // Reject ambiguous leading-zero octets (could be read as octal elsewhere).
            if v.split('.').any(|o| o.len() > 1 && o.starts_with('0')) {
                return Err(bad());
            }
            v.parse::<Ipv4Addr>().map(|ip| ip.to_string()).map_err(|_| bad())
        }
        "ipv6" => v.trim_matches(['[', ']']).parse::<Ipv6Addr>().map(|ip| ip.to_string()).map_err(|_| bad()),
        "domain" => {
            let d = v.trim_end_matches('.').to_lowercase();
            if is_valid_domain(&d) { Ok(d) } else { Err(bad()) }
        }
        "url" => normalize_url(&v).ok_or_else(bad),
        "md5" | "sha1" | "sha256" | "sha512" => {
            let h = v.to_lowercase();
            if crate::forensics::hashing::detect_algorithm(&h) == Some(ioc_type) { Ok(h) } else { Err(bad()) }
        }
        _ => Err(AppError::Invalid(format!("unknown indicator type '{ioc_type}'"))),
    }
}

/// Guess the indicator type of a raw value.
pub fn detect_type(value: &str) -> Option<&'static str> {
    let v = refang(value);
    if let Some(alg) = crate::forensics::hashing::detect_algorithm(&v) {
        return Some(alg);
    }
    if normalize("ipv4", &v).is_ok() {
        return Some("ipv4");
    }
    if normalize("ipv6", &v).is_ok() {
        return Some("ipv6");
    }
    if v.contains("://") && normalize_url(&v).is_some() {
        return Some("url");
    }
    if normalize("domain", &v).is_ok() {
        return Some("domain");
    }
    None
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Indicator {
    pub id: String,
    pub case_id: String,
    pub ioc_type: String,
    pub value: String,
    pub normalized: String,
    pub confidence: String,
    pub description: String,
    pub source_ref: String,
    pub tags: Vec<String>,
    pub first_seen: Option<String>,
    pub last_seen: Option<String>,
    pub stix_id: String,
    pub created_at: String,
    pub updated_at: String,
    #[serde(default)]
    pub match_count: i64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct IndicatorInput {
    pub case_id: String,
    #[serde(default)]
    pub ioc_type: String,
    pub value: String,
    #[serde(default = "medium")]
    pub confidence: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub source_ref: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub first_seen: Option<String>,
    #[serde(default)]
    pub last_seen: Option<String>,
}
fn medium() -> String {
    "medium".into()
}

pub enum Saved {
    Created(Indicator),
    Duplicate(Indicator),
}

pub fn create(conn: &Connection, actor: &str, i: &IndicatorInput, quiet: bool) -> AppResult<Saved> {
    crate::core::cases::ensure_writable(conn, &i.case_id)?;
    let t = if i.ioc_type.trim().is_empty() {
        detect_type(&i.value).ok_or_else(|| AppError::Invalid(format!("could not determine the indicator type of '{}'", crate::util::clean_line(&i.value, 100))))?.to_string()
    } else {
        one_of("indicator type", &i.ioc_type, IOC_TYPES)?
    };
    let norm = normalize(&t, &i.value)?;
    let first = crate::util::parse_user_ts("first seen", &i.first_seen)?;
    let last = crate::util::parse_user_ts("last seen", &i.last_seen)?;
    if let (Some(f), Some(l)) = (&first, &last) {
        if f > l {
            return Err(AppError::Invalid("first seen must not be after last seen".into()));
        }
    }
    let existing: Option<String> = conn.query_row("SELECT id FROM indicators WHERE case_id = ?1 AND ioc_type = ?2 AND normalized = ?3", params![i.case_id, t, norm], |r| r.get(0)).optional()?;
    if let Some(id) = existing {
        return Ok(Saved::Duplicate(get(conn, &id)?));
    }
    let id = new_id("IOC");
    let now = now_utc();
    conn.execute(
        "INSERT INTO indicators (id, case_id, ioc_type, value, normalized, confidence, description, source_ref, tags_json, first_seen, last_seen, stix_id, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?13)",
        params![id, i.case_id, t, crate::util::clean_line(i.value.trim(), 4000), norm, one_of("confidence", &i.confidence, &["low", "medium", "high"])?,
            optional("description", &i.description, 5000)?, optional("source", &i.source_ref, 1000)?, serde_json::to_string(&crate::util::normalize_tags(&i.tags)?)?,
            first, last, format!("indicator--{}", uuid::Uuid::new_v4()), now],
    )?;
    search::index(conn, "ioc", &id, Some(&i.case_id), &norm, &format!("{t} {} {}", i.description, i.source_ref))?;
    if !quiet {
        audit::append(conn, actor, "ioc.create", "indicator", &id, Some(&i.case_id), serde_json::json!({ "type": t }))?;
    }
    Ok(Saved::Created(get(conn, &id)?))
}

pub fn delete(conn: &Connection, actor: &str, id: &str) -> AppResult<()> {
    let i = get(conn, id)?;
    crate::core::cases::ensure_writable(conn, &i.case_id)?;
    conn.execute("DELETE FROM indicators WHERE id = ?1", [id])?;
    search::remove(conn, "ioc", id)?;
    audit::append(conn, actor, "ioc.delete", "indicator", id, Some(&i.case_id), serde_json::json!({ "type": i.ioc_type, "value": i.normalized }))?;
    Ok(())
}

const COLS: &str = "i.id, i.case_id, i.ioc_type, i.value, i.normalized, i.confidence, i.description, i.source_ref, i.tags_json, i.first_seen, i.last_seen, i.stix_id, i.created_at, i.updated_at,
    (SELECT COUNT(*) FROM indicator_matches m WHERE m.indicator_id = i.id)";

fn row(r: &rusqlite::Row) -> rusqlite::Result<Indicator> {
    Ok(Indicator {
        id: r.get(0)?,
        case_id: r.get(1)?,
        ioc_type: r.get(2)?,
        value: r.get(3)?,
        normalized: r.get(4)?,
        confidence: r.get(5)?,
        description: r.get(6)?,
        source_ref: r.get(7)?,
        tags: serde_json::from_str(&r.get::<_, String>(8)?).unwrap_or_default(),
        first_seen: r.get(9)?,
        last_seen: r.get(10)?,
        stix_id: r.get(11)?,
        created_at: r.get(12)?,
        updated_at: r.get(13)?,
        match_count: r.get(14)?,
    })
}

pub fn get(conn: &Connection, id: &str) -> AppResult<Indicator> {
    conn.query_row(&format!("SELECT {COLS} FROM indicators i WHERE i.id = ?1"), [id], row).optional()?.ok_or_else(|| AppError::NotFound(format!("indicator {id}")))
}

pub fn list(conn: &Connection, case_id: &str, ioc_type: &str, query: &str) -> AppResult<Vec<Indicator>> {
    let like = format!("%{}%", query.trim().to_lowercase().replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_"));
    let mut st = conn.prepare(&format!("SELECT {COLS} FROM indicators i WHERE i.case_id = ?1 AND (?2 = '' OR i.ioc_type = ?2) AND (?3 = '%%' OR i.normalized LIKE ?3 ESCAPE '\\' OR i.description LIKE ?3 ESCAPE '\\') ORDER BY i.created_at DESC"))?;
    let rows = st.query_map(params![case_id, ioc_type, like], row)?;
    Ok(rows.collect::<Result<Vec<_>, _>>()?)
}

#[derive(Debug, Serialize, Default)]
pub struct ImportSummary {
    pub imported: usize,
    pub duplicates: usize,
    pub unsupported: usize,
    pub errors: Vec<String>,
}

fn add_result(s: &mut ImportSummary, r: AppResult<Saved>, label: &str) {
    match r {
        Ok(Saved::Created(_)) => s.imported += 1,
        Ok(Saved::Duplicate(_)) => s.duplicates += 1,
        Err(e) => {
            if s.errors.len() < 200 {
                s.errors.push(format!("{label}: {e}"));
            }
        }
    }
}

/// Import from CSV (`type,value[,confidence,description,source,tags,first_seen,last_seen]`;
/// `type` may be blank for auto-detection), a JSON array, or a STIX 2.1 bundle.
pub fn import(conn: &Connection, actor: &str, case_id: &str, text: &str, format: &str) -> AppResult<ImportSummary> {
    crate::core::cases::ensure_writable(conn, case_id)?;
    let text = text.trim_start_matches('\u{feff}');
    let tx = conn.unchecked_transaction()?;
    let mut s = ImportSummary::default();
    match format {
        "csv" => {
            let mut rdr = csv::ReaderBuilder::new().flexible(true).from_reader(text.as_bytes());
            let headers: Vec<String> = rdr.headers()?.iter().map(|h| h.trim().to_lowercase()).collect();
            let col = |rec: &csv::StringRecord, name: &str| headers.iter().position(|h| h == name).and_then(|i| rec.get(i)).unwrap_or("").to_string();
            if !headers.iter().any(|h| h == "value") {
                return Err(AppError::Parse("CSV must have a 'value' column".into()));
            }
            for (n, rec) in rdr.records().enumerate() {
                let rec = rec?;
                let conf = col(&rec, "confidence");
                let fs = col(&rec, "first_seen");
                let ls = col(&rec, "last_seen");
                let input = IndicatorInput {
                    case_id: case_id.into(), ioc_type: col(&rec, "type"), value: col(&rec, "value"),
                    confidence: if conf.is_empty() { "medium".into() } else { conf }, description: col(&rec, "description"), source_ref: col(&rec, "source"),
                    tags: col(&rec, "tags").split(';').map(String::from).collect(), first_seen: (!fs.is_empty()).then_some(fs), last_seen: (!ls.is_empty()).then_some(ls),
                };
                add_result(&mut s, create(&tx, actor, &input, true), &format!("row {}", n + 1));
            }
        }
        "json" | "stix" => {
            let v: serde_json::Value = serde_json::from_str(text)?;
            if v.get("type").and_then(|t| t.as_str()) == Some("bundle") {
                import_stix_bundle(&tx, actor, case_id, &v, &mut s)?;
            } else {
                let arr = v.as_array().ok_or_else(|| AppError::Parse("expected a JSON array of indicators or a STIX bundle".into()))?;
                for (n, o) in arr.iter().enumerate() {
                    let input: IndicatorInput = match serde_json::from_value(serde_json::json!({
                        "case_id": case_id,
                        "ioc_type": o.get("type").or(o.get("ioc_type")).and_then(|x| x.as_str()).unwrap_or(""),
                        "value": o.get("value").and_then(|x| x.as_str()).unwrap_or(""),
                        "confidence": o.get("confidence").and_then(|x| x.as_str()).unwrap_or("medium"),
                        "description": o.get("description").and_then(|x| x.as_str()).unwrap_or(""),
                        "source_ref": o.get("source").or(o.get("source_ref")).and_then(|x| x.as_str()).unwrap_or(""),
                        "tags": o.get("tags").cloned().unwrap_or(serde_json::json!([])),
                        "first_seen": o.get("first_seen").cloned().unwrap_or(serde_json::Value::Null),
                        "last_seen": o.get("last_seen").cloned().unwrap_or(serde_json::Value::Null),
                    })) {
                        Ok(i) => i,
                        Err(e) => {
                            s.errors.push(format!("item {}: {e}", n + 1));
                            continue;
                        }
                    };
                    add_result(&mut s, create(&tx, actor, &input, true), &format!("item {}", n + 1));
                }
            }
        }
        _ => return Err(AppError::Invalid("format must be csv, json or stix".into())),
    }
    audit::append(&tx, actor, "ioc.import", "indicator", "", Some(case_id), serde_json::json!({ "format": format, "imported": s.imported, "duplicates": s.duplicates, "errors": s.errors.len() }))?;
    tx.commit()?;
    Ok(s)
}

// ---- STIX 2.1 ------------------------------------------------------------

/// STIX observable path for each supported indicator type.
fn stix_path(t: &str) -> &'static str {
    match t {
        "ipv4" => "ipv4-addr:value",
        "ipv6" => "ipv6-addr:value",
        "domain" => "domain-name:value",
        "url" => "url:value",
        "md5" => "file:hashes.MD5",
        "sha1" => "file:hashes.'SHA-1'",
        "sha256" => "file:hashes.'SHA-256'",
        "sha512" => "file:hashes.'SHA-512'",
        _ => "",
    }
}

fn stix_escape(v: &str) -> String {
    v.replace('\\', "\\\\").replace('\'', "\\'")
}

static STIX_PATTERN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\[\s*(ipv4-addr:value|ipv6-addr:value|domain-name:value|url:value|file:hashes\.(?:MD5|'MD5'|'SHA-1'|'SHA-256'|'SHA-512'|SHA1|SHA256|SHA512))\s*=\s*'((?:[^'\\]|\\.)*)'\s*\]$").expect("valid regex")
});

/// Parse a single-comparison STIX pattern into (type, value). Compound
/// patterns are reported as unsupported rather than partially imported.
pub fn parse_stix_pattern(p: &str) -> Option<(&'static str, String)> {
    let c = STIX_PATTERN_RE.captures(p.trim())?;
    let t = match c.get(1)?.as_str() {
        "ipv4-addr:value" => "ipv4",
        "ipv6-addr:value" => "ipv6",
        "domain-name:value" => "domain",
        "url:value" => "url",
        x if x.contains("MD5") => "md5",
        x if x.contains("SHA-1") || x.ends_with("SHA1") => "sha1",
        x if x.contains("SHA-256") || x.ends_with("SHA256") => "sha256",
        _ => "sha512",
    };
    let v = c.get(2)?.as_str().replace("\\'", "'").replace("\\\\", "\\");
    Some((t, v))
}

fn import_stix_bundle(conn: &Connection, actor: &str, case_id: &str, bundle: &serde_json::Value, s: &mut ImportSummary) -> AppResult<()> {
    let objects = bundle.get("objects").and_then(|o| o.as_array()).ok_or_else(|| AppError::Parse("STIX bundle has no objects array".into()))?;
    for (n, o) in objects.iter().enumerate() {
        if o.get("type").and_then(|t| t.as_str()) != Some("indicator") {
            continue;
        }
        let pattern = o.get("pattern").and_then(|p| p.as_str()).unwrap_or("");
        if o.get("pattern_type").and_then(|p| p.as_str()).unwrap_or("stix") != "stix" {
            s.unsupported += 1;
            continue;
        }
        let Some((t, v)) = parse_stix_pattern(pattern) else {
            s.unsupported += 1;
            if s.errors.len() < 200 {
                s.errors.push(format!("object {}: unsupported pattern (only single equality comparisons are imported)", n + 1));
            }
            continue;
        };
        let conf = match o.get("confidence").and_then(|c| c.as_i64()) {
            Some(c) if c >= 70 => "high",
            Some(c) if c >= 30 => "medium",
            Some(_) => "low",
            None => "medium",
        };
        let input = IndicatorInput {
            case_id: case_id.into(), ioc_type: t.into(), value: v, confidence: conf.into(),
            description: o.get("description").or(o.get("name")).and_then(|d| d.as_str()).unwrap_or("").chars().take(5000).collect(),
            source_ref: format!("STIX {}", o.get("id").and_then(|i| i.as_str()).unwrap_or("")),
            tags: o.get("labels").and_then(|l| l.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default(),
            first_seen: o.get("valid_from").and_then(|x| x.as_str()).map(String::from), last_seen: o.get("valid_until").and_then(|x| x.as_str()).map(String::from),
        };
        add_result(s, create(conn, actor, &input, true), &format!("object {}", n + 1));
    }
    Ok(())
}

fn stix_ts(s: &str) -> String {
    // STIX requires RFC 3339 UTC with 'Z'; our stored values already comply.
    s.to_string()
}

/// Build a STIX 2.1 bundle of indicator objects for the given indicators.
pub fn to_stix_bundle(inds: &[Indicator]) -> serde_json::Value {
    let objects: Vec<serde_json::Value> = inds
        .iter()
        .map(|i| {
            let mut o = serde_json::json!({
                "type": "indicator",
                "spec_version": "2.1",
                "id": i.stix_id,
                "created": stix_ts(&i.created_at),
                "modified": stix_ts(&i.updated_at),
                "name": format!("{} {}", i.ioc_type, i.normalized),
                "pattern": format!("[{} = '{}']", stix_path(&i.ioc_type), stix_escape(&i.normalized)),
                "pattern_type": "stix",
                "valid_from": stix_ts(i.first_seen.as_deref().unwrap_or(&i.created_at)),
                "confidence": match i.confidence.as_str() { "high" => 85, "medium" => 50, _ => 15 },
            });
            if !i.description.is_empty() {
                o["description"] = serde_json::Value::String(i.description.clone());
            }
            if !i.tags.is_empty() {
                o["labels"] = serde_json::json!(i.tags);
            }
            if let Some(l) = &i.last_seen {
                if Some(l.as_str()) > Some(i.first_seen.as_deref().unwrap_or(&i.created_at)) {
                    o["valid_until"] = serde_json::Value::String(stix_ts(l));
                }
            }
            o
        })
        .collect();
    serde_json::json!({ "type": "bundle", "id": format!("bundle--{}", uuid::Uuid::new_v4()), "objects": objects })
}

static STIX_ID_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[a-z][a-z0-9-]+--[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$").expect("valid"));

/// Validate exported STIX objects against the STIX 2.1 required properties for
/// the object types TraceVault produces (bundle, indicator).
pub fn validate_stix_bundle(b: &serde_json::Value) -> Vec<String> {
    let mut errs = Vec::new();
    if b.get("type").and_then(|t| t.as_str()) != Some("bundle") {
        errs.push("bundle.type must be 'bundle'".into());
    }
    if !b.get("id").and_then(|i| i.as_str()).is_some_and(|i| STIX_ID_RE.is_match(i) && i.starts_with("bundle--")) {
        errs.push("bundle.id is not a valid bundle identifier".into());
    }
    for (n, o) in b.get("objects").and_then(|o| o.as_array()).cloned().unwrap_or_default().iter().enumerate() {
        for req in ["type", "spec_version", "id", "created", "modified", "pattern", "pattern_type", "valid_from"] {
            if o.get(req).and_then(|v| v.as_str()).is_none_or(|v| v.is_empty()) {
                errs.push(format!("object {n}: missing required property '{req}'"));
            }
        }
        if o.get("spec_version").and_then(|v| v.as_str()) != Some("2.1") {
            errs.push(format!("object {n}: spec_version must be '2.1'"));
        }
        if !o.get("id").and_then(|i| i.as_str()).is_some_and(|i| STIX_ID_RE.is_match(i) && i.starts_with("indicator--")) {
            errs.push(format!("object {n}: invalid indicator id"));
        }
        for ts in ["created", "modified", "valid_from"] {
            if let Some(t) = o.get(ts).and_then(|v| v.as_str()) {
                if chrono::DateTime::parse_from_rfc3339(t).is_err() || !t.ends_with('Z') {
                    errs.push(format!("object {n}: '{ts}' must be an RFC 3339 UTC timestamp"));
                }
            }
        }
        if let Some(p) = o.get("pattern").and_then(|v| v.as_str()) {
            if parse_stix_pattern(p).is_none() {
                errs.push(format!("object {n}: pattern is not a supported STIX comparison"));
            }
        }
        if let Some(c) = o.get("confidence") {
            if !c.as_i64().is_some_and(|c| (0..=100).contains(&c)) {
                errs.push(format!("object {n}: confidence must be 0-100"));
            }
        }
    }
    errs
}

pub fn to_csv(inds: &[Indicator]) -> AppResult<String> {
    let mut w = csv::Writer::from_writer(Vec::new());
    w.write_record(["type", "value", "normalized", "confidence", "description", "source", "tags", "first_seen", "last_seen", "matches", "id"])?;
    let cs = crate::reporting::csv_safe;
    for i in inds {
        w.write_record([i.ioc_type.clone(), cs(&i.value), cs(&i.normalized), i.confidence.clone(), cs(&i.description), cs(&i.source_ref), cs(&i.tags.join(";")),
            i.first_seen.clone().unwrap_or_default(), i.last_seen.clone().unwrap_or_default(), i.match_count.to_string(), i.id.clone()])?;
    }
    String::from_utf8(w.into_inner().map_err(|e| AppError::Other(e.to_string()))?).map_err(|e| AppError::Other(e.to_string()))
}

// ---- Matching ------------------------------------------------------------

static IPV4_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}\b").expect("valid"));
static URL_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?i)\b(?:https?|ftp)://[^\s"'<>\]\[)]+"#).expect("valid"));
static DOMAIN_SCAN_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\b").expect("valid"));
static HASH_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\b[a-f0-9]{32,128}\b").expect("valid"));
static IPV6_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\b(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}\b").expect("valid"));

/// Observables extracted from a piece of text, normalised.
#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq)]
pub struct Observables {
    pub ips: Vec<String>,
    pub domains: Vec<String>,
    pub urls: Vec<String>,
    pub hashes: Vec<String>,
}

pub fn extract_observables(text: &str) -> Observables {
    let mut o = Observables::default();
    let mut seen = HashSet::new();
    for m in URL_RE.find_iter(text) {
        if let Some(u) = normalize_url(m.as_str().trim_end_matches(['.', ',', ';'])) {
            if seen.insert(u.clone()) {
                if let Some(h) = url_host(&u) {
                    if h.parse::<IpAddr>().is_err() && seen.insert(h.clone()) {
                        o.domains.push(h);
                    }
                }
                o.urls.push(u);
            }
        }
    }
    for m in IPV4_RE.find_iter(text) {
        if let Ok(ip) = normalize("ipv4", m.as_str()) {
            if seen.insert(ip.clone()) {
                o.ips.push(ip);
            }
        }
    }
    for m in IPV6_RE.find_iter(text) {
        if let Ok(ip) = m.as_str().parse::<Ipv6Addr>() {
            let s = ip.to_string();
            if seen.insert(s.clone()) {
                o.ips.push(s);
            }
        }
    }
    for m in DOMAIN_SCAN_RE.find_iter(text) {
        let d = m.as_str().to_lowercase();
        // Skip things that are really IPs or file names with common extensions.
        if d.parse::<IpAddr>().is_ok() || [".log", ".txt", ".exe", ".dll", ".php", ".html", ".js", ".png", ".jpg", ".conf"].iter().any(|e| d.ends_with(e)) {
            continue;
        }
        if is_valid_domain(&d) && seen.insert(d.clone()) {
            o.domains.push(d);
        }
    }
    for m in HASH_RE.find_iter(text) {
        let h = m.as_str().to_lowercase();
        if crate::forensics::hashing::detect_algorithm(&h).is_some() && seen.insert(h.clone()) {
            o.hashes.push(h);
        }
    }
    o
}

struct IocIndex {
    by_value: HashMap<String, Vec<(String, String)>>, // normalized -> [(indicator id, type)]
}

impl IocIndex {
    fn build(inds: &[Indicator]) -> Self {
        let mut by_value: HashMap<String, Vec<(String, String)>> = HashMap::new();
        for i in inds {
            by_value.entry(i.normalized.clone()).or_default().push((i.id.clone(), i.ioc_type.clone()));
        }
        IocIndex { by_value }
    }
    /// Return (indicator id, matched value, note) for observables. Domains also
    /// match their parent domains (a subdomain of an indicator domain).
    fn lookup(&self, o: &Observables) -> Vec<(String, String, String)> {
        let mut out = Vec::new();
        for v in o.ips.iter().chain(&o.urls).chain(&o.hashes) {
            if let Some(ids) = self.by_value.get(v) {
                for (id, _) in ids {
                    out.push((id.clone(), v.clone(), "exact match".into()));
                }
            }
        }
        for d in &o.domains {
            let labels: Vec<&str> = d.split('.').collect();
            for start in 0..labels.len().saturating_sub(1) {
                let cand = labels[start..].join(".");
                if let Some(ids) = self.by_value.get(&cand) {
                    for (id, t) in ids {
                        if t == "domain" {
                            out.push((id.clone(), d.clone(), if start == 0 { "exact match".into() } else { format!("subdomain of {cand}") }));
                        }
                    }
                }
            }
        }
        out
    }
}

#[derive(Debug, Serialize, Default)]
pub struct MatchSummary {
    pub indicators: usize,
    pub new_matches: usize,
    pub total_matches: i64,
    pub by_source: HashMap<String, usize>,
}

#[allow(clippy::too_many_arguments)]
fn record_match(conn: &Connection, ind: &str, case_id: &str, source_type: &str, source_id: &str, location: &str, value: &str, context: &str, s: &mut MatchSummary) -> AppResult<()> {
    let n = conn.execute(
        "INSERT OR IGNORE INTO indicator_matches (indicator_id, case_id, source_type, source_id, location, matched_value, context, matched_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![ind, case_id, source_type, source_id, location, value, crate::util::clean_line(context, 500), now_utc()],
    )?;
    if n > 0 {
        s.new_matches += 1;
        *s.by_source.entry(source_type.into()).or_default() += 1;
    }
    Ok(())
}

/// Match all case indicators against all locally stored, imported data for the case.
pub fn match_case(conn: &Connection, actor: &str, case_id: &str, cancel: Option<&std::sync::atomic::AtomicBool>) -> AppResult<MatchSummary> {
    let inds = list(conn, case_id, "", "")?;
    let mut s = MatchSummary { indicators: inds.len(), ..Default::default() };
    if inds.is_empty() {
        return Ok(s);
    }
    let idx = IocIndex::build(&inds);
    let cancelled = || cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::Relaxed));
    let tx = conn.unchecked_transaction()?;
    // Security log events.
    {
        let mut st = tx.prepare("SELECT e.id, e.log_import_id, e.line_no, e.src_ip, e.dst_ip, e.raw_line FROM security_events e WHERE e.case_id = ?1")?;
        let mut rows = st.query([case_id])?;
        let mut n = 0u64;
        while let Some(r) = rows.next()? {
            n += 1;
            if n % 10_000 == 0 && cancelled() {
                return Err(AppError::Cancelled);
            }
            let (import_id, line_no, raw): (String, i64, String) = (r.get(1)?, r.get(2)?, r.get(5)?);
            let mut o = extract_observables(&raw);
            for ip in [r.get::<_, String>(3)?, r.get::<_, String>(4)?] {
                if let Ok(p) = ip.parse::<IpAddr>() {
                    let p = p.to_string();
                    if !o.ips.contains(&p) {
                        o.ips.push(p);
                    }
                }
            }
            for (ind, val, note) in idx.lookup(&o) {
                record_match(&tx, &ind, case_id, "log", &import_id, &format!("line {line_no}"), &val, &format!("{note}: {raw}"), &mut s)?;
            }
        }
    }
    // Network capture observations.
    {
        let mut st = tx.prepare("SELECT o.id, o.capture_id, o.obs_type, o.src_ip, o.dst_ip, o.detail, o.protocol, o.dst_port FROM network_observations o JOIN network_captures c ON c.id = o.capture_id WHERE c.case_id = ?1")?;
        let mut rows = st.query([case_id])?;
        while let Some(r) = rows.next()? {
            let (oid, cap, kind, src, dst, detail): (i64, String, String, String, String, String) = (r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?);
            let mut o = Observables { ips: vec![src.clone(), dst.clone()].into_iter().filter(|x| !x.is_empty()).collect(), ..Default::default() };
            if kind.starts_with("dns") {
                // detail is JSON {"name","qtype","answer"}; older rows may be plain text.
                let (name, answer) = match serde_json::from_str::<serde_json::Value>(&detail) {
                    Ok(v) => (v["name"].as_str().unwrap_or("").to_string(), v["answer"].as_str().unwrap_or("").to_string()),
                    Err(_) => (detail.split_whitespace().next().unwrap_or("").to_string(), detail.clone()),
                };
                let name = name.trim_end_matches('.').to_lowercase();
                if is_valid_domain(&name) {
                    o.domains.push(name);
                }
                let ans = extract_observables(&answer);
                o.ips.extend(ans.ips);
                o.domains.extend(ans.domains);
            }
            for (ind, val, note) in idx.lookup(&o) {
                record_match(&tx, &ind, case_id, "pcap", &cap, &format!("{kind} #{oid}"), &val, &format!("{note}: {src} → {dst} {detail}"), &mut s)?;
            }
        }
    }
    // Emails and documents store extracted observables in analysis_json.observables.
    for (table, source) in [("email_artifacts", "email"), ("document_artifacts", "document")] {
        let mut st = tx.prepare(&format!("SELECT id, analysis_json FROM {table} WHERE case_id = ?1"))?;
        let rows: Vec<(String, String)> = st.query_map([case_id], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<_, _>>()?;
        for (id, json) in rows {
            let v: serde_json::Value = serde_json::from_str(&json).unwrap_or_default();
            let o: Observables = v.get("observables").cloned().and_then(|x| serde_json::from_value(x).ok()).unwrap_or_default();
            for (ind, val, note) in idx.lookup(&o) {
                record_match(&tx, &ind, case_id, source, &id, "content", &val, &note, &mut s)?;
            }
        }
    }
    // Evidence file hashes.
    {
        let mut st = tx.prepare("SELECT h.evidence_id, h.algorithm, h.hash_value, e.original_filename FROM evidence_hashes h JOIN evidence e ON e.id = h.evidence_id WHERE e.case_id = ?1")?;
        let rows: Vec<(String, String, String, String)> = st.query_map([case_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?.collect::<Result<_, _>>()?;
        for (eid, alg, h, name) in rows {
            if let Some(ids) = idx.by_value.get(&h) {
                for (ind, _) in ids {
                    record_match(&tx, ind, case_id, "evidence", &eid, &alg, &h, &format!("evidence file {name}"), &mut s)?;
                }
            }
        }
    }
    s.total_matches = tx.query_row("SELECT COUNT(*) FROM indicator_matches WHERE case_id = ?1", [case_id], |r| r.get(0))?;
    audit::append(&tx, actor, "ioc.match", "case", case_id, Some(case_id), serde_json::json!({ "new_matches": s.new_matches, "indicators": s.indicators }))?;
    tx.commit()?;
    Ok(s)
}

#[derive(Debug, Serialize)]
pub struct MatchRecord {
    pub id: i64,
    pub indicator_id: String,
    pub ioc_type: String,
    pub indicator_value: String,
    pub source_type: String,
    pub source_id: String,
    pub location: String,
    pub matched_value: String,
    pub context: String,
    pub matched_at: String,
}

pub fn list_matches(conn: &Connection, case_id: &str, indicator_id: Option<&str>) -> AppResult<Vec<MatchRecord>> {
    let mut st = conn.prepare(
        "SELECT m.id, m.indicator_id, i.ioc_type, i.normalized, m.source_type, m.source_id, m.location, m.matched_value, m.context, m.matched_at
         FROM indicator_matches m JOIN indicators i ON i.id = m.indicator_id WHERE m.case_id = ?1 AND (?2 IS NULL OR m.indicator_id = ?2) ORDER BY m.id DESC LIMIT 5000",
    )?;
    let rows = st.query_map(params![case_id, indicator_id], |r| {
        Ok(MatchRecord { id: r.get(0)?, indicator_id: r.get(1)?, ioc_type: r.get(2)?, indicator_value: r.get(3)?, source_type: r.get(4)?, source_id: r.get(5)?, location: r.get(6)?, matched_value: r.get(7)?, context: r.get(8)?, matched_at: r.get(9)? })
    })?;
    Ok(rows.collect::<Result<Vec<_>, _>>()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validation_and_normalisation() {
        assert!(normalize("ipv4", "192.168.001.1").is_err());
        assert_eq!(normalize("ipv4", "10[.]0[.]0[.]1").unwrap(), "10.0.0.1");
        assert!(normalize("ipv4", "256.1.1.1").is_err());
        assert_eq!(normalize("ipv6", "2001:0DB8:0000:0000:0000:0000:0000:0001").unwrap(), "2001:db8::1");
        assert_eq!(normalize("domain", "Evil.Example.TEST.").unwrap(), "evil.example.test");
        assert!(normalize("domain", "-bad-.test").is_err());
        assert!(normalize("domain", "localhost").is_err());
        assert_eq!(normalize("url", "hxxps://Login.Example.TEST:443/a?b=1").unwrap(), "https://login.example.test/a?b=1");
        assert_eq!(normalize("url", "http://example.test").unwrap(), "http://example.test/");
        assert!(normalize("url", "javascript:alert(1)").is_err());
        assert_eq!(normalize("sha256", "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD").unwrap().len(), 64);
        assert!(normalize("md5", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad").is_err());
        assert_eq!(detect_type("8.8.8.8"), Some("ipv4"));
        assert_eq!(detect_type("example.test"), Some("domain"));
        assert_eq!(detect_type("https://x.test/p"), Some("url"));
        assert_eq!(detect_type("d41d8cd98f00b204e9800998ecf8427e"), Some("md5"));
        assert_eq!(detect_type("hello world"), None);
    }

    #[test]
    fn stix_roundtrip_and_validation() {
        let conn = crate::database::test_conn();
        let case = crate::core::cases::test_case(&conn).id;
        for v in ["198.51.100.7", "evil.example.test", "https://evil.example.test/it's", "d41d8cd98f00b204e9800998ecf8427e", "2001:db8::5"] {
            create(&conn, "t", &IndicatorInput { case_id: case.clone(), ioc_type: String::new(), value: v.into(), confidence: "high".into(), description: "synthetic".into(), source_ref: String::new(), tags: vec!["test".into()], first_seen: None, last_seen: None }, false).unwrap();
        }
        let inds = list(&conn, &case, "", "").unwrap();
        let bundle = to_stix_bundle(&inds);
        let errs = validate_stix_bundle(&bundle);
        assert!(errs.is_empty(), "{errs:?}");
        // Re-import into a new case.
        let case2 = crate::core::cases::test_case(&conn).id;
        let s = import(&conn, "t", &case2, &bundle.to_string(), "stix").unwrap();
        assert_eq!(s.imported, 5, "{:?}", s.errors);
        let back: HashSet<String> = list(&conn, &case2, "", "").unwrap().into_iter().map(|i| i.normalized).collect();
        let orig: HashSet<String> = inds.into_iter().map(|i| i.normalized).collect();
        assert_eq!(back, orig);
        // Compound patterns are refused, not half-imported.
        assert!(parse_stix_pattern("[ipv4-addr:value = '1.2.3.4'] OR [domain-name:value = 'x.test']").is_none());
    }

    #[test]
    fn duplicates_and_csv_import() {
        let conn = crate::database::test_conn();
        let case = crate::core::cases::test_case(&conn).id;
        let s = import(&conn, "t", &case, "type,value,confidence\n,10.0.0.1,high\nipv4,10.0.0.1,\ndomain,not a domain,\n,example.test,low\n", "csv").unwrap();
        assert_eq!((s.imported, s.duplicates, s.errors.len()), (2, 1, 1));
        let csv = to_csv(&list(&conn, &case, "", "").unwrap()).unwrap();
        assert!(csv.contains("example.test"));
    }

    #[test]
    fn observable_extraction() {
        let o = extract_observables("GET http://bad.example.test/x.php from 203.0.113.9 ref sub.bad.example.test hash d41d8cd98f00b204e9800998ecf8427e file access.log");
        assert!(o.urls.contains(&"http://bad.example.test/x.php".to_string()));
        assert!(o.ips.contains(&"203.0.113.9".to_string()));
        assert!(o.domains.contains(&"sub.bad.example.test".to_string()));
        assert!(o.hashes.contains(&"d41d8cd98f00b204e9800998ecf8427e".to_string()));
        assert!(!o.domains.iter().any(|d| d == "access.log"));
    }

    #[test]
    fn subdomain_matching() {
        let idx = IocIndex::build(&[Indicator { id: "I1".into(), case_id: String::new(), ioc_type: "domain".into(), value: String::new(), normalized: "example.test".into(), confidence: String::new(), description: String::new(), source_ref: String::new(), tags: vec![], first_seen: None, last_seen: None, stix_id: String::new(), created_at: String::new(), updated_at: String::new(), match_count: 0 }]);
        let m = idx.lookup(&Observables { domains: vec!["a.b.example.test".into(), "notexample.test".into()], ..Default::default() });
        assert_eq!(m.len(), 1);
        assert!(m[0].2.contains("subdomain"));
    }
}
