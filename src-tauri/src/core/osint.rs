//! OSINT workspace: manually recorded, source-attributed findings from
//! authorized, publicly available research. No live lookups are performed.
//! A matching username is recorded as an observation, never proof of identity.

use crate::audit;
use crate::database::search;
use crate::error::{AppError, AppResult};
use crate::util::{new_id, now_utc, one_of, optional, required};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

pub const FINDING_TYPES: &[&str] = &["domain", "url", "ip", "organization", "username", "email_address", "note", "document", "dns_record", "whois_record", "screenshot", "dataset", "other"];
pub const CLASSIFICATIONS: &[&str] = &["verified_fact", "observation", "unverified", "hypothesis", "conflicting"];
pub const CONFIDENCE: &[&str] = &["low", "medium", "high"];
pub const SOURCE_TYPES: &[&str] = &["website", "document", "dataset", "public_record", "dns_export", "whois_export", "screenshot", "publication", "other"];
pub const RELIABILITY: &[&str] = &["reliable", "usually_reliable", "fairly_reliable", "unreliable", "unknown"];

pub const USERNAME_CAVEAT: &str = "A matching username across platforms is not proof that the accounts belong to the same person.";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Source {
    pub id: String,
    pub case_id: String,
    pub title: String,
    pub source_type: String,
    pub reference: String,
    pub reliability: String,
    pub accessed_at: Option<String>,
    pub notes: String,
    pub evidence_id: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Deserialize)]
pub struct SourceInput {
    pub case_id: String,
    pub title: String,
    pub source_type: String,
    #[serde(default)]
    pub reference: String,
    #[serde(default = "unknown")]
    pub reliability: String,
    #[serde(default)]
    pub accessed_at: Option<String>,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub evidence_id: Option<String>,
}
fn unknown() -> String {
    "unknown".into()
}

fn check_evidence(conn: &Connection, case_id: &str, ev: &Option<String>) -> AppResult<()> {
    if let Some(e) = ev.as_ref().filter(|s| !s.is_empty()) {
        let n: i64 = conn.query_row("SELECT COUNT(*) FROM evidence WHERE id = ?1 AND case_id = ?2", params![e, case_id], |r| r.get(0))?;
        if n == 0 {
            return Err(AppError::Invalid("linked evidence must exist in the same case".into()));
        }
    }
    Ok(())
}

pub fn create_source(conn: &Connection, actor: &str, i: &SourceInput) -> AppResult<Source> {
    crate::core::cases::ensure_writable(conn, &i.case_id)?;
    check_evidence(conn, &i.case_id, &i.evidence_id)?;
    let id = new_id("SRC");
    let title = required("title", &i.title, 300)?;
    let reference = optional("reference", &i.reference, 4000)?;
    conn.execute(
        "INSERT INTO research_sources (id, case_id, title, source_type, reference, reliability, accessed_at, notes, evidence_id, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![id, i.case_id, title, one_of("source type", &i.source_type, SOURCE_TYPES)?, reference, one_of("reliability", &i.reliability, RELIABILITY)?,
            crate::util::parse_user_ts("accessed at", &i.accessed_at)?, optional("notes", &i.notes, 10_000)?, i.evidence_id.as_ref().filter(|s| !s.is_empty()), now_utc()],
    )?;
    search::index(conn, "source", &id, Some(&i.case_id), &title, &format!("{reference} {}", i.notes))?;
    audit::append(conn, actor, "osint.source.create", "source", &id, Some(&i.case_id), serde_json::json!({}))?;
    list_sources(conn, &i.case_id)?.into_iter().find(|s| s.id == id).ok_or_else(|| AppError::NotFound(id))
}

pub fn list_sources(conn: &Connection, case_id: &str) -> AppResult<Vec<Source>> {
    let mut st = conn.prepare("SELECT id, case_id, title, source_type, reference, reliability, accessed_at, notes, evidence_id, created_at FROM research_sources WHERE case_id = ?1 ORDER BY created_at DESC")?;
    let rows = st.query_map([case_id], |r| {
        Ok(Source { id: r.get(0)?, case_id: r.get(1)?, title: r.get(2)?, source_type: r.get(3)?, reference: r.get(4)?, reliability: r.get(5)?, accessed_at: r.get(6)?, notes: r.get(7)?, evidence_id: r.get(8)?, created_at: r.get(9)? })
    })?;
    Ok(rows.collect::<Result<Vec<_>, _>>()?)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub case_id: String,
    pub finding_type: String,
    pub value: String,
    pub normalized_value: String,
    pub title: String,
    pub description: String,
    pub classification: String,
    pub confidence: String,
    pub source_id: Option<String>,
    pub source_title: Option<String>,
    pub evidence_id: Option<String>,
    pub reliability_notes: String,
    pub observed_at: Option<String>,
    pub tags: Vec<String>,
    pub import_batch: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct FindingInput {
    pub case_id: String,
    pub finding_type: String,
    pub value: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub description: String,
    pub classification: String,
    #[serde(default = "low")]
    pub confidence: String,
    #[serde(default)]
    pub source_id: Option<String>,
    #[serde(default)]
    pub evidence_id: Option<String>,
    #[serde(default)]
    pub reliability_notes: String,
    #[serde(default)]
    pub observed_at: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
}
fn low() -> String {
    "low".into()
}

/// Normalise a value for duplicate detection (never shown in place of the original).
pub fn normalize(finding_type: &str, value: &str) -> String {
    let v = value.trim();
    match finding_type {
        "domain" => crate::core::ioc::refang(v).trim_end_matches('.').to_lowercase(),
        "ip" => crate::core::ioc::refang(v).parse::<std::net::IpAddr>().map(|ip| ip.to_string()).unwrap_or_else(|_| v.to_lowercase()),
        "url" => crate::core::ioc::normalize_url(&crate::core::ioc::refang(v)).unwrap_or_else(|| v.to_string()),
        "username" => v.trim_start_matches('@').to_lowercase(),
        "email_address" => v.to_lowercase(),
        _ => v.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase(),
    }
}

#[derive(Debug, Serialize)]
pub struct SaveFindingResult {
    pub finding: Finding,
    pub duplicates: Vec<Finding>,
    pub caveats: Vec<String>,
}

struct ValidFinding {
    finding_type: String,
    value: String,
    normalized: String,
    title: String,
    description: String,
    classification: String,
    confidence: String,
    reliability_notes: String,
    observed_at: Option<String>,
    tags: Vec<String>,
}

fn validate(conn: &Connection, i: &FindingInput) -> AppResult<ValidFinding> {
    let finding_type = one_of("finding type", &i.finding_type, FINDING_TYPES)?;
    let value = required("value", &i.value, 10_000)?;
    if finding_type == "ip" && crate::core::ioc::refang(&value).parse::<std::net::IpAddr>().is_err() {
        return Err(AppError::Invalid(format!("'{value}' is not a valid IP address")));
    }
    if finding_type == "domain" && !crate::core::ioc::is_valid_domain(&normalize("domain", &value)) {
        return Err(AppError::Invalid(format!("'{value}' is not a valid domain name")));
    }
    check_evidence(conn, &i.case_id, &i.evidence_id)?;
    if let Some(s) = i.source_id.as_ref().filter(|s| !s.is_empty()) {
        let n: i64 = conn.query_row("SELECT COUNT(*) FROM research_sources WHERE id = ?1 AND case_id = ?2", params![s, i.case_id], |r| r.get(0))?;
        if n == 0 {
            return Err(AppError::Invalid("source must exist in the same case".into()));
        }
    }
    Ok(ValidFinding {
        normalized: normalize(&finding_type, &value),
        finding_type,
        value,
        title: optional("title", &i.title, 300)?,
        description: optional("description", &i.description, 20_000)?,
        classification: one_of("classification", &i.classification, CLASSIFICATIONS)?,
        confidence: one_of("confidence", &i.confidence, CONFIDENCE)?,
        reliability_notes: optional("reliability notes", &i.reliability_notes, 5_000)?,
        observed_at: crate::util::parse_user_ts("observed at", &i.observed_at)?,
        tags: crate::util::normalize_tags(&i.tags)?,
    })
}

fn caveats_for(t: &str, classification: &str) -> Vec<String> {
    let mut c = Vec::new();
    if t == "username" {
        c.push(USERNAME_CAVEAT.to_string());
    }
    if classification == "hypothesis" {
        c.push("Recorded as an analyst hypothesis: it must not be presented as an established fact.".into());
    }
    c
}

fn index_finding(conn: &Connection, f: &Finding) -> AppResult<()> {
    search::index(conn, "osint", &f.id, Some(&f.case_id), if f.title.is_empty() { &f.value } else { &f.title },
        &format!("{} {} {} {} {}", f.value, f.finding_type, f.classification, f.description, f.tags.join(" ")))
}

pub fn create(conn: &Connection, actor: &str, i: &FindingInput, batch: Option<&str>) -> AppResult<SaveFindingResult> {
    crate::core::cases::ensure_writable(conn, &i.case_id)?;
    let v = validate(conn, i)?;
    let duplicates = find_by_value(conn, &i.case_id, &v.finding_type, &v.normalized)?;
    let id = new_id("FND");
    let now = now_utc();
    conn.execute(
        "INSERT INTO osint_findings (id, case_id, finding_type, value, normalized_value, title, description, classification, confidence, source_id, evidence_id, reliability_notes, observed_at, tags_json, import_batch, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?16)",
        params![id, i.case_id, v.finding_type, v.value, v.normalized, v.title, v.description, v.classification, v.confidence,
            i.source_id.as_ref().filter(|s| !s.is_empty()), i.evidence_id.as_ref().filter(|s| !s.is_empty()), v.reliability_notes, v.observed_at, serde_json::to_string(&v.tags)?, batch, now],
    )?;
    let f = get(conn, &id)?;
    index_finding(conn, &f)?;
    if let Some(obs) = &f.observed_at {
        crate::core::timeline::record_system_event(conn, &f.case_id, "osint", &format!("OSINT observation: {} {}", f.finding_type, crate::util::clean_line(&f.value, 120)), &f.description, obs, "osint_finding", &f.id, f.evidence_id.as_deref())?;
    }
    if batch.is_none() {
        audit::append(conn, actor, "osint.finding.create", "osint_finding", &id, Some(&i.case_id), serde_json::json!({ "type": f.finding_type, "classification": f.classification }))?;
    }
    Ok(SaveFindingResult { caveats: caveats_for(&f.finding_type, &f.classification), finding: f, duplicates })
}

pub fn update(conn: &Connection, actor: &str, id: &str, i: &FindingInput) -> AppResult<SaveFindingResult> {
    let before = get(conn, id)?;
    if before.case_id != i.case_id {
        return Err(AppError::Invalid("a finding cannot be moved to another case".into()));
    }
    crate::core::cases::ensure_writable(conn, &i.case_id)?;
    let v = validate(conn, i)?;
    conn.execute(
        "UPDATE osint_findings SET finding_type=?2, value=?3, normalized_value=?4, title=?5, description=?6, classification=?7, confidence=?8, source_id=?9,
           evidence_id=?10, reliability_notes=?11, observed_at=?12, tags_json=?13, updated_at=?14 WHERE id=?1",
        params![id, v.finding_type, v.value, v.normalized, v.title, v.description, v.classification, v.confidence, i.source_id.as_ref().filter(|s| !s.is_empty()),
            i.evidence_id.as_ref().filter(|s| !s.is_empty()), v.reliability_notes, v.observed_at, serde_json::to_string(&v.tags)?, now_utc()],
    )?;
    let f = get(conn, id)?;
    index_finding(conn, &f)?;
    audit::append(conn, actor, "osint.finding.update", "osint_finding", id, Some(&f.case_id),
        serde_json::json!({ "classification": [before.classification, f.classification], "confidence": [before.confidence, f.confidence] }))?;
    let duplicates = find_by_value(conn, &f.case_id, &f.finding_type, &f.normalized_value)?.into_iter().filter(|d| d.id != f.id).collect();
    Ok(SaveFindingResult { caveats: caveats_for(&f.finding_type, &f.classification), finding: f, duplicates })
}

pub fn delete(conn: &Connection, actor: &str, id: &str) -> AppResult<()> {
    let f = get(conn, id)?;
    crate::core::cases::ensure_writable(conn, &f.case_id)?;
    conn.execute("DELETE FROM osint_findings WHERE id = ?1", [id])?;
    search::remove(conn, "osint", id)?;
    audit::append(conn, actor, "osint.finding.delete", "osint_finding", id, Some(&f.case_id), serde_json::json!({ "type": f.finding_type, "value": crate::util::clean_line(&f.value, 200) }))?;
    Ok(())
}

const COLS: &str = "f.id, f.case_id, f.finding_type, f.value, f.normalized_value, f.title, f.description, f.classification, f.confidence, f.source_id, s.title,
    f.evidence_id, f.reliability_notes, f.observed_at, f.tags_json, f.import_batch, f.created_at, f.updated_at";

fn row(r: &rusqlite::Row) -> rusqlite::Result<Finding> {
    Ok(Finding {
        id: r.get(0)?,
        case_id: r.get(1)?,
        finding_type: r.get(2)?,
        value: r.get(3)?,
        normalized_value: r.get(4)?,
        title: r.get(5)?,
        description: r.get(6)?,
        classification: r.get(7)?,
        confidence: r.get(8)?,
        source_id: r.get(9)?,
        source_title: r.get(10)?,
        evidence_id: r.get(11)?,
        reliability_notes: r.get(12)?,
        observed_at: r.get(13)?,
        tags: serde_json::from_str(&r.get::<_, String>(14)?).unwrap_or_default(),
        import_batch: r.get(15)?,
        created_at: r.get(16)?,
        updated_at: r.get(17)?,
    })
}

pub fn get(conn: &Connection, id: &str) -> AppResult<Finding> {
    conn.query_row(&format!("SELECT {COLS} FROM osint_findings f LEFT JOIN research_sources s ON s.id = f.source_id WHERE f.id = ?1"), [id], row)
        .optional()?
        .ok_or_else(|| AppError::NotFound(format!("finding {id}")))
}

fn find_by_value(conn: &Connection, case_id: &str, t: &str, normalized: &str) -> AppResult<Vec<Finding>> {
    let mut st = conn.prepare(&format!("SELECT {COLS} FROM osint_findings f LEFT JOIN research_sources s ON s.id = f.source_id WHERE f.case_id = ?1 AND f.finding_type = ?2 AND f.normalized_value = ?3"))?;
    let rows = st.query_map(params![case_id, t, normalized], row)?;
    Ok(rows.collect::<Result<Vec<_>, _>>()?)
}

#[derive(Debug, Default, Deserialize)]
pub struct FindingFilter {
    pub case_id: String,
    #[serde(default)]
    pub finding_type: String,
    #[serde(default)]
    pub classification: String,
    #[serde(default)]
    pub confidence: String,
    #[serde(default)]
    pub tag: String,
    #[serde(default)]
    pub query: String,
}

pub fn list(conn: &Connection, f: &FindingFilter) -> AppResult<Vec<Finding>> {
    let like = format!("%{}%", f.query.trim().replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_"));
    let tag = format!("%\"{}\"%", f.tag.trim().to_lowercase().replace('"', ""));
    let mut st = conn.prepare(&format!(
        "SELECT {COLS} FROM osint_findings f LEFT JOIN research_sources s ON s.id = f.source_id
         WHERE f.case_id = ?1 AND (?2 = '' OR f.finding_type = ?2) AND (?3 = '' OR f.classification = ?3) AND (?4 = '' OR f.confidence = ?4)
           AND (?5 = '%\"\"%' OR f.tags_json LIKE ?5) AND (?6 = '%%' OR f.value LIKE ?6 ESCAPE '\\' OR f.title LIKE ?6 ESCAPE '\\' OR f.description LIKE ?6 ESCAPE '\\')
         ORDER BY f.created_at DESC"
    ))?;
    let rows = st.query_map(params![f.case_id, f.finding_type, f.classification, f.confidence, tag, like], row)?;
    Ok(rows.collect::<Result<Vec<_>, _>>()?)
}

#[derive(Debug, Serialize)]
pub struct ComparisonGroup {
    pub finding_type: String,
    pub normalized_value: String,
    pub count: usize,
    pub classifications: Vec<String>,
    pub sources: Vec<String>,
    pub conflicting: bool,
    pub finding_ids: Vec<String>,
}

/// Group findings recorded more than once (e.g. from different imports or
/// sources) and flag groups whose classifications disagree.
pub fn compare(conn: &Connection, case_id: &str) -> AppResult<Vec<ComparisonGroup>> {
    let all = list(conn, &FindingFilter { case_id: case_id.into(), ..Default::default() })?;
    let mut map: std::collections::BTreeMap<(String, String), Vec<Finding>> = Default::default();
    for f in all {
        map.entry((f.finding_type.clone(), f.normalized_value.clone())).or_default().push(f);
    }
    let mut out = Vec::new();
    for ((t, v), fs) in map {
        if fs.len() < 2 {
            continue;
        }
        let mut cls: Vec<String> = fs.iter().map(|f| f.classification.clone()).collect();
        cls.sort();
        cls.dedup();
        let mut srcs: Vec<String> = fs.iter().map(|f| f.source_title.clone().or(f.import_batch.clone().map(|b| format!("import {b}"))).unwrap_or_else(|| "manual entry".into())).collect();
        srcs.sort();
        srcs.dedup();
        let conflicting = cls.iter().any(|c| c == "conflicting") || (cls.contains(&"verified_fact".to_string()) && cls.len() > 1);
        out.push(ComparisonGroup { finding_type: t, normalized_value: v, count: fs.len(), classifications: cls, sources: srcs, conflicting, finding_ids: fs.iter().map(|f| f.id.clone()).collect() });
    }
    Ok(out)
}

#[derive(Debug, Serialize)]
pub struct ImportSummary {
    pub batch_id: String,
    pub imported: usize,
    pub duplicates: usize,
    pub errors: Vec<String>,
}

/// Import findings from CSV (header row) or JSON (array of objects). Fields:
/// type/finding_type, value, title, description, classification, confidence,
/// observed_at, tags (`;`-separated in CSV). Rows default to `unverified`.
pub fn import(conn: &Connection, actor: &str, case_id: &str, text: &str, format: &str, source_id: Option<String>) -> AppResult<ImportSummary> {
    crate::core::cases::ensure_writable(conn, case_id)?;
    let rows: Vec<serde_json::Map<String, serde_json::Value>> = match format {
        "json" => {
            let v: serde_json::Value = serde_json::from_str(text.trim_start_matches('\u{feff}'))?;
            v.as_array().ok_or_else(|| AppError::Parse("JSON import must be an array of objects".into()))?
                .iter().filter_map(|o| o.as_object().cloned()).collect()
        }
        "csv" => {
            let mut rdr = csv::ReaderBuilder::new().flexible(true).from_reader(text.trim_start_matches('\u{feff}').as_bytes());
            let headers: Vec<String> = rdr.headers()?.iter().map(|h| h.trim().to_lowercase()).collect();
            let mut out = Vec::new();
            for rec in rdr.records() {
                let rec = rec?;
                let mut m = serde_json::Map::new();
                for (h, v) in headers.iter().zip(rec.iter()) {
                    m.insert(h.clone(), serde_json::Value::String(v.to_string()));
                }
                out.push(m);
            }
            out
        }
        _ => return Err(AppError::Invalid("format must be csv or json".into())),
    };
    if rows.len() > 100_000 {
        return Err(AppError::Limit("at most 100,000 findings per import".into()));
    }
    let batch = new_id("IMP");
    let tx = conn.unchecked_transaction()?;
    let mut s = ImportSummary { batch_id: batch.clone(), imported: 0, duplicates: 0, errors: vec![] };
    let get = |m: &serde_json::Map<String, serde_json::Value>, k: &str| -> String {
        match m.get(k) {
            Some(serde_json::Value::String(s)) => s.clone(),
            Some(serde_json::Value::Null) | None => String::new(),
            Some(v) => v.to_string(),
        }
    };
    for (n, m) in rows.iter().enumerate() {
        let ft = { let a = get(m, "finding_type"); if a.is_empty() { get(m, "type") } else { a } };
        let cls = { let c = get(m, "classification"); if c.is_empty() { "unverified".to_string() } else { c } };
        let conf = { let c = get(m, "confidence"); if c.is_empty() { "low".to_string() } else { c } };
        let tags: Vec<String> = match m.get("tags") {
            Some(serde_json::Value::Array(a)) => a.iter().filter_map(|t| t.as_str().map(String::from)).collect(),
            _ => get(m, "tags").split(';').map(String::from).collect(),
        };
        let obs = get(m, "observed_at");
        let input = FindingInput {
            case_id: case_id.into(), finding_type: ft, value: get(m, "value"), title: get(m, "title"), description: get(m, "description"),
            classification: cls, confidence: conf, source_id: source_id.clone(), evidence_id: None, reliability_notes: get(m, "reliability_notes"),
            observed_at: if obs.is_empty() { None } else { Some(obs) }, tags,
        };
        match create(&tx, actor, &input, Some(&batch)) {
            Ok(r) => {
                s.imported += 1;
                if !r.duplicates.is_empty() {
                    s.duplicates += 1;
                }
            }
            Err(e) => {
                if s.errors.len() < 200 {
                    s.errors.push(format!("row {}: {}", n + 1, e));
                }
            }
        }
    }
    audit::append(&tx, actor, "osint.import", "osint_batch", &batch, Some(case_id), serde_json::json!({ "imported": s.imported, "errors": s.errors.len(), "format": format }))?;
    tx.commit()?;
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fi(case: &str, t: &str, v: &str, cls: &str) -> FindingInput {
        FindingInput { case_id: case.into(), finding_type: t.into(), value: v.into(), title: String::new(), description: String::new(), classification: cls.into(), confidence: "medium".into(), source_id: None, evidence_id: None, reliability_notes: String::new(), observed_at: None, tags: vec![] }
    }

    #[test]
    fn findings_dedupe_caveats_and_compare() {
        let conn = crate::database::test_conn();
        let case = crate::core::cases::test_case(&conn).id;
        let a = create(&conn, "t", &fi(&case, "domain", "Example.TEST.", "verified_fact"), None).unwrap();
        assert!(a.duplicates.is_empty());
        assert_eq!(a.finding.normalized_value, "example.test");
        let b = create(&conn, "t", &fi(&case, "domain", "example[.]test", "conflicting"), None).unwrap();
        assert_eq!(b.duplicates.len(), 1);
        let u = create(&conn, "t", &fi(&case, "username", "@SomeUser", "observation"), None).unwrap();
        assert!(u.caveats.iter().any(|c| c.contains("not proof")));
        assert!(create(&conn, "t", &fi(&case, "ip", "999.1.1.1", "observation"), None).is_err());
        assert!(create(&conn, "t", &fi(&case, "domain", "bad domain!", "observation"), None).is_err());
        let groups = compare(&conn, &case).unwrap();
        assert_eq!(groups.len(), 1);
        assert!(groups[0].conflicting);
        let filtered = list(&conn, &FindingFilter { case_id: case.clone(), classification: "observation".into(), ..Default::default() }).unwrap();
        assert_eq!(filtered.len(), 1);
    }

    #[test]
    fn csv_and_json_import() {
        let conn = crate::database::test_conn();
        let case = crate::core::cases::test_case(&conn).id;
        let csv = "type,value,classification,tags\ndomain,a.test,observation,x;y\nip,10.0.0.1,,\nip,not-an-ip,,\n";
        let s = import(&conn, "t", &case, csv, "csv", None).unwrap();
        assert_eq!(s.imported, 2);
        assert_eq!(s.errors.len(), 1);
        let json = r#"[{"type":"url","value":"hxxps://a.test/login","classification":"unverified"}]"#;
        let s = import(&conn, "t", &case, json, "json", None).unwrap();
        assert_eq!(s.imported, 1);
        let all = list(&conn, &FindingFilter { case_id: case, ..Default::default() }).unwrap();
        assert!(all.iter().any(|f| f.normalized_value == "https://a.test/login"));
        assert!(all.iter().any(|f| f.tags == vec!["x", "y"]));
    }
}
