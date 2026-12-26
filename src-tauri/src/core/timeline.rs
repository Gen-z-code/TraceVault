//! Investigation timeline. Timestamps are stored in UTC when conversion is
//! possible; raw values, the timezone assumption and a quality flag are kept.
//! Missing or unparseable dates are stored as `missing`, never guessed.

use crate::audit;
use crate::database::search;
use crate::error::{AppError, AppResult};
use crate::forensics::timefmt::{self, TzSpec};
use crate::util::{new_id, now_utc, one_of, optional, required};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};

pub const CATEGORIES: &[&str] = &["manual", "evidence", "log", "metadata", "email", "android", "network", "investigator", "osint"];
pub const QUALITIES: &[&str] = &["exact", "approximate", "uncertain", "conflicting", "missing"];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimelineEvent {
    pub id: String,
    pub case_id: String,
    pub title: String,
    pub description: String,
    pub category: String,
    pub occurred_at_utc: Option<String>,
    pub raw_timestamp: String,
    pub original_timezone: String,
    pub timestamp_quality: String,
    pub source_type: String,
    pub source_ref: String,
    pub evidence_id: Option<String>,
    pub created_at: String,
}

/// Insert a system-derived event (import, metadata, log, email…). Duplicate
/// (case, source, ref, title, raw) tuples are ignored so re-analysis is idempotent.
#[allow(clippy::too_many_arguments)]
pub fn record_system_event(conn: &Connection, case_id: &str, category: &str, title: &str, description: &str, utc: &str, source_type: &str, source_ref: &str, evidence_id: Option<&str>) -> AppResult<()> {
    record_derived(conn, case_id, category, title, description, Some(utc), utc, "", "exact", source_type, source_ref, evidence_id)
}

#[allow(clippy::too_many_arguments)]
pub fn record_derived(conn: &Connection, case_id: &str, category: &str, title: &str, description: &str, utc: Option<&str>, raw: &str, tz: &str, quality: &str, source_type: &str, source_ref: &str, evidence_id: Option<&str>) -> AppResult<()> {
    let id = new_id("TL");
    let title = crate::util::clean_line(title, 300);
    let description = crate::util::clean_text(description, 5000);
    let n = conn.execute(
        "INSERT OR IGNORE INTO timeline_events (id, case_id, title, description, category, occurred_at_utc, raw_timestamp, original_timezone, timestamp_quality, source_type, source_ref, evidence_id, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
        params![id, case_id, title, description, category, utc, crate::util::clean_line(raw, 200), tz, quality, source_type, source_ref, evidence_id, now_utc()],
    )?;
    if n > 0 {
        search::index(conn, "timeline", &id, Some(case_id), &title, &format!("{description} {raw}"))?;
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
pub struct ManualEventInput {
    pub case_id: String,
    pub title: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "manual")]
    pub category: String,
    /// The timestamp as the investigator has it (any supported format, or empty when unknown).
    #[serde(default)]
    pub raw_timestamp: String,
    /// Timezone of `raw_timestamp` when it has no explicit offset.
    #[serde(default)]
    pub timezone: String,
    /// Investigator's assessment: exact | approximate | uncertain | conflicting.
    #[serde(default)]
    pub quality: String,
    #[serde(default)]
    pub evidence_id: Option<String>,
}
fn manual() -> String {
    "manual".into()
}

pub fn create_manual(conn: &Connection, actor: &str, i: &ManualEventInput) -> AppResult<TimelineEvent> {
    crate::core::cases::ensure_writable(conn, &i.case_id)?;
    let title = required("title", &i.title, 300)?;
    let description = optional("description", &i.description, 10_000)?;
    let category = one_of("category", &i.category, CATEGORIES)?;
    let tz_known = !i.timezone.trim().is_empty();
    let tz: TzSpec = if tz_known { i.timezone.parse().map_err(|e: String| AppError::Invalid(e))? } else { TzSpec::utc() };
    let parsed = timefmt::parse_any(&i.raw_timestamp, tz, tz_known);
    if parsed.quality == "missing" && !i.raw_timestamp.trim().is_empty() {
        return Err(AppError::Invalid(format!(
            "could not interpret '{}' as a date/time. Leave it blank to record the event with a missing timestamp.",
            i.raw_timestamp.trim()
        )));
    }
    // The investigator may downgrade quality, but cannot upgrade a missing/uncertain parse to exact.
    let quality = if parsed.quality == "missing" {
        "missing".to_string()
    } else if i.quality.is_empty() {
        parsed.quality.to_string()
    } else {
        let q = one_of("quality", &i.quality, QUALITIES)?;
        if q == "exact" && parsed.quality != "exact" { parsed.quality.to_string() } else { q }
    };
    if let Some(eid) = &i.evidence_id {
        let ok: i64 = conn.query_row("SELECT COUNT(*) FROM evidence WHERE id = ?1 AND case_id = ?2", params![eid, i.case_id], |r| r.get(0))?;
        if ok == 0 {
            return Err(AppError::Invalid("linked evidence must belong to the same case".into()));
        }
    }
    let id = new_id("TL");
    let now = now_utc();
    conn.execute(
        "INSERT INTO timeline_events (id, case_id, title, description, category, occurred_at_utc, raw_timestamp, original_timezone, timestamp_quality, source_type, source_ref, evidence_id, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'manual', ?1, ?10, ?11)",
        params![id, i.case_id, title, description, category, parsed.utc, i.raw_timestamp.trim(), if parsed.assumed_tz.is_empty() { i.timezone.trim().to_string() } else { parsed.assumed_tz.clone() }, quality, i.evidence_id, now],
    )?;
    search::index(conn, "timeline", &id, Some(&i.case_id), &title, &description)?;
    audit::append(conn, actor, "timeline.create", "timeline_event", &id, Some(&i.case_id), serde_json::json!({ "quality": quality }))?;
    get(conn, &id)
}

/// Manual events may be removed by the investigator; derived events are kept.
pub fn delete_manual(conn: &Connection, actor: &str, id: &str) -> AppResult<()> {
    let e = get(conn, id)?;
    if e.source_type != "manual" {
        return Err(AppError::Conflict("only manually created events can be deleted; derived events reflect stored analysis".into()));
    }
    crate::core::cases::ensure_writable(conn, &e.case_id)?;
    conn.execute("DELETE FROM timeline_events WHERE id = ?1", [id])?;
    search::remove(conn, "timeline", id)?;
    audit::append(conn, actor, "timeline.delete", "timeline_event", id, Some(&e.case_id), serde_json::json!({ "title": e.title }))?;
    Ok(())
}

const COLS: &str = "id, case_id, title, description, category, occurred_at_utc, raw_timestamp, original_timezone, timestamp_quality, source_type, source_ref, evidence_id, created_at";

fn row(r: &rusqlite::Row) -> rusqlite::Result<TimelineEvent> {
    Ok(TimelineEvent {
        id: r.get(0)?,
        case_id: r.get(1)?,
        title: r.get(2)?,
        description: r.get(3)?,
        category: r.get(4)?,
        occurred_at_utc: r.get(5)?,
        raw_timestamp: r.get(6)?,
        original_timezone: r.get(7)?,
        timestamp_quality: r.get(8)?,
        source_type: r.get(9)?,
        source_ref: r.get(10)?,
        evidence_id: r.get(11)?,
        created_at: r.get(12)?,
    })
}

pub fn get(conn: &Connection, id: &str) -> AppResult<TimelineEvent> {
    use rusqlite::OptionalExtension;
    conn.query_row(&format!("SELECT {COLS} FROM timeline_events WHERE id = ?1"), [id], row)
        .optional()?
        .ok_or_else(|| AppError::NotFound(format!("timeline event {id}")))
}

#[derive(Debug, Default, Deserialize)]
pub struct TimelineFilter {
    pub case_id: String,
    #[serde(default)]
    pub from: Option<String>,
    #[serde(default)]
    pub to: Option<String>,
    #[serde(default)]
    pub categories: Vec<String>,
    #[serde(default)]
    pub query: String,
    #[serde(default)]
    pub include_missing: bool,
    #[serde(default)]
    pub limit: Option<u32>,
}

pub fn list(conn: &Connection, f: &TimelineFilter) -> AppResult<Vec<TimelineEvent>> {
    let from = crate::util::parse_user_ts("from", &f.from)?;
    let to = crate::util::parse_user_ts("to", &f.to)?;
    let cats = serde_json::to_string(&f.categories)?;
    let like = format!("%{}%", f.query.trim().replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_"));
    let mut st = conn.prepare(&format!(
        "SELECT {COLS} FROM timeline_events
         WHERE case_id = ?1
           AND (?2 = '[]' OR category IN (SELECT value FROM json_each(?2)))
           AND (?3 = '%%' OR title LIKE ?3 ESCAPE '\\' OR description LIKE ?3 ESCAPE '\\')
           AND ((occurred_at_utc IS NULL AND ?6 = 1) OR (occurred_at_utc IS NOT NULL AND (?4 IS NULL OR occurred_at_utc >= ?4) AND (?5 IS NULL OR occurred_at_utc <= ?5)))
         ORDER BY occurred_at_utc IS NULL, occurred_at_utc, created_at
         LIMIT ?7"
    ))?;
    let rows = st.query_map(params![f.case_id, cats, like, from, to, f.include_missing as i64, f.limit.unwrap_or(20_000).min(100_000)], row)?;
    let mut events = rows.collect::<Result<Vec<_>, _>>()?;
    flag_conflicts(&mut events);
    Ok(events)
}

/// Mark events that describe the same evidence + same kind of occurrence but
/// carry different timestamps from different sources (e.g. EXIF vs. filesystem).
fn flag_conflicts(events: &mut [TimelineEvent]) {
    use std::collections::HashMap;
    let mut groups: HashMap<(String, String), Vec<usize>> = HashMap::new();
    for (i, e) in events.iter().enumerate() {
        if let (Some(ev), Some(_)) = (&e.evidence_id, &e.occurred_at_utc) {
            if e.source_type == "metadata_created" {
                groups.entry((ev.clone(), "created".into())).or_default().push(i);
            }
        }
    }
    for idxs in groups.values() {
        let distinct: std::collections::HashSet<_> = idxs.iter().filter_map(|i| events[*i].occurred_at_utc.as_ref().map(|t| t.get(..16).unwrap_or(t).to_string())).collect();
        if distinct.len() > 1 {
            for i in idxs {
                events[*i].timestamp_quality = "conflicting".into();
            }
        }
    }
}

pub fn export_csv(events: &[TimelineEvent], tz: TzSpec) -> AppResult<String> {
    let mut w = csv::Writer::from_writer(Vec::new());
    w.write_record(["occurred_at_utc", "occurred_at_display", "display_timezone", "raw_timestamp", "original_timezone", "quality", "category", "title", "description", "evidence_id", "source_type", "source_ref", "event_id"])?;
    for e in events {
        let disp = e.occurred_at_utc.as_deref().and_then(|u| timefmt::convert(u, tz)).unwrap_or_default();
        let cs = crate::reporting::csv_safe;
        w.write_record([
            e.occurred_at_utc.clone().unwrap_or_default(),
            disp,
            tz.label(),
            cs(&e.raw_timestamp),
            e.original_timezone.clone(),
            e.timestamp_quality.clone(),
            e.category.clone(),
            cs(&e.title),
            cs(&e.description),
            e.evidence_id.clone().unwrap_or_default(),
            e.source_type.clone(),
            cs(&e.source_ref),
            e.id.clone(),
        ])?;
    }
    String::from_utf8(w.into_inner().map_err(|e| AppError::Other(e.to_string()))?).map_err(|e| AppError::Other(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(case: &str, raw: &str, tz: &str, q: &str) -> ManualEventInput {
        ManualEventInput { case_id: case.into(), title: "Event".into(), description: String::new(), category: "manual".into(), raw_timestamp: raw.into(), timezone: tz.into(), quality: q.into(), evidence_id: None }
    }

    #[test]
    fn manual_events_normalise_and_flag() {
        let conn = crate::database::test_conn();
        let case = crate::core::cases::test_case(&conn).id;
        let a = create_manual(&conn, "t", &input(&case, "2024-03-01 10:00:00", "+05:30", "")).unwrap();
        assert_eq!(a.occurred_at_utc.as_deref(), Some("2024-03-01T04:30:00.000Z"));
        assert_eq!(a.timestamp_quality, "exact");
        assert_eq!(a.original_timezone, "+05:30");
        let b = create_manual(&conn, "t", &input(&case, "2024-03-01 10:00:00", "", "exact")).unwrap();
        assert_eq!(b.timestamp_quality, "uncertain", "cannot claim exact without a known timezone");
        let c = create_manual(&conn, "t", &input(&case, "", "", "")).unwrap();
        assert_eq!(c.timestamp_quality, "missing");
        assert!(c.occurred_at_utc.is_none());
        assert!(create_manual(&conn, "t", &input(&case, "last tuesday", "", "")).is_err());
        let all = list(&conn, &TimelineFilter { case_id: case.clone(), include_missing: true, ..Default::default() }).unwrap();
        assert_eq!(all.len(), 3);
        assert!(all.last().unwrap().occurred_at_utc.is_none(), "missing timestamps sort last");
        let ranged = list(&conn, &TimelineFilter { case_id: case.clone(), from: Some("2024-03-01T04:00:00Z".into()), to: Some("2024-03-01T05:00:00Z".into()), ..Default::default() }).unwrap();
        assert_eq!(ranged.len(), 1);
        let csv = export_csv(&all, "+01:00".parse().unwrap()).unwrap();
        assert!(csv.contains("2024-03-01T05:30:00+01:00"));
        delete_manual(&conn, "t", &a.id).unwrap();
    }

    #[test]
    fn system_events_idempotent_and_conflicts_flagged() {
        let conn = crate::database::test_conn();
        let case = crate::core::cases::test_case(&conn).id;
        record_system_event(&conn, &case, "investigator", "Imported", "", "2024-01-01T00:00:00.000Z", "evidence_import", "EV-1", None).unwrap();
        record_system_event(&conn, &case, "investigator", "Imported", "", "2024-01-01T00:00:00.000Z", "evidence_import", "EV-1", None).unwrap();
        let n: i64 = conn.query_row("SELECT COUNT(*) FROM timeline_events", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 1);
        let mut evs = vec![
            TimelineEvent { id: "1".into(), case_id: case.clone(), title: "a".into(), description: String::new(), category: "metadata".into(), occurred_at_utc: Some("2024-01-01T00:00:00.000Z".into()), raw_timestamp: String::new(), original_timezone: String::new(), timestamp_quality: "uncertain".into(), source_type: "metadata_created".into(), source_ref: "exif".into(), evidence_id: Some("EV".into()), created_at: String::new() },
            TimelineEvent { id: "2".into(), case_id: case, title: "b".into(), description: String::new(), category: "metadata".into(), occurred_at_utc: Some("2025-06-01T00:00:00.000Z".into()), raw_timestamp: String::new(), original_timezone: String::new(), timestamp_quality: "exact".into(), source_type: "metadata_created".into(), source_ref: "pdf".into(), evidence_id: Some("EV".into()), created_at: String::new() },
        ];
        flag_conflicts(&mut evs);
        assert!(evs.iter().all(|e| e.timestamp_quality == "conflicting"));
    }
}
