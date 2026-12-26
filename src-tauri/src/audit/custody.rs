//! Chain of custody: append-only, hash-chained custody events.
//!
//! The chain is global across the workspace (one sequence), so removing any
//! event — for any case — breaks verification. Corrections are new events of
//! action `correction` that reference the event they correct.

use super::{sha256_hex, GENESIS_HASH};
use crate::error::{AppError, AppResult};
use crate::util::{new_id, now_utc};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};

pub const ACTIONS: &[&str] = &[
    "acquisition", "import", "verification", "analysis", "transfer", "report_generation", "export", "administrative", "correction",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustodyEvent {
    pub id: String,
    pub seq: i64,
    pub evidence_id: Option<String>,
    pub case_id: String,
    pub investigator: String,
    pub action: String,
    pub occurred_at: String,
    pub notes: String,
    pub details_json: String,
    pub corrects_event_id: Option<String>,
    pub prev_hash: String,
    pub event_hash: String,
}

#[allow(clippy::too_many_arguments)]
fn event_hash(id: &str, seq: i64, evidence_id: Option<&str>, case_id: &str, investigator: &str, action: &str, occurred_at: &str, notes: &str, details: &str, corrects: Option<&str>, prev: &str) -> String {
    let canonical = serde_json::json!([id, seq, evidence_id, case_id, investigator, action, occurred_at, notes, details, corrects, prev]).to_string();
    sha256_hex(&canonical)
}

pub struct NewCustodyEvent<'a> {
    pub case_id: &'a str,
    pub evidence_id: Option<&'a str>,
    pub investigator: &'a str,
    pub action: &'a str,
    pub notes: &'a str,
    pub details: serde_json::Value,
    pub corrects_event_id: Option<&'a str>,
}

pub fn append(conn: &Connection, e: NewCustodyEvent) -> AppResult<CustodyEvent> {
    if !ACTIONS.contains(&e.action) {
        return Err(AppError::Invalid(format!("unknown custody action '{}'", e.action)));
    }
    if e.action == "correction" && e.corrects_event_id.is_none() {
        return Err(AppError::Invalid("a correction must reference the event it corrects".into()));
    }
    let notes = crate::util::clean_text(e.notes, 10_000);
    let details = e.details.to_string();
    let run = |c: &Connection| -> AppResult<CustodyEvent> {
        if let Some(cid) = e.corrects_event_id {
            let exists: Option<String> = c.query_row("SELECT id FROM custody_events WHERE id = ?1", [cid], |r| r.get(0)).optional()?;
            if exists.is_none() {
                return Err(AppError::NotFound(format!("custody event {cid}")));
            }
        }
        let last: Option<(i64, String)> = c
            .query_row("SELECT seq, event_hash FROM custody_events ORDER BY seq DESC LIMIT 1", [], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?;
        let (seq, prev) = match last {
            Some((s, h)) => (s + 1, h),
            None => (1, GENESIS_HASH.to_string()),
        };
        let id = new_id("CE");
        let at = now_utc();
        let h = event_hash(&id, seq, e.evidence_id, e.case_id, e.investigator, e.action, &at, &notes, &details, e.corrects_event_id, &prev);
        c.execute(
            "INSERT INTO custody_events (id, seq, evidence_id, case_id, investigator, action, occurred_at, notes, details_json, corrects_event_id, prev_hash, event_hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![id, seq, e.evidence_id, e.case_id, e.investigator, e.action, at, notes, details, e.corrects_event_id, prev, h],
        )?;
        Ok(CustodyEvent {
            id,
            seq,
            evidence_id: e.evidence_id.map(String::from),
            case_id: e.case_id.to_string(),
            investigator: e.investigator.to_string(),
            action: e.action.to_string(),
            occurred_at: at,
            notes: notes.clone(),
            details_json: details.clone(),
            corrects_event_id: e.corrects_event_id.map(String::from),
            prev_hash: prev,
            event_hash: h,
        })
    };
    if conn.is_autocommit() {
        let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
        let ev = run(&tx)?;
        tx.commit()?;
        Ok(ev)
    } else {
        run(conn)
    }
}

fn row_to_event(r: &rusqlite::Row) -> rusqlite::Result<CustodyEvent> {
    Ok(CustodyEvent {
        id: r.get(0)?,
        seq: r.get(1)?,
        evidence_id: r.get(2)?,
        case_id: r.get(3)?,
        investigator: r.get(4)?,
        action: r.get(5)?,
        occurred_at: r.get(6)?,
        notes: r.get(7)?,
        details_json: r.get(8)?,
        corrects_event_id: r.get(9)?,
        prev_hash: r.get(10)?,
        event_hash: r.get(11)?,
    })
}

const COLS: &str = "id, seq, evidence_id, case_id, investigator, action, occurred_at, notes, details_json, corrects_event_id, prev_hash, event_hash";

pub fn list(conn: &Connection, case_id: Option<&str>, evidence_id: Option<&str>) -> AppResult<Vec<CustodyEvent>> {
    let mut st = conn.prepare(&format!(
        "SELECT {COLS} FROM custody_events WHERE (?1 IS NULL OR case_id = ?1) AND (?2 IS NULL OR evidence_id = ?2) ORDER BY seq"
    ))?;
    let rows = st.query_map(params![case_id, evidence_id], row_to_event)?;
    Ok(rows.collect::<Result<Vec<_>, _>>()?)
}

#[derive(Debug, Serialize)]
pub struct CustodyVerification {
    pub ok: bool,
    pub events_checked: i64,
    pub head_hash: String,
    pub first_break_seq: Option<i64>,
    pub problem: Option<String>,
    pub verified_at: String,
}

/// Verify the entire workspace custody chain.
pub fn verify(conn: &Connection) -> AppResult<CustodyVerification> {
    let mut st = conn.prepare(&format!("SELECT {COLS} FROM custody_events ORDER BY seq"))?;
    let mut rows = st.query([])?;
    let mut prev = GENESIS_HASH.to_string();
    let mut expected = 1i64;
    let mut n = 0i64;
    while let Some(r) = rows.next()? {
        let e = row_to_event(r)?;
        n += 1;
        let fail = |msg: String| CustodyVerification {
            ok: false,
            events_checked: n,
            head_hash: e.event_hash.clone(),
            first_break_seq: Some(e.seq),
            problem: Some(msg),
            verified_at: now_utc(),
        };
        if e.seq != expected {
            return Ok(fail(format!("sequence gap before event {} (expected seq {expected}): events may have been removed", e.seq)));
        }
        if e.prev_hash != prev {
            return Ok(fail(format!("event {} does not link to the previous event's hash", e.seq)));
        }
        let h = event_hash(&e.id, e.seq, e.evidence_id.as_deref(), &e.case_id, &e.investigator, &e.action, &e.occurred_at, &e.notes, &e.details_json, e.corrects_event_id.as_deref(), &e.prev_hash);
        if h != e.event_hash {
            return Ok(fail(format!("event {} content does not match its recorded hash: it may have been modified", e.seq)));
        }
        prev = e.event_hash;
        expected += 1;
    }
    Ok(CustodyVerification { ok: true, events_checked: n, head_hash: prev, first_break_seq: None, problem: None, verified_at: now_utc() })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup() -> Connection {
        let conn = crate::database::test_conn();
        conn.execute(
            "INSERT INTO cases (id, title, category, created_at, updated_at) VALUES ('TV-2026-AAAAAA', 'T', 'osint', 'x', 'x')",
            [],
        )
        .unwrap();
        conn
    }

    fn ev<'a>(action: &'a str, corrects: Option<&'a str>) -> NewCustodyEvent<'a> {
        NewCustodyEvent { case_id: "TV-2026-AAAAAA", evidence_id: None, investigator: "inv", action, notes: "n", details: serde_json::json!({}), corrects_event_id: corrects }
    }

    #[test]
    fn chain_verifies_and_links() {
        let conn = setup();
        let a = append(&conn, ev("acquisition", None)).unwrap();
        let b = append(&conn, ev("import", None)).unwrap();
        assert_eq!(a.prev_hash, GENESIS_HASH);
        assert_eq!(b.prev_hash, a.event_hash);
        let c = append(&conn, ev("correction", Some(&a.id))).unwrap();
        assert_eq!(c.corrects_event_id.as_deref(), Some(a.id.as_str()));
        let v = verify(&conn).unwrap();
        assert!(v.ok);
        assert_eq!(v.events_checked, 3);
        assert_eq!(v.head_hash, c.event_hash);
    }

    #[test]
    fn invalid_events_rejected() {
        let conn = setup();
        assert!(append(&conn, ev("teleport", None)).is_err());
        assert!(append(&conn, ev("correction", None)).is_err());
        assert!(append(&conn, ev("correction", Some("CE-NOPE"))).is_err());
    }

    #[test]
    fn edits_blocked_and_tampering_detected() {
        let conn = setup();
        for _ in 0..3 {
            append(&conn, ev("analysis", None)).unwrap();
        }
        assert!(conn.execute("UPDATE custody_events SET notes = 'x'", []).is_err());
        assert!(conn.execute("DELETE FROM custody_events", []).is_err());
        conn.execute_batch("DROP TRIGGER custody_events_no_update;").unwrap();
        conn.execute("UPDATE custody_events SET notes = 'altered' WHERE seq = 2", []).unwrap();
        let v = verify(&conn).unwrap();
        assert!(!v.ok);
        assert_eq!(v.first_break_seq, Some(2));
    }
}
