//! Hash-chained, append-only audit log of application actions.
//!
//! Each entry stores `prev_hash` (the previous entry's `entry_hash`) and
//! `entry_hash = SHA-256(canonical JSON of the entry including prev_hash)`.
//! SQLite triggers reject UPDATE and DELETE. This gives **tamper evidence**:
//! a privileged user can still rewrite the whole file consistently, which is
//! why reports and backups record the chain head hash.

pub mod custody;

use crate::error::AppResult;
use crate::util::now_utc;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::Serialize;
use sha2::{Digest, Sha256};

pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

pub(crate) fn sha256_hex(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))
}

#[allow(clippy::too_many_arguments)]
fn audit_hash(seq: i64, occurred_at: &str, actor: &str, action: &str, entity_type: &str, entity_id: &str, case_id: Option<&str>, details: &str, prev: &str) -> String {
    let canonical = serde_json::json!([seq, occurred_at, actor, action, entity_type, entity_id, case_id, details, prev]).to_string();
    sha256_hex(&canonical)
}

/// Append an audit entry. Runs in its own IMMEDIATE transaction unless the
/// connection is already inside one (then it joins it).
pub fn append(conn: &Connection, actor: &str, action: &str, entity_type: &str, entity_id: &str, case_id: Option<&str>, details: serde_json::Value) -> AppResult<i64> {
    let details = details.to_string();
    let run = |c: &Connection| -> AppResult<i64> {
        let last: Option<(i64, String)> = c
            .query_row("SELECT seq, entry_hash FROM audit_logs ORDER BY seq DESC LIMIT 1", [], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?;
        let (seq, prev) = match last {
            Some((s, h)) => (s + 1, h),
            None => (1, GENESIS_HASH.to_string()),
        };
        let at = now_utc();
        let h = audit_hash(seq, &at, actor, action, entity_type, entity_id, case_id, &details, &prev);
        c.execute(
            "INSERT INTO audit_logs (seq, occurred_at, actor, action, entity_type, entity_id, case_id, details_json, prev_hash, entry_hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![seq, at, actor, action, entity_type, entity_id, case_id, details, prev, h],
        )?;
        Ok(seq)
    };
    if conn.is_autocommit() {
        // IMMEDIATE takes the write lock up front so two writers cannot both
        // read the same chain head and fork the chain.
        let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
        let seq = run(&tx)?;
        tx.commit()?;
        Ok(seq)
    } else {
        run(conn)
    }
}

#[derive(Debug, Serialize)]
pub struct ChainVerification {
    pub ok: bool,
    pub entries_checked: i64,
    pub head_hash: String,
    pub first_break_seq: Option<i64>,
    pub problem: Option<String>,
}

pub fn verify(conn: &Connection) -> AppResult<ChainVerification> {
    let mut st = conn.prepare(
        "SELECT seq, occurred_at, actor, action, entity_type, entity_id, case_id, details_json, prev_hash, entry_hash
         FROM audit_logs ORDER BY seq",
    )?;
    let mut rows = st.query([])?;
    let mut prev = GENESIS_HASH.to_string();
    let mut expected_seq = 1i64;
    let mut n = 0i64;
    while let Some(r) = rows.next()? {
        let seq: i64 = r.get(0)?;
        let at: String = r.get(1)?;
        let actor: String = r.get(2)?;
        let action: String = r.get(3)?;
        let et: String = r.get(4)?;
        let eid: String = r.get(5)?;
        let cid: Option<String> = r.get(6)?;
        let details: String = r.get(7)?;
        let p: String = r.get(8)?;
        let h: String = r.get(9)?;
        n += 1;
        let fail = |msg: &str| ChainVerification { ok: false, entries_checked: n, head_hash: h.clone(), first_break_seq: Some(seq), problem: Some(msg.to_string()) };
        if seq != expected_seq {
            return Ok(fail(&format!("sequence gap: expected {expected_seq}, found {seq} (entries removed?)")));
        }
        if p != prev {
            return Ok(fail("prev_hash does not match the previous entry (entries removed or reordered?)"));
        }
        let recomputed = audit_hash(seq, &at, &actor, &action, &et, &eid, cid.as_deref(), &details, &p);
        if recomputed != h {
            return Ok(fail("entry content does not match its hash (entry modified?)"));
        }
        prev = h;
        expected_seq += 1;
    }
    Ok(ChainVerification { ok: true, entries_checked: n, head_hash: prev, first_break_seq: None, problem: None })
}

#[derive(Debug, Serialize)]
pub struct AuditEntry {
    pub seq: i64,
    pub occurred_at: String,
    pub actor: String,
    pub action: String,
    pub entity_type: String,
    pub entity_id: String,
    pub case_id: Option<String>,
    pub details_json: String,
    pub entry_hash: String,
}

pub fn list(conn: &Connection, case_id: Option<&str>, limit: u32, offset: u32) -> AppResult<Vec<AuditEntry>> {
    let mut st = conn.prepare(
        "SELECT seq, occurred_at, actor, action, entity_type, entity_id, case_id, details_json, entry_hash
         FROM audit_logs WHERE (?1 IS NULL OR case_id = ?1) ORDER BY seq DESC LIMIT ?2 OFFSET ?3",
    )?;
    let rows = st.query_map(params![case_id, limit.min(1000), offset], |r| {
        Ok(AuditEntry {
            seq: r.get(0)?,
            occurred_at: r.get(1)?,
            actor: r.get(2)?,
            action: r.get(3)?,
            entity_type: r.get(4)?,
            entity_id: r.get(5)?,
            case_id: r.get(6)?,
            details_json: r.get(7)?,
            entry_hash: r.get(8)?,
        })
    })?;
    Ok(rows.collect::<Result<Vec<_>, _>>()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chain_appends_and_verifies() {
        let conn = crate::database::test_conn();
        for i in 0..5 {
            append(&conn, "tester", "test.action", "thing", &format!("T{i}"), None, serde_json::json!({ "i": i })).unwrap();
        }
        let v = verify(&conn).unwrap();
        assert!(v.ok, "{:?}", v.problem);
        assert_eq!(v.entries_checked, 5);
    }

    #[test]
    fn update_and_delete_are_blocked_by_triggers() {
        let conn = crate::database::test_conn();
        append(&conn, "tester", "a", "t", "1", None, serde_json::json!({})).unwrap();
        assert!(conn.execute("UPDATE audit_logs SET actor = 'evil'", []).is_err());
        assert!(conn.execute("DELETE FROM audit_logs", []).is_err());
    }

    #[test]
    fn tampering_is_detected() {
        let conn = crate::database::test_conn();
        for i in 0..4 {
            append(&conn, "tester", "a", "t", &i.to_string(), None, serde_json::json!({})).unwrap();
        }
        // Simulate a privileged attacker who drops the trigger and edits a row.
        conn.execute_batch("DROP TRIGGER audit_logs_no_update;").unwrap();
        conn.execute("UPDATE audit_logs SET actor = 'evil' WHERE seq = 2", []).unwrap();
        let v = verify(&conn).unwrap();
        assert!(!v.ok);
        assert_eq!(v.first_break_seq, Some(2));

        // Deletion leaves a sequence gap.
        let conn = crate::database::test_conn();
        for i in 0..4 {
            append(&conn, "tester", "a", "t", &i.to_string(), None, serde_json::json!({})).unwrap();
        }
        conn.execute_batch("DROP TRIGGER audit_logs_no_delete;").unwrap();
        conn.execute("DELETE FROM audit_logs WHERE seq = 3", []).unwrap();
        let v = verify(&conn).unwrap();
        assert!(!v.ok);
        assert_eq!(v.first_break_seq, Some(4));
    }
}
