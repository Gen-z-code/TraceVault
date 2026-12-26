//! Dashboard statistics, computed from the local database only.

use crate::database::Workspace;
use crate::error::AppResult;
use rusqlite::Connection;
use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct Dashboard {
    pub total_cases: i64,
    pub active_cases: i64,
    pub archived_cases: i64,
    pub total_evidence: i64,
    pub evidence_verified: i64,
    pub evidence_failed: i64,
    pub evidence_missing: i64,
    pub evidence_unverified: i64,
    pub total_evidence_bytes: i64,
    pub pending_jobs: i64,
    pub findings: i64,
    pub indicators: i64,
    pub indicator_matches: i64,
    pub timeline_events: i64,
    pub evidence_by_type: Vec<(String, i64)>,
    pub cases_by_status: Vec<(String, i64)>,
    pub timeline_by_month: Vec<(String, i64)>,
    pub recent_activity: Vec<crate::audit::AuditEntry>,
    pub recent_reports: Vec<RecentReport>,
    pub recent_cases: Vec<RecentCase>,
    pub storage: Storage,
}

#[derive(Debug, Serialize)]
pub struct RecentReport {
    pub id: String,
    pub case_id: String,
    pub title: String,
    pub format: String,
    pub generated_at: String,
    pub redacted: bool,
}

#[derive(Debug, Serialize)]
pub struct RecentCase {
    pub id: String,
    pub title: String,
    pub status: String,
    pub priority: String,
    pub updated_at: String,
    pub evidence_count: i64,
}

#[derive(Debug, Serialize)]
pub struct Storage {
    pub database_bytes: u64,
    pub vault_bytes: u64,
    pub reports_bytes: u64,
    pub backups_bytes: u64,
    pub disk_free_bytes: Option<u64>,
    pub disk_total_bytes: Option<u64>,
}

fn count(conn: &Connection, sql: &str) -> AppResult<i64> {
    Ok(conn.query_row(sql, [], |r| r.get(0))?)
}

fn pairs(conn: &Connection, sql: &str) -> AppResult<Vec<(String, i64)>> {
    let mut st = conn.prepare(sql)?;
    let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
    Ok(rows.collect::<Result<Vec<_>, _>>()?)
}

pub fn dir_size(p: &std::path::Path) -> u64 {
    let mut total = 0;
    let mut stack = vec![p.to_path_buf()];
    while let Some(d) = stack.pop() {
        if let Ok(rd) = std::fs::read_dir(&d) {
            for e in rd.flatten() {
                if let Ok(m) = std::fs::symlink_metadata(e.path()) {
                    if m.is_dir() {
                        stack.push(e.path());
                    } else if m.is_file() {
                        total += m.len();
                    }
                }
            }
        }
    }
    total
}

pub fn storage(ws: &Workspace) -> Storage {
    let db = ["", "-wal", "-shm"].iter().filter_map(|s| std::fs::metadata(ws.root.join(format!("{}{s}", crate::database::DB_FILE))).ok()).map(|m| m.len()).sum();
    Storage {
        database_bytes: db,
        vault_bytes: dir_size(&ws.evidence_dir()),
        reports_bytes: dir_size(&ws.reports_dir()) + dir_size(&ws.exports_dir()),
        backups_bytes: dir_size(&ws.backups_dir()),
        disk_free_bytes: fs2::available_space(&ws.root).ok(),
        disk_total_bytes: fs2::total_space(&ws.root).ok(),
    }
}

pub fn load(ws: &Workspace, conn: &Connection) -> AppResult<Dashboard> {
    let mut st = conn.prepare("SELECT id, case_id, title, format, generated_at, redacted FROM reports ORDER BY generated_at DESC LIMIT 6")?;
    let recent_reports = st
        .query_map([], |r| Ok(RecentReport { id: r.get(0)?, case_id: r.get(1)?, title: r.get(2)?, format: r.get(3)?, generated_at: r.get(4)?, redacted: r.get::<_, i64>(5)? == 1 }))?
        .collect::<Result<Vec<_>, _>>()?;
    let mut st = conn.prepare("SELECT c.id, c.title, c.status, c.priority, c.updated_at, (SELECT COUNT(*) FROM evidence e WHERE e.case_id = c.id) FROM cases c WHERE c.status <> 'archived' ORDER BY c.updated_at DESC LIMIT 6")?;
    let recent_cases = st
        .query_map([], |r| Ok(RecentCase { id: r.get(0)?, title: r.get(1)?, status: r.get(2)?, priority: r.get(3)?, updated_at: r.get(4)?, evidence_count: r.get(5)? }))?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Dashboard {
        total_cases: count(conn, "SELECT COUNT(*) FROM cases")?,
        active_cases: count(conn, "SELECT COUNT(*) FROM cases WHERE status IN ('open','active','on_hold')")?,
        archived_cases: count(conn, "SELECT COUNT(*) FROM cases WHERE status = 'archived'")?,
        total_evidence: count(conn, "SELECT COUNT(*) FROM evidence")?,
        evidence_verified: count(conn, "SELECT COUNT(*) FROM evidence WHERE integrity_status = 'verified'")?,
        evidence_failed: count(conn, "SELECT COUNT(*) FROM evidence WHERE integrity_status = 'failed'")?,
        evidence_missing: count(conn, "SELECT COUNT(*) FROM evidence WHERE integrity_status = 'missing'")?,
        evidence_unverified: count(conn, "SELECT COUNT(*) FROM evidence WHERE integrity_status = 'unverified'")?,
        total_evidence_bytes: count(conn, "SELECT COALESCE(SUM(file_size), 0) FROM evidence")?,
        pending_jobs: count(conn, "SELECT COUNT(*) FROM background_jobs WHERE status IN ('queued','running')")?,
        findings: count(conn, "SELECT COUNT(*) FROM osint_findings")?,
        indicators: count(conn, "SELECT COUNT(*) FROM indicators")?,
        indicator_matches: count(conn, "SELECT COUNT(*) FROM indicator_matches")?,
        timeline_events: count(conn, "SELECT COUNT(*) FROM timeline_events")?,
        evidence_by_type: pairs(conn, "SELECT evidence_type, COUNT(*) FROM evidence GROUP BY evidence_type ORDER BY 2 DESC")?,
        cases_by_status: pairs(conn, "SELECT status, COUNT(*) FROM cases GROUP BY status ORDER BY 2 DESC")?,
        timeline_by_month: pairs(conn, "SELECT substr(occurred_at_utc, 1, 7), COUNT(*) FROM timeline_events WHERE occurred_at_utc IS NOT NULL GROUP BY 1 ORDER BY 1 DESC LIMIT 18")?
            .into_iter().rev().collect(),
        recent_activity: crate::audit::list(conn, None, 12, 0)?,
        recent_reports,
        recent_cases,
        storage: storage(ws),
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn empty_workspace_reports_zeroes() {
        let dir = tempfile::tempdir().unwrap();
        let ws = crate::database::Workspace::create(&dir.path().join("w"), "W").unwrap();
        let conn = ws.conn().unwrap();
        let d = super::load(&ws, &conn).unwrap();
        assert_eq!((d.total_cases, d.total_evidence, d.findings, d.indicators), (0, 0, 0, 0));
        assert!(d.evidence_by_type.is_empty());
        assert!(d.recent_cases.is_empty());
    }
}
