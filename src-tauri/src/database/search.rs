//! Unified FTS5 search index maintained by application code.

use crate::error::AppResult;
use rusqlite::{params, Connection};
use serde::Serialize;

/// Insert or replace an entity in the search index.
pub fn index(conn: &Connection, entity_type: &str, entity_id: &str, case_id: Option<&str>, title: &str, body: &str) -> AppResult<()> {
    conn.execute(
        "DELETE FROM search_index WHERE entity_type = ?1 AND entity_id = ?2",
        params![entity_type, entity_id],
    )?;
    // Bound the body so a huge document cannot bloat the index unboundedly.
    let body: String = body.chars().take(500_000).collect();
    conn.execute(
        "INSERT INTO search_index (entity_type, entity_id, case_id, title, body) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![entity_type, entity_id, case_id.unwrap_or(""), title, body],
    )?;
    Ok(())
}

pub fn remove(conn: &Connection, entity_type: &str, entity_id: &str) -> AppResult<()> {
    conn.execute(
        "DELETE FROM search_index WHERE entity_type = ?1 AND entity_id = ?2",
        params![entity_type, entity_id],
    )?;
    Ok(())
}

/// Convert free text into a safe FTS5 query: every token becomes a quoted
/// prefix term, so user input can never inject FTS operators or syntax.
pub fn to_fts_query(input: &str) -> Option<String> {
    let terms: Vec<String> = input
        .split(|c: char| !(c.is_alphanumeric() || c == '_' || c == '-' || c == '.' || c == '@' || c == ':'))
        .map(|t| t.trim_matches(|c: char| c == '-' || c == '.' || c == ':'))
        .filter(|t| !t.is_empty())
        .take(16)
        .map(|t| format!("\"{}\"*", t.replace('"', "")))
        .collect();
    if terms.is_empty() {
        None
    } else {
        Some(terms.join(" "))
    }
}

#[derive(Debug, Serialize)]
pub struct SearchHit {
    pub entity_type: String,
    pub entity_id: String,
    pub case_id: String,
    pub case_title: String,
    pub title: String,
    pub snippet: String,
    pub rank: f64,
}

pub struct SearchParams<'a> {
    pub query: &'a str,
    pub entity_types: &'a [String],
    pub case_id: Option<&'a str>,
    pub include_archived: bool,
    pub limit: u32,
    pub offset: u32,
}

/// Highlight markers used in snippets. The frontend splits on these instead of
/// rendering HTML, so matches are highlighted without any HTML injection risk.
pub const HL_START: &str = "\u{2}";
pub const HL_END: &str = "\u{3}";

pub fn search(conn: &Connection, p: &SearchParams) -> AppResult<Vec<SearchHit>> {
    let Some(q) = to_fts_query(p.query) else { return Ok(vec![]) };
    let types_json = serde_json::to_string(p.entity_types)?;
    let mut st = conn.prepare(
        "SELECT s.entity_type, s.entity_id, s.case_id, COALESCE(c.title, ''), s.title,
                snippet(search_index, 4, char(2), char(3), ' … ', 24), bm25(search_index, 0, 0, 0, 5.0, 1.0)
         FROM search_index s
         LEFT JOIN cases c ON c.id = s.case_id
         WHERE search_index MATCH ?1
           AND (?2 = '[]' OR s.entity_type IN (SELECT value FROM json_each(?2)))
           AND (?3 IS NULL OR s.case_id = ?3)
           AND (?4 = 1 OR c.status IS NULL OR c.status <> 'archived')
         ORDER BY bm25(search_index, 0, 0, 0, 5.0, 1.0)
         LIMIT ?5 OFFSET ?6",
    )?;
    let rows = st.query_map(
        params![q, types_json, p.case_id, p.include_archived as i64, p.limit.min(500), p.offset],
        |r| {
            Ok(SearchHit {
                entity_type: r.get(0)?,
                entity_id: r.get(1)?,
                case_id: r.get(2)?,
                case_title: r.get(3)?,
                title: r.get(4)?,
                snippet: r.get(5)?,
                rank: r.get(6)?,
            })
        },
    )?;
    Ok(rows.collect::<Result<Vec<_>, _>>()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fts_query_is_sanitised() {
        assert_eq!(to_fts_query("hello world").unwrap(), "\"hello\"* \"world\"*");
        assert_eq!(to_fts_query("a\" OR 1=1 --").unwrap(), "\"a\"* \"OR\"* \"1\"* \"1\"*");
        assert_eq!(to_fts_query("NEAR(x y)").unwrap(), "\"NEAR\"* \"x\"* \"y\"*");
        assert!(to_fts_query("  \"\" ** ").is_none());
    }

    #[test]
    fn search_finds_and_highlights() {
        let conn = crate::database::test_conn();
        index(&conn, "note", "N-1", None, "Phishing kit", "The kit was hosted at login-example.test").unwrap();
        index(&conn, "note", "N-2", None, "Other", "unrelated content").unwrap();
        let hits = search(
            &conn,
            &SearchParams { query: "hosted", entity_types: &[], case_id: None, include_archived: true, limit: 10, offset: 0 },
        )
        .unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].entity_id, "N-1");
        assert!(hits[0].snippet.contains(HL_START));
        // Re-index replaces rather than duplicates.
        index(&conn, "note", "N-1", None, "Phishing kit", "now different").unwrap();
        let hits = search(
            &conn,
            &SearchParams { query: "hosted", entity_types: &[], case_id: None, include_archived: true, limit: 10, offset: 0 },
        )
        .unwrap();
        assert!(hits.is_empty());
    }
}
