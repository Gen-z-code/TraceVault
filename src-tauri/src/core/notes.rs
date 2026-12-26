//! Notes & research: Markdown notes with version history, backlinks and checklists.
//! Markdown is rendered in the UI with raw HTML disabled (see NotesPage).

use crate::audit;
use crate::database::search;
use crate::error::{AppError, AppResult};
use crate::util::{new_id, now_utc, one_of, optional, required};
use regex::Regex;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::sync::LazyLock;

pub const NOTE_TYPES: &[&str] = &["note", "checklist", "conclusion", "bookmark", "reference"];
/// Saves within this window update the latest version instead of creating a new one,
/// so autosave does not flood the history.
const VERSION_COALESCE_SECS: i64 = 300;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Note {
    pub id: String,
    pub case_id: String,
    pub title: String,
    pub body_md: String,
    pub note_type: String,
    pub pinned: bool,
    pub tags: Vec<String>,
    pub current_version: i64,
    pub created_at: String,
    pub updated_at: String,
    pub references: Vec<String>,
    pub checklist_total: usize,
    pub checklist_done: usize,
}

#[derive(Debug, Deserialize)]
pub struct NoteInput {
    pub case_id: String,
    pub title: String,
    #[serde(default)]
    pub body_md: String,
    #[serde(default = "note")]
    pub note_type: String,
    #[serde(default)]
    pub pinned: bool,
    #[serde(default)]
    pub tags: Vec<String>,
    /// true for an explicit save (always creates a version), false for autosave.
    #[serde(default)]
    pub explicit: bool,
}
fn note() -> String {
    "note".into()
}

static REF_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b(?:EV|FND|TL|IOC|SRC|NOTE|RPT|CE)-[0-9A-Z]{12}\b|\bTV-\d{4}-[0-9A-Z]{6}\b").expect("valid"));
static TASK_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?m)^\s*[-*+]\s+\[([ xX])\]").expect("valid"));

fn decorate(mut n: Note) -> Note {
    let mut refs: Vec<String> = REF_RE.find_iter(&n.body_md).map(|m| m.as_str().to_string()).collect();
    refs.sort();
    refs.dedup();
    n.references = refs;
    let tasks: Vec<bool> = TASK_RE.captures_iter(&n.body_md).map(|c| &c[1] != " ").collect();
    n.checklist_total = tasks.len();
    n.checklist_done = tasks.iter().filter(|d| **d).count();
    n
}

fn row(r: &rusqlite::Row) -> rusqlite::Result<Note> {
    Ok(Note {
        id: r.get(0)?,
        case_id: r.get(1)?,
        title: r.get(2)?,
        body_md: r.get(3)?,
        note_type: r.get(4)?,
        pinned: r.get::<_, i64>(5)? == 1,
        tags: serde_json::from_str(&r.get::<_, String>(6)?).unwrap_or_default(),
        current_version: r.get(7)?,
        created_at: r.get(8)?,
        updated_at: r.get(9)?,
        references: vec![],
        checklist_total: 0,
        checklist_done: 0,
    })
}
const COLS: &str = "id, case_id, title, body_md, note_type, pinned, tags_json, current_version, created_at, updated_at";

pub fn get(conn: &Connection, id: &str) -> AppResult<Note> {
    conn.query_row(&format!("SELECT {COLS} FROM investigation_notes WHERE id = ?1"), [id], row)
        .optional()?
        .map(decorate)
        .ok_or_else(|| AppError::NotFound(format!("note {id}")))
}

pub fn list(conn: &Connection, case_id: &str, note_type: &str, query: &str) -> AppResult<Vec<Note>> {
    let like = format!("%{}%", query.trim().replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_"));
    let mut st = conn.prepare(&format!(
        "SELECT {COLS} FROM investigation_notes WHERE case_id = ?1 AND (?2 = '' OR note_type = ?2)
           AND (?3 = '%%' OR title LIKE ?3 ESCAPE '\\' OR body_md LIKE ?3 ESCAPE '\\' OR tags_json LIKE ?3 ESCAPE '\\')
         ORDER BY pinned DESC, updated_at DESC"
    ))?;
    let rows = st.query_map(params![case_id, note_type, like], row)?;
    Ok(rows.collect::<Result<Vec<_>, _>>()?.into_iter().map(decorate).collect())
}

pub fn create(conn: &Connection, actor: &str, i: &NoteInput) -> AppResult<Note> {
    crate::core::cases::ensure_writable(conn, &i.case_id)?;
    let title = required("title", &i.title, 300)?;
    let body = optional("body", &i.body_md, 2_000_000)?;
    let t = one_of("note type", &i.note_type, NOTE_TYPES)?;
    let tags = crate::util::normalize_tags(&i.tags)?;
    let id = new_id("NOTE");
    let now = now_utc();
    let tx = conn.unchecked_transaction()?;
    tx.execute(
        "INSERT INTO investigation_notes (id, case_id, title, body_md, note_type, pinned, tags_json, current_version, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 1, ?8, ?8)",
        params![id, i.case_id, title, body, t, i.pinned as i64, serde_json::to_string(&tags)?, now],
    )?;
    tx.execute("INSERT INTO note_versions (note_id, version, title, body_md, saved_at) VALUES (?1, 1, ?2, ?3, ?4)", params![id, title, body, now])?;
    search::index(&tx, "note", &id, Some(&i.case_id), &title, &format!("{body} {}", tags.join(" ")))?;
    audit::append(&tx, actor, "note.create", "note", &id, Some(&i.case_id), serde_json::json!({ "type": t }))?;
    tx.commit()?;
    get(conn, &id)
}

pub fn update(conn: &Connection, actor: &str, id: &str, i: &NoteInput) -> AppResult<Note> {
    let before = get(conn, id)?;
    if before.case_id != i.case_id {
        return Err(AppError::Invalid("a note cannot be moved to another case".into()));
    }
    crate::core::cases::ensure_writable(conn, &i.case_id)?;
    let title = required("title", &i.title, 300)?;
    let body = optional("body", &i.body_md, 2_000_000)?;
    let t = one_of("note type", &i.note_type, NOTE_TYPES)?;
    let tags = crate::util::normalize_tags(&i.tags)?;
    let content_changed = title != before.title || body != before.body_md;
    let now = now_utc();
    let tx = conn.unchecked_transaction()?;
    let mut version = before.current_version;
    if content_changed {
        let last_saved: Option<String> = tx.query_row("SELECT saved_at FROM note_versions WHERE note_id = ?1 AND version = ?2", params![id, version], |r| r.get(0)).optional()?;
        let recent = last_saved
            .and_then(|s| chrono::DateTime::parse_from_rfc3339(&s).ok())
            .is_some_and(|t| (chrono::Utc::now() - t.with_timezone(&chrono::Utc)).num_seconds() < VERSION_COALESCE_SECS);
        if recent && !i.explicit {
            tx.execute("UPDATE note_versions SET title = ?3, body_md = ?4, saved_at = ?5 WHERE note_id = ?1 AND version = ?2", params![id, version, title, body, now])?;
        } else {
            version += 1;
            tx.execute("INSERT INTO note_versions (note_id, version, title, body_md, saved_at) VALUES (?1, ?2, ?3, ?4, ?5)", params![id, version, title, body, now])?;
        }
    }
    tx.execute(
        "UPDATE investigation_notes SET title = ?2, body_md = ?3, note_type = ?4, pinned = ?5, tags_json = ?6, current_version = ?7, updated_at = ?8 WHERE id = ?1",
        params![id, title, body, t, i.pinned as i64, serde_json::to_string(&tags)?, version, now],
    )?;
    search::index(&tx, "note", id, Some(&i.case_id), &title, &format!("{body} {}", tags.join(" ")))?;
    if i.explicit || version != before.current_version {
        audit::append(&tx, actor, "note.update", "note", id, Some(&i.case_id), serde_json::json!({ "version": version }))?;
    }
    tx.commit()?;
    get(conn, id)
}

pub fn delete(conn: &Connection, actor: &str, id: &str) -> AppResult<()> {
    let n = get(conn, id)?;
    crate::core::cases::ensure_writable(conn, &n.case_id)?;
    conn.execute("DELETE FROM investigation_notes WHERE id = ?1", [id])?;
    search::remove(conn, "note", id)?;
    audit::append(conn, actor, "note.delete", "note", id, Some(&n.case_id), serde_json::json!({ "title": n.title, "versions": n.current_version }))?;
    Ok(())
}

#[derive(Debug, Serialize)]
pub struct NoteVersion {
    pub version: i64,
    pub title: String,
    pub body_md: String,
    pub saved_at: String,
}

pub fn versions(conn: &Connection, id: &str) -> AppResult<Vec<NoteVersion>> {
    let mut st = conn.prepare("SELECT version, title, body_md, saved_at FROM note_versions WHERE note_id = ?1 ORDER BY version DESC")?;
    let rows = st.query_map([id], |r| Ok(NoteVersion { version: r.get(0)?, title: r.get(1)?, body_md: r.get(2)?, saved_at: r.get(3)? }))?;
    Ok(rows.collect::<Result<Vec<_>, _>>()?)
}

/// Notes in the case that reference an entity id (evidence, finding, IOC, …).
pub fn backlinks(conn: &Connection, case_id: &str, entity_id: &str) -> AppResult<Vec<Note>> {
    if !REF_RE.is_match(entity_id) {
        return Ok(vec![]);
    }
    let like = format!("%{entity_id}%");
    let mut st = conn.prepare(&format!("SELECT {COLS} FROM investigation_notes WHERE case_id = ?1 AND body_md LIKE ?2 ORDER BY updated_at DESC"))?;
    let rows = st.query_map(params![case_id, like], row)?;
    Ok(rows.collect::<Result<Vec<_>, _>>()?.into_iter().map(decorate).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_coalesce_and_explicit_saves() {
        let conn = crate::database::test_conn();
        let case = crate::core::cases::test_case(&conn).id;
        let mut i = NoteInput { case_id: case.clone(), title: "T".into(), body_md: "first".into(), note_type: "checklist".into(), pinned: false, tags: vec![], explicit: false };
        let n = create(&conn, "t", &i).unwrap();
        i.body_md = "second - [x] a\n- [ ] b\nsee EV-ABCDEFGHJKMN".into();
        let n2 = update(&conn, "t", &n.id, &i).unwrap();
        assert_eq!(n2.current_version, 1, "autosave within window coalesces");
        assert_eq!((n2.checklist_total, n2.checklist_done), (1, 0), "only line-start tasks count");
        i.body_md = "- [x] a\n- [ ] b\nsee EV-ABCDEFGHJKMN".into();
        i.explicit = true;
        let n3 = update(&conn, "t", &n.id, &i).unwrap();
        assert_eq!(n3.current_version, 2);
        assert_eq!((n3.checklist_total, n3.checklist_done), (2, 1));
        assert_eq!(n3.references, vec!["EV-ABCDEFGHJKMN"]);
        let vs = versions(&conn, &n.id).unwrap();
        assert_eq!(vs.len(), 2);
        assert_eq!(vs[1].body_md, "second - [x] a\n- [ ] b\nsee EV-ABCDEFGHJKMN");
        assert_eq!(backlinks(&conn, &case, "EV-ABCDEFGHJKMN").unwrap().len(), 1);
        assert!(backlinks(&conn, &case, "%").unwrap().is_empty());
    }
}
