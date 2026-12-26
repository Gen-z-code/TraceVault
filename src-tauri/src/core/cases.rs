//! Case management.

use crate::audit;
use crate::database::search;
use crate::error::{AppError, AppResult};
use crate::util::{now_utc, one_of, optional, random_base32, required};
use chrono::Datelike;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

pub const CATEGORIES: &[&str] = &["cybercrime", "osint", "fraud", "phishing", "mobile_forensics", "incident_response", "web_security", "academic", "custom"];
pub const STATUSES: &[&str] = &["open", "active", "on_hold", "closed", "archived"];
pub const PRIORITIES: &[&str] = &["low", "medium", "high", "critical"];
pub const CONFIDENTIALITY: &[&str] = &["public", "internal", "confidential", "restricted"];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Case {
    pub id: String,
    pub title: String,
    pub category: String,
    pub custom_category: String,
    pub status: String,
    pub priority: String,
    pub description: String,
    pub scope: String,
    pub authorization_basis: String,
    pub investigators: String,
    pub confidentiality: String,
    pub created_at: String,
    pub updated_at: String,
    pub archived_at: Option<String>,
    pub tags: Vec<String>,
    #[serde(default)]
    pub evidence_count: i64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CaseInput {
    pub title: String,
    pub category: String,
    #[serde(default)]
    pub custom_category: String,
    #[serde(default = "default_status")]
    pub status: String,
    #[serde(default = "default_priority")]
    pub priority: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub scope: String,
    #[serde(default)]
    pub authorization_basis: String,
    #[serde(default)]
    pub investigators: String,
    #[serde(default = "default_conf")]
    pub confidentiality: String,
    #[serde(default)]
    pub tags: Vec<String>,
}
fn default_status() -> String {
    "open".into()
}
fn default_priority() -> String {
    "medium".into()
}
fn default_conf() -> String {
    "confidential".into()
}

struct Validated {
    title: String,
    category: String,
    custom_category: String,
    status: String,
    priority: String,
    description: String,
    scope: String,
    authorization_basis: String,
    investigators: String,
    confidentiality: String,
    tags: Vec<String>,
}

fn validate(i: &CaseInput) -> AppResult<Validated> {
    let category = one_of("category", &i.category, CATEGORIES)?;
    let custom_category = optional("custom category", &i.custom_category, 100)?;
    if category == "custom" && custom_category.is_empty() {
        return Err(AppError::Invalid("custom category name is required for custom investigations".into()));
    }
    Ok(Validated {
        title: required("title", &i.title, 300)?,
        category,
        custom_category,
        status: one_of("status", &i.status, STATUSES)?,
        priority: one_of("priority", &i.priority, PRIORITIES)?,
        description: optional("description", &i.description, 20_000)?,
        scope: optional("scope", &i.scope, 20_000)?,
        authorization_basis: optional("authorization", &i.authorization_basis, 10_000)?,
        investigators: optional("investigators", &i.investigators, 2_000)?,
        confidentiality: one_of("confidentiality", &i.confidentiality, CONFIDENTIALITY)?,
        tags: crate::util::normalize_tags(&i.tags)?,
    })
}

/// Generate `TV-YYYY-XXXXXX` (6 Crockford base32 chars = ~1.07 billion values
/// per year), retrying until unused. The PRIMARY KEY is the final guard.
pub fn generate_case_id(conn: &Connection) -> AppResult<String> {
    let year = chrono::Utc::now().year();
    for _ in 0..32 {
        let id = format!("TV-{year:04}-{}", random_base32(6));
        let exists: Option<String> = conn.query_row("SELECT id FROM cases WHERE id = ?1", [&id], |r| r.get(0)).optional()?;
        if exists.is_none() {
            return Ok(id);
        }
    }
    Err(AppError::Conflict("could not allocate a unique case id".into()))
}

fn set_tags(conn: &Connection, case_id: &str, tags: &[String]) -> AppResult<()> {
    conn.execute("DELETE FROM case_tags WHERE case_id = ?1", [case_id])?;
    for t in tags {
        conn.execute("INSERT INTO case_tags (case_id, tag) VALUES (?1, ?2)", params![case_id, t])?;
    }
    Ok(())
}

fn reindex(conn: &Connection, c: &Case) -> AppResult<()> {
    let body = format!("{}\n{}\n{}\n{}\n{}\n{}", c.description, c.scope, c.authorization_basis, c.investigators, c.tags.join(" "), c.id);
    search::index(conn, "case", &c.id, Some(&c.id), &c.title, &body)
}

pub fn create(conn: &Connection, actor: &str, input: &CaseInput) -> AppResult<Case> {
    let v = validate(input)?;
    let tx = conn.unchecked_transaction()?;
    let id = generate_case_id(&tx)?;
    let now = now_utc();
    tx.execute(
        "INSERT INTO cases (id, title, category, custom_category, status, priority, description, scope, authorization_basis, investigators, confidentiality, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?12)",
        params![id, v.title, v.category, v.custom_category, v.status, v.priority, v.description, v.scope, v.authorization_basis, v.investigators, v.confidentiality, now],
    )?;
    set_tags(&tx, &id, &v.tags)?;
    let c = get(&tx, &id)?;
    reindex(&tx, &c)?;
    audit::append(&tx, actor, "case.create", "case", &id, Some(&id), serde_json::json!({ "title": c.title, "category": c.category }))?;
    tx.commit()?;
    Ok(c)
}

pub fn update(conn: &Connection, actor: &str, id: &str, input: &CaseInput) -> AppResult<Case> {
    let v = validate(input)?;
    let before = get(conn, id)?;
    if before.status == "archived" && v.status == "archived" {
        return Err(AppError::Conflict("archived cases are read-only; reopen the case to edit it".into()));
    }
    let tx = conn.unchecked_transaction()?;
    let now = now_utc();
    let archived_at: Option<String> = if v.status == "archived" { before.archived_at.clone().or(Some(now.clone())) } else { None };
    tx.execute(
        "UPDATE cases SET title=?2, category=?3, custom_category=?4, status=?5, priority=?6, description=?7, scope=?8,
         authorization_basis=?9, investigators=?10, confidentiality=?11, updated_at=?12, archived_at=?13 WHERE id=?1",
        params![id, v.title, v.category, v.custom_category, v.status, v.priority, v.description, v.scope, v.authorization_basis, v.investigators, v.confidentiality, now, archived_at],
    )?;
    set_tags(&tx, id, &v.tags)?;
    let c = get(&tx, id)?;
    reindex(&tx, &c)?;
    let mut changed = Vec::new();
    for (f, a, b) in [
        ("title", &before.title, &c.title),
        ("category", &before.category, &c.category),
        ("status", &before.status, &c.status),
        ("priority", &before.priority, &c.priority),
        ("scope", &before.scope, &c.scope),
        ("authorization_basis", &before.authorization_basis, &c.authorization_basis),
        ("confidentiality", &before.confidentiality, &c.confidentiality),
    ] {
        if a != b {
            changed.push(f);
        }
    }
    audit::append(&tx, actor, "case.update", "case", id, Some(id), serde_json::json!({ "changed": changed }))?;
    tx.commit()?;
    Ok(c)
}

/// Archive or reopen a case (status transition only).
pub fn set_status(conn: &Connection, actor: &str, id: &str, status: &str) -> AppResult<Case> {
    one_of("status", status, STATUSES)?;
    let before = get(conn, id)?;
    let now = now_utc();
    let archived_at: Option<String> = if status == "archived" { Some(now.clone()) } else { None };
    let tx = conn.unchecked_transaction()?;
    tx.execute("UPDATE cases SET status = ?2, updated_at = ?3, archived_at = ?4 WHERE id = ?1", params![id, status, now, archived_at])?;
    let action = match (before.status.as_str(), status) {
        (_, "archived") => "case.archive",
        ("archived", _) => "case.reopen",
        _ => "case.status",
    };
    audit::append(&tx, actor, action, "case", id, Some(id), serde_json::json!({ "from": before.status, "to": status }))?;
    tx.commit()?;
    get(conn, id)
}

fn row_to_case(r: &rusqlite::Row) -> rusqlite::Result<Case> {
    Ok(Case {
        id: r.get(0)?,
        title: r.get(1)?,
        category: r.get(2)?,
        custom_category: r.get(3)?,
        status: r.get(4)?,
        priority: r.get(5)?,
        description: r.get(6)?,
        scope: r.get(7)?,
        authorization_basis: r.get(8)?,
        investigators: r.get(9)?,
        confidentiality: r.get(10)?,
        created_at: r.get(11)?,
        updated_at: r.get(12)?,
        archived_at: r.get(13)?,
        tags: r.get::<_, Option<String>>(14)?.map(|s| s.split('\u{1f}').filter(|t| !t.is_empty()).map(String::from).collect()).unwrap_or_default(),
        evidence_count: r.get(15)?,
    })
}

const SELECT: &str = "SELECT c.id, c.title, c.category, c.custom_category, c.status, c.priority, c.description, c.scope,
    c.authorization_basis, c.investigators, c.confidentiality, c.created_at, c.updated_at, c.archived_at,
    (SELECT group_concat(tag, char(31)) FROM (SELECT tag FROM case_tags WHERE case_id = c.id ORDER BY tag)),
    (SELECT COUNT(*) FROM evidence e WHERE e.case_id = c.id)
    FROM cases c";

pub fn get(conn: &Connection, id: &str) -> AppResult<Case> {
    conn.query_row(&format!("{SELECT} WHERE c.id = ?1"), [id], row_to_case)
        .optional()?
        .ok_or_else(|| AppError::NotFound(format!("case {id}")))
}

pub fn ensure_writable(conn: &Connection, id: &str) -> AppResult<Case> {
    let c = get(conn, id)?;
    if c.status == "archived" {
        return Err(AppError::Conflict(format!("case {id} is archived; reopen it before adding or changing records")));
    }
    Ok(c)
}

#[derive(Debug, Default, Deserialize)]
pub struct CaseFilter {
    #[serde(default)]
    pub query: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub tag: String,
    #[serde(default)]
    pub include_archived: bool,
    #[serde(default)]
    pub sort: String,
}

pub fn list(conn: &Connection, f: &CaseFilter) -> AppResult<Vec<Case>> {
    let order = match f.sort.as_str() {
        "title" => "c.title COLLATE NOCASE ASC",
        "created" => "c.created_at DESC",
        "priority" => "CASE c.priority WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, c.updated_at DESC",
        _ => "c.updated_at DESC",
    };
    let like = format!("%{}%", f.query.trim().replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_"));
    let sql = format!(
        "{SELECT} WHERE (?1 = '%%' OR c.title LIKE ?1 ESCAPE '\\' OR c.id LIKE ?1 ESCAPE '\\' OR c.description LIKE ?1 ESCAPE '\\')
           AND (?2 = '' OR c.status = ?2)
           AND (?3 = '' OR c.category = ?3)
           AND (?4 = '' OR EXISTS (SELECT 1 FROM case_tags t WHERE t.case_id = c.id AND t.tag = ?4))
           AND (?5 = 1 OR ?2 = 'archived' OR c.status <> 'archived')
         ORDER BY {order}"
    );
    let mut st = conn.prepare(&sql)?;
    let rows = st.query_map(params![like, f.status, f.category, f.tag.trim().to_lowercase(), f.include_archived as i64], row_to_case)?;
    Ok(rows.collect::<Result<Vec<_>, _>>()?)
}

pub fn all_tags(conn: &Connection) -> AppResult<Vec<(String, i64)>> {
    let mut st = conn.prepare("SELECT tag, COUNT(*) FROM case_tags GROUP BY tag ORDER BY COUNT(*) DESC, tag")?;
    let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
    Ok(rows.collect::<Result<Vec<_>, _>>()?)
}

#[cfg(test)]
pub fn test_case(conn: &Connection) -> Case {
    create(
        conn,
        "tester",
        &CaseInput {
            title: "Synthetic test case".into(),
            category: "osint".into(),
            custom_category: String::new(),
            status: "open".into(),
            priority: "medium".into(),
            description: "Synthetic data only".into(),
            scope: "Test scope".into(),
            authorization_basis: "Unit test".into(),
            investigators: "Tester".into(),
            confidentiality: "confidential".into(),
            tags: vec!["test".into()],
        },
    )
    .unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_get_update_archive_reopen() {
        let conn = crate::database::test_conn();
        let c = test_case(&conn);
        assert!(regex::Regex::new(r"^TV-\d{4}-[0-9A-Z]{6}$").unwrap().is_match(&c.id));
        assert_eq!(c.tags, vec!["test"]);
        let mut input = CaseInput {
            title: "Renamed".into(),
            category: "phishing".into(),
            custom_category: String::new(),
            status: "active".into(),
            priority: "high".into(),
            description: String::new(),
            scope: String::new(),
            authorization_basis: String::new(),
            investigators: String::new(),
            confidentiality: "restricted".into(),
            tags: vec!["Alpha".into(), "beta".into()],
        };
        let u = update(&conn, "tester", &c.id, &input).unwrap();
        assert_eq!(u.title, "Renamed");
        assert_eq!(u.tags, vec!["alpha", "beta"]);
        let a = set_status(&conn, "tester", &c.id, "archived").unwrap();
        assert!(a.archived_at.is_some());
        assert!(ensure_writable(&conn, &c.id).is_err());
        assert!(list(&conn, &CaseFilter::default()).unwrap().is_empty());
        assert_eq!(list(&conn, &CaseFilter { include_archived: true, ..Default::default() }).unwrap().len(), 1);
        let r = set_status(&conn, "tester", &c.id, "open").unwrap();
        assert!(r.archived_at.is_none());
        input.category = "custom".into();
        assert!(update(&conn, "tester", &c.id, &input).is_err(), "custom category needs a name");
        assert!(crate::audit::verify(&conn).unwrap().ok);
    }

    #[test]
    fn validation_and_search_filters() {
        let conn = crate::database::test_conn();
        let bad = CaseInput { title: "  ".into(), category: "osint".into(), custom_category: String::new(), status: "open".into(), priority: "low".into(), description: String::new(), scope: String::new(), authorization_basis: String::new(), investigators: String::new(), confidentiality: "internal".into(), tags: vec![] };
        assert!(create(&conn, "t", &bad).is_err());
        let bad2 = CaseInput { title: "x".into(), category: "hacking".into(), ..bad };
        assert!(create(&conn, "t", &bad2).is_err());
        let c = test_case(&conn);
        let found = list(&conn, &CaseFilter { query: "synthetic".into(), ..Default::default() }).unwrap();
        assert_eq!(found.len(), 1);
        // LIKE wildcards in user input are escaped.
        assert!(list(&conn, &CaseFilter { query: "%".into(), ..Default::default() }).unwrap().is_empty());
        assert_eq!(list(&conn, &CaseFilter { tag: "TEST".into(), ..Default::default() }).unwrap()[0].id, c.id);
    }

    #[test]
    fn case_ids_unique() {
        let conn = crate::database::test_conn();
        let mut ids = std::collections::HashSet::new();
        for _ in 0..50 {
            assert!(ids.insert(test_case(&conn).id));
        }
    }
}
