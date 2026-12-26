//! Relationship graph. Nodes may be added from stored records; relationships
//! (edges) are only ever created by the investigator. Each edge is either
//! evidence-backed (must cite evidence in the case) or an explicit hypothesis.

use crate::audit;
use crate::error::{AppError, AppResult};
use crate::util::{new_id, now_utc, one_of, optional, required};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

pub const NODE_TYPES: &[&str] = &["case", "evidence", "domain", "ip", "url", "organization", "source", "email", "hash", "event", "note"];
pub const RELATIONS: &[&str] = &["references", "observed_in", "derived_from", "associated_with", "imported_from", "analyst_hypothesis"];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Node {
    pub id: String,
    pub case_id: String,
    pub node_type: String,
    pub label: String,
    pub ref_id: String,
    pub properties: serde_json::Value,
    pub pos_x: Option<f64>,
    pub pos_y: Option<f64>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Edge {
    pub id: String,
    pub case_id: String,
    pub source_node: String,
    pub target_node: String,
    pub relation: String,
    pub basis: String,
    pub evidence_id: Option<String>,
    pub notes: String,
    pub created_at: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Graph {
    pub nodes: Vec<Node>,
    pub edges: Vec<Edge>,
}

#[derive(Debug, Deserialize)]
pub struct NodeInput {
    pub case_id: String,
    pub node_type: String,
    pub label: String,
    #[serde(default)]
    pub ref_id: String,
    #[serde(default)]
    pub properties: serde_json::Value,
}

/// Add a node, or return the existing node with the same type and label.
pub fn add_node(conn: &Connection, actor: &str, i: &NodeInput) -> AppResult<Node> {
    crate::core::cases::ensure_writable(conn, &i.case_id)?;
    let t = one_of("node type", &i.node_type, NODE_TYPES)?;
    let label = required("label", &i.label, 500)?;
    if let Some(id) = conn.query_row("SELECT id FROM graph_nodes WHERE case_id = ?1 AND node_type = ?2 AND label = ?3", params![i.case_id, t, label], |r| r.get::<_, String>(0)).optional()? {
        return get_node(conn, &id);
    }
    let id = new_id("GN");
    let props = if i.properties.is_null() { serde_json::json!({}) } else { i.properties.clone() };
    if props.to_string().len() > 20_000 {
        return Err(AppError::Limit("node properties too large".into()));
    }
    conn.execute(
        "INSERT INTO graph_nodes (id, case_id, node_type, label, ref_id, properties_json, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![id, i.case_id, t, label, optional("ref id", &i.ref_id, 100)?, props.to_string(), now_utc()],
    )?;
    audit::append(conn, actor, "graph.node.add", "graph_node", &id, Some(&i.case_id), serde_json::json!({ "type": t }))?;
    get_node(conn, &id)
}

/// Create nodes (not edges) for stored records of a case: the case itself,
/// its evidence, OSINT findings of graphable types, and indicators.
pub fn import_case_entities(conn: &Connection, actor: &str, case_id: &str) -> AppResult<usize> {
    let case = crate::core::cases::ensure_writable(conn, case_id)?;
    let mut items: Vec<(String, String, String)> = vec![("case".into(), format!("{} — {}", case.id, case.title), case.id.clone())];
    {
        let mut st = conn.prepare("SELECT id, original_filename FROM evidence WHERE case_id = ?1")?;
        for r in st.query_map([case_id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))? {
            let (id, name) = r?;
            items.push(("evidence".into(), format!("{name} [{id}]"), id));
        }
        let mut st = conn.prepare("SELECT id, finding_type, value FROM osint_findings WHERE case_id = ?1 AND finding_type IN ('domain','ip','url','organization','email_address')")?;
        for r in st.query_map([case_id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?)))? {
            let (id, t, v) = r?;
            let nt = if t == "email_address" { "email".to_string() } else { t };
            items.push((nt, v, id));
        }
        let mut st = conn.prepare("SELECT id, ioc_type, normalized FROM indicators WHERE case_id = ?1")?;
        for r in st.query_map([case_id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?)))? {
            let (id, t, v) = r?;
            let nt = match t.as_str() {
                "ipv4" | "ipv6" => "ip",
                "domain" => "domain",
                "url" => "url",
                _ => "hash",
            };
            items.push((nt.into(), v, id));
        }
    }
    let tx = conn.unchecked_transaction()?;
    let mut added = 0;
    for (t, label, ref_id) in items {
        let label: String = label.chars().take(500).collect();
        let n = tx.execute(
            "INSERT OR IGNORE INTO graph_nodes (id, case_id, node_type, label, ref_id, properties_json, created_at) VALUES (?1, ?2, ?3, ?4, ?5, '{}', ?6)",
            params![new_id("GN"), case_id, t, label, ref_id, now_utc()],
        )?;
        added += n;
    }
    audit::append(&tx, actor, "graph.import_entities", "case", case_id, Some(case_id), serde_json::json!({ "nodes_added": added }))?;
    tx.commit()?;
    Ok(added)
}

#[derive(Debug, Deserialize)]
pub struct EdgeInput {
    pub case_id: String,
    pub source_node: String,
    pub target_node: String,
    pub relation: String,
    /// "evidence" (requires evidence_id) or "hypothesis".
    pub basis: String,
    #[serde(default)]
    pub evidence_id: Option<String>,
    #[serde(default)]
    pub notes: String,
}

pub fn add_edge(conn: &Connection, actor: &str, i: &EdgeInput) -> AppResult<Edge> {
    crate::core::cases::ensure_writable(conn, &i.case_id)?;
    let relation = one_of("relation", &i.relation, RELATIONS)?;
    let basis = one_of("basis", &i.basis, &["evidence", "hypothesis"])?;
    if relation == "analyst_hypothesis" && basis != "hypothesis" {
        return Err(AppError::Invalid("an 'analyst hypothesis' relation must have basis 'hypothesis'".into()));
    }
    let evidence_id = i.evidence_id.clone().filter(|s| !s.is_empty());
    if basis == "evidence" {
        let Some(ev) = &evidence_id else {
            return Err(AppError::Invalid("an evidence-backed relationship must cite supporting evidence".into()));
        };
        let n: i64 = conn.query_row("SELECT COUNT(*) FROM evidence WHERE id = ?1 AND case_id = ?2", params![ev, i.case_id], |r| r.get(0))?;
        if n == 0 {
            return Err(AppError::Invalid("supporting evidence must belong to the same case".into()));
        }
    }
    if basis == "hypothesis" && optional("notes", &i.notes, 5000)?.is_empty() {
        return Err(AppError::Invalid("describe the reasoning for a hypothesis relationship in the notes".into()));
    }
    for n in [&i.source_node, &i.target_node] {
        let node = get_node(conn, n)?;
        if node.case_id != i.case_id {
            return Err(AppError::Invalid("both nodes must belong to the case".into()));
        }
    }
    if i.source_node == i.target_node {
        return Err(AppError::Invalid("a node cannot be related to itself".into()));
    }
    let id = new_id("GE");
    conn.execute(
        "INSERT INTO graph_edges (id, case_id, source_node, target_node, relation, basis, evidence_id, notes, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![id, i.case_id, i.source_node, i.target_node, relation, basis, evidence_id, optional("notes", &i.notes, 5000)?, now_utc()],
    )
    .map_err(|e| match e {
        rusqlite::Error::SqliteFailure(f, _) if f.code == rusqlite::ErrorCode::ConstraintViolation => AppError::Conflict("this relationship already exists".into()),
        other => AppError::Db(other),
    })?;
    audit::append(conn, actor, "graph.edge.add", "graph_edge", &id, Some(&i.case_id), serde_json::json!({ "relation": relation, "basis": basis, "evidence_id": evidence_id }))?;
    let g = load(conn, &i.case_id)?;
    g.edges.into_iter().find(|e| e.id == id).ok_or_else(|| AppError::NotFound(id))
}

pub fn delete_edge(conn: &Connection, actor: &str, id: &str) -> AppResult<()> {
    let case_id: String = conn.query_row("SELECT case_id FROM graph_edges WHERE id = ?1", [id], |r| r.get(0)).optional()?.ok_or_else(|| AppError::NotFound(format!("edge {id}")))?;
    crate::core::cases::ensure_writable(conn, &case_id)?;
    conn.execute("DELETE FROM graph_edges WHERE id = ?1", [id])?;
    audit::append(conn, actor, "graph.edge.delete", "graph_edge", id, Some(&case_id), serde_json::json!({}))?;
    Ok(())
}

pub fn delete_node(conn: &Connection, actor: &str, id: &str) -> AppResult<()> {
    let n = get_node(conn, id)?;
    crate::core::cases::ensure_writable(conn, &n.case_id)?;
    conn.execute("DELETE FROM graph_nodes WHERE id = ?1", [id])?;
    audit::append(conn, actor, "graph.node.delete", "graph_node", id, Some(&n.case_id), serde_json::json!({ "label": n.label }))?;
    Ok(())
}

pub fn save_positions(conn: &Connection, case_id: &str, positions: &[(String, f64, f64)]) -> AppResult<()> {
    let tx = conn.unchecked_transaction()?;
    for (id, x, y) in positions {
        if x.is_finite() && y.is_finite() {
            tx.execute("UPDATE graph_nodes SET pos_x = ?3, pos_y = ?4 WHERE id = ?1 AND case_id = ?2", params![id, case_id, x, y])?;
        }
    }
    tx.commit()?;
    Ok(())
}

fn node_row(r: &rusqlite::Row) -> rusqlite::Result<Node> {
    Ok(Node {
        id: r.get(0)?,
        case_id: r.get(1)?,
        node_type: r.get(2)?,
        label: r.get(3)?,
        ref_id: r.get(4)?,
        properties: serde_json::from_str(&r.get::<_, String>(5)?).unwrap_or_default(),
        pos_x: r.get(6)?,
        pos_y: r.get(7)?,
        created_at: r.get(8)?,
    })
}

pub fn get_node(conn: &Connection, id: &str) -> AppResult<Node> {
    conn.query_row("SELECT id, case_id, node_type, label, ref_id, properties_json, pos_x, pos_y, created_at FROM graph_nodes WHERE id = ?1", [id], node_row)
        .optional()?
        .ok_or_else(|| AppError::NotFound(format!("graph node {id}")))
}

pub fn load(conn: &Connection, case_id: &str) -> AppResult<Graph> {
    let mut st = conn.prepare("SELECT id, case_id, node_type, label, ref_id, properties_json, pos_x, pos_y, created_at FROM graph_nodes WHERE case_id = ?1 ORDER BY created_at")?;
    let nodes = st.query_map([case_id], node_row)?.collect::<Result<Vec<_>, _>>()?;
    let mut st = conn.prepare("SELECT id, case_id, source_node, target_node, relation, basis, evidence_id, notes, created_at FROM graph_edges WHERE case_id = ?1 ORDER BY created_at")?;
    let edges = st
        .query_map([case_id], |r| {
            Ok(Edge { id: r.get(0)?, case_id: r.get(1)?, source_node: r.get(2)?, target_node: r.get(3)?, relation: r.get(4)?, basis: r.get(5)?, evidence_id: r.get(6)?, notes: r.get(7)?, created_at: r.get(8)? })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Graph { nodes, edges })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edges_require_basis_and_no_auto_relationships() {
        let conn = crate::database::test_conn();
        let case = crate::core::cases::test_case(&conn).id;
        let added = import_case_entities(&conn, "t", &case).unwrap();
        assert_eq!(added, 1);
        assert!(load(&conn, &case).unwrap().edges.is_empty(), "importing entities never creates relationships");
        let a = add_node(&conn, "t", &NodeInput { case_id: case.clone(), node_type: "domain".into(), label: "a.test".into(), ref_id: String::new(), properties: serde_json::Value::Null }).unwrap();
        let b = add_node(&conn, "t", &NodeInput { case_id: case.clone(), node_type: "ip".into(), label: "192.0.2.1".into(), ref_id: String::new(), properties: serde_json::Value::Null }).unwrap();
        let again = add_node(&conn, "t", &NodeInput { case_id: case.clone(), node_type: "domain".into(), label: "a.test".into(), ref_id: String::new(), properties: serde_json::Value::Null }).unwrap();
        assert_eq!(a.id, again.id);
        let mk = |basis: &str, rel: &str, ev: Option<String>, notes: &str| EdgeInput { case_id: case.clone(), source_node: a.id.clone(), target_node: b.id.clone(), relation: rel.into(), basis: basis.into(), evidence_id: ev, notes: notes.into() };
        assert!(add_edge(&conn, "t", &mk("evidence", "associated_with", None, "")).is_err(), "evidence basis needs evidence");
        assert!(add_edge(&conn, "t", &mk("evidence", "associated_with", Some("EV-NOPE".into()), "")).is_err());
        assert!(add_edge(&conn, "t", &mk("evidence", "analyst_hypothesis", None, "x")).is_err());
        assert!(add_edge(&conn, "t", &mk("hypothesis", "associated_with", None, "")).is_err(), "hypothesis needs reasoning");
        let e = add_edge(&conn, "t", &mk("hypothesis", "analyst_hypothesis", None, "Resolved together in DNS export")).unwrap();
        assert_eq!(e.basis, "hypothesis");
        assert!(matches!(add_edge(&conn, "t", &mk("hypothesis", "analyst_hypothesis", None, "dup")), Err(AppError::Conflict(_))));
        save_positions(&conn, &case, &[(a.id.clone(), 10.0, 20.0)]).unwrap();
        assert_eq!(get_node(&conn, &a.id).unwrap().pos_x, Some(10.0));
        delete_node(&conn, "t", &b.id).unwrap();
        assert!(load(&conn, &case).unwrap().edges.is_empty(), "edges cascade with nodes");
    }
}
