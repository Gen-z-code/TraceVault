//! Report generation (PDF, HTML, Markdown, JSON, CSV) and redaction.
//!
//! Reports are assembled only from stored case data and text the
//! investigator wrote. Narrative sections the investigator left empty are
//! marked "Not provided by the investigator" — nothing is generated or
//! inferred. Redaction is applied to the model before rendering and then
//! verified against the rendered bytes; a report that still contains a
//! redacted value is never written.

pub mod model;
pub mod pdf;

use crate::analysis;
use crate::audit::{self, custody};
use crate::core::{cases, graph, ioc, notes, osint, timeline};
use crate::database::{settings, Workspace};
use crate::error::{AppError, AppResult};
use crate::evidence;
use crate::security::paths;
use crate::util::{new_id, now_utc};
use model::{Block, RedactionSpec, Redactor, ReportDoc, Section};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::io::Write;
use std::path::{Path, PathBuf};

/// Neutralise spreadsheet formula injection in CSV cells: values beginning
/// with `=`, `+`, `-`, `@`, tab or CR are prefixed with a single quote.
pub fn csv_safe(s: &str) -> String {
    match s.chars().next() {
        Some('=' | '+' | '-' | '@' | '\t' | '\r') => format!("'{s}"),
        _ => s.to_string(),
    }
}

pub const SECTION_TITLES: &[(&str, &str)] = &[
    ("cover", "Cover Page"),
    ("case_information", "Case Information"),
    ("investigator", "Investigator Details"),
    ("executive_summary", "Executive Summary"),
    ("objectives", "Investigation Objectives"),
    ("scope_authorization", "Scope and Authorization"),
    ("methodology", "Methodology"),
    ("evidence_inventory", "Evidence Inventory"),
    ("osint_findings", "OSINT Findings"),
    ("technical_analysis", "Technical Analysis"),
    ("timeline", "Timeline"),
    ("relationships", "Relationship Analysis"),
    ("ioc_summary", "Indicators of Compromise"),
    ("chain_of_custody", "Chain of Custody"),
    ("findings_confidence", "Findings and Confidence"),
    ("limitations", "Limitations"),
    ("recommendations", "Recommendations"),
    ("conclusion", "Conclusion"),
    ("appendices", "Appendices"),
];

pub const FORMATS: &[&str] = &["pdf", "html", "markdown", "json", "csv"];
const NARRATIVE: &[&str] = &["executive_summary", "objectives", "methodology", "limitations", "recommendations", "conclusion"];
const NOT_PROVIDED: &str = "Not provided by the investigator.";
const MAX_TIMELINE_ROWS: usize = 2000;

#[derive(Debug, Clone, Deserialize)]
pub struct ReportRequest {
    pub case_id: String,
    pub format: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub template_id: Option<String>,
    /// Explicit section list; overrides the template when non-empty.
    #[serde(default)]
    pub sections: Vec<String>,
    /// Investigator-written narrative, keyed by section.
    #[serde(default)]
    pub narrative: HashMap<String, String>,
    #[serde(default)]
    pub redaction: RedactionSpec,
    #[serde(default = "yes")]
    pub include_hypotheses: bool,
    /// Display timezone label for the cover (all times are printed in UTC).
    #[serde(default)]
    pub export_path: Option<String>,
}
fn yes() -> bool {
    true
}

#[derive(Debug, Clone, Serialize)]
pub struct ReportRecord {
    pub id: String,
    pub case_id: String,
    pub title: String,
    pub format: String,
    pub file_path: String,
    pub sha256: String,
    pub sections: Vec<String>,
    pub redacted: bool,
    pub redactions: serde_json::Value,
    pub generated_at: String,
    pub generated_by: String,
    pub exported_to: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Template {
    pub id: String,
    pub name: String,
    pub sections: Vec<String>,
}

pub fn list_templates(conn: &Connection) -> AppResult<Vec<Template>> {
    let mut st = conn.prepare("SELECT id, name, sections_json FROM report_templates ORDER BY name")?;
    let rows = st.query_map([], |r| Ok(Template { id: r.get(0)?, name: r.get(1)?, sections: serde_json::from_str(&r.get::<_, String>(2)?).unwrap_or_default() }))?;
    Ok(rows.collect::<Result<_, _>>()?)
}

fn title_of(key: &str) -> String {
    SECTION_TITLES.iter().find(|(k, _)| *k == key).map(|(_, t)| t.to_string()).unwrap_or_else(|| key.to_string())
}

fn human_size(n: i64) -> String {
    let n = n as f64;
    if n >= 1073741824.0 {
        format!("{:.2} GiB", n / 1073741824.0)
    } else if n >= 1048576.0 {
        format!("{:.2} MiB", n / 1048576.0)
    } else if n >= 1024.0 {
        format!("{:.1} KiB", n / 1024.0)
    } else {
        format!("{n} B")
    }
}

fn opt(s: &Option<String>) -> String {
    s.clone().unwrap_or_else(|| "-".into())
}

fn kv(pairs: &[(&str, String)]) -> Block {
    Block::KeyValues(pairs.iter().map(|(k, v)| (k.to_string(), if v.trim().is_empty() { "-".into() } else { v.clone() })).collect())
}

/// Assemble the report model from stored data.
pub fn build_doc(conn: &Connection, req: &ReportRequest) -> AppResult<ReportDoc> {
    let case = cases::get(conn, &req.case_id)?;
    let s = settings::load(conn)?;
    let sections: Vec<String> = if !req.sections.is_empty() {
        req.sections.clone()
    } else if let Some(t) = &req.template_id {
        list_templates(conn)?.into_iter().find(|x| &x.id == t).ok_or_else(|| AppError::NotFound(format!("template {t}")))?.sections
    } else {
        SECTION_TITLES.iter().map(|(k, _)| k.to_string()).collect()
    };
    for k in &sections {
        if !SECTION_TITLES.iter().any(|(x, _)| x == k) {
            return Err(AppError::Invalid(format!("unknown report section '{k}'")));
        }
    }
    let now = now_utc();
    let title = if req.title.trim().is_empty() { format!("Investigation Report — {}", case.title) } else { crate::util::clean_line(&req.title, 300) };
    let actor = s.actor();
    let investigator = &s.investigator;

    let evidence = evidence::list(conn, Some(&case.id), "", "")?;
    let findings = osint::list(conn, &osint::FindingFilter { case_id: case.id.clone(), finding_type: String::new(), classification: String::new(), confidence: String::new(), tag: String::new(), query: String::new() })?;
    let findings: Vec<_> = findings.into_iter().filter(|f| req.include_hypotheses || f.classification != "hypothesis").collect();
    let tl = timeline::list(conn, &timeline::TimelineFilter { case_id: case.id.clone(), include_missing: true, limit: Some((MAX_TIMELINE_ROWS + 1) as u32), ..Default::default() })?;
    let g = graph::load(conn, &case.id)?;
    let inds = ioc::list(conn, &case.id, "", "")?;
    let custody_events = custody::list(conn, Some(&case.id), None)?;
    let custody_ok = custody::verify(conn)?;
    let audit_ok = audit::verify(conn)?;
    let logs = analysis::list_log_imports(conn, &case.id)?;
    let log_findings = analysis::list_findings(conn, &case.id, None)?;
    let caps = analysis::list_captures(conn, &case.id)?;
    let emails = analysis::list_emails_full(conn, &case.id)?;
    let docs = analysis::list_documents(conn, &case.id)?;
    let android = analysis::list_android(conn, &case.id)?;
    let conclusion_notes = notes::list(conn, &case.id, "conclusion", "")?;

    let mut out = Vec::new();
    for key in &sections {
        let mut b: Vec<Block> = Vec::new();
        match key.as_str() {
            "cover" => {}
            "case_information" => {
                b.push(kv(&[
                    ("Case ID", case.id.clone()),
                    ("Title", case.title.clone()),
                    ("Category", if case.category == "custom" { case.custom_category.clone() } else { case.category.clone() }),
                    ("Status", case.status.clone()),
                    ("Priority", case.priority.clone()),
                    ("Confidentiality", case.confidentiality.clone()),
                    ("Created (UTC)", case.created_at.clone()),
                    ("Last updated (UTC)", case.updated_at.clone()),
                    ("Tags", case.tags.join(", ")),
                ]));
                if !case.description.trim().is_empty() {
                    b.push(Block::Sub("Description".into()));
                    b.push(Block::Para(case.description.clone()));
                }
            }
            "investigator" => {
                b.push(kv(&[
                    ("Report prepared by", investigator.name.clone()),
                    ("Investigator ID", investigator.investigator_id.clone()),
                    ("Organization", investigator.organization.clone()),
                    ("Role", investigator.role.clone()),
                    ("Case investigators", case.investigators.clone()),
                ]));
            }
            "scope_authorization" => {
                b.push(Block::Sub("Scope".into()));
                b.push(Block::Para(if case.scope.trim().is_empty() { NOT_PROVIDED.into() } else { case.scope.clone() }));
                b.push(Block::Sub("Authorization basis".into()));
                b.push(Block::Para(if case.authorization_basis.trim().is_empty() { NOT_PROVIDED.into() } else { case.authorization_basis.clone() }));
            }
            k if NARRATIVE.contains(&k) => {
                let text = req.narrative.get(k).map(|t| t.trim().to_string()).unwrap_or_default();
                let text = if text.is_empty() && k == "conclusion" && !conclusion_notes.is_empty() {
                    conclusion_notes.iter().map(|n| format!("{}\n{}", n.title, n.body_md)).collect::<Vec<_>>().join("\n\n")
                } else {
                    text
                };
                if text.is_empty() {
                    b.push(Block::Note(NOT_PROVIDED.into()));
                } else {
                    b.push(Block::Para(text));
                }
                if k == "methodology" {
                    b.push(Block::Sub("Recorded processing steps".into()));
                    let mut steps = vec![format!("{} evidence item(s) were copied into the content-addressed evidence vault and hashed with SHA-256 during a single streaming read; vault copies are read-only.", evidence.len())];
                    if !logs.is_empty() {
                        steps.push(format!("{} log file(s) were parsed locally; {} detection finding(s) were produced by deterministic rules (each finding lists the rule and the reason).", logs.len(), log_findings.len()));
                    }
                    if !caps.is_empty() {
                        steps.push(format!("{} packet capture(s) were decoded offline (no live capture, no payload decryption).", caps.len()));
                    }
                    if !emails.is_empty() {
                        steps.push(format!("{} e-mail artifact(s) were parsed; authentication results are reported as recorded in the headers, not independently verified.", emails.len()));
                    }
                    if !docs.is_empty() {
                        steps.push(format!("{} document(s) were analysed without executing macros, scripts or embedded objects.", docs.len()));
                    }
                    if !android.is_empty() {
                        steps.push(format!("{} Android artifact(s) were parsed from previously acquired exports; SQLite databases were opened read-only and immutable.", android.len()));
                    }
                    steps.push("Integrity of the audit log and chain of custody is protected by SHA-256 hash chains; verification results are listed in this report.".into());
                    b.push(Block::List(steps));
                }
                if k == "limitations" {
                    let mut lim = Vec::new();
                    let uncertain = tl.iter().filter(|e| matches!(e.timestamp_quality.as_str(), "uncertain" | "conflicting" | "missing")).count();
                    if uncertain > 0 {
                        lim.push(format!("{uncertain} timeline event(s) have uncertain, conflicting or missing timestamps."));
                    }
                    let errs: i64 = logs.iter().map(|l| l.error_count).sum();
                    if errs > 0 {
                        lim.push(format!("{errs} log line(s) could not be parsed and are retained as unparsed raw lines."));
                    }
                    if logs.iter().any(|l| l.truncated) || caps.iter().any(|c| c.truncated) {
                        lim.push("At least one log or capture analysis was truncated at a safety limit.".into());
                    }
                    let hyp = g.edges.iter().filter(|e| e.basis == "hypothesis").count();
                    if hyp > 0 {
                        lim.push(format!("{hyp} relationship(s) are analyst hypotheses, not evidence-backed links."));
                    }
                    lim.push("Embedded metadata, e-mail headers and log contents can be altered by anyone who handled the material before acquisition.".into());
                    lim.push("This report does not by itself establish legal admissibility.".into());
                    b.push(Block::Sub("Recorded limitations".into()));
                    b.push(Block::List(lim));
                }
            }
            "evidence_inventory" => {
                b.push(Block::Table {
                    headers: ["Evidence ID", "File", "Type", "Size", "SHA-256", "Imported (UTC)", "Integrity", "Last verified"].map(String::from).to_vec(),
                    rows: evidence.iter().map(|e| vec![e.id.clone(), e.original_filename.clone(), e.evidence_type.clone(), human_size(e.file_size), e.sha256.clone(), e.imported_at.clone(), e.integrity_status.clone(), opt(&e.last_verified_at)]).collect(),
                });
                for e in &evidence {
                    if !e.source_description.trim().is_empty() || !e.notes.trim().is_empty() {
                        b.push(Block::Note(format!("{} — source: {}; notes: {}", e.id, e.source_description, e.notes)));
                    }
                }
            }
            "osint_findings" => {
                b.push(Block::Table {
                    headers: ["Type", "Value", "Classification", "Confidence", "Source", "Observed", "Description"].map(String::from).to_vec(),
                    rows: findings.iter().map(|f| vec![f.finding_type.clone(), f.value.clone(), f.classification.clone(), f.confidence.clone(), f.source_title.clone().unwrap_or_default(), opt(&f.observed_at), f.description.clone()]).collect(),
                });
                if findings.iter().any(|f| f.finding_type == "username") {
                    b.push(Block::Note(osint::USERNAME_CAVEAT.into()));
                }
                if !req.include_hypotheses {
                    b.push(Block::Note("Findings classified as hypotheses were excluded from this report.".into()));
                }
            }
            "technical_analysis" => {
                if logs.is_empty() && caps.is_empty() && emails.is_empty() && docs.is_empty() && android.is_empty() {
                    b.push(Block::Note("No technical analyses have been recorded for this case.".into()));
                }
                if !logs.is_empty() {
                    b.push(Block::Sub("Security logs".into()));
                    b.push(Block::Table {
                        headers: ["File", "Format", "Lines", "Parsed", "Unparsed", "Findings", "Assumed TZ"].map(String::from).to_vec(),
                        rows: logs.iter().map(|l| vec![l.filename.clone(), l.format.clone(), l.line_count.to_string(), l.parsed_count.to_string(), l.error_count.to_string(), l.finding_count.to_string(), l.assumed_tz.clone()]).collect(),
                    });
                    if !log_findings.is_empty() {
                        b.push(Block::Table {
                            headers: ["Severity", "Rule", "Reason", "Events", "First seen", "Last seen"].map(String::from).to_vec(),
                            rows: log_findings.iter().take(500).map(|f| vec![f.severity.clone(), f.rule_name.clone(), f.reason.clone(), f.event_count.to_string(), opt(&f.first_ts), opt(&f.last_ts)]).collect(),
                        });
                    }
                }
                if !caps.is_empty() {
                    b.push(Block::Sub("Network captures".into()));
                    for c in &caps {
                        let protos = c.summary.get("protocols").and_then(|p| p.as_object()).map(|m| m.iter().map(|(k, v)| format!("{k}: {v}")).collect::<Vec<_>>().join(", ")).unwrap_or_default();
                        b.push(kv(&[("Capture", c.filename.clone()), ("Format", c.format.clone()), ("Packets", c.packet_count.to_string()), ("Bytes", c.total_bytes.to_string()), ("First packet", opt(&c.first_ts)), ("Last packet", opt(&c.last_ts)), ("Protocols", protos), ("Malformed packets", c.malformed.to_string())]));
                    }
                }
                if !emails.is_empty() {
                    b.push(Block::Sub("E-mail analysis".into()));
                    for e in &emails {
                        b.push(kv(&[("Subject", e.subject.clone()), ("From", e.from_addr.clone()), ("To", e.to_addrs.clone()), ("Date (UTC)", opt(&e.date_utc)), ("Message-ID", e.message_id.clone())]));
                        let warns: Vec<String> = e.analysis.get("warnings").and_then(|w| w.as_array()).map(|a| a.iter().map(|w| format!("[{}] {}", w["severity"].as_str().unwrap_or(""), w["message"].as_str().unwrap_or(""))).collect()).unwrap_or_default();
                        if !warns.is_empty() {
                            b.push(Block::List(warns));
                        }
                        if let Some(auth) = e.analysis.get("auth_results").and_then(|a| a.as_array()).filter(|a| !a.is_empty()) {
                            b.push(Block::Table {
                                headers: ["Method", "Recorded result", "Header"].map(String::from).to_vec(),
                                rows: auth.iter().map(|a| vec![a["method"].as_str().unwrap_or("").into(), a["result"].as_str().unwrap_or("").into(), a["source_header"].as_str().unwrap_or("").into()]).collect(),
                            });
                            b.push(Block::Note("Authentication results are as recorded by receiving servers; TraceVault did not independently verify SPF, DKIM or DMARC.".into()));
                        }
                    }
                }
                if !docs.is_empty() {
                    b.push(Block::Sub("Documents".into()));
                    b.push(Block::Table {
                        headers: ["File", "Type", "Pages", "Words", "Active content", "Links"].map(String::from).to_vec(),
                        rows: docs
                            .iter()
                            .map(|d| {
                                let ac = d.analysis.get("active_content").and_then(|a| a.as_array()).map(|a| a.iter().map(|x| x["indicator"].as_str().unwrap_or("").to_string()).collect::<Vec<_>>().join("; ")).unwrap_or_default();
                                let links = d.analysis.get("hyperlinks").and_then(|a| a.as_array()).map_or(0, |a| a.len());
                                vec![d.filename.clone(), d.doc_type.clone(), d.page_count.map(|p| p.to_string()).unwrap_or_default(), d.word_count.to_string(), if ac.is_empty() { "none detected".into() } else { ac }, links.to_string()]
                            })
                            .collect(),
                    });
                }
                if !android.is_empty() {
                    b.push(Block::Sub("Android artifacts".into()));
                    for a in &android {
                        let dev = a.summary.get("device").and_then(|d| d.as_object());
                        let g = |k: &str| dev.and_then(|d| d.get(k)).and_then(|v| v.as_str()).unwrap_or("").to_string();
                        b.push(kv(&[("Artifact", a.filename.clone()), ("Type", a.artifact_type.clone()), ("Manufacturer / model", format!("{} {}", g("ro.product.manufacturer"), g("ro.product.model"))), ("Android version", g("ro.build.version.release")), ("Packages", a.summary.get("package_count").map(|v| v.to_string()).unwrap_or_default())]));
                    }
                }
            }
            "timeline" => {
                let shown = tl.len().min(MAX_TIMELINE_ROWS);
                b.push(Block::Table {
                    headers: ["Time (UTC)", "Quality", "Category", "Event", "Raw timestamp", "Source"].map(String::from).to_vec(),
                    rows: tl.iter().take(shown).map(|e| vec![opt(&e.occurred_at_utc), e.timestamp_quality.clone(), e.category.clone(), e.title.clone(), e.raw_timestamp.clone(), e.source_type.clone()]).collect(),
                });
                if tl.len() > MAX_TIMELINE_ROWS {
                    b.push(Block::Note(format!("Only the first {MAX_TIMELINE_ROWS} events are listed. Export the timeline as CSV for the complete set.")));
                }
            }
            "relationships" => {
                let label: HashMap<&str, String> = g.nodes.iter().map(|n| (n.id.as_str(), format!("{} ({})", n.label, n.node_type))).collect();
                let edges: Vec<_> = g.edges.iter().filter(|e| req.include_hypotheses || e.basis != "hypothesis").collect();
                b.push(Block::Para(format!("{} entities and {} relationships recorded.", g.nodes.len(), edges.len())));
                b.push(Block::Table {
                    headers: ["From", "Relation", "To", "Basis", "Evidence", "Notes"].map(String::from).to_vec(),
                    rows: edges.iter().map(|e| vec![label.get(e.source_node.as_str()).cloned().unwrap_or_default(), e.relation.clone(), label.get(e.target_node.as_str()).cloned().unwrap_or_default(), if e.basis == "hypothesis" { "HYPOTHESIS".into() } else { "evidence".into() }, opt(&e.evidence_id), e.notes.clone()]).collect(),
                });
                b.push(Block::Note("Relationships marked HYPOTHESIS are analyst interpretations and are not supported by a linked evidence item.".into()));
            }
            "ioc_summary" => {
                b.push(Block::Table {
                    headers: ["Type", "Indicator", "Confidence", "Matches", "First seen", "Last seen", "STIX ID"].map(String::from).to_vec(),
                    rows: inds.iter().map(|i| vec![i.ioc_type.clone(), i.value.clone(), i.confidence.clone(), i.match_count.to_string(), opt(&i.first_seen), opt(&i.last_seen), i.stix_id.clone()]).collect(),
                });
            }
            "chain_of_custody" => {
                b.push(kv(&[
                    ("Chain verification", if custody_ok.ok { "VALID — all hashes recomputed and linked".into() } else { format!("BROKEN at sequence {} — {}", custody_ok.first_break_seq.map(|x| x.to_string()).unwrap_or_default(), custody_ok.problem.clone().unwrap_or_default()) }),
                    ("Events checked (workspace)", custody_ok.events_checked.to_string()),
                    ("Head hash", custody_ok.head_hash.clone()),
                    ("Verified at (UTC)", custody_ok.verified_at.clone()),
                ]));
                b.push(Block::Table {
                    headers: ["Seq", "Time (UTC)", "Action", "Investigator", "Evidence", "Notes", "Event hash"].map(String::from).to_vec(),
                    rows: custody_events.iter().map(|c| vec![c.seq.to_string(), c.occurred_at.clone(), c.action.clone(), c.investigator.clone(), opt(&c.evidence_id), c.notes.clone(), c.event_hash.get(..16).unwrap_or("").to_string() + "…"]).collect(),
                });
            }
            "findings_confidence" => {
                let mut by: BTreeMap<(String, String), usize> = BTreeMap::new();
                for f in &findings {
                    *by.entry((f.classification.clone(), f.confidence.clone())).or_default() += 1;
                }
                b.push(Block::Sub("OSINT findings by classification and confidence".into()));
                b.push(Block::Table { headers: ["Classification", "Confidence", "Count"].map(String::from).to_vec(), rows: by.into_iter().map(|((c, k), n)| vec![c, k, n.to_string()]).collect() });
                let mut sev: BTreeMap<String, usize> = BTreeMap::new();
                for f in &log_findings {
                    *sev.entry(f.severity.clone()).or_default() += 1;
                }
                if !sev.is_empty() {
                    b.push(Block::Sub("Rule-based log findings by severity".into()));
                    b.push(Block::Table { headers: ["Severity", "Count"].map(String::from).to_vec(), rows: sev.into_iter().map(|(k, n)| vec![k, n.to_string()]).collect() });
                }
                b.push(Block::Note("Classifications and confidence levels are assigned by the investigator. Rule-based findings indicate patterns worth review, not confirmed malicious activity.".into()));
            }
            "appendices" => {
                b.push(Block::Sub("A. Audit log integrity".into()));
                b.push(kv(&[
                    ("Audit chain", if audit_ok.ok { "VALID".into() } else { format!("BROKEN at sequence {}", audit_ok.first_break_seq.map(|x| x.to_string()).unwrap_or_default()) }),
                    ("Entries checked", audit_ok.entries_checked.to_string()),
                    ("Head hash", audit_ok.head_hash.clone()),
                ]));
                b.push(Block::Sub("B. Evidence hashes".into()));
                let mut lines = Vec::new();
                for e in &evidence {
                    for h in &e.hashes {
                        lines.push(format!("{}  {:<7} {}{}", e.id, h.algorithm, h.hash_value, if h.legacy { "  (legacy algorithm)" } else { "" }));
                    }
                }
                b.push(Block::Mono(if lines.is_empty() { "No evidence.".into() } else { lines.join("\n") }));
                b.push(Block::Note("MD5 and SHA-1 are provided for compatibility only; SHA-256 is the integrity reference.".into()));
                b.push(Block::Sub("C. Software".into()));
                b.push(kv(&[("Application", format!("TraceVault {}", env!("CARGO_PKG_VERSION"))), ("Report generated (UTC)", now.clone()), ("Processing", "All processing was performed locally and offline.".into())]));
            }
            _ => {}
        }
        out.push(Section { key: key.clone(), title: title_of(key), blocks: b });
    }

    let branding = &s.branding;
    let header = if branding.header_text.trim().is_empty() { "TraceVault Investigation Report".to_string() } else { branding.header_text.clone() };
    let header = format!("{header} · {}", case.id);
    let footer = if branding.footer_text.trim().is_empty() { "Generated locally by TraceVault".to_string() } else { branding.footer_text.clone() };
    Ok(ReportDoc {
        subtitle: format!("{} · {}", case.id, case.title),
        title,
        case_id: case.id.clone(),
        generated_at: now.clone(),
        generated_by: actor.clone(),
        app_version: env!("CARGO_PKG_VERSION").into(),
        header,
        footer,
        confidentiality: if branding.confidentiality_label.trim().is_empty() { case.confidentiality.to_uppercase() } else { branding.confidentiality_label.clone() },
        cover: vec![
            ("Case ID".into(), case.id.clone()),
            ("Case title".into(), case.title.clone()),
            ("Organization".into(), if branding.organization_name.is_empty() { investigator.organization.clone() } else { branding.organization_name.clone() }),
            ("Prepared by".into(), actor),
            ("Generated (UTC)".into(), now),
            ("Status".into(), case.status.clone()),
            ("Evidence items".into(), evidence.len().to_string()),
        ],
        sections: out,
        redacted: false,
    })
}

/// CSV export: a zip of per-dataset CSV files, all cells formula-neutralised.
fn render_csv_zip(doc: &ReportDoc) -> AppResult<Vec<u8>> {
    let mut buf = std::io::Cursor::new(Vec::new());
    {
        let mut z = zip::ZipWriter::new(&mut buf);
        let opts = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
        let mut used: HashMap<String, usize> = HashMap::new();
        for s in &doc.sections {
            let mut ti = 0;
            for b in &s.blocks {
                let (headers, rows) = match b {
                    Block::Table { headers, rows } => (headers.clone(), rows.clone()),
                    Block::KeyValues(kv) => (vec!["Field".into(), "Value".into()], kv.iter().map(|(k, v)| vec![k.clone(), v.clone()]).collect()),
                    _ => continue,
                };
                ti += 1;
                let base = if ti == 1 { s.key.clone() } else { format!("{}_{ti}", s.key) };
                let n = used.entry(base.clone()).or_default();
                *n += 1;
                let name = if *n == 1 { format!("{base}.csv") } else { format!("{base}_{n}.csv") };
                let mut w = csv::Writer::from_writer(Vec::new());
                w.write_record(headers.iter().map(|h| csv_safe(h)))?;
                for r in rows {
                    w.write_record(r.iter().map(|c| csv_safe(c)))?;
                }
                let data = w.into_inner().map_err(|e| AppError::Other(e.to_string()))?;
                z.start_file(name, opts)?;
                z.write_all(&data)?;
            }
        }
        z.start_file("README.txt", opts)?;
        z.write_all(format!("{}\nCase {}\nGenerated {} by {} with TraceVault {}\nCells beginning with = + - @ are prefixed with ' to prevent spreadsheet formula execution.\n", doc.title, doc.case_id, doc.generated_at, doc.generated_by, doc.app_version).as_bytes())?;
        z.finish()?;
    }
    Ok(buf.into_inner())
}

/// Text of every CSV inside the zip, for redaction verification.
fn csv_zip_text(bytes: &[u8]) -> AppResult<String> {
    let mut z = zip::ZipArchive::new(std::io::Cursor::new(bytes))?;
    let mut all = String::new();
    for i in 0..z.len() {
        let mut f = z.by_index(i)?;
        std::io::Read::read_to_string(&mut f, &mut all)?;
    }
    Ok(all)
}

fn ext_for(format: &str) -> &'static str {
    match format {
        "pdf" => "pdf",
        "html" => "html",
        "markdown" => "md",
        "json" => "json",
        _ => "zip",
    }
}

/// Render a model to bytes and verify redaction on the final output.
pub fn render(doc: &ReportDoc, format: &str, redactor: Option<&Redactor>) -> AppResult<Vec<u8>> {
    let (bytes, check_text): (Vec<u8>, String) = match format {
        "pdf" => {
            let (b, drawn) = pdf::render(doc);
            let raw = String::from_utf8_lossy(&b).into_owned();
            (b, format!("{}\n{raw}", drawn.join("\n")))
        }
        "html" => {
            let h = model::render_html(doc);
            (h.clone().into_bytes(), h)
        }
        "markdown" => {
            let m = model::render_markdown(doc);
            (m.clone().into_bytes(), m)
        }
        "json" => {
            let j = serde_json::to_string_pretty(doc)?;
            (j.clone().into_bytes(), j)
        }
        "csv" => {
            let z = render_csv_zip(doc)?;
            let t = csv_zip_text(&z)?;
            (z, t)
        }
        f => return Err(AppError::Invalid(format!("unsupported report format '{f}'"))),
    };
    if let Some(r) = redactor {
        // Undo HTML/Markdown escaping for the check so escaped forms cannot hide a leak.
        let unescaped = check_text.replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&#39;", "'").replace('\\', "");
        for t in [&check_text, &unescaped] {
            if let Some(leak) = r.find_leak(t) {
                return Err(AppError::Security(format!("redaction verification failed: {leak} still present in the rendered report; nothing was written")));
            }
        }
    }
    Ok(bytes)
}

pub fn generate(ws: &Workspace, conn: &Connection, actor: &str, req: &ReportRequest) -> AppResult<ReportRecord> {
    let format = crate::util::one_of("format", &req.format, FORMATS)?;
    cases::get(conn, &req.case_id)?;
    let export = match &req.export_path {
        Some(p) if !p.trim().is_empty() => {
            let p = PathBuf::from(p);
            paths::validate_output_path(&p, &ws.evidence_dir())?;
            Some(p)
        }
        _ => None,
    };
    let mut doc = build_doc(conn, req)?;
    let redactor = (!req.redaction.is_empty()).then(|| Redactor::new(&req.redaction));
    if let Some(r) = &redactor {
        r.apply_doc(&mut doc);
    }
    let bytes = render(&doc, &format, redactor.as_ref())?;
    let id = new_id("RPT");
    let dir = ws.reports_dir().join(&req.case_id);
    std::fs::create_dir_all(&dir)?;
    let file = dir.join(format!("{id}.{}", ext_for(&format)));
    paths::atomic_write(&file, &bytes, &ws.tmp_dir())?;
    let sha = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&bytes));
    if let Some(p) = &export {
        paths::atomic_write(p, &bytes, &ws.tmp_dir())?;
    }
    let rel = file.strip_prefix(&ws.root).unwrap_or(&file).to_string_lossy().replace('\\', "/");
    let sections: Vec<String> = doc.sections.iter().map(|s| s.key.clone()).collect();
    // Redaction terms themselves are sensitive: store only counts and classes.
    let red = serde_json::json!({"terms": req.redaction.terms.iter().filter(|t| !t.trim().is_empty()).count(), "emails": req.redaction.emails, "ips": req.redaction.ips, "phones": req.redaction.phones, "file_paths": req.redaction.file_paths});
    let now = now_utc();
    let tx = conn.unchecked_transaction()?;
    tx.execute(
        "INSERT INTO reports (id, case_id, title, format, file_path, sha256, sections_json, redactions_json, redacted, generated_at, generated_by) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
        params![id, req.case_id, doc.title, format, rel, sha, serde_json::to_string(&sections)?, red.to_string(), redactor.is_some(), now, actor],
    )?;
    audit::append(&tx, actor, "report.generate", "report", &id, Some(&req.case_id), serde_json::json!({"format": format, "sha256": sha, "sections": sections.len(), "redacted": redactor.is_some(), "exported": export.is_some()}))?;
    tx.commit()?;
    let mut rec = get(conn, &id)?;
    rec.exported_to = export.map(|p| p.to_string_lossy().into_owned());
    Ok(rec)
}

fn row(r: &rusqlite::Row) -> rusqlite::Result<ReportRecord> {
    Ok(ReportRecord {
        id: r.get(0)?,
        case_id: r.get(1)?,
        title: r.get(2)?,
        format: r.get(3)?,
        file_path: r.get(4)?,
        sha256: r.get(5)?,
        sections: serde_json::from_str(&r.get::<_, String>(6)?).unwrap_or_default(),
        redactions: serde_json::from_str(&r.get::<_, String>(7)?).unwrap_or_default(),
        redacted: r.get(8)?,
        generated_at: r.get(9)?,
        generated_by: r.get(10)?,
        exported_to: None,
    })
}

const COLS: &str = "id, case_id, title, format, file_path, sha256, sections_json, redactions_json, redacted, generated_at, generated_by";

pub fn get(conn: &Connection, id: &str) -> AppResult<ReportRecord> {
    conn.query_row(&format!("SELECT {COLS} FROM reports WHERE id = ?1"), [id], row).optional()?.ok_or_else(|| AppError::NotFound(format!("report {id}")))
}

pub fn list(conn: &Connection, case_id: &str) -> AppResult<Vec<ReportRecord>> {
    let mut st = conn.prepare(&format!("SELECT {COLS} FROM reports WHERE case_id = ?1 ORDER BY generated_at DESC"))?;
    let rows = st.query_map([case_id], row)?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// Re-hash a stored report and compare with the recorded SHA-256.
pub fn verify_report(ws: &Workspace, conn: &Connection, id: &str) -> AppResult<bool> {
    let r = get(conn, id)?;
    let p = paths::join_inside(&ws.root, &r.file_path)?;
    let data = std::fs::read(&p)?;
    Ok(hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&data)) == r.sha256)
}

/// Copy a stored report to a user-selected location.
pub fn export_report(ws: &Workspace, conn: &Connection, actor: &str, id: &str, dest: &Path) -> AppResult<()> {
    paths::validate_output_path(dest, &ws.evidence_dir())?;
    let r = get(conn, id)?;
    let p = paths::join_inside(&ws.root, &r.file_path)?;
    let data = std::fs::read(&p)?;
    paths::atomic_write(dest, &data, &ws.tmp_dir())?;
    audit::append(conn, actor, "report.export", "report", id, Some(&r.case_id), serde_json::json!({"sha256": r.sha256}))?;
    Ok(())
}

/// Preview: render HTML in memory (not stored) for the in-app preview pane.
pub fn preview_html(conn: &Connection, req: &ReportRequest) -> AppResult<String> {
    let mut doc = build_doc(conn, req)?;
    let redactor = (!req.redaction.is_empty()).then(|| Redactor::new(&req.redaction));
    if let Some(r) = &redactor {
        r.apply_doc(&mut doc);
    }
    let b = render(&doc, "html", redactor.as_ref())?;
    Ok(String::from_utf8(b).unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::tests::{opts, setup, write_src};

    #[test]
    fn csv_formula_injection_neutralised() {
        assert_eq!(csv_safe("=HYPERLINK(\"x\")"), "'=HYPERLINK(\"x\")");
        assert_eq!(csv_safe("@SUM(A1)"), "'@SUM(A1)");
        assert_eq!(csv_safe("normal"), "normal");
    }

    fn req(case_id: &str, format: &str) -> ReportRequest {
        ReportRequest { case_id: case_id.into(), format: format.into(), title: String::new(), template_id: None, sections: vec![], narrative: HashMap::new(), redaction: RedactionSpec::default(), include_hypotheses: true, export_path: None }
    }

    #[test]
    fn all_formats_generate_and_verify() {
        let (dir, ws, conn, case_id) = setup();
        let src = write_src(&dir, "secret-BLUEBIRD.txt", b"operator jane@example.test at 198.51.100.7\n");
        let r = evidence::ImportRequest { case_id: case_id.clone(), source_path: src, source_description: "codename BLUEBIRD".into(), acquisition_date: None, notes: String::new() };
        evidence::import(&ws, &conn, &r, &opts(), None, |_, _| {}).unwrap();
        for f in FORMATS {
            let mut q = req(&case_id, f);
            q.narrative.insert("executive_summary".into(), "Summary written by the investigator.".into());
            let rec = generate(&ws, &conn, "tester", &q).unwrap();
            assert!(verify_report(&ws, &conn, &rec.id).unwrap());
            let data = std::fs::read(ws.root.join(&rec.file_path)).unwrap();
            assert!(!data.is_empty());
            if *f == "pdf" {
                let d = lopdf::Document::load_mem(&data).expect("pdf parses");
                assert!(d.get_pages().len() >= 3);
            }
            if *f == "json" {
                let v: serde_json::Value = serde_json::from_slice(&data).unwrap();
                assert_eq!(v["sections"].as_array().unwrap().len(), SECTION_TITLES.len());
                let s = String::from_utf8_lossy(&data);
                assert!(s.contains(NOT_PROVIDED), "empty narrative must be marked, not invented");
            }
        }
        assert_eq!(list(&conn, &case_id).unwrap().len(), FORMATS.len());
        assert!(audit::verify(&conn).unwrap().ok);
    }

    #[test]
    fn redaction_is_enforced_in_every_format() {
        let (dir, ws, conn, case_id) = setup();
        let src = write_src(&dir, "BLUEBIRD-notes.txt", b"x");
        let r = evidence::ImportRequest { case_id: case_id.clone(), source_path: src, source_description: "from jane@example.test at 198.51.100.7".into(), acquisition_date: None, notes: "BlueBird".into() };
        evidence::import(&ws, &conn, &r, &opts(), None, |_, _| {}).unwrap();
        for f in FORMATS {
            let mut q = req(&case_id, f);
            q.redaction = RedactionSpec { terms: vec!["bluebird".into()], emails: true, ips: true, phones: false, file_paths: true };
            let rec = generate(&ws, &conn, "tester", &q).unwrap();
            assert!(rec.redacted);
            let data = std::fs::read(ws.root.join(&rec.file_path)).unwrap();
            let text = if *f == "csv" { csv_zip_text(&data).unwrap() } else { String::from_utf8_lossy(&data).into_owned() };
            let lower = text.to_lowercase();
            assert!(!lower.contains("bluebird"), "{f} leaked term");
            assert!(!text.contains("jane@example.test"), "{f} leaked email");
            assert!(!text.contains("198.51.100.7"), "{f} leaked ip");
            // The stored record never contains the terms either.
            assert!(!rec.redactions.to_string().to_lowercase().contains("bluebird"));
        }
    }

    #[test]
    fn export_refuses_overwrite_and_vault() {
        let (dir, ws, conn, case_id) = setup();
        let existing = dir.path().join("exists.pdf");
        std::fs::write(&existing, b"x").unwrap();
        let mut q = req(&case_id, "pdf");
        q.export_path = Some(existing.to_string_lossy().into());
        assert!(matches!(generate(&ws, &conn, "t", &q), Err(AppError::Conflict(_))));
        q.export_path = Some(ws.evidence_dir().join("r.pdf").to_string_lossy().into());
        assert!(generate(&ws, &conn, "t", &q).is_err());
        q.sections = vec!["bogus".into()];
        q.export_path = None;
        assert!(generate(&ws, &conn, "t", &q).is_err());
    }
}
