//! Commands for cases, evidence, custody, audit, hashing, metadata, timeline,
//! OSINT, graph, IOCs, notes and search.

use super::{read_text_input, run_job, tz_of, S};
use crate::audit::{self, custody};
use crate::core::{cases, dashboard, graph, ioc, notes, osint, timeline};
use crate::database::search;
use crate::error::{AppError, AppResult};
use crate::evidence;
use crate::forensics::hashing;
use crate::security::paths;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

const MAX_IMPORT_TEXT: u64 = 50 * 1024 * 1024;

// ------------------------------------------------------------ dashboard & cases

#[tauri::command(async, rename_all = "snake_case")]
pub fn dashboard_load(state: S) -> AppResult<dashboard::Dashboard> {
    let c = state.ctx()?;
    dashboard::load(&c.ws, &c.conn)
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn case_list(state: S, filter: cases::CaseFilter) -> AppResult<Vec<cases::Case>> {
    cases::list(&state.ctx()?.conn, &filter)
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn case_get(state: S, id: String) -> AppResult<cases::Case> {
    cases::get(&state.ctx()?.conn, &id)
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn case_create(state: S, input: cases::CaseInput) -> AppResult<cases::Case> {
    let c = state.ctx()?;
    cases::create(&c.conn, &c.actor(), &input)
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn case_update(state: S, id: String, input: cases::CaseInput) -> AppResult<cases::Case> {
    let c = state.ctx()?;
    cases::update(&c.conn, &c.actor(), &id, &input)
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn case_set_status(state: S, id: String, status: String) -> AppResult<cases::Case> {
    let c = state.ctx()?;
    cases::set_status(&c.conn, &c.actor(), &id, &status)
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn case_tags(state: S) -> AppResult<Vec<(String, i64)>> {
    cases::all_tags(&state.ctx()?.conn)
}

// ------------------------------------------------------------ evidence

#[tauri::command(async, rename_all = "snake_case")]
pub fn evidence_import(state: S, request: evidence::ImportRequest) -> AppResult<evidence::ImportResult> {
    let c = state.ctx()?;
    let opts = evidence::ImportOptions {
        actor: c.actor(),
        max_bytes: c.settings.max_import_size_mb.saturating_mul(1024 * 1024),
        sha512: c.settings.compute_sha512_on_import,
        legacy: c.settings.compute_legacy_hashes_on_import,
        store_original_path: c.settings.store_original_paths,
    };
    let name = crate::util::file_name_of(std::path::Path::new(&request.source_path));
    run_job(&state, &c, "evidence_import", Some(&request.case_id), serde_json::json!({"file": name}), |h| {
        evidence::import(&c.ws, &c.conn, &request, &opts, Some(&h.cancel), |done, total| h.progress(done as f64 / total.max(1) as f64, "Copying and hashing"))
    })
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn evidence_list(state: S, case_id: Option<String>, query: Option<String>, evidence_type: Option<String>) -> AppResult<Vec<evidence::Evidence>> {
    evidence::list(&state.ctx()?.conn, case_id.as_deref(), query.as_deref().unwrap_or(""), evidence_type.as_deref().unwrap_or(""))
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn evidence_get(state: S, id: String) -> AppResult<evidence::Evidence> {
    evidence::get(&state.ctx()?.conn, &id)
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn evidence_verify(state: S, id: String) -> AppResult<evidence::IntegrityResult> {
    let c = state.ctx()?;
    let actor = c.actor();
    run_job(&state, &c, "evidence_verify", None, serde_json::json!({"evidence_id": id}), |h| evidence::verify_integrity(&c.ws, &c.conn, &id, &actor, Some(&h.cancel)))
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn evidence_verify_case(state: S, case_id: String) -> AppResult<Vec<evidence::IntegrityResult>> {
    let c = state.ctx()?;
    let actor = c.actor();
    let items = evidence::list(&c.conn, Some(&case_id), "", "")?;
    run_job(&state, &c, "evidence_verify_case", Some(&case_id), serde_json::json!({"count": items.len()}), |h| {
        let mut out = Vec::new();
        for (i, e) in items.iter().enumerate() {
            h.check()?;
            h.progress(i as f64 / items.len().max(1) as f64, &format!("Verifying {}", e.original_filename));
            out.push(evidence::verify_integrity(&c.ws, &c.conn, &e.id, &actor, Some(&h.cancel))?);
        }
        Ok(out)
    })
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn evidence_integrity_history(state: S, id: String) -> AppResult<Vec<evidence::IntegrityCheck>> {
    evidence::integrity_history(&state.ctx()?.conn, &id)
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn evidence_update_notes(state: S, id: String, source_description: String, notes: String) -> AppResult<evidence::Evidence> {
    let c = state.ctx()?;
    evidence::update_notes(&c.conn, &c.actor(), &id, &source_description, &notes)
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn evidence_preview(state: S, id: String) -> AppResult<evidence::Preview> {
    let c = state.ctx()?;
    evidence::preview(&c.ws, &c.conn, &id)
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn evidence_export_copy(state: S, id: String, dest: String, reason: String) -> AppResult<String> {
    let c = state.ctx()?;
    let actor = c.actor();
    run_job(&state, &c, "evidence_export", None, serde_json::json!({"evidence_id": id}), |_| evidence::export_copy(&c.ws, &c.conn, &actor, &id, &PathBuf::from(&dest), &reason))
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn evidence_duplicates(state: S, sha256: String, exclude: Option<String>) -> AppResult<Vec<evidence::DuplicateRef>> {
    evidence::find_duplicates(&state.ctx()?.conn, &sha256, exclude.as_deref())
}

// ------------------------------------------------------------ custody & audit

#[tauri::command(async, rename_all = "snake_case")]
pub fn custody_list(state: S, case_id: Option<String>, evidence_id: Option<String>) -> AppResult<Vec<custody::CustodyEvent>> {
    custody::list(&state.ctx()?.conn, case_id.as_deref(), evidence_id.as_deref())
}

#[derive(Deserialize)]
pub struct CustodyInput {
    pub case_id: String,
    pub evidence_id: Option<String>,
    pub action: String,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub corrects_event_id: Option<String>,
    #[serde(default)]
    pub recipient: String,
    #[serde(default)]
    pub location: String,
}

/// Record a manual custody event (transfer, storage, note, correction).
/// Events are append-only; mistakes are fixed with a correction event.
#[tauri::command(async, rename_all = "snake_case")]
pub fn custody_add(state: S, input: CustodyInput) -> AppResult<custody::CustodyEvent> {
    let c = state.ctx()?;
    cases::ensure_writable(&c.conn, &input.case_id)?;
    let actor = c.actor();
    let action = crate::util::one_of("custody action", &input.action, custody::ACTIONS)?;
    if matches!(action.as_str(), "import" | "verification" | "export") {
        return Err(AppError::Invalid("import, verification and export events are recorded automatically".into()));
    }
    let notes = crate::util::clean_text(&input.notes, 4000);
    custody::append(
        &c.conn,
        custody::NewCustodyEvent {
            case_id: &input.case_id,
            evidence_id: input.evidence_id.as_deref().filter(|s| !s.is_empty()),
            investigator: &actor,
            action: &action,
            notes: &notes,
            details: serde_json::json!({"recipient": crate::util::clean_line(&input.recipient, 200), "location": crate::util::clean_line(&input.location, 200)}),
            corrects_event_id: input.corrects_event_id.as_deref().filter(|s| !s.is_empty()),
        },
    )
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn custody_verify(state: S) -> AppResult<custody::CustodyVerification> {
    custody::verify(&state.ctx()?.conn)
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn audit_list(state: S, case_id: Option<String>, limit: Option<u32>, offset: Option<u32>) -> AppResult<Vec<audit::AuditEntry>> {
    audit::list(&state.ctx()?.conn, case_id.as_deref(), limit.unwrap_or(200).min(2000), offset.unwrap_or(0))
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn audit_verify(state: S) -> AppResult<audit::ChainVerification> {
    audit::verify(&state.ctx()?.conn)
}

// ------------------------------------------------------------ hash analyzer

fn alg_refs(algs: &[String]) -> AppResult<Vec<&str>> {
    hashing::validate_algorithms(algs)?;
    Ok(algs.iter().map(String::as_str).collect())
}

/// Hash any user-selected file (read-only; nothing is stored or copied).
#[tauri::command(async, rename_all = "snake_case")]
pub fn hash_file(state: S, path: String, algorithms: Vec<String>) -> AppResult<hashing::HashSet> {
    let c = state.ctx()?;
    let p = PathBuf::from(&path);
    let size = paths::require_regular_file(&p)?.len().max(1);
    let algs = alg_refs(&algorithms)?;
    run_job(&state, &c, "hash_file", None, serde_json::json!({"file": crate::util::file_name_of(std::path::Path::new(&path))}), |h| hashing::hash_file(&p, &algs, Some(&h.cancel), |n| h.progress(n as f64 / size as f64, "Hashing")))
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn hash_text(state: S, text: String, algorithms: Vec<String>) -> AppResult<hashing::HashSet> {
    state.ctx()?;
    let algs = alg_refs(&algorithms)?;
    Ok(hashing::hash_bytes(text.as_bytes(), &algs))
}

#[derive(Serialize)]
pub struct HashCompare {
    pub equal: bool,
    pub algorithm_a: Option<&'static str>,
    pub algorithm_b: Option<&'static str>,
    pub note: String,
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn hash_compare(a: String, b: String) -> HashCompare {
    let (aa, bb) = (hashing::detect_algorithm(&a), hashing::detect_algorithm(&b));
    let equal = hashing::digests_equal(&a, &b);
    let note = if aa != bb {
        "The two values have different lengths and cannot be digests from the same algorithm.".into()
    } else if aa.is_none() {
        "Values are not recognised as MD5, SHA-1, SHA-256 or SHA-512 hex digests.".into()
    } else if equal {
        "Digests match.".into()
    } else {
        "Digests differ.".into()
    };
    HashCompare { equal, algorithm_a: aa, algorithm_b: bb, note }
}

#[derive(Serialize)]
pub struct ManifestCheck {
    pub path: String,
    pub algorithm: String,
    pub expected: String,
    pub status: String, // match | mismatch | not_found | algorithm_unavailable
    pub evidence_id: Option<String>,
    pub actual: Option<String>,
}

/// Compare a hash manifest against evidence in a case (matched by file name).
#[tauri::command(async, rename_all = "snake_case")]
pub fn hash_manifest_check(state: S, case_id: String, manifest_path: String) -> AppResult<Vec<ManifestCheck>> {
    let c = state.ctx()?;
    let entries = hashing::parse_manifest(&read_text_input(&manifest_path, MAX_IMPORT_TEXT)?)?;
    let ev = evidence::list(&c.conn, Some(&case_id), "", "")?;
    let mut out = Vec::new();
    for e in entries {
        let name = crate::util::file_name_of(std::path::Path::new(&e.path.replace('\\', "/")));
        let found: Vec<&evidence::Evidence> = ev.iter().filter(|x| x.original_filename == name).collect();
        let by_hash = ev.iter().find(|x| x.hashes.iter().any(|h| h.algorithm == e.algorithm && hashing::digests_equal(&h.hash_value, &e.hash)));
        let (status, eid, actual) = if let Some(x) = by_hash {
            ("match", Some(x.id.clone()), Some(e.hash.to_lowercase()))
        } else if let Some(x) = found.first() {
            match x.hashes.iter().find(|h| h.algorithm == e.algorithm) {
                Some(h) => ("mismatch", Some(x.id.clone()), Some(h.hash_value.clone())),
                None => ("algorithm_unavailable", Some(x.id.clone()), None),
            }
        } else {
            ("not_found", None, None)
        };
        out.push(ManifestCheck { path: e.path, algorithm: e.algorithm, expected: e.hash, status: status.into(), evidence_id: eid, actual });
    }
    audit::append(&c.conn, &c.actor(), "hash.manifest_check", "case", &case_id, Some(&case_id), serde_json::json!({"entries": out.len(), "matches": out.iter().filter(|x| x.status == "match").count()}))?;
    Ok(out)
}

/// Export a case's evidence hashes as a manifest (CSV).
#[tauri::command(async, rename_all = "snake_case")]
pub fn hash_manifest_export(state: S, case_id: String, dest: String) -> AppResult<usize> {
    let c = state.ctx()?;
    let dest = PathBuf::from(dest);
    paths::validate_output_path(&dest, &c.ws.evidence_dir())?;
    let ev = evidence::list(&c.conn, Some(&case_id), "", "")?;
    let entries: Vec<hashing::ManifestEntry> = ev.iter().flat_map(|e| e.hashes.iter().map(move |h| hashing::ManifestEntry { path: e.original_filename.clone(), algorithm: h.algorithm.clone(), hash: h.hash_value.clone(), size: Some(e.file_size as u64) })).collect();
    let csv = hashing::manifest_to_csv(&entries)?;
    paths::atomic_write(&dest, csv.as_bytes(), &c.ws.tmp_dir())?;
    audit::append(&c.conn, &c.actor(), "hash.manifest_export", "case", &case_id, Some(&case_id), serde_json::json!({"entries": entries.len()}))?;
    Ok(entries.len())
}

// ------------------------------------------------------------ metadata

#[tauri::command(async, rename_all = "snake_case")]
pub fn metadata_extract(state: S, evidence_id: String) -> AppResult<crate::analysis::StoredMetadata> {
    let c = state.ctx()?;
    let actor = c.actor();
    let tz = tz_of(&c.settings.default_timezone)?;
    run_job(&state, &c, "metadata_extract", None, serde_json::json!({"evidence_id": evidence_id}), |_| crate::analysis::extract_metadata(&c.ws, &c.conn, &actor, &evidence_id, tz))
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn metadata_get(state: S, evidence_id: String) -> AppResult<Vec<crate::analysis::StoredMetadata>> {
    crate::analysis::get_metadata(&state.ctx()?.conn, &evidence_id)
}

#[tauri::command]
pub fn metadata_standard_fields() -> Vec<&'static str> {
    crate::forensics::metadata::STANDARD_FIELDS.to_vec()
}

// ------------------------------------------------------------ timeline

#[tauri::command(async, rename_all = "snake_case")]
pub fn timeline_list(state: S, filter: timeline::TimelineFilter) -> AppResult<Vec<timeline::TimelineEvent>> {
    timeline::list(&state.ctx()?.conn, &filter)
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn timeline_create(state: S, input: timeline::ManualEventInput) -> AppResult<timeline::TimelineEvent> {
    let c = state.ctx()?;
    timeline::create_manual(&c.conn, &c.actor(), &input)
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn timeline_delete(state: S, id: String) -> AppResult<()> {
    let c = state.ctx()?;
    timeline::delete_manual(&c.conn, &c.actor(), &id)
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn timeline_export_csv(state: S, filter: timeline::TimelineFilter, timezone: String, dest: String) -> AppResult<usize> {
    let c = state.ctx()?;
    let dest = PathBuf::from(dest);
    paths::validate_output_path(&dest, &c.ws.evidence_dir())?;
    let mut f = filter;
    f.limit = None;
    let ev = timeline::list(&c.conn, &f)?;
    let csv = timeline::export_csv(&ev, tz_of(&timezone)?)?;
    paths::atomic_write(&dest, csv.as_bytes(), &c.ws.tmp_dir())?;
    audit::append(&c.conn, &c.actor(), "timeline.export", "case", &f.case_id, Some(&f.case_id), serde_json::json!({"events": ev.len()}))?;
    Ok(ev.len())
}

// ------------------------------------------------------------ OSINT

#[tauri::command(async, rename_all = "snake_case")]
pub fn osint_sources(state: S, case_id: String) -> AppResult<Vec<osint::Source>> {
    osint::list_sources(&state.ctx()?.conn, &case_id)
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn osint_source_create(state: S, input: osint::SourceInput) -> AppResult<osint::Source> {
    let c = state.ctx()?;
    osint::create_source(&c.conn, &c.actor(), &input)
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn osint_findings(state: S, filter: osint::FindingFilter) -> AppResult<Vec<osint::Finding>> {
    osint::list(&state.ctx()?.conn, &filter)
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn osint_finding_create(state: S, input: osint::FindingInput) -> AppResult<osint::SaveFindingResult> {
    let c = state.ctx()?;
    osint::create(&c.conn, &c.actor(), &input, None)
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn osint_finding_update(state: S, id: String, input: osint::FindingInput) -> AppResult<osint::SaveFindingResult> {
    let c = state.ctx()?;
    osint::update(&c.conn, &c.actor(), &id, &input)
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn osint_finding_delete(state: S, id: String) -> AppResult<()> {
    let c = state.ctx()?;
    osint::delete(&c.conn, &c.actor(), &id)
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn osint_compare(state: S, case_id: String) -> AppResult<Vec<osint::ComparisonGroup>> {
    osint::compare(&state.ctx()?.conn, &case_id)
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn osint_import(state: S, case_id: String, path: String, format: String, source_id: Option<String>) -> AppResult<osint::ImportSummary> {
    let c = state.ctx()?;
    let text = read_text_input(&path, MAX_IMPORT_TEXT)?;
    osint::import(&c.conn, &c.actor(), &case_id, &text, &format, source_id)
}

// ------------------------------------------------------------ graph

#[tauri::command(async, rename_all = "snake_case")]
pub fn graph_load(state: S, case_id: String) -> AppResult<graph::Graph> {
    graph::load(&state.ctx()?.conn, &case_id)
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn graph_add_node(state: S, input: graph::NodeInput) -> AppResult<graph::Node> {
    let c = state.ctx()?;
    graph::add_node(&c.conn, &c.actor(), &input)
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn graph_import_entities(state: S, case_id: String) -> AppResult<usize> {
    let c = state.ctx()?;
    graph::import_case_entities(&c.conn, &c.actor(), &case_id)
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn graph_add_edge(state: S, input: graph::EdgeInput) -> AppResult<graph::Edge> {
    let c = state.ctx()?;
    graph::add_edge(&c.conn, &c.actor(), &input)
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn graph_delete_edge(state: S, id: String) -> AppResult<()> {
    let c = state.ctx()?;
    graph::delete_edge(&c.conn, &c.actor(), &id)
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn graph_delete_node(state: S, id: String) -> AppResult<()> {
    let c = state.ctx()?;
    graph::delete_node(&c.conn, &c.actor(), &id)
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn graph_save_positions(state: S, case_id: String, positions: Vec<(String, f64, f64)>) -> AppResult<()> {
    graph::save_positions(&state.ctx()?.conn, &case_id, &positions)
}

// ------------------------------------------------------------ IOC

#[tauri::command(async, rename_all = "snake_case")]
pub fn ioc_list(state: S, case_id: String, ioc_type: Option<String>, query: Option<String>) -> AppResult<Vec<ioc::Indicator>> {
    ioc::list(&state.ctx()?.conn, &case_id, ioc_type.as_deref().unwrap_or(""), query.as_deref().unwrap_or(""))
}

#[derive(Serialize)]
pub struct IocSaved {
    pub created: bool,
    pub indicator: ioc::Indicator,
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn ioc_create(state: S, input: ioc::IndicatorInput) -> AppResult<IocSaved> {
    let c = state.ctx()?;
    Ok(match ioc::create(&c.conn, &c.actor(), &input, false)? {
        ioc::Saved::Created(i) => IocSaved { created: true, indicator: i },
        ioc::Saved::Duplicate(i) => IocSaved { created: false, indicator: i },
    })
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn ioc_delete(state: S, id: String) -> AppResult<()> {
    let c = state.ctx()?;
    ioc::delete(&c.conn, &c.actor(), &id)
}

#[tauri::command]
pub fn ioc_detect_type(value: String) -> Option<&'static str> {
    ioc::detect_type(&value)
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn ioc_import(state: S, case_id: String, path: Option<String>, text: Option<String>, format: String) -> AppResult<ioc::ImportSummary> {
    let c = state.ctx()?;
    let body = match (path, text) {
        (Some(p), _) if !p.is_empty() => read_text_input(&p, MAX_IMPORT_TEXT)?,
        (_, Some(t)) => t,
        _ => return Err(AppError::Invalid("choose a file or paste indicators".into())),
    };
    ioc::import(&c.conn, &c.actor(), &case_id, &body, &format)
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn ioc_export(state: S, case_id: String, format: String, dest: String) -> AppResult<usize> {
    let c = state.ctx()?;
    let dest = PathBuf::from(dest);
    paths::validate_output_path(&dest, &c.ws.evidence_dir())?;
    let inds = ioc::list(&c.conn, &case_id, "", "")?;
    let data = match format.as_str() {
        "stix" => {
            let b = ioc::to_stix_bundle(&inds);
            let problems = ioc::validate_stix_bundle(&b);
            if !problems.is_empty() {
                return Err(AppError::Integrity(format!("generated STIX bundle failed validation: {}", problems.join("; "))));
            }
            serde_json::to_string_pretty(&b)?
        }
        "csv" => ioc::to_csv(&inds)?,
        _ => return Err(AppError::Invalid("format must be stix or csv".into())),
    };
    paths::atomic_write(&dest, data.as_bytes(), &c.ws.tmp_dir())?;
    audit::append(&c.conn, &c.actor(), "ioc.export", "case", &case_id, Some(&case_id), serde_json::json!({"format": format, "count": inds.len()}))?;
    Ok(inds.len())
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn ioc_validate_stix(path: String) -> AppResult<Vec<String>> {
    let text = read_text_input(&path, MAX_IMPORT_TEXT)?;
    let v: serde_json::Value = serde_json::from_str(&text).map_err(|e| AppError::Parse(format!("not JSON: {e}")))?;
    Ok(ioc::validate_stix_bundle(&v))
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn ioc_match(state: S, case_id: String) -> AppResult<ioc::MatchSummary> {
    let c = state.ctx()?;
    let actor = c.actor();
    run_job(&state, &c, "ioc_match", Some(&case_id), serde_json::json!({}), |h| ioc::match_case(&c.conn, &actor, &case_id, Some(&h.cancel)))
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn ioc_matches(state: S, case_id: String, indicator_id: Option<String>) -> AppResult<Vec<ioc::MatchRecord>> {
    ioc::list_matches(&state.ctx()?.conn, &case_id, indicator_id.as_deref())
}

// ------------------------------------------------------------ notes

#[tauri::command(async, rename_all = "snake_case")]
pub fn note_list(state: S, case_id: String, note_type: Option<String>, query: Option<String>) -> AppResult<Vec<notes::Note>> {
    notes::list(&state.ctx()?.conn, &case_id, note_type.as_deref().unwrap_or(""), query.as_deref().unwrap_or(""))
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn note_get(state: S, id: String) -> AppResult<notes::Note> {
    notes::get(&state.ctx()?.conn, &id)
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn note_create(state: S, input: notes::NoteInput) -> AppResult<notes::Note> {
    let c = state.ctx()?;
    notes::create(&c.conn, &c.actor(), &input)
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn note_update(state: S, id: String, input: notes::NoteInput) -> AppResult<notes::Note> {
    let c = state.ctx()?;
    notes::update(&c.conn, &c.actor(), &id, &input)
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn note_delete(state: S, id: String) -> AppResult<()> {
    let c = state.ctx()?;
    notes::delete(&c.conn, &c.actor(), &id)
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn note_versions(state: S, id: String) -> AppResult<Vec<notes::NoteVersion>> {
    notes::versions(&state.ctx()?.conn, &id)
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn note_backlinks(state: S, case_id: String, entity_id: String) -> AppResult<Vec<notes::Note>> {
    notes::backlinks(&state.ctx()?.conn, &case_id, &entity_id)
}

// ------------------------------------------------------------ search

#[tauri::command(async, rename_all = "snake_case")]
pub fn search_global(state: S, query: String, entity_types: Option<Vec<String>>, case_id: Option<String>, include_archived: Option<bool>, limit: Option<u32>, offset: Option<u32>) -> AppResult<Vec<search::SearchHit>> {
    let c = state.ctx()?;
    let types = entity_types.unwrap_or_default();
    search::search(&c.conn, &search::SearchParams { query: &query, entity_types: &types, case_id: case_id.as_deref(), include_archived: include_archived.unwrap_or(false), limit: limit.unwrap_or(50).min(200), offset: offset.unwrap_or(0) })
}
