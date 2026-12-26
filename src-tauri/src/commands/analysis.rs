//! Commands for security logs, packet captures, e-mail, documents and Android artifacts.

use super::{run_job, tz_of, S};
use crate::analysis as svc;
use crate::error::AppResult;
use crate::parsers::{android, documents, logs};

// ------------------------------------------------------------ logs

#[tauri::command(async, rename_all = "snake_case")]
pub fn log_import(state: S, evidence_id: String, options: svc::LogImportOptions) -> AppResult<svc::LogImportSummary> {
    let c = state.ctx()?;
    let actor = c.actor();
    run_job(&state, &c, "log_import", None, serde_json::json!({"evidence_id": evidence_id, "format": options.format}), |h| svc::import_log(&c.ws, &c.conn, &actor, &evidence_id, &options, Some(&h.cancel), |f, m| h.progress(f, m)))
}

#[tauri::command]
pub fn log_formats() -> Vec<&'static str> {
    logs::FORMATS.to_vec()
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn log_imports(state: S, case_id: String) -> AppResult<Vec<svc::LogImportSummary>> {
    svc::list_log_imports(&state.ctx()?.conn, &case_id)
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn log_events(state: S, filter: svc::EventFilter) -> AppResult<svc::EventPage> {
    svc::list_events(&state.ctx()?.conn, &filter)
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn log_findings(state: S, case_id: String, log_import_id: Option<String>) -> AppResult<Vec<svc::LogFindingRow>> {
    svc::list_findings(&state.ctx()?.conn, &case_id, log_import_id.as_deref())
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn rule_list(state: S) -> AppResult<Vec<logs::Rule>> {
    logs::list_rules(&state.ctx()?.conn)
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn rule_save(state: S, rule: logs::Rule) -> AppResult<logs::Rule> {
    let c = state.ctx()?;
    let r = logs::save_rule(&c.conn, &rule)?;
    crate::audit::append(&c.conn, &c.actor(), "rule.save", "rule", &r.id, None, serde_json::json!({"enabled": r.enabled}))?;
    Ok(r)
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn rule_delete(state: S, id: String) -> AppResult<()> {
    let c = state.ctx()?;
    logs::delete_rule(&c.conn, &id)?;
    crate::audit::append(&c.conn, &c.actor(), "rule.delete", "rule", &id, None, serde_json::json!({}))?;
    Ok(())
}

// ------------------------------------------------------------ pcap

#[tauri::command(async, rename_all = "snake_case")]
pub fn pcap_analyze(state: S, evidence_id: String) -> AppResult<svc::CaptureRecord> {
    let c = state.ctx()?;
    let actor = c.actor();
    run_job(&state, &c, "pcap_analyze", None, serde_json::json!({"evidence_id": evidence_id}), |h| svc::analyze_capture(&c.ws, &c.conn, &actor, &evidence_id, Some(&h.cancel), |f, m| h.progress(f, m)))
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn pcap_list(state: S, case_id: String) -> AppResult<Vec<svc::CaptureRecord>> {
    svc::list_captures(&state.ctx()?.conn, &case_id)
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn pcap_get(state: S, id: String) -> AppResult<svc::CaptureRecord> {
    svc::get_capture(&state.ctx()?.conn, &id)
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn pcap_observations(state: S, capture_id: String, obs_type: Option<String>, query: Option<String>, limit: Option<i64>) -> AppResult<Vec<svc::ObservationRow>> {
    svc::list_observations(&state.ctx()?.conn, &capture_id, obs_type.as_deref().unwrap_or(""), query.as_deref().unwrap_or(""), limit.unwrap_or(500))
}

// ------------------------------------------------------------ email

#[tauri::command(async, rename_all = "snake_case")]
pub fn email_analyze(state: S, evidence_id: String) -> AppResult<svc::EmailRecord> {
    let c = state.ctx()?;
    let actor = c.actor();
    let tz = tz_of(&c.settings.default_timezone)?;
    run_job(&state, &c, "email_analyze", None, serde_json::json!({"evidence_id": evidence_id}), |_| svc::analyze_email_evidence(&c.ws, &c.conn, &actor, &evidence_id, tz))
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn email_analyze_headers(state: S, case_id: String, text: String) -> AppResult<svc::EmailRecord> {
    let c = state.ctx()?;
    let tz = tz_of(&c.settings.default_timezone)?;
    svc::analyze_pasted_headers(&c.conn, &c.actor(), &case_id, &text, tz)
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn email_list(state: S, case_id: String) -> AppResult<Vec<svc::EmailRecord>> {
    svc::list_emails(&state.ctx()?.conn, &case_id)
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn email_get(state: S, id: String) -> AppResult<svc::EmailRecord> {
    svc::get_email(&state.ctx()?.conn, &id)
}

// ------------------------------------------------------------ documents

#[tauri::command(async, rename_all = "snake_case")]
pub fn document_analyze(state: S, evidence_id: String) -> AppResult<svc::DocumentRecord> {
    let c = state.ctx()?;
    let actor = c.actor();
    run_job(&state, &c, "document_analyze", None, serde_json::json!({"evidence_id": evidence_id}), |_| svc::analyze_document(&c.ws, &c.conn, &actor, &evidence_id))
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn document_list(state: S, case_id: String) -> AppResult<Vec<svc::DocumentRecord>> {
    let mut v = svc::list_documents(&state.ctx()?.conn, &case_id)?;
    for d in &mut v {
        // Lists stay light: drop the large text-derived fields.
        if let Some(m) = d.analysis.as_object_mut() {
            m.remove("observables");
            m.remove("structure");
        }
    }
    Ok(v)
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn document_get(state: S, id: String) -> AppResult<svc::DocumentRecord> {
    svc::get_document(&state.ctx()?.conn, &id)
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn document_text(state: S, id: String, max_chars: Option<usize>) -> AppResult<String> {
    let t = svc::document_text(&state.ctx()?.conn, &id)?;
    let max = max_chars.unwrap_or(200_000).min(2_000_000);
    Ok(t.chars().take(max).collect())
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn document_search(state: S, id: String, keyword: String) -> AppResult<Vec<documents::KeywordHit>> {
    let t = svc::document_text(&state.ctx()?.conn, &id)?;
    Ok(documents::keyword_search(&t, &keyword, 500))
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn document_compare(state: S, a: String, b: String) -> AppResult<documents::Comparison> {
    let c = state.ctx()?;
    Ok(documents::compare(&svc::document_text(&c.conn, &a)?, &svc::document_text(&c.conn, &b)?))
}

// ------------------------------------------------------------ android

#[tauri::command(async, rename_all = "snake_case")]
pub fn android_analyze(state: S, evidence_id: String, options: Option<svc::AndroidAnalyzeOptions>) -> AppResult<svc::AndroidRecord> {
    let c = state.ctx()?;
    let actor = c.actor();
    let o = options.unwrap_or_default();
    run_job(&state, &c, "android_analyze", None, serde_json::json!({"evidence_id": evidence_id}), |_| svc::analyze_android(&c.ws, &c.conn, &actor, &evidence_id, &o))
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn android_list(state: S, case_id: String) -> AppResult<Vec<svc::AndroidRecord>> {
    svc::list_android(&state.ctx()?.conn, &case_id)
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn android_get(state: S, id: String) -> AppResult<svc::AndroidRecord> {
    svc::get_android(&state.ctx()?.conn, &id)
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn android_sqlite_tables(state: S, evidence_id: String) -> AppResult<Vec<android::TableInfo>> {
    let c = state.ctx()?;
    let p = crate::evidence::vault_path(&c.ws, &c.conn, &evidence_id)?;
    android::sqlite_tables(&p)
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn android_sqlite_rows(state: S, evidence_id: String, table: String, offset: i64, limit: i64) -> AppResult<android::TablePage> {
    let c = state.ctx()?;
    let p = crate::evidence::vault_path(&c.ws, &c.conn, &evidence_id)?;
    android::sqlite_rows(&p, &table, offset, limit)
}
