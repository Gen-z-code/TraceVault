//! Commands for reporting, backup/restore, diagnostics and jobs.

use super::{run_job, S};
use crate::backup;
use crate::diagnostics;
use crate::error::{AppError, AppResult};
use crate::reporting;
use std::path::PathBuf;

// ------------------------------------------------------------ reports

#[tauri::command(async, rename_all = "snake_case")]
pub fn report_templates(state: S) -> AppResult<Vec<reporting::Template>> {
    reporting::list_templates(&state.ctx()?.conn)
}

#[tauri::command]
pub fn report_sections() -> Vec<(&'static str, &'static str)> {
    reporting::SECTION_TITLES.to_vec()
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn report_preview(state: S, request: reporting::ReportRequest) -> AppResult<String> {
    reporting::preview_html(&state.ctx()?.conn, &request)
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn report_generate(state: S, request: reporting::ReportRequest) -> AppResult<reporting::ReportRecord> {
    let c = state.ctx()?;
    let actor = c.actor();
    run_job(&state, &c, "report_generate", Some(&request.case_id), serde_json::json!({"format": request.format}), |h| {
        h.progress(0.1, "Assembling report");
        reporting::generate(&c.ws, &c.conn, &actor, &request)
    })
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn report_list(state: S, case_id: String) -> AppResult<Vec<reporting::ReportRecord>> {
    reporting::list(&state.ctx()?.conn, &case_id)
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn report_verify(state: S, id: String) -> AppResult<bool> {
    let c = state.ctx()?;
    reporting::verify_report(&c.ws, &c.conn, &id)
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn report_export(state: S, id: String, dest: String) -> AppResult<()> {
    let c = state.ctx()?;
    reporting::export_report(&c.ws, &c.conn, &c.actor(), &id, &PathBuf::from(dest))
}

// ------------------------------------------------------------ backup

fn pass(p: Option<String>) -> Option<String> {
    p.filter(|s| !s.is_empty())
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn backup_create(state: S, dest: String, passphrase: Option<String>) -> AppResult<backup::BackupRecord> {
    let c = state.ctx()?;
    let actor = c.actor();
    let p = pass(passphrase);
    run_job(&state, &c, "backup_create", None, serde_json::json!({"encrypted": p.is_some()}), |h| backup::create_backup(&c.ws, &c.conn, &actor, &PathBuf::from(&dest), p.as_deref(), Some(&h.cancel), |f, m| h.progress(f, m)))
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn backup_export_case(state: S, case_id: String, dest: String, passphrase: Option<String>) -> AppResult<backup::BackupRecord> {
    let c = state.ctx()?;
    let actor = c.actor();
    let p = pass(passphrase);
    run_job(&state, &c, "case_export", Some(&case_id), serde_json::json!({"encrypted": p.is_some()}), |h| backup::export_case(&c.ws, &c.conn, &actor, &case_id, &PathBuf::from(&dest), p.as_deref(), Some(&h.cancel), |f, m| h.progress(f, m)))
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn backup_list(state: S) -> AppResult<Vec<backup::BackupRecord>> {
    backup::list(&state.ctx()?.conn)
}

/// Verification and preview work without an open workspace (system temp is used).
fn scratch(state: &crate::state::AppState) -> PathBuf {
    match state.workspace() {
        Ok(ws) => ws.tmp_dir(),
        Err(_) => std::env::temp_dir().join(format!("tracevault-{}", crate::util::random_base32(8))),
    }
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn backup_verify(state: S, path: String, passphrase: Option<String>) -> AppResult<backup::VerifyResult> {
    let p = pass(passphrase);
    let sc = scratch(&state);
    let path = PathBuf::from(&path);
    let r = match state.ctx() {
        Ok(c) => {
            let actor = c.actor();
            let r = run_job(&state, &c, "backup_verify", None, serde_json::json!({}), |h| backup::verify_backup(&path, p.as_deref(), &sc, Some(&h.cancel), |f, m| h.progress(f, m)))?;
            backup::record_verification(&c.conn, &actor, &path, r.ok)?;
            r
        }
        Err(AppError::Locked) => return Err(AppError::Locked),
        Err(_) => backup::verify_backup(&path, p.as_deref(), &sc, None, |_, _| {})?,
    };
    Ok(r)
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn backup_preview(state: S, path: String, passphrase: Option<String>) -> AppResult<backup::RestorePreview> {
    if matches!(state.ctx(), Err(AppError::Locked)) {
        return Err(AppError::Locked);
    }
    backup::preview_backup(&PathBuf::from(path), pass(passphrase).as_deref(), &scratch(&state))
}

/// Restore into an empty folder as a separate workspace. The open workspace
/// is untouched; the UI may then offer to open the restored one.
#[tauri::command(async, rename_all = "snake_case")]
pub fn backup_restore(state: S, path: String, target: String, passphrase: Option<String>) -> AppResult<String> {
    if matches!(state.ctx(), Err(AppError::Locked)) {
        return Err(AppError::Locked);
    }
    let actor = state.ctx().map(|c| c.actor()).unwrap_or_else(|_| "system".into());
    let p = pass(passphrase);
    let target = PathBuf::from(target);
    if !target.is_absolute() {
        return Err(AppError::Invalid("choose an absolute folder path".into()));
    }
    let h = state.jobs.start(None, "backup_restore", None, serde_json::json!({}))?;
    let r = backup::restore_backup(&PathBuf::from(&path), p.as_deref(), &target, &actor, Some(&h.cancel), |f, m| h.progress(f, m)).map(|ws| ws.root.to_string_lossy().into_owned());
    h.finish(&r, &state.jobs);
    r
}

// ------------------------------------------------------------ diagnostics & jobs

#[tauri::command(async, rename_all = "snake_case")]
pub fn diagnostics_run(state: S) -> AppResult<diagnostics::Diagnostics> {
    let c = state.ctx()?;
    diagnostics::run(&c.ws, &c.conn, c.settings.redact_paths_in_diagnostics)
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn diagnostics_export(state: S, dest: String) -> AppResult<()> {
    let c = state.ctx()?;
    diagnostics::export(&c.ws, &c.conn, &PathBuf::from(dest), c.settings.redact_paths_in_diagnostics)
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn jobs_list(state: S, limit: Option<u32>) -> AppResult<Vec<crate::jobs::JobRecord>> {
    crate::jobs::list(&state.ctx()?.conn, limit.unwrap_or(100).min(1000))
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn job_cancel(state: S, id: String) -> bool {
    state.jobs.cancel(&id)
}
