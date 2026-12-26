//! Tauri command layer. Commands are thin: they obtain a context (which
//! enforces the application lock in the backend), validate input, delegate
//! to the library modules and return serialisable results or `AppError`.
//!
//! The frontend has no filesystem, shell or network access of its own; file
//! paths come from native open/save dialogs and are validated here.

pub mod analysis;
pub mod data;
pub mod ops;

use crate::database::{settings, Workspace};
use crate::diagnostics;
use crate::error::{AppError, AppResult};
use crate::jobs::JobHandle;
use crate::security::lock;
use crate::state::{AppConfig, AppState, Ctx};
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

pub type S<'a> = tauri::State<'a, AppState>;

/// Run long work as a tracked background job with progress events.
pub(crate) fn run_job<T: Serialize>(state: &AppState, c: &Ctx, job_type: &str, case_id: Option<&str>, params: serde_json::Value, f: impl FnOnce(&JobHandle) -> AppResult<T>) -> AppResult<T> {
    let h = state.jobs.start(Some(&c.ws), job_type, case_id, params)?;
    let r = f(&h);
    if let Err(e) = &r {
        if !matches!(e, AppError::Cancelled) {
            diagnostics::log_error(&c.ws, job_type, e.kind(), &e.to_string());
        }
    }
    h.finish(&r, &state.jobs);
    r
}

/// Read a small user-selected text file (imports, manifests).
pub(crate) fn read_text_input(path: &str, max: u64) -> AppResult<String> {
    let p = PathBuf::from(path);
    let m = crate::security::paths::require_regular_file(&p)?;
    if m.len() > max {
        return Err(AppError::Limit(format!("file is larger than the {} MiB limit for this import", max / 1048576)));
    }
    let b = std::fs::read(&p)?;
    Ok(String::from_utf8_lossy(&b).into_owned())
}

pub(crate) fn tz_of(s: &str) -> AppResult<crate::forensics::timefmt::TzSpec> {
    if s.trim().is_empty() {
        Ok(crate::forensics::timefmt::TzSpec::utc())
    } else {
        s.parse().map_err(AppError::Invalid)
    }
}

// ------------------------------------------------------------ app / workspace

#[derive(Serialize)]
pub struct AppInfo {
    pub name: &'static str,
    pub version: &'static str,
    pub tagline: &'static str,
    pub developer: &'static str,
    pub repository: &'static str,
    pub license: &'static str,
    pub offline: bool,
    pub platform: String,
}

#[tauri::command]
pub fn app_info() -> AppInfo {
    AppInfo {
        name: "TraceVault",
        version: env!("CARGO_PKG_VERSION"),
        tagline: "Investigate. Correlate. Preserve.",
        developer: "Raj Kumar Sah",
        repository: "https://github.com/Gen-z-code",
        license: "MIT",
        offline: true,
        platform: format!("{} {}", std::env::consts::OS, std::env::consts::ARCH),
    }
}

#[derive(Serialize)]
pub struct WorkspaceStatus {
    pub open: bool,
    pub path: Option<String>,
    pub name: Option<String>,
    pub locked: bool,
    pub lock_enabled: bool,
    pub has_lock_password: bool,
    pub onboarding_complete: bool,
    pub theme: String,
    pub reduced_motion: bool,
    pub recent: AppConfig,
    pub audit_ok: Option<bool>,
}

fn workspace_name(ws: &Workspace) -> String {
    ws.conn().ok().and_then(|c| c.query_row("SELECT name FROM workspaces ORDER BY created_at LIMIT 1", [], |r| r.get::<_, String>(0)).ok()).unwrap_or_default()
}

fn status(state: &AppState, audit_ok: Option<bool>) -> AppResult<WorkspaceStatus> {
    let ws = state.workspace.read().expect("lock").clone();
    let recent = state.load_config();
    let Some(ws) = ws else {
        return Ok(WorkspaceStatus { open: false, path: None, name: None, locked: false, lock_enabled: false, has_lock_password: false, onboarding_complete: false, theme: "dark".into(), reduced_motion: false, recent, audit_ok });
    };
    let conn = ws.conn()?;
    let s = settings::load(&conn)?;
    let has = settings::get_lock_hash(&conn)?.is_some();
    Ok(WorkspaceStatus {
        open: true,
        path: Some(ws.root.to_string_lossy().into_owned()),
        name: Some(workspace_name(&ws)),
        locked: s.lock_enabled && !state.unlocked.load(Ordering::SeqCst),
        lock_enabled: s.lock_enabled,
        has_lock_password: has,
        onboarding_complete: s.onboarding_complete,
        theme: s.theme,
        reduced_motion: s.reduced_motion,
        recent,
        audit_ok,
    })
}

fn activate(state: &AppState, ws: Workspace) -> AppResult<Option<bool>> {
    state.jobs.cancel_all();
    let conn = ws.conn()?;
    crate::jobs::recover_interrupted(&conn)?;
    let s = settings::load(&conn)?;
    state.jobs.set_max_parallel(s.max_parallel_jobs as usize);
    let audit_ok = if s.verify_audit_on_open { Some(crate::audit::verify(&conn)?.ok) } else { None };
    let locked = s.lock_enabled && settings::get_lock_hash(&conn)?.is_some();
    state.unlocked.store(!locked, Ordering::SeqCst);
    *state.last_activity.lock().expect("lock") = std::time::Instant::now();
    state.remember_workspace(&ws.root, &workspace_name(&ws))?;
    *state.workspace.write().expect("lock") = Some(ws);
    Ok(audit_ok)
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn workspace_status(state: S) -> AppResult<WorkspaceStatus> {
    status(&state, None)
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn workspace_create(state: S, path: String, name: String) -> AppResult<WorkspaceStatus> {
    let name = crate::util::required("workspace name", &name, 120)?;
    let p = PathBuf::from(&path);
    if !p.is_absolute() {
        return Err(AppError::Invalid("choose an absolute folder path".into()));
    }
    let ws = Workspace::create(&p, &name)?;
    let a = activate(&state, ws)?;
    status(&state, a)
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn workspace_open(state: S, path: String) -> AppResult<WorkspaceStatus> {
    let ws = Workspace::open(Path::new(&path))?;
    let a = activate(&state, ws)?;
    status(&state, a)
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn workspace_close(state: S) -> AppResult<WorkspaceStatus> {
    state.jobs.cancel_all();
    *state.workspace.write().expect("lock") = None;
    state.unlocked.store(true, Ordering::SeqCst);
    status(&state, None)
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn workspace_forget_recent(state: S, path: String) -> AppResult<WorkspaceStatus> {
    state.forget_workspace(&path)?;
    status(&state, None)
}

// ------------------------------------------------------------ lock

#[tauri::command(async, rename_all = "snake_case")]
pub fn lock_unlock(state: S, password: String) -> AppResult<bool> {
    let ws = state.workspace()?;
    let conn = ws.conn()?;
    let Some(h) = settings::get_lock_hash(&conn)? else {
        state.unlocked.store(true, Ordering::SeqCst);
        return Ok(true);
    };
    // Constant work regardless of outcome (Argon2id verification).
    let ok = lock::verify_password(&password, &h);
    if ok {
        state.unlocked.store(true, Ordering::SeqCst);
        *state.last_activity.lock().expect("lock") = std::time::Instant::now();
        crate::audit::append(&conn, &settings::load(&conn)?.actor(), "app.unlock", "workspace", "", None, serde_json::json!({}))?;
    } else {
        std::thread::sleep(std::time::Duration::from_millis(400));
        crate::audit::append(&conn, "system", "app.unlock_failed", "workspace", "", None, serde_json::json!({}))?;
    }
    Ok(ok)
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn lock_now(state: S) -> AppResult<()> {
    let ws = state.workspace()?;
    let conn = ws.conn()?;
    if settings::load(&conn)?.lock_enabled && settings::get_lock_hash(&conn)?.is_some() {
        state.unlocked.store(false, Ordering::SeqCst);
    }
    Ok(())
}

/// Set or change the lock password (requires the current one when set).
#[tauri::command(async, rename_all = "snake_case")]
pub fn lock_set_password(state: S, current: String, new_password: String) -> AppResult<()> {
    let c = state.ctx()?;
    if let Some(h) = settings::get_lock_hash(&c.conn)? {
        if !lock::verify_password(&current, &h) {
            return Err(AppError::Security("current password is incorrect".into()));
        }
    }
    let phc = lock::hash_password(&new_password)?;
    settings::set_lock_hash(&c.conn, Some(&phc))?;
    let mut s = c.settings.clone();
    s.lock_enabled = true;
    settings::save(&c.conn, &s)?;
    crate::audit::append(&c.conn, &c.actor(), "app.lock_password_set", "workspace", "", None, serde_json::json!({}))?;
    Ok(())
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn lock_disable(state: S, current: String) -> AppResult<()> {
    let c = state.ctx()?;
    if let Some(h) = settings::get_lock_hash(&c.conn)? {
        if !lock::verify_password(&current, &h) {
            return Err(AppError::Security("current password is incorrect".into()));
        }
    }
    settings::set_lock_hash(&c.conn, None)?;
    let mut s = c.settings.clone();
    s.lock_enabled = false;
    settings::save(&c.conn, &s)?;
    crate::audit::append(&c.conn, &c.actor(), "app.lock_disabled", "workspace", "", None, serde_json::json!({}))?;
    Ok(())
}

// ------------------------------------------------------------ settings

#[tauri::command(async, rename_all = "snake_case")]
pub fn settings_get(state: S) -> AppResult<settings::Settings> {
    Ok(state.ctx()?.settings)
}

#[tauri::command(async, rename_all = "snake_case")]
pub fn settings_save(state: S, settings: settings::Settings) -> AppResult<settings::Settings> {
    let c = state.ctx()?;
    let mut s = settings;
    // The lock flag is only changed through the lock commands.
    s.lock_enabled = c.settings.lock_enabled;
    s.validate()?;
    settings::save(&c.conn, &s)?;
    state.jobs.set_max_parallel(s.max_parallel_jobs as usize);
    crate::audit::append(&c.conn, &s.actor(), "settings.update", "settings", "", None, serde_json::json!({}))?;
    Ok(s)
}
