//! Shared application state and the per-user application config file
//! (recent workspaces only — never case data).

use crate::database::{settings, Workspace};
use crate::error::{AppError, AppResult};
use crate::jobs::JobManager;
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, RwLock};
use std::time::Instant;

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    #[serde(default)]
    pub recent_workspaces: Vec<RecentWorkspace>,
    #[serde(default)]
    pub last_workspace: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RecentWorkspace {
    pub path: String,
    pub name: String,
    pub opened_at: String,
}

pub struct AppState {
    pub workspace: RwLock<Option<Workspace>>,
    pub unlocked: AtomicBool,
    pub last_activity: Mutex<Instant>,
    pub jobs: JobManager,
    pub config_dir: PathBuf,
}

/// Everything a data command needs: the workspace, a fresh connection, and current settings.
pub struct Ctx {
    pub ws: Workspace,
    pub conn: Connection,
    pub settings: settings::Settings,
}

impl Ctx {
    pub fn actor(&self) -> String {
        self.settings.actor()
    }
}

impl AppState {
    pub fn new(config_dir: PathBuf) -> Self {
        AppState {
            workspace: RwLock::new(None),
            unlocked: AtomicBool::new(true),
            last_activity: Mutex::new(Instant::now()),
            jobs: JobManager::default(),
            config_dir,
        }
    }

    pub fn workspace(&self) -> AppResult<Workspace> {
        self.workspace.read().expect("lock").clone().ok_or(AppError::NoWorkspace)
    }

    /// Context for data access. Enforces the application lock in the backend
    /// (the UI lock screen is not the security boundary) and the idle timeout.
    pub fn ctx(&self) -> AppResult<Ctx> {
        let ws = self.workspace()?;
        let conn = ws.conn()?;
        let s = settings::load(&conn)?;
        if s.lock_enabled {
            let idle = self.last_activity.lock().expect("lock").elapsed();
            if idle.as_secs() > u64::from(s.lock_timeout_minutes) * 60 {
                self.unlocked.store(false, Ordering::SeqCst);
            }
            if !self.unlocked.load(Ordering::SeqCst) {
                return Err(AppError::Locked);
            }
        }
        *self.last_activity.lock().expect("lock") = Instant::now();
        Ok(Ctx { ws, conn, settings: s })
    }

    fn config_path(&self) -> PathBuf {
        self.config_dir.join("app-config.json")
    }

    pub fn load_config(&self) -> AppConfig {
        std::fs::read_to_string(self.config_path())
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn remember_workspace(&self, path: &Path, name: &str) -> AppResult<()> {
        let mut cfg = self.load_config();
        let p = path.to_string_lossy().to_string();
        cfg.recent_workspaces.retain(|r| r.path != p);
        cfg.recent_workspaces.insert(0, RecentWorkspace { path: p.clone(), name: name.into(), opened_at: crate::util::now_utc() });
        cfg.recent_workspaces.truncate(10);
        cfg.last_workspace = Some(p);
        std::fs::create_dir_all(&self.config_dir)?;
        crate::security::paths::atomic_write(&self.config_path(), serde_json::to_string_pretty(&cfg)?.as_bytes(), &self.config_dir.join("tmp"))
    }

    pub fn forget_workspace(&self, path: &str) -> AppResult<()> {
        let mut cfg = self.load_config();
        cfg.recent_workspaces.retain(|r| r.path != path);
        if cfg.last_workspace.as_deref() == Some(path) {
            cfg.last_workspace = None;
        }
        std::fs::create_dir_all(&self.config_dir)?;
        crate::security::paths::atomic_write(&self.config_path(), serde_json::to_string_pretty(&cfg)?.as_bytes(), &self.config_dir.join("tmp"))
    }
}
