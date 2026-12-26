//! Workspace layout, SQLite connection setup and versioned migrations.

pub mod search;
pub mod settings;

use crate::error::{AppError, AppResult};
use crate::util::now_utc;
use rusqlite::{params, Connection, OpenFlags};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

pub const DB_FILE: &str = "tracevault.db";
pub const WORKSPACE_MARKER: &str = "tracevault-workspace.json";

/// Embedded, ordered migrations. Never edit a released migration: add a new one.
pub const MIGRATIONS: &[(i64, &str, &str)] = &[
    (1, "initial", include_str!("../../migrations/0001_initial.sql")),
    (2, "seed_rules_and_templates", include_str!("../../migrations/0002_seed.sql")),
];

/// An open workspace directory.
#[derive(Debug, Clone)]
pub struct Workspace {
    pub root: PathBuf,
}

impl Workspace {
    pub fn db_path(&self) -> PathBuf {
        self.root.join(DB_FILE)
    }
    pub fn evidence_dir(&self) -> PathBuf {
        self.root.join("evidence")
    }
    pub fn reports_dir(&self) -> PathBuf {
        self.root.join("reports")
    }
    pub fn exports_dir(&self) -> PathBuf {
        self.root.join("exports")
    }
    pub fn backups_dir(&self) -> PathBuf {
        self.root.join("backups")
    }
    pub fn tmp_dir(&self) -> PathBuf {
        self.root.join("tmp")
    }
    pub fn logs_dir(&self) -> PathBuf {
        self.root.join("logs")
    }

    /// Open a new connection with TraceVault's pragmas applied.
    pub fn conn(&self) -> AppResult<Connection> {
        open_connection(&self.db_path())
    }

    /// Create a new workspace in an empty (or non-existent) directory.
    pub fn create(root: &Path, name: &str) -> AppResult<Workspace> {
        if root.exists() {
            let meta = std::fs::symlink_metadata(root)?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(AppError::Invalid("workspace path must be a real directory".into()));
            }
            if std::fs::read_dir(root)?.next().is_some() {
                return Err(AppError::Conflict(
                    "the chosen folder is not empty; choose an empty folder for a new workspace".into(),
                ));
            }
        } else {
            std::fs::create_dir_all(root)?;
        }
        let ws = Workspace { root: root.to_path_buf() };
        ws.ensure_dirs()?;
        let conn = ws.conn()?;
        migrate(&conn)?;
        let id = crate::util::new_id("WS");
        conn.execute(
            "INSERT INTO workspaces (id, name, created_at, app_version) VALUES (?1, ?2, ?3, ?4)",
            params![id, name, now_utc(), env!("CARGO_PKG_VERSION")],
        )?;
        let marker = serde_json::json!({
            "app": "TraceVault",
            "workspace_id": id,
            "name": name,
            "created_at": now_utc(),
            "format": 1
        });
        crate::security::paths::atomic_write(
            &ws.root.join(WORKSPACE_MARKER),
            serde_json::to_string_pretty(&marker)?.as_bytes(),
            &ws.tmp_dir(),
        )?;
        crate::audit::append(&conn, "system", "workspace.create", "workspace", &id, None, serde_json::json!({ "name": name }))?;
        Ok(ws)
    }

    /// Open an existing workspace, applying pending migrations.
    pub fn open(root: &Path) -> AppResult<Workspace> {
        let ws = Workspace { root: root.to_path_buf() };
        if !ws.db_path().is_file() || !root.join(WORKSPACE_MARKER).is_file() {
            return Err(AppError::NotFound(
                "this folder is not a TraceVault workspace (missing database or marker file)".into(),
            ));
        }
        ws.ensure_dirs()?;
        ws.clear_tmp();
        let conn = ws.conn()?;
        migrate(&conn)?;
        Ok(ws)
    }

    fn ensure_dirs(&self) -> AppResult<()> {
        for d in [self.evidence_dir(), self.reports_dir(), self.exports_dir(), self.backups_dir(), self.tmp_dir(), self.logs_dir()] {
            std::fs::create_dir_all(&d)?;
        }
        Ok(())
    }

    /// Remove leftover staging files from an interrupted operation.
    fn clear_tmp(&self) {
        if let Ok(rd) = std::fs::read_dir(self.tmp_dir()) {
            for e in rd.flatten() {
                let p = e.path();
                if let Ok(m) = std::fs::symlink_metadata(&p) {
                    if m.is_file() {
                        let _ = std::fs::remove_file(&p);
                    } else if m.is_dir() {
                        let _ = std::fs::remove_dir_all(&p);
                    }
                }
            }
        }
    }
}

pub fn open_connection(path: &Path) -> AppResult<Connection> {
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.busy_timeout(std::time::Duration::from_secs(10))?;
    conn.execute_batch(
        "PRAGMA foreign_keys = ON;
         PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA trusted_schema = OFF;
         PRAGMA secure_delete = ON;",
    )?;
    Ok(conn)
}

/// Open an arbitrary SQLite file strictly read-only (used for Android DB inspection).
pub fn open_readonly(path: &Path) -> AppResult<Connection> {
    let uri = format!(
        "file:{}?mode=ro&immutable=1",
        path.to_string_lossy().replace('\\', "/").replace('?', "%3f").replace('#', "%23")
    );
    let conn = Connection::open_with_flags(
        uri,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.execute_batch("PRAGMA trusted_schema = OFF; PRAGMA query_only = ON;")?;
    Ok(conn)
}

fn checksum(sql: &str) -> String {
    hex::encode(Sha256::digest(sql.as_bytes()))
}

/// Apply pending migrations, each in its own transaction. Refuses to run
/// against a database whose applied migrations do not match the embedded SQL
/// or that was written by a newer version.
pub fn migrate(conn: &Connection) -> AppResult<Vec<i64>> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_migrations (
            version    INTEGER PRIMARY KEY,
            name       TEXT NOT NULL,
            checksum   TEXT NOT NULL,
            applied_at TEXT NOT NULL
        );",
    )?;
    let mut applied: Vec<(i64, String)> = Vec::new();
    {
        let mut st = conn.prepare("SELECT version, checksum FROM schema_migrations ORDER BY version")?;
        let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        for r in rows {
            applied.push(r?);
        }
    }
    let latest = MIGRATIONS.last().map(|m| m.0).unwrap_or(0);
    for (v, sum) in &applied {
        match MIGRATIONS.iter().find(|m| m.0 == *v) {
            None if *v > latest => {
                return Err(AppError::Conflict(format!(
                    "workspace schema v{v} is newer than this application supports (v{latest}); upgrade TraceVault"
                )))
            }
            None => return Err(AppError::Integrity(format!("unknown migration v{v} recorded"))),
            Some(m) if &checksum(m.2) != sum => {
                return Err(AppError::Integrity(format!("migration v{v} checksum mismatch")))
            }
            _ => {}
        }
    }
    let mut newly = Vec::new();
    for (version, name, sql) in MIGRATIONS {
        if applied.iter().any(|(v, _)| v == version) {
            continue;
        }
        conn.execute_batch("BEGIN IMMEDIATE")?;
        let res = (|| -> AppResult<()> {
            conn.execute_batch(sql)?;
            conn.execute(
                "INSERT INTO schema_migrations (version, name, checksum, applied_at) VALUES (?1, ?2, ?3, ?4)",
                params![version, name, checksum(sql), now_utc()],
            )?;
            Ok(())
        })();
        match res {
            Ok(()) => {
                conn.execute_batch("COMMIT")?;
                newly.push(*version);
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK");
                return Err(e);
            }
        }
    }
    Ok(newly)
}

pub fn schema_version(conn: &Connection) -> AppResult<i64> {
    Ok(conn.query_row("SELECT COALESCE(MAX(version), 0) FROM schema_migrations", [], |r| r.get(0))?)
}

#[cfg(any(test, feature = "fuzzing"))]
pub fn test_conn() -> Connection {
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
    migrate(&conn).unwrap();
    conn
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migrations_apply_and_are_idempotent() {
        let conn = Connection::open_in_memory().unwrap();
        let first = migrate(&conn).unwrap();
        assert_eq!(first, MIGRATIONS.iter().map(|m| m.0).collect::<Vec<_>>());
        let second = migrate(&conn).unwrap();
        assert!(second.is_empty());
        assert_eq!(schema_version(&conn).unwrap(), MIGRATIONS.last().unwrap().0);
        let fk: i64 = conn.query_row("PRAGMA foreign_key_check", [], |r| r.get(0)).unwrap_or(0);
        assert_eq!(fk, 0);
    }

    #[test]
    fn tampered_migration_checksum_is_rejected() {
        let conn = Connection::open_in_memory().unwrap();
        migrate(&conn).unwrap();
        conn.execute("UPDATE schema_migrations SET checksum = 'x' WHERE version = 1", []).unwrap();
        assert!(matches!(migrate(&conn), Err(AppError::Integrity(_))));
    }

    #[test]
    fn newer_schema_is_rejected() {
        let conn = Connection::open_in_memory().unwrap();
        migrate(&conn).unwrap();
        conn.execute(
            "INSERT INTO schema_migrations (version, name, checksum, applied_at) VALUES (999, 'future', 'x', 'now')",
            [],
        )
        .unwrap();
        assert!(matches!(migrate(&conn), Err(AppError::Conflict(_))));
    }

    #[test]
    fn workspace_create_requires_empty_dir_and_reopens() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("ws");
        let ws = Workspace::create(&root, "Test").unwrap();
        assert!(ws.db_path().is_file());
        assert!(Workspace::create(&root, "Again").is_err());
        let reopened = Workspace::open(&root).unwrap();
        let n: i64 = reopened.conn().unwrap().query_row("SELECT COUNT(*) FROM workspaces", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 1);
    }

    #[test]
    fn opening_non_workspace_fails() {
        let dir = tempfile::tempdir().unwrap();
        assert!(matches!(Workspace::open(dir.path()), Err(AppError::NotFound(_))));
    }
}
