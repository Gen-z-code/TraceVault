//! Typed application settings persisted in `application_settings`.

use crate::error::{AppError, AppResult};
use crate::util::now_utc;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
#[derive(Default)]
pub struct InvestigatorProfile {
    pub name: String,
    pub investigator_id: String,
    pub organization: String,
    pub role: String,
}


#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct ReportBranding {
    pub organization_name: String,
    pub header_text: String,
    pub footer_text: String,
    pub confidentiality_label: String,
}

impl Default for ReportBranding {
    fn default() -> Self {
        Self {
            organization_name: String::new(),
            header_text: "TraceVault Investigation Report".into(),
            footer_text: "Generated locally by TraceVault".into(),
            confidentiality_label: "CONFIDENTIAL".into(),
        }
    }
}

/// User-facing settings (the app-lock hash is stored separately and never returned).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Settings {
    pub investigator: InvestigatorProfile,
    pub theme: String,
    pub reduced_motion: bool,
    pub default_timezone: String,
    pub branding: ReportBranding,
    pub backup_directory: String,
    pub backup_encrypt_by_default: bool,
    pub default_hash_algorithm: String,
    pub compute_sha512_on_import: bool,
    pub compute_legacy_hashes_on_import: bool,
    pub max_import_size_mb: u64,
    pub max_parallel_jobs: u32,
    pub verify_audit_on_open: bool,
    pub verify_evidence_on_open: bool,
    pub lock_enabled: bool,
    pub lock_timeout_minutes: u32,
    pub redact_paths_in_diagnostics: bool,
    pub store_original_paths: bool,
    pub onboarding_complete: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            investigator: InvestigatorProfile::default(),
            theme: "dark".into(),
            reduced_motion: false,
            default_timezone: "UTC".into(),
            branding: ReportBranding::default(),
            backup_directory: String::new(),
            backup_encrypt_by_default: true,
            default_hash_algorithm: "sha256".into(),
            compute_sha512_on_import: true,
            compute_legacy_hashes_on_import: true,
            max_import_size_mb: 8192,
            max_parallel_jobs: 2,
            verify_audit_on_open: true,
            verify_evidence_on_open: false,
            lock_enabled: false,
            lock_timeout_minutes: 15,
            redact_paths_in_diagnostics: true,
            store_original_paths: true,
            onboarding_complete: false,
        }
    }
}

impl Settings {
    pub fn validate(&self) -> AppResult<()> {
        crate::util::one_of("theme", &self.theme, &["dark", "light"])?;
        crate::util::one_of("default_hash_algorithm", &self.default_hash_algorithm, &["sha256", "sha512", "sha1", "md5"])?;
        if self.default_timezone.parse::<crate::forensics::timefmt::TzSpec>().is_err() {
            return Err(AppError::Invalid("default_timezone must be 'UTC' or a fixed offset like +05:30".into()));
        }
        if !(1..=1_048_576).contains(&self.max_import_size_mb) {
            return Err(AppError::Invalid("max_import_size_mb must be between 1 and 1048576".into()));
        }
        if !(1..=8).contains(&self.max_parallel_jobs) {
            return Err(AppError::Invalid("max_parallel_jobs must be between 1 and 8".into()));
        }
        if !(1..=1440).contains(&self.lock_timeout_minutes) {
            return Err(AppError::Invalid("lock_timeout_minutes must be between 1 and 1440".into()));
        }
        for (f, v, m) in [
            ("investigator name", &self.investigator.name, 200usize),
            ("investigator id", &self.investigator.investigator_id, 100),
            ("organization", &self.investigator.organization, 200),
            ("branding", &self.branding.header_text, 300),
            ("branding", &self.branding.footer_text, 300),
            ("branding", &self.branding.organization_name, 200),
            ("confidentiality label", &self.branding.confidentiality_label, 60),
            ("backup directory", &self.backup_directory, 1000),
        ] {
            if v.chars().count() > m {
                return Err(AppError::Invalid(format!("{f} too long")));
            }
        }
        Ok(())
    }

    /// The identifier recorded in custody and audit events.
    pub fn actor(&self) -> String {
        let p = &self.investigator;
        match (p.name.trim(), p.investigator_id.trim()) {
            ("", "") => "unassigned-investigator".into(),
            (n, "") => n.to_string(),
            ("", i) => i.to_string(),
            (n, i) => format!("{n} ({i})"),
        }
    }
}

const SETTINGS_KEY: &str = "settings";
const LOCK_HASH_KEY: &str = "app_lock_hash";

pub fn load(conn: &Connection) -> AppResult<Settings> {
    let v: Option<String> = conn
        .query_row("SELECT value_json FROM application_settings WHERE key = ?1", [SETTINGS_KEY], |r| r.get(0))
        .optional()?;
    Ok(match v {
        Some(j) => serde_json::from_str(&j).unwrap_or_default(),
        None => Settings::default(),
    })
}

pub fn save(conn: &Connection, s: &Settings) -> AppResult<()> {
    s.validate()?;
    put_raw(conn, SETTINGS_KEY, &serde_json::to_string(s)?)
}

fn put_raw(conn: &Connection, key: &str, value: &str) -> AppResult<()> {
    conn.execute(
        "INSERT INTO application_settings (key, value_json, updated_at) VALUES (?1, ?2, ?3)
         ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at",
        params![key, value, now_utc()],
    )?;
    Ok(())
}

pub fn get_lock_hash(conn: &Connection) -> AppResult<Option<String>> {
    let v: Option<String> = conn
        .query_row("SELECT value_json FROM application_settings WHERE key = ?1", [LOCK_HASH_KEY], |r| r.get(0))
        .optional()?;
    Ok(v.and_then(|j| serde_json::from_str::<String>(&j).ok()).filter(|s| !s.is_empty()))
}

pub fn set_lock_hash(conn: &Connection, hash: Option<&str>) -> AppResult<()> {
    match hash {
        Some(h) => put_raw(conn, LOCK_HASH_KEY, &serde_json::to_string(h)?),
        None => {
            conn.execute("DELETE FROM application_settings WHERE key = ?1", [LOCK_HASH_KEY])?;
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_roundtrip_and_defaults() {
        let conn = crate::database::test_conn();
        let s = load(&conn).unwrap();
        assert_eq!(s, Settings::default());
        let mut s2 = s.clone();
        s2.investigator.name = "A. Analyst".into();
        s2.investigator.investigator_id = "INV-7".into();
        s2.theme = "light".into();
        s2.default_timezone = "+05:30".into();
        save(&conn, &s2).unwrap();
        let back = load(&conn).unwrap();
        assert_eq!(back, s2);
        assert_eq!(back.actor(), "A. Analyst (INV-7)");
    }

    #[test]
    fn invalid_settings_rejected() {
        let conn = crate::database::test_conn();
        let s = Settings { theme: "neon".into(), ..Default::default() };
        assert!(save(&conn, &s).is_err());
        let s = Settings { default_timezone: "Mars/Olympus".into(), ..Default::default() };
        assert!(save(&conn, &s).is_err());
    }
}
