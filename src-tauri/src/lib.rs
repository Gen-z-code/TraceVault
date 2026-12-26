//! TraceVault backend library.

pub mod analysis;
pub mod audit;
pub mod backup;
pub mod commands;
pub mod core;
pub mod database;
pub mod diagnostics;
pub mod error;
pub mod evidence;
pub mod forensics;
#[cfg(any(test, feature = "fuzzing"))]
pub mod fuzz_targets;
pub mod jobs;
pub mod parsers;
pub mod reporting;
pub mod security;
pub mod state;
pub mod util;

use std::sync::Arc;
use tauri::{Emitter, Manager};

/// Application entry point (called from main.rs).
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            let config_dir = app.path().app_config_dir()?;
            let state = state::AppState::new(config_dir);
            let handle = app.handle().clone();
            state.jobs.set_emitter(Arc::new(move |p: &jobs::JobProgress| {
                let _ = handle.emit("job-progress", p);
            }));
            app.manage(state);
            Ok(())
        })
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { .. } = event {
                // Stop background work cleanly; jobs record themselves as cancelled.
                window.state::<state::AppState>().jobs.cancel_all();
            }
        })
        .invoke_handler(tauri::generate_handler![
            commands::analysis::log_import,
            commands::analysis::log_formats,
            commands::analysis::log_imports,
            commands::analysis::log_events,
            commands::analysis::log_findings,
            commands::analysis::rule_list,
            commands::analysis::rule_save,
            commands::analysis::rule_delete,
            commands::analysis::pcap_analyze,
            commands::analysis::pcap_list,
            commands::analysis::pcap_get,
            commands::analysis::pcap_observations,
            commands::analysis::email_analyze,
            commands::analysis::email_analyze_headers,
            commands::analysis::email_list,
            commands::analysis::email_get,
            commands::analysis::document_analyze,
            commands::analysis::document_list,
            commands::analysis::document_get,
            commands::analysis::document_text,
            commands::analysis::document_search,
            commands::analysis::document_compare,
            commands::analysis::android_analyze,
            commands::analysis::android_list,
            commands::analysis::android_get,
            commands::analysis::android_sqlite_tables,
            commands::analysis::android_sqlite_rows,
            commands::data::dashboard_load,
            commands::data::case_list,
            commands::data::case_get,
            commands::data::case_create,
            commands::data::case_update,
            commands::data::case_set_status,
            commands::data::case_tags,
            commands::data::evidence_import,
            commands::data::evidence_list,
            commands::data::evidence_get,
            commands::data::evidence_verify,
            commands::data::evidence_verify_case,
            commands::data::evidence_integrity_history,
            commands::data::evidence_update_notes,
            commands::data::evidence_preview,
            commands::data::evidence_export_copy,
            commands::data::evidence_duplicates,
            commands::data::custody_list,
            commands::data::custody_add,
            commands::data::custody_verify,
            commands::data::audit_list,
            commands::data::audit_verify,
            commands::data::hash_file,
            commands::data::hash_text,
            commands::data::hash_compare,
            commands::data::hash_manifest_check,
            commands::data::hash_manifest_export,
            commands::data::metadata_extract,
            commands::data::metadata_get,
            commands::data::metadata_standard_fields,
            commands::data::timeline_list,
            commands::data::timeline_create,
            commands::data::timeline_delete,
            commands::data::timeline_export_csv,
            commands::data::osint_sources,
            commands::data::osint_source_create,
            commands::data::osint_findings,
            commands::data::osint_finding_create,
            commands::data::osint_finding_update,
            commands::data::osint_finding_delete,
            commands::data::osint_compare,
            commands::data::osint_import,
            commands::data::graph_load,
            commands::data::graph_add_node,
            commands::data::graph_import_entities,
            commands::data::graph_add_edge,
            commands::data::graph_delete_edge,
            commands::data::graph_delete_node,
            commands::data::graph_save_positions,
            commands::data::ioc_list,
            commands::data::ioc_create,
            commands::data::ioc_delete,
            commands::data::ioc_detect_type,
            commands::data::ioc_import,
            commands::data::ioc_export,
            commands::data::ioc_validate_stix,
            commands::data::ioc_match,
            commands::data::ioc_matches,
            commands::data::note_list,
            commands::data::note_get,
            commands::data::note_create,
            commands::data::note_update,
            commands::data::note_delete,
            commands::data::note_versions,
            commands::data::note_backlinks,
            commands::data::search_global,
            commands::app_info,
            commands::workspace_status,
            commands::workspace_create,
            commands::workspace_open,
            commands::workspace_close,
            commands::workspace_forget_recent,
            commands::lock_unlock,
            commands::lock_now,
            commands::lock_set_password,
            commands::lock_disable,
            commands::settings_get,
            commands::settings_save,
            commands::ops::report_templates,
            commands::ops::report_sections,
            commands::ops::report_preview,
            commands::ops::report_generate,
            commands::ops::report_list,
            commands::ops::report_verify,
            commands::ops::report_export,
            commands::ops::backup_create,
            commands::ops::backup_export_case,
            commands::ops::backup_list,
            commands::ops::backup_verify,
            commands::ops::backup_preview,
            commands::ops::backup_restore,
            commands::ops::diagnostics_run,
            commands::ops::diagnostics_export,
            commands::ops::jobs_list,
            commands::ops::job_cancel
        ])
        .run(tauri::generate_context!())
        .expect("error while running TraceVault");
}
