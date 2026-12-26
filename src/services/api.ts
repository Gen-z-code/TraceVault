// Typed wrappers around Tauri commands. The frontend never touches the
// filesystem, shell or network directly; everything goes through these.

import { invoke } from "@tauri-apps/api/core";
import type * as T from "../types";

export class ApiError extends Error {
  kind: string;
  constructor(kind: string, message: string) {
    super(message);
    this.kind = kind;
  }
}

export function inTauri(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

async function call<R>(cmd: string, args?: Record<string, unknown>): Promise<R> {
  if (!inTauri()) {
    throw new ApiError("unavailable", "TraceVault's backend is only available inside the desktop application.");
  }
  try {
    return await invoke<R>(cmd, args);
  } catch (e) {
    if (e && typeof e === "object" && "kind" in e && "message" in e) {
      const err = e as T.AppError;
      throw new ApiError(err.kind, err.message);
    }
    throw new ApiError("other", String(e));
  }
}

export function errorMessage(e: unknown): string {
  if (e instanceof ApiError) return e.message;
  if (e instanceof Error) return e.message;
  return String(e);
}

export const api = {
  // app & workspace
  appInfo: () => call<T.AppInfo>("app_info"),
  workspaceStatus: () => call<T.WorkspaceStatus>("workspace_status"),
  workspaceCreate: (path: string, name: string) => call<T.WorkspaceStatus>("workspace_create", { path, name }),
  workspaceOpen: (path: string) => call<T.WorkspaceStatus>("workspace_open", { path }),
  workspaceClose: () => call<T.WorkspaceStatus>("workspace_close"),
  workspaceForgetRecent: (path: string) => call<T.WorkspaceStatus>("workspace_forget_recent", { path }),
  unlock: (password: string) => call<boolean>("lock_unlock", { password }),
  lockNow: () => call<void>("lock_now"),
  lockSetPassword: (current: string, new_password: string) => call<void>("lock_set_password", { current, new_password }),
  lockDisable: (current: string) => call<void>("lock_disable", { current }),
  settingsGet: () => call<T.Settings>("settings_get"),
  settingsSave: (settings: T.Settings) => call<T.Settings>("settings_save", { settings }),

  // dashboard & cases
  dashboard: () => call<T.Dashboard>("dashboard_load"),
  caseList: (filter: { query?: string; status?: string; category?: string; tag?: string; include_archived?: boolean; sort?: string }) => call<T.Case[]>("case_list", { filter }),
  caseGet: (id: string) => call<T.Case>("case_get", { id }),
  caseCreate: (input: T.CaseInput) => call<T.Case>("case_create", { input }),
  caseUpdate: (id: string, input: T.CaseInput) => call<T.Case>("case_update", { id, input }),
  caseSetStatus: (id: string, status: string) => call<T.Case>("case_set_status", { id, status }),
  caseTags: () => call<[string, number][]>("case_tags"),

  // evidence
  evidenceImport: (request: { case_id: string; source_path: string; source_description: string; acquisition_date: string | null; notes: string }) => call<T.ImportResult>("evidence_import", { request }),
  evidenceList: (case_id?: string | null, query?: string, evidence_type?: string) => call<T.Evidence[]>("evidence_list", { case_id: case_id ?? null, query: query ?? "", evidence_type: evidence_type ?? "" }),
  evidenceGet: (id: string) => call<T.Evidence>("evidence_get", { id }),
  evidenceVerify: (id: string) => call<T.IntegrityResult>("evidence_verify", { id }),
  evidenceVerifyCase: (case_id: string) => call<T.IntegrityResult[]>("evidence_verify_case", { case_id }),
  evidenceIntegrityHistory: (id: string) => call<T.IntegrityCheck[]>("evidence_integrity_history", { id }),
  evidenceUpdateNotes: (id: string, source_description: string, notes: string) => call<T.Evidence>("evidence_update_notes", { id, source_description, notes }),
  evidencePreview: (id: string) => call<T.Preview>("evidence_preview", { id }),
  evidenceExportCopy: (id: string, dest: string, reason: string) => call<string>("evidence_export_copy", { id, dest, reason }),
  evidenceDuplicates: (sha256: string, exclude?: string) => call<T.DuplicateRef[]>("evidence_duplicates", { sha256, exclude: exclude ?? null }),

  // custody & audit
  custodyList: (case_id?: string | null, evidence_id?: string | null) => call<T.CustodyEvent[]>("custody_list", { case_id: case_id ?? null, evidence_id: evidence_id ?? null }),
  custodyAdd: (input: { case_id: string; evidence_id: string | null; action: string; notes: string; corrects_event_id: string | null; recipient: string; location: string }) => call<T.CustodyEvent>("custody_add", { input }),
  custodyVerify: () => call<T.ChainVerification>("custody_verify"),
  auditList: (case_id?: string | null, limit = 200, offset = 0) => call<T.AuditEntry[]>("audit_list", { case_id: case_id ?? null, limit, offset }),
  auditVerify: () => call<T.ChainVerification>("audit_verify"),

  // hashing & metadata
  hashFile: (path: string, algorithms: string[]) => call<T.HashSet>("hash_file", { path, algorithms }),
  hashText: (text: string, algorithms: string[]) => call<T.HashSet>("hash_text", { text, algorithms }),
  hashCompare: (a: string, b: string) => call<{ equal: boolean; algorithm_a: string | null; algorithm_b: string | null; note: string }>("hash_compare", { a, b }),
  hashManifestCheck: (case_id: string, manifest_path: string) => call<T.ManifestCheck[]>("hash_manifest_check", { case_id, manifest_path }),
  hashManifestExport: (case_id: string, dest: string) => call<number>("hash_manifest_export", { case_id, dest }),
  metadataExtract: (evidence_id: string) => call<T.StoredMetadata>("metadata_extract", { evidence_id }),
  metadataGet: (evidence_id: string) => call<T.StoredMetadata[]>("metadata_get", { evidence_id }),
  metadataStandardFields: () => call<string[]>("metadata_standard_fields"),

  // timeline
  timelineList: (filter: T.TimelineFilter) => call<T.TimelineEvent[]>("timeline_list", { filter }),
  timelineCreate: (input: { case_id: string; title: string; description: string; category: string; raw_timestamp: string; timezone: string; quality: string; evidence_id: string | null }) => call<T.TimelineEvent>("timeline_create", { input }),
  timelineDelete: (id: string) => call<void>("timeline_delete", { id }),
  timelineExportCsv: (filter: T.TimelineFilter, timezone: string, dest: string) => call<number>("timeline_export_csv", { filter, timezone, dest }),

  // OSINT
  osintSources: (case_id: string) => call<T.Source[]>("osint_sources", { case_id }),
  osintSourceCreate: (input: { case_id: string; title: string; source_type: string; reference: string; reliability: string; accessed_at: string | null; notes: string; evidence_id: string | null }) => call<T.Source>("osint_source_create", { input }),
  osintFindings: (filter: { case_id: string; finding_type?: string; classification?: string; confidence?: string; tag?: string; query?: string }) => call<T.Finding[]>("osint_findings", { filter }),
  osintFindingCreate: (input: T.FindingInput) => call<{ finding: T.Finding; duplicates: T.Finding[]; caveats: string[] }>("osint_finding_create", { input }),
  osintFindingUpdate: (id: string, input: T.FindingInput) => call<{ finding: T.Finding; duplicates: T.Finding[]; caveats: string[] }>("osint_finding_update", { id, input }),
  osintFindingDelete: (id: string) => call<void>("osint_finding_delete", { id }),
  osintCompare: (case_id: string) => call<T.ComparisonGroup[]>("osint_compare", { case_id }),
  osintImport: (case_id: string, path: string, format: string, source_id: string | null) => call<T.ImportSummary>("osint_import", { case_id, path, format, source_id }),

  // graph
  graphLoad: (case_id: string) => call<{ nodes: T.GraphNode[]; edges: T.GraphEdge[] }>("graph_load", { case_id }),
  graphAddNode: (input: { case_id: string; node_type: string; label: string; ref_id: string; properties: Record<string, unknown> }) => call<T.GraphNode>("graph_add_node", { input }),
  graphImportEntities: (case_id: string) => call<number>("graph_import_entities", { case_id }),
  graphAddEdge: (input: { case_id: string; source_node: string; target_node: string; relation: string; basis: string; evidence_id: string | null; notes: string }) => call<T.GraphEdge>("graph_add_edge", { input }),
  graphDeleteEdge: (id: string) => call<void>("graph_delete_edge", { id }),
  graphDeleteNode: (id: string) => call<void>("graph_delete_node", { id }),
  graphSavePositions: (case_id: string, positions: [string, number, number][]) => call<void>("graph_save_positions", { case_id, positions }),

  // IOC
  iocList: (case_id: string, ioc_type?: string, query?: string) => call<T.Indicator[]>("ioc_list", { case_id, ioc_type: ioc_type ?? "", query: query ?? "" }),
  iocCreate: (input: { case_id: string; ioc_type: string; value: string; confidence: string; description: string; source_ref: string; tags: string[]; first_seen: string | null; last_seen: string | null }) => call<{ created: boolean; indicator: T.Indicator }>("ioc_create", { input }),
  iocDelete: (id: string) => call<void>("ioc_delete", { id }),
  iocDetectType: (value: string) => call<string | null>("ioc_detect_type", { value }),
  iocImport: (case_id: string, format: string, path?: string | null, text?: string | null) => call<T.ImportSummary>("ioc_import", { case_id, format, path: path ?? null, text: text ?? null }),
  iocExport: (case_id: string, format: string, dest: string) => call<number>("ioc_export", { case_id, format, dest }),
  iocValidateStix: (path: string) => call<string[]>("ioc_validate_stix", { path }),
  iocMatch: (case_id: string) => call<{ indicators: number; new_matches: number; total_matches: number; by_source: Record<string, number> }>("ioc_match", { case_id }),
  iocMatches: (case_id: string, indicator_id?: string | null) => call<T.MatchRecord[]>("ioc_matches", { case_id, indicator_id: indicator_id ?? null }),

  // notes & search
  noteList: (case_id: string, note_type?: string, query?: string) => call<T.Note[]>("note_list", { case_id, note_type: note_type ?? "", query: query ?? "" }),
  noteGet: (id: string) => call<T.Note>("note_get", { id }),
  noteCreate: (input: { case_id: string; title: string; body_md: string; note_type: string; pinned: boolean; tags: string[]; explicit: boolean }) => call<T.Note>("note_create", { input }),
  noteUpdate: (id: string, input: { case_id: string; title: string; body_md: string; note_type: string; pinned: boolean; tags: string[]; explicit: boolean }) => call<T.Note>("note_update", { id, input }),
  noteDelete: (id: string) => call<void>("note_delete", { id }),
  noteVersions: (id: string) => call<T.NoteVersion[]>("note_versions", { id }),
  noteBacklinks: (case_id: string, entity_id: string) => call<T.Note[]>("note_backlinks", { case_id, entity_id }),
  search: (query: string, opts: { entity_types?: string[]; case_id?: string | null; include_archived?: boolean; limit?: number; offset?: number } = {}) =>
    call<T.SearchHit[]>("search_global", { query, entity_types: opts.entity_types ?? null, case_id: opts.case_id ?? null, include_archived: opts.include_archived ?? false, limit: opts.limit ?? 50, offset: opts.offset ?? 0 }),

  // logs
  logImport: (evidence_id: string, options: { format: string; year: number | null; timezone: string; run_rules: boolean | null }) => call<T.LogImportSummary>("log_import", { evidence_id, options }),
  logFormats: () => call<string[]>("log_formats"),
  logImports: (case_id: string) => call<T.LogImportSummary[]>("log_imports", { case_id }),
  logEvents: (filter: { log_import_id: string; query?: string; severity?: string; event_type?: string; src_ip?: string; offset?: number; limit?: number }) => call<T.EventPage>("log_events", { filter }),
  logFindings: (case_id: string, log_import_id?: string | null) => call<T.LogFinding[]>("log_findings", { case_id, log_import_id: log_import_id ?? null }),
  ruleList: () => call<T.Rule[]>("rule_list"),
  ruleSave: (rule: T.Rule) => call<T.Rule>("rule_save", { rule }),
  ruleDelete: (id: string) => call<void>("rule_delete", { id }),

  // network
  pcapAnalyze: (evidence_id: string) => call<T.CaptureRecord>("pcap_analyze", { evidence_id }),
  pcapList: (case_id: string) => call<T.CaptureRecord[]>("pcap_list", { case_id }),
  pcapObservations: (capture_id: string, obs_type: string, query: string, limit = 500) => call<T.Observation[]>("pcap_observations", { capture_id, obs_type, query, limit }),

  // email
  emailAnalyze: (evidence_id: string) => call<T.EmailRecord>("email_analyze", { evidence_id }),
  emailAnalyzeHeaders: (case_id: string, text: string) => call<T.EmailRecord>("email_analyze_headers", { case_id, text }),
  emailList: (case_id: string) => call<T.EmailRecord[]>("email_list", { case_id }),
  emailGet: (id: string) => call<T.EmailRecord>("email_get", { id }),

  // documents
  documentAnalyze: (evidence_id: string) => call<T.DocumentRecord>("document_analyze", { evidence_id }),
  documentList: (case_id: string) => call<T.DocumentRecord[]>("document_list", { case_id }),
  documentGet: (id: string) => call<T.DocumentRecord>("document_get", { id }),
  documentText: (id: string, max_chars?: number) => call<string>("document_text", { id, max_chars: max_chars ?? null }),
  documentSearch: (id: string, keyword: string) => call<{ line: number; snippet: string }[]>("document_search", { id, keyword }),
  documentCompare: (a: string, b: string) => call<{ word_jaccard: number; lines_a: number; lines_b: number; common_lines: number; only_in_a: string[]; only_in_b: string[] }>("document_compare", { a, b }),

  // android
  androidAnalyze: (evidence_id: string, options?: { year: number | null; timezone: string }) => call<T.AndroidRecord>("android_analyze", { evidence_id, options: options ?? null }),
  androidList: (case_id: string) => call<T.AndroidRecord[]>("android_list", { case_id }),
  androidSqliteTables: (evidence_id: string) => call<T.TableInfo[]>("android_sqlite_tables", { evidence_id }),
  androidSqliteRows: (evidence_id: string, table: string, offset: number, limit: number) => call<T.TablePage>("android_sqlite_rows", { evidence_id, table, offset, limit }),

  // reports
  reportTemplates: () => call<T.ReportTemplate[]>("report_templates"),
  reportSections: () => call<[string, string][]>("report_sections"),
  reportPreview: (request: T.ReportRequest) => call<string>("report_preview", { request }),
  reportGenerate: (request: T.ReportRequest) => call<T.ReportRecord>("report_generate", { request }),
  reportList: (case_id: string) => call<T.ReportRecord[]>("report_list", { case_id }),
  reportVerify: (id: string) => call<boolean>("report_verify", { id }),
  reportExport: (id: string, dest: string) => call<void>("report_export", { id, dest }),

  // backup
  backupCreate: (dest: string, passphrase: string | null) => call<T.BackupRecord>("backup_create", { dest, passphrase }),
  backupExportCase: (case_id: string, dest: string, passphrase: string | null) => call<T.BackupRecord>("backup_export_case", { case_id, dest, passphrase }),
  backupList: () => call<T.BackupRecord[]>("backup_list"),
  backupVerify: (path: string, passphrase: string | null) => call<T.VerifyResult>("backup_verify", { path, passphrase }),
  backupPreview: (path: string, passphrase: string | null) => call<T.RestorePreview>("backup_preview", { path, passphrase }),
  backupRestore: (path: string, target: string, passphrase: string | null) => call<string>("backup_restore", { path, target, passphrase }),

  // diagnostics & jobs
  diagnostics: () => call<T.Diagnostics>("diagnostics_run"),
  diagnosticsExport: (dest: string) => call<void>("diagnostics_export", { dest }),
  jobsList: (limit = 100) => call<T.JobRecord[]>("jobs_list", { limit }),
  jobCancel: (id: string) => call<boolean>("job_cancel", { id }),
};
