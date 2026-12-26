// Types mirroring the Rust backend's serialized structures.

export interface AppError {
  kind: string;
  message: string;
}

export interface RecentWorkspace {
  path: string;
  name: string;
  opened_at: string;
}

export interface WorkspaceStatus {
  open: boolean;
  path: string | null;
  name: string | null;
  locked: boolean;
  lock_enabled: boolean;
  has_lock_password: boolean;
  onboarding_complete: boolean;
  theme: string;
  reduced_motion: boolean;
  recent: { recent_workspaces: RecentWorkspace[]; last_workspace: string | null };
  audit_ok: boolean | null;
}

export interface AppInfo {
  name: string;
  version: string;
  tagline: string;
  developer: string;
  repository: string;
  license: string;
  offline: boolean;
  platform: string;
}

export interface InvestigatorProfile {
  name: string;
  investigator_id: string;
  organization: string;
  role: string;
}

export interface ReportBranding {
  organization_name: string;
  header_text: string;
  footer_text: string;
  confidentiality_label: string;
}

export interface Settings {
  investigator: InvestigatorProfile;
  theme: string;
  reduced_motion: boolean;
  default_timezone: string;
  branding: ReportBranding;
  backup_directory: string;
  backup_encrypt_by_default: boolean;
  default_hash_algorithm: string;
  compute_sha512_on_import: boolean;
  compute_legacy_hashes_on_import: boolean;
  max_import_size_mb: number;
  max_parallel_jobs: number;
  verify_audit_on_open: boolean;
  verify_evidence_on_open: boolean;
  lock_enabled: boolean;
  lock_timeout_minutes: number;
  redact_paths_in_diagnostics: boolean;
  store_original_paths: boolean;
  onboarding_complete: boolean;
}

export interface Case {
  id: string;
  title: string;
  category: string;
  custom_category: string;
  status: string;
  priority: string;
  description: string;
  scope: string;
  authorization_basis: string;
  investigators: string;
  confidentiality: string;
  created_at: string;
  updated_at: string;
  archived_at: string | null;
  tags: string[];
  evidence_count: number;
}

export interface CaseInput {
  title: string;
  category: string;
  custom_category: string;
  status: string;
  priority: string;
  description: string;
  scope: string;
  authorization_basis: string;
  investigators: string;
  confidentiality: string;
  tags: string[];
}

export interface AuditEntry {
  seq: number;
  occurred_at: string;
  actor: string;
  action: string;
  entity_type: string;
  entity_id: string;
  case_id: string | null;
  details_json: string;
  entry_hash: string;
}

export interface Dashboard {
  total_cases: number;
  active_cases: number;
  archived_cases: number;
  total_evidence: number;
  evidence_verified: number;
  evidence_failed: number;
  evidence_missing: number;
  evidence_unverified: number;
  total_evidence_bytes: number;
  pending_jobs: number;
  findings: number;
  indicators: number;
  indicator_matches: number;
  timeline_events: number;
  evidence_by_type: [string, number][];
  cases_by_status: [string, number][];
  timeline_by_month: [string, number][];
  recent_activity: AuditEntry[];
  recent_reports: { id: string; case_id: string; title: string; format: string; generated_at: string; redacted: boolean }[];
  recent_cases: { id: string; title: string; status: string; priority: string; updated_at: string; evidence_count: number }[];
  storage: {
    database_bytes: number;
    vault_bytes: number;
    reports_bytes: number;
    backups_bytes: number;
    disk_free_bytes: number | null;
    disk_total_bytes: number | null;
  };
}

export interface HashRecord {
  algorithm: string;
  hash_value: string;
  legacy: boolean;
}

export interface Evidence {
  id: string;
  case_id: string;
  original_filename: string;
  original_path: string;
  file_size: number;
  mime_type: string;
  extension: string;
  evidence_type: string;
  source_description: string;
  acquisition_date: string | null;
  imported_at: string;
  imported_by: string;
  notes: string;
  sha256: string;
  integrity_status: string;
  last_verified_at: string | null;
  hashes: HashRecord[];
}

export interface DuplicateRef {
  evidence_id: string;
  case_id: string;
  original_filename: string;
}

export interface ImportResult {
  evidence: Evidence;
  duplicates_elsewhere: DuplicateRef[];
  warnings: string[];
}

export interface IntegrityResult {
  evidence_id: string;
  result: string;
  expected_sha256: string;
  actual_sha256: string | null;
  checked_at: string;
  detail: string;
}

export interface IntegrityCheck {
  checked_at: string;
  expected_sha256: string;
  actual_sha256: string | null;
  result: string;
  checked_by: string;
  detail: string;
}

export interface Preview {
  kind: "image" | "text" | "hex" | "none";
  data_url: string | null;
  text: string | null;
  truncated: boolean;
  note: string;
}

export interface CustodyEvent {
  id: string;
  seq: number;
  evidence_id: string | null;
  case_id: string;
  investigator: string;
  action: string;
  occurred_at: string;
  notes: string;
  details_json: string;
  corrects_event_id: string | null;
  prev_hash: string;
  event_hash: string;
}

export interface ChainVerification {
  ok: boolean;
  entries_checked?: number;
  events_checked?: number;
  head_hash: string;
  first_break_seq: number | null;
  problem: string | null;
  verified_at: string;
}

export interface HashSet {
  md5: string | null;
  sha1: string | null;
  sha256: string | null;
  sha512: string | null;
  bytes: number;
}

export interface ManifestCheck {
  path: string;
  algorithm: string;
  expected: string;
  status: string;
  evidence_id: string | null;
  actual: string | null;
}

export interface StoredMetadata {
  evidence_id: string;
  extractor: string;
  extractor_version: string;
  extracted_at: string;
  status: string;
  raw: Record<string, unknown>;
  interpreted: Record<string, unknown>;
  warnings: string[];
  timestamps: { label: string; kind: string; utc: string | null; raw: string; assumed_tz: string; quality: string }[];
}

export interface TimelineEvent {
  id: string;
  case_id: string;
  title: string;
  description: string;
  category: string;
  occurred_at_utc: string | null;
  raw_timestamp: string;
  original_timezone: string;
  timestamp_quality: string;
  source_type: string;
  source_ref: string;
  evidence_id: string | null;
  created_at: string;
}

export interface TimelineFilter {
  case_id: string;
  from?: string | null;
  to?: string | null;
  categories?: string[];
  query?: string;
  include_missing?: boolean;
  limit?: number | null;
}

export interface Source {
  id: string;
  case_id: string;
  title: string;
  source_type: string;
  reference: string;
  reliability: string;
  accessed_at: string | null;
  notes: string;
  evidence_id: string | null;
  created_at: string;
}

export interface Finding {
  id: string;
  case_id: string;
  finding_type: string;
  value: string;
  normalized_value: string;
  title: string;
  description: string;
  classification: string;
  confidence: string;
  source_id: string | null;
  source_title: string | null;
  evidence_id: string | null;
  reliability_notes: string;
  observed_at: string | null;
  tags: string[];
  import_batch: string | null;
  created_at: string;
  updated_at: string;
}

export interface FindingInput {
  case_id: string;
  finding_type: string;
  value: string;
  title: string;
  description: string;
  classification: string;
  confidence: string;
  source_id: string | null;
  evidence_id: string | null;
  reliability_notes: string;
  observed_at: string | null;
  tags: string[];
}

export interface ComparisonGroup {
  finding_type: string;
  normalized_value: string;
  count: number;
  classifications: string[];
  sources: string[];
  conflicting: boolean;
  finding_ids: string[];
}

export interface GraphNode {
  id: string;
  case_id: string;
  node_type: string;
  label: string;
  ref_id: string;
  properties: Record<string, unknown>;
  pos_x: number | null;
  pos_y: number | null;
  created_at: string;
}

export interface GraphEdge {
  id: string;
  case_id: string;
  source_node: string;
  target_node: string;
  relation: string;
  basis: string;
  evidence_id: string | null;
  notes: string;
  created_at: string;
}

export interface Indicator {
  id: string;
  case_id: string;
  ioc_type: string;
  value: string;
  normalized: string;
  confidence: string;
  description: string;
  source_ref: string;
  tags: string[];
  first_seen: string | null;
  last_seen: string | null;
  stix_id: string;
  created_at: string;
  updated_at: string;
  match_count: number;
}

export interface MatchRecord {
  id: number;
  indicator_id: string;
  ioc_type: string;
  indicator_value: string;
  source_type: string;
  source_id: string;
  location: string;
  matched_value: string;
  context: string;
  matched_at: string;
}

export interface ImportSummary {
  imported: number;
  duplicates: number;
  unsupported?: number;
  errors: string[];
  batch_id?: string;
}

export interface Note {
  id: string;
  case_id: string;
  title: string;
  body_md: string;
  note_type: string;
  pinned: boolean;
  tags: string[];
  current_version: number;
  created_at: string;
  updated_at: string;
  references: string[];
  checklist_total: number;
  checklist_done: number;
}

export interface NoteVersion {
  version: number;
  title: string;
  body_md: string;
  saved_at: string;
}

export interface SearchHit {
  entity_type: string;
  entity_id: string;
  case_id: string;
  case_title: string;
  title: string;
  snippet: string;
  rank: number;
}

export interface LogImportSummary {
  id: string;
  case_id: string;
  evidence_id: string | null;
  filename: string;
  format: string;
  line_count: number;
  parsed_count: number;
  error_count: number;
  truncated: boolean;
  assumed_year: number | null;
  assumed_tz: string;
  imported_at: string;
  finding_count: number;
}

export interface SecurityEvent {
  id: number;
  line_no: number;
  ts_utc: string | null;
  raw_timestamp: string;
  event_type: string;
  severity: string;
  host: string;
  process: string;
  src_ip: string;
  dst_ip: string;
  user_name: string;
  http_method: string;
  http_path: string;
  http_status: number | null;
  bytes: number | null;
  message: string;
  raw_line: string;
}

export interface EventPage {
  total: number;
  rows: SecurityEvent[];
  by_type: [string, number][];
  by_severity: [string, number][];
  top_src: [string, number][];
}

export interface LogFinding {
  id: number;
  log_import_id: string;
  rule_id: string;
  rule_name: string;
  severity: string;
  reason: string;
  group_key: string;
  first_ts: string | null;
  last_ts: string | null;
  event_count: number;
  sample_lines: string[];
}

export interface Rule {
  id: string;
  name: string;
  description: string;
  rule_kind: string;
  field: string;
  pattern: string;
  event_type: string;
  group_by: string;
  threshold: number;
  window_secs: number;
  severity: string;
  enabled: boolean;
  builtin: boolean;
}

export interface CaptureRecord {
  id: string;
  case_id: string;
  evidence_id: string | null;
  filename: string;
  format: string;
  packet_count: number;
  total_bytes: number;
  first_ts: string | null;
  last_ts: string | null;
  truncated: boolean;
  malformed: number;
  analyzed_at: string;
  summary: {
    version?: string;
    link_types?: string[];
    duration_seconds?: number;
    protocols?: Record<string, number>;
    top_src?: [string, number, number][];
    top_dst?: [string, number, number][];
    top_dst_ports?: [string, number][];
    size_histogram?: [string, number][];
    size_min?: number;
    size_max?: number;
    size_avg?: number;
    per_minute?: [string, number][];
    conversation_count?: number;
    dns_truncated?: boolean;
    undecoded?: number;
    notes?: string[];
  };
}

export interface Observation {
  obs_type: string;
  protocol: string;
  src_ip: string;
  src_port: number | null;
  dst_ip: string;
  dst_port: number | null;
  packets: number;
  bytes: number;
  first_ts: string | null;
  last_ts: string | null;
  detail: { name?: string; qtype?: string; answer?: string };
}

export interface EmailRecord {
  id: string;
  case_id: string;
  evidence_id: string | null;
  source_kind: string;
  sha256: string;
  subject: string;
  from_addr: string;
  to_addrs: string;
  message_id: string;
  date_raw: string;
  date_utc: string | null;
  parsed_at: string;
  analysis: EmailAnalysis;
}

export interface EmailAnalysis {
  headers?: { name: string; value: string }[];
  from?: { display: string; address: string; domain: string }[];
  to?: { display: string; address: string; domain: string }[];
  reply_to?: { display: string; address: string; domain: string }[];
  return_path?: string;
  hops?: { index: number; from_host: string; from_ip: string; by_host: string; with_proto: string; raw_date: string; utc: string | null; delay_seconds: number | null; raw: string }[];
  auth_results?: { method: string; result: string; detail: string; source_header: string }[];
  dkim_signatures?: string[];
  mime_parts?: { path: string; content_type: string; charset: string; transfer_encoding: string; disposition: string; filename: string; size: number; depth: number }[];
  attachments?: { part_path: string; filename: string; declared_type: string; detected_type: string; size: number; sha256: string; sha1: string; md5: string; warnings: string[] }[] | number;
  urls?: { url: string; host: string; source: string; indicators: string[] }[];
  remote_images?: number;
  body_preview?: string;
  warnings?: { severity: string; message: string }[];
  notes?: string[];
}

export interface DocumentRecord {
  id: string;
  case_id: string;
  evidence_id: string | null;
  filename: string;
  doc_type: string;
  sha256: string;
  page_count: number | null;
  word_count: number;
  analyzed_at: string;
  analysis: {
    char_count?: number;
    line_count?: number;
    hyperlinks?: string[];
    embedded_files?: string[];
    active_content?: { indicator: string; count: number; explanation: string }[];
    structure?: Record<string, unknown>;
    warnings?: string[];
    text_truncated?: boolean;
    observables?: { ips: string[]; domains: string[]; urls: string[]; hashes: string[] };
  };
}

export interface AndroidRecord {
  id: string;
  case_id: string;
  evidence_id: string | null;
  artifact_type: string;
  filename: string;
  sha256: string;
  parsed_at: string;
  summary: {
    device?: Record<string, string>;
    packages?: {
      name: string;
      path: string;
      uid: number | null;
      installer: string;
      version_name: string;
      version_code: string;
      first_install: string;
      last_update: string;
      system: boolean | null;
      requested_permissions: string[];
      granted_permissions: string[];
      sensitive_permissions: string[];
    }[];
    package_count?: number;
    third_party_count?: number;
    permission_summary?: { permission: string; label: string; packages: string[] }[];
    logcat?: {
      lines: number;
      parsed: number;
      by_level: Record<string, number>;
      top_tags: [string, number][];
      first_ts: string | null;
      last_ts: string | null;
      crashes: string[];
      notable: string[];
      year_assumed: number | null;
    } | null;
    sections?: string[];
    notes?: string[];
  };
}

export interface TableInfo {
  name: string;
  row_count: number;
  columns: string[];
}

export interface TablePage {
  columns: string[];
  rows: unknown[][];
  total: number;
  offset: number;
}

export interface ReportTemplate {
  id: string;
  name: string;
  sections: string[];
}

export interface RedactionSpec {
  terms: string[];
  emails: boolean;
  ips: boolean;
  phones: boolean;
  file_paths: boolean;
}

export interface ReportRequest {
  case_id: string;
  format: string;
  title: string;
  template_id: string | null;
  sections: string[];
  narrative: Record<string, string>;
  redaction: RedactionSpec;
  include_hypotheses: boolean;
  export_path: string | null;
}

export interface ReportRecord {
  id: string;
  case_id: string;
  title: string;
  format: string;
  file_path: string;
  sha256: string;
  sections: string[];
  redacted: boolean;
  redactions: Record<string, unknown>;
  generated_at: string;
  generated_by: string;
  exported_to: string | null;
}

export interface BackupRecord {
  id: string;
  scope: string;
  case_id: string | null;
  file_path: string;
  encrypted: boolean;
  sha256: string;
  size_bytes: number;
  file_count: number;
  created_at: string;
  verified_at: string | null;
  verify_ok: boolean | null;
}

export interface Manifest {
  format: string;
  format_version: number;
  scope: string;
  case_id: string | null;
  created_at: string;
  created_by: string;
  app_version: string;
  schema_version: number;
  workspace_name: string;
  files: { path: string; size: number; sha256: string }[];
}

export interface VerifyResult {
  ok: boolean;
  encrypted: boolean;
  files_checked: number;
  problems: string[];
  manifest: Manifest | null;
  database_integrity: string | null;
}

export interface RestorePreview {
  manifest: Manifest;
  encrypted: boolean;
  total_bytes: number;
  evidence_files: number;
  report_files: number;
  cases: { id: string; title: string; status: string; evidence_count: number }[];
  restorable: boolean;
  note: string;
}

export interface Diagnostics {
  generated_at: string;
  app_version: string;
  os: string;
  arch: string;
  sqlite_version: string;
  schema_version: number;
  workspace_path: string;
  checks: { name: string; status: string; detail: string }[];
  counts: [string, number][];
  storage: [string, number][];
  parsers: [string, string][];
  recent_errors: string[];
}

export interface JobProgress {
  job_id: string;
  job_type: string;
  status: string;
  progress: number;
  message: string;
}

export interface JobRecord {
  id: string;
  job_type: string;
  case_id: string | null;
  status: string;
  progress: number;
  message: string;
  error: string;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
}
