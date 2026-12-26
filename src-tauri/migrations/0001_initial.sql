-- TraceVault schema v1
-- Conventions: TEXT ids, ISO-8601 UTC timestamps (RFC 3339, 'Z'), JSON stored as TEXT.
-- schema_migrations is created by the migration runner itself.

CREATE TABLE users (
    id              TEXT PRIMARY KEY,
    display_name    TEXT NOT NULL,
    investigator_id TEXT NOT NULL UNIQUE,
    organization    TEXT NOT NULL DEFAULT '',
    role            TEXT NOT NULL DEFAULT '',
    created_at      TEXT NOT NULL
);

CREATE TABLE workspaces (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    app_version TEXT NOT NULL
);

CREATE TABLE cases (
    id                TEXT PRIMARY KEY CHECK (id GLOB 'TV-[0-9][0-9][0-9][0-9]-[0-9A-Z][0-9A-Z][0-9A-Z][0-9A-Z][0-9A-Z][0-9A-Z]'),
    title             TEXT NOT NULL CHECK (length(title) BETWEEN 1 AND 300),
    category          TEXT NOT NULL CHECK (category IN ('cybercrime','osint','fraud','phishing','mobile_forensics','incident_response','web_security','academic','custom')),
    custom_category   TEXT NOT NULL DEFAULT '',
    status            TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','active','on_hold','closed','archived')),
    priority          TEXT NOT NULL DEFAULT 'medium' CHECK (priority IN ('low','medium','high','critical')),
    description       TEXT NOT NULL DEFAULT '',
    scope             TEXT NOT NULL DEFAULT '',
    authorization_basis TEXT NOT NULL DEFAULT '',
    investigators     TEXT NOT NULL DEFAULT '',
    confidentiality   TEXT NOT NULL DEFAULT 'confidential' CHECK (confidentiality IN ('public','internal','confidential','restricted')),
    created_at        TEXT NOT NULL,
    updated_at        TEXT NOT NULL,
    archived_at       TEXT
);
CREATE INDEX idx_cases_status ON cases(status);
CREATE INDEX idx_cases_updated ON cases(updated_at);

CREATE TABLE case_tags (
    case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    tag     TEXT NOT NULL CHECK (length(tag) BETWEEN 1 AND 64),
    PRIMARY KEY (case_id, tag)
);
CREATE INDEX idx_case_tags_tag ON case_tags(tag);

CREATE TABLE evidence (
    id                 TEXT PRIMARY KEY,
    case_id            TEXT NOT NULL REFERENCES cases(id) ON DELETE RESTRICT,
    original_filename  TEXT NOT NULL,
    original_path      TEXT NOT NULL,
    file_size          INTEGER NOT NULL CHECK (file_size >= 0),
    mime_type          TEXT NOT NULL,
    extension          TEXT NOT NULL DEFAULT '',
    evidence_type      TEXT NOT NULL,
    source_description TEXT NOT NULL DEFAULT '',
    acquisition_date   TEXT,
    imported_at        TEXT NOT NULL,
    imported_by        TEXT NOT NULL,
    notes              TEXT NOT NULL DEFAULT '',
    sha256             TEXT NOT NULL CHECK (length(sha256) = 64),
    storage_path       TEXT NOT NULL,
    integrity_status   TEXT NOT NULL DEFAULT 'verified' CHECK (integrity_status IN ('verified','unverified','failed','missing')),
    last_verified_at   TEXT,
    UNIQUE (case_id, sha256)
);
CREATE INDEX idx_evidence_case ON evidence(case_id);
CREATE INDEX idx_evidence_sha256 ON evidence(sha256);
CREATE INDEX idx_evidence_type ON evidence(evidence_type);

CREATE TABLE evidence_hashes (
    evidence_id TEXT NOT NULL REFERENCES evidence(id) ON DELETE RESTRICT,
    algorithm   TEXT NOT NULL CHECK (algorithm IN ('md5','sha1','sha256','sha512')),
    hash_value  TEXT NOT NULL,
    computed_at TEXT NOT NULL,
    PRIMARY KEY (evidence_id, algorithm)
);
CREATE INDEX idx_evidence_hashes_value ON evidence_hashes(hash_value);

CREATE TABLE evidence_metadata (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id       TEXT NOT NULL REFERENCES evidence(id) ON DELETE RESTRICT,
    extractor         TEXT NOT NULL,
    extractor_version TEXT NOT NULL,
    extracted_at      TEXT NOT NULL,
    status            TEXT NOT NULL CHECK (status IN ('ok','partial','unsupported','error')),
    raw_json          TEXT NOT NULL DEFAULT '{}',
    interpreted_json  TEXT NOT NULL DEFAULT '{}',
    warnings_json     TEXT NOT NULL DEFAULT '[]',
    UNIQUE (evidence_id, extractor)
);

CREATE TABLE evidence_integrity_checks (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id     TEXT NOT NULL REFERENCES evidence(id) ON DELETE RESTRICT,
    checked_at      TEXT NOT NULL,
    expected_sha256 TEXT NOT NULL,
    actual_sha256   TEXT,
    result          TEXT NOT NULL CHECK (result IN ('pass','fail','missing','error')),
    checked_by      TEXT NOT NULL,
    detail          TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_integrity_evidence ON evidence_integrity_checks(evidence_id, checked_at);

-- Append-only, hash-chained custody log.
CREATE TABLE custody_events (
    id                TEXT PRIMARY KEY,
    seq               INTEGER NOT NULL UNIQUE,
    evidence_id       TEXT REFERENCES evidence(id) ON DELETE RESTRICT,
    case_id           TEXT NOT NULL REFERENCES cases(id) ON DELETE RESTRICT,
    investigator      TEXT NOT NULL,
    action            TEXT NOT NULL CHECK (action IN ('acquisition','import','verification','analysis','transfer','report_generation','export','administrative','correction')),
    occurred_at       TEXT NOT NULL,
    notes             TEXT NOT NULL DEFAULT '',
    details_json      TEXT NOT NULL DEFAULT '{}',
    corrects_event_id TEXT REFERENCES custody_events(id),
    prev_hash         TEXT NOT NULL,
    event_hash        TEXT NOT NULL UNIQUE
);
CREATE INDEX idx_custody_evidence ON custody_events(evidence_id);
CREATE INDEX idx_custody_case ON custody_events(case_id);
CREATE TRIGGER custody_events_no_update BEFORE UPDATE ON custody_events
BEGIN SELECT RAISE(ABORT, 'custody_events is append-only; append a correction event instead'); END;
CREATE TRIGGER custody_events_no_delete BEFORE DELETE ON custody_events
BEGIN SELECT RAISE(ABORT, 'custody_events is append-only'); END;

-- Append-only, hash-chained application audit log.
CREATE TABLE audit_logs (
    seq          INTEGER PRIMARY KEY,
    occurred_at  TEXT NOT NULL,
    actor        TEXT NOT NULL,
    action       TEXT NOT NULL,
    entity_type  TEXT NOT NULL,
    entity_id    TEXT NOT NULL DEFAULT '',
    case_id      TEXT,
    details_json TEXT NOT NULL DEFAULT '{}',
    prev_hash    TEXT NOT NULL,
    entry_hash   TEXT NOT NULL UNIQUE
);
CREATE INDEX idx_audit_case ON audit_logs(case_id);
CREATE INDEX idx_audit_time ON audit_logs(occurred_at);
CREATE TRIGGER audit_logs_no_update BEFORE UPDATE ON audit_logs
BEGIN SELECT RAISE(ABORT, 'audit_logs is append-only'); END;
CREATE TRIGGER audit_logs_no_delete BEFORE DELETE ON audit_logs
BEGIN SELECT RAISE(ABORT, 'audit_logs is append-only'); END;

CREATE TABLE research_sources (
    id          TEXT PRIMARY KEY,
    case_id     TEXT NOT NULL REFERENCES cases(id) ON DELETE RESTRICT,
    title       TEXT NOT NULL,
    source_type TEXT NOT NULL CHECK (source_type IN ('website','document','dataset','public_record','dns_export','whois_export','screenshot','publication','other')),
    reference   TEXT NOT NULL DEFAULT '',
    reliability TEXT NOT NULL DEFAULT 'unknown' CHECK (reliability IN ('reliable','usually_reliable','fairly_reliable','unreliable','unknown')),
    accessed_at TEXT,
    notes       TEXT NOT NULL DEFAULT '',
    evidence_id TEXT REFERENCES evidence(id) ON DELETE RESTRICT,
    created_at  TEXT NOT NULL
);
CREATE INDEX idx_sources_case ON research_sources(case_id);

CREATE TABLE osint_findings (
    id                TEXT PRIMARY KEY,
    case_id           TEXT NOT NULL REFERENCES cases(id) ON DELETE RESTRICT,
    finding_type      TEXT NOT NULL CHECK (finding_type IN ('domain','url','ip','organization','username','email_address','note','document','dns_record','whois_record','screenshot','dataset','other')),
    value             TEXT NOT NULL,
    normalized_value  TEXT NOT NULL,
    title             TEXT NOT NULL DEFAULT '',
    description       TEXT NOT NULL DEFAULT '',
    classification    TEXT NOT NULL CHECK (classification IN ('verified_fact','observation','unverified','hypothesis','conflicting')),
    confidence        TEXT NOT NULL DEFAULT 'low' CHECK (confidence IN ('low','medium','high')),
    source_id         TEXT REFERENCES research_sources(id) ON DELETE RESTRICT,
    evidence_id       TEXT REFERENCES evidence(id) ON DELETE RESTRICT,
    reliability_notes TEXT NOT NULL DEFAULT '',
    observed_at       TEXT,
    tags_json         TEXT NOT NULL DEFAULT '[]',
    import_batch      TEXT,
    created_at        TEXT NOT NULL,
    updated_at        TEXT NOT NULL
);
CREATE INDEX idx_findings_case ON osint_findings(case_id);
CREATE INDEX idx_findings_dedupe ON osint_findings(case_id, finding_type, normalized_value);

CREATE TABLE investigation_notes (
    id              TEXT PRIMARY KEY,
    case_id         TEXT NOT NULL REFERENCES cases(id) ON DELETE RESTRICT,
    title           TEXT NOT NULL,
    body_md         TEXT NOT NULL DEFAULT '',
    note_type       TEXT NOT NULL DEFAULT 'note' CHECK (note_type IN ('note','checklist','conclusion','bookmark','reference')),
    pinned          INTEGER NOT NULL DEFAULT 0 CHECK (pinned IN (0,1)),
    tags_json       TEXT NOT NULL DEFAULT '[]',
    current_version INTEGER NOT NULL DEFAULT 1,
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL
);
CREATE INDEX idx_notes_case ON investigation_notes(case_id);

CREATE TABLE note_versions (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    note_id  TEXT NOT NULL REFERENCES investigation_notes(id) ON DELETE CASCADE,
    version  INTEGER NOT NULL,
    title    TEXT NOT NULL,
    body_md  TEXT NOT NULL,
    saved_at TEXT NOT NULL,
    UNIQUE (note_id, version)
);

CREATE TABLE timeline_events (
    id                TEXT PRIMARY KEY,
    case_id           TEXT NOT NULL REFERENCES cases(id) ON DELETE RESTRICT,
    title             TEXT NOT NULL,
    description       TEXT NOT NULL DEFAULT '',
    category          TEXT NOT NULL CHECK (category IN ('manual','evidence','log','metadata','email','android','network','investigator','osint')),
    occurred_at_utc   TEXT,
    raw_timestamp     TEXT NOT NULL DEFAULT '',
    original_timezone TEXT NOT NULL DEFAULT '',
    timestamp_quality TEXT NOT NULL CHECK (timestamp_quality IN ('exact','approximate','uncertain','conflicting','missing')),
    source_type       TEXT NOT NULL DEFAULT 'manual',
    source_ref        TEXT NOT NULL DEFAULT '',
    evidence_id       TEXT REFERENCES evidence(id) ON DELETE RESTRICT,
    created_at        TEXT NOT NULL,
    UNIQUE (case_id, source_type, source_ref, title, raw_timestamp)
);
CREATE INDEX idx_timeline_case_time ON timeline_events(case_id, occurred_at_utc);

CREATE TABLE graph_nodes (
    id              TEXT PRIMARY KEY,
    case_id         TEXT NOT NULL REFERENCES cases(id) ON DELETE RESTRICT,
    node_type       TEXT NOT NULL CHECK (node_type IN ('case','evidence','domain','ip','url','organization','source','email','hash','event','note')),
    label           TEXT NOT NULL,
    ref_id          TEXT NOT NULL DEFAULT '',
    properties_json TEXT NOT NULL DEFAULT '{}',
    pos_x           REAL,
    pos_y           REAL,
    created_at      TEXT NOT NULL,
    UNIQUE (case_id, node_type, label)
);
CREATE INDEX idx_graph_nodes_case ON graph_nodes(case_id);

CREATE TABLE graph_edges (
    id          TEXT PRIMARY KEY,
    case_id     TEXT NOT NULL REFERENCES cases(id) ON DELETE RESTRICT,
    source_node TEXT NOT NULL REFERENCES graph_nodes(id) ON DELETE CASCADE,
    target_node TEXT NOT NULL REFERENCES graph_nodes(id) ON DELETE CASCADE,
    relation    TEXT NOT NULL CHECK (relation IN ('references','observed_in','derived_from','associated_with','imported_from','analyst_hypothesis')),
    basis       TEXT NOT NULL CHECK (basis IN ('evidence','hypothesis')),
    evidence_id TEXT REFERENCES evidence(id) ON DELETE RESTRICT,
    notes       TEXT NOT NULL DEFAULT '',
    created_at  TEXT NOT NULL,
    CHECK (source_node <> target_node),
    CHECK (basis = 'hypothesis' OR evidence_id IS NOT NULL),
    CHECK (relation <> 'analyst_hypothesis' OR basis = 'hypothesis'),
    UNIQUE (source_node, target_node, relation)
);
CREATE INDEX idx_graph_edges_case ON graph_edges(case_id);

CREATE TABLE indicators (
    id          TEXT PRIMARY KEY,
    case_id     TEXT NOT NULL REFERENCES cases(id) ON DELETE RESTRICT,
    ioc_type    TEXT NOT NULL CHECK (ioc_type IN ('ipv4','ipv6','domain','url','md5','sha1','sha256','sha512')),
    value       TEXT NOT NULL,
    normalized  TEXT NOT NULL,
    confidence  TEXT NOT NULL DEFAULT 'medium' CHECK (confidence IN ('low','medium','high')),
    description TEXT NOT NULL DEFAULT '',
    source_ref  TEXT NOT NULL DEFAULT '',
    tags_json   TEXT NOT NULL DEFAULT '[]',
    first_seen  TEXT,
    last_seen   TEXT,
    stix_id     TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL,
    UNIQUE (case_id, ioc_type, normalized)
);
CREATE INDEX idx_indicators_norm ON indicators(normalized);

CREATE TABLE indicator_matches (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    indicator_id  TEXT NOT NULL REFERENCES indicators(id) ON DELETE CASCADE,
    case_id       TEXT NOT NULL REFERENCES cases(id) ON DELETE RESTRICT,
    source_type   TEXT NOT NULL CHECK (source_type IN ('log','pcap','email','evidence','document','osint')),
    source_id     TEXT NOT NULL,
    location      TEXT NOT NULL DEFAULT '',
    matched_value TEXT NOT NULL,
    context       TEXT NOT NULL DEFAULT '',
    matched_at    TEXT NOT NULL,
    UNIQUE (indicator_id, source_type, source_id, location)
);
CREATE INDEX idx_ioc_matches_case ON indicator_matches(case_id);

CREATE TABLE log_imports (
    id           TEXT PRIMARY KEY,
    case_id      TEXT NOT NULL REFERENCES cases(id) ON DELETE RESTRICT,
    evidence_id  TEXT REFERENCES evidence(id) ON DELETE RESTRICT,
    filename     TEXT NOT NULL,
    format       TEXT NOT NULL,
    sha256       TEXT NOT NULL,
    line_count   INTEGER NOT NULL DEFAULT 0,
    parsed_count INTEGER NOT NULL DEFAULT 0,
    error_count  INTEGER NOT NULL DEFAULT 0,
    truncated    INTEGER NOT NULL DEFAULT 0,
    assumed_year INTEGER,
    assumed_tz   TEXT NOT NULL DEFAULT 'UTC',
    imported_at  TEXT NOT NULL
);
CREATE INDEX idx_log_imports_case ON log_imports(case_id);

CREATE TABLE security_events (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    log_import_id  TEXT NOT NULL REFERENCES log_imports(id) ON DELETE CASCADE,
    case_id        TEXT NOT NULL REFERENCES cases(id) ON DELETE RESTRICT,
    line_no        INTEGER NOT NULL,
    ts_utc         TEXT,
    raw_timestamp  TEXT NOT NULL DEFAULT '',
    event_type     TEXT NOT NULL,
    severity       TEXT NOT NULL DEFAULT 'info' CHECK (severity IN ('info','low','medium','high')),
    host           TEXT NOT NULL DEFAULT '',
    process        TEXT NOT NULL DEFAULT '',
    src_ip         TEXT NOT NULL DEFAULT '',
    dst_ip         TEXT NOT NULL DEFAULT '',
    user_name      TEXT NOT NULL DEFAULT '',
    http_method    TEXT NOT NULL DEFAULT '',
    http_path      TEXT NOT NULL DEFAULT '',
    http_status    INTEGER,
    bytes          INTEGER,
    message        TEXT NOT NULL DEFAULT '',
    raw_line       TEXT NOT NULL
);
CREATE INDEX idx_secevents_import ON security_events(log_import_id);
CREATE INDEX idx_secevents_case_ts ON security_events(case_id, ts_utc);
CREATE INDEX idx_secevents_src ON security_events(case_id, src_ip);

CREATE TABLE detection_rules (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    rule_kind   TEXT NOT NULL CHECK (rule_kind IN ('regex','threshold')),
    field       TEXT NOT NULL DEFAULT 'raw_line',
    pattern     TEXT NOT NULL DEFAULT '',
    event_type  TEXT NOT NULL DEFAULT '',
    group_by    TEXT NOT NULL DEFAULT 'src_ip',
    threshold   INTEGER NOT NULL DEFAULT 0,
    window_secs INTEGER NOT NULL DEFAULT 0,
    severity    TEXT NOT NULL DEFAULT 'medium' CHECK (severity IN ('info','low','medium','high')),
    enabled     INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
    builtin     INTEGER NOT NULL DEFAULT 0 CHECK (builtin IN (0,1)),
    created_at  TEXT NOT NULL
);

CREATE TABLE log_findings (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    log_import_id TEXT NOT NULL REFERENCES log_imports(id) ON DELETE CASCADE,
    case_id       TEXT NOT NULL REFERENCES cases(id) ON DELETE RESTRICT,
    rule_id       TEXT NOT NULL,
    rule_name     TEXT NOT NULL,
    severity      TEXT NOT NULL,
    reason        TEXT NOT NULL,
    group_key     TEXT NOT NULL DEFAULT '',
    first_ts      TEXT,
    last_ts       TEXT,
    event_count   INTEGER NOT NULL DEFAULT 1,
    sample_lines  TEXT NOT NULL DEFAULT '[]',
    created_at    TEXT NOT NULL
);
CREATE INDEX idx_log_findings_case ON log_findings(case_id);

CREATE TABLE network_captures (
    id           TEXT PRIMARY KEY,
    case_id      TEXT NOT NULL REFERENCES cases(id) ON DELETE RESTRICT,
    evidence_id  TEXT REFERENCES evidence(id) ON DELETE RESTRICT,
    filename     TEXT NOT NULL,
    format       TEXT NOT NULL,
    sha256       TEXT NOT NULL,
    link_type    TEXT NOT NULL DEFAULT '',
    packet_count INTEGER NOT NULL DEFAULT 0,
    total_bytes  INTEGER NOT NULL DEFAULT 0,
    first_ts     TEXT,
    last_ts      TEXT,
    truncated    INTEGER NOT NULL DEFAULT 0,
    malformed    INTEGER NOT NULL DEFAULT 0,
    summary_json TEXT NOT NULL DEFAULT '{}',
    analyzed_at  TEXT NOT NULL
);
CREATE INDEX idx_captures_case ON network_captures(case_id);

CREATE TABLE network_observations (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    capture_id TEXT NOT NULL REFERENCES network_captures(id) ON DELETE CASCADE,
    obs_type   TEXT NOT NULL CHECK (obs_type IN ('conversation','dns_query','dns_answer')),
    protocol   TEXT NOT NULL DEFAULT '',
    src_ip     TEXT NOT NULL DEFAULT '',
    src_port   INTEGER,
    dst_ip     TEXT NOT NULL DEFAULT '',
    dst_port   INTEGER,
    packets    INTEGER NOT NULL DEFAULT 0,
    bytes      INTEGER NOT NULL DEFAULT 0,
    first_ts   TEXT,
    last_ts    TEXT,
    detail     TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_netobs_capture ON network_observations(capture_id, obs_type);

CREATE TABLE android_artifacts (
    id            TEXT PRIMARY KEY,
    case_id       TEXT NOT NULL REFERENCES cases(id) ON DELETE RESTRICT,
    evidence_id   TEXT REFERENCES evidence(id) ON DELETE RESTRICT,
    artifact_type TEXT NOT NULL CHECK (artifact_type IN ('bugreport','logcat','package_list','device_info','filesystem_report','sqlite_db','app_metadata','other')),
    filename      TEXT NOT NULL,
    sha256        TEXT NOT NULL,
    summary_json  TEXT NOT NULL DEFAULT '{}',
    parsed_at     TEXT NOT NULL
);
CREATE INDEX idx_android_case ON android_artifacts(case_id);

CREATE TABLE email_artifacts (
    id            TEXT PRIMARY KEY,
    case_id       TEXT NOT NULL REFERENCES cases(id) ON DELETE RESTRICT,
    evidence_id   TEXT REFERENCES evidence(id) ON DELETE RESTRICT,
    source_kind   TEXT NOT NULL CHECK (source_kind IN ('eml','headers')),
    sha256        TEXT NOT NULL,
    subject       TEXT NOT NULL DEFAULT '',
    from_addr     TEXT NOT NULL DEFAULT '',
    to_addrs      TEXT NOT NULL DEFAULT '',
    message_id    TEXT NOT NULL DEFAULT '',
    date_raw      TEXT NOT NULL DEFAULT '',
    date_utc      TEXT,
    analysis_json TEXT NOT NULL DEFAULT '{}',
    parsed_at     TEXT NOT NULL
);
CREATE INDEX idx_email_case ON email_artifacts(case_id);

CREATE TABLE document_artifacts (
    id            TEXT PRIMARY KEY,
    case_id       TEXT NOT NULL REFERENCES cases(id) ON DELETE RESTRICT,
    evidence_id   TEXT REFERENCES evidence(id) ON DELETE RESTRICT,
    filename      TEXT NOT NULL,
    doc_type      TEXT NOT NULL,
    sha256        TEXT NOT NULL,
    page_count    INTEGER,
    word_count    INTEGER NOT NULL DEFAULT 0,
    analysis_json TEXT NOT NULL DEFAULT '{}',
    text_content  TEXT NOT NULL DEFAULT '',
    analyzed_at   TEXT NOT NULL
);
CREATE INDEX idx_documents_case ON document_artifacts(case_id);

CREATE TABLE report_templates (
    id            TEXT PRIMARY KEY,
    name          TEXT NOT NULL UNIQUE,
    sections_json TEXT NOT NULL,
    branding_json TEXT NOT NULL DEFAULT '{}',
    created_at    TEXT NOT NULL
);

CREATE TABLE reports (
    id              TEXT PRIMARY KEY,
    case_id         TEXT NOT NULL REFERENCES cases(id) ON DELETE RESTRICT,
    title           TEXT NOT NULL,
    format          TEXT NOT NULL CHECK (format IN ('pdf','html','markdown','json','csv')),
    file_path       TEXT NOT NULL,
    sha256          TEXT NOT NULL,
    sections_json   TEXT NOT NULL DEFAULT '[]',
    redactions_json TEXT NOT NULL DEFAULT '[]',
    redacted        INTEGER NOT NULL DEFAULT 0,
    generated_at    TEXT NOT NULL,
    generated_by    TEXT NOT NULL
);
CREATE INDEX idx_reports_case ON reports(case_id);

CREATE TABLE background_jobs (
    id          TEXT PRIMARY KEY,
    job_type    TEXT NOT NULL,
    case_id     TEXT,
    status      TEXT NOT NULL CHECK (status IN ('queued','running','completed','failed','cancelled')),
    progress    REAL NOT NULL DEFAULT 0,
    message     TEXT NOT NULL DEFAULT '',
    params_json TEXT NOT NULL DEFAULT '{}',
    result_json TEXT NOT NULL DEFAULT '{}',
    error       TEXT NOT NULL DEFAULT '',
    created_at  TEXT NOT NULL,
    started_at  TEXT,
    finished_at TEXT
);
CREATE INDEX idx_jobs_status ON background_jobs(status, created_at);

CREATE TABLE backups (
    id          TEXT PRIMARY KEY,
    scope       TEXT NOT NULL CHECK (scope IN ('workspace','case')),
    case_id     TEXT,
    file_path   TEXT NOT NULL,
    encrypted   INTEGER NOT NULL CHECK (encrypted IN (0,1)),
    sha256      TEXT NOT NULL,
    size_bytes  INTEGER NOT NULL,
    file_count  INTEGER NOT NULL,
    created_at  TEXT NOT NULL,
    verified_at TEXT,
    verify_ok   INTEGER
);

CREATE TABLE application_settings (
    key        TEXT PRIMARY KEY,
    value_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

-- Unified full-text index, maintained by the application (see database/search.rs).
CREATE VIRTUAL TABLE search_index USING fts5(
    entity_type UNINDEXED,
    entity_id   UNINDEXED,
    case_id     UNINDEXED,
    title,
    body,
    tokenize = 'unicode61 remove_diacritics 2'
);
