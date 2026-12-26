# Architecture

TraceVault is a Tauri 2 desktop application: a Rust backend that owns all data and file access, and a React + TypeScript frontend rendered in the system web view. The two talk only through typed Tauri commands.

```
┌──────────────────────────── Web view (React, TypeScript) ────────────────────────────┐
│ pages/ (21 modules) → hooks/useQuery·useAction → services/api.ts (typed invoke)       │
│ services/dialogs.ts (native open/save dialogs = the only way to name a file path)     │
│ CSP: default-src 'self'; connect-src ipc: only · no remote scripts, fonts, images     │
└───────────────────────────────────────┬──────────────────────────────────────────────┘
                                        │ Tauri IPC (122 commands, JSON, snake_case args)
┌───────────────────────────────────────▼──────────── Rust backend ────────────────────┐
│ commands/  thin layer: AppState.ctx() enforces "workspace open" + "not locked"         │
│ core/      cases, timeline, osint, ioc, notes, graph, dashboard                        │
│ evidence/  import (single-pass copy+hash), vault, verify, preview, MIME detection      │
│ forensics/ hashing, metadata (EXIF/PDF/Office/media), time normalization               │
│ parsers/   logs, pcap/pcapng, email, documents, android, zipsafe                       │
│ analysis/  persists parser results → tables, timeline, search index, audit             │
│ reporting/ content model → redaction → HTML/Markdown/PDF/JSON/CSV → leak check         │
│ backup/    VACUUM INTO snapshot + manifest zip, optional TVENC1 encryption, restore    │
│ audit/     hash-chained audit log + chain of custody                                   │
│ security/  path confinement, lock (Argon2id), crypto (XChaCha20-Poly1305)              │
│ jobs/      background jobs with progress events and cancellation                       │
│ database/  SQLite (rusqlite, bundled, FTS5), embedded versioned migrations, settings   │
└───────────────────────────────────────┬──────────────────────────────────────────────┘
                                        │
                     Workspace folder (chosen by the investigator)
                     ├── tracevault.db        SQLite, WAL, foreign keys on
                     ├── evidence/ab/cd/<sha256>.bin   read-only vault copies
                     ├── reports/<case>/<RPT-id>.<ext>
                     ├── backups/  tmp/  logs/errors.log
```

## Key flows

**Evidence import.** The user picks a file in a native dialog → `evidence_import` streams it once through SHA-256 (plus SHA-512 / legacy hashes per settings) while copying into `tmp/`, then atomically moves it to `evidence/ab/cd/<sha256>.bin`, marks it read-only, records hashes, an `import` custody event, an audit entry, a timeline event and a search-index entry in one transaction. The original is only read.

**Analysis.** Parsers are pure functions over bytes with explicit limits. `analysis/` reads the vault copy, runs the parser inside a background job (progress + cancel), and persists results. Timestamps are normalized to UTC RFC 3339 with the raw value, assumed timezone and a quality flag (`exact`, `approximate`, `uncertain`, `conflicting`).

**Audit and custody.** Each entry stores `prev_hash` and `entry_hash = SHA-256(prev_hash ‖ canonical fields)`. Verification walks the chain and reports the first break. Custody events are append-only; corrections are new events referencing the original.

**Reports.** `build_doc` assembles a `ReportDoc` (sections of typed blocks) from stored records and the investigator's narrative; missing narrative is shown as "Not provided by the investigator." The `Redactor` rewrites the model (patterns, then literal terms) *before* rendering; the rendered bytes (and HTML-unescaped text) are then scanned for any redacted value and generation fails if one is found. PDF output uses a small built-in writer (base-14 fonts) so no external tools are needed.

**Backups.** `VACUUM INTO` produces a consistent DB snapshot; the archive contains a manifest of every file's SHA-256. Verification re-hashes everything and rejects unlisted entries. Restore extracts only into an empty folder with path confinement, re-verifies, and opens the result as a separate workspace.

**Jobs.** `JobManager` persists jobs in `background_jobs`, emits `job-progress` events, enforces a parallelism limit, supports cancellation via an atomic flag checked in parser loops, and marks interrupted jobs on the next start.

## Frontend

- `HashRouter` with lazy-loaded pages; `App.tsx` gates Splash → Welcome (workspace) → Lock → Onboarding → app shell.
- `zustand` store: workspace status, active case (`tv.caseId`), live jobs, toasts, palette, and a `revision` counter bumped after every mutation so `useQuery` refetches.
- No component reads files or URLs directly. Markdown is rendered with `react-markdown` with raw HTML skipped, links made inert and images replaced by placeholders. Report previews render in a sandboxed `srcdoc` iframe.

## Data model (ER diagram)

All case-scoped tables cascade from `cases`. `audit_logs` and `search_index` are workspace-wide.

```mermaid
erDiagram
    cases ||--o{ case_tags : has
    cases ||--o{ evidence : contains
    evidence ||--o{ evidence_hashes : "hashed as"
    evidence ||--o{ evidence_metadata : "described by"
    evidence ||--o{ evidence_integrity_checks : "verified by"
    cases ||--o{ custody_events : records
    evidence ||--o{ custody_events : "subject of"
    custody_events ||--o| custody_events : corrects
    cases ||--o{ research_sources : cites
    research_sources ||--o{ osint_findings : supports
    cases ||--o{ osint_findings : holds
    evidence ||--o{ osint_findings : "backs"
    cases ||--o{ investigation_notes : has
    investigation_notes ||--o{ note_versions : versions
    cases ||--o{ timeline_events : has
    evidence ||--o{ timeline_events : "source of"
    cases ||--o{ graph_nodes : has
    graph_nodes ||--o{ graph_edges : "source/target"
    evidence ||--o{ graph_edges : "basis for"
    cases ||--o{ indicators : tracks
    indicators ||--o{ indicator_matches : "matched in"
    cases ||--o{ log_imports : has
    evidence ||--o{ log_imports : "parsed into"
    log_imports ||--o{ security_events : yields
    log_imports ||--o{ log_findings : flags
    cases ||--o{ network_captures : has
    network_captures ||--o{ network_observations : yields
    cases ||--o{ email_artifacts : has
    cases ||--o{ document_artifacts : has
    cases ||--o{ android_artifacts : has
    cases ||--o{ reports : produces

    cases { text id PK "TV-YYYY-XXXXXX" text title text status text category text confidentiality }
    evidence { text id PK text case_id FK text original_filename text storage_path int file_size text integrity_status }
    custody_events { text id PK int seq text action text prev_hash text event_hash }
    audit_logs { int seq PK text action text entity_id text prev_hash text entry_hash }
    reports { text id PK text case_id FK text format text sha256 int redacted }
```

Other workspace tables: `users`, `workspaces`, `detection_rules`, `report_templates`, `background_jobs`, `backups`, `application_settings`, `search_index` (FTS5). Schema: [src-tauri/migrations/0001_initial.sql](src-tauri/migrations/0001_initial.sql); seed rules/templates: `0002_seed.sql`.

## Directory map

```
src/                 React app (pages, components, hooks, services, stores, types, utils, styles)
src-tauri/src/       Rust backend (modules above); lib.rs registers commands
src-tauri/migrations Versioned SQL migrations (embedded at compile time)
src-tauri/capabilities  Tauri permission set (minimal)
tests/               unit (vitest), fixtures (synthetic only)
assets/brand/        logo source
```
