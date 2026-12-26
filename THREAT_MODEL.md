# TraceVault Threat Model

Version 0.1 — written before sensitive storage was implemented, and maintained alongside the code.

## 1. System summary

TraceVault is a single-user, local-first desktop application (Tauri 2: a Rust backend plus a React frontend in the OS webview). All data lives in a **workspace directory** chosen by the user:

```
<workspace>/
  tracevault.db          SQLite database (metadata, findings, audit chain)
  evidence/ab/cd/<sha256>.bin   managed, read-only evidence copies (content-addressed)
  reports/               generated reports
  exports/               user-triggered exports
  backups/               default backup destination (configurable)
  tmp/                   staging area for atomic writes (cleared on open)
  logs/                  local application error log (no evidence content)
```

The application makes **no network requests at runtime**. There is no server component, no telemetry, and no update check.

## 2. Assets

| Asset | Why it matters |
|---|---|
| Evidence file contents | May be sensitive and legally significant. Must not change. |
| Evidence hashes and integrity history | Prove the evidence has not changed since import. |
| Chain-of-custody and audit records | Show who did what, and when. |
| Case data: findings, notes, IOCs, reports | Confidential investigation work product. |
| App lock password and backup passphrases | Protect access and backups. |
| Reports and backups leaving the workspace | The point where data leaves TraceVault's control. |

## 3. Trust boundaries

1. **Imported content → parsers.** Every evidence file, log, PCAP, email, document and Android export is *untrusted input* and may be crafted maliciously.
2. **Webview (frontend) → Rust backend.** The frontend is treated as less trusted. It can call only the registered commands. It has no filesystem, shell or HTTP plugin.
3. **Workspace on disk → application.** Other processes running as the same OS user can modify workspace files. We detect such changes; we cannot prevent them.
4. **Data leaving the app.** Reports, exports and backups are written only on explicit user action.

## 4. Threats and mitigations

| # | Threat | Mitigation | Residual risk |
|---|---|---|---|
| T1 | **SQL injection** through case fields, search text or imported data | All SQL uses `rusqlite` prepared statements with bound parameters. Dynamic ORDER BY / column choices go through allow-lists. FTS5 queries are tokenised and quoted before `MATCH`. | Low |
| T2 | **Path traversal** (`../`, absolute paths, Windows drive or UNC paths) in archive entries, backup manifests or stored paths | Stored evidence paths are derived only from hex SHA-256 digests. Restore and backup code rejects absolute paths, `..` components, prefixes and root components, and re-checks the canonical target is inside the destination. | Low |
| T3 | **Symbolic link attacks** on import or restore | Import uses `symlink_metadata` and refuses symlinks and non-regular files. The vault is written via a temp file plus an atomic rename inside the workspace. Restore never creates links. | Low; a privileged local attacker can still race the filesystem (see T14). |
| T4 | **Unsafe archive extraction / decompression bombs** (DOCX/XLSX/backup zips) | The ZIP reader caps entry count, per-entry uncompressed size and total uncompressed size, and enforces a compression-ratio limit. Reads are bounded with `Read::take` rather than trusting declared sizes. | Low |
| T5 | **Command injection** | The backend never spawns shell commands. The frontend has no shell plugin. | None known |
| T6 | **XSS in the webview** from evidence content, metadata, email HTML or notes | React escapes text by default. Markdown is rendered with `react-markdown` with raw HTML disabled, and links are rendered inert (not navigable). Email HTML bodies are never rendered, only shown as escaped text. A strict CSP blocks remote and inline scripts, objects and frames. | Low |
| T7 | **Unsafe file rendering** (SVG scripts, PDF JavaScript, macros) | Evidence is never opened with external programs. Image previews are produced by the backend for raster formats only (no SVG) and are size-limited. Documents are parsed for text and metadata only. Macros, PDF JavaScript and OLE objects are *detected and reported*, never executed. | Low |
| T8 | **Malicious metadata** (huge EXIF blocks, malformed TIFF IFDs, deeply nested MIME) | Pure-Rust parsers with input size caps. Extracted strings are truncated and control characters are stripped before display. Parser panics are caught and reported as parse errors. Every parser entry point has a fuzz target, which runs in `cargo test` and under libFuzzer with ASan. | Medium: parser crates may still have bugs (short fuzzing runs found none); panics are contained but a pathological input can still consume CPU until its limit. |
| T9 | **Resource exhaustion** (multi-GB files, massive logs or PCAPs) | Streaming hashing with a 1 MiB buffer. Configurable maximum import size. Per-parser line, packet and record caps, with truncation flagged in results. Background jobs with cancellation. Paginated queries. | Low to medium |
| T10 | **Unrestricted filesystem access from the frontend** | Tauri capabilities grant only `core:default` plus dialog open/save. File paths come from native dialogs. The backend reads only the paths the user selected, and writes only inside the workspace or to a path the user chose in a save dialog. It refuses to overwrite existing files and refuses targets inside `evidence/`. | A compromised frontend could ask the backend to *read* a file it names. Reads are hashed or copied, never executed. |
| T11 | **Sensitive data leakage** through logs and diagnostics | The error log records operation names and error kinds, never evidence content or passwords. Diagnostic export redacts user names, paths and case titles. There is no network egress. | Low |
| T12 | **Unauthorized database modification** (editing custody or audit rows) | SQLite triggers reject UPDATE/DELETE on `custody_events` and `audit_logs`. Each row includes the SHA-256 of the previous row (a hash chain). Chain verification recomputes every hash and reports the first break. Corrections are appended as new events. | **Tamper-evident, not tamper-proof.** Someone with write access to the database file can drop triggers and rewrite the *entire* chain consistently. Mitigation: export the chain head hash in reports and backups so an external copy can detect a rewrite. |
| T13 | **Evidence modification** | Originals are opened read-only and never written. Vault copies are set read-only and re-hashed on verification, and a mismatch shows a red integrity failure. Duplicates are detected by SHA-256 and never silently replaced. | The vault copy can be changed by any process running as the user; that is detected, not prevented. |
| T14 | **Local attacker / compromised OS account** | Out of scope for prevention. Anyone controlling the logged-in account can read workspace files, capture the lock password with a keylogger, or alter the binary. | **High, and documented.** Use full-disk encryption and OS account security. |
| T15 | **Weak password storage** | The app lock password is stored as an Argon2id PHC string (salted, memory-hard). It is never stored in plaintext or logged. | Low |
| T16 | **Backup confidentiality and integrity** | Encrypted backups use Argon2id (passphrase → 256-bit key, random salt) and XChaCha20-Poly1305 authenticated encryption in 64 KiB chunks. Each chunk's nonce is bound to its index and to a final-chunk flag, so truncation and reordering are detected. A SHA-256 manifest of every file is verified on restore. The passphrase is never stored. | A lost passphrase means a lost backup (by design). |
| T17 | **Supply chain** (malicious dependencies) | Dependencies are well-known crates and npm packages with lockfiles committed. There are no CDN assets; everything is bundled. | Medium. This is a general ecosystem risk. |
| T18 | **Misuse of the tool** (stalking, unauthorized surveillance) | There is no automated collection of personal data, no live lookups and no device agents. Cases have authorization and scope fields. Docs include ethical-use guidance. Username matches are labelled as *not proof of identity*. | The tool can't verify that a user's authorization is real. |
| T19 | **Prototype pollution** in the webview | Tauri's `freezePrototype` hardening is **disabled** because it breaks a charting dependency (`decimal.js-light`, used by Recharts, assigns `valueOf` on instances and throws when `Object.prototype` is frozen). Compensating controls: strict CSP with no remote or inline scripts and no `eval`, evidence never rendered as HTML, JSON parsed only from the backend, and a minimal IPC surface where every command validates its inputs in Rust. | Low. Revisit if the charting library drops that dependency. |
| T20 | **Background network activity of the WebView2 runtime** (Windows) | The app code makes no requests: no fetch/XHR/WebSocket, no HTTP client in the Rust dependency graph, and the CSP allows only `ipc:`. The Microsoft WebView2 runtime is a system component with its own services (SmartScreen, component updates, DNS-over-HTTPS, and so on). TraceVault starts it with `additionalBrowserArgs` that disable those features and background networking, point its network stack at an unreachable proxy (`127.0.0.1:9`) and disable host resolution except for `localhost`. Only `localhost:1420`, the Vite dev server used by `npm run tauri dev`, bypasses the proxy. In release builds nothing listens there, and the CSP blocks connections to it anyway. The measured release-build result is in IMPLEMENTATION_STATUS.md, step 20. | Low. Measured: one runtime-initiated HTTPS connection to Microsoft remains. Every feature works with it blocked at the firewall (acceptance step 20). TraceVault cannot fully control a system component; for strict offline work, keep an outbound firewall block. |

## 5. Data at rest

The SQLite database itself is **not encrypted** in v0.1. Bundling SQLCipher would need a vendored OpenSSL toolchain on every build platform. The app lock prevents casual access through the UI, but not reading the file directly. **Users handling sensitive cases should keep the workspace on an encrypted volume** (BitLocker, LUKS, VeraCrypt). Backups *can* be encrypted. This limitation is repeated in README.md, SECURITY.md and the in-app Settings page.

## 6. Out of scope

- Live acquisition from devices, networks or online accounts. The application does none of these by design.
- Legal admissibility. TraceVault provides supporting records (hashes, custody chain) but makes no admissibility claims.
- Multi-user or networked deployment.
