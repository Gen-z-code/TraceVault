# Security Policy

TraceVault handles sensitive investigation material. Security issues are taken seriously.

## Reporting a vulnerability

Please **do not** open a public issue for security problems. Report privately to the maintainer via the contact listed on the project's GitHub profile (https://github.com/Gen-z-code), including:

- affected version and platform,
- steps to reproduce (use synthetic data only — never send real evidence),
- impact as you understand it.

You should receive an acknowledgement within a reasonable time. There is no bug bounty.

## Supported versions

Only the latest released version receives security fixes while the project is pre-1.0.

## Security design summary

See [THREAT_MODEL.md](THREAT_MODEL.md) for the full analysis. Key properties:

| Area | Control |
|---|---|
| Network | No network code in the application; CSP `connect-src` allows only Tauri IPC; no telemetry, no update checks, no CDN assets. The WebView2 runtime is started with background services disabled and its network stack directed at an unreachable local proxy; one runtime-initiated connection to Microsoft remains (see THREAT_MODEL.md T20). |
| Frontend privileges | Tauri capabilities limited to `core:default` and dialog open/save/ask/message. No shell, no fs plugin, no HTTP plugin. File paths come only from native dialogs. |
| Evidence integrity | Originals are read, never written. Vault copies are content-addressed by SHA-256 and set read-only. Re-verification on demand and optionally on open. |
| Execution | Imported files are never executed or opened with external programs. Macros, scripts, PDF JavaScript and embedded objects are detected statically only. |
| Parsing | Size and count limits, zip-bomb and path-traversal protection (`SafeZip`), panics in third-party parsers contained, linear-time regex engine for user rules. |
| Audit | Append-only, SHA-256 hash-chained audit log and chain of custody; verification detects modification, deletion and reordering. |
| Secrets | Lock password stored as an Argon2id PHC hash. Backup passphrases are never stored. Backups use Argon2id key derivation + XChaCha20-Poly1305 (standard primitives, no custom crypto). |
| Reports | Redaction applied to the content model before rendering; rendered output scanned for leaked terms; redaction terms are not persisted. HTML reports carry a restrictive CSP and contain no scripts. |
| Logging | Error logs record operation context and error kind, not evidence contents or credentials. Diagnostic export can redact paths. |

## Known limitations

- The application lock hides the UI and blocks backend commands; it does **not** encrypt the workspace on disk. Use full-disk encryption.
- Anyone with write access to the workspace folder could replace the database wholesale; hash chains detect edits to existing history, not a fully re-computed forgery by an attacker with the same code. Keep verified backups and record chain head hashes externally for high-assurance work.
- Email authentication results are reported as recorded in headers, not independently verified.
