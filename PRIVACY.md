# Privacy

TraceVault is a local-first desktop application. In plain terms:

- **No network activity.** The application contains no networking code and makes no requests — no telemetry, analytics, crash reporting, update checks, license checks, external lookups or AI services. The web view's Content Security Policy only permits Tauri's local IPC channel.
- **The Windows web view runtime is a separate Microsoft component.** TraceVault renders its interface with Microsoft Edge WebView2. TraceVault starts WebView2 with its background services disabled and its network stack pointed at an unreachable local proxy. In testing, the WebView2 runtime still opened one HTTPS connection of its own to a Microsoft address; TraceVault sends no data over it. Measurements and details are in IMPLEMENTATION_STATUS.md (step 20). For strict offline work, block outbound traffic at the OS firewall or use a disconnected machine.
- **No accounts.** There is no registration, sign-in or subscription.
- **Your data stays where you put it.** Everything lives in the workspace folder you choose: an SQLite database, the read-only evidence vault, generated reports, backups you create, and a local error log. Nothing is copied elsewhere, except a small list of recently opened workspace paths kept in the application's own config folder so the welcome screen can offer them (you can remove entries from that list).
- **Nothing is published automatically.** Reports, exports and backups are written only to locations you pick in a save dialog.
- **Remote content is not loaded.** Email images, links in documents and notes, and URLs in evidence are displayed as inert text.

## What is stored

| Data | Location | Notes |
|---|---|---|
| Cases, findings, notes, timeline, IOCs, parsed results | `<workspace>/tracevault.db` | Plain SQLite. Protect with full-disk encryption. |
| Evidence copies | `<workspace>/evidence/` | Read-only, named by SHA-256. |
| Reports | `<workspace>/reports/` | Redaction terms are not stored, only counts. |
| Error log | `<workspace>/logs/errors.log` | Operation names and error messages; no evidence content or passwords. Rotated at 1 MB. |
| Settings & investigator profile | inside the database | Your name/ID appear in audit entries and reports. |
| Recent workspaces | app config folder | Paths and names only. |
| Lock password | inside the database | Argon2id hash only. |

Original file paths are recorded at import only if the corresponding setting is on; they are redacted from reports by default and can be redacted from diagnostic exports.

## Responsibility

TraceVault is a tool for authorized investigation. You are responsible for having a lawful basis to collect and process the material you import, and for handling personal data according to the law and policies that apply to you.
