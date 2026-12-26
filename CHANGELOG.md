# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2026-12-26 (pre-release)

First public pre-release: [GitHub release v0.1.0](https://github.com/Gen-z-code/TraceVault/releases/tag/v0.1.0). The installers and packages are unsigned, and the Linux packages were tested in containers only.

### Added
- Linux build in Docker (`scripts/linux-docker-build.sh`). The `.deb`, `.rpm` and AppImage are built on Ubuntu 22.04 and smoke-tested in containers.
- Initial implementation of TraceVault 0.1.0:
  - Workspaces with SQLite (versioned migrations, FTS5), onboarding, investigator profile, optional application lock (Argon2id).
  - Case management with `TV-YYYY-XXXXXX` IDs, statuses, archiving (read-only), tags.
  - Evidence vault: single-pass copy + SHA-256/SHA-512 (optional MD5/SHA-1), content-addressed read-only storage, re-verification, safe preview, export with custody record.
  - Hash-chained audit log and chain of custody with verification and correction events.
  - Hash analyzer (file/text/compare/manifest), metadata analyzer (EXIF, PDF, Office, media).
  - OSINT workspace (manual/imported findings, sources, classification, conflict comparison), timeline, relationship graph (evidence-backed or hypothesis links only), IOC manager with STIX 2.1 import/export and matching against case data.
  - Security log analyzer (auth/syslog, Apache/Nginx, firewall, Windows events, JSON, CSV) with regex and threshold rules.
  - PCAP/PCAPNG analyzer, email/header analyzer, document analyzer (PDF/Office/CSV/JSON/text active-content detection), Android artifact workspace with read-only SQLite browser.
  - Markdown notes with versions and backlinks; global search.
  - Reports in PDF, HTML, Markdown, JSON and CSV with verified redaction; encrypted backups (Argon2id + XChaCha20-Poly1305) with verify, preview and restore into a new folder; diagnostics.
  - Close/switch workspace control in the sidebar.
  - Graph auto-layout packs disconnected components to the canvas aspect ratio, so small graphs fit at a readable zoom.
  - Windows packaging: NSIS (per-user) and MSI installers.

### Security
- Parser fuzzing: 10 targets covering PCAP, email, logs, ZIP, documents, metadata, Android, IOC/OSINT imports, text formats and backups. A deterministic smoke run is part of `cargo test`, and coverage-guided runs use `cargo fuzz` (libFuzzer + AddressSanitizer). The initial runs found no crashes.
- Upgraded dependencies with RustSec advisories: rusqlite 0.37 → 0.44 (bundled SQLite), lopdf 0.34 → 0.48, quick-xml 0.37 → 0.43, zip 2 → 9.10; also lofty 0.22 → 0.26. XML text extraction now handles entity references as separate events, so `&amp;` and similar are kept, covered by regression tests.
- `rust-version` corrected from 1.80 to 1.97, the minimum the dependency tree actually requires.
- WebView2 is started with its background services disabled, its network stack pointed at an unreachable local proxy, and hostname resolution disabled except for `localhost` (THREAT_MODEL.md T20).
- `freezePrototype` disabled because of a charting dependency, with compensating controls documented (T19).

### Accessibility
- Audited against WCAG 2.1 AA with axe-core and keyboard checks (docs/ACCESSIBILITY.md). The audit found 420 violations; after the fixes it finds 0.
- Fixed contrast in both themes, labelled every control, corrected heading order, and added landmarks, a skip link and per-page window titles.
- Charts expose a text summary, and the relationship graph has a tabular text view.
- Dialogs and the command palette manage focus: focus moves into the dialog, Tab is trapped, Escape closes it, and focus returns to where it was.
- Tabs follow the WAI-ARIA keyboard pattern. Clickable rows work with Enter and Space.
- Below 1024 px CSS width (for example, 200% zoom) the sidebar collapses to an icon rail, so every control stays reachable.
- Tested with the NVDA screen reader, and fixed what it found:
  - Rows are read with their content, and the selected row as "current".
  - Required fields and hints are announced.
  - Page changes are announced, and the skip link lands on the page heading.
  - Toast messages are spoken.
  - Busy buttons keep focus.
  - The command palette no longer opens over a dialog, and it reads its results count once typing pauses.

### Changed
- The Rust library is built as `rlib` only. The Tauri template's `staticlib`/`cdylib` outputs are for mobile targets, which TraceVault does not build.
- Log rule evaluation can compile a rule set once (`compile_rules` / `evaluate_compiled`) and reuse it.

### Fixed
- After an NSIS install and uninstall, a later MSI install went into the old per-user folder instead of Program Files. The cause was the install-folder registry value that the NSIS uninstaller left behind; an uninstall hook now removes it.
- `npm run tauri dev` showed a blank error page: the WebView2 proxy flags also sent `localhost:1420` (the dev server) to the unreachable proxy. That address is now on the bypass list.
- The email parser no longer takes an address embedded in a quoted display name as the sender (`"Accounts <a@bank.example>" <real@sender.test>`).
- `npm test` works when the shell's drive letter is lowercase on Windows (`scripts/run-vitest.mjs`).
