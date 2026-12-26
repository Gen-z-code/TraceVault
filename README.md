# TraceVault — OSINT & Digital Investigation Toolkit

**Investigate. Correlate. Preserve.**

TraceVault is a local-first, offline desktop application for organising digital investigations: cases, a read-only evidence vault with hashing and chain of custody, analysis of logs, network captures, emails, documents and Android artifacts, OSINT notes, IOCs, a timeline, a relationship graph and reports.

- **Offline.** The application makes no network requests: no cloud services, no external lookup APIs, no telemetry, no AI integrations and no CDN assets. All data stays in a workspace folder you choose. On Windows, the Microsoft WebView2 runtime that draws the UI was observed making one connection of its own; see [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md), step 20.
- **Evidence-safe.** Imported files are copied into a content-addressed, read-only vault and hashed in the same pass. Originals are never modified. Parsers read bytes only and never execute content.
- **Accountable.** Every change is written to a hash-chained audit log. Evidence movements go to a separate hash-chained chain of custody, and both chains can be verified at any time.

> Status: **0.1.0 pre-release, 2026-12-26** ([download](https://github.com/Gen-z-code/TraceVault/releases/tag/v0.1.0); unsigned installers, verify with `SHA256SUMS.txt`). Tested on Windows 11 (x86_64). Linux packages (`.deb`, `.rpm`, AppImage) were built and tested only inside Docker containers on a virtual X display (Xvfb), not on a Linux desktop: tests pass, and the packages install, launch, render and uninstall. The full workflow has not been run on Linux. See [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md) for what was verified and how, and [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md) for limitations.

TraceVault organises evidence and records your analysis. It does not establish identity, and it does not decide legal admissibility. A matching username, for example, is not proof that two accounts belong to the same person.

## Modules

| Area | What it does |
|---|---|
| Dashboard / Cases | Case IDs `TV-YYYY-XXXXXX`, status, priority, tags; archived cases are read-only |
| Evidence Vault | Import with SHA-256/SHA-512 (optional SHA-1/MD5), safe preview, re-verification, export with a custody record |
| Hash | Hash files or text, compare hashes, and verify a case manifest |
| Metadata | EXIF, PDF, Office and media metadata; each timestamp carries a quality flag |
| OSINT | Record manual or imported (CSV/JSON) findings and sources, compare conflicting findings. No live lookups |
| Timeline | Events from all modules plus manual events; CSV export |
| Graph | Relationship graph whose edges must cite evidence or be marked as a hypothesis with reasoning |
| Chain of Custody | Hash-chained custody events, manual transfer and correction events, verification |
| Security Logs | auth/syslog, Apache/Nginx, firewall, Windows events (XML), JSON, CSV; regex and threshold rules |
| IOC | Indicators with refanging and type detection; CSV/STIX 2.1 import and export; matching against case data |
| PCAP/PCAPNG | Offline parsing of a capture file: protocol stats, conversations, DNS. No live capture |
| Email | `.eml`/headers: hops, authentication results *as recorded*, MIME parts, attachment hashes, inert URLs |
| Documents | PDF/Office/CSV/JSON/text: properties, active-content detection, links, keyword search, comparison |
| Android | Artifacts you exported yourself (getprop, package lists, logcat, SQLite) with a read-only SQLite browser. No device access |
| Notes | Markdown with versions, backlinks, and safe rendering (no raw HTML, no remote images, links not opened) |
| Reports | PDF, HTML, Markdown, JSON, CSV; 19 sections; redaction that removes the text itself; stored report hashes |
| Search | Full-text search (SQLite FTS5) across case data |
| Backup & Restore | Encrypted backups (Argon2id + XChaCha20-Poly1305); verify and preview; restore only into an empty folder |
| Settings / Diagnostics | Profile, theme, limits, optional app lock (Argon2id); health checks, jobs, storage |

Screenshots of the running app are in [docs/screenshots/](docs/screenshots/). They were captured from the real application during the acceptance run, using synthetic demo data.

## Install

There are no published releases. To build an installer yourself, see [Build release packages](#build-release-packages).

## Development setup

Prerequisites (details in [DEVELOPMENT.md](DEVELOPMENT.md)):

- **Node.js 22+.** Tested with 26.x.
- **Rust (stable)**, installed via rustup.
- **Windows:** Visual Studio 2022 Build Tools with the "Desktop development with C++" workload. The WebView2 runtime ships with Windows 11.
- **Linux** (container-tested on Ubuntu 22.04): `libwebkit2gtk-4.1-dev libgtk-3-dev librsvg2-dev build-essential libssl-dev libxdo-dev libayatana-appindicator3-dev`. A reproducible container build is in `scripts/linux-docker-build.sh`.

Install the development dependencies:

```bash
git clone <your local copy> TraceVault   # or unpack the source folder
cd TraceVault
npm install
```

If cargo fails with a certificate *revocation* error on Windows, set `CARGO_HTTP_CHECK_REVOKE=false` in the shell first (PowerShell: `$env:CARGO_HTTP_CHECK_REVOKE="false"`).

## Run

```bash
npm run tauri dev
```

The first launch shows the welcome screen.

## Test

```bash
npm run typecheck                 # TypeScript
npm test                          # frontend unit tests (vitest)
cd src-tauri && cargo test --lib  # backend tests (parsers, crypto, chains, reports, backup, …)
```

## Build release packages

```bash
npm run tauri build
```

Output goes to `src-tauri/target/release/`. The executable is `tracevault.exe`, and installers are in `bundle/nsis/` (NSIS `.exe`) and `bundle/msi/` (`.msi`). On Linux the same command produces `.deb`, `.rpm` and AppImage packages in `bundle/deb/`, `bundle/rpm/` and `bundle/appimage/`. This was verified in containers only (see IMPLEMENTATION_STATUS.md).

## Start with an empty workspace

1. Launch TraceVault (`npm run tauri dev`, or the built executable).
2. On the welcome screen choose **New workspace**, click **Browse** and pick an **empty** (or not yet existing) folder, then **Create**. TraceVault creates `tracevault.db`, `evidence/`, `reports/`, `backups/`, `exports/`, `tmp/` and `logs/` inside it.
3. Complete the investigator profile, then create a case from **Cases → New case**.

To switch workspaces later, click the folder icon at the bottom of the sidebar (**Close workspace**), then open or create another one from the welcome screen.

## Import the synthetic demo data

The demo data is entirely synthetic: reserved IP ranges, `.test` domains and fictional people. Generate the files:

```bash
python scripts/make_fixtures.py   # writes tests/fixtures/synthetic/
```

Then choose one of two ways to import them:

- **Manually in the UI.** Create a case and import files from `tests/fixtures/synthetic/`:
  - Evidence Vault: import all files.
  - Security Logs: `auth.log`, `access.log`.
  - Network: `capture.pcap`.
  - Email: `phishing.eml`.
  - IOC: `iocs.csv`, `stix-bundle.json`.
  - OSINT: `osint-findings.csv`.
- **Scripted (Windows, development only).** The acceptance driver builds a complete demo workspace and captures screenshots through the WebView2 DevTools port on `127.0.0.1`:

  ```bat
  set WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS=--remote-debugging-port=9222
  npm run tauri dev
  :: in a second terminal, with the app on its welcome screen:
  node scripts/acceptance-cdp.mjs workflow C:\path\to\empty\workspaces-folder
  :: restart the app (same environment variable), then:
  node scripts/acceptance-cdp.mjs persist  C:\path\to\empty\workspaces-folder
  ```

  Never set the remote-debugging variable for real casework. Setting `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS` can override the network-hardening flags in `tauri.conf.json`; to keep them, append `--remote-debugging-port=9222` to the `additionalBrowserArgs` value from `tauri.conf.json` (that is how the recorded acceptance run was done).

## Documentation

| Document | Contents |
|---|---|
| [ARCHITECTURE.md](ARCHITECTURE.md) | Components, data flow, ER diagram, storage layout |
| [DEVELOPMENT.md](DEVELOPMENT.md) | Toolchain, commands, migrations, conventions |
| [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md) | Phases, acceptance results, continuation checklist |
| [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md) | Limitations of 0.1.0 |
| [SECURITY.md](SECURITY.md) / [THREAT_MODEL.md](THREAT_MODEL.md) / [docs/SECURITY_ASSESSMENT.md](docs/SECURITY_ASSESSMENT.md) | Security policy, threat model, assessment summary |
| [PRIVACY.md](PRIVACY.md) | What is stored and where; network behaviour |
| [docs/USER_GUIDE.md](docs/USER_GUIDE.md) | Using each module |
| [docs/RELEASE_CHECKLIST.md](docs/RELEASE_CHECKLIST.md) | Local release checklist |
| [docs/THIRD_PARTY_LICENSES.md](docs/THIRD_PARTY_LICENSES.md) | Dependency license inventory |
| [CONTRIBUTING.md](CONTRIBUTING.md) / [CHANGELOG.md](CHANGELOG.md) | Contributing, changes |

## License

MIT © 2026 Raj Kumar Sah. See [LICENSE](LICENSE). Developer: Raj Kumar Sah, https://github.com/Gen-z-code
