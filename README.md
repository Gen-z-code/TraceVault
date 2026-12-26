<div align="center">

<img src="assets/brand/logo.svg" alt="TraceVault logo" width="96">

# TraceVault

### OSINT &amp; Digital Investigation Toolkit

**Investigate. Correlate. Preserve.**

A local-first, offline desktop app for authorized investigations: cases, a read-only evidence vault, chain of custody, log, PCAP, email and document analysis, IOCs, a timeline, a relationship graph and reports. All of it runs on your machine.

[![Release](https://img.shields.io/github/v/release/Gen-z-code/TraceVault?include_prereleases&label=release)](https://github.com/Gen-z-code/TraceVault/releases/tag/v0.1.0)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
![Windows 11](https://img.shields.io/badge/Windows%2011-tested-0078D6?logo=windows)
![Linux](https://img.shields.io/badge/Linux-container--tested-FCC624?logo=linux&logoColor=black)
![Tauri 2](https://img.shields.io/badge/Tauri-2-24C8DB?logo=tauri)

[Download](#download) · [Screenshots](#screenshots) · [Modules](#modules) · [Build from source](#development-setup) · [Known limitations](KNOWN_LIMITATIONS.md) · [Security](SECURITY.md)

<br>

<img src="docs/screenshots/02-dashboard.png" alt="TraceVault dashboard with synthetic demo data" width="900">

</div>

## Why TraceVault

| | |
|---|---|
| 🔒 **Offline by design** | No network requests from the app: no cloud, no external lookup APIs, no telemetry, no AI, no CDN. Your data stays in a workspace folder you choose. On Windows, the Microsoft WebView2 runtime that draws the UI opens one connection of its own; see [step 20](IMPLEMENTATION_STATUS.md). |
| 🧾 **Evidence-safe** | Imported files are copied into a content-addressed, read-only vault and hashed in the same pass. Originals are never modified, and parsers never execute content. |
| ⛓️ **Accountable** | Every change goes into a hash-chained audit log, and evidence movements into a separate hash-chained chain of custody. You can verify both chains at any time. |
| 🧪 **Honest about results** | No fabricated findings. The graph has no inferred links: every relationship cites evidence or is marked as a hypothesis. Email authentication results are shown *as recorded* in the headers. |

> TraceVault organises evidence and records your analysis. It does not establish identity or legal admissibility. For example, a matching username is a lead, not proof that two accounts belong to the same person. Use it only for investigations you are authorized to conduct.

## Screenshots

All screenshots are from the real application, taken with **synthetic** demo data (reserved IP ranges, `.test` domains and fictional people).

<table>
<tr>
<td align="center" width="50%"><b>Evidence Vault</b><br><br><img src="docs/screenshots/04-evidence-vault.png" alt="Evidence Vault"></td>
<td align="center" width="50%"><b>Relationship Graph</b><br><br><img src="docs/screenshots/13-graph.png" alt="Relationship Graph"></td>
</tr>
<tr>
<td align="center" width="50%"><b>Unified Timeline</b><br><br><img src="docs/screenshots/12-timeline.png" alt="Unified Timeline"></td>
<td align="center" width="50%"><b>Reports</b><br><br><img src="docs/screenshots/15-reports.png" alt="Reports"></td>
</tr>
</table>

<details>
<summary><b>More screenshots</b></summary>
<br>
<table>
<tr>
<td align="center" width="50%"><b>Case detail</b><br><br><img src="docs/screenshots/03-case-detail.png" alt="Case detail"></td>
<td align="center" width="50%"><b>Chain of Custody</b><br><br><img src="docs/screenshots/14-custody.png" alt="Chain of Custody"></td>
</tr>
<tr>
<td align="center" width="50%"><b>Security Logs</b><br><br><img src="docs/screenshots/09-logs.png" alt="Security Logs"></td>
<td align="center" width="50%"><b>Network Capture (PCAP)</b><br><br><img src="docs/screenshots/10-network.png" alt="Network Capture (PCAP)"></td>
</tr>
<tr>
<td align="center" width="50%"><b>Email &amp; Headers</b><br><br><img src="docs/screenshots/email.png" alt="Email &amp; Headers"></td>
<td align="center" width="50%"><b>IOC Manager</b><br><br><img src="docs/screenshots/11-ioc.png" alt="IOC Manager"></td>
</tr>
<tr>
<td align="center" width="50%"><b>OSINT Workspace</b><br><br><img src="docs/screenshots/08-osint.png" alt="OSINT Workspace"></td>
<td align="center" width="50%"><b>Metadata Analyzer</b><br><br><img src="docs/screenshots/06-metadata.png" alt="Metadata Analyzer"></td>
</tr>
<tr>
<td align="center" width="50%"><b>Document Analyzer</b><br><br><img src="docs/screenshots/documents.png" alt="Document Analyzer"></td>
<td align="center" width="50%"><b>Android Workspace</b><br><br><img src="docs/screenshots/android.png" alt="Android Workspace"></td>
</tr>
<tr>
<td align="center" width="50%"><b>Notes &amp; Research</b><br><br><img src="docs/screenshots/notes.png" alt="Notes &amp; Research"></td>
<td align="center" width="50%"><b>Global Search</b><br><br><img src="docs/screenshots/search.png" alt="Global Search"></td>
</tr>
<tr>
<td align="center" width="50%"><b>Encrypted Backup</b><br><br><img src="docs/screenshots/17-backup.png" alt="Encrypted Backup"></td>
<td align="center" width="50%"><b>Welcome screen</b><br><br><img src="docs/screenshots/01-welcome.png" alt="Welcome screen"></td>
</tr>
</table>
</details>

## Download

**[TraceVault 0.1.0 (pre-release)](https://github.com/Gen-z-code/TraceVault/releases/tag/v0.1.0)**

| Platform | File | Tested |
|---|---|---|
| Windows x64, per user | `TraceVault_0.1.0_x64-setup.exe` | ✅ Install, launch and uninstall on Windows 11 |
| Windows x64, all users | `TraceVault_0.1.0_x64_en-US.msi` | ✅ Install, launch and uninstall on Windows 11 (needs admin) |
| Debian / Ubuntu x64 | `TraceVault_0.1.0_amd64.deb` | ⚠️ Containers only (Ubuntu 22.04) |
| Fedora / RHEL x64 | `TraceVault-0.1.0-1.x86_64.rpm` | ⚠️ Containers only (Fedora 41) |
| Linux x64 | `TraceVault_0.1.0_amd64.AppImage` | ⚠️ Containers only |

> **Unsigned pre-release.** Windows SmartScreen may warn on first run. Check each download against `SHA256SUMS.txt` from the release page. Tested on Windows 11 only; Windows 10 has not been tested. Linux was built and tested only in Docker containers on a virtual display, not on a Linux desktop. [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md) records what was verified, and [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md) the known gaps.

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


## Development setup

Prerequisites (details in [DEVELOPMENT.md](DEVELOPMENT.md)):

- **Node.js 22+.** Tested with 26.x.
- **Rust (stable)**, installed via rustup.
- **Windows:** Visual Studio 2022 Build Tools with the "Desktop development with C++" workload. The WebView2 runtime ships with Windows 11.
- **Linux** (container-tested on Ubuntu 22.04): `libwebkit2gtk-4.1-dev libgtk-3-dev librsvg2-dev build-essential libssl-dev libxdo-dev libayatana-appindicator3-dev`. A reproducible container build is in `scripts/linux-docker-build.sh`.

Install the development dependencies:

```bash
git clone https://github.com/Gen-z-code/TraceVault.git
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
