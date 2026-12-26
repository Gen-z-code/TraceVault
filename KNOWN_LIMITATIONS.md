# Known limitations — TraceVault 0.1.0

This report covers what TraceVault 0.1.0 does **not** do, or does only partly. It was written from the source code and the acceptance run recorded in [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md). It is updated whenever a limitation is fixed or found.

## Platforms and packaging

- **Windows 11 x86_64 is the only tested platform.** Windows 10 is expected to work because it uses the same WebView2 runtime, but it has not been tested.
- **Linux is only container-tested.** The `.deb`, `.rpm` and AppImage were built in an Ubuntu 22.04 container. All 118 backend tests (including a Unix-only symlink test) and the 21 frontend tests pass there. On a virtual X display, the `.deb` (Ubuntu 22.04), the `.rpm` (Fedora 41) and the AppImage install, launch and render the welcome screen, and the packages uninstall cleanly.
  - **Not tested on Linux:**
    - the acceptance workflow (the driver uses WebView2 DevTools, which is Windows-only)
    - use on a real desktop, Wayland, or HiDPI
    - native file dialogs
    - a network observation
    - the Orca screen reader
  - **Network hardening is Windows-only.** The WebView2 flags that turn off the webview's background services apply on Windows only. WebKitGTK has no equivalent configuration in TraceVault, and its network behaviour on Linux has not been observed.
  - **Unsigned packages.** The `.rpm` is unsigned (dnf reports "skipped OpenPGP checks").
- macOS is not a target.
- Windows installers are **not code-signed**, so SmartScreen will warn on first run.
- The MSI installs per-machine (needs admin) and the NSIS installer installs per-user. Both remember the install folder in `HKCU\Software\tracevault\TraceVault`. The NSIS uninstaller leaves that key behind, and a later MSI install then reuses the old per-user folder instead of `Program Files`.
- If WebView2 is missing (Windows 10 without Edge updates), the NSIS installer downloads the WebView2 bootstrapper. For offline installation, rebuild with `bundle.windows.webviewInstallMode = offlineInstaller`.
- There is no auto-updater, by design: it would need network access.

## Network behaviour of the webview runtime

The TraceVault application code makes no network requests: there is no fetch/XHR/WebSocket in the frontend, no HTTP client in the backend dependency graph, and the CSP allows only IPC. The **Microsoft Edge WebView2 runtime** that renders the UI on Windows is a separate Microsoft component, and during development it was observed opening its own background connections. TraceVault starts WebView2 with flags that disable its known background services (see `additionalBrowserArgs` in `src-tauri/tauri.conf.json` and threat T20 in THREAT_MODEL.md). Measured on the release build: one HTTPS connection to a Microsoft address, opened by the WebView2 runtime itself, remains. The full acceptance workflow passes with outbound traffic blocked by the firewall, so TraceVault does not need that connection (IMPLEMENTATION_STATUS.md, step 20). TraceVault cannot fully control a system component. For strict air-gapped work, block outbound traffic at the OS firewall or work on a disconnected machine.

## Time handling

- Time zones are **UTC/GMT or fixed offsets** (`+05:30`, `-04:00`) only. IANA zone names (`Europe/Berlin`) and daylight-saving transitions are not supported. A log that spans a DST change has to be interpreted by the analyst.
- Syslog-style lines that omit the year (`Mar  2 14:05:09`) get an **assumed year**: the year given at import, otherwise the evidence item's acquisition year, otherwise the current year. The assumption is recorded on the import and in the report, and those timestamps are flagged `approximate` rather than `exact`.
- Embedded timestamps (EXIF, PDF, Office, email `Date:`) are reported as claims made by the file, not verified facts.

## Evidence and hashing

- Evidence is copied into the vault. Very large files take as long as one full read and one full write. There is no "reference in place" mode.
- Supported hash algorithms are SHA-256, SHA-512, SHA-1 and MD5. SHA-1 and MD5 are offered only for matching legacy hash lists and are not used for integrity decisions.
- Disk images (E01, raw/dd, VMDK), file system parsing and file carving are **not supported**. Image files can be stored and hashed but are not analysed.

## Metadata

- The Metadata module parses EXIF from images, document properties from PDF and OOXML (`.docx/.xlsx/.pptx`), and tags and stream properties from common audio/video containers (MP3, MP4/M4A, FLAC, WAV, Ogg/Opus). Other types show file-level properties only and are marked "unsupported".
- EXIF extraction was verified on JPEG. Other image containers depend on the `kamadak-exif` library and are not separately tested.
- Files larger than 512 MiB are not parsed for metadata.

## Security logs

- The supported formats are Linux auth/syslog, Apache/Nginx access logs, a generic firewall format, JSON / JSON Lines, CSV, and **Windows events exported as XML**. Binary `.evtx` files are **not supported**; export them to XML with Event Viewer or `wevtutil` first.
- Detection rules are regular expressions and thresholds over parsed fields. There is no Sigma support and no correlation across separate imports.
- Safety limits: 2,000,000 lines per import and 8,192 characters per line. Longer lines are truncated, and the import is flagged as truncated.

## Network captures

- Only **offline PCAP and PCAPNG** files are read. There is no live capture, by design.
- Decoded link layers: Ethernet (including up to two VLAN tags), raw IPv4/IPv6, Linux cooked capture v1/v2, and BSD loopback. **802.11 and radiotap captures are counted but not decoded.**
- Decoded protocols: IPv4/IPv6, TCP, UDP and ICMP; DNS queries and answers. There is no stream reassembly, no HTTP/TLS payload parsing, no file extraction from traffic, and no decryption.
- Safety limits: 5,000,000 packets, 262,144-byte packets, 5,000 stored conversations, and 20,000 stored DNS records per capture. Analyses that hit a limit are marked truncated.

## Email

- `.eml` (RFC 5322/MIME) files and pasted headers are supported. Outlook `.msg`, mbox and PST are **not supported**.
- SPF, DKIM and DMARC results are shown **as recorded** in `Authentication-Results` headers. TraceVault does not verify them independently, because that would need DNS lookups.
- HTML bodies are not rendered and remote images are never loaded. URLs are listed as inert text.

## Documents

- PDF, OOXML, CSV, JSON and plain text are analysed for text, links, observables and active content (JavaScript, embedded files, macros, external references).
- **There is no OCR.** Scanned PDFs produce little or no text, and the result says so.
- For legacy binary Office files (`.doc/.xls/.ppt`), only macro indicators are reported; text extraction is not supported.
- Detection of active content is heuristic. A clean result does not prove a file is safe.

## Android

- Only artifacts the analyst has already extracted lawfully are analysed: `getprop` output, `pm list packages` / `dumpsys package`, logcat text, bugreport text, and SQLite databases (read-only browser, 200 rows per page).
- TraceVault has no device connection, no ADB integration, no `.ab` backup parsing, no app-specific artifact parsers, and no bypassing of any lock or encryption, by design.

## OSINT, IOC and graph

- OSINT is a structured notebook for research done elsewhere. There are **no live lookups**, by design, and imported findings are not verified by TraceVault.
- IOC matching is exact or normalised string matching against data already in the case (logs, captures, emails, documents). It does not match against external feeds or reputation services.
- STIX 2.1 import accepts `indicator` objects whose pattern is a single equality comparison (for example `[domain-name:value = 'x.test']`). Compound patterns (`AND`/`OR`, `FOLLOWEDBY`, qualifiers) are skipped with a per-object error. Other object types are ignored.
- Graph layout uses the client-side cose algorithm. Graphs with many thousands of nodes will be slow.

## Reports

- The PDF writer is built in and covers text, tables and headings. It does not embed images, screenshots or graph renderings; export the graph PNG separately.
- PDFs use the standard Helvetica font with WinAnsi encoding, so characters outside Latin-1 (for example CJK or Devanagari) are replaced in the PDF. The HTML, Markdown and JSON outputs keep full Unicode.
- The timeline section lists at most 2,000 events; the report says so and points to the CSV export.
- Redaction covers email addresses, IPv4/IPv6 addresses, phone-number patterns, file paths, and analyst-supplied terms. Pattern-based redaction can miss unusual formats, so **review a redacted report before sharing it**.
- Reports record the custody and audit chain head hashes. TraceVault does not claim legal admissibility.

## Backup and restore

- Backups are a full workspace or a single case. There are no incremental backups.
- A backup restores only into an empty folder, as a separate workspace. Merging into an existing workspace is not supported, by design.
- A lost backup passphrase cannot be recovered.

## Accessibility

Details are in docs/ACCESSIBILITY.md.

- Screen readers: tested with NVDA 2026.3.3 on Windows only (docs/ACCESSIBILITY.md). JAWS, Narrator and Orca have not been tested. With NVDA, dialogs are announced twice when they open, and the tab widgets' arrow keys were not confirmed (they are covered by the keyboard audit).
- The relationship graph canvas cannot be operated with the keyboard. Use the "Nodes and relationships (text view)" panel and the Node and Relationship dialogs instead.
- In the virtualised log event list, a focused row that scrolls far out of view loses focus.
- Content does not reflow to 320 px. The window's minimum size is 1100 × 680, and wide data tables scroll horizontally. Zoom was tested up to 200%.
- Generated PDF and HTML reports have not been checked for accessibility (for example, PDF tagging and reading order).

## Application

- One user per workspace, one workspace open at a time. There is no multi-user locking or collaboration.
- The optional application lock protects the UI session only. **It does not encrypt the workspace at rest.** Use OS full-disk encryption (BitLocker/LUKS) for that.
- Search uses SQLite FTS5 tokenisation, which has no stemming for non-English text.
- `freezePrototype` is disabled in the Tauri config because the charting library needs it; see THREAT_MODEL.md T19 for the compensating controls.
- The interface is English-only.
