# Implementation status — TraceVault 0.1.0 (pre-release, 2026-12-26)

Last updated: 2026-12-26. Platform tested: Windows 11 Home 10.0.26300, x86_64, WebView2 159.0.4402.55. **Linux: built and smoke-tested in Docker containers only** (2026-12-26; see below).

"Verified" below means exercised against the running release build, by the automated suites or the acceptance run, as stated. A feature is not marked done because its screen exists.

## Phases

| Phase | Scope (from the development plan) | Status |
|---|---|---|
| 1 | Environment, architecture, threat model, project setup, design system | Done. See ARCHITECTURE.md, THREAT_MODEL.md (T1–T20), and the Tailwind v4 token theme (dark/light). |
| 2 | Migrations, workspaces, cases, navigation | Done. 2 migrations, checksummed in `schema_migrations`; workspace create/open/close; case IDs `TV-YYYY-XXXXXX`; archive/reopen; command palette. |
| 3 | Evidence vault, hashing, integrity, chain of custody | Done. Verified in acceptance steps 4, 5, 7 and 14. |
| 4 | OSINT, metadata, notes, timeline, graph | Done. Verified in steps 6, 8, 12 and 13. Notes are covered by unit tests and screenshots, not an acceptance step. |
| 5 | Logs, IOC, PCAP, email, documents, Android | Done. Verified in steps 9, 10 and 11, plus the email/document/Android screens on the synthetic fixtures. |
| 6 | Reports, search, backup/restore, settings, diagnostics | Done. Verified in steps 15–19. |
| 7 | Hardening, performance, accessibility, testing | Partly done; see [Phase 7 details](#phase-7-details). |
| 8 | Packaging, screenshots, docs, local release prep | Done for Windows: NSIS and MSI installers both install-tested, real screenshots, docs. Linux: `.deb`, `.rpm` and AppImage built, and install/launch tested in containers. |

### Phase 7 details

- **Security hardening (done).**
  - Minimal capabilities and a strict CSP.
  - Parser limits and safe zip extraction.
  - Hash-chained audit and custody logs, with database triggers that block edits.
  - Argon2id and XChaCha20-Poly1305.
  - WebView2 network hardening (T20).
  - `freezePrototype` is disabled; the reason is documented as T19.
- **Performance (basic measures only).** Hashing streams in a single pass, long operations run as background jobs with progress and cancellation, the log event list is virtualized, and result pages are capped. **No benchmarks were run**, so none are claimed.
- **Accessibility: audited against WCAG 2.1 AA on 2026-12-25; see [docs/ACCESSIBILITY.md](docs/ACCESSIBILITY.md).**
  - axe-core on 47 page, theme and dialog states: 420 violating nodes before the fixes, **0 after**.
  - Keyboard checks pass: every Tab stop has a visible focus indicator and a name, there is a skip link, the tab widgets work with arrow keys, table rows work with Enter, and all dialogs trap focus and restore it.
  - Every control is reachable at 200% zoom.
  - Screen reader: NVDA 2026.3.3 pass on the release build (2026-12-25). Twelve problems were found and fixed, and the scenarios were re-run on the final build. **Not done:** JAWS and Narrator. The graph canvas itself is not keyboard-operable; a text view of the same data is provided.
- **Automated tests.**
  - Rust: **117 unit/integration tests** (`cargo test --lib`), covering parsers, hashing, chains and tamper detection, crypto, backup round-trip and tamper rejection, report redaction in every format, migrations, IOC parsing, notes and jobs. The total includes 11 fuzz smoke tests (see Fuzzing below).
  - Fuzzing: 10 parser fuzz targets (`src-tauri/src/fuzz_targets.rs`), with a deterministic mutation smoke run inside `cargo test` and coverage-guided libFuzzer runs via `cargo fuzz` (`src-tauri/fuzz/`). On 2026-12-25, a 20,000-iteration smoke run (about 200k inputs) and a 3-minute ASan libFuzzer run per target (about 1.07 million executions in total) found **no crashes, hangs or sanitizer errors**. These are short runs, not exhaustive fuzzing. See DEVELOPMENT.md.
  - Frontend: **21 tests** (`npm test`), covering formatters, the safe Markdown renderer (no raw HTML, inert links, no images) and the accessibility behaviour of shared UI primitives (dialog focus, tabs, rows, labels, chart summaries).
  - Accessibility audit driver: `scripts/a11y-audit.mjs` (axe-core plus keyboard checks).
  - The end-to-end acceptance driver is `scripts/acceptance-cdp.mjs`.
  - Static analysis: `cargo clippy --all-targets` reports **0 warnings**. `cargo audit` reports **0 vulnerabilities**, after upgrading rusqlite, lopdf, quick-xml, zip and lofty (see SECURITY_ASSESSMENT.md); 2 informational "unmaintained" notices are accepted.
  - No GUI end-to-end test runs automatically in CI; there is no CI.

## Module status

| Module | Status | How it was verified |
|---|---|---|
| Dashboard | Working | Screenshot `02-dashboard.png` with live counts |
| Cases | Working | Acceptance step 3; archive makes a case read-only (unit-tested `ensure_writable`) |
| Evidence Vault | Working | Steps 4, 5 and 7; duplicate refused; vault files read-only |
| Hash | Working | Step 5 (independent re-hash); manifest check/export |
| Metadata | Working: EXIF, PDF, OOXML, audio/video tags | Step 6 |
| OSINT | Working (notebook only, no lookups) | Step 8 |
| Timeline | Working | Step 12 (36 events, CSV export) |
| Graph | Working | Step 13 (unsupported edge rejected) |
| Chain of Custody | Working | Step 14; tamper-detection unit tests |
| Security Logs | Working (no `.evtx`) | Step 9 |
| IOC / STIX 2.1 | Working (single-comparison patterns) | Step 11 |
| PCAP/PCAPNG | Working (no reassembly or 802.11 decoding) | Step 10 |
| Email | Working (`.eml`; auth results as recorded) | Screenshot `email.png`; IOC matches in step 11; parser unit tests |
| Documents | Working (no OCR) | Screenshot `documents.png`; IOC matches in step 11 |
| Android | Working (exported artifacts only) | Screenshot `android.png`; parser unit tests |
| Notes | Working | Screenshot `notes.png`; version and backlink unit tests; safe renderer tests |
| Reports | Working | Steps 15 and 16 |
| Search (FTS5) | Working | Screenshot `search.png` (query "malware") |
| Backup & Restore | Working | Steps 17 and 18 |
| Settings | Working | Screenshot `settings.png`; validation in Rust |
| Diagnostics | Working | Screenshot `diagnostics.png`. Its "Background jobs: warn" lists 2 failed jobs, which are the deliberate negative tests in steps 4 and 17 (duplicate import, wrong passphrase) |

What these modules cannot do is listed in [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md).

## Acceptance results (§14)

**Run:** 2026-12-25, **current release build, after the fuzzing and accessibility changes** (`target/release/tracevault.exe`, `c0e9de91…`), on a fresh workspace root mapped as `T:\` so that screenshots contain no machine paths.

- **Driver:** `scripts/acceptance-cdp.mjs` (`workflow`, then restart, then `persist`) over the local WebView2 DevTools port. It calls the same IPC commands as the UI and passes synthetic fixture paths where the UI would show a native file dialog.
- **Browser flags:** the WebView2 flags shipped in `tauri.conf.json`, including the unreachable proxy and disabled host resolution, plus `--remote-debugging-port`.
- **Raw output:** `docs/acceptance/acceptance-workflow.json` and `acceptance-persist.json`.
- **Screenshots:** all 22 images in `docs/screenshots/` were regenerated during this run, after the accessibility colour changes.
- **Re-run on the final build** (`46761dce…`, after the screen-reader fixes and the installer hook), 2026-12-26: all 19 steps passed again, with the same counts (cases 1, evidence 10, findings 4, indicators 6, timeline 36). That run used a scratch workspace and screenshot folder. The table and screenshots below are from the `T:\` run, because the screen-reader fixes changed no visible layout.
- **Earlier runs:** the same 19 steps also passed on 2026-12-24 (development build), and on 2026-12-25 before and after the dependency upgrades and after the fuzzing changes.
- **Offline run:** the same 19 steps passed with outbound traffic blocked by the firewall; see step 20. That run used the build just before the dependency upgrades. The upgrades changed only parsing and storage libraries, none of which contain network code, and the WebView2 flags did not change.

| # | Criterion | Result | Recorded detail |
|---|---|---|---|
| 1 | Launch TraceVault | **PASS** | TraceVault 0.1.0 on windows x86_64 |
| 2 | Create a local workspace | **PASS** | `T:\demo` |
| 3 | Create an investigation case | **PASS** | TV-2026-B1VD6Z |
| 4 | Import synthetic evidence files | **PASS** | 10 files imported read-only into the vault; duplicate re-import refused |
| 5 | Calculate their hashes | **PASS** | auth.log SHA-256 `bc66b88ba226be9c…` matches an independent re-hash; SHA-256/512/SHA-1/MD5 stored |
| 6 | Extract supported metadata | **PASS** | JPEG: SynthCam TV-1000, 2 timestamps; DOCX author "J. Synthetic" |
| 7 | Verify evidence integrity | **PASS** | 10/10 items re-hashed and match |
| 8 | Add OSINT research findings | **PASS** | 1 manual + 3 imported findings; username caveat shown |
| 9 | Import synthetic security logs | **PASS** | auth.log: linux_auth, 13/13 parsed, 4 findings, assumed year 2024; access.log: apache, 9 parsed, 0 findings |
| 10 | Import a sample authorized network capture | **PASS** | 20 packets, 4 conversations, 4 DNS records, 0 malformed |
| 11 | Create and match local IOCs | **PASS** | 6 indicators (manual, CSV, STIX) → 26 matches (log 16, pcap 6, document 3, email 1); 6 exported as STIX 2.1 |
| 12 | Build an investigation timeline | **PASS** | 36 events across 8 categories; CSV export of 36 rows |
| 13 | Create evidence-backed graph relationships | **PASS** | 18 nodes, 2 evidence-backed edges; an edge with neither evidence nor hypothesis reasoning was rejected |
| 14 | Verify the chain of custody | **PASS** | Custody chain OK (30 events); audit chain OK (46 entries) |
| 15 | Generate a professional PDF report | **PASS** | RPT-8AYQAJA60S9H: 19 sections, 102,369 bytes, stored hash verified |
| 16 | Export a redacted report | **PASS** | PDF and HTML with emails, IPs, phones, file paths and 2 terms redacted; output scanned, none of the redacted values present |
| 17 | Create a backup | **PASS** | Encrypted backup of 15 files, 344,301 bytes; verified; wrong passphrase rejected |
| 18 | Restore the backup into a separate workspace | **PASS** | Restored to `T:\restored`: 1 case, 10 evidence items (all re-verified), 4 findings, custody chain OK; original workspace untouched |
| 19 | Restart the application and verify persistence | **PASS** | After restart: cases 1, evidence 10, findings 4, indicators 6, timeline 36, identical to before; audit chain OK |
| 20 | Runtime functionality works with internet access disabled | **PASS** | Steps 1–19 repeated with outbound traffic from TraceVault and WebView2 blocked by Windows Firewall: all pass, no non-loopback connections. See below |

### Step 20 in detail

**What was verified:**

1. **Static checks.**
   - No `fetch`/XHR/WebSocket/EventSource/sendBeacon in `src/`, and no npm networking libraries.
   - No HTTP client in the Rust dependency graph: `reqwest` and `hyper` appear in `Cargo.lock` only as optional Tauri features that are not enabled.
   - Capabilities: `core:default` plus dialogs only.
   - CSP: `connect-src ipc: http://ipc.localhost`.
2. **Functional check with the webview's network cut off.** Steps 1–19 above all passed while WebView2's network stack was pointed at an unreachable proxy (`127.0.0.1:9`) and all hostname resolution except `localhost` failed. So no UI or backend function depends on the network.
3. **Network observation of the release build.**
   - **Method:** the shipped flags with no overrides, using `scripts/observe-network.ps1`, which samples TCP connections and UDP endpoints of the whole process tree once per second.
   - **Release build, 180 s:**
     - `tracevault.exe` itself opened **no** connections.
     - The earlier DNS-over-HTTPS connections from the WebView2 network service (to 8.8.8.8 and 8.8.4.4) were **eliminated** by the hardening flags.
     - **One** HTTPS connection remained, opened by the **WebView2 runtime's browser process** to a Microsoft address (`40.104.66.50:443`). The address varied between runs (40.100.x, 40.104.x, 52.98.x).
   - **Installed copy (via the NSIS installer), 60 s:** the same single browser-process connection (`52.98.123.178:443`).
   - **Interpretation:** this connection bypasses Chromium's proxy and resolver settings, so it is made by a Microsoft runtime component and not by Chromium's network stack. TraceVault sends no data over it.
   - **Attempts that did not remove it:** disabling identity/SSO and variations features.
   - **Not identified:** the hostname. That would need an admin-level packet capture.

4. **Offline run with outbound traffic blocked (2026-12-25, approved by the maintainer).**
   - **Setup:** temporary Windows Firewall outbound **block** rules for `msedgewebview2.exe` (WebView2 159.0.4402.55, every app that uses it) and the release `tracevault.exe`. The firewall was enabled on all profiles.
   - **Result:** the acceptance driver ran steps 1–18, restarted the app, and ran step 19. **All 19 steps passed.**
   - **Network:** observed during the run (200 s, 121 samples, 9 processes): **no non-loopback TCP connections and no UDP endpoints.**
   - **Cleanup:** the rules were removed afterwards.
   - **Raw output:** `docs/acceptance/offline/` (workflow, persist and network-observation JSON).

**Conclusion:**

- All TraceVault functionality works with no internet access.
- The WebView2 runtime's own connection (item 3) is not needed for anything.
- The "Offline · local only" claim holds for the application.
- On a connected machine, the WebView2 runtime may still contact Microsoft on its own. Users who need zero traffic should keep an outbound firewall rule like the one used here; see KNOWN_LIMITATIONS.md.

## Build artifacts (local, not published)

| Artifact | Size | SHA-256 | Tested |
|---|---|---|---|
| `src-tauri/target/release/tracevault.exe` | 21,430,784 B | `46761dce6b4c4cc3371367acd963ec5b741b2651dc333ab6f62f3020ee889694` | Yes: acceptance steps 1–19 on 2026-12-26, all passed. A 180 s network observation (75 samples, 8 processes) during a second workflow run on this build showed one non-loopback connection: the WebView2 **browser** process (not `tracevault.exe`) to a Microsoft address on 443, the known runtime connection (T20). There was no UDP and no DNS. The axe audit (0 violations) and the NVDA scenarios ran on the build before, which had the same frontend; only the installer configuration changed since. |
| `bundle/nsis/TraceVault_0.1.0_x64-setup.exe` | 5,977,232 B | `e22f8551d3bdc7b6c244ce22aa5deed5754c10c5e4f524139c9f0ddd9dcc591a` | Yes (current build). The uninstaller now also removes its install-folder registry value (see installer notes). Silent per-user install (exit 0) → app launched, window responsive → silent uninstall (exit 0) removed the program and its registry entry and kept user workspaces and config |
| `bundle/msi/TraceVault_0.1.0_x64_en-US.msi` | 8,515,584 B | `c81a05a4188671bb7cca8e368e98fc9befb88a1ef19b786035d39f7349c98ad7` | Yes (current build, 2026-12-26), with admin approval, run straight after an NSIS install and uninstall. Silent `msiexec /i /qn` (exit 0) installed to `C:\Program Files\TraceVault` → app launched by a normal (non-elevated) user, window responsive → `msiexec /x /qn` (exit 0) removed the program folder, shortcuts and uninstall entry and kept user config |
| Linux `TraceVault_0.1.0_amd64.deb` | 7,923,332 B | `77ff11347c41867436b391a790af19e93e7240805b2fb49b9280b88890f6fad4` | Container only. In clean Ubuntu 22.04: `apt install` pulled its dependencies (`libwebkit2gtk-4.1-0`, `libgtk-3-0`) → `/usr/bin/tracevault` launched on Xvfb and rendered the welcome screen → `dpkg -r trace-vault` removed the binary, the `.desktop` file and `/usr/lib/TraceVault` |
| Linux `TraceVault-0.1.0-1.x86_64.rpm` | 7,928,417 B | `bb96d08f9c9ed69a50e737a790fa7946b819b0d39088c1d0b7966528501ac136` | Container only. In clean Fedora 41: `dnf install` (unsigned: OpenPGP check skipped) → launched on Xvfb, window mapped, welcome screen rendered → `rpm -e trace-vault` removed all installed paths |
| Linux `TraceVault_0.1.0_amd64.AppImage` | 85,785,080 B | `7c65a10e5dcb5d40c73ed3394c0a6694ba862156df470a5323aaa4f2c1c79d4b` | Container only. Launched on Xvfb in the Ubuntu 22.04 build container (`APPIMAGE_EXTRACT_AND_RUN=1`, no FUSE) and rendered the welcome screen |

Installer notes:

- These artifacts were last rebuilt on 2026-12-26 for the NSIS uninstall hook, after the NVDA screen-reader fixes of 2026-12-25. Earlier the same day they were rebuilt for the accessibility changes and the dev-mode proxy fix, which added `localhost:1420` to the WebView2 proxy bypass list (see THREAT_MODEL.md T20). The installed `tracevault.exe` has a different hash from `target/release/tracevault.exe` because the Tauri bundler patches the bundle type into the binary it packages.
- **NSIS → MSI fix (2026-12-26).** The Tauri NSIS installer stores its install folder in `HKCU\Software\tracevault\TraceVault` and left that value behind on uninstall. The MSI reads the same key, so an MSI installed after an NSIS install and uninstall went into the old per-user folder (`%LOCALAPPDATA%\TraceVault`) instead of Program Files. This was found in testing. `src-tauri/windows/hooks.nsh` now removes the NSIS value on uninstall, and the MSI's own `InstallDir` value is left alone. Verified: after NSIS uninstall the key is gone, and the MSI installs to Program Files.
- The installers are unsigned (`Get-AuthenticodeSignature`: NotSigned).
- Earlier (2026-12-25) the same NSIS-then-MSI order sent the MSI to the per-user folder, and the leftover key was deleted by hand. The uninstall hook above now removes it. The MSI uninstaller removes its own `InstallDir` value.

## Synthetic demo workspace

- **Location:** `..\workspaces-v3\demo`, beside this repository. It was created by the final acceptance run and contains synthetic data only.
- **Regenerate it:** README → *Import the synthetic demo data*. The fixtures come from `python scripts/make_fixtures.py`.
- **Earlier runs:** `..\workspaces` (dev-build run, 2026-12-24) and `..\workspaces-v2` (an intermediate release-build run) are redundant and can be deleted.

## Continuation checklist

Work completed in this session does **not** need repeating. Open items, in priority order:

1. [x] ~~Step 20 full offline run~~: done 2026-12-25 with a firewall block (PASS).
2. [ ] **Linux, beyond containers.** Done 2026-12-26 in Docker (`scripts/linux-docker-build.sh`): built on Ubuntu 22.04, with 118 backend and 21 frontend tests passing. The `.deb` (Ubuntu 22.04), `.rpm` (Fedora 41) and AppImage install, launch on Xvfb, render, and uninstall cleanly. Artifacts are kept locally in `src-tauri/target/linux-docker/`. Still open: on a real Linux desktop, install and run the acceptance workflow. The driver uses WebView2 DevTools, which is Windows-only, so Linux needs a WebKitGTK-compatible driver or a manual run. Also observe the network with `ss -tunp`.
3. [x] ~~MSI install test~~: done 2026-12-25 (install, launch, uninstall).
4. [x] ~~`cargo clippy` / `cargo audit`~~: done 2026-12-25; 0 warnings and 0 vulnerabilities after upgrades. Re-run both before every release.
4a. [x] ~~Re-test the MSI on the current build~~: done 2026-12-25 (install to Program Files, launch, uninstall).
5. [x] ~~Fuzzing~~: done 2026-12-25. There are 10 targets covering PCAP, email/MIME, logs, ZIP, documents/PDF/OOXML, metadata, Android, IOC/OSINT imports, text formats and backups. No crashes were found. For longer campaigns, run `cargo +nightly fuzz run <target>` for hours per target before a release.
6. [x] ~~Accessibility audit~~: done 2026-12-25. Automated WCAG 2.1 AA checks, keyboard, contrast and zoom all pass after fixes; see docs/ACCESSIBILITY.md. NVDA screen-reader pass done the same day. Still open: JAWS and Narrator.
7. [ ] **Optional features** listed in KNOWN_LIMITATIONS.md: IANA time zones, `.evtx`, `.msg`, OCR, compound STIX patterns, Unicode fonts in PDFs.
8. [ ] **Code signing,** if the maintainer obtains a certificate.
9. [ ] **Publication:** only with the maintainer's explicit approval. Nothing has been pushed, and no remote exists.
