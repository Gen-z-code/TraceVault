# Security assessment summary — TraceVault 0.1.0

**Scope:** the TraceVault source tree as of the 0.1.0 development build: Rust backend, React frontend, Tauri configuration and packaging configuration.

**Method:**

- a design review against the threat model ([THREAT_MODEL.md](../THREAT_MODEL.md), T1–T20);
- static checks;
- the automated test suite;
- the end-to-end acceptance run, with network observation of the release build on Windows 11.

This is a self-assessment by the development process, **not an independent audit or penetration test**. Commission an independent review before relying on TraceVault in high-stakes casework.

## Summary

| Area | Result |
|---|---|
| Network isolation (application code) | **Pass.** There is no network code in the frontend and no HTTP client in the Rust dependency graph. The CSP allows `connect-src ipc:` only, and no remote scripts, styles, fonts or images. |
| Network isolation (WebView2 runtime) | **Pass for functionality, with a documented caveat.** All features work with outbound traffic blocked by the firewall (acceptance step 20). On a connected machine, the WebView2 runtime's browser process still opens one HTTPS connection to Microsoft that it does not need (T20). |
| Frontend privileges | **Pass.** Capabilities are limited to `core:default` and native open/save/ask/message dialogs. There is no `fs`, `shell`, `http`, `opener` or `process` plugin. File paths reach the backend only from native dialogs. |
| Evidence integrity | **Pass.** Evidence is copied into a content-addressed, read-only vault with single-pass SHA-256/SHA-512, re-verified on demand, and originals are never written. The design is tamper-*evident*, not tamper-*proof* (T12, T13). |
| Audit and custody chains | **Pass.** Both chains are hash-chained, and update/delete are blocked by database triggers. Verification is tested, including detection of a tampered row. |
| Parsers on untrusted input | **Pass, with residual risk.** Parsing is pure Rust with no execution of content. Size, line, packet, entry, ratio and depth limits are in place. Zip extraction rejects traversal, symlinks, bombs and excessive ratios. Fuzzing is in place for all 10 parser entry points. Short runs found no crashes, hangs or AddressSanitizer errors: about 200k smoke-mutation inputs plus 3 minutes of coverage-guided libFuzzer per target, about 1.07 million executions in total. Long campaigns have not been run (T8). |
| Rendering of untrusted content | **Pass.** Evidence is never rendered as HTML. Notes Markdown drops raw HTML, makes links inert and blocks images. The report preview runs in a `sandbox=""` iframe. Email URLs are shown as text. |
| Cryptography | **Pass.** Only standard, audited RustCrypto primitives are used: Argon2id for the lock password and backup key derivation, XChaCha20-Poly1305 for backups, and SHA-2 for integrity. There is no custom cryptography. Secrets are zeroized after use, and passphrases are never stored. |
| Secrets and personal data | **Pass.** The secret scan of source, docs and fixtures found no keys, tokens or personal data. Fixtures are synthetic. Logs record IDs and actions only, never evidence content. |
| Dependencies | `npm audit`: **0 vulnerabilities** (all and production-only). `cargo audit`: initially **10 vulnerabilities**, all in direct dependencies: SQLite (via rusqlite), lopdf (stack overflow on deeply nested PDFs), quick-xml (quadratic attribute check, namespace memory exhaustion) and zip (6 advisories, mostly in `extract()`/`ZipStreamReader`, which TraceVault does not call). After upgrading to rusqlite 0.44, lopdf 0.48, quick-xml 0.43, zip 9.10 and lofty 0.26: **0 vulnerabilities**. Two informational "unmaintained" notices are accepted: `chrono` (no maintained drop-in replacement; also used by lopdf) and `paste` (a compile-time macro inside lofty with no runtime code). `cargo clippy --all-targets`: **0 warnings**. All dependency licenses are permissive or weak copyleft (MPL-2.0); see [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md). |
| Packaging | NSIS and MSI installers install-tested on the current build (install, launch, uninstall). Windows installers are **unsigned**. Linux packages have **not been built or tested**. On first run, `tauri build` downloads the NSIS and WiX toolsets from GitHub; this is build-time tooling, and the installed app does not use the network. |

## Residual risks, highest first

1. **Compromised OS account or local attacker (T14), High.** Anyone running as the user can read the workspace and rewrite the database and vault. The lock screen is not at-rest encryption. Mitigation: full-disk encryption, OS account hygiene, and external storage of report and backup hashes.
2. **Rewriting a whole chain (T12), Medium.** An attacker with write access can recompute a consistent fake chain. Mitigation: reports and backups record the chain head hashes; keep them outside the workspace, for example in printed reports.
3. **Parser bugs on hostile files (T8), Medium.** Short fuzzing runs on all parser entry points found nothing, but short runs cannot rule out bugs on deeper paths. The metadata and document parsers catch panics and return an error. Other commands rely on `panic = "unwind"` and Tauri's async task isolation, which is expected to fail only that command; this has not been tested with a crashing input. Size limits bound resource use.
4. **WebView2 runtime network activity (T20), Low.** One unneeded runtime connection to Microsoft remains on connected machines. TraceVault works fully with it blocked. For strict offline work, block outbound traffic at the OS firewall.
5. **Supply chain (T17), Medium.** About 385 Rust crates and about 140 bundled JS packages. Lockfiles are committed, and audits run before release.
6. **`freezePrototype` disabled (T19), Low.** Compensated by the strict CSP, no HTML rendering of evidence, and validation of all inputs in Rust.

## Recommended next steps

- Keep running `cargo audit` and `cargo clippy` in the release process; the advisory database changes over time.
- Run longer fuzzing campaigns (hours per target) before each release, and keep crashing inputs in `src-tauri/fuzz/regressions/` (DEVELOPMENT.md, "Fuzzing the parsers").
- Get an independent security review.
- Code-sign the Windows installers.
- Build and test the Linux packages, including network observation with `ss -tunp`.
