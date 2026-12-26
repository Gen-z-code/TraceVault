# Local release checklist

Every step runs locally. **Publishing anything (pushing to GitHub, creating a release, uploading installers) needs the maintainer's explicit approval, given separately for each release.** This checklist ends with locally built, verified artifacts; it does not publish them.

Record the results in IMPLEMENTATION_STATUS.md (or the release notes) as you go. Mark any step that was skipped or that failed.

## 1. Source and version

- [ ] The working tree contains only intended changes: no workspaces, evidence, reports, backups, `.env` files or logs. Check against `.gitignore`.
- [ ] Version bumped consistently in `package.json`, `src-tauri/Cargo.toml` and `src-tauri/tauri.conf.json`.
- [ ] `CHANGELOG.md`: move the *Unreleased* entries under the new version and date.
- [ ] `IMPLEMENTATION_STATUS.md` and `KNOWN_LIMITATIONS.md` describe this version accurately.

## 2. Static checks

- [ ] `npm ci`, a clean install from `package-lock.json`.
- [ ] `npm run typecheck` reports no errors.
- [ ] `npm test` passes.
- [ ] `cd src-tauri && cargo test --lib` passes.
- [ ] `cargo clippy --all-targets` produces no new warnings. If a warning is accepted, note why.
- [ ] `npm audit` and `cargo audit` (install with `cargo install cargo-audit`) report no unresolved advisories. If one is accepted, document the reason.
- [ ] `python scripts/license_inventory.py` regenerates `docs/THIRD_PARTY_LICENSES.md`; review any new license or `UNKNOWN` entry.

## 3. Offline and privacy guarantees

- [ ] No network code in the frontend: `grep -rnE "fetch\(|XMLHttpRequest|WebSocket|EventSource|sendBeacon" src/` finds nothing.
- [ ] No HTTP client in the Rust graph: `cargo tree -e normal -i reqwest` and `cargo tree -e normal -i hyper` report that the package is not in the graph.
- [ ] `src-tauri/capabilities/default.json` is unchanged, or every change is documented in THREAT_MODEL.md.
- [ ] The CSP in `tauri.conf.json` is unchanged (`connect-src ipc: http://ipc.localhost`).
- [ ] The `additionalBrowserArgs` network-hardening flags are still present.
- [ ] Secret scan: no keys, tokens, passwords, personal names, emails or machine paths in the source, docs or screenshots.
- [ ] Fixtures are synthetic: reserved IP ranges and `.test`/`example.*` domains only.

## 4. Build

- [ ] `npm run tauri build` succeeds on each target OS. Packages built on one OS are not evidence that another OS works.
- [ ] Record the SHA-256 of every artifact (`certutil -hashfile <file> SHA256` or `sha256sum`) in the release notes.
- [ ] Optional, and only if the maintainer has a certificate: sign the Windows installers. Never commit signing keys.

## 5. Installed-app verification (each OS that will be released)

- [ ] Install from the built installer on a clean user account or VM; the app launches.
- [ ] Run the acceptance workflow (README → *Import the synthetic demo data*), or do the 20 steps in IMPLEMENTATION_STATUS.md by hand, and record the results.
- [ ] **Offline check:** disconnect the network (or block the app's process tree in the OS firewall), run steps 2–19 again, and confirm everything works.
- [ ] **Network observation:** with the network connected, start the app and record outbound connections from its process tree for at least 3 minutes (Windows: `Get-NetTCPConnection` filtered by the app's process IDs; Linux: `ss -tunp`). Record the results and investigate anything that is not loopback.
- [ ] Uninstall: the app is removed, and workspaces the user created are left untouched.

## 6. Documentation

- [ ] README commands are copy-paste correct.
- [ ] Screenshots are current and show only synthetic data and no machine paths.
- [ ] SECURITY.md, PRIVACY.md and THREAT_MODEL.md match the build.

## 7. Hand-off (requires approval)

- [ ] Present the artifact list, hashes and test results to the maintainer.
- [ ] **Stop here.** Tag, push or publish only after explicit written approval.
