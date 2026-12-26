# Development

## Prerequisites

| Tool | Tested version | Notes |
|---|---|---|
| Node.js | 26.x | npm ships with it |
| Rust | stable (via rustup), at least 1.97 (`rust-version` in Cargo.toml; built with 1.101) | `x86_64-pc-windows-msvc` on Windows |
| Windows | 10/11 + Visual Studio 2022 Build Tools, "Desktop development with C++" workload | provides the MSVC linker and CRT libraries |
| WebView2 | preinstalled on Windows 11 | |
| Linux | `libwebkit2gtk-4.1-dev`, `libgtk-3-dev`, `librsvg2-dev`, `build-essential`, `libssl-dev`, `libxdo-dev`, `libayatana-appindicator3-dev` | Built and smoke-tested in an Ubuntu 22.04 container (`scripts/linux-docker-build.sh`); not tested on a Linux desktop |

## Commands

```bash
npm install                 # frontend dependencies
npm run tauri dev           # run the desktop app with hot reload
npm run typecheck           # TypeScript (tsc, no emit)
npm test                    # frontend unit tests (vitest)
npm run build               # typecheck + production frontend bundle
npm run tauri build         # release build + installers for the current OS

cd src-tauri
cargo test --lib            # backend unit/integration tests
cargo build
```

### Windows build environment notes

- If cargo fails to fetch crates with a certificate *revocation* error (common behind some TLS-inspecting networks), set `CARGO_HTTP_CHECK_REVOKE=false` for the shell session.
- `src-tauri/.cargo/config.toml` enables `+crt-static` for the MSVC target so the release binary does not depend on the VC++ redistributable.
- `npm test` runs vitest through `scripts/run-vitest.mjs`, which starts it from the correctly cased project path. If a shell starts in `c:\...` while Node resolves `C:\...`, vitest loads two module copies and every suite fails with `Cannot read properties of undefined (reading 'config')`.
- The first `npm run tauri build` downloads the NSIS and WiX toolsets from GitHub into the Tauri cache. This is build tooling only; the app makes no such requests.
- `scripts/license_inventory.py` regenerates `docs/THIRD_PARTY_LICENSES.md`, and `scripts/observe-network.ps1` records the network activity of a running TraceVault process tree. Neither needs admin.
- `scripts/a11y-audit.mjs` runs the accessibility audit (axe-core WCAG 2.1 A/AA rules plus keyboard, focus and dialog checks) against the running dev app; see docs/ACCESSIBILITY.md. Start the app with `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS` set to the `additionalBrowserArgs` value from `tauri.conf.json` plus ` --remote-debugging-port=9222`. That variable *replaces* the configured flags; it does not add to them.
- When adding UI: use the shared primitives (`Modal`, `Tabs`, `Tr`, `Field`, `Button size="icon"` with a `title`), because they carry the keyboard and ARIA behaviour. Give every `Select` without a `Field` an `aria-label`, and wrap charts in `ChartFigure` with a `chartSummary`. Use `Button loading` instead of disabling a button while work runs (it keeps keyboard focus), and use `toast()` for status messages (they are announced to screen readers).
- Icons are generated from `assets/brand/logo.svg`: `npx tauri icon ../assets/brand/logo.svg` (run inside `src-tauri`).

## Project layout

See [ARCHITECTURE.md](ARCHITECTURE.md). Backend modules live in `src-tauri/src/`, the frontend in `src/`.

## Adding a backend command

1. Implement the logic in a domain module (`core/`, `analysis/`, …) as a function taking `&Connection` (and `&Workspace` if it touches files). Write a `#[cfg(test)]` test next to it.
2. Add a thin wrapper in `commands/*.rs`:
   ```rust
   #[tauri::command(async, rename_all = "snake_case")]
   pub fn thing_do(state: S, case_id: String) -> AppResult<Thing> {
       let c = state.ctx()?;           // enforces open workspace + unlocked
       core::thing::run(&c.conn, &c.actor(), &case_id)
   }
   ```
   Long work goes through `run_job(...)` so it reports progress and can be cancelled.
3. Register it in `lib.rs` → `generate_handler![...]`.
4. Add the typed wrapper to `src/services/api.ts` and types to `src/types/index.ts`.

Rules: every mutation appends an audit entry; case-scoped writes call `cases::ensure_writable` (archived cases are read-only); evidence files are never opened for writing; file paths from the frontend are only those returned by native dialogs and are validated server-side.

## Fuzzing the parsers

Every parser that reads evidence bytes has a fuzz target in `src-tauri/src/fuzz_targets.rs`. The targets are pcap, email, logs, zip, documents, metadata, android, ioc_osint, text_formats and backup. A target feeds arbitrary bytes through the same entry point the app uses. It must return `Ok` or `Err` and never panic, hang, or touch memory it should not. Inside a target, the panic containment in `util::contain_panic` is switched off so that a panic counts as a finding instead of being swallowed.

There are two ways to run them.

**1. Smoke fuzzing (stable Rust, runs in `cargo test`).** A deterministic mutation loop with a fixed seed replays every seed file, then runs mutated inputs through each target. The seeds come from `fuzz/corpus/<target>`, `fuzz/regressions/<target>` and `tests/fixtures/synthetic`.

```bash
cd src-tauri
cargo test --lib fuzz_smoke                          # 250 mutations per seed (default)
TV_FUZZ_ITERS=20000 cargo test --release --lib fuzz_smoke   # longer run
```

A failing input is written to `src-tauri/target/fuzz-smoke-failures/`.

**2. Coverage-guided fuzzing (libFuzzer via cargo-fuzz, nightly).**

```bash
rustup toolchain install nightly --profile minimal
cargo install cargo-fuzz
cd src-tauri
cargo +nightly fuzz build                      # all targets; AddressSanitizer is on by default
cargo +nightly fuzz run pcap fuzz/corpus-work/pcap fuzz/corpus/pcap -- -max_total_time=300
```

Windows (MSVC) specifics:

- Keep the default AddressSanitizer. `-s none` fails to link with `unresolved external symbol __start___sancov_cntrs`, because on MSVC those symbols come from the sanitizer runtime.
- At run time the ASan runtime DLL must be on `PATH`. Otherwise the target exits with `0xc0000135`. Add the folder that contains `clang_rt.asan_dynamic-x86_64.dll`, for example `…\VC\Tools\MSVC\<version>\bin\Hostx64\x64`.
- The library is built as `rlib` only. Instrumented `cdylib`/`staticlib` outputs cannot link.

Folders under `src-tauri/fuzz/`:

- `corpus/<target>/` holds the small seed corpus and is committed.
- `corpus-work/` is the growing working corpus. It is git-ignored.
- `artifacts/<target>/` is where libFuzzer writes crashing inputs. It is git-ignored.

When you fix a crash:

1. Copy the input to `fuzz/regressions/<target>/`. The smoke tests then replay it on every `cargo test`.
2. Add a focused unit test next to the parser.

## Database migrations

Migrations are embedded with `include_str!` and applied in order inside a transaction and recorded (with a checksum, so edited migrations are detected) in the `schema_migrations` table. Never edit a released migration — add `000N_description.sql` and append it to the list in `database/mod.rs`.

## Test data

Only synthetic fixtures. Use reserved ranges and names: IPs from `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`; domains under `.test` / `example.*`. Never commit real investigation material.

## Linux build in Docker

`scripts/linux-docker-build.sh` builds and smoke-tests the Linux bundles in a throwaway Ubuntu 22.04 container. Ubuntu 22.04 has the oldest glibc that Tauri 2 targets, so the AppImage also runs on newer distributions. The script:

1. Mounts the source read-only and copies it inside the container, without `node_modules` or `target`. Nothing on the host changes.
2. Runs the typecheck, the frontend tests and the backend tests.
3. Builds the `.deb`, `.rpm` and AppImage.
4. Launches the binary and the AppImage on Xvfb and saves screenshots.

```bash
docker run --rm -v "$PWD:/src:ro" -v "<out-dir>:/out" \
  -v "<ca-bundle.crt>:/ca/bundle.crt:ro" ubuntu:22.04 bash /src/scripts/linux-docker-build.sh
```

Notes:

- **apt uses HTTPS.** On some networks, Docker Desktop's proxy answers plain-HTTP requests with 503. The base image has no CA bundle, so mount any Mozilla CA bundle at `/ca/bundle.crt` for the first `apt-get update`.
- **Disk space.** The build needs about 5 GB inside Docker's disk image. Docker Desktop's disk file does not shrink by itself after the container is removed.
