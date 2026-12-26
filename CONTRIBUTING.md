# Contributing

Thanks for your interest in TraceVault. Contributions are welcome within the project's principles.

## Principles (non-negotiable)

- **Offline and local.** No network calls, telemetry, CDNs, cloud services, external lookup APIs or AI/LLM integrations.
- **Evidence is sacred.** Never modify, execute or auto-open imported material.
- **No fabrication.** Never present invented, randomized or placeholder results as analysis. If something cannot be determined, say so.
- **Honest UI.** Do not ship UI for features that do not work, and label assumptions (assumed year, timezone, "as recorded" values).
- **Ethical scope.** No surveillance, credential harvesting, live interception, exploitation, lock or encryption bypass, or deanonymization features.

## Workflow

1. Open an issue describing the change before large work.
2. Follow [DEVELOPMENT.md](DEVELOPMENT.md) to set up.
3. Keep changes focused. Add tests: Rust tests next to the code (`cargo test --lib`), frontend tests in `tests/unit/` (`npm test`).
4. Run before submitting:
   ```bash
   npm run build && npm test
   cd src-tauri && cargo test --lib && cargo build
   ```
5. Use synthetic fixtures only (reserved IP ranges, `.test` domains).
6. Describe user-visible changes in `CHANGELOG.md` under *Unreleased*.

## Code style

- Rust: `cargo fmt`; errors via `AppError`; no `unwrap()` on user-controlled data outside tests.
- TypeScript: strict mode; components use the primitives in `src/components/ui.tsx`; all backend access via `src/services/api.ts`.

## Security issues

Report privately — see [SECURITY.md](SECURITY.md).
