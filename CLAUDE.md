# CLAUDE.md — guidance for AI coding assistants

TraceVault is a local-first, offline OSINT & digital investigation desktop app (Tauri 2 + Rust backend, React/TypeScript frontend). Read ARCHITECTURE.md and IMPLEMENTATION_STATUS.md first.

## Hard rules

- **Never push, publish, or create remote repositories** without explicit approval from the maintainer. Keep all work local.
- No network code, telemetry, CDN assets, external lookup APIs, or AI/LLM integrations in the application.
- Never modify or execute evidence files. Vault files are read-only; parsers read bytes only.
- Never fabricate analysis results or show placeholder features as working. Mark assumptions explicitly.
- Never log evidence content or secrets. Passwords: Argon2id hashes only; backup passphrases are never stored.
- Do not widen Tauri capabilities (`src-tauri/capabilities/`) or the CSP in `tauri.conf.json` without a documented reason.
- Fixtures must be synthetic (reserved IP ranges, `.test` domains).

## Commands

```bash
npm run typecheck && npm test && npm run build
cd src-tauri && CARGO_HTTP_CHECK_REVOKE=false cargo test --lib
npm run tauri dev
```

## Conventions

- Backend: domain logic in `core/`, `analysis/`, `parsers/` etc.; thin commands in `commands/` using `state.ctx()`; long work via `run_job`; every mutation writes an audit entry; archived cases are read-only (`cases::ensure_writable`).
- Commands use `rename_all = "snake_case"`, so JS arguments are snake_case. Add each new command to `lib.rs`, `src/services/api.ts`, and `src/types/index.ts`.
- Timestamps: UTC RFC 3339 with milliseconds plus raw value, assumed timezone, and quality flag.
- Frontend: pages under `src/pages`, primitives in `src/components/ui.tsx`, data via `useQuery`/`useAction`, file paths only from `src/services/dialogs.ts`.
- Update IMPLEMENTATION_STATUS.md when completing work.
