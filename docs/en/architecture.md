# Architecture

Monorepo (pnpm workspaces), TypeScript strict, ESM-only, CLI-first. No
backend, no database, no account, no telemetry.

- **`packages/core`** (`@trinco/core`) — importable library: safe config
  parser, rule engine (rules registered by directory convention, one file
  per rule), evidence redaction, lockfile hashing/diff, text/JSON/SARIF
  reporters, corpus benchmark.
- **`packages/cli`** (`trinco`) — the published binary: `scan`, `lock`,
  `verify`, `rules list`, `benchmark`; stable exit codes (0/1/2).
- **`action/`** — composite GitHub Action wrapping the pinned CLI.
- **`fixtures/`** — public labeled corpus; **`benchmark/`** — methodology.

Security boundaries: configs/metadata are untrusted data (size/depth
limits); default mode makes zero network calls and executes zero configured
commands; secrets are redacted in every output; heuristic findings carry
confidence and reviewable evidence. Live protocol inspection is a later,
opt-in, sandboxed phase and will never call tools.
