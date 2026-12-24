# Roadmap

- **Phase 0 — Research (done, 2026-12-24):** ecosystem, competitors,
  differentiation, naming (Trinco), architecture, threat model, MVP.
- **Phase 1 — Foundation (this release):** monorepo, core domain, CLI
  skeleton, CI, community docs, Apache-2.0.
- **Phase 2 — Core scanning (MVP, in progress):** config parsing, initial
  rules, evidence, lockfile/verify, text/JSON/SARIF, composite Action,
  corpus + benchmark, i18n EN/pt-BR.
- **Phase 3 — Protocol analysis:** opt-in live inspection in a sandbox,
  dual-era client plus raw JSON-RPC, live metadata, controlled
  transport/OAuth tests. Never calls tools.
- **Phase 4 — Security intelligence:** policy-as-code with expiring
  exceptions, OSV/supply-chain correlation, advanced drift.
- **Phase 5 — Deep GitHub integration:** Marketplace Action, PR
  annotations, baseline comparison in PRs.
- **Phase 6 — Advanced DX (evaluate):** Trinco as an MCP server itself,
  report viewer, plugins. Dashboard only if adoption justifies it.
- **Phase 7 — Public release:** security/docs review, install validation,
  release automation with provenance, community launch.

Out of scope for the MVP: dashboard, gateway/proxy runtime, LLM-based
analysis as the main path, account/cloud/telemetry.
