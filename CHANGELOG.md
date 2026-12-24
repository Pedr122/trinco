# Changelog

All notable changes to Trinco are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/) and the project uses
semantic versioning. Report/lockfile schema breaks only happen in major
versions.

## [Unreleased]

### Added

- Initial foundation: pnpm monorepo (`@trinco/core` + `trinco` CLI),
  TypeScript strict, Biome, Vitest, GitHub Actions CI.
- Safe MCP config parser (size/depth limits, secret redaction, never
  executes configured commands).
- 14 built-in rules across startup, credentials, transport, and metadata,
  one file per rule, registered by convention, EN + pt-BR messages.
- Lockfile creation and drift verification by change type.
- Text, versioned JSON, and SARIF 2.1.0 reports; stable exit codes.
- Composite GitHub Action.
- Public labeled corpus (18 cases) with reproducible benchmark command.
- English and Brazilian Portuguese documentation.
