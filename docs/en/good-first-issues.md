# Good first issues (real work, ready to claim)

Each item is small, isolated, and has an acceptance criterion. Open an issue
claiming one (or just send the PR referencing this file).

1. **Rule: `env` passthrough of the whole environment** — flag configs that
   forward sensitive host variables (`AWS_*`, `GITHUB_TOKEN`, …) wholesale.
   Accept: rule file + benign/malicious fixtures + benchmark green.
2. **Rule: tool name homoglyphs** — flag tool names mixing scripts
   (Latin/Cyrillic) that imitate a trusted tool. Accept: as above.
3. **Fixture: Cursor-style config** with a benign pinned server. Accept:
   fixture + expected.json entry, zero findings.
4. **Fixture: Windsurf / Zed config shapes** in the parser with tests.
   Accept: parser support + tests + fixture.
5. **Translation: rule messages review (pt-BR)** — read the 14 rules'
   Portuguese and fix anything unnatural. Accept: PR with wording fixes.
6. **Docs: lockfile format page** (`docs/en/lockfile.md`) from the code in
   `packages/core/src/integrity/lockfile.ts`, with an example diff.
7. **Rule: `args` containing `--allow-all` / permission-skipping flags** for
   known runtimes. Accept: rule + fixtures.
8. **CLI: `--quiet` flag** (only findings, no header) with a CLI test.
9. **Benchmark: per-category summary** in benchmark output with a test.
10. **Example: pre-commit hook** in `examples/` running `trinco verify`.
