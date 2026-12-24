# Contributing to Trinco

Contributions are welcome in English or Portuguese. The unit of contribution
is deliberately small: **one rule, one fixture, or one translation** is a
complete, valuable pull request.

## Setup (3 commands)

```bash
git clone https://github.com/Pedr122/trinco.git && cd trinco
corepack enable && pnpm install
pnpm build && pnpm test
```

## Write your first rule (one page)

1. Copy the template:
   `cp docs/en/rule-template.ts packages/core/src/rules/<category>/my-rule.ts`
   Categories: `startup`, `credentials`, `transport`, `metadata`.
2. Fill in the metadata: unique ID (`TRINCO` + number, check
   `npx trinco rules list`), name/description/remediation in **English and
   pt-BR**, severity, confidence, and at least one primary reference.
3. Implement `check(input)`: inspect `input.servers` (command, args, env,
   url, headers, tools). **Never execute anything, never make network
   calls, and redact evidence** with `redactSecrets`.
4. Add fixtures: one malicious and one benign case under `fixtures/`, and
   register the expected rule IDs in `fixtures/expected.json`.
5. Run `pnpm build && pnpm test && pnpm lint`. The corpus benchmark must
   stay at zero false negatives; false positives need justification.

Rules are registered **by convention**: dropping the file in the directory is
enough. There is no central registry file to edit or conflict over.

## Other easy first contributions

- A new labeled fixture (benign or malicious) in `fixtures/`.
- A translation fix in README.pt-BR.md or rule messages.
- A new client config shape in `packages/core/src/config/parse.ts` with tests.
- See [good first issues](docs/en/good-first-issues.md).

## Ground rules

- No fake metrics, no trivial/automated PRs for numbers. Real contributions
  only — that is the whole point of this project.
- Security claims must be honest: a heuristic is labeled heuristic, with a
  confidence level and evidence a human can review.
- Dummy secrets only in tests/fixtures, never real credentials.
- Every bug fix gets a regression test.

## Pull requests

Keep PRs small and focused. Fill in the PR template, make CI green, and
expect a first review within a few days. Contributors are credited in the
changelog.
