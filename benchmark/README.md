# Corpus & benchmark

The corpus in [`../fixtures/`](../fixtures/) is a public, labeled set of MCP
configs and metadata snapshots. `fixtures/expected.json` maps each case to
the rule IDs expected to fire (empty list = benign case).

Run it:

```bash
pnpm build
node packages/cli/dist/index.js benchmark fixtures
```

Output reports true/false positives, false negatives, recall, precision,
per-rule counts, and duration — measured on this corpus only.

## Methodology and honesty rules

- Numbers are only ever published together with the corpus that produced
  them. A small corpus produces small-corpus numbers; we say so.
- The corpus grows by contribution: one labeled fixture is a complete PR
  (see CONTRIBUTING.md). Benign cases matter as much as malicious ones —
  they are what keeps false positives honest.
- CI runs the benchmark on every change and fails on any false negative.
- Known limits: heuristic rules (tool poisoning, exfiltration parameters)
  have a detection ceiling. The benchmark exists to expose it, not hide it.

## Current corpus

18 cases (12 configs, 6 metadata snapshots), 14 rules covered. Measured
2026-12-24 on the initial corpus: recall 1.0, precision 1.0 — on these 18
labeled cases, which is a starting point, not a claim about the wild.
