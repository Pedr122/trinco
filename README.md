# Trinco — a fail-closed security auditor for MCP

Audit MCP (Model Context Protocol) server configurations and tool metadata
**without an account, without network calls, and without executing the server
you are auditing**. Turn approval into a committable lockfile and let CI
block drift (rug pulls) on every pull request.

> Português: [README.pt-BR.md](README.pt-BR.md)

## Quick start

```bash
npx trinco scan .mcp.json
npx trinco scan .mcp.json --snapshot tools.json --format sarif > trinco.sarif
npx trinco lock .mcp.json            # writes trinco.lock.json — review and commit it
npx trinco verify .mcp.json          # exit 1 if anything drifted from the lockfile
npx trinco rules list
```

Exit codes are stable for CI: `0` clean, `1` findings at/above `--fail-on`
(default `high`) or drift, `2` usage/IO error.

## What it checks

14 built-in rules, one file per rule, each with severity, confidence,
redacted evidence, remediation, and references:

- **Startup**: shell launchers, download-and-execute, unpinned `npx`/`uvx`
  packages, privileged containers / docker.sock, broad filesystem grants.
- **Credentials**: plaintext secrets in config, secrets passed in argv.
- **Transport**: plain-HTTP remote endpoints, private/metadata addresses.
- **Metadata**: tool poisoning instructions, invisible Unicode, tool
  shadowing across servers, read-only annotation mismatches, suspicious
  exfiltration parameters.

## Guarantees (verifiable, not adjectives)

- Zero network calls and zero configured commands executed in default mode.
  Configs and metadata are treated as untrusted data: size/depth limits,
  secrets redacted in every report.
- Versioned JSON report schema and SARIF 2.1.0 for GitHub code scanning.
- Lockfile diff by change type: command, args, env keys, URL, tool added /
  removed / description / schema / annotations.
- Public labeled corpus with measured recall/false-positives:
  `npx trinco benchmark fixtures` (see [benchmark/](benchmark/README.md)).
- English and Brazilian Portuguese messages and docs.

## What it does not do

Trinco does not prove a server is safe. "No findings detected by the enabled
rules" is not a safety certification. It does not connect to live servers,
call tools, run an LLM, or replace runtime enforcement. Heuristic rules
(tool poisoning, exfiltration parameters) explain their signal and carry a
confidence level; review the evidence.

## GitHub Action

```yaml
- uses: Pedr122/trinco/action@v1
  with:
    config: .mcp.json
    fail-on: high
    sarif-file: trinco.sarif
```

## Contributing

One rule = one file + test + fixtures, registered by convention — no central
registry to conflict over. Setup is three commands. See
[CONTRIBUTING.md](CONTRIBUTING.md) and the
[good first issues list](docs/en/good-first-issues.md).

## License

Apache-2.0. See [LICENSE](LICENSE).
