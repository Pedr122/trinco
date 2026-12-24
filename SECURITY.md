# Security Policy

Trinco is a security tool, so its own security is part of the product.

## Reporting a vulnerability

Please report vulnerabilities privately via GitHub Security Advisories
("Report a vulnerability" on the repository Security tab). Do not open a
public issue for an exploitable flaw. We aim to acknowledge within a few
days and to credit reporters in the release notes unless they prefer
anonymity.

## Scanner safety model

- Default mode makes **zero network calls** and **executes zero configured
  commands**. Configs and metadata are untrusted data.
- Inputs are size- and depth-limited; secrets are redacted in all output.
- Trinco never calls tools exposed by an inspected server.
- A clean scan means "no findings detected by the enabled rules", never
  "this server is safe".

## Supply chain

Releases are published with npm trusted publishing (OIDC) and provenance,
dependencies are audited in CI, and GitHub Actions are pinned. If you find a
look-alike package impersonating Trinco, please report it.
