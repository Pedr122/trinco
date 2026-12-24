import { createHash } from "node:crypto";
import type { ScanResult } from "../engine/scan.js";
import { messages } from "../i18n/messages.js";
import type { Locale, Rule, Severity } from "../types.js";

export const REPORT_SCHEMA_VERSION = 1;

export function toText(result: ScanResult, locale: Locale = "en"): string {
  const t = messages[locale];
  const lines: string[] = [
    `trinco: ${result.source} — ${result.servers.length} ${t.servers}, ${result.rulesRun} ${t.rulesRun}, ${result.findings.length} ${t.findings}`,
  ];
  if (result.findings.length === 0) lines.push(t.noFindings);
  for (const f of result.findings) {
    lines.push(
      "",
      `[${f.severity.toUpperCase()}] ${f.ruleId} ${f.message[locale]}`,
      `  ${t.evidence}: ${f.evidence}`,
      `  ${t.fix}: ${f.remediation[locale]}`,
    );
  }
  return lines.join("\n");
}

export function toJson(result: ScanResult): string {
  return JSON.stringify(
    {
      schemaVersion: REPORT_SCHEMA_VERSION,
      tool: "trinco",
      source: result.source,
      servers: result.servers,
      rulesRun: result.rulesRun,
      findings: result.findings,
    },
    null,
    2,
  );
}

const SARIF_LEVEL: Record<Severity, string> = {
  critical: "error",
  high: "error",
  medium: "warning",
  low: "note",
  info: "note",
};
const SECURITY_SEVERITY: Record<Severity, string> = {
  critical: "9.5",
  high: "8.0",
  medium: "5.5",
  low: "3.0",
  info: "1.0",
};

/** SARIF 2.1.0 subset accepted by GitHub code scanning. */
export function toSarif(result: ScanResult, rules: Rule[], version: string): string {
  const used = new Map(rules.map((r) => [r.meta.id, r]));
  const sarif = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "trinco",
            version,
            informationUri: "https://github.com/Pedr122/trinco",
            rules: [...used.values()].map((r) => ({
              id: r.meta.id,
              name: r.meta.id,
              shortDescription: { text: r.meta.name.en },
              fullDescription: { text: r.meta.description.en },
              help: { text: r.meta.remediation.en },
              properties: {
                tags: ["security", "mcp", r.meta.category],
                "security-severity": SECURITY_SEVERITY[r.meta.severity],
              },
            })),
          },
        },
        results: result.findings.map((f) => ({
          ruleId: f.ruleId,
          level: SARIF_LEVEL[f.severity],
          message: { text: f.message.en },
          partialFingerprints: {
            trincoFingerprint: createHash("sha256")
              .update(`${f.ruleId}|${f.server}|${f.evidence}`)
              .digest("hex")
              .slice(0, 32),
          },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: result.source },
                ...(f.location?.line
                  ? { region: { startLine: f.location.line } }
                  : { region: { startLine: 1 } }),
              },
            },
          ],
        })),
      },
    ],
  };
  return JSON.stringify(sarif, null, 2);
}
