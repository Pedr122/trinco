import type { AuditInput, Finding, Rule } from "../types.js";
import { SEVERITY_ORDER } from "../types.js";

export interface ScanResult {
  source: string;
  servers: string[];
  findings: Finding[];
  rulesRun: number;
}

/**
 * Run rules over parsed input. Pure and offline: no network, no process
 * execution, no reading beyond what the caller already parsed.
 */
export function scan(input: AuditInput, rules: Rule[]): ScanResult {
  const findings = rules.flatMap((rule) => rule.check(input));
  findings.sort(
    (a, b) =>
      SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity] ||
      a.ruleId.localeCompare(b.ruleId) ||
      a.server.localeCompare(b.server),
  );
  return {
    source: input.source,
    servers: input.servers.map((s) => s.name),
    findings,
    rulesRun: rules.length,
  };
}
