export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type Confidence = "high" | "medium" | "low";
export type Locale = "en" | "pt-BR";

export const SEVERITY_ORDER: Record<Severity, number> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

export interface ToolMeta {
  name: string;
  description?: string;
  inputSchema?: unknown;
  annotations?: Record<string, unknown>;
}

export interface ServerEntry {
  name: string;
  command?: string;
  args: string[];
  env: Record<string, string>;
  url?: string;
  headers: Record<string, string>;
  tools: ToolMeta[];
  /** Original definition with secrets redacted, for lockfile hashing. */
  redacted: Record<string, unknown>;
}

export interface AuditInput {
  source: string;
  servers: ServerEntry[];
}

export interface Finding {
  ruleId: string;
  severity: Severity;
  confidence: Confidence;
  server: string;
  message: Record<Locale, string>;
  evidence: string;
  remediation: Record<Locale, string>;
  references: string[];
  location?: { file: string; line?: number };
}

export interface RuleMeta {
  id: string;
  name: Record<Locale, string>;
  description: Record<Locale, string>;
  category: string;
  severity: Severity;
  confidence: Confidence;
  remediation: Record<Locale, string>;
  references: string[];
  version: number;
}

export interface Rule {
  meta: RuleMeta;
  check(input: AuditInput): Finding[];
}

export function makeFinding(
  rule: Rule,
  server: string,
  message: Record<Locale, string>,
  evidence: string,
): Finding {
  return {
    ruleId: rule.meta.id,
    severity: rule.meta.severity,
    confidence: rule.meta.confidence,
    server,
    message,
    evidence,
    remediation: rule.meta.remediation,
    references: rule.meta.references,
  };
}
