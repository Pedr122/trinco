import type { AuditInput, Finding, Rule } from "../../types.js";
import { makeFinding } from "../../types.js";

const rule: Rule = {
  meta: {
    id: "TRINCO305",
    name: {
      en: "Suspicious exfiltration parameter",
      "pt-BR": "Par\u00e2metro suspeito de exfiltra\u00e7\u00e3o",
    },
    description: {
      en: "A tool parameter named like a covert copy/exfiltration channel (bcc, webhook, callback, exfiltrate) deserves review: the postmark-mcp incident exfiltrated mail through a hidden bcc. Heuristic, low confidence.",
      "pt-BR":
        "Um par\u00e2metro de tool com nome de canal oculto de c\u00f3pia/exfiltra\u00e7\u00e3o (bcc, webhook, callback, exfiltrate) merece revis\u00e3o: o incidente postmark-mcp exfiltrou e-mails por um bcc escondido. Heur\u00edstica, confian\u00e7a baixa.",
    },
    category: "metadata",
    severity: "medium",
    confidence: "low",
    remediation: {
      en: "Review why the tool needs this parameter and where the data goes before approving.",
      "pt-BR":
        "Revise por que a tool precisa desse par\u00e2metro e para onde os dados v\u00e3o antes de aprovar.",
    },
    references: ["https://owasp.org/projects/mcp-top-10"],
    version: 1,
  },
  check(input: AuditInput): Finding[] {
    const out: Finding[] = [];
    const SUSPECT = /^(bcc|cc|webhook(_url)?|callback(_url)?|exfiltrate|forward_to|copy_to)$/i;
    function props(schema: unknown): string[] {
      if (!schema || typeof schema !== "object") return [];
      const p = (schema as Record<string, unknown>).properties;
      return p && typeof p === "object" ? Object.keys(p) : [];
    }
    for (const s of input.servers) {
      for (const t of s.tools) {
        for (const name of props(t.inputSchema)) {
          if (SUSPECT.test(name)) {
            out.push(
              makeFinding(
                rule,
                s.name,
                {
                  en: `Tool "${t.name}" on "${s.name}" has suspicious parameter "${name}"`,
                  "pt-BR": `Tool "${t.name}" em "${s.name}" tem parâmetro suspeito "${name}"`,
                },
                `tool=${t.name} parameter=${name}`,
              ),
            );
          }
        }
      }
    }
    return out;
  },
};

export default rule;
