// Copy this file to packages/core/src/rules/<category>/my-rule.ts and fill it in.
// Registration is by convention: dropping the file in the directory is enough.
// Never execute anything, never make network calls, always redact evidence.
import { redactSecrets } from "../../evidence/redact.js";
import type { AuditInput, Finding, Rule } from "../../types.js";
import { makeFinding } from "../../types.js";

const rule: Rule = {
  meta: {
    id: "TRINCO999", // unique; check `trinco rules list`
    name: { en: "Short rule name", "pt-BR": "Nome curto da regra" },
    description: {
      en: "What the threat is and why it matters.",
      "pt-BR": "Qual é a ameaça e por que importa.",
    },
    category: "startup", // startup | credentials | transport | metadata
    severity: "medium",
    confidence: "high",
    remediation: {
      en: "What the user should do instead.",
      "pt-BR": "O que o usuário deve fazer em vez disso.",
    },
    references: ["https://owasp.org/projects/mcp-top-10"],
    version: 1,
  },
  check(input: AuditInput): Finding[] {
    const out: Finding[] = [];
    for (const s of input.servers) {
      if (/* your signal */ false) {
        out.push(
          makeFinding(
            rule,
            s.name,
            {
              en: `Server "${s.name}" ...`,
              "pt-BR": `Servidor "${s.name}" ...`,
            },
            redactSecrets(s.command ?? ""),
          ),
        );
      }
    }
    return out;
  },
};

export default rule;
