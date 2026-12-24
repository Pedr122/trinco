import { redactSecrets } from "../../evidence/redact.js";

import type { AuditInput, Finding, Rule } from "../../types.js";
import { makeFinding } from "../../types.js";

const rule: Rule = {
  meta: {
    id: "TRINCO102",
    name: {
      en: "Secret passed as command-line argument",
      "pt-BR": "Segredo passado como argumento de linha de comando",
    },
    description: {
      en: "Secrets in argv are visible to other processes (ps, /proc) and often end up in logs and shell history.",
      "pt-BR":
        "Segredos em argv s\u00e3o vis\u00edveis para outros processos (ps, /proc) e costumam parar em logs e hist\u00f3rico de shell.",
    },
    category: "credentials",
    severity: "high",
    confidence: "medium",
    remediation: {
      en: "Pass secrets through the environment or a config file with restricted permissions, never argv.",
      "pt-BR":
        "Passe segredos pelo ambiente ou por arquivo de configura\u00e7\u00e3o com permiss\u00e3o restrita, nunca por argv.",
    },
    references: ["https://owasp.org/projects/mcp-top-10"],
    version: 1,
  },
  check(input: AuditInput): Finding[] {
    const out: Finding[] = [];
    const FLAG = /^--(api[-_]?key|token|secret|password|auth)=(.+)$/i;
    for (const s of input.servers) {
      s.args.forEach((arg, i) => {
        const m = FLAG.exec(arg);
        const next = s.args[i + 1];
        const flagOnly =
          /^--(api[-_]?key|token|secret|password|auth)$/i.test(arg) &&
          next &&
          !next.startsWith("-") &&
          !next.startsWith("${");
        if ((m?.[2] && !m[2].startsWith("${")) || flagOnly) {
          out.push(
            makeFinding(
              rule,
              s.name,
              {
                en: `Server "${s.name}" receives a secret as a command-line argument`,
                "pt-BR": `Servidor "${s.name}" recebe segredo como argumento de linha de comando`,
              },
              redactSecrets([s.command, ...s.args].join(" ")),
            ),
          );
        }
      });
    }
    return out;
  },
};

export default rule;
