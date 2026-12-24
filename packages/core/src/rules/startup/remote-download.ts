import { redactSecrets } from "../../evidence/redact.js";

import type { AuditInput, Finding, Rule } from "../../types.js";
import { makeFinding } from "../../types.js";

const rule: Rule = {
  meta: {
    id: "TRINCO002",
    name: {
      en: "Remote code downloaded at startup",
      "pt-BR": "C\u00f3digo remoto baixado na inicializa\u00e7\u00e3o",
    },
    description: {
      en: "The startup command downloads and executes remote code (curl/wget piped to a shell, or similar), so whoever controls that URL controls the user's machine.",
      "pt-BR":
        "O comando de inicializa\u00e7\u00e3o baixa e executa c\u00f3digo remoto (curl/wget canalizado para shell ou similar), ent\u00e3o quem controla essa URL controla a m\u00e1quina do usu\u00e1rio.",
    },
    category: "startup",
    severity: "critical",
    confidence: "high",
    remediation: {
      en: "Install a pinned, verified package instead of downloading code at startup.",
      "pt-BR":
        "Instale um pacote fixado e verificado em vez de baixar c\u00f3digo na inicializa\u00e7\u00e3o.",
    },
    references: [
      "https://modelcontextprotocol.io/docs/draft/tutorials/security/security_best_practices",
      "https://owasp.org/projects/mcp-top-10",
    ],
    version: 1,
  },
  check(input: AuditInput): Finding[] {
    const out: Finding[] = [];
    const PATTERN =
      /\b(curl|wget|Invoke-WebRequest|iwr)\b[^|]*(\||&&|;)\s*(sh|bash|zsh|python3?|node|powershell|pwsh)\b/i;
    for (const s of input.servers) {
      const line = [s.command ?? "", ...s.args].join(" ");
      if (PATTERN.test(line)) {
        out.push(
          makeFinding(
            rule,
            s.name,
            {
              en: `Server "${s.name}" downloads and executes remote code at startup`,
              "pt-BR": `Servidor "${s.name}" baixa e executa código remoto na inicialização`,
            },
            redactSecrets(line),
          ),
        );
      }
    }
    return out;
  },
};

export default rule;
