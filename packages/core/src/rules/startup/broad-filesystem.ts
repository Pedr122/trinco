import { redactSecrets } from "../../evidence/redact.js";

import type { AuditInput, Finding, Rule } from "../../types.js";
import { makeFinding } from "../../types.js";

const rule: Rule = {
  meta: {
    id: "TRINCO005",
    name: { en: "Broad filesystem access", "pt-BR": "Acesso amplo ao sistema de arquivos" },
    description: {
      en: "The server is granted the filesystem root, the whole home directory, or a similarly broad path, far beyond what a single-purpose tool needs.",
      "pt-BR":
        "O servidor recebe a raiz do sistema de arquivos, todo o diret\u00f3rio home ou caminho igualmente amplo, muito al\u00e9m do que uma ferramenta de prop\u00f3sito \u00fanico precisa.",
    },
    category: "startup",
    severity: "medium",
    confidence: "medium",
    remediation: {
      en: "Grant only the specific project directory the server needs.",
      "pt-BR":
        "Conceda apenas o diret\u00f3rio espec\u00edfico do projeto de que o servidor precisa.",
    },
    references: [
      "https://modelcontextprotocol.io/docs/draft/tutorials/security/local-server-security",
      "https://owasp.org/projects/mcp-top-10",
    ],
    version: 1,
  },
  check(input: AuditInput): Finding[] {
    const out: Finding[] = [];
    const BROAD = new Set(["/", "~", "$HOME", "%USERPROFILE%", "C:\\", "C:/"]);
    for (const s of input.servers) {
      for (const arg of s.args) {
        const mount = arg.includes(":") ? (arg.split(":")[0] ?? "") : arg;
        if (BROAD.has(arg) || BROAD.has(mount)) {
          out.push(
            makeFinding(
              rule,
              s.name,
              {
                en: `Server "${s.name}" is granted broad filesystem access (${arg})`,
                "pt-BR": `Servidor "${s.name}" recebe acesso amplo ao sistema de arquivos (${arg})`,
              },
              redactSecrets([s.command, ...s.args].join(" ")),
            ),
          );
          break;
        }
      }
    }
    return out;
  },
};

export default rule;
