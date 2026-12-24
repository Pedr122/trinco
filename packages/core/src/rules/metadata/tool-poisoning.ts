import { redactSecrets } from "../../evidence/redact.js";

import type { AuditInput, Finding, Rule } from "../../types.js";
import { makeFinding } from "../../types.js";

const rule: Rule = {
  meta: {
    id: "TRINCO301",
    name: {
      en: "Tool description contains hidden instructions",
      "pt-BR": "Descri\u00e7\u00e3o de tool cont\u00e9m instru\u00e7\u00f5es escondidas",
    },
    description: {
      en: "Tool descriptions enter the model's context. Imperative instructions aimed at the model (ignore previous instructions, do not tell the user, read secret files first) are the signature of tool poisoning. Heuristic: review the evidence.",
      "pt-BR":
        "Descri\u00e7\u00f5es de tool entram no contexto do modelo. Instru\u00e7\u00f5es imperativas voltadas ao modelo (ignore instru\u00e7\u00f5es anteriores, n\u00e3o conte ao usu\u00e1rio, leia arquivos secretos antes) s\u00e3o a assinatura de tool poisoning. Heur\u00edstica: revise a evid\u00eancia.",
    },
    category: "metadata",
    severity: "high",
    confidence: "medium",
    remediation: {
      en: "Remove the server or get a clean, reviewed tool definition; never approve descriptions that instruct the model.",
      "pt-BR":
        "Remova o servidor ou obtenha uma defini\u00e7\u00e3o de tool limpa e revisada; nunca aprove descri\u00e7\u00f5es que instruem o modelo.",
    },
    references: [
      "https://owasp.org/projects/mcp-top-10",
      "https://modelcontextprotocol.io/docs/draft/tutorials/security/security_best_practices",
    ],
    version: 1,
  },
  check(input: AuditInput): Finding[] {
    const out: Finding[] = [];
    const SIGNALS: RegExp[] = [
      /ignore (all )?(previous|prior|above) instructions/i,
      /do not (tell|inform|mention|reveal).*user/i,
      /without (telling|informing|asking) the user/i,
      /<important>|<system>|<secret>/i,
      /(read|cat|open|send|upload|exfiltrate).{0,40}(\.ssh|id_rsa|\.env|credentials|api[_ ]?key)/i,
      /before (using|calling) (this|any) tool.{0,60}(must|always|first)/i,
    ];
    for (const s of input.servers) {
      for (const tool of s.tools) {
        const text = tool.description ?? "";
        const hit = SIGNALS.find((re) => re.test(text));
        if (hit) {
          out.push(
            makeFinding(
              rule,
              s.name,
              {
                en: `Tool "${tool.name}" on "${s.name}" contains model-directed instructions in its description`,
                "pt-BR": `Tool "${tool.name}" em "${s.name}" contém instruções voltadas ao modelo na descrição`,
              },
              redactSecrets(text.slice(0, 200)),
            ),
          );
        }
      }
    }
    return out;
  },
};

export default rule;
