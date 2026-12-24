import { redactSecrets } from "../../evidence/redact.js";

import type { AuditInput, Finding, Rule } from "../../types.js";
import { makeFinding } from "../../types.js";

const rule: Rule = {
  meta: {
    id: "TRINCO202",
    name: {
      en: "Endpoint points at private or metadata address",
      "pt-BR": "Endpoint aponta para endere\u00e7o privado ou de metadados",
    },
    description: {
      en: "The configured URL targets a private, link-local, or cloud metadata address, a classic SSRF destination that should never be an MCP server by accident.",
      "pt-BR":
        "A URL configurada aponta para endere\u00e7o privado, link-local ou de metadados de nuvem, destino cl\u00e1ssico de SSRF que nunca deveria ser um servidor MCP por acidente.",
    },
    category: "transport",
    severity: "medium",
    confidence: "medium",
    remediation: {
      en: "Confirm this destination is intentional; MCP servers should not live on metadata or internal-only addresses.",
      "pt-BR":
        "Confirme que esse destino \u00e9 intencional; servidores MCP n\u00e3o deveriam viver em endere\u00e7os de metadados ou apenas internos.",
    },
    references: [
      "https://modelcontextprotocol.io/docs/draft/tutorials/security/security_best_practices",
    ],
    version: 1,
  },
  check(input: AuditInput): Finding[] {
    const out: Finding[] = [];
    function isPrivate(host: string): boolean {
      if (host === "169.254.169.254" || host === "metadata.google.internal") return true;
      const m = /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(host);
      if (!m) return false;
      const [a, b] = [Number(m[1]), Number(m[2])];
      return (
        a === 10 ||
        (a === 172 && b >= 16 && b <= 31) ||
        (a === 192 && b === 168) ||
        (a === 169 && b === 254)
      );
    }
    for (const s of input.servers) {
      if (!s.url) continue;
      let url: URL;
      try {
        url = new URL(s.url);
      } catch {
        continue;
      }
      if (isPrivate(url.hostname)) {
        out.push(
          makeFinding(
            rule,
            s.name,
            {
              en: `Server "${s.name}" points at private/metadata address ${url.hostname}`,
              "pt-BR": `Servidor "${s.name}" aponta para endereço privado/de metadados ${url.hostname}`,
            },
            redactSecrets(s.url),
          ),
        );
      }
    }
    return out;
  },
};

export default rule;
