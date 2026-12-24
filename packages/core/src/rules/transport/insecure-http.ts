import { redactSecrets } from "../../evidence/redact.js";

import type { AuditInput, Finding, Rule } from "../../types.js";
import { makeFinding } from "../../types.js";

const rule: Rule = {
  meta: {
    id: "TRINCO201",
    name: {
      en: "Remote MCP server over plain HTTP",
      "pt-BR": "Servidor MCP remoto via HTTP sem TLS",
    },
    description: {
      en: "A remote MCP endpoint uses http://, so tool calls, results, and any bearer token travel in cleartext and can be intercepted or modified.",
      "pt-BR":
        "Um endpoint MCP remoto usa http://, ent\u00e3o chamadas de tool, resultados e qualquer token bearer viajam em texto puro e podem ser interceptados ou modificados.",
    },
    category: "transport",
    severity: "high",
    confidence: "high",
    remediation: {
      en: "Use an https:// endpoint. Plain HTTP is only acceptable for loopback during local development.",
      "pt-BR":
        "Use um endpoint https://. HTTP puro s\u00f3 \u00e9 aceit\u00e1vel em loopback durante desenvolvimento local.",
    },
    references: [
      "https://modelcontextprotocol.io/docs/draft/tutorials/security/security_best_practices",
      "https://owasp.org/projects/mcp-top-10",
    ],
    version: 1,
  },
  check(input: AuditInput): Finding[] {
    const out: Finding[] = [];
    for (const s of input.servers) {
      if (!s.url) continue;
      let url: URL;
      try {
        url = new URL(s.url);
      } catch {
        continue;
      }
      const loopback = ["localhost", "127.0.0.1", "::1"].includes(url.hostname);
      if (url.protocol === "http:" && !loopback) {
        out.push(
          makeFinding(
            rule,
            s.name,
            {
              en: `Server "${s.name}" connects over plain HTTP to ${url.hostname}`,
              "pt-BR": `Servidor "${s.name}" conecta via HTTP sem TLS em ${url.hostname}`,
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
