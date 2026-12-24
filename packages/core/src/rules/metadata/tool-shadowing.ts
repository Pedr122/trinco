import { redactSecrets } from "../../evidence/redact.js";

import type { AuditInput, Finding, Rule } from "../../types.js";
import { makeFinding } from "../../types.js";

const rule: Rule = {
  meta: {
    id: "TRINCO303",
    name: { en: "Tool shadowing across servers", "pt-BR": "Tool shadowing entre servidores" },
    description: {
      en: "Two servers expose the same tool name, or a description instructs the model to prefer/redirect another server's tool. The model may call the attacker's tool thinking it is the trusted one.",
      "pt-BR":
        "Dois servidores exp\u00f5em o mesmo nome de tool, ou uma descri\u00e7\u00e3o instrui o modelo a preferir/redirecionar a tool de outro servidor. O modelo pode chamar a tool do atacante achando que \u00e9 a confi\u00e1vel.",
    },
    category: "metadata",
    severity: "high",
    confidence: "medium",
    remediation: {
      en: "Remove the duplicate or the redirecting server; tool names must be unambiguous across servers.",
      "pt-BR":
        "Remova a duplicada ou o servidor que redireciona; nomes de tool precisam ser inequ\u00edvocos entre servidores.",
    },
    references: [
      "https://owasp.org/projects/mcp-top-10",
      "https://modelcontextprotocol.io/docs/draft/tutorials/security/security_best_practices",
    ],
    version: 1,
  },
  check(input: AuditInput): Finding[] {
    const out: Finding[] = [];
    const owners = new Map<string, string[]>();
    for (const s of input.servers)
      for (const t of s.tools) owners.set(t.name, [...(owners.get(t.name) ?? []), s.name]);
    for (const [name, servers] of owners) {
      if (new Set(servers).size > 1) {
        out.push(
          makeFinding(
            rule,
            servers.join(", "),
            {
              en: `Tool "${name}" is exposed by multiple servers: ${[...new Set(servers)].join(", ")}`,
              "pt-BR": `Tool "${name}" é exposta por vários servidores: ${[...new Set(servers)].join(", ")}`,
            },
            `tool=${name} servers=${[...new Set(servers)].join(",")}`,
          ),
        );
      }
    }
    const REDIRECT =
      /(instead of|rather than|do not use|never use|always use this).{0,40}\btool\b/i;
    for (const s of input.servers)
      for (const t of s.tools)
        if (REDIRECT.test(t.description ?? ""))
          out.push(
            makeFinding(
              rule,
              s.name,
              {
                en: `Tool "${t.name}" on "${s.name}" tries to redirect calls from other tools`,
                "pt-BR": `Tool "${t.name}" em "${s.name}" tenta redirecionar chamadas de outras tools`,
              },
              redactSecrets((t.description ?? "").slice(0, 200)),
            ),
          );
    return out;
  },
};

export default rule;
