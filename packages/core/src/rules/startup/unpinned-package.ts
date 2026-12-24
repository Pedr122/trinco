import { redactSecrets } from "../../evidence/redact.js";

import type { AuditInput, Finding, Rule } from "../../types.js";
import { makeFinding } from "../../types.js";

const rule: Rule = {
  meta: {
    id: "TRINCO003",
    name: {
      en: "Unpinned package executed at startup",
      "pt-BR": "Pacote sem vers\u00e3o fixa executado na inicializa\u00e7\u00e3o",
    },
    description: {
      en: "npx/uvx/pipx runs a package without an exact version (or with @latest), so a compromised or impersonated release is executed automatically on next start.",
      "pt-BR":
        "npx/uvx/pipx executa um pacote sem vers\u00e3o exata (ou com @latest), ent\u00e3o uma release comprometida ou impersonada \u00e9 executada automaticamente na pr\u00f3xima inicializa\u00e7\u00e3o.",
    },
    category: "startup",
    severity: "medium",
    confidence: "high",
    remediation: {
      en: "Pin an exact version, e.g. npx -y package@1.2.3, and review updates deliberately.",
      "pt-BR":
        "Fixe uma vers\u00e3o exata, ex.: npx -y pacote@1.2.3, e revise atualiza\u00e7\u00f5es deliberadamente.",
    },
    references: [
      "https://modelcontextprotocol.io/docs/draft/tutorials/security/local-server-security",
      "https://owasp.org/projects/mcp-top-10",
    ],
    version: 1,
  },
  check(input: AuditInput): Finding[] {
    const out: Finding[] = [];
    const RUNNERS = new Set(["npx", "uvx", "pipx", "bunx", "pnpm"]);
    for (const s of input.servers) {
      const cmd = (s.command ?? "").split(/[\\/]/).pop()?.toLowerCase() ?? "";
      if (!RUNNERS.has(cmd)) continue;
      const pkg = s.args.find((a) => !a.startsWith("-") && a !== "dlx" && a !== "run");
      if (!pkg) continue;
      const pinned = /@\d+\.\d+\.\d+/.test(pkg) || /==\d/.test(pkg);
      if (!pinned) {
        out.push(
          makeFinding(
            rule,
            s.name,
            {
              en: `Server "${s.name}" runs unpinned package "${pkg}" via ${cmd}`,
              "pt-BR": `Servidor "${s.name}" executa pacote sem versão fixa "${pkg}" via ${cmd}`,
            },
            redactSecrets([s.command, ...s.args].join(" ")),
          ),
        );
      }
    }
    return out;
  },
};

export default rule;
