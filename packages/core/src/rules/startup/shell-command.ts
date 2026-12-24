import { redactSecrets } from "../../evidence/redact.js";

import type { AuditInput, Finding, Rule } from "../../types.js";
import { makeFinding } from "../../types.js";

const rule: Rule = {
  meta: {
    id: "TRINCO001",
    name: { en: "Server started through a shell", "pt-BR": "Servidor iniciado via shell" },
    description: {
      en: "The MCP server is launched through a shell interpreter, so any injected argument becomes arbitrary command execution with the user's privileges.",
      "pt-BR":
        "O servidor MCP \u00e9 iniciado por um interpretador de shell, ent\u00e3o qualquer argumento injetado vira execu\u00e7\u00e3o arbitr\u00e1ria de comando com os privil\u00e9gios do usu\u00e1rio.",
    },
    category: "startup",
    severity: "high",
    confidence: "high",
    remediation: {
      en: "Launch the server binary directly with an argument array instead of sh/bash/cmd -c.",
      "pt-BR":
        "Inicie o bin\u00e1rio do servidor diretamente com array de argumentos, sem sh/bash/cmd -c.",
    },
    references: [
      "https://modelcontextprotocol.io/docs/draft/tutorials/security/security_best_practices",
      "https://modelcontextprotocol.io/docs/draft/tutorials/security/local-server-security",
    ],
    version: 1,
  },
  check(input: AuditInput): Finding[] {
    const out: Finding[] = [];
    const SHELLS = new Set([
      "sh",
      "bash",
      "zsh",
      "fish",
      "cmd",
      "cmd.exe",
      "powershell",
      "powershell.exe",
      "pwsh",
    ]);
    for (const s of input.servers) {
      const cmd = (s.command ?? "").split(/[\\/]/).pop()?.toLowerCase() ?? "";
      const shellFlag = s.args.some((a) => a === "-c" || a === "/c" || a === "-Command");
      if (SHELLS.has(cmd) && shellFlag) {
        out.push(
          makeFinding(
            rule,
            s.name,
            {
              en: `Server "${s.name}" is started through a shell (${cmd})`,
              "pt-BR": `Servidor "${s.name}" é iniciado via shell (${cmd})`,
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
