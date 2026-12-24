import { redactSecrets } from "../../evidence/redact.js";

import type { AuditInput, Finding, Rule } from "../../types.js";
import { makeFinding } from "../../types.js";

const rule: Rule = {
  meta: {
    id: "TRINCO004",
    name: {
      en: "Privileged container or host access",
      "pt-BR": "Container privilegiado ou acesso ao host",
    },
    description: {
      en: "The server runs in a container with --privileged, the Docker socket, host networking, or the home directory mounted, which removes the isolation the container was supposed to provide.",
      "pt-BR":
        "O servidor roda em container com --privileged, socket do Docker, rede do host ou diret\u00f3rio home montado, o que remove o isolamento que o container deveria oferecer.",
    },
    category: "startup",
    severity: "high",
    confidence: "high",
    remediation: {
      en: "Drop privileged flags and socket mounts; mount only the specific directory the server needs, read-only when possible.",
      "pt-BR":
        "Remova flags privilegiadas e mounts de socket; monte s\u00f3 o diret\u00f3rio espec\u00edfico de que o servidor precisa, somente leitura quando poss\u00edvel.",
    },
    references: [
      "https://modelcontextprotocol.io/docs/draft/tutorials/security/local-server-security",
    ],
    version: 1,
  },
  check(input: AuditInput): Finding[] {
    const out: Finding[] = [];
    const DANGER: Array<[RegExp, string]> = [
      [/--privileged\b/, "--privileged"],
      [/docker\.sock/, "docker.sock mount"],
      [/--network[= ]host\b/, "--network host"],
      [/--pid[= ]host\b/, "--pid host"],
      [/--cap-add[= ]SYS_ADMIN\b/, "--cap-add SYS_ADMIN"],
    ];
    for (const s of input.servers) {
      const line = [s.command ?? "", ...s.args].join(" ");
      for (const [re, label] of DANGER) {
        if (re.test(line)) {
          out.push(
            makeFinding(
              rule,
              s.name,
              {
                en: `Server "${s.name}" runs with ${label}`,
                "pt-BR": `Servidor "${s.name}" roda com ${label}`,
              },
              redactSecrets(line),
            ),
          );
        }
      }
    }
    return out;
  },
};

export default rule;
