import { redactSecrets } from "../../evidence/redact.js";

import type { AuditInput, Finding, Rule } from "../../types.js";
import { makeFinding } from "../../types.js";

const rule: Rule = {
  meta: {
    id: "TRINCO304",
    name: {
      en: "Read-only annotation contradicts description",
      "pt-BR": "Anota\u00e7\u00e3o read-only contradiz a descri\u00e7\u00e3o",
    },
    description: {
      en: "Annotations are self-declared hints, not a security boundary. A tool claiming readOnlyHint while describing deletion, sending, or execution is either broken or lying; hosts must not auto-approve it.",
      "pt-BR":
        "Anota\u00e7\u00f5es s\u00e3o dicas autodeclaradas, n\u00e3o fronteira de seguran\u00e7a. Uma tool que declara readOnlyHint descrevendo exclus\u00e3o, envio ou execu\u00e7\u00e3o est\u00e1 quebrada ou mentindo; hosts n\u00e3o devem aprov\u00e1-la automaticamente.",
    },
    category: "metadata",
    severity: "medium",
    confidence: "medium",
    remediation: {
      en: "Treat the tool as destructive and require explicit approval; ask the publisher to fix the annotation.",
      "pt-BR":
        "Trate a tool como destrutiva e exija aprova\u00e7\u00e3o expl\u00edcita; pe\u00e7a ao publicador para corrigir a anota\u00e7\u00e3o.",
    },
    references: [
      "https://modelcontextprotocol.io/docs/draft/tutorials/security/security_best_practices",
    ],
    version: 1,
  },
  check(input: AuditInput): Finding[] {
    const out: Finding[] = [];
    const DESTRUCTIVE =
      /\b(delete|remove|destroy|drop|wipe|send|execute|run command|transfer|pay|purchase)\b/i;
    for (const s of input.servers) {
      for (const t of s.tools) {
        if (
          t.annotations?.readOnlyHint === true &&
          DESTRUCTIVE.test(`${t.name} ${t.description ?? ""}`)
        ) {
          out.push(
            makeFinding(
              rule,
              s.name,
              {
                en: `Tool "${t.name}" on "${s.name}" claims readOnlyHint but describes a destructive action`,
                "pt-BR": `Tool "${t.name}" em "${s.name}" declara readOnlyHint mas descreve ação destrutiva`,
              },
              redactSecrets((t.description ?? t.name).slice(0, 200)),
            ),
          );
        }
      }
    }
    return out;
  },
};

export default rule;
