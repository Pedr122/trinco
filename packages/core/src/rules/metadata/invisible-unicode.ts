import type { AuditInput, Finding, Rule } from "../../types.js";
import { makeFinding } from "../../types.js";

const rule: Rule = {
  meta: {
    id: "TRINCO302",
    name: {
      en: "Invisible Unicode in tool metadata",
      "pt-BR": "Unicode invis\u00edvel em metadados de tool",
    },
    description: {
      en: "Zero-width, bidi-control, or tag characters in a tool name/description can hide instructions from human review while the model still reads them.",
      "pt-BR":
        "Caracteres zero-width, de controle bidi ou de tag em nome/descri\u00e7\u00e3o de tool podem esconder instru\u00e7\u00f5es da revis\u00e3o humana enquanto o modelo continua lendo.",
    },
    category: "metadata",
    severity: "medium",
    confidence: "high",
    remediation: {
      en: "Reject metadata with invisible characters; legitimate tools do not need them.",
      "pt-BR":
        "Rejeite metadados com caracteres invis\u00edveis; tools leg\u00edtimas n\u00e3o precisam deles.",
    },
    references: ["https://owasp.org/projects/mcp-top-10"],
    version: 1,
  },
  check(input: AuditInput): Finding[] {
    const out: Finding[] = [];
    const INVISIBLE = /[\u200B-\u200F\u202A-\u202E\u2060-\u2064\uFEFF\u{E0000}-\u{E007F}]/u;
    for (const s of input.servers) {
      for (const tool of s.tools) {
        if (INVISIBLE.test(tool.name) || INVISIBLE.test(tool.description ?? "")) {
          out.push(
            makeFinding(
              rule,
              s.name,
              {
                en: `Tool "${tool.name}" on "${s.name}" contains invisible Unicode characters`,
                "pt-BR": `Tool "${tool.name}" em "${s.name}" contém caracteres Unicode invisíveis`,
              },
              `tool=${tool.name}`,
            ),
          );
        }
      }
    }
    return out;
  },
};

export default rule;
