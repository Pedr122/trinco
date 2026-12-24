import { fingerprint, isSensitiveKey } from "../../evidence/redact.js";
import type { AuditInput, Finding, Rule } from "../../types.js";
import { makeFinding } from "../../types.js";

const rule: Rule = {
  meta: {
    id: "TRINCO101",
    name: {
      en: "Plaintext secret in config",
      "pt-BR": "Segredo em texto puro na configura\u00e7\u00e3o",
    },
    description: {
      en: "A credential-looking value is stored in plaintext in the config file, where any process, backup, or accidental commit can leak it.",
      "pt-BR":
        "Um valor com cara de credencial est\u00e1 guardado em texto puro no arquivo de configura\u00e7\u00e3o, onde qualquer processo, backup ou commit acidental pode vaz\u00e1-lo.",
    },
    category: "credentials",
    severity: "high",
    confidence: "high",
    remediation: {
      en: "Reference the secret from the environment or a secret manager (e.g. $API_KEY) instead of storing the value.",
      "pt-BR":
        "Referencie o segredo do ambiente ou de um gerenciador de segredos (ex.: $API_KEY) em vez de guardar o valor.",
    },
    references: [
      "https://owasp.org/projects/mcp-top-10",
      "https://modelcontextprotocol.io/docs/draft/tutorials/security/security_best_practices",
    ],
    version: 1,
  },
  check(input: AuditInput): Finding[] {
    const out: Finding[] = [];
    for (const s of input.servers) {
      for (const [key, value] of Object.entries({ ...s.env, ...s.headers })) {
        if (!value || value.includes("${") || value.startsWith("$env:")) continue;
        const knownFormat =
          /^(sk-|ghp_|github_pat_|xox[baprs]-|AKIA[0-9A-Z]{16})/.test(value) ||
          /^Bearer\s+\S{12,}/.test(value);
        if (isSensitiveKey(key) || knownFormat) {
          out.push(
            makeFinding(
              rule,
              s.name,
              {
                en: `Server "${s.name}" stores a plaintext secret in "${key}"`,
                "pt-BR": `Servidor "${s.name}" guarda segredo em texto puro em "${key}"`,
              },
              `${key}=[redacted:${fingerprint(value)}]`,
            ),
          );
        }
      }
    }
    return out;
  },
};

export default rule;
