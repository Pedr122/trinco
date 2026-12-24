import type { Locale } from "../types.js";

export const messages = {
  en: {
    noFindings: "No findings detected by the enabled rules. This is not proof the server is safe.",
    findings: "finding(s)",
    servers: "server(s)",
    rulesRun: "rules run",
    evidence: "evidence",
    fix: "fix",
    drift: "drift detected",
    noDrift: "No drift: current definitions match the approved lockfile.",
  },
  "pt-BR": {
    noFindings:
      "Nenhum achado detectado pelas regras ativadas. Isso não prova que o servidor é seguro.",
    findings: "achado(s)",
    servers: "servidor(es)",
    rulesRun: "regras executadas",
    evidence: "evidência",
    fix: "correção",
    drift: "drift detectado",
    noDrift: "Sem drift: as definições atuais batem com o lockfile aprovado.",
  },
} as const satisfies Record<Locale, Record<string, string>>;
