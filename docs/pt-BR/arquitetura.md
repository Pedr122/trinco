# Arquitetura

Monorepo (pnpm workspaces), TypeScript strict, somente ESM, CLI primeiro.
Sem backend, sem banco, sem conta, sem telemetria.

- **`packages/core`** (`@trinco/core`) — biblioteca importável: parser seguro
  de config, motor de regras (regras registradas por convenção de diretório,
  um arquivo por regra), redação de evidência, hash/diff de lockfile,
  relatórios texto/JSON/SARIF, benchmark de corpus.
- **`packages/cli`** (`trinco`) — o binário publicado: `scan`, `lock`,
  `verify`, `rules list`, `benchmark`; códigos de saída estáveis (0/1/2).
- **`action/`** — GitHub Action composite sobre a CLI fixada.
- **`fixtures/`** — corpus público rotulado; **`benchmark/`** — metodologia.

Fronteiras de segurança: configs/metadados são dado não confiável (limites de
tamanho/profundidade); o modo padrão faz zero chamadas de rede e executa zero
comandos da config; segredos são redigidos em toda saída; achados heurísticos
têm confiança e evidência revisável. Inspeção live de protocolo é fase
posterior, opt-in e em sandbox, e nunca chamará tools.
