# Trinco — auditor de segurança fail-closed para MCP

Audite configurações de servidores MCP (Model Context Protocol) e metadados de
tools **sem conta, sem chamadas de rede e sem executar o servidor que você
está auditando**. Transforme a aprovação num lockfile commitável e deixe o CI
bloquear drift (rug pull) em todo pull request.

> English: [README.md](README.md)

## Começo rápido

```bash
npx trinco scan .mcp.json --lang pt-BR
npx trinco scan .mcp.json --snapshot tools.json --format sarif > trinco.sarif
npx trinco lock .mcp.json            # gera trinco.lock.json — revise e commite
npx trinco verify .mcp.json          # sai com 1 se algo mudou em relação ao lockfile
npx trinco rules list --lang pt-BR
```

Códigos de saída estáveis para CI: `0` limpo, `1` achados no nível de
`--fail-on` (padrão `high`) ou drift, `2` erro de uso/IO.

## O que ele verifica

14 regras embutidas, uma por arquivo, cada uma com severidade, confiança,
evidência redigida, correção e referências:

- **Inicialização**: launchers via shell, baixar-e-executar, pacotes
  `npx`/`uvx` sem versão fixa, containers privilegiados / docker.sock,
  acesso amplo ao sistema de arquivos.
- **Credenciais**: segredos em texto puro na config, segredos em argv.
- **Transporte**: endpoints remotos em HTTP puro, endereços privados/de
  metadados.
- **Metadados**: instruções de tool poisoning, Unicode invisível, tool
  shadowing entre servidores, anotação read-only contraditória, parâmetros
  suspeitos de exfiltração.

## Garantias (verificáveis, não adjetivos)

- Zero chamadas de rede e zero comandos da config executados no modo padrão.
  Configs e metadados são dado não confiável: limites de tamanho/profundidade,
  segredos redigidos em todo relatório.
- Schema JSON versionado e SARIF 2.1.0 para o GitHub code scanning.
- Diff de lockfile por tipo de mudança: comando, args, chaves de env, URL,
  tool adicionada/removida/descrição/schema/anotações.
- Corpus público rotulado com recall/falso-positivo medidos:
  `npx trinco benchmark fixtures` (ver [benchmark/](benchmark/README.md)).
- Mensagens e docs em inglês e português brasileiro.

## O que ele não faz

O Trinco não prova que um servidor é seguro. "Nenhum achado pelas regras
ativadas" não é certificação de segurança. Ele não conecta em servidores ao
vivo, não chama tools, não roda LLM e não substitui enforcement em runtime.
Regras heurísticas (tool poisoning, parâmetros de exfiltração) explicam o
sinal e têm nível de confiança; revise a evidência.

## GitHub Action

```yaml
- uses: Pedr122/trinco/action@v1
  with:
    config: .mcp.json
    fail-on: high
    sarif-file: trinco.sarif
```

## Contribuindo

Uma regra = um arquivo + teste + fixtures, registrada por convenção — sem
registro central para gerar conflito. Setup em três comandos. Veja
[CONTRIBUTING.md](CONTRIBUTING.md) e a
[lista de good first issues](docs/en/good-first-issues.md).

## Licença

Apache-2.0. Veja [LICENSE](LICENSE).
