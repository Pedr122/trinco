#!/usr/bin/env node
import { readFile, writeFile } from "node:fs/promises";
import { basename, join } from "node:path";
import {
  type AuditInput,
  ConfigError,
  type CorpusCase,
  createLockfile,
  type Locale,
  type Lockfile,
  loadRules,
  mergeSnapshot,
  parseConfigText,
  runBenchmark,
  SEVERITY_ORDER,
  type Severity,
  scan,
  toJson,
  toSarif,
  toText,
  verifyLockfile,
} from "@trinco/core";
import { Command } from "commander";

export const VERSION = "0.1.0";
/** Exit codes: 0 = clean, 1 = findings at/above threshold or drift, 2 = usage/IO error. */
export const EXIT = { ok: 0, findings: 1, error: 2 } as const;

async function loadInput(configPath: string, snapshotPath?: string): Promise<AuditInput> {
  const input = parseConfigText(await readFile(configPath, "utf8"), basename(configPath));
  if (!snapshotPath) return input;
  const snapshot = parseConfigText(await readFile(snapshotPath, "utf8"), basename(snapshotPath));
  return mergeSnapshot(input, snapshot);
}

function parseSeverity(value: string): Severity {
  if (value in SEVERITY_ORDER) return value as Severity;
  throw new ConfigError(`Invalid severity "${value}". Use critical|high|medium|low|info.`);
}

function parseLocale(value: string): Locale {
  if (value === "en" || value === "pt-BR") return value;
  throw new ConfigError(`Invalid language "${value}". Use en or pt-BR.`);
}

export function buildProgram(): Command {
  const program = new Command();
  program
    .name("trinco")
    .description(
      "Fail-closed security auditor for MCP. No account, no network, never executes the server it audits.",
    )
    .version(VERSION);

  program
    .command("scan")
    .description("Audit an MCP config (and optional metadata snapshot) without executing anything")
    .argument("<config>", "path to MCP config JSON (mcpServers / servers)")
    .option("--snapshot <path>", "metadata snapshot JSON with tools/prompts/resources")
    .option("--format <format>", "text | json | sarif", "text")
    .option("--fail-on <severity>", "exit 1 at or above this severity", "high")
    .option("--lang <locale>", "en | pt-BR", "en")
    .action(async (config: string, opts) => {
      const rules = await loadRules();
      const result = scan(await loadInput(config, opts.snapshot), rules);
      if (opts.format === "json") console.log(toJson(result));
      else if (opts.format === "sarif") console.log(toSarif(result, rules, VERSION));
      else if (opts.format === "text") console.log(toText(result, parseLocale(opts.lang)));
      else throw new ConfigError(`Invalid format "${opts.format}". Use text|json|sarif.`);
      const threshold = SEVERITY_ORDER[parseSeverity(opts.failOn)];
      process.exitCode = result.findings.some((f) => SEVERITY_ORDER[f.severity] >= threshold)
        ? EXIT.findings
        : EXIT.ok;
    });

  program
    .command("lock")
    .description("Create a committable lockfile approving the current server/tool definitions")
    .argument("<config>", "path to MCP config JSON")
    .option("--snapshot <path>", "metadata snapshot JSON")
    .option("-o, --output <path>", "lockfile path", "trinco.lock.json")
    .action(async (config: string, opts) => {
      const lock = createLockfile(await loadInput(config, opts.snapshot));
      await writeFile(opts.output, `${JSON.stringify(lock, null, 2)}\n`);
      console.log(
        `Wrote ${opts.output} (${lock.servers.length} server(s)). Review it and commit it.`,
      );
    });

  program
    .command("verify")
    .description("Fail if current definitions drift from the approved lockfile")
    .argument("<config>", "path to MCP config JSON")
    .option("--snapshot <path>", "metadata snapshot JSON")
    .option("--lock <path>", "lockfile path", "trinco.lock.json")
    .option("--format <format>", "text | json", "text")
    .action(async (config: string, opts) => {
      const lock = JSON.parse(await readFile(opts.lock, "utf8")) as Lockfile;
      const drift = verifyLockfile(await loadInput(config, opts.snapshot), lock);
      if (opts.format === "json") console.log(JSON.stringify({ drift }, null, 2));
      else if (drift.length === 0)
        console.log("No drift: definitions match the approved lockfile.");
      else for (const d of drift) console.log(`[DRIFT] ${d.kind} ${d.server}: ${d.detail}`);
      process.exitCode = drift.length > 0 ? EXIT.findings : EXIT.ok;
    });

  const rulesCmd = program.command("rules").description("Inspect built-in rules");
  rulesCmd
    .command("list")
    .description("List rules (one file per rule, registered by convention)")
    .option("--lang <locale>", "en | pt-BR", "en")
    .action(async (opts) => {
      const locale = parseLocale(opts.lang);
      for (const rule of await loadRules()) {
        console.log(
          `${rule.meta.id}  [${rule.meta.severity}] ${rule.meta.category}  ${rule.meta.name[locale]}`,
        );
      }
    });

  program
    .command("benchmark")
    .description("Run the labeled corpus and report measured recall / false positives")
    .argument("[dir]", "fixtures directory containing expected.json", "fixtures")
    .action(async (dir: string) => {
      const manifest = JSON.parse(await readFile(join(dir, "expected.json"), "utf8")) as Record<
        string,
        string[]
      >;
      const cases: CorpusCase[] = [];
      for (const [file, expected] of Object.entries(manifest)) {
        const text = await readFile(join(dir, file), "utf8");
        cases.push({ name: file, input: parseConfigText(text, file), expected });
      }
      const result = runBenchmark(cases, await loadRules());
      console.log(JSON.stringify(result, null, 2));
      process.exitCode = result.falseNegatives > 0 ? EXIT.findings : EXIT.ok;
    });

  return program;
}

const isMain = process.argv[1]?.endsWith("index.js") || process.argv[1]?.endsWith("trinco");
if (isMain) {
  buildProgram()
    .parseAsync(process.argv)
    .catch((err: unknown) => {
      console.error(`trinco: ${err instanceof Error ? err.message : String(err)}`);
      process.exitCode = EXIT.error;
    });
}
