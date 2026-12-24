import { readdir } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import type { Rule } from "../types.js";

/**
 * Rules are registered by convention: every file under rules/<category>/
 * default-exporting a Rule is loaded. Adding a rule never edits a central
 * registry file, so first-time contributors do not hit merge conflicts.
 */
export async function loadRules(rulesDir?: string): Promise<Rule[]> {
  const base = rulesDir ?? join(dirname(fileURLToPath(import.meta.url)), "..", "rules");
  const files: string[] = [];
  async function walk(dir: string): Promise<void> {
    for (const entry of await readdir(dir, { withFileTypes: true })) {
      const full = join(dir, entry.name);
      if (entry.isDirectory()) await walk(full);
      else if (
        /\.(js|ts|mts)$/.test(entry.name) &&
        !entry.name.endsWith(".test.ts") &&
        !entry.name.endsWith(".d.ts")
      )
        files.push(full);
    }
  }
  await walk(base);
  const rules: Rule[] = [];
  for (const file of files.sort()) {
    const mod = (await import(pathToFileURL(file).href)) as { default?: Rule };
    if (!mod.default?.meta?.id || typeof mod.default.check !== "function") {
      throw new Error(`Rule file ${file} must default-export a Rule`);
    }
    rules.push(mod.default);
  }
  const ids = new Set<string>();
  for (const rule of rules) {
    if (ids.has(rule.meta.id)) throw new Error(`Duplicate rule id ${rule.meta.id}`);
    ids.add(rule.meta.id);
  }
  return rules.sort((a, b) => a.meta.id.localeCompare(b.meta.id));
}
