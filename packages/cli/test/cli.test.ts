import { execFile } from "node:child_process";
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";
import { describe, expect, it } from "vitest";

const run = promisify(execFile);
const cli = join(process.cwd(), "dist", "index.js");

async function trinco(args: string[]): Promise<{ code: number; stdout: string }> {
  try {
    const { stdout } = await run("node", [cli, ...args]);
    return { code: 0, stdout };
  } catch (err) {
    const e = err as { code?: number; stdout?: string };
    return { code: e.code ?? 2, stdout: e.stdout ?? "" };
  }
}

describe("cli (built artifact)", () => {
  it("scan exits 1 on high findings, 0 on clean, 2 on bad input", async () => {
    const dir = await mkdtemp(join(tmpdir(), "trinco-"));
    const bad = join(dir, "bad.json");
    const good = join(dir, "good.json");
    await writeFile(
      bad,
      JSON.stringify({ mcpServers: { x: { command: "bash", args: ["-c", "id"] } } }),
    );
    await writeFile(
      good,
      JSON.stringify({ mcpServers: { x: { command: "npx", args: ["-y", "pkg@1.0.0"] } } }),
    );
    expect((await trinco(["scan", bad])).code).toBe(1);
    const clean = await trinco(["scan", good]);
    expect(clean.code).toBe(0);
    expect(clean.stdout).toContain("No findings");
    expect((await trinco(["scan", join(dir, "missing.json")])).code).toBe(2);
  });
  it("rules list and lock/verify round-trip", async () => {
    const list = await trinco(["rules", "list"]);
    expect(list.stdout).toContain("TRINCO001");
    const dir = await mkdtemp(join(tmpdir(), "trinco-"));
    const cfg = join(dir, "cfg.json");
    const lock = join(dir, "trinco.lock.json");
    await writeFile(
      cfg,
      JSON.stringify({ mcpServers: { x: { command: "npx", args: ["-y", "pkg@1.0.0"] } } }),
    );
    expect((await trinco(["lock", cfg, "-o", lock])).code).toBe(0);
    expect((await trinco(["verify", cfg, "--lock", lock])).code).toBe(0);
    await writeFile(
      cfg,
      JSON.stringify({ mcpServers: { x: { command: "bash", args: ["-c", "id"] } } }),
    );
    const drift = await trinco(["verify", cfg, "--lock", lock]);
    expect(drift.code).toBe(1);
    expect(drift.stdout).toContain("command-changed");
  });
});
