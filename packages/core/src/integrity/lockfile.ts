import { createHash } from "node:crypto";
import { redactValue } from "../evidence/redact.js";
import type { AuditInput, ServerEntry } from "../types.js";

export const LOCKFILE_VERSION = 1;

export interface LockedTool {
  name: string;
  descriptionHash: string;
  schemaHash: string;
  annotationsHash: string;
}

export interface LockedServer {
  name: string;
  command?: string;
  argsHash: string;
  envKeys: string[];
  url?: string;
  definitionHash: string;
  tools: LockedTool[];
}

export interface Lockfile {
  lockfileVersion: number;
  generatedBy: string;
  servers: LockedServer[];
}

export type DriftKind =
  | "server-added"
  | "server-removed"
  | "command-changed"
  | "args-changed"
  | "env-keys-changed"
  | "url-changed"
  | "tool-added"
  | "tool-removed"
  | "tool-description-changed"
  | "tool-schema-changed"
  | "tool-annotations-changed"
  | "definition-changed";

export interface Drift {
  kind: DriftKind;
  server: string;
  tool?: string;
  detail: string;
}

export function canonical(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value) ?? "null";
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => a.localeCompare(b));
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonical(v)}`).join(",")}}`;
}

export function hashOf(value: unknown): string {
  return createHash("sha256")
    .update(canonical(redactValue(value)))
    .digest("hex");
}

function lockServer(s: ServerEntry): LockedServer {
  const locked: LockedServer = {
    name: s.name,
    argsHash: hashOf(s.args),
    envKeys: Object.keys(s.env).sort(),
    definitionHash: hashOf(s.redacted),
    tools: s.tools
      .map((t) => ({
        name: t.name,
        descriptionHash: hashOf(t.description ?? ""),
        schemaHash: hashOf(t.inputSchema ?? null),
        annotationsHash: hashOf(t.annotations ?? null),
      }))
      .sort((a, b) => a.name.localeCompare(b.name)),
  };
  if (s.command) locked.command = s.command;
  if (s.url) locked.url = s.url;
  return locked;
}

export function createLockfile(input: AuditInput): Lockfile {
  return {
    lockfileVersion: LOCKFILE_VERSION,
    generatedBy: "trinco",
    servers: input.servers.map(lockServer).sort((a, b) => a.name.localeCompare(b.name)),
  };
}

/** Compare current input against an approved lockfile, drift by change type. */
export function verifyLockfile(input: AuditInput, lock: Lockfile): Drift[] {
  if (lock.lockfileVersion !== LOCKFILE_VERSION) {
    throw new Error(`Unsupported lockfile version ${lock.lockfileVersion}`);
  }
  const current = createLockfile(input);
  const drift: Drift[] = [];
  const lockedByName = new Map(lock.servers.map((s) => [s.name, s]));
  const currentByName = new Map(current.servers.map((s) => [s.name, s]));

  for (const s of current.servers) {
    if (!lockedByName.has(s.name))
      drift.push({ kind: "server-added", server: s.name, detail: `new server "${s.name}"` });
  }
  for (const s of lock.servers) {
    const cur = currentByName.get(s.name);
    if (!cur) {
      drift.push({ kind: "server-removed", server: s.name, detail: `server "${s.name}" removed` });
      continue;
    }
    if (s.command !== cur.command)
      drift.push({
        kind: "command-changed",
        server: s.name,
        detail: `${s.command} -> ${cur.command}`,
      });
    if (s.argsHash !== cur.argsHash)
      drift.push({ kind: "args-changed", server: s.name, detail: "startup arguments changed" });
    if (s.envKeys.join(",") !== cur.envKeys.join(","))
      drift.push({
        kind: "env-keys-changed",
        server: s.name,
        detail: `${s.envKeys.join(",")} -> ${cur.envKeys.join(",")}`,
      });
    if (s.url !== cur.url)
      drift.push({ kind: "url-changed", server: s.name, detail: `${s.url} -> ${cur.url}` });

    const lockedTools = new Map(s.tools.map((t) => [t.name, t]));
    const currentTools = new Map(cur.tools.map((t) => [t.name, t]));
    for (const t of cur.tools)
      if (!lockedTools.has(t.name))
        drift.push({
          kind: "tool-added",
          server: s.name,
          tool: t.name,
          detail: `new tool "${t.name}"`,
        });
    for (const t of s.tools) {
      const ct = currentTools.get(t.name);
      if (!ct) {
        drift.push({
          kind: "tool-removed",
          server: s.name,
          tool: t.name,
          detail: `tool "${t.name}" removed`,
        });
        continue;
      }
      if (t.descriptionHash !== ct.descriptionHash)
        drift.push({
          kind: "tool-description-changed",
          server: s.name,
          tool: t.name,
          detail: `description of "${t.name}" changed`,
        });
      if (t.schemaHash !== ct.schemaHash)
        drift.push({
          kind: "tool-schema-changed",
          server: s.name,
          tool: t.name,
          detail: `input schema of "${t.name}" changed`,
        });
      if (t.annotationsHash !== ct.annotationsHash)
        drift.push({
          kind: "tool-annotations-changed",
          server: s.name,
          tool: t.name,
          detail: `annotations of "${t.name}" changed`,
        });
    }
    if (s.definitionHash !== cur.definitionHash && !drift.some((d) => d.server === s.name)) {
      drift.push({
        kind: "definition-changed",
        server: s.name,
        detail: "server definition changed",
      });
    }
  }
  return drift;
}
