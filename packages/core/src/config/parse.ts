import { redactValue } from "../evidence/redact.js";
import type { AuditInput, ServerEntry, ToolMeta } from "../types.js";

export const MAX_CONFIG_BYTES = 1_000_000;
export const MAX_DEPTH = 32;

export class ConfigError extends Error {}

function assertDepth(value: unknown, depth: number): void {
  if (depth > MAX_DEPTH) throw new ConfigError(`JSON nesting deeper than ${MAX_DEPTH} levels`);
  if (Array.isArray(value)) for (const v of value) assertDepth(v, depth + 1);
  else if (value && typeof value === "object")
    for (const v of Object.values(value)) assertDepth(v, depth + 1);
}

/**
 * Parse an MCP client config or metadata snapshot. Never executes anything
 * found in the file: commands are data, not instructions.
 */
export function parseConfigText(text: string, source: string): AuditInput {
  if (Buffer.byteLength(text, "utf8") > MAX_CONFIG_BYTES) {
    throw new ConfigError(`Config larger than ${MAX_CONFIG_BYTES} bytes: ${source}`);
  }
  let data: unknown;
  try {
    data = JSON.parse(text);
  } catch (err) {
    throw new ConfigError(`Invalid JSON in ${source}: ${(err as Error).message}`);
  }
  assertDepth(data, 0);
  return normalize(data, source);
}

function asRecord(v: unknown): Record<string, unknown> {
  return v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
}

function asStringRecord(v: unknown): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, val] of Object.entries(asRecord(v))) {
    if (typeof val === "string") out[k] = val;
  }
  return out;
}

function asTools(v: unknown): ToolMeta[] {
  if (!Array.isArray(v)) return [];
  const tools: ToolMeta[] = [];
  for (const raw of v) {
    const t = asRecord(raw);
    if (typeof t.name !== "string") continue;
    const tool: ToolMeta = { name: t.name };
    if (typeof t.description === "string") tool.description = t.description;
    if (t.inputSchema !== undefined) tool.inputSchema = t.inputSchema;
    if (t.annotations && typeof t.annotations === "object")
      tool.annotations = t.annotations as Record<string, unknown>;
    tools.push(tool);
  }
  return tools;
}

function toServer(name: string, raw: unknown): ServerEntry {
  const s = asRecord(raw);
  const entry: ServerEntry = {
    name,
    args: Array.isArray(s.args) ? s.args.filter((a): a is string => typeof a === "string") : [],
    env: asStringRecord(s.env),
    headers: asStringRecord(s.headers),
    tools: asTools(s.tools),
    redacted: redactValue(s) as Record<string, unknown>,
  };
  if (typeof s.command === "string") entry.command = s.command;
  if (typeof s.url === "string") entry.url = s.url;
  return entry;
}

/**
 * Supported shapes (all treated as untrusted data):
 * - { "mcpServers": { name: {...} } }        (Claude Desktop/Code, Cursor, Windsurf…)
 * - { "servers": { name: {...} } }           (VS Code .vscode/mcp.json)
 * - { "mcp": { "servers": { name: {...} } } }
 * - { "tools": [...] }                       (metadata snapshot, single anonymous server)
 * - { "servers": [ { "name": ..., "tools": [...] } ] } (snapshot list)
 */
export function normalize(data: unknown, source: string): AuditInput {
  const root = asRecord(data);
  const candidates = [root.mcpServers, root.servers, asRecord(root.mcp).servers];
  for (const candidate of candidates) {
    if (candidate && typeof candidate === "object" && !Array.isArray(candidate)) {
      const servers = Object.entries(candidate as Record<string, unknown>).map(([name, raw]) =>
        toServer(name, raw),
      );
      return { source, servers };
    }
    if (Array.isArray(candidate)) {
      const servers = candidate.map((raw, i) => {
        const name = asRecord(raw).name;
        return toServer(typeof name === "string" ? name : `server-${i}`, raw);
      });
      return { source, servers };
    }
  }
  if (Array.isArray(root.tools)) {
    return { source, servers: [toServer("(snapshot)", root)] };
  }
  throw new ConfigError(
    `No MCP servers found in ${source}. Expected "mcpServers", "servers", or a tools snapshot.`,
  );
}

/** Merge a metadata snapshot into a config input, matching servers by name. */
export function mergeSnapshot(base: AuditInput, snapshot: AuditInput): AuditInput {
  const servers = base.servers.map((s) => ({ ...s, tools: [...s.tools] }));
  for (const snap of snapshot.servers) {
    const target = servers.find((s) => s.name === snap.name);
    if (target) target.tools.push(...snap.tools);
    else servers.push(snap);
  }
  return { source: base.source, servers };
}
