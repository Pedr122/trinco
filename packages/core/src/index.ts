export {
  ConfigError,
  MAX_CONFIG_BYTES,
  MAX_DEPTH,
  mergeSnapshot,
  normalize,
  parseConfigText,
} from "./config/parse.js";
export { type BenchmarkResult, type CorpusCase, runBenchmark } from "./engine/benchmark.js";
export { loadRules } from "./engine/registry.js";
export { type ScanResult, scan } from "./engine/scan.js";
export { fingerprint, isSensitiveKey, redactSecrets, redactValue } from "./evidence/redact.js";
export { messages } from "./i18n/messages.js";
export {
  canonical,
  createLockfile,
  type Drift,
  type DriftKind,
  hashOf,
  LOCKFILE_VERSION,
  type LockedServer,
  type LockedTool,
  type Lockfile,
  verifyLockfile,
} from "./integrity/lockfile.js";
export { REPORT_SCHEMA_VERSION, toJson, toSarif, toText } from "./report/report.js";
export * from "./types.js";
