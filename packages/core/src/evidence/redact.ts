import { createHash } from "node:crypto";

const SECRET_PATTERNS: RegExp[] = [
  /\b(sk-[A-Za-z0-9_-]{16,})\b/g,
  /\b(ghp_[A-Za-z0-9]{20,})\b/g,
  /\b(github_pat_[A-Za-z0-9_]{20,})\b/g,
  /\b(xox[baprs]-[A-Za-z0-9-]{10,})\b/g,
  /\b(AKIA[0-9A-Z]{16})\b/g,
  /\b(Bearer\s+)[A-Za-z0-9._-]{12,}/g,
];

export function fingerprint(value: string): string {
  return createHash("sha256").update(value).digest("hex").slice(0, 8);
}

/** Redact known secret formats, keeping a short fingerprint for correlation. */
export function redactSecrets(text: string): string {
  let out = text;
  for (const pattern of SECRET_PATTERNS) {
    out = out.replace(pattern, (match, prefix: string) =>
      prefix?.endsWith(" ") && match.startsWith(prefix)
        ? `${prefix}[redacted:${fingerprint(match)}]`
        : `[redacted:${fingerprint(match)}]`,
    );
  }
  return out;
}

const SENSITIVE_KEY = /(api[_-]?key|token|secret|password|passwd|credential|auth|private[_-]?key)/i;

export function isSensitiveKey(key: string): boolean {
  return SENSITIVE_KEY.test(key);
}

/** Deep-redact values under sensitive keys and known secret formats. */
export function redactValue(value: unknown, key = ""): unknown {
  if (typeof value === "string") {
    if (isSensitiveKey(key) && value.length > 0 && !value.startsWith("${")) {
      return `[redacted:${fingerprint(value)}]`;
    }
    return redactSecrets(value);
  }
  if (Array.isArray(value)) return value.map((v) => redactValue(v, key));
  if (value && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = redactValue(v, k);
    }
    return out;
  }
  return value;
}
