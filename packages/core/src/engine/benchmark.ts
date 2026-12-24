import type { AuditInput, Rule } from "../types.js";
import { scan } from "./scan.js";

export interface CorpusCase {
  name: string;
  input: AuditInput;
  /** Rule IDs expected to fire on this case. Empty = benign case. */
  expected: string[];
}

export interface BenchmarkResult {
  cases: number;
  truePositives: number;
  falsePositives: number;
  falseNegatives: number;
  recall: number;
  precision: number;
  durationMs: number;
  perRule: Record<string, { tp: number; fp: number; fn: number }>;
}

/**
 * Measure detection on a labeled corpus. Numbers come only from the corpus
 * passed in; publish the corpus with the numbers or do not publish numbers.
 */
export function runBenchmark(cases: CorpusCase[], rules: Rule[]): BenchmarkResult {
  const start = performance.now();
  const perRule: BenchmarkResult["perRule"] = {};
  let tp = 0;
  let fp = 0;
  let fn = 0;
  const bump = (id: string, key: "tp" | "fp" | "fn") => {
    perRule[id] ??= { tp: 0, fp: 0, fn: 0 };
    perRule[id][key]++;
  };
  for (const c of cases) {
    const found = new Set(scan(c.input, rules).findings.map((f) => f.ruleId));
    for (const id of c.expected) {
      if (found.has(id)) {
        tp++;
        bump(id, "tp");
      } else {
        fn++;
        bump(id, "fn");
      }
    }
    for (const id of found) {
      if (!c.expected.includes(id)) {
        fp++;
        bump(id, "fp");
      }
    }
  }
  return {
    cases: cases.length,
    truePositives: tp,
    falsePositives: fp,
    falseNegatives: fn,
    recall: tp + fn === 0 ? 1 : tp / (tp + fn),
    precision: tp + fp === 0 ? 1 : tp / (tp + fp),
    durationMs: Math.round(performance.now() - start),
    perRule,
  };
}
