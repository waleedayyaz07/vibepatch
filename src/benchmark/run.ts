import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scan } from "../core/engine.js";
import { sevRank, type Finding } from "../core/types.js";
import { CORPUS, type BenchCase } from "./corpus.js";

export interface CaseResult { name: string; tp: number; fn: number; fp: number; missed: string[]; extra: string[]; safe: boolean }
export interface BenchResult { cases: CaseResult[]; tp: number; fn: number; fp: number; precision: number; recall: number; f1: number; falsePositiveFreeSafeCases: string }

export function materialize(c: BenchCase): string {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "vibepatch-bench-"));
  for (const [p, t] of Object.entries(c.files)) { fs.mkdirSync(path.dirname(path.join(root, p)), { recursive: true }); fs.writeFileSync(path.join(root, p), t); }
  return root;
}

const matches = (f: Finding, e: BenchCase["expect"][number]) => f.checkId.startsWith(e.check) && (!e.file || f.locations.some((l) => l.file === e.file));

export function runBenchmark(corpus: BenchCase[] = CORPUS, minSev: Finding["severity"] = "medium"): BenchResult {
  const cases: CaseResult[] = [];
  for (const c of corpus) {
    const root = materialize(c);
    try {
      const all = scan({ root, minSeverity: "low" }).findings;
      const loud = all.filter((f) => sevRank(f.severity) >= sevRank(minSev));
      const missed = c.expect.filter((e) => !all.some((f) => matches(f, e))).map((e) => `${e.check}${e.file ? "@" + e.file : ""}`);
      const extra = loud.filter((f) => !c.expect.some((e) => matches(f, e))).map((f) => `${f.checkId}: ${f.title}`);
      cases.push({ name: c.name, tp: c.expect.length - missed.length, fn: missed.length, fp: extra.length, missed, extra, safe: !!c.safe });
    } finally { fs.rmSync(root, { recursive: true, force: true }); }
  }
  const tp = cases.reduce((a, c) => a + c.tp, 0), fn = cases.reduce((a, c) => a + c.fn, 0), fp = cases.reduce((a, c) => a + c.fp, 0);
  const precision = tp + fp ? tp / (tp + fp) : 1, recall = tp + fn ? tp / (tp + fn) : 1;
  const safe = cases.filter((c) => c.safe);
  return { cases, tp, fn, fp, precision, recall, f1: precision + recall ? (2 * precision * recall) / (precision + recall) : 0, falsePositiveFreeSafeCases: `${safe.filter((c) => c.fp === 0).length}/${safe.length}` };
}

export function formatBenchmark(r: BenchResult): string {
  const pct = (x: number) => (x * 100).toFixed(1) + "%";
  const lines = [`VibePatch benchmark - ${r.cases.length} cases (self-authored; see disclaimer in src/benchmark/corpus.ts)`, ""];
  for (const c of r.cases) {
    const status = c.fn === 0 && c.fp === 0 ? "PASS" : "FAIL";
    lines.push(`${status}  ${c.name}${c.missed.length ? `\n      missed: ${c.missed.join(", ")}` : ""}${c.extra.length ? `\n      false positives: ${c.extra.join(" | ")}` : ""}`);
  }
  lines.push("", `True positives ${r.tp} · false negatives ${r.fn} · false positives (medium+) ${r.fp}`, `Precision ${pct(r.precision)} · Recall ${pct(r.recall)} · F1 ${pct(r.f1)} · safe cases with zero false positives ${r.falsePositiveFreeSafeCases}`);
  return lines.join("\n");
}
