import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { Finding } from "./types.js";
import { scan } from "./engine.js";
import { loadLabels, listApps } from "../benchmark/real.js";

/**
 * A small, fully offline Naive Bayes scorer trained on findings YOU labeled (bench --triage → tp/fp).
 * It learns patterns like "env-not-ignored findings under bench/ are noise" or "rls-missing findings in files that
 * browser code queries are real" from structural features only - never the code text. No network, no LLM.
 * It can only lower a finding's trust (to the needs-review tier); it never deletes anything and never touches proven findings.
 */
export interface ClassifierModel {
  version: 1;
  trainedAt: string;
  nTp: number;
  nFp: number;
  tokens: Record<string, { tp: number; fp: number }>;
}

const MIN_EACH = 5, MIN_TOTAL = 30;

export function pathClass(file: string | undefined): string {
  if (!file) return "none";
  if (/(^|\/)(test|tests|__tests__|e2e|fixtures?|bench|benchmarks?|mocks?)\//i.test(file) || /\.(test|spec)\./.test(file)) return "test";
  if (/(^|\/)(infra|k8s|helm|deploy|charts?|terraform|\.github|docker)/i.test(file) || /(^|\/)(docker-compose|compose)[\w.-]*\.ya?ml$/i.test(file)) return "infra";
  if (/\.sql$/.test(file)) return "sql";
  if (/(^|\/)(docs?|examples?|samples?|templates?)\//i.test(file) || /\.md$/.test(file)) return "docs";
  if (/(^|\/)(scripts?|tools?|seed)\//i.test(file)) return "scripts";
  if (/(^|\/)(app\/api|pages\/api|api|routes|server|functions)\//i.test(file)) return "server";
  if (/package(-lock)?\.json$|\.lock$/.test(file)) return "manifest";
  return "app";
}

export function featuresOf(f: Finding): string[] {
  const t = [`check:${f.checkId}`, `sev:${f.severity}`, `conf:${Math.floor(f.confidence * 5)}`, `path:${pathClass(f.locations[0]?.file)}`, `check+path:${f.checkId}|${pathClass(f.locations[0]?.file)}`];
  const ext = /\.[a-z0-9]+$/i.exec(f.locations[0]?.file ?? "")?.[0]; if (ext) t.push(`ext:${ext.toLowerCase()}`);
  const reach = (f.confidenceNotes ?? []).map((n) => /^reachability: ([\w-]+)/.exec(n)?.[1]).find(Boolean); if (reach) t.push(`reach:${reach}`);
  if (f.corroboratedBy?.length) t.push("corroborated");
  if (f.locations.length > 1) t.push("multi-location");
  return t;
}

export function train(samples: Array<{ features: string[]; real: boolean }>): ClassifierModel {
  const m: ClassifierModel = { version: 1, trainedAt: new Date().toISOString(), nTp: 0, nFp: 0, tokens: {} };
  for (const s of samples) {
    if (s.real) m.nTp++; else m.nFp++;
    for (const tok of new Set(s.features)) { const e = (m.tokens[tok] ??= { tp: 0, fp: 0 }); if (s.real) e.tp++; else e.fp++; }
  }
  return m;
}

export const usable = (m: ClassifierModel | undefined): m is ClassifierModel => !!m && m.nTp >= MIN_EACH && m.nFp >= MIN_EACH && m.nTp + m.nFp >= MIN_TOTAL;

/** P(finding is real), Laplace-smoothed Naive Bayes on structural features. */
export function predict(m: ClassifierModel, features: string[]): number {
  let lo = Math.log((m.nTp + 1) / (m.nFp + 1));
  for (const tok of new Set(features)) {
    const e = m.tokens[tok]; if (!e) continue; // unseen feature: no evidence either way
    lo += Math.log(((e.tp + 1) / (m.nTp + 2)) / ((e.fp + 1) / (m.nFp + 2)));
  }
  return 1 / (1 + Math.exp(-lo));
}

export const DEMOTE_BELOW = 0.2;

export function applyClassifier(findings: Finding[], m: ClassifierModel | undefined): number {
  if (!usable(m)) return 0;
  let n = 0;
  for (const f of findings) {
    if (f.proof) continue;
    const p = predict(m, featuresOf(f));
    if (p < DEMOTE_BELOW && f.confidence > 0.45) {
      f.confidence = 0.45;
      (f.confidenceNotes ??= []).push(`learned from your labels: findings like this were real only ~${Math.round(p * 100)}% of the time, so it moved to "needs review" (use --strict to disable)`);
      n++;
    } else if (p > 0.85) (f.confidenceNotes ??= []).push(`learned from your labels: findings like this were real ~${Math.round(p * 100)}% of the time`);
  }
  return n;
}

const homeFile = () => path.join(os.homedir(), ".vibepatch", "classifier.json");
export function loadClassifier(root: string): ClassifierModel | undefined {
  for (const p of [path.join(root, ".vibepatch", "classifier.json"), homeFile()]) {
    try { const j = JSON.parse(fs.readFileSync(p, "utf8")); if (j?.version === 1 && j.tokens) return j; } catch { /* next */ }
  }
  return undefined;
}
export function saveClassifier(m: ClassifierModel, out?: string): string {
  const p = out ? (/\.json$/.test(out) ? out : path.join(out, ".vibepatch", "classifier.json")) : homeFile();
  fs.mkdirSync(path.dirname(p), { recursive: true });
  fs.writeFileSync(p, JSON.stringify(m, null, 2));
  return p;
}

export interface Collected { app: string; features: string[]; real: boolean }
/** Re-scan a labeled corpus (bench --triage format) and collect one sample per tp/fp finding. */
export function collect(dir: string): Collected[] {
  const labels = loadLabels(dir);
  const out: Collected[] = [];
  for (const app of listApps(dir)) {
    const lab = labels.apps[app]; if (!lab) continue;
    for (const f of scan({ root: path.join(dir, app), minSeverity: "low", strict: true }).findings) {
      const v = lab.findings[f.id]?.verdict;
      if (v === "tp" || v === "fp") out.push({ app, features: featuresOf(f), real: v === "tp" });
    }
  }
  return out;
}

/** Leave-one-app-out: how often would the classifier have wrongly demoted a real finding, and how many false ones would it have caught? */
export function crossValidate(samples: Collected[]): { demotedFp: number; demotedTp: number; totalFp: number; totalTp: number; apps: number } {
  const apps = [...new Set(samples.map((s) => s.app))];
  let demotedFp = 0, demotedTp = 0, totalFp = 0, totalTp = 0;
  for (const a of apps) {
    const m = train(samples.filter((s) => s.app !== a));
    for (const s of samples.filter((x) => x.app === a)) {
      if (s.real) totalTp++; else totalFp++;
      if (usable(m) && predict(m, s.features) < DEMOTE_BELOW) { if (s.real) demotedTp++; else demotedFp++; }
    }
  }
  return { demotedFp, demotedTp, totalFp, totalTp, apps: apps.length };
}
