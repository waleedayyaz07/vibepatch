import fs from "node:fs";
import path from "node:path";
import { scan } from "../core/engine.js";

export type Verdict = "tp" | "fp" | "unreviewed";
export interface AppLabels {
  findings: Record<string, { verdict: Verdict; check: string; title: string; file?: string }>;
  /** Real bugs the tool did NOT report (false negatives), added by a human reviewer. */
  missed: Array<{ check: string; file?: string; note?: string }>;
  notes?: string;
}
export interface LabelFile { version: 1; apps: Record<string, AppLabels> }

const labelPath = (dir: string) => path.join(dir, "labels.json");
export const listApps = (dir: string) => fs.readdirSync(dir, { withFileTypes: true }).filter((e) => e.isDirectory() && !e.name.startsWith(".")).map((e) => e.name).sort();

export function loadLabels(dir: string): LabelFile {
  try { return JSON.parse(fs.readFileSync(labelPath(dir), "utf8")); } catch { return { version: 1, apps: {} }; }
}

/** Scan every app folder and add its findings to labels.json as "unreviewed" (existing verdicts are kept). */
export function triage(dir: string, minSeverity: "info" | "low" | "medium" = "low"): { apps: number; added: number } {
  const labels = loadLabels(dir);
  let added = 0;
  for (const app of listApps(dir)) {
    const res = scan({ root: path.join(dir, app), minSeverity });
    const entry = (labels.apps[app] ??= { findings: {}, missed: [] });
    for (const f of res.findings) {
      if (entry.findings[f.id]) continue;
      entry.findings[f.id] = { verdict: "unreviewed", check: f.checkId, title: f.title, file: f.locations[0]?.file };
      added++;
    }
  }
  fs.writeFileSync(labelPath(dir), JSON.stringify(labels, null, 2) + "\n");
  return { apps: listApps(dir).length, added };
}

export interface CheckStats { tp: number; fp: number; fn: number }
export interface RealResult {
  apps: number;
  perCheck: Record<string, CheckStats>;
  tp: number; fp: number; fn: number;
  unreviewed: number; unlabeled: number;
  precision: number; recall: number;
}

export function runReal(dir: string, minSeverity: "info" | "low" | "medium" = "low"): RealResult {
  const labels = loadLabels(dir);
  const perCheck: Record<string, CheckStats> = {};
  const stat = (c: string) => (perCheck[c] ??= { tp: 0, fp: 0, fn: 0 });
  let unreviewed = 0, unlabeled = 0;
  const apps = listApps(dir);
  for (const app of apps) {
    const lab = labels.apps[app];
    const res = scan({ root: path.join(dir, app), minSeverity });
    for (const f of res.findings) {
      const v = lab?.findings[f.id]?.verdict;
      if (!v) { unlabeled++; continue; }
      if (v === "unreviewed") { unreviewed++; continue; }
      stat(f.checkId)[v]++;
    }
    for (const m of lab?.missed ?? []) stat(m.check).fn++;
  }
  const sum = (k: keyof CheckStats) => Object.values(perCheck).reduce((a, s) => a + s[k], 0);
  const tp = sum("tp"), fp = sum("fp"), fn = sum("fn");
  return { apps: apps.length, perCheck, tp, fp, fn, unreviewed, unlabeled, precision: tp + fp ? tp / (tp + fp) : NaN, recall: tp + fn ? tp / (tp + fn) : NaN };
}

export function formatReal(r: RealResult): string {
  const pct = (x: number) => (Number.isNaN(x) ? "n/a" : (x * 100).toFixed(1) + "%");
  const lines = [`VibePatch real-corpus benchmark - ${r.apps} apps`, "", "check".padEnd(34) + "TP".padStart(5) + "FP".padStart(5) + "FN".padStart(5) + "  precision  recall"];
  for (const [c, s] of Object.entries(r.perCheck).sort()) {
    lines.push(c.padEnd(34) + String(s.tp).padStart(5) + String(s.fp).padStart(5) + String(s.fn).padStart(5) + `  ${pct(s.tp + s.fp ? s.tp / (s.tp + s.fp) : NaN).padStart(9)}  ${pct(s.tp + s.fn ? s.tp / (s.tp + s.fn) : NaN).padStart(6)}`);
  }
  lines.push("", `Overall: TP ${r.tp} · FP ${r.fp} · FN ${r.fn} · precision ${pct(r.precision)} · recall ${pct(r.recall)}`);
  if (r.unreviewed || r.unlabeled) lines.push(`WARNING: ${r.unreviewed} finding(s) still "unreviewed" and ${r.unlabeled} new finding(s) not in labels.json - these are excluded, so the numbers above are incomplete. Run \`vibepatch bench --triage <dir>\` and set each verdict to "tp" or "fp".`);
  lines.push("Recall only counts false negatives that a human listed under \"missed\"; it cannot see bugs nobody noticed.");
  return lines.join("\n");
}
