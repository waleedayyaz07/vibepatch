import fs from "node:fs";
import path from "node:path";
import type { Finding, Severity } from "./types.js";

/**
 * Local, human-written triage decisions ("memories"): never triage the same finding twice.
 * Stored in .vibepatch/triage.json so they can be committed and reviewed like code. No network, no LLM.
 */
export interface TriageRule {
  /** exact finding id, OR a check id / check-id prefix (e.g. "supabase/security-definer") */
  check?: string;
  id?: string;
  /** optional: only findings whose first location starts with this path ("*" wildcards allowed) */
  file?: string;
  /** optional: only findings whose title contains this text */
  title?: string;
  action: "suppress" | "downgrade";
  reason: string;
  added?: string;
}
export interface TriageFile { version: 1; rules: TriageRule[] }

const file = (root: string) => path.join(root, ".vibepatch", "triage.json");

export function loadTriage(root: string): TriageFile {
  try {
    const j = JSON.parse(fs.readFileSync(file(root), "utf8"));
    if (j && Array.isArray(j.rules)) return { version: 1, rules: j.rules.filter((r: any) => r && typeof r.reason === "string" && (r.check || r.id) && (r.action === "suppress" || r.action === "downgrade")) };
  } catch { /* none */ }
  return { version: 1, rules: [] };
}

export function saveTriage(root: string, t: TriageFile): string {
  fs.mkdirSync(path.dirname(file(root)), { recursive: true });
  fs.writeFileSync(file(root), JSON.stringify(t, null, 2) + "\n");
  return file(root);
}

const globToRe = (g: string) => new RegExp("^" + g.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*"));

export function matchRule(r: TriageRule, f: Finding): boolean {
  if (r.id) { if (!(f.id === r.id || f.id.startsWith(r.id))) return false; }
  else if (r.check && !(f.checkId === r.check || f.checkId.startsWith(r.check.endsWith("/") ? r.check : r.check + "/") )) return false;
  if (r.file && !f.locations.some((l) => globToRe(r.file!).test(l.file))) return false;
  if (r.title && !f.title.toLowerCase().includes(r.title.toLowerCase())) return false;
  return true;
}

const DOWN: Record<Severity, Severity> = { critical: "high", high: "medium", medium: "low", low: "info", info: "info" };

/** Applies rules in place. Returns the findings that were suppressed, each tagged with the reason. */
export function applyTriage(findings: Finding[], t: TriageFile): { kept: Finding[]; filtered: Finding[] } {
  const kept: Finding[] = [], filtered: Finding[] = [];
  for (const f of findings) {
    const r = t.rules.find((x) => matchRule(x, f));
    if (!r) { kept.push(f); continue; }
    if (r.action === "suppress") { f.filteredBy = `triage rule: ${r.reason}`; filtered.push(f); continue; }
    const from = f.severity; f.severity = DOWN[f.severity];
    (f.confidenceNotes ??= []).push(`downgraded ${from}→${f.severity} by your triage rule: ${r.reason}`);
    kept.push(f);
  }
  return { kept, filtered };
}

/** Measured per-check precision (from labeled real apps). Checks that are mostly wrong on real code are demoted, not hidden. */
export interface PrecisionFile { version: 1; minSamples: number; checks: Record<string, { tp: number; fp: number }> }
const pfile = (root: string) => path.join(root, ".vibepatch", "precision.json");
export function loadPrecision(root: string): PrecisionFile | undefined {
  try { const j = JSON.parse(fs.readFileSync(pfile(root), "utf8")); if (j && j.checks) return j; } catch { /* none */ }
  return undefined;
}
export function savePrecision(root: string, perCheck: Record<string, { tp: number; fp: number }>, minSamples = 8): string {
  fs.mkdirSync(path.dirname(pfile(root)), { recursive: true });
  fs.writeFileSync(pfile(root), JSON.stringify({ version: 1, minSamples, checks: Object.fromEntries(Object.entries(perCheck).map(([k, v]) => [k, { tp: v.tp, fp: v.fp }])) }, null, 2) + "\n");
  return pfile(root);
}
export function applyPrecision(findings: Finding[], p: PrecisionFile | undefined, threshold = 0.5): number {
  if (!p) return 0;
  let n = 0;
  for (const f of findings) {
    const s = p.checks[f.checkId]; if (!s) continue;
    const total = s.tp + s.fp; if (total < (p.minSamples ?? 8)) continue;
    const prec = s.tp / total; if (prec >= threshold || f.proof) continue;
    const from = f.severity; if (from === "low" || from === "info") continue;
    f.severity = "low";
    (f.confidenceNotes ??= []).push(`this check was right ${Math.round(prec * 100)}% of the time on ${total} labeled real findings, so severity ${from}→low; confirm by hand or run \`verify\`. Use --strict to disable.`);
    n++;
  }
  return n;
}
