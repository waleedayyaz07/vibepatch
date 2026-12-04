import type { Finding, Severity } from "../core/types.js";
import { sevRank } from "../core/types.js";

export interface Style { color: boolean }

const C = {
  reset: "\x1b[0m", bold: "\x1b[1m", dim: "\x1b[2m",
  red: "\x1b[31m", green: "\x1b[32m", yellow: "\x1b[33m", blue: "\x1b[34m", magenta: "\x1b[35m", cyan: "\x1b[36m", gray: "\x1b[90m",
  bgRed: "\x1b[41m\x1b[97m",
};

export function paint(s: string, code: keyof typeof C, st: Style): string {
  return st.color ? C[code] + s + C.reset : s;
}

export function useColor(noColorFlag?: boolean): boolean {
  if (noColorFlag) return false;
  if (process.env.NO_COLOR) return false;
  return !!process.stdout.isTTY;
}

const SEV_COLOR: Record<Severity, keyof typeof C> = { critical: "bgRed", high: "red", medium: "yellow", low: "blue", info: "gray" };

export const sevTag = (s: Severity, st: Style) => paint(` ${s.toUpperCase()} `, SEV_COLOR[s], st);

export function wrap(text: string, width = 92, indent = "    "): string {
  const words = text.replace(/\s+/g, " ").trim().split(" ");
  const lines: string[] = [];
  let cur = "";
  for (const w of words) {
    if ((cur + " " + w).trim().length > width) { lines.push(cur); cur = w; } else cur = (cur + " " + w).trim();
  }
  if (cur) lines.push(cur);
  return lines.map((l) => indent + l).join("\n");
}

export function renderFinding(f: Finding, st: Style, opts: { verbose?: boolean; index?: number } = {}): string {
  const loc = f.locations[0];
  const where = loc ? `${loc.file}${loc.line ? ":" + loc.line : ""}` : "";
  const out: string[] = [];
  out.push(`${sevTag(f.severity, st)} ${paint(f.title, "bold", st)}${f.proof ? paint("  ✔ proven", "green", st) : f.confidence < 0.85 ? paint(`  (unproven · ${Math.round(f.confidence * 100)}% confidence - verify before acting)`, "gray", st) : ""}`);
  if (where) out.push(paint(`    ${where}`, "cyan", st) + (loc?.snippet ? paint(`   ${loc.snippet}`, "gray", st) : ""));
  out.push(paint("    What's wrong", "bold", st));
  out.push(wrap(f.what, 92, "      "));
  out.push(paint("    What an attacker can do", "bold", st));
  out.push(wrap(f.impact, 92, "      "));
  if (f.tier === "review") out.push(paint("    Tier: needs review - heuristic finding, often noise without human context.", "gray", st));
  if (opts.verbose && f.why) { out.push(paint("    Why it happens", "bold", st)); out.push(wrap(f.why, 92, "      ")); }
  if (opts.verbose && f.confidenceNotes?.length) out.push(paint(`    Confidence ${Math.round(f.confidence * 100)}%: ${f.confidenceNotes.join("; ")}`, "gray", st));
  if (f.proof) {
    out.push(paint("    Proof", "green", st));
    out.push(wrap(f.proof.summary + (f.proof.evidence ? ` - ${f.proof.evidence}` : ""), 92, "      "));
    if (f.proof.reproduce) out.push(paint("      $ " + f.proof.reproduce, "gray", st));
  }
  if (f.fix) {
    const auto = f.fix.edits.length > 0;
    out.push(paint(`    Fix${auto ? ` (${f.fix.risk}, automatic)` : " (manual)"}: `, "bold", st) + f.fix.summary);
  }
  out.push(paint(`    id: ${f.id}`, "gray", st));
  return out.join("\n");
}

export function summarize(findings: Finding[]): Record<Severity, number> {
  const s: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) s[f.severity]++;
  return s;
}

export function renderSummary(findings: Finding[], st: Style): string {
  const s = summarize(findings);
  const parts = (["critical", "high", "medium", "low", "info"] as Severity[]).filter((k) => s[k]).map((k) => `${s[k]} ${k}`);
  const proven = findings.filter((f) => f.proof).length;
  const fixable = findings.filter((f) => f.fix && f.fix.edits.length).length;
  return `${paint(String(findings.length), "bold", st)} finding${findings.length === 1 ? "" : "s"}${parts.length ? ` (${parts.join(", ")})` : ""}` +
    (proven ? `, ${proven} proven exploitable` : "") + (fixable ? `, ${fixable} with an automatic fix` : "");
}

export function exceeds(findings: Finding[], level: Severity): boolean {
  return findings.some((f) => sevRank(f.severity) >= sevRank(level));
}

export function signature(f: Finding): string {
  return `${f.checkId}|${f.title.replace(/ \(not reproducible live\)$/, "")}|${f.locations[0]?.file ?? ""}`;
}
