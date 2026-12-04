import type { Finding, Project } from "./types.js";
import { sevRank } from "./types.js";

const WEIGHT = [0.5, 1, 3, 8, 20]; // info..critical

const NONPROD = /(^|\/)(examples?|docs?|scripts?|stories|storybook|__mocks__|mocks?|demo|samples?|playground|e2e|cypress)\//i;
const GENERATED = /(\.generated\.|\.d\.ts$|(^|\/)(generated|__generated__|gen)\/)/i;
const HEURISTIC = /^(secrets\/generic|web\/hygiene|deps\/typosquat|deps\/hygiene|web\/html-hygiene|infra\/config)/;

/**
 * Context-aware confidence. Every adjustment is recorded so a reader can see why a finding moved.
 * Conservative: never raises a finding above 0.95 unless it is proven live.
 */
export function tune(findings: Finding[], project: Project): Finding[] {
  const byFile = new Map<string, Set<string>>();
  for (const f of findings) for (const l of f.locations) { if (!byFile.has(l.file)) byFile.set(l.file, new Set()); byFile.get(l.file)!.add(f.checkId.split("/")[0]); }
  for (const f of findings) {
    const notes: string[] = [];
    let c = f.confidence;
    const file = f.locations[0]?.file ?? "";
    if (f.proof) { c = 1; notes.push("proven against the live app"); }
    else {
      if (NONPROD.test(file)) { c *= 0.6; notes.push("located in examples/docs/scripts (-40%)"); }
      if (GENERATED.test(file)) { c *= 0.5; notes.push("generated file (-50%)"); }
      const src = project.fileByPath.get(file);
      if (src && /vibepatch-reviewed|@vibepatch-ok/.test(src.text)) { c *= 0.5; notes.push("marked as reviewed in the file (-50%)"); }
      if (HEURISTIC.test(f.checkId) && c > 0.7) { c = 0.7; notes.push("pattern-based check, capped at 70%"); }
      // corroboration: independent check families flagging the same file
      const fam = byFile.get(file);
      if (fam && fam.size >= 3 && sevRank(f.severity) >= 2 && !HEURISTIC.test(f.checkId)) { c = Math.min(0.95, c + 0.05); notes.push("several independent checks flag this file (+5%)"); }
    }
    f.confidence = Math.round(c * 100) / 100;
    if (notes.length) f.confidenceNotes = [...(f.confidenceNotes ?? []), ...notes];
    f.priority = Math.round(WEIGHT[sevRank(f.severity)] * f.confidence * (f.proof ? 1.5 : 1) * 100) / 100;
  }
  return findings;
}

export const byPriority = (a: Finding, b: Finding) => (b.priority ?? 0) - (a.priority ?? 0) || sevRank(b.severity) - sevRank(a.severity) || a.id.localeCompare(b.id);
