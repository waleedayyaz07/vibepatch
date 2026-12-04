import type { Finding } from "./types.js";
import type { AppModel } from "../model/appModel.js";

/**
 * Corroboration: a finding that two independent signals agree on is far more likely real than a lone heuristic.
 * Deterministic, no network. Records what agreed in `corroboratedBy`; the trust tiers use that to promote the finding.
 */
// config/data-level checks say nothing about whether a route's code is exploitable, so they never corroborate each other
const NO_CROSS = /^(deps\/|web\/hygiene|infra\/|secrets\/|supabase\/)/;
/** Findings from the same family describe one underlying fact (no auth → any ID works), so they are not independent evidence. */
const family = (id: string) => id.split("/")[0];
const rank = (s: string) => ["info", "low", "medium", "high", "critical"].indexOf(s);

export function corroborate(findings: Finding[], model: AppModel): void {
  const add = (f: Finding, why: string, boost: number) => {
    (f.corroboratedBy ??= []);
    if (f.corroboratedBy.includes(why)) return;
    f.corroboratedBy.push(why);
    f.confidence = Math.min(0.99, f.confidence + boost);
    (f.confidenceNotes ??= []).push(`corroborated: ${why} (+${Math.round(boost * 100)}%)`);
  };

  // 1. a table flagged by the schema checks that the app's own browser code queries is an exposure the app relies on
  const clientTables = new Set(model.dbCalls.filter((c) => c.kind === "table" && c.isClient).map((c) => c.target));
  for (const f of findings) {
    const t = f.subject?.table;
    if (t && /^supabase\//.test(f.checkId) && clientTables.has(t)) add(f, `browser code queries table ${t} directly`, 0.05);
  }

  // 2. different check families inside the SAME route handler, both serious: e.g. an unauthenticated route that also builds SQL
  //    from the request. Same file is not enough: one big routes file holds many unrelated handlers.
  const handlersByFile = new Map<string, Array<{ start: number; key: string }>>();
  for (const h of model.handlers) (handlersByFile.get(h.file) ?? handlersByFile.set(h.file, []).get(h.file)!).push({ start: Math.min(h.startLine || h.line, h.line), key: `${h.file}:${h.name}:${h.startLine || h.line}` });
  for (const list of handlersByFile.values()) list.sort((a, b) => a.start - b.start);
  const handlerOf = (file: string, line: number | undefined): string | undefined => {
    const list = handlersByFile.get(file); if (!list || !line) return undefined;
    let best: string | undefined; for (const h of list) { if (h.start <= line) best = h.key; else break; }
    return best;
  };
  const byHandler = new Map<string, Finding[]>();
  for (const f of findings) {
    if (NO_CROSS.test(f.checkId) || rank(f.severity) < rank("high") || f.confidence < 0.5 || !f.locations.length) continue;
    const h = handlerOf(f.locations[0].file, f.locations[0].line);
    if (h) (byHandler.get(h) ?? byHandler.set(h, []).get(h)!).push(f);
  }
  for (const group of byHandler.values()) {
    const fams = new Set(group.map((g) => family(g.checkId)));
    if (fams.size < 2) continue;
    for (const f of group) {
      const others = [...new Set(group.filter((g) => family(g.checkId) !== family(f.checkId)).map((g) => g.checkId))];
      add(f, `${others.slice(0, 2).join(", ")} also flagged in the same handler`, 0.1);
    }
  }
}
