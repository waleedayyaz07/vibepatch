import type { Finding } from "../core/types.js";

export type ExploitStatus = "closed" | "still-exploitable" | "unverified";
export interface ExploitCheck { finding: Finding; status: ExploitStatus; detail: string }

/**
 * Fix verification by exploit: for every fixed finding that had a live proof,
 * look at a fresh verification run and say whether the original exploit still works.
 * `after` must come from a verify run with the same live targets; if the live probe was not
 * run (no targets reachable) the result is "unverified", never "closed".
 */
export function compareExploits(proven: Finding[], after: Finding[], opts: { liveRan: boolean }): ExploitCheck[] {
  const byId = new Map(after.map((f) => [f.id, f]));
  return proven.filter((f) => f.proof).map((f) => {
    if (!opts.liveRan) return { finding: f, status: "unverified" as const, detail: "live tests were not run again (no reachable target or ownership not confirmed)" };
    const now = byId.get(f.id);
    if (!now) return { finding: f, status: "closed" as const, detail: "the original request no longer produces the vulnerable result" };
    if (now.proof) return { finding: f, status: "still-exploitable" as const, detail: `still reproducible: ${now.proof.summary}` };
    return { finding: f, status: "closed" as const, detail: "the live probe now fails (access denied or data no longer returned)" };
  });
}

export function formatExploitChecks(rows: ExploitCheck[]): string {
  if (!rows.length) return "";
  const tag = { closed: "CLOSED          ", "still-exploitable": "STILL EXPLOITABLE", unverified: "NOT RE-TESTED    " } as const;
  const out = rows.map((r) => `  ${tag[r.status]} ${r.finding.title}\n      ${r.detail}`);
  const bad = rows.filter((r) => r.status === "still-exploitable").length;
  const ok = rows.filter((r) => r.status === "closed").length;
  return `Exploit re-test: ${ok} closed, ${bad} still exploitable, ${rows.length - ok - bad} not re-tested\n${out.join("\n")}`;
}
