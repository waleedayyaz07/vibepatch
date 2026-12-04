import { resolvedVersions } from "../checks/extra.js";
import type { Finding, Project } from "../core/types.js";
import { makeId } from "../core/util.js";
import type { Fetch } from "../verify/http.js";

/** Optional online lookup against OSV.dev. Only package names and versions are sent (never source code). */
export async function osvFindings(project: Project, f: Fetch = fetch, limit = 400): Promise<{ findings: Finding[]; queried: number; error?: string }> {
  const vers = [...resolvedVersions(project.files)].slice(0, limit);
  if (!vers.length) return { findings: [], queried: 0 };
  const names = vers.map(([k, v]) => ({ name: k.replace(/^.*?([^/]+|@[^/]+\/[^/]+)$/, "$1"), version: v.version, file: v.file, direct: v.direct }));
  let res: any;
  try {
    const r = await f("https://api.osv.dev/v1/querybatch", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ queries: names.map((n) => ({ package: { name: n.name, ecosystem: "npm" }, version: n.version })) }) });
    if (!r.ok) return { findings: [], queried: 0, error: `OSV returned HTTP ${r.status}` };
    res = await r.json();
  } catch (e: any) { return { findings: [], queried: 0, error: `OSV unreachable: ${e?.message ?? e}` }; }
  const out: Finding[] = [];
  (res.results ?? []).forEach((r: any, i: number) => {
    const vulns: Array<{ id: string }> = r?.vulns ?? [];
    if (!vulns.length) return;
    const n = names[i];
    out.push({
      id: makeId("deps/osv", n.file, n.name, n.version), checkId: "deps/osv",
      title: `${n.name}@${n.version} has ${vulns.length} known advisor${vulns.length === 1 ? "y" : "ies"} (OSV)`,
      severity: n.direct ? "medium" : "low", confidence: 0.8,
      locations: [{ file: n.file, snippet: `${n.name}@${n.version}` }],
      what: `OSV.dev lists: ${vulns.slice(0, 8).map((v) => v.id).join(", ")}${vulns.length > 8 ? ", …" : ""}. Severity is not rated here; run \`npm audit\` or open https://osv.dev/list?q=${encodeURIComponent(n.name)} to triage.`,
      impact: "Known vulnerabilities in a dependency can be exploitable depending on how the package is used.", cwe: "CWE-1104",
      fix: { summary: `Update ${n.name}`, risk: "review", edits: [], mayBreak: "Major upgrades may break.", manualSteps: [`npm update ${n.name}   # or npm audit fix`] },
    });
  });
  return { findings: out, queried: names.length };
}
