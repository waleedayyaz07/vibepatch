import type { Finding, Project } from "../core/types.js";
import { makeId } from "../core/util.js";
import type { Fetch } from "../verify/http.js";
import { resolvedVersions } from "../checks/extra.js";

const POPULAR = new Set(["react", "react-dom", "next", "express", "lodash", "axios", "typescript", "vite", "tailwindcss", "zod", "stripe", "openai", "@supabase/supabase-js", "prisma", "@prisma/client", "dotenv", "jsonwebtoken", "bcrypt", "bcryptjs", "uuid", "date-fns", "moment", "eslint", "prettier", "jest", "vitest", "mongoose", "pg", "mysql2", "redis", "ioredis", "socket.io", "cors", "helmet", "nodemailer", "multer", "sharp", "zustand", "swr", "framer-motion", "lucide-react", "clsx"]);
const DAY = 86_400_000;

export interface RegistryOptions { fetch?: Fetch; now?: number; limit?: number; concurrency?: number }

/**
 * Online supply-chain check against the public npm registry. Only package NAMES are sent (GET /<name>).
 *  - does not exist           → likely AI-hallucinated; anyone can register it ("slopsquatting")
 *  - first published < 30 days → new/unvetted, possible squat of a hallucinated name
 *  - latest release > 2 years  → possibly abandoned
 *  - deprecated                → maintainers say stop using it
 */
export async function registryFindings(project: Project, o: RegistryOptions = {}): Promise<{ findings: Finding[]; queried: number; error?: string }> {
  const f = o.fetch ?? fetch;
  const now = o.now ?? Date.now();
  const direct = [...resolvedVersions(project.files)].filter(([, v]) => v.direct).map(([k, v]) => ({ name: k.replace(/^.*?([^/]+|@[^/]+\/[^/]+)$/, "$1"), version: v.version, file: v.file }));
  const uniq = [...new Map(direct.map((d) => [d.name, d])).values()].filter((d) => !POPULAR.has(d.name) && !d.name.startsWith("@types/")).slice(0, o.limit ?? 80);
  const out: Finding[] = [];
  let errors = 0, done = 0;
  const work = async (d: (typeof uniq)[number]) => {
    let r: Response;
    try { r = await f(`https://registry.npmjs.org/${d.name.replace("/", "%2F")}`, { headers: { accept: "application/json" } }); } catch { errors++; return; }
    done++;
    const loc = [{ file: d.file, snippet: `${d.name}@${d.version}` }];
    const push = (key: string, x: Omit<Finding, "id" | "checkId" | "locations">) => out.push({ ...x, id: makeId("deps/registry", d.file, d.name, key), checkId: "deps/registry", locations: loc });
    if (r.status === 404) { push("missing", { title: `"${d.name}" does not exist on npm (likely a hallucinated package)`, severity: "high", confidence: 0.85, what: "The registry has no package with this name. AI assistants sometimes invent plausible package names.", impact: "Attackers register hallucinated names with malware; your next install would run their code (\"slopsquatting\").", why: "Language models confidently suggest packages that do not exist.", cwe: "CWE-829", fix: { summary: `Remove ${d.name} or replace it with the real package`, risk: "review", edits: [], mayBreak: "Code importing it is already broken.", manualSteps: [`npm uninstall ${d.name}`] } }); return; }
    if (!r.ok) { errors++; return; }
    let j: any; try { j = await r.json(); } catch { errors++; return; }
    const created = Date.parse(j.time?.created ?? ""), latest = j["dist-tags"]?.latest, modified = Date.parse(j.time?.[latest] ?? j.time?.modified ?? "");
    const dl = j.versions?.[d.version]?.deprecated ?? j.versions?.[latest]?.deprecated;
    if (!Number.isNaN(created) && now - created < 30 * DAY) push("new", { title: `"${d.name}" was first published only ${Math.max(0, Math.floor((now - created) / DAY))} days ago`, severity: "medium", confidence: 0.6, what: "Very new packages have no track record; this may be a squat on a name an AI invented, or a typosquat.", impact: "Install scripts and code in a brand-new package are unvetted.", cwe: "CWE-829", fix: { summary: "Verify the package (author, repository, downloads) before keeping it", risk: "review", edits: [], mayBreak: "n/a", manualSteps: [`npm view ${d.name}`] } });
    if (!Number.isNaN(modified) && now - modified > 730 * DAY) push("abandoned", { title: `"${d.name}" has had no release for ${Math.floor((now - modified) / 365 / DAY * 10) / 10} years`, severity: "low", confidence: 0.5, what: "No new version has been published for over two years.", impact: "Unmaintained packages do not receive security fixes.", cwe: "CWE-1104" });
    if (dl) push("deprecated", { title: `"${d.name}" is deprecated`, severity: "medium", confidence: 0.9, what: `Maintainers marked it deprecated: ${String(dl).slice(0, 160)}`, impact: "Deprecated packages stop getting fixes.", cwe: "CWE-1104" });
  };
  const conc = o.concurrency ?? 5;
  let i = 0;
  await Promise.all(Array.from({ length: Math.min(conc, uniq.length) }, async () => { while (i < uniq.length) await work(uniq[i++]); }));
  return { findings: out, queried: done, error: errors && !done ? "npm registry unreachable" : undefined };
}
