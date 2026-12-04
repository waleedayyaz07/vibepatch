import { corroborate } from "./corroborate.js";
import { applyClassifier, loadClassifier } from "./classifier.js";
import { applyTriage, loadTriage, applyPrecision, loadPrecision } from "./triage.js";
import fs from "node:fs";
import path from "node:path";
import { ALL_CHECKS } from "../checks/index.js";
import { buildAppModel, type AppModel } from "../model/appModel.js";
import { loadProject } from "./project.js";
import { dedupe } from "./util.js";
import { loadConfig } from "./config.js";
import { tune, byPriority } from "./rank.js";
import { sevRank, type Finding, type Project, type ScanOptions } from "./types.js";

export interface ScanResult {
  project: Project;
  model: AppModel;
  findings: Finding[];
  suppressed: Finding[];
  checkErrors: Array<{ check: string; error: string }>;
  durationMs: number;
}

function loadIgnoreList(root: string): Set<string> {
  const p = path.join(root, ".vibepatchignore");
  if (!fs.existsSync(p)) return new Set();
  return new Set(fs.readFileSync(p, "utf8").split(/\r?\n/).map((l) => l.replace(/#.*$/, "").trim()).filter(Boolean));
}

function inlineIgnored(project: Project, f: Finding): boolean {
  for (const l of f.locations) {
    if (!l.line) continue;
    const file = project.fileByPath.get(l.file);
    if (!file) continue;
    const lines = file.text.split("\n");
    const here = lines[l.line - 1] ?? "";
    const above = lines[l.line - 2] ?? "";
    const rx = /vibepatch-ignore(?::\s*([\w/#-]+))?/;
    for (const s of [here, above]) {
      const m = rx.exec(s);
      if (m && (!m[1] || f.checkId.startsWith(m[1]) || f.id === m[1])) return true;
    }
  }
  return false;
}

/** Code that only exists to test the app (unit/integration/e2e specs, mocks, fixtures) is not the deployed attack surface. */
export const TEST_LOCATION = /(^|\/)(test|tests|__tests__|__mocks__|fixtures?|mocks?|e2e|playwright|cypress|integration[-_]?tests?|testing|bench|benchmarks?)\/|\.(test|spec|e2e-spec|servertest|integration|e2e|stories|pg-test)\.[a-z]+$/i;
const TEST_EXEMPT = /^(secrets\/(env-not-ignored|git-history|hardcoded)|deps\/)/;

export function scan(opts: ScanOptions): ScanResult {
  const t0 = Date.now();
  const project = loadProject(opts.root);
  const model = buildAppModel(project);
  const { config, errors: configErrors } = loadConfig(project.root);
  const ignore = loadIgnoreList(project.root);
  for (const c of config.ignore?.checks ?? []) ignore.add(c);
  for (const c of config.ignore?.ids ?? []) ignore.add(c);
  for (const c of config.ignore?.paths ?? []) ignore.add(`path:${c}`);
  const ignoredPaths = [...ignore].filter((i) => i.startsWith("path:")).map((i) => i.slice(5));
  const all: Finding[] = [];
  const checkErrors: ScanResult["checkErrors"] = [];

  let done = 0;
  const sqlText = project.files.filter((x) => x.ext === ".sql").map((x) => x.text).join("\n");
  const supabaseInUse = project.stack.backends.includes("supabase") || project.fileByPath.has("supabase/config.toml")
    || /\bauth\.(uid|jwt|role)\(\)|\bto\s+(anon|authenticated)\b|\bauth\.users\b|storage\.buckets|supabase_realtime/i.test(sqlText)
    || project.files.some((x) => /(^|\/)supabase\/(migrations|functions|config\.toml|seed)|(^|\/)(lib|utils|src|integrations)\/(?:[\w-]+\/)*supabase[\w.-]*\.(?:ts|tsx|js|jsx|mjs)$/i.test(x.path)) || [...project.env.values()].some((v) => [...v.keys()].some((k) => /SUPABASE/i.test(k)));
  for (const check of ALL_CHECKS) {
    if (check.id.startsWith("supabase/") && !supabaseInUse) continue;
    opts.onProgress?.(done++, ALL_CHECKS.length, check.id);
    if (opts.only?.length && !opts.only.some((o) => check.id.startsWith(o))) continue;
    if (opts.skip?.some((s) => check.id.startsWith(s))) continue;
    try {
      all.push(...check.run({ project, model }));
    } catch (e: any) {
      checkErrors.push({ check: check.id, error: String(e?.message ?? e) });
    }
  }

  for (const f of all) {
    const o = config.severityOverrides?.[f.id] ?? config.severityOverrides?.[f.checkId];
    if (o && o !== f.severity) { f.what += ` (severity set to ${o} by vibepatch.config.json; originally ${f.severity})`; f.severity = o; }
  }
  for (const e of configErrors) checkErrors.push({ check: "config", error: e });
  const min = opts.minSeverity ? sevRank(opts.minSeverity) : config.minSeverity ? sevRank(config.minSeverity) : 0;
  const findings: Finding[] = [];
  const suppressed: Finding[] = [];
  for (const f of dedupe(all)) {
    if (sevRank(f.severity) < min) continue;
    const inIgnoredPath = f.locations.length > 0 && f.locations.every((l) => ignoredPaths.some((p) => l.file.startsWith(p)));
    if (!TEST_EXEMPT.test(f.checkId) && f.locations.length > 0 && f.locations.every((l) => TEST_LOCATION.test(l.file))) { f.filteredBy = "only in test/mock/fixture code (not part of the deployed app)"; suppressed.push(f); continue; }
    if (ignore.has(f.id) || ignore.has(f.checkId) || inIgnoredPath || inlineIgnored(project, f)) { suppressed.push(f); continue; }
    findings.push(f);
  }
  const tri = applyTriage(findings, loadTriage(project.root));
  findings.length = 0; findings.push(...tri.kept); suppressed.push(...tri.filtered);
  tune(findings, project);
  corroborate(findings, model);
  if (!opts.strict) { applyPrecision(findings, loadPrecision(project.root)); applyClassifier(findings, loadClassifier(project.root)); }
  findings.sort(byPriority);
  return { project, model, findings, suppressed, checkErrors, durationMs: Date.now() - t0 };
}
