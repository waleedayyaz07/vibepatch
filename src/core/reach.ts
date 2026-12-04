import type { Project } from "./types.js";
import { lineOf } from "./project.js";

/**
 * Dependency reachability, offline and deterministic.
 * A vulnerable version in a lockfile is only a finding worth reading when the app can actually reach the vulnerable code.
 *   api-used             the advisory's vulnerable function is called from first-party source
 *   imported             the package is imported, but no advisory-specific API check applies (or none matched)
 *   imported-other-api   the package is imported but the vulnerable function is never used
 *   precondition-missing the advisory only applies if a feature exists (e.g. Next.js middleware) and it does not
 *   dev-only             only devDependencies and only used by tests/config/build scripts
 *   unimported           a direct dependency that nothing in the project imports or runs
 *   transitive           not a direct dependency: reachable only if some other package calls it, which we cannot see
 */
export type ReachStatus = "api-used" | "imported" | "imported-other-api" | "precondition-missing" | "dev-only" | "unimported" | "transitive";
export interface Reach { status: ReachStatus; note: string; where?: { file: string; line: number } }

interface AdvisoryReach {
  /** Matches code that exercises the vulnerable function (tested against a file that already imports the package). */
  api?: RegExp;
  /** The vulnerable function is a method on an object handed around the codebase (res.redirect, $(el).html), so usage is searched in all shipped files, not only files that import the package. */
  global?: boolean;
  /** The advisory only matters when this project feature exists. */
  requires?: { test: (project: Project, dir: string) => boolean; why: string };
}

const hasFile = (project: Project, dir: string, re: RegExp) => project.files.some((f) => f.path.startsWith(dir) && re.test(f.path));
const hasText = (project: Project, dir: string, re: RegExp) => project.files.some((f) => f.path.startsWith(dir) && SRC.test(f.path) && re.test(f.text));

/** Advisory-specific reachability knowledge. Only where the vulnerable surface is well known. */
export const ADVISORY_REACH: Record<string, AdvisoryReach> = {
  "CVE-2025-29927": { requires: { test: (p, d) => hasFile(p, d, /(^|\/)(src\/)?middleware\.(ts|js|mjs)$/), why: "this Next.js bug only bypasses checks done in middleware, and the project has no middleware file" } },
  "CVE-2024-34351": { requires: { test: (p, d) => hasText(p, d, /["']use server["']/), why: "this Next.js bug is in Server Actions, and the project defines none" } },
  "CVE-2024-29041": { api: /\b(redirect|location)\s*\(/, global: true },
  "CVE-2022-23529": { api: /\.(verify|sign)\s*\(/ },
  "CVE-2024-11831": { api: /\bserialize\s*\(|serialize-javascript/ },
  "CVE-2024-47764": { api: /\b(parse|serialize)\s*\(/ },
  "CVE-2021-23337": { api: /\btemplate\b/ },
  "CVE-2020-8203": { api: /\b(zipObjectDeep|merge|mergeWith|defaultsDeep|set|setWith|update|updateWith)\b/ },
  "CVE-2019-10744": { api: /\bdefaultsDeep\b/ },
  "CVE-2022-31129": { api: /\bmoment(\.utc|\.parseZone)?\s*\(|\.parse\s*\(/ },
  "CVE-2022-24785": { api: /\b(locale|loadLocale|defineLocale)\b/ },
  "CVE-2021-23369": { api: /\b(compile|precompile|template)\b/ },
  "CVE-2021-23358": { api: /\btemplate\b/ },
  "CVE-2024-45801": { api: /\bsanitize\b/ },
  "CVE-2022-21680": { api: /\bmarked\s*\(|\.parse\s*\(|\bmarked\./ },
  "CVE-2020-7746": { api: /\bmerge\b/ },
  "CVE-2020-11022": { api: /\.(html|append|prepend|after|before|replaceWith|wrap|wrapAll|wrapInner)\s*\(/, global: true },
  "CVE-2020-11023": { api: /\.(html|append|prepend|after|before|replaceWith|wrap|wrapAll|wrapInner)\s*\(/, global: true },
  "CVE-2019-11358": { api: /\.extend\s*\(\s*true\b/, global: true },
  "CVE-2015-9251": { api: /\.(ajax|get|getScript)\s*\(|dataType\s*:\s*["']script/, global: true },
};

const SRC = /\.(?:[cm]?[jt]sx?|vue|svelte|astro|html?|ejs|hbs)$/i;
const NON_SHIPPED = /(^|\/)(test|tests|__tests__|e2e|cypress|playwright|stories|\.storybook|scripts?|tools?|bench|benchmarks?|docs?|examples?)\/|\.(test|spec|stories|e2e)\.[cm]?[jt]sx?$|(^|\/)[\w.-]*\.config\.[cm]?[jt]s$|(^|\/)\.eslintrc/i;

/** Frameworks the toolchain loads by convention: the app never imports them by name. */
const IMPLICIT = new Set(["next", "nuxt", "gatsby", "astro", "@sveltejs/kit", "vite", "react-scripts", "@remix-run/dev", "@remix-run/serve"]);
const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\/]/g, "\\$&");

interface Usage { files: Array<{ path: string; text: string; shipped: boolean }>; scripts: string }

function scopeOf(project: Project, dir: string): Usage {
  const files = project.files.filter((f) => f.path.startsWith(dir) && SRC.test(f.path) && !/node_modules/.test(f.path))
    .map((f) => ({ path: f.path, text: f.text, shipped: !NON_SHIPPED.test(f.path) }));
  const scripts = project.files.filter((f) => f.path.startsWith(dir) && /(^|\/)package\.json$/.test(f.path)).map((f) => {
    try { return Object.values(JSON.parse(f.text).scripts ?? {}).join("\n"); } catch { return ""; }
  }).join("\n");
  return { files, scripts };
}

function importRe(name: string): RegExp {
  const n = escapeRe(name);
  // import x from "pkg" | import "pkg" | export … from "pkg" | require("pkg") | import("pkg"), with optional /subpath
  return new RegExp(`(?:\\bfrom\\s*|\\bimport\\s*\\(?\\s*|\\brequire\\s*\\(\\s*)["']${n}(?:/[^"']*)?["']`);
}

function devOnly(project: Project, dir: string, name: string): boolean {
  const pj = project.fileByPath.get(`${dir}package.json`);
  if (!pj) return false;
  try {
    const j = JSON.parse(pj.text);
    return !!j.devDependencies?.[name] && !j.dependencies?.[name] && !j.peerDependencies?.[name] && !j.optionalDependencies?.[name];
  } catch { return false; }
}

export function reachability(project: Project, dir: string, name: string, advisoryIds: string[], direct: boolean): Reach {
  const specs = advisoryIds.map((id) => ADVISORY_REACH[id]).filter(Boolean);
  // a feature precondition missing for every advisory that has one, and no advisory without one
  if (specs.length === advisoryIds.length && specs.length && specs.every((s) => s.requires && !s.requires.test(project, dir))) {
    return { status: "precondition-missing", note: specs[0].requires!.why };
  }
  const use = scopeOf(project, dir);
  const ire = importRe(name);
  const importers = use.files.filter((f) => ire.test(f.text));
  const inScripts = new RegExp(`(^|[\\s;&|])${escapeRe(name)}(\\s|$)`).test(use.scripts);
  if (!direct) {
    if (importers.length) return { status: "imported", note: `imported directly in ${importers.length} file(s) although only listed in the lockfile` };
    return { status: "transitive", note: "only reachable if one of your direct dependencies calls it; nothing in your code imports it" };
  }
  if (!importers.length && !inScripts && !IMPLICIT.has(name)) {
    // script tags, config references and other mentions count as use
    const mentioned = project.files.some((f) => f.path.startsWith(dir) && !/(^|\/)(package(-lock)?\.json|pnpm-lock\.yaml|yarn\.lock)$/.test(f.path) && SRC.test(f.path) === false && /\.(config\.[cm]?[jt]s|json|ya?ml|toml)$/.test(f.path) && new RegExp(`["']${escapeRe(name)}["'/]`).test(f.text));
    const inHtml = use.files.some((f) => /\.html?$/.test(f.path) && new RegExp(escapeRe(name), "i").test(f.text));
    if (!mentioned && !inHtml) return { status: "unimported", note: "listed in package.json but nothing in the project imports or runs it" };
  }
  if (devOnly(project, dir, name) && !importers.some((f) => f.shipped)) {
    return { status: "dev-only", note: "a devDependency used only by tests, config or build scripts, so it does not ship to users" };
  }
  const apis = specs.map((s) => s.api).filter((a): a is RegExp => !!a);
  if (apis.length === advisoryIds.length && apis.length) {
    const globalApi = specs.some((sp) => sp.global);
    for (const f of (globalApi ? use.files.filter((x) => x.shipped) : importers.filter((x) => x.shipped))) {
      for (const a of apis) {
        const m = a.exec(f.text);
        if (m) return { status: "api-used", note: `the vulnerable function is called in ${f.path}`, where: { file: f.path, line: lineOf(f.text, m.index) } };
      }
    }
    if (importers.length) return { status: "imported-other-api", note: `imported in ${importers.length} file(s), but none call the function the advisory is about` };
  }
  const first = importers[0];
  return { status: "imported", note: first ? `imported in ${importers.length} file(s), e.g. ${first.path}` : "referenced by project configuration or scripts", where: first ? { file: first.path, line: 1 } : undefined };
}
