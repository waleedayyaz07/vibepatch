import fs from "node:fs";
import path from "node:path";
import type { Project, SourceFile, StackInfo } from "./types.js";

const IGNORE_DIRS = new Set([
  "node_modules", ".git", ".next", "dist", "build", "out", ".turbo", ".vercel",
  ".svelte-kit", ".nuxt", "coverage", ".vibepatch", ".cache", "__pycache__", ".venv", "venv",
]);
const TEXT_EXT = new Set([
  ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".json", ".sql", ".md", ".yml", ".yaml",
  ".toml", ".html", ".ejs", ".pug", ".jade", ".hbs", ".handlebars", ".njk", ".mustache", ".env", ".rules", ".vue", ".svelte", ".astro", ".py", ".txt", ".prisma", ".twig", ".php", ".jinja", ".jinja2", ".j2", ".liquid",
]);
const MAX_FILE = 1_500_000;

export const toPosix = (p: string) => p.split(path.sep).join("/");

export function loadProject(root: string): Project {
  const abs = path.resolve(root);
  if (!fs.existsSync(abs) || !fs.statSync(abs).isDirectory()) {
    throw new Error(`Not a directory: ${root}`);
  }
  const files: SourceFile[] = [];
  const env = new Map<string, Map<string, string>>();

  const walk = (dir: string) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (entry.isSymbolicLink()) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (IGNORE_DIRS.has(entry.name)) continue;
        walk(full);
        continue;
      }
      const ext = entry.name.startsWith(".env") ? ".env" : path.extname(entry.name).toLowerCase();
      const isDotConfig = [".gitignore", ".vibepatchignore", ".htaccess", ".npmrc", "Dockerfile", "_headers", "Caddyfile", "nginx.conf", "vibepatch-nginx.conf", "vibepatch.caddy"].includes(entry.name) || /^Dockerfile\./.test(entry.name);
      if (!TEXT_EXT.has(ext) && !isDotConfig) continue;
      let st: fs.Stats;
      try { st = fs.statSync(full); } catch { continue; }
      if (st.size > MAX_FILE) continue;
      let text: string;
      try { text = fs.readFileSync(full, "utf8"); } catch { continue; }
      const rel = toPosix(path.relative(abs, full));
      files.push({ path: rel, abs: full, text, ext });
      if (ext === ".env") env.set(rel, parseEnv(text));
    }
  };
  walk(abs);
  files.sort((a, b) => a.path.localeCompare(b.path));

  const project: Project = {
    root: abs,
    files,
    env,
    fileByPath: new Map(files.map((f) => [f.path, f])),
    stack: { frameworks: [], backends: [], deps: {}, hasGit: fs.existsSync(path.join(abs, ".git")) },
  };
  project.stack = detectStack(project);
  return project;
}

export function parseEnv(text: string): Map<string, string> {
  const out = new Map<string, string>();
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    const m = /^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/.exec(line);
    if (!m) continue;
    let v = m[2].trim();
    if ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"))) v = v.slice(1, -1);
    out.set(m[1], v);
  }
  return out;
}

function detectStack(p: Project): StackInfo {
  const deps: Record<string, string> = {};
  for (const f of p.files) {
    if (path.posix.basename(f.path) !== "package.json") continue;
    if (/(^|\/)(fixtures|__fixtures__|examples?|tests?|__tests__)\//.test(f.path)) continue; // sample apps are not this project's stack
    try {
      const j = JSON.parse(f.text);
      Object.assign(deps, j.dependencies ?? {}, j.devDependencies ?? {});
    } catch { /* ignore */ }
  }
  const has = (n: string) => n in deps;
  const frameworks: string[] = [];
  if (has("next")) frameworks.push("nextjs");
  if (has("vite")) frameworks.push("vite");
  if (has("express")) frameworks.push("express");
  if (has("@remix-run/node") || has("@remix-run/react")) frameworks.push("remix");
  if (has("@sveltejs/kit")) frameworks.push("sveltekit");
  if (has("nuxt")) frameworks.push("nuxt");
  if (has("react")) frameworks.push("react");
  const backends: string[] = [];
  if (has("@supabase/supabase-js") || has("@supabase/ssr")) backends.push("supabase");
  if (has("firebase") || has("firebase-admin")) backends.push("firebase");
  if (has("stripe")) backends.push("stripe");
  if (has("openai")) backends.push("openai");
  if (has("@anthropic-ai/sdk")) backends.push("anthropic");
  if (has("@prisma/client")) backends.push("prisma");
  if (has("drizzle-orm")) backends.push("drizzle");
  if (has("mongoose") || has("mongodb")) backends.push("mongodb");
  if (has("pocketbase")) backends.push("pocketbase");
  if (has("appwrite") || has("node-appwrite")) backends.push("appwrite");
  if (has("convex")) backends.push("convex");
  let packageManager: string | undefined;
  for (const [file, pm] of [["pnpm-lock.yaml", "pnpm"], ["yarn.lock", "yarn"], ["bun.lockb", "bun"], ["package-lock.json", "npm"]] as const) {
    if (fs.existsSync(path.join(p.root, file))) { packageManager = pm; break; }
  }
  return { frameworks, backends, deps, packageManager, hasGit: p.stack.hasGit };
}

export function lineOf(text: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index && i < text.length; i++) if (text.charCodeAt(i) === 10) line++;
  return line;
}

export function snippetAt(text: string, index: number, max = 140): string {
  const start = text.lastIndexOf("\n", index) + 1;
  let end = text.indexOf("\n", index);
  if (end === -1) end = text.length;
  const s = text.slice(start, end).trim();
  return s.length > max ? s.slice(0, max) + "…" : s;
}

export function isClientFile(p: Project, f: SourceFile): boolean {
  if (![".ts", ".tsx", ".js", ".jsx", ".vue", ".svelte"].includes(f.ext)) return false;
  // conventions for code that only ever runs on the server (TanStack Start *.server.ts / createServerFn *.functions.ts, SvelteKit +server, any /server/ folder) and tests
  if (/(\.server\.|\.functions\.|\+server\.|\.(test|spec)\.|(^|\/)(server|__tests__|tests?)\/)/.test(f.path)) return false;
  // a command-line script (shebang, process.argv/stdin, node:fs) cannot run in a browser
  if (/^#!.*\bnode\b|\bprocess\.(argv|stdin)\b|from ["']node:(fs|child_process|readline)["']|require\(["'](?:node:)?(?:fs|child_process|readline)["']\)/m.test(f.text)) return false;
  if (/^\s*["']use client["']/m.test(f.text.slice(0, 400))) return true;
  const stack = p.stack.frameworks;
  const rel = f.path;
  if (stack.includes("nextjs")) {
    if (/(^|\/)(pages\/api|app\/.*\/route\.(t|j)sx?$|middleware\.(t|j)s$)/.test(rel)) return false;
    if (/^\s*["']use server["']/m.test(f.text.slice(0, 400))) return false;
    if (/(^|\/)(app|pages|components|src\/(app|pages|components)|lib\/client|hooks)\//.test(rel) && /\.(tsx|jsx)$/.test(rel)) {
      // Server components in app/ may be server-only; treat as client only with client directive or hooks.
      return /^\s*["']use client["']/m.test(f.text) || /from ["']react["']/.test(f.text) && /\buse(State|Effect|Ref|Memo)\b/.test(f.text);
    }
    return false;
  }
  if (stack.includes("vite") || stack.includes("react")) {
    return /(^|\/)src\//.test(rel) && !/(^|\/)(server|api|functions|supabase\/functions)\//.test(rel);
  }
  return false;
}
