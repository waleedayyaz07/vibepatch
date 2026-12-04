import crypto from "node:crypto";
import { execFileSync } from "node:child_process";
import type { Finding, Location, Project } from "./types.js";
import { lineOf, snippetAt } from "./project.js";

export function makeId(checkId: string, ...parts: Array<string | number | undefined>): string {
  const h = crypto.createHash("sha1").update(parts.map((p) => String(p ?? "")).join("|")).digest("hex").slice(0, 8);
  return `${checkId}#${h}`;
}

export function entropy(s: string): number {
  const freq = new Map<string, number>();
  for (const c of s) freq.set(c, (freq.get(c) ?? 0) + 1);
  let h = 0;
  for (const n of freq.values()) { const p = n / s.length; h -= p * Math.log2(p); }
  return h;
}

export const PLACEHOLDER_RE = /^(your[_-]|<|\$\{|xxx|changeme|replace|example|test|dummy|placeholder|todo|\.\.\.|\*{3,}|sk-?x+|000000|123456)/i;
export function looksPlaceholder(v: string): boolean {
  const t = v.trim();
  return !t || PLACEHOLDER_RE.test(t) || /^(x+|\*+|\.+)$/i.test(t) || /(your[_-]?(api[_-]?)?key|insert[_-]?here|put[_-]?your)/i.test(t);
}

export function redact(s: string, keep = 4): string {
  if (s.length <= keep * 2 + 2) return "*".repeat(s.length);
  return s.slice(0, keep) + "…" + "*".repeat(4) + s.slice(-2);
}

export function loc(file: string, text: string, index: number): Location {
  return { file, line: lineOf(text, index), snippet: snippetAt(text, index) };
}

export function git(project: Project, args: string[]): string | undefined {
  if (!project.stack.hasGit) return undefined;
  try {
    return execFileSync("git", args, { cwd: project.root, stdio: ["ignore", "pipe", "ignore"], timeout: 20_000, maxBuffer: 20 * 1024 * 1024 }).toString("utf8");
  } catch { return undefined; }
}

export function isGitIgnored(project: Project, rel: string): boolean | undefined {
  if (!project.stack.hasGit) return undefined;
  try {
    execFileSync("git", ["check-ignore", "-q", rel], { cwd: project.root, stdio: "ignore", timeout: 10_000 });
    return true;
  } catch (e: any) {
    return e?.status === 1 ? false : undefined;
  }
}

export function gitignoreCovers(project: Project, rel: string): boolean {
  const gi = project.fileByPath.get(".gitignore");
  if (!gi) return false;
  const base = rel.split("/").pop()!;
  for (const raw of gi.text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith("#") || line.startsWith("!")) continue;
    const pat = line.replace(/^\//, "").replace(/\/$/, "");
    const rx = new RegExp("^" + pat.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*\*/g, "§§").replace(/\*/g, "[^/]*").replace(/§§/g, ".*") + "$");
    if (rx.test(base) || rx.test(rel)) return true;
  }
  return false;
}

export function dedupe(findings: Finding[]): Finding[] {
  const seen = new Set<string>();
  const out: Finding[] = [];
  for (const f of findings) { if (seen.has(f.id)) continue; seen.add(f.id); out.push(f); }
  return out;
}

export function ts(): string {
  return new Date().toISOString();
}

export function migrationName(project: Project, slug: string): string {
  const stamp = new Date().toISOString().replace(/[-:T]/g, "").slice(0, 14);
  const hasSupabaseDir = [...project.fileByPath.keys()].some((p) => p.startsWith("supabase/"));
  return `${hasSupabaseDir ? "supabase/migrations" : "supabase/migrations"}/${stamp}_vibepatch_${slug}.sql`;
}

export function q(ident: string): string {
  return /^[a-z_][a-z0-9_]*$/.test(ident) ? ident : `"${ident.replace(/"/g, '""')}"`;
}
