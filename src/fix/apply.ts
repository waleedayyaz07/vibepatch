import fs from "node:fs";
import path from "node:path";
import ts from "typescript";
import { execFileSync } from "node:child_process";
import type { Edit, Finding, Fix } from "../core/types.js";
import { unifiedDiff } from "./diff.js";

export interface PlannedFile {
  file: string;
  before: string | null; // null => does not exist
  after: string;
  diff: string;
}

export interface Plan {
  files: PlannedFile[];
  problems: string[];
}

const safeJoin = (root: string, rel: string): string => {
  const abs = path.resolve(root, rel);
  const r = path.resolve(root);
  if (abs !== r && !abs.startsWith(r + path.sep)) throw new Error(`Refusing to touch a path outside the project: ${rel}`);
  return abs;
};

/** Compute the result of applying fixes in memory, without touching disk. */
export function planFixes(root: string, fixes: Fix[], fileCache = new Map<string, string | null>()): Plan {
  const state = new Map<string, string | null>();
  const original = new Map<string, string | null>();
  const problems: string[] = [];
  const read = (rel: string): string | null => {
    if (state.has(rel)) return state.get(rel)!;
    let v: string | null = null;
    try { const abs = safeJoin(root, rel); if (fs.existsSync(abs)) v = fs.readFileSync(abs, "utf8"); } catch (e: any) { problems.push(e.message); }
    state.set(rel, v); original.set(rel, v);
    return v;
  };
  const seen = new Set<string>();
  for (const fix of fixes) {
    for (const e of fix.edits) {
      const key = JSON.stringify(e);
      if (seen.has(key)) continue; // identical edit already planned (e.g. two findings append the same .gitignore line)
      seen.add(key);
      try { applyEdit(read, (rel, v) => state.set(rel, v), e, problems); } catch (err: any) { problems.push(err.message); }
    }
  }
  const files: PlannedFile[] = [];
  for (const [rel, after] of state) {
    const before = original.get(rel) ?? null;
    if (after === null || after === before) continue;
    files.push({ file: rel, before, after, diff: unifiedDiff(rel, before ?? "", after) });
  }
  for (const f of files) {
    if (!/\.(ts|tsx|js|jsx|mjs|cjs)$/.test(f.file)) continue;
    const bad = syntaxErrors(f.file, f.after);
    const was = f.before ? syntaxErrors(f.file, f.before) : 0;
    if (bad > was) problems.push(`Applying these edits would introduce a syntax error in ${f.file}; nothing was changed.`);
  }
  return { files, problems };
}

function syntaxErrors(file: string, text: string): number {
  const out = ts.transpileModule(text, {
    fileName: file,
    reportDiagnostics: true,
    compilerOptions: { jsx: ts.JsxEmit.Preserve, target: ts.ScriptTarget.ESNext, allowJs: true },
  });
  return (out.diagnostics ?? []).filter((d) => d.category === ts.DiagnosticCategory.Error).length;
}

function applyEdit(read: (rel: string) => string | null, write: (rel: string, v: string) => void, e: Edit, problems: string[]) {
  if (e.create !== undefined) {
    const cur = read(e.file);
    if (cur !== null && cur.trim() === e.create.trim()) return;
    if (cur !== null) { problems.push(`${e.file} already exists with different content; not overwriting.`); return; }
    write(e.file, e.create);
    return;
  }
  if (e.append !== undefined) {
    const cur = read(e.file) ?? "";
    const add = e.append.replace(/^\n+/, "");
    const lines = add.split("\n").map((l) => l.trim()).filter((l) => l && !l.startsWith("#"));
    if (lines.length && lines.every((l) => cur.split("\n").some((c) => c.trim() === l))) return; // already present
    write(e.file, cur + (cur && !cur.endsWith("\n") ? "\n" : "") + e.append + (e.append.endsWith("\n") ? "" : "\n"));
    return;
  }
  if (e.find !== undefined && e.replace !== undefined) {
    const cur = read(e.file);
    if (cur === null) { problems.push(`${e.file} does not exist.`); return; }
    const count = cur.split(e.find).length - 1;
    if (count === 0) {
      if (e.replace.length >= 12 && cur.includes(e.replace)) return; // already applied
      problems.push(`The code to change in ${e.file} was not found (it may have changed since the scan).`);
      return;
    }
    if (count > 1 && !e.replaceAll) { problems.push(`The code to change in ${e.file} appears ${count} times; refusing to guess which one.`); return; }
    write(e.file, e.replaceAll ? cur.split(e.find).join(e.replace) : cur.replace(e.find, () => e.replace!));
  }
}

interface Manifest {
  id: string;
  createdAt: string;
  files: Array<{ file: string; existed: boolean; backup?: string }>;
  fixes: string[];
  gitBranch?: string;
}

const backupsDir = (root: string) => path.join(root, ".vibepatch", "backups");

export interface ApplyResult { backupId: string; filesChanged: string[]; manifestPath: string }

export function applyPlan(root: string, plan: Plan, fixIds: string[], opts: { gitBranch?: boolean } = {}): ApplyResult {
  if (plan.problems.length) throw new Error(plan.problems.join("\n"));
  const id = new Date().toISOString().replace(/[-:.TZ]/g, "").slice(0, 14) + "-" + Math.random().toString(36).slice(2, 6);
  const dir = path.join(backupsDir(root), id);
  fs.mkdirSync(dir, { recursive: true });
  const manifest: Manifest = { id, createdAt: new Date().toISOString(), files: [], fixes: fixIds };

  if (opts.gitBranch && fs.existsSync(path.join(root, ".git"))) {
    try {
      const name = `vibepatch/fix-${id}`;
      execFileSync("git", ["checkout", "-b", name], { cwd: root, stdio: "ignore" });
      manifest.gitBranch = name;
    } catch { /* continue without a branch */ }
  }

  for (const f of plan.files) {
    const abs = safeJoin(root, f.file);
    if (f.before !== null) {
      const bk = path.join(dir, "files", f.file);
      fs.mkdirSync(path.dirname(bk), { recursive: true });
      fs.writeFileSync(bk, f.before);
      manifest.files.push({ file: f.file, existed: true, backup: path.relative(dir, bk) });
    } else manifest.files.push({ file: f.file, existed: false });
  }
  fs.writeFileSync(path.join(dir, "manifest.json"), JSON.stringify(manifest, null, 2));
  fs.writeFileSync(path.join(dir, "changes.patch"), plan.files.map((f) => f.diff).join("\n\n") + "\n");
  for (const f of plan.files) {
    const abs = safeJoin(root, f.file);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, f.after);
  }
  return { backupId: id, filesChanged: plan.files.map((f) => f.file), manifestPath: path.join(dir, "manifest.json") };
}

export function listBackups(root: string): string[] {
  const d = backupsDir(root);
  if (!fs.existsSync(d)) return [];
  return fs.readdirSync(d).filter((x) => fs.existsSync(path.join(d, x, "manifest.json"))).sort();
}

export function undo(root: string, backupId?: string): { restored: string[]; removed: string[]; id: string } {
  const ids = listBackups(root);
  const id = backupId ?? ids[ids.length - 1];
  if (!id) throw new Error("Nothing to undo: no vibepatch backups found.");
  const dir = path.join(backupsDir(root), id);
  const manifest: Manifest = JSON.parse(fs.readFileSync(path.join(dir, "manifest.json"), "utf8"));
  const restored: string[] = [], removed: string[] = [];
  for (const f of manifest.files) {
    const abs = safeJoin(root, f.file);
    if (f.existed && f.backup) {
      fs.mkdirSync(path.dirname(abs), { recursive: true });
      fs.writeFileSync(abs, fs.readFileSync(path.join(dir, f.backup)));
      restored.push(f.file);
    } else if (fs.existsSync(abs)) { fs.rmSync(abs); removed.push(f.file); }
  }
  fs.renameSync(dir, dir + ".undone");
  return { restored, removed, id };
}

export function fixOf(f: Finding): Fix | undefined { return f.fix && (f.fix.edits.length > 0 ? f.fix : undefined); }
