import fs from "node:fs";
import path from "node:path";
import { scan } from "./core/engine.js";
import { signature } from "./report/term.js";
import type { Finding, Severity } from "./core/types.js";

export interface Delta { added: Finding[]; resolved: Finding[]; total: number }

export function diffFindings(prev: Finding[], next: Finding[]): Delta {
  const key = (f: Finding) => signature(f);
  const a = new Set(prev.map(key)), b = new Set(next.map(key));
  return { added: next.filter((f) => !a.has(key(f))), resolved: prev.filter((f) => !b.has(key(f))), total: next.length };
}

const SKIP = /(^|[\\/])(node_modules|\.git|dist|build|\.next|\.vibepatch|coverage|\.turbo|\.cache)([\\/]|$)/;

export interface WatchHandle { close(): void; rescan(): Promise<Delta> }

/** Re-scan on file changes (debounced) and report only what changed since the last scan. */
export function watchProject(root: string, o: {
  minSeverity?: Severity; debounceMs?: number;
  onDelta: (d: Delta, changed: string[]) => void; onError?: (e: unknown) => void;
}): WatchHandle {
  let prev = scan({ root, minSeverity: o.minSeverity }).findings;
  o.onDelta({ added: prev, resolved: [], total: prev.length }, []);
  const changed = new Set<string>();
  let timer: NodeJS.Timeout | undefined;
  const run = async (): Promise<Delta> => {
    const files = [...changed]; changed.clear();
    try {
      const next = scan({ root, minSeverity: o.minSeverity }).findings;
      const d = diffFindings(prev, next); prev = next;
      if (files.length || d.added.length || d.resolved.length) o.onDelta(d, files);
      return d;
    } catch (e) { o.onError?.(e); return { added: [], resolved: [], total: prev.length }; }
  };
  const onChange = (rel: string) => {
    if (!rel || SKIP.test(rel)) return;
    changed.add(rel.split(path.sep).join("/"));
    clearTimeout(timer);
    timer = setTimeout(() => { void run(); }, o.debounceMs ?? 400);
  };
  const stop = watchTree(root, onChange);
  return { close: () => { clearTimeout(timer); stop(); }, rescan: run };
}

/** Recursive fs.watch where the platform has it; one watcher per directory where it does not (Linux on Node 18). */
function watchTree(root: string, onChange: (rel: string) => void): () => void {
  try {
    const w = fs.watch(root, { recursive: true }, (_ev, name) => { if (name) onChange(name.toString()); });
    return () => w.close();
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== "ERR_FEATURE_UNAVAILABLE_ON_PLATFORM") throw e;
  }
  const watchers = new Map<string, fs.FSWatcher>();
  const add = (dir: string) => {
    if (watchers.has(dir) || SKIP.test(path.relative(root, dir))) return;
    let w: fs.FSWatcher;
    try {
      w = fs.watch(dir, (_ev, name) => {
        if (!name) return;
        const full = path.join(dir, name.toString());
        onChange(path.relative(root, full));
        try { if (fs.statSync(full).isDirectory()) addTree(full); } catch { /* removed again */ }
      });
    } catch { return; }
    w.on("error", () => { watchers.delete(dir); });
    watchers.set(dir, w);
  };
  const addTree = (dir: string) => {
    add(dir);
    let entries: fs.Dirent[] = [];
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const e of entries) if (e.isDirectory()) addTree(path.join(dir, e.name));
  };
  addTree(root);
  return () => { for (const w of watchers.values()) w.close(); watchers.clear(); };
}
