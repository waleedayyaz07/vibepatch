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
  const watcher = fs.watch(root, { recursive: true }, (_ev, name) => {
    if (!name || SKIP.test(name)) return;
    changed.add(name.toString().split(path.sep).join("/"));
    clearTimeout(timer);
    timer = setTimeout(() => { void run(); }, o.debounceMs ?? 400);
  });
  return { close: () => { clearTimeout(timer); watcher.close(); }, rescan: run };
}
