import fs from "node:fs";
import path from "node:path";
import type { Severity } from "./types.js";

export interface VibepatchConfig {
  minSeverity?: Severity;
  failOn?: Severity;
  ignore?: { checks?: string[]; ids?: string[]; paths?: string[] };
  severityOverrides?: Record<string, Severity>;
  site?: { url?: string; confirm?: string[]; deep?: boolean };
}

const SEVS = ["info", "low", "medium", "high", "critical"];

/** Reads vibepatch.config.json (or .vibepatch/config.json). Invalid values are reported, never silently used. */
export function loadConfig(root: string): { config: VibepatchConfig; path?: string; errors: string[] } {
  const errors: string[] = [];
  for (const rel of ["vibepatch.config.json", ".vibepatch/config.json"]) {
    const p = path.join(root, rel);
    if (!fs.existsSync(p)) continue;
    let raw: any;
    try { raw = JSON.parse(fs.readFileSync(p, "utf8")); } catch (e: any) { return { config: {}, path: rel, errors: [`${rel}: invalid JSON (${e.message})`] }; }
    const c: VibepatchConfig = {};
    const sev = (v: unknown, name: string): Severity | undefined => { if (v === undefined) return undefined; if (typeof v === "string" && SEVS.includes(v)) return v as Severity; errors.push(`${rel}: ${name} must be one of ${SEVS.join(", ")}`); return undefined; };
    c.minSeverity = sev(raw.minSeverity, "minSeverity");
    c.failOn = sev(raw.failOn, "failOn");
    if (raw.ignore) c.ignore = { checks: arr(raw.ignore.checks), ids: arr(raw.ignore.ids), paths: arr(raw.ignore.paths) };
    if (raw.severityOverrides && typeof raw.severityOverrides === "object") {
      c.severityOverrides = {};
      for (const [k, v] of Object.entries(raw.severityOverrides)) { const s = sev(v, `severityOverrides.${k}`); if (s) c.severityOverrides[k] = s; }
    }
    if (raw.site) c.site = { url: typeof raw.site.url === "string" ? raw.site.url : undefined, confirm: arr(raw.site.confirm), deep: !!raw.site.deep };
    return { config: c, path: rel, errors };
  }
  return { config: {}, errors };
}
const arr = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x) => typeof x === "string") : []);
