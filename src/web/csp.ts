import crypto from "node:crypto";

export type CspMap = Map<string, string[]>;

export function parseCsp(header: string): CspMap {
  const m: CspMap = new Map();
  for (const part of header.split(";")) {
    const toks = part.trim().split(/\s+/).filter(Boolean);
    if (!toks.length) continue;
    const name = toks[0].toLowerCase();
    if (!m.has(name)) m.set(name, toks.slice(1)); // first occurrence wins per spec
  }
  return m;
}

export interface CspIssue { id: string; severity: "high" | "medium" | "low"; message: string }

const effective = (c: CspMap, d: string): string[] | undefined => c.get(d) ?? c.get("default-src");

export function analyzeCsp(header: string, reportOnly = false): CspIssue[] {
  const c = parseCsp(header);
  const out: CspIssue[] = [];
  const add = (id: string, severity: CspIssue["severity"], message: string) => out.push({ id, severity, message });
  const script = effective(c, "script-src");
  if (!script) add("no-script-src", "high", "No script-src or default-src: scripts can be loaded from anywhere.");
  else {
    const hasNonceOrHash = script.some((t) => /^'(nonce-|sha(256|384|512)-)/i.test(t));
    if (script.includes("'unsafe-inline'") && !(hasNonceOrHash && script.includes("'strict-dynamic'")) && !hasNonceOrHash)
      add("script-unsafe-inline", "high", "script-src allows 'unsafe-inline', which cancels most of CSP's XSS protection.");
    if (script.includes("'unsafe-eval'")) add("script-unsafe-eval", "medium", "script-src allows 'unsafe-eval' (eval/new Function).");
    for (const t of script) {
      if (t === "*" || t === "http:" || t === "https:" || t === "data:") add("script-wildcard", "high", `script-src contains ${t}, which allows scripts from arbitrary origins.`);
      else if (/^(https?:\/\/)?\*\.[a-z0-9.-]+$/i.test(t) && !/^\*\.(?:[a-z0-9-]+)\.[a-z]{2,}$/i.test(t.replace(/^https?:\/\//, ""))) add("script-wildcard", "medium", `script-src contains a broad wildcard ${t}.`);
      if (/(?:^|\/\/)(?:[^/]*\.)?(?:googleapis\.com|cloudfront\.net|amazonaws\.com|cdnjs\.cloudflare\.com|cdn\.jsdelivr\.net|unpkg\.com|ajax\.googleapis\.com|rawgit\.com|githubusercontent\.com)(?:\/|$)/i.test(t) && !/\/[^/]+\//.test(t.replace(/^https?:\/\//, "")))
        add("script-jsonp-host", "medium", `script-src allows ${t}, a host that serves attacker-usable scripts (JSONP/Angular gadgets); pin a full path or use hashes/nonces.`);
    }
  }
  const obj = effective(c, "object-src");
  if (!obj || obj.includes("*") || obj.some((t) => /^https?:$/.test(t))) add("object-src", "medium", "object-src is not 'none' (plugins can execute content).");
  if (!c.has("base-uri")) add("base-uri", "low", "No base-uri: injected <base> tags can hijack relative script URLs.");
  if (!c.has("frame-ancestors") && !reportOnly) add("frame-ancestors", "low", "No frame-ancestors: the page can be framed (clickjacking) unless X-Frame-Options is set.");
  if (!c.has("form-action")) add("form-action", "low", "No form-action: injected forms can post data to any origin.");
  const style = effective(c, "style-src");
  if (style?.includes("'unsafe-inline'") && !style.some((t) => /^'(nonce|sha)/.test(t))) add("style-unsafe-inline", "low", "style-src allows 'unsafe-inline' (CSS injection / data exfiltration).");
  if (!c.has("upgrade-insecure-requests") && !c.has("block-all-mixed-content")) add("mixed", "low", "No upgrade-insecure-requests directive.");
  return out;
}

export const sha256 = (s: string) => `'sha256-${crypto.createHash("sha256").update(s, "utf8").digest("base64")}'`;

export interface CspInputs {
  inlineScripts: string[];
  inlineStyles?: string[];
  scriptHosts: string[]; // origins of external scripts
  styleHosts: string[];
  fontHosts: string[];
  imgHosts: string[];
  connectHosts: string[];
  frameHosts: string[];
  hasInlineStyleAttrs: boolean;
  hasInlineHandlers: boolean;
}

/** Build a CSP that matches what the page actually loads. Inline scripts are allowed by hash, never 'unsafe-inline'. */
export function buildCsp(i: CspInputs): { header: string; notes: string[] } {
  const uniq = (a: string[]) => [...new Set(a.filter(Boolean))].sort();
  const notes: string[] = [];
  const script = ["'self'", ...i.inlineScripts.map(sha256), ...uniq(i.scriptHosts)];
  if (i.hasInlineHandlers) notes.push("Inline event handlers (onclick=…) cannot be allowed safely by CSP; they will stop working. Move them to addEventListener.");
  const style = ["'self'", ...uniq(i.styleHosts)];
  // A hash/nonce makes browsers ignore 'unsafe-inline', so use one or the other, never both.
  if (i.hasInlineStyleAttrs) { style.push("'unsafe-inline'"); notes.push("style=\"…\" attributes require 'unsafe-inline' in style-src (low risk, but not zero). Move them into a stylesheet to remove it."); }
  else if (i.inlineStyles?.length) style.push(...i.inlineStyles.map(sha256));
  const d: Array<[string, string[]]> = [
    ["default-src", ["'self'"]],
    ["script-src", script],
    ["style-src", [...new Set(style)]],
    ["img-src", ["'self'", "data:", ...uniq(i.imgHosts)]],
    ["font-src", ["'self'", ...uniq(i.fontHosts)]],
    ["connect-src", ["'self'", ...uniq(i.connectHosts)]],
    ["frame-src", i.frameHosts.length ? uniq(i.frameHosts) : ["'none'"]],
    ["object-src", ["'none'"]],
    ["base-uri", ["'self'"]],
    ["form-action", ["'self'"]],
    ["frame-ancestors", ["'none'"]],
    ["upgrade-insecure-requests", []],
  ];
  notes.push("Inline script hashes change whenever you edit the inline script - re-run `vibepatch headers` after changing it.");
  return { header: d.map(([k, v]) => [k, ...v].join(" ")).join("; "), notes };
}
