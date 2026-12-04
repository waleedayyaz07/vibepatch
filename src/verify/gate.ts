import type { Project } from "../core/types.js";

const LOCAL = /^(localhost|127\.0\.0\.1|\[::1\]|::1|0\.0\.0\.0|.*\.localhost)$/i;

export function hostOf(url: string): string {
  try { return new URL(url).hostname.toLowerCase(); } catch { return ""; }
}

export function isLocalHost(host: string): boolean {
  return LOCAL.test(host);
}

/** Hosts that appear in the project's own configuration (env files, code, supabase config). */
export function projectHosts(project: Project): Set<string> {
  const hosts = new Set<string>();
  const re = /https?:\/\/([a-z0-9-]+\.(?:supabase\.(?:co|in|net)|firebaseio\.com|firebaseapp\.com|web\.app|vercel\.app|netlify\.app|onrender\.com|fly\.dev|railway\.app|pages\.dev)|localhost|127\.0\.0\.1)(?::\d+)?/gi;
  for (const f of project.files) {
    if (f.text.length > 600_000) continue;
    let m: RegExpExecArray | null;
    while ((m = re.exec(f.text))) hosts.add(m[1].toLowerCase());
  }
  return hosts;
}

export interface Gate {
  allowed: boolean;
  reason: string;
}

/**
 * Active testing is limited to apps the user owns:
 *  - local hosts are always allowed;
 *  - everything else requires the user to have typed the exact hostname (--i-own <host>);
 *  - Supabase probing additionally requires that the host appears in the project's own config,
 *    so the scanner cannot be pointed at somebody else's Supabase project.
 */
export function checkOwnership(host: string, confirmed: string[], opts: { requireInProject?: Set<string> } = {}): Gate {
  if (!host) return { allowed: false, reason: "invalid URL" };
  if (isLocalHost(host)) return { allowed: true, reason: "local development host" };
  if (opts.requireInProject && !opts.requireInProject.has(host)) {
    return { allowed: false, reason: `${host} does not appear anywhere in this project's own files, so it will not be tested` };
  }
  if (!confirmed.map((c) => c.toLowerCase()).includes(host)) {
    return { allowed: false, reason: `active tests against ${host} need you to confirm ownership: re-run with --i-own ${host}` };
  }
  return { allowed: true, reason: "ownership confirmed by user" };
}
