import crypto from "node:crypto";
import type { Project } from "../core/types.js";
import type { AppModel } from "../model/appModel.js";
import { Client, type HttpResult } from "./http.js";

export interface SbTarget { url: string; anonKey?: string; host: string }

function jwtRole(jwt: string): string | undefined {
  const p = jwt.split(".");
  if (p.length !== 3) return undefined;
  try { return JSON.parse(Buffer.from(p[1].replace(/-/g, "+").replace(/_/g, "/"), "base64").toString()).role; } catch { return undefined; }
}

export function discoverSupabase(project: Project): SbTarget[] {
  const urls = new Set<string>();
  const keys: string[] = [];
  const add = (v: string) => {
    const m = /^https?:\/\/[a-z0-9-]+\.supabase\.(co|in|net)\/?$/i.exec(v.trim());
    if (m) urls.add(v.trim().replace(/\/$/, ""));
    if (/^https?:\/\/(localhost|127\.0\.0\.1|\[::1\]):\d+\/?$/.test(v.trim())) urls.add(v.trim().replace(/\/$/, ""));
  };
  for (const vars of project.env.values()) {
    for (const [k, v] of vars) {
      if (/SUPABASE.*URL/i.test(k)) add(v);
      if (/(ANON|PUBLISHABLE)/i.test(k) && v.length > 20) keys.push(v);
    }
  }
  for (const f of project.files) {
    if (!/\.(ts|tsx|js|jsx|mjs|json|toml)$/.test(f.ext)) continue;
    for (const m of f.text.matchAll(/["'`](https:\/\/[a-z0-9-]+\.supabase\.(?:co|in|net))["'`]/gi)) urls.add(m[1]);
    for (const m of f.text.matchAll(/["'`](eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})["'`]/g)) if (jwtRole(m[1]) === "anon") keys.push(m[1]);
    for (const m of f.text.matchAll(/["'`](sb_publishable_[A-Za-z0-9_-]{20,})["'`]/g)) keys.push(m[1]);
  }
  if (project.fileByPath.has("supabase/config.toml")) urls.add("http://127.0.0.1:54321");
  const anon = keys.find((k) => jwtRole(k) === "anon") ?? keys.find((k) => k.startsWith("sb_publishable_")) ?? keys[0];
  return [...urls].map((url) => ({ url, anonKey: anon, host: new URL(url).hostname.toLowerCase() }));
}

export function authHeaders(key?: string, bearer?: string): Record<string, string> {
  const h: Record<string, string> = { accept: "application/json" };
  if (key) h.apikey = key;
  const token = bearer ?? (key && !key.startsWith("sb_") ? key : undefined);
  if (token) h.authorization = `Bearer ${token}`;
  return h;
}

export type ReadOutcome =
  | { kind: "readable"; rows: number; total?: number; columns: string[]; sample?: Record<string, unknown> }
  | { kind: "empty"; total?: number }
  | { kind: "denied"; code?: string }
  | { kind: "missing" }
  | { kind: "error"; status: number };

export async function probeRead(c: Client, t: SbTarget, table: string, bearer?: string): Promise<ReadOutcome> {
  const r = await c.request(`${t.url}/rest/v1/${encodeURIComponent(table)}?select=*&limit=20`, {
    headers: { ...authHeaders(t.anonKey, bearer), prefer: "count=exact" },
  });
  return classifyRead(r);
}

export function classifyRead(r: HttpResult): ReadOutcome {
  if (r.status === 200 && Array.isArray(r.json)) {
    const total = parseTotal(r.headers.get("content-range"));
    if (r.json.length === 0) return { kind: "empty", total };
    const first = r.json[0] as Record<string, unknown>;
    return { kind: "readable", rows: r.json.length, total, columns: Object.keys(first), sample: first };
  }
  if (r.status === 401 || r.status === 403 || r.json?.code === "42501") return { kind: "denied", code: r.json?.code };
  if (r.status === 404 || r.json?.code === "PGRST205" || r.json?.code === "42P01") return { kind: "missing" };
  return { kind: "error", status: r.status };
}

function parseTotal(range: string | null): number | undefined {
  const m = /\/(\d+)$/.exec(range ?? "");
  return m ? Number(m[1]) : undefined;
}

export type WriteOutcome =
  | { kind: "inserted"; cleaned: boolean; id?: unknown }
  | { kind: "allowed-by-policy"; code: string }
  | { kind: "denied"; code?: string }
  | { kind: "error"; status: number };

/** Insert an empty row. 201 = writable. A constraint error (23xxx) means the RLS check already passed. */
export async function probeInsert(c: Client, t: SbTarget, table: string, bearer?: string, body: Record<string, unknown> = {}): Promise<WriteOutcome> {
  const r = await c.request(`${t.url}/rest/v1/${encodeURIComponent(table)}`, {
    method: "POST",
    headers: { ...authHeaders(t.anonKey, bearer), "content-type": "application/json", prefer: "return=representation" },
    body: JSON.stringify(body),
  });
  if (r.status === 201 || r.status === 200) {
    const row = Array.isArray(r.json) ? r.json[0] : r.json;
    let cleaned = false;
    const id = row?.id;
    if (id !== undefined) {
      const d = await c.request(`${t.url}/rest/v1/${encodeURIComponent(table)}?id=eq.${encodeURIComponent(String(id))}`, { method: "DELETE", headers: authHeaders(t.anonKey, bearer) });
      cleaned = d.status === 204 || d.status === 200;
    }
    return { kind: "inserted", cleaned, id };
  }
  const code: string | undefined = r.json?.code;
  if (code && /^23/.test(code)) return { kind: "allowed-by-policy", code };
  if (r.status === 401 || r.status === 403 || code === "42501") return { kind: "denied", code };
  return { kind: "error", status: r.status };
}

export async function discoverTables(c: Client, t: SbTarget): Promise<{ tables: string[]; rpcs: string[]; exposed: boolean }> {
  const r = await c.request(`${t.url}/rest/v1/`, { headers: authHeaders(t.anonKey) });
  if (r.status !== 200 || !r.json) return { tables: [], rpcs: [], exposed: false };
  const paths = Object.keys(r.json.paths ?? {});
  const tables = paths.filter((p) => /^\/[^/]+$/.test(p) && p !== "/").map((p) => p.slice(1));
  const rpcs = paths.filter((p) => p.startsWith("/rpc/")).map((p) => p.slice(5));
  return { tables, rpcs, exposed: tables.length + rpcs.length > 0 };
}

export interface StorageOutcome { bucket: string; listable: boolean; objects?: number }

export async function probeStorage(c: Client, t: SbTarget, bucketsHint: string[]): Promise<{ buckets: string[]; outcomes: StorageOutcome[] }> {
  const out: StorageOutcome[] = [];
  const list = await c.request(`${t.url}/storage/v1/bucket`, { headers: authHeaders(t.anonKey) });
  const names = new Set<string>(bucketsHint);
  if (list.status === 200 && Array.isArray(list.json)) for (const b of list.json) if (b?.name) names.add(b.name);
  for (const bucket of names) {
    const r = await c.request(`${t.url}/storage/v1/object/list/${encodeURIComponent(bucket)}`, {
      method: "POST",
      headers: { ...authHeaders(t.anonKey), "content-type": "application/json" },
      body: JSON.stringify({ prefix: "", limit: 5, offset: 0 }),
    });
    out.push({ bucket, listable: r.status === 200 && Array.isArray(r.json) && r.json.length > 0, objects: Array.isArray(r.json) ? r.json.length : undefined });
  }
  return { buckets: [...names], outcomes: out };
}

export async function signupTestUser(c: Client, t: SbTarget): Promise<{ token?: string; id?: string; email: string; note?: string }> {
  const email = `vibepatch-${crypto.randomBytes(5).toString("hex")}@example.com`;
  const password = `Vs-${crypto.randomBytes(18).toString("base64url")}`;
  const r = await c.request(`${t.url}/auth/v1/signup`, {
    method: "POST",
    headers: { ...authHeaders(t.anonKey), "content-type": "application/json" },
    body: JSON.stringify({ email, password }),
  });
  const token = r.json?.access_token ?? r.json?.session?.access_token;
  const id = r.json?.user?.id ?? r.json?.id;
  if (!token) {
    const code = r.json?.error_code as string | undefined;
    const why =
      code === "email_provider_disabled" ? "the Email sign-in provider is turned off in this project's Auth settings"
      : code === "signup_disabled" ? "sign-ups are disabled in this project"
      : code === "over_email_send_rate_limit" ? "Supabase's email rate limit was hit; wait a while or use --token"
      : r.json?.user ? "email confirmation is required (turn off \"Confirm email\" in Auth settings for a test project)"
      : `the server answered ${r.status}${r.json?.msg ? `: ${String(r.json.msg).slice(0, 80)}` : ""}`;
    return { email, id, note: `Signup did not return a session: ${why}. Or pass an existing test user's JWT with --token.` };
  }
  return { token, id, email };
}

export async function whoAmI(c: Client, t: SbTarget, token: string): Promise<string | undefined> {
  const r = await c.request(`${t.url}/auth/v1/user`, { headers: authHeaders(t.anonKey, token) });
  return r.json?.id;
}

export function guessOwnerColumn(model: AppModel, table: string, columns: string[]): string | undefined {
  const t = model.sql.tables.get(`public.${table}`);
  if (t?.ownerColumn) return t.ownerColumn;
  return columns.find((c) => /^(user_id|owner_id|created_by|author_id|profile_id|account_id|uid|member_id|customer_id)$/i.test(c));
}
