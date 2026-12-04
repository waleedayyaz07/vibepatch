import http from "node:http";
import type { AddressInfo } from "node:net";
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import { fileURLToPath } from "node:url";

export type Mode = "open" | "owner" | "authed-all";
export interface FakeTable { mode: Mode; rows: Record<string, any>[]; notNull?: boolean }

export interface FakeSupabase {
  url: string;
  port: number;
  tables: Record<string, FakeTable>;
  requests: Array<{ method: string; url: string }>;
  close(): Promise<void>;
}

const body = (req: http.IncomingMessage) => new Promise<string>((res) => { let s = ""; req.on("data", (c) => (s += c)); req.on("end", () => res(s)); });

export async function startFakeSupabase(tables: Record<string, FakeTable>, opts: { publicBucket?: boolean } = {}): Promise<FakeSupabase> {
  const tokens = new Map<string, string>();
  let n = 0;
  const reqs: FakeSupabase["requests"] = [];
  const server = http.createServer(async (req, res) => {
    const u = new URL(req.url!, "http://x");
    reqs.push({ method: req.method!, url: req.url! });
    const send = (status: number, json?: any, headers: Record<string, string> = {}) => {
      res.writeHead(status, { "content-type": "application/json", ...headers });
      res.end(json === undefined ? "" : JSON.stringify(json));
    };
    const auth = (req.headers.authorization ?? "").replace(/^Bearer /, "");
    const user = tokens.get(auth);
    const raw = await body(req);

    if (u.pathname === "/auth/v1/signup" && req.method === "POST") {
      const id = `00000000-0000-4000-8000-${String(++n).padStart(12, "0")}`;
      const token = `tok-${id}`;
      tokens.set(token, id);
      return send(200, { access_token: token, user: { id } });
    }
    if (u.pathname === "/auth/v1/user") return user ? send(200, { id: user }) : send(401, { msg: "no" });
    if (u.pathname === "/rest/v1/" || u.pathname === "/rest/v1") {
      const paths: Record<string, object> = { "/": {} };
      for (const t of Object.keys(tables)) paths["/" + t] = {};
      paths["/rpc/grant_admin"] = {};
      return send(200, { paths });
    }
    if (u.pathname === "/storage/v1/bucket") return send(200, opts.publicBucket ? [{ name: "invoices", public: true }] : []);
    if (u.pathname.startsWith("/storage/v1/object/list/")) {
      return opts.publicBucket && u.pathname.endsWith("/invoices") ? send(200, [{ name: "inv-1.pdf" }]) : send(400, { message: "denied" });
    }
    const m = /^\/rest\/v1\/([^/]+)$/.exec(u.pathname);
    if (!m) return send(404, { message: "not found" });
    const t = tables[m[1]];
    if (!t) return send(404, { code: "PGRST205", message: "no table" });
    const anon = !user;

    if (req.method === "GET") {
      if (t.mode !== "open" && anon) return send(401, { code: "42501", message: "permission denied" });
      let rows = t.mode === "owner" ? t.rows.filter((r) => r.user_id === user) : t.rows;
      const limit = Number(u.searchParams.get("limit") ?? 1000);
      const total = rows.length;
      rows = rows.slice(0, limit);
      const sel = u.searchParams.get("select");
      if (sel && sel !== "*") rows = rows.map((r) => Object.fromEntries(sel.split(",").map((c) => [c, r[c]])));
      return send(200, rows, { "content-range": rows.length ? `0-${rows.length - 1}/${total}` : `*/${total}` });
    }
    if (req.method === "POST") {
      const b = raw ? JSON.parse(raw) : {};
      if (t.mode !== "open" && anon) return send(401, { code: "42501", message: "permission denied" });
      if (t.mode === "owner" && b.user_id !== undefined && b.user_id !== user) return send(403, { code: "42501", message: "new row violates row-level security policy" });
      if (t.notNull) return send(400, { code: "23502", message: "null value violates not-null constraint" });
      const row = { id: `row-${++n}`, ...b };
      t.rows.push(row);
      return send(201, [row]);
    }
    if (req.method === "DELETE") {
      const id = /id=eq\.(.+)/.exec(u.search)?.[1];
      const i = t.rows.findIndex((r) => r.id === id);
      if (i >= 0 && (t.mode === "open" || user)) { t.rows.splice(i, 1); return send(204); }
      return send(204);
    }
    return send(405, {});
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const port = (server.address() as AddressInfo).port;
  return { url: `http://127.0.0.1:${port}`, port, tables, requests: reqs, close: () => new Promise((r) => server.close(() => r())) };
}

export interface FakeWeb { url: string; close(): Promise<void>; hits: string[] }

export async function startFakeWeb(secretJwt: string): Promise<FakeWeb> {
  const hits: string[] = [];
  const server = http.createServer((req, res) => {
    hits.push(`${req.method} ${req.url}`);
    const send = (status: number, text: string, type = "application/json", h: Record<string, string> = {}) => { res.writeHead(status, { "content-type": type, ...h }); res.end(text); };
    if (req.url === "/") return send(200, `<html><script src="/static/app.js"></script></html>`, "text/html");
    if (req.url === "/static/app.js") return send(200, `var a="x";var k="${secretJwt}";\n//# sourceMappingURL=app.js.map`, "application/javascript");
    if (req.url === "/static/app.js.map") return send(200, `{"version":3}`);
    if (req.url!.startsWith("/api/notes/")) return send(404, `{"error":"not found"}`);
    if (req.url === "/api/admin/stats") return send(401, `{"error":"unauthorized"}`);
    return send(404, "{}");
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const port = (server.address() as AddressInfo).port;
  return { url: `http://127.0.0.1:${port}`, hits, close: () => new Promise((r) => server.close(() => r())) };
}

const here = path.dirname(fileURLToPath(import.meta.url));
export const FIXTURES = path.resolve(here, "..", "..", "..", "test", "fixtures");

export function copyFixture(name: string): string {
  const dst = fs.mkdtempSync(path.join(os.tmpdir(), `vibepatch-${name}-`));
  fs.cpSync(path.join(FIXTURES, name), dst, { recursive: true });
  return dst;
}

export function setEnv(root: string, key: string, value: string) {
  const p = path.join(root, ".env");
  const lines = fs.readFileSync(p, "utf8").split("\n").map((l) => (l.startsWith(key + "=") ? `${key}=${value}` : l));
  fs.writeFileSync(p, lines.join("\n"));
}
