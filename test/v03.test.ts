import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { scan } from "../src/core/engine.js";
import { runFixFlow } from "../src/fix/flow.js";
import { verify } from "../src/verify/index.js";
import { mergeVercelJson, addNextHeaders } from "../src/web/headers.js";

export function proj(files: Record<string, string>): string {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "vibepatch-v03-"));
  for (const [p, t] of Object.entries(files)) { fs.mkdirSync(path.dirname(path.join(root, p)), { recursive: true }); fs.writeFileSync(path.join(root, p), t); }
  return root;
}
const io = { write: () => {}, ask: async () => "" };
const PAGE = `<!doctype html><html><head><title>t</title></head><body><script>document.title="x";</script></body></html>`;
const fixAll = (root: string) => runFixFlow(scan({ root, minSeverity: "info" }), { yes: true, risks: ["safe", "review"], prompter: io, style: { color: false } });

test("static hardening writes the right config for each host and the re-scan is clean", async () => {
  // vercel.json: merged, existing settings preserved
  let root = proj({ "index.html": PAGE, "vercel.json": JSON.stringify({ cleanUrls: true, headers: [{ source: "/(.*)", headers: [{ key: "X-Custom", value: "1" }] }] }) });
  await fixAll(root);
  const v = JSON.parse(fs.readFileSync(path.join(root, "vercel.json"), "utf8"));
  assert.equal(v.cleanUrls, true);
  const keys = v.headers[0].headers.map((h: any) => h.key);
  assert.ok(keys.includes("X-Custom") && keys.includes("Content-Security-Policy") && keys.includes("X-Content-Type-Options"));
  assert.ok(!scan({ root, minSeverity: "info" }).findings.some((f) => f.checkId === "web/static-hardening"));
  // netlify.toml
  root = proj({ "index.html": PAGE, "netlify.toml": "[build]\n  publish = \".\"\n" });
  await fixAll(root);
  const toml = fs.readFileSync(path.join(root, "netlify.toml"), "utf8");
  assert.match(toml, /\[build\]/); assert.match(toml, /\[\[headers\]\]/); assert.match(toml, /Content-Security-Policy = "default-src 'self'/);
  assert.ok(!scan({ root, minSeverity: "info" }).findings.some((f) => f.checkId === "web/static-hardening"));
  // nginx: snippet file + manual include step
  root = proj({ "index.html": PAGE, "nginx.conf": "server { listen 80; }" });
  const f = scan({ root, minSeverity: "info" }).findings.find((x) => x.checkId === "web/static-hardening")!;
  assert.equal(f.fix!.edits[0].file, "vibepatch-nginx.conf");
  assert.ok(f.fix!.manualSteps!.some((m) => /include/.test(m)));
  // apache append keeps existing content
  root = proj({ "index.html": PAGE, ".htaccess": "ErrorDocument 404 /404.html\n" });
  await fixAll(root);
  const ht = fs.readFileSync(path.join(root, ".htaccess"), "utf8");
  assert.ok(ht.startsWith("ErrorDocument 404") && /RewriteRule/.test(ht));
});

test("vercel merge replaces same-named headers and rejects invalid JSON", () => {
  const out = JSON.parse(mergeVercelJson(JSON.stringify({ headers: [{ source: "/(.*)", headers: [{ key: "x-frame-options", value: "SAMEORIGIN" }] }] }), { hsts: false }));
  assert.equal(out.headers[0].headers.filter((h: any) => h.key.toLowerCase() === "x-frame-options").length, 1);
  assert.equal(out.headers[0].headers.find((h: any) => h.key === "X-Frame-Options").value, "DENY");
  assert.throws(() => mergeVercelJson("{nope", { hsts: false }));
});

test("Next.js: headers() is inserted into next.config and the finding resolves", async () => {
  for (const cfg of ["/** @type {import('next').NextConfig} */\nconst nextConfig = {\n  reactStrictMode: true,\n};\nmodule.exports = nextConfig;\n", "export default {\n  images: {},\n};\n", "module.exports = {\n  reactStrictMode: true,\n};\n"]) {
    const root = proj({ "package.json": JSON.stringify({ dependencies: { next: "14.2.25" } }), "next.config.js": cfg });
    const before = scan({ root, minSeverity: "info" }).findings.filter((f) => f.checkId === "web/next-headers");
    assert.equal(before.length, 1);
    await fixAll(root);
    const out = fs.readFileSync(path.join(root, "next.config.js"), "utf8");
    assert.match(out, /async headers\(\)/);
    assert.ok(out.includes("reactStrictMode") || out.includes("images"));
    assert.equal(scan({ root, minSeverity: "info" }).findings.filter((f) => f.checkId === "web/next-headers").length, 0);
  }
  assert.equal(addNextHeaders("module.exports = { async headers() { return [] } }", { hsts: false }), undefined, "never double-insert");
  const none = proj({ "package.json": JSON.stringify({ dependencies: { next: "14.2.25" } }) });
  assert.equal(scan({ root: none, minSeverity: "info" }).findings.find((f) => f.checkId === "web/next-headers")!.fix!.edits[0].file, "next.config.js");
});

test("verify finds a secret pasted into an inline <script> of the deployed page", async () => {
  const srv = http.createServer((_q, s) => { s.writeHead(200, { "content-type": "text/html" }); s.end(`<html><body><script>const k = "sk_live_${"Zq9xW8vU7tS6rQ5pO4nM3lK2"}";</script></body></html>`); });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(srv.address() as any).port}`;
  try {
    const root = proj({ "package.json": JSON.stringify({ dependencies: { next: "14.2.25" } }), "app/page.tsx": "export default function P(){return null}" });
    const rep = await verify(scan({ root, minSeverity: "info" }), { baseUrl: base, confirm: [], allowWrites: false, signup: false, rps: 200 });
    const hit = rep.added.find((f) => f.checkId === "verify/secret-in-bundle" && /inline/.test(f.title));
    assert.ok(hit && hit.severity === "critical" && hit.proof);
    assert.ok(!JSON.stringify(hit).includes("Zq9xW8vU7tS6rQ5pO4nM3lK2"));
  } finally { await new Promise<void>((r) => srv.close(() => r())); }
});

import { triage, runReal, loadLabels } from "../src/benchmark/real.js";

test("confidence tuning: proven > pattern; docs paths down-weighted; reasons recorded; ordering by priority", () => {
  const root = proj({
    "package.json": JSON.stringify({ dependencies: { next: "14.2.25" } }),
    "app/api/a/route.ts": `import { createClient } from "@supabase/supabase-js";\nconst a = createClient(process.env.U!, process.env.SUPABASE_SERVICE_ROLE_KEY!);\nexport async function GET() { const { data } = await a.from("t").select("*"); return Response.json(data); }`,
    "examples/api/route.ts": `import { createClient } from "@supabase/supabase-js";\nconst a = createClient(process.env.U!, process.env.SUPABASE_SERVICE_ROLE_KEY!);\nexport async function GET() { const { data } = await a.from("t").select("*"); return Response.json(data); }`,
    "src/c.ts": `export const apiSecret = "k8Jd93hFq02LmZx7PvT1wQa5Rb";`,
  });
  const f = scan({ root, minSeverity: "info" }).findings;
  const main = f.find((x) => x.checkId === "authz/missing-auth" && x.locations[0].file.startsWith("app/"))!;
  const ex = f.find((x) => x.checkId === "authz/missing-auth" && x.locations[0].file.startsWith("examples/"));
  assert.ok(main && main.priority! > 0);
  if (ex) { assert.ok(ex.confidence < main.confidence); assert.ok(ex.confidenceNotes!.some((n) => /examples/.test(n))); assert.ok(ex.priority! < main.priority!); }
  const gen = f.find((x) => x.checkId === "secrets/generic")!;
  assert.ok(gen.confidence <= 0.7);
  for (let i = 1; i < f.length; i++) assert.ok((f[i - 1].priority ?? 0) >= (f[i].priority ?? 0), "sorted by priority");
});

test("real-corpus tooling: triage writes unreviewed labels, verdicts drive precision/recall, new findings are flagged", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vs-corpus-"));
  const mk = (n: string, files: Record<string, string>) => { for (const [p, t] of Object.entries(files)) { fs.mkdirSync(path.dirname(path.join(dir, n, p)), { recursive: true }); fs.writeFileSync(path.join(dir, n, p), t); } };
  mk("appA", { "package.json": JSON.stringify({ dependencies: { next: "14.2.20" } }), "vite.config.ts": "export default { envPrefix: '' }" });
  mk("appB", { "package.json": JSON.stringify({ dependencies: { next: "14.2.25" } }) });
  const t = triage(dir);
  assert.ok(t.added >= 2);
  const labels = loadLabels(dir);
  assert.ok(Object.values(labels.apps.appA.findings).every((x) => x.verdict === "unreviewed"));
  let r = runReal(dir);
  assert.equal(r.tp + r.fp, 0); assert.ok(r.unreviewed >= 2);
  // human review: first finding true, second false; one known miss
  const ids = Object.keys(labels.apps.appA.findings);
  labels.apps.appA.findings[ids[0]].verdict = "tp"; labels.apps.appA.findings[ids[1]].verdict = "fp";
  labels.apps.appA.missed.push({ check: "authz/idor", note: "found manually" });
  fs.writeFileSync(path.join(dir, "labels.json"), JSON.stringify(labels));
  r = runReal(dir);
  assert.equal(r.tp, 1); assert.equal(r.fp, 1); assert.equal(r.fn, 1);
  assert.equal(r.precision, 0.5); assert.equal(r.recall, 0.5);
  // new code introduces a finding not in labels.json
  mk("appB", { "vite.config.ts": "export default { envPrefix: '' }" });
  assert.ok(runReal(dir).unlabeled >= 1);
});

import { registryFindings } from "../src/integrations/registry.js";
import { loadProject } from "../src/core/project.js";

const NEXT = JSON.stringify({ dependencies: { next: "14.2.25" } });
const ids = (root: string, check: string) => scan({ root, minSeverity: "info" }).findings.filter((f) => f.checkId === check);

test("auth flows: predictable reset token, short OTP, no expiry, token leak, login throttling, enumeration, plaintext passwords", () => {
  const root = proj({
    "package.json": NEXT,
    "app/api/auth/forgot/route.ts": `export async function POST(req: Request) { const { email } = await req.json(); const token = Math.random().toString(36).slice(2); await db.save(email, token); return Response.json({ token, message: "User not found" }); }`,
    "app/api/auth/login/route.ts": `import bcrypt from "bcrypt";\nexport async function POST(req: Request) { const { email, password } = await req.json(); const u = await db.find(email); if (!u) return Response.json({ error: "User not found" }, { status: 404 }); if (!(await bcrypt.compare(password, u.hash))) return Response.json({ error: "bad" }, { status: 401 }); return Response.json({ ok: true }); }`,
    "app/api/auth/otp/route.ts": `export async function POST(req: Request) { const code = Math.floor(1000 + Math.random() * 9000); await send(code); return Response.json({ ok: true }); }`,
    "lib/login.ts": `export function check(user: any, body: any) { return user.password === body.password; }`,
    "lib/oauth.ts": `export const url = "https://github.com/login/oauth/authorize?client_id=" + process.env.GH_ID + "&redirect_uri=" + new URLSearchParams(location.search).get("x");`,
  });
  const t = ids(root, "auth/flows").map((f) => f.title).join(" | ");
  for (const re of [/predictable source/, /short one-time code/, /never expires|may return the reset token/, /no rate limit or lockout/, /reveals whether/, /plain text/, /without a state parameter/]) assert.match(t, re, t);
});

test("auth flows: safe implementations are quiet", () => {
  const root = proj({
    "package.json": JSON.stringify({ dependencies: { next: "14.2.25", "@upstash/ratelimit": "1.0.0" } }),
    "app/api/auth/forgot/route.ts": `import crypto from "crypto";\nimport { Ratelimit } from "@upstash/ratelimit";\nexport async function POST(req: Request) { const rl = new Ratelimit({} as any); const { email } = await req.json(); const token = crypto.randomBytes(32).toString("hex"); const expiresAt = Date.now() + 3600_000; await db.save(email, token, expiresAt); await sendEmail(email, token); return Response.json({ message: "If that email exists, we sent a link" }); }`,
    "app/api/auth/login/route.ts": `import bcrypt from "bcrypt";\nimport { Ratelimit } from "@upstash/ratelimit";\nexport async function POST(req: Request) { const limiter = new Ratelimit({} as any); const { email, password } = await req.json(); const u = await db.find(email); if (!u || !(await bcrypt.compare(password, u.hash))) return Response.json({ error: "Invalid credentials" }, { status: 401 }); return Response.json({ ok: true }); }`,
  });
  assert.deepEqual(ids(root, "auth/flows").filter((f) => f.severity !== "info").map((f) => f.title), []);
});

test("cost abuse: open email relay, unthrottled SMS/signup/paid APIs; authed+limited is quiet", () => {
  const root = proj({
    "package.json": NEXT,
    "app/api/contact/route.ts": `import { Resend } from "resend";\nconst resend = new Resend(process.env.R!);\nexport async function POST(req: Request) { const { to, body } = await req.json(); await resend.emails.send({ from: "a@b.c", to, subject: "hi", text: body }); return Response.json({ ok: true }); }`,
    "app/api/image/route.ts": `import Replicate from "replicate";\nconst replicate = new Replicate();\nexport async function POST(req: Request) { const { prompt } = await req.json(); const out = await replicate.run("x/y", { input: { prompt } }); return Response.json(out); }`,
    "app/api/signup/route.ts": `export async function POST(req: Request) { const { email } = await req.json(); await admin.auth.admin.createUser({ email }); return Response.json({ ok: true }); }`,
    "app/api/upload/route.ts": `export async function POST(req: Request) { const f = (await req.formData()).get("file") as File; await save(f); return Response.json({ ok: true }); }`,
    "app/api/ok/route.ts": `import { auth } from "@clerk/nextjs/server";\nimport { Ratelimit } from "@upstash/ratelimit";\nexport async function POST(req: Request) { const { userId } = auth(); if (!userId) return new Response("no", { status: 401 }); const rl = new Ratelimit({} as any); await resend.emails.send({ from: "a@b.c", to: "me@x.com", subject: "x" }); return Response.json({}); }`,
  });
  const f = ids(root, "abuse/cost");
  const by = (file: string) => f.filter((x) => x.locations[0].file === file);
  assert.equal(by("app/api/contact/route.ts")[0].severity, "high");
  assert.match(by("app/api/contact/route.ts")[0].title, /recipient chosen by the caller/);
  assert.ok(by("app/api/image/route.ts").length && by("app/api/signup/route.ts").length && by("app/api/upload/route.ts").length);
  assert.equal(by("app/api/ok/route.ts").length, 0);
});

test("Appwrite: setKey in client, any() write permissions", () => {
  const root = proj({
    "package.json": JSON.stringify({ dependencies: { appwrite: "14.0.0", react: "18.3.1" } }),
    "src/lib/appwrite.ts": `import { Client } from "appwrite";\nexport const client = new Client().setEndpoint("https://x").setProject("p").setKey("standard_abcdef1234567890abcdef");`,
    "appwrite.json": JSON.stringify({ collections: [{ name: "orders", $permissions: ['read("any")', 'create("any")', 'delete("any")'] }, { name: "posts", $permissions: ['read("any")'] }, { name: "secrets_notes", $permissions: ['read("any")'] }, { name: "ok", $permissions: ['read("users")', 'create("users")'] }] }),
  });
  const f = ids(root, "appwrite/permissions");
  const t = f.map((x) => x.title).join(" | ");
  assert.match(t, /API key is used in browser code/);
  assert.match(t, /"orders" lets anyone create\/delete/);
  assert.equal(f.find((x) => /"posts"/.test(x.title))!.severity, "info");
  assert.ok(f.find((x) => /secrets_notes/.test(x.title))!.severity === "high");
  assert.ok(!f.some((x) => /"ok"/.test(x.title)));
});

test("PocketBase: public rules, any-logged-in rules, admin credentials in client", () => {
  const root = proj({
    "package.json": JSON.stringify({ dependencies: { pocketbase: "0.21.0", react: "18.3.1" } }),
    "pb_schema.json": JSON.stringify([{ name: "orders", listRule: "", viewRule: "", createRule: "@request.auth.id != ''", updateRule: "", deleteRule: null }, { name: "messages", listRule: null, updateRule: "@request.auth.id != \"\"", deleteRule: "user = @request.auth.id" }, { name: "posts", listRule: "", viewRule: "" }]),
    "src/pb.ts": `import PocketBase from "pocketbase";\nconst pb = new PocketBase("/");\nawait pb.admins.authWithPassword("admin@x.com", "hunter2hunter2");`,
  });
  const f = ids(root, "pocketbase/rules");
  const t = f.map((x) => `${x.severity}:${x.title}`).join(" | ");
  assert.match(t, /critical:PocketBase collection "orders" has a public updateRule/);
  assert.match(t, /high:PocketBase collection "orders" has a public listRule/);
  assert.match(t, /high:PocketBase "messages" updateRule only requires being logged in/);
  assert.match(t, /critical:PocketBase admin credentials/);
  assert.equal(f.find((x) => /"posts" has a public listRule/.test(x.title))!.severity, "info");
  assert.ok(!f.some((x) => /deleteRule/.test(x.title) && /messages/.test(x.title)));
});

test("Convex: unauthenticated mutation, trusting userId, safe authed function", () => {
  const root = proj({
    "package.json": JSON.stringify({ dependencies: { convex: "1.16.0" } }),
    "convex/tasks.ts": `import { query, mutation, internalMutation } from "./_generated/server";\nimport { v } from "convex/values";\nexport const list = query({ args: {}, handler: async (ctx) => ctx.db.query("tasks").collect() });\nexport const add = mutation({ args: { text: v.string() }, handler: async (ctx, args) => { await ctx.db.insert("tasks", { text: args.text }); } });\nexport const addFor = mutation({ args: { userId: v.id("users"), text: v.string() }, handler: async (ctx, args) => { await ctx.db.insert("tasks", { owner: args.userId, text: args.text }); } });\nexport const mine = query({ args: {}, handler: async (ctx) => { const id = await ctx.auth.getUserIdentity(); if (!id) throw new Error("no"); return ctx.db.query("tasks").collect(); } });\nexport const cleanup = internalMutation({ args: {}, handler: async (ctx) => {} });`,
  });
  const f = ids(root, "convex/auth");
  const t = f.map((x) => `${x.severity}:${x.title}`).join(" | ");
  assert.match(t, /Convex query "list" is public/);
  assert.match(t, /high:Convex mutation "add" is public/);
  assert.match(t, /trusts a userId sent by the client/);
  assert.ok(!/"mine"/.test(t) && !/cleanup/.test(t));
});

test("npm registry: hallucinated, brand-new, abandoned and deprecated packages; only names are sent", async () => {
  const root = proj({ "package.json": JSON.stringify({ dependencies: { "ghost-pkg-xyz": "1.0.0", "fresh-pkg": "1.0.0", "old-pkg": "1.0.0", "dep-pkg": "1.0.0", "fine-pkg": "1.0.0", lodash: "4.17.21" } }) });
  const now = Date.parse("2026-06-01");
  const day = 86_400_000;
  const docs: Record<string, any> = {
    "fresh-pkg": { time: { created: new Date(now - 5 * day).toISOString(), modified: new Date(now - day).toISOString(), "1.0.0": new Date(now - day).toISOString() }, "dist-tags": { latest: "1.0.0" }, versions: { "1.0.0": {} } },
    "old-pkg": { time: { created: "2018-01-01T00:00:00Z", "1.0.0": "2019-01-01T00:00:00Z" }, "dist-tags": { latest: "1.0.0" }, versions: { "1.0.0": {} } },
    "dep-pkg": { time: { created: "2020-01-01T00:00:00Z", "1.0.0": new Date(now - 100 * day).toISOString() }, "dist-tags": { latest: "1.0.0" }, versions: { "1.0.0": { deprecated: "use other-pkg" } } },
    "fine-pkg": { time: { created: "2020-01-01T00:00:00Z", "1.0.0": new Date(now - 60 * day).toISOString() }, "dist-tags": { latest: "1.0.0" }, versions: { "1.0.0": {} } },
  };
  const urls: string[] = [];
  const fake = (async (u: string) => { urls.push(u); const n = decodeURIComponent(u.split("/").pop()!); return docs[n] ? new Response(JSON.stringify(docs[n])) : new Response("{}", { status: 404 }); }) as any;
  const r = await registryFindings(loadProject(root), { fetch: fake, now });
  const t = r.findings.map((f) => f.title).join(" | ");
  assert.match(t, /"ghost-pkg-xyz" does not exist/);
  assert.match(t, /"fresh-pkg" was first published only 5 days ago/);
  assert.match(t, /"old-pkg" has had no release/);
  assert.match(t, /"dep-pkg" is deprecated/);
  assert.ok(!/fine-pkg/.test(t) && !urls.some((u) => /lodash/.test(u)), "popular and healthy packages are not flagged or queried");
  assert.ok(urls.every((u) => u.startsWith("https://registry.npmjs.org/")));
  const off = await registryFindings(loadProject(root), { fetch: (async () => { throw new Error("x"); }) as any });
  assert.equal(off.findings.length, 0); assert.match(off.error!, /unreachable/);
});
