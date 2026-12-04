import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import http from "node:http";
import { scan } from "../src/core/engine.js";
import { tierOf } from "../src/core/tier.js";
import { train, predict, applyClassifier, usable, featuresOf, crossValidate } from "../src/core/classifier.js";
import { saveBaseline, newSinceBaseline } from "../src/integrations/baseline.js";

async function mk(files: Record<string, string>) {
  const d = await fs.mkdtemp(path.join(os.tmpdir(), "vs-r-"));
  for (const [rel, body] of Object.entries(files)) { await fs.mkdir(path.dirname(path.join(d, rel)), { recursive: true }); await fs.writeFile(path.join(d, rel), body); }
  return d;
}
const dep = (r: any, name: string) => r.findings.find((f: any) => f.checkId === "deps/vulnerable" && f.title.startsWith(name + "@"));

test("reachability: used vulnerable function stays high-trust; unimported / dev-only / other-API / missing-feature are demoted", async () => {
  const d = await mk({
    "package.json": JSON.stringify({ dependencies: { lodash: "4.17.15", moment: "2.24.0", marked: "0.3.5", next: "15.0.0", underscore: "1.9.1" }, devDependencies: { handlebars: "4.0.5" } }),
    "src/a.ts": 'import { template } from "lodash";\nexport const t = template("<%= x %>");\n',
    "src/b.ts": 'import _ from "underscore";\nexport const u = _.map([1], (x) => x);\n',
    "src/c.test.ts": 'import Handlebars from "handlebars";\nHandlebars.compile("x");\n',
  });
  const r: any = scan({ root: d, minSeverity: "info" } as any);
  assert.match(dep(r, "lodash").confidenceNotes.join(), /api-used/);
  assert.ok(dep(r, "lodash").confidence >= 0.9);
  assert.match(dep(r, "moment").confidenceNotes.join(), /unimported/);
  assert.ok(dep(r, "moment").confidence <= 0.4);
  assert.match(dep(r, "underscore").confidenceNotes.join(), /imported-other-api/);
  assert.match(dep(r, "handlebars").confidenceNotes.join(), /dev-only/);
  assert.match(dep(r, "next").confidenceNotes.join(), /precondition-missing/);
  assert.equal(tierOf(dep(r, "lodash")), "likely");
  assert.equal(tierOf(dep(r, "moment")), "review");
});

test("reachability: next middleware advisory stays when a middleware file exists; instance-method APIs (res.redirect) are found without importing express", async () => {
  const d = await mk({
    "package.json": JSON.stringify({ dependencies: { next: "15.0.0", express: "4.16.4" } }),
    "middleware.ts": "export function middleware() {}\n",
    "app/page.tsx": 'import Link from "next/link";\nexport default () => null;\n',
    "server/index.js": 'const express = require("express");\nconst app = express();\n',
    "server/routes.js": "module.exports = (res) => res.redirect('/x');\n",
  });
  const r: any = scan({ root: d, minSeverity: "info" } as any);
  assert.ok(!/precondition-missing/.test(dep(r, "next").confidenceNotes.join()));
  assert.match(dep(r, "express").confidenceNotes.join(), /api-used/);
});

test("corroboration: an unauthenticated route that also builds SQL from the request promotes both; same-family findings do not corroborate each other", async () => {
  const d = await mk({
    "package.json": '{"dependencies":{"next":"15.0.0","@supabase/supabase-js":"2.50.0","pg":"8.0.0"}}',
    "lib/s.ts": 'import { createClient } from "@supabase/supabase-js";\nexport const admin = () => createClient(process.env.U!, process.env.SUPABASE_SERVICE_ROLE_KEY!);\n',
    "lib/db.ts": 'import { Pool } from "pg";\nexport const pool = new Pool();\n',
    "app/api/x/route.ts": 'import { admin } from "@/lib/s";\nimport { pool } from "@/lib/db";\nexport async function POST(r: Request) { const b = await r.json(); await pool.query("delete from t where id = " + b.id); await admin().from("t").delete().eq("id", b.id); return Response.json({}); }\n',
    "app/api/y/route.ts": 'import { admin } from "@/lib/s";\nexport async function POST(r: Request) { const b = await r.json(); await admin().from("t").delete().eq("id", b.id); return Response.json({}); }\n',
  });
  const r: any = scan({ root: d, minSeverity: "low" } as any);
  const inFile = (f: string) => r.findings.filter((x: any) => x.locations[0].file === f && x.corroboratedBy?.length);
  assert.ok(inFile("app/api/x/route.ts").some((f: any) => f.checkId === "web/dangerous-sinks") && inFile("app/api/x/route.ts").some((f: any) => /^authz\//.test(f.checkId)), JSON.stringify(r.findings.map((f: any) => [f.checkId, f.locations[0].file, f.corroboratedBy])));
  assert.equal(inFile("app/api/y/route.ts").length, 0, "missing-auth + idor on the same route are one fact, not two");
});

test("baseline: --new-only keeps only findings absent from the recorded baseline", async () => {
  const d = await mk({ "package.json": '{"dependencies":{"next":"15.0.0"}}', "a.ts": 'export const K = "sk_live_9fKq2LmZ7xT4vB8nW3cR6yHd";\n' });
  const first: any = scan({ root: d, minSeverity: "low" } as any);
  assert.ok(first.findings.length > 0);
  saveBaseline(d, first.findings);
  assert.equal(newSinceBaseline(d, first.findings).length, 0);
  await fs.writeFile(path.join(d, "b.ts"), 'export const K2 = "ghp_R7kQ2mZ9xT4vB8nW3cY6hJd1sL5pF0aG2eU8";\n');
  const second: any = scan({ root: d, minSeverity: "low" } as any);
  const fresh = newSinceBaseline(d, second.findings);
  assert.ok(fresh.length >= 1 && fresh.every((f: any) => f.locations[0].file === "b.ts"));
});

test("classifier: learns look-alike noise from labels, refuses to act on too little data, never touches proven findings", () => {
  const mkF = (check: string, file: string, extra: any = {}) => ({ id: check + file, checkId: check, title: "t", severity: "critical", confidence: 0.9, locations: [{ file }], what: "", impact: "", ...extra }) as any;
  const noisy = mkF("secrets/env-not-ignored", "bench/x/.env"), real = mkF("supabase/rls-missing", "db/schema.sql");
  const samples = [
    ...Array.from({ length: 20 }, (_, i) => ({ features: featuresOf(mkF("secrets/env-not-ignored", `bench/${i}/.env`)), real: false })),
    ...Array.from({ length: 20 }, (_, i) => ({ features: featuresOf(mkF("supabase/rls-missing", `db/s${i}.sql`)), real: true })),
  ];
  assert.ok(!usable(train(samples.slice(0, 6))));
  const m = train(samples);
  assert.ok(usable(m));
  assert.ok(predict(m, featuresOf(noisy)) < 0.2);
  assert.ok(predict(m, featuresOf(real)) > 0.8);
  const proven = mkF("secrets/env-not-ignored", "bench/z/.env", { proof: { summary: "x" } });
  const fs2 = [noisy, real, proven];
  assert.equal(applyClassifier(fs2, m), 1);
  assert.equal(noisy.confidence, 0.45);
  assert.equal(real.confidence, 0.9);
  assert.equal(proven.confidence, 0.9);
  assert.equal(applyClassifier([mkF("x", "y")], train(samples.slice(0, 6))), 0);
  const cv = crossValidate(samples.map((s, i) => ({ ...s, app: "app" + (i % 4) })));
  assert.equal(cv.totalFp + cv.totalTp, 40);
  assert.equal(cv.demotedTp, 0);
});

test("verify: unsigned webhook is proven only with --allow-writes; CORS that echoes any Origin with credentials is proven read-only", async () => {
  const { verify } = await import("../src/verify/index.js");
  const d = await mk({
    "package.json": '{"dependencies":{"next":"15.0.0","stripe":"16.0.0"}}',
    "app/api/stripe/webhook/route.ts": 'export async function POST(req: Request) { const event = await req.json(); if (event.type === "checkout.session.completed") { await grant(event.data.object.customer); } return Response.json({ ok: true }); }\nasync function grant(_: string) {}\n',
    "app/api/ping/route.ts": 'export async function GET() { return new Response("ok", { headers: { "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Credentials": "true" } }); }\n',
  });
  const hits: string[] = [];
  const srv = http.createServer((req, res) => { hits.push(`${req.method} ${req.url}`); req.resume();
    if (req.headers.origin) { res.setHeader("access-control-allow-origin", String(req.headers.origin)); res.setHeader("access-control-allow-credentials", "true"); }
    res.setHeader("content-type", "application/json"); res.statusCode = 200; res.end("{}"); });
  await new Promise<void>((ok) => srv.listen(0, "127.0.0.1", ok));
  const url = `http://127.0.0.1:${(srv.address() as any).port}`;
  try {
    const s1 = scan({ root: d, minSeverity: "info" } as any);
    const a = await verify(s1, { baseUrl: url, confirm: [], allowWrites: false, signup: false, rps: 1000 });
    assert.ok(!hits.some((h) => h.startsWith("POST")));
    assert.ok(!a.findings.find((f) => f.checkId === "webhook/unverified")?.proof);
    assert.ok(a.notes.some((n) => /webhook signature check not tested live/.test(n)));
    assert.ok(a.findings.find((f) => /^CORS allows any origin/.test(f.title))?.proof, "CORS proof is read-only");
    const s2 = scan({ root: d, minSeverity: "info" } as any);
    const b = await verify(s2, { baseUrl: url, confirm: [], allowWrites: true, signup: false, rps: 1000 });
    assert.ok(b.findings.find((f) => f.checkId === "webhook/unverified")?.proof);
  } finally { srv.close(); }
});

test("labeling batch: fixture trees, comment-only keys, self-announcing fake keys, throwaway test:test DB URLs, pre-auth edge functions, named route middleware and helper-verified webhooks are not flagged", async () => {
  const d = await mk({
    "package.json": '{"dependencies":{"hono":"4.0.0","@supabase/supabase-js":"2.50.0"}}',
    "bench/fixtures/x/stripe.js": "const s = require('stripe')('sk_live_d6SEPbmNioJAqaLiu5fDb2');\n",
    "src/rules.js": "// jwt.sign(payload, 'supersecretvalue123') is what we look for\nexport const a = 1;\n",
    "src/cfg.ts": 'export const k = "sk_live_1234567890abcdef";\nexport const u = "postgresql://test:test@test-branch.neon.tech/test";\n',
    "supabase/config.toml": "[functions.send-password-reset]\nverify_jwt = false\n",
    "supabase/functions/send-password-reset/index.ts": "Deno.serve(async (req) => new Response('ok'));\n",
    "api/routes.ts": "import { Hono } from 'hono';\nimport { createClient } from '@supabase/supabase-js';\nconst app = new Hono();\nconst db = createClient(process.env.U!, process.env.SUPABASE_SERVICE_ROLE_KEY!);\napp.post('/v1/admin/x', adminOrWorker(), async (c) => { const b = await c.req.json(); await db.from('t').delete().eq('id', b.id); return c.json({}); });\napp.post('/v1/webhooks/sentry', async (c) => { const body = await c.req.text(); const ok = await verifySentryDelivery(body, c.req.header('x')); if (!ok) return c.json({}, 401); return c.json({}); });\n",
  });
  const r: any = scan({ root: d, minSeverity: "low" } as any);
  const ids = r.findings.map((f: any) => `${f.checkId} ${f.locations[0].file} ${f.title}`);
  assert.ok(!ids.some((x: string) => /^secrets\/hardcoded/.test(x)), ids.join("\n"));
  assert.ok(!ids.some((x: string) => /^web\/hygiene.*guessable/.test(x)), ids.join("\n"));
  assert.ok(!r.findings.some((f: any) => f.checkId === "supabase/edge-jwt-off" && f.severity !== "medium" && f.severity !== "low"), ids.join("\n"));
  assert.ok(!ids.some((x: string) => /^authz\/(missing-auth|idor)/.test(x) && /api\/routes/.test(x)), ids.join("\n"));
  assert.ok(!ids.some((x: string) => /^webhook\/unverified/.test(x)), ids.join("\n"));
});

test("taint: a request value that only selects between constants, or rows read back through a bound-parameter query, do not make later SQL 'request data'", async () => {
  const d = await mk({
    "package.json": '{"dependencies":{"next":"15.0.0","pg":"8.0.0"}}',
    "lib/db.ts": 'import { Pool } from "pg";\nexport const pool = new Pool();\n',
    "app/api/a/route.ts": 'import { pool } from "@/lib/db";\nconst BY_SCORE = "p.score desc";\nexport async function GET(req: Request) { const o = new URL(req.url).searchParams.get("o"); if (o !== null && o !== "score") return Response.json({}, { status: 422 }); const order = o === "score" ? BY_SCORE : "p.created_at desc"; const { rows } = await pool.query(`select * from p order by ${order}`); return Response.json(rows); }\n',
    "app/api/b/route.ts": 'import { pool } from "@/lib/db";\nexport async function POST(req: Request) { const b = await req.json(); const { rows } = await pool.query("select col from cfg where id=$1", [b.id]); const col = rows[0].col; const r2 = await pool.query(`select ${col} from t`); return Response.json(r2.rows); }\n',
    "app/api/c/route.ts": 'import { pool } from "@/lib/db";\nexport async function POST(req: Request) { const b = await req.json(); const r = await pool.query("select * from t order by " + b.order); return Response.json(r.rows); }\n',
  });
  const r: any = scan({ root: d, minSeverity: "low" } as any);
  const sql = r.findings.filter((f: any) => f.checkId === "web/dangerous-sinks" && /raw SQL/.test(f.title)).map((f: any) => f.locations[0].file);
  assert.deepEqual(sql, ["app/api/c/route.ts"], JSON.stringify(sql));
});
