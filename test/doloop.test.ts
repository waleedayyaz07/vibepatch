import { test } from "node:test";
import assert from "node:assert/strict";
import { expandDoLoops } from "../src/model/sql.js";

test("DO-block loops over literal table arrays are expanded", () => {
  const s = expandDoLoops(
    "DO $$ DECLARE t text; BEGIN FOREACH t IN ARRAY ARRAY['a','b'] LOOP EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY', t); END LOOP; END $$",
  );
  assert.deepEqual(s, [
    "ALTER TABLE public.a ENABLE ROW LEVEL SECURITY",
    "ALTER TABLE public.b ENABLE ROW LEVEL SECURITY",
  ]);
});

test("dynamic loops are left alone", () => {
  assert.deepEqual(expandDoLoops("DO $$ BEGIN FOR r IN SELECT tablename FROM pg_tables LOOP EXECUTE format('x %I', r.tablename); END LOOP; END $$"), []);
});

import { promises as fs } from "node:fs";
import os from "node:os";
import path from "node:path";
import { scan } from "../src/core/engine.js";

test("Twig, Blade and Jinja raw output of user-ish values is flagged; escaped output is not", async () => {
  const d = await fs.mkdtemp(path.join(os.tmpdir(), "vs-tpl-"));
  await fs.mkdir(path.join(d, "templates"), { recursive: true });
  await fs.writeFile(path.join(d, "templates/a.twig"), "<p>{{ comment.body|raw }}</p>\n<p>{{ comment.title }}</p>\n");
  await fs.writeFile(path.join(d, "templates/b.php"), "<div>{!! $user->bio !!}</div>\n<div>{{ $user->name }}</div>\n");
  await fs.writeFile(path.join(d, "templates/c.j2"), "<p>{{ request_message|safe }}</p>\n<p>{{ message }}</p>\n");
  const r: any = scan({ root: d } as any);
  const f = (r.findings ?? r).filter((x: any) => x.checkId === "web/template-unescaped");
  const files = f.map((x: any) => x.locations[0].file).sort();
  assert.deepEqual(files, ["templates/a.twig", "templates/b.php", "templates/c.j2"]);
});

test("CLI: a bare folder path scans that folder", async () => {
  const { spawnSync } = await import("node:child_process");
  const d = await fs.mkdtemp(path.join(os.tmpdir(), "vs-path-"));
  await fs.writeFile(path.join(d, "a.js"), "console.log(1)\n");
  const r = spawnSync("node", [path.resolve("dist/src/cli.js"), d], { encoding: "utf8", env: { ...process.env, NO_COLOR: "1" } });
  assert.doesNotMatch(r.stderr, /Unknown command/);
});

test("Firebase web keys, test-file secrets and commented-public reads are not loud", async () => {
  const d = await fs.mkdtemp(path.join(os.tmpdir(), "vs-fb-"));
  await fs.mkdir(path.join(d, "src"), { recursive: true });
  await fs.writeFile(path.join(d, "src/firebase.ts"), 'const firebaseConfig = { apiKey: "AIzaSyD4x9Qw7Lm2Zp8Rk3Tn6Vb1Cj5Hs0Fe2Ug", authDomain: "x.firebaseapp.com", projectId: "x" };\n');
  await fs.writeFile(path.join(d, "src/a.test.ts"), 'const SECRET = "Zq8x2Lm9Pv4Rt7Wb3Nc6Kd1Hs5Jf0Ga";\n');
  await fs.writeFile(path.join(d, "firestore.rules"), "rules_version = '2';\nservice cloud.firestore { match /databases/{db}/documents {\n match /items/{i} { allow read: if true; // public catalogue\n allow write: if request.auth != null; } } }\n");
  const r: any = scan({ root: d } as any);
  assert.equal(r.findings.filter((x: any) => x.checkId === "secrets/generic").length, 0);
  const fb = r.findings.filter((x: any) => x.checkId === "firebase/rules-open");
  assert.equal(fb.length, 1);
  assert.equal(fb[0].severity, "low");
});

test("validated paths are not reported as path traversal; unvalidated ones still are", async () => {
  const d = await fs.mkdtemp(path.join(os.tmpdir(), "vs-path2-"));
  await fs.mkdir(path.join(d, "app/api/safe/[file]"), { recursive: true });
  await fs.mkdir(path.join(d, "app/api/bad/[file]"), { recursive: true });
  await fs.writeFile(path.join(d, "package.json"), '{"dependencies":{"next":"15.0.0"}}');
  await fs.writeFile(path.join(d, "app/api/safe/[file]/route.ts"),
    'import { readFile } from "fs/promises"; import path from "path";\nexport async function GET(_r: Request, { params }: { params: Promise<{ file: string }> }) {\n const { file } = await params;\n if (!/^[a-z0-9-]+\\.svg$/.test(file)) return new Response("no", { status: 404 });\n return new Response(await readFile(path.join("covers", file), "utf8"));\n}\n');
  await fs.writeFile(path.join(d, "app/api/bad/[file]/route.ts"),
    'import { readFile } from "fs/promises"; import path from "path";\nexport async function GET(_r: Request, { params }: { params: Promise<{ file: string }> }) {\n const { file } = await params;\n return new Response(await readFile(path.join("covers", file), "utf8"));\n}\n');
  const r: any = scan({ root: d } as any);
  const hits = r.findings.filter((x: any) => x.checkId === "web/dangerous-sinks").map((x: any) => x.locations[0].file);
  assert.ok(hits.some((f: string) => f.includes("/bad/")), "unvalidated path should be flagged");
  assert.ok(!hits.some((f: string) => f.includes("/safe/")), "slug-validated path should not be flagged");
});

test("named auth helpers, tenant scoping and public model lists", async () => {
  const d = await fs.mkdtemp(path.join(os.tmpdir(), "vs-auth3-"));
  const w = async (rel: string, body: string) => { await fs.mkdir(path.dirname(path.join(d, rel)), { recursive: true }); await fs.writeFile(path.join(d, rel), body); };
  await w("package.json", '{"dependencies":{"next":"15.0.0","@supabase/supabase-js":"2.0.0"}}');
  await w("lib/s.ts", 'import { createClient } from "@supabase/supabase-js";\nexport const createAdminClient = () => createClient(process.env.URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!);\n');
  await w("app/api/good/route.ts",
    'import { createAdminClient } from "@/lib/s";\nexport const POST = async (req: Request) => {\n const { workspaceId } = await requireOperationsAccess();\n const body = await req.json();\n await createAdminClient().from("campaigns").update({ x: body.x }).eq("workspace_id", workspaceId).eq("id", body.id);\n return Response.json({ ok: true });\n};\n');
  await w("app/api/models/route.ts",
    '// GET — public, no auth needed\nexport const GET = async () => {\n const r = await fetch("https://openrouter.ai/api/v1/models");\n return Response.json(await r.json());\n};\n');
  await w("app/api/bad/route.ts",
    'import { createAdminClient } from "@/lib/s";\nexport const POST = async (req: Request) => {\n const body = await req.json();\n await createAdminClient().from("campaigns").update({ x: body.x }).eq("id", body.id);\n return Response.json({ ok: true });\n};\n');
  const r: any = scan({ root: d } as any);
  const where = (id: string) => r.findings.filter((x: any) => x.checkId === id).map((x: any) => x.locations[0].file);
  const noAuth = where("authz/missing-auth");
  assert.ok(noAuth.some((f: string) => f.includes("/bad/")));
  assert.ok(!noAuth.some((f: string) => f.includes("/good/") || f.includes("/models/")));
  assert.ok(!where("authz/idor").some((f: string) => f.includes("/good/")));
  assert.ok(!where("ai/endpoint-abuse").some((f: string) => f.includes("/models/")));
});

test("reset-token confirm endpoint is not a token leak; rate-limited public AI route is medium", async () => {
  const d = await fs.mkdtemp(path.join(os.tmpdir(), "vs-flow-"));
  const w = async (rel: string, body: string) => { await fs.mkdir(path.dirname(path.join(d, rel)), { recursive: true }); await fs.writeFile(path.join(d, rel), body); };
  await w("package.json", '{"dependencies":{"next":"15.0.0"}}');
  await w("app/api/auth/reset-password/route.ts",
    'import { NextResponse } from "next/server";\nexport async function POST(req: Request) {\n const { email, token, password } = await req.json();\n const ok = await verifyEmailToken(`password-reset:${email}`, token);\n if (!ok) return NextResponse.json({ error: "This reset link is invalid or has expired." }, { status: 400 });\n return NextResponse.json({ ok: true });\n}\n');
  await w("app/api/chat/route.ts",
    'import OpenAI from "openai";\nexport async function POST(req: Request) {\n const limit = await ratelimit(req.headers.get("x-forwarded-for"), 5, "1d");\n if (limit) return new Response("slow down", { status: 429 });\n const { messages } = await req.json();\n const c = await new OpenAI().chat.completions.create({ model: "gpt-4o", messages, max_tokens: 300 });\n return Response.json(c);\n}\n');
  const r: any = scan({ root: d } as any);
  assert.equal(r.findings.filter((x: any) => /may return the reset token/.test(x.title)).length, 0);
  const ai = r.findings.filter((x: any) => x.checkId === "ai/endpoint-abuse");
  assert.ok(ai.length >= 1 && ai.every((x: any) => x.severity !== "high"));
});

test("batch-5 false positives: confirm-password refine, example env, placeholder DB url, real mysql, DB-derived Stripe total", async () => {
  const d = await fs.mkdtemp(path.join(os.tmpdir(), "vs-b5-"));
  const w = async (rel: string, body: string) => { await fs.mkdir(path.dirname(path.join(d, rel)), { recursive: true }); await fs.writeFile(path.join(d, rel), body); };
  await w("package.json", '{"dependencies":{"mysql":"^2.18.1","tslint":"^6.1.3","express":"4.19.2"}}');
  await w("lib/user-schema.ts", 'import { object, string } from "zod";\nexport const s = object({ password: string(), passwordConfirm: string() }).refine((data) => data.password === data.passwordConfirm, { message: "no match" });\n');
  await w(".env_example", "STRIPE_SECRET_KEY=sk_live_xxxxxxxxxxxxxxxxxxxxxxxx\nDATABASE_URL=postgres://u:p@h/db\n");
  await w("docker-compose.yml", "services:\n  app:\n    environment:\n      - DATABASE_URL=postgresql://myuser:mypassword@[YOUR_SERVER_IP]:5432/mydb\n");
  await w("services/order.js",
    'exports.checkout = async (req, res) => {\n const cart = await Cart.findById(req.params.cartId);\n const cartPrice = cart.total;\n const totalOrderPrice = cartPrice + 5;\n const session = await stripe.checkout.sessions.create({ line_items: [{ name: "x", amount: totalOrderPrice * 100, currency: "usd", quantity: 1 }], mode: "payment" });\n res.json(session);\n};\n');
  await w("services/bad.js",
    'exports.checkout = async (req, res) => {\n const session = await stripe.checkout.sessions.create({ line_items: [{ name: "x", amount: req.body.total * 100, currency: "usd", quantity: 1 }], mode: "payment" });\n res.json(session);\n};\n');
  const r: any = scan({ root: d } as any);
  const ids = (id: string) => r.findings.filter((x: any) => x.checkId === id);
  assert.equal(ids("deps/typosquat").length, 0);
  assert.equal(r.findings.filter((x: any) => /plain text/.test(x.title)).length, 0);
  assert.equal(ids("secrets/env-not-ignored").length, 0);
  assert.equal(ids("secrets/hardcoded").length, 0);
  const pay = ids("payments/client-trusted-price").map((x: any) => x.locations[0].file);
  assert.ok(pay.some((f: string) => f.includes("bad.js")));
  assert.ok(!pay.some((f: string) => f.includes("order.js")));
});

test("real traversal is still caught: prefix-literal startsWith is not a guard", async () => {
  const d = await fs.mkdtemp(path.join(os.tmpdir(), "vs-trav-"));
  await fs.mkdir(path.join(d, "app/api/f"), { recursive: true });
  await fs.writeFile(path.join(d, "package.json"), '{"dependencies":{"next":"15.0.0"}}');
  await fs.writeFile(path.join(d, "app/api/f/route.ts"),
    'import { readFile } from "fs/promises"; import path from "path";\nexport async function GET(req: Request) {\n const name = new URL(req.url).searchParams.get("name")!;\n if (name.startsWith("report-")) { return new Response(await readFile(path.join("reports", name), "utf8")); }\n return new Response("no");\n}\n');
  const r: any = scan({ root: d } as any);
  assert.ok(r.findings.some((x: any) => x.checkId === "web/dangerous-sinks" && /path|file/i.test(x.title)));
});

test("auth guards are inferred from what a helper does, not its name", async () => {
  const d = await fs.mkdtemp(path.join(os.tmpdir(), "vs-guard-"));
  const w = async (rel: string, body: string) => { await fs.mkdir(path.dirname(path.join(d, rel)), { recursive: true }); await fs.writeFile(path.join(d, rel), body); };
  await w("package.json", '{"dependencies":{"next":"15.0.0","@supabase/supabase-js":"2.0.0"}}');
  await w("lib/s.ts", 'import { createClient } from "@supabase/supabase-js";\nexport const admin = () => createClient(process.env.U!, process.env.SUPABASE_SERVICE_ROLE_KEY!);\n');
  await w("lib/perm.ts", 'import { getServerSession } from "next-auth";\nexport async function mustBeMember() {\n const s = await getServerSession();\n if (!s) throw new Error("nope");\n return s;\n}\nexport async function wrapped() { return mustBeMember(); }\nexport function formatUser(u: any) { return u.name; }\n');
  await w("app/api/a/route.ts", 'import { admin } from "@/lib/s"; import { mustBeMember } from "@/lib/perm";\nexport async function POST(r: Request) { await mustBeMember(); const b = await r.json(); await admin().from("t").insert({ x: b.x }); return Response.json({}); }\n');
  await w("app/api/b/route.ts", 'import { admin } from "@/lib/s"; import { wrapped } from "@/lib/perm";\nexport async function POST(r: Request) { await wrapped(); const b = await r.json(); await admin().from("t").insert({ x: b.x }); return Response.json({}); }\n');
  await w("app/api/c/route.ts", 'import { admin } from "@/lib/s"; import { formatUser } from "@/lib/perm";\nexport async function POST(r: Request) { const b = await r.json(); formatUser(b); await admin().from("t").insert({ x: b.x }); return Response.json({}); }\n');
  const r: any = scan({ root: d } as any);
  const files = r.findings.filter((x: any) => x.checkId === "authz/missing-auth").map((x: any) => x.locations[0].file);
  assert.ok(!files.some((f: string) => f.includes("/a/")), "direct guard recognised");
  assert.ok(!files.some((f: string) => f.includes("/b/")), "wrapper of a guard recognised");
  assert.ok(files.some((f: string) => f.includes("/c/")), "non-guard helper must not hide a real hole");
});

test("redirect to a fixed path on the request's own origin is not an open redirect", async () => {
  const d = await fs.mkdtemp(path.join(os.tmpdir(), "vs-redir-"));
  await fs.mkdir(path.join(d, "app/api/o"), { recursive: true }); await fs.mkdir(path.join(d, "app/api/p"), { recursive: true });
  await fs.writeFile(path.join(d, "package.json"), '{"dependencies":{"next":"15.0.0"}}');
  await fs.writeFile(path.join(d, "app/api/o/route.ts"), 'import { NextResponse } from "next/server";\nexport async function GET(request: Request) { return NextResponse.redirect(new URL("/login", request.url)); }\n');
  await fs.writeFile(path.join(d, "app/api/p/route.ts"), 'import { NextResponse } from "next/server";\nexport async function GET(request: Request) { const next = new URL(request.url).searchParams.get("next")!; return NextResponse.redirect(next); }\n');
  const r: any = scan({ root: d } as any);
  const f = r.findings.filter((x: any) => /dangerous-sinks/.test(x.checkId) && /Redirect/.test(x.title)).map((x: any) => x.locations[0].file);
  assert.ok(!f.some((x: string) => x.includes("/o/")));
  assert.ok(f.some((x: string) => x.includes("/p/")));
});

test("batch-6 false positives: pre-login routes, shiki output, supabase local demo key", async () => {
  const d = await fs.mkdtemp(path.join(os.tmpdir(), "vs-b6-"));
  const w = async (rel: string, body: string) => { await fs.mkdir(path.dirname(path.join(d, rel)), { recursive: true }); await fs.writeFile(path.join(d, rel), body); };
  await w("package.json", '{"dependencies":{"next":"15.0.0","@supabase/supabase-js":"2.0.0","shiki":"1.0.0"}}');
  await w("app/api/auth/nonce/route.ts", 'import { createClient } from "@supabase/supabase-js";\nconst supabase = createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!);\nexport async function POST(r: Request) { const { address } = await r.json(); await supabase.from("nonces").insert({ address }); return Response.json({ ok: 1 }); }\n');
  await w("c.tsx", 'import { codeToHtml } from "shiki";\nexport function C({ highlightedHtml }: any) { return <div dangerouslySetInnerHTML={{ __html: highlightedHtml }} />; }\n');
  const demo = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." + Buffer.from(JSON.stringify({ iss: "supabase-demo", role: "service_role", exp: 1983812996 })).toString("base64url") + ".abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG";
  await w("supabase/migrations/1.sql", `-- local dev only\ncreate table public.x(id int);\nalter table public.x enable row level security;\n-- ${demo}\nselect '${demo}';\n`);
  const r: any = scan({ root: d } as any);
  const ids = r.findings.map((x: any) => x.checkId + " " + (x.locations[0]?.file ?? ""));
  assert.ok(!ids.some((i: string) => /missing-auth/.test(i)), "nonce route is pre-login");
  assert.ok(!ids.some((i: string) => /dangerous-html/.test(i)), "shiki output");
  assert.ok(!ids.some((i: string) => /secrets\/hardcoded/.test(i)), "supabase-demo key");
});

test("triage rules suppress/downgrade with a reason; precision demotes noisy checks; --strict disables", async () => {
  const { execFileSync } = await import("node:child_process");
  const d = await fs.mkdtemp(path.join(os.tmpdir(), "vs-tri-"));
  await fs.mkdir(path.join(d, "app/api/x"), { recursive: true });
  await fs.writeFile(path.join(d, "package.json"), '{"dependencies":{"next":"15.0.0","@supabase/supabase-js":"2.0.0"}}');
  await fs.writeFile(path.join(d, "lib.ts"), 'import { createClient } from "@supabase/supabase-js";\nexport const admin = createClient(process.env.U!, process.env.SUPABASE_SERVICE_ROLE_KEY!);\n');
  await fs.writeFile(path.join(d, "app/api/x/route.ts"), 'import { admin } from "@/lib";\nexport async function POST(r: Request) { const b = await r.json(); await admin.from("t").insert({ x: b.x }); return Response.json({}); }\n');
  const base: any = scan({ root: d } as any);
  const f0 = base.findings.find((x: any) => x.checkId === "authz/missing-auth");
  assert.ok(f0 && (f0.severity === "critical" || f0.severity === "high"));
  const cli = (...args: string[]) => execFileSync("node", [path.resolve("dist/src/cli.js"), ...args], { encoding: "utf8" });
  // downgrade
  cli("triage", "authz/missing-auth", "--reason", "internal admin tool behind VPN", "--downgrade", d);
  const down: any = scan({ root: d } as any);
  const f1 = down.findings.find((x: any) => x.checkId === "authz/missing-auth");
  assert.notEqual(f1.severity, f0.severity);
  assert.ok(f1.confidenceNotes.some((n: string) => /VPN/.test(n)));
  // suppress with file scope, reason shown in filtered output
  cli("triage", "--remove", "1", d);
  cli("triage", "authz/missing-auth", "--reason", "behind gateway", "--file", "app/api/x/*", d);
  const sup: any = scan({ root: d } as any);
  assert.ok(!sup.findings.some((x: any) => x.checkId === "authz/missing-auth"));
  assert.ok(sup.suppressed.some((x: any) => /behind gateway/.test(x.filteredBy)));
  assert.match(cli("scan", d, "--show-filtered", "--no-color"), /behind gateway/);
  assert.match(cli("triage", "--list", d), /behind gateway/);
  cli("triage", "--remove", "1", d);
  // precision demotion
  await fs.writeFile(path.join(d, ".vibepatch", "precision.json"), JSON.stringify({ version: 1, minSamples: 8, checks: { "authz/missing-auth": { tp: 2, fp: 18 } } }));
  const dem: any = scan({ root: d } as any);
  const f2 = dem.findings.find((x: any) => x.checkId === "authz/missing-auth");
  assert.equal(f2.severity, "low");
  assert.ok(f2.confidenceNotes.some((n: string) => /10%/.test(n)));
  const strict: any = scan({ root: d, strict: true } as any);
  assert.equal(strict.findings.find((x: any) => x.checkId === "authz/missing-auth").severity, f0.severity);
});

test("batch-7 false positives are quiet, real bugs next to them are not", async () => {
  const d = await fs.mkdtemp(path.join(os.tmpdir(), "vs-b7-"));
  const w = async (rel: string, body: string) => { await fs.mkdir(path.dirname(path.join(d, rel)), { recursive: true }); await fs.writeFile(path.join(d, rel), body); };
  await w("package.json", '{"dependencies":{"next":"15.0.0","jose":"5.0.0"}}');
  // CI throwaway DB, doc-range IP, test fixtures, prisma-only tables
  await w(".github/workflows/ci.yml", "jobs:\n  t:\n    env:\n      DATABASE_URL: postgresql://test:test@192.0.2.1:5432/app\n      DB2: postgresql://postgres:postgres@127.0.0.1:5432/app\n");
  await w("lib/x.test.ts", 'const k = "xoxb-123456789012-abcdefghijklmnop";\nconst jwt = require("jsonwebtoken"); jwt.sign({}, "secret", { algorithm: "none" });\n');
  await w("prisma/migrations/1/migration.sql", 'CREATE TABLE "Org" ("id" text primary key);\n');
  await w("t.ts", 'const doc = "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE OPENAI_API_KEY=sk-proj-abcdefghijklmnopqrstuvwxyz1234";\n');
  // jwt decode: comment mention and exp-only
  await w("app/api/a/route.ts", 'import { decodeJwt } from "jose";\n// decodeJwt(x) is NOT verification\nexport async function GET() { const exp = decodeJwt(process.env.RUN_TOKEN!).exp; return Response.json({ exp }); }\n');
  // redirect via a safe-redirect helper vs raw
  await w("app/api/b/route.ts", 'import { NextResponse } from "next/server";\nimport { getSafeRedirectUrl } from "@/lib/u";\nexport async function GET(r: Request) { const n = new URL(r.url).searchParams.get("next")!; return NextResponse.redirect(getSafeRedirectUrl(n) ?? "/"); }\n');
  await w("app/api/c/route.ts", 'import { NextResponse } from "next/server";\nexport async function GET(r: Request) { const n = new URL(r.url).searchParams.get("next")!; return NextResponse.redirect(n); }\n');
  // html: i18n + constant vs variable from request-ish data
  await w("ui.tsx", 'const SCRIPT = "x";\nexport const A = () => <><p dangerouslySetInnerHTML={{ __html: t("intro.p1") }} /><script dangerouslySetInnerHTML={{ __html: SCRIPT }} /></>;\n');
  const r: any = scan({ root: d } as any);
  const rows = r.findings.map((x: any) => `${x.checkId} ${x.locations[0]?.file}`);
  const none = (re: RegExp, why: string) => assert.ok(!rows.some((s: string) => re.test(s)), why + " :: " + rows.join(" ; "));
  none(/secrets\/hardcoded .*ci\.yml/, "CI throwaway DB");
  none(/lib\/x\.test/, "test fixtures");
  none(/rls-missing/, "prisma-only tables");
  none(/secrets\/hardcoded t\.ts/, "documented example keys");
  none(/jwt-decode-trust app\/api\/a/, "exp-only/comment decode");
  none(/dangerous-sinks app\/api\/b/, "safe redirect helper");
  none(/dangerous-html ui\.tsx/, "i18n + constant");
  assert.ok(rows.some((s: string) => /dangerous-sinks app\/api\/c/.test(s)), "raw open redirect still caught");
});

test("batch-8: org-id env, HIBP sha1 lookup, validated redirectTo are quiet", async () => {
  const d = await fs.mkdtemp(path.join(os.tmpdir(), "vs-b8-"));
  const w = async (rel: string, body: string) => { await fs.mkdir(path.dirname(path.join(d, rel)), { recursive: true }); await fs.writeFile(path.join(d, rel), body); };
  await w("package.json", '{"dependencies":{"next":"15.0.0"}}');
  await w(".env.local.example", "NEXT_PUBLIC_OPENAI_ORGANIZATION_ID=\nNEXT_PUBLIC_OPENAI_API_KEY=\n");
  await w("lib/hibp.ts", 'import { createHash } from "node:crypto";\nexport const pwned = (password: string) => fetch("https://api.pwnedpasswords.com/range/" + createHash("sha1").update(password).digest("hex").slice(0, 5));\n');
  await w("app/login.tsx", 'import { safeRedirect } from "@/lib/u";\nexport function L(searchParams: URLSearchParams) { const redirectTo = safeRedirect(searchParams.get("redirectTo")); return redirectTo; }\nconst redirectTo2 = searchParams.get("x");\n');
  const r: any = scan({ root: d, minSeverity: "info" } as any);
  const t = r.findings.map((x: any) => `${x.checkId} ${x.title}`);
  assert.ok(!t.some((s: string) => /ORGANIZATION_ID/.test(s)), t.join(";"));
  assert.ok(t.some((s: string) => /OPENAI_API_KEY/.test(s)), "the real key name is still flagged");
  assert.ok(!t.some((s: string) => /fast general-purpose hash/.test(s)));
  assert.ok(!t.some((s: string) => /redirectTo is taken/.test(s)));
});

test("batch-9: RLS enabled in an earlier-sorted file than CREATE TABLE still counts; const SQL concat not flagged; PRT with default-branch checkout not flagged", async () => {
  const fs = await import("node:fs"); const os = await import("node:os"); const path = await import("node:path");
  const d = fs.mkdtempSync(path.join(os.tmpdir(), "vs9-"));
  const w = (f: string, t: string) => { fs.mkdirSync(path.dirname(path.join(d, f)), { recursive: true }); fs.writeFileSync(path.join(d, f), t); };
  w("a/rls.sql", 'ALTER TABLE "public"."orders" ENABLE ROW LEVEL SECURITY;\n');
  w("z/schema.sql", "create table public.orders (id uuid primary key, user_id uuid);\n");
  w(".github/workflows/p.yml", "on: pull_request_target\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.repository.default_branch }}\n");
  w("lib/q.ts", 'export async function f(db:any){ return db.query("select a " + "from b"); }\n');
  const r: any = scan({ root: d, minSeverity: "low" } as any);
  const ids = r.findings.map((f: any) => f.checkId + " " + f.title);
  assert.ok(!ids.some((x: string) => /rls-missing/.test(x)), ids.join("\n"));
  assert.ok(!ids.some((x: string) => /pull_request_target/.test(x)), ids.join("\n"));
  assert.ok(!ids.some((x: string) => /raw SQL/.test(x)), ids.join("\n"));
});
