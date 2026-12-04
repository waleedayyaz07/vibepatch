import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { scan } from "../src/core/engine.js";
import { tierOf } from "../src/core/tier.js";

// Regression tests for false-positive classes found by hand-labelling 145 findings on real apps.
// Each class has a "stays quiet" case and a control that must still fire.

async function mk(files: Record<string, string>) {
  const d = await fs.mkdtemp(path.join(os.tmpdir(), "vs-p-"));
  for (const [rel, body] of Object.entries(files)) { await fs.mkdir(path.dirname(path.join(d, rel)), { recursive: true }); await fs.writeFile(path.join(d, rel), body); }
  return d;
}
const PKG = JSON.stringify({ dependencies: { next: "15.3.0", "@supabase/supabase-js": "2.45.0" } });
const run = (d: string) => (scan({ root: d, minSeverity: "info" } as any) as any).findings as any[];
const shown = (fs_: any[], checkId: string) => fs_.filter((f) => f.checkId === checkId && tierOf(f) !== "review");

const TABLE = (t: string) => `create table public.${t} (id uuid primary key, user_id uuid not null, body text);\nalter table public.${t} enable row level security;\n`;

test("policy-open: owner-scoped policies in every spelling are not flagged", async () => {
  const d = await mk({
    "package.json": PKG,
    "supabase/config.toml": "",
    "supabase/migrations/001.sql": [
      TABLE("a"), `create policy "own" on public.a for select to authenticated using ((( select public.is_authorized_user() ) and ("user_id" = ( SELECT "auth"."uid"() AS "uid"))));`,
      TABLE("b"), `create policy "own" on public.b for select to authenticated using (user_id = public.app_user_id());`,
      TABLE("c"), `create policy "cap" on public.c for select to authenticated using (public.mando_capacidad(id, 'ver'));`,
    ].join("\n"),
  });
  assert.equal(shown(run(d), "supabase/policy-open").length, 0);
});

test("policy-open: real holes still fire (update true, service_role-named policy without TO)", async () => {
  const d = await mk({
    "package.json": PKG,
    "supabase/config.toml": "",
    "supabase/migrations/001.sql": [
      TABLE("proposals"), `create policy "pr_update" on public.proposals for update to authenticated using (true) with check (true);`,
      TABLE("clusters"), `create policy "service_role_all_clusters" on public.clusters for all using (true) with check (true);`,
    ].join("\n"),
  });
  const f = shown(run(d), "supabase/policy-open");
  assert.ok(f.some((x) => /pr_update/.test(x.title)), "authenticated update using(true) must fire");
  const svc = f.find((x) => /service_role_all_clusters/.test(x.title));
  assert.ok(svc, "for-all using(true) without TO must fire");
  assert.match(svc.impact, /without `TO service_role`/);
});

test("policy-open: shared social data and declared-public tables are review-only; private tables still fire", async () => {
  const d = await mk({
    "package.json": PKG,
    "supabase/config.toml": "",
    "supabase/migrations/001.sql": [
      TABLE("posts"), `create policy "Authenticated can read posts" on public.posts for select to authenticated using (true);`,
      TABLE("badges"), `-- badges are visible to everyone by design\ncreate policy "badges_select" on public.badges for select to public using (true);`,
      TABLE("invoices"), `create policy "read invoices" on public.invoices for select to authenticated using (true);`,
    ].join("\n"),
  });
  const f = shown(run(d), "supabase/policy-open");
  assert.ok(!f.some((x) => /posts|badges/.test(x.title)), "social/declared-public must not be in the default view");
  assert.ok(f.some((x) => /invoices/.test(x.title)), "an open read on invoices must still fire");
});

test("policy-open: an explicitly anonymous INSERT-only policy is review-only unless the table is forgeable", async () => {
  const d = await mk({
    "package.json": PKG,
    "supabase/config.toml": "",
    "supabase/migrations/001.sql": [
      TABLE("address_requests"), `create policy "Allow anonymous insert" on public.address_requests for insert with check (true);`,
      TABLE("orders"), `create policy "Allow anonymous insert" on public.orders for insert with check (true);`,
    ].join("\n"),
  });
  const f = shown(run(d), "supabase/policy-open");
  assert.ok(!f.some((x) => /address_requests/.test(x.title)));
  assert.ok(f.some((x) => /orders/.test(x.title)));
});

test("anon-grants: INSERT-only telemetry grants are low trust; ALL on an RLS-less table is not", async () => {
  const d = await mk({
    "package.json": PKG,
    "supabase/config.toml": "",
    "supabase/migrations/001.sql": [
      "create table public.crash_logs (id uuid primary key, msg text);", "revoke select, update, delete on public.crash_logs from anon;", "grant insert on public.crash_logs to anon;",
      "create table public.users2 (id uuid primary key, email text);", "grant all on public.users2 to anon;",
    ].join("\n"),
  });
  const f = shown(run(d), "supabase/anon-grants");
  assert.ok(!f.some((x) => /crash_logs/.test(x.title)));
  assert.ok(f.some((x) => /users2/.test(x.title)));
});

test("authz: helper-based and router-level auth are recognised; an unguarded control still fires", async () => {
  const d = await mk({
    "package.json": PKG,
    "supabase/config.toml": "",
    "supabase/migrations/001.sql": TABLE("profiles"),
    "app/admin/actions.ts": `"use server";
import { createClient } from "@/lib/supabase/server";
async function verifyAdmin() { const s = await createClient(); const { data: { user } } = await s.auth.getUser(); if (!user) throw new Error("Unauthorized"); return { supabase: s, user }; }
export async function updateUser(formData: FormData) {
  const { supabase } = await verifyAdmin();
  const userId = String(formData.get("userId"));
  await supabase.from("profiles").update({ body: "x" }).eq("id", userId);
}
`,
    "app/onboarding/actions.ts": `"use server";
import { createAdminClient } from "@/lib/supabase/admin";
import { requireOnboardingCtx } from "./_shared";
export async function saveStep(orgId: string, body: string) {
  await requireOnboardingCtx();
  const admin = createAdminClient();
  await admin.from("profiles").update({ body }).eq("user_id", orgId);
}
`,
    "app/open/actions.ts": `"use server";
import { createAdminClient } from "@/lib/supabase/admin";
export async function wipe(orgId: string) {
  const admin = createAdminClient();
  await admin.from("profiles").delete().eq("user_id", orgId);
}
`,
  });
  const f = run(d);
  const idor = f.filter((x) => x.checkId === "authz/idor"), miss = f.filter((x) => x.checkId === "authz/missing-auth"); // all tiers: the negatives must be absent entirely
  assert.ok(!idor.some((x) => /admin\/actions/.test(x.locations[0].file)), "verifyAdmin() gates the update");
  assert.ok(!miss.some((x) => /saveStep/.test(x.title)), "requireOnboardingCtx() is an auth gate");
  assert.ok(miss.some((x) => /wipe/.test(x.title)), "control: unguarded service-role delete must fire");
});

test("authz: webhook verified with a shared secret header + constant-time compare is not 'unverified'", async () => {
  const d = await mk({
    "package.json": PKG,
    "app/api/webhooks/vendor/route.ts": `export async function POST(req: Request) {
  const secret = process.env.VENDOR_WEBHOOK_SECRET;
  if (!secret) return new Response("not configured", { status: 503 });
  const given = req.headers.get("x-vendor-signature") ?? "";
  let diff = secret.length ^ given.length;
  for (let i = 0; i < secret.length; i++) diff |= secret.charCodeAt(i) ^ (given.charCodeAt(i) || 0);
  if (diff !== 0) return new Response("bad signature", { status: 401 });
  return new Response("ok");
}
`,
    "app/api/webhooks/other/route.ts": `export async function POST(req: Request) { const b = await req.json(); console.log(b); return new Response("ok"); }\n`,
  });
  const f = shown(run(d), "webhook/unverified");
  assert.ok(!f.some((x) => /vendor/.test(x.title + x.locations[0].file)));
});

test("SSRF: a URL validator or an anchored host regex clears the sink; a bare fetch(req url) still fires", async () => {
  const d = await mk({
    "package.json": PKG,
    "app/api/safe1/route.ts": `import { isHttpsUrl } from "@/lib/url";
export async function POST(req: Request) { const { url } = await req.json(); if (!isHttpsUrl(url)) return new Response("no", { status: 400 }); const r = await fetch(url); return Response.json(await r.json()); }
`,
    "app/api/safe2/route.ts": `const PR_URL_RE = /^https:\\/\\/github\\.com\\/[^/]+\\/[^/]+\\/pull\\/[0-9]+$/;
async function load(u: string) { return fetch(u); }
export async function POST(req: Request) { const { url } = await req.json(); if (!PR_URL_RE.test(url)) return new Response("no", { status: 400 }); return Response.json(await (await load(url)).json()); }
`,
    "app/api/bad/route.ts": `export async function POST(req: Request) { const { url } = await req.json(); const r = await fetch(url); return Response.json(await r.json()); }\n`,
  });
  const f = run(d).filter((x) => x.checkId === "web/dangerous-sinks" && /URL/i.test(x.title));
  assert.ok(!f.some((x) => /safe1|safe2/.test(x.locations[0].file)), "validated URLs must not be flagged");
  assert.ok(f.some((x) => /bad/.test(x.locations[0].file)), "control must fire");
});

test("raw SQL: followed through one helper, not through a chain of forwarding helpers", async () => {
  const d = await mk({
    "package.json": PKG,
    "lib/db.ts": `import { Pool } from "pg"; const pool = new Pool();
export function runQuery(q: string) { return pool.query(q); }
export function fetchNames(ctx: { id: string }) { return pool.query("select name from t where id=$1", [ctx.id]); }
export function viaOne(ctx: { id: string }) { return fetchNames(ctx); }
export function viaTwo(ctx: { id: string }) { return viaOne(ctx); }
`,
    "app/api/direct/route.ts": `import { runQuery } from "@/lib/db";
export async function GET(req: Request) { const id = new URL(req.url).searchParams.get("id"); return Response.json(await runQuery("select * from t where id=" + id)); }
`,
    "app/api/chain/route.ts": `import { viaTwo } from "@/lib/db";
export async function GET(req: Request) { const id = new URL(req.url).searchParams.get("id")!; return Response.json(await viaTwo({ id })); }
`,
  });
  const f = run(d).filter((x) => x.checkId === "web/dangerous-sinks" && /raw SQL/.test(x.title));
  assert.ok(f.some((x) => /direct/.test(x.locations[0].file)), "string-concatenated query through a helper must fire");
  assert.ok(!f.some((x) => /chain/.test(x.locations[0].file)), "bound-parameter chain must not fire");
});

test("workflows: pull_request_target must be the real trigger, and an author allowlist downgrades it", async () => {
  const checkout = `      - uses: actions/checkout@v4\n        with:\n          ref: \${{ github.event.pull_request.head.sha }}\n      - run: npm test\n`;
  const d = await mk({
    "package.json": PKG,
    ".github/workflows/open.yml": `on:\n  pull_request_target:\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n${checkout}`,
    ".github/workflows/gated.yml": `on:\n  pull_request_target:\njobs:\n  t:\n    if: contains(fromJSON('["alice","bob"]'), github.event.pull_request.user.login)\n    runs-on: ubuntu-latest\n    steps:\n${checkout}`,
    ".github/workflows/commentonly.yml": `# we avoid pull_request_target on purpose\non:\n  pull_request:\njobs:\n  t:\n    if: github.event_name != 'pull_request_target'\n    runs-on: ubuntu-latest\n    steps:\n${checkout}`,
  });
  const f = run(d).filter((x) => x.checkId === "infra/config" && /pull_request_target/.test(x.title));
  const by = (n: string) => f.find((x) => x.locations[0].file.endsWith(n));
  assert.equal(by("open.yml")?.severity, "critical");
  assert.equal(by("gated.yml")?.severity, "low");
  assert.equal(by("commentonly.yml"), undefined);
});

test("secrets: a Stripe test-mode key is low trust; a comment-quoted JWT example is ignored; unsubscribe edge functions are public by design", async () => {
  const d = await mk({
    "package.json": PKG,
    "supabase/config.toml": "",
    "src/pay.ts": `const k = "sk_test_51Habcdefghijklmnopqrstuvwxyz0123456789ABCDEFGH";\n`,
    "src/rules.js": `// jwt.sign(payload, 'secret') and jwt.verify(token, 'secret') are the patterns this flags\nexport const x = 1;\n`,
    "supabase/functions/handle-email-unsubscribe/index.ts": `Deno.serve(async (req) => { const { createClient } = await import("npm:@supabase/supabase-js"); const db = createClient(Deno.env.get("URL")!, Deno.env.get("SERVICE_ROLE_KEY")!); await db.from("emails").update({ unsubscribed: true }).eq("token", new URL(req.url).searchParams.get("t")); return new Response("ok"); });\n`,
  });
  const f = run(d);
  const key = f.find((x) => x.checkId === "secrets/hardcoded" && /Stripe test/.test(x.title));
  assert.ok(!key || tierOf(key) === "review");
  assert.ok(!f.some((x) => /guessable secret/.test(x.title)));
  assert.ok(!f.some((x) => x.checkId === "authz/missing-auth" && /unsubscribe/.test(x.title)));
});

test("authz: router-level auth middleware (Hono r.use(requireAuth)) covers the routes after it; without it the same route fires", async () => {
  const body = (guard: string) => `import { Hono } from "hono";
import { getServiceClient } from "../db.ts";
import { requireAuth } from "../auth.ts";
export function register(r: Hono) {
${guard}  r.post("/:id/ship", async (c) => {
    const db = getServiceClient();
    await db.from("tickets").update({ shipped: true }).eq("id", c.req.param("id"));
    return c.json({ ok: true });
  });
}
`;
  const d = await mk({
    "package.json": JSON.stringify({ dependencies: { hono: "4.0.0", "@supabase/supabase-js": "2.45.0" } }),
    "supabase/config.toml": "",
    "supabase/functions/api/routes/guarded.ts": body(`  r.use("*", (c, next) => requireAuth(c, next));\n`),
    "supabase/functions/api/routes/open.ts": body(""),
  });
  const f = run(d).filter((x) => x.checkId === "authz/missing-auth");
  assert.ok(!f.some((x) => /guarded/.test(x.locations[0].file)), "router-level requireAuth must count");
  assert.ok(f.some((x) => /open/.test(x.locations[0].file)), "control must fire");
});

test("deps: a stale package-lock.json whose major differs from package.json does not override the declared range", async () => {
  const d = await mk({
    "package.json": JSON.stringify({ dependencies: { next: "^15.6.0" } }),
    "package-lock.json": JSON.stringify({ lockfileVersion: 3, packages: { "node_modules/next": { version: "14.2.5" } } }),
    "middleware.ts": "export function middleware() {}\n",
  });
  const f = run(d).filter((x) => x.checkId === "deps/vulnerable" && /^next@/.test(x.title));
  assert.ok(!f.some((x) => /14\.2\.5/.test(x.title)), "must not report the stale locked version");
});

test("edge functions: JWT off is fine when the function checks its own shared-secret header", async () => {
  const d = await mk({
    "package.json": PKG,
    "supabase/config.toml": "[functions.partner-hook]\nverify_jwt = false\n\n[functions.open-hook]\nverify_jwt = false\n",
    "supabase/functions/partner-hook/index.ts": `Deno.serve(async (req) => {
  const key = Deno.env.get("PARTNER_KEY") ?? "";
  if (!safeEqual(req.headers.get("x-partner-key"), key)) return new Response("Unauthorized", { status: 401 });
  return new Response("ok");
});
function safeEqual(a: string | null, b: string) { return a === b; }
`,
    "supabase/functions/open-hook/index.ts": `import { createClient } from "npm:@supabase/supabase-js@2";
Deno.serve(async (req) => { const db = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!); const { id } = await req.json(); await db.from("t").delete().eq("id", id); return new Response("ok"); });
`,
  });
  const f = run(d).filter((x) => x.checkId === "supabase/edge-jwt-off");
  assert.ok(!f.some((x) => /partner-hook/.test(x.title)));
  assert.ok(f.some((x) => /open-hook/.test(x.title)), "control must fire");
});

test("AI key: a command-line script is not browser code", async () => {
  const d = await mk({
    "package.json": JSON.stringify({ dependencies: { openai: "4.0.0", vite: "5.0.0" } }),
    "src/cli.ts": `import OpenAI from "openai";\nconst openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });\nconst msg = process.argv[2];\nconsole.log(msg, openai);\n`,
    "src/App.tsx": `import OpenAI from "openai";\nexport function App() { const o = new OpenAI({ apiKey: process.env.OPENAI_API_KEY }); return <div>{String(o)}</div>; }\n`,
  });
  const f = run(d).filter((x) => x.checkId === "ai/key-in-client");
  assert.ok(!f.some((x) => /cli\.ts/.test(x.locations[0].file)));
  assert.ok(f.some((x) => /App\.tsx/.test(x.locations[0].file)), "control must fire");
});

test("authz: tenant scoping must be in the flagged statement, not merely elsewhere in a big handler", async () => {
  const d = await mk({
    "package.json": PKG,
    "supabase/config.toml": "[functions.sync]\nverify_jwt = false\n",
    "supabase/functions/sync/index.ts": `import { createClient } from "npm:@supabase/supabase-js@2";
Deno.serve(async (req) => {
  const supa = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_ANON_KEY")!, { global: { headers: { Authorization: req.headers.get("Authorization")! } } });
  const { data: { user } } = await supa.auth.getUser();
  if (!user) return new Response("no", { status: 401 });
  const admin = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);
  const { fileId, projectId } = await req.json();
  await admin.from("folders").select("*").eq("project_id", projectId);
  await admin.from("files").delete().eq("id", fileId);
  return new Response("ok");
});
`,
  });
  const f = run(d).filter((x) => x.checkId === "authz/idor" && /delete on files/.test(x.title));
  assert.ok(f.length === 1 && f[0].confidence >= 0.7, "an unscoped delete next to a scoped select must stay high confidence");
});

test("SSRF: a fixed-host URL held in a local variable is not caller-controlled", async () => {
  const d = await mk({
    "package.json": PKG,
    "app/api/drive/route.ts": "export async function POST(req: Request) { const { folderId } = await req.json(); const url = `https://www.googleapis.com/drive/v3/files/${folderId}?fields=id`; const r = await fetch(url); return Response.json(await r.json()); }\n",
  });
  assert.ok(!run(d).some((x) => x.checkId === "web/dangerous-sinks" && /URL/i.test(x.title)));
});
