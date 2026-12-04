import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execSync } from "node:child_process";
import { scan } from "../src/core/engine.js";

function proj(files: Record<string, string>): string {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "vs-triage-"));
  for (const [p, c] of Object.entries(files)) { fs.mkdirSync(path.dirname(path.join(root, p)), { recursive: true }); fs.writeFileSync(path.join(root, p), c); }
  return root;
}
const pkg = JSON.stringify({ name: "t", dependencies: { react: "^18", vite: "^5", "@supabase/supabase-js": "^2", next: "^15.3.0", express: "^4" } });
const ids = (root: string, check: string) => scan({ root, minSeverity: "info" }).findings.filter((f) => f.checkId === check);

test("server-only files (*.server.ts, *.functions.ts, tests) are not browser code", () => {
  const root = proj({
    "package.json": pkg, "vite.config.ts": "export default {}",
    "src/integrations/supabase/client.server.ts": `import { createClient } from "@supabase/supabase-js";\nexport const admin = createClient(process.env.SUPABASE_URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!);\n`,
    "src/lib/prompt.functions.ts": `export async function run(){ return fetch("https://api.openai.com/v1/chat/completions", { headers: { Authorization: "Bearer " + process.env.OPENAI_API_KEY } }); }\n`,
  });
  assert.equal(ids(root, "secrets/service-role-in-client").length, 0);
  assert.equal(ids(root, "ai/key-in-client").length, 0);
});

test("UPDATE policy without WITH CHECK is not reported (Postgres reuses USING)", () => {
  const root = proj({
    "package.json": pkg,
    "supabase/migrations/20260101000000_init.sql": `create table notes (id uuid primary key, user_id uuid references auth.users, body text);\nalter table notes enable row level security;\ncreate policy "own" on notes for update to authenticated using (auth.uid() = user_id);\n`,
  });
  assert.equal(ids(root, "supabase/policy-missing-check").length, 0);
});

test("wildcard CORS alone is low severity", () => {
  const root = proj({ "package.json": pkg, "supabase/functions/x/index.ts": `export const corsHeaders = { "Access-Control-Allow-Origin": "*" };\n` });
  const f = ids(root, "web/hygiene").filter((x) => /CORS/.test(x.title));
  assert.ok(f.length >= 1 && f.every((x) => x.severity === "low"));
});

test("typeof password === 'string' is not a hardcoded password", () => {
  const root = proj({ "package.json": pkg, "server/a.js": `const ok = typeof body.password === "string" && body.password.length > 8;\nif (cfg.adminPassword === "CHANGE-ME") warn();\n` });
  assert.equal(ids(root, "web/hygiene").filter((x) => /literal string/.test(x.title)).length, 0);
});

test("public Supabase keys in a committed .env are not 'secrets in history'", () => {
  const root = proj({ "package.json": pkg, ".env": "VITE_SUPABASE_PUBLISHABLE_KEY=eyJhbGciOiJIUzI1NiJ9.abcdefghijklmnop\nVITE_SUPABASE_URL=https://x.supabase.co\n" });
  assert.equal(ids(root, "secrets/git-history").length, 0);
});

test("same-site redirects and webhook helpers do not trigger", () => {
  const root = proj({
    "package.json": pkg,
    "app/auth/callback/route.ts": `import { NextResponse } from "next/server";\nexport async function GET(request: Request) {\n  const { searchParams, origin } = new URL(request.url);\n  const next = searchParams.get("next") ?? "/";\n  return NextResponse.redirect(\`\${origin}\${next}\`);\n}\n`,
    "app/api/webhooks/stripe/route.ts": `import { constructWebhookEvent } from "@/lib/stripe";\nexport async function POST(req: Request) {\n  const body = await req.text();\n  const event = constructWebhookEvent(body, req.headers.get("stripe-signature")!);\n  return Response.json({ ok: !!event });\n}\n`,
  });
  assert.equal(ids(root, "web/dangerous-sinks").length, 0);
  assert.equal(ids(root, "webhook/unverified").length, 0);
});

test("a table whose API privileges were revoked is not exposed by its open policy or missing RLS", () => {
  const root = proj({
    "package.json": pkg,
    "supabase/migrations/20260101000000_a.sql": `create table msgs (id int primary key, body text);\nalter table msgs enable row level security;\ncreate policy "anyone insert" on msgs for insert to public with check (true);\nrevoke all on public.msgs from anon, authenticated;\ncreate table logs (id int primary key, line text);\nrevoke all on logs from anon, authenticated;\ncreate table open_t (id int primary key, v text);\nalter table open_t enable row level security;\ncreate policy "anyone insert" on open_t for insert to public with check (true);\n`,
  });
  const f = scan({ root, minSeverity: "info" }).findings.filter((x) => /policy-open|rls-missing/.test(x.checkId)).map((x) => x.title).join("|");
  assert.ok(!/msgs|logs/.test(f), f);
  assert.ok(/open_t/.test(f), "an unrevoked table is still reported");
});

test("a SELECT policy gated by a membership/role helper is not 'any logged-in user'", () => {
  const root = proj({
    "package.json": pkg,
    "supabase/migrations/20260101000000_a.sql": `create table cards (id int primary key, game_id int);\nalter table cards enable row level security;\ncreate function public.is_game_member(g int) returns boolean language sql security definer set search_path = public as $$ select true $$;\ncreate policy "members read" on cards for select to authenticated using (public.is_game_member(game_id));\ncreate table user_notes (id int primary key, user_id uuid, body text);\nalter table user_notes enable row level security;\ncreate policy "all read" on user_notes for select to authenticated using (true);\n`,
  });
  const t = scan({ root, minSeverity: "info" }).findings.filter((x) => /policy-open/.test(x.checkId)).map((x) => x.title).join("|");
  assert.ok(!/cards/.test(t), t);
  assert.ok(/user_notes/.test(t), "using (true) for authenticated is still reported: " + t);
});

test("a committed .env with a real secret is found in git history; one with only public keys is not", () => {
  const sh = (cwd: string, c: string) => execSync(c, { cwd, stdio: "pipe" });
  const mk = (env: string) => {
    const root = proj({ "package.json": pkg, ".env": env });
    sh(root, "git init -q && git add -A && git -c user.email=a@b.c -c user.name=t commit -qm x");
    return root;
  };
  assert.equal(ids(mk("VITE_SUPABASE_PUBLISHABLE_KEY=eyJhbGciOiJIUzI1NiJ9.abcdefghijklmnopqrstuv\nVITE_SUPABASE_URL=https://x.supabase.co\n"), "secrets/git-history").length, 0);
  assert.equal(ids(mk("STRIPE_SECRET_KEY=sk_live_51Habcdefghijklmnopqrstuvwxyz0123456789\n"), "secrets/git-history").length, 1);
});

test("auth done in a same-file helper counts; self-test keys and commented yaml secrets are ignored", () => {
  const root = proj({
    "package.json": pkg,
    "supabase/config.toml": `[functions.wallet]\nverify_jwt = false\n`,
    "supabase/functions/wallet/index.ts": `import { createClient } from "npm:@supabase/supabase-js@2";\nconst supabase = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);\nasync function requireOperator(req: Request) {\n  const token = req.headers.get("Authorization")?.replace("Bearer ", "") ?? "";\n  const { data, error } = await supabase.auth.getUser(token);\n  if (error || !data.user) return new Response("no", { status: 401 });\n  return { userId: data.user.id };\n}\nDeno.serve(async (req) => {\n  const auth = await requireOperator(req);\n  if (auth instanceof Response) return auth;\n  const { data } = await supabase.from("wallets").select("*").eq("user_id", auth.userId);\n  return Response.json(data);\n});\n`,
    "tools/validation/usage-selftest.mjs": `const SECRET = "sk-ant-api03-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789AbCdEfGhIjKlMnOpQrStUv";\n`,
    "docker-compose.yml": `services:\n  app:\n    image: x\n#     - DATABASE_URL=postgres://admin:Sup3rS3cretPw@db:5432/app\n`,
  });
  const all = scan({ root, minSeverity: "info" }).findings;
  assert.equal(all.filter((x) => x.checkId === "supabase/edge-jwt-off" || x.checkId === "authz/missing-auth").length, 0);
  assert.equal(all.filter((x) => x.checkId === "secrets/hardcoded" && x.severity === "critical").length, 0);
});

test("an id read back from your own database is not 'an ID from the request'", () => {
  const root = proj({
    "package.json": pkg,
    "supabase/functions/enroll/index.ts": `import { createClient } from "npm:@supabase/supabase-js@2";\nconst admin = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);\nDeno.serve(async (req) => {\n  const token = req.headers.get("Authorization")!.replace("Bearer ", "");\n  const { data: { user } } = await admin.auth.getUser(token);\n  const body = await req.json();\n  const { data: existing } = await admin.from("enrollments").select("id").eq("user_id", user!.id).eq("course_id", body.course_id).maybeSingle();\n  await admin.from("enrollments").update({ status: "pending" }).eq("id", existing!.id);\n  return Response.json({ ok: true });\n});\n`,
  });
  assert.equal(scan({ root, minSeverity: "info" }).findings.filter((x) => x.checkId === "authz/idor").length, 0);
});
