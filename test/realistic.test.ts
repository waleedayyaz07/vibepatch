import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scan } from "../src/core/engine.js";

function mk(files: Record<string, string>): string {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "vibepatch-real-"));
  for (const [p, c] of Object.entries(files)) { fs.mkdirSync(path.dirname(path.join(root, p)), { recursive: true }); fs.writeFileSync(path.join(root, p), c); }
  return root;
}
const pkg = (deps: Record<string, string>) => JSON.stringify({ name: "x", dependencies: deps });
const serious = (r: ReturnType<typeof scan>) => r.findings.filter((f) => ["medium", "high", "critical"].includes(f.severity)).map((f) => `${f.checkId}: ${f.title}`);

test("false-positive guard: idiomatic secure Next.js + Supabase code produces no findings", () => {
  const root = mk({
    "package.json": pkg({ next: "14", react: "18", "@supabase/ssr": "0.5", "@supabase/supabase-js": "2", stripe: "16", svix: "1", "@clerk/nextjs": "5", "package-lock": "1" }),
    "package-lock.json": "{}",
    ".gitignore": ".env*\n!.env.example\n",
    "utils/supabase/server.ts": `import { createServerClient } from "@supabase/ssr"; import { cookies } from "next/headers";
export async function createClient() { const c = await cookies(); return createServerClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!, { cookies: { getAll: () => c.getAll() } }); }`,
    "supabase/migrations/001.sql": `create table public.todos (id uuid primary key, user_id uuid references auth.users(id), title text);
alter table public.todos enable row level security;
create policy "t_sel" on public.todos for select to authenticated using ((select auth.uid()) = user_id);
create policy "t_ins" on public.todos for insert to authenticated with check ((select auth.uid()) = user_id);
create policy "t_upd" on public.todos for update to authenticated using ((select auth.uid()) = user_id) with check ((select auth.uid()) = user_id);
create policy "t_del" on public.todos for delete to authenticated using ((select auth.uid()) = user_id);`,
    "app/api/todos/[id]/route.ts": `import { createClient } from "@/utils/supabase/server";
import { NextResponse } from "next/server";
export async function PATCH(req: Request, { params }: { params: { id: string } }) {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return NextResponse.json({ error: "no" }, { status: 401 });
  const { title } = await req.json();
  const { error } = await supabase.from("todos").update({ title }).eq("id", params.id);
  return NextResponse.json({ ok: !error });
}`,
    "app/actions.ts": `"use server";
import { createClient } from "@/utils/supabase/server";
import { redirect } from "next/navigation";
export async function addTodo(formData: FormData) {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) redirect("/login");
  await supabase.from("todos").insert({ title: String(formData.get("title")), user_id: user.id });
}`,
    "app/api/clerk/route.ts": `import { auth } from "@clerk/nextjs/server";
import { createClient } from "@supabase/supabase-js";
const admin = createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!);
export async function GET() { const { userId } = await auth(); if (!userId) return new Response("no", { status: 401 }); const { data } = await admin.from("todos").select("*").eq("user_id", userId); return Response.json(data); }`,
    "app/api/webhook/clerk/route.ts": `import { Webhook } from "svix";
import { createClient } from "@supabase/supabase-js";
const admin = createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!);
export async function POST(req: Request) { const body = await req.text(); const wh = new Webhook(process.env.CLERK_WEBHOOK_SECRET!); const evt: any = wh.verify(body, Object.fromEntries(req.headers)); await admin.from("todos").insert({ title: evt.type }); return new Response("ok"); }`,
    "components/TodoList.tsx": `"use client";
import { createBrowserClient } from "@supabase/ssr";
import { useEffect, useState } from "react";
const sb = createBrowserClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!);
export default function TodoList() { const [t, setT] = useState<any[]>([]); useEffect(() => { sb.from("todos").select("*").then((r) => setT(r.data ?? [])); }, []); return <ul>{t.map((x) => <li key={x.id}>{x.title}</li>)}</ul>; }`,
    ".env.example": "NEXT_PUBLIC_SUPABASE_URL=\nNEXT_PUBLIC_SUPABASE_ANON_KEY=\n",
  });
  const r = scan({ root, minSeverity: "info" });
  assert.deepEqual(r.checkErrors, []);
  assert.deepEqual(serious(r), []);
});

test("middleware-protected routes are not reported as unauthenticated, but are lower-trust than in-handler checks", () => {
  const root = mk({
    "package.json": pkg({ next: "14", react: "18", "@supabase/ssr": "0.5", "@supabase/supabase-js": "2" }),
    "package-lock.json": "{}",
    "middleware.ts": `import { createServerClient } from "@supabase/ssr"; import { NextResponse } from "next/server";
export async function middleware(req: Request) { const supabase = createServerClient("u", "k", { cookies: {} as any }); const { data: { user } } = await supabase.auth.getUser(); if (!user) return NextResponse.redirect(new URL("/login", req.url)); return NextResponse.next(); }
export const config = { matcher: ["/api/private/:path*", "/dashboard/:path*"] };`,
    "app/api/private/stuff/route.ts": `import { createClient } from "@supabase/supabase-js";
const admin = createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!);
export async function POST(req: Request) { const b = await req.json(); await admin.from("things").insert({ name: String(b.name) }); return Response.json({}); }`,
    "app/api/public/stuff/route.ts": `import { createClient } from "@supabase/supabase-js";
const admin = createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!);
export async function POST(req: Request) { const b = await req.json(); await admin.from("things").insert({ name: String(b.name) }); return Response.json({}); }`,
  });
  const r = scan({ root, minSeverity: "info" });
  const titles = r.findings.filter((f) => f.checkId === "authz/missing-auth").map((f) => f.title);
  assert.ok(!titles.some((t) => t.includes("/api/private/stuff")), "covered by middleware matcher");
  assert.ok(titles.some((t) => t.includes("/api/public/stuff")), "outside the matcher");
});

test("detection works across other frameworks: Express, pages/api, Vite + Supabase client, edge functions", () => {
  const root = mk({
    "package.json": pkg({ express: "4", react: "18", vite: "5", "@supabase/supabase-js": "2", openai: "4", next: "13" }),
    "server/index.js": `const express = require("express"); const { createClient } = require("@supabase/supabase-js");
const app = express(); const db = createClient(process.env.SUPABASE_URL, process.env.SUPABASE_SERVICE_ROLE_KEY);
const requireAuth = (req, res, next) => next();
app.get("/api/users/:id", async (req, res) => { const { data } = await db.from("users").select("*").eq("id", req.params.id).single(); res.json(data); });
app.post("/api/orders", requireAuth, async (req, res) => { const { data } = await db.from("orders").insert({ total: 1 }); res.json(data); });
app.get("/proxy", async (req, res) => { const r = await fetch(req.query.url); res.send(await r.text()); });
app.get("/run", (req, res) => { require("child_process").exec("ls " + req.query.dir, (e, o) => res.send(o)); });`,
    "pages/api/ask.ts": `import OpenAI from "openai"; const o = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });
export default async function handler(req: any, res: any) { const r = await o.chat.completions.create({ model: "gpt-4o", messages: [{ role: "user", content: req.body.q }] }); res.json(r); }`,
    "src/lib/ai.ts": `import OpenAI from "openai"; export const ai = new OpenAI({ apiKey: import.meta.env.VITE_OPENAI_API_KEY, dangerouslyAllowBrowser: true });`,
    "supabase/functions/send-email/index.ts": `import { serve } from "https://deno.land/std/http/server.ts";
serve(async (req) => { const { to } = await req.json(); return new Response(JSON.stringify({ sent: to })); });`,
    "supabase/config.toml": `[functions.send-email]\nverify_jwt = false\n`,
    ".env": "VITE_OPENAI_API_KEY=sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdefABCDEF\n",
  });
  const r = scan({ root, minSeverity: "info" });
  const has = (c: string, t: string) => r.findings.some((f) => f.checkId === c && f.title.includes(t));
  assert.ok(has("authz/idor", "users"), "express route: id from req.params into service-role query");
  assert.ok(!r.findings.some((f) => f.checkId === "authz/missing-auth" && f.title.includes("/api/orders")), "named auth middleware recognised");
  assert.ok(has("web/dangerous-sinks", "URL chosen by the caller"), "SSRF");
  assert.ok(has("web/dangerous-sinks", "shell command"), "command injection");
  assert.ok(has("authz/missing-auth", "/api/ask"), "pages/api AI endpoint");
  assert.ok(has("ai/key-in-client", "VITE_OPENAI_API_KEY") || r.findings.some((f) => f.checkId.startsWith("ai/key") || f.checkId === "secrets/client-exposed-env"));
  assert.ok(has("supabase/edge-jwt-off", "send-email"));
});

test("RLS policy edge cases", () => {
  const root = mk({
    "package.json": pkg({ "@supabase/supabase-js": "2" }),
    "supabase/migrations/001.sql": `
create table public.posts (id uuid primary key, author_id uuid references auth.users(id), body text);
alter table public.posts enable row level security;
create policy "all auth" on public.posts for select to authenticated using (auth.role() = 'authenticated');
create policy "ins" on public.posts for insert to authenticated with check (true);
create policy "upd" on public.posts for update to authenticated using (author_id = (select auth.uid()));
create table public.lookup (id int primary key, label text);
alter table public.lookup enable row level security;
create policy "public read" on public.lookup for select using (true);
create table public.later (id int primary key, user_id uuid);
alter table public.later enable row level security;
-- RLS toggled off again by a later migration
alter table public.later disable row level security;
`,
  });
  const r = scan({ root, minSeverity: "info" });
  const t = r.findings.map((f) => f.title);
  assert.ok(t.some((x) => /lets any logged-in user read everyone's rows/.test(x)), "auth.role() = authenticated is not an ownership check");
  assert.ok(t.some((x) => /INSERT policy "ins"/.test(x) && /any logged-in user insert/.test(x)), "with check (true) for authenticated");
  assert.ok(!t.some((x) => /UPDATE policy has no WITH CHECK/.test(x)), "update without with check is safe: Postgres reuses USING (verified on PG16)");
  assert.ok(r.findings.some((f) => f.checkId === "supabase/rls-missing" && f.subject?.table === "later"), "disable after enable is honoured");
  assert.ok(!r.findings.some((f) => f.subject?.table === "lookup" && f.severity !== "info"), "public lookup table is fine");
});
