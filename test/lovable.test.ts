import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scan } from "../src/core/engine.js";
import { analyzeDom } from "../src/web/domxss.js";

function proj(files: Record<string, string>): string {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "vs-lov-"));
  for (const [p, c] of Object.entries(files)) { fs.mkdirSync(path.dirname(path.join(root, p)), { recursive: true }); fs.writeFileSync(path.join(root, p), c); }
  return root;
}
const PKG = JSON.stringify({ dependencies: { "@supabase/supabase-js": "2.0.0", react: "18.3.1", vite: "5.0.0" } });
const find = (root: string, id: string) => scan({ root, minSeverity: "info" }).findings.filter((f) => f.checkId === id);

// Patterns from real Lovable repos (abelv22/project-foundation: a "security lockdown" migration that alters/drops earlier policies).
test("ALTER POLICY / DROP POLICY in later migrations remove earlier holes", () => {
  const root = proj({
    "package.json": PKG,
    "supabase/migrations/20260101_a.sql": `create table public.expenses (id uuid primary key, user_id uuid, amount int);\nalter table public.expenses enable row level security;\ncreate policy "Allow all" on public.expenses for all using (true) with check (true);\ncreate policy "old" on public.expenses for update using (true);`,
    "supabase/migrations/20261102_lockdown.sql": `alter policy "Allow all" on public.expenses to authenticated using (user_id = auth.uid()) with check (user_id = auth.uid());\ndrop policy if exists "old" on public.expenses;`,
  });
  assert.deepEqual(find(root, "supabase/policy-open").map((f) => f.title), []);
});

test("stray SQL scripts and non-numbered files do not override the real migration history", () => {
  const root = proj({
    "package.json": PKG,
    "supabase/migrations/20260101_a.sql": `create table public.notes (id uuid primary key, user_id uuid);\nalter table public.notes enable row level security;\ncreate policy "own" on public.notes for all using (user_id = auth.uid());`,
    "supabase/migrations/COMBINED_FULL_MIGRATION.sql": `create policy "own" on public.notes for all using (true) with check (true);`,
    "temp_migration.sql": `create policy "own" on public.notes for all using (true);`,
  });
  assert.deepEqual(find(root, "supabase/policy-open").map((f) => f.title), []);
});

test("duplicate re-runs of the same policy are one policy; real holes in the final state are still reported", () => {
  const root = proj({
    "package.json": PKG,
    "supabase/migrations/20260101_a.sql": `create table public.alerts (id uuid primary key, body text);\nalter table public.alerts enable row level security;\ncreate policy "alerts_update" on public.alerts for update using (true);`,
    "supabase/migrations/20260102_b.sql": `drop policy if exists "alerts_update" on public.alerts;\ncreate policy "alerts_update" on public.alerts for update using (true);`,
  });
  const f = find(root, "supabase/policy-open");
  assert.equal(f.length, 1); assert.equal(f[0].severity, "critical");
});

test("REVOKE EXECUTE, ALTER FUNCTION and ALTER VIEW security_invoker are honoured; role-check helpers are not flagged", () => {
  const root = proj({
    "package.json": PKG,
    "supabase/migrations/20260101_a.sql": `create function public.secret_report() returns setof auth.users language sql security definer as $$ select * from auth.users $$;
create function public.cleanup() returns void language sql security definer as $$ select 1 $$;
create function public.is_admin() returns boolean language sql security definer set search_path = public as $$ select true $$;
create function public.leaky() returns setof auth.users language sql security definer as $$ select * from auth.users $$;
create table public.t (id int, user_id uuid); alter table public.t enable row level security;
create view public.v as select * from public.t;`,
    "supabase/migrations/20260102_b.sql": `revoke all on function public.secret_report() from public, anon;\nalter function public.cleanup() security invoker;\nalter view public.v set (security_invoker = on);`,
  });
  const t = find(root, "supabase/security-definer").map((f) => f.title).join(" | ");
  assert.ok(!/secret_report|cleanup|is_admin/.test(t), t);
  assert.match(t, /leaky/);
  assert.deepEqual(find(root, "supabase/view-bypasses-rls").map((f) => f.title), []);
});

test("insert-only policies are calibrated: logs low, ordinary tables medium, update/delete critical", () => {
  const root = proj({
    "package.json": PKG,
    "supabase/migrations/20260101_a.sql": `create table public.app_events (id int); create table public.leads (id int); create table public.alerts (id int);
alter table public.app_events enable row level security; alter table public.leads enable row level security; alter table public.alerts enable row level security;
create policy "e" on public.app_events for insert with check (true);
create policy "l" on public.leads for insert with check (true);
create policy "a" on public.alerts for delete using (true);`,
  });
  const sev = Object.fromEntries(find(root, "supabase/policy-open").map((f) => [f.subject?.table, f.severity]));
  assert.deepEqual(sev, { app_events: "low", leads: "medium", alerts: "critical" });
});

test("social tables that are public by design (comments, likes, follows) are not 'private data exposed'", () => {
  const root = proj({
    "package.json": PKG,
    "supabase/migrations/20260101_a.sql": `create table public.user_follows (id uuid primary key, user_id uuid, following uuid);\nalter table public.user_follows enable row level security;\ncreate policy "Users can view all follows" on public.user_follows for select using (true);\ncreate table public.user_messages (id uuid primary key, user_id uuid, body text);\nalter table public.user_messages enable row level security;\ncreate policy "read" on public.user_messages for select using (true);`,
  });
  const by = Object.fromEntries(find(root, "supabase/policy-open").map((f) => [f.subject?.table, f.severity]));
  assert.notEqual(by.user_follows, "high"); assert.equal(by.user_messages, "high");
});

test("GitHub-Pages SPA 404 redirect built on location.host is not an open redirect; location-controlled hosts still are", () => {
  const ok = analyzeDom(`var p = location.pathname + location.search; var u = window.location.protocol + '//' + window.location.host + '/app/?/' + encodeURIComponent(p); window.location.replace(u);`);
  assert.equal(ok.filter((i) => i.rule === "open-redirect").length, 0);
  const bad = analyzeDom(`var t = new URLSearchParams(location.search).get("next"); window.location.replace(t);`);
  assert.ok(bad.some((i) => i.rule === "open-redirect"));
});

// Found by replaying real migrations through PostgreSQL 16 and diffing pg_policies against VibePatch's model.
test("policy names that contain ' on ' are parsed whole (validated against real Postgres)", () => {
  const root = proj({
    "package.json": PKG,
    "supabase/migrations/20260101_a.sql": `create table public.registros (id uuid primary key, v int);\nalter table public.registros enable row level security;\ncreate policy "Allow public insert on registros" on public.registros for insert with check (true);\ncreate policy "Allow public update on registros" on public.registros for update using (true);`,
    "supabase/migrations/20260102_b.sql": `drop policy if exists "Allow public update on registros" on public.registros;`,
  });
  const t = find(root, "supabase/policy-open").map((f) => f.title);
  assert.equal(t.length, 1, t.join("|")); assert.match(t[0], /Allow public insert on registros/);
});

test("when numbered migrations exist, pending/ and root scripts are not part of the schema", () => {
  const root = proj({
    "package.json": PKG,
    "supabase/migrations/20260101_a.sql": `create table public.t (id uuid primary key, user_id uuid);\nalter table public.t enable row level security;\ncreate policy "own" on public.t for all using (user_id = auth.uid());`,
    "supabase/pending/later.sql": `create policy "open" on public.t for all using (true) with check (true);`,
    "setup.sql": `create table public.ghost (id int);`,
  });
  assert.deepEqual(find(root, "supabase/policy-open"), []);
  assert.deepEqual(find(root, "supabase/rls-missing"), []);
  const only = proj({ "package.json": PKG, "schema.sql": `create table public.notes (id int, user_id uuid);` });
  assert.equal(find(only, "supabase/rls-missing").length, 1, "without migrations every .sql file counts");
});
