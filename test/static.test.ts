import test from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { scan } from "../src/core/engine.js";
import { parseSql, splitStatements } from "../src/model/sql.js";
import { loadProject } from "../src/core/project.js";
import { FIXTURES } from "./helpers/fakes.js";
import { toJson, toMarkdown, toSarif } from "../src/report/formats.js";

const vuln = () => scan({ root: path.join(FIXTURES, "vulnerable-app"), minSeverity: "info" });
const ids = (r: ReturnType<typeof scan>) => new Set(r.findings.map((f) => f.checkId));

test("vulnerable app: every vulnerability class is detected", () => {
  const r = vuln();
  assert.deepEqual(r.checkErrors, []);
  for (const id of [
    "secrets/hardcoded", "secrets/env-not-ignored", "secrets/client-exposed-env", "secrets/service-role-in-client",
    "supabase/rls-missing", "supabase/policy-open", "supabase/view-bypasses-rls", "supabase/security-definer", "supabase/storage",
    "authz/missing-auth", "authz/idor", "authz/mass-assignment", "authz/jwt-decode-trust",
    "webhook/unverified", "payments/client-trusted-price", "web/dangerous-html", "deps/typosquat", "firebase/rules-open",
  ]) assert.ok(ids(r).has(id), `expected ${id}; got ${[...ids(r)].join(", ")}`);
});

test("vulnerable app: specific findings point at the right places", () => {
  const r = vuln();
  const by = (c: string, pred: (t: string) => boolean = () => true) => r.findings.filter((f) => f.checkId === c && pred(f.title));
  assert.ok(by("secrets/hardcoded").some((f) => f.locations[0].file === "lib/stripe.ts"));
  assert.ok(by("secrets/service-role-in-client").some((f) => f.locations[0].file === "components/Admin.tsx"));
  assert.ok(by("supabase/rls-missing").some((f) => f.subject?.table === "notes"));
  assert.ok(by("supabase/rls-missing").every((f) => f.subject?.table !== "orders" && f.subject?.table !== "profiles"));
  assert.ok(by("authz/idor").some((f) => f.subject?.table === "notes" && f.subject?.op === "delete"));
  assert.ok(by("authz/missing-auth").some((f) => f.title.includes("saveProfile")), "server actions are public endpoints");
  assert.ok(by("authz/missing-auth").some((f) => f.title.includes("/api/chat")));
  assert.ok(by("authz/mass-assignment").some((f) => f.subject?.table === "profiles"));
  assert.ok(by("deps/typosquat").some((f) => f.title.includes("expresss")));
  for (const out of [toJson(r.findings), toMarkdown(r.findings), toSarif(r.findings)]) {
    assert.ok(!/sk_live_4eC39HqLyjWDarjtT1zdp7dc/.test(out), "stripe key must not appear in any report");
    assert.ok(!/sk-proj-[A-Za-z0-9]{40,}/.test(out), "openai key must not appear in any report");
    assert.ok(!/eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{30,}/.test(out), "service_role jwt must not appear in any report");
  }
  assert.equal(JSON.parse(toSarif(r.findings)).version, "2.1.0");
});

test("vulnerable app: webhook handler is reported once, as an unverified webhook", () => {
  const r = vuln();
  const hits = r.findings.filter((f) => f.locations[0]?.file === "app/api/webhook/stripe/route.ts");
  assert.ok(hits.some((f) => f.checkId === "webhook/unverified"));
  assert.ok(!hits.some((f) => f.checkId === "authz/missing-auth"));
});

test("safe app: nothing at medium severity or above", () => {
  const r = scan({ root: path.join(FIXTURES, "safe-app"), minSeverity: "info" });
  assert.deepEqual(r.checkErrors, []);
  const bad = r.findings.filter((f) => ["medium", "high", "critical"].includes(f.severity));
  assert.deepEqual(bad.map((f) => f.title), []);
});

test("sql parser handles dollar-quoted bodies, policies and RLS toggles", () => {
  const sql = `create table public.a (id int, user_id uuid);
create function f() returns void as $$ begin perform 1; end; $$ language plpgsql;
alter table public.a enable row level security;
create policy "p" on public.a for select to authenticated using ((select auth.uid()) = user_id);
alter table public.a disable row level security;`;
  assert.equal(splitStatements(sql).length, 5);
  const dir = path.join(FIXTURES, "vulnerable-app");
  const m = parseSql(loadProject(dir));
  assert.ok(m.tables.get("public.profiles")!.rlsEnabled);
  assert.ok(!m.tables.get("public.notes")!.rlsEnabled);
  assert.equal(m.tables.get("public.notes")!.ownerColumn, "user_id");
  assert.equal(m.policies.find((p) => p.name === "profiles open")!.using, "true");
  assert.ok(m.buckets.some((b) => b.name === "invoices" && b.isPublic));
});

test("inline and file-based suppression", async () => {
  const fs = await import("node:fs");
  const { copyFixture } = await import("./helpers/fakes.js");
  const root = copyFixture("vulnerable-app");
  const before = scan({ root, minSeverity: "info" }).findings.length;
  fs.writeFileSync(path.join(root, ".vibepatchignore"), "deps/typosquat\nfirebase/rules-open\n");
  const after = scan({ root, minSeverity: "info" });
  assert.ok(after.findings.length < before);
  assert.ok(!after.findings.some((f) => f.checkId === "deps/typosquat"));
  assert.ok(after.suppressed.length >= 2);
});
