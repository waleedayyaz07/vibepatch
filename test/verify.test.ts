import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { scan } from "../src/core/engine.js";
import { verify } from "../src/verify/index.js";
import { checkOwnership } from "../src/verify/gate.js";
import { copyFixture, setEnv, startFakeSupabase, startFakeWeb } from "./helpers/fakes.js";

const U1 = "00000000-0000-4000-8000-00000000a001";
const U2 = "00000000-0000-4000-8000-00000000a002";

async function setup() {
  const sb = await startFakeSupabase({
    profiles: { mode: "open", rows: [{ id: U1, email: "a@x.test", role: "user" }] },
    notes: { mode: "open", rows: [{ id: "n1", user_id: U1, body: "secret diary" }], notNull: true },
    orders: { mode: "authed-all", rows: [{ id: "o1", user_id: U1, total_cents: 100 }, { id: "o2", user_id: U2, total_cents: 5 }] },
    invoices_hidden: { mode: "open", rows: [{ id: "x1", email: "z@x.test", amount: 1 }] },
  }, { publicBucket: true });
  const root = copyFixture("vulnerable-app");
  setEnv(root, "NEXT_PUBLIC_SUPABASE_URL", sb.url);
  const s = scan({ root, minSeverity: "info" });
  return { sb, root, s };
}

test("anonymous probes prove RLS holes without leaking data values", async () => {
  const { sb, s } = await setup();
  try {
    const rep = await verify(s, { confirm: [], allowWrites: false, signup: false, rps: 1000 });
    const rls = rep.findings.find((f) => f.checkId === "supabase/rls-missing" && f.subject?.table === "notes")!;
    assert.ok(rls.proof, "static finding upgraded with live proof");
    assert.equal(rls.confidence, 1);
    assert.match(rls.proof!.evidence!, /columns: id, user_id, body/);
    assert.ok(!JSON.stringify(rep.findings).includes("secret diary"), "row values never appear in output");
    assert.ok(rep.findings.find((f) => f.checkId === "supabase/policy-open" && f.subject?.table === "profiles")?.proof);
    // table that only exists on the live DB (not in migrations) is discovered through the schema listing
    const extra = rep.added.find((f) => f.checkId === "verify/anon-readable-table" && f.subject?.table === "invoices_hidden");
    assert.ok(extra && extra.severity === "critical" || extra?.severity === "medium");
    assert.ok(rep.added.some((f) => f.checkId === "verify/openapi-exposed"));
    // writes were NOT attempted
    assert.ok(!sb.requests.some((r) => r.method === "POST" && r.url.startsWith("/rest/v1/")), "no inserts without --allow-writes");
    assert.ok(rep.notes.some((n) => /allow-writes/.test(n)));
  } finally { await sb.close(); }
});

test("a finding that the live database contradicts is downgraded, not shouted", async () => {
  const { sb, s } = await setup();
  try {
    sb.tables.notes.mode = "owner";
    const rep = await verify(s, { confirm: [], allowWrites: false, signup: false, rps: 1000 });
    const f = rep.findings.find((x) => x.checkId === "supabase/rls-missing" && x.subject?.table === "notes")!;
    assert.equal(f.severity, "info");
    assert.match(f.title, /not reproducible live/);
    assert.ok(rep.mitigated >= 1);
  } finally { await sb.close(); }
});

test("write probes (opt-in) detect writable tables and clean up after themselves", async () => {
  const { sb, s } = await setup();
  try {
    const rep = await verify(s, { confirm: [], allowWrites: true, signup: false, rps: 1000 });
    const w = rep.added.filter((f) => f.checkId === "verify/anon-writable-table").map((f) => f.subject!.table);
    assert.ok(w.includes("profiles"), "profiles insert accepted");
    assert.ok(w.includes("notes"), "notes rejected only by a constraint, i.e. after the RLS check");
    assert.equal(sb.tables.profiles.rows.length, 1, "inserted test row was removed again");
  } finally { await sb.close(); }
});

test("cross-user read: a fresh test user sees other users' rows", async () => {
  const { sb, s } = await setup();
  try {
    const rep = await verify(s, { confirm: [], allowWrites: false, signup: true, rps: 1000 });
    const f = rep.added.find((x) => x.checkId === "verify/cross-user-read" && x.subject?.table === "orders");
    assert.ok(f, "orders policy lets any logged-in user read everyone's rows");
    assert.match(f!.proof!.evidence!, /Distinct user_id values other than the caller's: 2/);
    assert.ok(rep.notes.some((n) => /throw-away test user/.test(n)));
    const orderFinding = rep.findings.find((x) => x.checkId === "supabase/policy-open" && x.subject?.table === "orders")!;
    assert.ok(orderFinding.proof, "static policy finding gets the proof");
  } finally { await sb.close(); }
});

test("storage: listable public bucket is proven", async () => {
  const { sb, s } = await setup();
  try {
    const rep = await verify(s, { confirm: [], allowWrites: false, signup: false, rps: 1000 });
    const st = rep.findings.find((f) => f.checkId === "supabase/storage" && f.subject?.bucket === "invoices")!;
    assert.ok(st.proof);
  } finally { await sb.close(); }
});

test("web probes: gated routes are cleared, open ones proven, bundle secrets and source maps found", async () => {
  const { sb, root, s } = await setup();
  const jwt = fs.readFileSync(path.join(root, ".env"), "utf8").match(/SUPABASE_SERVICE_ROLE_KEY=(\S+)/)![1];
  const web = await startFakeWeb(jwt);
  try {
    const rep = await verify(s, { baseUrl: web.url, confirm: [], allowWrites: false, signup: false, rps: 1000 });
    const stats = rep.findings.find((f) => f.checkId === "authz/missing-auth" && f.title.includes("/api/admin/stats"))!;
    assert.equal(stats.severity, "info", "401 from the live app clears the static finding");
    const notes = rep.findings.find((f) => f.checkId === "authz/missing-auth" && f.title.includes("GET /api/notes/[id]"))!;
    assert.ok(notes.proof, "handler reached anonymously (404, not 401)");
    assert.ok(rep.added.some((f) => f.checkId === "verify/secret-in-bundle"));
    assert.ok(rep.added.some((f) => f.checkId === "verify/source-maps"));
    assert.ok(!web.hits.some((h) => !h.startsWith("GET ")), "web probes only issue GET requests");
    assert.ok(!JSON.stringify(rep.added).includes(jwt), "secret value is never echoed");
  } finally { await sb.close(); await web.close(); }
});

test("ownership gate: remote hosts need explicit confirmation, and Supabase hosts must come from the project", async () => {
  assert.equal(checkOwnership("localhost", []).allowed, true);
  assert.equal(checkOwnership("abc.supabase.co", [], { requireInProject: new Set(["abc.supabase.co"]) }).allowed, false);
  assert.equal(checkOwnership("abc.supabase.co", ["abc.supabase.co"], { requireInProject: new Set(["abc.supabase.co"]) }).allowed, true);
  assert.equal(checkOwnership("victim.supabase.co", ["victim.supabase.co"], { requireInProject: new Set(["abc.supabase.co"]) }).allowed, false, "cannot be pointed at someone else's project");
  assert.equal(checkOwnership("example.com", ["other.com"]).allowed, false);

  // end to end with a mock fetch: no network call may happen for a refused host
  const root = copyFixture("vulnerable-app");
  const s = scan({ root, minSeverity: "info" });
  let calls = 0;
  const f: typeof fetch = async () => { calls++; return new Response("{}"); };
  const refused = await verify(s, { baseUrl: "https://myapp.example.com", confirm: [], allowWrites: false, signup: false, rps: 1000, fetch: f });
  assert.ok(refused.refused.some((r) => /--i-own myapp\.example\.com/.test(r)));
  assert.ok(refused.refused.some((r) => /fixtureprojref\.supabase\.co/.test(r)));
  assert.equal(calls, 0, "refused targets receive zero requests");
  const allowed = await verify(s, { baseUrl: "https://myapp.example.com", confirm: ["myapp.example.com", "fixtureprojref.supabase.co"], allowWrites: false, signup: false, rps: 1000, fetch: f });
  assert.ok(calls > 0);
  assert.equal(allowed.refused.length, 0);
});
