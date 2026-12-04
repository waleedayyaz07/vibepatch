import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { scan } from "../src/core/engine.js";
import { runFixFlow, type Prompter } from "../src/fix/flow.js";
import { applyPlan, planFixes, undo, listBackups } from "../src/fix/apply.js";
import { copyFixture } from "./helpers/fakes.js";

function snapshot(root: string): Record<string, string> {
  const out: Record<string, string> = {};
  const walk = (d: string) => { for (const e of fs.readdirSync(d, { withFileTypes: true })) { if (e.name === ".vibepatch") continue; const p = path.join(d, e.name); e.isDirectory() ? walk(p) : (out[path.relative(root, p)] = fs.readFileSync(p, "utf8")); } };
  walk(root);
  return out;
}

function scripted(answers: string[]): { p: Prompter; out: string[]; asked: string[] } {
  const out: string[] = [], asked: string[] = [];
  return { out, asked, p: { write: (s) => out.push(s), ask: async (q) => { asked.push(q); return answers.shift() ?? ""; } } };
}
const style = { color: false };

test("non-interactive --yes applies only safe fixes, then undo restores byte-for-byte", async () => {
  const root = copyFixture("vulnerable-app");
  const before = snapshot(root);
  const s = scan({ root });
  const io = scripted([]);
  const res = await runFixFlow(s, { yes: true, risks: ["safe"], prompter: io.p, style });
  assert.ok(res.applied.length >= 1);
  assert.ok(res.applied.every((f) => f.fix!.risk === "safe"));
  assert.match(fs.readFileSync(path.join(root, ".gitignore"), "utf8"), /\.env/);
  assert.ok(res.resolved >= 1, "re-scan confirms the fix resolved something");
  assert.equal(res.newFindings.length, 0);
  assert.equal(listBackups(root).length, 1);
  undo(root);
  assert.deepEqual(snapshot(root), before);
});

test("interactive flow: risky fixes need the exact word 'yes'", async () => {
  const root = copyFixture("vulnerable-app");
  const s = scan({ root });
  const risky = s.findings.filter((f) => f.fix?.risk === "risky" && f.fix.edits.length);
  assert.ok(risky.length > 0);
  // Answer "y" (not accepted) then Enter for every risky prompt; safe batch: n; review: n
  const answers = ["n", ...Array(60).fill(["y", ""]).flat()];
  const io = scripted(answers);
  const res = await runFixFlow(s, { prompter: io.p, style, dryRun: false });
  assert.equal(res.applied.filter((f) => f.fix!.risk === "risky").length, 0);
  assert.ok(io.out.join("").includes("Please type exactly 'yes'"));
});

test("interactive flow: approving one risky fix writes a migration, shows a diff, and re-scan resolves it", async () => {
  const root = copyFixture("vulnerable-app");
  const s = scan({ root });
  const target = s.findings.find((f) => f.checkId === "supabase/rls-missing" && f.subject?.table === "notes")!;
  const io = scripted(["yes"]);
  const res = await runFixFlow(s, { ids: [target.id], prompter: io.p, style });
  assert.equal(res.applied.length, 1);
  const out = io.out.join("");
  assert.match(out, /\+alter table public\.notes enable row level security/);
  assert.match(out, /May break/);
  const mig = fs.readdirSync(path.join(root, "supabase/migrations")).find((f) => f.includes("vibepatch_rls_notes"));
  assert.ok(mig);
  assert.match(fs.readFileSync(path.join(root, "supabase/migrations", mig!), "utf8"), /auth\.uid\(\)\) = user_id/);
  assert.ok(!res.after!.findings.some((f) => f.checkId === "supabase/rls-missing" && f.subject?.table === "notes"));
  assert.ok(res.resolved >= 1);
});

test("dry run changes nothing", async () => {
  const root = copyFixture("vulnerable-app");
  const before = snapshot(root);
  const s = scan({ root });
  const io = scripted([]);
  await runFixFlow(s, { yes: true, risks: ["safe", "review", "risky"], dryRun: true, prompter: io.p, style });
  assert.deepEqual(snapshot(root), before);
  assert.equal(listBackups(root).length, 0);
});

test("secret-to-env fix replaces the literal, writes .env.local, and rotation is called out", async () => {
  const root = copyFixture("vulnerable-app");
  const s = scan({ root });
  const f = s.findings.find((x) => x.checkId === "secrets/hardcoded" && x.locations[0].file === "lib/stripe.ts")!;
  const io = scripted([]);
  const res = await runFixFlow(s, { yes: true, risks: ["review"], ids: [f.id], prompter: io.p, style });
  assert.equal(res.applied.length, 1);
  assert.match(fs.readFileSync(path.join(root, "lib/stripe.ts"), "utf8"), /new Stripe\(process\.env\.STRIPE_SECRET_KEY\)/);
  assert.match(fs.readFileSync(path.join(root, ".env.local"), "utf8"), /STRIPE_SECRET_KEY=sk_live_/);
  assert.match(io.out.join(""), /Rotate/);
  assert.ok(!scan({ root }).findings.some((x) => x.checkId === "secrets/hardcoded" && x.locations[0].file === "lib/stripe.ts"));
});

test("stale or ambiguous edits are refused instead of guessed", () => {
  const root = copyFixture("vulnerable-app");
  const plan = planFixes(root, [{ summary: "x", risk: "safe", mayBreak: "", edits: [{ file: "lib/stripe.ts", find: "does-not-exist", replace: "y" }] }]);
  assert.match(plan.problems.join(" "), /not found/);
  assert.throws(() => applyPlan(root, plan, ["x"]));
  const esc = planFixes(root, [{ summary: "x", risk: "safe", mayBreak: "", edits: [{ file: "../outside.txt", create: "boom" }] }]);
  assert.match(esc.problems.join(" "), /outside the project/);
});

test("an edit that would break syntax is rejected", () => {
  const root = copyFixture("vulnerable-app");
  const plan = planFixes(root, [{ summary: "x", risk: "safe", mayBreak: "", edits: [{ file: "lib/stripe.ts", find: "new Stripe(", replace: "new Stripe((" }] }]);
  assert.match(plan.problems.join(" "), /syntax error/);
});

test("auth guard fix is inserted using the file's own session client and re-scans clean", async () => {
  const root = copyFixture("safe-app");
  fs.writeFileSync(path.join(root, "app/api/notes/route.ts"), `import { createClient } from "@/lib/supabase-server";
import { createClient as admin } from "@supabase/supabase-js";

export async function POST(req: Request) {
  const supabase = createClient();
  const body = await req.json();
  const svc = admin(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!);
  await svc.from("audit_log").insert({ text: String(body.text) });
  return Response.json({ ok: true });
}
`);
  const s = scan({ root });
  const f = s.findings.find((x) => x.checkId === "authz/missing-auth")!;
  assert.ok(f, "missing-auth is raised");
  assert.ok(f.fix?.edits.length, "automatic guard is offered because the file already creates a session client");
  const io = scripted([]);
  const res = await runFixFlow(s, { yes: true, risks: ["review"], ids: [f.id], prompter: io.p, style });
  assert.equal(res.applied.length, 1);
  const txt = fs.readFileSync(path.join(root, "app/api/notes/route.ts"), "utf8");
  assert.match(txt, /supabase\.auth\.getUser\(\)/);
  assert.match(txt, /status: 401/);
  assert.ok(!res.after!.findings.some((x) => x.checkId === "authz/missing-auth"));
});
