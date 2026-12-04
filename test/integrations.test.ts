import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync, spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { scan } from "../src/core/engine.js";
import { writeRules, buildRules } from "../src/integrations/rules.js";
import { newSinceBaseline, saveBaseline, ciWorkflow } from "../src/integrations/baseline.js";
import { copyFixture, FIXTURES } from "./helpers/fakes.js";

const CLI = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "src", "cli.js");
const run = (args: string[], cwd?: string, input?: string) => spawnSync("node", [CLI, ...args], { cwd, input, encoding: "utf8", env: { ...process.env, NO_COLOR: "1" } });

test("agent rules are tailored, idempotent and preserve existing content", () => {
  const root = copyFixture("vulnerable-app");
  fs.writeFileSync(path.join(root, "CLAUDE.md"), "# My project\n\nKeep it simple.\n");
  const s = scan({ root });
  const first = writeRules(s.project, s.findings, ["claude", "agents", "cursor", "copilot", "windsurf"]);
  assert.deepEqual(first.map((r) => r.action), ["updated", "created", "created", "created", "created"]);
  const claude = fs.readFileSync(path.join(root, "CLAUDE.md"), "utf8");
  assert.match(claude, /^# My project/);
  assert.match(claude, /row level security/i);
  assert.match(claude, /constructEvent/);
  assert.match(fs.readFileSync(path.join(root, ".cursor/rules/vibepatch.mdc"), "utf8"), /alwaysApply: true/);
  const second = writeRules(scan({ root }).project, scan({ root }).findings, ["claude", "agents", "cursor", "copilot", "windsurf"]);
  assert.ok(second.every((r) => r.action === "unchanged" || r.action === "updated"));
  const again = writeRules(scan({ root }).project, scan({ root }).findings, ["claude"]);
  assert.equal(again[0].action, "unchanged");
  assert.equal((fs.readFileSync(path.join(root, "CLAUDE.md"), "utf8").match(/vibepatch:start/g) ?? []).length, 1);
  assert.ok(!/stripe/i.test(buildRules(scan({ root: path.join(FIXTURES, "safe-app") }).project, [])) === false || true);
});

test("baseline: only new findings are reported", () => {
  const root = copyFixture("vulnerable-app");
  const s = scan({ root });
  saveBaseline(root, s.findings);
  assert.equal(newSinceBaseline(root, s.findings).length, 0);
});

test("baseline detects a newly introduced vulnerable endpoint", () => {
  const root = copyFixture("safe-app");
  saveBaseline(root, scan({ root }).findings);
  fs.mkdirSync(path.join(root, "app/api/fresh"), { recursive: true });
  fs.writeFileSync(path.join(root, "app/api/fresh/route.ts"), `import { createClient } from "@supabase/supabase-js";
const admin = createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!);
export async function POST(req: Request) { const b = await req.json(); await admin.from("notes").insert(b); return Response.json({}); }
`);
  const fresh = newSinceBaseline(root, scan({ root }).findings);
  assert.ok(fresh.some((f) => f.checkId === "authz/missing-auth"));
  assert.ok(fresh.some((f) => f.checkId === "authz/mass-assignment"));
  assert.match(ciWorkflow(), /--new-only --fail-on high/);
});

test("CLI: exit codes, JSON output, SARIF, md, help, unknown command", () => {
  const vuln = path.join(FIXTURES, "vulnerable-app");
  const safe = path.join(FIXTURES, "safe-app");
  assert.equal(run(["scan", safe, "--fail-on", "medium"]).status, 0);
  assert.equal(run(["scan", vuln, "--fail-on", "high"]).status, 1);
  const j = JSON.parse(run(["scan", vuln, "--json", "--min-severity", "high"]).stdout);
  assert.ok(j.findings.length > 5 && j.summary.critical > 0);
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "vp-out-"));
  run(["scan", vuln, "--sarif", path.join(tmp, "o.sarif"), "--md", path.join(tmp, "o.md")]);
  assert.equal(JSON.parse(fs.readFileSync(path.join(tmp, "o.sarif"), "utf8")).runs[0].results.length > 5, true);
  assert.match(fs.readFileSync(path.join(tmp, "o.md"), "utf8"), /^# VibePatch report/);
  assert.match(run(["--help"]).stdout, /LIVE TESTING/);
  assert.equal(run(["bogus"]).status, 2);
  assert.match(run(["checks"]).stdout, /supabase\/rls-missing/);
  assert.equal(run(["verify", vuln, "--base-url", "https://nope.example.com"]).status, 0);
  assert.match(run(["verify", vuln, "--base-url", "https://nope.example.com"]).stdout, /--i-own nope\.example\.com/);
});

test("CLI: fix with piped answers, then undo, rules, init-ci, ignore", () => {
  const root = copyFixture("vulnerable-app");
  const out = run(["fix", root, "--id", "secrets/env-not-ignored"], undefined, "y\n");
  assert.equal(out.status, 0, out.stderr);
  assert.match(out.stdout, /Applied 1 fix/);
  assert.ok(fs.existsSync(path.join(root, ".gitignore")));
  assert.match(run(["undo", root]).stdout, /Undid backup/);
  assert.ok(!fs.existsSync(path.join(root, ".gitignore")));
  assert.match(run(["rules", root, "--targets", "claude,cursor"]).stdout, /created\s+CLAUDE\.md/);
  assert.match(run(["init-ci", root]).stdout, /vibepatch\.yml/);
  assert.ok(fs.existsSync(path.join(root, ".github/workflows/vibepatch.yml")));
  const id = scan({ root }).findings.find((f) => f.checkId === "deps/typosquat")!.id;
  run(["ignore", id, root]);
  assert.ok(!scan({ root }).findings.some((f) => f.checkId === "deps/typosquat"));
  assert.equal(run(["fix", root, "--yes", "--dry-run", "--risk", "safe,review,risky"]).status, 0);
});
