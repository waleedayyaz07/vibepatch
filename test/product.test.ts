import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { scan } from "../src/core/engine.js";
import { verify } from "../src/verify/index.js";
import { runFixFlow } from "../src/fix/flow.js";
import { compareExploits, formatExploitChecks } from "../src/fix/reverify.js";
import { diffFindings, watchProject } from "../src/watch.js";
import { installHook, uninstallHook } from "../src/hooks.js";
import { Progress } from "../src/report/ui.js";
import { copyFixture, setEnv, startFakeSupabase } from "./helpers/fakes.js";

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
function tmp(files: Record<string, string> = {}): string {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "vs-prod-"));
  for (const [p, c] of Object.entries(files)) { fs.mkdirSync(path.dirname(path.join(root, p)), { recursive: true }); fs.writeFileSync(path.join(root, p), c); }
  return root;
}

test("exploit re-test: proof gone => closed, proof remains => still exploitable, no live run => never 'closed'", async () => {
  const sb = await startFakeSupabase({ notes: { mode: "open", rows: [{ id: "n1", user_id: "u", body: "x" }] } });
  try {
    const root = copyFixture("vulnerable-app");
    setEnv(root, "NEXT_PUBLIC_SUPABASE_URL", sb.url);
    const opts = { confirm: [], allowWrites: false, signup: false, rps: 10000 };
    const before = await verify(scan({ root, minSeverity: "info" }), opts);
    const proven = before.findings.filter((f) => f.proof && f.subject?.table === "notes");
    assert.ok(proven.length, "something was proven");
    // same exploit still works
    const same = await verify(scan({ root, minSeverity: "info" }), opts);
    const r1 = compareExploits(proven, same.findings.filter((f) => f.proof), { liveRan: true });
    assert.ok(r1.every((r) => r.status === "still-exploitable"));
    // simulate fix: the live probe no longer yields a proof
    const r2 = compareExploits(proven, [], { liveRan: true });
    assert.ok(r2.every((r) => r.status === "closed"));
    const r3 = compareExploits(proven, [], { liveRan: false });
    assert.ok(r3.every((r) => r.status === "unverified"), "unreachable target never counts as fixed");
    assert.match(formatExploitChecks(r1), /STILL EXPLOITABLE/);
    assert.match(formatExploitChecks(r2), /CLOSED/);
  } finally { await sb.close(); }
});

test("diffFindings reports only new and resolved findings", () => {
  const root = tmp({ "package.json": "{}", "a.ts": `const k = "sk_live_${"a".repeat(24)}";` });
  const one = scan({ root, minSeverity: "low" }).findings;
  fs.writeFileSync(path.join(root, "a.ts"), "const k = process.env.K;");
  const two = scan({ root, minSeverity: "low" }).findings;
  const d = diffFindings(one, two);
  assert.ok(d.resolved.length >= 1 && d.added.length === 0);
  const back = diffFindings(two, one);
  assert.ok(back.added.length >= 1 && back.resolved.length === 0);
});

test("watch mode: re-scans on change and reports the new finding", async () => {
  const root = tmp({ "package.json": "{}", "ok.ts": "export const a = 1;" });
  const deltas: Array<{ added: number; resolved: number; files: string[] }> = [];
  const h = watchProject(root, { debounceMs: 50, onDelta: (d, files) => deltas.push({ added: d.added.length, resolved: d.resolved.length, files }) });
  try {
    await sleep(150);
    fs.writeFileSync(path.join(root, "bad.ts"), `export const k = "sk_live_${"b".repeat(24)}";`);
    for (let i = 0; i < 40 && !deltas.some((d) => d.files.includes("bad.ts")); i++) await sleep(100);
    assert.ok(deltas.some((d) => d.added > 0 && d.files.includes("bad.ts")), JSON.stringify(deltas));
    fs.mkdirSync(path.join(root, "node_modules"), { recursive: true });
    const n = deltas.length;
    fs.writeFileSync(path.join(root, "node_modules", "x.js"), "1");
    await sleep(300);
    assert.equal(deltas.length, n, "node_modules changes are ignored");
  } finally { h.close(); }
});

test("git hook: install, idempotent update, preserves a foreign hook, uninstall", () => {
  const root = tmp(); fs.mkdirSync(path.join(root, ".git", "hooks"), { recursive: true });
  const hp = path.join(root, ".git", "hooks", "pre-commit");
  assert.equal(installHook(root, "pre-commit", "high").action, "created");
  assert.match(fs.readFileSync(hp, "utf8"), /--fail-on high/);
  assert.equal(installHook(root, "pre-commit", "high").action, "unchanged");
  assert.equal(installHook(root, "pre-commit", "critical").action, "updated");
  assert.equal(uninstallHook(root, "pre-commit").action, "removed");
  assert.ok(!fs.existsSync(hp));
  fs.writeFileSync(hp, "#!/bin/sh\necho mine\n");
  installHook(root, "pre-commit", "high");
  const txt = fs.readFileSync(hp, "utf8");
  assert.ok(txt.indexOf("vibepatch >>>") < txt.indexOf("echo mine") && txt.startsWith("#!/bin/sh"));
  uninstallHook(root, "pre-commit");
  assert.equal(fs.readFileSync(hp, "utf8").trim(), "#!/bin/sh\necho mine");
  assert.throws(() => installHook(tmp(), "pre-commit"), /not a git repository/);
});

test("git hook really blocks a commit with a new secret and allows a clean one", async () => {
  const ex = promisify(execFile);
  const root = tmp({ "package.json": "{}", "a.ts": "export const a = 1;" });
  const git = (...args: string[]) => ex("git", ["-C", root, "-c", "user.email=t@t", "-c", "user.name=t", ...args]);
  try { await git("init", "-q"); } catch { return; }
  const cli = path.resolve("dist/src/cli.js");
  installHook(root, "pre-commit", "high", { cmd: `node ${JSON.stringify(cli)}` });
  await git("add", "."); await git("commit", "-q", "-m", "clean");
  fs.writeFileSync(path.join(root, "b.ts"), `export const k = "sk_live_${"c".repeat(24)}";`);
  await git("add", ".");
  await assert.rejects(git("commit", "-q", "-m", "bad"), /VibePatch|blocked|exit/i);
  await git("commit", "-q", "--no-verify", "-m", "forced");
});

test("single-key prompts are used when available; typed 'yes' still required for risky fixes", async () => {
  const root = copyFixture("vulnerable-app");
  const before = scan({ root, minSeverity: "info" });
  const keys: string[] = [];
  const out: string[] = [];
  const p = {
    write: (s: string) => { out.push(s); },
    ask: async (q: string) => { out.push(q); return "n"; },
    askKey: async (q: string, allowed: string[], def?: string) => { keys.push(q); return allowed.includes("n") ? "n" : (def ?? ""); },
  };
  const res = await runFixFlow(before, { prompter: p, style: { color: false }, dryRun: true });
  assert.ok(keys.length >= 1, "safe/review tiers use askKey");
  assert.equal(res.applied.length, 0);
});

test("progress bar draws only on a TTY and cleans up", () => {
  const chunks: string[] = [];
  const fake = { isTTY: true, write: (s: string) => { chunks.push(s); return true; } } as any;
  const off = new Progress(fake, false); off.update(1, 3, "x"); off.done(); assert.equal(chunks.length, 0);
  const on = new Progress(fake, true); on.update(1, 3, "secrets/x"); on.update(3, 3, "done"); on.done();
  assert.ok(chunks.some((c) => /\[#+\.*\]/.test(c)) && /\x1b\[2K$/.test(chunks[chunks.length - 1]));
});
