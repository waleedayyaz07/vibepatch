import test from "node:test";
import assert from "node:assert/strict";
import { runBenchmark } from "../src/benchmark/run.js";

test("benchmark corpus: no regressions (self-authored cases; guards recall and false positives)", () => {
  const r = runBenchmark();
  const bad = r.cases.filter((c) => c.fn || c.fp).map((c) => `${c.name}: missed [${c.missed}] extra [${c.extra}]`);
  assert.deepEqual(bad, []);
  assert.ok(r.precision >= 0.95 && r.recall >= 0.95);
});

test("ssrf: fixed host with attacker-controlled path is not flagged; attacker-controlled host is", async () => {
  const fs = await import("node:fs"), os = await import("node:os"), path = await import("node:path");
  const { scan } = await import("../src/core/engine.js");
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "vs-ssrf-"));
  fs.mkdirSync(path.join(root, "app/api/a"), { recursive: true });
  fs.mkdirSync(path.join(root, "app/api/b"), { recursive: true });
  fs.writeFileSync(path.join(root, "package.json"), JSON.stringify({ dependencies: { next: "14.2.25" } }));
  fs.writeFileSync(path.join(root, "app/api/a/route.ts"), "export async function GET(req: Request) { const id = new URL(req.url).searchParams.get('id'); return fetch('https://api.x.com/items/' + id); }");
  fs.writeFileSync(path.join(root, "app/api/b/route.ts"), "export async function GET(req: Request) { const h = new URL(req.url).searchParams.get('h'); return fetch(`https://${h}/items`); }");
  const f = scan({ root, minSeverity: "info" }).findings.filter((x) => x.checkId === "web/dangerous-sinks");
  assert.deepEqual(f.map((x) => x.locations[0].file), ["app/api/b/route.ts"]);
});
