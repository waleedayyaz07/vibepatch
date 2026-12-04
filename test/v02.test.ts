import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scan } from "../src/core/engine.js";
import { runFixFlow } from "../src/fix/flow.js";

function proj(files: Record<string, string>): string {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "vibepatch-v02-"));
  for (const [p, t] of Object.entries(files)) { fs.mkdirSync(path.dirname(path.join(root, p)), { recursive: true }); fs.writeFileSync(path.join(root, p), t); }
  return root;
}
const io = () => ({ write: () => {}, ask: async () => "" });

test("interprocedural taint: request data reaches a sink through a helper in another file", () => {
  const root = proj({
    "package.json": JSON.stringify({ dependencies: { next: "14.2.25" } }),
    "lib/fetcher.ts": `export async function loadRemote(u: string) { const r = await fetch(u); return r.text(); }`,
    "app/api/proxy/route.ts": `import { loadRemote } from "@/lib/fetcher";\nexport async function GET(req: Request) { const url = new URL(req.url).searchParams.get("u"); return new Response(await loadRemote(url!)); }`,
    "app/api/safe/route.ts": `import { loadRemote } from "@/lib/fetcher";\nexport async function GET(req: Request) { return new Response(await loadRemote("https://api.example.com/x")); }`,
  });
  const f = scan({ root, minSeverity: "info" }).findings;
  const ssrf = f.filter((x) => /ssrf/i.test(x.title + x.checkId) || /fetch|SSRF|server-side request/i.test(x.title));
  assert.ok(ssrf.some((x) => x.locations[0].file === "app/api/proxy/route.ts"), JSON.stringify(f.map((x) => x.title)));
  assert.ok(!ssrf.some((x) => x.locations[0].file === "app/api/safe/route.ts"), "constant argument must not be flagged");
});

test("deps/vulnerable: flags next 14.2.0 (middleware bypass) and jquery, uses lockfile versions, quiet when patched", () => {
  const root = proj({
    "package.json": JSON.stringify({ dependencies: { next: "^14.2.0", jquery: "^3.7.0", lodash: "4.17.21" } }),
    "package-lock.json": JSON.stringify({ packages: { "": {}, "node_modules/next": { version: "14.2.20" }, "node_modules/jquery": { version: "3.7.1" }, "node_modules/lodash": { version: "4.17.21" } } }),
    "middleware.ts": "export function middleware() {}\n", // the middleware bypass only matters when middleware exists
  });
  const f = scan({ root, minSeverity: "info" }).findings.filter((x) => x.checkId === "deps/vulnerable");
  assert.equal(f.length, 1);
  assert.match(f[0].title, /next@14\.2\.20.*CVE-2025-29927/);
  assert.equal(f[0].severity, "critical");
  const patched = proj({ "package.json": JSON.stringify({ dependencies: { next: "14.2.25" } }) });
  assert.equal(scan({ root: patched, minSeverity: "info" }).findings.filter((x) => x.checkId === "deps/vulnerable").length, 0);
});

const STATIC_SITE = `<!doctype html><html><head><meta charset=utf-8>
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter">
<style>body{margin:0}</style></head><body style="background:#000">
<a href="https://t.me/x" target="_blank">tg</a>
<script>document.title = "hi";</script></body></html>`;

test("static site: one fix writes .htaccess with hash-based CSP; re-scan confirms resolution; undo-safe", async () => {
  const root = proj({ "index.html": STATIC_SITE });
  const before = scan({ root, minSeverity: "info" });
  const f = before.findings.find((x) => x.checkId === "web/static-hardening")!;
  assert.ok(f && f.fix!.edits.length === 1);
  const res = await runFixFlow(before, { yes: true, risks: ["safe", "review"], prompter: io(), style: { color: false } });
  assert.ok(res.applied.some((x) => x.checkId === "web/static-hardening"));
  const ht = fs.readFileSync(path.join(root, ".htaccess"), "utf8");
  assert.match(ht, /Content-Security-Policy/);
  assert.match(ht, /sha256-/);
  assert.match(ht, /RewriteRule/);
  assert.ok(!/script-src[^;"]*'unsafe-inline'/.test(ht));
  assert.ok(res.resolved >= 1);
  assert.ok(!scan({ root, minSeverity: "info" }).findings.some((x) => x.checkId === "web/static-hardening"));
  assert.match(fs.readFileSync(path.join(root, "index.html"), "utf8"), /rel="noopener noreferrer"/);
});

test("static DOM XSS in an HTML page and in a client JS file", () => {
  const root = proj({
    "index.html": `<html><body><div id=o></div><script>document.getElementById('o').innerHTML = location.hash.slice(1);</script></body></html>`,
    "public/app.js": `const q = new URLSearchParams(location.search).get('q'); document.write('<p>' + q + '</p>');`,
  });
  const f = scan({ root, minSeverity: "info" }).findings.filter((x) => x.checkId === "web/dom-xss");
  assert.equal(f.length, 2, JSON.stringify(f.map((x) => x.title)));
  assert.ok(f.every((x) => x.severity === "high" && x.cwe === "CWE-79"));
});

test("infra checks: GH Actions injection & pull_request_target, Docker secret, Vite envPrefix, Supabase config, .npmrc", () => {
  const root = proj({
    ".github/workflows/ci.yml": `on: pull_request_target\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: \${{ github.event.pull_request.head.sha }}\n      - run: echo "\${{ github.event.pull_request.title }}"\n      - uses: someone/action@v1\n`,
    "Dockerfile": `FROM node:latest\nENV API_SECRET=abcdef1234567890\nCMD ["node","x.js"]\n`,
    "vite.config.ts": `export default { envPrefix: '' }`,
    "supabase/config.toml": `[auth.email]\nenable_confirmations = false\n[auth]\njwt_expiry = 604800\n`,
    ".npmrc": `//registry.npmjs.org/:_authToken=abcdefghijklmnop1234\n`,
  });
  const titles = scan({ root, minSeverity: "info" }).findings.filter((x) => x.checkId === "infra/config").map((x) => x.title).join(" | ");
  for (const re of [/pull_request_target/, /script injection/i, /not pinned to a commit/, /Secret baked/, /runs as root/, /envPrefix/, /confirmations/, /JWT lifetime/, /\.npmrc/]) assert.match(titles, re);
});

test("generic secrets: flags random assignments, ignores placeholders, names that are public, and test dirs", () => {
  const root = proj({
    "src/a.ts": `const apiSecret = "k8Jd93hFq02LmZx7PvT1wQa5";\nconst publicKey = "k8Jd93hFq02LmZx7PvT1wQa5";\nconst token = "your-token-here-please-replace";\nconst password = "changeme";`,
    "test/b.ts": `const apiSecret = "k8Jd93hFq02LmZx7PvT1wQa5";`,
  });
  const f = scan({ root, minSeverity: "info" }).findings.filter((x) => x.checkId === "secrets/generic");
  assert.equal(f.length, 1, JSON.stringify(f.map((x) => x.title)));
  assert.ok(!JSON.stringify(f).includes("k8Jd93hFq02LmZx7PvT1wQa5"), "value must be redacted");
});

import { loadConfig } from "../src/core/config.js";
import { toHtml } from "../src/report/html.js";
import { owaspOf } from "../src/report/owasp.js";
import { toCycloneDx } from "../src/integrations/sbom.js";
import { osvFindings } from "../src/integrations/osv.js";
import { loadProject } from "../src/core/project.js";
import { toJson, toSarif } from "../src/report/formats.js";
import { execFileSync, spawnSync, execFile } from "node:child_process";
import { fileURLToPath } from "node:url";

const CLI = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "src", "cli.js");

test("config file: ignore + severityOverrides + minSeverity; invalid values are reported, not used", () => {
  const root = proj({
    "package.json": JSON.stringify({ dependencies: { jquery: "3.4.0" } }),
    "vite.config.ts": `export default { envPrefix: '' }`,
    "vibepatch.config.json": JSON.stringify({ minSeverity: "medium", severityOverrides: { "deps/vulnerable": "info" }, ignore: { checks: ["infra/config"] } }),
  });
  const r = scan({ root });
  assert.equal(r.findings.length, 0);
  assert.ok(r.suppressed.some((f) => f.checkId === "infra/config"));
  const bad = proj({ "vibepatch.config.json": JSON.stringify({ failOn: "catastrophic" }) });
  assert.match(loadConfig(bad).errors[0], /failOn must be one of/);
  assert.equal(loadConfig(bad).config.failOn, undefined);
});

test("OWASP mapping appears in JSON and SARIF; HTML report is script-free and redacts secrets", () => {
  const root = proj({ "src/a.ts": `export const k = "sk_live_${"a1B2c3D4e5F6g7H8i9J0"}";` });
  const f = scan({ root, minSeverity: "info" }).findings;
  assert.ok(f.length);
  assert.match(owaspOf({ checkId: "supabase/rls-missing" })!, /A01/);
  assert.match(owaspOf({ checkId: "deps/vulnerable" })!, /A06/);
  assert.match(owaspOf({ checkId: "web/dom-xss" })!, /A03/);
  assert.ok(JSON.parse(toJson(f)).findings.every((x: any) => x.owasp));
  assert.match(toSarif(f), /external\/owasp\/a02:2021/);
  const html = toHtml(f, "t");
  assert.ok(!/<script/i.test(html.replace(/<meta[^>]*>/g, "")), "no script tags");
  assert.match(html, /Content-Security-Policy/);
  assert.ok(!html.includes("a1B2c3D4e5F6g7H8i9J0"), "secret must not appear in HTML");
});

test("SBOM is valid CycloneDX with direct and transitive components", () => {
  const root = proj({
    "package.json": JSON.stringify({ name: "x", dependencies: { lodash: "^4.17.21" } }),
    "package-lock.json": JSON.stringify({ packages: { "": {}, "node_modules/lodash": { version: "4.17.21" }, "node_modules/lodash/node_modules/foo": { version: "1.0.0" } } }),
  });
  const b = JSON.parse(toCycloneDx(loadProject(root), "x"));
  assert.equal(b.bomFormat, "CycloneDX");
  assert.equal(b.specVersion, "1.5");
  const names = b.components.map((c: any) => `${c.name}@${c.version}`);
  assert.ok(names.includes("lodash@4.17.21") && names.includes("foo@1.0.0"));
});

test("OSV lookup sends only names+versions, maps advisories, and degrades gracefully offline", async () => {
  const root = proj({ "package.json": JSON.stringify({ dependencies: { leftpad: "1.3.0", okpkg: "2.0.0" } }), "src/secret.ts": `const SECRET_TOKEN_VALUE = "do-not-send";` });
  let sent = "";
  const fake = (async (_u: string, init: any) => { sent = init.body; return new Response(JSON.stringify({ results: [{ vulns: [{ id: "GHSA-1" }, { id: "CVE-2" }] }, {}] })); }) as any;
  const r = await osvFindings(loadProject(root), fake);
  assert.equal(r.findings.length, 1);
  assert.match(r.findings[0].title, /leftpad@1\.3\.0/);
  assert.ok(!sent.includes("do-not-send"), "no source code leaves the machine");
  const off = await osvFindings(loadProject(root), (async () => { throw new Error("ENOTFOUND"); }) as any);
  assert.equal(off.findings.length, 0);
  assert.match(off.error!, /unreachable/);
});

test("CLI: sbom, --html, config failOn exit code, retest reports FIXED/STILL PRESENT for a live site", async () => {
  const root = proj({ "package.json": JSON.stringify({ dependencies: { jquery: "3.4.0" } }), "src/a.js": 'import $ from "jquery";\n$("#x").html(location.hash);\n', "vibepatch.config.json": JSON.stringify({ failOn: "medium" }) });
  const run = (args: string[], cwd = root) => spawnSync(process.execPath, [CLI, ...args], { cwd, encoding: "utf8" });
  const r = run(["scan", root, "--html", path.join(root, "r.html"), "--no-color"]);
  assert.equal(r.status, 1, "failOn from config");
  assert.ok(fs.existsSync(path.join(root, "r.html")));
  execFileSync(process.execPath, [CLI, "sbom", root, "--out", path.join(root, "s.json")]);
  assert.ok(JSON.parse(fs.readFileSync(path.join(root, "s.json"), "utf8")).components.length);

  // live retest against a local site whose header gets fixed between runs
  const http = await import("node:http");
  let hardened = false;
  const srv = http.createServer((q, s) => { if (q.method === "OPTIONS") { s.writeHead(204); return s.end(); } s.writeHead(q.url === "/" ? 200 : 404, { "content-type": "text/html", ...(hardened ? { "x-content-type-options": "nosniff", "x-frame-options": "DENY", "referrer-policy": "no-referrer", "permissions-policy": "camera=()", "content-security-policy": "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'; upgrade-insecure-requests" } : {}) }); s.end("<html><body>hi</body></html>"); });
  await new Promise<void>((res) => srv.listen(0, "127.0.0.1", res));
  const url = `http://127.0.0.1:${(srv.address() as any).port}/`;
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "vs-cwd-"));
  try {
    const runA = (args: string[]) => new Promise<{ stdout: string; status: number }>((res) => execFile(process.execPath, [CLI, ...args], { cwd, encoding: "utf8" }, (err, stdout) => res({ stdout, status: err ? (err as any).code ?? 1 : 0 })));
    const first = await runA(["site", url, "--no-dns", "--rps", "100", "--no-color"]);
    assert.match(first.stdout, /No Content-Security-Policy/);
    hardened = true;
    const re = await runA(["retest", url, "--rps", "100", "--no-color"]);
    assert.match(re.stdout, /FIXED\s+\[medium\] No Content-Security-Policy/);
    assert.match(re.stdout, /0 still present/);
    assert.equal(re.status, 0);
  } finally { await new Promise<void>((r2) => srv.close(() => r2())); }
});
