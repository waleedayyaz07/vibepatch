import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scan } from "../src/core/engine.js";

function proj(files: Record<string, string>): string {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "vs-corpus-"));
  for (const [p, c] of Object.entries(files)) { fs.mkdirSync(path.dirname(path.join(root, p)), { recursive: true }); fs.writeFileSync(path.join(root, p), c); }
  return root;
}
const titles = (root: string, check?: string) => scan({ root, minSeverity: "info" }).findings.filter((f) => !check || f.checkId === check).map((f) => f.title);

// Patterns taken from real apps found while testing against DVNA, NodeGoat and Juice Shop.
test("handlers exported as module.exports.fn / factories / class members are analysed (DVNA, Juice Shop, NodeGoat)", () => {
  const root = proj({
    "package.json": JSON.stringify({ dependencies: { express: "4.19.2", mathjs: "11.0.0", "node-serialize": "0.0.4" } }),
    "core/handler.js": `const exec = require('child_process').exec; const mathjs = require('mathjs'); const serialize = require('node-serialize');
module.exports.userSearch = function (req, res) { var query = "SELECT name FROM Users WHERE login='" + req.body.login + "'"; db.sequelize.query(query, { model: db.User }).then(() => res.send('ok')); }
module.exports.ping = function (req, res) { exec('ping -c 2 ' + req.body.address, function (err, out) { res.send(out); }); }
module.exports.calc = function (req, res) { res.send(mathjs.eval(req.body.eqn)); }
module.exports.legacy = function (req, res) { serialize.unserialize(req.body.data); }`,
    "routes/login.ts": `module.exports = function login () { return (req: Request, res: Response, next: NextFunction) => { models.sequelize.query(\`SELECT * FROM Users WHERE email = '\${req.body.email || ''}'\`).then(() => res.json({})) } }`,
    "app/routes/contributions.js": `function ContributionsHandler (db) { this.addContribution = (req, res, next) => { const preTax = eval(req.body.preTax); res.send(String(preTax)); }; }`,
  });
  const t = titles(root, "web/dangerous-sinks").join(" | ");
  assert.match(t, /shell command/); assert.match(t, /raw SQL/); assert.match(t, /eval\(\)/);
  const sinkFiles = scan({ root, minSeverity: "info" }).findings.filter((f) => f.checkId === "web/dangerous-sinks").map((f) => f.locations[0].file);
  for (const f of ["core/handler.js", "routes/login.ts", "app/routes/contributions.js"]) assert.ok(sinkFiles.includes(f), `${f} in ${sinkFiles}`);
  assert.ok(scan({ root }).findings.filter((f) => f.checkId === "web/dangerous-sinks" && /eval/.test(f.title) && f.locations[0].file === "core/handler.js").length >= 2, "mathjs.eval and unserialize");
});

test("heuristic handlers do not produce missing-auth noise (auth lives in router middleware we cannot see)", () => {
  const root = proj({ "package.json": JSON.stringify({ dependencies: { express: "4.19.2", "@supabase/supabase-js": "2.0.0" } }), "h.js": `module.exports.list = function (req, res) { db.from("orders").select("*"); res.send("x"); }` });
  assert.deepEqual(titles(root, "authz/missing-auth"), []);
});

test("only the target argument decides taint: fetch(fixed, {headers: tainted}), exec(cmd, cb), writeFile(path, tainted)", () => {
  const root = proj({
    "package.json": JSON.stringify({ dependencies: { express: "4.19.2" } }),
    "lib/shop.ts": `const endpoint = process.env.SHOP_URL!;\nexport async function shopFetch({ headers, query }: { headers?: any; query: string }) { return fetch(endpoint, { method: "POST", headers: { ...headers }, body: JSON.stringify({ query }) }); }`,
    "app/actions.ts": `"use server";\nimport { shopFetch } from "../lib/shop";\nexport async function addItem(id: string) { await shopFetch({ query: id }); }`,
    "routes/w.js": `const fs = require("fs"); module.exports.save = function (req, res) { fs.writeFile("/tmp/fixed.txt", req.body.data, () => res.send("ok")); }`,
  });
  assert.deepEqual(titles(root, "web/dangerous-sinks"), []);
});

test("same-site redirects (origin-based) are not open redirects; request-controlled targets still are", () => {
  const safe = proj({ "package.json": JSON.stringify({ dependencies: { next: "14.2.25" } }), "app/auth/callback/route.ts": `import { NextResponse } from "next/server";\nexport async function GET(request: Request) { const u = new URL(request.url); return NextResponse.redirect(getErrorRedirect(\`\${u.origin}/signin\`, "x")); }` });
  assert.deepEqual(titles(safe, "web/dangerous-sinks"), []);
  const bad = proj({ "package.json": JSON.stringify({ dependencies: { next: "14.2.25" } }), "app/go/route.ts": `import { NextResponse } from "next/server";\nexport async function GET(request: Request) { const u = new URL(request.url); return NextResponse.redirect(u.searchParams.get("to")!); }` });
  assert.match(titles(bad, "web/dangerous-sinks").join(), /Redirect target/);
});

test("Supabase checks stay quiet for non-Supabase Postgres apps (Drizzle + Vercel Postgres, ai-chatbot)", () => {
  const root = proj({
    "package.json": JSON.stringify({ dependencies: { "drizzle-orm": "0.30.0", next: "14.2.25" } }),
    "lib/db/migrations/0000_initial.sql": `CREATE TABLE IF NOT EXISTS "User" ("id" uuid PRIMARY KEY NOT NULL, "email" varchar(64) NOT NULL);\nCREATE TABLE IF NOT EXISTS "Chat" ("id" uuid PRIMARY KEY NOT NULL, "userId" uuid NOT NULL);`,
  });
  assert.deepEqual(scan({ root, minSeverity: "info" }).findings.filter((f) => f.checkId.startsWith("supabase/")), []);
  const sb = proj({ "package.json": JSON.stringify({ dependencies: { "@supabase/supabase-js": "2.0.0" } }), "supabase/migrations/1.sql": `create table public.notes (id uuid primary key, user_id uuid, body text);` });
  assert.ok(scan({ root: sb, minSeverity: "info" }).findings.some((f) => f.checkId === "supabase/rls-missing"));
});

test("trigger functions are not 'callable through the API'; real definer functions still are", () => {
  const root = proj({ "package.json": JSON.stringify({ dependencies: { "@supabase/supabase-js": "2.0.0" } }), "supabase/migrations/1.sql":
    `create function public.handle_new_user() returns trigger as $$ begin return new; end; $$ language plpgsql security definer;\ncreate function public.get_all() returns setof auth.users as $$ select * from auth.users $$ language sql security definer;` });
  const t = titles(root, "supabase/security-definer").join(" | ");
  assert.ok(!/handle_new_user/.test(t) && /get_all/.test(t));
});

test("dangerouslySetInnerHTML with constant strings (even with CONSTANT substitutions) is fine; variables are not", () => {
  const ok = proj({ "package.json": "{}", "layout.tsx": `const DARK = "#000";\nconst SCRIPT = \`(function(){ var c = '\${DARK}'; })();\`;\nexport default function L() { return <script dangerouslySetInnerHTML={{ __html: SCRIPT, }} />; }` });
  assert.deepEqual(titles(ok, "web/dangerous-html"), []);
  const bad = proj({ "package.json": "{}", "c.tsx": `export function C({ comment }: { comment: string }) { return <div dangerouslySetInnerHTML={{ __html: comment }} />; }` });
  assert.equal(titles(bad, "web/dangerous-html").length, 1);
});
