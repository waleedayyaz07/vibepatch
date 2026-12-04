import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scan } from "../src/core/engine.js";
import { verify } from "../src/verify/index.js";

function proj(files: Record<string, string>): string {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "vs-live-"));
  for (const [p, c] of Object.entries(files)) { fs.mkdirSync(path.dirname(path.join(root, p)), { recursive: true }); fs.writeFileSync(path.join(root, p), c); }
  return root;
}
const J = (o: unknown, status = 200) => new Response(JSON.stringify(o), { status, headers: { "content-type": "application/json" } });
type Call = { url: string; method: string };
function fakeFetch(handler: (url: string, method: string, body?: string) => Response | undefined) {
  const calls: Call[] = [];
  const f = (async (u: any, init: any = {}) => { const url = String(u); const method = init.method ?? "GET"; calls.push({ url, method }); return handler(url, method, init.body) ?? new Response("{}", { status: 404 }); }) as any;
  return { f, calls };
}
const run = async (root: string, f: any, confirm: string[], allowWrites = false) =>
  verify(scan({ root, minSeverity: "info" }), { confirm, allowWrites, signup: false, rps: 10000, fetch: f });

const FB = `export const firebaseConfig = { apiKey: "AIzaSyA-fake-key-0000000000000000000", authDomain: "demo-app.firebaseapp.com", projectId: "demo-app", databaseURL: "https://demo-app-default-rtdb.firebaseio.com", storageBucket: "demo-app.appspot.com" };\nimport { collection } from "firebase/firestore";\nexport const c = collection(db, "users");`;

test("Firebase: refuses without ownership confirmation and sends no request", async () => {
  const root = proj({ "package.json": JSON.stringify({ dependencies: { firebase: "10.0.0" } }), "src/fb.ts": FB });
  const { f, calls } = fakeFetch(() => undefined);
  const rep = await run(root, f, []);
  assert.ok(rep.refused.some((r) => /Firebase demo-app/.test(r)));
  assert.equal(calls.length, 0);
});

test("Firebase: open RTDB, Firestore and Storage are proven; writes only with --allow-writes and are cleaned up", async () => {
  const root = proj({ "package.json": JSON.stringify({ dependencies: { firebase: "10.0.0" } }), "src/fb.ts": FB });
  const wrote: string[] = [];
  const mkF = () => fakeFetch((url, method) => {
    if (url.includes("firebaseio.com") && url.endsWith("/.json?shallow=true")) return J({ users: true, posts: true });
    if (url.includes("firebaseio.com") && /vibepatch-probe/.test(url)) { wrote.push(method); return J({}); }
    if (url.includes("firestore.googleapis.com") && method === "GET" && url.includes("/users?pageSize=1")) return J({ documents: [{ name: "x", fields: { email: { stringValue: "secret@x.test" } } }] });
    if (url.includes("firestore.googleapis.com") && /vibepatch-probe/.test(url)) { wrote.push(method); return J({}); }
    if (url.includes("firebasestorage.googleapis.com")) return J({ items: [{ name: "a.png" }] });
    return undefined;
  });
  const a = mkF();
  const rep = await run(root, a.f, ["demo-app.firebaseapp.com"]);
  const ids = rep.added.map((x) => x.checkId);
  for (const id of ["verify/firebase-rtdb-open", "verify/firestore-open", "verify/firebase-storage-listable"]) assert.ok(ids.includes(id), `${id} in ${ids}`);
  assert.equal(rep.added.find((x) => x.checkId === "verify/firebase-rtdb-open")!.severity, "critical");
  assert.ok(!JSON.stringify(rep).includes("secret@x.test"), "document values never reported");
  assert.equal(wrote.length, 0, "no writes without --allow-writes");
  const b = mkF();
  const rep2 = await run(root, b.f, ["demo-app"], true);
  assert.ok(rep2.added.some((x) => x.checkId === "verify/firebase-rtdb-writable") && rep2.added.some((x) => x.checkId === "verify/firestore-writable"));
  assert.ok(wrote.includes("PUT") && wrote.includes("DELETE"), "markers are removed again");
});

test("Firebase: locked-down project reports nothing", async () => {
  const root = proj({ "package.json": JSON.stringify({ dependencies: { firebase: "10.0.0" } }), "src/fb.ts": FB });
  const { f } = fakeFetch((url) => url.includes("firebaseio.com") ? new Response('{"error":"Permission denied"}', { status: 401 }) : url.includes("googleapis.com") ? J({ error: { code: 403 } }, 403) : undefined);
  const rep = await run(root, f, ["demo-app.firebaseapp.com"], true);
  assert.deepEqual(rep.added.map((x) => x.checkId), []);
});

test("PocketBase: public list proven; create rule detected by 400-vs-403 without creating rows", async () => {
  const root = proj({
    "package.json": JSON.stringify({ dependencies: { pocketbase: "0.21.0" } }),
    "src/pb.ts": `import PocketBase from "pocketbase";\nexport const pb = new PocketBase("https://pb.example.dev");\nexport const o = () => pb.collection("orders").getFullList(); export const m = () => pb.collection("messages").getList();`,
  });
  const posts: string[] = [];
  const { f } = fakeFetch((url, method) => {
    if (url.includes("/orders/records") && method === "GET") return J({ items: [{ id: "1", total: 5, email: "x@y.z" }], totalItems: 1 });
    if (url.includes("/messages/records") && method === "GET") return J({ message: "forbidden" }, 403);
    if (method === "POST") { posts.push(url); return url.includes("/orders/") ? J({ message: "validation" }, 400) : J({ message: "forbidden" }, 403); }
    return undefined;
  });
  assert.equal((await run(root, f, [])).refused.length, 1);
  const rep = await run(root, f, ["pb.example.dev"], true);
  const t = rep.added.map((x) => `${x.checkId}:${x.title}`).join("|");
  assert.match(t, /pocketbase-list-open:PocketBase collection "orders"/);
  assert.match(t, /pocketbase-create-open:Anyone can create records in PocketBase "orders"/);
  assert.ok(!/messages/.test(t));
});

test("Appwrite: role:any collection is proven readable", async () => {
  const root = proj({
    "package.json": JSON.stringify({ dependencies: { appwrite: "14.0.0" } }),
    "src/aw.ts": `import { Client } from "appwrite";\nexport const c = new Client().setEndpoint("https://aw.example.dev/v1").setProject("proj123");`,
    "appwrite.json": JSON.stringify({ collections: [{ $id: "orders", databaseId: "main" }, { $id: "locked", databaseId: "main" }] }),
  });
  const { f, calls } = fakeFetch((url) => url.includes("/collections/orders/") ? J({ total: 3, documents: [{ $id: "a" }] }) : url.includes("/collections/locked/") ? J({ message: "unauthorized" }, 401) : undefined);
  const rep = await run(root, f, ["aw.example.dev"]);
  assert.deepEqual(rep.added.map((x) => x.checkId), ["verify/appwrite-open"]);
  assert.ok(calls.every((c) => c.method === "GET"));
});

test("Supabase live extras: read-only RPC proven, definer RPC flagged, edge function without JWT, unsafe RPC not called", async () => {
  const root = proj({
    "package.json": JSON.stringify({ dependencies: { "@supabase/supabase-js": "2.0.0" } }),
    ".env": "NEXT_PUBLIC_SUPABASE_URL=https://abcd.supabase.co\nNEXT_PUBLIC_SUPABASE_ANON_KEY=eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYW5vbiJ9.abcdefghijklmnop\n",
    "supabase/migrations/1.sql": "create function public.get_all_users() returns setof auth.users language sql security definer as $$ select * from auth.users $$;\ncreate function public.delete_everything() returns void language sql as $$ delete from t $$;",
    "supabase/config.toml": "[functions.hook]\nverify_jwt = false\n",
    "supabase/functions/hook/index.ts": `import { createClient } from "npm:@supabase/supabase-js";\nDeno.serve(async (req) => { const sb = createClient(Deno.env.get("U")!, Deno.env.get("SERVICE_ROLE_KEY")!); return new Response("ok"); });`,
    "supabase/functions/safe/index.ts": `Deno.serve(async (req) => { const { data } = await sb.auth.getUser(req.headers.get("Authorization")!); return new Response("ok"); });`,
  });
  const called: string[] = [];
  const { f } = fakeFetch((url, method) => {
    if (url.endsWith("/rest/v1/")) return J({ paths: { "/": {}, "/rpc/get_all_users": {} } });
    if (url.includes("/rpc/")) { called.push(url); return url.includes("get_all_users") ? J([{ id: 1 }]) : J({}, 404); }
    if (url.includes("/functions/v1/hook")) return new Response("ok", { status: 200 });
    if (url.includes("/functions/v1/safe")) return J({ msg: "Missing authorization header" }, 401);
    return undefined;
  });
  const rep = await run(root, f, ["abcd.supabase.co"]);
  const t = rep.added.map((x) => `${x.severity}:${x.checkId}:${x.title}`).join("|");
  assert.match(t, /high:verify\/rpc-exposed:Database function "get_all_users"/);
  assert.match(t, /verify\/edge-function-open:Edge function "hook"/);
  assert.ok(!/"safe"/.test(t));
  assert.ok(!called.some((u) => /delete_everything/.test(u)), "non-read-only RPCs are never called");
  assert.ok(rep.notes.some((n) => /delete_everything/.test(n)));
});
