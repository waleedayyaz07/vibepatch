import type { Finding, Project, Proof } from "../core/types.js";
import type { AppModel } from "../model/appModel.js";
import { makeId, ts } from "../core/util.js";
import { Client } from "./http.js";
import { checkOwnership, isLocalHost } from "./gate.js";
import { authHeaders, type SbTarget } from "./supabase.js";

/**
 * Live probes beyond the Supabase REST/storage basics: Supabase RPC + edge functions,
 * Firebase (RTDB / Firestore / Storage), PocketBase and Appwrite.
 * Every probe is GET-style or (with allowWrites) creates and immediately removes a marker.
 * Evidence never contains values from the target, only counts/keys/status codes.
 */

export interface LiveCtx {
  client: Client;
  project: Project;
  model: AppModel;
  confirm: string[];
  allowWrites: boolean;
  notes: string[];
  refused: string[];
  add: (f: Finding) => void;
}

const proof = (summary: string, reproduce?: string, evidence?: string): Proof => ({ kind: "http", summary, reproduce, evidence, verifiedAt: ts() });
const mk = (checkId: string, key: string[], f: Omit<Finding, "id" | "checkId" | "confidence">): Finding => ({ id: makeId(checkId, ...key), checkId, confidence: 1, ...f });
const texts = (p: Project) => p.files.filter((f) => /\.(ts|tsx|js|jsx|mjs|json|toml|env.*)$/.test(f.ext) || /^\.env/.test(f.path.split("/").pop() ?? "")).filter((f) => f.text.length < 600_000);

// ------------------------------------------------------------------ Supabase RPC + edge functions

const READ_ONLY_RPC = /^(get|list|search|find|count|is|has|check|fetch|read|view|stats?|summary|public)_/i;

export async function supabaseLive(ctx: LiveCtx, t: SbTarget, rpcsFromSchema: string[]): Promise<void> {
  const { client, project } = ctx;
  if (!t.anonKey) return;
  // ---- RPC: only functions whose name says they read; others are reported as callable-unknown without being called
  const names = new Set<string>(rpcsFromSchema);
  for (const f of project.files) if (f.ext === ".sql") for (const m of f.text.matchAll(/create\s+(?:or\s+replace\s+)?function\s+(?:public\.)?"?(\w+)"?\s*\(/gi)) names.add(m[1]);
  const definers = new Set<string>();
  for (const f of project.files) if (f.ext === ".sql") for (const m of f.text.matchAll(/create\s+(?:or\s+replace\s+)?function\s+(?:public\.)?"?(\w+)"?\s*\([^;]*?security\s+definer/gis)) definers.add(m[1]);
  let probed = 0;
  for (const fn of [...names].slice(0, 40)) {
    if (!READ_ONLY_RPC.test(fn) && !(definers.has(fn) && ctx.allowWrites)) continue;
    if (probed++ >= 15) break;
    const r = await client.request(`${t.url}/rest/v1/rpc/${encodeURIComponent(fn)}`, { method: "POST", headers: { ...authHeaders(t.anonKey), "content-type": "application/json" }, body: "{}" });
    const ok = r.status === 200 || r.status === 204;
    const argErr = r.status === 400 || r.status === 404 || /PGRST202|PGRST203/.test(r.text);
    if (ok) {
      const rows = Array.isArray(r.json) ? r.json.length : r.json ? 1 : 0;
      const definer = definers.has(fn);
      ctx.add(mk("verify/rpc-exposed", [t.host, fn], {
        title: `Database function "${fn}" can be called by anyone without logging in`, severity: definer ? "high" : "medium",
        locations: [{ file: ".env", snippet: `${t.host}/rest/v1/rpc/${fn}` }],
        what: `POST /rest/v1/rpc/${fn} with only the public anon key returned HTTP ${r.status}${rows ? ` (${rows} result row(s))` : ""}.${definer ? " The function is SECURITY DEFINER, so it runs with its owner's rights and bypasses row-level security." : ""}`,
        impact: definer ? "Anyone can run this function with elevated rights and read or change data RLS would normally protect." : "Anyone on the internet can run this function.",
        proof: proof(`Anonymous RPC call to ${fn} succeeded`, `curl -s -X POST "${t.url}/rest/v1/rpc/${fn}" -H "apikey: $SUPABASE_ANON_KEY" -H "Content-Type: application/json" -d '{}'`, `status ${r.status}, ${rows} row(s) (values hidden)`),
        cwe: "CWE-862", agentRule: "Revoke execute on functions from anon/public unless they are meant to be public; add auth.uid() checks inside SECURITY DEFINER functions.",
        fix: { summary: `Revoke anonymous execute on ${fn}`, risk: "risky", mayBreak: "Logged-out callers of this function stop working.", edits: [], manualSteps: [`revoke execute on function public.${fn} from anon, public;`, `grant execute on function public.${fn} to authenticated;`] },
      }));
    } else if (!argErr && r.status === 0) ctx.notes.push(`RPC ${fn}: ${r.error}`);
  }
  const skipped = [...names].filter((n) => !READ_ONLY_RPC.test(n));
  if (skipped.length) ctx.notes.push(`${skipped.length} RPC function(s) were not called because their names do not look read-only (${skipped.slice(0, 5).join(", ")}${skipped.length > 5 ? ", …" : ""}); review their EXECUTE grants manually.`);

  const fnNames = new Set<string>();
  for (const f of project.files) { const m = /^supabase\/functions\/([^/_][^/]*)\//.exec(f.path); if (m) fnNames.add(m[1]); }
  const noJwt = new Set<string>();
  const cfg = project.fileByPath.get("supabase/config.toml");
  if (cfg) for (const m of cfg.text.matchAll(/\[functions\.([\w-]+)\][^[]*?verify_jwt\s*=\s*false/g)) noJwt.add(m[1]);
  for (const fn of [...fnNames].slice(0, 20)) {
    const anon = await client.request(`${t.url}/functions/v1/${encodeURIComponent(fn)}`, { headers: { accept: "application/json" } });
    if (anon.status === 0 || anon.status === 404) continue;
    if (anon.status === 401 || anon.status === 403) continue;
    const src = project.files.find((f) => f.path.startsWith(`supabase/functions/${fn}/`) && /index\.(ts|js)$/.test(f.path))?.text ?? "";
    const verifiesInCode = /auth\.getUser|getUser\(|jwtVerify|verify\(|Authorization|authorization/.test(src);
    const webhook = /stripe-signature|x-hub-signature|svix|webhook/i.test(src + fn);
    const sensitive = /service_role|SERVICE_ROLE|createClient\(|openai|anthropic|stripe|sendgrid|resend/i.test(src);
    if (verifiesInCode && !noJwt.has(fn)) continue;
    ctx.add(mk("verify/edge-function-open", [t.host, fn], {
      title: `Edge function "${fn}" answers without a login token${webhook ? " (looks like a webhook)" : ""}`,
      severity: sensitive && !webhook ? "high" : webhook ? "low" : "medium",
      locations: [{ file: `supabase/functions/${fn}/index.ts` }],
      what: `GET ${t.url}/functions/v1/${fn} with no Authorization header returned HTTP ${anon.status} instead of 401.${noJwt.has(fn) ? " supabase/config.toml sets verify_jwt = false for it." : ""}`,
      impact: webhook ? "Webhooks must be public, but must verify the sender's signature in code." : "Anyone can invoke this function; if it uses the service-role key or paid APIs, that power is exposed to the internet.",
      proof: proof(`Edge function ${fn} reachable anonymously`, `curl -i "${t.url}/functions/v1/${fn}"`, `status ${anon.status}`),
      cwe: "CWE-306", agentRule: "Edge functions must verify the caller (auth.getUser) or a webhook signature.",
    }));
  }
}

// ------------------------------------------------------------------ Firebase

export interface FbTarget { projectId: string; apiKey?: string; databaseURL?: string; storageBucket?: string; authDomain?: string }

export function discoverFirebase(project: Project): FbTarget[] {
  const out = new Map<string, FbTarget>();
  for (const f of texts(project)) {
    if (!/projectId|databaseURL/.test(f.text)) continue;
    for (const m of f.text.matchAll(/projectId["']?\s*[:=]\s*["'`]([a-z][a-z0-9-]{3,})["'`]/g)) {
      const t = out.get(m[1]) ?? { projectId: m[1] };
      const around = f.text.slice(Math.max(0, m.index! - 600), m.index! + 600);
      const g = (k: string) => new RegExp(`${k}["']?\\s*[:=]\\s*["'\`]([^"'\`]+)["'\`]`).exec(around)?.[1];
      t.apiKey ??= g("apiKey"); t.databaseURL ??= g("databaseURL"); t.storageBucket ??= g("storageBucket"); t.authDomain ??= g("authDomain");
      out.set(m[1], t);
    }
  }
  return [...out.values()];
}

function collectionsOf(project: Project, model: AppModel): string[] {
  const s = new Set<string>();
  for (const f of texts(project)) {
    for (const m of f.text.matchAll(/\bcollection\(\s*(?:[A-Za-z_$][\w$]*\s*,\s*)?["'`]([A-Za-z0-9_-]{2,40})["'`]/g)) s.add(m[1]);
    for (const m of f.text.matchAll(/\.collection\(\s*["'`]([A-Za-z0-9_-]{2,40})["'`]\s*\)/g)) s.add(m[1]);
  }
  for (const c of model.dbCalls) if (c.kind === "table") s.add(c.target);
  return [...s].filter((x) => /^[A-Za-z0-9_-]+$/.test(x)).slice(0, 25);
}

const SENS = /(user|profile|account|order|payment|invoice|customer|token|message|chat|email|address|phone|patient|booking|wallet|transaction|member)/i;

export async function firebaseLive(ctx: LiveCtx): Promise<void> {
  const { client, project, model } = ctx;
  for (const t of discoverFirebase(project)) {
    const identity = (t.authDomain ?? `${t.projectId}.firebaseapp.com`).toLowerCase();
    const gate = checkOwnership(identity, ctx.confirm);
    if (!gate.allowed && !ctx.confirm.map((c) => c.toLowerCase()).includes(t.projectId.toLowerCase())) { ctx.refused.push(`Firebase ${t.projectId}: ${gate.reason}`); continue; }
    if (t.databaseURL && /^https:\/\/[a-z0-9-]+(\.[a-z0-9-]+)*\.(firebaseio\.com|firebasedatabase\.app)\/?$/i.test(t.databaseURL) || (t.databaseURL && isLocalHost(new URL(t.databaseURL).hostname))) {
      const base = t.databaseURL!.replace(/\/$/, "");
      const r = await client.request(`${base}/.json?shallow=true`);
      if (r.status === 200 && r.json && typeof r.json === "object") {
        const keys = Object.keys(r.json);
        ctx.add(mk("verify/firebase-rtdb-open", [t.projectId], {
          title: "Firebase Realtime Database can be read by anyone", severity: keys.some((k) => SENS.test(k)) ? "critical" : "high",
          locations: [{ file: ".env", snippet: base }],
          what: `GET ${base}/.json?shallow=true with no credentials returned ${keys.length} top-level key(s): ${keys.slice(0, 8).join(", ")}.`,
          impact: "The database rules allow public reads, so everything stored there can be downloaded by anyone.",
          proof: proof("Unauthenticated RTDB read succeeded", `curl -s "${base}/.json?shallow=true"`, `${keys.length} top-level keys (values hidden)`),
          cwe: "CWE-284", agentRule: 'Realtime Database rules must not be {".read": true}. Require auth != null and scope by uid.',
          fix: { summary: "Lock down database.rules.json", risk: "risky", mayBreak: "Anonymous visitors lose access.", edits: [], manualSteps: ['Set ".read": "auth != null" and ".write": "auth != null" at minimum, then scope by auth.uid.'] },
        }));
      } else if (r.status === 200 && r.text.trim() === "null") ctx.notes.push(`Firebase RTDB ${t.projectId}: readable but empty.`);
      if (ctx.allowWrites) {
        const key = `vibepatch-probe-${Math.random().toString(36).slice(2, 8)}`;
        const w = await client.request(`${base}/${key}.json`, { method: "PUT", body: JSON.stringify({ t: ts() }), headers: { "content-type": "application/json" } });
        if (w.status === 200) {
          await client.request(`${base}/${key}.json`, { method: "DELETE" });
          ctx.add(mk("verify/firebase-rtdb-writable", [t.projectId], {
            title: "Anyone can write to your Firebase Realtime Database", severity: "critical", locations: [{ file: ".env", snippet: base }],
            what: "An unauthenticated PUT created a marker node (then removed it).", impact: "Anyone can overwrite or delete your data and fill it with junk.",
            proof: proof("Unauthenticated RTDB write accepted", `curl -s -X PUT "${base}/probe.json" -d '"x"'`, "marker written and deleted"), cwe: "CWE-284",
          }));
        }
      }
    }
    const fsBase = isLocalHost(identity) ? undefined : `https://firestore.googleapis.com/v1/projects/${encodeURIComponent(t.projectId)}/databases/(default)/documents`;
    if (fsBase) for (const c of collectionsOf(project, model)) {
      const r = await client.request(`${fsBase}/${encodeURIComponent(c)}?pageSize=1`);
      if (r.status === 200 && Array.isArray(r.json?.documents) && r.json.documents.length) {
        const fields = Object.keys(r.json.documents[0].fields ?? {});
        ctx.add(mk("verify/firestore-open", [t.projectId, c], {
          title: `Firestore collection "${c}" can be read without logging in`, severity: SENS.test(c) || fields.some((x) => /email|phone|token|password|address/i.test(x)) ? "critical" : "medium",
          locations: [{ file: ".env", snippet: `${t.projectId}/${c}` }],
          what: `The Firestore REST API returned a document from "${c}" to an unauthenticated request (fields: ${fields.slice(0, 8).join(", ")}; values hidden).`,
          impact: "Your security rules allow public reads on this collection.",
          proof: proof(`Unauthenticated Firestore read of ${c}`, `curl -s "${fsBase}/${c}?pageSize=1"`, `1 document, ${fields.length} field(s)`), cwe: "CWE-284",
          agentRule: "Firestore rules: never `allow read: if true` on user data; match on request.auth.uid.",
        }));
      }
      if (ctx.allowWrites && r.status !== 0) {
        const id = `vibepatch-probe-${Math.random().toString(36).slice(2, 8)}`;
        const w = await client.request(`${fsBase}/${encodeURIComponent(c)}?documentId=${id}`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ fields: { vibepatch: { booleanValue: true } } }) });
        if (w.status === 200) {
          await client.request(`${fsBase}/${encodeURIComponent(c)}/${id}`, { method: "DELETE" });
          ctx.add(mk("verify/firestore-writable", [t.projectId, c], {
            title: `Anyone can write to Firestore collection "${c}"`, severity: "critical", locations: [{ file: ".env", snippet: `${t.projectId}/${c}` }],
            what: "An unauthenticated document create was accepted (and the marker removed).", impact: "Anyone can add or overwrite data.",
            proof: proof(`Unauthenticated Firestore write to ${c} accepted`, `curl -s -X POST "${fsBase}/${c}?documentId=probe" -H "Content-Type: application/json" -d '{"fields":{}}'`, "marker created and deleted"), cwe: "CWE-284",
          }));
        }
      }
    }
    if (t.storageBucket && /^[a-z0-9._-]+$/i.test(t.storageBucket)) {
      const r = await client.request(`https://firebasestorage.googleapis.com/v0/b/${t.storageBucket}/o?maxResults=1`);
      if (r.status === 200 && Array.isArray(r.json?.items) && r.json.items.length) {
        ctx.add(mk("verify/firebase-storage-listable", [t.projectId], {
          title: "Firebase Storage bucket can be listed by anyone", severity: "high", locations: [{ file: ".env", snippet: t.storageBucket }],
          what: "The Storage REST API listed objects without any credentials.", impact: "Anyone can enumerate and download uploaded files.",
          proof: proof("Unauthenticated Storage listing succeeded", `curl -s "https://firebasestorage.googleapis.com/v0/b/${t.storageBucket}/o?maxResults=1"`, "1+ objects (names hidden)"), cwe: "CWE-284",
        }));
      }
    }
  }
}

// ------------------------------------------------------------------ PocketBase

export async function pocketbaseLive(ctx: LiveCtx): Promise<void> {
  const { client, project } = ctx;
  const urls = new Set<string>();
  const known = new Set<string>();
  for (const f of texts(project)) for (const m of f.text.matchAll(/new\s+PocketBase\(\s*["'`](https?:\/\/[^"'`]+)["'`]/g)) urls.add(m[1].replace(/\/$/, ""));
  for (const f of texts(project)) for (const m of f.text.matchAll(/(?:POCKETBASE|PB)[A-Z_]*URL["']?\s*[:=]\s*["']?(https?:\/\/[^\s"'`]+)/gi)) urls.add(m[1].replace(/\/$/, ""));
  const cols = new Set<string>();
  for (const f of texts(project)) for (const m of f.text.matchAll(/\.collection\(\s*["'`]([\w-]{2,40})["'`]\s*\)/g)) cols.add(m[1]);
  for (const f of project.files) if (/pb_schema\.json$|pb_migrations\//.test(f.path)) for (const m of f.text.matchAll(/"name"\s*:\s*"([\w-]{2,40})"/g)) cols.add(m[1]);
  cols.delete("users"); cols.add("users");
  for (const u of urls) {
    let host = ""; try { host = new URL(u).hostname.toLowerCase(); } catch { continue; }
    const gate = checkOwnership(host, ctx.confirm);
    if (!gate.allowed) { ctx.refused.push(`PocketBase ${host}: ${gate.reason}`); continue; }
    known.add(host);
    for (const c of [...cols].slice(0, 25)) {
      const r = await client.request(`${u}/api/collections/${encodeURIComponent(c)}/records?perPage=1`);
      if (r.status === 200 && Array.isArray(r.json?.items) && (r.json.items.length || r.json.totalItems > 0)) {
        const fields = Object.keys(r.json.items[0] ?? {}).filter((k) => !["id", "collectionId", "collectionName", "created", "updated"].includes(k));
        ctx.add(mk("verify/pocketbase-list-open", [host, c], {
          title: `PocketBase collection "${c}" is listable without logging in`, severity: SENS.test(c) || fields.some((x) => /email|phone|token|password|address/i.test(x)) ? "critical" : "medium",
          locations: [{ file: ".env", snippet: `${host}/api/collections/${c}` }],
          what: `GET /api/collections/${c}/records returned records to an unauthenticated request (${r.json.totalItems ?? "?"} total; fields: ${fields.slice(0, 8).join(", ")}).`,
          impact: "The collection's listRule is empty (public). Anyone can download every record.", cwe: "CWE-862",
          proof: proof(`Anonymous list of ${c} returned records`, `curl -s "${u}/api/collections/${c}/records?perPage=1"`, `${r.json.totalItems ?? "?"} records (values hidden)`),
          agentRule: "PocketBase rules: null = admin only; use @request.auth.id != '' && owner = @request.auth.id.",
        }));
      }
      if (ctx.allowWrites && r.status !== 0 && r.status !== 404) {
        const w = await client.request(`${u}/api/collections/${encodeURIComponent(c)}/records`, { method: "POST", headers: { "content-type": "application/json" }, body: "{}" });
        // 400 = rule passed, validation failed (nothing created); 200 = created
        if (w.status === 200 && w.json?.id) {
          await client.request(`${u}/api/collections/${encodeURIComponent(c)}/records/${w.json.id}`, { method: "DELETE" });
          ctx.add(mk("verify/pocketbase-create-open", [host, c], { title: `Anyone can create records in PocketBase "${c}"`, severity: "high", locations: [{ file: ".env", snippet: host }], what: "An anonymous create was accepted (record then deleted if the delete rule allowed it).", impact: "Spam, impersonation, or storage abuse.", proof: proof("Anonymous create accepted", `curl -s -X POST "${u}/api/collections/${c}/records" -d '{}'`, "record created"), cwe: "CWE-862" }));
        } else if (w.status === 400) {
          ctx.add(mk("verify/pocketbase-create-open", [host, c], { title: `Anyone can create records in PocketBase "${c}"`, severity: "high", locations: [{ file: ".env", snippet: host }], what: "An anonymous create passed the createRule and was rejected only by field validation (400), not by access control (403).", impact: "Spam, impersonation, or storage abuse.", proof: proof("Anonymous create reached validation", `curl -s -X POST "${u}/api/collections/${c}/records" -d '{}'`, "HTTP 400 validation error instead of 403"), cwe: "CWE-862" }));
        }
      }
    }
  }
}

// ------------------------------------------------------------------ Appwrite

export async function appwriteLive(ctx: LiveCtx): Promise<void> {
  const { client, project } = ctx;
  let endpoint: string | undefined, pid: string | undefined;
  for (const f of texts(project)) {
    endpoint ??= /setEndpoint\(\s*["'`](https?:\/\/[^"'`]+)["'`]/.exec(f.text)?.[1] ?? /APPWRITE[A-Z_]*ENDPOINT["']?\s*[:=]\s*["']?(https?:\/\/[^\s"'`]+)/i.exec(f.text)?.[1];
    pid ??= /setProject\(\s*["'`]([\w-]+)["'`]/.exec(f.text)?.[1] ?? /APPWRITE[A-Z_]*PROJECT[A-Z_]*ID["']?\s*[:=]\s*["']?([\w-]{6,})/i.exec(f.text)?.[1];
  }
  if (!endpoint || !pid) return;
  endpoint = endpoint.replace(/\/$/, "");
  const host = new URL(endpoint).hostname.toLowerCase();
  const gate = checkOwnership(host, ctx.confirm);
  if (!gate.allowed) { ctx.refused.push(`Appwrite ${host}: ${gate.reason}`); return; }
  const pairs: Array<[string, string]> = [];
  const cfg = project.files.find((f) => /(^|\/)appwrite\.json$/.test(f.path));
  if (cfg) {
    try {
      const j = JSON.parse(cfg.text);
      for (const c of j.collections ?? []) if (c.databaseId && c.$id) pairs.push([c.databaseId, c.$id]);
    } catch { /* ignore */ }
  }
  if (!pairs.length) { ctx.notes.push("Appwrite: no appwrite.json with database/collection ids found, so collection probing was skipped."); return; }
  for (const [db, col] of pairs.slice(0, 25)) {
    const r = await client.request(`${endpoint}/databases/${encodeURIComponent(db)}/collections/${encodeURIComponent(col)}/documents?queries[0]=${encodeURIComponent('{"method":"limit","values":[1]}')}`, { headers: { "x-appwrite-project": pid, accept: "application/json" } });
    if (r.status === 200 && r.json && (r.json.total > 0 || (r.json.documents ?? []).length)) {
      ctx.add(mk("verify/appwrite-open", [host, col], {
        title: `Appwrite collection "${col}" is readable without logging in`, severity: SENS.test(col) ? "critical" : "medium",
        locations: [{ file: "appwrite.json", snippet: col }],
        what: `Listing documents with only the project id returned ${r.json.total ?? "some"} document(s).`, impact: "The collection grants read to role:any.", cwe: "CWE-862",
        proof: proof(`Anonymous document list of ${col}`, `curl -s -H "X-Appwrite-Project: ${pid}" "${endpoint}/databases/${db}/collections/${col}/documents?queries[0]=..."`, `${r.json.total ?? "?"} document(s) (values hidden)`),
      }));
    }
  }
}

export async function liveProbes(ctx: LiveCtx): Promise<void> {
  const b = ctx.project.stack.backends;
  const any = (re: RegExp) => b.some((x) => re.test(x));
  if (any(/firebase/i) || discoverFirebase(ctx.project).length) await firebaseLive(ctx);
  if (any(/pocketbase/i)) await pocketbaseLive(ctx);
  if (any(/appwrite/i)) await appwriteLive(ctx);
}
