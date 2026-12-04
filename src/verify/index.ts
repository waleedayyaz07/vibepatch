import type { Finding, Proof } from "../core/types.js";
import type { ScanResult } from "../core/engine.js";
import { makeId, ts } from "../core/util.js";
import { PATTERNS } from "../checks/secrets.js";
import { tune, byPriority } from "../core/rank.js";
import { Client, type Fetch } from "./http.js";
import { checkOwnership, hostOf, isLocalHost, projectHosts } from "./gate.js";
import { liveProbes, supabaseLive } from "./live.js";
import { discoverSupabase, discoverTables, guessOwnerColumn, probeInsert, probeRead, probeStorage, signupTestUser, whoAmI, type ReadOutcome, type SbTarget } from "./supabase.js";

export interface VerifyOptions {
  baseUrl?: string;
  supabaseUrl?: string;
  /** hostnames the user has confirmed they own (--i-own) */
  confirm: string[];
  allowWrites: boolean;
  signup: boolean;
  token?: string;
  rps: number;
  fetch?: Fetch;
  onProgress?: (msg: string) => void;
}

export interface VerifyReport {
  findings: Finding[];
  added: Finding[];
  notes: string[];
  refused: string[];
  verified: number;
  mitigated: number;
}

const SENSITIVE = /(user|profile|account|order|payment|invoice|subscription|customer|token|session|secret|message|chat|email|address|phone|patient|booking|wallet|transaction|member)/i;

function curlRead(t: SbTarget, table: string): string {
  return `curl -s "${t.url}/rest/v1/${table}?select=*&limit=5" -H "apikey: $SUPABASE_ANON_KEY" -H "Authorization: Bearer $SUPABASE_ANON_KEY"`;
}

function proof(summary: string, reproduce?: string, evidence?: string): Proof {
  return { kind: "http", summary, reproduce, evidence, verifiedAt: ts() };
}

export async function verify(scan: ScanResult, opts: VerifyOptions): Promise<VerifyReport> {
  const log = opts.onProgress ?? (() => {});
  const client = new Client(opts.fetch ?? fetch, opts.rps);
  const findings = scan.findings.map((f) => ({ ...f }));
  const added: Finding[] = [];
  const notes: string[] = [];
  const refused: string[] = [];
  let verified = 0, mitigated = 0;
  const { project, model } = scan;
  const known = projectHosts(project);

  const mark = (f: Finding, p: Proof) => { f.proof = p; f.confidence = 1; verified++; };
  const mitigate = (f: Finding, why: string) => {
    f.severity = "info"; f.confidence = 0.2; f.title = `${f.title} (not reproducible live)`;
    f.what += ` Live check: ${why}. The deployed database may differ from the migrations in this repo.`;
    f.fix = undefined; mitigated++;
  };

  const liveCtx = { client, project, model, confirm: opts.confirm, allowWrites: opts.allowWrites, notes, refused, add: (f: Finding) => { added.push(f); verified++; } };

  let targets = discoverSupabase(project);
  if (opts.supabaseUrl) targets = targets.filter((t) => hostOf(t.url) === hostOf(opts.supabaseUrl!));
  if (!targets.length && project.stack.backends.includes("supabase")) notes.push("No Supabase project URL found in the project files; skipped live database checks.");

  for (const t of targets) {
    const gate = checkOwnership(t.host, opts.confirm, { requireInProject: known });
    if (!gate.allowed) { refused.push(gate.reason); continue; }
    if (!t.anonKey) { notes.push(`Supabase ${t.host}: no anon/publishable key found in the project, skipped.`); continue; }
    log(`Probing Supabase ${t.host} (${gate.reason})`);

    const disc = await discoverTables(client, t);
    if (disc.exposed) {
      const f: Finding = {
        id: makeId("verify/openapi-exposed", t.host), checkId: "verify/openapi-exposed",
        title: "Anyone can list your database schema", severity: "low", confidence: 1,
        locations: [{ file: ".env", snippet: t.host }],
        what: `GET /rest/v1/ with the public anon key returns the full list of tables (${disc.tables.length}) and functions (${disc.rpcs.length}).`,
        impact: "Attackers get a free map of your data model and RPC functions, making targeted attacks easier. It is not a breach by itself.",
        proof: proof("Schema listing returned to the anon key", `curl -s "${t.url}/rest/v1/" -H "apikey: $SUPABASE_ANON_KEY"`, `${disc.tables.length} tables, ${disc.rpcs.length} functions`),
        cwe: "CWE-200",
      };
      added.push(f);
    }

    const tables = new Set<string>(disc.tables);
    for (const tb of model.sql.tables.values()) if (tb.schema === "public") tables.add(tb.name);
    for (const c of model.dbCalls) if (c.kind === "table") tables.add(c.target);
    const reads = new Map<string, ReadOutcome>();
    for (const table of [...tables].slice(0, 80)) reads.set(table, await probeRead(client, t, table));

    const relevant = (f: Finding, table: string) => f.subject?.table === table && f.checkId.startsWith("supabase/");
    for (const [table, out] of reads) {
      const hits = findings.filter((f) => relevant(f, table));
      if (out.kind === "readable") {
        const ev = `${out.rows} row(s) returned${out.total !== undefined ? ` of ${out.total}` : ""}; columns: ${out.columns.join(", ")} (values hidden)`;
        const p = proof(`Unauthenticated request returned data from "${table}"`, curlRead(t, table), ev);
        for (const f of hits) {
          if (f.checkId === "supabase/rls-missing" || f.checkId === "supabase/policy-open" || f.checkId === "supabase/anon-grants") mark(f, p);
        }
        if (!hits.some((f) => f.proof)) {
          const sensitive = SENSITIVE.test(table) || !!guessOwnerColumn(model, table, out.columns) || out.columns.some((c) => /email|phone|token|password|secret/i.test(c));
          const nf: Finding = {
            id: makeId("verify/anon-readable-table", t.host, table), checkId: "verify/anon-readable-table",
            title: `Table "${table}" is readable without logging in`, severity: sensitive ? "critical" : "medium", confidence: 1,
            locations: [{ file: ".env", snippet: `${t.host}/rest/v1/${table}` }],
            what: `The public anon key can read rows from ${table} on the live database.`,
            impact: sensitive ? "This looks like user or business data. Anyone on the internet can download it." : "If this table is meant to be public that is fine; otherwise it is exposed.",
            proof: p, cwe: "CWE-862", subject: { table },
            agentRule: "Every table in the public schema needs RLS enabled with explicit policies.",
            fix: model.sql.tables.has(`public.${table}`) ? undefined : {
              summary: `Enable RLS on ${table} in the Supabase SQL editor`, risk: "risky",
              mayBreak: "Browser access to this table stops until you add policies.",
              edits: [], manualSteps: [`alter table public.${table} enable row level security;`, `Then add policies for who may read/write ${table}.`],
            },
          };
          added.push(nf); verified++;
        }
      } else if (out.kind === "denied") {
        for (const f of hits) {
          if (f.checkId === "supabase/rls-missing" || (f.checkId === "supabase/policy-open" && /SELECT|read/i.test(f.title) && !/write/i.test(f.title))) mitigate(f, `anonymous read of ${table} was denied (HTTP 401/403)`);
        }
      }
    }

    // anonymous writes (opt-in)
    if (opts.allowWrites) {
      const candidates = new Set<string>();
      for (const f of findings) if (f.subject?.table && /^(supabase\/(rls-missing|policy-open|anon-grants)|authz\/mass)/.test(f.checkId)) candidates.add(f.subject.table);
      for (const [tb, o] of reads) if (o.kind === "readable") candidates.add(tb);
      for (const table of [...candidates].slice(0, 25)) {
        const w = await probeInsert(client, t, table);
        const repro = `curl -s -X POST "${t.url}/rest/v1/${table}" -H "apikey: $SUPABASE_ANON_KEY" -H "Authorization: Bearer $SUPABASE_ANON_KEY" -H "Content-Type: application/json" -d '{}'`;
        if (w.kind === "inserted" || w.kind === "allowed-by-policy") {
          const ev = w.kind === "inserted" ? `Row created${w.cleaned ? " and removed again" : " - could NOT be removed automatically; delete it manually"}` : `Rejected only by a column constraint (${w.code}) after the row-level-security check passed`;
          const p = proof(`Unauthenticated INSERT into "${table}" was accepted by the database`, repro, ev);
          const hits = findings.filter((f) => f.subject?.table === table && /^(supabase\/(rls-missing|policy-open|anon-grants))/.test(f.checkId));
          hits.forEach((f) => { if (!f.proof) mark(f, p); });
          added.push({
            id: makeId("verify/anon-writable-table", t.host, table), checkId: "verify/anon-writable-table",
            title: `Anyone can write to "${table}" without logging in`, severity: "critical", confidence: 1,
            locations: [{ file: ".env", snippet: `${t.host}/rest/v1/${table}` }],
            what: "An unauthenticated INSERT was accepted by the live database.",
            impact: "Visitors can fill your table with junk, impersonate users, or - combined with update/delete access - destroy data.",
            proof: p, cwe: "CWE-862", subject: { table },
          });
          verified++;
        }
      }
    } else if (findings.some((f) => /^supabase\/(rls-missing|policy-open)/.test(f.checkId) && !f.proof)) {
      notes.push("Write access was not tested (it would create rows). Re-run with --allow-writes to test anonymous inserts; test rows are removed when possible.");
    }

    let token = opts.token;
    let myId: string | undefined;
    if (!token && opts.signup) {
      const s = await signupTestUser(client, t);
      if (s.token) { token = s.token; myId = s.id; notes.push(`Created throw-away test user ${s.email}; delete it afterwards in Supabase → Authentication.`); }
      else notes.push(s.note ?? "Test signup failed.");
    }
    if (token) {
      myId = myId ?? (await whoAmI(client, t, token));
      if (!myId) notes.push("Could not resolve the test user's id; skipped cross-user checks.");
      else {
        for (const table of [...tables].slice(0, 60)) {
          const out = await probeRead(client, t, table, token);
          if (out.kind !== "readable") continue;
          const owner = guessOwnerColumn(model, table, out.columns);
          if (!owner || !out.sample) continue;
          const r = await client.request(`${t.url}/rest/v1/${table}?select=${encodeURIComponent(owner)}&limit=50`, { headers: { apikey: t.anonKey!, authorization: `Bearer ${token}`, accept: "application/json" } });
          const owners = new Set<string>((Array.isArray(r.json) ? r.json : []).map((x: any) => String(x[owner])));
          owners.delete("null"); owners.delete("undefined");
          const others = [...owners].filter((o) => o !== myId);
          if (others.length) {
            const p = proof(`A freshly created user could read rows that belong to ${others.length} other user(s) in "${table}"`,
              `curl -s "${t.url}/rest/v1/${table}?select=${owner}&limit=50" -H "apikey: $SUPABASE_ANON_KEY" -H "Authorization: Bearer $TEST_USER_JWT"`,
              `Distinct ${owner} values other than the caller's: ${others.length} (values hidden)`);
            const hits = findings.filter((f) => relevant(f, table));
            hits.forEach((f) => { if (!f.proof) mark(f, p); });
            added.push({
              id: makeId("verify/cross-user-read", t.host, table), checkId: "verify/cross-user-read",
              title: `Any logged-in user can read other users' rows in "${table}"`, severity: "critical", confidence: 1,
              locations: [{ file: ".env", snippet: `${t.host}/rest/v1/${table}` }],
              what: `With a brand-new account's token, the API returned rows whose ${owner} belongs to other people.`,
              impact: "Broken object-level authorization: every registered user can read every other user's data in this table.",
              proof: p, cwe: "CWE-639", subject: { table },
              agentRule: "Policies on user-owned tables must compare the owner column to auth.uid().",
            });
            verified++;
          }
          if (opts.allowWrites) {
            const stranger = "00000000-0000-4000-8000-0000000000aa";
            const w = await probeInsert(client, t, table, token, { [owner]: stranger });
            if (w.kind === "inserted" || w.kind === "allowed-by-policy") {
              added.push({
                id: makeId("verify/impersonation-insert", t.host, table), checkId: "verify/impersonation-insert",
                title: `A user can create rows in "${table}" that belong to someone else`, severity: "high", confidence: 1,
                locations: [{ file: ".env", snippet: `${t.host}/rest/v1/${table}` }],
                what: `An INSERT with ${owner} set to a different user id was accepted.`,
                impact: "Users can plant data in other people's accounts (spam, phishing content, fake orders).",
                proof: proof("INSERT as another user's id accepted", undefined, w.kind === "inserted" ? "row created" : `rejected only by constraint ${w.code}`),
                cwe: "CWE-915", subject: { table },
              });
              verified++;
            }
          }
        }
      }
    }

    await supabaseLive(liveCtx, t, disc.rpcs);

    // edge functions with verify_jwt = false: with JWT enforcement on, Supabase's gateway answers 401 before the function runs
    for (const f of findings) {
      if (f.checkId !== "supabase/edge-jwt-off" || f.proof || !f.subject?.fn) continue;
      const url = `${t.url.replace(/\/$/, "")}/functions/v1/${f.subject.fn}`;
      const r = await client.request(url, { headers: { accept: "application/json" } });
      if (r.status === 0) { notes.push(`Could not reach ${url}: ${r.error}`); continue; }
      if (r.status === 404) { notes.push(`Edge function ${f.subject.fn} is not deployed at ${t.host} (finding left as unproven).`); continue; }
      if (r.status === 401 && /authorization|jwt/i.test(r.text)) { mitigate(f, `${f.subject.fn} answered 401 to a caller with no JWT`); continue; }
      mark(f, proof(`Edge function ${f.subject.fn} ran without any JWT (HTTP ${r.status}, not the gateway's 401)`, `curl -i "${url}"`, `status ${r.status}`));
    }

    const hint = model.sql.buckets.map((b) => b.name).filter(Boolean);
    const st = await probeStorage(client, t, hint);
    for (const o of st.outcomes) {
      if (!o.listable) continue;
      const p = proof(`Bucket "${o.bucket}" lists its files to unauthenticated callers`, `curl -s -X POST "${t.url}/storage/v1/object/list/${o.bucket}" -H "apikey: $SUPABASE_ANON_KEY" -H "Content-Type: application/json" -d '{"prefix":"","limit":5}'`, `${o.objects} object name(s) returned`);
      const hits = findings.filter((f) => f.checkId === "supabase/storage" && f.subject?.bucket === o.bucket);
      if (hits.length) hits.forEach((f) => mark(f, p));
      else {
        added.push({
          id: makeId("verify/storage-listable", t.host, o.bucket), checkId: "verify/storage-listable",
          title: `Storage bucket "${o.bucket}" can be listed by anyone`, severity: /private|invoice|doc|id|passport|medical|backup/i.test(o.bucket) ? "high" : "medium", confidence: 1,
          locations: [{ file: ".env", snippet: `${t.host}/storage/v1/${o.bucket}` }],
          what: "The storage API returned file names for an unauthenticated request.",
          impact: "Anyone can enumerate and download every file in the bucket.",
          proof: p, cwe: "CWE-200", subject: { bucket: o.bucket },
        });
        verified++;
      }
    }
  }

  await liveProbes(liveCtx);

  if (opts.baseUrl) {
    const host = hostOf(opts.baseUrl);
    const gate = checkOwnership(host, opts.confirm);
    if (!gate.allowed) refused.push(gate.reason);
    else {
      log(`Probing web app ${host} (${gate.reason})`);
      const base = opts.baseUrl.replace(/\/$/, "");

      // unauthenticated GET probes for handlers flagged as missing auth
      for (const f of findings) {
        if (f.checkId !== "authz/missing-auth" && f.checkId !== "authz/idor") continue;
        const h = model.handlers.find((x) => x.file === f.locations[0].file && (x.line === f.locations[0].line || f.checkId === "authz/idor"));
        if (!h || !h.route || h.kind === "server-action") continue;
        const isGet = h.method === "GET";
        const isWrite = h.method === "POST" || h.method === "PUT" || h.method === "PATCH";
        // state-changing routes are only probed with --allow-writes, with an empty body and never DELETE; AI/webhook-style routes are skipped (cost / signature noise)
        if (!isGet && !(isWrite && opts.allowWrites)) continue;
        if (!isGet && (h.llmCalls.length || h.isWebhookLike || /logout|signout|sign-out/i.test(h.route))) continue;
        const url = base + h.route.replace(/\[\.\.\.\w+\]/g, "x/y").replace(/\[(\w+)\]/g, "00000000-0000-4000-8000-000000000000");
        const r = await client.request(url, isGet ? { headers: { accept: "application/json" } } : { method: h.method, headers: { accept: "application/json", "content-type": "application/json" }, body: "{}" });
        const loc = r.headers.get("location") ?? "";
        const gated = r.status === 401 || r.status === 403 || ((r.status >= 300 && r.status < 400) && /login|signin|sign-in|auth/i.test(loc));
        if (gated) { mitigate(f, `${h.method} ${h.route} answered ${r.status} to an anonymous caller`); continue; }
        if (r.status === 0) { notes.push(`Could not reach ${url}: ${r.error}`); continue; }
        if (!isGet && (r.status === 400 || r.status === 404 || r.status === 405 || r.status === 415 || r.status === 422 || r.status >= 500)) {
          // validation or routing answered before we learn whether auth is enforced: not proof either way
          notes.push(`${h.method} ${h.route}: an anonymous empty request got HTTP ${r.status}, so the live test could not confirm or rule out missing auth (finding left as unproven).`);
          continue;
        }
        const curl = isGet ? `curl -i "${url}"` : `curl -i -X ${h.method} "${url}" -H "Content-Type: application/json" -d '{}'`;
        mark(f, proof(`Anonymous ${h.method} ${h.route} was accepted (HTTP ${r.status}, not 401/403)`, curl, `status ${r.status}${r.json ? ", JSON body returned" : ""}`));
      }

      // webhook endpoints that never verify a signature: send one empty, unsigned event (--allow-writes only; nothing real can be in it)
      for (const f of findings) {
        if (f.checkId !== "webhook/unverified" || f.proof) continue;
        const h = model.handlers.find((x) => x.file === f.locations[0].file && x.line === f.locations[0].line) ?? model.handlers.find((x) => x.file === f.locations[0].file && x.isWebhookLike);
        if (!h || !h.route || h.kind === "server-action") continue;
        if (!opts.allowWrites) { notes.push(`${h.route}: webhook signature check not tested live (sends an unsigned POST; re-run with --allow-writes to prove it).`); continue; }
        const url = base + h.route.replace(/\[\.\.\.\w+\]/g, "x/y").replace(/\[(\w+)\]/g, "00000000-0000-4000-8000-000000000000");
        const r = await client.request(url, { method: "POST", headers: { accept: "application/json", "content-type": "application/json" }, body: "{}" });
        if (r.status === 0) { notes.push(`Could not reach ${url}: ${r.error}`); continue; }
        if (r.status === 401 || r.status === 403 || (r.status === 400 && /signature|unauthori[sz]ed|secret|verify/i.test(r.text))) { mitigate(f, `POST ${h.route} rejected an unsigned event with HTTP ${r.status}`); continue; }
        if (r.status >= 200 && r.status < 300) mark(f, proof(`An unsigned POST to ${h.route} was accepted (HTTP ${r.status}); anyone can send forged events`, `curl -i -X POST "${url}" -H "Content-Type: application/json" -d '{}'`, `status ${r.status}`));
        else notes.push(`POST ${h.route}: an unsigned empty event got HTTP ${r.status}, which does not show whether the signature is checked (finding left as unproven).`);
      }

      // CORS that echoes an arbitrary Origin together with credentials (read-only probe)
      if (findings.some((f) => /^CORS allows any origin/.test(f.title) && !f.proof)) {
        const evil = "https://vibepatch-probe.example";
        const paths = ["/", ...model.handlers.filter((x) => x.method === "GET" && x.route && !/\[/.test(x.route)).slice(0, 4).map((x) => x.route!)];
        for (const pth of paths) {
          const r = await client.request(base + pth, { headers: { origin: evil, accept: "application/json" } });
          const acao = r.headers.get("access-control-allow-origin"), acac = r.headers.get("access-control-allow-credentials");
          if (acao === evil && /true/i.test(acac ?? "")) {
            for (const f of findings) if (/^CORS allows any origin/.test(f.title) && !f.proof) mark(f, proof(`${pth} echoed an arbitrary Origin with credentials allowed`, `curl -i "${base + pth}" -H "Origin: ${evil}"`, `access-control-allow-origin: ${acao}; access-control-allow-credentials: ${acac}`));
            break;
          }
        }
      }

      const home = await client.request(base + "/", { headers: { accept: "text/html" } });
      if (home.status === 200) {
        const scripts = [...home.text.matchAll(/<script[^>]+src=["']([^"']+\.js[^"']*)["']/gi)].map((m) => new URL(m[1], base + "/").toString())
          .filter((u) => hostOf(u) === host).slice(0, 25);
        // inline <script> blocks and the HTML itself are public too
        const inline = [...home.text.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/gi)].map((m) => m[1]).join("\n");
        for (const p of PATTERNS) {
          if (/JWT signing|connection string/.test(p.name)) continue;
          p.re.lastIndex = 0;
          let m: RegExpExecArray | null;
          while ((m = p.re.exec(inline))) {
            if (p.test && !p.test(m[0])) continue;
            if (p.severity === "low" || /Stripe test/.test(p.name)) continue;
            added.push({
              id: makeId("verify/secret-in-bundle", "inline", p.name), checkId: "verify/secret-in-bundle",
              title: `${p.name} is inside an inline <script> on your page`, severity: "critical", confidence: 1,
              locations: [{ file: "/ (inline script)" }],
              what: `The page at ${base}/ embeds a ${p.name} directly in its HTML.`,
              impact: "Anyone can view-source and use it as you. Rotate it immediately.",
              proof: proof("Secret pattern found in an inline script of the served page", `curl -s "${base}/" | grep -o "${p.re.source.slice(0, 24)}…"`, `${p.name} (value hidden)`),
              cwe: "CWE-200",
            });
            verified++;
            break;
          }
        }
        for (const s of scripts) {
          const js = await client.request(s);
          if (js.status !== 200 || js.text.length > 6_000_000) continue;
          for (const p of PATTERNS) {
            if (/JWT signing|connection string/.test(p.name)) continue;
            p.re.lastIndex = 0;
            let m: RegExpExecArray | null;
            while ((m = p.re.exec(js.text))) {
              if (p.test && !p.test(m[0])) continue;
              if (p.severity === "low" || /Stripe test/.test(p.name)) continue;
              added.push({
                id: makeId("verify/secret-in-bundle", s, p.name), checkId: "verify/secret-in-bundle",
                title: `${p.name} is inside your public JavaScript`, severity: "critical", confidence: 1,
                locations: [{ file: new URL(s).pathname }],
                what: `${new URL(s).pathname} is served to every visitor and contains a ${p.name}.`,
                impact: "Anyone can copy it from DevTools and use it as you. Rotate it immediately.",
                proof: proof("Secret pattern found in a production bundle", `curl -s "${s}" | grep -o "${p.re.source.slice(0, 24)}…"`, `${p.name} (value hidden)`),
                cwe: "CWE-200",
              });
              verified++;
              break;
            }
          }
          const map = /\/\/# sourceMappingURL=([^\s]+)/.exec(js.text.slice(-400));
          if (map) {
            const mu = new URL(map[1], s).toString();
            const mr = await client.request(mu, { method: "GET", headers: { range: "bytes=0-64" } });
            if (mr.status === 200 || mr.status === 206) {
              added.push({
                id: makeId("verify/source-maps", host), checkId: "verify/source-maps",
                title: "Source maps are publicly downloadable", severity: "low", confidence: 1,
                locations: [{ file: new URL(mu).pathname }],
                what: "Your original source code can be reconstructed from the .map files served next to the bundles.",
                impact: "Makes every other weakness (hidden routes, keys, logic flaws) easy to find.",
                proof: proof("Source map returned HTTP 200", `curl -sI "${mu}"`, `status ${mr.status}`), cwe: "CWE-540",
              });
              break;
            }
          }
        }
      } else if (home.status === 0) notes.push(`Could not reach ${base}: ${home.error}`);
    }
  }

  const all = [...findings, ...added.filter((a, i, arr) => arr.findIndex((b) => b.id === a.id) === i)];
  tune(all, project);
  all.sort(byPriority);
  return { findings: all, added, notes, refused, verified, mitigated };
}

const ORDER = ["info", "low", "medium", "high", "critical"];
const sevRankOf = (f: Finding) => ORDER.indexOf(f.severity);
export { isLocalHost };
