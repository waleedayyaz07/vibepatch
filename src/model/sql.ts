import type { Project } from "../core/types.js";
import { lineOf } from "../core/project.js";

export interface SqlColumn { name: string; type: string; raw: string }
export interface SqlTable {
  schema: string;
  name: string;
  columns: SqlColumn[];
  rlsEnabled: boolean;
  rlsForced: boolean;
  file: string;
  line: number;
  /** column that looks like an owner reference (user_id, owner_id, ...) */
  ownerColumn?: string;
  /** role -> privileges explicitly revoked on this table; a policy for a role with no privilege can never be used */
  revoked?: Map<string, Set<string>>;
}
export interface SqlPolicy {
  name: string;
  schema: string;
  table: string;
  command: "all" | "select" | "insert" | "update" | "delete";
  permissive: boolean;
  roles: string[]; // lowercased; empty => public
  using?: string;
  withCheck?: string;
  file: string;
  line: number;
}
export interface SqlGrant { privileges: string[]; schema: string; table: string; role: string; file: string; line: number }
export interface SqlView { schema: string; name: string; securityInvoker: boolean; file: string; line: number }
export interface SqlFunction { returnsBoolean?: boolean; anonRevoked?: boolean; returnsTrigger?: boolean; schema: string; name: string; securityDefiner: boolean; setsSearchPath: boolean; file: string; line: number }
export interface SqlBucket { name: string; isPublic: boolean; file: string; line: number }

export interface SqlModel {
  tables: Map<string, SqlTable>;
  policies: SqlPolicy[];
  grants: SqlGrant[];
  views: SqlView[];
  functions: SqlFunction[];
  buckets: SqlBucket[];
  files: string[];
  storagePolicies: SqlPolicy[];
  /** Statements that touch a public table no earlier migration creates. Real Postgres would fail that file, so the model may be wrong. */
  unresolved: Array<{ file: string; line: number; table: string }>;
}

const key = (schema: string, name: string) => `${schema}.${name}`;
const unq = (s: string) => s.replace(/^"|"$/g, "").trim();

function splitQualified(raw: string): { schema: string; name: string } {
  const parts = raw.trim().split(".").map(unq);
  if (parts.length >= 2) return { schema: parts[parts.length - 2].toLowerCase(), name: parts[parts.length - 1] };
  return { schema: "public", name: parts[0] };
}

/** Split SQL into statements, honoring quotes, comments and $$ bodies. Returns [text, startIndex]. */
export function splitStatements(sql: string): Array<[string, number]> {
  const out: Array<[string, number]> = [];
  let i = 0, start = 0;
  const n = sql.length;
  while (i < n) {
    const c = sql[i], d = sql[i + 1];
    if (c === "-" && d === "-") { while (i < n && sql[i] !== "\n") i++; continue; }
    if (c === "/" && d === "*") { const e = sql.indexOf("*/", i + 2); i = e === -1 ? n : e + 2; continue; }
    if (c === "'") {
      i++;
      while (i < n) { if (sql[i] === "'" && sql[i + 1] === "'") i += 2; else if (sql[i] === "'") { i++; break; } else i++; }
      continue;
    }
    if (c === '"') { i++; while (i < n && sql[i] !== '"') i++; i++; continue; }
    if (c === "$") {
      const m = /^\$([A-Za-z_]*)\$/.exec(sql.slice(i, i + 40));
      if (m) {
        const tag = m[0];
        const e = sql.indexOf(tag, i + tag.length);
        i = e === -1 ? n : e + tag.length;
        continue;
      }
    }
    if (c === ";") { out.push([sql.slice(start, i), start]); i++; start = i; continue; }
    i++;
  }
  if (sql.slice(start).trim()) out.push([sql.slice(start), start]);
  return out;
}

function stripComments(s: string): string {
  return s.replace(/--[^\n]*/g, "").replace(/\/\*[\s\S]*?\*\//g, "");
}

/** Return the balanced-paren group starting at the first "(" at/after idx. */
function parenGroup(s: string, idx: number): { body: string; end: number } | undefined {
  const open = s.indexOf("(", idx);
  if (open === -1) return undefined;
  let depth = 0;
  for (let i = open; i < s.length; i++) {
    const c = s[i];
    if (c === "'") {
      i++;
      while (i < s.length) {
        if (s[i] === "'" && s[i + 1] === "'") i += 2;
        else if (s[i] === "'") break;
        else i++;
      }
      continue;
    }
    if (c === "(") depth++;
    else if (c === ")") { depth--; if (depth === 0) return { body: s.slice(open + 1, i), end: i + 1 }; }
  }
  return undefined;
}

function splitTopLevel(s: string): string[] {
  const parts: string[] = [];
  let depth = 0, cur = "";
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (c === "'") { cur += c; i++; while (i < s.length && s[i] !== "'") { cur += s[i]; i++; } cur += "'"; continue; }
    if (c === "(") depth++;
    if (c === ")") depth--;
    if (c === "," && depth === 0) { parts.push(cur.trim()); cur = ""; continue; }
    cur += c;
  }
  if (cur.trim()) parts.push(cur.trim());
  return parts;
}

const OWNER_COL = /^(user_id|owner_id|created_by|author_id|profile_id|account_id|uid|userid|owner|member_id|customer_id)$/i;

export function emptySql(): SqlModel {
  return { tables: new Map(), policies: [], grants: [], views: [], functions: [], buckets: [], files: [], storagePolicies: [], unresolved: [] };
}

/**
 * Lovable/Supabase migrations often apply RLS in a DO block that loops over a literal array of table names:
 *   FOREACH t IN ARRAY ARRAY['a','b'] LOOP EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY', t); END LOOP;
 * Expand those into the static statements they run so tables are not reported as having RLS off.
 * Only literal arrays and single-argument format() are handled; anything dynamic (pg_tables loops) is left alone.
 */
export function expandDoLoops(stmt: string): string[] {
  const out: string[] = [];
  const loopRe =
    /(?:foreach\s+(\w+)\s+in\s+array\s+array\s*\[([^\]]*)\]|for\s+(\w+)\s+in\s+(?:select\s+(?:\*\s+from\s+)?)?unnest\s*\(\s*array\s*\[([^\]]*)\][^)]*\)(?:\s+as\s+\w+)?)\s+loop(.*?)end\s+loop/gi;
  let m: RegExpExecArray | null;
  while ((m = loopRe.exec(stmt))) {
    const v = m[1] ?? m[3];
    const list = m[2] ?? m[4];
    const body = m[5];
    const values = [...list.matchAll(/'((?:[^']|'')*)'/g)].map((x) => x[1].replace(/''/g, "'"));
    const execs = [...body.matchAll(/execute\s+format\s*\(\s*'((?:[^']|'')*)'\s*,\s*(\w+)\s*\)/gi)].filter((e) => e[2] === v);
    for (const val of values) {
      for (const e of execs) {
        const sql = e[1].replace(/''/g, "'").replace(/%[ILs]/g, (t) => (t === "%L" ? `'${val}'` : val));
        out.push(sql.replace(/\s+/g, " ").trim());
      }
    }
  }
  return out;
}

export function parseSql(project: Project): SqlModel {
  const m = emptySql();
  // Supabase only runs supabase/migrations/<digits>_*.sql, in filename order.
  const isMigration = (p: string) => /(^|\/)supabase\/migrations\/\d+[^/]*\.sql$/.test(p);
  const all = project.files.filter((f) => f.ext === ".sql");
  const migrations = all.filter((f) => isMigration(f.path)).sort((a, b) => a.path.localeCompare(b.path));
  // Verified against a real Postgres: when numbered migrations exist they ARE the schema. Root scripts, pending/ and
  // COMBINED_* files are not applied by `supabase db push`, so they are ignored; without migrations every .sql file counts.
  const sqlFiles = migrations.length ? migrations : all.sort((a, b) => a.path.localeCompare(b.path));
  for (const f of sqlFiles) {
    m.files.push(f.path);
    for (const [raw, start] of splitStatements(f.text)) {
      const stmt = stripComments(raw).replace(/\s+/g, " ").trim();
      if (!stmt) continue;
      const line = lineOf(f.text, start + (raw.length - raw.trimStart().length));
      applyStatement(m, stmt, f.path, line);
      if (/^do\b/i.test(stmt)) for (const s of expandDoLoops(stmt)) applyStatement(m, s, f.path, line);
    }
  }
  return m;
}

function applyStatement(m: SqlModel, stmt: string, file: string, line: number) {
  let r: RegExpExecArray | null;

  if ((r = /^create (?:unlogged )?table (?:if not exists )?((?:"?[\w]+"?\.)?"?[\w]+"?)\s*\(/i.exec(stmt))) {
    const { schema, name } = splitQualified(r[1]);
    const group = parenGroup(stmt, r[0].length - 1);
    const columns: SqlColumn[] = [];
    if (group) {
      for (const part of splitTopLevel(group.body)) {
        if (/^(constraint|primary key|foreign key|unique|check|like|exclude)\b/i.test(part)) continue;
        const cm = /^"?([\w]+)"?\s+([\w\[\]() ,."]+?)(?:\s|$)/.exec(part);
        if (cm) columns.push({ name: cm[1], type: cm[2].toLowerCase(), raw: part });
      }
    }
    const t: SqlTable = { schema, name, columns, rlsEnabled: false, rlsForced: false, file, line };
    t.ownerColumn = columns.find((c) => OWNER_COL.test(c.name))?.name
      ?? columns.find((c) => /references\s+(auth\.users|public\.users|users)/i.test(c.raw))?.name;
    // files can be applied out of order (no numbered migrations): an ALTER ... ENABLE RLS seen before its CREATE TABLE still counts
    const prev = m.tables.get(key(schema, name));
    if (prev && !prev.columns.length) { t.rlsEnabled = prev.rlsEnabled; t.rlsForced = prev.rlsForced; }
    m.tables.set(key(schema, name), t);
    return;
  }

  if ((r = /^alter table (?:if exists )?(?:only )?((?:"?[\w]+"?\.)?"?[\w]+"?) (enable|disable|force|no force) row level security/i.exec(stmt))) {
    const { schema, name } = splitQualified(r[1]);
    let t = m.tables.get(key(schema, name));
    if (!t) { if (schema === "public") m.unresolved.push({ file, line, table: name }); t = { schema, name, columns: [], rlsEnabled: false, rlsForced: false, file, line }; m.tables.set(key(schema, name), t); }
    const act = r[2].toLowerCase();
    if (act === "enable") t.rlsEnabled = true;
    else if (act === "disable") t.rlsEnabled = false;
    else if (act === "force") t.rlsForced = true;
    else t.rlsForced = false;
    return;
  }

  if ((r = /^alter table (?:if exists )?(?:only )?((?:"?[\w]+"?\.)?"?[\w]+"?) add column (?:if not exists )?"?([\w]+)"? ([\w]+)/i.exec(stmt))) {
    const { schema, name } = splitQualified(r[1]);
    const t = m.tables.get(key(schema, name));
    if (t) {
      t.columns.push({ name: r[2], type: r[3].toLowerCase(), raw: stmt });
      if (!t.ownerColumn && OWNER_COL.test(r[2])) t.ownerColumn = r[2];
    }
    return;
  }

  if ((r = /^alter policy (?:"([^"]+)"|([\w$]+)) on ((?:"?[\w]+"?\.)?"?[\w]+"?)(.*)$/i.exec(stmt))) {
    const { schema, name } = splitQualified(r[3]);
    const rest = r[4];
    const polName = r[1] ?? r[2];
    for (const pol of [...m.policies, ...m.storagePolicies]) {
      if (pol.name !== polName || pol.table !== name || pol.schema !== schema) continue;
      const toM = /^\s*to ((?:[\w"]+(?:\s*,\s*)?)+?)(?= using| with check|$)/i.exec(rest);
      if (toM) pol.roles = toM[1].split(",").map((x) => unq(x).toLowerCase()).filter((x) => x && x !== "public");
      const um = /\busing\s*\(/i.exec(rest); if (um) pol.using = parenGroup(rest, um.index)?.body.trim();
      const wm = /\bwith check\s*\(/i.exec(rest); if (wm) pol.withCheck = parenGroup(rest, wm.index)?.body.trim();
    }
    return;
  }

  if ((r = /^drop table (?:if exists )?((?:"?[\w]+"?\.)?"?[\w]+"?)/i.exec(stmt))) {
    const { schema, name } = splitQualified(r[1]);
    m.tables.delete(key(schema, name));
    m.policies = m.policies.filter((p) => !(p.table === name && p.schema === schema));
    return;
  }
  if ((r = /^drop view (?:if exists )?((?:"?[\w]+"?\.)?"?[\w]+"?)/i.exec(stmt))) {
    const { schema, name } = splitQualified(r[1]);
    m.views = m.views.filter((v) => !(v.name === name && v.schema === schema));
    return;
  }
  if ((r = /^drop function (?:if exists )?((?:"?[\w]+"?\.)?"?[\w]+"?)/i.exec(stmt))) {
    const { schema, name } = splitQualified(r[1]);
    m.functions = m.functions.filter((f) => !(f.name === name && f.schema === schema));
    return;
  }
  if ((r = /^alter view (?:if exists )?((?:"?[\w]+"?\.)?"?[\w]+"?)\s+set\s*\(\s*security_invoker\s*=\s*(true|on|1|false|off|0)/i.exec(stmt))) {
    const { schema, name } = splitQualified(r[1]);
    for (const v of m.views) if (v.name === name && v.schema === schema) v.securityInvoker = /^(true|on|1)$/i.test(r[2]);
    return;
  }
  if ((r = /^alter function ((?:"?[\w]+"?\.)?"?[\w]+"?)\s*(\(.*?\))?(.*)$/i.exec(stmt))) {
    const { schema, name } = splitQualified(r[1]);
    for (const f of m.functions) {
      if (f.name !== name || f.schema !== schema) continue;
      if (/\bsecurity invoker\b/i.test(r[3])) f.securityDefiner = false;
      if (/\bsecurity definer\b/i.test(r[3])) f.securityDefiner = true;
      if (/\bset search_path\b/i.test(r[3])) f.setsSearchPath = true;
    }
    return;
  }
  if ((r = /^(revoke|grant) (?:all(?: privileges)?|execute) on function ((?:"?[\w]+"?\.)?"?[\w]+"?)\s*(?:\(.*?\))?\s+(?:from|to) (.+)$/i.exec(stmt))) {
    const { schema, name } = splitQualified(r[2]);
    const roles = r[3].split(",").map((x) => unq(x.replace(/with grant option/i, "")).toLowerCase());
    const hitsAnon = roles.some((x) => x === "anon" || x === "public");
    if (hitsAnon) for (const f of m.functions) if (f.name === name && f.schema === schema) f.anonRevoked = r[1].toLowerCase() === "revoke";
    return;
  }
  if ((r = /^revoke (.+?) on (?:table )?((?:"?[\w]+"?\.)?"?[\w]+"?) from (.+)$/i.exec(stmt)) && !/\bon (all|function|sequence|schema|type)\b/i.test(stmt)) {
    const { schema, name } = splitQualified(r[2]);
    const privs = r[1].split(",").map((x) => x.trim().toLowerCase());
    const all = privs.some((x) => x.startsWith("all"));
    const roles = r[3].split(",").map((x) => unq(x).toLowerCase());
    const tbl = m.tables.get(key(schema, name));
    if (tbl) {
      tbl.revoked ??= new Map();
      for (const role of roles) {
        const set = tbl.revoked.get(role) ?? new Set<string>();
        for (const pr of all ? ["select", "insert", "update", "delete"] : privs) set.add(pr);
        tbl.revoked.set(role, set);
      }
    }
    for (const g of m.grants) {
      if (g.schema !== schema || (g.table !== name && g.table !== "*") || !roles.includes(g.role)) continue;
      g.privileges = all ? [] : g.privileges.filter((x) => !privs.includes(x));
    }
    m.grants = m.grants.filter((g) => g.privileges.length > 0);
    return;
  }

  if ((r = /^create policy (?:"([^"]+)"|([\w$]+)) on ((?:"?[\w]+"?\.)?"?[\w]+"?)(.*)$/i.exec(stmt))) {
    const { schema, name } = splitQualified(r[3]);
    const rest = r[4];
    const permissive = !/\bas restrictive\b/i.test(rest);
    const cmd = (/\bfor (all|select|insert|update|delete)\b/i.exec(rest)?.[1] ?? "all").toLowerCase() as SqlPolicy["command"];
    const toM = /\bto ((?:[\w"]+(?:\s*,\s*)?)+?)(?= using| with check|$)/i.exec(rest);
    const roles = toM ? toM[1].split(",").map((x) => unq(x).toLowerCase()).filter((x) => x && x !== "public") : [];
    let using: string | undefined, withCheck: string | undefined;
    const um = /\busing\s*\(/i.exec(rest);
    if (um) using = parenGroup(rest, um.index)?.body.trim();
    const wm = /\bwith check\s*\(/i.exec(rest);
    if (wm) withCheck = parenGroup(rest, wm.index)?.body.trim();
    const pol: SqlPolicy = { name: r[1] ?? r[2], schema, table: name, command: cmd, permissive, roles, using, withCheck, file, line };
    // policy names are unique per table: a later definition replaces (or, in a re-run script, repeats) the earlier one
    m.policies = m.policies.filter((x) => !(x.name === pol.name && x.table === pol.table && x.schema === pol.schema));
    m.storagePolicies = m.storagePolicies.filter((x) => !(x.name === pol.name && x.table === pol.table && x.schema === pol.schema));
    if (schema === "storage") m.storagePolicies.push(pol);
    else m.policies.push(pol);
    return;
  }

  if ((r = /^drop policy (?:if exists )?(?:"([^"]+)"|([\w$]+)) on ((?:"?[\w]+"?\.)?"?[\w]+"?)/i.exec(stmt))) {
    const { schema, name } = splitQualified(r[3]);
    const drop = (arr: SqlPolicy[]) => {
      const i = arr.findIndex((p) => p.name === (r![1] ?? r![2]) && p.table === name && p.schema === schema);
      if (i >= 0) arr.splice(i, 1);
    };
    drop(m.policies); drop(m.storagePolicies);
    return;
  }

  if ((r = /^grant (.+?) on (?:table )?((?:"?[\w]+"?\.)?"?[\w]+"?) to (.+)$/i.exec(stmt)) && !/\bon (all|function|sequence|schema|type)\b/i.test(stmt)) {
    const { schema, name } = splitQualified(r[2]);
    const privs = r[1].split(",").map((s) => s.trim().toLowerCase());
    const gt = m.tables.get(key(schema, name));
    for (const role of r[3].split(",").map((s) => unq(s.replace(/with grant option/i, "")).toLowerCase())) {
      if (gt?.revoked?.has(role)) for (const pr of privs.some((x) => x.startsWith("all")) ? ["select", "insert", "update", "delete"] : privs) gt.revoked.get(role)!.delete(pr);
      m.grants.push({ privileges: privs, schema, table: name, role, file, line });
    }
    return;
  }
  if ((r = /^grant (.+?) on all tables in schema (\w+) to (.+)$/i.exec(stmt))) {
    const privs = r[1].split(",").map((s) => s.trim().toLowerCase());
    for (const role of r[3].split(",").map((s) => unq(s).toLowerCase())) {
      m.grants.push({ privileges: privs, schema: r[2].toLowerCase(), table: "*", role, file, line });
    }
    return;
  }

  if ((r = /^create (?:or replace )?view ((?:"?[\w]+"?\.)?"?[\w]+"?)(.*)$/i.exec(stmt))) {
    const { schema, name } = splitQualified(r[1]);
    m.views.push({ schema, name, securityInvoker: /security_invoker\s*=\s*(true|on|1)/i.test(r[2].slice(0, 200)), file, line });
    return;
  }

  if ((r = /^create (?:or replace )?function ((?:"?[\w]+"?\.)?"?[\w]+"?)\s*\(/i.exec(stmt))) {
    const { schema, name } = splitQualified(r[1]);
    m.functions.push({
      schema, name, file, line,
      securityDefiner: /\bsecurity definer\b/i.test(stmt),
      setsSearchPath: /\bset search_path\b/i.test(stmt),
      returnsBoolean: /\breturns\s+boolean\b/i.test(stmt),
      returnsTrigger: /\breturns\s+(?:event_)?trigger\b/i.test(stmt),
    });
    return;
  }

  if ((r = /^insert into storage\.buckets\s*\(([^)]*)\)\s*values\s*\((.*)\)/i.exec(stmt))) {
    const cols = r[1].split(",").map((s) => s.trim().toLowerCase());
    const vals = splitTopLevel(r[2]).map((s) => s.trim());
    const name = unq(vals[cols.indexOf("name") >= 0 ? cols.indexOf("name") : cols.indexOf("id")] ?? "").replace(/^'|'$/g, "");
    const pi = cols.indexOf("public");
    m.buckets.push({ name, isPublic: pi >= 0 && /^(true|'t'|1)$/i.test(vals[pi] ?? ""), file, line });
    return;
  }
}

/** Is a policy expression effectively "true" (no restriction)? */
export function isOpenExpr(expr: string | undefined): boolean {
  if (expr === undefined) return false;
  const e = expr.replace(/\s+/g, "").toLowerCase();
  return e === "true" || e === "(true)" || e === "1=1" || e === "'t'";
}

/** Does expression bind rows to the authenticated user? */
export function bindsToUser(raw: string | undefined): boolean {
  if (!raw) return false;
  // pg_dump / Supabase dashboard output quotes every identifier: ( SELECT "auth"."uid"() AS "uid" ) and "public"."is_member"(...)
  const expr = raw.replace(/"/g, "");
  // an app-defined function in the schema (public.mando_capacidad(...), app_user_id(), current_org_id()) is the app's own access test, not an open door
  if (/\bpublic\.\w+\s*\(/i.test(expr) || /\b\w*(?:user|uid|member|org|tenant|account|owner)_?(?:id|uid)?\s*\(\s*\)/i.test(expr.replace(/\b(?:select|from|where|and|or|not|exists)\b/gi, " ")) && /=/.test(expr)) return true;
  return /auth\.uid\(\)|auth\.jwt\(\)|current_setting\(\s*'request\.jwt|\(\s*select\s+auth\.uid\(\)\s*\)|is_member|has_role|has_permission|is_admin|org_id|tenant_id/i.test(expr)
    // any helper such as public.is_game_member(game_id), is_stockist(), can_edit(id), user_owns(x): a membership/role test written by the app, not an open door
    || /\b(?:\w+\.)?(?:is|has|can|check|owns|user_can|user_is|belongs|member)_?\w*\s*\(/i.test(expr);
}

/** True when a role has had the privilege revoked on this table, so no RLS policy for that role can ever apply. */
export function privilegeRevoked(t: SqlTable | undefined, roles: string[], cmd: string): boolean {
  if (!t?.revoked) return false;
  const need = cmd === "all" ? ["select", "insert", "update", "delete"] : [cmd];
  const eff = roles.length ? roles : ["anon", "authenticated"];
  const targets = eff.flatMap((r) => (r === "public" ? ["anon", "authenticated"] : [r]));
  const pub = t.revoked.get("public");
  return targets.every((role) => {
    const set = t.revoked!.get(role);
    return need.every((n) => set?.has(n) || pub?.has(n));
  });
}
