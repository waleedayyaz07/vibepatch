import type { Project, Check, Finding, Fix } from "../core/types.js";
import { makeId, migrationName, q } from "../core/util.js";
import { bindsToUser, isOpenExpr, privilegeRevoked, type SqlPolicy, type SqlTable } from "../model/sql.js";

const SENSITIVE_NAME = /(user|profile|account|order|payment|invoice|subscription|customer|token|session|secret|private|message|chat|email|address|phone|credential|patient|health|booking|reservation|wallet|transaction|api_key|member|team|org)/i;
const SYSTEM_TABLES = /^(spatial_ref_sys|schema_migrations|_prisma_migrations)$/;

function userLabel(t: SqlTable) { return `${t.schema}.${t.name}`; }

function policiesFor(model: import("../model/appModel.js").AppModel, t: SqlTable) {
  return model.sql.policies.filter((p) => p.schema === t.schema && p.table === t.name);
}

function ownerPolicySql(t: SqlTable): string {
  const tbl = `${q(t.schema)}.${q(t.name)}`;
  const col = q(t.ownerColumn!);
  return [
    `alter table ${tbl} enable row level security;`,
    ``,
    `create policy "owner can read own rows" on ${tbl}`,
    `  for select to authenticated using ((select auth.uid()) = ${col});`,
    `create policy "owner can insert own rows" on ${tbl}`,
    `  for insert to authenticated with check ((select auth.uid()) = ${col});`,
    `create policy "owner can update own rows" on ${tbl}`,
    `  for update to authenticated using ((select auth.uid()) = ${col}) with check ((select auth.uid()) = ${col});`,
    `create policy "owner can delete own rows" on ${tbl}`,
    `  for delete to authenticated using ((select auth.uid()) = ${col});`,
  ].join("\n");
}

/** true when nothing but a dependency or a stray mention ties the project to Supabase (no supabase/ config dir, no SUPABASE_* env, no migrations that use auth.uid()). */
function weakSupabaseOnly(project: Project): boolean {
  if (project.fileByPath.has("supabase/config.toml") || project.files.some((x) => /(^|\/)supabase\/(migrations|functions)\//.test(x.path))) return false;
  if ([...project.env.values()].some((v) => [...v.keys()].some((k) => /SUPABASE/i.test(k)))) return false;
  return true;
}

export const rlsMissing: Check = {
  id: "supabase/rls-missing",
  title: "Tables without Row Level Security",
  run({ project, model }) {
    const out: Finding[] = [];
    if (!model.sql.tables.size) return out;
    for (const t of model.sql.tables.values()) {
      if (t.schema !== "public" || t.rlsEnabled || SYSTEM_TABLES.test(t.name)) continue;
      // schema fixtures for a library's own test suite are not a deployed database
      if (/(^|\/)(test|tests|__tests__|fixtures?|e2e)\//i.test(t.file)) continue;
      // `revoke all on t from anon, authenticated` closes the table to the API even without RLS (service role / server code still work)
      if (privilegeRevoked(t, ["anon", "authenticated"], "all")) continue;
      const clientRefs = model.dbCalls.filter((c) => c.kind === "table" && c.target === t.name && c.isClient);
      const anyRefs = model.dbCalls.filter((c) => c.kind === "table" && c.target === t.name);
      // a Prisma/ORM-managed table in a project with no Supabase config and no Supabase client calls on it is on a private database, not Supabase's public REST API
      if (/(^|\/)prisma\/migrations\//.test(t.file) && !anyRefs.length && !weakSupabaseOnly(project)) { /* strong supabase signal present: keep */ }
      else if (/(^|\/)prisma\/migrations\//.test(t.file) && !anyRefs.length) continue;
      const sensitive = SENSITIVE_NAME.test(t.name) || !!t.ownerColumn;
      const hasOwner = !!t.ownerColumn;
      const fix: Fix = hasOwner ? {
        summary: `Enable RLS on ${t.name} and restrict rows to their owner (${t.ownerColumn})`,
        risk: "risky",
        mayBreak: `Any query that read or wrote ${t.name} rows belonging to other users (or while logged out) will now return nothing or error. Service-role and server code are unaffected.`,
        edits: [{ file: migrationName(project, `rls_${t.name}`), create: ownerPolicySql(t) + "\n" }],
        manualSteps: ["Run the migration against your Supabase project (supabase db push, or paste it into the SQL editor).", "Test every screen that uses this table while logged in as two different users."],
      } : {
        summary: `Enable RLS on ${t.name} (deny-all until you add policies)`,
        risk: "risky",
        mayBreak: `With RLS on and no policies, the browser can no longer read or write ${t.name} at all. Add policies for what should be allowed.`,
        edits: [{ file: migrationName(project, `rls_${t.name}`), create: `alter table ${q(t.schema)}.${q(t.name)} enable row level security;\n\n-- Add policies describing who may do what. Example (public read only):\n-- create policy "anyone can read" on ${q(t.schema)}.${q(t.name)} for select using (true);\n` }],
        manualSteps: [`Decide who should read/write ${t.name}, then add matching policies.`],
      };
      out.push({
        id: makeId("supabase/rls-missing", t.name),
        checkId: "supabase/rls-missing",
        title: `Table ${userLabel(t)} has Row Level Security off`,
        severity: sensitive || clientRefs.length ? "critical" : "high",
        confidence: 0.9,
        locations: [{ file: t.file, line: t.line, snippet: `create table ${t.name}` }],
        what: `${userLabel(t)} is created without enabling Row Level Security${clientRefs.length ? `, and browser code queries it (${clientRefs[0].file}:${clientRefs[0].line})` : anyRefs.length ? "" : ""}.`,
        impact: "Supabase exposes every public table over a REST API, and your anon key is public by design. With RLS off, anyone on the internet can read - and usually modify or delete - every row in this table with a single curl command.",
        why: "Tables created through SQL or by assistants don't get RLS automatically; it must be switched on and given policies.",
        cwe: "CWE-862",
        subject: { table: t.name, schema: t.schema, owner: t.ownerColumn ?? "" },
        agentRule: "Every table in the public schema must have `enable row level security` and explicit policies in the same migration that creates it. Never leave RLS off, and never 'fix' permission errors with the service_role key.",
        fix,
      });
    }
    return out;
  },
};

const SOCIAL_NAME = /(comment|like|follow|reaction|repost|share|poll|vote|rating|review|post|feed|article|blog|categor|tag|badge|mention|channel|canal|friend|leaderboard|score|product|catalog|listing|event|resonan|commons|community|forum|public|publico)/i;
const CONFIG_NAME = /(feature_?flag|flags?$|config|lookup|countr|currenc|languag|translat|pricing|plans?$)/i;
const FORGEABLE_TABLE = /(order|payment|invoice|wallet|token|credential|secret|api_key|subscription|balance|credit)/i;
const PRIVATE_TABLE = /(email|phone|token|secret|payment|credential|health|patient|api_key|private|invoice|address|wallet|order|(?<!game_|workout_|study_|play_|quiz_|class_|training_)sessions?)/i;
const DECLARED_PUBLIC = /(public|p[uú]blic[oa]s?|visible|everyone|anyone|todos|leaderboard|world.?readable|read.?only for all)/i;

/** The author says in a comment right above the policy (any language we can cheaply match) that it is meant to be public. */
function declaredPublic(project: Project, p: SqlPolicy): boolean {
  const text = project.fileByPath.get(p.file)?.text;
  if (!text || !p.line) return false;
  const lines = text.split(/\r?\n/);
  const from = Math.max(0, p.line - 5);
  return lines.slice(from, p.line).some((l) => /^\s*(--|\/\*|\*|#)/.test(l) && DECLARED_PUBLIC.test(l));
}

function describe(p: SqlPolicy) { return `${p.command.toUpperCase()} policy "${p.name}" on ${p.table}`; }

export const policyOpen: Check = {
  id: "supabase/policy-open",
  title: "Policies that allow everyone",
  run({ model, project }) {
    const out: Finding[] = [];
    for (const p of model.sql.policies) {
      if (!p.permissive) continue;
      const t = model.sql.tables.get(`${p.schema}.${p.table}`);
      if (privilegeRevoked(t, p.roles, p.command)) continue;
      const forRoles = p.roles.length === 0 || p.roles.includes("anon") || p.roles.includes("public");
      const authOnly = p.roles.length > 0 && p.roles.every((r) => r === "authenticated");
      const openUsing = isOpenExpr(p.using);
      const openCheck = isOpenExpr(p.withCheck);
      const writes = p.command !== "select";
      // "viewable by everyone" on comments/likes/follows/ratings is how social features are meant to work
      const declared = declaredPublic(project, p);
      const intentional = /\b(everyone|public(ly)?|anyone|all users|viewable)\b/i.test(p.name) || SOCIAL_NAME.test(p.table) || (p.command === "select" && declared);
      const forumLike = /(commons|community|forum|public|channel|canal)/i.test(p.table);
      const sensitive = p.command === "select" && intentional
        ? PRIVATE_TABLE.test(p.table) || (!forumLike && /(message|chat)/i.test(p.table))
        : SENSITIVE_NAME.test(p.table) || !!t?.ownerColumn;

      if ((openUsing || openCheck) && writes && forRoles) {
        out.push({
          id: makeId("supabase/policy-open", p.file, p.name, p.table),
          checkId: "supabase/policy-open",
          title: `${describe(p)} lets anyone ${p.command === "all" ? "read and write" : p.command}`,
          severity: p.command === "insert" && /\b(anonymous|anon|guest|public)\b/i.test(p.name) && !FORGEABLE_TABLE.test(p.table) ? "low" : p.command === "insert" ? (sensitive ? "high" : /(log|event|analytic|metric|track|telemetry|feedback|vote|view|click|visit|debug|audit|cache)/i.test(p.table) ? "low" : "medium") : "critical", confidence: p.command === "insert" && /\b(anonymous|anon|guest|public)\b/i.test(p.name) && !FORGEABLE_TABLE.test(p.table) ? 0.45 : 0.95,
          locations: [{ file: p.file, line: p.line, snippet: `${p.name}: using (${p.using ?? ""}) with check (${p.withCheck ?? ""})` }],
          what: `The policy "${p.name}" on ${p.table} uses \`true\` as its condition for ${p.command}, and applies to ${p.roles.length ? p.roles.join(", ") : "everyone (including logged-out visitors)"}.`,
          impact: "A condition of `true` means 'always allowed'. Anyone with your public anon key can modify or delete data in this table." + (/service[_ ]?role/i.test(p.name) && !p.roles.length ? " The policy is named for the service role, but without `TO service_role` it applies to everyone. The service role bypasses RLS anyway, so this policy only ever helps anon and logged-in users." : ""),
          why: "Assistants write `using (true)` to silence permission errors during development and it ships to production.",
          cwe: "CWE-284", subject: { table: p.table },
          agentRule: "Never write RLS policies with `using (true)` or `with check (true)` for insert/update/delete. Bind rows to auth.uid().",
          fix: policyFix(model, p, project),
        });
      } else if ((openUsing || openCheck) && writes && authOnly) {
        out.push({
          id: makeId("supabase/policy-open", p.file, p.name, p.table),
          checkId: "supabase/policy-open",
          title: `${describe(p)} lets any logged-in user ${p.command}`,
          severity: sensitive ? "high" : "medium", confidence: 0.85,
          locations: [{ file: p.file, line: p.line, snippet: `${p.name}: using (${p.using ?? ""}) with check (${p.withCheck ?? ""})` }],
          what: `Any signed-in user may ${p.command} every row of ${p.table}, not just their own.`,
          impact: "One free account is enough to change or delete other users' data.",
          cwe: "CWE-639", subject: { table: p.table },
          agentRule: "Policies for authenticated users must still restrict rows to the owner with auth.uid().",
          fix: policyFix(model, p, project),
        });
      } else if (openUsing && p.command === "select" && forRoles) {
        out.push({
          id: makeId("supabase/policy-open", p.file, p.name, p.table),
          checkId: "supabase/policy-open",
          title: `${describe(p)} makes every row publicly readable`,
          severity: sensitive && !declared ? "high" : "info", confidence: sensitive && !declared ? 0.8 : 0.5,
          locations: [{ file: p.file, line: p.line, snippet: `${p.name}: using (${p.using})` }],
          what: `Anyone, including logged-out visitors, can read all rows in ${p.table}.`,
          impact: sensitive ? "This table looks like it holds private data (it has an owner column or a sensitive name). It can be downloaded in full." : "Fine if this table is meant to be public; confirm no private columns are stored here.",
          cwe: "CWE-200", subject: { table: p.table },
          fix: sensitive ? policyFix(model, p, project) : undefined,
        });
      } else if (p.command === "select" && authOnly && p.using && !bindsToUser(p.using) && t?.ownerColumn && /authenticated/i.test(p.using + p.roles.join(","))) {
        // select for any authenticated user on an owned table
        const open = isOpenExpr(p.using);
        if (open && (declared || (intentional && !sensitive) || CONFIG_NAME.test(p.table))) {
          // deliberate "any signed-in user may read this" on social/shared data: keep it visible only in --all
          const f = authReadAll(p, t, model, project);
          f.severity = "info"; f.confidence = 0.4; f.impact = "Fine if this table is shared on purpose (feeds, likes, public content); confirm it holds no private columns.";
          out.push(f);
        } else out.push(authReadAll(p, t, model, project));
      }
    }
    // select policies on owned tables with using that doesn't bind to a user (e.g. auth.role()='authenticated')
    for (const p of model.sql.policies) {
      if (!p.permissive || !(p.command === "select" || p.command === "all") || !p.using) continue;
      const t = model.sql.tables.get(`${p.schema}.${p.table}`);
      if (!t?.ownerColumn || isOpenExpr(p.using) || bindsToUser(p.using)) continue;
      if (CONFIG_NAME.test(p.table) && !SENSITIVE_NAME.test(p.table.replace(CONFIG_NAME, ""))) continue;
      if (/auth\.role\(\)\s*=\s*'authenticated'|auth\.uid\(\)\s+is\s+not\s+null/i.test(p.using) && !out.some((f) => f.id.startsWith("supabase/policy-open") && f.subject?.table === p.table && f.title.includes(p.name))) {
        out.push(authReadAll(p, t, model, project));
      }
    }
    return out;
  },
};

function authReadAll(p: SqlPolicy, t: SqlTable, model: any, project: any): Finding {
  return {
    id: makeId("supabase/policy-open", p.file, p.name, p.table, "authread"),
    checkId: "supabase/policy-open",
    title: `${describe(p)} lets any logged-in user read everyone's rows`,
    severity: "high", confidence: 0.8,
    locations: [{ file: p.file, line: p.line, snippet: `${p.name}: using (${p.using})` }],
    what: `The condition only checks that someone is logged in; it never compares ${t.ownerColumn} to the current user.`,
    impact: "Any registered user can read every other user's rows in this table - a classic 'broken object-level authorization' bug.",
    cwe: "CWE-639", subject: { table: p.table },
    agentRule: "Read policies on user-owned tables must compare the owner column to auth.uid().",
    fix: policyFix(model, p, project),
  };
}

function policyFix(model: import("../model/appModel.js").AppModel, p: SqlPolicy, project: any): Fix | undefined {
  const t = model.sql.tables.get(`${p.schema}.${p.table}`);
  const tbl = `${q(p.schema)}.${q(p.table)}`;
  if (!t?.ownerColumn) {
    return {
      summary: `Manual: replace the open condition in "${p.name}" with a real rule`,
      risk: "risky",
      mayBreak: "Anything that relied on unrestricted access will start failing.",
      edits: [],
      manualSteps: [`Edit policy "${p.name}" on ${p.table} so its condition checks who the user is (for example (select auth.uid()) = <owner column>).`],
    };
  }
  const col = q(t.ownerColumn);
  const cmd = p.command === "all" ? "all" : p.command;
  const sql = [
    `drop policy if exists ${JSON.stringify(p.name)} on ${tbl};`,
    `create policy ${JSON.stringify(p.name)} on ${tbl}`,
    `  for ${cmd} to authenticated`,
    p.command === "insert" ? `  with check ((select auth.uid()) = ${col});` :
      p.command === "select" || p.command === "delete" ? `  using ((select auth.uid()) = ${col});` :
        `  using ((select auth.uid()) = ${col}) with check ((select auth.uid()) = ${col});`,
  ].join("\n");
  return {
    summary: `Restrict "${p.name}" to the row owner (${t.ownerColumn} = auth.uid())`,
    risk: "risky",
    mayBreak: `Users will only see/change their own rows in ${p.table}; logged-out access and cross-user features (shared items, admin pages) stop working until you add dedicated policies.`,
    edits: [{ file: migrationName(project, `policy_${p.table}_${p.command}`), create: sql + "\n" }],
    manualSteps: ["Apply the migration, then test as two different users."],
  };
}

export const policyMissingCheck: Check = {
  id: "supabase/policy-missing-check",
  title: "Insert policies that let users create rows owned by someone else",
  run({ model }) {
    const out: Finding[] = [];
    for (const p of model.sql.policies) {
      if (!p.permissive) continue;
      const t = model.sql.tables.get(`${p.schema}.${p.table}`);
      if (!t?.ownerColumn) continue;
      const needsCheck = p.command === "insert" || p.command === "update" || p.command === "all";
      if (!needsCheck) continue;
      const hasCheck = !!p.withCheck;
      const usingBinds = bindsToUser(p.using);
      if (p.command === "insert" && !hasCheck) {
        out.push(mk(p, t, "INSERT policy has no WITH CHECK", `A user can insert rows with any ${t.ownerColumn}, creating data that appears to belong to someone else.`));
      }
      // UPDATE without WITH CHECK is NOT a hole: Postgres reuses USING as the check (verified on PostgreSQL 16), so a user cannot hand a row to someone else.
    }
    return out;
  },
};
function mk(p: SqlPolicy, t: SqlTable, title: string, impact: string): Finding {
  return {
    id: makeId("supabase/policy-missing-check", p.file, p.name, p.table),
    checkId: "supabase/policy-missing-check",
    title: `${title}: "${p.name}" on ${p.table}`,
    severity: "medium", confidence: 0.7,
    locations: [{ file: p.file, line: p.line, snippet: p.name }],
    what: `Policy "${p.name}" does not constrain the new values written to the row.`,
    impact,
    cwe: "CWE-915", subject: { table: p.table },
    agentRule: "Insert and update policies need `with check ((select auth.uid()) = owner_column)`.",
  };
}

export const viewBypass: Check = {
  id: "supabase/view-bypasses-rls",
  title: "Views that bypass Row Level Security",
  run({ model, project }) {
    const out: Finding[] = [];
    for (const v of model.sql.views) {
      if (v.schema !== "public" || v.securityInvoker) continue;
      out.push({
        id: makeId("supabase/view-bypasses-rls", v.name),
        checkId: "supabase/view-bypasses-rls",
        title: `View ${v.name} runs with its owner's privileges, ignoring RLS`,
        severity: "high", confidence: 0.75,
        locations: [{ file: v.file, line: v.line, snippet: `create view ${v.name}` }],
        what: "Postgres views are executed as the view's owner unless created with security_invoker = true, so the tables underneath are read without RLS applied.",
        impact: "Even if every table has perfect RLS policies, anyone can read their data through this view using the public anon key.",
        why: "Assistants add views for convenience (joins, dashboards) and rarely know about security_invoker.",
        cwe: "CWE-284", subject: { view: v.name },
        agentRule: "Create views with `with (security_invoker = true)` so RLS on underlying tables still applies.",
        fix: {
          summary: `Set security_invoker = true on ${v.name}`,
          risk: "review",
          mayBreak: "Rows the current user cannot see through RLS on the underlying tables will no longer appear in this view (requires Postgres 15+).",
          edits: [{ file: migrationName(project, `view_${v.name}`), create: `alter view ${q(v.schema)}.${q(v.name)} set (security_invoker = true);\n` }],
        },
      });
    }
    return out;
  },
};

export const securityDefiner: Check = {
  id: "supabase/security-definer",
  title: "Exposed SECURITY DEFINER functions",
  run({ model, project }) {
    const out: Finding[] = [];
    for (const fn of model.sql.functions) {
      if (!fn.securityDefiner || fn.schema !== "public" || fn.returnsTrigger || fn.anonRevoked) continue;
      // role-check helpers used inside policies (is_admin(), has_role(uid, role)) only return true/false; Supabase documents this pattern
      if (fn.returnsBoolean && /^(is|has|can|check|verify|user_has|auth)_/i.test(fn.name) && fn.setsSearchPath) continue; // trigger functions cannot be called through the API
      const risky = !fn.setsSearchPath;
      out.push({
        id: makeId("supabase/security-definer", fn.name),
        checkId: "supabase/security-definer",
        title: `Function ${fn.name}() is SECURITY DEFINER and callable through the API`,
        severity: risky ? "high" : "medium", confidence: 0.6,
        locations: [{ file: fn.file, line: fn.line, snippet: `function ${fn.name} … security definer` }],
        what: `${fn.name}() runs with its creator's (admin) rights and lives in the public schema, so PostgREST exposes it as /rpc/${fn.name}.${risky ? " It also does not pin search_path." : ""}`,
        impact: "Unless the function body checks auth.uid() itself, any visitor can call it and perform the privileged action - and a missing search_path allows schema-shadowing attacks.",
        cwe: "CWE-269", subject: { fn: fn.name },
        agentRule: "SECURITY DEFINER functions must `set search_path = ''`, check auth.uid() inside, and have EXECUTE revoked from anon/public unless intended.",
        fix: {
          summary: `Revoke public execute on ${fn.name}() and pin search_path`,
          risk: "review",
          mayBreak: "Clients that call this function as anon will get permission errors; logged-in callers keep access.",
          edits: [{ file: migrationName(project, `fn_${fn.name}`), create: `-- Adjust the argument list if ${fn.name} takes parameters.\nrevoke execute on function ${q(fn.schema)}.${q(fn.name)} from public, anon;\nalter function ${q(fn.schema)}.${q(fn.name)} set search_path = '';\n` }],
          manualSteps: [`Confirm ${fn.name}() verifies auth.uid() inside before doing anything privileged.`],
        },
      });
    }
    return out;
  },
};

export const anonGrants: Check = {
  id: "supabase/anon-grants",
  title: "Broad grants to anon",
  run({ model }) {
    const out: Finding[] = [];
    for (const g of model.sql.grants) {
      if (!["anon", "public"].includes(g.role)) continue;
      const write = g.privileges.some((p) => /all|insert|update|delete|truncate/.test(p));
      if (!write) continue;
      const t = model.sql.tables.get(`${g.schema}.${g.table}`);
      if (t?.rlsEnabled) continue;
      const insertOnly = g.privileges.every((p) => p === "insert");
      out.push({
        id: makeId("supabase/anon-grants", g.file, g.table, g.privileges.join()),
        checkId: "supabase/anon-grants",
        title: `Write privileges granted to ${g.role} on ${g.table}`,
        // INSERT alone (telemetry, crash reports, contact forms) cannot read or change anyone's data
        severity: insertOnly ? "low" : "high", confidence: insertOnly ? 0.4 : 0.8,
        locations: [{ file: g.file, line: g.line, snippet: `grant ${g.privileges.join(", ")} on ${g.table} to ${g.role}` }],
        what: `Logged-out visitors are granted ${g.privileges.join(", ")} on ${g.table}${t && !t.rlsEnabled ? " and RLS is not enabled there" : ""}.`,
        impact: "Without RLS to filter rows, the grant lets anyone modify the table.",
        cwe: "CWE-732", subject: { table: g.table },
      });
    }
    return out;
  },
};

export const storageBuckets: Check = {
  id: "supabase/storage",
  title: "Storage buckets and policies",
  run({ model }) {
    const out: Finding[] = [];
    for (const b of model.sql.buckets) {
      if (!b.isPublic) continue;
      const sensitive = /(private|invoice|id|passport|document|doc|medical|receipt|kyc|contract|backup|export|resume|cv)/i.test(b.name);
      out.push({
        id: makeId("supabase/storage", "bucket", b.name),
        checkId: "supabase/storage",
        title: `Storage bucket "${b.name}" is public`,
        severity: sensitive ? "high" : "low", confidence: sensitive ? 0.7 : 0.4,
        locations: [{ file: b.file, line: b.line, snippet: `bucket ${b.name} public` }],
        what: "Every file in a public bucket is downloadable by anyone who knows or guesses its URL, and the bucket can often be listed.",
        impact: sensitive ? "The name suggests private documents; they would be readable by the internet." : "Fine for avatars or marketing images; not for user-private files.",
        cwe: "CWE-200", subject: { bucket: b.name },
      });
    }
    for (const p of model.sql.storagePolicies) {
      if (!p.permissive) continue;
      const open = isOpenExpr(p.using) || isOpenExpr(p.withCheck);
      const writes = p.command !== "select";
      const anon = p.roles.length === 0 || p.roles.includes("anon") || p.roles.includes("public");
      if (open && writes && anon) {
        out.push({
          id: makeId("supabase/storage", "policy", p.file, p.name),
          checkId: "supabase/storage",
          title: `Storage policy "${p.name}" lets anyone upload or change files`,
          severity: "critical", confidence: 0.9,
          locations: [{ file: p.file, line: p.line, snippet: `${p.name}: ${p.using ?? p.withCheck}` }],
          what: "The storage policy's condition is always true for logged-out visitors.",
          impact: "Anyone can upload arbitrary files (malware, illegal content, huge files) to your storage or overwrite existing ones, on your bill and under your domain.",
          cwe: "CWE-434",
        });
      }
    }
    return out;
  },
};

export const edgeFunctionJwt: Check = {
  id: "supabase/edge-jwt-off",
  title: "Edge functions with JWT verification disabled",
  run({ project, model }) {
    const out: Finding[] = [];
    const cfg = project.fileByPath.get("supabase/config.toml");
    if (!cfg) return out;
    const re = /\[functions\.([\w-]+)\][^\[]*?verify_jwt\s*=\s*false/gs;
    let m: RegExpExecArray | null;
    while ((m = re.exec(cfg.text))) {
      const name = m[1];
      const handler = model.handlers.find((h) => h.kind === "edge-function" && h.route?.endsWith("/" + name));
      if (handler?.hasAuth || handler?.verifiesWebhook) continue;
      // forms, unsubscribe links, cron/bot hooks and the like are public on purpose: the real risk there is abuse, not missing login
      const intentional = /(password|reset|verif|otp|magic|signup|sign-up|login|sign-in|code|contact|subscribe|unsubscribe|newsletter|waitlist|webhook|callback|health|cron|public|track|sitemap|feed|rss|bot|lead|inquiry|enquiry|feedback|form)/i.test(name);
      const sev = intentional || handler?.hasRateLimit || !handler ? (handler?.usesServiceRole ? "high" : "medium") : handler?.usesServiceRole ? "critical" : "high";
      out.push({
        id: makeId("supabase/edge-jwt-off", name),
        checkId: "supabase/edge-jwt-off",
        title: `Edge function "${name}" is public and does not check the caller`,
        severity: sev, confidence: intentional || !handler ? 0.5 : 0.75,
        locations: [{ file: "supabase/config.toml", snippet: `[functions.${name}] verify_jwt = false` }],
        what: `JWT verification is turned off for ${name}, and the function code doesn't authenticate the request itself.`,
        impact: "Anyone on the internet can invoke this function. If it uses the service role or sends emails/AI calls, that's free abuse of your account.",
        cwe: "CWE-306", subject: { fn: name },
        fix: {
          summary: `Turn JWT verification back on for ${name}`,
          risk: "review",
          mayBreak: "Callers must now send a valid Supabase user JWT (webhooks from third parties must verify their own signature instead).",
          edits: [{ file: "supabase/config.toml", find: m[0], replace: m[0].replace(/verify_jwt\s*=\s*false/, "verify_jwt = true") }],
        },
      });
    }
    return out;
  },
};


export const migrationOrder: Check = {
  id: "supabase/migration-unresolved",
  title: "Migration touches a table no earlier migration creates",
  run({ model }) {
    const out: Finding[] = [];
    const seen = new Set<string>();
    for (const u of model.sql.unresolved) {
      const k = `${u.file}:${u.table}`;
      if (seen.has(k)) continue;
      seen.add(k);
      out.push({
        id: makeId("supabase/migration-unresolved", u.file, u.table),
        checkId: "supabase/migration-unresolved",
        title: `Migration enables RLS on "${u.table}", which no earlier migration creates`,
        severity: "low",
        confidence: 0.5,
        locations: [{ file: u.file, line: u.line, snippet: `alter table ${u.table} enable row level security` }],
        what: `${u.file} enables RLS on public.${u.table}, but no earlier migration creates that table.`,
        impact: "On a fresh `supabase db push` this file fails and rolls back, so the RLS you meant to enable never happens. If the table was created by hand in the dashboard, it works only on that one project and a new environment starts with the table unprotected.",
        cwe: "CWE-862",
      });
    }
    return out;
  },
};

export const supabaseChecks: Check[] = [rlsMissing, policyOpen, policyMissingCheck, viewBypass, securityDefiner, anonGrants, storageBuckets, edgeFunctionJwt, migrationOrder];
