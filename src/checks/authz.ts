import type { Check, Finding, Fix, Edit, Project } from "../core/types.js";
import { makeId } from "../core/util.js";
import { bindsToUser } from "../model/sql.js";
import type { AppModel, DbCall, Handler } from "../model/appModel.js";

const PUBLIC_BY_DESIGN = /(available|availability|login|signin|sign-in|signup|sign-up|register|callback|health|status|ping|webhook|public|sitemap|robots|og\b|opengraph|auth\/|oauth|csrf|verify|confirm|reset|forgot|logout|subscribe|newsletter|contact|waitlist|unsubscribe)/i;
const WRITE_OPS = new Set(["insert", "update", "delete", "upsert"]);

function rlsCovers(model: AppModel, table: string, op: DbCall["op"]): boolean {
  const t = model.sql.tables.get(`public.${table}`);
  if (!t || !t.rlsEnabled) return false;
  const cmd = op === "other" ? "select" : op === "upsert" ? "insert" : op;
  return model.sql.policies.some(
    (p) => p.table === table && p.schema === "public" && p.permissive && (p.command === "all" || p.command === cmd) && (bindsToUser(p.using) || bindsToUser(p.withCheck)),
  );
}

function handlerLabel(h: Handler): string {
  if (h.kind === "server-action") return `server action ${h.name}()`;
  if (h.kind === "route") return `${h.method} ${h.route}`;
  if (h.kind === "pages-api") return `API route ${h.route}`;
  if (h.kind === "edge-function") return `edge function ${h.route}`;
  return h.name;
}

const SUPABASE_SERVER_CLIENT = /const\s+(\w+)\s*=\s*(?:await\s+)?(createClient|createServerClient|createRouteHandlerClient|createServerSupabaseClient)\s*\([^)]*\)\s*;?/;

function authGuardFix(model: AppModel, h: Handler, project: import("../core/types.js").Project): Fix | undefined {
  const file = project.fileByPath.get(h.file);
  if (!file) return undefined;
  if (!project.stack.backends.includes("supabase")) return undefined;
  const lines = file.text.split("\n");
  const start = h.startLine - 1;
  const window = lines.slice(start, start + 80).join("\n");
  const m = SUPABASE_SERVER_CLIENT.exec(window);
  if (!m) return undefined;
  // Don't treat service-role clients as a safe session client.
  if (/service|admin/i.test(m[0])) return undefined;
  const client = m[1];
  const isRoute = h.kind === "route" || h.kind === "pages-api";
  const denial = isRoute ? (h.kind === "route" ? 'return Response.json({ error: "Unauthorized" }, { status: 401 });' : 'return res.status(401).json({ error: "Unauthorized" });')
    : 'throw new Error("Unauthorized");';
  const guard = `${m[0]}\n  const { data: { user: __vsUser } } = await ${client}.auth.getUser();\n  if (!__vsUser) { ${denial} }`;
  return {
    summary: `Require a logged-in user in ${handlerLabel(h)}`,
    risk: "review",
    mayBreak: "Logged-out callers (including public pages or anonymous widgets that call this endpoint) will now get 401 / an error.",
    edits: [{ file: h.file, find: m[0], replace: guard }],
  };
}

function ownerFilterFix(model: AppModel, c: DbCall, project: import("../core/types.js").Project): Fix | undefined {
  const file = project.fileByPath.get(c.file);
  if (!file || !c.taintedFilterCols.length) return undefined;
  const t = model.sql.tables.get(`public.${c.target}`);
  const ownerCol = t?.ownerColumn && t.ownerColumn !== "id" ? t.ownerColumn : undefined;
  if (!ownerCol) return undefined;
  const lines = file.text.split("\n");
  const chunk = lines.slice(c.line - 1, c.line + 9).join("\n");
  const col = c.taintedFilterCols[0];
  const re = new RegExp(`\\.eq\\(\\s*["']${col}["']\\s*,\\s*[^)]+\\)`);
  const m = re.exec(chunk);
  if (!m) return undefined;
  // Need a trusted user variable in the surrounding function.
  const fnText = lines.slice(Math.max(0, c.line - 60), c.line).join("\n");
  let userExpr: string | undefined;
  if (/__vsUser/.test(fnText)) userExpr = "__vsUser.id";
  else if (/const\s*\{\s*data\s*:\s*\{\s*user\s*\}\s*\}/.test(fnText)) userExpr = "user.id";
  else if (/const\s+user\s*=/.test(fnText)) userExpr = "user.id";
  if (!userExpr) return undefined;
  return {
    summary: `Only match ${c.target} rows owned by the current user (${ownerCol})`,
    risk: "risky",
    mayBreak: "Records the caller does not own will no longer be found (that is the point). Admin screens that edited other users' rows need a separate, role-checked path.",
    edits: [{ file: c.file, find: m[0], replace: `${m[0]}.eq("${ownerCol}", ${userExpr})` }],
  };
}

function commentAbove(project: Project, h: Handler): string {
  const f = project.files.find((x) => x.path === h.file);
  if (!f || !h.startLine) return "";
  const lines = f.text.split("\n").slice(Math.max(0, h.startLine - 5), h.startLine);
  return lines.filter((l) => /^\s*(\/\/|\/\*|\*|#)/.test(l)).join(" ");
}
export const missingAuth: Check = {
  id: "authz/missing-auth",
  title: "Endpoints that never check who is calling",
  run({ model, project }) {
    const out: Finding[] = [];
    for (const h of model.handlers) {
      if (h.inferred) continue;
      if (h.hasAuth || h.authViaMiddleware) continue;
      if (h.method === "OPTIONS" || h.method === "HEAD") continue;
      const writes = h.dbCalls.filter((c) => WRITE_OPS.has(c.op) && !rlsCovers(model, c.target, c.op));
      const reads = h.dbCalls.filter((c) => c.op === "select" && !rlsCovers(model, c.target, c.op));
      const svc = h.dbCalls.some((c) => c.serviceRole);
      const llm = h.llmCalls.length > 0;
      const rpc = h.dbCalls.some((c) => c.kind === "rpc");
      const hasPower = writes.length > 0 || svc || llm || rpc || (reads.length > 0 && h.method !== "GET");
      const readOnlyGet = !writes.length && !svc && !llm && reads.length > 0;
      if (!hasPower && !readOnlyGet) continue;
      if (PUBLIC_BY_DESIGN.test(h.route ?? h.file) && !svc && !writes.length) continue;
      // pre-login endpoints (login, nonce/challenge, signup, callback) cannot require a session by definition
      if (/\/(login|signin|sign-in|nonce|challenge|register|signup|sign-up|csrf)(\/|$|\b)/i.test(h.route ?? h.file) && !svc) continue;
      // verification-code / password-reset / unsubscribe / OTP endpoints are called by people who cannot be logged in yet
      if (/(^|[\/_-])(send-)?(verification|verify|otp|password-?reset|reset-?password|forgot|unsubscribe|magic-?link|confirm-?email|resend)[\w-]*(\/|$)/i.test(h.route ?? h.file)) continue;
      if (h.isWebhookLike) continue; // covered by webhook/unverified
      // the author said so, and the handler holds no write/service-role/AI power
      if (!writes.length && !svc && !llm && /\b(public|no auth|unauthenticated|anonymous)\b/i.test(commentAbove(project, h))) continue;
      if (h.kind === "edge-function" && h.verifiesWebhook) continue;

      // a service-role job that reads nothing from the request (cron-style refresh) can be triggered by anyone but not steered: abuse, not data theft
      const severity: Finding["severity"] = svc && !h.readsBody && !llm ? "medium" : svc ? "critical" : llm && !writes.length && h.hasRateLimit ? "medium" : writes.length || llm ? "high" : "medium";
      const power = [svc ? "uses the service-role key (bypasses all database rules)" : "", writes.length ? `writes to ${[...new Set(writes.map((w) => w.target))].join(", ")}` : "", llm ? "calls a paid AI API" : "", readOnlyGet && !svc ? `reads from ${[...new Set(reads.map((r) => r.target))].join(", ")}` : ""].filter(Boolean).join("; ");
      const kindNote = h.kind === "server-action" ? "Server actions are public HTTP endpoints - anyone can call them directly, regardless of which page shows the button." : "";
      out.push({
        id: makeId("authz/missing-auth", h.file, h.name, h.route),
        checkId: "authz/missing-auth",
        title: `${handlerLabel(h)} never checks who is calling`,
        severity, confidence: readOnlyGet && !svc ? 0.45 : svc || writes.length ? 0.8 : 0.65,
        locations: [{ file: h.file, line: h.line, snippet: handlerLabel(h) }],
        what: `${handlerLabel(h)} ${power}, but nothing in it (or in your middleware) verifies the caller is a logged-in user.${kindNote ? " " + kindNote : ""}`,
        impact: svc
          ? "Because it uses the service-role key, anyone on the internet can make your server read or change any data, with every access rule switched off."
          : llm ? "Anyone can use your server to run AI requests on your account - a cost-abuse hole that can drain your credits overnight."
            : "Anyone - logged in or not - can call this directly (curl, a script) and read or change data through it.",
        why: "UI-level 'if (!user) redirect' checks protect the page, not the endpoint behind it; assistants often add the check only in the component.",
        cwe: "CWE-306",
        subject: { file: h.file, handler: h.name, route: h.route ?? "" },
        agentRule: "Every API route, server action and edge function must verify the session (e.g. supabase.auth.getUser()) and return 401 before doing any work. Page-level checks are not enough.",
        fix: authGuardFix(model, h, project) ?? {
          summary: `Manual: add an auth check at the top of ${handlerLabel(h)}`,
          risk: "review",
          mayBreak: "Logged-out callers will be rejected.",
          edits: [],
          manualSteps: ["Resolve the user first (e.g. `const { data: { user } } = await supabase.auth.getUser()`), return 401 if there is none, and use user.id for every query."],
        },
      });
    }
    return out;
  },
};

const CAPABILITY_COL = /(token|secret|code|hash|nonce|signature|slug|share_?id|invite|magic|otp)/i;
export const idor: Check = {
  id: "authz/idor",
  title: "Record IDs taken from the request without an ownership check",
  run({ model, project }) {
    const out: Finding[] = [];
    for (const h of model.handlers) {
      if (h.inferred) continue;
      // a signature-verified webhook is called by the provider, not by a user choosing someone else's id
      if (h.verifiesWebhook) continue;
      // an admin/worker-gated back-office route is meant to act on anyone's record
      if (h.hasAuth && /admin|worker|operator|staff|internal/i.test(h.authEvidence ?? "")) continue;
      // verifyAdmin()/requireAdmin()/assertStaff() anywhere in the handler, or a /admin/ route, is a back-office gate
      if (/\b(?:verify|require|assert|ensure|check)[_A-Z]?\w*(?:Admin|Staff|Operator|Superuser|Moderator)\w*\s*\(/.test(h.text) || /(^|\/)admin(\/|$)/i.test(h.route ?? "")) continue;
      // multi-tenant handler that also scopes by project/org/tenant: the row id is only reachable inside the caller's own tenant
      const tenantEq = /\.eq\(\s*['"`](?:project_id|org_id|organization_id|tenant_id|workspace_id|team_id)['"`]/;
      // tenant scoping counts only when it is part of the very statement being flagged (a scoped query elsewhere in a big handler says nothing about this one)
      const tenantScoped = (c: DbCall) => { const t = project.fileByPath.get(c.file)?.text; if (!t) return false; const lines = t.split("\n"); let a = c.line - 1, b = c.line - 1; while (a > 0 && !/[;{}]\s*$/.test(lines[a - 1] ?? ";") && c.line - a < 8) a--; while (b < lines.length - 1 && !/;\s*$/.test(lines[b]) && b - c.line < 8) b++; return tenantEq.test(lines.slice(a, b + 1).join("\n")); };
      for (const c of h.dbCalls) {
        if (c.kind !== "table" || !c.taintedFilterCols.length || c.ownerScoped) continue;
        if (c.op === "other") continue;
        // lookups by a secret the caller must already hold (unsubscribe_token, reset code, invite link) are authorization by possession
        if (c.taintedFilterCols.every((col) => CAPABILITY_COL.test(col))) continue;
        // reading a shared catalog (plans, products, categories): the table has no owner column, so there is no one else's row to reach
        if (c.op === "select") { const t = model.sql.tables.get(`public.${c.target}`); if (t && !t.ownerColumn) continue; }
        if (!c.serviceRole && rlsCovers(model, c.target, c.op)) continue;
        // an admin/back-office function that tests the caller's role before acting on someone else's record is doing authorization, just not per-row ownership
        const roleGated = /\b(callerRole|isAdmin|is_admin|requireAdmin|assertAdmin|hasRole|has_role|roleLevel|callerOrg|org_id|orgId)\b/.test(h.text);
        const sensitive = c.op !== "select";
        const severity: Finding["severity"] = roleGated ? "medium" : c.serviceRole ? (sensitive ? "critical" : "high") : sensitive ? "high" : "medium";
        const unauth = !h.hasAuth && !h.authViaMiddleware;
        out.push({
          id: makeId("authz/idor", c.file, c.line, c.target, c.op),
          checkId: "authz/idor",
          title: `${c.op} on ${c.target} uses an ID from the request without checking ownership`,
          severity, confidence: roleGated || tenantScoped(c) ? 0.35 : c.serviceRole ? 0.75 : 0.5,
          locations: [{ file: c.file, line: c.line, snippet: `${c.target}.${c.op} where ${c.taintedFilterCols.join(", ")} comes from the request` }],
          what: `In ${handlerLabel(h)}, the row to ${c.op} is chosen by ${c.taintedFilterCols.join(", ")} supplied by the caller, and the query is not also restricted to rows owned by the current user.${c.serviceRole ? " It uses the service-role key, so no database rule will step in." : " If Row Level Security does not cover this table, nothing will."}${unauth ? " The endpoint also has no login check." : ""}`,
          impact: "A user can change the ID in the request to someone else's and read, edit or delete their data (an 'IDOR' / broken object-level authorization bug - the most common real-world API flaw).",
          why: "Assistants write the 'happy path' query by ID and forget the ownership condition, especially after switching to the service role.",
          cwe: "CWE-639",
          subject: { table: c.target, op: c.op, file: c.file, line: String(c.line) },
          agentRule: "Whenever a query uses an ID from the request, also filter by the owner (`.eq('user_id', user.id)`) or rely on RLS with a user-scoped client. Never trust IDs from the client.",
          fix: ownerFilterFix(model, c, project) ?? {
            summary: `Manual: scope the ${c.op} on ${c.target} to the current user`,
            risk: "risky", mayBreak: "Rows not owned by the caller will no longer match.",
            edits: [],
            manualSteps: [`Add a condition tying the row to the authenticated user's id (e.g. .eq("user_id", user.id)) or query with a user-scoped client so RLS applies.`],
          },
        });
      }
    }
    return out;
  },
};

export const massAssignment: Check = {
  id: "authz/mass-assignment",
  title: "Request body written straight to the database",
  run({ model }) {
    const out: Finding[] = [];
    for (const h of model.handlers) {
      if (h.inferred) continue;
      for (const c of h.dbCalls) {
        if (!c.bodyPassthrough) continue;
        if (!c.serviceRole && rlsCovers(model, c.target, c.op) && model.sql.tables.get(`public.${c.target}`)?.rlsEnabled) {
          // still risky for privileged columns, but lower
        }
        const t = model.sql.tables.get(`public.${c.target}`);
        const privCols = t?.columns.filter((x) => /^(role|is_admin|admin|is_staff|plan|credits|balance|verified|is_verified|permissions|tier|stripe_customer_id|subscription_status|banned)$/i.test(x.name)).map((x) => x.name) ?? [];
        out.push({
          id: makeId("authz/mass-assignment", c.file, c.line),
          checkId: "authz/mass-assignment",
          title: `${c.target}.${c.op} receives the whole request body`,
          severity: privCols.length || c.serviceRole ? "high" : "medium", confidence: 0.7,
          locations: [{ file: c.file, line: c.line, snippet: `${c.target}.${c.op}(body)` }],
          what: `${handlerLabel(h)} passes everything the caller sent into ${c.target}.${c.op}() instead of picking specific fields.${privCols.length ? ` The table has sensitive columns (${privCols.join(", ")}).` : ""}`,
          impact: "Callers can add extra fields - for example `{\"role\":\"admin\"}`, `{\"credits\":999999}` or someone else's `user_id` - and the database will accept them (mass assignment).",
          cwe: "CWE-915", subject: { table: c.target },
          agentRule: "Never pass request bodies directly to insert/update. Validate with a schema (zod) and select the allowed fields explicitly.",
          fix: {
            summary: "Manual: whitelist the fields you accept",
            risk: "review", mayBreak: "Clients that sent extra fields will have them ignored.",
            edits: [],
            manualSteps: ["Parse the body with a zod schema listing only the allowed fields, and pass the parsed object to the query. Set user_id from the session, never from the body."],
          },
        });
      }
    }
    return out;
  },
};

export const jwtTrust: Check = {
  id: "authz/jwt-decode-trust",
  title: "JWTs decoded without verifying the signature",
  run({ project, model }) {
    const out: Finding[] = [];
    for (const f of project.files) {
      if (!/\.(ts|tsx|js|jsx|mjs)$/.test(f.ext)) continue;
      if (/^\s*["']use client["']/.test(f.text.slice(0, 200))) continue;
      if (!/(^|\/)(app|pages|api|server|routes|functions|actions|lib|middleware)/.test(f.path)) continue;
      const rxs = [/\b(jwtDecode|jwt_decode|jwt\.decode|decodeJwt)\s*(?:<[^>]*>)?\s*\(/g, /atob\(\s*[\w.]+\.split\(["']\.["']\)\[1\]\s*\)/g];
      let m: RegExpExecArray | null = null;
      for (const rx of rxs) {
        let c: RegExpExecArray | null;
        while ((c = rx.exec(f.text))) {
          const ls = f.text.lastIndexOf("\n", c.index) + 1;
          if (/^\s*(\*|\/\/|\/\*|#)/.test(f.text.slice(ls, c.index + 1))) continue; // mentioned in a comment
          const tail = f.text.slice(c.index, c.index + 160);
          // reading only exp/iat/nbf from a token this service minted itself is not an identity decision
          if (/\)\s*\.\s*(exp|iat|nbf)\b/.test(tail) || /\)\s*\??\.?\s*\{?\s*(exp|iat|nbf)\b/.test(tail)) continue;
          m = c; break;
        }
        if (m) break;
      }
      if (!m) continue;
      if (/jwt\.verify|jwtVerify|verifyIdToken|auth\.getUser|getClaims/.test(f.text)) continue;
      const line = f.text.slice(0, m.index).split("\n").length;
      out.push({
        id: makeId("authz/jwt-decode-trust", f.path, line),
        checkId: "authz/jwt-decode-trust",
        title: "Token is decoded but never verified",
        severity: "high", confidence: 0.6,
        locations: [{ file: f.path, line, snippet: m[0] }],
        what: "decode() only reads a token's contents; it does not check the signature. Anyone can forge a token claiming to be any user or admin.",
        impact: "Full authentication bypass: an attacker crafts a token with another user's id or role and the server believes it.",
        cwe: "CWE-347", subject: { file: f.path },
        agentRule: "On the server always verify tokens (jwt.verify / supabase.auth.getUser). Decoding is for display only.",
      });
    }
    return out;
  },
};

export const authzChecks: Check[] = [missingAuth, idor, massAssignment, jwtTrust];
export type { Edit };
