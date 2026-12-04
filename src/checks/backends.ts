import ts from "typescript";
import type { Check, Finding, Severity } from "../core/types.js";
import { makeId } from "../core/util.js";
import { isClientFile, lineOf } from "../core/project.js";

const isTest = (p: string) => /(^|\/)(test|tests|__tests__|fixtures?|mocks?|examples?|docs?)\//i.test(p);
const SENSITIVE = /(user|profile|account|order|payment|invoice|subscription|customer|token|session|secret|message|chat|email|address|phone|patient|booking|wallet|transaction|member|private|document|file|note)/i;

export const appwriteChecks: Check = {
  id: "appwrite/permissions",
  title: "Appwrite: API keys in client code and world-writable collections/buckets",
  run({ project }) {
    const out: Finding[] = [];
    const push = (key: string, f: Omit<Finding, "id" | "checkId">) => out.push({ ...f, id: makeId("appwrite/permissions", key), checkId: "appwrite/permissions" });
    const uses = "appwrite" in project.stack.deps || "node-appwrite" in project.stack.deps || project.fileByPath.has("appwrite.json");
    if (!uses) return out;
    for (const f of project.files) {
      if (isTest(f.path) || !/\.(ts|tsx|js|jsx|mjs|vue|svelte)$/.test(f.path)) continue;
      const key = /\.setKey\(\s*(["'`][^"'`]{16,}["'`]|process\.env\.[A-Z_]+|import\.meta\.env\.[A-Z_]+)/.exec(f.text);
      const client = isClientFile(project, f);
      if (key && client) push(`${f.path}:setKey`, { title: "Appwrite server API key is used in browser code", severity: "critical", confidence: 0.85, locations: [{ file: f.path, line: lineOf(f.text, key.index), snippet: ".setKey(…)" }], what: "client.setKey() takes a server API key with the scopes you gave it; it must never run in the browser.", impact: "Anyone can extract the key from your bundle and read, write or delete everything the key's scopes allow.", why: "Server and web SDK examples look almost the same, so the server snippet gets pasted into the frontend.", cwe: "CWE-798", agentRule: "Never call setKey() or import node-appwrite in client code; use the web SDK with user sessions." });
      else if (key && /["'`][^"'`]{16,}["'`]/.test(key[1])) push(`${f.path}:setKeyLit`, { title: "Appwrite API key is hard-coded", severity: "critical", confidence: 0.8, locations: [{ file: f.path, line: lineOf(f.text, key.index), snippet: ".setKey(\"…\")" }], what: "An API key literal is written in source.", impact: "Anyone with the code can act as that key.", cwe: "CWE-798" });
      if (client && /from\s+["']node-appwrite["']|require\(["']node-appwrite["']\)/.test(f.text)) push(`${f.path}:nodesdk`, { title: "Server SDK (node-appwrite) imported in browser code", severity: "high", confidence: 0.7, locations: [{ file: f.path, line: lineOf(f.text, f.text.search(/node-appwrite/)) }], what: "node-appwrite is the privileged server SDK.", impact: "It invites shipping an API key to the client.", cwe: "CWE-200" });
    }
    const cfg = project.fileByPath.get("appwrite.json");
    if (cfg) {
      let j: any; try { j = JSON.parse(cfg.text); } catch { return out; }
      const check = (kind: string, name: string, perms: string[]) => {
        const any = (op: string) => perms.some((p) => new RegExp(`^${op}\\(\\s*\\\\?["']any\\\\?["']\\s*\\)$`).test(p.replace(/\s/g, "")) || p.replace(/\s/g, "") === `${op}("any")` || new RegExp(`^${op}\\(["']?any["']?\\)$`).test(p.replace(/\s/g, "")));
        const writes = ["create", "update", "delete", "write"].filter(any);
        const idx = cfg.text.indexOf(`"${name}"`);
        if (writes.length) push(`${kind}:${name}:write`, { title: `Appwrite ${kind} "${name}" lets anyone ${writes.join("/")}`, severity: "critical", confidence: 0.9, locations: [{ file: "appwrite.json", line: lineOf(cfg.text, Math.max(0, idx)), snippet: `${writes[0]}("any")` }], what: `Permissions include ${writes.map((w) => `${w}("any")`).join(", ")}, so unauthenticated visitors can modify this ${kind}.`, impact: "Anyone on the internet can insert, change or delete data without logging in.", cwe: "CWE-862", agentRule: "Never grant any() write permissions; use users() or user(id) roles with document security." });
        else if (any("read")) push(`${kind}:${name}:read`, { title: `Appwrite ${kind} "${name}" is readable by anyone`, severity: SENSITIVE.test(name) ? "high" : "info", confidence: 0.8, locations: [{ file: "appwrite.json", line: lineOf(cfg.text, Math.max(0, idx)), snippet: 'read("any")' }], what: 'read("any") makes every document in it public.', impact: SENSITIVE.test(name) ? `"${name}" looks like it holds private data.` : "Fine for intentionally public data.", cwe: "CWE-862" });
      };
      for (const c of j.collections ?? []) check("collection", c.name ?? c.$id ?? "?", c.$permissions ?? c.permissions ?? []);
      for (const b of j.buckets ?? []) check("bucket", b.name ?? b.$id ?? "?", b.$permissions ?? b.permissions ?? []);
    }
    return out;
  },
};

const RULES = ["listRule", "viewRule", "createRule", "updateRule", "deleteRule"] as const;
export const pocketbaseChecks: Check = {
  id: "pocketbase/rules",
  title: "PocketBase: public collection rules and admin credentials in client code",
  run({ project }) {
    const out: Finding[] = [];
    const push = (key: string, f: Omit<Finding, "id" | "checkId">) => out.push({ ...f, id: makeId("pocketbase/rules", key), checkId: "pocketbase/rules" });
    const uses = "pocketbase" in project.stack.deps || project.files.some((f) => /^pb_(migrations|schema)/.test(f.path));
    if (!uses) return out;
    const sev = (rule: string, name: string): { s: Severity; msg: string } | undefined => {
      const w = rule === "updateRule" || rule === "deleteRule";
      return { s: w ? "critical" : rule === "createRule" ? "medium" : SENSITIVE.test(name) ? "high" : "info", msg: w ? "anyone, including anonymous visitors, can " + (rule === "updateRule" ? "modify" : "delete") + " every record" : rule === "createRule" ? "anyone can create records" : "anyone can read every record" };
    };
    const handle = (file: string, text: string, name: string, rule: string, value: string | null, idx: number) => {
      const v = value?.trim();
      if (v === "") { const x = sev(rule, name)!; push(`${file}:${name}:${rule}`, { title: `PocketBase collection "${name}" has a public ${rule}`, severity: x.s, confidence: 0.9, locations: [{ file, line: lineOf(text, idx), snippet: `${rule}: ""` }], what: `An empty string means "no restriction": ${x.msg}.`, impact: x.s === "info" ? "Fine for intentionally public data." : "Direct unauthenticated access to your data through the REST API.", cwe: "CWE-862", agentRule: "PocketBase rules: null = admin only. Never use \"\" except for deliberately public reads." }); }
      else if ((rule === "updateRule" || rule === "deleteRule" || rule === "viewRule" || rule === "listRule") && v && /^@request\.auth\.id\s*(!=|!==)\s*["']{2}$/.test(v) && SENSITIVE.test(name))
        push(`${file}:${name}:${rule}:anyauth`, { title: `PocketBase "${name}" ${rule} only requires being logged in`, severity: rule === "updateRule" || rule === "deleteRule" ? "high" : "medium", confidence: 0.75, locations: [{ file, line: lineOf(text, idx), snippet: `${rule}: ${v}` }], what: "Any signed-in user passes this rule; it does not compare the record owner with the caller.", impact: "Any user can read/modify/delete other users' records (IDOR).", cwe: "CWE-639", agentRule: "Rules should compare ownership, e.g. @request.auth.id = user." });
    };
    for (const f of project.files) {
      if (isTest(f.path)) continue;
      if (/(^|\/)pb_schema\.json$/.test(f.path) || /^pb_migrations\//.test(f.path) && f.ext === ".json") {
        let j: any; try { j = JSON.parse(f.text); } catch { continue; }
        for (const c of Array.isArray(j) ? j : j.collections ?? []) for (const r of RULES) if (r in c) handle(f.path, f.text, c.name ?? "?", r, c[r], Math.max(0, f.text.indexOf(`"${r}"`)));
      } else if (/^pb_migrations\/.+\.(js|ts)$/.test(f.path)) {
        const nameM = /name\s*[:=]\s*["']([^"']+)["']/.exec(f.text)?.[1] ?? f.path;
        for (const m of f.text.matchAll(/\b(listRule|viewRule|createRule|updateRule|deleteRule)["']?\s*[:=]\s*(?:(""|'')|(["'`])([^"'`]*)\3|null)/g)) {
          if (m[2] !== undefined) handle(f.path, f.text, nameM, m[1], "", m.index ?? 0);
          else if (m[4] !== undefined) handle(f.path, f.text, nameM, m[1], m[4], m.index ?? 0);
        }
      }
      if (/\.(ts|tsx|js|jsx|mjs|vue|svelte)$/.test(f.path) && isClientFile(project, f)) {
        const a = /(admins|collection\(\s*["']_superusers["']\s*\))\s*\.\s*authWithPassword\(\s*["'`][^"'`]+["'`]\s*,\s*["'`][^"'`]+["'`]/.exec(f.text);
        if (a) push(`${f.path}:admin`, { title: "PocketBase admin credentials are in browser code", severity: "critical", confidence: 0.9, locations: [{ file: f.path, line: lineOf(f.text, a.index), snippet: "authWithPassword(\"…\", \"…\")" }], what: "The client authenticates as an admin/superuser with literal credentials.", impact: "Anyone can read the credentials in your bundle and take over the whole PocketBase instance.", cwe: "CWE-798" });
      }
    }
    return out;
  },
};

function names(n: ts.Node, out: Set<string> = new Set()) { if (ts.isIdentifier(n)) out.add(n.text); ts.forEachChild(n, (c) => names(c, out)); return out; }

export const convexChecks: Check = {
  id: "convex/auth",
  title: "Convex: public queries/mutations/actions that never check who is calling",
  run({ project }) {
    const out: Finding[] = [];
    if (!("convex" in project.stack.deps) && !project.files.some((f) => /^convex\//.test(f.path))) return out;
    for (const f of project.files) {
      if (!/^convex\/.+\.(ts|js)$/.test(f.path) || /_generated\//.test(f.path) || /^convex\/(auth|schema)\.(ts|js)$/.test(f.path) && false) continue;
      let sf: ts.SourceFile; try { sf = ts.createSourceFile(f.path, f.text, ts.ScriptTarget.Latest, true); } catch { continue; }
      const visit = (n: ts.Node) => {
        if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer && ts.isCallExpression(n.initializer) && ts.isIdentifier(n.initializer.expression) && /^(query|mutation|action|httpAction)$/.test(n.initializer.expression.text)) {
          const kind = n.initializer.expression.text;
          const arg = n.initializer.arguments[0];
          const body = arg ? arg.getText(sf) : "";
          const authed = /(getUserIdentity|getAuthUserId|auth\.getUserId|ctx\.auth|getAuthSessionId|requireUser|requireAuth|withAuth|customQuery|customMutation|authedQuery|authedMutation|checkAuth|getCurrentUser|getUser\b)/i.test(body);
          const line = sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1;
          const nm = n.name.text;
          const writes = /ctx\.db\.(insert|patch|replace|delete)|ctx\.runMutation|ctx\.scheduler|fetch\(/.test(body);
          const impersonates = /userId\s*:\s*v\.(id\("users"\)|string\(\))/.test(body) && /args\.userId/.test(body) && !authed;
          const push = (key: string, f: Omit<Finding, "id" | "checkId">) => out.push({ ...f, id: makeId("convex/auth", f.locations[0].file, nm, key), checkId: "convex/auth" });
          if (!authed && kind !== "httpAction") push("noauth", { title: `Convex ${kind} "${nm}" is public and never checks who is calling`, severity: kind === "query" ? (/\.collect\(\)|\.take\(|\.first\(/.test(body) ? "medium" : "low") : "high", confidence: kind === "query" ? 0.45 : 0.7, locations: [{ file: f.path, line, snippet: `export const ${nm} = ${kind}(…)` }], what: `Public Convex functions can be called by anyone who knows the deployment URL; this ${kind} has no ctx.auth check.${writes ? " It writes data." : ""}`, impact: kind === "query" ? "Anyone can read what this query returns." : "Anyone can run this operation with arbitrary arguments, without logging in.", why: "Convex functions are public by default; the generated example code usually omits auth.", cwe: "CWE-862", agentRule: "Every public Convex function must call ctx.auth.getUserIdentity() and scope data by identity; use internalMutation for server-only logic." });
          if (impersonates) push("impersonate", { title: `Convex ${kind} "${nm}" trusts a userId sent by the client`, severity: "high", confidence: 0.75, locations: [{ file: f.path, line, snippet: "args.userId" }], what: "The caller supplies the user id as an argument and the function uses it as the owner.", impact: "Any visitor can act as any user by passing their id.", cwe: "CWE-639", agentRule: "Derive the user from ctx.auth, never from arguments." });
          if (kind === "httpAction" && !/(authorization|getUserIdentity|signature|verify|timingSafeEqual|secret)/i.test(body)) push("http", { title: `Convex httpAction "${nm}" has no authentication or signature check`, severity: "medium", confidence: 0.5, locations: [{ file: f.path, line, snippet: `${nm} = httpAction(…)` }], what: "HTTP actions are public endpoints.", impact: "Anyone can call it.", cwe: "CWE-306" });
        }
        ts.forEachChild(n, visit);
      };
      visit(sf);
      void names;
    }
    return out;
  },
};

export const backendChecks: Check[] = [appwriteChecks, pocketbaseChecks, convexChecks];
