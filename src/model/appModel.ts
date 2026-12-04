import ts from "typescript";
import type { Project, SourceFile } from "../core/types.js";
import { isClientFile } from "../core/project.js";
import { parseSql, type SqlModel } from "./sql.js";

export type HandlerKind = "route" | "pages-api" | "server-action" | "express" | "edge-function";

export interface DbCall {
  file: string;
  line: number;
  kind: "table" | "rpc" | "storage";
  target: string;
  op: "select" | "insert" | "update" | "delete" | "upsert" | "other";
  clientRoot: string;
  serviceRole: boolean;
  /** columns used in eq/match/filter */
  filterCols: string[];
  /** filter on an owner-ish column with a trusted (non-request) value */
  ownerScoped: boolean;
  /** a request-controlled value is used as a filter value */
  taintedFilterCols: string[];
  /** whole request body passed to insert/update/upsert */
  bodyPassthrough: boolean;
  isClient: boolean;
  handler?: Handler;
}

export interface Sink {
  kind: "redirect" | "ssrf" | "path" | "exec" | "html" | "eval" | "raw-sql" | "log-secret" | "client-price" | "nosql" | "xxe" | "html-reflect";
  file: string;
  line: number;
  tainted: boolean;
  snippet: string;
}

export interface LlmCall {
  file: string;
  line: number;
  vendor: string;
  taintedPrompt: boolean;
  hasMaxTokens: boolean;
}

export interface Handler {
  kind: HandlerKind;
  /** found by the (req, res) parameter heuristic, not by a recognised route registration: auth/rate-limit placement is unknown */
  inferred?: boolean;
  file: string;
  line: number;
  name: string;
  route?: string;
  method?: string;
  hasAuth: boolean;
  authEvidence?: string;
  authViaMiddleware: boolean;
  usesServiceRole: boolean;
  dbCalls: DbCall[];
  sinks: Sink[];
  llmCalls: LlmCall[];
  hasRateLimit: boolean;
  verifiesWebhook: boolean;
  isWebhookLike: boolean;
  readsBody: boolean;
  checksOrigin: boolean;
  startLine: number;
  /** Handler source text (for pattern checks). */
  text: string;
}

export interface ClientCreation {
  file: string;
  line: number;
  library: string;
  varName?: string;
  keyEnv?: string;
  keyLiteral?: boolean;
  serviceRole: boolean;
  isClient: boolean;
}

export interface EnvUse {
  file: string;
  line: number;
  name: string;
  isClient: boolean;
  viaImportMeta: boolean;
}

export interface MiddlewareInfo {
  file: string;
  hasAuth: boolean;
  hasRateLimit?: boolean;
  matchers: RegExp[] | "all";
}

export interface AppModel {
  sql: SqlModel;
  handlers: Handler[];
  dbCalls: DbCall[];
  clients: ClientCreation[];
  envUses: EnvUse[];
  sinks: Sink[];
  llmCalls: LlmCall[];
  middleware?: MiddlewareInfo;
  parseFailures: string[];
}

export const AUTH_RE =
  /\b(getUser|getSession|getServerSession|getToken|currentUser|requireAuth|requireUser|requireSession|requireAdmin|withAuth|authenticate\w*|isAuthenticated|verifyToken|verifyIdToken|verifyJwt|jwtVerify|jwt\.verify|validateRequest|getAuth|checkAuth|ensureAuth|assertAuth|authorize\w*|protect\w*|getKindeServerSession|getIronSession|unstable_getServerSession|lucia|validateSession|verifyAuth|isLoggedIn|ensureLoggedIn|requireLogin|(?:require|assert|ensure|enforce)\w*(?:Access|Auth|User|Session|Role|Admin|Permission|Login|Member|Owner|Workspace|Tenant|Org|Team)\w*|with\w*(?:Auth|Session|Role|Permission)\w*|getCurrent\w*(?:User|Session|Member)\w*|getAuth\w*|currentMember|getUserFromRe\w+)\b|\bauth\s*\(\s*\)|headers[^;\n]{0,60}authorization|x-api-key|CRON_SECRET|x-cron-secret/i;

const OWNER_COL = /^(user_id|owner_id|created_by|author_id|profile_id|account_id|uid|userid|owner|member_id|customer_id|workspace_id|org_id|organization_id|organisation_id|tenant_id|team_id|company_id|id)$/i;
const TRUSTED_VALUE = /\b(user|session|auth|claims|token|principal|me|viewer|currentUser|ctx\.user|userId|uid|workspaceId|workspace_id|orgId|organizationId|organisationId|tenantId|teamId|companyId)\b[\w.?!\[\]'"]*/i;
const AUTH_CALL_INIT = /\b(constructEvent|constructEventAsync|verifyWebhook|getUser|getSession|getServerSession|getToken|currentUser|jwt\.verify|jwtVerify|verifyIdToken|verifyToken|validateRequest|getKindeServerSession|getAuth|getIronSession|requireUser|requireAuth|requireSession)\b|\bauth\s*\(/;

function hasInlineUseServer(fn: ts.FunctionDeclaration | ts.ArrowFunction | ts.FunctionExpression): boolean {
  const body = fn.body;
  if (!body || !ts.isBlock(body) || body.statements.length === 0) return false;
  const st = body.statements[0];
  return ts.isExpressionStatement(st) && ts.isStringLiteral(st.expression) && st.expression.text === "use server";
}

function posToLine(sf: ts.SourceFile, node: ts.Node): number {
  return sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1;
}

function scriptKind(ext: string): ts.ScriptKind {
  switch (ext) {
    case ".tsx": return ts.ScriptKind.TSX;
    case ".jsx": return ts.ScriptKind.JSX;
    case ".js": case ".mjs": case ".cjs": return ts.ScriptKind.JS;
    default: return ts.ScriptKind.TS;
  }
}

function decodeJwtRole(jwt: string): string | undefined {
  const parts = jwt.split(".");
  if (parts.length !== 3) return undefined;
  try {
    const payload = JSON.parse(Buffer.from(parts[1].replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf8"));
    return typeof payload.role === "string" ? payload.role : undefined;
  } catch { return undefined; }
}

const CODE_EXT = new Set([".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"]);

function routeFromPath(file: string): { route?: string; kind?: HandlerKind } {
  let m = /(?:^|\/)app\/(.*)route\.(?:ts|js|tsx|jsx)$/.exec(file);
  if (m) {
    const segs = m[1].split("/").filter(Boolean).filter((s) => !/^\(.*\)$/.test(s) && !s.startsWith("@"));
    return { route: "/" + segs.join("/"), kind: "route" };
  }
  m = /(?:^|\/)pages\/api\/(.*)\.(?:ts|js|tsx|jsx)$/.exec(file);
  if (m) return { route: "/api/" + m[1].replace(/\/index$/, ""), kind: "pages-api" };
  m = /(?:^|\/)supabase\/functions\/([^/]+)\/index\.(?:ts|js)$/.exec(file);
  if (m) return { route: "/functions/v1/" + m[1], kind: "edge-function" };
  return {};
}

function bindingNames(name: ts.BindingName, out: string[] = []): string[] {
  if (ts.isIdentifier(name)) out.push(name.text);
  else for (const el of name.elements) if (ts.isBindingElement(el)) bindingNames(el.name, out);
  return out;
}

function refsAny(node: ts.Node, names: Set<string>): boolean {
  if (names.size === 0) return false;
  let hit = false;
  const visit = (n: ts.Node) => {
    if (hit) return;
    if (ts.isIdentifier(n) && names.has(n.text)) {
      const p = n.parent;
      if (p && ts.isPropertyAccessExpression(p) && p.name === n) return;
      if (p && ts.isPropertyAssignment(p) && p.name === n) return;
      hit = true; return;
    }
    ts.forEachChild(n, visit);
  };
  visit(node);
  return hit;
}

/** Like refsAny, but a value that was converted to a primitive or HTML-escaped before use no longer counts. */
const NEUTRALISERS = /^(String|Number|parseInt|parseFloat|Boolean|BigInt|ObjectId|escape|escapeHtml|encodeURIComponent|encodeURI|sanitize|sanitizeHtml|purify|xss|he\.encode|validator\.escape)$|(^|\.)(toString|escape|escapeHtml|sanitize|encode)$|DOMPurify|escapeHtml|sanitizeHtml/;
function refsAnyUncast(node: ts.Node, names: Set<string>, sf: ts.SourceFile): boolean {
  if (names.size === 0) return false;
  let hit = false;
  const visit = (n: ts.Node) => {
    if (hit) return;
    if (ts.isCallExpression(n) && NEUTRALISERS.test(n.expression.getText(sf))) return;
    if (ts.isTypeOfExpression(n)) return;
    if (ts.isIdentifier(n) && names.has(n.text)) {
      const p = n.parent;
      if (p && ts.isPropertyAccessExpression(p) && p.name === n) return;
      if (p && ts.isPropertyAssignment(p) && p.name === n) return;
      hit = true; return;
    }
    ts.forEachChild(n, visit);
  };
  visit(node);
  return hit;
}

const DB_RESULT_CALL = /\.(query|rpc|from|select|single|maybeSingle|findUnique|findFirst|findMany|findOne|findById|execute|\$queryRaw|\$queryRawUnsafe)\s*(<[^>]*>)?\s*\(/;
const DB_ROOT = /^(await\s+)?(this\.)?(db|pool|client|prisma|sql|supabase\w*|admin\w*|tx|trx|knex|drizzle|conn\w*|banco|\w*Pool|\w*Db|\w*Client)$/i;

/** Does the VALUE of this expression carry tainted data? A ternary's condition only picks a branch, and a comparison yields a boolean, so neither passes the tainted text on. */
function valueRefs(e: ts.Expression, tainted: Set<string>): boolean {
  if (ts.isParenthesizedExpression(e) || ts.isAwaitExpression(e) || ts.isNonNullExpression(e) || ts.isAsExpression(e)) return valueRefs(e.expression, tainted);
  if (ts.isConditionalExpression(e)) return valueRefs(e.whenTrue, tainted) || valueRefs(e.whenFalse, tainted);
  if (ts.isBinaryExpression(e)) {
    const k = e.operatorToken.kind, K = ts.SyntaxKind;
    if (k === K.EqualsEqualsToken || k === K.EqualsEqualsEqualsToken || k === K.ExclamationEqualsToken || k === K.ExclamationEqualsEqualsToken || k === K.LessThanToken || k === K.GreaterThanToken || k === K.LessThanEqualsToken || k === K.GreaterThanEqualsToken || k === K.InKeyword || k === K.InstanceOfKeyword) return false;
    if (k === K.AmpersandAmpersandToken) return valueRefs(e.right, tainted);
  }
  return refsAny(e, tainted);
}

function computeTaint(fn: ts.FunctionLikeDeclaration, sf: ts.SourceFile, seedParams: boolean | number): Set<string> {
  const tainted = new Set<string>();
  const trusted = new Set<string>();
  if (typeof seedParams === "number") { const p = fn.parameters[seedParams]; if (p) bindingNames(p.name).forEach((n) => tainted.add(n)); }
  else if (seedParams) for (const p of fn.parameters) bindingNames(p.name).forEach((n) => tainted.add(n));
  const decls: ts.VariableDeclaration[] = [];
  const collect = (n: ts.Node) => {
    if (ts.isVariableDeclaration(n) && n.initializer) decls.push(n);
    ts.forEachChild(n, collect);
  };
  if (fn.body) collect(fn.body);
  for (let pass = 0; pass < 3; pass++) {
    for (const d of decls) {
      const names = bindingNames(d.name);
      const init = d.initializer!;
      const initText = init.getText(sf);
      if (AUTH_CALL_INIT.test(initText)) {
        names.forEach((n) => { trusted.add(n); tainted.delete(n); });
        continue;
      }
      // rows read back from the database through a bound-parameter query are data, not request input: `const { rows } = await db.query(sql, [orgId])`
      if (DB_RESULT_CALL.test(initText) && DB_ROOT.test(rootOfChain(init).getText(sf)) && !/\b(searchParams|formData|\.json\(\)|req\.body|req\.query|req\.params|request\.url)\b/.test(initText)) continue;
      if (valueRefs(init, tainted) || /\b(searchParams|formData|\.json\(\)|req\.body|req\.query|req\.params|request\.url)\b/.test(initText) && !AUTH_CALL_INIT.test(initText)) {
        names.forEach((n) => { if (!trusted.has(n)) tainted.add(n); });
      }
    }
  }
  return tainted;
}

function rootOfChain(expr: ts.Expression): ts.Expression {
  let cur: ts.Expression = expr;
  for (;;) {
    if (ts.isCallExpression(cur)) cur = cur.expression;
    else if (ts.isPropertyAccessExpression(cur)) cur = cur.expression;
    else if (ts.isAwaitExpression(cur) || ts.isParenthesizedExpression(cur) || ts.isNonNullExpression(cur)) cur = cur.expression;
    else return cur;
  }
}

const SERVICE_NAME_RE = /(service[_-]?role|supabase.?admin|admin(client|supabase)|adminClient|supabaseAdmin|serviceClient|svc)/i;

type Summaries = Map<string, Map<number, Set<Sink["kind"]>>>;
let SUMMARIES: Summaries = new Map();

function namedFunctions(sf: ts.SourceFile): Array<{ name: string; fn: ts.FunctionLikeDeclaration }> {
  const out: Array<{ name: string; fn: ts.FunctionLikeDeclaration }> = [];
  const visit = (n: ts.Node) => {
    if (ts.isFunctionDeclaration(n) && n.name && n.body) out.push({ name: n.name.text, fn: n });
    if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer && (ts.isArrowFunction(n.initializer) || ts.isFunctionExpression(n.initializer))) out.push({ name: n.name.text, fn: n.initializer });
    ts.forEachChild(n, visit);
  };
  visit(sf);
  return out;
}

/** Names of functions that act as authentication/authorisation guards, inferred from what they do, not what they are called. */
let GUARDS: Set<string> = new Set();
const WHO_PRIMITIVE = /\b(getUser|getSession|getServerSession|auth\s*\(\s*\)|currentUser|verifyIdToken|verifyToken|jwt\.verify|jwtVerify|getToken|validateRequest|getIronSession|getKindeServerSession|unstable_getServerSession)\b|auth\.(?:getUser|getSession)|(?:req|request)\.(?:user|session)\b|session\??\.user\b|cookies\(\)[^;]{0,40}\.get\(\s*["'`](?:session|token|auth|sid|jwt)|headers[^;\n]{0,60}authorization/i;
const DENY_EXIT = /\bthrow\b|\bredirect\s*\(|\b40[13]\b|unauthori[sz]ed|forbidden|notFound\s*\(|\bnext\s*\(\s*(?:new\s+)?\w*Error/i;
const NOT_A_GUARD = /^(sign|log)(in|up|out)|login|logout|register|signup|createUser|password|reset|verifyEmail|callback|oauth|exchange/i;
function inferGuards(files: Array<{ f: SourceFile; sf: ts.SourceFile }>): Set<string> {
  const defs = new Map<string, string[]>();
  for (const { sf } of files) for (const { name, fn } of namedFunctions(sf)) {
    if (/^(GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD|default|handler|middleware)$/.test(name) || NOT_A_GUARD.test(name)) continue;
    const arr = defs.get(name) ?? []; arr.push(fn.getText(sf)); defs.set(name, arr);
  }
  const guards = new Set<string>();
  for (let round = 0; round < 4; round++) {
    for (const [name, bodies] of defs) {
      if (guards.has(name)) continue;
      const ok = bodies.every((b) => {
        if (b.length > 6000) return false;
        const direct = WHO_PRIMITIVE.test(b) && DENY_EXIT.test(b);
        const viaGuard = [...guards].some((g) => g !== name && new RegExp(`\\b${g}\\s*\\(`).test(b)) && (DENY_EXIT.test(b) || /return\s+(?:await\s+)?\w+\(/.test(b));
        return direct || viaGuard;
      });
      if (ok) guards.add(name);
    }
  }
  return guards;
}

function buildSummaries(files: Array<{ f: SourceFile; sf: ts.SourceFile }>): Summaries {
  const all: Array<{ name: string; fn: ts.FunctionLikeDeclaration; sf: ts.SourceFile }> = [];
  const counts = new Map<string, number>();
  for (const { sf } of files) for (const x of namedFunctions(sf)) { all.push({ ...x, sf }); counts.set(x.name, (counts.get(x.name) ?? 0) + 1); }
  const uniq = all.filter((x) => counts.get(x.name) === 1 && x.fn.parameters.length > 0 && !/^(GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD|default|handler|middleware)$/.test(x.name));
  const sums: Summaries = new Map();
  for (let round = 0; round < 3; round++) {
    for (const { name, fn, sf } of uniq) {
      for (let i = 0; i < fn.parameters.length; i++) {
        const t = computeTaint(fn, sf, i);
        const kinds = sums.get(name)?.get(i) ?? new Set<Sink["kind"]>();
        const visit = (n: ts.Node) => {
          if (ts.isCallExpression(n)) {
            const k = sinkKind(n, sf);
            if (k && k !== "client-price" && !((k === "path" || k === "ssrf") && pathGuarded(n, sinkArgs(k, n.arguments), t, sf)) && !(k === "ssrf" && n.arguments[0] && hasFixedHostResolved(n.arguments[0], sf)) && sinkArgs(k, n.arguments).some((a) => (k === "nosql" || k === "html-reflect") ? refsAnyUncast(a, t, sf) : valueRefs(a, t))) kinds.add(k);
            if (ts.isIdentifier(n.expression) && sums.has(n.expression.text) && n.expression.text !== name) {
              const inner = sums.get(n.expression.text)!;
              n.arguments.forEach((a, j) => { if (valueRefs(a, t)) inner.get(j)?.forEach((kk) => { if (kk !== "raw-sql") kinds.add(kk); }); }); // raw-sql is followed one helper deep only: longer chains forward unrelated parameters and drown real injections in noise
            }
          }
          ts.forEachChild(n, visit);
        };
        if (fn.body) visit(fn.body);
        if (kinds.size) { if (!sums.has(name)) sums.set(name, new Map()); sums.get(name)!.set(i, kinds); }
      }
    }
  }
  return sums;
}

export function buildAppModel(project: Project): AppModel {
  const model: AppModel = {
    sql: parseSql(project),
    handlers: [], dbCalls: [], clients: [], envUses: [], sinks: [], llmCalls: [],
    parseFailures: [],
  };

  const codeFiles = project.files.filter((f) => CODE_EXT.has(f.ext));

  for (const f of codeFiles) {
    if (/(^|\/)(src\/)?middleware\.(ts|js)$/.test(f.path)) {
      model.middleware = parseMiddleware(f);
      break;
    }
  }

  const parsed: Array<{ f: SourceFile; sf: ts.SourceFile }> = [];
  for (const f of codeFiles) {
    try {
      parsed.push({ f, sf: ts.createSourceFile(f.path, f.text, ts.ScriptTarget.Latest, true, scriptKind(f.ext)) });
    } catch (e) {
      model.parseFailures.push(f.path);
    }
  }
  SUMMARIES = buildSummaries(parsed);
  GUARDS = inferGuards(parsed);
  for (const { f, sf } of parsed) analyzeFile(project, model, f, sf);

  for (const h of model.handlers) {
    for (const c of h.dbCalls) c.handler = h;
  }
  return model;
}

function parseMiddleware(f: SourceFile): MiddlewareInfo {
  const hasAuth = AUTH_RE.test(f.text) || /updateSession|createMiddlewareClient|clerkMiddleware|authMiddleware|withAuth/.test(f.text);
  const matchers: RegExp[] = [];
  const mm = /matcher\s*:\s*(\[[\s\S]*?\]|["'`][^"'`]+["'`])/.exec(f.text);
  if (mm) {
    const strs = [...mm[1].matchAll(/["'`]([^"'`]+)["'`]/g)].map((x) => x[1]);
    for (const s of strs) {
      try {
        const rx = s.replace(/\/:path\*/g, "(?:/.*)?").replace(/:[A-Za-z_]+\*/g, ".*").replace(/:[A-Za-z_]+/g, "[^/]+");
        matchers.push(new RegExp("^" + rx + "$"));
      } catch { /* skip */ }
    }
  }
  return { file: f.path, hasRateLimit: /rate.?limit|ratelimit|limiter|throttle/i.test(f.text), hasAuth, matchers: matchers.length ? matchers : "all" };
}

function middlewareCovers(mw: MiddlewareInfo | undefined, route: string | undefined): boolean {
  if (!mw || !mw.hasAuth || !route) return false;
  if (mw.matchers === "all") return true;
  const r = route.replace(/\[\.\.\.(\w+)\]/g, "x/y").replace(/\[(\w+)\]/g, "x");
  return mw.matchers.some((rx) => rx.test(r) || rx.test(r + "/"));
}

/** First `x.use(...)` call in a file whose argument names an auth/session middleware (Hono/Express router-level guard). */
const ROUTER_AUTH_CACHE = new Map<string, { index: number; match: RegExpExecArray } | null>();
function routerAuth(text: string): { index: number; match: RegExpExecArray } | null {
  const hit = ROUTER_AUTH_CACHE.get(text.length + ":" + text.slice(0, 64));
  if (hit !== undefined) return hit;
  let found: { index: number; match: RegExpExecArray } | null = null;
  const useRe = /\b\w+\.use\(/g;
  let m: RegExpExecArray | null;
  while ((m = useRe.exec(text))) {
    const body = text.slice(m.index, m.index + 600);
    const am = /\b(\w*(?:requireAuth|jwtAuth|authMiddleware|isAuthenticated|ensureAuth|requireUser|requireSession|adminOrApiKey|adminAuth|apiKeyAuth|bearerAuth|verifyJwt|requireAdmin|protect)\w*)\b/i.exec(body);
    if (am) { found = { index: m.index, match: am }; break; }
  }
  ROUTER_AUTH_CACHE.set(text.length + ":" + text.slice(0, 64), found);
  return found;
}

function analyzeFile(project: Project, model: AppModel, f: SourceFile, sf: ts.SourceFile) {
  const isClient = isClientFile(project, f);
  const { route: fileRoute, kind: fileKind } = routeFromPath(f.path);
  const useServerFile = /^\s*["']use server["']/.test(f.text.slice(0, 300));
  const fileClients: ClientCreation[] = [];
  const localFns = new Map<string, string>();
  for (const st of sf.statements) {
    if (ts.isFunctionDeclaration(st) && st.name && st.body) localFns.set(st.name.text, st.getText(sf));
    else if (ts.isVariableStatement(st)) for (const d of st.declarationList.declarations) if (ts.isIdentifier(d.name) && d.initializer && (ts.isArrowFunction(d.initializer) || ts.isFunctionExpression(d.initializer))) localFns.set(d.name.text, d.initializer.getText(sf));
  }
  const handlerNodes: Array<{ node: ts.FunctionLikeDeclaration; h: Handler; seedParams: boolean }> = [];

  const mkHandler = (node: ts.FunctionLikeDeclaration, kind: HandlerKind, name: string, method?: string, route?: string, wrapperText?: string): Handler => {
    const text = node.getText(sf);
    // auth done inside a helper defined in this same file (requireOperator(req), assertAdmin(...)) still counts
    let helperText = "";
    for (const [fnName, body] of localFns) if (new RegExp(`\\b${fnName}\\s*\\(`).test(text) && body !== text) helperText += " " + body;
    const authText = (wrapperText ?? "") + " " + text + helperText;
    let am = AUTH_RE.exec(authText);
    // route-level middleware (app.post(path, adminOrWorker(), handler) / opts.auth ?? jwtAuth) whose name says it gates the caller
    if (!am && wrapperText) { const mm = /\b(\w*(?:auth|admin|guard|protect|require|jwt|session|permission|role|owner|member|bearer|apikey|verify)\w*)\b/i.exec(wrapperText); if (mm) am = mm; }
    // a call such as requireOnboardingCtx(), assertSession(), verifyAdmin(): the project's own "who is calling" gate, even when it lives in another file
    if (!am) am = /\b(?:require|assert|ensure)[_A-Z]\w*(?:Ctx|Context|User|Session|Auth|Member|Org|Admin|Role|Owner|Login|Identity|Caller|Principal|Operator)\w*\s*\(|\b(?:verify|check)[_A-Z]\w*(?:Admin|Session|Auth|Role|Ctx|Context|Caller|Operator)\w*\s*\(/.exec(authText);
    // router-level auth: r.use("*", requireAuth) / app.use(authMiddleware) registered earlier in the same file covers every route after it
    if (!am) { const ra = routerAuth(f.text); if (ra && node.getStart(sf) > ra.index) am = ra.match; }
    // a function the project itself defines that reads the caller's identity and rejects when missing is an auth guard whatever it is called
    if (!am) for (const g of GUARDS) { const gm = new RegExp(`\\b${g}\\s*\\(`).exec(authText); if (gm) { am = gm; break; } }
    const h: Handler = {
      kind, file: f.path, line: posToLine(sf, node), startLine: posToLine(sf, node), name, route, method,
      hasAuth: !!am, authEvidence: am?.[0], authViaMiddleware: false,
      usesServiceRole: false, dbCalls: [], sinks: [], llmCalls: [],
      hasRateLimit: /rate.?limit|ratelimit|upstash\/ratelimit|limiter|throttle|slidingWindow/i.test(authText),
      verifiesWebhook: (/(?:WEBHOOK_(?:SECRET|TOKEN|KEY)|x-[\w-]*(?:signature|webhook|key|secret|token)[\w-]*)/i.test(authText) && /\b40[13]\b|unauthori[sz]ed|invalid[_ ]signature|forbidden/i.test(authText) && /timingSafeEqual|charCodeAt|===|!==|compare|equal/i.test(authText)) || /constructEvent|construct\w*Event|verify\w*(Webhook|Signature|Event|Delivery|Request|Hook|Payload)|\.webhooks\.|validateSignature|timingSafeEqual|svix|Webhook\(|verifySignature|crypto\.createHmac|hmac/i.test(authText),
      isWebhookLike: /webhook|(^|[\/_-])hooks?($|[\/_-])|(^|[\/_-])ipn($|[\/_-])/i.test(route ?? f.path) || /stripe-signature|x-hub-signature|svix-signature/i.test(text),
      readsBody: /\.json\(\)|formData\(\)|req\.body|request\.body|\.text\(\)/.test(text),
      checksOrigin: /\borigin\b.*(===|!==|includes)|referer|csrf|csrfToken/i.test(text),
      text,
    };
    if (!h.hasAuth && kind !== "edge-function" && middlewareCovers(model.middleware, route)) {
      h.authViaMiddleware = true;
    }
    model.handlers.push(h);
    return h;
  };

  const topLevelHandlers = (stmt: ts.Statement) => {
    if (ts.isFunctionDeclaration(stmt) && stmt.body) {
      const isExport = stmt.modifiers?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword);
      const isDefault = stmt.modifiers?.some((m) => m.kind === ts.SyntaxKind.DefaultKeyword);
      const name = stmt.name?.text ?? "default";
      if (fileKind === "route" && isExport && /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)$/.test(name)) {
        handlerNodes.push({ node: stmt, h: mkHandler(stmt, "route", name, name, fileRoute), seedParams: true });
      } else if (fileKind === "pages-api" && isDefault) {
        handlerNodes.push({ node: stmt, h: mkHandler(stmt, "pages-api", name, "ANY", fileRoute), seedParams: true });
      } else if (useServerFile && isExport) {
        handlerNodes.push({ node: stmt, h: mkHandler(stmt, "server-action", name), seedParams: true });
      } else if (hasInlineUseServer(stmt)) {
        handlerNodes.push({ node: stmt, h: mkHandler(stmt, "server-action", name), seedParams: true });
      }
    }
    if (ts.isVariableStatement(stmt)) {
      const isExport = stmt.modifiers?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword);
      for (const d of stmt.declarationList.declarations) {
        if (!ts.isIdentifier(d.name) || !d.initializer) continue;
        const name = d.name.text;
        let init: ts.Expression = d.initializer;
        let wrapper = "";
        // export const GET = withAuth(async (req) => {...})
        while (ts.isCallExpression(init) && init.arguments.length > 0) {
          wrapper += " " + init.expression.getText(sf);
          const last = init.arguments[init.arguments.length - 1];
          if (ts.isArrowFunction(last) || ts.isFunctionExpression(last)) { init = last; break; }
          init = last;
        }
        if (!(ts.isArrowFunction(init) || ts.isFunctionExpression(init))) continue;
        const fn = init as ts.FunctionLikeDeclaration;
        if (fileKind === "route" && isExport && /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)$/.test(name)) {
          handlerNodes.push({ node: fn, h: mkHandler(fn, "route", name, name, fileRoute, wrapper), seedParams: true });
        } else if (useServerFile && isExport) {
          handlerNodes.push({ node: fn, h: mkHandler(fn, "server-action", name, undefined, undefined, wrapper), seedParams: true });
        }
      }
    }
    if (ts.isExportAssignment(stmt) && fileKind === "pages-api") {
      let e: ts.Expression = stmt.expression;
      let wrapper = "";
      while (ts.isCallExpression(e) && e.arguments.length) { wrapper += " " + e.expression.getText(sf); e = e.arguments[e.arguments.length - 1]; }
      if (ts.isArrowFunction(e) || ts.isFunctionExpression(e)) {
        handlerNodes.push({ node: e as ts.FunctionLikeDeclaration, h: mkHandler(e as ts.FunctionLikeDeclaration, "pages-api", "default", "ANY", fileRoute, wrapper), seedParams: true });
      }
    }
  };
  sf.statements.forEach(topLevelHandlers);

  // 2) Walk everything: express routes, edge functions, clients, env, db calls, sinks, llm
  const dbCallNodes: Array<{ call: ts.CallExpression; chain: ts.CallExpression }> = [];
  const visit = (n: ts.Node) => {
    // Inline "use server" functions anywhere (e.g. inside a component)
    if ((ts.isFunctionDeclaration(n) || ts.isArrowFunction(n) || ts.isFunctionExpression(n)) && hasInlineUseServer(n as any) && n.parent !== sf) {
      if (!handlerNodes.some((x) => x.node === n)) {
        const name = (ts.isFunctionDeclaration(n) && n.name?.text) || "inlineAction";
        handlerNodes.push({ node: n as ts.FunctionLikeDeclaration, h: mkHandler(n as ts.FunctionLikeDeclaration, "server-action", String(name)), seedParams: true });
      }
    }

    // Request handlers that are registered elsewhere: module.exports.x = (req, res) => ..., factories returning (req, res, next) => ...
    if (!isClient && !fileKind && (ts.isFunctionDeclaration(n) || ts.isFunctionExpression(n) || ts.isArrowFunction(n) || ts.isMethodDeclaration(n)) && n.body && !handlerNodes.some((x) => x.node === n)) {
      const ps = (n as ts.FunctionLikeDeclaration).parameters;
      const p0 = ps[0]?.name, p1 = ps[1]?.name;
      if (p0 && p1 && ts.isIdentifier(p0) && ts.isIdentifier(p1) && /^(req|request)$/.test(p0.text) && /^(res|response|reply|resp)$/.test(p1.text)) {
        const par = n.parent;
        let nm = (ts.isFunctionDeclaration(n) || ts.isMethodDeclaration(n)) && n.name ? n.name.getText(sf) : "";
        if (!nm && par && ts.isVariableDeclaration(par)) nm = par.name.getText(sf);
        if (!nm && par && ts.isBinaryExpression(par)) nm = par.left.getText(sf).replace(/^(module\.)?exports\.|^this\./, "");
        if (!nm && par && ts.isPropertyAssignment(par)) nm = par.name.getText(sf);
        const h = mkHandler(n as ts.FunctionLikeDeclaration, "express", nm || "handler");
        h.inferred = true; h.authViaMiddleware = false;
        handlerNodes.push({ node: n as ts.FunctionLikeDeclaration, h, seedParams: true });
      }
    }

    if (ts.isCallExpression(n)) {
      const callee = n.expression;
      // Express / Hono / Fastify style: app.get("/x", ...)
      if (ts.isPropertyAccessExpression(callee) && /^(get|post|put|patch|delete|all|use)$/.test(callee.name.text) && n.arguments.length >= 2
        && ts.isStringLiteralLike(n.arguments[0]) && String((n.arguments[0] as ts.StringLiteralLike).text).startsWith("/")
        && /^(app|router|server|api|r|route|routes|fastify|hono)\w*$/i.test(ts.isIdentifier(callee.expression) ? callee.expression.text : "")) {
        const fnArg = [...n.arguments].reverse().find((a) => ts.isArrowFunction(a) || ts.isFunctionExpression(a)) as ts.FunctionLikeDeclaration | undefined;
        if (fnArg) {
          const mw = n.arguments.slice(1).filter((a) => a !== fnArg).map((a) => a.getText(sf)).join(" ");
          const routeStr = (n.arguments[0] as ts.StringLiteralLike).text;
          handlerNodes.push({ node: fnArg, h: mkHandler(fnArg, "express", callee.name.text.toUpperCase() + " " + routeStr, callee.name.text.toUpperCase(), routeStr, mw), seedParams: true });
        }
      }
      if (fileKind === "edge-function" && /^(serve|Deno\.serve)$/.test(callee.getText(sf))) {
        const fnArg = n.arguments.find((a) => ts.isArrowFunction(a) || ts.isFunctionExpression(a)) as ts.FunctionLikeDeclaration | undefined;
        if (fnArg) handlerNodes.push({ node: fnArg, h: mkHandler(fnArg, "edge-function", "serve", "ANY", fileRoute), seedParams: true });
      }

      const ctext = callee.getText(sf);
      if (/^(createClient|createBrowserClient|createServerClient|createRouteHandlerClient|createServerComponentClient|createClientComponentClient)$/.test(ctext)
        && /supabase/i.test(f.text)) {
        const keyArg = n.arguments[1];
        let keyEnv: string | undefined, keyLiteral = false, serviceRole = false;
        if (keyArg) {
          const kt = keyArg.getText(sf);
          const em = /(?:process\.env|import\.meta\.env|Deno\.env\.get\()\.?\[?\(?["']?([A-Z0-9_]+)/.exec(kt);
          if (em) keyEnv = em[1];
          else if (ts.isStringLiteralLike(keyArg)) {
            keyLiteral = true;
            if (decodeJwtRole(keyArg.text) === "service_role") serviceRole = true;
          } else if (ts.isIdentifier(keyArg)) {
            const re = new RegExp(`\\b${keyArg.text}\\s*=\\s*([^;\\n]+)`);
            const mm = re.exec(f.text);
            if (mm) {
              const em2 = /(?:process\.env|import\.meta\.env|Deno\.env\.get\()\.?\[?\(?["']?([A-Z0-9_]+)/.exec(mm[1]);
              if (em2) keyEnv = em2[1];
              const lit = /["']([\w-]+\.[\w-]+\.[\w-]+)["']/.exec(mm[1]);
              if (lit) { keyLiteral = true; if (decodeJwtRole(lit[1]) === "service_role") serviceRole = true; }
            }
          }
        }
        if (keyEnv && /service[_-]?role/i.test(keyEnv)) serviceRole = true;
        if (/(createServerClient|createRouteHandlerClient|createServerComponentClient)/.test(ctext) && !keyArg) serviceRole = false;
        let varName: string | undefined;
        const p = n.parent;
        if (p && ts.isVariableDeclaration(p) && ts.isIdentifier(p.name)) varName = p.name.text;
        else if (p && ts.isAwaitExpression(p) && p.parent && ts.isVariableDeclaration(p.parent) && ts.isIdentifier(p.parent.name)) varName = p.parent.name.text;
        const cc: ClientCreation = { file: f.path, line: posToLine(sf, n), library: "supabase", varName, keyEnv, keyLiteral, serviceRole, isClient };
        model.clients.push(cc); fileClients.push(cc);
      }

      // DB chains: <root>.from("x") ... ; .rpc("fn")
      if (ts.isPropertyAccessExpression(callee) && (callee.name.text === "from" || callee.name.text === "rpc") && n.arguments.length >= 1) {
        const a0 = n.arguments[0];
        if (ts.isStringLiteralLike(a0)) {
          dbCallNodes.push({ call: n, chain: n });
        }
      }

      collectSinks(n, sf, f, model, isClient);
      collectLlm(n, sf, f, model);
    }

    if (ts.isPropertyAccessExpression(n) || ts.isElementAccessExpression(n)) {
      const t = n.getText(sf);
      let m = /^process\.env\.([A-Za-z0-9_]+)$/.exec(t) ?? /^process\.env\[["']([A-Za-z0-9_]+)["']\]$/.exec(t);
      let meta = false;
      if (!m) { m = /^import\.meta\.env\.([A-Za-z0-9_]+)$/.exec(t); meta = !!m; }
      if (m) model.envUses.push({ file: f.path, line: posToLine(sf, n), name: m[1], isClient, viaImportMeta: meta });
    }
    if (ts.isVariableDeclaration(n) && ts.isObjectBindingPattern(n.name) && n.initializer && /^(process\.env|import\.meta\.env)$/.test(n.initializer.getText(sf))) {
      for (const el of n.name.elements) {
        const nm = (el.propertyName ?? el.name).getText(sf);
        model.envUses.push({ file: f.path, line: posToLine(sf, n), name: nm, isClient, viaImportMeta: n.initializer.getText(sf).startsWith("import") });
      }
    }
    if (ts.isJsxAttribute(n) && n.name.getText(sf) === "dangerouslySetInnerHTML") {
      model.sinks.push({ kind: "html", file: f.path, line: posToLine(sf, n), tainted: false, snippet: n.getText(sf).slice(0, 120) });
    }
    ts.forEachChild(n, visit);
  };
  visit(sf);

  const enclosing = (node: ts.Node) => handlerNodes.find((x) => node.pos >= x.node.pos && node.end <= x.node.end);
  const taintCache = new Map<ts.Node, Set<string>>();
  const taintFor = (hn: { node: ts.FunctionLikeDeclaration; seedParams: boolean }) => {
    let t = taintCache.get(hn.node);
    if (!t) { t = computeTaint(hn.node, sf, hn.seedParams); taintCache.set(hn.node, t); }
    return t;
  };

  for (const { call } of dbCallNodes) {
    const callee = call.expression as ts.PropertyAccessExpression;
    const a0 = call.arguments[0] as ts.StringLiteralLike;
    const isRpc = callee.name.text === "rpc";
    const rootExpr = rootOfChain(callee.expression);
    const rootText = rootExpr.getText(sf);
    const chainPrefix = callee.expression.getText(sf);
    const isStorage = !isRpc && /\.storage$/.test(chainPrefix);
    if (!isRpc && !isStorage && !/supabase|client|db|admin|sb\b|svc|serverClient|createClient|cookieStore/i.test(chainPrefix + " " + rootText) && !fileClients.length) {
      // `.from("x")` on something unrelated (e.g. Array.from is not a call with a string, but other libs may be)
      if (!/supabase/i.test(f.text)) continue;
    }
    const methods: Array<{ name: string; args: readonly ts.Expression[] }> = [];
    let top: ts.Node = call;
    for (;;) {
      const p: ts.Node | undefined = top.parent;
      if (p && ts.isPropertyAccessExpression(p) && p.expression === top && p.parent && ts.isCallExpression(p.parent) && p.parent.expression === p) {
        methods.push({ name: p.name.text, args: p.parent.arguments });
        top = p.parent;
      } else if (p && ts.isAwaitExpression(p)) top = p;
      else break;
    }
    const opNames = methods.map((m) => m.name);
    const op: DbCall["op"] = opNames.includes("insert") ? "insert" : opNames.includes("upsert") ? "upsert"
      : opNames.includes("update") ? "update" : opNames.includes("delete") ? "delete"
      : opNames.includes("select") ? "select" : "other";

    const hn = enclosing(call);
    const dbDer = dbDerivedNames(call, sf);
    const tainted = new Set([...(hn ? taintFor(hn) : new Set<string>())].filter((x) => !dbDer.has(x)));
    const filterCols: string[] = [];
    const taintedFilterCols: string[] = [];
    let ownerScoped = false;
    let bodyPassthrough = false;
    for (const m of methods) {
      if (/^(eq|match|filter|in|neq|gt|gte|lt|lte|like|ilike|is|contains)$/.test(m.name)) {
        if (m.name === "match" && m.args[0] && ts.isObjectLiteralExpression(m.args[0])) {
          for (const prop of m.args[0].properties) {
            if (ts.isPropertyAssignment(prop) || ts.isShorthandPropertyAssignment(prop)) {
              const col = prop.name.getText(sf).replace(/["']/g, "");
              filterCols.push(col);
              const valNode = ts.isPropertyAssignment(prop) ? prop.initializer : (prop.name as ts.Identifier);
              if (refsAny(valNode, tainted)) taintedFilterCols.push(col);
              else if (OWNER_COL.test(col) && col !== "id" && TRUSTED_VALUE.test(valNode.getText(sf))) ownerScoped = true;
            }
          }
          continue;
        }
        const colArg = m.args[0];
        if (colArg && ts.isStringLiteralLike(colArg)) {
          const col = colArg.text;
          filterCols.push(col);
          const val = m.args[m.args.length - 1];
          if (val && m.args.length > 1) {
            if (refsAny(val, tainted)) taintedFilterCols.push(col);
            else if (m.name === "eq" && OWNER_COL.test(col) && TRUSTED_VALUE.test(val.getText(sf))) ownerScoped = true;
          }
        }
      }
      if (/^(insert|update|upsert)$/.test(m.name) && m.args[0]) {
        const a = m.args[0];
        if (ts.isIdentifier(a) && tainted.has(a.text)) bodyPassthrough = true;
        if (ts.isObjectLiteralExpression(a)) {
          for (const prop of a.properties) if (ts.isSpreadAssignment(prop) && refsAny(prop.expression, tainted)) bodyPassthrough = true;
        }
        if (ts.isArrayLiteralExpression(a)) {
          for (const el of a.elements) {
            if (ts.isIdentifier(el) && tainted.has(el.text)) bodyPassthrough = true;
            if (ts.isObjectLiteralExpression(el)) for (const prop of el.properties) if (ts.isSpreadAssignment(prop) && refsAny(prop.expression, tainted)) bodyPassthrough = true;
          }
        }
      }
    }
    let serviceRole = false;
    const rootName = ts.isIdentifier(rootExpr) ? rootExpr.text : rootText;
    const created = fileClients.find((c) => c.varName && c.varName === rootName);
    if (created) serviceRole = created.serviceRole;
    else if (SERVICE_NAME_RE.test(rootText) || SERVICE_NAME_RE.test(chainPrefix)) serviceRole = true;
    else {
      const imp = new RegExp(`import\\s*\\{[^}]*\\b${rootName.replace(/[^\w$]/g, "")}\\b[^}]*\\}`).test(f.text);
      if (imp && SERVICE_NAME_RE.test(rootName)) serviceRole = true;
    }

    const db: DbCall = {
      file: f.path, line: posToLine(sf, call),
      kind: isRpc ? "rpc" : isStorage ? "storage" : "table",
      target: a0.text, op, clientRoot: rootName, serviceRole,
      filterCols, ownerScoped, taintedFilterCols, bodyPassthrough, isClient,
    };
    model.dbCalls.push(db);
    if (hn) hn.h.dbCalls.push(db);
  }

  // Attach sinks/llm calls with taint to handlers
  const sinkStart = model.sinks.filter((s) => s.file === f.path);
  for (const s of sinkStart) {
    const hn = [...handlerNodes].find((x) => s.line >= x.h.startLine && s.line <= posToLine(sf, x.node) + countLines(x.node.getText(sf)));
    if (hn) hn.h.sinks.push(s);
  }
  const llmStart = model.llmCalls.filter((s) => s.file === f.path);
  for (const s of llmStart) {
    const hn = [...handlerNodes].find((x) => s.line >= x.h.startLine && s.line <= posToLine(sf, x.node) + countLines(x.node.getText(sf)));
    if (hn) hn.h.llmCalls.push(s);
  }

  for (const { h } of handlerNodes) {
    h.usesServiceRole = h.dbCalls.some((c) => c.serviceRole);
  }

  // Recompute taint on sinks & llm using handler taint (second pass over sinks list for this file)
  for (const hn of handlerNodes) {
    const t = taintFor(hn);
    const mark = (n: ts.Node) => {
      if (ts.isCallExpression(n)) {
        if (ts.isIdentifier(n.expression) && SUMMARIES.has(n.expression.text)) {
          const sm = SUMMARIES.get(n.expression.text)!;
          n.arguments.forEach((a, i) => {
            if (!valueRefs(a, t) || !sm.has(i)) return;
            for (const kind of sm.get(i)!) {
              if ((kind === "path" || kind === "ssrf") && pathGuarded(n, [a], t, sf)) continue;
              const line = posToLine(sf, n);
              if (hn.h.sinks.some((x) => x.line === line && x.kind === kind && x.file === f.path)) continue;
              const s2: Sink = { kind, file: f.path, line, tainted: true, snippet: `${n.getText(sf).split("\n")[0].slice(0, 100)}   // → ${kind} inside ${(n.expression as ts.Identifier).text}()` };
              model.sinks.push(s2); hn.h.sinks.push(s2);
            }
          });
        }
        const sink = sinkKind(n, sf);
        if (sink) {
          const args = n.arguments.length ? n.arguments : [];
          const guarded = (sink === "path" || sink === "ssrf") && pathGuarded(n, sinkArgs(sink, args), t, sf);
          const taintedArg = guarded ? false : sink === "client-price" ? args.some((a) => priceFromTainted(a, sf, t)) : sink === "ssrf" && args[0] && hasFixedHostResolved(args[0], sf) ? false : sink === "redirect" && args.length && (sameSiteTarget(sinkArgs(sink, args)[0]) || /\b(getSafe|safe|sanitize|validate|check|ensure|assertSafe|isSafe|isAllowed|allowed)\w*(Redirect|Url|Uri|ReturnTo|Path)\w*\s*\(/i.test(sinkArgs(sink, args)[0].getText(sf))) ? false : (sink === "nosql" || sink === "html-reflect") ? sinkArgs(sink, args).some((a) => refsAnyUncast(a, t, sf)) : sinkArgs(sink, args).some((a) => valueRefs(a, t));
          const found = model.sinks.find((s) => s.file === f.path && s.line === posToLine(sf, n) && s.kind === sink);
          if (found && taintedArg) found.tainted = true;
        }
        const llm = llmVendor(n, sf);
        if (llm) {
          const found = model.llmCalls.find((s) => s.file === f.path && s.line === posToLine(sf, n));
          if (found && n.arguments.some((a) => refsAny(a, t))) found.taintedPrompt = true;
        }
      }
      ts.forEachChild(n, mark);
    };
    if (hn.node.body) mark(hn.node.body);
  }
}

/** `https://api.example.com/x/${id}` or "https://api.example.com/" + id: the attacker controls the path, not the host. */
/** fetch(url1) where `const url1 = \`https://api.example.com/...\`` in the same function: the host is fixed even though the argument is a variable. */
function hasFixedHostResolved(arg: ts.Expression, sf: ts.SourceFile): boolean {
  if (hasFixedHost(arg)) return true;
  if (!ts.isIdentifier(arg)) return false;
  let scope: ts.Node | undefined = arg;
  while (scope && !ts.isFunctionLike(scope)) scope = scope.parent;
  let fixed = false, other = false;
  const visit = (n: ts.Node) => {
    if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.name.text === arg.text) { if (n.initializer && hasFixedHost(n.initializer)) fixed = true; else other = true; }
    if (ts.isBinaryExpression(n) && n.operatorToken.kind === ts.SyntaxKind.EqualsToken && ts.isIdentifier(n.left) && n.left.text === arg.text) other = true;
    ts.forEachChild(n, visit);
  };
  visit(scope ?? sf);
  return fixed && !other;
}

function hasFixedHost(arg: ts.Expression): boolean {
  const hostRe = /^https?:\/\/[A-Za-z0-9.-]+(?::\d+)?(?:\/|\?|$)/;
  if (ts.isNoSubstitutionTemplateLiteral(arg) || ts.isStringLiteral(arg)) return hostRe.test(arg.text);
  if (ts.isTemplateExpression(arg)) return hostRe.test(arg.head.text);
  if (ts.isBinaryExpression(arg) && arg.operatorToken.kind === ts.SyntaxKind.PlusToken) {
    let left: ts.Expression = arg;
    while (ts.isBinaryExpression(left)) left = left.left;
    return ts.isStringLiteralLike(left) && hostRe.test(left.text);
  }
  return false;
}

/** Names of variables in the enclosing function that were read back from your own database (rpc/select/find...): server-authoritative values even when the lookup key came from the request. */
function dbDerivedNames(node: ts.Node, sf: ts.SourceFile): Set<string> {
  const out = new Set<string>();
  let scope: ts.Node | undefined = node;
  while (scope && !ts.isFunctionLike(scope)) scope = scope.parent;
  const DB_INIT = /\.(createUser|inviteUserByEmail|signUp|rpc|from|findUnique|findFirst|findMany|findOne|findById|query|select|single|maybeSingle|retrieve)\s*\(|\b(prisma|db|sql)\./;
  const collect = (n: ts.Node) => {
    if (ts.isVariableDeclaration(n) && n.initializer && DB_INIT.test(n.initializer.getText(sf))) {
      const names = (nm: ts.BindingName) => { if (ts.isIdentifier(nm)) out.add(nm.text); else nm.elements.forEach((e) => { if (ts.isBindingElement(e)) names(e.name); }); };
      names(n.name);
    }
    ts.forEachChild(n, collect);
  };
  if (scope) collect(scope);
  // values computed only from database rows (cart total = rows + tax) are server-authoritative too
  if (scope && out.size) {
    let grew = true;
    while (grew) {
      grew = false;
      const widen = (n: ts.Node) => {
        if (ts.isVariableDeclaration(n) && n.initializer && ts.isIdentifier(n.name) && !out.has(n.name.text)
          && refsAny(n.initializer, out) && !/\breq\b|\.body\b|\.query\b|\.params\b|searchParams|formData|request\./.test(n.initializer.getText(sf))) {
          out.add(n.name.text); grew = true;
        }
        ts.forEachChild(n, widen);
      };
      widen(scope);
    }
  }
  return out;
}

/**
 * A path/URL built from request data is not attacker-controlled when the function first checks it:
 *  - a slug pattern such as /^[a-z0-9-]+\.svg$/.test(file), whose character class has no "/" or "."
 *  - a startsWith(root) check on a path.resolve/join result
 *  - an allow-list or fixed-map lookup guarded by `if (!...)`.
 */
function pathGuarded(node: ts.Node, args: readonly ts.Expression[], tainted: Set<string>, sf: ts.SourceFile): boolean {
  let scope: ts.Node | undefined = node;
  while (scope && !ts.isFunctionLike(scope)) scope = scope.parent;
  if (!scope) return false;
  const text = scope.getText(sf);
  const used = new Set<string>();
  for (const a of args) refsAnyNames(a, tainted, used);
  // allow-list / fixed-map lookups on any request-derived value in the function count, even when a later variable is what reaches the sink
  for (const name of tainted) {
    const n = name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    if (new RegExp("(?:ALLOW|allow|VALID|valid|SAFE|safe)\\w*\\.(?:includes|has)\\(\\s*" + n + "\\s*\\)").test(text)) return true;
    if (new RegExp("!\\s*\\w+\\[\\s*" + n + "\\s*\\]").test(text)) return true;
  }
  for (const name of used) {
    const n = name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    // a URL validator that rejects before use: if (!isHttpsUrl(u)) return; assertPublicUrl(u); validateUrl(u)
    if (new RegExp("(?:!\\s*(?:\\w+\\.)?\\w*(?:Url|URL|Uri|Host|Https|Public|Ssrf|Safe|Allowed|Valid)\\w*\\s*\\(\\s*" + n + "\\b|\\b(?:assert|ensure|validate|check|verify)\\w*(?:Url|URL|Uri|Host|Public|Ssrf|Safe|Allowed)\\w*\\s*\\(\\s*" + n + "\\b)").test(text)) return true;
    // an anchored host regex constant tested against the value (PR_URL_RE.test(pr.url))
    if (new RegExp("\\b\\w*(?:URL|Url|HOST|Host)\\w*(?:RE|REGEX|Regex|PATTERN|Pattern)\\w*\\.(?:test|exec)\\(\\s*" + n + "\\b").test(text)) return true;
    const slugTest = new RegExp("/\\^[^/\\n]*\\$/[a-z]*\\.test\\(\\s*" + n + "\\s*\\)").exec(text);
    if (slugTest && !/\[[^\]]*[/.][^\]]*\]|\.\*|\\S|\\w\*/.test(slugTest[0].replace(/\\\./g, ""))) return true;
    if (/\.startsWith\(\s*(?:path\.resolve\([^)]*\)|[A-Za-z_]\w*)\s*\)/.test(text) && /path\.(resolve|join|normalize)|\bresolve\(/.test(text) && new RegExp("\\b" + n + "\\b").test(text) && /(if\s*\(\s*!|return|throw)[^\n]*startsWith|startsWith[^\n]*(return|throw|403|404)/.test(text)) return true;
    if (new RegExp("(?:ALLOW|allow|VALID|valid|SAFE|safe)\\w*\\.(?:includes|has)\\(\\s*" + n + "\\s*\\)").test(text)) return true;
    if (new RegExp("!\\s*\\w+\\[\\s*" + n + "\\s*\\]").test(text)) return true;
  }
  return false;
}
function refsAnyNames(node: ts.Node, names: Set<string>, out: Set<string>) {
  const visit = (n: ts.Node) => { if (ts.isIdentifier(n) && names.has(n.text)) out.add(n.text); ts.forEachChild(n, visit); };
  visit(node);
}

function priceFromTainted(node: ts.Node, sf: ts.SourceFile, taintedAll: Set<string>): boolean {
  const dbDerived = dbDerivedNames(node, sf);
  const tainted = new Set([...taintedAll].filter((x) => !dbDerived.has(x)));
  let hit = false;
  const visit = (n: ts.Node) => {
    if (hit) return;
    if (ts.isPropertyAssignment(n) && /^(amount|unit_amount|unit_amount_decimal|price_amount)$/.test(n.name.getText(sf).replace(/["']/g, "")) && refsAny(n.initializer, tainted)) { hit = true; return; }
    if (ts.isShorthandPropertyAssignment(n) && /^(amount|unit_amount)$/.test(n.name.text) && tainted.has(n.name.text)) { hit = true; return; }
    ts.forEachChild(n, visit);
  };
  visit(node);
  return hit;
}

function countLines(s: string): number { let n = 0; for (let i = 0; i < s.length; i++) if (s.charCodeAt(i) === 10) n++; return n; }

/** Only the argument that selects the target matters: fetch(url, {headers}), exec(cmd, cb), writeFile(path, data), query(sql, opts). */
function sinkArgs(kind: Sink["kind"], args: readonly ts.Expression[]): readonly ts.Expression[] {
  if (kind === "client-price") return args;
  if (kind === "redirect" && args[0] && ts.isNumericLiteral(args[0])) return args.slice(1, 2);
  return args.slice(0, 1);
}

/** redirect(`${url.origin}/x`), redirect(getURL(...)): the host is fixed by the app, only the path varies */
function sameSiteTarget(a: ts.Expression | undefined): boolean {
  if (!a) return false;
  const text = a.getText();
  if (/\.origin\b|\bgetURL\(|\bgetBaseUrl\(|(?:SITE|APP|BASE)_URL/i.test(text)) return true;
  // `${origin}${next}` / `${baseUrl}/x`: the host is a variable the app itself set
  if (/^`\$\{\s*(origin|baseUrl|siteUrl|appUrl|requestUrl\.origin|url\.origin)\s*\}/i.test(text)) return true;
  // "/path" and `/path?x=${y}`: a single leading slash can only stay on this host
  if ((ts.isTemplateExpression(a) && /^\/(?!\/)/.test(a.head.text)) || (ts.isStringLiteralLike(a) && /^\/(?!\/)/.test(a.text))) return true;
  // the URL returned by a payment/auth provider SDK (checkoutSession.url, data.url) was not typed by the visitor
  // new URL("/login", request.url): the base is this request's own origin, and a leading-slash path cannot leave it
  if (/^new URL\(\s*(?:["'`]\/(?!\/)|\w*(?:Localized)?Path\w*\()[^)]*,\s*(?:req|request)\.url\s*\)/.test(text)) return true;
  if (/^(checkoutSession|session|portalSession|billingSession|data|authData|oauth\w*)\.url$/.test(text)) return true;
  return false;
}

function sinkKind(n: ts.CallExpression, sf: ts.SourceFile): Sink["kind"] | undefined {
  const t = n.expression.getText(sf);
  if (/(^|\.)(checkout\.sessions|paymentIntents|paymentLinks|prices)\.create$/.test(t) && /stripe/i.test(t)) return "client-price";
  if (/^(redirect|permanentRedirect)$/.test(t) || /(^|\.)redirect$/.test(t)) return "redirect";
  if (/^(fetch|axios|axios\.get|axios\.post|got|request|http\.get|https\.get)$/.test(t)) return "ssrf";
  if (/^(fs\.(readFile|readFileSync|createReadStream|writeFile|writeFileSync|unlink)|readFile|readFileSync|createReadStream|sendFile|res\.sendFile|res\.download)$/.test(t) || /^fs(\/promises)?\.(readFile|writeFile)/.test(t)) return "path";
  if (/(^|\.)(exec|execSync|spawn|spawnSync|execa)$/.test(t) && /child_process|execa|shelljs/.test(sf.text) && !/^\/.*\/[a-z]*\.exec$/.test(t)) return "exec";
  if (/^(eval|Function)$/.test(t)) return "eval";
  // code execution through libraries: node-serialize / js-yaml.load (unsafe schema) / vm / mathjs
  if (/(^|\.)(unserialize|runInNewContext|runInThisContext|runInContext)$/.test(t) || (/(^|\.)(eval|evaluate)$/.test(t) && /mathjs|math\.js/i.test(sf.text) && /^(math|mathjs|\w*math\w*)\./i.test(t))) return "eval";
  if (/(\$queryRawUnsafe|\$executeRawUnsafe|\.query|\.raw)$/.test(t)) return "raw-sql";
  // XML external entities: libxmljs only expands entities when asked to
  if (/(^|\.)(parseXml|parseXmlString|parseXmlAsync)$/.test(t) && /noent/.test(n.getText(sf))) return "xxe";
  // NoSQL operator injection: a Mongo query built straight from request values ({ "$ne": ... } in a JSON body)
  if (/(^|\.)(find|findOne|findOneAndUpdate|findOneAndDelete|findOneAndReplace|updateOne|updateMany|deleteOne|deleteMany|countDocuments|replaceOne)$/.test(t) && /mongoose|mongodb|mongojs|monk/i.test(sf.text)) {
    const a = n.arguments[0];
    if (a && !ts.isArrowFunction(a) && !ts.isFunctionExpression(a) && !ts.isStringLiteralLike(a) && !ts.isNumericLiteral(a)) return "nosql";
  }
  // reflected XSS: server builds an HTML string around request data and sends it back as the page
  if (/^(res|response|reply)\.(send|write|end)$/.test(t)) {
    const a = n.arguments[0];
    const markup = (e: ts.Expression | undefined): boolean => !!e && ((ts.isTemplateExpression(e) && /<\w/.test(e.getText(sf))) || (ts.isBinaryExpression(e) && e.operatorToken.kind === ts.SyntaxKind.PlusToken && /<\w/.test(e.getText(sf))));
    if (markup(a)) return "html-reflect";
  }
  return undefined;
}

function collectSinks(n: ts.CallExpression, sf: ts.SourceFile, f: SourceFile, model: AppModel, isClient: boolean) {
  const kind = sinkKind(n, sf);
  if (!kind) return;
  // raw-sql only when string is built dynamically
  if (kind === "raw-sql") {
    const a = n.arguments[0];
    // "select a " + "from b" (pure literal concatenation, common for long queries) is a constant, not a dynamic string
    const constStr = (e: ts.Expression): boolean => ts.isStringLiteralLike(e) || ts.isNoSubstitutionTemplateLiteral(e) || (ts.isBinaryExpression(e) && e.operatorToken.kind === ts.SyntaxKind.PlusToken && constStr(e.left) && constStr(e.right)) || (ts.isParenthesizedExpression(e) && constStr(e.expression));
    const built = (e: ts.Expression): boolean => (ts.isTemplateExpression(e) || ts.isBinaryExpression(e)) && !constStr(e);
    let dynamic = !!a && (built(a) || /Unsafe$/.test(n.expression.getText(sf)));
    if (a && ts.isIdentifier(a) && !dynamic) {
      // const q = "SELECT ... " + x; ... .query(q)
      let fn: ts.Node | undefined = n.parent;
      while (fn && !ts.isFunctionLike(fn)) fn = fn.parent;
      const scope = fn ?? sf;
      const look = (c: ts.Node) => {
        if (ts.isVariableDeclaration(c) && ts.isIdentifier(c.name) && c.name.text === (a as ts.Identifier).text && c.initializer && built(c.initializer)) dynamic = true;
        if (ts.isBinaryExpression(c) && /^(\+=|=)$/.test(c.operatorToken.getText(sf)) && ts.isIdentifier(c.left) && c.left.text === (a as ts.Identifier).text && (c.operatorToken.getText(sf) === "+=" || built(c.right))) dynamic = true;
        if (!dynamic) ts.forEachChild(c, look);
      };
      look(scope);
    }
    if (!dynamic) return;
  }
  if (kind === "ssrf") {
    const a = n.arguments[0];
    if (!a || ts.isStringLiteralLike(a) || ts.isNoSubstitutionTemplateLiteral(a)) return;
  }
  if (kind === "redirect" && n.arguments[0] && ts.isStringLiteralLike(n.arguments[0])) return;
  model.sinks.push({ kind, file: f.path, line: posToLine(sf, n), tainted: false, snippet: n.getText(sf).split("\n")[0].slice(0, 140) });
}

function llmVendor(n: ts.CallExpression, sf: ts.SourceFile): string | undefined {
  const t = n.expression.getText(sf);
  if (/chat\.completions\.create$|responses\.create$|completions\.create$/.test(t)) return "openai";
  if (/messages\.create$|messages\.stream$/.test(t)) return "anthropic";
  if (/generateContent$|generateText$|streamText$|generateObject$/.test(t)) return "ai-sdk/gemini";
  if (t === "fetch" && n.arguments[0] && /api\.(openai|anthropic)\.com|generativelanguage|api\.groq|openrouter/.test(n.arguments[0].getText(sf)) && !/\/models\b|\/v1\/models|\/embeddings?\b(?!.*POST)/.test(n.arguments[0].getText(sf))) return "http-llm";
  return undefined;
}

function collectLlm(n: ts.CallExpression, sf: ts.SourceFile, f: SourceFile, model: AppModel) {
  const vendor = llmVendor(n, sf);
  if (!vendor) return;
  const text = n.getText(sf);
  model.llmCalls.push({
    file: f.path, line: posToLine(sf, n), vendor,
    taintedPrompt: false,
    hasMaxTokens: /max_?tokens|maxTokens|max_output_tokens|maxOutputTokens|max_completion_tokens/.test(text),
  });
}

