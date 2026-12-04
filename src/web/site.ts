import crypto from "node:crypto";
import type { Finding, Severity } from "../core/types.js";
import { makeId, redact, ts } from "../core/util.js";
import { PATTERNS } from "../checks/secrets.js";
import { Client, type Fetch, type HttpResult } from "../verify/http.js";
import { checkOwnership, hostOf, isLocalHost } from "../verify/gate.js";
import { parseHtml, isJsScript, type ParsedHtml } from "./html.js";
import { analyzeCsp, buildCsp, type CspInputs } from "./csp.js";
import { analyzeDom } from "./domxss.js";
import { advisoriesFor, detectFromBanner, detectFromUrl, worst, type LibHit } from "./libs.js";
import type { TlsProbe, DnsProbe } from "./net.js";
import { analyzeCert, analyzeDns } from "./net.js";

export interface SiteOptions {
  url: string;
  confirm: string[];
  rps: number;
  fetch?: Fetch;
  deep?: boolean;
  tls?: TlsProbe;
  dns?: DnsProbe;
  onProgress?: (m: string) => void;
}
export interface SiteReport {
  url: string;
  findings: Finding[];
  notes: string[];
  refused: string[];
  requests: number;
  suggestedCsp?: { header: string; notes: string[] };
  pages: string[];
}

interface Spec { path: string; sev: Severity; title: string; what: string; test: (r: HttpResult) => boolean; deep?: boolean; cwe?: string }
const has = (r: HttpResult, re: RegExp) => re.test(r.text.slice(0, 20_000));
const ok = (r: HttpResult) => r.status === 200;

const PATHS: Spec[] = [
  { path: "/.env", sev: "critical", title: "Environment file is publicly downloadable", what: "/.env returns configuration containing secrets.", test: (r) => ok(r) && /^\s*[A-Z][A-Z0-9_]{2,}\s*=\s*\S+/m.test(r.text.slice(0, 20_000)) && !/<html/i.test(r.text.slice(0, 500)), cwe: "CWE-538" },
  { path: "/.env.local", sev: "critical", title: "Environment file (.env.local) is publicly downloadable", what: "/.env.local returns configuration containing secrets.", test: (r) => ok(r) && /^\s*[A-Z][A-Z0-9_]{2,}\s*=\s*\S+/m.test(r.text.slice(0, 20_000)) && !/<html/i.test(r.text.slice(0, 500)), cwe: "CWE-538" },
  { path: "/.env.production", sev: "critical", title: "Environment file (.env.production) is publicly downloadable", what: "/.env.production returns configuration containing secrets.", test: (r) => ok(r) && /^\s*[A-Z][A-Z0-9_]{2,}\s*=\s*\S+/m.test(r.text.slice(0, 20_000)) && !/<html/i.test(r.text.slice(0, 500)), cwe: "CWE-538" },
  { path: "/.git/HEAD", sev: "critical", title: "Git repository is publicly exposed", what: "/.git/HEAD is readable, so the whole repository history (source code and any committed secrets) can be downloaded.", test: (r) => ok(r) && /^ref:\s*refs\//.test(r.text.trim()), cwe: "CWE-527" },
  { path: "/.git/config", sev: "critical", title: "Git config is publicly exposed", what: "/.git/config is readable; the repository can likely be reconstructed.", test: (r) => ok(r) && /\[core\]/.test(r.text) && /repositoryformatversion/.test(r.text), cwe: "CWE-527" },
  { path: "/.svn/entries", sev: "high", title: "Subversion metadata is publicly exposed", what: "/.svn/entries is readable.", test: (r) => ok(r) && /^\d+\s*\n/.test(r.text) && !/<html/i.test(r.text.slice(0, 300)), cwe: "CWE-527" },
  { path: "/.DS_Store", sev: "low", title: ".DS_Store file is publicly exposed", what: "macOS folder metadata lists file names in the directory.", test: (r) => ok(r) && r.text.startsWith("\u0000\u0000\u0000\u0001Bud1"), cwe: "CWE-538" },
  { path: "/.htpasswd", sev: "high", title: ".htpasswd is publicly readable", what: "Password hashes are downloadable.", test: (r) => ok(r) && /^[^\s:]+:(\$apr1\$|\$2[aby]\$|\{SHA\}|[./A-Za-z0-9]{13})/m.test(r.text) && !/<html/i.test(r.text.slice(0, 300)), cwe: "CWE-522" },
  { path: "/.htaccess", sev: "medium", title: ".htaccess is publicly readable", what: "Server configuration (rewrite rules, auth settings) is readable.", test: (r) => ok(r) && /(RewriteEngine|RewriteRule|AuthType|Require |Options |Header set)/i.test(r.text) && !/<html/i.test(r.text.slice(0, 300)), cwe: "CWE-538" },
  { path: "/wp-config.php.bak", sev: "critical", title: "WordPress config backup is downloadable", what: "wp-config.php.bak exposes database credentials.", test: (r) => ok(r) && /DB_PASSWORD/.test(r.text), cwe: "CWE-530" },
  { path: "/config.json", sev: "medium", title: "config.json is publicly readable", what: "A JSON config file is served; check it for secrets.", test: (r) => ok(r) && /json/i.test(r.headers.get("content-type") ?? "") && /(secret|password|api[_-]?key|token|private)/i.test(r.text), cwe: "CWE-538" },
  { path: "/package.json", sev: "low", title: "package.json is publicly readable", what: "Dependency names and versions are disclosed, helping targeted attacks.", test: (r) => ok(r) && /"(dependencies|devDependencies|scripts)"\s*:/.test(r.text) && /"name"\s*:/.test(r.text), cwe: "CWE-200" },
  { path: "/composer.json", sev: "low", title: "composer.json is publicly readable", what: "PHP dependency list is disclosed.", test: (r) => ok(r) && /"require"\s*:/.test(r.text), cwe: "CWE-200" },
  { path: "/docker-compose.yml", sev: "high", title: "docker-compose.yml is publicly readable", what: "Infrastructure layout and often credentials are disclosed.", test: (r) => ok(r) && /^\s*services\s*:/m.test(r.text), cwe: "CWE-538" },
  { path: "/Dockerfile", sev: "medium", title: "Dockerfile is publicly readable", what: "Build steps and environment details are disclosed.", test: (r) => ok(r) && /^\s*FROM\s+\S+/m.test(r.text) && !/<html/i.test(r.text.slice(0, 300)), cwe: "CWE-538" },
  { path: "/backup.sql", sev: "critical", title: "Database dump is downloadable", what: "A SQL dump is served publicly.", test: (r) => ok(r) && /(CREATE TABLE|INSERT INTO|-- MySQL dump|PostgreSQL database dump)/i.test(r.text.slice(0, 5000)), cwe: "CWE-530" },
  { path: "/dump.sql", sev: "critical", title: "Database dump is downloadable", what: "A SQL dump is served publicly.", test: (r) => ok(r) && /(CREATE TABLE|INSERT INTO|-- MySQL dump|PostgreSQL database dump)/i.test(r.text.slice(0, 5000)), cwe: "CWE-530" },
  { path: "/database.sql", sev: "critical", title: "Database dump is downloadable", what: "A SQL dump is served publicly.", test: (r) => ok(r) && /(CREATE TABLE|INSERT INTO|-- MySQL dump|PostgreSQL database dump)/i.test(r.text.slice(0, 5000)), cwe: "CWE-530" },
  { path: "/server-status", sev: "medium", title: "Apache server-status is publicly accessible", what: "Live request details and client IPs are exposed.", test: (r) => ok(r) && /Apache Server Status/i.test(r.text), cwe: "CWE-200" },
  { path: "/phpinfo.php", sev: "medium", title: "phpinfo() page is exposed", what: "PHP configuration and environment variables are disclosed.", test: (r) => ok(r) && /<title>phpinfo\(\)/i.test(r.text), cwe: "CWE-200" },
  { path: "/actuator/env", sev: "high", title: "Spring Boot actuator /env is exposed", what: "Environment properties (often secrets) are readable.", test: (r) => ok(r) && /"propertySources"/.test(r.text), cwe: "CWE-200" },
  { path: "/actuator/health", sev: "info", title: "Spring Boot actuator is exposed", what: "Actuator endpoints are reachable; check /env, /heapdump and /mappings.", test: (r) => ok(r) && /"status"\s*:\s*"(UP|DOWN)"/.test(r.text), cwe: "CWE-200" },
  { path: "/swagger.json", sev: "low", title: "API schema (swagger.json) is public", what: "Complete API surface is documented publicly; make sure every endpoint enforces auth.", test: (r) => ok(r) && /"swagger"\s*:|"openapi"\s*:/.test(r.text.slice(0, 2000)), cwe: "CWE-200" },
  { path: "/openapi.json", sev: "low", title: "API schema (openapi.json) is public", what: "Complete API surface is documented publicly; make sure every endpoint enforces auth.", test: (r) => ok(r) && /"openapi"\s*:/.test(r.text.slice(0, 2000)), cwe: "CWE-200" },
  { path: "/graphql", sev: "info", title: "GraphQL endpoint is reachable", what: "A GraphQL endpoint responds; introspection and per-field authorization should be reviewed.", test: (r) => (r.status === 400 || r.status === 200) && /graphql|"errors"|Must provide query/i.test(r.text.slice(0, 2000)) && /json/i.test(r.headers.get("content-type") ?? ""), deep: true },
  { path: "/.well-known/security.txt", sev: "info", title: "", what: "", test: () => false },
  { path: "/sftp-config.json", sev: "critical", title: "SFTP credentials file is exposed", what: "sftp-config.json contains hostnames and often passwords.", test: (r) => ok(r) && /"(host|user|password)"\s*:/.test(r.text), cwe: "CWE-538" },
  { path: "/.npmrc", sev: "critical", title: ".npmrc is publicly readable", what: ".npmrc often contains registry auth tokens.", test: (r) => ok(r) && /(_authToken|registry\s*=)/.test(r.text) && !/<html/i.test(r.text.slice(0, 300)), cwe: "CWE-538" },
  { path: "/.aws/credentials", sev: "critical", title: "AWS credentials file is exposed", what: "AWS keys are downloadable.", test: (r) => ok(r) && /aws_access_key_id/i.test(r.text), cwe: "CWE-538" },
  { path: "/id_rsa", sev: "critical", title: "SSH private key is exposed", what: "A private key is downloadable.", test: (r) => ok(r) && /BEGIN (RSA |OPENSSH )?PRIVATE KEY/.test(r.text), cwe: "CWE-321" },
  { path: "/web.config", sev: "medium", title: "web.config is publicly readable", what: "IIS configuration is exposed.", test: (r) => ok(r) && /<configuration[\s>]/i.test(r.text), cwe: "CWE-538" },
  { path: "/crossdomain.xml", sev: "medium", title: "Permissive crossdomain.xml", what: "Flash/Silverlight cross-domain policy allows all domains.", test: (r) => ok(r) && /allow-access-from\s+domain=["']\*["']/.test(r.text), deep: true },
  { path: "/admin/", sev: "info", title: "Admin path responds", what: "An /admin/ path is reachable; verify it requires strong authentication.", test: (r) => ok(r) && /<form[^>]*>[\s\S]*type=["']password/i.test(r.text.slice(0, 40_000)), deep: true },
  { path: "/.git/index", sev: "critical", title: "Git index is publicly exposed", what: "/.git/index is downloadable.", test: (r) => ok(r) && r.text.startsWith("DIRC"), deep: true, cwe: "CWE-527" },
  { path: "/storage.zip", sev: "high", title: "Archive is publicly downloadable", what: "A zip archive is served from a guessable path.", test: (r) => ok(r) && r.text.startsWith("PK"), deep: true },
  { path: "/backup.zip", sev: "high", title: "Backup archive is downloadable", what: "backup.zip is served from a guessable path.", test: (r) => ok(r) && r.text.startsWith("PK"), deep: true },
  { path: "/site.tar.gz", sev: "high", title: "Backup archive is downloadable", what: "site.tar.gz is served from a guessable path.", test: (r) => ok(r) && r.text.startsWith("\u001fï") || ok(r) && /gzip/.test(r.headers.get("content-type") ?? ""), deep: true },
  { path: "/debug", sev: "medium", title: "Debug endpoint responds", what: "A /debug path returns debug information.", test: (r) => ok(r) && /(stack ?trace|debug mode|traceback)/i.test(r.text.slice(0, 5000)), deep: true },
  { path: "/console", sev: "high", title: "Interactive debug console is exposed", what: "A Werkzeug/Flask style console may allow code execution.", test: (r) => ok(r) && /(Interactive Console|werkzeug)/i.test(r.text.slice(0, 5000)), deep: true },
];

const FIX_HINT = "Run `vibepatch headers <apache|nginx|vercel|netlify|caddy>` for a ready-to-paste config.";

export async function scanSite(opts: SiteOptions): Promise<SiteReport> {
  const log = opts.onProgress ?? (() => {});
  const client = new Client(opts.fetch ?? fetch, opts.rps);
  let requests = 0;
  const req = async (url: string, init?: RequestInit) => { requests++; return client.request(url, init); };
  const findings: Finding[] = [];
  const notes: string[] = [];
  const refused: string[] = [];
  const pages: string[] = [];

  let base: URL;
  try { base = new URL(opts.url); } catch { return { url: opts.url, findings, notes, refused: [`invalid URL: ${opts.url}`], requests, pages }; }
  if (!/^https?:$/.test(base.protocol)) return { url: opts.url, findings, notes, refused: ["only http(s) URLs are supported"], requests, pages };
  const gate = checkOwnership(base.hostname.toLowerCase(), opts.confirm);
  if (!gate.allowed) return { url: opts.url, findings, notes, refused: [gate.reason], requests, pages };
  const origin = base.origin;
  const host = base.hostname.toLowerCase();

  const add = (checkId: string, subject: string, f: Omit<Finding, "id" | "checkId" | "locations" | "confidence"> & { confidence?: number; evidence?: string; reproduce?: string; url?: string; line?: number }) => {
    const { evidence, reproduce, url, line, confidence, ...rest } = f;
    const finding: Finding = {
      ...rest, id: makeId(checkId, host, subject), checkId, confidence: confidence ?? 0.95,
      locations: [{ file: url ?? opts.url, line }],
    };
    if (evidence !== undefined || reproduce !== undefined) finding.proof = { kind: "http", summary: "Observed on the live site", evidence, reproduce, verifiedAt: ts() };
    findings.push(finding);
  };
  const curl = (u: string, extra = "") => `curl -sS -i ${extra}${extra ? " " : ""}"${u}"`;

  const chain: Array<{ url: string; status: number }> = [];
  const fetchFollow = async (start: string, init?: RequestInit) => {
    let cur = start, r: HttpResult = { status: 0, headers: new Headers(), text: "" };
    for (let i = 0; i < 6; i++) {
      r = await req(cur, init);
      chain.push({ url: cur, status: r.status });
      const loc = r.headers.get("location");
      if (r.status >= 300 && r.status < 400 && loc) { try { cur = new URL(loc, cur).toString(); } catch { break; } continue; }
      break;
    }
    return { r, final: cur };
  };

  log(`fetching ${opts.url}`);
  const { r: page, final } = await fetchFollow(opts.url);
  if (page.status === 0) return { url: opts.url, findings, notes, refused: [`could not reach ${opts.url}: ${page.error ?? "no response"}`], requests, pages };
  pages.push(final);
  const finalUrl = new URL(final);
  const isHttps = finalUrl.protocol === "https:";
  const h = (n: string) => page.headers.get(n) ?? undefined;

  if (!isHttps && isLocalHost(host)) notes.push("Local development host served over HTTP; transport checks (HTTPS, HSTS, TLS) were skipped.");
  else if (!isHttps) {
    add("site/no-https", "no-https", { title: "Site is served over plain HTTP", severity: "high", what: `${final} is not served over HTTPS and does not redirect to it. Fix: obtain a free certificate (Let's Encrypt) and redirect all HTTP to HTTPS. ${FIX_HINT}`, impact: "Anyone on the network path (public Wi-Fi, ISP, a compromised router) can read and modify everything the visitor sends or receives, including injecting scripts.", cwe: "CWE-319", evidence: `${page.status} ${final}`, reproduce: curl(final) });
  } else {
    const httpUrl = `http://${finalUrl.host}${finalUrl.pathname}`;
    const hr = await req(httpUrl);
    const loc = hr.headers.get("location") ?? "";
    if (hr.status === 0) notes.push("Port 80 did not answer; HTTP→HTTPS redirect could not be tested.");
    else if (!(hr.status >= 300 && hr.status < 400 && /^https:/i.test(new URL(loc || "x:", httpUrl).protocol + "//"))) {
      const redirectsToHttps = hr.status >= 300 && hr.status < 400 && loc && new URL(loc, httpUrl).protocol === "https:";
      if (!redirectsToHttps) add("site/no-http-redirect", "no-http-redirect", { title: "HTTP does not redirect to HTTPS", severity: "medium", what: `${httpUrl} responds with ${hr.status} instead of redirecting to HTTPS. Visitors who type the bare domain or follow an old http:// link stay on an unencrypted connection. Fix: 301-redirect all HTTP requests to HTTPS. ${FIX_HINT}`, impact: "A network attacker can intercept the first request and silently serve a modified copy of the site or steal cookies (SSL-stripping).", cwe: "CWE-319", evidence: `${hr.status} ${httpUrl}`, reproduce: curl(httpUrl) });
    }
    const hsts = h("strict-transport-security");
    if (!hsts) add("site/hsts-missing", "hsts-missing", { title: "Strict-Transport-Security (HSTS) header is missing", severity: "medium", what: `The HTTPS response has no HSTS header, so browsers never learn to refuse plain HTTP for this site. Fix: send "Strict-Transport-Security: max-age=31536000; includeSubDomains". ${FIX_HINT}`, impact: "Enables SSL-stripping attacks on the first visit and after the cache expires.", cwe: "CWE-319", evidence: "header absent", reproduce: curl(final) });
    else {
      const age = Number(/max-age=(\d+)/i.exec(hsts)?.[1] ?? 0);
      if (age < 15_552_000) add("site/hsts-weak", "hsts-weak", { title: "HSTS max-age is too short", severity: "low", what: `HSTS max-age is ${age}s (${hsts}). Use at least 31536000 (1 year).`, impact: "Short lifetimes leave a window where browsers forget to enforce HTTPS.", cwe: "CWE-319", evidence: hsts });
    }
  }

  const csp = h("content-security-policy");
  const cspRo = h("content-security-policy-report-only");
  if (!csp) {
    add("site/csp-missing", "csp-missing", { title: "No Content-Security-Policy", severity: "medium", what: cspRo ? `Only a report-only CSP is set (it blocks nothing). Fix: enforce a policy; \`vibepatch site\` prints one tailored to this page.` : `The response has no Content-Security-Policy header. Any XSS bug, compromised third-party script or injected ad has unrestricted power on the page. Fix: deploy the tailored policy printed at the end of this report. ${FIX_HINT}`, impact: "CSP is the main safety net that limits what an XSS or a hijacked CDN script can do (steal tokens, redirect, mine crypto, phish).", cwe: "CWE-693", evidence: "header absent", reproduce: curl(final) });
  } else {
    for (const i of analyzeCsp(csp)) add("site/csp-weak", i.id, { title: `Weak CSP: ${i.id}`, severity: i.severity, what: i.message, impact: "A policy that can be bypassed gives a false sense of safety.", cwe: "CWE-693", evidence: csp.slice(0, 300) });
  }
  if (!h("x-content-type-options")?.toLowerCase().includes("nosniff")) add("site/xcto-missing", "xcto", { title: "X-Content-Type-Options: nosniff is missing", severity: "low", what: `Browsers may MIME-sniff responses and execute uploaded or mislabeled files as scripts. Fix: send "X-Content-Type-Options: nosniff". ${FIX_HINT}`, impact: "Turns file-upload or content-type mistakes into script execution.", cwe: "CWE-693", evidence: "header absent" });
  const xfo = h("x-frame-options"), fa = csp && /frame-ancestors/i.test(csp);
  if (!xfo && !fa) add("site/clickjacking", "clickjacking", { title: "Page can be embedded in other sites (clickjacking)", severity: "low", what: `Neither X-Frame-Options nor CSP frame-ancestors is set, so any site can frame this page and trick visitors into clicking hidden buttons. Fix: send "X-Frame-Options: DENY" (or CSP frame-ancestors 'none'). ${FIX_HINT}`, impact: "Attackers overlay invisible frames on their own page to hijack clicks.", cwe: "CWE-1021", evidence: "headers absent" });
  if (!h("referrer-policy")) add("site/referrer-policy", "referrer", { title: "Referrer-Policy is missing", severity: "low", what: `Full URLs (including query strings) are sent to every site you link to. Fix: send "Referrer-Policy: strict-origin-when-cross-origin". ${FIX_HINT}`, impact: "Tokens or private paths in URLs can leak to third parties.", cwe: "CWE-200", evidence: "header absent" });
  if (!h("permissions-policy")) add("site/permissions-policy", "permissions", { title: "Permissions-Policy is missing", severity: "info", what: `Browser features (camera, microphone, geolocation…) are not explicitly disabled for this page and embedded frames. Fix: send "Permissions-Policy: camera=(), microphone=(), geolocation=()". ${FIX_HINT}`, impact: "Defense in depth: limits what injected or embedded content can request.", cwe: "CWE-693", evidence: "header absent" });
  const server = h("server"), powered = h("x-powered-by");
  if (powered || (server && /\d+\.\d+/.test(server))) add("site/version-disclosure", "version", { title: "Server software version is disclosed", severity: "info", what: `Response headers reveal ${[server && `Server: ${server}`, powered && `X-Powered-By: ${powered}`].filter(Boolean).join(", ")}. Fix: hide versions (Apache: ServerTokens Prod; nginx: server_tokens off).`, impact: "Lets attackers pick exploits for the exact version.", cwe: "CWE-200", evidence: [server, powered].filter(Boolean).join("; ") });
  const cc = h("cache-control") ?? "";
  if (/set-cookie/i.test([...page.headers.keys()].join(",")) || page.headers.get("set-cookie")) {
    if (!/no-store|private/i.test(cc)) notes.push("Response sets cookies but is cacheable (no Cache-Control: private/no-store) - shared caches may serve one user's session to another.");
  }

  const rawCookies: string[] = typeof (page.headers as any).getSetCookie === "function" ? (page.headers as any).getSetCookie() : (page.headers.get("set-cookie") ? [page.headers.get("set-cookie")!] : []);
  for (const c of rawCookies) {
    const name = c.split("=")[0].trim();
    const attrs = c.toLowerCase();
    const sessionLike = /(sess|auth|token|jwt|sid|login|csrf)/i.test(name);
    const miss: string[] = [];
    if (isHttps && !/;\s*secure/.test(attrs)) miss.push("Secure");
    if (!/;\s*httponly/.test(attrs) && sessionLike) miss.push("HttpOnly");
    if (!/;\s*samesite=/.test(attrs)) miss.push("SameSite");
    else if (/samesite=none/.test(attrs) && !/;\s*secure/.test(attrs)) miss.push("Secure (required with SameSite=None)");
    if (miss.length) add("site/cookie-flags", name, { title: `Cookie "${name}" is missing ${miss.join(", ")}`, severity: sessionLike ? "medium" : "low", what: `The cookie ${name} lacks: ${miss.join(", ")}. Fix: set these attributes where the cookie is created.`, impact: "Missing Secure lets the cookie travel over HTTP; missing HttpOnly lets any XSS read it; missing SameSite weakens CSRF protection.", cwe: "CWE-614", evidence: c.replace(/=[^;]+/, "=<redacted>") });
  }

  const ct = h("content-type") ?? "";
  let html: ParsedHtml | undefined;
  const inlineScripts: string[] = [];
  const inlineStyles: string[] = [];
  const cspIn: CspInputs = { inlineScripts, inlineStyles, scriptHosts: [], styleHosts: [], fontHosts: [], imgHosts: [], connectHosts: [], frameHosts: [], hasInlineStyleAttrs: false, hasInlineHandlers: false };
  const libHits = new Map<string, LibHit & { where: string }>();
  const addLib = (hit: LibHit | undefined, where: string) => { if (hit && !libHits.has(hit.lib.name + hit.version)) libHits.set(hit.lib.name + hit.version, { ...hit, where }); };
  const jsToScan: Array<{ url: string; code: string }> = [];
  const bucketUrls = new Set<string>();

  if (/html/i.test(ct) || /^\s*<(?:!doctype|html)/i.test(page.text)) {
    html = parseHtml(page.text);
    const pageOrigin = finalUrl.origin;
    const abs = (u: string) => { try { return new URL(u, final); } catch { return undefined; } };

    for (const s of html.scripts) {
      const src = s.attrs.src;
      if (src) {
        const u = abs(src);
        if (!u) continue;
        const third = u.origin !== pageOrigin;
        if (third) cspIn.scriptHosts.push(u.origin);
        addLib(detectFromUrl(u.toString()), u.toString());
        if (u.protocol === "http:" && isHttps) add("site/mixed-content", `script:${u}`, { title: "Script loaded over plain HTTP on an HTTPS page", severity: "high", what: `${u} is loaded over HTTP; a network attacker can replace it and run code on your site.`, impact: "Full page takeover.", cwe: "CWE-319", url: final, line: s.line, evidence: u.toString() });
        if (third && !s.attrs.integrity) add("site/sri-missing", `script:${u.origin}${u.pathname}`, { title: `Third-party script has no Subresource Integrity: ${u.host}`, severity: /(cdn|unpkg|jsdelivr|cdnjs|googleapis|bootstrapcdn|code\.jquery)/i.test(u.host) ? "medium" : "low", what: `<script src="${u}"> has no integrity= attribute. If that host is compromised (as happened with polyfill.io in 2024), its code runs with full access to your page. Fix: add integrity="sha384-…" and crossorigin="anonymous", or self-host the file.`, impact: "A compromised or hijacked third-party host becomes a full compromise of your site and your visitors.", cwe: "CWE-829", url: final, line: s.line, evidence: u.toString() });
        if (!third || opts.deep) jsToScan.push({ url: u.toString(), code: "" });
        if (!third && jsToScan.length > 25) jsToScan.length = 25;
      } else if (s.body && isJsScript(s) && s.body.trim()) {
        inlineScripts.push(s.body);
        const lineOffset = s.line - 1;
        for (const i of analyzeDom(s.body, lineOffset)) {
          add("site/dom-xss", `${i.rule}:${i.line}:${i.sink}`, { title: i.rule === "postmessage-origin" ? "postMessage listener does not check the sender's origin" : i.rule === "code-injection" ? `Attacker-controlled data reaches ${i.sink}` : i.rule === "open-redirect" ? "Open redirect from URL data" : i.rule === "api-data-html" ? "Server/API data is inserted as HTML" : `DOM XSS: ${i.source} flows into ${i.sink}`, severity: i.severity, confidence: i.confidence, what: `Line ${i.line} of the inline script: \`${i.snippet}\`. Data from ${i.source} reaches ${i.sink} without encoding. Fix: use textContent / createElement, or sanitize with DOMPurify.`, impact: i.rule === "postmessage-origin" ? "Any website that can open or frame this page can send it messages." : "An attacker can craft a link that runs JavaScript in the victim's session on your domain.", cwe: i.rule === "open-redirect" ? "CWE-601" : "CWE-79", url: final, line: i.line });
        }
        scanSecrets(s.body, final, s.line);
      }
    }
    for (const t of html.tags) {
      if (t.name === "link" && /stylesheet/i.test(t.attrs.rel ?? "") && t.attrs.href) {
        const u = abs(t.attrs.href);
        if (u && u.origin !== pageOrigin) {
          if (/fonts\.googleapis\.com/.test(u.host)) cspIn.styleHosts.push(u.origin); else cspIn.styleHosts.push(u.origin);
          if (!t.attrs.integrity && !/fonts\.googleapis\.com/.test(u.host)) add("site/sri-missing", `css:${u.origin}${u.pathname}`, { title: `Third-party stylesheet has no Subresource Integrity: ${u.host}`, severity: "low", what: `<link href="${u}"> has no integrity= attribute.`, impact: "A compromised stylesheet host can hide or restyle your page (fake login forms) and exfiltrate data through CSS.", cwe: "CWE-829", url: final, line: t.line, evidence: u.toString() });
          if (u.protocol === "http:" && isHttps) add("site/mixed-content", `css:${u}`, { title: "Stylesheet loaded over plain HTTP", severity: "medium", what: `${u} is loaded over HTTP.`, impact: "Network attacker can alter the page's appearance and exfiltrate data.", cwe: "CWE-319", url: final, line: t.line, evidence: u.toString() });
          addLib(detectFromUrl(u.toString()), u.toString());
          if (/fonts\.googleapis\.com/.test(u.host)) cspIn.fontHosts.push("https://fonts.gstatic.com");
        }
      }
      if ((t.name === "img" || t.name === "source") && (t.attrs.src || t.attrs.srcset)) {
        const u = abs((t.attrs.src ?? t.attrs.srcset ?? "").split(/\s/)[0]);
        if (u && u.origin !== pageOrigin && /^https?:$/.test(u.protocol)) { cspIn.imgHosts.push(u.origin); if (u.protocol === "http:" && isHttps) add("site/mixed-content", `img:${u}`, { title: "Image loaded over plain HTTP", severity: "low", what: `${u} is loaded over HTTP.`, impact: "Browsers block or warn on mixed content; images can be swapped by a network attacker.", cwe: "CWE-319", url: final, line: t.line, evidence: u.toString() }); }
      }
      if (t.name === "iframe" && t.attrs.src) {
        const u = abs(t.attrs.src);
        if (u && u.origin !== pageOrigin) {
          cspIn.frameHosts.push(u.origin);
          if (!t.attrs.sandbox) add("site/iframe-sandbox", `iframe:${u.origin}`, { title: `Third-party iframe without sandbox: ${u.host}`, severity: "low", what: `<iframe src="${u}"> has no sandbox attribute. Fix: add sandbox="allow-scripts allow-same-origin" (only what it needs).`, impact: "Embedded content can navigate the top page, open popups, and more.", cwe: "CWE-1021", url: final, line: t.line });
        }
      }
      if (t.name === "a" && /^_blank$/i.test(t.attrs.target ?? "") && !/noopener|noreferrer/i.test(t.attrs.rel ?? "")) {
        const u = abs(t.attrs.href ?? "");
        if (u && u.origin !== pageOrigin) add("site/noopener", `a:${u.origin}${t.line}`, { title: `External link opens a new tab without rel="noopener": ${u.host}`, severity: "info", what: `<a target="_blank" href="${u.origin}…"> lacks rel="noopener noreferrer". Modern browsers imply noopener, but older ones let the opened page control this tab via window.opener.`, impact: "Reverse-tabnabbing: the linked site can redirect your tab to a phishing page.", cwe: "CWE-1022", url: final, line: t.line });
      }
      if (t.name === "form") {
        const action = abs(t.attrs.action ?? "") ;
        if (action && action.protocol === "http:" && isHttps) add("site/form-http", `form:${action}`, { title: "Form submits over plain HTTP", severity: "high", what: `<form action="${action}"> posts to an HTTP URL; anything the visitor types is sent unencrypted.`, impact: "Credentials and personal data can be intercepted.", cwe: "CWE-319", url: final, line: t.line });
        if (action && action.origin !== pageOrigin) add("site/form-external", `form:${action.origin}`, { title: `Form posts data to another origin: ${action.host}`, severity: "info", what: `<form action="${action}"> sends data to a different site. Confirm that is intended.`, impact: "Data leaves your domain.", url: final, line: t.line });
      }
      if (t.name === "input" && /^password$/i.test(t.attrs.type ?? "") && !/^(off|new-password|current-password)$/i.test(t.attrs.autocomplete ?? "")) { /* browsers handle this; skip */ }
      for (const a of Object.keys(t.attrs)) if (/^on[a-z]+$/.test(a)) cspIn.hasInlineHandlers = true;
      if (t.attrs.style) cspIn.hasInlineStyleAttrs = true;
      if (t.name === "meta" && /refresh/i.test(t.attrs["http-equiv"] ?? "") && /url=http:/i.test(t.attrs.content ?? "") && isHttps) add("site/mixed-content", "meta-refresh", { title: "Meta refresh redirects to HTTP", severity: "medium", what: "A <meta http-equiv=refresh> points to an http:// URL.", impact: "Downgrades the visitor to an unencrypted connection.", cwe: "CWE-319", url: final, line: t.line });
    }
    for (const st of html.styles) if (st.body?.trim()) inlineStyles.push(st.body);
    for (const c of html.comments) {
      if (/(password|passwd|secret|api[_-]?key|token|todo|fixme|hack|credentials|TODO:)/i.test(c.text) && c.text.length < 600 && !/^\s*\[if/i.test(c.text))
        add("site/html-comment", `comment:${c.line}`, { title: "HTML comment contains sensitive-looking words", severity: "info", what: `Line ${c.line}: <!-- ${redact(c.text.trim().slice(0, 100))} -->. Comments are shipped to every visitor.`, impact: "Internal notes, credentials or hints about unfinished features are visible to attackers.", cwe: "CWE-615", url: final, line: c.line });
      scanSecrets(c.text, final, c.line);
    }
    scanSecrets(page.text, final, 1, true);
    for (const m of page.text.matchAll(/https?:\/\/([a-z0-9.-]+\.s3[.-][a-z0-9-]*\.?amazonaws\.com|s3\.amazonaws\.com\/[a-z0-9._-]+|[a-z0-9.-]+\.storage\.googleapis\.com|storage\.googleapis\.com\/[a-z0-9._-]+|[a-z0-9-]+\.blob\.core\.windows\.net\/[a-z0-9-]+)/gi)) bucketUrls.add(m[0]);
  } else notes.push(`The response is ${ct || "not HTML"}; HTML checks were skipped.`);

  function scanSecrets(text: string, where: string, line: number, skipLibs = false) {
    void skipLibs;
    for (const p of PATTERNS) {
      p.re.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = p.re.exec(text))) {
        if (p.test && !p.test(m[0])) continue;
        if (/test/.test(p.name) && p.severity === "low") continue;
        add("site/secret-exposed", `${p.name}:${m[0].slice(0, 10)}`, { title: `${p.name} is exposed to every visitor`, severity: p.severity, what: `Found ${p.name} (${redact(m[0])}) in ${where}. Fix: revoke/rotate it now, move it server-side.`, impact: "Anyone can copy it from the page source and use it.", cwe: "CWE-798", url: where, line, evidence: redact(m[0]) });
      }
    }
  }
  const endpoints = new Set<string>();
  const scanned = new Set<string>();
  for (const js of jsToScan) {
    if (scanned.has(js.url)) continue; scanned.add(js.url);
    const u = new URL(js.url);
    if (u.hostname !== host && !opts.deep) continue;
    if (u.hostname !== host && !/^(?:[\w-]+\.)*(?:jsdelivr\.net|unpkg\.com|cdnjs\.cloudflare\.com|code\.jquery\.com)$/.test(u.hostname)) continue;
    log(`scanning ${u.pathname}`);
    const r = await req(js.url);
    if (r.status !== 200 || r.text.length > 3_000_000) continue;
    pages.push(js.url);
    addLib(detectFromBanner(r.text), js.url);
    if (u.hostname === host) {
      scanSecrets(r.text, js.url, 1);
      if (r.text.length < 800_000) for (const i of analyzeDom(r.text, 0, u.pathname)) add("site/dom-xss", `${js.url}:${i.rule}:${i.line}:${i.sink}`, { title: `DOM XSS: ${i.source} flows into ${i.sink}`, severity: i.severity, confidence: Math.min(i.confidence, 0.6), what: `${u.pathname}:${i.line} \`${i.snippet.slice(0, 100)}\`. In bundled code, verify manually.`, impact: "Crafted links could run script in the victim's session.", cwe: "CWE-79", url: js.url, line: i.line });
      for (const m of r.text.matchAll(/["'`](\/(?:api|rest|graphql|v\d|admin|internal|auth)\/[A-Za-z0-9_\-./{}]{1,80})["'`]/g)) endpoints.add(m[1]);
      for (const m of r.text.matchAll(/https?:\/\/([a-z0-9.-]+\.s3[.-][a-z0-9-]*\.?amazonaws\.com|s3\.amazonaws\.com\/[a-z0-9._-]+|[a-z0-9.-]+\.storage\.googleapis\.com|[a-z0-9-]+\.blob\.core\.windows\.net\/[a-z0-9-]+)/gi)) bucketUrls.add(m[0]);
      const sm = /\/\/[#@]\s*sourceMappingURL=([^\s'"]+)/.exec(r.text.slice(-500));
      if (sm && !sm[1].startsWith("data:")) {
        const mu = new URL(sm[1], js.url);
        if (mu.hostname === host) {
          const mr = await req(mu.toString());
          if (mr.status === 200 && mr.json?.sources) {
            const withSrc = Array.isArray(mr.json.sourcesContent) && mr.json.sourcesContent.length > 0;
            add("site/sourcemap", mu.pathname, { title: "Source map exposes your original source code", severity: withSrc ? "medium" : "low", what: `${mu.pathname} is public${withSrc ? " and embeds the original source" : ""}. Fix: don't deploy .map files (or restrict them).`, impact: "Makes it trivial to read your logic, find hidden endpoints and spot bugs.", cwe: "CWE-540", url: mu.toString(), evidence: `${mr.json.sources.length} source files` });
            if (withSrc) for (const c of mr.json.sourcesContent as string[]) if (typeof c === "string") scanSecrets(c, mu.pathname, 1);
          }
        }
      }
    }
  }
  if (endpoints.size) notes.push(`API paths referenced in JavaScript (${endpoints.size}): ${[...endpoints].slice(0, 12).join(", ")}${endpoints.size > 12 ? ", …" : ""}`);

  for (const hit of libHits.values()) {
    const adv = advisoriesFor(hit);
    if (!adv.length) continue;
    const sev = worst(adv);
    add("site/vulnerable-library", `${hit.lib.name}@${hit.version}`, { title: `Outdated ${hit.lib.name} ${hit.version} has known vulnerabilities`, severity: sev === "critical" ? "critical" : sev, confidence: hit.via === "banner" ? 0.9 : 0.8, what: `${hit.where} → ${hit.lib.name} ${hit.version}. ${adv.map((a) => `${a.id}: ${a.summary} (fixed in ${a.fixed})`).join("; ")}. Fix: upgrade, or remove the library if unused. (Curated list; run with --online for OSV.dev coverage.)`, impact: "Known, public exploit techniques apply to this version.", cwe: "CWE-1104", url: hit.where, evidence: adv.map((a) => a.id).join(", ") });
  }

  const evil = "https://vibepatch-probe.invalid";
  const cors = await req(final, { headers: { origin: evil } });
  const aco = cors.headers.get("access-control-allow-origin"), acc = cors.headers.get("access-control-allow-credentials");
  if (aco === evil) add("site/cors-reflective", "reflect", { title: acc === "true" ? "CORS reflects any Origin and allows credentials" : "CORS reflects arbitrary Origins", severity: acc === "true" ? "high" : "low", what: `A request with Origin: ${evil} was answered with Access-Control-Allow-Origin: ${aco}${acc === "true" ? " and Allow-Credentials: true" : ""}. Fix: allow only an explicit list of origins.`, impact: acc === "true" ? "Any website can read authenticated responses on behalf of a logged-in visitor." : "Any website can read this response (fine for public data only).", cwe: "CWE-942", evidence: `ACAO: ${aco}`, reproduce: curl(final, `-H "Origin: ${evil}"`) });
  else if (aco === "*" && acc === "true") add("site/cors-wildcard-creds", "wild", { title: "CORS wildcard combined with credentials", severity: "medium", what: "ACAO: * together with Allow-Credentials: true is invalid and indicates a misconfiguration.", impact: "Browsers reject it, but it signals a broken CORS setup.", cwe: "CWE-942" });
  const nullCors = await req(final, { headers: { origin: "null" } });
  if (nullCors.headers.get("access-control-allow-origin") === "null") add("site/cors-null", "null", { title: "CORS allows the null origin", severity: nullCors.headers.get("access-control-allow-credentials") === "true" ? "high" : "low", what: "Origin: null is trusted; sandboxed iframes and local files can send it.", impact: "Attackers can read responses from a sandboxed iframe.", cwe: "CWE-942", evidence: "ACAO: null" });

  const opt = await req(final, { method: "OPTIONS" });
  const allow = (opt.headers.get("allow") ?? "").toUpperCase();
  if (/\bTRACE\b/.test(allow)) add("site/trace", "trace", { title: "HTTP TRACE is enabled", severity: "low", what: "The server advertises TRACE (Allow: " + allow + "). Fix: disable it (Apache: TraceEnable off).", impact: "Cross-site tracing can expose HttpOnly cookies on old browsers.", cwe: "CWE-16", evidence: allow });
  if (/\b(PUT|DELETE)\b/.test(allow) && isHttps) add("site/dangerous-methods", "methods", { title: "PUT/DELETE advertised on a public page", severity: "medium", what: `Allow: ${allow}. A static site should not accept PUT or DELETE.`, impact: "May allow file upload or deletion if the server honours them.", cwe: "CWE-650", evidence: allow });

  const rand = crypto.randomBytes(6).toString("hex");
  const baseline = await req(`${origin}/vibepatch-${rand}.txt`);
  const baseline2 = await req(`${origin}/.vibepatch-${rand}/x`);
  const sig = (r: HttpResult) => `${r.status}:${r.text.length}`;
  const softAll = baseline.status === 200;
  if (softAll) notes.push("The site returns 200 for unknown URLs (single-page-app fallback); exposed-file results are validated by file contents, not status.");
  for (const spec of PATHS) {
    if (spec.deep && !opts.deep) continue;
    if (!spec.title) continue;
    const url = origin + spec.path;
    const r = await req(url);
    if (!r.status || r.status === 0) continue;
    if (softAll && (sig(r) === sig(baseline) || sig(r) === sig(baseline2))) continue; // identical to the SPA fallback
    if (spec.test(r)) add("site/exposed-file", spec.path, { title: spec.title, severity: spec.sev, what: `${spec.what} URL: ${url}. Fix: remove the file from the web root or block it in the server config.`, impact: spec.sev === "critical" ? "Direct compromise: attackers download secrets or the source and use them immediately." : "Information that helps attackers plan a targeted attack.", cwe: spec.cwe, url, evidence: `HTTP ${r.status}, ${r.text.length} bytes, content-type ${r.headers.get("content-type") ?? "?"}`, reproduce: curl(url) });
  }
  const sec = await req(`${origin}/.well-known/security.txt`);
  const secOk = sec.status === 200 && /^Contact:/mi.test(sec.text);
  if (!secOk) notes.push("No /.well-known/security.txt (RFC 9116). Adding one tells researchers how to report vulnerabilities to you.");
  const robots = await req(`${origin}/robots.txt`);
  if (robots.status === 200 && /^(user-agent|disallow)/mi.test(robots.text)) {
    const dis = [...robots.text.matchAll(/^\s*Disallow:\s*(\S+)/gim)].map((m) => m[1]).filter((p) => /(admin|backup|private|internal|secret|config|staging|dev|test|db|sql|\.env|\.git)/i.test(p));
    if (dis.length) add("site/robots-sensitive", "robots", { title: "robots.txt advertises sensitive-looking paths", severity: "info", what: `robots.txt lists: ${dis.slice(0, 8).join(", ")}. robots.txt is public and tells attackers exactly where to look; protect these with authentication instead of hiding them.`, impact: "Reveals hidden areas.", cwe: "CWE-200", url: `${origin}/robots.txt` });
  }

  for (const b of [...bucketUrls].slice(0, 5)) {
    const root = b.replace(/^(https?:\/\/(?:[^/]+\/[^/]+|[^/]+)).*/, "$1");
    const r = await req(root + "/");
    if (r.status === 200 && /<ListBucketResult|<EnumerationResults/.test(r.text)) add("site/bucket-listing", root, { title: "Cloud storage bucket allows public listing", severity: "high", what: `${root}/ lists its contents to anyone. Fix: disable public listing / block public access on the bucket.`, impact: "Every file name is enumerable and downloadable.", cwe: "CWE-732", url: root, evidence: "bucket listing XML returned", reproduce: curl(root + "/") });
  }

  if (isHttps && opts.tls) {
    try {
      const info = await opts.tls(host, Number(finalUrl.port || 443));
      for (const i of analyzeCert(info, host)) add("site/tls", i.id, { title: i.title, severity: i.severity, what: i.what, impact: i.impact, cwe: "CWE-295", evidence: i.evidence });
    } catch (e: any) { notes.push(`TLS check failed: ${e?.message ?? e}`); }
  }
  if (opts.dns && !/^\d+\.\d+\.\d+\.\d+$/.test(host) && host !== "localhost") {
    try {
      const apex = host.split(".").slice(-2).join(".");
      for (const i of await analyzeDns(opts.dns, apex, host)) add("site/dns", i.id, { title: i.title, severity: i.severity, what: i.what, impact: i.impact, cwe: i.cwe, evidence: i.evidence });
    } catch (e: any) { notes.push(`DNS check failed: ${e?.message ?? e}`); }
  }

  let suggestedCsp: SiteReport["suggestedCsp"];
  if (html) suggestedCsp = buildCsp({ ...cspIn, connectHosts: [] });

  const seen = new Set<string>();
  const uniq = findings.filter((f) => (seen.has(f.id) ? false : (seen.add(f.id), true)));
  return { url: opts.url, findings: uniq, notes, refused, requests, suggestedCsp, pages: [...new Set(pages)] };
}

export { hostOf };
