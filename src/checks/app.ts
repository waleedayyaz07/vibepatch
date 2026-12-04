import type { Check, Finding } from "../core/types.js";
import { loc, makeId } from "../core/util.js";
import { lineOf } from "../core/project.js";
import { isClientFile } from "../core/project.js";
import type { Handler } from "../model/appModel.js";

const label = (h: Handler) => (h.kind === "server-action" ? `server action ${h.name}()` : h.route ? `${h.method ?? ""} ${h.route}`.trim() : h.name);

function insideString(text: string, idx: number): boolean {
  const start = text.lastIndexOf("\n", idx) + 1;
  const before = text.slice(start, idx);
  for (const q of ['"', "'"]) if ((before.match(new RegExp(`(?<!\\\\)${q}`, "g")) ?? []).length % 2 === 1) return true;
  return false;
}

export const webhookUnverified: Check = {
  id: "webhook/unverified",
  title: "Webhooks that trust unsigned requests",
  run({ model }) {
    const out: Finding[] = [];
    for (const h of model.handlers) {
      if (!h.isWebhookLike || h.verifiesWebhook || !h.readsBody) continue;
      if (h.kind === "server-action") continue;
      // a route behind a logged-in user check (e.g. "settings/inbound-webhooks") manages webhooks; it does not receive them
      if (h.hasAuth && !/authorization|x-api-key|cron|secret/i.test(h.authEvidence ?? "")) continue;
      const stripe = /stripe/i.test(h.file + (h.route ?? ""));
      const power = h.dbCalls.some((c) => c.op !== "select" && c.op !== "other") || h.usesServiceRole;
      out.push({
        id: makeId("webhook/unverified", h.file, h.name),
        checkId: "webhook/unverified",
        title: `${label(h)} accepts webhook calls without verifying the signature`,
        severity: power ? "critical" : "high", confidence: 0.7,
        locations: [{ file: h.file, line: h.line, snippet: label(h) }],
        what: `This looks like a ${stripe ? "Stripe " : ""}webhook handler but it never checks the provider's signature${stripe ? " (stripe.webhooks.constructEvent)" : ""}.`,
        impact: power ? "Anyone can POST a fake 'payment succeeded' / 'subscription active' event and your server will write it to the database - free upgrades, fake orders, credit top-ups." : "Anyone can send forged events to your endpoint.",
        why: "Webhooks 'work' in testing without verification, so assistants skip it; the check needs the raw request body, which frameworks make awkward.",
        cwe: "CWE-345",
        agentRule: "Webhook handlers must verify the provider's signature using the raw body (stripe.webhooks.constructEvent with STRIPE_WEBHOOK_SECRET) before reading the event.",
        fix: {
          summary: "Manual: verify the signature before using the event",
          risk: "review", mayBreak: "Unsigned requests (including your own curl tests) will be rejected.",
          edits: [],
          manualSteps: stripe ? [
            "const sig = req.headers.get('stripe-signature')!; const raw = await req.text();",
            "const event = stripe.webhooks.constructEvent(raw, sig, process.env.STRIPE_WEBHOOK_SECRET!);",
            "Use `event` (not the parsed JSON body) from then on and return 400 if constructEvent throws.",
          ] : ["Verify the provider's HMAC/signature header with a constant-time comparison against the raw body before trusting the payload."],
        },
      });
    }
    return out;
  },
};

export const clientPrice: Check = {
  id: "payments/client-trusted-price",
  title: "Prices taken from the browser",
  run({ model }) {
    const out: Finding[] = [];
    for (const s of model.sinks) {
      if (s.kind !== "client-price" || !s.tainted) continue;
      out.push({
        id: makeId("payments/client-trusted-price", s.file, s.line),
        checkId: "payments/client-trusted-price",
        title: "Payment amount comes from the request",
        severity: "critical", confidence: 0.75,
        locations: [{ file: s.file, line: s.line, snippet: s.snippet }],
        what: "The amount/unit_amount sent to Stripe is read from data the browser supplies.",
        impact: "A buyer can edit the request and pay $0.01 for anything - or negative amounts for refunds.",
        why: "It's the shortest way to wire a checkout button; assistants rarely add the server-side price lookup.",
        cwe: "CWE-602",
        agentRule: "Never take prices or amounts from the client. Look the price up server-side from your own database or from a Stripe Price ID you control.",
        fix: { summary: "Manual: compute the amount on the server", risk: "review", mayBreak: "Clients must send only product IDs and quantities.", edits: [], manualSteps: ["Look up the product by id in your database (or use a Stripe price id you own) and compute the amount server-side."] },
      });
    }
    return out;
  },
};

const LLM_ENV = /(OPENAI|ANTHROPIC|GEMINI|GOOGLE_AI|GROQ|MISTRAL|COHERE|OPENROUTER|REPLICATE|ELEVENLABS|TOGETHER|DEEPSEEK|XAI|PERPLEXITY)[A-Z_]*(KEY|TOKEN|SECRET)/i;

export const aiKeyInClient: Check = {
  id: "ai/key-in-client",
  title: "AI provider keys reachable from the browser",
  run({ model, project }) {
    const out: Finding[] = [];
    for (const u of model.envUses) {
      if (!LLM_ENV.test(u.name)) continue;
      if (!u.isClient && !/^(NEXT_PUBLIC_|VITE_|REACT_APP_|PUBLIC_|EXPO_PUBLIC_)/.test(u.name)) continue;
      out.push({
        id: makeId("ai/key-in-client", u.file, u.line, u.name),
        checkId: "ai/key-in-client",
        title: `AI key ${u.name} is used in browser code`,
        severity: "critical", confidence: 0.85,
        locations: [{ file: u.file, line: u.line, snippet: u.name }],
        what: `${u.file} runs in the browser and reads ${u.name}, so the key is shipped inside the page's JavaScript.`,
        impact: "Anyone can copy the key from DevTools and run unlimited requests on your account; bills of thousands of dollars within hours are common.",
        why: "Calling the model straight from the frontend is the simplest thing that works, and assistants often add `dangerouslyAllowBrowser: true` to make it run.",
        cwe: "CWE-200",
        agentRule: "AI provider keys must stay on the server. The browser calls your own authenticated, rate-limited API route, which calls the provider.",
        fix: { summary: "Manual: proxy AI calls through an authenticated server route", risk: "risky", mayBreak: "The UI must call your new route instead of the provider.", edits: [], manualSteps: ["Rotate the exposed key immediately.", "Create an API route that checks the user, rate-limits, sets max_tokens, and calls the provider with a server-only env var."] },
      });
    }
    const seen = new Set<string>();
    for (const f of project.files) {
      if (!/\.(ts|tsx|js|jsx)$/.test(f.ext) || !isClientFile(project, f)) continue;
      const m = /dangerouslyAllowBrowser\s*:\s*true|fetch\(\s*["'`]https:\/\/api\.(openai|anthropic)\.com/.exec(f.text);
      if (!m) continue;
      const l = loc(f.path, f.text, m.index);
      const k = f.path + l.line;
      if (seen.has(k) || out.some((o) => o.locations[0].file === f.path)) continue;
      seen.add(k);
      out.push({
        id: makeId("ai/key-in-client", f.path, l.line, "direct"),
        checkId: "ai/key-in-client",
        title: "Browser code calls an AI provider directly",
        severity: "high", confidence: 0.8, locations: [l],
        what: "Client-side code talks to the AI provider API directly, which requires an API key in the browser.",
        impact: "The key is visible to every visitor and can be abused on your bill.",
        cwe: "CWE-200",
        agentRule: "Never call AI provider APIs from client code; use an authenticated server route.",
      });
    }
    return out;
  },
};

export const aiEndpoints: Check = {
  id: "ai/endpoint-abuse",
  title: "AI endpoints open to cost abuse and prompt injection",
  run({ model }) {
    const out: Finding[] = [];
    for (const h of model.handlers) {
      if (!h.llmCalls.length) continue;
      const unauth = !h.hasAuth && !h.authViaMiddleware;
      const noLimit = !h.hasRateLimit;
      const noMax = h.llmCalls.some((c) => !c.hasMaxTokens);
      if (unauth) {
        out.push({
          id: makeId("ai/endpoint-abuse", h.file, h.name, "open"),
          checkId: "ai/endpoint-abuse",
          title: `${label(h)} lets anyone call an AI model on your account${noLimit ? " with no rate limit" : ""}`,
          severity: noLimit ? "high" : "medium", confidence: noLimit ? 0.75 : 0.6,
          locations: [{ file: h.file, line: h.llmCalls[0].line, snippet: label(h) }],
          what: `This endpoint calls ${h.llmCalls[0].vendor} without checking who the caller is${noLimit ? " and without any rate limiting" : ""}${noMax ? ", and the call has no max_tokens cap" : ""}.`,
          impact: "Anyone who finds the URL can run unlimited requests at your expense (or use your key as a free proxy). Stolen-API-key style bills of thousands of dollars happen this way.",
          why: "AI-generated chat endpoints are usually written for the demo path and ship without auth, quotas or an output cap.",
          cwe: "CWE-770",
          agentRule: "Every AI endpoint needs authentication, per-user rate limiting and a max_tokens cap.",
        });
      } else if (noLimit || noMax) {
        out.push({
          id: makeId("ai/endpoint-abuse", h.file, h.name, "limits"),
          checkId: "ai/endpoint-abuse",
          title: `${label(h)} calls an AI model with no ${noLimit ? "rate limit" : "output cap"}${noLimit && noMax ? " or output cap" : ""}`,
          severity: "medium", confidence: 0.6,
          locations: [{ file: h.file, line: h.llmCalls[0].line, snippet: label(h) }],
          what: `${noLimit ? "Nothing limits how often one user can call this. " : ""}${noMax ? "The model call has no max_tokens, so one request can produce a very long (expensive) answer." : ""}`,
          impact: "A single logged-in account - or a leaked session - can burn through your AI credits with a loop.",
          cwe: "CWE-770",
          agentRule: "Every AI endpoint needs per-user rate limiting and a max_tokens cap.",
        });
      }
      const writes = h.dbCalls.some((c) => c.op !== "select" && c.op !== "other");
      for (const c of h.llmCalls) {
        if (c.taintedPrompt && (writes || h.usesServiceRole)) {
          out.push({
            id: makeId("ai/endpoint-abuse", h.file, h.name, "injection", c.line),
            checkId: "ai/endpoint-abuse",
            title: `User text goes into an AI prompt in ${label(h)}, and the same code can write data`,
            severity: "medium", confidence: 0.4,
            locations: [{ file: h.file, line: c.line, snippet: `${c.vendor} call with request data` }],
            what: "Request data is placed in the model prompt, and this handler also writes to the database or uses elevated credentials.",
            impact: "Prompt injection: text from a user (or from a web page/email the model reads) can instruct the model to produce output that your code then acts on.",
            cwe: "CWE-77",
            agentRule: "Treat model output as untrusted input: validate it with a schema and never let it choose tables, ids or privileges.",
          });
        }
      }
    }
    return out;
  },
};

const POPULAR = ["react", "react-dom", "next", "express", "lodash", "axios", "typescript", "tailwindcss", "zod", "prisma", "stripe", "openai", "mongoose", "jsonwebtoken", "bcrypt", "bcryptjs", "dotenv", "cors", "uuid", "moment", "dayjs", "webpack", "vite", "eslint", "prettier", "jest", "vitest", "framer-motion", "socket.io", "redux", "zustand", "supabase", "firebase", "passport", "nodemailer", "multer", "helmet", "chalk", "commander", "yargs", "inquirer", "request", "async", "underscore", "jquery", "bootstrap", "vue", "angular", "svelte", "nuxt", "styled-components", "classnames", "clsx", "date-fns", "sharp", "cheerio", "puppeteer", "playwright", "ws", "pg", "mysql2", "redis", "ioredis", "graphql", "apollo-server", "body-parser", "cookie-parser", "express-session", "morgan", "colors", "debug", "ora", "node-fetch", "cross-env", "rimraf", "nodemon", "ts-node", "tsx", "@supabase/supabase-js", "@anthropic-ai/sdk", "@stripe/stripe-js", "react-router-dom", "react-query", "swr", "mongodb", "sequelize", "knex", "drizzle-orm", "hono", "fastify", "koa", "next-auth", "bcrypt", "crypto-js", "ethers", "web3", "solana", "tensorflow", "three", "d3", "chart.js", "recharts", "formik", "yup", "joi", "ajv"];

function lev(a: string, b: string): number {
  const m = a.length, n = b.length;
  if (Math.abs(m - n) > 2) return 3;
  const dp = Array.from({ length: m + 1 }, (_, i) => [i, ...Array(n).fill(0)] as number[]);
  for (let j = 0; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++) for (let j = 1; j <= n; j++)
    dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
  return dp[m][n];
}

// genuine, widely used packages that happen to be one edit away from another popular package
const REAL_LOOKALIKES = new Set(["mysql", "tslint", "moment", "pg-promise", "redis", "ioredis", "node-fetch", "cross-fetch", "isomorphic-fetch", "bcrypt", "bcryptjs", "dotenv", "debug", "colors", "chalk", "lodash", "underscore", "express", "koa", "hapi", "joi", "yup", "zod", "ava", "mocha", "jest", "jasmine", "nodemon", "prettier", "eslint", "tslib", "rxjs", "react", "preact", "vue", "svelte", "sass", "less", "stylus", "pug", "jade", "ejs", "hbs", "handlebars", "mustache", "nunjucks", "uuid", "nanoid", "cuid", "axios", "got", "ky", "superagent", "request", "needle", "undici", "ws", "socket.io", "sockjs", "formidable", "multer", "busboy", "jsonwebtoken", "jose", "passport", "mongodb", "mongoose", "sequelize", "knex", "typeorm", "prisma", "drizzle-orm"]);
export const typosquat: Check = {
  id: "deps/typosquat",
  title: "Dependencies that look like typos of popular packages",
  run({ project }) {
    const out: Finding[] = [];
    const popular = new Set(POPULAR);
    for (const f of project.files) {
      if (!/(^|\/)package\.json$/.test(f.path)) continue;
      let j: any;
      try { j = JSON.parse(f.text); } catch { continue; }
      const all: Record<string, string> = { ...j.dependencies, ...j.devDependencies };
      for (const name of Object.keys(all)) {
        if (popular.has(name) || name.startsWith("@types/") || REAL_LOOKALIKES.has(name)) continue;
        const bare = name.replace(/^@[^/]+\//, "");
        if (name.startsWith("@") && !popular.has(name)) continue; // scoped: too noisy
        if (bare.length < 5) continue;
        const hit = POPULAR.find((p) => !p.startsWith("@") && lev(bare, p) === 1 && Math.abs(p.length - bare.length) <= 1 && p.length >= 5);
        if (!hit) continue;
        const idx = f.text.indexOf(`"${name}"`);
        out.push({
          id: makeId("deps/typosquat", f.path, name),
          checkId: "deps/typosquat",
          title: `"${name}" is one character away from "${hit}"`,
          severity: "high", confidence: 0.5,
          locations: [{ file: f.path, line: lineOf(f.text, Math.max(0, idx)), snippet: `"${name}": "${all[name]}"` }],
          what: `The package "${name}" has a name almost identical to the popular package "${hit}".`,
          impact: "Typosquatted packages run install scripts and code on your machine and servers; they steal environment variables and keys. AI assistants sometimes suggest misspelled or non-existent package names that attackers then register.",
          cwe: "CWE-1357",
          subject: { name, popular: hit },
          agentRule: "Only install packages you have verified exist on npm with real download counts; double-check spelling against the official docs.",
          fix: { summary: `Verify "${name}" or replace it with "${hit}"`, risk: "review", mayBreak: "If the package was intentional, keep it and ignore this finding.", edits: [], manualSteps: [`Run: npm view ${name}   (check publisher, age and weekly downloads)`, `If you meant "${hit}": npm uninstall ${name} && npm install ${hit}`] },
        });
      }
    }
    return out;
  },
};

export const depHygiene: Check = {
  id: "deps/hygiene",
  title: "Dependency hygiene",
  run({ project }) {
    const out: Finding[] = [];
    for (const f of project.files) {
      if (!/(^|\/)package\.json$/.test(f.path)) continue;
      let j: any; try { j = JSON.parse(f.text); } catch { continue; }
      const all: Record<string, string> = { ...j.dependencies, ...j.devDependencies };
      for (const [name, ver] of Object.entries(all)) {
        if (/^(latest|\*|x)$/i.test(String(ver)) || /^(git|http|https|github:|file:)/i.test(String(ver))) {
          const idx = f.text.indexOf(`"${name}"`);
          out.push({
            id: makeId("deps/hygiene", f.path, name),
            checkId: "deps/hygiene",
            title: `"${name}" uses an unpinned or remote version (${ver})`,
            severity: "low", confidence: 0.8,
            locations: [{ file: f.path, line: lineOf(f.text, Math.max(0, idx)), snippet: `"${name}": "${ver}"` }],
            what: "The version isn't fixed to a released, reviewed number.",
            impact: "A compromised or buggy new release (or whatever is at that URL today) is installed automatically on your next build.",
            cwe: "CWE-829",
          });
        }
      }
      const scripts = j.scripts ?? {};
      for (const k of ["preinstall", "postinstall", "install"]) {
        if (scripts[k] && /(curl|wget|powershell|eval|base64|\|\s*sh|\|\s*bash)/i.test(String(scripts[k]))) {
          out.push({
            id: makeId("deps/hygiene", f.path, k),
            checkId: "deps/hygiene",
            title: `package.json ${k} script downloads or executes remote code`,
            severity: "high", confidence: 0.7,
            locations: [{ file: f.path, snippet: `${k}: ${String(scripts[k]).slice(0, 100)}` }],
            what: "An install-time script fetches or evaluates code from elsewhere.",
            impact: "Install scripts run with your user's privileges on every machine and CI run; this is the main way malicious packages spread.",
            cwe: "CWE-829",
          });
        }
      }
    }
    if (project.files.some((f) => f.path === "package.json") && !project.stack.packageManager) {
      out.push({
        id: makeId("deps/hygiene", "lockfile"),
        checkId: "deps/hygiene",
        title: "No lockfile found",
        severity: "low", confidence: 0.7,
        locations: [{ file: "package.json" }],
        what: "There's no package-lock.json / pnpm-lock.yaml / yarn.lock.",
        impact: "Every install may pull different dependency versions, including freshly compromised ones.",
        cwe: "CWE-1104",
      });
    }
    return out;
  },
};

export const taintedSinks: Check = {
  id: "web/dangerous-sinks",
  title: "Request data reaching dangerous functions",
  run({ model }) {
    const out: Finding[] = [];
    const meta: Record<string, { title: string; sev: Finding["severity"]; impact: string; cwe: string; rule: string }> = {
      exec: { title: "Request data reaches a shell command", sev: "critical", impact: "Remote command execution: an attacker runs any command on your server.", cwe: "CWE-78", rule: "Never build shell commands from user input; use execFile with an argument array and an allow-list." },
      eval: { title: "Request data reaches eval()", sev: "critical", impact: "Remote code execution on your server.", cwe: "CWE-95", rule: "Never use eval/new Function with user data." },
      "raw-sql": { title: "Request data is concatenated into raw SQL", sev: "critical", impact: "SQL injection: attackers read or destroy your whole database.", cwe: "CWE-89", rule: "Use parameterized queries / the query builder; never interpolate user input into SQL." },
      ssrf: { title: "Server fetches a URL chosen by the caller", sev: "high", impact: "Server-side request forgery: attackers make your server call internal services or cloud metadata endpoints (169.254.169.254) and read the answers.", cwe: "CWE-918", rule: "Validate outbound URLs against an allow-list of hosts; never fetch arbitrary user-supplied URLs." },
      path: { title: "File path comes from the request", sev: "high", impact: "Path traversal: `../../.env` style paths let attackers read or overwrite files on the server.", cwe: "CWE-22", rule: "Resolve user-supplied file names against a fixed directory and reject anything that escapes it." },
      nosql: { title: "Request data is used directly as a database query filter", sev: "high", impact: "NoSQL operator injection: sending {\"$ne\": null} instead of a string can bypass a login check or read other users' records.", cwe: "CWE-943", rule: "Convert request values to strings (String(x)) or validate them with a schema before using them in a Mongo query; never pass req.body straight to find/update." },
      xxe: { title: "XML from the request is parsed with entity expansion on", sev: "high", impact: "XML external entity injection: attackers read local files or make your server call internal URLs.", cwe: "CWE-611", rule: "Do not enable noent when parsing XML you did not write; disable DTD and external entity loading." },
      "html-reflect": { title: "Request data is written into an HTML response without escaping", sev: "high", impact: "Reflected cross-site scripting: a crafted link runs the attacker's script in your visitors' browsers, with their logins.", cwe: "CWE-79", rule: "Escape request data before putting it in HTML (or use a template engine with auto-escaping); never build HTML with string concatenation." },
      redirect: { title: "Redirect target comes from the request", sev: "medium", impact: "Open redirect: your trusted domain can be used in phishing links that bounce victims to a fake login page.", cwe: "CWE-601", rule: "Only redirect to relative paths or an allow-list of hosts." },
    };
    for (const s of model.sinks) {
      if (!s.tainted) continue;
      const m = meta[s.kind];
      if (!m) continue;
      out.push({
        id: makeId("web/dangerous-sinks", s.file, s.line, s.kind),
        checkId: "web/dangerous-sinks",
        title: m.title, severity: m.sev, confidence: 0.65,
        locations: [{ file: s.file, line: s.line, snippet: s.snippet }],
        what: `A value that originates in the HTTP request (query, body, params or form data) is passed to a dangerous function without visible validation.`,
        impact: m.impact, cwe: m.cwe, agentRule: m.rule, subject: { kind: s.kind },
      });
    }
    return out;
  },
};

export const dangerousHtml: Check = {
  id: "web/dangerous-html",
  title: "Unsanitized HTML injection",
  run({ project }) {
    const out: Finding[] = [];
    for (const f of project.files) {
      if (!/\.(tsx|jsx|vue|svelte|js|ts)$/.test(f.ext)) continue;
      const re = /dangerouslySetInnerHTML\s*=\s*\{\{\s*__html:\s*([^}]+?)\s*\}\}/g;
      let m: RegExpExecArray | null;
      while ((m = re.exec(f.text))) {
        const expr = m[1].trim().replace(/,$/, "");
        if (/^["'`][^"'`${]*["'`]$/.test(expr) || /sanitize|DOMPurify|xss\(|escape/i.test(expr) || /JSON\.stringify/.test(expr)) continue;
        if (/sanitize|DOMPurify/.test(f.text)) continue;
        // translated UI strings and ALL_CAPS constants are authored in the repo, not request data
        if (/^(?:await\s+)?(?:t|tr|i18n\.t|intl\.formatMessage|getTranslations?|translate)\(\s*["'`]/.test(expr) || /^[A-Z][A-Z0-9_]{3,}$/.test(expr)) continue;
        // output of a syntax highlighter (shiki/prism/hljs) is already escaped
        if (/highlight|shiki|prism|hljs|syntax/i.test(expr) && /shiki|prism|hljs|highlight\.js|codeToHtml|highlightAuto|refractor/i.test(f.text)) continue;
        // a module-level constant that is a plain string/template without substitutions is not attacker-controlled
        if (/^[A-Za-z_$][\w$]*$/.test(expr)) {
          const d = new RegExp(`(?:^|\\n)(?:export\\s+)?const\\s+${expr}\\s*(?::[^=\\n]+)?=\\s*(["'\`])`).exec(f.text);
          if (d) {
            const q = d[1]; let k = d.index + d[0].length; let body = "";
            for (; k < f.text.length; k++) { const c = f.text[k]; if (c === "\\") { body += f.text.slice(k, k + 2); k++; continue; } if (c === q) break; body += c; }
            const subs = [...body.matchAll(/\$\{([^}]*)\}/g)].map((x) => x[1].trim());
            const constant = (id: string) => /^[A-Z][A-Z0-9_]*$/.test(id) && new RegExp(`(?:^|\\n)(?:export\\s+)?const\\s+${id}\\s*(?::[^=\\n]+)?=\\s*["'][^"'\\n$]*["']`).test(f.text);
            if (subs.every(constant)) continue;
          }
        }
        const hm = /^([A-Za-z_$][\w$]*)\(/.exec(expr);
        const localHelper = !!hm && new RegExp(`(?:function\\s+${hm[1]}\\b|(?:const|let)\\s+${hm[1]}\\s*=)`).test(f.text);
        const l = loc(f.path, f.text, m.index);
        const firstLine = f.text.split("\n")[0];
        const anchor = /^\s*["']use (client|server)["'];?\s*$/.test(firstLine) ? firstLine : f.text.split("\n").find((x) => /^import /.test(x)) ?? firstLine;
        out.push({
          id: makeId("web/dangerous-html", f.path, l.line),
          checkId: "web/dangerous-html",
          title: "HTML rendered from a variable without sanitizing",
          severity: localHelper ? "medium" : "high", confidence: localHelper ? 0.4 : 0.55, locations: [l],
          what: `\`${expr.slice(0, 60)}\` is injected as raw HTML.`,
          impact: "If any part of that string comes from users (comments, profiles, AI output, URLs), an attacker can run JavaScript in other people's browsers (XSS) and steal their sessions.",
          why: "dangerouslySetInnerHTML is the quickest way to render markdown/HTML from a model or database.",
          cwe: "CWE-79",
          agentRule: "Sanitize any HTML with DOMPurify before dangerouslySetInnerHTML, or render markdown with a safe library.",
          fix: {
            summary: "Wrap the HTML in DOMPurify.sanitize()",
            risk: "review", mayBreak: "Scripts, inline event handlers and unusual tags inside the HTML are stripped.",
            edits: [
              { file: f.path, find: m[0], replace: m[0].replace(`__html: ${expr}`, `__html: DOMPurify.sanitize(${expr})`) },
              { file: f.path, find: anchor, replace: `${anchor}\nimport DOMPurify from "isomorphic-dompurify";` },
            ],
            manualSteps: ["Install the sanitizer: npm install isomorphic-dompurify"],
          },
        });
      }
    }
    return out;
  },
};

export const webHygiene: Check = {
  id: "web/hygiene",
  title: "Common web security mistakes",
  run({ project }) {
    const out: Finding[] = [];
    for (const f of project.files) {
      if (/(^|\/)next\.config\.(js|mjs|ts)$/.test(f.path)) {
        const m = /productionBrowserSourceMaps\s*:\s*true/.exec(f.text);
        if (m) out.push({
          id: makeId("web/hygiene", f.path, "sourcemaps"), checkId: "web/hygiene",
          title: "Production source maps are published", severity: "low", confidence: 0.9, locations: [loc(f.path, f.text, m.index)],
          what: "Your original source code is shipped alongside the minified bundles.",
          impact: "Attackers read your code, comments and API structure with ease, making every other bug easier to find.",
          cwe: "CWE-540",
          fix: { summary: "Disable production browser source maps", risk: "safe", mayBreak: "Browser error stack traces in production will be minified.", edits: [{ file: f.path, find: m[0], replace: "productionBrowserSourceMaps: false" }] },
        });
      }
      if (!/\.(ts|tsx|js|jsx|mjs)$/.test(f.ext)) continue;
      let m: RegExpExecArray | null;
      const wild = /(Access-Control-Allow-Origin["']?\s*[:,]\s*["']\*["'])|(origin\s*:\s*["']\*["'])/.exec(f.text);
      if (wild) {
        const creds = /credentials\s*:\s*true|Access-Control-Allow-Credentials/i.test(f.text);
        out.push({
          id: makeId("web/hygiene", f.path, "cors"), checkId: "web/hygiene",
          title: creds ? "CORS allows any origin with credentials" : "CORS allows any origin", severity: creds ? "medium" : "low", confidence: creds ? 0.6 : 0.5, locations: [loc(f.path, f.text, wild.index)],
          what: "Cross-origin requests from any website are allowed.",
          impact: creds ? "Browsers refuse '*' together with credentials, so this is probably a misconfiguration; if the origin is echoed back instead, any website a logged-in user visits can call your API as them." : "Any website can call this API from visitors' browsers. That is the normal setting for public data and for APIs that use a Bearer token instead of cookies (Supabase's own edge-function template does it); only a problem if the API relies on cookies.",
          cwe: "CWE-942",
        });
      }
      if ((m = /(?:res\.cookie|cookies\(\)\.set|cookieStore\.set|setCookie)\s*\(\s*["'`]([^"'`]*(?:token|session|auth|jwt)[^"'`]*)["'`][^;]*?\)/is.exec(f.text))) {
        const call = m[0];
        if (/httpOnly\s*:\s*false/.test(call) || (!/httpOnly/.test(call) && !/cookies\(\)\.set\(\{/.test(call))) {
          out.push({
            id: makeId("web/hygiene", f.path, "cookie"), checkId: "web/hygiene",
            title: `Cookie "${m[1]}" is readable by JavaScript`, severity: "medium", confidence: 0.55, locations: [loc(f.path, f.text, m.index)],
            what: "A session/token cookie is set without HttpOnly.",
            impact: "Any XSS bug becomes account takeover because scripts can read and exfiltrate the token.",
            cwe: "CWE-1004",
          });
        }
      }
      if ((m = /localStorage\.setItem\(\s*["'`][^"'`]*(token|jwt|secret|password)[^"'`]*["'`]/i.exec(f.text))) {
        out.push({
          id: makeId("web/hygiene", f.path, "localstorage"), checkId: "web/hygiene",
          title: "Auth token stored in localStorage", severity: "low", confidence: 0.6, locations: [loc(f.path, f.text, m.index)],
          what: "Tokens in localStorage are readable by any script on the page.",
          impact: "A single XSS flaw (or a compromised third-party script) steals every user's session.",
          cwe: "CWE-922",
        });
      }
      // typeof x.password === "string" is a type test, and comparing with a placeholder like CHANGE-ME is a guard, not a login
      const pwMatches = [...f.text.matchAll(/(typeof\s+)?[\w.?\[\]]*\b(password|passwd|pwd|secret|adminPassword)\s*={2,3}\s*["'`]([^"'`]{3,})["'`]/gi)].filter((x) => !x[1] && !/^(string|number|boolean|object|undefined|function|symbol|bigint)$/.test(x[3]) && !/^(change[-_ ]?me|changeme|todo|your[-_ ].*|placeholder|example|xxx+)$/i.test(x[3]));
      if ((m = pwMatches[0] ?? null) && !/(^|\/)(test|tests|__tests__)\//.test(f.path)) {
        out.push({
          id: makeId("web/hygiene", f.path, "hardcoded-pass"), checkId: "web/hygiene",
          title: "Password compared against a literal string", severity: "high", confidence: 0.6, locations: [loc(f.path, f.text, m.index)],
          what: "Authentication is done by comparing input to a hard-coded value in the code.",
          impact: "Anyone who can read the code (or the bundle, if it's client-side) knows the password.",
          cwe: "CWE-798",
        });
      }
      if ((m = [...f.text.matchAll(/(jwt\.sign\([^)]*?,\s*(?:process\.env\.\w+\s*(?:\|\||\?\?)\s*)?["'`](secret|changeme|supersecret|jwt[_-]?secret|your[_-]?secret|password|123456|test)["'`])/gi)].find((x) => { const ls = f.text.lastIndexOf("\n", x.index) + 1; return !/^\s*(\/\/|\*|\/\*|#)/.test(f.text.slice(ls, x.index + 1)); }) ?? null)) {
        out.push({
          id: makeId("web/hygiene", f.path, "weak-jwt"), checkId: "web/hygiene",
          title: "JWTs signed with a guessable secret", severity: "critical", confidence: 0.85, locations: [loc(f.path, f.text, m.index)],
          what: "The signing secret is a common word or a fallback literal.",
          impact: "Attackers forge valid tokens for any user, including admins.",
          cwe: "CWE-1391",
        });
      }
      if ((m = /Math\.random\(\)[^\n]{0,80}(token|password|secret|otp|code|session|reset)|(token|password|secret|otp|session|reset)\w*\s*=\s*[^\n]{0,60}Math\.random\(\)/i.exec(f.text)) && !insideString(f.text, m.index)) {
        out.push({
          id: makeId("web/hygiene", f.path, "weak-random"), checkId: "web/hygiene",
          title: "Math.random() used for something security-sensitive", severity: "medium", confidence: 0.5, locations: [loc(f.path, f.text, m.index)],
          what: "Math.random() is predictable and not meant for secrets.",
          impact: "Reset links, OTP codes and tokens created this way can be guessed.",
          cwe: "CWE-338",
          fix: undefined,
        });
      }
      if ((m = /console\.(log|info|debug)\([^)]*(process\.env(?!\.NODE_ENV)|service_?role|apiKey|api_key|secret|password|authorization)/i.exec(f.text)) && !/(^|\/)(test|tests|scripts)\//.test(f.path)) {
        out.push({
          id: makeId("web/hygiene", f.path, "log-secret", lineOf(f.text, m.index)), checkId: "web/hygiene",
          title: "Secret-looking value written to logs", severity: "low", confidence: 0.45, locations: [loc(f.path, f.text, m.index)],
          what: "Environment values or credentials are printed to the console.",
          impact: "Logs are stored by hosting providers and browsers; secrets in them leak to people who should not have them.",
          cwe: "CWE-532",
        });
      }
    }
    return out;
  },
};

export const firebaseRules: Check = {
  id: "firebase/rules-open",
  title: "Open Firebase security rules",
  run({ project }) {
    const out: Finding[] = [];
    for (const f of project.files) {
      const base = f.path.split("/").pop()!;
      if (/^(firestore|storage)\.rules$/.test(base)) {
        const re = /allow\s+([a-z, ]+)\s*:\s*if\s+(true|request\.time\s*<[^;]+)\s*;/g;
        let m: RegExpExecArray | null;
        while ((m = re.exec(f.text))) {
          const ops = m[1];
          const writes = /write|create|update|delete/.test(ops);
          // `allow read: if true; // public catalogue` is a deliberate choice: report it, but quietly
          const lineEnd = f.text.indexOf("\n", m.index + m[0].length);
          const trailing = f.text.slice(m.index + m[0].length, lineEnd < 0 ? undefined : lineEnd);
          const above = f.text.slice(Math.max(0, m.index - 300), m.index).split("\n").slice(-4).join("\n");
          const declaredPublic = !writes && (/\/\/.*\b(public|anyone|everyone|world|catalog)/i.test(trailing) || /^\s*\/\/.*\b(public|anyone|everyone|world|catalog)/im.test(above));
          out.push({
            id: makeId("firebase/rules-open", f.path, m.index), checkId: "firebase/rules-open",
            title: `${base} allows ${writes ? "anyone to write" : "anyone to read"}`, severity: writes ? "critical" : declaredPublic ? "low" : "high", confidence: declaredPublic ? 0.5 : 0.95,
            locations: [loc(f.path, f.text, m.index)],
            what: `The rule "allow ${ops}: if ${m[2]}" grants access to every visitor${/request\.time/.test(m[2]) ? " until the date in the condition (test-mode rules)" : ""}.`,
            impact: "Your Firebase config is public by design, so anyone can read or " + (writes ? "overwrite and delete" : "download") + " this data directly.",
            why: "Firebase's 'test mode' rules are copied into projects and never tightened.",
            cwe: "CWE-284",
            agentRule: "Firebase rules must never contain `if true` or time-boxed test-mode conditions; require request.auth and match ownership.",
            fix: {
              summary: "Replace the open condition with an authenticated-owner check (deny by default)",
              risk: "risky", mayBreak: "Unauthenticated reads/writes stop working; paths must be matched to the user's uid.",
              edits: [{ file: f.path, find: m[0], replace: `allow ${ops}: if request.auth != null; // TODO(vibepatch): also check ownership, e.g. request.auth.uid == resource.data.userId` }],
              manualSteps: ["Tighten further: bind rules to the owner (request.auth.uid == resource.data.userId) per collection."],
            },
          });
        }
      }
      if (base === "database.rules.json") {
        const m = /"\.(read|write)"\s*:\s*(true)/.exec(f.text);
        if (m) out.push({
          id: makeId("firebase/rules-open", f.path), checkId: "firebase/rules-open",
          title: `Realtime Database rules allow public ${m[1]}`, severity: m[1] === "write" ? "critical" : "high", confidence: 0.95,
          locations: [loc(f.path, f.text, m.index)],
          what: `".${m[1]}": true makes the database ${m[1] === "write" ? "writable" : "readable"} by anyone.`,
          impact: "Anyone can fetch or alter your data via https://<project>.firebaseio.com/.json.",
          cwe: "CWE-284",
          fix: { summary: `Require authentication for .${m[1]}`, risk: "risky", mayBreak: "Logged-out access stops working.", edits: [{ file: f.path, find: m[0], replace: `".${m[1]}": "auth != null"` }] },
        });
      }
    }
    return out;
  },
};

export const appChecks: Check[] = [webhookUnverified, clientPrice, aiKeyInClient, aiEndpoints, typosquat, depHygiene, taintedSinks, dangerousHtml, webHygiene, firebaseRules];
