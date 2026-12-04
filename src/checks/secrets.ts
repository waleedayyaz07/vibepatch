import type { Check, Finding } from "../core/types.js";
import { entropy, gitignoreCovers, git, isGitIgnored, loc, looksPlaceholder, makeId, redact } from "../core/util.js";
import { lineOf } from "../core/project.js";

export interface SecretPattern { name: string; re: RegExp; severity: Finding["severity"]; envName: string; minEntropy?: number; test?: (m: string) => boolean }

export const PATTERNS: SecretPattern[] = [
  { name: "AWS access key ID", re: /\b(AKIA|ASIA)[0-9A-Z]{16}\b/g, severity: "critical", envName: "AWS_ACCESS_KEY_ID" },
  { name: "Stripe live secret key", re: /\b(sk|rk)_live_[0-9A-Za-z]{16,}\b/g, severity: "critical", envName: "STRIPE_SECRET_KEY" },
  { name: "Stripe test secret key", re: /\b(sk|rk)_test_[0-9A-Za-z]{16,}\b/g, severity: "low", envName: "STRIPE_SECRET_KEY" },
  { name: "Stripe webhook signing secret", re: /\bwhsec_[0-9A-Za-z]{24,}\b/g, severity: "high", envName: "STRIPE_WEBHOOK_SECRET" },
  { name: "OpenAI API key", re: /\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,}\b/g, severity: "critical", envName: "OPENAI_API_KEY", minEntropy: 3.5 },
  { name: "Anthropic API key", re: /\bsk-ant-[A-Za-z0-9_-]{32,}\b/g, severity: "critical", envName: "ANTHROPIC_API_KEY" },
  { name: "GitHub token", re: /\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{50,}\b/g, severity: "critical", envName: "GITHUB_TOKEN" },
  { name: "Slack token", re: /\bxox[abprs]-[A-Za-z0-9-]{10,}\b/g, severity: "high", envName: "SLACK_TOKEN" },
  { name: "SendGrid API key", re: /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b/g, severity: "high", envName: "SENDGRID_API_KEY" },
  { name: "Resend API key", re: /\bre_[A-Za-z0-9]{8,}_[A-Za-z0-9]{16,}\b/g, severity: "high", envName: "RESEND_API_KEY" },
  { name: "Twilio account SID + auth", re: /\bSK[0-9a-f]{32}\b/g, severity: "high", envName: "TWILIO_API_KEY" },
  { name: "Google service-account / private key", re: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----(?:\\n|\\r|\s)*[A-Za-z0-9+\/=]{40,}/g, severity: "critical", envName: "PRIVATE_KEY" },
  { name: "Database connection string with password", re: /\b(postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss):\/\/[^\s:@/'"`]+:([^\s@/'"`]{4,})@[^\s'"`]+/g, severity: "critical", envName: "DATABASE_URL",
    test: (m) => !/:(password|pass|postgres|root|example|secret|changeme|\$\{|<)/i.test(m) || /supabase\.co|neon\.tech|planetscale|mongodb\.net|railway|render\.com|aws/i.test(m) },
  { name: "Supabase service_role key", re: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, severity: "critical", envName: "SUPABASE_SERVICE_ROLE_KEY",
    test: (m) => { try { return (() => { const pl = JSON.parse(Buffer.from(m.split(".")[1].replace(/-/g, "+").replace(/_/g, "/"), "base64").toString()); return pl.role === "service_role" && pl.iss !== "supabase-demo" && pl.iss !== "supabase-local"; })(); } catch { return false; } } },
  { name: "Firebase Admin private key", re: /"private_key"\s*:\s*"-----BEGIN/g, severity: "critical", envName: "FIREBASE_PRIVATE_KEY" },
  { name: "Hard-coded JWT signing secret", re: /\bjwt\.sign\([^)]*,\s*["'`]([^"'`]{3,40})["'`]/g, severity: "high", envName: "JWT_SECRET" },
];

const TEST_FILE = /(^|\/)(test|tests|__tests__|fixtures?|mocks?|e2e|playwright|cypress|integration[-_]?tests?)\/|\.(test|spec|servertest|integration|e2e|stories|pg-test)\.[a-z]+$/i;
// in a test file only keys that are plausibly real (live payment/VCS/LLM keys) are still reported; fixtures like xoxb-test, whsec_dummy and BEGIN PRIVATE KEY blobs are not
const REAL_IN_TESTS = /Stripe live/;
/** Trees that hold planted/sample data for a tool's own tests, where even a live-looking key is a fixture. */
const FIX_TREE = /(^|\/)(fixtures?|__fixtures__|bench|benchmarks?|testdata|test-data|samples?|curso|licoes|lecciones|lessons?|tutorials?|courses?)\//i;
/** Values that announce themselves as fake: sequential digits, "example", Portuguese/Spanish/French "demo" words, "not valid". */
const FAKE_VALUE = /1234567890|abcdef(?:gh)?|exemplo|ejemplo|exemple|demonstra|nao-?vale|no-?vale|not-?real|not-?valid|\btest-?(key|secret|token)|x{6,}|0{6,}/i;
const COMMENT_LINE = /^\s*(\/\/|\*|\/\*|#|<!--)/;
const CI_FILE = /(^|\/)(\.github\/workflows\/|Dockerfile[\w.-]*$|docker-compose[\w.-]*$|\.gitlab-ci|\.circleci\/)/i;
const FIXTURE_DIR = /(^|\/)(fixtures?|__fixtures__|tests?|__tests__|bench|benchmarks?|testdata|test-data|samples?|examples?|e2e|curso|licoes|lecciones|lessons?|tutorials?|courses?)\//i;
const SKIP_PATH = /(^|\/)(package-lock\.json|pnpm-lock\.yaml|yarn\.lock|\.env\.example|\.env\.sample|\.env\.template|.*\.md|.*\.lock)$/i;
const FIXTURE_PATH = /((^|\/)(test|tests|__tests__|fixtures?|mocks?|examples?|docs?)\/)|(self-?test|secret-?scan|\.(test|spec)\.|(^|\/)(validation|release-validation)\/)/i;

function isSecretyEnvName(name: string): boolean {
  return /(SECRET|SERVICE_ROLE|PRIVATE|PASSWORD|PASSWD|TOKEN|API_KEY|APIKEY|ACCESS_KEY|DATABASE_URL|DB_URL|WEBHOOK)/i.test(name);
}

export const hardcodedSecrets: Check = {
  id: "secrets/hardcoded",
  title: "Hard-coded secrets in source",
  run({ project }) {
    const out: Finding[] = [];
    for (const f of project.files) {
      if (SKIP_PATH.test(f.path)) continue;
      const isEnvFile = f.ext === ".env";
      if (isEnvFile) continue; // handled by secrets/env-not-ignored
      if (f.text.length > 800_000) continue;
      for (const p of PATTERNS) {
        p.re.lastIndex = 0;
        let m: RegExpExecArray | null;
        while ((m = p.re.exec(f.text))) {
          const value = m[0];
          const secretPart = p.name.includes("JWT signing") ? m[1] : value;
          if (p.test && !p.test(value)) continue;
          if (looksPlaceholder(secretPart)) continue;
          if (/EXAMPLE|\bexample\b|dummy|changeme/i.test(value)) continue; // AKIAIOSFODNN7EXAMPLE and friends
          { const ls = f.text.lastIndexOf("\n", m.index) + 1, le = f.text.indexOf("\n", m.index); if (/(EXAMPLE|\b(placeholder|dummy|fake|sample)\b)/i.test(f.text.slice(ls, le < 0 ? undefined : le))) continue; }
          if (TEST_FILE.test(f.path) && (!REAL_IN_TESTS.test(p.name) || FIX_TREE.test(f.path))) continue;
          if (FAKE_VALUE.test(value)) continue;
          // a key quoted in a comment (a scanner's own docs, a code example) is not a stored credential
          { const ls = f.text.lastIndexOf("\n", m.index) + 1, le = f.text.indexOf("\n", m.index); if (COMMENT_LINE.test(f.text.slice(ls, le < 0 ? undefined : le)) && !/["'`]\s*[:=,]|^\s*(\/\/|#)\s*[A-Z_]+\s*=/.test(f.text.slice(ls, m.index))) continue; }
          // a CI service container (postgres://user:pass@postgres:5432, localhost) is an ephemeral test database
          if (p.name.startsWith("Database connection")) {
            const um = /^[a-z0-9+]+:\/\/([^:@/]+):([^@/]+)@([^/:?#\s]+)/i.exec(value);
            if (um) {
              const [, user, pass, host] = um;
              const loopback = /^(localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|\[?::1\]?|host\.docker\.internal|192\.0\.2\.\d+|198\.51\.100\.\d+|203\.0\.113\.\d+)$/i.test(host);
              const serviceName = !host.includes(".") && !loopback; // docker-compose / CI service container
              const devish = /dev|test|local|example|change|placeholder|sample|demo/i.test(pass) || /\$\(|\{\{|\$\{|<%/.test(value);
              const throwawayUser = /^(test|demo|sim\w*|example|sample|user)$/i.test(user) && (pass === user || devish || /^(pass|password|simpass|secret|test)$/i.test(pass));
              if (throwawayUser || /(^|\.)(localtest\.me|lvh\.me)$/i.test(host)) continue;
              const weak = devish || pass === user || /^(test|postgres|password|root|admin|dev|local|secret|smoke|pass|mysql|redis)$/i.test(pass);
              // a throwaway credential for a database that is only reachable from the machine/CI job itself
              if ((loopback && weak) || (serviceName && weak) || (CI_FILE.test(f.path) && (loopback || serviceName))) continue;
            }
          }
          if (p.minEntropy && entropy(secretPart) < p.minEntropy) continue;
          if (p.name.includes("JWT signing") && /process\.env|\bsecret\b$/i.test(secretPart) === false && secretPart.length > 24) continue;
          // a `# DATABASE_URL=...` line in yaml/toml/shell is a commented-out example, not a live secret (a // comment in code can still leak one)
          // "postgres://user:pw@db." + HOST + ".supabase.co": a string being assembled for a self-test, not a stored credential
          if (p.name.startsWith("Database connection") && (/\[[A-Z_ ]+\]|<[^>]+>|YOUR[_-]|\$\{?[A-Z_]+/.test(value) || /:(?:my_?|your_?)?pass(?:word)?@|:(?:password|changeme|change-me|secret|example)@/i.test(value))) continue;
          if (p.name.startsWith("Database connection") && /^["'`]\s*\+/.test(f.text.slice(m.index + value.length, m.index + value.length + 6))) continue;
          const lineStart = f.text.lastIndexOf("\n", m.index) + 1;
          if (/\.(ya?ml|toml|ini|sh|conf|dockerfile)$/i.test(f.path) && /^\s*#/.test(f.text.slice(lineStart, m.index + 1))) continue;
          const l = loc(f.path, f.text, m.index);
          l.snippet = l.snippet?.replace(secretPart, redact(secretPart));
          const inTests = FIXTURE_PATH.test(f.path);
          const sev = inTests && p.severity === "critical" ? "medium" : p.severity;
          const where = isEnvFile ? ` in ${f.path}` : "";
          const fixable = !isEnvFile && /\.(ts|tsx|js|jsx|mjs|cjs)$/.test(f.ext) && !p.name.includes("private key") && !p.name.includes("Firebase Admin");
          const envName = p.envName;
          const quoted = fixable ? new RegExp(`(["'\`])${secretPart.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\1`).exec(f.text) : null;
          out.push({
            id: makeId("secrets/hardcoded", f.path, p.name, m.index),
            checkId: "secrets/hardcoded",
            title: `${p.name} found${where}`,
            severity: sev,
            confidence: /test/i.test(p.name) ? 0.6 : 0.9, // a test-mode key cannot move real money or touch real customers
            locations: [l],
            what: `A real-looking ${p.name} (${redact(secretPart)}) is written directly in ${f.path}.`,
            impact: "Anyone who can read this code - anyone with repo access, or anyone who downloads your site's JavaScript if it's in client code - can use this credential as you: spend your money, read or delete your data, or send messages as you. Secrets that were ever pushed to a public repo are scraped by bots within minutes.",
            why: "AI assistants often inline a key you pasted into the chat straight into the code so the example 'just works'.",
            cwe: "CWE-798",
            subject: { kind: p.name, file: f.path },
            agentRule: "Never write API keys, tokens, passwords or connection strings into source files. Read them from environment variables (process.env.X) and keep them out of client-side code.",
            fix: quoted ? {
              summary: `Move the key to ${envName} in .env.local and read it from process.env`,
              risk: "review",
              mayBreak: "The app will fail to start until .env.local (or your host's environment settings) has this variable.",
              edits: [
                { file: f.path, find: quoted[0], replace: `process.env.${envName}` },
                { file: ".env.local", append: `${envName}=${secretPart}` },
                { file: ".env.example", append: `${envName}=` },
              ],
              manualSteps: [
                `Rotate (revoke and re-issue) this ${p.name} NOW - removing it from the code does not un-leak it.`,
                `Add ${envName} to your hosting provider's environment variables.`,
                ...(project.stack.hasGit ? ["If this was ever committed, treat it as compromised even after rotation; consider scrubbing git history (git filter-repo)."] : []),
              ],
            } : undefined,
          });
        }
      }
    }
    return out;
  },
};

export const envNotIgnored: Check = {
  id: "secrets/env-not-ignored",
  title: ".env files that can be committed",
  run({ project }) {
    const out: Finding[] = [];
    for (const [file, vars] of project.env) {
      if (/[._-](example|sample|template|dist|defaults?|schema)$|\.(example|sample|template|schema)\b/i.test(file)) continue;
      if (FIXTURE_DIR.test(file)) continue; // env files inside test/bench fixture trees are fixtures
      const secretKeys = [...vars].filter(([k, v]) => isSecretyEnvName(k) && !looksPlaceholder(v) && v.length >= 8).map(([k]) => k);
      if (!secretKeys.length) continue;
      const ignoredByGit = isGitIgnored(project, file);
      const ignored = ignoredByGit ?? gitignoreCovers(project, file);
      const tracked = git(project, ["ls-files", "--", file])?.trim();
      if (ignored && !tracked) continue;
      out.push({
        id: makeId("secrets/env-not-ignored", file),
        checkId: "secrets/env-not-ignored",
        title: tracked ? `${file} is committed to git and contains secrets` : `${file} contains secrets but is not git-ignored`,
        severity: tracked ? "critical" : "high",
        confidence: 0.95,
        locations: [{ file, snippet: `keys: ${secretKeys.slice(0, 6).join(", ")}` }],
        what: tracked ? `${file} is tracked by git and holds secrets (${secretKeys.slice(0, 6).join(", ")}).` : `${file} holds secrets (${secretKeys.slice(0, 6).join(", ")}) and nothing in .gitignore stops it from being committed.`,
        impact: "The next 'git add .' (or an AI agent's auto-commit) publishes your credentials. Bots monitor public GitHub pushes and use leaked keys within minutes.",
        why: "Project generators and chat-driven tools often create a .env file without adding it to .gitignore.",
        cwe: "CWE-540",
        agentRule: "Never commit .env files. Ensure .gitignore contains `.env*` (except .env.example) before creating any env file.",
        fix: {
          summary: "Add .env files to .gitignore",
          risk: "safe",
          mayBreak: "Nothing - this only stops git from tracking env files.",
          edits: [{ file: ".gitignore", append: "\n# secrets (added by vibepatch)\n.env\n.env.*\n!.env.example" }],
          manualSteps: [
            ...(tracked ? [`Run: git rm --cached ${file}  (stops tracking it; the file stays on disk)`] : []),
            `Rotate every secret in ${file} if it was ever pushed anywhere.`,
          ],
        },
      });
    }
    return out;
  },
};

export const envInHistory: Check = {
  id: "secrets/git-history",
  title: "Env files that were once committed",
  run({ project }) {
    const out: Finding[] = [];
    const log = git(project, ["log", "--all", "--name-only", "--pretty=format:", "--", ".env", ".env.*", "**/.env", "**/.env.*"]);
    if (!log) return out;
    const files = new Set(log.split("\n").map((s) => s.trim()).filter((s) => s && !FIXTURE_DIR.test(s) && !/[._-](example|sample|template|dist|defaults?|schema)$|\.(example|sample|template|schema)\b/i.test(s)));
    for (const file of files) {
      const content = git(project, ["log", "--all", "-p", "--pretty=format:", "--", file]) ?? "";
      // names that are public by design (Supabase publishable/anon key, VAPID public key, reCAPTCHA site key) are not secrets
      const PUBLIC_NAME = /(PUBLISHABLE|ANON|PUBLIC|SITE_KEY|CLIENT_ID|PROJECT_ID)/i;
      const secretLine = content.split("\n").find((l) => l.startsWith("+") && /^\+\s*[A-Z0-9_]*(SECRET|KEY|TOKEN|PASSWORD|DATABASE_URL)[A-Z0-9_]*\s*=\s*\S{8,}/.test(l) && !PUBLIC_NAME.test(l.split("=")[0]) && !looksPlaceholder(l.split("=").slice(1).join("=")));
      if (!secretLine) continue;
      out.push({
        id: makeId("secrets/git-history", file),
        checkId: "secrets/git-history",
        title: `${file} exists in git history with secrets`,
        severity: "high",
        confidence: 0.85,
        locations: [{ file }],
        what: `${file} was committed at some point and its history still contains secret values, even if the file is gone or ignored now.`,
        impact: "Anyone who can clone the repository can read old versions of the file and recover the credentials.",
        cwe: "CWE-540",
        fix: undefined,
        agentRule: "Never commit .env files; treat anything ever committed as compromised.",
      });
      out[out.length - 1].fix = {
        summary: "Manual: rotate the secrets, then scrub history",
        risk: "risky",
        mayBreak: "History rewriting changes commit hashes; collaborators must re-clone.",
        edits: [],
        manualSteps: [
          `Rotate every secret that appeared in ${file}.`,
          `Optionally remove it from history: git filter-repo --path ${file} --invert-paths`,
        ],
      };
    }
    return out;
  },
};

const PUBLIC_PREFIX = /^(NEXT_PUBLIC_|VITE_|REACT_APP_|PUBLIC_|EXPO_PUBLIC_|NUXT_PUBLIC_|GATSBY_)/;
const PUBLIC_SAFE = /(^[A-Z0-9_]*(?:DISABLE|ENABLE|ALLOW|SHOW|HIDE)[A-Z0-9_]*$|ANON|PUBLISHABLE|PUBLIC_KEY|CLIENT_ID|_URL$|SITE_KEY|SITEKEY|MEASUREMENT|DSN|APP_ID|PROJECT_ID|SENDER_ID|AUTH_DOMAIN|STORAGE_BUCKET|API_KEY$|VAPID_PUBLIC|TURNSTILE|RECAPTCHA|ENVIRONMENT|ENV$|VERSION|NAME|HOST|PORT|MAPBOX|MAPS|POSTHOG|MIXPANEL|SEGMENT|GA_|GTM)/i;
const DANGEROUS_NAME = /(SECRET|SERVICE_ROLE|PRIVATE|PASSWORD|PASSWD|WEBHOOK|DATABASE_URL|DB_URL|ADMIN_(KEY|TOKEN)|ACCESS_TOKEN|AUTH_TOKEN|OPENAI|ANTHROPIC|STRIPE_SECRET|SK_LIVE|JWT)/i;

export const clientExposedEnv: Check = {
  id: "secrets/client-exposed-env",
  title: "Secrets exposed via public env prefixes",
  run({ project, model }) {
    const out: Finding[] = [];
    const names = new Map<string, { file: string; line?: number }>();
    for (const [file, vars] of project.env) for (const k of vars.keys()) names.set(k, { file });
    for (const u of model.envUses) if (!names.has(u.name)) names.set(u.name, { file: u.file, line: u.line });
    for (const [name, where] of names) {
      if (!PUBLIC_PREFIX.test(name)) continue;
      const stripped = name.replace(PUBLIC_PREFIX, "");
      if (!DANGEROUS_NAME.test(stripped)) continue;
      if (/(^|_)(DISABLE|DISABLED|ENABLE|ENABLED|ALLOW|ALLOWED|SHOW|HIDE)(_|$)/.test(stripped)) continue; // a feature flag, not a credential
      if (/(ORGANI[SZ]ATION|ORG|PROJECT|ASSISTANT|MODEL|WORKSPACE|TEAM|ACCOUNT)_?ID$|(^|_)(MODEL|BASE_URL|ENDPOINT)(_|$)/.test(stripped) && !/SECRET|TOKEN|PASSWORD|PRIVATE/.test(stripped)) continue; // identifiers, not credentials
      if (/ANON|PUBLISHABLE|PUBLIC_KEY|NEXT_PUBLIC_STRIPE_PUBLISHABLE/i.test(stripped)) continue;
      if (PUBLIC_SAFE.test(stripped) && !/SECRET|SERVICE_ROLE|PRIVATE|PASSWORD|OPENAI|ANTHROPIC/i.test(stripped)) continue;
      const critical = /SERVICE_ROLE|SECRET|PRIVATE|PASSWORD|OPENAI|ANTHROPIC|DATABASE/i.test(stripped);
      out.push({
        id: makeId("secrets/client-exposed-env", name),
        checkId: "secrets/client-exposed-env",
        title: `${name} is bundled into the browser`,
        severity: critical ? "critical" : "high",
        confidence: 0.8,
        locations: [{ file: where.file, line: where.line, snippet: name }],
        what: `Variables starting with "${name.match(PUBLIC_PREFIX)![1]}" are copied into the JavaScript your visitors download. ${name} looks like a secret.`,
        impact: "Anyone can open DevTools or view-source, read this value and use it - for example to call paid APIs on your account or, for a Supabase service_role key, to read and write your entire database ignoring all access rules.",
        why: "Assistants add the public prefix to make a variable 'work' in the frontend, without realizing that makes it public.",
        cwe: "CWE-200",
        subject: { name },
        agentRule: `Never put secrets behind a public env prefix (NEXT_PUBLIC_, VITE_, REACT_APP_, PUBLIC_). Call secret-bearing APIs from server code only.`,
        fix: {
          summary: `Rename ${name} to ${stripped} and use it from server-side code only`,
          risk: "risky",
          mayBreak: "Frontend code that read this variable will stop working; move that call into an API route or server action.",
          edits: [],
          manualSteps: [
            `Rotate the value of ${name} - it has already been shipped to browsers.`,
            `Rename it to ${stripped} in .env files and hosting settings, and update server code to read ${stripped}.`,
            `Replace direct browser use with a server route/action that calls the service for the user.`,
          ],
        },
      });
    }
    return out;
  },
};

export const serviceRoleInClient: Check = {
  id: "secrets/service-role-in-client",
  title: "Supabase service_role key used in browser code",
  run({ model }) {
    const out: Finding[] = [];
    for (const c of model.clients) {
      if (!c.serviceRole || !c.isClient) continue;
      out.push({
        id: makeId("secrets/service-role-in-client", c.file, c.line),
        checkId: "secrets/service-role-in-client",
        title: "service_role key used in client-side code",
        severity: "critical",
        confidence: 0.9,
        locations: [{ file: c.file, line: c.line, snippet: c.keyEnv ?? "service_role key" }],
        what: `${c.file} creates a Supabase client with the service_role key, and this file runs in the browser.`,
        impact: "The service_role key bypasses every Row Level Security rule. Anyone who opens DevTools gets full read/write/delete access to your whole database and storage.",
        why: "The service key 'fixes' permission errors, so assistants reach for it when RLS blocks a query instead of writing a proper policy.",
        cwe: "CWE-250",
        agentRule: "Never use the Supabase service_role key in client code. In the browser use only the anon key and fix permission errors with Row Level Security policies.",
        fix: {
          summary: "Manual: move this logic to the server and use the anon key in the browser",
          risk: "risky",
          mayBreak: "Features that relied on unrestricted access will fail until proper RLS policies or a server route exist.",
          edits: [],
          manualSteps: ["Rotate the service_role key in the Supabase dashboard (Project Settings → API).", "Create RLS policies for the operations this component needs, or move them to a server route that checks the user first."],
        },
      });
    }
    return out;
  },
};

/** Replace anything that looks like a credential with a redacted form (for reports, logs and agent context). */
export function redactText(text: string): string {
  let out = text;
  for (const p of PATTERNS) {
    if (p.name.includes("JWT signing")) continue;
    const re = new RegExp(p.re.source, p.re.flags.includes("g") ? p.re.flags : p.re.flags + "g");
    out = out.replace(re, (m) => (p.test && !p.test(m) ? m : looksPlaceholder(m) ? m : redact(m)));
  }
  return out;
}
