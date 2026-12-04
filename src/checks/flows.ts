import type { Check, Finding, Severity } from "../core/types.js";
import { makeId } from "../core/util.js";
import { lineOf } from "../core/project.js";
import type { Handler } from "../model/appModel.js";

const label = (h: Handler) => (h.kind === "server-action" ? `server action ${h.name}()` : h.route ? `${h.method ?? ""} ${h.route}`.trim() : h.name);
const where = (h: Handler) => `${h.file} ${h.route ?? ""} ${h.name}`;
const isTest = (p: string) => /(^|\/)(test|tests|__tests__|fixtures?|mocks?|examples?|docs?)\//i.test(p);

const RESET = /(reset|forgot|recover|magic|passwordless|verify-?email|confirm-?email|invite|otp|2fa|mfa)/i;
const LOGIN = /(login|log-in|signin|sign-in|authenticate|auth\/token|session|password-?check|verify-?password)/i;
const SIGNUP = /(signup|sign-up|register|create-?account|join)/i;
const PASSWORD_CHECK = /(compare\(|compareSync|bcrypt|argon2|scrypt|verifyPassword|checkPassword|signInWithPassword|password\s*===|\.password\b)/i;

export const rateLimited = (h: Handler, mw?: { hasRateLimit?: boolean }) => h.hasRateLimit || !!mw?.hasRateLimit;
const unauth = (h: Handler) => !h.hasAuth && !h.authViaMiddleware;

export const authFlows: Check = {
  id: "auth/flows",
  title: "Authentication flows: reset tokens, OAuth state/redirects, login throttling, enumeration, password storage",
  run({ project, model }) {
    const out: Finding[] = [];
    const push = (key: string, f: Omit<Finding, "id" | "checkId">) => out.push({ ...f, id: makeId("auth/flows", key), checkId: "auth/flows" });
    const mw = model.middleware;

    for (const h of model.handlers) {
      if (h.inferred) continue;
      if (isTest(h.file) || h.kind === "edge-function" && false) continue;
      const w = where(h);
      const t = h.text;
      const loc = { file: h.file, line: h.line, snippet: label(h) };

      // predictable tokens in reset / verification / magic-link / OTP flows
      if (RESET.test(w) || /(resetToken|reset_token|verificationToken|magicLink|otp|passwordResetToken)/i.test(t)) {
        const weak = /\b(?:token|code|otp|secret|link|nonce|key|id)\w*\s*[:=]\s*[^;\n]*?(?:Math\.random\(\)|Date\.now\(\)|getTime\(\))/i.test(t) && !/(randomBytes|randomUUID|randomInt|getRandomValues|nanoid)\([^)]*\)[^;\n]*(?:Date\.now|Math\.random)/.test(t) || /Math\.random\(\)\.toString\(36\)/.test(t);
        const tokenish = /(token|code|otp|link|secret)/i.test(t);
        if (weak && tokenish) push(`${h.file}:${h.name}:weak`, { title: `${label(h)} builds a security token from a predictable source`, severity: "high", confidence: 0.75, locations: [loc], what: "A reset / verification / magic-link / OTP value is derived from Math.random(), the clock or a truncated id, none of which are cryptographically unpredictable.", impact: "An attacker who knows the victim's email and roughly when the request was made can guess the token and take over the account.", why: "Assistants reach for Math.random().toString(36) because it is the shortest snippet that 'generates a token'.", cwe: "CWE-330", agentRule: "Security tokens must come from crypto.randomBytes(32) / crypto.randomUUID(), never Math.random() or timestamps." });
        const shortOtp = /(1000\s*\+\s*Math\.random\(\)\s*\*\s*9000|randomInt\(\s*(1000|0)\s*,\s*(10000|9999)\s*\)|\.padStart\(\s*4)/.test(t) || /(otp|code)[^;\n]{0,40}(Math\.floor\(Math\.random\(\)\s*\*\s*(10000|9000|1000000))/i.test(t);
        if (shortOtp && !rateLimited(h, mw)) push(`${h.file}:${h.name}:otp`, { title: `${label(h)} issues a short one-time code with no attempt limit`, severity: "high", confidence: 0.6, locations: [loc], what: "A 4-digit (or similarly short) code is generated and nothing limits how many guesses an attacker may make.", impact: "All 10,000 four-digit codes can be tried in minutes, bypassing the second factor or reset flow.", cwe: "CWE-307", agentRule: "One-time codes need >= 6 digits, expire in minutes, and lock out after a few wrong attempts." });
        const creates = /(randomBytes|randomUUID|nanoid|uuid|Math\.random|createToken|generateToken)/.test(t);
        if (creates && /(reset|forgot|recover|magic)/i.test(w) && !/(expire|expiry|expires|expiresAt|expires_at|ttl|maxAge|exp\b|valid_?until|Date\.now\(\)\s*\+)/i.test(t))
          push(`${h.file}:${h.name}:noexpiry`, { title: `${label(h)} creates a reset/magic-link token that never expires`, severity: "medium", confidence: 0.55, locations: [loc], what: "No expiry timestamp is stored or checked next to the token.", impact: "A leaked email or old link works forever.", cwe: "CWE-613", agentRule: "Reset and magic-link tokens must expire (15–60 min) and be single-use." });
        if (/(reset|forgot|recover)/i.test(w) && /(Response\.json|NextResponse\.json|res\.(json|send)|return\s*\{)[^;]{0,200}[{,]\s*(resetToken|token|resetLink|resetUrl|link)\s*[:,}]/i.test(t) && !/\b(verify|consume|validate|check)\w*Token/i.test(t) && !/(sendMail|send\(|emails\.send|sendEmail|resend|sendgrid|nodemailer|mailgun)/i.test(t.split(/Response\.json|res\.json/)[0] ?? ""))
          push(`${h.file}:${h.name}:leak`, { title: `${label(h)} may return the reset token to the requester`, severity: "high", confidence: 0.45, locations: [loc], what: "The response of a password-reset request contains a token or link, and no email is sent before it.", impact: "Anyone can request a reset for any email address and receive the token directly - instant account takeover.", cwe: "CWE-640", agentRule: "Never return reset tokens in an API response; only email them to the account owner." });
      }

      if (LOGIN.test(w) && PASSWORD_CHECK.test(t) && !rateLimited(h, mw) && !/signInWithPassword/.test(t) && h.kind !== "edge-function") {
        push(`${h.file}:${h.name}:throttle`, { title: `${label(h)} checks passwords with no rate limit or lockout`, severity: "medium", confidence: 0.6, locations: [loc], what: "Nothing limits how many password guesses one IP or account may make against this endpoint.", impact: "Credential stuffing and brute force against every account, at the speed of your server.", why: "Rate limiting is infrastructure, not part of 'make me a login page', so it is rarely generated.", cwe: "CWE-307", agentRule: "Login, password-reset and OTP endpoints need per-IP and per-account rate limiting (e.g. @upstash/ratelimit)." });
      }

      if ((LOGIN.test(w) || RESET.test(w) && /(forgot|reset|recover)/i.test(w) || SIGNUP.test(w)) && !isTest(h.file)) {
        const m = /["'`]([^"'`]{0,60}(?:(?:user|account|email)\s+(?:not\s+found|does(?:n't|\s+not)\s+exist|not\s+registered)|no\s+(?:such\s+)?(?:user|account)|already\s+(?:registered|exists|in\s+use|taken)|email\s+(?:is\s+)?already)[^"'`]{0,40})["'`]/i.exec(t);
        if (m) {
          const signupOnly = SIGNUP.test(w) && !LOGIN.test(w) && !/forgot|reset/i.test(w);
          push(`${h.file}:${h.name}:enum`, { title: `${label(h)} reveals whether an email/account exists`, severity: signupOnly ? "info" : "low", confidence: 0.6, locations: [loc], what: `The response text ("${m[1].trim().slice(0, 50)}") differs depending on whether the account exists.`, impact: "Attackers can harvest which emails are registered (privacy leak, targeted phishing, credential stuffing lists).", cwe: "CWE-204", agentRule: "Login and password-reset responses must be identical whether or not the account exists (\"If that email exists, we sent a link\")." });
        }
      }
    }

    for (const f of project.files) {
      if (isTest(f.path) || !/\.(ts|tsx|js|jsx|mjs|cjs)$/.test(f.ext)) continue;
      const t = f.text;
      if (t.length > 400_000) continue;
      // OAuth without state
      const authz = /(response_type=code|accounts\.google\.com\/o\/oauth2|github\.com\/login\/oauth\/authorize|\/oauth2?\/authorize|discord\.com\/(api\/)?oauth2\/authorize|facebook\.com\/[^"'`]*dialog\/oauth)/i.exec(t);
      if (authz && /client_id/i.test(t) && !/\bstate\b/.test(t) && !/(next-auth|auth\.js|exchangeCodeForSession|@auth\/|passport|arctic|lucia|better-auth|clerk)/i.test(t)) {
        const i = authz.index;
        push(`${f.path}:state`, { title: "OAuth authorization URL is built without a state parameter", severity: "medium", confidence: 0.6, locations: [{ file: f.path, line: lineOf(t, i), snippet: authz[0] }], what: "The authorize request has no `state` value that is verified when the user comes back.", impact: "Login CSRF: an attacker can make a victim sign in to the attacker's account (or attach the attacker's identity to the victim's account).", cwe: "CWE-352", agentRule: "OAuth flows must send a random state (and PKCE) and verify it in the callback." });
      }
      const cb = /(searchParams\.get\(["']code["']\)|req\.query\.code|request\.nextUrl\.searchParams\.get\(["']code["']\))/.exec(t);
      if (cb && /(access_token|oauth\/token|token_endpoint|grant_type=authorization_code)/i.test(t) && !/\bstate\b/.test(t) && !/(exchangeCodeForSession|next-auth|@auth\/|passport|arctic|lucia|better-auth)/i.test(t))
        push(`${f.path}:cbstate`, { title: "OAuth callback exchanges `code` without checking `state`", severity: "medium", confidence: 0.55, locations: [{ file: f.path, line: lineOf(t, cb.index), snippet: cb[0] }], what: "The callback trades the authorization code for a token but never compares a state value.", impact: "Login CSRF / account-linking attacks.", cwe: "CWE-352" });
      const ru = /\b(redirect_uri|redirectTo|redirect_to|callbackUrl|returnTo)\b["']?\s*[:=]\s*(?:searchParams\.get\(|req\.(?:query|body)\.|request\.|params\.|body\.|query\.)/.exec(t);
      // the project validates redirect targets with its own helper (safeRedirect, getSafeRedirectUrl, isSafeRedirect…)
      if (ru && !/\b(safe|sanitize|validate|ensure|assertSafe|isSafe|allowed)\w*(Redirect|Url|ReturnTo|Path)\w*\s*\(|\b(Redirect|ReturnTo|Url)(Safe|Allowed|Valid)\w*\s*\(/i.test(t) && !/^\s*(import |export )/.test(t.slice(0,0))) push(`${f.path}:redir:${ru.index}`, { title: `${ru[1]} is taken from the request`, severity: "medium", confidence: 0.5, locations: [{ file: f.path, line: lineOf(t, ru.index), snippet: ru[0] }], what: "The post-login redirect target comes straight from user-controlled input.", impact: "Attackers send victims a legitimate login link that ends on a phishing page, or leak the OAuth code/token to their own domain.", cwe: "CWE-601", agentRule: "Only redirect to an allow-list of known paths/origins after login." });
      const plain = /(\.eq\(\s*["']password["']\s*,|password\s*===?\s*(?:user|row|account|data|existing)\w*\.password|(?:user|row|account)\w*\.password\s*===?\s*(?:password|body\.password|req\.body\.password))/.exec(t);
      const confirmOnly = plain && /password\s*===?\s*\w+\.(?:password)?(?:confirm|repeat|retype|verify)\w*|(?:confirm|repeat|retype)\w*\s*===?\s*\w+\.password/i.test(plain[0] + t.slice(plain.index, plain.index + 80));
      if (plain && !confirmOnly && !/(bcrypt|argon2|scrypt|pbkdf2|compareSync|\.compare\()/i.test(t)) push(`${f.path}:plain`, { title: "Passwords are compared or stored in plain text", severity: "critical", confidence: 0.7, locations: [{ file: f.path, line: lineOf(t, plain.index), snippet: plain[0] }], what: "The code compares the submitted password directly with a database value and no hashing library is used in this file.", impact: "A database leak exposes every user's real password, which is reused on other sites.", why: "Quick-start login examples often skip hashing to stay short.", cwe: "CWE-256", agentRule: "Hash passwords with argon2id or bcrypt; never store or compare them in plain text." });
      const weakHash = /createHash\(\s*["'](md5|sha1|sha256)["']\s*\)[^;]{0,120}(password|passwd|pwd)|(password|passwd|pwd)[^;\n]{0,80}createHash\(\s*["'](md5|sha1|sha256)["']\s*\)/i.exec(t);
      // SHA-1 of a password to query the Have I Been Pwned range API is the documented k-anonymity protocol, not password storage
      if (weakHash && !/pwnedpasswords|haveibeenpwned|\bhibp\b/i.test(t)) push(`${f.path}:weakhash`, { title: "Passwords hashed with a fast general-purpose hash", severity: "high", confidence: 0.7, locations: [{ file: f.path, line: lineOf(t, weakHash.index), snippet: weakHash[0].slice(0, 80) }], what: "MD5/SHA-1/SHA-256 can be computed billions of times per second.", impact: "Leaked hashes are cracked almost instantly.", cwe: "CWE-916", agentRule: "Use a slow password hash: argon2id, bcrypt or scrypt." });
      const jwtBad = /(algorithm\s*:\s*["']none["']|algorithms\s*:\s*\[[^\]]*["']none["']|ignoreExpiration\s*:\s*true|expiresIn\s*:\s*["'`]?(\d{3,}d|[1-9]\d*y|\d{7,})\b)/i.exec(t);
      if (jwtBad && /jsonwebtoken|jose|jwt\./i.test(t)) push(`${f.path}:jwt:${jwtBad.index}`, { title: "Unsafe JWT option", severity: /none|ignoreExpiration/.test(jwtBad[1]) ? "high" : "low", confidence: 0.7, locations: [{ file: f.path, line: lineOf(t, jwtBad.index), snippet: jwtBad[0] }], what: /none/.test(jwtBad[1]) ? "The 'none' algorithm accepts unsigned tokens." : /ignoreExpiration/.test(jwtBad[1]) ? "Expired tokens are accepted." : "Token lifetime is extremely long.", impact: "Forged or stolen tokens stay valid.", cwe: "CWE-345" });
    }
    return out;
  },
};

const SENDERS = /(sendMail\(|\.sendMail|nodemailer|sendgrid|@sendgrid\/mail|resend\.emails\.send|emails\.send\(|mailgun|postmark|SendEmailCommand|ses\.send|twilio|messages\.create\(|client\.messages|vonage|nexmo|sns\.publish|PublishCommand|sendSms|sendSMS|sendText|\.sms\.)/i;
const PAID = /(images\.generate|replicate\.run|replicate\.predictions|elevenlabs|stability\.ai|textToSpeech|puppeteer\.launch|chromium\.launch|playwright|ffmpeg|openai\.audio|audio\.transcriptions|embeddings\.create|speech\.create)/i;
const CAPTCHA = /(captcha|turnstile|recaptcha|hcaptcha|botid)/i;

export const abuse: Check = {
  id: "abuse/cost",
  title: "Unthrottled signup, email/SMS sending and other paid operations",
  run({ project, model }) {
    const out: Finding[] = [];
    const mw = model.middleware;
    const push = (key: string, f: Omit<Finding, "id" | "checkId">) => out.push({ ...f, id: makeId("abuse/cost", key), checkId: "abuse/cost" });
    for (const h of model.handlers) {
      if (h.inferred) continue;
      if (isTest(h.file) || h.isWebhookLike) continue;
      const t = h.text;
      const loc = { file: h.file, line: h.line, snippet: label(h) };
      const limited = rateLimited(h, mw);
      if (SENDERS.test(t)) {
        const toTainted = /\b(to|recipient|recipients|phone|number|email)\s*[:=]\s*(?:body|data|input|params|payload|req\.body|await\s+req\.json\(\))\b|\{\s*(?:to|email|phone|recipient)[^}]*\}\s*=\s*(?:await\s+)?(?:req|request)\.json\(\)|\b(?:to|recipient|phone)\b[^;\n]{0,30}(?:formData\.get|searchParams\.get)/i.test(t) || /const\s*\{[^}]*\b(to|email|phone|recipient)\b[^}]*\}\s*=\s*(?:await\s+)?(?:req|request)\.(?:json\(\)|body)/.test(t);
        if (unauth(h)) push(`${h.file}:${h.name}:send-open`, { title: `${label(h)} sends email/SMS for anyone, with ${toTainted ? "a recipient chosen by the caller" : "no login"}${limited ? "" : " and no rate limit"}`, severity: toTainted ? "high" : "medium", confidence: toTainted ? 0.75 : 0.55, locations: [loc], what: toTainted ? "An unauthenticated request can name any recipient, so your domain/number becomes an open spam and phishing relay." : "Anyone can trigger outbound messages through your provider account.", impact: "Spam and phishing sent from your reputation, blocked sending domain, and an SMS/email bill you did not budget for.", why: "Contact forms and 'invite a friend' endpoints are generated for the happy path.", cwe: "CWE-770", agentRule: "Endpoints that send email/SMS must require auth, fix the recipient server-side, and be rate limited (and use CAPTCHA if public)." });
        else if (!limited) push(`${h.file}:${h.name}:send-limit`, { title: `${label(h)} sends email/SMS with no rate limit`, severity: "low", confidence: 0.5, locations: [loc], what: "A logged-in account can trigger unlimited messages.", impact: "One compromised or malicious account can spam and run up provider costs.", cwe: "CWE-770" });
      }
      if (PAID.test(t) && !limited) push(`${h.file}:${h.name}:paid`, { title: `${label(h)} runs a paid/expensive operation with no rate limit${unauth(h) ? " and no login" : ""}`, severity: unauth(h) ? "high" : "medium", confidence: unauth(h) ? 0.65 : 0.5, locations: [loc], what: "Image/audio generation, headless browsers or transcription are called without throttling.", impact: "A loop can burn through credits or exhaust server CPU and memory.", cwe: "CWE-770", agentRule: "Paid or CPU-heavy endpoints need auth, per-user quotas and rate limits." });
      const w = where(h);
      if ((SIGNUP.test(w) || /admin\.createUser|auth\.admin|createUser\(/.test(t)) && /(signUp\(|createUser\(|\.create\(\s*\{[^}]*email|insert\(\s*\{[^}]*email)/i.test(t) && !limited && !CAPTCHA.test(t) && h.kind !== "edge-function")
        push(`${h.file}:${h.name}:signup`, { title: `${label(h)} creates accounts with no rate limit or CAPTCHA`, severity: /admin\.createUser|createUser\(/.test(t) ? "medium" : "low", confidence: 0.5, locations: [loc], what: "Bots can register unlimited accounts.", impact: "Fake-account floods, confirmation-email spam to victims, free-tier abuse.", cwe: "CWE-799", agentRule: "Signup endpoints need rate limiting and a CAPTCHA/turnstile on public forms." });
      // uploads without a size limit
      if (/formData\(\)/.test(t) && /\.get\(\s*["'](file|image|upload|avatar|document)["']\s*\)/.test(t) && !/(\.size\b|maxSize|MAX_(FILE|SIZE|UPLOAD)|content-length|limit)/i.test(t))
        push(`${h.file}:${h.name}:upload`, { title: `${label(h)} accepts file uploads with no size limit`, severity: "low", confidence: 0.5, locations: [loc], what: "The handler reads an uploaded file without checking its size or type.", impact: "Storage and bandwidth exhaustion; oversized bodies can crash the server.", cwe: "CWE-770" });
    }
    return out;
  },
};

export const flowChecks: Check[] = [authFlows, abuse];
export type { Severity };
