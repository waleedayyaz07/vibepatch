import type { Finding } from "../core/types.js";

/** OWASP Top 10 (2021) category for a finding, derived from its check id and CWE. */
const BY_CHECK: Array<[RegExp, string]> = [
  [/^supabase\/(rls|policy|view|anon|storage)|authz\/(missing-auth|idor)|authz\/mass|firebase\/rules|site\/exposed-file/, "A01:2021 Broken Access Control"],
  [/^secrets\/|supabase\/service|site\/secret|site\/tls|site\/hsts|site\/no-https|site\/no-http|web\/static-hardening|authz\/jwt|site\/mixed|web\/html-hygiene.*http/, "A02:2021 Cryptographic Failures"],
  [/dangerous-sinks|web\/dom-xss|site\/dom-xss|raw-sql|web\/dangerous-html/, "A03:2021 Injection"],
  [/payments\/|ai\/endpoint|webhook/, "A04:2021 Insecure Design"],
  [/site\/(csp|xcto|clickjacking|referrer|permissions|cookie|cors|trace|dangerous-methods|version|dns|iframe|robots|sourcemap|html-comment|bucket)|infra\/|web\/hygiene|supabase\/security-definer|supabase\/edge/, "A05:2021 Security Misconfiguration"],
  [/deps\/|site\/vulnerable|site\/sri/, "A06:2021 Vulnerable and Outdated Components"],
  [/authz\/jwt|supabase\/auth/, "A07:2021 Identification and Authentication Failures"],
  [/site\/sri|deps\/typosquat|deps\/hygiene|infra\/.*(pin|inj)/, "A08:2021 Software and Data Integrity Failures"],
  [/log-secret/, "A09:2021 Security Logging and Monitoring Failures"],
  [/ssrf|open-redirect/, "A10:2021 Server-Side Request Forgery"],
];
const BY_CWE: Record<string, string> = {
  "CWE-79": "A03:2021 Injection", "CWE-89": "A03:2021 Injection", "CWE-78": "A03:2021 Injection", "CWE-94": "A03:2021 Injection",
  "CWE-639": "A01:2021 Broken Access Control", "CWE-862": "A01:2021 Broken Access Control", "CWE-285": "A01:2021 Broken Access Control", "CWE-284": "A01:2021 Broken Access Control", "CWE-732": "A01:2021 Broken Access Control", "CWE-538": "A01:2021 Broken Access Control",
  "CWE-798": "A02:2021 Cryptographic Failures", "CWE-319": "A02:2021 Cryptographic Failures", "CWE-295": "A02:2021 Cryptographic Failures", "CWE-312": "A02:2021 Cryptographic Failures",
  "CWE-1104": "A06:2021 Vulnerable and Outdated Components", "CWE-829": "A08:2021 Software and Data Integrity Failures",
  "CWE-918": "A10:2021 Server-Side Request Forgery", "CWE-601": "A01:2021 Broken Access Control", "CWE-693": "A05:2021 Security Misconfiguration", "CWE-1021": "A05:2021 Security Misconfiguration", "CWE-614": "A05:2021 Security Misconfiguration", "CWE-942": "A05:2021 Security Misconfiguration",
};

export function owaspOf(f: Pick<Finding, "checkId" | "cwe">): string | undefined {
  for (const [re, cat] of BY_CHECK) if (re.test(f.checkId)) return cat;
  return f.cwe ? BY_CWE[f.cwe] : undefined;
}
