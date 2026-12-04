import tls from "node:tls";
import dns from "node:dns/promises";

export interface CertInfo {
  protocol: string | null;
  authorized: boolean;
  authError?: string;
  validFrom: string;
  validTo: string;
  subject: string;
  issuer: string;
  altNames: string[];
  selfSigned: boolean;
  sigAlg?: string;
  keyBits?: number;
  now?: number;
}
export type TlsProbe = (host: string, port: number) => Promise<CertInfo>;

export interface Issue { id: string; severity: "critical" | "high" | "medium" | "low" | "info"; title: string; what: string; impact: string; evidence?: string; cwe?: string }

export const realTls: TlsProbe = (host, port) =>
  new Promise((resolve, reject) => {
    const s = tls.connect({ host, port, servername: host, rejectUnauthorized: false, timeout: 10_000 }, () => {
      const c = s.getPeerCertificate();
      const info: CertInfo = {
        protocol: s.getProtocol(), authorized: s.authorized, authError: s.authorizationError ? String(s.authorizationError) : undefined,
        validFrom: c.valid_from, validTo: c.valid_to,
        subject: String(c.subject?.CN ?? ""), issuer: String(c.issuer?.O ?? c.issuer?.CN ?? ""),
        altNames: (c.subjectaltname ?? "").split(/,\s*/).map((x) => x.replace(/^DNS:/, "")).filter(Boolean),
        selfSigned: JSON.stringify(c.subject) === JSON.stringify(c.issuer),
        keyBits: (c as any).bits,
      };
      s.end();
      resolve(info);
    });
    s.on("error", reject);
    s.on("timeout", () => { s.destroy(); reject(new Error("TLS timeout")); });
  });

function hostMatches(host: string, names: string[]): boolean {
  return names.some((n) => n === host || (n.startsWith("*.") && host.split(".").slice(1).join(".") === n.slice(2)));
}

/** Pure function: easy to unit test with fabricated CertInfo. */
export function analyzeCert(c: CertInfo, host: string): Issue[] {
  const out: Issue[] = [];
  const now = c.now ?? Date.now();
  const to = Date.parse(c.validTo), from = Date.parse(c.validFrom);
  const days = Math.floor((to - now) / 86_400_000);
  if (!Number.isNaN(to)) {
    if (to < now) out.push({ id: "expired", severity: "high", title: "TLS certificate has expired", what: `The certificate expired on ${c.validTo}. Browsers show a full-page warning.`, impact: "Visitors are blocked or trained to click through warnings.", evidence: c.validTo });
    else if (days < 14) out.push({ id: "expiring", severity: days < 5 ? "high" : "medium", title: `TLS certificate expires in ${days} days`, what: `Valid until ${c.validTo}. Check that automatic renewal (certbot/ACME) is working.`, impact: "An expired certificate takes the site down for visitors.", evidence: c.validTo });
  }
  if (!Number.isNaN(from) && from > now) out.push({ id: "not-yet", severity: "high", title: "TLS certificate is not valid yet", what: `Valid from ${c.validFrom}.`, impact: "Browsers reject it.", evidence: c.validFrom });
  if (c.selfSigned) out.push({ id: "self-signed", severity: "high", title: "TLS certificate is self-signed", what: "The certificate is not issued by a trusted authority.", impact: "Browsers warn visitors; attackers can impersonate the site without being noticed.", evidence: c.issuer });
  else if (!c.authorized && c.authError && !/expired/i.test(c.authError)) out.push({ id: "untrusted", severity: "high", title: "TLS certificate is not trusted", what: `Validation failed: ${c.authError}. A missing intermediate certificate is the usual cause.`, impact: "Some clients (mobile apps, curl, older browsers) refuse to connect.", evidence: c.authError });
  if (c.altNames.length && !hostMatches(host, c.altNames)) out.push({ id: "name-mismatch", severity: "high", title: "TLS certificate does not match the hostname", what: `Certificate covers ${c.altNames.slice(0, 5).join(", ")} but you are serving ${host}.`, impact: "Browsers block the site.", evidence: c.altNames.join(",") });
  if (c.protocol && /^(SSLv|TLSv1(\.0|\.1)?$)/.test(c.protocol)) out.push({ id: "old-protocol", severity: "medium", title: `Server negotiated ${c.protocol}`, what: "TLS 1.0/1.1 are deprecated. Fix: allow only TLS 1.2 and 1.3.", impact: "Known weaknesses (BEAST, POODLE) and PCI non-compliance.", evidence: c.protocol });
  if (c.keyBits && c.keyBits < 2048 && /rsa/i.test(c.sigAlg ?? "rsa")) out.push({ id: "weak-key", severity: "medium", title: `TLS key is only ${c.keyBits} bits`, what: "RSA keys below 2048 bits are considered breakable.", impact: "Traffic could be decrypted or the site impersonated.", evidence: String(c.keyBits) });
  if (c.sigAlg && /sha1|md5/i.test(c.sigAlg)) out.push({ id: "weak-sig", severity: "medium", title: `Certificate signed with ${c.sigAlg}`, what: "SHA-1/MD5 signatures are broken.", impact: "Forged certificates are feasible.", evidence: c.sigAlg });
  return out;
}

export interface DnsProbe {
  txt(name: string): Promise<string[]>;
  cname(name: string): Promise<string[]>;
  caa(name: string): Promise<string[]>;
  mx(name: string): Promise<string[]>;
  resolves(name: string): Promise<boolean>;
}

export const realDns: DnsProbe = {
  txt: async (n) => (await dns.resolveTxt(n).catch(() => [])).map((x) => x.join("")),
  cname: async (n) => dns.resolveCname(n).catch(() => []),
  caa: async (n) => (await dns.resolveCaa(n).catch(() => [])).map((c) => `${c.critical ? 128 : 0} ${(c as any).issue ?? (c as any).iodef ?? ""}`),
  mx: async (n) => (await dns.resolveMx(n).catch(() => [])).map((m) => m.exchange),
  resolves: async (n) => (await dns.resolve(n).then(() => true).catch(() => false)),
};

const TAKEOVER = /(\.s3[.-][a-z0-9-]*\.?amazonaws\.com|\.github\.io|\.herokuapp\.com|\.azurewebsites\.net|\.cloudapp\.net|\.trafficmanager\.net|\.netlify\.app|\.surge\.sh|\.pantheonsite\.io|\.ghost\.io|\.bitbucket\.io|\.readme\.io|\.statuspage\.io|\.zendesk\.com)$/i;

export async function analyzeDns(p: DnsProbe, apex: string, host: string): Promise<Issue[]> {
  const out: Issue[] = [];
  const txt = await p.txt(apex);
  const mx = await p.mx(apex);
  const spf = txt.find((t) => /^v=spf1\b/i.test(t));
  const sendsMail = mx.length > 0;
  if (!spf) out.push({ id: "spf-missing", severity: sendsMail ? "medium" : "low", title: "No SPF record", what: `${apex} has no SPF TXT record. Fix: publish "v=spf1 -all" if it never sends mail, or list your senders and end with -all.`, impact: "Anyone can send email that appears to come from your domain (phishing).", cwe: "CWE-290", evidence: "TXT v=spf1 absent" });
  else if (/\+all\b/.test(spf) || /\s\?all\b/.test(spf)) out.push({ id: "spf-open", severity: "high", title: "SPF allows any sender", what: `SPF is "${spf}". +all / ?all means every server is authorized.`, impact: "Email spoofing is trivial.", cwe: "CWE-290", evidence: spf });
  else if (/\s~all\b/.test(spf)) out.push({ id: "spf-soft", severity: "low", title: "SPF uses soft-fail (~all)", what: `SPF is "${spf}". Prefer -all once your senders are listed.`, impact: "Spoofed mail is only marked suspicious, not rejected.", cwe: "CWE-290", evidence: spf });
  const dmarc = (await p.txt(`_dmarc.${apex}`)).find((t) => /^v=DMARC1/i.test(t));
  if (!dmarc) out.push({ id: "dmarc-missing", severity: sendsMail ? "medium" : "low", title: "No DMARC record", what: `_dmarc.${apex} has no DMARC policy. Fix: publish "v=DMARC1; p=reject; rua=mailto:you@${apex}" (start with p=none to monitor).`, impact: "Receivers cannot tell that spoofed mail from your domain should be rejected.", cwe: "CWE-290", evidence: "TXT _dmarc absent" });
  else if (/p=none/i.test(dmarc)) out.push({ id: "dmarc-none", severity: "low", title: "DMARC policy is p=none (monitor only)", what: `DMARC is "${dmarc}". After reviewing reports move to p=quarantine, then p=reject.`, impact: "Spoofed mail is still delivered.", cwe: "CWE-290", evidence: dmarc });
  const caa = await p.caa(apex);
  if (!caa.length) out.push({ id: "caa-missing", severity: "info", title: "No CAA record", what: `Add a CAA record to restrict which certificate authorities may issue certificates for ${apex} (e.g. 0 issue "letsencrypt.org").`, impact: "Any CA can issue a certificate for your domain; CAA reduces mis-issuance risk.", evidence: "CAA absent" });
  const cn = await p.cname(host);
  for (const target of cn) {
    if (TAKEOVER.test(target) && !(await p.resolves(target))) out.push({ id: "dangling-cname", severity: "high", title: `Possible subdomain takeover: ${host} → ${target}`, what: `${host} points at ${target}, which no longer resolves. If anyone can claim that name on the provider, they control content on your domain.`, impact: "Attackers can serve phishing pages or steal cookies from your own domain.", cwe: "CWE-284", evidence: `${host} CNAME ${target} (NXDOMAIN)` });
  }
  return out;
}
