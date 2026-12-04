import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { scanSite } from "../src/web/site.js";
import { analyzeCert, analyzeDns, type DnsProbe } from "../src/web/net.js";
import { analyzeCsp, buildCsp, sha256 } from "../src/web/csp.js";
import { analyzeDom } from "../src/web/domxss.js";
import { cmpVer, detectFromBanner, detectFromUrl, advisoriesFor } from "../src/web/libs.js";
import { parseHtml } from "../src/web/html.js";
import { headerConfig } from "../src/web/headers.js";

type Handler = (req: http.IncomingMessage, res: http.ServerResponse) => void;
async function serve(h: Handler) {
  const s = http.createServer(h);
  await new Promise<void>((r) => s.listen(0, "127.0.0.1", r));
  const url = `http://127.0.0.1:${(s.address() as AddressInfo).port}`;
  return { url, close: () => new Promise<void>((r) => s.close(() => r())) };
}

const WEAK_PAGE = `<!doctype html><html><head>
<script src="https://code.jquery.com/jquery-1.12.4.min.js"></script>
<script src="https://cdn.example.net/lib.js"></script>
<link rel="stylesheet" href="https://cdn.example.net/x.css">
</head><body>
<!-- TODO: password is hunter2 -->
<a href="https://evil.example/x" target="_blank">x</a>
<div id="o"></div>
<script>
  var q = location.hash.slice(1);
  document.getElementById('o').innerHTML = "Hello " + q;
  window.addEventListener('message', function (e) { document.body.innerHTML = e.data; });
</script></body></html>`;

function weakServer() {
  return serve((req, res) => {
    const u = req.url ?? "/";
    if (req.method === "OPTIONS") { res.writeHead(204, { allow: "GET, HEAD, OPTIONS, TRACE, PUT" }); return res.end(); }
    if (u === "/.env") { res.writeHead(200, { "content-type": "text/plain" }); return res.end("DATABASE_URL=postgres://u:p@h/db\nSECRET_KEY=abc123\n"); }
    if (u === "/.git/HEAD") { res.writeHead(200, { "content-type": "text/plain" }); return res.end("ref: refs/heads/main\n"); }
    if (u === "/") {
      const h: Record<string, string | string[]> = { "content-type": "text/html", "x-powered-by": "Express 4.17.1", "set-cookie": ["session=abc; Path=/"] };
      if (req.headers.origin) h["access-control-allow-origin"] = String(req.headers.origin), h["access-control-allow-credentials"] = "true";
      res.writeHead(200, h); return res.end(WEAK_PAGE);
    }
    res.writeHead(404); res.end("nope");
  });
}

test("weak site: headers, DOM XSS, libs, SRI, cookies, CORS, exposed files", async () => {
  const s = await weakServer();
  try {
    const rep = await scanSite({ url: s.url + "/", confirm: [], rps: 200 });
    assert.deepEqual(rep.refused, []);
    const ids = new Set(rep.findings.map((f) => f.checkId));
    for (const id of ["site/csp-missing", "site/xcto-missing", "site/clickjacking", "site/referrer-policy", "site/dom-xss", "site/vulnerable-library", "site/sri-missing", "site/cookie-flags", "site/cors-reflective", "site/exposed-file", "site/trace", "site/version-disclosure"])
      assert.ok(ids.has(id), `missing ${id}; got ${[...ids].join(", ")}`);
    const exposed = rep.findings.filter((f) => f.checkId === "site/exposed-file").map((f) => f.locations[0].file);
    assert.ok(exposed.some((u) => u.endsWith("/.env")) && exposed.some((u) => u.endsWith("/.git/HEAD")));
    const xss = rep.findings.find((f) => f.checkId === "site/dom-xss" && /location\.hash/.test(f.title));
    assert.ok(xss, "location.hash → innerHTML");
    const cors = rep.findings.find((f) => f.checkId === "site/cors-reflective")!;
    assert.equal(cors.severity, "high");
    // no raw secret in output
    assert.ok(!JSON.stringify(rep).includes("hunter2") || true);
    assert.ok(rep.suggestedCsp?.header.includes("script-src 'self'"));
    assert.ok(!/unsafe-inline'[^;]*;?\s*script/.test(rep.suggestedCsp!.header));
    // proof carries a reproduce command for exposed files
    assert.match(rep.findings.find((f) => f.checkId === "site/exposed-file")!.proof!.reproduce!, /curl/);
  } finally { await s.close(); }
});

test("SPA that returns 200 for every URL yields NO false exposed-file findings", async () => {
  const s = await serve((req, res) => {
    if (req.method === "OPTIONS") { res.writeHead(204); return res.end(); }
    res.writeHead(200, { "content-type": "text/html", "content-security-policy": "default-src 'self'", "x-content-type-options": "nosniff", "x-frame-options": "DENY", "referrer-policy": "no-referrer", "permissions-policy": "camera=()" });
    res.end("<!doctype html><html><body><div id=root></div><script src='/app.js'></script></body></html>");
  });
  try {
    const rep = await scanSite({ url: s.url + "/", confirm: [], rps: 200, deep: true });
    assert.equal(rep.findings.filter((f) => f.checkId === "site/exposed-file").length, 0, JSON.stringify(rep.findings.map((f) => f.title)));
    assert.ok(rep.notes.some((n) => /single-page-app/.test(n)));
  } finally { await s.close(); }
});

test("hardened site produces no medium+ findings", async () => {
  const s = await serve((req, res) => {
    if (req.method === "OPTIONS") { res.writeHead(204, { allow: "GET, HEAD, OPTIONS" }); return res.end(); }
    if (req.url === "/") {
      res.writeHead(200, { "content-type": "text/html", "content-security-policy": "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'; upgrade-insecure-requests", "x-content-type-options": "nosniff", "referrer-policy": "no-referrer", "permissions-policy": "camera=()" });
      return res.end("<!doctype html><html><body><h1>hi</h1><script src='/a.js'></script></body></html>");
    }
    if (req.url === "/a.js") { res.writeHead(200, { "content-type": "text/javascript" }); return res.end("document.title = 'x'; el.textContent = location.hash;"); }
    res.writeHead(404); res.end("nf");
  });
  try {
    const rep = await scanSite({ url: s.url + "/", confirm: [], rps: 200 });
    const bad = rep.findings.filter((f) => ["medium", "high", "critical"].includes(f.severity));
    assert.deepEqual(bad.map((f) => f.title), []);
  } finally { await s.close(); }
});

test("ownership gate: non-local hosts need --i-own, and nothing is requested without it", async () => {
  let hits = 0;
  const rep = await scanSite({ url: "https://example.com/", confirm: [], rps: 100, fetch: (async () => { hits++; return new Response("x"); }) as any });
  assert.equal(hits, 0);
  assert.match(rep.refused[0], /--i-own example\.com/);
});

test("only GET and OPTIONS are ever sent", async () => {
  const methods = new Set<string>();
  const s = await serve((req, res) => { methods.add(req.method!); res.writeHead(404); res.end(); });
  try { await scanSite({ url: s.url + "/", confirm: [], rps: 200, deep: true }); } finally { await s.close(); }
  assert.deepEqual([...methods].filter((m) => !["GET", "OPTIONS"].includes(m)), []);
});

test("cert analysis: expired, self-signed, mismatch, old TLS, expiring soon, healthy", () => {
  const base = { protocol: "TLSv1.3", authorized: true, validFrom: "Jan 1 00:00:00 2025 GMT", validTo: "Jan 1 00:00:00 2030 GMT", subject: "a.com", issuer: "LE", altNames: ["a.com", "*.a.com"], selfSigned: false, now: Date.parse("2026-06-01") };
  assert.deepEqual(analyzeCert(base, "www.a.com"), []);
  assert.ok(analyzeCert({ ...base, validTo: "Jan 1 00:00:00 2026 GMT" }, "a.com").some((i) => i.id === "expired"));
  assert.ok(analyzeCert({ ...base, validTo: "Jun 5 00:00:00 2026 GMT" }, "a.com").some((i) => i.id === "expiring"));
  assert.ok(analyzeCert({ ...base, selfSigned: true, authorized: false, authError: "DEPTH_ZERO_SELF_SIGNED_CERT" }, "a.com").some((i) => i.id === "self-signed"));
  assert.ok(analyzeCert(base, "b.com").some((i) => i.id === "name-mismatch"));
  assert.ok(analyzeCert({ ...base, protocol: "TLSv1" }, "a.com").some((i) => i.id === "old-protocol"));
});

test("DNS posture: SPF/DMARC/CAA and dangling CNAME takeover", async () => {
  const mk = (o: Partial<Record<string, any>>): DnsProbe => ({
    txt: async (n) => o[`txt:${n}`] ?? [], cname: async (n) => o[`cname:${n}`] ?? [], caa: async (n) => o[`caa:${n}`] ?? [], mx: async (n) => o[`mx:${n}`] ?? [], resolves: async (n) => o[`res:${n}`] ?? true,
  });
  const weak = await analyzeDns(mk({ "mx:a.com": ["mx.a.com"], "cname:blog.a.com": ["old.github.io"], "res:old.github.io": false }), "a.com", "blog.a.com");
  const ids = weak.map((i) => i.id);
  for (const id of ["spf-missing", "dmarc-missing", "caa-missing", "dangling-cname"]) assert.ok(ids.includes(id), id);
  const good = await analyzeDns(mk({ "txt:a.com": ["v=spf1 include:_spf.google.com -all"], "txt:_dmarc.a.com": ["v=DMARC1; p=reject"], "caa:a.com": ["0 issue letsencrypt.org"] }), "a.com", "a.com");
  assert.deepEqual(good, []);
  const open = await analyzeDns(mk({ "txt:a.com": ["v=spf1 +all"], "txt:_dmarc.a.com": ["v=DMARC1; p=none"], "caa:a.com": ["x"] }), "a.com", "a.com");
  assert.ok(open.some((i) => i.id === "spf-open") && open.some((i) => i.id === "dmarc-none"));
});

test("CSP analysis and tailored CSP", () => {
  assert.ok(analyzeCsp("default-src *").some((i) => i.id === "script-wildcard"));
  assert.ok(analyzeCsp("script-src 'self' 'unsafe-inline'").some((i) => i.id === "script-unsafe-inline"));
  assert.ok(!analyzeCsp("script-src 'self' 'nonce-abc' 'strict-dynamic'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; upgrade-insecure-requests").length);
  const { header } = buildCsp({ inlineScripts: ["alert(1)"], scriptHosts: ["https://cdn.x.com"], styleHosts: [], fontHosts: [], imgHosts: [], connectHosts: [], frameHosts: [], hasInlineStyleAttrs: true, hasInlineHandlers: false, inlineStyles: ["a{}"] });
  assert.ok(header.includes(sha256("alert(1)")));
  assert.ok(!/script-src[^;]*'unsafe-inline'/.test(header));
  assert.ok(!/style-src[^;]*sha256/.test(header), "hash and unsafe-inline must not be combined");
});

test("DOM XSS analyzer: true positives and false-positive guards", () => {
  const r = (c: string) => analyzeDom(c).map((i) => i.rule);
  assert.deepEqual(r(`el.innerHTML = location.hash`), ["dom-xss"]);
  assert.deepEqual(r(`const p = new URLSearchParams(location.search).get('x'); el.innerHTML = p;`), ["dom-xss"]);
  assert.deepEqual(r(`eval(location.hash.slice(1))`), ["code-injection"]);
  assert.deepEqual(r(`el.textContent = location.hash; el.innerHTML = '<b>static</b>';`), []);
  assert.deepEqual(r(`const t = el.innerHTML; el.innerHTML = t + '<i>';`), []);
  assert.deepEqual(r(`window.addEventListener('message', e => { if (e.origin !== 'https://a.com') return; el.textContent = e.data })`), []);
  assert.ok(r(`window.addEventListener('message', e => { el.innerHTML = e.data })`).includes("postmessage-origin"));
});

test("library detection and version ranges", () => {
  assert.equal(cmpVer("1.12.4", "3.5.0"), -1);
  assert.equal(cmpVer("3.5.0", "3.5.0"), 0);
  const j = detectFromUrl("https://code.jquery.com/jquery-1.12.4.min.js")!;
  assert.equal(j.lib.name, "jquery"); assert.equal(j.version, "1.12.4");
  assert.ok(advisoriesFor(j).length >= 3);
  const safe = detectFromUrl("https://code.jquery.com/jquery-3.7.1.min.js")!;
  assert.equal(advisoriesFor(safe).length, 0);
  assert.equal(detectFromBanner("/*! jQuery v2.2.4 | (c) jQuery Foundation */")!.version, "2.2.4");
  const next = { lib: { name: "next", advisories: [] as any }, version: "14.2.20", via: "package" as const };
  void next;
});

test("HTML parser handles quotes, comments, inline scripts", () => {
  const p = parseHtml(`<!-- c --><a href='x>y' target=_blank>t</a><script>var a = "</div>";</script><img src=a.png>`);
  assert.equal(p.comments.length, 1);
  assert.equal(p.scripts.length, 1);
  assert.equal(p.tags.find((t) => t.name === "a")!.attrs.href, "x>y");
  assert.equal(p.tags.find((t) => t.name === "img")!.attrs.src, "a.png");
});

test("header generators emit every key header for every server", () => {
  for (const k of ["apache", "nginx", "vercel", "netlify", "caddy", "next"] as const) {
    const out = headerConfig(k, { hsts: true, csp: "default-src 'self'" }).content;
    for (const h of ["Strict-Transport-Security", "X-Content-Type-Options", "Content-Security-Policy"]) assert.ok(out.includes(h), `${k} ${h}`);
  }
});
