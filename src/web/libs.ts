/**
 * Curated table of well-known vulnerable / end-of-life front-end and Node libraries.
 * This is deliberately small and conservative (only advisories we are confident about).
 * For complete coverage use `--online` (OSV.dev) or `npm audit`.
 */
export type Sev = "critical" | "high" | "medium" | "low";

export interface Advisory {
  id: string;
  /** [minInclusive, maxExclusive]; null = open end */
  ranges: Array<[string | null, string | null]>;
  severity: Sev;
  summary: string;
  fixed: string;
}

export interface LibDef {
  name: string; // display + npm name
  /** regexes against a URL/file name; group 1 = version */
  url?: RegExp[];
  /** regex against the first KB of the file; first defined group = version */
  banner?: RegExp[];
  advisories: Advisory[];
}

export function parseVer(v: string): number[] {
  return v.replace(/^[^\d]*/, "").split("-")[0].split(".").map((x) => parseInt(x, 10) || 0);
}
export function cmpVer(a: string, b: string): number {
  const x = parseVer(a), y = parseVer(b);
  for (let i = 0; i < Math.max(x.length, y.length, 3); i++) {
    const d = (x[i] ?? 0) - (y[i] ?? 0);
    if (d) return d < 0 ? -1 : 1;
  }
  return 0;
}
export function inRanges(v: string, ranges: Advisory["ranges"]): boolean {
  return ranges.some(([min, max]) => (min === null || cmpVer(v, min) >= 0) && (max === null || cmpVer(v, max) < 0));
}

const nameUrl = (n: string) => new RegExp(`(?:^|[/@._-])${n}(?:\\.min)?[-@/.]v?(\\d+\\.\\d+(?:\\.\\d+)?)`, "i");
const cdnUrl = (n: string) => new RegExp(`/${n}/v?(\\d+\\.\\d+(?:\\.\\d+)?)/`, "i");

export const LIBS: LibDef[] = [
  {
    name: "jquery", url: [nameUrl("jquery"), cdnUrl("jquery")], banner: [/jQuery(?: JavaScript Library)? v?(\d+\.\d+\.\d+)/],
    advisories: [
      { id: "CVE-2020-11022", ranges: [["1.2.0", "3.5.0"]], severity: "medium", summary: "XSS when passing HTML from untrusted sources to .html()/.append() (htmlPrefilter)", fixed: "3.5.0" },
      { id: "CVE-2020-11023", ranges: [["1.0.3", "3.5.0"]], severity: "medium", summary: "XSS via <option> elements in HTML passed to DOM manipulation methods", fixed: "3.5.0" },
      { id: "CVE-2019-11358", ranges: [[null, "3.4.0"]], severity: "medium", summary: "Prototype pollution in jQuery.extend(true, ...)", fixed: "3.4.0" },
      { id: "CVE-2015-9251", ranges: [[null, "3.0.0"]], severity: "medium", summary: "XSS via cross-domain Ajax requests without dataType", fixed: "3.0.0" },
    ],
  },
  {
    name: "jquery-ui", url: [nameUrl("jquery-ui"), cdnUrl("jqueryui"), cdnUrl("jquery-ui")], banner: [/jQuery UI(?: - | )v?(\d+\.\d+\.\d+)/],
    advisories: [
      { id: "CVE-2021-41184", ranges: [[null, "1.13.0"]], severity: "medium", summary: "XSS in the `of` option of the .position() util", fixed: "1.13.0" },
      { id: "CVE-2021-41183", ranges: [[null, "1.13.0"]], severity: "medium", summary: "XSS in *Text options of the Datepicker widget", fixed: "1.13.0" },
    ],
  },
  {
    name: "bootstrap", url: [nameUrl("bootstrap"), cdnUrl("bootstrap"), cdnUrl("twitter-bootstrap")], banner: [/Bootstrap v?(\d+\.\d+\.\d+)/i],
    advisories: [
      { id: "CVE-2019-8331", ranges: [[null, "3.4.1"], ["4.0.0", "4.3.1"]], severity: "medium", summary: "XSS in the tooltip/popover data-template attribute", fixed: "3.4.1 / 4.3.1" },
      { id: "CVE-2018-14040", ranges: [[null, "3.4.0"], ["4.0.0", "4.1.2"]], severity: "medium", summary: "XSS in collapse data-parent attribute", fixed: "3.4.0 / 4.1.2" },
    ],
  },
  {
    name: "angularjs", url: [nameUrl("angular"), cdnUrl("angular\\.js"), cdnUrl("angularjs")], banner: [/AngularJS v(\d+\.\d+\.\d+)/],
    advisories: [
      { id: "EOL-ANGULARJS", ranges: [[null, null]], severity: "high", summary: "AngularJS 1.x reached end-of-life on 2021-12-31; known XSS/ReDoS issues will never be fixed", fixed: "migrate to a supported framework" },
    ],
  },
  {
    name: "lodash", url: [nameUrl("lodash"), cdnUrl("lodash\\.js"), cdnUrl("lodash")], banner: [/lodash(?:\.js)?[\s\S]{0,40}?v?(\d+\.\d+\.\d+)/i],
    advisories: [
      { id: "CVE-2021-23337", ranges: [["4.0.0", "4.17.21"]], severity: "high", summary: "Command injection via _.template", fixed: "4.17.21" },
      { id: "CVE-2020-8203", ranges: [[null, "4.17.19"]], severity: "high", summary: "Prototype pollution in zipObjectDeep", fixed: "4.17.19" },
      { id: "CVE-2019-10744", ranges: [[null, "4.17.12"]], severity: "critical", summary: "Prototype pollution in defaultsDeep", fixed: "4.17.12" },
    ],
  },
  {
    name: "moment", url: [nameUrl("moment"), cdnUrl("moment\\.js"), cdnUrl("moment")], banner: [/moment\.js[\s\S]{0,60}?version\s*:\s*(\d+\.\d+\.\d+)/i],
    advisories: [
      { id: "CVE-2022-31129", ranges: [["2.18.0", "2.29.4"]], severity: "high", summary: "ReDoS in date parsing (inefficient regular expression)", fixed: "2.29.4" },
      { id: "CVE-2022-24785", ranges: [[null, "2.29.2"]], severity: "high", summary: "Path traversal in locale loading", fixed: "2.29.2" },
    ],
  },
  { name: "handlebars", url: [nameUrl("handlebars")], banner: [/Handlebars v?(\d+\.\d+\.\d+)/i], advisories: [{ id: "CVE-2021-23369", ranges: [[null, "4.7.7"]], severity: "critical", summary: "Remote code execution via crafted templates", fixed: "4.7.7" }] },
  { name: "underscore", url: [nameUrl("underscore")], banner: [/Underscore\.js (\d+\.\d+\.\d+)/], advisories: [{ id: "CVE-2021-23358", ranges: [["1.3.2", "1.12.1"]], severity: "high", summary: "Arbitrary code execution via _.template", fixed: "1.12.1" }] },
  {
    name: "axios", url: [nameUrl("axios")], banner: [/axios v?(\d+\.\d+\.\d+)/i],
    advisories: [
      { id: "CVE-2020-28168", ranges: [[null, "0.21.1"]], severity: "medium", summary: "SSRF via redirects to internal hosts", fixed: "0.21.1" },
      { id: "CVE-2023-45857", ranges: [["1.0.0", "1.6.0"]], severity: "medium", summary: "XSRF-TOKEN leaked to third-party hosts", fixed: "1.6.0" },
    ],
  },
  { name: "dompurify", url: [nameUrl("purify"), nameUrl("dompurify")], banner: [/DOMPurify (\d+\.\d+\.\d+)/], advisories: [{ id: "CVE-2024-45801", ranges: [[null, "2.5.4"], ["3.0.0", "3.1.3"]], severity: "high", summary: "Prototype-pollution based sanitizer bypass → XSS", fixed: "2.5.4 / 3.1.3" }] },
  { name: "chart.js", url: [nameUrl("chart"), cdnUrl("Chart\\.js")], banner: [/Chart\.js v?(\d+\.\d+\.\d+)/], advisories: [{ id: "CVE-2020-7746", ranges: [[null, "2.9.4"]], severity: "high", summary: "Prototype pollution in merge helper", fixed: "2.9.4" }] },
  { name: "marked", url: [nameUrl("marked")], banner: [/marked v?(\d+\.\d+\.\d+)/i], advisories: [{ id: "CVE-2022-21680", ranges: [[null, "4.0.10"]], severity: "high", summary: "ReDoS in block.def regular expression", fixed: "4.0.10" }] },
  { name: "vue", url: [nameUrl("vue"), cdnUrl("vue")], banner: [/Vue\.js v(\d+\.\d+\.\d+)/], advisories: [{ id: "EOL-VUE2", ranges: [["2.0.0", "3.0.0"]], severity: "medium", summary: "Vue 2 reached end-of-life on 2023-12-31 and no longer receives security fixes", fixed: "Vue 3" }] },
  // npm-only (server/build dependencies)
  { name: "next", advisories: [
    { id: "CVE-2025-29927", ranges: [["11.1.4", "12.3.5"], ["13.0.0", "13.5.9"], ["14.0.0", "14.2.25"], ["15.0.0", "15.2.3"]], severity: "critical", summary: "Middleware authorization bypass via the x-middleware-subrequest header - any auth enforced only in middleware can be skipped", fixed: "12.3.5 / 13.5.9 / 14.2.25 / 15.2.3" },
    { id: "CVE-2024-34351", ranges: [["13.4.0", "14.1.1"]], severity: "high", summary: "SSRF in Server Actions (Host header)", fixed: "14.1.1" },
  ] },
  { name: "express", advisories: [{ id: "CVE-2024-29041", ranges: [[null, "4.19.2"]], severity: "medium", summary: "Open redirect via malformed URLs in res.redirect/location", fixed: "4.19.2" }] },
  { name: "jsonwebtoken", advisories: [{ id: "CVE-2022-23529", ranges: [[null, "9.0.0"]], severity: "high", summary: "Insecure key handling allows signature-verification bypass / RCE with attacker-controlled secrets", fixed: "9.0.0" }] },
  { name: "serialize-javascript", advisories: [{ id: "CVE-2024-11831", ranges: [[null, "6.0.2"]], severity: "medium", summary: "XSS via crafted regex/URL serialization", fixed: "6.0.2" }] },
  { name: "cookie", advisories: [{ id: "CVE-2024-47764", ranges: [[null, "0.7.0"]], severity: "low", summary: "Cookie name/path/domain accepts out-of-bounds characters", fixed: "0.7.0" }] },
];

export interface LibHit { lib: LibDef; version: string; via: "url" | "banner" | "package" }

export function detectFromUrl(url: string): LibHit | undefined {
  const path = (() => { try { const u = new URL(url, "https://x.invalid"); return u.pathname; } catch { return url; } })();
  for (const lib of LIBS) {
    for (const rx of lib.url ?? []) {
      const m = rx.exec(path);
      if (m) return { lib, version: m[1], via: "url" };
    }
  }
  return undefined;
}

export function detectFromBanner(text: string): LibHit | undefined {
  const head = text.slice(0, 2500);
  for (const lib of LIBS) {
    for (const rx of lib.banner ?? []) {
      const m = rx.exec(head);
      const v = m?.slice(1).find((x) => !!x);
      if (v) return { lib, version: v, via: "banner" };
    }
  }
  return undefined;
}

export function advisoriesFor(hit: LibHit): Advisory[] {
  return hit.lib.advisories.filter((a) => (a.ranges.length === 1 && a.ranges[0][0] === null && a.ranges[0][1] === null) ? true : inRanges(hit.version, a.ranges));
}

export function lookupNpm(name: string, version: string): Advisory[] {
  const lib = LIBS.find((l) => l.name === name || (name === "angular" && false));
  if (!lib) return [];
  return advisoriesFor({ lib, version, via: "package" });
}

export const SEV_RANK: Record<Sev, number> = { low: 1, medium: 2, high: 3, critical: 4 };
export function worst(a: Advisory[]): Sev {
  return a.reduce<Sev>((w, x) => (SEV_RANK[x.severity] > SEV_RANK[w] ? x.severity : w), "low");
}
