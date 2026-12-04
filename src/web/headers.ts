export type ServerKind = "apache" | "nginx" | "vercel" | "netlify" | "netlify-toml" | "caddy" | "next";
export const SERVER_KINDS: ServerKind[] = ["apache", "nginx", "vercel", "netlify", "netlify-toml", "caddy", "next"];

export interface HeaderSet { hsts: boolean; csp?: string }

const BASE: Array<[string, string]> = [
  ["X-Content-Type-Options", "nosniff"],
  ["X-Frame-Options", "DENY"],
  ["Referrer-Policy", "strict-origin-when-cross-origin"],
  ["Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()"],
  ["Cross-Origin-Opener-Policy", "same-origin"],
];

function list(o: HeaderSet): Array<[string, string]> {
  const h: Array<[string, string]> = [...BASE];
  if (o.hsts) h.unshift(["Strict-Transport-Security", "max-age=31536000; includeSubDomains"]);
  if (o.csp) h.push(["Content-Security-Policy", o.csp]);
  return h;
}

/** Ready-to-paste server configuration. HSTS is opt-in because it is sticky: only enable once HTTPS works everywhere. */
export function headerConfig(kind: ServerKind, o: HeaderSet): { file: string; content: string; notes: string[] } {
  const h = list(o);
  const notes: string[] = [];
  if (o.hsts) notes.push("HSTS is sticky: browsers will refuse HTTP for a year. Make sure HTTPS works for the domain and every subdomain first.");
  switch (kind) {
    case "apache":
      return { file: ".htaccess", notes, content: [
        "# --- VibePatch: HTTPS + security headers ---",
        "<IfModule mod_rewrite.c>",
        "  RewriteEngine On",
        "  RewriteCond %{HTTPS} !=on",
        "  RewriteCond %{HTTP:X-Forwarded-Proto} !https",
        "  RewriteRule ^(.*)$ https://%{HTTP_HOST}%{REQUEST_URI} [L,R=301]",
        "</IfModule>",
        "<IfModule mod_headers.c>",
        ...h.map(([k, v]) => `  Header always set ${k} "${v.replace(/"/g, '\\"')}"`),
        "</IfModule>",
        "# Hide server versions (also set in the main config: ServerTokens Prod, ServerSignature Off, TraceEnable Off)",
        "<IfModule mod_headers.c>",
        "  Header always unset X-Powered-By",
        "</IfModule>",
        "# Never serve dotfiles (.env, .git, .htpasswd) or backups",
        '<FilesMatch "^\\.(?!well-known)|\\.(bak|sql|old|orig|swp)$">',
        "  Require all denied",
        "</FilesMatch>",
        "# --- end VibePatch ---",
        "",
      ].join("\n") };
    case "nginx":
      return { file: "nginx.conf (inside the server { } block)", notes, content: [
        "server_tokens off;",
        ...h.map(([k, v]) => `add_header ${k} "${v.replace(/"/g, '\\"')}" always;`),
        "location ~ /\\.(?!well-known) { deny all; }",
        "location ~* \\.(bak|sql|old|orig|swp)$ { deny all; }",
        "# Redirect HTTP → HTTPS (separate server block listening on 80):",
        "# server { listen 80; server_name example.com; return 301 https://$host$request_uri; }",
        "",
      ].join("\n") };
    case "vercel":
      return { file: "vercel.json", notes, content: JSON.stringify({ headers: [{ source: "/(.*)", headers: h.map(([key, value]) => ({ key, value })) }] }, null, 2) + "\n" };
    case "netlify":
      return { file: "_headers (publish directory)", notes, content: ["/*", ...h.map(([k, v]) => `  ${k}: ${v}`), ""].join("\n") };
    case "netlify-toml":
      return { file: "netlify.toml", notes, content: ["# --- VibePatch: security headers ---", "[[headers]]", '  for = "/*"', "  [headers.values]", ...h.map(([k, v]) => `    ${k} = "${v.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`), "# --- end VibePatch ---", ""].join("\n") };
    case "caddy":
      return { file: "Caddyfile (inside the site block)", notes, content: ["header {", ...h.map(([k, v]) => `  ${k} "${v.replace(/"/g, '\\"')}"`), "  -Server", "  -X-Powered-By", "}", ""].join("\n") };
    case "next":
      return { file: "next.config.js", notes: [...notes, "Next.js inline scripts need a nonce-based CSP via middleware; this static policy is a starting point."], content: [
        "module.exports = {",
        "  async headers() {",
        `    return [{ source: "/(.*)", headers: ${JSON.stringify(h.map(([key, value]) => ({ key, value })), null, 6).replace(/\n/g, "\n    ")} }];`,
        "  },",
        "  poweredByHeader: false,",
        "};",
        "",
      ].join("\n") };
  }
}

/** Merge VibePatch headers into an existing vercel.json (keeps everything else, replaces same-named headers). */
export function mergeVercelJson(existing: string | null, o: HeaderSet): string {
  let j: any = {};
  if (existing) { try { j = JSON.parse(existing); } catch { throw new Error("vercel.json is not valid JSON"); } }
  const ours = list(o).map(([key, value]) => ({ key, value }));
  const names = new Set(ours.map((x) => x.key.toLowerCase()));
  j.headers = Array.isArray(j.headers) ? j.headers : [];
  const all = j.headers.find((r: any) => r?.source === "/(.*)");
  if (all) all.headers = [...(all.headers ?? []).filter((x: any) => !names.has(String(x.key).toLowerCase())), ...ours];
  else j.headers.push({ source: "/(.*)", headers: ours });
  return JSON.stringify(j, null, 2) + "\n";
}

/** Insert an async headers() into a simple next.config.{js,mjs,ts}; returns undefined when the file shape is not recognised. */
export function addNextHeaders(src: string, o: HeaderSet): string | undefined {
  if (/\bheaders\s*\(/.test(src)) return undefined;
  const m = /(module\.exports\s*=\s*\{|export\s+default\s*\{|const\s+nextConfig(?:\s*:\s*[\w.<>]+)?\s*=\s*\{)/.exec(src);
  if (!m) return undefined;
  const rows = list(o).map(([key, value]) => `        { key: ${JSON.stringify(key)}, value: ${JSON.stringify(value)} },`).join("\n");
  const block = `\n  async headers() {\n    return [\n      {\n        source: "/(.*)",\n        headers: [\n${rows}\n        ],\n      },\n    ];\n  },`;
  const at = m.index + m[0].length;
  return src.slice(0, at) + block + src.slice(at);
}
