import ts from "typescript";

/** target built on the page's own origin: location.protocol + "//" + location.host + ..., so the host cannot be attacker-chosen */
const SAME_HOST = /\b(?:window\.)?location\.(?:protocol|host|hostname|origin)\b|\.origin\b/;

export type DomRule = "dom-xss" | "code-injection" | "open-redirect" | "script-src" | "postmessage-origin" | "api-data-html";

export interface DomIssue {
  rule: DomRule;
  severity: "high" | "medium" | "low";
  confidence: number;
  line: number;
  sink: string;
  source: string;
  snippet: string;
}

const SOURCE_PROP = /^(?:(?:window|self|top|parent)\.)?(?:document\.)?location(?:\.(?:hash|search|href|pathname))?$|^document\.(?:URL|documentURI|referrer|cookie|baseURI)$|^(?:window\.)?name$/;
const STORAGE = /^(?:window\.)?(?:local|session)Storage\.getItem$/;
const HTML_SINKS = new Set(["innerHTML", "outerHTML"]);

function lineOf(sf: ts.SourceFile, n: ts.Node) { return sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1; }

export function analyzeDom(code: string, lineOffset = 0, fileName = "inline.js"): DomIssue[] {
  let sf: ts.SourceFile;
  try { sf = ts.createSourceFile(fileName, code, ts.ScriptTarget.Latest, true, ts.ScriptKind.JS); } catch { return []; }
  const issues: DomIssue[] = [];
  const tainted = new Map<string, string>(); // name -> source description
  const apiTainted = new Set<string>();

  const sameHost = (e: ts.Node): boolean => {
    if (SAME_HOST.test(e.getText())) return true;
    if (ts.isIdentifier(e)) { const m = new RegExp(`\\b${e.text}\\s*=\\s*([^;\\n]+)`).exec(code); return !!m && SAME_HOST.test(m[1]); }
    return false;
  };
  const srcOf = (n: ts.Node): string | undefined => {
    let found: string | undefined;
    const visit = (x: ts.Node) => {
      if (found) return;
      if (ts.isPropertyAccessExpression(x) || ts.isIdentifier(x) && x.text === "location") {
        const t = x.getText(sf);
        if (SOURCE_PROP.test(t) && !(ts.isIdentifier(x) && ts.isPropertyAccessExpression(x.parent) && x.parent.expression === x)) { found = t; return; }
      }
      if (ts.isCallExpression(x) && STORAGE.test(x.expression.getText(sf))) { found = x.expression.getText(sf) + "()"; return; }
      if (ts.isIdentifier(x) && tainted.has(x.text)) {
        const p = x.parent;
        if (!(ts.isPropertyAccessExpression(p) && p.name === x) && !(ts.isPropertyAssignment(p) && p.name === x)) { found = tainted.get(x.text); return; }
      }
      ts.forEachChild(x, visit);
    };
    visit(n);
    return found;
  };
  const apiSrc = (n: ts.Node): boolean => {
    let hit = false;
    const visit = (x: ts.Node) => {
      if (hit) return;
      if (ts.isIdentifier(x) && apiTainted.has(x.text)) { const p = x.parent; if (!(ts.isPropertyAccessExpression(p) && p.name === x)) { hit = true; return; } }
      ts.forEachChild(x, visit);
    };
    visit(n);
    return hit;
  };
  const names = (b: ts.BindingName, o: string[] = []): string[] => { if (ts.isIdentifier(b)) o.push(b.text); else for (const e of b.elements) if (ts.isBindingElement(e)) names(e.name, o); return o; };

  // pass 1: propagate taint through declarations/assignments (3 rounds ≈ fixpoint for typical code)
  for (let round = 0; round < 3; round++) {
    const visit = (n: ts.Node) => {
      if (ts.isVariableDeclaration(n) && n.initializer) {
        const s = srcOf(n.initializer);
        if (s) names(n.name).forEach((x) => tainted.set(x, s));
        const t = n.initializer.getText(sf);
        if (/\.json\(\)|\.from\(|\.rpc\(|\bfetch\(/.test(t) && /\bawait\b/.test(t)) names(n.name).forEach((x) => apiTainted.add(x));
        if (apiSrc(n.initializer)) names(n.name).forEach((x) => apiTainted.add(x));
      }
      if (ts.isBinaryExpression(n) && n.operatorToken.kind === ts.SyntaxKind.EqualsToken && ts.isIdentifier(n.left)) {
        const s = srcOf(n.right);
        if (s) tainted.set(n.left.text, s);
      }
      if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression) && n.expression.name.text === "then") {
        const chain = n.expression.expression.getText(sf);
        const cb = n.arguments[0];
        if (cb && (ts.isArrowFunction(cb) || ts.isFunctionExpression(cb)) && /\.json\(\)|\bfetch\(|\.from\(|\.rpc\(/.test(chain)) {
          for (const p of cb.parameters) names(p.name).forEach((x) => apiTainted.add(x));
        }
      }
      // message handlers: event.data is attacker-controlled (cross-origin) unless origin is checked
      if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression) && n.expression.name.text === "addEventListener" && ts.isStringLiteralLike(n.arguments[0]) && n.arguments[0].text === "message") {
        const h = n.arguments[1];
        if (h && (ts.isArrowFunction(h) || ts.isFunctionExpression(h))) {
          const p0 = h.parameters[0];
          if (p0 && ts.isIdentifier(p0.name)) tainted.set(p0.name.text, "postMessage event");
          if (!/\.origin\b/.test(h.getText(sf))) {
            issues.push({ rule: "postmessage-origin", severity: "medium", confidence: 0.7, line: lineOf(sf, n) + lineOffset, sink: "message listener", source: "window.postMessage", snippet: n.getText(sf).split("\n")[0].slice(0, 120) });
          }
        }
      }
      ts.forEachChild(n, visit);
    };
    visit(sf);
  }

  const report = (rule: DomRule, severity: DomIssue["severity"], confidence: number, node: ts.Node, sink: string, source: string) =>
    issues.push({ rule, severity, confidence, line: lineOf(sf, node) + lineOffset, sink, source, snippet: node.getText(sf).split("\n")[0].slice(0, 140) });

  const visit2 = (n: ts.Node) => {
    if (ts.isBinaryExpression(n) && (n.operatorToken.kind === ts.SyntaxKind.EqualsToken || n.operatorToken.kind === ts.SyntaxKind.PlusEqualsToken) && ts.isPropertyAccessExpression(n.left)) {
      const prop = n.left.name.text;
      const lhs = n.left.getText(sf);
      if (HTML_SINKS.has(prop)) {
        const s = srcOf(n.right);
        if (s) report("dom-xss", s.includes("Storage") ? "medium" : "high", s.includes("Storage") ? 0.5 : 0.85, n, prop, s);
        else if (apiSrc(n.right)) report("api-data-html", "medium", 0.5, n, prop, "server/API data");
      } else if (/^(?:window\.|document\.)?location(?:\.href)?$/.test(lhs)) {
        const s = srcOf(n.right);
        if (s && !/^(?:window\.)?location\.(?:pathname|href)?$/.test(s) && !sameHost(n.right)) report("open-redirect", "medium", 0.7, n, lhs, s);
        else if (!s && apiSrc(n.right)) report("open-redirect", "low", 0.3, n, lhs, "server/API data");
      } else if (prop === "src" || prop === "srcdoc" || prop === "href") {
        const s = srcOf(n.right);
        if (s && (prop !== "href" || /script|frame/i.test(n.left.expression.getText(sf)))) report("script-src", /script|frame/i.test(n.left.expression.getText(sf)) ? "high" : "low", /script|frame/i.test(n.left.expression.getText(sf)) ? 0.8 : 0.3, n, lhs, s);
      }
    }
    if (ts.isCallExpression(n)) {
      const callee = n.expression.getText(sf);
      const args = n.arguments;
      const anyArg = (from = 0) => { for (let i = from; i < args.length; i++) { const s = srcOf(args[i]); if (s) return s; } return undefined; };
      if (/^document\.write(?:ln)?$/.test(callee)) { const s = anyArg(); if (s) report("dom-xss", "high", 0.85, n, callee, s); }
      else if (/^(?:window\.)?eval$/.test(callee)) { const s = anyArg(); if (s) report("code-injection", "high", 0.9, n, "eval", s); }
      else if (callee === "Function") { const s = anyArg(); if (s) report("code-injection", "high", 0.9, n, "Function()", s); }
      else if (/^(?:window\.)?set(?:Timeout|Interval)$/.test(callee) && args[0] && !ts.isArrowFunction(args[0]) && !ts.isFunctionExpression(args[0]) && !ts.isIdentifier(args[0])) { const s = srcOf(args[0]); if (s) report("code-injection", "high", 0.8, n, callee, s); }
      else if (/\.insertAdjacentHTML$/.test(callee)) { const s = srcOf(args[1] ?? n); if (s) report("dom-xss", "high", 0.85, n, "insertAdjacentHTML", s); else if (args[1] && apiSrc(args[1])) report("api-data-html", "medium", 0.5, n, "insertAdjacentHTML", "server/API data"); }
      else if (/\.(?:html|append|prepend|after|before)$/.test(callee) && /^\$|jQuery/.test(callee) || /\$\([^)]*\)\.html$/.test(callee)) { if (/\.html$/.test(callee)) { const s = anyArg(); if (s) report("dom-xss", "high", 0.8, n, ".html()", s); } }
      else if (/^(?:window\.)?open$/.test(callee) || /location\.(?:assign|replace)$/.test(callee)) { const s = srcOf(args[0] ?? n); if (s && args[0] && !sameHost(args[0])) report("open-redirect", "medium", 0.7, n, callee, s); }
      else if (/\.setAttribute$/.test(callee) && args[0] && ts.isStringLiteralLike(args[0]) && /^(on\w+|srcdoc|src|href|formaction)$/i.test(args[0].text) && args[1]) {
        const s = srcOf(args[1]);
        if (s) report("dom-xss", /^on|srcdoc/i.test(args[0].text) ? "high" : "medium", 0.7, n, `setAttribute(${args[0].text})`, s);
      }
    }
    if (ts.isNewExpression(n) && n.expression.getText(sf) === "Function") {
      const s = n.arguments?.map((a) => srcOf(a)).find(Boolean);
      if (s) report("code-injection", "high", 0.9, n, "new Function()", s);
    }
    ts.forEachChild(n, visit2);
  };
  visit2(sf);
  const seen = new Set<string>();
  return issues.filter((i) => { const k = `${i.rule}|${i.line}|${i.sink}`; if (seen.has(k)) return false; seen.add(k); return true; });
}
