/** Tolerant, dependency-free HTML scanner: enough structure for security analysis, not a full parser. */
export interface HtmlTag {
  name: string;
  attrs: Record<string, string>;
  line: number;
  index: number;
  /** raw text between <script>/<style> tags */
  body?: string;
  selfClosing: boolean;
}
export interface ParsedHtml {
  tags: HtmlTag[];
  comments: Array<{ text: string; line: number }>;
  scripts: HtmlTag[];
  styles: HtmlTag[];
}

const ATTR = /([^\s"'<>\/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;

export function parseHtml(text: string): ParsedHtml {
  const out: ParsedHtml = { tags: [], comments: [], scripts: [], styles: [] };
  const lineAt = (i: number) => { let l = 1; for (let k = 0; k < i; k++) if (text.charCodeAt(k) === 10) l++; return l; };
  let lastIdx = 0, lastLine = 1;
  const fastLine = (i: number) => { for (let k = lastIdx; k < i; k++) if (text.charCodeAt(k) === 10) lastLine++; lastIdx = i; return lastLine; };
  void lineAt;
  let i = 0;
  const n = text.length;
  while (i < n) {
    const lt = text.indexOf("<", i);
    if (lt === -1) break;
    if (text.startsWith("<!--", lt)) {
      const end = text.indexOf("-->", lt + 4);
      const stop = end === -1 ? n : end;
      out.comments.push({ text: text.slice(lt + 4, stop), line: fastLine(lt) });
      i = end === -1 ? n : end + 3;
      continue;
    }
    if (text[lt + 1] === "/" || text[lt + 1] === "!" || text[lt + 1] === "?") {
      const gt = text.indexOf(">", lt);
      i = gt === -1 ? n : gt + 1;
      continue;
    }
    const m = /^<([a-zA-Z][\w:-]*)/.exec(text.slice(lt, lt + 64));
    if (!m) { i = lt + 1; continue; }
    let j = lt + m[0].length;
    let quote = "";
    while (j < n) {
      const c = text[j];
      if (quote) { if (c === quote) quote = ""; }
      else if (c === '"' || c === "'") quote = c;
      else if (c === ">") break;
      j++;
    }
    const raw = text.slice(lt + m[0].length, j);
    const attrs: Record<string, string> = {};
    ATTR.lastIndex = 0;
    let am: RegExpExecArray | null;
    while ((am = ATTR.exec(raw))) {
      if (am[1] === "/") continue;
      attrs[am[1].toLowerCase()] = am[2] ?? am[3] ?? am[4] ?? "";
    }
    const name = m[1].toLowerCase();
    const tag: HtmlTag = { name, attrs, line: fastLine(lt), index: lt, selfClosing: raw.trimEnd().endsWith("/") };
    i = j + 1;
    if (name === "script" || name === "style") {
      const close = new RegExp(`</${name}\\s*>`, "i");
      const rest = text.slice(i);
      const cm = close.exec(rest);
      tag.body = cm ? rest.slice(0, cm.index) : rest;
      i += cm ? cm.index + cm[0].length : rest.length;
      (name === "script" ? out.scripts : out.styles).push(tag);
    }
    out.tags.push(tag);
  }
  return out;
}

export const isJsScript = (t: HtmlTag) => {
  const type = (t.attrs.type ?? "").toLowerCase();
  return !type || /javascript|ecmascript|module/.test(type);
};
