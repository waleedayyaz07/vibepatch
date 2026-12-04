/** Minimal unified-diff generator (line based). Good enough for reviewing small, targeted edits. */
export function unifiedDiff(file: string, before: string, after: string, context = 3): string {
  if (before === after) return "";
  if (before === "") {
    const added = after.replace(/\n$/, "").split("\n");
    return [`--- /dev/null`, `+++ b/${file}`, `@@ -0,0 +1,${added.length} @@`, ...added.map((l) => "+" + l)].join("\n");
  }
  const a = before.split("\n");
  const b = after.split("\n");
  let pre = 0;
  while (pre < a.length && pre < b.length && a[pre] === b[pre]) pre++;
  let suf = 0;
  while (suf < a.length - pre && suf < b.length - pre && a[a.length - 1 - suf] === b[b.length - 1 - suf]) suf++;
  const am = a.slice(pre, a.length - suf);
  const bm = b.slice(pre, b.length - suf);
  const ops = lcsOps(am, bm);

  type Op = { t: " " | "-" | "+"; s: string };
  const all: Op[] = [];
  for (let i = Math.max(0, pre - context); i < pre; i++) all.push({ t: " ", s: a[i] });
  all.push(...ops);
  for (let i = a.length - suf; i < Math.min(a.length, a.length - suf + context); i++) all.push({ t: " ", s: a[i] });

  const startA = Math.max(0, pre - context) + 1;
  const lenA = all.filter((o) => o.t !== "+").length;
  const startB = Math.max(0, pre - context) + 1;
  const lenB = all.filter((o) => o.t !== "-").length;
  const lines = [`--- a/${file}`, `+++ b/${file}`, `@@ -${startA},${lenA} +${startB},${lenB} @@`];
  for (const o of all) lines.push(o.t + o.s);
  return lines.join("\n");
}

function lcsOps(a: string[], b: string[]): Array<{ t: " " | "-" | "+"; s: string }> {
  const n = a.length, m = b.length;
  if (n * m > 4_000_000) {
    return [...a.map((s) => ({ t: "-" as const, s })), ...b.map((s) => ({ t: "+" as const, s }))];
  }
  const dp: Uint32Array[] = Array.from({ length: n + 1 }, () => new Uint32Array(m + 1));
  for (let i = n - 1; i >= 0; i--) for (let j = m - 1; j >= 0; j--)
    dp[i][j] = a[i] === b[j] ? dp[i + 1][j + 1] + 1 : Math.max(dp[i + 1][j], dp[i][j + 1]);
  const out: Array<{ t: " " | "-" | "+"; s: string }> = [];
  let i = 0, j = 0;
  while (i < n && j < m) {
    if (a[i] === b[j]) { out.push({ t: " ", s: a[i] }); i++; j++; }
    else if (dp[i + 1][j] >= dp[i][j + 1]) { out.push({ t: "-", s: a[i] }); i++; }
    else { out.push({ t: "+", s: b[j] }); j++; }
  }
  while (i < n) out.push({ t: "-", s: a[i++] });
  while (j < m) out.push({ t: "+", s: b[j++] });
  return out;
}
