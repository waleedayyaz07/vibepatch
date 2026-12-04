import type { Finding, Severity } from "../core/types.js";
import { summarize } from "./term.js";
import { redactText } from "../checks/secrets.js";
import { owaspOf } from "./owasp.js";

/** Reports must never contain the secrets they warn about: reduce edits to metadata and redact the rest. */
export function publicFinding(f: Finding): Finding {
  const copy: Finding = JSON.parse(JSON.stringify(f));
  if (copy.fix) copy.fix.edits = copy.fix.edits.map((e) => ({ file: e.file, ...(e.create !== undefined ? { create: "[omitted]" } : e.append !== undefined ? { append: "[omitted]" } : { find: "[omitted]", replace: "[omitted]" }) }));
  return JSON.parse(redactText(JSON.stringify(copy)));
}

export function toJson(findings: Finding[], meta: Record<string, unknown> = {}): string {
  return JSON.stringify({ tool: "vibepatch", version: "0.3.1", summary: summarize(findings), ...meta, findings: findings.map((f) => ({ ...publicFinding(f), owasp: owaspOf(f) })) }, null, 2);
}

const LEVEL: Record<Severity, string> = { critical: "error", high: "error", medium: "warning", low: "note", info: "note" };

export function toSarif(findings: Finding[]): string {
  const rules = new Map<string, Finding>();
  for (const f of findings) if (!rules.has(f.checkId)) rules.set(f.checkId, f);
  const sarif = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [{
      tool: {
        driver: {
          name: "vibepatch", version: "0.3.1", informationUri: "https://github.com/vibepatch/vibepatch",
          rules: [...rules.values()].map((f) => ({
            id: f.checkId, name: f.checkId.replace(/[^A-Za-z0-9]+/g, " "), shortDescription: { text: f.title },
            help: { text: f.impact }, properties: { tags: ["security", ...(f.cwe ? [`external/cwe/${f.cwe.toLowerCase()}`] : []), ...(owaspOf(f) ? [`external/owasp/${owaspOf(f)!.split(" ")[0].toLowerCase()}`] : [])] },
          })),
        },
      },
      results: findings.map((f) => ({
        ruleId: f.checkId, level: LEVEL[f.severity],
        message: { text: `${f.title}. ${f.what} ${f.impact}` },
        partialFingerprints: { vibepatchId: f.id },
        properties: { confidence: f.confidence, proven: !!f.proof, severity: f.severity },
        locations: f.locations.slice(0, 3).map((l) => ({
          physicalLocation: { artifactLocation: { uri: l.file }, region: l.line ? { startLine: l.line } : undefined },
        })),
      })),
    }],
  };
  return JSON.stringify(sarif, null, 2);
}

export function toMarkdown(findings: Finding[], title = "VibePatch report"): string {
  const s = summarize(findings);
  const lines: string[] = [`# ${title}`, "", `**${findings.length} findings** - ${s.critical} critical, ${s.high} high, ${s.medium} medium, ${s.low} low, ${s.info} info`, ""];
  for (const f of findings) {
    const l = f.locations[0];
    lines.push(`## [${f.severity.toUpperCase()}] ${f.title}`, "");
    if (l) lines.push(`\`${l.file}${l.line ? ":" + l.line : ""}\``, "");
    if (owaspOf(f)) lines.push(`*${owaspOf(f)}${f.cwe ? " · " + f.cwe : ""}*`, "");
    lines.push(`**What's wrong:** ${f.what}`, "", `**What an attacker can do:** ${f.impact}`, "");
    if (f.why) lines.push(`**Why it happens:** ${f.why}`, "");
    if (f.proof) {
      lines.push(`**Proof (${f.proof.verifiedAt}):** ${f.proof.summary}${f.proof.evidence ? " - " + f.proof.evidence : ""}`, "");
      if (f.proof.reproduce) lines.push("```sh", f.proof.reproduce, "```", "");
    }
    if (f.fix) {
      lines.push(`**Fix:** ${f.fix.summary} _(risk: ${f.fix.risk})_`, "", `_May break:_ ${f.fix.mayBreak}`, "");
      for (const m of f.fix.manualSteps ?? []) lines.push(`- ${m}`);
      if (f.fix.manualSteps?.length) lines.push("");
    }
    lines.push(`_id: ${f.id}${f.cwe ? " · " + f.cwe : ""}_`, "");
  }
  return lines.join("\n");
}
