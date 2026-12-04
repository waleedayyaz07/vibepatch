import type { Finding, Risk } from "../core/types.js";
import { scan, type ScanResult } from "../core/engine.js";
import { applyPlan, planFixes, type ApplyResult, type Plan } from "./apply.js";
import { paint, renderFinding, sevTag, signature, wrap, type Style } from "../report/term.js";
import { redactText } from "../checks/secrets.js";

export interface Prompter {
  ask(question: string): Promise<string>;
  /** optional single-key prompt (no Enter needed); Enter picks `def` */
  askKey?(question: string, allowed: string[], def?: string): Promise<string>;
  write(text: string): void;
}

export interface FlowOptions {
  /** non-interactive: apply fixes whose risk is in `risks` without asking */
  yes?: boolean;
  risks?: Risk[];
  ids?: string[];
  dryRun?: boolean;
  gitBranch?: boolean;
  prompter: Prompter;
  style: Style;
  scanOptions?: { only?: string[]; skip?: string[] };
}

export interface FlowResult {
  applied: Finding[];
  skipped: Finding[];
  manualOnly: Finding[];
  backup?: ApplyResult;
  resolved: number;
  newFindings: Finding[];
  after?: ScanResult;
  plan?: Plan;
  problems: string[];
}

const hasEdits = (f: Finding) => !!f.fix && f.fix.edits.length > 0;

export async function runFixFlow(before: ScanResult, o: FlowOptions): Promise<FlowResult> {
  const { prompter: p, style: st } = o;
  const root = before.project.root;
  const result: FlowResult = { applied: [], skipped: [], manualOnly: [], resolved: 0, newFindings: [], problems: [] };

  let candidates = before.findings.filter(hasEdits);
  if (o.ids?.length) candidates = candidates.filter((f) => o.ids!.some((id) => f.id === id || f.id.startsWith(id)));
  result.manualOnly = before.findings.filter((f) => f.fix && !hasEdits(f) && (!o.ids?.length || o.ids.some((id) => f.id.startsWith(id))));

  const chosen: Finding[] = [];
  const tiers: Risk[] = ["safe", "review", "risky"];

  if (o.yes) {
    const allowed = new Set(o.risks ?? ["safe"]);
    for (const f of candidates) (allowed.has(f.fix!.risk) ? chosen : result.skipped).push(f);
  } else {
    for (const tier of tiers) {
      const group = candidates.filter((f) => f.fix!.risk === tier);
      if (!group.length) continue;
      if (tier === "safe") {
        p.write(`\n${paint(`${group.length} safe fix${group.length > 1 ? "es" : ""}`, "bold", st)} (cannot change who can access your data or break features):\n`);
        for (const f of group) p.write(`  • ${f.fix!.summary}\n`);
        const a = p.askKey ? await p.askKey("Apply all of them? [Y]es / [n]o / [r]eview each: ", ["y", "n", "r"], "y") : (await p.ask("Apply all of them? [Y/n/review each] ")).trim().toLowerCase();
        if (a === "" || a === "y" || a === "yes") { chosen.push(...group); continue; }
        if (a === "n" || a === "no") { result.skipped.push(...group); continue; }
      }
      p.write(`\n${paint(tier === "risky" ? "Fixes that change who can access your data or how the app behaves" : "Fixes to review", "bold", st)}\n`);
      let applyRest = false, quit = false;
      for (const f of group) {
        if (quit) { result.skipped.push(f); continue; }
        if (applyRest) { chosen.push(f); continue; }
        const single = planFixes(root, [f.fix!]);
        p.write("\n" + renderFinding(f, st) + "\n");
        p.write(paint("\n    May break: ", "yellow", st) + f.fix!.mayBreak + "\n");
        if (single.problems.length) { p.write(paint("    Can't apply automatically: " + single.problems.join(" "), "red", st) + "\n"); result.skipped.push(f); continue; }
        for (const file of single.files) p.write("\n" + colorDiff(file.diff, st) + "\n");
        for (;;) {
          const hint = tier === "risky" ? "Type 'yes' to apply, Enter to skip, 'q' to stop: " : "Apply? [y]es / [N]o / [a]ll remaining / [q]uit: ";
          const ans = tier !== "risky" && p.askKey ? await p.askKey("Apply? [y]es / [N]o / [a]ll remaining / [q]uit: ", ["y", "n", "a", "q"], "n") : (await p.ask(hint)).trim().toLowerCase();
          if (tier === "risky") {
            if (ans === "yes") { chosen.push(f); break; }
            if (ans === "q") { quit = true; result.skipped.push(f); break; }
            if (ans === "" || ans === "n" || ans === "no") { result.skipped.push(f); break; }
            p.write("Please type exactly 'yes' to apply this one, or press Enter to skip.\n");
          } else {
            if (ans === "y" || ans === "yes") { chosen.push(f); break; }
            if (ans === "a") { chosen.push(f); applyRest = true; break; }
            if (ans === "q") { quit = true; result.skipped.push(f); break; }
            if (ans === "" || ans === "n" || ans === "no") { result.skipped.push(f); break; }
          }
        }
      }
    }
  }

  if (!chosen.length) { p.write("\nNo fixes applied.\n"); return result; }

  const plan = planFixes(root, chosen.map((f) => f.fix!));
  result.plan = plan;
  if (plan.problems.length) {
    result.problems = plan.problems;
    p.write(paint("\nNothing was changed because:\n", "red", st) + plan.problems.map((x) => "  - " + x).join("\n") + "\n");
    return result;
  }
  if (o.dryRun) {
    p.write(paint("\nDry run - these changes would be made:\n", "bold", st));
    for (const f of plan.files) p.write("\n" + colorDiff(f.diff, st) + "\n");
    result.applied = [];
    return result;
  }
  const backup = applyPlan(root, plan, chosen.map((f) => f.id), { gitBranch: o.gitBranch });
  result.backup = backup;
  result.applied = chosen;
  p.write(paint(`\nApplied ${chosen.length} fix${chosen.length > 1 ? "es" : ""} to ${backup.filesChanged.length} file(s). Undo any time with: vibepatch undo\n`, "green", st));
  for (const f of backup.filesChanged) p.write(`  ~ ${f}\n`);

  // Re-scan to verify the fixes actually removed the problems.
  const after = scan({ root, ...o.scanOptions });
  result.after = after;
  const count = (arr: Finding[]) => { const m = new Map<string, number>(); for (const f of arr) m.set(signature(f), (m.get(signature(f)) ?? 0) + 1); return m; };
  const b = count(before.findings), a = count(after.findings);
  for (const [sig, n] of b) result.resolved += Math.max(0, n - (a.get(sig) ?? 0));
  for (const f of after.findings) if (!b.has(signature(f))) result.newFindings.push(f);
  p.write(paint(`Re-scan: ${result.resolved} finding(s) resolved${result.newFindings.length ? `, ${result.newFindings.length} new` : ""}.\n`, "bold", st));
  if (result.newFindings.length) for (const f of result.newFindings) p.write(`  ! ${sevTag(f.severity, st)} ${f.title}\n`);

  const steps = chosen.flatMap((f) => (f.fix!.manualSteps ?? []).map((m) => ({ f, m })));
  if (steps.length) {
    p.write(paint("\nStill to do by hand (cannot be automated):\n", "bold", st));
    for (const { f, m } of steps) p.write(wrap(`• ${m}`, 92, "  ") + paint(`  [${f.checkId}]`, "gray", st) + "\n");
  }
  return result;
}

export function colorDiff(diff: string, st: Style): string {
  return redactText(diff).split("\n").map((l) => l.startsWith("+++") || l.startsWith("---") ? paint(l, "bold", st) : l.startsWith("+") ? paint(l, "green", st) : l.startsWith("-") ? paint(l, "red", st) : l.startsWith("@@") ? paint(l, "cyan", st) : l).join("\n");
}
