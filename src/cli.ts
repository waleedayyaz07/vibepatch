#!/usr/bin/env node
import "./heap.js";
import { splitTiers } from "./core/tier.js";
import { loadTriage, saveTriage, savePrecision, type TriageRule } from "./core/triage.js";
import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import { scan, type ScanResult } from "./core/engine.js";
import { ALL_CHECKS } from "./checks/index.js";
import { sevRank, type Finding, type Risk, type Severity } from "./core/types.js";
import { verify, type VerifyOptions } from "./verify/index.js";
import { runFixFlow, type Prompter } from "./fix/flow.js";
import { listBackups, undo } from "./fix/apply.js";
import { banner } from "./report/banner.js";
import { exceeds, paint, renderFinding, renderSummary, summarize, useColor, type Style , sevTag } from "./report/term.js";
import { toJson, toMarkdown, toSarif } from "./report/formats.js";
import { TARGETS, writeRules, buildRules } from "./integrations/rules.js";
import { ciWorkflow, newSinceBaseline, saveBaseline } from "./integrations/baseline.js";
import { scanSite } from "./web/site.js";
import { realTls, realDns } from "./web/net.js";
import { runBenchmark, formatBenchmark } from "./benchmark/run.js";
import { runReal, formatReal, triage } from "./benchmark/real.js";
import { toHtml } from "./report/html.js";
import { toCycloneDx } from "./integrations/sbom.js";
import { osvFindings } from "./integrations/osv.js";
import { registryFindings } from "./integrations/registry.js";
import { loadConfig } from "./core/config.js";
import { compareExploits, formatExploitChecks } from "./fix/reverify.js";
import { watchProject } from "./watch.js";
import { installHook, uninstallHook, type HookName } from "./hooks.js";
import { Progress, readKey } from "./report/ui.js";
import { loadProject } from "./core/project.js";
import { headerConfig, SERVER_KINDS, type ServerKind } from "./web/headers.js";

const VERSION = "0.3.1";

const VALUE_FLAGS = new Set(["url", "html", "triage", "dir", "min-precision", "min-recall", "json-file", "sarif", "md", "min-severity", "only", "skip", "fail-on", "base-url", "i-own", "token", "rps", "supabase-url", "risk", "id", "targets", "out", "reason", "file", "title", "remove", "write-precision"]);
const REPEATABLE = new Set(["only", "skip", "i-own", "id"]);

const KNOWN_COMMANDS = new Set(["scan", "verify", "fix", "undo", "explain", "rules", "baseline", "ignore", "triage", "train", "init-ci", "site", "headers", "bench", "sbom", "retest", "watch", "hook", "checks", "help"]);
interface Args { cmd: string; positional: string[]; flags: Map<string, string[]>; bools: Set<string> }

function parseArgs(argv: string[]): Args {
  const flags = new Map<string, string[]>();
  const bools = new Set<string>();
  const positional: string[] = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith("--")) {
      const eq = a.indexOf("=");
      const name = (eq === -1 ? a.slice(2) : a.slice(2, eq));
      if (VALUE_FLAGS.has(name)) {
        const val = eq === -1 ? argv[++i] : a.slice(eq + 1);
        if (val === undefined) throw new Error(`--${name} needs a value`);
        for (const v of REPEATABLE.has(name) ? val.split(",") : [val]) flags.set(name, [...(flags.get(name) ?? []), v]);
      } else bools.add(name);
    } else if (a === "-h") bools.add("help");
    else if (a === "-v") bools.add("version");
    else if (a === "-y") bools.add("yes");
    else positional.push(a);
  }
  let cmd = positional.shift() ?? "scan";
  // `vibepatch ./my-app` and `vibepatch .` mean "scan that folder".
  if (!KNOWN_COMMANDS.has(cmd) && fs.existsSync(cmd) && fs.statSync(cmd).isDirectory()) { positional.unshift(cmd); cmd = "scan"; }
  return { cmd, positional, flags, bools };
}

const one = (a: Args, k: string) => a.flags.get(k)?.[0];
const many = (a: Args, k: string) => a.flags.get(k) ?? [];

const HELP = `VibePatch ${VERSION} - find, prove, explain and fix security holes in vibecoded apps

USAGE
  vibepatch [command] [path] [options]

COMMANDS
  scan [path]        Scan the project (default command)
  verify [path]      Scan, then prove findings against your running/deployed app (active tests)
  fix [path]         Review fixes one by one; nothing changes without your approval
  site <url>         Scan a live website from the outside (headers, TLS, DNS, CSP, DOM-XSS, libraries, exposed files)
  headers <server>   Print ready-to-paste security-header config (apache|nginx|vercel|netlify|caddy|next); --url tailors the CSP
  sbom [path]        Write a CycloneDX SBOM (sbom.cdx.json) from package.json / package-lock.json
  retest [path|url]  Re-run live tests and report which previously proven findings are now fixed
  explain <id>       Plain-language explanation of one finding
  undo [path]        Revert the most recent batch of fixes
  rules [path]       Write security rules for AI coding agents (CLAUDE.md, AGENTS.md, Cursor, Copilot, Windsurf)
  baseline [path]    Record current findings; later scans with --new-only report only new ones
  train <labeled-dir> Learn from your tp/fp labels (offline, no AI): later scans move look-alike false positives to "needs review" (--out <project>; --strict disables)
  ignore <id>        Suppress a finding (adds it to .vibepatchignore)
  scan --all         Also show the lower-trust "needs review" tier (hidden by default)
  triage <id|check>  Remember a decision with a reason, in .vibepatch/triage.json (--reason "..." [--downgrade] [--file glob] [--title text]);
                     "triage --list [path]" shows rules, "triage --remove <n>" deletes one, "scan --show-filtered" lists what they hid
  init-ci [path]     Create a GitHub Actions workflow with SARIF upload
  bench              Built-in benchmark; "bench --triage <dir>" then "bench --dir <dir>" score YOUR labeled real apps
  watch [path]       Re-scan whenever files change and show only what is new or fixed
  hook [install|uninstall]  Git pre-commit (or --pre-push) hook that blocks new high/critical findings
  checks             List all checks

SCAN OPTIONS
  --min-severity <info|low|medium|high|critical>   Hide anything below this (default: low)
  --only <id[,id]> / --skip <id[,id]>              Filter checks by id prefix (e.g. supabase/)
  --fail-on <severity>                             Exit 1 if a finding at/above this severity exists
  --new-only                                       Only findings not in the baseline
  --json | --sarif <file> | --md <file> | --html <file>   Output formats (--json prints to stdout)
  --online                                         Also query OSV.dev for dependency advisories (sends package names + versions to OSV.dev and names to registry.npmjs.org; never code)
  Config: vibepatch.config.json {minSeverity, failOn, ignore:{checks,ids,paths}, severityOverrides, site}
  --quiet                                          Print only blocking findings + summary (for hooks/CI logs)
  --verbose  --no-color

LIVE TESTING (verify, or scan --verify) - only against apps you own
  --base-url <url>        Your running or deployed app (localhost is always allowed)
  --i-own <host>          Confirm you own this host (required for anything that is not localhost)
  --supabase-url <url>    Limit database tests to this project (must appear in your own project files)
  --token <jwt>           A test user's JWT, for cross-user access tests (or env VIBEPATCH_TOKEN)
  --signup                Create a throw-away test user for cross-user tests
  --allow-writes          Also test anonymous/other-user INSERTs (rows are removed again when possible)
  --rps <n>               Requests per second (default 5)

FIX OPTIONS
  --yes [--risk safe,review]   Non-interactive; applies only the listed risk tiers (default: safe)
  --id <id>                    Only fix this finding
  --dry-run                    Show diffs, change nothing
  --git-branch                 Create a vibepatch/fix-* git branch first
  --reverify                   With --verify: after fixing, re-run the original live exploit and show whether it is closed

Docs: README.md
`;

function style(a: Args): Style { return { color: useColor(a.bools.has("no-color")) }; }

function makePrompter(): { prompter: Prompter; close: () => void } {
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  const lines: string[] = [];
  let waiting: ((s: string) => void) | undefined;
  let closed = false;
  rl.on("line", (l) => { if (waiting) { const w = waiting; waiting = undefined; w(l); } else lines.push(l); });
  rl.on("close", () => { closed = true; if (waiting) { const w = waiting; waiting = undefined; w("n"); } });
  return {
    prompter: {
      write: (s) => { process.stdout.write(s); },
      askKey: process.stdin.isTTY && typeof process.stdin.setRawMode === "function"
        ? async (q, allowed, def) => { rl.pause(); process.stdout.write(q); const k = await readKey(allowed, def); rl.resume(); return k; }
        : undefined,
      ask: (q) => new Promise((resolve) => {
        process.stdout.write(q);
        if (lines.length) return resolve(lines.shift()!);
        if (closed) return resolve("n");
        waiting = resolve;
      }),
    },
    close: () => rl.close(),
  };
}

async function doScan(a: Args, forceVerify = false): Promise<{ result: ScanResult; findings: Finding[]; notes: string[]; refused: string[] }> {
  const root = path.resolve(a.positional[0] ?? ".");
  const cfg = loadConfig(root).config;
  const minSev = (one(a, "min-severity") as Severity | undefined) ?? cfg.minSeverity ?? "low";
  const bar = new Progress();
  const result = scan({
    onProgress: a.bools.has("json") || a.bools.has("quiet") ? undefined : (d, n, id) => bar.update(d, n, id),
    root, only: many(a, "only").length ? many(a, "only") : undefined, skip: many(a, "skip").length ? many(a, "skip") : undefined,
    minSeverity: minSev, strict: a.bools.has("strict"),
  });
  bar.done();
  let findings = result.findings;
  if (a.bools.has("online")) {
    const o = await osvFindings(result.project);
    const reg = await registryFindings(result.project);
    if (reg.error) result.checkErrors.push({ check: "deps/registry", error: reg.error });
    else findings = [...findings, ...reg.findings.filter((f) => sevRank(f.severity) >= sevRank(minSev))];
    if (o.error) result.checkErrors.push({ check: "deps/osv", error: o.error });
    else {
      const have = new Set(findings.map((f) => f.title.split(" ")[0]));
      findings = [...findings, ...o.findings.filter((f) => sevRank(f.severity) >= sevRank(minSev) && !have.has(f.title.split(" ")[0]))];
    }
    (result as any).findings = findings;
  }
  const notes: string[] = [];
  let refused: string[] = [];
  if (forceVerify || a.bools.has("verify")) {
    const opts: VerifyOptions = {
      baseUrl: one(a, "base-url"), supabaseUrl: one(a, "supabase-url"), confirm: many(a, "i-own"),
      allowWrites: a.bools.has("allow-writes"), signup: a.bools.has("signup"),
      token: one(a, "token") ?? process.env.VIBEPATCH_TOKEN, rps: Number(one(a, "rps") ?? 5),
      onProgress: (m) => process.stderr.write(`  … ${m}\n`),
    };
    const rep = await verify(result, opts);
    findings = rep.findings.filter((f) => sevRank(f.severity) >= sevRank(minSev));
    notes.push(...rep.notes);
    refused = rep.refused;
    const base = one(a, "base-url");
    if (base) {
      const site = await scanSite({ url: base, confirm: many(a, "i-own"), rps: Number(one(a, "rps") ?? 5), tls: realTls, dns: undefined, onProgress: (m) => process.stderr.write(`  … ${m}\n`) });
      const min = sevRank(minSev);
      rep.findings.push(...site.findings.filter((f) => sevRank(f.severity) >= min));
      notes.push(...site.notes);
      refused = [...refused, ...site.refused.filter((r) => !refused.includes(r))];
    }
    (result as any).findings = findings;
  }
  if (a.bools.has("new-only")) {
    findings = newSinceBaseline(root, findings);
    (result as any).findings = findings;
  }
  {
    const split = splitTiers(findings);
    (result as any).review = split.review;
    if (!a.bools.has("all")) { findings = split.shown; (result as any).findings = findings; }
    else findings = [...split.shown, ...split.review];
  }
  return { result, findings, notes, refused };
}


const siteKey = (url: string) => { try { return "site-" + new URL(url).hostname.replace(/[^a-z0-9.-]/gi, "_"); } catch { return "site-unknown"; } };
function saveProofs(root: string, findings: Finding[], name = "proofs") {
  try {
    const dir = path.join(root, ".vibepatch");
    fs.mkdirSync(dir, { recursive: true });
    const gi = path.join(dir, ".gitignore");
    if (!fs.existsSync(gi)) fs.writeFileSync(gi, "# Local scan state. Only the baseline is meant to be committed.\n*\n!.gitignore\n!baseline.json\n");
    fs.writeFileSync(path.join(dir, `${name}.json`), JSON.stringify({ savedAt: new Date().toISOString(), findings: findings.filter((f) => name !== "proofs" || f.proof).map((f) => ({ id: f.id, checkId: f.checkId, title: f.title, severity: f.severity })) }, null, 2));
  } catch { /* read-only dir: not fatal */ }
}
function loadProofs(root: string, name = "proofs"): Array<{ id: string; checkId: string; title: string; severity: string }> | undefined {
  try { return JSON.parse(fs.readFileSync(path.join(root, ".vibepatch", `${name}.json`), "utf8")).findings; } catch { return undefined; }
}

async function main() {
  const a = parseArgs(process.argv.slice(2));
  if (a.bools.has("version")) { console.log(VERSION); return; }
  if (a.bools.has("help") || a.cmd === "help") { console.log(banner(style(a)) + "\n\n" + HELP); return; }
  const st = style(a);

  switch (a.cmd) {
    case "scan":
    case "verify": {
      const { result, findings, notes, refused } = await doScan(a, a.cmd === "verify");
      const jsonToStdout = a.bools.has("json");
      if (jsonToStdout) console.log(toJson(findings, { root: result.project.root, notes, refused }));
      else if (a.bools.has("quiet")) {
        const bad = findings.filter((f) => sevRank(f.severity) >= sevRank((one(a, "fail-on") as Severity | undefined) ?? "high"));
        for (const f of bad) console.error(`  ${sevTag(f.severity, st)} ${f.title}  (${f.locations[0]?.file ?? ""}${f.locations[0]?.line ? ":" + f.locations[0].line : ""})  id ${f.id.slice(0, 12)}`);
        console.error(renderSummary(findings, st));
      } else {
        const stackBits = [...result.project.stack.frameworks, ...result.project.stack.backends];
        if (st.color) console.log("\n" + banner(st));
        console.log(paint(`\nVibePatch ${VERSION}`, "bold", st) + `  scanned ${result.project.files.length} files${stackBits.length ? " · " + stackBits.join(", ") : ""} in ${result.durationMs} ms\n`);
        if (!findings.length) console.log(paint("No findings. Nice.", "green", st));
        for (const f of findings) console.log(renderFinding(f, st, { verbose: a.bools.has("verbose") }) + "\n");
        console.log(renderSummary(findings, st));
        const rv = ((result as any).review as Finding[] | undefined) ?? [];
        if (rv.length && !a.bools.has("all")) console.log(paint(`+ ${rv.length} lower-trust finding(s) hidden (heuristic checks that are often wrong without human context, or ones an AI review judged unlikely). Show them with --all.`, "gray", st));
        if (result.suppressed.length) {
          if (a.bools.has("show-filtered")) { console.log(paint(`\nFiltered out (${result.suppressed.length}) - shown so nothing disappears silently:`, "gray", st)); for (const f of result.suppressed) console.log(paint(`  ${f.severity.padEnd(8)} ${f.title}  (${f.locations[0]?.file ?? ""}${f.locations[0]?.line ? ":" + f.locations[0].line : ""})  ${f.filteredBy ?? "ignored via .vibepatchignore / inline comment / config"}`, "gray", st)); }
          else console.log(paint(`${result.suppressed.length} finding(s) filtered by your ignore/triage rules. See them with --show-filtered.`, "gray", st));
        }
        for (const r of refused) console.log(paint(`! Skipped live test: ${r}`, "yellow", st));
        for (const n of notes) console.log(paint(`• ${n}`, "gray", st));
        for (const e of result.checkErrors) console.log(paint(`! check ${e.check} crashed: ${e.error}`, "yellow", st));
        if (findings.some((f) => f.fix?.edits.length)) console.log(paint("\nNext: run `vibepatch fix` to review the fixes one by one (nothing changes without your OK).", "cyan", st));
        if (!a.bools.has("verify") && a.cmd === "scan" && findings.some((f) => f.severity === "critical" || f.severity === "high"))
          console.log(paint("Tip: `vibepatch verify --base-url http://localhost:3000` proves which of these are actually exploitable.", "gray", st));
      }
      const sarif = one(a, "sarif"); if (sarif) fs.writeFileSync(sarif, toSarif(findings));
      const md = one(a, "md"); if (md) fs.writeFileSync(md, toMarkdown(findings));
      const htmlOut = one(a, "html"); if (htmlOut) { fs.writeFileSync(htmlOut, toHtml(findings, "VibePatch report", { target: result.project.root })); console.error(`Wrote ${htmlOut}`); }
      saveProofs(result.project.root, findings);
      const failOn = (one(a, "fail-on") as Severity | undefined) ?? loadConfig(result.project.root).config.failOn;
      if (failOn && exceeds(findings, failOn)) process.exitCode = 1;
      return;
    }

    case "fix": {
      const { result, findings, notes, refused } = await doScan(a);
      const st2 = st;
      const { prompter, close } = makePrompter();
      const risks = (one(a, "risk") ?? "safe").split(",") as Risk[];
      console.log(paint(`\nVibePatch ${VERSION}`, "bold", st2) + " - " + renderSummary(findings, st2));
      for (const r of refused) console.log(paint(`! Skipped live test: ${r}`, "yellow", st2));
      for (const n of notes) console.log(paint(`• ${n}`, "gray", st2));
      try {
        const res = await runFixFlow(result, {
          yes: a.bools.has("yes"), risks, ids: many(a, "id"), dryRun: a.bools.has("dry-run"), gitBranch: a.bools.has("git-branch"),
          prompter, style: st2,
          scanOptions: { only: many(a, "only").length ? many(a, "only") : undefined, skip: many(a, "skip").length ? many(a, "skip") : undefined },
        });
        if (res.manualOnly.length) {
          console.log(paint(`\n${res.manualOnly.length} finding(s) need a manual fix:`, "bold", st2));
          for (const f of res.manualOnly) {
            console.log(`  • [${f.severity}] ${f.title}`);
            for (const m of f.fix?.manualSteps ?? []) console.log(`      - ${m}`);
          }
        }
        const skippedHighs = res.skipped.filter((f) => sevRank(f.severity) >= sevRank("high")).length;
        if (skippedHighs) console.log(paint(`\n${skippedHighs} high/critical finding(s) were skipped - they are still open.`, "yellow", st2));
        if (res.problems.length) process.exitCode = 1;
        if (a.bools.has("reverify") && res.applied.length) {
          const proven = res.applied.filter((f) => f.proof);
          if (!proven.length) console.log(paint("\n--reverify: none of the applied fixes had a live proof. Run fix with --verify and --base-url (or a Supabase target) to enable exploit re-testing.", "yellow", st2));
          else {
            const remote = [one(a, "base-url"), one(a, "supabase-url")].some((u) => u && !/^https?:\/\/(localhost|127\.0\.0\.1|\[::1\])/.test(u));
            if (remote || proven.some((f) => /^supabase\//.test(f.checkId))) {
              console.log(paint("\nCode and SQL fixes only protect the live app after you deploy them / run the SQL in Supabase.", "yellow", st2));
              if (!a.bools.has("yes")) await prompter.ask("Press Enter once the fix is live to re-run the original exploit (Ctrl-C to skip): ");
            }
            const again = await doScan({ ...a, bools: new Set([...a.bools, "verify"]) }, true);
            const liveRan = again.refused.length === 0 && again.findings.length >= 0;
            console.log("\n" + formatExploitChecks(compareExploits(proven, again.findings.filter((f) => f.proof), { liveRan })));
            if (compareExploits(proven, again.findings.filter((f) => f.proof), { liveRan }).some((r) => r.status === "still-exploitable")) process.exitCode = 1;
          }
        }
      } finally { close(); }
      return;
    }

    case "undo": {
      const root = path.resolve(a.positional[0] ?? ".");
      const ids = listBackups(root);
      if (!ids.length) { console.log("Nothing to undo."); return; }
      const r = undo(root, one(a, "id"));
      console.log(`Undid backup ${r.id}: restored ${r.restored.length} file(s), removed ${r.removed.length} created file(s).`);
      return;
    }

    case "explain": {
      const id = a.positional.shift();
      if (!id) throw new Error("Usage: vibepatch explain <finding-id> [path]");
      const root = path.resolve(a.positional[0] ?? ".");
      const result = scan({ root, minSeverity: "info" });
      const f = result.findings.find((x) => x.id === id || x.id.startsWith(id));
      if (!f) throw new Error(`No finding with id ${id}. Run 'vibepatch scan' to list ids.`);
      console.log(renderFinding(f, st, { verbose: true }));
      for (const m of f.fix?.manualSteps ?? []) console.log(`    • ${m}`);
      return;
    }

    case "rules": {
      const root = path.resolve(a.positional[0] ?? ".");
      const result = scan({ root, minSeverity: "low" });
      if (a.bools.has("print")) { console.log(buildRules(result.project, result.findings)); return; }
      const keys = (one(a, "targets") ?? "claude,agents,cursor").split(",");
      const bad = keys.filter((k) => !TARGETS.some((t) => t.key === k));
      if (bad.length) throw new Error(`Unknown target(s): ${bad.join(", ")}. Choose from: ${TARGETS.map((t) => t.key).join(", ")}`);
      for (const r of writeRules(result.project, result.findings, keys, a.bools.has("dry-run"))) console.log(`${(a.bools.has("dry-run") && r.action !== "unchanged" ? "would " + (r.action === "created" ? "create" : "update") : r.action).padEnd(12)} ${r.file}`);
      return;
    }

    case "train": {
      const dir = a.positional[0];
      if (!dir) throw new Error("Usage: vibepatch train <labeled-dir> [--out <project>]   (labels.json comes from: vibepatch bench --triage <dir>, then edit each verdict to tp or fp)");
      const { collect, train: fit, usable, crossValidate, saveClassifier } = await import("./core/classifier.js");
      const samples = collect(path.resolve(dir));
      const m = fit(samples);
      console.log(`Learned from ${m.nTp} real and ${m.nFp} false-positive labeled findings.`);
      if (!usable(m)) { console.log("Not enough labels yet (need at least 5 of each and 30 in total), so nothing was saved and scans are unchanged. Label more with: vibepatch bench --triage <dir>"); return; }
      const cv = crossValidate(samples);
      console.log(`Held-out check across ${cv.apps} apps (train on all but one, test on the one left out): would have moved ${cv.demotedFp} of ${cv.totalFp} false positives to "needs review" and wrongly moved ${cv.demotedTp} of ${cv.totalTp} real findings.`);
      if (cv.demotedTp > 0) console.log("Real findings moved to 'needs review' are still listed with --all and are never deleted, but treat that number as the cost of this feature.");
      console.log(`Saved ${saveClassifier(m, one(a, "out") ? path.resolve(one(a, "out")!) : undefined)}`);
      return;
    }

    case "baseline": {
      const root = path.resolve(a.positional[0] ?? ".");
      const result = scan({ root, minSeverity: "low" });
      console.log(`Recorded ${result.findings.length} finding(s) in ${saveBaseline(root, result.findings)}`);
      return;
    }

    case "ignore": {
      const id = a.positional.shift();
      if (!id) throw new Error("Usage: vibepatch ignore <finding-id|check-id> [path]");
      const root = path.resolve(a.positional[0] ?? ".");
      fs.appendFileSync(path.join(root, ".vibepatchignore"), `${id}\n`);
      console.log(`Added ${id} to .vibepatchignore`);
      return;
    }

    case "triage": {
      const root = path.resolve(a.positional[1] ?? (a.bools.has("list") || one(a, "remove") ? a.positional[0] : undefined) ?? ".");
      const t = loadTriage(root);
      const rm = one(a, "remove");
      if (rm !== undefined) { const i = Number(rm) - 1; if (!(i >= 0 && i < t.rules.length)) throw new Error(`No rule number ${rm}. Run: vibepatch triage --list`); const [g] = t.rules.splice(i, 1); saveTriage(root, t); console.log(`Removed rule ${rm}: ${g.check ?? g.id}`); return; }
      if (a.bools.has("list")) {
        if (!t.rules.length) console.log("No triage rules yet. Add one: vibepatch triage <finding-id|check-id> --reason \"why this is fine\"");
        t.rules.forEach((r, i) => console.log(`${i + 1}. ${r.action.padEnd(9)} ${r.id ?? r.check}${r.file ? `  file=${r.file}` : ""}${r.title ? `  title~"${r.title}"` : ""}  - ${r.reason}`));
        return;
      }
      const target = a.positional[0];
      const reason = one(a, "reason");
      if (!target || !reason) throw new Error('Usage: vibepatch triage <finding-id|check-id> --reason "why" [--downgrade] [--file glob] [--title text] [path]');
      const isId = /^[a-f0-9]{8,}$/i.test(target) || /#/.test(target);
      const rule: TriageRule = { ...(isId ? { id: target } : { check: target }), file: one(a, "file"), title: one(a, "title"), action: a.bools.has("downgrade") ? "downgrade" : "suppress", reason, added: new Date().toISOString().slice(0, 10) };
      if (!rule.file) delete rule.file; if (!rule.title) delete rule.title;
      t.rules.push(rule);
      console.log(`Saved rule ${t.rules.length} to ${path.relative(process.cwd(), saveTriage(root, t)) || ".vibepatch/triage.json"}. Commit it so your team shares the decision. Undo with: vibepatch triage --remove ${t.rules.length}`);
      return;
    }

    case "init-ci": {
      const root = path.resolve(a.positional[0] ?? ".");
      const p = path.join(root, ".github", "workflows", "vibepatch.yml");
      fs.mkdirSync(path.dirname(p), { recursive: true });
      fs.writeFileSync(p, ciWorkflow());
      console.log(`Wrote ${path.relative(process.cwd(), p)}. Run 'vibepatch baseline' and commit .vibepatch/baseline.json to only fail on new issues.`);
      return;
    }

    case "site": {
      const url = a.positional[0];
      if (!url) { console.error("usage: vibepatch site <url> --i-own <host> [--deep] [--json]"); process.exitCode = 2; return; }
      const rep = await scanSite({ url, confirm: many(a, "i-own"), rps: Number(one(a, "rps") ?? 5), deep: a.bools.has("deep"), tls: realTls, dns: a.bools.has("no-dns") ? undefined : realDns, onProgress: (m) => process.stderr.write(`  … ${m}\n`) });
      const min = (one(a, "min-severity") as Severity | undefined) ?? "info";
      const findings = rep.findings.filter((f) => sevRank(f.severity) >= sevRank(min)).sort((x, y) => sevRank(y.severity) - sevRank(x.severity));
      if (a.bools.has("json")) console.log(toJson(findings, { url, notes: rep.notes, refused: rep.refused, suggestedCsp: rep.suggestedCsp?.header }));
      else {
        if (st.color) console.log("\n" + banner(st));
        console.log(paint(`\nVibePatch ${VERSION} · site scan of ${url}`, "bold", st) + `  (${rep.requests} requests, GET/OPTIONS only)\n`);
        for (const r of rep.refused) console.log(paint(`! ${r}`, "yellow", st));
        if (!rep.refused.length && !findings.length) console.log(paint("No findings.", "green", st));
        for (const f of findings) console.log(renderFinding(f, st, { verbose: a.bools.has("verbose") }) + "\n");
        if (findings.length) console.log(renderSummary(findings, st));
        for (const n of rep.notes) console.log(paint(`• ${n}`, "gray", st));
        if (rep.suggestedCsp && findings.some((f) => f.checkId === "site/csp-missing")) {
          console.log(paint("\nSuggested Content-Security-Policy for this page:", "bold", st) + "\n  " + rep.suggestedCsp.header);
          for (const n of rep.suggestedCsp.notes) console.log(paint(`  • ${n}`, "gray", st));
          console.log(paint("Run `vibepatch headers apache --url " + url + " --i-own <host>` (or nginx/vercel/netlify/caddy) for a ready-to-paste config.", "cyan", st));
        }
      }
      const sarif = one(a, "sarif"); if (sarif) fs.writeFileSync(sarif, toSarif(findings));
      const md = one(a, "md"); if (md) fs.writeFileSync(md, toMarkdown(findings, `VibePatch site report: ${url}`));
      const htmlOut = one(a, "html"); if (htmlOut) { fs.writeFileSync(htmlOut, toHtml(findings, `VibePatch site report: ${url}`, { target: url })); console.error(`Wrote ${htmlOut}`); }
      if (!rep.refused.length) saveProofs(process.cwd(), findings, siteKey(url));
      const failOn = one(a, "fail-on") as Severity | undefined;
      if (failOn && exceeds(findings, failOn)) process.exitCode = 1;
      if (rep.refused.length) process.exitCode = 2;
      return;
    }

    case "headers": {
      const kind = a.positional[0] as ServerKind;
      if (!SERVER_KINDS.includes(kind)) { console.error(`usage: vibepatch headers <${SERVER_KINDS.join("|")}> [--url <site> --i-own <host>] [--hsts]`); process.exitCode = 2; return; }
      let csp: string | undefined;
      const url = one(a, "url");
      if (url) {
        const rep = await scanSite({ url, confirm: many(a, "i-own"), rps: Number(one(a, "rps") ?? 5), onProgress: (m) => process.stderr.write(`  … ${m}\n`) });
        if (rep.refused.length) { for (const r of rep.refused) console.error(`! ${r}`); process.exitCode = 2; return; }
        csp = rep.suggestedCsp?.header;
        for (const n of rep.suggestedCsp?.notes ?? []) console.error(`# note: ${n}`);
      }
      const out = headerConfig(kind, { hsts: a.bools.has("hsts"), csp });
      for (const n of out.notes) console.error(`# note: ${n}`);
      console.log(`# ${out.file}\n${out.content}`);
      if (!csp) console.error("# tip: add --url https://yoursite --i-own yoursite to include a CSP tailored to your page.");
      return;
    }

    case "bench": {
      const tri = one(a, "triage"), dir = one(a, "dir");
      if (tri) { const t = triage(path.resolve(tri)); console.log(`Wrote ${path.join(tri, "labels.json")}: ${t.added} new finding(s) across ${t.apps} app(s) marked "unreviewed". Edit each verdict to "tp" or "fp", and list real bugs the tool missed under "missed".`); return; }
      if (dir) {
        const rr = runReal(path.resolve(dir));
        console.log(formatReal(rr));
        const wp = one(a, "write-precision");
        if (wp) { const where = savePrecision(path.resolve(wp), Object.fromEntries(Object.entries(rr.perCheck).map(([k, v]) => [k, { tp: v.tp, fp: v.fp }]))); console.log(`\nWrote measured per-check precision to ${where}. Scans of that project will now demote checks that were mostly wrong on your labeled apps (use --strict to disable).`); }
        const minP = one(a, "min-precision"), minR = one(a, "min-recall");
        if ((minP && !(rr.precision >= Number(minP))) || (minR && !(rr.recall >= Number(minR)))) process.exitCode = 1;
        return;
      }
      const r = runBenchmark();
      console.log(formatBenchmark(r));
      if (r.fn || r.fp) process.exitCode = 1;
      return;
    }

    case "sbom": {
      const project = loadProject(path.resolve(a.positional[0] ?? "."));
      const out = one(a, "out") ?? "sbom.cdx.json";
      fs.writeFileSync(out, toCycloneDx(project, path.basename(project.root)));
      console.log(`Wrote ${out} (CycloneDX 1.5).`);
      return;
    }

    case "retest": {
      const target = a.positional[0] ?? ".";
      const isUrl = /^https?:\/\//i.test(target);
      const name = isUrl ? siteKey(target) : "proofs";
      const root = isUrl ? process.cwd() : path.resolve(target);
      const prev = loadProofs(root, name);
      if (!prev) { console.error(`No saved results to retest (${path.join(root, ".vibepatch", name + ".json")}). Run ${isUrl ? "`vibepatch site <url>`" : "`vibepatch verify`"} first.`); process.exitCode = 2; return; }
      let now: Finding[];
      if (isUrl) {
        const rep = await scanSite({ url: target, confirm: many(a, "i-own"), rps: Number(one(a, "rps") ?? 5), tls: realTls, dns: realDns });
        if (rep.refused.length) { for (const r of rep.refused) console.error(`! ${r}`); process.exitCode = 2; return; }
        now = rep.findings;
      } else {
        const r = await doScan({ ...a, positional: [target] }, true);
        if (r.refused.length) { for (const x of r.refused) console.error(`! ${x}`); process.exitCode = 2; return; }
        now = r.findings.filter((f) => f.proof);
      }
      const still = new Set(now.map((f) => f.id));
      let open = 0;
      for (const p of prev) {
        const fixed = !still.has(p.id);
        if (!fixed) open++;
        console.log(`${fixed ? paint("FIXED          ", "green", st) : paint("STILL PRESENT  ", "red", st)} [${p.severity}] ${p.title}`);
      }
      const added = now.filter((f) => !prev.some((p) => p.id === f.id));
      for (const f of added) console.log(`${paint("NEW            ", "yellow", st)} [${f.severity}] ${f.title}`);
      console.log(`\n${prev.length - open} of ${prev.length} fixed, ${open} still present, ${added.length} new.`);
      if (isUrl) saveProofs(root, now, name);
      if (open || added.length) process.exitCode = 1;
      return;
    }

    case "watch": {
      const root = path.resolve(a.positional[0] ?? ".");
      const minSev = (one(a, "min-severity") as Severity | undefined) ?? "low";
      console.log(paint(`VibePatch watching ${root} - Ctrl-C to stop`, "bold", st));
      const h = watchProject(root, {
        minSeverity: minSev,
        onDelta: (d, files) => {
          if (!files.length) { console.log(`Initial scan: ${renderSummary(d.added, st)}`); return; }
          console.log(paint(`\n${new Date().toLocaleTimeString()}  changed: ${files.slice(0, 3).join(", ")}${files.length > 3 ? ` +${files.length - 3}` : ""}`, "gray", st));
          for (const f of d.added) console.log(`  ${paint("NEW     ", "red", st)} ${sevTag(f.severity, st)} ${f.title}  (${f.locations[0]?.file ?? ""}${f.locations[0]?.line ? ":" + f.locations[0].line : ""})`);
          for (const f of d.resolved) console.log(`  ${paint("FIXED   ", "green", st)} ${f.title}`);
          if (!d.added.length && !d.resolved.length) console.log("  no change in findings");
          else console.log(`  ${d.total} open finding(s)`);
        },
        onError: (e) => console.error(`scan failed: ${(e as Error).message}`),
      });
      process.on("SIGINT", () => { h.close(); process.exit(0); });
      await new Promise(() => {});
      return;
    }

    case "hook": {
      const sub = a.positional[0] ?? "install";
      const root = path.resolve(a.positional[1] ?? ".");
      const name = (a.bools.has("pre-push") ? "pre-push" : "pre-commit") as HookName;
      try {
        const r = sub === "uninstall" ? uninstallHook(root, name) : installHook(root, name, one(a, "fail-on") ?? "high");
        console.log(`${name} hook ${r.action}: ${r.path}`);
        if (r.note) console.log(paint(`• ${r.note}`, "gray", st));
        if (sub !== "uninstall") console.log(`It runs "vibepatch scan --new-only --fail-on ${one(a, "fail-on") ?? "high"}" and blocks the ${name === "pre-push" ? "push" : "commit"} on new problems. Run "vibepatch baseline" first so existing findings do not block you. Skip once with --no-verify.`);
      } catch (e: any) { console.error(`vibepatch: ${e.message}`); process.exitCode = 2; }
      return;
    }

    case "checks":
      for (const c of ALL_CHECKS) console.log(`${c.id.padEnd(34)} ${c.title}`);
      return;

    default:
      console.error(`Unknown command: ${a.cmd}\n`);
      console.log(banner(style(a)) + "\n\n" + HELP);
      process.exitCode = 2;
  }
}

main().catch((e) => {
  console.error(`vibepatch: ${e?.message ?? e}`);
  process.exitCode = 2;
});
