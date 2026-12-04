import fs from "node:fs";
import path from "node:path";

export type HookName = "pre-commit" | "pre-push";
const BEGIN = "# >>> vibepatch >>>";
const END = "# <<< vibepatch <<<";

function gitDir(root: string): string | undefined {
  const g = path.join(root, ".git");
  if (!fs.existsSync(g)) return undefined;
  if (fs.statSync(g).isDirectory()) return g;
  const m = /gitdir:\s*(.+)/.exec(fs.readFileSync(g, "utf8"));
  return m ? path.resolve(root, m[1].trim()) : undefined;
}

export function hookBody(failOn: string, cmd = "npx --no-install vibepatch"): string {
  return `${BEGIN}
# Blocks the commit/push when VibePatch finds a ${failOn}+ issue that is not in your baseline.
# Skip once with: git commit --no-verify
if ! ${cmd} scan --new-only --fail-on ${failOn} --quiet; then
  echo "VibePatch blocked this because of the issues above. Run 'vibepatch fix' or 'vibepatch explain <id>'." >&2
  exit 1
fi
${END}
`;
}

export interface HookResult { path: string; action: "created" | "updated" | "removed" | "unchanged" | "none"; note?: string }

export function installHook(root: string, name: HookName, failOn = "high", opts: { cmd?: string } = {}): HookResult {
  const gd = gitDir(root);
  if (!gd) throw new Error("This folder is not a git repository (no .git).");
  const dir = path.join(gd, "hooks");
  fs.mkdirSync(dir, { recursive: true });
  const file = path.join(dir, name);
  const block = hookBody(failOn, opts.cmd);
  let note: string | undefined;
  try {
    const cfg = fs.readFileSync(path.join(gd, "config"), "utf8");
    if (/hooksPath/.test(cfg)) note = "core.hooksPath is set in this repo's git config; hooks in .git/hooks may be ignored (husky etc.).";
  } catch { /* no config */ }
  if (!fs.existsSync(file)) {
    fs.writeFileSync(file, `#!/bin/sh\n${block}`, { mode: 0o755 });
    return { path: file, action: "created", note };
  }
  const cur = fs.readFileSync(file, "utf8");
  if (cur.includes(BEGIN)) {
    const next = cur.replace(new RegExp(`${BEGIN}[\\s\\S]*?${END}\\n?`), block);
    if (next === cur) return { path: file, action: "unchanged", note };
    fs.writeFileSync(file, next); return { path: file, action: "updated", note };
  }
  // keep somebody else's hook intact: run ours first, then theirs
  const lines = cur.split("\n");
  const shebang = lines[0].startsWith("#!") ? lines.shift()! + "\n" : "#!/bin/sh\n";
  fs.writeFileSync(file, shebang + block + lines.join("\n"), { mode: 0o755 });
  return { path: file, action: "updated", note: (note ? note + " " : "") + "An existing hook was kept; VibePatch runs before it." };
}

export function uninstallHook(root: string, name: HookName): HookResult {
  const gd = gitDir(root);
  if (!gd) throw new Error("This folder is not a git repository (no .git).");
  const file = path.join(gd, "hooks", name);
  if (!fs.existsSync(file)) return { path: file, action: "none" };
  const cur = fs.readFileSync(file, "utf8");
  if (!cur.includes(BEGIN)) return { path: file, action: "none", note: "no VibePatch block in this hook" };
  const next = cur.replace(new RegExp(`${BEGIN}[\\s\\S]*?${END}\\n?`), "");
  if (!next.replace(/^#!.*\n?/, "").trim()) fs.unlinkSync(file); else fs.writeFileSync(file, next);
  return { path: file, action: "removed" };
}
