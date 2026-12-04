import fs from "node:fs";
import path from "node:path";
import type { Finding } from "../core/types.js";
import { signature } from "../report/term.js";

const file = (root: string) => path.join(root, ".vibepatch", "baseline.json");

export function saveBaseline(root: string, findings: Finding[]): string {
  const p = file(root);
  fs.mkdirSync(path.dirname(p), { recursive: true });
  const counts: Record<string, number> = {};
  for (const f of findings) counts[signature(f)] = (counts[signature(f)] ?? 0) + 1;
  fs.writeFileSync(p, JSON.stringify({ createdAt: new Date().toISOString(), signatures: counts }, null, 2));
  return p;
}

/** Returns findings not covered by the baseline (new attack surface since the baseline was recorded). */
export function newSinceBaseline(root: string, findings: Finding[]): Finding[] {
  const p = file(root);
  if (!fs.existsSync(p)) return findings;
  const base: Record<string, number> = JSON.parse(fs.readFileSync(p, "utf8")).signatures ?? {};
  const used: Record<string, number> = {};
  const out: Finding[] = [];
  for (const f of findings) {
    const s = signature(f);
    used[s] = (used[s] ?? 0) + 1;
    if (used[s] > (base[s] ?? 0)) out.push(f);
  }
  return out;
}

export function ciWorkflow(): string {
  return `name: vibepatch
on:
  pull_request:
  push:
    branches: [main]
permissions:
  contents: read
  security-events: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with: { fetch-depth: 0 }
      - uses: actions/setup-node@v4
        with: { node-version: 20 }
      - name: Scan (fails on new high/critical issues)
        run: npx --yes vibepatch scan --sarif vibepatch.sarif --new-only --fail-on high --no-color
      - name: Upload SARIF
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with: { sarif_file: vibepatch.sarif }
`;
}
