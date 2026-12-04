import type { Project } from "../core/types.js";
import { resolvedVersions } from "../checks/extra.js";
import crypto from "node:crypto";

/** CycloneDX 1.5 SBOM from package-lock/package.json (no network). */
export function toCycloneDx(project: Project, name = "app"): string {
  const comps: any[] = [];
  const seen = new Set<string>();
  for (const [key, info] of resolvedVersions(project.files)) {
    const n = key.replace(/^.*?([^/]+|@[^/]+\/[^/]+)$/, "$1");
    const id = `${n}@${info.version}`;
    if (seen.has(id)) continue; seen.add(id);
    comps.push({ type: "library", "bom-ref": `pkg:npm/${encodeURIComponent(n).replace("%40", "@").replace("%2F", "/")}@${info.version}`, name: n, version: info.version, purl: `pkg:npm/${n.startsWith("@") ? n : encodeURIComponent(n)}@${info.version}`, scope: info.direct ? "required" : "optional" });
  }
  return JSON.stringify({
    bomFormat: "CycloneDX", specVersion: "1.5", serialNumber: `urn:uuid:${crypto.randomUUID()}`, version: 1,
    metadata: { timestamp: new Date().toISOString(), tools: [{ vendor: "vibepatch", name: "vibepatch", version: "0.3.1" }], component: { type: "application", name } },
    components: comps,
  }, null, 2);
}
