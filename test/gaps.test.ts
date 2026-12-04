import { test } from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { fileURLToPath } from "node:url";
import fs from "node:fs";
import os from "node:os";
import { scan } from "../src/core/engine.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const fx = (n: string) => {
  const src = path.resolve(here, "../../test/fixtures/gaps", n);
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "vs-gaps-"));
  fs.cpSync(src, root, { recursive: true });
  fs.writeFileSync(path.join(root, "package.json"), JSON.stringify({ name: "t", dependencies: { express: "^4.19.2", mongoose: "^8.0.0", libxmljs: "^1.0.0" } }));
  return root;
};
const titles = (root: string) => scan({ root, minSeverity: "info" }).findings.filter((f) => f.checkId === "web/dangerous-sinks").map((f) => f.title);

test("NoSQL operator injection, XXE and reflected XSS are found", () => {
  const t = titles(fx("vuln")).join(" | ");
  assert.match(t, /database query filter/);
  assert.match(t, /entity expansion/);
  assert.match(t, /HTML response/);
});

test("cast values, no-entity XML, escaped HTML and Array.find are left alone", () => {
  assert.deepEqual(titles(fx("safe")), []);
});

test("raw template output of user content is flagged, escaped output and includes are not", () => {
  const f = (n: string) => scan({ root: fx(n), minSeverity: "info" }).findings.filter((x) => x.checkId === "web/template-unescaped");
  assert.equal(f("vuln").length, 1);
  assert.equal(f("safe").length, 0);
});
