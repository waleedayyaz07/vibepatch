// Runs the compiled tests with an explicit file list, so it behaves the same on Windows, macOS and Linux and on Node 18+ (no shell globbing).
import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
const dir = path.join("dist", "test");
const files = fs.readdirSync(dir).filter((f) => f.endsWith(".test.js")).sort().map((f) => path.join(dir, f));
const r = spawnSync(process.execPath, ["--test", ...files], { stdio: "inherit" });
process.exit(r.status ?? 1);
