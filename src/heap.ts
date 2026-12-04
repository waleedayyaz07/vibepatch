// Imported first by the CLI. Scanning a very large monorepo (thousands of source files) keeps every parsed file in memory, which can
// exceed Node's default heap limit on some machines. If the limit is low and the machine has room, re-run this same command once with a
// bigger heap instead of crashing. Works the same on Windows, macOS and Linux; opt out with VIBEPATCH_NO_RESPAWN=1.
import v8 from "node:v8";
import os from "node:os";
import { spawnSync } from "node:child_process";

const quick = ["--version", "-v", "--help", "-h", "help", "version", undefined];
if (!process.env.VIBEPATCH_CHILD && !process.env.VIBEPATCH_NO_RESPAWN && !quick.includes(process.argv[2]) &&
    !/max-old-space-size/.test(`${process.env.NODE_OPTIONS ?? ""} ${process.execArgv.join(" ")}`)) {
  const limitMb = v8.getHeapStatistics().heap_size_limit / 1048576;
  const want = Math.min(4096, Math.floor((os.totalmem() / 1048576) * 0.6));
  if (want >= 2048 && limitMb < want - 128) {
    const r = spawnSync(process.execPath, [...process.execArgv, `--max-old-space-size=${want}`, ...process.argv.slice(1)], {
      stdio: "inherit",
      env: { ...process.env, VIBEPATCH_CHILD: "1" },
    });
    if (r.error) { /* could not respawn: carry on in this process */ } else process.exit(r.status ?? (r.signal ? 1 : 0));
  }
}
