/** Terminal helpers: progress bar and single-key prompts. Everything is a no-op when not on a TTY. */
export class Progress {
  private shown = false;
  constructor(private out: NodeJS.WriteStream = process.stderr, private enabled = !!process.stderr.isTTY && !process.env.CI) {}
  update(done: number, total: number, label = ""): void {
    if (!this.enabled) return;
    const w = 24, filled = Math.round((done / Math.max(1, total)) * w);
    this.out.write(`\r\x1b[2K  [${"#".repeat(filled)}${".".repeat(w - filled)}] ${String(done).padStart(String(total).length)}/${total} ${label.slice(0, 40)}`);
    this.shown = true;
  }
  done(): void { if (this.shown) { this.out.write("\r\x1b[2K"); this.shown = false; } }
}

/** Read one key without waiting for Enter. Enter returns the default. Ctrl-C exits. */
export function readKey(allowed: string[], def: string | undefined, input: NodeJS.ReadStream = process.stdin): Promise<string> {
  return new Promise((resolve) => {
    const wasRaw = input.isRaw;
    input.setRawMode?.(true); input.resume(); input.setEncoding("utf8");
    const on = (k: string) => {
      if (k === "\u0003") { input.setRawMode?.(!!wasRaw); process.stdout.write("\n"); process.exit(130); }
      const key = k === "\r" || k === "\n" ? (def ?? "") : k.toLowerCase();
      if (key === "" && def === undefined) return;
      if (key && !allowed.includes(key)) return;
      input.off("data", on); input.setRawMode?.(!!wasRaw); input.pause();
      process.stdout.write(key + "\n");
      resolve(key);
    };
    input.on("data", on);
  });
}
