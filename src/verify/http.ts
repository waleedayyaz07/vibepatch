export interface HttpResult {
  status: number;
  headers: Headers;
  text: string;
  json?: any;
  error?: string;
}

export type Fetch = typeof fetch;

export class Client {
  private last = 0;
  constructor(private f: Fetch = fetch, private rps = 5, private timeoutMs = 10_000) {}

  async request(url: string, init: RequestInit = {}): Promise<HttpResult> {
    const gap = 1000 / Math.max(0.1, this.rps);
    const wait = this.last + gap - Date.now();
    if (wait > 0) await new Promise((r) => setTimeout(r, wait));
    this.last = Date.now();
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), this.timeoutMs);
    try {
      const res = await this.f(url, {
        redirect: "manual",
        ...init,
        headers: { "user-agent": "vibepatch/0.3 (owner security self-test)", ...(init.headers as Record<string, string> | undefined) },
        signal: ctl.signal,
      });
      const text = await res.text().catch(() => "");
      let json: any;
      try { json = JSON.parse(text); } catch { /* not json */ }
      return { status: res.status, headers: res.headers, text, json };
    } catch (e: any) {
      return { status: 0, headers: new Headers(), text: "", error: String(e?.message ?? e) };
    } finally {
      clearTimeout(timer);
    }
  }
}
