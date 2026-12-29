/**
 * Concorrência limitada + cooldown por host quando o alvo responde 429/503 com Retry-After.
 * Usado por http_request e pelas tools que fazem fetch nativo (CVE, OpenAPI, GraphQL, playbooks…).
 */

class Semaphore {
  private active = 0;
  private queue: Array<() => void> = [];
  constructor(private readonly max: number) {}
  async acquire(): Promise<() => void> {
    if (this.active < this.max) {
      this.active += 1;
      return () => this.release();
    }
    await new Promise<void>((resolve) => this.queue.push(resolve));
    // Quem resolveu já reservou o slot (active não foi decrementado no release que acorda).
    return () => this.release();
  }
  private release(): void {
    const next = this.queue.shift();
    if (next) {
      next();
      return;
    }
    this.active = Math.max(0, this.active - 1);
  }
}

const envInt = (name: string, fallback: number, min = 1): number => {
  const raw = process.env[name];
  if (!raw) return fallback;
  const n = Number.parseInt(raw, 10);
  return Number.isFinite(n) && n >= min ? n : fallback;
};

const hostSlots = new Map<string, Semaphore>();
const hostUntil = new Map<string, number>();
const counters = { requests: 0, throttled: 0, cooldowns: 0 };
let totalSlots: Semaphore | null = null;

function total(): Semaphore {
  if (!totalSlots || (totalSlots as unknown as { max: number }).max !== envInt("HUNTER_MAX_CONCURRENCY", 4, 1)) {
    totalSlots = new Semaphore(envInt("HUNTER_MAX_CONCURRENCY", 4, 1));
  }
  return totalSlots;
}

function hostSem(host: string): Semaphore {
  const max = envInt("HUNTER_HOST_CONCURRENCY", 2, 1);
  let s = hostSlots.get(host);
  if (!s || (s as unknown as { max: number }).max !== max) {
    s = new Semaphore(max);
    hostSlots.set(host, s);
  }
  return s;
}

export function hostOf(url: string): string {
  try {
    return new URL(url).hostname.toLowerCase();
  } catch {
    return "";
  }
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => {
    const t = setTimeout(resolve, ms);
    t.unref?.();
  });
}

/** Reserva um slot (por host e global) e respeita o cooldown do host; lança se o cooldown for longo demais (> `maxWaitMs`). */
export async function withHostSlot<T>(
  url: string,
  fn: () => Promise<T>,
  opts: { maxWaitMs?: number } = {},
): Promise<T> {
  const host = hostOf(url) || "unknown";
  const until = hostUntil.get(host) ?? 0;
  const wait = until - Date.now();
  if (wait > 0) {
    if (opts.maxWaitMs !== undefined && wait > opts.maxWaitMs) {
      throw new Error(`host ${host} está em cooldown por mais ${Math.ceil(wait / 1000)}s (Retry-After)`);
    }
    await sleep(wait);
  }
  const releaseTotal = await total().acquire();
  let releaseHost: (() => void) | null = null;
  try {
    releaseHost = await hostSem(host).acquire();
    counters.requests += 1;
    return await fn();
  } finally {
    releaseHost?.();
    releaseTotal();
  }
}

export function noteResponse(url: string, status: number, retryAfter: string | null): void {
  const host = hostOf(url);
  if (!host) return;
  if (status === 429 || status === 503) {
    counters.throttled += 1;
    let ms = 5_000;
    if (retryAfter) {
      const secs = Number(retryAfter);
      if (Number.isFinite(secs) && secs > 0) ms = Math.min(secs * 1000, 120_000);
      else {
        const date = Date.parse(retryAfter);
        if (Number.isFinite(date)) ms = Math.min(Math.max(date - Date.now(), 1000), 120_000);
      }
    }
    const until = Date.now() + ms;
    if (until > (hostUntil.get(host) ?? 0)) {
      hostUntil.set(host, until);
      counters.cooldowns += 1;
    }
  }
}

/** fetch com limite de concorrência, cooldown por host e registro de 429/Retry-After. */
export async function politeFetch(url: string, init?: RequestInit, opts: { maxWaitMs?: number } = {}): Promise<Response> {
  return withHostSlot(
    url,
    async () => {
      const res = await fetch(url, init);
      noteResponse(url, res.status, res.headers.get("retry-after"));
      return res;
    },
    opts,
  );
}

export function rateLimitStats() {
  const now = Date.now();
  const cooldowns: Record<string, number> = {};
  for (const [host, until] of hostUntil) {
    if (until > now) cooldowns[host] = Math.ceil((until - now) / 1000);
    else hostUntil.delete(host);
  }
  return {
    maxConcurrency: envInt("HUNTER_MAX_CONCURRENCY", 4, 1),
    maxPerHost: envInt("HUNTER_HOST_CONCURRENCY", 2, 1),
    requests: counters.requests,
    throttled: counters.throttled,
    cooldownsSet: counters.cooldowns,
    activeCooldownsSec: cooldowns,
  };
}
