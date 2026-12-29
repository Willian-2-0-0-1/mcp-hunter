import { createHash } from "node:crypto";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";

/**
 * Cache LRU + TTL dos resultados de tools (recon, DNS, HTTP, CVE…). Evita repetir chamadas caras e
 * respeitar rate limits. Desligável com HUNTER_CACHE=0; TTL e tamanho por env.
 */

interface Entry {
  value: unknown;
  expiresAt: number;
  hits: number;
  /** Chave original (sem hash), quando veio de cacheKey; permite cacheClear("dominio…") por chave. */
  sourceKey?: string;
}

const store = new Map<string, Entry>();
const stats = { hits: 0, misses: 0, evictions: 0, expired: 0, sets: 0 };

const envInt = (name: string, fallback: number, min = 1): number => {
  const raw = process.env[name];
  if (!raw) return fallback;
  const n = Number.parseInt(raw, 10);
  return Number.isFinite(n) && n >= min ? n : fallback;
};

export const cacheEnabled = (): boolean => process.env.HUNTER_CACHE !== "0";
export const cacheMaxEntries = (): number => envInt("HUNTER_CACHE_MAX_ENTRIES", 500, 1);
export const cacheDefaultTtlMs = (): number => envInt("HUNTER_CACHE_TTL_MS", 10 * 60_000, 1);

export function cacheKey(parts: unknown): string {
  return createHash("sha1").update(JSON.stringify(parts)).digest("hex");
}

function entryKey(key: string): string {
  return key.length === 40 && /^[0-9a-f]+$/.test(key) ? key : cacheKey(key);
}

export function cacheGet<T>(key: string): T | undefined {
  if (!cacheEnabled()) return undefined;
  const k = entryKey(key);
  const e = store.get(k);
  if (!e) {
    stats.misses += 1;
    return undefined;
  }
  if (e.expiresAt <= Date.now()) {
    store.delete(k);
    stats.expired += 1;
    stats.misses += 1;
    return undefined;
  }
  e.hits += 1;
  stats.hits += 1;
  // LRU: reinsere no fim.
  store.delete(k);
  store.set(k, e);
  return e.value as T;
}

export function cacheSet<T>(key: string, value: T, ttlMs?: number): void {
  if (!cacheEnabled()) return;
  const k = entryKey(key);
  const max = cacheMaxEntries();
  while (store.size >= max) {
    const oldest = store.keys().next().value as string | undefined;
    if (oldest === undefined) break;
    store.delete(oldest);
    stats.evictions += 1;
  }
  store.set(k, { value, expiresAt: Date.now() + (ttlMs ?? cacheDefaultTtlMs()), hits: 0, sourceKey: key });
  stats.sets += 1;
}

export function cacheStats() {
  // Aproveita para limpar expirados.
  const now = Date.now();
  for (const [k, e] of store) {
    if (e.expiresAt <= now) {
      store.delete(k);
      stats.expired += 1;
    }
  }
  return {
    enabled: cacheEnabled(),
    entries: store.size,
    maxEntries: cacheMaxEntries(),
    defaultTtlMs: cacheDefaultTtlMs(),
    hits: stats.hits,
    misses: stats.misses,
    evictions: stats.evictions,
    expired: stats.expired,
    sets: stats.sets,
  };
}

export function cacheClear(prefix?: string): { removed: number; remaining: number } {
  let removed = 0;
  if (!prefix) {
    removed = store.size;
    store.clear();
  } else {
    const needle = prefix.toLowerCase();
    for (const k of [...store.keys()]) {
      const e = store.get(k);
      const v = e?.value;
      const text = typeof v === "string" ? v : JSON.stringify(v ?? "");
      if (k.startsWith(prefix) || (e?.sourceKey ?? "").toLowerCase().includes(needle) || text.toLowerCase().includes(needle)) {
        store.delete(k);
        removed += 1;
      }
    }
  }
  return { removed, remaining: store.size };
}

/** Executa `fn` com cache quando habilitado; só guarda respostas sem isError. */
export async function memoize<T extends CallToolResult>(
  keyParts: unknown,
  ttlMs: number,
  fn: () => Promise<T>,
): Promise<T> {
  if (!cacheEnabled()) return fn();
  const k = cacheKey(keyParts);
  const hit = cacheGet<T>(k);
  if (hit !== undefined) return hit;
  const res = await fn();
  if (!res.isError) cacheSet(k, res, ttlMs);
  return res;
}
