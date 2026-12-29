import net from "node:net";

/**
 * Guarda de escopo opcional para bug bounty:
 *  - HUNTER_SCOPE="example.com,*.foo.example.com,10.0.0.0/8" → só alvos listados são aceitos.
 *  - HUNTER_BLOCK_PRIVATE=1 → bloqueia hosts privados/loopback mesmo sem escopo configurado.
 * Sem HUNTER_SCOPE/HUNTER_BLOCK_PRIVATE nada muda (compatível com uso local e testes).
 */

export interface ScopeDecision {
  allowed: boolean;
  target: string;
  host: string | null;
  reason?: string;
  configured: boolean;
  scope: string[];
}

const WILDCARD = "*";

function ipv4ToInt(ip: string): number | null {
  if (net.isIPv4(ip) === false) return null;
  const parts = ip.split(".").map(Number);
  if (parts.length !== 4 || parts.some((p) => !Number.isInteger(p) || p < 0 || p > 255)) return null;
  return ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
}

function cidrMatch(host: string, cidr: string): boolean {
  const [base, bitsRaw] = cidr.split("/");
  const bits = Number(bitsRaw);
  if (!Number.isInteger(bits)) return false;
  if (net.isIPv4(host) && net.isIPv4(base)) {
    if (bits < 0 || bits > 32) return false;
    const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
    const a = ipv4ToInt(host);
    const b = ipv4ToInt(base);
    return a !== null && b !== null && (a & mask) === (b & mask);
  }
  if (net.isIPv6(host) && net.isIPv6(base)) {
    // Comparação por prefixo em bits sobre a forma expandida.
    if (bits < 0 || bits > 128) return false;
    const expand = (ip: string) => {
      const [head, tail = ""] = ip.split("::");
      const h = head ? head.split(":") : [];
      const t = tail ? tail.split(":") : [];
      const missing = 8 - (h.length + t.length);
      const groups = [...h, ...Array(Math.max(0, missing)).fill("0"), ...t].map((g) => g.padStart(4, "0"));
      return groups.join("");
    };
    const a = expand(host.toLowerCase());
    const b = expand(base.toLowerCase());
    return a.slice(0, bits) === b.slice(0, bits);
  }
  return false;
}

export function normalizeHost(target: string): string | null {
  let raw = target.trim().toLowerCase();
  if (!raw) return null;
  try {
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(raw)) return new URL(raw).hostname.replace(/\.$/, "") || null;
  } catch {
    return null;
  }
  // host:port / [ipv6]:port / user@host? (não é URL)
  raw = raw.replace(/^[^@/]+@/, "");
  if (raw.startsWith("[")) {
    const end = raw.indexOf("]");
    return end > 1 ? raw.slice(1, end).replace(/\.$/, "") : null;
  }
  if (raw.includes("/")) return null; // CIDR/path sem host claro
  const noPort = raw.replace(/:\d+$/, "");
  const host = noPort.replace(/\.$/, "");
  return host || null;
}

const PRIVATE_V4 = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10", "0.0.0.0/8"];
const PRIVATE_V6 = ["::1/128", "fc00::/7", "fe80::/10", "::/128"];

export function isPrivateHost(host: string): boolean {
  const h = host.toLowerCase();
  if (h === "localhost" || h.endsWith(".localhost") || h.endsWith(".local") || h.endsWith(".internal")) return true;
  if (net.isIPv4(h)) return PRIVATE_V4.some((c) => cidrMatch(h, c));
  if (net.isIPv6(h)) return PRIVATE_V6.some((c) => cidrMatch(h, c));
  return false;
}

export function scopeEntries(): string[] {
  return (process.env.HUNTER_SCOPE ?? "")
    .split(/[,\s]+/)
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
}

function entryMatches(host: string, rawEntry: string): boolean {
  let entry = rawEntry.trim().toLowerCase();
  if (entry === WILDCARD) return true;
  // aceita URL colada no escopo: https://example.com/path → example.com
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(entry)) {
    try {
      entry = new URL(entry).hostname.toLowerCase();
    } catch {
      /* mantém */
    }
  }
  if (entry.includes("/")) return cidrMatch(host, entry);
  if (net.isIP(entry)) return host === entry;
  if (entry.startsWith("*.")) entry = entry.slice(2);
  else if (entry.startsWith(".")) entry = entry.slice(1);
  entry = entry.replace(/\.$/, "");
  return host === entry || host.endsWith(`.${entry}`);
}

export function targetHosts(target: string): string[] {
  const raw = target.trim();
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(raw)) {
    const h = normalizeHost(raw);
    return h ? [h] : [];
  }
  // "a.com,b.com" ou lista separada por espaço/vírgula
  const parts = raw.split(/[,\s]+/).filter(Boolean);
  if (parts.length > 1) return parts.map((p) => normalizeHost(p)).filter((h): h is string => Boolean(h));
  if (raw.includes("/") && net.isIP(raw.split("/")[0])) {
    const base = raw.split("/")[0];
    return [base.toLowerCase()];
  }
  const h = normalizeHost(raw);
  return h ? [h] : [];
}

export function checkScope(target: string): ScopeDecision {
  const scope = scopeEntries();
  const configured = scope.length > 0;
  const hosts = targetHosts(target);
  if (!hosts.length) {
    return { allowed: false, target, host: null, reason: `alvo sem host identificável: ${target}`, configured, scope };
  }
  for (const host of hosts) {
    if (configured && !scope.some((e) => entryMatches(host, e))) {
      return { allowed: false, target, host, reason: `alvo ${host} fora do escopo permitido (HUNTER_SCOPE=${scope.join(",")})`, configured, scope };
    }
    const blockPrivate = process.env.HUNTER_BLOCK_PRIVATE === "1";
    if (blockPrivate && isPrivateHost(host) && !(configured && scope.some((e) => entryMatches(host, e) && /^(localhost|127\.|::1|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(e)))) {
      return { allowed: false, target, host, reason: `alvo privado/loopback bloqueado (HUNTER_BLOCK_PRIVATE=1): ${host}`, configured, scope };
    }
  }
  return { allowed: true, target, host: hosts[0], configured, scope };
}

export function scopeInfo() {
  return {
    configured: scopeEntries().length > 0,
    scope: scopeEntries(),
    blockPrivate: process.env.HUNTER_BLOCK_PRIVATE === "1",
  };
}
