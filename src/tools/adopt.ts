import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import net from "node:net";
import dns from "node:dns/promises";
import { Resolver as DnsResolver } from "node:dns/promises";
import crypto from "node:crypto";
import { z } from "zod";
import { defineTool } from "./types.js";
import { jsonResult, errorResult } from "../util/result.js";
import { runCommand, whichCli, dedupeStrings, type RunOutcome } from "../util/exec.js";
import { isValidDomain, normalizeTargetUrl, parsePorts, tcpOpen, errorMessage } from "../util/net.js";
import {
  HTTP_DEFAULT_TIMEOUT_MS,
  HTTP_MAX_TIMEOUT_MS,
  HTTP_MAX_REDIRECTS,
  WAYBACK_DEFAULT_LIMIT,
  WAYBACK_MAX_LIMIT,
} from "../config.js";

/* ------------------------------------------------------------------ */
/* helpers                                                             */
/* ------------------------------------------------------------------ */

/** Aspas simples seguras para bash/cmd (valores controlados pelo usuário). */
function shQuote(value: string): string {
  return `'${value.replace(/'/g, "'\\''")}'`;
}

function stripTrailingDot(value: string): string {
  return value.endsWith(".") ? value.slice(0, -1) : value;
}

function clampInt(value: number): number {
  return Math.max(1, Math.floor(value));
}

const HTTP_META_MARKER = "\n__HUNTER_HTTP__ ";

/** Extrai `<title>` de um HTML curto (decodifica entidades básicas). */
function extractTitle(html: string): string | null {
  const m = /<title[^>]*>([\s\S]*?)<\/title>/i.exec(html);
  if (!m) return null;
  const text = m[1]
    .replace(/<[^>]+>/g, " ")
    .replace(/&amp;/gi, "&")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/\s+/g, " ")
    .trim();
  return text ? text.slice(0, 300) : null;
}

function isHostnameOrIp(value: string): boolean {
  return net.isIP(value) !== 0 || isValidDomain(value);
}

/* ------------------------------------------------------------------ */
/* DNS curinga: nome que só aponta para o IP do curinga não é          */
/* subdomínio real (num scan real, 473 de 525 hosts eram o curinga).  */
/* Dois rótulos aleatórios por zona; se ambos respondem igual, a zona  */
/* tem curinga. Só cai quem resolve EXCLUSIVAMENTE para esses IPs;     */
/* nomes sem resolução ficam (podem ser takeover).                     */
/* ------------------------------------------------------------------ */

const WILDCARD_MAX_ZONES = 40;
const WILDCARD_RESOLVE_CONCURRENCY = 200;
const WILDCARD_RESOLVE_TIMEOUT_MS = 2500;

async function resolveIps(resolver: DnsResolver, host: string, timeoutMs: number): Promise<string[]> {
  const one = async (type: "A" | "AAAA"): Promise<string[]> => {
    let timer: NodeJS.Timeout | undefined;
    const timeout = new Promise<null>((resolve) => {
      timer = setTimeout(() => resolve(null), timeoutMs);
    });
    try {
      const raw = await Promise.race([(type === "A" ? resolver.resolve4(host) : resolver.resolve6(host)) as Promise<unknown>, timeout]);
      return Array.isArray(raw) ? raw.map(String) : [];
    } catch {
      return [];
    } finally {
      clearTimeout(timer);
    }
  };
  const [v4, v6] = await Promise.all([one("A"), one("AAAA")]);
  return [...v4, ...v6].sort();
}

function parentZone(host: string): string | null {
  const i = host.indexOf(".");
  return i > 0 && i < host.length - 1 ? host.slice(i + 1) : null;
}

function randomLabel(): string {
  return `hunter-${crypto.randomBytes(6).toString("hex")}`;
}

async function detectWildcardZones(resolver: DnsResolver, domain: string, hosts: string[], timeoutMs: number): Promise<Map<string, string[]>> {
  const counts = new Map<string, number>();
  for (const h of hosts) {
    const zone = parentZone(h);
    if (zone) counts.set(zone, (counts.get(zone) ?? 0) + 1);
  }
  const byFrequency = [...counts.entries()].sort((a, b) => b[1] - a[1]).map(([zone]) => zone);
  const zones = dedupeStrings([domain, ...byFrequency]).slice(0, WILDCARD_MAX_ZONES);
  const wildcard = new Map<string, string[]>();
  await Promise.all(
    zones.map(async (zone) => {
      const answers = await Promise.all([randomLabel(), randomLabel()].map((label) => resolveIps(resolver, `${label}.${zone}`, timeoutMs)));
      if (answers[0].length > 0 && answers[0].join(",") === answers[1].join(",")) wildcard.set(zone, answers[0]);
    }),
  );
  return wildcard;
}

function wildcardZoneOf(host: string, ips: string[], wildcard: Map<string, string[]>): string | null {
  if (ips.length === 0) return null;
  let zone = parentZone(host);
  while (zone) {
    const w = wildcard.get(zone);
    if (w && ips.every((ip) => w.includes(ip))) return zone;
    zone = parentZone(zone);
  }
  return null;
}

async function dropWildcardHits(domain: string, hosts: string[], timeoutMs: number): Promise<{
  kept: string[];
  dropped: string[];
  unresolved: number;
  zones: Array<{ zone: string; ips: string[] }>;
}> {
  const resolver = new DnsResolver();
  const wildcard = await detectWildcardZones(resolver, domain, hosts, timeoutMs);
  const kept: string[] = [];
  const dropped: string[] = [];
  let unresolved = 0;
  let next = 0;
  await Promise.all(
    Array.from({ length: Math.min(WILDCARD_RESOLVE_CONCURRENCY, hosts.length) }, async () => {
      while (next < hosts.length) {
        const host = hosts[next++];
        const ips = await resolveIps(resolver, host, timeoutMs);
        if (wildcardZoneOf(host, ips, wildcard)) dropped.push(host);
        else {
          if (ips.length === 0) unresolved++;
          kept.push(host); // sem resolução fica: pode ser CNAME pendurado (takeover), não curinga
        }
      }
    }),
  );
  return { kept: kept.sort(), dropped, unresolved, zones: [...wildcard.entries()].map(([zone, ips]) => ({ zone, ips })) };
}

/* ------------------------------------------------------------------ */
/* subdomain_enum                                                      */
/* ------------------------------------------------------------------ */

const SUBDOMAIN_SOURCES = ["subfinder", "assetfinder", "chaos", "crtsh"] as const;
type SubdomainSource = (typeof SUBDOMAIN_SOURCES)[number];

function parseHostnameLine(line: string): string | null {
  let host = line.trim().toLowerCase();
  if (!host) return null;
  host = host.replace(/^\*\./, "").replace(/\.$/, "");
  if (host.length > 253 || !isValidDomain(host)) return null;
  return host;
}

function hostnamesFromOutput(stdout: string, domain: string): string[] {
  const out: string[] = [];
  for (const line of stdout.split(/\r?\n/)) {
    const host = parseHostnameLine(line);
    if (host && (host === domain || host.endsWith(`.${domain}`))) out.push(host);
  }
  return dedupeStrings(out);
}

async function crtshSubdomains(domain: string, timeoutMs: number): Promise<string[]> {
  const url = `https://crt.sh/?q=${encodeURIComponent(`%.${domain}`)}&output=json`;
  const res = await fetch(url, { signal: AbortSignal.timeout(Math.min(timeoutMs, 30_000)), headers: { accept: "application/json" } });
  if (!res.ok) throw new Error(`crt.sh retornou HTTP ${res.status}`);
  const data = (await res.json()) as Array<{ name_value?: string; common_name?: string }>;
  const found: string[] = [];
  for (const row of Array.isArray(data) ? data : []) {
    const names = `${row.name_value ?? ""}\n${row.common_name ?? ""}`.split(/\r?\n/);
    for (const raw of names) {
      const host = parseHostnameLine(raw);
      if (host && (host === domain || host.endsWith(`.${domain}`))) found.push(host);
    }
  }
  return dedupeStrings(found);
}

export const subdomainEnum = defineTool({
  name: "subdomain_enum",
  description:
    "Enumera subdomínios de um domínio combinando várias fontes (subfinder, assetfinder, chaos quando CHAOS_KEY existe; fallback crt.sh) e remove os que só apontam para o IP do DNS curinga (drop_wildcard, default true). Retorna {domain,count,total,subdomains,sources,errors,truncated,wildcard:{zones,dropped,dropped_sample,unresolved}}.",
  shape: {
    domain: z
      .string()
      .min(3)
      .max(253)
      .refine(isValidDomain, "domínio inválido")
      .describe("Domínio alvo, ex.: example.com"),
    sources: z
      .array(z.enum(SUBDOMAIN_SOURCES))
      .min(1)
      .max(SUBDOMAIN_SOURCES.length)
      .optional()
      .describe("Fontes a usar (default: todo CLI disponível; se nenhum, crt.sh)"),
    limit: z.number().int().positive().max(50_000).optional().describe("Máximo de subdomínios retornados (default 5000)"),
    timeout_ms: z.number().int().positive().max(600_000).optional().describe("Timeout por fonte em ms (default 120000)"),
    drop_wildcard: z
      .boolean()
      .optional()
      .describe("Remove nomes que resolvem exclusivamente para os IPs do curinga da zona (default true); nomes sem resolução são mantidos"),
  },
  run: async (args) => {
    const domain = args.domain.trim().toLowerCase();
    const timeoutMs = args.timeout_ms ?? 120_000;
    const limit = args.limit ?? 5000;
    const runSource = async (source: SubdomainSource): Promise<string[]> => {
      if (source === "crtsh") return await crtshSubdomains(domain, timeoutMs);
      if (source === "chaos" && !process.env.CHAOS_KEY) throw new Error("CHAOS_KEY não definida no ambiente");
      const bin = whichCli(source);
      if (!bin) throw new Error(`CLI ${source} não encontrado no PATH`);
      const command =
        source === "subfinder"
          ? `${shQuote(bin)} -d ${shQuote(domain)} -silent`
          : source === "assetfinder"
            ? `${shQuote(bin)} --subs-only ${shQuote(domain)}`
            : `${shQuote(bin)} -d ${shQuote(domain)} -silent`;
      const outcome = await runCommand(command, { timeoutMs, maxBytes: 4 * 1024 * 1024 });
      if (outcome.timedOut) throw new Error(`${source} excedeu o timeout de ${timeoutMs}ms`);
      if (outcome.exitCode !== 0 && outcome.stdout.trim() === "") {
        throw new Error(`${source} saiu com código ${outcome.exitCode}: ${outcome.stderr.trim().slice(0, 200)}`);
      }
      return hostnamesFromOutput(outcome.stdout, domain);
    };

    let selected: SubdomainSource[];
    if (args.sources && args.sources.length > 0) {
      selected = dedupeStrings(args.sources) as SubdomainSource[];
    } else {
      const availableClis = (["subfinder", "assetfinder", "chaos"] as const).filter(
        (name) => (name !== "chaos" || Boolean(process.env.CHAOS_KEY)) && whichCli(name) !== null,
      );
      selected = availableClis.length > 0 ? [...availableClis] : ["crtsh"];
    }

    const all: string[] = [];
    const counts: Record<string, number> = {};
    const errors: Array<{ source: string; error: string }> = [];
    for (const source of selected) {
      try {
        const found = await runSource(source);
        counts[source] = found.length;
        all.push(...found);
      } catch (err) {
        counts[source] = 0;
        errors.push({ source, error: errorMessage(err) });
      }
    }
    const unique = dedupeStrings(all).sort();
    if (unique.length === 0 && errors.length === selected.length) {
      return errorResult(`falha ao enumerar subdomínios de ${domain}: ${errors.map((e) => `${e.source}: ${e.error}`).join("; ")}`, {
        domain,
        errors,
      });
    }
    // zonas de curinga: só vale a pena com várias zonas candidatas
    let effective = unique;
    let wildcard: Record<string, unknown> | undefined;
    if (args.drop_wildcard !== false && unique.length > 0) {
      try {
        const filtered = await dropWildcardHits(domain, unique, 2500);
        effective = filtered.kept;
        wildcard = {
          zones: filtered.zones,
          dropped: filtered.dropped.length,
          dropped_sample: filtered.dropped.slice(0, 100),
          unresolved: filtered.unresolved,
        };
      } catch (err) {
        errors.push({ source: "wildcard", error: errorMessage(err) });
      }
    }
    const subdomains = effective.slice(0, limit);
    return jsonResult({
      domain,
      count: subdomains.length,
      total: effective.length,
      subdomains,
      sources: counts,
      errors,
      truncated: effective.length > limit,
      ...(wildcard ? { wildcard } : {}),
    });
  },
});

/* ------------------------------------------------------------------ */
/* dns_enum                                                            */
/* ------------------------------------------------------------------ */

const DNS_TYPES = ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA"] as const;
type DnsType = (typeof DNS_TYPES)[number];
const DEFAULT_DNS_TYPES: DnsType[] = ["A", "AAAA", "MX", "NS", "TXT"];

const DNS_BRUTE_PREFIXES = [
  "www", "mail", "api", "dev", "staging", "stage", "test", "admin", "portal", "vpn",
  "ns1", "ns2", "blog", "shop", "app", "m", "cdn", "static", "assets", "docs",
  "git", "ci", "beta", "homolog", "prod", "db", "ftp", "smtp", "imap", "webmail",
];

type DnsRecordValue = string | { priority: number; exchange: string } | Record<string, string | number>;

function parseTxtLine(line: string): string {
  const chunks = [...line.matchAll(/"((?:[^"\\]|\\.)*)"/g)].map((m) => m[1].replace(/\\(.)/g, "$1"));
  return chunks.length > 0 ? chunks.join("") : line.trim();
}

function parseDigShort(type: DnsType, stdout: string): DnsRecordValue[] {
  const lines = stdout
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l !== "");
  const values: DnsRecordValue[] = [];
  for (const line of lines) {
    if (type === "A") {
      if (net.isIPv4(line)) values.push(line);
    } else if (type === "AAAA") {
      if (net.isIPv6(line)) values.push(line);
    } else if (type === "CNAME" || type === "NS") {
      values.push(stripTrailingDot(line));
    } else if (type === "MX") {
      const m = /^(\d+)\s+(\S+)$/.exec(line);
      if (m) values.push({ priority: Number(m[1]), exchange: stripTrailingDot(m[2]) });
    } else if (type === "TXT") {
      values.push(parseTxtLine(line));
    } else if (type === "SOA") {
      const parts = line.split(/\s+/);
      if (parts.length >= 7) {
        values.push({
          nsname: stripTrailingDot(parts[0]),
          hostmaster: stripTrailingDot(parts[1]),
          serial: Number(parts[2]),
          refresh: Number(parts[3]),
          retry: Number(parts[4]),
          expire: Number(parts[5]),
          minttl: Number(parts[6]),
        });
      }
    }
  }
  if (type === "MX") {
    values.sort((a, b) => ((a as { priority: number }).priority ?? 0) - ((b as { priority: number }).priority ?? 0));
  }
  return dedupeValues(values);
}

function dedupeValues(values: DnsRecordValue[]): DnsRecordValue[] {
  const seen = new Set<string>();
  const out: DnsRecordValue[] = [];
  for (const v of values) {
    const key = JSON.stringify(v);
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(v);
  }
  return out;
}

async function digQuery(domain: string, type: DnsType, timeoutMs: number): Promise<{ ok: boolean; values: DnsRecordValue[]; error?: string }> {
  const bin = whichCli("dig");
  if (!bin) return { ok: false, values: [], error: "dig ausente" };
  const secs = clampInt(Math.ceil(timeoutMs / 1000));
  const outcome = await runCommand(`${shQuote(bin)} +short +time=${secs} +tries=1 ${shQuote(domain)} ${type}`, {
    timeoutMs: timeoutMs + 2000,
    maxBytes: 1024 * 1024,
  });
  if (outcome.timedOut) return { ok: false, values: [], error: `dig ${type} excedeu ${timeoutMs}ms` };
  if (outcome.exitCode !== 0) return { ok: false, values: [], error: (outcome.stderr.trim() || `dig saiu com código ${outcome.exitCode}`).slice(0, 200) };
  return { ok: true, values: parseDigShort(type, outcome.stdout) };
}

function isNoDataDnsError(err: unknown): boolean {
  const code = (err as NodeJS.ErrnoException | undefined)?.code;
  return code === "ENODATA" || code === "ENOTFOUND" || code === "ESERVFAIL" || code === "ENONAME";
}

async function nodeDnsQuery(domain: string, type: DnsType): Promise<DnsRecordValue[]> {
  try {
    if (type === "A") return dedupeStrings((await dns.resolve4(domain)).map(String));
    if (type === "AAAA") return dedupeStrings((await dns.resolve6(domain)).map(String));
    if (type === "CNAME") return dedupeStrings((await dns.resolveCname(domain)).map(stripTrailingDot));
    if (type === "NS") return dedupeStrings((await dns.resolveNs(domain)).map(stripTrailingDot));
    if (type === "MX") {
      const rows = await dns.resolveMx(domain);
      return rows
        .map((r) => ({ priority: r.priority, exchange: stripTrailingDot(r.exchange) }))
        .sort((a, b) => a.priority - b.priority);
    }
    if (type === "TXT") return dedupeStrings((await dns.resolveTxt(domain)).map((chunks) => chunks.join("")));
    const soa = await dns.resolveSoa(domain);
    return [
      {
        nsname: stripTrailingDot(soa.nsname),
        hostmaster: stripTrailingDot(soa.hostmaster),
        serial: soa.serial,
        refresh: soa.refresh,
        retry: soa.retry,
        expire: soa.expire,
        minttl: soa.minttl,
      },
    ];
  } catch (err) {
    if (isNoDataDnsError(err)) return [];
    throw err;
  }
}

export const dnsEnum = defineTool({
  name: "dns_enum",
  description:
    "Consulta registros DNS de um domínio (A/AAAA/CNAME/MX/NS/TXT/SOA) via dig com fallback node:dns; brute opcional de subdomínios comuns. Retorna {domain,source,records,count,brute?}.",
  shape: {
    domain: z
      .string()
      .min(3)
      .max(253)
      .refine(isValidDomain, "domínio inválido")
      .describe("Domínio alvo, ex.: example.com"),
    types: z
      .array(z.enum(DNS_TYPES))
      .min(1)
      .max(DNS_TYPES.length)
      .optional()
      .describe(`Tipos de registro (default: ${DEFAULT_DNS_TYPES.join(", ")})`),
    brute: z.boolean().optional().describe("Faz brute de prefixos comuns (default false)"),
    timeout_ms: z.number().int().positive().max(300_000).optional().describe("Timeout por consulta em ms (default 15000)"),
  },
  run: async (args) => {
    const domain = args.domain.trim().toLowerCase();
    const types = dedupeStrings(args.types && args.types.length > 0 ? args.types : DEFAULT_DNS_TYPES) as DnsType[];
    const timeoutMs = args.timeout_ms ?? 15_000;
    const hasDig = whichCli("dig") !== null;
    let usedFallback = !hasDig;
    const records: Record<string, DnsRecordValue[]> = {};
    const errors: Array<{ type: string; error: string }> = [];
    let count = 0;

    await Promise.all(
      types.map(async (type) => {
        let values: DnsRecordValue[] = [];
        if (hasDig) {
          const digRes = await digQuery(domain, type, timeoutMs);
          if (digRes.ok) values = digRes.values;
          else usedFallback = true;
        }
        if (!hasDig || (values.length === 0 && usedFallback)) {
          try {
            values = (await nodeDnsQuery(domain, type)) as DnsRecordValue[];
          } catch (err) {
            errors.push({ type, error: errorMessage(err) });
          }
        }
        records[type] = values;
        count += values.length;
      }),
    );

    let bruteResult: { enabled: boolean; checked: number; found: Array<{ host: string; addresses: string[] }> } | undefined;
    if (args.brute === true) {
      const found: Array<{ host: string; addresses: string[] }> = [];
      let checked = 0;
      const queue = [...DNS_BRUTE_PREFIXES];
      const worker = async (): Promise<void> => {
        for (;;) {
          const prefix = queue.shift();
          if (prefix === undefined) return;
          const host = `${prefix}.${domain}`;
          checked += 1;
          try {
            let addresses: string[];
            if (hasDig) {
              const digRes = await digQuery(host, "A", Math.min(timeoutMs, 5000));
              addresses = digRes.ok ? digRes.values.filter((v): v is string => typeof v === "string") : [];
            } else {
              addresses = await dns.resolve4(host);
            }
            if (addresses.length > 0) found.push({ host, addresses: dedupeStrings(addresses) });
          } catch {
            /* prefixo inexistente é o caso comum */
          }
        }
      };
      await Promise.all(Array.from({ length: 10 }, () => worker()));
      found.sort((a, b) => a.host.localeCompare(b.host));
      bruteResult = { enabled: true, checked, found };
    }

    if (count === 0 && errors.length === types.length && !args.brute) {
      return errorResult(`falha ao consultar DNS de ${domain}: ${errors.map((e) => `${e.type}: ${e.error}`).join("; ")}`, {
        domain,
        errors,
      });
    }

    const source = hasDig ? (usedFallback ? "dig+node:dns" : "dig") : "node:dns";
    return jsonResult({
      domain,
      source,
      records,
      count,
      ...(errors.length > 0 ? { errors } : {}),
      ...(bruteResult ? { brute: bruteResult } : {}),
    });
  },
});

/* ------------------------------------------------------------------ */
/* port_scan                                                           */
/* ------------------------------------------------------------------ */

const DEFAULT_SCAN_PORTS =
  "21,22,23,25,53,80,110,111,143,443,445,993,995,1433,2000,2049,3000,3306,3389,5000,5432,5900,6379,8000,8080,8443,9000,9200,11211,27017";

interface OpenPort {
  port: number;
  protocol: "tcp";
  service: string | null;
}

function parseNmapGrepable(stdout: string): OpenPort[] | null {
  const lines = stdout.split(/\r?\n/);
  let sawHost = false;
  const ports: OpenPort[] = [];
  for (const line of lines) {
    if (!line.startsWith("Host:")) continue;
    sawHost = true;
    const m = /Ports:\s*(.*)$/.exec(line);
    if (!m) continue;
    for (const part of m[1].split(",")) {
      const pm = /^\s*(\d+)\/open\/tcp\/\/([^/]*)\//.exec(part);
      if (pm) ports.push({ port: Number(pm[1]), protocol: "tcp", service: pm[2] || null });
    }
  }
  if (!sawHost) return null;
  return ports.sort((a, b) => a.port - b.port);
}

function parseMasscanList(stdout: string): OpenPort[] {
  const ports: OpenPort[] = [];
  for (const line of stdout.split(/\r?\n/)) {
    const m = /^open\s+tcp\s+(\d+)\s+/.exec(line.trim());
    if (m) ports.push({ port: Number(m[1]), protocol: "tcp", service: null });
  }
  return ports.sort((a, b) => a.port - b.port);
}

async function connectScan(host: string, ports: number[], timeoutMs: number): Promise<{ ports: OpenPort[]; timedOut: boolean }> {
  const deadline = Date.now() + timeoutMs;
  const queue = [...ports];
  const open: number[] = [];
  let timedOut = false;
  const worker = async (): Promise<void> => {
    for (;;) {
      if (Date.now() >= deadline) {
        timedOut = true;
        return;
      }
      const port = queue.shift();
      if (port === undefined) return;
      const remaining = Math.max(50, Math.min(3000, deadline - Date.now()));
      if (await tcpOpen(host, port, remaining)) open.push(port);
    }
  };
  await Promise.all(Array.from({ length: Math.min(128, ports.length) }, () => worker()));
  open.sort((a, b) => a - b);
  return { ports: open.map((port) => ({ port, protocol: "tcp", service: null })), timedOut };
}

export const portScan = defineTool({
  name: "port_scan",
  description:
    "Descobre portas TCP abertas em um alvo usando nmap (fallback masscan; depois connect-scan nativo). Retorna {target,tool,open_ports:[{port,protocol,service}],count,durationMs,timedOut}.",
  shape: {
    target: z
      .string()
      .min(1)
      .max(253)
      .refine(isHostnameOrIp, "alvo inválido (use hostname ou IP, sem esquema/porta)")
      .describe("Hostname ou IP alvo, ex.: example.com ou 10.0.0.5"),
    ports: z
      .string()
      .min(1)
      .max(4096)
      .optional()
      .describe(`Lista/ranges de portas TCP, ex.: "80,443,8000-8100" (default top comuns; máx 4096 portas)`),
    timeout_ms: z.number().int().positive().max(600_000).optional().describe("Timeout total do scan em ms (default 60000)"),
  },
  run: async (args) => {
    const target = args.target.trim();
    const ports = parsePorts(args.ports ?? DEFAULT_SCAN_PORTS, 4096);
    if (ports.length === 0) {
      return errorResult(`especificação de portas inválida: ${args.ports ?? "(vazio)"} (use ex.: 80,443,8000-8100)`);
    }
    const timeoutMs = args.timeout_ms ?? 60_000;
    const started = Date.now();
    let tool = "";
    let open: OpenPort[] | null = null;
    let timedOut = false;
    let lastError = "";

    const nmapBin = whichCli("nmap");
    if (nmapBin) {
      // -sT (connect scan) funciona sem privilégios de root (usuário hunter no container).
      const outcome: RunOutcome = await runCommand(
        `${shQuote(nmapBin)} -sT -Pn -n --open -p ${ports.join(",")} -oG - ${shQuote(target)}`,
        { timeoutMs, maxBytes: 4 * 1024 * 1024 },
      );
      const parsed = parseNmapGrepable(outcome.stdout);
      if (parsed !== null) {
        open = parsed;
        tool = "nmap";
        timedOut = outcome.timedOut;
      } else {
        lastError = outcome.timedOut
          ? `nmap excedeu ${timeoutMs}ms`
          : `nmap falhou (código ${outcome.exitCode}): ${outcome.stderr.trim().slice(0, 200)}`;
      }
    }

    if (open === null) {
      const masscanBin = whichCli("masscan");
      if (masscanBin) {
        const outcome = await runCommand(
          `${shQuote(masscanBin)} -p${ports.join(",")} ${shQuote(target)} --rate=1000 --wait 2 -oL -`,
          { timeoutMs, maxBytes: 4 * 1024 * 1024 },
        );
        if (outcome.exitCode === 0 && !outcome.timedOut) {
          // masscan sai 0 mesmo sem achar nada; só aceita se o output tem o formato esperado
          const parsed = parseMasscanList(outcome.stdout);
          if (outcome.stdout.includes("open tcp") || parsed.length > 0) {
            open = parsed;
            tool = "masscan";
            timedOut = false;
          }
        } else {
          lastError = lastError || `masscan falhou (código ${outcome.exitCode}): ${outcome.stderr.trim().slice(0, 160)}`;
        }
      }
    }

    if (open === null) {
      const remaining = Math.max(1000, timeoutMs - (Date.now() - started));
      const res = await connectScan(target, ports, remaining);
      open = res.ports;
      timedOut = res.timedOut;
      tool = "connect-scan";
    }

    return jsonResult({
      target,
      tool,
      open_ports: open,
      count: open.length,
      durationMs: Date.now() - started,
      timedOut,
      ...(lastError ? { warnings: [lastError] } : {}),
    });
  },
});

/* ------------------------------------------------------------------ */
/* http_probe                                                          */
/* ------------------------------------------------------------------ */

interface ProbeResult {
  input: string;
  url: string;
  alive: boolean;
  status_code: number | null;
  title: string | null;
  content_type: string | null;
  content_length: number | null;
  server: string | null;
  tech: string[];
  duration_ms: number;
  error?: string;
}

async function probeWithHttpx(urls: string[], timeoutMs: number, userAgent: string | undefined): Promise<ProbeResult[] | null> {
  const bin = whichCli("httpx");
  if (!bin) return null;
  const secs = clampInt(Math.ceil(timeoutMs / 1000));
  const input = urls.map((u) => shQuote(u)).join(" ");
  const command = `printf '%s\\n' ${input} | ${shQuote(bin)} -silent -json -no-color -mc all -timeout ${secs}${userAgent ? ` -H ${shQuote(`User-Agent: ${userAgent}`)}` : ""}`;
  const outcome = await runCommand(command, { timeoutMs: timeoutMs + 5000, maxBytes: 8 * 1024 * 1024 });
  const results: ProbeResult[] = [];
  for (const line of outcome.stdout.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed.startsWith("{")) continue;
    let j: any;
    try {
      j = JSON.parse(trimmed);
    } catch {
      continue;
    }
    const finalUrl = String(j.final_url ?? j.url ?? j.input ?? "");
    const original = String(j.input ?? j.url ?? finalUrl);
    const status = typeof j.status_code === "number" ? j.status_code : null;
    results.push({
      input: original,
      url: finalUrl || original,
      alive: status !== null && status > 0,
      status_code: status,
      title: typeof j.title === "string" ? j.title : null,
      content_type: typeof j.content_type === "string" ? j.content_type : null,
      content_length: typeof j.content_length === "number" ? j.content_length : null,
      server: typeof j.webserver === "string" ? j.webserver : null,
      tech: Array.isArray(j.tech) ? j.tech.map(String) : [],
      duration_ms: typeof j.time_ms === "number" ? Math.round(j.time_ms) : 0,
    });
  }
  if (results.length === 0 && (outcome.timedOut || outcome.exitCode !== 0)) return null;
  return results;
}

async function probeWithCurl(urls: string[], timeoutMs: number, userAgent: string | undefined): Promise<ProbeResult[]> {
  const bin = whichCli("curl");
  if (!bin) return [];
  const perUrl = Math.max(1000, Math.min(timeoutMs, 15_000));
  const secs = clampInt(Math.ceil(perUrl / 1000));
  const out: ProbeResult[] = [];
  const queue = [...urls];
  const worker = async (): Promise<void> => {
    for (;;) {
      const url = queue.shift();
      if (url === undefined) return;
      const started = Date.now();
      const command = `${shQuote(bin)} -sS -L --max-time ${secs} ${userAgent ? `-A ${shQuote(userAgent)} ` : ""}-w ${shQuote(`${HTTP_META_MARKER}%{http_code} %{content_type} %{size_download} %{url_effective}`)} ${shQuote(url)}`;
      const outcome = await runCommand(command, { timeoutMs: perUrl + 3000, maxBytes: 1_200_000 });
      const markerAt = outcome.stdout.lastIndexOf(HTTP_META_MARKER);
      const body = markerAt >= 0 ? outcome.stdout.slice(0, markerAt) : outcome.stdout;
      const meta = markerAt >= 0 ? outcome.stdout.slice(markerAt + HTTP_META_MARKER.length).trim() : "";
      const [codeRaw, contentType, sizeRaw, effective] = meta.split(" ");
      const code = Number.parseInt(codeRaw ?? "", 10);
      if (outcome.exitCode !== 0 || !Number.isFinite(code) || code === 0) {
        out.push({
          input: url, url, alive: false, status_code: null, title: null, content_type: null, content_length: null,
          server: null, tech: [], duration_ms: Date.now() - started,
          error: (outcome.stderr.trim() || `curl saiu com código ${outcome.exitCode}`).slice(0, 200),
        });
        continue;
      }
      const size = Number.parseInt(sizeRaw ?? "", 10);
      out.push({
        input: url,
        url: effective || url,
        alive: true,
        status_code: code,
        title: /html|xml/i.test(contentType ?? "") || body.includes("<title") ? extractTitle(body) : null,
        content_type: contentType && contentType !== "-" ? contentType : null,
        content_length: Number.isFinite(size) ? size : null,
        server: null,
        tech: [],
        duration_ms: Date.now() - started,
      });
    }
  };
  await Promise.all(Array.from({ length: Math.min(8, urls.length) }, () => worker()));
  return out;
}

async function probeWithFetch(urls: string[], timeoutMs: number, userAgent: string | undefined): Promise<ProbeResult[]> {
  const out: ProbeResult[] = [];
  const queue = [...urls];
  const perUrl = Math.max(1000, Math.min(timeoutMs, 15_000));
  const worker = async (): Promise<void> => {
    for (;;) {
      const url = queue.shift();
      if (url === undefined) return;
      const started = Date.now();
      try {
        const res = await fetch(url, {
          redirect: "follow",
          signal: AbortSignal.timeout(perUrl),
          headers: userAgent ? { "user-agent": userAgent } : undefined,
        });
        let body = "";
        const reader = res.body?.getReader();
        if (reader) {
          const decoder = new TextDecoder();
          let total = 0;
          for (;;) {
            const { done, value } = await reader.read();
            if (done) break;
            total += value.byteLength;
            body += decoder.decode(value, { stream: true });
            if (total >= 128 * 1024) {
              await reader.cancel().catch(() => {});
              break;
            }
          }
        }
        const lengthHeader = res.headers.get("content-length");
        out.push({
          input: url,
          url: res.url || url,
          alive: true,
          status_code: res.status,
          title: /html|xml/i.test(res.headers.get("content-type") ?? "") || body.includes("<title") ? extractTitle(body) : null,
          content_type: res.headers.get("content-type"),
          content_length: lengthHeader !== null && Number.isFinite(Number(lengthHeader)) ? Number(lengthHeader) : null,
          server: res.headers.get("server"),
          tech: [],
          duration_ms: Date.now() - started,
        });
      } catch (err) {
        out.push({
          input: url, url, alive: false, status_code: null, title: null, content_type: null, content_length: null,
          server: null, tech: [], duration_ms: Date.now() - started, error: errorMessage(err).slice(0, 200),
        });
      }
    }
  };
  await Promise.all(Array.from({ length: Math.min(16, urls.length) }, () => worker()));
  return out;
}

export const httpProbe = defineTool({
  name: "http_probe",
  description:
    "Sonda liveness HTTP em lote (URLs vivas, status, título, servidor e tecnologias) usando httpx, curl (fallback fetch nativo). Retorna {tool,count,alive,results:[...],durationMs}.",
  shape: {
    urls: z
      .union([z.string().min(1).max(2048), z.array(z.string().min(1).max(2048)).min(1).max(200)])
      .describe("Lista de URLs (ou uma URL única); sem esquema assume http://"),
    timeout_ms: z.number().int().positive().max(HTTP_MAX_TIMEOUT_MS).optional().describe("Timeout total da sondagem em ms (default 60000)"),
    user_agent: z.string().min(1).max(500).optional().describe("User-Agent customizado"),
  },
  run: async (args) => {
    const raw = Array.isArray(args.urls) ? args.urls : [args.urls];
    const normalized = raw.map((u) => normalizeTargetUrl(u));
    const timeoutMs = args.timeout_ms ?? HTTP_DEFAULT_TIMEOUT_MS;
    const started = Date.now();
    let tool = "httpx";
    let results = await probeWithHttpx(normalized, timeoutMs, args.user_agent);
    if (results === null) {
      const hasCurl = whichCli("curl") !== null;
      tool = hasCurl ? "curl" : "fetch";
      results = hasCurl ? await probeWithCurl(normalized, timeoutMs, args.user_agent) : await probeWithFetch(normalized, timeoutMs, args.user_agent);
    }
    // Preserva a ordem de entrada (comparando com as URLs já normalizadas) e inclui URLs sem resposta como mortas.
    const ordered: ProbeResult[] = new Array(raw.length);
    const remaining = [...results];
    for (let i = 0; i < raw.length; i += 1) {
      const idx = remaining.findIndex((r) => r.input === normalized[i] || r.url === normalized[i]);
      if (idx >= 0) {
        const [hit] = remaining.splice(idx, 1);
        ordered[i] = { ...hit, input: raw[i] };
      }
    }
    for (let i = 0; i < raw.length; i += 1) {
      if (!ordered[i]) {
        ordered[i] = {
          input: raw[i], url: normalized[i], alive: false, status_code: null, title: null, content_type: null,
          content_length: null, server: null, tech: [], duration_ms: 0, error: "sem resposta",
        };
      }
    }
    for (const extra of remaining) ordered.push(extra);
    return jsonResult({
      tool,
      count: ordered.length,
      alive: ordered.filter((r) => r.alive).length,
      results: ordered,
      durationMs: Date.now() - started,
    });
  },
});

/* ------------------------------------------------------------------ */
/* wayback_urls                                                        */
/* ------------------------------------------------------------------ */

async function waybackWithCdx(domain: string, limit: number, timeoutMs: number): Promise<string[]> {
  const url = `https://web.archive.org/cdx/search/cdx?url=${encodeURIComponent(`${domain}/*`)}&output=txt&fl=original&collapse=urlkey&limit=${limit}`;
  const res = await fetch(url, { signal: AbortSignal.timeout(Math.min(timeoutMs, 30_000)), headers: { accept: "text/plain" } });
  if (!res.ok) throw new Error(`CDX API retornou HTTP ${res.status}`);
  const text = await res.text();
  return dedupeStrings(text.split(/\r?\n/).map((l) => l.trim()).filter((l) => /^https?:\/\//i.test(l)));
}

export const waybackUrls = defineTool({
  name: "wayback_urls",
  description:
    "Coleta URLs históricas de um domínio via gau (fallback waybackurls; depois API CDX do Wayback). Retorna {domain,tool,count,total,truncated,urls}.",
  shape: {
    domain: z
      .string()
      .min(3)
      .max(253)
      .refine(isValidDomain, "domínio inválido")
      .describe("Domínio alvo, ex.: example.com"),
    limit: z.number().int().positive().max(WAYBACK_MAX_LIMIT).optional().describe(`Máximo de URLs retornadas (default ${WAYBACK_DEFAULT_LIMIT})`),
    timeout_ms: z.number().int().positive().max(600_000).optional().describe("Timeout total em ms (default 120000)"),
  },
  run: async (args) => {
    const domain = args.domain.trim().toLowerCase();
    const limit = args.limit ?? WAYBACK_DEFAULT_LIMIT;
    const timeoutMs = args.timeout_ms ?? 120_000;
    const errors: string[] = [];
    const attempts: Array<{ tool: string; run: () => Promise<string[]> }> = [];
    const gau = whichCli("gau");
    if (gau) {
      attempts.push({
        tool: "gau",
        run: async () => {
          const secs = clampInt(Math.ceil(timeoutMs / 1000));
          const outcome = await runCommand(`${shQuote(gau)} --subs --threads 5 --timeout ${secs} ${shQuote(domain)}`, {
            timeoutMs,
            maxBytes: 8 * 1024 * 1024,
          });
          if (outcome.exitCode !== 0 && outcome.stdout.trim() === "") throw new Error(outcome.stderr.trim().slice(0, 200) || `gau saiu com ${outcome.exitCode}`);
          return outcome.stdout.split(/\r?\n/).map((l) => l.trim()).filter((l) => /^https?:\/\//i.test(l));
        },
      });
    }
    const wb = whichCli("waybackurls");
    if (wb) {
      attempts.push({
        tool: "waybackurls",
        run: async () => {
          const outcome = await runCommand(`${shQuote(wb)} ${shQuote(domain)}`, { timeoutMs, maxBytes: 8 * 1024 * 1024 });
          if (outcome.exitCode !== 0 && outcome.stdout.trim() === "") throw new Error(outcome.stderr.trim().slice(0, 200) || `waybackurls saiu com ${outcome.exitCode}`);
          return outcome.stdout.split(/\r?\n/).map((l) => l.trim()).filter((l) => /^https?:\/\//i.test(l));
        },
      });
    }
    attempts.push({ tool: "cdx-api", run: async () => await waybackWithCdx(domain, limit, timeoutMs) });

    for (const attempt of attempts) {
      try {
        const urls = dedupeStrings(await attempt.run());
        const sliced = urls.slice(0, limit);
        return jsonResult({
          domain,
          tool: attempt.tool,
          count: sliced.length,
          total: urls.length,
          truncated: urls.length > limit,
          urls: sliced,
          ...(errors.length > 0 ? { warnings: errors } : {}),
        });
      } catch (err) {
        errors.push(`${attempt.tool}: ${errorMessage(err)}`);
      }
    }
    return errorResult(`falha ao obter URLs históricas de ${domain}: ${errors.join("; ")}`, { domain, errors });
  },
});

/* ------------------------------------------------------------------ */
/* dir_bust                                                            */
/* ------------------------------------------------------------------ */

const BUILTIN_DIR_WORDLIST = [
  "admin", "admin.php", "administrator", "api", "api/v1", "api/v2", "assets", "auth", "backup", "backup.zip",
  "backups", "cgi-bin", "config", "config.json", "config.php", "console", "dashboard", "debug", "docs", "download",
  "downloads", "env", "favicon.ico", "files", "graphql", "health", "healthz", "images", "img", "index.html",
  "index.php", "info.php", "js", "login", "login.php", "logout", "manifest.json", "metrics", "old", "phpinfo.php",
  "private", "robots.txt", "rss", "search", "server-status", "sitemap.xml", "static", "status", "swagger",
  "swagger.json", "test", "tmp", "upload", "uploads", "user", "users", "version", "web.config", "wp-admin",
  "wp-content", "wp-includes", "wp-login.php", ".env", ".git/config", ".git/HEAD", ".htaccess", ".well-known/security.txt",
];

const DIRB_WORDLIST_CANDIDATES = [
  "/usr/share/dirb/wordlists/common.txt",
  "/usr/share/wordlists/dirb/common.txt",
  "/usr/share/wordlists/seclists/Discovery/Web-Content/common.txt",
];

function resolveWordlist(arg: string | undefined): { path: string | null; label: string; entries: string[] } | { error: string } {
  const fromFile = (file: string, label: string) => {
    let text: string;
    try {
      text = fs.readFileSync(file, "utf8");
    } catch (err) {
      return { error: `não foi possível ler a wordlist ${file}: ${errorMessage(err)}` };
    }
    const entries = text
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l !== "" && !l.startsWith("#"));
    return { path: file, label, entries };
  };
  if (arg) {
    if (fs.existsSync(arg)) return fromFile(arg, arg);
    // nome curto conhecido em diretórios padrão (ex.: "common" -> common.txt)
    for (const base of ["/usr/share/dirb/wordlists", "/usr/share/wordlists/dirb", "/usr/share/wordlists/seclists/Discovery/Web-Content"]) {
      for (const candidate of [path.join(base, arg), path.join(base, `${arg}.txt`)]) {
        if (fs.existsSync(candidate)) return fromFile(candidate, arg);
      }
    }
    return { error: `wordlist não encontrada: ${arg}` };
  }
  for (const candidate of DIRB_WORDLIST_CANDIDATES) {
    if (fs.existsSync(candidate)) return fromFile(candidate, candidate);
  }
  return { path: null, label: "builtin", entries: BUILTIN_DIR_WORDLIST };
}

function parseDirbOutput(stdout: string): Array<{ url: string; status: number | null; size: number | null }> {
  const out: Array<{ url: string; status: number | null; size: number | null }> = [];
  const seen = new Set<string>();
  for (const line of stdout.split(/\r?\n/)) {
    const m = /^\+\s+(https?:\/\/\S+)\s+\(CODE:(\d+)\|SIZE:(\d+)\)/.exec(line.trim());
    if (!m) continue;
    if (seen.has(m[1])) continue;
    seen.add(m[1]);
    out.push({ url: m[1], status: Number(m[2]), size: Number(m[3]) });
  }
  return out;
}

async function dirBustWithFetch(
  baseUrl: string,
  entries: string[],
  timeoutMs: number,
): Promise<{ results: Array<{ url: string; status: number; size: number | null }>; timedOut: boolean; checked: number }> {
  const root = baseUrl.endsWith("/") ? baseUrl : `${baseUrl}/`;
  // `entries` já vem expandido (palavra pura + palavra.extensão).
  const paths = entries.slice(0, 5000).map((word) => `${root}${word.replace(/^\/+/, "")}`).filter((p) => p !== root);
  const deadline = Date.now() + timeoutMs;
  const queue = [...paths];
  const results: Array<{ url: string; status: number; size: number | null }> = [];
  let timedOut = false;
  let checked = 0;
  const worker = async (): Promise<void> => {
    for (;;) {
      if (Date.now() >= deadline) {
        timedOut = true;
        return;
      }
      const url = queue.shift();
      if (url === undefined) return;
      checked += 1;
      try {
        const res = await fetch(url, {
          redirect: "manual",
          signal: AbortSignal.timeout(Math.max(200, Math.min(5000, deadline - Date.now()))),
        });
        await res.body?.cancel().catch(() => {});
        const status = res.status;
        const found = (status >= 200 && status < 400) || status === 401 || status === 403;
        if (found) {
          const len = res.headers.get("content-length");
          results.push({ url, status, size: len !== null && Number.isFinite(Number(len)) ? Number(len) : null });
        }
      } catch {
        /* timeout/erro de rede em uma palavra: segue para a próxima */
      }
    }
  };
  await Promise.all(Array.from({ length: Math.min(16, paths.length) }, () => worker()));
  results.sort((a, b) => paths.indexOf(a.url) - paths.indexOf(b.url));
  return { results, timedOut, checked };
}

export const dirBust = defineTool({
  name: "dir_bust",
  description:
    "Descoberta de diretórios/arquivos em uma URL usando dirb com wordlist (fallback fetch nativo com a mesma wordlist). Retorna {url,tool,wordlist,extensions,count,results:[{url,status,size}],truncated,timedOut,durationMs}.",
  shape: {
    url: z.string().min(1).max(2048).describe("URL base, ex.: http://alvo.local:8080 (sem esquema assume http://)"),
    wordlist: z
      .string()
      .min(1)
      .max(500)
      .optional()
      .describe("Caminho/arquivo de wordlist (default: common.txt do dirb/seclists; fallback lista embutida)"),
    extensions: z
      .array(z.string().regex(/^[A-Za-z0-9_-]{1,12}$/, "extensão inválida"))
      .max(20)
      .optional()
      .describe("Extensões extras sem ponto, ex.: ['php','html'] (default nenhuma)"),
    timeout_ms: z.number().int().positive().max(600_000).optional().describe("Timeout total em ms (default 120000)"),
  },
  run: async (args) => {
    const url = normalizeTargetUrl(args.url);
    const timeoutMs = args.timeout_ms ?? 120_000;
    const extensions = dedupeStrings((args.extensions ?? []).map((e) => e.replace(/^\./, ""))).filter(Boolean);
    const wl = resolveWordlist(args.wordlist);
    if ("error" in wl) return errorResult(wl.error);
    const started = Date.now();
    // Expande a wordlist uma vez: palavra pura + palavra.extensão (mesma semântica p/ dirb e fetch).
    // Obs.: `dirb -X` NÃO testa a palavra pura junto das extensões (só os variantes word.ext),
    // então materializamos a lista expandida e rodamos o dirb sem -X.
    const expandedEntries: string[] = [];
    const seenEntries = new Set<string>();
    for (const raw of wl.entries) {
      const word = raw.replace(/^\/+/, "").trim();
      if (!word) continue;
      for (const candidate of [word, ...extensions.map((ext) => `${word}.${ext}`)]) {
        if (seenEntries.has(candidate)) continue;
        seenEntries.add(candidate);
        expandedEntries.push(candidate);
      }
    }
    let tool = "dirb";
    let results: Array<{ url: string; status: number | null; size: number | null }> = [];
    let timedOut = false;
    let truncated = false;
    let checked: number | undefined;
    let warnings: string[] = [];

    const dirbBin = whichCli("dirb");
    if (dirbBin) {
      let wordlistPath = wl.path;
      let tmpDir: string | null = null;
      if (!wordlistPath || extensions.length > 0) {
        tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "hunter-wordlist-"));
        wordlistPath = path.join(tmpDir, "wordlist.txt");
        fs.writeFileSync(wordlistPath, `${expandedEntries.join("\n")}\n`, "utf8");
      }
      try {
        const cliUrl = url.endsWith("/") ? url : `${url}/`;
        const outcome = await runCommand(
          `${shQuote(dirbBin)} ${shQuote(cliUrl)} ${shQuote(wordlistPath)} -S -r`,
          { timeoutMs, maxBytes: 8 * 1024 * 1024 },
        );
        results = parseDirbOutput(outcome.stdout);
        timedOut = outcome.timedOut;
        if (outcome.exitCode !== 0 && results.length === 0) {
          warnings.push(`dirb falhou (código ${outcome.exitCode}): ${outcome.stderr.trim().slice(0, 200)}`);
        }
      } finally {
        if (tmpDir) fs.rmSync(tmpDir, { recursive: true, force: true });
      }
    }
    if (!dirbBin || (results.length === 0 && warnings.length > 0)) {
      // fallback nativo: mesma wordlist expandida, requisições com concorrência limitada
      tool = "fetch";
      warnings = dirbBin ? warnings : [];
      const res = await dirBustWithFetch(url, expandedEntries, Math.max(1000, timeoutMs - (Date.now() - started)));
      results = res.results;
      timedOut = res.timedOut;
      checked = res.checked;
    }
    return jsonResult({
      url,
      tool,
      wordlist: wl.label,
      extensions,
      count: results.length,
      results,
      truncated,
      timedOut,
      durationMs: Date.now() - started,
      ...(checked !== undefined ? { checked } : {}),
      ...(warnings.length > 0 ? { warnings } : {}),
    });
  },
});

/* ------------------------------------------------------------------ */
/* tech_fingerprint                                                    */
/* ------------------------------------------------------------------ */

interface TechEntry {
  name: string;
  value?: string;
}

function splitTopLevel(text: string, sep = ","): string[] {
  const parts: string[] = [];
  let depth = 0;
  let current = "";
  for (const ch of text) {
    if (ch === "[") depth += 1;
    else if (ch === "]") depth = Math.max(0, depth - 1);
    if (ch === sep && depth === 0) {
      parts.push(current);
      current = "";
    } else {
      current += ch;
    }
  }
  if (current.trim() !== "") parts.push(current);
  return parts;
}

/** Primeira linha do whatweb: `<url> [<status>] Plugin[valor][valor], Plugin2, ...` */
function parseWhatwebFirstLine(stdout: string): { status: string | null; technologies: TechEntry[] } | null {
  const line = stdout.split(/\r?\n/).find((l) => /\s\[[^\]]*\]\s/.test(l) || /\s\[[^\]]*\]\s*$/.test(l));
  if (!line) return null;
  const m = /^(\S+)\s+\[([^\]]*)\]\s*(.*)$/.exec(line.trim());
  if (!m) return null;
  const status = m[2].trim() || null;
  const technologies: TechEntry[] = [];
  for (const rawPart of splitTopLevel(m[3].replace(/\.\s*$/, ""))) {
    const part = rawPart.trim();
    if (!part) continue;
    const bracket = part.indexOf("[");
    if (bracket < 0) {
      technologies.push({ name: part });
      continue;
    }
    const name = part.slice(0, bracket).trim();
    const values: string[] = [];
    const re = /\[([^\]]*)\]/g;
    let vm: RegExpExecArray | null;
    while ((vm = re.exec(part.slice(bracket))) !== null) {
      const v = vm[1].trim();
      if (v !== "") values.push(v);
    }
    if (!name) continue;
    if (values.length === 0) technologies.push({ name });
    else if (values.length === 1) technologies.push({ name, value: values[0] });
    else technologies.push({ name, value: values.join(", ") });
  }
  return { status, technologies };
}

async function fingerprintWithFetch(url: string, timeoutMs: number, userAgent: string | undefined): Promise<{
  status_code: number;
  status: string;
  technologies: TechEntry[];
}> {
  const res = await fetch(url, {
    redirect: "follow",
    signal: AbortSignal.timeout(timeoutMs),
    headers: { "user-agent": userAgent ?? "Mozilla/5.0 (compatible; HunterMCP/1.0)" },
  });
  let html = "";
  const reader = res.body?.getReader();
  if (reader) {
    const decoder = new TextDecoder();
    let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      html += decoder.decode(value, { stream: true });
      if (total >= 256 * 1024) {
        await reader.cancel().catch(() => {});
        break;
      }
    }
  }
  const technologies: TechEntry[] = [];
  const headers = res.headers;
  const headerMap: Array<[string, string]> = [
    ["server", "Server"],
    ["x-powered-by", "X-Powered-By"],
    ["x-generator", "X-Generator"],
    ["x-aspnet-version", "X-AspNet-Version"],
    ["x-aspnetmvc-version", "X-AspNetMvc-Version"],
    ["via", "Via"],
    ["x-drupal-cache", "X-Drupal-Cache"],
    ["x-varnish", "Varnish"],
    ["x-nextjs-cache", "Next.js"],
  ];
  for (const [header, name] of headerMap) {
    const value = headers.get(header);
    if (value) technologies.push({ name, value: value.slice(0, 200) });
  }
  const cookies = headers.get("set-cookie") ?? "";
  if (/phpsessid/i.test(cookies) || /php/i.test(headers.get("x-powered-by") ?? "")) technologies.push({ name: "PHP" });
  if (/jsessionid/i.test(cookies)) technologies.push({ name: "Java" });
  if (/asp\.net/i.test(cookies)) technologies.push({ name: "ASP.NET" });
  if (/csrftoken/i.test(cookies)) technologies.push({ name: "Django" });
  const generator = /<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']/i.exec(html);
  if (generator) technologies.push({ name: "MetaGenerator", value: generator[1].trim().slice(0, 200) });
  const title = extractTitle(html);
  if (title) technologies.push({ name: "Title", value: title });
  const statusText = res.statusText || (res.ok ? "OK" : "");
  return { status_code: res.status, status: `${res.status} ${statusText}`.trim(), technologies };
}

export const techFingerprint = defineTool({
  name: "tech_fingerprint",
  description:
    "Identifica tecnologias de uma URL usando whatweb (fallback nativo por headers/HTML: Server, X-Powered-By, cookies, meta generator, título). Retorna {url,tool,status,status_code,technologies:[{name,value?}],durationMs}.",
  shape: {
    url: z.string().min(1).max(2048).describe("URL alvo, ex.: https://example.com (sem esquema assume http://)"),
    user_agent: z.string().min(1).max(500).optional().describe("User-Agent customizado (whatweb: --user-agent)"),
    timeout_ms: z.number().int().positive().max(HTTP_MAX_TIMEOUT_MS).optional().describe("Timeout em ms (default 60000)"),
  },
  run: async (args) => {
    const url = normalizeTargetUrl(args.url);
    const timeoutMs = args.timeout_ms ?? HTTP_DEFAULT_TIMEOUT_MS;
    const started = Date.now();
    const whatweb = whichCli("whatweb");
    if (whatweb) {
      const ua = args.user_agent ? `--user-agent ${shQuote(args.user_agent)} ` : "";
      const outcome = await runCommand(
        `${shQuote(whatweb)} --color=never --no-errors -a 1 --max-redirects ${HTTP_MAX_REDIRECTS} ${ua}${shQuote(url)}`,
        { timeoutMs, maxBytes: 2 * 1024 * 1024 },
      );
      const parsed = outcome.exitCode === 0 ? parseWhatwebFirstLine(outcome.stdout) : null;
      if (parsed) {
        const codeMatch = parsed.status ? /^(\d{3})/.exec(parsed.status) : null;
        return jsonResult({
          url,
          tool: "whatweb",
          status: parsed.status,
          status_code: codeMatch ? Number(codeMatch[1]) : null,
          technologies: parsed.technologies,
          durationMs: Date.now() - started,
        });
      }
    }
    try {
      const res = await fingerprintWithFetch(url, timeoutMs, args.user_agent);
      return jsonResult({ url, tool: "headers", ...res, durationMs: Date.now() - started });
    } catch (err) {
      return errorResult(`falha ao identificar tecnologias de ${url}: ${errorMessage(err)}`);
    }
  },
});

/* ------------------------------------------------------------------ */
/* cve_lookup                                                          */
/* ------------------------------------------------------------------ */

const NVD_API_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0";

function parseNvdPayload(data: any, requestedId: string, source: string) {
  const rows: any[] = Array.isArray(data?.vulnerabilities) ? data.vulnerabilities : [];
  if (rows.length === 0) {
    return { cve_id: requestedId, found: false, source };
  }
  const cve = rows[0]?.cve ?? {};
  const descriptions: Array<{ lang?: string; value?: string }> = Array.isArray(cve.descriptions) ? cve.descriptions : [];
  const description = (descriptions.find((d) => d.lang === "en") ?? descriptions[0])?.value ?? null;
  const metrics = cve.metrics ?? {};
  let cvss: { score: number | null; severity: string | null; vector: string | null; version: string | null } | null = null;
  for (const key of ["cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]) {
    const list: any[] = Array.isArray(metrics[key]) ? metrics[key] : [];
    if (list.length === 0) continue;
    const metric = list.find((m) => m?.type === "Primary") ?? list[0];
    const cvssData = metric?.cvssData ?? {};
    cvss = {
      score: typeof cvssData.baseScore === "number" ? cvssData.baseScore : null,
      severity: cvssData.baseSeverity ?? metric?.baseSeverity ?? null,
      vector: cvssData.vectorString ?? null,
      version: cvssData.version ?? null,
    };
    break;
  }
  const weaknesses: any[] = Array.isArray(cve.weaknesses) ? cve.weaknesses : [];
  const cwe = dedupeStrings(
    weaknesses
      .flatMap((w) => (Array.isArray(w?.description) ? w.description : []))
      .map((d: any) => String(d?.value ?? ""))
      .filter((v: string) => v !== "" && !v.startsWith("NVD-CWE-")),
  );
  const references: any[] = Array.isArray(cve.references) ? cve.references : [];
  return {
    cve_id: requestedId,
    found: true,
    id: cve.id ?? requestedId,
    source,
    description,
    published: cve.published ?? null,
    lastModified: cve.lastModified ?? null,
    status: cve.vulnStatus ?? null,
    cvss,
    cwe,
    references: dedupeStrings(references.map((r) => String(r?.url ?? "")).filter(Boolean)).slice(0, 25),
    url: `https://nvd.nist.gov/vuln/detail/${cve.id ?? requestedId}`,
  };
}

export const cveLookup = defineTool({
  name: "cve_lookup",
  description:
    "Busca os detalhes de um CVE na API v2 do NVD (via curl, fallback fetch nativo; NVD_API_KEY opcional acelera o rate limit). Retorna {cve_id,found,id,description,published,lastModified,status,cvss,cwe,references,url}.",
  shape: {
    cve_id: z
      .string()
      .regex(/^CVE-\d{4}-\d{4,}$/, "cve_id inválido (esperado CVE-AAAA-NNNN)")
      .describe("Identificador CVE, ex.: CVE-2024-3400"),
    timeout_ms: z.number().int().positive().max(60_000).optional().describe("Timeout em ms (default 20000)"),
  },
  run: async (args) => {
    const cveId = args.cve_id;
    const timeoutMs = args.timeout_ms ?? 20_000;
    const url = `${NVD_API_BASE}?cveId=${encodeURIComponent(cveId)}`;
    const apiKey = process.env.NVD_API_KEY?.trim();
    const curl = whichCli("curl");
    let source = "fetch";
    let payload: any;
    if (curl) {
      source = "curl";
      const secs = clampInt(Math.ceil(timeoutMs / 1000));
      const headers = `-H ${shQuote("Accept: application/json")}${apiKey ? ` -H ${shQuote(`apiKey: ${apiKey}`)}` : ""}`;
      const outcome = await runCommand(
        `${shQuote(curl)} -sS -m ${secs} -w ${shQuote(`${HTTP_META_MARKER}%{http_code}`)} ${headers} ${shQuote(url)}`,
        { timeoutMs: timeoutMs + 3000, maxBytes: 4 * 1024 * 1024 },
      );
      if (outcome.timedOut) return errorResult(`NVD não respondeu em ${timeoutMs}ms`);
      if (outcome.exitCode !== 0) {
        return errorResult(`falha ao consultar o NVD via curl: ${(outcome.stderr.trim() || `código ${outcome.exitCode}`).slice(0, 240)}`);
      }
      const markerAt = outcome.stdout.lastIndexOf(HTTP_META_MARKER);
      const body = markerAt >= 0 ? outcome.stdout.slice(0, markerAt) : outcome.stdout;
      const status = markerAt >= 0 ? Number.parseInt(outcome.stdout.slice(markerAt + HTTP_META_MARKER.length).trim(), 10) : 0;
      if (!Number.isFinite(status) || status === 0) {
        return errorResult("resposta inválida do NVD via curl (sem status HTTP)");
      }
      if (status < 200 || status >= 300) {
        return errorResult(`NVD retornou HTTP ${status}: ${body.trim().slice(0, 200)}`);
      }
      try {
        payload = JSON.parse(body);
      } catch (err) {
        return errorResult(`resposta do NVD não é JSON válido: ${errorMessage(err)}`);
      }
    } else {
      try {
        const res = await fetch(url, {
          headers: { accept: "application/json", ...(apiKey ? { apiKey } : {}) },
          signal: AbortSignal.timeout(timeoutMs),
        });
        const body = await res.text();
        if (!res.ok) return errorResult(`NVD retornou HTTP ${res.status}: ${body.trim().slice(0, 200)}`);
        payload = JSON.parse(body);
      } catch (err) {
        return errorResult(`falha ao consultar o NVD: ${errorMessage(err)}`);
      }
    }
    return jsonResult(parseNvdPayload(payload, cveId, source));
  },
});

/** As 8 tools do bloco ADOPT, na ordem do README. */
export const ADOPT_TOOLS = [
  subdomainEnum,
  dnsEnum,
  portScan,
  httpProbe,
  waybackUrls,
  dirBust,
  techFingerprint,
  cveLookup,
];
