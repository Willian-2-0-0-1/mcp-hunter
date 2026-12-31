import fs from "node:fs";
import path from "node:path";
import { z } from "zod";
import { defineTool } from "./types.js";
import { jsonResult, errorResult } from "../util/result.js";
import { runCommand, whichCli, dedupeStrings, type RunOutcome } from "../util/exec.js";
import { resolveInsideWorkspace } from "../util/workspace.js";
import { checkScope } from "../util/scope.js";
import { shQuote, tmpDir, rmSafe, readTextFile, parseJsonLines, parseJsonSafe, relToWorkspace, clampInt } from "../util/cli.js";
import { WORKSPACE_ROOT } from "../config.js";

const MAX_TEXT = 64 * 1024;
const clip = (s: string, max = 4000): string => (s.length > max ? `${s.slice(0, max)}…[truncated ${s.length - max} chars]` : s);

function scopeErr(target: string): ReturnType<typeof errorResult> | null {
  const sc = checkScope(target);
  return sc.allowed ? null : errorResult(sc.reason ?? `alvo fora do escopo: ${target}`, { target, scope: sc.scope });
}

function missingCli(bin: string) {
  return errorResult(`CLI ${bin} não encontrado no PATH`, { tool: bin, available: false });
}

function failedCli(tool: string, bin: string, outcome: RunOutcome) {
  const detail = outcome.timedOut
    ? `${bin} excedeu o timeout de ${outcome.durationMs}ms`
    : `${bin} saiu com código ${outcome.exitCode}: ${clip(outcome.stderr.trim() || outcome.stdout.trim(), 500)}`;
  return errorResult(`${tool}: ${detail}`, { tool, exitCode: outcome.exitCode, timedOut: outcome.timedOut, durationMs: outcome.durationMs });
}

/* ------------------------------------------------------------------ */
/* wordlists                                                           */
/* ------------------------------------------------------------------ */

const SECLISTS_WEB = "/usr/share/wordlists/seclists/Discovery/Web-Content";
const WORDLIST_PRESETS: Record<string, string[]> = {
  common: [`${SECLISTS_WEB}/common.txt`, "/usr/share/wordlists/dirb/common.txt", `${SECLISTS_WEB}/raft-small-words.txt`],
  "raft-small": [`${SECLISTS_WEB}/raft-small-words.txt`, `${SECLISTS_WEB}/raft-small-directories.txt`],
  "raft-medium": [`${SECLISTS_WEB}/raft-medium-directories.txt`, `${SECLISTS_WEB}/raft-medium-words.txt`],
  "directory-small": [`${SECLISTS_WEB}/directory-list-2.3-small.txt`, `${SECLISTS_WEB}/DirBuster-2007_directory-list-2.3-small.txt`],
  "directory-medium": [`${SECLISTS_WEB}/directory-list-2.3-medium.txt`, `${SECLISTS_WEB}/DirBuster-2007_directory-list-2.3-medium.txt`],
  "directory-big": [`${SECLISTS_WEB}/directory-list-2.3-big.txt`, `${SECLISTS_WEB}/DirBuster-2007_directory-list-2.3-big.txt`],
  api: [`${SECLISTS_WEB}/api/api-endpoints.txt`, `${SECLISTS_WEB}/common.txt`],
  oneforall: ["/usr/share/wordlists/OneListForAll/onelistforallshort.txt", "/usr/share/wordlists/OneListForAll/onelistforallmicro.txt"],
};
const WORDLIST_NAMES = Object.keys(WORDLIST_PRESETS) as [string, ...string[]];

/* ------------------------------------------------------------------ */
/* templates nuclei curados (exposições)                               */
/* ------------------------------------------------------------------ */

const NUCLEI_TEMPLATES = "/opt/nuclei-templates";
const TEMPLATE_PRESETS: Record<string, string[]> = {
  api_docs: [
    "http/exposures/apis/swagger-api.yaml",
    "http/exposures/apis/openapi.yaml",
    "http/exposures/apis/wadl-api.yaml",
    "http/exposures/apis/redoc-api-docs.yaml",
    "http/exposures/apis/postman-collection-exposure.yaml",
  ],
  springboot: ["http/misconfiguration/springboot/", "http/technologies/springboot-actuator.yaml", "http/vulnerabilities/springboot/"],
  graphql: ["http/exposures/apis/graphql-introspection.yaml", "http/exposures/apis/graphql-playground.yaml"],
  cors: ["http/vulnerabilities/generic/cors-misconfig.yaml"],
  jwt: ["http/exposures/tokens/generic/jwt-token.yaml"],
  listing: ["http/miscellaneous/directory-listing.yaml"],
  exposures: [
    "http/exposures/apis/swagger-api.yaml",
    "http/exposures/apis/openapi.yaml",
    "http/exposures/apis/wadl-api.yaml",
    "http/exposures/apis/redoc-api-docs.yaml",
    "http/exposures/apis/postman-collection-exposure.yaml",
    "http/exposures/apis/graphql-introspection.yaml",
    "http/exposures/apis/graphql-playground.yaml",
    "http/misconfiguration/springboot/",
    "http/technologies/springboot-actuator.yaml",
    "http/vulnerabilities/springboot/",
    "http/vulnerabilities/generic/cors-misconfig.yaml",
    "http/exposures/tokens/generic/jwt-token.yaml",
    "http/miscellaneous/directory-listing.yaml",
  ],
};
const TEMPLATE_PRESET_NAMES = Object.keys(TEMPLATE_PRESETS) as [string, ...string[]];

/** Caminhos do preset que existem na imagem; os ausentes são devolvidos para o chamador saber. */
function resolveTemplatePreset(name: string): { paths: string[]; missing: string[] } {
  const wanted = dedupeStrings((TEMPLATE_PRESETS[name] ?? []).map((rel) => `${NUCLEI_TEMPLATES}/${rel}`));
  return {
    paths: wanted.filter((p) => fs.existsSync(p)),
    missing: wanted.filter((p) => !fs.existsSync(p)),
  };
}

function resolveWordlist(arg: string | undefined): { path: string; label: string } | { error: string } {
  const name = (arg ?? "common").trim();
  if (WORDLIST_PRESETS[name]) {
    const found = WORDLIST_PRESETS[name].find((p) => fs.existsSync(p));
    return found ? { path: found, label: name } : { error: `wordlist preset "${name}" não encontrada na imagem (${WORDLIST_PRESETS[name].join(", ")})` };
  }
  if (path.isAbsolute(name)) {
    const allowed = name.startsWith("/usr/share/wordlists/") || name.startsWith("/opt/") || name.startsWith(path.resolve(WORKSPACE_ROOT) + path.sep) || name === path.resolve(WORKSPACE_ROOT);
    if (!allowed) return { error: `wordlist absoluta fora das pastas permitidas: ${name}` };
    if (!fs.existsSync(name)) return { error: `wordlist não encontrada: ${name}` };
    return { path: name, label: path.basename(name) };
  }
  const res = resolveInsideWorkspace(name);
  if (!res.ok) return { error: `wordlist inválida: ${name} (use um preset: ${WORDLIST_NAMES.join(", ")} ou um arquivo dentro do workspace)` };
  if (!fs.existsSync(res.abs)) return { error: `wordlist não encontrada no workspace: ${name}` };
  return { path: res.abs, label: name };
}

/* ------------------------------------------------------------------ */
/* nuclei_scan                                                         */
/* ------------------------------------------------------------------ */

export const nucleiScan = defineTool({
  name: "nuclei_scan",
  description:
    "Roda nuclei contra uma URL/host com templates curados por severidade/tags e devolve findings normalizados: {tool:'nuclei', target, count, findings:[{template,name,severity,type,host,matchedAt,matcher,extracted,tags}], truncated, durationMs}. Use tags (ex.: cve,exposure,misconfig,tech,takeover,wp) para acelerar; severity filtra info/low/medium/high/critical. preset escolhe um conjunto curado de exposições (exposures, api_docs, springboot, graphql, cors, jwt, listing); confirme cada achado pelo CONTEÚDO da resposta, não pelo status.",
  shape: {
    target: z.string().min(1).max(2000).describe("URL ou host alvo (http(s)://… ou domínio)"),
    severity: z.array(z.enum(["info", "low", "medium", "high", "critical", "unknown"])).optional().describe("Severidades incluídas (default: low,medium,high,critical)"),
    tags: z.array(z.string().min(1).max(60)).max(30).optional().describe("Tags de templates (ex.: ['cve','exposure'])"),
    exclude_tags: z.array(z.string().min(1).max(60)).max(30).optional().describe("Tags a excluir"),
    templates: z.array(z.string().min(1).max(300)).max(40).optional().describe("Templates/paths extras (-t), ex.: ['/opt/nuclei-templates/http/cves']"),
    preset: z.enum(TEMPLATE_PRESET_NAMES).optional().describe("Conjunto curado de templates de exposição (-t); caminhos ausentes na imagem são ignorados e listados em templates_missing"),
    rate_limit: z.number().int().positive().max(500).optional().describe("Requisições/s (default 50)"),
    concurrency: z.number().int().positive().max(100).optional().describe("Templates em paralelo (-c, default 25)"),
    headers: z.record(z.string(), z.string()).optional().describe("Headers extras (-H)"),
    max_results: z.number().int().positive().max(5000).optional().describe("Máximo de findings retornados (default 300)"),
    timeout_ms: z.number().int().positive().max(1_800_000).optional().describe("Timeout do processo em ms (default 300000)"),
  },
  run: async (args) => {
    const sc = scopeErr(args.target);
    if (sc) return sc;
    const bin = whichCli("nuclei");
    if (!bin) return missingCli("nuclei");
    const dir = tmpDir("nuclei");
    const outFile = path.join(dir, "out.jsonl");
    try {
      const target = /^[a-z][a-z0-9+.-]*:\/\//i.test(args.target) ? args.target : `https://${args.target}`;
      const sev = (args.severity ?? ["low", "medium", "high", "critical"]).join(",");
      const parts = [shQuote(bin), "-u", shQuote(target), "-jsonl", "-silent", "-nc", "-duc", "-timeout", "10", "-retries", "1", "-rl", String(args.rate_limit ?? 50), "-c", String(args.concurrency ?? 25), "-severity", shQuote(sev), "-o", shQuote(outFile)];
      if (args.tags?.length) parts.push("-tags", shQuote(args.tags.join(",")));
      if (args.exclude_tags?.length) parts.push("-etags", shQuote(args.exclude_tags.join(",")));
      for (const t of args.templates ?? []) parts.push("-t", shQuote(t));
      let presetPaths: string[] = [];
      let presetMissing: string[] = [];
      if (args.preset) {
        const preset = resolveTemplatePreset(args.preset);
        presetPaths = preset.paths;
        presetMissing = preset.missing;
        for (const t of preset.paths) parts.push("-t", shQuote(t));
        if (preset.paths.length === 0) return errorResult(`nuclei_scan: preset "${args.preset}" sem nenhum caminho presente em ${NUCLEI_TEMPLATES} (faltam ${preset.missing.length})`, { tool: "nuclei", preset: args.preset, templates_missing: preset.missing });
      }
      for (const [k, v] of Object.entries(args.headers ?? {})) parts.push("-H", shQuote(`${k}: ${v}`));
      const outcome = await runCommand(parts.join(" "), { timeoutMs: args.timeout_ms ?? 90_000, maxBytes: 4 * 1024 * 1024 });
      // nuclei pode sair != 0 mesmo com achados; só falha se nada foi produzido.
      const raw = readTextFile(outFile, 8 * 1024 * 1024);
      const rows = parseJsonLines(raw) as any[];
      if (!rows.length && (outcome.timedOut || outcome.exitCode !== 0) && !raw.trim()) return failedCli("nuclei_scan", "nuclei", outcome);
      const max = args.max_results ?? 300;
      const findings = rows.slice(0, max).map((j) => ({
        template: j["template-id"] ?? j.templateID ?? j.template,
        name: j.info?.name,
        severity: j.info?.severity,
        type: j.type,
        host: j.host,
        matchedAt: j["matched-at"] ?? j.matched,
        matcher: j["matcher-name"] ?? j.matcher,
        extracted: j["extracted-results"] ?? j.extracted,
        tags: j.info?.tags,
        cve: j.info?.classification?.["cve-id"],
        cwe: j.info?.classification?.["cwe-id"],
      }));
      return jsonResult({ tool: "nuclei", target, count: findings.length, total: rows.length, findings, truncated: rows.length > max, durationMs: outcome.durationMs, ...(args.preset ? { preset: args.preset, templates_used: presetPaths.length, templates_missing: presetMissing } : {}) });
    } finally {
      rmSafe(dir);
    }
  },
});

/* ------------------------------------------------------------------ */
/* katana_crawl                                                        */
/* ------------------------------------------------------------------ */

export const katanaCrawl = defineTool({
  name: "katana_crawl",
  description:
    "Rastreia (crawl) uma URL com katana e retorna endpoints/URLs descobertos: {tool:'katana', startUrl, count, urls:[{url,method,status,source}], jsFiles, truncated, durationMs}. Use js_crawl para extrair endpoints de arquivos JS e headless para SPAs.",
  shape: {
    url: z.string().min(1).max(2000).describe("URL inicial (http(s)://…)"),
    depth: z.number().int().min(1).max(6).optional().describe("Profundidade do crawl (default 2)"),
    js_crawl: z.boolean().optional().describe("Extrair endpoints de JS (default true)"),
    headless: z.boolean().optional().describe("Usar Chromium headless para páginas JS/SPA (default false)"),
    known_files: z.boolean().optional().describe("Incluir robots.txt/sitemap.xml (-kf all, default true)"),
    headers: z.record(z.string(), z.string()).optional().describe("Headers extras (-H 'K: V')"),
    max_urls: z.number().int().positive().max(20_000).optional().describe("Máximo de URLs retornadas (default 1000)"),
    timeout_ms: z.number().int().positive().max(1_800_000).optional().describe("Timeout do processo em ms (default 120000)"),
  },
  run: async (args) => {
    const sc = scopeErr(args.url);
    if (sc) return sc;
    const bin = whichCli("katana");
    if (!bin) return missingCli("katana");
    const parts = [shQuote(bin), "-u", shQuote(args.url), "-d", String(clampInt(args.depth ?? 2, 1, 6)), "-jsonl", "-silent", "-nc", "-timeout", "10", "-duc"];
    if (args.js_crawl !== false) parts.push("-jc");
    if (args.headless) parts.push("-hl");
    if (args.known_files !== false) parts.push("-kf", "all");
    for (const [k, v] of Object.entries(args.headers ?? {})) parts.push("-H", shQuote(`${k}: ${v}`));
    const outcome = await runCommand(parts.join(" "), { timeoutMs: args.timeout_ms ?? 60_000, maxBytes: 8 * 1024 * 1024 });
    const rows = parseJsonLines(outcome.stdout) as any[];
    if (!rows.length && (outcome.timedOut || outcome.exitCode !== 0)) return failedCli("katana_crawl", "katana", outcome);
    const seen = new Set<string>();
    const urls: Array<{ url: string; method?: string; status?: number; source?: string }> = [];
    for (const j of rows) {
      const u = j.request?.endpoint ?? j.endpoint ?? j.url;
      if (typeof u !== "string" || !u || seen.has(u)) continue;
      seen.add(u);
      urls.push({ url: u, method: j.request?.method, status: j.response?.status_code, source: j.source ?? j.tag });
    }
    const max = args.max_urls ?? 1000;
    const slice = urls.slice(0, max);
    return jsonResult({ tool: "katana", startUrl: args.url, count: slice.length, total: urls.length, jsFiles: dedupeStrings(urls.map((u) => u.url).filter((u) => /\.m?js(\?|$)/i.test(u))).slice(0, 200), urls: slice, truncated: urls.length > max, durationMs: outcome.durationMs });
  },
});

/* ------------------------------------------------------------------ */
/* ffuf_scan                                                           */
/* ------------------------------------------------------------------ */

export const ffufScan = defineTool({
  name: "ffuf_scan",
  description:
    "Fuzzing de diretórios/arquivos/parâmetros com ffuf: {tool:'ffuf', url, wordlist, count, results:[{url,input,status,length,words,lines,redirect,contentType}], truncated, durationMs}. A URL deve conter FUZZ (se não tiver, é anexado /FUZZ). Aceita wordlist preset (common, raft-small, directory-small, …) ou caminho no workspace.",
  shape: {
    url: z.string().min(1).max(2000).describe("URL com FUZZ (ex.: https://alvo/FUZZ); sem FUZZ vira https://alvo/FUZZ"),
    wordlist: z.string().max(400).optional().describe(`Preset (${WORDLIST_NAMES.join(", ")}) ou arquivo no workspace (default common)`),
    method: z.enum(["GET", "POST", "PUT", "PATCH"]).optional().describe("Método HTTP (default GET)"),
    headers: z.record(z.string(), z.string()).optional().describe("Headers extras (-H 'K: V')"),
    data: z.string().max(4000).optional().describe("Corpo da requisição (-d)"),
    extensions: z.array(z.string().min(1).max(10)).max(20).optional().describe("Extensões extras (-e php,html,js,json,bak…)"),
    match_codes: z.string().max(100).optional().describe("Status a casar (-mc; default 200,204,301,302,307,401,403,405,500)"),
    filter_codes: z.string().max(100).optional().describe("Status a filtrar (-fc)"),
    filter_size: z.string().max(100).optional().describe("Tamanhos a filtrar (-fs)"),
    threads: z.number().int().positive().max(200).optional().describe("Threads (-t, default 40)"),
    rate: z.number().int().positive().max(1000).optional().describe("Requisições/s (-rate, default 50)"),
    max_results: z.number().int().positive().max(5000).optional().describe("Máximo de resultados retornados (default 300)"),
    timeout_ms: z.number().int().positive().max(1_800_000).optional().describe("Timeout do processo em ms (default 180000)"),
  },
  run: async (args) => {
    const sc = scopeErr(args.url);
    if (sc) return sc;
    const bin = whichCli("ffuf");
    if (!bin) return missingCli("ffuf");
    const wl = resolveWordlist(args.wordlist);
    if ("error" in wl) return errorResult(wl.error);
    const dir = tmpDir("ffuf");
    const outFile = path.join(dir, "ffuf.json");
    try {
      const url = args.url.includes("FUZZ") ? args.url : `${args.url.replace(/\/$/, "")}/FUZZ`;
      const parts = [shQuote(bin), "-u", shQuote(url), "-w", shQuote(wl.path), "-o", shQuote(outFile), "-of", "json", "-s", "-t", String(args.threads ?? 40), "-rate", String(args.rate ?? 50), "-timeout", "10", "-mc", shQuote(args.match_codes ?? "200,204,301,302,307,401,403,405,500")];
      if (args.method) parts.push("-X", args.method);
      if (args.data !== undefined) parts.push("-d", shQuote(args.data));
      if (args.extensions?.length) parts.push("-e", shQuote(args.extensions.map((e) => `.${e.replace(/^\./, "")}`).join(",")));
      if (args.filter_codes) parts.push("-fc", shQuote(args.filter_codes));
      if (args.filter_size) parts.push("-fs", shQuote(args.filter_size));
      for (const [k, v] of Object.entries(args.headers ?? {})) parts.push("-H", shQuote(`${k}: ${v}`));
      const outcome = await runCommand(parts.join(" "), { timeoutMs: args.timeout_ms ?? 90_000, maxBytes: 4 * 1024 * 1024 });
      const parsed = parseJsonSafe(readTextFile(outFile, 16 * 1024 * 1024)) as any;
      if (!parsed) {
        if (outcome.timedOut || outcome.exitCode !== 0) return failedCli("ffuf_scan", "ffuf", outcome);
        return errorResult("ffuf não gerou saída JSON", { tool: "ffuf" });
      }
      const rows: any[] = Array.isArray(parsed.results) ? parsed.results : [];
      const max = args.max_results ?? 300;
      const results = rows.slice(0, max).map((r) => ({
        url: r.url,
        input: r.input ? Object.fromEntries(Object.entries(r.input)) : undefined,
        status: r.status,
        length: r.length,
        words: r.words,
        lines: r.lines,
        redirect: r.redirectlocation || undefined,
        contentType: r["content-type"] || undefined,
        durationMs: r.duration,
      }));
      return jsonResult({ tool: "ffuf", url, wordlist: wl.label, count: results.length, total: rows.length, results, truncated: rows.length > max, durationMs: outcome.durationMs });
    } finally {
      rmSafe(dir);
    }
  },
});

/* ------------------------------------------------------------------ */
/* feroxbuster_scan                                                    */
/* ------------------------------------------------------------------ */

export const feroxbusterScan = defineTool({
  name: "feroxbuster_scan",
  description:
    "Descoberta recursiva de conteúdo com feroxbuster: {tool:'feroxbuster', url, count, results:[{url,status,length,lines,words,method,wildcard}], truncated, durationMs}. Bom para recursão em diretórios e extensões (php,html,js,json,bak).",
  shape: {
    url: z.string().min(1).max(2000).describe("URL alvo (http(s)://…)"),
    wordlist: z.string().max(400).optional().describe(`Preset (${WORDLIST_NAMES.join(", ")}) ou arquivo no workspace (default common)`),
    extensions: z.array(z.string().min(1).max(10)).max(20).optional().describe("Extensões (ex.: ['php','js','json','bak'])"),
    depth: z.number().int().min(1).max(6).optional().describe("Profundidade de recursão (default 2)"),
    threads: z.number().int().positive().max(200).optional().describe("Threads (default 30)"),
    rate_limit: z.number().int().positive().max(1000).optional().describe("Req/s (--rate-limit, default 50)"),
    max_results: z.number().int().positive().max(5000).optional().describe("Máximo de resultados retornados (default 300)"),
    timeout_ms: z.number().int().positive().max(1_800_000).optional().describe("Timeout do processo em ms (default 180000)"),
  },
  run: async (args) => {
    const sc = scopeErr(args.url);
    if (sc) return sc;
    const bin = whichCli("feroxbuster");
    if (!bin) return missingCli("feroxbuster");
    const wl = resolveWordlist(args.wordlist);
    if ("error" in wl) return errorResult(wl.error);
    const parts = [shQuote(bin), "-u", shQuote(args.url), "-w", shQuote(wl.path), "--json", "--silent", "-d", String(clampInt(args.depth ?? 2, 1, 6)), "-t", String(args.threads ?? 30), "--rate-limit", String(args.rate_limit ?? 50), "-T", "10"];
    if (args.extensions?.length) parts.push("-x", shQuote(args.extensions.map((e) => e.replace(/^\./, "")).join(",")));
    const outcome = await runCommand(parts.join(" "), { timeoutMs: args.timeout_ms ?? 90_000, maxBytes: 12 * 1024 * 1024 });
    const rows = parseJsonLines(outcome.stdout) as any[];
    if (!rows.length && (outcome.timedOut || outcome.exitCode !== 0)) return failedCli("feroxbuster_scan", "feroxbuster", outcome);
    const seen = new Set<string>();
    const results: any[] = [];
    for (const j of rows) {
      if (j.type !== "response" || typeof j.url !== "string" || seen.has(j.url)) continue;
      seen.add(j.url);
      results.push({ url: j.url, status: j.status, length: j.content_length, lines: j.line_count, words: j.word_count, method: j.method, wildcard: j.wildcard });
    }
    const max = args.max_results ?? 300;
    return jsonResult({ tool: "feroxbuster", url: args.url, wordlist: wl.label, count: Math.min(results.length, max), total: results.length, results: results.slice(0, max), truncated: results.length > max, durationMs: outcome.durationMs });
  },
});

/* ------------------------------------------------------------------ */
/* naabu_scan                                                          */
/* ------------------------------------------------------------------ */

export const naabuScan = defineTool({
  name: "naabu_scan",
  description:
    "Varredura de portas TCP rápida com naabu: {tool:'naabu', host, count, ports:[{host,ip,port}], durationMs}. Use ports (ex.: '80,443,8000-8100') ou top_ports ('100'|'1000'|'full'; default 100). Respeite o escopo autorizado.",
  shape: {
    host: z.string().min(1).max(253).describe("Host/IP/domínio alvo"),
    ports: z.string().max(200).optional().describe("Portas (ex.: '80,443' ou '8000-8100')"),
    top_ports: z.enum(["100", "1000", "full"]).optional().describe("Top portas (default 100; ignorado se ports for informado)"),
    rate: z.number().int().positive().max(100_000).optional().describe("Pacotes/s (default 1000)"),
    timeout_ms: z.number().int().positive().max(1_800_000).optional().describe("Timeout do processo em ms (default 180000)"),
  },
  run: async (args) => {
    const sc = scopeErr(args.host);
    if (sc) return sc;
    const bin = whichCli("naabu");
    if (!bin) return missingCli("naabu");
    const parts = [shQuote(bin), "-host", shQuote(args.host), "-json", "-silent", "-nc", "-rate", String(args.rate ?? 1000), "-timeout", "1500", "-duc"];
    if (args.ports) parts.push("-p", shQuote(args.ports));
    else parts.push("-top-ports", args.top_ports ?? "100");
    const outcome = await runCommand(parts.join(" "), { timeoutMs: args.timeout_ms ?? 90_000, maxBytes: 8 * 1024 * 1024 });
    const rows = parseJsonLines(outcome.stdout) as any[];
    if (!rows.length && (outcome.timedOut || outcome.exitCode !== 0)) return failedCli("naabu_scan", "naabu", outcome);
    const seen = new Set<string>();
    const ports: Array<{ host?: string; ip?: string; port?: number }> = [];
    for (const j of rows) {
      const key = `${j.host ?? args.host}:${j.port}`;
      if (j.port === undefined || seen.has(key)) continue;
      seen.add(key);
      ports.push({ host: j.host, ip: j.ip, port: j.port });
    }
    return jsonResult({ tool: "naabu", host: args.host, count: ports.length, ports, durationMs: outcome.durationMs });
  },
});

/* ------------------------------------------------------------------ */
/* dnsx_resolve                                                        */
/* ------------------------------------------------------------------ */

const DNSX_TYPES = ["a", "aaaa", "cname", "ns", "txt", "mx", "soa", "srv", "ptr", "caa", "any"] as const;

export const dnsxResolve = defineTool({
  name: "dnsx_resolve",
  description:
    "Resolve registros DNS em lote com dnsx (rápido, retry embutido): {tool:'dnsx', targets, records:[{host,a,aaaa,cname,mx,ns,txt,…}], count, errors, durationMs}. Aceita domínio(s) e tipos a/aaaa/cname/ns/txt/mx/soa/srv/ptr/caa/any. Use para validar subdomínios e achar registros esquecidos.",
  shape: {
    target: z.string().min(1).max(1000).describe("Domínio, subdomínio ou lista separada por vírgula/linha"),
    types: z.array(z.enum(DNSX_TYPES)).min(1).optional().describe("Tipos de registro (default ['a','aaaa','cname','mx','ns','txt'])"),
    resolvers: z.array(z.string().min(3).max(80)).max(10).optional().describe("Resolvers customizados (IP:porta)"),
    rate_limit: z.number().int().positive().max(5000).optional().describe("Consultas/s (default 100)"),
    timeout_ms: z.number().int().positive().max(600_000).optional().describe("Timeout do processo em ms (default 60000)"),
  },
  run: async (args) => {
    const targets = args.target.split(/[,\s]+/).map((s) => s.trim()).filter(Boolean).slice(0, 500);
    for (const t of targets.slice(0, 20)) {
      const sc = scopeErr(t);
      if (sc) return sc;
    }
    const bin = whichCli("dnsx");
    if (!bin) return missingCli("dnsx");
    const dir = tmpDir("dnsx");
    const listFile = path.join(dir, "targets.txt");
    try {
      fs.writeFileSync(listFile, targets.join("\n") + "\n");
      const types = args.types ?? ["a", "aaaa", "cname", "mx", "ns", "txt"];
      const parts = [shQuote(bin), "-l", shQuote(listFile), "-json", "-silent", "-nc", "-duc", "-rl", String(args.rate_limit ?? 100), "-t", "50"];
      for (const t of types) parts.push(`-${t === "any" ? "any" : t}`);
      for (const r of args.resolvers ?? []) parts.push("-r", shQuote(r));
      const outcome = await runCommand(parts.join(" "), { timeoutMs: args.timeout_ms ?? 30_000, maxBytes: 8 * 1024 * 1024 });
      const rows = parseJsonLines(outcome.stdout) as any[];
      if (!rows.length && (outcome.timedOut || outcome.exitCode !== 0)) return failedCli("dnsx_resolve", "dnsx", outcome);
      const records = rows.slice(0, 1000).map((j) => {
        const out: Record<string, unknown> = { host: j.host ?? j.input };
        for (const k of ["a", "aaaa", "cname", "mx", "ns", "txt", "soa", "srv", "ptr", "caa"]) if (j[k] !== undefined) out[k] = j[k];
        if (j.status_code !== undefined) out.status_code = j.status_code;
        return out;
      });
      return jsonResult({ tool: "dnsx", targets: targets.length, count: records.length, records, truncated: rows.length > 1000, durationMs: outcome.durationMs });
    } finally {
      rmSafe(dir);
    }
  },
});

/* ------------------------------------------------------------------ */
/* tls_scan                                                            */
/* ------------------------------------------------------------------ */

export const tlsScan = defineTool({
  name: "tls_scan",
  description:
    "Coleta dados de TLS/certificado com tlsx (fallback nativo node:tls): {tool, host, port, records:[{host,ip,port,tls_version,cipher,subject_cn,subject_an,issuer_cn,issuer_org,not_before,not_after,expired,self_signed,mismatched,untrusted,fingerprint_sha256}]}. Útil para SANs, expiração e misconfigurações.",
  shape: {
    host: z.string().min(1).max(253).describe("Host/IP alvo"),
    port: z.number().int().min(1).max(65535).optional().describe("Porta TLS (default 443)"),
    timeout_ms: z.number().int().positive().max(120_000).optional().describe("Timeout em ms (default 20000)"),
  },
  run: async (args) => {
    const sc = scopeErr(args.host);
    if (sc) return sc;
    const port = args.port ?? 443;
    const timeoutMs = args.timeout_ms ?? 20_000;
    const bin = whichCli("tlsx");
    if (bin) {
      const parts = [shQuote(bin), "-u", shQuote(args.host), "-p", String(port), "-json", "-silent", "-nc", "-duc", "-san", "-cn", "-so", "-tv", "-cipher", "-hash", "sha256", "-ex", "-ss", "-mm", "-un"];
      const outcome = await runCommand(parts.join(" "), { timeoutMs, maxBytes: 4 * 1024 * 1024 });
      const rows = parseJsonLines(outcome.stdout) as any[];
      if (rows.length) {
        const records = rows.slice(0, 20).map((j) => ({
          host: j.host ?? args.host,
          ip: j.ip,
          port: j.port ?? port,
          tls_version: j.tls_version,
          cipher: j.cipher,
          subject_cn: j.subject_cn,
          subject_an: j.subject_an,
          subject_org: j.subject_org,
          issuer_cn: j.issuer_cn,
          issuer_org: j.issuer_org,
          not_before: j.not_before,
          not_after: j.not_after,
          expired: j.expired,
          self_signed: j.self_signed,
          mismatched: j.mismatched,
          untrusted: j.untrusted,
          fingerprint_sha256: j.fingerprint_hash?.sha256 ?? j.fingerprint_hash,
          probe_status: j.probe_status,
        }));
        return jsonResult({ tool: "tlsx", host: args.host, port, count: records.length, records, durationMs: outcome.durationMs });
      }
      // Sem saída JSON: se o processo falhou de verdade e não foi só "sem TLS", tenta o fallback nativo.
      if (outcome.timedOut) return failedCli("tls_scan", "tlsx", outcome);
    }
    // Fallback nativo node:tls
    const tls = await import("node:tls");
    return await new Promise((resolve) => {
      let done = false;
      const socket = tls.connect({ host: args.host, port, servername: /^[\d.:]+$/.test(args.host) ? undefined : args.host, timeout: timeoutMs, rejectUnauthorized: false }, () => {
        if (done) return;
        done = true;
        const cert = socket.getPeerCertificate();
        const cipher = socket.getCipher();
        const record = {
          host: args.host,
          port,
          tls_version: socket.getProtocol(),
          cipher: cipher?.name,
          subject_cn: cert?.subject?.CN,
          subject_an: cert?.subjectaltname ? String(cert.subjectaltname).split(/,\s*/) : undefined,
          subject_org: cert?.subject?.O,
          issuer_cn: cert?.issuer?.CN,
          issuer_org: cert?.issuer?.O,
          not_before: cert?.valid_from,
          not_after: cert?.valid_to,
          fingerprint_sha256: cert?.fingerprint256?.replace(/:/g, "").toLowerCase(),
          authorized: socket.authorized,
          authorizationError: socket.authorizationError ? String(socket.authorizationError) : undefined,
        };
        socket.end();
        resolve(jsonResult({ tool: "node:tls", host: args.host, port, count: 1, records: [record] }));
      });
      socket.on("timeout", () => {
        if (done) return;
        done = true;
        socket.destroy();
        resolve(errorResult(`tls_scan: timeout de ${timeoutMs}ms conectando em ${args.host}:${port}`));
      });
      socket.on("error", (err) => {
        if (done) return;
        done = true;
        resolve(errorResult(`tls_scan falhou em ${args.host}:${port}: ${err.message}`));
      });
    });
  },
});

/* ------------------------------------------------------------------ */
/* dalfox_scan                                                         */
/* ------------------------------------------------------------------ */

export const dalfoxScan = defineTool({
  name: "dalfox_scan",
  description:
    "Scanner de XSS com dalfox: analisa parâmetros/URL e retorna {tool:'dalfox', url, count, findings:[...], raw?}. Use blind (URL de callback, ex.: Interactsh) para XSS cego, data/cookie/headers para requisições autenticadas e skip_bav para ir direto aos payloads.",
  shape: {
    url: z.string().min(1).max(2000).describe("URL alvo (com query string para testar parâmetros)"),
    method: z.enum(["GET", "POST"]).optional().describe("Método (POST exige data)"),
    data: z.string().max(4000).optional().describe("Corpo da requisição (-d)"),
    cookie: z.string().max(2000).optional().describe("Cookie (-C)"),
    headers: z.record(z.string(), z.string()).optional().describe("Headers extras (-H 'K: V')"),
    blind: z.string().url().optional().describe("URL de callback para blind XSS (-b)"),
    worker: z.number().int().positive().max(100).optional().describe("Workers (-w, default 20)"),
    delay: z.number().int().min(0).max(10_000).optional().describe("Delay entre requisições em ms (--delay)"),
    skip_bav: z.boolean().optional().describe("Pular análise BAV (--skip-bav, mais rápido)"),
    timeout_s: z.number().int().positive().max(60).optional().describe("Timeout por requisição em s (--timeout, default 10)"),
    max_results: z.number().int().positive().max(1000).optional().describe("Máximo de achados retornados (default 100)"),
    timeout_ms: z.number().int().positive().max(1_800_000).optional().describe("Timeout do processo em ms (default 180000)"),
  },
  run: async (args) => {
    const sc = scopeErr(args.url);
    if (sc) return sc;
    const bin = whichCli("dalfox");
    if (!bin) return missingCli("dalfox");
    const parts = [shQuote(bin), "url", shQuote(args.url), "--format", "json", "--no-color", "--timeout", String(args.timeout_s ?? 10), "-w", String(args.worker ?? 20)];
    if (args.method) parts.push("-X", args.method);
    if (args.data) parts.push("-d", shQuote(args.data));
    if (args.cookie) parts.push("-C", shQuote(args.cookie));
    if (args.blind) parts.push("-b", shQuote(args.blind));
    if (args.delay !== undefined) parts.push("--delay", String(args.delay));
    if (args.skip_bav) parts.push("--skip-bav");
    for (const [k, v] of Object.entries(args.headers ?? {})) parts.push("-H", shQuote(`${k}: ${v}`));
    // dalfox v2.13 imprime o JSON inteiro no stdout (banner/logs vão para stderr); -o não é confiável no subcomando `url`.
    const outcome = await runCommand(parts.join(" "), { timeoutMs: args.timeout_ms ?? 90_000, maxBytes: 4 * 1024 * 1024 });
    const stdout = outcome.stdout.trim();
    let rows: any[] = [];
    const parsed = parseJsonSafe(stdout);
    if (Array.isArray(parsed)) rows = parsed.filter((x) => x && typeof x === "object" && Object.keys(x).length > 0);
    else rows = (parseJsonLines(stdout) as any[]).filter((x) => x && typeof x === "object" && Object.keys(x).length > 0);
    if (!rows.length && outcome.timedOut) return failedCli("dalfox_scan", "dalfox", outcome);
    const max = args.max_results ?? 100;
    const findings = rows.slice(0, max).map((j) => ({
      type: j.type ?? j.Type,
      method: j.method ?? j.Method,
      url: j.data ?? j.Data ?? j.url ?? j.URL,
      param: j.param ?? j.Parameter ?? j.parameter,
      payload: j.payload ?? j.Payload ?? j.poc ?? j.PoC,
      proof: j.evidence ?? j.Evidence ?? j.proof ?? j.Proof,
      cwe: j.cwe,
      severity: j.severity ?? j.Severity,
      message: j.message_str,
    }));
    return jsonResult({ tool: "dalfox", url: args.url, count: findings.length, findings: findings.length ? findings : undefined, truncated: rows.length > max, rawSample: findings.length || !stdout ? undefined : clip(stdout, 2000), durationMs: outcome.durationMs });
  },
});

/* ------------------------------------------------------------------ */
/* x8_scan                                                             */
/* ------------------------------------------------------------------ */

export const x8Scan = defineTool({
  name: "x8_scan",
  description:
    "Descoberta de parâmetros ocultos (query/body/headers) com x8: {tool:'x8', url, count, parameters:[...], raw?}. Use method POST + body/JSON para APIs, headers:true para header discovery e wordlist customizada para focar em parâmetros específicos.",
  shape: {
    url: z.string().min(1).max(2000).describe("URL alvo"),
    method: z.enum(["GET", "POST"]).optional().describe("Método (default GET; para JSON use POST + body)"),
    body: z.string().max(4000).optional().describe("Template do corpo (ex.: '{\"x\":%s}')"),
    headers: z.record(z.string(), z.string()).optional().describe("Headers extras (-H 'K: V')"),
    headers_mode: z.boolean().optional().describe("Descobrir headers em vez de parâmetros (--headers)"),
    wordlist: z.string().max(400).optional().describe(`Preset (${WORDLIST_NAMES.join(", ")}) ou arquivo no workspace`),
    concurrency: z.number().int().positive().max(50).optional().describe("Requisições concorrentes por URL (-c, default 1)"),
    delay_ms: z.number().int().min(0).max(10_000).optional().describe("Delay entre requisições em ms (-d)"),
    timeout_s: z.number().int().positive().max(60).optional().describe("Timeout por requisição em s (--timeout, default 15)"),
    timeout_ms: z.number().int().positive().max(1_800_000).optional().describe("Timeout do processo em ms (default 180000)"),
  },
  run: async (args) => {
    const sc = scopeErr(args.url);
    if (sc) return sc;
    const bin = whichCli("x8");
    if (!bin) return missingCli("x8");
    const dir = tmpDir("x8");
    const outFile = path.join(dir, "x8.json");
    try {
      const parts = [shQuote(bin), "-u", shQuote(args.url), "-o", shQuote(outFile), "-O", "json", "--disable-colors", "--disable-progress-bar", "--timeout", String(args.timeout_s ?? 15), "-c", String(args.concurrency ?? 1), "-v", "0"];
      if (args.method) parts.push("-X", args.method);
      if (args.body) parts.push("--body", shQuote(args.body));
      if (args.headers_mode) parts.push("--headers");
      if (args.delay_ms !== undefined) parts.push("-d", String(args.delay_ms));
      if (args.wordlist) {
        const wl = resolveWordlist(args.wordlist);
        if ("error" in wl) return errorResult(wl.error);
        parts.push("-w", shQuote(wl.path));
      }
      for (const [k, v] of Object.entries(args.headers ?? {})) parts.push("-H", shQuote(`${k}: ${v}`));
      const outcome = await runCommand(parts.join(" "), { timeoutMs: args.timeout_ms ?? 90_000, maxBytes: 4 * 1024 * 1024 });
      const raw = readTextFile(outFile, 4 * 1024 * 1024);
      const parsed = parseJsonSafe(raw);
      // Formato x8 v4: [{method,url,status,size,found_params:[{name,value,diffs,status,size,reason_kind}],injection_place}]
      const entries: any[] = Array.isArray(parsed) ? parsed : parsed && typeof parsed === "object" ? [parsed] : [];
      const parameters: Array<{ url?: string; method?: string; parameter: string; value?: unknown; reason?: string; status?: number; size?: number; injections?: unknown[] }> = [];
      for (const e of entries) {
        if (!e || typeof e !== "object") continue;
        const found = Array.isArray(e.found_params) ? e.found_params : [];
        for (const p of found) {
          if (typeof p === "string") parameters.push({ url: e.url, method: e.method, parameter: p });
          else if (p && typeof p === "object") parameters.push({ url: e.url, method: e.method, parameter: String(p.name ?? p.param ?? ""), value: p.value, reason: p.reason_kind, status: p.status, size: p.size, ...(Array.isArray(p.injections) ? { injections: p.injections } : {}) });
        }
      }
      return jsonResult({ tool: "x8", url: args.url, count: parameters.length, parameters: parameters.slice(0, 500), entries: entries.length, raw: parameters.length ? undefined : clip(raw || outcome.stdout, 2000), durationMs: outcome.durationMs });
    } finally {
      rmSafe(dir);
    }
  },
});

/* ------------------------------------------------------------------ */
/* arjun_scan                                                          */
/* ------------------------------------------------------------------ */

export const arjunScan = defineTool({
  name: "arjun_scan",
  description:
    "Descoberta de parâmetros HTTP com arjun: {tool:'arjun', url, count, parameters:[...], raw?}. Métodos GET/POST/JSON/XML; bom para achar parâmetros escondidos (debug, admin, redirect, etc.) antes de testar XSS/SQLi/SSRF.",
  shape: {
    url: z.string().min(1).max(2000).describe("URL alvo"),
    method: z.enum(["GET", "POST", "JSON", "XML"]).optional().describe("Método (-m, default GET)"),
    headers: z.record(z.string(), z.string()).optional().describe("Headers extras (--headers 'K: V' por linha)"),
    wordlist: z.string().max(400).optional().describe(`Preset (${WORDLIST_NAMES.join(", ")}) ou arquivo no workspace`),
    threads: z.number().int().positive().max(50).optional().describe("Threads (-t, default 5)"),
    rate_limit: z.number().int().positive().max(500).optional().describe("Requisições/s (--rate-limit)"),
    timeout_ms: z.number().int().positive().max(1_800_000).optional().describe("Timeout do processo em ms (default 180000)"),
  },
  run: async (args) => {
    const sc = scopeErr(args.url);
    if (sc) return sc;
    const bin = whichCli("arjun");
    if (!bin) return missingCli("arjun");
    const dir = tmpDir("arjun");
    const outFile = path.join(dir, "arjun.json");
    try {
      const parts = [shQuote(bin), "-u", shQuote(args.url), "-oJ", shQuote(outFile), "-t", String(args.threads ?? 5)];
      if (args.method) parts.push("-m", args.method);
      if (args.rate_limit) parts.push("--rate-limit", String(args.rate_limit));
      if (args.wordlist) {
        const wl = resolveWordlist(args.wordlist);
        if ("error" in wl) return errorResult(wl.error);
        parts.push("-w", shQuote(wl.path));
      }
      const headersText = Object.entries(args.headers ?? {}).map(([k, v]) => `${k}: ${v}`).join("\n");
      if (headersText) parts.push("--headers", shQuote(headersText));
      const outcome = await runCommand(parts.join(" "), { timeoutMs: args.timeout_ms ?? 90_000, maxBytes: 4 * 1024 * 1024 });
      const raw = readTextFile(outFile, 4 * 1024 * 1024);
      const parsed = parseJsonSafe(raw) as any;
      // Formato arjun: {"<url>": {"method":"GET","params":["admin","debug"],...}} ou lista de parâmetros.
      let parameters: unknown[] = [];
      if (parsed && typeof parsed === "object") {
        if (Array.isArray(parsed)) parameters = parsed;
        else {
          for (const [urlKey, val] of Object.entries(parsed)) {
            if (Array.isArray(val)) parameters.push({ url: urlKey, parameters: val });
            else if (val && typeof val === "object") {
              const ps = (val as any).params ?? (val as any).parameters ?? Object.keys(val);
              if (Array.isArray(ps)) parameters.push({ url: urlKey, method: (val as any).method, parameters: ps });
            }
          }
        }
      }
      return jsonResult({ tool: "arjun", url: args.url, method: args.method ?? "GET", count: parameters.length, parameters: parameters.slice(0, 500), raw: parameters.length ? undefined : clip(raw || outcome.stdout, 4000), durationMs: outcome.durationMs });
    } finally {
      rmSafe(dir);
    }
  },
});

/* ------------------------------------------------------------------ */
/* gau_urls                                                            */
/* ------------------------------------------------------------------ */

export const gauUrls = defineTool({
  name: "gau_urls",
  description:
    "Coleta URLs históricas de um domínio com gau (Wayback, Common Crawl, OTX, URLScan) e devolve {tool:'gau', target, count, total, urls, truncated, durationMs}. Use com recon_urls para juntar várias fontes e filtrar por parâmetros/JS.",
  shape: {
    target: z.string().min(3).max(253).describe("Domínio ou URL alvo (ex.: example.com)"),
    providers: z.array(z.enum(["wayback", "commoncrawl", "otx", "urlscan"])).min(1).optional().describe("Provedores (default wayback,commoncrawl,otx,urlscan)"),
    max_urls: z.number().int().positive().max(50_000).optional().describe("Máximo de URLs retornadas (default 2000)"),
    timeout_ms: z.number().int().positive().max(600_000).optional().describe("Timeout do processo em ms (default 90000)"),
  },
  run: async (args) => {
    const sc = scopeErr(args.target);
    if (sc) return sc;
    const bin = whichCli("gau");
    if (!bin) return missingCli("gau");
    const parts = [shQuote(bin), "--threads", "2", "--timeout", "30", "--subs"];
    if (args.providers?.length) parts.push("--providers", shQuote(args.providers.join(",")));
    parts.push(shQuote(args.target));
    const outcome = await runCommand(parts.join(" "), { timeoutMs: args.timeout_ms ?? 45_000, maxBytes: 12 * 1024 * 1024 });
    if (outcome.timedOut && !outcome.stdout.trim()) return failedCli("gau_urls", "gau", outcome);
    const urls = dedupeStrings(outcome.stdout.split(/\r?\n/).map((l) => l.trim()).filter((l) => /^https?:\/\//i.test(l)));
    const max = args.max_urls ?? 2000;
    return jsonResult({ tool: "gau", target: args.target, count: Math.min(urls.length, max), total: urls.length, urls: urls.slice(0, max), truncated: urls.length > max, durationMs: outcome.durationMs });
  },
});

/* ------------------------------------------------------------------ */
/* hakrawler_crawl                                                     */
/* ------------------------------------------------------------------ */

export const hakrawlerCrawl = defineTool({
  name: "hakrawler_crawl",
  description:
    "Crawler rápido com hakrawler: retorna URLs, formulários e scripts encontrados numa página: {tool:'hakrawler', url, count, urls:[{url,source?}], jsFiles, truncated, durationMs}. Use subs:true para incluir subdomínios e unique:false para ver a origem.",
  shape: {
    url: z.string().min(1).max(2000).describe("URL inicial"),
    depth: z.number().int().min(1).max(5).optional().describe("Profundidade (default 2)"),
    subs: z.boolean().optional().describe("Incluir subdomínios (-subs)"),
    unique: z.boolean().optional().describe("Só URLs únicas (-u, default true)"),
    insecure: z.boolean().optional().describe("Ignorar erros de TLS (-insecure)"),
    max_urls: z.number().int().positive().max(5000).optional().describe("Máximo de URLs retornadas (default 500)"),
    timeout_ms: z.number().int().positive().max(600_000).optional().describe("Timeout em ms (default 90000)"),
  },
  run: async (args) => {
    const sc = scopeErr(args.url);
    if (sc) return sc;
    const bin = whichCli("hakrawler");
    if (!bin) return missingCli("hakrawler");
    const parts = ["printf '%s'", shQuote(args.url), "|", shQuote(bin), "-d", String(clampInt(args.depth ?? 2, 1, 5)), "-json", "-t", "8", "-timeout", "10"];
    if (args.subs) parts.push("-subs");
    if (args.unique !== false) parts.push("-u");
    if (args.insecure) parts.push("-insecure");
    const outcome = await runCommand(parts.join(" "), { timeoutMs: args.timeout_ms ?? 45_000, maxBytes: 8 * 1024 * 1024 });
    const rows = parseJsonLines(outcome.stdout) as any[];
    if (!rows.length && (outcome.timedOut || outcome.exitCode !== 0)) return failedCli("hakrawler_crawl", "hakrawler", outcome);
    const seen = new Set<string>();
    const urls: Array<{ url: string; source?: string }> = [];
    for (const j of rows) {
      const u = typeof j.URL === "string" ? j.URL : typeof j.url === "string" ? j.url : typeof j === "string" ? j : "";
      if (!u || seen.has(u)) continue;
      seen.add(u);
      urls.push({ url: u, source: j.Source ?? j.source ?? j.tag });
    }
    const max = args.max_urls ?? 500;
    return jsonResult({ tool: "hakrawler", url: args.url, count: Math.min(urls.length, max), total: urls.length, urls: urls.slice(0, max), jsFiles: dedupeStrings(urls.map((u) => u.url).filter((u) => /\.m?js(\?|$)/i.test(u))).slice(0, 200), truncated: urls.length > max, durationMs: outcome.durationMs });
  },
});

/* ------------------------------------------------------------------ */
/* subjs_extract                                                       */
/* ------------------------------------------------------------------ */

export const subjsExtract = defineTool({
  name: "subjs_extract",
  description:
    "Extrai URLs de arquivos JavaScript de uma página com subjs: {tool:'subjs', url, count, jsFiles:[...], durationMs}. Ideal para achar endpoints de API embutidos no frontend; depois passe cada JS para http_request/regex_scan ou katana com js_crawl.",
  shape: {
    url: z.string().min(1).max(2000).describe("URL da página (http(s)://…)"),
    timeout_s: z.number().int().positive().max(60).optional().describe("Timeout por requisição em s (-t, default 15)"),
    max_urls: z.number().int().positive().max(5000).optional().describe("Máximo de URLs retornadas (default 500)"),
    timeout_ms: z.number().int().positive().max(600_000).optional().describe("Timeout do processo em ms (default 90000)"),
  },
  run: async (args) => {
    const sc = scopeErr(args.url);
    if (sc) return sc;
    const bin = whichCli("subjs");
    if (bin) {
      const dir = tmpDir("subjs");
      const inFile = path.join(dir, "urls.txt");
      try {
        fs.writeFileSync(inFile, args.url + "\n");
        const outcome = await runCommand(`${shQuote(bin)} -i ${shQuote(inFile)} -c 5 -t ${args.timeout_s ?? 15}`, { timeoutMs: args.timeout_ms ?? 45_000, maxBytes: 4 * 1024 * 1024 });
        const files = dedupeStrings(outcome.stdout.split(/\r?\n/).map((l) => l.trim()).filter((l) => /^https?:\/\//i.test(l)));
        const max = args.max_urls ?? 500;
        return jsonResult({ tool: "subjs", url: args.url, count: Math.min(files.length, max), total: files.length, jsFiles: files.slice(0, max), truncated: files.length > max, durationMs: outcome.durationMs });
      } finally {
        rmSafe(dir);
      }
    }
    // Fallback: baixa o HTML e extrai <script src>.
    try {
      const res = await fetch(args.url, { headers: { "user-agent": "Mozilla/5.0 (hunter-mcp)" }, signal: AbortSignal.timeout(15_000) });
      const html = await res.text();
      const base = new URL(args.url);
      const found = dedupeStrings([...html.matchAll(/<script[^>]+src=["']([^"']+)["']/gi)].map((m) => {
        try {
          return new URL(m[1], base).toString();
        } catch {
          return "";
        }
      }).filter(Boolean));
      return jsonResult({ tool: "html-regex", url: args.url, count: found.length, total: found.length, jsFiles: found.slice(0, args.max_urls ?? 500), truncated: found.length > (args.max_urls ?? 500) });
    } catch (err) {
      return errorResult(`subjs_extract falhou: ${err instanceof Error ? err.message : String(err)}`);
    }
  },
});

/* ------------------------------------------------------------------ */
/* trufflehog_scan / secret_scan                                       */
/* ------------------------------------------------------------------ */

const SECRET_PATTERNS: Array<{ name: string; re: RegExp }> = [
  { name: "aws-access-key-id", re: /\b(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}\b/g },
  { name: "github-token", re: /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{30,})\b/g },
  { name: "slack-token", re: /\bxox[abprs]-[A-Za-z0-9-]{10,}\b/g },
  { name: "google-api-key", re: /\bAIza[0-9A-Za-z\-_]{35}\b/g },
  { name: "stripe-secret", re: /\bsk_(?:live|test)_[0-9A-Za-z]{16,}\b/g },
  { name: "private-key-block", re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/g },
  { name: "jwt", re: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g },
  { name: "generic-secret-assignment", re: /\b(?:api[_-]?key|secret|token|passwd|password|access[_-]?token)\b\s*[:=]\s*["']([^"'\s]{8,})["']/gi },
  { name: "bearer-token", re: /\bBearer\s+([A-Za-z0-9._~+/=-]{20,})/g },
];
const maskSecret = (s: string): string => (s.length <= 10 ? "***" : `${s.slice(0, 4)}…${s.slice(-3)} (${s.length} chars)`);

export const secretScan = defineTool({
  name: "secret_scan",
  description:
    "Escaneia texto, arquivo(s) do workspace ou URL em busca de segredos (chaves AWS/GitHub/Google/Stripe, tokens Slack/Bearer, JWT, chave privada, atribuições api_key=…). Retorna {count, matches:[{pattern, where, line?, value(mascarado)}]} — valores são mascarados. Para repositórios/histórico git use trufflehog_scan.",
  shape: {
    text: z.string().max(2_000_000).optional().describe("Texto a escanear (ex.: conteúdo de um JS baixado com http_request)"),
    path: z.string().max(400).optional().describe("Arquivo ou pasta dentro do workspace para escanear"),
    url: z.string().url().optional().describe("URL para baixar (até 2 MB) e escanear"),
    max_matches: z.number().int().positive().max(500).optional().describe("Máximo de achados (default 100)"),
    timeout_ms: z.number().int().positive().max(120_000).optional().describe("Timeout do download (default 15000)"),
  },
  run: async (args) => {
    if (!args.text && !args.path && !args.url) return errorResult("secret_scan: informe text, path ou url");
    if (args.url) {
      const sc = scopeErr(args.url);
      if (sc) return sc;
    }
    const sources: Array<{ where: string; content: string }> = [];
    if (args.text) sources.push({ where: "text", content: args.text });
    if (args.url) {
      try {
        const res = await fetch(args.url, { signal: AbortSignal.timeout(args.timeout_ms ?? 15_000), headers: { "user-agent": "Mozilla/5.0 (hunter-mcp)" } });
        const text = (await res.text()).slice(0, 2_000_000);
        sources.push({ where: args.url, content: text });
      } catch (err) {
        return errorResult(`secret_scan: falha ao baixar ${args.url}: ${err instanceof Error ? err.message : String(err)}`);
      }
    }
    if (args.path) {
      const res = resolveInsideWorkspace(args.path);
      if (!res.ok) return errorResult(`secret_scan: ${res.error}`);
      const files: string[] = [];
      const walk = (p: string) => {
        const st = fs.statSync(p);
        if (st.isDirectory()) {
          for (const e of fs.readdirSync(p, { withFileTypes: true })) {
            if (files.length >= 2000) return;
            if (e.name === "node_modules" || e.name === ".git") continue;
            walk(path.join(p, e.name));
          }
        } else if (st.isFile() && st.size <= 2_000_000) files.push(p);
      };
      walk(res.abs);
      for (const f of files) sources.push({ where: relToWorkspace(f), content: readTextFile(f, 2_000_000) });
    }
    const max = args.max_matches ?? 100;
    const matches: Array<{ pattern: string; where: string; line?: number; value: string }> = [];
    const seen = new Set<string>();
    let truncated = false;
    for (const src of sources) {
      const lines = src.content.split(/\r?\n/);
      for (const { name, re } of SECRET_PATTERNS) {
        re.lastIndex = 0;
        let m: RegExpExecArray | null;
        while ((m = re.exec(src.content))) {
          const raw = m[1] ?? m[0];
          const key = `${name}|${src.where}|${raw}`;
          if (!seen.has(key)) {
            seen.add(key);
            const line = src.content.slice(0, m.index).split("\n").length;
            matches.push({ pattern: name, where: src.where, line: lines.length > 1 ? line : undefined, value: maskSecret(raw) });
            if (matches.length >= max) {
              truncated = true;
              break;
            }
          }
          if (m.index === re.lastIndex) re.lastIndex += 1;
        }
        if (truncated) break;
      }
      if (truncated) break;
    }
    return jsonResult({ count: matches.length, matches, truncated, sourcesScanned: sources.length });
  },
});

export const trufflehogScan = defineTool({
  name: "trufflehog_scan",
  description:
    "Busca credenciais com trufflehog (verificação de segredos com validadores): {tool:'trufflehog', mode, target, count, findings:[{detector,verified,preview,file?,line?,commit?,link?}], truncated, durationMs}. mode='filesystem' escaneia pasta do workspace; mode='git' escaneia URL/repo git (inclui histórico). Segredos vêm mascarados.",
  shape: {
    mode: z.enum(["filesystem", "git"]).optional().describe("filesystem (default) ou git"),
    target: z.string().min(1).max(1000).optional().describe("Pasta no workspace (filesystem, default '.') ou URL git (git)"),
    include_unverified: z.boolean().optional().describe("Incluir achados não verificados (default true)"),
    concurrency: z.number().int().positive().max(32).optional().describe("Workers (--concurrency, default 4)"),
    max_results: z.number().int().positive().max(1000).optional().describe("Máximo de achados retornados (default 100)"),
    timeout_ms: z.number().int().positive().max(1_800_000).optional().describe("Timeout do processo em ms (default 240000)"),
  },
  run: async (args) => {
    const bin = whichCli("trufflehog");
    if (!bin) return missingCli("trufflehog");
    const mode = args.mode ?? "filesystem";
    let target = args.target ?? (mode === "filesystem" ? "." : "");
    if (mode === "filesystem") {
      const res = resolveInsideWorkspace(target);
      if (!res.ok) return errorResult(`trufflehog_scan: ${res.error}`);
      target = res.abs;
    } else {
      if (!target) return errorResult("trufflehog_scan: informe target (URL git ou caminho) no modo git");
      if (!/^(https?:\/\/|ssh:\/\/|git@|file:\/\/)/i.test(target)) {
        const res = resolveInsideWorkspace(target);
        if (!res.ok) return errorResult(`trufflehog_scan: alvo git inválido: ${target}`);
        target = res.abs;
      }
    }
    const results = args.include_unverified === false ? "verified,unknown" : "verified,unknown,unverified";
    const cmd =
      mode === "filesystem"
        ? `${shQuote(bin)} filesystem ${shQuote(target)} --json --no-update --results=${results} --concurrency=${args.concurrency ?? 4}`
        : `${shQuote(bin)} git ${shQuote(target)} --json --no-update --results=${results} --concurrency=${args.concurrency ?? 4}`;
    const outcome = await runCommand(cmd, { timeoutMs: args.timeout_ms ?? 90_000, maxBytes: 12 * 1024 * 1024 });
    const rows = parseJsonLines(outcome.stdout) as any[];
    if (!rows.length && (outcome.timedOut || (outcome.exitCode !== 0 && outcome.exitCode !== 183))) {
      // trufflehog usa 183 quando encontra segredos; outros códigos podem ser erro.
      if (outcome.exitCode !== 183) return failedCli("trufflehog_scan", "trufflehog", outcome);
    }
    const max = args.max_results ?? 100;
    const findings = rows.slice(0, max).map((j) => {
      const data = j.SourceMetadata?.Data ?? {};
      const fsData = data.Filesystem ?? data.filesystem;
      const gitData = data.Git ?? data.git;
      const raw = String(j.Raw ?? j.RawV2 ?? "");
      return {
        detector: j.DetectorName ?? j.DetectorType,
        verified: j.Verified === true,
        preview: maskSecret(raw),
        file: fsData?.file ?? gitData?.file,
        line: fsData?.line ?? gitData?.line,
        commit: gitData?.commit,
        link: j.SourceMetadata?.Data?.Filesystem?.link ?? gitData?.link,
      };
    });
    return jsonResult({ tool: "trufflehog", mode, target: mode === "filesystem" ? relToWorkspace(target) : target, count: findings.length, total: rows.length, findings, truncated: rows.length > max, durationMs: outcome.durationMs });
  },
});

/* ------------------------------------------------------------------ */
/* sqlmap_scan                                                         */
/* ------------------------------------------------------------------ */

export const sqlmapScan = defineTool({
  name: "sqlmap_scan",
  description:
    "Teste de SQL injection com sqlmap em modo batch (sem perguntas): {tool:'sqlmap', url, vulnerable, findings:[{parameter,type,title,payload,dbms}], output(trecho), durationMs}. Use level 1-3 e risk 1-2 (default 1/1) e technique (ex.: 'BE' booleano+erro). Só rode em alvos autorizados.",
  shape: {
    url: z.string().min(1).max(2000).describe("URL alvo (ex.: https://alvo/item.php?id=1)"),
    data: z.string().max(4000).optional().describe("Corpo POST (--data)"),
    cookie: z.string().max(2000).optional().describe("Cookie (--cookie)"),
    method: z.string().max(10).optional().describe("Método HTTP (ex.: POST)"),
    level: z.number().int().min(1).max(3).optional().describe("Nível de testes (1-3, default 1)"),
    risk: z.number().int().min(1).max(2).optional().describe("Risco (1-2, default 1)"),
    technique: z.string().regex(/^[BEUSTQ]{1,6}$/).optional().describe("Técnicas (B=boolean, E=error, U=union, S=stacked, T=time, Q=inline; default 'BE')"),
    dbms: z.string().max(30).optional().describe("Forçar DBMS (--dbms, ex.: mysql, postgresql)"),
    timeout_ms: z.number().int().positive().max(1_800_000).optional().describe("Timeout do processo em ms (default 240000)"),
  },
  run: async (args) => {
    const sc = scopeErr(args.url);
    if (sc) return sc;
    const bin = whichCli("sqlmap") ?? whichCli("sqlmap.py");
    if (!bin) return missingCli("sqlmap");
    const dir = tmpDir("sqlmap");
    try {
      const parts = [shQuote(bin), "-u", shQuote(args.url), "--batch", "--disable-coloring", "--level", String(args.level ?? 1), "--risk", String(args.risk ?? 1), "--technique", args.technique ?? "BE", "--threads", "2", "--timeout", "10", "--retries", "1", "--random-agent", "--flush-session", "--output-dir", shQuote(dir)];
      if (args.data) parts.push("--data", shQuote(args.data));
      if (args.cookie) parts.push("--cookie", shQuote(args.cookie));
      if (args.method) parts.push("--method", shQuote(args.method));
      if (args.dbms) parts.push("--dbms", shQuote(args.dbms));
      const outcome = await runCommand(parts.join(" "), { timeoutMs: args.timeout_ms ?? 90_000, maxBytes: 1024 * 1024 });
      const text = `${outcome.stdout}\n${outcome.stderr}`;
      if (!text.trim() && outcome.timedOut) return failedCli("sqlmap_scan", "sqlmap", outcome);
      const findings: Array<{ parameter?: string; type?: string; title?: string; payload?: string; dbms?: string }> = [];
      for (const block of text.split(/\n(?=Parameter: )/)) {
        const m = /Parameter:\s*(.+)/.exec(block);
        if (!m) continue;
        findings.push({
          parameter: m[1].trim(),
          type: /Type:\s*(.+)/.exec(block)?.[1]?.trim(),
          title: /Title:\s*(.+)/.exec(block)?.[1]?.trim(),
          payload: /Payload:\s*(.+)/.exec(block)?.[1]?.trim(),
          dbms: /back-end DBMS:\s*(.+)/.exec(block)?.[1]?.trim(),
        });
      }
      const vulnerable = findings.length > 0 || /parameter .* is vulnerable/i.test(text);
      const lines = text.split(/\r?\n/).map((l) => l.trimEnd()).filter((l) => l && !/^\[\d{2}:\d{2}:\d{2}\] \[(INFO|DEBUG)\]/.test(l));
      return jsonResult({ tool: "sqlmap", url: args.url, vulnerable, count: findings.length, findings, output: clip(lines.slice(-80).join("\n"), 6000), timedOut: outcome.timedOut, durationMs: outcome.durationMs });
    } finally {
      rmSafe(dir);
    }
  },
});

/* ------------------------------------------------------------------ */
/* recon_urls                                                          */
/* ------------------------------------------------------------------ */

const RECON_SOURCES = ["wayback", "gau", "katana", "subjs", "hakrawler"] as const;
type ReconSource = (typeof RECON_SOURCES)[number];

async function waybackCollect(target: string, timeoutMs: number): Promise<string[]> {
  const domain = target.replace(/^https?:\/\//i, "").replace(/\/.*$/, "").replace(/:\d+$/, "").toLowerCase();
  const url = `https://web.archive.org/cdx/search/cdx?url=${encodeURIComponent(domain)}/*&output=json&fl=original&collapse=urlkey&limit=5000`;
  const res = await fetch(url, { signal: AbortSignal.timeout(Math.min(timeoutMs, 30_000)), headers: { accept: "application/json", "user-agent": "hunter-mcp" } });
  if (!res.ok) throw new Error(`wayback retornou HTTP ${res.status}`);
  const rows = (await res.json()) as unknown[];
  const out: string[] = [];
  if (Array.isArray(rows)) for (let i = 1; i < rows.length; i++) {
    const r = rows[i];
    const u = Array.isArray(r) ? r[0] : (r as any)?.original;
    if (typeof u === "string" && /^https?:\/\//i.test(u)) out.push(u);
  }
  return out;
}

export const reconUrls = defineTool({
  name: "recon_urls",
  description:
    "Agrega URLs de várias fontes de recon (wayback CDX, gau, katana, subjs, hakrawler) num só lugar, deduplicadas e filtráveis: {target, count, total, urls, bySource, errors, truncated}. filter='params' mantém só URLs com query string; 'js' só arquivos .js. Use antes de arjun/x8/dalfox/ffuf/nuclei.",
  shape: {
    target: z.string().min(3).max(2000).describe("Domínio ou URL alvo"),
    sources: z.array(z.enum(RECON_SOURCES)).min(1).optional().describe("Fontes (default: wayback, gau, katana)"),
    filter: z.enum(["all", "params", "js"]).optional().describe("Filtro de URLs (default all)"),
    max_urls: z.number().int().positive().max(50_000).optional().describe("Máximo de URLs retornadas (default 2000)"),
    timeout_ms: z.number().int().positive().max(600_000).optional().describe("Timeout por fonte em ms (default 90000)"),
  },
  run: async (args) => {
    const sc = scopeErr(args.target);
    if (sc) return sc;
    const domain = args.target.replace(/^https?:\/\//i, "").replace(/\/.*$/, "").replace(/:\d+$/, "").toLowerCase();
    const rootUrl = /^https?:\/\//i.test(args.target) ? args.target : `https://${domain}/`;
    const timeoutMs = args.timeout_ms ?? 45_000;
    const sources = args.sources ?? (["wayback", "gau", "katana"] as ReconSource[]);
    const bySource: Record<string, number> = {};
    const errors: Array<{ source: string; error: string }> = [];
    const all: string[] = [];
    const runSource = async (source: ReconSource): Promise<string[]> => {
      if (source === "wayback") return await waybackCollect(args.target, timeoutMs);
      if (source === "gau") {
        const bin = whichCli("gau");
        if (!bin) throw new Error("gau não encontrado no PATH");
        const out = await runCommand(`${shQuote(bin)} --threads 2 --timeout 30 --subs ${shQuote(domain)}`, { timeoutMs, maxBytes: 8 * 1024 * 1024 });
        if (out.timedOut && !out.stdout.trim()) throw new Error(`gau excedeu ${timeoutMs}ms`);
        return out.stdout.split(/\r?\n/).map((l) => l.trim()).filter((l) => /^https?:\/\//i.test(l));
      }
      if (source === "katana") {
        const bin = whichCli("katana");
        if (!bin) throw new Error("katana não encontrado no PATH");
        const out = await runCommand(`${shQuote(bin)} -u ${shQuote(rootUrl)} -d 2 -jc -jsonl -silent -nc -timeout 10 -duc`, { timeoutMs, maxBytes: 8 * 1024 * 1024 });
        return (parseJsonLines(out.stdout) as any[]).map((j) => j.request?.endpoint ?? j.endpoint ?? j.url).filter((u): u is string => typeof u === "string" && /^https?:\/\//i.test(u));
      }
      if (source === "subjs") {
        const bin = whichCli("subjs");
        if (!bin) throw new Error("subjs não encontrado no PATH");
        const dir = tmpDir("recon-subjs");
        try {
          const f = path.join(dir, "u.txt");
          fs.writeFileSync(f, rootUrl + "\n");
          const out = await runCommand(`${shQuote(bin)} -i ${shQuote(f)} -c 5 -t 15`, { timeoutMs, maxBytes: 4 * 1024 * 1024 });
          return out.stdout.split(/\r?\n/).map((l) => l.trim()).filter((l) => /^https?:\/\//i.test(l));
        } finally {
          rmSafe(dir);
        }
      }
      const bin = whichCli("hakrawler");
      if (!bin) throw new Error("hakrawler não encontrado no PATH");
      const out = await runCommand(`printf '%s' ${shQuote(rootUrl)} | ${shQuote(bin)} -d 2 -json -t 8 -timeout 10 -u`, { timeoutMs, maxBytes: 8 * 1024 * 1024 });
      return (parseJsonLines(out.stdout) as any[]).map((j) => j.URL ?? j.url).filter((u): u is string => typeof u === "string" && /^https?:\/\//i.test(u));
    };
    await Promise.all(
      sources.map(async (source) => {
        try {
          const found = dedupeStrings(await runSource(source));
          bySource[source] = found.length;
          all.push(...found);
        } catch (err) {
          bySource[source] = 0;
          errors.push({ source, error: err instanceof Error ? err.message : String(err) });
        }
      }),
    );
    let unique = dedupeStrings(all).sort();
    if (args.filter === "params") unique = unique.filter((u) => /\?[^#]+=/.test(u));
    else if (args.filter === "js") unique = unique.filter((u) => /\.m?js(\?|$)/i.test(u));
    if (!unique.length && errors.length === sources.length) {
      return errorResult(`recon_urls falhou em todas as fontes: ${errors.map((e) => `${e.source}: ${e.error}`).join("; ")}`, { target: args.target, errors });
    }
    const max = args.max_urls ?? 2000;
    return jsonResult({ target: args.target, count: Math.min(unique.length, max), total: unique.length, urls: unique.slice(0, max), bySource, errors, truncated: unique.length > max });
  },
});

/** Helper interno do browser/gowitness: print de página via Chromium headless. */
export async function chromiumScreenshot(url: string, outFile: string, timeoutMs: number): Promise<{ ok: boolean; error?: string; durationMs: number }> {
  const bin = whichCli("chromium") ?? whichCli("chromium-browser") ?? whichCli("google-chrome") ?? whichCli("chrome");
  if (!bin) return { ok: false, error: "Chromium/Chrome não encontrado no PATH", durationMs: 0 };
  const started = Date.now();
  fs.mkdirSync(path.dirname(outFile), { recursive: true });
  const cmd = `${shQuote(bin)} --headless=new --no-sandbox --disable-gpu --disable-dev-shm-usage --hide-scrollbars --window-size=1366,900 --virtual-time-budget=5000 --screenshot=${shQuote(outFile)} ${shQuote(url)}`;
  const outcome = await runCommand(cmd, { timeoutMs, maxBytes: 256 * 1024 });
  if (fs.existsSync(outFile) && fs.statSync(outFile).size > 0) return { ok: true, durationMs: Date.now() - started };
  return { ok: false, error: clip(outcome.stderr || "screenshot não gerado", 300), durationMs: Date.now() - started };
}

export const gowitnessShot = defineTool({
  name: "gowitness_shot",
  description:
    "Tira screenshot de uma página (Chromium headless) e salva no workspace: {tool, url, file, bytes, width?, path}. Útil para evidência visual de achados e para páginas que não renderizam via curl. Retorna o caminho relativo ao workspace.",
  shape: {
    url: z.string().url().describe("URL da página (http(s)://…)"),
    file: z.string().max(200).optional().describe("Nome do arquivo de saída dentro de screenshots/ (default auto)"),
    timeout_ms: z.number().int().positive().max(120_000).optional().describe("Timeout em ms (default 30000)"),
  },
  run: async (args) => {
    const sc = scopeErr(args.url);
    if (sc) return sc;
    const safe = args.file ? args.file.replace(/[^\w.-]/g, "_") : `shot-${Date.now().toString(36)}.png`;
    const name = safe.toLowerCase().endsWith(".png") ? safe : `${safe}.png`;
    const dir = path.join(WORKSPACE_ROOT, "screenshots");
    const out = path.join(dir, name);
    const r = await chromiumScreenshot(args.url, out, args.timeout_ms ?? 30_000);
    if (!r.ok) return errorResult(`gowitness_shot falhou: ${r.error}`, { url: args.url });
    const stat = fs.statSync(out);
    return jsonResult({ tool: "chromium-screenshot", url: args.url, file: relToWorkspace(out), bytes: stat.size, durationMs: r.durationMs });
  },
});

export const CLI_TOOLS = [
  nucleiScan,
  katanaCrawl,
  ffufScan,
  feroxbusterScan,
  naabuScan,
  dnsxResolve,
  tlsScan,
  dalfoxScan,
  x8Scan,
  arjunScan,
  gauUrls,
  hakrawlerCrawl,
  subjsExtract,
  trufflehogScan,
  secretScan,
  sqlmapScan,
  reconUrls,
  gowitnessShot,
];
