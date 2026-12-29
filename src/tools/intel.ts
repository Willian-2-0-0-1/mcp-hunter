import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { z } from "zod";
import { defineTool } from "./types.js";
import { jsonResult, errorResult } from "../util/result.js";
import { whichCli } from "../util/exec.js";
import { checkScope, scopeInfo, isPrivateHost } from "../util/scope.js";
import { cacheStats, cacheClear } from "../util/cache.js";
import { rateLimitStats, politeFetch, noteResponse } from "../util/ratelimit.js";
import { WORKSPACE_ROOT, SANDBOX_TIMEOUT_MS, CONTAINER_WORKSPACE, SHELL_DEFAULT_TIMEOUT_MS, HTTP_DEFAULT_TIMEOUT_MS } from "../config.js";

const VERSION = "2.0.0";

/* ------------------------------------------------------------------ */
/* health / tool_inventory / cache / scope                             */
/* ------------------------------------------------------------------ */

const BINARIES = [
  "nuclei", "katana", "ffuf", "feroxbuster", "naabu", "dnsx", "tlsx", "subfinder", "assetfinder", "chaos",
  "shuffledns", "puredns", "dalfox", "x8", "arjun", "sqlmap", "trufflehog", "gowitness", "hakrawler", "subjs",
  "gau", "waybackurls", "dirb", "whatweb", "nmap", "masscan", "dig", "jq", "curl", "chromium", "openssl",
  "python3", "node", "git", "interactsh-client", "searchsploit", "aws",
] as const;

const WORDLIST_PATHS: Record<string, string> = {
  seclists: "/usr/share/wordlists/seclists",
  oneforall: "/usr/share/wordlists/OneListForAll",
  common: "/usr/share/wordlists/seclists/Discovery/Web-Content/common.txt",
  "raft-small": "/usr/share/wordlists/seclists/Discovery/Web-Content/raft-small-words.txt",
  "directory-small": "/usr/share/wordlists/seclists/Discovery/Web-Content/directory-list-2.3-small.txt",
  "directory-medium": "/usr/share/wordlists/seclists/Discovery/Web-Content/directory-list-2.3-medium.txt",
  "directory-big": "/usr/share/wordlists/seclists/Discovery/Web-Content/directory-list-2.3-big.txt",
  resolvers: "/usr/share/wordlists/resolvers.txt",
};

const NUCLEI_TEMPLATE_DIRS = ["/opt/nuclei-templates", "/home/hunter/nuclei-templates", path.join(process.env.HOME ?? "", "nuclei-templates")];

function countFiles(dir: string, cap = 6000): number {
  let count = 0;
  const walk = (d: string, depth: number) => {
    if (count >= cap || depth > 6) return;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(d, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      if (count >= cap) return;
      if (e.isDirectory()) walk(path.join(d, e.name), depth + 1);
      else if (e.isFile()) count += 1;
    }
  };
  walk(dir, 0);
  return count;
}

let inventoryCache: { at: number; value: any } | null = null;
function buildInventory() {
  if (inventoryCache && Date.now() - inventoryCache.at < 60_000) return inventoryCache.value;
  const binaries: Record<string, { available: boolean; path: string | null }> = {};
  for (const b of BINARIES) {
    const p = whichCli(b);
    binaries[b] = { available: Boolean(p), path: p };
  }
  const wordlists: Record<string, { path: string; exists: boolean }> = {};
  for (const [k, p] of Object.entries(WORDLIST_PATHS)) wordlists[k] = { path: p, exists: fs.existsSync(p) };
  const nucleiTemplates = {
    dirs: NUCLEI_TEMPLATE_DIRS.filter((d) => fs.existsSync(d)),
    count: NUCLEI_TEMPLATE_DIRS.reduce((n, d) => n + (fs.existsSync(d) ? countFiles(d) : 0), 0),
  };
  const value = { binaries, available: Object.entries(binaries).filter(([, v]) => v.available).map(([k]) => k), missing: Object.entries(binaries).filter(([, v]) => !v.available).map(([k]) => k), wordlists, nucleiTemplates };
  inventoryCache = { at: Date.now(), value };
  return value;
}

export const health = defineTool({
  name: "health",
  description:
    "Saúde e configuração do MCP Hunter: {status:'ok', version, uptimeSec, workspace, platform, node, sandboxTimeoutMs, cache:{...}, rateLimit:{...}, scope:{configured,scope,blockPrivate}, jobs:{...}, toolsCount}. Use antes de scans longos para saber o que está habilitado (cache, escopo, concorrência).",
  shape: {},
  run: async () => {
    return jsonResult({
      status: "ok",
      server: "hunter",
      version: VERSION,
      uptimeSec: Math.round(process.uptime()),
      workspace: WORKSPACE_ROOT,
      containerWorkspace: CONTAINER_WORKSPACE,
      platform: `${process.platform}-${process.arch}`,
      node: process.version,
      sandboxTimeoutMs: SANDBOX_TIMEOUT_MS,
      shellDefaultTimeoutMs: SHELL_DEFAULT_TIMEOUT_MS,
      httpDefaultTimeoutMs: HTTP_DEFAULT_TIMEOUT_MS,
      cache: cacheStats(),
      rateLimit: rateLimitStats(),
      scope: scopeInfo(),
      env: {
        cacheDisabled: process.env.HUNTER_CACHE === "0",
        exportToolsEnabled: true,
      },
    });
  },
});

export const toolInventory = defineTool({
  name: "tool_inventory",
  description:
    "Inventário do ambiente: quais binários de segurança existem no PATH, wordlists disponíveis (seclists, OneListForAll, common, raft-small, resolver lists) e templates do nuclei. Retorna {binaries:{nome:{available,path}}, available:[...], missing:[...], wordlists:{...}, nucleiTemplates:{dirs,count}}. Cache de 60s.",
  shape: {},
  run: async () => jsonResult(buildInventory()),
});

export const cacheStatsTool = defineTool({
  name: "cache_stats",
  description: "Estatísticas do cache de resultados e do controle de rate limit: {cache:{enabled,entries,maxEntries,defaultTtlMs,hits,misses,evictions,expired,sets}, rateLimit:{maxConcurrency,maxPerHost,requests,throttled,cooldownsSet,activeCooldownsSec}}.",
  shape: {},
  run: async () => jsonResult({ cache: cacheStats(), rateLimit: rateLimitStats() }),
});

export const cacheClearTool = defineTool({
  name: "cache_clear",
  description: "Limpa o cache de resultados (tudo, ou só entradas que contenham `prefix` no valor/chave). Retorna {removed, remaining}. Útil quando um alvo mudou e você quer dados frescos.",
  shape: {
    prefix: z.string().max(200).optional().describe("Opcional: limpa só entradas cujo conteúdo contenha este texto (ex.: domínio)"),
  },
  run: async (args) => jsonResult(cacheClear(args.prefix)),
});

export const scopeCheckTool = defineTool({
  name: "scope_check",
  description: "Verifica se um alvo (URL, domínio, IP) é permitido pelas regras de escopo ativas (HUNTER_SCOPE / HUNTER_BLOCK_PRIVATE): {allowed, host, reason?, configured, scope}. As tools de rede já aplicam essa checagem automaticamente.",
  shape: {
    target: z.string().min(1).max(2000).describe("URL, domínio, IP ou CIDR a verificar"),
  },
  run: async (args) => jsonResult(checkScope(args.target)),
});

/* ------------------------------------------------------------------ */
/* playbooks                                                           */
/* ------------------------------------------------------------------ */

const PLAYBOOKS: Record<string, { title: string; when: string; steps: Array<{ tool: string; args?: Record<string, unknown>; why: string }> }> = {
  recon: {
    title: "Reconhecimento de domínio/superfície",
    when: "Alvo é um domínio/empresa e você precisa mapear a superfície antes de testar.",
    steps: [
      { tool: "subdomain_enum", args: { domain: "<domain>" }, why: "subdomínios passivos (subfinder/assetfinder/crt.sh)" },
      { tool: "dnsx_resolve", args: { target: "<domain e subdomínios>", types: ["a", "aaaa", "cname", "mx", "ns", "txt"] }, why: "validar resolução e registros (TXT, CNAMEs órfãos)" },
      { tool: "http_probe", args: { urls: ["https://<host>"], follow_redirects: true }, why: "quais hosts respondem, status/título/tech" },
      { tool: "tls_scan", args: { host: "<host>", port: 443 }, why: "SANs, expiração, TLS fraco/misconfig" },
      { tool: "naabu_scan", args: { host: "<host>", top_ports: "100" }, why: "portas abertas (rápido); port_scan (nmap) para serviços" },
      { tool: "recon_urls", args: { target: "<domain>", sources: ["wayback", "gau", "katana"] }, why: "URLs históricas + crawl; use filter:'params' para achar endpoints com parâmetros" },
      { tool: "katana_crawl", args: { url: "https://<host>", js_crawl: true, depth: 2 }, why: "endpoints e arquivos JS" },
      { tool: "secret_scan", args: { url: "https://<host>/<app>.js" }, why: "procurar chaves/tokens em JS" },
      { tool: "nuclei_scan", args: { target: "https://<host>", tags: ["tech", "exposure", "misconfig", "takeover"] }, why: "tech fingerprint, exposições e takeovers" },
    ],
  },
  web: {
    title: "Teste de aplicação web",
    when: "Alvo é uma URL/aplicação web (login, painel, API REST).",
    steps: [
      { tool: "browser_render", args: { url: "<url>", actions: [], full_page: false }, why: "DOM renderizado, links/formulários, XHR e console (SPA/JS)" },
      { tool: "http_probe", args: { urls: ["<url>"] }, why: "status, headers, título e tech" },
      { tool: "tech_fingerprint", args: { url: "<url>" }, why: "stack (whatweb/headers) para escolher wordlists/templates" },
      { tool: "recon_urls", args: { target: "<url>", sources: ["katana", "subjs", "wayback"], filter: "params" }, why: "endpoints com parâmetros" },
      { tool: "feroxbuster_scan", args: { url: "<url>", wordlist: "common", extensions: ["php", "html", "js", "json", "bak"], depth: 2 }, why: "diretórios/arquivos escondidos (ou ffuf_scan/dir_bust)" },
      { tool: "nuclei_scan", args: { target: "<url>", tags: ["cve", "exposure", "misconfig"] }, why: "CVEs conhecidos e misconfigurações" },
      { tool: "x8_scan", args: { url: "<url>", method: "GET" }, why: "parâmetros ocultos (ou arjun_scan)" },
      { tool: "dalfox_scan", args: { url: "<url>", skip_bav: true }, why: "XSS refletido/armazenado nos parâmetros" },
      { tool: "sqlmap_scan", args: { url: "<url>", level: 1, risk: 1 }, why: "SQLi nos parâmetros encontrados" },
      { tool: "gowitness_shot", args: { url: "<url>" }, why: "screenshot de evidência" },
    ],
  },
  api: {
    title: "API (REST/OpenAPI/GraphQL/JWT)",
    when: "Alvo é API, Swagger/OpenAPI, GraphQL ou usa JWT.",
    steps: [
      { tool: "openapi_parse", args: { source: "https://<host>/swagger/v1/swagger.json" }, why: "lista endpoints, métodos, parâmetros e schemas" },
      { tool: "graphql_introspect", args: { url: "https://<host>/graphql" }, why: "schema, queries e mutations (se GraphQL)" },
      { tool: "http_probe", args: { urls: ["https://<host>/<endpoint>"] }, why: "status, headers e métodos aceitos" },
      { tool: "x8_scan", args: { url: "https://<host>/<endpoint>", method: "POST", body: "{\"x\":%s}" }, why: "parâmetros ocultos em JSON/body" },
      { tool: "arjun_scan", args: { url: "https://<host>/<endpoint>", method: "JSON" }, why: "descoberta de parâmetros alternativos" },
      { tool: "jwt_analyze", args: { token: "<jwt>" }, why: "decodifica header/payload e aponta alg none/fracos/expiração" },
      { tool: "nuclei_scan", args: { target: "https://<host>", tags: ["api", "swagger", "graphql", "exposure", "cve"] }, why: "exposições e CVEs comuns de API" },
      { tool: "sqlmap_scan", args: { url: "https://<host>/<endpoint>?id=1", level: 1, risk: 1 }, why: "SQLi em parâmetros" },
    ],
  },
  bug_bounty: {
    title: "Bug bounty completo (recon → validação → evidência)",
    when: "Programa de bug bounty com escopo autorizado; maximize cobertura com cache/rate limit e salve evidências no workspace.",
    steps: [
      { tool: "plan_target", args: { target: "<domínio/URL>", goal: "full" }, why: "plano inicial, tech e ferramentas recomendadas" },
      { tool: "subdomain_enum", args: { domain: "<domain>" }, why: "superfície passiva" },
      { tool: "dnsx_resolve", args: { target: "<subdomínios>" }, why: "validar e achar CNAMEs/TXT" },
      { tool: "tls_scan", args: { host: "<host>", port: 443 }, why: "certificados e SANs" },
      { tool: "http_probe", args: { urls: ["https://<host>"] }, why: "o que está vivo e qual stack" },
      { tool: "recon_urls", args: { target: "<domain>", sources: ["wayback", "gau", "katana"], filter: "params" }, why: "URLs/parâmetros históricos" },
      { tool: "job_start", args: { command: "nuclei -u https://<host> -severity low,medium,high,critical -jsonl -o /workspace/nuclei.jsonl", label: "nuclei" }, why: "scans longos em background; acompanhe com job_status/job_output" },
      { tool: "feroxbuster_scan", args: { url: "https://<host>", wordlist: "raft-small", depth: 2 }, why: "conteúdo escondido" },
      { tool: "x8_scan", args: { url: "https://<host>/<path>?a=1" }, why: "parâmetros ocultos" },
      { tool: "dalfox_scan", args: { url: "https://<host>/<path>?q=1", skip_bav: true }, why: "XSS" },
      { tool: "sqlmap_scan", args: { url: "https://<host>/<path>?id=1", level: 1, risk: 1 }, why: "SQLi com risco baixo" },
      { tool: "secret_scan", args: { url: "https://<host>/<app>.js" }, why: "chaves/tokens em JS" },
      { tool: "browser_render", args: { url: "https://<host>/<path>", screenshot: true }, why: "validar fluxo em SPA e gerar evidência visual" },
      { tool: "trufflehog_scan", args: { mode: "filesystem", target: "." }, why: "segredos em artefatos baixados no workspace" },
    ],
  },
  cve: {
    title: "Triagem de CVE / vulnerabilidade conhecida",
    when: "Você tem uma versão/tecnologia/CVE e precisa avaliar exposição e explorabilidade (autorizado).",
    steps: [
      { tool: "cve_intel", args: { cve_id: "CVE-AAAA-NNNN" }, why: "NVD + EPSS + CISA KEV + templates nuclei + PoCs" },
      { tool: "cve_lookup", args: { cve_id: "CVE-AAAA-NNNN" }, why: "detalhes brutos do NVD (fallback)" },
      { tool: "tech_fingerprint", args: { url: "https://<host>" }, why: "confirmar produto/versão" },
      { tool: "tls_scan", args: { host: "<host>", port: 443 }, why: "banner TLS/versão quando relevante" },
      { tool: "nuclei_scan", args: { target: "https://<host>", templates: ["<template do cve_intel>"] }, why: "validar a CVE com o template específico" },
      { tool: "browser_render", args: { url: "https://<host>/<affected-path>" }, why: "confirmar comportamento/versão na página" },
    ],
  },
  secrets: {
    title: "Segredos e credenciais expostas",
    when: "Procurar chaves/tokens em JS, HTML, repositórios ou arquivos baixados.",
    steps: [
      { tool: "subjs_extract", args: { url: "https://<host>" }, why: "listar arquivos JS" },
      { tool: "secret_scan", args: { url: "https://<host>/<app>.js" }, why: "padrões de segredos em JS/HTML (mascarado)" },
      { tool: "trufflehog_scan", args: { mode: "git", target: "https://github.com/<org>/<repo>" }, why: "segredos no histórico git com verificação" },
      { tool: "jwt_analyze", args: { token: "<token>" }, why: "analisar JWT encontrado (claims, alg, expiração)" },
      { tool: "plan_target", args: { target: "https://github.com/<org>/<repo>", goal: "recon" }, why: "próximos passos após achar segredo (validar escopo/impacto)" },
    ],
  },
};

export const playbook = defineTool({
  name: "playbook",
  description:
    "Playbooks prontos de bug bounty/pentest com a sequência recomendada de tools do Hunter e o porquê de cada uma: {playbooks:[nomes]} ou {name, title, when, steps:[{tool,args,why}]}. Nomes: recon, web, api, bug_bounty, cve, secrets. Use no início de um caso ou quando não souber o próximo passo.",
  shape: {
    name: z.enum(["recon", "web", "api", "bug_bounty", "cve", "secrets"]).optional().describe("Nome do playbook; omita para listar os disponíveis"),
  },
  run: async (args) => {
    if (!args.name) {
      return jsonResult({ playbooks: Object.entries(PLAYBOOKS).map(([name, p]) => ({ name, title: p.title, when: p.when, steps: p.steps.length })) });
    }
    const p = PLAYBOOKS[args.name];
    return jsonResult({ name: args.name, ...p });
  },
});

/* ------------------------------------------------------------------ */
/* plan_target                                                         */
/* ------------------------------------------------------------------ */

const TECH_RULES: Array<{ name: string; test: RegExp }> = [
  { name: "wordpress", test: /\bwp-content|\bwp-includes|\/wp-json\b|wp_settings|wordpress/i },
  { name: "drupal", test: /drupal|sites\/default\/files|X-Generator:\s*Drupal/i },
  { name: "joomla", test: /joomla|\/media\/jui\//i },
  { name: "next.js", test: /__NEXT_DATA__|_next\/static|x-nextjs/i },
  { name: "react", test: /data-reactroot|react-dom|__REACT_DEVTOOLS/i },
  { name: "angular", test: /ng-version|ng-app|angular(?:\.min)?\.js/i },
  { name: "vue", test: /vue(?:\.runtime)?(?:\.global)?(?:\.prod)?\.js|__VUE__|data-v-[0-9a-f]{6}/i },
  { name: "jquery", test: /jquery(?:\.min)?\.js/i },
  { name: "bootstrap", test: /bootstrap(?:\.min)?\.css|bootstrap(?:\.min)?\.js/i },
  { name: "swagger/openapi", test: /swagger-ui|swagger-ui-bundle|openapi\.json|swagger\.json|api-docs/i },
  { name: "graphql", test: /graphql|\/gql\b/i },
  { name: "php", test: /x-powered-by:\s*php|phpsessid|\.php\b/i },
  { name: "asp.net", test: /x-powered-by:\s*asp\.net|x-aspnetmvc-version|asp\.net_sessionid|__viewstate/i },
  { name: "java", test: /jsessionid|x-powered-by:\s*jsf|x-application-context|spring/i },
  { name: "django", test: /csrftoken|django/i },
  { name: "laravel", test: /laravel_session|x-powered-by:\s*laravel/i },
  { name: "rails", test: /_rails_session|phusion passenger|x-powered-by:\s*phusion/i },
  { name: "nginx", test: /^server:.*nginx/m },
  { name: "apache", test: /^server:.*apache/m },
  { name: "iis", test: /^server:.*microsoft-iis/m },
  { name: "cloudflare", test: /^cf-ray:|^server:.*cloudflare/m },
  { name: "envoy", test: /^server:.*envoy/m },
  { name: "gunicorn", test: /^server:.*gunicorn/m },
];

function detectTechFromResponse(headers: Headers, body: string): string[] {
  const hay = `${[...headers.entries()].map(([k, v]) => `${k}: ${v}`).join("\n")}\n${body.slice(0, 200_000)}`;
  const found = new Set<string>();
  for (const rule of TECH_RULES) if (rule.test.test(hay)) found.add(rule.name);
  const powered = headers.get("x-powered-by");
  if (powered) found.add(powered.toLowerCase().slice(0, 40));
  return [...found];
}

const isCidr = (s: string) => /^(\d{1,3}\.){3}\d{1,3}\/\d{1,2}$/.test(s) || (/^[0-9a-f:]+\/\d{1,3}$/i.test(s) && s.includes(":"));

export const planTarget = defineTool({
  name: "plan_target",
  description:
    "Inteligência de alvo (inspirado no decision engine do HexStrike): classifica o alvo (url/domain/ip/cidr/repo/path), testa escopo/privacidade, faz um probe HTTP rápido (tech/stack/título) e devolve um plano acionável: {kind, target, normalized, private, scope, tech, goal, playbook, steps:[{tool,args,why}], next_tools}. Use antes de começar ou para decidir a próxima ferramenta.",
  shape: {
    target: z.string().min(2).max(2000).describe("URL, domínio, IP, CIDR, repo GitHub ou caminho no workspace"),
    goal: z.enum(["recon", "web", "api", "vuln", "full"]).optional().describe("Objetivo (default full)"),
    probe: z.boolean().optional().describe("Fazer probe HTTP rápido quando for URL/domínio (default true)"),
  },
  run: async (args) => {
    const raw = args.target.trim();
    const goal = args.goal ?? "full";
    let kind: "url" | "domain" | "ip" | "cidr" | "repo" | "path" | "unknown" = "unknown";
    let normalized = raw;
    let domain: string | null = null;
    let url: string | null = null;
    if (/^https?:\/\//i.test(raw)) {
      try {
        const u = new URL(raw);
        kind = "url";
        normalized = u.toString();
        domain = u.hostname;
        url = normalized;
      } catch {
        kind = "unknown";
      }
    } else if (/^(https?:\/\/)?(www\.)?github\.com\/[\w.-]+\/[\w.-]+\/?$/i.test(raw) || /^git@github\.com:[\w.-]+\/[\w.-]+\.git$/i.test(raw)) {
      kind = "repo";
      normalized = raw.replace(/^(https?:\/\/)?(www\.)?github\.com\//i, "https://github.com/").replace(/\/$/, "");
    } else if (isCidr(raw)) {
      kind = "cidr";
      normalized = raw;
    } else if (net.isIP(raw)) {
      kind = "ip";
      normalized = raw;
      domain = raw;
    } else if (/^[\w.-]+\.[a-z]{2,}$/i.test(raw)) {
      kind = "domain";
      normalized = raw.toLowerCase().replace(/\.$/, "");
      domain = normalized;
    } else if (raw.startsWith(".") || raw.startsWith("/") || raw.includes("\\")) {
      kind = "path";
      normalized = raw;
    }
    const scope = checkScope(kind === "ip" || kind === "domain" ? normalized : url ?? normalized);
    const priv = domain ? isPrivateHost(domain) : false;

    let tech: string[] = [];
    let probeResult: Record<string, unknown> | undefined;
    if (args.probe !== false && (kind === "url" || kind === "domain") && scope.allowed) {
      const candidates = url ? [url] : [`https://${normalized}/`, `http://${normalized}/`];
      for (const candidate of candidates) {
        try {
          const res = await politeFetch(candidate, { headers: { "user-agent": "Mozilla/5.0 (hunter-mcp)" }, redirect: "follow", signal: AbortSignal.timeout(8000) }, { maxWaitMs: 5000 });
          noteResponse(candidate, res.status, res.headers.get("retry-after"));
          const body = (await res.text()).slice(0, 150_000);
          tech = detectTechFromResponse(res.headers, body);
          probeResult = {
            url: candidate,
            finalUrl: res.url || candidate,
            status: res.status,
            server: res.headers.get("server") ?? undefined,
            poweredBy: res.headers.get("x-powered-by") ?? undefined,
            title: /<title[^>]*>([\s\S]*?)<\/title>/i.exec(body)?.[1]?.replace(/\s+/g, " ").trim().slice(0, 160) || undefined,
            contentType: res.headers.get("content-type") ?? undefined,
            tech,
          };
          url = res.url || candidate;
          break;
        } catch (err) {
          probeResult = { ...(probeResult ?? {}), error: err instanceof Error ? err.message : String(err) };
        }
      }
    }

    const steps: Array<{ tool: string; args: Record<string, unknown>; why: string }> = [];
    const add = (tool: string, a: Record<string, unknown>, why: string) => steps.push({ tool, args: a, why });
    const has = (name: string) => tech.some((t) => t.toLowerCase().includes(name));

    if (kind === "repo") {
      add("trufflehog_scan", { mode: "git", target: normalized }, "segredos no histórico do repositório");
      add("secret_scan", { text: "<conteúdo de arquivos suspeitos>" }, "padrões de segredos em arquivos");
    } else if (kind === "domain" || kind === "url" || kind === "ip" || kind === "cidr") {
      const dom = kind === "domain" ? normalized : kind === "url" && domain ? domain : null;
      const hostTarget = kind === "url" ? normalized : kind === "domain" ? normalized : normalized.split("/")[0];
      if (kind === "domain") {
        add("subdomain_enum", { domain: dom }, "mapear subdomínios passivamente");
        add("dnsx_resolve", { target: dom, types: ["a", "aaaa", "cname", "mx", "ns", "txt"] }, "resolver e validar registros DNS");
      }
      if (kind === "cidr") add("naabu_scan", { host: normalized.split("/")[0], top_ports: "100" }, "portas comuns no host (expanda para CIDR com shell/naabu se autorizado)");
      else add("naabu_scan", { host: hostTarget, top_ports: "100" }, "portas TCP comuns (rápido); use port_scan/nmap para serviços");
      if (kind !== "ip" && kind !== "cidr") add("tls_scan", { host: dom ?? hostTarget, port: 443 }, "SANs, expiração e misconfigurações TLS");
      add("http_probe", { urls: [url ?? `https://${kind === "domain" ? normalized : normalized}`] }, "status, título, headers e tech");
      if (goal !== "recon") {
        add("recon_urls", { target: dom ?? normalized, sources: ["wayback", "gau", "katana"], filter: "params" }, "URLs históricas e parâmetros (recon completo)");
        if (kind === "url") add("katana_crawl", { url: normalized, js_crawl: true, depth: 2 }, "crawl de endpoints e JS");
        if (has("wordpress")) add("ffuf_scan", { url: `${url ?? `https://${normalized}`}/wp-content/plugins/FUZZ`, wordlist: "common" }, "plugins WordPress (WordPress detectado)");
        if (has("swagger/openapi") || /\/(swagger|openapi|api-docs)/i.test(raw)) add("openapi_parse", { source: /\/(swagger|openapi|api-docs)/i.test(raw) ? raw : `${url ?? `https://${normalized}`}/swagger/v1/swagger.json` }, "extrair endpoints/schemas da especificação OpenAPI");
        if (has("graphql") || /\/graphql\b/i.test(raw)) add("graphql_introspect", { url: /\/(graphql|gql)\b/i.test(raw) ? raw : `${url ?? `https://${normalized}`}/graphql` }, "introspecção GraphQL (queries/mutations)");
        if (has("next.js") || has("react") || has("angular") || has("vue")) add("browser_render", { url: url ?? `https://${normalized}` }, "stack SPA/JS: renderizar e capturar XHR/DOM");
        add("feroxbuster_scan", { url: url ?? `https://${normalized}`, wordlist: has("wordpress") ? "common" : "raft-small", depth: 2 }, "descoberta de conteúdo/diretórios");
        add("x8_scan", { url: url ?? `https://${normalized}` }, "parâmetros ocultos (query/body)");
        add("nuclei_scan", { target: url ?? `https://${normalized}`, tags: has("wordpress") ? ["wordpress", "cve", "exposure", "misconfig"] : ["cve", "exposure", "misconfig"] }, "CVEs/exposições/misconfigs com templates");
        if (goal === "full" || goal === "vuln") {
          add("dalfox_scan", { url: url ?? `https://${normalized}`, skip_bav: true }, "XSS nos parâmetros");
          add("sqlmap_scan", { url: url ?? `https://${normalized}`, level: 1, risk: 1 }, "SQLi com risco baixo");
          add("secret_scan", { url: url ?? `https://${normalized}` }, "segredos em HTML/JS da página inicial");
          add("browser_render", { url: url ?? `https://${normalized}`, screenshot: true }, "screenshot/evidência e XHR");
        }
      }
    } else {
      add("health", {}, "verifique tools disponíveis e configuração");
      add("playbook", { name: "bug_bounty" }, "escolha um playbook (recon, web, api, bug_bounty, cve, secrets)");
    }

    let playbookName: string = "bug_bounty";
    if (kind === "repo") playbookName = "secrets";
    else if (kind === "url" && (has("swagger/openapi") || has("graphql") || /\/(api|v\d+|graphql|swagger)\b/i.test(raw))) playbookName = "api";
    else if (kind === "url" && goal !== "recon") playbookName = "web";
    else if (goal === "recon") playbookName = "recon";

    return jsonResult({
      target: raw,
      kind,
      normalized,
      private: priv,
      scope,
      tech,
      probe: probeResult,
      goal,
      playbook: playbookName,
      steps,
      next_tools: [...new Set(steps.map((s) => s.tool))],
      notes: [
        scope.configured ? `Escopo ativo: ${scope.scope.join(", ")} — tools de rede recusam alvos fora dele.` : "Sem HUNTER_SCOPE configurado: mantenha os testes dentro do escopo autorizado do programa.",
        "Scans longos: job_start + job_status/job_output/job_stop (não bloqueiam o sandbox).",
        "Resultados repetidos de DNS/HTTP/CVE ficam em cache (cache_stats/cache_clear).",
      ],
    });
  },
});

export const INTEL_TOOLS = [health, toolInventory, cacheStatsTool, cacheClearTool, scopeCheckTool, playbook, planTarget];
