import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { z } from "zod";
import { ALL_TOOLS } from "./tools/index.js";
import { NodeVmExecutor } from "./executor/node-sandbox.js";
import { WORKSPACE_ROOT } from "./config.js";

/**
 * Descrição da tool `code` (interface única vista pelo agente cliente).
 * Contrato dos testes de aceite: precisa citar as 15 tools originais, o namespace
 * `codemode`, o marcador de truncamento e o acesso via content[0].text.
 * Catálogo compacto escrito à mão (sem {{types}}) para caber no contexto dos agentes.
 */
const CODE_DESCRIPTION = `Interface CODE-MODE do MCP Hunter v2: você escreve UM script JavaScript/TypeScript que orquestra ${ALL_TOOLS.length} tools pelo objeto \`codemode\` e devolve um JSON consolidado. Cada chamada devolve um resultado MCP: leia o payload com JSON.parse((await codemode.<tool>(args)).content[0].text); em erro de negócio o texto traz {"error":"..."} e isError=true. Retornos são JSON; respostas muito longas são cortadas com --- TRUNCATED ---. Tools de rede respeitam HUNTER_SCOPE/HUNTER_BLOCK_PRIVATE (use scope_check) e as de leitura têm cache (cache_stats/cache_clear). Logs do servidor vão só para stderr.

declare const codemode: {
  // BASE (7)
  shell_exec(i:{command:string; cwd?:string; timeout_ms?:number; max_output_bytes?:number}): Promise<ToolResult>; // stdout/stderr/exitCode/timedOut
  fs_read(i:{path:string; start_line?:number; end_line?:number}): Promise<ToolResult>;
  fs_write(i:{path:string; content:string; append?:boolean}): Promise<ToolResult>;
  fs_list(i:{path?:string; depth?:number}): Promise<ToolResult>;
  http_request(i:{url:string; method?:"GET"|"POST"|"PUT"|"PATCH"|"DELETE"|"HEAD"|"OPTIONS"; headers?:Record<string,string>; body?:string; timeout_ms?:number; max_body_bytes?:number}): Promise<ToolResult>; // {status,headers,body,finalUrl}
  json_extract(i:{json:string; path:string; default?:any}): Promise<ToolResult>;
  regex_scan(i:{text:string; pattern:string; flags?:string; limit?:number; unique?:boolean}): Promise<ToolResult>;
  // RECON CLÁSSICO (8)
  subdomain_enum(i:{domain:string; sources?:("subfinder"|"assetfinder"|"chaos"|"crtsh")[]; limit?:number; timeout_ms?:number}): Promise<ToolResult>;
  dns_enum(i:{domain:string; types?:string[]; brute?:boolean; timeout_ms?:number}): Promise<ToolResult>;
  port_scan(i:{target:string; ports?:string; timeout_ms?:number}): Promise<ToolResult>; // nmap/masscan/connect
  http_probe(i:{urls:string|string[]; timeout_ms?:number; user_agent?:string}): Promise<ToolResult>; // httpx/curl/fetch
  wayback_urls(i:{domain:string; limit?:number; timeout_ms?:number}): Promise<ToolResult>;
  dir_bust(i:{url:string; wordlist?:string; extensions?:string[]; timeout_ms?:number}): Promise<ToolResult>; // dirb
  tech_fingerprint(i:{url:string; timeout_ms?:number; user_agent?:string}): Promise<ToolResult>; // whatweb
  cve_lookup(i:{cve_id:string; timeout_ms?:number}): Promise<ToolResult>; // NVD cru
  // SCANNERS CLI (18) — wrappers estruturados (JSON normalizado)
  nuclei_scan(i:{target:string; severity?:string[]; tags?:string[]; exclude_tags?:string[]; templates?:string[]; rate_limit?:number; concurrency?:number; headers?:Record<string,string>; max_results?:number; timeout_ms?:number}): Promise<ToolResult>;
  katana_crawl(i:{url:string; depth?:number; js_crawl?:boolean; headless?:boolean; known_files?:boolean; headers?:Record<string,string>; max_urls?:number; timeout_ms?:number}): Promise<ToolResult>;
  ffuf_scan(i:{url:string; wordlist?:string; method?:string; headers?:Record<string,string>; data?:string; extensions?:string[]; match_codes?:string; filter_codes?:string; filter_size?:string; threads?:number; rate?:number; max_results?:number; timeout_ms?:number}): Promise<ToolResult>; // url com FUZZ
  feroxbuster_scan(i:{url:string; wordlist?:string; extensions?:string[]; depth?:number; threads?:number; rate_limit?:number; max_results?:number; timeout_ms?:number}): Promise<ToolResult>;
  naabu_scan(i:{host:string; ports?:string; top_ports?:"100"|"1000"|"full"; rate?:number; timeout_ms?:number}): Promise<ToolResult>;
  dnsx_resolve(i:{target:string; types?:string[]; resolvers?:string[]; rate_limit?:number; timeout_ms?:number}): Promise<ToolResult>;
  tls_scan(i:{host:string; port?:number; timeout_ms?:number}): Promise<ToolResult>; // tlsx + fallback node:tls
  dalfox_scan(i:{url:string; method?:"GET"|"POST"; data?:string; cookie?:string; headers?:Record<string,string>; blind?:string; worker?:number; delay?:number; skip_bav?:boolean; timeout_s?:number; max_results?:number; timeout_ms?:number}): Promise<ToolResult>;
  x8_scan(i:{url:string; method?:"GET"|"POST"; body?:string; headers?:Record<string,string>; headers_mode?:boolean; wordlist?:string; concurrency?:number; delay_ms?:number; timeout_s?:number; timeout_ms?:number}): Promise<ToolResult>;
  arjun_scan(i:{url:string; method?:"GET"|"POST"|"JSON"|"XML"; headers?:Record<string,string>; wordlist?:string; threads?:number; rate_limit?:number; timeout_ms?:number}): Promise<ToolResult>;
  gau_urls(i:{target:string; providers?:string[]; max_urls?:number; timeout_ms?:number}): Promise<ToolResult>;
  hakrawler_crawl(i:{url:string; depth?:number; subs?:boolean; unique?:boolean; insecure?:boolean; max_urls?:number; timeout_ms?:number}): Promise<ToolResult>;
  subjs_extract(i:{url:string; timeout_s?:number; max_urls?:number; timeout_ms?:number}): Promise<ToolResult>;
  trufflehog_scan(i:{mode?:"filesystem"|"git"; target?:string; include_unverified?:boolean; concurrency?:number; max_results?:number; timeout_ms?:number}): Promise<ToolResult>;
  secret_scan(i:{text?:string; path?:string; url?:string; max_matches?:number; timeout_ms?:number}): Promise<ToolResult>; // segredos mascarados
  sqlmap_scan(i:{url:string; data?:string; cookie?:string; method?:string; level?:number; risk?:number; technique?:string; dbms?:string; timeout_ms?:number}): Promise<ToolResult>;
  recon_urls(i:{target:string; sources?:("wayback"|"gau"|"katana"|"subjs"|"hakrawler")[]; filter?:"all"|"params"|"js"; max_urls?:number; timeout_ms?:number}): Promise<ToolResult>;
  gowitness_shot(i:{url:string; file?:string; timeout_ms?:number}): Promise<ToolResult>; // screenshot Chromium -> screenshots/
  // JOBS EM BACKGROUND (5) — scans longos sem bloquear o sandbox
  job_start(i:{command:string; cwd?:string; label?:string; timeout_ms?:number; max_output_bytes?:number}): Promise<ToolResult>; // {job_id}
  job_status(i:{job_id:string; tail_bytes?:number}): Promise<ToolResult>; job_output(i:{job_id:string; offset?:number; max_bytes?:number}): Promise<ToolResult>; job_list(i:{limit?:number; status?:string}): Promise<ToolResult>; job_stop(i:{job_id:string}): Promise<ToolResult>;
  // BROWSER (1) — Chromium headless via CDP (SPA/JS, XHR, console, screenshot)
  browser_render(i:{url:string; wait_ms?:number; timeout_ms?:number; full_page?:boolean; screenshot?:boolean; screenshot_path?:string; actions?:({type:"click";selector:string}|{type:"type";selector:string;text:string}|{type:"press";key:string}|{type:"wait";ms:number}|{type:"scroll"})[]; headers?:Record<string,string>; max_text?:number; capture_network?:boolean}): Promise<ToolResult>;
  // INTELIGÊNCIA / PLAYBOOKS / HEALTH (7)
  plan_target(i:{target:string; goal?:"recon"|"web"|"api"|"vuln"|"full"; probe?:boolean}): Promise<ToolResult>; // classifica alvo, tech e sugere steps
  playbook(i:{name?:"recon"|"web"|"api"|"bug_bounty"|"cve"|"secrets"}): Promise<ToolResult>; // sequência recomendada de tools
  health(i:{}): Promise<ToolResult>; tool_inventory(i:{}): Promise<ToolResult>; cache_stats(i:{}): Promise<ToolResult>; cache_clear(i:{prefix?:string}): Promise<ToolResult>; scope_check(i:{target:string}): Promise<ToolResult>;
  // ANÁLISE / CVE / HELPERS (7)
  cve_intel(i:{cve_id:string; include_pocs?:boolean; timeout_ms?:number}): Promise<ToolResult>; // NVD+EPSS+KEV+nuclei templates+searchsploit+PoCs
  openapi_parse(i:{source:string; timeout_ms?:number; max_endpoints?:number}): Promise<ToolResult>; // Swagger/OpenAPI JSON ou YAML (URL/arquivo/texto)
  graphql_introspect(i:{url:string; headers?:Record<string,string>; timeout_ms?:number; max_fields?:number}): Promise<ToolResult>;
  jwt_analyze(i:{token:string}): Promise<ToolResult>; // decodifica/flagra alg none, exp, claims
  hash_identify(i:{hash:string}): Promise<ToolResult>; encode_decode(i:{op:"url_encode"|"url_decode"|"base64_encode"|"base64_decode"|"base64url_encode"|"base64url_decode"|"hex_encode"|"hex_decode"|"html_encode"|"html_decode"|"rot13"|"json_escape"|"json_unescape"|"unicode_escape"|"unicode_unescape"; text:string}): Promise<ToolResult>;
  payloads(i:{category?:"sqli"|"xss"|"lfi"|"ssrf"|"ssti"|"xxe"|"open_redirect"|"command_injection"|"nosql"|"crlf"|"prototype_pollution"; context?:string}): Promise<ToolResult>;
};

Exemplo: async () => { const p = JSON.parse((await codemode.plan_target({ target: "https://alvo.example", goal: "full" })).content[0].text); const j = JSON.parse((await codemode.job_start({ command: "nuclei -u https://alvo.example -jsonl -o /workspace/nuclei.jsonl", label: "nuclei" })).content[0].text); return { plan: p.next_tools, job: j.job_id }; }

Notas: ferramentas pesadas (nuclei, sqlmap, ffuf, arjun, trufflehog) podem rodar via job_start/job_status/job_output/job_stop para passar do timeout do sandbox sem bloquear; wordlists preset: common, raft-small, directory-small, directory-medium, directory-big, api, oneforall; timeout do sandbox configurável por HUNTER_SANDBOX_TIMEOUT_MS (default 120000ms) — jobs não sofrem esse timeout. Respostas de tools de rede vêm com cache; para dados frescos use cache_clear. Args fora do schema Zod interrompem o script com "Error: ...".`;

const MAX_RESPONSE_CHARS = 24_000;

function shrinkOnce(v: unknown, depth = 0): unknown {
  if (depth > 8) return "[depth limit]";
  if (typeof v === "string") return v.length > 600 ? `${v.slice(0, Math.max(300, Math.floor(v.length / 2)))}…[TRUNCATED]` : v;
  if (Array.isArray(v)) {
    if (v.length > 15) {
      const keep = Math.max(5, Math.floor(v.length / 2));
      return [...v.slice(0, keep).map((x) => shrinkOnce(x, depth + 1)), { truncated: true, omitted: v.length - keep }];
    }
    return v.map((x) => shrinkOnce(x, depth + 1));
  }
  if (v && typeof v === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, val] of Object.entries(v as Record<string, unknown>)) {
      out[k] = typeof val === "string" && val.length > 250 ? `${val.slice(0, Math.max(120, Math.floor(val.length / 2)))}…[TRUNCATED]` : Array.isArray(val) && val.length > 10 ? shrinkOnce(val, depth + 1) : val && typeof val === "object" ? shrinkOnce(val, depth + 1) : val;
    }
    return out;
  }
  return v;
}

/** Mantém a resposta dentro de ~24k chars (JSON válido), reduzindo strings/arrays como o codeMcpServer faz. */
function responseText(value: unknown): string {
  let cur: unknown = value === undefined ? null : value;
  let text = JSON.stringify(cur, null, 2) ?? "null";
  if (text.length <= MAX_RESPONSE_CHARS) return text;
  text = JSON.stringify(cur) ?? "null";
  if (text.length <= MAX_RESPONSE_CHARS) return text;
  for (let pass = 0; pass < 24 && text.length > MAX_RESPONSE_CHARS; pass += 1) {
    cur = shrinkOnce(cur, 0);
    const compact = JSON.stringify(cur);
    if (compact === undefined) break;
    text = compact;
  }
  if (text.length <= MAX_RESPONSE_CHARS) return text;
  return JSON.stringify({ truncated: true, note: "resposta excedeu o limite; reduza max_results/limites", preview: text.slice(0, MAX_RESPONSE_CHARS - 400) });
}

/** Converte CallToolResult em valor "plano" para o sandbox (mesma semântica do unwrapMcpResult do codemode). */
function unwrapResult(result: CallToolResult): unknown {
  if (result.isError) {
    const text = result.content.filter((c): c is { type: "text"; text: string } => c.type === "text").map((c) => c.text).join("\n") || "Tool call failed";
    throw new Error(text);
  }
  const texts = result.content.filter((c): c is { type: "text"; text: string } => c.type === "text");
  if (result.content.length > 0 && texts.length === result.content.length) {
    const text = texts.map((c) => c.text).join("\n");
    try {
      return JSON.parse(text);
    } catch {
      return text;
    }
  }
  return result;
}

export async function createHunterServer(): Promise<McpServer> {
  const server = new McpServer({ name: "codemode", version: "2.0.0" });
  const executor = new NodeVmExecutor();
  // As funções do sandbox chamam as tools diretamente (sem o Client MCP intermediário do codeMcpServer,
  // que impunha o timeout padrão de 60s do SDK por chamada e cortava scans legítimos de 1–2 min).
  const fns: Record<string, (args: unknown) => Promise<unknown>> = {};
  for (const tool of ALL_TOOLS) {
    const run = tool.run as unknown as (args: unknown) => Promise<CallToolResult>;
    const schema = z.object(tool.shape);
    fns[tool.name] = async (args: unknown) => {
      // Mesma validação Zod que o SDK fazia na tool upstream (agora que chamamos run() diretamente).
      const parsed = schema.safeParse(args ?? {});
      if (!parsed.success) {
        const detail = parsed.error.issues.map((i) => `${i.path.join(".") || "(root)"}: ${i.message}`).join("; ");
        throw new Error(`Input validation error: Invalid arguments for tool ${tool.name}: ${detail}`);
      }
      const res = await run(parsed.data);
      return unwrapResult(res);
    };
  }
  server.registerTool(
    "code",
    {
      description: CODE_DESCRIPTION,
      inputSchema: { code: z.string().describe("JavaScript async arrow function to execute") },
    },
    async ({ code }) => {
      const result = await executor.execute(code, [{ name: "codemode", fns }]);
      if (result.error !== undefined) {
        return { content: [{ type: "text" as const, text: `Error: ${result.error}` }], isError: true };
      }
      return { content: [{ type: "text" as const, text: responseText(result.result) }] };
    },
  );
  return server;
}

export async function main(): Promise<void> {
  const server = await createHunterServer();
  await server.connect(new StdioServerTransport());
  console.error(
    `[hunter] MCP Hunter v2 pronto via stdio - tool única \`code\` (codemode sobre ${ALL_TOOLS.length} tools upstream); workspace: ${WORKSPACE_ROOT}`,
  );
}
