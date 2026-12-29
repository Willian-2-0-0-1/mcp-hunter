import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import type { z } from "zod";
import type { HunterTool } from "./types.js";
import { shellExec } from "./shell.js";
import { fsRead, fsWrite, fsList } from "./fs.js";
import { httpRequest } from "./http.js";
import { jsonExtract, regexScan } from "./utils.js";
import { ADOPT_TOOLS, subdomainEnum, dnsEnum, portScan, httpProbe, waybackUrls, dirBust, techFingerprint, cveLookup } from "./adopt.js";
import { JOB_TOOLS } from "./jobs.js";
import { CLI_TOOLS } from "./cli-tools.js";
import { BROWSER_TOOLS } from "./browser.js";
import { INTEL_TOOLS } from "./intel.js";
import { ANALYSIS_TOOLS } from "./analysis.js";
import { errorResult } from "../util/result.js";
import { checkScope } from "../util/scope.js";
import { memoize } from "../util/cache.js";

/** Checagem de escopo e cache aplicadas de fora, sem alterar a implementação original das tools. */
function withPolicy<S extends z.ZodRawShape>(
  tool: HunterTool,
  opts: { targets?: (args: Record<string, any>) => string[]; cacheTtlMs?: number },
): HunterTool {
  const inner = tool.run as unknown as (args: any) => Promise<CallToolResult>;
  return {
    ...tool,
    run: async (args: any) => {
      if (opts.targets) {
        for (const t of opts.targets(args)) {
          const d = checkScope(t);
          if (!d.allowed) return errorResult(d.reason ?? `alvo fora do escopo: ${t}`, { target: t, scope: d.scope });
        }
      }
      if (opts.cacheTtlMs) return await memoize([tool.name, args], opts.cacheTtlMs, () => inner(args));
      return await inner(args);
    },
  } as unknown as HunterTool;
}

const asString = (v: unknown): string[] => (Array.isArray(v) ? v.map(String) : v === undefined || v === null ? [] : [String(v)]);

const POLICY: Record<string, { targets?: (args: Record<string, any>) => string[]; cacheTtlMs?: number }> = {
  subdomain_enum: { targets: (a) => asString(a.domain), cacheTtlMs: 10 * 60_000 },
  dns_enum: { targets: (a) => asString(a.domain), cacheTtlMs: 5 * 60_000 },
  port_scan: { targets: (a) => asString(a.target), cacheTtlMs: 5 * 60_000 },
  http_probe: { targets: (a) => asString(a.urls), cacheTtlMs: 5 * 60_000 },
  wayback_urls: { targets: (a) => asString(a.domain), cacheTtlMs: 10 * 60_000 },
  dir_bust: { targets: (a) => asString(a.url), cacheTtlMs: 10 * 60_000 },
  tech_fingerprint: { targets: (a) => asString(a.url), cacheTtlMs: 10 * 60_000 },
  cve_lookup: { cacheTtlMs: 24 * 3600_000 },
  nuclei_scan: { cacheTtlMs: 30 * 60_000 },
  katana_crawl: { cacheTtlMs: 10 * 60_000 },
  gau_urls: { cacheTtlMs: 30 * 60_000 },
  tls_scan: { cacheTtlMs: 10 * 60_000 },
  dnsx_resolve: { cacheTtlMs: 5 * 60_000 },
};

/** Catálogo completo do Hunter: base (7) + ADOPT (8) + jobs, wrappers CLI, browser, inteligência e análise. */
const RAW_TOOLS: HunterTool[] = [
  shellExec,
  fsRead,
  fsWrite,
  fsList,
  httpRequest,
  jsonExtract,
  regexScan,
  ...ADOPT_TOOLS,
  ...JOB_TOOLS,
  ...CLI_TOOLS,
  ...BROWSER_TOOLS,
  ...INTEL_TOOLS,
  ...ANALYSIS_TOOLS,
];

export const ALL_TOOLS: HunterTool[] = RAW_TOOLS.map((t) => (POLICY[t.name] ? withPolicy(t, POLICY[t.name]) : t));

// Mantém os exports originais para testes/consumidores que importam direto.
export { subdomainEnum, dnsEnum, portScan, httpProbe, waybackUrls, dirBust, techFingerprint, cveLookup };
export type { HunterTool } from "./types.js";
export { defineTool } from "./types.js";
