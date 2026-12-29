import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { codeMcpServer } from "@cloudflare/codemode/mcp";
import { ALL_TOOLS } from "./tools/index.js";
import { errorResult } from "./util/result.js";
import { NodeVmExecutor } from "./executor/node-sandbox.js";
import { WORKSPACE_ROOT } from "./config.js";

/**
 * Descrição da tool `code` (interface única vista pelo agente cliente).
 * Contrato dos testes de aceite: precisa citar as 15 tools, o namespace
 * `codemode`, o marcador de truncamento e o acesso via content[0].text.
 * {{types}}/{{example}} são substituídos pelo @cloudflare/codemode.
 */
const CODE_DESCRIPTION = `Interface CODE-MODE do MCP Hunter: em vez de chamar 15 tools separadas, você escreve UM script JavaScript/TypeScript que orquestra as tools nativas do Hunter pelo objeto \`codemode\` e devolve um JSON consolidado.

Métodos disponíveis em \`codemode\` (cada um recebe um objeto de argumentos e devolve um resultado MCP — leia o payload com JSON.parse((await codemode.<tool>(args)).content[0].text); em erro de negócio o texto traz {"error": "..."} e isError=true):

BASE (7): shell_exec (comando shell no Debian isolado; retorna stdout/stderr/exitCode/signal/timedOut/durationMs/truncated), fs_read (lê linhas de arquivo do workspace), fs_write (grava arquivo no workspace), fs_list (lista diretório do workspace com profundidade), http_request (requisição HTTP com redirects/headers/body e truncamento por max_body_bytes), json_extract (consulta dot/bracket/[*] em documento JSON), regex_scan (busca por regex com flags gimsu).
ADOPT (8): subdomain_enum (subdomínios de um domínio), dns_enum (registros DNS A/AAAA/MX/NS/TXT/... via dig), port_scan (portas TCP abertas via nmap), http_probe (sonda liveness HTTP em lote), wayback_urls (URLs históricas do domínio), dir_bust (fuzzing de diretórios via dirb com wordlist), tech_fingerprint (tecnologias do alvo via whatweb), cve_lookup (detalhes de um CVE-AAAA-NNNN).

{{types}}

{{example}}

Notas: respostas longas são cortadas com o marcador --- TRUNCATED ---; TODO log do servidor vai para stderr (stdout é 100% JSON-RPC via stdio); argumentos fora do schema Zod de cada tool interrompem o script com mensagem "Error: ..." (com too_big/too_small/invalid enum conforme o campo); timeout do sandbox configurável por HUNTER_SANDBOX_TIMEOUT_MS (default 120000ms).`;

export async function createHunterServer(): Promise<McpServer> {
  // Servidor upstream com o catálogo completo (15 tools, schemas Zod).
  const upstream = new McpServer({ name: "hunter-upstream", version: "1.0.0" });
  for (const tool of ALL_TOOLS) {
    upstream.registerTool(
      tool.name,
      { description: tool.description, inputSchema: tool.shape },
      async (args) => {
        try {
          return await tool.run(args as never);
        } catch (err) {
          // Nenhuma exceção deve vazar do handler: vira erro de negócio em JSON.
          return errorResult(err instanceof Error ? err.message : String(err));
        }
      },
    );
  }
  // Envolve com codeMcpServer: o cliente só vê a tool única `code`.
  return await codeMcpServer({
    server: upstream,
    executor: new NodeVmExecutor(),
    description: CODE_DESCRIPTION,
  });
}

export async function main(): Promise<void> {
  const server = await createHunterServer();
  await server.connect(new StdioServerTransport());
  console.error(
    `[hunter] MCP Hunter pronto via stdio — tool única \`code\` (codemode sobre ${ALL_TOOLS.length} tools upstream); workspace: ${WORKSPACE_ROOT}`,
  );
}
