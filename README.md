# MCP Hunter

Servidor MCP chamado **Hunter**: um catálogo de 15 ferramentas (shell em Debian
isolado, arquivos no workspace, HTTP, utilitários de recon) agregado em uma
interface enxuta de uma única tool `code`, via
[`@cloudflare/codemode`](https://www.npmjs.com/package/@cloudflare/codemode)
(`codeMcpServer`). O agente cliente escreve TypeScript que chama as tools;
o código roda numa sandbox `node:vm` e cada tool executa isolada dentro de um
container **Debian bookworm**, devolvendo só stdout/stderr relevante.

```
cliente MCP (Claude Desktop / Cursor / CLI)
   └─ stdio JSON-RPC → index.ts → codeMcpServer()
         ├─ sandbox node:vm (código TypeScript do agente)
         └─ tools upstream ×15 → shell_exec dentro do container Debian
```

## Estrutura

```
hunter/
├── package.json          # ESM + TypeScript; deps: codemode, mcp/sdk, zod
├── tsconfig.json         # NodeNext, strict, outDir dist/
├── Dockerfile            # debian:bookworm-slim multi-stage + toolchain Go
├── docker-compose.yml    # serviço stdio (stdin_open, tty:false, init:true)
├── workspace/            # volume montado em /workspace (fs_read/fs_write)
└── src/
    ├── index.ts          # entrypoint: transporte stdio
    ├── server.ts         # registra as 15 tools + codeMcpServer()
    ├── config.ts         # env (HUNTER_WORKSPACE, timeouts, limites)
    ├── executor/node-sandbox.ts  # roda o código do agente; re-empacota resultados
    ├── tools/            # 7 base + 8 ADOPT (schemas Zod)
    └── util/             # workspace, exec, net, result
scripts/smoke.mjs         # smoke ponta a ponta via stdio (cliente MCP real)
test/                     # suíte Vitest (base, ADOPT com CLI mockada, fallbacks reais, sandbox, integração MCP)
```

## Ferramentas expostas (15)

A tool visível ao cliente é **uma só**, `code`. Dentro dela, estas 15 estão
disponíveis:

| Tool | O que faz | CLIs usados |
|---|---|---|
| `shell_exec` | comando shell no Debian (timeout mata o grupo do processo) | bash |
| `fs_read` / `fs_write` / `fs_list` | ler/gravar/listar arquivos do workspace | — |
| `http_request` | requisição HTTP (segue redirects, cap de bytes) | curl |
| `json_extract` | extrair campo por dot-path/`[*]` | jq |
| `regex_scan` | varrer texto/URL com regex (allowlist de flags) | grep |
| `subdomain_enum` | subdomínios (multi-fonte) | subfinder, assetfinder, chaos |
| `dns_enum` | registros DNS (A/AAAA/CNAME/MX/NS/TXT/SOA + brute opcional) | dig (fallback node:dns) |
| `port_scan` | portas TCP de um alvo | nmap, masscan (fallback connect-scan) |
| `http_probe` | sondar URLs vivas + títulos (lote) | httpx, curl (fallback fetch) |
| `wayback_urls` | URLs históricas do domínio | gau, waybackurls (fallback API CDX) |
| `dir_bust` | descoberta de diretórios | dirb (fallback fetch) |
| `tech_fingerprint` | tecnologias do alvo | whatweb (fallback headers/HTML) |
| `cve_lookup` | buscar CVEs na NVD API v2 | curl (fallback fetch) |

Build/instalação dos CLIs: ver `Dockerfile` (lista editável via
`--build-arg APT_PACKAGES="..."`).

## Build e execução

### 1) Local (host)

```bash
cd hunter
npm install
npm run build          # tsc → dist/
HUNTER_WORKSPACE=./workspace node dist/index.js
```

### 2) Docker (Debian isolado — recomendado)

```bash
cd hunter
mkdir -p workspace && touch workspace/.gitkeep
docker compose build                 # imagem hunter-mcp:latest
docker compose run --rm hunter       # stdio: o cliente conecta via docker run -i
```

Smoke test ponta a ponta (cliente MCP real via stdio, contra `dist/index.js`;
alvos seguros: workspace temporário e servidores locais):

```bash
npm run build && node scripts/smoke.mjs
```

Dentro do container, o equivalente é `docker compose run --rm hunter node scripts/smoke.mjs`.

## Conectar ao cliente (JSON pronto)

**Claude Desktop / Cursor** — `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "hunter": {
      "command": "docker",
      "args": [
        "run", "-i", "--rm",
        "-v", "/caminho/absoluto/hunter/workspace:/workspace",
        "hunter-mcp:latest"
      ]
    }
  }
}
```

Substitua `/caminho/absoluto/hunter/workspace` pelo caminho real da sua máquina.

**MCP CLI** (inspeção/teste rápido):

```bash
npx @modelcontextprotocol/inspector docker run -i --rm \
  -v "$PWD/hunter/workspace:/workspace" hunter-mcp:latest
```

Variáveis de runtime (nunca na imagem): `HUNTER_WORKSPACE`, `SHELL_DEFAULT_TIMEOUT_MS`
(também `HUNTER_SHELL_TIMEOUT_MS`), `SHELL_MAX_TIMEOUT_MS`, `SHELL_MAX_OUTPUT_BYTES`,
`HTTP_DEFAULT_TIMEOUT_MS`, `HTTP_MAX_TIMEOUT_MS`, `HTTP_DEFAULT_MAX_BODY_BYTES`,
`HTTP_MAX_BODY_BYTES`, `HTTP_MAX_REDIRECTS`, `WAYBACK_DEFAULT_LIMIT`, `WAYBACK_MAX_LIMIT`,
`HUNTER_SANDBOX_TIMEOUT_MS`, `NVD_API_KEY` (opcional) e credenciais opcionais
(`SHODAN_API_KEY`, `CENSYS_API_ID`, `CENSYS_API_SECRET`, `CHAOS_KEY`, `GITHUB_TOKEN`,
`BBRF_SERVER`, `BBRF_KEY`).

## Baixar o projeto pela rede local (LAN)

Para distribuir este diretório `hunter/` na LAN em um único arquivo:

```bash
cd <raiz-do-projeto>
zip -r hunter.zip hunter
mkdir -p dist_download && mv hunter.zip dist_download/
IP=$(hostname -I | awk '{print $1}')
nohup python3 -m http.server 8000 --bind 0.0.0.0 --directory dist_download/ >/dev/null 2>&1 &
curl -sI "http://127.0.0.1:8000/hunter.zip" | head -1     # esperado: HTTP/1.0 200 OK
# no navegador de outra máquina da LAN:
#   http://<IP-LAN>:8000/hunter.zip
```

(Se a porta 8000 estiver ocupada, use 8080 e depois 8888.)

## Testes

QA automatizado (Vitest — base, ADOPT com CLIs mockadas, fallbacks reais com
servidores locais, sandbox/isolamento, integração MCP via InMemoryTransport):

```bash
npm run typecheck
npm run build
npm test                 # 52 testes
node scripts/smoke.mjs   # smoke ponta a ponta via stdio
```

Os testes não precisam de rede externa nem de CLIs de recon instalados: os
caminhos de CLI são cobertos com mocks e os fallbacks nativos rodam contra
servidores HTTP/TCP efêmeros em 127.0.0.1.

Se o diretório `acceptance/` (suíte externa na raiz do projeto) estiver
presente, rode também `sh acceptance/run.sh` com o servidor compilado.
