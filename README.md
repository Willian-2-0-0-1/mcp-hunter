# MCP Hunter

Servidor MCP chamado **Hunter v2**: um catálogo de **53 ferramentas** (shell em Debian
isolado, arquivos no workspace, HTTP, recon clássico, scanners CLI, jobs em background,
browser Chromium via CDP, inteligência de alvo/CVE e helpers de análise) agregado em uma
interface enxuta de uma única tool `code` (code-mode). O agente cliente escreve um script
JavaScript/TypeScript que chama `codemode.<tool>(args)`; o código roda numa sandbox
`node:vm` e cada tool executa isolada dentro de um container **Debian bookworm**,
devolvendo só JSON relevante. O mesmo design de tool única foi mantido (evita 151 tools
no contexto como no HexStrike), mas sem o limite de 60 s por chamada do proxy
`codeMcpServer` original.

```
cliente MCP (Claude Desktop / Cursor / Orkaro / CLI)
   └─ stdio JSON-RPC → index.ts → server.ts (tool única `code`)
         ├─ sandbox node:vm (script do agente; timeout HUNTER_SANDBOX_TIMEOUT_MS)
         └─ 53 tools (BASE 7 + ADOPT 8 + v2 38) → CLIs/Chromium/APIs dentro do container
```

## Hunter v2 — novidades

| Grupo | Tools |
|---|---|
| Base (7) | `shell_exec`, `fs_read`, `fs_write`, `fs_list`, `http_request`, `json_extract`, `regex_scan` |
| Recon clássico (8) | `subdomain_enum`, `dns_enum`, `port_scan`, `http_probe`, `wayback_urls`, `dir_bust`, `tech_fingerprint`, `cve_lookup` |
| Scanners CLI (18) | `nuclei_scan`, `katana_crawl`, `ffuf_scan`, `feroxbuster_scan`, `naabu_scan`, `dnsx_resolve`, `tls_scan`, `dalfox_scan`, `x8_scan`, `arjun_scan`, `gau_urls`, `hakrawler_crawl`, `subjs_extract`, `trufflehog_scan`, `secret_scan`, `sqlmap_scan`, `recon_urls`, `gowitness_shot` |
| Jobs (5) | `job_start`, `job_status`, `job_output`, `job_list`, `job_stop` — comandos em background com log em `jobs/<id>.log`, independentes do timeout do sandbox |
| Browser (1) | `browser_render` — Chromium headless via CDP: DOM renderizado (SPA/JS), links/formulários/scripts, XHR/fetch, console, screenshot, ações (`click`, `type`, `press`, `wait`, `scroll`) |
| Inteligência (7) | `plan_target` (classifica alvo, faz probe rápido de tech e sugere steps), `playbook` (recon, web, api, bug_bounty, cve, secrets), `health`, `tool_inventory`, `cache_stats`, `cache_clear`, `scope_check` |
| Análise (7) | `cve_intel` (NVD + EPSS + CISA KEV + templates nuclei + searchsploit + PoCs GitHub), `openapi_parse` (JSON/YAML), `graphql_introspect`, `jwt_analyze`, `hash_identify`, `encode_decode`, `payloads` |

Infraestrutura transversal:

- **Cache LRU+TTL** (`HUNTER_CACHE=0` desliga; `HUNTER_CACHE_TTL_MS` default 600000; `HUNTER_CACHE_MAX_ENTRIES` default 500) nas tools de leitura/recon (`dns_enum`, `subdomain_enum`, `wayback_urls`, `http_probe`, `tech_fingerprint`, `cve_lookup`, `cve_intel`, `dnsx_resolve`, `tls_scan`, `nuclei_scan`, `katana_crawl`, `gau_urls`).
- **Rate limit/cooldown**: concorrência global (`HUNTER_MAX_CONCURRENCY`, default 4) e por host (`HUNTER_HOST_CONCURRENCY`, default 2); respostas 429/503 com `Retry-After` colocam o host em cooldown e `http_request` avisa em vez de insistir.
- **Scope guard**: `HUNTER_SCOPE="example.com,*.corp.example.com,10.0.0.0/16"` permite só esses alvos nas tools de rede; `HUNTER_BLOCK_PRIVATE=1` bloqueia loopback/privados. Sem essas envs nada muda (compatível com uso local).
- **Jobs**: `job_start({command,label?,timeout_ms?,max_output_bytes?})` devolve `job_id`; `job_status` traz status/tail; `job_output` pagina o log por offset; `job_stop` mata a árvore. Defaults: timeout 15 min (`HUNTER_JOB_TIMEOUT_MS`), log 2 MB (`HUNTER_JOB_MAX_OUTPUT_BYTES`).
- **Timeout das tools**: defaults ficam ≤90 s para caber no sandbox de 120 s (`HUNTER_SANDBOX_TIMEOUT_MS`); para scans mais longos use `job_start` (ex.: `nuclei -u … -jsonl -o /workspace/nuclei.jsonl`).
- **Wordlists**: presets `common`, `raft-small`, `directory-small`, `directory-medium`, `directory-big`, `api`, `oneforall` (SecLists/OneListForAll já na imagem) ou arquivo dentro do workspace.
- **QA**: `npm test` (vitest, 74 testes) e `node scripts/qa-v2.mjs` (19 checks ponta a ponta contra a imagem Docker `hunter-mcp:latest`, com alvo HTTP local, Chromium real, nuclei/ffuf/ferox/naabu/dnsx/tlsx/dalfox/x8/arjun/sqlmap/trufflehog etc.).

Exemplo de script code-mode:

```js
async () => {
  const plan = JSON.parse((await codemode.plan_target({ target: "https://alvo.example", goal: "full" })).content[0].text);
  const job = JSON.parse((await codemode.job_start({ command: "nuclei -u https://alvo.example -jsonl -o /workspace/nuclei.jsonl", label: "nuclei" })).content[0].text);
  const page = JSON.parse((await codemode.browser_render({ url: "https://alvo.example", screenshot: true })).content[0].text);
  return { next: plan.next_tools, job: job.job_id, title: page.title, forms: page.forms.length };
}
```

As seções abaixo descrevem o desenho original (v1, 15 tools); os mesmos contratos continuam
válidos para as tools base/ADOPT e os testes de integração.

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
| `subdomain_enum` | subdomínios (multi-fonte), sem hits de DNS curinga | subfinder, assetfinder, chaos |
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
