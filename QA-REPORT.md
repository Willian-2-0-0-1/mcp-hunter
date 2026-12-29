# QA Report — MCP Hunter

Data: 2026-12-27 · Escopo: revisão de código + correção de gaps + suíte de testes automatizada.

## Gaps encontrados e corrigidos

### Crítico (build quebrado)
1. **`src/tools/adopt.ts` era só um trecho de patch** (4 linhas, `const ua` duplicado, sem `export ADOPT_TOOLS`).
   `tsc` falhava (`TS2451`, `TS2305`) e o projeto não compilava. As 8 tools do bloco ADOPT foram
   implementadas com schemas Zod, CLI principal + fallback honesto:
   - `subdomain_enum`: subfinder / assetfinder / chaos (se `CHAOS_KEY`) + fallback crt.sh.
   - `dns_enum`: A/AAAA/CNAME/MX/NS/TXT/SOA via `dig` com fallback `node:dns`; `brute` opcional.
   - `port_scan`: nmap (`-sT`, funciona sem root) → masscan → connect-scan nativo com concorrência limitada.
   - `http_probe`: httpx (`-json -mc all`) → curl → fetch nativo; preserva ordem e marca URLs mortas.
   - `wayback_urls`: gau → waybackurls → API CDX do Wayback.
   - `dir_bust`: dirb (`-S -r`, `-X` para extensões) → fetch nativo com a mesma wordlist.
   - `tech_fingerprint`: whatweb (`--user-agent`, não `-a`, que era o bug do trecho original) → headers/HTML.
   - `cve_lookup`: NVD API v2 via curl ou fetch, com `NVD_API_KEY` opcional.

### Segurança / isolamento
2. **`resolveInsideWorkspace`**: `rel.startsWith("..")` bloqueava nomes válidos como `..foo`; e não
   bloqueava escape por symlink dentro do workspace. Agora checa fronteira correta + realpath do alvo
   (ou ancestral existente) contra a raiz real; rejeita byte nulo.
3. **Sandbox `node:vm`**: `codeGeneration` (eval/Function/wasm) desligado; a ponte host↔sandbox só
   trafega strings JSON e `console`/`codemode` são criados no próprio realm do sandbox — fecha os
   escapes clássicos `.constructor.constructor("return process")` (coberto por testes). Timeout síncrono
   passa a respeitar `HUNTER_SANDBOX_TIMEOUT_MS` (antes era fixo 15s).
4. **`http_request`**: `arrayBuffer()` lia o body inteiro antes de truncar (memória sem limite) e o
   timeout não era limpo em erro de leitura. Agora lê em streaming até `max_body_bytes`, cancela o
   resto e limpa o timer em `finally`.
5. **`runCommand`**: saída era acumulada por inteiro em memória e só depois cortada (e por caracteres,
   não bytes). Agora o cap em bytes é aplicado durante a coleta. `whichCli` valida o nome do binário.

### Robustez / portabilidade
6. **Windows/local**: `runCommand` e `whichCli` usavam `/bin/bash` fixo (quebravam fora do Linux).
   Agora usam o bash do Git quando presente, com fallback `cmd.exe`/`where`; timeout mata a árvore
   (`taskkill /T /F` no Windows, grupo de processos no POSIX) e há guarda de 2s se os pipes não fecharem.
7. **Config**: envs documentados no README (`SHELL_DEFAULT_TIMEOUT_MS`, `SHELL_MAX_TIMEOUT_MS`,
   `HTTP_DEFAULT_TIMEOUT_MS`, `HTTP_DEFAULT_MAX_BODY_BYTES`) não eram lidos — `http.ts` ainda tinha
   `60_000` literal. Todos ligados (mantendo `HUNTER_SHELL_TIMEOUT_MS` por compatibilidade) +
   `HTTP_MAX_TIMEOUT_MS`, `HTTP_MAX_BODY_BYTES`, `HTTP_MAX_REDIRECTS`, `WAYBACK_*`.
8. **`json_extract`**: caminhos com prefixo `$`/`$.` (ex.: `$.results[0].ip`) não funcionavam; agora
   funcionam. Resolução usa apenas propriedades próprias (não vaza `prototype`/`constructor`).
9. **`regex_scan`**: `flags` retornado agora é o efetivamente aplicado (inclui `g` implícito),
   duplicatas são removidas e o resultado informa `truncated` quando bate no `limit`.
10. **`http_probe` httpx**: falha do binário (inclusive um `httpx` homônimo que não seja o do
    ProjectDiscovery) agora cai para curl/fetch em vez de marcar tudo como morto; `-mc all` garante
    que respostas 404 também apareçam.
11. **Handlers MCP**: exceção inesperada de uma tool vira `{"error": ...}` em JSON (`isError=true`),
    nunca escapa do handler.
12. **`package.json`**: script `test` chamava `vitest run` sem `vitest` instalado e sem testes.
    Adicionado `vitest` (devDependency), `vitest.config.ts` e a suíte em `test/`.
13. **README**: removida referência ao inexistente `scripts/smoke-docker.mjs`; adicionado
    `scripts/smoke.mjs` (cliente MCP real via stdio); envs e fallbacks documentados.

### Docker (encontrados ao construir a imagem de verdade)
14. **`Dockerfile` — download do Node 404**: a URL usava `node-v22.24.0-linux-amd64.tar.xz`, mas o
    nodejs.org publica `node-v22.24.0-linux-x64.tar.xz`. Corrigido (`linux-x64`).
15. **`Dockerfile` — `ghauri` inexistente no PyPI**: `pip install` falhava com
    `No matching distribution found for ghauri` (verificado: 404 no PyPI, como o paramspider já
    documentado). Removido da lista do pip e do loop de symlinks, com justificativa registrada.
16. **`dir_bust` com dirb real**: `dirb -X .php` NÃO testa a palavra pura (só `word.ext`), então
    `/admin` e `/login` sumiam quando havia extensões. Agora a wordlist é expandida
    (`word` + `word.ext`) num arquivo temporário e o dirb roda sem `-X` — mesma semântica do
    fallback fetch. (Bug só apareceu rodando a suíte dentro do container, onde o dirb existe.)

## Verificação executada

```bash
npm run typecheck   # OK
npm run build       # OK (tsc → dist/)
npm test            # 5 arquivos, 52 testes, todos passando (~3.5s)
node scripts/smoke.mjs   # OK (stdio real: lista tool `code`, fs/shell/regex/json + bloqueio de traversal)
```

### Dentro do container (imagem real `hunter-mcp:latest`, Debian bookworm + CLIs de recon)

```bash
docker compose build                       # OK
docker compose run --rm hunter npm test    # 5 arquivos, 52 testes passando (nmap/httpx/whatweb/dirb reais)
docker compose run --rm hunter node scripts/smoke.mjs   # [smoke] OK
docker compose up -d hunter                # container hunter-mcp Up (stdio aberto)
```

- `test/base.test.ts`: fs (paginação, append, traversal, symlink), shell (exit code, pipefail, timeout
  mata grupo, cap de bytes), json_extract, regex_scan, http_request (redirect, POST, streaming cap, timeout).
- `test/adopt-cli.test.ts`: 8 tools ADOPT com CLIs mockadas (parsers de nmap/dirb/whatweb/httpx/dig/gau,
  fallback node:dns, cve_lookup via curl/fetch, flag `--user-agent` do whatweb).
- `test/adopt-fallback.test.ts`: servidores HTTP/TCP locais reais — port_scan, http_probe, dir_bust,
  tech_fingerprint (inclui `user_agent` repassado) e validação Zod dos schemas.
- `test/sandbox.test.ts`: contrato do executor, erros de negócio, console/logs, timeouts e 5 vetores de escape.
- `test/server.integration.test.ts`: servidor MCP completo via InMemoryTransport — tool única `code`,
  descrição com as 15 tools, orquestração multi-tool, erro de negócio, validação Zod, timeout e escape.

## Observações
- A suíte externa `acceptance/run.sh` não veio no pacote; os contratos citados no `CODE_DESCRIPTION`
  (tool única `code`, 15 tools, `codemode`, `--- TRUNCATED ---`, `content[0].text`) foram preservados e testados.
- A imagem Docker foi construída e validada ao vivo (build, testes e smoke dentro do container).
- `node:vm` não é fronteira de segurança absoluta por si só; o isolamento forte continua sendo o
  container Debian descartável (sem root) onde o servidor roda.

---

## QA v2 (2026-12-29) — HexStrike-inspired upgrade

- **Build/typecheck**: `npm run build` (tsc strict) OK.
- **Unit/integration (vitest)**: `npm test` -> 8 arquivos, **74 testes passando** (novos: `v2-core.test.ts`, `v2-cli.test.ts`, `jobs.test.ts`, casos v2 em `server.integration.test.ts`).
- **Docker image**: `docker build -t hunter-mcp:latest .` OK (Debian bookworm, Node 22, Go tools, nuclei templates, Chromium, PyYAML).
- **QA ponta a ponta** (`node scripts/qa-v2.mjs`, MCP stdio via `docker run -i --rm`, alvo HTTP local no container): **19/19 PASS**:
  listTools/descrição; health/tool_inventory/playbook/cache_stats; shell_exec; http_request/scope_check/secret_scan; jobs (start/status/output/list/stop); plan_target/dnsx_resolve/tls_scan/naabu_scan; cache hit; katana/ffuf/feroxbuster; recon_urls/subjs/hakrawler/gau/secret_scan path; nuclei_scan (tech-detect); dalfox (XSS achado real), arjun e x8 (acharam `admin`/`debug`); sqlmap batch; browser_render CDP (DOM renderizado, network, console, links, forms, screenshot); gowitness_shot; openapi_parse JSON+YAML; graphql_introspect; jwt_analyze/hash_identify/encode_decode/payloads; cve_intel CVE-2021-44228; trufflehog_scan; scope guard com HUNTER_SCOPE bloqueando alvo fora do escopo.
- **Notas de correção durante o QA**: parser do hakrawler (chaves `URL`/`Source`), dalfox v2.13 (JSON no stdout, entradas `{}` ignoradas), x8 v4 (`found_params`), arjun (`params` por URL), remoção do proxy `codeMcpServer` que impunha timeout de 60 s por chamada (substituído por servidor code-mode próprio com validação Zod e truncamento de resposta em 24k chars).
