#!/usr/bin/env node
/**
 * QA ponta a ponta do MCP Hunter v2 dentro da imagem Docker (hunter-mcp:latest):
 * sobe o servidor MCP via stdio (docker run -i --rm), inicia um alvo HTTP local no container e exercita
 * tools de todas as fases (recon, wrappers CLI, jobs, browser CDP, cache, CVE, análise).
 * Uso: node scripts/qa-v2.mjs
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

const IMAGE = process.env.QA_IMAGE || "hunter-mcp:latest";
const ws = fs.mkdtempSync(path.join(os.tmpdir(), "hunter-qa-"));
const results = [];
const record = (name, ok, detail) => {
  results.push({ name, ok, detail });
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? ` — ${typeof detail === "string" ? detail : JSON.stringify(detail).slice(0, 300)}` : ""}`);
};

const SERVER_JS = String.raw`
import http from "node:http";
const page = '<!doctype html><html><head><title>Hunter QA Page</title><script src="/app.js"></script></head><body>' +
'<h1>Hunter QA</h1><a href="/about">About</a>' +
'<form action="/login" method="post"><input name="user"><input type="password" name="pass"><button type="submit">Go</button></form>' +
'<div id="out">initial</div><div id="secret" data-token="qa-token-123">x</div>' +
'<script>console.log("qa-console"); fetch("/api/v1/users?id=1").catch(function(){}); setTimeout(function(){document.getElementById("out").textContent="rendered-ok";}, 150);</script>' +
'</body></html>';
const spec = { openapi: "3.0.3", info: { title: "QA API", version: "1.2.3" }, servers: [{ url: "http://127.0.0.1:18080" }], paths: {
  "/api/v1/users": { get: { summary: "List users", parameters: [{ name: "id", in: "query", required: false, schema: { type: "integer" } }], responses: { "200": { description: "ok" } } },
    post: { summary: "Create user", requestBody: { required: true, content: { "application/json": { schema: { type: "object" } } } }, responses: { "201": { description: "created" } } } },
  "/login": { post: { summary: "Login", requestBody: { content: { "application/x-www-form-urlencoded": { schema: { type: "object" } } } }, responses: { "200": {} } } }
}, components: { schemas: { User: { type: "object" } }, securitySchemes: { bearerAuth: { type: "http" } } } };
const yamlSpec = ["openapi: 3.0.3", "info:", "  title: QA YAML API", "  version: 9.9.9", "paths:", "  /ping:", "    get:", "      summary: Ping", "      responses:", "        '200':", "          description: ok", ""].join("\n");
const gql = { data: { __schema: { queryType: { name: "Query" }, mutationType: { name: "Mutation" }, subscriptionType: null,
  types: [ { kind: "OBJECT", name: "Query", fields: [ { name: "hello", args: [ { name: "name", type: { kind: "SCALAR", name: "String" } } ], type: { kind: "NON_NULL", name: null, ofType: { kind: "SCALAR", name: "String" } } } ] },
    { kind: "OBJECT", name: "Mutation", fields: [ { name: "createUser", args: [], type: { kind: "SCALAR", name: "Boolean" } } ] }, { kind: "SCALAR", name: "String" } ], directives: [ { name: "include", locations: ["FIELD"] } ] } } };
const server = http.createServer((req, res) => {
  const u = new URL(req.url, "http://127.0.0.1:18080");
  const send = (code, body, type = "text/html; charset=utf-8", extra = {}) => { res.writeHead(code, { "content-type": type, "x-qa": "1", ...extra }); res.end(body); };
  if (u.pathname === "/") return send(200, page);
  if (u.pathname === "/app.js") return send(200, 'const apiKey = "AKIAIOSFODNN7EXAMPLE"; console.log("js loaded"); fetch("/api/v2/items"); // /api/v3/hidden\n', "application/javascript");
  if (u.pathname === "/about") return send(200, "<html><head><title>About QA</title></head><body>about page</body></html>");
  if (u.pathname === "/admin") return send(200, "admin area");
  if (u.pathname === "/login") return send(200, "logged");
  if (u.pathname === "/api/v1/users") return send(200, JSON.stringify({ users: [{ id: 1 }] }), "application/json");
  if (u.pathname === "/api/v2/items") return send(200, "[]", "application/json");
  if (u.pathname === "/openapi.json") return send(200, JSON.stringify(spec), "application/json");
  if (u.pathname === "/swagger.yaml") return send(200, yamlSpec, "text/yaml");
  if (u.pathname === "/graphql" && req.method === "POST") { let b = ""; req.on("data", (c) => (b += c)); req.on("end", () => send(200, JSON.stringify(gql), "application/json")); return; }
  if (u.pathname === "/redirect") return send(302, "", "text/plain", { location: "/about" });
  if (u.pathname === "/reflect") {
    let body = "normal response";
    if (u.searchParams.has("admin")) body = "admin=true different response body content here";
    if (u.searchParams.has("debug")) body = "debug mode enabled";
    return send(200, "<html><body>" + body + "</body></html>");
  }
  if (u.pathname === "/xss") return send(200, "<html><body><div>q=" + (u.searchParams.get("q") || "") + "</div></body></html>");
  return send(404, "not found");
});
server.listen(18080, "127.0.0.1", () => console.log("qa-server listening 18080"));
`;
fs.writeFileSync(path.join(ws, "qa-server.mjs"), SERVER_JS);
fs.writeFileSync(path.join(ws, "qa-words.txt"), "admin\nabout\nmissing\napi\nlogin\n");
fs.writeFileSync(path.join(ws, "secrets.txt"), 'aws_key = "AKIAIOSFODNN7EXAMPLE"\ngithub = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890"\npassword = "supersecret123"\n');

const transport = new StdioClientTransport({
  command: "docker",
  args: ["run", "-i", "--rm", "-v", `${ws}:/workspace`, "-e", "HUNTER_WORKSPACE=/workspace", IMAGE],
  stderr: "pipe",
});
let stderr = "";
transport.stderr?.on("data", (d) => (stderr += String(d)));
const client = new Client({ name: "hunter-qa-v2", version: "2.0.0" });
await client.connect(transport);

async function code(source, timeout = 180_000) {
  const res = await client.callTool({ name: "code", arguments: { code: source } }, undefined, { timeout });
  const text = res.content?.[0]?.text ?? "";
  return { isError: res.isError === true, text };
}
async function call(tool, args = {}) {
  const r = await code(`async () => { const r = await codemode.${tool}(${JSON.stringify(args)}); return { isError: !!r.isError, body: JSON.parse(r.content[0].text) }; }`);
  if (r.isError) return { ok: false, error: r.text };
  const out = JSON.parse(r.text);
  return { ok: !out.isError, data: out.body, error: out.body?.error };
}
async function check(name, fn) {
  try {
    const r = await fn();
    if (r === true) record(name, true);
    else record(name, false, r);
  } catch (e) {
    record(name, false, String(e?.message || e).slice(0, 400));
  }
}

// 1) descrição única + catálogo
await check("listTools: uma única tool code com catálogo v2", async () => {
  const { tools } = await client.listTools();
  const d = tools[0].description ?? "";
  const need = ["health", "plan_target", "playbook", "nuclei_scan", "job_start", "browser_render", "cve_intel", "openapi_parse", "graphql_introspect", "scope_check", "payloads", "jwt_analyze", "cache_stats", "secret_scan"];
  const missing = need.filter((n) => !d.includes(n));
  if (tools.length !== 1 || tools[0].name !== "code" || missing.length) return `tools=${tools.map((t) => t.name)} missing=${missing.join(",")} descLen=${d.length}`;
  return true;
});

// 2) health / inventory / playbook / scope
await check("health + tool_inventory + playbook + cache_stats", async () => {
  const [h, inv, pb, cs] = await Promise.all([call("health"), call("tool_inventory"), call("playbook", { name: "web" }), call("cache_stats")]);
  if (!h.ok || h.data.status !== "ok") return h;
  if (!inv.ok || !inv.data.binaries?.nuclei?.available || !inv.data.binaries?.chromium?.available || !inv.data.binaries?.nuclei || inv.data.available.length < 25) return `inventory: available=${inv.data?.available?.length} missing=${inv.data?.missing?.join(",")}`;
  if (!pb.ok || pb.data.steps.length < 5) return pb;
  if (!cs.ok || !cs.data.cache) return cs;
  if (inv.data.missing.includes("searchsploit")) { /* esperado nesta imagem */ }
  return true;
});

// 3) sobe servidor QA local
await check("shell_exec sobe alvo HTTP local no container", async () => {
  const r = await call("shell_exec", { command: "nohup node /workspace/qa-server.mjs > /workspace/qa-server.log 2>&1 & sleep 0.8; curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:18080/", timeout_ms: 15000 });
  if (!r.ok || !String(r.data.stdout).includes("200")) return r;
  return true;
});

// 4) http_request + scope + secret_scan
await check("http_request / __scope_check / secret_scan (url e texto)", async () => {
  const r = await call("http_request", { url: "http://127.0.0.1:18080/app.js" });
  if (!r.ok || r.data.status !== 200 || !String(r.data.body).includes("apiKey")) return r;
  const sc = await call("scope_check", { target: "http://127.0.0.1:18080/" });
  if (!sc.ok || sc.data.allowed !== true) return sc;
  const ss = await call("secret_scan", { url: "http://127.0.0.1:18080/app.js" });
  if (!ss.ok || ss.data.count < 1 || !ss.data.matches.some((m) => m.pattern === "aws-access-key-id")) return ss;
  return true;
});

// 5) jobs
await check("job_start / job_status / job_output / job_list / job_stop", async () => {
  const started = await call("job_start", { command: "echo qa-job-start; sleep 0.6; echo qa-job-end", label: "qa" });
  if (!started.ok || !started.data.job_id) return started;
  const id = started.data.job_id;
  await new Promise((r) => setTimeout(r, 1500));
  const st = await call("job_status", { job_id: id });
  if (!st.ok || st.data.status !== "done" || !String(st.data.tail).includes("qa-job-end")) return st;
  const out = await call("job_output", { job_id: id });
  if (!out.ok || !String(out.data.chunk).includes("qa-job-start")) return out;
  const list = await call("job_list");
  if (!list.ok || !list.data.jobs.some((j) => j.job_id === id)) return list;
  const long = await call("job_start", { command: "sleep 30", label: "long" });
  if (!long.ok) return long;
  const stop = await call("job_stop", { job_id: long.data.job_id });
  if (!stop.ok || !["killed", "done", "error"].includes(stop.data.status)) return stop;
  return true;
});

// 6) plan_target + dnsx + tls + naabu
await check("plan_target (local) + dnsx_resolve + tls_scan + naabu_scan", async () => {
  const plan = await call("plan_target", { target: "http://127.0.0.1:18080/", goal: "full" });
  if (!plan.ok || plan.data.kind !== "url" || !plan.data.steps.length) return plan;
  const dns = await call("dnsx_resolve", { target: "example.com", types: ["a", "mx", "ns"] });
  if (!dns.ok || dns.data.count < 1) return dns;
  const tls = await call("tls_scan", { host: "example.com", port: 443, timeout_ms: 20000 });
  if (!tls.ok || tls.data.count < 1) return tls;
  const naabu = await call("naabu_scan", { host: "127.0.0.1", ports: "18080,18081", timeout_ms: 30000 });
  if (!naabu.ok || !naabu.data.ports.some((p) => p.port === 18080)) return naabu;
  return true;
});

// 7) cache: dnsx repetido deve dar hit
await check("cache: segunda chamada dnsx_resolve usa cache", async () => {
  const before = await call("cache_stats");
  const r = await call("dnsx_resolve", { target: "example.com", types: ["a", "mx", "ns"] });
  const after = await call("cache_stats");
  if (!r.ok || !after.ok) return r;
  if (after.data.cache.hits <= before.data.cache.hits) return `hits antes=${before.data.cache.hits} depois=${after.data.cache.hits}`;
  return true;
});

// 8) katana, ffuf, feroxbuster, gau/wayback/recon
await check("katana_crawl + ffuf_scan + feroxbuster_scan no alvo local", async () => {
  const k = await call("katana_crawl", { url: "http://127.0.0.1:18080/", depth: 2, js_crawl: true, timeout_ms: 60000 });
  if (!k.ok || !k.data.urls.some((u) => String(u.url).includes("/about"))) return k;
  const f = await call("ffuf_scan", { url: "http://127.0.0.1:18080/FUZZ", wordlist: "qa-words.txt", threads: 10, rate: 50, timeout_ms: 60000 });
  if (!f.ok || !f.data.results.some((x) => x.url?.includes("/admin"))) return f;
  const fb = await call("feroxbuster_scan", { url: "http://127.0.0.1:18080/", wordlist: "qa-words.txt", depth: 1, threads: 10, rate_limit: 50, timeout_ms: 60000 });
  if (!fb.ok || !fb.data.results.some((x) => x.url?.includes("/admin"))) return fb;
  return true;
});

await check("recon_urls + subjs_extract + hakrawler + gau_urls + secret_scan path", async () => {
  const s = await call("subjs_extract", { url: "http://127.0.0.1:18080/" });
  if (!s.ok || !s.data.jsFiles.some((u) => u.includes("/app.js"))) return s;
  const h = await call("hakrawler_crawl", { url: "http://127.0.0.1:18080/", depth: 1, timeout_ms: 60000 });
  if (!h.ok || !h.data.urls.some((u) => u.url.includes("/about"))) return h;
  const ss = await call("secret_scan", { path: "secrets.txt" });
  if (!ss.ok || ss.data.count < 2) return ss;
  const g = await call("gau_urls", { target: "example.com", max_urls: 5, timeout_ms: 20000 });
  // gau depende de provedores externos (Wayback/CommonCrawl): aceita sucesso ou erro gracioso (sem travar).
  if (!g.ok && !/excedeu|falhou|timeout|gau/i.test(String(g.error || ""))) return g;
  const rc = await call("recon_urls", { target: "http://127.0.0.1:18080/", sources: ["katana", "subjs"], max_urls: 50, timeout_ms: 30000 });
  if (!rc.ok || rc.data.count < 1) return rc;
  return true;
});

// 9) nuclei / dalfox / arjun / x8 / sqlmap (templates específicos para ser rápido)
await check("nuclei_scan com template tech-detect no alvo local", async () => {
  const list = await call("shell_exec", { command: "ls /opt/nuclei-templates/http/technologies/tech-detect.yaml /usr/local/nuclei-templates/http/technologies/tech-detect.yaml 2>/dev/null | head -1", timeout_ms: 10000 });
  const tpl = String(list.data?.stdout || "").trim().split(/\r?\n/)[0];
  if (!tpl) return `template tech-detect.yaml não encontrado (${JSON.stringify(list.data)})`;
  const r = await call("nuclei_scan", { target: "http://127.0.0.1:18080/", templates: [tpl], severity: ["info", "low", "medium", "high", "critical"], rate_limit: 20, concurrency: 5, timeout_ms: 60000 });
  if (!r.ok) return r;
  if (typeof r.data.count !== "number") return r;
  return true;
});

await check("dalfox_scan + arjun_scan + x8_scan no alvo local (rápido e com achados)", async () => {
  const d = await call("dalfox_scan", { url: "http://127.0.0.1:18080/xss?q=1", skip_bav: true, worker: 2, timeout_s: 5, timeout_ms: 60000 });
  if (!d.ok) return d;
  if (!(d.data.count >= 1)) return `dalfox sem achado: ${JSON.stringify(d.data).slice(0, 400)}`;
  const a = await call("arjun_scan", { url: "http://127.0.0.1:18080/reflect", wordlist: "qa-words.txt", threads: 2, timeout_ms: 60000 });
  if (!a.ok) return a;
  const x = await call("x8_scan", { url: "http://127.0.0.1:18080/reflect", wordlist: "qa-words.txt", concurrency: 1, timeout_s: 5, timeout_ms: 60000 });
  if (!x.ok) return x;
  console.log("   [info] arjun:", JSON.stringify(a.data.parameters).slice(0, 200), "| x8:", JSON.stringify(x.data.parameters).slice(0, 240), "| dalfox:", JSON.stringify(d.data.findings?.[0] || {}).slice(0, 160));
  if (!a.data.parameters?.some((p) => JSON.stringify(p).includes("admin"))) return `arjun não achou admin: ${JSON.stringify(a.data).slice(0, 400)}`;
  if (!x.data.parameters?.some((p) => p.parameter === "admin")) return `x8 não achou admin: ${JSON.stringify(x.data).slice(0, 400)}`;
  if (!d.data.findings?.some((f) => f.param === "q")) return `dalfox achado sem param q: ${JSON.stringify(d.data).slice(0, 400)}`;
  return true;
});

await check("sqlmap_scan (batch) no endpoint local", async () => {
  const r = await call("sqlmap_scan", { url: "http://127.0.0.1:18080/api/v1/users?id=1", level: 1, risk: 1, technique: "BE", timeout_ms: 120000 });
  if (!r.ok) return r;
  if (typeof r.data.vulnerable !== "boolean") return r;
  return true;
});

// 10) browser CDP + screenshot
await check("browser_render (CDP): DOM renderizado, network, console, forms, links e screenshot", async () => {
  const r = await call("browser_render", { url: "http://127.0.0.1:18080/", wait_ms: 900, screenshot: true, timeout_ms: 40000 });
  if (!r.ok) return r;
  if (!r.data.rendered) return `fallback: ${r.data.warning}`;
  if (!String(r.data.text).includes("rendered-ok") && !String(r.data.text).includes("Hunter QA")) return `text=${String(r.data.text).slice(0, 200)}`;
  if (!r.data.links.some((l) => l.href.includes("/about"))) return `links=${JSON.stringify(r.data.links)}`;
  if (!r.data.forms.some((f) => f.inputs.some((i) => i.name === "user"))) return `forms=${JSON.stringify(r.data.forms)}`;
  if (!r.data.network.some((n) => String(n.url).includes("/app.js"))) return `network=${JSON.stringify(r.data.network).slice(0, 300)}`;
  if (!r.data.console.some((c) => String(c.text).includes("qa-console"))) return `console=${JSON.stringify(r.data.console)}`;
  if (!r.data.screenshot?.file) return "sem screenshot";
  const ls = await call("shell_exec", { command: `test -s "/workspace/${r.data.screenshot.file}" && echo ok`, timeout_ms: 5000 });
  if (!String(ls.data?.stdout).includes("ok")) return `screenshot ausente: ${r.data.screenshot.file}`;
  return true;
});

// 11) gowitness_shot
await check("gowitness_shot (Chromium screenshot)", async () => {
  const r = await call("gowitness_shot", { url: "http://127.0.0.1:18080/", file: "qa-shot.png", timeout_ms: 30000 });
  if (!r.ok || !r.data.file || r.data.bytes < 1000) return r;
  return true;
});

// 12) openapi (URL JSON, YAML texto), graphql, jwt, hash, encode, payloads
await check("openapi_parse (JSON url + YAML), graphql_introspect", async () => {
  const o = await call("openapi_parse", { source: "http://127.0.0.1:18080/openapi.json" });
  if (!o.ok || o.data.title !== "QA API" || o.data.counts.operations !== 3 || !o.data.endpoints.some((e) => e.method === "POST" && e.path === "/api/v1/users" && e.requestBody)) return o;
  const y = await call("openapi_parse", { source: "http://127.0.0.1:18080/swagger.yaml" });
  if (!y.ok || y.data.title !== "QA YAML API" || !y.data.endpoints.some((e) => e.path === "/ping" && e.method === "GET")) return y;
  const g = await call("graphql_introspect", { url: "http://127.0.0.1:18080/graphql" });
  if (!g.ok || g.data.ok !== true || g.data.queries[0]?.name !== "hello" || g.data.mutations[0]?.name !== "createUser") return g;
  return true;
});

await check("jwt_analyze + hash_identify + encode_decode + payloads", async () => {
  const header = Buffer.from(JSON.stringify({ alg: "none", typ: "JWT" })).toString("base64url");
  const payload = Buffer.from(JSON.stringify({ sub: "1", role: "admin", exp: Math.floor(Date.now() / 1000) - 10 })).toString("base64url");
  const jwt = await call("jwt_analyze", { token: `${header}.${payload}.` });
  if (!jwt.ok || !jwt.data.flags.includes("alg_none") || jwt.data.expired !== true) return jwt;
  const h = await call("hash_identify", { hash: "$2y$10$abcdefghijklmnopqrstuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuu" });
  if (!h.ok || h.data.candidates[0]?.name !== "bcrypt") return h;
  const e = await call("encode_decode", { op: "base64_encode", text: "hunter" });
  if (!e.ok || e.data.output !== "aHVudGVy") return e;
  const d = await call("encode_decode", { op: "base64_decode", text: "aHVudGVy" });
  if (!d.ok || d.data.output !== "hunter") return d;
  const p = await call("payloads", { category: "sqli" });
  if (!p.ok || p.data.payloads.length < 5) return p;
  return true;
});

// 13) cve_intel (rede)
await check("cve_intel CVE-2021-44228 (NVD/EPSS/KEV/PoCs)", async () => {
  const r = await call("cve_intel", { cve_id: "CVE-2021-44228", include_pocs: true, timeout_ms: 15000 });
  if (!r.ok) return r;
  if (r.data.cve_id !== "CVE-2021-44228") return r;
  if (!r.data.nvd && !r.data.kev && !(r.data.pocs?.length)) return `sem dados: errors=${JSON.stringify(r.data.errors)}`;
  if (!Array.isArray(r.data.errors)) return r;
  return true;
});

// 14) trufflehog_scan no workspace
await check("trufflehog_scan filesystem no workspace", async () => {
  const r = await call("trufflehog_scan", { mode: "filesystem", target: ".", timeout_ms: 120000 });
  if (!r.ok) return r;
  if (typeof r.data.count !== "number") return r;
  return true;
});

// 15) scope guard em container separado
await check("scope guard: HUNTER_SCOPE bloqueia alvo fora do escopo", async () => {
  const t2 = new StdioClientTransport({
    command: "docker",
    args: ["run", "-i", "--rm", "-e", "HUNTER_WORKSPACE=/workspace", "-e", "HUNTER_SCOPE=example.com", IMAGE],
    stderr: "pipe",
  });
  const c2 = new Client({ name: "hunter-qa-scope", version: "1.0.0" });
  await c2.connect(t2);
  try {
    const res = await c2.callTool({ name: "code", arguments: { code: `async () => { const r = await codemode.http_request({ url: "http://127.0.0.1:18080/" }); return { isError: !!r.isError, body: JSON.parse(r.content[0].text) }; }` } }, undefined, { timeout: 60000 });
    const out = JSON.parse(res.content[0].text);
    if (!out.isError || !/fora do escopo|HUNTER_SCOPE/.test(String(out.body?.error))) return out;
    const res2 = await c2.callTool({ name: "code", arguments: { code: `async () => { const r = await codemode.scope_check({ target: "https://sub.example.com/x" }); return JSON.parse(r.content[0].text); }` } }, undefined, { timeout: 30000 });
    const sc = JSON.parse(res2.content[0].text);
    if (sc.allowed !== true) return sc;
    return true;
  } finally {
    await c2.close().catch(() => {});
  }
});

await client.close().catch(() => {});
try { await transport.close(); } catch { /* ignore */ }
fs.rmSync(ws, { recursive: true, force: true });

const failed = results.filter((r) => !r.ok);
console.log(`\n===== QA HUNTER v2: ${results.length - failed.length}/${results.length} PASS =====`);
if (failed.length) {
  console.log("FAILURES:", failed.map((f) => f.name).join(" | "));
  if (stderr.trim()) console.log("--- server stderr tail ---\n" + stderr.slice(-1500));
  process.exit(1);
}
if (stderr.trim()) console.log("--- server stderr tail ---\n" + stderr.slice(-500));
process.exit(0);
