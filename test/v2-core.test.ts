import { afterEach, expect, it, vi } from "vitest";
import { checkScope, isPrivateHost, scopeInfo } from "../src/util/scope.js";
import { cacheClear, cacheGet, cacheSet, cacheStats, memoize } from "../src/util/cache.js";
import { encodeDecode, hashIdentify, jwtAnalyze, payloads, openapiParse, cveIntel } from "../src/tools/analysis.js";

afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});

/* ------------------------------------------------------------------ */
/* scope guard                                                         */
/* ------------------------------------------------------------------ */

it("scope: HUNTER_SCOPE permite domínio + subdomínios + CIDR e bloqueia o resto", () => {
  vi.stubEnv("HUNTER_SCOPE", "example.com, *.corp.example.com, 10.10.0.0/16");
  expect(checkScope("https://example.com/a").allowed).toBe(true);
  expect(checkScope("https://api.example.com/a").allowed).toBe(true);
  expect(checkScope("a.corp.example.com").allowed).toBe(true);
  expect(checkScope("http://10.10.5.7:8080/").allowed).toBe(true);
  expect(checkScope("https://evil.com/").allowed).toBe(false);
  expect(checkScope("https://notexample.com/").allowed).toBe(false);
  expect(checkScope("http://10.11.0.1/").allowed).toBe(false);
  const denied = checkScope("https://evil.com/");
  expect(denied.reason).toMatch(/fora do escopo/);
  expect(denied.scope).toContain("example.com");
  expect(scopeInfo().configured).toBe(true);
});

it("scope: HUNTER_BLOCK_PRIVATE bloqueia loopback/privados sem escopo configurado", () => {
  vi.stubEnv("HUNTER_SCOPE", "");
  vi.stubEnv("HUNTER_BLOCK_PRIVATE", "1");
  expect(checkScope("http://127.0.0.1:8787/").allowed).toBe(false);
  expect(checkScope("http://192.168.0.10/").allowed).toBe(false);
  expect(checkScope("https://8.8.8.8/").allowed).toBe(true);
  expect(isPrivateHost("localhost")).toBe(true);
  expect(isPrivateHost("example.com")).toBe(false);
  vi.stubEnv("HUNTER_BLOCK_PRIVATE", "0");
  expect(checkScope("http://127.0.0.1:8787/").allowed).toBe(true);
});

/* ------------------------------------------------------------------ */
/* cache                                                               */
/* ------------------------------------------------------------------ */

it("cache: LRU/TTL, stats, clear e desligar com HUNTER_CACHE=0", async () => {
  vi.stubEnv("HUNTER_CACHE", "1");
  vi.stubEnv("HUNTER_CACHE_MAX_ENTRIES", "2");
  cacheClear();
  cacheSet("k1", { a: 1 }, 60_000);
  cacheSet("k2", { a: 2 }, 60_000);
  expect(cacheGet<{ a: number }>("k1")?.a).toBe(1);
  cacheSet("k3", { a: 3 }, 60_000); // evicts k2 (LRU, pois k1 foi acessado por último)
  expect(cacheGet("k2")).toBeUndefined();
  expect(cacheGet<{ a: number }>("k1")?.a).toBe(1);
  expect(cacheGet<{ a: number }>("k3")?.a).toBe(3);
  const st = cacheStats();
  expect(st.entries).toBe(2);
  expect(st.hits).toBeGreaterThanOrEqual(2);
  expect(st.evictions).toBeGreaterThanOrEqual(1);

  cacheSet("expira", "x", 1);
  await new Promise((r) => setTimeout(r, 15));
  expect(cacheGet("expira")).toBeUndefined();

  cacheSet("grupo:a", 1, 60_000);
  cacheSet("outro", 2, 60_000);
  const cleared = cacheClear("grupo");
  expect(cleared.removed).toBe(1);
  expect(cacheGet("outro")).toBe(2);

  let calls = 0;
  const producer = async () => {
    calls += 1;
    return { content: [{ type: "text" as const, text: JSON.stringify({ n: calls }) }] };
  };
  const first = await memoize(["t", { x: 1 }], 60_000, producer);
  const second = await memoize(["t", { x: 1 }], 60_000, producer);
  expect(calls).toBe(1);
  expect(first).toBe(second);

  vi.stubEnv("HUNTER_CACHE", "0");
  cacheSet("off", 1);
  expect(cacheGet("off")).toBeUndefined();
  expect(cacheStats().enabled).toBe(false);
});

/* ------------------------------------------------------------------ */
/* helpers                                                             */
/* ------------------------------------------------------------------ */

it("encode_decode: url/base64/base64url/hex/html/rot13/json/unicode", async () => {
  const run = async (op: any, text: string) => JSON.parse((await encodeDecode.run({ op, text } as never)).content[0].text as string);
  expect((await run("url_encode", "a b&c")).output).toBe("a%20b%26c");
  expect((await run("url_decode", "a%20b%26c")).output).toBe("a b&c");
  expect((await run("base64_encode", "hunter")).output).toBe("aHVudGVy");
  expect((await run("base64_decode", "aHVudGVy")).output).toBe("hunter");
  expect((await run("base64url_encode", "??>>")).output).toBe("Pz8-Pg");
  expect((await run("base64url_decode", "Pz8-Pg")).output).toBe("??>>");
  expect((await run("base64url_decode", "YT9iL2M")).output).toBe("a?b/c");
  expect((await run("hex_encode", "AB")).output).toBe("4142");
  expect((await run("hex_decode", "4142")).output).toBe("AB");
  expect((await run("html_encode", '<a href="x">')).output).toBe("&lt;a href=&quot;x&quot;&gt;");
  expect((await run("html_decode", "&lt;b&gt;&amp;lt;")).output).toBe("<b>&lt;");
  expect((await run("json_escape", 'a"b')).output).toBe('a\\"b');
  expect((await run("unicode_unescape", "\\u0041")).output).toBe("A");
  const bad = await encodeDecode.run({ op: "base64_decode", text: "!!!nao-base64!!!" } as never);
  expect(bad.isError).toBe(true);
});

it("hash_identify: bcrypt, argon2, sha256, ntlm/raw-md5 e mysql", async () => {
  const run = async (hash: string) => JSON.parse((await hashIdentify.run({ hash } as never)).content[0].text as string);
  expect((await run("$2y$10$abcdefghijklmnopqrstuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuu")).candidates[0]).toMatchObject({ name: "bcrypt", hashcatMode: 3200 });
  expect((await run("$argon2id$v=19$m=65536,t=3,p=4$abc$def")).candidates[0].name).toBe("Argon2");
  const sha = await run("a".repeat(64));
  expect(sha.candidates.map((c: any) => c.name)).toContain("SHA-256");
  expect(sha.candidates.find((c: any) => c.name === "SHA-256").hashcatMode).toBe(1400);
  expect((await run("b".repeat(32))).candidates.map((c: any) => c.name)).toEqual(expect.arrayContaining(["MD5", "NTLM"]));
  expect((await run("*" + "A".repeat(40))).candidates[0]).toMatchObject({ name: "MySQL 4.1+ (mysql_native_password)", hashcatMode: 300 });
});

it("jwt_analyze: decodifica header/payload, flagra alg none, expirado e claim sensível", async () => {
  const header = Buffer.from(JSON.stringify({ alg: "none", typ: "JWT" })).toString("base64url");
  const payload = Buffer.from(JSON.stringify({ sub: "42", role: "admin", exp: 1, jku: "https://evil/jwks" })).toString("base64url");
  const res = JSON.parse((await jwtAnalyze.run({ token: `Bearer ${header}.${payload}.` } as never)).content[0].text as string);
  expect(res.validFormat).toBe(true);
  expect(res.header.alg).toBe("none");
  expect(res.payload.sub).toBe("42");
  expect(res.expired).toBe(true);
  expect(res.flags).toEqual(expect.arrayContaining(["alg_none", "assinatura_vazia", "expirado", "claim_sensivel:role"]));
  const bad = await jwtAnalyze.run({ token: "nao-e-jwt" } as never);
  expect(bad.isError).toBe(true);
});

it("payloads: lista categorias e devolve biblioteca curada por categoria", async () => {
  const list = JSON.parse((await payloads.run({} as never)).content[0].text as string);
  expect(list.categories.map((c: any) => c.category)).toEqual(expect.arrayContaining(["sqli", "xss", "lfi", "ssrf", "ssti", "xxe"]));
  const sqli = JSON.parse((await payloads.run({ category: "sqli" } as never)).content[0].text as string);
  expect(sqli.count).toBeGreaterThanOrEqual(8);
  expect(sqli.payloads.map((p: any) => p.value)).toContain("' OR '1'='1");
  const ssrf = JSON.parse((await payloads.run({ category: "ssrf" } as never)).content[0].text as string);
  expect(ssrf.payloads.some((p: any) => p.value.includes("169.254.169.254"))).toBe(true);
});

it("openapi_parse: aceita JSON e YAML (parser lite) e extrai endpoints/params/requestBody", async () => {
  const yaml = [
    "openapi: 3.0.3",
    "info:",
    "  title: API YAML",
    "  version: 1.0.0",
    "paths:",
    "  /users/{id}:",
    "    get:",
    "      summary: Get user",
    "      parameters:",
    "        - name: id",
    "          in: path",
    "          required: true",
    "          schema:",
    "            type: integer",
    "      responses:",
    "        '200':",
    "          description: ok",
    "    post:",
    "      summary: Update user",
    "      requestBody:",
    "        required: true",
    "        content:",
    "          application/json:",
    "            schema:",
    "              type: object",
    "      responses:",
    "        '200':",
    "          description: ok",
    "components:",
    "  schemas:",
    "    User:",
    "      type: object",
    "",
  ].join("\n");
  const out = JSON.parse((await openapiParse.run({ source: yaml } as never)).content[0].text as string);
  expect(out.title).toBe("API YAML");
  expect(out.counts.operations).toBe(2);
  const get = out.endpoints.find((e: any) => e.method === "GET");
  expect(get.path).toBe("/users/{id}");
  expect(get.parameters[0]).toMatchObject({ name: "id", in: "path", required: true, type: "integer" });
  const post = out.endpoints.find((e: any) => e.method === "POST");
  expect(post.requestBody).toMatchObject({ required: true, contentTypes: ["application/json"] });
  expect(out.schemas).toContain("User");

  const json = JSON.stringify({ swagger: "2.0", info: { title: "API JSON", version: "2" }, host: "api.test", basePath: "/v1", paths: { "/ping": { get: { responses: { "200": { description: "ok" } } } } }, definitions: { A: {} } });
  const out2 = JSON.parse((await openapiParse.run({ source: json } as never)).content[0].text as string);
  expect(out2.title).toBe("API JSON");
  expect(out2.baseUrls).toEqual(["https://api.test/v1"]);
  expect(out2.endpoints[0].path).toBe("/ping");
});

it("cve_intel: agrega NVD + EPSS + KEV + GitHub (fetch mockado) e usa cache", async () => {
  const calls: string[] = [];
  const fetchMock = vi.fn(async (input: any) => {
    const url = String(input);
    calls.push(url);
    if (url.includes("services.nvd.nist.gov")) {
      return new Response(JSON.stringify({ vulnerabilities: [{ cve: { id: "CVE-2021-44228", published: "2021-12-10T00:00:00", lastModified: "2021-12-10T00:00:00", vulnStatus: "Analyzed", descriptions: [{ lang: "en", value: "Log4Shell" }], metrics: { cvssMetricV31: [{ cvssData: { version: "3.1", baseScore: 10, baseSeverity: "CRITICAL", vectorString: "CVSS:3.1/AV:N" } }] }, weaknesses: [], references: [{ url: "https://nvd" }] } }] }), { status: 200 });
    }
    if (url.includes("api.first.org")) return new Response(JSON.stringify({ data: [{ epss: "0.97", percentile: "0.999", date: "2026-01-01" }] }), { status: 200 });
    if (url.includes("cisa.gov")) return new Response(JSON.stringify({ vulnerabilities: [{ cveID: "CVE-2021-44228", vendorProject: "Apache", product: "Log4j", vulnerabilityName: "Log4Shell", dateAdded: "2021-12-10", requiredAction: "Patch", knownRansomwareCampaignUse: "Known" }] }), { status: 200 });
    if (url.includes("api.github.com")) return new Response(JSON.stringify({ items: [{ full_name: "x/log4shell", html_url: "https://github.com/x/log4shell", stargazers_count: 5, description: "poc" }] }), { status: 200 });
    return new Response("{}", { status: 404 });
  });
  vi.stubGlobal("fetch", fetchMock);
  vi.stubEnv("HUNTER_CACHE", "1");
  cacheClear();
  const res = JSON.parse((await cveIntel.run({ cve_id: "cve-2021-44228", include_pocs: true } as never)).content[0].text as string);
  expect(res.cve_id).toBe("CVE-2021-44228");
  expect(res.nvd.cvss).toMatchObject({ score: 10, severity: "CRITICAL" });
  expect(res.epss).toMatchObject({ score: 0.97 });
  expect(res.kev).toMatchObject({ knownExploited: true, product: "Log4j" });
  expect(res.pocs[0]).toMatchObject({ full_name: "x/log4shell", stars: 5 });
  expect(res.errors).toEqual([]);
  const before = calls.length;
  const again = JSON.parse((await cveIntel.run({ cve_id: "CVE-2021-44228", include_pocs: true } as never)).content[0].text as string);
  expect(again.nvd.id).toBe("CVE-2021-44228");
  expect(calls.length).toBe(before); // cache 24h
});
