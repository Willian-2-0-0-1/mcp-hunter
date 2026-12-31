import { afterEach, beforeEach, expect, it, vi } from "vitest";
import fs from "node:fs";

const h = vi.hoisted(() => ({
  runCommand: vi.fn(),
  whichCli: vi.fn(),
  dns: {
    resolve4: vi.fn(),
    resolve6: vi.fn(),
    resolveCname: vi.fn(),
    resolveNs: vi.fn(),
    resolveMx: vi.fn(),
    resolveTxt: vi.fn(),
    resolveSoa: vi.fn(),
  },
}));

vi.mock("../src/util/exec.js", () => ({
  runCommand: h.runCommand,
  whichCli: h.whichCli,
  dedupeStrings: <T extends string>(items: readonly T[]) => [...new Set(items)],
  findBash: () => "/bin/bash",
}));
vi.mock("node:dns/promises", () => ({
  default: h.dns,
  Resolver: class {
    resolve4(host: string) {
      return h.dns.resolve4(host);
    }
    resolve6(host: string) {
      return h.dns.resolve6(host);
    }
  },
}));

const { subdomainEnum, dnsEnum, portScan, httpProbe, waybackUrls, dirBust, techFingerprint, cveLookup } =
  await import("../src/tools/adopt.js");

type ToolResult = { content: Array<{ type: string; text?: string }>; isError?: boolean };
const json = (r: ToolResult) => JSON.parse(r.content[0]?.text ?? "null");
const out = (stdout: string, extra: Record<string, unknown> = {}) => ({
  stdout,
  stderr: "",
  exitCode: 0,
  signal: null,
  timedOut: false,
  durationMs: 1,
  truncated: false,
  ...extra,
});
const enoent = () => Object.assign(new Error("queryA ENODATA"), { code: "ENODATA" });

beforeEach(() => {
  h.runCommand.mockReset();
  h.whichCli.mockReset();
  h.whichCli.mockReturnValue(null);
  for (const fn of Object.values(h.dns)) fn.mockReset();
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
});

/* ------------------------------------------------------------------ */
/* subdomain_enum                                                      */
/* ------------------------------------------------------------------ */

it("subdomain_enum agrega e deduplica várias fontes CLI", async () => {
  vi.stubEnv("CHAOS_KEY", "k");
  h.whichCli.mockImplementation((bin: string) => (/^(subfinder|assetfinder|chaos)$/.test(bin) ? `/usr/bin/${bin}` : null));
  h.runCommand.mockImplementation(async (cmd: string) => {
    if (cmd.includes("subfinder")) return out("www.example.com\na.example.com\n*.wild.example.com\nother.com\n\n");
    if (cmd.includes("assetfinder")) return out("a.example.com\nb.example.com\n");
    return out("c.example.com\n");
  });
  h.dns.resolve4.mockRejectedValue(enoent);
  h.dns.resolve6.mockRejectedValue(enoent);
  const r = json(await subdomainEnum.run({ domain: "example.com" }));
  expect(r.domain).toBe("example.com");
  expect(r.wildcard).toEqual({ zones: [], dropped: 0, dropped_sample: [], unresolved: 5 });
  expect(r.subdomains).toEqual(["a.example.com", "b.example.com", "c.example.com", "wild.example.com", "www.example.com"]);
  expect(r.sources).toEqual({ subfinder: 3, assetfinder: 2, chaos: 1 });
  expect(r.errors).toEqual([]);
  expect(r.truncated).toBe(false);

  const limited = json(await subdomainEnum.run({ domain: "example.com", limit: 2 }));
  expect(limited.count).toBe(2);
  expect(limited.total).toBe(5);
  expect(limited.truncated).toBe(true);
});

it("subdomain_enum cai para crt.sh quando nenhum CLI está disponível", async () => {
  const fetchMock = vi.fn(async () =>
    new Response(JSON.stringify([{ name_value: "x.example.com\ny.example.com" }, { common_name: "www.example.com" }]), { status: 200 }),
  );
  vi.stubGlobal("fetch", fetchMock);
  const r = json(await subdomainEnum.run({ domain: "example.com" }));
  expect(r.sources).toEqual({ crtsh: 3 });
  expect(r.subdomains).toEqual(["www.example.com", "x.example.com", "y.example.com"]);
  expect(String(fetchMock.mock.calls[0][0])).toContain("crt.sh");
});

it("subdomain_enum: fonte explícita indisponível vira erro; todas falhando vira errorResult", async () => {
  h.whichCli.mockImplementation((bin: string) => (bin === "assetfinder" ? "/usr/bin/assetfinder" : null));
  h.runCommand.mockResolvedValue(out("a.example.com\n"));
  const partial = json(await subdomainEnum.run({ domain: "example.com", sources: ["subfinder", "assetfinder"] }));
  expect(partial.subdomains).toEqual(["a.example.com"]);
  expect(partial.errors[0].source).toBe("subfinder");
  expect(partial.errors[0].error).toMatch(/não encontrado no PATH/);

  h.whichCli.mockReturnValue(null);
  const allClisFail = await subdomainEnum.run({ domain: "example.com", sources: ["subfinder"] });
  expect(allClisFail.isError).toBe(true);
  expect(allClisFail.content[0]?.text).toMatch(/falha ao enumerar subdomínios/);

  vi.stubGlobal("fetch", vi.fn(async () => Promise.reject(new Error("rede fora"))));
  const fetchFail = await subdomainEnum.run({ domain: "example.com" });
  expect(fetchFail.isError).toBe(true);
  expect(fetchFail.content[0]?.text).toMatch(/falha ao enumerar subdomínios/);
});

it("subdomain_enum derruba nomes que só apontam para o IP do curinga e mantém os sem resolução", async () => {
  vi.stubEnv("CHAOS_KEY", "k");
  h.whichCli.mockImplementation((bin: string) => (/^subfinder$/.test(bin) ? "/usr/bin/subfinder" : null));
  h.runCommand.mockImplementation(async (cmd: string) => {
    if (cmd.includes("subfinder")) return out(["a.example.com", "nx.example.com", "x.wild.example.com", "wild.example.com"].join("\n") + "\n");
    return out("");
  });
  // *.wild.example.com é curinga (qualquer rótulo responde igual); example.com não é
  h.dns.resolve4.mockImplementation(async (host: string) => {
    if (host.endsWith(".wild.example.com")) return ["203.0.113.7"];
    if (host === "wild.example.com") return ["198.51.100.2"];
    if (host === "a.example.com") return ["198.51.100.1"];
    throw Object.assign(new Error("queryA ENOTFOUND"), { code: "ENOTFOUND" });
  });
  h.dns.resolve6.mockRejectedValue(enoent);
  const r = json(await subdomainEnum.run({ domain: "example.com", sources: ["subfinder"] }));
  expect(r.subdomains).toEqual(["a.example.com", "nx.example.com", "wild.example.com"]);
  expect(r.wildcard).toEqual({ zones: [{ zone: "wild.example.com", ips: ["203.0.113.7"] }], dropped: 1, dropped_sample: ["x.wild.example.com"], unresolved: 1 });
  const kept = json(await subdomainEnum.run({ domain: "example.com", sources: ["subfinder"], drop_wildcard: false }));
  expect(kept.subdomains).toEqual(["a.example.com", "nx.example.com", "wild.example.com", "x.wild.example.com"]);
  expect(kept.wildcard).toBeUndefined();
});

/* ------------------------------------------------------------------ */
/* dns_enum                                                            */
/* ------------------------------------------------------------------ */

it("dns_enum via dig: interpreta A/AAAA/MX/NS/TXT/CNAME/SOA e ordena MX por prioridade", async () => {
  h.whichCli.mockImplementation((bin: string) => (bin === "dig" ? "/usr/bin/dig" : null));
  h.runCommand.mockImplementation(async (cmd: string) => {
    if (cmd.endsWith(" A")) return out("93.184.216.34\n");
    if (cmd.endsWith(" AAAA")) return out("");
    if (cmd.endsWith(" MX")) return out("20 mx2.example.com.\n10 mail.example.com.\n");
    if (cmd.endsWith(" NS")) return out("a.iana-servers.net.\n");
    if (cmd.endsWith(" TXT")) return out('"v=spf1 -all"\n"parte1" "parte2"\n');
    if (cmd.endsWith(" CNAME")) return out("");
    if (cmd.endsWith(" SOA")) return out("ns.icann.org. noc.dns.icann.org. 2024010101 7200 3600 1209600 3600\n");
    return out("");
  });
  const r = json(
    await dnsEnum.run({ domain: "example.com", types: ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"] }),
  );
  expect(r.source).toBe("dig");
  expect(r.records.A).toEqual(["93.184.216.34"]);
  expect(r.records.AAAA).toEqual([]);
  expect(r.records.CNAME).toEqual([]);
  expect(r.records.NS).toEqual(["a.iana-servers.net"]);
  expect(r.records.MX).toEqual([
    { priority: 10, exchange: "mail.example.com" },
    { priority: 20, exchange: "mx2.example.com" },
  ]);
  expect(r.records.TXT).toEqual(["v=spf1 -all", "parte1parte2"]);
  expect(r.records.SOA).toEqual([
    { nsname: "ns.icann.org", hostmaster: "noc.dns.icann.org", serial: 2024010101, refresh: 7200, retry: 3600, expire: 1209600, minttl: 3600 },
  ]);
  expect(r.count).toBe(7);
});

it("dns_enum sem dig usa node:dns e trata ENODATA como lista vazia", async () => {
  h.whichCli.mockReturnValue(null);
  h.dns.resolve4.mockResolvedValue(["1.2.3.4"]);
  h.dns.resolve6.mockRejectedValue(enoent());
  h.dns.resolveMx.mockResolvedValue([{ priority: 5, exchange: "mx.example.com" }]);
  h.dns.resolveTxt.mockResolvedValue([["v=spf1 ", "-all"]]);
  const r = json(await dnsEnum.run({ domain: "example.com", types: ["A", "AAAA", "MX", "TXT"] }));
  expect(r.source).toBe("node:dns");
  expect(r.records.A).toEqual(["1.2.3.4"]);
  expect(r.records.AAAA).toEqual([]);
  expect(r.records.MX).toEqual([{ priority: 5, exchange: "mx.example.com" }]);
  expect(r.records.TXT).toEqual(["v=spf1 -all"]);
  expect(r.count).toBe(3);
});

it("dns_enum brute consulta prefixos comuns e devolve os que resolvem", async () => {
  h.whichCli.mockImplementation((bin: string) => (bin === "dig" ? "/usr/bin/dig" : null));
  h.runCommand.mockImplementation(async (cmd: string) => {
    if (cmd.includes("'www.example.com'")) return out("1.2.3.4\n");
    if (cmd.includes("'api.example.com'")) return out("5.6.7.8\n");
    return out("");
  });
  const r = json(await dnsEnum.run({ domain: "example.com", types: ["A"], brute: true }));
  expect(r.records.A).toEqual([]);
  expect(r.brute.enabled).toBe(true);
  expect(r.brute.checked).toBe(30);
  expect(r.brute.found).toEqual([
    { host: "api.example.com", addresses: ["5.6.7.8"] },
    { host: "www.example.com", addresses: ["1.2.3.4"] },
  ]);
});

/* ------------------------------------------------------------------ */
/* port_scan                                                           */
/* ------------------------------------------------------------------ */

it("port_scan via nmap interpreta o formato grepable", async () => {
  h.whichCli.mockImplementation((bin: string) => (bin === "nmap" ? "/usr/bin/nmap" : null));
  h.runCommand.mockResolvedValue(
    out("Host: 10.0.0.5 ()\tPorts: 80/open/tcp//http///, 22/open/tcp//ssh///\tIgnored State: closed (1)\n# Nmap done\n"),
  );
  const r = json(await portScan.run({ target: "10.0.0.5", ports: "22,80,443" }));
  expect(r.tool).toBe("nmap");
  expect(r.open_ports).toEqual([
    { port: 22, protocol: "tcp", service: "ssh" },
    { port: 80, protocol: "tcp", service: "http" },
  ]);
  expect(r.count).toBe(2);
  expect(h.runCommand.mock.calls[0][0]).toContain("-sT");
});

it("port_scan cai para masscan quando nmap falha", async () => {
  h.whichCli.mockImplementation((bin: string) => ({ nmap: "/usr/bin/nmap", masscan: "/usr/bin/masscan" })[bin] ?? null);
  h.runCommand.mockImplementation(async (cmd: string) => {
    if (cmd.includes("nmap")) return out("", { exitCode: 1, stderr: "nmap quebrou" });
    return out("open tcp 443 10.0.0.5 1700000000\n");
  });
  const r = json(await portScan.run({ target: "10.0.0.5", ports: "443" }));
  expect(r.tool).toBe("masscan");
  expect(r.open_ports).toEqual([{ port: 443, protocol: "tcp", service: null }]);
});

/* ------------------------------------------------------------------ */
/* http_probe                                                          */
/* ------------------------------------------------------------------ */

it("http_probe via httpx usa -json -mc all e normaliza os resultados", async () => {
  h.whichCli.mockImplementation((bin: string) => (bin === "httpx" ? "/usr/bin/httpx" : null));
  h.runCommand.mockResolvedValue(
    out(
      [
        JSON.stringify({ input: "http://a.test", url: "http://a.test", status_code: 200, title: "A", content_type: "text/html", content_length: 10, webserver: "nginx", tech: ["Nginx"], time_ms: 12 }),
        JSON.stringify({ input: "http://b.test", url: "http://b.test/", status_code: 404, title: "Not Found", content_type: "text/html", content_length: 20, webserver: "nginx", tech: [], time_ms: 7 }),
      ].join("\n") + "\n",
    ),
  );
  const r = json(await httpProbe.run({ urls: ["http://a.test", "http://b.test"] }));
  expect(r.tool).toBe("httpx");
  expect(r.alive).toBe(2);
  expect(r.results[0]).toMatchObject({ input: "http://a.test", status_code: 200, title: "A", server: "nginx", tech: ["Nginx"] });
  expect(r.results[1]).toMatchObject({ status_code: 404, alive: true });
  const cmd = h.runCommand.mock.calls[0][0] as string;
  expect(cmd).toContain("-json");
  expect(cmd).toContain("-mc all");
});

it("http_probe cai para fetch nativo quando httpx não serve e curl ausente", async () => {
  h.whichCli.mockImplementation((bin: string) => (bin === "httpx" ? "/usr/bin/httpx" : null));
  h.runCommand.mockResolvedValue(out("", { exitCode: 2, stderr: "httpx errado" }));
  const fetchMock = vi.fn(async () =>
    new Response("<html><head><title>Fallback</title></head></html>", {
      status: 200,
      headers: { "content-type": "text/html", "content-length": "45", server: "nginx" },
    }),
  );
  vi.stubGlobal("fetch", fetchMock);
  const r = json(await httpProbe.run({ urls: ["http://alvo.test"] }));
  expect(r.tool).toBe("fetch");
  expect(r.results[0]).toMatchObject({ input: "http://alvo.test", alive: true, status_code: 200, title: "Fallback", server: "nginx" });
});

/* ------------------------------------------------------------------ */
/* dir_bust                                                            */
/* ------------------------------------------------------------------ */

it("dir_bust via dirb interpreta linhas + e expande a wordlist com extensões (sem -X)", async () => {
  h.whichCli.mockImplementation((bin: string) => (bin === "dirb" ? "/usr/bin/dirb" : null));
  let capturedWordlist = "";
  let capturedCmd = "";
  h.runCommand.mockImplementation(async (cmd: string) => {
    capturedCmd = cmd;
    const quoted = [...cmd.matchAll(/'([^']+)'/g)].map((m) => m[1]);
    const wlPath = quoted.find((q) => q.includes("wordlist.txt"));
    if (wlPath && fs.existsSync(wlPath)) capturedWordlist = fs.readFileSync(wlPath, "utf8");
    return out(
      [
        "==> DIRECTORY: http://alvo.local/admin/",
        "+ http://alvo.local/admin (CODE:301|SIZE:0)",
        "+ http://alvo.local/admin/ (CODE:200|SIZE:12)",
        "+ http://alvo.local/page.php (CODE:200|SIZE:9)",
      ].join("\n"),
    );
  });
  const r = json(await dirBust.run({ url: "http://alvo.local", extensions: ["php"] }));
  expect(r.tool).toBe("dirb");
  expect(r.results).toEqual([
    { url: "http://alvo.local/admin", status: 301, size: 0 },
    { url: "http://alvo.local/admin/", status: 200, size: 12 },
    { url: "http://alvo.local/page.php", status: 200, size: 9 },
  ]);
  // dirb -X não testa a palavra pura: expandimos word + word.ext no arquivo temporário e rodamos sem -X.
  const lines = capturedWordlist.split("\n").filter(Boolean);
  expect(lines).toEqual(expect.arrayContaining(["admin", "admin.php", "index.html", "index.html.php"]));
  expect(capturedCmd).toContain("-S -r");
  expect(capturedCmd).not.toContain("-X");
});

/* ------------------------------------------------------------------ */
/* tech_fingerprint                                                    */
/* ------------------------------------------------------------------ */

it("tech_fingerprint via whatweb usa --user-agent e interpreta plugins com colchetes", async () => {
  h.whichCli.mockImplementation((bin: string) => (bin === "whatweb" ? "/usr/bin/whatweb" : null));
  h.runCommand.mockResolvedValue(
    out(
      "http://example.com/ [200 OK] Country[RESERVED][ZZ], HTML5, IP[93.184.216.34], Title[Example Domain], X-Powered-By[PHP/8.2.1], nginx[1.25.1], Script[text/javascript]\n",
    ),
  );
  const r = json(await techFingerprint.run({ url: "http://example.com", user_agent: "HunterQA/1.0" }));
  expect(r.tool).toBe("whatweb");
  expect(r.status).toBe("200 OK");
  expect(r.status_code).toBe(200);
  expect(r.technologies).toEqual([
    { name: "Country", value: "RESERVED, ZZ" },
    { name: "HTML5" },
    { name: "IP", value: "93.184.216.34" },
    { name: "Title", value: "Example Domain" },
    { name: "X-Powered-By", value: "PHP/8.2.1" },
    { name: "nginx", value: "1.25.1" },
    { name: "Script", value: "text/javascript" },
  ]);
  const cmd = h.runCommand.mock.calls[0][0] as string;
  expect(cmd).toContain("--user-agent 'HunterQA/1.0'");
  expect(cmd).toContain("--color=never");
});

it("tech_fingerprint cai para headers/HTML quando whatweb falha", async () => {
  h.whichCli.mockImplementation((bin: string) => (bin === "whatweb" ? "/usr/bin/whatweb" : null));
  h.runCommand.mockResolvedValue(out("", { exitCode: 1, stderr: "whatweb falhou" }));
  vi.stubGlobal(
    "fetch",
    vi.fn(async () =>
      new Response('<html><head><title>Site X</title><meta name="generator" content="Drupal 10"></head></html>', {
        status: 200,
        headers: { server: "Apache/2.4", "x-powered-by": "PHP/8.3", "set-cookie": "PHPSESSID=1" },
      }),
    ),
  );
  const r = json(await techFingerprint.run({ url: "site.test" }));
  expect(r.tool).toBe("headers");
  expect(r.status_code).toBe(200);
  expect(r.technologies).toEqual(
    expect.arrayContaining([
      { name: "Server", value: "Apache/2.4" },
      { name: "X-Powered-By", value: "PHP/8.3" },
      { name: "PHP" },
      { name: "MetaGenerator", value: "Drupal 10" },
      { name: "Title", value: "Site X" },
    ]),
  );
});

/* ------------------------------------------------------------------ */
/* wayback_urls                                                        */
/* ------------------------------------------------------------------ */

it("wayback_urls via gau deduplica, respeita limit e sinaliza truncamento", async () => {
  h.whichCli.mockImplementation((bin: string) => (bin === "gau" ? "/usr/bin/gau" : null));
  h.runCommand.mockResolvedValue(
    out("https://example.com/a\nhttps://example.com/b\nhttps://example.com/a\nlixo\nhttps://example.com/c\n"),
  );
  const r = json(await waybackUrls.run({ domain: "example.com", limit: 2 }));
  expect(r.tool).toBe("gau");
  expect(r.urls).toEqual(["https://example.com/a", "https://example.com/b"]);
  expect(r.count).toBe(2);
  expect(r.total).toBe(3);
  expect(r.truncated).toBe(true);
  const cmd = h.runCommand.mock.calls[0][0] as string;
  expect(cmd).toContain("--subs");
  expect(cmd).toContain("'example.com'");
});

it("wayback_urls sem CLIs usa a API CDX do Wayback", async () => {
  const fetchMock = vi.fn(async () => new Response("http://example.com/a\nhttp://example.com/b\n", { status: 200 }));
  vi.stubGlobal("fetch", fetchMock);
  const r = json(await waybackUrls.run({ domain: "example.com", limit: 10 }));
  expect(r.tool).toBe("cdx-api");
  expect(r.urls).toEqual(["http://example.com/a", "http://example.com/b"]);
  expect(String(fetchMock.mock.calls[0][0])).toContain("web.archive.org/cdx");
});

/* ------------------------------------------------------------------ */
/* cve_lookup                                                          */
/* ------------------------------------------------------------------ */

const NVD_PAYLOAD = {
  resultsPerPage: 1,
  startIndex: 0,
  totalResults: 1,
  vulnerabilities: [
    {
      cve: {
        id: "CVE-2024-3400",
        published: "2024-04-12T08:15:06.183",
        lastModified: "2024-04-19T18:00:00.000",
        vulnStatus: "Analyzed",
        descriptions: [
          { lang: "es", value: "descripcion" },
          { lang: "en", value: "Command injection in PAN-OS." },
        ],
        metrics: {
          cvssMetricV31: [
            { type: "Secondary", cvssData: { baseScore: 8.0, baseSeverity: "HIGH", vectorString: "CVSS:3.1/SECONDARY", version: "3.1" } },
            { type: "Primary", cvssData: { baseScore: 10.0, baseSeverity: "CRITICAL", vectorString: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", version: "3.1" } },
          ],
        },
        weaknesses: [{ description: [{ lang: "en", value: "CWE-77" }, { lang: "en", value: "NVD-CWE-noinfo" }] }],
        references: [{ url: "https://example.test/advisory" }, { url: "https://example.test/advisory" }],
      },
    },
  ],
};

it("cve_lookup sem curl usa fetch nativo e extrai CVSS/CWE/referências", async () => {
  vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify(NVD_PAYLOAD), { status: 200 })));
  const r = json(await cveLookup.run({ cve_id: "CVE-2024-3400" }));
  expect(r).toMatchObject({
    cve_id: "CVE-2024-3400",
    found: true,
    id: "CVE-2024-3400",
    source: "fetch",
    description: "Command injection in PAN-OS.",
    status: "Analyzed",
    cvss: { score: 10, severity: "CRITICAL", vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", version: "3.1" },
    cwe: ["CWE-77"],
    references: ["https://example.test/advisory"],
  });
  expect(r.url).toContain("CVE-2024-3400");
});

it("cve_lookup: não encontrado vira found=false; via curl envia apiKey e trata HTTP de erro", async () => {
  vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ totalResults: 0, vulnerabilities: [] }), { status: 200 })));
  const none = json(await cveLookup.run({ cve_id: "CVE-1999-0001" }));
  expect(none).toMatchObject({ cve_id: "CVE-1999-0001", found: false });

  h.whichCli.mockImplementation((bin: string) => (bin === "curl" ? "/usr/bin/curl" : null));
  vi.stubEnv("NVD_API_KEY", "secret-nvd");
  h.runCommand.mockResolvedValue(out(`${JSON.stringify(NVD_PAYLOAD)}\n__HUNTER_HTTP__ 200`));
  const ok = json(await cveLookup.run({ cve_id: "CVE-2024-3400" }));
  expect(ok.source).toBe("curl");
  expect(ok.cvss.score).toBe(10);
  const cmd = h.runCommand.mock.calls[0][0] as string;
  expect(cmd).toContain("apiKey: secret-nvd");

  h.runCommand.mockResolvedValue(out("rate limited\n__HUNTER_HTTP__ 403"));
  const denied = await cveLookup.run({ cve_id: "CVE-2024-3400" });
  expect(denied.isError).toBe(true);
  expect(denied.content[0]?.text).toContain("HTTP 403");
});
