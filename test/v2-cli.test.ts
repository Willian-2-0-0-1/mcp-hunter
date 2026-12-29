import { beforeEach, expect, it, vi } from "vitest";
import fs from "node:fs";

const h = vi.hoisted(() => ({
  runCommand: vi.fn(),
  whichCli: vi.fn(),
}));

vi.mock("../src/util/exec.js", () => ({
  runCommand: h.runCommand,
  whichCli: h.whichCli,
  dedupeStrings: <T extends string>(items: readonly T[]) => [...new Set(items)],
  findBash: () => "/bin/bash",
  shellCommand: () => ({ file: "/bin/bash", args: (c: string) => ["-c", c], usesBash: true }),
  killProcessTree: () => {},
}));

const { nucleiScan, hakrawlerCrawl, dalfoxScan, x8Scan, arjunScan, katanaCrawl, naabuScan, dnsxResolve, secretScan, reconUrls, trufflehogScan } = await import("../src/tools/cli-tools.js");

const json = (r: any) => JSON.parse(r.content[0]?.text ?? "null");
const outcome = (stdout: string, extra: Record<string, unknown> = {}) => ({ stdout, stderr: "", exitCode: 0, signal: null, timedOut: false, durationMs: 5, truncated: false, ...extra });
const argAfter = (cmd: string, flag: string): string => {
  const m = new RegExp(`${flag} '((?:[^']|'\\\\'')*)'`).exec(cmd);
  return m ? m[1].replace(/'\\''/g, "'") : "";
};

beforeEach(() => {
  h.runCommand.mockReset();
  h.whichCli.mockReset();
  h.whichCli.mockImplementation((bin: string) => `/usr/bin/${bin}`);
});

it("nuclei_scan monta o comando, lê o JSONL e normaliza findings", async () => {
  const lines = [
    { "template-id": "tech-detect", info: { name: "Wappalyzer Technology Detection", severity: "info", tags: ["tech"] }, type: "http", host: "http://x.test", "matched-at": "http://x.test/", "extracted-results": ["Nginx"] },
    { "template-id": "exposed-panel", info: { name: "Panel", severity: "medium", tags: ["exposure"], classification: { "cve-id": ["CVE-2020-1"] } }, type: "http", host: "http://x.test", "matched-at": "http://x.test/admin" },
  ].map((j) => JSON.stringify(j)).join("\n");
  h.runCommand.mockImplementation(async (cmd: string) => {
    const out = argAfter(cmd, "-o");
    fs.writeFileSync(out, lines + "\n");
    return outcome("");
  });
  const r = json(await nucleiScan.run({ target: "http://x.test", tags: ["cve", "exposure"], severity: ["medium", "high"], rate_limit: 10, max_results: 1 } as never));
  const cmd = String(h.runCommand.mock.calls[0][0]);
  expect(cmd).toContain("-u 'http://x.test'");
  expect(cmd).toContain("-tags 'cve,exposure'");
  expect(cmd).toContain("-severity 'medium,high'");
  expect(cmd).toContain("-rl 10");
  expect(r).toMatchObject({ tool: "nuclei", target: "http://x.test", count: 1, total: 2, truncated: true });
  expect(r.findings[0]).toMatchObject({ template: "tech-detect", severity: "info", matchedAt: "http://x.test/", extracted: ["Nginx"] });
});

it("hakrawler_crawl lê o JSON com chaves maiúsculas (URL/Source) e deduplica", async () => {
  h.runCommand.mockResolvedValue(outcome('{"Source":"href","URL":"http://x.test/about"}\n{"Source":"script","URL":"http://x.test/app.js"}\n{"Source":"href","URL":"http://x.test/about"}\n'));
  const r = json(await hakrawlerCrawl.run({ url: "http://x.test/", depth: 1 } as never));
  expect(r.count).toBe(2);
  expect(r.urls).toEqual([{ url: "http://x.test/about", source: "href" }, { url: "http://x.test/app.js", source: "script" }]);
  expect(r.jsFiles).toEqual(["http://x.test/app.js"]);
});

it("dalfox_scan lê o array JSON do stdout e ignora objetos vazios", async () => {
  h.runCommand.mockResolvedValue(outcome('[\n{"type":"V","inject_type":"inHTML-URL","method":"GET","data":"http://x.test/?q=%27","param":"q","payload":"\'","evidence":"1 line: <div>q=</div>","cwe":"CWE-79","severity":"High","message_str":"Triggered XSS"},\n{}]'));
  const r = json(await dalfoxScan.run({ url: "http://x.test/?q=1", skip_bav: true, timeout_s: 5 } as never));
  const cmd = String(h.runCommand.mock.calls[0][0]);
  expect(cmd).toContain("url 'http://x.test/?q=1'");
  expect(cmd).toContain("--format json");
  expect(cmd).toContain("--skip-bav");
  expect(r.count).toBe(1);
  expect(r.findings[0]).toMatchObject({ type: "V", param: "q", payload: "'", cwe: "CWE-79", severity: "High", message: "Triggered XSS" });
});

it("x8_scan achata found_params do array JSON v4", async () => {
  h.runCommand.mockImplementation(async (cmd: string) => {
    const out = argAfter(cmd, "-o");
    fs.writeFileSync(out, JSON.stringify([{ method: "GET", url: "http://x.test/reflect", status: 200, size: 178, injection_place: "Path", found_params: [{ name: "admin", value: null, diffs: "-7,1 +7,1", status: 200, size: 210, reason_kind: "Text" }, { name: "debug", value: "no", reason_kind: "Text" }] }]));
    return outcome("");
  });
  const r = json(await x8Scan.run({ url: "http://x.test/reflect", timeout_s: 5 } as never));
  expect(r.count).toBe(2);
  expect(r.parameters[0]).toMatchObject({ url: "http://x.test/reflect", method: "GET", parameter: "admin", reason: "Text", size: 210 });
  expect(r.parameters[1]).toMatchObject({ parameter: "debug", value: "no" });
});

it("arjun_scan lê o JSON {url: {method, params}} e devolve os parâmetros", async () => {
  h.runCommand.mockImplementation(async (cmd: string) => {
    expect(cmd).toContain("-oJ '");
    expect(cmd).not.toContain(" -q");
    const out = argAfter(cmd, "-oJ");
    fs.writeFileSync(out, JSON.stringify({ "http://x.test/reflect": { method: "GET", params: ["admin", "debug"] } }));
    return outcome("Parameters found: admin, debug");
  });
  const r = json(await arjunScan.run({ url: "http://x.test/reflect", threads: 2 } as never));
  expect(r).toMatchObject({ tool: "arjun", count: 1 });
  expect(r.parameters[0]).toEqual({ url: "http://x.test/reflect", method: "GET", parameters: ["admin", "debug"] });
});

it("katana_crawl e naabu_scan normalizam JSONL; dnsx_resolve envia lista de alvos", async () => {
  h.runCommand.mockResolvedValueOnce(outcome('{"request":{"endpoint":"http://x.test/a","method":"GET"},"response":{"status_code":200},"source":"html"}\n{"request":{"endpoint":"http://x.test/app.js","method":"GET"},"response":{"status_code":200}}\n'));
  const k = json(await katanaCrawl.run({ url: "http://x.test/", depth: 2 } as never));
  expect(k.count).toBe(2);
  expect(k.jsFiles).toEqual(["http://x.test/app.js"]);

  h.runCommand.mockResolvedValueOnce(outcome('{"host":"127.0.0.1","ip":"127.0.0.1","port":18080}\n{"host":"127.0.0.1","port":18081}\n{"host":"127.0.0.1","port":18080}\n'));
  const n = json(await naabuScan.run({ host: "127.0.0.1", ports: "18080,18081" } as never));
  expect(n.count).toBe(2);
  expect(n.ports.map((p: any) => p.port)).toEqual([18080, 18081]);

  h.runCommand.mockResolvedValueOnce(outcome('{"host":"example.com","a":["93.184.216.34"],"status_code":"NOERROR"}\n'));
  const d = json(await dnsxResolve.run({ target: "example.com", types: ["a", "mx"] } as never));
  expect(String(h.runCommand.mock.calls.at(-1)![0])).toContain("-a -mx");
  expect(d.records[0]).toMatchObject({ host: "example.com", a: ["93.184.216.34"] });
});

it("secret_scan mascara segredos e recon_urls agrega fontes", async () => {
  const s = json(await secretScan.run({ text: 'aws=AKIAIOSFODNN7EXAMPLE tok=ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890 password="supersecret123"' } as never));
  expect(s.count).toBeGreaterThanOrEqual(2);
  expect(s.matches.map((m: any) => m.pattern)).toEqual(expect.arrayContaining(["aws-access-key-id", "github-token", "generic-secret-assignment"]));
  expect(JSON.stringify(s)).not.toContain("AKIAIOSFODNN7EXAMPLE");
  expect(JSON.stringify(s)).not.toContain("ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890");

  // recon_urls: katana + subjs via CLI mock; subjs lê o arquivo de entrada e devolve JS
  h.runCommand.mockImplementation(async (cmd: string) => {
    if (cmd.includes("katana")) return outcome('{"request":{"endpoint":"http://x.test/a?q=1"}}\n{"request":{"endpoint":"http://x.test/b"}}\n');
    if (cmd.includes("subjs")) return outcome("http://x.test/app.js\nhttp://x.test/a?q=1\n");
    return outcome("");
  });
  const r = json(await reconUrls.run({ target: "http://x.test/", sources: ["katana", "subjs"], filter: "params" } as never));
  expect(r.bySource).toEqual({ katana: 2, subjs: 2 });
  expect(r.urls).toEqual(["http://x.test/a?q=1"]);
});

it("trufflehog_scan valida alvo git e mascara o segredo no resultado", async () => {
  h.runCommand.mockResolvedValue(outcome('{"DetectorName":"AWS","Verified":true,"Raw":"AKIAIOSFODNN7EXAMPLE","SourceMetadata":{"Data":{"Git":{"commit":"abc123","file":"a.py","line":3}}}}\n'));
  const r = json(await trufflehogScan.run({ mode: "git", target: "https://github.com/org/repo" } as never));
  expect(String(h.runCommand.mock.calls[0][0])).toContain("git 'https://github.com/org/repo'");
  expect(r.findings[0]).toMatchObject({ detector: "AWS", verified: true, commit: "abc123", file: "a.py", line: 3 });
  expect(r.findings[0].preview).not.toContain("AKIAIOSFODNN7EXAMPLE");
  const bad = await trufflehogScan.run({ mode: "git", target: "../fora" } as never);
  expect(bad.isError).toBe(true);
});
