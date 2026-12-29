import { afterAll, beforeAll, expect, it } from "vitest";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { z } from "zod";

const ws = fs.mkdtempSync(path.join(os.tmpdir(), "hunter-adopt-"));
process.env.HUNTER_WORKSPACE = ws;

const { portScan, httpProbe, dirBust, techFingerprint, dnsEnum, cveLookup } = await import("../src/tools/adopt.js");

type ToolResult = { content: Array<{ type: string; text?: string }>; isError?: boolean };
const json = (r: ToolResult) => JSON.parse(r.content[0]?.text ?? "null");

const sockets = new Set<import("node:net").Socket>();
let base = "";
let lastUserAgent = "";
let httpServer: http.Server;
let tcpServer: net.Server;
let openPort = 0;

beforeAll(async () => {
  httpServer = http.createServer((req, res) => {
    lastUserAgent = String(req.headers["user-agent"] ?? "");
    const url = req.url ?? "/";
    if (url === "/") {
      res.writeHead(200, {
        "content-type": "text/html; charset=utf-8",
        "server": "HunterTest/1.0",
        "x-powered-by": "PHP/8.2",
        "set-cookie": "PHPSESSID=abc; Path=/",
      });
      res.end('<html><head><title>Hunter Page</title><meta name="generator" content="WordPress 6.4"></head><body>ok</body></html>');
    } else if (url === "/admin") {
      res.writeHead(200, { "content-type": "text/plain" });
      res.end("admin ok");
    } else if (url === "/login") {
      res.writeHead(403, { "content-type": "text/plain" });
      res.end("forbidden");
    } else if (url === "/page.php") {
      res.writeHead(200, { "content-type": "text/plain" });
      res.end("<?php echo 1;");
    } else if (url === "/api") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: true }));
    } else {
      res.writeHead(404, { "content-type": "text/plain" });
      res.end("not found");
    }
  });
  httpServer.on("connection", (s) => {
    sockets.add(s);
    s.on("error", () => {});
    s.on("close", () => sockets.delete(s));
  });
  await new Promise<void>((resolve) => httpServer.listen(0, "127.0.0.1", () => resolve()));
  base = `http://127.0.0.1:${(httpServer.address() as net.AddressInfo).port}`;

  tcpServer = net.createServer((socket) => {
    socket.on("error", () => {});
    socket.end();
  });
  await new Promise<void>((resolve) => tcpServer.listen(0, "127.0.0.1", () => resolve()));
  openPort = (tcpServer.address() as net.AddressInfo).port;
});

afterAll(async () => {
  for (const s of sockets) s.destroy();
  await new Promise<void>((resolve) => httpServer.close(() => resolve()));
  await new Promise<void>((resolve) => tcpServer.close(() => resolve()));
  fs.rmSync(ws, { recursive: true, force: true });
});

it("port_scan encontra a porta TCP aberta e ignora a fechada", async () => {
  // Descobre uma porta livre (fechada): abre, pega a porta e fecha.
  const probe = net.createServer();
  await new Promise<void>((resolve) => probe.listen(0, "127.0.0.1", () => resolve()));
  const closedPort = (probe.address() as net.AddressInfo).port;
  await new Promise<void>((resolve) => probe.close(() => resolve()));

  const out = json(await portScan.run({ target: "127.0.0.1", ports: `${openPort},${closedPort}`, timeout_ms: 30_000 }));
  expect(Array.isArray(out.open_ports)).toBe(true);
  const ports = out.open_ports.map((p: any) => p.port);
  expect(ports).toContain(openPort);
  expect(ports).not.toContain(closedPort);
  expect(out.count).toBe(ports.length);
  expect(["nmap", "masscan", "connect-scan"]).toContain(out.tool);
});

it("port_scan devolve erro para lista de portas inválida e os schemas Zod rejeitam argumentos ruins", async () => {
  const empty = await portScan.run({ target: "127.0.0.1", ports: "99999-abc", timeout_ms: 5000 });
  expect(empty.isError).toBe(true);
  expect(empty.content[0]?.text).toContain("portas inválida");

  const parse = (tool: { shape: z.ZodRawShape }, args: unknown) => z.object(tool.shape).safeParse(args);
  expect(parse(portScan, { target: "http://exemplo.com/", ports: "80" }).success).toBe(false);
  expect(parse(portScan, { target: "127.0.0.1", ports: "" }).success).toBe(false);
  expect(parse(dnsEnum, { domain: "x".repeat(300) }).success).toBe(false);
  expect(parse(dnsEnum, { domain: "example.com", types: ["A", "BOGUS"] }).success).toBe(false);
  expect(parse(cveLookup, { cve_id: "cve-2024-3400" }).success).toBe(false);
  expect(parse(httpProbe, { urls: [] }).success).toBe(false);
});

it("http_probe sonda lote preservando ordem e marca URLs mortas", async () => {
  const out = json(
    await httpProbe.run({ urls: [`${base}/`, `${base}/missing`, "http://127.0.0.1:1/"], timeout_ms: 15_000 }),
  );
  expect(["httpx", "curl", "fetch"]).toContain(out.tool);
  expect(out.count).toBe(3);
  expect(out.results).toHaveLength(3);
  expect(out.results[0]).toMatchObject({ alive: true, status_code: 200, title: "Hunter Page" });
  expect(out.results[1]).toMatchObject({ alive: true, status_code: 404 });
  expect(out.results[2].alive).toBe(false);
  expect(out.alive).toBe(2);

  lastUserAgent = "";
  const withUa = json(await httpProbe.run({ urls: `${base}/api`, user_agent: "HunterProbe/9.9", timeout_ms: 10_000 }));
  expect(withUa.results[0]).toMatchObject({ alive: true, status_code: 200 });
  expect(lastUserAgent).toBe("HunterProbe/9.9");
});

it("dir_bust acha diretórios/arquivos da wordlist com extensões e ignora 404", async () => {
  const wl = path.join(ws, "words.txt");
  fs.writeFileSync(wl, "# comentário\nadmin\nlogin\nnaoexiste\n\npage\n");
  const out = json(await dirBust.run({ url: base, wordlist: wl, extensions: ["php"], timeout_ms: 25_000 }));
  expect(["dirb", "fetch"]).toContain(out.tool);
  const found = out.results.map((r: any) => [new URL(r.url).pathname, r.status]).sort();
  expect(found).toEqual([
    ["/admin", 200],
    ["/login", 403],
    ["/page.php", 200],
  ]);
  expect(out.count).toBe(3);
  expect(out.results.some((r: any) => r.status === 404)).toBe(false);
});

it("dir_bust devolve erro claro para wordlist inexistente", async () => {
  const r = await dirBust.run({ url: base, wordlist: path.join(ws, "nao-existe.txt") });
  expect(r.isError).toBe(true);
  expect(r.content[0]?.text).toContain("wordlist não encontrada");
});

it("tech_fingerprint identifica tecnologias e respeita user_agent", async () => {
  lastUserAgent = "";
  const out = json(await techFingerprint.run({ url: base, user_agent: "HunterQA/1.0", timeout_ms: 15_000 }));
  expect(["whatweb", "headers"]).toContain(out.tool);
  expect(out.status_code).toBe(200);
  const serialized = JSON.stringify(out.technologies);
  expect(serialized).toMatch(/Hunter Page|Title/i);
  expect(serialized).toMatch(/PHP|X-Powered-By|Server|HunterTest/i);
  expect(lastUserAgent).toBe("HunterQA/1.0");
});

it("tech_fingerprint devolve erro em URL inalcançável", async () => {
  const r = await techFingerprint.run({ url: "http://127.0.0.1:1/", timeout_ms: 3000 });
  expect(r.isError).toBe(true);
  expect(r.content[0]?.text).toMatch(/falha ao identificar tecnologias/);
});
