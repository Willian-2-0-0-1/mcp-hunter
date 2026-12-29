import { afterAll, beforeAll, expect, it } from "vitest";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";

const ws = fs.mkdtempSync(path.join(os.tmpdir(), "hunter-int-"));
process.env.HUNTER_WORKSPACE = ws;
process.env.HUNTER_SANDBOX_TIMEOUT_MS = "1500";

const { createHunterServer } = await import("../src/server.js");

const TOOL_NAMES = [
  "shell_exec", "fs_read", "fs_write", "fs_list", "http_request", "json_extract", "regex_scan",
  "subdomain_enum", "dns_enum", "port_scan", "http_probe", "wayback_urls", "dir_bust", "tech_fingerprint", "cve_lookup",
];

let client: Client;
let server: Awaited<ReturnType<typeof createHunterServer>>;

beforeAll(async () => {
  server = await createHunterServer();
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await server.connect(serverTransport);
  client = new Client({ name: "hunter-int-test", version: "1.0.0" });
  await client.connect(clientTransport);
});

afterAll(async () => {
  await client.close().catch(() => {});
  await server.close().catch(() => {});
  fs.rmSync(ws, { recursive: true, force: true });
});

async function code(source: string) {
  const res = await client.callTool({ name: "code", arguments: { code: source } });
  const text = (res.content as Array<{ text?: string }>)[0]?.text ?? "";
  return { res, text };
}

it("expõe uma única tool `code` com o contrato completo na descrição", async () => {
  const { tools } = await client.listTools();
  expect(tools.map((t) => t.name)).toEqual(["code"]);
  const desc = tools[0].description ?? "";
  for (const name of TOOL_NAMES) expect(desc).toContain(name);
  for (const marker of ["codemode", "--- TRUNCATED ---", "content[0].text", "HUNTER_SANDBOX_TIMEOUT_MS"]) {
    expect(desc).toContain(marker);
  }
  expect(desc).toMatch(/declare (const|function|namespace|var)? ?codemode|codemode: \{/);
});

it("orquestra várias tools num único script e devolve JSON consolidado", async () => {
  const { res, text } = await code(`async () => {
    await codemode.fs_write({ path: "proj/notas.txt", content: "alpha 10.0.0.1\\nbeta 10.0.0.2\\n" });
    const read = JSON.parse((await codemode.fs_read({ path: "proj/notas.txt" })).content[0].text);
    const list = JSON.parse((await codemode.fs_list({ path: "proj", depth: 1 })).content[0].text);
    const ips = JSON.parse((await codemode.regex_scan({ text: read.content, pattern: "10\\\\.0\\\\.0\\\\.\\\\d+" })).content[0].text);
    const first = JSON.parse((await codemode.json_extract({ json: JSON.stringify({ ips: ips.matches.map((m) => m.match) }), path: "$.ips[0]" })).content[0].text);
    const sh = JSON.parse((await codemode.shell_exec({ command: "echo shell-ok" })).content[0].text);
    return { lines: read.totalLines, files: list.entries.map((e) => e.path), ipCount: ips.count, first: first.value, shell: sh.stdout.trim() };
  }`);
  expect(res.isError).not.toBe(true);
  expect(JSON.parse(text)).toEqual({
    lines: 2,
    files: ["notas.txt"],
    ipCount: 2,
    first: "10.0.0.1",
    shell: "shell-ok",
  });
});

it("erro de negócio (caminho fora do workspace) chega como {\"error\"} + isError=true dentro do script", async () => {
  const { text } = await code(`async () => {
    const r = await codemode.fs_read({ path: "../fora.txt" });
    return { isError: r.isError, body: JSON.parse(r.content[0].text) };
  }`);
  const out = JSON.parse(text);
  expect(out.isError).toBe(true);
  expect(out.body.error).toMatch(/fora do workspace/);
});

it("validação Zod de argumentos vira erro com mensagem do campo (too_small etc.)", async () => {
  const { text } = await code(`async () => {
    const r = await codemode.fs_read({ path: "" });
    return { isError: r.isError, body: JSON.parse(r.content[0].text) };
  }`);
  const out = JSON.parse(text);
  expect(out.isError).toBe(true);
  expect(out.body.error).toMatch(/Input validation error/i);
  expect(out.body.error).toMatch(/too small|too_small/i);
  expect(out.body.error).toMatch(/path/);
});

it("script que lança erro devolve Error: ... com isError=true", async () => {
  const { res, text } = await code(`async () => { throw new Error("falha proposital"); }`);
  expect(res.isError).toBe(true);
  expect(text).toMatch(/^Error: /);
  expect(text).toContain("falha proposital");
});

it("timeout do sandbox é configurável por HUNTER_SANDBOX_TIMEOUT_MS", async () => {
  const { res, text } = await code(`async () => { await new Promise(() => {}); }`);
  expect(res.isError).toBe(true);
  expect(text).toMatch(/timeout do sandbox após 1500ms/);
});

it("tentativa de escape no sandbox é bloqueada", async () => {
  const { text } = await code(`async () => {
    try {
      const p = codemode.fs_read.constructor("return process")().pid;
      return { escaped: p };
    } catch (e) {
      return { blocked: String(e) };
    }
  }`);
  const out = JSON.parse(text);
  expect(out.escaped).toBeUndefined();
  expect(out.blocked).toMatch(/EvalError|disallowed/i);
});
