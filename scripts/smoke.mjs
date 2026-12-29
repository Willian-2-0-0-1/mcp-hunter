#!/usr/bin/env node
/**
 * Smoke test ponta a ponta via stdio: sobe o servidor compilado (dist/index.js)
 * como um cliente MCP real (StdioClientTransport), confere a tool única `code`
 * e roda um script code-mode orquestrando fs/shell/json/regex.
 *
 * Uso: npm run build && node scripts/smoke.mjs
 * (aceita SMOKE_COMMAND/SMOKE_ARGS para apontar para outro executável, ex.: docker)
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const entry = path.join(root, "dist", "index.js");
if (!fs.existsSync(entry)) {
  console.error("[smoke] dist/index.js ausente — rode `npm run build` primeiro.");
  process.exit(1);
}

const ws = fs.mkdtempSync(path.join(os.tmpdir(), "hunter-smoke-"));
const transport = new StdioClientTransport({
  command: process.execPath,
  args: [entry],
  env: { ...process.env, HUNTER_WORKSPACE: ws, HUNTER_SANDBOX_TIMEOUT_MS: "5000" },
  stderr: "pipe",
});
let stderr = "";
transport.stderr?.on("data", (d) => (stderr += String(d)));

const fail = (msg) => {
  console.error(`[smoke] FALHOU: ${msg}`);
  if (stderr.trim()) console.error(`[smoke] stderr do servidor:\n${stderr.trim()}`);
  process.exitCode = 1;
};

try {
  const client = new Client({ name: "hunter-smoke", version: "1.0.0" });
  await client.connect(transport);
  const { tools } = await client.listTools();
  const names = tools.map((t) => t.name);
  if (names.length !== 1 || names[0] !== "code") throw new Error(`esperava só a tool code, veio: ${names.join(", ")}`);
  const desc = tools[0].description ?? "";
  for (const marker of ["shell_exec", "cve_lookup", "--- TRUNCATED ---", "codemode", "content[0].text"]) {
    if (!desc.includes(marker)) throw new Error(`descrição sem o marcador: ${marker}`);
  }

  const res = await client.callTool({
    name: "code",
    arguments: {
      code: `async () => {
        await codemode.fs_write({ path: "smoke/hello.txt", content: "alfa\\nbeta\\n" });
        const read = JSON.parse((await codemode.fs_read({ path: "smoke/hello.txt" })).content[0].text);
        const listed = JSON.parse((await codemode.fs_list({ path: "smoke" })).content[0].text);
        const scan = JSON.parse((await codemode.regex_scan({ text: read.content, pattern: "\\\\w+" })).content[0].text);
        const sh = JSON.parse((await codemode.shell_exec({ command: "echo smoke-ok" })).content[0].text);
        const escaped = await codemode.fs_read({ path: "../fora.txt" });
        const bad = JSON.parse(escaped.content[0].text);
        return {
          lines: read.totalLines,
          files: listed.entries.map((e) => e.path),
          words: scan.count,
          shell: sh.stdout.trim(),
          blocked: escaped.isError === true && /fora do workspace/.test(bad.error),
        };
      }`,
    },
  });
  const text = res.content?.[0]?.text ?? "";
  if (res.isError) throw new Error(`tool code retornou erro: ${text.slice(0, 300)}`);
  const out = JSON.parse(text);
  const expected = { lines: 2, files: ["hello.txt"], words: 2, shell: "smoke-ok", blocked: true };
  for (const [k, v] of Object.entries(expected)) {
    if (JSON.stringify(out[k]) !== JSON.stringify(v)) throw new Error(`campo ${k}: esperado ${JSON.stringify(v)}, veio ${JSON.stringify(out[k])}`);
  }
  await client.close();
  console.log("[smoke] OK:", JSON.stringify(out));
} catch (err) {
  fail(err instanceof Error ? err.message : String(err));
} finally {
  await transport.close().catch(() => {});
  fs.rmSync(ws, { recursive: true, force: true });
}
