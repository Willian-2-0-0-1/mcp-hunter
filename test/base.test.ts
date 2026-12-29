import { afterAll, beforeAll, expect, it } from "vitest";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";

const ws = fs.mkdtempSync(path.join(os.tmpdir(), "hunter-base-"));
process.env.HUNTER_WORKSPACE = ws;

const { WORKSPACE_ROOT } = await import("../src/config.js");
const { shellExec } = await import("../src/tools/shell.js");
const { fsRead, fsWrite, fsList } = await import("../src/tools/fs.js");
const { httpRequest } = await import("../src/tools/http.js");
const { jsonExtract, regexScan } = await import("../src/tools/utils.js");

type ToolResult = { content: Array<{ type: string; text?: string }>; isError?: boolean };
const text = (r: ToolResult) => r.content[0]?.text ?? "";
const json = (r: ToolResult) => JSON.parse(text(r));

afterAll(() => {
  fs.rmSync(ws, { recursive: true, force: true });
});

/* ------------------------------------------------------------------ */
/* fs_*                                                                */
/* ------------------------------------------------------------------ */

it("fs_write/fs_read/fs_list funcionam dentro do workspace", async () => {
  expect(WORKSPACE_ROOT).toBe(path.resolve(ws));
  const w = json(await fsWrite.run({ path: "dir/a.txt", content: "um\ndois\n" }));
  expect(w).toMatchObject({ path: "dir/a.txt", mode: "write" });
  expect(fs.readFileSync(path.join(ws, "dir", "a.txt"), "utf8")).toBe("um\ndois\n");

  const all = json(await fsRead.run({ path: "dir/a.txt" }));
  expect(all).toMatchObject({ totalLines: 2, offset: 1, returned: 2, content: "um\ndois", truncated: false });

  const paged = json(await fsRead.run({ path: "dir/a.txt", offset: 2, limit: 1 }));
  expect(paged).toMatchObject({ offset: 2, returned: 1, content: "dois", truncated: false });
  const truncated = json(await fsRead.run({ path: "dir/a.txt", limit: 1 }));
  expect(truncated).toMatchObject({ returned: 1, truncated: true });

  json(await fsWrite.run({ path: "dir/a.txt", content: "tres", append: true }));
  expect(fs.readFileSync(path.join(ws, "dir", "a.txt"), "utf8")).toBe("um\ndois\ntres");

  fs.writeFileSync(path.join(ws, ".oculto"), "x");
  const list = json(await fsList.run({ path: ".", depth: 2 }));
  expect(list.entries.map((e: any) => e.path)).toEqual(expect.arrayContaining(["dir", "dir/a.txt"]));
  expect(list.entries.map((e: any) => e.path)).not.toContain(".oculto");

  const withHidden = json(await fsList.run({ path: ".", include_hidden: true }));
  expect(withHidden.entries.map((e: any) => e.path)).toContain(".oculto");
});

it("fs_* rejeita traversal, caminho absoluto fora e nomes de diretório inválidos", async () => {
  for (const bad of ["../fora.txt", "sub/../../fora.txt", path.join(os.tmpdir(), "fora-abs.txt"), "/etc/passwd"]) {
    const r = await fsWrite.run({ path: bad, content: "x" });
    expect(r.isError).toBe(true);
    expect(text(r)).toContain("fora do workspace");
    const rr = await fsRead.run({ path: bad });
    expect(rr.isError).toBe(true);
  }
  expect(fs.existsSync(path.join(ws, "..", "fora.txt"))).toBe(false);
  // "..algo" é um nome válido DENTRO da raiz (não é traversal)
  expect((await fsWrite.run({ path: "..permitido", content: "ok" })).isError).not.toBe(true);
  expect(fs.existsSync(path.join(ws, "..permitido"))).toBe(true);

  expect((await fsRead.run({ path: "dir" })).isError).toBe(true);
  expect((await fsList.run({ path: "dir/a.txt" })).isError).toBe(true);
  expect((await fsList.run({ path: "nao-existe" })).isError).toBe(true);
});

it("fs_* bloqueia escape por symlink para fora do workspace", async () => {
  const outside = fs.mkdtempSync(path.join(os.tmpdir(), "hunter-outside-"));
  fs.writeFileSync(path.join(outside, "segredo.txt"), "segredo");
  const link = path.join(ws, "link-fora");
  let created = false;
  try {
    fs.symlinkSync(outside, link, process.platform === "win32" ? "junction" : "dir");
    created = true;
  } catch {
    created = false;
  }
  try {
    if (!created) {
      // Windows sem permissão de symlink: nada a testar aqui.
      return;
    }
    const r = await fsRead.run({ path: "link-fora/segredo.txt" });
    expect(r.isError).toBe(true);
    expect(text(r)).toContain("symlink");
    const w = await fsWrite.run({ path: "link-fora/novo.txt", content: "x" });
    expect(w.isError).toBe(true);
    expect(fs.existsSync(path.join(outside, "novo.txt"))).toBe(false);
  } finally {
    try {
      fs.unlinkSync(link);
    } catch {
      /* ignore */
    }
    fs.rmSync(outside, { recursive: true, force: true });
  }
});

/* ------------------------------------------------------------------ */
/* shell_exec                                                          */
/* ------------------------------------------------------------------ */

it("shell_exec roda comandos, propaga exit code e pipefail", async () => {
  const echo = json(await shellExec.run({ command: "echo ola-hunter" }));
  expect(echo.stdout).toBe("ola-hunter\n");
  expect(echo.exitCode).toBe(0);
  expect(echo.timedOut).toBe(false);
  expect(echo.truncated).toBe(false);

  const code = json(await shellExec.run({ command: "echo falhou >&2; exit 3" }));
  expect(code.exitCode).toBe(3);
  expect(code.stderr).toContain("falhou");

  const pipe = json(await shellExec.run({ command: "false | true" }));
  expect(pipe.exitCode).toBe(1);
});

it("shell_exec respeita cwd dentro do workspace e rejeita cwd fora", async () => {
  fs.mkdirSync(path.join(ws, "sub"), { recursive: true });
  const r = json(await shellExec.run({ command: `node -e "console.log(process.cwd())"`, cwd: "sub" }));
  expect(r.exitCode).toBe(0);
  expect(fs.realpathSync(r.stdout.trim()).toLowerCase()).toBe(fs.realpathSync(path.join(ws, "sub")).toLowerCase());

  const bad = await shellExec.run({ command: "pwd", cwd: "../" });
  expect(bad.isError).toBe(true);
  expect(text(bad)).toContain("cwd inválido");
});

it("shell_exec limita a saída em bytes durante a coleta", async () => {
  const big = json(
    await shellExec.run({
      command: `node -e "process.stdout.write('x'.repeat(80000)); process.stderr.write('y'.repeat(80000))"`,
      max_output_bytes: 1000,
    }),
  );
  expect(big.truncated).toBe(true);
  expect(Buffer.byteLength(big.stdout, "utf8")).toBeLessThanOrEqual(1000);
  expect(Buffer.byteLength(big.stderr, "utf8")).toBeLessThanOrEqual(1000);
});

it("shell_exec mata o grupo de processos no timeout", async () => {
  const t0 = Date.now();
  const r = json(await shellExec.run({ command: "sleep 30 & wait", timeout_ms: 300 }));
  const elapsed = Date.now() - t0;
  expect(r.timedOut).toBe(true);
  expect(elapsed).toBeLessThan(6000);
});

/* ------------------------------------------------------------------ */
/* json_extract / regex_scan                                           */
/* ------------------------------------------------------------------ */

const DOC = JSON.stringify({
  results: [
    { ip: "1.1.1.1", port: 80, tags: ["a", "b"] },
    { ip: "2.2.2.2", port: 443, tags: ["c"] },
  ],
  mapas: { chave: "valor", outra: 42 },
});

it("json_extract: dot/bracket, wildcard (inclusive aninhado), prefixo $ e default", async () => {
  expect(json(await jsonExtract.run({ json: DOC, path: "results[0].ip" }))).toMatchObject({ found: true, value: "1.1.1.1" });
  expect(json(await jsonExtract.run({ json: DOC, path: "$.results[0].ip" }))).toMatchObject({ found: true, value: "1.1.1.1" });
  expect(json(await jsonExtract.run({ json: DOC, path: "results[*].port" }))).toMatchObject({ found: true, value: [80, 443] });
  expect(json(await jsonExtract.run({ json: DOC, path: "results[*].tags[*]" }))).toMatchObject({ found: true, value: [["a", "b"], ["c"]] });
  expect(json(await jsonExtract.run({ json: DOC, path: "mapas['chave']" }))).toMatchObject({ found: true, value: "valor" });
  expect(json(await jsonExtract.run({ json: DOC, path: 'mapas["outra"]' }))).toMatchObject({ found: true, value: 42 });

  const miss = json(await jsonExtract.run({ json: DOC, path: "results[9].ip" }));
  expect(miss).toMatchObject({ found: false, value: null, defaultApplied: false });
  const fb = json(await jsonExtract.run({ json: DOC, path: "nao.existe", default: "fallback" }));
  expect(fb).toMatchObject({ found: false, value: "fallback", defaultApplied: true });
  // propriedades herdadas não são resolvidas
  expect(json(await jsonExtract.run({ json: DOC, path: "__proto__" })).found).toBe(false);

  const invalid = await jsonExtract.run({ json: "{nao-json", path: "a" });
  expect(invalid.isError).toBe(true);
  expect(text(invalid)).toContain("JSON inválido");
});

it("regex_scan: matches, flags, unique, limit e validação de flags/regex", async () => {
  const scan = json(
    await regexScan.run({
      text: "IPs: 10.0.0.1 e 10.0.0.1 e 192.168.1.9",
      pattern: "(\\d{1,3}(?:\\.\\d{1,3}){3})",
    }),
  );
  expect(scan.count).toBe(3);
  expect(scan.flags).toContain("g");
  expect(scan.matches[0]).toMatchObject({ match: "10.0.0.1", index: 5, groups: ["10.0.0.1"] });

  const uniq = json(
    await regexScan.run({ text: "a A a", pattern: "a", flags: "i", unique: true }),
  );
  expect(uniq.count).toBe(2);

  const limited = json(await regexScan.run({ text: "aaaaa", pattern: "a", limit: 2 }));
  expect(limited.count).toBe(2);
  expect(limited.truncated).toBe(true);

  for (const flags of ["y", "d", "gx", ""]) {
    const bad = await regexScan.run({ text: "a", pattern: "a", flags });
    expect(bad.isError).toBe(true);
    expect(text(bad)).toContain("flags inválidas");
  }
  const badRe = await regexScan.run({ text: "a", pattern: "(" });
  expect(badRe.isError).toBe(true);
  expect(text(badRe)).toContain("regex inválida");
});

/* ------------------------------------------------------------------ */
/* http_request                                                        */
/* ------------------------------------------------------------------ */

let server: http.Server;
let base = "";
const sockets = new Set<import("node:net").Socket>();

beforeAll(async () => {
  server = http.createServer((req, res) => {
    if (req.url === "/ok") {
      res.writeHead(200, { "content-type": "application/json", "x-test": "yes" });
      res.end(JSON.stringify({ ok: true }));
    } else if (req.url === "/big") {
      res.writeHead(200, { "content-type": "text/plain" });
      res.end("a".repeat(200_000));
    } else if (req.url === "/redirect") {
      res.writeHead(302, { location: "/ok" });
      res.end();
    } else if (req.url === "/echo" && req.method === "POST") {
      let body = "";
      req.on("data", (c) => (body += c));
      req.on("end", () => res.end(`recebido:${body}`));
    } else if (req.url === "/slow") {
      // nunca responde (o cliente deve estourar o timeout)
    } else {
      res.writeHead(404);
      res.end("nao");
    }
  });
  server.on("connection", (s) => {
    sockets.add(s);
    s.on("close", () => sockets.delete(s));
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
  const addr = server.address() as import("node:net").AddressInfo;
  base = `http://127.0.0.1:${addr.port}`;
});

afterAll(async () => {
  for (const s of sockets) s.destroy();
  await new Promise<void>((resolve) => server.close(() => resolve()));
});

it("http_request: GET, redirect, POST com body e headers", async () => {
  const ok = json(await httpRequest.run({ url: `${base}/ok` }));
  expect(ok).toMatchObject({ status: 200, contentType: "application/json" });
  expect(JSON.parse(ok.body)).toEqual({ ok: true });
  expect(ok.headers["x-test"]).toBe("yes");

  const redir = json(await httpRequest.run({ url: `${base}/redirect` }));
  expect(redir.status).toBe(200);
  expect(redir.finalUrl).toMatch(/\/ok$/);

  const post = json(await httpRequest.run({ url: `${base}/echo`, method: "POST", body: "abc" }));
  expect(post.body).toBe("recebido:abc");
});

it("http_request: trunca body em streaming e respeita timeout", async () => {
  const trunc = json(await httpRequest.run({ url: `${base}/big`, max_body_bytes: 500 }));
  expect(trunc.bodyTruncated).toBe(true);
  expect(trunc.bytes).toBe(500);
  expect(trunc.body.length).toBe(500);

  const fast = json(await httpRequest.run({ url: `${base}/ok`, max_body_bytes: 100_000 }));
  expect(fast.bodyTruncated).toBe(false);

  const t0 = Date.now();
  const slow = await httpRequest.run({ url: `${base}/slow`, timeout_ms: 300 });
  expect(slow.isError).toBe(true);
  expect(text(slow)).toContain("requisição falhou");
  expect(Date.now() - t0).toBeLessThan(4000);
});
