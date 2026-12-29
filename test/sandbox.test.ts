import { expect, it } from "vitest";

process.env.HUNTER_SANDBOX_TIMEOUT_MS = "400";
const { NodeVmExecutor } = await import("../src/executor/node-sandbox.js");

const fns = {
  echo: async (args: any) => ({ got: args }),
  failJson: async () => {
    throw new Error(JSON.stringify({ error: "negócio: falhou" }));
  },
  failText: async () => {
    throw new Error("erro cru do upstream");
  },
};
const executor = new NodeVmExecutor();
const run = (code: string) => executor.execute(code, [{ name: "codemode", fns }]);

it("expõe codemode.<tool>(args) devolvendo {content:[{text}], isError}", async () => {
  const r = await run(`async () => {
    const r = await codemode.echo({ x: 1 });
    return { isError: r.isError, payload: JSON.parse(r.content[0].text) };
  }`);
  expect(r.error).toBeUndefined();
  expect(r.result).toEqual({ isError: false, payload: { got: { x: 1 } } });
});

it("erro de negócio vira isError=true com {\"error\": ...} no text", async () => {
  const r = await run(`async () => {
    const a = await codemode.failJson({});
    const b = await codemode.failText({});
    return { a: { isError: a.isError, body: JSON.parse(a.content[0].text) }, b: { isError: b.isError, body: JSON.parse(b.content[0].text) } };
  }`);
  expect(r.result).toEqual({
    a: { isError: true, body: { error: "negócio: falhou" } },
    b: { isError: true, body: { error: "erro cru do upstream" } },
  });
});

it("aceita corpo solto com return e arrow function completa", async () => {
  const body = await run(`const r = await codemode.echo({ a: 2 }); return JSON.parse(r.content[0].text);`);
  expect(body.result).toEqual({ got: { a: 2 } });
  const arrow = await run(`async () => 42`);
  expect(arrow.result).toBe(42);
});

it("captura console.log/warn/error em logs", async () => {
  const r = await run(`async () => { console.log("oi", { a: 1 }); console.warn("cuidado"); console.error("falha"); return { ok: true }; }`);
  expect(r.result).toEqual({ ok: true });
  expect(r.logs).toEqual(expect.arrayContaining(["oi {\"a\":1}", "[warn] cuidado", "[error] falha"]));
});

it("erros de sintaxe e exceções viram error (nunca lança)", async () => {
  const syn = await run(`async () => {`);
  expect(syn.result).toBeNull();
  expect(syn.error).toMatch(/SyntaxError/);
  const thrown = await run(`async () => { throw new Error("explodiu"); }`);
  expect(thrown.error).toContain("explodiu");
});

it("bloqueia escapes clássicos via .constructor/.constructor (code generation desligada e sem objetos do host)", async () => {
  const attempts: Array<[string, string]> = [
    ["fn", `async () => { try { return { escaped: codemode.echo.constructor("return process")().pid }; } catch (e) { return { blocked: String(e) }; } }`],
    ["result", `async () => { const r = await codemode.echo({}); try { return { escaped: r.constructor.constructor("return process")().pid }; } catch (e) { return { blocked: String(e) }; } }`],
    ["console", `async () => { try { return { escaped: console.log.constructor("return process")().pid }; } catch (e) { return { blocked: String(e) }; } }`],
    ["literal", `async () => { try { return { escaped: ({}).constructor.constructor("return process")().pid }; } catch (e) { return { blocked: String(e) }; } }`],
    ["globalThis", `async () => { try { return { escaped: globalThis.constructor.constructor("return process")().pid }; } catch (e) { return { blocked: String(e) }; } }`],
  ];
  for (const [name, code] of attempts) {
    const r = await run(code);
    const res = r.result as { escaped?: unknown; blocked?: string };
    expect(res.escaped, name).toBeUndefined();
    expect(res.blocked, name).toBeTruthy();
    expect(res.blocked, name).toMatch(/EvalError|disallowed|not a function|undefined/i);
  }
});

it("não expõe process/require/fetch no sandbox", async () => {
  const r = await run(`async () => ({ process: typeof process, require: typeof require, fetch: typeof fetch })`);
  expect(r.result).toEqual({ process: "undefined", require: "undefined", fetch: "undefined" });
});

it("argumentos não serializáveis devolvem erro de negócio sem derrubar o sandbox", async () => {
  const r = await run(`async () => { const a = {}; a.self = a; const res = await codemode.echo(a); return { isError: res.isError, body: JSON.parse(res.content[0].text) }; }`);
  expect(r.result).toEqual({ isError: true, body: { error: expect.stringMatching(/serializ/) } });
});

it("promise pendente e loop síncrono estouram no timeout configurado", async () => {
  const t0 = Date.now();
  const pending = await run(`async () => { await new Promise(() => {}); }`);
  expect(pending.error).toMatch(/timeout do sandbox/);
  expect(Date.now() - t0).toBeLessThan(3000);

  const t1 = Date.now();
  const loop = await run(`async () => { while (true) {} }`);
  expect(loop.error).toMatch(/timed out|timeout/i);
  expect(Date.now() - t1).toBeLessThan(3000);
});

it("código não-string retorna erro em vez de lançar", async () => {
  const r = await executor.execute(123 as unknown as string, [{ name: "codemode", fns }]);
  expect(r.error).toMatch(/código inválido/);
});
