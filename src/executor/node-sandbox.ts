import vm from "node:vm";
import { SANDBOX_TIMEOUT_MS } from "../config.js";

/**
 * Executor code-mode sobre node:vm (contrato de @cloudflare/codemode):
 *   execute(code, providers) → ExecuteResult { result, error?, logs? }
 * Nunca lança — falhas viram `error` na forma aceita por `codeMcpServer`.
 *
 * Contrato com o código do agente: `codemode.<tool>(args)` devolve
 * { content: [{ type: "text", text: JSON }], isError } — em erro de negócio
 * `text` traz {"error": "..."} e `isError` é true.
 *
 * Isolamento: o código do agente roda num contexto vm sem `process`/`require`/
 * `fetch`, com `codeGeneration` (eval/Function/wasm) desabilitado. Toda a
 * ponte com o host é feita por strings JSON (dispatch/sink capturados em
 * closure no realm do sandbox) para que nenhum objeto/função do host fique
 * acessível ao código do agente — node:vm não é fronteira de segurança sozinho,
 * mas isso fecha os escapes clássicos via `.constructor`. (Para isolamento
 * forte de verdade, rode o processo inteiro no container descartável.)
 */

export interface HunterExecuteResult {
  result: unknown;
  error?: string;
  logs?: string[];
}

type SandboxFn = (args: unknown) => Promise<unknown>;

function formatMcpSuccess(plain: unknown): string {
  return JSON.stringify({
    content: [{ type: "text", text: JSON.stringify(plain ?? null) }],
    isError: false,
  });
}

function formatMcpError(err: unknown): string {
  const raw = err instanceof Error ? err.message : String(err);
  let text: string;
  try {
    // mensagens de erro upstream já são JSON {"error": "..."} — mantém 1 nível só
    text = JSON.stringify(JSON.parse(raw));
  } catch {
    text = JSON.stringify({ error: raw });
  }
  return JSON.stringify({ content: [{ type: "text", text }], isError: true });
}

/** Aceita arrow function/função completa OU corpo solto com `return`. */
export function buildSource(code: string): string {
  const trimmed = code.trim();
  const isFnExpr = /^(async\s+)?(function\b|(\([^()]*\)|[A-Za-z_$][\w$]*)\s*=>)/.test(trimmed);
  const fnExpr = isFnExpr ? `(${trimmed})` : `(async () => {\n${trimmed}\n})`;
  return [
    '"use strict";',
    "(function () {",
    `  return (${fnExpr})(codemode);`,
    "})()",
  ].join("\n");
}

/**
 * Bootstrap avaliado DENTRO do contexto vm: cria `codemode` e `console` no
 * realm do sandbox, com as funções do host (dispatch/sink) escondidas em
 * closure — nada do host é exposto além de primitivas JSON.
 */
const BOOTSTRAP_FACTORY = `(function (dispatch, sink, namesJson) {
  "use strict";
  var parse = JSON.parse, stringify = JSON.stringify;
  function errorResult(message) {
    return { content: [{ type: "text", text: stringify({ error: message }) }], isError: true };
  }
  var names = parse(namesJson);
  var codemode = {};
  names.forEach(function (name) {
    codemode[name] = async function (args) {
      var payload;
      try {
        payload = stringify(args === undefined ? {} : args);
      } catch (e) {
        return errorResult("argumentos não serializáveis em JSON");
      }
      if (payload === undefined) payload = "{}";
      var raw;
      try {
        raw = await dispatch(name, payload);
      } catch (e) {
        return errorResult("falha ao chamar " + name);
      }
      return parse(raw);
    };
  });
  Object.freeze(codemode);
  function fmt(a) {
    if (typeof a === "string") return a;
    try { return stringify(a); } catch (e) { return String(a); }
  }
  function join(args) { return args.map(fmt).join(" "); }
  var sandboxConsole = {
    log: function () { sink("", join(Array.prototype.slice.call(arguments))); },
    info: function () { sink("", join(Array.prototype.slice.call(arguments))); },
    warn: function () { sink("[warn] ", join(Array.prototype.slice.call(arguments))); },
    error: function () { sink("[error] ", join(Array.prototype.slice.call(arguments))); },
    debug: function () {},
  };
  return { codemode: codemode, console: sandboxConsole };
})`;

function withTimeout<T>(promise: Promise<T>, ms: number): Promise<T> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`timeout do sandbox após ${ms}ms`)), ms);
    timer.unref?.();
    promise.then(
      (value) => {
        clearTimeout(timer);
        resolve(value);
      },
      (err) => {
        clearTimeout(timer);
        reject(err);
      },
    );
  });
}

export class NodeVmExecutor {
  async execute(code: string, providers: unknown): Promise<HunterExecuteResult> {
    const logs: string[] = [];
    try {
      if (typeof code !== "string") {
        return { result: null, error: "código inválido: esperado uma string", logs };
      }
      const fns: Record<string, SandboxFn> = {};
      const collect = (record: Record<string, SandboxFn>) => {
        for (const [name, fn] of Object.entries(record)) {
          if (typeof fn === "function") fns[name] = fn;
        }
      };
      // codeMcpServer entrega [{ name: "codemode", fns }]; também aceita Record<nome, fn>.
      if (Array.isArray(providers)) {
        for (const provider of providers) {
          if (provider && typeof provider === "object") {
            const fnsOfProvider = (provider as { fns?: Record<string, SandboxFn> }).fns;
            if (fnsOfProvider && typeof fnsOfProvider === "object") collect(fnsOfProvider);
          }
        }
      } else if (providers && typeof providers === "object") {
        collect(providers as Record<string, SandboxFn>);
      }

      const names = Object.keys(fns);
      // Ponte host→sandbox: só strings JSON atravessam.
      const dispatch = async (name: unknown, argsJson: unknown): Promise<string> => {
        const toolName = typeof name === "string" ? name : "";
        if (!Object.prototype.hasOwnProperty.call(fns, toolName)) {
          return formatMcpError(new Error(`tool desconhecida: ${toolName}`));
        }
        let args: unknown = {};
        if (typeof argsJson === "string" && argsJson.trim() !== "") {
          try {
            args = JSON.parse(argsJson);
          } catch {
            return formatMcpError(new Error("argumentos inválidos: JSON malformado"));
          }
        }
        try {
          const plain = await fns[toolName](args);
          return formatMcpSuccess(plain);
        } catch (err) {
          return formatMcpError(err);
        }
      };
      const sink = (prefix: unknown, line: unknown): string => {
        if (logs.length < 200) {
          const text = `${typeof prefix === "string" ? prefix : ""}${typeof line === "string" ? line : ""}`;
          logs.push(text.slice(0, 2000));
        }
        return "";
      };

      const context = vm.createContext(
        Object.create(null) as Record<string, unknown>,
        { codeGeneration: { strings: false, wasm: false } },
      );
      const factory = new vm.Script(BOOTSTRAP_FACTORY, { filename: "hunter-sandbox-bootstrap.js" }).runInContext(context) as (
        dispatchFn: typeof dispatch,
        sinkFn: typeof sink,
        namesJson: string,
      ) => { codemode: Record<string, SandboxFn>; console: unknown };
      const globals = factory(dispatch, sink, JSON.stringify(names));
      // Define os globais do sandbox com objetos do próprio realm do sandbox.
      (context as Record<string, unknown>).codemode = globals.codemode;
      (context as Record<string, unknown>).console = globals.console;

      const syncTimeout = Math.max(50, Math.min(15_000, SANDBOX_TIMEOUT_MS));
      const script = new vm.Script(buildSource(code), { filename: "hunter-codemode-user.js" });
      const running = script.runInContext(context, {
        timeout: syncTimeout,
        displayErrors: true,
      }) as Promise<unknown>;
      const result = await withTimeout(running, SANDBOX_TIMEOUT_MS);
      return { result: result === undefined ? null : result, logs };
    } catch (err) {
      const message = err instanceof Error ? (err.name === "Error" ? err.message : `${err.name}: ${err.message}`) : String(err);
      return { result: null, error: message, logs };
    }
  }
}
