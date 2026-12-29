import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn, type ChildProcess } from "node:child_process";
import { z } from "zod";
import { defineTool } from "./types.js";
import { jsonResult, errorResult } from "../util/result.js";
import { whichCli, killProcessTree } from "../util/exec.js";
import { checkScope } from "../util/scope.js";
import { politeFetch, noteResponse } from "../util/ratelimit.js";
import { relToWorkspace } from "../util/cli.js";
import { WORKSPACE_ROOT } from "../config.js";

const clipText2 = (s: string, max: number) => (s.length > max ? `${s.slice(0, max)}…[truncated ${s.length - max} chars]` : s);

function chromiumBin(): string | null {
  for (const b of ["chromium", "chromium-browser", "google-chrome", "chrome"]) {
    const p = whichCli(b);
    if (p) return p;
  }
  return null;
}

interface CdpClient {
  send(method: string, params?: Record<string, unknown>): Promise<any>;
  on(method: string, handler: (params: any) => void): void;
  close(): void;
}

async function connectCdp(wsUrl: string): Promise<CdpClient> {
  const WS = (globalThis as any).WebSocket;
  if (typeof WS !== "function") throw new Error("WebSocket global indisponível neste Node");
  const ws = new WS(wsUrl);
  await new Promise<void>((resolve, reject) => {
    const t = setTimeout(() => reject(new Error("timeout conectando no DevTools WebSocket")), 10_000);
    ws.addEventListener("open", () => {
      clearTimeout(t);
      resolve();
    });
    ws.addEventListener("error", () => {
      clearTimeout(t);
      reject(new Error("erro ao conectar no DevTools WebSocket"));
    });
  });
  let nextId = 1;
  const pending = new Map<number, { resolve: (v: any) => void; reject: (e: Error) => void; timer: NodeJS.Timeout }>();
  const handlers = new Map<string, Array<(p: any) => void>>();
  ws.addEventListener("message", (ev: any) => {
    let msg: any;
    try {
      msg = JSON.parse(typeof ev.data === "string" ? ev.data : Buffer.from(ev.data).toString("utf8"));
    } catch {
      return;
    }
    if (msg.id && pending.has(msg.id)) {
      const p = pending.get(msg.id)!;
      pending.delete(msg.id);
      clearTimeout(p.timer);
      if (msg.error) p.reject(new Error(String(msg.error.message || JSON.stringify(msg.error))));
      else p.resolve(msg.result);
    } else if (msg.method) {
      for (const h of handlers.get(msg.method) ?? []) {
        try {
          h(msg.params);
        } catch {
          /* ignore */
        }
      }
    }
  });
  ws.addEventListener("close", () => {
    for (const [, p] of pending) {
      clearTimeout(p.timer);
      p.reject(new Error("DevTools WebSocket fechou"));
    }
    pending.clear();
  });
  return {
    send(method, params = {}) {
      return new Promise((resolve, reject) => {
        const id = nextId++;
        const timer = setTimeout(() => {
          pending.delete(id);
          reject(new Error(`CDP timeout em ${method}`));
        }, 20_000);
        timer.unref?.();
        pending.set(id, { resolve, reject, timer });
        ws.send(JSON.stringify({ id, method, params }));
      });
    },
    on(method, handler) {
      const list = handlers.get(method) ?? [];
      list.push(handler);
      handlers.set(method, list);
    },
    close() {
      try {
        ws.close();
      } catch {
        /* ignore */
      }
    },
  };
}

function textFromHtml(html: string): { title: string; text: string } {
  const title = /<title[^>]*>([\s\S]*?)<\/title>/i.exec(html)?.[1]?.replace(/\s+/g, " ").trim() ?? "";
  const body = /<body[^>]*>([\s\S]*?)<\/body>/i.exec(html)?.[1] ?? html;
  const text = body
    .replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<style[\s\S]*?<\/style>/gi, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/&nbsp;/gi, " ")
    .replace(/&amp;/gi, "&")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/\s+/g, " ")
    .trim();
  return { title, text };
}

const ACTIONS_SCHEMA = z
  .array(
    z.union([
      z.object({ type: z.literal("click"), selector: z.string().min(1).max(300) }),
      z.object({ type: z.literal("type"), selector: z.string().min(1).max(300), text: z.string().max(2000) }),
      z.object({ type: z.literal("press"), key: z.string().min(1).max(20) }),
      z.object({ type: z.literal("wait"), ms: z.number().int().positive().max(15_000) }),
      z.object({ type: z.literal("scroll") }),
    ]),
  )
  .max(20);

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => {
    const t = setTimeout(resolve, ms);
    t.unref?.();
  });
}

export const browserRender = defineTool({
  name: "browser_render",
  description:
    "Renderiza uma página num Chromium headless via CDP e devolve o DOM já executado: {url, finalUrl, title, text, links, forms, scripts, network:[{method,url,status,type}], console:[{type,text}], screenshot?, rendered:true}. Ideal para SPAs, Swagger/OpenAPI UI, páginas atrás de JS e coleta de XHR/fetch. Fallback (sem Chromium/WebSocket) baixa o HTML e extrai título/texto (rendered:false).",
  shape: {
    url: z.string().url().describe("URL http(s) a renderizar"),
    wait_ms: z.number().int().min(0).max(30_000).optional().describe("Espera extra após o load, em ms (default 1500)"),
    timeout_ms: z.number().int().positive().max(120_000).optional().describe("Timeout total em ms (default 30000)"),
    full_page: z.boolean().optional().describe("Screenshot da página inteira (default false)"),
    screenshot: z.boolean().optional().describe("Salvar screenshot em screenshots/ (default true)"),
    screenshot_path: z.string().max(200).optional().describe("Nome do arquivo de screenshot dentro de screenshots/"),
    actions: ACTIONS_SCHEMA.optional().describe("Ações antes de extrair: click {selector}, type {selector,text}, press {key}, wait {ms}, scroll"),
    headers: z.record(z.string(), z.string()).optional().describe("Headers extras enviados pelo browser"),
    max_text: z.number().int().positive().max(200_000).optional().describe("Máximo de caracteres do texto extraído (default 20000)"),
    capture_network: z.boolean().optional().describe("Capturar requisições de rede (default true)"),
  },
  run: async (args) => {
    const sc = checkScope(args.url);
    if (!sc.allowed) return errorResult(sc.reason ?? `fora do escopo: ${args.url}`, { url: args.url, scope: sc.scope });
    const timeoutMs = args.timeout_ms ?? 30_000;
    const maxText = args.max_text ?? 20_000;
    const started = Date.now();
    const bin = chromiumBin();
    const wantShot = args.screenshot !== false;

    const fallback = async (why: string) => {
      try {
        const res = await politeFetch(args.url, { headers: { "user-agent": "Mozilla/5.0 (hunter-mcp)", ...(args.headers ?? {}) }, signal: AbortSignal.timeout(Math.min(timeoutMs, 20_000)) });
        noteResponse(args.url, res.status, res.headers.get("retry-after"));
        const html = clipText2(await res.text(), 2_000_000);
        const t = textFromHtml(html);
        return jsonResult({
          rendered: false,
          tool: "http-fallback",
          url: args.url,
          finalUrl: res.url || args.url,
          status: res.status,
          title: t.title,
          text: clipText2(t.text, maxText),
          html: clipText2(html, 30_000),
          warning: why,
          durationMs: Date.now() - started,
        });
      } catch (err) {
        return errorResult(`browser_render falhou (${why}): ${err instanceof Error ? err.message : String(err)}`, { url: args.url });
      }
    };
    if (!bin) return fallback("Chromium não encontrado no PATH");
    if (typeof (globalThis as any).WebSocket !== "function") return fallback("WebSocket global indisponível");

    const profile = fs.mkdtempSync(path.join(os.tmpdir(), "hunter-chrome-"));
    const chromeArgs = [
      "--headless=new",
      "--no-sandbox",
      "--disable-gpu",
      "--disable-dev-shm-usage",
      "--disable-extensions",
      "--no-first-run",
      "--no-default-browser-check",
      "--remote-debugging-port=0",
      `--user-data-dir=${profile}`,
      "--window-size=1366,900",
      "about:blank",
    ];
    let child: ChildProcess | null = null;
    let cdp: CdpClient | null = null;
    try {
      child = spawn(bin, chromeArgs, { stdio: ["ignore", "ignore", "pipe"], windowsHide: true });
      let stderr = "";
      const wsBrowser = await new Promise<string>((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error(`Chromium não abriu o DevTools em ${Math.min(timeoutMs, 15_000)}ms: ${stderr.slice(-300)}`)), Math.min(timeoutMs, 15_000));
        timer.unref?.();
        child!.stderr?.on("data", (d: Buffer) => {
          stderr += d.toString("utf8");
          const m = /DevTools listening on (ws:\/\/[^\s]+)/.exec(stderr);
          if (m) {
            clearTimeout(timer);
            resolve(m[1]);
          }
        });
        child!.on("exit", (code) => {
          clearTimeout(timer);
          reject(new Error(`Chromium saiu com código ${code}: ${stderr.slice(-300)}`));
        });
        child!.on("error", (err) => {
          clearTimeout(timer);
          reject(err);
        });
      });
      const u = new URL(wsBrowser);
      const port = u.port;
      // Cria uma aba e conecta no WebSocket da página.
      let pageWs = "";
      try {
        const target = (await (
          await fetch(`http://127.0.0.1:${port}/json/new?about:blank`, { method: "PUT", signal: AbortSignal.timeout(5000) })
        ).json()) as any;
        pageWs = target.webSocketDebuggerUrl;
      } catch {
        const list = (await (await fetch(`http://127.0.0.1:${port}/json/list`, { signal: AbortSignal.timeout(5000) })).json()) as any[];
        pageWs = list.find((t) => t.type === "page")?.webSocketDebuggerUrl ?? list[0]?.webSocketDebuggerUrl;
      }
      if (!pageWs) throw new Error("não foi possível abrir uma aba no Chromium");
      cdp = await connectCdp(pageWs);

      const network: Array<{ method: string; url: string; status?: number; type?: string; mimeType?: string }> = [];
      const consoleEntries: Array<{ type: string; text: string }> = [];
      const reqs = new Map<string, { method: string; url: string; type?: string }>();
      const capture = args.capture_network !== false;
      cdp.on("Network.requestWillBeSent", (p) => {
        if (!capture || !p?.requestId) return;
        reqs.set(p.requestId, { method: p.request?.method ?? "GET", url: p.request?.url ?? "", type: p.type });
      });
      cdp.on("Network.responseReceived", (p) => {
        if (!capture || !p?.requestId) return;
        const r = reqs.get(p.requestId) ?? { method: "GET", url: p.response?.url ?? "" };
        if (network.length < 200) network.push({ ...r, status: p.response?.status, type: p.type, mimeType: p.response?.mimeType });
      });
      cdp.on("Runtime.consoleAPICalled", (p) => {
        if (consoleEntries.length >= 100) return;
        const text = (p.args ?? [])
          .map((a: any) => (a.value !== undefined ? String(a.value) : a.description ?? a.type ?? ""))
          .join(" ")
          .slice(0, 500);
        consoleEntries.push({ type: p.type ?? "log", text });
      });
      cdp.on("Runtime.exceptionThrown", (p) => {
        if (consoleEntries.length >= 100) return;
        const d = p.exceptionDetails;
        consoleEntries.push({ type: "exception", text: String(d?.exception?.description ?? d?.text ?? "uncaught exception").slice(0, 500) });
      });

      await cdp.send("Page.enable");
      await cdp.send("Runtime.enable");
      if (capture) await cdp.send("Network.enable");
      if (args.headers && Object.keys(args.headers).length) await cdp.send("Network.setExtraHTTPHeaders", { headers: args.headers });

      let loadedResolve: (() => void) | null = null;
      const loaded = new Promise<void>((resolve) => {
        loadedResolve = resolve;
      });
      cdp.on("Page.loadEventFired", () => loadedResolve?.());
      const nav = await cdp.send("Page.navigate", { url: args.url });
      if (nav?.errorText) throw new Error(`navegação falhou: ${nav.errorText}`);
      await Promise.race([loaded, sleep(Math.min(timeoutMs, 15_000))]);
      if (args.wait_ms !== 0) await sleep(args.wait_ms ?? 1500);

      // Ações opcionais
      for (const act of args.actions ?? []) {
        if (act.type === "wait") await sleep(act.ms);
        else if (act.type === "scroll") {
          await cdp.send("Runtime.evaluate", { expression: "window.scrollTo(0, document.body ? document.body.scrollHeight : 0)", returnByValue: true });
          await sleep(400);
        } else if (act.type === "click") {
          await cdp.send("Runtime.evaluate", {
            expression: `(() => { const el = document.querySelector(${JSON.stringify(act.selector)}); if (!el) return false; el.scrollIntoView({block:'center'}); el.click(); return true; })()`,
            returnByValue: true,
          });
          await sleep(500);
        } else if (act.type === "type") {
          await cdp.send("Runtime.evaluate", {
            expression: `(() => { const el = document.querySelector(${JSON.stringify(act.selector)}); if (!el) return false; el.focus(); const proto = el instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype; const setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set; if (setter) setter.call(el, ${JSON.stringify(act.text)}); else el.value = ${JSON.stringify(act.text)}; el.dispatchEvent(new Event('input', { bubbles: true })); el.dispatchEvent(new Event('change', { bubbles: true })); return true; })()`,
            returnByValue: true,
          });
          await sleep(200);
        } else if (act.type === "press") {
          const keyMap: Record<string, { code: string; keyCode: number }> = { Enter: { code: "Enter", keyCode: 13 }, Escape: { code: "Escape", keyCode: 27 }, Tab: { code: "Tab", keyCode: 9 } };
          const k = keyMap[act.key] ?? { code: act.key, keyCode: 0 };
          if (k.keyCode) {
            await cdp.send("Input.dispatchKeyEvent", { type: "keyDown", key: act.key, code: k.code, windowsVirtualKeyCode: k.keyCode });
            await cdp.send("Input.dispatchKeyEvent", { type: "keyUp", key: act.key, code: k.code, windowsVirtualKeyCode: k.keyCode });
            await sleep(500);
          }
        }
      }

      const evalRes = await cdp.send("Runtime.evaluate", {
        expression: `JSON.stringify({
          title: document.title || '',
          url: location.href,
          text: document.body ? (document.body.innerText || '') : '',
          links: [...document.querySelectorAll('a[href]')].slice(0, 150).map(a => ({ href: a.href, text: (a.innerText || '').trim().slice(0, 120) })),
          forms: [...document.forms].slice(0, 50).map(f => ({ action: f.action, method: f.method, inputs: [...f.elements].filter(e => e.name || e.id).slice(0, 40).map(e => ({ name: e.name || e.id, type: e.type || e.tagName.toLowerCase() })) })),
          scripts: [...document.scripts].map(s => s.src).filter(Boolean).slice(0, 100),
          htmlLength: document.documentElement ? document.documentElement.outerHTML.length : 0
        })`,
        returnByValue: true,
      });
      const data = JSON.parse(evalRes?.result?.value ?? "{}") as any;
      let screenshot: { file: string; bytes: number } | undefined;
      if (wantShot) {
        try {
          const shot = await cdp.send("Page.captureScreenshot", { format: "png", captureBeyondViewport: args.full_page === true });
          if (shot?.data) {
            const nameRaw = args.screenshot_path ? args.screenshot_path.replace(/[^\w.-]/g, "_") : `render-${Date.now().toString(36)}.png`;
            const name = nameRaw.toLowerCase().endsWith(".png") ? nameRaw : `${nameRaw}.png`;
            const out = path.join(WORKSPACE_ROOT, "screenshots", name);
            fs.mkdirSync(path.dirname(out), { recursive: true });
            const buf = Buffer.from(shot.data, "base64");
            fs.writeFileSync(out, buf);
            screenshot = { file: relToWorkspace(out), bytes: buf.length };
          }
        } catch {
          /* screenshot opcional */
        }
      }
      return jsonResult({
        rendered: true,
        tool: "chromium-cdp",
        url: args.url,
        finalUrl: data.url || args.url,
        title: data.title || "",
        text: clipText2(String(data.text || ""), maxText),
        textLength: String(data.text || "").length,
        links: data.links ?? [],
        forms: data.forms ?? [],
        scripts: data.scripts ?? [],
        htmlLength: data.htmlLength,
        network,
        console: consoleEntries,
        ...(screenshot ? { screenshot } : {}),
        durationMs: Date.now() - started,
      });
    } catch (err) {
      return fallback(`falha no Chromium/CDP: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      if (cdp) {
        try {
          await cdp.send("Browser.close").catch(() => {});
        } catch {
          /* ignore */
        }
        cdp.close();
      }
      if (child) killProcessTree(child, child.pid);
      try {
        fs.rmSync(profile, { recursive: true, force: true });
      } catch {
        /* ignore */
      }
    }
  },
});

export const BROWSER_TOOLS = [browserRender];
