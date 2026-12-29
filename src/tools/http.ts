import { z } from "zod";
import { defineTool } from "./types.js";
import { jsonResult, errorResult } from "../util/result.js";
import { errorMessage } from "../util/net.js";
import { checkScope } from "../util/scope.js";
import { politeFetch } from "../util/ratelimit.js";
import {
  HTTP_DEFAULT_MAX_BODY_BYTES,
  HTTP_DEFAULT_TIMEOUT_MS,
  HTTP_MAX_BODY_BYTES,
  HTTP_MAX_TIMEOUT_MS,
} from "../config.js";

export const httpRequest = defineTool({
  name: "http_request",
  description:
    "Requisição HTTP (fetch nativo) que segue redirects e retorna {url,finalUrl,status,statusText,headers,contentType,bytes,body,bodyTruncated,durationMs}. O body é lido em streaming e cortado em max_body_bytes com bodyTruncated=true. Métodos perigosos (TRACE/CONNECT) não são permitidos.",
  shape: {
    url: z.string().url().describe("URL completa, ex.: http://alvo.local:8080/api"),
    method: z
      .enum(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"])
      .optional()
      .describe("Método HTTP (default GET; TRACE/CONNECT bloqueados)"),
    headers: z.record(z.string(), z.string()).optional().describe("Headers extras, ex.: {'Cookie':'s=1'}"),
    body: z.string().optional().describe("Corpo da requisição (POST/PUT/PATCH/DELETE)"),
    timeout_ms: z
      .number()
      .int()
      .positive()
      .max(HTTP_MAX_TIMEOUT_MS)
      .optional()
      .describe(`Timeout da requisição em ms (default ${HTTP_DEFAULT_TIMEOUT_MS}, máximo ${HTTP_MAX_TIMEOUT_MS})`),
    max_body_bytes: z
      .number()
      .int()
      .positive()
      .max(HTTP_MAX_BODY_BYTES)
      .optional()
      .describe(`Cap do body em bytes (default ${HTTP_DEFAULT_MAX_BODY_BYTES})`),
  },
  run: async (args) => {
    const sc = checkScope(args.url);
    if (!sc.allowed) return errorResult(sc.reason ?? `alvo fora do escopo: ${args.url}`, { url: args.url, scope: sc.scope });
    const timeoutMs = args.timeout_ms ?? HTTP_DEFAULT_TIMEOUT_MS;
    const cap = args.max_body_bytes ?? HTTP_DEFAULT_MAX_BODY_BYTES;
    const method = args.method ?? "GET";
    const hasBody = args.body !== undefined && method !== "GET" && method !== "HEAD";
    const controller = new AbortController();
    const timer = setTimeout(
      () => controller.abort(new Error(`timeout de ${timeoutMs}ms`)),
      timeoutMs,
    );
    timer.unref?.();
    const started = Date.now();
    try {
      const res = await politeFetch(
        args.url,
        {
          method,
          headers: args.headers,
          body: hasBody ? args.body : undefined,
          redirect: "follow",
          signal: controller.signal,
        },
        { maxWaitMs: 0 },
      );
      // Lê o corpo em streaming e para no cap: nunca bufferiza uma resposta gigante inteira.
      const chunks: Uint8Array[] = [];
      let total = 0;
      let truncated = false;
      const reader = res.body?.getReader();
      if (reader) {
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          if (!value || value.byteLength === 0) continue;
          if (total + value.byteLength > cap) {
            const room = cap - total;
            if (room > 0) chunks.push(value.subarray(0, room));
            total = cap;
            truncated = true;
            await reader.cancel().catch(() => {});
            break;
          }
          chunks.push(value);
          total += value.byteLength;
        }
      }
      const bodyBuf = Buffer.concat(chunks.map((c) => Buffer.from(c.buffer, c.byteOffset, c.byteLength)));
      return jsonResult({
        url: args.url,
        finalUrl: res.url || args.url,
        status: res.status,
        statusText: res.statusText,
        headers: Object.fromEntries(res.headers.entries()),
        contentType: res.headers.get("content-type"),
        bytes: bodyBuf.byteLength,
        bodyTruncated: truncated,
        durationMs: Date.now() - started,
        body: bodyBuf.toString("utf8"),
      });
    } catch (err) {
      return errorResult(`requisição falhou: ${errorMessage(err)}`);
    } finally {
      clearTimeout(timer);
    }
  },
});
