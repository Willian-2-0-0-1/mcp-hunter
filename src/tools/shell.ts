import { z } from "zod";
import { defineTool } from "./types.js";
import { jsonResult, errorResult } from "../util/result.js";
import { runCommand } from "../util/exec.js";
import { resolveInsideWorkspace } from "../util/workspace.js";
import {
  SHELL_DEFAULT_TIMEOUT_MS,
  SHELL_MAX_TIMEOUT_MS,
  SHELL_MAX_OUTPUT_BYTES,
  WORKSPACE_ROOT,
} from "../config.js";

export const shellExec = defineTool({
  name: "shell_exec",
  description:
    "Executa um comando via /bin/bash -o pipefail -c dentro do ambiente Debian isolado e retorna APENAS stdout/stderr relevantes com metadados (exitCode, signal, timedOut, durationMs, truncated). O timeout mata o grupo inteiro de processos. cwd default: raiz do workspace.",
  shape: {
    command: z
      .string()
      .min(1)
      .describe("Comando completo a executar (sintaxe bash), ex.: 'nmap -Pn -p 80 alvo.local'"),
    cwd: z
      .string()
      .optional()
      .describe("Diretório de trabalho (relativo ao workspace ou absoluto dentro dele). Default: raiz do workspace"),
    timeout_ms: z
      .number()
      .int()
      .positive()
      .max(SHELL_MAX_TIMEOUT_MS)
      .optional()
      .describe(`Timeout em ms; ao expirar o grupo é morto (default ${SHELL_DEFAULT_TIMEOUT_MS}, máximo ${SHELL_MAX_TIMEOUT_MS})`),
    max_output_bytes: z
      .number()
      .int()
      .positive()
      .max(2_000_000)
      .optional()
      .describe(`Cap por stream de saída em bytes (default ${SHELL_MAX_OUTPUT_BYTES})`),
  },
  run: async (args) => {
    const cwdRes = args.cwd
      ? resolveInsideWorkspace(args.cwd)
      : { ok: true as const, abs: WORKSPACE_ROOT };
    if (!cwdRes.ok) return errorResult(`cwd inválido: ${cwdRes.error}`);
    const outcome = await runCommand(args.command, {
      cwd: cwdRes.abs,
      timeoutMs: args.timeout_ms ?? SHELL_DEFAULT_TIMEOUT_MS,
      maxBytes: args.max_output_bytes ?? SHELL_MAX_OUTPUT_BYTES,
    });
    if (outcome.exitCode === null && outcome.signal === null && !outcome.timedOut) {
      // spawn falhou (binário inexistente etc.)
      return errorResult(outcome.stderr || "falha ao executar o comando");
    }
    return jsonResult(outcome);
  },
});
