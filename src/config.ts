import path from "node:path";

/**
 * Configuração central do Hunter. Logs NUNCA vão para stdout (canal do JSON-RPC);
 * o servidor inteiro só escreve em stderr.
 */

/** Workspace padrão DENTRO do container (contrato SPEC §3). */
export const CONTAINER_WORKSPACE = "/workspace";

/** Raiz do workspace em uso (host recebe HUNTER_WORKSPACE do harness; container usa /workspace). */
export const WORKSPACE_ROOT = path.resolve(
  process.env.HUNTER_WORKSPACE && process.env.HUNTER_WORKSPACE.trim() !== ""
    ? process.env.HUNTER_WORKSPACE
    : CONTAINER_WORKSPACE,
);

function positiveIntEnv(name: string, fallback: number): number {
  const raw = process.env[name];
  if (!raw) return fallback;
  const parsed = Number.parseInt(raw, 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
}

/* shell_exec (nomes documentados no README; HUNTER_SHELL_TIMEOUT_MS mantido por compatibilidade) */
export const SHELL_DEFAULT_TIMEOUT_MS = positiveIntEnv(
  "SHELL_DEFAULT_TIMEOUT_MS",
  positiveIntEnv("HUNTER_SHELL_TIMEOUT_MS", 60_000),
);
export const SHELL_MAX_TIMEOUT_MS = positiveIntEnv("SHELL_MAX_TIMEOUT_MS", 600_000);
export const SHELL_MAX_OUTPUT_BYTES = positiveIntEnv("SHELL_MAX_OUTPUT_BYTES", 256 * 1024);

/* http_request / sondas HTTP */
export const HTTP_DEFAULT_TIMEOUT_MS = positiveIntEnv("HTTP_DEFAULT_TIMEOUT_MS", 60_000);
export const HTTP_MAX_TIMEOUT_MS = positiveIntEnv("HTTP_MAX_TIMEOUT_MS", 600_000);
export const HTTP_DEFAULT_MAX_BODY_BYTES = positiveIntEnv("HTTP_DEFAULT_MAX_BODY_BYTES", 1_000_000);
export const HTTP_MAX_BODY_BYTES = positiveIntEnv("HTTP_MAX_BODY_BYTES", 10_000_000);
export const HTTP_MAX_REDIRECTS = positiveIntEnv("HTTP_MAX_REDIRECTS", 5);

/* wayback_urls */
export const WAYBACK_DEFAULT_LIMIT = positiveIntEnv("WAYBACK_DEFAULT_LIMIT", 1000);
export const WAYBACK_MAX_LIMIT = positiveIntEnv("WAYBACK_MAX_LIMIT", 50_000);

/* sandbox do code mode (NodeVmExecutor) */
export const SANDBOX_TIMEOUT_MS = positiveIntEnv("HUNTER_SANDBOX_TIMEOUT_MS", 120_000);
