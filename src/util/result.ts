import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";

/**
 * Toda tool do upstream responde com UM único item de conteúdo textual
 * contendo JSON (contrato SPEC §1). Erros de negócio/validação viram
 * { isError: true, content: [{ text: '{"error": "..."}' }] }.
 */
export function jsonResult(value: unknown, isError = false): CallToolResult {
  const content = [{ type: "text" as const, text: JSON.stringify(value) }];
  return isError ? { content, isError: true } : { content };
}

export function errorResult(message: string, extra: Record<string, unknown> = {}): CallToolResult {
  return jsonResult({ error: message, ...extra }, true);
}
