import type { z } from "zod";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";

/** Definição uniforme de uma tool do upstream Hunter. */
export interface HunterTool {
  name: string;
  description: string;
  shape: z.ZodRawShape;
  run: (args: never) => Promise<CallToolResult>;
}

/**
 * helper de definição com inferência de tipos: `shape` é um ZodRawShape
 * (formato exigido por McpServer.registerTool) e `run` recebe os argumentos
 * já tipados pelo schema.
 */
export function defineTool<S extends z.ZodRawShape>(def: {
  name: string;
  description: string;
  shape: S;
  run: (args: z.output<z.ZodObject<S>>) => Promise<CallToolResult>;
}): HunterTool {
  return def as unknown as HunterTool;
}
