import { z } from "zod";
import { readdirSync, readFileSync, statSync, mkdirSync, writeFileSync, appendFileSync, existsSync } from "node:fs";
import path from "node:path";
import { defineTool } from "./types.js";
import { jsonResult, errorResult } from "../util/result.js";
import { resolveInsideWorkspace } from "../util/workspace.js";
import { WORKSPACE_ROOT } from "../config.js";

const MAX_LIST_ENTRIES = 20_000;
const DEFAULT_READ_LIMIT = 2_000;

export const fsRead = defineTool({
  name: "fs_read",
  description:
    "Lê um arquivo de texto do workspace com paginação por linhas (offset 1-based + limit). Retorna {path,totalLines,offset,returned,content,truncated,bytes}. Caminhos fora do workspace são rejeitados.",
  shape: {
    path: z.string().min(1).describe("Caminho relativo ao workspace (ou absoluto dentro dele)"),
    offset: z.number().int().positive().optional().describe("Primeira linha a retornar (1-based; default 1)"),
    limit: z
      .number()
      .int()
      .positive()
      .max(50_000)
      .optional()
      .describe(`Máximo de linhas por chamada (default ${DEFAULT_READ_LIMIT})`),
  },
  run: async (args) => {
    const res = resolveInsideWorkspace(args.path);
    if (!res.ok) return errorResult(res.error);
    let text: string;
    try {
      text = readFileSync(res.abs, "utf8");
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return errorResult(`falha ao ler ${args.path}: ${msg}`);
    }
    const lines = text.split("\n");
    if (lines.length > 0 && lines[lines.length - 1] === "") lines.pop();
    const offset = args.offset ?? 1;
    const limit = args.limit ?? DEFAULT_READ_LIMIT;
    const start = Math.min(offset - 1, lines.length);
    const page = lines.slice(start, start + limit);
    return jsonResult({
      path: args.path,
      totalLines: lines.length,
      offset,
      returned: page.length,
      content: page.join("\n"),
      truncated: start + page.length < lines.length,
      bytes: Buffer.byteLength(text, "utf8"),
    });
  },
});

export const fsWrite = defineTool({
  name: "fs_write",
  description:
    "Grava (ou anexa) conteúdo textual em um arquivo DENTRO do workspace, criando diretórios pai. Retorna {path,bytes,mode}. Caminhos fora do workspace são rejeitados antes de qualquer escrita.",
  shape: {
    path: z.string().min(1).describe("Caminho relativo ao workspace (ou absoluto dentro dele)"),
    content: z.string().describe("Conteúdo textual completo a gravar"),
    append: z.boolean().optional().describe("Anexar ao final em vez de sobrescrever (default false)"),
  },
  run: async (args) => {
    const res = resolveInsideWorkspace(args.path);
    if (!res.ok) return errorResult(res.error);
    try {
      mkdirSync(path.dirname(res.abs), { recursive: true });
      if (args.append === true) appendFileSync(res.abs, args.content, "utf8");
      else writeFileSync(res.abs, args.content, "utf8");
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return errorResult(`falha ao gravar ${args.path}: ${msg}`);
    }
    return jsonResult({
      path: args.path,
      bytes: Buffer.byteLength(args.content, "utf8"),
      mode: args.append === true ? "append" : "write",
    });
  },
});

export const fsList = defineTool({
  name: "fs_list",
  description:
    "Lista arquivos/diretórios do workspace com profundidade configurável. Retorna {root,count,entries:[{path,type,size}],truncated}. Caminhos fora do workspace são rejeitados.",
  shape: {
    path: z.string().optional().describe("Diretório a listar, relativo ao workspace (default: raiz)"),
    depth: z.number().int().min(1).max(5).optional().describe("Profundidade da listagem (default 1)"),
    include_hidden: z.boolean().optional().describe("Incluir arquivos ocultos (default false)"),
  },
  run: async (args) => {
    const res = resolveInsideWorkspace(args.path ?? ".");
    if (!res.ok) return errorResult(res.error);
    if (!existsSync(res.abs)) return errorResult(`diretório não encontrado: ${args.path ?? "."}`);
    if (!statSync(res.abs).isDirectory()) {
      return errorResult(`o caminho não é um diretório: ${args.path ?? "."}`);
    }
    const maxDepth = args.depth ?? 1;
    const includeHidden = args.include_hidden === true;
    const entries: Array<{ path: string; type: "file" | "dir"; size: number }> = [];
    let truncated = false;
    const walk = (abs: string, rel: string, depth: number): void => {
      let items;
      try {
        items = readdirSync(abs, { withFileTypes: true });
      } catch {
        return;
      }
      for (const item of items) {
        if (!includeHidden && item.name.startsWith(".")) continue;
        if (entries.length >= MAX_LIST_ENTRIES) {
          truncated = true;
          return;
        }
        const childAbs = path.join(abs, item.name);
        const childRel = rel === "" ? item.name : `${rel}/${item.name}`;
        const isDir = item.isDirectory();
        let size = 0;
        if (!isDir) {
          try {
            size = statSync(childAbs).size;
          } catch {
            /* sumiu entre readdir e stat */
          }
        }
        entries.push({ path: childRel, type: isDir ? "dir" : "file", size });
        if (isDir && depth < maxDepth) walk(childAbs, childRel, depth + 1);
      }
    };
    walk(res.abs, "", 1);
    return jsonResult({
      root: args.path ?? ".",
      count: entries.length,
      entries,
      truncated,
    });
  },
});

/** Reexpõe a raiz do workspace para testes/leitura do README (não é tool). */
export function workspaceRoot(): string {
  return WORKSPACE_ROOT;
}
