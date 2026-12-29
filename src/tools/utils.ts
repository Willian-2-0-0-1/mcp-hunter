import { z } from "zod";
import { defineTool } from "./types.js";
import { jsonResult, errorResult } from "../util/result.js";

/* ------------------------------------------------------------------ */
/* json_extract                                                        */
/* ------------------------------------------------------------------ */

type Step = string | number | "*";

function tokenizePath(input: string): Step[] {
  const steps: Step[] = [];
  // Aceita prefixo opcional "$" / "$." (ex.: $.results[0].ip).
  let rest = input.trim();
  if (rest.startsWith("$")) rest = rest.slice(1);
  const head = /^([A-Za-z_$][\w$]*)/.exec(rest);
  if (head) {
    steps.push(head[1]);
    rest = rest.slice(head[0].length);
  }
  const re =
    /\.([A-Za-z_$][\w$]*)|\[\s*(\d+)\s*\]|\[\s*'([^']*)'\s*\]|\[\s*"([^"]*)"\s*\]|\[\s*\*\s*\]/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(rest)) !== null) {
    if (m[1] !== undefined) steps.push(m[1]);
    else if (m[2] !== undefined) steps.push(Number(m[2]));
    else if (m[3] !== undefined) steps.push(m[3]);
    else if (m[4] !== undefined) steps.push(m[4]);
    else steps.push("*");
  }
  return steps;
}

function resolvePath(doc: unknown, steps: Step[], index = 0): { found: boolean; value: unknown } {
  if (index >= steps.length) return { found: true, value: doc };
  const step = steps[index];
  if (step === "*") {
    if (!Array.isArray(doc)) return { found: false, value: null };
    const mapped = doc.map((item) => resolvePath(item, steps, index + 1));
    if (mapped.some((r) => !r.found)) return { found: false, value: null };
    return { found: true, value: mapped.map((r) => r.value) };
  }
  if (doc === null || typeof doc !== "object") return { found: false, value: null };
  if (typeof step === "number") {
    if (!Array.isArray(doc) || step < 0 || step >= doc.length) return { found: false, value: null };
    return resolvePath(doc[step], steps, index + 1);
  }
  const container = doc as Record<string, unknown>;
  if (!Object.prototype.hasOwnProperty.call(container, step)) return { found: false, value: null };
  return resolvePath(container[step], steps, index + 1);
}

export const jsonExtract = defineTool({
  name: "json_extract",
  description:
    "Extrai um valor de um documento JSON usando caminho dot/bracket — ex.: results[0].ip, hosts[*].port, mapas['chave']. Retorna {path,found,value}; quando o caminho não resolve, aplica o valor de default.",
  shape: {
    json: z.string().min(1).describe("Documento JSON em texto"),
    path: z.string().min(1).describe("Caminho, ex.: results[0].ip ou hosts[*].port"),
    default: z
      .union([z.string(), z.number(), z.boolean(), z.null()])
      .optional()
      .describe("Valor retornado quando o caminho não resolve (default null)"),
  },
  run: async (args) => {
    let doc: unknown;
    try {
      doc = JSON.parse(args.json);
    } catch (err) {
      return errorResult(`JSON inválido: ${err instanceof Error ? err.message : String(err)}`);
    }
    const { found, value } = resolvePath(doc, tokenizePath(args.path));
    if (!found) {
      const fallback = args.default !== undefined ? args.default : null;
      return jsonResult({ path: args.path, found: false, value: fallback, defaultApplied: args.default !== undefined });
    }
    return jsonResult({ path: args.path, found: true, value });
  },
});

/* ------------------------------------------------------------------ */
/* regex_scan                                                          */
/* ------------------------------------------------------------------ */

const ALLOWED_FLAGS = new Set(["g", "i", "m", "s", "u"]);

export const regexScan = defineTool({
  name: "regex_scan",
  description:
    "Busca todas as ocorrências de uma regex em texto (sintaxe JS). Flags permitidas: g i m s u. Retorna {pattern,flags,count,matches:[{match,index,groups}]}; unique deduplica pelo texto casado.",
  shape: {
    text: z.string().describe("Texto de entrada"),
    pattern: z.string().min(1).describe("Regex, ex.: \\d{1,3}(\\.\\d{1,3}){3}"),
    flags: z.string().optional().describe("Flags allowlist g i m s u (default 'g')"),
    limit: z.number().int().positive().max(10_000).optional().describe("Máximo de matches (default 500)"),
    unique: z.boolean().optional().describe("Deduplicar matches pelo texto casado (default false)"),
  },
  run: async (args) => {
    const flagsRaw = args.flags ?? "g";
    const chars = [...flagsRaw];
    const invalid = chars.filter((f) => !ALLOWED_FLAGS.has(f));
    if (chars.length === 0 || invalid.length > 0) {
      return errorResult(
        `flags inválidas "${flagsRaw}" — fora da allowlist (permitidas: g, i, m, s, u); proibidas: ${invalid.join(", ")}`,
      );
    }
    const uniqueFlags = [...new Set(chars)];
    const appliedFlags = uniqueFlags.includes("g") ? uniqueFlags.join("") : `${uniqueFlags.join("")}g`;
    let re: RegExp;
    try {
      re = new RegExp(args.pattern, appliedFlags);
    } catch (err) {
      return errorResult(`regex inválida: ${err instanceof Error ? err.message : String(err)}`);
    }
    const limit = args.limit ?? 500;
    const matches: Array<{ match: string; index: number; groups: string[] }> = [];
    const seen = new Set<string>();
    for (const m of args.text.matchAll(re)) {
      const text = m[0];
      if (args.unique === true) {
        if (seen.has(text)) continue;
        seen.add(text);
      }
      matches.push({ match: text, index: m.index ?? 0, groups: m.slice(1).map((g) => g ?? "") });
      if (matches.length >= limit) break;
    }
    return jsonResult({
      pattern: args.pattern,
      flags: appliedFlags,
      count: matches.length,
      unique: args.unique === true,
      truncated: matches.length >= limit,
      matches,
    });
  },
});
