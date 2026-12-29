import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { WORKSPACE_ROOT } from "../config.js";

/** Aspas simples seguras para bash. */
export function shQuote(value: string): string {
  return `'${String(value).replace(/'/g, "'\\''")}'`;
}

export function clampInt(value: number, min: number, max: number): number {
  return Math.min(max, Math.max(min, Math.floor(value)));
}

/** Diretório temporário dentro do workspace (limpo depois pela tool). */
export function tmpDir(prefix: string): string {
  const root = path.join(WORKSPACE_ROOT, ".hunter-tmp");
  fs.mkdirSync(root, { recursive: true });
  const dir = path.join(root, `${prefix.replace(/[^\w.-]/g, "_")}-${crypto.randomBytes(4).toString("hex")}`);
  fs.mkdirSync(dir, { recursive: true });
  return dir;
}

export function rmSafe(target: string): void {
  try {
    fs.rmSync(target, { recursive: true, force: true });
  } catch {
    /* ignore */
  }
}

export function readTextFile(file: string, maxBytes = 8 * 1024 * 1024): string {
  try {
    const stat = fs.statSync(file);
    if (!stat.isFile()) return "";
    if (stat.size > maxBytes) {
      const fd = fs.openSync(file, "r");
      try {
        const buf = Buffer.alloc(maxBytes);
        fs.readSync(fd, buf, 0, maxBytes, 0);
        return buf.toString("utf8");
      } finally {
        fs.closeSync(fd);
      }
    }
    return fs.readFileSync(file, "utf8");
  } catch {
    return "";
  }
}

export function parseJsonLines(text: string): unknown[] {
  const out: unknown[] = [];
  for (const line of text.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed.startsWith("{") && !trimmed.startsWith("[")) continue;
    try {
      out.push(JSON.parse(trimmed));
    } catch {
      /* linha parcial/colorida: ignora */
    }
  }
  return out;
}

export function parseJsonSafe(text: string): unknown | undefined {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

export function safeJson(value: unknown): string {
  try {
    return JSON.stringify(value);
  } catch {
    return String(value);
  }
}

/** Caminho relativo ao workspace (para devolver ao agente). */
export function relToWorkspace(abs: string): string {
  return path.relative(WORKSPACE_ROOT, abs).split(path.sep).join("/");
}
