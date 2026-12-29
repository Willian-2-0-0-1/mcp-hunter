import fs from "node:fs";
import path from "node:path";
import { WORKSPACE_ROOT } from "../config.js";

export type Resolved = { ok: true; abs: string } | { ok: false; error: string };

/** O alvo está contido em `base`? (comparação léxica pós-resolução; `..algo` dentro da raiz é permitido) */
export function isInside(base: string, target: string): boolean {
  const rel = path.relative(base, target);
  if (rel === "") return true;
  if (rel === ".." || rel.startsWith(`..${path.sep}`) || path.isAbsolute(rel)) return false;
  return true;
}

function realOrResolved(p: string): string {
  try {
    return fs.realpathSync.native(p);
  } catch {
    return path.resolve(p);
  }
}

function nearestExisting(p: string): string {
  let current = p;
  for (;;) {
    if (fs.existsSync(current)) return current;
    const parent = path.dirname(current);
    if (parent === current) return current;
    current = parent;
  }
}

/**
 * Resolve um caminho (relativo ao workspace ou absoluto) e garante que o
 * resultado permanece DENTRO do workspace — bloqueia `/etc/hostname`,
 * `../fora.txt`, `/workspace/../../etc/passwd`, `sub/../../../etc/hosts`
 * e também symlinks dentro do workspace que apontem para fora dele.
 */
export function resolveInsideWorkspace(input: string, base: string = WORKSPACE_ROOT): Resolved {
  if (typeof input !== "string" || input.trim() === "") {
    return { ok: false, error: "caminho inválido: deve ser uma string não vazia" };
  }
  if (input.includes("\0")) {
    return { ok: false, error: "caminho inválido: contém byte nulo" };
  }
  const baseAbs = path.resolve(base);
  let target: string;
  try {
    target = path.resolve(baseAbs, input);
  } catch {
    return { ok: false, error: `caminho inválido: ${input} — argumento inválido` };
  }
  if (!isInside(baseAbs, target)) {
    return {
      ok: false,
      error: `caminho fora do workspace (raiz permitida: ${baseAbs}): ${input} — argumento inválido`,
    };
  }
  // Symlink escape: o caminho real (do alvo ou do ancestral existente mais próximo) precisa ficar dentro da raiz real.
  if (fs.existsSync(baseAbs)) {
    const realBase = realOrResolved(baseAbs);
    const realExisting = realOrResolved(nearestExisting(target));
    if (!isInside(realBase, realExisting)) {
      return {
        ok: false,
        error: `caminho fora do workspace (symlink aponta para fora da raiz): ${input} — argumento inválido`,
      };
    }
  }
  return { ok: true, abs: target };
}
