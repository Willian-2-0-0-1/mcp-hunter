import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

export interface RunOutcome {
  stdout: string;
  stderr: string;
  exitCode: number | null;
  signal: string | null;
  timedOut: boolean;
  durationMs: number;
  truncated: boolean;
}

export interface RunOptions {
  cwd?: string;
  timeoutMs?: number;
  maxBytes?: number;
  env?: Record<string, string>;
}

const IS_WIN = process.platform === "win32";

let bashCache: string | null | undefined;

/** bash com sintaxe POSIX: /bin/bash no Linux/macOS; no Windows, o bash do Git quando instalado. */
export function findBash(): string | null {
  if (bashCache !== undefined) return bashCache;
  if (!IS_WIN) {
    bashCache = fs.existsSync("/bin/bash") ? "/bin/bash" : null;
    return bashCache;
  }
  const candidates = [
    process.env.HUNTER_BASH,
    process.env.ProgramFiles ? path.join(process.env.ProgramFiles, "Git", "bin", "bash.exe") : null,
    process.env.ProgramFiles ? path.join(process.env.ProgramFiles, "Git", "usr", "bin", "bash.exe") : null,
    process.env.LOCALAPPDATA ? path.join(process.env.LOCALAPPDATA, "Programs", "Git", "bin", "bash.exe") : null,
    process.env.LOCALAPPDATA ? path.join(process.env.LOCALAPPDATA, "Programs", "Git", "usr", "bin", "bash.exe") : null,
  ].filter((c): c is string => Boolean(c));
  bashCache = candidates.find((c) => fs.existsSync(c)) ?? null;
  return bashCache;
}

export function shellCommand(): { file: string; args: (command: string) => string[]; usesBash: boolean } {
  const bash = findBash();
  if (bash) return { file: bash, args: (command) => ["-o", "pipefail", "-c", command], usesBash: true };
  if (IS_WIN) return { file: process.env.ComSpec || "cmd.exe", args: (command) => ["/d", "/s", "/c", command], usesBash: false };
  return { file: "/bin/sh", args: (command) => ["-c", command], usesBash: false };
}

export function killProcessTree(child: ChildProcess, pid: number | undefined): void {
  if (pid === undefined || IS_WIN) {
    if (IS_WIN && pid !== undefined) {
      try {
        spawnSync("taskkill", ["/pid", String(pid), "/T", "/F"], { stdio: "ignore", timeout: 5_000, windowsHide: true });
      } catch {
        /* segue para o kill direto */
      }
    }
    try {
      child.kill("SIGKILL");
    } catch {
      /* já morto */
    }
    return;
  }
  try {
    // grupo próprio (detached): mata bash + filhos como sleep/nmap de uma vez
    process.kill(-pid, "SIGKILL");
  } catch {
    try {
      child.kill("SIGKILL");
    } catch {
      /* já morto */
    }
  }
}

/**
 * Executa um comando via bash (`-o pipefail -c`) em grupo de processos próprio
 * (POSIX) e mata a árvore inteira no timeout. A saída é limitada em bytes
 * DURANTE a coleta (nunca bufferiza saída ilimitada).
 */
export async function runCommand(command: string, opts: RunOptions = {}): Promise<RunOutcome> {
  const timeoutMs = opts.timeoutMs ?? 60_000;
  const maxBytes = Math.max(1, opts.maxBytes ?? 256 * 1024);
  const started = Date.now();
  const shell = shellCommand();

  return await new Promise<RunOutcome>((resolve) => {
    const outChunks: Buffer[] = [];
    const errChunks: Buffer[] = [];
    let outBytes = 0;
    let errBytes = 0;
    let truncated = false;
    let settled = false;
    let timedOut = false;

    const collect = (chunks: Buffer[], current: number, chunk: Buffer): number => {
      if (current >= maxBytes) {
        truncated = true;
        return current;
      }
      const room = maxBytes - current;
      if (chunk.length > room) {
        chunks.push(chunk.subarray(0, room));
        truncated = true;
        return maxBytes;
      }
      chunks.push(chunk);
      return current + chunk.length;
    };

    let child: ChildProcess;
    try {
      child = spawn(shell.file, shell.args(command), {
        cwd: opts.cwd,
        env: { ...process.env, ...(opts.env ?? {}) },
        detached: shell.usesBash && !IS_WIN,
        stdio: ["ignore", "pipe", "pipe"],
        windowsHide: true,
      });
    } catch (err) {
      resolve({
        stdout: "",
        stderr: `spawn falhou: ${err instanceof Error ? err.message : String(err)}`,
        exitCode: null,
        signal: null,
        timedOut: false,
        durationMs: Date.now() - started,
        truncated: false,
      });
      return;
    }

    let killTimer: NodeJS.Timeout | undefined;

    const finish = (exitCode: number | null, signal: string | null, spawnError?: string) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (killTimer) clearTimeout(killTimer);
      resolve({
        stdout: Buffer.concat(outChunks).toString("utf8"),
        stderr: spawnError ?? Buffer.concat(errChunks).toString("utf8"),
        exitCode,
        signal,
        timedOut,
        durationMs: Date.now() - started,
        truncated,
      });
    };

    const timer = setTimeout(() => {
      timedOut = true;
      killProcessTree(child, child.pid);
      // Se algum neto escapar do grupo e segurar os pipes abertos, não trava o chamador.
      killTimer = setTimeout(() => finish(null, "SIGKILL"), 2_000);
      killTimer.unref?.();
    }, timeoutMs);
    timer.unref?.();

    child.stdout?.on("data", (chunk: Buffer) => {
      outBytes = collect(outChunks, outBytes, chunk);
    });
    child.stderr?.on("data", (chunk: Buffer) => {
      errBytes = collect(errChunks, errBytes, chunk);
    });
    child.on("error", (err: Error) => finish(null, null, `spawn falhou: ${err.message}`));
    child.on("close", (code, signal) => finish(code, signal));
  });
}

/** Localiza um CLI no PATH (null se ausente — usado para fallbacks honestos). */
export function whichCli(bin: string): string | null {
  if (!/^[A-Za-z0-9._+-]+$/.test(bin)) return null;
  try {
    const bash = findBash();
    if (bash) {
      const result = spawnSync(bash, ["-c", `command -v ${bin} 2>/dev/null`], {
        encoding: "utf8",
        timeout: 5_000,
        windowsHide: true,
      });
      const firstLine = (result.stdout ?? "").split(/\r?\n/)[0]?.trim() ?? "";
      return result.status === 0 && firstLine !== "" ? firstLine : null;
    }
    if (IS_WIN) {
      const result = spawnSync("where", [bin], { encoding: "utf8", timeout: 5_000, windowsHide: true });
      const firstLine = (result.stdout ?? "").split(/\r?\n/).map((l) => l.trim()).find((l) => l !== "") ?? "";
      return result.status === 0 && firstLine !== "" ? firstLine : null;
    }
    const result = spawnSync("/bin/sh", ["-c", `command -v ${bin} 2>/dev/null`], { encoding: "utf8", timeout: 5_000 });
    const firstLine = (result.stdout ?? "").split("\n")[0]?.trim() ?? "";
    return result.status === 0 && firstLine !== "" ? firstLine : null;
  } catch {
    return null;
  }
}

export function dedupeStrings<T extends string>(items: readonly T[]): T[] {
  return [...new Set(items)];
}
