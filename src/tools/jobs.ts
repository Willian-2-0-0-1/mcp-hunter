import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { spawn, type ChildProcess } from "node:child_process";
import { z } from "zod";
import { defineTool } from "./types.js";
import { jsonResult, errorResult } from "../util/result.js";
import { shellCommand, killProcessTree } from "../util/exec.js";
import { resolveInsideWorkspace } from "../util/workspace.js";
import { WORKSPACE_ROOT } from "../config.js";
import { clampInt } from "../util/cli.js";

type JobStatus = "running" | "done" | "error" | "timeout" | "killed" | "failed";

interface JobRecord {
  id: string;
  label?: string;
  command: string;
  cwd: string;
  pid: number | null;
  status: JobStatus;
  exitCode: number | null;
  signal: string | null;
  startedAt: number;
  finishedAt: number | null;
  durationMs: number | null;
  timedOut: boolean;
  killed: boolean;
  timeoutMs: number;
  maxBytes: number;
  bytes: number;
  truncated: boolean;
  logPath: string;
  metaPath: string;
  error?: string;
}

const jobs = new Map<string, JobRecord>();
const children = new Map<string, ChildProcess>();

const jobsRoot = () => path.join(WORKSPACE_ROOT, "jobs");

function ensureJobsDir(): string {
  const dir = jobsRoot();
  fs.mkdirSync(dir, { recursive: true });
  return dir;
}

function writeMeta(job: JobRecord): void {
  try {
    ensureJobsDir();
    fs.writeFileSync(job.metaPath, JSON.stringify(job, null, 2));
  } catch {
    /* disco cheio/permissão: o job continua em memória */
  }
}

function publicJob(job: JobRecord) {
  return {
    job_id: job.id,
    label: job.label,
    status: job.status,
    command: job.command,
    cwd: job.cwd,
    pid: job.pid,
    exitCode: job.exitCode,
    signal: job.signal,
    startedAt: job.startedAt,
    finishedAt: job.finishedAt,
    durationMs: job.durationMs,
    timedOut: job.timedOut,
    killed: job.killed,
    timeoutMs: job.timeoutMs,
    maxBytes: job.maxBytes,
    bytes: job.bytes,
    truncated: job.truncated,
    logPath: job.logPath,
    metaPath: job.metaPath,
    ...(job.error ? { error: job.error } : {}),
  };
}

function readRange(file: string, offset: number, maxBytes: number): { chunk: string; nextOffset: number; totalBytes: number; eof: boolean } {
  let fd: number | null = null;
  try {
    const stat = fs.statSync(file);
    const total = stat.size;
    const start = Math.min(Math.max(0, offset), total);
    const length = Math.min(Math.max(0, maxBytes), total - start);
    if (length === 0) return { chunk: "", nextOffset: start, totalBytes: total, eof: start >= total };
    fd = fs.openSync(file, "r");
    const buf = Buffer.alloc(length);
    const read = fs.readSync(fd, buf, 0, length, start);
    const chunk = buf.subarray(0, read).toString("utf8");
    const nextOffset = start + read;
    return { chunk, nextOffset, totalBytes: total, eof: nextOffset >= total };
  } catch {
    return { chunk: "", nextOffset: offset, totalBytes: 0, eof: true };
  } finally {
    if (fd !== null) {
      try {
        fs.closeSync(fd);
      } catch {
        /* ignore */
      }
    }
  }
}

function tailOf(file: string, tailBytes: number): { tail: string; totalBytes: number } {
  try {
    const total = fs.statSync(file).size;
    const start = Math.max(0, total - tailBytes);
    const r = readRange(file, start, tailBytes);
    return { tail: r.chunk, totalBytes: total };
  } catch {
    return { tail: "", totalBytes: 0 };
  }
}

function finish(job: JobRecord, code: number | null, signal: string | null, error?: string): void {
  if (job.status !== "running") return;
  job.exitCode = code;
  job.signal = signal;
  job.finishedAt = Date.now();
  job.durationMs = job.finishedAt - job.startedAt;
  if (error) job.error = error;
  job.status = job.killed ? "killed" : job.timedOut ? "timeout" : error ? "failed" : code === 0 ? "done" : "error";
  children.delete(job.id);
  writeMeta(job);
}

const jobsEnvInt = (name: string, fallback: number, min: number, max: number): number => {
  const raw = process.env[name];
  if (!raw) return fallback;
  const n = Number.parseInt(raw, 10);
  return Number.isFinite(n) ? clampInt(n, min, max) : fallback;
};

export const jobStart = defineTool({
  name: "job_start",
  description:
    "Inicia um comando shell em BACKGROUND (não bloqueia o script; independe do timeout do sandbox) e devolve {job_id,...}. A saída (stdout+stderr) vai para jobs/<job_id>.log no workspace; use job_status/job_output/job_stop para acompanhar. Ideal para scans longos (nuclei, ffuf, naabu, sqlmap) ou para rodar vários em paralelo. cwd default: raiz do workspace.",
  shape: {
    command: z.string().min(1).describe("Comando shell (bash -o pipefail -c) a executar em background"),
    cwd: z.string().optional().describe("Diretório de trabalho dentro do workspace (default: raiz)"),
    label: z.string().max(120).optional().describe("Rótulo curto para identificar o job"),
    timeout_ms: z
      .number()
      .int()
      .positive()
      .max(24 * 3600_000)
      .optional()
      .describe("Timeout do job em ms (default 900000 = 15 min; máximo 24h). Ao expirar a árvore é morta."),
    max_output_bytes: z
      .number()
      .int()
      .positive()
      .max(16 * 1024 * 1024)
      .optional()
      .describe("Cap do log em bytes (default 2 MB; depois disso truncated=true e o resto é descartado)"),
  },
  run: async (args) => {
    const cwdRes = args.cwd ? resolveInsideWorkspace(args.cwd) : { ok: true as const, abs: WORKSPACE_ROOT };
    if (!cwdRes.ok) return errorResult(`cwd inválido: ${cwdRes.error}`);
    const timeoutMs = args.timeout_ms ?? jobsEnvInt("HUNTER_JOB_TIMEOUT_MS", 15 * 60_000, 1000, 24 * 3600_000);
    const maxBytes = args.max_output_bytes ?? jobsEnvInt("HUNTER_JOB_MAX_OUTPUT_BYTES", 2 * 1024 * 1024, 1024, 16 * 1024 * 1024);
    let dir: string;
    try {
      dir = ensureJobsDir();
    } catch (err) {
      return errorResult(`não foi possível criar ${jobsRoot()}: ${err instanceof Error ? err.message : String(err)}`);
    }
    const id = `job_${Date.now().toString(36)}_${crypto.randomBytes(3).toString("hex")}`;
    const logPath = path.join(dir, `${id}.log`);
    const metaPath = path.join(dir, `${id}.json`);
    const job: JobRecord = {
      id,
      label: args.label,
      command: args.command,
      cwd: cwdRes.abs,
      pid: null,
      status: "running",
      exitCode: null,
      signal: null,
      startedAt: Date.now(),
      finishedAt: null,
      durationMs: null,
      timedOut: false,
      killed: false,
      timeoutMs,
      maxBytes,
      bytes: 0,
      truncated: false,
      logPath,
      metaPath,
    };
    let fd: number;
    try {
      fd = fs.openSync(logPath, "w");
    } catch (err) {
      return errorResult(`não foi possível criar o log do job: ${err instanceof Error ? err.message : String(err)}`);
    }
    const shell = shellCommand();
    let child: ChildProcess;
    try {
      child = spawn(shell.file, shell.args(args.command), {
        cwd: cwdRes.abs,
        env: process.env,
        detached: shell.usesBash && process.platform !== "win32",
        stdio: ["ignore", "pipe", "pipe"],
        windowsHide: true,
      });
    } catch (err) {
      try {
        fs.closeSync(fd);
      } catch {
        /* ignore */
      }
      return errorResult(`falha ao iniciar o job: ${err instanceof Error ? err.message : String(err)}`);
    }
    job.pid = child.pid ?? null;
    jobs.set(id, job);
    children.set(id, child);
    writeMeta(job);

    const append = (chunk: Buffer) => {
      if (!chunk.length || job.truncated) return;
      const room = maxBytes - job.bytes;
      if (room <= 0) {
        job.truncated = true;
        return;
      }
      const slice = chunk.length > room ? chunk.subarray(0, room) : chunk;
      try {
        fs.writeSync(fd, slice);
      } catch {
        /* ignore */
      }
      job.bytes += slice.length;
      if (chunk.length > room) job.truncated = true;
    };
    child.stdout?.on("data", append);
    child.stderr?.on("data", append);

    let settled = false;
    const closeFd = () => {
      try {
        fs.closeSync(fd);
      } catch {
        /* ignore */
      }
    };
    const finishFallback = setTimeout(() => {
      if (job.status === "running") {
        job.killed = true;
        finish(job, null, "SIGKILL", "processo não encerrou após o kill");
        closeFd();
      }
    }, timeoutMs + 4_000);
    finishFallback.unref?.();

    const timer = setTimeout(() => {
      if (job.status !== "running") return;
      job.timedOut = true;
      killProcessTree(child, child.pid);
      job.error = `job excedeu o timeout de ${timeoutMs}ms`;
    }, timeoutMs);
    timer.unref?.();

    child.on("error", (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      clearTimeout(finishFallback);
      finish(job, null, null, `spawn falhou: ${err.message}`);
      closeFd();
    });
    child.on("close", (code, signal) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      clearTimeout(finishFallback);
      finish(job, code, signal, job.timedOut ? `job excedeu o timeout de ${timeoutMs}ms` : undefined);
      closeFd();
    });

    return jsonResult(publicJob(job));
  },
});

function getJob(id: string): JobRecord | undefined {
  return jobs.get(id);
}

export const jobStatus = defineTool({
  name: "job_status",
  description:
    "Estado de um job em background: {job_id,status,exitCode,signal,durationMs,timedOut,truncated,bytes,finishedAt,tail}. status: running|done|error|timeout|killed|failed. tail traz os últimos bytes do log (stdout+stderr combinados).",
  shape: {
    job_id: z.string().min(1).describe("Id do job devolvido por job_start (ex.: job_abc123)"),
    tail_bytes: z.number().int().positive().max(65_536).optional().describe("Quantidade de bytes finais do log no campo tail (default 4000)"),
  },
  run: async (args) => {
    const job = getJob(args.job_id);
    if (!job) return errorResult(`job não encontrado: ${args.job_id}`);
    const tailBytes = args.tail_bytes ?? 4000;
    const { tail, totalBytes } = tailOf(job.logPath, tailBytes);
    return jsonResult({ ...publicJob(job), logBytes: totalBytes, tail });
  },
});

export const jobOutput = defineTool({
  name: "job_output",
  description:
    "Lê o log (stdout+stderr) de um job em background a partir de um offset em bytes: {job_id,status,offset,nextOffset,totalBytes,eof,chunk}. Use nextOffset na próxima chamada para paginar sem perder nada.",
  shape: {
    job_id: z.string().min(1).describe("Id do job"),
    offset: z.number().int().min(0).optional().describe("Offset em bytes para começar a leitura (default 0)"),
    max_bytes: z.number().int().positive().max(262_144).optional().describe("Máximo de bytes retornados nesta chamada (default 65536)"),
  },
  run: async (args) => {
    const job = getJob(args.job_id);
    if (!job) return errorResult(`job não encontrado: ${args.job_id}`);
    const maxBytes = args.max_bytes ?? 65_536;
    const offset = args.offset ?? 0;
    const range = readRange(job.logPath, offset, maxBytes);
    return jsonResult({ job_id: job.id, status: job.status, exitCode: job.exitCode, signal: job.signal, timedOut: job.timedOut, truncated: job.truncated, offset, ...range });
  },
});

export const jobList = defineTool({
  name: "job_list",
  description: "Lista os jobs em background desta sessão do servidor (mais recentes primeiro): {count, jobs:[{job_id,label,status,exitCode,durationMs,bytes,truncated,command}]}.",
  shape: {
    limit: z.number().int().positive().max(100).optional().describe("Máximo de jobs retornados (default 20)"),
    status: z.enum(["running", "done", "error", "timeout", "killed", "failed"]).optional().describe("Filtrar por status"),
  },
  run: async (args) => {
    const limit = args.limit ?? 20;
    const list = [...jobs.values()]
      .filter((j) => !args.status || j.status === args.status)
      .sort((a, b) => b.startedAt - a.startedAt)
      .slice(0, limit)
      .map((j) => ({
        job_id: j.id,
        label: j.label,
        status: j.status,
        exitCode: j.exitCode,
        signal: j.signal,
        timedOut: j.timedOut,
        bytes: j.bytes,
        truncated: j.truncated,
        startedAt: j.startedAt,
        finishedAt: j.finishedAt,
        durationMs: j.durationMs ?? (j.status === "running" ? Date.now() - j.startedAt : null),
        command: j.command,
      }));
    return jsonResult({ count: list.length, running: [...jobs.values()].filter((j) => j.status === "running").length, jobs: list });
  },
});

export const jobStop = defineTool({
  name: "job_stop",
  description: "Mata um job em background (SIGTERM e depois SIGKILL na árvore de processos inteira). Retorna o job com status killed e o tail do log.",
  shape: {
    job_id: z.string().min(1).describe("Id do job a interromper"),
  },
  run: async (args) => {
    const job = getJob(args.job_id);
    if (!job) return errorResult(`job não encontrado: ${args.job_id}`);
    if (job.status !== "running") {
      const { tail } = tailOf(job.logPath, 2000);
      return jsonResult({ ...publicJob(job), alreadyFinished: true, tail });
    }
    job.killed = true;
    const child = children.get(job.id);
    if (child) killProcessTree(child, child.pid);
    // Se o processo já morreu mas o evento close ainda não chegou, finaliza em seguida.
    await new Promise((resolve) => setTimeout(resolve, 100));
    if (job.status === "running" && child) {
      try {
        killProcessTree(child, child.pid);
      } catch {
        /* ignore */
      }
    }
    if (job.status === "running") finish(job, null, "SIGKILL", "interrompido por job_stop");
    const { tail } = tailOf(job.logPath, 2000);
    return jsonResult({ ...publicJob(job), tail });
  },
});

export const JOB_TOOLS = [jobStart, jobStatus, jobOutput, jobList, jobStop];
