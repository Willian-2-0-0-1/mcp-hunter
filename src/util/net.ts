import net from "node:net";

export const DOMAIN_RE = /^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)+$/;

export function isValidDomain(domain: string): boolean {
  return domain.length <= 253 && DOMAIN_RE.test(domain);
}

/** Aceita "alvo.local:8080" e "http://alvo" — adiciona http:// quando falta esquema. */
export function normalizeTargetUrl(target: string): string {
  const trimmed = target.trim();
  if (/^https?:\/\//i.test(trimmed)) return trimmed;
  return `http://${trimmed}`;
}

/** "80,443,8000-8100" → lista ordenada de portas válidas (cap em `max`). */
export function parsePorts(spec: string, max = 4096): number[] {
  const found = new Set<number>();
  for (const part of spec.split(",")) {
    const piece = part.trim();
    if (piece === "") continue;
    const range = /^(\d+)-(\d+)$/.exec(piece);
    if (range) {
      const start = Number(range[1]);
      const end = Number(range[2]);
      if (start < 1 || end > 65535 || start > end) continue;
      for (let port = start; port <= end && found.size < max; port += 1) found.add(port);
    } else if (/^\d+$/.test(piece)) {
      const port = Number(piece);
      if (port >= 1 && port <= 65535) found.add(port);
    }
  }
  return [...found].sort((a, b) => a - b);
}

/** Connect-scan TCP de uma porta (equivalente honesto ao `nmap -sT`). */
export function tcpOpen(host: string, port: number, timeoutMs: number): Promise<boolean> {
  return new Promise((resolve) => {
    const socket = new net.Socket();
    let done = false;
    const finish = (open: boolean) => {
      if (done) return;
      done = true;
      socket.destroy();
      resolve(open);
    };
    socket.setTimeout(timeoutMs);
    socket.once("connect", () => finish(true));
    socket.once("timeout", () => finish(false));
    socket.once("error", () => finish(false));
    socket.connect(port, host);
  });
}

export function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}
