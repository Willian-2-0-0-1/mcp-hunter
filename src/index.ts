#!/usr/bin/env node
/**
 * Entrypoint do MCP Hunter — transporte stdio (JSON-RPC por stdin/stdout).
 * NADA pode escrever em stdout além do protocolo.
 */
import { main } from "./server.js";

process.on("SIGINT", () => process.exit(0));
process.on("SIGTERM", () => process.exit(0));

main().catch((err: unknown) => {
  console.error(
    "[hunter] falha fatal:",
    err instanceof Error ? (err.stack ?? err.message) : String(err),
  );
  process.exit(1);
});
